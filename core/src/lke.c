/* SPDX-License-Identifier: GPL-3.0-or-later
 * -----------------------------------------------------------------------------
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 *
 * Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
 * -------------------------------------------------------------------------- */

/*
 * UrdOS: Local Key Establishment (urdos/lke.h). 3GPP TS 33.110 v19 clause 4.5.2 steps 11 to 13, Annexes A and B;
 * TS 31.102 v19.5 clauses 7.1.1.11, 7.1.1.12, 7.1.2.6; TS 31.103 v19 clauses 7.1.1.5, 7.1.1.6, 7.1.2.5.
 */
#include "urdos/lke.h"

#include <string.h>

#include "urdos/bertlv.h"
#include "urdos/crypto.h"
#include "urdos/gba.h"
#include "urdos/wipe.h"

/* TS 31.102 v19.5 Table 4: the tags inside the Key Identifier TLV. */
#define TAG_NAF_ID 0x83u
#define TAG_TERMINAL_ID 0x84u
#define TAG_TERMINAL_APPLI_ID 0x85u
#define TAG_UICC_APPLI_ID 0x86u
#define TAG_RANDX 0x87u

/* One primitive TLV of `tag` at `*at`: its value and length, *at moved past it. */
static bool take(const uint8_t *value, size_t len, size_t *at, uint8_t tag, size_t max, const uint8_t **out, size_t *out_len)
{
    uint32_t l = 0u;
    size_t head;

    if (*at >= len || value[*at] != tag) {
        return false;
    }
    head = urdos_bertlv_length_parse(&value[*at + 1u], len - *at - 1u, &l);
    if (head == 0u || l > max || (size_t)l > len - *at - 1u - head) {
        return false;
    }
    *out = &value[*at + 1u + head];
    *out_len = l;
    *at += 1u + head + l;
    return true;
}

bool urdos_lke_identifier_parse(const uint8_t *value, size_t len, urdos_lke_identifier *id)
{
    size_t at = 0u;

    memset(id, 0, sizeof(*id));
    return take(value, len, &at, TAG_NAF_ID, URDOS_LKE_NAF_ID_MAX, &id->naf_id, &id->naf_id_len) && id->naf_id_len != 0u &&
           take(value, len, &at, TAG_TERMINAL_ID, URDOS_LKE_TERMINAL_ID_MAX, &id->terminal_id, &id->terminal_id_len) &&
           take(value, len, &at, TAG_TERMINAL_APPLI_ID, URDOS_LKE_TERMINAL_APPLI_ID_MAX, &id->terminal_appli_id, &id->terminal_appli_id_len) &&
           take(value, len, &at, TAG_UICC_APPLI_ID, URDOS_LKE_UICC_APPLI_ID_MAX, &id->uicc_appli_id, &id->uicc_appli_id_len) &&
           take(value, len, &at, TAG_RANDX, URDOS_LKE_RANDX_MAX, &id->randx, &id->randx_len) && at == len;
}

/* The identifier's five values, each after one octet of its length: what a slot is found by (its SHA-256). */
static bool digest_of(const urdos_lke_identifier *id, uint8_t out[32])
{
    uint8_t s[5u + URDOS_LKE_NAF_ID_MAX + URDOS_LKE_TERMINAL_ID_MAX + URDOS_LKE_TERMINAL_APPLI_ID_MAX + URDOS_LKE_UICC_APPLI_ID_MAX +
              URDOS_LKE_RANDX_MAX];
    const uint8_t *p[5] = { id->naf_id, id->terminal_id, id->terminal_appli_id, id->uicc_appli_id, id->randx };
    size_t l[5] = { id->naf_id_len, id->terminal_id_len, id->terminal_appli_id_len, id->uicc_appli_id_len, id->randx_len };
    size_t at = 0u;
    size_t i;

    for (i = 0u; i < 5u; i++) {
        s[at++] = (uint8_t)l[i];
        if (l[i] != 0u) {
            memcpy(&s[at], p[i], l[i]);
        }
        at += l[i];
    }
    return urdos_sha256(s, at, out);
}

/* What the card reads of a slot to choose one: its object (URDOS_OBJECT_NONE for one not made), flag, order and digest. */
typedef struct {
    urdos_object object;
    uint8_t flags;
    uint8_t order;
    uint8_t digest[32];
} slot_head;

static bool heads_read(const urdos_fs *fs, urdos_node adf, slot_head heads[URDOS_LKE_SLOTS])
{
    uint8_t i;

    for (i = 0u; i < URDOS_LKE_SLOTS; i++) {
        urdos_object_info info;
        uint8_t body[URDOS_LKE_AT_PARAMETERS];

        memset(&heads[i], 0, sizeof(heads[i]));
        heads[i].object = urdos_fs_object_find_variant(fs, URDOS_OBJECT_LKE, adf, i);
        if (heads[i].object == URDOS_OBJECT_NONE) {
            continue;
        }
        if (!urdos_fs_object_info(fs, heads[i].object, &info) || info.size != URDOS_LKE_OBJECT_SIZE ||
            !urdos_fs_object_read(fs, heads[i].object, body, (uint16_t)sizeof(body))) {
            urdos_wipe(body, sizeof(body));
            return false;
        }
        heads[i].flags = body[URDOS_LKE_AT_FLAGS];
        heads[i].order = body[URDOS_LKE_AT_ORDER];
        memcpy(heads[i].digest, &body[URDOS_LKE_AT_DIGEST], 32u);
        urdos_wipe(body, sizeof(body));
    }
    return true;
}

static bool valid(const slot_head *head)
{
    return head->object != URDOS_OBJECT_NONE && (head->flags & URDOS_LKE_VALID) != 0u;
}

/* The valid slot that holds this identifier, URDOS_LKE_SLOTS for none. */
static uint8_t slot_of(const slot_head heads[URDOS_LKE_SLOTS], const uint8_t digest[32])
{
    uint8_t i;

    for (i = 0u; i < URDOS_LKE_SLOTS; i++) {
        if (valid(&heads[i]) && urdos_same_octets(heads[i].digest, digest, 32u)) {
            return i;
        }
    }
    return URDOS_LKE_SLOTS;
}

/*
 * "storing in the list first position the Ks_local identifier of the last used or derived Ks_local and by shifting down
 * the remaining list elements": every other valid slot that stood before `chosen` one further back, written; `chosen`
 * is 1 (its own object written by the caller).
 */
static bool to_front(urdos_fs *fs, slot_head heads[URDOS_LKE_SLOTS], uint8_t chosen)
{
    uint8_t was = valid(&heads[chosen]) ? heads[chosen].order : 0u;
    uint8_t i;

    for (i = 0u; i < URDOS_LKE_SLOTS; i++) {
        if (i != chosen && valid(&heads[i]) && (was == 0u || heads[i].order < was) && heads[i].order < URDOS_LKE_SLOTS) {
            heads[i].order++;
            if (!urdos_fs_object_write(fs, heads[i].object, URDOS_LKE_AT_ORDER, &heads[i].order, 1u)) {
                return false;
            }
        }
    }
    heads[chosen].order = 1u;
    return true;
}

/* The last of the order among the valid slots, URDOS_LKE_SLOTS when none is valid. */
static uint8_t oldest_of(const slot_head heads[URDOS_LKE_SLOTS])
{
    uint8_t oldest = URDOS_LKE_SLOTS;
    uint8_t i;

    for (i = 0u; i < URDOS_LKE_SLOTS; i++) {
        if (valid(&heads[i]) && (oldest == URDOS_LKE_SLOTS || heads[i].order > heads[oldest].order)) {
            oldest = i;
        }
    }
    return oldest;
}

static size_t put_value(uint8_t *out, size_t at, const uint8_t *p, size_t len)
{
    out[at++] = (uint8_t)len;
    if (len != 0u) {
        memcpy(&out[at], p, len);
    }
    return at + len;
}

/*
 * Ks_local into a slot (step 13): the slot of the same identifier, else one made that holds nothing, else a new one,
 * else ("when the UICC runs out of free memory or when the maximum number of Ks_local keys is reached") the last of
 * the order, overwritten.
 */
static urdos_lke_result keep(urdos_fs *fs, urdos_node adf, const uint8_t body[URDOS_LKE_OBJECT_SIZE], const uint8_t digest[32])
{
    slot_head heads[URDOS_LKE_SLOTS];
    uint8_t chosen;
    uint8_t i;

    if (!heads_read(fs, adf, heads)) {
        return URDOS_LKE_STORAGE;
    }
    chosen = slot_of(heads, digest);
    for (i = 0u; i < URDOS_LKE_SLOTS && chosen == URDOS_LKE_SLOTS; i++) {
        if (heads[i].object != URDOS_OBJECT_NONE && !valid(&heads[i])) {
            chosen = i;
        }
    }
    for (i = 0u; i < URDOS_LKE_SLOTS && chosen == URDOS_LKE_SLOTS; i++) {
        if (heads[i].object == URDOS_OBJECT_NONE) {
            urdos_object_info info = { URDOS_OBJECT_LKE, i, 0u, adf, URDOS_LKE_OBJECT_SIZE };
            urdos_fs_error made;

            made = urdos_fs_object_create(fs, &info, body);
            if (made == URDOS_FS_OK) {
                return to_front(fs, heads, i) ? URDOS_LKE_OK : URDOS_LKE_STORAGE;
            }
            if (made != URDOS_FS_ERR_FULL) {
                return URDOS_LKE_STORAGE;
            }
            /* No room for an object: a key that is there goes. */
            break;
        }
    }
    if (chosen == URDOS_LKE_SLOTS) {
        chosen = oldest_of(heads);
        if (chosen == URDOS_LKE_SLOTS) {
            return URDOS_LKE_NO_ROOM;
        }
    }
    if (!to_front(fs, heads, chosen) || !urdos_fs_object_write(fs, heads[chosen].object, 0u, body, URDOS_LKE_OBJECT_SIZE)) {
        return URDOS_LKE_STORAGE;
    }
    return URDOS_LKE_OK;
}

urdos_lke_result urdos_lke_derive(urdos_fs *fs, urdos_node adf, urdos_node gbanl, const uint8_t *iccid, size_t iccid_len,
                                  const urdos_lke_identifier *id, const uint8_t counter_limit[URDOS_LKE_COUNTER_LIMIT_LEN],
                                  const uint8_t request_mac[URDOS_LKE_MAC_LEN], uint8_t response_mac[URDOS_LKE_MAC_LEN])
{
    static const uint8_t SUCCESSFUL[] = { 'v', 'e', 'r', 'i', 'f', 'i', 'c', 'a', 't', 'i', 'o', 'n', ' ', 's', 'u', 'c', 'c', 'e', 's', 's', 'f', 'u', 'l' };
    uint8_t ks_int[URDOS_GBA_NAF_KEY_LEN];
    uint8_t ks_local[URDOS_LKE_KEY_LEN];
    uint8_t mac[32];
    uint8_t digest[32];
    uint8_t b_tid[255];
    uint8_t m[URDOS_LKE_NAF_ID_MAX + URDOS_LKE_TERMINAL_ID_MAX + URDOS_LKE_ICCID_MAX + URDOS_LKE_TERMINAL_APPLI_ID_MAX +
              URDOS_LKE_UICC_APPLI_ID_MAX + URDOS_LKE_RANDX_MAX + URDOS_LKE_COUNTER_LIMIT_LEN];
    uint8_t body[URDOS_LKE_OBJECT_SIZE];
    size_t b_tid_len = 0u;
    size_t at = 0u;
    urdos_lke_result result;

    if (iccid_len > URDOS_LKE_ICCID_MAX) {
        return URDOS_LKE_STORAGE;
    }
    /* Step 12: "The UICC retrieves the Ks_int_NAF and B-TID associated with the received NAF_ID." */
    switch (urdos_gba_naf_key(fs, adf, gbanl, id->naf_id, id->naf_id_len, ks_int, b_tid, &b_tid_len)) {
    case URDOS_GBA_OK:
        break;
    case URDOS_GBA_NO_KEY:
        return URDOS_LKE_NO_KEY;
    default:
        return URDOS_LKE_STORAGE;
    }
    /* Annex A.2: FC = 0x01, P0 B-TID, P1 Terminal_ID, P2 ICCID, P3 Terminal_appli_ID, P4 UICC_appli_ID, P5 RANDx, P6 Counter Limit. */
    {
        const uint8_t *p[7] = { b_tid, id->terminal_id, iccid, id->terminal_appli_id, id->uicc_appli_id, id->randx, counter_limit };
        size_t l[7] = { b_tid_len, id->terminal_id_len, iccid_len, id->terminal_appli_id_len, id->uicc_appli_id_len, id->randx_len,
                        URDOS_LKE_COUNTER_LIMIT_LEN };

        if (!urdos_gba_kdf_parts(ks_int, sizeof(ks_int), URDOS_GBA_FC, p, l, 7u, ks_local)) {
            urdos_wipe(ks_int, sizeof(ks_int));
            return URDOS_LKE_STORAGE;
        }
    }
    urdos_wipe(ks_int, sizeof(ks_int));
    /* MAC' = HMAC-SHA-256(Ks_local, NAF_ID || Terminal_ID || ICCID || Term_appli_ID || UICC_appli_ID || RANDx || Counter Limit) truncated to 16 octets. */
    memcpy(&m[at], id->naf_id, id->naf_id_len);
    at += id->naf_id_len;
    memcpy(&m[at], id->terminal_id, id->terminal_id_len);
    at += id->terminal_id_len;
    memcpy(&m[at], iccid, iccid_len);
    at += iccid_len;
    memcpy(&m[at], id->terminal_appli_id, id->terminal_appli_id_len);
    at += id->terminal_appli_id_len;
    memcpy(&m[at], id->uicc_appli_id, id->uicc_appli_id_len);
    at += id->uicc_appli_id_len;
    memcpy(&m[at], id->randx, id->randx_len);
    at += id->randx_len;
    memcpy(&m[at], counter_limit, URDOS_LKE_COUNTER_LIMIT_LEN);
    at += URDOS_LKE_COUNTER_LIMIT_LEN;
    if (!urdos_hmac_sha256(ks_local, sizeof(ks_local), m, at, mac)) {
        urdos_wipe(ks_local, sizeof(ks_local));
        return URDOS_LKE_STORAGE;
    }
    /* "If the MAC' does not equal MAC, then the UICC terminates the key agreement procedure": nothing is kept. */
    if (!urdos_same_octets(mac, request_mac, URDOS_LKE_MAC_LEN)) {
        urdos_wipe(ks_local, sizeof(ks_local));
        urdos_wipe(mac, sizeof(mac));
        return URDOS_LKE_BAD_MAC;
    }
    if (!digest_of(id, digest)) {
        result = URDOS_LKE_STORAGE;
    } else {
        size_t p = URDOS_LKE_AT_PARAMETERS;

        /* Step 13: "stores Ks_local and associated parameters Terminal_ID, Terminal_appli_ID, UICC_appli_ID and the Ks_local Counter Limit". */
        memset(body, 0, sizeof(body));
        body[URDOS_LKE_AT_FLAGS] = URDOS_LKE_VALID;
        body[URDOS_LKE_AT_ORDER] = 1u;
        memcpy(&body[URDOS_LKE_AT_KEY], ks_local, URDOS_LKE_KEY_LEN);
        memcpy(&body[URDOS_LKE_AT_COUNTER_LIMIT], counter_limit, URDOS_LKE_COUNTER_LIMIT_LEN);
        memcpy(&body[URDOS_LKE_AT_DIGEST], digest, sizeof(digest));
        p = put_value(body, p, id->terminal_id, id->terminal_id_len);
        p = put_value(body, p, id->terminal_appli_id, id->terminal_appli_id_len);
        p = put_value(body, p, id->uicc_appli_id, id->uicc_appli_id_len);
        (void)put_value(body, p, id->randx, id->randx_len);
        /* "a MAC of the ASCII-encoded string "verification successful" using the key Ks_local ... truncated to 16 octets". */
        if (!urdos_hmac_sha256(ks_local, sizeof(ks_local), SUCCESSFUL, sizeof(SUCCESSFUL), mac)) {
            result = URDOS_LKE_STORAGE;
        } else {
            result = keep(fs, adf, body, digest);
            if (result == URDOS_LKE_OK) {
                memcpy(response_mac, mac, URDOS_LKE_MAC_LEN);
            }
        }
    }
    urdos_wipe(body, sizeof(body));
    urdos_wipe(ks_local, sizeof(ks_local));
    urdos_wipe(mac, sizeof(mac));
    urdos_wipe(m, sizeof(m));
    return result;
}

urdos_lke_result urdos_lke_available(const urdos_fs *fs, urdos_node adf, const urdos_lke_identifier *id)
{
    slot_head heads[URDOS_LKE_SLOTS];
    uint8_t digest[32];

    if (!digest_of(id, digest) || !heads_read(fs, adf, heads)) {
        return URDOS_LKE_STORAGE;
    }
    return (slot_of(heads, digest) != URDOS_LKE_SLOTS) ? URDOS_LKE_OK : URDOS_LKE_NO_KEY;
}

urdos_lke_result urdos_lke_use(urdos_fs *fs, urdos_node adf, const urdos_lke_identifier *id, uint8_t ks_local[URDOS_LKE_KEY_LEN],
                               uint8_t counter_limit[URDOS_LKE_COUNTER_LIMIT_LEN])
{
    slot_head heads[URDOS_LKE_SLOTS];
    uint8_t body[URDOS_LKE_OBJECT_SIZE];
    uint8_t digest[32];
    uint8_t found;
    urdos_lke_result result = URDOS_LKE_STORAGE;

    if (!digest_of(id, digest) || !heads_read(fs, adf, heads)) {
        return URDOS_LKE_STORAGE;
    }
    found = slot_of(heads, digest);
    if (found == URDOS_LKE_SLOTS) {
        return URDOS_LKE_NO_KEY;
    }
    if (urdos_fs_object_read(fs, heads[found].object, body, (uint16_t)sizeof(body)) &&
        to_front(fs, heads, found) && urdos_fs_object_write(fs, heads[found].object, URDOS_LKE_AT_ORDER, &heads[found].order, 1u)) {
        memcpy(ks_local, &body[URDOS_LKE_AT_KEY], URDOS_LKE_KEY_LEN);
        memcpy(counter_limit, &body[URDOS_LKE_AT_COUNTER_LIMIT], URDOS_LKE_COUNTER_LIMIT_LEN);
        result = URDOS_LKE_OK;
    }
    urdos_wipe(body, sizeof(body));
    return result;
}
