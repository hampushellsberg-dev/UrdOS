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
 * UrdOS: the USIM's MBMS security context (urdos/mbms.h). 3GPP TS 31.102 v19.5 clauses 4.2.80, 4.2.81, 7.1.1.6 to
 * 7.1.1.10, 7.1.2.5; TS 33.246 v19.0.0 clauses 6.1, 6.3.2.1, 6.3.3.1, 6.4.3, 6.4.6, 6.5 and Annex D.
 */
#include "urdos/mbms.h"

#include <string.h>

#include "urdos/bertlv.h"
#include "urdos/crypto.h"
#include "urdos/wipe.h"

/* TS 31.102 v19.5 clause 4.2.81: the MBMS User Key tags. */
#define TAG_MUK_ID 0xA0u
#define TAG_IDR 0x80u
#define TAG_IDI 0x82u
#define TAG_TS 0x81u
#define UNUSED 0xFFu
#define RECORD_MAX 255u
/* Clause 4.2.80: Key Domain ID (3), the number of MSK IDs (1), then MSK ID and TS pairs of 4 octets each, n >= 2. */
#define MSK_AT_COUNT 3u
#define MSK_AT_PAIRS 4u
#define MSK_RECORD_MIN 20u
/* TS 33.246 v19.0.0 clause 6.3.2.1: "byte 0 and 1 containing the Key Group part, and byte 2 and 3 containing the Key Number part". */
#define KEY_GROUP(id) ((uint16_t)((id) >> 16))
#define KEY_NUMBER(id) ((uint16_t)((id) & 0xFFFFu))

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

bool urdos_mbms_counter_after(uint32_t now, uint32_t before)
{
    uint32_t ahead = now - before;

    return ahead != 0u && ahead < 0x80000000u;
}

/* A linear fixed EF of records the card reads whole: its record length and count. */
static bool records(const urdos_fs *fs, urdos_node ef, uint8_t *length, uint8_t *count)
{
    urdos_file_info info;

    if (ef == URDOS_NODE_NONE || !urdos_fs_info(fs, ef, &info) || info.kind != URDOS_FILE_EF_LINEAR_FIXED || info.record_length == 0u ||
        info.record_length > RECORD_MAX || info.record_count == 0u) {
        return false;
    }
    *length = (uint8_t)info.record_length;
    *count = info.record_count;
    return true;
}

/* ---- EF MUK (clause 4.2.81) ---- */

typedef struct {
    const uint8_t *idr;
    size_t idr_len;
    const uint8_t *idi;
    size_t idi_len;
    size_t ts_at;  /* where the Time Stamp Counter's value is in the record */
} muk_record;

/* One TLV of `tag` at *at within `len`: its value; *at past it. */
static bool tlv(const uint8_t *data, size_t len, size_t *at, uint8_t tag, const uint8_t **value, size_t *value_len)
{
    uint32_t l = 0u;
    size_t head;

    if (*at + 2u > len || data[*at] != tag) {
        return false;
    }
    head = urdos_bertlv_length_parse(&data[*at + 1u], len - *at - 1u, &l);
    if (head == 0u || (size_t)l > len - *at - 1u - head) {
        return false;
    }
    *value = &data[*at + 1u + head];
    *value_len = l;
    *at += 1u + head + l;
    return true;
}

/* The MUK ID TLV's value: '80' Idr, then '82' Idi, nothing else; each of one octet at least. */
static bool muk_id_parse(const uint8_t *value, size_t len, muk_record *rec)
{
    size_t at = 0u;

    return tlv(value, len, &at, TAG_IDR, &rec->idr, &rec->idr_len) && tlv(value, len, &at, TAG_IDI, &rec->idi, &rec->idi_len) && at == len &&
           rec->idr_len != 0u && rec->idi_len != 0u;
}

/* A record that holds a MUK ID: 'A0' with Idr and Idi, then '81' with a counter of four octets. */
static bool muk_record_parse(const uint8_t *record, size_t len, muk_record *rec)
{
    const uint8_t *id;
    const uint8_t *ts;
    size_t id_len;
    size_t ts_len;
    size_t at = 0u;

    if (!tlv(record, len, &at, TAG_MUK_ID, &id, &id_len) || !muk_id_parse(id, id_len, rec) || !tlv(record, len, &at, TAG_TS, &ts, &ts_len) ||
        ts_len != URDOS_MBMS_TS_LEN) {
        return false;
    }
    rec->ts_at = (size_t)(ts - record);
    return true;
}

static size_t put_tlv(uint8_t *out, size_t at, uint8_t tag, const uint8_t *value, size_t len)
{
    out[at++] = tag;
    at += urdos_bertlv_length_put((uint32_t)len, &out[at]);
    memcpy(&out[at], value, len);
    return at + len;
}

/* The record "A0 (80 Idr 82 Idi) 81 04 counter", the rest 'FF' ("Unused bytes shall be set to 'FF'"); false when it does not fit. */
static bool muk_record_build(uint8_t *record, size_t length, const uint8_t *idr, size_t idr_len, const uint8_t *idi, size_t idi_len, uint32_t ts)
{
    size_t inner = 1u + urdos_bertlv_length_octets((uint32_t)idr_len) + idr_len + 1u + urdos_bertlv_length_octets((uint32_t)idi_len) + idi_len;
    size_t need = 1u + urdos_bertlv_length_octets((uint32_t)inner) + inner + 2u + URDOS_MBMS_TS_LEN;
    uint8_t counter[URDOS_MBMS_TS_LEN];
    size_t at = 0u;

    if (need > length) {
        return false;
    }
    memset(record, UNUSED, length);
    record[at++] = TAG_MUK_ID;
    at += urdos_bertlv_length_put((uint32_t)inner, &record[at]);
    at = put_tlv(record, at, TAG_IDR, idr, idr_len);
    at = put_tlv(record, at, TAG_IDI, idi, idi_len);
    put32(counter, ts);
    (void)put_tlv(record, at, TAG_TS, counter, sizeof(counter));
    return true;
}

static bool digest(const uint8_t *in, size_t len, uint8_t out[URDOS_SHA256_LEN])
{
    return urdos_sha256(in, len, out);
}

/* The record of EF MUK whose Idi is `idi` (0 for none), with its content; the first empty one into *empty. */
static bool muk_find(const urdos_mbms_files *f, const uint8_t *idi, size_t idi_len, uint8_t *found, uint8_t *empty, uint8_t record[RECORD_MAX],
                     uint8_t *length)
{
    uint8_t count;
    uint8_t n;
    uint8_t scratch[RECORD_MAX];

    *found = 0u;
    *empty = 0u;
    if (!records(f->fs, f->muk, length, &count)) {
        return false;
    }
    for (n = 1u; n <= count; n++) {
        muk_record rec;

        if (!urdos_fs_read_record(f->fs, f->muk, n, scratch)) {
            return false;
        }
        if (muk_record_parse(scratch, *length, &rec)) {
            if (*found == 0u && rec.idi_len == idi_len && memcmp(rec.idi, idi, idi_len) == 0) {
                *found = n;
                memcpy(record, scratch, *length);
            }
        } else if (scratch[0] == UNUSED && *empty == 0u) {
            *empty = n;
        }
    }
    return true;
}

/* The MUK object of a record, read whole; created empty when `make`. URDOS_OBJECT_NONE when there is none (or no room). */
static urdos_object muk_object(const urdos_mbms_files *f, uint8_t number, bool make, uint8_t body[URDOS_MBMS_MUK_SIZE], urdos_fs_error *made)
{
    urdos_object object = urdos_fs_object_find_variant(f->fs, URDOS_OBJECT_MBMS_MUK, f->adf, number);
    urdos_object_info info;

    *made = URDOS_FS_OK;
    if (object != URDOS_OBJECT_NONE) {
        if (!urdos_fs_object_read(f->fs, object, body, URDOS_MBMS_MUK_SIZE)) {
            *made = URDOS_FS_ERR_STORAGE;
            return URDOS_OBJECT_NONE;
        }
        return object;
    }
    memset(body, 0, URDOS_MBMS_MUK_SIZE);
    if (!make) {
        return URDOS_OBJECT_NONE;
    }
    memset(&info, 0, sizeof(info));
    info.kind = URDOS_OBJECT_MBMS_MUK;
    info.owner = f->adf;
    info.variant = number;
    info.size = URDOS_MBMS_MUK_SIZE;
    *made = urdos_fs_object_create(f->fs, &info, body);
    return (*made == URDOS_FS_OK) ? urdos_fs_object_find_variant(f->fs, URDOS_OBJECT_MBMS_MUK, f->adf, number) : URDOS_OBJECT_NONE;
}

/* ---- the MSK objects ---- */

/* The object of an MSK by Key Domain ID and MSK ID, read whole; URDOS_OBJECT_NONE when none is kept. *free_slot: the first unused slot. */
static urdos_object msk_find(const urdos_mbms_files *f, const uint8_t domain[3], uint32_t id, uint8_t body[URDOS_MBMS_MSK_SIZE], int *free_slot)
{
    uint8_t slot;

    *free_slot = -1;
    for (slot = 0u; slot < URDOS_MBMS_MSK_SLOTS; slot++) {
        urdos_object object = urdos_fs_object_find_variant(f->fs, URDOS_OBJECT_MBMS_MSK, f->adf, slot);

        if (object == URDOS_OBJECT_NONE) {
            if (*free_slot < 0) {
                *free_slot = (int)slot;
            }
            continue;
        }
        if (urdos_fs_object_read(f->fs, object, body, URDOS_MBMS_MSK_SIZE) && (body[URDOS_MBMS_MSK_AT_FLAGS] & URDOS_MBMS_MSK_VALID) != 0u &&
            memcmp(&body[URDOS_MBMS_MSK_AT_DOMAIN], domain, 3u) == 0 && get32(&body[URDOS_MBMS_MSK_AT_ID]) == id) {
            return object;
        }
    }
    urdos_wipe(body, URDOS_MBMS_MSK_SIZE);
    return URDOS_OBJECT_NONE;
}

/* Every MSK object of a Key Domain ID and Key Group part, deleted (wiped where it lies, urdos_fs_object_delete). */
static bool msk_forget_group(const urdos_mbms_files *f, const uint8_t domain[3], uint16_t group)
{
    uint8_t body[URDOS_MBMS_MSK_SIZE];
    uint8_t slot;
    bool ok = true;

    for (slot = 0u; ok && slot < URDOS_MBMS_MSK_SLOTS; slot++) {
        urdos_object object = urdos_fs_object_find_variant(f->fs, URDOS_OBJECT_MBMS_MSK, f->adf, slot);

        if (object == URDOS_OBJECT_NONE) {
            continue;
        }
        ok = urdos_fs_object_read(f->fs, object, body, URDOS_MBMS_MSK_SIZE);
        if (ok && memcmp(&body[URDOS_MBMS_MSK_AT_DOMAIN], domain, 3u) == 0 && KEY_GROUP(get32(&body[URDOS_MBMS_MSK_AT_ID])) == group) {
            ok = urdos_fs_object_delete(f->fs, object) == URDOS_FS_OK;
        }
    }
    urdos_wipe(body, sizeof(body));
    return ok;
}

/* ---- EF MSK (clause 4.2.80) ---- */

/* A record that holds MSK IDs: one or two ("'00', '01', '02'"; '00' holds none). */
static bool msk_in_use(const uint8_t *record)
{
    return record[MSK_AT_COUNT] == 1u || record[MSK_AT_COUNT] == 2u;
}

/* The record of a Key Domain ID and Key Group part (0 for none), with its content; the first that holds none into *empty. */
static bool msk_record_find(const urdos_mbms_files *f, const uint8_t domain[3], uint16_t group, uint8_t *found, uint8_t *empty,
                            uint8_t record[RECORD_MAX], uint8_t *length)
{
    uint8_t scratch[RECORD_MAX];
    uint8_t count;
    uint8_t n;

    *found = 0u;
    *empty = 0u;
    if (!records(f->fs, f->msk, length, &count) || *length < MSK_RECORD_MIN) {
        return false;
    }
    for (n = 1u; n <= count; n++) {
        if (!urdos_fs_read_record(f->fs, f->msk, n, scratch)) {
            return false;
        }
        if (msk_in_use(scratch)) {
            if (*found == 0u && memcmp(scratch, domain, 3u) == 0 && KEY_GROUP(get32(&scratch[MSK_AT_PAIRS])) == group) {
                *found = n;
                memcpy(record, scratch, *length);
            }
        } else if (*empty == 0u) {
            *empty = n;
        }
    }
    return true;
}

/* ---- MSK Update Mode (clause 7.1.1.6) ---- */

/* The keys of the message under a MUK and its MAC. */
static urdos_mbms_result validate(const urdos_mikey_message *msg, bool supported, const uint8_t *muk, urdos_mikey_keys *keys)
{
    if (!supported || !urdos_mikey_keys_derive(muk, URDOS_GBA_NAF_KEY_LEN, msg->csb_id, msg->rand, msg->rand_len, keys)) {
        urdos_mikey_keys_wipe(keys);
        return URDOS_MBMS_BAD_MAC;
    }
    if (!urdos_mikey_mac_ok(msg, keys)) {
        urdos_mikey_keys_wipe(keys);
        return URDOS_MBMS_BAD_MAC;
    }
    return URDOS_MBMS_OK;
}

/*
 * After a successful validation, the MSK and EF MSK (clause 7.1.1.6, TS 33.246 v19.0.0 clause 6.5.3). `key` NULL when
 * the message carries no key: the Key Validity data alone, of an MSK kept (a Key data sub-payload with no key), or
 * nothing at all. A BM-SC solicited pull (Key Number 0) touches neither: "EFMSK is not updated".
 */
static urdos_mbms_result take_msk(const urdos_mbms_files *f, const urdos_mikey_message *msg, const urdos_mikey_key_data *key, uint8_t count)
{
    uint8_t record[RECORD_MAX];
    uint8_t body[URDOS_MBMS_MSK_SIZE];
    uint8_t length = 0u;
    uint8_t found = 0u;
    uint8_t empty = 0u;
    uint32_t id = msg->msk_id;
    urdos_object object;
    int free_slot = -1;
    bool keyed = count == 1u && key->key_len != 0u;
    urdos_mbms_result result = URDOS_MBMS_OK;

    if (KEY_NUMBER(id) == 0u || count == 0u) {
        return URDOS_MBMS_OK;
    }
    /* "The Key Validity Data subfield is present in the KEMAC payload when MSK is transported" (6.4.5.1). */
    if (key->kv != URDOS_MIKEY_KV_INTERVAL) {
        return URDOS_MBMS_MALFORMED;
    }
    object = msk_find(f, msg->key_domain, id, body, &free_slot);
    /* Key Validity data alone is "updated for the specified MSK" (6.5.3): one the card keeps. */
    if (!keyed && object == URDOS_OBJECT_NONE) {
        return URDOS_MBMS_NOT_FOUND;
    }
    if (!msk_record_find(f, msg->key_domain, KEY_GROUP(id), &found, &empty, record, &length)) {
        urdos_wipe(body, sizeof(body));
        return URDOS_MBMS_STORAGE;
    }
    /* "In case there is no empty record available in EFMSK the USIM abandons the function and ... '9866'". */
    if (found == 0u && empty == 0u) {
        urdos_wipe(body, sizeof(body));
        return URDOS_MBMS_NO_ROOM_MSK;
    }
    /* A new MSK ID beside two: "keep the newer and delete the older of these two MSKs" (6.5.3), the older first, so that
     * its room serves the new one. */
    if (found != 0u && record[MSK_AT_COUNT] == 2u && id != get32(&record[MSK_AT_PAIRS]) && id != get32(&record[MSK_AT_PAIRS + 8u])) {
        uint8_t gone[URDOS_MBMS_MSK_SIZE];
        int ignored;
        urdos_object old = msk_find(f, msg->key_domain, get32(&record[MSK_AT_PAIRS + 8u]), gone, &ignored);

        urdos_wipe(gone, sizeof(gone));
        if (old != URDOS_OBJECT_NONE) {
            if (urdos_fs_object_delete(f->fs, old) != URDOS_FS_OK) {
                return URDOS_MBMS_STORAGE;
            }
            if (object == URDOS_OBJECT_NONE) {
                (void)msk_find(f, msg->key_domain, id, gone, &free_slot);
                urdos_wipe(gone, sizeof(gone));
            }
        }
    }
    if (object == URDOS_OBJECT_NONE && free_slot < 0) {
        return URDOS_MBMS_NO_ROOM_MSK;
    }
    /* The MSK: "the received MSK shall replace the stored MSK and update the Key validity data" (6.5.3). */
    if (object == URDOS_OBJECT_NONE) {
        urdos_object_info info;

        memset(body, 0, sizeof(body));
        memset(&info, 0, sizeof(info));
        info.kind = URDOS_OBJECT_MBMS_MSK;
        info.owner = f->adf;
        info.variant = (uint8_t)free_slot;
        info.size = URDOS_MBMS_MSK_SIZE;
        switch (urdos_fs_object_create(f->fs, &info, body)) {
        case URDOS_FS_OK:
            object = urdos_fs_object_find_variant(f->fs, URDOS_OBJECT_MBMS_MSK, f->adf, (uint8_t)free_slot);
            break;
        case URDOS_FS_ERR_FULL:
            return URDOS_MBMS_NO_ROOM_MSK;
        default:
            return URDOS_MBMS_STORAGE;
        }
    }
    body[URDOS_MBMS_MSK_AT_FLAGS] = URDOS_MBMS_MSK_VALID;
    memcpy(&body[URDOS_MBMS_MSK_AT_DOMAIN], msg->key_domain, 3u);
    put32(&body[URDOS_MBMS_MSK_AT_ID], id);
    if (keyed) {
        memset(&body[URDOS_MBMS_MSK_AT_KEY], 0, URDOS_MIKEY_KEY_MAX + 1u + URDOS_MIKEY_RAND_MAX);
        body[URDOS_MBMS_MSK_AT_KEY_LEN] = key->key_len;
        memcpy(&body[URDOS_MBMS_MSK_AT_KEY], key->key, key->key_len);
        /* "MSK, MIKEY-RAND, SEQl and SEQu were transferred to the MGV-S with the execution of the MSK update procedures" (6.5.4). */
        body[URDOS_MBMS_MSK_AT_RAND_LEN] = msg->rand_len;
        memcpy(&body[URDOS_MBMS_MSK_AT_RAND], msg->rand, msg->rand_len);
    }
    /* "The lower limit of the interval defines the original value of SEQl ... the upper limit ... the SEQu" (6.4.5.1). */
    put32(&body[URDOS_MBMS_MSK_AT_SEQL], key->valid_from);
    put32(&body[URDOS_MBMS_MSK_AT_SEQU], key->valid_to);
    if (object == URDOS_OBJECT_NONE || !urdos_fs_object_write(f->fs, object, 0u, body, URDOS_MBMS_MSK_SIZE)) {
        urdos_wipe(body, sizeof(body));
        return URDOS_MBMS_STORAGE;
    }
    urdos_wipe(body, sizeof(body));
    if (found != 0u) {
        uint32_t first = get32(&record[MSK_AT_PAIRS]);
        uint32_t first_ts = get32(&record[MSK_AT_PAIRS + 4u]);
        bool two = record[MSK_AT_COUNT] == 2u;
        uint32_t second = get32(&record[MSK_AT_PAIRS + 8u]);
        uint32_t second_ts = get32(&record[MSK_AT_PAIRS + 12u]);

        if (id == first) {
            /* The same MSK ID as the 1st: it stays the 1st, "the TS associated to this stored MSK is stored as the 1st TS". */
        } else if (two && id == second) {
            /* The 2nd made the newer: its TS goes with it, the older (the 1st) becomes the 2nd. */
            put32(&record[MSK_AT_PAIRS], id);
            put32(&record[MSK_AT_PAIRS + 4u], second_ts);
            put32(&record[MSK_AT_PAIRS + 8u], first);
            put32(&record[MSK_AT_PAIRS + 12u], first_ts);
        } else {
            /* A new MSK ID (the older of two already deleted above); the 1st becomes the 2nd. */
            put32(&record[MSK_AT_PAIRS + 8u], first);
            put32(&record[MSK_AT_PAIRS + 12u], first_ts);
            put32(&record[MSK_AT_PAIRS], id);
            put32(&record[MSK_AT_PAIRS + 4u], 0u);
            record[MSK_AT_COUNT] = 2u;
        }
    } else {
        /* "The received MSK ID is stored as the 1st MSK ID and the associated TS is reset. The 2nd MSK ID and the
         * associated TS are set to 'FF FF'. The number ... shall be set to '01'." The rest 'FF' ("Any unused bytes"). */
        memset(record, UNUSED, sizeof(record));
        memcpy(record, msg->key_domain, 3u);
        record[MSK_AT_COUNT] = 1u;
        put32(&record[MSK_AT_PAIRS], id);
        put32(&record[MSK_AT_PAIRS + 4u], 0u);
        found = empty;
    }
    if (!urdos_fs_write_record(f->fs, f->msk, found, record)) {
        result = URDOS_MBMS_STORAGE;
    }
    return result;
}

urdos_mbms_result urdos_mbms_msk_update(const urdos_mbms_files *f, const uint8_t *octets, size_t len, uint8_t *out, size_t cap, size_t *out_len)
{
    urdos_mikey_message msg;
    urdos_mikey_parse_result parsed;
    urdos_mikey_keys keys;
    urdos_mikey_key_data key;
    uint8_t ks_int[URDOS_GBA_NAF_KEY_LEN];
    uint8_t b_tid[255];
    uint8_t record[RECORD_MAX];
    uint8_t body[URDOS_MBMS_MUK_SIZE];
    uint8_t h_idr[URDOS_SHA256_LEN];
    uint8_t h_bound[URDOS_SHA256_LEN];
    uint8_t length = 0u;
    uint8_t found = 0u;
    uint8_t empty = 0u;
    uint8_t count = 0u;
    size_t b_tid_len = 0u;
    urdos_gba_result gba;
    urdos_object object;
    urdos_fs_error made;
    muk_record rec;
    urdos_mbms_result result;
    bool mine;

    *out_len = 0u;
    parsed = urdos_mikey_parse(octets, len, &msg);
    if (parsed == URDOS_MIKEY_MALFORMED || !urdos_mikey_shape(&msg, URDOS_MIKEY_SHAPE_MSK) ||
        /* "The Key Group part value zero (0x0) is not allowed as it is reserved for future use" (6.3.2.1). */
        KEY_GROUP(msg.msk_id) == 0u) {
        return URDOS_MBMS_MALFORMED;
    }
    /* "the USIM uses the MUK ID to identify the Ks_int_NAF": IDi the NAF-ID, IDr the B-TID (6.1, 6.4.5.1). */
    gba = urdos_gba_mbms_key(f->fs, f->adf, f->gbanl, msg.idi, msg.idi_len, ks_int, b_tid, &b_tid_len);
    if (gba == URDOS_GBA_STORAGE || !muk_find(f, msg.idi, msg.idi_len, &found, &empty, record, &length) || !digest(msg.idr, msg.idr_len, h_idr) ||
        !digest(msg.idi, msg.idi_len, h_bound)) {
        urdos_wipe(ks_int, sizeof(ks_int));
        return URDOS_MBMS_STORAGE;
    }
    object = (found != 0u) ? muk_object(f, found, false, body, &made) : URDOS_OBJECT_NONE;
    if (found != 0u && object == URDOS_OBJECT_NONE && made != URDOS_FS_OK) {
        urdos_wipe(ks_int, sizeof(ks_int));
        return URDOS_MBMS_STORAGE;
    }
    /* The MUKs the object keeps are this Idi's only when it was made for it (a record the administrator rewrote is a new one). */
    mine = object != URDOS_OBJECT_NONE && (body[URDOS_MBMS_MUK_AT_FLAGS] & URDOS_MBMS_MUK_GENERATED) != 0u &&
           memcmp(&body[URDOS_MBMS_MUK_AT_IDI], h_bound, sizeof(h_bound)) == 0;
    if (!mine) {
        memset(body, 0, sizeof(body));
    }
    if (gba == URDOS_GBA_OK) {
        uint8_t h_b[URDOS_SHA256_LEN];
        bool fresh;

        /* "check if a new NAF derivation procedure involving the received Idi ... has been performed or if it is the first
         * time that this Idi is used": the Ks_int_NAF and B-TID GBA_U keeps for it against the last generated MUK. */
        if (!digest(b_tid, b_tid_len, h_b)) {
            urdos_wipe(ks_int, sizeof(ks_int));
            return URDOS_MBMS_STORAGE;
        }
        fresh = !mine || !urdos_same_octets(&body[URDOS_MBMS_MUK_AT_GEN_KEY], ks_int, URDOS_GBA_NAF_KEY_LEN) ||
                memcmp(&body[URDOS_MBMS_MUK_AT_GEN_IDR], h_b, sizeof(h_b)) != 0;
        if (fresh) {
            uint8_t number = found;

            /* "If a record with the received Idi ... is already present, then the MUK ID is stored in the corresponding field
             * of this record, and the associated Time Stamp Counter (TS) field is reset"; else "an empty record"; else '9867'. */
            if (number == 0u) {
                number = empty;
            }
            if (number == 0u || !muk_record_build(record, length, b_tid, b_tid_len, msg.idi, msg.idi_len, 0u)) {
                urdos_wipe(ks_int, sizeof(ks_int));
                urdos_wipe(body, sizeof(body));
                return URDOS_MBMS_NO_ROOM_MUK;
            }
            if (object == URDOS_OBJECT_NONE) {
                /* A record the card takes for a new Idi starts with no MUK of its own (a left-over object of an old one goes). */
                urdos_object stale = urdos_fs_object_find_variant(f->fs, URDOS_OBJECT_MBMS_MUK, f->adf, number);

                if (stale != URDOS_OBJECT_NONE && urdos_fs_object_delete(f->fs, stale) != URDOS_FS_OK) {
                    urdos_wipe(ks_int, sizeof(ks_int));
                    return URDOS_MBMS_STORAGE;
                }
                object = muk_object(f, number, true, body, &made);
                if (object == URDOS_OBJECT_NONE) {
                    urdos_wipe(ks_int, sizeof(ks_int));
                    return (made == URDOS_FS_ERR_FULL) ? URDOS_MBMS_NO_ROOM_MUK : URDOS_MBMS_STORAGE;
                }
            }
            body[URDOS_MBMS_MUK_AT_FLAGS] |= URDOS_MBMS_MUK_GENERATED;
            memcpy(&body[URDOS_MBMS_MUK_AT_GEN_KEY], ks_int, URDOS_GBA_NAF_KEY_LEN);
            memcpy(&body[URDOS_MBMS_MUK_AT_GEN_IDR], h_b, sizeof(h_b));
            memcpy(&body[URDOS_MBMS_MUK_AT_IDI], h_bound, sizeof(h_bound));
            if (!urdos_fs_object_write(f->fs, object, 0u, body, URDOS_MBMS_MUK_SIZE) || !urdos_fs_write_record(f->fs, f->muk, number, record)) {
                urdos_wipe(ks_int, sizeof(ks_int));
                urdos_wipe(body, sizeof(body));
                return URDOS_MBMS_STORAGE;
            }
            found = number;
        }
    } else if (!mine) {
        /* "If this check cannot be performed because the corresponding Ks_int_NAF key was overwritten ... '6985'". */
        urdos_wipe(body, sizeof(body));
        return URDOS_MBMS_CONDITIONS;
    }
    urdos_wipe(ks_int, sizeof(ks_int));
    if (!muk_record_parse(record, length, &rec)) {
        urdos_wipe(body, sizeof(body));
        return URDOS_MBMS_STORAGE;
    }
    if (memcmp(&body[URDOS_MBMS_MUK_AT_GEN_IDR], h_idr, sizeof(h_idr)) != 0) {
        /* "If the received MUK ID does not correspond to the last generated MUK": the last successfully used one is checked
         * and answered '9865' ("Key Freshness Failure") without a verification message; any other is '6A88'. */
        if ((body[URDOS_MBMS_MUK_AT_FLAGS] & URDOS_MBMS_MUK_USED) == 0u || memcmp(&body[URDOS_MBMS_MUK_AT_USED_IDR], h_idr, sizeof(h_idr)) != 0) {
            urdos_wipe(body, sizeof(body));
            return URDOS_MBMS_NOT_FOUND;
        }
        result = validate(&msg, parsed == URDOS_MIKEY_OK, &body[URDOS_MBMS_MUK_AT_USED_KEY], &keys);
        urdos_wipe(body, sizeof(body));
        urdos_mikey_keys_wipe(&keys);
        return (result == URDOS_MBMS_OK) ? URDOS_MBMS_FRESHNESS : result;
    }
    /* "the USIM uses the MUK value for MSK validation and derivation functions": '9862' when the validation fails. */
    result = validate(&msg, parsed == URDOS_MIKEY_OK, &body[URDOS_MBMS_MUK_AT_GEN_KEY], &keys);
    if (result != URDOS_MBMS_OK) {
        urdos_wipe(body, sizeof(body));
        return result;
    }
    /* Replay (TS 33.246 v19.0.0 clauses 6.4.3, 6.4.4: the MGV-F checks "the integrity and freshness of the MIKEY message"):
     * a counter not after the one EF MUK keeps for the MUK is a key freshness failure. */
    if (!urdos_mbms_counter_after(msg.ts, get32(&record[rec.ts_at]))) {
        urdos_wipe(body, sizeof(body));
        urdos_mikey_keys_wipe(&keys);
        return URDOS_MBMS_FRESHNESS;
    }
    if (!urdos_mikey_key_data_take(&msg, &keys, &key, &count)) {
        urdos_wipe(body, sizeof(body));
        urdos_mikey_keys_wipe(&keys);
        return URDOS_MBMS_MALFORMED;
    }
    result = take_msk(f, &msg, &key, count);
    urdos_wipe(&key, sizeof(key));
    if (result == URDOS_MBMS_OK) {
        /* "Then, the USIM stores the Time Stamp field ... under EFMUK", and "stores internally the last successfully used MUK". */
        put32(&record[rec.ts_at], msg.ts);
        body[URDOS_MBMS_MUK_AT_FLAGS] |= URDOS_MBMS_MUK_USED;
        memcpy(&body[URDOS_MBMS_MUK_AT_USED_KEY], &body[URDOS_MBMS_MUK_AT_GEN_KEY], URDOS_GBA_NAF_KEY_LEN);
        memcpy(&body[URDOS_MBMS_MUK_AT_USED_IDR], h_idr, sizeof(h_idr));
        object = urdos_fs_object_find_variant(f->fs, URDOS_OBJECT_MBMS_MUK, f->adf, found);
        if (object == URDOS_OBJECT_NONE || !urdos_fs_write_record(f->fs, f->muk, found, record) ||
            !urdos_fs_object_write(f->fs, object, 0u, body, URDOS_MBMS_MUK_SIZE)) {
            result = URDOS_MBMS_STORAGE;
        }
    }
    /* "if the V-bit in the HDR field of the received MIKEY message is set then the USIM shall produce a MSK Verification
     * Message" with "the same MUK ID and TS, which were received" (Annex D.1). */
    if (result == URDOS_MBMS_OK && msg.v && !urdos_mikey_verification(&msg, &keys, out, cap, out_len)) {
        result = URDOS_MBMS_STORAGE;
    }
    urdos_wipe(body, sizeof(body));
    urdos_mikey_keys_wipe(&keys);
    return result;
}

/* ---- MTK Generation Mode (clause 7.1.1.8) ---- */

urdos_mbms_result urdos_mbms_mtk_generate(const urdos_mbms_files *f, const uint8_t *octets, size_t len, uint8_t *out, size_t cap, size_t *out_len)
{
    urdos_mikey_message msg;
    urdos_mikey_parse_result parsed;
    urdos_mikey_keys keys;
    urdos_mikey_key_data key;
    uint8_t body[URDOS_MBMS_MSK_SIZE];
    uint8_t record[RECORD_MAX];
    uint8_t length = 0u;
    uint8_t found = 0u;
    uint8_t empty = 0u;
    uint8_t count = 0u;
    size_t pair;
    uint32_t seql;
    uint32_t sequ;
    int free_slot;
    urdos_object object;
    bool ok;

    *out_len = 0u;
    parsed = urdos_mikey_parse(octets, len, &msg);
    if (parsed == URDOS_MIKEY_MALFORMED || !urdos_mikey_shape(&msg, URDOS_MIKEY_SHAPE_MTK)) {
        return URDOS_MBMS_MALFORMED;
    }
    /* "the USIM retrieves the MSK with the Key Domain ID and the MSK ID given by the Extension payload": the MSK kept and
     * its pair in EF MSK, whose TS goes with it; "If the needed MSK does not exist ... '6A88'". */
    object = msk_find(f, msg.key_domain, msg.msk_id, body, &free_slot);
    if (object == URDOS_OBJECT_NONE) {
        return URDOS_MBMS_NOT_FOUND;
    }
    if (!msk_record_find(f, msg.key_domain, KEY_GROUP(msg.msk_id), &found, &empty, record, &length)) {
        urdos_wipe(body, sizeof(body));
        return URDOS_MBMS_STORAGE;
    }
    pair = 0u;
    if (found != 0u && get32(&record[MSK_AT_PAIRS]) == msg.msk_id) {
        pair = MSK_AT_PAIRS;
    } else if (found != 0u && record[MSK_AT_COUNT] == 2u && get32(&record[MSK_AT_PAIRS + 8u]) == msg.msk_id) {
        pair = MSK_AT_PAIRS + 8u;
    }
    if (pair == 0u) {
        urdos_wipe(body, sizeof(body));
        return URDOS_MBMS_NOT_FOUND;
    }
    seql = get32(&body[URDOS_MBMS_MSK_AT_SEQL]);
    sequ = get32(&body[URDOS_MBMS_MSK_AT_SEQU]);
    /* "If the key validity data of the MSK indicates an invalidated MSK (i.e. SEQl is greater than SEQu) ... '6985'". */
    if (seql > sequ) {
        urdos_wipe(body, sizeof(body));
        return URDOS_MBMS_CONDITIONS;
    }
    /* "If SEQp is equal to or lower than SEQl or SEQp is greater than SEQu, then the MGV-F shall indicate a failure"
     * (TS 33.246 v19.0.0 clause 6.5.4): "a SEQp freshness failure ... '9865'". */
    if ((uint32_t)msg.mtk_id <= seql || (uint32_t)msg.mtk_id > sequ) {
        urdos_wipe(body, sizeof(body));
        return URDOS_MBMS_FRESHNESS;
    }
    /* "The random value to use as input to the PRF function ... is the MIKEY-RAND stored together with the MSK." */
    ok = parsed == URDOS_MIKEY_OK && body[URDOS_MBMS_MSK_AT_KEY_LEN] != 0u &&
         urdos_mikey_keys_derive(&body[URDOS_MBMS_MSK_AT_KEY], body[URDOS_MBMS_MSK_AT_KEY_LEN], msg.csb_id, &body[URDOS_MBMS_MSK_AT_RAND],
                                 body[URDOS_MBMS_MSK_AT_RAND_LEN], &keys);
    if (!ok || !urdos_mikey_mac_ok(&msg, &keys)) {
        urdos_wipe(body, sizeof(body));
        urdos_mikey_keys_wipe(&keys);
        return URDOS_MBMS_BAD_MAC;
    }
    /* The counter against the TS EF MSK keeps for the MSK (6.4.3, 6.4.4), as in MSK Update Mode. */
    if (!urdos_mbms_counter_after(msg.ts, get32(&record[pair + 4u]))) {
        urdos_wipe(body, sizeof(body));
        urdos_mikey_keys_wipe(&keys);
        return URDOS_MBMS_FRESHNESS;
    }
    ok = urdos_mikey_key_data_take(&msg, &keys, &key, &count);
    urdos_mikey_keys_wipe(&keys);
    /* One MTK: TGK with no salt for download, TEK+SALT with a 112-bit salt for streaming, KV NULL (6.4.5.3). */
    if (!ok || count != 1u || key.key_len == 0u || key.kv != URDOS_MIKEY_KV_NULL ||
        (key.type != URDOS_MIKEY_TGK && key.type != URDOS_MIKEY_TEK_SALT) || (size_t)key.key_len + key.salt_len > cap) {
        urdos_wipe(&key, sizeof(key));
        urdos_wipe(body, sizeof(body));
        return URDOS_MBMS_MALFORMED;
    }
    /* "the USIM stores the Time Stamp field ... as the Time Stamp Counter (TS) associated with the involved MSK under EFMSK"
     * and "stores MTK ID ... as the SEQl associated with MSK"; both before the MTK leaves (one transaction, the command's). */
    put32(&record[pair + 4u], msg.ts);
    put32(&body[URDOS_MBMS_MSK_AT_SEQL], msg.mtk_id);
    if (!urdos_fs_write_record(f->fs, f->msk, found, record) || !urdos_fs_object_write(f->fs, object, 0u, body, URDOS_MBMS_MSK_SIZE)) {
        urdos_wipe(&key, sizeof(key));
        urdos_wipe(body, sizeof(body));
        return URDOS_MBMS_STORAGE;
    }
    urdos_wipe(body, sizeof(body));
    /* "Then, the USIM returns MTK and Salt key (if Salt key is available)." */
    memcpy(out, key.key, key.key_len);
    memcpy(&out[key.key_len], key.salt, key.salt_len);
    *out_len = (size_t)key.key_len + key.salt_len;
    urdos_wipe(&key, sizeof(key));
    return URDOS_MBMS_OK;
}

/* ---- MSK Deletion Mode (clause 7.1.1.9) ---- */

urdos_mbms_result urdos_mbms_msk_delete(const urdos_mbms_files *f, const uint8_t *data, size_t len)
{
    uint8_t record[RECORD_MAX];
    uint8_t length = 0u;
    uint8_t found = 0u;
    uint8_t empty = 0u;
    uint16_t group;

    /* "Only the Key Domain ID (coded on 3 bytes ...) concatenated with the Key Group part of the MSK ID (coded on two bytes
     * ... where the last transmitted byte represents the least significant byte" (clause 7.1.2.5). */
    if (len != 5u) {
        return URDOS_MBMS_MALFORMED;
    }
    group = (uint16_t)(((unsigned)data[3] << 8) | data[4]);
    if (!msk_record_find(f, data, group, &found, &empty, record, &length)) {
        return URDOS_MBMS_STORAGE;
    }
    if (found == 0u) {
        return URDOS_MBMS_NOT_FOUND;
    }
    /* "the USIM shall delete all corresponding MSKs and set to 'FF' the bytes of this record". */
    memset(record, UNUSED, sizeof(record));
    if (!msk_forget_group(f, data, group) || !urdos_fs_write_record(f->fs, f->msk, found, record)) {
        return URDOS_MBMS_STORAGE;
    }
    return URDOS_MBMS_OK;
}

/* ---- MUK Deletion Mode (clause 7.1.1.10) ---- */

urdos_mbms_result urdos_mbms_muk_delete(const urdos_mbms_files *f, const uint8_t *data, size_t len)
{
    const uint8_t *value;
    size_t value_len;
    size_t at = 0u;
    muk_record want;
    uint8_t record[RECORD_MAX];
    uint8_t length;
    uint8_t count;
    uint8_t n;
    urdos_object object;

    if (!tlv(data, len, &at, TAG_MUK_ID, &value, &value_len) || at != len || !muk_id_parse(value, value_len, &want)) {
        return URDOS_MBMS_MALFORMED;
    }
    if (!records(f->fs, f->muk, &length, &count)) {
        return URDOS_MBMS_STORAGE;
    }
    /* "The USIM shall identify in EFMUK the record containing the received MUK ID." */
    for (n = 1u; n <= count; n++) {
        muk_record rec;

        if (!urdos_fs_read_record(f->fs, f->muk, n, record)) {
            return URDOS_MBMS_STORAGE;
        }
        if (muk_record_parse(record, length, &rec) && rec.idr_len == want.idr_len && rec.idi_len == want.idi_len &&
            memcmp(rec.idr, want.idr, want.idr_len) == 0 && memcmp(rec.idi, want.idi, want.idi_len) == 0) {
            break;
        }
    }
    if (n > count) {
        return URDOS_MBMS_NOT_FOUND;
    }
    /* "the USIM shall delete the corresponding MUK and set to 'FF' the bytes of this record", then the Ks_int_NAF of the
     * same NAF_ID with its record of EF GBANL, and the Ks of the same B-TID with EF GBABP. */
    object = urdos_fs_object_find_variant(f->fs, URDOS_OBJECT_MBMS_MUK, f->adf, n);
    if (object != URDOS_OBJECT_NONE && urdos_fs_object_delete(f->fs, object) != URDOS_FS_OK) {
        return URDOS_MBMS_STORAGE;
    }
    memset(record, UNUSED, sizeof(record));
    if (!urdos_fs_write_record(f->fs, f->muk, n, record) ||
        urdos_gba_mbms_forget(f->fs, f->adf, f->gbabp, f->gbanl, want.idi, want.idi_len, want.idr, want.idr_len) != URDOS_GBA_OK) {
        return URDOS_MBMS_STORAGE;
    }
    return URDOS_MBMS_OK;
}
