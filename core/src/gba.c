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
 * UrdOS: GBA_U in a network access application (urdos/gba.h). 3GPP TS 33.220 v19.1 clause 5.3.2 and Annexes B and G;
 * TS 31.102 v19.5 clauses 4.2.79, 4.2.83, 7.1.1.4 and 7.1.1.5; TS 31.103 v19 clauses 4.2.9, 4.2.10, 7.1.1.2, 7.1.1.3.
 */
#include "urdos/gba.h"

#include <string.h>

#include "urdos/crypto.h"
#include "urdos/wipe.h"

/* TS 31.102 v19.5 clause 4.2.83: the NAF Key Identifier tags of a record of EF GBANL. */
#define TAG_NAF_ID 0x80u
#define TAG_B_TID 0x81u
/* The longest record the card reads of EF GBANL: two TLVs of a value of 255 octets at most each. */
#define GBANL_RECORD_MAX 255u
#define UNUSED 0xFFu

bool urdos_gba_mac(const uint8_t ik[16], const uint8_t mac_star[URDOS_GBA_MAC_LEN], uint8_t mac[URDOS_GBA_MAC_LEN])
{
    uint8_t digest[URDOS_SHA256_LEN];
    size_t i;
    bool ok = urdos_sha256(ik, 16u, digest);

    /* "the 64 bits numbered as [0] to [63]": the first eight octets, bit 0 the most significant (TS 33.220 clause 3.4 numbering). */
    for (i = 0u; i < URDOS_GBA_MAC_LEN; i++) {
        mac[i] = (uint8_t)(mac_star[i] ^ digest[i]);
    }
    urdos_wipe(digest, sizeof(digest));
    return ok;
}

bool urdos_gba_kdf_parts(const uint8_t *key, size_t key_len, uint8_t fc, const uint8_t *const *p, const size_t *len, size_t n,
                         uint8_t out[URDOS_GBA_NAF_KEY_LEN])
{
    uint8_t s[URDOS_GBA_KDF_S_MAX];
    size_t at = 1u;
    size_t i;
    bool ok;

    /* Annex B.2.0: S = FC || P0 || L0 || ... || Pn || Ln, each Li "two octets" of the length of Pi in octets. */
    s[0] = fc;
    for (i = 0u; i < n; i++) {
        if (len[i] > 0xFFFFu || at + len[i] + 2u > sizeof(s)) {
            urdos_wipe(s, sizeof(s));
            return false;
        }
        if (len[i] != 0u) {
            memcpy(&s[at], p[i], len[i]);
        }
        at += len[i];
        s[at] = (uint8_t)(len[i] >> 8);
        s[at + 1u] = (uint8_t)len[i];
        at += 2u;
    }
    ok = urdos_hmac_sha256(key, key_len, s, at, out);
    urdos_wipe(s, sizeof(s));
    return ok;
}

bool urdos_gba_kdf(const uint8_t ks[URDOS_GBA_KS_LEN], bool internal, const uint8_t rand[URDOS_GBA_RAND_LEN], const uint8_t *impi,
                   size_t impi_len, const uint8_t *naf_id, size_t naf_id_len, uint8_t out[URDOS_GBA_NAF_KEY_LEN])
{
    /* B.3: P0 "gba-me" (0x67 0x62 0x61 0x2d 0x6d 0x65) or "gba-u" (0x67 0x62 0x61 0x2d 0x75). */
    static const uint8_t ME[] = { 0x67u, 0x62u, 0x61u, 0x2Du, 0x6Du, 0x65u };
    static const uint8_t U[] = { 0x67u, 0x62u, 0x61u, 0x2Du, 0x75u };
    /* P0, RAND, then an IMPI and a NAF_Id of 255 octets at most each (one length octet in the command). */
    const uint8_t *p[4] = { internal ? U : ME, rand, impi, naf_id };
    size_t len[4] = { internal ? sizeof(U) : sizeof(ME), URDOS_GBA_RAND_LEN, impi_len, naf_id_len };

    if (impi_len > 255u || naf_id_len > 255u) {
        return false;
    }
    return urdos_gba_kdf_parts(ks, URDOS_GBA_KS_LEN, URDOS_GBA_FC, p, len, 4u, out);
}

size_t urdos_gba_tlv_length(const uint8_t *at, size_t cap, size_t *value_len)
{
    if (cap >= 1u && at[0] < 0x80u) {
        *value_len = at[0];
        return 1u;
    }
    if (cap >= 2u && at[0] == 0x81u && at[1] >= 0x80u) {
        *value_len = at[1];
        return 2u;
    }
    return 0u;
}

/* A transparent EF that is not a link, its size. 0 when it is none. */
static uint32_t transparent_size(const urdos_fs *fs, urdos_node ef)
{
    urdos_file_info info;

    if (ef == URDOS_NODE_NONE || !urdos_fs_info(fs, ef, &info) || info.kind != URDOS_FILE_EF_TRANSPARENT) {
        return 0u;
    }
    return info.size;
}

urdos_gba_result urdos_gba_ready(urdos_fs *fs, urdos_node adf, urdos_node gbabp)
{
    urdos_object_info info;
    uint8_t empty[URDOS_GBA_OBJECT_SIZE];
    urdos_fs_error made;

    if (transparent_size(fs, gbabp) < URDOS_GBA_BP_MIN) {
        return URDOS_GBA_NO_FILES;
    }
    if (urdos_fs_object_find(fs, URDOS_OBJECT_GBA, adf) != URDOS_OBJECT_NONE) {
        return URDOS_GBA_OK;
    }
    memset(&info, 0, sizeof(info));
    info.kind = URDOS_OBJECT_GBA;
    info.owner = adf;
    info.size = URDOS_GBA_OBJECT_SIZE;
    memset(empty, 0, sizeof(empty));
    made = urdos_fs_object_create(fs, &info, empty);
    if (made == URDOS_FS_OK) {
        return URDOS_GBA_OK;
    }
    return (made == URDOS_FS_ERR_FULL) ? URDOS_GBA_NO_ROOM : URDOS_GBA_STORAGE;
}

urdos_gba_result urdos_gba_bootstrapped(urdos_fs *fs, urdos_node adf, urdos_node gbabp, const uint8_t ck[16], const uint8_t ik[16],
                                        const uint8_t rand[URDOS_GBA_RAND_LEN])
{
    urdos_object object = urdos_fs_object_find(fs, URDOS_OBJECT_GBA, adf);
    uint8_t kept[1u + URDOS_GBA_KS_LEN + URDOS_GBA_RAND_LEN];
    uint8_t bp[64];
    uint32_t size = transparent_size(fs, gbabp);
    uint32_t at;
    bool ok;

    if (object == URDOS_OBJECT_NONE || size < URDOS_GBA_BP_MIN) {
        return URDOS_GBA_NO_FILES;
    }
    kept[URDOS_GBA_AT_FLAGS] = URDOS_GBA_KS_VALID;
    memcpy(&kept[URDOS_GBA_AT_KS], ck, 16u);
    memcpy(&kept[URDOS_GBA_AT_KS + 16u], ik, 16u);
    memcpy(&kept[URDOS_GBA_AT_RAND], rand, URDOS_GBA_RAND_LEN);
    ok = urdos_fs_object_write(fs, object, 0u, kept, (uint16_t)sizeof(kept));
    urdos_wipe(kept, sizeof(kept));
    /* EF GBABP: the length of RAND (16) and RAND, the lengths of B-TID and key lifetime 0, "Unused bytes" 'FF'. */
    memset(bp, UNUSED, sizeof(bp));
    bp[0] = URDOS_GBA_RAND_LEN;
    memcpy(&bp[1], rand, URDOS_GBA_RAND_LEN);
    bp[1u + URDOS_GBA_RAND_LEN] = 0u;
    bp[2u + URDOS_GBA_RAND_LEN] = 0u;
    for (at = 0u; ok && at < size; at += (uint32_t)sizeof(bp)) {
        uint32_t n = (size - at < (uint32_t)sizeof(bp)) ? size - at : (uint32_t)sizeof(bp);

        ok = urdos_fs_write(fs, gbabp, at, bp, n);
        if (at == 0u) {
            memset(bp, UNUSED, sizeof(bp));
        }
    }
    return ok ? URDOS_GBA_OK : URDOS_GBA_STORAGE;
}

/* The B-TID of EF GBABP (TS 31.102 v19.5 clause 4.2.79): length of RAND, RAND, length of B-TID, B-TID; empty when it does not read. */
static size_t b_tid_of(const urdos_fs *fs, urdos_node gbabp, uint8_t out[255])
{
    uint32_t size = transparent_size(fs, gbabp);
    uint8_t x;
    uint8_t l;

    if (size < 2u || !urdos_fs_read(fs, gbabp, 0u, &x, 1u) || (uint32_t)x + 2u > size || !urdos_fs_read(fs, gbabp, (uint32_t)x + 1u, &l, 1u) ||
        l == UNUSED || (uint32_t)x + 2u + l > size || !urdos_fs_read(fs, gbabp, (uint32_t)x + 2u, out, l)) {
        return 0u;
    }
    return l;
}

/* The NAF_ID a record holds in its first TLV; false for a record that holds none (unused, or not '80' with a length that reads). */
static bool record_naf(const uint8_t *record, size_t len, const uint8_t **naf, size_t *naf_len)
{
    size_t head;

    if (len < 2u || record[0] != TAG_NAF_ID) {
        return false;
    }
    head = urdos_gba_tlv_length(&record[1], len - 1u, naf_len);
    if (head == 0u || 1u + head + *naf_len > len) {
        return false;
    }
    *naf = &record[1u + head];
    return true;
}

static size_t put_tlv(uint8_t *out, size_t at, uint8_t tag, const uint8_t *value, size_t len)
{
    out[at++] = tag;
    if (len >= 0x80u) {
        out[at++] = 0x81u;
    }
    out[at++] = (uint8_t)len;
    memcpy(&out[at], value, len);
    return at + len;
}

/* The order of the records by their last derivation with `record` first; a record not in it is put in front. */
static void to_front(uint8_t order[URDOS_GBA_NAF_SLOTS], uint8_t record)
{
    size_t from = URDOS_GBA_NAF_SLOTS - 1u;
    size_t i;

    for (i = 0u; i < URDOS_GBA_NAF_SLOTS; i++) {
        if (order[i] == record) {
            from = i;
            break;
        }
    }
    /* "shifting down the remaining list elements" */
    for (i = from; i > 0u; i--) {
        order[i] = order[i - 1u];
    }
    order[0] = record;
}

urdos_gba_result urdos_gba_naf(urdos_fs *fs, urdos_node adf, urdos_node gbabp, urdos_node gbanl, const uint8_t *naf_id, size_t naf_id_len,
                               const uint8_t *impi, size_t impi_len, uint8_t ks_ext[URDOS_GBA_NAF_KEY_LEN])
{
    urdos_object object = urdos_fs_object_find(fs, URDOS_OBJECT_GBA, adf);
    uint8_t head[URDOS_GBA_AT_SLOTS];
    uint8_t slot[URDOS_GBA_SLOT_LEN];
    uint8_t record[GBANL_RECORD_MAX];
    uint8_t b_tid[255];
    urdos_file_info info;
    size_t b_tid_len;
    size_t need;
    uint8_t usable;
    uint8_t match = 0u;
    uint8_t empty = 0u;
    uint8_t stranger = 0u;
    uint8_t chosen;
    uint8_t n;
    size_t at;
    bool ok;

    if (object == URDOS_OBJECT_NONE || !urdos_fs_object_read(fs, object, head, (uint16_t)sizeof(head)) ||
        (head[URDOS_GBA_AT_FLAGS] & URDOS_GBA_KS_VALID) == 0u) {
        urdos_wipe(head, sizeof(head));
        return URDOS_GBA_NO_KEY;
    }
    if (gbanl == URDOS_NODE_NONE || !urdos_fs_info(fs, gbanl, &info) || info.kind != URDOS_FILE_EF_LINEAR_FIXED || info.record_count == 0u ||
        info.record_length == 0u || info.record_length > GBANL_RECORD_MAX || transparent_size(fs, gbabp) < URDOS_GBA_BP_MIN) {
        urdos_wipe(head, sizeof(head));
        return URDOS_GBA_NO_FILES;
    }
    b_tid_len = b_tid_of(fs, gbabp, b_tid);
    /* The record: '80', the NAF_ID, '81', the B-TID, each length coded "according to ISO/IEC 8825-1". */
    need = 2u + ((naf_id_len >= 0x80u) ? 1u : 0u) + naf_id_len + 2u + ((b_tid_len >= 0x80u) ? 1u : 0u) + b_tid_len;
    if (need > info.record_length) {
        urdos_wipe(head, sizeof(head));
        return URDOS_GBA_NO_ROOM;
    }
    usable = (info.record_count < URDOS_GBA_NAF_SLOTS) ? info.record_count : (uint8_t)URDOS_GBA_NAF_SLOTS;
    for (n = 1u; n <= usable; n++) {
        const uint8_t *naf;
        size_t naf_len;
        bool held = false;
        size_t i;

        if (!urdos_fs_read_record(fs, gbanl, n, record)) {
            urdos_wipe(head, sizeof(head));
            return URDOS_GBA_STORAGE;
        }
        for (i = 0u; i < URDOS_GBA_NAF_SLOTS; i++) {
            held = held || head[URDOS_GBA_AT_ORDER + i] == n;
        }
        if (record_naf(record, info.record_length, &naf, &naf_len)) {
            if (match == 0u && naf_len == naf_id_len && memcmp(naf, naf_id, naf_id_len) == 0) {
                match = n;
            } else if (stranger == 0u && !held) {
                stranger = n;
            }
        } else if (record[0] == UNUSED) {
            if (empty == 0u) {
                empty = n;
            }
        } else if (stranger == 0u && !held) {
            stranger = n;
        }
    }
    /*
     * "If a record with the given NAF_ID already exists" it is updated; else "an empty record"; else one is overwritten,
     * the last of the list. A record that holds a NAF_ID with no key the card derived (written by the administrator,
     * or left by a key overwritten) is older than any the list has.
     */
    chosen = (match != 0u) ? match : (empty != 0u) ? empty : (stranger != 0u) ? stranger : 0u;
    if (chosen == 0u) {
        for (at = URDOS_GBA_NAF_SLOTS; at > 0u && chosen == 0u; at--) {
            uint8_t r = head[URDOS_GBA_AT_ORDER + at - 1u];

            chosen = (r >= 1u && r <= usable) ? r : 0u;
        }
        if (chosen == 0u) {
            chosen = usable;
        }
    }
    slot[0] = 1u;
    ok = urdos_gba_kdf(&head[URDOS_GBA_AT_KS], false, &head[URDOS_GBA_AT_RAND], impi, impi_len, naf_id, naf_id_len, ks_ext) &&
         urdos_gba_kdf(&head[URDOS_GBA_AT_KS], true, &head[URDOS_GBA_AT_RAND], impi, impi_len, naf_id, naf_id_len, &slot[1]);
    memset(record, UNUSED, sizeof(record));
    at = put_tlv(record, 0u, TAG_NAF_ID, naf_id, naf_id_len);
    (void)put_tlv(record, at, TAG_B_TID, b_tid, b_tid_len);
    to_front(&head[URDOS_GBA_AT_ORDER], chosen);
    ok = ok && urdos_fs_write_record(fs, gbanl, chosen, record) &&
         urdos_fs_object_write(fs, object, (uint16_t)(URDOS_GBA_AT_SLOTS + (chosen - 1u) * URDOS_GBA_SLOT_LEN), slot, (uint16_t)sizeof(slot)) &&
         urdos_fs_object_write(fs, object, URDOS_GBA_AT_ORDER, &head[URDOS_GBA_AT_ORDER], URDOS_GBA_NAF_SLOTS);
    urdos_wipe(head, sizeof(head));
    urdos_wipe(slot, sizeof(slot));
    if (!ok) {
        urdos_wipe(ks_ext, URDOS_GBA_NAF_KEY_LEN);
        return URDOS_GBA_STORAGE;
    }
    return URDOS_GBA_OK;
}

urdos_gba_result urdos_gba_naf_key(const urdos_fs *fs, urdos_node adf, urdos_node gbanl, const uint8_t *naf_id, size_t naf_id_len,
                                   uint8_t ks_int[URDOS_GBA_NAF_KEY_LEN], uint8_t b_tid[255], size_t *b_tid_len)
{
    urdos_object object = urdos_fs_object_find(fs, URDOS_OBJECT_GBA, adf);
    uint8_t record[GBANL_RECORD_MAX];
    uint8_t slot[URDOS_GBA_SLOT_LEN];
    urdos_file_info info;
    uint8_t usable;
    uint8_t n;

    if (object == URDOS_OBJECT_NONE || gbanl == URDOS_NODE_NONE || !urdos_fs_info(fs, gbanl, &info) || info.kind != URDOS_FILE_EF_LINEAR_FIXED ||
        info.record_length == 0u || info.record_length > GBANL_RECORD_MAX) {
        return URDOS_GBA_NO_KEY;
    }
    usable = (info.record_count < URDOS_GBA_NAF_SLOTS) ? info.record_count : (uint8_t)URDOS_GBA_NAF_SLOTS;
    for (n = 1u; n <= usable; n++) {
        const uint8_t *naf;
        const uint8_t *after;
        size_t naf_len;
        size_t rest;
        size_t head;
        size_t l = 0u;

        if (!urdos_fs_read_record(fs, gbanl, n, record)) {
            return URDOS_GBA_STORAGE;
        }
        if (!record_naf(record, info.record_length, &naf, &naf_len) || naf_len != naf_id_len || memcmp(naf, naf_id, naf_id_len) != 0) {
            continue;
        }
        /* The record's key: its slot, set when the card derived it (a record the administrator wrote holds none). */
        {
            uint8_t whole[URDOS_GBA_OBJECT_SIZE];

            if (!urdos_fs_object_read(fs, object, whole, (uint16_t)sizeof(whole))) {
                urdos_wipe(whole, sizeof(whole));
                return URDOS_GBA_STORAGE;
            }
            memcpy(slot, &whole[URDOS_GBA_AT_SLOTS + (n - 1u) * URDOS_GBA_SLOT_LEN], sizeof(slot));
            urdos_wipe(whole, sizeof(whole));
        }
        if (slot[0] != 1u) {
            urdos_wipe(slot, sizeof(slot));
            return URDOS_GBA_NO_KEY;
        }
        /* The B-TID the record holds after the NAF_ID ('81', clause 4.2.83). */
        after = naf + naf_len;
        rest = info.record_length - (size_t)(after - record);
        if (rest < 2u || after[0] != TAG_B_TID || (head = urdos_gba_tlv_length(&after[1], rest - 1u, &l)) == 0u || 1u + head + l > rest) {
            urdos_wipe(slot, sizeof(slot));
            return URDOS_GBA_NO_KEY;
        }
        memcpy(b_tid, &after[1u + head], l);
        *b_tid_len = l;
        memcpy(ks_int, &slot[1], URDOS_GBA_NAF_KEY_LEN);
        urdos_wipe(slot, sizeof(slot));
        return URDOS_GBA_OK;
    }
    return URDOS_GBA_NO_KEY;
}

/* ---- MBMS: the Ks_int_NAF behind a MUK ID, and what MUK Deletion takes away ---- */

/* TS 33.220 v19.1 Annex H.3 (page 53): the Ua security protocol identifiers of MBMS user services, HTTP-based and SIP-based. */
static const uint8_t UA_MBMS[2][URDOS_GBA_UA_ID_LEN] = {
    { 0x01u, 0x00u, 0x00u, 0x00u, 0x03u },
    { 0x01u, 0x00u, 0x00u, 0x00u, 0x04u },
};

/* The NAF_ID `fqdn` || one of MBMS's identifiers into `out`; false when it would be longer than a NAF_ID of 255 octets. */
static bool mbms_naf_id(const uint8_t *fqdn, size_t fqdn_len, unsigned which, uint8_t out[255], size_t *out_len)
{
    if (fqdn_len == 0u || fqdn_len + URDOS_GBA_UA_ID_LEN > 255u) {
        return false;
    }
    memcpy(out, fqdn, fqdn_len);
    memcpy(&out[fqdn_len], UA_MBMS[which], URDOS_GBA_UA_ID_LEN);
    *out_len = fqdn_len + URDOS_GBA_UA_ID_LEN;
    return true;
}

urdos_gba_result urdos_gba_mbms_key(const urdos_fs *fs, urdos_node adf, urdos_node gbanl, const uint8_t *fqdn, size_t fqdn_len,
                                    uint8_t ks_int[URDOS_GBA_NAF_KEY_LEN], uint8_t b_tid[255], size_t *b_tid_len)
{
    uint8_t naf_id[255];
    size_t naf_id_len = 0u;
    unsigned which;

    for (which = 0u; which < 2u; which++) {
        urdos_gba_result got;

        if (!mbms_naf_id(fqdn, fqdn_len, which, naf_id, &naf_id_len)) {
            return URDOS_GBA_NO_KEY;
        }
        got = urdos_gba_naf_key(fs, adf, gbanl, naf_id, naf_id_len, ks_int, b_tid, b_tid_len);
        if (got != URDOS_GBA_NO_KEY) {
            return got;
        }
    }
    return URDOS_GBA_NO_KEY;
}

urdos_gba_result urdos_gba_mbms_forget(urdos_fs *fs, urdos_node adf, urdos_node gbabp, urdos_node gbanl, const uint8_t *fqdn, size_t fqdn_len,
                                       const uint8_t *b_tid, size_t b_tid_len)
{
    urdos_object object = urdos_fs_object_find(fs, URDOS_OBJECT_GBA, adf);
    uint8_t whole[URDOS_GBA_OBJECT_SIZE];
    uint8_t record[GBANL_RECORD_MAX];
    uint8_t naf_id[255];
    uint8_t held[255];
    urdos_file_info info;
    size_t naf_id_len = 0u;
    size_t held_len;
    bool changed = false;
    bool ok = true;
    unsigned which;
    uint8_t usable;
    uint8_t n;

    if (object == URDOS_OBJECT_NONE) {
        return URDOS_GBA_OK;
    }
    if (!urdos_fs_object_read(fs, object, whole, (uint16_t)sizeof(whole))) {
        urdos_wipe(whole, sizeof(whole));
        return URDOS_GBA_STORAGE;
    }
    /* The Ks_int_NAF of the same NAF_ID: its slot emptied and its record of EF GBANL all 'FF'. */
    if (gbanl != URDOS_NODE_NONE && urdos_fs_info(fs, gbanl, &info) && info.kind == URDOS_FILE_EF_LINEAR_FIXED && info.record_length != 0u &&
        info.record_length <= GBANL_RECORD_MAX) {
        usable = (info.record_count < URDOS_GBA_NAF_SLOTS) ? info.record_count : (uint8_t)URDOS_GBA_NAF_SLOTS;
        for (n = 1u; ok && n <= usable; n++) {
            const uint8_t *naf;
            size_t naf_len;
            uint8_t *slot = &whole[URDOS_GBA_AT_SLOTS + (n - 1u) * URDOS_GBA_SLOT_LEN];

            if (!urdos_fs_read_record(fs, gbanl, n, record)) {
                ok = false;
                break;
            }
            if (!record_naf(record, info.record_length, &naf, &naf_len) || slot[0] != 1u) {
                continue;
            }
            for (which = 0u; which < 2u; which++) {
                if (mbms_naf_id(fqdn, fqdn_len, which, naf_id, &naf_id_len) && naf_len == naf_id_len && memcmp(naf, naf_id, naf_id_len) == 0) {
                    urdos_wipe(slot, URDOS_GBA_SLOT_LEN);
                    memset(record, UNUSED, sizeof(record));
                    ok = urdos_fs_write_record(fs, gbanl, n, record);
                    changed = true;
                    break;
                }
            }
        }
    }
    /* The Ks of the same B-TID: forgotten, and EF GBABP all 'FF'. */
    held_len = b_tid_of(fs, gbabp, held);
    if (ok && (whole[URDOS_GBA_AT_FLAGS] & URDOS_GBA_KS_VALID) != 0u && held_len != 0u && held_len == b_tid_len && memcmp(held, b_tid, b_tid_len) == 0) {
        uint32_t size = transparent_size(fs, gbabp);
        uint8_t ff[64];
        uint32_t at;

        whole[URDOS_GBA_AT_FLAGS] = 0u;
        urdos_wipe(&whole[URDOS_GBA_AT_KS], URDOS_GBA_KS_LEN + URDOS_GBA_RAND_LEN);
        changed = true;
        memset(ff, UNUSED, sizeof(ff));
        for (at = 0u; ok && at < size; at += (uint32_t)sizeof(ff)) {
            ok = urdos_fs_write(fs, gbabp, at, ff, (size - at < (uint32_t)sizeof(ff)) ? size - at : (uint32_t)sizeof(ff));
        }
    }
    if (ok && changed) {
        ok = urdos_fs_object_write(fs, object, 0u, whole, (uint16_t)sizeof(whole));
    }
    urdos_wipe(whole, sizeof(whole));
    return ok ? URDOS_GBA_OK : URDOS_GBA_STORAGE;
}
