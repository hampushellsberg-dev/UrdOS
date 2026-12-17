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
 * UrdOS tests: MIKEY (IETF RFC 3830 with RFC 4563) and the USIM's MBMS security context, the odd AUTHENTICATE's context '101'
 * (TS 31.102 v19.5 clauses 7.1.1.6 to 7.1.1.10, 7.1.2.5; EF MSK and EF MUK, clauses 4.2.80 and 4.2.81) on TS 33.246 v19.0.0
 * clauses 6.4 and 6.5 and Annex D. The card bootstraps and derives its Ks_int_NAF with the vectors of tests/gba_reference.py;
 * every MIKEY message, the MSK Verification messages and the MTKs are those of tests/mbms_reference.py (Python's hmac and
 * hashlib, the cryptography package's AES), which shares no code with the card.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "naa_image.h"
#include "support.h"
#include "urdos/crypto.h"
#include "urdos/fs.h"
#include "urdos/gba.h"
#include "urdos/mbms.h"
#include "urdos/mikey.h"

#define USIM "A0000000871002FF49FF0589"

typedef struct {
    const char *app, *rand, *autn, *plain_autn, *res, *ck, *ik, *naf_id, *impi, *ks_ext, *ks_int;
} gba_vector;

static const gba_vector VECTORS[] = {
#include "data/gba_custom.inc"
};

typedef struct {
    const char *name;
    const char *hex;
} ref_item;

static const ref_item ITEMS[] = {
#include "data/mbms_custom.inc"
};

/* An item of the reference by name, as octets; the test fails when it is missing. */
static size_t item(const char *name, uint8_t *buf, size_t cap)
{
    size_t i;

    for (i = 0u; i < sizeof(ITEMS) / sizeof(ITEMS[0]); i++) {
        if (strcmp(ITEMS[i].name, name) == 0) {
            CHECK(strlen(ITEMS[i].hex) / 2u <= cap);
            return hex_bytes(ITEMS[i].hex, buf, cap);
        }
    }
    printf("  tests/data/mbms_custom.inc has no item %s\n", name);
    CHECK(false);
    return 0u;
}

static const char *item_hex(const char *name)
{
    size_t i;

    for (i = 0u; i < sizeof(ITEMS) / sizeof(ITEMS[0]); i++) {
        if (strcmp(ITEMS[i].name, name) == 0) {
            return ITEMS[i].hex;
        }
    }
    CHECK(false);
    return "";
}

/* ---- the tables of RFC 3830 section 6 and RFC 4563, transcribed a second time ---- */

typedef struct {
    urdos_mikey_table table;
    uint8_t value;
    bool taken;
    uint8_t len;
} spec_row;

static const spec_row SPEC_ROWS[] = {
    /* RFC 3830 Table 6.1.a, data type: Pre-shared 0, PSK ver msg 1, Public key 2, PK ver msg 3, D-H init 4, D-H resp 5, Error 6. */
    { URDOS_MIKEY_TABLE_DATA_TYPE, 0u, true, 0u },  { URDOS_MIKEY_TABLE_DATA_TYPE, 1u, true, 0u },  { URDOS_MIKEY_TABLE_DATA_TYPE, 2u, false, 0u },
    { URDOS_MIKEY_TABLE_DATA_TYPE, 3u, false, 0u }, { URDOS_MIKEY_TABLE_DATA_TYPE, 4u, false, 0u }, { URDOS_MIKEY_TABLE_DATA_TYPE, 5u, false, 0u },
    { URDOS_MIKEY_TABLE_DATA_TYPE, 6u, false, 0u },
    /* Table 6.1.b, next payload: Last 0, KEMAC 1, PKE 2, DH 3, SIGN 4, T 5, ID 6, CERT 7, CHASH 8, V 9, SP 10, RAND 11, ERR 12,
     * Key data 20, General Ext. 21. */
    { URDOS_MIKEY_TABLE_PAYLOAD, 0u, true, 0u },    { URDOS_MIKEY_TABLE_PAYLOAD, 1u, true, 0u },    { URDOS_MIKEY_TABLE_PAYLOAD, 2u, false, 0u },
    { URDOS_MIKEY_TABLE_PAYLOAD, 3u, false, 0u },   { URDOS_MIKEY_TABLE_PAYLOAD, 4u, false, 0u },   { URDOS_MIKEY_TABLE_PAYLOAD, 5u, true, 0u },
    { URDOS_MIKEY_TABLE_PAYLOAD, 6u, true, 0u },    { URDOS_MIKEY_TABLE_PAYLOAD, 7u, false, 0u },   { URDOS_MIKEY_TABLE_PAYLOAD, 8u, false, 0u },
    { URDOS_MIKEY_TABLE_PAYLOAD, 9u, true, 0u },    { URDOS_MIKEY_TABLE_PAYLOAD, 10u, true, 0u },   { URDOS_MIKEY_TABLE_PAYLOAD, 11u, true, 0u },
    { URDOS_MIKEY_TABLE_PAYLOAD, 12u, false, 0u },  { URDOS_MIKEY_TABLE_PAYLOAD, 20u, true, 0u },   { URDOS_MIKEY_TABLE_PAYLOAD, 21u, true, 0u },
    /* Table 6.1.c, PRF func: MIKEY-1 0. */
    { URDOS_MIKEY_TABLE_PRF, 0u, true, 0u },
    /* Table 6.1.d with RFC 4563 Table 3, CS ID map type: SRTP-ID 0, Empty map 1. */
    { URDOS_MIKEY_TABLE_MAP_TYPE, 0u, true, 0u },   { URDOS_MIKEY_TABLE_MAP_TYPE, 1u, true, 0u },
    /* Table 6.2.a, Encr alg: NULL 0, AES-CM-128 1, AES-KW-128 2. */
    { URDOS_MIKEY_TABLE_ENCR_ALG, 0u, false, 0u },  { URDOS_MIKEY_TABLE_ENCR_ALG, 1u, true, 0u },   { URDOS_MIKEY_TABLE_ENCR_ALG, 2u, false, 0u },
    /* Table 6.2.b, MAC alg: NULL 0 (0 bits), HMAC-SHA-1-160 1 (160 bits). */
    { URDOS_MIKEY_TABLE_MAC_ALG, 0u, false, 0u },   { URDOS_MIKEY_TABLE_MAC_ALG, 1u, true, 20u },
    /* Table 6.6, TS type: NTP-UTC 0 (64 bits), NTP 1 (64 bits), COUNTER 2 (32 bits). */
    { URDOS_MIKEY_TABLE_TS_TYPE, 0u, false, 8u },   { URDOS_MIKEY_TABLE_TS_TYPE, 1u, false, 8u },   { URDOS_MIKEY_TABLE_TS_TYPE, 2u, true, 4u },
    /* Table 6.7.a, ID Type: NAI 0, URI 1. */
    { URDOS_MIKEY_TABLE_ID_TYPE, 0u, true, 0u },    { URDOS_MIKEY_TABLE_ID_TYPE, 1u, true, 0u },
    /* Table 6.13.a, Key data Type: TGK 0, TGK+SALT 1, TEK 2, TEK+SALT 3. */
    { URDOS_MIKEY_TABLE_KEY_TYPE, 0u, true, 0u },   { URDOS_MIKEY_TABLE_KEY_TYPE, 1u, true, 0u },   { URDOS_MIKEY_TABLE_KEY_TYPE, 2u, true, 0u },
    { URDOS_MIKEY_TABLE_KEY_TYPE, 3u, true, 0u },
    /* Table 6.13.b, KV: Null 0, SPI 1, Interval 2. */
    { URDOS_MIKEY_TABLE_KV_TYPE, 0u, true, 0u },    { URDOS_MIKEY_TABLE_KV_TYPE, 1u, false, 0u },   { URDOS_MIKEY_TABLE_KV_TYPE, 2u, true, 0u },
    /* Table 6.15 with RFC 4563 Table 1, General Extension Type: Vendor ID 0, SDP IDs 1, Key ID 3. */
    { URDOS_MIKEY_TABLE_EXT_TYPE, 0u, true, 0u },   { URDOS_MIKEY_TABLE_EXT_TYPE, 1u, true, 0u },   { URDOS_MIKEY_TABLE_EXT_TYPE, 3u, true, 0u },
    /* RFC 4563 Table 2, Key ID Type: Key Domain ID 0, MSK ID 1, MTK ID 2, with TS 33.246's lengths 3, 4, 2. */
    { URDOS_MIKEY_TABLE_KEY_ID_TYPE, 0u, true, 3u }, { URDOS_MIKEY_TABLE_KEY_ID_TYPE, 1u, true, 4u }, { URDOS_MIKEY_TABLE_KEY_ID_TYPE, 2u, true, 2u },
    /* Table 6.12, Error no 0 to 12. */
    { URDOS_MIKEY_TABLE_ERROR, 0u, false, 0u },     { URDOS_MIKEY_TABLE_ERROR, 1u, false, 0u },     { URDOS_MIKEY_TABLE_ERROR, 2u, false, 0u },
    { URDOS_MIKEY_TABLE_ERROR, 3u, false, 0u },     { URDOS_MIKEY_TABLE_ERROR, 4u, false, 0u },     { URDOS_MIKEY_TABLE_ERROR, 5u, false, 0u },
    { URDOS_MIKEY_TABLE_ERROR, 6u, false, 0u },     { URDOS_MIKEY_TABLE_ERROR, 7u, false, 0u },     { URDOS_MIKEY_TABLE_ERROR, 8u, false, 0u },
    { URDOS_MIKEY_TABLE_ERROR, 9u, false, 0u },     { URDOS_MIKEY_TABLE_ERROR, 10u, false, 0u },    { URDOS_MIKEY_TABLE_ERROR, 11u, false, 0u },
    { URDOS_MIKEY_TABLE_ERROR, 12u, false, 0u },
};

static void mikey_tables(void)
{
    size_t seen[URDOS_MIKEY_TABLE_COUNT];
    size_t i;
    unsigned t;

    memset(seen, 0, sizeof(seen));
    /* Row by row: each row of the transcription is the card's row of the same value, in the same order. */
    for (i = 0u; i < sizeof(SPEC_ROWS) / sizeof(SPEC_ROWS[0]); i++) {
        size_t count = 0u;
        const urdos_mikey_row *rows = urdos_mikey_rows(SPEC_ROWS[i].table, &count);

        CHECK(rows != NULL && seen[SPEC_ROWS[i].table] < count);
        if (rows == NULL || seen[SPEC_ROWS[i].table] >= count) {
            continue;
        }
        CHECK_EQ_U(rows[seen[SPEC_ROWS[i].table]].value, SPEC_ROWS[i].value);
        CHECK_EQ_U(rows[seen[SPEC_ROWS[i].table]].taken, SPEC_ROWS[i].taken);
        CHECK_EQ_U(rows[seen[SPEC_ROWS[i].table]].len, SPEC_ROWS[i].len);
        CHECK(urdos_mikey_row_of(SPEC_ROWS[i].table, SPEC_ROWS[i].value) == &rows[seen[SPEC_ROWS[i].table]]);
        seen[SPEC_ROWS[i].table]++;
    }
    /* Whole: no row of the card's that the transcription lacks. */
    for (t = 0u; t < URDOS_MIKEY_TABLE_COUNT; t++) {
        size_t count = 0u;

        (void)urdos_mikey_rows((urdos_mikey_table)t, &count);
        CHECK_EQ_U(count, seen[t]);
    }
    /* A value the table does not have, and a table that does not exist. */
    CHECK(urdos_mikey_row_of(URDOS_MIKEY_TABLE_PAYLOAD, 13u) == NULL);
    CHECK(urdos_mikey_row_of(URDOS_MIKEY_TABLE_EXT_TYPE, 2u) == NULL);
    {
        size_t count = 7u;

        CHECK(urdos_mikey_rows(URDOS_MIKEY_TABLE_COUNT, &count) == NULL && count == 0u);
    }
    /* TS 31.102 v19.5 clause 7.1.2.5, the modes. */
    CHECK_EQ_U(URDOS_MBMS_MSK_UPDATE, 1u);
    CHECK_EQ_U(URDOS_MBMS_MTK_GENERATION, 2u);
    CHECK_EQ_U(URDOS_MBMS_MSK_DELETION, 3u);
    CHECK_EQ_U(URDOS_MBMS_MUK_DELETION, 4u);
}

/* ---- the functions under the command ---- */

static void mikey_functions(void)
{
    uint8_t inkey[20];
    uint8_t want[64];
    uint8_t got[64];
    uint8_t muk[32];
    uint8_t rand[16];
    uint8_t msg[300];
    uint8_t ver[100];
    size_t len;
    size_t ver_len;
    size_t i;
    urdos_mikey_keys keys;
    urdos_mikey_message parsed;
    urdos_mikey_key_data key;
    uint8_t count = 9u;
    static const char LABEL[] = "a label of the test";

    /* RFC 3830 section 4.1.2 against the reference: m = 2, the output cut to 40 octets. */
    for (i = 0u; i < sizeof(inkey); i++) {
        inkey[i] = (uint8_t)(i + 1u);
    }
    CHECK_EQ_U(item("prf_out", want, sizeof(want)), 40u);
    CHECK(urdos_mikey_prf(inkey, sizeof(inkey), (const uint8_t *)LABEL, strlen(LABEL), got, 40u) && memcmp(got, want, 40u) == 0);
    /* Its first 7 octets are the first 7 of the longer output (the cut is from the end). */
    CHECK(urdos_mikey_prf(inkey, sizeof(inkey), (const uint8_t *)LABEL, strlen(LABEL), got, 7u) && memcmp(got, want, 7u) == 0);
    /* Its refusals: no inkey, a longer one than a MUK, no label, a longer one, no output, a longer one. */
    CHECK(!urdos_mikey_prf(NULL, 20u, (const uint8_t *)LABEL, strlen(LABEL), got, 20u));
    CHECK(!urdos_mikey_prf(inkey, 0u, (const uint8_t *)LABEL, strlen(LABEL), got, 20u));
    CHECK(!urdos_mikey_prf(want, URDOS_MIKEY_PSK_MAX + 1u, (const uint8_t *)LABEL, strlen(LABEL), got, 20u));
    CHECK(urdos_mikey_prf(want, URDOS_MIKEY_PSK_MAX, (const uint8_t *)LABEL, strlen(LABEL), got, 20u));
    CHECK(!urdos_mikey_prf(inkey, sizeof(inkey), (const uint8_t *)LABEL, 0u, got, 20u));
    CHECK(!urdos_mikey_prf(inkey, sizeof(inkey), want, 65u, got, 20u));
    CHECK(urdos_mikey_prf(inkey, sizeof(inkey), want, 64u, got, 20u));
    CHECK(!urdos_mikey_prf(inkey, sizeof(inkey), (const uint8_t *)LABEL, strlen(LABEL), got, 0u));
    CHECK(!urdos_mikey_prf(inkey, sizeof(inkey), (const uint8_t *)LABEL, strlen(LABEL), got, 41u));

    /* Section 4.1.4: the three keys of the first message, under the MUK the card derives first. */
    CHECK_EQ_U(item("muk1", muk, sizeof(muk)), 32u);
    memset(rand, 0xA0, sizeof(rand));
    CHECK_EQ_U(item("keys1", want, sizeof(want)), 50u);
    CHECK(urdos_mikey_keys_derive(muk, sizeof(muk), 0x11223344u, rand, sizeof(rand), &keys));
    CHECK(memcmp(keys.encr, want, 16u) == 0 && memcmp(keys.salt, &want[16], 14u) == 0 && memcmp(keys.auth, &want[30], 20u) == 0);
    /* A RAND longer than the card keeps: refused, the keys wiped. */
    CHECK(!urdos_mikey_keys_derive(muk, sizeof(muk), 0x11223344u, msg, URDOS_MIKEY_RAND_MAX + 1u, &keys));
    {
        static const urdos_mikey_keys zero;

        CHECK(memcmp(&keys, &zero, sizeof(keys)) == 0);
    }

    /* The first message through the parser, its MAC, its key and the Verification message of the reference. */
    len = item("msk1", msg, sizeof(msg));
    CHECK_EQ_U(urdos_mikey_parse(msg, len, &parsed), URDOS_MIKEY_OK);
    CHECK(urdos_mikey_shape(&parsed, URDOS_MIKEY_SHAPE_MSK) && !urdos_mikey_shape(&parsed, URDOS_MIKEY_SHAPE_MTK));
    CHECK(parsed.v && parsed.csb_id == 0x11223344u && parsed.cs_count == 0u && parsed.map_type == URDOS_MIKEY_EMPTY && parsed.ts == 1u);
    CHECK(parsed.key_ids == 1u && parsed.msk_id == 0x00010001u && memcmp(parsed.key_domain, "\x00\xF1\x10", 3u) == 0);
    CHECK(parsed.rand_len == 16u && parsed.ids == 2u && parsed.idi_len == 17u && parsed.idr_len == 3u && memcmp(parsed.idr, "b@t", 3u) == 0);
    CHECK(parsed.encr_alg == URDOS_MIKEY_AES_CM_128 && parsed.mac_alg == URDOS_MIKEY_HMAC_SHA_1_160 && parsed.mac_at == len - 20u);
    CHECK(urdos_mikey_keys_derive(muk, sizeof(muk), parsed.csb_id, parsed.rand, parsed.rand_len, &keys));
    CHECK(urdos_mikey_mac_ok(&parsed, &keys));
    CHECK(urdos_mikey_key_data_take(&parsed, &keys, &key, &count) && count == 1u);
    CHECK(key.type == URDOS_MIKEY_TGK && key.kv == URDOS_MIKEY_KV_INTERVAL && key.key_len == 16u && key.salt_len == 0u);
    CHECK(key.valid_from == 1u && key.valid_to == 0x100u);
    memset(want, 0x40, 16u);
    CHECK(memcmp(key.key, want, 16u) == 0);
    CHECK(urdos_mikey_verification(&parsed, &keys, ver, sizeof(ver), &ver_len));
    CHECK_EQ_U(item("msk1_ver", want, sizeof(want)), ver_len);
    CHECK(memcmp(ver, want, ver_len) == 0);
    /* One octet too few for it: refused. */
    CHECK(!urdos_mikey_verification(&parsed, &keys, ver, ver_len - 1u, &len));
    /* Its MAC under another key, or one octet of the message changed: no. */
    keys.auth[0] ^= 0x01u;
    CHECK(!urdos_mikey_mac_ok(&parsed, &keys));
    keys.auth[0] ^= 0x01u;
    msg[40] ^= 0x01u;
    CHECK(!urdos_mikey_mac_ok(&parsed, &keys));
    msg[40] ^= 0x01u;
    urdos_mikey_keys_wipe(&keys);

    /* An MTK message: Figure 6.7, the MTK ID, no RAND, no ID. */
    len = item("mtk1", msg, sizeof(msg));
    CHECK_EQ_U(urdos_mikey_parse(msg, len, &parsed), URDOS_MIKEY_OK);
    CHECK(urdos_mikey_shape(&parsed, URDOS_MIKEY_SHAPE_MTK) && !urdos_mikey_shape(&parsed, URDOS_MIKEY_SHAPE_MSK));
    CHECK(parsed.key_ids == 2u && parsed.mtk_id == 2u && parsed.rand_len == 0u && parsed.ids == 0u);
    /* The streaming MSK: SRTP-ID with one CS and its policy. */
    len = item("msk2", msg, sizeof(msg));
    CHECK_EQ_U(urdos_mikey_parse(msg, len, &parsed), URDOS_MIKEY_OK);
    CHECK(parsed.map_type == URDOS_MIKEY_SRTP_ID && parsed.cs_count == 1u && parsed.sps == 1u && urdos_mikey_shape(&parsed, URDOS_MIKEY_SHAPE_MSK));
    /* What the card cannot validate: well formed, not supported. */
    len = item("msk_nullmac", msg, sizeof(msg));
    CHECK_EQ_U(urdos_mikey_parse(msg, len, &parsed), URDOS_MIKEY_UNSUPPORTED);
    len = item("msk_aeskw", msg, sizeof(msg));
    CHECK_EQ_U(urdos_mikey_parse(msg, len, &parsed), URDOS_MIKEY_UNSUPPORTED);
    len = item("msk_ntp", msg, sizeof(msg));
    CHECK_EQ_U(urdos_mikey_parse(msg, len, &parsed), URDOS_MIKEY_UNSUPPORTED);
    len = item("msk_ext", msg, sizeof(msg));
    CHECK_EQ_U(urdos_mikey_parse(msg, len, &parsed), URDOS_MIKEY_OK);
    CHECK(parsed.msk_id == 0x00010004u);

    /* RFC 1982 on 32 bits (TS 33.246 v19.0.0 clause 6.4.3). */
    CHECK(urdos_mbms_counter_after(1u, 0u));
    CHECK(!urdos_mbms_counter_after(0u, 0u));
    CHECK(!urdos_mbms_counter_after(5u, 6u));
    CHECK(urdos_mbms_counter_after(0x7FFFFFFFu, 0u));
    CHECK(!urdos_mbms_counter_after(0x80000000u, 0u));
    CHECK(urdos_mbms_counter_after(0u, 0xFFFFFFFFu));
    CHECK(urdos_mbms_counter_after(3u, 0xFFFFFFF0u));
}

/* ---- the parser's refusals, each on the first message with one octet changed ---- */

/*
 * The first message's payloads as tests/mbms_reference.py lays them out: HDR (10 octets, the empty map), the Key ID
 * extension at 10 (its data at 14), T at 25, RAND at 31, IDi at 49, IDr at 70, KEMAC at 77, the MAC alg 21 from the end.
 */
#define AT_EXT 10u
#define AT_T 25u
#define AT_RAND 31u
#define AT_IDI 49u
#define AT_IDR 70u
#define AT_KEMAC 77u

static unsigned parse_with(const uint8_t *base, size_t len, size_t at, uint8_t value, size_t new_len)
{
    static uint8_t copy[300];
    urdos_mikey_message parsed;

    memcpy(copy, base, len);
    if (at < len) {
        copy[at] = value;
    }
    return (unsigned)urdos_mikey_parse(copy, new_len, &parsed);
}

static void mikey_parser_refusals(void)
{
    uint8_t msg[300];
    size_t len = item("msk1", msg, sizeof(msg));
    size_t cut;
    urdos_mikey_message parsed;

    /* The layout the offsets assume. */
    CHECK(msg[2] == URDOS_MIKEY_GENERAL_EXT && msg[AT_EXT] == URDOS_MIKEY_T && msg[AT_EXT + 1u] == URDOS_MIKEY_KEY_ID);
    CHECK(msg[AT_T + 1u] == URDOS_MIKEY_COUNTER && msg[AT_RAND + 1u] == 16u && msg[AT_IDI + 3u] == 17u && msg[AT_IDR + 3u] == 3u);
    CHECK(msg[AT_IDR] == URDOS_MIKEY_KEMAC && msg[AT_KEMAC] == URDOS_MIKEY_LAST && msg[len - 21u] == URDOS_MIKEY_HMAC_SHA_1_160);
    /* Nothing, and every message cut short: malformed. One octet more: malformed (the MAC's length is the algorithm's). */
    CHECK_EQ_U(urdos_mikey_parse(NULL, 0u, &parsed), URDOS_MIKEY_MALFORMED);
    for (cut = 0u; cut < len; cut++) {
        CHECK_EQ_U(urdos_mikey_parse(msg, cut, &parsed), URDOS_MIKEY_MALFORMED);
    }
    msg[len] = 0x00u;
    CHECK_EQ_U(urdos_mikey_parse(msg, len + 1u, &parsed), URDOS_MIKEY_MALFORMED);
    /* The header: version 2; a verification message or a public-key one where a pre-shared key message goes; the first
     * payload Last or PKE; a PRF the table does not have (supported no); a #CS with the empty map; a map type of none. */
    CHECK_EQ_U(parse_with(msg, len, 0u, 0x02u, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, 1u, URDOS_MIKEY_PSK_VERIFY, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, 1u, URDOS_MIKEY_PUBLIC_KEY, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, 2u, URDOS_MIKEY_LAST, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, 2u, URDOS_MIKEY_PKE, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, 3u, 0x81u, len), URDOS_MIKEY_UNSUPPORTED);
    CHECK_EQ_U(parse_with(msg, len, 8u, 0x01u, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, 9u, 0x02u, len), URDOS_MIKEY_MALFORMED);
    /* SRTP-ID with no CS: well formed, not the shape of an MSK message ("The #CS field shall be set to one"). */
    {
        uint8_t copy[300];

        memcpy(copy, msg, len);
        copy[9] = URDOS_MIKEY_SRTP_ID;
        CHECK_EQ_U(urdos_mikey_parse(copy, len, &parsed), URDOS_MIKEY_OK);
        CHECK(!urdos_mikey_shape(&parsed, URDOS_MIKEY_SHAPE_MSK));
        /* And SRTP-ID claiming more CS than the message holds. */
        copy[8] = 0xFFu;
        CHECK_EQ_U(urdos_mikey_parse(copy, len, &parsed), URDOS_MIKEY_MALFORMED);
    }
    /* The Key ID extension: an extension of another type in its place (no Key ID at all), a length past the end, the MSK ID
     * before the Key Domain ID, a Key Domain ID of 4 octets. */
    CHECK_EQ_U(parse_with(msg, len, AT_EXT + 1u, URDOS_MIKEY_VENDOR_ID, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, AT_EXT + 2u, 0xFFu, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, AT_EXT + 4u, URDOS_MIKEY_MSK_ID, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, AT_EXT + 5u, 4u, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, AT_EXT + 4u, 7u, len), URDOS_MIKEY_MALFORMED);
    /* A Key Domain ID of four octets, the extension's length grown with it: refused by the Key ID Type's length. */
    {
        uint8_t grown[300];

        memcpy(grown, msg, AT_EXT + 9u);
        grown[AT_EXT + 9u] = 0xFFu;
        memcpy(&grown[AT_EXT + 10u], &msg[AT_EXT + 9u], len - AT_EXT - 9u);
        grown[AT_EXT + 3u] = (uint8_t)(grown[AT_EXT + 3u] + 1u);
        grown[AT_EXT + 5u] = 4u;
        CHECK_EQ_U(urdos_mikey_parse(grown, len + 1u, &parsed), URDOS_MIKEY_MALFORMED);
        /* With the length 3 the extra octet is read as a Key ID Type the table does not have. */
        grown[AT_EXT + 5u] = 3u;
        CHECK(urdos_mikey_parse(grown, len + 1u, &parsed) != URDOS_MIKEY_OK);
    }
    /* Messages rebuilt with one payload changed in length (the MAC no longer theirs, which the parser does not check). */
    {
        uint8_t made[300];
        size_t n;

        /* A RAND of 15 octets, and of 33. */
        memcpy(made, msg, AT_RAND + 2u);
        memcpy(&made[AT_RAND + 2u], &msg[AT_RAND + 3u], len - AT_RAND - 3u);
        made[AT_RAND + 1u] = 15u;
        CHECK_EQ_U(urdos_mikey_parse(made, len - 1u, &parsed), URDOS_MIKEY_MALFORMED);
        memcpy(made, msg, AT_RAND + 2u);
        memset(&made[AT_RAND + 2u], 0xA0, 17u);
        memcpy(&made[AT_RAND + 19u], &msg[AT_RAND + 2u], len - AT_RAND - 2u);
        made[AT_RAND + 1u] = 33u;
        CHECK_EQ_U(urdos_mikey_parse(made, len + 17u, &parsed), URDOS_MIKEY_MALFORMED);
        /* A RAND of 32 octets is taken (the same rebuilding with 16 octets more). */
        memcpy(made, msg, AT_RAND + 2u);
        memset(&made[AT_RAND + 2u], 0xA0, 16u);
        memcpy(&made[AT_RAND + 18u], &msg[AT_RAND + 2u], len - AT_RAND - 2u);
        made[AT_RAND + 1u] = 32u;
        CHECK_EQ_U(urdos_mikey_parse(made, len + 16u, &parsed), URDOS_MIKEY_OK);
        /* An IDi of no octets. */
        memcpy(made, msg, AT_IDI + 4u);
        memcpy(&made[AT_IDI + 4u], &msg[AT_IDI + 21u], len - AT_IDI - 21u);
        made[AT_IDI + 3u] = 0u;
        CHECK_EQ_U(urdos_mikey_parse(made, len - 17u, &parsed), URDOS_MIKEY_MALFORMED);
        /* A third ID after IDr, one octet long. */
        memcpy(made, msg, AT_KEMAC);
        made[AT_IDR] = URDOS_MIKEY_ID;
        n = AT_KEMAC;
        made[n++] = URDOS_MIKEY_KEMAC;
        made[n++] = URDOS_MIKEY_NAI;
        made[n++] = 0x00u;
        made[n++] = 0x01u;
        made[n++] = 0x41u;
        memcpy(&made[n], &msg[AT_KEMAC], len - AT_KEMAC);
        CHECK_EQ_U(urdos_mikey_parse(made, len + 5u, &parsed), URDOS_MIKEY_MALFORMED);
        /* No T: the extension followed by the RAND. */
        memcpy(made, msg, AT_T);
        made[AT_EXT] = URDOS_MIKEY_RAND;
        memcpy(&made[AT_T], &msg[AT_RAND], len - AT_RAND);
        CHECK_EQ_U(urdos_mikey_parse(made, len - 6u, &parsed), URDOS_MIKEY_MALFORMED);
    }
    /* T: a TS type the table does not have. RAND: 15 octets, 33. ID: type 2, length 0, length past the end. */
    CHECK_EQ_U(parse_with(msg, len, AT_T + 1u, 3u, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, AT_RAND + 1u, 15u, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, AT_RAND + 1u, 33u, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, AT_IDI + 1u, 2u, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, AT_IDI + 3u, 0u, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, AT_IDI + 2u, 0x01u, len), URDOS_MIKEY_MALFORMED);
    /* IDr followed by a Key data payload (only inside KEMAC), by a second T, by a third ID. */
    CHECK_EQ_U(parse_with(msg, len, AT_IDR, URDOS_MIKEY_KEY_DATA, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, AT_IDR, URDOS_MIKEY_T, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, AT_IDR, URDOS_MIKEY_ID, len), URDOS_MIKEY_MALFORMED);
    /* RAND followed by a second RAND; the extension followed by a second Key ID extension. */
    CHECK_EQ_U(parse_with(msg, len, AT_RAND, URDOS_MIKEY_RAND, len), URDOS_MIKEY_MALFORMED);
    /* KEMAC: a payload after it, an Encr alg the table does not have, NULL (not supported), a length past the end, a MAC
     * alg of none, NULL with 20 octets after it. */
    CHECK_EQ_U(parse_with(msg, len, AT_KEMAC, URDOS_MIKEY_T, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, AT_KEMAC + 1u, 3u, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, AT_KEMAC + 1u, URDOS_MIKEY_NULL_ENCR, len), URDOS_MIKEY_UNSUPPORTED);
    CHECK_EQ_U(parse_with(msg, len, AT_KEMAC + 2u, 0x01u, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, len - 21u, 2u, len), URDOS_MIKEY_MALFORMED);
    CHECK_EQ_U(parse_with(msg, len, len - 21u, URDOS_MIKEY_NULL_MAC, len), URDOS_MIKEY_MALFORMED);
    /* No T before KEMAC: the RAND named where T was. */
    CHECK_EQ_U(parse_with(msg, len, AT_EXT, URDOS_MIKEY_RAND, len), URDOS_MIKEY_MALFORMED);
    /* An MTK message is not an MSK message's shape, nor the reverse. */
    {
        uint8_t mtk[200];
        size_t mtk_len = item("mtk1", mtk, sizeof(mtk));

        CHECK_EQ_U(urdos_mikey_parse(mtk, mtk_len, &parsed), URDOS_MIKEY_OK);
        CHECK(!urdos_mikey_shape(&parsed, URDOS_MIKEY_SHAPE_MSK));
        /* With the empty map's #CS 0 replaced by SRTP-ID: not an MTK message's shape. */
        mtk[9] = URDOS_MIKEY_SRTP_ID;
        CHECK_EQ_U(urdos_mikey_parse(mtk, mtk_len, &parsed), URDOS_MIKEY_OK);
        CHECK(!urdos_mikey_shape(&parsed, URDOS_MIKEY_SHAPE_MTK));
    }
}

/* ---- through the card ---- */

static urdos_features features;

static unsigned with_response(const char *hex)
{
    unsigned sw = run_hex(hex);

    if ((sw & 0xFF00u) == 0x6100u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

/*
 * The MBMS context of the odd instruction (P2 '85', Table 7.1.2-2) with '53' holding the mode and `data`, in one block,
 * then the first response block: its status word, the response left in `out` (TS 102 221 v18.4 Annex M.3: '6C xx' then
 * the block again with that length).
 */
static unsigned mbms(uint8_t mode, const uint8_t *data, size_t len)
{
    uint8_t apdu[300];
    size_t at = 0u;
    size_t value = len + 1u;
    unsigned sw;

    apdu[at++] = 0x00u;
    apdu[at++] = 0x89u;
    apdu[at++] = 0x80u;
    apdu[at++] = 0x85u;
    apdu[at++] = (uint8_t)(value + ((value < 0x80u) ? 2u : 3u));
    apdu[at++] = 0x53u;
    if (value >= 0x80u) {
        apdu[at++] = 0x81u;
    }
    apdu[at++] = (uint8_t)value;
    apdu[at++] = mode;
    CHECK(at + len <= sizeof(apdu) && value + 3u <= 255u);
    memcpy(&apdu[at], data, len);
    at += len;
    sw = run(apdu, at);
    if (sw != 0x62F3u) {
        return sw;
    }
    sw = run_hex("00 89 A0 85 00");
    if ((sw & 0xFF00u) == 0x6C00u) {
        CHECK_EQ_U(out_len, 2u);
        sw = RUN(0x00, 0x89, 0xA0, 0x85, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

/* A message of the reference in a mode; `flip` an octet to change (its index from the end, 0 for none). */
static unsigned mbms_item(uint8_t mode, const char *name, size_t flip)
{
    uint8_t msg[300];
    size_t len = item(name, msg, sizeof(msg));

    if (flip != 0u && flip <= len) {
        msg[len - flip] ^= 0x01u;
    }
    return mbms(mode, msg, len);
}

static unsigned mbms_hex(uint8_t mode, const char *hex)
{
    uint8_t data[300];
    size_t len = hex_bytes(hex, data, sizeof(data));

    return mbms(mode, data, len);
}

/* The response is '53', its length, 'DB' and the named item of the reference (none for NULL). */
static bool answered(const char *name)
{
    uint8_t tail[300];
    size_t tail_len = (name != NULL) ? item(name, tail, sizeof(tail)) : 0u;
    size_t inner = 1u + tail_len;
    size_t head = (inner < 0x80u) ? 2u : 3u;

    if (out_len != head + inner + 2u || out[0] != 0x53u || out[head] != 0xDBu) {
        printf("  the response is not '53' 'DB' and %s (%zu octets)\n", (name != NULL) ? name : "nothing", out_len);
        return false;
    }
    if (head == 3u ? (out[1] != 0x81u || out[2] != inner) : out[1] != inner) {
        return false;
    }
    return memcmp(&out[head + 1u], tail, tail_len) == 0;
}

/* A record of an EF as hex, compared. */
static bool record_is(urdos_node ef, uint8_t number, const char *hex)
{
    uint8_t want[255];
    uint8_t got[255];
    urdos_file_info info;
    size_t n = hex_bytes(hex, want, sizeof(want));

    if (!urdos_fs_info(&ref_fs, ef, &info) || info.record_length != n || !urdos_fs_read_record(&ref_fs, ef, number, got)) {
        return false;
    }
    if (memcmp(want, got, n) != 0) {
        printf("  record %u differs\n", (unsigned)number);
        return false;
    }
    return true;
}

/* The MSK objects the USIM keeps. */
static unsigned msk_objects(void)
{
    unsigned n = 0u;
    uint8_t slot;

    for (slot = 0u; slot < URDOS_MBMS_MSK_SLOTS; slot++) {
        n += (urdos_fs_object_find_variant(&ref_fs, URDOS_OBJECT_MBMS_MSK, naa_tree.usim, slot) != URDOS_OBJECT_NONE) ? 1u : 0u;
    }
    return n;
}

static void start(const char *ust, unsigned options)
{
    naa_spec_default();
    naa_spec.options = options;
    naa_spec.ust = ust;
    naa_spec.objects = 16u;
    features = naa_features(URDOS_FUNCTIONS_BUILT);
    naa_fresh(&features);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
}

/* Services 27, 38, 68 (byte 9 b4) and 69 (byte 9 b5). */
#define UST_GBA_MBMS "0000000420000000180000000000000000000000"
#define UST_GBA "0000000420000000080000000000000000000000"

/* A bootstrapping with a vector of tests/gba_reference.py, then the ME's B-TID (TLV of `b_tid_hex`) and a lifetime. */
static void bootstrap(const gba_vector *v, const char *b_tid_tlv)
{
    char apdu[200];
    uint8_t bp[20];
    size_t n;

    (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 23 DD 10 %s 10 %s", v->rand, v->autn);
    CHECK_EQ_U(with_response(apdu), 0x9000);
    n = hex_bytes(b_tid_tlv, bp, sizeof(bp));
    CHECK(urdos_fs_write(&ref_fs, naa_tree.gbabp, 17u, bp, n));
}

/* NAF derivation for a NAF_ID of the reference, with the IMPI the ME gives: its status word. */
static unsigned naf_sw(const char *naf_name)
{
    char apdu[400];
    const char *naf_hex = item_hex(naf_name);
    const char *impi = item_hex("impi");

    (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 %02X DE %02X %s %02X %s", (unsigned)(3u + strlen(naf_hex) / 2u + strlen(impi) / 2u),
                   (unsigned)(strlen(naf_hex) / 2u), naf_hex, (unsigned)(strlen(impi) / 2u), impi);
    return with_response(apdu);
}

static void naf(const char *naf_name)
{
    CHECK_EQ_U(naf_sw(naf_name), 0x9000);
}

/* The MUK ID TLV of clause 4.2.81 for MUK Deletion: 'A0' with '80' Idr and '82' Idi. */
#define FQDN1 "626D73632E6578616D706C652E74657374"
#define FQDN2 "626D7363322E6578616D706C652E74657374"
#define BTID1 "624074"
#define BTID2 "62324074"

static void mbms_card(void)
{
    uint8_t muk[32];
    uint8_t body[URDOS_MBMS_MUK_SIZE];
    urdos_object object;

    start(UST_GBA_MBMS, NAA_IMAGE_GBA | NAA_IMAGE_MBMS);
    bootstrap(&VECTORS[0], "03 624074 02 0001");
    naf("naf_id1");

    /* ---- phase A: the MUK of the first bootstrapping ---- */
    /* MSK Update with the V-bit: the MSK Verification message of the reference behind 'DB'. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk1", 0u), 0x9000);
    CHECK(answered("msk1_ver"));
    /* EF MUK: the MUK ID ("80" B-TID, "82" the NAF's FQDN) and the Time Stamp Counter of the message; the rest 'FF'. */
    CHECK(record_is(naa_tree.muk, 1u, "A0 18 8003" BTID1 "8211" FQDN1 "8104 00000001 FFFFFFFFFFFFFFFF"));
    CHECK(record_is(naa_tree.muk, 2u, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"));
    /* EF MSK: the Key Domain ID, one MSK ID, its TS reset, the 2nd 'FF'. */
    CHECK(record_is(naa_tree.msk, 1u, "00F110 01 00010001 00000000 FFFFFFFFFFFFFFFF"));
    /* The MUK the card keeps is the reference's Ks_int_NAF, in a record's object, as last generated and last used. */
    object = urdos_fs_object_find_variant(&ref_fs, URDOS_OBJECT_MBMS_MUK, naa_tree.usim, 1u);
    CHECK(object != URDOS_OBJECT_NONE && urdos_fs_object_read(&ref_fs, object, body, sizeof(body)));
    CHECK_EQ_U(item("muk1", muk, sizeof(muk)), 32u);
    CHECK(body[URDOS_MBMS_MUK_AT_FLAGS] == (URDOS_MBMS_MUK_GENERATED | URDOS_MBMS_MUK_USED));
    CHECK(memcmp(&body[URDOS_MBMS_MUK_AT_GEN_KEY], muk, 32u) == 0 && memcmp(&body[URDOS_MBMS_MUK_AT_USED_KEY], muk, 32u) == 0);
    CHECK(urdos_fs_object_find_variant(&ref_fs, URDOS_OBJECT_MBMS_MSK, naa_tree.usim, 0u) != URDOS_OBJECT_NONE);
    CHECK_EQ_U(msk_objects(), 1u);

    /* MTK Generation: MTK || Salt for a streaming MTK (TEK+SALT); the TS and SEQl stored. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MTK_GENERATION, "mtk1", 0u), 0x9000);
    CHECK(answered("mtk1_out"));
    CHECK(record_is(naa_tree.msk, 1u, "00F110 01 00010001 00000001 FFFFFFFFFFFFFFFF"));
    /* A counter not after the TS of EF MSK, a fresh MTK ID: '98 65'. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MTK_GENERATION, "mtk1_replay", 0u), 0x9865);
    /* The next counter and MTK ID: the MTK of a download service, no salt. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MTK_GENERATION, "mtk2", 0u), 0x9000);
    CHECK(answered("mtk2_out"));
    /* The same again: its MTK ID is SEQl now ("equal to or lower than SEQl"), '98 65'; a fresh counter with a lower MTK ID too. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MTK_GENERATION, "mtk2", 0u), 0x9865);
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MTK_GENERATION, "mtk_low", 0u), 0x9865);
    /* An MTK ID above SEQu: '98 65'. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MTK_GENERATION, "mtk_high", 0u), 0x9865);

    /* A streaming MSK beside the first, of the same Key Group: the 2nd pair is the first's, with its TS. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk2", 0u), 0x9000);
    CHECK(answered(NULL));
    CHECK(record_is(naa_tree.msk, 1u, "00F110 02 00010002 00000000 00010001 00000002"));
    CHECK_EQ_U(msk_objects(), 2u);
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MTK_GENERATION, "mtk_m2", 0u), 0x9000);
    CHECK(answered("mtk_m2_out"));
    CHECK(record_is(naa_tree.msk, 1u, "00F110 02 00010002 00000001 00010001 00000002"));
    /* A third MSK ID: the older (the first MSK) deleted, its MTKs gone ('6A 88'). */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk3", 0u), 0x9000);
    CHECK(answered(NULL));
    CHECK(record_is(naa_tree.msk, 1u, "00F110 02 00010003 00000000 00010002 00000001"));
    CHECK_EQ_U(msk_objects(), 2u);
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MTK_GENERATION, "mtk_m1_late", 0u), 0x6A88);
    /* A BM-SC solicited pull (Key Number 0, no key): 'DB' and EF MSK as it was. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_pull", 0u), 0x9000);
    CHECK(answered(NULL));
    CHECK(record_is(naa_tree.msk, 1u, "00F110 02 00010003 00000000 00010002 00000001"));
    /* Key Validity data alone for the third MSK, SEQl above SEQu: the MSK invalidated, MTK Generation '69 85'. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_kv", 0u), 0x9000);
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MTK_GENERATION, "mtk_m3", 0u), 0x6985);
    /* An extension of a type the MGV-F does not know, before the Key ID: taken, inside the MAC. The second MSK goes. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_ext", 0u), 0x9000);
    CHECK(record_is(naa_tree.msk, 1u, "00F110 02 00010004 00000000 00010003 00000000"));
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MTK_GENERATION, "mtk_m2", 0u), 0x6A88);
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MTK_GENERATION, "mtk_m4", 0u), 0x9000);
    CHECK(answered("mtk_m4_out"));
    /* The 2nd MSK ID again with its key: it becomes the 1st with its TS, the other the 2nd with its own, its KV new. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_2nd", 0u), 0x9000);
    CHECK(record_is(naa_tree.msk, 1u, "00F110 02 00010003 00000000 00010004 00000001"));
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MTK_GENERATION, "mtk_m3", 0u), 0x9000);
    CHECK(answered("mtk_m3_out"));
    /* The MAC changed, or the ciphered key: '98 62', and nothing stored. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_bad", 1u), 0x9862);
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_bad", 25u), 0x9862);
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MTK_GENERATION, "mtk_m4_late", 3u), 0x9862);
    CHECK(record_is(naa_tree.msk, 1u, "00F110 02 00010003 00000001 00010004 00000001"));
    /* The MTK of the MSK in the 2nd pair: its TS. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MTK_GENERATION, "mtk_m4_late", 0u), 0x9000);
    CHECK(answered("mtk_m4_late_out"));
    CHECK(record_is(naa_tree.msk, 1u, "00F110 02 00010003 00000001 00010004 00000002"));
    /* What the card cannot validate with (TS 33.246 v19.0.0 Annex E): the integrity validation fails, '98 62'. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_nullmac", 0u), 0x9862);
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_aeskw", 0u), 0x9862);
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_ntp", 0u), 0x9862);
    /* Not the data of the mode: the Key Group 0, an MTK message in MSK Update Mode and the reverse, a Key data with an SPI. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_group0", 0u), 0x6700);
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "mtk2", 0u), 0x6700);
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MTK_GENERATION, "msk1", 0u), 0x6700);
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_spi", 0u), 0x6700);
    CHECK(record_is(naa_tree.muk, 1u, "A0 18 8003" BTID1 "8211" FQDN1 "8104 00000007 FFFFFFFFFFFFFFFF"));
    /* The 2nd MSK ID again, its TS not 0 now: it is the 1st with that TS. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_back", 0u), 0x9000);
    CHECK(record_is(naa_tree.msk, 1u, "00F110 02 00010004 00000002 00010003 00000001"));
    /* A second Key Group takes EF MSK's second record; a third finds none empty: '98 66'. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_g2", 0u), 0x9000);
    CHECK(record_is(naa_tree.msk, 2u, "00F110 01 00020001 00000000 FFFFFFFFFFFFFFFF"));
    CHECK_EQ_U(msk_objects(), 3u);
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_g3", 0u), 0x9866);
    CHECK_EQ_U(msk_objects(), 3u);
    CHECK(record_is(naa_tree.muk, 1u, "A0 18 8003" BTID1 "8211" FQDN1 "8104 00000009 FFFFFFFFFFFFFFFF"));

    /* MSK Deletion: the Key Domain ID and Key Group part; the record 'FF' and its MSKs gone. Again: '6A 88'. */
    CHECK_EQ_U(mbms_hex(URDOS_MBMS_MSK_DELETION, "00F110 0002"), 0x9000);
    CHECK(answered(NULL));
    CHECK(record_is(naa_tree.msk, 2u, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"));
    CHECK_EQ_U(msk_objects(), 2u);
    CHECK_EQ_U(mbms_hex(URDOS_MBMS_MSK_DELETION, "00F110 0002"), 0x6A88);
    CHECK_EQ_U(mbms_hex(URDOS_MBMS_MSK_DELETION, "00F111 0001"), 0x6A88);
    CHECK_EQ_U(mbms_hex(URDOS_MBMS_MSK_DELETION, "00F110 00"), 0x6700);
    CHECK_EQ_U(mbms_hex(URDOS_MBMS_MSK_DELETION, "00F110 000100"), 0x6700);

    /* ---- phase B: a second bootstrapping and NAF derivation for the same NAF ---- */
    bootstrap(&VECTORS[1], "04 62324074 02 0001");
    naf("naf_id1");
    /* A message under the last successfully used MUK: '98 65' with no verification message. EF MUK holds the new MUK ID. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_old", 0u), 0x9865);
    CHECK(record_is(naa_tree.muk, 1u, "A0 19 8004" BTID2 "8211" FQDN1 "8104 00000000 FFFFFFFFFFFFFF"));
    /* Its MAC changed: the validation fails first, '98 62'. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_old", 1u), 0x9862);
    /* A MUK ID neither: '6A 88'. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_stranger", 0u), 0x6A88);
    /* The new MUK: taken, with its verification message; the same message again is replayed, '98 65'. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_new", 0u), 0x9000);
    CHECK(answered("msk_new_ver"));
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_new", 0u), 0x9865);
    CHECK(record_is(naa_tree.msk, 1u, "00F110 02 00010005 00000000 00010004 00000002"));
    CHECK_EQ_U(msk_objects(), 2u);

    /* ---- phase C: two more NAFs, EF MUK full, MUK Deletion ---- */
    naf("naf_id2");
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_idi2", 0u), 0x9000);
    CHECK(record_is(naa_tree.muk, 2u, "A0 1A 8004" BTID2 "8212" FQDN2 "8104 00000001 FFFFFFFFFFFF"));
    naf("naf_id3");
    /* A third Idi with both records of EF MUK in use: '98 67'. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_idi3", 0u), 0x9867);
    /* MUK Deletion of the second: the record 'FF', its NAF key and the Ks of its B-TID gone (EF GBANL's record, EF GBABP). */
    CHECK_EQ_U(mbms_hex(URDOS_MBMS_MUK_DELETION, "A0 1A 8004" BTID2 "8212" FQDN2), 0x9000);
    CHECK(answered(NULL));
    CHECK(record_is(naa_tree.muk, 2u, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"));
    CHECK(urdos_fs_object_find_variant(&ref_fs, URDOS_OBJECT_MBMS_MUK, naa_tree.usim, 2u) == URDOS_OBJECT_NONE);
    {
        uint8_t bp[50];
        uint8_t ff[50];

        memset(ff, 0xFF, sizeof(ff));
        CHECK(urdos_fs_read(&ref_fs, naa_tree.gbabp, 0u, bp, sizeof(bp)) && memcmp(bp, ff, sizeof(bp)) == 0);
    }
    /* EF GBANL's record of that NAF_ID 'FF' and its key gone from the GBA object; no Ks for another NAF derivation. */
    CHECK(record_is(naa_tree.gbanl, 2u, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"));
    {
        uint8_t whole[URDOS_GBA_OBJECT_SIZE];
        urdos_object gba = urdos_fs_object_find(&ref_fs, URDOS_OBJECT_GBA, naa_tree.usim);

        CHECK(gba != URDOS_OBJECT_NONE && urdos_fs_object_read(&ref_fs, gba, whole, sizeof(whole)));
        CHECK_EQ_U(whole[URDOS_GBA_AT_SLOTS + URDOS_GBA_SLOT_LEN], 0u);
        CHECK_EQ_U(whole[URDOS_GBA_AT_FLAGS] & URDOS_GBA_KS_VALID, 0u);
    }
    CHECK(naf_sw("naf_id2") != 0x9000u);
    CHECK_EQ_U(mbms_hex(URDOS_MBMS_MUK_DELETION, "A0 1A 8004" BTID2 "8212" FQDN2), 0x6A88);
    /* Not a MUK ID TLV: one octet more, Idi before Idr, an empty Idr. */
    CHECK_EQ_U(mbms_hex(URDOS_MBMS_MUK_DELETION, "A0 1A 8004" BTID2 "8212" FQDN2 "00"), 0x6700);
    CHECK_EQ_U(mbms_hex(URDOS_MBMS_MUK_DELETION, "A0 1A 8212" FQDN2 "8004" BTID2), 0x6700);
    CHECK_EQ_U(mbms_hex(URDOS_MBMS_MUK_DELETION, "A0 16 8000 8212" FQDN2), 0x6700);
    /* The second Idi again: no Ks_int_NAF to check it against and no MUK kept, '69 85'. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_idi2", 0u), 0x6985);
    /* The third finds the emptied record now. */
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_idi3", 0u), 0x9000);
    CHECK(record_is(naa_tree.msk, 2u, "00F110 02 00020002 00000000 00020001 00000000"));
    /* The first NAF's key overwritten in EF GBANL by the administrator: the MUK "shall continue to be available". */
    {
        uint8_t ff[64];

        memset(ff, 0xFF, sizeof(ff));
        CHECK(urdos_fs_write_record(&ref_fs, naa_tree.gbanl, 1u, ff));
    }
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_new2", 0u), 0x9000);
    CHECK(answered(NULL));
    /* An MSK ID with no Key data: 'DB', EF MSK as it was, the counter stored. */
    CHECK(record_is(naa_tree.msk, 1u, "00F110 02 00010006 00000000 00010005 00000000"));
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk_nokey", 0u), 0x9000);
    CHECK(answered(NULL));
    CHECK(record_is(naa_tree.msk, 1u, "00F110 02 00010006 00000000 00010005 00000000"));
    CHECK(record_is(naa_tree.muk, 1u, "A0 19 8004" BTID2 "8211" FQDN1 "8104 00000003 FFFFFFFFFFFFFF"));
    /* No such mode, and nothing after '53': '67 00'. */
    CHECK_EQ_U(mbms_hex(0x00u, "00F110 0001"), 0x6700);
    CHECK_EQ_U(mbms_hex(0x05u, "00F110 0001"), 0x6700);
    CHECK_EQ_U(run_hex("00 89 80 85 02 53 00"), 0x62F3);
    CHECK_EQ_U(run_hex("00 89 A0 85 00"), 0x6700);
}

/* Without service 69 the context is not supported; with it and without EF MSK and EF MUK the card cannot run it. */
static void mbms_card_conditions(void)
{
    start(UST_GBA, NAA_IMAGE_GBA | NAA_IMAGE_MBMS);
    CHECK_EQ_U(mbms_hex(URDOS_MBMS_MSK_DELETION, "00F110 0001"), 0x9864);
    start(UST_GBA_MBMS, NAA_IMAGE_GBA);
    CHECK_EQ_U(mbms_hex(URDOS_MBMS_MSK_DELETION, "00F110 0001"), 0x6F00);
    /* Without GBA's files the MUK cannot be found: '69 85' ("this check cannot be performed"). */
    start(UST_GBA_MBMS, NAA_IMAGE_MBMS);
    CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk1", 0u), 0x6985);
}

/* ---- a power cut through each mode's writes, on every storage with transactions ---- */

static urdos_node usim_file(uint16_t fid)
{
    return urdos_fs_child(&ref_fs, tree.usim, fid);
}

/* The reference image with GBA's and MBMS's files, the first bootstrapping and NAF derivation made by the card's own functions. */
static void cut_start(test_backing backing)
{
    const gba_vector *v = &VECTORS[0];
    uint8_t ck[16];
    uint8_t ik[16];
    uint8_t rand[16];
    uint8_t naf_id[64];
    uint8_t impi[64];
    uint8_t ks_ext[URDOS_GBA_NAF_KEY_LEN];
    uint8_t b_tid[7];
    size_t naf_len = item("naf_id1", naf_id, sizeof(naf_id));
    size_t impi_len = item("impi", impi, sizeof(impi));
    urdos_node gbabp;
    urdos_node gbanl;

    fresh_on(backing, TEST_IMAGE_MBMS);
    gbabp = usim_file(0x6FD6u);
    gbanl = usim_file(0x6FDAu);
    CHECK(gbabp != URDOS_NODE_NONE && gbanl != URDOS_NODE_NONE);
    CHECK_EQ_U(hex_bytes(v->ck, ck, 16u), 16u);
    CHECK_EQ_U(hex_bytes(v->ik, ik, 16u), 16u);
    CHECK_EQ_U(hex_bytes(v->rand, rand, 16u), 16u);
    CHECK_EQ_U(hex_bytes("03624074020001", b_tid, sizeof(b_tid)), 7u);
    test_work_begins();
    CHECK_EQ_U(urdos_gba_ready(&ref_fs, tree.usim, gbabp), URDOS_GBA_OK);
    CHECK_EQ_U(urdos_gba_bootstrapped(&ref_fs, tree.usim, gbabp, ck, ik, rand), URDOS_GBA_OK);
    CHECK(urdos_fs_write(&ref_fs, gbabp, 17u, b_tid, sizeof(b_tid)));
    CHECK_EQ_U(urdos_gba_naf(&ref_fs, tree.usim, gbabp, gbanl, naf_id, naf_len, impi, impi_len, ks_ext), URDOS_GBA_OK);
    test_work_ends();
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
}

typedef struct {
    const char *what;
    uint8_t mode;
    const char *message;  /* an item of the reference, or NULL for `data` */
    const char *data;     /* hex */
    const char *answer;   /* the item behind 'DB', NULL for none */
    unsigned again;       /* the status word of the same command once it has been done */
    uint8_t follow_mode;  /* a command whose answer says the state is whole */
    const char *follow;
    unsigned follow_sw;
} cut_case;

static const cut_case CUTS[] = {
    /* MSK Update: EF MUK's record and the MUK's object made, the MSK's object and EF MSK's record, the TS, the MUK used. */
    { "MSK Update", URDOS_MBMS_MSK_UPDATE, "msk1", NULL, "msk1_ver", 0x9865u, URDOS_MBMS_MTK_GENERATION, "mtk1", 0x9000u },
    /* MTK Generation: EF MSK's TS and the MSK's SEQl. */
    { "MTK Generation", URDOS_MBMS_MTK_GENERATION, "mtk1", NULL, "mtk1_out", 0x9865u, URDOS_MBMS_MTK_GENERATION, "mtk2", 0x9000u },
    /* MSK Deletion: the MSK's object and EF MSK's record. */
    { "MSK Deletion", URDOS_MBMS_MSK_DELETION, NULL, "00F110 0001", NULL, 0x6A88u, URDOS_MBMS_MTK_GENERATION, "mtk1", 0x6A88u },
    /* MUK Deletion: the MUK's object, EF MUK's record, EF GBANL's record, the Ks and EF GBABP. */
    { "MUK Deletion", URDOS_MBMS_MUK_DELETION, NULL, "A0 18 8003" BTID1 "8211" FQDN1, NULL, 0x6A88u, URDOS_MBMS_MSK_UPDATE, "msk1", 0x6985u },
};

static unsigned cut_step(const cut_case *c, uint8_t mode, const char *message, const char *data)
{
    (void)c;
    return (message != NULL) ? mbms_item(mode, message, 0u) : mbms_hex(mode, data);
}

/* The state the case starts from: MSK Update first for all but itself, MTK Generation once for MTK Generation's follow-up. */
static void cut_prepare(size_t which)
{
    if (which != 0u) {
        CHECK_EQ_U(mbms_item(URDOS_MBMS_MSK_UPDATE, "msk1", 0u), 0x9000);
    }
}

static void mbms_power_cut(test_backing backing)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    size_t which;

    for (which = 0u; which < sizeof(CUTS) / sizeof(CUTS[0]); which++) {
        const cut_case *c = &CUTS[which];
        unsigned long total;
        unsigned long cut;
        unsigned nothing = 0u;
        unsigned whole = 0u;

        cut_start(backing);
        cut_prepare(which);
        CHECK(power_cycle());
        memcpy(image, card_flash.bytes, card_flash.api.size);
        CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
        card_flash.ops = 0;
        CHECK_EQ_U(cut_step(c, c->mode, c->message, c->data), 0x9000);
        CHECK(answered(c->answer));
        total = card_flash.ops;
        CHECK(total >= 2u);
        for (cut = 1u; cut <= total; cut++) {
            unsigned first;
            unsigned sw;

            memcpy(card_flash.bytes, image, card_flash.api.size);
            if (!power_cycle()) {
                CHECK(false);
                return;
            }
            CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
            card_flash.ops = 0;
            card_flash.cut_at = cut;
            card_flash.style = CUT_PART;
            card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
            first = cut_step(c, c->mode, c->message, c->data);
            card_flash.cut_at = 0u;
            if (!power_cycle()) {
                CHECK(false);
                return;
            }
            CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
            /* All or nothing: the command again is either done now (nothing was) or answered as done before. */
            sw = cut_step(c, c->mode, c->message, c->data);
            if (sw == 0x9000u) {
                nothing++;
                CHECK(answered(c->answer));
                CHECK(first != 0x9000u);
            } else {
                whole++;
                CHECK_EQ_U(sw, c->again);
            }
            if (sw != 0x9000u && sw != c->again) {
                printf("  %s cut at operation %lu of %lu on %s: %04X\n", c->what, cut, total, test_backing_name(backing), sw);
            }
            CHECK_EQ_U(cut_step(c, c->follow_mode, c->follow, NULL), c->follow_sw);
            CHECK(!card_flash.violation);
        }
        /* A cut before the commit leaves nothing done. */
        CHECK(nothing > 0u);
        CHECK(nothing + whole == total);
    }
}

void test_mbms(void)
{
    unsigned b;

    CHECK(sizeof(VECTORS) / sizeof(VECTORS[0]) >= 2u);
    mikey_tables();
    mikey_functions();
    mikey_parser_refusals();
    mbms_card();
    mbms_card_conditions();
    for (b = 0u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        mbms_power_cut(test_stored_backing(b));
    }
}
