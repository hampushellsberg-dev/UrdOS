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
 * UrdOS tests: a security domain's data and keys. The Data Store and its room (CIC v2.1 clauses 3.2.1 and
 * 3.3.4), STORE DATA processed by the domain itself in DGI and BER-TLV format (GPCS v2.4 clause 11.11, CIC
 * v2.1 clause 5.14), PUT KEY's Extended Format, its chaining and its RSA and ECC keys (GPCS v2.4 clause
 * 11.8), the key information GET DATA gives ('E0', 'E1'), Card Capability Information '67', the recognition
 * data '66' and '2F00', the hashes and the RSA of the crypto library. The handlers are called directly with
 * the urdos_sd_call an SCP03 session fills in; the outside references are Python's cryptography and hashlib
 * and pySim's GlobalPlatform code, which made tests/vectors/sd_keys.inc (tools/vectors/sd_keys.py).
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/applet_rt.h"
#include "urdos/crypto.h"
#include "urdos/platform.h"
#include "urdos/rfm.h"
#include "urdos/sd.h"
#include "urdos/sd_perso.h"
#include "urdos/wipe.h"
#include "../core/src/sd_key.h"
#include "../core/src/sd_load.h"
#include "../core/src/sd_metadata.h"
#include "vectors/sd_keys.inc"
#include "vectors/sd_cmd.inc"
#include "rsa_crt_fault.h"

#define IMAGE (TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_CMD | TEST_IMAGE_SD_PERSO)
#define LEVEL (URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC)
#define MNO 0u
#define SSD 1u

static urdos_sd_call call;
static uint8_t answer[URDOS_RESPONSE_MAX];
static urdos_response resp;
static uint8_t dek[16];
static uint8_t snap[TEST_STORAGE_SIZE];

/* The session's Key-DEK (the MNO-SD's set '30' of the image), deciphering in place (Amendment D v1.1.2 clause 6.2.8). */
static bool dek_decrypt(void *ctx, uint8_t version, uint8_t *data, size_t len)
{
    (void)ctx;
    (void)version;
    return len % 16u == 0u && urdos_aes_cbc(dek, sizeof(dek), true, data, len, data);
}

static void cipher(uint8_t *data, size_t len)
{
    CHECK(urdos_aes_cbc(dek, sizeof(dek), false, data, len, data));
}

static void use(uint8_t domain)
{
    memset(&call, 0, sizeof(call));
    call.transport = URDOS_SD_BY_SCP03;
    call.domain = domain;
    call.key_domain = domain;
    call.key_version = 0x30u;
    call.level = LEVEL;
    call.decrypt_sensitive = dek_decrypt;
    call.ctx = NULL;
    call.response_room = URDOS_RESPONSE_MAX;
    CHECK_EQ_U(hex_bytes(TEST_SCP03_DEK, dek, sizeof(dek)), 16u);
}

static void fresh_perso(void)
{
    fresh_with(IMAGE);
    test_work_begins();
    use(MNO);
}

static unsigned command(urdos_sd_handler *handler, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
    urdos_command cmd;

    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = cla;
    cmd.ins = ins;
    cmd.p1 = p1;
    cmd.p2 = p2;
    cmd.has_p3 = true;
    cmd.data = (len > 0u) ? data : NULL;
    cmd.data_len = (uint16_t)len;
    memset(answer, 0xEEu, sizeof(answer));
    resp.buf = answer;
    resp.len = 0xFFFFu;
    return handler(&card, &call, &cmd, &resp);
}

static unsigned store(uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
    return command(urdos_sd_store_data, 0x80u, 0xE2u, p1, p2, data, len);
}

static unsigned store_hex(uint8_t p1, uint8_t p2, const char *hex)
{
    uint8_t data[600];
    size_t len = hex_bytes(hex, data, sizeof(data));

    return store(p1, p2, data, len);
}

static unsigned put(uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
    return command(urdos_sd_put_key, 0x80u, 0xD8u, p1, p2, data, len);
}

static unsigned get(uint8_t p1, uint8_t p2)
{
    return command(urdos_sd_get_data, 0x80u, 0xCAu, p1, p2, NULL, 0u);
}

static bool answer_is(const char *hex)
{
    uint8_t want[URDOS_RESPONSE_MAX];
    size_t len = hex_bytes(hex, want, sizeof(want));

    return resp.len == len && memcmp(answer, want, len) == 0;
}

/* Whether the answer holds these octets somewhere (a TLV inside a template). */
static bool answer_has(const char *hex)
{
    uint8_t want[URDOS_RESPONSE_MAX];
    size_t len = hex_bytes(hex, want, sizeof(want));
    size_t i;

    for (i = 0u; len != 0u && resp.len != 0xFFFFu && i + len <= resp.len; i++) {
        if (memcmp(&answer[i], want, len) == 0) {
            return true;
        }
    }
    return false;
}

static void snapshot(void)
{
    memcpy(snap, test_store.bytes, sizeof(snap));
}

static bool unchanged(void)
{
    return memcmp(snap, test_store.bytes, sizeof(snap)) == 0;
}

/* A refusal that leaves the storage as it was, octet for octet. */
#define REFUSED(expr, sw)         \
    do {                          \
        snapshot();               \
        CHECK_EQ_U((expr), (sw)); \
        CHECK(unchanged());       \
    } while (0)

/* A DGI as octets: its two-octet identifier, the length (one octet, or 'FF' and two), the value. */
static size_t dgi(uint8_t *to, uint16_t id, const uint8_t *value, size_t len)
{
    size_t n = 0u;

    to[n++] = (uint8_t)(id >> 8);
    to[n++] = (uint8_t)id;
    if (len < 255u) {
        to[n++] = (uint8_t)len;
    } else {
        to[n++] = 0xFFu;
        to[n++] = (uint8_t)(len >> 8);
        to[n++] = (uint8_t)len;
    }
    memcpy(&to[n], value, len);
    return n + len;
}

static size_t dgi_hex(uint8_t *to, uint16_t id, const char *hex)
{
    uint8_t value[300];
    size_t len = hex_bytes(hex, value, sizeof(value));

    return dgi(to, id, value, len);
}

/* ---- A109: the Data Store's room ---- */

static void test_store_room(void)
{
    urdos_sd_store s;
    uint8_t value[255];
    uint8_t got[255];
    size_t len = 0u;
    unsigned i;

    /* CIC v2.1 clause 3.2.1: at least 250 for the ISD; clause 3.3.4: at least 128 for a supplementary domain. */
    CHECK(urdos_sd_store_room(MNO) >= 250u);
    CHECK(urdos_sd_store_room(SSD) >= 128u);
    for (i = 1u; i < URDOS_SD_MAX; i++) {
        CHECK_EQ_U(urdos_sd_store_room((uint8_t)i), urdos_sd_store_room(SSD));
    }
    memset(value, 0x5A, sizeof(value));
    fresh_perso();
    /* "data objects with a length up to 127 bytes" whole on both, under a two-octet tag too. */
    CHECK(urdos_sd_store_load(card.fs, SSD, &s));
    CHECK_EQ_U(urdos_sd_store_put(&s, 0x5F50u, value, 127u), URDOS_SD_STORE_OK);
    CHECK_EQ_U(urdos_sd_store_save(card.fs, &s), URDOS_SD_STORE_OK);
    CHECK(urdos_sd_store_get(card.fs, SSD, 0x5F50u, got, sizeof(got), &len) && len == 127u && memcmp(got, value, 127u) == 0);
    /* The SSD's room after 130: 6 more octets of TLV, then nothing. */
    CHECK(urdos_sd_store_load(card.fs, SSD, &s));
    CHECK_EQ_U(urdos_sd_store_put(&s, 0x42u, value, (size_t)(urdos_sd_store_room(SSD) - 130u - 2u)), URDOS_SD_STORE_OK);
    CHECK_EQ_U(urdos_sd_store_put(&s, 0x45u, value, 0u), URDOS_SD_STORE_FULL);
    /* The ISD: 250 octets of objects in one, and more beside it up to its room. */
    CHECK(urdos_sd_store_load(card.fs, MNO, &s));
    CHECK_EQ_U(urdos_sd_store_put(&s, 0x66u, value, 247u), URDOS_SD_STORE_OK);
    CHECK_EQ_U(urdos_sd_store_save(card.fs, &s), URDOS_SD_STORE_OK);
    CHECK(urdos_sd_store_get(card.fs, MNO, 0x66u, got, sizeof(got), &len) && len == 247u);
    CHECK(urdos_sd_store_load(card.fs, MNO, &s));
    CHECK_EQ_U(urdos_sd_store_put(&s, 0x42u, value, (size_t)(urdos_sd_store_room(MNO) - 250u - 2u)), URDOS_SD_STORE_OK);
    CHECK_EQ_U(urdos_sd_store_put(&s, 0x45u, value, 0u), URDOS_SD_STORE_FULL);
    /* The recorded maximum (CIC v2.1 page 78): shorter, then the maximum again, longer '6A80'. */
    CHECK(urdos_sd_store_load(card.fs, MNO, &s));
    CHECK_EQ_U(urdos_sd_store_put(&s, 0x66u, value, 10u), URDOS_SD_STORE_OK);
    CHECK_EQ_U(urdos_sd_store_put(&s, 0x66u, value, 247u), URDOS_SD_STORE_OK);
    CHECK_EQ_U(urdos_sd_store_put(&s, 0x66u, value, 248u), URDOS_SD_STORE_TOO_LONG);
    /* The objects the domain makes itself (GPCS v2.4 page 222, CIC v2.1 page 77, the card's own) and '85' (no SCP81). */
    {
        static const uint16_t own[] = { 0x00D3u, 0x2F00u, 0xFF21u, 0x00C2u, 0x00C1u, 0x00E0u, 0x00C0u, 0x00CFu, 0x00E1u, 0x00D5u, 0x0067u, 0x00A0u, 0x00A1u };

        for (i = 0u; i < sizeof(own) / sizeof(own[0]); i++) {
            CHECK_EQ_U(urdos_sd_store_put(&s, own[i], value, 1u), URDOS_SD_STORE_REFUSED);
        }
        /* '85' is SCP81's now, held to Amendment B Table 3-4: one octet of '5A' is no such value. */
        CHECK_EQ_U(urdos_sd_store_put(&s, 0x0085u, value, 1u), URDOS_SD_STORE_MALFORMED);
        /* A tag of three octets, a two-octet one that is none. */
        CHECK_EQ_U(urdos_sd_store_put(&s, 0x1F00u | 0x80u, value, 1u), URDOS_SD_STORE_NOT_SUPPORTED);
        CHECK_EQ_U(urdos_sd_store_put(&s, 0x001Fu, value, 1u), URDOS_SD_STORE_MALFORMED);
    }
    /* A store whose record is broken is no store: a count beyond its objects. */
    CHECK(urdos_sd_store_load(card.fs, MNO, &s));
    s.raw[0] = 0xFFu;
    s.changed = true;
    CHECK_EQ_U(urdos_sd_store_save(card.fs, &s), URDOS_SD_STORE_OK);
    CHECK(!urdos_sd_store_load(card.fs, MNO, &s));
    test_work_ends();
}

/* ---- the DGI table, transcribed again ---- */

static void test_dgi_table(void)
{
    static const struct {
        uint16_t dgi;
        bool ciphered;
        uint8_t component;
        bool taken;
    } rows[] = {
        { 0x00CFu, false, 0x00u, true },  { 0x9F70u, false, 0x00u, true },  { 0x0070u, false, 0x00u, true },
        { 0x7F0Du, false, 0x00u, true },  { 0x00B9u, false, 0x00u, true },  { 0x8113u, true, 0x88u, true },
        { 0x0010u, false, 0xA1u, true },  { 0x0011u, false, 0xA0u, true },  { 0x8112u, true, 0xA3u, true },
        { 0x8121u, true, 0xA6u, true },   { 0x8122u, true, 0xA8u, true },   { 0x8123u, true, 0xA7u, true },
        { 0x8124u, true, 0xA5u, true },   { 0x8125u, true, 0xA4u, true },   { 0x0030u, false, 0xB2u, false },
        { 0x0031u, false, 0xB3u, false }, { 0x0032u, false, 0xB4u, false }, { 0x0033u, false, 0xB5u, false },
        { 0x0034u, false, 0xB6u, false }, { 0x0035u, false, 0xB7u, false }, { 0x0036u, false, 0xB0u, true },
        { 0x8137u, true, 0xB1u, true },
        /* GP Amendment A v1.2 clause 3.3.2 ('7F21'), Tables 3-16 ('00A6') and 3-26 ('7F49'). */
        { 0x7F21u, false, 0x00u, true },  { 0x00A6u, false, 0x00u, true },  { 0x7F49u, false, 0x00u, true },
        { 0x8010u, true, 0x00u, true },
    };
    urdos_sd_dgi_row row;
    unsigned i;
    unsigned found = 0u;

    CHECK_EQ_U(sizeof(rows) / sizeof(rows[0]), URDOS_SD_DGI_COUNT);
    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        CHECK(urdos_sd_dgi_of(rows[i].dgi, &row));
        CHECK(row.ciphered == rows[i].ciphered && row.component == rows[i].component && row.taken == rows[i].taken);
    }
    for (i = 0u; i < 0x10000u; i++) {
        found += urdos_sd_dgi_of((uint16_t)i, &row) ? 1u : 0u;
    }
    CHECK_EQ_U(found, URDOS_SD_DGI_COUNT);
    /* Table 11-16 against its use, and Table B-2 against the curves the card knows. */
    CHECK_EQ_U(urdos_gp_key_type_use(0x88u), URDOS_KEY_TYPE_USED);
    for (i = 0xA0u; i <= 0xA8u; i++) {
        CHECK_EQ_U(urdos_gp_key_type_use((uint8_t)i), URDOS_KEY_TYPE_USED);
    }
    CHECK_EQ_U(urdos_gp_key_type_use(0xB0u), URDOS_KEY_TYPE_USED);
    CHECK_EQ_U(urdos_gp_key_type_use(0xB1u), URDOS_KEY_TYPE_USED);
    CHECK_EQ_U(urdos_gp_key_type_use(0xF0u), URDOS_KEY_TYPE_USED);
    for (i = 0xB2u; i <= 0xB9u; i++) {
        CHECK_EQ_U(urdos_gp_key_type_use((uint8_t)i), URDOS_KEY_TYPE_REFUSED);
    }
    /* DES ('80') as triple DES at the places urdos_sd_des_key_allowed names; '82' stays reserved. */
    CHECK_EQ_U(urdos_gp_key_type_use(0x80u), URDOS_KEY_TYPE_USED);
    CHECK_EQ_U(urdos_gp_key_type_use(0x82u), URDOS_KEY_TYPE_REFUSED);
    /* The PSK TLS key of SCP81, at its versions alone (urdos_sd_key_check). */
    CHECK_EQ_U(urdos_gp_key_type_use(0x85u), URDOS_KEY_TYPE_USED);
    CHECK_EQ_U(urdos_gp_key_type_use(0xFFu), URDOS_KEY_TYPE_REFUSED);
    {
        static const uint8_t curves[10] = { URDOS_CURVE_CHECKED, URDOS_CURVE_REFUSED, URDOS_CURVE_REFUSED, URDOS_CURVE_CHECKED,
                                            URDOS_CURVE_LENGTHS_ONLY, URDOS_CURVE_REFUSED, URDOS_CURVE_REFUSED, URDOS_CURVE_REFUSED,
                                            URDOS_CURVE_REFUSED, URDOS_CURVE_REFUSED };

        for (i = 0u; i < 10u; i++) {
            CHECK_EQ_U(urdos_gp_curve_use((uint16_t)i), curves[i]);
        }
        CHECK_EQ_U(urdos_gp_curve_use(0x0Au), URDOS_CURVE_REFUSED);
        CHECK_EQ_U(urdos_gp_curve_use(0x60u), URDOS_CURVE_REFUSED);
        CHECK_EQ_U(urdos_gp_curve_use(0xE000u), URDOS_CURVE_REFUSED);
    }
}

/* ---- A98: STORE DATA's DGIs ---- */

static void test_store_data_dgis(void)
{
    uint8_t data[600];
    size_t n;
    unsigned v;

    fresh_perso();
    /* '00CF': ten octets, into the Data Store as 'CF', which GET DATA gives back (CIC v2.1 clause 5.14.3). */
    n = dgi_hex(data, 0x00CFu, "0102030405060708090A");
    CHECK_EQ_U(store(0x88u, 0x00u, data, n), URDOS_SW_OK);
    CHECK_EQ_U(get(0x00u, 0xCFu), URDOS_SW_OK);
    CHECK(answer_is("CF0A0102030405060708090A"));
    n = dgi_hex(data, 0x00CFu, "010203040506070809");
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
    /* '9F70' of the ISD: Table 11-6's values '69 85' (the card stays SECURED), another '6A86'; a length of 2 '6A80'. */
    for (v = 0u; v < 256u; v++) {
        uint8_t state = (uint8_t)v;
        bool coded = v == 0x01u || v == 0x07u || v == 0x0Fu || v == 0x7Fu || v == 0xFFu;

        n = dgi(data, 0x9F70u, &state, 1u);
        REFUSED(store(0x88u, 0x00u, data, n), coded ? URDOS_SW_CONDITIONS_NOT_SATISFIED : URDOS_SW_INCORRECT_P1P2);
    }
    n = dgi_hex(data, 0x9F70u, "0F0F");
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
    /* '9F70' of a supplementary domain (Figure 5-3): SELECTABLE to PERSONALIZED with its key set, then LOCKED. */
    use(SSD);
    n = dgi_hex(data, 0x9F70u, "07");
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    n = dgi_hex(data, 0x9F70u, "05");
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_INCORRECT_P1P2);
    n = dgi_hex(data, 0x9F70u, "0F");
    CHECK_EQ_U(store(0x88u, 0x00u, data, n), URDOS_SW_OK);
    {
        urdos_sd sd;

        CHECK(urdos_sd_read(card.fs, SSD, &sd) && sd.life_cycle == 0x0Fu);
        n = dgi_hex(data, 0x9F70u, "8F");
        CHECK_EQ_U(store(0x88u, 0x00u, data, n), URDOS_SW_OK);
        CHECK(urdos_sd_read(card.fs, SSD, &sd) && sd.life_cycle == 0x8Fu);
    }
    use(MNO);
    /* '0070': objects into the Data Store; 'E0', 'C0', 'C1', 'CF' '6A80'; nothing of a refused DGI stays. */
    n = dgi_hex(data, 0x0070u, "4203891234" "450401020304");
    CHECK_EQ_U(store(0x88u, 0x00u, data, n), URDOS_SW_OK);
    CHECK_EQ_U(get(0x00u, 0x42u), URDOS_SW_OK);
    CHECK(answer_is("4203891234"));
    {
        static const char *const own[] = { "E00100", "C00100", "C10100", "CF0100" };

        for (v = 0u; v < 4u; v++) {
            char hex[64];

            strcpy(hex, "5F500101");
            strcat(hex, own[v]);
            n = dgi_hex(data, 0x0070u, hex);
            REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
        }
    }
    n = dgi_hex(data, 0x0070u, "42");
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
    /* Two DGIs, the second refused: the first is not kept either ("no data have been modified"). */
    n = dgi_hex(data, 0x0070u, "5F200103");
    n += dgi_hex(&data[n], 0x00CFu, "01");
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
    /* '4F': the ISD's AID becomes it (5 to 16 octets, none of the eUICC's, no other domain's); a supplementary domain's '6A80'. */
    n = dgi_hex(data, 0x0070u, "4F04A0000001");
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
    n = dgi_hex(data, 0x0070u, "4F08A000000151000001");
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
    n = dgi_hex(data, 0x0070u, "4F10A0000005591010FFFFFFFF8900000100");
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
    n = dgi_hex(data, 0x0070u, "4F07A0000001519999");
    CHECK_EQ_U(store(0x88u, 0x00u, data, n), URDOS_SW_OK);
    {
        urdos_sd sd;

        CHECK(urdos_sd_read(card.fs, MNO, &sd) && sd.aid_len == 7u && sd.aid[6] == 0x99u);
    }
    use(SSD);
    n = dgi_hex(data, 0x0070u, "4F07A0000001519998");
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
    use(MNO);
    /* '7F0D' (GPCS v2.4 clause 11.11.4.3): an SCP03 set that is there and whole; '6985' otherwise; GET DATA 'D5' gives it. */
    n = dgi_hex(data, 0x7F0Du, "31");
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    n = dgi_hex(data, 0x7F0Du, "02");
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    n = dgi_hex(data, 0x7F0Du, "3030");
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
    n = dgi_hex(data, 0x7F0Du, "30");
    CHECK_EQ_U(store(0x88u, 0x00u, data, n), URDOS_SW_OK);
    CHECK_EQ_U(urdos_sd_default_kvn(card.fs, MNO), 0x30u);
    CHECK_EQ_U(get(0x00u, 0xD5u), URDOS_SW_OK);
    CHECK(answer_is("D50130"));
    /* DGIs the card does not have, or takes no part of here: '6A88'. */
    n = dgi_hex(data, 0x7F0Eu, "00");
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    n = dgi_hex(data, 0x0030u, "00");
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    /* A key value DGI with no '00B9' before it. */
    n = dgi_hex(data, 0x8113u, "00000000000000000000000000000000");
    REFUSED(store(0xA8u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
    test_work_ends();
}

/* ---- the command: P1, P2, the session, the formats, a value over several commands ---- */

static void test_store_data_command(void)
{
    uint8_t data[600];
    uint8_t value[300];
    size_t n;
    unsigned v;

    fresh_perso();
    n = dgi_hex(data, 0x0070u, "4201AA");
    /* Table 11-89 whole: b7 b6 '10' and b5 b4 '11' RFU '6A86'; b5 b4 '00' '6A80'; b3 b2 ignored; b8 more or last. */
    for (v = 0u; v < 256u; v++) {
        unsigned want;
        uint8_t cipher_bits = (uint8_t)(v & 0x60u);
        uint8_t format = (uint8_t)(v & 0x18u);

        urdos_sd_perso_clear(&card);
        if (cipher_bits == 0x40u || format == 0x18u) {
            want = URDOS_SW_INCORRECT_P1P2;
        } else if (format == 0x00u || (format == 0x10u && cipher_bits != 0u) || cipher_bits == 0x60u) {
            want = URDOS_SW_INCORRECT_DATA;
        } else if (format == 0x10u) {
            /*
             * Read as BER-TLV, '00 70 03 ...' is a tag '00' whose value of '70' octets goes on in the next command: kept for
             * it in a sequence that goes on, an incomplete object at the last block ('6A80').
             */
            want = ((v & 0x80u) != 0u) ? URDOS_SW_INCORRECT_DATA : URDOS_SW_OK;
        } else {
            want = URDOS_SW_OK;
        }
        CHECK_EQ_U(store((uint8_t)v, 0x00u, data, n), want);
    }
    urdos_sd_perso_clear(&card);
    /* The block numbers: '00' first, then each one more; out of sequence '6A86', and the sequence starts again at '00'. */
    CHECK_EQ_U(store(0x08u, 0x00u, data, n), URDOS_SW_OK);
    CHECK_EQ_U(store(0x08u, 0x01u, data, n), URDOS_SW_OK);
    CHECK_EQ_U(store(0x08u, 0x03u, data, n), URDOS_SW_INCORRECT_P1P2);
    CHECK_EQ_U(store(0x88u, 0x01u, data, n), URDOS_SW_INCORRECT_P1P2);
    CHECK_EQ_U(store(0x88u, 0x00u, data, n), URDOS_SW_OK);
    /* A 257th block is none. */
    for (v = 0u; v < 255u; v++) {
        CHECK_EQ_U(store(0x08u, (uint8_t)v, data, n), URDOS_SW_OK);
    }
    CHECK_EQ_U(store(0x08u, 0xFFu, data, n), URDOS_SW_INCORRECT_P1P2);
    /* Another command ends the sequence (GPCS v2.4 clause 11.1.5.1), so do the channel's end and a reset. */
    CHECK_EQ_U(store(0x08u, 0x00u, data, n), URDOS_SW_OK);
    urdos_sd_perso_command(&card, card.channel, (int)URDOS_RAM_GET_DATA_CASE_2);
    CHECK_EQ_U(store(0x08u, 0x01u, data, n), URDOS_SW_INCORRECT_P1P2);
    CHECK_EQ_U(store(0x08u, 0x00u, data, n), URDOS_SW_OK);
    urdos_sd_perso_channel_end(&card, card.channel);
    CHECK_EQ_U(store(0x08u, 0x01u, data, n), URDOS_SW_INCORRECT_P1P2);
    /* GET RESPONSE on the channel (a block's R-MAC under T = 0) does not end it; on another channel, any command does. */
    CHECK_EQ_U(store(0x08u, 0x00u, data, n), URDOS_SW_OK);
    urdos_sd_perso_apdu(&card, card.channel, 0xC0u, (int)URDOS_RAM_COUNT);
    CHECK_EQ_U(store(0x08u, 0x01u, data, n), URDOS_SW_OK);
    urdos_sd_perso_apdu(&card, (uint8_t)(card.channel + 1u), 0xC0u, (int)URDOS_RAM_COUNT);
    CHECK_EQ_U(store(0x08u, 0x02u, data, n), URDOS_SW_INCORRECT_P1P2);
    urdos_sd_perso_clear(&card);
    /* No C-MAC: '6982' (CIC v2.1 clause 5.14.1); an ISO class '6E00'; no data '6A80'. */
    call.level = URDOS_SCP03_AUTHENTICATED;
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_SECURITY_NOT_SATISFIED);
    call.level = LEVEL;
    REFUSED(command(urdos_sd_store_data, 0x00u, 0xE2u, 0x88u, 0x00u, data, n), URDOS_SW_CLA_NOT_SUPPORTED);
    REFUSED(store(0x88u, 0x00u, NULL, 0u), URDOS_SW_INCORRECT_DATA);
    /* The decoders: one octet, a cut head, a value longer than the field at the last block. */
    REFUSED(store_hex(0x88u, 0x00u, "00"), URDOS_SW_INCORRECT_DATA);
    REFUSED(store_hex(0x88u, 0x00u, "0070"), URDOS_SW_INCORRECT_DATA);
    REFUSED(store_hex(0x88u, 0x00u, "0070FF00"), URDOS_SW_INCORRECT_DATA);
    REFUSED(store_hex(0x88u, 0x00u, "007005420142"), URDOS_SW_INCORRECT_DATA);
    /* The TLV format: objects into the Data Store as DGI '0070' has them. */
    CHECK_EQ_U(store_hex(0x90u, 0x00u, "45020102"), URDOS_SW_OK);
    CHECK_EQ_U(get(0x00u, 0x45u), URDOS_SW_OK);
    CHECK(answer_is("45020102"));
    REFUSED(store_hex(0x90u, 0x00u, "D30101"), URDOS_SW_INCORRECT_DATA);
    /* A DGI whose value goes on in the next command (CIC v2.1 page 76): kept whole at its end, refused if the sequence ends first. */
    memset(value, 0x33, sizeof(value));
    value[0] = 0x5Fu;
    value[1] = 0x50u;
    value[2] = 0x81u;
    value[3] = 0x80u;
    n = dgi(data, 0x0070u, value, 4u + 128u);
    CHECK_EQ_U(store(0x08u, 0x00u, data, 60u), URDOS_SW_OK);
    CHECK_EQ_U(store(0x88u, 0x01u, &data[60], n - 60u), URDOS_SW_OK);
    CHECK_EQ_U(get(0x5Fu, 0x50u), URDOS_SW_OK);
    CHECK(resp.len == 4u + 128u && answer[4] == 0x33u);
    REFUSED(store(0x88u, 0x00u, data, 60u), URDOS_SW_INCORRECT_DATA);
    test_work_ends();
}

/* ---- The SD Administration Session Parameters of SCP81 in the Data Store ---- */

/* TCA test specification v3.4 PE-SecurityDomain-MNO-SD-5's sdPersoData, DGI '0070' with the '85' of 172 octets (as tests/test_scp81.c has it). */
#define GP7_MNO_SD_5_PERSO                                                                                                    \
    "0070AF8581AC842535070200000300000239020578470A0947534D4165554943433C03021F413E05217F000001850A0650534B49443102400189778A096C" \
    "6F63616C686F73748B582F2F73652D69642F6569642F30303633363835363030303030303030303030303030303030303030303737373B2F2F61612D69" \
    "642F6169642F413030303030303031382F34333444303830393041304230433030303030308C102F67736D612F61646D696E6167656E74"

/*
 * GP Amendment B v1.2 clause 3.8 (page 30): '85' sets the whole, 'A5' replaces or removes ("length set to 0") sub-TLVs,
 * '85' and 'A5' inside it "mutually exclusive", '85' of null length removes the set; "spanning across (at least) two
 * consecutive STORE DATA commands". The MNO-SD (the ISD, 256 octets of room) holds MNO-SD-5's 172; SSD 1 (136) cannot.
 */
static void test_store_scp81_parameters(void)
{
    uint8_t perso[200];
    uint8_t got[260];
    uint16_t got_len = 0u;
    size_t len = 0u;
    size_t n = hex_bytes(GP7_MNO_SD_5_PERSO, perso, sizeof(perso));
    uint8_t data[200];
    size_t m;

    CHECK_EQ_U(n, 178u);
    fresh_perso();
    CHECK_EQ_U(urdos_sd_store_dgis(card.fs, MNO, perso, n), URDOS_SD_STORE_OK);
    CHECK(urdos_sd_scp81_parameters(&card, MNO, 0x85u, got, sizeof(got), &got_len) && got_len == 172u);
    CHECK(memcmp(got, &perso[6], 172u) == 0);
    /* 'A5' removing '84' (37 octets with its head): the rest stays, in order. */
    m = hex_bytes("A5028400", data, sizeof(data));
    CHECK_EQ_U(urdos_sd_store_tlvs(card.fs, MNO, data, m), URDOS_SD_STORE_OK);
    CHECK(urdos_sd_scp81_parameters(&card, MNO, 0x85u, got, sizeof(got), &got_len) && got_len == 172u - 39u);
    CHECK(memcmp(got, &perso[6 + 39], 172u - 39u) == 0);
    /* 'A5' bringing an Extended Security parameters 'A5' beside the kept '85': both, refused, nothing changed. */
    m = hex_bytes("A509 A507 85050150024001", data, sizeof(data));
    CHECK_EQ_U(urdos_sd_store_tlvs(card.fs, MNO, data, m), URDOS_SD_STORE_MALFORMED);
    CHECK(urdos_sd_scp81_parameters(&card, MNO, 0x85u, got, sizeof(got), &got_len) && got_len == 172u - 39u);
    /* A '85' that is no Table 3-4 value; then '85' of null length removes the set. */
    m = hex_bytes("8503 990100", data, sizeof(data));
    CHECK_EQ_U(urdos_sd_store_tlvs(card.fs, MNO, data, m), URDOS_SD_STORE_MALFORMED);
    m = hex_bytes("8500", data, sizeof(data));
    CHECK_EQ_U(urdos_sd_store_tlvs(card.fs, MNO, data, m), URDOS_SD_STORE_OK);
    CHECK(!urdos_sd_scp81_parameters(&card, MNO, 0x85u, got, sizeof(got), &got_len) && got_len == 0u);
    CHECK(!urdos_sd_store_get(card.fs, MNO, 0x85u, got, sizeof(got), &len));
    /* SSD 1: 136 octets of room, no place for 172 ('6A84'). */
    CHECK_EQ_U(urdos_sd_store_dgis(card.fs, 1u, perso, n), URDOS_SD_STORE_FULL);
    test_work_ends();
    /* The '85' TLV in two STORE DATA commands of the TLV format (P1 '10', then '90'). */
    fresh_perso();
    CHECK_EQ_U(store(0x10u, 0x00u, &perso[3], 100u), URDOS_SW_OK);
    CHECK_EQ_U(store(0x90u, 0x01u, &perso[103], n - 103u), URDOS_SW_OK);
    CHECK(urdos_sd_scp81_parameters(&card, MNO, 0x85u, got, sizeof(got), &got_len) && got_len == 172u);
    CHECK(memcmp(got, &perso[6], 172u) == 0);
    test_work_ends();
    printf("sd_perso: SCP81's '85' in the Data Store, 'A5' updates, null length removal, 172 octets over two commands\n");
}

/* ---- A98, A23: the keys of DGI '00B9' ---- */

/*
 * A PSK TLS key by STORE DATA, GP Amendment B v1.2 Tables 3-14 and 3-15: its CRT in '00B9' (usage
 * '3C', type '85', length, KID, KVN '40', KCV, the KCV algorithm '10', '11' or none) and its
 * value ciphered in '8113'. The check values are tools/vectors/sd_cmd.py's (hashlib and Python's
 * cryptography). A KCV of the other algorithm '6982'; an algorithm '12' and a PSK at '31' '6A80'.
 */
static void test_store_data_psk(void)
{
    static const char *const forms[3] = { "", "850110", "850111" };
    uint8_t data[300];
    uint8_t key[32];
    uint8_t block[32];
    uint8_t kcv10[3];
    uint8_t kcv11[3];
    uint8_t got[64];
    uint8_t type = 0u;
    uint8_t got_len = 0u;
    char crt[120];
    size_t n;
    unsigned f;

    CHECK_EQ_U(hex_bytes(SD_PSK32, key, sizeof(key)), 32u);
    CHECK_EQ_U(hex_bytes(SD_PSK32_KCV10, kcv10, sizeof(kcv10)), 3u);
    CHECK_EQ_U(hex_bytes(SD_PSK32_KCV11, kcv11, sizeof(kcv11)), 3u);
    for (f = 0u; f < 3u; f++) {
        const uint8_t *k = (f == 2u) ? kcv11 : kcv10;
        unsigned v;

        for (v = 0u; v < 2u; v++) {
            const uint8_t *use_kcv = (v == 0u) ? k : ((f == 2u) ? kcv10 : kcv11);

            fresh_perso();
            snprintf(crt, sizeof(crt), "B9%02X 95013C 800185 810120 820101 830140 8403%02X%02X%02X %s",
                     (unsigned)(20u + ((f == 0u) ? 0u : 3u)), use_kcv[0], use_kcv[1], use_kcv[2], forms[f]);
            n = dgi_hex(data, 0x00B9u, crt);
            memcpy(block, key, 32u);
            cipher(block, 32u);
            n += dgi(&data[n], 0x8113u, block, 32u);
            if (v == 0u) {
                CHECK_EQ_U(store(0xA8u, 0x00u, data, n), URDOS_SW_OK);
                CHECK(urdos_sd_scp81_key(&card, MNO, 0x40u, 0x01u, &type, got, sizeof(got), &got_len));
                CHECK(type == 0x85u && got_len == 32u && memcmp(got, key, 32u) == 0);
            } else {
                REFUSED(store(0xA8u, 0x00u, data, n), URDOS_SW_SECURITY_NOT_SATISFIED);
            }
            test_work_ends();
        }
    }
    fresh_perso();
    snprintf(crt, sizeof(crt), "B917 95013C 800185 810120 820101 830140 8403%02X%02X%02X 850112", kcv10[0], kcv10[1], kcv10[2]);
    n = dgi_hex(data, 0x00B9u, crt);
    memcpy(block, key, 32u);
    cipher(block, 32u);
    n += dgi(&data[n], 0x8113u, block, 32u);
    REFUSED(store(0xA8u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
    snprintf(crt, sizeof(crt), "B914 95013C 800185 810120 820101 830131 8403%02X%02X%02X", kcv10[0], kcv10[1], kcv10[2]);
    n = dgi_hex(data, 0x00B9u, crt);
    n += dgi(&data[n], 0x8113u, block, 32u);
    REFUSED(store(0xA8u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
    test_work_ends();
    urdos_wipe(key, sizeof(key));
    printf("sd_perso: a PSK TLS key by STORE DATA ('00B9' and '8113'), its KCV of algorithm '10' or '11'\n");
}

/*
 * One AES-128 key of an SCP03 set by STORE DATA, a whole sequence of its own: its CRT in '00B9' (Table 11-92: usage '14',
 * type '88', length 16, the KID and KVN, the check value of GPCS v2.4 clause B.6 computed here) and its value in '8113',
 * ciphered under the session's DEK.
 */
static unsigned store_aes_key(uint8_t kvn, uint8_t kid, uint8_t fill)
{
    uint8_t data[80];
    uint8_t crt[24];
    uint8_t key[16];
    uint8_t block[16];
    uint8_t ones[16];
    size_t n;

    memset(key, fill, sizeof(key));
    memset(ones, 0x01, sizeof(ones));
    CHECK(urdos_aes_cbc(key, sizeof(key), false, ones, sizeof(ones), block));
    crt[0] = 0xB9u;
    crt[1] = 20u;
    memcpy(&crt[2], (const uint8_t[]){ 0x95, 0x01, 0x14, 0x80, 0x01, 0x88, 0x81, 0x01, 0x10, 0x82, 0x01, 0x00, 0x83, 0x01, 0x00, 0x84, 0x03 },
           17u);
    crt[13] = kid;
    crt[16] = kvn;
    memcpy(&crt[19], block, 3u);
    n = dgi(data, 0x00B9u, crt, 22u);
    memcpy(block, key, sizeof(block));
    cipher(block, sizeof(block));
    n += dgi(&data[n], 0x8113u, block, sizeof(block));
    return store(0xA8u, 0x00u, data, n);
}

static unsigned store_aes_set(uint8_t kvn, uint8_t fill)
{
    unsigned sw = URDOS_SW_OK;
    uint8_t kid;

    for (kid = 1u; sw == URDOS_SW_OK && kid <= 3u; kid++) {
        sw = store_aes_key(kvn, kid, (uint8_t)(fill + kid));
    }
    return sw;
}

static unsigned delete_set(uint8_t kvn)
{
    return command(urdos_sd_delete, 0x80u, 0xE4u, 0x00u, 0x00u, (const uint8_t[]){ 0xD2, 0x01, kvn }, 3u);
}

/*
 * A276: the Default Key Set of CIC v2.1 clause 3.2.5.4 (page 26; 3.3.5.4 for a supplementary domain) after STORE
 * DATA's key DGIs and DELETE [key]. "Initially, the Default Key Set is the first Secure Channel Key Set loaded": a
 * domain whose first set is '32' keeps it the default when '30' comes after it, by STORE DATA as by PUT KEY; a key
 * replaced in a complete set changes nothing; "the Default Key Set may be deleted": its mark goes with it, the lowest
 * complete set is the default then, and a set made again at the deleted KVN is not the default by an old mark.
 */
static void test_store_data_default_key_set(void)
{
    fresh_perso();
    use(SSD);
    CHECK_EQ_U(urdos_sd_default_kvn(card.fs, SSD), 0u);
    /* The image's SCP03 sets of the domain deleted first, so that '32' is the first set loaded. */
    for (unsigned v = 0x30u; v <= 0x3Fu; v++) {
        if (urdos_sd_keyset_present(card.fs, SSD, (uint8_t)v)) {
            CHECK_EQ_U(delete_set((uint8_t)v), URDOS_SW_OK);
        }
    }
    CHECK_EQ_U(urdos_sd_default_kvn(card.fs, SSD), 0u);
    /* Two keys of '32': no complete set yet, no mark. */
    CHECK_EQ_U(store_aes_key(0x32u, 1u, 0x41u), URDOS_SW_OK);
    CHECK_EQ_U(store_aes_key(0x32u, 2u, 0x42u), URDOS_SW_OK);
    CHECK_EQ_U(urdos_sd_default_kvn(card.fs, SSD), 0u);
    CHECK_EQ_U(store_aes_key(0x32u, 3u, 0x43u), URDOS_SW_OK);
    CHECK_EQ_U(get(0x00u, 0xD5u), URDOS_SW_OK);
    CHECK(answer_is("D50132"));
    /* '30' after it: '32' stays the default, marked so. */
    CHECK_EQ_U(store_aes_set(0x30u, 0x50u), URDOS_SW_OK);
    CHECK_EQ_U(urdos_sd_default_kvn(card.fs, SSD), 0x32u);
    CHECK_EQ_U(get(0x00u, 0xD5u), URDOS_SW_OK);
    CHECK(answer_is("D50132"));
    /* A key of '30' replaced: nothing changes. */
    CHECK_EQ_U(store_aes_key(0x30u, 2u, 0x5Au), URDOS_SW_OK);
    CHECK_EQ_U(urdos_sd_default_kvn(card.fs, SSD), 0x32u);
    /* '32' deleted whole: the mark goes, '30' is the default. */
    CHECK_EQ_U(delete_set(0x32u), URDOS_SW_OK);
    CHECK_EQ_U(urdos_sd_default_kvn(card.fs, SSD), 0u);
    CHECK_EQ_U(get(0x00u, 0xD5u), URDOS_SW_OK);
    CHECK(answer_is("D50130"));
    /* '32' made again: not the first loaded, so not the default. */
    CHECK_EQ_U(store_aes_set(0x32u, 0x60u), URDOS_SW_OK);
    CHECK_EQ_U(get(0x00u, 0xD5u), URDOS_SW_OK);
    CHECK(answer_is("D50130"));
    /* A key of the unmarked default replaced, a set above it there: nothing moves, nothing is marked. */
    CHECK_EQ_U(store_aes_key(0x30u, 1u, 0x77u), URDOS_SW_OK);
    CHECK_EQ_U(urdos_sd_default_kvn(card.fs, SSD), 0u);
    CHECK_EQ_U(get(0x00u, 0xD5u), URDOS_SW_OK);
    CHECK(answer_is("D50130"));
    /* A set that is not the default deleted: the default stays; with '33' made and '30' deleted, '33' is the one left. */
    CHECK_EQ_U(delete_set(0x32u), URDOS_SW_OK);
    CHECK_EQ_U(get(0x00u, 0xD5u), URDOS_SW_OK);
    CHECK(answer_is("D50130"));
    CHECK_EQ_U(store_aes_set(0x33u, 0x70u), URDOS_SW_OK);
    CHECK_EQ_U(delete_set(0x30u), URDOS_SW_OK);
    CHECK_EQ_U(get(0x00u, 0xD5u), URDOS_SW_OK);
    CHECK(answer_is("D50133"));
    /* '33', the default by the lowest-set rule alone, stays it when '31' is loaded below it: it is marked. */
    CHECK_EQ_U(store_aes_set(0x31u, 0x10u), URDOS_SW_OK);
    CHECK_EQ_U(urdos_sd_default_kvn(card.fs, SSD), 0x33u);
    CHECK_EQ_U(get(0x00u, 0xD5u), URDOS_SW_OK);
    CHECK(answer_is("D50133"));
    /* '31', not the default, deleted whole: the mark of '33' stays. */
    CHECK_EQ_U(delete_set(0x31u), URDOS_SW_OK);
    CHECK_EQ_U(urdos_sd_default_kvn(card.fs, SSD), 0x33u);
    /* With '31' there again below it, one key of '33' deleted ('D0' and 'D2'): the set is still there, and so is its mark. */
    CHECK_EQ_U(store_aes_set(0x31u, 0x18u), URDOS_SW_OK);
    CHECK_EQ_U(command(urdos_sd_delete, 0x80u, 0xE4u, 0x00u, 0x00u, (const uint8_t[]){ 0xD0, 0x01, 0x03, 0xD2, 0x01, 0x33 }, 6u), URDOS_SW_OK);
    CHECK_EQ_U(urdos_sd_default_kvn(card.fs, SSD), 0x33u);
    use(MNO);
    test_work_ends();
}

static void test_store_data_keys(void)
{
    uint8_t data[700];
    uint8_t key[16];
    uint8_t block[300];
    uint8_t crt[200];
    size_t n;
    size_t c;

    fresh_perso();
    CHECK_EQ_U(hex_bytes(V_AES_KEY, key, sizeof(key)), 16u);
    /* Table 11-92: one CRT made by pySim (KID 1, KVN '31', C-MAC usage), its key in '8113' ciphered under the session's DEK. */
    c = 0u;
    crt[c++] = 0xB9u;
    crt[c] = (uint8_t)hex_bytes(V_CRT_AES_31_1, &crt[c + 1u], sizeof(crt) - 2u);
    c += 1u + crt[c];
    n = dgi(data, 0x00B9u, crt, c);
    memcpy(block, key, 16u);
    cipher(block, 16u);
    n += dgi(&data[n], 0x8113u, block, 16u);
    CHECK_EQ_U(store(0xA8u, 0x00u, data, n), URDOS_SW_OK);
    {
        urdos_sd_keyset set;

        CHECK(urdos_sd_keyset_read(card.fs, MNO, 0x31u, &set) && set.keys[0].len == 16u && memcmp(set.keys[0].data, key, 16u) == 0);
        CHECK(set.keys[0].attr.usage_len == 1u && set.keys[0].attr.usage[0] == 0x14u && set.keys[0].attr.access == 0x00u);
        urdos_wipe(&set, sizeof(set));
    }
    /* The same in two commands ("in the same sequence of STORE DATA commands", page 225), then a wrong check value '6982'. */
    n = dgi(data, 0x00B9u, crt, c);
    CHECK_EQ_U(store(0x08u, 0x00u, data, n), URDOS_SW_OK);
    n = dgi(data, 0x8113u, block, 16u);
    CHECK_EQ_U(store(0xA8u, 0x01u, data, n), URDOS_SW_OK);
    crt[c - 1u] ^= 0x01u;
    n = dgi(data, 0x00B9u, crt, c);
    n += dgi(&data[n], 0x8113u, block, 16u);
    REFUSED(store(0xA8u, 0x00u, data, n), URDOS_SW_SECURITY_NOT_SATISFIED);
    crt[c - 1u] ^= 0x01u;
    /* The plan not complete at the last block '6A80'; a key in clear over the transport '6A80'; ciphered '00B9' '6A80'. */
    n = dgi(data, 0x00B9u, crt, c);
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
    n += dgi(&data[n], 0x8113u, key, 16u);
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
    REFUSED(store(0xE8u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
    /* A CRT that is not one: KCV missing, KID missing, a tag Table 11-92 does not have, 'B7' and 'B9' both with a type. */
    {
        static const char *const bad[] = { "B90F950114800188810110820101830131", "B911950114800188810110830131840300 0000",
                                           "B914950114800188810110820101830131840300000099 0100",
                                           "B7038001 88 B914950114800188810110820101830131840300 0000" };
        unsigned i;

        for (i = 0u; i < 4u; i++) {
            n = dgi_hex(data, 0x00B9u, bad[i]);
            n += dgi(&data[n], 0x8113u, block, 16u);
            REFUSED(store(0xA8u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
        }
    }
    /* An RSA public key of 1024 bits at '73' (Tables 11-94, 11-95): two CRTs in 'B7' KID and KVN, '0010' and '0011'. */
    n = dgi_hex(data, 0x00B9u, "B706820101830173" "B90A950182 8001A1 81020080" "B909950182 8001A0 810103");
    n += dgi_hex(&data[n], 0x0010u, V_RSA1024_N);
    n += dgi_hex(&data[n], 0x0011u, V_RSA1024_E);
    CHECK_EQ_U(store(0x88u, 0x00u, data, n), URDOS_SW_OK);
    {
        urdos_sd_record r;

        CHECK(urdos_sd_record_read(card.fs, MNO, 0x73u, 0x01u, &r) && r.count == 2u && r.c[0].type == 0xA1u && r.c[0].len == 128u &&
              r.c[1].type == 0xA0u && r.c[1].len == 3u && r.attr.access == 0x01u && r.attr.access_given == 0u);
    }
    CHECK_EQ_U(get(0x00u, 0xE0u), URDOS_SW_OK);
    CHECK(answer_has("C0060173A180A003"));
    CHECK_EQ_U(command(urdos_sd_get_data, 0x80u, 0xCAu, 0x00u, 0xE1u, (const uint8_t[]){ 0xD0, 0x01, 0x01, 0xD2, 0x01, 0x73 }, 6u),
               URDOS_SW_OK);
    /* '81' "1 or 2" octets: the fewest, one for 128. */
    CHECK(answer_is("E118" "B706" "820101" "830173" "B906" "8001A1" "810180" "B906" "8001A0" "810103"));
    /* The same key again replaces it in place ("same Key Length, the same Key Type"); a modulus that is even '6A80'. */
    CHECK_EQ_U(store(0x88u, 0x00u, data, n), URDOS_SW_OK);
    {
        uint8_t even[700];

        memcpy(even, data, n);
        n = dgi_hex(even, 0x00B9u, "B706820102830173" "B90A950182 8001A1 81020080" "B909950182 8001A0 810103");
        c = n;
        n += dgi_hex(&even[n], 0x0010u, V_RSA1024_N);
        even[n - 1u] ^= 0x01u;
        n += dgi_hex(&even[n], 0x0011u, V_RSA1024_E);
        REFUSED(store(0x88u, 0x00u, even, n), URDOS_SW_INCORRECT_DATA);
    }
    /* An RSA private key of 1024 bits in CRT form at '76' (Tables 11-98, 11-99), ciphered, over three commands. */
    {
        static const char *const parts[5] = { V_RSA1024_PQ, V_RSA1024_DQ1, V_RSA1024_DP1, V_RSA1024_Q, V_RSA1024_P };
        static const uint16_t ids[5] = { 0x8121u, 0x8122u, 0x8123u, 0x8124u, 0x8125u };
        unsigned i;

        n = dgi_hex(data, 0x00B9u, "B706820101830176" "B9099501428001A6810140" "B9099501428001A8810140" "B9099501428001A7810140"
                                    "B9099501428001A5810140" "B9099501428001A4810140");
        CHECK_EQ_U(store(0x08u, 0x00u, data, n), URDOS_SW_OK);
        n = 0u;
        for (i = 0u; i < 5u; i++) {
            CHECK_EQ_U(hex_bytes(parts[i], block, sizeof(block)), 64u);
            cipher(block, 64u);
            n += dgi(&data[n], ids[i], block, 64u);
            if (i == 2u) {
                CHECK_EQ_U(store(0x68u, 0x01u, data, n), URDOS_SW_OK);
                n = 0u;
            }
        }
        CHECK_EQ_U(store(0xE8u, 0x02u, data, n), URDOS_SW_OK);
        CHECK_EQ_U(command(urdos_sd_get_data, 0x80u, 0xCAu, 0x00u, 0xE1u, (const uint8_t[]){ 0xD0, 0x01, 0x01, 0xD2, 0x01, 0x76 }, 6u),
                   URDOS_SW_OK);
        CHECK(answer_has("B9068001A6810140") && answer_has("B9068001A4810140"));
        /* The CASD's version '74' is no key of this card (Amendment A, row A101). */
        n = dgi_hex(data, 0x00B9u, "B706820101830174" "B9099501428001A6810140");
        REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
    }
    /* An ECC public key on P-256 at '70' with its reference (Tables 11-102, 11-103); one off the curve '6A80'. */
    n = dgi_hex(data, 0x00B9u, "B706820101830170" "B9099501828001B0810141" "B9068001F0850100");
    n += dgi_hex(&data[n], 0x0036u, V_P256_Q);
    CHECK_EQ_U(store(0x88u, 0x00u, data, n), URDOS_SW_OK);
    CHECK_EQ_U(get(0x00u, 0xE0u), URDOS_SW_OK);
    CHECK(answer_has("C0060170B040F000"));
    n = dgi_hex(data, 0x00B9u, "B706820102830170" "B9099501828001B0810141" "B9068001F0850100");
    c = n;
    n += dgi_hex(&data[n], 0x0036u, V_P256_Q);
    data[n - 1u] ^= 0x01u;
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
    /* brainpoolP256r1 checked ('03'), brainpoolP256t1 by its lengths ('04'), P-384 refused ('01'). */
    n = dgi_hex(data, 0x00B9u, "B706820102830170" "B9099501828001B0810141" "B9068001F0850103");
    n += dgi_hex(&data[n], 0x0036u, V_BP256_Q);
    CHECK_EQ_U(store(0x88u, 0x00u, data, n), URDOS_SW_OK);
    n = dgi_hex(data, 0x00B9u, "B706820103830170" "B9099501828001B0810141" "B9068001F0850104");
    n += dgi_hex(&data[n], 0x0036u, V_BP256_Q);
    CHECK_EQ_U(store(0x88u, 0x00u, data, n), URDOS_SW_OK);
    n = dgi_hex(data, 0x00B9u, "B706820104830170" "B9099501828001B0810141" "B9068001F0850101");
    n += dgi_hex(&data[n], 0x0036u, V_BP256_Q);
    REFUSED(store(0x88u, 0x00u, data, n), URDOS_SW_INCORRECT_DATA);
    /* An ECC private key on P-256 ciphered ('8137', Table 11-105). */
    n = dgi_hex(data, 0x00B9u, "B706820105830170" "B9099501428001B1810120" "B9068001F0850100");
    CHECK_EQ_U(hex_bytes(V_P256_D, block, sizeof(block)), 32u);
    cipher(block, 32u);
    n += dgi(&data[n], 0x8137u, block, 32u);
    CHECK_EQ_U(store(0xA8u, 0x00u, data, n), URDOS_SW_OK);
    test_work_ends();
}

/* ---- A99, A108, A23: PUT KEY ---- */

/* A key data field of the Basic or the Extended Format, its secret component ciphered here (Tables 11-68 to 11-71). */
static size_t field(uint8_t *to, uint8_t type, const uint8_t *value, size_t len, bool secret, bool extended)
{
    size_t n = 0u;
    size_t block = secret ? (len + 15u) / 16u * 16u : len;
    uint8_t padded[300];

    if (extended) {
        to[n++] = 0xFFu;
    }
    to[n++] = type;
    if (secret && block != len) {
        /* Table 11-70: the clear length first. */
        size_t whole = block + ((len < 0x80u) ? 1u : 2u);

        to[n++] = (uint8_t)whole;
        if (len >= 0x80u) {
            to[n++] = 0x81u;
        }
        to[n++] = (uint8_t)len;
    } else if (block >= 0x100u) {
        to[n++] = 0x82u;
        to[n++] = (uint8_t)(block >> 8);
        to[n++] = (uint8_t)block;
    } else if (block >= 0x80u) {
        to[n++] = 0x81u;
        to[n++] = (uint8_t)block;
    } else {
        to[n++] = (uint8_t)block;
    }
    memset(padded, 0, sizeof(padded));
    memcpy(padded, value, len);
    if (secret) {
        cipher(padded, block);
    }
    memcpy(&to[n], padded, block);
    return n + block;
}

static size_t field_hex(uint8_t *to, uint8_t type, const char *hex, bool secret, bool extended)
{
    uint8_t v[300];
    size_t len = hex_bytes(hex, v, sizeof(v));

    return field(to, type, v, len, secret, extended);
}

static void test_put_key(void)
{
    uint8_t data[1000];
    uint8_t key[16];
    uint8_t kcv[3];
    size_t n;
    size_t i;

    fresh_perso();
    CHECK_EQ_U(hex_bytes(V_AES_KEY, key, sizeof(key)), 16u);
    CHECK_EQ_U(hex_bytes(V_AES_KCV, kcv, sizeof(kcv)), 3u);
    /* The Basic Format of pySim's key data field (its key in clear: ciphered here for the transport). */
    n = 0u;
    data[n++] = 0x32u;
    n += field(&data[n], 0x88u, key, 16u, true, false);
    data[n++] = 3u;
    memcpy(&data[n], kcv, 3u);
    n += 3u;
    {
        uint8_t clear[64];
        size_t len = hex_bytes(V_AES_FIELD_CLEAR, clear, sizeof(clear));

        /* The same octets as pySim's but for the ciphered key. */
        CHECK(len == n - 1u && clear[0] == data[1] && clear[1] == data[2] && memcmp(&clear[2u + 16u], &data[3u + 16u], 4u) == 0);
    }
    /* A99: the Extended Format (Table 11-69): 'FF 88', the usage qualifier and the access condition, kept and given in 'E1'. */
    n = 0u;
    data[n++] = 0x33u;
    n += field(&data[n], 0x88u, key, 16u, true, true);
    data[n++] = 3u;
    memcpy(&data[n], kcv, 3u);
    n += 3u;
    data[n++] = 1u;
    data[n++] = 0x14u;
    data[n++] = 1u;
    data[n++] = 0x01u;
    CHECK_EQ_U(put(0x00u, 0x01u, data, n), URDOS_SW_OK);
    CHECK(resp.len == 4u && answer[0] == 0x33u && memcmp(&answer[1], kcv, 3u) == 0);
    CHECK_EQ_U(command(urdos_sd_get_data, 0x80u, 0xCAu, 0x00u, 0xE1u, (const uint8_t[]){ 0xD0, 0x01, 0x01, 0xD2, 0x01, 0x33 }, 6u),
               URDOS_SW_OK);
    CHECK(answer_is("E113" "B709" "820101" "830133" "960101" "B906" "800188" "810110"));
    /* An access condition of no row of Table 11-19, a usage qualifier of three octets, a mixed format: '6A80'. */
    data[n - 1u] = 0x05u;
    REFUSED(put(0x00u, 0x02u, data, n), URDOS_SW_INCORRECT_DATA);
    data[n - 1u] = 0x01u;
    data[n - 4u] = 3u;
    REFUSED(put(0x00u, 0x02u, data, n), URDOS_SW_INCORRECT_DATA);
    data[n - 4u] = 1u;
    /* A108: the same command in three pieces (P1 b8); '90 00' and no data for each but the last. */
    CHECK_EQ_U(put(0x80u, 0x02u, data, 5u), URDOS_SW_OK);
    CHECK_EQ_U(resp.len, 0u);
    CHECK_EQ_U(put(0x80u, 0x02u, &data[5], 10u), URDOS_SW_OK);
    /* The whole field put together: key '02' added to the set '33' that has '01' ("When adding keys", clause 11.8.2.3.3). */
    CHECK_EQ_U(put(0x00u, 0x02u, &data[15], n - 15u), URDOS_SW_OK);
    CHECK(resp.len == 4u && answer[0] == 0x33u);
    /* The chain's header must stay ('6985'); another command between its parts ends it. */
    CHECK_EQ_U(put(0x80u, 0x02u, data, 5u), URDOS_SW_OK);
    REFUSED(put(0x80u, 0x03u, &data[5], 10u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(put(0x80u, 0x02u, data, 5u), URDOS_SW_OK);
    urdos_sd_perso_command(&card, card.channel, (int)URDOS_RAM_GET_DATA_CASE_2);
    CHECK_EQ_U(put(0x00u, 0x02u, &data[5], n - 5u), URDOS_SW_INCORRECT_DATA);
    /*
     * sd_load.c, built in core/src/rfm.c's script: a command of a Remote File Management
     * script between the parts ends the chain as well (GPCS v2.4 clause 11.1.5.1).
     */
    CHECK_EQ_U(put(0x80u, 0x02u, data, 5u), URDOS_SW_OK);
    {
        static const uint8_t tar[3] = { 0xB0u, 0x00u, 0x00u };
        static const uint8_t select_mf[7] = { 0x00u, 0xA4u, 0x00u, 0x0Cu, 0x02u, 0x3Fu, 0x00u };
        urdos_rfm instance;
        uint8_t got[64];
        uint16_t got_len = 0u;

        memset(&instance, 0, sizeof(instance));
        instance.aid_len = 9u;
        instance.msl = 0x02u;
        instance.uicc_access.len = 1u;
        instance.uicc_admin.len = 1u;
        urdos_rfm_run(&card, &instance, tar, select_mf, (uint16_t)sizeof(select_mf), got, (uint16_t)sizeof(got), &got_len);
        CHECK(got_len >= 3u);
    }
    CHECK_EQ_U(put(0x00u, 0x02u, &data[5], n - 5u), URDOS_SW_INCORRECT_DATA);
    /* A chain longer than the card keeps: '6A86'. */
    for (i = 0u; i < URDOS_SD_PERSO_BUF / 200u; i++) {
        CHECK_EQ_U(put(0x80u, 0x02u, data, 200u), URDOS_SW_OK);
    }
    CHECK_EQ_U(put(0x80u, 0x02u, data, 200u), URDOS_SW_INCORRECT_P1P2);
    /* A23: an RSA public key of 1024 bits at '73' (Table 11-75: 'A1', 'A0', the check value's length '00'). */
    n = 0u;
    data[n++] = 0x73u;
    n += field_hex(&data[n], 0xA1u, V_RSA1024_N, false, false);
    n += field_hex(&data[n], 0xA0u, V_RSA1024_E, false, false);
    data[n++] = 0u;
    REFUSED(put(0x00u, 0x81u, data, n), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(put(0x00u, 0x02u, data, n), URDOS_SW_OK);
    CHECK(answer_is("73"));
    CHECK(urdos_sd_record_any(card.fs, MNO, 0x73u));
    REFUSED(put(0x00u, 0x02u, data, n), URDOS_SW_INCORRECT_DATA); /* "does not identify a key already present" */
    /* Replaced, moved to '75' (P1 the version, a new one in the field): the old one is gone, the new one there. */
    data[0] = 0x75u;
    CHECK_EQ_U(put(0x73u, 0x02u, data, n), URDOS_SW_OK);
    {
        urdos_sd_record r;

        CHECK(!urdos_sd_record_read(card.fs, MNO, 0x73u, 0x02u, &r));
        CHECK(urdos_sd_record_read(card.fs, MNO, 0x75u, 0x02u, &r) && r.c[0].len == 128u);
        urdos_wipe(&r, sizeof(r));
    }
    /* A check value given for an RSA key '6A80'; an even modulus '6A80'. */
    data[n - 1u] = 3u;
    REFUSED(put(0x00u, 0x03u, data, n), URDOS_SW_INCORRECT_DATA);
    data[n - 1u] = 0u;
    /* An RSA public key of 2048 bits (Lc of more than 255: a chain), and a private one of 1024 in CRT form, ciphered. */
    n = 0u;
    data[n++] = 0x73u;
    n += field_hex(&data[n], 0xA1u, V_RSA2048_N, false, false);
    n += field_hex(&data[n], 0xA0u, V_RSA2048_E, false, false);
    data[n++] = 0u;
    CHECK_EQ_U(put(0x80u, 0x04u, data, 200u), URDOS_SW_OK);
    CHECK_EQ_U(put(0x00u, 0x04u, &data[200], n - 200u), URDOS_SW_OK);
    CHECK_EQ_U(command(urdos_sd_get_data, 0x80u, 0xCAu, 0x00u, 0xE1u, (const uint8_t[]){ 0xD0, 0x01, 0x04, 0xD2, 0x01, 0x73 }, 6u),
               URDOS_SW_OK);
    CHECK(answer_has("B9078001A181020100"));
    CHECK_EQ_U(get(0x00u, 0xE0u), URDOS_SW_OK);
    CHECK(answer_has("C0060473A100A003"));
    {
        static const char *const crt[5] = { V_RSA1024_P, V_RSA1024_Q, V_RSA1024_PQ, V_RSA1024_DP1, V_RSA1024_DQ1 };
        static const uint8_t types[5] = { 0xA4u, 0xA5u, 0xA6u, 0xA7u, 0xA8u };

        n = 0u;
        data[n++] = 0x76u;
        for (i = 0u; i < 5u; i++) {
            n += field_hex(&data[n], types[i], crt[i], true, false);
        }
        data[n++] = 0u;
        CHECK_EQ_U(put(0x80u, 0x01u, data, 250u), URDOS_SW_OK);
        CHECK_EQ_U(put(0x00u, 0x01u, &data[250], n - 250u), URDOS_SW_OK);
        CHECK(urdos_sd_record_any(card.fs, MNO, 0x76u));
        /*
         * The same key at '77' with d mod (q - 1) (then d mod (p - 1)) changed so that the five
         * still make a whole key of a long exponent (tests/rsa_crt_fault.h) '6A80', nothing stored; the key whole with the
         * crypto arena full '6F00' (urdos_sd_key_check's "not looked at"), nothing stored; with room again '9000'.
         */
        {
            static const uint8_t *const changed[2] = { RSA_FAULT_SD1024_DQ, RSA_FAULT_SD1024_DP };
            static const uint8_t at[2] = { 4u, 3u };
            static urdos_random hogs[RSA_CRT_HOGS];
            unsigned round;
            unsigned held = 0u;

            for (round = 0u; round < 4u; round++) {
                n = 0u;
                data[n++] = 0x77u;
                for (i = 0u; i < 5u; i++) {
                    uint8_t v[64];

                    CHECK_EQ_U(hex_bytes(crt[i], v, sizeof(v)), 64u);
                    if (round < 2u && i == at[round]) {
                        memcpy(v, changed[round], sizeof(v));
                    }
                    n += field(&data[n], types[i], v, 64u, true, false);
                }
                data[n++] = 0u;
                if (round == 2u && !urdos_crypto_arena_bounded()) {
                    continue; /* a build for the sanitizers: the C library's heap */
                }
                snapshot();
                CHECK_EQ_U(put(0x80u, 0x01u, data, 250u), URDOS_SW_OK);
                if (round == 2u) {
                    CHECK(rsa_crt_arena_fill(hogs, &held));
                }
                CHECK_EQ_U(put(0x00u, 0x01u, &data[250], n - 250u),
                           (round < 2u) ? URDOS_SW_INCORRECT_DATA : (round == 2u) ? URDOS_SW_TECHNICAL_PROBLEM : URDOS_SW_OK);
                CHECK(round == 3u || unchanged());
                if (round == 2u) {
                    /* The control: an AES key put in the same full arena is taken, so the '6F00' above was the RSA check's. */
                    uint8_t aes[40];
                    size_t m = 0u;

                    aes[m++] = 0x3Au;
                    m += field(&aes[m], 0x88u, key, 16u, true, false);
                    aes[m++] = 3u;
                    memcpy(&aes[m], kcv, 3u);
                    m += 3u;
                    CHECK_EQ_U(put(0x00u, 0x01u, aes, m), URDOS_SW_OK);
                }
                rsa_crt_arena_release(hogs, &held);
                CHECK_EQ_U(urdos_sd_record_any(card.fs, MNO, 0x77u), round == 3u);
                if (round == 2u) {
                    /* The control's key, an SCP03 key set's (urdos_sd_keyset_keep): stored. */
                    urdos_sd_keyset set;

                    CHECK(urdos_sd_keyset_read(card.fs, MNO, 0x3Au, &set) && set.keys[0].len == 16u && memcmp(set.keys[0].data, key, 16u) == 0);
                    urdos_wipe(&set, sizeof(set));
                }
            }
        }
    }
    /* An ECC public key on P-256 with its reference at '70' (Table 11-73); "P2.b8 shall be set to 0" '6A86'. */
    n = 0u;
    data[n++] = 0x70u;
    n += field_hex(&data[n], 0xB0u, V_P256_Q, false, false);
    n += field_hex(&data[n], 0xF0u, "00", false, false);
    data[n++] = 0u;
    CHECK_EQ_U(put(0x00u, 0x01u, data, n), URDOS_SW_OK);
    REFUSED(put(0x00u, 0x82u, data, n), URDOS_SW_INCORRECT_DATA);
    /*
     * GPCS v2.4 B.4.2, "Global key parameter references and associated curve parameters can only be stored by the
     * ISD": the card stores none at any domain (curve parameters 'B2' to 'B7' refused, "remains optional", CIC v2.1
     * 5.11.2.3.3), so a key may name only the references of Table B-2 it knows ('00', '03', '04'); a proprietary
     * global ('40', 'C000') or local ('60', 'E000') reference is '6A80' at the issuer domain and at a supplementary
     * one alike, and a standard global reference ('00') is taken from the supplementary domain as from the ISD.
     */
    {
        static const char *const refs[] = { "40", "5F", "60", "7F", "C000", "E000" };
        static const uint8_t domains[2] = { 0u, 1u };
        uint8_t d;
        size_t r;
        uint8_t keep = call.domain;

        for (d = 0u; d < 2u; d++) {
            call.domain = domains[d];
            for (r = 0u; r < sizeof(refs) / sizeof(refs[0]); r++) {
                n = 0u;
                data[n++] = 0x70u;
                n += field_hex(&data[n], 0xB0u, V_P256_Q, false, false);
                n += field_hex(&data[n], 0xF0u, refs[r], false, false);
                data[n++] = 0u;
                REFUSED(put(0x00u, 0x05u, data, n), URDOS_SW_INCORRECT_DATA);
            }
            n = 0u;
            data[n++] = 0x70u;
            n += field_hex(&data[n], 0xB2u, V_P256_Q, false, false);
            data[n++] = 0u;
            REFUSED(put(0x00u, 0x06u, data, n), URDOS_SW_INCORRECT_DATA);
        }
        call.domain = 1u;
        n = 0u;
        data[n++] = 0x70u;
        n += field_hex(&data[n], 0xB0u, V_P256_Q, false, false);
        n += field_hex(&data[n], 0xF0u, "00", false, false);
        data[n++] = 0u;
        CHECK_EQ_U(put(0x00u, 0x07u, data, n), URDOS_SW_OK);
        CHECK(urdos_sd_record_any(card.fs, 1u, 0x70u));
        call.domain = keep;
    }
    /* The decoders: nothing, one octet, a cut component, a length claiming more than there is. */
    REFUSED(put(0x00u, 0x01u, NULL, 0u), URDOS_SW_INCORRECT_DATA);
    REFUSED(put(0x00u, 0x01u, (const uint8_t[]){ 0x70 }, 1u), URDOS_SW_INCORRECT_DATA);
    REFUSED(put(0x00u, 0x01u, (const uint8_t[]){ 0x70, 0xB0 }, 2u), URDOS_SW_INCORRECT_DATA);
    REFUSED(put(0x00u, 0x01u, (const uint8_t[]){ 0x70, 0xB0, 0x41, 0x04 }, 4u), URDOS_SW_INCORRECT_DATA);
    /*
     * The key records are keys of the domain for DELETE [key] too (GPCS v2.4 clause
     * 11.2.2.3.2: 'D0' and 'D2' the one key, 'D2' alone every key of the version): '75'
     * '02' alone, then all of '73'; the same key again '6A88'; the other records stay.
     */
    CHECK_EQ_U(command(urdos_sd_delete, 0x80u, 0xE4u, 0x00u, 0x00u, (const uint8_t[]){ 0xD0, 0x01, 0x02, 0xD2, 0x01, 0x75 }, 6u), URDOS_SW_OK);
    CHECK(!urdos_sd_record_any(card.fs, MNO, 0x75u) && urdos_sd_record_any(card.fs, MNO, 0x73u));
    CHECK_EQ_U(command(urdos_sd_delete, 0x80u, 0xE4u, 0x00u, 0x00u, (const uint8_t[]){ 0xD0, 0x01, 0x02, 0xD2, 0x01, 0x75 }, 6u),
               URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(command(urdos_sd_delete, 0x80u, 0xE4u, 0x00u, 0x00u, (const uint8_t[]){ 0xD2, 0x01, 0x73 }, 3u), URDOS_SW_OK);
    CHECK(!urdos_sd_record_any(card.fs, MNO, 0x73u) && urdos_sd_record_any(card.fs, MNO, 0x76u) && urdos_sd_record_any(card.fs, MNO, 0x70u));
    /*
     * And urdos_sd_remove (DELETE of a domain) takes the key records and every part of the Data
     * Store with the record (the MNO-SD's store is two objects: variant part * 16 + index), here called on the MNO-SD.
     */
    {
        static uint8_t value[200];
        static urdos_sd_store s;
        unsigned part;

        memset(value, 0x5A, sizeof(value));
        CHECK(urdos_sd_store_load(card.fs, MNO, &s));
        CHECK_EQ_U(urdos_sd_store_put_own(&s, 0x5F20u, value, 120u), URDOS_SD_STORE_OK);
        s.changed = true;
        CHECK_EQ_U(urdos_sd_store_save(card.fs, &s), URDOS_SD_STORE_OK);
        CHECK_EQ_U(URDOS_SD_STORE_PARTS(urdos_sd_store_room(MNO)), 2u);
        for (part = 0u; part < 2u; part++) {
            CHECK(urdos_fs_object_find_variant(card.fs, URDOS_OBJECT_SD_STORE, urdos_fs_mf(card.fs), (uint8_t)(part << 4)) != URDOS_OBJECT_NONE);
        }
        CHECK_EQ_U(urdos_sd_remove(card.fs, MNO), URDOS_FS_OK);
        for (part = 0u; part < 2u; part++) {
            CHECK(urdos_fs_object_find_variant(card.fs, URDOS_OBJECT_SD_STORE, urdos_fs_mf(card.fs), (uint8_t)(part << 4)) == URDOS_OBJECT_NONE);
        }
        CHECK(!urdos_sd_record_any(card.fs, MNO, 0x76u) && !urdos_sd_record_any(card.fs, MNO, 0x70u));
        CHECK(!urdos_sd_read(card.fs, MNO, &(urdos_sd){ 0 }));
    }
    test_work_ends();
}

/* ---- A105, A82, A83, N2: GET DATA '67', '66', '2F00' ---- */

static void test_get_data_objects(void)
{
    fresh_perso();
    /*
     * '67' (Table H-5), built from the tables: 'A0' SCP03 ("i" '60', key sizes '07'), 'A0' SCP80 (no options), '81', '82',
     * '83' SHA-256, '84' none, '87' none, '8A' Key Purpose. tests/test_sd_pysim.py decodes it with pySim.
     */
    CHECK_EQ_U(get(0x00u, 0x67u), URDOS_SW_OK);
    CHECK(resp.len > 2u && answer[0] == 0x67u && answer[1] == resp.len - 2u);
    /* "i" '00' to '70' (SCP03D-01), '83' SHA-256 to SHA-512, '84' AES with the ICV, '85' to '88';
     * '85' with RSA above 1024 (Table H-9 b2), the chain carrying a 2048-bit RSA token. */
    CHECK(answer_has("A00E8001038106001020306070820107") && answer_has("A0058001808100") && answer_has("8303020304") && answer_has("84018E") &&
          answer_has("85017B") && answer_has("860138") && answer_has("87017B") && answer_has("88020003") && answer_has("8A0110"));
    /* '81': the Security Domain bit and Trusted Path among what an SSD may hold; Card Lock, Card Terminate never. */
    CHECK(answer_has("8103") && answer_has("8203"));
    {
        size_t i;
        bool seen81 = false;

        for (i = 2u; i + 4u < resp.len; i++) {
            if (answer[i] == 0x81u && answer[i + 1u] == 0x03u && answer[i - 1u] != 0x80u) {
                CHECK((answer[i + 2u] & 0x80u) != 0u && (answer[i + 2u] & 0x18u) == 0u && (answer[i + 3u] & 0x80u) != 0u);
                seen81 = true;
            }
            if (answer[i] == 0x82u && answer[i + 1u] == 0x03u) {
                CHECK((answer[i + 2u] & 0x98u) == 0u && (answer[i + 3u] & 0x02u) == 0u);
            }
        }
        CHECK(seen81);
    }
    /*
     * '66' of the MNO-SD: UICC-C Table 3-3 with '66' Card/Chip Details (only in a build with the applet runtime, register
     * page UD-24); of a supplementary domain Table 3-4 with SCP80 too.
     */
    CHECK_EQ_U(get(0x00u, 0x66u), URDOS_SW_OK);
    CHECK(answer_has("660C060A2B060104012A026E0103") == urdos_applet_rt_built() && answer_has("640B06092A864886FC6B048000") &&
          answer_has("640B06092A864886FC6B040360"));
    use(SSD);
    CHECK_EQ_U(get(0x00u, 0x66u), URDOS_SW_OK);
    CHECK(answer_has("640B06092A864886FC6B048000") && !answer_has("660C060A"));
    use(MNO);
    /* '2F00' (GPCS v2.4 clause 11.3.2.2: "a tag list shall be present and coded as '5C 00'"): the MNO-SD has Global Registry. */
    REFUSED(get(0x2Fu, 0x00u), URDOS_SW_INCORRECT_DATA);
    REFUSED(command(urdos_sd_get_data, 0x80u, 0xCAu, 0x2Fu, 0x00u, (const uint8_t[]){ 0x5C, 0x01, 0x4F }, 3u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(command(urdos_sd_get_data, 0x00u, 0xCAu, 0x2Fu, 0x00u, (const uint8_t[]){ 0x5C, 0x00 }, 2u), URDOS_SW_OK);
    CHECK(answer_has("610A4F08A000000151000000") && answer_has("610A4F08A000000151000001") && answer_has("610B4F09A00000055910100001"));
    /* A supplementary domain associated with the MNO-SD and with no Global Registry: nothing associated with it. */
    use(SSD);
    CHECK_EQ_U(command(urdos_sd_get_data, 0x80u, 0xCAu, 0x2Fu, 0x00u, (const uint8_t[]){ 0x5C, 0x00 }, 2u), URDOS_SW_OK);
    CHECK_EQ_U(resp.len, 0u);
    use(MNO);
    test_work_ends();
}

/* ---- the crypto library: the hashes and RSA ---- */

/* Bytes for the blinding and the salt: a count, enough for a test (no generator of a card). */
static bool test_bytes(void *context, uint8_t *to, size_t len)
{
    static uint8_t next = 1u;
    size_t i;

    (void)context;
    for (i = 0u; i < len; i++) {
        to[i] = next;
        next = (uint8_t)(next * 33u + 7u);
    }
    return true;
}

static void test_crypto(void)
{
    static const char *const msgs[3] = { V_HASH_MSG0, V_HASH_MSG1, V_HASH_MSG2 };
    static const char *const sha1[3] = { V_SHA1_0, V_SHA1_1, V_SHA1_2 };
    static const char *const sha384[3] = { V_SHA384_0, V_SHA384_1, V_SHA384_2 };
    static const char *const sha512[3] = { V_SHA512_0, V_SHA512_1, V_SHA512_2 };
    static uint8_t m[800];
    uint8_t want[64];
    uint8_t got[64];
    uint8_t n[256];
    uint8_t e[3];
    uint8_t sig[256];
    uint8_t hash[32];
    uint8_t d[256];
    uint8_t p[5][128];
    size_t len;
    unsigned i;

    for (i = 0u; i < 3u; i++) {
        len = hex_bytes(msgs[i], m, sizeof(m));
        CHECK(urdos_sha1(len ? m : NULL, len, got) && hex_bytes(sha1[i], want, sizeof(want)) == 20u && memcmp(got, want, 20u) == 0);
        CHECK(urdos_sha384(len ? m : NULL, len, got) && hex_bytes(sha384[i], want, sizeof(want)) == 48u && memcmp(got, want, 48u) == 0);
        CHECK(urdos_sha512(len ? m : NULL, len, got) && hex_bytes(sha512[i], want, sizeof(want)) == 64u && memcmp(got, want, 64u) == 0);
    }
    CHECK(!urdos_sha1(NULL, 1u, got));
    /* B.3.1.1, scheme 1: RSASSA-PKCS1-v1_5 with SHA-1, 1024 bits; B.3.2.1, scheme 2: RSASSA-PSS with SHA-256, 2048. */
    CHECK_EQ_U(hex_bytes(V_RSA1024_N, n, sizeof(n)), 128u);
    CHECK_EQ_U(hex_bytes(V_RSA1024_E, e, sizeof(e)), 3u);
    CHECK_EQ_U(hex_bytes(V_RSA1024_SIG, sig, sizeof(sig)), 128u);
    CHECK_EQ_U(hex_bytes(V_RSA1024_SHA1, hash, sizeof(hash)), 20u);
    CHECK(urdos_rsa_verify(n, 128u, e, 3u, URDOS_RSA_SCHEME_1, hash, 20u, sig, 128u));
    sig[5] ^= 0x01u;
    CHECK(!urdos_rsa_verify(n, 128u, e, 3u, URDOS_RSA_SCHEME_1, hash, 20u, sig, 128u));
    CHECK(!urdos_rsa_verify(n, 128u, e, 3u, URDOS_RSA_SCHEME_2, hash, 20u, sig, 128u));
    CHECK_EQ_U(hex_bytes(V_RSA2048_N, n, sizeof(n)), 256u);
    CHECK_EQ_U(hex_bytes(V_RSA2048_SIG, sig, sizeof(sig)), 256u);
    CHECK_EQ_U(hex_bytes(V_RSA2048_SHA256, hash, sizeof(hash)), 32u);
    CHECK(urdos_rsa_verify(n, 256u, e, 3u, URDOS_RSA_SCHEME_2, hash, 32u, sig, 256u));
    hash[0] ^= 0x01u;
    CHECK(!urdos_rsa_verify(n, 256u, e, 3u, URDOS_RSA_SCHEME_2, hash, 32u, sig, 256u));
    /* The key checks: the vectors' keys hold, a broken one does not. */
    CHECK_EQ_U(urdos_rsa_public_check(n, 256u, e, 3u), URDOS_KEY_USABLE);
    CHECK_EQ_U(urdos_rsa_public_check(n, 255u, e, 3u), URDOS_KEY_NOT_ONE);
    CHECK_EQ_U(urdos_rsa_public_check(n, 256u, (const uint8_t[]){ 0x00, 0x01, 0x00, 0x01 }, 4u), URDOS_KEY_NOT_ONE);
    CHECK_EQ_U(urdos_rsa_public_check(n, 256u, (const uint8_t[]){ 0x02 }, 1u), URDOS_KEY_NOT_ONE);
    CHECK_EQ_U(hex_bytes(V_RSA2048_D, d, sizeof(d)), 256u);
    CHECK_EQ_U(urdos_rsa_private_check(n, 256u, d, 256u), URDOS_KEY_USABLE);
    CHECK_EQ_U(urdos_rsa_private_check(n, 256u, n, 256u), URDOS_KEY_NOT_ONE);
    {
        static const char *const crt[5] = { V_RSA2048_P, V_RSA2048_Q, V_RSA2048_PQ, V_RSA2048_DP1, V_RSA2048_DQ1 };

        for (i = 0u; i < 5u; i++) {
            CHECK_EQ_U(hex_bytes(crt[i], p[i], sizeof(p[i])), 128u);
        }
        CHECK_EQ_U(urdos_rsa_crt_check(p[0], p[1], p[2], p[3], p[4], 128u), URDOS_KEY_USABLE);
        p[2][127] ^= 0x02u;
        CHECK_EQ_U(urdos_rsa_crt_check(p[0], p[1], p[2], p[3], p[4], 128u), URDOS_KEY_NOT_ONE);
    }
    /*
     * The private-key operations with the CRT key (Table 11-77). Decryption of Python cryptography's ciphertexts,
     * RSAES-OAEP SHA-256 (B.3.2.2) under the 2048-bit key and RSAES-PKCS1-v1_5 (B.3.1.2) under the 1024-bit one; the
     * PKCS#1 v1.5 SHA-1 signature (B.3.1.1, deterministic) octet for octet Python's; a PSS signature (B.3.2.1, salted)
     * verified; a broken component, a cut ciphertext, a scheme of another key length: false.
     */
    {
        static const char *const crt1024[5] = { V_RSA1024_P, V_RSA1024_Q, V_RSA1024_PQ, V_RSA1024_DP1, V_RSA1024_DQ1 };
        static uint8_t c1[5][64];
        static uint8_t ct[256];
        uint8_t plain[256];
        uint8_t secret[64];
        uint8_t sig2[256];
        size_t plain_len = 0u;
        size_t secret_len = hex_bytes(V_SECRET, secret, sizeof(secret));
        urdos_rsa_crt_key k2 = { p[0], p[1], p[2], p[3], p[4], 128u };
        urdos_rsa_crt_key k1;

        p[2][127] ^= 0x02u;
        CHECK(secret_len == 32u);
        CHECK_EQ_U(hex_bytes(V_RSA2048_OAEP, ct, sizeof(ct)), 256u);
        CHECK(urdos_rsa_decrypt(URDOS_RSA_SCHEME_2, &k2, test_bytes, NULL, ct, 256u, plain, sizeof(plain), &plain_len));
        CHECK(plain_len == secret_len && memcmp(plain, secret, secret_len) == 0);
        ct[100] ^= 0x01u;
        CHECK(!urdos_rsa_decrypt(URDOS_RSA_SCHEME_2, &k2, test_bytes, NULL, ct, 256u, plain, sizeof(plain), &plain_len));
        CHECK(!urdos_rsa_decrypt(URDOS_RSA_SCHEME_2, &k2, test_bytes, NULL, ct, 255u, plain, sizeof(plain), &plain_len));
        CHECK(!urdos_rsa_decrypt(URDOS_RSA_SCHEME_1, &k2, test_bytes, NULL, ct, 256u, plain, sizeof(plain), &plain_len));
        for (i = 0u; i < 5u; i++) {
            CHECK_EQ_U(hex_bytes(crt1024[i], c1[i], sizeof(c1[i])), 64u);
        }
        k1.p = c1[0];
        k1.q = c1[1];
        k1.pq = c1[2];
        k1.dp = c1[3];
        k1.dq = c1[4];
        k1.half = 64u;
        CHECK_EQ_U(hex_bytes(V_RSA1024_PKCS1, ct, sizeof(ct)), 128u);
        CHECK(urdos_rsa_decrypt(URDOS_RSA_SCHEME_1, &k1, test_bytes, NULL, ct, 128u, plain, sizeof(plain), &plain_len));
        CHECK(plain_len == secret_len && memcmp(plain, secret, secret_len) == 0);
        CHECK_EQ_U(hex_bytes(V_RSA1024_SHA1, hash, sizeof(hash)), 20u);
        CHECK(urdos_rsa_sign(URDOS_RSA_SCHEME_1, &k1, test_bytes, NULL, hash, 20u, sig2, 128u));
        CHECK_EQ_U(hex_bytes(V_RSA1024_SIG, sig, sizeof(sig)), 128u);
        CHECK(memcmp(sig2, sig, 128u) == 0);
        CHECK_EQ_U(hex_bytes(V_RSA2048_SHA256, hash, sizeof(hash)), 32u);
        CHECK(urdos_rsa_sign(URDOS_RSA_SCHEME_2, &k2, test_bytes, NULL, hash, 32u, sig2, 256u));
        CHECK(urdos_rsa_verify(n, 256u, e, 3u, URDOS_RSA_SCHEME_2, hash, 32u, sig2, 256u));
        CHECK(!urdos_rsa_sign(URDOS_RSA_SCHEME_2, &k2, test_bytes, NULL, hash, 20u, sig2, 256u));
        /* d mod (p - 1) broken: the key is refused before any operation. */
        p[3][127] ^= 0x02u;
        CHECK(!urdos_rsa_sign(URDOS_RSA_SCHEME_2, &k2, test_bytes, NULL, hash, 32u, sig2, 256u));
        p[3][127] ^= 0x02u;
        c1[2][63] ^= 0x01u;
        CHECK(!urdos_rsa_decrypt(URDOS_RSA_SCHEME_1, &k1, test_bytes, NULL, ct, 128u, plain, sizeof(plain), &plain_len));
        c1[2][63] ^= 0x01u;
        /*
         * d mod (q - 1), and d mod (p - 1), with one bit flipped inside its range so that the
         * components still make a whole key (tools/vectors/rsa_crt_fault.py, RSA_FAULT_*_FLIP: of an exponent over 256
         * bits): refused by urdos_rsa_crt_check and by every private operation, the key whole taken; a flip that makes no
         * key refused too; with the crypto arena full "not looked at" (NOT_CHECKED), never "no" for the whole key.
         */
        {
            static const rsa_crt_flip f1024[3] = {
                { RSA_CRT_DQ, RSA_FAULT_SD1024_DQ, RSA_FAULT_SD1024_DQ_EBITS },
                { RSA_CRT_DP, RSA_FAULT_SD1024_DP, RSA_FAULT_SD1024_DP_EBITS },
                { RSA_CRT_DQ, RSA_FAULT_SD1024_NOKEY, 0u },
            };
            static const rsa_crt_flip f2048[3] = {
                { RSA_CRT_DQ, RSA_FAULT_SD2048_DQ, RSA_FAULT_SD2048_DQ_EBITS },
                { RSA_CRT_DP, RSA_FAULT_SD2048_DP, RSA_FAULT_SD2048_DP_EBITS },
                { RSA_CRT_DQ, RSA_FAULT_SD2048_NOKEY, 0u },
            };

            for (i = 0u; i < 3u; i++) {
                /* The script's e' is over 256 bits for the first two: only the exponent's length refuses them. */
                CHECK(i == 2u || (f1024[i].ebits > 256u && f2048[i].ebits > 256u));
                rsa_crt_fault_holds(&c1[0][0], 64u, &f1024[i], test_bytes);
                rsa_crt_fault_holds(&p[0][0], 128u, &f2048[i], test_bytes);
            }
            rsa_crt_arena_holds(&c1[0][0], 64u, &f1024[0]);
            rsa_crt_arena_holds(&p[0][0], 128u, &f2048[0]);
            /* d mod (p - 1) = d mod (q - 1) = 1, inside their ranges: the components' exponent is 1, of one bit: no key. */
            {
                static uint8_t one[5][64];

                memcpy(one, c1, sizeof(one));
                memset(one[3], 0, 64u);
                memset(one[4], 0, 64u);
                one[3][63] = 1u;
                one[4][63] = 1u;
                CHECK_EQ_U(urdos_rsa_crt_check(one[0], one[1], one[2], one[3], one[4], 64u), URDOS_KEY_NOT_ONE);
                urdos_wipe(one, sizeof(one));
            }
        }
        urdos_wipe(c1, sizeof(c1));
    }
    urdos_wipe(d, sizeof(d));
    urdos_wipe(p, sizeof(p));
    /* ECC: the vectors' points and scalars hold on their curves, not on the other. */
    {
        uint8_t q[65];
        uint8_t s[32];

        CHECK_EQ_U(hex_bytes(V_P256_Q, q, sizeof(q)), 65u);
        CHECK_EQ_U(urdos_ecc_public_check(0x00u, q, 65u), URDOS_KEY_USABLE);
        CHECK_EQ_U(urdos_ecc_public_check(0x03u, q, 65u), URDOS_KEY_NOT_ONE);
        CHECK_EQ_U(urdos_ecc_public_check(0x01u, q, 65u), URDOS_KEY_NOT_ONE);
        CHECK_EQ_U(hex_bytes(V_BP256_Q, q, sizeof(q)), 65u);
        CHECK_EQ_U(urdos_ecc_public_check(0x03u, q, 65u), URDOS_KEY_USABLE);
        CHECK_EQ_U(hex_bytes(V_P256_D, s, sizeof(s)), 32u);
        CHECK_EQ_U(urdos_ecc_private_check(0x00u, s, 32u), URDOS_KEY_USABLE);
        memset(s, 0, sizeof(s));
        CHECK_EQ_U(urdos_ecc_private_check(0x00u, s, 32u), URDOS_KEY_NOT_ONE);
        memset(s, 0xFF, sizeof(s));
        CHECK_EQ_U(urdos_ecc_private_check(0x00u, s, 32u), URDOS_KEY_NOT_ONE);
    }
}

/* ---- power cuts at every flash operation of a Data Store write and a key record write ---- */

static void cut_every(test_backing backing, bool keys)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    uint8_t data[600];
    size_t n;
    unsigned long total;
    unsigned long cut;
    unsigned whole = 0u;
    unsigned none = 0u;

    if (keys) {
        n = 0u;
        data[n++] = 0x73u;
        n += field_hex(&data[n], 0xA1u, V_RSA2048_N, false, false);
        n += field_hex(&data[n], 0xA0u, V_RSA2048_E, false, false);
        data[n++] = 0u;
    } else {
        uint8_t value[260];

        memset(value, 0x44, sizeof(value));
        value[0] = 0x66u;
        value[1] = 0x81u;
        value[2] = 0xF0u;
        n = dgi(data, 0x0070u, value, 3u + 0xF0u);
    }
    fresh_on(backing, IMAGE);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    for (cut = 0u;; cut++) {
        unsigned sw;
        bool there;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        use(MNO);
        card_flash.ops = 0u;
        card_flash.cut_at = cut;
        card_flash.style = CUT_PART;
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        CHECK(urdos_tx_begin(urdos_card_tx(&card)));
        if (keys) {
            sw = put(0x80u, 0x01u, data, 200u);
            sw = (sw == URDOS_SW_OK) ? put(0x00u, 0x01u, &data[200], n - 200u) : sw;
        } else {
            sw = store(0x88u, 0x00u, data, n);
        }
        (void)urdos_tx_commit(urdos_card_tx(&card));
        total = card_flash.ops;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        if (keys) {
            urdos_sd_record r;

            there = urdos_sd_record_read(card.fs, MNO, 0x73u, 0x01u, &r);
            CHECK(!there || (r.c[0].len == 256u && r.count == 2u));
            urdos_wipe(&r, sizeof(r));
        } else {
            uint8_t got[255];
            size_t len = 0u;

            there = urdos_sd_store_get(card.fs, MNO, 0x66u, got, sizeof(got), &len);
            CHECK(!there || (len == 0xF0u && got[0] == 0x44u && got[len - 1u] == 0x44u));
        }
        if (there) {
            whole++;
        } else {
            none++;
        }
        if (cut == 0u) {
            CHECK_EQ_U(sw, URDOS_SW_OK);
            CHECK(there);
            card_flash.cut_at = 0u;
            if (total == 0u) {
                break;
            }
            continue;
        }
        if (cut > total) {
            break;
        }
    }
    card_flash.cut_at = 0u;
    CHECK(none > 0u);
    CHECK(whole > 0u);
    CHECK(!card_flash.violation);
}

static void test_power_cuts(void)
{
    unsigned b;

    for (b = 0u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        cut_every(test_stored_backing(b), false);
        cut_every(test_stored_backing(b), true);
    }
}

void test_sd_perso(void);
void test_sd_perso(void)
{
    test_store_room();
    test_dgi_table();
    test_store_data_dgis();
    test_store_data_command();
    test_store_data_keys();
    test_store_data_default_key_set();
    test_store_data_psk();
    test_store_scp81_parameters();
    test_put_key();
    test_get_data_objects();
    test_crypto();
    test_power_cuts();
}
