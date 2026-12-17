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
 * UrdOS tests: Local Key Establishment, the odd AUTHENTICATE's context '110' (TS 31.102 v19.5 clauses
 * 7.1.1.11, 7.1.1.12, 7.1.2.6; TS 31.103 v19 clauses 7.1.1.5, 7.1.1.6, 7.1.2.5) on TS 33.110 v19 clause 4.5.2
 * and Annex A. The card first bootstraps and derives Ks_int_NAF with the vectors of tests/gba_reference.py;
 * Ks_local and both MACs are those of tests/lke_reference.py (Python's hmac and hashlib).
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "naa_image.h"
#include "support.h"
#include "urdos/crypto.h"
#include "urdos/gba.h"
#include "urdos/lke.h"

#define USIM "A0000000871002FF49FF0589"
#define ISIM "A0000000871004FF49FF0589"

typedef struct {
    const char *app, *rand, *autn, *plain_autn, *res, *ck, *ik, *naf_id, *impi, *ks_ext, *ks_int;
} gba_vector;

static const gba_vector VECTORS[] = {
#include "data/gba_custom.inc"
};

typedef struct {
    unsigned vector;
    const char *terminal_id, *term_appli, *uicc_appli, *randx, *counter_limit, *request_mac, *response_mac, *ks_local;
} lke_case;

static const lke_case CASES[] = {
#include "data/lke_custom.inc"
};

static urdos_features features;

static unsigned with_response(const char *hex)
{
    unsigned sw = run_hex(hex);

    if ((sw & 0xFF00u) == 0x6100u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

/* An image with GBA's files, EF ICCID, services 68 and 76 in EF UST and 2 and 4 in EF IST; `objects` 0 for the default. */
static void start(uint8_t objects)
{
    naa_spec_default();
    naa_spec.options = NAA_IMAGE_GBA | NAA_IMAGE_ICCID;
    /* UST: 27, 38 (bytes 4 and 5), 68 (byte 9 b4) and 76 (byte 10 b4); IST: 2 and 4. */
    naa_spec.ust = "0000000420000000080800000000000000000000";
    naa_spec.ist = "0A0000";
    naa_spec.objects = objects;
    features = naa_features(URDOS_FUNCTIONS_BUILT);
    naa_fresh(&features);
}

/* Bootstrapping, the ME's B-TID "b@t" with a key lifetime of 2, NAF derivation for the vector's NAF_ID (tests/test_auth_contexts.c's steps). */
static void gba_for(const gba_vector *v)
{
    char apdu[700];
    bool isim = v->app[0] == 'I';
    size_t naf_len = strlen(v->naf_id) / 2u;
    size_t impi_len = strlen(v->impi) / 2u;
    uint8_t b_tid[7];

    CHECK_EQ_U(run_hex(isim ? "00 A4 04 0C 0C " ISIM : "00 A4 04 0C 0C " USIM), 0x9000);
    (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 23 DD 10 %s 10 %s", v->rand, v->autn);
    CHECK_EQ_U(with_response(apdu), 0x9000);
    CHECK_EQ_U(hex_bytes("03624074020001", b_tid, sizeof(b_tid)), 7u);
    CHECK(urdos_fs_write(&ref_fs, isim ? naa_tree.isim_gbabp : naa_tree.gbabp, 17u, b_tid, sizeof(b_tid)));
    if (isim) {
        (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 %02X DE %02X %s", (unsigned)(2u + naf_len), (unsigned)naf_len, v->naf_id);
    } else {
        (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 %02X DE %02X %s %02X %s", (unsigned)(3u + naf_len + impi_len), (unsigned)naf_len, v->naf_id,
                       (unsigned)impi_len, v->impi);
    }
    CHECK_EQ_U(with_response(apdu), 0x9000);
}

/* A TLV in hex: the tag, its length (one octet, or '81' and one), its value. */
static size_t put(char *text, size_t cap, size_t at, unsigned tag, const char *value_hex)
{
    size_t len = strlen(value_hex) / 2u;
    int n = (len < 0x80u) ? snprintf(&text[at], cap - at, "%02X%02X%s", tag, (unsigned)len, value_hex)
                          : snprintf(&text[at], cap - at, "%02X81%02X%s", tag, (unsigned)len, value_hex);

    return (n > 0 && (size_t)n < cap - at) ? at + (size_t)n : at;
}

/* The Key Identifier's value: NAF_ID, Terminal_ID, Terminal_appli_ID, UICC_appli_ID, RANDx. */
static void identifier(char *text, size_t cap, const char *naf, const char *tid, const char *tapp, const char *uapp, const char *randx)
{
    size_t at = 0u;

    text[0] = '\0';
    at = put(text, cap, at, 0x83u, naf);
    at = put(text, cap, at, 0x84u, tid);
    at = put(text, cap, at, 0x85u, tapp);
    at = put(text, cap, at, 0x86u, uapp);
    (void)put(text, cap, at, 0x87u, randx);
}

/*
 * The object's value sent in one block of the odd instruction (P2 '86', the LKE context of Table 7.1.2-2), then the
 * first response block: its status word, the response left in `out`. `inner` is the hex of the value of '73'.
 */
static unsigned lke_run(const char *inner)
{
    char apdu[1200];
    size_t len = 0u;
    unsigned sw;

    for (const char *c = inner; *c != '\0'; c++) {
        len += (*c != ' ') ? 1u : 0u;
    }
    len /= 2u;

    if (len < 0x80u) {
        (void)snprintf(apdu, sizeof(apdu), "00 89 80 86 %02X 73 %02X %s", (unsigned)(len + 2u), (unsigned)len, inner);
    } else {
        (void)snprintf(apdu, sizeof(apdu), "00 89 80 86 %02X 73 81 %02X %s", (unsigned)(len + 3u), (unsigned)len, inner);
    }
    sw = run_hex(apdu);
    if (sw != 0x62F3u) {
        return sw;
    }
    /* The first response block with Le '00'; the card answers '6C xx' for a shorter response (TS 102 221 v18.4 Annex M.3). */
    sw = run_hex("00 89 A0 86 00");
    if ((sw & 0xFF00u) == 0x6C00u) {
        CHECK_EQ_U(out_len, 2u);
        sw = RUN(0x00, 0x89, 0xA0, 0x86, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

static unsigned derive(const char *counter_limit, const char *mac, const char *id)
{
    char inner[1100];
    size_t at = 0u;
    char wrapped[600];

    at = put(inner, sizeof(inner), at, 0x80u, "01");
    at = put(inner, sizeof(inner), at, 0x81u, counter_limit);
    at = put(inner, sizeof(inner), at, 0x82u, mac);
    (void)snprintf(wrapped, sizeof(wrapped), "%s", id);
    (void)put(inner, sizeof(inner), at, 0xA0u, wrapped);
    return lke_run(inner);
}

static unsigned check_available(const char *id)
{
    char inner[700];
    size_t at = put(inner, sizeof(inner), 0u, 0x80u, "02");

    (void)put(inner, sizeof(inner), at, 0xA0u, id);
    return lke_run(inner);
}

/* The identifier of a case as the parser gives it back, for the functions under the command. */
static bool parsed(const char *id_hex, uint8_t *buf, size_t cap, urdos_lke_identifier *id)
{
    size_t n = hex_bytes(id_hex, buf, cap);

    return urdos_lke_identifier_parse(buf, n, id);
}

/* ---- the reference's cases, each through the card ---- */
static void test_lke_cases(void)
{
    char id[700];
    char want[100];
    char bad_mac[40];

    CHECK_EQ_U(sizeof(CASES) / sizeof(CASES[0]), 2u * (sizeof(VECTORS) / sizeof(VECTORS[0])));
    for (size_t i = 0; i < sizeof(CASES) / sizeof(CASES[0]); i++) {
        const lke_case *c = &CASES[i];
        const gba_vector *v = &VECTORS[c->vector];
        bool isim = v->app[0] == 'I';
        uint8_t raw[300];
        uint8_t key[URDOS_LKE_KEY_LEN];
        uint8_t limit[URDOS_LKE_COUNTER_LIMIT_LEN];
        uint8_t want_key[URDOS_LKE_KEY_LEN];
        uint8_t want_limit[URDOS_LKE_COUNTER_LIMIT_LEN];
        urdos_lke_identifier parts;

        start(0u);
        gba_for(v);
        identifier(id, sizeof(id), v->naf_id, c->terminal_id, c->term_appli, c->uicc_appli, c->randx);
        /* None yet: "In case no valid Ks_local key is available the command fails and the status word '6A88'". */
        CHECK_EQ_U(check_available(id), 0x6A88);
        /* A MAC the key does not give: '98 62', and nothing kept. */
        (void)snprintf(bad_mac, sizeof(bad_mac), "%s", c->request_mac);
        bad_mac[31] = (bad_mac[31] == '0') ? '1' : '0';
        CHECK_EQ_U(derive(c->counter_limit, bad_mac, id), 0x9862);
        CHECK_EQ_U(check_available(id), 0x6A88);
        /* The terminal's MAC: Table 5, '73' '80 01 DB' '82 10' and the MAC of "verification successful". */
        CHECK_EQ_U(derive(c->counter_limit, c->request_mac, id), 0x9000);
        (void)snprintf(want, sizeof(want), "73 15 80 01 DB 82 10 %s", c->response_mac);
        CHECK(data_is(want));
        /* Table 7: available now. */
        CHECK_EQ_U(check_available(id), 0x9000);
        CHECK(data_is("73 03 80 01 DB"));
        /* The key and its Counter Limit as the secure channel gets them: Ks_local of the reference. */
        CHECK(parsed(id, raw, sizeof(raw), &parts));
        CHECK_EQ_U(urdos_lke_use(&ref_fs, isim ? naa_tree.isim : naa_tree.usim, &parts, key, limit), URDOS_LKE_OK);
        CHECK_EQ_U(hex_bytes(c->ks_local, want_key, sizeof(want_key)), URDOS_LKE_KEY_LEN);
        CHECK_EQ_U(hex_bytes(c->counter_limit, want_limit, sizeof(want_limit)), URDOS_LKE_COUNTER_LIMIT_LEN);
        CHECK(memcmp(key, want_key, sizeof(key)) == 0 && memcmp(limit, want_limit, sizeof(limit)) == 0);
        /* The other application has none of it. */
        CHECK_EQ_U(urdos_lke_available(&ref_fs, isim ? naa_tree.usim : naa_tree.isim, &parts), URDOS_LKE_NO_KEY);
    }
}

/* ---- every refusal ---- */
static void test_lke_refusals(void)
{
    const lke_case *c = &CASES[0];
    const gba_vector *v = &VECTORS[c->vector];
    char id[700];
    char other[700];

    start(0u);
    gba_for(v);
    identifier(id, sizeof(id), v->naf_id, c->terminal_id, c->term_appli, c->uicc_appli, c->randx);
    /* No Ks_int_NAF for another NAF_ID: '6A 88' ("If no valid Ks_int_NAF is available"). */
    identifier(other, sizeof(other), "6E6166392E6578616D706C652E74657374", c->terminal_id, c->term_appli, c->uicc_appli, c->randx);
    CHECK_EQ_U(derive(c->counter_limit, c->request_mac, other), 0x6A88);
    /* A record of EF GBANL with that NAF_ID which the card derived no key for (the administrator's): no Ks_int_NAF either. */
    {
        uint8_t record[64];
        size_t n;

        memset(record, 0xFF, sizeof(record));
        n = hex_bytes("80 11 6E6166392E6578616D706C652E74657374 81 03 624074", record, sizeof(record));
        CHECK_EQ_U(n, 24u);
        CHECK(urdos_fs_write_record(&ref_fs, naa_tree.gbanl, 2u, record));
        CHECK_EQ_U(derive(c->counter_limit, c->request_mac, other), 0x6A88);
    }
    /* Fields that are not as Table 4 has them: '67 00'. */
    CHECK_EQ_U(derive("000102030405060708091011121314", c->request_mac, id), 0x6700);    /* 15 octets */
    CHECK_EQ_U(derive("00010203040506070809101112131415FF", c->request_mac, id), 0x6700);
    CHECK_EQ_U(derive(c->counter_limit, "0001020304050607080910111213", id), 0x6700); /* a MAC of 14 octets */
    identifier(other, sizeof(other), v->naf_id, "0102030405060708090A0B", c->term_appli, c->uicc_appli, c->randx); /* Terminal_ID of 11 */
    CHECK_EQ_U(derive(c->counter_limit, c->request_mac, other), 0x6700);
    identifier(other, sizeof(other), v->naf_id, c->terminal_id, "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20", c->uicc_appli,
               c->randx); /* 33 */
    CHECK_EQ_U(derive(c->counter_limit, c->request_mac, other), 0x6700);
    identifier(other, sizeof(other), v->naf_id, c->terminal_id, c->term_appli, "000102030405060708090A0B0C0D0E0F10", c->randx); /* 17 */
    CHECK_EQ_U(derive(c->counter_limit, c->request_mac, other), 0x6700);
    identifier(other, sizeof(other), v->naf_id, c->terminal_id, c->term_appli, c->uicc_appli, "000102030405060708090A0B0C0D0E0F10"); /* 17 */
    CHECK_EQ_U(derive(c->counter_limit, c->request_mac, other), 0x6700);
    identifier(other, sizeof(other), "", c->terminal_id, c->term_appli, c->uicc_appli, c->randx); /* no NAF_ID */
    CHECK_EQ_U(check_available(other), 0x6700);
    /* The Key Identifier's TLVs out of order, one missing, an octet after it, the Control TLV not first. */
    CHECK_EQ_U(check_available("8401018303616263850101860101870101"), 0x6700);
    CHECK_EQ_U(check_available("8303616263840101850101860101"), 0x6700);
    CHECK_EQ_U(check_available("8303616263840101850101860101870101"), 0x6A88);
    CHECK_EQ_U(lke_run("80 01 02 81 01 00 A0 0B 83 01 61 84 00 85 00 86 00 87 00"), 0x6700);
    CHECK_EQ_U(lke_run("A0 0B 83 01 61 84 00 85 00 86 00 87 00 80 01 02"), 0x6700);
    CHECK_EQ_U(lke_run("80 01 02 A0 0B 83 01 61 84 00 85 00 86 00 87 00"), 0x6A88);
    CHECK_EQ_U(lke_run("80 01 02 A0 0B 83 01 61 84 00 85 00 86 00 87 00 FF"), 0x6700);
    /* Key Derivation without its Counter Limit or MAC, or with them the other way round. */
    {
        char inner[800];
        size_t at = put(inner, sizeof(inner), 0u, 0x80u, "01");

        (void)put(inner, sizeof(inner), at, 0xA0u, id);
        CHECK_EQ_U(lke_run(inner), 0x6700);
        at = put(inner, sizeof(inner), 0u, 0x80u, "01");
        at = put(inner, sizeof(inner), at, 0x82u, c->request_mac);
        at = put(inner, sizeof(inner), at, 0x81u, c->counter_limit);
        (void)put(inner, sizeof(inner), at, 0xA0u, id);
        CHECK_EQ_U(lke_run(inner), 0x6700);
    }
    /* A mode Table 3 does not have. */
    CHECK_EQ_U(lke_run("80 01 03 A0 0B 83 01 61 84 00 85 00 86 00 87 00"), 0x6700);
    /* No EF ICCID: '6F 00', nothing a terminal can put right. */
    CHECK(urdos_fs_delete(&ref_fs, urdos_fs_child(&ref_fs, naa_tree.mf, 0x2FE2u)) == URDOS_FS_OK);
    CHECK_EQ_U(derive(c->counter_limit, c->request_mac, id), 0x6F00);
    /* The parser itself: nothing, one octet, a cut header, a length beyond the value. */
    {
        urdos_lke_identifier parts;
        static const uint8_t cut[] = { 0x83u, 0x05u, 0x61u };
        static const uint8_t over[] = { 0x83u, 0x81u, 0xFFu, 0x61u };

        CHECK(!urdos_lke_identifier_parse(cut, 0u, &parts));
        CHECK(!urdos_lke_identifier_parse(cut, 1u, &parts));
        CHECK(!urdos_lke_identifier_parse(cut, 2u, &parts));
        CHECK(!urdos_lke_identifier_parse(cut, sizeof(cut), &parts));
        CHECK(!urdos_lke_identifier_parse(over, sizeof(over), &parts));
    }
}

/* ---- the slots: the same identifier in its slot, a new one in a free one, else over the last of the order ---- */

/* A derivation the card's own functions make the MAC of (the cases above hold those to the reference). */
static unsigned derive_with_randx(const gba_vector *v, const char *randx, const char *counter_limit)
{
    static const uint8_t ICCID[10] = { 0x98, 0x88, 0x10, 0, 0, 0, 0, 0, 0, 0x10 };
    uint8_t ks_int[32], naf[64], rx[16], cl[16], ks_local[32], mac[32];
    uint8_t m[200];
    const uint8_t b_tid[3] = { 'b', '@', 't' };
    size_t naf_len = hex_bytes(v->naf_id, naf, sizeof(naf));
    size_t rx_len = hex_bytes(randx, rx, sizeof(rx));
    char id[700];
    char mac_hex[40];
    size_t at = 0;

    CHECK_EQ_U(hex_bytes(v->ks_int, ks_int, 32), 32);
    CHECK_EQ_U(hex_bytes(counter_limit, cl, 16), 16);
    {
        const uint8_t *p[7] = { b_tid, (const uint8_t *)"\x01", ICCID, (const uint8_t *)"t", (const uint8_t *)"u", rx, cl };
        size_t l[7] = { 3u, 1u, 10u, 1u, 1u, rx_len, 16u };

        CHECK(urdos_gba_kdf_parts(ks_int, 32u, 0x01u, p, l, 7u, ks_local));
    }
    memcpy(&m[at], naf, naf_len);
    at += naf_len;
    m[at++] = 0x01u;
    memcpy(&m[at], ICCID, 10u);
    at += 10u;
    m[at++] = 't';
    m[at++] = 'u';
    memcpy(&m[at], rx, rx_len);
    at += rx_len;
    memcpy(&m[at], cl, 16u);
    at += 16u;
    CHECK(urdos_hmac_sha256(ks_local, 32u, m, at, mac));
    for (size_t i = 0; i < 16u; i++) {
        (void)snprintf(&mac_hex[2u * i], 3u, "%02X", mac[i]);
    }
    identifier(id, sizeof(id), v->naf_id, "01", "74", "75", randx);
    return derive(counter_limit, mac_hex, id);
}

static unsigned available_randx(const gba_vector *v, const char *randx)
{
    char id[700];

    identifier(id, sizeof(id), v->naf_id, "01", "74", "75", randx);
    return check_available(id);
}

static void test_lke_slots(void)
{
    static const char *const RANDX[] = { "01", "02", "03", "04", "05", "06" };
    static const char LIMIT[] = "00000000000000000000000000000001";
    static const char LIMIT2[] = "00000000000000000000000000000002";
    const gba_vector *v = &VECTORS[0];

    CHECK_EQ_U(URDOS_LKE_SLOTS, 4u);
    /* Room for every slot: four keys kept, the fifth over the oldest. */
    start(16u);
    gba_for(v);
    for (size_t i = 0; i < 4u; i++) {
        CHECK_EQ_U(derive_with_randx(v, RANDX[i], LIMIT), 0x9000);
    }
    for (size_t i = 0; i < 4u; i++) {
        CHECK_EQ_U(available_randx(v, RANDX[i]), 0x9000);
        CHECK(urdos_fs_object_find_variant(&ref_fs, URDOS_OBJECT_LKE, naa_tree.usim, (uint8_t)i) != URDOS_OBJECT_NONE);
    }
    /* The same identifier again goes into its own slot (with its new Counter Limit), and becomes the newest. */
    CHECK_EQ_U(derive_with_randx(v, RANDX[0], LIMIT2), 0x9000);
    CHECK_EQ_U(derive_with_randx(v, RANDX[4], LIMIT), 0x9000);
    /* "The last Ks_local identifier in this list corresponds to the Ks_local to overwrite": RANDx 02 went. */
    CHECK_EQ_U(available_randx(v, RANDX[1]), 0x6A88);
    CHECK_EQ_U(available_randx(v, RANDX[0]), 0x9000);
    CHECK_EQ_U(available_randx(v, RANDX[2]), 0x9000);
    CHECK_EQ_U(available_randx(v, RANDX[4]), 0x9000);
    /* A key the secure channel used is the newest: the next goes over 04, not 03's elder. */
    {
        char id[700];
        uint8_t raw[300];
        uint8_t key[32];
        uint8_t limit[16];
        urdos_lke_identifier parts;

        identifier(id, sizeof(id), v->naf_id, "01", "74", "75", RANDX[2]);
        CHECK(parsed(id, raw, sizeof(raw), &parts));
        CHECK_EQ_U(urdos_lke_use(&ref_fs, naa_tree.usim, &parts, key, limit), URDOS_LKE_OK);
        identifier(id, sizeof(id), v->naf_id, "01", "74", "75", RANDX[0]);
        CHECK(parsed(id, raw, sizeof(raw), &parts));
        CHECK_EQ_U(urdos_lke_use(&ref_fs, naa_tree.usim, &parts, key, limit), URDOS_LKE_OK);
        CHECK_EQ_U(limit[15], 0x02u);
        identifier(id, sizeof(id), v->naf_id, "01", "74", "75", RANDX[1]);
        CHECK(parsed(id, raw, sizeof(raw), &parts));
        CHECK_EQ_U(urdos_lke_use(&ref_fs, naa_tree.usim, &parts, key, limit), URDOS_LKE_NO_KEY);
    }
    CHECK_EQ_U(derive_with_randx(v, RANDX[5], LIMIT), 0x9000);
    CHECK_EQ_U(available_randx(v, RANDX[3]), 0x6A88);
    CHECK_EQ_U(available_randx(v, RANDX[2]), 0x9000);
    CHECK_EQ_U(available_randx(v, RANDX[0]), 0x9000);
    /* Room for one object only (the USIM's AKA, SQN, the ISIM's, the seed, the GBA object: six): the second key goes over the first. */
    start(7u);
    gba_for(v);
    CHECK_EQ_U(derive_with_randx(v, RANDX[0], LIMIT), 0x9000);
    CHECK_EQ_U(derive_with_randx(v, RANDX[1], LIMIT), 0x9000);
    CHECK_EQ_U(available_randx(v, RANDX[0]), 0x6A88);
    CHECK_EQ_U(available_randx(v, RANDX[1]), 0x9000);
    /* Room for none: "no memory space available", '98 66' (TS 31.102 v19.5 clause 7.3.1). */
    start(6u);
    gba_for(v);
    CHECK_EQ_U(derive_with_randx(v, RANDX[0], LIMIT), 0x9866);
}

void test_lke(void)
{
    test_lke_cases();
    test_lke_refusals();
    test_lke_slots();
}
