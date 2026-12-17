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
 * UrdOS tests: the IPAe (core/src/ipae.c, core/src/ipae_activation.c; urdos/ipae.h) on the scripted terminal of
 * tests/ipae_terminal.c, with the TLS STAND-IN of tests/ipae_tls_standin.c, which passes octets through unchanged.
 *
 * The octets the card is held to are pySim's (TS 102 223 v18.3), dnspython's (RFC 1035), datetime's and asn1tools' on
 * the SGP.32 v1.3 module's own types (tests/ipae_reference.py, tests/data/ipae_vectors.inc).
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "ipae_terminal.h"
#include "support.h"
#include "tls_replay.h"
#include "urdos/bip.h"
#include "urdos/cat.h"
#include "urdos/eim_codec.h"
#include "urdos/ipae.h"
#include "urdos/ipae_settings.h"
#include "urdos/random.h"
#include "urdos/scp81.h"

#include "cat_rows.inc"

#define VECTOR(name, hex) static const char name[] = hex;
IPAE_COMMAND_ROWS(VECTOR)
IPAE_ASN1_ROWS(VECTOR)
#undef VECTOR

/* TERMINAL CAPABILITY (TS 102 221 v18.4 clause 11.1.19): tag '84' with b1 clear (no IPAd) or set, and none at all. */
#define CAPABILITY_NO_IPAD "80AA000005A903840100"
#define CAPABILITY_IPAD "80AA000005A903840101"
#define ISD_R "A0000005591010FFFFFFFF8900000100"
#define STORE(hex) "80E29100" hex
#define STATUS "80F2000C"

static const urdos_toolkit_application *const ipae_apps[] = { &urdos_ipae_application, NULL };

/* A second application of the tests: one command when asked, to hold the slot or send a REFRESH between two steps. */
#define OTHER 0x31u
static uint8_t other_wants; /* 0: nothing; else a type of command: '01' REFRESH '09', '44' GET CHANNEL STATUS */
static unsigned other_issued;

static void other_run(urdos_card *c)
{
    if (other_wants == 0x01u && urdos_cat_refresh(c, OTHER, 0x09u)) {
        other_wants = 0u;
        other_issued++;
    } else if (other_wants == 0x44u && urdos_cat_get_channel_status(c, OTHER)) {
        other_wants = 0u;
        other_issued++;
    }
}

static const urdos_toolkit_application other_app = { OTHER, NULL, 0u, 0u, NULL, NULL, NULL, NULL, other_run, NULL, NULL };
static const urdos_toolkit_application *const ipae_and_other[] = { &urdos_ipae_application, &other_app, NULL };

/* ---- the ESipa side of the tests (a stand-in for core/src/esipa.c): a request of so many octets, an answer of so many ---- */
static struct {
    const char *host;
    uint16_t port;
    bool none;
    size_t request_len;
    size_t given;
    unsigned exchanges;
    unsigned answered;
    size_t answer_len;
    size_t got;
    uint8_t last_verdict; /* urdos_ipae_answer of the last exchange */
    unsigned ended;
    unsigned ended_ok;
    uint8_t answer[600];
    unsigned requests_begun;
    /* trustedEimPkTls as the codec keeps it: the content of a SubjectPublicKeyInfo (the IPAe reads it before it connects). */
    const uint8_t *trust;
    size_t trust_len;
    uint8_t trust_kind;
} es;

static bool es_target(urdos_card *c, urdos_ipae_target *t)
{
    (void)c;
    if (es.none) {
        return false;
    }
    t->host = es.host;
    t->host_len = strlen(es.host);
    t->port = es.port;
    t->trust = es.trust;
    t->trust_len = es.trust_len;
    t->trust_kind = es.trust_kind;
    return true;
}

static uint8_t request_byte(size_t i)
{
    return (uint8_t)(0x52u + i);
}

static size_t es_request(urdos_card *c, uint8_t *out_buf, size_t cap)
{
    size_t n = es.request_len - es.given;
    size_t i;

    (void)c;
    if (es.given == 0u && n > 0u) {
        es.requests_begun++;
    }
    if (n > cap) {
        n = cap;
    }
    for (i = 0u; i < n; i++) {
        out_buf[i] = request_byte(es.given + i);
    }
    es.given += n;
    return n;
}

static urdos_ipae_answer es_answer(urdos_card *c, const uint8_t *in, size_t len)
{
    (void)c;
    if (es.got + len <= sizeof(es.answer)) {
        memcpy(&es.answer[es.got], in, len);
    }
    es.got += len;
    if (es.got < es.answer_len) {
        return URDOS_IPAE_ANSWER_MORE;
    }
    es.answered++;
    if (es.answered < es.exchanges) {
        es.given = 0u;
        es.got = 0u;
        rig.eim_request_len = es.request_len;
        return URDOS_IPAE_ANSWER_NEXT;
    }
    return (urdos_ipae_answer)es.last_verdict;
}

static void es_ended(urdos_card *c, bool ok)
{
    (void)c;
    es.ended++;
    es.ended_ok += ok ? 1u : 0u;
}

/* On the stand-in, which passes octets through (tests/ipae_tls_standin.c); tests/test_ipae_tls.c runs the real client. */
static const urdos_ipae_esipa test_esipa = { es_target, es_request, es_answer, es_ended, &ipae_tls_standin_ops, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };

/* The eIM's answer behind the TCP channel: 'A' then 01, 02, ... */
static uint8_t eim_answer[600];

static void es_reset(void)
{
    size_t i;

    memset(&es, 0, sizeof(es));
    es.host = IPAE_HOST;
    es.port = 443u;
    es.request_len = 300u;
    es.exchanges = 1u;
    es.answer_len = 100u;
    es.last_verdict = (uint8_t)URDOS_IPAE_ANSWER_END;
    {
        /* The P-256 key of the recorded flight policy_key_p256, '30 59' and its content (RFC 5280 clause 4.1). */
        const tls_flight *f = tls_flight_named("policy_key_p256");

        es.trust = (f != NULL && f->trust_len > 2u) ? &f->trust[2] : NULL;
        es.trust_len = (f != NULL && f->trust_len > 2u) ? f->trust_len - 2u : 0u;
        es.trust_kind = (uint8_t)URDOS_EIM_KEY_PUBLIC;
    }
    for (i = 0u; i < sizeof(eim_answer); i++) {
        eim_answer[i] = (i == 0u) ? 0x41u : (uint8_t)i;
    }
    rig.eim_answer = eim_answer;
    rig.eim_answer_len = es.answer_len;
    rig.eim_request_len = es.request_len;
}

/* ---- the card ---- */
static const urdos_toolkit_application *const *default_apps;
static const urdos_ipae_esipa *default_esipa;

/* A card on a platform (an eUICC), the build's applications as given, the terminal fresh. */
static void begin_with(const urdos_toolkit_application *const *apps)
{
    if (default_apps == NULL) {
        default_apps = urdos_toolkit_applications;
        default_esipa = urdos_ipae_esipa_ops;
    }
    urdos_toolkit_applications = apps;
    urdos_ipae_esipa_ops = &test_esipa;
    fresh_on(test_stored_backing(2u), 0u);
    ipae_rig_reset();
    es_reset();
    other_wants = 0u;
    other_issued = 0u;
}

static void done(void)
{
    urdos_toolkit_applications = default_apps;
    urdos_ipae_esipa_ops = default_esipa;
}

/* The terminal brings the card up: TERMINAL CAPABILITY (hex, or NULL for none), then a TERMINAL PROFILE (hex, the maximal one for NULL). */
static void bring_up(const char *capability, const char *profile)
{
    if (capability != NULL) {
        CHECK_EQ_U(run_hex(capability), 0x9000u);
    }
    rig.last_sw = run_hex(profile != NULL ? profile : TEST_MAXIMAL_PROFILE);
}

static bool idle_after_one(void)
{
    return card.ipae.step == URDOS_IPAE_IDLE && card.ipae.attempts >= 1u && rig.queued == 0u && (rig.last_sw & 0xFF00u) != 0x9100u;
}

static bool idle_after_two(void);

static bool settled(void)
{
    return (card.ipae.step == URDOS_IPAE_IDLE || card.ipae.step == URDOS_IPAE_CLOSED) && card.ipae.attempts >= 1u && rig.queued == 0u
           && (rig.last_sw & 0xFF00u) != 0x9100u;
}

/* The types of the commands the card issued, in order, as text ("05 27 26 ..."). */
static void types_of(char *text, size_t cap)
{
    unsigned i;
    size_t n = 0u;

    text[0] = '\0';
    for (i = 0u; i < rig.commands && i < IPAE_LOG_MAX && n + 4u < cap; i++) {
        const ipae_logged *c = &rig.log[i];
        size_t at = (c->bytes[1] == 0x81u) ? 3u : 2u;

        n += (size_t)snprintf(&text[n], cap - n, "%s%02X", (i == 0u) ? "" : " ", c->bytes[at + 3u]);
    }
}

static bool types_are(const char *expected)
{
    char text[400];

    types_of(text, sizeof(text));
    if (strcmp(text, expected) != 0) {
        printf("commands: %s\n expected %s\n", text, expected);
        return false;
    }
    return true;
}

/* The logged command n (0 the first). */
static const ipae_logged *command(unsigned n)
{
    return (n < rig.commands && n < IPAE_LOG_MAX) ? &rig.log[n] : NULL;
}

/* ---- RFC 1035 ---- */
static void test_dns_codec(void)
{
    static const struct {
        const char *text;
        const char *wire;
        urdos_ipae_dns_result result;
        unsigned rcode;
        const char *address;
    } rows[] = {
#define ROW(text, wire, result, rcode, address) { (text), (wire), (result), (rcode), (address) },
        IPAE_DNS_ROWS(ROW)
#undef ROW
    };
    uint8_t q[300];
    uint8_t expected[300];
    uint8_t wire[600];
    uint8_t address[4];
    uint8_t want[4];
    char name[300];
    size_t n;
    size_t i;
    unsigned rcodes_seen = 0u;

    /* The query of dnspython: ID 1, RD, one question of type A in class IN. */
    n = urdos_ipae_dns_query(1u, IPAE_HOST, strlen(IPAE_HOST), q, sizeof(q));
    CHECK_EQ_U(n, hex_bytes(IPAE_DNS_QUERY_1, expected, sizeof(expected)));
    CHECK(memcmp(q, expected, n) == 0);
    /* The bounds: no name, an empty label, a label of 64, a name of 254 (255 with its root and first length), a room one short. */
    CHECK_EQ_U(urdos_ipae_dns_query(1u, NULL, 0u, q, sizeof(q)), 0u);
    CHECK_EQ_U(urdos_ipae_dns_query(1u, "", 0u, q, sizeof(q)), 0u);
    CHECK_EQ_U(urdos_ipae_dns_query(1u, "a..b", 4u, q, sizeof(q)), 0u);
    CHECK_EQ_U(urdos_ipae_dns_query(1u, ".a", 2u, q, sizeof(q)), 0u);
    CHECK_EQ_U(urdos_ipae_dns_query(1u, "a.", 2u, q, sizeof(q)), 0u);
    memset(name, 'a', sizeof(name));
    CHECK_EQ_U(urdos_ipae_dns_query(1u, name, 63u, q, sizeof(q)), 12u + 65u + 4u);
    CHECK_EQ_U(urdos_ipae_dns_query(1u, name, 64u, q, sizeof(q)), 0u);
    for (i = 63u; i < 260u; i += 64u) {
        name[i] = '.';
    }
    CHECK_EQ_U(urdos_ipae_dns_query(1u, name, 253u, q, sizeof(q)), 12u + 255u + 4u);
    CHECK_EQ_U(urdos_ipae_dns_query(1u, name, 254u, q, sizeof(q)), 0u);
    CHECK_EQ_U(urdos_ipae_dns_query(1u, IPAE_HOST, strlen(IPAE_HOST), q, 12u + strlen(IPAE_HOST) + 2u + 3u), 0u);
    CHECK_EQ_U(urdos_ipae_dns_query(1u, IPAE_HOST, strlen(IPAE_HOST), NULL, sizeof(q)), 0u);

    /* Every answer of the vectors, read as dnspython reads it. */
    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        uint8_t rcode = 0xEEu;
        urdos_ipae_dns_result r;

        n = hex_bytes(rows[i].wire, wire, sizeof(wire));
        memset(address, 0, sizeof(address));
        r = urdos_ipae_dns_answer(wire, n, 1u, IPAE_HOST, strlen(IPAE_HOST), address, &rcode);
        if (r != rows[i].result) {
            URDOS_TEST_FAIL("FAILED DNS answer \"%s\": %u, dnspython reads %u\n", rows[i].text, (unsigned)r, (unsigned)rows[i].result);
        }
        CHECK_EQ_U(hex_bytes(rows[i].address, want, sizeof(want)), 4u);
        if (rows[i].result == URDOS_IPAE_DNS_ADDRESS) {
            CHECK(memcmp(address, want, 4u) == 0);
        }
        if (rows[i].result == URDOS_IPAE_DNS_RCODE) {
            CHECK_EQ_U(rcode, rows[i].rcode);
            rcodes_seen |= 1u << (rows[i].rcode > 6u ? 6u : rows[i].rcode);
        }
        /* Every length of every vector, cut: never an address unless the whole message gave one, never past its end. */
        {
            size_t cut;

            for (cut = 0u; cut < n; cut++) {
                uint8_t piece[600];

                memcpy(piece, wire, cut);
                r = urdos_ipae_dns_answer(piece, cut, 1u, IPAE_HOST, strlen(IPAE_HOST), address, &rcode);
                CHECK(r != URDOS_IPAE_DNS_ADDRESS || rows[i].result == URDOS_IPAE_DNS_ADDRESS);
            }
        }
    }
    /* RFC 1035 clause 4.1.1: RCODE 1 to 5 by name, and the reserved ones. */
    CHECK_EQ_U(rcodes_seen, 0x7Eu);
    {
        unsigned rcode_rows = 0u;

#define RCODE(value, name) rcode_rows++;
        URDOS_IPAE_RCODE_TABLE(RCODE)
#undef RCODE
        CHECK_EQ_U(rcode_rows, 6u);
    }
    /* Nothing, one octet, a cut header, an answer that over-claims (also rows of the vectors). */
    CHECK_EQ_U(urdos_ipae_dns_answer(NULL, 0u, 1u, IPAE_HOST, strlen(IPAE_HOST), address, NULL), URDOS_IPAE_DNS_MALFORMED);
    /* The dotted IPv4 address the eIM's name may be. */
    CHECK(urdos_ipae_ipv4_literal("192.0.2.4", 9u, address) && address[0] == 192u && address[3] == 4u);
    CHECK(urdos_ipae_ipv4_literal("0.0.0.0", 7u, address));
    CHECK(urdos_ipae_ipv4_literal("255.255.255.255", 15u, address) && address[2] == 255u);
    CHECK(!urdos_ipae_ipv4_literal("256.0.0.1", 9u, address));
    CHECK(!urdos_ipae_ipv4_literal("1.2.3", 5u, address));
    CHECK(!urdos_ipae_ipv4_literal("1.2.3.4.5", 9u, address));
    CHECK(!urdos_ipae_ipv4_literal("1..3.4", 6u, address));
    CHECK(!urdos_ipae_ipv4_literal("1.2.3.", 6u, address));
    CHECK(!urdos_ipae_ipv4_literal("0001.2.3.4", 10u, address));
    CHECK(!urdos_ipae_ipv4_literal(IPAE_HOST, strlen(IPAE_HOST), address));
    CHECK(!urdos_ipae_ipv4_literal("", 0u, address));
    CHECK(!urdos_ipae_ipv4_literal(NULL, 0u, address));
    CHECK(!urdos_ipae_ipv4_literal("1", 1u, address));
    printf("IPAe, RFC 1035: %zu answers read as dnspython reads them, each cut at every length; RCODE 6 of 6 and the reserved\n",
           sizeof(rows) / sizeof(rows[0]));
}

/* ---- TS 102 223 v18.3 clause 8.39 ---- */
static void test_time(void)
{
    static const struct {
        const char *octets;
        bool ok;
        uint32_t seconds;
    } rows[] = {
#define ROW(octets, ok, seconds) { (octets), (ok), (seconds) },
        IPAE_TIME_ROWS(ROW)
#undef ROW
    };
    size_t i;

    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        uint8_t v[7];
        uint32_t s = 0u;

        CHECK_EQ_U(hex_bytes(rows[i].octets, v, sizeof(v)), 7u);
        CHECK_EQ_U(urdos_ipae_time(v, &s), rows[i].ok);
        if (rows[i].ok) {
            CHECK_EQ_U(s, rows[i].seconds);
        }
    }
}

/*
 * The TAC of the terminal's IMEI (TS 102 223 v18.3 clause 8.20, TS 24.008 v19.5 Table 10.5.4), against
 * tests/ipae_reference.py's rows (pySim's IMEI codec and BCD); the boundaries: no value, and every row cut short is not one.
 */
static void test_tac(void)
{
    static const struct {
        const char *imei;
        bool ok;
        const char *tac;
    } rows[] = {
#define ROW(imei, ok, tac) { (imei), (ok), (tac) },
        IPAE_TAC_ROWS(ROW)
#undef ROW
    };
    size_t i;
    unsigned good = 0u;

    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        uint8_t v[8];
        uint8_t tac[4];
        uint8_t want[4];

        CHECK_EQ_U(hex_bytes(rows[i].imei, v, sizeof(v)), 8u);
        CHECK_EQ_U(hex_bytes(rows[i].tac, want, sizeof(want)), 4u);
        memset(tac, 0, sizeof(tac));
        CHECK_EQ_U(urdos_ipae_tac(v, tac), rows[i].ok);
        if (rows[i].ok) {
            CHECK(memcmp(tac, want, sizeof(tac)) == 0);
            good++;
        }
    }
    CHECK_EQ_U(good, 4u);
    CHECK(!urdos_ipae_tac(NULL, (uint8_t[4]){ 0u }));
}

/* ---- TS 102 223 v18.3 clause 8.12: what the IPAe does with each answer ---- */

/* The test's own reading of clause 8.12.11, row by row (17): what is not worth trying again. */
static bool bip_permanent(unsigned value)
{
    return value == 0x05u || value == 0x06u || value == 0x13u || value == 0x15u;
}

/* The test's reading of clause 8.12.0 by the value's first digit and its text, for a command of the IPAe. */
static urdos_ipae_verdict reading(unsigned general, bool has, unsigned additional)
{
    static const struct {
        unsigned value;
        const char *meaning;
    } rows[] = {
#define ROW(value, meaning) { (value), (meaning) },
        CAT_RESULT_ROWS(ROW)
#undef ROW
    };
    size_t i;
    bool known = false;

    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        known = known || rows[i].value == general;
    }
    if (!known) {
        return URDOS_IPAE_RETRY;
    }
    /* "Results '0X' and '1X' indicate that the command has been performed": '0X' goes on; '1X' is the user's end. */
    if (general < 0x10u) {
        return URDOS_IPAE_GO_ON;
    }
    if (general < 0x20u) {
        return URDOS_IPAE_RETRY;
    }
    if (general < 0x30u) {
        return (general == 0x20u && has && additional == 0x04u) ? URDOS_IPAE_NO_SERVICE : URDOS_IPAE_RETRY;
    }
    if (general == 0x3Au) {
        bool row = false;
        static const unsigned bip_rows[] = { 0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u, 0x08u,
                                             0x09u, 0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u };

        for (i = 0u; i < sizeof(bip_rows) / sizeof(bip_rows[0]); i++) {
            row = row || (has && bip_rows[i] == additional);
        }
        return (row && bip_permanent(additional)) ? URDOS_IPAE_CLOSE : URDOS_IPAE_RETRY;
    }
    return (general == 0x30u || general == 0x31u || general == 0x32u || general == 0x36u) ? URDOS_IPAE_CLOSE : URDOS_IPAE_RETRY;
}

static void test_judge(void)
{
    static const struct {
        unsigned value;
        const char *meaning;
    } results[] = {
#define ROW(value, meaning) { (value), (meaning) },
        CAT_RESULT_ROWS(ROW)
#undef ROW
    };
    static const uint8_t types[] = { 0x26u, 0x27u, 0x40u, 0x41u, 0x42u, 0x43u };
    unsigned g;
    unsigned a;
    size_t t;
    unsigned bip_rows = 0u;
    unsigned problem_rows = 0u;

    CHECK_EQ_U(sizeof(results) / sizeof(results[0]), 43u);
    for (t = 0u; t < sizeof(types); t++) {
        for (g = 0u; g < 256u; g++) {
            CHECK_EQ_U(urdos_ipae_judge(types[t], (uint8_t)g, false, 0u), reading(g, false, 0u));
            for (a = 0u; a < 256u; a++) {
                if (urdos_ipae_judge(types[t], (uint8_t)g, true, (uint8_t)a) != reading(g, true, a)) {
                    URDOS_TEST_FAIL("FAILED judge %02X: result %02X %02X\n", types[t], g, a);
                }
                urdos_test_checks++;
            }
        }
    }
#define BIP(value, name) bip_rows++;
    URDOS_CAT_BIP_ERROR_TABLE(BIP)
#undef BIP
#define PROBLEM(value, name) problem_rows++;
    URDOS_CAT_TERMINAL_PROBLEM_TABLE(PROBLEM)
#undef PROBLEM
    CHECK_EQ_U(bip_rows, 17u);
    CHECK_EQ_U(problem_rows, 11u);
    printf("IPAe, TS 102 223 v18.3 clause 8.12: 43 of 43 general results (and the 213 reserved values), clause 8.12.2 11 of 11, "
           "clause 8.12.11 17 of 17, each judged for the 6 commands of the chain with every octet of additional information\n");
}

/* ---- SGP.32 v1.3 clause 3.8.4: activation ---- */

/* STORE DATA of one block with the request (hex), its answer fetched by GET RESPONSE; the status word of the last. */
static unsigned store(const char *hex)
{
    char text[600];
    unsigned sw;

    snprintf(text, sizeof(text), "80E29100%02X%s", (unsigned)(strlen(hex) / 2u), hex);
    sw = run_hex(text);
    if ((sw & 0xFF00u) == 0x6100u) {
        snprintf(text, sizeof(text), "00C00000%02X", sw & 0xFFu);
        sw = run_hex(text);
    }
    return sw;
}

/* The 'E1' template of the ISD-R's SELECT answer: the last octets of the FCI. */
static bool e1_is(const char *expected)
{
    char text[64];
    uint8_t want[16];
    size_t n = hex_bytes(expected, want, sizeof(want));
    unsigned sw = run_hex("00A4040010" ISD_R);

    snprintf(text, sizeof(text), "00C00000%02X", sw & 0xFFu);
    if ((sw & 0xFF00u) != 0x6100u || run_hex(text) != 0x9000u || out_len < n + 2u) {
        return false;
    }
    return memcmp(&out[out_len - 2u - n], want, n) == 0;
}

/* GetEUICCInfo2's ipaMode ('90' in EUICCInfo2, SGP.32 v1.3 clause 5.9.2): the [16] octet, found in the answer. */
static int ipa_mode(void)
{
    size_t i;
    unsigned sw = run_hex(STORE("03" "BF2200"));
    char text[16];
    uint8_t all[1024];
    size_t got = 0u;

    while ((sw & 0xFF00u) == 0x6100u) {
        snprintf(text, sizeof(text), "00C00000%02X", sw & 0xFFu);
        sw = run_hex(text);
        if (out_len >= 2u && got + out_len - 2u <= sizeof(all)) {
            memcpy(&all[got], out, out_len - 2u);
            got += out_len - 2u;
        }
    }
    for (i = 0u; i + 3u <= got; i++) {
        if (all[i] == 0x90u && all[i + 1u] == 0x01u && (all[i + 2u] == 0x00u || all[i + 2u] == 0x01u)) {
            return all[i + 2u];
        }
    }
    return -1;
}

static void test_activation(void)
{
    char text[64];

    /* A build without the IPAe: no ipaeSupported, and IpaeActivationRequest is answered notSupported(1). */
    begin_with(default_apps != NULL ? default_apps : urdos_toolkit_applications);
    CHECK(!urdos_ipae_supported(&card) && !urdos_ipae_active(&card));
    CHECK(e1_is(E1_ENABLED));
    CHECK(test_disable_profile());
    CHECK(e1_is(E1_NONE));
    CHECK_EQ_U(run_hex("00A4040010" ISD_R) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(store(ACTIVATE), 0x9000u);
    CHECK(data_is(ACTIVATION_NOT_SUPPORTED));
    CHECK(!card.ipae.requested);
    done();

    /* With the IPAe: ipaeSupported beside enabledProfile, as asn1tools writes the template; without an enabled profile alone. */
    begin_with(ipae_apps);
    CHECK(urdos_ipae_supported(&card));
    CHECK(e1_is(E1_BOTH));
    CHECK(test_disable_profile());
    CHECK(e1_is(E1_IPAE));
    done();

    /* No TERMINAL CAPABILITY at all: no IPAd indicated, the IPAe is active, its events asked for. */
    begin_with(ipae_apps);
    CHECK(urdos_ipae_active(&card));
    bring_up(NULL, NULL);
    CHECK_EQ_U(rig.last_sw & 0xFF00u, 0x9100u);
    done();

    /* '84' with b1 clear: "the eUICC SHALL activate the IPAe"; GetEUICCInfo2 (opened by the LPAd's '83') says ipae. */
    begin_with(ipae_apps);
    CHECK_EQ_U(run_hex("80AA000008A906830107840100"), 0x9000u);
    CHECK(urdos_ipae_active(&card));
    rig.last_sw = run_hex(TEST_MAXIMAL_PROFILE);
    CHECK_EQ_U(rig.last_sw & 0xFF00u, 0x9100u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(ipa_mode(), 1);
    done();

    /*
     * '84' with b1 set and no IpaeActivationRequest: "the eUICC SHALL NOT activate the IPAe"; no event list of
     * the IPAe's, ipaMode ipad. The OS's own list, '09' and '0A' alone, is the one that follows TERMINAL PROFILE.
     */
    begin_with(ipae_apps);
    CHECK_EQ_U(run_hex(CAPABILITY_IPAD), 0x9000u);
    CHECK(!urdos_ipae_active(&card));
    CHECK_EQ_U(run_hex(TEST_MAXIMAL_PROFILE), 0x910Fu);
    CHECK_EQ_U(test_os_events_handled(0x910Fu), 0x9000u);
    CHECK_EQ_U(run_hex(STATUS), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(ipa_mode(), 0);
    /* The IPAd's request without activateIpae asks for nothing: ok, and nothing changes. */
    CHECK_EQ_U(store(ACTIVATE_NOTHING), 0x9000u);
    CHECK(data_is(ACTIVATION_OK));
    CHECK(!urdos_ipae_active(&card));
    CHECK_EQ_U(run_hex(STATUS), 0x9000u);
    /* With it: ok, the IPAe active, its events owed at once (the next status is '91 XX'), ipaMode ipae. */
    CHECK_EQ_U(store(ACTIVATE) & 0xFF00u, 0x9100u);
    CHECK(data_is(ACTIVATION_OK));
    CHECK(urdos_ipae_active(&card) && card.ipae.requested);
    CHECK_EQ_U(ipa_mode(), 1);
    rig.last_sw = run_hex(STATUS);
    CHECK_EQ_U(rig.last_sw & 0xFF00u, 0x9100u);
    ipae_rig_step();
    CHECK(ipae_same_command(command(0), SET_UP_EVENT_LIST));
    /* Then the first attempt's timer. */
    ipae_rig_step();
    CHECK(ipae_same_command(command(1), TIMER_START_FIRST));
    /* A second request changes nothing more. */
    CHECK_EQ_U(store(ACTIVATE), 0x9000u);
    CHECK(data_is(ACTIVATION_OK));
    /* A reset ends the card session: the request with it (the NOTE of clause 3.8.4: the device resets the eUICC to go back). */
    CHECK(power_cycle());
    CHECK(!card.ipae.requested);
    CHECK_EQ_U(run_hex(CAPABILITY_IPAD), 0x9000u);
    CHECK(!urdos_ipae_active(&card));
    done();

    /* The requests that are not one: '6A 80', whatever the terminal declared, and nothing activated. */
    {
        static const char *const bad[] = {
            "BF42",                   /* a cut header */
            "BF4205800207",           /* a length beyond the octets */
            "BF4200",                 /* no ipaeOption */
            "BF420480020781",         /* named bits with a trailing 1 not last: unused bits not 0 */
            "BF4203810100",           /* [1] in the place of [0] */
            "BF42048002078000",       /* an octet behind the request */
            "BF420780020780800100",   /* ipaeOption twice */
            "BF4203800108",           /* unused bits beyond 7 */
            "BF42028000",             /* a BIT STRING of no octet */
            "BF4204A0020780",         /* [0] constructed */
        };
        size_t i;

        begin_with(ipae_apps);
        CHECK_EQ_U(run_hex(CAPABILITY_IPAD), 0x9000u);
        CHECK_EQ_U(run_hex("00A4040010" ISD_R) & 0xFF00u, 0x6100u);
        for (i = 0u; i < sizeof(bad) / sizeof(bad[0]); i++) {
            snprintf(text, sizeof(text), "80E29100%02X%s", (unsigned)(strlen(bad[i]) / 2u), bad[i]);
            if (run_hex(text) != 0x6A80u) {
                URDOS_TEST_FAIL("FAILED IpaeActivationRequest %s: '%04X'\n", bad[i], (unsigned)run_hex(text));
            }
            CHECK(!card.ipae.requested);
        }
        /* A later member is passed over (EXTENSIBILITY IMPLIED): the request is taken. */
        CHECK_EQ_U(store("BF4207800207808101" "00") & 0xFF00u, 0x9000u);
        CHECK(card.ipae.requested);
        done();
    }
}

/* ---- SGP.32 v1.3 Annex A.2 Table 30: what the device did not offer closes the IPAe ---- */
static void test_mechanisms(void)
{
    static const struct {
        unsigned bit, byte, offset;
        const char *mechanism;
    } table30[] = {
        /* The test's reading of Table 30's IPAe column (pages 194 and 195), each with its bit of TS 102 223 v18.3 clause 5.2. */
        { 0u, 5u, 1u, "SET UP EVENT LIST" },
        { 1u, 3u, 8u, "REFRESH with UICC Reset or eUICC Profile State Change mode" },
        { 2u, 4u, 7u, "PROVIDE LOCAL INFORMATION (IMEI)" },
        { 3u, 4u, 7u, "PROVIDE LOCAL INFORMATION (Location Information)" },
        { 4u, 5u, 5u, "EVENT DOWNLOAD - Location status" },
        { 5u, 8u, 3u, "PROVIDE LOCAL INFORMATION (current date, time and time zone)" },
        { 6u, 4u, 2u, "SEND SHORT MESSAGE" },
        { 7u, 1u, 2u, "ENVELOPE (SMS-PP DOWNLOAD)" },
        { 8u, 8u, 1u, "TIMER MANAGEMENT" },
        { 9u, 1u, 6u, "ENVELOPE (TIMER EXPIRATION)" },
        { 10u, 13u, 2u, "OPEN CHANNEL related to packet data service bearer" },
        { 11u, 12u, 1u, "OPEN CHANNEL" },
        { 12u, 12u, 2u, "CLOSE CHANNEL" },
        { 13u, 12u, 3u, "RECEIVE DATA" },
        { 14u, 12u, 4u, "SEND DATA" },
        { 15u, 12u, 5u, "GET CHANNEL STATUS" },
        { 16u, 6u, 3u, "EVENT DOWNLOAD - Data available" },
        { 17u, 6u, 4u, "EVENT DOWNLOAD - Channel status" },
        { 18u, 17u, 1u, "TCP, UICC in client mode, remote connection (the chain's)" },
        { 19u, 17u, 2u, "UDP, UICC in client mode, remote connection (the chain's)" },
    };
    char text[200];
    size_t i;
    unsigned rows = 0u;

#define ROW(m_bit, m_name, m_byte, m_offset)                                                         \
    CHECK((m_bit) < sizeof(table30) / sizeof(table30[0]) && table30[(m_bit)].byte == (m_byte) &&     \
          table30[(m_bit)].offset == (m_offset));                                                    \
    rows++;
    URDOS_IPAE_MECHANISM_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(rows, sizeof(table30) / sizeof(table30[0]));
    for (i = 0u; i < sizeof(table30) / sizeof(table30[0]); i++) {
        begin_with(ipae_apps);
        test_profile_with(text, sizeof(text), table30[i].byte, 1u << (table30[i].offset - 1u), 0u);
        bring_up(CAPABILITY_NO_IPAD, text);
        CHECK_EQ_U(card.ipae.step, URDOS_IPAE_CLOSED);
        CHECK_EQ_U(card.ipae.closure.reason, URDOS_IPAE_REASON_MISSING_MECHANISM);
        CHECK(card.ipae.closure.missing == (1ul << table30[i].bit)
              || (table30[i].byte == 4u && table30[i].offset == 7u && card.ipae.closure.missing == (3ul << 2)));
        ipae_rig_run(40u, NULL);
        /* Closed: no command of the IPAe (the runtime's SET UP EVENT LIST may go). */
        CHECK_EQ_U(rig.of_type[0x40] + rig.of_type[0x27] + rig.of_type[0x26], 0u);
        CHECK(strcmp(urdos_ipae_reason_name(card.ipae.closure.reason), "the terminal's profile lacks a CAT mechanism of SGP.32 Annex A.2") == 0);
        done();
    }
    /* No TERMINAL PROFILE yet in this card session. */
    begin_with(ipae_apps);
    CHECK_EQ_U(urdos_ipae_missing(&card), URDOS_IPAE_MISSING_PROFILE);
    done();
    /* No channel at all (byte 13 bits 6 to 8 0). */
    begin_with(ipae_apps);
    test_profile_with(text, sizeof(text), 13u, 0xE0u, 0u);
    bring_up(CAPABILITY_NO_IPAD, text);
    CHECK_EQ_U(card.ipae.closure.missing, URDOS_IPAE_MISSING_CHANNELS);
    done();
    /* Every reason has a name; a value beyond them reads as none of this build. */
    for (i = 0u; i < URDOS_IPAE_REASON_COUNT; i++) {
        CHECK(urdos_ipae_reason_name((uint8_t)i) != NULL && strlen(urdos_ipae_reason_name((uint8_t)i)) > 3u);
    }
    CHECK(strcmp(urdos_ipae_reason_name(URDOS_IPAE_REASON_COUNT), "no reason of this build") == 0);
    printf("IPAe, SGP.32 v1.3 Annex A.2 Table 30: 18 of 18 IPAe mechanisms and the chain's 2 transports, each closing the IPAe "
           "when the profile lacks it\n");
}

/* ---- the chain on the scripted terminal ---- */
static void test_chain(void)
{
    static const char expected_chain[] = "05 27 27 26 26 26 40 41 40 43 27 42 41 40 43 43 27 42 41";
    uint8_t want[64];

    begin_with(ipae_apps);
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_run(200u, idle_after_one);
    CHECK(types_are(expected_chain));
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_DONE);
    /* Each command as pySim encodes it (the comprehension flags and command numbers aside). */
    CHECK(ipae_same_command(command(0), SET_UP_EVENT_LIST));
    /* The first attempt's timer at the CAT session's start, then the poll's at the attempt's. */
    CHECK(ipae_same_command(command(1), TIMER_START_FIRST));
    CHECK(ipae_same_command(command(2), TIMER_START_POLL));
    /* The IMEI once in the CAT session, before the date and time of the attempt. */
    CHECK(ipae_same_command(command(3), PLI_IMEI));
    /* The location once in the CAT session, no Location status having given it. */
    CHECK(ipae_same_command(command(4), PLI_LOCATION));
    CHECK(rig.place_asked == 1u && card.ipae.rplmn_known);
    CHECK(ipae_same_command(command(5), PLI_DATE_TIME));
    CHECK(ipae_same_command(command(6), OPEN_DNS_REQUEST));
    CHECK(ipae_same_command(command(7), CLOSE_CHANNEL_1));
    CHECK(ipae_same_command(command(8), OPEN_UDP_DNS_1));
    CHECK(ipae_same_command(command(9), SEND_QUERY));
    /* Each wait for data starts the watchdog first. */
    CHECK(ipae_same_command(command(10), TIMER_START_WATCH));
    CHECK(ipae_same_command(command(13), OPEN_TCP_EIM));
    CHECK(ipae_same_command(command(16), TIMER_START_WATCH));
    CHECK(ipae_same_command(command(18), CLOSE_CHANNEL_1));
    /* The IMEI as the terminal gave it, its TAC read (the IPA data's 'A9'). */
    CHECK(card.ipae.imei_asked && card.ipae.imei_known && rig.imei_asked == 1u);
    {
        uint8_t tac[4];

        CHECK(urdos_ipae_tac(card.ipae.imei, tac) && tac[0] == 0x00u && tac[1] == 0x01u && tac[2] == 0x11u && tac[3] == 0x32u);
    }
    /* The DNS servers the OPEN CHANNEL returned, the address the answer gave, the time the terminal gave. */
    CHECK_EQ_U(card.ipae.dns_count, 2u);
    CHECK(card.ipae.dns[1][0] == 198u && card.ipae.dns[1][3] == 53u);
    CHECK(card.ipae.address[0] == 192u && card.ipae.address[3] == 4u && rig.port == 443u);
    CHECK_EQ_U(card.ipae.now, 1795825845u);
    CHECK_EQ_U(ipae_tls_standin.now, 1795825845u);
    CHECK(strcmp(ipae_tls_standin.host, IPAE_HOST) == 0);
    /* The request went out whole in two SEND DATA (240 and 60 octets), the answer came back to ESipa whole. */
    CHECK_EQ_U(rig.sent_len, 300u);
    CHECK(rig.sent[0] == request_byte(0u) && rig.sent[299] == request_byte(299u));
    CHECK_EQ_U(es.got, 100u);
    CHECK(memcmp(es.answer, eim_answer, 100u) == 0);
    CHECK_EQ_U(es.ended_ok, 1u);
    CHECK_EQ_U(rig.channels_opened, 3u);
    CHECK_EQ_U(rig.channels_closed, 3u);
    CHECK_EQ_U(rig.refused, 0u);
    CHECK_EQ_U(ipae_tls_standin.closes, 1u);
    CHECK(!card.ipae.tls_live);
    /* The query of dnspython, ID 1. */
    CHECK_EQ_U(rig.query_len, hex_bytes(IPAE_DNS_QUERY_1, want, sizeof(want)));
    CHECK(memcmp(rig.query, want, rig.query_len) == 0);

    /* Nothing more until a trigger: STATUS after STATUS issues nothing (a terminal that sends STATUS; time passes by hand). */
    rig.statusless = false;
    rig.commands = 0u;
    ipae_rig_run(20u, NULL);
    CHECK_EQ_U(rig.commands, 0u);
    /* The timer's expiration starts the next one; the DNS servers are known now: no OPEN CHANNEL that asks. */
    {
        char text[64];

        snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(ENV_TIMER_1) / 2u), ENV_TIMER_1);
        ipae_rig_queue(text);
    }
    rig.eim_request_len = 300u;
    es.given = 0u;
    es.got = 0u;
    es.answered = 0u;
    ipae_rig_run(200u, idle_after_one);
    ipae_rig_run(200u, NULL);
    CHECK_EQ_U(card.ipae.successes, 2u);
    CHECK(types_are("27 26 40 43 27 42 41 40 43 43 27 42 41"));
    /* The second query has the next ID. */
    CHECK(rig.query[0] == 0x00u && rig.query[1] == 0x02u);
    done();

    /* An eIM by its IPv4 address: no DNS at all. */
    begin_with(ipae_apps);
    es.host = "192.0.2.4";
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_run(200u, idle_after_one);
    CHECK(types_are("05 27 27 26 26 26 40 43 43 27 42 41"));
    CHECK_EQ_U(card.ipae.successes, 1u);
    done();

    /* A DNS answer longer than one RECEIVE DATA (237 octets): two of them. */
    {
        static const struct {
            const char *text;
            const char *wire;
            int result;
            unsigned rcode;
            const char *address;
        } rows[] = {
#define ROW(text, wire, result, rcode, address) { (text), (wire), (int)(result), (rcode), (address) },
            IPAE_DNS_ROWS(ROW)
#undef ROW
        };
        static uint8_t longer[600];
        size_t i;

        begin_with(ipae_apps);
        for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
            if (strcmp(rows[i].text, "a longer answer than one RECEIVE DATA") == 0) {
                rig.dns_answer_len = hex_bytes(rows[i].wire, longer, sizeof(longer));
                rig.dns_answer = longer;
            }
        }
        CHECK(rig.dns_answer_len > 237u);
        bring_up(CAPABILITY_NO_IPAD, NULL);
        ipae_rig_run(300u, idle_after_one);
        CHECK(types_are("05 27 27 26 26 26 40 41 40 43 27 42 42 41 40 43 43 27 42 41"));
        CHECK(ipae_same_command(command(11), RECEIVE_237));
        CHECK(card.ipae.address[3] == 7u);
        done();
    }
}

/* ---- clause 3.8.5: the triggers ---- */
static void test_triggers(void)
{
    char text[64];

    /*
     * With no Location status after the list: the first attempt's timer is started at once,
     * and STATUS starts nothing, nor does a SELECT or a READ; the timer's expiry does.
     */
    begin_with(ipae_apps);
    rig.location_after_list = false;
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_step();
    ipae_rig_step();
    CHECK(types_are("05 27"));
    CHECK(ipae_same_command(command(1), TIMER_START_FIRST));
    CHECK_EQ_U(rig.last_sw, 0x9000u);
    CHECK_EQ_U(run_hex("00A40004023F00") & 0xFF00u, 0x6100u);
    CHECK_EQ_U(card.ipae.attempts, 0u);
    CHECK_EQ_U(run_hex("00B000000A") & 0xFF00u, 0x6900u);
    CHECK_EQ_U(card.ipae.attempts, 0u);
    for (unsigned n = 0u; n < 5u; n++) {
        CHECK_EQ_U(run_hex(STATUS), 0x9000u);
    }
    CHECK_EQ_U(card.ipae.attempts, 0u);
    snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(ENV_TIMER_1) / 2u), ENV_TIMER_1);
    rig.last_sw = run_hex(text);
    CHECK_EQ_U(card.ipae.attempts, 1u);
    CHECK_EQ_U(rig.last_sw & 0xFF00u, 0x9100u);
    ipae_rig_run(200u, idle_after_one);
    CHECK_EQ_U(card.ipae.successes, 1u);
    /* Location status normal again while normal: no trigger. */
    snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(ENV_LOCATION_NORMAL) / 2u), ENV_LOCATION_NORMAL);
    CHECK_EQ_U(run_hex(text), 0x9000u);
    /* Limited service: the network is lost; the lost poll's timer at once. */
    snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(ENV_LOCATION_LIMITED) / 2u), ENV_LOCATION_LIMITED);
    rig.last_sw = run_hex(text);
    CHECK_EQ_U(rig.last_sw & 0xFF00u, 0x9100u);
    ipae_rig_run(200u, idle_after_one);
    CHECK(ipae_same_command(ipae_rig_last(0x27u), TIMER_START_RETRY));
    CHECK_EQ_U(card.ipae.service, URDOS_IPAE_SERVICE_LIMITED);
    /* The timer expires while there is limited service: an attempt that failed for lack of service, counted in RAM. */
    snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(ENV_TIMER_1) / 2u), ENV_TIMER_1);
    ipae_rig_queue(text);
    ipae_rig_run(200u, idle_after_two);
    CHECK_EQ_U(card.ipae.attempts, 2u);
    CHECK_EQ_U(card.ipae_loss.count, 1u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    /* No service: still lost, nothing new. */
    snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(ENV_LOCATION_NONE) / 2u), ENV_LOCATION_NONE);
    CHECK_EQ_U(run_hex(text), 0x9000u);
    CHECK_EQ_U(card.ipae.service, URDOS_IPAE_SERVICE_NONE);
    /* Normal again: an attempt at once, and the count of the lost polls back to nothing. */
    snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(ENV_LOCATION_NORMAL) / 2u), ENV_LOCATION_NORMAL);
    rig.last_sw = run_hex(text);
    CHECK_EQ_U(rig.last_sw & 0xFF00u, 0x9100u);
    CHECK_EQ_U(card.ipae.attempts, 3u);
    CHECK_EQ_U(card.ipae_loss.count, 0u);
    rig.eim_request_len = 300u;
    es.given = 0u;
    es.got = 0u;
    es.answered = 0u;
    ipae_rig_run(200u, idle_after_one);
    CHECK_EQ_U(card.ipae.successes, 2u);
    /* Another application's timer, or a timer the IPAe does not own: not its trigger. */
    CHECK_EQ_U(run_hex("80C200000ED70C820282812401022503000000"), 0x9000u);
    CHECK_EQ_U(run_hex(STATUS), 0x9000u);
    CHECK_EQ_U(card.ipae.attempts, 3u);
    done();
}

/*
 * PROVIDE LOCAL INFORMATION (IMEI) once per CAT session, in the IPAe's own chain. A refusal, an answer without the
 * IMEI data object, or one that is no IMEI leave the IPA data without 'A9' and the attempt goes on; a second attempt of the
 * CAT session asks no more; a new CAT session (the TERMINAL PROFILE again) asks again. A profile without the facility
 * (byte 4 bit 7) closes the IPAe for its location information as before (test_mechanisms).
 */
static bool idle_after_two(void)
{
    return card.ipae.step == URDOS_IPAE_IDLE && card.ipae.attempts >= 2u && rig.queued == 0u && (rig.last_sw & 0xFF00u) != 0x9100u;
}

static void test_imei(void)
{
    /*
     * No IMEI that reads: Result '00' and no object; an IMEISV (type of identity '011') where the IMEI was asked for; an IMEI
     * data object of 0, 7 and 9 octets (clause 8.20: "Length = '08'"); one cut in its middle; Result '30' ("Command beyond
     * terminal's capabilities") that carries an IMEI all the same (clause 6.8.7 asks it of a successful answer only).
     */
    static const char *const no_imei[] = {
        "810301260182028281830100",
        "81030126018202828183010094080B10102143658709",
        "8103012601820282818301009400",
        "81030126018202828183010094070A101021436587",
        "81030126018202828183010094080A101021",
        "81030126018202828183013094080A10102143658709",
    };
    size_t i;

    /* Refused with each general result of the refusal table's kinds: the attempt ends as without the refusal. */
    {
        static const uint8_t refusals[] = { 0x20u, 0x30u, 0x31u, 0x32u };

        for (i = 0u; i < sizeof(refusals); i++) {
            begin_with(ipae_apps);
            rig.fault.type = 0x26u;
            rig.fault.occurrence = 1u;
            rig.fault.kind = IPAE_FAULT_RESULT;
            rig.fault.general = refusals[i];
            bring_up(CAPABILITY_NO_IPAD, NULL);
            ipae_rig_run(300u, idle_after_one);
            CHECK_EQ_U(card.ipae.successes, 1u);
            CHECK(card.ipae.imei_asked && !card.ipae.imei_known);
            done();
        }
    }
    for (i = 0u; i < sizeof(no_imei) / sizeof(no_imei[0]); i++) {
        begin_with(ipae_apps);
        rig.imei_answer = no_imei[i];
        bring_up(CAPABILITY_NO_IPAD, NULL);
        ipae_rig_run(300u, idle_after_one);
        CHECK_EQ_U(card.ipae.successes, 1u);
        CHECK(card.ipae.imei_asked && !card.ipae.imei_known);
        done();
    }
    /* The IMEI data object with its comprehension required flag clear ('14' where pySim writes '94'): taken. */
    begin_with(ipae_apps);
    rig.imei_answer = "81030126018202828183010014080A10102143658709";
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_run(300u, idle_after_one);
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK(card.ipae.imei_known);
    done();
    /*
     * One octet longer than clause 8.20's 8 (TS 102 223 v18.3 clause 6.10.8, page 110: "the receiver shall ignore
     * this extra information to the end of the object"): taken, its first 8 octets the IMEI (it was refused before).
     */
    begin_with(ipae_apps);
    rig.imei_answer = "81030126018202828183010094090A1010214365870900";
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_run(300u, idle_after_one);
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK(card.ipae.imei_known && card.ipae.imei[0] == 0x0Au && card.ipae.imei[7] == 0x09u);
    done();
    /* Once per CAT session. */
    begin_with(ipae_apps);
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_run(600u, idle_after_two);
    CHECK_EQ_U(card.ipae.attempts, 2u);
    CHECK_EQ_U(rig.imei_asked, 1u);
    CHECK(card.ipae.imei_known);
    rig.last_sw = run_hex(TEST_MAXIMAL_PROFILE);
    CHECK(!card.ipae.imei_asked);
    ipae_rig_run(600u, idle_after_one);
    CHECK_EQ_U(rig.imei_asked, 2u);
    CHECK(card.ipae.imei_known);
    done();
}

/* ---- every refusal of the terminal's answers ---- */

/* The commands of the chain, as the n-th of their type in the attempt of tests/test_chain's first run. */
typedef struct {
    uint8_t type;
    uint8_t occurrence;
    const char *step;
    bool dns;    /* on the DNS channel: the second server is tried after it */
    bool closes; /* a CLOSE CHANNEL: what it was answered with, the channel is gone */
    bool needs;  /* performed, it owes objects (Channel status, Channel data) */
    bool any;    /* whatever its answer, the attempt goes on (the IMEI is for the IPA data alone, the location for the MCC) */
} chain_command;

static const chain_command chain[] = {
    { 0x27u, 1u, "TIMER MANAGEMENT (the first attempt's)", false, false, false, false },
    { 0x27u, 2u, "TIMER MANAGEMENT (the poll's)", false, false, false, false },
    { 0x26u, 1u, "PROVIDE LOCAL INFORMATION (IMEI)", false, false, false, true },
    /* The location, as the IMEI, for the country alone; the attempt does not rest on it. */
    { 0x26u, 2u, "PROVIDE LOCAL INFORMATION (location)", false, false, false, true },
    { 0x26u, 3u, "PROVIDE LOCAL INFORMATION", false, false, false, false },
    { 0x40u, 1u, "OPEN CHANNEL (DNS servers)", false, false, true, false },
    { 0x41u, 1u, "CLOSE CHANNEL (DNS servers)", false, true, false, false },
    { 0x40u, 2u, "OPEN CHANNEL (UDP)", true, false, true, false },
    { 0x43u, 1u, "SEND DATA (query)", true, false, false, false },
    { 0x27u, 3u, "TIMER MANAGEMENT (the watchdog, DNS)", true, false, false, false },
    { 0x42u, 1u, "RECEIVE DATA (answer)", true, false, true, false },
    { 0x41u, 2u, "CLOSE CHANNEL (UDP)", false, true, false, false },
    { 0x40u, 3u, "OPEN CHANNEL (TCP)", false, false, true, false },
    { 0x43u, 2u, "SEND DATA (request)", false, false, false, false },
    { 0x27u, 4u, "TIMER MANAGEMENT (the watchdog, eIM)", false, false, false, false },
    { 0x42u, 2u, "RECEIVE DATA (eIM)", false, false, true, false },
    { 0x41u, 3u, "CLOSE CHANNEL (TCP)", false, true, false, false },
};

typedef enum { ENDS_OK = 1, ENDS_FAILED, ENDS_CLOSED } ending;

/* What the attempt comes to when this command gets an answer of this verdict. */
static ending expected_end(const chain_command *c, urdos_ipae_verdict v, bool performed_without_objects)
{
    if (c->any) {
        return ENDS_OK;
    }
    if (v == URDOS_IPAE_CLOSE) {
        return ENDS_CLOSED;
    }
    if (v == URDOS_IPAE_GO_ON) {
        return (performed_without_objects && c->needs) ? ENDS_FAILED : ENDS_OK;
    }
    /* The two timers of the triggers, the clock and a CLOSE CHANNEL are not what the attempt rests on; a wait's watchdog is. */
    if ((c->type == 0x27u && c->occurrence <= 2u) || c->type == 0x26u || c->closes) {
        return ENDS_OK;
    }
    /* A DNS server that refuses has a second one behind it; with no service there is no point in asking it. */
    return (c->dns && v == URDOS_IPAE_RETRY) ? ENDS_OK : ENDS_FAILED;
}

static bool chain_answered_once(const chain_command *c, uint8_t kind, uint8_t general, bool has, uint8_t additional, ending want,
                                uint8_t reason)
{
    bool ok = true;

    begin_with(ipae_apps);
    rig.fault.type = c->type;
    rig.fault.occurrence = c->occurrence;
    rig.fault.kind = kind;
    rig.fault.general = general;
    rig.fault.has_additional = has;
    rig.fault.additional = additional;
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_run(400u, settled);
    switch (want) {
    case ENDS_OK:
        ok = card.ipae.step == URDOS_IPAE_IDLE && card.ipae.successes == 1u;
        break;
    case ENDS_FAILED:
        /* The attempt ended with the reason, its channel closed, the timer armed again for the retry. */
        ok = card.ipae.step == URDOS_IPAE_IDLE && card.ipae.successes == 0u && card.ipae.last.reason == reason
             && rig.channel == 0u && ipae_same_command(ipae_rig_last(0x27u), TIMER_START_RETRY) && card.ipae.failures == 1u;
        if (kind == IPAE_FAULT_RESULT && reason != URDOS_IPAE_REASON_MISSING_DATA) {
            ok = ok && card.ipae.last.general == general && card.ipae.last.type == c->type;
        }
        break;
    case ENDS_CLOSED:
        ok = card.ipae.step == URDOS_IPAE_CLOSED && card.ipae.closure.reason == URDOS_IPAE_REASON_REFUSED_PERMANENT
             && card.ipae.closure.general == general && rig.channel == 0u;
        break;
    }
    ok = ok && rig.channels_opened == rig.channels_closed + (unsigned)(rig.channel != 0u) && es.ended >= 1u;
    if (!ok) {
        URDOS_TEST_FAIL("FAILED chain %s answered kind %u result %02X %s%02X: step %u, %u successes, reason %u (%s), %u opened %u closed\n",
                        c->step, kind, general, has ? "" : "no ", additional, card.ipae.step, card.ipae.successes, card.ipae.last.reason,
                        urdos_ipae_reason_name(card.ipae.last.reason), rig.channels_opened, rig.channels_closed);
    }
    urdos_test_checks++;
    done();
    return ok;
}

static void test_refusals(void)
{
    static const struct {
        unsigned value;
        const char *meaning;
    } results[] = {
#define ROW(value, meaning) { (value), (meaning) },
        CAT_RESULT_ROWS(ROW)
#undef ROW
    };
    size_t c;
    size_t r;
    unsigned runs = 0u;

    for (c = 0u; c < sizeof(chain) / sizeof(chain[0]); c++) {
        for (r = 0u; r < sizeof(results) / sizeof(results[0]); r++) {
            uint8_t g = (uint8_t)results[r].value;
            urdos_ipae_verdict v = reading(g, false, 0u);
            uint8_t reason = (v == URDOS_IPAE_NO_SERVICE) ? URDOS_IPAE_REASON_NO_SERVICE : URDOS_IPAE_REASON_REFUSED_RETRY;

            if (v == URDOS_IPAE_GO_ON) {
                reason = URDOS_IPAE_REASON_MISSING_DATA;
            }
            /* A general result reserved for future usage is not understood (TS 102 223 v18.3 clause 6.10.1, core/src/proactive.c). */
            if (strstr(results[r].meaning, "for future usage") != NULL) {
                reason = URDOS_IPAE_REASON_NOT_UNDERSTOOD;
            }
            chain_answered_once(&chain[c], IPAE_FAULT_RESULT, g, false, 0u, expected_end(&chain[c], v, true), reason);
            runs++;
        }
        /* '20' with each of the 11 rows of clause 8.12.2, '3A' with each of the 17 of clause 8.12.11. */
#define PROBLEM(value, name)                                                                                          \
        chain_answered_once(&chain[c], IPAE_FAULT_RESULT, 0x20u, true, (value),                                        \
                            expected_end(&chain[c], reading(0x20u, true, (value)), true),                              \
                            ((value) == 0x04u) ? URDOS_IPAE_REASON_NO_SERVICE : URDOS_IPAE_REASON_REFUSED_RETRY);        \
        runs++;
        URDOS_CAT_TERMINAL_PROBLEM_TABLE(PROBLEM)
#undef PROBLEM
#define BIP(value, name)                                                                                              \
        chain_answered_once(&chain[c], IPAE_FAULT_RESULT, 0x3Au, true, (value),                                        \
                            expected_end(&chain[c], reading(0x3Au, true, (value)), true), URDOS_IPAE_REASON_REFUSED_RETRY); \
        runs++;
        URDOS_CAT_BIP_ERROR_TABLE(BIP)
#undef BIP
        /* A response the card does not understand, and none at all. */
        chain_answered_once(&chain[c], IPAE_FAULT_NOT_UNDERSTOOD, 0u, false, 0u, expected_end(&chain[c], URDOS_IPAE_RETRY, false),
                            URDOS_IPAE_REASON_NOT_UNDERSTOOD);
        chain_answered_once(&chain[c], IPAE_FAULT_UNANSWERED, 0u, false, 0u, expected_end(&chain[c], URDOS_IPAE_RETRY, false),
                            URDOS_IPAE_REASON_UNANSWERED);
        runs += 2u;
    }
    /* SET UP EVENT LIST refused (or not understood, or unanswered): no Data available would come; closed with its reason. */
    for (r = 0u; r < sizeof(results) / sizeof(results[0]); r++) {
        begin_with(ipae_apps);
        rig.fault.type = 0x05u;
        rig.fault.occurrence = 1u;
        rig.fault.kind = IPAE_FAULT_RESULT;
        rig.fault.general = (uint8_t)results[r].value;
        bring_up(CAPABILITY_NO_IPAD, NULL);
        ipae_rig_run(400u, settled);
        if (results[r].value < 0x10u) {
            CHECK(card.ipae.step == URDOS_IPAE_IDLE && card.ipae.successes == 1u);
        } else {
            CHECK(card.ipae.step == URDOS_IPAE_CLOSED && card.ipae.closure.reason == URDOS_IPAE_REASON_EVENT_LIST);
            CHECK_EQ_U(rig.of_type[0x40], 0u);
        }
        runs++;
        done();
    }
    for (r = IPAE_FAULT_NOT_UNDERSTOOD; r <= IPAE_FAULT_UNANSWERED; r++) {
        begin_with(ipae_apps);
        rig.fault.type = 0x05u;
        rig.fault.occurrence = 1u;
        rig.fault.kind = (uint8_t)r;
        bring_up(CAPABILITY_NO_IPAD, NULL);
        ipae_rig_run(400u, settled);
        CHECK(card.ipae.step == URDOS_IPAE_CLOSED && card.ipae.closure.reason == URDOS_IPAE_REASON_EVENT_LIST);
        runs++;
        done();
    }
    printf("IPAe, refusals: %u runs of the chain, each of its %zu commands answered with each of the 43 general results, the 11 of "
           "clause 8.12.2 and the 17 of clause 8.12.11, a response not understood and none; SET UP EVENT LIST with each of the "
           "43, not understood and none\n",
           runs, sizeof(chain) / sizeof(chain[0]));
}

/* ---- the session: TLS through the stand-in, ESipa through the tests' side ---- */
static bool session_ends(void)
{
    return settled();
}

static void session_run(void)
{
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_run(500u, session_ends);
}

static void test_session(void)
{
    /* Two exchanges on one session (ESipa's NEXT). */
    begin_with(ipae_apps);
    es.exchanges = 2u;
    session_run();
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(es.requests_begun, 2u);
    CHECK_EQ_U(rig.sent_len, 600u);
    CHECK(types_are("05 27 27 26 26 26 40 41 40 43 27 42 41 40 43 43 27 42 43 43 27 42 41"));
    done();

    /* ESipa says the answer is none: the session fails, the channel is closed. */
    begin_with(ipae_apps);
    es.last_verdict = (uint8_t)URDOS_IPAE_ANSWER_FAILED;
    session_run();
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_ESIPA);
    CHECK_EQ_U(card.ipae.successes, 0u);
    CHECK_EQ_U(rig.channel, 0u);
    CHECK_EQ_U(ipae_tls_standin.ended, 1u);
    done();

    /* TLS fails at a step (an alert): its reason and alert are kept. */
    begin_with(ipae_apps);
    ipae_tls_standin.fail_at_step = 3u;
    ipae_tls_standin.alert = 42u;
    session_run();
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_TLS);
    CHECK_EQ_U(card.ipae.last.detail, URDOS_TLS_REASON_ALERT);
    CHECK_EQ_U(card.ipae.last.additional, 42u);
    CHECK_EQ_U(rig.channel, 0u);
    done();

    /* No session can begin. */
    begin_with(ipae_apps);
    ipae_tls_standin.refuse_begin = true;
    session_run();
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_TLS);
    CHECK_EQ_U(card.ipae.last.detail, URDOS_TLS_REASON_RESOURCES);
    CHECK_EQ_U(rig.channel, 0u);
    done();

    /* Slices of work (WANT_STEP) and input taken in parts: the session goes on at the next turns. */
    begin_with(ipae_apps);
    ipae_tls_standin.slices = 6u;
    ipae_tls_standin.take_at_most = 7u;
    session_run();
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(es.got, 100u);
    done();

    /* The eIM closes before ESipa had its answer. */
    begin_with(ipae_apps);
    ipae_tls_standin.peer_closes = true;
    es.answer_len = 200u;
    session_run();
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_ESIPA);
    done();

    /* The eIM answers nothing: the wait ends after URDOS_IPAE_WAIT_TURNS commands. */
    begin_with(ipae_apps);
    rig.eim_answer = NULL;
    session_run();
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_NO_DATA);
    CHECK_EQ_U(rig.channel, 0u);
    done();

    /* ESipa has nothing to ask: the session closes at once, as ESipa said (no SEND DATA, no RECEIVE DATA). */
    begin_with(ipae_apps);
    es.request_len = 0u;
    rig.eim_request_len = 0u;
    session_run();
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_DONE);
    CHECK(types_are("05 27 27 26 26 26 40 41 40 43 27 42 41 40 41"));
    done();
}

/* ---- names and DNS servers ---- */
static void test_names(void)
{
    static char long_name[260];
    static uint8_t nxdomain[64];
    static const char nx[] = "0001818300010000000000000365696D076578616D706C6504746573740000010001";

    /* No eIM: the attempt ends before any command but the timer's for the retry. */
    begin_with(ipae_apps);
    es.none = true;
    session_run();
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_NO_EIM);
    CHECK(types_are("05 27 27"));
    CHECK(ipae_same_command(command(1), TIMER_START_FIRST));
    CHECK(ipae_same_command(command(2), TIMER_START_RETRY));
    done();
    /* The default ESipa side of a build has none either. */
    begin_with(ipae_apps);
    urdos_ipae_esipa_ops = default_esipa;
    session_run();
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_NO_EIM);
    done();

    /* A name of 223 characters does not fit one query in one SEND DATA; one of 222 does. */
    begin_with(ipae_apps);
    memset(long_name, 'a', sizeof(long_name));
    long_name[60] = '.';
    long_name[120] = '.';
    long_name[180] = '.';
    long_name[URDOS_IPAE_HOST_MAX + 1u] = '\0';
    es.host = long_name;
    session_run();
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_HOST_TOO_LONG);
    done();
    begin_with(ipae_apps);
    long_name[URDOS_IPAE_HOST_MAX] = '\0';
    es.host = long_name;
    rig.dns_answer = NULL;
    session_run();
    CHECK(rig.queries == 2u && rig.query_len == 12u + URDOS_IPAE_HOST_MAX + 2u + 4u && rig.query_len <= URDOS_IPAE_SEND_MAX);
    done();
    /* A name with an empty label or a label of 64. */
    begin_with(ipae_apps);
    es.host = "eim..example.test";
    session_run();
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_HOST_INVALID);
    done();

    /* A terminal without DNS server request (byte 33 bit 1): the name cannot be resolved. */
    {
        char text[200];

        begin_with(ipae_apps);
        test_profile_with(text, sizeof(text), 33u, 0x01u, 0u);
        bring_up(CAPABILITY_NO_IPAD, text);
        ipae_rig_run(100u, settled);
        CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_NO_DNS_SOURCE);
        CHECK(types_are("05 27 27 26 26 26 27"));
        done();
    }
    /* The OPEN CHANNEL that asks returns no DNS server: closed again, and no server. Next time it is not asked again. */
    begin_with(ipae_apps);
    rig.dns_servers = 0u;
    session_run();
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_NO_DNS_SERVER);
    CHECK(types_are("05 27 27 26 26 26 40 41 27"));
    done();
    /* The first DNS server says nothing: the second is asked after the wait, which the watchdog's expiry ends. */
    begin_with(ipae_apps);
    rig.first_dns_silent = true;
    session_run();
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK(types_are("05 27 27 26 26 26 40 41 40 43 27 41 40 43 27 42 41 40 43 43 27 42 41"));
    CHECK(ipae_same_command(command(12), OPEN_UDP_DNS_2));
    done();
    /* Both answer "name error": the attempt fails with the RCODE. */
    begin_with(ipae_apps);
    rig.dns_answer_len = hex_bytes(nx, nxdomain, sizeof(nxdomain));
    rig.dns_answer = nxdomain;
    session_run();
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_DNS_ANSWER);
    CHECK_EQ_U(card.ipae.last.detail, URDOS_IPAE_DNS_RCODE);
    CHECK_EQ_U(card.ipae.last.additional, 3u);
    CHECK_EQ_U(rig.queries, 2u);
    CHECK_EQ_U(rig.channel, 0u);
    /* The retries: 60 s, then 120 s, each doubled up to the interval (a terminal that sends STATUS; time passes by hand). */
    CHECK(ipae_same_command(ipae_rig_last(0x27u), TIMER_START_RETRY));
    rig.statusless = false;
    {
        char text[64];

        snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(ENV_TIMER_1) / 2u), ENV_TIMER_1);
        ipae_rig_queue(text);
        ipae_rig_run(300u, NULL);
        CHECK_EQ_U(card.ipae.failures, 2u);
        CHECK(ipae_same_command(ipae_rig_last(0x27u), TIMER_START_RETRY_2));
    }
    done();
}

/* ---- the IPAe's turns come from its own chain and its timers, never from STATUS ---- */

/* The first queued APDU sent now, ahead of what the card announced: an envelope that comes before the terminal fetches. */
static unsigned send_queued_first(void)
{
    char text[600];
    unsigned i;

    if (rig.queued == 0u) {
        return 0u;
    }
    snprintf(text, sizeof(text), "%s", rig.queue[0]);
    for (i = 1u; i < rig.queued; i++) {
        memcpy(rig.queue[i - 1u], rig.queue[i], sizeof(rig.queue[0]));
    }
    rig.queued--;
    return run_hex(text);
}

static void test_timers(void)
{
    char text[64];
    unsigned n;

    /* A terminal that sends no STATUS and no Location status: the first timer's expiry starts the attempt, which completes. */
    begin_with(ipae_apps);
    rig.location_after_list = false;
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_run(400u, idle_after_one);
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(rig.statuses, 0u);
    CHECK_EQ_U(rig.expiries[1], 1u);
    CHECK(ipae_same_command(command(1), TIMER_START_FIRST));
    /* A stray expiry of the watchdog while idle: nothing starts, nothing is issued. */
    snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(ENV_TIMER_2) / 2u), ENV_TIMER_2);
    n = rig.commands;
    CHECK_EQ_U(run_hex(text), 0x9000u);
    CHECK_EQ_U(card.ipae.step, URDOS_IPAE_IDLE);
    CHECK_EQ_U(card.ipae.attempts, 1u);
    CHECK_EQ_U(rig.commands, n);
    done();

    /*
     * The eIM's Data available before the terminal fetched the watchdog's start: kept, and the wait ends on it at the
     * watchdog's TERMINAL RESPONSE. A watchdog expiry before that TERMINAL RESPONSE is no expiry of this wait.
     */
    begin_with(ipae_apps);
    bring_up(CAPABILITY_NO_IPAD, NULL);
    for (n = 0u; n < 80u && !(card.ipae.step == URDOS_IPAE_EIM_WAIT && card.ipae.issued && rig.queued > 0u); n++) {
        ipae_rig_step();
    }
    CHECK(card.ipae.step == URDOS_IPAE_EIM_WAIT && card.ipae.issued && !card.ipae.watching);
    CHECK_EQ_U((rig.last_sw & 0xFF00u), 0x9100u);
    snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(ENV_TIMER_2) / 2u), ENV_TIMER_2);
    CHECK_EQ_U(run_hex(text) & 0xFF00u, 0x9100u);
    CHECK(!card.ipae.watch_expired);
    CHECK_EQ_U(send_queued_first() & 0xFF00u, 0x9100u);
    CHECK(card.ipae.data_pending);
    ipae_rig_step();
    CHECK(card.ipae.watching || card.ipae.step == URDOS_IPAE_EIM_RECEIVE);
    ipae_rig_run(200u, idle_after_one);
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_DONE);
    CHECK_EQ_U(rig.expiries[2], 0u);
    done();

    /* The eIM answers nothing: the watchdog's expiry ends the wait as no-data, the channel closed, the retry armed. */
    begin_with(ipae_apps);
    rig.eim_answer = NULL;
    session_run();
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_NO_DATA);
    CHECK_EQ_U(rig.expiries[2], 1u);
    CHECK_EQ_U(rig.channel, 0u);
    CHECK(ipae_same_command(ipae_rig_last(0x27u), TIMER_START_RETRY));
    CHECK_EQ_U(rig.statuses, 0u);
    done();

    /*
     * The ISD-R's REFRESH that found the slot taken (core/src/isdr.c switch_to): owed, and issued at the next free turn ahead
     * of the IPAe's next command, which the IPAe's chain alone would otherwise always take.
     */
    begin_with(ipae_apps);
    bring_up(CAPABILITY_NO_IPAD, NULL);
    for (n = 0u; n < 80u && !(card.ipae.attempts >= 1u && card.ipae.issued && card.ipae.step == URDOS_IPAE_EIM_OPEN); n++) {
        ipae_rig_step();
    }
    CHECK(card.ipae.issued && card.ipae.step == URDOS_IPAE_EIM_OPEN);
    {
        unsigned at = rig.commands;

        card.toolkit.refresh_owed = true;
        for (n = 0u; n < 40u && rig.of_type[0x01] == 0u; n++) {
            ipae_rig_step();
        }
        CHECK_EQ_U(rig.of_type[0x01], 1u);
        CHECK(!card.toolkit.refresh_owed);
        /* The IPAe's OPEN CHANNEL that held the slot, then at once the REFRESH. */
        CHECK(command(at) != NULL && command(at + 1u) != NULL);
        CHECK_EQ_U(rig.commands, at + 2u);
    }
    done();
    /* The first timer refused for now ('20', the terminal busy) and no Location status: asked once, not again. */
    begin_with(ipae_apps);
    rig.location_after_list = false;
    rig.fault.type = 0x27u;
    rig.fault.occurrence = 1u;
    rig.fault.kind = IPAE_FAULT_RESULT;
    rig.fault.general = 0x20u;
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_run(60u, NULL);
    CHECK_EQ_U(rig.of_type[0x27], 1u);
    CHECK_EQ_U(card.ipae.attempts, 0u);
    CHECK_EQ_U(card.ipae.step, URDOS_IPAE_IDLE);
    done();

    /* A yield the terminal refuses ('20') is a turn all the same: the session goes on and ends well. */
    {
        unsigned yield_at = 0u;

        begin_with(ipae_apps);
        ipae_tls_standin.slices = 4u;
        bring_up(CAPABILITY_NO_IPAD, NULL);
        for (n = 0u; n < 400u && !session_ends(); n++) {
            ipae_rig_step();
            if (yield_at == 0u && card.ipae.step == URDOS_IPAE_YIELD && card.ipae.issued) {
                yield_at = rig.of_type[0x27] + 1u;
            }
        }
        CHECK_EQ_U(card.ipae.successes, 1u);
        CHECK(yield_at > 0u);
        done();
        begin_with(ipae_apps);
        ipae_tls_standin.slices = 4u;
        rig.fault.type = 0x27u;
        rig.fault.occurrence = (uint8_t)yield_at;
        rig.fault.kind = IPAE_FAULT_RESULT;
        rig.fault.general = 0x20u;
        session_run();
        CHECK_EQ_U(card.ipae.successes, 1u);
        CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_DONE);
        done();
    }
    printf("IPAe timers: no STATUS needed, the first timer, Data available before the watchdog's answer, a stray "
           "watchdog expiry, the watchdog's no-data, an owed REFRESH ahead of the chain\n");
}

/* ---- no service, a dropped link, a busy slot, a REFRESH in between ---- */
static bool idle_with_success(void)
{
    return card.ipae.step == URDOS_IPAE_IDLE && card.ipae.successes >= 1u && rig.queued == 0u && (rig.last_sw & 0xFF00u) != 0x9100u;
}

static void test_conditions(void)
{
    char text[64];

    /*
     * Limited service before the first trigger: no attempt; the lost poll's timer takes the first timer's place (decision
     * 108 (8)); normal service: one.
     */
    begin_with(ipae_apps);
    rig.location_after_list = false;
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_step();
    ipae_rig_step();
    snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(ENV_LOCATION_LIMITED) / 2u), ENV_LOCATION_LIMITED);
    rig.last_sw = run_hex(text);
    CHECK_EQ_U(rig.last_sw & 0xFF00u, 0x9100u);
    ipae_rig_run(10u, NULL);
    CHECK(ipae_same_command(ipae_rig_last(0x27u), TIMER_START_RETRY));
    /* Every attempt so far a lost poll's (the rig lets each timer expire): failed for lack of service, none reached the eIM. */
    CHECK_EQ_U(card.ipae.successes, 0u);
    CHECK(card.ipae.attempts >= 1u);
    CHECK_EQ_U(es.requests_begun, 0u);
    snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(ENV_LOCATION_NORMAL) / 2u), ENV_LOCATION_NORMAL);
    ipae_rig_queue(text);
    ipae_rig_run(200u, idle_with_success);
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(card.ipae_loss.count, 0u);
    done();

    /* The link drops while the IPAe waits for the eIM's answer: the attempt fails, CLOSE CHANNEL. */
    begin_with(ipae_apps);
    rig.eim_answer = NULL;
    bring_up(CAPABILITY_NO_IPAD, NULL);
    while (!(card.ipae.step == URDOS_IPAE_EIM_WAIT && card.ipae.watching) && ipae_rig_more(40u)) {
        ipae_rig_step();
    }
    CHECK_EQ_U(card.ipae.step, URDOS_IPAE_EIM_WAIT);
    snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(ENV_CHANNEL_DROPPED_1) / 2u), ENV_CHANNEL_DROPPED_1);
    ipae_rig_queue(text);
    ipae_rig_run(100u, settled);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_LINK_DROPPED);
    CHECK(ipae_same_command(ipae_rig_last(0x41u), CLOSE_CHANNEL_1));
    CHECK_EQ_U(rig.channel, 0u);
    done();

    /* A busy slot: another application's command is in it when the IPAe's turn comes; the IPAe's waits for it to end. */
    begin_with(ipae_and_other);
    bring_up(CAPABILITY_NO_IPAD, NULL);
    while (card.ipae.step != URDOS_IPAE_DNS_OPEN && ipae_rig_more(40u)) {
        ipae_rig_step();
    }
    other_wants = 0x44u;
    ipae_rig_run(300u, idle_after_one);
    CHECK_EQ_U(other_issued, 1u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(rig.of_type[0x44], 1u);
    done();
    /* The slot taken by a command the terminal has not fetched yet: the IPAe issues nothing until it is answered. */
    begin_with(ipae_apps);
    bring_up(CAPABILITY_NO_IPAD, NULL);
    while (!(card.ipae.step == URDOS_IPAE_DNS_WAIT && card.ipae.watching) && ipae_rig_more(40u)) {
        ipae_rig_step();
    }
    rig.queued = 0u;
    CHECK(urdos_proactive_issue(&card, URDOS_OWNER_RUNTIME, URDOS_CAT_GET_CHANNEL_STATUS, 0x00u, URDOS_CAT_DEVICE_TERMINAL, NULL, 0u));
    card.ipae.data_pending = true;
    card.ipae.available = 50u;
    /* No application gets a turn while the slot is taken (core/src/toolkit.c): the IPAe still waits, nothing of it issued. */
    rig.last_sw = run_hex(STATUS);
    CHECK_EQ_U(card.ipae.step, URDOS_IPAE_DNS_WAIT);
    CHECK(!card.ipae.issued);
    /* The terminal fetches and answers the other command; at the turn after it the IPAe's RECEIVE DATA goes out. */
    ipae_rig_step();
    CHECK_EQ_U(rig.of_type[0x44], 1u);
    CHECK_EQ_U(card.ipae.step, URDOS_IPAE_DNS_RECEIVE);
    CHECK(card.ipae.issued);
    done();

    /* A REFRESH ("eUICC Profile State Change") between two steps: the terminal closed the channel, no CLOSE CHANNEL; at the next
     * TERMINAL PROFILE the IPAe starts again, its DNS servers asked again. */
    begin_with(ipae_and_other);
    bring_up(CAPABILITY_NO_IPAD, NULL);
    while (!(card.ipae.step == URDOS_IPAE_EIM_WAIT && card.ipae.watching) && ipae_rig_more(40u)) {
        ipae_rig_step();
    }
    rig.eim_answer = NULL;
    rig.queued = 0u;
    other_wants = 0x01u;
    rig.last_sw = run_hex(STATUS);
    ipae_rig_step();
    CHECK_EQ_U(rig.of_type[0x01], 1u);
    CHECK(!card.terminal.profile_received);
    CHECK_EQ_U(rig.channels_closed, 2u);
    rig.commands = 0u;
    rig.eim_answer = eim_answer;
    es_reset();
    bring_up(NULL, NULL);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_REFRESH);
    CHECK_EQ_U(es.ended, 1u);
    CHECK_EQ_U(es.ended_ok, 0u);
    ipae_rig_run(300u, idle_after_one);
    CHECK(types_are("05 27 27 26 26 26 40 41 40 43 27 42 41 40 43 43 27 42 41"));
    CHECK_EQ_U(card.ipae.successes, 1u);
    done();

    /*
     * What an envelope and IpaeActivationRequest change of the IPAe happens before their commit: neither writes to
     * the storage, so a flash that refuses every write from here on lets both commit ('90 00') with what they noted.
     */
    begin_with(ipae_apps);
    CHECK_EQ_U(run_hex(CAPABILITY_IPAD), 0x9000u);
    CHECK_EQ_U(run_profile(TEST_MAXIMAL_PROFILE), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R) & 0xFF00u, 0x6100u);
    card_flash.refuse_from = card_flash.ops + 1u;
    rig.last_sw = store(ACTIVATE);
    CHECK_EQ_U(rig.last_sw & 0xFF00u, 0x9100u);
    CHECK(card.ipae.requested);
    card_flash.refuse_from = 0u;
    ipae_rig_run(300u, idle_after_one);
    CHECK_EQ_U(card.ipae.successes, 1u);
    card_flash.refuse_from = card_flash.ops + 1u;
    snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(ENV_LOCATION_LIMITED) / 2u), ENV_LOCATION_LIMITED);
    rig.last_sw = run_hex(text);
    CHECK_EQ_U(rig.last_sw & 0xFF00u, 0x9100u);
    CHECK_EQ_U(card.ipae.service, URDOS_IPAE_SERVICE_LIMITED);
    ipae_rig_run(20u, idle_after_one);
    /* The lost poll's expiry is counted in RAM: nothing to write, so the refusing flash changes nothing. */
    snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(ENV_TIMER_1) / 2u), ENV_TIMER_1);
    ipae_rig_queue(text);
    ipae_rig_run(50u, idle_after_two);
    CHECK_EQ_U(card.ipae_loss.count, 1u);
    CHECK(!card.ipae.owed);
    card_flash.refuse_from = 0u;
    done();

    /* A reset in the middle: nothing of the IPAe stays ("What it stores"), and the next bring-up starts afresh. */
    begin_with(ipae_apps);
    bring_up(CAPABILITY_NO_IPAD, NULL);
    while (!(card.ipae.step == URDOS_IPAE_EIM_WAIT && card.ipae.watching) && ipae_rig_more(40u)) {
        ipae_rig_step();
    }
    CHECK(power_cycle());
    CHECK_EQ_U(card.ipae.step, URDOS_IPAE_IDLE);
    CHECK_EQ_U(card.ipae.channel, 0u);
    CHECK_EQ_U(card.ipae.dns_count, 0u);
    CHECK_EQ_U(card.ipae.attempts, 0u);
    CHECK(!card.ipae.tls_live);
    ipae_rig_reset();
    es_reset();
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_run(300u, idle_after_one);
    CHECK(types_are("05 27 27 26 26 26 40 41 40 43 27 42 41 40 43 43 27 42 41"));
    done();
}


/*
 * ---- The chain through the card's own TLS client, against a recorded server flight ----
 *
 * The IPAe on the scripted terminal, its TLS session the real client of core/src/tls_client.c with the card's policy, and
 * behind the TCP channel the octets the scripted server of tools/vectors/tls_flights.py sent when the client was played
 * the flight live (tests/vectors/tls_flights.inc). The session's random numbers are the probe's generator, seeded as
 * tests/tls_replay.c seeds it, so that the client's octets can be held to the recorded ones; one run gives the card's own
 * generator instead, which the recorded server cannot follow, and one a flash that refuses the seed's replacement.
 */
static urdos_random flight_generator;
static unsigned flight_draws;

static bool flight_random(void *context, uint8_t *bytes, size_t len)
{
    (void)context;
    flight_draws++;
    return urdos_random_bytes(&flight_generator, bytes, len);
}

static struct {
    const tls_flight *flight;
    size_t given;
    size_t got;
    size_t enough; /* the answer is whole after this many octets (the flight's own count, unless a test wants more) */
    unsigned ended;
    unsigned ended_ok;
} fl;

static bool fl_target(urdos_card *c, urdos_ipae_target *t)
{
    const uint8_t *der = fl.flight->trust;
    size_t head = (der[1] == 0x82u) ? 4u : (der[1] == 0x81u) ? 3u : 2u;

    (void)c;
    t->host = IPAE_HOST;
    t->host_len = strlen(IPAE_HOST);
    t->port = 443u;
    /* The codec keeps the content of the alternative (urdos/eim_codec.h): the DER without its SEQUENCE head. */
    t->trust = &der[head];
    t->trust_len = fl.flight->trust_len - head;
    t->trust_kind = (uint8_t)((fl.flight->policy == 1) ? URDOS_EIM_KEY_PUBLIC : URDOS_EIM_KEY_CERTIFICATE);
    return true;
}

static size_t fl_request(urdos_card *c, uint8_t *out_buf, size_t cap)
{
    const char *request = tls_flight_request();
    size_t whole = strlen(request);
    size_t n = whole - fl.given;

    (void)c;
    if (n > cap) {
        n = cap;
    }
    memcpy(out_buf, &request[fl.given], n);
    fl.given += n;
    return n;
}

static urdos_ipae_answer fl_answer(urdos_card *c, const uint8_t *in, size_t len)
{
    (void)c;
    (void)in;
    fl.got += len;
    return (fl.got < fl.enough) ? URDOS_IPAE_ANSWER_MORE : URDOS_IPAE_ANSWER_END;
}

static void fl_ended(urdos_card *c, bool ok)
{
    (void)c;
    fl.ended++;
    fl.ended_ok += ok ? 1u : 0u;
}

static urdos_ipae_tls_ops seeded_client;
static urdos_ipae_esipa flight_esipa = { fl_target, fl_request, fl_answer, fl_ended, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };

/* The flight behind the TCP channel; `seeded`: the probe's generator, else the card's own random numbers. */
static void flight_begin(const urdos_toolkit_application *const *apps, const char *name, bool seeded)
{
    uint8_t seed[URDOS_RANDOM_SEED_LEN];
    int i;

    begin_with(apps);
    memset(&fl, 0, sizeof(fl));
    fl.flight = tls_flight_named(name);
    CHECK(fl.flight != NULL);
    fl.enough = (size_t)fl.flight->app;
    rig.eim_answer = NULL;
    rig.eim_request_len = 0u;
    rig.eim_flight = fl.flight->server;
    rig.eim_flight_len = fl.flight->server_len;
    seeded_client = urdos_ipae_tls_client;
    memset(seed, 0, sizeof(seed));
    for (i = 0; i < 8; i++) {
        seed[i] = (uint8_t)((uint64_t)fl.flight->seed >> (8 * i));
    }
    urdos_random_clear(&flight_generator);
    CHECK(urdos_random_seed(&flight_generator, seed, sizeof(seed)));
    flight_draws = 0u;
    seeded_client.random = flight_random;
    seeded_client.random_context = NULL;
    flight_esipa.tls = seeded ? &seeded_client : NULL;
    urdos_ipae_esipa_ops = &flight_esipa;
}

static void flight_done(void)
{
    urdos_random_clear(&flight_generator);
    done();
}

/* The octets of the client's first record (its ClientHello), from the record header (RFC 5246 clause 6.2.1). */
static size_t first_record(const uint8_t *octets, size_t len)
{
    return (len >= 5u) ? 5u + (((size_t)octets[3] << 8) | octets[4]) : 0u;
}

/*
 * The terminal's actions until the attempt settles, counting the STATUS commands after which the IPAe stood in
 * EIM_RUN with nothing issued: the turns that ended on a slice of the handshake (WANT_STEP) and had no command to give.
 */
/* The rig run to the session's end; the yields counted (a slice with no command to give
 * takes its next turn from a TIMER MANAGEMENT of the watchdog, not from a STATUS). */
static unsigned run_counting_slices(unsigned max)
{
    unsigned slices = 0u;
    unsigned i;

    for (i = 0u; i < max && !session_ends(); i++) {
        ipae_rig_step();
        if (card.ipae.step == URDOS_IPAE_YIELD && card.ipae.issued) {
            slices++;
        }
    }
    return slices;
}

/* Up to the moment the session is live and its ClientHello has gone out. */
static void until_hello(void)
{
    while (!(card.ipae.tls_live && rig.sent_len > 0u) && ipae_rig_more(60u)) {
        ipae_rig_step();
    }
}

static void test_with_client(void)
{
    const tls_flight *f;
    size_t used_before;
    unsigned commands;
    unsigned statuses;
    size_t hello;
    unsigned sends;
    unsigned slices;
    /* TS 102 223 v18.3 clause 8.39, the semi-octets of TS 23.040 v19 clause 9.2.3.11: 2037-01-01 00:00:00, zone 0. */
    static const char after_validity[] = "810301260382028281830100260773101000000000";
    static const uint8_t expired_alert[] = { 0x15u, 0x03u, 0x03u, 0x00u, 0x02u, 0x02u, 0x2Du };

    /*
     * The CA flight under the card's policy (the issuing CA as trustedCertificateTls, a chain of three): the session
     * opens, the request is carried, the answer read, closed with close_notify both ways, and every octet the IPAe sent
     * on the channel is the client's of the live run.
     */
    flight_begin(ipae_apps, "policy_ca_p256", true);
    used_before = urdos_crypto_arena_used();
    bring_up(CAPABILITY_NO_IPAD, NULL);
    commands = rig.commands;
    statuses = rig.statuses;
    slices = run_counting_slices(2000u);
    f = fl.flight;
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_DONE);
    CHECK_EQ_U(rig.sent_len, f->client_len);
    CHECK(rig.sent_len == f->client_len && memcmp(rig.sent, f->client, f->client_len) == 0);
    CHECK_EQ_U(fl.got, (size_t)f->app);
    CHECK_EQ_U(fl.ended, 1u);
    CHECK_EQ_U(fl.ended_ok, 1u);
    CHECK_EQ_U(rig.eim_flight_at, f->server_len);
    CHECK(!card.ipae.tls_live);
    CHECK_EQ_U(rig.channel, 0u);
    CHECK_EQ_U(urdos_crypto_arena_used(), used_before);
    CHECK(!card.random.seeded); /* nothing but the probe's generator was drawn from */
    CHECK(flight_draws >= 2u);
    CHECK(slices >= 1u);
    /* No STATUS at all for the attempt. */
    CHECK_EQ_U(rig.statuses - statuses, 0u);
    printf("IPAe with the TLS client: flight %s through the scripted terminal, %zu octets sent as recorded, %d of the answer read; "
           "%u proactive commands and %u STATUS for the attempt, %u of them yields (a TIMER MANAGEMENT for a slice of the handshake "
           "with no command to give); %u random requests\n",
           f->name, rig.sent_len, f->app, rig.commands - commands, rig.statuses - statuses, slices, flight_draws);
    flight_done();

    /* The same with the terminal's date after the leaf's notAfter: the policy refuses, certificate_expired on the wire. */
    flight_begin(ipae_apps, "policy_ca_p256", true);
    rig.pli_answer = after_validity;
    used_before = urdos_crypto_arena_used();
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_run(2000u, session_ends);
    f = fl.flight;
    hello = first_record(f->client, f->client_len);
    CHECK_EQ_U(card.ipae.successes, 0u);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_TLS);
    CHECK_EQ_U(card.ipae.last.detail, URDOS_TLS_REASON_POLICY);
    CHECK_EQ_U(card.ipae.last.additional, 45u);
    CHECK_EQ_U(rig.sent_len, hello + sizeof(expired_alert));
    CHECK(rig.sent_len == hello + sizeof(expired_alert) && memcmp(rig.sent, f->client, hello) == 0
          && memcmp(&rig.sent[hello], expired_alert, sizeof(expired_alert)) == 0);
    CHECK_EQ_U(fl.ended, 1u);
    CHECK_EQ_U(fl.ended_ok, 0u);
    CHECK(!card.ipae.tls_live);
    CHECK_EQ_U(rig.channel, 0u);
    CHECK_EQ_U(urdos_crypto_arena_used(), used_before);
    flight_done();

    /*
     * A refused flight (the leaf alone where the policy wants the path to the CA): unknown_ca, the alert the IPAe sends
     * before it closes the channel being the recorded one, which the scripted server read as such.
     */
    flight_begin(ipae_apps, "policy_ca_leaf_only", true);
    used_before = urdos_crypto_arena_used();
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_run(2000u, session_ends);
    f = fl.flight;
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_TLS);
    CHECK_EQ_U(card.ipae.last.detail, URDOS_TLS_REASON_POLICY);
    CHECK_EQ_U(card.ipae.last.additional, (unsigned)f->alert);
    CHECK_EQ_U(rig.sent_len, f->client_len);
    CHECK(rig.sent_len == f->client_len && memcmp(rig.sent, f->client, f->client_len) == 0);
    CHECK(!card.ipae.tls_live);
    CHECK_EQ_U(rig.channel, 0u);
    CHECK_EQ_U(urdos_crypto_arena_used(), used_before);
    sends = rig.of_type[0x43];
    flight_done();

    /* The same, the SEND DATA of that alert (the last one) refused by the terminal: the attempt still ends with the session's own reason. */
    flight_begin(ipae_apps, "policy_ca_leaf_only", true);
    rig.fault.type = 0x43u;
    rig.fault.occurrence = (uint8_t)sends;
    rig.fault.kind = IPAE_FAULT_RESULT;
    rig.fault.general = 0x20u;
    used_before = urdos_crypto_arena_used();
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_run(2000u, session_ends);
    f = fl.flight;
    CHECK_EQ_U(rig.of_type[0x43], sends);
    CHECK(sends >= 2u);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_TLS);
    CHECK_EQ_U(card.ipae.last.detail, URDOS_TLS_REASON_POLICY);
    CHECK_EQ_U(card.ipae.last.additional, (unsigned)f->alert);
    CHECK(!card.ipae.tls_live);
    CHECK_EQ_U(rig.channel, 0u);
    CHECK_EQ_U(urdos_crypto_arena_used(), used_before);
    flight_done();

    /*
     * The eIM closes (its close_notify after the answer) while ESipa still waits for more: the client's answering
     * close_notify goes out before the channel closes (RFC 5246 clause 7.2.1, "MUST respond with a close_notify alert of
     * its own"), the octets as the live run's, and the attempt fails as an ESipa exchange that did not end.
     */
    flight_begin(ipae_apps, "policy_ca_p256", true);
    fl.enough = SIZE_MAX;
    used_before = urdos_crypto_arena_used();
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_run(2000u, session_ends);
    f = fl.flight;
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_ESIPA);
    CHECK_EQ_U(fl.got, (size_t)f->app);
    CHECK_EQ_U(rig.sent_len, f->client_len);
    CHECK(rig.sent_len == f->client_len && memcmp(rig.sent, f->client, f->client_len) == 0);
    CHECK(!card.ipae.tls_live);
    CHECK_EQ_U(rig.channel, 0u);
    CHECK_EQ_U(urdos_crypto_arena_used(), used_before);
    flight_done();

    /*
     * The link drops in the middle of the handshake (the eIM silent after the ClientHello): the attempt fails with
     * LINK_DROPPED, the session ended on the way, its memory back, the channel closed.
     */
    flight_begin(ipae_apps, "policy_ca_p256", true);
    used_before = urdos_crypto_arena_used();
    rig.eim_flight = NULL;
    bring_up(CAPABILITY_NO_IPAD, NULL);
    until_hello();
    while (!(card.ipae.step == URDOS_IPAE_EIM_WAIT && card.ipae.watching) && ipae_rig_more(80u)) {
        ipae_rig_step();
    }
    CHECK_EQ_U(card.ipae.step, URDOS_IPAE_EIM_WAIT);
    CHECK(card.ipae.tls_live);
    {
        char text[64];

        snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(ENV_CHANNEL_DROPPED_1) / 2u), ENV_CHANNEL_DROPPED_1);
        ipae_rig_queue(text);
    }
    ipae_rig_run(200u, session_ends);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_LINK_DROPPED);
    CHECK(!card.ipae.tls_live);
    CHECK_EQ_U(rig.channel, 0u);
    CHECK_EQ_U(urdos_crypto_arena_used(), used_before);
    flight_done();

    /*
     * The card's own random numbers: its first draw of the card session replaces the stored seed in a transaction of the
     * IPAe's own. A ClientHello goes out with a random of the card's own (no longer the recorded one), which the recorded
     * server's signature does not cover: the session fails, is ended, and its memory is back.
     */
    flight_begin(ipae_apps, "policy_ca_p256", false);
    used_before = urdos_crypto_arena_used();
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_run(2000u, session_ends);
    f = fl.flight;
    hello = first_record(f->client, f->client_len);
    CHECK(rig.sent_len >= hello && rig.sent[0] == 0x16u);
    CHECK(memcmp(rig.sent, f->client, 11u) == 0);           /* the headers and the version: the same */
    CHECK(memcmp(&rig.sent[11], &f->client[11], 32u) != 0); /* the random (RFC 5246 clause 7.4.1.2): the card's */
    CHECK_EQ_U(flight_draws, 0u);
    CHECK(card.random.seeded);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_TLS);
    CHECK(!card.ipae.tls_live);
    CHECK_EQ_U(rig.channel, 0u);
    /* What stays taken is the card's generator alone, which lives for the card session. */
    CHECK(urdos_crypto_arena_used() <= used_before + 512u);
    flight_done();

    /* A flash that takes no write: the seed cannot be replaced, so the card gives no random number and nothing leaves. */
    flight_begin(ipae_apps, "policy_ca_p256", false);
    bring_up(CAPABILITY_NO_IPAD, NULL);
    while (card.ipae.step != URDOS_IPAE_EIM_OPEN && ipae_rig_more(40u)) {
        ipae_rig_step();
    }
    CHECK_EQ_U(card.ipae.step, URDOS_IPAE_EIM_OPEN);
    card_flash.refuse_from = card_flash.ops + 1u;
    ipae_rig_run(2000u, session_ends);
    card_flash.refuse_from = 0u;
    CHECK_EQ_U(rig.sent_len, 0u);
    CHECK(!card.random.seeded);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_TLS);
    CHECK_EQ_U(card.ipae.last.detail, URDOS_TLS_REASON_RANDOM);
    CHECK(!card.ipae.tls_live);
    flight_done();

    /*
     * A reset in the middle of the handshake, and a REFRESH there: the live session is ended as its state goes, its
     * memory given back to the arena (a wipe alone would leave it taken).
     */
    flight_begin(ipae_apps, "policy_ca_p256", true);
    used_before = urdos_crypto_arena_used();
    bring_up(CAPABILITY_NO_IPAD, NULL);
    until_hello();
    CHECK(card.ipae.tls_live);
    CHECK(!urdos_crypto_arena_bounded() || urdos_crypto_arena_used() > used_before);
    /* A warm reset (the arena is not set up anew there, as it is at a card's init): the arena as before the session. */
    urdos_card_reset(&card);
    CHECK(!card.ipae.tls_live);
    CHECK_EQ_U(urdos_crypto_arena_used(), used_before);
    flight_done();

    flight_begin(ipae_and_other, "policy_ca_p256", true);
    used_before = urdos_crypto_arena_used();
    bring_up(CAPABILITY_NO_IPAD, NULL);
    until_hello();
    CHECK(card.ipae.tls_live);
    rig.queued = 0u;
    other_wants = 0x01u;
    /* The other application's REFRESH goes out at a turn of the IPAe's own chain: no STATUS is needed for it. */
    for (unsigned n = 0u; n < 40u && rig.of_type[0x01] == 0u; n++) {
        ipae_rig_step();
    }
    CHECK_EQ_U(rig.of_type[0x01], 1u);
    bring_up(NULL, NULL);
    CHECK(!card.ipae.tls_live);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_REFRESH);
    CHECK_EQ_U(urdos_crypto_arena_used(), used_before);
    flight_done();

    /*
     * A card set up anew over a live session (urdos_card_init on the card of an earlier call): the session is ended before
     * the arena starts empty, which the build for the sanitizers, whose library allocates from the C library, shows as no
     * leak at the program's end.
     */
    flight_begin(ipae_apps, "policy_ca_p256", true);
    bring_up(CAPABILITY_NO_IPAD, NULL);
    until_hello();
    CHECK(card.ipae.tls_live);
    flight_done();
    begin_with(ipae_apps);
    CHECK(!card.ipae.tls_live);
    done();
    /* The same seen on the stand-in, whose end is counted: urdos_card_init ends the live session once. */
    begin_with(ipae_apps);
    bring_up(CAPABILITY_NO_IPAD, NULL);
    while (!card.ipae.tls_live && ipae_rig_more(60u)) {
        ipae_rig_step();
    }
    CHECK(card.ipae.tls_live);
    {
        unsigned ended = ipae_tls_standin.ended;

        fresh_on(test_stored_backing(2u), 0u);
        CHECK_EQ_U(ipae_tls_standin.ended, ended + 1u);
        CHECK(!card.ipae.tls_live);
    }
    done();
}

/* An entry without trust for TLS opens no channel at all (SGP.32 v1.3 clause 2.6.3.2); each form of it is readable. */
static void test_no_trust(void)
{
    static uint8_t big[URDOS_IPAE_TRUST_MAX + 1u];
    static const uint8_t not_a_key[] = { 0x30u, 0x03u, 0x02u, 0x01u, 0x05u };
    const struct {
        const uint8_t *trust;
        size_t len;
        uint8_t kind;
    } rows[] = {
        { NULL, 0u, (uint8_t)URDOS_EIM_KEY_PUBLIC },                    /* none */
        { not_a_key, sizeof(not_a_key), (uint8_t)URDOS_EIM_KEY_ABSENT }, /* no alternative */
        { not_a_key, sizeof(not_a_key), 3u },                           /* no alternative of the CHOICE */
        { not_a_key, sizeof(not_a_key), (uint8_t)URDOS_EIM_KEY_PUBLIC }, /* no SubjectPublicKeyInfo */
        { not_a_key, sizeof(not_a_key), (uint8_t)URDOS_EIM_KEY_CERTIFICATE },
        { big, sizeof(big), (uint8_t)URDOS_EIM_KEY_CERTIFICATE },       /* beyond URDOS_IPAE_TRUST_MAX */
        { not_a_key, 1u, (uint8_t)URDOS_EIM_KEY_PUBLIC },               /* one octet */
    };
    size_t i;

    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        begin_with(ipae_apps);
        es.trust = rows[i].trust;
        es.trust_len = rows[i].len;
        es.trust_kind = rows[i].kind;
        session_run();
        CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_TLS);
        CHECK_EQ_U(card.ipae.last.detail, URDOS_TLS_REASON_NO_TRUST);
        CHECK_EQ_U(rig.channels_opened, 0u);
        CHECK_EQ_U(ipae_tls_standin.begun, 0u);
        CHECK_EQ_U(es.ended, 1u);
        CHECK_EQ_U(es.ended_ok, 0u);
        done();
    }
    printf("IPAe, the entry's trust for TLS: %zu forms without one, each ended before any channel with its reason\n", sizeof(rows) / sizeof(rows[0]));
}

/* ---- poll now, Network Rejection, the lost network, the country ---- */

/*
 * TS 31.111 v19.4 clause 7.5.2: ENVELOPE (EVENT DOWNLOAD - Network Rejection), its Event list and Device identities
 * (network to UICC); the objects after them (the rejected area, Access Technology, Update/Attach Type, Rejection Cause
 * Code) are not read by the IPAe and left out here.
 */
#define ENV_NETWORK_REJECTION "D60799011282028381"
/* Clause 7.5.4 with Location information (clause 8.19, E-UTRAN's 9 octets): normal service in MCC 001 and in MCC 244. */
#define ENV_NORMAL_001 "D615990103820282819B0100930900F110000100000010"
#define ENV_NORMAL_244 "D615990103820282819B010093094" "2F410000100000010"

static unsigned lost_calls;
static uint32_t lost_flags;
static urdos_ipae_esipa loss_esipa;
static unsigned want_attempts;

static bool loss_hook(urdos_card *c, uint32_t flags)
{
    (void)c;
    lost_calls++;
    lost_flags = flags;
    return false;
}

/* Programs and erases of the card's flash: the store writes a path makes. */
static unsigned long flash_writes(void)
{
    return card_flash.programs + card_flash.erases;
}

static unsigned envelope(const char *vector)
{
    char text[200];

    snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(vector) / 2u), vector);
    return run_hex(text);
}

static void envelope_run(const char *vector)
{
    char text[200];

    snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(vector) / 2u), vector);
    ipae_rig_queue(text);
    ipae_rig_run(200u, idle_after_one);
}

static bool idle_at_wanted(void)
{
    return card.ipae.step == URDOS_IPAE_IDLE && card.ipae.attempts >= want_attempts && rig.queued == 0u
           && (rig.last_sw & 0xFFF0u) != 0x9100u && (rig.last_sw & 0xFF00u) != 0x9100u;
}

static void loss_begin(void)
{
    begin_with(ipae_apps);
    loss_esipa = test_esipa;
    loss_esipa.lost = loss_hook;
    urdos_ipae_esipa_ops = &loss_esipa;
    lost_calls = 0u;
    lost_flags = 0u;
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_run(200u, idle_after_one);
}

static void test_loss(void)
{
    unsigned long before;
    unsigned n;

    /* Network Rejection is asked for with Location status (the event list of the vector, pySim's). */
    loss_begin();
    CHECK(ipae_same_command(command(0), SET_UP_EVENT_LIST));
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(card.ipae_loss.count, 0u);
    /* A Network Rejection: the network counts as lost, and the next timer is the lost poll's (60 s, TIMER_START_RETRY's). */
    before = flash_writes();
    envelope_run(ENV_NETWORK_REJECTION);
    CHECK_EQ_U(card.ipae.service, URDOS_IPAE_SERVICE_LIMITED);
    CHECK(ipae_same_command(ipae_rig_last(0x27u), TIMER_START_RETRY));
    /* Each lost poll is a failed attempt, counted in RAM; at the fifth the ESipa side acts with the flags. */
    for (n = 1u; n <= 5u; n++) {
        envelope_run(ENV_TIMER_1);
        if (n < 5u) {
            CHECK_EQ_U(card.ipae_loss.count, n);
            CHECK_EQ_U(lost_calls, 0u);
            CHECK(ipae_same_command(ipae_rig_last(0x27u), TIMER_START_RETRY));
        }
    }
    CHECK_EQ_U(lost_calls, 1u);
    CHECK_EQ_U(lost_flags, 0x07u);
    CHECK_EQ_U(card.ipae_loss.count, 0u);
    CHECK_EQ_U(card.ipae_loss.acted, 1u);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_NO_SERVICE);
    /* None of it touched the store. */
    CHECK_EQ_U(flash_writes() - before, 0u);
    /* Two more, then normal service: the count starts again from nothing. */
    envelope_run(ENV_TIMER_1);
    envelope_run(ENV_TIMER_1);
    CHECK_EQ_U(card.ipae_loss.count, 2u);
    want_attempts = card.ipae.attempts + 1u;
    envelope_run(ENV_LOCATION_NORMAL);
    CHECK_EQ_U(card.ipae_loss.count, 0u);
    CHECK_EQ_U(card.ipae.service, URDOS_IPAE_SERVICE_NORMAL);
    ipae_rig_run(200u, idle_at_wanted);
    CHECK_EQ_U(card.ipae.successes, 2u);
    /* Limited service as well; the count is kept over a warm reset and lost at a power cycle. */
    envelope_run(ENV_LOCATION_LIMITED);
    envelope_run(ENV_TIMER_1);
    envelope_run(ENV_TIMER_1);
    envelope_run(ENV_TIMER_1);
    CHECK_EQ_U(card.ipae_loss.count, 3u);
    CHECK_EQ_U(flash_writes() - before, 0u);
    urdos_card_reset(&card);
    CHECK_EQ_U(card.ipae_loss.count, 3u);
    CHECK_EQ_U(card.ipae_loss.acted, 1u);
    CHECK_EQ_U(card.ipae.attempts, 0u);
    urdos_card_power_off(&card);
    urdos_card_power_on(&card);
    CHECK_EQ_U(card.ipae_loss.count, 0u);
    CHECK_EQ_U(card.ipae_loss.acted, 0u);
    done();

    /* loss_attempts 0: never; the polls go on. A setting from the platform (the item a signed ipaeSetSettings writes). */
    loss_begin();
    {
        urdos_ipae_settings set;

        urdos_ipae_settings_default(&set);
        set.loss_attempts = 0u;
        set.lost_poll_seconds = 120u;
        CHECK(urdos_tx_begin(&card.platform->tx));
        CHECK_EQ_U(urdos_ipae_settings_put(card.platform, &set), URDOS_PLATFORM_OK);
        CHECK(urdos_tx_commit(&card.platform->tx));
    }
    envelope_run(ENV_LOCATION_NONE);
    /* The lost poll's 120 s: TIMER_START_RETRY_2's octets (timer 1, two minutes). */
    CHECK(ipae_same_command(ipae_rig_last(0x27u), TIMER_START_RETRY_2));
    for (n = 0u; n < 8u; n++) {
        envelope_run(ENV_TIMER_1);
    }
    CHECK_EQ_U(card.ipae_loss.count, 8u);
    CHECK_EQ_U(lost_calls, 0u);
    done();
    printf("IPAe: Network Rejection, the lost poll, the count in RAM (kept over a warm reset, "
           "lost at a power cycle), no store write\n");
}

/* C: the last country on the platform, written only when it changes. */
static void test_country(void)
{
    unsigned long before;
    unsigned attempts;
    uint8_t mcc[2];

    loss_begin();
    /* PROVIDE LOCAL INFORMATION's location in the first attempt: the first country ever seen is kept, and no second poll. */
    CHECK(rig.place_asked == 1u && card.ipae.rplmn_known);
    CHECK(urdos_ipae_mcc_last(card.platform, mcc) && mcc[0] == 0x00u && mcc[1] == 0x01u);
    CHECK_EQ_U(card.ipae.attempts, 1u);
    CHECK_EQ_U(run_hex(STATUS), 0x9000u);
    /* A power cycle in the same country: nothing written, nothing polled but the first timer's attempt. */
    urdos_card_power_off(&card);
    urdos_card_power_on(&card);
    ipae_rig_reset();
    before = flash_writes();
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_run(200u, idle_after_one);
    CHECK_EQ_U(card.ipae.attempts, 1u);
    CHECK_EQ_U(rig.place_asked, 1u);
    CHECK_EQ_U(flash_writes() - before, 0u);
    /* The same country by Location status: no trigger. Another: kept (one write) and an attempt. */
    CHECK_EQ_U(envelope(ENV_NORMAL_001), 0x9000u);
    CHECK_EQ_U(card.ipae.attempts, 1u);
    CHECK_EQ_U(flash_writes() - before, 0u);
    CHECK_EQ_U(envelope(ENV_NORMAL_244) & 0xFF00u, 0x9100u);
    CHECK(flash_writes() > before);
    CHECK(urdos_ipae_mcc_last(card.platform, mcc) && mcc[0] == 0x42u && mcc[1] == 0x04u);
    want_attempts = 2u;
    rig.last_sw = run_hex(STATUS);
    ipae_rig_run(200u, idle_at_wanted);
    CHECK_EQ_U(card.ipae.attempts, 2u);
    /* mcc_poll off: a new country is kept, and starts nothing. */
    {
        urdos_ipae_settings set;

        urdos_ipae_settings_default(&set);
        set.flags = URDOS_IPAE_SET_LOSS_ROLLBACK | URDOS_IPAE_SET_LOSS_FALLBACK;
        CHECK(urdos_tx_begin(&card.platform->tx));
        CHECK_EQ_U(urdos_ipae_settings_put(card.platform, &set), URDOS_PLATFORM_OK);
        CHECK(urdos_tx_commit(&card.platform->tx));
    }
    CHECK_EQ_U(envelope(ENV_NORMAL_001), 0x9000u);
    CHECK(urdos_ipae_mcc_last(card.platform, mcc) && mcc[0] == 0x00u && mcc[1] == 0x01u);
    CHECK_EQ_U(card.ipae.attempts, 2u);
    /* The store refusing: nothing kept, the attempt still owed; the next report writes again. */
    {
        urdos_ipae_settings set;

        urdos_ipae_settings_default(&set);
        CHECK(urdos_tx_begin(&card.platform->tx));
        CHECK_EQ_U(urdos_ipae_settings_put(card.platform, &set), URDOS_PLATFORM_OK);
        CHECK(urdos_tx_commit(&card.platform->tx));
    }
    /*
     * An attempt may be owed here from before: the regular poll's timer, armed after the first attempt, expires while the
     * rig lets time pass in the second (core/src/ipae.c ipae_timer). It is run first, so that what follows starts clean.
     */
    if (card.ipae.owed) {
        want_attempts = card.ipae.attempts + 1u;
        rig.last_sw = run_hex(STATUS);
        ipae_rig_run(200u, idle_at_wanted);
    }
    CHECK(!card.ipae.owed);
    attempts = card.ipae.attempts;
    card_flash.refuse_from = card_flash.ops + 1u;
    /*
     * The write is the ENVELOPE's, in its transaction; the store refuses it at the commit, and the transaction is lost:
     * '64 00' (TS 102 221 v18.4 Table 10.16), the country not kept. The IPAe saw the new country all the same: the attempt
     * it owes for it stays owed (in RAM), and starts at the next command that holds; that command's report of the country
     * writes it again.
     */
    CHECK_EQ_U(envelope(ENV_NORMAL_244), 0x6400u);
    CHECK(card.ipae.owed);
    CHECK_EQ_U(card.ipae.attempts, attempts);
    card_flash.refuse_from = 0u;
    CHECK(urdos_ipae_mcc_last(card.platform, mcc) && mcc[0] == 0x00u);
    CHECK_EQ_U(envelope(ENV_NORMAL_244) & 0xFF00u, 0x9100u);
    CHECK(urdos_ipae_mcc_last(card.platform, mcc) && mcc[0] == 0x42u);
    done();
    printf("IPAe: the last country on the platform, written only when it changes; a power cycle in it "
           "writes and polls nothing\n");
}

/* STORE DATA 'FF60' to the ISD-R, the terminal's "poll now", unsigned. */
static void test_poll_now(void)
{
    /* A build without the IPAe: '6A88', as before. */
    begin_with(default_apps != NULL ? default_apps : urdos_toolkit_applications);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(store("FF6000"), 0x6A88u);
    done();

    loss_begin();
    CHECK_EQ_U(run_hex("00A4040010" ISD_R) & 0xFF00u, 0x6100u);
    /* Not DER (a member cut short): '6A80'. A member of a later version is passed over (EXTENSIBILITY IMPLIED, as urdos_ext_read). */
    CHECK_EQ_U(store("FF60028001"), 0x6A80u);
    CHECK(!card.ipae.owed);
    want_attempts = card.ipae.attempts + 1u;
    CHECK_EQ_U(store("FF6000") & 0xFF00u, 0x9100u);
    CHECK(data_is("FF6003800100"));
    rig.last_sw = run_hex(STATUS);
    ipae_rig_run(200u, idle_at_wanted);
    CHECK_EQ_U(card.ipae.attempts, want_attempts);
    CHECK_EQ_U(card.ipae.successes, 2u);
    /* No service: noService(4), nothing owed. */
    envelope_run(ENV_LOCATION_LIMITED);
    CHECK_EQ_U(store("FF6000"), 0x9000u);
    CHECK(data_is("FF6003800104"));
    CHECK(!card.ipae.owed);
    done();

    /* The IPAe not active (a terminal with an IPAd that sent no IpaeActivationRequest): ipaeNotActive(1). */
    begin_with(ipae_apps);
    bring_up(CAPABILITY_IPAD, NULL);
    /* The OS's own SET UP EVENT LIST first, played by the rig. */
    ipae_rig_run(20u, NULL);
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_IDLE);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(store("FF6000"), 0x9000u);
    CHECK(data_is("FF6003800101"));
    done();
    printf("IPAe: poll now, '6A88' without the IPAe, ok, noService, ipaeNotActive\n");
}

/* ---- the BIP agent in the default build; (2) the OS's session events and their routing ---- */

#define SPY 0x35u
static const uint8_t spy_events[] = { URDOS_CAT_EVENT_DATA_AVAILABLE, URDOS_CAT_EVENT_CHANNEL_STATUS };
static unsigned spy_heard[8];

static urdos_sw spy_event(urdos_card *c, uint8_t event, const uint8_t *objects, uint16_t len)
{
    const uint8_t *v;
    uint16_t n;

    (void)c;
    (void)event;
    if (urdos_cat_object(objects, len, URDOS_CAT_TAG_CHANNEL_STATUS, &v, &n) && n >= 1u) {
        spy_heard[v[0] & 0x07u]++;
    }
    return URDOS_SW_OK;
}

/* An application that asks for the session events and reads every one it is given, whatever its channel. */
static const urdos_toolkit_application spy_app = { SPY, spy_events, 2u, 0u, NULL, NULL, spy_event, NULL, NULL, NULL, NULL };
/* The default build's list (ports/host/main.c host_applications), and with the listener after it. */
static const urdos_toolkit_application *const default_build[] = { &urdos_ipae_application, &urdos_scp81_application,
                                                                    &urdos_bip_agent_application, NULL };
static const urdos_toolkit_application *const default_and_spy[] = { &urdos_ipae_application, &urdos_scp81_application,
                                                                     &urdos_bip_agent_application, &spy_app, NULL };
static const urdos_toolkit_application *const without_agent[] = { &urdos_ipae_application, &urdos_scp81_application, NULL };
static const urdos_toolkit_application *const asking_nothing[] = { &other_app, NULL };

/* Whether the command's Event list ('99' or '19', clause 8.25) holds `event`. */
static bool lists(const ipae_logged *c, uint8_t event)
{
    size_t at;

    for (at = 0u; at + 2u <= c->len; at++) {
        if ((c->bytes[at] & 0x7Fu) == 0x19u && at + 2u + c->bytes[at + 1u] <= c->len && c->bytes[at + 1u] < 32u) {
            size_t k;

            for (k = 0u; k < c->bytes[at + 1u]; k++) {
                if (c->bytes[at + 2u + k] == event) {
                    return true;
                }
            }
            return false;
        }
    }
    return false;
}

static unsigned session_event(uint8_t event, uint8_t channel)
{
    char text[80];

    if (event == URDOS_CAT_EVENT_DATA_AVAILABLE) {
        snprintf(text, sizeof(text), "D60E990109820282 81B8028%u00B70110", channel);
    } else {
        snprintf(text, sizeof(text), "D60B99010A820282 81B8028%u00", channel);
    }
    {
        char packed[80];
        size_t i, n = 0u;

        for (i = 0u; text[i] != '\0'; i++) {
            if (text[i] != ' ') {
                packed[n++] = text[i];
            }
        }
        packed[n] = '\0';
        return envelope(packed);
    }
}

static void test_default_build(void)
{
    static const char chain_types[] = "05 27 27 26 26 26 40 41 40 43 27 42 41 40 43 43 27 42 41";
    char profile[sizeof(TEST_MAXIMAL_PROFILE)];
    unsigned ch;

    /* (1) An IPAd declared, the IPAe inactive: the OS's two session events and the BIP agent's Local connection. */
    begin_with(default_build);
    bring_up(CAPABILITY_IPAD, NULL);
    CHECK_EQ_U(rig.last_sw & 0xFF00u, 0x9100u);
    ipae_rig_step();
    CHECK(ipae_same_command(command(0), SET_UP_EVENT_LIST_BIP));
    CHECK_EQ_U(rig.last_sw, 0x9000u);
    done();
    /* (2) The IPAe active from TERMINAL PROFILE: one list, the union, Location status and Network Rejection with them. */
    memset(spy_heard, 0, sizeof(spy_heard));
    begin_with(default_and_spy);
    bring_up(CAPABILITY_NO_IPAD, NULL);
    ipae_rig_run(300u, idle_after_one);
    CHECK(ipae_same_command(command(0), SET_UP_EVENT_LIST_DEFAULT));
    CHECK_EQ_U(rig.of_type[0x05u], 1u);
    CHECK(types_are(chain_types));
    CHECK_EQ_U(card.ipae.successes, 1u);
    /* The IPAe's channels were its own: no session event of them reached the listener, and every one is given back. */
    for (ch = 0u; ch < 8u; ch++) {
        CHECK_EQ_U(spy_heard[ch], 0u);
    }
    for (ch = 0u; ch < URDOS_TK_CHANNELS; ch++) {
        CHECK_EQ_U(card.toolkit.channel_owner[ch], 0u);
    }
    /*
     * Three applications holding channels, the listener a fourth, an applet a fifth, the sixth nobody's: each session event
     * to its channel's owner; the listener hears its own and the one nobody owns.
     */
    card.toolkit.channel_owner[0] = URDOS_IPAE_OWNER;
    card.toolkit.channel_owner[1] = URDOS_SCP81_OWNER;
    card.toolkit.channel_owner[2] = URDOS_BIP_AGENT_ID;
    card.toolkit.channel_owner[3] = SPY;
    card.toolkit.channel_owner[4] = URDOS_TK_OWNER_ENTRY(0u);
    for (ch = 1u; ch <= 6u; ch++) {
        CHECK_EQ_U(session_event(URDOS_CAT_EVENT_DATA_AVAILABLE, (uint8_t)ch) & 0xFF00u, 0x9000u);
        CHECK_EQ_U(session_event(URDOS_CAT_EVENT_CHANNEL_STATUS, (uint8_t)ch) & 0xFF00u, 0x9000u);
    }
    CHECK(spy_heard[1] == 0u && spy_heard[2] == 0u && spy_heard[3] == 0u && spy_heard[5] == 0u);
    CHECK_EQ_U(spy_heard[4], 2u);
    CHECK_EQ_U(spy_heard[6], 2u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    memset(card.toolkit.channel_owner, 0, sizeof(card.toolkit.channel_owner));
    done();
    /* (3) A profile that offers neither Data available nor Channel status (byte 6 bits 3 and 4): neither is asked. */
    test_profile_with(profile, sizeof(profile), 6u, 0x0Cu, 0u);
    begin_with(default_build);
    bring_up(CAPABILITY_IPAD, profile);
    if ((rig.last_sw & 0xFF00u) == 0x9100u) {
        ipae_rig_step();
        CHECK(command(0) != NULL && command(0)->bytes[(command(0)->bytes[1] == 0x81u) ? 6u : 5u] == 0x05u);
        CHECK(command(0) != NULL && !lists(command(0), 0x09u) && !lists(command(0), 0x0Au) && lists(command(0), 0x0Du));
    } else {
        CHECK(false);
    }
    done();
    /* (4) A build without the BIP agent: the OS's two alone; and a list whose one application asks for nothing: the same. */
    begin_with(without_agent);
    bring_up(CAPABILITY_IPAD, NULL);
    ipae_rig_step();
    CHECK(ipae_same_command(command(0), SET_UP_EVENT_LIST_OS));
    done();
    begin_with(asking_nothing);
    bring_up(CAPABILITY_IPAD, NULL);
    ipae_rig_step();
    CHECK(ipae_same_command(command(0), SET_UP_EVENT_LIST_OS));
    /* Only the OS asked: answered '90 00', and nothing more comes of it. */
    CHECK_EQ_U(session_event(URDOS_CAT_EVENT_DATA_AVAILABLE, 2u), 0x9000u);
    CHECK_EQ_U(session_event(URDOS_CAT_EVENT_CHANNEL_STATUS, 2u), 0x9000u);
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_IDLE);
    done();
    printf("the default build's applications together; the OS's session events in the first SET UP EVENT LIST "
           "(4 cases), each to its channel's owner\n");
}

void test_ipae(void)
{

    test_dns_codec();
    test_time();
    test_tac();
    test_judge();
    test_activation();
    test_mechanisms();
    test_chain();
    test_imei();
    test_triggers();
    test_refusals();
    test_session();
    test_names();
    test_conditions();
    test_timers();

    test_loss();
    test_country();
    test_poll_now();
    test_default_build();
    /* The seam to the card's own TLS client. */
    test_no_trust();
    test_with_client();
}
