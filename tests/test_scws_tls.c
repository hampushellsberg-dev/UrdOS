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
 * UrdOS tests: the SCWS's TLS (OMA-TS-Smartcard_Web_Server-V1_2_1-20130913-A clause 12.1) on the card's TLS
 * layer (core/src/sc484_tls.c): the suite tables of clauses 12.1.1.1 and 12.1.2.1 and the layer's own, each
 * transcribed here a second time from their pages; a client and a server of the card's own against each
 * other in TLS 1.0 (RFC 2246), 1.1 (RFC 4346) and 1.2 (RFC 5246) for every PSK suite the agent offers, with
 * records both ways (TLS 1.0's IV chained over several); the version agreed in one ClientHello (RFC 5246
 * Appendix E.1) and its refusals; a suite whose lowest version is above the one agreed; resumption in its
 * own version only; the NULL cipher's MAC; and the SCP81 session's TLS operations of the agent
 * (core/src/scp81_tls_scws.c) against the card's server. tests/scws_tls_peer.py holds both ends to OpenSSL.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/sc484_tls.h"
#include "urdos/scp81.h"
#include "urdos/scws.h"

/*
 * The lowest version the layer takes. TLS 1.0 with URDOS_SCWS_TLS_LEGACY; else 1.1, which the
 * layer keeps for TS 102 484, so its range and record cases run at 1.1 in the default build.
 */
#define V_LOW URDOS_TLS11_VERSION_LOWEST

void test_scws_tls(void);

static unsigned draws;

static bool counting(void *context, uint8_t *dst, size_t len)
{
    size_t i;

    (void)context;
    for (i = 0u; i < len; i++) {
        dst[i] = (uint8_t)(draws * 29u + i * 11u + 3u);
    }
    draws++;
    return true;
}

static const uint8_t IDENTITY[] = { 'a', 'g', 'e', 'n', 't', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't' };
static const uint8_t KEY[32] = { 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
                                 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F };

static bool lookup(void *context, const uint8_t *identity, uint16_t len, uint8_t *key, uint8_t *key_len, bool *weak)
{
    (void)context;
    if (len != sizeof(IDENTITY) || memcmp(identity, IDENTITY, len) != 0) {
        return false;
    }
    memcpy(key, KEY, sizeof(KEY));
    *key_len = sizeof(KEY);
    *weak = false;
    return true;
}

static urdos_tls11 server;
static urdos_tls11 client;
static urdos_tls11 kept;
static urdos_tls11 saved;

static bool shuttle(urdos_tls11 *a, urdos_tls11 *b)
{
    static uint8_t buf[4096];
    unsigned round;

    for (round = 0u; round < 16u; round++) {
        size_t n = urdos_tls11_pull(a, buf, sizeof(buf));
        size_t m;

        if (n != 0u && !urdos_tls11_feed(b, buf, n)) {
            return false;
        }
        m = urdos_tls11_pull(b, buf, sizeof(buf));
        if (m != 0u && !urdos_tls11_feed(a, buf, m)) {
            return false;
        }
        if (n == 0u && m == 0u) {
            return true;
        }
    }
    return false;
}

static urdos_tls11_config config(bool is_server, uint8_t suites, uint8_t low, uint8_t high)
{
    urdos_tls11_config c;

    memset(&c, 0, sizeof(c));
    c.server = is_server;
    c.suites = suites;
    c.version_min = low;
    c.version_max = high;
    c.fragment_default = URDOS_TLS11_FRAGMENT_MAX;
    c.random = counting;
    c.psk = lookup;
    c.identity = IDENTITY;
    c.identity_len = sizeof(IDENTITY);
    c.key = KEY;
    c.key_len = sizeof(KEY);
    return c;
}

/* ---- the tables ---- */

typedef struct {
    const char *name;
    unsigned code;
    unsigned versions;
    unsigned bit;
} scws_row;

static void test_suite_tables(void)
{
    /*
     * Clause 12.1.1.1 (page 29): "When using TLS 1.0 [TLS 1.0] or TLS 1.1 [TLS 1.1], the SCWS MUST support all of the
     * following cipher suites: TLS_PSK_WITH_3DES_EDE_CBC_SHA ... TLS_PSK_WITH_AES_128_CBC_SHA ... TLS_PSK_WITH_NULL_SHA";
     * "When using TLS 1.2 [TLS 1.2], the SCWS MUST support in addition ... TLS_PSK_WITH_AES_128_CBC_SHA256 ...
     * TLS_PSK_WITH_NULL_SHA256". Codes: RFC 4279 clause 6 (8B, 8C), RFC 4785 clause 5 (2C), RFC 5487 clause 3.1 (AE, B0).
     */
    static const scws_row PSK[] = { { "TLS_PSK_WITH_3DES_EDE_CBC_SHA", 0x008Bu, 0x0Eu, 0x00u },
                                    { "TLS_PSK_WITH_AES_128_CBC_SHA", 0x008Cu, 0x0Eu, 0x01u },
                                    { "TLS_PSK_WITH_NULL_SHA", 0x002Cu, 0x0Eu, 0x10u },
                                    { "TLS_PSK_WITH_AES_128_CBC_SHA256", 0x00AEu, 0x08u, 0x20u },
                                    { "TLS_PSK_WITH_NULL_SHA256", 0x00B0u, 0x08u, 0x40u } };
    /* Clause 12.1.2.1 (page 30), the public key suites; codes RFC 5246 Appendix A.5 (0A, 2F, 3C). */
    static const scws_row PK[] = { { "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0x000Au, 0x0Eu, 0x00u },
                                   { "TLS_RSA_WITH_AES_128_CBC_SHA", 0x002Fu, 0x0Eu, 0x02u },
                                   { "TLS_RSA_WITH_AES_128_CBC_SHA256", 0x003Cu, 0x08u, 0x80u } };
    /* The layer's table: TS 102 484 v11.2 clause 6.2.2's four, then the SCWS's built rows; X(code, bit, mac, key, lowest). */
    static const unsigned LAYER[][5] = { { 0x008Cu, 0x01u, 20u, 16u, 1u }, { 0x002Fu, 0x02u, 20u, 16u, 1u }, { 0x0094u, 0x04u, 20u, 16u, 1u },
                                         { 0x0090u, 0x08u, 20u, 16u, 1u }, { 0x002Cu, 0x10u, 20u, 0u, 1u },  { 0x00AEu, 0x20u, 32u, 16u, 1u },
                                         { 0x00B0u, 0x40u, 32u, 0u, 1u },  { 0x003Cu, 0x80u, 32u, 16u, 3u } };
    scws_row got_psk[8];
    scws_row got_pk[8];
    unsigned got_layer[8][5];
    unsigned n = 0u;
    unsigned i;
    unsigned j;

#define ROW_PSK(name_, code_, versions_, bit_) got_psk[n++] = (scws_row){ #name_, (code_), (versions_), (bit_) };
    URDOS_SCWS_PSK_SUITE_TABLE(ROW_PSK)
#undef ROW_PSK
    CHECK_EQ_U(n, 5u);
    for (i = 0u; i < 5u && i < n; i++) {
        CHECK(strcmp(got_psk[i].name, PSK[i].name) == 0 && got_psk[i].code == PSK[i].code && got_psk[i].versions == PSK[i].versions &&
              got_psk[i].bit == PSK[i].bit);
    }
    n = 0u;
#define ROW_PK(name_, code_, versions_, bit_) got_pk[n++] = (scws_row){ #name_, (code_), (versions_), (bit_) };
    URDOS_SCWS_PK_SUITE_TABLE(ROW_PK)
#undef ROW_PK
    CHECK_EQ_U(n, 3u);
    for (i = 0u; i < 3u && i < n; i++) {
        CHECK(strcmp(got_pk[i].name, PK[i].name) == 0 && got_pk[i].code == PK[i].code && got_pk[i].versions == PK[i].versions &&
              got_pk[i].bit == PK[i].bit);
    }
    n = 0u;
#define ROW_LAYER(value, name, bit, kx, mac, key, lowest)  \
    got_layer[n][0] = (value);                             \
    got_layer[n][1] = (bit);                               \
    got_layer[n][2] = (mac);                               \
    got_layer[n][3] = (key);                               \
    got_layer[n][4] = (lowest);                            \
    n++;
    URDOS_TLS11_SUITE_TABLE(ROW_LAYER)
#undef ROW_LAYER
    CHECK_EQ_U(n, 8u);
    for (i = 0u; i < 8u && i < n; i++) {
        CHECK(memcmp(got_layer[i], LAYER[i], sizeof(LAYER[i])) == 0);
    }
    /* Every built row of the SCWS's tables is the layer's suite of that code and bit; the two 3DES rows build nothing. */
    for (i = 0u; i < 5u + 3u; i++) {
        const scws_row *r = (i < 5u) ? &PSK[i] : &PK[i - 5u];
        bool found = r->bit == 0u;

        for (j = 0u; j < 8u && r->bit != 0u; j++) {
            found = found || (LAYER[j][0] == r->code && LAYER[j][1] == r->bit);
        }
        CHECK(found);
    }
    CHECK_EQ_U(URDOS_SCWS_AGENT_SUITES, 0x71u);
    CHECK_EQ_U(URDOS_SCWS_SERVER_SUITES, 0xF3u);
}

/* ---- client against server ---- */

static const struct {
    uint8_t bit;
    uint16_t code;
} AGENT_SUITES[] = { { URDOS_TLS11_BIT_PSK, URDOS_TLS11_PSK },
                     { URDOS_TLS11_BIT_PSK_NULL, URDOS_TLS11_PSK_NULL },
                     { URDOS_TLS11_BIT_PSK_SHA256, URDOS_TLS11_PSK_SHA256 },
                     { URDOS_TLS11_BIT_PSK_NULL_SHA256, URDOS_TLS11_PSK_NULL_SHA256 } };

static void test_versions_and_suites(void)
{
    static const char LINE[] = "GET /index.xhtml HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    uint8_t got[1024];
    unsigned version;
    unsigned s;
    unsigned r;

    for (version = V_LOW; version <= URDOS_TLS11_VERSION_1_2; version++) {
        for (s = 0u; s < sizeof(AGENT_SUITES) / sizeof(AGENT_SUITES[0]); s++) {
            urdos_tls11_config sc = config(true, URDOS_SCWS_SERVER_SUITES, (uint8_t)version, (uint8_t)version);
            urdos_tls11_config cc = config(false, AGENT_SUITES[s].bit, V_LOW, URDOS_TLS11_VERSION_1_2);
            size_t n;

            CHECK(urdos_tls11_start(&server, &sc));
            CHECK(urdos_tls11_start(&client, &cc));
            if (!shuttle(&client, &server)) {
                CHECK(false);
                printf("  version %u suite %04x: handshake failed, alerts %u %u\n", version, AGENT_SUITES[s].code, client.alert,
                       server.alert);
                continue;
            }
            CHECK_EQ_U(client.state, URDOS_TLS11_OPEN);
            CHECK_EQ_U(server.state, URDOS_TLS11_OPEN);
            CHECK_EQ_U(client.version, version);
            CHECK_EQ_U(server.version, version);
            CHECK_EQ_U(client.suite, AGENT_SUITES[s].code);
            /* Three records each way: TLS 1.0 chains each one's IV to the record before (RFC 2246 clause 6.2.3.2). */
            for (r = 0u; r < 3u; r++) {
                CHECK(urdos_tls11_send(&client, (const uint8_t *)LINE, sizeof(LINE) - 1u - r));
                CHECK(urdos_tls11_send(&server, (const uint8_t *)LINE, r + 1u));
            }
            CHECK(shuttle(&client, &server));
            n = urdos_tls11_receive(&server, got, sizeof(got));
            CHECK_EQ_U(n, 3u * (sizeof(LINE) - 1u) - 3u);
            CHECK(n >= sizeof(LINE) - 1u && memcmp(got, LINE, sizeof(LINE) - 1u) == 0);
            CHECK_EQ_U(urdos_tls11_receive(&client, got, sizeof(got)), 6u);
            CHECK(urdos_tls11_close(&client));
            CHECK(shuttle(&client, &server));
            CHECK_EQ_U(server.state, URDOS_TLS11_CLOSED);
        }
    }
}

/* RFC 5246 Appendix E.1: the server's choice, and the refusals of a version the other end does not take. */
static void test_negotiation(void)
{
    urdos_tls11_config sc;
    urdos_tls11_config cc;

    /* A TLS 1.2 ClientHello to a TLS 1.0 server: 1.0 agreed. */
    sc = config(true, URDOS_SCWS_SERVER_SUITES, V_LOW, V_LOW);
    cc = config(false, URDOS_SCWS_AGENT_SUITES, V_LOW, URDOS_TLS11_VERSION_1_2);
    CHECK(urdos_tls11_start(&server, &sc));
    CHECK(urdos_tls11_start(&client, &cc));
    CHECK(shuttle(&client, &server));
    CHECK_EQ_U(client.version, V_LOW);
    /* The agent's first choice with every suite on both ends in TLS 1.2: TLS_PSK_WITH_AES_128_CBC_SHA256. */
    sc = config(true, URDOS_SCWS_SERVER_SUITES, V_LOW, URDOS_TLS11_VERSION_1_2);
    CHECK(urdos_tls11_start(&server, &sc));
    CHECK(urdos_tls11_start(&client, &cc));
    CHECK(shuttle(&client, &server));
    CHECK_EQ_U(client.version, URDOS_TLS11_VERSION_1_2);
    CHECK_EQ_U(client.suite, URDOS_TLS11_PSK_SHA256);
    /* A server that takes only TLS 1.2 against a client of 1.0 and 1.1: protocol_version from the server. */
    sc = config(true, URDOS_SCWS_SERVER_SUITES, URDOS_TLS11_VERSION_1_2, URDOS_TLS11_VERSION_1_2);
    cc = config(false, URDOS_SCWS_AGENT_SUITES, V_LOW, URDOS_TLS11_VERSION_1_1);
    CHECK(urdos_tls11_start(&server, &sc));
    CHECK(urdos_tls11_start(&client, &cc));
    CHECK(!shuttle(&client, &server));
    CHECK_EQ_U(server.alert, URDOS_TLS11_ALERT_PROTOCOL_VERSION);
    CHECK_EQ_U(server.state, URDOS_TLS11_FAILED);
    /* A server's lowest to a client that takes the versions above it only: protocol_version from the client. */
    sc = config(true, URDOS_SCWS_SERVER_SUITES, V_LOW, V_LOW);
    cc = config(false, URDOS_SCWS_AGENT_SUITES, (uint8_t)(V_LOW + 1u), URDOS_TLS11_VERSION_1_2);
    CHECK(urdos_tls11_start(&server, &sc));
    CHECK(urdos_tls11_start(&client, &cc));
    CHECK(!shuttle(&client, &server));
    CHECK_EQ_U(client.alert, URDOS_TLS11_ALERT_PROTOCOL_VERSION);
    CHECK_EQ_U(client.state, URDOS_TLS11_FAILED);
    /* RFC 5487 clause 3.1: a SHA-256 PSK suite in TLS 1.0 with that version's PRF. */
    sc = config(true, URDOS_TLS11_BIT_PSK_SHA256, V_LOW, V_LOW);
    cc = config(false, URDOS_TLS11_BIT_PSK_SHA256, V_LOW, URDOS_TLS11_VERSION_1_2);
    CHECK(urdos_tls11_start(&server, &sc));
    CHECK(urdos_tls11_start(&client, &cc));
    CHECK(shuttle(&client, &server));
    CHECK(client.state == URDOS_TLS11_OPEN && client.version == V_LOW && client.suite == URDOS_TLS11_PSK_SHA256);
    /* Configurations the layer refuses: a range upside down, a version it has not, a default fragment beyond its buffer. */
    cc = config(false, URDOS_SCWS_AGENT_SUITES, URDOS_TLS11_VERSION_1_2, V_LOW);
    CHECK(!urdos_tls11_start(&client, &cc));
    cc = config(false, URDOS_SCWS_AGENT_SUITES, V_LOW, 4u);
    CHECK(!urdos_tls11_start(&client, &cc));
    cc = config(false, URDOS_SCWS_AGENT_SUITES, V_LOW, URDOS_TLS11_VERSION_1_2);
    cc.fragment_default = URDOS_TLS11_FRAGMENT_MAX + 1u;
    CHECK(!urdos_tls11_start(&client, &cc));
}

/*
 * In the default build the SCWS's configurations (URDOS_SCWS_TLS_VERSION_MIN to 1.2, as core/src/scws_https.c
 * and core/src/scp81_tls_scws.c set them) take TLS 1.2 alone: a ClientHello of 1.0 or 1.1 to the server and a
 * ServerHello of 1.1 to the agent are refused with protocol_version (RFC 5246 Appendix E.1), and a
 * configuration that names TLS 1.0 does not start. With URDOS_SCWS_TLS_LEGACY the same hellos are agreed.
 */
static size_t hello(uint8_t *rec_out, uint8_t major, uint8_t minor, const uint16_t *suites, size_t count);

static void test_tls12_only(void)
{
    static const uint16_t PSK128[] = { URDOS_TLS11_PSK };
    urdos_tls11_config sc = config(true, URDOS_SCWS_SERVER_SUITES, URDOS_SCWS_TLS_VERSION_MIN, URDOS_TLS11_VERSION_1_2);
    urdos_tls11_config cc = config(false, URDOS_SCWS_AGENT_SUITES, URDOS_SCWS_TLS_VERSION_MIN, URDOS_TLS11_VERSION_1_2);
    urdos_tls11_config old = config(true, URDOS_SCWS_SERVER_SUITES, URDOS_TLS11_VERSION_1_1, URDOS_TLS11_VERSION_1_1);
    uint8_t rec[128];
    size_t n;
    uint8_t minor;

    for (minor = 1u; minor <= 2u; minor++) {
        CHECK(urdos_tls11_start(&server, &sc));
        n = hello(rec, 3u, minor, PSK128, 1u);
#if URDOS_SCWS_TLS_LEGACY
        CHECK(urdos_tls11_feed(&server, rec, n));
        CHECK_EQ_U(server.version, minor);
#else
        CHECK(!urdos_tls11_feed(&server, rec, n));
        CHECK_EQ_U(server.alert, URDOS_TLS11_ALERT_PROTOCOL_VERSION);
        CHECK_EQ_U(server.state, URDOS_TLS11_FAILED);
#endif
    }
    /* A server of TLS 1.1 alone (TS 102 484's) against the agent's configuration. */
    CHECK(urdos_tls11_start(&server, &old));
    CHECK(urdos_tls11_start(&client, &cc));
#if URDOS_SCWS_TLS_LEGACY
    CHECK(shuttle(&client, &server));
    CHECK_EQ_U(client.version, URDOS_TLS11_VERSION_1_1);
#else
    CHECK(!shuttle(&client, &server));
    CHECK_EQ_U(client.alert, URDOS_TLS11_ALERT_PROTOCOL_VERSION);
    CHECK_EQ_U(URDOS_SCWS_TLS_VERSION_MIN, URDOS_TLS11_VERSION_1_2);
    /* TLS 1.0 is not built: a configuration that names it does not start. */
    cc.version_min = 1u;
    CHECK(!urdos_tls11_start(&client, &cc));
#endif
    /* Both at the SCWS's versions: TLS 1.2. */
    cc.version_min = URDOS_SCWS_TLS_VERSION_MIN;
    CHECK(urdos_tls11_start(&server, &sc));
    CHECK(urdos_tls11_start(&client, &cc));
    CHECK(shuttle(&client, &server));
    CHECK_EQ_U(client.version, URDOS_TLS11_VERSION_1_2);
}

/* A ClientHello of this version offering these suites, as one record. */
static size_t hello(uint8_t *rec_out, uint8_t major, uint8_t minor, const uint16_t *suites, size_t count)
{
    size_t body = 2u + 32u + 1u + 2u + 2u * count + 2u;
    size_t at = 0u;
    size_t i;

    rec_out[at++] = 22u;
    rec_out[at++] = 3u;
    rec_out[at++] = 1u;
    rec_out[at++] = (uint8_t)((4u + body) >> 8);
    rec_out[at++] = (uint8_t)(4u + body);
    rec_out[at++] = 1u;
    rec_out[at++] = 0u;
    rec_out[at++] = (uint8_t)(body >> 8);
    rec_out[at++] = (uint8_t)body;
    rec_out[at++] = major;
    rec_out[at++] = minor;
    memset(&rec_out[at], 0x11, 32u);
    at += 32u;
    rec_out[at++] = 0u;
    rec_out[at++] = (uint8_t)((2u * count) >> 8);
    rec_out[at++] = (uint8_t)(2u * count);
    for (i = 0u; i < count; i++) {
        rec_out[at++] = (uint8_t)(suites[i] >> 8);
        rec_out[at++] = (uint8_t)suites[i];
    }
    rec_out[at++] = 1u;
    rec_out[at++] = 0u;
    return at;
}

static void test_hellos(void)
{
    static const uint8_t CERT[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };
    static const uint16_t RSA256[] = { URDOS_TLS11_RSA_SHA256 };
    static const uint16_t PSK128[] = { URDOS_TLS11_PSK };
    urdos_tls11_rsa rsa;
    urdos_tls11_config sc;
    uint8_t rec[128];
    uint8_t answer[256];
    size_t n;

    memset(&rsa, 0, sizeof(rsa));
    rsa.certificate = CERT;
    rsa.certificate_len = sizeof(CERT);
    /* TLS_RSA_WITH_AES_128_CBC_SHA256 is a TLS 1.2 suite: offered alone in a 1.1 ClientHello, no suite is agreed. */
    sc = config(true, URDOS_SCWS_SERVER_SUITES, V_LOW, URDOS_TLS11_VERSION_1_2);
    sc.rsa = &rsa;
    CHECK(urdos_tls11_start(&server, &sc));
    n = hello(rec, 3u, 2u, RSA256, 1u);
    CHECK(!urdos_tls11_feed(&server, rec, n));
    CHECK_EQ_U(server.alert, URDOS_TLS11_ALERT_HANDSHAKE_FAILURE);
    /* In a 1.2 ClientHello it is agreed: ServerHello {3, 3}, then the Certificate. */
    CHECK(urdos_tls11_start(&server, &sc));
    n = hello(rec, 3u, 3u, RSA256, 1u);
    CHECK(urdos_tls11_feed(&server, rec, n));
    CHECK_EQ_U(server.suite, URDOS_TLS11_RSA_SHA256);
    n = urdos_tls11_pull(&server, answer, sizeof(answer));
    CHECK(n > 11u && answer[1] == 3u && answer[2] == 3u && answer[5] == 2u && answer[9] == 3u && answer[10] == 3u);
    /* A ClientHello of a version above every one the server has (RFC 5246 E.1): answered in the server's highest, 1.2. */
    CHECK(urdos_tls11_start(&server, &sc));
    n = hello(rec, 3u, 4u, PSK128, 1u);
    CHECK(urdos_tls11_feed(&server, rec, n));
    n = urdos_tls11_pull(&server, answer, sizeof(answer));
    CHECK(n > 11u && answer[9] == 3u && answer[10] == 3u);
    CHECK(urdos_tls11_start(&server, &sc));
    n = hello(rec, 4u, 0u, PSK128, 1u);
    CHECK(urdos_tls11_feed(&server, rec, n));
    CHECK_EQ_U(server.version, URDOS_TLS11_VERSION_1_2);
    /* SSL 3.0 ({3, 0}) is below every version: protocol_version. */
    CHECK(urdos_tls11_start(&server, &sc));
    n = hello(rec, 3u, 0u, PSK128, 1u);
    CHECK(!urdos_tls11_feed(&server, rec, n));
    CHECK_EQ_U(server.alert, URDOS_TLS11_ALERT_PROTOCOL_VERSION);
    /* The TS 102 484 configuration (no version named) is TLS 1.1 alone: a 1.2 ClientHello is answered in 1.1. */
    sc.version_min = 0u;
    sc.version_max = 0u;
    sc.fragment_default = 0u;
    CHECK(urdos_tls11_start(&server, &sc));
    n = hello(rec, 3u, 3u, PSK128, 1u);
    CHECK(urdos_tls11_feed(&server, rec, n));
    CHECK_EQ_U(server.version, URDOS_TLS11_VERSION_1_1);
    CHECK_EQ_U(server.fragment, URDOS_TLS11_FRAGMENT_DEFAULT);
}

/* Resumption in the session's own version; another version makes a full handshake. */
static void test_resumption(void)
{
    urdos_tls11_config sc = config(true, URDOS_SCWS_SERVER_SUITES, V_LOW, URDOS_TLS11_VERSION_1_2);
    urdos_tls11_config cc = config(false, URDOS_SCWS_AGENT_SUITES, V_LOW, URDOS_TLS11_VERSION_1_2);
    unsigned version;

    for (version = V_LOW; version <= URDOS_TLS11_VERSION_1_2; version += (URDOS_TLS11_VERSION_1_2 - V_LOW)) {
        sc.version_max = (uint8_t)version;
        CHECK(urdos_tls11_start(&server, &sc));
        CHECK(urdos_tls11_start(&client, &cc));
        CHECK(shuttle(&client, &server));
        CHECK(urdos_tls11_close(&client));
        CHECK(shuttle(&client, &server));
        kept = server;
        CHECK(urdos_tls11_resume(&server, &kept, &sc));
        kept = client;
        CHECK(urdos_tls11_resume(&client, &kept, &cc));
        CHECK(shuttle(&client, &server));
        CHECK(server.resumed && client.resumed && client.state == URDOS_TLS11_OPEN && client.version == version);
    }
    /* A server that resumes the session made in 1.2 in TLS 1.0: illegal_parameter from the client. */
    saved = client;
    {
        static uint8_t rec[512];
        size_t body;
        size_t at = 0u;

        kept = client;
        CHECK(urdos_tls11_resume(&client, &kept, &cc));
        CHECK(urdos_tls11_pull(&client, rec, sizeof(rec)) > 0u);
        body = 2u + 32u + 1u + client.cached_id_len + 2u + 1u;
        rec[at++] = 22u;
        rec[at++] = 3u;
        rec[at++] = 1u;
        rec[at++] = 0u;
        rec[at++] = (uint8_t)(4u + body);
        rec[at++] = 2u;
        rec[at++] = 0u;
        rec[at++] = 0u;
        rec[at++] = (uint8_t)body;
        rec[at++] = 3u;
        rec[at++] = V_LOW;
        memset(&rec[at], 0x22, 32u);
        at += 32u;
        rec[at++] = client.cached_id_len;
        memcpy(&rec[at], client.cached_id, client.cached_id_len);
        at += client.cached_id_len;
        rec[at++] = 0x00u;
        rec[at++] = 0x8Cu;
        rec[at++] = 0u;
        CHECK(!urdos_tls11_feed(&client, rec, at));
        CHECK_EQ_U(client.alert, URDOS_TLS11_ALERT_ILLEGAL_PARAMETER);
    }
    client = saved;
    /* Made in TLS 1.2, offered to a server now at 1.0: no resumption, a full handshake in 1.0. */
    kept = server;
    sc.version_max = V_LOW;
    CHECK(urdos_tls11_resume(&server, &kept, &sc));
    kept = client;
    CHECK(urdos_tls11_resume(&client, &kept, &cc));
    CHECK(shuttle(&client, &server));
    CHECK(!server.resumed && !client.resumed && client.state == URDOS_TLS11_OPEN && client.version == V_LOW);
}

/* A record whose MAC does not hold: bad_record_mac, for the NULL cipher and for TLS 1.0's CBC. */
static void test_records(void)
{
    static const uint8_t DATA[] = { 'p', 'i', 'n', 'g' };
    uint8_t rec[256];
    unsigned version;
    unsigned s;

    for (s = 0u; s < 2u; s++) {
        uint8_t bit = (s == 0u) ? URDOS_TLS11_BIT_PSK_NULL : URDOS_TLS11_BIT_PSK;

        for (version = V_LOW; version <= URDOS_TLS11_VERSION_1_2; version++) {
            urdos_tls11_config sc = config(true, bit, (uint8_t)version, (uint8_t)version);
            urdos_tls11_config cc = config(false, bit, V_LOW, URDOS_TLS11_VERSION_1_2);
            size_t n;

            CHECK(urdos_tls11_start(&server, &sc));
            CHECK(urdos_tls11_start(&client, &cc));
            CHECK(shuttle(&client, &server));
            CHECK(urdos_tls11_send(&client, DATA, sizeof(DATA)));
            n = urdos_tls11_pull(&client, rec, sizeof(rec));
            /* The NULL cipher's record holds the content in clear, then 20 octets of HMAC-SHA-1. */
            if (s == 0u) {
                CHECK_EQ_U(n, 5u + sizeof(DATA) + 20u);
                CHECK(n > 9u && memcmp(&rec[5], DATA, sizeof(DATA)) == 0);
            } else {
                CHECK_EQ_U(n, 5u + ((version >= URDOS_TLS11_VERSION_1_1) ? 16u : 0u) + 32u);
            }
            CHECK(n > 6u);
            if (n > 6u) {
                rec[n - 1u] ^= 0x01u;
            }
            CHECK(!urdos_tls11_feed(&server, rec, n));
            CHECK_EQ_U(server.alert, URDOS_TLS11_ALERT_BAD_RECORD_MAC);
            /* A record shorter than its MAC (NULL), or than the IV, MAC and padding_length in blocks (CBC): bad_record_mac. */
            CHECK(urdos_tls11_start(&server, &sc));
            CHECK(urdos_tls11_start(&client, &cc));
            CHECK(shuttle(&client, &server));
            {
                uint8_t short_record[5u + 16u] = { 23u, 3u, (uint8_t)version, 0u, (uint8_t)((s == 0u) ? 5u : 16u) };

                memset(&short_record[5], 0, 16u);
                CHECK(!urdos_tls11_feed(&server, short_record, 5u + short_record[4]));
                CHECK_EQ_U(server.alert, URDOS_TLS11_ALERT_BAD_RECORD_MAC);
            }
        }
    }
}

/* ---- The server's buffer of the caller's (OMA SCWS V1.2.1 clause 12.1.3) ---- */

static uint8_t big_server[URDOS_TLS11_BUFFER_FOR(URDOS_TLS11_FRAGMENT_LARGE)];
static uint8_t big_client[URDOS_TLS11_BUFFER_FOR(URDOS_TLS11_FRAGMENT_LARGE)];

static void test_large_records(void)
{
    static uint8_t data[2048];
    static uint8_t got[4096];
    static uint8_t wire[8192];
    unsigned code;
    size_t i;

    for (i = 0u; i < sizeof(data); i++) {
        data[i] = (uint8_t)(i * 7u + 1u);
    }
    /*
     * RFC 6066 clause 4 as clause 12.1.3 wants it ("SHALL accept fragment length down to the minimum of 512 bytes"): each of
     * 2^9 to 2^12 asked for and echoed by a server with a buffer for 2^14; the client asks (a client of the card's own with
     * such a buffer too). Both take records of the length agreed; what each sends is at most 1024.
     */
    for (code = 1u; code <= 4u; code++) {
        urdos_tls11_config sc = config(true, URDOS_SCWS_SERVER_SUITES, V_LOW, URDOS_TLS11_VERSION_1_2);
        urdos_tls11_config cc = config(false, URDOS_SCWS_AGENT_SUITES, V_LOW, URDOS_TLS11_VERSION_1_2);

        sc.buffer = big_server;
        sc.buffer_len = sizeof(big_server);
        sc.fragment_default = URDOS_TLS11_FRAGMENT_LARGE;
        cc.buffer = big_client;
        cc.buffer_len = sizeof(big_client);
        cc.fragment_request = (uint8_t)code;
        CHECK(urdos_tls11_start(&server, &sc));
        CHECK(urdos_tls11_start(&client, &cc));
        CHECK(shuttle(&client, &server));
        CHECK_EQ_U(server.fragment_code, code);
        CHECK_EQ_U(server.fragment, 256u << code);
        CHECK_EQ_U(client.fragment, 256u << code);
    }
    /*
     * A server with the big buffer and no length agreed takes 2^14 but sends records of at most 1024 (`out` is made for
     * them): 1500 octets go as two records. And a client whose own buffer holds 1024 that asked for 2^11 refuses the echo
     * (illegal_parameter, RFC 6066 clause 4) rather than take records it cannot hold.
     */
    {
        urdos_tls11_config sc = config(true, URDOS_SCWS_SERVER_SUITES, V_LOW, URDOS_TLS11_VERSION_1_2);
        urdos_tls11_config cc = config(false, URDOS_SCWS_AGENT_SUITES, V_LOW, URDOS_TLS11_VERSION_1_2);
        size_t n;
        size_t first;

        sc.buffer = big_server;
        sc.buffer_len = sizeof(big_server);
        sc.fragment_default = URDOS_TLS11_FRAGMENT_LARGE;
        CHECK(urdos_tls11_start(&server, &sc));
        CHECK(urdos_tls11_start(&client, &cc));
        CHECK(shuttle(&client, &server));
        CHECK_EQ_U(server.fragment, URDOS_TLS11_FRAGMENT_LARGE);
        CHECK(urdos_tls11_send(&server, data, 1024u));
        CHECK(!urdos_tls11_send(&server, data, 1025u));
        n = urdos_tls11_pull(&server, wire, sizeof(wire));
        first = (n > 5u) ? 5u + (((size_t)wire[3] << 8) | wire[4]) : 0u;
        CHECK(first == n && first > 1024u && first < 1024u + 5u + 16u + 32u + 17u);
        cc.fragment_request = 3u;
        CHECK(urdos_tls11_start(&server, &sc));
        CHECK(urdos_tls11_start(&client, &cc));
        CHECK(!shuttle(&client, &server));
        CHECK_EQ_U(client.alert, URDOS_TLS11_ALERT_ILLEGAL_PARAMETER);
    }
    /* The session's own buffer echoes 2^9 and 2^10 only (TS 102 484's D14, unchanged): 2^11 is not echoed. */
    {
        urdos_tls11_config sc = config(true, URDOS_SCWS_SERVER_SUITES, V_LOW, URDOS_TLS11_VERSION_1_2);
        urdos_tls11_config cc = config(false, URDOS_SCWS_AGENT_SUITES, V_LOW, URDOS_TLS11_VERSION_1_2);

        cc.buffer = big_client;
        cc.buffer_len = sizeof(big_client);
        cc.fragment_request = 3u;
        CHECK(urdos_tls11_start(&server, &sc));
        CHECK(urdos_tls11_start(&client, &cc));
        CHECK(shuttle(&client, &server));
        CHECK_EQ_U(server.fragment_code, 0u);
        CHECK_EQ_U(server.fragment, URDOS_TLS11_FRAGMENT_MAX);
    }
    /*
     * An application record that does not fit `app` waits in the caller's buffer, decrypted: urdos_tls11_take stops at it,
     * urdos_tls11_receive reads it, the rest is taken after. Three records (1024, 1024, 512) to a server that reads nothing
     * between: the first goes to `app`, the second waits, the third is not taken until the second is read.
     */
    {
        urdos_tls11_config sc = config(true, URDOS_SCWS_SERVER_SUITES, URDOS_TLS11_VERSION_1_2, URDOS_TLS11_VERSION_1_2);
        urdos_tls11_config cc = config(false, URDOS_SCWS_AGENT_SUITES, V_LOW, URDOS_TLS11_VERSION_1_2);
        size_t n;
        size_t taken;
        size_t read = 0u;
        unsigned rounds;

        sc.buffer = big_server;
        sc.buffer_len = sizeof(big_server);
        sc.fragment_default = URDOS_TLS11_FRAGMENT_LARGE;
        CHECK(urdos_tls11_start(&server, &sc));
        CHECK(urdos_tls11_start(&client, &cc));
        CHECK(shuttle(&client, &server));
        CHECK(urdos_tls11_send(&client, data, 1024u));
        n = urdos_tls11_pull(&client, wire, sizeof(wire));
        CHECK(urdos_tls11_send(&client, &data[1024], 1024u));
        n += urdos_tls11_pull(&client, &wire[n], sizeof(wire) - n);
        CHECK(urdos_tls11_send(&client, data, 512u));
        n += urdos_tls11_pull(&client, &wire[n], sizeof(wire) - n);
        taken = urdos_tls11_take(&server, wire, n);
        CHECK(taken < n && server.held_len == 1024u && server.state == URDOS_TLS11_OPEN);
        for (rounds = 0u; rounds < 8u && read < 2560u; rounds++) {
            read += urdos_tls11_receive(&server, &got[read], 700u);
            if (taken < n) {
                taken += urdos_tls11_take(&server, &wire[taken], n - taken);
            }
        }
        CHECK_EQ_U(read, 2560u);
        CHECK_EQ_U(taken, n);
        CHECK(memcmp(got, data, 2048u) == 0 && memcmp(&got[2048], data, 512u) == 0);
        CHECK_EQ_U(server.held_len, 0u);
        /* A record over the buffer: record_overflow. */
        CHECK(urdos_tls11_start(&server, &sc));
        {
            uint8_t over[5] = { 22u, 3u, 3u, (uint8_t)((sizeof(big_server) - URDOS_TLS11_HANDSHAKE_LARGE) >> 8),
                                (uint8_t)(sizeof(big_server) - URDOS_TLS11_HANDSHAKE_LARGE) };

            CHECK(!urdos_tls11_feed(&server, over, sizeof(over)));
            CHECK_EQ_U(server.alert, URDOS_TLS11_ALERT_RECORD_OVERFLOW);
        }
    }
    /* Without a buffer of the caller's the same is fatal as it always was (unexpected_message): TS 102 484's layer. */
    {
        urdos_tls11_config sc = config(true, URDOS_SCWS_SERVER_SUITES, URDOS_TLS11_VERSION_1_2, URDOS_TLS11_VERSION_1_2);
        urdos_tls11_config cc = config(false, URDOS_SCWS_AGENT_SUITES, V_LOW, URDOS_TLS11_VERSION_1_2);
        size_t n;

        CHECK(urdos_tls11_start(&server, &sc));
        CHECK(urdos_tls11_start(&client, &cc));
        CHECK(shuttle(&client, &server));
        CHECK(urdos_tls11_send(&client, data, 1024u));
        n = urdos_tls11_pull(&client, wire, sizeof(wire));
        CHECK(urdos_tls11_send(&client, &data[1024], 1024u));
        n += urdos_tls11_pull(&client, &wire[n], sizeof(wire) - n);
        CHECK(!urdos_tls11_feed(&server, wire, n));
        CHECK_EQ_U(server.alert, URDOS_TLS11_ALERT_UNEXPECTED_MESSAGE);
    }
    /* A buffer of the wrong size, or a default fragment beyond what it holds, is refused. */
    {
        urdos_tls11_config sc = config(true, URDOS_SCWS_SERVER_SUITES, V_LOW, URDOS_TLS11_VERSION_1_2);

        sc.buffer = big_server;
        sc.buffer_len = (uint16_t)(URDOS_TLS11_BUFFER_FOR(URDOS_TLS11_FRAGMENT_DEFAULT) - 1u);
        CHECK(!urdos_tls11_start(&server, &sc));
        sc.buffer_len = (uint16_t)(URDOS_TLS11_BUFFER_FOR(URDOS_TLS11_FRAGMENT_LARGE) + 1u);
        CHECK(!urdos_tls11_start(&server, &sc));
        sc.buffer_len = (uint16_t)URDOS_TLS11_BUFFER_FOR(4096u);
        sc.fragment_default = 4097u;
        CHECK(!urdos_tls11_start(&server, &sc));
        sc.fragment_default = 4096u;
        CHECK(urdos_tls11_start(&server, &sc));
    }
    /* The session's end wipes the caller's buffer. */
    urdos_tls11_wipe(&server);
    for (i = 0u; i < sizeof(big_server) && big_server[i] == 0u; i++) {
    }
    CHECK_EQ_U(i, sizeof(big_server));
}

/* ---- the agent's TLS operations of the SCP81 session (core/src/scp81_tls_scws.c) ---- */

static bool card_random(void *context, uint8_t *dst, size_t len)
{
    return counting(context, dst, len);
}

static bool no_random(void *context, uint8_t *dst, size_t len)
{
    (void)context;
    (void)dst;
    (void)len;
    return false;
}

static urdos_tls tls;
static urdos_tls11 layer_session;
static uint8_t session_key[32];

/* The operations against the card's server until neither has anything to send; the last state of the operations. */
static urdos_tls_state run_ops(void)
{
    static uint8_t buf[4096];
    urdos_tls_state st = URDOS_TLS_WANT_STEP;
    unsigned round;

    for (round = 0u; round < 32u; round++) {
        size_t n;
        size_t m;

        st = urdos_scp81_tls_layer.step(&tls);
        n = (st == URDOS_TLS_WANT_OUTPUT) ? urdos_scp81_tls_layer.take_output(&tls, buf, sizeof(buf)) : 0u;
        if (n != 0u) {
            (void)urdos_tls11_feed(&server, buf, n);
        }
        m = urdos_tls11_pull(&server, buf, sizeof(buf));
        if (m != 0u) {
            CHECK_EQ_U(urdos_scp81_tls_layer.put_input(&tls, buf, m), m);
        }
        if (n == 0u && m == 0u) {
            return urdos_scp81_tls_layer.step(&tls);
        }
    }
    return st;
}

static void test_agent_ops(void)
{
    static uint8_t big[1500];
    static uint8_t got[1600];
    urdos_scp81_psk psk;
    urdos_tls_hooks hooks;
    /* The agent's lowest version: 1.0 with URDOS_SCWS_TLS_LEGACY, else 1.2. */
    urdos_tls11_config sc = config(true, URDOS_SCWS_SERVER_SUITES, URDOS_SCWS_TLS_VERSION_MIN, URDOS_SCWS_TLS_VERSION_MIN);
    uint8_t alert = 0u;
    uint16_t rule = 1u;
    size_t n;
    size_t i;

    for (i = 0u; i < sizeof(big); i++) {
        big[i] = (uint8_t)(i * 13u);
    }
    memset(&hooks, 0, sizeof(hooks));
    hooks.random = card_random;
    memset(&psk, 0, sizeof(psk));
    psk.identity = IDENTITY;
    psk.identity_len = sizeof(IDENTITY);
    memcpy(session_key, KEY, sizeof(KEY));
    psk.key = session_key;
    psk.key_len = sizeof(KEY);
    psk.versions = 0x04u;
    psk.max_fragment = 2u;
    psk.layer = &layer_session;
    /* A server of every version: TLS 1.2 and the agent's first suite (clause 12.1: "MAY implement ... on top of [TLS 1.2]"). */
    {
        urdos_tls11_config all = config(true, URDOS_SCWS_SERVER_SUITES, V_LOW, URDOS_TLS11_VERSION_1_2);

        CHECK(urdos_tls11_start(&server, &all));
        CHECK(urdos_scp81_tls_layer.begin(&tls, &psk, &hooks));
        /* The SCP81 session wipes its copy of the key once the begin returns (core/src/scp81.c begin_tls). */
        memset(session_key, 0, sizeof(session_key));
        CHECK_EQ_U(run_ops(), URDOS_TLS_OPEN);
        CHECK_EQ_U(layer_session.version, URDOS_TLS11_VERSION_1_2);
        CHECK_EQ_U(urdos_scp81_tls_layer.suite(&tls), URDOS_TLS11_PSK_SHA256);
        urdos_scp81_tls_layer.end(&tls);
    }
#if !URDOS_SCWS_TLS_LEGACY
    /* A server of TLS 1.1 alone: the agent refuses its ServerHello (protocol_version), TLS 1.2 only. */
    {
        urdos_tls11_config old = config(true, URDOS_SCWS_SERVER_SUITES, URDOS_TLS11_VERSION_1_1, URDOS_TLS11_VERSION_1_1);

        memcpy(session_key, KEY, sizeof(KEY));
        CHECK(urdos_tls11_start(&server, &old));
        CHECK(urdos_scp81_tls_layer.begin(&tls, &psk, &hooks));
        memset(session_key, 0, sizeof(session_key));
        CHECK_EQ_U(run_ops(), URDOS_TLS_FAILED);
        (void)urdos_scp81_tls_layer.why(&tls, &alert, NULL);
        CHECK_EQ_U(alert, URDOS_TLS11_ALERT_PROTOCOL_VERSION);
        urdos_scp81_tls_layer.end(&tls);
    }
#endif
    /* A server of the agent's lowest version alone (TLS 1.0 under the option: the agent's 1.2 ClientHello agrees it, SCWS-AC-019-M), with the 1024 fragment asked. */
    memcpy(session_key, KEY, sizeof(KEY));
    CHECK(urdos_tls11_start(&server, &sc));
    CHECK(urdos_scp81_tls_layer.begin(&tls, &psk, &hooks));
    memset(session_key, 0, sizeof(session_key));
    CHECK_EQ_U(run_ops(), URDOS_TLS_OPEN);
    CHECK_EQ_U(layer_session.version, URDOS_SCWS_TLS_VERSION_MIN);
    /* The server's first choice of the agent's offer, the SHA-256 one, in TLS 1.0 with that version's PRF (RFC 5487 3.1). */
    CHECK_EQ_U(urdos_scp81_tls_layer.suite(&tls), URDOS_TLS11_PSK_SHA256);
    CHECK_EQ_U(server.fragment, 1024u);
    /* 1500 octets go as two records, the first of the 1024 agreed; the server reads each, and answers. */
    n = urdos_scp81_tls_layer.write(&tls, big, sizeof(big));
    CHECK_EQ_U(n, sizeof(big));
    {
        static uint8_t records[4096];
        size_t all = urdos_scp81_tls_layer.take_output(&tls, records, sizeof(records));
        size_t first = (all > 5u) ? 5u + (((size_t)records[3] << 8) | records[4]) : 0u;
        size_t taken = 0u;

        /* TLS 1.0: 1024 octets, 32 of MAC (HMAC-SHA-256), padding to the block, no IV in the record: 1072; TLS 1.2 with its IV: 1088. */
        CHECK_EQ_U(first, 5u + (URDOS_SCWS_TLS_LEGACY ? 1072u : 1088u));
        CHECK(first < all && urdos_tls11_feed(&server, records, first));
        taken = urdos_tls11_receive(&server, got, sizeof(got));
        CHECK_EQ_U(taken, 1024u);
        CHECK(first < all && urdos_tls11_feed(&server, &records[first], all - first));
        taken += urdos_tls11_receive(&server, &got[taken], sizeof(got) - taken);
        CHECK_EQ_U(taken, sizeof(big));
        CHECK(memcmp(got, big, sizeof(big)) == 0);
    }
    CHECK(urdos_tls11_send(&server, big, 100u));
    CHECK_EQ_U(run_ops(), URDOS_TLS_OPEN);
    CHECK_EQ_U(urdos_scp81_tls_layer.read(&tls, got, sizeof(got)), 100u);
    /* close_notify both ways. */
    urdos_scp81_tls_layer.close(&tls);
    CHECK_EQ_U(run_ops(), URDOS_TLS_CLOSED);
    CHECK_EQ_U(server.state, URDOS_TLS11_CLOSED);
    urdos_scp81_tls_layer.end(&tls);
    CHECK_EQ_U(layer_session.state, 0u);
    /* Another PSK on the server: the server's Finished check fails, its fatal alert reaches the agent: ALERT. */
    psk.key = &KEY[1];
    psk.key_len = sizeof(KEY) - 1u;
    CHECK(urdos_tls11_start(&server, &sc));
    CHECK(urdos_scp81_tls_layer.begin(&tls, &psk, &hooks));
    CHECK_EQ_U(run_ops(), URDOS_TLS_FAILED);
    CHECK_EQ_U(urdos_scp81_tls_layer.why(&tls, &alert, &rule), URDOS_TLS_REASON_ALERT);
    CHECK(alert == URDOS_TLS11_ALERT_BAD_RECORD_MAC || alert == URDOS_TLS11_ALERT_DECRYPT_ERROR);
    CHECK_EQ_U(rule, 0u);
    CHECK_EQ_U(urdos_scp81_tls_layer.suite(&tls), 0u);
    urdos_scp81_tls_layer.end(&tls);
    /* A server of TLS 1.2 alone that takes no suite of the agent's: handshake_failure, ALERT. */
    psk.key = KEY;
    psk.key_len = sizeof(KEY);
    sc = config(true, URDOS_TLS11_BIT_RSA, URDOS_TLS11_VERSION_1_2, URDOS_TLS11_VERSION_1_2);
    CHECK(urdos_tls11_start(&server, &sc));
    CHECK(urdos_scp81_tls_layer.begin(&tls, &psk, &hooks));
    CHECK_EQ_U(run_ops(), URDOS_TLS_FAILED);
    CHECK_EQ_U(urdos_scp81_tls_layer.why(&tls, &alert, NULL), URDOS_TLS_REASON_ALERT);
    CHECK_EQ_U(alert, URDOS_TLS11_ALERT_HANDSHAKE_FAILURE);
    urdos_scp81_tls_layer.end(&tls);
    /* The server's ServerHello of SSL 3.0: the agent sends protocol_version, PROTOCOL. */
    {
        static const uint8_t SSL3[] = { 22, 3, 0, 0, 42, 2, 0, 0, 38, 3, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                                        19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 0, 0x00, 0x8C, 0 };
        uint8_t buf[512];

        CHECK(urdos_scp81_tls_layer.begin(&tls, &psk, &hooks));
        CHECK_EQ_U(urdos_scp81_tls_layer.step(&tls), URDOS_TLS_WANT_OUTPUT);
        CHECK(urdos_scp81_tls_layer.take_output(&tls, buf, sizeof(buf)) > 0u);
        CHECK_EQ_U(urdos_scp81_tls_layer.step(&tls), URDOS_TLS_WANT_INPUT);
        CHECK_EQ_U(urdos_scp81_tls_layer.put_input(&tls, SSL3, sizeof(SSL3)), sizeof(SSL3));
        CHECK_EQ_U(urdos_scp81_tls_layer.step(&tls), URDOS_TLS_FAILED);
        CHECK_EQ_U(urdos_scp81_tls_layer.why(&tls, &alert, NULL), URDOS_TLS_REASON_PROTOCOL);
        CHECK_EQ_U(alert, URDOS_TLS11_ALERT_PROTOCOL_VERSION);
        urdos_scp81_tls_layer.end(&tls);
    }
    /* No random octets for the ClientHello: RANDOM, nothing sent. */
    hooks.random = no_random;
    CHECK(urdos_scp81_tls_layer.begin(&tls, &psk, &hooks));
    CHECK_EQ_U(urdos_scp81_tls_layer.step(&tls), URDOS_TLS_FAILED);
    CHECK_EQ_U(urdos_scp81_tls_layer.why(&tls, NULL, NULL), URDOS_TLS_REASON_RANDOM);
    urdos_scp81_tls_layer.end(&tls);
    /* A begin without the layer's session, or without a key: CALLER at the first step. */
    hooks.random = card_random;
    psk.layer = NULL;
    CHECK(urdos_scp81_tls_layer.begin(&tls, &psk, &hooks));
    CHECK_EQ_U(urdos_scp81_tls_layer.step(&tls), URDOS_TLS_FAILED);
    CHECK_EQ_U(urdos_scp81_tls_layer.why(&tls, NULL, NULL), URDOS_TLS_REASON_CALLER);
    urdos_scp81_tls_layer.end(&tls);
    psk.layer = &layer_session;
    psk.key_len = 0u;
    CHECK(urdos_scp81_tls_layer.begin(&tls, &psk, &hooks));
    CHECK_EQ_U(urdos_scp81_tls_layer.step(&tls), URDOS_TLS_FAILED);
    CHECK_EQ_U(urdos_scp81_tls_layer.why(&tls, NULL, NULL), URDOS_TLS_REASON_CALLER);
    CHECK_EQ_U(urdos_scp81_tls_layer.write(&tls, big, 10u), 0u);
    urdos_scp81_tls_layer.end(&tls);
    /* The build's SCWS operations are these. */
    CHECK(urdos_scp81_tls_scws == &urdos_scp81_tls_layer);
}

void test_scws_tls(void)
{
    test_suite_tables();
    test_versions_and_suites();
    test_negotiation();
    test_hellos();
    test_tls12_only();
    test_resumption();
    test_records();
    test_large_records();
    test_agent_ops();
}
