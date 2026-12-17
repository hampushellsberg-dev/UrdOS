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
 * UrdOS tests: the device certificate's check against OMA-Security-CertProf-V1_1-20040615-C clause 5.4
 * (core/src/scws_cert.c), its rule table transcribed again from the page, each rule broken by one certificate
 * built here; and the SCWS's HTTPS channel (core/src/scws_https.c) through the card's APDUs: opened on port 4116
 * only with https on and a credential that holds, a ClientHello answered with the server's flight in SEND DATA,
 * the channel back to LISTEN when the client goes. tests/scws_tls_peer.py holds the TLS server to OpenSSL.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/cat.h"
#include "urdos/scws.h"
#include "urdos/toolkit.h"

void test_scws_https(void);

/* ---- a certificate built from its parts (DER, lengths of one or two octets) ---- */

static size_t put(uint8_t *at, uint8_t tag, const uint8_t *v, size_t len)
{
    size_t n = 0u;

    at[n++] = tag;
    if (len > 0xFFu) {
        at[n++] = 0x82u;
        at[n++] = (uint8_t)(len >> 8);
        at[n++] = (uint8_t)len;
    } else if (len > 0x7Fu) {
        at[n++] = 0x81u;
        at[n++] = (uint8_t)len;
    } else {
        at[n++] = (uint8_t)len;
    }
    memmove(&at[n], v, len);
    return n + len;
}

typedef struct {
    size_t serial_len;
    const uint8_t *sig;
    size_t sig_len;
    bool empty_issuer;
    bool empty_subject;
    const uint8_t *key_oid;
    size_t key_oid_len;
    int key_usage;      /* -1 none, else the first octet of the bits */
    bool eku;
    bool eku_server;
} cert_parts;

static const uint8_t SHA1_RSA[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05 };
static const uint8_t SHA256_RSA[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B };
static const uint8_t MD5_RSA[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x04 };
static const uint8_t RSA_KEY[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
static const uint8_t DSA_KEY[] = { 0x2A, 0x86, 0x48, 0xCE, 0x38, 0x04, 0x01 };
static const uint8_t SERVER_AUTH[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 };
static const uint8_t CLIENT_AUTH[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };

static size_t build(uint8_t *der_out, const cert_parts *c)
{
    uint8_t tbs[600];
    uint8_t tmp[300];
    uint8_t alg[40];
    size_t t = 0u;
    size_t n;
    size_t a;
    uint8_t serial[24];
    static const uint8_t NAME[] = { 0x31, 0x0E, 0x30, 0x0C, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x05, 's', 'c', 'w', 's', '1' };
    static const uint8_t VALIDITY[] = { 0x17, 0x0D, '2', '6', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
                                        0x17, 0x0D, '2', '7', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z' };
    /* The RSAPublicKey of p = 11, q = 13: n = 143 ('00 8F', positive), e = 65537. */
    static const uint8_t RSA_PUB[] = { 0x00, 0x30, 0x09, 0x02, 0x02, 0x00, 0x8F, 0x02, 0x03, 0x01, 0x00, 0x01 };

    a = put(alg, 0x06u, c->sig, c->sig_len);
    alg[a++] = 0x05u;
    alg[a++] = 0x00u;
    /* version [0] v3 */
    tbs[t++] = 0xA0u;
    tbs[t++] = 0x03u;
    tbs[t++] = 0x02u;
    tbs[t++] = 0x01u;
    tbs[t++] = 0x02u;
    memset(serial, 0x11, sizeof(serial));
    t += put(&tbs[t], 0x02u, serial, c->serial_len);
    t += put(&tbs[t], 0x30u, alg, a);
    t += put(&tbs[t], 0x30u, NAME, c->empty_issuer ? 0u : sizeof(NAME));
    t += put(&tbs[t], 0x30u, VALIDITY, sizeof(VALIDITY));
    t += put(&tbs[t], 0x30u, NAME, c->empty_subject ? 0u : sizeof(NAME));
    /* subjectPublicKeyInfo */
    n = put(tmp, 0x06u, c->key_oid, c->key_oid_len);
    tmp[n++] = 0x05u;
    tmp[n++] = 0x00u;
    {
        uint8_t spki[100];
        size_t s = put(spki, 0x30u, tmp, n);

        s += put(&spki[s], 0x03u, RSA_PUB, sizeof(RSA_PUB));
        t += put(&tbs[t], 0x30u, spki, s);
    }
    if (c->key_usage >= 0 || c->eku) {
        uint8_t exts[120];
        size_t e = 0u;

        if (c->key_usage >= 0) {
            uint8_t ext[30];
            size_t x = 0u;
            uint8_t bits[2] = { 0x05u, (uint8_t)c->key_usage };
            uint8_t bs[6];
            size_t b = put(bs, 0x03u, bits, 2u);
            static const uint8_t KU[] = { 0x55, 0x1D, 0x0F };

            x += put(&ext[x], 0x06u, KU, sizeof(KU));
            ext[x++] = 0x01u;
            ext[x++] = 0x01u;
            ext[x++] = 0xFFu;
            x += put(&ext[x], 0x04u, bs, b);
            e += put(&exts[e], 0x30u, ext, x);
        }
        if (c->eku) {
            uint8_t ext[40];
            uint8_t ids[20];
            uint8_t seq[24];
            size_t x = 0u;
            size_t i = put(ids, 0x06u, c->eku_server ? SERVER_AUTH : CLIENT_AUTH, sizeof(SERVER_AUTH));
            size_t q = put(seq, 0x30u, ids, i);
            static const uint8_t EKU[] = { 0x55, 0x1D, 0x25 };

            x += put(&ext[x], 0x06u, EKU, sizeof(EKU));
            x += put(&ext[x], 0x04u, seq, q);
            e += put(&exts[e], 0x30u, ext, x);
        }
        n = put(tmp, 0x30u, exts, e);
        t += put(&tbs[t], 0xA3u, tmp, n);
    }
    {
        uint8_t body[800];
        size_t b = put(body, 0x30u, tbs, t);
        static const uint8_t SIG[] = { 0x00, 0x01, 0x02, 0x03 };

        b += put(&body[b], 0x30u, alg, a);
        b += put(&body[b], 0x03u, SIG, sizeof(SIG));
        return put(der_out, 0x30u, body, b);
    }
}

static cert_parts good(void)
{
    cert_parts c;

    memset(&c, 0, sizeof(c));
    c.serial_len = 8u;
    c.sig = SHA1_RSA;
    c.sig_len = sizeof(SHA1_RSA);
    c.key_oid = RSA_KEY;
    c.key_oid_len = sizeof(RSA_KEY);
    c.key_usage = 0xA0; /* digitalSignature (0) and keyEncipherment (2) */
    c.eku = true;
    c.eku_server = true;
    return c;
}

/* The version of the test's ClientHello, TLS 1.0 only with URDOS_SCWS_TLS_LEGACY. */
#if URDOS_SCWS_TLS_LEGACY
#define HELLO_VERSION "0301"
#define HELLO_MINOR 0x01u
#else
#define HELLO_VERSION "0303"
#define HELLO_MINOR 0x03u
#endif

static void test_cert_rules(void)
{
    /* CertProf V1.1 clause 5.4 (pages 11-12) and 5.1, the rules as the table names them: rule, clause. */
    static const struct {
        unsigned verdict;
        const char *clause;
    } RULES[] = { { URDOS_SCWS_CERT_DER, "5.1" },          { URDOS_SCWS_CERT_SERIAL, "5.4.2" },   { URDOS_SCWS_CERT_SIGNATURE, "5.4.3" },
                  { URDOS_SCWS_CERT_ISSUER, "5.4.4" },     { URDOS_SCWS_CERT_SUBJECT, "5.4.5" },  { URDOS_SCWS_CERT_KEY, "5.4.6" },
                  { URDOS_SCWS_CERT_KEY_USAGE, "5.4.7" }, { URDOS_SCWS_CERT_EXT_KEY_USAGE, "5.4.7" } };
    static uint8_t der[1600];
    urdos_scws_cert_view view;
    cert_parts c;
    unsigned n = 0u;
    size_t len;
    static const uint8_t P = 11u;
    static const uint8_t Q = 13u;
    static const uint8_t R = 17u;

#define RULE_ROW(rule_, clause_, what_)                                                                                \
    CHECK(n < 8u && RULES[n].verdict == (unsigned)URDOS_SCWS_CERT_##rule_ && strcmp(RULES[n].clause, (clause_)) == 0); \
    n++;
    URDOS_SCWS_CERT_RULE_TABLE(RULE_ROW)
#undef RULE_ROW
    CHECK_EQ_U(n, 8u);
    /* A certificate of the profile: taken, its key read, and it is p * q of the card's key. */
    c = good();
    len = build(der, &c);
    CHECK_EQ_U(urdos_scws_cert_check(der, len, &view), URDOS_SCWS_CERT_OK);
    CHECK(view.rsa && view.modulus_len == 2u && view.exponent_len == 3u && view.key_usage && view.key_encipherment && view.server_auth);
    CHECK(!view.outside_profile);
    CHECK_EQ_U(urdos_scws_cert_matches(&view, &P, &Q, 1u), URDOS_SCWS_KEY_MATCH);
    CHECK_EQ_U(urdos_scws_cert_matches(&view, &P, &R, 1u), URDOS_SCWS_KEY_NO_MATCH);
    /* Each rule broken by one certificate. */
    c = good();
    c.serial_len = 21u;
    len = build(der, &c);
    CHECK_EQ_U(urdos_scws_cert_check(der, len, &view), URDOS_SCWS_CERT_SERIAL);
    c.serial_len = 20u;
    len = build(der, &c);
    CHECK_EQ_U(urdos_scws_cert_check(der, len, &view), URDOS_SCWS_CERT_OK);
    c = good();
    c.sig = MD5_RSA;
    len = build(der, &c);
    CHECK_EQ_U(urdos_scws_cert_check(der, len, &view), URDOS_SCWS_CERT_SIGNATURE);
    c.sig = SHA256_RSA;
    len = build(der, &c);
    CHECK_EQ_U(urdos_scws_cert_check(der, len, &view), URDOS_SCWS_CERT_OK);
    CHECK(view.outside_profile);
    c = good();
    c.empty_issuer = true;
    len = build(der, &c);
    CHECK_EQ_U(urdos_scws_cert_check(der, len, &view), URDOS_SCWS_CERT_ISSUER);
    c = good();
    c.empty_subject = true;
    len = build(der, &c);
    CHECK_EQ_U(urdos_scws_cert_check(der, len, &view), URDOS_SCWS_CERT_SUBJECT);
    c = good();
    c.key_oid = DSA_KEY;
    c.key_oid_len = sizeof(DSA_KEY);
    len = build(der, &c);
    CHECK_EQ_U(urdos_scws_cert_check(der, len, &view), URDOS_SCWS_CERT_KEY);
    c = good();
    c.key_usage = 0x80; /* digitalSignature alone */
    len = build(der, &c);
    CHECK_EQ_U(urdos_scws_cert_check(der, len, &view), URDOS_SCWS_CERT_KEY_USAGE);
    c.key_usage = -1;
    len = build(der, &c);
    CHECK_EQ_U(urdos_scws_cert_check(der, len, &view), URDOS_SCWS_CERT_OK);
    c = good();
    c.eku_server = false;
    len = build(der, &c);
    CHECK_EQ_U(urdos_scws_cert_check(der, len, &view), URDOS_SCWS_CERT_EXT_KEY_USAGE);
    c.eku = false;
    len = build(der, &c);
    CHECK_EQ_U(urdos_scws_cert_check(der, len, &view), URDOS_SCWS_CERT_OK);
    /* DER: nothing, one octet, cut at every length, a byte more, over URDOS_SCWS_CERT_MAX. */
    c = good();
    len = build(der, &c);
    CHECK_EQ_U(urdos_scws_cert_check(der, 0u, &view), URDOS_SCWS_CERT_DER);
    CHECK_EQ_U(urdos_scws_cert_check(NULL, 10u, &view), URDOS_SCWS_CERT_DER);
    {
        size_t cut;
        unsigned taken = 0u;

        for (cut = 1u; cut < len; cut++) {
            taken += (urdos_scws_cert_check(der, cut, &view) == URDOS_SCWS_CERT_OK) ? 1u : 0u;
        }
        CHECK_EQ_U(taken, 0u);
        der[len] = 0x00u;
        CHECK_EQ_U(urdos_scws_cert_check(der, len + 1u, &view), URDOS_SCWS_CERT_DER);
        CHECK_EQ_U(urdos_scws_cert_check(der, URDOS_SCWS_CERT_MAX + 1u, &view), URDOS_SCWS_CERT_DER);
    }
}

/* ---- the HTTPS channel through the APDUs ---- */

static const urdos_toolkit_application *const scws_apps[] = { &urdos_scws_application, NULL };
static bool give_credential;
static bool spoil_certificate;

static bool test_read(struct urdos_card *c, uint8_t slot, urdos_scws_credential *cred)
{
    cert_parts parts = good();

    (void)c;
    (void)slot;
    if (!give_credential) {
        return false;
    }
    if (spoil_certificate) {
        parts.serial_len = 21u;
    }
    cred->certificate_len = (uint16_t)build(cred->certificate, &parts);
    cred->p[0] = 11u;
    cred->q[0] = 13u;
    cred->pq[0] = 6u;
    cred->dp[0] = 1u;
    cred->dq[0] = 1u;
    cred->half = 1u;
    return true;
}

static const urdos_scws_credentials test_source = { test_read, NULL };

/* A source of PSK keys alone: the key of the identity "local1" (a test value). */
static const uint8_t LOCAL_PSK[16] = { 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F };
static unsigned psk_asked;

static bool test_psk(struct urdos_card *c, uint8_t slot, const uint8_t *identity, uint16_t identity_len, uint8_t *key, uint8_t *key_len)
{
    (void)c;
    (void)slot;
    psk_asked++;
    if (identity_len != 6u || memcmp(identity, "local1", 6u) != 0) {
        return false;
    }
    memcpy(key, LOCAL_PSK, sizeof(LOCAL_PSK));
    *key_len = (uint8_t)sizeof(LOCAL_PSK);
    return true;
}

static const urdos_scws_credentials psk_source_only = { test_read, test_psk };
static const urdos_scws_credentials psk_and_certificate = { test_read, test_psk };

static unsigned fetch(unsigned sw)
{
    char text[32];

    if ((sw & 0xFF00u) != 0x9100u) {
        return 0u;
    }
    snprintf(text, sizeof(text), "80 12 00 00 %02X", sw & 0xFFu);
    return run_hex(text);
}

static unsigned respond(const char *objects)
{
    static char text[1200];
    size_t n = 0u;
    const char *p;

    for (p = objects; *p != '\0'; p++) {
        n += (*p != ' ') ? 1u : 0u;
    }
    snprintf(text, sizeof(text), "80 14 00 00 %02X 8103%02X%02X%02X 02028281 %s", (unsigned)(n / 2u + 9u), card.proactive.number,
             card.proactive.type, card.proactive.qualifier, objects);
    return run_hex(text);
}

/* The admin's "set" of clause 14.1.6.1 with these parameters, by the issuer's agent. */
static void set_config(const char *params)
{
    urdos_scws s;
    urdos_scws_store store;
    static char post[256];
    static uint8_t answer[512];
    urdos_scws_request rq;
    int body = (int)strlen("cmd=set&") + (int)strlen(params);
    int h = snprintf(post, sizeof(post), "POST /SCWS/admin HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                                         "Content-Length: %d\r\n\r\ncmd=set&%s", body, params);

    test_work_begins();
    CHECK(urdos_scws_card(&card, &s, &store));
    CHECK_EQ_U(urdos_scws_read_request((const uint8_t *)post, (size_t)h, &rq), URDOS_SCWS_READ_OK);
    {
        urdos_scws_call call = { URDOS_SCWS_VIA_ADMIN, URDOS_SCWS_ISSUER, false, &rq, (const uint8_t *)&post[h - body], (size_t)body };
        urdos_scws_response rsp = { answer, sizeof(answer), 0u, false, false, 0u, 0u };

        CHECK_EQ_U(urdos_scws_serve(&s, &call, &rsp).status, 204u);
    }
    test_work_ends();
}

static void test_https_channel(void)
{
    const urdos_toolkit_application *const *saved = urdos_toolkit_applications;
    const urdos_scws_credentials *source = urdos_scws_credential_source;
    unsigned sw;
    unsigned i;

    /* https on, no credential: the HTTP channel only (its OPEN CHANNEL on 3516), the HTTPS channel never asked for. */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
    set_config("https=on");
    urdos_scws_credential_source = &test_source;
    give_credential = false;
    spoil_certificate = false;
    urdos_toolkit_applications = scws_apps;
    sw = run_hex(TEST_MAXIMAL_PROFILE);
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_SET_UP_EVENT_LIST);
    sw = respond("830100");
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
    sw = respond("830100 38024100 39020578");
    CHECK_EQ_U(card.scws_local->channel, 1u);
    CHECK_EQ_U(sw, 0x9000u);
    CHECK_EQ_U(card.scws_local->https.step, 0u);
    CHECK_EQ_U(card.scws_local->https.verdict, URDOS_SCWS_CERT_DER);
    /* A credential that holds and https off (the default configuration): no HTTPS channel, nothing read. */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
    give_credential = true;
    spoil_certificate = false;
    sw = run_hex(TEST_MAXIMAL_PROFILE);
    CHECK(fetch(sw) == 0x9000u);
    sw = respond("830100");
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
    sw = respond("830100 38024100 39020578");
    CHECK_EQ_U(sw, 0x9000u);
    CHECK_EQ_U(card.scws_local->https.step, 1u);
    CHECK_EQ_U(card.scws_local->https.channel, 0u);
    /* A certificate outside the profile: not opened, the verdict kept. */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
    set_config("https=on");
    give_credential = true;
    spoil_certificate = true;
    sw = run_hex(TEST_MAXIMAL_PROFILE);
    CHECK(fetch(sw) == 0x9000u);
    sw = respond("830100");
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
    sw = respond("830100 38024100 39020578");
    CHECK_EQ_U(sw, 0x9000u);
    CHECK_EQ_U(card.scws_local->https.verdict, URDOS_SCWS_CERT_SERIAL);
    /* A credential that holds: the HTTPS channel on 4116 ('10 14') after the HTTP one; the credential not kept. */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
    set_config("https=on");
    spoil_certificate = false;
    sw = run_hex(TEST_MAXIMAL_PROFILE);
    CHECK(fetch(sw) == 0x9000u);
    sw = respond("830100");
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
    sw = respond("830100 38024100 39020578");
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
    {
        const uint8_t *v = NULL;
        uint16_t vl = 0u;

        CHECK(card.proactive.len > 2u && urdos_cat_object(&card.proactive.command[2], (uint16_t)(card.proactive.len - 2u), 0x3Cu, &v, &vl) &&
              vl == 3u && v[0] == 0x03u && v[1] == 0x10u && v[2] == 0x14u);
    }
    CHECK_EQ_U(card.scws_local->https.credential.half, 0u);
    sw = respond("830100 38024200 39020578");
    CHECK_EQ_U(card.scws_local->https.channel, 2u);
    CHECK_EQ_U(card.scws_local->https.verdict, URDOS_SCWS_CERT_OK);
    /*
     * A ClientHello on channel 2: RECEIVE DATA, then the server's flight (ServerHello, Certificate, ServerHelloDone) in
     * SEND DATA of at most 200 octets each, the first a handshake record of the version the hello asked for.
     */
    {
        /*
         * A record of 45 octets: ClientHello of 41 (version {3, 1}, random, no session,
         * TLS_RSA_WITH_AES_128_CBC_SHA, null). {3, 3} in the default build, where the server takes TLS 1.2 alone.
         */
        static const char HELLO[] = "160301002D01000029" HELLO_VERSION "1111111111111111111111111111111111111111111111111111111111111111"
                                    "00" "0002002F" "0100";
        char objects[400];
        size_t sends = 0u;
        bool first_ok = false;

        sw = run_hex("80 C2 00 00 10 D6 0E 990109 82028281 38028200 3701 32");
        CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_RECEIVE_DATA);
        snprintf(objects, sizeof(objects), "830100 3632%s 370100", HELLO);
        sw = respond(objects);
        for (i = 0u; i < 12u && fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_SEND_DATA; i++) {
            const uint8_t *v = NULL;
            uint16_t vl = 0u;
            uint16_t at = (card.proactive.len > 1u && card.proactive.command[1] == 0x81u) ? 3u : 2u;

            if (sends == 0u && urdos_cat_object(&card.proactive.command[at], (uint16_t)(card.proactive.len - at), 0x36u, &v, &vl) && vl > 10u) {
                first_ok = v[0] == 0x16u && v[1] == 0x03u && v[2] == HELLO_MINOR && v[5] == 0x02u;
            }
            sends++;
            sw = respond("830100 3701FF");
        }
        CHECK(first_ok);
        CHECK(sends >= 1u);
        CHECK_EQ_U(card.scws_local->busy, 2u);
        CHECK(card.scws_local->https.tls_begun && card.scws_local->https.tls.suite == URDOS_TLS11_RSA);
        /* The client goes ("TCP in LISTEN state"): the connection's session and key wiped, the buffers free. */
        sw = run_hex("80 C2 00 00 0D D6 0B 99010A 82028281 38024200");
        CHECK(!card.scws_local->https.tls_begun);
        CHECK_EQ_U(card.scws_local->busy, 0u);
        CHECK_EQ_U(card.scws_local->https.credential.half, 0u);
    }
    urdos_scws_credential_source = source;
    urdos_toolkit_applications = saved;
    fresh();
}


/* ---- a whole connection through the APDUs, the layer's own client at the far end ---- */

static unsigned client_draws;

static bool client_random(void *context, uint8_t *o, size_t len)
{
    size_t i;

    (void)context;
    for (i = 0u; i < len; i++) {
        o[i] = (uint8_t)(0x5Au ^ (uint8_t)(client_draws++ * 7u));
    }
    return true;
}

typedef struct {
    urdos_tls11 tls;
    uint8_t to_card[4096];
    size_t to_card_len;
    uint8_t got[4096];
    size_t got_len;
    bool closed;     /* the card's CLOSE CHANNEL (back to LISTEN) came */
    unsigned sends;
    bool refuse_close; /* the CLOSE CHANNEL answered "Bearer Independent Protocol error" */
    unsigned opens;    /* OPEN CHANNELs the card sent again */
} far_end;

static far_end fe;
static bool next_refuse_close;

/* The far end's octets into the terminal's buffer, and a Data available for channel 2 when it was empty. */
static unsigned far_end_writes(void)
{
    size_t n = urdos_tls11_pull(&fe.tls, &fe.to_card[fe.to_card_len], sizeof(fe.to_card) - fe.to_card_len);
    char text[80];

    if (n == 0u) {
        return 0x9000u;
    }
    fe.to_card_len += n;
    snprintf(text, sizeof(text), "80 C2 00 00 10 D6 0E 990109 82028281 38028200 3701 %02X",
             (fe.to_card_len > 255u) ? 0xFFu : (unsigned)fe.to_card_len);
    return run_hex(text);
}

/* The RECEIVE DATA answers given, for the longer Channel data length of every second one. */
static unsigned receive_answers;
/*
 * A151: a RECEIVE DATA answer that leaves octets in the buffer (its Channel data length not zero, in either
 * form) is followed by the card's next RECEIVE DATA (TS 102 223 v18.3 clause 6.4.28); the times it was not.
 */
static unsigned receive_dropped;
/* Those of the longer form that left octets: the case the check is for, held to have come. */
static unsigned receive_longer_left;

/* The terminal's answers to the card's commands on channel 2 until it asks nothing; the far end reads what comes. */
static unsigned terminal_answers(unsigned sw)
{
    unsigned guard;
    bool owed = false;

    for (guard = 0u; guard < 200u && fetch(sw) == 0x9000u; guard++) {
        const uint8_t *v = NULL;
        uint16_t vl = 0u;
        uint16_t at = (card.proactive.len > 1u && card.proactive.command[1] == 0x81u) ? 3u : 2u;
        const uint8_t *objs = &card.proactive.command[at];
        uint16_t objs_len = (uint16_t)(card.proactive.len - at);

        if (owed && card.proactive.type != URDOS_CAT_RECEIVE_DATA) {
            receive_dropped++;
        }
        owed = false;
        if (card.proactive.type == URDOS_CAT_RECEIVE_DATA && urdos_cat_object(objs, objs_len, 0x37u, &v, &vl) && vl == 1u) {
            size_t n = (v[0] < fe.to_card_len) ? v[0] : fe.to_card_len;
            size_t left;

            /*
             * A151: an answer of the longer form gives at most 8 octets, so that octets stay
             * in the buffer and its Channel data length is what tells the card to ask again.
             */
            if ((receive_answers + 1u) % 2u == 0u && n > 8u) {
                n = 8u;
            }
            left = fe.to_card_len - n;
            char objects[600];
            size_t o = (size_t)snprintf(objects, sizeof(objects), "830100 36%s%02X", (n > 0x7Fu) ? "81" : "", (unsigned)n);
            size_t i;

            for (i = 0u; i < n && o + 3u < sizeof(objects); i++) {
                o += (size_t)snprintf(&objects[o], sizeof(objects) - o, "%02X", fe.to_card[i]);
            }
            /*
             * A151: every second answer gives the Channel data length one octet longer than clause
             * 8.54 defines; the card reads it to its one octet (TS 102 223 v18.3 clause 6.10.8).
             */
            receive_answers++;
            snprintf(&objects[o], sizeof(objects) - o, (receive_answers % 2u == 0u) ? " 3702%02X00" : " 3701%02X",
                     (left > 255u) ? 0xFFu : (unsigned)left);
            memmove(fe.to_card, &fe.to_card[n], left);
            fe.to_card_len = left;
            owed = left != 0u;
            if (owed && receive_answers % 2u == 0u) {
                receive_longer_left++;
            }
            sw = respond(objects);
        } else if (card.proactive.type == URDOS_CAT_SEND_DATA && urdos_cat_object(objs, objs_len, 0x36u, &v, &vl)) {
            fe.sends++;
            if (!fe.closed && fe.tls.state != URDOS_TLS11_FAILED) {
                (void)urdos_tls11_feed(&fe.tls, v, vl);
                fe.got_len += urdos_tls11_receive(&fe.tls, &fe.got[fe.got_len], sizeof(fe.got) - fe.got_len);
            }
            sw = respond("830100 3701FF");
        } else if (card.proactive.type == URDOS_CAT_CLOSE_CHANNEL) {
            fe.closed = true;
            sw = respond(fe.refuse_close ? "83023A00" : "830100");
        } else if (card.proactive.type == URDOS_CAT_OPEN_CHANNEL) {
            fe.opens++;
            sw = respond("830100 38024200 39020578");
        } else {
            sw = respond("830100");
        }
        if (sw == 0x9000u && !fe.closed) {
            sw = far_end_writes();
        }
    }
    if (owed) {
        receive_dropped++;
    }
    return sw;
}

/* One connection: the client's handshake and a GET through channel 2; the page's octets that came back, or 0. */
static size_t one_connection(const urdos_tls11_session *resume, urdos_tls11_session *made, uint8_t version, bool go_after_handshake)
{
    urdos_tls11_config cc;
    unsigned sw;
    unsigned round;
    static const char GET[] = "GET /index.html HTTP/1.1\r\nHost: x\r\n\r\n";
    bool asked = false;

    memset(&cc, 0, sizeof(cc));
    cc.server = false;
    cc.suites = (uint8_t)(URDOS_TLS11_BIT_PSK | URDOS_TLS11_BIT_PSK_SHA256);
    cc.version_min = version;
    cc.version_max = version;
    cc.random = client_random;
    cc.identity = (const uint8_t *)"local1";
    cc.identity_len = 6u;
    cc.key = LOCAL_PSK;
    cc.key_len = (uint8_t)sizeof(LOCAL_PSK);
    memset(&fe, 0, sizeof(fe));
    fe.refuse_close = next_refuse_close;
    CHECK(urdos_tls11_resume_session(&fe.tls, resume, &cc));
    sw = far_end_writes();
    for (round = 0u; round < 40u && !fe.closed; round++) {
        sw = terminal_answers(sw);
        if (!asked && fe.tls.state == URDOS_TLS11_OPEN && go_after_handshake) {
            /* The client goes with no close_notify of either end: "TCP in LISTEN state". */
            sw = run_hex("80 C2 00 00 0D D6 0B 99010A 82028281 38024200");
            CHECK(urdos_tls11_session_get(&fe.tls, made));
            urdos_tls11_wipe(&fe.tls);
            return 0u;
        }
        if (!asked && fe.tls.state == URDOS_TLS11_OPEN) {
            CHECK(urdos_tls11_send(&fe.tls, (const uint8_t *)GET, sizeof(GET) - 1u));
            asked = true;
        }
        if (sw == 0x9000u && !fe.closed) {
            sw = far_end_writes();
            if (sw == 0x9000u && fe.to_card_len == 0u && round > 2u) {
                /* Nothing more from either end. */
                break;
            }
        }
    }
    CHECK(fe.closed);
    CHECK(urdos_tls11_session_get(&fe.tls, made));
    urdos_tls11_wipe(&fe.tls);
    return fe.got_len;
}

static void put_page(const char *path, size_t len)
{
    urdos_scws s;
    urdos_scws_store store;
    static char put[2600];
    static uint8_t answer[256];
    urdos_scws_request rq;
    int h = snprintf(put, sizeof(put), "PUT %s HTTP/1.1\r\nHost: x\r\nContent-Type: text/html\r\nContent-Length: %u\r\n\r\n", path,
                     (unsigned)len);

    memset(&put[h], 'q', len);
    test_work_begins();
    CHECK(urdos_scws_card(&card, &s, &store));
    CHECK_EQ_U(urdos_scws_read_request((const uint8_t *)put, (size_t)h + len, &rq), URDOS_SCWS_READ_OK);
    {
        urdos_scws_call call = { URDOS_SCWS_VIA_ADMIN, URDOS_SCWS_ISSUER, false, &rq, (const uint8_t *)&put[h], len };
        urdos_scws_response rsp = { answer, sizeof(answer), 0u, false, false, 0u, 0u };

        CHECK_EQ_U(urdos_scws_serve(&s, &call, &rsp).status, 201u);
    }
    test_work_ends();
}

/*
 * The PSK suites alone (no certificate, D21) open the HTTPS channel; a client of the layer's own completes the handshake
 * through RECEIVE DATA and SEND DATA, its GET is answered with the page (its body streamed from the store in records of
 * 256 octets), close_notify, the channel back to LISTEN; the next connection resumes the session (clause
 * 12.1.4), in TLS 1.2 and in TLS 1.0, and a session is not resumed in another profile's slot or after https went off.
 */
static void test_https_psk_and_resume(void)
{
    const urdos_toolkit_application *const *saved = urdos_toolkit_applications;
    const urdos_scws_credentials *source = urdos_scws_credential_source;
    static const uint8_t versions[2] = { URDOS_TLS11_VERSION_1_2, URDOS_TLS11_VERSION_1_0 };
    unsigned v;

    /* TLS 1.0 only in a build with URDOS_SCWS_TLS_LEGACY. */
    for (v = 0u; v < (URDOS_SCWS_TLS_LEGACY ? 2u : 1u); v++) {
        urdos_tls11_session first;
        urdos_tls11_session second;
        unsigned sw;
        size_t got;

        fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
        set_config("https=on");
        put_page("/index.html", 600u);
        urdos_scws_credential_source = &psk_source_only;
        give_credential = false;
        spoil_certificate = false;
        psk_asked = 0u;
        urdos_toolkit_applications = scws_apps;
        sw = run_hex(TEST_MAXIMAL_PROFILE);
        CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_SET_UP_EVENT_LIST);
        sw = respond("830100");
        CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
        sw = respond("830100 38024100 39020578");
        /* No certificate (verdict DER), and the HTTPS channel opens all the same. */
        CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
        sw = respond("830100 38024200 39020578");
        CHECK_EQ_U(card.scws_local->https.channel, 2u);
        CHECK_EQ_U(card.scws_local->https.verdict, URDOS_SCWS_CERT_DER);
        got = one_connection(NULL, &first, versions[v], false);
        CHECK(got > 600u && fe.got[9] == '2' && fe.got[10] == '0' && fe.got[11] == '0');
        CHECK(fe.got[got - 1u] == 'q' && fe.got[got - 600u] == 'q' && fe.got[got - 601u] == '\n');
        CHECK(psk_asked >= 1u);
        CHECK(fe.sends > 2u);
        CHECK_EQ_U(card.scws_local->busy, 0u);
        CHECK_EQ_U(card.scws_local->https.step, 3u); /* H_LISTEN */
        CHECK(card.scws_local->https.resume.id_len == 32u);
        CHECK_EQ_U(card.scws_local->https.requests, 1u);
        /* The second connection resumes the first's session. */
        got = one_connection(&first, &second, versions[v], false);
        CHECK(got > 600u);
        CHECK_EQ_U(card.scws_local->https.resumed, 1u);
        CHECK(second.id_len == first.id_len && memcmp(second.id, first.id, first.id_len) == 0);
        CHECK(memcmp(second.master, first.master, sizeof(first.master)) == 0);
        /* A session kept for another slot is not offered: a full handshake. */
        card.scws_local->https.resume_slot = (uint8_t)(card.scws_local->https.resume_slot + 1u);
        got = one_connection(&first, &second, versions[v], false);
        CHECK(got > 600u);
        CHECK_EQ_U(card.scws_local->https.resumed, 1u);
        CHECK(memcmp(second.id, first.id, first.id_len) != 0);
        /*
         * A certificate now beside the PSK (p = 11, q = 13, held to the profile): the session kept was made with none, so it
         * is not offered; the PSK suites still chosen (the client offers no other).
         */
        urdos_scws_credential_source = &psk_and_certificate;
        give_credential = true;
        got = one_connection(&second, &first, versions[v], false);
        CHECK(got > 600u);
        CHECK_EQ_U(card.scws_local->https.resumed, 1u);
        CHECK(memcmp(second.id, first.id, first.id_len) != 0);
        CHECK_EQ_U(card.scws_local->https.verdict, URDOS_SCWS_CERT_OK);
        urdos_scws_credential_source = &psk_source_only;
        give_credential = false;
        /*
         * A client that goes after its handshake, no close_notify sent by either end: in TLS 1.0 the session is not kept (RFC
         * 2246 clause 7.2.1), in 1.2 it is (RFC 4346 clause 7.2.1).
         */
        (void)one_connection(NULL, &first, versions[v], true);
        CHECK_EQ_U(card.scws_local->busy, 0u);
        CHECK_EQ_U(card.scws_local->https.resume.id_len, (versions[v] == URDOS_TLS11_VERSION_1_0) ? 0u : 32u);
        /* The CLOSE CHANNEL back to LISTEN refused: the channel given up and opened again, the server listening. */
        next_refuse_close = true;
        got = one_connection(NULL, &first, versions[v], false);
        next_refuse_close = false;
        CHECK(got > 600u);
        CHECK_EQ_U(fe.opens, 1u);
        CHECK_EQ_U(card.scws_local->https.channel, 2u);
        CHECK_EQ_U(card.scws_local->https.step, 3u);
        /* A client of an identity the source does not know. */
        {
            urdos_tls11_config cc;

            memset(&cc, 0, sizeof(cc));
            cc.suites = (uint8_t)URDOS_TLS11_BIT_PSK;
            cc.version_min = versions[v];
            cc.version_max = versions[v];
            cc.random = client_random;
            cc.identity = (const uint8_t *)"local9";
            cc.identity_len = 6u;
            cc.key = LOCAL_PSK;
            cc.key_len = (uint8_t)sizeof(LOCAL_PSK);
            memset(&fe, 0, sizeof(fe));
            CHECK(urdos_tls11_start(&fe.tls, &cc));
            sw = far_end_writes();
            sw = terminal_answers(sw);
            /* An unknown identity: the card's fatal alert, its session forgotten (RFC 5246 clause 7.2.2), back to LISTEN. */
            CHECK(fe.closed);
            CHECK_EQ_U(card.scws_local->https.resume.id_len, 0u);
            CHECK_EQ_U(card.scws_local->busy, 0u);
            urdos_tls11_wipe(&fe.tls);
        }
    }
    urdos_scws_credential_source = source;
    urdos_toolkit_applications = saved;
    fresh();
}

void test_scws_https(void)
{
    test_cert_rules();
    receive_dropped = 0u;
    receive_longer_left = 0u;
    test_https_channel();
    test_https_psk_and_resume();
    CHECK(receive_longer_left != 0u);
    CHECK_EQ_U(receive_dropped, 0u);
    printf("scws https: after a RECEIVE DATA that left octets the card asks again (%u with the longer Channel data length), %u times not\n",
           receive_longer_left, receive_dropped);
}
