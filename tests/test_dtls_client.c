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
 * UrdOS tests: DTLS 1.2 of the IPAe's TLS client (urdos_tls_peer.datagram; A45, A75), the client side
 * of a handshake fed by hand: the ClientHello held to RFC 6347 clauses 4.1, 4.2.1 and 4.2.2 and RFC
 * 9146 clause 3, the HelloVerifyRequest answered, the retransmission timer of clause 4.2.4.1 run to
 * its end, and the datagram calls with nothing, one octet, a cut header, an over-claiming length and
 * a datagram beyond the input buffer. The whole handshake against servers is tests/test_dtls_live.py.
 */
#include <string.h>

#include "check.h"
#include "urdos/random.h"
#include "urdos/tls_alert.h"
#include "urdos/tls_client.h"
#include "urdos/tls_hooks.h"

void test_dtls_client(void);

static urdos_random generator;

static bool dtls_random(void *context, uint8_t *out, size_t len)
{
    (void)context;
    return urdos_random_bytes(&generator, out, len);
}

static urdos_tls_check_answer dtls_accept(void *context, const urdos_tls_peer *peer, const urdos_tls_der *chain, size_t count,
                                          uint8_t *alert, uint16_t *rule)
{
    (void)context;
    (void)peer;
    (void)chain;
    (void)count;
    (void)alert;
    (void)rule;
    return URDOS_TLS_CHECK_ACCEPTED;
}

static const uint8_t trust[] = { 0x30, 0x03, 0x02, 0x01, 0x01 };
static const urdos_tls_hooks hooks = { dtls_random, NULL, dtls_accept, NULL };

static urdos_tls_peer dtls_peer_of(bool offer_tls13)
{
    urdos_tls_peer p;

    memset(&p, 0, sizeof(p));
    p.host = "eim.example.test";
    p.host_len = 16u;
    p.trust = trust;
    p.trust_len = sizeof(trust);
    p.trust_kind = 2u;
    p.datagram = true;
    p.offer_tls13 = offer_tls13;
    return p;
}

/* Steps until the session waits for something other than a step (the slices of the curve work, the library's states). */
static urdos_tls_state settle(urdos_tls *tls)
{
    urdos_tls_state st;
    unsigned k = 0u;

    while ((st = urdos_tls_step(tls)) == URDOS_TLS_WANT_STEP && k++ < 1000u) {
    }
    return st;
}

/* One datagram out, whole (urdos_tls_output_left 0 after the take). */
static size_t take_datagram(urdos_tls *tls, uint8_t *out, size_t cap)
{
    size_t n = 0u;
    size_t k;

    while ((k = urdos_tls_take_output(tls, out + n, cap - n > 100u ? 100u : cap - n)) != 0u) {
        n += k;
        if (urdos_tls_output_left(tls) == 0u) {
            break;
        }
    }
    return n;
}

static uint32_t get24(const uint8_t *p)
{
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}

/* What the ClientHello datagram says, read after RFC 6347 clauses 4.1 and 4.2.2 and the ClientHello of 4.2.1. */
typedef struct {
    bool whole;
    uint16_t epoch;
    uint64_t record_seq;
    uint16_t message_seq;
    uint8_t random[32];
    uint8_t cookie_len;
    uint8_t cookie[32];
    bool suite_c02b, suite_c02c, suite_13, scsv;
    bool cid_empty, supported_versions;
    uint16_t client_version;
} hello;

static hello read_hello(const uint8_t *d, size_t n)
{
    hello h;
    size_t at;
    size_t end;

    memset(&h, 0, sizeof(h));
    if (n < 13u + 12u || d[0] != 22u || d[1] != 0xFEu) {
        return h;
    }
    h.epoch = (uint16_t)((d[3] << 8) | d[4]);
    h.record_seq = ((uint64_t)d[5] << 40) | ((uint64_t)d[6] << 32) | ((uint64_t)d[7] << 24) | ((uint64_t)d[8] << 16) |
                   ((uint64_t)d[9] << 8) | d[10];
    if (((size_t)d[11] << 8 | d[12]) != n - 13u || d[13] != 1u || get24(&d[14]) != n - 25u || get24(&d[19]) != 0u ||
        get24(&d[22]) != n - 25u) {
        return h;
    }
    h.message_seq = (uint16_t)((d[17] << 8) | d[18]);
    at = 25u;
    h.client_version = (uint16_t)((d[at] << 8) | d[at + 1u]);
    memcpy(h.random, &d[at + 2u], 32u);
    at += 34u;
    at += 1u + d[at];
    h.cookie_len = d[at];
    if (h.cookie_len > 32u) {
        return h;
    }
    memcpy(h.cookie, &d[at + 1u], h.cookie_len);
    at += 1u + h.cookie_len;
    end = at + 2u + (((size_t)d[at] << 8) | d[at + 1u]);
    for (at += 2u; at + 2u <= end; at += 2u) {
        uint16_t s = (uint16_t)((d[at] << 8) | d[at + 1u]);

        h.suite_c02b = h.suite_c02b || s == 0xC02Bu;
        h.suite_c02c = h.suite_c02c || s == 0xC02Cu;
        h.suite_13 = h.suite_13 || (s >> 8) == 0x13u;
        h.scsv = h.scsv || s == 0x00FFu;
    }
    at = end;
    at += 1u + d[at];
    end = at + 2u + (((size_t)d[at] << 8) | d[at + 1u]);
    for (at += 2u; at + 4u <= end;) {
        uint16_t type = (uint16_t)((d[at] << 8) | d[at + 1u]);
        size_t len = ((size_t)d[at + 2u] << 8) | d[at + 3u];

        if (type == 54u && len == 1u && d[at + 4u] == 0u) {
            h.cid_empty = true;
        }
        h.supported_versions = h.supported_versions || type == 43u;
        at += 4u + len;
    }
    h.whole = at == end && end == n;
    return h;
}

/* A HelloVerifyRequest (RFC 6347 clause 4.2.1): version {254,255}, the cookie, in the ClientHello's record number. */
static size_t hello_verify(uint8_t *out, uint64_t record_seq, uint16_t message_seq, const uint8_t *cookie, uint8_t cookie_len)
{
    size_t body = 3u + cookie_len;
    size_t i;

    out[0] = 22u;
    out[1] = 0xFEu;
    out[2] = 0xFFu;
    out[3] = 0u;
    out[4] = 0u;
    for (i = 0u; i < 6u; i++) {
        out[5u + i] = (uint8_t)(record_seq >> (40u - 8u * i));
    }
    out[11] = 0u;
    out[12] = (uint8_t)(12u + body);
    out[13] = 3u;
    out[14] = 0u;
    out[15] = 0u;
    out[16] = (uint8_t)body;
    out[17] = (uint8_t)(message_seq >> 8);
    out[18] = (uint8_t)message_seq;
    out[19] = out[20] = out[21] = 0u;
    out[22] = 0u;
    out[23] = 0u;
    out[24] = (uint8_t)body;
    out[25] = 0xFEu;
    out[26] = 0xFFu;
    out[27] = cookie_len;
    memcpy(&out[28], cookie, cookie_len);
    return 28u + cookie_len;
}

static void put_datagram(urdos_tls *tls, const uint8_t *d, size_t n)
{
    size_t at = 0u;

    while (at < n) {
        size_t k = urdos_tls_put_input(tls, d + at, n - at > 50u ? 50u : n - at);

        CHECK(k != 0u);
        if (k == 0u) {
            return;
        }
        at += k;
    }
    urdos_tls_datagram_end(tls);
}

static void test_hello_and_timer(void)
{
    static urdos_tls tls;
    static uint8_t out[2048];
    static uint8_t in[6000];
    static const uint8_t cookie[16] = { 0xC0, 0x0C, 0x1E, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 };
    urdos_tls_peer p = dtls_peer_of(true);
    hello first;
    hello second;
    hello again;
    size_t n;
    unsigned sent;
    uint32_t expected;
    uint8_t alert;
    uint16_t rule;
    urdos_tls_figures f;

    CHECK(urdos_tls_begin_with(&tls, &p, &hooks));
    CHECK_EQ_U(urdos_tls_timer(&tls), 0u);
    CHECK_EQ_U(settle(&tls), URDOS_TLS_WANT_OUTPUT);
    n = take_datagram(&tls, out, sizeof(out));
    first = read_hello(out, n);
    CHECK(first.whole);
    CHECK_EQ_U(first.epoch, 0u);
    CHECK_EQ_U(first.record_seq, 0u);
    CHECK_EQ_U(first.message_seq, 0u);   /* clause 4.2.2: "The first message each side transmits ... message_seq = 0" */
    CHECK_EQ_U(first.client_version, 0xFEFDu);
    CHECK_EQ_U(first.cookie_len, 0u);     /* clause 4.2.1: "the Cookie field is left empty" */
    CHECK(first.suite_c02b && first.suite_c02c && first.scsv);
    CHECK(!first.suite_13 && !first.supported_versions); /* no DTLS 1.3 in the library: never offered */
    CHECK(first.cid_empty);               /* RFC 9146 clause 3: a zero-length CID of the client's own */

    /* Before the HelloVerifyRequest: nothing, one octet, a cut header, an over-claiming length, too long: dropped. */
    CHECK_EQ_U(settle(&tls), URDOS_TLS_WANT_INPUT);
    CHECK_EQ_U(urdos_tls_timer(&tls), URDOS_TLS_DTLS_TIMER_MIN_MS);
    CHECK(urdos_tls_waits_datagram(&tls));
    CHECK_EQ_U(urdos_tls_put_input(&tls, in, 0u), 0u);
    urdos_tls_datagram_end(&tls); /* nothing put: no datagram */
    CHECK_EQ_U(settle(&tls), URDOS_TLS_WANT_INPUT);
    in[0] = 22u;
    put_datagram(&tls, in, 1u);
    CHECK_EQ_U(settle(&tls), URDOS_TLS_WANT_INPUT);
    n = hello_verify(in, 0u, 0u, cookie, sizeof(cookie));
    put_datagram(&tls, in, 12u);
    CHECK_EQ_U(settle(&tls), URDOS_TLS_WANT_INPUT);
    in[12] = 200u; /* the length beyond the datagram */
    put_datagram(&tls, in, n);
    CHECK_EQ_U(settle(&tls), URDOS_TLS_WANT_INPUT);
    memset(in, 0x16, sizeof(in));
    CHECK_EQ_U(urdos_tls_put_input(&tls, in, sizeof(in)), sizeof(in)); /* all counted as taken */
    urdos_tls_datagram_end(&tls);
    CHECK_EQ_U(settle(&tls), URDOS_TLS_WANT_INPUT);
    urdos_tls_figures_of(&tls, &f);
    CHECK_EQ_U(f.datagrams_dropped, 1u);
    CHECK(f.datagram);
    CHECK_EQ_U(urdos_tls_output_left(&tls), 0u);
    CHECK_EQ_U(urdos_tls_why(&tls, &alert, &rule), URDOS_TLS_REASON_NONE);

    /* The HelloVerifyRequest: the ClientHello again, the cookie in it, everything else as before (clause 4.2.1 MUST). */
    n = hello_verify(in, 0u, 0u, cookie, sizeof(cookie));
    put_datagram(&tls, in, n);
    /* A second datagram while the first is unread: not taken. */
    CHECK_EQ_U(urdos_tls_put_input(&tls, in, 1u), 0u);
    CHECK_EQ_U(settle(&tls), URDOS_TLS_WANT_OUTPUT);
    n = take_datagram(&tls, out, sizeof(out));
    second = read_hello(out, n);
    CHECK(second.whole);
    CHECK_EQ_U(second.message_seq, 1u);
    CHECK_EQ_U(second.record_seq, 1u);
    CHECK_EQ_U(second.cookie_len, sizeof(cookie));
    CHECK(memcmp(second.cookie, cookie, sizeof(cookie)) == 0);
    CHECK(memcmp(second.random, first.random, 32u) == 0);

    /* Clause 4.2.4.1: 1 s, doubled at each expiry up to 60 s; the flight again each time, then the end. */
    sent = 1u;
    expected = URDOS_TLS_DTLS_TIMER_MIN_MS;
    for (;;) {
        urdos_tls_state st = settle(&tls);

        if (st == URDOS_TLS_FAILED) {
            break;
        }
        CHECK_EQ_U(st, URDOS_TLS_WANT_INPUT);
        CHECK_EQ_U(urdos_tls_timer(&tls), expected);
        urdos_tls_expire(&tls);
        CHECK_EQ_U(urdos_tls_timer(&tls), 0u);
        st = settle(&tls);
        if (st == URDOS_TLS_FAILED) {
            break;
        }
        CHECK_EQ_U(st, URDOS_TLS_WANT_OUTPUT);
        n = take_datagram(&tls, out, sizeof(out));
        again = read_hello(out, n);
        CHECK(again.whole);
        CHECK_EQ_U(again.message_seq, 1u);           /* "When a message is retransmitted, the same message_seq" */
        CHECK_EQ_U(again.record_seq, 1u + sent);     /* "the retransmission is a new record" */
        CHECK(memcmp(again.cookie, cookie, sizeof(cookie)) == 0);
        sent++;
        expected = expected * 2u > URDOS_TLS_DTLS_TIMER_MAX_MS ? URDOS_TLS_DTLS_TIMER_MAX_MS : expected * 2u;
        if (sent > 20u) {
            break;
        }
    }
    CHECK_EQ_U(sent, 7u); /* sent at 0, 1, 3, 7, 15, 31 and 63 s; given up at 123 s */
    CHECK_EQ_U(urdos_tls_why(&tls, &alert, &rule), URDOS_TLS_REASON_TIMEOUT);
    CHECK_EQ_U(alert, URDOS_TLS_ALERT_NONE);
    CHECK_EQ_U(urdos_tls_take_output(&tls, out, sizeof(out)), 0u);
    urdos_tls_end(&tls);
}

static void test_calls_outside(void)
{
    static urdos_tls tls;
    urdos_tls_peer p = dtls_peer_of(false);
    uint8_t one = 0u;

    /* No session, a stream session: the datagram calls do nothing. */
    CHECK_EQ_U(urdos_tls_timer(NULL), 0u);
    urdos_tls_expire(NULL);
    urdos_tls_datagram_end(NULL);
    CHECK(!urdos_tls_waits_datagram(NULL));
    CHECK_EQ_U(urdos_tls_output_left(NULL), 0u);
    p.datagram = false;
    CHECK(urdos_tls_begin_with(&tls, &p, &hooks));
    CHECK_EQ_U(settle(&tls), URDOS_TLS_WANT_OUTPUT);
    CHECK(urdos_tls_output_left(&tls) != 0u);
    urdos_tls_expire(&tls);
    CHECK_EQ_U(urdos_tls_timer(&tls), 0u);
    CHECK(!urdos_tls_waits_datagram(&tls));
    urdos_tls_end(&tls);

    /* A datagram session: input NULL is the caller's fault (as in the stream); expire with no timer does nothing. */
    p.datagram = true;
    CHECK(urdos_tls_begin_with(&tls, &p, &hooks));
    urdos_tls_expire(&tls);
    CHECK_EQ_U(settle(&tls), URDOS_TLS_WANT_OUTPUT);
    CHECK_EQ_U(urdos_tls_put_input(&tls, &one, 1u), 0u); /* the library does not read yet: nothing taken */
    (void)take_datagram(&tls, (uint8_t[512]){ 0 }, 512u);
    CHECK_EQ_U(settle(&tls), URDOS_TLS_WANT_INPUT);
    CHECK_EQ_U(urdos_tls_put_input(&tls, NULL, 1u), 0u);
    CHECK_EQ_U(urdos_tls_why(&tls, NULL, NULL), URDOS_TLS_REASON_CALLER);
    urdos_tls_end(&tls);
}

void test_dtls_client(void)
{
    static const uint8_t seed[URDOS_RANDOM_SEED_LEN] = { 0xD7 };

    urdos_crypto_arena_init();
    CHECK(urdos_random_seed(&generator, seed, sizeof(seed)));
    test_hello_and_timer();
    test_calls_outside();
    urdos_random_clear(&generator);
}
