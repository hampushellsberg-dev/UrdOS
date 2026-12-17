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
 * UrdOS tests (A404): session resumption of the IPAe's DTLS client (urdos_tls_offer, urdos_tls_keep, urdos_tls_resumed;
 * SGP.32 v1.3 clause 3.1.2.2, page 50: "IPA SHOULD implement both ... The Session Identifiers as defined in RFC 5246
 * [8], or The Session Tickets as defined in RFC 5077 [20]"), the calls the client refuses: no session, a stream session,
 * a PSK session (SCP82), a call after the first step, a kept form that is short, carries a mark the client does not set,
 * or does not read; urdos_tls_keep before the session is open, with no room. And the ClientHello: the SessionTicket
 * extension (35, RFC 5077 clause 3.2) only where urdos_tls_offer asked for it, empty, with an empty session ID when no
 * session is offered. The resumed handshake whole, against OpenSSL's s_server and tests/dtls_peer.py, and the kept forms
 * bent field by field are tests/test_dtls_live.py; through the IPAe, tests/test_ipae_coap_inject.py.
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/card.h"
#include "urdos/random.h"
#include "urdos/scp81.h"
#include "urdos/tls_client.h"
#include "urdos/tls_hooks.h"

void test_tls_resume(void);

static urdos_random generator;

static bool resume_random(void *context, uint8_t *octets, size_t len)
{
    (void)context;
    return urdos_random_bytes(&generator, octets, len);
}

static urdos_tls_check_answer resume_accept(void *context, const urdos_tls_peer *peer, const urdos_tls_der *chain, size_t count,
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
static const urdos_tls_hooks hooks = { resume_random, NULL, resume_accept, NULL };

static urdos_tls_peer peer_of(bool datagram)
{
    urdos_tls_peer p;

    memset(&p, 0, sizeof(p));
    p.host = "eim.example.test";
    p.host_len = 16u;
    p.trust = trust;
    p.trust_len = sizeof(trust);
    p.trust_kind = 2u;
    p.datagram = datagram;
    return p;
}

static urdos_tls_state settle(urdos_tls *tls)
{
    urdos_tls_state st;
    unsigned k = 0u;

    while ((st = urdos_tls_step(tls)) == URDOS_TLS_WANT_STEP && k++ < 1000u) {
    }
    return st;
}

static size_t take_all(urdos_tls *tls, uint8_t *octets, size_t cap)
{
    size_t n = 0u;
    size_t k;
    unsigned rounds = 0u;

    while (n < cap && rounds++ < 64u && (k = urdos_tls_take_output(tls, octets + n, cap - n > 100u ? 100u : cap - n)) != 0u) {
        n += k;
    }
    return n;
}

/*
 * The ClientHello's session ID length and its SessionTicket extension (-1: none; else its length), read from the first
 * record: DTLS (RFC 6347 clause 4.1, 13 octets of record header, 12 of handshake header) or TLS (5 and 4). False when the
 * octets are no whole ClientHello.
 */
static bool hello_ticket(const uint8_t *d, size_t n, bool datagram, size_t *session_id_len, long *ticket)
{
    size_t at = datagram ? 25u : 9u;
    size_t end;

    *ticket = -1;
    if (n < at + 35u || d[0] != 22u || d[datagram ? 13u : 5u] != 1u) {
        return false;
    }
    at += 34u;
    *session_id_len = d[at];
    at += 1u + d[at];
    if (datagram) {
        at += 1u + d[at];
    }
    if (at + 2u > n) {
        return false;
    }
    at += 2u + (((size_t)d[at] << 8) | d[at + 1u]);
    if (at + 1u > n) {
        return false;
    }
    at += 1u + d[at];
    if (at + 2u > n) {
        return false;
    }
    end = at + 2u + (((size_t)d[at] << 8) | d[at + 1u]);
    if (end > n) {
        return false;
    }
    for (at += 2u; at + 4u <= end;) {
        uint16_t type = (uint16_t)((d[at] << 8) | d[at + 1u]);
        size_t len = ((size_t)d[at + 2u] << 8) | d[at + 3u];

        if (type == 35u) {
            *ticket = (long)len;
        }
        at += 4u + len;
    }
    return at == end;
}

/* The first ClientHello of a session begun on `p`, offered `kept` when `offer`; what urdos_tls_offer answered in *took. */
static bool first_hello(const urdos_tls_peer *p, bool offer, const uint8_t *kept, size_t kept_len, bool *took, size_t *sid,
                        long *ticket)
{
    static urdos_tls tls;
    static uint8_t octets[2048];
    size_t n;
    bool ok;

    *took = false;
    if (!urdos_tls_begin_with(&tls, p, &hooks)) {
        return false;
    }
    if (offer) {
        *took = urdos_tls_offer(&tls, kept, kept_len);
    }
    ok = settle(&tls) == URDOS_TLS_WANT_OUTPUT;
    n = take_all(&tls, octets, sizeof(octets));
    ok = ok && hello_ticket(octets, n, p->datagram, sid, ticket);
    urdos_tls_end(&tls);
    return ok;
}

static void test_hello(void)
{
    static const uint8_t garbage[40] = { 0x00u, 0x03u, 0x06u, 0x08u };
    static const uint8_t marked[40] = { 0x02u, 0x03u, 0x06u, 0x08u };
    urdos_tls_peer dgram = peer_of(true);
    urdos_tls_peer stream = peer_of(false);
    size_t sid = 99u;
    long ticket = 0;
    bool took = true;

    /* Not asked: no SessionTicket extension (MBEDTLS_SSL_SESSION_TICKETS offers it by default), DTLS or TLS. */
    CHECK(first_hello(&dgram, false, NULL, 0u, &took, &sid, &ticket));
    CHECK(ticket == -1);
    CHECK_EQ_U(sid, 0u);
    CHECK(first_hello(&stream, false, NULL, 0u, &took, &sid, &ticket));
    CHECK(ticket == -1);
    /* Asked over DTLS with no session: the extension, empty (RFC 5077 clause 3.2), no session ID; false (none offered). */
    CHECK(first_hello(&dgram, true, NULL, 0u, &took, &sid, &ticket));
    CHECK(!took);
    CHECK(ticket == 0);
    CHECK_EQ_U(sid, 0u);
    /* Asked on a stream session (HTTPS): refused, the ClientHello as before. */
    CHECK(first_hello(&stream, true, NULL, 0u, &took, &sid, &ticket));
    CHECK(!took);
    CHECK(ticket == -1);
    /* Kept forms the client does not take: too short, a mark it does not set, octets that do not read as a session. */
    CHECK(first_hello(&dgram, true, garbage, 1u, &took, &sid, &ticket));
    CHECK(!took && ticket == 0 && sid == 0u);
    CHECK(first_hello(&dgram, true, marked, sizeof(marked), &took, &sid, &ticket));
    CHECK(!took && ticket == 0 && sid == 0u);
    CHECK(first_hello(&dgram, true, garbage, sizeof(garbage), &took, &sid, &ticket));
    CHECK(!took && ticket == 0 && sid == 0u);
}

static void test_calls(void)
{
    static urdos_tls tls;
    static const uint8_t key[16] = { 0x4Bu, 0x51u };
    static const uint8_t identity[4] = { 'k', '5', '1', '!' };
    urdos_tls_peer dgram = peer_of(true);
    urdos_tls_psk psk;
    uint8_t octets[URDOS_TLS_KEPT_MAX];
    urdos_tls_figures f;

    /* No session at all. */
    memset(&tls, 0, sizeof(tls));
    CHECK(!urdos_tls_offer(NULL, NULL, 0u));
    CHECK(!urdos_tls_offer(&tls, NULL, 0u));
    CHECK_EQ_U(urdos_tls_keep(NULL, 0u, octets, sizeof(octets)), 0u);
    CHECK_EQ_U(urdos_tls_keep(&tls, 0u, octets, sizeof(octets)), 0u);
    CHECK(!urdos_tls_resumed(NULL));
    CHECK(!urdos_tls_resumed(&tls));

    /* A DTLS session after its first step: too late for the ClientHello; before it is open nothing to keep. */
    CHECK(urdos_tls_begin_with(&tls, &dgram, &hooks));
    CHECK_EQ_U(urdos_tls_keep(&tls, URDOS_TLS_KEPT_MAX, octets, sizeof(octets)), 0u);
    CHECK_EQ_U(settle(&tls), URDOS_TLS_WANT_OUTPUT);
    CHECK(!urdos_tls_offer(&tls, NULL, 0u));
    CHECK_EQ_U(urdos_tls_keep(&tls, URDOS_TLS_KEPT_MAX, NULL, sizeof(octets)), 0u);
    CHECK_EQ_U(urdos_tls_keep(&tls, URDOS_TLS_KEPT_MAX, octets, 1u), 0u);
    CHECK_EQ_U(urdos_tls_keep(&tls, URDOS_TLS_KEPT_MAX, octets, sizeof(octets)), 0u);
    CHECK(!urdos_tls_resumed(&tls));
    urdos_tls_figures_of(&tls, &f);
    CHECK(!f.resumed);
    urdos_tls_end(&tls);

    /* SCP82's PSK sessions keep no session: refused before the ClientHello. */
    memset(&psk, 0, sizeof(psk));
    psk.identity = identity;
    psk.identity_len = sizeof(identity);
    psk.key = key;
    psk.key_len = sizeof(key);
    CHECK(urdos_tls_begin_psk(&tls, &dgram, &psk, &hooks));
    CHECK(!urdos_tls_offer(&tls, NULL, 0u));
    urdos_tls_end(&tls);
}

/*
 * The PSK sessions' ClientHellos as they were before MBEDTLS_SSL_SESSION_TICKETS: no SessionTicket extension, SCP82's
 * (urdos_tls_begin_psk, DTLS) and SCP81's (core/src/scp81_tls.c, TLS 1.2 with PSK, GP Amendment B clause 3.3.2).
 */
static void test_psk_hellos(void)
{
    static urdos_tls tls;
    static uint8_t octets[2048];
    static const uint8_t key[16] = { 0x4Bu, 0x51u };
    static const uint8_t identity[4] = { 'k', '5', '1', '!' };
    urdos_tls_peer dgram = peer_of(true);
    urdos_tls_psk psk;
    urdos_scp81_psk ras;
    size_t n;
    size_t sid = 99u;
    long ticket = 0;

    memset(&psk, 0, sizeof(psk));
    psk.identity = identity;
    psk.identity_len = sizeof(identity);
    psk.key = key;
    psk.key_len = sizeof(key);
    CHECK(urdos_tls_begin_psk(&tls, &dgram, &psk, &hooks));
    CHECK_EQ_U(settle(&tls), URDOS_TLS_WANT_OUTPUT);
    n = take_all(&tls, octets, sizeof(octets));
    CHECK(hello_ticket(octets, n, true, &sid, &ticket));
    CHECK(ticket == -1);
    urdos_tls_end(&tls);

    memset(&ras, 0, sizeof(ras));
    ras.identity = identity;
    ras.identity_len = sizeof(identity);
    ras.key = key;
    ras.key_len = sizeof(key);
    ras.versions = 0x04u; /* TLS 1.2 (the "i" of GP Amendment B clause 3.3.2 as core/src/scp81_tls.c reads it) */
    ticket = 0;
    CHECK(urdos_scp81_tls_psk.begin(&tls, &ras, &hooks));
    for (unsigned k = 0u; k < 1000u && urdos_scp81_tls_psk.step(&tls) == URDOS_TLS_WANT_STEP; k++) {
    }
    n = 0u;
    for (unsigned k = 0u; k < 64u && n < sizeof(octets); k++) {
        size_t got = urdos_scp81_tls_psk.take_output(&tls, octets + n, sizeof(octets) - n);

        if (got == 0u) {
            break;
        }
        n += got;
    }
    CHECK(hello_ticket(octets, n, false, &sid, &ticket));
    CHECK(ticket == -1);
    urdos_scp81_tls_psk.end(&tls);
}

static bool resume_wiped(void)
{
    const uint8_t *b = (const uint8_t *)&card.ipae_resume;
    size_t k;

    for (k = 0u; k < sizeof(card.ipae_resume); k++) {
        if (b[k] != 0u) {
            return false;
        }
    }
    return true;
}

/*
 * The session the IPAe keeps (card->ipae_resume, UX-48) holds a master secret: kept over a warm reset, wiped when the
 * power goes and when it comes (core/src/card.c urdos_card_power_off, urdos_card_power_on).
 */
static void test_power(void)
{
    fresh();
    memset(&card.ipae_resume, 0x5A, sizeof(card.ipae_resume));
    urdos_card_reset(&card);
    CHECK(card.ipae_resume.kept[0] == 0x5Au && card.ipae_resume.key[31] == 0x5Au);
    urdos_card_power_off(&card);
    CHECK(resume_wiped());
    memset(&card.ipae_resume, 0x5A, sizeof(card.ipae_resume));
    urdos_card_power_on(&card);
    CHECK(resume_wiped());
}

void test_tls_resume(void)
{
    static const uint8_t seed[URDOS_RANDOM_SEED_LEN] = { 0x51u, 0x4Bu };

    urdos_crypto_arena_init();
    CHECK(urdos_random_seed(&generator, seed, sizeof(seed)));
    test_hello();
    test_calls();
    test_psk_hellos();
    urdos_random_clear(&generator);
    test_power();
}
