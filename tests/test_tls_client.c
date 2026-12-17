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
 * UrdOS tests: the IPAe's TLS client (core/src/tls_client.c).
 *
 * The flights are the scripted server's of tools/vectors/tls_flights.py, recorded live through urdos-tls-probe; that
 * server is held to OpenSSL's s_client and Python's ssl, and the client to OpenSSL's s_server and Python's ssl, by the
 * same script ("live", the meson test "tls live"). Here each flight is played again: the client has to send what it sent
 * live, octet for octet, whatever the cuts of the server's octets, and end as it ended. What every flight ended in is
 * also held to this file's own reading of the RFCs, row by row. The cut at every offset of the whole session is
 * tests/tls_cuts.c (the meson test "tls cuts"); here a sample of it.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "check.h"
#include "tls_replay.h"
#include "urdos/random.h"
#include "urdos/tls_alert.h"
#include "urdos/tls_client.h"
#include "urdos/tls_hooks.h"

void test_tls_client(void);

#define OPEN_ URDOS_TLS_OPEN
#define CLOSED_ URDOS_TLS_CLOSED
#define FAILED_ URDOS_TLS_FAILED

static const tls_schedule WHOLE = { (size_t)-1, 0u, 0u, 0u, true, false, 0u, false };

static const tls_flight *flight(const char *name)
{
    const tls_flight *f = tls_flight_named(name);

    if (f == NULL) {
        URDOS_TEST_FAIL("FAILED %s:%d: no flight %s\n", __FILE__, __LINE__, name);
    }
    urdos_test_checks++;
    return f;
}

/* A flight played; it has to end as recorded and the client has to send what it sent live. */
static void played(const tls_flight *f, const tls_schedule *schedule, tls_outcome *o)
{
    bool ended = tls_replay(f, schedule, o);

    CHECK(ended);
    if (o->mismatch != (size_t)-1 || o->sent != f->client_len || (int)o->state != f->state || (int)o->reason != f->reason ||
        (int)o->alert != f->alert || (int)o->app != f->app || (int)o->fragment_agreed != f->fragment_agreed) {
        URDOS_TEST_FAIL("FAILED %s:%d: flight %s (cut %zu, pieces %zu, draw %u, out %zu): sent %zu of %zu, first difference %zu, "
                        "state %d reason %d alert %u app %zu; recorded %d %d %d %d\n",
                        __FILE__, __LINE__, f->name, schedule->cut, schedule->piece_max, (unsigned)schedule->draw, schedule->out_cap,
                        o->sent, f->client_len, o->mismatch, (int)o->state, (int)o->reason, o->alert, o->app, f->state, f->reason,
                        f->alert, f->app);
    }
    urdos_test_checks++;
}

/*
 * What each flight has to end in, read from the clauses: the state, the reason, and the alert (sent, or received for
 * reason ALERT; URDOS_TLS_ALERT_PROTECTED where the library sent it under the record protection). Transcribed here a
 * second time, apart from what the probe printed.
 */
static const struct {
    const char *name;
    int state;
    int reason;
    int alert;
} EXPECTED[] = {
    /* The two suites of SGP.32 v1.3 clause 2.6.3.2 on both curves; the server's close answered (RFC 5246 clause 7.2.1). */
    { "p256_128", CLOSED_, URDOS_TLS_REASON_NONE, URDOS_TLS_AD_CLOSE_NOTIFY },
    { "p256_256_chain", CLOSED_, URDOS_TLS_REASON_NONE, URDOS_TLS_AD_CLOSE_NOTIFY },
    { "bp256_128", CLOSED_, URDOS_TLS_REASON_NONE, URDOS_TLS_AD_CLOSE_NOTIFY },
    { "bp256_256", CLOSED_, URDOS_TLS_REASON_NONE, URDOS_TLS_AD_CLOSE_NOTIFY },
    /* A server that takes neither the fragment length nor the extended master secret, its records fitting. */
    { "legacy_server", CLOSED_, URDOS_TLS_REASON_NONE, URDOS_TLS_AD_CLOSE_NOTIFY },
    /* One that took the length and sends a longer record: record_overflow (RFC 6066 clause 4), the server's fault. */
    { "mfl_ignored", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_RECORD_OVERFLOW },
    /* ... and one whose record does not fit: record_overflow (RFC 6066 clause 4), the buffer is too small. */
    { "overflow", FAILED_, URDOS_TLS_REASON_RESOURCES, URDOS_TLS_AD_RECORD_OVERFLOW },
    /* Handshake messages in records of 61 octets (RFC 5246 clause 6.2.1: fragmented across records). */
    { "fragmented", CLOSED_, URDOS_TLS_REASON_NONE, URDOS_TLS_AD_CLOSE_NOTIFY },
    { "client_close", CLOSED_, URDOS_TLS_REASON_NONE, URDOS_TLS_AD_CLOSE_NOTIFY },
    /* A HelloRequest after the handshake: no_renegotiation, a warning, and the session goes on (clause 7.2.2). */
    { "hello_request", CLOSED_, URDOS_TLS_REASON_NONE, URDOS_TLS_AD_CLOSE_NOTIFY },
    /* A CertificateRequest: an empty Certificate (clause 7.4.6), server authentication only (SGP.32 v1.3 clause 3.1.2.1). */
    { "cert_request", CLOSED_, URDOS_TLS_REASON_NONE, URDOS_TLS_AD_CLOSE_NOTIFY },
    { "alert_after_finished", FAILED_, URDOS_TLS_REASON_ALERT, URDOS_TLS_AD_INTERNAL_ERROR },
    { "bad_finished_mac", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_ALERT_PROTECTED },
    { "bad_verify_data", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_ALERT_PROTECTED },
    { "close_in_handshake", FAILED_, URDOS_TLS_REASON_ALERT, URDOS_TLS_AD_CLOSE_NOTIFY },
    /* SGP.32 v1.3 clause 2.6.3: TLS 1.2; 1.3 is not offered. */
    { "hello_version_tls11", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_PROTOCOL_VERSION },
    { "hello_version_tls13", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_PROTOCOL_VERSION },
    /* A suite the library does not have: it answers internal_error. */
    { "suite_not_offered", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_INTERNAL_ERROR },
    { "compression", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_ILLEGAL_PARAMETER },
    /* RFC 5246 clause 7.4.1.4: an extension that was not offered. */
    { "extension_not_offered", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_UNSUPPORTED_EXTENSION },
    /* RFC 6066 clause 4: an answer that differs from the length asked for. */
    { "mfl_differs", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_ILLEGAL_PARAMETER },
    { "hello_truncated", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_DECODE_ERROR },
    { "ske_bad_signature", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_DECRYPT_ERROR },
    { "ske_group_not_offered", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_ILLEGAL_PARAMETER },
    { "no_certificate", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_UNEXPECTED_MESSAGE },
    { "done_too_early", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_UNEXPECTED_MESSAGE },
    { "certificate_garbage", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_DECODE_ERROR },
    { "certificate_empty", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_DECODE_ERROR },
    /* RFC 5246 clause 6: "an unexpected record type ... MUST send an unexpected_message alert". */
    { "record_type_unknown", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_UNEXPECTED_MESSAGE },
    { "record_version_bad", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_DECODE_ERROR },
    { "record_too_long", FAILED_, URDOS_TLS_REASON_RESOURCES, URDOS_TLS_AD_RECORD_OVERFLOW },
    /* RFC 5746 clause 3.4: without the extension secure renegotiation is off; the client never renegotiates. */
    { "no_renegotiation_info", CLOSED_, URDOS_TLS_REASON_NONE, URDOS_TLS_AD_CLOSE_NOTIFY },
    /* ... and with a renegotiated_connection that is not empty: "abort the handshake (by sending a fatal handshake_failure". */
    { "renegotiation_info_not_empty", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_HANDSHAKE_FAILURE },
    /* SGP.22 v2.7 clause 2.6.6: the server "SHALL select" sha256/ecdsa; a ServerKeyExchange signed with sha384 is refused. */
    { "ske_sha384", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_ILLEGAL_PARAMETER },
    /* The card's policy: a CA, a key, the eIM's certificate; no path to the CA; another certificate pinned. */
    { "policy_ca_p256", CLOSED_, URDOS_TLS_REASON_NONE, URDOS_TLS_AD_CLOSE_NOTIFY },
    { "policy_ca_bp256_256", CLOSED_, URDOS_TLS_REASON_NONE, URDOS_TLS_AD_CLOSE_NOTIFY },
    { "policy_key_p256", CLOSED_, URDOS_TLS_REASON_NONE, URDOS_TLS_AD_CLOSE_NOTIFY },
    { "policy_cert_bp256", CLOSED_, URDOS_TLS_REASON_NONE, URDOS_TLS_AD_CLOSE_NOTIFY },
    { "policy_ca_leaf_only", FAILED_, URDOS_TLS_REASON_POLICY, URDOS_TLS_AD_UNKNOWN_CA },
    { "policy_cert_other", FAILED_, URDOS_TLS_REASON_POLICY, URDOS_TLS_AD_BAD_CERTIFICATE },
    /* A critical extension nobody processes: the library's reader refuses it before the policy sees it (bad_certificate). */
    { "critical_unknown", FAILED_, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_BAD_CERTIFICATE },
    { "refused_42", FAILED_, URDOS_TLS_REASON_POLICY, URDOS_TLS_AD_BAD_CERTIFICATE },
    { "refused_43", FAILED_, URDOS_TLS_REASON_POLICY, URDOS_TLS_AD_UNSUPPORTED_CERTIFICATE },
    { "refused_45", FAILED_, URDOS_TLS_REASON_POLICY, URDOS_TLS_AD_CERTIFICATE_EXPIRED },
    { "refused_48", FAILED_, URDOS_TLS_REASON_POLICY, URDOS_TLS_AD_UNKNOWN_CA },
    { "refused_80", FAILED_, URDOS_TLS_REASON_POLICY, URDOS_TLS_AD_INTERNAL_ERROR },
    { "seed_2", CLOSED_, URDOS_TLS_REASON_NONE, URDOS_TLS_AD_CLOSE_NOTIFY },
};

/*
 * What the scripted server read as the client's first alert, deciphered where it was protected (the column of the .inc
 * that comes from the server, not from the client): the alerts urdos_tls_why calls URDOS_TLS_ALERT_PROTECTED, and the
 * warnings of a session that goes on.
 */
static const struct {
    const char *name;
    int level;
    int description;
} SERVER_READ[] = {
    { "bad_finished_mac", 2, URDOS_TLS_AD_BAD_RECORD_MAC },
    { "bad_verify_data", 2, URDOS_TLS_AD_DECRYPT_ERROR },
    { "hello_request", 1, URDOS_TLS_AD_NO_RENEGOTIATION },
    { "close_in_handshake", 1, URDOS_TLS_AD_CLOSE_NOTIFY },
    { "mfl_ignored", 2, URDOS_TLS_AD_RECORD_OVERFLOW },
    { "overflow", 2, URDOS_TLS_AD_RECORD_OVERFLOW },
    { "alert_after_finished", -1, -1 },
};

/* RFC 5246 clause 7.2 and RFC 6066 clause 9, the AlertDescription values, transcribed a second time; and one that is no row. */
/* RFC 5246 clause 7.2, RFC 6066 clause 9, and RFC 8446 clause 6's five more. */
static const unsigned DESCRIPTIONS[] = { 0, 10, 20, 21, 22, 30, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 60, 70, 71, 80,
                                         86, 90, 100, 109, 110, 111, 112, 113, 114, 115, 116, 120 };
#define DESCRIPTION_ROWS (sizeof(DESCRIPTIONS) / sizeof(DESCRIPTIONS[0]))

static void test_every_flight_as_recorded(void)
{
    size_t i;
    tls_outcome o;

    for (i = 0u; i < tls_flight_count(); i++) {
        played(tls_flight_at(i), &WHOLE, &o);
    }
    printf("tls client: %zu flights of the scripted server played again, each octet for octet\n", tls_flight_count());
}

static void test_every_flight_as_read(void)
{
    size_t i;
    char name[32];

    for (i = 0u; i < sizeof(EXPECTED) / sizeof(EXPECTED[0]); i++) {
        const tls_flight *f = flight(EXPECTED[i].name);

        if (f == NULL) {
            continue;
        }
        CHECK_EQ_U(f->state, EXPECTED[i].state);
        CHECK_EQ_U(f->reason, EXPECTED[i].reason);
        CHECK_EQ_U(f->alert, EXPECTED[i].alert);
        /* An alert the client sent in the clear, or a clean close: the server read that one first. */
        if (EXPECTED[i].reason != URDOS_TLS_REASON_ALERT && EXPECTED[i].alert != (int)URDOS_TLS_ALERT_PROTECTED &&
            strcmp(EXPECTED[i].name, "hello_request") != 0) {
            CHECK_EQ_U(f->server_alert, EXPECTED[i].alert);
            CHECK_EQ_U(f->server_level, EXPECTED[i].state == CLOSED_ ? 1 : 2);
        }
    }
    for (i = 0u; i < sizeof(SERVER_READ) / sizeof(SERVER_READ[0]); i++) {
        const tls_flight *f = flight(SERVER_READ[i].name);

        if (f != NULL) {
            CHECK_EQ_U(f->server_level, SERVER_READ[i].level);
            CHECK_EQ_U(f->server_alert, SERVER_READ[i].description);
        }
    }
    /* The maximum fragment length: taken by every server that answers it, as the client saw and the server sent. */
    {
        static const char *const taken[] = { "p256_128", "bp256_256", "fragmented", "policy_ca_bp256_256", "hello_request" };
        static const char *const not_taken[] = { "legacy_server", "overflow" };

        for (i = 0u; i < sizeof(taken) / sizeof(taken[0]); i++) {
            const tls_flight *f = flight(taken[i]);

            CHECK(f != NULL && f->fragment_agreed == 1);
        }
        for (i = 0u; i < sizeof(not_taken) / sizeof(not_taken[0]); i++) {
            const tls_flight *f = flight(not_taken[i]);

            CHECK(f != NULL && f->fragment_agreed == 0);
        }
    }
    /* Received, each description fatal: the session ends with it (clause 7.2.2), and the client sends nothing back. */
    for (i = 0u; i <= DESCRIPTION_ROWS; i++) {
        unsigned d = i < DESCRIPTION_ROWS ? DESCRIPTIONS[i] : 200u;
        const tls_flight *f;

        snprintf(name, sizeof(name), "fatal_%u", d);
        f = flight(name);
        if (f == NULL) {
            continue;
        }
        CHECK_EQ_U(f->state, FAILED_);
        CHECK_EQ_U(f->reason, URDOS_TLS_REASON_ALERT);
        CHECK_EQ_U(f->alert, d);
        /* The ClientHello alone: no alert answers an alert. */
        CHECK(f->client_len > 0u && f->client[0] == 22u && f->client_len == 5u + (((size_t)f->client[3] << 8) | f->client[4]));
    }
    /*
     * Received, each description as a warning before the ServerHello: passed over and the session goes on (clause 7.2.2),
     * but no_renegotiation, which the library hands to the ServerHello's reader as a message there: unexpected_message.
     */
    for (i = 1u; i <= DESCRIPTION_ROWS; i++) {
        unsigned d = i < DESCRIPTION_ROWS ? DESCRIPTIONS[i] : 200u;
        const tls_flight *f;

        snprintf(name, sizeof(name), "warning_%u", d);
        f = flight(name);
        if (f == NULL) {
            continue;
        }
        if (d == URDOS_TLS_AD_NO_RENEGOTIATION) {
            CHECK_EQ_U(f->state, FAILED_);
            CHECK_EQ_U(f->reason, URDOS_TLS_REASON_PROTOCOL);
            CHECK_EQ_U(f->alert, URDOS_TLS_AD_UNEXPECTED_MESSAGE);
        } else {
            CHECK_EQ_U(f->state, CLOSED_);
            CHECK_EQ_U(f->reason, URDOS_TLS_REASON_NONE);
        }
    }
}

/* The cuts of the server's octets: a sample of every offset (all of them: tests/tls_cuts.c), pieces of random sizes, one octet at a time. */
static void test_cuts(void)
{
    static const char *const names[] = { "p256_128", "bp256_256", "fragmented", "policy_ca_bp256_256", "hello_request", "overflow" };
    static const size_t pieces[] = { 1u, 2u, 5u, 17u, 64u, 300u, 4100u };
    size_t n;
    size_t at;
    unsigned played_count = 0u;
    tls_outcome o;

    for (n = 0u; n < sizeof(names) / sizeof(names[0]); n++) {
        const tls_flight *f = flight(names[n]);
        tls_schedule s = WHOLE;

        if (f == NULL) {
            continue;
        }
        for (at = 0u; at <= f->server_len; at += (at < 40u || f->server_len - at < 40u) ? 1u : 97u) {
            s.cut = at;
            played(f, &s, &o);
            played_count++;
        }
        for (at = 0u; at < sizeof(pieces) / sizeof(pieces[0]); at++) {
            s.cut = 0u;
            s.piece_max = pieces[at];
            s.draw = (uint32_t)(at * 7919u + n);
            s.out_cap = at % 3u == 0u ? 1u : 0u;
            played(f, &s, &o);
            played_count++;
        }
    }
    printf("tls client: %u sessions with the server's octets cut otherwise, the stack overwritten between steps\n", played_count);
}

/* The card's own curve work between two steps of a session in the middle of its own; the session as recorded beside it. */
static void test_interleaved(void)
{
    static const char *const names[] = { "p256_128", "bp256_256", "policy_ca_bp256_256" };
    size_t n;
    tls_outcome o;

    for (n = 0u; n < sizeof(names) / sizeof(names[0]); n++) {
        const tls_flight *f = flight(names[n]);
        tls_schedule s = WHOLE;

        if (f == NULL) {
            continue;
        }
        s.interleave = true;
        played(f, &s, &o);
        CHECK(o.interleave_ok);
        CHECK(o.paused > 0u);
    }
}

/* A failure's alert comes out whole, one octet at a time (urdos_tls_take_output with a room of one). */
static void test_alert_one_octet_at_a_time(void)
{
    static const char *const names[] = { "compression", "refused_48", "record_too_long", "bad_finished_mac", "overflow",
                                         "extension_not_offered", "policy_ca_leaf_only" };
    size_t n;
    tls_outcome o;

    for (n = 0u; n < sizeof(names) / sizeof(names[0]); n++) {
        const tls_flight *f = flight(names[n]);
        tls_schedule s = WHOLE;

        if (f == NULL) {
            continue;
        }
        s.out_cap = 1u;
        played(f, &s, &o);
        /* The last record the client sent is an alert, whole. */
        CHECK(f->client_len >= 7u);
    }
}

/* ---- the table of urdos/tls_alert.h against the transcription, and every row that is sent provoked ---- */
static void test_alert_table(void)
{
    static const struct {
        unsigned description;
        const char *flight;
    } provoked[] = {
        { 0u, "p256_128" }, { 10u, "no_certificate" }, { 20u, "bad_finished_mac" }, { 22u, "overflow" },
        { 40u, "renegotiation_info_not_empty" }, { 42u, "policy_cert_other" }, { 43u, "refused_43" }, { 45u, "refused_45" }, { 47u, "compression" },
        { 48u, "policy_ca_leaf_only" }, { 50u, "hello_truncated" }, { 51u, "ske_bad_signature" }, { 70u, "hello_version_tls11" },
        { 80u, "refused_80" }, { 100u, "hello_request" }, { 110u, "extension_not_offered" },
    };
    unsigned v;
    size_t i;
    unsigned rows = 0u;
    unsigned never = 0u;

    for (v = 0u; v < 256u; v++) {
        bool listed = false;

        for (i = 0u; i < DESCRIPTION_ROWS; i++) {
            listed = listed || DESCRIPTIONS[i] == v;
        }
        CHECK_EQ_U(urdos_tls_alert_known((uint8_t)v), listed);
        if (listed) {
            rows++;
            never += urdos_tls_alert_sender((uint8_t)v) == URDOS_TLS_SENT_NEVER;
        } else {
            CHECK_EQ_U(urdos_tls_alert_sender((uint8_t)v), URDOS_TLS_SENT_NEVER);
        }
    }
    CHECK_EQ_U(rows, 34u);
    CHECK(URDOS_TLS_ALERT_NONE > 120u && URDOS_TLS_ALERT_PROTECTED > 120u && URDOS_TLS_ALERT_NONE != URDOS_TLS_ALERT_PROTECTED);
    /*
     * Each row the client sends is sent by a flight, as the scripted server read it (deciphered where it was protected):
     * the server's own reading, not the client's word.
     */
    for (i = 0u; i < sizeof(provoked) / sizeof(provoked[0]); i++) {
        const tls_flight *f;

        CHECK(urdos_tls_alert_sender((uint8_t)provoked[i].description) != URDOS_TLS_SENT_NEVER);
        f = flight(provoked[i].flight);
        if (f == NULL) {
            continue;
        }
        if (f->server_alert != (int)provoked[i].description) {
            URDOS_TEST_FAIL("FAILED %s:%d: flight %s: the server read alert %d, not %u\n", __FILE__, __LINE__, provoked[i].flight,
                            f->server_alert, provoked[i].description);
        }
        urdos_test_checks++;
    }
    /* No flight sends a row of the table that says "never". */
    for (i = 0u; i < tls_flight_count(); i++) {
        const tls_flight *f = tls_flight_at(i);
        size_t at = 0u;

        while (at + 5u <= f->client_len) {
            size_t len = ((size_t)f->client[at + 3u] << 8) | f->client[at + 4u];

            if (f->client[at] == 21u && len == 2u) {
                CHECK(urdos_tls_alert_sender(f->client[at + 6u]) != URDOS_TLS_SENT_NEVER);
            }
            at += 5u + len;
        }
        if (f->server_alert >= 0) {
            CHECK(urdos_tls_alert_sender((uint8_t)f->server_alert) != URDOS_TLS_SENT_NEVER);
        }
    }
    printf("tls client: AlertDescription %u of %u rows (RFC 5246 clause 7.2, RFC 6066 clause 9), %u never sent, %zu sent and provoked\n",
           rows, (unsigned)DESCRIPTION_ROWS, never, sizeof(provoked) / sizeof(provoked[0]));
}

/* ---- the reasons the tests above did not reach: the caller's, the trust's, the random numbers', the arena's ---- */
static urdos_random generator;

static bool good_random(void *context, uint8_t *out, size_t len)
{
    (void)context;
    return urdos_random_bytes(&generator, out, len);
}

static urdos_tls_check_answer accept_all(void *context, const urdos_tls_peer *peer, const urdos_tls_der *chain, size_t count,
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

static bool counting(void *context, uint8_t *out, size_t len)
{
    uint8_t *n = context;
    size_t i;

    for (i = 0u; i < len; i++) {
        out[i] = (*n)++;
    }
    return true;
}

static const urdos_tls_hooks HOOKS = { good_random, NULL, accept_all, NULL };
static const uint8_t SOME_TRUST[] = { 0x30, 0x00 };

static urdos_tls_peer peer_of(const char *host, size_t host_len)
{
    urdos_tls_peer p;

    memset(&p, 0, sizeof(p));
    p.host = host;
    p.host_len = host_len;
    p.trust = SOME_TRUST;
    p.trust_len = sizeof(SOME_TRUST);
    p.trust_kind = 2u;
    return p;
}

/* The ClientHello a begun session sends first; its length, 0 for none. */
static size_t client_hello(urdos_tls *tls, uint8_t *out, size_t cap)
{
    size_t n = 0u;
    unsigned guard;

    for (guard = 0u; guard < 8u; guard++) {
        urdos_tls_state st = urdos_tls_step(tls);

        if (st == URDOS_TLS_WANT_OUTPUT) {
            n += urdos_tls_take_output(tls, out + n, cap - n);
        }
        if (st == URDOS_TLS_WANT_INPUT || st == URDOS_TLS_FAILED) {
            break;
        }
    }
    return n;
}

static bool contains(const uint8_t *hay, size_t len, const char *needle, size_t n)
{
    size_t i;

    for (i = 0u; i + n <= len; i++) {
        if (memcmp(hay + i, needle, n) == 0) {
            return true;
        }
    }
    return false;
}

static bool has_extension(const uint8_t *hello, size_t len, unsigned type)
{
    size_t at = 5u + 4u + 2u + 32u;
    size_t end;

    if (len < at + 1u) {
        return false;
    }
    at += 1u + hello[at];
    at += 2u + (((size_t)hello[at] << 8) | hello[at + 1u]);
    at += 1u + hello[at];
    end = at + 2u + (((size_t)hello[at] << 8) | hello[at + 1u]);
    for (at += 2u; at + 4u <= end && end <= len; at += 4u + (((size_t)hello[at + 2u] << 8) | hello[at + 3u])) {
        if ((((unsigned)hello[at] << 8) | hello[at + 1u]) == type) {
            return true;
        }
    }
    return false;
}

/* Steps until one asks for its output to be taken: how many, 0 when none did. */
static unsigned steps_to_output(urdos_tls *tls)
{
    unsigned n;

    for (n = 1u; n <= 8u; n++) {
        urdos_tls_state st = urdos_tls_step(tls);

        if (st == URDOS_TLS_WANT_OUTPUT) {
            return n;
        }
        if (st != URDOS_TLS_WANT_STEP) {
            return 0u;
        }
    }
    return 0u;
}

static void test_caller(void)
{
    static urdos_tls tls;
    static uint8_t out[1024];
    static const uint8_t seed[URDOS_RANDOM_SEED_LEN] = { 9 };
    char long_host[257];
    urdos_tls_peer p;
    uint8_t alert;
    uint16_t rule;
    size_t n;

    urdos_crypto_arena_init();
    CHECK(urdos_random_seed(&generator, seed, sizeof(seed)));
    memset(long_host, 'a', sizeof(long_host));

    /* No hooks: begun, and its first step fails having sent nothing (urdos/tls_hooks.h). */
    p = peer_of("eim.example.test", 16u);
    CHECK(urdos_tls_begin(&tls, &p));
    CHECK_EQ_U(urdos_tls_step(&tls), URDOS_TLS_FAILED);
    CHECK_EQ_U(urdos_tls_why(&tls, &alert, &rule), URDOS_TLS_REASON_CALLER);
    CHECK_EQ_U(alert, URDOS_TLS_ALERT_NONE);
    CHECK_EQ_U(urdos_tls_take_output(&tls, out, sizeof(out)), 0u);
    /* A step after FAILED: FAILED, and the first reason stays. */
    CHECK_EQ_U(urdos_tls_step(&tls), URDOS_TLS_FAILED);
    CHECK_EQ_U(urdos_tls_why(&tls, NULL, NULL), URDOS_TLS_REASON_CALLER);
    urdos_tls_end(&tls);
    /* A session ended, or never begun: no session. */
    CHECK_EQ_U(urdos_tls_step(&tls), URDOS_TLS_FAILED);
    CHECK_EQ_U(urdos_tls_why(&tls, &alert, &rule), URDOS_TLS_REASON_CALLER);
    CHECK_EQ_U(urdos_tls_put_input(&tls, out, 1u), 0u);
    CHECK_EQ_U(urdos_tls_take_output(&tls, out, 1u), 0u);
    CHECK_EQ_U(urdos_tls_write(&tls, out, 1u), 0u);
    CHECK_EQ_U(urdos_tls_read(&tls, out, 1u), 0u);
    urdos_tls_close(&tls);
    CHECK_EQ_U(urdos_tls_library_error(&tls), 0);
    CHECK_EQ_U(urdos_tls_step(NULL), URDOS_TLS_FAILED);
    CHECK_EQ_U(urdos_tls_why(NULL, &alert, &rule), URDOS_TLS_REASON_CALLER);
    CHECK(!urdos_tls_begin(NULL, &p));
    urdos_tls_end(NULL);

    /* The host: none, one octet, 255, 256, a trailing dot, a space, a NUL. */
    CHECK(!urdos_tls_begin_with(&tls, NULL, &HOOKS));
    CHECK_EQ_U(urdos_tls_why(&tls, NULL, NULL), URDOS_TLS_REASON_CALLER);
    urdos_tls_end(&tls);
    p = peer_of("eim.example.test", 0u);
    CHECK(!urdos_tls_begin_with(&tls, &p, &HOOKS));
    urdos_tls_end(&tls);
    p = peer_of(".", 1u);
    CHECK(!urdos_tls_begin_with(&tls, &p, &HOOKS));
    urdos_tls_end(&tls);
    p = peer_of("e", 1u);
    CHECK(urdos_tls_begin_with(&tls, &p, &HOOKS));
    urdos_tls_end(&tls);
    p = peer_of(long_host, 255u);
    CHECK(urdos_tls_begin_with(&tls, &p, &HOOKS));
    urdos_tls_end(&tls);
    p = peer_of(long_host, 256u);
    CHECK(!urdos_tls_begin_with(&tls, &p, &HOOKS));
    urdos_tls_end(&tls);
    p = peer_of("eim.example test", 16u);
    CHECK(!urdos_tls_begin_with(&tls, &p, &HOOKS));
    urdos_tls_end(&tls);
    p = peer_of("eim\0example.test", 16u);
    CHECK(!urdos_tls_begin_with(&tls, &p, &HOOKS));
    urdos_tls_end(&tls);
    p = peer_of((const char *)NULL, 16u);
    CHECK(!urdos_tls_begin_with(&tls, &p, &HOOKS));
    urdos_tls_end(&tls);

    /* The server name (RFC 6066 clause 3): sent for a name, without the trailing dot; never for an address literal. */
    p = peer_of("eim.example.test.", 17u);
    CHECK(urdos_tls_begin_with(&tls, &p, &HOOKS));
    n = client_hello(&tls, out, sizeof(out));
    CHECK(n > 0u && has_extension(out, n, 0u));
    CHECK(contains(out, n, "eim.example.test", 16u) && !contains(out, n, "eim.example.test.", 17u));
    urdos_tls_end(&tls);
    p = peer_of("192.0.2.4", 9u);
    CHECK(urdos_tls_begin_with(&tls, &p, &HOOKS));
    n = client_hello(&tls, out, sizeof(out));
    CHECK(n > 0u && !has_extension(out, n, 0u) && has_extension(out, n, 1u) && has_extension(out, n, 23u));
    urdos_tls_end(&tls);
    p = peer_of("2001:db8::4", 11u);
    CHECK(urdos_tls_begin_with(&tls, &p, &HOOKS));
    n = client_hello(&tls, out, sizeof(out));
    CHECK(n > 0u && !has_extension(out, n, 0u));
    urdos_tls_end(&tls);
    p = peer_of("192.0.2.example.test", 20u);
    CHECK(urdos_tls_begin_with(&tls, &p, &HOOKS));
    n = client_hello(&tls, out, sizeof(out));
    CHECK(n > 0u && has_extension(out, n, 0u));
    urdos_tls_end(&tls);

    /* The calls that take a length, with nothing, one octet, and NULL with a length. */
    p = peer_of("eim.example.test", 16u);
    CHECK(urdos_tls_begin_with(&tls, &p, &HOOKS));
    CHECK_EQ_U(urdos_tls_put_input(&tls, out, 1u), 0u);   /* nothing asked for before the first step */
    CHECK_EQ_U(urdos_tls_take_output(&tls, out, 1u), 0u); /* nothing made */
    CHECK_EQ_U(urdos_tls_write(&tls, out, 1u), 0u);       /* not open */
    CHECK_EQ_U(urdos_tls_read(&tls, out, 1u), 0u);
    CHECK_EQ_U(steps_to_output(&tls), 3u); /* HELLO_REQUEST to CLIENT_HELLO, the ClientHello made, handed out */
    CHECK_EQ_U(urdos_tls_take_output(&tls, out, 0u), 0u);
    CHECK_EQ_U(urdos_tls_take_output(&tls, out, 1u), 1u);
    CHECK_EQ_U(out[0], 22u);
    CHECK_EQ_U(urdos_tls_step(&tls), URDOS_TLS_WANT_OUTPUT); /* the rest is still to be taken: no work */
    n = urdos_tls_take_output(&tls, out, sizeof(out));
    CHECK(n > 40u);
    CHECK_EQ_U(urdos_tls_step(&tls), URDOS_TLS_WANT_INPUT);
    CHECK_EQ_U(urdos_tls_put_input(&tls, out, 0u), 0u);
    CHECK_EQ_U(urdos_tls_put_input(&tls, (const uint8_t *)"\x16", 1u), 1u); /* one octet of the record header */
    CHECK_EQ_U(urdos_tls_step(&tls), URDOS_TLS_WANT_INPUT);
    CHECK_EQ_U(urdos_tls_put_input(&tls, (const uint8_t *)"\x03\x03\x00\x02\x02\x28", 6u), 4u); /* the header's rest */
    CHECK_EQ_U(urdos_tls_step(&tls), URDOS_TLS_WANT_INPUT);
    CHECK_EQ_U(urdos_tls_put_input(&tls, NULL, 2u), 0u);
    CHECK_EQ_U(urdos_tls_step(&tls), URDOS_TLS_FAILED);
    CHECK_EQ_U(urdos_tls_why(&tls, &alert, NULL), URDOS_TLS_REASON_CALLER);
    urdos_tls_end(&tls);
    CHECK(urdos_tls_begin_with(&tls, &p, &HOOKS));
    CHECK_EQ_U(steps_to_output(&tls), 3u);
    CHECK_EQ_U(urdos_tls_take_output(&tls, NULL, 5u), 0u);
    CHECK_EQ_U(urdos_tls_why(&tls, NULL, NULL), URDOS_TLS_REASON_CALLER);
    urdos_tls_end(&tls);

    /* A close before anything went out: there is no connection, CLOSED, nothing sent. */
    CHECK(urdos_tls_begin_with(&tls, &p, &HOOKS));
    urdos_tls_close(&tls);
    CHECK_EQ_U(urdos_tls_step(&tls), URDOS_TLS_CLOSED);
    CHECK_EQ_U(urdos_tls_take_output(&tls, out, sizeof(out)), 0u);
    urdos_tls_end(&tls);
    /* A close in the handshake: close_notify in the clear (RFC 5246 clause 7.2.1: either party may close). */
    CHECK(urdos_tls_begin_with(&tls, &p, &HOOKS));
    (void)client_hello(&tls, out, sizeof(out));
    urdos_tls_close(&tls);
    CHECK_EQ_U(urdos_tls_step(&tls), URDOS_TLS_WANT_OUTPUT);
    n = urdos_tls_take_output(&tls, out, sizeof(out));
    CHECK_EQ_U(n, 7u);
    CHECK(memcmp(out, "\x15\x03\x03\x00\x02\x01\x00", 7u) == 0);
    CHECK_EQ_U(urdos_tls_step(&tls), URDOS_TLS_CLOSED);
    CHECK_EQ_U(urdos_tls_put_input(&tls, out, 1u), 0u); /* what comes after a close is not read */
    urdos_tls_end(&tls);

    /* No trust: no connection, nothing sent (SGP.32 v1.3 clause 2.6.3.2). */
    p = peer_of("eim.example.test", 16u);
    p.trust_len = 0u;
    CHECK(urdos_tls_begin_with(&tls, &p, &HOOKS));
    CHECK_EQ_U(urdos_tls_step(&tls), URDOS_TLS_FAILED);
    CHECK_EQ_U(urdos_tls_why(&tls, &alert, NULL), URDOS_TLS_REASON_NO_TRUST);
    CHECK_EQ_U(alert, URDOS_TLS_ALERT_NONE);
    CHECK_EQ_U(urdos_tls_take_output(&tls, out, sizeof(out)), 0u);
    urdos_tls_end(&tls);
    p = peer_of("eim.example.test", 16u);
    p.trust = NULL;
    CHECK(urdos_tls_begin_with(&tls, &p, &HOOKS));
    CHECK_EQ_U(urdos_tls_why(&tls, NULL, NULL), URDOS_TLS_REASON_NO_TRUST);
    urdos_tls_end(&tls);
    p = peer_of("eim.example.test", 16u);
    p.trust_kind = 0u;
    CHECK(urdos_tls_begin_with(&tls, &p, &HOOKS));
    CHECK_EQ_U(urdos_tls_why(&tls, NULL, NULL), URDOS_TLS_REASON_NO_TRUST);
    urdos_tls_end(&tls);
    p.trust_kind = 3u;
    CHECK(urdos_tls_begin_with(&tls, &p, &HOOKS));
    CHECK_EQ_U(urdos_tls_why(&tls, NULL, NULL), URDOS_TLS_REASON_NO_TRUST);
    urdos_tls_end(&tls);

    /* What the session leaves in the arena once ended: nothing (the generator's share stays, the card's). */
    if (urdos_crypto_arena_bounded()) {
        size_t before = urdos_crypto_arena_used();

        p = peer_of("eim.example.test", 16u);
        CHECK(urdos_tls_begin_with(&tls, &p, &HOOKS));
        (void)client_hello(&tls, out, sizeof(out));
        CHECK(urdos_crypto_arena_used() > before + 5000u); /* the two record buffers at least */
        urdos_tls_end(&tls);
        CHECK_EQ_U(urdos_crypto_arena_used(), before);
    }
    urdos_random_clear(&generator);
}

/* The random numbers that fail, at each request a session makes; the arena that is too small for it at each size. */
static void test_random_and_arena(void)
{
    const tls_flight *f = flight("p256_128");
    tls_schedule s = WHOLE;
    tls_outcome o;
    unsigned at;
    unsigned requests;
    unsigned refused_late = 0u;

    if (f == NULL) {
        return;
    }
    CHECK(tls_replay(f, &s, &o));
    requests = o.random_requests;
    CHECK(requests >= 3u); /* the ClientHello's random, the key exchange's key, a blinding */
    for (at = 1u; at <= requests; at++) {
        s.fail_random_at = at;
        CHECK(tls_replay(f, &s, &o));
        CHECK_EQ_U(o.state, URDOS_TLS_FAILED);
        CHECK_EQ_U(o.reason, URDOS_TLS_REASON_RANDOM);
        CHECK(o.mismatch == (size_t)-1 || o.mismatch + 7u == o.sent);
        if (at == 1u) {
            /* Before the ClientHello: nothing went out, so no alert either. */
            CHECK_EQ_U(o.sent, 0u);
            CHECK_EQ_U(o.alert, URDOS_TLS_ALERT_NONE);
        } else {
            CHECK_EQ_U(o.alert, URDOS_TLS_AD_INTERNAL_ERROR);
            refused_late++;
        }
    }
    CHECK(refused_late >= 2u);
    s.fail_random_at = 0u;
    /* The policy without memory: no statement about the chain, internal_error (RFC 5246 clause 7.2.2: memory allocation failure). */
    s.not_checked = true;
    CHECK(tls_replay(f, &s, &o));
    CHECK_EQ_U(o.state, URDOS_TLS_FAILED);
    CHECK_EQ_U(o.reason, URDOS_TLS_REASON_RESOURCES);
    CHECK_EQ_U(o.alert, URDOS_TLS_AD_INTERNAL_ERROR);
    CHECK_EQ_U(o.checks, 1u);
    printf("tls client: the card's random numbers refused at each of the %u requests of a session\n", requests);
}

/* Whether the last chunk sent ends in a fatal alert in the clear with this description. */
static bool last_alert_is(const uint8_t *chunk, size_t len, unsigned description)
{
    return len >= 7u && chunk[len - 7u] == 21u && chunk[len - 4u] == 0u && chunk[len - 3u] == 2u && chunk[len - 2u] == 2u &&
           chunk[len - 1u] == description;
}

/* The arena: a session in an arena already held to every size up to what it needs; it fails with RESOURCES and leaves the arena as it found it. */
static void test_arena_full(void)
{
    static urdos_random hogs[URDOS_CRYPTO_ARENA_BYTES / 232u + 1u];
    /* The seed urdos-tls-probe had for this flight (--seed 1): the same ClientHello, so the server's signature over it holds. */
    static const uint8_t seed[URDOS_RANDOM_SEED_LEN] = { 1 };
    static urdos_tls tls;
    static uint8_t out[1024];
    const tls_flight *f = flight("p256_128");
    urdos_tls_peer p = peer_of("eim.example.test", 16u);
    unsigned held;
    unsigned begun_refused = 0u;
    unsigned failed_later = 0u;
    unsigned went = 0u;
    static uint8_t out_last[1024];
    size_t out_last_len = 0u;

    if (!urdos_crypto_arena_bounded() || f == NULL) {
        return; /* a build for the sanitizers: the C library's heap */
    }
    for (held = 0u; held < sizeof(hogs) / sizeof(hogs[0]); held++) {
        unsigned k;
        size_t before;
        size_t in_at = 0u;
        unsigned guard;
        urdos_tls_state st = URDOS_TLS_WANT_STEP;

        urdos_crypto_arena_init();
        CHECK(urdos_random_seed(&generator, seed, sizeof(seed)));
        memset(hogs, 0, sizeof(hogs));
        for (k = 0u; k < held; k++) {
            if (!urdos_random_seed(&hogs[k], seed, sizeof(seed))) {
                break;
            }
        }
        if (k < held) {
            for (k = 0u; k < held; k++) {
                urdos_random_clear(&hogs[k]);
            }
            urdos_random_clear(&generator);
            break; /* the arena holds no more generators: every fill was tried */
        }
        before = urdos_crypto_arena_used();
        if (!urdos_tls_begin_with(&tls, &p, &HOOKS)) {
            CHECK_EQ_U(urdos_tls_why(&tls, NULL, NULL), URDOS_TLS_REASON_RESOURCES);
            begun_refused++;
        } else {
            /* The server's flight of p256_128 to a client that accepts every chain: the octets of the recording fit until the key exchange. */
            for (guard = 0u; guard < 400u; guard++) {
                st = urdos_tls_step(&tls);
                if (st == URDOS_TLS_WANT_OUTPUT || st == URDOS_TLS_FAILED) {
                    size_t got;

                    while ((got = urdos_tls_take_output(&tls, out, sizeof(out))) != 0u) {
                        out_last_len = got;
                        memcpy(out_last, out, got);
                    }
                    if (st == URDOS_TLS_FAILED) {
                        break;
                    }
                } else if (st == URDOS_TLS_WANT_INPUT && in_at < f->server_len) {
                    in_at += urdos_tls_put_input(&tls, f->server + in_at, f->server_len - in_at);
                } else if (st != URDOS_TLS_WANT_STEP) {
                    break;
                }
            }
            if (st == URDOS_TLS_FAILED) {
                uint8_t alert;

                if (urdos_tls_why(&tls, &alert, NULL) != URDOS_TLS_REASON_RESOURCES) {
                    printf("ARENA held %u library -0x%04X alert %u\n", held, (unsigned)-urdos_tls_library_error(&tls), alert);
                }
                CHECK_EQ_U(urdos_tls_why(&tls, &alert, NULL), URDOS_TLS_REASON_RESOURCES);
                /* RFC 5246 clause 7.2.2: a memory allocation failure is internal_error, whatever step it was met in. */
                CHECK_EQ_U(alert, URDOS_TLS_AD_INTERNAL_ERROR);
                CHECK(last_alert_is(out_last, out_last_len, URDOS_TLS_AD_INTERNAL_ERROR));
                failed_later++;
            } else {
                went++;
            }
        }
        urdos_tls_end(&tls);
        CHECK_EQ_U(urdos_crypto_arena_used(), before);
        for (k = 0u; k < held; k++) {
            urdos_random_clear(&hogs[k]);
        }
        urdos_random_clear(&generator);
    }
    CHECK(went >= 1u);
    CHECK(failed_later >= 1u);
    CHECK(begun_refused >= 1u);
    printf("tls client: arena filled step by step: %u sessions went on, %u failed in the handshake for memory, %u not begun\n", went,
           failed_later, begun_refused);
}

/* One key agreement of the card's own on secp256r1 (urdos_p256: two point multiplications), the shortest of five, in ns. */
static uint64_t p256_agreement_ns(void)
{
    static const uint8_t mine[URDOS_CURVE_KEY_LEN] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 1, 2, 3, 4, 5, 6, 7,
                                                       8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23 };
    uint8_t theirs[URDOS_P256_COMPRESSED_LEN];
    uint8_t mine_public[URDOS_P256_COMPRESSED_LEN];
    uint8_t shared[URDOS_CURVE_KEY_LEN];
    uint8_t blind = 0u;
    uint64_t best = (uint64_t)-1;
    unsigned i;

    /* Any point of the curve: the card's own public key of a first agreement, with a point the library checks. */
    CHECK(urdos_p256(mine, (const uint8_t *)"\x03\x7C\xF2\x7B\x18\x8D\x03\x4F\x7E\x8A\x52\x38\x03\x04\xB5\x1A\xC3"
                                            "\xC0\x89\x69\xE2\x77\xF2\x1B\x35\xA6\x0B\x48\xFC\x47\x66\x99\x78",
                     33u, counting, &blind, theirs, shared));
    for (i = 0u; i < 5u; i++) {
        struct timespec a, b;
        uint64_t spent;

        clock_gettime(CLOCK_THREAD_CPUTIME_ID, &a);
        CHECK(urdos_p256(mine, theirs, sizeof(theirs), counting, &blind, mine_public, shared));
        clock_gettime(CLOCK_THREAD_CPUTIME_ID, &b);
        spent = (uint64_t)(b.tv_sec - a.tv_sec) * 1000000000u + (uint64_t)(b.tv_nsec - a.tv_nsec);
        best = spent < best ? spent : best;
    }
    return best;
}

/* The longest step of each flight, on this machine, and one P-256 key agreement (two point multiplications) beside it. */
static void test_slices(void)
{
    uint64_t agreement = p256_agreement_ns();

    static const char *const names[] = { "p256_128", "p256_256_chain", "bp256_128", "bp256_256", "policy_ca_p256", "policy_ca_bp256_256",
                                         "policy_key_p256", "policy_cert_bp256", "fragmented" };
    size_t n;
    unsigned round;

    printf("tls client: one P-256 key agreement of the card's own (two multiplications): %.3f ms\n", (double)agreement / 1e6);
    for (n = 0u; n < sizeof(names) / sizeof(names[0]); n++) {
        const tls_flight *f = flight(names[n]);
        tls_schedule s = WHOLE;
        tls_outcome o;
        uint64_t best = (uint64_t)-1;
        uint32_t at = 0u;
        size_t stack = 0u;

        if (f == NULL) {
            continue;
        }
        s.scribble = false;
        for (round = 0u; round < 3u; round++) {
            played(f, &s, &o);
            if (o.longest_ns < best) {
                best = o.longest_ns;
                at = o.longest_step;
            }
            stack = o.stack_peak > stack ? o.stack_peak : stack;
        }
        printf("tls client: %-22s %3u steps, %2u paused, longest %7.3f ms (step %u, %.2f P-256 multiplications); arena %zu octets in %zu "
               "blocks at the most, %zu once open; stack of a step %zu\n",
               f->name, (unsigned)o.steps, (unsigned)o.paused, (double)best / 1e6, (unsigned)at, 2.0 * (double)best / (double)agreement,
               o.arena_peak, o.arena_blocks, o.arena_open, stack);
        CHECK(stack > 0u && stack < 65536u);
        CHECK(o.steps > o.paused);
    }
}

void test_tls_client(void)
{
    test_every_flight_as_read();
    test_every_flight_as_recorded();
    test_cuts();
    test_interleaved();
    test_alert_one_octet_at_a_time();
    test_alert_table();
    test_caller();
    test_random_and_arena();
    test_arena_full();
    test_slices();
    urdos_crypto_arena_init();
}
