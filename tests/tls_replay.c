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
 * UrdOS tests: the recorded flights of the scripted TLS server played to the client (tests/tls_replay.h).
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <string.h>
#include <time.h>

#include "tls_replay.h"
#include "urdos/crypto.h"
#include "urdos/random.h"
#include "urdos/tls_alert.h"
#include "urdos/tls_hooks.h"
#include "urdos/tls_policy.h"

#include "vectors/tls_flights.inc"

/* The most a scenario sends or receives: a bound on the loops below, well above the largest flight. */
#define REPLAY_STEPS_MAX 20000u
#define CLIENT_MAX 8192u

const tls_flight *tls_flight_at(size_t i)
{
    return i < TLS_FLIGHT_COUNT ? &TLS_FLIGHTS[i] : NULL;
}

size_t tls_flight_count(void)
{
    return TLS_FLIGHT_COUNT;
}

const char *tls_flight_request(void)
{
    return TLS_FLIGHT_REQUEST;
}

const tls_flight *tls_flight_named(const char *name)
{
    size_t i;

    for (i = 0u; i < TLS_FLIGHT_COUNT; i++) {
        if (strcmp(TLS_FLIGHTS[i].name, name) == 0) {
            return &TLS_FLIGHTS[i];
        }
    }
    return NULL;
}

typedef struct {
    const tls_flight *flight;
    unsigned calls;
    bool not_checked;
} stand_in_context;

typedef struct {
    urdos_random *generator;
    unsigned requests;
    unsigned fail_at;
} random_context;

/* The stand-in of tests/tls_probe.c, the same rule. */
static urdos_tls_check_answer stand_in(void *context, const urdos_tls_peer *peer, const urdos_tls_der *chain, size_t count,
                                       uint8_t *alert, uint16_t *rule)
{
    stand_in_context *c = context;

    (void)peer;
    c->calls++;
    if (c->not_checked) {
        return URDOS_TLS_CHECK_NOT_CHECKED;
    }
    if (c->flight->refuse >= 0) {
        *alert = (uint8_t)c->flight->refuse;
        *rule = 1u;
        return URDOS_TLS_CHECK_REFUSED;
    }
    if (count >= 1u && chain[0].len == c->flight->trust_len && memcmp(chain[0].der, c->flight->trust, chain[0].len) == 0) {
        return URDOS_TLS_CHECK_ACCEPTED;
    }
    *alert = URDOS_TLS_AD_BAD_CERTIFICATE;
    *rule = 2u;
    return URDOS_TLS_CHECK_REFUSED;
}

static bool card_random(void *context, uint8_t *out, size_t len)
{
    random_context *r = context;

    r->requests++;
    if (r->fail_at != 0u && r->requests >= r->fail_at) {
        return false;
    }
    return urdos_random_bytes(r->generator, out, len);
}

static bool counting_bytes(void *context, uint8_t *out, size_t len)
{
    uint8_t *n = context;
    size_t i;

    for (i = 0u; i < len; i++) {
        out[i] = (*n)++;
    }
    return true;
}

/* Between two steps the stack below the caller is overwritten: a step that left state there would not survive it. */
static void __attribute__((noinline)) scribble(void)
{
    volatile uint8_t junk[16384];
    size_t i;

    for (i = 0u; i < sizeof(junk); i++) {
        junk[i] = (uint8_t)(0xA5u ^ i);
    }
}

/*
 * A key agreement of the card's own (the concealed identity's curve, urdos/crypto.h) between two steps: the private key
 * 1 to 32 with the public key of the private key 2, both octet strings and the shared x coordinate computed by Python's
 * cryptography (ECDH on SECP256R1, derive_private_key(2)). A session beside it, paused in the middle of its own curve
 * work, changes nothing of it.
 */
static bool p256_aside(void)
{
    static const uint8_t mine[URDOS_CURVE_KEY_LEN] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                                       17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 };
    static const uint8_t twice_g[URDOS_P256_COMPRESSED_LEN] = {
        0x03, 0x7C, 0xF2, 0x7B, 0x18, 0x8D, 0x03, 0x4F, 0x7E, 0x8A, 0x52, 0x38, 0x03, 0x04, 0xB5, 0x1A, 0xC3,
        0xC0, 0x89, 0x69, 0xE2, 0x77, 0xF2, 0x1B, 0x35, 0xA6, 0x0B, 0x48, 0xFC, 0x47, 0x66, 0x99, 0x78
    };
    static const uint8_t expected[URDOS_CURVE_KEY_LEN] = {
        0x7D, 0x5C, 0x6B, 0x39, 0x22, 0x11, 0xDA, 0xC5, 0x3C, 0x9F, 0x46, 0x96, 0x1D, 0x99, 0xA7, 0x05,
        0xE2, 0x24, 0xBC, 0x6B, 0xF2, 0x2B, 0x93, 0x73, 0x02, 0xDF, 0x7F, 0x1A, 0xD7, 0x9A, 0x90, 0x38
    };
    uint8_t my_public[URDOS_P256_COMPRESSED_LEN];
    uint8_t shared[URDOS_CURVE_KEY_LEN];
    uint8_t blind = 0u;

    return urdos_p256(mine, twice_g, sizeof(twice_g), counting_bytes, &blind, my_public, shared) &&
           memcmp(shared, expected, sizeof(shared)) == 0;
}

/*
 * The stack a step takes, on this machine: the frame of this function lies where the step's frames will, so its array
 * painted before the step and read after it shows how deep the step went (the deepest octet that changed).
 */
#define STACK_PAINTED 65536u
/* Reading what the last call of this function left on the stack is the point: not an uninitialised value by mistake. */
#pragma GCC diagnostic push
#ifndef __clang__
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#endif
static size_t __attribute__((noinline)) stack_probe(bool paint)
{
    volatile uint8_t area[STACK_PAINTED];
    size_t i;

    if (paint) {
        for (i = 0u; i < sizeof(area); i++) {
            area[i] = 0x5Au;
        }
        return 0u;
    }
    for (i = 0u; i < sizeof(area) && area[i] == 0x5Au; i++) {
    }
    return sizeof(area) - i;
}
#pragma GCC diagnostic pop

static uint64_t now_ns(void)
{
    struct timespec t;

    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}

/* The next piece of the server's octets that has arrived: how many of the `left` from `at` on. */
static size_t arrived(const tls_schedule *schedule, size_t at, size_t left, uint32_t *draw)
{
    size_t n;

    if (schedule->piece_max == 0u) {
        if (at < schedule->cut) {
            n = schedule->cut - at;
            return n < left ? n : left;
        }
        return left;
    }
    *draw = *draw * 1103515245u + 12345u;
    n = 1u + (size_t)((*draw >> 8) % schedule->piece_max);
    return n < left ? n : left;
}

bool tls_replay(const tls_flight *flight, const tls_schedule *schedule, tls_outcome *outcome)
{
    static urdos_tls tls;
    static urdos_random generator;
    static uint8_t out[CLIENT_MAX];
    static urdos_tls_policy policy;
    stand_in_context check = { flight, 0u, schedule->not_checked };
    random_context random = { &generator, 0u, schedule->fail_random_at };
    urdos_tls_peer peer;
    urdos_tls_hooks hooks;
    urdos_tls_figures figures;
    uint8_t seed[URDOS_RANDOM_SEED_LEN];
    size_t in_at = 0u;      /* octets of the server's the client took */
    size_t arrived_to = 0u; /* octets of the server's that have arrived */
    uint32_t draw = schedule->draw;
    bool requested = false;
    bool closed_asked = false;
    bool ended = false;
    unsigned guard;
    int i;

    memset(outcome, 0, sizeof(*outcome));
    outcome->mismatch = SIZE_MAX;
    outcome->interleave_ok = true;
    urdos_crypto_arena_init();
    outcome->interleave_ok = !schedule->interleave || p256_aside();
    memset(seed, 0, sizeof(seed));
    for (i = 0; i < 8; i++) {
        seed[i] = (uint8_t)((uint64_t)flight->seed >> (8 * i));
    }
    if (!urdos_random_seed(&generator, seed, sizeof(seed))) {
        return false;
    }
    memset(&peer, 0, sizeof(peer));
    peer.host = "eim.example.test";
    peer.host_len = 16u;
    peer.trust = flight->trust;
    peer.trust_len = flight->trust_len;
    peer.trust_kind = flight->policy == 1 ? 1u : 2u;
    hooks.random = card_random;
    hooks.random_context = &random;
    hooks.check = stand_in;
    hooks.check_context = &check;
    if (flight->policy != 0) {
        memset(&policy, 0, sizeof(policy));
        policy.trust = flight->policy == 1 ? URDOS_TLS_TRUST_PUBLIC_KEY
                       : flight->policy == 2 ? URDOS_TLS_TRUST_CERTIFICATE : URDOS_TLS_TRUST_CA;
        policy.anchor = flight->trust;
        policy.anchor_len = flight->trust_len;
        policy.identity = URDOS_TLS_IDENTITY_RFC2818;
        hooks.check = urdos_tls_policy_hook;
        hooks.check_context = &policy;
    }
    if (!urdos_tls_begin_with(&tls, &peer, &hooks)) {
        outcome->reason = urdos_tls_why(&tls, &outcome->alert, &outcome->rule);
        outcome->state = URDOS_TLS_FAILED;
        urdos_tls_end(&tls);
        urdos_random_clear(&generator);
        return true;
    }
    for (guard = 0u; guard < REPLAY_STEPS_MAX; guard++) {
        uint64_t t0;
        uint64_t spent;
        urdos_tls_state state;

        if (!schedule->scribble) {
            (void)stack_probe(true);
        }
        t0 = now_ns();
        state = urdos_tls_step(&tls);
        spent = now_ns() - t0;
        if (!schedule->scribble) {
            size_t depth = stack_probe(false);

            outcome->stack_peak = depth > outcome->stack_peak ? depth : outcome->stack_peak;
        }
        if (spent > outcome->longest_ns) {
            outcome->longest_ns = spent;
            outcome->longest_step = guard;
        }
        outcome->state = state;
        if (schedule->scribble) {
            scribble();
        }
        if (schedule->interleave && state != URDOS_TLS_FAILED && state != URDOS_TLS_CLOSED) {
            outcome->interleave_ok = outcome->interleave_ok && p256_aside();
        }
        if (state == URDOS_TLS_WANT_OUTPUT || state == URDOS_TLS_FAILED || state == URDOS_TLS_CLOSED) {
            size_t n;

            while ((n = urdos_tls_take_output(&tls, out, schedule->out_cap != 0u ? schedule->out_cap : sizeof(out))) != 0u) {
                if (outcome->mismatch == SIZE_MAX &&
                    (outcome->sent + n > flight->client_len || memcmp(out, flight->client + outcome->sent, n) != 0)) {
                    size_t k;

                    for (k = 0u; k < n && outcome->sent + k < flight->client_len && out[k] == flight->client[outcome->sent + k]; k++) {
                    }
                    outcome->mismatch = outcome->sent + k;
                }
                outcome->sent += n;
            }
            if (state != URDOS_TLS_WANT_OUTPUT) {
                ended = true;
                break;
            }
            continue;
        }
        if (state == URDOS_TLS_WANT_STEP) {
            continue;
        }
        if (state == URDOS_TLS_OPEN) {
            size_t n;

            if (outcome->arena_open == 0u) {
                outcome->arena_open = urdos_crypto_arena_used();
            }

            while ((n = urdos_tls_read(&tls, out, sizeof(out))) != 0u) {
                outcome->app += n;
            }
            if (!requested) {
                requested = urdos_tls_write(&tls, (const uint8_t *)TLS_FLIGHT_REQUEST, sizeof(TLS_FLIGHT_REQUEST) - 1u) ==
                            sizeof(TLS_FLIGHT_REQUEST) - 1u;
                continue;
            }
            if (flight->close && outcome->app != 0u && !closed_asked) {
                closed_asked = true;
                urdos_tls_close(&tls);
                continue;
            }
        }
        if (in_at < arrived_to) {
            size_t n = urdos_tls_put_input(&tls, flight->server + in_at, arrived_to - in_at);

            in_at += n;
            continue;
        }
        if (arrived_to < flight->server_len) {
            arrived_to += arrived(schedule, arrived_to, flight->server_len - arrived_to, &draw);
            continue;
        }
        /* Everything the server sent is in: one step more, as the probe takes one after the end of its input. */
        state = urdos_tls_step(&tls);
        outcome->state = state;
        ended = true;
        break;
    }
    outcome->reason = urdos_tls_why(&tls, &outcome->alert, &outcome->rule);
    urdos_tls_figures_of(&tls, &figures);
    outcome->steps = figures.steps;
    outcome->paused = figures.paused;
    outcome->fragment_agreed = figures.fragment_agreed;
    outcome->arena_peak = urdos_crypto_arena_peak(&outcome->arena_blocks);
    outcome->random_requests = random.requests;
    outcome->checks = check.calls;
    urdos_tls_end(&tls);
    urdos_random_clear(&generator);
    return ended;
}
