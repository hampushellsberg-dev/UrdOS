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
 * UrdOS tests: a recorded flight of the scripted TLS server (tests/vectors/tls_flights.inc, written by
 * tools/vectors/tls_flights.py) played to the client of core/src/tls_client.c, as urdos-tls-probe played it live: the
 * card's generator seeded as the probe seeds it, the same check, the same request once the session is open. The
 * server's octets go in at the cuts a schedule gives; what the client sends has to be what it sent live, octet for octet,
 * and the session has to end as it ended live.
 */
#ifndef URDOS_TEST_TLS_REPLAY_H
#define URDOS_TEST_TLS_REPLAY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/tls_client.h"

typedef struct {
    const char *name;
    int seed;
    int refuse;   /* the stand-in refuses with this description; -1: it holds the leaf to `trust` */
    int close;    /* urdos_tls_close once the answer has come */
    int policy;   /* 0: the stand-in; 1, 2, 3: the card's policy with `trust` as a key, the eIM's certificate, a CA */
    int state;    /* what the probe printed: urdos_tls_state, urdos_tls_reason, the alert, the application octets */
    int reason;
    int alert;
    int app;
    int fragment_agreed; /* the probe's figure: the server took the maximum fragment length */
    int server_level;    /* the first alert of the client's the scripted server read, deciphered: level, description; -1 none */
    int server_alert;
    int server_alerts;   /* how many it read */
    const uint8_t *server;
    size_t server_len;
    const uint8_t *client;
    size_t client_len;
    const uint8_t *trust;
    size_t trust_len;
} tls_flight;

/* How the server's octets arrive: cut once at `cut` (the rest in one piece), or in pieces of 1 to `piece_max` drawn from `draw`. */
typedef struct {
    size_t cut;
    size_t piece_max;
    uint32_t draw;
    size_t out_cap;    /* the most urdos_tls_take_output is asked for at once */
    bool scribble;     /* the stack overwritten between two steps */
    bool interleave;   /* a P-256 key agreement of the card's own between two steps */
    unsigned fail_random_at; /* the card's random numbers fail from this request on (1 the first); 0 never */
    bool not_checked;  /* the stand-in answers "not checked" (the policy without memory) */
} tls_schedule;

typedef struct {
    urdos_tls_state state;
    urdos_tls_reason reason;
    uint8_t alert;
    uint16_t rule;
    size_t app;
    size_t sent;           /* octets the client sent */
    size_t mismatch;       /* where they first differ from the recorded ones, or SIZE_MAX */
    uint32_t steps;
    uint32_t paused;
    uint64_t longest_ns;   /* the longest step, in thread time */
    uint32_t longest_step; /* its index */
    bool interleave_ok;
    size_t arena_peak;
    size_t arena_blocks;
    unsigned random_requests; /* requests the client made of the card's random numbers */
    unsigned checks;          /* calls of the check */
    size_t stack_peak;        /* the most stack one step took, by painting (only when the schedule does not scribble) */
    bool fragment_agreed;
    size_t arena_open;        /* the arena in use once the session is open, the generator's share among it */
} tls_outcome;

const tls_flight *tls_flight_named(const char *name);
/* The request the probe wrote once a session was open (the IPAe's joint test asks the same). */
const char *tls_flight_request(void);
const tls_flight *tls_flight_at(size_t i);
size_t tls_flight_count(void);
/* The flight played to the end; false when the client asked for something the flight did not have (a bound was hit). */
bool tls_replay(const tls_flight *flight, const tls_schedule *schedule, tls_outcome *outcome);

#endif
