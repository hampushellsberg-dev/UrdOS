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
 * UrdOS tests: the scripted terminal of the IPAe's tests (tests/ipae_terminal.c), and the TLS stand-in it is tested with
 * (tests/ipae_tls_standin.c, NOT TLS: octets pass through unchanged).
 *
 * The terminal answers the card's proactive commands as a polling toolkit terminal does (TS 102 223 v18.3; the answers'
 * octets are pySim's, tests/data/ipae_vectors.inc) and as the test's script changes them: one answer replaced by a
 * result of clause 8.12, a response the card cannot read, none at all, one without an object the command owes. Between
 * the card's commands it sends what the script queued (an event, a TERMINAL PROFILE again), else STATUS. Behind its
 * channels stand a DNS server and an eIM whose answers the test gives.
 */
#ifndef URDOS_TEST_IPAE_TERMINAL_H
#define URDOS_TEST_IPAE_TERMINAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "data/ipae_vectors.inc"

/* The terminal's answers and envelopes, as pySim wrote them. */
#define IPAE_VECTOR_DECLARATION(name, hex) extern const char name[];
IPAE_RESPONSE_ROWS(IPAE_VECTOR_DECLARATION)
IPAE_ENVELOPE_ROWS(IPAE_VECTOR_DECLARATION)
#undef IPAE_VECTOR_DECLARATION

/* How the stand-in behaves, and what it saw. */
typedef struct {
    bool refuse_begin;      /* urdos_tls_begin answers false */
    unsigned fail_at_step;  /* from this step on (counted over the program), FAILED */
    unsigned slices;        /* WANT_STEP this many times, at every other step */
    bool peer_closes;       /* CLOSED once what came in was read */
    size_t take_at_most;    /* put_input takes at most this many octets (0: all) */
    uint8_t alert;          /* urdos_tls_why: an alert, else a protocol error */
    unsigned begun, steps, closes, ended;
    size_t received;
    char host[256];
    uint32_t now;
} ipae_tls_control;

extern ipae_tls_control ipae_tls_standin;
/* The stand-in as the TLS client the IPAe is handed (urdos_ipae_esipa.tls). */
struct urdos_ipae_tls_ops;
extern const struct urdos_ipae_tls_ops ipae_tls_standin_ops;

/* What the terminal does with the answer to one command of the card. */
typedef enum {
    IPAE_FAULT_NONE = 0,
    IPAE_FAULT_RESULT,         /* the Result of `general` (and `additional` when has_additional), no other object */
    IPAE_FAULT_NOT_UNDERSTOOD, /* a TERMINAL RESPONSE without a Result (clause 6.8: the minimum set is not there) */
    IPAE_FAULT_UNANSWERED,     /* no TERMINAL RESPONSE: STATUS until the card stops waiting */
    IPAE_FAULT_NO_OBJECT       /* performed, without the objects the command's response carries */
} ipae_fault_kind;

typedef struct {
    uint8_t type;       /* the type of command whose answer is changed */
    uint8_t occurrence; /* its n-th command of that type, 1 the first */
    uint8_t kind;       /* ipae_fault_kind */
    uint8_t general;
    bool has_additional;
    uint8_t additional;
} ipae_fault;

#define IPAE_LOG_MAX 96u
/* The terminal's actions with no command of the card between them that a loop of ipae_rig_more
 * takes: at most 4 in the suite, as measured; a stuck card costs 1000 steps, well under a second. */
#define IPAE_RIG_STALL_MAX 1000u
#define IPAE_QUEUE_MAX 8u

typedef struct {
    uint8_t len;
    uint8_t bytes[255];
} ipae_logged;

typedef struct {
    /* the script */
    bool location_after_list;  /* Location status (normal service) after the terminal took SET UP EVENT LIST */
    /*
     * A terminal that sends no STATUS (the default): with nothing to answer and nothing queued, time
     * passes to the timer the card started that is due first, and its ENVELOPE (TIMER EXPIRATION)
     * goes to the card; with no timer running it does nothing (rig.idle counts those steps).
     */
    bool statusless;
    uint8_t dns_servers;       /* DNS server addresses in the answer to the OPEN CHANNEL that asks: 0 to 2 */
    const uint8_t *dns_answer; /* what the DNS server answers, its ID made the query's; NULL: nothing */
    size_t dns_answer_len;
    bool first_dns_silent;     /* the first DNS server answers nothing */
    const uint8_t *eim_answer; /* what the eIM answers once the request is whole; NULL: nothing */
    size_t eim_answer_len;
    size_t eim_request_len;    /* the octets of a whole request */
    /*
     * An eIM that plays a recorded server flight (tests/vectors/tls_flights.inc) instead: its octets wait in the
     * terminal's buffer from the card's first SEND DATA on the TCP channel on, as much as the buffer holds, again
     * whenever the card has read it empty, each time with Data available.
     */
    const uint8_t *eim_flight;
    size_t eim_flight_len;
    size_t eim_flight_at;
    const char *pli_answer;    /* the TERMINAL RESPONSE to PROVIDE LOCAL INFORMATION (date, time and time zone); NULL: the vector's */
    const char *imei_answer;   /* the TERMINAL RESPONSE to PROVIDE LOCAL INFORMATION (IMEI); NULL: the vector's */
    unsigned imei_asked;       /* PROVIDE LOCAL INFORMATION (IMEI) commands answered */
    const char *place_answer;  /* The TERMINAL RESPONSE to PROVIDE LOCAL INFORMATION (location); NULL: the vector's */
    unsigned place_asked;      /* PROVIDE LOCAL INFORMATION (location) commands answered */
    /*
     * An eIM of the test's own, asked at each SEND DATA on the TCP channel: with a whole request in what was sent it
     * sets *taken to the request's octets (taken from `sent`) and returns its answer's length in `answer` (0: none).
     */
    size_t (*eim_serve)(const uint8_t *sent, size_t sent_len, size_t *taken, uint8_t *answer, size_t cap);
    ipae_fault fault;
    ipae_fault fault2;
    /* what happened */
    unsigned commands;
    unsigned of_type[256];
    ipae_logged log[IPAE_LOG_MAX];
    uint8_t channel;      /* the open channel (1), 0 for none */
    uint8_t transport;    /* '01' UDP, '02' TCP, 0 for the channel of a DNS request */
    uint8_t address[4];
    uint16_t port;
    unsigned channels_opened;
    unsigned channels_closed;
    uint8_t query[255];
    size_t query_len;
    unsigned queries;
    uint8_t sent[4096];
    size_t sent_len;
    uint8_t rx[4096];     /* what waits in the terminal's buffer for RECEIVE DATA */
    size_t rx_len;
    unsigned envelopes;
    unsigned statuses;
    unsigned idle;
    unsigned stalled;     /* the terminal's actions since the card's last command (ipae_rig_more) */
    /* The timers the card started (TIMER MANAGEMENT, TS 102 223 v18.3 clause 6.4.21), seconds left, 0 for none, by identifier. */
    uint32_t timer_left[9];
    unsigned timer_starts[9];
    unsigned expiries[9];
    unsigned last_sw;
    unsigned refused;     /* answers of the card other than '90 00' and '91 XX' to a TERMINAL RESPONSE or an envelope */
    char queue[IPAE_QUEUE_MAX][600];
    unsigned queued;
} ipae_rig;

extern ipae_rig rig;

/* A fresh terminal (the defaults: Location status after the list, two DNS servers, the answer of an A record). */
void ipae_rig_reset(void);
/* An APDU (hex) to send before the next STATUS. */
void ipae_rig_queue(const char *hex);
/* One action of the terminal: FETCH and answer what the card announced, else the queue, else STATUS. */
void ipae_rig_step(void);
/* Actions until `until` says so or `max` were done; how many were done. */
unsigned ipae_rig_run(unsigned max, bool (*until)(void));
/*
 * The condition of a test loop that steps the terminal until the card reaches a state, or until the card has
 * issued `commands` commands: true while it has not. That count ends the loop only while the card issues
 * commands; a card that stops issuing them (an envelope that no longer reaches the IPAe, an event the IPAe never
 * gets) would keep the loop stepping an idle terminal or sending STATUS without end, past meson's timeout (three
 * planted faults). Method: a test loop whose end depends on what the card answers is bounded. So the terminal's
 * actions since the card's last command are bounded too (IPAE_RIG_STALL_MAX): past that, a failure and false.
 */
bool ipae_rig_more(unsigned commands);
/* The last command of this type the card issued, NULL for none. */
const ipae_logged *ipae_rig_last(uint8_t type);
/* The command a vector names, against one the card issued: tags without the comprehension required flag, the number aside. */
bool ipae_same_command(const ipae_logged *card_command, const char *vector_hex);

#endif
