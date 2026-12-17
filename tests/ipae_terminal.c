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
 * UrdOS tests: the scripted terminal of the IPAe's tests (tests/ipae_terminal.h). Its answers are the octets pySim wrote
 * (tests/data/ipae_vectors.inc), with the command number of the command they answer put in.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "ipae_terminal.h"
#include "support.h"

ipae_rig rig;

#define VECTOR(name, hex) const char name[] = hex;
IPAE_RESPONSE_ROWS(VECTOR)
IPAE_ENVELOPE_ROWS(VECTOR)
#undef VECTOR

/* The DNS answer of the defaults: an A record of the eIM's name, its ID put in at the query. */
static uint8_t default_answer[64];
static size_t default_answer_len;

void ipae_rig_reset(void)
{
    static const char a_record[] = "0001810000010001000000000365696D076578616D706C6504746573740000010001C00C000100010000012C0004C0000204";

    memset(&rig, 0, sizeof(rig));
    rig.location_after_list = true;
    /* The terminal of the IPAe's timer polling by default: no STATUS, time passes by the card's timers. */
    rig.statusless = true;
    rig.dns_servers = 2u;
    default_answer_len = hex_bytes(a_record, default_answer, sizeof(default_answer));
    rig.dns_answer = default_answer;
    rig.dns_answer_len = default_answer_len;
    memset(&ipae_tls_standin, 0, sizeof(ipae_tls_standin));
}

void ipae_rig_queue(const char *hex)
{
    if (rig.queued < IPAE_QUEUE_MAX) {
        snprintf(rig.queue[rig.queued++], sizeof(rig.queue[0]), "%s", hex);
    }
}

/* ENVELOPE (hex of the BER-TLV object) as an APDU. */
static void queue_envelope(const char *object)
{
    char text[600];

    snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(object) / 2u), object);
    ipae_rig_queue(text);
}

static void queue_data_available(size_t waiting)
{
    char object[64];
    size_t n = strlen(ENV_DATA_AVAILABLE_1);

    /* The vector's last octet is its Channel data length: 'FF' for more than 255 (TS 102 223 v18.3 clause 8.54). */
    snprintf(object, sizeof(object), "%.*s%02X", (int)(n - 2u), ENV_DATA_AVAILABLE_1, (unsigned)((waiting > 255u) ? 0xFFu : waiting));
    queue_envelope(object);
}

/* The objects of a command after Command details and Device identities, and the two. */
static const uint8_t *object_of(const ipae_logged *c, uint8_t tag, uint8_t *len)
{
    size_t at = (c->bytes[1] == 0x81u) ? 3u : 2u;

    while (at + 2u <= c->len) {
        uint8_t t = c->bytes[at];
        size_t l = c->bytes[at + 1u];
        size_t head = 2u;

        if (l == 0x81u) {
            l = c->bytes[at + 2u];
            head = 3u;
        }
        if ((t & 0x7Fu) == tag) {
            *len = (uint8_t)l;
            return &c->bytes[at + head];
        }
        at += head + l;
    }
    return NULL;
}

static unsigned send_hex(const char *hex)
{
    unsigned sw = run_hex(hex);

    rig.last_sw = sw;
    return sw;
}

/* A TERMINAL RESPONSE: the vector's data field with the command's number, and objects after it (hex). */
static void respond(const ipae_logged *c, const char *vector, const char *more)
{
    char text[1300];
    char data[1200];
    size_t n;
    unsigned sw;

    snprintf(data, sizeof(data), "%s%s", vector, more);
    /* '81 03' then the number: the third octet, characters 4 and 5. */
    snprintf(&data[4], 3, "%02X", c->bytes[(c->bytes[1] == 0x81u) ? 5u : 4u]);
    data[6] = vector[6];
    n = strlen(data) / 2u;
    snprintf(text, sizeof(text), "80140000%02X%s", (unsigned)n, data);
    sw = send_hex(text);
    if (sw != 0x9000u && (sw & 0xFF00u) != 0x9100u) {
        rig.refused++;
    }
}

/* Command details as the card sent them, with the terminal's Device identities, for a response the test makes. */
static void respond_with(const ipae_logged *c, const char *result_and_objects)
{
    char text[700];
    size_t at = (c->bytes[1] == 0x81u) ? 3u : 2u;
    char details[16];
    unsigned sw;
    size_t n;

    snprintf(details, sizeof(details), "8103%02X%02X%02X", c->bytes[at + 2u], c->bytes[at + 3u], c->bytes[at + 4u]);
    n = (strlen(details) + 8u + strlen(result_and_objects)) / 2u;
    snprintf(text, sizeof(text), "80140000%02X%s82028281%s", (unsigned)n, details, result_and_objects);
    sw = send_hex(text);
    if (sw != 0x9000u && (sw & 0xFF00u) != 0x9100u) {
        rig.refused++;
    }
}

static bool faulted(ipae_fault *f, uint8_t type)
{
    return f->kind != IPAE_FAULT_NONE && f->type == type && rig.of_type[type] == f->occurrence;
}

/* The answer of a fault, true when it was one. */
static bool answer_fault(const ipae_logged *c, uint8_t type)
{
    ipae_fault *f = faulted(&rig.fault, type) ? &rig.fault : faulted(&rig.fault2, type) ? &rig.fault2 : NULL;
    char result[16];

    if (f == NULL) {
        return false;
    }
    switch (f->kind) {
    case IPAE_FAULT_RESULT:
        if (f->has_additional) {
            snprintf(result, sizeof(result), "8302%02X%02X", f->general, f->additional);
        } else {
            snprintf(result, sizeof(result), "8301%02X", f->general);
        }
        respond_with(c, result);
        return true;
    case IPAE_FAULT_NOT_UNDERSTOOD:
        respond_with(c, "");
        return true;
    case IPAE_FAULT_UNANSWERED:
        /* Nothing: STATUS from here on, until the card stops waiting (urdos/toolkit.h URDOS_PROACTIVE_PATIENCE). */
        rig.last_sw = 0x9000u;
        return true;
    case IPAE_FAULT_NO_OBJECT:
        respond_with(c, "830100");
        return true;
    default:
        return false;
    }
}

/* The DNS server's answer to the query the card sent, its ID the query's. */
static void dns_answers(void)
{
    if (rig.dns_answer == NULL || rig.dns_answer_len > sizeof(rig.rx) || rig.query_len < 2u) {
        return;
    }
    if (rig.first_dns_silent && rig.address[3] == 53u && rig.address[0] == 192u) {
        return;
    }
    memcpy(rig.rx, rig.dns_answer, rig.dns_answer_len);
    if (rig.dns_answer_len >= 2u) {
        rig.rx[0] = rig.query[0];
        rig.rx[1] = rig.query[1];
    }
    rig.rx_len = rig.dns_answer_len;
    queue_data_available(rig.rx_len);
}

/* The next octets of a recorded server flight into the terminal's buffer, when it is empty. */
static void flight_refill(void)
{
    size_t n;

    if (rig.eim_flight == NULL || rig.rx_len != 0u || rig.eim_flight_at >= rig.eim_flight_len || rig.channel == 0u
        || rig.transport != 0x02u) {
        return;
    }
    n = rig.eim_flight_len - rig.eim_flight_at;
    if (n > sizeof(rig.rx)) {
        n = sizeof(rig.rx);
    }
    memcpy(rig.rx, &rig.eim_flight[rig.eim_flight_at], n);
    rig.eim_flight_at += n;
    rig.rx_len = n;
    queue_data_available(rig.rx_len);
}

/* Octets of a SEND DATA: the query to the DNS server, or the request to the eIM, whose answer then comes. */
static void sent_on_channel(const uint8_t *v, uint8_t n)
{
    if (rig.transport == 0x01u) {
        memcpy(rig.query, v, n);
        rig.query_len = n;
        rig.queries++;
        dns_answers();
    } else if (rig.sent_len + n <= sizeof(rig.sent)) {
        memcpy(&rig.sent[rig.sent_len], v, n);
        rig.sent_len += n;
        flight_refill();
        if (rig.eim_serve != NULL) {
            size_t taken = 0u;
            size_t n_answer = rig.eim_serve(rig.sent, rig.sent_len, &taken, &rig.rx[rig.rx_len], sizeof(rig.rx) - rig.rx_len);

            if (taken > 0u && taken <= rig.sent_len) {
                memmove(rig.sent, &rig.sent[taken], rig.sent_len - taken);
                rig.sent_len -= taken;
            }
            if (n_answer > 0u) {
                rig.rx_len += n_answer;
                queue_data_available(rig.rx_len);
            }
        }
        if (rig.eim_answer != NULL && rig.eim_request_len != 0u && rig.sent_len >= rig.eim_request_len
            && rig.eim_answer_len <= sizeof(rig.rx)) {
            memcpy(rig.rx, rig.eim_answer, rig.eim_answer_len);
            rig.rx_len = rig.eim_answer_len;
            rig.eim_request_len = 0u;
            queue_data_available(rig.rx_len);
        }
    }
}

static void answer(ipae_logged *c)
{
    size_t at = (c->bytes[1] == 0x81u) ? 3u : 2u;
    uint8_t type = c->bytes[at + 3u];
    uint8_t qualifier = c->bytes[at + 4u];
    const uint8_t *v;
    uint8_t n;
    char more[600];

    rig.of_type[type]++;
    {
        ipae_fault *f = faulted(&rig.fault, type) ? &rig.fault : faulted(&rig.fault2, type) ? &rig.fault2 : NULL;

        /* A SEND DATA the terminal says it performed did send its data, whatever objects its response leaves out. */
        if (f != NULL && type == 0x43u && (f->kind == IPAE_FAULT_NO_OBJECT || (f->kind == IPAE_FAULT_RESULT && f->general < 0x10u))) {
            v = object_of(c, 0x36u, &n);
            if (v != NULL) {
                sent_on_channel(v, n);
            }
        }
        if (answer_fault(c, type)) {
            /* A CLOSE CHANNEL closes it whatever the answer; a channel the terminal says is gone ('3A' '02', '03') is gone. */
            if (type == 0x41u && rig.channel != 0u) {
                rig.channel = 0u;
                rig.channels_closed++;
            } else if (f != NULL && f->kind == IPAE_FAULT_RESULT && f->general == 0x3Au && f->has_additional
                       && (f->additional == 0x02u || f->additional == 0x03u) && rig.channel != 0u) {
                rig.channel = 0u;
                rig.channels_closed++;
            }
            return;
        }
    }
    switch (type) {
    case 0x05u:
        respond(c, TR_SET_UP_EVENT_LIST, "");
        if (rig.location_after_list) {
            queue_envelope(ENV_LOCATION_NORMAL);
        }
        return;
    case 0x27u: {
        /* Start (qualifier '00'): the identifier and the value of clause 8.38, hours, minutes and seconds in semi-octets. */
        size_t pos = (c->bytes[1] == 0x81u) ? 3u : 2u;
        uint8_t id = 0u;
        uint32_t seconds = 0u;

        while (pos + 2u <= c->len) {
            uint8_t tag = (uint8_t)(c->bytes[pos] & 0x7Fu);
            uint8_t l = c->bytes[pos + 1u];

            if (tag == 0x24u && l == 1u) {
                id = c->bytes[pos + 2u];
            } else if (tag == 0x25u && l == 3u) {
                for (unsigned k = 0u; k < 3u; k++) {
                    uint8_t b = c->bytes[pos + 2u + k];

                    seconds = seconds * ((k == 0u) ? 1u : 60u) + (uint32_t)((b & 0x0Fu) * 10u + (b >> 4));
                }
            }
            pos += 2u + l;
        }
        if (id >= 1u && id <= 8u) {
            rig.timer_left[id] = seconds;
            rig.timer_starts[id]++;
        }
        respond(c, (id == 2u) ? TR_TIMER_START_2 : TR_TIMER_START, "");
        return;
    }
    case 0x26u:
        /* The IMEI (qualifier '01') answered with its vector, or the script's answer; any other qualifier, the date and time. */
        if (qualifier == 0x01u) {
            rig.imei_asked++;
            respond(c, (rig.imei_answer != NULL) ? rig.imei_answer : TR_PLI_IMEI, "");
            return;
        }
        /* The location (qualifier '00'), MCC 001, or the script's answer. */
        if (qualifier == 0x00u) {
            rig.place_asked++;
            respond(c, (rig.place_answer != NULL) ? rig.place_answer : TR_PLI_LOCATION, "");
            return;
        }
        respond(c, (rig.pli_answer != NULL) ? rig.pli_answer : TR_PLI_DATE_TIME, "");
        return;
    case 0x40u:
        rig.channel = 1u;
        rig.channels_opened++;
        rig.rx_len = 0u;
        if (qualifier == 0x09u) {
            /* The vector ends in two DNS server addresses of seven octets each (14 characters). */
            size_t keep = strlen(TR_OPEN_DNS_REQUEST) - (size_t)(2u - rig.dns_servers) * 14u;
            char trimmed[400];

            rig.transport = 0u;
            snprintf(trimmed, sizeof(trimmed), "%.*s", (int)keep, TR_OPEN_DNS_REQUEST);
            respond(c, trimmed, "");
            return;
        }
        v = object_of(c, 0x3Cu, &n);
        rig.transport = (v != NULL && n == 3u) ? v[0] : 0u;
        rig.port = (uint16_t)((v != NULL && n == 3u) ? (((unsigned)v[1] << 8) | v[2]) : 0u);
        v = object_of(c, 0x3Eu, &n);
        if (v != NULL && n == 5u) {
            memcpy(rig.address, &v[1], 4u);
        }
        respond(c, TR_OPEN_CHANNEL, "");
        return;
    case 0x43u:
        v = object_of(c, 0x36u, &n);
        respond(c, TR_SEND_DATA, "");
        if (v == NULL) {
            return;
        }
        sent_on_channel(v, n);
        return;
    case 0x42u: {
        size_t ask;
        size_t give;
        size_t k;
        size_t w = 0u;

        v = object_of(c, 0x37u, &n);
        ask = (v != NULL && n == 1u) ? v[0] : 0u;
        give = (ask < rig.rx_len) ? ask : rig.rx_len;
        w += (size_t)snprintf(&more[w], sizeof(more) - w, "B6%s%02X", (give >= 0x80u) ? "81" : "", (unsigned)give);
        for (k = 0u; k < give; k++) {
            w += (size_t)snprintf(&more[w], sizeof(more) - w, "%02X", rig.rx[k]);
        }
        memmove(rig.rx, &rig.rx[give], rig.rx_len - give);
        rig.rx_len -= give;
        snprintf(&more[w], sizeof(more) - w, "B701%02X", (unsigned)((rig.rx_len > 255u) ? 0xFFu : rig.rx_len));
        respond(c, TR_RECEIVE_HEAD, more);
        flight_refill();
        return;
    }
    case 0x41u:
        rig.channel = 0u;
        rig.channels_closed++;
        rig.rx_len = 0u;
        respond(c, TR_CLOSE_CHANNEL, "");
        return;
    default:
        /* As the rig answers what it does not serve: performed. */
        respond_with(c, "830100");
        return;
    }
}

void ipae_rig_step(void)
{
    rig.stalled++;
    if ((rig.last_sw & 0xFF00u) == 0x9100u) {
        char fetch[16];
        ipae_logged *c = &rig.log[rig.commands % IPAE_LOG_MAX];

        snprintf(fetch, sizeof(fetch), "80120000%02X", rig.last_sw & 0xFFu);
        /* out_len counts the status word as well. */
        if (run_hex(fetch) != 0x9000u || out_len <= 2u || out_len - 2u > sizeof(c->bytes)) {
            rig.last_sw = 0x9000u;
            return;
        }
        memcpy(c->bytes, out, out_len - 2u);
        c->len = (uint8_t)(out_len - 2u);
        rig.commands++;
        rig.stalled = 0u;
        answer(c);
        return;
    }
    if (rig.queued > 0u) {
        char text[600];
        unsigned sw;
        unsigned i;

        snprintf(text, sizeof(text), "%s", rig.queue[0]);
        for (i = 1u; i < rig.queued; i++) {
            memcpy(rig.queue[i - 1u], rig.queue[i], sizeof(rig.queue[0]));
        }
        rig.queued--;
        sw = send_hex(text);
        if (strncmp(text, "80C2", 4) == 0) {
            rig.envelopes++;
            if (sw != 0x9000u && (sw & 0xFF00u) != 0x9100u) {
                rig.refused++;
            }
        }
        return;
    }
    /*
     * A card that waits for a TERMINAL RESPONSE the terminal never sends (IPAE_FAULT_UNANSWERED) is polled with STATUS
     * until it stops waiting (urdos/toolkit.h URDOS_PROACTIVE_PATIENCE), as a terminal does; the IPAe takes no turn from it.
     */
    if (rig.statusless && card.proactive.state == URDOS_PROACTIVE_IDLE) {
        unsigned id = 0u;
        unsigned t;

        for (t = 1u; t <= 8u; t++) {
            if (rig.timer_left[t] != 0u && (id == 0u || rig.timer_left[t] < rig.timer_left[id])) {
                id = t;
            }
        }
        if (id == 0u || (id != 1u && id != 2u)) {
            rig.idle++;
            return;
        }
        /* Time passes to that timer's end: the others run down by as much; it expires, and the terminal deactivates it. */
        for (t = 1u; t <= 8u; t++) {
            if (t != id && rig.timer_left[t] != 0u) {
                rig.timer_left[t] = (rig.timer_left[t] > rig.timer_left[id]) ? rig.timer_left[t] - rig.timer_left[id] : 1u;
            }
        }
        rig.timer_left[id] = 0u;
        rig.expiries[id]++;
        queue_envelope((id == 1u) ? ENV_TIMER_1 : ENV_TIMER_2);
        ipae_rig_step();
        return;
    }
    rig.statuses++;
    (void)send_hex("80F2000C");
}

unsigned ipae_rig_run(unsigned max, bool (*until)(void))
{
    unsigned i;

    for (i = 0u; i < max; i++) {
        if (until != NULL && until()) {
            return i;
        }
        ipae_rig_step();
    }
    return i;
}

bool ipae_rig_more(unsigned commands)
{
    if (rig.commands >= commands) {
        return false;
    }
    if (rig.stalled > IPAE_RIG_STALL_MAX) {
        URDOS_TEST_FAIL("FAILED ipae_rig_more: %u actions of the terminal since the card's last command (%u of %u): the card "
                        "stopped issuing commands\n", rig.stalled, rig.commands, commands);
        return false;
    }
    return true;
}

const ipae_logged *ipae_rig_last(uint8_t type)
{
    unsigned i;
    unsigned first = (rig.commands > IPAE_LOG_MAX) ? rig.commands - IPAE_LOG_MAX : 0u;

    for (i = rig.commands; i > first; i--) {
        const ipae_logged *c = &rig.log[(i - 1u) % IPAE_LOG_MAX];
        size_t at = (c->bytes[1] == 0x81u) ? 3u : 2u;

        if (c->len > at + 4u && c->bytes[at + 3u] == type) {
            return c;
        }
    }
    return NULL;
}

bool ipae_same_command(const ipae_logged *c, const char *vector_hex)
{
    uint8_t v[256];
    size_t n = hex_bytes(vector_hex, v, sizeof(v));
    size_t i;
    size_t at;

    if (c == NULL || n != c->len) {
        return false;
    }
    /* Walk both as BER-TLV of one-octet tags and lengths: the tag compared without b8 (COMPREHENSION-TLV's flag), the
     * command number (the third octet of Command details) not compared. */
    at = (v[1] == 0x81u) ? 3u : 2u;
    if (memcmp(v, c->bytes, at) != 0) {
        return false;
    }
    while (at + 2u <= n) {
        size_t head = (v[at + 1u] == 0x81u) ? 3u : 2u;
        size_t l = (head == 3u) ? v[at + 2u] : v[at + 1u];

        if ((v[at] & 0x7Fu) != (c->bytes[at] & 0x7Fu) || memcmp(&v[at + 1u], &c->bytes[at + 1u], head - 1u) != 0) {
            return false;
        }
        for (i = 0u; i < l; i++) {
            bool number = (v[at] & 0x7Fu) == 0x01u && i == 0u;

            if (!number && v[at + head + i] != c->bytes[at + head + i]) {
                return false;
            }
        }
        at += head + l;
    }
    return at == n;
}
