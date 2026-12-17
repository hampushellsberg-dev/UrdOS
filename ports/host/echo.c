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
 * UrdOS: the BIP echo, a test application of the host port (ports/host/echo.h).
 *
 * One step at a time, each command from the echo's turn after the outcome of the one before it
 * (TS 102 223 v18.3 clauses 6.4.27 to 6.4.31): OPEN CHANNEL on Location status with normal service,
 * GET CHANNEL STATUS, SEND DATA of the 64 bytes, RECEIVE DATA on Data available until all of it is back,
 * CLOSE CHANNEL. A Channel status event of a dropped link ends it; one of a link established is nothing.
 */
#include <stdio.h>
#include <string.h>

#include "echo.h"
#include "urdos/card.h"
#include "urdos/cat.h"
#include "urdos/ctlv.h"

_Static_assert(URDOS_ECHO_ADDRESS_0 == 127u, "the echo talks to a loopback address (127.0.0.0/8) and to nothing else");

static const uint8_t echo_events[] = { URDOS_CAT_EVENT_LOCATION_STATUS, URDOS_CAT_EVENT_DATA_AVAILABLE, URDOS_CAT_EVENT_CHANNEL_STATUS };
static urdos_echo_state echo;

/* Clause 8.27: '00' is normal service. */
#define NORMAL_SERVICE 0x00u

/* The 64 bytes: 'E', then 01 to 3F. The first is no record type of TLS ('14' to '18'). */
static uint8_t payload_byte(uint16_t at)
{
    return (at == 0u) ? (uint8_t)'E' : (uint8_t)at;
}

void urdos_echo_reset(void)
{
    memset(&echo, 0, sizeof(echo));
}

const urdos_echo_state *urdos_echo_now(void)
{
    return &echo;
}

static void verdict(uint8_t what, uint8_t next)
{
    if (echo.verdict == URDOS_ECHO_NONE) {
        echo.verdict = what;
        echo.failed_at = echo.step;
    }
    echo.step = next;
    echo.issued = false;
}

/* A verdict that ends the echo; the channel is closed when there is one. */
static void end(uint8_t what)
{
    verdict(what, (echo.channel != 0u) ? URDOS_ECHO_CLOSING : URDOS_ECHO_DONE);
}

static void step(uint8_t next)
{
    echo.step = next;
    echo.issued = false;
}

/* The Channel status of the echo's channel in objects (every '38' object is looked at): its two bytes. */
static bool own_channel_status(const uint8_t *objects, uint16_t len, uint8_t status[2])
{
    uint16_t at = 0u;
    urdos_ctlv item;

    while (objects != NULL && urdos_ctlv_next(objects, len, &at, &item) == URDOS_CTLV_OK) {
        if (!item.three_byte && item.tag == URDOS_CAT_TAG_CHANNEL_STATUS && item.len == 2u
            && (item.value[0] & 0x07u) == echo.channel) {
            status[0] = item.value[0];
            status[1] = item.value[1];
            return true;
        }
    }
    return false;
}

static void on_profile(urdos_card *card)
{
    (void)card;
    /* A new CAT session of the terminal: whatever channel the echo had is the old session's. */
    urdos_echo_reset();
}

static urdos_sw on_event(urdos_card *card, uint8_t event, const uint8_t *objects, uint16_t len)
{
    const uint8_t *value;
    uint16_t value_len;
    uint8_t status[2];

    if (event == URDOS_CAT_EVENT_LOCATION_STATUS && echo.step == URDOS_ECHO_WAITING && echo.verdict == URDOS_ECHO_NONE
        && urdos_cat_object(objects, len, URDOS_CAT_TAG_LOCATION_STATUS, &value, &value_len) && value_len == 1u
        && value[0] == NORMAL_SERVICE) {
        /* Without Data available the echo would wait for its bytes for ever. */
        if ((card->toolkit.registered & ((uint64_t)1u << URDOS_CAT_EVENT_DATA_AVAILABLE)) == 0u) {
            end(URDOS_ECHO_CANNOT);
        } else {
            step(URDOS_ECHO_OPENING);
        }
    } else if (event == URDOS_CAT_EVENT_DATA_AVAILABLE && echo.step == URDOS_ECHO_AWAITING && own_channel_status(objects, len, status)
               && urdos_cat_object(objects, len, URDOS_CAT_TAG_CHANNEL_DATA_LENGTH, &value, &value_len) && value_len == 1u
               && value[0] != 0u) {
        echo.left = value[0];
        step(URDOS_ECHO_RECEIVING);
    } else if (event == URDOS_CAT_EVENT_CHANNEL_STATUS && echo.channel != 0u && echo.step != URDOS_ECHO_DONE
               && own_channel_status(objects, len, status) && status[1] == URDOS_CAT_CHANNEL_LINK_DROPPED) {
        /* The channel is gone: nothing to close. */
        echo.channel = 0u;
        verdict(URDOS_ECHO_DROPPED, URDOS_ECHO_DONE);
    }
    return URDOS_SW_OK;
}

/* The type of command each step issues (TS 102 223 v18.3 clause 9.4); 0 for a step that issues none. */
static uint8_t step_command(uint8_t at)
{
    switch (at) {
    case URDOS_ECHO_OPENING:
        return URDOS_CAT_OPEN_CHANNEL;
    case URDOS_ECHO_STATUS:
        return URDOS_CAT_GET_CHANNEL_STATUS;
    case URDOS_ECHO_SENDING:
        return URDOS_CAT_SEND_DATA;
    case URDOS_ECHO_RECEIVING:
        return URDOS_CAT_RECEIVE_DATA;
    case URDOS_ECHO_CLOSING:
        return URDOS_CAT_CLOSE_CHANNEL;
    default:
        return 0u;
    }
}

static void on_outcome(urdos_card *card, const uint8_t *response, uint16_t len)
{
    const urdos_proactive_outcome *outcome = &card->proactive.outcome;
    bool performed = outcome->kind == URDOS_OUTCOME_ANSWERED && outcome->has_result
                     && urdos_cat_result_class_of(outcome->general) == URDOS_CAT_RESULT_PERFORMED;
    const uint8_t *value;
    uint16_t value_len;
    uint8_t status[2];
    uint16_t i;

    /* The end of a command this echo has out: one of an earlier CAT session (the echo started over since) is not. */
    if (!echo.issued || outcome->type != step_command(echo.step)) {
        return;
    }
    if (echo.step == URDOS_ECHO_CLOSING) {
        /* Whatever the terminal answered, the echo is done with the channel. */
        echo.channel = 0u;
        step(URDOS_ECHO_DONE);
        return;
    }
    if (!performed) {
        echo.kind = outcome->kind;
        echo.general = outcome->has_result ? outcome->general : 0u;
        echo.additional = (outcome->additional_len > 0u) ? outcome->additional[0] : 0u;
        /* A BIP error as clause 8.12.11 has the UICC read it. */
        if (outcome->has_result && outcome->general == 0x3Au) {
            echo.additional = urdos_cat_bip_error_of(echo.additional);
        }
        end(URDOS_ECHO_ENDED);
        return;
    }
    switch (echo.step) {
    case URDOS_ECHO_OPENING:
        /* Clause 8.56: the channel identifier in bits 1 to 3, the link in bit 8 (packet data service bearer). */
        if (!urdos_cat_object(response, len, URDOS_CAT_TAG_CHANNEL_STATUS, &value, &value_len) || value_len != 2u
            || (value[0] & 0x07u) == 0u) {
            end(URDOS_ECHO_NO_LINK);
            return;
        }
        echo.channel = value[0] & 0x07u;
        if ((value[0] & 0x80u) == 0u) {
            end(URDOS_ECHO_NO_LINK);
            return;
        }
        /* Result '07' may grant less than was asked for (clause 6.4.27): less than the echo is no echo. */
        if (urdos_cat_object(response, len, URDOS_CAT_TAG_BUFFER_SIZE, &value, &value_len)
            && (value_len != 2u || ((unsigned)value[0] << 8 | (unsigned)value[1]) < URDOS_ECHO_LEN)) {
            end(URDOS_ECHO_NO_LINK);
            return;
        }
        step(URDOS_ECHO_STATUS);
        break;
    case URDOS_ECHO_STATUS:
        if (!own_channel_status(response, len, status) || (status[0] & 0x80u) == 0u) {
            end(URDOS_ECHO_NO_LINK);
            return;
        }
        step(URDOS_ECHO_SENDING);
        break;
    case URDOS_ECHO_SENDING:
        step(URDOS_ECHO_AWAITING);
        break;
    case URDOS_ECHO_RECEIVING:
        echo.reads++;
        if (urdos_cat_object(response, len, URDOS_CAT_TAG_CHANNEL_DATA, &value, &value_len)) {
            for (i = 0u; i < value_len; i++) {
                if (echo.received >= URDOS_ECHO_LEN) {
                    end(URDOS_ECHO_LONG);
                    return;
                }
                if (value[i] != payload_byte(echo.received)) {
                    end(URDOS_ECHO_DIFFERENT);
                    return;
                }
                echo.received++;
            }
        }
        echo.left = (urdos_cat_object(response, len, URDOS_CAT_TAG_CHANNEL_DATA_LENGTH, &value, &value_len) && value_len == 1u)
                        ? value[0]
                        : 0u;
        if (echo.received == URDOS_ECHO_LEN && echo.left == 0u) {
            end(URDOS_ECHO_EQUAL);
        } else if (echo.received == URDOS_ECHO_LEN) {
            end(URDOS_ECHO_LONG);
        } else if (echo.reads >= URDOS_ECHO_READS) {
            end(URDOS_ECHO_SHORT);
        } else {
            /* More waits: read it. Nothing waits: the terminal says so by Data available when it comes. */
            step(echo.left != 0u ? URDOS_ECHO_RECEIVING : URDOS_ECHO_AWAITING);
        }
        break;
    default:
        break;
    }
}

static void run(urdos_card *card)
{
    static const uint8_t address[4] = { URDOS_ECHO_ADDRESS_0, URDOS_ECHO_ADDRESS_1, URDOS_ECHO_ADDRESS_2, URDOS_ECHO_ADDRESS_3 };
    uint8_t data[URDOS_ECHO_LEN];
    uint16_t i;
    uint16_t want;
    bool issued = false;

    if (echo.issued) {
        return;
    }
    switch (echo.step) {
    case URDOS_ECHO_OPENING:
        issued = urdos_cat_open_channel(card, URDOS_ECHO_ID, URDOS_CAT_TRANSPORT_TCP_CLIENT_REMOTE, address, URDOS_ECHO_PORT,
                                        URDOS_ECHO_BUFFER);
        break;
    case URDOS_ECHO_STATUS:
        issued = urdos_cat_get_channel_status(card, URDOS_ECHO_ID);
        break;
    case URDOS_ECHO_SENDING:
        for (i = 0u; i < URDOS_ECHO_LEN; i++) {
            data[i] = payload_byte(i);
        }
        issued = urdos_cat_send_data(card, URDOS_ECHO_ID, echo.channel, data, URDOS_ECHO_LEN);
        break;
    case URDOS_ECHO_RECEIVING:
        want = (uint16_t)(URDOS_ECHO_LEN - echo.received);
        if (echo.left < want) {
            want = echo.left;
        }
        issued = urdos_cat_receive_data(card, URDOS_ECHO_ID, echo.channel, (uint8_t)want);
        break;
    case URDOS_ECHO_CLOSING:
        issued = urdos_cat_close_channel(card, URDOS_ECHO_ID, echo.channel);
        if (issued) {
            echo.issued = true;
        } else {
            echo.channel = 0u;
            step(URDOS_ECHO_DONE);
        }
        return;
    default:
        return;
    }
    if (issued) {
        echo.issued = true;
    } else {
        end(URDOS_ECHO_CANNOT);
    }
}

const urdos_toolkit_application urdos_echo_application = {
    URDOS_ECHO_ID, echo_events, sizeof(echo_events), 0u, on_profile, on_outcome, on_event, NULL, run, NULL,
    NULL,
};
const urdos_toolkit_application *const urdos_echo_applications[] = { &urdos_echo_application, NULL };

static const char *const step_names[] = {
    "normal service", "OPEN CHANNEL", "GET CHANNEL STATUS", "SEND DATA", "Data available", "RECEIVE DATA", "CLOSE CHANNEL", "done",
};

size_t urdos_echo_describe(char *out, size_t cap)
{
    const char *at = step_names[(echo.failed_at < URDOS_ECHO_DONE) ? echo.failed_at : URDOS_ECHO_DONE];
    int n;

    switch (echo.verdict) {
    case URDOS_ECHO_NONE:
        n = snprintf(out, cap, "waiting for %s%s, %u of %u bytes back", step_names[(echo.step <= URDOS_ECHO_DONE) ? echo.step : 0],
                     (echo.issued ? " (its answer)" : ""), (unsigned)echo.received, (unsigned)URDOS_ECHO_LEN);
        break;
    case URDOS_ECHO_EQUAL:
        n = snprintf(out, cap, "%u of %u bytes back and equal", (unsigned)echo.received, (unsigned)URDOS_ECHO_LEN);
        break;
    case URDOS_ECHO_ENDED:
        n = snprintf(out, cap, "%s ended with result %02X %02X (outcome %u)", at, (unsigned)echo.general, (unsigned)echo.additional,
                     (unsigned)echo.kind);
        break;
    default: {
        static const char *const verdicts[] = { "", "", "a byte that differs", "more than sent", "not all back",
                                                "the link dropped", "no link", "", "not offered by the terminal" };
        n = snprintf(out, cap, "%s at %s, %u of %u bytes back", verdicts[(echo.verdict <= URDOS_ECHO_CANNOT) ? echo.verdict : 0], at,
                     (unsigned)echo.received, (unsigned)URDOS_ECHO_LEN);
        break;
    }
    }
    if (echo.verdict != URDOS_ECHO_NONE && echo.step != URDOS_ECHO_DONE && n > 0 && (size_t)n < cap) {
        int more = snprintf(out + n, cap - (size_t)n, "; CLOSE CHANNEL to come");
        n = (more > 0) ? n + more : n;
    }
    return (n < 0) ? 0u : (((size_t)n < cap) ? (size_t)n : cap - 1u);
}
