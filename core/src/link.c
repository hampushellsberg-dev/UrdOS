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

/* UrdOS: the frames of the link between urdos-host and the card on a board (docs/usb-link.md). */
#include "urdos/link.h"

#include <string.h>

#include "urdos/atr.h"
#include "urdos/selftest.h"

/*
 * Every payload the receiver takes is a command the transports carry, an extended one
 * included, every answer fits a payload, and the length goes in the frame's two octets.
 */
_Static_assert(URDOS_LINK_PAYLOAD_MAX <= URDOS_EXT_COMMAND_MAX, "a link payload is at most a command APDU of extended length");
_Static_assert(URDOS_EXT_RESPONSE_MAX <= URDOS_LINK_PAYLOAD_MAX, "a response APDU of extended length fits a link payload");
_Static_assert(URDOS_LINK_PAYLOAD_MAX <= 0xFFFFu, "the frame's length is two octets");

enum {
    RX_HUNT = 0,
    RX_TYPE,
    RX_SEQUENCE,
    RX_LENGTH_HIGH,
    RX_LENGTH_LOW,
    RX_PAYLOAD,
    RX_CHECK_HIGH,
    RX_CHECK_LOW
};

uint16_t urdos_link_crc(uint16_t crc, const uint8_t *data, size_t len)
{
    uint32_t value = crc;
    size_t i;

    /*
     * In 32-bit unsigned arithmetic, so that no step goes through a signed int. Bits above the
     * sixteenth never reach the low sixteen (they only move up), and the result is those.
     */
    for (i = 0u; i < len; i++) {
        unsigned bit;

        value ^= (uint32_t)data[i] << 8;
        for (bit = 0u; bit < 8u; bit++) {
            value = ((value & 0x8000u) != 0u) ? ((value << 1) ^ 0x1021u) : (value << 1);
        }
    }
    return (uint16_t)(value & 0xFFFFu);
}

size_t urdos_link_encode(const urdos_link_frame *frame, uint8_t *out, size_t cap)
{
    size_t total = (size_t)frame->length + URDOS_LINK_OVERHEAD;
    uint16_t crc;

    if (frame->length > URDOS_LINK_PAYLOAD_MAX || cap < total) {
        return 0u;
    }
    out[0] = URDOS_LINK_START;
    out[1] = frame->type;
    out[2] = frame->sequence;
    out[3] = (uint8_t)(frame->length >> 8);
    out[4] = (uint8_t)(frame->length & 0xFFu);
    memcpy(&out[5], frame->payload, frame->length);
    crc = urdos_link_crc(0xFFFFu, &out[1], (size_t)frame->length + 4u);
    out[5u + frame->length] = (uint8_t)(crc >> 8);
    out[6u + frame->length] = (uint8_t)(crc & 0xFFu);
    return total;
}

void urdos_link_rx_reset(urdos_link_rx *rx)
{
    memset(rx, 0, sizeof(*rx));
    rx->state = RX_HUNT;
}

/* What a refused frame cost: its octets so far, the start octet included. */
static void refuse(urdos_link_rx *rx, uint32_t octets)
{
    rx->refused++;
    rx->dropped += octets;
    rx->state = RX_HUNT;
}

bool urdos_link_rx_idle(const urdos_link_rx *rx)
{
    return rx->state == RX_HUNT;
}

bool urdos_link_rx_octet(urdos_link_rx *rx, uint8_t octet)
{
    switch (rx->state) {
    case RX_HUNT:
        if (octet == URDOS_LINK_START) {
            rx->crc = 0xFFFFu;
            rx->state = RX_TYPE;
        } else {
            rx->dropped++;
        }
        return false;
    case RX_TYPE:
        rx->frame.type = octet;
        rx->state = RX_SEQUENCE;
        break;
    case RX_SEQUENCE:
        rx->frame.sequence = octet;
        rx->state = RX_LENGTH_HIGH;
        break;
    case RX_LENGTH_HIGH:
        rx->frame.length = (uint16_t)(octet << 8);
        rx->state = RX_LENGTH_LOW;
        break;
    case RX_LENGTH_LOW:
        rx->frame.length = (uint16_t)(rx->frame.length | octet);
        if (rx->frame.length > URDOS_LINK_PAYLOAD_MAX) {
            refuse(rx, 5u);
            return false;
        }
        rx->at = 0u;
        rx->state = (rx->frame.length == 0u) ? RX_CHECK_HIGH : RX_PAYLOAD;
        break;
    case RX_PAYLOAD:
        rx->frame.payload[rx->at++] = octet;
        if (rx->at == rx->frame.length) {
            rx->state = RX_CHECK_HIGH;
        }
        break;
    case RX_CHECK_HIGH:
        rx->check = (uint16_t)(octet << 8);
        rx->state = RX_CHECK_LOW;
        return false;
    case RX_CHECK_LOW:
    default:
        rx->check = (uint16_t)(rx->check | octet);
        if (rx->check != rx->crc) {
            refuse(rx, URDOS_LINK_OVERHEAD + (uint32_t)rx->frame.length);
            return false;
        }
        rx->state = RX_HUNT;
        return true;
    }
    rx->crc = urdos_link_crc(rx->crc, &octet, 1u);
    return false;
}

static void error(urdos_link_frame *answer, uint8_t code)
{
    answer->type = URDOS_LINK_ERROR;
    answer->length = 1u;
    answer->payload[0] = code;
}

void urdos_link_answer(urdos_card *card, const char *name, const urdos_link_frame *request, urdos_link_frame *answer)
{
    size_t n;

    answer->sequence = request->sequence;
    answer->type = (uint8_t)(request->type | URDOS_LINK_ANSWER);
    answer->length = 0u;
    /* Only an APDU carries a payload, and a self-test one octet that asks for the last report. */
    if (request->type == URDOS_LINK_SELF_TEST) {
        urdos_selftest_report report;
        const urdos_selftest_report *give = &report;

        if (request->length == 0u) {
            (void)urdos_selftest_run(card, URDOS_SELFTEST_ALL, &urdos_selftest_builtin, &report);
        } else if (request->length == 1u && request->payload[0] == URDOS_LINK_SELF_TEST_LAST) {
            give = urdos_selftest_last();
        } else {
            error(answer, URDOS_LINK_REFUSED);
            return;
        }
        answer->length = (uint16_t)urdos_selftest_encode(give, answer->payload, URDOS_LINK_PAYLOAD_MAX);
        return;
    }
    if (request->type != URDOS_LINK_APDU && request->length != 0u) {
        error(answer, URDOS_LINK_REFUSED);
        return;
    }
    switch (request->type) {
    case URDOS_LINK_HELLO: {
        /*
         * A greeting starts a host's session. The board can not see the last host go, so the
         * card is switched off here: a new host finds it as a card in its own process starts.
         */
        size_t atr;

        urdos_card_power_off(card);
        atr = urdos_card_atr(card, &answer->payload[2], URDOS_ATR_MAX);
        size_t room = URDOS_LINK_PAYLOAD_MAX - 2u - atr;

        answer->payload[0] = URDOS_LINK_VERSION;
        answer->payload[1] = (uint8_t)atr;
        n = strlen(name);
        if (n > room) {
            n = room;
        }
        memcpy(&answer->payload[2u + atr], name, n);
        answer->length = (uint16_t)(2u + atr + n);
        return;
    }
    case URDOS_LINK_POWER_ON:
        urdos_card_power_on(card);
        answer->length = (uint16_t)urdos_card_atr(card, answer->payload, URDOS_ATR_MAX);
        return;
    case URDOS_LINK_POWER_OFF:
        urdos_card_power_off(card);
        return;
    case URDOS_LINK_RESET:
        /* A warm reset is of a card that has its supply. */
        if (!card->powered) {
            error(answer, URDOS_LINK_NO_POWER);
            return;
        }
        urdos_card_reset(card);
        answer->length = (uint16_t)urdos_card_atr(card, answer->payload, URDOS_ATR_MAX);
        return;
    case URDOS_LINK_APDU:
        if (!card->powered) {
            error(answer, URDOS_LINK_NO_POWER);
            return;
        }
        answer->length = (uint16_t)urdos_card_apdu(card, request->payload, request->length, answer->payload, URDOS_LINK_PAYLOAD_MAX);
        return;
    default:
        error(answer, URDOS_LINK_REFUSED);
        return;
    }
}
