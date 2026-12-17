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

/* UrdOS tests: the frames of the link between urdos-host and the card on a board (docs/usb-link.md). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "check.h"
#include "urdos/atr.h"
#include "urdos/card.h"
#include "urdos/link.h"
#include "support.h"

/* CRC-16/CCITT-FALSE: the CRC of the nine octets "123456789" is its check value, '29B1'. */
static void test_link_crc(void)
{
    CHECK_EQ_U(urdos_link_crc(0xFFFFu, (const uint8_t *)"123456789", 9u), 0x29B1u);
    CHECK_EQ_U(urdos_link_crc(0xFFFFu, (const uint8_t *)"", 0u), 0xFFFFu);
    /* Carried on from one piece to the next, it is the CRC of the whole. */
    CHECK_EQ_U(urdos_link_crc(urdos_link_crc(0xFFFFu, (const uint8_t *)"1234", 4u), (const uint8_t *)"56789", 5u), 0x29B1u);
}

/* The octets of two frames, with checks computed by another implementation of the same CRC (Python's binascii.crc_hqx). */
static void test_link_encode(void)
{
    static const uint8_t hello[] = { 0xA5, 0x01, 0x01, 0x00, 0x00, 0xC5, 0x44 };
    static const uint8_t answer[] = { 0xA5, 0x81, 0x07, 0x00, 0x06, 0x01, 'b', 'o', 'a', 'r', 'd', 0x01, 0x47 };
    static urdos_link_frame frame;
    static uint8_t octets[URDOS_LINK_FRAME_MAX + 1u];

    memset(&frame, 0, sizeof(frame));
    frame.type = URDOS_LINK_HELLO;
    frame.sequence = 0x01u;
    CHECK_EQ_U(urdos_link_encode(&frame, octets, sizeof(octets)), sizeof(hello));
    CHECK(memcmp(octets, hello, sizeof(hello)) == 0);
    frame.type = URDOS_LINK_HELLO | URDOS_LINK_ANSWER;
    frame.sequence = 0x07u;
    frame.length = 6u;
    memcpy(frame.payload, "\x01" "board", 6u);
    CHECK_EQ_U(urdos_link_encode(&frame, octets, sizeof(octets)), sizeof(answer));
    CHECK(memcmp(octets, answer, sizeof(answer)) == 0);
    /* Room for all but the last octet is no room. */
    CHECK_EQ_U(urdos_link_encode(&frame, octets, sizeof(answer) - 1u), 0u);
    /* The longest payload, and one octet more. */
    frame.length = URDOS_LINK_PAYLOAD_MAX;
    CHECK_EQ_U(urdos_link_encode(&frame, octets, sizeof(octets)), URDOS_LINK_FRAME_MAX);
    frame.length = URDOS_LINK_PAYLOAD_MAX + 1u;
    CHECK_EQ_U(urdos_link_encode(&frame, octets, sizeof(octets)), 0u);
}

/* Octets into a receiver: the number of frames it completed; the last one in *last. */
static unsigned feed(urdos_link_rx *rx, const uint8_t *octets, size_t len, urdos_link_frame *last)
{
    unsigned frames = 0u;

    for (size_t i = 0; i < len; i++) {
        if (urdos_link_rx_octet(rx, octets[i])) {
            *last = rx->frame;
            frames++;
        }
    }
    return frames;
}

static size_t frame_of(uint8_t type, uint8_t sequence, uint16_t length, uint8_t fill, uint8_t *into, size_t cap)
{
    static urdos_link_frame frame;

    frame.type = type;
    frame.sequence = sequence;
    frame.length = length;
    memset(frame.payload, fill, length);
    return urdos_link_encode(&frame, into, cap);
}

static void test_link_receiver(void)
{
    static urdos_link_rx rx;
    static urdos_link_frame got;
    static uint8_t octets[4u * URDOS_LINK_FRAME_MAX];
    static const uint16_t lengths[] = { 0u, 1u, 2u, 255u, URDOS_LINK_PAYLOAD_MAX };
    size_t n;
    size_t m;

    /* Every length, whole: the frame as it was sent. */
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        urdos_link_rx_reset(&rx);
        n = frame_of(URDOS_LINK_APDU, (uint8_t)i, lengths[i], (uint8_t)(0x30u + i), octets, sizeof(octets));
        CHECK_EQ_U(feed(&rx, octets, n, &got), 1u);
        CHECK_EQ_U(got.type, URDOS_LINK_APDU);
        CHECK_EQ_U(got.sequence, i);
        CHECK_EQ_U(got.length, lengths[i]);
        CHECK(lengths[i] == 0u || (got.payload[0] == 0x30u + i && got.payload[lengths[i] - 1u] == 0x30u + i));
        CHECK_EQ_U(rx.dropped, 0u);
        CHECK_EQ_U(rx.refused, 0u);
    }
    /* Octets before a frame that are no start octet are passed over and counted. */
    urdos_link_rx_reset(&rx);
    octets[0] = 0x00u;
    octets[1] = 0xFFu;
    octets[2] = 0x5Au;
    n = 3u + frame_of(URDOS_LINK_POWER_ON, 0x11u, 0u, 0u, octets + 3, sizeof(octets) - 3u);
    CHECK_EQ_U(feed(&rx, octets, n, &got), 1u);
    CHECK_EQ_U(got.sequence, 0x11u);
    CHECK_EQ_U(rx.dropped, 3u);
    /* A check that does not match: the frame is refused and the next one is taken. */
    urdos_link_rx_reset(&rx);
    n = frame_of(URDOS_LINK_APDU, 0x21u, 4u, 0x00u, octets, sizeof(octets));
    octets[n - 1u] ^= 0x01u;
    m = frame_of(URDOS_LINK_APDU, 0x22u, 4u, 0x00u, octets + n, sizeof(octets) - n);
    CHECK_EQ_U(feed(&rx, octets, n + m, &got), 1u);
    CHECK_EQ_U(got.sequence, 0x22u);
    CHECK_EQ_U(rx.refused, 1u);
    CHECK_EQ_U(rx.dropped, URDOS_LINK_OVERHEAD + 4u);
    /* A changed payload octet is caught by the check as well. */
    urdos_link_rx_reset(&rx);
    n = frame_of(URDOS_LINK_APDU, 0x23u, 4u, 0x00u, octets, sizeof(octets));
    octets[6] ^= 0x80u;
    CHECK_EQ_U(feed(&rx, octets, n, &got), 0u);
    CHECK_EQ_U(rx.refused, 1u);
    /* A length above the most: refused at the length, and the frame after it is found. */
    urdos_link_rx_reset(&rx);
    octets[0] = URDOS_LINK_START;
    octets[1] = URDOS_LINK_APDU;
    octets[2] = 0x31u;
    octets[3] = (uint8_t)((URDOS_LINK_PAYLOAD_MAX + 1u) >> 8);
    octets[4] = (uint8_t)((URDOS_LINK_PAYLOAD_MAX + 1u) & 0xFFu);
    n = 5u + frame_of(URDOS_LINK_RESET, 0x32u, 0u, 0u, octets + 5, sizeof(octets) - 5u);
    CHECK_EQ_U(feed(&rx, octets, n, &got), 1u);
    CHECK_EQ_U(got.sequence, 0x32u);
    CHECK_EQ_U(rx.refused, 1u);
    CHECK_EQ_U(rx.dropped, 5u);
    /* Two frames back to back, and a frame that stops part way: nothing comes of the part. */
    urdos_link_rx_reset(&rx);
    n = frame_of(URDOS_LINK_APDU, 0x41u, 2u, 0x00u, octets, sizeof(octets));
    n += frame_of(URDOS_LINK_APDU, 0x42u, 3u, 0x00u, octets + n, sizeof(octets) - n);
    CHECK_EQ_U(feed(&rx, octets, n, &got), 2u);
    CHECK_EQ_U(got.sequence, 0x42u);
    m = frame_of(URDOS_LINK_APDU, 0x43u, 3u, 0x00u, octets, sizeof(octets));
    CHECK_EQ_U(feed(&rx, octets, m - 1u, &got), 0u);
    CHECK_EQ_U(got.sequence, 0x42u);
}

/* One request of no payload to the card; the answer. */
static urdos_link_frame ask(uint8_t type, uint8_t sequence)
{
    static urdos_link_frame request;
    urdos_link_frame answer;

    memset(&request, 0, sizeof(request));
    request.type = type;
    request.sequence = sequence;
    urdos_link_answer(&card, "board", &request, &answer);
    return answer;
}

static bool error_is(const urdos_link_frame *answer, uint8_t sequence, uint8_t code)
{
    return answer->type == URDOS_LINK_ERROR && answer->sequence == sequence && answer->length == 1u && answer->payload[0] == code;
}

static void test_link_answer(void)
{
    static urdos_link_frame request;
    static urdos_link_frame answer;
    static const uint8_t select_mf[] = { 0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00 };
    static char long_name[URDOS_LINK_PAYLOAD_MAX + 8u];
    uint8_t atr[URDOS_ATR_MAX];
    uint8_t direct[URDOS_RESPONSE_MAX + 2u];
    size_t atr_len;
    size_t n;

    fresh();
    atr_len = urdos_card_atr(&card, atr, sizeof(atr));
    /* HELLO: the version, the ATR with its length, then the name; on and off alike. */
    answer = ask(URDOS_LINK_HELLO, 0x07u);
    CHECK_EQ_U(answer.type, URDOS_LINK_HELLO | URDOS_LINK_ANSWER);
    CHECK_EQ_U(answer.sequence, 0x07u);
    CHECK(answer.length == 2u + atr_len + 5u && answer.payload[0] == URDOS_LINK_VERSION && answer.payload[1] == atr_len &&
          memcmp(&answer.payload[2], atr, atr_len) == 0 && memcmp(&answer.payload[2u + atr_len], "board", 5u) == 0);
    /* The greeting switches the card off: a new host's session starts as in its own process. */
    CHECK(!card.powered);
    answer = ask(URDOS_LINK_HELLO, 0x07u);
    CHECK(answer.length == 2u + atr_len + 5u && memcmp(&answer.payload[2], atr, atr_len) == 0);
    urdos_card_power_on(&card);
    /* A name longer than the room is cut to it. */
    memset(long_name, 'n', sizeof(long_name) - 1u);
    long_name[sizeof(long_name) - 1u] = '\0';
    memset(&request, 0, sizeof(request));
    request.type = URDOS_LINK_HELLO;
    urdos_link_answer(&card, long_name, &request, &answer);
    CHECK_EQ_U(answer.length, URDOS_LINK_PAYLOAD_MAX);
    /* Power off: an empty answer, and a card that answers nothing. */
    answer = ask(URDOS_LINK_POWER_OFF, 0x08u);
    CHECK(answer.type == (URDOS_LINK_POWER_OFF | URDOS_LINK_ANSWER) && answer.sequence == 0x08u && answer.length == 0u);
    CHECK(!card.powered);
    answer = ask(URDOS_LINK_RESET, 0x09u);
    CHECK(error_is(&answer, 0x09u, URDOS_LINK_NO_POWER));
    memset(&request, 0, sizeof(request));
    request.type = URDOS_LINK_APDU;
    request.sequence = 0x0Au;
    request.length = sizeof(select_mf);
    memcpy(request.payload, select_mf, sizeof(select_mf));
    urdos_link_answer(&card, "board", &request, &answer);
    CHECK(error_is(&answer, 0x0Au, URDOS_LINK_NO_POWER));
    /* Power on and reset: the ATR. */
    answer = ask(URDOS_LINK_POWER_ON, 0x0Bu);
    CHECK(answer.type == (URDOS_LINK_POWER_ON | URDOS_LINK_ANSWER) && answer.length == atr_len && memcmp(answer.payload, atr, atr_len) == 0);
    CHECK(card.powered);
    answer = ask(URDOS_LINK_RESET, 0x0Cu);
    CHECK(answer.type == (URDOS_LINK_RESET | URDOS_LINK_ANSWER) && answer.length == atr_len && memcmp(answer.payload, atr, atr_len) == 0);
    /* A command: the response APDU the card gives it directly. */
    request.sequence = 0x0Du;
    urdos_link_answer(&card, "board", &request, &answer);
    CHECK(answer.type == (URDOS_LINK_APDU | URDOS_LINK_ANSWER) && answer.sequence == 0x0Du);
    n = urdos_card_apdu(&card, select_mf, sizeof(select_mf), direct, sizeof(direct));
    CHECK(n >= 2u && answer.length == n && memcmp(answer.payload, direct, n) == 0);
    /* What the card does not know: other types ('06' is SELF_TEST since UX-92), a payload where the type has none. */
    answer = ask(0x07u, 0x0Eu);
    CHECK(error_is(&answer, 0x0Eu, URDOS_LINK_REFUSED));
    answer = ask(URDOS_LINK_HELLO | URDOS_LINK_ANSWER, 0x0Fu);
    CHECK(error_is(&answer, 0x0Fu, URDOS_LINK_REFUSED));
    answer = ask(URDOS_LINK_ERROR, 0x10u);
    CHECK(error_is(&answer, 0x10u, URDOS_LINK_REFUSED));
    request.type = URDOS_LINK_POWER_ON;
    request.sequence = 0x11u;
    urdos_link_answer(&card, "board", &request, &answer);
    CHECK(error_is(&answer, 0x11u, URDOS_LINK_REFUSED));
    request.type = URDOS_LINK_HELLO;
    urdos_link_answer(&card, "board", &request, &answer);
    CHECK(error_is(&answer, 0x11u, URDOS_LINK_REFUSED));
    CHECK(card.powered);
    /* One octet is a payload too, where the type has none. */
    request.type = URDOS_LINK_POWER_OFF;
    request.sequence = 0x12u;
    request.length = 1u;
    urdos_link_answer(&card, "board", &request, &answer);
    CHECK(error_is(&answer, 0x12u, URDOS_LINK_REFUSED));
    CHECK(card.powered);
}

void test_link(void)
{
    test_link_crc();
    test_link_encode();
    test_link_receiver();
    test_link_answer();
}
