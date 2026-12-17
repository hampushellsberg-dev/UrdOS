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
 * UrdOS: the link between urdos-host and the card on a board (docs/usb-link.md). A frame is a
 * start octet 'A5', a type, a sequence number, a length of two octets (big-endian, at most
 * URDOS_LINK_PAYLOAD_MAX), the payload and a check of two octets: CRC-16/CCITT-FALSE over type,
 * sequence, length and payload. Pure code, used by both ends: the port moves the octets.
 */
#ifndef URDOS_LINK_H
#define URDOS_LINK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/card.h"

#define URDOS_LINK_START 0xA5u
/* The longest payload: a command APDU of extended length (urdos/card.h URDOS_EXT_COMMAND_MAX; 261 before). */
#define URDOS_LINK_PAYLOAD_MAX URDOS_EXT_COMMAND_MAX
#define URDOS_LINK_OVERHEAD 7u
#define URDOS_LINK_FRAME_MAX (URDOS_LINK_PAYLOAD_MAX + URDOS_LINK_OVERHEAD)
#define URDOS_LINK_VERSION 0x01u

/* The host's requests. An answer has its request's type with b8 set, or is an ERROR. */
#define URDOS_LINK_HELLO 0x01u
#define URDOS_LINK_POWER_ON 0x02u
#define URDOS_LINK_POWER_OFF 0x03u
#define URDOS_LINK_RESET 0x04u
#define URDOS_LINK_APDU 0x05u
/*
 * Register page UX-92: the card's self-test (urdos/selftest.h). No payload: every test runs now; one octet
 * '01': the report of the last run (the board's start's, with its build option), run again for nothing. The
 * answer is the report as urdos_selftest_encode writes it. A request of the link only: no APDU reaches it.
 */
#define URDOS_LINK_SELF_TEST 0x06u
#define URDOS_LINK_SELF_TEST_LAST 0x01u
#define URDOS_LINK_ANSWER 0x80u
#define URDOS_LINK_ERROR 0xFFu
/* The one octet of an ERROR. */
#define URDOS_LINK_REFUSED 0x01u  /* a type the card does not know, or a payload the type does not take */
#define URDOS_LINK_NO_POWER 0x02u /* a reset or a command to a card that is off */
#define URDOS_LINK_BUSY 0x03u     /* the card is in the middle of something else */

typedef struct {
    uint8_t type;
    uint8_t sequence;
    uint16_t length;
    uint8_t payload[URDOS_LINK_PAYLOAD_MAX];
} urdos_link_frame;

/* CRC-16/CCITT-FALSE, carried on from crc: polynomial 0x1021, start 0xFFFF, not reflected, nothing added at the end. */
uint16_t urdos_link_crc(uint16_t crc, const uint8_t *data, size_t len);

/* The octets of a frame; 0 when its length is above URDOS_LINK_PAYLOAD_MAX or cap is too small. */
size_t urdos_link_encode(const urdos_link_frame *frame, uint8_t *out, size_t cap);

/*
 * A receiver: octets in, whole frames out. An octet that is not 'A5' where a frame starts, a
 * length above the maximum or a check that does not match: what it has is dropped, and it looks
 * for the next 'A5'.
 */
typedef struct {
    uint8_t state;
    uint16_t at;
    uint16_t crc;
    uint16_t check;
    uint32_t dropped; /* octets passed over, those of refused frames included */
    uint32_t refused; /* frames refused: a length above the maximum or a check that does not match */
    urdos_link_frame frame;
} urdos_link_rx;

void urdos_link_rx_reset(urdos_link_rx *rx);
/* One octet. True when it completes a frame whose check matches; the frame is in rx->frame until the next octet. */
bool urdos_link_rx_octet(urdos_link_rx *rx, uint8_t octet);
/* True between frames: no frame is begun (a port does work of its own then, the display's, never inside a frame). */
bool urdos_link_rx_idle(const urdos_link_rx *rx);

/*
 * The card's side: the answer to one request. HELLO switches the card off (a host's session
 * starts with a card that is off) and is answered with the version, the ATR as one octet of
 * length and its octets (as a card in the host's own process gives it before power on), then
 * `name` cut to the payload's room. request and answer are two frames.
 */
void urdos_link_answer(urdos_card *card, const char *name, const urdos_link_frame *request, urdos_link_frame *answer);

#endif
