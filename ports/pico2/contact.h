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
 * UrdOS on the Pico 2: the card on its ISO/IEC 7816 contacts, through the paddle
 * (hardware/urdos-pico-card-wiring-mermaid.md): I/O on GP4, CLK on GP1, RST on GP2, each through 1 kOhm; the
 * reader's VCC reaches VSYS through a Schottky diode and powers the board; the firmware does not read it. At class B
 * (2.7 to 3.3 V) the board runs on it and its pins see the reader's levels; at class C (1.8 V) the board's regulator
 * does not start (VSYS below its 1.8 V), and a high on a pin powered otherwise is below the pins' VIH of 2 V: the
 * board's card offers class B alone (board.h), and a terminal that follows TS 102 221 v18.4 clause 6.2.0 moves off
 * class C after no ATR. GP1, GP2 and GP4 take 5 V only while the chip's I/O supply is 3.3 V (RP2350 datasheet, Table
 * 1680), which on the reader's own supply it is not while that supply rises: class A is not offered.
 *
 * The character frame is the PIO's (contact.pio), T=0 the core's (urdos/iso_t0.h). The start and
 * the answer to a reset are start.h's: the contacts are armed first, the ATR goes out before the
 * store is mounted, and the store's reads serve the contacts (urdos_contact_poll) until the card
 * is there. A session then runs T=0 until RST falls; it blocks, and the USB link waits meanwhile.
 */
#ifndef URDOS_PICO2_CONTACT_H
#define URDOS_PICO2_CONTACT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/card.h"
#include "urdos/features.h"

typedef struct {
    /* A command done: its APDU and status word (for the display). */
    void (*command)(void *ctx, const uint8_t *apdu, size_t len, uint16_t sw);
    /* An event of the contacts: "ATR", "RST", the reader's clock, a speed taken. */
    void (*event)(void *ctx, const char *what);
    /* Called while the card waits for a header and nothing has come: work that must not delay a character (the display). */
    void (*idle)(void *ctx);
    void *ctx;
} urdos_contact_hooks;

/*
 * The contacts armed: the pins, the state machines, the reader's clock counted, RST's rising edge, then RST's level
 * read. The ATR is built from `offer` (the board's features, board.h pico2_features), always: the same octets before
 * the card's store is mounted and after. Until urdos_contact_started, urdos_contact_poll serves the contacts.
 */
void urdos_contact_arm(const urdos_features *offer, const urdos_contact_hooks *hooks);
/* While the board starts: an ATR due, a PPS, a header held (start.h pico2_link_poll). Does nothing once the start is over. */
void urdos_contact_poll(void);
/* The start is over: the card is set up, and the sessions run it. */
void urdos_contact_started(void);
/* The contacts let go and no more answered (a card found TERMINATED after its mount). */
void urdos_contact_quiet(void);
/* RST rose since the last session, or was high when the contacts were armed, and the reader's clock runs: a session is due. */
bool urdos_contact_due(void);
/* The start sent the ATR of this activation (start.h) and RST is still high: the session is to go on from it. */
bool urdos_contact_answered(void);
/* An ATR went out since the contacts were armed (start.h pico2_start's wait for the first ATR before the mount). */
bool urdos_contact_atr_sent(void);
/* Microseconds from RST to the last ATR's first character, 0 before any ATR; `from_arm`: counted from the contacts' arm,
 * RST having been high before it (start.h pico2_link.atr_after_us; the power bench's report carries it, register page UD-33). */
uint32_t urdos_contact_rst_to_atr(bool *from_arm);
/* One session: the ATR (unless the start sent it), then T=0 until RST falls. */
void urdos_contact_session(urdos_card *card, const urdos_contact_hooks *hooks);
/* The reader stopped its clock while RST is low (a deactivation): the card is to be powered off. Cheap; call often. */
bool urdos_contact_deactivated(void);
/* The reader's clock is running (100 us looked at). */
bool urdos_contact_clock_running(void);
/* RST's level. */
bool urdos_contact_rst(void);
/* USB's VBUS is present (GPIO24 on the Pico 2, Pico 2 datasheet page 16). */
bool urdos_contact_vbus(void);
/* The character frame on the I/O line without a reader (contact.c); its result in line. Not with a reader active. */
bool urdos_contact_selftest(char *line, size_t cap);
/* Release build: sleep until an interrupt (RST's edge, the receiver, the timer) unless a session is due. */
void urdos_contact_wait(void);

#endif
