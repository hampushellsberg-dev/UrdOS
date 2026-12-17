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
 * UrdOS: the card's side of T=0 on the contacts, character by character (ETSI TS 102 221 v18.4 clauses 6.4, 6.5 and
 * 7.2.2). Pure code: a contact port (the Pico 2's paddle) moves the characters, keeps the time, signals and repeats on a
 * parity error (clause 7.2.2.4) and sends NULL procedure bytes while a command runs long (clause 7.2.2.3.1); this
 * decides what the card sends after each character it takes, and the speed the next character goes at.
 *
 * After a cold or a warm reset the card is in the negotiable mode (clause 6.5, a Type 1 UICC): the first character
 * 'FF' starts a PPS. A PPS whose PPS1 is one of the pairs the card offers in TA1, (F, D) = (512, 8) coded '94',
 * (512, 16) coded '95' and (512, 32) coded '96' (clause 6.3.2; the codes as TS 102 230-1 v17.3 clause 6.5.4 writes them;
 * a TA1 '9N' offers '94' to '9N', '11' none: F=372, D=1, ATR-LSI3 of that clause 6.4), is answered with the same
 * characters and the speed changes after the answer; a PPS with no PPS1 keeps (372, 1) and is answered the same; any
 * other is answered without PPS1, which leaves (372, 1). Then the five-byte header of each command: the direction of
 * its P3 is the card's own (urdos_card_p3_is_le), the ACK the INS byte, the command run whole by urdos_card_apdu,
 * '61 xx' and '6C xx' its own (clause 7.3).
 */
#ifndef URDOS_ISO_T0_H
#define URDOS_ISO_T0_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/card.h"

/* The most the card sends after one character: the ACK, 256 data bytes, SW1 SW2. */
#define URDOS_T0_SEND_MAX (1u + URDOS_RESPONSE_MAX + 2u)

typedef struct {
    urdos_card *card;
    uint8_t state;
    bool negotiable;
    uint8_t pps[6];
    uint8_t pps_len;
    uint8_t pps_need;
    uint8_t apdu[5u + 255u];
    uint16_t apdu_len;
    uint16_t need;
    uint16_t f; /* clock rate conversion factor in force */
    uint8_t d;  /* baud rate adjustment factor in force */
    uint8_t response[URDOS_RESPONSE_MAX + 2u];
    /* Set by the character that completed a command: its APDU stays in apdu[0, done_len) until the next character. */
    bool done;
    uint16_t done_len;
    /* Between urdos_t0_atr_first and urdos_t0_start: the ATR is out, the card's start (cold or warm) still to come. */
    bool starting;
    bool cold;
    /*
     * The LSE base (urdos/lsi.h) the commands go through, or NULL: the card's. Set by the port
     * between urdos_t0_atr_first and urdos_t0_start; urdos_t0_start then powers every LSE.
     */
    struct urdos_lsi *lsi;
    /*
     * The features the ATR was built from when it went out before the card was there
     * (urdos_t0_atr_offer), or NULL: the card's own ATR. A PPS is answered from what that ATR offered.
     */
    const urdos_features *offer;
    /* What that ATR offered beside T = 0 (urdos/atr.h URDOS_ATR_T1, URDOS_ATR_LSI), urdos_t0_atr_offer_with's. */
    uint8_t offer_interfaces;
    /* The protocol of the characters after the PPS: 0, or 1 once a PPS that selected T = 1 was answered. */
    uint8_t protocol;
} urdos_t0;

/* The card powered on (cold) or reset (warm), the ATR into atr (URDOS_ATR_MAX octets); (372, 1), negotiable. */
size_t urdos_t0_activate(urdos_t0 *t0, urdos_card *card, bool cold, uint8_t *atr, size_t cap);
/*
 * The same in two halves, for a port that must send the ATR within 40000 clock cycles of RST (TS 102 230-1 v17.3 clause
 * 5.1.4) while the card's start (its store recovered, its profile mounted) takes longer: the ATR first, then
 * urdos_t0_start before the first character is taken (the port buffers what arrives meanwhile; the card's next
 * character is owed within the work waiting time, 960 x WI x Fi/f, TS 102 221 v18.4 clause 7.2.2.1: 0.74 s at 4.8 MHz).
 * The ATR is the one urdos_t0_activate gives.
 */
size_t urdos_t0_atr_first(urdos_t0 *t0, urdos_card *card, bool cold, uint8_t *atr, size_t cap);
void urdos_t0_start(urdos_t0 *t0);
/*
 * The ATR from a board's features alone (urdos_atr_build, no other interface), for a port that has to send it
 * before its store is mounted and so before there is a card: a board on the terminal's supply starts cold at
 * every activation, and the store's mount takes longer than the 40000 clock cycles a terminal waits for the
 * ATR (TS 102 230-1 v17.3 clause 5.1.5.6.1.6, page 41; a warm reset's at 39 990 cycles, clause 5.1.4.4.2 b-2).
 * Until urdos_t0_bind, urdos_t0_take answers a PPS from that ATR's offer (TA1 and the first TB after T = 15)
 * and holds a command header that comes whole: the card's answer to it is owed within the work waiting time
 * (TS 102 221 v18.4 clause 7.2.2.1), and the port keeps the terminal waiting with NULL procedure bytes (clause
 * 7.2.2.3.1, Table 7.1) until urdos_t0_resume runs it. A PPS has no such byte: it is answered at once.
 */
size_t urdos_t0_atr_offer(urdos_t0 *t0, const urdos_features *offer, bool cold, uint8_t *atr, size_t cap);
/*
 * The same with what the board's contact layer offers beside T = 0 (urdos_atr_build_offer's
 * interfaces: a board that runs T = 1 offers it before its card is there, so that a PPS to
 * T = 1 during the start is answered from it). urdos_t0_atr_offer is this with none.
 */
size_t urdos_t0_atr_offer_with(urdos_t0 *t0, const urdos_features *offer, uint8_t interfaces, bool cold, uint8_t *atr, size_t cap);
/* The card the commands go to, once it is set up: then urdos_t0_start, then urdos_t0_resume for a header held. */
void urdos_t0_bind(urdos_t0 *t0, urdos_card *card);
/* A command header came whole and its command has not run (it waits for urdos_t0_bind): NULL procedure bytes are owed. */
bool urdos_t0_held(const urdos_t0 *t0);
/* The header held, run as urdos_t0_take would have at its fifth octet; 0 when none is held or no card is bound. */
size_t urdos_t0_resume(urdos_t0 *t0, uint8_t *send, size_t cap, bool *speed);
/*
 * One character taken from the terminal (its parity good). What the card sends in answer goes into send (cap at least
 * URDOS_T0_SEND_MAX), in order, and its count is returned; 0: wait for the next character. *speed is set when the
 * characters after this answer go at another (F, D) (a PPS taken).
 */
size_t urdos_t0_take(urdos_t0 *t0, uint8_t octet, uint8_t *send, size_t cap, bool *speed);
/*
 * urdos_t0_take for the start, before urdos_t0_bind: a PPS answered from the offer, a header whole held. It never
 * runs a command, and nothing it calls reaches the card (the start polls it from inside the store's reads).
 */
size_t urdos_t0_take_offer(urdos_t0 *t0, uint8_t octet, uint8_t *send, size_t cap, bool *speed);
/* Between commands: no header, data or PPS begun (a port does slow work of its own then, never inside a command). */
bool urdos_t0_between(const urdos_t0 *t0);
/* Clock cycles of one etu in force: F / D (clause 7.2.1.0; ISO/IEC 7816-3). */
uint32_t urdos_t0_etu_clocks(const urdos_t0 *t0);

#endif
