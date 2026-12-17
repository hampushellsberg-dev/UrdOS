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
 * UrdOS on the Pico 2: T = 1 on the contacts, the port's part as pure code. The core's block layer
 * (urdos/iso_t1.h) decides what the card sends after each block; this keeps the times the core leaves
 * to the port (ETSI TS 102 221 v18.4 clauses 7.2.3.1.3 to 7.2.3.1.6) from the reader's clock measured
 * before the ATR and the ATR's first TB for T = 1 (urdos/atr.h URDOS_ATR_T1_TB: BWI 4, CWI 5):
 *
 *   - CWT = (11 + 2^CWI) etu between the leading edges of two characters of a block (clause 7.2.3.1.3): a block begun
 *     and nothing taken for longer is invalid (urdos_t1_cut), and the card's R-block is the answer;
 *   - BGT = 22 etu from the leading edge of the terminal's last character to the card's first (clause 7.2.3.1.5): the
 *     receiver (contact.pio t1_rx) pushes a character 10.5 etu after its leading edge, so the card's answer begins
 *     PICO2_T1_ANSWER_ETU after the push of the terminal's last character was taken, 23.5 etu after its edge at least;
 *   - BWT = 11 etu + 2^BWI x 960 x 372 / f (TS 102 230-1 v17.3 clause 7.3.2.2.1; 1.6 s at 3.57 MHz with BWI 4): once a
 *     command has run half of it, one S(WTX request) (clause 7.2.3.1.6, urdos_t1_wtx) whose multiplier gives the command
 *     PICO2_T1_COMMAND_MAX_S. One per command: the core takes the terminal's S(WTX response) after the command only.
 *
 * The receiver's word of t1_rx carries the nine bits sampled (data and parity) and no error signal: in T = 1 a parity
 * error makes the block invalid (clause 7.2.3.4.0) and is answered by an R-block, never by the line held low.
 * ports/pico2/contact.c calls these around the PIO; tests/test_pico2_t1.c runs them on a model of the line and its time.
 */
#ifndef URDOS_PICO2_T1_PORT_H
#define URDOS_PICO2_T1_PORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/iso_t1.h"

/* Clause 7.2.3.1.5. */
#define PICO2_T1_BGT_ETU 22u
/* The card's answer after the push of the terminal's last character: 13 etu, so 23.5 etu after its leading edge. */
#define PICO2_T1_ANSWER_ETU 13u
/* A block cut when no character came for CWT and one etu more (the push of a character is taken late, never early). */
#define PICO2_T1_CWT_MARGIN_ETU 1u
/* The longest a command is given by its S(WTX request): the multiplier times BWT covers it (at most 255, clause 7.2.3.1.6). */
#define PICO2_T1_COMMAND_MAX_S 120u
/* The receiver's FIFO, its two halves joined (contact.c), and the shortest spacing of T = 1 characters the terminal may use
 * (TS 102 230-1 v17.3 clause 7.3.1.4.2 b-1 sends an I-block "using CWT=11 etu"). */
#define PICO2_RX_FIFO 8u
#define PICO2_T1_CHARACTER_ETU 11u

typedef struct {
    urdos_t1 *t1;
    uint32_t hz;            /* the reader's clock, measured before the ATR */
    uint32_t etu_clocks;    /* F / D in force (after the PPS) */
    uint32_t cwt_us;        /* CWT and its margin */
    uint32_t bwt_us;        /* BWT */
    uint32_t answer_us;     /* PICO2_T1_ANSWER_ETU */
    uint8_t wtx_multiplier;
    /* The time the last character of the terminal was taken: the main loop writes it, the timer's tick reads it. */
    volatile uint64_t last_us;
} pico2_t1;

/* The octet of a word of contact.pio's t1_rx (nine bits from bit 23, parity last); true: its parity is wrong. */
bool pico2_t1_word(uint32_t word, uint8_t *octet);
/* Microseconds of `etu` etus at the clock and F / D, rounded up (0 for no clock). */
uint32_t pico2_t1_etu_us(uint32_t etu, uint32_t etu_clocks, uint32_t hz);
/* BWT in microseconds (TS 102 230-1 v17.3 clause 7.3.2.2.1) for a BWI, the clock and F / D. */
uint32_t pico2_t1_bwt_us(uint8_t bwi, uint32_t etu_clocks, uint32_t hz);
/* The S(WTX request)'s multiplier that gives a command PICO2_T1_COMMAND_MAX_S, 1 to 255. */
uint8_t pico2_t1_multiplier(uint32_t bwt_us);
/* T = 1 begins on the contacts (after the PPS that selected it, urdos_t1_start done): its times, from now. */
void pico2_t1_begin(pico2_t1 *p, urdos_t1 *t1, uint32_t hz, uint32_t etu_clocks, uint64_t now_us);
/* One character taken at now_us: the core's answer when it ends a block (urdos_t1_take), to go at pico2_t1_answer_at. */
size_t pico2_t1_char(pico2_t1 *p, uint8_t octet, bool parity_error, uint64_t now_us, uint8_t *send, size_t cap);
/*
 * The characters of the terminal's blocks kept while the board started (start.c t1_pending), taken at now_us.
 * Each is timed as if half of BWT were gone since it came, so that a command its block completes gets
 * its S(WTX request) at once (the terminal's BWT has run since the block came, during the start); the answer is the last
 * whole block's alone, since a terminal whose BWT ran out sent R(0) or its S(... request) again behind the first block
 * (TS 102 221 v18.4 clauses 7.2.3.4.1 and 7.2.3.4.2) and asks for that same answer; 0 while the last block is not
 * whole, whose times start at now_us, so that its rest comes live. parity_at: the index of the first character with a
 * wrong parity, counted from 1, or 0.
 */
size_t pico2_t1_replay(pico2_t1 *p, const uint8_t *kept, size_t len, size_t parity_at, uint64_t now_us, uint8_t *send,
                       size_t cap);
/* The earliest the card's next block begins: BGT after the terminal's last character (clause 7.2.3.1.5). */
uint64_t pico2_t1_answer_at(const pico2_t1 *p);
/* Nothing in the receiver at now_us: a block begun and CWT gone (clause 7.2.3.1.3) is cut, the R-block returned. */
size_t pico2_t1_quiet(pico2_t1 *p, uint64_t now_us, uint8_t *send, size_t cap);
/* The timer's tick (an interrupt, while a command runs): the S(WTX request) once it is due, else 0. */
size_t pico2_t1_wtx_due(pico2_t1 *p, uint64_t now_us, uint8_t *send, size_t cap);
/* Work of idle_us between blocks (the display) may run: the receiver's FIFO holds what can come meanwhile. */
bool pico2_t1_idle_allowed(const pico2_t1 *p, uint32_t idle_us);

#endif
