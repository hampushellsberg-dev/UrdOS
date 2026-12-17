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
 * UrdOS tests: a terminal's side of T = 1 for the card's block layer (urdos/iso_t1.h), written from TS 102 221 v18.4
 * clauses 7.2.3.3 to 7.2.3.5 alone: it sends a C-APDU in I-blocks chained at its own size, acknowledges the card's
 * chained I-blocks with R-blocks, and counts every block that is not what those clauses let the card send.
 */
#ifndef URDOS_TEST_T1_TERMINAL_H
#define URDOS_TEST_T1_TERMINAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/card.h"
#include "urdos/iso_t1.h"

struct urdos_lsi;

/* t1_raw's flags: the EDC one off, a parity error in the second character, LEN 'FF' with 255 octets of INF. */
#define T1_BAD_EDC 0x01u
#define T1_PARITY 0x02u
#define T1_LEN_FF 0x04u
/* t1_open's options: the port's buffers of a short APDU only (URDOS_COMMAND_MAX, URDOS_RESPONSE_MAX + 2). */
#define T1_SMALL_BUFFERS 0x01u

typedef struct {
    urdos_t1 t1;
    uint8_t terminal_ns; /* N(S) of the terminal's next I-block */
    uint8_t card_ns;     /* N(S) expected of the card's next I-block */
    uint8_t out_size;    /* the INF the terminal chains its C-APDU at (IFSC, 254, unless a test sets less) */
    uint8_t nad;         /* the NAD of the terminal's blocks */
    uint8_t r[URDOS_EXT_RESPONSE_MAX];
    size_t r_len;
    uint8_t last_in[URDOS_T1_BLOCK_MAX];
    size_t last_in_len;
    unsigned blocks_in;   /* I-blocks of the card since t1_open */
    unsigned largest_inf; /* the longest INF of them */
    unsigned acks;        /* R-blocks the card sent for the terminal's chained blocks */
    unsigned chain_errors; /* blocks of the card that clause 7.2.3 does not let it send there */
} t1_terminal;

/*
 * How t1_raw hands each character to the card: the core's urdos_t1_take, unless a test puts a port's own path
 * here (tests/test_pico2_t1.c: the Pico 2's, through ports/pico2/t1_port.c with the line's times) and back after.
 */
typedef size_t (*t1_take_fn)(urdos_t1 *t1, uint8_t octet, bool parity_error, uint8_t *send, size_t cap);
extern t1_take_fn t1_take;

/* fresh() and the card's T = 1 after a PPS: the ATR offers T = 1; with `lsi`, through the LSE base. */
void t1_open(t1_terminal *t, unsigned options, struct urdos_lsi *lsi);
/* The same on a card the caller has made ready (the LSE base's first LSE, powered). */
void t1_begin(t1_terminal *t, urdos_card *on, unsigned options, struct urdos_lsi *lsi);
/* One block of the terminal, character by character; the card's answer into out (and last_in), its length. */
size_t t1_raw(t1_terminal *t, uint8_t nad, uint8_t pcb, const uint8_t *inf, uint8_t len, unsigned flags, uint8_t *answer);
/* A C-APDU in I-blocks and its R-APDU into r; its status word, 0 when the exchange broke. */
unsigned t1_apdu(t1_terminal *t, const uint8_t *apdu, size_t len);
unsigned t1_apdu_hex(t1_terminal *t, const char *hex);
/* A C-APDU in one I-block, the card's first block of its answer in last_in, its length (no R-blocks after it). */
size_t t1_send_only(t1_terminal *t, const char *hex);
/* A second LSE after fresh(): a card of its own on a copy of the reference image (powered). */
urdos_card *t1_second_lse(void);
/* S(IFS request) for an IFSD; the value of the S(IFS response), 0 for none. */
uint8_t t1_ifs(t1_terminal *t, uint8_t ifsd);

#endif
