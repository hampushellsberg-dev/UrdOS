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
 * UrdOS: the card's side of T = 1 on the contacts, block by block (ETSI TS 102 221 v18.4 clauses 7.2.3 and 7.3.2), the
 * block layer beside urdos/iso_t0.h that a contact port drives. Pure code: the port moves the characters, keeps CWT,
 * BGT and BWT (clauses 7.2.3.1.3 to 7.2.3.1.5) and tells a character with a parity error; this decides the block the
 * card sends after each block it takes.
 *
 * T = 1 begins after a PPS that selects it (urdos_t0_take answers it, clause 7.2.3.0): the ATR offers T = 0 first and
 * T = 1 second (urdos/atr.h URDOS_ATR_T1, Annex D example 2), so a terminal that wants T = 1 asks for it.
 *
 * The APDU carried (clause 7.3.2) is the card's own, run whole by urdos_card_apdu (or by the LSE base of urdos/lsi.h):
 * urdos_t1_apdu maps that answer, given with the T = 0 procedure '61 XX' and '6C XX' at APDU level, onto the R-APDU of
 * T = 1, its data with its status in one response.
 */
#ifndef URDOS_ISO_T1_H
#define URDOS_ISO_T1_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/card.h"

struct urdos_lsi;

/* Table 7.3: NAD, PCB, LEN, up to 254 octets of INF, EDC. */
#define URDOS_T1_INF_MAX 254u
#define URDOS_T1_BLOCK_MAX (3u + URDOS_T1_INF_MAX + 1u)
/* The IFSC the ATR offers in its first TA for T = 1 (urdos/atr.h), and the IFSD before any S(IFS request), clause 7.2.3.1.1. */
#define URDOS_T1_IFSC 254u
#define URDOS_T1_IFSD_DEFAULT 32u

typedef struct {
    struct urdos_card *card;
    struct urdos_lsi *lsi; /* the LSE base, or NULL: the commands are the card's */
    /* The port's memory for one APDU and its response (URDOS_EXT_COMMAND_MAX and URDOS_EXT_RESPONSE_MAX for extended length). */
    uint8_t *apdu;
    size_t apdu_cap;
    uint8_t *response;
    size_t response_cap;
    size_t apdu_len;   /* octets of the C-APDU chained in so far */
    bool overrun;      /* the C-APDU is longer than apdu_cap: taken and dropped, answered '67 00' */
    size_t resp_len;   /* the R-APDU being sent */
    size_t resp_off;   /* and what of it went out in I-blocks */
    /* The block coming in: what fits of it, its length so far, the XOR of its octets, a parity error in one of them. */
    uint8_t rx[URDOS_T1_BLOCK_MAX];
    uint16_t rx_len;
    uint16_t rx_need;
    uint8_t rx_xor;
    bool rx_parity;
    /* The last block the card sent, again on request (clauses 7.2.3.4.1 and 7.2.3.4.2). */
    uint8_t last[URDOS_T1_BLOCK_MAX];
    uint16_t last_len;
    bool last_i;       /* that block was an I-block */
    uint8_t ns;        /* N(S) of the card's next I-block */
    uint8_t nr;        /* N(S) the card expects of the terminal's next I-block */
    uint8_t ifsd;
    uint8_t chain;     /* T1_CHAIN_*: a C-APDU coming in, an R-APDU going out, or neither */
    uint8_t lsi_of_apdu; /* with the NAD naming LSIs: the LSI every block of this APDU's transfer is on */
    uint8_t s_lsi;     /* the LSI of the last S(... request) taken, which its response goes back on */
    /* An S(WTX request) sent while a command ran: its multiplier, the response held until S(WTX response) comes. */
    uint8_t wtx;
    bool held;         /* a response block waits for that S(WTX response) */
    bool running;      /* urdos_card_apdu is running (a port's timer may ask for time, urdos_t1_wtx) */
    bool hold_commands; /* the port runs a complete command itself (urdos_t1_ready, urdos_t1_run) */
    bool ready;        /* a complete C-APDU waits for urdos_t1_run */
    /* Set by the block that completed a command: its APDU stays in apdu[0, done_len) until the next character. */
    bool done;
    size_t done_len;
} urdos_t1;

/*
 * The protocol begins (after the PPS that selected T = 1): N(S) and N(R) zero, IFSD 32. `apdu` and `response` are the
 * port's, at least URDOS_COMMAND_MAX and URDOS_RESPONSE_MAX + 2 octets. With `lsi`, the commands go to the LSE base,
 * which is told T = 1 is in use. False: a buffer too small.
 */
bool urdos_t1_start(urdos_t1 *t1, struct urdos_card *card, struct urdos_lsi *lsi, uint8_t *apdu, size_t apdu_cap, uint8_t *response,
                    size_t response_cap);
/*
 * One character from the terminal; `parity_error` when the port saw one in it (the block is then invalid, clause
 * 7.2.3.4.0). When it ends a block, the card's answer goes into send (cap at least URDOS_T1_BLOCK_MAX) and its count is
 * returned; 0: wait for the next character (or the block asked for nothing, or a response waits for S(WTX response)).
 */
size_t urdos_t1_take(urdos_t1 *t1, uint8_t octet, bool parity_error, uint8_t *send, size_t cap);
/* The port's CWT ran out inside a block (clause 7.2.3.1.3): the block is invalid, and the card's R-block is the answer. */
size_t urdos_t1_cut(urdos_t1 *t1, uint8_t *send, size_t cap);
/*
 * S(WTX request) with this multiplier (1 to 255), for a port whose BWT runs out while a command runs (clause 7.2.3.3:
 * "an S(WTX request) is sent by the UICC"): only while urdos_t1_running or urdos_t1_ready; the response the command
 * gives is held until the terminal's S(WTX response) is taken. 0: not now.
 */
size_t urdos_t1_wtx(urdos_t1 *t1, uint8_t multiplier, uint8_t *send, size_t cap);
/* With hold_commands set: a complete C-APDU waits, and urdos_t1_run runs it and gives the first block of its response. */
bool urdos_t1_ready(const urdos_t1 *t1);
size_t urdos_t1_run(urdos_t1 *t1, uint8_t *send, size_t cap);
bool urdos_t1_running(const urdos_t1 *t1);
/* Between APDUs: no block begun, no chain in either direction (a port does slow work of its own then). */
bool urdos_t1_between(const urdos_t1 *t1);

/*
 * One C-APDU run by the card (lsi NULL) or by the LSE base on LSI `lsi_number` (URDOS_LSI_SELECTED: the selected one),
 * its R-APDU as T = 1 carries it (TS 102 221 v18.4 clause 7.3.2.0: data, if available, with a warning, an application
 * status or '90 00', and no '61 XX' or '6C XX' of T = 0's procedure). The case of the C-APDU says what the terminal
 * wants: none of the data for a case 1 or 3 command, at most Le octets for a case 2 or 4 one. out_cap at least
 * URDOS_RESPONSE_MAX + 2. Returns the R-APDU's length, 0 when the card answered nothing.
 */
size_t urdos_t1_apdu(struct urdos_card *card, struct urdos_lsi *lsi, uint8_t lsi_number, const uint8_t *apdu, size_t apdu_len, uint8_t *out,
                     size_t out_cap);

/* The LRC of clause 7.2.3.2.2: the XOR of every octet before the EDC. */
uint8_t urdos_t1_lrc(const uint8_t *octets, size_t len);

#endif
