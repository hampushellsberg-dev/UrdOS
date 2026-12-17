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

/* UrdOS tests: the terminal's side of T = 1 (t1_terminal.h). */
#include "t1_terminal.h"

#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/atr.h"
#include "urdos/lsi.h"

t1_take_fn t1_take = urdos_t1_take;

/* The port's memory: one APDU and its response of extended length, or of a short one. */
static uint8_t port_apdu[URDOS_EXT_COMMAND_MAX];
static uint8_t port_response[URDOS_EXT_RESPONSE_MAX];

void t1_begin(t1_terminal *t, urdos_card *on, unsigned options, struct urdos_lsi *lsi)
{
    bool small = (options & T1_SMALL_BUFFERS) != 0u;

    memset(t, 0, sizeof(*t));
    t->out_size = URDOS_T1_IFSC;
    CHECK(urdos_t1_start(&t->t1, on, lsi, port_apdu, small ? URDOS_COMMAND_MAX : sizeof(port_apdu), port_response,
                         small ? URDOS_RESPONSE_MAX + 2u : sizeof(port_response)));
}

void t1_open(t1_terminal *t, unsigned options, struct urdos_lsi *lsi)
{
    fresh();
    /* PIN 1 enabled, as tests/test_conf_files.c's procedures have it (the image has it disabled, VERIFY '69 84' there). */
    CHECK_EQ_U(run_hex("00 28 00 01 08 30303030FFFFFFFF"), 0x9000u);
    card.interfaces = (uint8_t)(card.interfaces | URDOS_ATR_T1);
    t1_begin(t, &card, options, lsi);
}

size_t t1_raw(t1_terminal *t, uint8_t nad, uint8_t pcb, const uint8_t *inf, uint8_t len, unsigned flags, uint8_t *answer)
{
    uint8_t block[3u + 255u + 1u];
    size_t total = 3u + (size_t)len + 1u;
    size_t i;
    size_t n = 0u;

    block[0] = nad;
    block[1] = pcb;
    block[2] = len;
    for (i = 0u; i < len; i++) {
        block[3u + i] = (inf != NULL) ? inf[i] : 0xFFu;
    }
    block[total - 1u] = urdos_t1_lrc(block, total - 1u);
    if ((flags & T1_BAD_EDC) != 0u) {
        block[total - 1u] ^= 0x01u;
    }
    for (i = 0u; i < total; i++) {
        n = t1_take(&t->t1, block[i], (flags & T1_PARITY) != 0u && i == 1u, answer, URDOS_T1_BLOCK_MAX);
        if (i + 1u < total && n != 0u) {
            /* The card answered inside a block. */
            t->chain_errors++;
            return n;
        }
    }
    if (n > 0u) {
        memcpy(t->last_in, answer, n);
        t->last_in_len = n;
        if (urdos_t1_lrc(answer, n) != 0u || n != 4u + answer[2]) {
            t->chain_errors++;
        }
    }
    return n;
}

/* The card's I-block just taken: its N(S), its INF into r, true when M is set. */
static bool take_i(t1_terminal *t, const uint8_t *b, size_t n, bool *ok)
{
    *ok = n >= 4u && (b[1] & 0x80u) == 0u && (b[1] & 0x1Fu) == 0u && ((b[1] >> 6) & 1u) == t->card_ns && t->r_len + b[2] <= sizeof(t->r);
    if (!*ok) {
        t->chain_errors++;
        return false;
    }
    t->card_ns ^= 1u;
    t->blocks_in++;
    if (b[2] > t->largest_inf) {
        t->largest_inf = b[2];
    }
    memcpy(&t->r[t->r_len], &b[3], b[2]);
    t->r_len += b[2];
    return (b[1] & 0x20u) != 0u;
}

unsigned t1_apdu(t1_terminal *t, const uint8_t *apdu, size_t len)
{
    uint8_t got[URDOS_T1_BLOCK_MAX];
    size_t off = 0u;
    size_t n = 0u;
    unsigned rounds;
    bool ok = true;

    t->r_len = 0u;
    /* The C-APDU: all blocks of the chain at out_size but the last (clause 7.2.3.5.1). */
    for (rounds = 0u; rounds < 1000u; rounds++) {
        size_t chunk = (len - off > t->out_size) ? t->out_size : len - off;
        bool more = off + chunk < len;

        n = t1_raw(t, t->nad, (uint8_t)((uint8_t)(t->terminal_ns << 6) | (more ? 0x20u : 0x00u)), &apdu[off], (uint8_t)chunk, 0u, got);
        t->terminal_ns ^= 1u;
        off += chunk;
        if (!more) {
            break;
        }
        /* R(N(R)) with N(R) the N(S) the card expects next, error free (clause 7.2.3.3). */
        if (n != 4u || (got[1] & 0xEFu) != 0x80u || ((got[1] >> 4) & 1u) != t->terminal_ns) {
            t->chain_errors++;
            return 0u;
        }
        t->acks++;
    }
    /* The R-APDU: each chained I-block of the card acknowledged with R(N(R)), N(R) the next N(S) expected. */
    for (rounds = 0u; rounds < 1000u && n > 0u; rounds++) {
        bool more = take_i(t, got, n, &ok);

        if (!ok) {
            return 0u;
        }
        if (!more) {
            break;
        }
        n = t1_raw(t, t->nad, (uint8_t)(0x80u | (uint8_t)(t->card_ns << 4)), NULL, 0u, 0u, got);
    }
    if (n == 0u || t->r_len < 2u) {
        return 0u;
    }
    return (unsigned)((t->r[t->r_len - 2u] << 8) | t->r[t->r_len - 1u]);
}

unsigned t1_apdu_hex(t1_terminal *t, const char *hex)
{
    uint8_t apdu[URDOS_COMMAND_MAX + 8u];
    size_t len = hex_bytes(hex, apdu, sizeof(apdu));

    return t1_apdu(t, apdu, len);
}

size_t t1_send_only(t1_terminal *t, const char *hex)
{
    uint8_t apdu[URDOS_COMMAND_MAX];
    uint8_t got[URDOS_T1_BLOCK_MAX];
    size_t len = hex_bytes(hex, apdu, sizeof(apdu));
    size_t n = t1_raw(t, t->nad, (uint8_t)(t->terminal_ns << 6), apdu, (uint8_t)len, 0u, got);
    bool ok = true;

    t->terminal_ns ^= 1u;
    t->r_len = 0u;
    (void)take_i(t, got, n, &ok);
    return ok ? n : 0u;
}

uint8_t t1_ifs(t1_terminal *t, uint8_t ifsd)
{
    uint8_t got[URDOS_T1_BLOCK_MAX];
    size_t n = t1_raw(t, 0x00u, 0xC1u, &ifsd, 1u, 0u, got);

    return (n == 5u && got[1] == 0xE1u && got[2] == 1u) ? got[3] : 0u;
}

/*
 * A second LSE for the LSE base (TS 102 221 v18.4 clause 8.10: its own file system, security status and CAT session):
 * a card of its own on a copy of the reference image's storage, made after fresh(). urdos_card_init starts the crypto
 * library's arena empty, so this comes before either card draws a random number (urdos/card.h: one card's arena).
 */
static test_storage second_store;
static urdos_fs second_fs;
static urdos_card second_card;

urdos_card *t1_second_lse(void)
{
    memcpy(&second_store, &test_store, sizeof(second_store));
    second_store.api.ctx = &second_store;
    CHECK(urdos_fs_mount(&second_fs, &second_store.api) == URDOS_FS_OK);
    urdos_card_init(&second_card, &urdos_build_features, &second_fs);
    second_card.interfaces = card.interfaces;
    urdos_card_power_on(&second_card);
    return &second_card;
}
