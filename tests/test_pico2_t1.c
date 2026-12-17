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
 * UrdOS tests: T = 1 on the Pico 2's contacts, the port's part (ports/pico2/t1_port.c) on a model
 * of the line. contact.c moves the characters through the PIO and is not built on the
 * workstation; what it decides around each character (its time, BGT before an answer, CWT, the
 * S(WTX request) of a long command, the display between blocks) is t1_port.c's, and is held here:
 *
 *   - the receiver's word (contact.pio t1_rx: nine bits from bit 23) for every octet and both parities;
 *   - the times from the clock and F / D: CWT 43 etu and its margin (TS 102 221 v18.4 clause 7.2.3.1.3), BWT (TS 102 230-1
 *     v17.3 clause 7.3.2.2.1), the multiplier of the S(WTX request), the display allowed only where the FIFO covers it;
 *   - the core's own terminal (tests/t1_terminal.c, the checks of tests/test_iso_t1.c: exchange, chaining both ways,
 *     S(IFS), bad EDC, parity, LEN 'FF', R-block recovery) run through the port's path at (372, 1), (512, 8), (512, 16)
 *     and (512, 32), with the line's times: the terminal's characters 11 etu apart (its shortest, TS 102 230-1 v17.3
 *     clause 7.3.1.4.2 b-1), each taken when t1_rx pushes it (10.5 etu after its edge), its blocks BGT after the card's
 *     last character, the card's characters 13 etu apart (contact.c t1_send), every answer of the card held to BGT
 *     after the terminal's last character and within BWT (clauses 7.2.3.1.4 and 7.2.3.1.5);
 *   - a block cut by CWT and its R-block; the S(WTX request) once half of BWT is gone, once per command, the response held
 *     until the terminal's S(WTX response) (clause 7.2.3.1.6).
 */
#include <stdio.h>
#include <string.h>

#include "../ports/pico2/board.h"
#include "../ports/pico2/t1_port.h"
#include "check.h"
#include "support.h"
#include "t1_terminal.h"
#include "urdos/atr.h"
#include "urdos/iso_t1.h"

#define TO_USIM "00A4040C0CA0000000871002FF49FF0589"
#define PIN1 "002000010830303030FFFFFFFF"
#define PS_PER_US 1000000u

/* The line, in picoseconds: the port's clock and F / D, the last leading edges of either side, what was held. */
typedef struct {
    uint32_t hz;
    uint32_t etu_clocks;
    uint64_t etu_ps;
    uint64_t now_ps;
    uint64_t card_edge_ps;  /* the leading edge of the card's last character */
    uint64_t term_edge_ps;  /* the leading edge of the terminal's last character */
    bool card_sent;
    unsigned answers;
    unsigned bgt_errors;
    unsigned bwt_errors;
    unsigned spacing_errors; /* a terminal's block begun before BGT after the card's last character */
    pico2_t1 port;
} line_model;

static line_model L;
static uint8_t got[URDOS_T1_BLOCK_MAX];

static uint64_t etu(uint64_t n)
{
    return n * L.etu_ps;
}

/* The port's path for each character of the core's terminal (t1_terminal.h t1_take). */
static size_t line_take(urdos_t1 *t1, uint8_t octet, bool parity_error, uint8_t *send, size_t cap)
{
    uint64_t edge;
    uint64_t push;
    uint64_t start;
    size_t n;

    CHECK(t1 == L.port.t1);
    if (t1->rx_len == 0u) {
        /* A new block of the terminal: BGT after the card's last character, and no sooner than now. */
        edge = L.card_sent ? L.card_edge_ps + etu(PICO2_T1_BGT_ETU) : L.now_ps;
        if (edge < L.now_ps) {
            edge = L.now_ps;
        }
    } else {
        edge = L.term_edge_ps + etu(PICO2_T1_CHARACTER_ETU);
    }
    L.term_edge_ps = edge;
    push = edge + etu(21u) / 2u;
    L.now_ps = push;
    n = pico2_t1_char(&L.port, octet, parity_error, push / PS_PER_US, send, cap);
    if (n != 0u) {
        start = pico2_t1_answer_at(&L.port) * PS_PER_US;
        if (start < L.now_ps) {
            start = L.now_ps;
        }
        /* Clause 7.2.3.1.5: BGT < delay < BWT, from the leading edge of the terminal's last character. */
        if (start < edge + etu(PICO2_T1_BGT_ETU)) {
            L.bgt_errors++;
        }
        if (start > edge + (uint64_t)L.port.bwt_us * PS_PER_US) {
            L.bwt_errors++;
        }
        L.card_edge_ps = start + etu(13u) * (n - 1u);
        L.card_sent = true;
        L.now_ps = L.card_edge_ps + etu(11u);
        L.answers++;
    }
    return n;
}

static void line_begin(urdos_t1 *t1, uint32_t hz, uint32_t etu_clocks)
{
    memset(&L, 0, sizeof(L));
    L.hz = hz;
    L.etu_clocks = etu_clocks;
    L.etu_ps = (uint64_t)etu_clocks * 1000000000000u / hz;
    L.now_ps = 1000u * PS_PER_US;
    pico2_t1_begin(&L.port, t1, hz, etu_clocks, L.now_ps / PS_PER_US);
    t1_take = line_take;
}

static void line_end(void)
{
    t1_take = urdos_t1_take;
    CHECK_EQ_U(L.bgt_errors, 0u);
    CHECK_EQ_U(L.bwt_errors, 0u);
}

/* ---- the receiver's word ---- */

static void test_word(void)
{
    unsigned v;
    unsigned wrong = 0u;

    for (v = 0u; v < 256u; v++) {
        uint32_t parity = (uint32_t)(__builtin_popcount(v) & 1);
        /* The nine bits from bit 23; what lies below them is whatever the shift register held, and is ignored. */
        uint32_t good = ((uint32_t)v << 23) | (parity << 31) | (0x007FFFFFu & (v * 0x10101u));
        uint32_t bad = good ^ 0x80000000u;
        uint8_t octet = 0u;

        wrong += pico2_t1_word(good, &octet) ? 1u : 0u;
        wrong += (octet != v) ? 1u : 0u;
        wrong += pico2_t1_word(bad, &octet) ? 0u : 1u;
        wrong += (octet != v) ? 1u : 0u;
        /* A data bit flipped is a parity error too. */
        wrong += pico2_t1_word(good ^ (1u << (23u + (v & 7u))), &octet) ? 0u : 1u;
    }
    CHECK_EQ_U(wrong, 0u);
}

/* ---- the times ---- */

static void test_times(void)
{
    urdos_t1 t1;

    /* One etu of (372, 1) at 3.57 MHz: 104.2 us, rounded up; no clock, no time. */
    CHECK_EQ_U(pico2_t1_etu_us(1u, 372u, 3570000u), 105u);
    CHECK_EQ_U(pico2_t1_etu_us(1u, 372u, 3720000u), 100u);
    CHECK_EQ_U(pico2_t1_etu_us(5u, 16u, 5000000u), 16u);
    CHECK_EQ_U(pico2_t1_etu_us(1u, 372u, 0u), 0u);
    /* BWT with BWI 4 (TS 102 230-1 v17.3 clause 7.3.2.2.1): 11 etu and 16 x 960 x 372 cycles; 1.6 s at 3.57 MHz. */
    CHECK_EQ_U(pico2_t1_bwt_us(4u, 372u, 3570000u), 1601684u);
    CHECK_EQ_U(pico2_t1_bwt_us(4u, 16u, 5000000u), 1142819u);
    CHECK_EQ_U(pico2_t1_bwt_us(0u, 372u, 3720000u), 97100u);
    CHECK_EQ_U(pico2_t1_bwt_us(4u, 372u, 0u), 0u);
    /* The multiplier covers PICO2_T1_COMMAND_MAX_S (120 s), at most 255, at least 1. */
    CHECK_EQ_U(pico2_t1_multiplier(1601684u), 75u);
    CHECK_EQ_U(pico2_t1_multiplier(1142819u), 106u);
    CHECK_EQ_U(pico2_t1_multiplier(1000000u), 120u);
    CHECK_EQ_U(pico2_t1_multiplier(999999u), 121u);
    CHECK_EQ_U(pico2_t1_multiplier(1000u), 255u);
    CHECK_EQ_U(pico2_t1_multiplier(0u), 255u);
    CHECK_EQ_U(pico2_t1_multiplier(200000000u), 1u);
    /* The ATR's TB3 '45': CWT 11 + 32 etu, with a margin of one; BGT's answer 13 etu after the push. */
    memset(&t1, 0, sizeof(t1));
    pico2_t1_begin(&L.port, &t1, 3720000u, 372u, 77u);
    CHECK_EQ_U(L.port.cwt_us, 4400u);
    CHECK_EQ_U(L.port.answer_us, 1300u);
    CHECK_EQ_U(L.port.bwt_us, pico2_t1_bwt_us(4u, 372u, 3720000u));
    CHECK_EQ_U(L.port.wtx_multiplier, pico2_t1_multiplier(L.port.bwt_us));
    CHECK(L.port.last_us == 77u && L.port.t1 == &t1);
    CHECK_EQ_U(pico2_t1_answer_at(&L.port), 77u + 1300u);
    /*
     * The display between blocks (an OLED page, about 3.3 ms) only where the FIFO's 8 characters cover it at 11 etu each:
     * (372, 1) at 5 MHz and 3.57 MHz yes, (512, 8) at 4 MHz no; at its edge, 7 x 11 etu.
     */
    pico2_t1_begin(&L.port, &t1, 5000000u, 372u, 0u);
    CHECK(pico2_t1_idle_allowed(&L.port, 4000u));
    pico2_t1_begin(&L.port, &t1, 3570000u, 372u, 0u);
    CHECK(pico2_t1_idle_allowed(&L.port, 4000u));
    pico2_t1_begin(&L.port, &t1, 4000000u, 64u, 0u);
    CHECK(!pico2_t1_idle_allowed(&L.port, 4000u));
    pico2_t1_begin(&L.port, &t1, 3720000u, 372u, 0u);
    CHECK(pico2_t1_idle_allowed(&L.port, 7699u));
    CHECK(!pico2_t1_idle_allowed(&L.port, 7700u));
    pico2_t1_begin(&L.port, &t1, 0u, 372u, 0u);
    CHECK(!pico2_t1_idle_allowed(&L.port, 0u));
}

/* ---- the core's terminal through the port's path, at each speed ---- */

static const struct {
    uint32_t hz;
    uint32_t etu_clocks;
} speeds[] = { { 3570000u, 372u }, { 4000000u, 64u }, { 4800000u, 32u }, { 5000000u, 16u } };

static void test_exchanges(void)
{
    t1_terminal t;
    size_t s;

    for (s = 0u; s < sizeof(speeds) / sizeof(speeds[0]); s++) {
        uint8_t first[URDOS_T1_BLOCK_MAX];
        size_t first_len;
        size_t n;

        /* A case 3 and a case 2 command, one I-block each. */
        t1_open(&t, 0u, NULL);
        line_begin(&t.t1, speeds[s].hz, speeds[s].etu_clocks);
        CHECK_EQ_U(t1_apdu_hex(&t, "00A4000C022FE2"), 0x9000u);
        CHECK_EQ_U(t1_apdu_hex(&t, "00B000000A"), 0x9000u);
        CHECK(t.r_len == 12u && t.chain_errors == 0u && L.answers == 2u);
        /* R-block recovery: between APDUs an R-block has the last I-block again (clause 7.2.3.4.2). */
        memcpy(first, t.last_in, t.last_in_len);
        first_len = t.last_in_len;
        CHECK(t1_raw(&t, 0x00u, 0x90u, NULL, 0u, 0u, got) == first_len && memcmp(got, first, first_len) == 0);
        /* EDC wrong, a parity error, LEN 'FF': R-blocks '1', '1', '2'; then the exchange goes on. */
        n = t1_raw(&t, 0x00u, 0x00u, (const uint8_t *)"\x00\xA4\x00\x0C\x02\x2F\xE2", 7u, T1_BAD_EDC, got);
        CHECK(n == 4u && got[1] == 0x81u);
        n = t1_raw(&t, 0x00u, 0x00u, (const uint8_t *)"\x00\xA4\x00\x0C\x02\x2F\xE2", 7u, T1_PARITY, got);
        CHECK(n == 4u && got[1] == 0x81u);
        CHECK(t1_raw(&t, 0x00u, 0x00u, NULL, 0xFFu, T1_LEN_FF, got) == 4u && got[1] == 0x82u);
        CHECK_EQ_U(t1_apdu_hex(&t, "00A4000C022FE2"), 0x9000u);
        line_end();

        /* The card's chain at the default IFSD (32) and at 254 after S(IFS): READ BINARY of 256 octets. */
        t1_open(&t, 0u, NULL);
        line_begin(&t.t1, speeds[s].hz, speeds[s].etu_clocks);
        CHECK_EQ_U(t1_apdu_hex(&t, TO_USIM), 0x9000u);
        CHECK_EQ_U(t1_apdu_hex(&t, PIN1), 0x9000u);
        CHECK_EQ_U(t1_apdu_hex(&t, "00A4000C026F20"), 0x9000u);
        t.blocks_in = 0u;
        CHECK_EQ_U(t1_apdu_hex(&t, "00B0000000"), 0x9000u);
        CHECK(t.r_len == 258u && t.largest_inf == 32u && t.blocks_in == 9u && t.chain_errors == 0u);
        CHECK_EQ_U(t1_ifs(&t, 254u), 254u);
        t.blocks_in = 0u;
        t.largest_inf = 0u;
        CHECK_EQ_U(t1_apdu_hex(&t, "00B0000000"), 0x9000u);
        CHECK(t.r_len == 258u && t.largest_inf == 254u && t.blocks_in == 2u && t.chain_errors == 0u);
        line_end();

        /* The terminal's chain: SELECT with 255 octets in blocks of 16, each acknowledged (clause 7.2.3.5). */
        {
            uint8_t apdu[5u + 255u];
            unsigned sw;

            memset(apdu, 0xFF, sizeof(apdu));
            apdu[0] = 0x00u;
            apdu[1] = 0xA4u;
            apdu[2] = 0x00u;
            apdu[3] = 0x04u;
            apdu[4] = 0xFFu;
            t1_open(&t, 0u, NULL);
            line_begin(&t.t1, speeds[s].hz, speeds[s].etu_clocks);
            t.out_size = 16u;
            sw = t1_apdu(&t, apdu, sizeof(apdu));
            CHECK(t.chain_errors == 0u && t.acks == (sizeof(apdu) - 1u) / 16u);
            CHECK(sw == 0x6A82u || sw == 0x6700u || sw == 0x6A87u || sw == 0x6A86u);
            line_end();
        }
    }
}

/* ---- CWT ---- */

static void test_cwt(void)
{
    t1_terminal t;
    uint8_t send[URDOS_T1_BLOCK_MAX];
    size_t s;

    for (s = 0u; s < sizeof(speeds) / sizeof(speeds[0]); s++) {
        uint64_t at = 5000u;
        uint32_t cwt;

        t1_open(&t, 0u, NULL);
        pico2_t1_begin(&L.port, &t.t1, speeds[s].hz, speeds[s].etu_clocks, at);
        cwt = L.port.cwt_us;
        CHECK_EQ_U(cwt, pico2_t1_etu_us(44u, speeds[s].etu_clocks, speeds[s].hz));
        /* No block begun: nothing to cut, however long the line is quiet. */
        CHECK_EQ_U(pico2_t1_quiet(&L.port, at + 10u * cwt, send, sizeof(send)), 0u);
        /* Three characters of a block, the last at `at`: up to CWT and its margin nothing; past it, R(0) with '2'. */
        CHECK_EQ_U(pico2_t1_char(&L.port, 0x00u, false, at, send, sizeof(send)), 0u);
        CHECK_EQ_U(pico2_t1_char(&L.port, 0x00u, false, at + 50u, send, sizeof(send)), 0u);
        at += 100u;
        CHECK_EQ_U(pico2_t1_char(&L.port, 0x05u, false, at, send, sizeof(send)), 0u);
        CHECK_EQ_U(pico2_t1_quiet(&L.port, at + cwt, send, sizeof(send)), 0u);
        CHECK(pico2_t1_quiet(&L.port, at + cwt + 1u, send, sizeof(send)) == 4u && send[1] == 0x82u && urdos_t1_lrc(send, 4u) == 0u);
        CHECK(t.t1.rx_len == 0u && pico2_t1_quiet(&L.port, at + 3u * cwt, send, sizeof(send)) == 0u);
        /* A wrong parity in the block cut: '1'. */
        CHECK_EQ_U(pico2_t1_char(&L.port, 0x00u, true, at, send, sizeof(send)), 0u);
        CHECK(pico2_t1_quiet(&L.port, at + cwt + 1u, send, sizeof(send)) == 4u && send[1] == 0x81u);
        /* The exchange goes on after it. */
        line_begin(&t.t1, speeds[s].hz, speeds[s].etu_clocks);
        CHECK_EQ_U(t1_apdu_hex(&t, "00A4000C022FE2"), 0x9000u);
        line_end();
    }
}

/* ---- S(WTX request) ---- */

/* The terminal's I-block of a command, the core holding the command for the port (hold_commands): nothing sent yet. */
static void command_waits(t1_terminal *t, const char *hex)
{
    uint8_t apdu[32];
    size_t len = hex_bytes(hex, apdu, sizeof(apdu));

    CHECK_EQ_U(t1_raw(t, 0x00u, (uint8_t)(t->terminal_ns << 6), apdu, (uint8_t)len, 0u, got), 0u);
    t->terminal_ns ^= 1u;
    CHECK(urdos_t1_ready(&t->t1));
}

static void test_wtx(void)
{
    t1_terminal t;
    uint8_t send[URDOS_T1_BLOCK_MAX];
    size_t s;

    for (s = 0u; s < sizeof(speeds) / sizeof(speeds[0]); s++) {
        uint64_t last;
        uint32_t half;
        uint8_t m;
        size_t n;

        t1_open(&t, 0u, NULL);
        line_begin(&t.t1, speeds[s].hz, speeds[s].etu_clocks);
        t.t1.hold_commands = true;
        m = L.port.wtx_multiplier;
        half = L.port.bwt_us / 2u;
        /* No command: no request, however long. */
        CHECK_EQ_U(pico2_t1_wtx_due(&L.port, L.port.last_us + 10u * L.port.bwt_us, send, sizeof(send)), 0u);
        command_waits(&t, "00A4000C022FE2");
        last = L.port.last_us;
        /* Before half of BWT nothing; at it the S(WTX request) with the multiplier (Table 7.9 '03', INF one octet). */
        CHECK_EQ_U(pico2_t1_wtx_due(&L.port, last + half - 1u, send, sizeof(send)), 0u);
        n = pico2_t1_wtx_due(&L.port, last + half, send, sizeof(send));
        CHECK(n == 5u && send[0] == 0x00u && send[1] == 0xC3u && send[2] == 1u && send[3] == m && urdos_t1_lrc(send, 5u) == 0u);
        /* Once per command: the core holds it while its response is owed. */
        CHECK_EQ_U(pico2_t1_wtx_due(&L.port, last + 3u * half, send, sizeof(send)), 0u);
        /* The command done: its block held until the S(WTX response) with the same multiplier, then the I-block. */
        CHECK_EQ_U(urdos_t1_run(&t.t1, send, sizeof(send)), 0u);
        n = t1_raw(&t, 0x00u, 0xE3u, &m, 1u, 0u, got);
        CHECK(n == 6u && (got[1] & 0x80u) == 0u && got[3] == 0x90u && got[4] == 0x00u);
        t.card_ns ^= 1u;
        /* The next command has its own request, and one that runs (urdos_t1_running) too. */
        command_waits(&t, "00B000000A");
        last = L.port.last_us;
        CHECK(pico2_t1_wtx_due(&L.port, last + half, send, sizeof(send)) == 5u);
        CHECK_EQ_U(urdos_t1_run(&t.t1, send, sizeof(send)), 0u);
        n = t1_raw(&t, 0x00u, 0xE3u, &m, 1u, 0u, got);
        CHECK(n == 16u && got[13] == 0x90u && got[14] == 0x00u);
        t.card_ns ^= 1u;
        t.t1.hold_commands = false;
        t.t1.running = true;
        CHECK(pico2_t1_wtx_due(&L.port, L.port.last_us + half, send, sizeof(send)) == 5u);
        t.t1.running = false;
        line_end();
    }
}

/* ---- the blocks kept while the board started ---- */

/* A block of the terminal as its characters: NAD '00', PCB, LEN, INF, LRC. */
static size_t kept_block(uint8_t *b, uint8_t pcb, const uint8_t *inf, uint8_t len)
{
    b[0] = 0x00u;
    b[1] = pcb;
    b[2] = len;
    if (len != 0u) {
        memcpy(&b[3], inf, len);
    }
    b[3u + len] = urdos_t1_lrc(b, 3u + (size_t)len);
    return 4u + (size_t)len;
}

#define SELECT_EF "\x00\xA4\x00\x0C\x02\x2F\xE2"

/* The card's I-block N(S) 0 with '90 00' alone, the answer of SELECT_EF. */
static bool select_answer(const uint8_t *b, size_t n)
{
    return n == 6u && b[0] == 0x00u && b[1] == 0x00u && b[2] == 2u && b[3] == 0x90u && b[4] == 0x00u && urdos_t1_lrc(b, 6u) == 0u;
}

static void test_replay(void)
{
    t1_terminal t;
    uint8_t kept[3u * URDOS_T1_BLOCK_MAX];
    uint8_t send[URDOS_T1_BLOCK_MAX];
    uint8_t ifsd = 0xFEu;
    size_t s;

    for (s = 0u; s < sizeof(speeds) / sizeof(speeds[0]); s++) {
        uint64_t now;
        size_t k;
        size_t n;
        uint8_t m;

        /* The first block and the terminal's R(0) after its BWT ran out (clause 7.2.3.4.1): one answer, the I-block. */
        t1_open(&t, 0u, NULL);
        line_begin(&t.t1, speeds[s].hz, speeds[s].etu_clocks);
        now = L.port.last_us + 3u * L.port.bwt_us;
        k = kept_block(kept, 0x00u, (const uint8_t *)SELECT_EF, 7u);
        k += kept_block(&kept[k], 0x80u, NULL, 0u);
        n = pico2_t1_replay(&L.port, kept, k, 0u, now, send, sizeof(send));
        CHECK(select_answer(send, n));
        /* The exchange goes on from there: the terminal's next I-block is N(S) 1, the card's too. */
        t.terminal_ns = 1u;
        t.card_ns = 1u;
        CHECK_EQ_U(t1_apdu_hex(&t, "00B000000A"), 0x9000u);
        CHECK(t.chain_errors == 0u);
        line_end();

        /* Two R(0) behind it: still one answer, the same. */
        t1_open(&t, 0u, NULL);
        line_begin(&t.t1, speeds[s].hz, speeds[s].etu_clocks);
        now = L.port.last_us + 5u * L.port.bwt_us;
        k = kept_block(kept, 0x00u, (const uint8_t *)SELECT_EF, 7u);
        k += kept_block(&kept[k], 0x80u, NULL, 0u);
        k += kept_block(&kept[k], 0x80u, NULL, 0u);
        CHECK(select_answer(send, pico2_t1_replay(&L.port, kept, k, 0u, now, send, sizeof(send))));
        line_end();

        /* An S(IFS request) sent three times (clause 7.2.3.4.2): one S(IFS response). */
        t1_open(&t, 0u, NULL);
        line_begin(&t.t1, speeds[s].hz, speeds[s].etu_clocks);
        now = L.port.last_us + 4u * L.port.bwt_us;
        k = kept_block(kept, 0xC1u, &ifsd, 1u);
        k += kept_block(&kept[k], 0xC1u, &ifsd, 1u);
        k += kept_block(&kept[k], 0xC1u, &ifsd, 1u);
        n = pico2_t1_replay(&L.port, kept, k, 0u, now, send, sizeof(send));
        CHECK(n == 5u && send[1] == 0xE1u && send[2] == 1u && send[3] == 0xFEu && urdos_t1_lrc(send, 5u) == 0u);
        CHECK_EQ_U(t1_apdu_hex(&t, "00A4000C022FE2"), 0x9000u);
        line_end();

        /* A whole block and the start of the terminal's R(0): nothing yet, the R(0)'s rest comes live, CWT from now. */
        t1_open(&t, 0u, NULL);
        line_begin(&t.t1, speeds[s].hz, speeds[s].etu_clocks);
        now = L.port.last_us + 3u * L.port.bwt_us;
        k = kept_block(kept, 0x00u, (const uint8_t *)SELECT_EF, 7u);
        k += kept_block(&kept[k], 0x80u, NULL, 0u);
        CHECK_EQ_U(pico2_t1_replay(&L.port, kept, k - 2u, 0u, now, send, sizeof(send)), 0u);
        CHECK(t.t1.rx_len == 2u && L.port.last_us == now);
        CHECK_EQ_U(pico2_t1_quiet(&L.port, now + L.port.cwt_us, send, sizeof(send)), 0u);
        CHECK_EQ_U(pico2_t1_char(&L.port, kept[k - 2u], false, now + 100u, send, sizeof(send)), 0u);
        CHECK(select_answer(send, pico2_t1_char(&L.port, kept[k - 1u], false, now + 200u, send, sizeof(send))));
        line_end();

        /* A wrong parity in the kept block's second character: its R-block '1'. */
        t1_open(&t, 0u, NULL);
        line_begin(&t.t1, speeds[s].hz, speeds[s].etu_clocks);
        now = L.port.last_us + 2u * L.port.bwt_us;
        k = kept_block(kept, 0x00u, (const uint8_t *)SELECT_EF, 7u);
        n = pico2_t1_replay(&L.port, kept, k, 2u, now, send, sizeof(send));
        CHECK(n == 4u && send[1] == 0x81u && urdos_t1_lrc(send, 4u) == 0u);
        line_end();

        /* A command the kept block completes: its S(WTX request) is due at once (its BWT ran during the start). */
        t1_open(&t, 0u, NULL);
        line_begin(&t.t1, speeds[s].hz, speeds[s].etu_clocks);
        t.t1.hold_commands = true;
        m = L.port.wtx_multiplier;
        now = L.port.last_us + 3u * L.port.bwt_us;
        k = kept_block(kept, 0x00u, (const uint8_t *)SELECT_EF, 7u);
        CHECK_EQ_U(pico2_t1_replay(&L.port, kept, k, 0u, now, send, sizeof(send)), 0u);
        CHECK(urdos_t1_ready(&t.t1));
        n = pico2_t1_wtx_due(&L.port, now, send, sizeof(send));
        CHECK(n == 5u && send[1] == 0xC3u && send[3] == m);
        CHECK_EQ_U(urdos_t1_run(&t.t1, send, sizeof(send)), 0u);
        t.terminal_ns = 1u;
        n = t1_raw(&t, 0x00u, 0xE3u, &m, 1u, 0u, got);
        CHECK(select_answer(got, n));
        t.t1.hold_commands = false;
        line_end();
    }
}

void test_pico2_t1(void); /* tests/test_main.c */
void test_pico2_t1(void)
{
    test_word();
    test_times();
    test_exchanges();
    test_cwt();
    test_wtx();
    test_replay();
}
