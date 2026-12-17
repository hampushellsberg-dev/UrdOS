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

/* UrdOS on the Pico 2: T = 1 on the contacts, the port's part (t1_port.h). */
#include "t1_port.h"

#include "urdos/atr.h"

/* The release build keeps the code of the characters in RAM, as start.c's START_RAM. */
#if defined(URDOS_PICO2_RELEASE) && URDOS_PICO2_RELEASE
#define T1_RAM(name) __attribute__((section(".time_critical." #name))) name
#else
#define T1_RAM(name) name
#endif

bool T1_RAM(pico2_t1_word)(uint32_t word, uint8_t *octet)
{
    uint8_t value = (uint8_t)(word >> 23);
    /* The data and the parity bit folded into one bit: no library call (the M33 has no population count; libgcc's would sit in RAM). */
    uint32_t ones = (word >> 23) & 0x1FFu;

    *octet = value;
    ones ^= ones >> 8;
    ones ^= ones >> 4;
    ones ^= ones >> 2;
    ones ^= ones >> 1;
    /* Even parity (TS 102 221 v18.4 clause 7.2.1.0): the ones of the data and the parity bit together are even. */
    return (ones & 1u) != 0u;
}

uint32_t pico2_t1_etu_us(uint32_t etu, uint32_t etu_clocks, uint32_t hz)
{
    if (hz == 0u) {
        return 0u;
    }
    return (uint32_t)(((uint64_t)etu * etu_clocks * 1000000u + hz - 1u) / hz);
}

uint32_t pico2_t1_bwt_us(uint8_t bwi, uint32_t etu_clocks, uint32_t hz)
{
    if (hz == 0u) {
        return 0u;
    }
    /* 11 etu, and 2^BWI x 960 x 372 clock cycles (TS 102 230-1 v17.3 clause 7.3.2.2.1: "BWT = 11 + (2BWI x 960 x 372/f)"). */
    return (uint32_t)(((uint64_t)11u * etu_clocks + ((uint64_t)1u << bwi) * 960u * 372u) * 1000000u / hz);
}

uint8_t pico2_t1_multiplier(uint32_t bwt_us)
{
    uint64_t need = (uint64_t)PICO2_T1_COMMAND_MAX_S * 1000000u;
    uint64_t m;

    if (bwt_us == 0u) {
        return 255u;
    }
    m = (need + bwt_us - 1u) / bwt_us;
    if (m < 1u) {
        return 1u;
    }
    return (m > 255u) ? 255u : (uint8_t)m;
}

void pico2_t1_begin(pico2_t1 *p, urdos_t1 *t1, uint32_t hz, uint32_t etu_clocks, uint64_t now_us)
{
    uint8_t bwi = (uint8_t)(URDOS_ATR_T1_TB >> 4);
    uint8_t cwi = (uint8_t)(URDOS_ATR_T1_TB & 0x0Fu);

    p->t1 = t1;
    p->hz = hz;
    p->etu_clocks = etu_clocks;
    p->cwt_us = pico2_t1_etu_us(11u + (1u << cwi) + PICO2_T1_CWT_MARGIN_ETU, etu_clocks, hz);
    p->bwt_us = pico2_t1_bwt_us(bwi, etu_clocks, hz);
    p->answer_us = pico2_t1_etu_us(PICO2_T1_ANSWER_ETU, etu_clocks, hz);
    p->wtx_multiplier = pico2_t1_multiplier(p->bwt_us);
    p->last_us = now_us;
}

size_t T1_RAM(pico2_t1_char)(pico2_t1 *p, uint8_t octet, bool parity_error, uint64_t now_us, uint8_t *send, size_t cap)
{
    /* Before the core takes it: a command the block completes runs inside urdos_t1_take, and the tick times it from here. */
    p->last_us = now_us;
    return urdos_t1_take(p->t1, octet, parity_error, send, cap);
}

size_t T1_RAM(pico2_t1_replay)(pico2_t1 *p, const uint8_t *kept, size_t len, size_t parity_at, uint64_t now_us,
                               uint8_t *send, size_t cap)
{
    /* Unsigned: a start shorter than half of BWT wraps, and now_us minus it is still half of BWT (pico2_t1_wtx_due). */
    uint64_t at = now_us - p->bwt_us / 2u;
    size_t n = 0u;
    size_t i;

    for (i = 0u; i < len; i++) {
        /* Each whole block's answer replaces the one before: the last asks for what the earlier ones did. */
        n = pico2_t1_char(p, kept[i], parity_at == i + 1u, at, send, cap);
    }
    if (p->t1->rx_len != 0u) {
        p->last_us = now_us;
        return 0u;
    }
    return n;
}

uint64_t T1_RAM(pico2_t1_answer_at)(const pico2_t1 *p)
{
    return p->last_us + p->answer_us;
}

size_t T1_RAM(pico2_t1_quiet)(pico2_t1 *p, uint64_t now_us, uint8_t *send, size_t cap)
{
    if (p->t1->rx_len == 0u || now_us - p->last_us <= p->cwt_us) {
        return 0u;
    }
    return urdos_t1_cut(p->t1, send, cap);
}

size_t T1_RAM(pico2_t1_wtx_due)(pico2_t1 *p, uint64_t now_us, uint8_t *send, size_t cap)
{
    /*
     * Half of BWT gone since the block that started the command (clause 7.2.3.1.4 counts from its last character). The core
     * sends one S(WTX request) while a command runs and none while one waits for its response (urdos_t1_wtx), so the tick
     * may ask at every turn: the terminal's S(WTX response) is taken only once the command is done.
     */
    if (now_us - p->last_us < p->bwt_us / 2u) {
        return 0u;
    }
    return urdos_t1_wtx(p->t1, p->wtx_multiplier, send, cap);
}

bool T1_RAM(pico2_t1_idle_allowed)(const pico2_t1 *p, uint32_t idle_us)
{
    /* The characters that can come in idle_us at the shortest spacing, the first one included, fit in the FIFO. */
    return (uint64_t)idle_us < (uint64_t)(PICO2_RX_FIFO - 1u) * pico2_t1_etu_us(PICO2_T1_CHARACTER_ETU, p->etu_clocks, p->hz) &&
           p->hz != 0u;
}
