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

/* UrdOS: the permutation Keccak-f[1600]. 3GPP TS 35.231 v19 Annex C. */
#include "urdos/tuak.h"

/* The rotation of lane (x, y), "(t + 1)(t + 2)/2" of the annex's second table, as [y][x]. */
static const uint8_t ROTATION[5][5] = {
    { 0u, 1u, 62u, 28u, 27u }, { 36u, 44u, 6u, 55u, 20u }, { 3u, 10u, 43u, 25u, 39u }, { 41u, 45u, 15u, 21u, 8u }, { 18u, 2u, 61u, 56u, 14u },
};

static uint64_t rotl(uint64_t value, unsigned by)
{
    return (by == 0u) ? value : ((value << by) | (value >> (64u - by)));
}

/*
 * rc[t] = (x^t mod x^8 + x^6 + x^5 + x^4 + 1) mod x: one step of the shift register, the bit it
 * gives. The round constant has rc[j + 7 ir] at bit 2^j - 1 for j = 0 to 6.
 */
static unsigned lfsr_step(uint8_t *state)
{
    unsigned bit = *state & 1u;

    *state = (uint8_t)((*state & 0x80u) != 0u ? ((unsigned)(*state << 1) ^ 0x71u) : (unsigned)(*state << 1));
    return bit;
}

void urdos_keccak_f1600(uint8_t state[URDOS_KECCAK_STATE])
{
    uint64_t a[25];
    uint64_t b[25];
    uint64_t c[5];
    uint8_t lfsr = 1u;
    unsigned round;
    unsigned x;
    unsigned y;
    unsigned i;

    /* Lane (x, y) is the 64 bits from 64(5y + x), bit z at weight 2^z. */
    for (i = 0u; i < 25u; i++) {
        a[i] = 0u;
        for (x = 0u; x < 8u; x++) {
            a[i] |= (uint64_t)state[8u * i + x] << (8u * x);
        }
    }
    for (round = 0u; round < 24u; round++) {
        uint64_t constant = 0u;

        /* theta: each bit takes the parities of the column to its left and of the one to its right one bit back. */
        for (x = 0u; x < 5u; x++) {
            c[x] = a[x] ^ a[x + 5u] ^ a[x + 10u] ^ a[x + 15u] ^ a[x + 20u];
        }
        for (x = 0u; x < 5u; x++) {
            uint64_t d = c[(x + 4u) % 5u] ^ rotl(c[(x + 1u) % 5u], 1u);

            for (y = 0u; y < 5u; y++) {
                a[5u * y + x] ^= d;
            }
        }
        /* rho and pi: lane (x, y), rotated, goes to (y, 2x + 3y). */
        for (x = 0u; x < 5u; x++) {
            for (y = 0u; y < 5u; y++) {
                b[5u * ((2u * x + 3u * y) % 5u) + y] = rotl(a[5u * y + x], ROTATION[y][x]);
            }
        }
        /* chi: a[x] = b[x] + (b[x + 1] + 1) b[x + 2] along each row. */
        for (y = 0u; y < 5u; y++) {
            for (x = 0u; x < 5u; x++) {
                a[5u * y + x] = b[5u * y + x] ^ (~b[5u * y + (x + 1u) % 5u] & b[5u * y + (x + 2u) % 5u]);
            }
        }
        /* iota: the round constant into lane (0, 0). */
        for (i = 0u; i < 7u; i++) {
            if (lfsr_step(&lfsr) != 0u) {
                constant |= (uint64_t)1u << ((1u << i) - 1u);
            }
        }
        a[0] ^= constant;
    }
    for (i = 0u; i < 25u; i++) {
        for (x = 0u; x < 8u; x++) {
            state[8u * i + x] = (uint8_t)(a[i] >> (8u * x));
        }
    }
}
