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
 * UrdOS: Keccak-f[1600] (3GPP TS 35.231 v19 Annex C, as core/src/keccak.c) in three shares (urdos/mask.h). The
 * linear steps act on each share alone; chi is the threshold implementation of Bilgin et al. (CARDIS 2013):
 * output share j = A(j+1) xor (not B(j+1) and C(j+1)) xor (B(j+1) and C(j+2)) xor (B(j+2) and C(j+1)), A, B, C
 * the lanes x, x + 1, x + 2 of a row and the share indices modulo 3. Summed over j it is a xor (not b and c):
 * the terms B(i) C(k) for every pair (i, k) appear once, which is b c, and the C(j+1) of "not B" sum to c.
 * Each output share takes two input shares only (non-complete), but the output sharing is not uniform: counted
 * over one row of five bits, a value's 1,024 sharings give between 721 and 1,023 distinct output sharings,
 * never 1,024 (by enumeration). So after each round the shares are refreshed with fresh masks, r1 into share
 * 0, r2 into share 1, r1 xor r2 into share 2, which makes the sharing uniform again for the next round.
 */
#include <string.h>

#include "urdos/mask.h"
#include "urdos/wipe.h"

/* Annex C's rotations, [y][x], as keccak.c has them. */
static const uint8_t ROTATION[5][5] = {
    { 0u, 1u, 62u, 28u, 27u }, { 36u, 44u, 6u, 55u, 20u }, { 3u, 10u, 43u, 25u, 39u }, { 41u, 45u, 15u, 21u, 8u }, { 18u, 2u, 61u, 56u, 14u },
};

static uint64_t rotl(uint64_t value, unsigned by)
{
    return (by == 0u) ? value : ((value << by) | (value >> (64u - by)));
}

/* Annex C's round constant of round `round`: rc[j + 7 round] at bit 2^j - 1, from the shift register of keccak.c. */
static uint64_t round_constant(unsigned round)
{
    uint8_t lfsr = 1u;
    uint64_t constant = 0u;
    unsigned t;

    for (t = 0u; t < 7u * (round + 1u); t++) {
        unsigned bit = lfsr & 1u;

        lfsr = (uint8_t)((lfsr & 0x80u) != 0u ? ((unsigned)(lfsr << 1) ^ 0x71u) : (unsigned)(lfsr << 1));
        if (t >= 7u * round && bit != 0u) {
            constant |= (uint64_t)1u << ((1u << (t - 7u * round)) - 1u);
        }
    }
    return constant;
}

/* theta, rho and pi on one share: linear, so each share goes alone. */
static void linear(uint64_t a[25])
{
    uint64_t b[25];
    uint64_t c[5];
    unsigned x;
    unsigned y;

    for (x = 0u; x < 5u; x++) {
        c[x] = a[x] ^ a[x + 5u] ^ a[x + 10u] ^ a[x + 15u] ^ a[x + 20u];
    }
    for (x = 0u; x < 5u; x++) {
        uint64_t d = c[(x + 4u) % 5u] ^ rotl(c[(x + 1u) % 5u], 1u);

        for (y = 0u; y < 5u; y++) {
            a[5u * y + x] ^= d;
        }
    }
    for (x = 0u; x < 5u; x++) {
        for (y = 0u; y < 5u; y++) {
            b[5u * ((2u * x + 3u * y) % 5u) + y] = rotl(a[5u * y + x], ROTATION[y][x]);
        }
    }
    memcpy(a, b, sizeof(b));
}

void urdos_keccak_round_shares(urdos_keccak_shares *shares, unsigned round)
{
    uint64_t row[URDOS_KECCAK_SHARES][5];
    unsigned j;
    unsigned x;
    unsigned y;

    for (j = 0u; j < URDOS_KECCAK_SHARES; j++) {
        linear(shares->lane[j]);
    }
    for (y = 0u; y < 5u; y++) {
        for (j = 0u; j < URDOS_KECCAK_SHARES; j++) {
            memcpy(row[j], &shares->lane[j][5u * y], sizeof(row[j]));
        }
        for (j = 0u; j < URDOS_KECCAK_SHARES; j++) {
            const uint64_t *s1 = row[(j + 1u) % 3u];
            const uint64_t *s2 = row[(j + 2u) % 3u];

            for (x = 0u; x < 5u; x++) {
                uint64_t b1 = s1[(x + 1u) % 5u];
                uint64_t c1 = s1[(x + 2u) % 5u];
                uint64_t b2 = s2[(x + 1u) % 5u];
                uint64_t c2 = s2[(x + 2u) % 5u];

                shares->lane[j][5u * y + x] = s1[x] ^ (~b1 & c1) ^ (b1 & c2) ^ (b2 & c1);
            }
        }
    }
    shares->lane[0][0] ^= round_constant(round);
    urdos_wipe(row, sizeof(row));
}

/* Two lanes of fresh masks per lane (2 x 200 octets drawn): r1 into share 0, r2 into share 1, r1 xor r2 into share 2. */
static bool refresh(urdos_keccak_shares *shares, uint8_t masks[400])
{
    unsigned i;
    unsigned x;

    if (!urdos_mask_draw(masks, 400u)) {
        return false;
    }
    for (i = 0u; i < 25u; i++) {
        uint64_t r1 = 0u;
        uint64_t r2 = 0u;

        for (x = 0u; x < 8u; x++) {
            r1 |= (uint64_t)masks[8u * i + x] << (8u * x);
            r2 |= (uint64_t)masks[200u + 8u * i + x] << (8u * x);
        }
        shares->lane[0][i] ^= r1;
        shares->lane[1][i] ^= r2;
        shares->lane[2][i] ^= r1 ^ r2;
    }
    return true;
}

bool urdos_keccak_f1600_masked(uint8_t state[200])
{
    urdos_keccak_shares shares;
    uint8_t masks[2u * 200u];
    unsigned i;
    unsigned x;
    unsigned round;
    bool ok = urdos_mask_draw(masks, sizeof(masks));

    if (ok) {
        /* Lane i is the 64 bits from 64 i, bit z at weight 2^z (keccak.c). Shares 1 and 2 the masks, share 0 the rest. */
        for (i = 0u; i < 25u; i++) {
            uint64_t m1 = 0u;
            uint64_t m2 = 0u;
            uint64_t v = 0u;

            for (x = 0u; x < 8u; x++) {
                m1 |= (uint64_t)masks[8u * i + x] << (8u * x);
                m2 |= (uint64_t)masks[200u + 8u * i + x] << (8u * x);
            }
            shares.lane[1][i] = m1;
            shares.lane[2][i] = m2;
            for (x = 0u; x < 8u; x++) {
                v |= (uint64_t)state[8u * i + x] << (8u * x);
            }
            /* (value xor m1) first, then xor m2: never value alone after the load. */
            shares.lane[0][i] = v ^ m1;
            shares.lane[0][i] ^= m2;
        }
        /* Refreshed between rounds, not after the last: 400 + 23 x 400 octets drawn per permutation. */
        for (round = 0u; ok && round < 24u; round++) {
            urdos_keccak_round_shares(&shares, round);
            ok = round == 23u || refresh(&shares, masks);
        }
    }
    if (ok) {
        for (i = 0u; i < 25u; i++) {
            uint64_t v = shares.lane[0][i] ^ shares.lane[1][i];

            v ^= shares.lane[2][i];
            for (x = 0u; x < 8u; x++) {
                state[8u * i + x] = (uint8_t)(v >> (8u * x));
            }
        }
    }
    urdos_wipe(&shares, sizeof(shares));
    urdos_wipe(masks, sizeof(masks));
    return ok;
}
