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
 * UrdOS: Tuak, the functions f1, f1*, f2, f3, f4, f5 and f5* of 3GPP TS 35.231 v19 clause 6 on the
 * permutation Keccak-f[1600] of its Annex C. The permutation is the card's own code: the crypto
 * library has it only inside its hash functions.
 */
#ifndef URDOS_TUAK_H
#define URDOS_TUAK_H

#include <stdbool.h>
#include <stdint.h>

#define URDOS_KECCAK_STATE 200u
#define URDOS_TUAK_TOP 32u
#define URDOS_TUAK_RAND 16u
#define URDOS_TUAK_SQN 6u
#define URDOS_TUAK_AMF 2u
#define URDOS_TUAK_AK 6u

/*
 * The permutation on a string of 1600 bits: byte j holds bits 8j to 8j + 7, the lowest first
 * (the mapping of Annex C, s[64(5y + x) + z] = a[x][y][z]).
 */
void urdos_keccak_f1600(uint8_t state[URDOS_KECCAK_STATE]);

/* What an operator chooses (TS 35.231 clause 7.2; TCA v3.4.1 clause 8.4.2): lengths in bytes, and how often the permutation runs. */
typedef struct {
    uint8_t key_len;    /* 16 or 32 */
    uint8_t mac_len;    /* 8, 16 or 32 */
    uint8_t res_len;    /* 4, 8, 16 or 32 */
    uint8_t ck_len;     /* 16 or 32 */
    uint8_t ik_len;     /* 16 or 32 */
    uint8_t iterations; /* at least 1 */
} urdos_tuak_sizes;

bool urdos_tuak_sizes_valid(const urdos_tuak_sizes *sizes);

/* TOPc from TOP and K (clause 6.1). */
bool urdos_tuak_topc(const urdos_tuak_sizes *sizes, const uint8_t *k, const uint8_t top[URDOS_TUAK_TOP], uint8_t topc[URDOS_TUAK_TOP]);

/* f1 and f1* (clauses 6.2 and 6.3): MAC-A and MAC-S of mac_len bytes. Either output may be NULL. */
bool urdos_tuak_f1(const urdos_tuak_sizes *sizes, const uint8_t *k, const uint8_t topc[URDOS_TUAK_TOP],
                   const uint8_t rand[URDOS_TUAK_RAND], const uint8_t sqn[URDOS_TUAK_SQN], const uint8_t amf[URDOS_TUAK_AMF],
                   uint8_t *mac_a, uint8_t *mac_s);

/* f2 to f5 (clause 6.4) and f5* (clause 6.5): RES, CK, IK of their lengths, AK and the AK of re-synchronisation. Any output may be NULL. */
bool urdos_tuak_f2345(const urdos_tuak_sizes *sizes, const uint8_t *k, const uint8_t topc[URDOS_TUAK_TOP],
                      const uint8_t rand[URDOS_TUAK_RAND], uint8_t *res, uint8_t *ck, uint8_t *ik, uint8_t ak[URDOS_TUAK_AK],
                      uint8_t ak_resync[URDOS_TUAK_AK]);

/* f5** (TS 35.249 v19.1 clause 9.2.2): the AK of AUTS from RAND and MAC-S of mac_len bytes. */
bool urdos_tuak_f5_star_star(const urdos_tuak_sizes *sizes, const uint8_t *k, const uint8_t topc[URDOS_TUAK_TOP],
                             const uint8_t rand[URDOS_TUAK_RAND], const uint8_t *mac_s, uint8_t ak[URDOS_TUAK_AK]);

#endif
