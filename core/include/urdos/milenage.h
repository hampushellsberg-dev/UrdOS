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
 * UrdOS: Milenage, the functions f1, f1*, f2, f3, f4, f5 and f5* of 3GPP TS 35.206 v19 clause 4.1
 * with AES-128 as the block cipher (clause 4.2). The constants are parameters, because a
 * profile can bring its own (TCA v3.4.1 clause 8.4.2, rotationConstants and xoringConstants).
 */
#ifndef URDOS_MILENAGE_H
#define URDOS_MILENAGE_H

#include <stdbool.h>
#include <stdint.h>

#define URDOS_MILENAGE_KEY 16u
#define URDOS_MILENAGE_RAND 16u
#define URDOS_MILENAGE_SQN 6u
#define URDOS_MILENAGE_AMF 2u
#define URDOS_MILENAGE_MAC 8u
#define URDOS_MILENAGE_RES 8u
#define URDOS_MILENAGE_AK 6u

/* r1 to r5 in bits, 0 to 127, and c1 to c5, most significant byte first. */
typedef struct {
    uint8_t r[5];
    uint8_t c[5][16];
} urdos_milenage_constants;

/* The values of clause 4.1: r = 64, 0, 32, 64, 96; c1 = 0 and c2 to c5 with one bit set. */
extern const urdos_milenage_constants urdos_milenage_default;

/*
 * A set of constants is usable when every r is below 128 and no two pairs (ci, ri) are the same
 * (clause 5.3: "the pairs (ci, ri) must all be different").
 */
bool urdos_milenage_constants_valid(const urdos_milenage_constants *constants);

/* OPc = OP xor E[OP]K. */
bool urdos_milenage_opc(const uint8_t k[URDOS_MILENAGE_KEY], const uint8_t op[16], uint8_t opc[16]);

/* f1 and f1*: MAC-A and MAC-S. Either output may be NULL. */
bool urdos_milenage_f1(const uint8_t k[URDOS_MILENAGE_KEY], const uint8_t opc[16], const urdos_milenage_constants *constants,
                       const uint8_t rand[URDOS_MILENAGE_RAND], const uint8_t sqn[URDOS_MILENAGE_SQN],
                       const uint8_t amf[URDOS_MILENAGE_AMF], uint8_t mac_a[URDOS_MILENAGE_MAC], uint8_t mac_s[URDOS_MILENAGE_MAC]);

/* f2, f3, f4, f5 and f5*: RES, CK, IK, AK and the AK of re-synchronisation. Any output may be NULL. */
bool urdos_milenage_f2345(const uint8_t k[URDOS_MILENAGE_KEY], const uint8_t opc[16], const urdos_milenage_constants *constants,
                          const uint8_t rand[URDOS_MILENAGE_RAND], uint8_t res[URDOS_MILENAGE_RES], uint8_t ck[16], uint8_t ik[16],
                          uint8_t ak[URDOS_MILENAGE_AK], uint8_t ak_resync[URDOS_MILENAGE_AK]);

/* f5** (TS 35.249 v19.1 clause 8.2.2): the AK of AUTS from RAND and MAC-S, for a USIM whose EF eAKA asks for it. */
bool urdos_milenage_f5_star_star(const uint8_t k[URDOS_MILENAGE_KEY], const uint8_t opc[16], const urdos_milenage_constants *constants,
                                 const uint8_t rand[URDOS_MILENAGE_RAND], const uint8_t mac_s[URDOS_MILENAGE_MAC],
                                 uint8_t ak[URDOS_MILENAGE_AK]);

#endif
