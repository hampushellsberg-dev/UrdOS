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

/* UrdOS: Tuak. 3GPP TS 35.231 v19 clauses 5.2, 5.3, 6 and 7.2. */
#include <string.h>

#include "urdos/aka.h"
#include "urdos/mask.h"
#include "urdos/tuak.h"

/*
 * The strings of the specification run the other way round in IN and OUT ("IN[0] .. IN[255] =
 * TOPC[255] .. TOPC[0]"), and a byte of IN has its lowest bit first, so a value goes in with its
 * bytes in reverse order and its bits as they are.
 */
#define AT_TOPC 0u
#define AT_INSTANCE 32u
#define AT_ALGONAME 33u
#define AT_RAND 40u
#define AT_AMF 56u
#define AT_SQN 58u
#define AT_KEY 64u
#define AT_PADDING 96u
#define AT_LAST 135u
/* OUT: RES and the MACs from bit 0, CK from 256, IK from 512, AK from 768. */
#define OUT_CK 32u
#define OUT_IK 64u
#define OUT_AK 96u

/* INSTANCE: b8 b7 the function, b6 to b4 the length of the MAC or of RES, b3 CK of 256 bits, b2 IK of 256 bits, b1 K of 256 bits. */
#define INSTANCE_F1 0x00u
#define INSTANCE_F1_STAR 0x80u
#define INSTANCE_F2345 0x40u
#define INSTANCE_F5_STAR 0xC0u

static void reversed(uint8_t *into, const uint8_t *from, unsigned len)
{
    unsigned i;

    for (i = 0u; i < len; i++) {
        into[i] = from[len - 1u - i];
    }
}

/* "0,0,1" for 64 bits, "0,1,0" for 128, "1,0,0" for 256, and for RES "0,0,0" for 32: in b6 to b4. */
static uint8_t length_code(uint8_t bytes)
{
    return (bytes == 8u) ? 0x08u : (bytes == 16u) ? 0x10u : (bytes == 32u) ? 0x20u : 0x00u;
}

bool urdos_tuak_sizes_valid(const urdos_tuak_sizes *sizes)
{
    return (sizes->key_len == 16u || sizes->key_len == 32u) && (sizes->mac_len == 8u || sizes->mac_len == 16u || sizes->mac_len == 32u) &&
           (sizes->res_len == 4u || sizes->res_len == 8u || sizes->res_len == 16u || sizes->res_len == 32u) &&
           (sizes->ck_len == 16u || sizes->ck_len == 32u) && (sizes->ik_len == 16u || sizes->ik_len == 32u) && sizes->iterations >= 1u;
}

/* What every input has: TOP or TOPc, INSTANCE, "TUAK1.0", K, and the padding to 1088 bits of clause 5.2. */
static void start(uint8_t in[URDOS_KECCAK_STATE], const urdos_tuak_sizes *sizes, uint8_t instance, const uint8_t *k, const uint8_t top[URDOS_TUAK_TOP])
{
    static const uint8_t name[7] = { 'T', 'U', 'A', 'K', '1', '.', '0' };

    memset(in, 0, URDOS_KECCAK_STATE);
    reversed(&in[AT_TOPC], top, URDOS_TUAK_TOP);
    in[AT_INSTANCE] = (uint8_t)(instance | ((sizes->key_len == 32u) ? 0x01u : 0x00u));
    reversed(&in[AT_ALGONAME], name, sizeof(name));
    reversed(&in[AT_KEY], k, sizes->key_len);
    /* "1 1 1 1" and the first "1" of the padding at bits 768 to 772, its last "1" at bit 1087. */
    in[AT_PADDING] = 0x1Fu;
    in[AT_LAST] = 0x80u;
}

/*
 * Clause 7.2: an operator may ask for more than one application of the permutation.
 * urdos/mask.h: when a command armed masks, each application is the three-share permutation
 * under masks drawn for it, and a draw that fails fails the function; unarmed, the plain one.
 */
static bool permute(uint8_t state[URDOS_KECCAK_STATE], const urdos_tuak_sizes *sizes)
{
    unsigned i;

    for (i = 0u; i < sizes->iterations; i++) {
        if (!urdos_mask_armed()) {
            urdos_keccak_f1600(state);
        } else if (!urdos_keccak_f1600_masked(state)) {
            return false;
        }
    }
    return true;
}

bool urdos_tuak_topc(const urdos_tuak_sizes *sizes, const uint8_t *k, const uint8_t top[URDOS_TUAK_TOP], uint8_t topc[URDOS_TUAK_TOP])
{
    uint8_t state[URDOS_KECCAK_STATE];

    if (!urdos_tuak_sizes_valid(sizes)) {
        return false;
    }
    start(state, sizes, 0x00u, k, top);
    if (!permute(state, sizes)) {
        urdos_wipe(state, sizeof(state));
        return false;
    }
    reversed(topc, &state[0], URDOS_TUAK_TOP);
    urdos_wipe(state, sizeof(state));
    return true;
}

bool urdos_tuak_f1(const urdos_tuak_sizes *sizes, const uint8_t *k, const uint8_t topc[URDOS_TUAK_TOP],
                   const uint8_t rand[URDOS_TUAK_RAND], const uint8_t sqn[URDOS_TUAK_SQN], const uint8_t amf[URDOS_TUAK_AMF],
                   uint8_t *mac_a, uint8_t *mac_s)
{
    uint8_t state[URDOS_KECCAK_STATE];
    unsigned which;

    if (!urdos_tuak_sizes_valid(sizes)) {
        return false;
    }
    /* f1 and f1* differ in one bit of INSTANCE and are two runs of the permutation. */
    for (which = 0u; which < 2u; which++) {
        uint8_t *mac = (which == 0u) ? mac_a : mac_s;

        if (mac == NULL) {
            continue;
        }
        start(state, sizes, (uint8_t)(((which == 0u) ? INSTANCE_F1 : INSTANCE_F1_STAR) | length_code(sizes->mac_len)), k, topc);
        reversed(&state[AT_RAND], rand, URDOS_TUAK_RAND);
        reversed(&state[AT_AMF], amf, URDOS_TUAK_AMF);
        reversed(&state[AT_SQN], sqn, URDOS_TUAK_SQN);
        if (!permute(state, sizes)) {
            urdos_wipe(state, sizeof(state));
            return false;
        }
        reversed(mac, &state[0], sizes->mac_len);
    }
    urdos_wipe(state, sizeof(state));
    return true;
}

bool urdos_tuak_f2345(const urdos_tuak_sizes *sizes, const uint8_t *k, const uint8_t topc[URDOS_TUAK_TOP],
                      const uint8_t rand[URDOS_TUAK_RAND], uint8_t *res, uint8_t *ck, uint8_t *ik, uint8_t ak[URDOS_TUAK_AK],
                      uint8_t ak_resync[URDOS_TUAK_AK])
{
    uint8_t state[URDOS_KECCAK_STATE];

    if (!urdos_tuak_sizes_valid(sizes)) {
        return false;
    }
    if (res != NULL || ck != NULL || ik != NULL || ak != NULL) {
        start(state, sizes,
              (uint8_t)(INSTANCE_F2345 | length_code(sizes->res_len) | ((sizes->ck_len == 32u) ? 0x04u : 0x00u) | ((sizes->ik_len == 32u) ? 0x02u : 0x00u)),
              k, topc);
        reversed(&state[AT_RAND], rand, URDOS_TUAK_RAND);
        if (!permute(state, sizes)) {
            urdos_wipe(state, sizeof(state));
            return false;
        }
        if (res != NULL) {
            reversed(res, &state[0], sizes->res_len);
        }
        if (ck != NULL) {
            reversed(ck, &state[OUT_CK], sizes->ck_len);
        }
        if (ik != NULL) {
            reversed(ik, &state[OUT_IK], sizes->ik_len);
        }
        if (ak != NULL) {
            reversed(ak, &state[OUT_AK], URDOS_TUAK_AK);
        }
    }
    if (ak_resync != NULL) {
        start(state, sizes, INSTANCE_F5_STAR, k, topc);
        reversed(&state[AT_RAND], rand, URDOS_TUAK_RAND);
        if (!permute(state, sizes)) {
            urdos_wipe(state, sizeof(state));
            return false;
        }
        reversed(ak_resync, &state[OUT_AK], URDOS_TUAK_AK);
    }
    urdos_wipe(state, sizeof(state));
    return true;
}

/*
 * f5** of 3GPP TS 35.249 v19.1 clause 9.2.2, replacing clause 6.5: INSTANCE "1,1", the length of MAC-S in INSTANCE[2]
 * to [4] as for f1*, the input built as for f2 to f5 but MAC-S at IN[768] onwards ("MAC-S[MACSZ - 1] ... MAC-S[0]"),
 * zeros to IN[1023] and the padding's "1 1 1 1 1" at IN[1024] to IN[1028]; AK[0] .. AK[47] = OUT[815] .. OUT[768].
 */
#define INSTANCE_F5_STAR_STAR 0xC0u
#define AT_MAC_S 96u
#define AT_PADDING_AFTER_MAC_S 128u

bool urdos_tuak_f5_star_star(const urdos_tuak_sizes *sizes, const uint8_t *k, const uint8_t topc[URDOS_TUAK_TOP],
                             const uint8_t rand[URDOS_TUAK_RAND], const uint8_t *mac_s, uint8_t ak[URDOS_TUAK_AK])
{
    uint8_t state[URDOS_KECCAK_STATE];

    if (!urdos_tuak_sizes_valid(sizes)) {
        return false;
    }
    start(state, sizes, (uint8_t)(INSTANCE_F5_STAR_STAR | length_code(sizes->mac_len)), k, topc);
    reversed(&state[AT_RAND], rand, URDOS_TUAK_RAND);
    /* NOTE 2 of clause 9.2.2: the padding starts after MAC-S zero-padded to 256 bits. */
    state[AT_PADDING] = 0u;
    reversed(&state[AT_MAC_S], mac_s, sizes->mac_len);
    state[AT_PADDING_AFTER_MAC_S] = 0x1Fu;
    if (!permute(state, sizes)) {
        urdos_wipe(state, sizeof(state));
        return false;
    }
    reversed(ak, &state[OUT_AK], URDOS_TUAK_AK);
    urdos_wipe(state, sizeof(state));
    return true;
}
