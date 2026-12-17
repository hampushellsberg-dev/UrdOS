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

/* UrdOS: Milenage. 3GPP TS 35.206 v19 clauses 4.1, 4.2 and 5.3. */
#include <string.h>

#include "urdos/aka.h"
#include "urdos/crypto.h"
#include "urdos/mask.h"
#include "urdos/milenage.h"

#define BLOCK 16u

/* Clause 4.1: r1 = 64, r2 = 0, r3 = 32, r4 = 64, r5 = 96; c1 is zero, c2 to c5 have bit 127, 126, 125, 124 set. */
const urdos_milenage_constants urdos_milenage_default = {
    .r = { 64u, 0u, 32u, 64u, 96u },
    .c = { { 0u },
           { 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x01u },
           { 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x02u },
           { 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x04u },
           { 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x08u } },
};

bool urdos_milenage_constants_valid(const urdos_milenage_constants *constants)
{
    unsigned i;
    unsigned j;

    for (i = 0u; i < 5u; i++) {
        if (constants->r[i] > 127u) {
            return false;
        }
        for (j = i + 1u; j < 5u; j++) {
            if (constants->r[i] == constants->r[j] && memcmp(constants->c[i], constants->c[j], BLOCK) == 0) {
                return false;
            }
        }
    }
    return true;
}

static void xor_into(uint8_t *into, const uint8_t *with)
{
    unsigned i;

    for (i = 0u; i < BLOCK; i++) {
        into[i] ^= with[i];
    }
}

/*
 * rot(x, r): "cyclically rotating the 128-bit value x by r bit positions towards the most
 * significant bit", y = x[r] || x[r+1] || ... || x[127] || x[0] || ... || x[r-1].
 */
static void rot(const uint8_t x[BLOCK], unsigned r, uint8_t y[BLOCK])
{
    unsigned bytes = (r / 8u) % BLOCK;
    unsigned bits = r % 8u;
    unsigned i;

    for (i = 0u; i < BLOCK; i++) {
        uint8_t high = x[(i + bytes) % BLOCK];
        uint8_t low = x[(i + bytes + 1u) % BLOCK];

        y[i] = high;
        if (bits != 0u) {
            y[i] = (uint8_t)(((unsigned)high << bits) | ((unsigned)low >> (8u - bits)));
        }
    }
}

/*
 * SGP.25 v2.1 clause 6.1.6 FPT_EMS.1, urdos/mask.h: the block cipher and OPc of one computation. When a
 * command armed masks, K goes into the masked AES under masks of this command, OPc is held as OPc xor
 * w, and every value below is carried with its mask beside it: TEMP, rot(... xor OPc) and each OUTi
 * before its last step are a secret value xor a mask, never the value. Unarmed (the image tool, the
 * plain known-answer tests), the masks are zero and the library's AES runs: the same values, unmasked.
 */
typedef struct {
    bool masked;
    urdos_aes128 plain;
    urdos_aes_masked aes;
    uint8_t opc[BLOCK];      /* OPc xor opc_mask */
    uint8_t opc_mask[BLOCK]; /* w, or zero */
} engine;

static void engine_clear(engine *e)
{
    urdos_aes128_clear(&e->plain);
    urdos_aes_masked_clear(&e->aes);
    urdos_wipe(e, sizeof(*e));
}

static bool engine_start(engine *e, const uint8_t k[URDOS_MILENAGE_KEY], const uint8_t opc[BLOCK])
{
    unsigned i;

    memset(e, 0, sizeof(*e));
    e->masked = urdos_mask_armed();
    if (!e->masked) {
        memcpy(e->opc, opc, BLOCK);
        return urdos_aes128_set_key(&e->plain, k);
    }
    if (!urdos_aes_masked_set_key(&e->aes, k, URDOS_MILENAGE_KEY) || !urdos_mask_draw(e->opc_mask, BLOCK)) {
        return false;
    }
    for (i = 0u; i < BLOCK; i++) {
        e->opc[i] = (uint8_t)(opc[i] ^ e->opc_mask[i]);
    }
    return true;
}

/* E[in xor in_mask]K xor out_mask into `out`, `out_mask` a fresh mask (zero unarmed). */
static bool engine_encrypt(engine *e, const uint8_t in[BLOCK], const uint8_t in_mask[BLOCK], uint8_t out[BLOCK], uint8_t out_mask[BLOCK])
{
    if (!e->masked) {
        memset(out_mask, 0, BLOCK);
        return urdos_aes128_encrypt(&e->plain, in, out);
    }
    return urdos_mask_draw(out_mask, BLOCK) && urdos_aes_masked_encrypt(&e->aes, in, in_mask, out, out_mask);
}

/*
 * OUTi = E[rot(in xor OPc, ri) xor ci (xor TEMP for OUT1)]K xor OPc, `in` and TEMP given with their masks; the result
 * unmasked last, by a value of masks alone.
 */
static bool out_block(engine *e, const urdos_milenage_constants *constants, unsigned i, const uint8_t in[BLOCK], const uint8_t in_mask[BLOCK],
                      const uint8_t *temp_for_out1, const uint8_t *temp_mask, uint8_t out[BLOCK])
{
    uint8_t value[BLOCK];
    uint8_t mask[BLOCK];
    uint8_t block[BLOCK];
    uint8_t block_mask[BLOCK];
    uint8_t out_mask[BLOCK];
    unsigned j;
    bool ok;

    for (j = 0u; j < BLOCK; j++) {
        value[j] = (uint8_t)(in[j] ^ e->opc[j]);
        mask[j] = (uint8_t)(in_mask[j] ^ e->opc_mask[j]);
    }
    rot(value, constants->r[i], block);
    rot(mask, constants->r[i], block_mask);
    xor_into(block, constants->c[i]);
    if (temp_for_out1 != NULL) {
        xor_into(block, temp_for_out1);
        xor_into(block_mask, temp_mask);
    }
    ok = engine_encrypt(e, block, block_mask, out, out_mask);
    if (ok) {
        xor_into(out, e->opc);
        for (j = 0u; j < BLOCK; j++) {
            uint8_t unmask = (uint8_t)(out_mask[j] ^ e->opc_mask[j]);

            out[j] ^= unmask;
        }
    }
    urdos_wipe(value, sizeof(value));
    urdos_wipe(block, sizeof(block));
    urdos_wipe(mask, sizeof(mask));
    urdos_wipe(block_mask, sizeof(block_mask));
    urdos_wipe(out_mask, sizeof(out_mask));
    return ok;
}

/* TEMP = E[RAND xor OPc]K, kept masked by `temp_mask`. */
static bool temp_block(engine *e, const uint8_t rand[BLOCK], uint8_t temp[BLOCK], uint8_t temp_mask[BLOCK])
{
    uint8_t block[BLOCK];
    bool ok;

    memcpy(block, rand, BLOCK);
    xor_into(block, e->opc);
    ok = engine_encrypt(e, block, e->opc_mask, temp, temp_mask);
    urdos_wipe(block, sizeof(block));
    return ok;
}

static const uint8_t NO_MASK[BLOCK];

bool urdos_milenage_opc(const uint8_t k[URDOS_MILENAGE_KEY], const uint8_t op[16], uint8_t opc[16])
{
    urdos_aes128 aes;
    uint8_t block[BLOCK];
    bool ok = urdos_aes128_set_key(&aes, k) && urdos_aes128_encrypt(&aes, op, block);

    if (ok) {
        xor_into(block, op);
        memcpy(opc, block, BLOCK);
    }
    urdos_aes128_clear(&aes);
    urdos_wipe(block, sizeof(block));
    return ok;
}

bool urdos_milenage_f1(const uint8_t k[URDOS_MILENAGE_KEY], const uint8_t opc[16], const urdos_milenage_constants *constants,
                       const uint8_t rand[URDOS_MILENAGE_RAND], const uint8_t sqn[URDOS_MILENAGE_SQN],
                       const uint8_t amf[URDOS_MILENAGE_AMF], uint8_t mac_a[URDOS_MILENAGE_MAC], uint8_t mac_s[URDOS_MILENAGE_MAC])
{
    engine e;
    uint8_t temp[BLOCK];
    uint8_t temp_mask[BLOCK];
    uint8_t in1[BLOCK];
    uint8_t out1[BLOCK];
    bool ok;

    if (!urdos_milenage_constants_valid(constants)) {
        return false;
    }
    /* IN1 = SQN || AMF || SQN || AMF. */
    memcpy(&in1[0], sqn, URDOS_MILENAGE_SQN);
    memcpy(&in1[6], amf, URDOS_MILENAGE_AMF);
    memcpy(&in1[8], in1, 8u);
    ok = engine_start(&e, k, opc) && temp_block(&e, rand, temp, temp_mask) && out_block(&e, constants, 0u, in1, NO_MASK, temp, temp_mask, out1);
    if (ok) {
        /* f1 = OUT1[0] .. OUT1[63], f1* = OUT1[64] .. OUT1[127]. */
        if (mac_a != NULL) {
            memcpy(mac_a, &out1[0], URDOS_MILENAGE_MAC);
        }
        if (mac_s != NULL) {
            memcpy(mac_s, &out1[8], URDOS_MILENAGE_MAC);
        }
    }
    engine_clear(&e);
    urdos_wipe(temp, sizeof(temp));
    urdos_wipe(temp_mask, sizeof(temp_mask));
    urdos_wipe(out1, sizeof(out1));
    return ok;
}

bool urdos_milenage_f2345(const uint8_t k[URDOS_MILENAGE_KEY], const uint8_t opc[16], const urdos_milenage_constants *constants,
                          const uint8_t rand[URDOS_MILENAGE_RAND], uint8_t res[URDOS_MILENAGE_RES], uint8_t ck[16], uint8_t ik[16],
                          uint8_t ak[URDOS_MILENAGE_AK], uint8_t ak_resync[URDOS_MILENAGE_AK])
{
    engine e;
    uint8_t temp[BLOCK];
    uint8_t temp_mask[BLOCK];
    uint8_t out[BLOCK];
    bool ok;

    if (!urdos_milenage_constants_valid(constants)) {
        return false;
    }
    ok = engine_start(&e, k, opc) && temp_block(&e, rand, temp, temp_mask);
    /* f2 = OUT2[64] .. OUT2[127] and f5 = OUT2[0] .. OUT2[47]. */
    if (ok && (res != NULL || ak != NULL)) {
        ok = out_block(&e, constants, 1u, temp, temp_mask, NULL, NULL, out);
        if (ok && res != NULL) {
            memcpy(res, &out[8], URDOS_MILENAGE_RES);
        }
        if (ok && ak != NULL) {
            memcpy(ak, &out[0], URDOS_MILENAGE_AK);
        }
    }
    /* f3 = OUT3, f4 = OUT4, f5* = OUT5[0] .. OUT5[47]. */
    if (ok && ck != NULL) {
        ok = out_block(&e, constants, 2u, temp, temp_mask, NULL, NULL, ck);
    }
    if (ok && ik != NULL) {
        ok = out_block(&e, constants, 3u, temp, temp_mask, NULL, NULL, ik);
    }
    if (ok && ak_resync != NULL) {
        ok = out_block(&e, constants, 4u, temp, temp_mask, NULL, NULL, out);
        if (ok) {
            memcpy(ak_resync, &out[0], URDOS_MILENAGE_AK);
        }
    }
    engine_clear(&e);
    urdos_wipe(temp, sizeof(temp));
    urdos_wipe(temp_mask, sizeof(temp_mask));
    urdos_wipe(out, sizeof(out));
    return ok;
}

/*
 * f5** of 3GPP TS 35.249 v19.1 clause 8.2.2, the anonymity key of AUTS when EF eAKA asks for the
 * enhanced SQN calculation (TS 31.102 v19.5 clause 7.1.1.1, TS 33.102 v19.1 Annex J.1): IN6 = MAC-S with
 * two bits inverted || MAC-S, OUT6 = E[TEMP xor rot(IN6 xor OPc, r1) xor c1]K xor OPc, AK = OUT6[0] ..
 * OUT6[47]. Which two bits: the text says IN6[0] and IN6[1], the most significant (clause 5.1.2;
 * "1100...0" in clause 10.2.2), but all six test sets of clause 11.1 give f5** with the two least
 * significant bits of IN6's first octet inverted. The card follows the test data an AuC is held to.
 */
bool urdos_milenage_f5_star_star(const uint8_t k[URDOS_MILENAGE_KEY], const uint8_t opc[16], const urdos_milenage_constants *constants,
                                 const uint8_t rand[URDOS_MILENAGE_RAND], const uint8_t mac_s[URDOS_MILENAGE_MAC],
                                 uint8_t ak[URDOS_MILENAGE_AK])
{
    engine e;
    uint8_t temp[BLOCK];
    uint8_t temp_mask[BLOCK];
    uint8_t in6[BLOCK];
    uint8_t out6[BLOCK];
    bool ok;

    if (!urdos_milenage_constants_valid(constants)) {
        return false;
    }
    memcpy(&in6[0], mac_s, URDOS_MILENAGE_MAC);
    memcpy(&in6[8], mac_s, URDOS_MILENAGE_MAC);
    in6[0] ^= 0x03u;
    ok = engine_start(&e, k, opc) && temp_block(&e, rand, temp, temp_mask) && out_block(&e, constants, 0u, in6, NO_MASK, temp, temp_mask, out6);
    if (ok) {
        memcpy(ak, out6, URDOS_MILENAGE_AK);
    }
    engine_clear(&e);
    urdos_wipe(temp, sizeof(temp));
    urdos_wipe(temp_mask, sizeof(temp_mask));
    urdos_wipe(out6, sizeof(out6));
    return ok;
}
