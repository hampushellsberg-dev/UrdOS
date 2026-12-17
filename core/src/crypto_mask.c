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

/* UrdOS: the command's mask source and AES encryption under first-order Boolean masking (urdos/mask.h). */
#include <string.h>

#include "urdos/crypto.h"
#include "urdos/mask.h"
#include "urdos/wipe.h"

#if !defined(URDOS_CRYPTO_MASKING)
/* On unless a build says otherwise, as meson's option and the Pico 2's. */
#define URDOS_CRYPTO_MASKING 1
#endif

/* ---- the source ---- */

static bool enabled = URDOS_CRYPTO_MASKING != 0;
static urdos_mask_source *armed_source;
static void *armed_context;
static uint32_t drawn;
/* The plain runs of a long-term key while enabled. */
static uint32_t plain_runs;

bool urdos_mask_enabled(void)
{
    return enabled;
}

void urdos_mask_set_enabled(bool on)
{
    enabled = on;
}

void urdos_mask_arm(urdos_mask_source *source, void *context)
{
    armed_source = source;
    armed_context = context;
}

void urdos_mask_disarm(void)
{
    armed_source = NULL;
    armed_context = NULL;
}

void urdos_mask_push(urdos_mask_source *source, void *context, urdos_mask_saved *saved)
{
    saved->source = armed_source;
    saved->context = armed_context;
    armed_source = source;
    armed_context = context;
}

void urdos_mask_pop(urdos_mask_saved *saved)
{
    armed_source = saved->source;
    armed_context = saved->context;
    saved->source = NULL;
    saved->context = NULL;
}

bool urdos_mask_armed(void)
{
    return armed_source != NULL;
}

bool urdos_mask_draw(uint8_t *out, size_t len)
{
    size_t at = 0u;

    if (armed_source == NULL) {
        return false;
    }
    while (at < len) {
        size_t n = (len - at > 256u) ? 256u : len - at;

        if (!armed_source(armed_context, &out[at], n)) {
            urdos_wipe(out, len);
            return false;
        }
        at += n;
        drawn += (uint32_t)n;
    }
    return true;
}

uint32_t urdos_mask_drawn(void)
{
    return drawn;
}

/* ---- AES ---- */

/* FIPS 197 clause 5.1.1, Table 4: the S-box, computed by script from the clause's multiplicative inverse and affine map. */
static const uint8_t SBOX[256] = {
    0x63u, 0x7Cu, 0x77u, 0x7Bu, 0xF2u, 0x6Bu, 0x6Fu, 0xC5u, 0x30u, 0x01u, 0x67u, 0x2Bu, 0xFEu, 0xD7u, 0xABu, 0x76u,
    0xCAu, 0x82u, 0xC9u, 0x7Du, 0xFAu, 0x59u, 0x47u, 0xF0u, 0xADu, 0xD4u, 0xA2u, 0xAFu, 0x9Cu, 0xA4u, 0x72u, 0xC0u,
    0xB7u, 0xFDu, 0x93u, 0x26u, 0x36u, 0x3Fu, 0xF7u, 0xCCu, 0x34u, 0xA5u, 0xE5u, 0xF1u, 0x71u, 0xD8u, 0x31u, 0x15u,
    0x04u, 0xC7u, 0x23u, 0xC3u, 0x18u, 0x96u, 0x05u, 0x9Au, 0x07u, 0x12u, 0x80u, 0xE2u, 0xEBu, 0x27u, 0xB2u, 0x75u,
    0x09u, 0x83u, 0x2Cu, 0x1Au, 0x1Bu, 0x6Eu, 0x5Au, 0xA0u, 0x52u, 0x3Bu, 0xD6u, 0xB3u, 0x29u, 0xE3u, 0x2Fu, 0x84u,
    0x53u, 0xD1u, 0x00u, 0xEDu, 0x20u, 0xFCu, 0xB1u, 0x5Bu, 0x6Au, 0xCBu, 0xBEu, 0x39u, 0x4Au, 0x4Cu, 0x58u, 0xCFu,
    0xD0u, 0xEFu, 0xAAu, 0xFBu, 0x43u, 0x4Du, 0x33u, 0x85u, 0x45u, 0xF9u, 0x02u, 0x7Fu, 0x50u, 0x3Cu, 0x9Fu, 0xA8u,
    0x51u, 0xA3u, 0x40u, 0x8Fu, 0x92u, 0x9Du, 0x38u, 0xF5u, 0xBCu, 0xB6u, 0xDAu, 0x21u, 0x10u, 0xFFu, 0xF3u, 0xD2u,
    0xCDu, 0x0Cu, 0x13u, 0xECu, 0x5Fu, 0x97u, 0x44u, 0x17u, 0xC4u, 0xA7u, 0x7Eu, 0x3Du, 0x64u, 0x5Du, 0x19u, 0x73u,
    0x60u, 0x81u, 0x4Fu, 0xDCu, 0x22u, 0x2Au, 0x90u, 0x88u, 0x46u, 0xEEu, 0xB8u, 0x14u, 0xDEu, 0x5Eu, 0x0Bu, 0xDBu,
    0xE0u, 0x32u, 0x3Au, 0x0Au, 0x49u, 0x06u, 0x24u, 0x5Cu, 0xC2u, 0xD3u, 0xACu, 0x62u, 0x91u, 0x95u, 0xE4u, 0x79u,
    0xE7u, 0xC8u, 0x37u, 0x6Du, 0x8Du, 0xD5u, 0x4Eu, 0xA9u, 0x6Cu, 0x56u, 0xF4u, 0xEAu, 0x65u, 0x7Au, 0xAEu, 0x08u,
    0xBAu, 0x78u, 0x25u, 0x2Eu, 0x1Cu, 0xA6u, 0xB4u, 0xC6u, 0xE8u, 0xDDu, 0x74u, 0x1Fu, 0x4Bu, 0xBDu, 0x8Bu, 0x8Au,
    0x70u, 0x3Eu, 0xB5u, 0x66u, 0x48u, 0x03u, 0xF6u, 0x0Eu, 0x61u, 0x35u, 0x57u, 0xB9u, 0x86u, 0xC1u, 0x1Du, 0x9Eu,
    0xE1u, 0xF8u, 0x98u, 0x11u, 0x69u, 0xD9u, 0x8Eu, 0x94u, 0x9Bu, 0x1Eu, 0x87u, 0xE9u, 0xCEu, 0x55u, 0x28u, 0xDFu,
    0x8Cu, 0xA1u, 0x89u, 0x0Du, 0xBFu, 0xE6u, 0x42u, 0x68u, 0x41u, 0x99u, 0x2Du, 0x0Fu, 0xB0u, 0x54u, 0xBBu, 0x16u,
};

/* Clause 4.2: multiplication by x in GF(2^8), without a branch on the value. */
static uint8_t xtime(uint8_t a)
{
    return (uint8_t)((unsigned)(a << 1) ^ (0x1Bu & (0u - (unsigned)(a >> 7))));
}

/* Clause 5.1.3 on one column; linear, so a column masked by c comes out masked by MixColumns(c). */
static void mix_column(uint8_t *c)
{
    uint8_t a0 = c[0];
    uint8_t a1 = c[1];
    uint8_t a2 = c[2];
    uint8_t a3 = c[3];
    uint8_t t = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);

    c[0] = (uint8_t)(a0 ^ t ^ xtime((uint8_t)(a0 ^ a1)));
    c[1] = (uint8_t)(a1 ^ t ^ xtime((uint8_t)(a1 ^ a2)));
    c[2] = (uint8_t)(a2 ^ t ^ xtime((uint8_t)(a2 ^ a3)));
    c[3] = (uint8_t)(a3 ^ t ^ xtime((uint8_t)(a3 ^ a0)));
}

/* Clause 5.1.2: row r rotated left by r; byte 4c + r is row r of column c. */
static void shift_rows(uint8_t s[16])
{
    uint8_t t[16];
    unsigned c;
    unsigned r;

    for (c = 0u; c < 4u; c++) {
        for (r = 0u; r < 4u; r++) {
            t[4u * c + r] = s[4u * ((c + r) % 4u) + r];
        }
    }
    memcpy(s, t, sizeof(t));
}

void urdos_aes_masked_clear(urdos_aes_masked *aes)
{
    urdos_wipe(aes, sizeof(*aes));
}

void urdos_aes_masked_expand(const urdos_aes_masked *aes, const uint8_t *key, size_t len, const uint8_t *key_mask,
                             uint8_t w[URDOS_AES_MASKED_WORDS][4], uint8_t wm[URDOS_AES_MASKED_WORDS][4])
{
    /* Clause 5.2: Rcon[i / Nk] for the words of AES-128, -192 and -256 (at most ten are used). */
    static const uint8_t RCON[11] = { 0x00u, 0x01u, 0x02u, 0x04u, 0x08u, 0x10u, 0x20u, 0x40u, 0x80u, 0x1Bu, 0x36u };
    unsigned nk = (unsigned)(len / 4u);
    unsigned total = 4u * (nk + 7u);
    unsigned i;
    unsigned j;

    /* The key under `key_mask`; wm[i] is word i's mask, computed from masks alone. */
    for (i = 0u; i < nk; i++) {
        for (j = 0u; j < 4u; j++) {
            wm[i][j] = key_mask[4u * i + j];
            w[i][j] = (uint8_t)(key[4u * i + j] ^ wm[i][j]);
        }
    }
    for (i = nk; i < total; i++) {
        uint8_t t[4];
        uint8_t tm[4];

        memcpy(t, w[i - 1u], 4u);
        memcpy(tm, wm[i - 1u], 4u);
        if (i % nk == 0u || (nk > 6u && i % nk == 4u)) {
            uint8_t rotated[4];

            /* Each octet from its word's mask to m (the conversion a value of masks alone), then S'. */
            for (j = 0u; j < 4u; j++) {
                uint8_t to_m = (uint8_t)(tm[j] ^ aes->m);

                t[j] = aes->sbox[(uint8_t)(t[j] ^ to_m)];
                tm[j] = aes->mo;
            }
            if (i % nk == 0u) {
                /* RotWord, then Rcon into the first octet (public). */
                for (j = 0u; j < 4u; j++) {
                    rotated[j] = t[(j + 1u) % 4u];
                }
                memcpy(t, rotated, 4u);
                t[0] ^= RCON[i / nk];
            }
        }
        for (j = 0u; j < 4u; j++) {
            w[i][j] = (uint8_t)(w[i - nk][j] ^ t[j]);
            wm[i][j] = (uint8_t)(wm[i - nk][j] ^ tm[j]);
        }
    }
}

/*
 * FIPS 197 clause 5.3.3, InvMixColumns on one column, as the multiplication by {04}x^2 + {05} that precedes
 * MixColumns (({03}x^3 + {01}x^2 + {01}x + {02}) times ({04}x^2 + {05}) is ({0b}x^3 + {0d}x^2 + {09}x +
 * {0e}) modulo x^4 + 1, the clause's a^-1(x)); linear, so a column masked by c comes out masked by InvMixColumns(c).
 */
static void inv_mix_column(uint8_t *c)
{
    uint8_t u = xtime(xtime((uint8_t)(c[0] ^ c[2])));
    uint8_t v = xtime(xtime((uint8_t)(c[1] ^ c[3])));

    c[0] ^= u;
    c[1] ^= v;
    c[2] ^= u;
    c[3] ^= v;
    mix_column(c);
}

/* Clause 5.3.1: row r rotated right by r. */
static void inv_shift_rows(uint8_t s[16])
{
    uint8_t t[16];
    unsigned c;
    unsigned r;

    for (c = 0u; c < 4u; c++) {
        for (r = 0u; r < 4u; r++) {
            t[4u * ((c + r) % 4u) + r] = s[4u * c + r];
        }
    }
    memcpy(s, t, sizeof(t));
}

/*
 * The mask round key r carries for the direction: encrypting, mcol_out xor m before the next SubBytes (mo for the last);
 * decrypting (clause 5.3, Algorithm 3), m for the first key (round Nr, before the first InvSubBytes), mo xor the row's
 * InvMixColumns input mask for rounds Nr - 1 to 1, mo for round 0.
 */
static uint8_t round_target(const urdos_aes_masked *aes, unsigned round, unsigned j)
{
    if (!aes->decrypt) {
        return (round < aes->rounds) ? (uint8_t)(aes->mcol_out[j % 4u] ^ aes->m) : aes->mo;
    }
    if (round == aes->rounds) {
        return aes->m;
    }
    return (round == 0u) ? aes->mo : (uint8_t)(aes->mo ^ aes->mrow[j % 4u]);
}

static bool schedule(urdos_aes_masked *aes, const uint8_t *key, size_t len, bool decrypt)
{
    uint8_t draw[6 + 32];
    uint8_t w[URDOS_AES_MASKED_WORDS][4];
    uint8_t wm[URDOS_AES_MASKED_WORDS][4];
    unsigned i;
    unsigned j;
    unsigned x;

    urdos_aes_masked_clear(aes);
    if ((len != 16u && len != 24u && len != 32u) || key == NULL || !urdos_mask_draw(draw, 6u + len)) {
        return false;
    }
    aes->rounds = (uint8_t)(len / 4u + 6u);
    aes->m = draw[0];
    aes->mo = draw[1];
    memcpy(aes->mrow, &draw[2], 4u);
    memcpy(aes->mcol_out, aes->mrow, 4u);
    mix_column(aes->mcol_out);
    /* S'(x) = S(x xor m) xor mo: a table of the masks alone, indexed by public positions. */
    for (x = 0u; x < 256u; x++) {
        aes->sbox[x] = (uint8_t)(SBOX[x ^ aes->m] ^ aes->mo);
    }
    urdos_aes_masked_expand(aes, key, len, &draw[6], w, wm);
    if (decrypt) {
        /*
         * InvS'(x) = InvS(x xor m) xor mo, written at the positions S(y) xor m (y public, m a mask), and InvMixColumns'
         * output mask; the expansion above used the forward table, as clause 5.3's schedule is clause 5.2's.
         */
        aes->decrypt = true;
        for (x = 0u; x < 256u; x++) {
            aes->sbox[(uint8_t)(SBOX[x] ^ aes->m)] = (uint8_t)(x ^ aes->mo);
        }
        memcpy(aes->mcol_out, aes->mrow, 4u);
        inv_mix_column(aes->mcol_out);
    }
    /* Round key r, octet 4c + row: word 4r + c's octet row, its mask converted to the one AddRoundKey expects. */
    for (i = 0u; i <= aes->rounds; i++) {
        for (j = 0u; j < 16u; j++) {
            uint8_t target = round_target(aes, i, j);
            uint8_t convert = (uint8_t)(wm[4u * i + j / 4u][j % 4u] ^ target);

            aes->rk[i][j] = (uint8_t)(w[4u * i + j / 4u][j % 4u] ^ convert);
        }
    }
    urdos_wipe(w, sizeof(w));
    urdos_wipe(wm, sizeof(wm));
    urdos_wipe(draw, sizeof(draw));
    aes->ready = true;
    return true;
}

bool urdos_aes_masked_set_key(urdos_aes_masked *aes, const uint8_t *key, size_t len)
{
    return schedule(aes, key, len, false);
}

bool urdos_aes_masked_set_key_decrypt(urdos_aes_masked *aes, const uint8_t *key, size_t len)
{
    return schedule(aes, key, len, true);
}

/*
 * The first AddRoundKey and `rounds` rounds: the input from its mask to MixColumns' output mask, then each round
 * SubBytes (m to mo), ShiftRows, mo to the row's MixColumns input mask, MixColumns, AddRoundKey (back to m).
 */
static void rounds_of(const urdos_aes_masked *aes, const uint8_t in[16], const uint8_t in_mask[16], unsigned rounds, uint8_t s[16])
{
    unsigned r;
    unsigned i;

    for (i = 0u; i < 16u; i++) {
        uint8_t convert = (uint8_t)(in_mask[i] ^ aes->mcol_out[i % 4u]);

        s[i] = (uint8_t)(in[i] ^ convert);
        s[i] ^= aes->rk[0][i];
    }
    for (r = 1u; r <= rounds; r++) {
        for (i = 0u; i < 16u; i++) {
            s[i] = aes->sbox[s[i]];
        }
        shift_rows(s);
        for (i = 0u; i < 16u; i++) {
            s[i] ^= (uint8_t)(aes->mo ^ aes->mrow[i % 4u]);
        }
        for (i = 0u; i < 16u; i += 4u) {
            mix_column(&s[i]);
        }
        for (i = 0u; i < 16u; i++) {
            s[i] ^= aes->rk[r][i];
        }
    }
}

bool urdos_aes_masked_state(const urdos_aes_masked *aes, const uint8_t in[16], const uint8_t in_mask[16], unsigned rounds,
                            uint8_t state[16])
{
    if (!aes->ready || aes->decrypt || rounds >= aes->rounds) {
        return false;
    }
    rounds_of(aes, in, in_mask, rounds, state);
    return true;
}

bool urdos_aes_masked_encrypt(const urdos_aes_masked *aes, const uint8_t in[16], const uint8_t in_mask[16], uint8_t out[16],
                              const uint8_t out_mask[16])
{
    uint8_t s[16];
    unsigned i;

    if (!aes->ready || aes->decrypt) {
        return false;
    }
    rounds_of(aes, in, in_mask, aes->rounds - 1u, s);
    /* The last round: SubBytes, ShiftRows; the caller's output mask in, then the last round key takes mo out. */
    for (i = 0u; i < 16u; i++) {
        s[i] = aes->sbox[s[i]];
    }
    shift_rows(s);
    for (i = 0u; i < 16u; i++) {
        s[i] ^= out_mask[i];
        out[i] = (uint8_t)(s[i] ^ aes->rk[aes->rounds][i]);
    }
    urdos_wipe(s, sizeof(s));
    return true;
}

/* ---- the inverse cipher and the modes ---- */

/*
 * FIPS 197 clause 5.3, Algorithm 3: AddRoundKey(Nr); rounds Nr - 1 to 1 of InvShiftRows, InvSubBytes, AddRoundKey,
 * InvMixColumns; InvShiftRows, InvSubBytes, AddRoundKey(0). The state is masked by m before each InvSubBytes, by mo after
 * it, by the row's mask before InvMixColumns and by its InvMixColumns after; every change of mask is a value of masks alone.
 */
bool urdos_aes_masked_decrypt(const urdos_aes_masked *aes, const uint8_t in[16], const uint8_t in_mask[16], uint8_t out[16],
                              const uint8_t out_mask[16])
{
    uint8_t s[16];
    unsigned r;
    unsigned i;

    if (!aes->ready || !aes->decrypt) {
        return false;
    }
    /* Round key Nr carries m: the state is masked by in_mask xor m, then by m alone. */
    for (i = 0u; i < 16u; i++) {
        s[i] = (uint8_t)(in[i] ^ aes->rk[aes->rounds][i]);
        s[i] ^= in_mask[i];
    }
    for (r = (unsigned)aes->rounds - 1u; r >= 1u; r--) {
        inv_shift_rows(s);
        for (i = 0u; i < 16u; i++) {
            s[i] = aes->sbox[s[i]];
        }
        for (i = 0u; i < 16u; i++) {
            s[i] ^= aes->rk[r][i];
        }
        for (i = 0u; i < 16u; i += 4u) {
            inv_mix_column(&s[i]);
        }
        for (i = 0u; i < 16u; i++) {
            s[i] ^= (uint8_t)(aes->mcol_out[i % 4u] ^ aes->m);
        }
    }
    inv_shift_rows(s);
    for (i = 0u; i < 16u; i++) {
        s[i] = aes->sbox[s[i]];
    }
    /* The caller's mask in first, then round key 0 takes mo out. */
    for (i = 0u; i < 16u; i++) {
        s[i] ^= out_mask[i];
        out[i] = (uint8_t)(s[i] ^ aes->rk[0][i]);
    }
    urdos_wipe(s, sizeof(s));
    return true;
}

static void xor16(uint8_t *a, const uint8_t *b)
{
    unsigned i;

    for (i = 0u; i < 16u; i++) {
        a[i] ^= b[i];
    }
}

static bool masked_key(urdos_aes_masked *aes, const uint8_t *key, size_t key_len, bool decrypt)
{
    return decrypt ? urdos_aes_masked_set_key_decrypt(aes, key, key_len) : urdos_aes_masked_set_key(aes, key, key_len);
}

bool urdos_aes_masked_cbc(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t *iv, const uint8_t *in, size_t len, uint8_t *out)
{
    urdos_aes_masked aes;
    uint8_t mask[16];
    uint8_t chain[16];     /* the chaining value xor mask */
    uint8_t block[16];
    size_t at;
    bool ok;

    if (key == NULL || (len != 0u && (in == NULL || out == NULL)) || len % 16u != 0u) {
        return false;
    }
    ok = masked_key(&aes, key, key_len, decrypt) && urdos_mask_draw(mask, sizeof(mask));
    if (ok) {
        memcpy(chain, mask, sizeof(chain));
        if (iv != NULL) {
            xor16(chain, iv);
        }
    }
    for (at = 0u; ok && at < len; at += 16u) {
        memcpy(block, &in[at], 16u);
        if (!decrypt) {
            /* P xor C(i-1) under the chain's mask, out as C(i) under the same mask; C(i) is what the mode gives out. */
            xor16(block, chain);
            ok = urdos_aes_masked_encrypt(&aes, block, mask, chain, mask);
            memcpy(&out[at], chain, 16u);
            xor16(&out[at], mask);
        } else {
            /* D(C(i)) under the mask, C(i - 1) in, the mask out: P(i); C(i) masked becomes the chain. */
            uint8_t zero[16];
            uint8_t plain[16];

            memset(zero, 0, sizeof(zero));
            ok = urdos_aes_masked_decrypt(&aes, block, zero, plain, mask);
            xor16(plain, chain);
            memcpy(chain, block, 16u);
            xor16(chain, mask);
            memcpy(&out[at], plain, 16u);
            urdos_wipe(plain, sizeof(plain));
        }
    }
    if (!ok && out != NULL) {
        urdos_wipe(out, len);
    }
    urdos_aes_masked_clear(&aes);
    urdos_wipe(mask, sizeof(mask));
    urdos_wipe(chain, sizeof(chain));
    urdos_wipe(block, sizeof(block));
    return ok;
}

/* NIST SP 800-38B clause 6.1 step 2 and 3: multiplication by x in GF(2^128) with R128 = 0^120 || 10000111, linear. */
static void dbl(const uint8_t in[16], uint8_t out[16])
{
    uint8_t carry = (uint8_t)(0u - (unsigned)(in[0] >> 7));
    unsigned i;

    for (i = 0u; i < 15u; i++) {
        out[i] = (uint8_t)((unsigned)(in[i] << 1) | (unsigned)(in[i + 1u] >> 7));
    }
    out[15] = (uint8_t)((unsigned)(in[15] << 1) ^ (0x87u & carry));
}

bool urdos_aes_masked_cmac(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t len, uint8_t *mac, size_t mac_len)
{
    urdos_aes_masked aes;
    uint8_t draw[32];
    uint8_t zero[16];
    uint8_t l[16];         /* L xor draw[16..31] */
    uint8_t sub[16];       /* K1 or K2 xor its mask */
    uint8_t sub_mask[16];
    uint8_t t[16];
    uint8_t chain[16];     /* C(i) xor draw[0..15] */
    uint8_t block[16];
    size_t blocks = (len == 0u) ? 1u : (len + 15u) / 16u;
    size_t i;
    bool whole = len != 0u && len % 16u == 0u;
    bool ok;

    if (key == NULL || mac == NULL || (len != 0u && msg == NULL) || mac_len == 0u || mac_len > 16u) {
        return false;
    }
    memset(zero, 0, sizeof(zero));
    ok = urdos_aes_masked_set_key(&aes, key, key_len) && urdos_mask_draw(draw, sizeof(draw));
    /* Clause 6.1: L = CIPH_K(0^128) under its own mask; K1 = dbl(L), K2 = dbl(K1), the masks doubled beside them. */
    ok = ok && urdos_aes_masked_encrypt(&aes, zero, zero, l, &draw[16]);
    if (ok) {
        dbl(l, sub);
        dbl(&draw[16], sub_mask);
        if (!whole) {
            dbl(sub, t);
            memcpy(sub, t, 16u);
            dbl(sub_mask, t);
            memcpy(sub_mask, t, 16u);
        }
        memcpy(chain, draw, 16u);
    }
    /* Clause 6.2 steps 4 to 6: C(i) = CIPH_K(C(i - 1) xor M(i)), the last block xor the subkey, padded when not whole. */
    for (i = 0u; ok && i < blocks; i++) {
        size_t n = (i + 1u < blocks || whole) ? 16u : len - 16u * i;

        memset(block, 0, sizeof(block));
        if (n != 0u) {
            memcpy(block, &msg[16u * i], n);
        }
        if (i + 1u == blocks) {
            if (!whole) {
                block[n] = 0x80u;
            }
            xor16(block, chain);
            xor16(block, sub);
            memcpy(t, draw, 16u);
            xor16(t, sub_mask);
            ok = urdos_aes_masked_encrypt(&aes, block, t, chain, draw);
        } else {
            xor16(block, chain);
            ok = urdos_aes_masked_encrypt(&aes, block, draw, chain, draw);
        }
    }
    if (ok) {
        /* The tag is what the mode gives out. */
        xor16(chain, draw);
        memcpy(mac, chain, mac_len);
    }
    urdos_aes_masked_clear(&aes);
    urdos_wipe(draw, sizeof(draw));
    urdos_wipe(l, sizeof(l));
    urdos_wipe(sub, sizeof(sub));
    urdos_wipe(sub_mask, sizeof(sub_mask));
    urdos_wipe(t, sizeof(t));
    urdos_wipe(chain, sizeof(chain));
    urdos_wipe(block, sizeof(block));
    return ok;
}

bool urdos_aes_masked_block(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t in[16], uint8_t out[16])
{
    urdos_aes_masked aes;
    uint8_t mask[16];
    uint8_t zero[16];
    uint8_t block[16];
    bool ok;

    if (key == NULL || in == NULL || out == NULL) {
        return false;
    }
    memset(zero, 0, sizeof(zero));
    memcpy(block, in, 16u);
    ok = masked_key(&aes, key, key_len, decrypt) && urdos_mask_draw(mask, sizeof(mask));
    ok = ok && (decrypt ? urdos_aes_masked_decrypt(&aes, block, zero, block, mask) : urdos_aes_masked_encrypt(&aes, block, zero, block, mask));
    if (ok) {
        xor16(block, mask);
        memcpy(out, block, 16u);
    }
    urdos_aes_masked_clear(&aes);
    urdos_wipe(mask, sizeof(mask));
    urdos_wipe(block, sizeof(block));
    return ok;
}

/* ---- what the users of long-term keys call ---- */

static bool plain_run(void)
{
    if (enabled) {
        plain_runs++;
    }
    return true;
}

bool urdos_mask_aes_cbc(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t *in, size_t len, uint8_t *out)
{
    if (urdos_mask_armed()) {
        return urdos_aes_masked_cbc(key, key_len, decrypt, NULL, in, len, out);
    }
    return plain_run() && urdos_aes_cbc(key, key_len, decrypt, in, len, out);
}

bool urdos_mask_aes_cmac(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t len, uint8_t *mac, size_t mac_len)
{
    if (urdos_mask_armed()) {
        return urdos_aes_masked_cmac(key, key_len, msg, len, mac, mac_len);
    }
    return plain_run() && urdos_aes_cmac(key, key_len, msg, len, mac, mac_len);
}

bool urdos_mask_aes_block(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t in[16], uint8_t out[16])
{
    urdos_aes aes;
    bool ok;

    if (urdos_mask_armed()) {
        return urdos_aes_masked_block(key, key_len, decrypt, in, out);
    }
    (void)plain_run();
    ok = urdos_aes_set_key(&aes, key, key_len, decrypt) && urdos_aes_block(&aes, in, out);
    urdos_aes_clear(&aes);
    return ok;
}

void urdos_mask_aes_plain_noted(void)
{
    (void)plain_run();
}

uint32_t urdos_mask_plain(void)
{
    return plain_runs;
}
