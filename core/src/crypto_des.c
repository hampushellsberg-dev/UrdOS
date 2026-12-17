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
 * UrdOS: triple DES from the pinned crypto library (vendor/README.md: des.c, its DEA rounds and key schedule), and
 * what the card builds on its block (urdos/tdea.h): ECB, CBC with the chaining value zero, the full triple DES
 * MAC, the Retail MAC and the Key Check Value. Backward compatibility with TS 102 225 before v18.1.0 (register
 * page UX-38). The library's own CBC is left out so that `out` may be `in` and every chaining value is wiped here.
 */
#include <string.h>

#include "mbedtls/des.h"
#include "mbedtls/platform_util.h"

#include "urdos/tdea.h"

/* Clause 3.3.2: "the rightmost bit of each byte" is parity; the DEA does not read it. */
#define PARITY_MASK 0xFEu

/* Whether two DEA keys differ in a bit the DEA reads; every octet looked at whatever the outcome. */
static bool keys_differ(const uint8_t *a, const uint8_t *b)
{
    uint8_t diff = 0u;
    size_t i;

    for (i = 0u; i < URDOS_TDEA_BLOCK; i++) {
        diff = (uint8_t)(diff | ((a[i] ^ b[i]) & PARITY_MASK));
    }
    return diff != 0u;
}

bool urdos_tdea_bundle_valid(const uint8_t *key, size_t len)
{
    bool one_two;
    bool two_three;
    bool three_one;

    if (key == NULL || (len != URDOS_TDEA_KEY2 && len != URDOS_TDEA_KEY3)) {
        return false;
    }
    one_two = keys_differ(&key[0], &key[8]);
    if (len == URDOS_TDEA_KEY2) {
        /* 2TDEA: "Key1 != Key2, Key2 != Key3, and Key3 = Key1". */
        return one_two;
    }
    two_three = keys_differ(&key[8], &key[16]);
    three_one = keys_differ(&key[16], &key[0]);
    /* 3TDEA: "Key1 != Key2, Key2 != Key3, and Key3 != Key1". */
    return (bool)(one_two & two_three & three_one);
}

/* The schedule of a bundle of 16 or 24 octets for one direction; false (the context wiped) for another length. */
static bool schedule(mbedtls_des3_context *ctx, const uint8_t *key, size_t len, bool decrypt)
{
    int r;

    mbedtls_des3_init(ctx);
    if (key == NULL || (len != URDOS_TDEA_KEY2 && len != URDOS_TDEA_KEY3)) {
        return false;
    }
    if (len == URDOS_TDEA_KEY2) {
        r = decrypt ? mbedtls_des3_set2key_dec(ctx, key) : mbedtls_des3_set2key_enc(ctx, key);
    } else {
        r = decrypt ? mbedtls_des3_set3key_dec(ctx, key) : mbedtls_des3_set3key_enc(ctx, key);
    }
    if (r != 0) {
        mbedtls_des3_free(ctx);
        return false;
    }
    return true;
}

bool urdos_tdea_block(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t in[URDOS_TDEA_BLOCK], uint8_t out[URDOS_TDEA_BLOCK])
{
    mbedtls_des3_context ctx;
    uint8_t block[URDOS_TDEA_BLOCK];
    bool ok;

    if (in == NULL || out == NULL || !schedule(&ctx, key, key_len, decrypt)) {
        return false;
    }
    ok = mbedtls_des3_crypt_ecb(&ctx, in, block) == 0;
    if (ok) {
        memcpy(out, block, sizeof(block));
    }
    mbedtls_des3_free(&ctx);
    mbedtls_platform_zeroize(block, sizeof(block));
    return ok;
}

bool urdos_tdea_ecb(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t *in, size_t len, uint8_t *out)
{
    mbedtls_des3_context ctx;
    size_t at;
    bool ok = true;

    if (in == NULL || out == NULL || len % URDOS_TDEA_BLOCK != 0u || !schedule(&ctx, key, key_len, decrypt)) {
        return false;
    }
    for (at = 0u; ok && at < len; at += URDOS_TDEA_BLOCK) {
        uint8_t block[URDOS_TDEA_BLOCK];

        ok = mbedtls_des3_crypt_ecb(&ctx, &in[at], block) == 0;
        if (ok) {
            memcpy(&out[at], block, sizeof(block));
        }
        mbedtls_platform_zeroize(block, sizeof(block));
    }
    mbedtls_des3_free(&ctx);
    return ok;
}

bool urdos_tdea_cbc(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t *in, size_t len, uint8_t *out)
{
    mbedtls_des3_context ctx;
    uint8_t chain[URDOS_TDEA_BLOCK];
    uint8_t block[URDOS_TDEA_BLOCK];
    size_t at;
    size_t i;
    bool ok = true;

    if (in == NULL || out == NULL || len % URDOS_TDEA_BLOCK != 0u || !schedule(&ctx, key, key_len, decrypt)) {
        return false;
    }
    memset(chain, 0, sizeof(chain));
    for (at = 0u; ok && at < len; at += URDOS_TDEA_BLOCK) {
        if (decrypt) {
            /* The ciphertext block is the next chaining value: kept before `out` may write over it. */
            memcpy(block, &in[at], URDOS_TDEA_BLOCK);
            ok = mbedtls_des3_crypt_ecb(&ctx, block, &out[at]) == 0;
            for (i = 0u; ok && i < URDOS_TDEA_BLOCK; i++) {
                out[at + i] ^= chain[i];
            }
            memcpy(chain, block, URDOS_TDEA_BLOCK);
        } else {
            for (i = 0u; i < URDOS_TDEA_BLOCK; i++) {
                block[i] = (uint8_t)(in[at + i] ^ chain[i]);
            }
            ok = mbedtls_des3_crypt_ecb(&ctx, block, chain) == 0;
            memcpy(&out[at], chain, URDOS_TDEA_BLOCK);
        }
    }
    mbedtls_des3_free(&ctx);
    mbedtls_platform_zeroize(chain, sizeof(chain));
    mbedtls_platform_zeroize(block, sizeof(block));
    return ok;
}

/*
 * The padded block number b of a message of `len` octets: the message's octets, then for URDOS_TDEA_PAD_80 one '80', then
 * '00's to the block's end. `blocks` is how many there are.
 */
static size_t padded_blocks(size_t len, urdos_tdea_pad pad)
{
    if (pad == URDOS_TDEA_PAD_80) {
        return len / URDOS_TDEA_BLOCK + 1u;
    }
    /* Clause 5.1.3.1: padding only "If padding is required"; nothing at all is one block of '00's, as CBC needs one. */
    return (len == 0u) ? 1u : (len + URDOS_TDEA_BLOCK - 1u) / URDOS_TDEA_BLOCK;
}

static void padded_block(const uint8_t *msg, size_t len, urdos_tdea_pad pad, size_t b, uint8_t out[URDOS_TDEA_BLOCK])
{
    size_t i;

    for (i = 0u; i < URDOS_TDEA_BLOCK; i++) {
        size_t at = b * URDOS_TDEA_BLOCK + i;

        out[i] = (at < len) ? msg[at] : (uint8_t)((pad == URDOS_TDEA_PAD_80 && at == len) ? 0x80u : 0x00u);
    }
}

bool urdos_tdea_mac(const uint8_t *key, size_t key_len, urdos_tdea_pad pad, const uint8_t *msg, size_t len, uint8_t mac[URDOS_TDEA_BLOCK])
{
    mbedtls_des3_context ctx;
    uint8_t chain[URDOS_TDEA_BLOCK];
    uint8_t block[URDOS_TDEA_BLOCK];
    size_t blocks = padded_blocks(len, pad);
    size_t b;
    size_t i;
    bool ok = true;

    if ((msg == NULL && len != 0u) || mac == NULL || (pad != URDOS_TDEA_PAD_ZEROS && pad != URDOS_TDEA_PAD_80) ||
        !schedule(&ctx, key, key_len, false)) {
        return false;
    }
    memset(chain, 0, sizeof(chain));
    for (b = 0u; ok && b < blocks; b++) {
        padded_block(msg, len, pad, b, block);
        for (i = 0u; i < URDOS_TDEA_BLOCK; i++) {
            block[i] ^= chain[i];
        }
        ok = mbedtls_des3_crypt_ecb(&ctx, block, chain) == 0;
    }
    if (ok) {
        memcpy(mac, chain, URDOS_TDEA_BLOCK);
    }
    mbedtls_des3_free(&ctx);
    mbedtls_platform_zeroize(chain, sizeof(chain));
    mbedtls_platform_zeroize(block, sizeof(block));
    return ok;
}

bool urdos_des_retail_mac(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t len, uint8_t mac[URDOS_TDEA_BLOCK])
{
    mbedtls_des_context one;
    uint8_t chain[URDOS_TDEA_BLOCK];
    uint8_t block[URDOS_TDEA_BLOCK];
    size_t blocks = padded_blocks(len, URDOS_TDEA_PAD_80);
    size_t b;
    size_t i;
    bool ok;

    if (key == NULL || key_len != URDOS_TDEA_KEY2 || (msg == NULL && len != 0u) || mac == NULL) {
        return false;
    }
    mbedtls_des_init(&one);
    memset(chain, 0, sizeof(chain));
    /* ISO 9797-1 MAC Algorithm 3: every block through DES under Key1 (initial transformation 1, CBC). */
    ok = mbedtls_des_setkey_enc(&one, key) == 0;
    for (b = 0u; ok && b < blocks; b++) {
        padded_block(msg, len, URDOS_TDEA_PAD_80, b, block);
        for (i = 0u; i < URDOS_TDEA_BLOCK; i++) {
            block[i] ^= chain[i];
        }
        ok = mbedtls_des_crypt_ecb(&one, block, chain) == 0;
    }
    /* Output transformation 3: deciphered under Key2, enciphered under Key1 again. */
    ok = ok && mbedtls_des_setkey_dec(&one, &key[8]) == 0 && mbedtls_des_crypt_ecb(&one, chain, block) == 0;
    ok = ok && mbedtls_des_setkey_enc(&one, key) == 0 && mbedtls_des_crypt_ecb(&one, block, chain) == 0;
    if (ok) {
        memcpy(mac, chain, URDOS_TDEA_BLOCK);
    }
    mbedtls_des_free(&one);
    mbedtls_platform_zeroize(chain, sizeof(chain));
    mbedtls_platform_zeroize(block, sizeof(block));
    return ok;
}

bool urdos_tdea_kcv(const uint8_t *key, size_t key_len, uint8_t kcv[3])
{
    uint8_t block[URDOS_TDEA_BLOCK];
    bool ok;

    if (kcv == NULL) {
        return false;
    }
    memset(block, 0, sizeof(block));
    ok = urdos_tdea_block(key, key_len, false, block, block);
    if (ok) {
        memcpy(kcv, block, 3u);
    }
    mbedtls_platform_zeroize(block, sizeof(block));
    return ok;
}
