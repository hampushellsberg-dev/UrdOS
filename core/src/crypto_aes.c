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
 * UrdOS: AES from the pinned crypto library (vendor/README.md), and the two modes of the secured packet built on its
 * block function: CBC (NIST SP 800-38A clause 6.2) and CMAC (NIST SP 800-38B clause 6). The library's own CMAC is
 * left out: it brings its cipher layer, and the card needs one mode of one cipher.
 */
#include <string.h>

#include "mbedtls/aes.h"
#include "mbedtls/platform_util.h"

#include "urdos/crypto.h"

/* The library's context lives in the caller's words: no heap, and no library type in the card's headers. */
typedef char schedule_holds_the_context[(sizeof(((urdos_aes *)0)->schedule) >= sizeof(mbedtls_aes_context)) ? 1 : -1];

static mbedtls_aes_context *context(urdos_aes *aes)
{
    return (mbedtls_aes_context *)(void *)&aes->schedule;
}

bool urdos_aes_set_key(urdos_aes *aes, const uint8_t *key, size_t len, bool decrypt)
{
    mbedtls_aes_init(context(aes));
    aes->decrypt = decrypt;
    aes->ready = (len == 16u || len == 24u || len == 32u)
                 && (decrypt ? mbedtls_aes_setkey_dec(context(aes), key, (unsigned)(len * 8u))
                             : mbedtls_aes_setkey_enc(context(aes), key, (unsigned)(len * 8u)))
                        == 0;
    if (!aes->ready) {
        urdos_aes_clear(aes);
    }
    return aes->ready;
}

bool urdos_aes_block(urdos_aes *aes, const uint8_t in[URDOS_AES_BLOCK], uint8_t out[URDOS_AES_BLOCK])
{
    uint8_t block[URDOS_AES_BLOCK];
    bool ok;

    if (!aes->ready) {
        return false;
    }
    ok = mbedtls_aes_crypt_ecb(context(aes), aes->decrypt ? MBEDTLS_AES_DECRYPT : MBEDTLS_AES_ENCRYPT, in, block) == 0;
    if (ok) {
        memcpy(out, block, sizeof(block));
    }
    mbedtls_platform_zeroize(block, sizeof(block));
    return ok;
}

void urdos_aes_clear(urdos_aes *aes)
{
    mbedtls_platform_zeroize(aes, sizeof(*aes));
}

bool urdos_aes128_set_key(urdos_aes128 *aes, const uint8_t key[URDOS_AES_BLOCK])
{
    return urdos_aes_set_key(aes, key, URDOS_AES_BLOCK, false);
}

bool urdos_aes128_encrypt(urdos_aes128 *aes, const uint8_t in[URDOS_AES_BLOCK], uint8_t out[URDOS_AES_BLOCK])
{
    return !aes->decrypt && urdos_aes_block(aes, in, out);
}

void urdos_aes128_clear(urdos_aes128 *aes)
{
    urdos_aes_clear(aes);
}

bool urdos_aes_cbc(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t *in, size_t len, uint8_t *out)
{
    urdos_aes aes;
    uint8_t chain[URDOS_AES_BLOCK];
    uint8_t block[URDOS_AES_BLOCK];
    size_t at;
    size_t i;
    bool ok = true;

    if (len % URDOS_AES_BLOCK != 0u || !urdos_aes_set_key(&aes, key, key_len, decrypt)) {
        return false;
    }
    memset(chain, 0, sizeof(chain));
    for (at = 0u; ok && at < len; at += URDOS_AES_BLOCK) {
        if (decrypt) {
            /* The ciphertext block is the next chaining value: kept before `out` may write over it. */
            memcpy(block, &in[at], URDOS_AES_BLOCK);
            ok = urdos_aes_block(&aes, block, &out[at]);
            for (i = 0u; ok && i < URDOS_AES_BLOCK; i++) {
                out[at + i] ^= chain[i];
            }
            memcpy(chain, block, URDOS_AES_BLOCK);
        } else {
            for (i = 0u; i < URDOS_AES_BLOCK; i++) {
                block[i] = (uint8_t)(in[at + i] ^ chain[i]);
            }
            ok = urdos_aes_block(&aes, block, chain);
            memcpy(&out[at], chain, URDOS_AES_BLOCK);
        }
    }
    urdos_aes_clear(&aes);
    mbedtls_platform_zeroize(chain, sizeof(chain));
    mbedtls_platform_zeroize(block, sizeof(block));
    return ok;
}

bool urdos_aes_ctr(const uint8_t *key, size_t key_len, const uint8_t counter[URDOS_AES_BLOCK], const uint8_t *in, size_t len,
                   uint8_t *out)
{
    urdos_aes aes;
    uint8_t block[URDOS_AES_BLOCK];
    uint8_t stream[URDOS_AES_BLOCK];
    size_t at;
    size_t i;
    bool ok = true;

    if (!urdos_aes_set_key(&aes, key, key_len, false)) {
        return false;
    }
    memcpy(block, counter, URDOS_AES_BLOCK);
    for (at = 0u; ok && at < len; at += URDOS_AES_BLOCK) {
        size_t n = (len - at < URDOS_AES_BLOCK) ? len - at : URDOS_AES_BLOCK;

        ok = urdos_aes_block(&aes, block, stream);
        for (i = 0u; ok && i < n; i++) {
            out[at + i] = (uint8_t)(in[at + i] ^ stream[i]);
        }
        /* Appendix B.1 over the whole block: the next counter block, modulo 2 to the 128. */
        for (i = URDOS_AES_BLOCK; i > 0u; i--) {
            block[i - 1u]++;
            if (block[i - 1u] != 0u) {
                break;
            }
        }
    }
    urdos_aes_clear(&aes);
    mbedtls_platform_zeroize(stream, sizeof(stream));
    mbedtls_platform_zeroize(block, sizeof(block));
    return ok;
}

/* SP 800-38B clause 6.1: a block shifted left by one bit, R128 = 0^120 || 10000111 added when the bit out was 1. */
static void double_block(uint8_t block[URDOS_AES_BLOCK])
{
    uint8_t carry = (uint8_t)(block[0] >> 7);
    size_t i;

    for (i = 0u; i + 1u < URDOS_AES_BLOCK; i++) {
        block[i] = (uint8_t)((block[i] << 1) | (block[i + 1u] >> 7));
    }
    block[URDOS_AES_BLOCK - 1u] = (uint8_t)(block[URDOS_AES_BLOCK - 1u] << 1);
    if (carry != 0u) {
        block[URDOS_AES_BLOCK - 1u] ^= 0x87u;
    }
}

bool urdos_aes_cmac(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t len, uint8_t *mac, size_t mac_len)
{
    urdos_aes aes;
    uint8_t subkey[URDOS_AES_BLOCK];
    uint8_t chain[URDOS_AES_BLOCK];
    size_t blocks = (len == 0u) ? 1u : (len + URDOS_AES_BLOCK - 1u) / URDOS_AES_BLOCK;
    size_t last = len - (blocks - 1u) * URDOS_AES_BLOCK;
    size_t b;
    size_t i;
    bool ok;

    if (mac_len == 0u || mac_len > URDOS_AES_BLOCK || !urdos_aes_set_key(&aes, key, key_len, false)) {
        return false;
    }
    /* L = CIPH_K(0^128); K1 = L doubled, K2 = K1 doubled. */
    memset(subkey, 0, sizeof(subkey));
    ok = urdos_aes_block(&aes, subkey, subkey);
    double_block(subkey);
    if (last != URDOS_AES_BLOCK) {
        double_block(subkey);
    }
    memset(chain, 0, sizeof(chain));
    for (b = 0u; ok && b + 1u < blocks; b++) {
        for (i = 0u; i < URDOS_AES_BLOCK; i++) {
            chain[i] ^= msg[b * URDOS_AES_BLOCK + i];
        }
        ok = urdos_aes_block(&aes, chain, chain);
    }
    /* The last block: whole, XOR K1; else padded with 10*, XOR K2. */
    for (i = 0u; ok && i < URDOS_AES_BLOCK; i++) {
        uint8_t byte = (i < last) ? msg[(blocks - 1u) * URDOS_AES_BLOCK + i] : (uint8_t)((i == last) ? 0x80u : 0x00u);

        chain[i] ^= (uint8_t)(byte ^ subkey[i]);
    }
    ok = ok && urdos_aes_block(&aes, chain, chain);
    if (ok) {
        memcpy(mac, chain, mac_len);
    }
    urdos_aes_clear(&aes);
    mbedtls_platform_zeroize(subkey, sizeof(subkey));
    mbedtls_platform_zeroize(chain, sizeof(chain));
    return ok;
}
