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

/* UrdOS: ECIES for the concealed subscription identifier, the UE's side. 3GPP TS 33.501 v19.7 Annex C.3. */
#include <string.h>

#include "urdos/aka.h"
#include "urdos/ecies.h"

#define ENC_KEY_LEN 16u
#define ICB_LEN 16u
#define MAC_KEY_LEN 32u
#define AT_ICB ENC_KEY_LEN
#define AT_MAC_KEY (ENC_KEY_LEN + ICB_LEN)

urdos_key_check urdos_ecies_key_check(uint8_t profile, const uint8_t *key, size_t key_len)
{
    if (key == NULL) {
        return URDOS_KEY_NOT_ONE;
    }
    if (profile == URDOS_ECIES_PROFILE_A) {
        /* RFC 7748: a public key is 32 octets. One of small order gives no secret (clause 6.1) and is none the scheme can use. */
        return (key_len == URDOS_CURVE_KEY_LEN) ? urdos_x25519_public_check(key) : URDOS_KEY_NOT_ONE;
    }
    if (profile == URDOS_ECIES_PROFILE_B) {
        return urdos_p256_public_check(key, key_len);
    }
    return URDOS_KEY_NOT_ONE;
}

bool urdos_ecies_key_valid(uint8_t profile, const uint8_t *key, size_t key_len)
{
    return urdos_ecies_key_check(profile, key, key_len) == URDOS_KEY_USABLE;
}

bool urdos_ecies_agree(uint8_t profile, const uint8_t *hn_public, size_t hn_public_len, const uint8_t eph_private[URDOS_ECIES_PRIVATE_LEN],
                       urdos_bytes_source *blind, void *blind_context, uint8_t eph_public[URDOS_ECIES_PUBLIC_MAX], size_t *eph_public_len,
                       uint8_t shared[URDOS_ECIES_SHARED_LEN])
{
    if (profile == URDOS_ECIES_PROFILE_A) {
        /* Clause C.3.4.0: X25519, and "there shall be no prefix for the ephemeral public key of Profile A". */
        if (hn_public_len != URDOS_CURVE_KEY_LEN || !urdos_x25519(eph_private, hn_public, blind, blind_context, eph_public, shared)) {
            return false;
        }
        *eph_public_len = URDOS_CURVE_KEY_LEN;
        return true;
    }
    if (profile == URDOS_ECIES_PROFILE_B) {
        /* Clause C.3.4.2: point compression for the ephemeral key; with cofactor 1 the cofactor primitive is the plain one. */
        if (!urdos_p256(eph_private, hn_public, hn_public_len, blind, blind_context, eph_public, shared)) {
            return false;
        }
        *eph_public_len = URDOS_P256_COMPRESSED_LEN;
        return true;
    }
    return false;
}

bool urdos_ecies_keys(const uint8_t shared[URDOS_ECIES_SHARED_LEN], const uint8_t *eph_public, size_t eph_public_len,
                      uint8_t keys[URDOS_ECIES_KEYS_LEN])
{
    uint8_t input[URDOS_ECIES_SHARED_LEN + 4u + URDOS_ECIES_PUBLIC_MAX];
    uint8_t block[URDOS_SHA256_LEN];
    uint8_t made[URDOS_ECIES_KEYS_LEN];
    uint32_t counter;
    bool ok = eph_public_len <= URDOS_ECIES_PUBLIC_MAX;

    /*
     * SEC 1 v2 section 3.6.1: K_i = Hash(Z || Counter || SharedInfo), Counter of 4 octets from
     * 00000001. Two blocks of SHA-256 are the 64 octets of clause C.3.2: EK, ICB, MK.
     */
    for (counter = 1u; ok && counter <= URDOS_ECIES_KEYS_LEN / URDOS_SHA256_LEN; counter++) {
        memcpy(input, shared, URDOS_ECIES_SHARED_LEN);
        input[URDOS_ECIES_SHARED_LEN] = (uint8_t)(counter >> 24);
        input[URDOS_ECIES_SHARED_LEN + 1u] = (uint8_t)(counter >> 16);
        input[URDOS_ECIES_SHARED_LEN + 2u] = (uint8_t)(counter >> 8);
        input[URDOS_ECIES_SHARED_LEN + 3u] = (uint8_t)counter;
        memcpy(&input[URDOS_ECIES_SHARED_LEN + 4u], eph_public, eph_public_len);
        ok = urdos_sha256(input, URDOS_ECIES_SHARED_LEN + 4u + eph_public_len, block);
        if (ok) {
            memcpy(&made[(counter - 1u) * URDOS_SHA256_LEN], block, sizeof(block));
        }
    }
    if (ok) {
        memcpy(keys, made, sizeof(made));
    }
    urdos_wipe(input, sizeof(input));
    urdos_wipe(block, sizeof(block));
    urdos_wipe(made, sizeof(made));
    return ok;
}

bool urdos_ecies_seal(const uint8_t keys[URDOS_ECIES_KEYS_LEN], const uint8_t *plain, size_t plain_len, uint8_t *cipher,
                      uint8_t tag[URDOS_ECIES_TAG_LEN])
{
    urdos_aes128 aes;
    uint8_t counter_block[URDOS_AES_BLOCK];
    uint8_t stream[URDOS_AES_BLOCK];
    uint8_t made[URDOS_ECIES_PLAIN_MAX];
    uint8_t mac[URDOS_SHA256_LEN];
    size_t at;
    size_t i;
    bool ok = plain_len <= URDOS_ECIES_PLAIN_MAX && urdos_aes128_set_key(&aes, keys);

    /*
     * Clause C.3.4.0: counter mode from the ICB with "the standard incrementing function in
     * section B.1 of NIST Special Publication 800-38A with m = 32 bits": the last four octets
     * count, and wrap within themselves.
     */
    memcpy(counter_block, &keys[AT_ICB], sizeof(counter_block));
    for (at = 0u; ok && at < plain_len; at += URDOS_AES_BLOCK) {
        ok = urdos_aes128_encrypt(&aes, counter_block, stream);
        for (i = 0u; ok && i < URDOS_AES_BLOCK && at + i < plain_len; i++) {
            made[at + i] = (uint8_t)(plain[at + i] ^ stream[i]);
        }
        for (i = URDOS_AES_BLOCK; i > URDOS_AES_BLOCK - 4u; i--) {
            counter_block[i - 1u]++;
            if (counter_block[i - 1u] != 0u) {
                break;
            }
        }
    }
    /* "the L most significant octets of the output generated by the HMAC function", over the ciphertext; SharedInfo2 is empty. */
    ok = ok && urdos_hmac_sha256(&keys[AT_MAC_KEY], MAC_KEY_LEN, made, plain_len, mac);
    if (ok) {
        memcpy(cipher, made, plain_len);
        memcpy(tag, mac, URDOS_ECIES_TAG_LEN);
    }
    urdos_aes128_clear(&aes);
    urdos_wipe(counter_block, sizeof(counter_block));
    urdos_wipe(stream, sizeof(stream));
    urdos_wipe(made, sizeof(made));
    urdos_wipe(mac, sizeof(mac));
    return ok;
}

bool urdos_ecies_conceal(uint8_t profile, const uint8_t *hn_public, size_t hn_public_len, const uint8_t eph_private[URDOS_ECIES_PRIVATE_LEN],
                         urdos_bytes_source *blind, void *blind_context, const uint8_t *plain, size_t plain_len, uint8_t *out,
                         size_t out_cap, size_t *out_len)
{
    uint8_t made[URDOS_ECIES_OUTPUT_MAX];
    uint8_t shared[URDOS_ECIES_SHARED_LEN];
    uint8_t keys[URDOS_ECIES_KEYS_LEN];
    size_t public_len = 0u;
    bool ok;

    /* "Final output = Eph. public key || Ciphertext || MAC tag" (Figure C.3.2-1). */
    ok = plain_len <= URDOS_ECIES_PLAIN_MAX &&
         urdos_ecies_agree(profile, hn_public, hn_public_len, eph_private, blind, blind_context, made, &public_len, shared) &&
         urdos_ecies_keys(shared, made, public_len, keys) &&
         urdos_ecies_seal(keys, plain, plain_len, &made[public_len], &made[public_len + plain_len]) &&
         public_len + plain_len + URDOS_ECIES_TAG_LEN <= out_cap;
    if (ok) {
        memcpy(out, made, public_len + plain_len + URDOS_ECIES_TAG_LEN);
        *out_len = public_len + plain_len + URDOS_ECIES_TAG_LEN;
    }
    urdos_wipe(made, sizeof(made));
    urdos_wipe(shared, sizeof(shared));
    urdos_wipe(keys, sizeof(keys));
    return ok;
}
