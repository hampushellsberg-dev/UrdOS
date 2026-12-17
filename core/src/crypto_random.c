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

/* UrdOS: the random number generator from the pinned crypto library (vendor/README.md), and the arena it allocates in. */
#include <string.h>

#include "mbedtls/hmac_drbg.h"
#include "mbedtls/md.h"
#include "mbedtls/memory_buffer_alloc.h"
#include "mbedtls/platform_util.h"

#include "urdos/random.h"

/*
 * The library allocates: the message digest layer its hash context and the pads of an HMAC,
 * the big numbers their limbs, the reading of a certificate its lists. It gets them here: a
 * fixed arena, counted with the card's RAM. One generator is alive at a time and holds 232
 * bytes; nothing else stays in the arena between commands (the RSP session keeps its keys and
 * certificates as octets). The allocator keeps a header of eight words before each block. The
 * most each user takes, the generator among it and the headers counted, on a 64-bit machine:
 * a concealment of the subscription identifier 3,432 bytes (2,600 on a 32-bit one;
 * tests/test_ecies.c); a certificate or a signature of an RSP server verified on
 * brainpoolP256r1 4,592 (tests/test_rsp_pki.c); the TLS certificate policy's check of a path,
 * which is one certificate read and one signature verified at a time whatever the length of
 * the chain, 4,592 on brainpoolP256r1 and 3,920 for its longest path of four certificates on
 * secp256r1 (3,408 and 2,864 on a 32-bit machine; tests/test_tls_policy.c). The IPAe's TLS
 * client holds its session here from its begin to its end, between commands: its peak, the
 * card's generator among it, is 18,596 bytes with the headers on a 64-bit machine
 * (brainpoolP256r1, a chain of three under the card's policy; tests/test_tls_client.c), at
 * most 16,388 computed for a 32-bit one, and 8,836 once the session is open. Each test holds
 * the arena to a quarter more than its figure: 23,245 of the 24,576 bytes, the arena of every
 * build. While a session is open the RSP's work shares the rest.
 */
#define ARENA_BYTES URDOS_CRYPTO_ARENA_BYTES
#if !defined(URDOS_CRYPTO_LIBC_HEAP)
static unsigned char arena[ARENA_BYTES];
#endif

typedef char state_holds_the_context[(sizeof(((urdos_random *)0)->state) >= sizeof(mbedtls_hmac_drbg_context)) ? 1 : -1];

static mbedtls_hmac_drbg_context *context(urdos_random *random)
{
    return (mbedtls_hmac_drbg_context *)(void *)&random->state;
}

#if defined(URDOS_CRYPTO_LIBC_HEAP)
/*
 * A build for the sanitizers: they cannot see an overrun or a leak inside a static arena, so
 * the library allocates from the C library there and the arena's figures are not kept.
 */
#include <stdlib.h>

#include "mbedtls/platform.h"

void urdos_crypto_arena_init(void)
{
    (void)mbedtls_platform_set_calloc_free(calloc, free);
}

/* What the C library's heap freed is not the card's to overwrite: the sanitizers' build has no arena to wipe. */
void urdos_crypto_arena_wipe(void)
{
}

bool urdos_crypto_arena_bounded(void)
{
    return false;
}

size_t urdos_crypto_arena_used(void)
{
    return 0u;
}

size_t urdos_crypto_arena_peak(size_t *blocks)
{
    *blocks = 0u;
    return 0u;
}
#else
void urdos_crypto_arena_init(void)
{
    mbedtls_memory_buffer_alloc_init(arena, sizeof(arena));
}

void urdos_crypto_arena_wipe(void)
{
    mbedtls_memory_buffer_alloc_free();
    mbedtls_platform_zeroize(arena, sizeof(arena));
    mbedtls_memory_buffer_alloc_init(arena, sizeof(arena));
}

bool urdos_crypto_arena_bounded(void)
{
    return true;
}

size_t urdos_crypto_arena_used(void)
{
    size_t used = 0u;
    size_t blocks = 0u;

    mbedtls_memory_buffer_alloc_cur_get(&used, &blocks);
    return used;
}

size_t urdos_crypto_arena_peak(size_t *blocks)
{
    size_t used = 0u;

    mbedtls_memory_buffer_alloc_max_get(&used, blocks);
    return used;
}
#endif

/*
 * NIST SP 800-90A r1 clause 11.4.2: "When a DRBG fails a health test ... the DRBG shall enter an error state ... The
 * DRBG shall not perform any instantiate, generate or reseed operations while in the error state". One generator
 * mechanism in the program (there is one card, urdos/card.h), so one state: set by a known answer that failed, cleared
 * only by one that passed, which the card runs at every power-on and reset (clause 11.4.2: "user intervention (e.g.,
 * power cycling of the DRBG) shall be required to exit the error state").
 */
static bool in_error;

void urdos_random_clear(urdos_random *random)
{
    if (random->seeded) {
        mbedtls_hmac_drbg_free(context(random));
    }
    mbedtls_platform_zeroize(random, sizeof(*random));
}

static bool seed(urdos_random *random, const uint8_t *material, size_t len)
{
    const mbedtls_md_info_t *sha256 = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    urdos_random_clear(random);
    if (material == NULL || len < URDOS_RANDOM_SEED_LEN || sha256 == NULL) {
        return false;
    }
    mbedtls_hmac_drbg_init(context(random));
    /*
     * Clause 10.1.2.3: Key of zeros, V of '01' bytes, then the update with the seed material.
     * Instantiated from a buffer the library never calls for more, so it never reseeds
     * (clause 10.1.2.5 allows 2^48 requests between two seeds).
     */
    if (mbedtls_hmac_drbg_seed_buf(context(random), sha256, material, len) != 0) {
        mbedtls_hmac_drbg_free(context(random));
        mbedtls_platform_zeroize(random, sizeof(*random));
        return false;
    }
    random->seeded = true;
    return true;
}

static bool bytes(urdos_random *random, uint8_t *out, size_t len)
{
    uint8_t buffer[URDOS_RANDOM_REQUEST_MAX];
    bool ok;

    if (!random->seeded || len > sizeof(buffer)) {
        return false;
    }
    ok = mbedtls_hmac_drbg_random(context(random), buffer, len) == 0;
    if (ok) {
        memcpy(out, buffer, len);
    }
    mbedtls_platform_zeroize(buffer, sizeof(buffer));
    return ok;
}

bool urdos_random_seed(urdos_random *random, const uint8_t *material, size_t len)
{
    if (in_error) {
        urdos_random_clear(random);
        return false;
    }
    return seed(random, material, len);
}

bool urdos_random_bytes(urdos_random *random, uint8_t *out, size_t len)
{
    return !in_error && bytes(random, out, len);
}

bool urdos_random_in_error(void)
{
    return in_error;
}

/*
 * Clauses 11.3.1 to 11.3.3: instantiate from the material, generate twice `answer_len` octets, the second compared
 * with the answer; then the uninstantiate, whose state is shown zeroized (clause 11.2: "testing shall demonstrate that
 * the internal state has been zeroized"). Nothing of it is output (clause 11.3: "All data output from the DRBG
 * mechanism boundary ... shall be inhibited while these tests are performed"): the outputs stay in this frame and are
 * overwritten. The card never reseeds (urdos_random_seed above), so there is no reseed function to test (clause 11.3.4
 * tests an implemented one); there is no prediction resistance and no additional input.
 */
bool urdos_random_known_answer(const uint8_t *material, size_t len, const uint8_t *answer, size_t answer_len)
{
    urdos_random kat;
    uint8_t out[URDOS_RANDOM_REQUEST_MAX];
    bool ok;
    size_t i;
    uint8_t residue = 0u;

    memset(&kat, 0, sizeof(kat));
    ok = answer_len <= sizeof(out) && seed(&kat, material, len) && bytes(&kat, out, answer_len) &&
         bytes(&kat, out, answer_len) && memcmp(out, answer, answer_len) == 0;
    urdos_random_clear(&kat);
    for (i = 0u; i < sizeof(kat); i++) {
        residue |= ((const uint8_t *)&kat)[i];
    }
    ok = ok && residue == 0u;
    mbedtls_platform_zeroize(out, sizeof(out));
    in_error = !ok;
    return ok;
}

/*
 * The card's own known answer: NIST CAVP's first HMAC_DRBG SHA-256 set without reseed, prediction resistance,
 * personalization string or additional input (CAVS 14.3, drbgvectors_no_reseed.zip; tests/data/hmac_drbg_cavp.inc
 * holds it again, and tests/test_random.c compares the two): EntropyInput then Nonce, the security strength of 128
 * bits the card uses in normal operation (clause 11.3.2), and the ReturnedBits of the second of two generates of 1024
 * bits (clause 11.3.3). That entropy input is never the card's (clause 11.3.2: "shall not be intentionally reused").
 */
bool urdos_random_self_test(void)
{
    static const uint8_t material[48] = {
        0xCAu, 0x85u, 0x19u, 0x11u, 0x34u, 0x93u, 0x84u, 0xBFu, 0xFEu, 0x89u, 0xDEu, 0x1Cu, 0xBDu, 0xC4u, 0x6Eu, 0x68u,
        0x31u, 0xE4u, 0x4Du, 0x34u, 0xA4u, 0xFBu, 0x93u, 0x5Eu, 0xE2u, 0x85u, 0xDDu, 0x14u, 0xB7u, 0x1Au, 0x74u, 0x88u,
        0x65u, 0x9Bu, 0xA9u, 0x6Cu, 0x60u, 0x1Du, 0xC6u, 0x9Fu, 0xC9u, 0x02u, 0x94u, 0x08u, 0x05u, 0xECu, 0x0Cu, 0xA8u,
    };
    static const uint8_t answer[128] = {
        0xE5u, 0x28u, 0xE9u, 0xABu, 0xF2u, 0xDEu, 0xCEu, 0x54u, 0xD4u, 0x7Cu, 0x7Eu, 0x75u, 0xE5u, 0xFEu, 0x30u, 0x21u,
        0x49u, 0xF8u, 0x17u, 0xEAu, 0x9Fu, 0xB4u, 0xBEu, 0xE6u, 0xF4u, 0x19u, 0x96u, 0x97u, 0xD0u, 0x4Du, 0x5Bu, 0x89u,
        0xD5u, 0x4Fu, 0xBBu, 0x97u, 0x8Au, 0x15u, 0xB5u, 0xC4u, 0x43u, 0xC9u, 0xECu, 0x21u, 0x03u, 0x6Du, 0x24u, 0x60u,
        0xB6u, 0xF7u, 0x3Eu, 0xBAu, 0xD0u, 0xDCu, 0x2Au, 0xBAu, 0x6Eu, 0x62u, 0x4Au, 0xBFu, 0x07u, 0x74u, 0x5Bu, 0xC1u,
        0x07u, 0x69u, 0x4Bu, 0xB7u, 0x54u, 0x7Bu, 0xB0u, 0x99u, 0x5Fu, 0x70u, 0xDEu, 0x25u, 0xD6u, 0xB2u, 0x9Eu, 0x2Du,
        0x30u, 0x11u, 0xBBu, 0x19u, 0xD2u, 0x76u, 0x76u, 0xC0u, 0x71u, 0x62u, 0xC8u, 0xB5u, 0xCCu, 0xDEu, 0x06u, 0x68u,
        0x96u, 0x1Du, 0xF8u, 0x68u, 0x03u, 0x48u, 0x2Cu, 0xB3u, 0x7Eu, 0xD6u, 0xD5u, 0xC0u, 0xBBu, 0x8Du, 0x50u, 0xCFu,
        0x1Fu, 0x50u, 0xD4u, 0x76u, 0xAAu, 0x04u, 0x58u, 0xBDu, 0xABu, 0xA8u, 0x06u, 0xF4u, 0x8Bu, 0xE9u, 0xDCu, 0xB8u,
    };

    return urdos_random_known_answer(material, sizeof(material), answer, sizeof(answer));
}
