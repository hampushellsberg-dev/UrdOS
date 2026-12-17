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
 * UrdOS: post-quantum algorithms, the card's part only: ML-DSA's verification (NIST FIPS 204, August 13,
 * 2024) for the OS image and its orders, and ML-KEM's encapsulation (NIST FIPS 203, August 13, 2024) for
 * the hybrid SUCI scheme; SHAKE and SHA-3 (FIPS 202) under both, on the card's Keccak-f[1600]
 * (core/src/keccak.c). Written from the two documents: no key generation, signing or decapsulation is on
 * the card; tests/pq_reference.py is the second implementation and tests/mldsa_sign.c the test signer.
 *
 * Memory: the work areas come from the crypto library's arena (core/src/crypto_random.c), never from the stack beyond a
 * few hundred octets, so that the boot code's stack of 8 KB holds a verification; NO_MEMORY when the arena has none.
 * Time: ML-DSA's verification handles nothing secret and is not constant in time; ML-KEM's encapsulation handles the
 * message m, the seed r and every polynomial drawn from it, and has no branch and no memory index on them, and no
 * division (Compress by multiplication, clause 4.2.1).
 */
#ifndef URDOS_PQ_H
#define URDOS_PQ_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ---- FIPS 202: the sponge on Keccak-f[1600] ---- */
#define URDOS_SHAKE128_RATE 168u
#define URDOS_SHAKE256_RATE 136u
#define URDOS_SHA3_256_RATE 136u
#define URDOS_SHA3_512_RATE 72u
/* The padding's first octet: SHAKE's domain bits 1111 (clause 6.2), SHA-3's 01 (clause 6.1), each with pad10*1's first 1. */
#define URDOS_SHAKE_PAD 0x1Fu
#define URDOS_SHA3_PAD 0x06u
typedef struct {
    uint8_t state[200];
    uint8_t rate;
    uint8_t pos;
    bool squeezing;
} urdos_shake;
void urdos_shake_init(urdos_shake *shake, uint8_t rate);
void urdos_shake_absorb(urdos_shake *shake, const uint8_t *in, size_t len);
/* The padding (`pad`: URDOS_SHAKE_PAD or URDOS_SHA3_PAD) and the turn to squeezing; then any number of squeezes. */
void urdos_shake_finish(urdos_shake *shake, uint8_t pad);
void urdos_shake_squeeze(urdos_shake *shake, uint8_t *out, size_t len);
/* One-shot forms: SHAKE128, SHAKE256 of any output length; SHA3-256 and SHA3-512. */
void urdos_shake128(const uint8_t *in, size_t len, uint8_t *out, size_t out_len);
void urdos_shake256(const uint8_t *in, size_t len, uint8_t *out, size_t out_len);
void urdos_sha3_256(const uint8_t *in, size_t len, uint8_t out[32]);
void urdos_sha3_512(const uint8_t *in, size_t len, uint8_t out[64]);

/* What a post-quantum function answers. */
typedef enum {
    URDOS_PQ_OK = 0,
    URDOS_PQ_BAD,       /* a signature that does not verify, a key or encoding the standard refuses */
    URDOS_PQ_READ,      /* the medium did not give the octets */
    URDOS_PQ_NO_MEMORY  /* the arena had no room for the work area: "could not tell", never "wrong" */
} urdos_pq_verdict;

/* Octets at `at` of a medium (a slot of flash, a file, a buffer); false when it does not give them. */
typedef bool urdos_pq_read(void *ctx, uint32_t at, uint8_t *out, size_t len);
/* A buffer in RAM as such a medium: ctx is a urdos_pq_buffer. */
typedef struct {
    const uint8_t *bytes;
    size_t len;
} urdos_pq_buffer;
bool urdos_pq_buffer_read(void *ctx, uint32_t at, uint8_t *out, size_t len);

/*
 * X(name, value, k, l, eta, tau, beta, gamma1 bits, gamma2 divisor, omega, lambda, public, signature): the parameter sets
 * of FIPS 204 clause 4, Table 1 and Table 2, whole; gamma2 = (q - 1) / divisor. The value is UrdOS's own number for the set
 * (the OS image's trailer, docs/os-orders.md); tests/test_pq.c holds the sizes to Table 2's.
 */
#define URDOS_MLDSA_SET_ROWS(X)                                                  \
    X(ML_DSA_44, 1u, 4u, 4u, 2u, 39u, 78u, 17u, 88u, 80u, 128u, 1312u, 2420u)   \
    X(ML_DSA_65, 2u, 6u, 5u, 4u, 49u, 196u, 19u, 32u, 55u, 192u, 1952u, 3309u)  \
    X(ML_DSA_87, 3u, 8u, 7u, 2u, 60u, 120u, 19u, 32u, 75u, 256u, 2592u, 4627u)
#define URDOS_MLDSA_44 1u
#define URDOS_MLDSA_65 2u
#define URDOS_MLDSA_87 3u
#define URDOS_MLDSA_PUBLIC_MAX 2592u
#define URDOS_MLDSA_SIGNATURE_MAX 4627u
/* The public key's and the signature's octets of a set; 0 for a value that names none. */
uint32_t urdos_mldsa_public_len(uint8_t set);
uint32_t urdos_mldsa_signature_len(uint8_t set);

/*
 * ML-DSA.Verify (FIPS 204 Algorithm 3, then Algorithm 8): the public key read from `pk` at `pk_at`, the signature from
 * `sig` at `sig_at` (each through its read function, never whole in RAM), over M' = 0 || |ctx| || ctx || M. A context of
 * more than 255 octets is BAD (Algorithm 3 line 1).
 */
urdos_pq_verdict urdos_mldsa_verify(uint8_t set, urdos_pq_read *pk, void *pk_ctx, uint32_t pk_at, urdos_pq_read *sig,
                                    void *sig_ctx, uint32_t sig_at, const uint8_t *ctx, size_t ctx_len, const uint8_t *msg,
                                    size_t msg_len);
/* ML-DSA.Verify_internal (Algorithm 8) over M' as given: NIST's vectors of the internal interface reach it. */
urdos_pq_verdict urdos_mldsa_verify_internal(uint8_t set, urdos_pq_read *pk, void *pk_ctx, uint32_t pk_at, urdos_pq_read *sig,
                                             void *sig_ctx, uint32_t sig_at, const uint8_t *mp, size_t mp_len);

/* X(name, value, k, eta1, eta2, du, dv): the parameter sets of FIPS 203 clause 8, Table 2, whole. */
#define URDOS_MLKEM_SET_ROWS(X)              \
    X(ML_KEM_512, 1u, 2u, 3u, 2u, 10u, 4u)   \
    X(ML_KEM_768, 2u, 3u, 2u, 2u, 10u, 4u)   \
    X(ML_KEM_1024, 3u, 4u, 2u, 2u, 11u, 5u)
#define URDOS_MLKEM_512 1u
#define URDOS_MLKEM_768 2u
#define URDOS_MLKEM_1024 3u
#define URDOS_MLKEM_SHARED_LEN 32u
#define URDOS_MLKEM_768_EK_LEN 1184u
#define URDOS_MLKEM_768_CT_LEN 1088u
#define URDOS_MLKEM_CT_MAX 1568u
/* The encapsulation key's octets (384 k + 32) and the ciphertext's (32 (du k + dv)) of a set; 0 for none. */
uint32_t urdos_mlkem_ek_len(uint8_t set);
uint32_t urdos_mlkem_ct_len(uint8_t set);
/* The input checks of FIPS 203 clause 7.2 on an encapsulation key: its length (type check) and the modulus check. */
bool urdos_mlkem_ek_valid(uint8_t set, const uint8_t *ek, size_t ek_len);
/*
 * ML-KEM.Encaps_internal (Algorithm 17) with the 32 octets m given: the shared secret K and the ciphertext c. The key is
 * held to clause 7.2 first (BAD). ML-KEM.Encaps (Algorithm 20) is this with m drawn by the caller from the card's random
 * numbers (urdos_card_random, inside the command). `shared` and `ct` are written only on OK.
 */
urdos_pq_verdict urdos_mlkem_encaps(uint8_t set, const uint8_t *ek, size_t ek_len, const uint8_t m[32],
                                    uint8_t shared[URDOS_MLKEM_SHARED_LEN], uint8_t *ct, size_t ct_cap);

#endif
