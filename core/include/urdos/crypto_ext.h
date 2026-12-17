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
 * urdos/crypto_ext.h: what the applet runtime's cryptographic services (digests, signatures, key
 * agreement, ciphers) need of the pinned crypto library beyond urdos/crypto.h, in one file that
 * reaches it (core/src/crypto_ext.c): digests whose running state the caller keeps (a digest fed over
 * several calls, a signature's digest), HMAC over them, the elliptic curve operations on the curves
 * the library has, RSA with a public key, and GCM's GHASH (the block cipher is urdos/crypto.h's).
 *
 * A state is octets the caller keeps (a transient array of the runtime's heap): no pointer, no library type, so it can be
 * cleared, copied and kept across commands. Nothing here allocates outside the library's arena.
 */
#ifndef URDOS_CRYPTO_EXT_H
#define URDOS_CRYPTO_EXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/crypto.h"

/* ---- digests (FIPS 180-4: SHA-1 section 6.1, SHA-256 6.2, SHA-384 6.5, SHA-512 6.4) ---- */

#define URDOS_DIGEST_SHA1 1u
#define URDOS_DIGEST_SHA256 2u
#define URDOS_DIGEST_SHA384 3u
#define URDOS_DIGEST_SHA512 4u
/*
 * A digest's state: its first octet URDOS_DIGEST_STARTED once started (a state of zeros, as a cleared transient array
 * leaves it, is "not started": the caller starts it again), the octets digested (8, big-endian), the chaining value
 * (big-endian words) and the block buffer. At most 1 + 8 + 64 + 128 octets.
 */
#define URDOS_DIGEST_STARTED 0x5Au
#define URDOS_DIGEST_STATE_MAX 201u

/* The output length, block length, chaining value length and state length of `alg`; 0 for an algorithm that is none. */
size_t urdos_digest_size(uint8_t alg);
size_t urdos_digest_block(uint8_t alg);
size_t urdos_digest_chain(uint8_t alg);
size_t urdos_digest_state_size(uint8_t alg);
/* The initial state written; false for an algorithm that is none. */
bool urdos_digest_start(uint8_t alg, uint8_t *state);
/* `len` octets added; a state that is not started is started first. False when the library fails. */
bool urdos_digest_update(uint8_t alg, uint8_t *state, const uint8_t *in, size_t len);
/* The digest into `out` (urdos_digest_size octets); the state is started again. */
bool urdos_digest_finish(uint8_t alg, uint8_t *state, uint8_t *out);
/*
 * A state that continues a message of which `octets` have been digested to `chain` (InitializedMessageDigest and
 * Signature.setInitialDigest): `octets` a non-zero multiple of the block. False otherwise.
 */
bool urdos_digest_set(uint8_t alg, uint8_t *state, const uint8_t *chain, uint64_t octets);

/*
 * HMAC (RFC 2104, section 2) over a digest's state: start puts the inner digest's state at K XOR ipad, finish ends it
 * and gives H(K XOR opad, inner) into `out`, the state started again for the same key. A key longer than the block is
 * hashed first (section 2: "Applications that use keys longer than B bytes will first hash the key using H").
 */
bool urdos_hmac_start(uint8_t alg, uint8_t *state, const uint8_t *key, size_t key_len);
bool urdos_hmac_finish(uint8_t alg, uint8_t *state, const uint8_t *key, size_t key_len, uint8_t *out);

/* ---- elliptic curves: the 256-bit prime curves the library has ---- */

#define URDOS_EC_SECP256R1 1u      /* SEC 2 v2 section 2.4.2 */
#define URDOS_EC_BRAINPOOLP256R1 2u /* RFC 5639 section 3.4 */
#define URDOS_EC_FIELD 32u
#define URDOS_EC_POINT 65u          /* 04 || x || y (SEC 1 v2 section 2.3.3, uncompressed) */
/* A domain parameter of a curve: the prime p, a, b, G uncompressed, the order n, each big-endian. */
#define URDOS_EC_P 0u
#define URDOS_EC_A 1u
#define URDOS_EC_B 2u
#define URDOS_EC_G 3u
#define URDOS_EC_N 4u
bool urdos_ec_domain(uint8_t curve, uint8_t part, uint8_t *out, size_t *len);
/* A point in either form of SEC 1 section 2.3.3 on the curve (not the point at infinity), or a private key in 1 to n - 1. */
urdos_key_check urdos_ec_public_check(uint8_t curve, const uint8_t *q, size_t len);
urdos_key_check urdos_ec_private_check(uint8_t curve, const uint8_t d[URDOS_EC_FIELD]);
/* The public point of `d`, uncompressed. */
bool urdos_ec_public_of(uint8_t curve, const uint8_t d[URDOS_EC_FIELD], urdos_bytes_source *random, void *random_context,
                        uint8_t q[URDOS_EC_POINT]);
/* A new key pair (SEC 1 v2 section 3.2.1) from `random`. */
bool urdos_ec_generate(uint8_t curve, urdos_bytes_source *random, void *random_context, uint8_t d[URDOS_EC_FIELD], uint8_t q[URDOS_EC_POINT]);
/* ECDSA (SEC 1 v2 section 4.1) of a hash, the signature DER-encoded (r, s) as an ASN.1 SEQUENCE of two INTEGERs. */
#define URDOS_EC_SIGNATURE_MAX 72u
bool urdos_ec_sign(uint8_t curve, const uint8_t d[URDOS_EC_FIELD], const uint8_t *hash, size_t hash_len, urdos_bytes_source *random,
                   void *random_context, uint8_t *signature, size_t *signature_len);
bool urdos_ec_verify(uint8_t curve, const uint8_t *q, size_t q_len, const uint8_t *hash, size_t hash_len, const uint8_t *signature,
                     size_t signature_len);
/* The point d Q (SEC 1 v2 section 3.3.1's P), uncompressed; false for a Q not on the curve or a result at infinity. */
bool urdos_ec_multiply(uint8_t curve, const uint8_t d[URDOS_EC_FIELD], const uint8_t *q, size_t q_len, urdos_bytes_source *random,
                       void *random_context, uint8_t point[URDOS_EC_POINT]);

/* s G + H (BSI TR-03110's Generic Mapping of PACE): s G blinded, then the sum. */
bool urdos_ec_map(uint8_t curve, const uint8_t s[URDOS_EC_FIELD], const uint8_t *h, size_t h_len, urdos_bytes_source *random,
                  void *random_context, uint8_t point[URDOS_EC_POINT]);

/* ---- RSA with a public key (PKCS #1 v2.2, RFC 8017): the library's, moduli of whole octets up to its 2048 bits ---- */

/* RSAEP / RSAVP1 (section 5.1.1, 5.2.2): `in` and `out` of the modulus' length, `in` below the modulus. */
bool urdos_rsa_public_raw(const uint8_t *n, size_t n_len, const uint8_t *e, size_t e_len, const uint8_t *in, uint8_t *out);
/* RSAES-PKCS1-v1_5 (section 7.2.1) and RSAES-OAEP (7.1.1, MGF1 with the label's hash, an empty label) encryption. */
bool urdos_rsa_encrypt(const uint8_t *n, size_t n_len, const uint8_t *e, size_t e_len, uint8_t oaep_digest, urdos_bytes_source *random,
                       void *random_context, const uint8_t *in, size_t in_len, uint8_t *out);
/*
 * RSASSA-PKCS1-v1_5 (section 8.2.2) and RSASSA-PSS (8.1.2, MGF1 with the same hash, `salt` octets of salt or any for -1)
 * verification of a hash under `digest` (URDOS_DIGEST_*).
 */
bool urdos_rsa_check(const uint8_t *n, size_t n_len, const uint8_t *e, size_t e_len, uint8_t digest, bool pss, int salt, const uint8_t *hash,
                     size_t hash_len, const uint8_t *signature, size_t signature_len);

/* ---- GCM (NIST SP 800-38D section 6.4): the multiplication in GF(2^128) of GHASH ---- */

/* x = x * h, both 16 octets, the bit order of section 6.3. */
void urdos_gcm_multiply(uint8_t x[URDOS_AES_BLOCK], const uint8_t h[URDOS_AES_BLOCK]);

#endif
