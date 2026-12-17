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

/* UrdOS: the block cipher the card's algorithms are built on. One place reaches the crypto library. */
#ifndef URDOS_CRYPTO_H
#define URDOS_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define URDOS_AES_BLOCK 16u

/*
 * A key schedule of AES (FIPS 197) for one direction, of a key of 16, 24 or 32 bytes. The words belong to
 * the library; nothing else reads them. The union gives them the alignment of the library's own type.
 */
typedef struct {
    union {
        uint32_t words[72];
        uint64_t align;
        void *pointer_align;
    } schedule;
    bool ready;
    bool decrypt;
} urdos_aes;
/* The name of the AES-128 encryption of Milenage and Tuak's neighbours: the same schedule. */
typedef urdos_aes urdos_aes128;

/* False when the length is not 16, 24 or 32 or the library refuses the key; the schedule is then not usable. */
bool urdos_aes_set_key(urdos_aes *aes, const uint8_t *key, size_t len, bool decrypt);
/* One block in the direction of its key. `out` may be `in`. False without a key, and `out` is then untouched. */
bool urdos_aes_block(urdos_aes *aes, const uint8_t in[URDOS_AES_BLOCK], uint8_t out[URDOS_AES_BLOCK]);
/* The schedule is overwritten: a key leaves no trace on the stack of its user. */
void urdos_aes_clear(urdos_aes *aes);

/* AES-128 encryption, as Milenage and the identity's protection use it. */
bool urdos_aes128_set_key(urdos_aes128 *aes, const uint8_t key[URDOS_AES_BLOCK]);
bool urdos_aes128_encrypt(urdos_aes128 *aes, const uint8_t in[URDOS_AES_BLOCK], uint8_t out[URDOS_AES_BLOCK]);
void urdos_aes128_clear(urdos_aes128 *aes);

/*
 * CBC (NIST SP 800-38A clause 6.2) with the chaining value zero that TS 102 225 v19 clause 5.1.2 asks for, over
 * whole blocks: `len` a multiple of 16. `out` may be `in`. False for a key or length it cannot take.
 */
bool urdos_aes_cbc(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t *in, size_t len, uint8_t *out);
/* CMAC (NIST SP 800-38B clause 6.2): its first `mac_len` octets, 1 to 16. */
bool urdos_aes_cmac(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t len, uint8_t *mac, size_t mac_len);
/*
 * CTR (NIST SP 800-38A clause 6.5): `in` XORed with the output blocks of the counter blocks from `counter`
 * on, counted up by the standard incrementing function over the whole block (Appendix B.1); the last block
 * may be partial, and in place is allowed. The same call deciphers. The store's pages are kept under it.
 */
bool urdos_aes_ctr(const uint8_t *key, size_t key_len, const uint8_t counter[URDOS_AES_BLOCK], const uint8_t *in, size_t len,
                   uint8_t *out);

/*
 * Whether two runs of `len` octets are the same, in a time that does not depend on where they differ or on whether they
 * do: for what is compared with a secret (a MAC, a PIN). Neither may be NULL. The one comparison of this kind; the
 * library's own.
 */
bool urdos_same_octets(const uint8_t *a, const uint8_t *b, size_t len);

/* SHA-256 (FIPS 180-4) of a message, and HMAC with it (RFC 2104). False when the library fails: `out` is then untouched. */
#define URDOS_SHA256_LEN 32u
bool urdos_sha256(const uint8_t *in, size_t len, uint8_t out[URDOS_SHA256_LEN]);
bool urdos_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *in, size_t len, uint8_t out[URDOS_SHA256_LEN]);
/*
 * SHA-1, SHA-384 and SHA-512 (FIPS 180-4) through the library. SHA-1: "The eUICC SHALL support SHA-1"
 * (SGP.22 v2.7 clause 2.4.11, page 31), and GPCS v2.4 B.3.1.1's deprecated RSA scheme 1; SHA-512: GPCS v2.4
 * B.3.2 (RSA keys longer than 2048 bits) and H.4.3's LFDBH algorithm '04'. False when the library fails.
 */
#define URDOS_SHA1_LEN 20u
#define URDOS_SHA384_LEN 48u
#define URDOS_SHA512_LEN 64u
bool urdos_sha1(const uint8_t *in, size_t len, uint8_t out[URDOS_SHA1_LEN]);
bool urdos_sha384(const uint8_t *in, size_t len, uint8_t out[URDOS_SHA384_LEN]);
bool urdos_sha512(const uint8_t *in, size_t len, uint8_t out[URDOS_SHA512_LEN]);
/*
 * SHA-256 of `len` octets that are not in RAM, read through `read` a few at a time (a load file kept in a
 * package area, GPCS v2.4 section C.2: the Load File Data Block Hash). False when a read or the library fails.
 */
bool urdos_sha256_read(bool (*read)(void *ctx, uint32_t at, uint8_t *out, uint16_t len), void *ctx, uint32_t len,
                       uint8_t out[URDOS_SHA256_LEN]);
/*
 * UICC Configuration v2.0 clause 3.1.7, "Additional LFDBH algorithms SHA-384 or SHA-512 ... may be supported":
 * the same for SHA-256, SHA-384 or SHA-512 by the digest's length (32, 48, 64); false for another length.
 */
bool urdos_hash_read(size_t digest_len, bool (*read)(void *ctx, uint32_t at, uint8_t *out, uint16_t len), void *ctx, uint32_t len,
                     uint8_t *out);
/*
 * The X9.63 Key Derivation Function with SHA-256 of BSI TR-03111 v2.1 clause 4.3.3, which GP Amendment F v1.2 clause
 * 3.1.2 (SCP11) and GP Amendment A v1.2 clauses 3.5.4 and 3.5.5 (scenarios #3 and #4) name: `out_len` octets of
 * SHA-256(Z || counter || SharedInfo), the counter of 32 bits from 1. False when the library fails or `out_len` is 0.
 */
bool urdos_x963_kdf_sha256(const uint8_t *z, size_t z_len, const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len);

/*
 * The Diffie-Hellman primitives of the two curves the concealed identity uses. A point
 * multiplication is blinded by the library and asks this source for the bytes; a source that
 * fails stops the computation.
 */
typedef bool urdos_bytes_source(void *context, uint8_t *out, size_t len);

#define URDOS_CURVE_KEY_LEN 32u
#define URDOS_P256_COMPRESSED_LEN 33u
#define URDOS_P256_UNCOMPRESSED_LEN 65u

/*
 * X25519 (RFC 7748 clauses 5 and 6.1): the public key of a private key of 32 bytes, and the
 * shared secret with another's public key. False for a public key that gives no secret (a
 * point of small order) or when the library fails.
 */
bool urdos_x25519(const uint8_t private_key[URDOS_CURVE_KEY_LEN], const uint8_t their_public[URDOS_CURVE_KEY_LEN],
                  urdos_bytes_source *blind, void *blind_context, uint8_t my_public[URDOS_CURVE_KEY_LEN],
                  uint8_t shared[URDOS_CURVE_KEY_LEN]);
/*
 * secp256r1 (SEC 1 v2 section 3.3.1): my public key in compressed form, and the x coordinate
 * of the shared point. Their public key is compressed (33 bytes) or uncompressed (65). False
 * for a private key outside 1 to n - 1, a public key that is no point of the curve, or when
 * the library fails.
 */
bool urdos_p256(const uint8_t private_key[URDOS_CURVE_KEY_LEN], const uint8_t *their_public, size_t their_public_len,
                urdos_bytes_source *blind, void *blind_context, uint8_t my_public[URDOS_P256_COMPRESSED_LEN],
                uint8_t shared[URDOS_CURVE_KEY_LEN]);
/*
 * What a check of another's public key found. The library needs memory to look at a point, so
 * there is a third answer: a caller that reports a key as wrong must know that it was looked at.
 */
typedef enum {
    URDOS_KEY_USABLE = 0,
    URDOS_KEY_NOT_ONE,    /* these bytes are no public key of the curve */
    URDOS_KEY_NOT_CHECKED /* the library had no memory to tell */
} urdos_key_check;

/* Whether these bytes are a point of secp256r1 in one of the two forms. */
urdos_key_check urdos_p256_public_check(const uint8_t *key, size_t len);
/* Whether these 32 bytes are a public key X25519 gives a secret with: none of the points of small order (RFC 7748 clause 6.1). */
urdos_key_check urdos_x25519_public_check(const uint8_t key[URDOS_CURVE_KEY_LEN]);

/*
 * core/src/crypto_rsa.c: RSA keys as a security domain is given them (GPCS v2.4 clauses 11.8.2.3.6 and
 * 11.11.4.2.1: big-endian, "Fixed length related to the length of the modulus, zero-padding to the
 * left", the public exponent "using the shortest byte representation"), checked by the library, and
 * the verification of GPCS v2.4 B.3's signature schemes with a public key. Moduli of 1024 to 2048 bits
 * (CIC v2.1 Table 4-2: "a 1024-bit RSA public key ... a 2048-bit RSA public key"), of whole octets.
 */
#define URDOS_RSA_MODULUS_MIN 128u
#define URDOS_RSA_MODULUS_MAX 256u
#define URDOS_RSA_EXPONENT_MAX 32u
urdos_key_check urdos_rsa_public_check(const uint8_t *n, size_t n_len, const uint8_t *e, size_t e_len);
/* The private exponent form (Table 11-76): the modulus of its length, odd, and 1 < d < n. */
urdos_key_check urdos_rsa_private_check(const uint8_t *n, size_t n_len, const uint8_t *d, size_t d_len);
/*
 * The CRT form (Table 11-77): p and q of half the modulus each, odd, p q of the modulus' length, q^-1 mod p the inverse
 * of q modulo p, 0 < d mod (p - 1) < p - 1 and 0 < d mod (q - 1) < q - 1, each `half` octets; and the
 * components held to each other: d mod (p - 1) and d mod (q - 1) the inverses of one public exponent e, odd, of two bits
 * or more and at most URDOS_RSA_EXPONENT_MAX octets (FIPS 186-5 Appendix A.1.1 1(b), e < 2^256). A component changed
 * inside its range makes a key of an exponent about as long as the modulus, whose signatures give p away: NOT_ONE. Every
 * private operation below makes this check first. NOT_CHECKED when the crypto arena had no room to look.
 */
urdos_key_check urdos_rsa_crt_check(const uint8_t *p, const uint8_t *q, const uint8_t *pq, const uint8_t *dp, const uint8_t *dq,
                                    size_t half);
/*
 * GPCS v2.4 B.3: scheme 1 (deprecated), RSASSA-PKCS1-v1_5 with SHA-1 for 1024-bit keys (B.3.1.1); scheme 2, RSASSA-PSS
 * for longer keys (B.3.2.1), SHA-256 up to 2048 bits, MGF1 with the same hash, the salt the hash's length, trailer
 * 'BC'. `hash` is the message's hash under the scheme's algorithm. True when the signature verifies.
 */
typedef enum {
    URDOS_RSA_SCHEME_1 = 1,
    URDOS_RSA_SCHEME_2
} urdos_rsa_scheme;
bool urdos_rsa_verify(const uint8_t *n, size_t n_len, const uint8_t *e, size_t e_len, urdos_rsa_scheme scheme, const uint8_t *hash,
                      size_t hash_len, const uint8_t *signature, size_t signature_len);

/*
 * The private-key operations of GPCS v2.4 B.3 with a key in CRT form (Table 11-77: p, q, q^-1 mod p, d mod
 * (p - 1), d mod (q - 1), each `half` octets): decryption, RSAES-PKCS1-v1_5 for scheme 1 (B.3.1.2) and RSAES-OAEP
 * with SHA-256, MGF1 SHA-256 and an empty label for scheme 2 (B.3.2.2); signature, RSASSA-PKCS1-v1_5 with
 * SHA-1 (B.3.1.1) and RSASSA-PSS with SHA-256 and a salt of 32 (B.3.2.1). The library blinds every private
 * operation and needs the public exponent for it, which the CRT form does not carry: it is the one the
 * components determine (e times d mod (p - 1) is 1 modulo p - 1, and so for q), found by the Chinese remainder
 * theorem modulo lcm(p - 1, q - 1) and held to the key by the library's own check. `random` gives the blinding
 * and the salt. False on a key, an input or a padding that does not hold, or when the library fails.
 */
typedef struct {
    const uint8_t *p;
    const uint8_t *q;
    const uint8_t *pq;
    const uint8_t *dp;
    const uint8_t *dq;
    size_t half;
} urdos_rsa_crt_key;
bool urdos_rsa_decrypt(urdos_rsa_scheme scheme, const urdos_rsa_crt_key *key, urdos_bytes_source *random, void *random_context,
                       const uint8_t *in, size_t in_len, uint8_t *out, size_t out_max, size_t *out_len);
bool urdos_rsa_sign(urdos_rsa_scheme scheme, const urdos_rsa_crt_key *key, urdos_bytes_source *random, void *random_context,
                    const uint8_t *hash, size_t hash_len, uint8_t *signature, size_t signature_len);
/*
 * RSAES-PKCS1-V1_5-DECRYPT (RFC 8017 clause 7.2.2) for any modulus the card takes, with no GPCS scheme's rule
 * on its length: the TLS 1.1 premaster of TS 102 484 v11.2 clause 6.2.2's RSA suites (core/src/sc484_tls.c).
 * *out_len is set whatever the answer and the decoding takes the same time whatever it finds: false (a
 * padding that does not hold, a message longer than out_max) is to be taken without a branch.
 */
bool urdos_rsa_decrypt_pkcs1_v15(const urdos_rsa_crt_key *key, urdos_bytes_source *random, void *random_context, const uint8_t *in,
                                 size_t in_len, uint8_t *out, size_t out_max, size_t *out_len);
/*
 * The USAT Interpreter's PKI plug-ins, TS 31.113 v8.0.0 Annex D: for any modulus the card takes: RSASSA-PKCS1-V1_5-SIGN
 * (RFC 8017 clause 8.2.1) of a SHA-1 value wrapped in its DigestInfo (`sha1_digest_info`, clause 9.2 steps 2 to 5:
 * D.1.2.2), or with T given whole (steps 3 to 5 alone, T = DTBS: D.2.2.1); and RSADP (clause 5.1.2) of a ciphertext of
 * the modulus' length, its output I2OSP(m, k) in `out` (k octets: D.3.2). False on a key that does not hold, a T too
 * long for the modulus, a ciphertext representative not below n, or when the library fails.
 */
bool urdos_rsa_sign_v15(const urdos_rsa_crt_key *key, urdos_bytes_source *random, void *random_context, bool sha1_digest_info,
                        const uint8_t *in, size_t in_len, uint8_t *signature, size_t signature_len);
bool urdos_rsa_private_raw(const urdos_rsa_crt_key *key, urdos_bytes_source *random, void *random_context, const uint8_t *in, size_t in_len,
                           uint8_t *out);

/*
 * core/src/crypto_rsa.c: an ECC key a security domain is given on a curve of GPCS v2.4 Table B-2 the library
 * has (P-256 '00', brainpoolP256r1 '03'): the public key "formatted using uncompressed encoding as specified
 * in [TR 03111] section 3.2.1" (clause 11.8.2.3.5), on the curve; the private key 32 octets, 1 <= d <= n - 1.
 */
urdos_key_check urdos_ecc_public_check(uint8_t reference, const uint8_t *q, size_t len);
urdos_key_check urdos_ecc_private_check(uint8_t reference, const uint8_t *d, size_t len);

#endif
