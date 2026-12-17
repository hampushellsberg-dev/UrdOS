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
 * UrdOS: the card's self-test (register page
 * UX-92, site-docs/register/ux-92-self-test.md).
 *
 * Known-answer tests of the algorithms the card computes with, run on the card's own CPU: each test feeds an algorithm the
 * input of a test set of its specification and compares what comes out with the answer the specification prints. The
 * vectors are one constant (urdos_selftest_builtin, core/src/selftest_vectors.inc), written by tools/vectors/selftest.py
 * from the test sets of tests/data and the specification library, never by hand. Each test reports pass, fail or "not looked at"
 * (the crypto library had no memory for it, or the card has no such source) under its name.
 *
 * What a failure does: it is reported, and it never ends the card's life, counts toward no termination and changes no
 * file. A failed known answer of the random number generator puts it in its error state (NIST SP 800-90A r1 clause 11.4)
 * and a failed start-up test of the entropy source latches (SP 800-90B clause 4.3 item 2); either way the card session's
 * generator is cleared, so every command that needs a random number answers '6F00' until a power-on or reset whose tests
 * pass (register page UX-16). A generator already in its error state, or a source already latched, is reported failed and
 * left so: the self-test never clears what a start found. Every other failure changes nothing of what the card answers.
 *
 * How it is reached: the host link's request SELF_TEST (urdos/link.h; urdos-host --self-test, on the workstation's card
 * or a board's), the power bench's command with P2 '03' in a bench build (urdos/bench_power.h), and on the Pico 2 at the
 * start in a build with the CMake option URDOS_SELFTEST_START (off by default). No APDU of a terminal or of a secure
 * channel reaches it.
 */
#ifndef URDOS_SELFTEST_H
#define URDOS_SELFTEST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/card.h"

/*
 * X(id, name): the tests in the order they run and are reported; the name is what urdos-host prints. The number of a
 * test is its place in this list.
 */
#define URDOS_SELFTEST_TESTS(X)                                  \
    X(AES128, "AES-128 (FIPS 197 Appendix B)")                   \
    X(AES256_CBC, "AES-256 CBC (SP 800-38A F.2.5)")              \
    X(AES_CMAC, "AES-CMAC (RFC 4493 example 2)")                 \
    X(SHA1, "SHA-1 (RFC 6234 TEST1)")                            \
    X(SHA256, "SHA-256 (RFC 6234 TEST1)")                        \
    X(SHA384, "SHA-384 (RFC 6234 TEST1)")                        \
    X(SHA512, "SHA-512 (RFC 6234 TEST1)")                        \
    X(SHA3_256, "SHA3-256 (FIPS 202)")                           \
    X(SHAKE128, "SHAKE128 (FIPS 202)")                           \
    X(SHAKE256, "SHAKE256 (FIPS 202)")                           \
    X(HMAC_SHA256, "HMAC-SHA-256 (RFC 4231 test case 2)")        \
    X(X25519, "X25519 (TS 33.501 C.4.3)")                        \
    X(P256_ECDH, "ECDH P-256 (TS 33.501 C.4.4)")                 \
    X(ECIES_KDF, "X9.63 KDF, AES-CTR, HMAC (TS 33.501 C.4.3)")   \
    X(ECDSA_VERIFY, "ECDSA P-256 verify (RFC 8152 C.2.1)")       \
    X(ECDSA_SIGN, "ECDSA P-256 sign and verify (RFC 8152 C.7)")  \
    X(ED25519, "Ed25519 verify (RFC 8032 TEST 1)")               \
    X(MLDSA, "ML-DSA-65 verify (ACVP sigVer)")                   \
    X(MLKEM, "ML-KEM-768 encapsulation (ACVP encap)")            \
    X(MILENAGE, "MILENAGE (TS 35.208 test set 1)")               \
    X(TUAK, "TUAK (TS 35.233 test set 1)")                       \
    X(DRBG, "HMAC_DRBG (SP 800-90A, CAVP)")                      \
    X(ENTROPY_HEALTH, "entropy health tests (SP 800-90B 4.4.1)") \
    X(ENTROPY_SOURCE, "entropy source start-up test")            \
    X(STORE_CHECKSUM, "store page checksum (CRC-32, CRC-64)")

#define URDOS_SELFTEST_ID(id, name) URDOS_SELFTEST_##id,
typedef enum { URDOS_SELFTEST_TESTS(URDOS_SELFTEST_ID) URDOS_SELFTEST_COUNT } urdos_selftest_id;
#undef URDOS_SELFTEST_ID

#define URDOS_SELFTEST_ALL ((1u << URDOS_SELFTEST_COUNT) - 1u)

/* A test's outcome, as the report carries it. */
typedef enum {
    URDOS_SELFTEST_PASS = 0,
    URDOS_SELFTEST_FAIL = 1,
    URDOS_SELFTEST_NOT_LOOKED = 2, /* the crypto library had no memory to tell: never "wrong" (the three answers) */
    URDOS_SELFTEST_NONE = 3,       /* nothing to test: the card has no entropy source attached */
    URDOS_SELFTEST_NOT_RUN = 4     /* not asked for in this run */
} urdos_selftest_result;

/* The sizes of the vectors (tools/vectors/selftest.py holds each to its source). */
#define URDOS_SELFTEST_ABC_LEN 3u
#define URDOS_SELFTEST_HMAC_KEY_LEN 4u
#define URDOS_SELFTEST_HMAC_DATA_LEN 28u
#define URDOS_SELFTEST_ECIES_TEXT_LEN 5u
#define URDOS_SELFTEST_ECIES_TAG_LEN 8u
#define URDOS_SELFTEST_COSE_TBS_LEN 38u
#define URDOS_SELFTEST_MLDSA_PK_LEN 1952u
#define URDOS_SELFTEST_MLDSA_SIG_LEN 3309u
#define URDOS_SELFTEST_MLDSA_MSG_LEN 1u
#define URDOS_SELFTEST_MLDSA_CTX_LEN 217u
#define URDOS_SELFTEST_MLKEM_EK_LEN 1184u
#define URDOS_SELFTEST_MLKEM_CT_LEN 1088u
#define URDOS_SELFTEST_TUAK_RES_LEN 4u
#define URDOS_SELFTEST_CHECK_LEN 9u

/*
 * The vectors, each field named after its specification's. An input is what the test feeds in; an answer is what it
 * compares with. Two answers are kept as a digest of the specification's answer to keep the flash small: the ML-KEM
 * ciphertext (SHA3-256 of it, 32 octets for 1088).
 */
typedef struct {
    /* FIPS 197 Appendix B. */
    uint8_t aes128_key[16], aes128_in[16], aes128_out[16];
    /* SP 800-38A F.2.5, the first two blocks. */
    uint8_t cbc_key[32], cbc_iv[16], cbc_plain[32], cbc_cipher[32];
    /* RFC 4493 section 4, example 2. */
    uint8_t cmac_key[16], cmac_msg[16], cmac_tag[16];
    /* RFC 6234 section 8.4, TEST1 ("abc"). */
    uint8_t abc[URDOS_SELFTEST_ABC_LEN];
    uint8_t sha1[20], sha256[32], sha384[48], sha512[64];
    /* FIPS 202 of the empty string, the first 32 octets of the SHAKEs (tests/data/pq_shake.inc). */
    uint8_t sha3_256[32], shake128[32], shake256[32];
    /* RFC 4231 section 4.3. */
    uint8_t hmac_key[URDOS_SELFTEST_HMAC_KEY_LEN], hmac_data[URDOS_SELFTEST_HMAC_DATA_LEN], hmac_sha256[32];
    /* TS 33.501 Annex C.4.3.1 (profile A): the UE's ephemeral key, the home network's public key, the shared key and the rest. */
    uint8_t a_eph_private[32], a_hn_public[32], a_eph_public[32], a_shared[32];
    uint8_t a_enc_key[16], a_icb[16], a_mac_key[32];
    uint8_t a_plain[URDOS_SELFTEST_ECIES_TEXT_LEN], a_cipher[URDOS_SELFTEST_ECIES_TEXT_LEN], a_tag[URDOS_SELFTEST_ECIES_TAG_LEN];
    /* TS 33.501 Annex C.4.4.1 (profile B), the keys compressed. */
    uint8_t b_eph_private[32], b_hn_public[33], b_eph_public[33], b_shared[32];
    /* RFC 8152 Appendix C.2.1 (Sig_structure of clause 4.4) under the key "11" of C.7.1 and C.7.2. */
    uint8_t cose_tbs[URDOS_SELFTEST_COSE_TBS_LEN], cose_q[65], cose_signature[64], cose_d[32];
    /* RFC 8032 clause 7.1, TEST 1 (the empty message). */
    uint8_t ed_public[32], ed_signature[64];
    /* NIST ACVP ML-DSA sigVer, external pure, tcId 32 (ML-DSA-65, passed). */
    uint8_t mldsa_pk[URDOS_SELFTEST_MLDSA_PK_LEN], mldsa_sig[URDOS_SELFTEST_MLDSA_SIG_LEN];
    uint8_t mldsa_msg[URDOS_SELFTEST_MLDSA_MSG_LEN], mldsa_ctx[URDOS_SELFTEST_MLDSA_CTX_LEN];
    /* NIST ACVP ML-KEM encapsulation, tcId 26 (ML-KEM-768). */
    uint8_t mlkem_ek[URDOS_SELFTEST_MLKEM_EK_LEN], mlkem_m[32], mlkem_ct_sha3[32], mlkem_k[32];
    /* TS 35.208 clause 4.3, test set 1. */
    uint8_t mil_k[16], mil_rand[16], mil_sqn[6], mil_amf[2], mil_op[16], mil_opc[16];
    uint8_t mil_f1[8], mil_f1s[8], mil_f2[8], mil_f5[6], mil_f3[16], mil_f4[16], mil_f5s[6];
    /* TS 35.233 clause 6, test set 1 (K of 128 bits, MAC of 64, RES of 32, CK and IK of 128, one iteration). */
    uint8_t tuak_k[16], tuak_rand[16], tuak_sqn[6], tuak_amf[2], tuak_top[32], tuak_topc[32];
    uint8_t tuak_f1[8], tuak_f1s[8], tuak_f2[URDOS_SELFTEST_TUAK_RES_LEN], tuak_f3[16], tuak_f4[16], tuak_f5[6], tuak_f5s[6];
    /* SP 800-90B clause 4.4.1's example: H = 2 bits a sample, alpha = 2^-20, the Repetition Count Test's cutoff 11. */
    uint16_t entropy_h_milli;
    uint8_t entropy_alpha_log2;
    uint8_t entropy_rct_cutoff;
    /* The check values of the store's checksums over "123456789", big-endian. */
    uint8_t check_text[URDOS_SELFTEST_CHECK_LEN], crc32[4], crc64[8];
} urdos_selftest_vectors;

extern const urdos_selftest_vectors urdos_selftest_builtin;

/* A run's outcome: each test's result and microseconds, the whole run's microseconds (0 without a clock). */
typedef struct {
    uint8_t result[URDOS_SELFTEST_COUNT];
    uint32_t micros[URDOS_SELFTEST_COUNT];
    uint32_t total_micros;
    uint8_t count; /* tests the report holds: URDOS_SELFTEST_COUNT after a run, 0 for "no run yet" */
} urdos_selftest_report;

/*
 * The port's clock, in microseconds (time_us_64 on the Pico 2, CLOCK_MONOTONIC on the workstation); NULL: no times. A
 * port sets it once at its start, as it sets urdos_toolkit_applications.
 */
extern uint64_t (*urdos_selftest_clock)(void);

/* A test's name; NULL for a number past the list. */
const char *urdos_selftest_name(unsigned id);

/*
 * Runs the tests whose bit is set in `which` (bit n: test n) against `vectors` (urdos_selftest_builtin but in the
 * tests), with the card's entropy source and generator (`card` may be NULL: no source then, and no generator to clear).
 * Writes the report, keeps a copy as the last one (urdos_selftest_last) and returns true when no test failed.
 */
bool urdos_selftest_run(urdos_card *card, uint32_t which, const urdos_selftest_vectors *vectors, urdos_selftest_report *report);

/* The report of the last run since the program started; count 0 when none ran. */
const urdos_selftest_report *urdos_selftest_last(void);

/*
 * The report as octets, big-endian: version '01', the number of tests, the run's microseconds (4 octets), then per test
 * its result (1 octet) and microseconds (4). URDOS_SELFTEST_ENCODED_MAX octets at most; 0 when `cap` is too small.
 */
#define URDOS_SELFTEST_FORMAT 0x01u
#define URDOS_SELFTEST_ENCODED_MAX (6u + 5u * URDOS_SELFTEST_COUNT)
size_t urdos_selftest_encode(const urdos_selftest_report *report, uint8_t *out, size_t cap);
/* The octets back into a report; false for a version, count or length that is not one urdos_selftest_encode writes. */
bool urdos_selftest_decode(const uint8_t *in, size_t len, urdos_selftest_report *report);

#endif
