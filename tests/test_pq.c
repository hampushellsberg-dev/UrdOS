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
 * UrdOS tests: the card's post-quantum part (urdos/pq.h). SHAKE and SHA-3 against Python's hashlib; ML-DSA's verification
 * against NIST's ACVP sigVer vectors (FIPS 204) and against signatures of the test signer (tests/mldsa_sign.c, itself held
 * to NIST's keyGen and sigGen vectors here), with every refusal reached; ML-KEM's encapsulation against NIST's
 * encapsulation and key-check vectors (FIPS 203). tests/pq_vectors.py wrote the vectors from NIST's files.
 */
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "mldsa_sign.h"
#include "support.h"
#include "urdos/pq.h"
#include "urdos/random.h"

#include "data/mldsa_acvp.inc"
#include "data/mlkem_acvp.inc"
#include "data/pq_shake.inc"

void test_pq(void);

static uint8_t big_a[16384];
static uint8_t big_b[16384];
static uint8_t big_c[16384];
static uint8_t big_d[16384];

/* A vector's field: its pieces of hexadecimal digits (tests/pq_vectors.py), decoded one after the other. */
static size_t hexp(const char *const *pieces, uint8_t *dst, size_t cap)
{
    size_t n = 0u;

    for (; *pieces != NULL; pieces++) {
        n += hex_bytes(*pieces, &dst[n], cap - n);
    }
    return n;
}

static void test_shake(void)
{
    static const struct {
        unsigned kind;
        const char *const *in;
        const char *const *out;
    } rows[] = {
#define X(kind, row, in, out) { (kind), in, out },
        PQ_SHAKE_VECTORS(X)
#undef X
    };
    size_t i;

    CHECK_EQ_U(sizeof(rows) / sizeof(rows[0]), 36u);
    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        size_t in_len = hexp(rows[i].in, big_a, sizeof(big_a));
        size_t want_len = hexp(rows[i].out, big_b, sizeof(big_b));

        memset(big_c, 0, want_len);
        switch (rows[i].kind) {
        case 0u: urdos_shake128(big_a, in_len, big_c, want_len); break;
        case 1u: urdos_shake256(big_a, in_len, big_c, want_len); break;
        case 2u: urdos_sha3_256(big_a, in_len, big_c); break;
        default: urdos_sha3_512(big_a, in_len, big_c); break;
        }
        CHECK(memcmp(big_b, big_c, want_len) == 0);
    }
}

/* Table 2 of FIPS 204 and of FIPS 203, transcribed a second time. */
static void test_sizes(void)
{
    CHECK_EQ_U(urdos_mldsa_public_len(URDOS_MLDSA_44), 1312u);
    CHECK_EQ_U(urdos_mldsa_signature_len(URDOS_MLDSA_44), 2420u);
    CHECK_EQ_U(urdos_mldsa_public_len(URDOS_MLDSA_65), 1952u);
    CHECK_EQ_U(urdos_mldsa_signature_len(URDOS_MLDSA_65), 3309u);
    CHECK_EQ_U(urdos_mldsa_public_len(URDOS_MLDSA_87), 2592u);
    CHECK_EQ_U(urdos_mldsa_signature_len(URDOS_MLDSA_87), 4627u);
    CHECK_EQ_U(urdos_mldsa_public_len(0u), 0u);
    CHECK_EQ_U(urdos_mldsa_signature_len(4u), 0u);
    CHECK_EQ_U(urdos_mlkem_ek_len(URDOS_MLKEM_512), 800u);
    CHECK_EQ_U(urdos_mlkem_ct_len(URDOS_MLKEM_512), 768u);
    CHECK_EQ_U(urdos_mlkem_ek_len(URDOS_MLKEM_768), 1184u);
    CHECK_EQ_U(urdos_mlkem_ct_len(URDOS_MLKEM_768), 1088u);
    CHECK_EQ_U(urdos_mlkem_ek_len(URDOS_MLKEM_1024), 1568u);
    CHECK_EQ_U(urdos_mlkem_ct_len(URDOS_MLKEM_1024), 1568u);
    CHECK_EQ_U(urdos_mlkem_ek_len(0u), 0u);
    CHECK_EQ_U(URDOS_MLKEM_768_EK_LEN, 1184u);
    CHECK_EQ_U(URDOS_MLKEM_768_CT_LEN, 1088u);
}

/* A medium that gives `limit` reads and then refuses. */
typedef struct {
    urdos_pq_buffer buffer;
    unsigned limit;
} counted;

static bool counted_read(void *ctx, uint32_t at, uint8_t *dst, size_t len)
{
    counted *c = (counted *)ctx;

    if (c->limit == 0u) {
        return false;
    }
    c->limit--;
    return urdos_pq_buffer_read(&c->buffer, at, dst, len);
}

static urdos_pq_verdict verify_buffers(uint8_t set, const uint8_t *pk, const uint8_t *sig, const uint8_t *ctx, size_t ctx_len,
                                       const uint8_t *msg, size_t msg_len)
{
    urdos_pq_buffer p = { pk, urdos_mldsa_public_len(set) };
    urdos_pq_buffer s = { sig, urdos_mldsa_signature_len(set) };

    return urdos_mldsa_verify(set, urdos_pq_buffer_read, &p, 0u, urdos_pq_buffer_read, &s, 0u, ctx, ctx_len, msg, msg_len);
}

static void test_sigver(void)
{
    static const struct {
        uint8_t set;
        unsigned id;
        bool passed;
        const char *const *pk, *const *msg, *const *ctx, *const *sig;
    } rows[] = {
#define X(set, id, passed, pk, msg, ctx, sig) { (set), (id), (passed), pk, msg, ctx, sig },
        MLDSA_SIGVER_VECTORS(X)
#undef X
    };
    unsigned passed = 0u;
    unsigned failed = 0u;
    size_t i;
    size_t before = urdos_crypto_arena_used();

    CHECK_EQ_U(sizeof(rows) / sizeof(rows[0]), 45u);
    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        size_t pk_len = hexp(rows[i].pk, big_a, sizeof(big_a));
        size_t msg_len = hexp(rows[i].msg, big_b, sizeof(big_b));
        size_t ctx_len = hexp(rows[i].ctx, big_d, sizeof(big_d));
        size_t sig_len = hexp(rows[i].sig, big_c, sizeof(big_c));
        urdos_pq_verdict v;

        CHECK_EQ_U(pk_len, urdos_mldsa_public_len(rows[i].set));
        CHECK_EQ_U(sig_len, urdos_mldsa_signature_len(rows[i].set));
        v = verify_buffers(rows[i].set, big_a, big_c, big_d, ctx_len, big_b, msg_len);
        if (rows[i].passed) {
            CHECK_EQ_U(v, URDOS_PQ_OK);
            passed++;
        } else {
            CHECK_EQ_U(v, URDOS_PQ_BAD);
            failed++;
        }
    }
    /* Both kinds are in the set, and the arena gave back what it lent. */
    CHECK(passed >= 9u && failed >= 9u);
    CHECK_EQ_U(urdos_crypto_arena_used(), before);
}

static uint8_t pk65[2592];
static uint8_t sk65[4896];
static uint8_t sig65[4627];

static void test_signer(void)
{
    static const struct {
        uint8_t set;
        unsigned id;
        const char *const *seed, *const *pk, *const *sk;
    } keys[] = {
#define X(set, id, seed, pk, sk) { (set), (id), seed, pk, sk },
        MLDSA_KEYGEN_VECTORS(X)
#undef X
    };
    static const struct {
        uint8_t set;
        unsigned id;
        const char *const *sk, *const *msg, *const *ctx, *const *sig;
    } sigs[] = {
#define X(set, id, sk, msg, ctx, sig) { (set), (id), sk, msg, ctx, sig },
        MLDSA_SIGGEN_VECTORS(X)
#undef X
    };
    size_t i;

    CHECK_EQ_U(sizeof(keys) / sizeof(keys[0]), 9u);
    for (i = 0u; i < sizeof(keys) / sizeof(keys[0]); i++) {
        uint8_t seed[32];
        size_t pk_len = hexp(keys[i].pk, big_a, sizeof(big_a));
        size_t sk_len = hexp(keys[i].sk, big_b, sizeof(big_b));

        CHECK_EQ_U(hexp(keys[i].seed, seed, sizeof(seed)), 32u);
        CHECK(test_mldsa_keygen(keys[i].set, seed, pk65, sk65));
        CHECK(memcmp(pk65, big_a, pk_len) == 0);
        CHECK(memcmp(sk65, big_b, sk_len) == 0);
    }
    CHECK_EQ_U(sizeof(sigs) / sizeof(sigs[0]), 9u);
    for (i = 0u; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
        size_t sk_len = hexp(sigs[i].sk, big_a, sizeof(big_a));
        size_t msg_len = hexp(sigs[i].msg, big_b, sizeof(big_b));
        size_t ctx_len = hexp(sigs[i].ctx, big_d, sizeof(big_d));
        size_t sig_len = hexp(sigs[i].sig, big_c, sizeof(big_c));

        CHECK(sk_len > 0u);
        CHECK(test_mldsa_sign(sigs[i].set, big_a, big_d, ctx_len, big_b, msg_len, sig65));
        CHECK_EQ_U(sig_len, urdos_mldsa_signature_len(sigs[i].set));
        CHECK(memcmp(sig65, big_c, sig_len) == 0);
    }
}

/* The test signer's signatures through the card's verification, and every refusal the verification has. */
static void test_round_trip(void)
{
    static const uint8_t sets[3] = { URDOS_MLDSA_44, URDOS_MLDSA_65, URDOS_MLDSA_87 };
    static const uint8_t ctx[8] = { 'U', 'R', 'D', 'O', 'S', '-', 'O', 'S' };
    uint8_t msg[64];
    uint8_t seed[32];
    size_t s;

    for (s = 0u; s < sizeof(msg); s++) {
        msg[s] = (uint8_t)(s * 3u + 1u);
    }
    for (s = 0u; s < 3u; s++) {
        uint8_t set = sets[s];
        uint32_t sig_len = urdos_mldsa_signature_len(set);
        uint32_t pk_len = urdos_mldsa_public_len(set);
        unsigned omega = (set == URDOS_MLDSA_44) ? 80u : (set == URDOS_MLDSA_65) ? 55u : 75u;
        unsigned k = (set == URDOS_MLDSA_44) ? 4u : (set == URDOS_MLDSA_65) ? 6u : 8u;
        counted c;
        unsigned reads;

        memset(seed, (int)(0x50u + s), sizeof(seed));
        CHECK(test_mldsa_keygen(set, seed, pk65, sk65));
        CHECK(test_mldsa_sign(set, sk65, ctx, sizeof(ctx), msg, sizeof(msg), sig65));
        CHECK_EQ_U(verify_buffers(set, pk65, sig65, ctx, sizeof(ctx), msg, sizeof(msg)), URDOS_PQ_OK);
        /* Another message, another context, no context, a context of 256 octets (Algorithm 3 line 1). */
        msg[0] ^= 1u;
        CHECK_EQ_U(verify_buffers(set, pk65, sig65, ctx, sizeof(ctx), msg, sizeof(msg)), URDOS_PQ_BAD);
        msg[0] ^= 1u;
        CHECK_EQ_U(verify_buffers(set, pk65, sig65, ctx, 7u, msg, sizeof(msg)), URDOS_PQ_BAD);
        CHECK_EQ_U(verify_buffers(set, pk65, sig65, NULL, 0u, msg, sizeof(msg)), URDOS_PQ_BAD);
        CHECK_EQ_U(verify_buffers(set, pk65, sig65, big_d, 256u, msg, sizeof(msg)), URDOS_PQ_BAD);
        /* A set that is none. */
        CHECK_EQ_U(verify_buffers(0u, pk65, sig65, ctx, sizeof(ctx), msg, sizeof(msg)), URDOS_PQ_BAD);
        /* c~ changed: the hash at line 13. */
        sig65[0] ^= 0x01u;
        CHECK_EQ_U(verify_buffers(set, pk65, sig65, ctx, sizeof(ctx), msg, sizeof(msg)), URDOS_PQ_BAD);
        sig65[0] ^= 0x01u;
        /* z out of its bound: the first coefficient packed as 0, which is gamma1 itself (line 13's norm). */
        {
            uint32_t lambda4 = (set == URDOS_MLDSA_44) ? 32u : (set == URDOS_MLDSA_65) ? 48u : 64u;
            uint8_t keep[3];

            memcpy(keep, &sig65[lambda4], 3u);
            sig65[lambda4] = 0u;
            sig65[lambda4 + 1u] = 0u;
            sig65[lambda4 + 2u] = (uint8_t)(sig65[lambda4 + 2u] & 0xF0u);
            if (set == URDOS_MLDSA_44) {
                sig65[lambda4 + 2u] = (uint8_t)(keep[2] & 0xFCu);
            }
            CHECK_EQ_U(verify_buffers(set, pk65, sig65, ctx, sizeof(ctx), msg, sizeof(msg)), URDOS_PQ_BAD);
            memcpy(&sig65[lambda4], keep, 3u);
        }
        CHECK_EQ_U(verify_buffers(set, pk65, sig65, ctx, sizeof(ctx), msg, sizeof(msg)), URDOS_PQ_OK);
        /* The hint malformed (Algorithm 21): a count past omega, counts that fall, a filler that is not zero. */
        {
            uint8_t keep = sig65[sig_len - k];

            sig65[sig_len - k] = (uint8_t)(omega + 1u);
            CHECK_EQ_U(verify_buffers(set, pk65, sig65, ctx, sizeof(ctx), msg, sizeof(msg)), URDOS_PQ_BAD);
            sig65[sig_len - k] = keep;
            keep = sig65[sig_len - 1u];
            sig65[sig_len - 1u] = 0u;
            if (keep != 0u) {
                CHECK_EQ_U(verify_buffers(set, pk65, sig65, ctx, sizeof(ctx), msg, sizeof(msg)), URDOS_PQ_BAD);
            }
            sig65[sig_len - 1u] = keep;
            if (keep < omega) {
                keep = sig65[sig_len - k - 1u];
                sig65[sig_len - k - 1u] = 1u;
                CHECK_EQ_U(verify_buffers(set, pk65, sig65, ctx, sizeof(ctx), msg, sizeof(msg)), URDOS_PQ_BAD);
                sig65[sig_len - k - 1u] = keep;
            }
        }
        /* Another public key (t1 changed): the hash at line 13. */
        pk65[pk_len - 1u] ^= 0x10u;
        CHECK_EQ_U(verify_buffers(set, pk65, sig65, ctx, sizeof(ctx), msg, sizeof(msg)), URDOS_PQ_BAD);
        pk65[pk_len - 1u] ^= 0x10u;
        CHECK_EQ_U(verify_buffers(set, pk65, sig65, ctx, sizeof(ctx), msg, sizeof(msg)), URDOS_PQ_OK);
        /* A medium that refuses at every read in turn: READ, never OK and never BAD. */
        for (reads = 0u; reads < 200u; reads++) {
            urdos_pq_buffer p = { pk65, pk_len };
            urdos_pq_verdict v;

            c.buffer.bytes = sig65;
            c.buffer.len = sig_len;
            c.limit = reads;
            v = urdos_mldsa_verify(set, urdos_pq_buffer_read, &p, 0u, counted_read, &c, 0u, ctx, sizeof(ctx), msg, sizeof(msg));
            if (v == URDOS_PQ_OK) {
                break;
            }
            CHECK_EQ_U(v, URDOS_PQ_READ);
        }
        CHECK(reads > 2u && reads < 200u);
    }
}

static void test_encaps(void)
{
    static const struct {
        uint8_t set;
        unsigned id;
        const char *const *ek, *const *m, *const *c, *const *k;
    } rows[] = {
#define X(set, id, ek, m, c, k) { (set), (id), ek, m, c, k },
        MLKEM_ENCAPS_VECTORS(X)
#undef X
    };
    static const struct {
        uint8_t set;
        unsigned id;
        bool passed;
        const char *const *ek;
    } keys[] = {
#define X(set, id, passed, ek) { (set), (id), (passed), ek },
        MLKEM_EK_CHECK_VECTORS(X)
#undef X
    };
    uint8_t m[32];
    uint8_t k[32];
    uint8_t got[32];
    size_t i;
    size_t before = urdos_crypto_arena_used();
    unsigned valid = 0u;

    CHECK_EQ_U(sizeof(rows) / sizeof(rows[0]), 75u);
    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        size_t ek_len = hexp(rows[i].ek, big_a, sizeof(big_a));
        size_t c_len = hexp(rows[i].c, big_b, sizeof(big_b));

        CHECK_EQ_U(hexp(rows[i].m, m, sizeof(m)), 32u);
        CHECK_EQ_U(hexp(rows[i].k, k, sizeof(k)), 32u);
        CHECK_EQ_U(c_len, urdos_mlkem_ct_len(rows[i].set));
        memset(big_c, 0xA5, c_len);
        CHECK_EQ_U(urdos_mlkem_encaps(rows[i].set, big_a, ek_len, m, got, big_c, c_len), URDOS_PQ_OK);
        CHECK(memcmp(got, k, 32u) == 0);
        CHECK(memcmp(big_c, big_b, c_len) == 0);
        /* One octet less of room, a key one octet short, another set: BAD, nothing written. */
        memset(got, 0, sizeof(got));
        CHECK_EQ_U(urdos_mlkem_encaps(rows[i].set, big_a, ek_len, m, got, big_c, c_len - 1u), URDOS_PQ_BAD);
        CHECK_EQ_U(urdos_mlkem_encaps(rows[i].set, big_a, ek_len - 1u, m, got, big_c, c_len), URDOS_PQ_BAD);
        CHECK_EQ_U(urdos_mlkem_encaps(0u, big_a, ek_len, m, got, big_c, c_len), URDOS_PQ_BAD);
        CHECK(got[0] == 0u && memcmp(got, &got[1], 31u) == 0);
    }
    CHECK_EQ_U(sizeof(keys) / sizeof(keys[0]), 30u);
    for (i = 0u; i < sizeof(keys) / sizeof(keys[0]); i++) {
        size_t ek_len = hexp(keys[i].ek, big_a, sizeof(big_a));

        CHECK(urdos_mlkem_ek_valid(keys[i].set, big_a, ek_len) == keys[i].passed);
        valid += keys[i].passed ? 1u : 0u;
        /* A key the modulus check refuses is refused by the encapsulation too, before anything is drawn. */
        if (!keys[i].passed) {
            CHECK_EQ_U(urdos_mlkem_encaps(keys[i].set, big_a, ek_len, m, got, big_c, sizeof(big_c)), URDOS_PQ_BAD);
        }
    }
    CHECK(valid > 0u && valid < 30u);
    CHECK_EQ_U(urdos_crypto_arena_used(), before);
}

void test_pq(void)
{
    test_shake();
    test_sizes();
    test_sigver();
    test_signer();
    test_round_trip();
    test_encaps();
}
