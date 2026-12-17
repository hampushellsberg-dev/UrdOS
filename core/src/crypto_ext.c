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
 * UrdOS: the crypto library's part for the applet runtime (urdos/crypto_ext.h), from the pinned crypto library
 * (vendor/README.md). The digests keep their state in the caller's octets: the library's context is loaded
 * from them before each call and written back after it, so nothing of the library stays between commands.
 */
#include <string.h>

#include "mbedtls/bignum.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/rsa.h"
#include "mbedtls/sha1.h"
#include "mbedtls/sha256.h"
#include "mbedtls/sha512.h"

#include "urdos/crypto_ext.h"

/* ---- digests ---- */

#define S_COUNT 1u
#define S_CHAIN 9u

size_t urdos_digest_size(uint8_t alg)
{
    switch (alg) {
    case URDOS_DIGEST_SHA1:
        return 20u;
    case URDOS_DIGEST_SHA256:
        return 32u;
    case URDOS_DIGEST_SHA384:
        return 48u;
    case URDOS_DIGEST_SHA512:
        return 64u;
    default:
        return 0u;
    }
}

size_t urdos_digest_block(uint8_t alg)
{
    switch (alg) {
    case URDOS_DIGEST_SHA1:
    case URDOS_DIGEST_SHA256:
        return 64u;
    case URDOS_DIGEST_SHA384:
    case URDOS_DIGEST_SHA512:
        return 128u;
    default:
        return 0u;
    }
}

/* FIPS 180-4 sections 6.1 to 6.5: SHA-1 five words of 32 bits, SHA-256 eight, SHA-384 and SHA-512 eight of 64. */
size_t urdos_digest_chain(uint8_t alg)
{
    switch (alg) {
    case URDOS_DIGEST_SHA1:
        return 20u;
    case URDOS_DIGEST_SHA256:
        return 32u;
    case URDOS_DIGEST_SHA384:
    case URDOS_DIGEST_SHA512:
        return 64u;
    default:
        return 0u;
    }
}

size_t urdos_digest_state_size(uint8_t alg)
{
    return urdos_digest_chain(alg) == 0u ? 0u : S_CHAIN + urdos_digest_chain(alg) + urdos_digest_block(alg);
}

static uint64_t get_be(const uint8_t *p, size_t n)
{
    uint64_t v = 0u;
    size_t i;

    for (i = 0u; i < n; i++) {
        v = (v << 8) | p[i];
    }
    return v;
}

static void put_be(uint8_t *p, size_t n, uint64_t v)
{
    while (n > 0u) {
        p[--n] = (uint8_t)v;
        v >>= 8;
    }
}

/* One context of the library, of whichever algorithm. */
typedef union {
    mbedtls_sha1_context sha1;
    mbedtls_sha256_context sha256;
    mbedtls_sha512_context sha512;
} digest_ctx;

static void ctx_load(uint8_t alg, digest_ctx *c, const uint8_t *state)
{
    uint64_t count = get_be(&state[S_COUNT], 8u);
    const uint8_t *chain = &state[S_CHAIN];
    const uint8_t *buffer = chain + urdos_digest_chain(alg);
    size_t i;

    memset(c, 0, sizeof(*c));
    if (alg == URDOS_DIGEST_SHA1) {
        c->sha1.MBEDTLS_PRIVATE(total)[0] = (uint32_t)count;
        c->sha1.MBEDTLS_PRIVATE(total)[1] = (uint32_t)(count >> 32);
        for (i = 0u; i < 5u; i++) {
            c->sha1.MBEDTLS_PRIVATE(state)[i] = (uint32_t)get_be(&chain[4u * i], 4u);
        }
        memcpy(c->sha1.MBEDTLS_PRIVATE(buffer), buffer, 64u);
    } else if (alg == URDOS_DIGEST_SHA256) {
        c->sha256.MBEDTLS_PRIVATE(total)[0] = (uint32_t)count;
        c->sha256.MBEDTLS_PRIVATE(total)[1] = (uint32_t)(count >> 32);
        for (i = 0u; i < 8u; i++) {
            c->sha256.MBEDTLS_PRIVATE(state)[i] = (uint32_t)get_be(&chain[4u * i], 4u);
        }
        memcpy(c->sha256.MBEDTLS_PRIVATE(buffer), buffer, 64u);
    } else {
        c->sha512.MBEDTLS_PRIVATE(total)[0] = count;
        c->sha512.MBEDTLS_PRIVATE(total)[1] = 0u;
        for (i = 0u; i < 8u; i++) {
            c->sha512.MBEDTLS_PRIVATE(state)[i] = get_be(&chain[8u * i], 8u);
        }
        memcpy(c->sha512.MBEDTLS_PRIVATE(buffer), buffer, 128u);
#if defined(MBEDTLS_SHA384_C)
        c->sha512.MBEDTLS_PRIVATE(is384) = alg == URDOS_DIGEST_SHA384;
#endif
    }
}

static void ctx_save(uint8_t alg, const digest_ctx *c, uint8_t *state)
{
    uint8_t *chain = &state[S_CHAIN];
    uint8_t *buffer = chain + urdos_digest_chain(alg);
    size_t i;

    state[0] = URDOS_DIGEST_STARTED;
    if (alg == URDOS_DIGEST_SHA1) {
        put_be(&state[S_COUNT], 8u, ((uint64_t)c->sha1.MBEDTLS_PRIVATE(total)[1] << 32) | c->sha1.MBEDTLS_PRIVATE(total)[0]);
        for (i = 0u; i < 5u; i++) {
            put_be(&chain[4u * i], 4u, c->sha1.MBEDTLS_PRIVATE(state)[i]);
        }
        memcpy(buffer, c->sha1.MBEDTLS_PRIVATE(buffer), 64u);
    } else if (alg == URDOS_DIGEST_SHA256) {
        put_be(&state[S_COUNT], 8u, ((uint64_t)c->sha256.MBEDTLS_PRIVATE(total)[1] << 32) | c->sha256.MBEDTLS_PRIVATE(total)[0]);
        for (i = 0u; i < 8u; i++) {
            put_be(&chain[4u * i], 4u, c->sha256.MBEDTLS_PRIVATE(state)[i]);
        }
        memcpy(buffer, c->sha256.MBEDTLS_PRIVATE(buffer), 64u);
    } else {
        put_be(&state[S_COUNT], 8u, c->sha512.MBEDTLS_PRIVATE(total)[0]);
        for (i = 0u; i < 8u; i++) {
            put_be(&chain[8u * i], 8u, c->sha512.MBEDTLS_PRIVATE(state)[i]);
        }
        memcpy(buffer, c->sha512.MBEDTLS_PRIVATE(buffer), 128u);
    }
}

static bool ctx_start(uint8_t alg, digest_ctx *c)
{
    memset(c, 0, sizeof(*c));
    switch (alg) {
    case URDOS_DIGEST_SHA1:
        return mbedtls_sha1_starts(&c->sha1) == 0;
    case URDOS_DIGEST_SHA256:
        return mbedtls_sha256_starts(&c->sha256, 0) == 0;
    case URDOS_DIGEST_SHA384:
        return mbedtls_sha512_starts(&c->sha512, 1) == 0;
    case URDOS_DIGEST_SHA512:
        return mbedtls_sha512_starts(&c->sha512, 0) == 0;
    default:
        return false;
    }
}

static bool ctx_update(uint8_t alg, digest_ctx *c, const uint8_t *in, size_t len)
{
    if (len == 0u) {
        return true;
    }
    if (alg == URDOS_DIGEST_SHA1) {
        return mbedtls_sha1_update(&c->sha1, in, len) == 0;
    }
    if (alg == URDOS_DIGEST_SHA256) {
        return mbedtls_sha256_update(&c->sha256, in, len) == 0;
    }
    return mbedtls_sha512_update(&c->sha512, in, len) == 0;
}

static bool ctx_finish(uint8_t alg, digest_ctx *c, uint8_t *out)
{
    uint8_t digest[64];
    bool ok;

    if (alg == URDOS_DIGEST_SHA1) {
        ok = mbedtls_sha1_finish(&c->sha1, digest) == 0;
    } else if (alg == URDOS_DIGEST_SHA256) {
        ok = mbedtls_sha256_finish(&c->sha256, digest) == 0;
    } else {
        ok = mbedtls_sha512_finish(&c->sha512, digest) == 0;
    }
    if (ok) {
        memcpy(out, digest, urdos_digest_size(alg));
    }
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return ok;
}

bool urdos_digest_start(uint8_t alg, uint8_t *state)
{
    digest_ctx c;

    if (state == NULL || !ctx_start(alg, &c)) {
        return false;
    }
    ctx_save(alg, &c, state);
    mbedtls_platform_zeroize(&c, sizeof(c));
    return true;
}

bool urdos_digest_update(uint8_t alg, uint8_t *state, const uint8_t *in, size_t len)
{
    digest_ctx c;
    bool ok;

    if (state == NULL || urdos_digest_size(alg) == 0u || (in == NULL && len != 0u)) {
        return false;
    }
    if (state[0] != URDOS_DIGEST_STARTED && !urdos_digest_start(alg, state)) {
        return false;
    }
    ctx_load(alg, &c, state);
    ok = ctx_update(alg, &c, in, len);
    if (ok) {
        ctx_save(alg, &c, state);
    }
    mbedtls_platform_zeroize(&c, sizeof(c));
    return ok;
}

bool urdos_digest_finish(uint8_t alg, uint8_t *state, uint8_t *out)
{
    digest_ctx c;
    bool ok;

    if (state == NULL || out == NULL || urdos_digest_size(alg) == 0u) {
        return false;
    }
    if (state[0] != URDOS_DIGEST_STARTED && !urdos_digest_start(alg, state)) {
        return false;
    }
    ctx_load(alg, &c, state);
    ok = ctx_finish(alg, &c, out);
    mbedtls_platform_zeroize(&c, sizeof(c));
    return ok && urdos_digest_start(alg, state);
}

bool urdos_digest_set(uint8_t alg, uint8_t *state, const uint8_t *chain, uint64_t octets)
{
    size_t block = urdos_digest_block(alg);

    if (state == NULL || chain == NULL || block == 0u || octets == 0u || octets % block != 0u) {
        return false;
    }
    memset(state, 0, urdos_digest_state_size(alg));
    state[0] = URDOS_DIGEST_STARTED;
    put_be(&state[S_COUNT], 8u, octets);
    memcpy(&state[S_CHAIN], chain, urdos_digest_chain(alg));
    return true;
}

/* ---- HMAC (RFC 2104 section 2) ---- */

/* K padded with zeros to the block (a key longer than the block hashed first), XORed with `pad`. */
static bool hmac_pad(uint8_t alg, const uint8_t *key, size_t key_len, uint8_t pad, uint8_t out[128])
{
    size_t block = urdos_digest_block(alg);
    size_t i;

    memset(out, 0, 128u);
    if (key_len > block) {
        uint8_t st[URDOS_DIGEST_STATE_MAX];
        bool ok = urdos_digest_start(alg, st) && urdos_digest_update(alg, st, key, key_len) && urdos_digest_finish(alg, st, out);

        mbedtls_platform_zeroize(st, sizeof(st));
        if (!ok) {
            return false;
        }
    } else if (key_len > 0u) {
        memcpy(out, key, key_len);
    }
    for (i = 0u; i < block; i++) {
        out[i] ^= pad;
    }
    return true;
}

bool urdos_hmac_start(uint8_t alg, uint8_t *state, const uint8_t *key, size_t key_len)
{
    uint8_t ipad[128];
    bool ok = urdos_digest_size(alg) != 0u && (key != NULL || key_len == 0u) && hmac_pad(alg, key, key_len, 0x36u, ipad) &&
              urdos_digest_start(alg, state) && urdos_digest_update(alg, state, ipad, urdos_digest_block(alg));

    mbedtls_platform_zeroize(ipad, sizeof(ipad));
    return ok;
}

bool urdos_hmac_finish(uint8_t alg, uint8_t *state, const uint8_t *key, size_t key_len, uint8_t *out)
{
    uint8_t opad[128];
    uint8_t inner[64];
    uint8_t st[URDOS_DIGEST_STATE_MAX];
    bool ok;

    if (state == NULL || out == NULL || urdos_digest_size(alg) == 0u) {
        return false;
    }
    if (state[0] != URDOS_DIGEST_STARTED && !urdos_hmac_start(alg, state, key, key_len)) {
        return false;
    }
    ok = urdos_digest_finish(alg, state, inner) && hmac_pad(alg, key, key_len, 0x5Cu, opad) && urdos_digest_start(alg, st) &&
         urdos_digest_update(alg, st, opad, urdos_digest_block(alg)) && urdos_digest_update(alg, st, inner, urdos_digest_size(alg)) &&
         urdos_digest_finish(alg, st, out) && urdos_hmac_start(alg, state, key, key_len);
    mbedtls_platform_zeroize(opad, sizeof(opad));
    mbedtls_platform_zeroize(inner, sizeof(inner));
    mbedtls_platform_zeroize(st, sizeof(st));
    return ok;
}

/* ---- elliptic curves ---- */

typedef struct {
    urdos_bytes_source *source;
    void *context;
} rng;

static int rng_bytes(void *context, unsigned char *out, size_t len)
{
    const rng *r = (const rng *)context;

    return (r->source != NULL && r->source(r->context, out, len)) ? 0 : MBEDTLS_ERR_ECP_RANDOM_FAILED;
}

static bool group_load(mbedtls_ecp_group *g, uint8_t curve)
{
    if (curve == URDOS_EC_SECP256R1) {
        return mbedtls_ecp_group_load(g, MBEDTLS_ECP_DP_SECP256R1) == 0;
    }
    if (curve == URDOS_EC_BRAINPOOLP256R1) {
        return mbedtls_ecp_group_load(g, MBEDTLS_ECP_DP_BP256R1) == 0;
    }
    return false;
}

bool urdos_ec_domain(uint8_t curve, uint8_t part, uint8_t *out, size_t *len)
{
    mbedtls_ecp_group g;
    mbedtls_mpi a;
    bool ok;

    if (out == NULL || len == NULL) {
        return false;
    }
    mbedtls_ecp_group_init(&g);
    mbedtls_mpi_init(&a);
    ok = group_load(&g, curve);
    if (ok) {
        switch (part) {
        case URDOS_EC_P:
            ok = mbedtls_mpi_write_binary(&g.P, out, URDOS_EC_FIELD) == 0;
            *len = URDOS_EC_FIELD;
            break;
        case URDOS_EC_A:
            /* The library keeps a = -3 of secp256r1 as an empty A (SEC 2 v2 section 2.4.2: a = p - 3). */
            if (g.A.MBEDTLS_PRIVATE(p) == NULL) {
                ok = mbedtls_mpi_sub_int(&a, &g.P, 3) == 0 && mbedtls_mpi_write_binary(&a, out, URDOS_EC_FIELD) == 0;
            } else {
                ok = mbedtls_mpi_write_binary(&g.A, out, URDOS_EC_FIELD) == 0;
            }
            *len = URDOS_EC_FIELD;
            break;
        case URDOS_EC_B:
            ok = mbedtls_mpi_write_binary(&g.B, out, URDOS_EC_FIELD) == 0;
            *len = URDOS_EC_FIELD;
            break;
        case URDOS_EC_G:
            ok = mbedtls_ecp_point_write_binary(&g, &g.G, MBEDTLS_ECP_PF_UNCOMPRESSED, len, out, URDOS_EC_POINT) == 0;
            break;
        case URDOS_EC_N:
            ok = mbedtls_mpi_write_binary(&g.N, out, URDOS_EC_FIELD) == 0;
            *len = URDOS_EC_FIELD;
            break;
        default:
            ok = false;
            break;
        }
    }
    mbedtls_mpi_free(&a);
    mbedtls_ecp_group_free(&g);
    return ok;
}

static urdos_key_check checked(int result)
{
    if (result == 0) {
        return URDOS_KEY_USABLE;
    }
    return (result == MBEDTLS_ERR_MPI_ALLOC_FAILED || result == MBEDTLS_ERR_ECP_ALLOC_FAILED) ? URDOS_KEY_NOT_CHECKED : URDOS_KEY_NOT_ONE;
}

urdos_key_check urdos_ec_public_check(uint8_t curve, const uint8_t *q, size_t len)
{
    mbedtls_ecp_group g;
    mbedtls_ecp_point p;
    int result = MBEDTLS_ERR_ECP_BAD_INPUT_DATA;

    if (q == NULL || (len != URDOS_EC_POINT && len != URDOS_EC_FIELD + 1u)) {
        return URDOS_KEY_NOT_ONE;
    }
    mbedtls_ecp_group_init(&g);
    mbedtls_ecp_point_init(&p);
    if (group_load(&g, curve)) {
        result = mbedtls_ecp_point_read_binary(&g, &p, q, len);
        if (result == 0) {
            result = mbedtls_ecp_check_pubkey(&g, &p);
        }
    }
    mbedtls_ecp_point_free(&p);
    mbedtls_ecp_group_free(&g);
    return checked(result);
}

urdos_key_check urdos_ec_private_check(uint8_t curve, const uint8_t d[URDOS_EC_FIELD])
{
    mbedtls_ecp_group g;
    mbedtls_mpi k;
    int result = MBEDTLS_ERR_ECP_BAD_INPUT_DATA;

    if (d == NULL) {
        return URDOS_KEY_NOT_ONE;
    }
    mbedtls_ecp_group_init(&g);
    mbedtls_mpi_init(&k);
    if (group_load(&g, curve)) {
        result = mbedtls_mpi_read_binary(&k, d, URDOS_EC_FIELD);
        if (result == 0) {
            result = mbedtls_ecp_check_privkey(&g, &k);
        }
    }
    mbedtls_mpi_free(&k);
    mbedtls_ecp_group_free(&g);
    return checked(result);
}

bool urdos_ec_multiply(uint8_t curve, const uint8_t d[URDOS_EC_FIELD], const uint8_t *q, size_t q_len, urdos_bytes_source *random,
                       void *random_context, uint8_t point[URDOS_EC_POINT])
{
    rng r = { random, random_context };
    mbedtls_ecp_group g;
    mbedtls_ecp_point in;
    mbedtls_ecp_point out;
    mbedtls_mpi k;
    size_t written = 0u;
    bool ok;

    if (d == NULL || point == NULL) {
        return false;
    }
    mbedtls_ecp_group_init(&g);
    mbedtls_ecp_point_init(&in);
    mbedtls_ecp_point_init(&out);
    mbedtls_mpi_init(&k);
    ok = group_load(&g, curve) && mbedtls_mpi_read_binary(&k, d, URDOS_EC_FIELD) == 0 && mbedtls_ecp_check_privkey(&g, &k) == 0;
    if (ok && q != NULL) {
        ok = mbedtls_ecp_point_read_binary(&g, &in, q, q_len) == 0 && mbedtls_ecp_check_pubkey(&g, &in) == 0;
    } else if (ok) {
        ok = mbedtls_ecp_copy(&in, &g.G) == 0;
    }
    ok = ok && mbedtls_ecp_mul(&g, &out, &k, &in, rng_bytes, &r) == 0 && mbedtls_ecp_is_zero(&out) == 0 &&
         mbedtls_ecp_point_write_binary(&g, &out, MBEDTLS_ECP_PF_UNCOMPRESSED, &written, point, URDOS_EC_POINT) == 0 &&
         written == URDOS_EC_POINT;
    mbedtls_mpi_free(&k);
    mbedtls_ecp_point_free(&out);
    mbedtls_ecp_point_free(&in);
    mbedtls_ecp_group_free(&g);
    return ok;
}

bool urdos_ec_map(uint8_t curve, const uint8_t s[URDOS_EC_FIELD], const uint8_t *h, size_t h_len, urdos_bytes_source *random,
                  void *random_context, uint8_t point[URDOS_EC_POINT])
{
    rng r = { random, random_context };
    mbedtls_ecp_group g;
    mbedtls_ecp_point sg;
    mbedtls_ecp_point hp;
    mbedtls_ecp_point out;
    mbedtls_mpi k;
    mbedtls_mpi one;
    size_t written = 0u;
    bool ok;

    if (s == NULL || h == NULL || point == NULL) {
        return false;
    }
    mbedtls_ecp_group_init(&g);
    mbedtls_ecp_point_init(&sg);
    mbedtls_ecp_point_init(&hp);
    mbedtls_ecp_point_init(&out);
    mbedtls_mpi_init(&k);
    mbedtls_mpi_init(&one);
    /* The sum is made by muladd with both factors 1: it is not constant-time, and neither point is secret by then. */
    ok = group_load(&g, curve) && mbedtls_mpi_read_binary(&k, s, URDOS_EC_FIELD) == 0 && mbedtls_ecp_check_privkey(&g, &k) == 0 &&
         mbedtls_ecp_point_read_binary(&g, &hp, h, h_len) == 0 && mbedtls_ecp_check_pubkey(&g, &hp) == 0 &&
         mbedtls_ecp_mul(&g, &sg, &k, &g.G, rng_bytes, &r) == 0 && mbedtls_mpi_lset(&one, 1) == 0 &&
         mbedtls_ecp_muladd(&g, &out, &one, &sg, &one, &hp) == 0 && mbedtls_ecp_is_zero(&out) == 0 &&
         mbedtls_ecp_point_write_binary(&g, &out, MBEDTLS_ECP_PF_UNCOMPRESSED, &written, point, URDOS_EC_POINT) == 0 &&
         written == URDOS_EC_POINT;
    mbedtls_mpi_free(&one);
    mbedtls_mpi_free(&k);
    mbedtls_ecp_point_free(&out);
    mbedtls_ecp_point_free(&hp);
    mbedtls_ecp_point_free(&sg);
    mbedtls_ecp_group_free(&g);
    return ok;
}

bool urdos_ec_public_of(uint8_t curve, const uint8_t d[URDOS_EC_FIELD], urdos_bytes_source *random, void *random_context,
                        uint8_t q[URDOS_EC_POINT])
{
    return urdos_ec_multiply(curve, d, NULL, 0u, random, random_context, q);
}

bool urdos_ec_generate(uint8_t curve, urdos_bytes_source *random, void *random_context, uint8_t d[URDOS_EC_FIELD], uint8_t q[URDOS_EC_POINT])
{
    rng r = { random, random_context };
    mbedtls_ecp_group g;
    mbedtls_mpi k;
    uint8_t secret[URDOS_EC_FIELD];
    bool ok;

    if (d == NULL || q == NULL) {
        return false;
    }
    mbedtls_ecp_group_init(&g);
    mbedtls_mpi_init(&k);
    ok = group_load(&g, curve) && mbedtls_ecp_gen_privkey(&g, &k, rng_bytes, &r) == 0 &&
         mbedtls_mpi_write_binary(&k, secret, sizeof(secret)) == 0 && urdos_ec_public_of(curve, secret, random, random_context, q);
    if (ok) {
        memcpy(d, secret, sizeof(secret));
    }
    mbedtls_platform_zeroize(secret, sizeof(secret));
    mbedtls_mpi_free(&k);
    mbedtls_ecp_group_free(&g);
    return ok;
}

bool urdos_ec_sign(uint8_t curve, const uint8_t d[URDOS_EC_FIELD], const uint8_t *hash, size_t hash_len, urdos_bytes_source *random,
                   void *random_context, uint8_t *signature, size_t *signature_len)
{
    rng r = { random, random_context };
    mbedtls_ecdsa_context key;
    mbedtls_ecp_group_id id = curve == URDOS_EC_SECP256R1 ? MBEDTLS_ECP_DP_SECP256R1 : MBEDTLS_ECP_DP_BP256R1;
    bool ok;

    if (d == NULL || hash == NULL || signature == NULL || signature_len == NULL ||
        (curve != URDOS_EC_SECP256R1 && curve != URDOS_EC_BRAINPOOLP256R1)) {
        return false;
    }
    mbedtls_ecdsa_init(&key);
    ok = mbedtls_ecp_read_key(id, &key, d, URDOS_EC_FIELD) == 0 &&
         /* The hash's octets as SEC 1 v2 section 4.1.3 step 5 takes them; a longer one is cut to the order's bits. */
         mbedtls_ecdsa_write_signature(&key, MBEDTLS_MD_NONE, hash, hash_len, signature, URDOS_EC_SIGNATURE_MAX, signature_len, rng_bytes,
                                       &r) == 0;
    mbedtls_ecdsa_free(&key);
    return ok;
}

bool urdos_ec_verify(uint8_t curve, const uint8_t *q, size_t q_len, const uint8_t *hash, size_t hash_len, const uint8_t *signature,
                     size_t signature_len)
{
    mbedtls_ecdsa_context key;
    bool ok;

    if (q == NULL || hash == NULL || signature == NULL) {
        return false;
    }
    mbedtls_ecdsa_init(&key);
    ok = group_load(&key.MBEDTLS_PRIVATE(grp), curve) && mbedtls_ecp_point_read_binary(&key.MBEDTLS_PRIVATE(grp), &key.MBEDTLS_PRIVATE(Q), q,
                                                                                   q_len) == 0 &&
         mbedtls_ecp_check_pubkey(&key.MBEDTLS_PRIVATE(grp), &key.MBEDTLS_PRIVATE(Q)) == 0 &&
         mbedtls_ecdsa_read_signature(&key, hash, hash_len, signature, signature_len) == 0;
    mbedtls_ecdsa_free(&key);
    return ok;
}

/* ---- RSA with a public key ---- */

static bool rsa_public(mbedtls_rsa_context *rsa, const uint8_t *n, size_t n_len, const uint8_t *e, size_t e_len)
{
    return n != NULL && e != NULL && n_len >= 64u && n_len <= 256u && e_len > 0u && e_len <= n_len &&
           mbedtls_rsa_import_raw(rsa, n, n_len, NULL, 0u, NULL, 0u, NULL, 0u, e, e_len) == 0 && mbedtls_rsa_complete(rsa) == 0 &&
           mbedtls_rsa_check_pubkey(rsa) == 0;
}

bool urdos_rsa_public_raw(const uint8_t *n, size_t n_len, const uint8_t *e, size_t e_len, const uint8_t *in, uint8_t *out)
{
    mbedtls_rsa_context rsa;
    bool ok;

    if (in == NULL || out == NULL) {
        return false;
    }
    mbedtls_rsa_init(&rsa);
    ok = rsa_public(&rsa, n, n_len, e, e_len) && mbedtls_rsa_public(&rsa, in, out) == 0;
    mbedtls_rsa_free(&rsa);
    return ok;
}

/*
 * The encodings of PKCS #1 v2.2 (RFC 8017) are written here over RSAEP / RSAVP1 and the digests above, not taken
 * from the library: its PKCS #1 code reaches a hash through md.c, which the main crypto library builds without
 * SHA-1 (meson.build: SHA-1 is in the RSA library only), so RSASSA-PKCS1-v1_5, RSASSA-PSS and RSAES-OAEP with
 * SHA-1 (the runtime's signatures and encryption with SHA-1) failed there (tests/test_crypto_ext.c).
 */
#define RSA_MAX 256u

static bool hash_of(uint8_t alg, const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len, const uint8_t *c, size_t c_len, uint8_t *out)
{
    uint8_t st[URDOS_DIGEST_STATE_MAX];
    bool ok = urdos_digest_start(alg, st) && urdos_digest_update(alg, st, a, a_len) && urdos_digest_update(alg, st, b, b_len) &&
              urdos_digest_update(alg, st, c, c_len) && urdos_digest_finish(alg, st, out);

    mbedtls_platform_zeroize(st, sizeof(st));
    return ok;
}

/* MGF1 (RFC 8017 appendix B.2.1): `mask` of `len` octets XORed into `out`. */
static bool mgf1_xor(uint8_t alg, const uint8_t *seed, size_t seed_len, uint8_t *out, size_t len)
{
    uint8_t t[64];
    uint8_t counter[4] = { 0u, 0u, 0u, 0u };
    size_t h = urdos_digest_size(alg);
    size_t done = 0u;
    uint32_t c = 0u;

    while (done < len) {
        size_t i;

        counter[0] = (uint8_t)(c >> 24);
        counter[1] = (uint8_t)(c >> 16);
        counter[2] = (uint8_t)(c >> 8);
        counter[3] = (uint8_t)c;
        if (!hash_of(alg, seed, seed_len, counter, 4u, NULL, 0u, t)) {
            return false;
        }
        for (i = 0u; i < h && done < len; i++, done++) {
            out[done] ^= t[i];
        }
        c++;
    }
    mbedtls_platform_zeroize(t, sizeof(t));
    return true;
}

/* The bits of the modulus (RFC 8017 section 2: modBits). */
static size_t mod_bits(const uint8_t *n, size_t n_len)
{
    size_t bits = 8u * n_len;
    uint8_t top = n[0];
    uint8_t mask = 0x80u;

    while (mask != 0u && (top & mask) == 0u) {
        bits--;
        mask = (uint8_t)(mask >> 1);
    }
    return bits;
}

/* RFC 8017 section 9.2, Note 1: the DER of DigestInfo before H. */
static const uint8_t *digest_info(uint8_t alg, size_t *len)
{
    static const uint8_t sha1[15] = { 0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00, 0x04, 0x14 };
    static const uint8_t sha2[3][19] = {
        { 0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 },
        { 0x30, 0x41, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30 },
        { 0x30, 0x51, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40 },
    };

    *len = alg == URDOS_DIGEST_SHA1 ? sizeof(sha1) : sizeof(sha2[0]);
    switch (alg) {
    case URDOS_DIGEST_SHA1:
        return sha1;
    case URDOS_DIGEST_SHA256:
        return sha2[0];
    case URDOS_DIGEST_SHA384:
        return sha2[1];
    case URDOS_DIGEST_SHA512:
        return sha2[2];
    default:
        return NULL;
    }
}

bool urdos_rsa_encrypt(const uint8_t *n, size_t n_len, const uint8_t *e, size_t e_len, uint8_t oaep_digest, urdos_bytes_source *random,
                       void *random_context, const uint8_t *in, size_t in_len, uint8_t *out)
{
    uint8_t em[RSA_MAX];
    size_t k = n_len;
    bool ok;

    if (out == NULL || (in == NULL && in_len != 0u) || n == NULL || k < 64u || k > RSA_MAX || random == NULL) {
        return false;
    }
    memset(em, 0, sizeof(em));
    if (oaep_digest != 0u) {
        /* RFC 8017 section 7.1.1 step 2, EME-OAEP with an empty label: EM = 00 || maskedSeed || maskedDB. */
        size_t h = urdos_digest_size(oaep_digest);
        uint8_t *seed = &em[1];
        uint8_t *db = &em[1u + h];

        if (h == 0u || in_len + 2u * h + 2u > k) {
            return false;
        }
        ok = hash_of(oaep_digest, NULL, 0u, NULL, 0u, NULL, 0u, db) && random(random_context, seed, h);
        db[k - h - 1u - in_len - 1u] = 0x01u;
        if (in_len != 0u) {
            memcpy(&db[k - h - 1u - in_len], in, in_len);
        }
        ok = ok && mgf1_xor(oaep_digest, seed, h, db, k - h - 1u) && mgf1_xor(oaep_digest, db, k - h - 1u, seed, h);
    } else {
        /* Section 7.2.1 step 2, EME-PKCS1-v1_5: EM = 00 || 02 || PS (non-zero) || 00 || M. */
        size_t ps = k - 3u - in_len;
        size_t i;

        if (in_len + 11u > k) {
            return false;
        }
        em[1] = 0x02u;
        ok = random(random_context, &em[2], ps);
        for (i = 0u; ok && i < ps; i++) {
            unsigned tries = 0u;

            while (ok && em[2u + i] == 0u && tries++ < 64u) {
                ok = random(random_context, &em[2u + i], 1u);
            }
            ok = ok && em[2u + i] != 0u;
        }
        if (in_len != 0u) {
            memcpy(&em[k - in_len], in, in_len);
        }
    }
    ok = ok && urdos_rsa_public_raw(n, n_len, e, e_len, em, out);
    mbedtls_platform_zeroize(em, sizeof(em));
    return ok;
}

bool urdos_rsa_check(const uint8_t *n, size_t n_len, const uint8_t *e, size_t e_len, uint8_t digest, bool pss, int salt, const uint8_t *hash,
                     size_t hash_len, const uint8_t *signature, size_t signature_len)
{
    uint8_t m[RSA_MAX];
    size_t h = urdos_digest_size(digest);
    size_t k = n_len;
    bool ok;

    if (hash == NULL || signature == NULL || n == NULL || h == 0u || hash_len != h || signature_len != k || k < 64u || k > RSA_MAX ||
        !urdos_rsa_public_raw(n, n_len, e, e_len, signature, m)) {
        return false;
    }
    if (!pss) {
        /* Section 8.2.2 step 3 and 9.2: EM' = 00 || 01 || FF.. (at least 8) || 00 || DigestInfo || H, compared whole. */
        uint8_t want[RSA_MAX];
        size_t t_len = 0u;
        const uint8_t *info = digest_info(digest, &t_len);

        if (info == NULL || k < t_len + h + 11u) {
            return false;
        }
        memset(want, 0xFF, k);
        want[0] = 0x00u;
        want[1] = 0x01u;
        want[k - t_len - h - 1u] = 0x00u;
        memcpy(&want[k - t_len - h], info, t_len);
        memcpy(&want[k - h], hash, h);
        ok = urdos_same_octets(want, m, k);
    } else {
        /* Section 8.1.2 step 2 (c) and 9.1.2: EMSA-PSS-VERIFY with emBits = modBits - 1 and MGF1 of the same hash. */
        size_t em_bits = mod_bits(n, n_len) - 1u;
        size_t em_len = (em_bits + 7u) / 8u;
        uint8_t *em = &m[k - em_len];
        size_t db_len = em_len - h - 1u;
        uint8_t top = (uint8_t)(0xFFu >> (8u * em_len - em_bits));
        uint8_t again[64];
        static const uint8_t zeros[8] = { 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u };
        size_t i = 0u;
        size_t s_len;

        ok = (em_len == k || m[0] == 0u) && em_len >= h + 2u && em[em_len - 1u] == 0xBCu && (em[0] & (uint8_t)~top) == 0u &&
             mgf1_xor(digest, &em[db_len], h, em, db_len);
        if (ok) {
            em[0] &= top;
            while (i < db_len && em[i] == 0u) {
                i++;
            }
            ok = i < db_len && em[i] == 0x01u;
            s_len = db_len - i - 1u;
            ok = ok && (salt < 0 || s_len == (size_t)salt) &&
                 hash_of(digest, zeros, sizeof(zeros), hash, h, &em[db_len - s_len], s_len, again) && urdos_same_octets(again, &em[db_len], h);
        }
    }
    mbedtls_platform_zeroize(m, sizeof(m));
    return ok;
}

/* ---- GCM ---- */

/* NIST SP 800-38D section 6.3, Algorithm 1: Z, V and R = 11100001 || 0^120, bit 0 the high bit of the first octet. */
void urdos_gcm_multiply(uint8_t x[URDOS_AES_BLOCK], const uint8_t h[URDOS_AES_BLOCK])
{
    uint8_t z[URDOS_AES_BLOCK];
    uint8_t v[URDOS_AES_BLOCK];
    unsigned i;
    unsigned j;

    memset(z, 0, sizeof(z));
    memcpy(v, h, sizeof(v));
    for (i = 0u; i < 128u; i++) {
        uint8_t lsb;

        if (((unsigned)x[i / 8u] >> (7u - i % 8u)) & 1u) {
            for (j = 0u; j < URDOS_AES_BLOCK; j++) {
                z[j] ^= v[j];
            }
        }
        lsb = (uint8_t)(v[URDOS_AES_BLOCK - 1u] & 1u);
        for (j = URDOS_AES_BLOCK - 1u; j > 0u; j--) {
            v[j] = (uint8_t)((v[j] >> 1) | (v[j - 1u] << 7));
        }
        v[0] >>= 1;
        if (lsb) {
            v[0] ^= 0xE1u;
        }
    }
    memcpy(x, z, sizeof(z));
    mbedtls_platform_zeroize(z, sizeof(z));
    mbedtls_platform_zeroize(v, sizeof(v));
}
