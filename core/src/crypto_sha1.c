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

/* UrdOS: SHA-1, a hash kept open, HMAC over pieces and the PRF of RFC 4187 Appendix A (urdos/crypto_sha1.h). */
#include <string.h>

/* The PRF reads the compression's state words, which the library keeps private (as core/src/tls_client.c does). */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include "mbedtls/platform_util.h"
#include "mbedtls/sha1.h"
#include "mbedtls/sha256.h"

#include "urdos/crypto_sha1.h"

/* RFC 2104 clause 2: B = 64 for both hashes; ipad '36' and opad '5C' repeated B times. */
#define BLOCK 64u
#define IPAD 0x36u
#define OPAD 0x5Cu
/* The octets read at a time, one block of the hash on the stack (as urdos_sha256_read). */
#define READ_PIECE 64u

typedef union {
    mbedtls_sha1_context sha1;
    mbedtls_sha256_context sha256;
} any_context;

_Static_assert(sizeof(any_context) <= sizeof(((urdos_hash_stream *)0)->opaque), "urdos_hash_stream holds the library's context");

size_t urdos_hash_len(urdos_hash_kind kind)
{
    return (kind == URDOS_HASH_SHA1) ? URDOS_SHA1_LEN : (kind == URDOS_HASH_SHA256) ? 32u : 0u;
}

static bool start(any_context *c, urdos_hash_kind kind)
{
    if (kind == URDOS_HASH_SHA1) {
        mbedtls_sha1_init(&c->sha1);
        return mbedtls_sha1_starts(&c->sha1) == 0;
    }
    if (kind == URDOS_HASH_SHA256) {
        mbedtls_sha256_init(&c->sha256);
        return mbedtls_sha256_starts(&c->sha256, 0) == 0;
    }
    return false;
}

static bool add(any_context *c, urdos_hash_kind kind, const uint8_t *in, size_t len)
{
    return (kind == URDOS_HASH_SHA1) ? mbedtls_sha1_update(&c->sha1, in, len) == 0 : mbedtls_sha256_update(&c->sha256, in, len) == 0;
}

/* `len` zero octets. */
static bool add_zeros(any_context *c, urdos_hash_kind kind, size_t len)
{
    static const uint8_t zeros[16];
    bool ok = true;

    while (ok && len > 0u) {
        size_t n = (len < sizeof(zeros)) ? len : sizeof(zeros);

        ok = add(c, kind, zeros, n);
        len -= n;
    }
    return ok;
}

static bool finish(any_context *c, urdos_hash_kind kind, uint8_t out[URDOS_HASH_MAX])
{
    return (kind == URDOS_HASH_SHA1) ? mbedtls_sha1_finish(&c->sha1, out) == 0 : mbedtls_sha256_finish(&c->sha256, out) == 0;
}

bool urdos_sha1_read(bool (*read)(void *ctx, uint32_t at, uint8_t *out, uint16_t len), void *ctx, uint32_t len,
                     uint8_t out[URDOS_SHA1_LEN])
{
    any_context c;
    uint8_t piece[READ_PIECE];
    uint8_t digest[URDOS_HASH_MAX];
    uint32_t at = 0u;
    bool ok;

    if (read == NULL || out == NULL) {
        return false;
    }
    ok = start(&c, URDOS_HASH_SHA1);
    while (ok && at < len) {
        uint16_t n = (uint16_t)((len - at < READ_PIECE) ? len - at : READ_PIECE);

        ok = read(ctx, at, piece, n) && add(&c, URDOS_HASH_SHA1, piece, n);
        at += n;
    }
    ok = ok && finish(&c, URDOS_HASH_SHA1, digest);
    if (ok) {
        memcpy(out, digest, URDOS_SHA1_LEN);
    }
    mbedtls_platform_zeroize(&c, sizeof(c));
    mbedtls_platform_zeroize(piece, sizeof(piece));
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return ok;
}

bool urdos_hash_begin(urdos_hash_stream *stream, urdos_hash_kind kind)
{
    any_context c;
    bool ok = start(&c, kind);

    memset(stream, 0, sizeof(*stream));
    if (ok) {
        memcpy(stream->opaque, &c, sizeof(c));
    }
    return ok;
}

bool urdos_hash_add(urdos_hash_stream *stream, urdos_hash_kind kind, const uint8_t *in, size_t len)
{
    any_context c;
    bool ok;

    if (urdos_hash_len(kind) == 0u || (in == NULL && len != 0u)) {
        return false;
    }
    memcpy(&c, stream->opaque, sizeof(c));
    ok = add(&c, kind, in, len);
    memcpy(stream->opaque, &c, sizeof(c));
    return ok;
}

bool urdos_hash_peek(const urdos_hash_stream *stream, urdos_hash_kind kind, uint8_t out[URDOS_HASH_MAX])
{
    any_context c;
    bool ok;

    if (urdos_hash_len(kind) == 0u) {
        return false;
    }
    memcpy(&c, stream->opaque, sizeof(c));
    ok = finish(&c, kind, out);
    mbedtls_platform_zeroize(&c, sizeof(c));
    return ok;
}

bool urdos_hmac_parts(urdos_hash_kind kind, const uint8_t *key, size_t key_len, const urdos_hash_part *parts, size_t count,
                      uint8_t out[URDOS_HASH_MAX])
{
    any_context c;
    uint8_t k0[BLOCK];
    uint8_t pad[BLOCK];
    uint8_t inner[URDOS_HASH_MAX];
    size_t digest = urdos_hash_len(kind);
    bool ok = digest != 0u && (key != NULL || key_len == 0u);

    memset(k0, 0, sizeof(k0));
    /* "Applications that use keys longer than B bytes will first hash the key using H". */
    if (ok && key_len > BLOCK) {
        ok = start(&c, kind) && add(&c, kind, key, key_len) && finish(&c, kind, inner);
        memcpy(k0, inner, digest);
    } else if (ok && key_len != 0u) {
        memcpy(k0, key, key_len);
    }
    /* H(K XOR ipad, text) */
    for (size_t i = 0; i < BLOCK; i++) {
        pad[i] = (uint8_t)(k0[i] ^ IPAD);
    }
    ok = ok && start(&c, kind) && add(&c, kind, pad, BLOCK);
    for (size_t i = 0; ok && i < count; i++) {
        ok = (parts[i].data == NULL) ? add_zeros(&c, kind, parts[i].len) : add(&c, kind, parts[i].data, parts[i].len);
    }
    ok = ok && finish(&c, kind, inner);
    /* H(K XOR opad, H(K XOR ipad, text)) */
    for (size_t i = 0; i < BLOCK; i++) {
        pad[i] = (uint8_t)(k0[i] ^ OPAD);
    }
    ok = ok && start(&c, kind) && add(&c, kind, pad, BLOCK) && add(&c, kind, inner, digest) && finish(&c, kind, out);
    mbedtls_platform_zeroize(&c, sizeof(c));
    mbedtls_platform_zeroize(k0, sizeof(k0));
    mbedtls_platform_zeroize(pad, sizeof(pad));
    mbedtls_platform_zeroize(inner, sizeof(inner));
    return ok;
}

bool urdos_fips186_prf(const uint8_t xkey[URDOS_SHA1_LEN], uint8_t *out, size_t len)
{
    mbedtls_sha1_context c;
    uint8_t key[URDOS_SHA1_LEN];
    uint8_t block[BLOCK];
    uint8_t w[URDOS_SHA1_LEN];
    size_t done = 0u;
    bool ok = true;

    memcpy(key, xkey, sizeof(key));
    while (ok && done < len) {
        unsigned carry = 1u;
        size_t take;

        /* Step 3.2 a and b: XVAL = XKEY; w_i = G(t, XVAL), t the initial H0 to H4 of SHA-1 (step 2). */
        memset(block, 0, sizeof(block));
        memcpy(block, key, sizeof(key));
        mbedtls_sha1_init(&c);
        ok = mbedtls_sha1_starts(&c) == 0 && mbedtls_internal_sha1_process(&c, block) == 0;
        for (size_t i = 0; i < 5u; i++) {
            w[4u * i] = (uint8_t)(c.state[i] >> 24);
            w[4u * i + 1u] = (uint8_t)(c.state[i] >> 16);
            w[4u * i + 2u] = (uint8_t)(c.state[i] >> 8);
            w[4u * i + 3u] = (uint8_t)c.state[i];
        }
        mbedtls_sha1_free(&c);
        /* Step 3.2 c: XKEY = (1 + XKEY + w_i) mod 2^b. */
        for (size_t i = sizeof(key); i-- > 0u;) {
            unsigned sum = (unsigned)key[i] + w[i] + carry;

            key[i] = (uint8_t)sum;
            carry = sum >> 8;
        }
        /* Step 3.3: x_j = w_0 | w_1, the w one after the other. */
        take = (len - done < sizeof(w)) ? len - done : sizeof(w);
        if (ok) {
            memcpy(&out[done], w, take);
        }
        done += take;
    }
    mbedtls_platform_zeroize(&c, sizeof(c));
    mbedtls_platform_zeroize(key, sizeof(key));
    mbedtls_platform_zeroize(block, sizeof(block));
    mbedtls_platform_zeroize(w, sizeof(w));
    return ok;
}
