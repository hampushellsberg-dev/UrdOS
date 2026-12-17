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

/* UrdOS: SHA-1, SHA-256, SHA-384, SHA-512 and HMAC from the pinned crypto library (vendor/README.md). */
#include <string.h>

#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha1.h"
#include "mbedtls/sha256.h"
#include "mbedtls/sha512.h"

#include "urdos/crypto.h"

bool urdos_sha256(const uint8_t *in, size_t len, uint8_t out[URDOS_SHA256_LEN])
{
    uint8_t digest[URDOS_SHA256_LEN];
    bool ok = mbedtls_sha256(in, len, digest, 0) == 0;

    if (ok) {
        memcpy(out, digest, sizeof(digest));
    }
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return ok;
}

/* SHA-1 (SGP.22 v2.7 clause 2.4.11), SHA-384 and SHA-512 (FIPS 180-4 sections 6.1, 6.5 and 6.4). */
bool urdos_sha1(const uint8_t *in, size_t len, uint8_t out[URDOS_SHA1_LEN])
{
    uint8_t digest[URDOS_SHA1_LEN];
    bool ok = (in != NULL || len == 0u) && out != NULL && mbedtls_sha1(in, len, digest) == 0;

    if (ok) {
        memcpy(out, digest, sizeof(digest));
    }
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return ok;
}

static bool sha512_family(const uint8_t *in, size_t len, uint8_t *out, size_t out_len, int is384)
{
    uint8_t digest[URDOS_SHA512_LEN];
    bool ok = (in != NULL || len == 0u) && out != NULL && mbedtls_sha512(in, len, digest, is384) == 0;

    if (ok) {
        memcpy(out, digest, out_len);
    }
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return ok;
}

bool urdos_sha384(const uint8_t *in, size_t len, uint8_t out[URDOS_SHA384_LEN])
{
    return sha512_family(in, len, out, URDOS_SHA384_LEN, 1);
}

bool urdos_sha512(const uint8_t *in, size_t len, uint8_t out[URDOS_SHA512_LEN])
{
    return sha512_family(in, len, out, URDOS_SHA512_LEN, 0);
}

bool urdos_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *in, size_t len, uint8_t out[URDOS_SHA256_LEN])
{
    const mbedtls_md_info_t *sha256 = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    uint8_t mac[URDOS_SHA256_LEN];
    bool ok = sha256 != NULL && mbedtls_md_hmac(sha256, key, key_len, in, len, mac) == 0;

    if (ok) {
        memcpy(out, mac, sizeof(mac));
    }
    mbedtls_platform_zeroize(mac, sizeof(mac));
    return ok;
}

/* The octets read in pieces of one block of the hash (FIPS 180-4: 64 octets), on the stack. */
#define READ_PIECE 64u

bool urdos_sha256_read(bool (*read)(void *ctx, uint32_t at, uint8_t *out, uint16_t len), void *ctx, uint32_t len,
                       uint8_t out[URDOS_SHA256_LEN])
{
    mbedtls_sha256_context c;
    uint8_t piece[READ_PIECE];
    uint8_t digest[URDOS_SHA256_LEN];
    uint32_t at = 0u;
    bool ok;

    if (read == NULL || out == NULL) {
        return false;
    }
    mbedtls_sha256_init(&c);
    ok = mbedtls_sha256_starts(&c, 0) == 0;
    while (ok && at < len) {
        uint16_t n = (uint16_t)((len - at < READ_PIECE) ? len - at : READ_PIECE);

        ok = read(ctx, at, piece, n) && mbedtls_sha256_update(&c, piece, n) == 0;
        at += n;
    }
    ok = ok && mbedtls_sha256_finish(&c, digest) == 0;
    if (ok) {
        memcpy(out, digest, sizeof(digest));
    }
    mbedtls_sha256_free(&c);
    mbedtls_platform_zeroize(piece, sizeof(piece));
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return ok;
}

/* SHA-384 and SHA-512 of octets read in pieces (FIPS 180-4: 128-octet blocks, read here 64 at a time). */
static bool sha512_read(bool (*read)(void *ctx, uint32_t at, uint8_t *out, uint16_t len), void *ctx, uint32_t len, uint8_t *out,
                        size_t out_len, int is384)
{
    mbedtls_sha512_context c;
    uint8_t piece[READ_PIECE];
    uint8_t digest[URDOS_SHA512_LEN];
    uint32_t at = 0u;
    bool ok;

    mbedtls_sha512_init(&c);
    ok = mbedtls_sha512_starts(&c, is384) == 0;
    while (ok && at < len) {
        uint16_t n = (uint16_t)((len - at < READ_PIECE) ? len - at : READ_PIECE);

        ok = read(ctx, at, piece, n) && mbedtls_sha512_update(&c, piece, n) == 0;
        at += n;
    }
    ok = ok && mbedtls_sha512_finish(&c, digest) == 0;
    if (ok) {
        memcpy(out, digest, out_len);
    }
    mbedtls_sha512_free(&c);
    mbedtls_platform_zeroize(piece, sizeof(piece));
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return ok;
}

bool urdos_hash_read(size_t digest_len, bool (*read)(void *ctx, uint32_t at, uint8_t *out, uint16_t len), void *ctx, uint32_t len,
                     uint8_t *out)
{
    if (read == NULL || out == NULL) {
        return false;
    }
    switch (digest_len) {
    case URDOS_SHA256_LEN:
        return urdos_sha256_read(read, ctx, len, out);
    case URDOS_SHA384_LEN:
        return sha512_read(read, ctx, len, out, URDOS_SHA384_LEN, 1);
    case URDOS_SHA512_LEN:
        return sha512_read(read, ctx, len, out, URDOS_SHA512_LEN, 0);
    default:
        return false;
    }
}

bool urdos_x963_kdf_sha256(const uint8_t *z, size_t z_len, const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len)
{
    mbedtls_sha256_context c;
    uint8_t digest[URDOS_SHA256_LEN];
    uint8_t counter[4];
    uint32_t i;
    size_t at = 0u;
    bool ok = z != NULL && out != NULL && out_len != 0u && (info != NULL || info_len == 0u);

    for (i = 1u; ok && at < out_len; i++) {
        size_t n = (out_len - at < sizeof(digest)) ? out_len - at : sizeof(digest);

        counter[0] = (uint8_t)(i >> 24);
        counter[1] = (uint8_t)(i >> 16);
        counter[2] = (uint8_t)(i >> 8);
        counter[3] = (uint8_t)i;
        mbedtls_sha256_init(&c);
        ok = mbedtls_sha256_starts(&c, 0) == 0 && mbedtls_sha256_update(&c, z, z_len) == 0 &&
             mbedtls_sha256_update(&c, counter, sizeof(counter)) == 0 && (info_len == 0u || mbedtls_sha256_update(&c, info, info_len) == 0) &&
             mbedtls_sha256_finish(&c, digest) == 0;
        mbedtls_sha256_free(&c);
        if (ok) {
            memcpy(&out[at], digest, n);
            at += n;
        }
    }
    mbedtls_platform_zeroize(digest, sizeof(digest));
    if (!ok && out != NULL) {
        mbedtls_platform_zeroize(out, out_len);
    }
    return ok;
}
