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
 * UrdOS: the hashes beside urdos/crypto.h that SHA-1 brings: a load file's SHA-1 (the hashValue of a
 * PE-Application, TCA eUICC Profile Package v3.4.1 clause 8.7.2), and what the EAP methods of
 * core/src/eap_aka.c need: HMAC over pieces (RFC 2104 clause 2) with SHA-1 or SHA-256, a hash kept open
 * across commands (AT_CHECKCODE, RFC 4187 clause 10.13), and the pseudo-random number generator of RFC 4187
 * Appendix A (FIPS 186-2 change notice 1, Algorithm 1, without "mod q"). Through the pinned crypto library
 * (core/src/crypto_sha1.c); its SHA-1 is a configuration line of core/crypto/urdos_mbedtls_config.h.
 */
#ifndef URDOS_CRYPTO_SHA1_H
#define URDOS_CRYPTO_SHA1_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The same text as the line in urdos/crypto.h, so that the two definitions are one. */
#define URDOS_SHA1_LEN 20u
#define URDOS_HASH_MAX 32u

/* SHA-1 of `len` octets read through `read` a block at a time, as urdos_sha256_read. False when a read or the library fails. */
bool urdos_sha1_read(bool (*read)(void *ctx, uint32_t at, uint8_t *out, uint16_t len), void *ctx, uint32_t len,
                     uint8_t out[URDOS_SHA1_LEN]);

typedef enum {
    URDOS_HASH_SHA1 = 1,
    URDOS_HASH_SHA256 = 2
} urdos_hash_kind;

/* The octets of a digest of the kind: 20 or 32; 0 for no kind. */
size_t urdos_hash_len(urdos_hash_kind kind);

/*
 * A hash left open between commands: the library's context in octets of the alignment of its words, nothing more.
 * Nothing secret goes into one (the AKA-Identity packets of an EAP conversation).
 */
typedef struct {
    uint64_t opaque[16];
} urdos_hash_stream;
bool urdos_hash_begin(urdos_hash_stream *stream, urdos_hash_kind kind);
bool urdos_hash_add(urdos_hash_stream *stream, urdos_hash_kind kind, const uint8_t *in, size_t len);
/* The digest of what was added so far, the stream left open as it was. */
bool urdos_hash_peek(const urdos_hash_stream *stream, urdos_hash_kind kind, uint8_t out[URDOS_HASH_MAX]);

/* One piece of the text of a MAC; `data` NULL stands for `len` zero octets (an AT_MAC's own value, RFC 4187 clause 10.15). */
typedef struct {
    const uint8_t *data;
    size_t len;
} urdos_hash_part;

/*
 * HMAC (RFC 2104 clause 2) of the pieces one after the other, with SHA-1 or SHA-256; a key longer than the block (64)
 * is hashed first. `out` gets the whole digest (20 or 32 octets). False for no kind or when the library fails.
 */
bool urdos_hmac_parts(urdos_hash_kind kind, const uint8_t *key, size_t key_len, const urdos_hash_part *parts, size_t count,
                      uint8_t out[URDOS_HASH_MAX]);

/*
 * RFC 4187 Appendix A with b = 160, XSEED_j = 0 and the seed-key XKEY: x_0 | x_1 | ..., each x_j = w_0 | w_1 of 40
 * octets, w_i = G(t, XKEY) with G the SHA-1 compression of FIPS 186-2 Appendix 3.3 (XVAL padded with zeros to 512
 * bits, no length), XKEY = (1 + XKEY + w_i) mod 2^160; the first `len` octets into `out`. False when the library fails.
 */
bool urdos_fips186_prf(const uint8_t xkey[URDOS_SHA1_LEN], uint8_t *out, size_t len);

#endif
