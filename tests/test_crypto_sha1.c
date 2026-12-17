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
 * UrdOS tests: core/src/crypto_sha1.c against tools/vectors/crypto_sha1.py (hashlib and hmac, and
 * the FIPS 186-2 PRF of RFC 4187 Appendix A on a SHA-1 compression held to hashlib): SHA-1 read
 * in pieces, the hash kept open, HMAC over pieces with zeros for an AT_MAC's value, the PRF. Each
 * function that takes a length is called with nothing, one octet and a reading that fails.
 */
#include <string.h>

#include "check.h"
#include "urdos/crypto_sha1.h"

void test_crypto_sha1(void);

#include "vectors/crypto_sha1.inc"

static uint8_t text[1024];

static void pattern(uint8_t *out, size_t n, uint8_t seed)
{
    for (size_t i = 0; i < n; i++) {
        out[i] = (uint8_t)(seed + 7u * i + (i >> 3));
    }
}

typedef struct {
    const uint8_t *data;
    uint32_t len;
    uint32_t fail_at; /* a reading at or past this octet fails; UINT32_MAX for none */
    unsigned reads;
} source;

static bool read_source(void *ctx, uint32_t at, uint8_t *out, uint16_t len)
{
    source *s = ctx;

    s->reads++;
    if (at + len > s->fail_at || at > s->len || len > s->len - at) {
        return false;
    }
    memcpy(out, &s->data[at], len);
    return true;
}

static void test_sha1_read(void)
{
    uint8_t digest[URDOS_SHA1_LEN];

    for (size_t i = 0; i < sizeof(SHA1_CASES) / sizeof(SHA1_CASES[0]); i++) {
        source s = { text, SHA1_CASES[i].len, UINT32_MAX, 0u };

        pattern(text, SHA1_CASES[i].len, SHA1_CASES[i].seed);
        CHECK(urdos_sha1_read(read_source, &s, SHA1_CASES[i].len, digest));
        CHECK(memcmp(digest, SHA1_CASES[i].digest, sizeof(digest)) == 0);
        /* A block of 64 at a time, never more. */
        CHECK_EQ_U(s.reads, (SHA1_CASES[i].len + 63u) / 64u);
    }
    /* A reading that fails, at the first block and at the last: false. No reader: false. */
    {
        source s = { text, 1000u, 0u, 0u };

        CHECK(!urdos_sha1_read(read_source, &s, 1000u, digest));
        s.fail_at = 999u;
        CHECK(!urdos_sha1_read(read_source, &s, 1000u, digest));
        CHECK(!urdos_sha1_read(NULL, &s, 1000u, digest));
        /* Claiming more than the source has: the reading past it fails. */
        s.fail_at = UINT32_MAX;
        CHECK(!urdos_sha1_read(read_source, &s, 1001u, digest));
    }
}

static void test_stream(void)
{
    static const size_t pieces[] = { 1u, 0u, 63u, 2u, 64u, 7u, 200u };
    uint8_t digest[URDOS_HASH_MAX];

    for (size_t i = 0; i < sizeof(STREAM_CASES) / sizeof(STREAM_CASES[0]); i++) {
        urdos_hash_kind kind = (urdos_hash_kind)STREAM_CASES[i].kind;
        urdos_hash_stream stream;
        size_t at = 0;
        size_t p = 0;

        pattern(text, STREAM_CASES[i].len, STREAM_CASES[i].seed);
        CHECK(urdos_hash_begin(&stream, kind));
        while (at < STREAM_CASES[i].len) {
            size_t n = pieces[p++ % (sizeof(pieces) / sizeof(pieces[0]))];

            if (n > STREAM_CASES[i].len - at) {
                n = STREAM_CASES[i].len - at;
            }
            CHECK(urdos_hash_add(&stream, kind, &text[at], n));
            at += n;
            /* A peek leaves the stream as it was. */
            CHECK(urdos_hash_peek(&stream, kind, digest));
        }
        CHECK(urdos_hash_peek(&stream, kind, digest));
        CHECK(memcmp(digest, STREAM_CASES[i].digest, urdos_hash_len(kind)) == 0);
    }
    /* No kind; nothing to add with a length. */
    {
        urdos_hash_stream stream;

        CHECK(!urdos_hash_begin(&stream, (urdos_hash_kind)0));
        CHECK(urdos_hash_begin(&stream, URDOS_HASH_SHA1));
        CHECK(!urdos_hash_add(&stream, (urdos_hash_kind)3, text, 1u));
        CHECK(!urdos_hash_add(&stream, URDOS_HASH_SHA1, NULL, 1u));
        CHECK(urdos_hash_add(&stream, URDOS_HASH_SHA1, NULL, 0u));
        CHECK(!urdos_hash_peek(&stream, (urdos_hash_kind)0, digest));
        CHECK_EQ_U(urdos_hash_len(URDOS_HASH_SHA1), 20u);
        CHECK_EQ_U(urdos_hash_len(URDOS_HASH_SHA256), 32u);
        CHECK_EQ_U(urdos_hash_len((urdos_hash_kind)0), 0u);
    }
}

static void test_hmac(void)
{
    static uint8_t key[160];
    uint8_t mac[URDOS_HASH_MAX];

    for (size_t i = 0; i < sizeof(HMAC_CASES) / sizeof(HMAC_CASES[0]); i++) {
        urdos_hash_kind kind = (urdos_hash_kind)HMAC_CASES[i].kind;
        uint16_t at = HMAC_CASES[i].at;
        uint16_t zeros = HMAC_CASES[i].zeros;
        uint16_t n = HMAC_CASES[i].len;
        urdos_hash_part parts[3];

        pattern(key, HMAC_CASES[i].key_len, HMAC_CASES[i].key_seed);
        pattern(text, n, HMAC_CASES[i].seed);
        /* The text in three pieces, the middle one the zeros given by length alone. */
        parts[0].data = text;
        parts[0].len = at;
        parts[1].data = NULL;
        parts[1].len = zeros;
        parts[2].data = &text[at + zeros];
        parts[2].len = (size_t)n - at - zeros;
        CHECK(urdos_hmac_parts(kind, key, HMAC_CASES[i].key_len, parts, 3u, mac));
        CHECK(memcmp(mac, HMAC_CASES[i].mac, urdos_hash_len(kind)) == 0);
        /* The same text whole, its zeros written out. */
        memset(&text[at], 0, zeros);
        parts[0].len = n;
        CHECK(urdos_hmac_parts(kind, key, HMAC_CASES[i].key_len, parts, 1u, mac));
        CHECK(memcmp(mac, HMAC_CASES[i].mac, urdos_hash_len(kind)) == 0);
    }
    /* No kind, a key of a length and no octets: refused. */
    CHECK(!urdos_hmac_parts((urdos_hash_kind)0, key, 16u, NULL, 0u, mac));
    CHECK(!urdos_hmac_parts(URDOS_HASH_SHA1, NULL, 16u, NULL, 0u, mac));
}

static void test_prf(void)
{
    uint8_t out[161];

    for (size_t i = 0; i < sizeof(PRF_CASES) / sizeof(PRF_CASES[0]); i++) {
        memset(out, 0xA5, sizeof(out));
        CHECK(urdos_fips186_prf(PRF_CASES[i].xkey, out, 160u));
        CHECK(memcmp(out, PRF_CASES[i].out, 160u) == 0);
        /* Nothing past what was asked is written. */
        CHECK_EQ_U(out[160], 0xA5u);
        /* Any length: one octet, 21 (a second w), 128 (a fast re-authentication's MSK and EMSK). */
        CHECK(urdos_fips186_prf(PRF_CASES[i].xkey, out, 1u) && out[0] == PRF_CASES[i].out[0]);
        CHECK(urdos_fips186_prf(PRF_CASES[i].xkey, out, 21u) && memcmp(out, PRF_CASES[i].out, 21u) == 0);
        CHECK(urdos_fips186_prf(PRF_CASES[i].xkey, out, 128u) && memcmp(out, PRF_CASES[i].out, 128u) == 0);
        CHECK(urdos_fips186_prf(PRF_CASES[i].xkey, out, 0u));
    }
}

void test_crypto_sha1(void)
{
    test_sha1_read();
    test_stream();
    test_hmac();
    test_prf();
}
