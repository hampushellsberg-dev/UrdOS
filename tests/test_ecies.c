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
 * UrdOS tests: ECIES for the concealed subscription identifier. The four ECIES test sets of 3GPP
 * TS 33.501 v19.7 Annex C.4 (clauses C.4.3.1, C.4.3.2, C.4.4.1, C.4.4.2) step by step with their
 * intermediate values, and vectors of a second implementation on another library
 * (tests/ecies_reference.py, which is held to the same four sets on both sides) for plaintexts
 * of other lengths and for a counter that wraps.
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/ecies.h"
#include "urdos/suci.h"
#include "urdos/random.h"

/* Bytes for the library's blinding: a generator of the card's kind with a fixed seed, or a source that fails. */
static urdos_random blind_generator;
static unsigned blind_calls;

static bool blind(void *context, uint8_t *into, size_t len)
{
    (void)context;
    blind_calls++;
    return urdos_random_bytes(&blind_generator, into, len);
}

static bool no_bytes(void *context, uint8_t *into, size_t len)
{
    (void)context;
    (void)into;
    (void)len;
    return false;
}

/* A source that fills the buffer and then says it failed: what it wrote is not to be used. */
static bool spoiled_bytes(void *context, uint8_t *into, size_t len)
{
    (void)context;
    memset(into, 0x5A, len);
    return false;
}

typedef struct {
    unsigned profile;
    const char *hn_private, *hn_public, *hn_public_other, *eph_private, *eph_public, *shared, *enc_key, *icb, *plain, *cipher, *mac_key, *tag;
} annex_set;

/* ---- Annex C.4: 4 of 4 ECIES test sets, every value the annex prints ---- */
static void test_annex(void)
{
    static const annex_set sets[] = {
#include "data/ecies_ts33501.inc"
    };
    size_t i;
    unsigned form;
    unsigned with_icb = 0;

    CHECK_EQ_U(sizeof(sets) / sizeof(sets[0]), 4);
    for (i = 0; i < sizeof(sets) / sizeof(sets[0]); i++) {
        const annex_set *s = &sets[i];
        uint8_t hn_public[65], eph_private[32], expected[URDOS_ECIES_OUTPUT_MAX], plain[URDOS_ECIES_PLAIN_MAX];
        uint8_t eph_public[URDOS_ECIES_PUBLIC_MAX], shared[32], keys[64], cipher[URDOS_ECIES_PLAIN_MAX], tag[8];
        uint8_t output[URDOS_ECIES_OUTPUT_MAX];
        size_t public_len = 0;
        size_t plain_len = hex_bytes(s->plain, plain, sizeof(plain));
        size_t output_len = 0;
        size_t hn_len;

        CHECK_EQ_U(hex_bytes(s->eph_private, eph_private, 32), 32);
        /* The home network's key as the annex gives it, and for profile B in its other form too: the same result. */
        for (form = 0; form < ((s->profile == URDOS_ECIES_PROFILE_B) ? 2u : 1u); form++) {
            hn_len = hex_bytes(form == 0u ? s->hn_public : s->hn_public_other, hn_public, sizeof(hn_public));
            CHECK(urdos_ecies_key_valid((uint8_t)s->profile, hn_public, hn_len));
            /* Steps 1 and 2: the ephemeral public key and the shared key. */
            CHECK(urdos_ecies_agree((uint8_t)s->profile, hn_public, hn_len, eph_private, blind, NULL, eph_public, &public_len, shared));
            CHECK_EQ_U(hex_bytes(s->eph_public, expected, sizeof(expected)), public_len);
            CHECK(memcmp(eph_public, expected, public_len) == 0);
            CHECK_EQ_U(hex_bytes(s->shared, expected, sizeof(expected)), 32);
            CHECK(memcmp(shared, expected, 32) == 0);
            /* Step 3: the encryption key, the ICB where the annex prints it, the MAC key. */
            CHECK(urdos_ecies_keys(shared, eph_public, public_len, keys));
            CHECK_EQ_U(hex_bytes(s->enc_key, expected, sizeof(expected)), 16);
            CHECK(memcmp(keys, expected, 16) == 0);
            if (s->icb[0] != '\0') {
                CHECK_EQ_U(hex_bytes(s->icb, expected, sizeof(expected)), 16);
                CHECK(memcmp(&keys[16], expected, 16) == 0);
                with_icb += (form == 0u) ? 1u : 0u;
            }
            CHECK_EQ_U(hex_bytes(s->mac_key, expected, sizeof(expected)), 32);
            CHECK(memcmp(&keys[32], expected, 32) == 0);
            /* Steps 4 and 5: the ciphertext and the MAC tag. */
            CHECK(urdos_ecies_seal(keys, plain, plain_len, cipher, tag));
            CHECK_EQ_U(hex_bytes(s->cipher, expected, sizeof(expected)), plain_len);
            CHECK(memcmp(cipher, expected, plain_len) == 0);
            CHECK_EQ_U(hex_bytes(s->tag, expected, sizeof(expected)), 8);
            CHECK(memcmp(tag, expected, 8) == 0);
            /* The whole: ephemeral public key, ciphertext, tag. */
            CHECK(urdos_ecies_conceal((uint8_t)s->profile, hn_public, hn_len, eph_private, blind, NULL, plain, plain_len, output, sizeof(output),
                                      &output_len));
            CHECK_EQ_U(output_len, public_len + plain_len + 8u);
            CHECK(memcmp(output, eph_public, public_len) == 0 && memcmp(&output[public_len], cipher, plain_len) == 0 &&
                  memcmp(&output[public_len + plain_len], tag, 8) == 0);
        }
    }
    CHECK_EQ_U(with_icb, 2);           /* the two sets for an IMSI print their ICB */
}

/*
 * The scheme output of the two sets for a network specific identifier, as TS 33.501 v19.7 Annex
 * C.4.3.2 and C.4.4.2 print it, made by the card's ECIES and its NAI text (TS 23.003 v19.7
 * clause 28.7.3, with "type1.rid678.schid<..>.hnkey27." before it and the SUPI's realm after).
 */
static void test_annex_nai(void)
{
    static const struct {
        uint8_t profile;
        const char *hn_public;
        const char *eph_private;
        const char *nai;
    } sets[] = {
        { URDOS_ECIES_PROFILE_A, "5A8D38864820197C3394B92613B20B91633CBD897119273BF8e4A6f4EEC0A650",
          "BE9EFF3E9F22A4B42A3D236E7A6C500B3F2E7E0C7449988BA800D664BF4FCD97",
          "type1.rid678.schid1.hnkey27.ecckey977D8B2FDAA7B64AA700D04227D5B440630EA4EC50F9082273A26BB678C92222"
          ".cip8E358A1582ADB15322C10E515141D2039A.mac12E1D7783A97F1AC@3gpp.com" },
        { URDOS_ECIES_PROFILE_B, "0272DA71976234CE833A6907425867B82E074D44EF907DFB4B3E21C1C2256EBCD1",
          "90A5898BD29FFA3F261E00E980067C70A2B1B992A21F5B4FEF6D4DF69FE804AD",
          "type1.rid678.schid2.hnkey27.ecckey03759BB22C563D9F4A6B3C1419E543FC2F39D6823F02A9D71162B39399218B244B"
          ".cipBE22D8B9F856A52ED381CD7EAF4CF2D525.mac3CDDC61A0A7882EB@3gpp.com" },
    };
    static const char username[] = "verylongusername1";
    size_t i;

    for (i = 0; i < sizeof(sets) / sizeof(sets[0]); i++) {
        uint8_t hn_public[65], eph_private[32], output[URDOS_ECIES_OUTPUT_MAX], text[URDOS_SUCI_NAI_MAX];
        size_t hn_len = hex_bytes(sets[i].hn_public, hn_public, sizeof(hn_public));
        size_t output_len = 0;
        size_t plain_len = sizeof(username) - 1u;
        urdos_suci_nai_parts parts;
        size_t n;

        CHECK_EQ_U(hex_bytes(sets[i].eph_private, eph_private, sizeof(eph_private)), 32);
        CHECK(urdos_ecies_conceal(sets[i].profile, hn_public, hn_len, eph_private, blind, NULL, (const uint8_t *)username, plain_len, output,
                                  sizeof(output), &output_len));
        memset(&parts, 0, sizeof(parts));
        /* A network specific identifier: a Global Line or Cable Identifier takes the null scheme (TS 23.003 v19.7 clause 2.2B). */
        parts.type = 1u;
        parts.routing = "678";
        parts.scheme = sets[i].profile;
        parts.key_id = 27u;
        parts.eph_public = output;
        parts.eph_public_len = output_len - plain_len - URDOS_ECIES_TAG_LEN;
        parts.cipher = &output[parts.eph_public_len];
        parts.cipher_len = plain_len;
        parts.mac = &output[parts.eph_public_len + plain_len];
        parts.mac_len = URDOS_ECIES_TAG_LEN;
        parts.realm = (const uint8_t *)"3gpp.com";
        parts.realm_len = 8u;
        n = urdos_suci_nai(&parts, text, sizeof(text));
        CHECK(n == strlen(sets[i].nai) && memcmp(text, sets[i].nai, n) == 0);
    }
}

/* ---- what the annex's sets do not reach: other lengths, and the counter's wrap ---- */
static void test_reference(void)
{
    static const struct {
        unsigned profile;
        const char *hn_private, *hn_public, *eph_private, *plain, *output;
    } whole[] = {
#define WHOLE(...) { __VA_ARGS__ },
#define SEAL(...)
#include "data/ecies_custom.inc"
#undef WHOLE
#undef SEAL
    };
    static const struct {
        const char *keys, *plain, *cipher, *tag;
    } sealed[] = {
#define WHOLE(...)
#define SEAL(...) { __VA_ARGS__ },
#include "data/ecies_custom.inc"
#undef WHOLE
#undef SEAL
    };
    uint8_t hn_public[65], eph_private[32], plain[URDOS_ECIES_PLAIN_MAX], expected[URDOS_ECIES_OUTPUT_MAX], output[URDOS_ECIES_OUTPUT_MAX + 1u];
    uint8_t keys[64], cipher[URDOS_ECIES_PLAIN_MAX], tag[8];
    unsigned lengths = 0;
    size_t i;

    CHECK_EQ_U(sizeof(whole) / sizeof(whole[0]), 8);
    for (i = 0; i < sizeof(whole) / sizeof(whole[0]); i++) {
        size_t hn_len = hex_bytes(whole[i].hn_public, hn_public, sizeof(hn_public));
        size_t plain_len = hex_bytes(whole[i].plain, plain, sizeof(plain));
        size_t expected_len = hex_bytes(whole[i].output, expected, sizeof(expected));
        size_t output_len = 0;

        CHECK_EQ_U(hex_bytes(whole[i].eph_private, eph_private, 32), 32);
        memset(output, 0xEE, sizeof(output));
        CHECK(urdos_ecies_conceal((uint8_t)whole[i].profile, hn_public, hn_len, eph_private, blind, NULL, plain, plain_len, output,
                                  URDOS_ECIES_OUTPUT_MAX, &output_len));
        CHECK_EQ_U(output_len, expected_len);
        CHECK(memcmp(output, expected, expected_len) == 0);
        CHECK_EQ_U(output[expected_len], 0xEE);
        lengths |= (plain_len == 0u) ? 1u : (plain_len < 16u) ? 2u : (plain_len == 16u) ? 4u : 8u;
    }
    CHECK_EQ_U(lengths, 15);
    CHECK_EQ_U(sizeof(sealed) / sizeof(sealed[0]), 4);
    for (i = 0; i < sizeof(sealed) / sizeof(sealed[0]); i++) {
        size_t plain_len = hex_bytes(sealed[i].plain, plain, sizeof(plain));

        CHECK_EQ_U(hex_bytes(sealed[i].keys, keys, 64), 64);
        CHECK(urdos_ecies_seal(keys, plain, plain_len, cipher, tag));
        CHECK_EQ_U(hex_bytes(sealed[i].cipher, expected, sizeof(expected)), plain_len);
        CHECK(memcmp(cipher, expected, plain_len) == 0);
        CHECK_EQ_U(hex_bytes(sealed[i].tag, expected, sizeof(expected)), 8);
        CHECK(memcmp(tag, expected, 8) == 0);
        /* In place gives the same. */
        CHECK(urdos_ecies_seal(keys, plain, plain_len, plain, tag));
        CHECK_EQ_U(hex_bytes(sealed[i].cipher, expected, sizeof(expected)), plain_len);
        CHECK(memcmp(plain, expected, plain_len) == 0);
    }
}

/* ---- what is refused, and that a refusal writes nothing ---- */
static void test_refusals(void)
{
    /* The home network keys of the annex: profile A, and profile B compressed and uncompressed. */
    static const char key_a[] = "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650";
    static const char key_b[] = "0272da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1";
    static const char key_b_long[] = "0472da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1"
                                     "5a7ded52fcbb097a4ed250e036c7b9c8c7004c4eedc4f068cd7bf8d3f900e3b4";
    /* The order n of secp256r1 (SEC 2 v2 section 2.4.2). */
    static const char order[] = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
    uint8_t a[32], b[33], b_long[65], n[32], eph[32], plain[URDOS_ECIES_PLAIN_MAX + 1u] = { 0 };
    uint8_t output[URDOS_ECIES_OUTPUT_MAX];
    uint8_t untouched[URDOS_ECIES_OUTPUT_MAX];
    uint8_t eph_public[URDOS_ECIES_PUBLIC_MAX], shared[32];
    size_t output_len = 77u;
    size_t public_len = 0;
    unsigned i;

    CHECK_EQ_U(hex_bytes(key_a, a, 32), 32);
    CHECK_EQ_U(hex_bytes(key_b, b, 33), 33);
    CHECK_EQ_U(hex_bytes(key_b_long, b_long, 65), 65);
    CHECK_EQ_U(hex_bytes(order, n, 32), 32);
    memset(eph, 0x42, sizeof(eph));
    memset(untouched, 0xEE, sizeof(untouched));
    memcpy(output, untouched, sizeof(output));
#define REFUSED(profile, key, key_len, private_key, source, plain_len, cap)                                                              \
    do {                                                                                                                                  \
        CHECK(!urdos_ecies_conceal((profile), (key), (key_len), (private_key), (source), NULL, plain, (plain_len), output, (cap), &output_len)); \
        CHECK(memcmp(output, untouched, sizeof(output)) == 0 && output_len == 77u);                                                       \
    } while (0)
    /* It works to begin with. */
    CHECK(urdos_ecies_conceal(URDOS_ECIES_PROFILE_A, a, 32, eph, blind, NULL, plain, 5u, output, sizeof(output), &output_len));
    CHECK_EQ_U(output_len, 32u + 5u + 8u);
    CHECK(urdos_ecies_conceal(URDOS_ECIES_PROFILE_B, b, 33, eph, blind, NULL, plain, 5u, output, sizeof(output), &output_len));
    CHECK_EQ_U(output_len, 33u + 5u + 8u);
    memcpy(output, untouched, sizeof(output));
    output_len = 77u;
    /* A profile that is none: the null scheme is no ECIES profile, and 3 to 15 are reserved or the operator's (clause C.1). */
    for (i = 0; i < 16u; i++) {
        if (i != URDOS_ECIES_PROFILE_A && i != URDOS_ECIES_PROFILE_B) {
            REFUSED((uint8_t)i, a, 32u, eph, blind, 5u, sizeof(output));
            CHECK(!urdos_ecies_key_valid((uint8_t)i, a, 32u));
            CHECK(!urdos_ecies_key_valid((uint8_t)i, b, 33u));
        }
    }
    /* A home network key of another length than the profile's. */
    REFUSED(URDOS_ECIES_PROFILE_A, a, 31u, eph, blind, 5u, sizeof(output));
    REFUSED(URDOS_ECIES_PROFILE_A, b, 33u, eph, blind, 5u, sizeof(output));
    REFUSED(URDOS_ECIES_PROFILE_B, a, 32u, eph, blind, 5u, sizeof(output));
    REFUSED(URDOS_ECIES_PROFILE_B, b_long, 64u, eph, blind, 5u, sizeof(output));
    CHECK(!urdos_ecies_key_valid(URDOS_ECIES_PROFILE_A, a, 31u) && !urdos_ecies_key_valid(URDOS_ECIES_PROFILE_A, a, 33u));
    CHECK(!urdos_ecies_key_valid(URDOS_ECIES_PROFILE_B, b, 32u) && !urdos_ecies_key_valid(URDOS_ECIES_PROFILE_B, NULL, 33u));
    CHECK(urdos_ecies_key_valid(URDOS_ECIES_PROFILE_A, a, 32u) && urdos_ecies_key_valid(URDOS_ECIES_PROFILE_B, b, 33u) &&
          urdos_ecies_key_valid(URDOS_ECIES_PROFILE_B, b_long, 65u));
    /* Profile B: bytes that are no point of the curve, in either form, and a first byte that names no form. */
    b_long[64] ^= 0x01u;
    REFUSED(URDOS_ECIES_PROFILE_B, b_long, 65u, eph, blind, 5u, sizeof(output));
    CHECK(!urdos_ecies_key_valid(URDOS_ECIES_PROFILE_B, b_long, 65u));
    b_long[64] ^= 0x01u;
    b_long[0] = 0x05u;
    CHECK(!urdos_ecies_key_valid(URDOS_ECIES_PROFILE_B, b_long, 65u));
    b_long[0] = 0x04u;
    {
        /* x = 5 is the x coordinate of no point: 5^3 - 3*5 + b is not a square modulo p. The test finds one such x by trying. */
        uint8_t off[33] = { 0x02 };
        unsigned x;
        unsigned found = 0;

        for (x = 1; x < 40u && found == 0u; x++) {
            off[32] = (uint8_t)x;
            if (!urdos_ecies_key_valid(URDOS_ECIES_PROFILE_B, off, 33u)) {
                found = x;
            }
        }
        CHECK(found != 0u);
        REFUSED(URDOS_ECIES_PROFILE_B, off, 33u, eph, blind, 5u, sizeof(output));
        b[0] = 0x06u;
        CHECK(!urdos_ecies_key_valid(URDOS_ECIES_PROFILE_B, b, 33u));
        b[0] = 0x02u;
    }
    /* Profile A: a public key of small order gives no secret (RFC 7748 clause 6.1): zero, and one. */
    {
        uint8_t low[32] = { 0 };

        CHECK(!urdos_ecies_agree(URDOS_ECIES_PROFILE_A, low, 32u, eph, blind, NULL, eph_public, &public_len, shared));
        CHECK(!urdos_ecies_key_valid(URDOS_ECIES_PROFILE_A, low, 32u));
        low[0] = 0x01u;
        CHECK(!urdos_ecies_agree(URDOS_ECIES_PROFILE_A, low, 32u, eph, blind, NULL, eph_public, &public_len, shared));
        CHECK(!urdos_ecies_key_valid(URDOS_ECIES_PROFILE_A, low, 32u));
        /* The two points of order 8 and the prime minus one, of the list at https://cr.yp.to/ecdh.html#validate (little-endian). */
        CHECK_EQ_U(hex_bytes("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", low, 32u), 32);
        CHECK(!urdos_ecies_key_valid(URDOS_ECIES_PROFILE_A, low, 32u));
        CHECK(!urdos_ecies_agree(URDOS_ECIES_PROFILE_A, low, 32u, eph, blind, NULL, eph_public, &public_len, shared));
        CHECK_EQ_U(hex_bytes("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157", low, 32u), 32);
        CHECK(!urdos_ecies_key_valid(URDOS_ECIES_PROFILE_A, low, 32u));
        CHECK(!urdos_ecies_agree(URDOS_ECIES_PROFILE_A, low, 32u, eph, blind, NULL, eph_public, &public_len, shared));
        CHECK_EQ_U(hex_bytes("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", low, 32u), 32);
        CHECK(!urdos_ecies_key_valid(URDOS_ECIES_PROFILE_A, low, 32u));
        CHECK(!urdos_ecies_agree(URDOS_ECIES_PROFILE_A, low, 32u, eph, blind, NULL, eph_public, &public_len, shared));
        /* The base point, 9, is a key like any other. */
        memset(low, 0, sizeof(low));
        low[0] = 0x09u;
        CHECK(urdos_ecies_key_valid(URDOS_ECIES_PROFILE_A, low, 32u));
        CHECK(urdos_ecies_agree(URDOS_ECIES_PROFILE_A, low, 32u, eph, blind, NULL, eph_public, &public_len, shared));
        CHECK(memcmp(shared, eph_public, 32) == 0);  /* the secret with the base point is the public key itself */
    }
    /* Profile B: a private key is 1 to n - 1 (SEC 1 v2 section 3.2.1). Zero, n and above are none; 1 and n - 1 are. */
    {
        uint8_t d[32] = { 0 };

        REFUSED(URDOS_ECIES_PROFILE_B, b, 33u, d, blind, 5u, sizeof(output));
        REFUSED(URDOS_ECIES_PROFILE_B, b, 33u, n, blind, 5u, sizeof(output));
        memset(d, 0xFF, sizeof(d));
        REFUSED(URDOS_ECIES_PROFILE_B, b, 33u, d, blind, 5u, sizeof(output));
        memset(d, 0, sizeof(d));
        d[31] = 0x01u;
        CHECK(urdos_ecies_agree(URDOS_ECIES_PROFILE_B, b, 33u, d, blind, NULL, eph_public, &public_len, shared));
        /* The public key of the private key 1 is the base point (SEC 2 v2 section 2.4.2, compressed form). */
        CHECK(memcmp(eph_public, "\x03\x6b\x17\xd1\xf2\xe1\x2c\x42\x47\xf8\xbc\xe6\xe5\x63\xa4\x40\xf2\x77\x03\x7d\x81\x2d\xeb\x33\xa0\xf4\xa1\x39\x45"
                                 "\xd8\x98\xc2\x96", 33) == 0);
        memcpy(d, n, 32);
        d[31]--;
        CHECK(urdos_ecies_agree(URDOS_ECIES_PROFILE_B, b, 33u, d, blind, NULL, eph_public, &public_len, shared));
    }
    /* A plaintext longer than the card conceals, and an output that has no room. */
    REFUSED(URDOS_ECIES_PROFILE_A, a, 32u, eph, blind, URDOS_ECIES_PLAIN_MAX + 1u, sizeof(output));
    REFUSED(URDOS_ECIES_PROFILE_A, a, 32u, eph, blind, 5u, 32u + 5u + 8u - 1u);
    REFUSED(URDOS_ECIES_PROFILE_B, b, 33u, eph, blind, 5u, 33u + 5u + 8u - 1u);
    /* No bytes to blind the multiplication with: no multiplication. */
    REFUSED(URDOS_ECIES_PROFILE_A, a, 32u, eph, no_bytes, 5u, sizeof(output));
    REFUSED(URDOS_ECIES_PROFILE_B, b, 33u, eph, no_bytes, 5u, sizeof(output));
    REFUSED(URDOS_ECIES_PROFILE_B, b, 33u, eph, NULL, 5u, sizeof(output));
    REFUSED(URDOS_ECIES_PROFILE_A, a, 32u, eph, spoiled_bytes, 5u, sizeof(output));
    REFUSED(URDOS_ECIES_PROFILE_B, b, 33u, eph, spoiled_bytes, 5u, sizeof(output));
    /* The curve's own check of a key, asked without the profile in front of it. */
    CHECK_EQ_U(urdos_p256_public_check(NULL, 33u), URDOS_KEY_NOT_ONE);
    CHECK_EQ_U(urdos_p256_public_check(b, 33u), URDOS_KEY_USABLE);
    CHECK_EQ_U(urdos_p256_public_check(b, 32u), URDOS_KEY_NOT_ONE);
    CHECK_EQ_U(urdos_x25519_public_check(NULL), URDOS_KEY_NOT_ONE);
    CHECK_EQ_U(urdos_x25519_public_check(a), URDOS_KEY_USABLE);
    /* The three answers through the profile: a key, none, and for a profile that is none there is no key either. */
    CHECK_EQ_U(urdos_ecies_key_check(URDOS_ECIES_PROFILE_A, a, 32u), URDOS_KEY_USABLE);
    CHECK_EQ_U(urdos_ecies_key_check(URDOS_ECIES_PROFILE_A, a, 31u), URDOS_KEY_NOT_ONE);
    CHECK_EQ_U(urdos_ecies_key_check(URDOS_ECIES_PROFILE_B, b, 33u), URDOS_KEY_USABLE);
    CHECK_EQ_U(urdos_ecies_key_check(URDOS_ECIES_PROFILE_B, a, 32u), URDOS_KEY_NOT_ONE);
    CHECK_EQ_U(urdos_ecies_key_check(URDOS_ECIES_PROFILE_B, NULL, 33u), URDOS_KEY_NOT_ONE);
    CHECK_EQ_U(urdos_ecies_key_check(0u, a, 32u), URDOS_KEY_NOT_ONE);
    CHECK_EQ_U(urdos_ecies_key_check(3u, b, 33u), URDOS_KEY_NOT_ONE);
#undef REFUSED
    {
        uint8_t keys[64] = { 0 };
        uint8_t tag[8];

        memset(output, 0xEE, sizeof(output));
        CHECK(!urdos_ecies_seal(keys, plain, URDOS_ECIES_PLAIN_MAX + 1u, output, tag));
        CHECK_EQ_U(output[0], 0xEE);
        CHECK(!urdos_ecies_keys(shared, plain, URDOS_ECIES_PUBLIC_MAX + 1u, keys));
    }
}

/* ---- the arena: what a concealment takes is given back, and how much it takes at most ---- */
static void test_arena(void)
{
    static const char key_a[] = "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650";
    static const char key_b[] = "0472da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1"
                                "5a7ded52fcbb097a4ed250e036c7b9c8c7004c4eedc4f068cd7bf8d3f900e3b4";
    uint8_t a[32], b[65], eph[32], plain[5] = { 0x00, 0x01, 0x20, 0x80, 0xF6 }, output[URDOS_ECIES_OUTPUT_MAX];
    size_t output_len = 0;
    size_t before = urdos_crypto_arena_used();
    unsigned i;

    CHECK_EQ_U(hex_bytes(key_a, a, 32), 32);
    CHECK_EQ_U(hex_bytes(key_b, b, 65), 65);
    for (i = 0; i < 6u; i++) {
        memset(eph, (int)(0x11u * (i + 1u)), sizeof(eph));
        CHECK(urdos_ecies_conceal(URDOS_ECIES_PROFILE_A, a, 32u, eph, blind, NULL, plain, sizeof(plain), output, sizeof(output), &output_len));
        CHECK_EQ_U(urdos_crypto_arena_used(), before);
        CHECK(urdos_ecies_conceal(URDOS_ECIES_PROFILE_B, b, 65u, eph, blind, NULL, plain, sizeof(plain), output, sizeof(output), &output_len));
        CHECK_EQ_U(urdos_crypto_arena_used(), before);
        CHECK(urdos_ecies_key_valid(URDOS_ECIES_PROFILE_B, b, 65u));
        CHECK_EQ_U(urdos_crypto_arena_used(), before);
        /* A refusal half way gives everything back as well. */
        CHECK(!urdos_ecies_conceal(URDOS_ECIES_PROFILE_B, b, 65u, eph, no_bytes, NULL, plain, sizeof(plain), output, sizeof(output), &output_len));
        CHECK_EQ_U(urdos_crypto_arena_used(), before);
    }
    if (!urdos_crypto_arena_bounded()) {
        return;                            /* a build for the sanitizers: the C library's heap, no figures */
    }
    {
        size_t blocks = 0;
        size_t peak = urdos_crypto_arena_peak(&blocks);
        size_t with_headers = peak + blocks * 8u * sizeof(size_t);

        printf("crypto arena on this machine: %zu bytes handed out to a generator, %zu at the most during a concealment in %zu blocks, "
               "%zu with the allocator's headers\n", before, peak, blocks, with_headers);
        /* The arena has room for what was measured on a 64-bit machine and a quarter more. */
        CHECK(with_headers * 5u / 4u <= URDOS_CRYPTO_ARENA_BYTES);
    }
    /*
     * An arena that is too small: generators that are kept alive take it up until a concealment
     * finds no room. It is refused, writes nothing, and gives back what it had taken; with the
     * generators gone it works again.
     */
    {
        /* As many generators as the arena could hold, whatever its size (test_rsp_pki.c does the same). */
        static urdos_random hogs[URDOS_CRYPTO_ARENA_BYTES / 232u + 1u];
        static const uint8_t seed[URDOS_RANDOM_SEED_LEN] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                                             17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 };
        uint8_t untouched[URDOS_ECIES_OUTPUT_MAX];
        unsigned held = 0;
        unsigned refused_at = 0;
        size_t used;

        memset(hogs, 0, sizeof(hogs));
        memset(untouched, 0xEE, sizeof(untouched));
        for (i = 0; i < sizeof(hogs) / sizeof(hogs[0]) && refused_at == 0u; i++) {
            if (!urdos_random_seed(&hogs[i], seed, sizeof(seed))) {
                break;                     /* not even a generator fits any more */
            }
            held++;
            used = urdos_crypto_arena_used();
            memcpy(output, untouched, sizeof(output));
            output_len = 77u;
            if (!urdos_ecies_conceal(URDOS_ECIES_PROFILE_B, b, 65u, eph, blind, NULL, plain, sizeof(plain), output, sizeof(output), &output_len)) {
                refused_at = held;
                CHECK(memcmp(output, untouched, sizeof(output)) == 0 && output_len == 77u);
                CHECK(!urdos_ecies_conceal(URDOS_ECIES_PROFILE_A, a, 32u, eph, blind, NULL, plain, sizeof(plain), output, sizeof(output), &output_len) ||
                      output_len == 32u + sizeof(plain) + 8u);
            }
            CHECK_EQ_U(urdos_crypto_arena_used(), used);
        }
        CHECK(refused_at >= 2u);           /* a few generators beside it are no trouble; a full arena is */
        /*
         * With the arena taken up to the last generator that fits, the library cannot even look at
         * a key. That is not "no key": the check says it did not look, for a good key as for a bad
         * one, and only what needs no look (a length) is judged.
         */
        while (held < sizeof(hogs) / sizeof(hogs[0]) && urdos_random_seed(&hogs[held], seed, sizeof(seed))) {
            held++;
        }
        CHECK(held < sizeof(hogs) / sizeof(hogs[0]));
        used = urdos_crypto_arena_used();
        CHECK_EQ_U(urdos_ecies_key_check(URDOS_ECIES_PROFILE_B, b, 65u), URDOS_KEY_NOT_CHECKED);
        CHECK_EQ_U(urdos_ecies_key_check(URDOS_ECIES_PROFILE_A, a, 32u), URDOS_KEY_NOT_CHECKED);
        CHECK(!urdos_ecies_key_valid(URDOS_ECIES_PROFILE_B, b, 65u) && !urdos_ecies_key_valid(URDOS_ECIES_PROFILE_A, a, 32u));
        b[64] ^= 0x01u;                    /* no point of the curve, were it looked at */
        CHECK_EQ_U(urdos_ecies_key_check(URDOS_ECIES_PROFILE_B, b, 65u), URDOS_KEY_NOT_CHECKED);
        b[64] ^= 0x01u;
        CHECK_EQ_U(urdos_ecies_key_check(URDOS_ECIES_PROFILE_B, b, 64u), URDOS_KEY_NOT_ONE);
        CHECK_EQ_U(urdos_ecies_key_check(URDOS_ECIES_PROFILE_A, a, 33u), URDOS_KEY_NOT_ONE);
        CHECK_EQ_U(urdos_crypto_arena_used(), used);
        for (i = 0; i < held; i++) {
            urdos_random_clear(&hogs[i]);
        }
        CHECK_EQ_U(urdos_crypto_arena_used(), before);
        CHECK(urdos_ecies_conceal(URDOS_ECIES_PROFILE_B, b, 65u, eph, blind, NULL, plain, sizeof(plain), output, sizeof(output), &output_len));
        CHECK_EQ_U(urdos_crypto_arena_used(), before);
    }
}

void test_ecies(void)
{
    static const uint8_t seed[URDOS_RANDOM_SEED_LEN] = { 0x5A, 0x17, 0xC3, 0xE9, 0x0B, 0x44, 0xD2, 0xF1, 0x8E, 0x60, 0x37, 0xAC, 0x91, 0xF5, 0xB2, 0x0D,
                                                         0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10 };

    /* The arena is the card's: its card session ends before the arena is set up anew for this test's own generator. */
    urdos_card_power_off(&card);
    urdos_crypto_arena_init();
    memset(&blind_generator, 0, sizeof(blind_generator));
    CHECK(urdos_random_seed(&blind_generator, seed, sizeof(seed)));
    blind_calls = 0;
    test_annex();
    CHECK(blind_calls > 0u);               /* the library did ask for bytes to blind with */
    test_annex_nai();
    test_reference();
    test_refusals();
    test_arena();
    urdos_random_clear(&blind_generator);
}
