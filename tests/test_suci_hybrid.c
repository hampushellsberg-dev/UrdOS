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
 * UrdOS tests: the hybrid SUCI scheme 0xC, X25519 and ML-KEM-768 (urdos/suci_hybrid.h). The scheme held to
 * tests/suci_sidf.py's vectors (a SIDF written apart from the card, its ML-KEM tests/pq_reference.py's) and its
 * refusals; then GET IDENTITY on the test image: off by default (scheme 0xC passed over for the next of the list),
 * on with the port's memory: the first SUCI of the card session as the SIDF computed it from the card's seed,
 * fetched by GET RESPONSE past its first 256 octets; and for a SUPI that is a NAI or the NSWO context it stays off.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/card.h"
#include "urdos/suci.h"
#include "urdos/suci_hybrid.h"

#include "data/suci_hybrid.inc"

void test_suci_hybrid(void);

#define USIM "A0000000871002FF49FF0589"
#define KEY_A "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650"

static uint8_t hn_key[URDOS_SUCI_HYBRID_KEY_LEN];
static uint8_t work[URDOS_SUCI_HYBRID_WORK];

static bool no_blind(void *context, uint8_t *into, size_t len)
{
    (void)context;
    memset(into, 0x5A, len);
    return true;
}

static void test_vectors(void)
{
    static const struct {
        const char *eph, *m, *msin, *output;
    } rows[] = {
#define X(eph, m, msin, output) { eph, m, msin, output },
        SUCI_HYBRID_VECTORS(X)
#undef X
    };
    static uint8_t out_buf[URDOS_SUCI_HYBRID_OUTPUT_MAX + 16u];
    static uint8_t want[URDOS_SUCI_HYBRID_OUTPUT_MAX + 16u];
    uint8_t eph[32];
    uint8_t m[32];
    uint8_t msin[8];
    size_t msin_len;
    size_t len;
    size_t i;
    uint8_t bad[URDOS_SUCI_HYBRID_KEY_LEN];

    CHECK_EQ_U(hex_bytes(SUCI_HYBRID_HN_KEY, hn_key, sizeof(hn_key)), URDOS_SUCI_HYBRID_KEY_LEN);
    CHECK_EQ_U(sizeof(rows) / sizeof(rows[0]), 3u);
    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        CHECK_EQ_U(hex_bytes(rows[i].eph, eph, sizeof(eph)), 32u);
        CHECK_EQ_U(hex_bytes(rows[i].m, m, sizeof(m)), 32u);
        msin_len = hex_bytes(rows[i].msin, msin, sizeof(msin));
        CHECK_EQ_U(hex_bytes(rows[i].output, want, sizeof(want)), 32u + 1088u + msin_len + 8u);
        CHECK_EQ_U(urdos_suci_hybrid_conceal(hn_key, eph, m, no_blind, NULL, msin, msin_len, out_buf, sizeof(out_buf), &len),
                   URDOS_SUCI_HYBRID_OK);
        CHECK_EQ_U(len, 32u + 1088u + msin_len + 8u);
        CHECK(memcmp(out_buf, want, len) == 0);
    }
    /* Refusals, each reaching its own check: an input of no length or too long, an output buffer one octet short. */
    CHECK_EQ_U(urdos_suci_hybrid_conceal(hn_key, eph, m, no_blind, NULL, msin, 0u, out_buf, sizeof(out_buf), &len), URDOS_SUCI_HYBRID_FAILED);
    CHECK_EQ_U(urdos_suci_hybrid_conceal(hn_key, eph, m, no_blind, NULL, msin, 6u, out_buf, sizeof(out_buf), &len), URDOS_SUCI_HYBRID_FAILED);
    CHECK_EQ_U(urdos_suci_hybrid_conceal(hn_key, eph, m, no_blind, NULL, msin, 5u, out_buf, 32u + 1088u + 5u + 7u, &len),
               URDOS_SUCI_HYBRID_FAILED);
    CHECK_EQ_U(len, 0u);
    /* The X25519 half: a key of small order (all zeroes) gives no secret: KEY, and the output wiped. */
    memcpy(bad, hn_key, sizeof(bad));
    memset(bad, 0, 32u);
    memset(out_buf, 0xEE, sizeof(out_buf));
    CHECK_EQ_U(urdos_suci_hybrid_conceal(bad, eph, m, no_blind, NULL, msin, 5u, out_buf, sizeof(out_buf), &len), URDOS_SUCI_HYBRID_KEY);
    CHECK(out_buf[0] == 0u && out_buf[32u + 1088u + 12u] == 0u && len == 0u);
    /* The ML-KEM half: a coefficient of q or more in the encapsulation key fails the modulus check (FIPS 203 clause 7.2). */
    memcpy(bad, hn_key, sizeof(bad));
    bad[32] = 0xFFu;
    bad[33] = (uint8_t)(bad[33] | 0x0Fu);
    CHECK_EQ_U(urdos_suci_hybrid_conceal(bad, eph, m, no_blind, NULL, msin, 5u, out_buf, sizeof(out_buf), &len), URDOS_SUCI_HYBRID_KEY);
    /* One octet of either half's key changes the output: both are in it. */
    msin_len = hex_bytes(rows[0].msin, msin, sizeof(msin));
    CHECK_EQ_U(hex_bytes(rows[0].eph, eph, sizeof(eph)), 32u);
    CHECK_EQ_U(hex_bytes(rows[0].m, m, sizeof(m)), 32u);
    CHECK_EQ_U(hex_bytes(rows[0].output, want, sizeof(want)), 32u + 1088u + msin_len + 8u);
    memcpy(bad, hn_key, sizeof(bad));
    bad[100] ^= 0x01u;
    CHECK_EQ_U(urdos_suci_hybrid_conceal(bad, eph, m, no_blind, NULL, msin, msin_len, out_buf, sizeof(out_buf), &len), URDOS_SUCI_HYBRID_OK);
    CHECK(memcmp(&out_buf[32], &want[32], 1088u) != 0 && memcmp(&out_buf[1120], &want[1120], msin_len + 8u) != 0);
    memcpy(bad, hn_key, sizeof(bad));
    bad[5] ^= 0x01u;
    if (urdos_suci_hybrid_conceal(bad, eph, m, no_blind, NULL, msin, msin_len, out_buf, sizeof(out_buf), &len) == URDOS_SUCI_HYBRID_OK) {
        CHECK(memcmp(out_buf, want, 1120u) == 0 && memcmp(&out_buf[1120], &want[1120], msin_len + 8u) != 0);
    }
}

/* The scheme list: 0xC first (key index 1), profile A second (key index 2); the key list: the hybrid key '3C', then A's '1B'. */
static const char *info_both(char *buf, size_t cap)
{
    size_t at;

    at = (size_t)snprintf(buf, cap, "A0040C010102 A18204EC 8001%02X 818204C0", SUCI_HYBRID_KEY_ID);
    at += (size_t)snprintf(&buf[at], cap - at, "%s 80011B 8120%s", SUCI_HYBRID_HN_KEY, KEY_A);
    return buf;
}

/* GET IDENTITY in the SUCI context with Le '00' (again with the length the card names after '6C XX'), then GET RESPONSE
 * while the card says '61 XX': every data octet in `got` (the harness's `out` ends with the status word). */
static unsigned identity_whole(uint8_t *got, size_t cap, size_t *got_len)
{
    unsigned sw = RUN(0x80, 0x78, 0x00, 0x01, 0x00);
    unsigned rounds = 0u;

    if ((sw & 0xFF00u) == 0x6C00u) {
        sw = RUN(0x80, 0x78, 0x00, 0x01, (uint8_t)(sw & 0xFFu));
    }
    *got_len = 0u;
    for (;;) {
        if (out_len < 2u || out_len - 2u > cap - *got_len) {
            return 0u;
        }
        memcpy(&got[*got_len], out, out_len - 2u);
        *got_len += out_len - 2u;
        if ((sw & 0xFF00u) != 0x6100u || ++rounds > 8u) {
            return sw;
        }
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    }
}

static void test_on_card(void)
{
    static char info[3000];
    static uint8_t got[1400];
    static uint8_t head[256];
    static uint8_t rest[1200];
    size_t got_len;
    size_t rest_len;
    unsigned sw;

    CHECK_EQ_U(hex_bytes(SUCI_HYBRID_FIRST_HEAD, head, sizeof(head)), 256u);
    rest_len = hex_bytes(SUCI_HYBRID_FIRST_REST, rest, sizeof(rest));
    CHECK_EQ_U(256u + rest_len, 4u + 8u + 32u + 1088u + 5u + 8u);
    CHECK_EQ_U(URDOS_HAS_SUCI_HYBRID, 1);
    CHECK(urdos_suci_scheme_supported(URDOS_SUCI_HYBRID_SCHEME));
    /* Off by default: no memory from the port, scheme 0xC is passed over and profile A, the next of the list, is taken. */
    test_image_suci_info = info_both(info, sizeof(info));
    fresh_on(TEST_ON_BUFFER, TEST_IMAGE_SUCI);
    test_image_suci_info = "A0020000";
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK(card.suci_hybrid == NULL);
    sw = identity_whole(got, sizeof(got), &got_len);
    CHECK_EQ_U(sw, 0x9000);
    CHECK(got_len == 2u + 8u + 32u + 5u + 8u && got[0] == 0xA1u && got[8] == URDOS_SUCI_PROFILE_A && got[9] == 0x1Bu);

    /* On: the first SUCI of the session is the SIDF's (tests/suci_sidf.py first_suci), 1,145 octets in five answers. */
    test_image_suci_info = info_both(info, sizeof(info));
    fresh_on(TEST_ON_BUFFER, TEST_IMAGE_SUCI);
    test_image_suci_info = "A0020000";
    card.suci_hybrid = work;
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    sw = identity_whole(got, sizeof(got), &got_len);
    CHECK_EQ_U(sw, 0x9000);
    CHECK_EQ_U(got_len, 256u + rest_len);
    CHECK(memcmp(got, head, 256u) == 0);
    CHECK(memcmp(&got[256], rest, rest_len) == 0);
    CHECK(got[0] == 0xA1u && got[1] == 0x82u && got[10] == URDOS_SUCI_HYBRID_SCHEME && got[11] == SUCI_HYBRID_KEY_ID);
    /* The next SUCI: the same head, another ephemeral key and another ML-KEM ciphertext. */
    sw = identity_whole(got, sizeof(got), &got_len);
    CHECK_EQ_U(sw, 0x9000);
    CHECK(got_len == 256u + rest_len && memcmp(got, head, 12u) == 0 && memcmp(&got[12], &head[12], 32u) != 0 &&
          memcmp(&got[44], &head[44], 200u) != 0);
    /* A key of another length under scheme 0xC is no key of it: an error, never the null scheme (clause 7.5.1.1). */
    test_image_suci_info = "A0020C01 A1288001 3C 8123 0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20212223";
    fresh_on(TEST_ON_BUFFER, TEST_IMAGE_SUCI);
    test_image_suci_info = "A0020000";
    card.suci_hybrid = work;
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6A88);
    /* A key whose ML-KEM half fails its check: the same error. */
    {
        static char broken[3000];

        (void)info_both(broken, sizeof(broken));
        /* The first octet of ek: after "A0040C010102 A18204EC 8001XX 818204C0" and the X25519 key's 64 digits. */
        memcpy(&broken[37 + 64], "FFFF", 4u);
        test_image_suci_info = broken;
        fresh_on(TEST_ON_BUFFER, TEST_IMAGE_SUCI);
        test_image_suci_info = "A0020000";
        card.suci_hybrid = work;
        CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
        CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6A88);
    }
    card.suci_hybrid = NULL;
}

void test_suci_hybrid(void)
{
    test_vectors();
    test_on_card();
}
