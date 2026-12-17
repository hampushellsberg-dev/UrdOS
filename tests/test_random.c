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
 * UrdOS tests: the random number generator. NIST's validation sets for HMAC_DRBG with SHA-256
 * (CAVS 14.3, no reseed: 120 of 120 sets without additional input, which is how the card asks),
 * and sequences as the card makes them against a second implementation of NIST SP 800-90A r1
 * clause 10.1.2 (tests/drbg_reference.py, which is held to all 240 of NIST's SHA-256 sets).
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/random.h"

/* ---- NIST CAVP: instantiate, ask for 128 bytes twice, the second answer is the set's ---- */
static void test_cavp(void)
{
    static const struct {
        const char *entropy, *nonce, *personalization, *returned;
    } sets[] = {
#include "data/hmac_drbg_cavp.inc"
    };
    urdos_random random;
    uint8_t material[32 + 16 + 32];
    uint8_t expected[128];
    uint8_t got[128];
    unsigned with_string = 0;
    size_t i;

    memset(&random, 0, sizeof(random));
    CHECK_EQ_U(sizeof(sets) / sizeof(sets[0]), 120);
    for (i = 0; i < sizeof(sets) / sizeof(sets[0]); i++) {
        size_t len = hex_bytes(sets[i].entropy, material, 32);

        CHECK_EQ_U(len, 32);
        len += hex_bytes(sets[i].nonce, &material[len], 16);
        CHECK_EQ_U(len, 48);
        len += hex_bytes(sets[i].personalization, &material[len], 32);
        with_string += (len == 80u) ? 1u : 0u;
        CHECK(len == 48u || len == 80u);
        CHECK_EQ_U(hex_bytes(sets[i].returned, expected, sizeof(expected)), sizeof(expected));
        CHECK(urdos_random_seed(&random, material, len));
        CHECK(urdos_random_bytes(&random, got, sizeof(got)));
        CHECK(memcmp(got, expected, sizeof(got)) != 0);        /* the first answer is another */
        CHECK(urdos_random_bytes(&random, got, sizeof(got)));
        CHECK(memcmp(got, expected, sizeof(got)) == 0);
    }
    CHECK_EQ_U(with_string, 60);
    urdos_random_clear(&random);
}

/* ---- as the card uses it: a seed and what the source gave, the next seed, then requests ---- */
static void test_sequences(void)
{
    static const struct {
        const char *seed, *noise, *next_seed;
        unsigned requests;
        unsigned lengths[4];
        const char *outputs[4];
    } cases[] = {
#include "data/hmac_drbg_custom.inc"
    };
    urdos_random random;
    uint8_t material[URDOS_RANDOM_SEED_LEN + URDOS_RANDOM_NOISE_MAX];
    uint8_t expected[URDOS_RANDOM_REQUEST_MAX];
    uint8_t got[URDOS_RANDOM_REQUEST_MAX + 1u];
    size_t i;
    unsigned r;

    memset(&random, 0, sizeof(random));
    CHECK_EQ_U(sizeof(cases) / sizeof(cases[0]), 5);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t len = hex_bytes(cases[i].seed, material, URDOS_RANDOM_SEED_LEN);

        CHECK_EQ_U(len, URDOS_RANDOM_SEED_LEN);
        len += hex_bytes(cases[i].noise, &material[len], URDOS_RANDOM_NOISE_MAX);
        CHECK(urdos_random_seed(&random, material, len));
        CHECK_EQ_U(hex_bytes(cases[i].next_seed, expected, sizeof(expected)), URDOS_RANDOM_SEED_LEN);
        CHECK(urdos_random_bytes(&random, got, URDOS_RANDOM_SEED_LEN));
        CHECK(memcmp(got, expected, URDOS_RANDOM_SEED_LEN) == 0);
        for (r = 0; r < cases[i].requests; r++) {
            CHECK_EQ_U(hex_bytes(cases[i].outputs[r], expected, sizeof(expected)), cases[i].lengths[r]);
            memset(got, 0xEE, sizeof(got));
            CHECK(urdos_random_bytes(&random, got, cases[i].lengths[r]));
            CHECK(memcmp(got, expected, cases[i].lengths[r]) == 0);
            CHECK_EQ_U(got[cases[i].lengths[r]], 0xEE);            /* no byte more than asked for */
        }
    }
    urdos_random_clear(&random);
}

/* ---- what the generator refuses ---- */
static void test_misuse(void)
{
    urdos_random random;
    urdos_random other;
    uint8_t material[64];
    uint8_t a[URDOS_RANDOM_REQUEST_MAX + 1u];
    uint8_t b[URDOS_RANDOM_REQUEST_MAX + 1u];
    unsigned i;

    for (i = 0; i < sizeof(material); i++) {
        material[i] = (uint8_t)(0x30u + i);
    }
    memset(&random, 0, sizeof(random));
    memset(&other, 0, sizeof(other));
    memset(a, 0xEE, sizeof(a));
    /* Not instantiated: nothing. */
    CHECK(!urdos_random_bytes(&random, a, 8u));
    CHECK_EQ_U(a[0], 0xEE);
    /* Less seed material than a seed, or none. */
    CHECK(!urdos_random_seed(&random, material, URDOS_RANDOM_SEED_LEN - 1u));
    CHECK(!urdos_random_seed(&random, NULL, URDOS_RANDOM_SEED_LEN));
    CHECK(!random.seeded);
    CHECK(!urdos_random_bytes(&random, a, 8u));
    /* More than a request may ask for; none at all is an empty answer. */
    CHECK(urdos_random_seed(&random, material, URDOS_RANDOM_SEED_LEN));
    CHECK(!urdos_random_bytes(&random, a, URDOS_RANDOM_REQUEST_MAX + 1u));
    CHECK_EQ_U(a[0], 0xEE);
    CHECK(urdos_random_bytes(&random, a, URDOS_RANDOM_REQUEST_MAX));
    CHECK_EQ_U(a[URDOS_RANDOM_REQUEST_MAX], 0xEE);
    /* The same material gives the same bytes, one byte of difference gives others, and two requests differ. */
    CHECK(urdos_random_seed(&other, material, URDOS_RANDOM_SEED_LEN));
    CHECK(urdos_random_bytes(&other, b, URDOS_RANDOM_REQUEST_MAX));
    CHECK(memcmp(a, b, URDOS_RANDOM_REQUEST_MAX) == 0);
    CHECK(urdos_random_bytes(&other, b, 32u));
    CHECK(memcmp(a, b, 32u) != 0);
    material[63] ^= 0x01u;
    CHECK(urdos_random_seed(&other, material, sizeof(material)));
    material[63] ^= 0x01u;
    CHECK(urdos_random_seed(&random, material, sizeof(material)));
    CHECK(urdos_random_bytes(&random, a, 32u));
    CHECK(urdos_random_bytes(&other, b, 32u));
    CHECK(memcmp(a, b, 32u) != 0);
    /* Cleared: not instantiated, and nothing of its state left. */
    urdos_random_clear(&random);
    CHECK(!random.seeded);
    CHECK(!urdos_random_bytes(&random, a, 8u));
    for (i = 0; i < sizeof(random.state.words) / sizeof(random.state.words[0]); i++) {
        CHECK_EQ_U(random.state.words[i], 0);
    }
    urdos_random_clear(&other);
    /* The arena gives back what a generator held: many generators one after the other. */
    for (i = 0; i < 2000u; i++) {
        CHECK(urdos_random_seed(&random, material, sizeof(material)));
    }
    urdos_random_clear(&random);
}

void test_random(void)
{
    /* The arena is the card's: its card session ends before the arena is set up anew for this test's generators. */
    urdos_card_power_off(&card);
    urdos_crypto_arena_init();
    test_cavp();
    test_sequences();
    test_misuse();
}
