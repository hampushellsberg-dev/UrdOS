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
 * UrdOS tests: GET CHALLENGE and the card's random numbers. TS 102 221 v18.4 clause 11.1.18;
 * the procedure of TS 102 230-2 v17.5 clause 6.9.1.18.4; the generator is NIST SP 800-90A r1
 * clause 10.1.2 (tests/test_random.c). What a card without a source of noise answers is known
 * from the second implementation: the image's seed is that of the first sequence of
 * tests/data/hmac_drbg_custom.inc, and a second card is given the seed and the noise of the
 * second sequence.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/random.h"

#define USIM "A0000000871002FF49FF0589"

typedef struct {
    const char *seed, *noise, *next_seed;
    unsigned requests;
    unsigned lengths[4];
    const char *outputs[4];
} sequence;

static const sequence sequences[] = {
#include "data/hmac_drbg_custom.inc"
};

/* A source of noise for the tests: what `noise_hex` holds, or a failure, or more than it was asked for. */
static const char *noise_hex;
static bool noise_fails;
static bool noise_overruns;
static unsigned noise_calls;

static bool noise(void *context, uint8_t *into, size_t cap, size_t *got)
{
    (void)context;
    noise_calls++;
    if (noise_fails) {
        return false;
    }
    *got = noise_overruns ? cap + 1u : hex_bytes(noise_hex, into, cap);
    return true;
}

/* GET CHALLENGE for `le` bytes ('00' for 256); the status word, the answer in `out`. */
static unsigned challenge(unsigned le)
{
    return RUN(0x00, 0x84, 0x00, 0x00, (uint8_t)le);
}

static bool stored_seed_is(const char *hex)
{
    uint8_t stored[URDOS_RANDOM_SEED_LEN];
    uint8_t expected[URDOS_RANDOM_SEED_LEN];

    return hex_bytes(hex, expected, sizeof(expected)) == sizeof(expected) &&
           test_stored_seed(stored) &&
           memcmp(stored, expected, sizeof(stored)) == 0;
}

static bool out_is(const char *hex, unsigned len)
{
    uint8_t expected[URDOS_RANDOM_REQUEST_MAX];

    return hex_bytes(hex, expected, sizeof(expected)) == len && out_len == len + 2u && memcmp(out, expected, len) == 0;
}

/* ---- TS 102 230-2 v17.5 clause 6.9.1.18.4 ---- */
static void test_conformance(void)
{
    static uint8_t seen[100][8];
    unsigned n;
    unsigned earlier;

    /* Step 1: reset the UICC. Step 2: SELECT the chosen application. */
    fresh();
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    /* Steps 3 and 4: GET CHALLENGE with a length value of 8; a data string of at most 8 bytes. Step 5: 99 times more. */
    for (n = 0; n < 100u; n++) {
        CHECK_EQ_U(challenge(8u), 0x9000);
        CHECK(out_len >= 1u + 2u && out_len <= 8u + 2u);
        memset(seen[n], 0, 8);
        memcpy(seen[n], out, out_len - 2u);
        /* Step 6: different to what has been returned previously in this test. */
        for (earlier = 0; earlier < n; earlier++) {
            CHECK(memcmp(seen[earlier], seen[n], 8) != 0);
        }
    }
}

/* ---- the command: clause 11.1.18.2 ---- */
static void test_command(void)
{
    unsigned le;

    fresh();
    /* As many bytes as Le allows, 256 for '00'. */
    for (le = 1u; le <= 256u; le += (le < 16u || le > 250u) ? 1u : 31u) {
        CHECK_EQ_U(challenge(le & 0xFFu), 0x9000);
        CHECK_EQ_U(out_len, le + 2u);
    }
    /* P1 and P2 are '00'; the command has an Le and no data. */
    CHECK_EQ_U(RUN(0x00, 0x84, 0x01, 0x00, 0x08), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0x84, 0x00, 0x01, 0x08), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0x84, 0x00, 0x00), 0x6700);
    /* On a logical channel as on the basic one, and from any directory. */
    CHECK_EQ_U(RUN(0x00, 0x70, 0x00, 0x00, 0x01), 0x9000);
    CHECK_EQ_U(RUN(0x01, 0x84, 0x00, 0x00, 0x10), 0x9000);
    CHECK_EQ_U(out_len, 16u + 2u);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(challenge(4u), 0x9000);
    /* A channel that is not open has no command. */
    CHECK_EQ_U(RUN(0x02, 0x84, 0x00, 0x00, 0x08), 0x6881);
}

/* ---- what a card without a source of noise answers, and with one ---- */
static void test_known_answers(test_backing backing)
{
    const sequence *plain = &sequences[0];
    const sequence *noisy = &sequences[1];
    uint8_t first[8];
    unsigned r;

    /* No source: the stored seed alone. The first use writes the next seed, then the bytes are the sequence's. */
    CHECK_EQ_U(strlen(plain->noise), 0);
    CHECK(strcmp(plain->seed, TEST_SEED) == 0);
    fresh_on(backing, 0u);
    CHECK(stored_seed_is(plain->seed));
    for (r = 0; r < plain->requests; r++) {
        CHECK_EQ_U(challenge(plain->lengths[r]), 0x9000);
        CHECK(out_is(plain->outputs[r], plain->lengths[r]));
        CHECK(stored_seed_is(plain->next_seed));
        if (r == 0u) {
            memcpy(first, out, 8);
        }
    }
    /* A reset is a new card session: a new generator from the seed the last one left, and another seed after it. */
    urdos_card_reset(&card);
    CHECK(stored_seed_is(plain->next_seed));
    CHECK_EQ_U(challenge(8u), 0x9000);
    CHECK(memcmp(out, first, 8) != 0);
    CHECK(!stored_seed_is(plain->next_seed) && !stored_seed_is(plain->seed));
    /* And so after the power was off: what is on the storage is what counts. */
    {
        uint8_t second[8];
        uint8_t third[8];

        memcpy(second, out, 8);
        CHECK(power_cycle());
        CHECK_EQ_U(challenge(8u), 0x9000);
        memcpy(third, out, 8);
        CHECK(memcmp(third, first, 8) != 0 && memcmp(third, second, 8) != 0);
    }

    /* With a source: its bytes follow the seed in the seed material. */
    CHECK_EQ_U(strlen(noisy->noise), 2u * URDOS_RANDOM_NOISE_MAX);
    test_image_seed = noisy->seed;
    fresh_on(backing, 0u);
    test_image_seed = TEST_SEED;
    noise_hex = noisy->noise;
    noise_calls = 0;
    urdos_card_set_noise_source(&card, noise, NULL);
    for (r = 0; r < noisy->requests; r++) {
        CHECK_EQ_U(challenge(noisy->lengths[r] & 0xFFu), 0x9000);
        CHECK(out_is(noisy->outputs[r], noisy->lengths[r]));
        CHECK(stored_seed_is(noisy->next_seed));
    }
    CHECK_EQ_U(noise_calls, 1);                    /* asked once in a card session */
    urdos_card_reset(&card);
    CHECK_EQ_U(challenge(8u), 0x9000);
    CHECK_EQ_U(noise_calls, 2);
    urdos_card_set_noise_source(&card, NULL, NULL);
}

/* ---- a card that cannot make random numbers says so ---- */
static void test_no_numbers(void)
{
    /* No seed on the storage. */
    fresh_with(TEST_IMAGE_NO_SEED);
    CHECK_EQ_U(challenge(8u), 0x6F00);
    CHECK_EQ_U(out_len, 2);
    /* The same on a platform: its seed is the card's, and a platform without one gives no numbers. */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_NO_SEED);
    CHECK(card.platform != NULL);
    CHECK_EQ_U(challenge(8u), 0x6F00);
    CHECK_EQ_U(out_len, 2);
    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    CHECK_EQ_U(challenge(8u), 0x9000);
    /* A source that fails, or says it gave more than it was asked for: no numbers, and the seed stays. */
    fresh();
    noise_hex = "";
    noise_fails = true;
    urdos_card_set_noise_source(&card, noise, NULL);
    CHECK_EQ_U(challenge(8u), 0x6F00);
    CHECK_EQ_U(out_len, 2);
    CHECK(stored_seed_is(TEST_SEED));
    CHECK(!card.random.seeded);
    noise_fails = false;
    noise_overruns = true;
    CHECK_EQ_U(challenge(8u), 0x6F00);
    CHECK(stored_seed_is(TEST_SEED));
    noise_overruns = false;
    /* The source works again: asked again, and with nothing from it the answer is the one of the seed alone. */
    CHECK_EQ_U(challenge(8u), 0x9000);
    CHECK(out_is(sequences[0].outputs[0], 8u));
    urdos_card_set_noise_source(&card, NULL, NULL);
    /* A card without files has no seed. */
    urdos_card_init(&card, &urdos_build_features, NULL);
    urdos_card_power_on(&card);
    CHECK_EQ_U(challenge(8u), 0x6F00);
}

/*
 * ---- a seed that could not be replaced gives no numbers, and no generator is left behind ----
 * If one were, the bytes of this card session would come from a seed that is still on the
 * storage, and the next session would give them again.
 */
static void test_refused_write(void)
{
    uint8_t first[8];

    fresh();
    test_store.refuse_writes = true;
    CHECK_EQ_U(challenge(8u), 0x6400);
    CHECK_EQ_U(out_len, 2);
    CHECK(!card.random.seeded);
    test_store.refuse_writes = false;
    CHECK(stored_seed_is(TEST_SEED));
    /* The storage works again: the generator starts from the same seed as if nothing had been tried. */
    CHECK_EQ_U(challenge(8u), 0x9000);
    CHECK(out_is(sequences[0].outputs[0], 8u));
    memcpy(first, out, 8);
    CHECK(stored_seed_is(sequences[0].next_seed));
    CHECK(power_cycle());
    CHECK_EQ_U(challenge(8u), 0x9000);
    CHECK(memcmp(out, first, 8) != 0);
}

/* The same on the store, where the write is taken and the commit is what fails: from the flash's k-th operation of the command on. */
static void test_failed_commit(test_backing backing)
{
    unsigned k;
    unsigned refused = 0;

    for (k = 1; k <= 8u; k++) {
        uint8_t first[8];
        unsigned sw;

        fresh_on(backing, 0u);
        card_flash.refuse_from = card_flash.ops + k;
        sw = challenge(8u);
        card_flash.refuse_from = 0u;
        if (sw == 0x9000) {
            /* The command needed fewer operations than k: it is whole. */
            CHECK(out_is(sequences[0].outputs[0], 8u));
            CHECK(card.random.seeded);
            continue;
        }
        refused++;
        CHECK_EQ_U(sw, 0x6400);
        CHECK_EQ_U(out_len, 2);
        CHECK(!card.random.seeded);
        /* The flash works again in the same card session: the bytes are the first of the seed that is still there. */
        CHECK_EQ_U(challenge(8u), 0x9000);
        CHECK(out_is(sequences[0].outputs[0], 8u));
        memcpy(first, out, 8);
        /* The next card session does not give them again. */
        CHECK(power_cycle());
        CHECK_EQ_U(challenge(8u), 0x9000);
        CHECK(memcmp(out, first, 8) != 0);
        CHECK(!card_flash.violation);
    }
    CHECK(refused >= 2u);
}

/*
 * ---- the power cut at every flash operation of a card session's first GET CHALLENGE ----
 * Bytes that left the card never come again in the next session: either the seed they came from
 * was replaced before they left, or they did not leave.
 */
static void test_power_cut(test_backing backing)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    unsigned long total;
    unsigned long cut;
    unsigned left = 0;
    unsigned kept = 0;

    fresh_on(backing, 0u);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    card_flash.ops = 0;
    CHECK_EQ_U(challenge(8u), 0x9000);
    total = card_flash.ops;
    CHECK(total >= 2u);
    for (cut = 1; cut <= total; cut++) {
        uint8_t gone[8];
        bool data_left;
        unsigned sw;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0;
        card_flash.cut_at = cut;
        card_flash.style = CUT_PART;
        card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
        sw = challenge(8u);
        data_left = sw == 0x9000 && out_len == 10u;
        if (data_left) {
            memcpy(gone, out, 8);
        }
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        CHECK_EQ_U(challenge(8u), 0x9000);
        if (data_left) {
            left++;
            if (memcmp(out, gone, 8) == 0) {
                CHECK(false);
                printf("  GET CHALLENGE cut at operation %lu: the next card session gives the same bytes again\n", cut);
            }
        } else {
            /* Nothing left the card: the seed is the old one or the new one, and either way the card runs. */
            kept += out_is(sequences[0].outputs[0], 8u) ? 1u : 0u;
        }
        CHECK(!card_flash.violation);
    }
    /* A cut before the commit leaves the old seed, whose first bytes are the known ones. */
    CHECK(kept > 0u);
    CHECK(left + kept <= total);
}

void test_challenge(void)
{
    CHECK(sizeof(sequences) / sizeof(sequences[0]) >= 2u);
    test_conformance();
    test_command();
    test_known_answers(TEST_ON_BUFFER);
    test_known_answers(TEST_ON_STORE_PAGE);
    test_known_answers(TEST_ON_STORE_SECTOR);
    /* And on a slice of each store, the transaction its owner's. */
    test_known_answers(TEST_ON_SLICE_PAGE);
    test_known_answers(TEST_ON_SLICE_SECTOR);
    test_no_numbers();
    test_refused_write();
    test_failed_commit(TEST_ON_STORE_PAGE);
    test_failed_commit(TEST_ON_STORE_SECTOR);
    /* And on a slice of each store, the transaction its owner's. */
    test_failed_commit(TEST_ON_SLICE_PAGE);
    test_failed_commit(TEST_ON_SLICE_SECTOR);
    test_power_cut(TEST_ON_STORE_PAGE);
    test_power_cut(TEST_ON_STORE_SECTOR);
    /* And on a slice of each store, the transaction its owner's. */
    test_power_cut(TEST_ON_SLICE_PAGE);
    test_power_cut(TEST_ON_SLICE_SECTOR);
}
