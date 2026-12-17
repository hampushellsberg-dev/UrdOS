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
 * UrdOS (row A424): the masked inverse cipher and modes of core/src/crypto_mask.c, what the users of long-term
 * AES keys call (urdos_mask_aes_*), the nesting of mask sources, and the command frame that arms the card's
 * own (core/src/card.c). Held to FIPS 197 Appendix B decrypted, SP 800-38A Appendix F.2's six CBC examples
 * (tests/data/aes_cbc_sp800_38a.inc, read by tests/aes_sp800_38a_vectors.py and checked there against the
 * cryptography package) and the library's AES, CBC and CMAC on random keys and lengths; the inside by the
 * round keys' masks; a failed draw by the answer of the command and what it left on the storage.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/crypto.h"
#include "urdos/mask.h"
#include "urdos/toolkit.h"

static uint64_t state = 0xD1B54A32D192ED03u;
static unsigned calls_a;
static unsigned calls_b;

static void fill(uint8_t *into, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        into[i] = (uint8_t)((state * 0x2545F4914F6CDD1Du) >> 56);
    }
}

static bool source_a(void *context, uint8_t *into, size_t len)
{
    (void)context;
    calls_a++;
    fill(into, len);
    return true;
}

static bool source_b(void *context, uint8_t *into, size_t len)
{
    (void)context;
    calls_b++;
    fill(into, len);
    return true;
}

static bool source_fails(void *context, uint8_t *into, size_t len)
{
    (void)context;
    memset(into, 0x5A, len);
    return false;
}

static bool all_zero(const uint8_t *p, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        if (p[i] != 0u) {
            return false;
        }
    }
    return true;
}

static const struct {
    const char *key;
    const char *words;
} unused_expansions[] = {
#include "data/aes_fips197.inc"
};

static const struct {
    const char *key;
    const char *iv;
    const char *plain;
    const char *cipher;
} cbc_examples[] = {
#include "data/aes_cbc_sp800_38a.inc"
};

/* FIPS 197 Appendix B's output deciphered under masks that change from run to run: Appendix B's input every time. */
static void test_inverse_fips197(void)
{
    uint8_t key[16], in[16], out_want[16], ct[16], in_mask[16], out_mask[16], made[16];
    unsigned run;
    unsigned j;

    (void)unused_expansions;
    CHECK_EQ_U(hex_bytes(FIPS197_B_KEY, key, 16), 16);
    CHECK_EQ_U(hex_bytes(FIPS197_B_INPUT, out_want, 16), 16);
    CHECK_EQ_U(hex_bytes(FIPS197_B_OUTPUT, in, 16), 16);
    urdos_mask_arm(source_a, NULL);
    for (run = 0; run < 8u; run++) {
        urdos_aes_masked aes;

        fill(in_mask, 16u);
        fill(out_mask, 16u);
        for (j = 0; j < 16u; j++) {
            ct[j] = (uint8_t)(in[j] ^ in_mask[j]);
        }
        CHECK(urdos_aes_masked_set_key_decrypt(&aes, key, 16u));
        /* A decryption schedule does not encrypt, nor an encryption one decrypt. */
        CHECK(!urdos_aes_masked_encrypt(&aes, ct, in_mask, made, out_mask));
        CHECK(urdos_aes_masked_decrypt(&aes, ct, in_mask, made, out_mask));
        for (j = 0; j < 16u; j++) {
            made[j] ^= out_mask[j];
        }
        CHECK(memcmp(made, out_want, 16) == 0);
        CHECK(urdos_aes_masked_set_key(&aes, key, 16u));
        CHECK(!urdos_aes_masked_decrypt(&aes, ct, in_mask, made, out_mask));
        urdos_aes_masked_clear(&aes);
    }
    urdos_mask_disarm();
}

/* 150 random keys of the three lengths: the masked inverse cipher against the library's, in place and not. */
static void test_inverse_against_library(void)
{
    static const size_t lengths[3] = { 16u, 24u, 32u };
    unsigned n;

    urdos_mask_arm(source_a, NULL);
    for (n = 0; n < 150u; n++) {
        urdos_aes plain;
        urdos_aes_masked aes;
        uint8_t key[32], in[16], in_mask[16], out_mask[16], masked_in[16], made[16], want[16];
        size_t len = lengths[n % 3u];
        unsigned j;

        fill(key, sizeof(key));
        fill(in, 16u);
        fill(in_mask, 16u);
        fill(out_mask, 16u);
        CHECK(urdos_aes_set_key(&plain, key, len, true) && urdos_aes_block(&plain, in, want));
        CHECK(urdos_aes_masked_set_key_decrypt(&aes, key, len));
        for (j = 0; j < 16u; j++) {
            masked_in[j] = (uint8_t)(in[j] ^ in_mask[j]);
        }
        CHECK(urdos_aes_masked_decrypt(&aes, masked_in, in_mask, n % 2u ? masked_in : made, out_mask));
        if (n % 2u) {
            memcpy(made, masked_in, 16u);
        }
        for (j = 0; j < 16u; j++) {
            made[j] ^= out_mask[j];
        }
        CHECK(memcmp(made, want, 16) == 0);
        urdos_aes_clear(&plain);
        urdos_aes_masked_clear(&aes);
    }
    urdos_mask_disarm();
}

/*
 * The inside of a decryption schedule: each round key under the mask the inverse round expects (m for round Nr, mo xor
 * the row's mask for Nr - 1 to 1, mo for 0) is the same for two draws, and the round key as kept is not; the table is
 * InvS(x xor m) xor mo at every position.
 */
static uint8_t inverse_target(const urdos_aes_masked *aes, unsigned round, unsigned j)
{
    if (round == aes->rounds) {
        return aes->m;
    }
    return (round == 0u) ? aes->mo : (uint8_t)(aes->mo ^ aes->mrow[j % 4u]);
}

static void test_inverse_inside(void)
{
    static const size_t lengths[3] = { 16u, 24u, 32u };
    static const uint8_t SBOX_0_TO_3[4] = { 0x63u, 0x7Cu, 0x77u, 0x7Bu };
    unsigned n;

    urdos_mask_arm(source_a, NULL);
    for (n = 0; n < 3u; n++) {
        urdos_aes_masked one;
        urdos_aes_masked two;
        uint8_t key[32];
        unsigned r;
        unsigned j;
        unsigned x;
        bool differs = false;

        fill(key, sizeof(key));
        CHECK(urdos_aes_masked_set_key_decrypt(&one, key, lengths[n]));
        CHECK(urdos_aes_masked_set_key_decrypt(&two, key, lengths[n]));
        CHECK(one.decrypt && one.rounds == lengths[n] / 4u + 6u);
        for (r = 0; r <= one.rounds; r++) {
            for (j = 0; j < 16u; j++) {
                CHECK_EQ_U(one.rk[r][j] ^ inverse_target(&one, r, j), two.rk[r][j] ^ inverse_target(&two, r, j));
                differs = differs || one.rk[r][j] != two.rk[r][j];
            }
        }
        CHECK(differs);
        /* InvS(S(x)) = x for the first four rows of Table 4, wherever the masks put them. */
        for (x = 0; x < 4u; x++) {
            CHECK_EQ_U(one.sbox[(uint8_t)(SBOX_0_TO_3[x] ^ one.m)], x ^ one.mo);
        }
        urdos_aes_masked_clear(&one);
        urdos_aes_masked_clear(&two);
    }
    urdos_mask_disarm();
}

/* SP 800-38A F.2.1 to F.2.6, both directions, in place and not; one draw of 6 + the key's length + 16 octets per call. */
static void test_cbc_examples(void)
{
    unsigned n;

    urdos_mask_arm(source_a, NULL);
    for (n = 0; n < sizeof(cbc_examples) / sizeof(cbc_examples[0]); n++) {
        uint8_t key[32], iv[16], plain[64], cipher[64], made[64];
        size_t key_len = hex_bytes(cbc_examples[n].key, key, sizeof(key));
        uint32_t before;

        CHECK_EQ_U(hex_bytes(cbc_examples[n].iv, iv, 16), 16);
        CHECK_EQ_U(hex_bytes(cbc_examples[n].plain, plain, 64), 64);
        CHECK_EQ_U(hex_bytes(cbc_examples[n].cipher, cipher, 64), 64);
        before = urdos_mask_drawn();
        CHECK(urdos_aes_masked_cbc(key, key_len, false, iv, plain, 64u, made));
        CHECK_EQ_U(urdos_mask_drawn() - before, 6u + key_len + 16u);
        CHECK(memcmp(made, cipher, 64) == 0);
        CHECK(urdos_aes_masked_cbc(key, key_len, true, iv, made, 64u, made));
        CHECK(memcmp(made, plain, 64) == 0);
        memcpy(made, plain, 64u);
        CHECK(urdos_aes_masked_cbc(key, key_len, false, iv, made, 64u, made));
        CHECK(memcmp(made, cipher, 64) == 0);
        CHECK(urdos_aes_masked_cbc(key, key_len, true, iv, cipher, 64u, made));
        CHECK(memcmp(made, plain, 64) == 0);
    }
    CHECK_EQ_U(sizeof(cbc_examples) / sizeof(cbc_examples[0]), 3);
    urdos_mask_disarm();
}

/* The modes against the library's on random keys, lengths and MAC lengths; the draws of each call counted. */
static void test_modes_against_library(void)
{
    static const size_t lengths[3] = { 16u, 24u, 32u };
    unsigned n;

    urdos_mask_arm(source_a, NULL);
    for (n = 0; n < 120u; n++) {
        uint8_t key[32], msg[80], want[80], made[80], mac_want[16], mac_made[16];
        size_t key_len = lengths[n % 3u];
        size_t len = (size_t)(n % 6u) * 16u;
        size_t mac_in = n % 75u;
        size_t mac_len = 1u + n % 16u;
        uint32_t before;

        fill(key, sizeof(key));
        fill(msg, sizeof(msg));
        CHECK(urdos_aes_cbc(key, key_len, n % 2u == 1u, msg, len, want));
        before = urdos_mask_drawn();
        CHECK(urdos_aes_masked_cbc(key, key_len, n % 2u == 1u, NULL, msg, len, made));
        CHECK_EQ_U(urdos_mask_drawn() - before, 6u + key_len + 16u);
        CHECK(len == 0u || memcmp(made, want, len) == 0);
        CHECK(urdos_aes_cmac(key, key_len, msg, mac_in, mac_want, mac_len));
        before = urdos_mask_drawn();
        CHECK(urdos_aes_masked_cmac(key, key_len, msg, mac_in, mac_made, mac_len));
        CHECK_EQ_U(urdos_mask_drawn() - before, 6u + key_len + 32u);
        CHECK(memcmp(mac_made, mac_want, mac_len) == 0);
        {
            urdos_aes plain;

            CHECK(urdos_aes_set_key(&plain, key, key_len, n % 2u == 0u) && urdos_aes_block(&plain, msg, want));
            urdos_aes_clear(&plain);
            CHECK(urdos_aes_masked_block(key, key_len, n % 2u == 0u, msg, made));
            CHECK(memcmp(made, want, 16) == 0);
        }
    }
    urdos_mask_disarm();
}

/* What each function refuses, and what it leaves when a draw fails: nothing. */
static void test_mode_refusals(void)
{
    uint8_t key[32], msg[48], buf[48], mac[16];

    fill(key, sizeof(key));
    fill(msg, sizeof(msg));
    /* Nothing armed: no masks, no answer. */
    CHECK(!urdos_mask_armed());
    CHECK(!urdos_aes_masked_cbc(key, 16u, false, NULL, msg, 16u, buf));
    CHECK(!urdos_aes_masked_cmac(key, 16u, msg, 16u, mac, 16u));
    CHECK(!urdos_aes_masked_block(key, 16u, false, msg, buf));
    urdos_mask_arm(source_a, NULL);
    CHECK(!urdos_aes_masked_cbc(key, 15u, false, NULL, msg, 16u, buf));
    CHECK(!urdos_aes_masked_cbc(key, 16u, false, NULL, msg, 17u, buf));
    CHECK(!urdos_aes_masked_cbc(NULL, 16u, false, NULL, msg, 16u, buf));
    CHECK(!urdos_aes_masked_cbc(key, 16u, true, NULL, NULL, 16u, buf));
    CHECK(urdos_aes_masked_cbc(key, 16u, true, NULL, NULL, 0u, NULL));
    CHECK(!urdos_aes_masked_cmac(key, 16u, msg, 16u, mac, 0u));
    CHECK(!urdos_aes_masked_cmac(key, 16u, msg, 16u, mac, 17u));
    CHECK(!urdos_aes_masked_cmac(key, 20u, msg, 16u, mac, 16u));
    CHECK(!urdos_aes_masked_cmac(key, 16u, NULL, 1u, mac, 16u));
    CHECK(!urdos_aes_masked_block(key, 33u, true, msg, buf));
    urdos_mask_disarm();
    /* A source that fails: false, and the CBC's output wiped. */
    urdos_mask_arm(source_fails, NULL);
    memset(buf, 0xEE, sizeof(buf));
    CHECK(!urdos_aes_masked_cbc(key, 16u, false, NULL, msg, 48u, buf));
    CHECK(all_zero(buf, sizeof(buf)));
    CHECK(!urdos_aes_masked_cmac(key, 16u, msg, 48u, mac, 16u));
    CHECK(!urdos_mask_aes_cbc(key, 16u, true, msg, 48u, buf));
    CHECK(!urdos_mask_aes_cmac(key, 16u, msg, 48u, mac, 16u));
    CHECK(!urdos_mask_aes_block(key, 16u, false, msg, buf));
    urdos_mask_disarm();
}

/* What the users call: masked when armed, the library's otherwise, a plain run counted only when masking is enabled. */
static void test_users_wrappers(void)
{
    uint8_t key[32], msg[64], want[64], made[64], mac_want[16], mac_made[16];
    bool initial = urdos_mask_enabled();
    uint32_t plain;
    uint32_t drawn;

    fill(key, sizeof(key));
    fill(msg, sizeof(msg));
    CHECK(urdos_aes_cbc(key, 32u, false, msg, 64u, want));
    CHECK(urdos_aes_cmac(key, 32u, msg, 64u, mac_want, 16u));
    urdos_mask_set_enabled(false);
    plain = urdos_mask_plain();
    CHECK(urdos_mask_aes_cbc(key, 32u, false, msg, 64u, made) && memcmp(made, want, 64) == 0);
    CHECK_EQ_U(urdos_mask_plain() - plain, 0);
    urdos_mask_set_enabled(true);
    drawn = urdos_mask_drawn();
    CHECK(urdos_mask_aes_cbc(key, 32u, false, msg, 64u, made) && memcmp(made, want, 64) == 0);
    CHECK(urdos_mask_aes_cmac(key, 32u, msg, 64u, mac_made, 16u) && memcmp(mac_made, mac_want, 16) == 0);
    CHECK(urdos_mask_aes_block(key, 32u, false, msg, made) && memcmp(made, want, 16) == 0);
    urdos_mask_aes_plain_noted();
    CHECK_EQ_U(urdos_mask_plain() - plain, 4);
    CHECK_EQ_U(urdos_mask_drawn() - drawn, 0);
    urdos_mask_arm(source_a, NULL);
    plain = urdos_mask_plain();
    CHECK(urdos_mask_aes_cbc(key, 32u, false, msg, 64u, made) && memcmp(made, want, 64) == 0);
    CHECK(urdos_mask_aes_cbc(key, 32u, true, want, 64u, made) && memcmp(made, msg, 64) == 0);
    CHECK(urdos_mask_aes_cmac(key, 32u, msg, 64u, mac_made, 16u) && memcmp(mac_made, mac_want, 16) == 0);
    CHECK(urdos_mask_aes_block(key, 32u, false, msg, made) && memcmp(made, want, 16) == 0);
    CHECK_EQ_U(urdos_mask_plain() - plain, 0);
    CHECK_EQ_U(urdos_mask_drawn() - drawn, 3u * (6u + 32u + 16u) + (6u + 32u + 32u));
    urdos_mask_disarm();
    urdos_mask_set_enabled(initial);
}

/* A level that arms inside another gives the outer source back (push and pop), however deep; arm and disarm stay flat. */
static void test_nesting(void)
{
    uint8_t octets[4];
    urdos_mask_saved first;
    urdos_mask_saved second;
    urdos_mask_saved third;

    calls_a = 0u;
    calls_b = 0u;
    urdos_mask_disarm();
    urdos_mask_push(source_a, NULL, &first);
    CHECK(first.source == NULL);
    urdos_mask_push(source_b, NULL, &second);
    CHECK(second.source == source_a);
    CHECK(urdos_mask_draw(octets, sizeof(octets)));
    CHECK_EQ_U(calls_b, 1);
    urdos_mask_push(source_fails, NULL, &third);
    CHECK(!urdos_mask_draw(octets, sizeof(octets)));
    urdos_mask_pop(&third);
    CHECK(third.source == NULL);
    CHECK(urdos_mask_draw(octets, sizeof(octets)));
    CHECK_EQ_U(calls_b, 2);
    urdos_mask_pop(&second);
    CHECK(urdos_mask_armed());
    CHECK(urdos_mask_draw(octets, sizeof(octets)));
    CHECK_EQ_U(calls_a, 1);
    urdos_mask_pop(&first);
    CHECK(!urdos_mask_armed());
    CHECK(!urdos_mask_draw(octets, sizeof(octets)));
    /* arm replaces and disarm clears, as before: one disarm leaves none whatever was armed. */
    urdos_mask_arm(source_a, NULL);
    urdos_mask_arm(source_b, NULL);
    urdos_mask_disarm();
    CHECK(!urdos_mask_armed());
}

/* The command frame (core/src/card.c): INITIALIZE UPDATE to the MNO-SD draws masks and runs no long-term key plain. */
static bool failing_noise(void *context, uint8_t *into, size_t cap, size_t *got)
{
    (void)context;
    (void)into;
    (void)cap;
    *got = 0u;
    return false;
}

/*
 * The MNO-SD of the reference image with its SCP03 key set '30' (as tests/test_domain.c opens it): the terminal declares
 * an LPA first (TERMINAL CAPABILITY), SELECT, INITIALIZE UPDATE with a host challenge, its answer fetched.
 */
static unsigned initialize_update(void)
{
    unsigned sw;
    char get[16];

    CHECK_EQ_U(run_hex("80AA000005A903830107"), 0x9000u);
    sw = run_hex("00A4040008" TEST_MNO_SD);
    CHECK(sw == 0x9000u || (sw & 0xFF00u) == 0x6100u);
    sw = run_hex("8050300008" "0102030405060708");
    if ((sw & 0xFF00u) == 0x6100u) {
        snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
        sw = run_hex(get);
    }
    return sw;
}

static void test_command_frame(void)
{
    bool initial = urdos_mask_enabled();
    uint32_t drawn;
    uint32_t plain;
    uint8_t masked[64];
    size_t masked_len;

    urdos_mask_set_enabled(true);
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    drawn = urdos_mask_drawn();
    plain = urdos_mask_plain();
    CHECK_EQ_U(initialize_update(), 0x9000u);
    /* The card's challenge, the session keys and the cryptogram: Key-ENC and Key-MAC masked (core/src/scp03.c derive). */
    CHECK(urdos_mask_drawn() - drawn >= 3u * (6u + 16u + 32u));
    CHECK_EQ_U(urdos_mask_plain() - plain, 0);
    CHECK(!urdos_mask_armed());
    masked_len = out_len;
    memcpy(masked, out, out_len < sizeof(masked) ? out_len : sizeof(masked));
    /* The same unmasked: the same answer (the card's challenge drawn before any mask), and nothing drawn. */
    urdos_mask_set_enabled(false);
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    drawn = urdos_mask_drawn();
    CHECK_EQ_U(initialize_update(), 0x9000u);
    CHECK_EQ_U(urdos_mask_drawn() - drawn, 0);
    CHECK(out_len == masked_len && memcmp(out, masked, out_len) == 0);
    /*
     * The generator in its error state (the source of noise fails at the session's first draw): the command answers
     * '6F 00', not a refusal of its own, and no session; with the source back the card answers as before.
     */
    urdos_mask_set_enabled(true);
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    urdos_card_set_noise_source(&card, failing_noise, NULL);
    CHECK_EQ_U(initialize_update(), 0x6F00u);
    CHECK_EQ_U(out_len, 2);
    CHECK(!urdos_mask_armed());
    urdos_card_set_noise_source(&card, NULL, NULL);
    CHECK_EQ_U(initialize_update(), 0x9000u);
    CHECK(out_len == masked_len && memcmp(out, masked, out_len) == 0);
    /* A flash that refuses while the card stays powered: the seed the masks were drawn with is not kept, the command does
     * not hold, '64 00', and the next one goes through. */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    CHECK_EQ_U(run_hex("80AA000005A903830107"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    card_flash.ops = 0;
    card_flash.refuse_from = 1u;
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x6400u);
    card_flash.refuse_from = 0u;
    CHECK_EQ_U(initialize_update(), 0x9000u);
    urdos_mask_set_enabled(initial);
}

/*
 * The work after a command's commit (core/src/card.c after_random): a toolkit application's turn that runs a long-term
 * key, on a card whose generator is not yet instantiated, so that the draw replaces the stored seed in a transaction of
 * its own. The key runs masked, the answer is the library's, no transaction is left open; with the generator failing the
 * run fails and nothing runs unmasked (run() holds every command to that).
 */
static bool app_armed;
static unsigned app_runs;
static bool app_ok;
static bool app_same;

static void app_run(urdos_card *c)
{
    static const uint8_t key[16] = { 0x2Bu, 0x7Eu, 0x15u, 0x16u, 0x28u, 0xAEu, 0xD2u, 0xA6u,
                                     0xABu, 0xF7u, 0x15u, 0x88u, 0x09u, 0xCFu, 0x4Fu, 0x3Cu };
    uint8_t in[16] = { 0x6Bu, 0xC1u, 0xBEu, 0xE2u };
    uint8_t masked[16];
    uint8_t plain[16];
    urdos_aes aes;

    (void)c;
    if (!app_armed) {
        return;
    }
    memset(&aes, 0, sizeof(aes));
    app_runs++;
    app_ok = urdos_mask_aes_block(key, sizeof(key), false, in, masked);
    app_same = app_ok && urdos_aes_set_key(&aes, key, sizeof(key), false) && urdos_aes_block(&aes, in, plain) &&
               memcmp(masked, plain, sizeof(plain)) == 0;
    urdos_aes_clear(&aes);
}

static const urdos_toolkit_application app = { 0x7Eu, NULL, 0u, 0u, NULL, NULL, NULL, NULL, app_run, NULL, NULL };
static const urdos_toolkit_application *const app_list[] = { &app, NULL };

/* `failing`: 0 the generator works, 1 its noise fails, 2 the flash refuses the new seed while the card stays powered. */
static void after_command_turn(unsigned failing)
{
    char profile[200];
    unsigned i;

    app_armed = false;
    app_runs = 0u;
    app_ok = false;
    app_same = false;
    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    urdos_toolkit_applications = app_list;
    if (failing == 1u) {
        urdos_card_set_noise_source(&card, failing_noise, NULL);
    }
    /* The runtime's own SET UP EVENT LIST played first; the application's turn from the next command on. */
    test_profile_with(profile, sizeof(profile), 4u, 0x00u, 0x00u);
    CHECK_EQ_U(run_profile(profile) & 0xFF00u, 0x9000u);
    CHECK(!card.random.seeded);
    app_armed = true;
    if (failing == 2u) {
        card_flash.refuse_from = card_flash.ops + 1u;
    }
    for (i = 0u; i < 4u && app_runs == 0u; i++) {
        (void)run_hex("80F2000000");
    }
    card_flash.refuse_from = 0u;
    CHECK(app_runs > 0u);
    CHECK(card.platform != NULL && !card.platform->tx.open);
    if (failing != 0u) {
        /* No mask, no run; and a generator whose new seed is not on the storage goes (after_random). */
        CHECK(!app_ok);
        CHECK(!card.random.seeded);
        urdos_card_set_noise_source(&card, NULL, NULL);
    } else {
        CHECK(app_ok && app_same);
        CHECK(card.random.seeded);
    }
}

static void test_after_command(void)
{
    const urdos_toolkit_application *const *default_apps = urdos_toolkit_applications;
    bool initial = urdos_mask_enabled();
    uint32_t drawn;

    urdos_mask_set_enabled(true);
    drawn = urdos_mask_drawn();
    after_command_turn(0u);
    CHECK(urdos_mask_drawn() - drawn >= 6u + 16u + 16u);
    after_command_turn(1u);
    after_command_turn(2u);
    urdos_toolkit_applications = default_apps;
    urdos_mask_set_enabled(initial);
}

void test_mask_users(void)
{
    urdos_mask_disarm();
    test_inverse_fips197();
    test_inverse_against_library();
    test_inverse_inside();
    test_cbc_examples();
    test_modes_against_library();
    test_mode_refusals();
    test_users_wrappers();
    test_nesting();
    test_command_frame();
    test_after_command();
}
