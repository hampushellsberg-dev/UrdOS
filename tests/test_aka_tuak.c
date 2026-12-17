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
 * UrdOS tests: AUTHENTICATE with Tuak. The lengths the command takes are those of 3GPP TS 33.102
 * v19.1 clause 6.3.7, by TS 35.231 v19 clause 5.1; what a profile gives is TCA v3.4.1 clause
 * 8.4.2. The steps are Milenage's (tests/test_aka_milenage.c). Here: the known answers of the
 * document's test set and of the second implementation through the command, every value of
 * algorithmOptions, both key lengths, and the storage rule for an accepted number.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/aka.h"
#include "urdos/sqn.h"
#include "urdos/tuak.h"

#define USIM "A0000000871002FF49FF0589"
#define ISIM "A0000000871004FF49FF0589"
/* RAND of test set 1 of TS 35.233 v19 clause 6.3. */
#define RAND_1 "42424242424242424242424242424242"

typedef struct {
    const char *k, *rand, *sqn, *amf, *top, *topc, *f1, *f1s, *f2, *f3, *f4, *f5, *f5s;
    unsigned key_bits, mac_bits, ck_bits, ik_bits, res_bits, iterations;
} tuak_set;

static const test_tuak_shape standard_shape = { TEST_TUAK_K, TEST_TUAK_TOPC, 0x00u, 1u };

/* What the image under test runs, for the tokens made here. */
static urdos_tuak_sizes sizes;
static uint8_t key[32];
static uint8_t topc[32];

static void start(test_backing backing)
{
    fresh_on(backing, TEST_IMAGE_TUAK);
    sizes.key_len = (uint8_t)hex_bytes(test_image_tuak.key, key, sizeof(key));
    sizes.mac_len = 8u;
    sizes.res_len = (uint8_t)(4u << (test_image_tuak.options & 0x07u));
    sizes.ck_len = 16u;
    sizes.ik_len = 16u;
    sizes.iterations = test_image_tuak.iterations;
    CHECK_EQ_U(hex_bytes(test_image_tuak.topc, topc, 32), 32);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
}

/* AUTN for a number SEQ || IND and an AMF: (SQN xor AK) || AMF || MAC-A; with `plain` the anonymity key is left out. */
static void token(const uint8_t rand[16], uint64_t seq, unsigned ind, unsigned amf, bool plain, uint8_t autn[16])
{
    uint8_t sqn[6];
    uint8_t ak[6];
    uint8_t amf_bytes[2] = { (uint8_t)(amf >> 8), (uint8_t)amf };
    unsigned i;

    urdos_seq_write(sqn, (seq << URDOS_SQN_IND_BITS) | ind);
    CHECK(urdos_tuak_f2345(&sizes, key, topc, rand, NULL, NULL, NULL, ak, NULL));
    for (i = 0; i < 6u; i++) {
        autn[i] = plain ? sqn[i] : (uint8_t)(sqn[i] ^ ak[i]);
    }
    memcpy(&autn[6], amf_bytes, 2);
    CHECK(urdos_tuak_f1(&sizes, key, topc, rand, sqn, amf_bytes, &autn[8], NULL));
}

/* AUTHENTICATE in the 3G context; the status word, the answer left in `out`. */
static unsigned authenticate(const uint8_t rand[16], const uint8_t autn[16])
{
    uint8_t apdu[5 + 34] = { 0x00, 0x88, 0x00, 0x81, 0x22, 0x10 };
    unsigned sw;

    memcpy(&apdu[6], rand, 16);
    apdu[22] = 0x10;
    memcpy(&apdu[23], autn, 16);
    sw = run(apdu, sizeof(apdu));
    if ((sw & 0xFF00u) == 0x6100u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

static unsigned offer(uint64_t seq, unsigned ind)
{
    uint8_t rand[16];
    uint8_t autn[16];

    CHECK_EQ_U(hex_bytes(RAND_1, rand, 16), 16);
    token(rand, seq, ind, 0x8000u, false, autn);
    return authenticate(rand, autn);
}

/* The answer in `out` is the re-synchronisation with this number: 'DC' 0E, SQN_MS xor f5*, MAC-S over an AMF of zeros. */
static bool resync_is(const uint8_t rand[16], const uint8_t sqn[6], const uint8_t *ak_resync)
{
    static const uint8_t amf_zero[2] = { 0u, 0u };
    uint8_t ak[6];
    uint8_t expected[14];
    unsigned i;

    if (ak_resync != NULL) {
        memcpy(ak, ak_resync, 6);
    } else {
        memset(ak, 0, sizeof(ak));
    }
    for (i = 0; i < 6u; i++) {
        expected[i] = (uint8_t)(sqn[i] ^ ak[i]);
    }
    CHECK(urdos_tuak_f1(&sizes, key, topc, rand, sqn, amf_zero, NULL, &expected[6]));
    return out_len == 18u && out[0] == 0xDC && out[1] == 0x0E && memcmp(&out[2], expected, 14) == 0;
}

static bool resync_names(uint64_t seq, unsigned ind, bool plain)
{
    uint8_t rand[16];
    uint8_t sqn[6];
    uint8_t ak[6];

    CHECK_EQ_U(hex_bytes(RAND_1, rand, 16), 16);
    urdos_seq_write(sqn, (seq << URDOS_SQN_IND_BITS) | ind);
    CHECK(urdos_tuak_f2345(&sizes, key, topc, rand, NULL, NULL, NULL, NULL, ak));
    return resync_is(rand, sqn, plain ? NULL : ak);
}

/* The lengths the command takes: a MAC of 64 bits, CK and IK of 128, a RES of 128 at most. */
static bool command_shape(const tuak_set *s)
{
    return s->mac_bits == 64u && s->ck_bits == 128u && s->ik_bits == 128u && s->res_bits <= 128u;
}

/*
 * One set through the command: the image gets its key, TOPc, RES length and number of
 * applications; the token is the set's own (SQN xor f5) || AMF || f1; the answer has to be the
 * set's f2, f3 and f4. Then the token again for AUTS with the set's f5*, and the GSM context.
 */
static void known_answer(const tuak_set *s)
{
    test_tuak_shape shape;
    uint8_t rand[16], sqn[6], amf[2], f1[8], f2[16], f3[16], f4[16], f5[6], f5s[6];
    uint8_t autn[16];
    uint8_t kc[8];
    uint8_t sres[4];
    uint8_t byte = URDOS_SQN_OPTIONS_DEFAULT | URDOS_SQN_DELTA_NOT_USED | URDOS_SQN_AGE_LIMIT_NOT_USED;
    unsigned res_len = s->res_bits / 8u;
    unsigned i;

    shape.key = s->k;
    shape.topc = s->topc;
    shape.options = (uint8_t)((res_len == 4u) ? 0u : (res_len == 8u) ? 1u : 2u);
    shape.iterations = (uint8_t)s->iterations;
    test_image_tuak = shape;
    start(TEST_ON_BUFFER);
    test_image_tuak = standard_shape;
    CHECK_EQ_U(sizes.key_len, s->key_bits / 8u);
    CHECK_EQ_U(sizes.res_len, res_len);
    CHECK_EQ_U(hex_bytes(s->rand, rand, 16), 16);
    CHECK_EQ_U(hex_bytes(s->sqn, sqn, 6), 6);
    CHECK_EQ_U(hex_bytes(s->amf, amf, 2), 2);
    CHECK_EQ_U(hex_bytes(s->f1, f1, 8), 8);
    CHECK_EQ_U(hex_bytes(s->f2, f2, sizeof(f2)), res_len);
    CHECK_EQ_U(hex_bytes(s->f3, f3, 16), 16);
    CHECK_EQ_U(hex_bytes(s->f4, f4, 16), 16);
    CHECK_EQ_U(hex_bytes(s->f5, f5, 6), 6);
    CHECK_EQ_U(hex_bytes(s->f5s, f5s, 6), 6);
    /* The set's number is far from zero: the profile's delta and age limit are switched off for it. */
    CHECK(urdos_fs_object_write(&ref_fs, urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, tree.usim), URDOS_AKA_TUAK_AT_SQN_OPTIONS, &byte, 1u));
    for (i = 0; i < 6u; i++) {
        autn[i] = (uint8_t)(sqn[i] ^ f5[i]);
    }
    memcpy(&autn[6], amf, 2);
    memcpy(&autn[8], f1, 8);
    /* Kc and SRES by hand: Kc is the XOR of the halves of CK and IK, SRES that of the parts of 4 octets of RES. */
    for (i = 0; i < 8u; i++) {
        kc[i] = (uint8_t)(f3[i] ^ f3[8u + i] ^ f4[i] ^ f4[8u + i]);
    }
    for (i = 0; i < 4u; i++) {
        sres[i] = (uint8_t)(f2[i] ^ ((res_len > 4u) ? f2[4u + i] : 0u) ^ ((res_len > 8u) ? (f2[8u + i] ^ f2[12u + i]) : 0u));
    }
    CHECK_EQ_U(authenticate(rand, autn), 0x9000);
    CHECK_EQ_U(out_len, 1u + 1u + res_len + 17u + 17u + 9u + 2u);
    CHECK_EQ_U(out[0], 0xDB);
    CHECK_EQ_U(out[1], res_len);
    CHECK(memcmp(&out[2], f2, res_len) == 0);
    CHECK_EQ_U(out[2u + res_len], 0x10);
    CHECK(memcmp(&out[3u + res_len], f3, 16) == 0);
    CHECK_EQ_U(out[19u + res_len], 0x10);
    CHECK(memcmp(&out[20u + res_len], f4, 16) == 0);
    CHECK_EQ_U(out[36u + res_len], 0x08);
    CHECK(memcmp(&out[37u + res_len], kc, 8) == 0);
    /* Used up: AUTS names the set's number, concealed with the set's f5*. */
    CHECK_EQ_U(authenticate(rand, autn), 0x9000);
    CHECK(resync_is(rand, sqn, f5s));
    /* The GSM context: SRES and Kc of the same RES, CK and IK. */
    {
        uint8_t apdu[5 + 17] = { 0x00, 0x88, 0x00, 0x80, 0x11, 0x10 };

        memcpy(&apdu[6], rand, 16);
        CHECK_EQ_U(run(apdu, sizeof(apdu)), 0x610E);
        CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x0E), 0x9000);
        CHECK(out_len == 16u && out[0] == 0x04 && memcmp(&out[1], sres, 4) == 0 && out[5] == 0x08 && memcmp(&out[6], kc, 8) == 0);
    }
}

/* ---- the document's set and the second implementation's, through the command ---- */
static void test_known_answers(void)
{
    static const tuak_set conformance[] = {
#include "data/tuak_ts35233.inc"
    };
    static const tuak_set others[] = {
#include "data/tuak_custom.inc"
    };
    unsigned run_sets = 0;
    unsigned seen = 0;
    size_t i;

    /* Of the six sets of TS 35.233 v19 clause 6 one has the lengths the command takes: set 1. */
    for (i = 0; i < sizeof(conformance) / sizeof(conformance[0]); i++) {
        if (command_shape(&conformance[i])) {
            known_answer(&conformance[i]);
            run_sets++;
            CHECK_EQ_U(i, 0);
        }
    }
    CHECK_EQ_U(run_sets, 1);
    /* Of the second implementation's, six: both key lengths, every RES length, one to three applications. */
    for (i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
        if (command_shape(&others[i])) {
            known_answer(&others[i]);
            run_sets++;
            seen |= (others[i].key_bits == 128u ? 0x01u : 0x02u) | (others[i].res_bits == 32u ? 0x04u : others[i].res_bits == 64u ? 0x08u : 0x10u) |
                    (others[i].iterations == 1u ? 0x20u : others[i].iterations == 2u ? 0x40u : 0x80u);
        }
    }
    CHECK_EQ_U(run_sets, 7);
    CHECK_EQ_U(seen, 0xFF);
}

/* ---- the sequence numbers and the answers are Milenage's: accepted once, old afterwards, kept over a power cycle ---- */
static void test_accept_and_resync(test_backing backing)
{
    uint8_t rand[16];
    uint8_t autn[16];

    start(backing);
    CHECK_EQ_U(hex_bytes(RAND_1, rand, 16), 16);
    CHECK_EQ_U(offer(1u, 0u), 0x9000);
    CHECK_EQ_U(out_len, 1u + 5u + 17u + 17u + 9u + 2u);
    CHECK(memcmp(out, "\xDB\x04\x65\x7a\xcd\x64\x10", 7) == 0);    /* f2 of test set 1: RES does not depend on the number */
    CHECK_EQ_U(offer(1u, 0u), 0x9000);
    CHECK(resync_names(1u, 0u, false));
    CHECK_EQ_U(offer(9u, 5u), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);
    CHECK_EQ_U(offer(1u, 0u), 0x9000);
    CHECK(resync_names(9u, 5u, false));
    CHECK_EQ_U(offer(9u + URDOS_SQN_DELTA_DEFAULT + 1u, 7u), 0x9000);
    CHECK(resync_names(9u, 5u, false));
    CHECK_EQ_U(offer(9u + URDOS_SQN_DELTA_DEFAULT, 7u), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    /* Index 0 last took 1. Since the jump, 2 is older than the age limit (2^28) allows; 20 is within it. */
    CHECK_EQ_U(offer(2u, 0u), 0x9000);
    CHECK(resync_names(9u + URDOS_SQN_DELTA_DEFAULT, 7u, false));
    CHECK_EQ_U(offer(20u, 0u), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);
    CHECK_EQ_U(offer(9u + URDOS_SQN_DELTA_DEFAULT, 7u), 0x9000);
    CHECK(resync_names(9u + URDOS_SQN_DELTA_DEFAULT, 7u, false));

    /* A token whose MAC is not the one of its number, its AMF or its challenge: '98 62', and nothing is accepted by it. */
    token(rand, 500u, 3u, 0x8000u, false, autn);
    autn[15] ^= 0x01u;
    CHECK_EQ_U(authenticate(rand, autn), 0x9862);
    autn[15] ^= 0x01u;
    autn[7] ^= 0x01u;
    CHECK_EQ_U(authenticate(rand, autn), 0x9862);
    autn[7] ^= 0x01u;
    rand[0] ^= 0x01u;
    CHECK_EQ_U(authenticate(rand, autn), 0x9862);
    rand[0] ^= 0x01u;
    CHECK_EQ_U(authenticate(rand, autn), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);

    /* The other application still runs its own algorithm with its own key. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " ISIM), 0x9000);
    CHECK_EQ_U(run_hex("00 88 00 81 22 10 0123456789ABCDEFFEDCBA9876543210 10 C42D0E6B42578000A182E7C4270FEB48") & 0xFF00u, 0x6100);
}

/* ---- sqnOptions, the limit on commands and a storage that refuses reach Tuak as they reach Milenage ---- */
static void test_profile_rules(void)
{
    static const uint8_t limit_of_two[6] = { 0x00, 0x00, 0x02, 0x00, 0x00, 0x00 };
    urdos_object_info info = { URDOS_OBJECT_AUTH_COUNT, 0u, 0u, 0u, sizeof(limit_of_two) };
    urdos_object parameters;
    uint8_t rand[16];
    uint8_t autn[16];
    uint8_t byte;

    start(TEST_ON_BUFFER);
    CHECK_EQ_U(hex_bytes(RAND_1, rand, 16), 16);
    parameters = urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, tree.usim);
    CHECK(parameters != URDOS_OBJECT_NONE && urdos_fs_object_find(&ref_fs, URDOS_OBJECT_SQN, tree.usim) != URDOS_OBJECT_NONE);
    /* With the anonymity key not used the number of AUTN travels in clear; AUTS keeps f5* (TS 33.102 v19.1 6.3.3, 6.3.5). */
    byte = URDOS_SQN_OPTIONS_DEFAULT | URDOS_SQN_AK_NOT_USED;
    CHECK(urdos_fs_object_write(&ref_fs, parameters, URDOS_AKA_TUAK_AT_SQN_OPTIONS, &byte, 1u));
    token(rand, 3u, 1u, 0x8000u, true, autn);
    CHECK_EQ_U(authenticate(rand, autn), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);
    CHECK_EQ_U(authenticate(rand, autn), 0x9000);
    CHECK(resync_names(3u, 1u, false));
    CHECK(!resync_names(3u, 1u, true));
    token(rand, 4u, 1u, 0x8000u, false, autn);
    CHECK_EQ_U(authenticate(rand, autn), 0x9862);

    /* Parameters the card cannot run: '6F 00' in both contexts, nothing a terminal can put right. */
    start(TEST_ON_BUFFER);
    parameters = urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, tree.usim);
    {
        static const struct {
            uint16_t at;
            uint8_t bad, good;
        } faults[] = { { URDOS_AKA_TUAK_AT_KEY_LEN, 24u, 16u }, { URDOS_AKA_TUAK_AT_KEY_LEN, 0u, 16u }, { URDOS_AKA_TUAK_AT_ITERATIONS, 0u, 1u },
                       { URDOS_AKA_TUAK_AT_SQN_OPTIONS, 0x82u, 0x02u } };
        size_t i;

        for (i = 0; i < sizeof(faults) / sizeof(faults[0]); i++) {
            CHECK(urdos_fs_object_write(&ref_fs, parameters, faults[i].at, &faults[i].bad, 1u));
            CHECK_EQ_U(offer(1u, 0u), 0x6F00);
            CHECK_EQ_U(run_hex("00 88 00 80 11 10 " RAND_1), 0x6F00);
            CHECK(urdos_fs_object_write(&ref_fs, parameters, faults[i].at, &faults[i].good, 1u));
        }
    }
    CHECK_EQ_U(offer(1u, 0u), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);

    /* authCounterMax counts Tuak's commands too. */
    start(TEST_ON_BUFFER);
    info.owner = tree.mf;
    CHECK_EQ_U(urdos_fs_object_create(&ref_fs, &info, limit_of_two), URDOS_FS_OK);
    CHECK_EQ_U(offer(1u, 0u), 0x9000);
    CHECK_EQ_U(run_hex("00 88 00 80 11 10 " RAND_1), 0x610E);
    CHECK_EQ_U(offer(2u, 0u), 0x6F00);

    /* A storage that refuses the entry: no RES, and the token is fresh still when the storage works again. */
    start(TEST_ON_BUFFER);
    test_store.refuse_writes = true;
    CHECK_EQ_U(offer(1u, 0u), 0x6581);
    CHECK_EQ_U(out_len, 2);
    test_store.refuse_writes = false;
    CHECK_EQ_U(offer(1u, 0u), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);
}

static void parameters_for(uint8_t parameters[URDOS_AKA_TUAK_SIZE], unsigned key_len, unsigned iterations)
{
    memset(parameters, 0, URDOS_AKA_TUAK_SIZE);
    memset(parameters, 0xAB, 32);
    memset(&parameters[32], 0x55, 32);
    parameters[URDOS_AKA_TUAK_AT_KEY_LEN] = (uint8_t)key_len;
    parameters[URDOS_AKA_TUAK_AT_ITERATIONS] = (uint8_t)iterations;
    CHECK_EQ_U(hex_bytes("02" "000010000000" "000010000000", &parameters[URDOS_AKA_TUAK_AT_SQN_OPTIONS], 13u), 13u);
}

/*
 * ---- algorithmOptions, whole: TCA v3.4.1 clause 8.4.2 ----
 * The table transcribed here: b3 to b1 the RES size (0: 32 bits, 1: 64, 2: 128, 3: 256), b6 to
 * b4 the size of MAC-A and MAC-S (0: 64 bits, 1: 128, 2: 256), b7 the size of CK and IK (0: 128
 * bits, 1: 256), b8 RFU. All 256 values of the byte with eight key lengths and four numbers of
 * applications: the card takes what TS 33.102 v19.1 clause 6.3.7 has room for and nothing else.
 */
static void test_options_table(void)
{
    static const unsigned res_bits[8] = { 32u, 64u, 128u, 256u, 0u, 0u, 0u, 0u };
    static const unsigned mac_bits[8] = { 64u, 128u, 256u, 0u, 0u, 0u, 0u, 0u };
    static const unsigned key_lens[] = { 0u, 15u, 16u, 17u, 24u, 31u, 32u, 33u };
    static const unsigned applications[] = { 0u, 1u, 2u, 255u };
    static const uint8_t zeros[URDOS_SQN_ARRAY];
    uint8_t parameters[URDOS_AKA_TUAK_SIZE];
    uint8_t rand[16] = { 0 };
    uint8_t autn[16] = { 0 };
    uint8_t entry[6];
    uint8_t index;
    urdos_aka_vector vector;
    urdos_aka_vector untouched;
    unsigned taken_rows = 0;
    unsigned valid = 0;
    unsigned created = 0;
    unsigned options;
    size_t k;
    size_t n;

    memset(&untouched, 0xEE, sizeof(untouched));
    fresh_with(TEST_IMAGE_NO_KEYS);
    for (options = 0; options < 256u; options++) {
        unsigned res = res_bits[options & 0x07u];
        unsigned mac = mac_bits[(options >> 3) & 0x07u];
        unsigned keys = ((options & 0x40u) != 0u) ? 256u : 128u;
        bool rfu = (options & 0x80u) != 0u;
        bool taken = !rfu && mac == 64u && keys == 128u && (res == 32u || res == 64u || res == 128u);
        urdos_fs_error error;

        taken_rows += taken ? 1u : 0u;
        for (k = 0; k < sizeof(key_lens) / sizeof(key_lens[0]); k++) {
            for (n = 0; n < sizeof(applications) / sizeof(applications[0]); n++) {
                bool expected = taken && (key_lens[k] == 16u || key_lens[k] == 32u) && applications[n] >= 1u;

                parameters_for(parameters, key_lens[k], applications[n]);
                CHECK_EQ_U(urdos_aka_tuak_valid((uint8_t)options, parameters), expected);
                valid += expected ? 1u : 0u;
                if (!expected) {
                    /* What is not taken is not run either, and writes nothing. */
                    vector = untouched;
                    CHECK_EQ_U(urdos_aka_tuak_run(0u, (uint8_t)options, parameters, zeros, rand, autn, &vector, &index, entry), URDOS_AKA_UNUSABLE);
                    CHECK(!urdos_aka_tuak_derive((uint8_t)options, parameters, rand, &vector));
                    CHECK(memcmp(&vector, &untouched, sizeof(vector)) == 0);
                }
            }
        }
        /* On the file system: stored when taken, refused as a parameter and nothing left when not. */
        parameters_for(parameters, 16u, 1u);
        error = urdos_aka_create_tuak(&ref_fs, tree.usim, (uint8_t)options, parameters, zeros);
        if (taken) {
            urdos_object_info info;
            urdos_object object = urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, tree.usim);

            CHECK_EQ_U(error, URDOS_FS_OK);
            CHECK(object != URDOS_OBJECT_NONE && urdos_fs_object_info(&ref_fs, object, &info));
            CHECK(info.variant == URDOS_AKA_TUAK && info.options == options && info.size == URDOS_AKA_TUAK_SIZE);
            CHECK(urdos_fs_object_find(&ref_fs, URDOS_OBJECT_SQN, tree.usim) != URDOS_OBJECT_NONE);
            created++;
            fresh_with(TEST_IMAGE_NO_KEYS);
        } else {
            CHECK_EQ_U(error, URDOS_FS_ERR_PARAMETER);
            CHECK(urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, tree.usim) == URDOS_OBJECT_NONE);
            CHECK(urdos_fs_object_find(&ref_fs, URDOS_OBJECT_SQN, tree.usim) == URDOS_OBJECT_NONE);
        }
    }
    /* Three values of the byte, with two key lengths and three numbers of applications each. */
    CHECK_EQ_U(taken_rows, 3);
    CHECK_EQ_U(created, 3);
    CHECK_EQ_U(valid, 3u * 2u * 3u);

    /* What else creation refuses: a key of another length, no application of the permutation, rules or start values out of range. */
    parameters_for(parameters, 24u, 1u);
    CHECK_EQ_U(urdos_aka_create_tuak(&ref_fs, tree.usim, 0x00u, parameters, zeros), URDOS_FS_ERR_PARAMETER);
    parameters_for(parameters, 32u, 0u);
    CHECK_EQ_U(urdos_aka_create_tuak(&ref_fs, tree.usim, 0x00u, parameters, zeros), URDOS_FS_ERR_PARAMETER);
    parameters_for(parameters, 32u, 1u);
    parameters[URDOS_AKA_TUAK_AT_SQN_OPTIONS] = 0x12u;
    CHECK_EQ_U(urdos_aka_create_tuak(&ref_fs, tree.usim, 0x00u, parameters, zeros), URDOS_FS_ERR_PARAMETER);
    parameters_for(parameters, 32u, 1u);
    parameters[URDOS_AKA_TUAK_AT_SQN_OPTIONS + 1u] = 0x08u;                 /* a delta of more than 43 bits */
    CHECK_EQ_U(urdos_aka_create_tuak(&ref_fs, tree.usim, 0x00u, parameters, zeros), URDOS_FS_ERR_PARAMETER);
    parameters_for(parameters, 32u, 1u);
    {
        uint8_t numbers[URDOS_SQN_ARRAY];

        memset(numbers, 0, sizeof(numbers));
        numbers[6u * 31u] = 0x08u;                                           /* the last start value has 44 bits */
        CHECK_EQ_U(urdos_aka_create_tuak(&ref_fs, tree.usim, 0x00u, parameters, numbers), URDOS_FS_ERR_PARAMETER);
    }
    CHECK_EQ_U(urdos_aka_create_tuak(&ref_fs, tree.usim, 0x00u, NULL, zeros), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_aka_create_tuak(&ref_fs, tree.usim, 0x00u, parameters, NULL), URDOS_FS_ERR_PARAMETER);
    CHECK(urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, tree.usim) == URDOS_OBJECT_NONE);
    /* And a key of 256 bits with 255 applications is taken. */
    parameters_for(parameters, 32u, 255u);
    CHECK_EQ_U(urdos_aka_create_tuak(&ref_fs, tree.usim, 0x02u, parameters, zeros), URDOS_FS_OK);
    /* The plain creation function does not store Tuak: it has no room for TOPc. */
    fresh_with(TEST_IMAGE_NO_KEYS);
    CHECK_EQ_U(urdos_aka_create(&ref_fs, tree.usim, URDOS_AKA_TUAK, 0x00u, parameters, 16u), URDOS_FS_ERR_PARAMETER);
}

/*
 * ---- no RES leaves the card before its sequence number is on the flash ----
 * As for Milenage: an accepted challenge with the power cut at every flash operation of its
 * transaction is never answered with RES, and afterwards its token is fresh still or used up.
 */
static void test_power_cut(test_backing backing)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    unsigned long total;
    unsigned long cut;
    unsigned kept = 0;
    unsigned lost = 0;

    start(backing);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    card_flash.ops = 0;
    CHECK_EQ_U(offer(1u, 0u), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);
    total = card_flash.ops;
    CHECK(total >= 2u);
    for (cut = 1; cut <= total; cut++) {
        unsigned first;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle() || run_hex("00 A4 04 0C 0C " USIM) != 0x9000) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0;
        card_flash.cut_at = cut;
        card_flash.style = CUT_PART;
        card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
        first = offer(1u, 0u);
        if (first == 0x9000 && out_len > 2u && out[0] == 0xDB) {
            CHECK(false);
            printf("  AUTHENTICATE with Tuak cut at operation %lu: RES left the card although its transaction was cut\n", cut);
        }
        card_flash.cut_at = 0u;
        if (!power_cycle() || run_hex("00 A4 04 0C 0C " USIM) != 0x9000) {
            CHECK(false);
            return;
        }
        CHECK_EQ_U(offer(1u, 0u), 0x9000);
        CHECK(out[0] == 0xDC || out[0] == 0xDB);
        kept += out[0] == 0xDC;
        lost += out[0] == 0xDB;
        CHECK(!card_flash.violation);
    }
    CHECK(lost > 0u);
    CHECK_EQ_U(kept + lost, total);
}

void test_aka_tuak(void)
{
    test_image_tuak = standard_shape;
    test_known_answers();
    test_accept_and_resync(TEST_ON_BUFFER);
    test_accept_and_resync(TEST_ON_STORE_PAGE);
    test_accept_and_resync(TEST_ON_STORE_SECTOR);
    /* And on a slice of each store, the transaction its owner's. */
    test_accept_and_resync(TEST_ON_SLICE_PAGE);
    test_accept_and_resync(TEST_ON_SLICE_SECTOR);
    test_profile_rules();
    test_options_table();
    test_power_cut(TEST_ON_STORE_PAGE);
    test_power_cut(TEST_ON_STORE_SECTOR);
    /* And on a slice of each store, the transaction its owner's. */
    test_power_cut(TEST_ON_SLICE_PAGE);
    test_power_cut(TEST_ON_SLICE_SECTOR);
}
