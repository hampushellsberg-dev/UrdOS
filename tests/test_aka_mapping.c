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
 * UrdOS tests: authentication parameters mapped from another application. TCA v3.4.1 clause
 * 8.4.2, mappingParameter: the algorithm and the key are the source's, and b3 b2 of
 * mappingOptions say whether the rules for sequence numbers, the start values or the array
 * itself are shared as well. Each test here tells two of the four codes apart, or one reading
 * of the clause from another.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/aka.h"
#include "urdos/milenage.h"
#include "urdos/sqn.h"
#include "urdos/tuak.h"

#define USIM "A0000000871002FF49FF0589"
#define ISIM "A0000000871004FF49FF0589"
#define RAND_1 "23553cbe9637a89d218ae64dae47bf35"
#define DEFAULT_RULES "02" "000010000000" "000010000000"

/* The key the tokens are made with: the USIM's Milenage key unless a test says otherwise. */
static uint8_t key[16];
static uint8_t opc[16];

static void use_key(const char *k, const char *o)
{
    CHECK_EQ_U(hex_bytes(k, key, 16), 16);
    CHECK_EQ_U(hex_bytes(o, opc, 16), 16);
}

static void token(const uint8_t rand[16], uint64_t seq, unsigned ind, bool plain, uint8_t autn[16])
{
    static const uint8_t amf[2] = { 0x80u, 0x00u };
    uint8_t sqn[6];
    uint8_t ak[6];
    unsigned i;

    urdos_seq_write(sqn, (seq << URDOS_SQN_IND_BITS) | ind);
    CHECK(urdos_milenage_f2345(key, opc, &urdos_milenage_default, rand, NULL, NULL, NULL, ak, NULL));
    for (i = 0; i < 6u; i++) {
        autn[i] = plain ? sqn[i] : (uint8_t)(sqn[i] ^ ak[i]);
    }
    memcpy(&autn[6], amf, 2);
    CHECK(urdos_milenage_f1(key, opc, &urdos_milenage_default, rand, sqn, amf, &autn[8], NULL));
}

static unsigned authenticate(const uint8_t autn[16])
{
    uint8_t apdu[5 + 34] = { 0x00, 0x88, 0x00, 0x81, 0x22, 0x10 };
    unsigned sw;

    CHECK_EQ_U(hex_bytes(RAND_1, &apdu[6], 16), 16);
    apdu[22] = 0x10;
    memcpy(&apdu[23], autn, 16);
    sw = run(apdu, sizeof(apdu));
    if ((sw & 0xFF00u) == 0x6100u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

/* A token for SEQ under an index, offered to the application that is selected; 'DB' fresh, 'DC' not, else the status word. */
static unsigned offer_as(uint64_t seq, unsigned ind, bool plain)
{
    uint8_t rand[16];
    uint8_t autn[16];
    unsigned sw;

    CHECK_EQ_U(hex_bytes(RAND_1, rand, 16), 16);
    token(rand, seq, ind, plain, autn);
    sw = authenticate(autn);
    return (sw == 0x9000u && out_len > 2u) ? out[0] : sw;
}

static unsigned offer(uint64_t seq, unsigned ind)
{
    return offer_as(seq, ind, false);
}

/* The number AUTS in `out` names, for an anonymity key in use. */
static uint64_t auts_number(void)
{
    uint8_t rand[16];
    uint8_t ak[6];
    uint8_t sqn[6];
    unsigned i;

    CHECK_EQ_U(hex_bytes(RAND_1, rand, 16), 16);
    CHECK(urdos_milenage_f2345(key, opc, &urdos_milenage_default, rand, NULL, NULL, NULL, NULL, ak));
    for (i = 0; i < 6u; i++) {
        sqn[i] = (uint8_t)(out[2u + i] ^ ak[i]);
    }
    return urdos_seq_read(sqn);
}

static void in_usim(void)
{
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
}

static void in_isim(void)
{
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " ISIM), 0x9000);
}

static uint8_t start_values[URDOS_SQN_ARRAY];
static uint8_t other_values[URDOS_SQN_ARRAY];

/* An array whose every entry starts at `seq`. */
static const uint8_t *all_at(uint8_t *array, uint64_t seq)
{
    unsigned i;

    for (i = 0; i < URDOS_SQN_ENTRIES; i++) {
        urdos_seq_write(&array[i * URDOS_SQN_LEN], seq);
    }
    return array;
}

/* The ISIM mapped from a USIM with Milenage, on a storage, with the layout given. */
static void isim_from_usim(test_backing backing, uint8_t options, const uint8_t *rules, const uint8_t *array, const uint8_t *source_array,
                           const char *source_rules)
{
    test_aka_layout layout = { TEST_AKA_MILENAGE, TEST_AKA_MAPPED, 0u, NULL, NULL, NULL, NULL };

    layout.mapping_options = options;
    layout.mapping_rules = rules;
    layout.mapping_array = array;
    layout.source_array = source_array;
    layout.source_rules = source_rules;
    test_image_aka = layout;
    fresh_on(backing, TEST_IMAGE_AKA_LAYOUT);
    use_key(TEST_MILENAGE_K, TEST_MILENAGE_OPC);
}

/* ---- first without a mapping: an ISIM with Milenage of its own answers as an ISIM does ---- */
static void test_isim_with_its_own(void)
{
    static const test_aka_layout layout = { TEST_AKA_TEST, TEST_AKA_MILENAGE, 0u, NULL, NULL, NULL, NULL };
    uint8_t rand[16];
    uint8_t res[8], ck[16], ik[16];

    test_image_aka = layout;
    fresh_with(TEST_IMAGE_AKA_LAYOUT);
    use_key(TEST_ISIM_MILENAGE_K, TEST_ISIM_MILENAGE_OPC);
    CHECK_EQ_U(hex_bytes(RAND_1, rand, 16), 16);
    CHECK(urdos_milenage_f2345(key, opc, &urdos_milenage_default, rand, res, ck, ik, NULL, NULL));
    in_isim();
    /* 'DB', RES, CK, IK and no Kc: service 27 is a USIM's (TS 31.102 v19.5 clause 7.1.2.1, note). */
    CHECK_EQ_U(offer(1u, 0u), 0xDB);
    CHECK_EQ_U(out_len, 1u + 9u + 17u + 17u + 2u);
    CHECK(out[1] == 0x08 && memcmp(&out[2], res, 8) == 0 && out[10] == 0x10 && memcmp(&out[11], ck, 16) == 0 && out[27] == 0x10 &&
          memcmp(&out[28], ik, 16) == 0);
    CHECK_EQ_U(offer(1u, 0u), 0xDC);
    CHECK_EQ_U(auts_number(), (1u << URDOS_SQN_IND_BITS) | 0u);
    /* An ISIM has no GSM context. */
    CHECK_EQ_U(run_hex("00 88 00 80 11 10 " RAND_1), 0x6A86);
    /* The USIM runs its own algorithm still, and a token for the ISIM's key is none there. */
    in_usim();
    CHECK_EQ_U(offer(2u, 0u), 0x9862);
}

/* ---- code 11: the source's array. Code 01: an array of its own that starts as the source's ---- */
static void test_array_shared_or_not(test_backing backing)
{
    urdos_object_info info;
    urdos_object object;
    uint8_t content[URDOS_AKA_MAPPED_SIZE];

    /* 11: what the source accepted is old for the mapped application, and the other way round. */
    isim_from_usim(backing, URDOS_AKA_MAP_RULES_AND_ARRAY, NULL, NULL, NULL, NULL);
    in_usim();
    CHECK_EQ_U(offer(5u, 0u), 0xDB);
    CHECK_EQ_U(out_len, 1u + 9u + 17u + 17u + 9u + 2u);           /* the USIM's answer carries Kc */
    in_isim();
    CHECK_EQ_U(offer(5u, 0u), 0xDC);
    CHECK_EQ_U(auts_number(), (5u << URDOS_SQN_IND_BITS) | 0u);
    CHECK_EQ_U(offer(6u, 0u), 0xDB);
    CHECK_EQ_U(out_len, 1u + 9u + 17u + 17u + 2u);                /* the ISIM's does not, with the same key */
    in_usim();
    CHECK_EQ_U(offer(6u, 0u), 0xDC);
    CHECK_EQ_U(auts_number(), (6u << URDOS_SQN_IND_BITS) | 0u);
    /* It is on the storage, in the source's array. */
    CHECK(power_cycle());
    in_isim();
    CHECK_EQ_U(offer(6u, 0u), 0xDC);
    CHECK_EQ_U(offer(7u, 0u), 0xDB);
    /* The mapped application has no array, and its object names the USIM for the key and for the array. */
    CHECK(urdos_fs_object_find(&ref_fs, URDOS_OBJECT_SQN, tree.isim) == URDOS_OBJECT_NONE);
    object = urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, tree.isim);
    CHECK(object != URDOS_OBJECT_NONE && urdos_fs_object_info(&ref_fs, object, &info) && urdos_fs_object_read(&ref_fs, object, content, sizeof(content)));
    CHECK(info.variant == URDOS_AKA_MAPPED && info.options == URDOS_AKA_MAP_RULES_AND_ARRAY && info.size == URDOS_AKA_MAPPED_SIZE);
    CHECK_EQ_U(((unsigned)content[0] << 8) | content[1], tree.usim);
    CHECK_EQ_U(((unsigned)content[2] << 8) | content[3], tree.usim);
    {
        uint8_t rules[URDOS_AKA_RULES_LEN];

        CHECK_EQ_U(hex_bytes(DEFAULT_RULES, rules, sizeof(rules)), sizeof(rules));
        CHECK(memcmp(&content[4], rules, sizeof(rules)) == 0);
    }

    /* 01: an array of its own. What the source accepted is fresh for the mapped application. */
    isim_from_usim(backing, URDOS_AKA_MAP_START_AND_RULES, NULL, NULL, NULL, NULL);
    in_usim();
    CHECK_EQ_U(offer(5u, 0u), 0xDB);
    in_isim();
    CHECK_EQ_U(offer(5u, 0u), 0xDB);
    CHECK_EQ_U(offer(5u, 0u), 0xDC);
    in_usim();
    CHECK_EQ_U(offer(6u, 0u), 0xDB);
    in_isim();
    CHECK_EQ_U(offer(6u, 0u), 0xDB);
    CHECK(urdos_fs_object_find(&ref_fs, URDOS_OBJECT_SQN, tree.isim) != URDOS_OBJECT_NONE);
    object = urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, tree.isim);
    CHECK(urdos_fs_object_read(&ref_fs, object, content, sizeof(content)));
    CHECK_EQ_U(((unsigned)content[0] << 8) | content[1], tree.usim);
    CHECK_EQ_U(((unsigned)content[2] << 8) | content[3], tree.isim);
}

/* ---- code 01 takes the source's start values, code 10 and code 00 the element's ---- */
static void test_start_values(void)
{
    /* The source starts every entry at 100, the element says 200. */
    isim_from_usim(TEST_ON_BUFFER, URDOS_AKA_MAP_START_AND_RULES, NULL, all_at(other_values, 200u), all_at(start_values, 100u), NULL);
    in_isim();
    CHECK_EQ_U(offer(100u, 0u), 0xDC);     /* the source's start value is where it starts */
    CHECK_EQ_U(auts_number() >> URDOS_SQN_IND_BITS, 100u);
    CHECK_EQ_U(offer(150u, 0u), 0xDB);     /* and the element's 200 was ignored */
    in_usim();
    CHECK_EQ_U(offer(150u, 0u), 0xDB);     /* the source's own array is another */

    isim_from_usim(TEST_ON_BUFFER, URDOS_AKA_MAP_RULES, NULL, all_at(other_values, 200u), all_at(start_values, 100u), NULL);
    in_isim();
    CHECK_EQ_U(offer(150u, 0u), 0xDC);     /* below the element's start value */
    CHECK_EQ_U(auts_number() >> URDOS_SQN_IND_BITS, 200u);
    CHECK_EQ_U(offer(201u, 0u), 0xDB);
    in_usim();
    CHECK_EQ_U(offer(150u, 0u), 0xDB);

    {
        uint8_t rules[URDOS_AKA_RULES_LEN];

        CHECK_EQ_U(hex_bytes(DEFAULT_RULES, rules, sizeof(rules)), sizeof(rules));
        isim_from_usim(TEST_ON_BUFFER, URDOS_AKA_MAP_OWN, rules, all_at(other_values, 200u), all_at(start_values, 100u), NULL);
        in_isim();
        CHECK_EQ_U(offer(150u, 0u), 0xDC);
        CHECK_EQ_U(offer(201u, 0u), 0xDB);
    }
}

/* ---- code 00 runs the element's rules, the other three the source's, whatever the element carries ---- */
static void test_rules(void)
{
    uint8_t narrow[URDOS_AKA_RULES_LEN];   /* a delta of 16 */
    uint8_t plain[URDOS_AKA_RULES_LEN];    /* the anonymity key not used */
    uint8_t code;

    CHECK_EQ_U(hex_bytes("02" "000000000010" "000010000000", narrow, sizeof(narrow)), sizeof(narrow));
    CHECK_EQ_U(hex_bytes("03" "000010000000" "000010000000", plain, sizeof(plain)), sizeof(plain));

    /* 00: a jump of 100 is beyond the element's delta; the source, with the default, takes it. */
    isim_from_usim(TEST_ON_BUFFER, URDOS_AKA_MAP_OWN, narrow, all_at(other_values, 0u), NULL, NULL);
    in_isim();
    CHECK_EQ_U(offer(100u, 0u), 0xDC);
    CHECK_EQ_U(offer(16u, 0u), 0xDB);
    in_usim();
    CHECK_EQ_U(offer(100u, 0u), 0xDB);
    /* 01, 10, 11: the same element is run with the source's delta: "If they are present, they shall be ignored". */
    for (code = URDOS_AKA_MAP_START_AND_RULES; code <= URDOS_AKA_MAP_RULES_AND_ARRAY; code = (uint8_t)(code + 2u)) {
        isim_from_usim(TEST_ON_BUFFER, code, narrow, all_at(other_values, 0u), NULL, NULL);
        in_isim();
        CHECK_EQ_U(offer(100u, 0u), 0xDB);
    }
    /* The source's rules, not the profile's defaults: a source without the anonymity key gives a mapped application without it. */
    for (code = URDOS_AKA_MAP_START_AND_RULES; code <= URDOS_AKA_MAP_RULES_AND_ARRAY; code = (uint8_t)(code + 2u)) {
        isim_from_usim(TEST_ON_BUFFER, code, NULL, all_at(other_values, 0u), NULL, "03" "000010000000" "000010000000");
        in_isim();
        CHECK_EQ_U(offer_as(3u, 1u, false), 0x9862);
        CHECK_EQ_U(offer_as(3u, 1u, true), 0xDB);
    }
    /* And with code 00 it is the other way round: the element's rules, though the source has others. */
    isim_from_usim(TEST_ON_BUFFER, URDOS_AKA_MAP_OWN, plain, all_at(other_values, 0u), NULL, NULL);
    in_isim();
    CHECK_EQ_U(offer_as(3u, 1u, true), 0xDB);
    in_usim();
    CHECK_EQ_U(offer_as(4u, 1u, true), 0x9862);
    CHECK_EQ_U(offer_as(4u, 1u, false), 0xDB);
}

/* ---- the answer is the selected application's: a USIM mapped from an ISIM has Kc and the GSM context ---- */
static void test_answer_follows_the_application(void)
{
    static const test_aka_layout layout = { TEST_AKA_MAPPED, TEST_AKA_MILENAGE, URDOS_AKA_MAP_RULES_AND_ARRAY, NULL, NULL, NULL, NULL };
    uint8_t rand[16];
    uint8_t res[8], ck[16], ik[16], sres[4], kc[8];

    test_image_aka = layout;
    fresh_with(TEST_IMAGE_AKA_LAYOUT);
    use_key(TEST_ISIM_MILENAGE_K, TEST_ISIM_MILENAGE_OPC);
    CHECK_EQ_U(hex_bytes(RAND_1, rand, 16), 16);
    CHECK(urdos_milenage_f2345(key, opc, &urdos_milenage_default, rand, res, ck, ik, NULL, NULL));
    urdos_aka_c2(res, 8u, sres);
    urdos_aka_c3(ck, ik, kc);
    in_usim();
    CHECK_EQ_U(offer(1u, 0u), 0xDB);
    CHECK_EQ_U(out_len, 1u + 9u + 17u + 17u + 9u + 2u);
    CHECK(memcmp(&out[2], res, 8) == 0 && out[44] == 0x08 && memcmp(&out[45], kc, 8) == 0);
    CHECK_EQ_U(run_hex("00 88 00 80 11 10 " RAND_1), 0x610E);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x0E), 0x9000);
    CHECK(out_len == 16u && out[0] == 0x04 && memcmp(&out[1], sres, 4) == 0 && out[5] == 0x08 && memcmp(&out[6], kc, 8) == 0);
    in_isim();
    CHECK_EQ_U(offer(1u, 0u), 0xDC);                              /* one array for both */
    CHECK_EQ_U(offer(2u, 0u), 0xDB);
    CHECK_EQ_U(out_len, 1u + 9u + 17u + 17u + 2u);
}

/* ---- the source's algorithm is the mapped application's: the test algorithm, and Tuak ---- */
static void test_other_sources(void)
{
    static const test_aka_layout from_test = { TEST_AKA_TEST, TEST_AKA_MAPPED, URDOS_AKA_MAP_RULES_AND_ARRAY, NULL, NULL, NULL, NULL };
    static const test_aka_layout from_tuak = { TEST_AKA_TUAK, TEST_AKA_MAPPED, URDOS_AKA_MAP_START_AND_RULES, NULL, NULL, NULL, NULL };
    uint8_t code;

    /*
     * The test algorithm keeps no sequence numbers: every code gives the same, and no array is made.
     * The token is made here for the USIM's key (3GPP TS 34.108 v15.2 clause 8.1.2.1: XDOUT = K xor
     * RAND, AK its bits 24 to 71, the MAC XDOUT[0..63] xor (SQN || AMF)). RES is XDOUT, 16 bytes
     * long as the USIM's options say, where the ISIM's own would be 8.
     */
    for (code = URDOS_AKA_MAP_OWN; code <= URDOS_AKA_MAP_RULES_AND_ARRAY; code = (uint8_t)(code + 2u)) {
        static const uint8_t sqn[6] = { 0x00, 0x00, 0x00, 0x00, 0x04, 0xE1 };
        test_aka_layout layout = from_test;
        uint8_t k[16], rand[16], xdout[16], autn[16];
        unsigned i;

        layout.mapping_options = code;
        test_image_aka = layout;
        fresh_with(TEST_IMAGE_AKA_LAYOUT);
        CHECK_EQ_U(hex_bytes(TEST_USIM_KEY, k, 16), 16);
        CHECK_EQ_U(hex_bytes(RAND_1, rand, 16), 16);
        for (i = 0; i < 16u; i++) {
            xdout[i] = (uint8_t)(k[i] ^ rand[i]);
        }
        for (i = 0; i < 6u; i++) {
            autn[i] = (uint8_t)(sqn[i] ^ xdout[3u + i]);
            autn[8u + i] = (uint8_t)(xdout[i] ^ sqn[i]);
        }
        autn[6] = 0x80u;
        autn[7] = 0x00u;
        autn[14] = (uint8_t)(xdout[6] ^ 0x80u);
        autn[15] = xdout[7];
        in_usim();
        CHECK_EQ_U(authenticate(autn), 0x9000);
        CHECK_EQ_U(out_len, 1u + 17u + 17u + 17u + 9u + 2u);
        in_isim();
        CHECK_EQ_U(authenticate(autn), 0x9000);
        CHECK_EQ_U(out_len, 1u + 17u + 17u + 17u + 2u);
        CHECK(out[0] == 0xDB && out[1] == 0x10 && memcmp(&out[2], xdout, 16) == 0);
        CHECK(urdos_fs_object_find(&ref_fs, URDOS_OBJECT_SQN, tree.isim) == URDOS_OBJECT_NONE);
        CHECK(urdos_fs_object_find(&ref_fs, URDOS_OBJECT_SQN, tree.usim) == URDOS_OBJECT_NONE);
        {
            uint8_t content[URDOS_AKA_MAPPED_SIZE];

            /* The object names the USIM for the key and no application for an array. */
            CHECK(urdos_fs_object_read(&ref_fs, urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, tree.isim), content, sizeof(content)));
            CHECK_EQ_U(((unsigned)content[0] << 8) | content[1], tree.usim);
            CHECK_EQ_U(((unsigned)content[2] << 8) | content[3], URDOS_NODE_NONE);
        }
    }

    /* Tuak: the mapped application runs it with the source's lengths and number of applications. */
    {
        urdos_tuak_sizes sizes = { 16u, 8u, 4u, 16u, 16u, 1u };
        static const uint8_t amf[2] = { 0x80u, 0x00u };
        uint8_t k[16], topc[32], rand[16], sqn[6], ak[6], autn[16], res[4];
        unsigned i;

        test_image_aka = from_tuak;
        fresh_with(TEST_IMAGE_AKA_LAYOUT);
        CHECK_EQ_U(hex_bytes(TEST_TUAK_K, k, 16), 16);
        CHECK_EQ_U(hex_bytes(TEST_TUAK_TOPC, topc, 32), 32);
        CHECK_EQ_U(hex_bytes(RAND_1, rand, 16), 16);
        urdos_seq_write(sqn, (9u << URDOS_SQN_IND_BITS) | 2u);
        CHECK(urdos_tuak_f2345(&sizes, k, topc, rand, res, NULL, NULL, ak, NULL));
        for (i = 0; i < 6u; i++) {
            autn[i] = (uint8_t)(sqn[i] ^ ak[i]);
        }
        memcpy(&autn[6], amf, 2);
        CHECK(urdos_tuak_f1(&sizes, k, topc, rand, sqn, amf, &autn[8], NULL));
        in_isim();
        CHECK_EQ_U(authenticate(autn), 0x9000);
        CHECK_EQ_U(out_len, 1u + 5u + 17u + 17u + 2u);
        CHECK(out[0] == 0xDB && out[1] == 0x04 && memcmp(&out[2], res, 4) == 0);
        CHECK_EQ_U(authenticate(autn), 0x9000);
        CHECK_EQ_U(out[0], 0xDC);
        in_usim();
        CHECK_EQ_U(authenticate(autn), 0x9000);                   /* code 01: the USIM's array is its own */
        CHECK_EQ_U(out[0], 0xDB);
        /* The rules in the mapped application's object are the ones beside Tuak's key, which stand elsewhere than Milenage's. */
        {
            uint8_t content[URDOS_AKA_MAPPED_SIZE];
            uint8_t rules[URDOS_AKA_RULES_LEN];

            CHECK_EQ_U(hex_bytes(DEFAULT_RULES, rules, sizeof(rules)), sizeof(rules));
            CHECK(urdos_fs_object_read(&ref_fs, urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, tree.isim), content, sizeof(content)));
            CHECK(memcmp(&content[4], rules, sizeof(rules)) == 0);
        }
        /* With nothing shared, a mapped application runs Tuak with its own rules: a delta of 16 refuses a jump of 100. */
        {
            test_aka_layout own = from_tuak;
            uint8_t narrow[URDOS_AKA_RULES_LEN];

            CHECK_EQ_U(hex_bytes("02" "000000000010" "000010000000", narrow, sizeof(narrow)), sizeof(narrow));
            own.mapping_options = URDOS_AKA_MAP_OWN;
            own.mapping_rules = narrow;
            own.mapping_array = all_at(other_values, 0u);
            test_image_aka = own;
            fresh_with(TEST_IMAGE_AKA_LAYOUT);
            urdos_seq_write(sqn, (100u << URDOS_SQN_IND_BITS) | 2u);
            for (i = 0; i < 6u; i++) {
                autn[i] = (uint8_t)(sqn[i] ^ ak[i]);
            }
            CHECK(urdos_tuak_f1(&sizes, k, topc, rand, sqn, amf, &autn[8], NULL));
            in_isim();
            CHECK_EQ_U(authenticate(autn), 0x9000);
            CHECK_EQ_U(out[0], 0xDC);
            in_usim();
            CHECK_EQ_U(authenticate(autn), 0x9000);               /* the source takes it under its own rules */
            CHECK_EQ_U(out[0], 0xDB);
        }
    }
}

/* ---- what is refused when a mapping is stored, and a mapping that leads nowhere ---- */
static void test_refusals(void)
{
    static const test_aka_layout unmapped = { TEST_AKA_MILENAGE, TEST_AKA_TEST, 0u, NULL, NULL, NULL, NULL };
    static const uint8_t zeros[URDOS_SQN_ARRAY];
    uint8_t rules[URDOS_AKA_RULES_LEN];
    uint8_t bad[URDOS_AKA_RULES_LEN];
    uint8_t numbers[URDOS_SQN_ARRAY];
    unsigned bit;

    CHECK_EQ_U(hex_bytes(DEFAULT_RULES, rules, sizeof(rules)), sizeof(rules));
    /* No parameters anywhere: "The source of the mapping shall be provided before it can be referenced". */
    fresh_with(TEST_IMAGE_NO_KEYS);
    CHECK_EQ_U(urdos_aka_create_mapping(&ref_fs, tree.isim, URDOS_AKA_MAP_RULES_AND_ARRAY, tree.usim, rules, zeros), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_aka_create_mapping(&ref_fs, tree.isim, URDOS_AKA_MAP_RULES_AND_ARRAY, tree.mf, rules, zeros), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_aka_create_mapping(&ref_fs, tree.isim, URDOS_AKA_MAP_RULES_AND_ARRAY, URDOS_NODE_NONE, rules, zeros), URDOS_FS_ERR_PARAMETER);
    CHECK(urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, tree.isim) == URDOS_OBJECT_NONE);
    in_isim();
    CHECK_EQ_U(run_hex("00 88 00 81 22 10 " RAND_1 " 10 " RAND_1), 0x6A88);

    /* A USIM with Milenage, and an ISIM whose own parameters are taken away for each case. */
    test_image_aka = unmapped;
    fresh_with(TEST_IMAGE_AKA_LAYOUT | TEST_IMAGE_NO_KEYS);
    {
        static const uint8_t no_numbers[URDOS_SQN_ARRAY];
        uint8_t parameters[URDOS_AKA_MILENAGE_SIZE];

        CHECK_EQ_U(hex_bytes(TEST_MILENAGE_K TEST_MILENAGE_OPC "4000204060"
                             "00000000000000000000000000000000" "00000000000000000000000000000001"
                             "00000000000000000000000000000002" "00000000000000000000000000000004"
                             "00000000000000000000000000000008" DEFAULT_RULES, parameters, sizeof(parameters)), sizeof(parameters));
        CHECK_EQ_U(urdos_aka_create_milenage(&ref_fs, tree.usim, 0x00u, parameters, no_numbers), URDOS_FS_OK);
    }
    /* Each RFU bit of mappingOptions: b8 to b4 and b1. */
    for (bit = 0; bit < 8u; bit++) {
        uint8_t options = (uint8_t)(1u << bit);

        if ((options & URDOS_AKA_MAP_SHARE) != 0u) {
            continue;
        }
        CHECK_EQ_U(urdos_aka_create_mapping(&ref_fs, tree.isim, options, tree.usim, rules, zeros), URDOS_FS_ERR_PARAMETER);
        CHECK_EQ_U(urdos_aka_create_mapping(&ref_fs, tree.isim, (uint8_t)(options | URDOS_AKA_MAP_RULES_AND_ARRAY), tree.usim, rules, zeros), URDOS_FS_ERR_PARAMETER);
    }
    /* The application itself as its source. */
    CHECK_EQ_U(urdos_aka_create_mapping(&ref_fs, tree.usim, URDOS_AKA_MAP_RULES_AND_ARRAY, tree.usim, rules, zeros), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_aka_create_mapping(&ref_fs, tree.isim, URDOS_AKA_MAP_RULES_AND_ARRAY, tree.isim, rules, zeros), URDOS_FS_ERR_PARAMETER);
    /* Rules of its own (code 00) that the card cannot run, or none; with another code they are not looked at. */
    memcpy(bad, rules, sizeof(bad));
    bad[0] = 0x12u;
    CHECK_EQ_U(urdos_aka_create_mapping(&ref_fs, tree.isim, URDOS_AKA_MAP_OWN, tree.usim, bad, zeros), URDOS_FS_ERR_PARAMETER);
    memcpy(bad, rules, sizeof(bad));
    bad[1] = 0x08u;
    CHECK_EQ_U(urdos_aka_create_mapping(&ref_fs, tree.isim, URDOS_AKA_MAP_OWN, tree.usim, bad, zeros), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_aka_create_mapping(&ref_fs, tree.isim, URDOS_AKA_MAP_OWN, tree.usim, NULL, zeros), URDOS_FS_ERR_PARAMETER);
    /* Start values of its own (codes 00 and 10) beyond 43 bits, or none; with code 01 or 11 they are not looked at. */
    memset(numbers, 0, sizeof(numbers));
    numbers[6u * 17u] = 0x08u;
    CHECK_EQ_U(urdos_aka_create_mapping(&ref_fs, tree.isim, URDOS_AKA_MAP_OWN, tree.usim, rules, numbers), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_aka_create_mapping(&ref_fs, tree.isim, URDOS_AKA_MAP_RULES, tree.usim, rules, numbers), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_aka_create_mapping(&ref_fs, tree.isim, URDOS_AKA_MAP_RULES, tree.usim, rules, NULL), URDOS_FS_ERR_PARAMETER);
    CHECK(urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, tree.isim) == URDOS_OBJECT_NONE);
    CHECK(urdos_fs_object_find(&ref_fs, URDOS_OBJECT_SQN, tree.isim) == URDOS_OBJECT_NONE);
    memcpy(bad, rules, sizeof(bad));
    bad[0] = 0x12u;
    CHECK_EQ_U(urdos_aka_create_mapping(&ref_fs, tree.isim, URDOS_AKA_MAP_START_AND_RULES, tree.usim, bad, numbers), URDOS_FS_OK);
    /* A second set of parameters for the same application is none. */
    CHECK_EQ_U(urdos_aka_create_mapping(&ref_fs, tree.isim, URDOS_AKA_MAP_RULES_AND_ARRAY, tree.usim, rules, zeros), URDOS_FS_ERR_DUPLICATE_FID);

    /* A mapping that leads nowhere (an image gone wrong): '6F 00', nothing a terminal can put right. */
    isim_from_usim(TEST_ON_BUFFER, URDOS_AKA_MAP_RULES_AND_ARRAY, NULL, NULL, NULL, NULL);
    {
        urdos_object object = urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, tree.isim);
        uint8_t node[2];
        urdos_aka_binding binding;

        node[0] = (uint8_t)(tree.mf >> 8);
        node[1] = (uint8_t)tree.mf;
        CHECK(urdos_fs_object_write(&ref_fs, object, 0u, node, 2u));       /* the key is said to be with the MF */
        CHECK(!urdos_aka_resolve(&ref_fs, tree.isim, &binding));
        in_isim();
        CHECK_EQ_U(offer(1u, 0u), 0x6F00);
        node[0] = (uint8_t)(tree.isim >> 8);
        node[1] = (uint8_t)tree.isim;
        CHECK(urdos_fs_object_write(&ref_fs, object, 0u, node, 2u));       /* or with the mapped application itself */
        CHECK(!urdos_aka_resolve(&ref_fs, tree.isim, &binding));
        CHECK_EQ_U(offer(1u, 0u), 0x6F00);
        node[0] = (uint8_t)(tree.usim >> 8);
        node[1] = (uint8_t)tree.usim;
        CHECK(urdos_fs_object_write(&ref_fs, object, 0u, node, 2u));
        CHECK(urdos_aka_resolve(&ref_fs, tree.isim, &binding) && binding.mapped);
        node[0] = 0xFFu;
        node[1] = 0xFFu;
        CHECK(urdos_fs_object_write(&ref_fs, object, 2u, node, 2u));       /* no array where the algorithm needs one */
        CHECK_EQ_U(offer(1u, 0u), 0x6F00);
    }
}

/*
 * ---- a source that is itself mapped: the third application uses what the second uses ----
 * A file system of three applications made here: A holds Milenage, B is mapped from A, C from B.
 */
static void test_chain(void)
{
    static const uint8_t names[3][8] = { { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0x01 }, { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0x02 },
                                         { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0x03 } };
    static const uint8_t zeros[URDOS_SQN_ARRAY];
    static test_storage small;
    urdos_fs fs;
    urdos_file_spec spec;
    urdos_node mf, a, b, c;
    urdos_aka_binding binding;
    uint8_t parameters[URDOS_AKA_MILENAGE_SIZE];
    uint8_t narrow[URDOS_AKA_RULES_LEN];
    uint8_t content[URDOS_AKA_MAPPED_SIZE];
    uint8_t code_b, code_c;

    CHECK_EQ_U(hex_bytes("02" "000000000010" "000010000000", narrow, sizeof(narrow)), sizeof(narrow));
    for (code_b = URDOS_AKA_MAP_OWN; code_b <= URDOS_AKA_MAP_RULES_AND_ARRAY; code_b = (uint8_t)(code_b + 2u)) {
        for (code_c = URDOS_AKA_MAP_OWN; code_c <= URDOS_AKA_MAP_RULES_AND_ARRAY; code_c = (uint8_t)(code_c + 2u)) {
            test_storage_reset(&small, 4096u);
            CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 4u, 0u, 6u), URDOS_FS_OK);
            memset(&spec, 0, sizeof(spec));
            spec.kind = URDOS_FILE_MF;
            spec.parent = URDOS_NODE_NONE;
            spec.lcs = URDOS_LCS_ACTIVATED;
            spec.arr_fid = 0x2F06u;
            spec.arr_record = 1u;
            spec.link = URDOS_NODE_NONE;
            CHECK_EQ_U(urdos_fs_create(&fs, &spec, &mf), URDOS_FS_OK);
            spec.kind = URDOS_FILE_ADF;
            spec.parent = mf;
            spec.df_name_len = sizeof(names[0]);
            spec.df_name = names[0];
            CHECK_EQ_U(urdos_fs_create(&fs, &spec, &a), URDOS_FS_OK);
            spec.df_name = names[1];
            CHECK_EQ_U(urdos_fs_create(&fs, &spec, &b), URDOS_FS_OK);
            spec.df_name = names[2];
            CHECK_EQ_U(urdos_fs_create(&fs, &spec, &c), URDOS_FS_OK);
            CHECK_EQ_U(hex_bytes(TEST_MILENAGE_K TEST_MILENAGE_OPC "4000204060"
                                 "00000000000000000000000000000000" "00000000000000000000000000000001"
                                 "00000000000000000000000000000002" "00000000000000000000000000000004"
                                 "00000000000000000000000000000008" DEFAULT_RULES, parameters, sizeof(parameters)), sizeof(parameters));
            CHECK_EQ_U(urdos_aka_create_milenage(&fs, a, 0x00u, parameters, zeros), URDOS_FS_OK);
            /* C before B has parameters: not yet provided. */
            CHECK_EQ_U(urdos_aka_create_mapping(&fs, c, code_c, b, narrow, zeros), URDOS_FS_ERR_PARAMETER);
            CHECK_EQ_U(urdos_aka_create_mapping(&fs, b, code_b, a, narrow, zeros), URDOS_FS_OK);
            CHECK_EQ_U(urdos_aka_create_mapping(&fs, c, code_c, b, parameters + URDOS_AKA_MILENAGE_AT_SQN_OPTIONS, zeros), URDOS_FS_OK);
            /* C's object names A for the key whatever the codes: one step for the command. */
            CHECK(urdos_fs_object_read(&fs, urdos_fs_object_find(&fs, URDOS_OBJECT_AKA, c), content, sizeof(content)));
            CHECK_EQ_U(((unsigned)content[0] << 8) | content[1], a);
            CHECK(urdos_aka_resolve(&fs, c, &binding) && binding.mapped && binding.key == urdos_fs_object_find(&fs, URDOS_OBJECT_AKA, a));
            CHECK_EQ_U(binding.info.variant, URDOS_AKA_MILENAGE);
            /* The array: its own unless C shares B's (11), and then B's own unless B shares A's. */
            {
                urdos_node expected = (code_c != URDOS_AKA_MAP_RULES_AND_ARRAY) ? c : (code_b != URDOS_AKA_MAP_RULES_AND_ARRAY) ? b : a;

                CHECK_EQ_U(((unsigned)content[2] << 8) | content[3], expected);
                CHECK(binding.numbers == urdos_fs_object_find(&fs, URDOS_OBJECT_SQN, expected) && binding.numbers != URDOS_OBJECT_NONE);
                CHECK((urdos_fs_object_find(&fs, URDOS_OBJECT_SQN, c) != URDOS_OBJECT_NONE) == (code_c != URDOS_AKA_MAP_RULES_AND_ARRAY));
            }
            /* The rules: C's own with 00 (the defaults here); else B's, which are B's own (the narrow ones) with 00 and A's otherwise. */
            {
                const uint8_t *expected = (code_c == URDOS_AKA_MAP_OWN) ? parameters + URDOS_AKA_MILENAGE_AT_SQN_OPTIONS
                                          : (code_b == URDOS_AKA_MAP_OWN) ? narrow : parameters + URDOS_AKA_MILENAGE_AT_SQN_OPTIONS;

                CHECK(memcmp(&content[4], expected, URDOS_AKA_RULES_LEN) == 0);
                CHECK(memcmp(binding.rules, expected, URDOS_AKA_RULES_LEN) == 0);
            }
            /* An application with its own parameters resolves to itself. */
            CHECK(urdos_aka_resolve(&fs, a, &binding) && !binding.mapped && binding.key == urdos_fs_object_find(&fs, URDOS_OBJECT_AKA, a) &&
                  binding.numbers == urdos_fs_object_find(&fs, URDOS_OBJECT_SQN, a));
            CHECK(!urdos_aka_resolve(&fs, mf, &binding));
        }
    }
}

/*
 * ---- code 11 writes into another application's array: the storage rule holds there too ----
 * An accepted challenge in the mapped application, with the power cut at every flash operation
 * of its transaction, is never answered with RES; and a storage that refuses gives no RES.
 */
static void test_shared_array_on_the_storage(test_backing backing)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    unsigned long total;
    unsigned long cut;
    unsigned kept = 0;
    unsigned lost = 0;

    isim_from_usim(backing, URDOS_AKA_MAP_RULES_AND_ARRAY, NULL, NULL, NULL, NULL);
    in_isim();
    memcpy(image, card_flash.bytes, card_flash.api.size);
    card_flash.ops = 0;
    CHECK_EQ_U(offer(1u, 0u), 0xDB);
    total = card_flash.ops;
    CHECK(total >= 2u);
    for (cut = 1; cut <= total; cut++) {
        unsigned first;
        unsigned again;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle() || run_hex("00 A4 04 0C 0C " ISIM) != 0x9000) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0;
        card_flash.cut_at = cut;
        card_flash.style = CUT_PART;
        card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
        first = offer(1u, 0u);
        if (first == 0xDB) {
            CHECK(false);
            printf("  AUTHENTICATE in a mapped application cut at operation %lu: RES left the card although its transaction was cut\n", cut);
        }
        card_flash.cut_at = 0u;
        if (!power_cycle() || run_hex("00 A4 04 0C 0C " USIM) != 0x9000) {
            CHECK(false);
            return;
        }
        /* Asked in the source: its array is the one that was written, or was not. */
        again = offer(1u, 0u);
        CHECK(again == 0xDC || again == 0xDB);
        kept += again == 0xDC;
        lost += again == 0xDB;
        CHECK(!card_flash.violation);
    }
    CHECK(lost > 0u);
    CHECK_EQ_U(kept + lost, total);
}

static void test_refusing_storage(void)
{
    isim_from_usim(TEST_ON_BUFFER, URDOS_AKA_MAP_RULES_AND_ARRAY, NULL, NULL, NULL, NULL);
    in_isim();
    test_store.refuse_writes = true;
    CHECK_EQ_U(offer(1u, 0u), 0x6581);
    CHECK_EQ_U(out_len, 2);
    test_store.refuse_writes = false;
    CHECK_EQ_U(offer(1u, 0u), 0xDB);
    in_usim();
    CHECK_EQ_U(offer(1u, 0u), 0xDC);
}

/*
 * The network access application an ADF is, by its name: every row of TS 101 220 v19 Table E.1 (page 29), the 3GPP
 * RID with each 3G application code, then names that are none (another RID, a name too short for a code).
 */
static void test_naa_of_every_code(void)
{
    static const struct {
        uint16_t code;
        urdos_naa naa;
    } rows[] = {
        { 0x1001u, URDOS_NAA_OTHER }, { 0x1002u, URDOS_NAA_USIM },  { 0x1003u, URDOS_NAA_OTHER }, { 0x1004u, URDOS_NAA_ISIM },
        { 0x1005u, URDOS_NAA_OTHER }, { 0x1006u, URDOS_NAA_OTHER }, { 0x1007u, URDOS_NAA_OTHER }, { 0x1008u, URDOS_NAA_USIM },
        { 0x1009u, URDOS_NAA_USIM },  { 0x100Au, URDOS_NAA_HPSIM }, { 0x100Bu, URDOS_NAA_USIM },  { 0x100Cu, URDOS_NAA_OTHER },
    };
    static test_storage small;
    urdos_fs fs;
    urdos_file_spec spec;
    urdos_node mf, adf;
    uint8_t name[12] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x00, 0x00, 0xFF, 0x33, 0xFF, 0x01, 0x89 };

    CHECK_EQ_U(sizeof(rows) / sizeof(rows[0]), 12u);
    test_storage_reset(&small, 4096u);
    /* The MF and fourteen ADFs. */
    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 16u, 0u, 2u), URDOS_FS_OK);
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_MF;
    spec.parent = URDOS_NODE_NONE;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.arr_fid = 0x2F06u;
    spec.arr_record = 1u;
    spec.link = URDOS_NODE_NONE;
    CHECK_EQ_U(urdos_fs_create(&fs, &spec, &mf), URDOS_FS_OK);
    spec.kind = URDOS_FILE_ADF;
    spec.parent = mf;
    spec.df_name = name;
    for (size_t i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        name[5] = (uint8_t)(rows[i].code >> 8);
        name[6] = (uint8_t)rows[i].code;
        name[11] = (uint8_t)i;
        spec.df_name_len = sizeof(name);
        CHECK_EQ_U(urdos_fs_create(&fs, &spec, &adf), URDOS_FS_OK);
        CHECK_EQ_U(urdos_naa_of(&fs, adf), rows[i].naa);
    }
    /* The USIM's code under another RID; the RID and one octet of a code. */
    name[4] = 0x88u;
    name[5] = 0x10u;
    name[6] = 0x02u;
    name[11] = 0x40u;
    CHECK_EQ_U(urdos_fs_create(&fs, &spec, &adf), URDOS_FS_OK);
    CHECK_EQ_U(urdos_naa_of(&fs, adf), URDOS_NAA_OTHER);
    name[4] = 0x87u;
    spec.df_name_len = 6u;
    CHECK_EQ_U(urdos_fs_create(&fs, &spec, &adf), URDOS_FS_OK);
    CHECK_EQ_U(urdos_naa_of(&fs, adf), URDOS_NAA_OTHER);
}

void test_aka_mapping(void)
{
    static const test_aka_layout none = { TEST_AKA_TEST, TEST_AKA_TEST, 0u, NULL, NULL, NULL, NULL };

    test_isim_with_its_own();
    test_array_shared_or_not(TEST_ON_BUFFER);
    test_array_shared_or_not(TEST_ON_STORE_PAGE);
    test_array_shared_or_not(TEST_ON_STORE_SECTOR);
    /* And on a slice of each store, the transaction its owner's. */
    test_array_shared_or_not(TEST_ON_SLICE_PAGE);
    test_array_shared_or_not(TEST_ON_SLICE_SECTOR);
    test_start_values();
    test_rules();
    test_answer_follows_the_application();
    test_other_sources();
    test_refusals();
    test_chain();
    test_shared_array_on_the_storage(TEST_ON_STORE_PAGE);
    test_shared_array_on_the_storage(TEST_ON_STORE_SECTOR);
    /* And on a slice of each store, the transaction its owner's. */
    test_shared_array_on_the_storage(TEST_ON_SLICE_PAGE);
    test_shared_array_on_the_storage(TEST_ON_SLICE_SECTOR);
    test_refusing_storage();
    test_naa_of_every_code();
    test_image_aka = none;
}
