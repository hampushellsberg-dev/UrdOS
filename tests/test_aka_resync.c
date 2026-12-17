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
 * UrdOS tests: the re-synchronisation token AUTS. 3GPP TS 33.102 v19.1 clauses 6.3.3 and 6.3.5, Annex
 * J.1; TS 31.102 v19.5 clauses 4.2.114 (EF eAKA) and 7.1.1.1; TS 35.249 v19.1 (f5** for Milenage and Tuak).
 *
 * f5** is held to the document's test data (tests/data/f5ss_*_ts35249.inc, read from the library by script), the
 * run functions to the cases of tests/resync_reference.py (a second implementation that opens each AUTS the way the
 * HE/AuC does), and the command to both on a card whose USIM has, or has not, EF eAKA.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "naa_image.h"
#include "support.h"
#include "urdos/aka.h"
#include "urdos/gba.h"
#include "urdos/milenage.h"
#include "urdos/sqn.h"
#include "urdos/tuak.h"

#define USIM "A0000000871002FF49FF0589"
#define ISIM "A0000000871004FF49FF0589"

static const struct {
    const char *k, *rand, *sqn, *amf, *op, *opc, *f1_star, *f5_star, *f5_star_star;
} MILENAGE_SETS[] = {
#include "data/f5ss_milenage_ts35249.inc"
};

static const struct {
    const char *in, *out;
    unsigned iterations;
    const char *f5_star_star;
} TUAK_SETS[] = {
#include "data/f5ss_tuak_ts35249.inc"
};

static const struct {
    unsigned algorithm, key_bits, iterations;
    uint8_t sqn_options;
    unsigned eaka;
    const char *k, *opc, *rand, *sqn_ms, *autn, *auts;
} CASES[] = {
#include "data/resync_custom.inc"
};

static bool hex_is(const uint8_t *bytes, size_t len, const char *hex)
{
    uint8_t want[64];

    return hex_bytes(hex, want, sizeof(want)) == len && memcmp(bytes, want, len) == 0;
}

/* ---- f5** against TS 35.249 v19.1 clause 11 ---- */
static void test_f5ss_document(void)
{
    size_t i;

    CHECK_EQ_U(sizeof(MILENAGE_SETS) / sizeof(MILENAGE_SETS[0]), 6u);
    for (i = 0; i < sizeof(MILENAGE_SETS) / sizeof(MILENAGE_SETS[0]); i++) {
        uint8_t k[16], rand[16], sqn[6], amf[2], opc[16], mac_s[8], ak[6];

        CHECK_EQ_U(hex_bytes(MILENAGE_SETS[i].k, k, 16), 16);
        CHECK_EQ_U(hex_bytes(MILENAGE_SETS[i].rand, rand, 16), 16);
        CHECK_EQ_U(hex_bytes(MILENAGE_SETS[i].sqn, sqn, 6), 6);
        CHECK_EQ_U(hex_bytes(MILENAGE_SETS[i].amf, amf, 2), 2);
        CHECK_EQ_U(hex_bytes(MILENAGE_SETS[i].opc, opc, 16), 16);
        /* MAC-S of the set is its f1*; f5* of the set stays what TS 35.208 has. */
        CHECK(urdos_milenage_f1(k, opc, &urdos_milenage_default, rand, sqn, amf, NULL, mac_s));
        CHECK(hex_is(mac_s, 8, MILENAGE_SETS[i].f1_star));
        CHECK(urdos_milenage_f2345(k, opc, &urdos_milenage_default, rand, NULL, NULL, NULL, NULL, ak));
        CHECK(hex_is(ak, 6, MILENAGE_SETS[i].f5_star));
        CHECK(urdos_milenage_f5_star_star(k, opc, &urdos_milenage_default, rand, mac_s, ak));
        CHECK(hex_is(ak, 6, MILENAGE_SETS[i].f5_star_star));
        /* One bit of MAC-S changes the key: the freshness the function exists for (clause 10.2.1). */
        mac_s[7] ^= 0x01u;
        CHECK(urdos_milenage_f5_star_star(k, opc, &urdos_milenage_default, rand, mac_s, ak));
        CHECK(!hex_is(ak, 6, MILENAGE_SETS[i].f5_star_star));
    }
    /* Constants a profile cannot have ("the pairs (ci, ri) must all be different") are refused here too. */
    {
        urdos_milenage_constants same = urdos_milenage_default;
        uint8_t zero[16] = { 0 };
        uint8_t ak[6];

        same.r[1] = same.r[0];
        memcpy(same.c[1], same.c[0], 16);
        CHECK(!urdos_milenage_f5_star_star(zero, zero, &same, zero, zero, ak));
    }
    CHECK_EQ_U(sizeof(TUAK_SETS) / sizeof(TUAK_SETS[0]), 6u);
    for (i = 0; i < sizeof(TUAK_SETS) / sizeof(TUAK_SETS[0]); i++) {
        uint8_t in[200];
        uint8_t topc[32], rand[16], k[32], mac_s[32], ak[6];
        urdos_tuak_sizes sizes = { 16u, 8u, 8u, 16u, 16u, 1u };
        unsigned j;

        CHECK_EQ_U(hex_bytes(TUAK_SETS[i].in, in, sizeof(in)), 200);
        /* The fields the document's IN carries, each with its bytes in reverse order (TS 35.231 v19 clause 6). */
        sizes.key_len = (in[32] & 0x01u) != 0u ? 32u : 16u;
        sizes.mac_len = (in[32] & 0x38u) == 0x08u ? 8u : (in[32] & 0x38u) == 0x10u ? 16u : 32u;
        sizes.iterations = (uint8_t)TUAK_SETS[i].iterations;
        CHECK_EQ_U(in[32] & 0xC0u, 0xC0u);
        for (j = 0; j < 32u; j++) {
            topc[j] = in[31u - j];
        }
        for (j = 0; j < 16u; j++) {
            rand[j] = in[55u - j];
        }
        for (j = 0; j < sizes.key_len; j++) {
            k[j] = in[64u + sizes.key_len - 1u - j];
        }
        for (j = 0; j < sizes.mac_len; j++) {
            mac_s[j] = in[96u + sizes.mac_len - 1u - j];
        }
        CHECK(urdos_tuak_f5_star_star(&sizes, k, topc, rand, mac_s, ak));
        CHECK(hex_is(ak, 6, TUAK_SETS[i].f5_star_star));
        /* The permutation the document runs on that IN gives its OUT, of which AK is bits 768 to 815. */
        {
            uint8_t state[200];
            uint8_t want[200];

            memcpy(state, in, sizeof(state));
            for (j = 0; j < TUAK_SETS[i].iterations; j++) {
                urdos_keccak_f1600(state);
            }
            CHECK_EQ_U(hex_bytes(TUAK_SETS[i].out, want, sizeof(want)), 200);
            CHECK(memcmp(state, want, sizeof(state)) == 0);
        }
        sizes.iterations = 0u;
        CHECK(!urdos_tuak_f5_star_star(&sizes, k, topc, rand, mac_s, ak));
    }
}

/* ---- the run functions against tests/resync_reference.py ---- */
static void test_resync_cases(void)
{
    size_t i;
    unsigned enhanced = 0u;
    unsigned clear_b1 = 0u;

    CHECK_EQ_U(sizeof(CASES) / sizeof(CASES[0]), 20u);
    for (i = 0; i < sizeof(CASES) / sizeof(CASES[0]); i++) {
        uint8_t parameters[URDOS_AKA_MILENAGE_SIZE];
        uint8_t array[URDOS_SQN_ARRAY];
        uint8_t rand[16], autn[16], sqn_ms[6];
        uint8_t entry[6];
        uint8_t index = 0u;
        urdos_aka_vector vector;
        urdos_aka_result result;
        uint64_t sqn;
        uint8_t flags = CASES[i].eaka != 0u ? URDOS_AKA_RUN_ENHANCED_SQN : 0u;
        uint16_t at_options;

        memset(parameters, 0, sizeof(parameters));
        memset(array, 0, sizeof(array));
        CHECK_EQ_U(hex_bytes(CASES[i].rand, rand, 16), 16);
        CHECK_EQ_U(hex_bytes(CASES[i].autn, autn, 16), 16);
        CHECK_EQ_U(hex_bytes(CASES[i].sqn_ms, sqn_ms, 6), 6);
        /* The card holds SQN_MS already: its SEQ in the entry of its IND, so the same number comes back in AUTS. */
        sqn = urdos_seq_read(sqn_ms);
        urdos_seq_write(&array[(sqn & 0x1Fu) * URDOS_SQN_LEN], sqn >> URDOS_SQN_IND_BITS);
        if (CASES[i].algorithm == 0u) {
            CHECK_EQ_U(hex_bytes(CASES[i].k, &parameters[0], 16), 16);
            CHECK_EQ_U(hex_bytes(CASES[i].opc, &parameters[16], 16), 16);
            memcpy(&parameters[32], urdos_milenage_default.r, 5);
            memcpy(&parameters[37], urdos_milenage_default.c, 80);
            at_options = URDOS_AKA_MILENAGE_AT_SQN_OPTIONS;
        } else {
            CHECK_EQ_U(hex_bytes(CASES[i].k, &parameters[URDOS_AKA_TUAK_AT_K], 32), CASES[i].key_bits / 8u);
            CHECK_EQ_U(hex_bytes(CASES[i].opc, &parameters[URDOS_AKA_TUAK_AT_TOPC], 32), 32);
            parameters[URDOS_AKA_TUAK_AT_KEY_LEN] = (uint8_t)(CASES[i].key_bits / 8u);
            parameters[URDOS_AKA_TUAK_AT_ITERATIONS] = (uint8_t)CASES[i].iterations;
            at_options = URDOS_AKA_TUAK_AT_SQN_OPTIONS;
        }
        parameters[at_options] = CASES[i].sqn_options;
        urdos_seq_write(&parameters[at_options + 1u], URDOS_SQN_DELTA_DEFAULT);
        urdos_seq_write(&parameters[at_options + 7u], URDOS_SQN_DELTA_DEFAULT);
        /* algorithmOptions '01': RES of 64 bits, MAC-A and MAC-S of 64, CK and IK of 128 (TCA v3.4.1 clause 8.4.2). */
        result = CASES[i].algorithm == 0u ? urdos_aka_milenage_run(flags, parameters, array, rand, autn, &vector, &index, entry)
                                          : urdos_aka_tuak_run(flags, 0x01u, parameters, array, rand, autn, &vector, &index, entry);
        CHECK_EQ_U(result, URDOS_AKA_SYNC_FAILURE);
        CHECK(hex_is(vector.auts, sizeof(vector.auts), CASES[i].auts));
        /* The other function gives another AUTS: the flag reaches the run. */
        result = CASES[i].algorithm == 0u
                     ? urdos_aka_milenage_run((uint8_t)(flags ^ URDOS_AKA_RUN_ENHANCED_SQN), parameters, array, rand, autn, &vector, &index, entry)
                     : urdos_aka_tuak_run((uint8_t)(flags ^ URDOS_AKA_RUN_ENHANCED_SQN), 0x01u, parameters, array, rand, autn, &vector, &index,
                                          entry);
        CHECK_EQ_U(result, URDOS_AKA_SYNC_FAILURE);
        CHECK(!hex_is(vector.auts, sizeof(vector.auts), CASES[i].auts));
        /* AUTS never carries SQN_MS in clear, whatever sqnOptions b1 says (TS 33.102 v19.1 clause 6.3.3). */
        CHECK(memcmp(vector.auts, sqn_ms, 6) != 0);
        enhanced += CASES[i].eaka;
        clear_b1 += (CASES[i].sqn_options & URDOS_SQN_AK_NOT_USED) != 0u ? 1u : 0u;
    }
    CHECK_EQ_U(enhanced, 10u);
    CHECK_EQ_U(clear_b1, 10u);
}

/* ---- through the command: EF eAKA of the USIM, none for the ISIM ---- */
static urdos_features features;

static void start(unsigned options, const char *eaka)
{
    naa_spec_default();
    naa_spec.options = options;
    if (eaka != NULL) {
        naa_spec.eaka = eaka;
    }
    features = naa_features(URDOS_FUNCTIONS_BUILT);
    naa_fresh(&features);
}

/* AUTN for SEQ || IND with the image's USIM key (test set 1 of TS 35.208, the first set of TS 35.249 clause 11.1). */
static void token(const uint8_t k[16], const uint8_t opc[16], const uint8_t rand[16], uint64_t sqn_value, uint8_t autn[16])
{
    static const uint8_t amf[2] = { 0x80u, 0x00u };
    uint8_t sqn[6], ak[6];
    unsigned i;

    urdos_seq_write(sqn, sqn_value);
    CHECK(urdos_milenage_f2345(k, opc, &urdos_milenage_default, rand, NULL, NULL, NULL, ak, NULL));
    for (i = 0; i < 6u; i++) {
        autn[i] = (uint8_t)(sqn[i] ^ ak[i]);
    }
    memcpy(&autn[6], amf, 2);
    CHECK(urdos_milenage_f1(k, opc, &urdos_milenage_default, rand, sqn, amf, &autn[8], NULL));
}

static unsigned authenticate(uint8_t p2, uint8_t tag, const uint8_t rand[16], const uint8_t autn[16])
{
    uint8_t apdu[5 + 35] = { 0x00, 0x88, 0x00, p2, 0x22 };
    size_t at = 5u;
    unsigned sw;

    if (tag != 0u) {
        apdu[4] = 0x23;
        apdu[at++] = tag;
    }
    apdu[at++] = 0x10;
    memcpy(&apdu[at], rand, 16);
    at += 16u;
    apdu[at++] = 0x10;
    memcpy(&apdu[at], autn, 16);
    at += 16u;
    sw = run(apdu, at);
    if ((sw & 0xFF00u) == 0x6100u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

/* 'DC' 0E AUTS for SQN_MS with f5* (enhanced false) or f5** (true). */
static bool auts_is(const uint8_t k[16], const uint8_t opc[16], const uint8_t rand[16], uint64_t sqn_ms, bool enhanced)
{
    static const uint8_t amf_zero[2] = { 0u, 0u };
    uint8_t sqn[6], ak[6], expected[14];
    unsigned i;

    urdos_seq_write(sqn, sqn_ms);
    CHECK(urdos_milenage_f1(k, opc, &urdos_milenage_default, rand, sqn, amf_zero, NULL, &expected[6]));
    if (enhanced) {
        CHECK(urdos_milenage_f5_star_star(k, opc, &urdos_milenage_default, rand, &expected[6], ak));
    } else {
        CHECK(urdos_milenage_f2345(k, opc, &urdos_milenage_default, rand, NULL, NULL, NULL, NULL, ak));
    }
    for (i = 0; i < 6u; i++) {
        expected[i] = (uint8_t)(sqn[i] ^ ak[i]);
    }
    return out_len == 18u && out[0] == 0xDC && out[1] == 0x0E && memcmp(&out[2], expected, 14) == 0;
}

static void test_eaka_command(void)
{
    static const struct {
        unsigned options;
        const char *eaka;
        bool enhanced;
    } images[] = {
        { NAA_IMAGE_GBA, NULL, false },                   /* no EF eAKA: f5* */
        { NAA_IMAGE_GBA | NAA_IMAGE_EAKA, "01", true },   /* b1 = 1: "enhanced SQN calculation supported" */
        { NAA_IMAGE_GBA | NAA_IMAGE_EAKA, "00", false },  /* b1 = 0 */
        { NAA_IMAGE_GBA | NAA_IMAGE_EAKA, "FE", false },  /* RFU bits set, b1 = 0 */
        { NAA_IMAGE_GBA | NAA_IMAGE_EAKA, "FF00", true }, /* "All other bytes are RFU" */
    };
    uint8_t k[16], opc[16], rand[16], autn[16];
    size_t i;

    CHECK_EQ_U(hex_bytes(TEST_MILENAGE_K, k, 16), 16);
    CHECK_EQ_U(hex_bytes(TEST_MILENAGE_OPC, opc, 16), 16);
    CHECK_EQ_U(hex_bytes(MILENAGE_SETS[0].rand, rand, 16), 16);
    for (i = 0; i < sizeof(images) / sizeof(images[0]); i++) {
        uint64_t sqn = ((uint64_t)5u << URDOS_SQN_IND_BITS) | 3u;

        start(images[i].options, images[i].eaka);
        CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
        token(k, opc, rand, sqn, autn);
        /* 3G context: fresh once, then the same number again is a synchronisation failure with SQN_MS = 5 || 3. */
        CHECK_EQ_U(authenticate(0x81u, 0u, rand, autn), 0x9000);
        CHECK_EQ_U(out[0], 0xDB);
        CHECK_EQ_U(authenticate(0x81u, 0u, rand, autn), 0x9000);
        CHECK(auts_is(k, opc, rand, sqn, images[i].enhanced));
        CHECK(!auts_is(k, opc, rand, sqn, !images[i].enhanced));
        /* GBA bootstrapping: "AUTS, which is computed as in UMTS security context" (TS 31.102 v19.5 clause 7.1.1.4). */
        {
            uint8_t ik[16];
            uint8_t autn_star[16];

            CHECK(urdos_milenage_f2345(k, opc, &urdos_milenage_default, rand, NULL, NULL, ik, NULL, NULL));
            memcpy(autn_star, autn, 16);
            CHECK(urdos_gba_mac(ik, &autn[8], &autn_star[8]));
            CHECK_EQ_U(authenticate(0x84u, 0xDDu, rand, autn_star), 0x9000);
            CHECK(auts_is(k, opc, rand, sqn, images[i].enhanced));
        }
    }
    /* The ISIM keeps f5* with the USIM's EF eAKA set: TS 31.103 v19 clause 7.1.1.1 has no enhanced calculation. */
    start(NAA_IMAGE_GBA | NAA_IMAGE_EAKA, "01");
    CHECK_EQ_U(hex_bytes(TEST_ISIM_MILENAGE_K, k, 16), 16);
    CHECK_EQ_U(hex_bytes(TEST_ISIM_MILENAGE_OPC, opc, 16), 16);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " ISIM), 0x9000);
    token(k, opc, rand, ((uint64_t)7u << URDOS_SQN_IND_BITS) | 1u, autn);
    CHECK_EQ_U(authenticate(0x81u, 0u, rand, autn), 0x9000);
    CHECK_EQ_U(authenticate(0x81u, 0u, rand, autn), 0x9000);
    CHECK(auts_is(k, opc, rand, ((uint64_t)7u << URDOS_SQN_IND_BITS) | 1u, false));
}

void test_aka_resync(void)
{
    test_f5ss_document();
    test_resync_cases();
    test_eaka_command();
}
