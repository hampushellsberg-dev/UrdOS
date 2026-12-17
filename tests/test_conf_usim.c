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
 * UrdOS tests: the USIM commands of 3GPP TS 31.122 v18.6 clause 7.3, step by step: AUTHENTICATE
 * (7.3.1), the status conditions of security management (7.3.2.1) and GET IDENTITY in the SUCI
 * context (7.3.3, its four procedures). The steps carry the letters of the document, the
 * conformance requirements their CR numbers.
 *
 * The cards: the test image with Milenage (K and OPc of TS 35.208 test set 1, so that RES, CK and
 * IK are that set's), and the test image whose USIM computes its identity, with the first two
 * known answers of tests/data/suci_custom.inc (profile A, key identifier '1B'; profile B, '2C'),
 * which the second implementation of tests/suci_reference.py wrote. PIN 1 of the images stands in
 * for the '00000000' of clause 4.5; clause 4.2 has it enabled, which the images are not, so each
 * procedure enables it first. Where a step "shall be aborted" any error answers it; the test
 * asserts the one the card gives.
 */
#include <string.h>

#include "check.h"
#include "urdos/milenage.h"
#include "support.h"

#define USIM "A0000000871002FF49FF0589"
#define PIN1 "30303030FFFFFFFF"
/* TS 35.208 test set 1: RAND, and f2 (RES), f3 (CK), f4 (IK) for it. */
#define RAND_1 "23553cbe9637a89d218ae64dae47bf35"
#define RES_1 "a54211d5e3ba50bf"
#define CK_1 "b40ba9a3c58b2a05bbf0d987b21bf8cb"
#define IK_1 "f769bcd751044604127672711c6d3441"
#define KEY_A "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650"
#define KEY_B "0472da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd15a7ded52fcbb097a4ed250e036c7b9c8c7004c4eedc4f068cd7bf8d3f900e3b4"
#define INFO_A "A0020101 A125 80011B 8120" KEY_A
#define INFO_B "A0020201 A146 80012C 8141" KEY_B

typedef struct {
    const char *seed;
    unsigned scheme, key_id;
    const char *key, *routing;
    unsigned draws;
    const char *suci, *unblinded;
} known;

static const known KNOWN[] = {
#include "data/suci_custom.inc"
};

static uint8_t key[16];
static uint8_t opc[16];

/* The card on the Milenage image, PIN 1 enabled (clause 4.2), then reset: step a's card. */
static void start_milenage(void)
{
    fresh_on(TEST_ON_BUFFER, TEST_IMAGE_MILENAGE);
    CHECK_EQ_U(hex_bytes(TEST_MILENAGE_K, key, 16), 16);
    CHECK_EQ_U(hex_bytes(TEST_MILENAGE_OPC, opc, 16), 16);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x9000);
}

/* SELECT of the USIM by its name, with its FCP (clause 4.6: P2 '04'), fetched with GET RESPONSE. */
static unsigned select_usim(void)
{
    unsigned sw = run_hex("00 A4 04 04 0C " USIM);

    if ((sw & 0xFF00u) == 0x6100u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

/* AUTN for SQN and an AMF: (SQN xor AK) || AMF || MAC-A, by the card's Milenage functions (held to TS 35.208 in test_milenage.c). */
static void token(uint64_t sqn_value, bool good_mac, uint8_t autn[16])
{
    static const uint8_t amf[2] = { 0x80, 0x00 };
    uint8_t rand[16], sqn[6], ak[6], mac[8];
    unsigned i;

    CHECK_EQ_U(hex_bytes(RAND_1, rand, 16), 16);
    for (i = 0; i < 6; i++) {
        sqn[i] = (uint8_t)(sqn_value >> (8u * (5u - i)));
    }
    CHECK(urdos_milenage_f2345(key, opc, &urdos_milenage_default, rand, NULL, NULL, NULL, ak, NULL));
    CHECK(urdos_milenage_f1(key, opc, &urdos_milenage_default, rand, sqn, amf, mac, NULL));
    for (i = 0; i < 6; i++) {
        autn[i] = (uint8_t)(sqn[i] ^ ak[i]);
    }
    autn[6] = amf[0];
    autn[7] = amf[1];
    memcpy(&autn[8], mac, 8);
    if (!good_mac) {
        autn[15] ^= 0x01u;
    }
}

/* AUTHENTICATE in the 3G context with RAND of test set 1 and this AUTN; the last status word, the data in `out`. */
static unsigned authenticate(const uint8_t autn[16])
{
    uint8_t apdu[5 + 34];
    unsigned sw;

    memcpy(apdu, "\x00\x88\x00\x81\x22\x10", 6);
    CHECK_EQ_U(hex_bytes(RAND_1, &apdu[6], 16), 16);
    apdu[22] = 0x10;
    memcpy(&apdu[23], autn, 16);
    sw = run(apdu, sizeof(apdu));
    if ((sw & 0xFF00u) == 0x6100u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

static bool out_starts(const char *hex, size_t at)
{
    uint8_t want[64];
    size_t len = hex_bytes(hex, want, sizeof(want));

    return out_len >= at + len + 2u && memcmp(&out[at], want, len) == 0;
}

/* 7.3.1.4, test procedure 1. */
static void test_authenticate(void)
{
    uint8_t autn[16];
    uint64_t sqn = 0x20u;

    start_milenage();
    urdos_card_reset(&card);                         /* a) */
    CHECK_EQ_U(select_usim(), 0x9000);               /* b) */
    token(sqn, true, autn);
    CHECK_EQ_U(authenticate(autn), 0x6982);          /* c) CR5 */
    urdos_card_reset(&card);                         /* d) */
    CHECK_EQ_U(select_usim(), 0x9000);               /* e) */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000); /* f) */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);  /* g) */
    CHECK_EQ_U(authenticate(autn), 0x6985);          /* h) CR4: aborted, the MF is no directory of the USIM */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7FFF"), 0x9000);  /* i) */
    token(sqn, false, autn);
    CHECK_EQ_U(authenticate(autn), 0x9862);          /* j) CR6 */
    /* k) is for a USIM without the GSM context; this image has it (services 27 and 38): test_gsm_context. */
    token(0u, true, autn);                           /* l) SQN 0 is below any the card accepts: re-synchronisation */
    CHECK_EQ_U(authenticate(autn), 0x9000);
    CHECK(out_len == 18u && out[0] == 0xDC && out[1] == 0x0E); /* CR1, CR3; AUTS itself: test_aka_milenage.c */
    token(sqn, true, autn);                          /* m) */
    CHECK_EQ_U(authenticate(autn), 0x9000);
    CHECK(out[0] == 0xDB && out[1] == 0x08 && out_starts(RES_1, 2)); /* CR1, CR2 */
    CHECK(out[10] == 0x10 && out_starts(CK_1, 11) && out[27] == 0x10 && out_starts(IK_1, 28));
}

/* The step for a USIM without the GSM context (7.3.1.4 k, 7.3.2.1.4 e): service 38 cleared in the image. */
static void test_gsm_context(void)
{
    uint8_t byte;

    start_milenage();
    CHECK(urdos_fs_read(&ref_fs, tree.ust, 4u, &byte, 1u));
    byte &= (uint8_t)~(1u << ((38u - 1u) % 8u));
    CHECK(urdos_fs_write(&ref_fs, tree.ust, 4u, &byte, 1u));
    urdos_card_reset(&card);
    CHECK_EQ_U(select_usim(), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(run_hex("00 88 00 80 11 10 " RAND_1), 0x9864); /* CR7 of 7.3.1, CR1 of 7.3.2.1 */
}

/* 7.3.2.1.4, test procedure 1. */
static void test_security_management(void)
{
    uint8_t autn[16];

    start_milenage();
    urdos_card_reset(&card);                             /* a) */
    CHECK_EQ_U(select_usim(), 0x9000);                   /* b) */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000); /* c) */
    token(0x20u, false, autn);
    CHECK_EQ_U(authenticate(autn), 0x9862);              /* d) CR1 */
    /* e) is test_gsm_context. */
}

/*
 * The image with a USIM that computes its identity: this file of calculation information, this
 * Routing Indicator and this seed (those of a known answer, which was computed with them), PIN 1 enabled.
 */
static void start_identity(const char *info, const char *routing, const char *seed)
{
    test_image_suci_info = info;
    test_image_routing = routing;
    test_image_seed = seed;
    fresh_on(TEST_ON_BUFFER, TEST_IMAGE_SUCI);
    test_image_suci_info = "A0020000";
    test_image_routing = "F0FFFFFF";
    test_image_seed = TEST_SEED;
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x9000);
}

/* GET IDENTITY in the SUCI context, P2 '01', with Le '00' and again with the length the card names. */
static unsigned identity(void)
{
    unsigned sw = RUN(0x80, 0x78, 0x00, 0x01, 0x00);

    if ((sw & 0xFF00u) == 0x6C00u) {
        sw = RUN(0x80, 0x78, 0x00, 0x01, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

/* Steps a) to i) of each procedure of 7.3.3.4: no PIN, then the MF, then the current ADF; step c) answers `first` or `also`. */
static void steps_a_to_i(unsigned first, unsigned also)
{
    unsigned sw;

    urdos_card_reset(&card);                             /* a) */
    CHECK_EQ_U(select_usim(), 0x9000);                   /* b) */
    sw = identity();                                     /* c) CR3 (procedure 4: CR7 or CR3) */
    CHECK(sw == first || sw == also);
    urdos_card_reset(&card);                             /* d) */
    CHECK_EQ_U(select_usim(), 0x9000);                   /* e) */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000); /* f) */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);  /* g) */
    CHECK_EQ_U(identity(), 0x6985);                      /* h) CR2: aborted */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7FFF"), 0x9000);  /* i) */
}

/* Procedures 1 (profile B) and 2 (profile A): the known answer, then another identity of the same scheme. */
static void concealing(const known *k, const char *info)
{
    uint8_t first[URDOS_RESPONSE_MAX];
    uint8_t want[URDOS_RESPONSE_MAX];
    size_t first_len;
    size_t want_len = hex_bytes(k->suci, want, sizeof(want));

    start_identity(info, k->routing, k->seed);
    steps_a_to_i(0x6982, 0x6982);
    /*
     * j) CR1 to CR4, with the length of the known answer: the card draws the ephemeral key before
     * its answer is held to Le, so a GET IDENTITY answered '6C xx' has used the first one.
     */
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, (uint8_t)want_len), 0x9000);
    CHECK(out_len == want_len + 2u && memcmp(out, want, want_len) == 0);
    first_len = out_len;
    memcpy(first, out, first_len);
    CHECK_EQ_U(identity(), 0x9000);                                  /* k) CR5 */
    CHECK(out_len == first_len && out[0] == 0xA1 && out[8] == k->scheme && out[9] == k->key_id);
    CHECK(memcmp(out, first, first_len) != 0);
}

static void test_identity_procedures(void)
{
    CHECK(KNOWN[0].scheme == 1u && KNOWN[0].key_id == 0x1Bu && strcmp(KNOWN[0].key, KEY_A) == 0);
    CHECK(KNOWN[1].scheme == 2u && KNOWN[1].key_id == 0x2Cu && strcmp(KNOWN[1].key, KEY_B) == 0);
    concealing(&KNOWN[1], INFO_B); /* procedure 1, profile B */
    concealing(&KNOWN[0], INFO_A); /* procedure 2, profile A */
    /* Procedure 3: the null scheme; the same identity twice (CR5, CR6). */
    start_identity("A0020000", "F0FFFFFF", TEST_SEED);
    steps_a_to_i(0x6982, 0x6982);
    CHECK_EQ_U(identity(), 0x9000);                                  /* j) */
    CHECK(out_len == 17u && out[0] == 0xA1 && out[8] == 0x00);
    {
        uint8_t first[17];

        memcpy(first, out, sizeof(first));
        CHECK_EQ_U(identity(), 0x9000);                              /* k) */
        CHECK(out_len == 17u && memcmp(out, first, sizeof(first)) == 0);
    }
    /* Procedure 4: service 125 not available, the key provisioned: '69 85' (CR7). */
    start_identity(INFO_A, "F0FFFFFF", TEST_SEED);
    {
        uint8_t byte;

        CHECK(urdos_fs_read(&ref_fs, tree.ust, (125u - 1u) / 8u, &byte, 1u));
        byte &= (uint8_t)~(1u << ((125u - 1u) % 8u));
        CHECK(urdos_fs_write(&ref_fs, tree.ust, (125u - 1u) / 8u, &byte, 1u));
    }
    steps_a_to_i(0x6985, 0x6982);
    CHECK_EQ_U(identity(), 0x6985);                                  /* j) CR7 */
}

void test_conf_usim(void)
{
    test_authenticate();
    test_gsm_context();
    test_security_management();
    test_identity_procedures();
}
