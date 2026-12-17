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
 * UrdOS tests: GET IDENTITY. 3GPP TS 31.102 v19.5 clause 7.5 with the conditions of its clause
 * 7.5.1.1, the scheme and key choice of TCA v3.4.1 clause 12.2, and the SUCI laid out as clause
 * 7.5.2.1 has it. The first SUCI of a card session is known from the second implementations
 * (tests/suci_reference.py: the generator's bytes, and ECIES on another library).
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/ecies.h"
#include "urdos/random.h"
#include "urdos/suci.h"

#define USIM "A0000000871002FF49FF0589"
#define ISIM "A0000000871004FF49FF0589"
#define PIN1 "30303030FFFFFFFF"
#define KEY_A "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650"
#define KEY_B "0472da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd15a7ded52fcbb097a4ed250e036c7b9c8c7004c4eedc4f068cd7bf8d3f900e3b4"
#define KEY_B_COMPRESSED "0272da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1"
/* EF.SUCI_Calc_Info_USIM with one scheme and one key: profile A with key identifier '1B', profile B with '2C'. */
#define INFO_A "A0020101 A125 80011B 8120" KEY_A
#define INFO_B "A0020201 A146 80012C 8141" KEY_B
/* The SUCI of the test image under the null scheme: '01', MCC 001 and MNC 01, Routing Indicator 0, scheme 0, key 0, the MSIN 0123456789. */
#define NULL_SUCI "A10D 01 00F110 F0FF 00 00 1032547698"

/* The image with a USIM that computes its identity, the USIM selected. */
static void start_on(test_backing backing, const char *info, unsigned more)
{
    test_image_suci_info = info;
    fresh_on(backing, TEST_IMAGE_SUCI | more);
    test_image_suci_info = "A0020000";
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
}

/* The same with one of the files left out or misshapen. */
static void start_shaped(test_suci_shape shape, const char *info)
{
    test_image_suci_shape = shape;
    start_on(TEST_ON_BUFFER, info, 0u);
    test_image_suci_shape = TEST_SUCI_WHOLE;
}

static void start(const char *info)
{
    start_on(TEST_ON_BUFFER, info, 0u);
}

/* GET IDENTITY in the SUCI context with Le '00', and again with the length the card names; the last status word, the data in `out`. */
static unsigned identity(void)
{
    unsigned sw = RUN(0x80, 0x78, 0x00, 0x01, 0x00);

    if ((sw & 0xFF00u) == 0x6C00u) {
        sw = RUN(0x80, 0x78, 0x00, 0x01, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

static bool out_is_hex(const char *hex)
{
    uint8_t expected[URDOS_RESPONSE_MAX];
    size_t len = hex_bytes(hex, expected, sizeof(expected));

    return out_len == len + 2u && memcmp(out, expected, len) == 0;
}

static void set_service(unsigned service, bool available)
{
    uint8_t byte;

    CHECK(urdos_fs_read(&ref_fs, tree.ust, (service - 1u) / 8u, &byte, 1u));
    byte = (uint8_t)(available ? (byte | (1u << ((service - 1u) % 8u))) : (byte & ~(1u << ((service - 1u) % 8u))));
    CHECK(urdos_fs_write(&ref_fs, tree.ust, (service - 1u) / 8u, &byte, 1u));
}

static void write_hex(urdos_node file, uint32_t offset, const char *hex)
{
    uint8_t bytes[200];
    size_t len = hex_bytes(hex, bytes, sizeof(bytes));

    CHECK(urdos_fs_write(&ref_fs, file, offset, bytes, len));
}

/* ---- the null scheme, as the GSMA test profile configures it ---- */
static void test_null_scheme(void)
{
    start("A0020000");
    /* The length is the card's to say: '6C 0F' for Le '00', then the data object. */
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6C0F);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x0F), 0x9000);
    CHECK(out_is_hex(NULL_SUCI));
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x10), 0x6C0F);
    /* An Le shorter than the data object: that much of it, and the rest with GET RESPONSE (TS 102 221 v18.4 clause 7.3.1.1.5.1). */
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x0E), 0x6101);
    CHECK(out_len == 16u && memcmp(out, "\xA1\x0D\x01\x00\xF1\x10\xF0\xFF\x00\x00\x10\x32\x54\x76", 14) == 0);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x01), 0x9000);
    CHECK(out_len == 3u && out[0] == 0x98);
    /* It does not conceal, so it is the same every time, and needs no random number: an image without a seed gives it too. */
    CHECK_EQ_U(identity(), 0x9000);
    CHECK(out_is_hex(NULL_SUCI));
    CHECK(!card.random.seeded);
    start_on(TEST_ON_BUFFER, "A0020000", TEST_IMAGE_NO_SEED);
    CHECK_EQ_U(identity(), 0x9000);
    CHECK(out_is_hex(NULL_SUCI));
    /* From a directory under the USIM as from its ADF, and on a logical channel. */
    start("A0020000");
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 5FC0"), 0x9000);
    CHECK_EQ_U(identity(), 0x9000);
    CHECK(out_is_hex(NULL_SUCI));
    /* Another Routing Indicator, an MNC of three digits: 001 010 123456789. */
    write_hex(tree.routing, 0u, "10F2");
    write_hex(tree.ad, 3u, "03");
    CHECK_EQ_U(identity(), 0x9000);
    CHECK(out_is_hex("A10D 01 000110 10F2 00 00 21436587F9"));
    /* Four digits, and bytes 3 and 4 of the file, which are RFU, count for nothing. */
    write_hex(tree.routing, 0u, "21430000");
    CHECK_EQ_U(identity(), 0x9000);
    CHECK(out_is_hex("A10D 01 000110 2143 00 00 21436587F9"));
    /* An IMSI of 14 digits with an MNC of two: 001 01 012345678, an MSIN of nine digits. */
    write_hex(tree.ad, 3u, "02");
    write_hex(tree.imsi, 0u, "0801101010325476F8");
    CHECK_EQ_U(identity(), 0x9000);
    CHECK(out_is_hex("A10D 01 00F110 2143 00 00 10325476F8"));
    /* The shortest IMSI: 001 01 7. The data object is as much shorter. */
    write_hex(tree.imsi, 0u, "04011010F7FFFFFFFF");
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6C0B);
    CHECK_EQ_U(identity(), 0x9000);
    CHECK(out_is_hex("A109 01 00F110 2143 00 00 F7"));
    /* On a logical channel as on the basic one. */
    start("A0020000");
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x9000);
    CHECK_EQ_U(out[0], 1);
    CHECK_EQ_U(run_hex("01 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(RUN(0x81, 0x78, 0x00, 0x01, 0x0F), 0x9000);
    CHECK(out_is_hex(NULL_SUCI));
}

/* ---- no key provisioned for the scheme: the null scheme, and it says so ---- */
static void test_no_key(void)
{
    static const char *const cases[] = {
        "A0020100 A125 80011B 8120" KEY_A,       /* key index 0 */
        "A0020102 A125 80011B 8120" KEY_A,       /* an index past the list */
        "A0020101",                              /* no key list */
        "A0040C01 0100",                         /* an operator's scheme the card does not have, then profile A without a key */
        "A0020203 A125 80011B 8120" KEY_A,       /* profile B with an index past the list */
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        start(cases[i]);
        CHECK_EQ_U(identity(), 0x9000);
        CHECK(out_is_hex(NULL_SUCI));            /* scheme 0 and key identifier 0, not the scheme that was configured */
    }
}

typedef struct {
    const char *seed;
    unsigned scheme, key_id;
    const char *key, *routing;
    unsigned draws;
    const char *suci, *unblinded;
} known;

/* ---- ECIES: the first SUCI of a card session is the second implementations', on every storage ---- */
static void test_known_answers(test_backing backing)
{
    static const known cases[] = {
#include "data/suci_custom.inc"
    };
    char info[400];
    unsigned redrawn = 0;
    size_t i;

    CHECK_EQ_U(sizeof(cases) / sizeof(cases[0]), 6);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t key_len = strlen(cases[i].key) / 2u;
        uint8_t first[URDOS_RESPONSE_MAX];
        size_t first_len;

        /* The scheme list with this scheme and key index 1, the key list with this key under its identifier. */
        CHECK(key_len == 32u || key_len == 65u);
        snprintf(info, sizeof(info), "A002%02X01 A1%02X 8001%02X 81%02X%s", cases[i].scheme, (unsigned)(key_len + 5u), cases[i].key_id,
                 (unsigned)key_len, cases[i].key);
        test_image_routing = cases[i].routing;
        test_image_seed = cases[i].seed;
        start_on(backing, info, 0u);
        test_image_routing = "F0FFFFFF";
        test_image_seed = TEST_SEED;
        CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, (uint8_t)(strlen(cases[i].suci) / 2u)), 0x9000);
        CHECK(out_is_hex(cases[i].suci));
        first_len = out_len;
        memcpy(first, out, first_len);
        redrawn += (cases[i].draws > 1u) ? 1u : 0u;
        /*
         * The library blinds its point multiplications, and the bytes for that are the card's
         * random numbers too: the generator has moved on by more than the ephemeral key, so a
         * challenge is not what it would be straight after the key.
         */
        CHECK_EQ_U(RUN(0x00, 0x84, 0x00, 0x00, 0x08), 0x9000);
        CHECK(out_len == 10u && !out_is_hex(cases[i].unblinded));
        memcpy(out, first, first_len);
        out_len = first_len;
        /* Every SUCI has an ephemeral key of its own: the next one has the same eight octets in front and nothing else in common. */
        CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, (uint8_t)(strlen(cases[i].suci) / 2u)), 0x9000);
        CHECK_EQ_U(out_len, first_len);
        CHECK(memcmp(out, first, 10) == 0 && memcmp(&out[10], &first[10], 32) != 0);
        /* And so in the next card session, after a reset and after the power was off. */
        urdos_card_reset(&card);
        CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
        CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, (uint8_t)(strlen(cases[i].suci) / 2u)), 0x9000);
        CHECK(memcmp(out, first, 10) == 0 && memcmp(&out[10], &first[10], 32) != 0);
        CHECK(power_cycle());
        CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
        CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, (uint8_t)(strlen(cases[i].suci) / 2u)), 0x9000);
        CHECK(memcmp(out, first, 10) == 0 && memcmp(&out[10], &first[10], 32) != 0);
    }
    /*
     * One of the vectors has a seed, found by search, whose first draw is no private key of
     * secp256r1 (it is not below the order of the curve): for profile B the card draws again
     * and the identity is made with the second draw; for profile A the first draw is a key.
     */
    CHECK_EQ_U(redrawn, 1);
}

/* ---- when the command is not to be executed: clauses 7.5.1 and 7.5.1.1 ---- */
static void test_conditions(void)
{
    /* P1 is '00'; P2 names a context of Table 7.5.2-1; the command has an Le and no data. */
    start(INFO_A);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x01, 0x01, 0x00), 0x6A86);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x00, 0x00), 0x6A86);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x03, 0x00), 0x6A86);
    /* b8 of P2 is '-' in Table 7.5.2-1 (TS 102 221 v18.4 Table 11.34b gives it the reference data): '81' is the SUCI context. */
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x81, 0x00), 0x6C37);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x83, 0x00), 0x6A86);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x80, 0x00), 0x6A86);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01), 0x6700);
    CHECK_EQ_U(run_hex("80 78 00 01 02 0000"), 0x6700);      /* "Command parameters/data: None" */
    CHECK_EQ_U(run_hex("80 78 00 01 02 0000 00"), 0x6700);
    /* TS 102 221 v18.4 Table 11.34b has P2 '00' for an identity the application knows without being told; a USIM names a context. */
    /* The other class has no such instruction. */
    CHECK_EQ_U(RUN(0x00, 0x78, 0x00, 0x01, 0x00), 0x6D00);
    /* The SUCI 5G NSWO context: '69 85' while service 142 is not available; with it, the NAI of clause 7.5.2.2. */
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x02, 0x00), 0x6985);
    set_service(142u, true);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x02, 0x00) & 0xFF00u, 0x6C00);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x37), 0x9000);   /* the SUCI context is not touched by it */
    set_service(142u, false);
    /* A SUPI that is a NAI (service 130) with nothing in EF.SUPI_NAI: not configured, as a missing file of the IMSI is. */
    set_service(130u, true);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6A88);
    set_service(130u, false);
    /* Service 124 not available, or the ME is to calculate (124 without 125): '69 85'. */
    set_service(125u, false);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6985);
    set_service(124u, false);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6985);
    set_service(125u, true);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6985);   /* 125 without 124 counts for nothing */
    set_service(124u, true);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x37), 0x9000);
    /* An EF.UST too short to have service 124 says it is not available. */
    fresh();
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6985);

    /*
     * An application that is no USIM has no such command, whatever files it holds: an ISIM
     * with a service table, an IMSI and the files of the calculation under the same identifiers.
     */
    start_shaped(TEST_SUCI_TWIN_IN_ISIM, "A0020000");
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x0F), 0x9000);   /* the USIM of this image answers */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " ISIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F38"), 0x9000);      /* the files are there */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 5FD0"), 0x9000);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6985);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x0F), 0x6985);

    /* No USIM selected: the MF, and an ISIM, which has no such command. */
    start(INFO_A);
    urdos_card_reset(&card);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6985);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " ISIM), 0x9000);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6985);
    /* The USIM was selected, and the current directory is outside it now. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6985);
    /* "a successful PIN verification procedure has been performed": with PIN 1 enabled, in this card session. */
    start(INFO_A);
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x9000);
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6982);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x37), 0x9000);
}

/* ---- information that is "not correctly configured in the USIM": an error, and never the identity in clear ---- */
static void test_not_configured(void)
{
    static const char *const infos[] = {
        "A000",                                              /* an empty scheme list */
        "A0020C01 A125 80011B 8120" KEY_A,                   /* only a scheme the card does not have */
        "FFFFFFFF",                                          /* never written */
        "A0040101 0102 A125 80011B 8120" KEY_A,              /* a scheme twice */
        "A0020000 00",                                       /* neither a key list nor bytes never written after the scheme list */
        "A0020101 A100",                                     /* a key list without a key */
        "A0020101 A125 80011B 8220" KEY_A,                   /* a key list that is none */
        "A0020101 A124 80011B 811F 5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a6",  /* a key of 31 octets for profile A */
        "A0020101 A125 80011B 8120 0000000000000000000000000000000000000000000000000000000000000000",  /* a point of small order */
        "A0020101 A125 80011B 8120 e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "A0020201 A125 80012C 8120" KEY_A,                   /* a key of profile A's length for profile B */
        /* "The Home Network Public Key for Profile B is coded in uncompressed format": a compressed one is not correctly formatted. */
        "A0020201 A126 80012C 8121" KEY_B_COMPRESSED,
        /* Not compressed, and no point of the curve: the last octet of Y changed. */
        "A0020201 A146 80012C 8141 0472da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd15a7ded52fcbb097a4ed250e036c7b9c8c7004c4eedc4f068cd7bf8d3f900e3b5",
        /* No form of a point. */
        "A0020201 A146 80012C 8141 0572da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd15a7ded52fcbb097a4ed250e036c7b9c8c7004c4eedc4f068cd7bf8d3f900e3b4",
        "A0020201 A147 80012C 8142" KEY_B "00",              /* longer than any key */
    };
    static const test_suci_shape shapes[] = {
        TEST_SUCI_NO_5GS,        TEST_SUCI_NO_ROUTING, TEST_SUCI_ROUTING_RECORDS, TEST_SUCI_ROUTING_SHORT, TEST_SUCI_NO_SAIP,   TEST_SUCI_NO_INFO,
        TEST_SUCI_INFO_RECORDS,  TEST_SUCI_NO_AD,      TEST_SUCI_AD_SHORT,        TEST_SUCI_AD_RECORDS,    TEST_SUCI_IMSI_SHORT,
    };
    urdos_node files[4];
    size_t i;

    for (i = 0; i < sizeof(infos) / sizeof(infos[0]); i++) {
        start(infos[i]);
        CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6A88);
        CHECK_EQ_U(out_len, 2);
        CHECK(!card.random.seeded);                          /* refused before anything was drawn */
    }
    /* A file of the calculation that is not there, is no transparent file, or is shorter than what is read of it (TCA v3.4.1 Annex E). */
    CHECK_EQ_U(sizeof(shapes) / sizeof(shapes[0]), TEST_SUCI_SHAPES - 1);
    for (i = 0; i < sizeof(shapes) / sizeof(shapes[0]); i++) {
        start_shaped(shapes[i], INFO_A);
        CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6A88);
        CHECK(!card.random.seeded);
        /* And so with the null scheme configured: the identity does not leave on half a configuration. */
        start_shaped(shapes[i], "A0020000");
        CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6A88);
        CHECK_EQ_U(out_len, 2);
    }
    /* A file that is deactivated is not one the calculation reads; activated again it is. */
    start(INFO_A);
    files[0] = tree.imsi;
    files[1] = tree.ad;
    files[2] = tree.routing;
    files[3] = tree.suci_info;
    for (i = 0; i < 4u; i++) {
        CHECK(urdos_fs_set_lcs(&ref_fs, files[i], URDOS_LCS_DEACTIVATED));
        CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6A88);
        CHECK(urdos_fs_set_lcs(&ref_fs, files[i], URDOS_LCS_ACTIVATED));
        CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x37), 0x9000);
    }
    /* The IMSI, the length of its MNC, the Routing Indicator. */
    write_hex(tree.imsi, 0u, "080A");                        /* no IMSI */
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6A88);
    write_hex(tree.imsi, 0u, "0809");
    write_hex(tree.ad, 3u, "04");                            /* an MNC of four digits */
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6A88);
    write_hex(tree.ad, 3u, "00");                            /* the value for a SUPI that is a NAI */
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6A88);
    write_hex(tree.ad, 3u, "12");                            /* an RFU bit */
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6A88);
    write_hex(tree.ad, 3u, "02");
    write_hex(tree.routing, 0u, "FAFF");                     /* a nibble that is no digit */
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6A88);
    write_hex(tree.routing, 0u, "FFFF");                     /* no digit: the file "shall contain at least one valid digit" */
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6A88);
    write_hex(tree.routing, 0u, "F0FF");
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x37), 0x9000);
    /* A USIM without EF.AD and with a short EF.UST (the image the other tests use) has no service 124 to begin with. */
    fresh();
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6985);
}

/* ---- a file longer than one command's data: four keys of 65 octets, the fourth the one named ---- */
static void test_long_file(void)
{
    static char info[1200];

    snprintf(info, sizeof(info), "A0040C00 0204 A1 820118 800141 8141%s 800142 8141%s 800143 8141%s 800144 8141%s", KEY_B, KEY_B, KEY_B, KEY_B);
    start(info);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x38), 0x9000);
    CHECK(out[0] == 0xA1 && out[1] == 0x36 && out[8] == 0x02 && out[9] == 0x44 && (out[10] == 0x02 || out[10] == 0x03));
    /* The list cut by one byte: the file is not one the card reads. */
    info[strlen(info) - 2u] = '\0';
    start(info);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6A88);
}

/* ---- the ephemeral key is a random number of the card: no number, no SUCI; and never the same key twice ---- */
static void test_ephemeral(void)
{
    uint8_t first[URDOS_RESPONSE_MAX];

    /* No seed on the storage. */
    start_on(TEST_ON_BUFFER, INFO_A, TEST_IMAGE_NO_SEED);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x37), 0x6F00);
    CHECK_EQ_U(out_len, 2);
    /* A seed that cannot be replaced: nothing leaves, and the first SUCI afterwards is the one of a fresh card. */
    start(INFO_A);
    test_store.refuse_writes = true;
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x37), 0x6400);
    CHECK_EQ_U(out_len, 2);
    CHECK(!card.random.seeded);
    test_store.refuse_writes = false;
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x37), 0x9000);
    memcpy(first, out, out_len);
    start(INFO_A);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x37), 0x9000);
    CHECK(out_len == 0x39u && memcmp(out, first, 0x37) == 0);
    /* The same for profile B, whose answer is one octet longer. */
    start_on(TEST_ON_BUFFER, INFO_B, TEST_IMAGE_NO_SEED);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x38), 0x6F00);
    start(INFO_B);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x00), 0x6C38);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x38), 0x9000);
    CHECK(out[0] == 0xA1 && out[1] == 0x36 && out[8] == 0x02 && out[9] == 0x2C && (out[10] == 0x02 || out[10] == 0x03));
    /* What the library took of the arena for the curve is given back: the generator's share is what stays. */
    if (urdos_crypto_arena_bounded()) {
        size_t share = urdos_crypto_arena_used();

        CHECK(share > 0u && share < 512u);
        CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x38), 0x9000);
        CHECK_EQ_U(urdos_crypto_arena_used(), share);
        urdos_card_reset(&card);
        CHECK_EQ_U(urdos_crypto_arena_used(), 0);
    }
}

/*
 * ---- a crypto arena with no room ----
 * Generators that a test keeps alive take the arena up. A concealment that finds no room is a
 * technical problem: '6F 00', no data, and everything it took given back. With room again the
 * command works. The same when not even the card's own generator fits.
 */
static void test_arena_full(void)
{
    /* As many generators as the arena could hold, whatever its size (test_rsp_pki.c does the same). */
    static urdos_random hogs[URDOS_CRYPTO_ARENA_BYTES / 232u + 1u];
    static const uint8_t seed[URDOS_RANDOM_SEED_LEN] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                                         17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 };
    unsigned held = 0;
    unsigned refused_at = 0;
    unsigned i;
    size_t used;

    if (!urdos_crypto_arena_bounded()) {
        return;                            /* a build for the sanitizers: the C library's heap has no end to reach */
    }
    /* The card's generator is there already: the curve is what finds no room. */
    start(INFO_B);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x38), 0x9000);
    memset(hogs, 0, sizeof(hogs));
    for (i = 0; i < sizeof(hogs) / sizeof(hogs[0]) && refused_at == 0u; i++) {
        unsigned sw;

        if (!urdos_random_seed(&hogs[i], seed, sizeof(seed))) {
            break;
        }
        held++;
        used = urdos_crypto_arena_used();
        sw = RUN(0x80, 0x78, 0x00, 0x01, 0x38);
        if (sw != 0x9000u) {
            refused_at = held;
            CHECK_EQ_U(sw, 0x6F00);
            CHECK_EQ_U(out_len, 2);
            CHECK(card.random.seeded);     /* the generator is none the worse for it */
        }
        CHECK_EQ_U(urdos_crypto_arena_used(), used);
    }
    CHECK(refused_at >= 1u);
    for (i = 0; i < held; i++) {
        urdos_random_clear(&hogs[i]);
    }
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x38), 0x9000);

    /* No room for the card's generator: nothing is drawn, and nothing is left behind. */
    start(INFO_A);
    CHECK(!card.random.seeded);
    CHECK_EQ_U(urdos_crypto_arena_used(), 0);
    memset(hogs, 0, sizeof(hogs));
    held = 0;
    for (i = 0; i < sizeof(hogs) / sizeof(hogs[0]); i++) {
        if (!urdos_random_seed(&hogs[i], seed, sizeof(seed))) {
            break;
        }
        held++;
    }
    CHECK(held >= 2u && held < sizeof(hogs) / sizeof(hogs[0])); /* the arena is full */
    used = urdos_crypto_arena_used();
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x37), 0x6F00);
    CHECK_EQ_U(out_len, 2);
    CHECK(!card.random.seeded);
    CHECK_EQ_U(urdos_crypto_arena_used(), used);
    for (i = 0; i < held; i++) {
        urdos_random_clear(&hogs[i]);
    }
    CHECK_EQ_U(urdos_crypto_arena_used(), 0);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, 0x37), 0x9000);
    CHECK(card.random.seeded);
}

/*
 * ---- the power cut at every flash operation of a card session's first GET IDENTITY ----
 * An ephemeral public key that left the card is never the next session's: the seed it came from
 * was replaced before it left.
 */
static void test_power_cut(test_backing backing, const char *info, unsigned le)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    unsigned long total;
    unsigned long cut;
    unsigned left = 0;

    start_on(backing, info, 0u);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    card_flash.ops = 0;
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, (uint8_t)le), 0x9000);
    total = card_flash.ops;
    CHECK(total >= 2u);
    for (cut = 1; cut <= total; cut++) {
        uint8_t gone[URDOS_RESPONSE_MAX];
        bool data_left;
        unsigned sw;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle() || run_hex("00 A4 04 0C 0C " USIM) != 0x9000) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0;
        card_flash.cut_at = cut;
        card_flash.style = CUT_PART;
        card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
        sw = RUN(0x80, 0x78, 0x00, 0x01, (uint8_t)le);
        data_left = sw == 0x9000 && out_len == le + 2u;
        if (data_left) {
            memcpy(gone, out, le);
        }
        card_flash.cut_at = 0u;
        if (!power_cycle() || run_hex("00 A4 04 0C 0C " USIM) != 0x9000) {
            CHECK(false);
            return;
        }
        CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, (uint8_t)le), 0x9000);
        if (data_left) {
            left++;
            if (memcmp(&out[10], &gone[10], 32) == 0) {
                CHECK(false);
                printf("  GET IDENTITY cut at operation %lu: the next card session uses the same ephemeral key\n", cut);
            }
        }
        CHECK(!card_flash.violation);
    }
    CHECK(left <= total);
}

/* ---- a SUPI in the form of a NAI (service 130): TS 31.102 v19.5 clause 7.5.2.1 ---- */

/* EF.SUPI_NAI as hex: one TLV of `tag` with the NAI `text`, its length in one octet or as '81' and one. */
static const char *nai_file(uint8_t tag, const char *text, bool long_form)
{
    static char hex[2u * (4u + URDOS_SUPI_NAI_MAX) + 1u];
    size_t len = strlen(text);
    size_t at = (size_t)snprintf(hex, sizeof(hex), long_form ? "%02X81%02X" : "%02X%02X", tag, (unsigned)len);

    for (size_t i = 0; i < len && at + 2u < sizeof(hex); i++) {
        at += (size_t)snprintf(&hex[at], sizeof(hex) - at, "%02X", (unsigned char)text[i]);
    }
    return hex;
}

/* The image with EF.SUPI_NAI as `file` says, these other files, and service 130 available; the USIM selected. */
static void start_nai(const char *file, const char *routing, const char *info)
{
    test_image_supi_nai = file;
    test_image_routing = routing;
    start(info);
    test_image_supi_nai = "";
    test_image_routing = "F0FFFFFF";
    set_service(130u, true);
}

/* The SUCI the card gave: tag 'A1', its length "coded according to ISO/IEC 8825-1", byte 1, the NAI as UTF-8. */
static bool suci_nai_is(uint8_t first, const char *nai)
{
    size_t len = strlen(nai);
    size_t head = (1u + len < 0x80u) ? 2u : 3u;

    if (out_len != head + 1u + len + 2u || out[0] != 0xA1u) {
        return false;
    }
    if (head == 2u ? out[1] != 1u + len : (out[1] != 0x81u || out[2] != 1u + len)) {
        return false;
    }
    return out[head] == first && memcmp(&out[head + 1u], nai, len) == 0;
}

static void test_nai(void)
{
    static const char *const not_configured[] = {
        "8300",                                       /* a tag that is none of the three */
        "8000",                                       /* an empty NAI */
        "80FE",                                       /* longer than RFC 7542's 253 octets */
        "8082001275736572313740",                     /* a length in more octets than '81' and one */
        "8006757365723137",                           /* "user17": no "@" */
        "800C406578616D706C652E636F6D",               /* "@example.com": no username */
        "800E75736572313740657861",                   /* a length beyond what the TLV holds: the next octets are 'FF' */
        "800D7573657231374065786D706C65",             /* "user17@exmple": a realm of one label */
        "8012C08075736572406578616D706C652E636F6D",   /* "\xC0\x80user@example.com": an octet that begins no UTF-8 sequence */
    };
    /*
     * The files of the calculation, one missing or odd at a time (the shapes of the IMSI's test): a
     * network specific identifier needs DF.5GS, the Routing Indicator and the schemes, a Global
     * Cable Identifier only EF.SUPI_NAI in DF.5GS; neither reads EF.IMSI or EF.AD.
     */
    static const struct {
        test_suci_shape shape;
        unsigned nsi, gci;
    } shapes[] = {
        { TEST_SUCI_NO_5GS, 0x6A88, 0x6A88 },          { TEST_SUCI_NO_ROUTING, 0x6A88, 0x9000 }, { TEST_SUCI_ROUTING_RECORDS, 0x6A88, 0x9000 },
        { TEST_SUCI_ROUTING_SHORT, 0x6A88, 0x9000 },   { TEST_SUCI_NO_SAIP, 0x6A88, 0x9000 },    { TEST_SUCI_NO_INFO, 0x6A88, 0x9000 },
        { TEST_SUCI_INFO_RECORDS, 0x6A88, 0x9000 },    { TEST_SUCI_NO_AD, 0x9000, 0x9000 },      { TEST_SUCI_AD_SHORT, 0x9000, 0x9000 },
        { TEST_SUCI_AD_RECORDS, 0x9000, 0x9000 },      { TEST_SUCI_IMSI_SHORT, 0x9000, 0x9000 },
    };
    char long_name[260];
    size_t i;

    /* A network specific identifier with the null scheme: the example of TS 23.003 v19.7 clause 28.7.3. */
    start_nai(nai_file(0x80u, "user17@example.com", false), "76F8FFFF", "A0020000");
    CHECK_EQ_U(identity(), 0x9000);
    CHECK(suci_nai_is(0x11u, "type1.rid678.schid0.useriduser17@example.com"));
    /*
     * The same on the USIM as TS 31.102 v19.5 has it with service 130 (no EF.IMSI, the MNC length 0
     * in EF.AD; TS 31.122 v18.6 clause 7.1 procedure 4). The other cases keep both files, which the
     * card leaves unread.
     */
    test_image_suci_shape = TEST_SUCI_NAI_USIM;
    start_nai(nai_file(0x80u, "user17@example.com", false), "76F8FFFF", "A0020000");
    test_image_suci_shape = TEST_SUCI_WHOLE;
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x6A82);
    CHECK_EQ_U(identity(), 0x9000);
    CHECK(suci_nai_is(0x11u, "type1.rid678.schid0.useriduser17@example.com"));
    /* The same read through a length in the long form, which ISO/IEC 8825-1 allows for a short value. */
    start_nai(nai_file(0x80u, "user17@example.com", true), "76F8FFFF", "A0020000");
    CHECK_EQ_U(identity(), 0x9000);
    CHECK(suci_nai_is(0x11u, "type1.rid678.schid0.useriduser17@example.com"));
    /*
     * A Global Cable Identifier (example 2 of clause 28.15.5) and a Global Line Identifier:
     * "rid0.schid0" whatever the files say, here a Routing Indicator 678 and profile A.
     */
    start_nai(nai_file(0x82u, "00-00-5E-00-53-00@operator.com", false), "76F8FFFF", INFO_A);
    CHECK_EQ_U(identity(), 0x9000);
    CHECK(suci_nai_is(0x21u, "type3.rid0.schid0.userid00-00-5E-00-53-00@operator.com"));
    start_nai(nai_file(0x81u, "line17@example.com", false), "76F8FFFF", INFO_B);
    CHECK_EQ_U(identity(), 0x9000);
    CHECK(suci_nai_is(0x31u, "type2.rid0.schid0.useridline17@example.com"));
    /* A username beyond ASCII goes as its UTF-8 octets. */
    start_nai(nai_file(0x80u, "\xC3\xBC" "ser@example.com", false), "F0FFFFFF", "A0020000");
    CHECK_EQ_U(identity(), 0x9000);
    CHECK(suci_nai_is(0x11u, "type1.rid0.schid0.userid\xC3\xBC" "ser@example.com"));
    /* Files that are no SUPI: "not correctly configured" (clause 7.5.1.1). */
    for (i = 0; i < sizeof(not_configured) / sizeof(not_configured[0]); i++) {
        start_nai(not_configured[i], "F0FFFFFF", "A0020000");
        CHECK_EQ_U(identity(), 0x6A88);
    }
    /* A network specific identifier needs the Routing Indicator as an IMSI does; the other two do not. */
    test_image_suci_shape = TEST_SUCI_NO_ROUTING;
    start_nai(nai_file(0x80u, "user17@example.com", false), "F0FFFFFF", "A0020000");
    CHECK_EQ_U(identity(), 0x6A88);
    start_nai(nai_file(0x82u, "00-00-5E-00-53-00@operator.com", false), "F0FFFFFF", "A0020000");
    CHECK_EQ_U(identity(), 0x9000);
    CHECK_EQ_U(sizeof(shapes) / sizeof(shapes[0]), TEST_SUCI_SHAPES - 1);
    for (i = 0; i < sizeof(shapes) / sizeof(shapes[0]); i++) {
        test_image_suci_shape = shapes[i].shape;
        start_nai(nai_file(0x80u, "user17@example.com", false), "F0FFFFFF", "A0020000");
        CHECK_EQ_U(identity(), shapes[i].nsi);
        start_nai(nai_file(0x82u, "00-00-5E-00-53-00@operator.com", false), "F0FFFFFF", "A0020000");
        CHECK_EQ_U(identity(), shapes[i].gci);
    }
    test_image_suci_shape = TEST_SUCI_WHOLE;
    /* A NAI whose SUCI does not fit the 256 octets of a response, and a username too long for the scheme input of profile A. */
    memset(long_name, 'u', 240u);
    memcpy(&long_name[240], "@a.bc", 6u);
    start_nai(nai_file(0x80u, long_name, true), "F0FFFFFF", "A0020000");
    CHECK_EQ_U(identity(), 0x6A88);
    memset(long_name, 'u', 65u);
    memcpy(&long_name[65], "@example.com", 13u);
    start_nai(nai_file(0x80u, long_name, false), "F0FFFFFF", INFO_A);
    CHECK_EQ_U(identity(), 0x6A88);
    /* The length's two forms meet at 128 octets: a NAI of 126 octets has a SUCI of 127, one of 127 a SUCI of 128. */
    memset(long_name, 'u', 90u);
    memcpy(&long_name[90], "@example.com", 13u);
    start_nai(nai_file(0x80u, long_name, false), "F0FFFFFF", "A0020000");
    CHECK_EQ_U(identity(), 0x9000);
    CHECK(out_len == 2u + 127u + 2u && out[1] == 127u && out[2] == 0x11u);
    memset(long_name, 'u', 91u);
    memcpy(&long_name[91], "@example.com", 13u);
    start_nai(nai_file(0x80u, long_name, false), "F0FFFFFF", "A0020000");
    CHECK_EQ_U(identity(), 0x9000);
    CHECK(out_len == 3u + 128u + 2u && out[1] == 0x81u && out[2] == 128u && out[3] == 0x11u);
    /*
     * The longest username the scheme input takes, 64 octets, concealed with profile A and key 27:
     * with the realm "a.b" the NAI is the 252 octets a response holds after byte 1, so the
     * limit of the input is the only one that can refuse it.
     */
    memset(long_name, 'u', 64u);
    memcpy(&long_name[64], "@a.b", 5u);
    start_nai(nai_file(0x80u, long_name, false), "F0FFFFFF", INFO_A);
    CHECK_EQ_U(identity(), 0x9000);
    CHECK(out_len == 3u + 1u + 252u + 2u && out[1] == 0x81u && out[2] == 253u && out[3] == 0x11u);
    CHECK(memcmp(&out[4], "type1.rid0.schid1.hnkey27.ecckey", 32u) == 0);
    /* The longest that fits: 252 octets of NAI after byte 1 and the length in two octets. */
    memset(long_name, 'u', 223u);
    memcpy(&long_name[223], "@a.bc", 6u);
    start_nai(nai_file(0x80u, long_name, true), "F0FFFFFF", "A0020000");
    CHECK_EQ_U(identity(), 0x9000);
    CHECK_EQ_U(out_len, 256u + 2u);
    /* One octet more is a SUCI of 257 octets. */
    memset(long_name, 'u', 224u);
    memcpy(&long_name[224], "@a.bc", 6u);
    start_nai(nai_file(0x80u, long_name, true), "F0FFFFFF", "A0020000");
    CHECK_EQ_U(identity(), 0x6A88);
    CHECK_EQ_U(out_len, 2u);
    /* Service 146 with a NAI: the NID is in the realm the profile wrote (its first reading). */
    start_nai(nai_file(0x80u, "user17@example.com", false), "F0FFFFFF", "A0020000");
    set_service(146u, true);
    CHECK_EQ_U(identity(), 0x9000);
    /* With an IMSI it changes nothing. */
    set_service(130u, false);
    CHECK_EQ_U(identity(), 0x9000);
    CHECK(out_is_hex(NULL_SUCI));
}

/* ---- ECIES on a network specific identifier: the first SUCI of a card session is the second implementation's ---- */
static void test_nai_known_answers(void)
{
    static const struct {
        const char *info, *routing, *file, *suci;
    } cases[] = {
#include "data/suci_nai_custom.inc"
    };
    size_t i;

    CHECK_EQ_U(sizeof(cases) / sizeof(cases[0]), 4);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        start_nai(cases[i].file, cases[i].routing, cases[i].info);
        /* With the length the SUCI has, so that the first SUCI is the one answered: '6C xx' would cost a computation. */
        CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x01, (uint8_t)(strlen(cases[i].suci) / 2u)), 0x9000);
        CHECK(out_is_hex(cases[i].suci));
    }
}

void test_identity(void)
{
    test_null_scheme();
    test_no_key();
    test_known_answers(TEST_ON_BUFFER);
    test_known_answers(TEST_ON_STORE_PAGE);
    test_known_answers(TEST_ON_STORE_SECTOR);
    /* And on a slice of each store, the transaction its owner's. */
    test_known_answers(TEST_ON_SLICE_PAGE);
    test_known_answers(TEST_ON_SLICE_SECTOR);
    test_conditions();
    test_not_configured();
    test_long_file();
    test_ephemeral();
    test_arena_full();
    test_power_cut(TEST_ON_STORE_PAGE, INFO_A, 0x37u);
    test_power_cut(TEST_ON_STORE_SECTOR, INFO_B, 0x38u);
    /* And on a slice of each store, the transaction its owner's. */
    test_power_cut(TEST_ON_SLICE_PAGE, INFO_A, 0x37u);
    test_power_cut(TEST_ON_SLICE_SECTOR, INFO_B, 0x38u);
    test_nai();
    test_nai_known_answers();
}
