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
 * UrdOS tests: TS 31.122 v18.6 clause 7.3.4, GET IDENTITY - SUCI 5G NSWO context, its four test procedures
 * (pages 29 to 33), the steps with the letters of the document. The scheme output of profiles A and B is
 * held to the known answers of tests/suci_reference.py (tests/data/suci_custom.inc): the card's first draw
 * of a card session is the same ephemeral key whatever the context, and the scheme input of an IMSI is the
 * MSIN in packed BCD in both (TS 31.102 v19.5 clause 7.5.1.2 NOTE 2, TS 33.501 v19.7 Annex C.3.1), so the
 * NAI's "ecckey", "cip" and "mac" are the hexadecimal digits of the known SUCI's scheme output.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "naa_image.h"
#include "support.h"

#define USIM "A0000000871002FF49FF0589"
#define PIN1 "30303030FFFFFFFF"
#define KEY_A "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650"
#define KEY_B "0472da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd15a7ded52fcbb097a4ed250e036c7b9c8c7004c4eedc4f068cd7bf8d3f900e3b4"
#define INFO_A "A0020101 A125 80011B 8120" KEY_A
#define INFO_B "A0020201 A146 80012C 8141" KEY_B
/* The realm of the reference image's IMSI 001 01 0123456789 (TS 23.003 v19.7 clauses 28.2 and 28.7.12). */
#define REALM "@5gc-nswo.mnc001.mcc001.3gppnetwork.org"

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

/* The reference image with a USIM that computes its identity, service 142 too, PIN 1 enabled (as 7.3.3's procedures have it). */
static void start_nswo(const char *info, const char *routing, const char *seed, bool nswo)
{
    uint8_t byte;

    test_image_suci_info = info;
    test_image_routing = routing;
    test_image_seed = seed;
    fresh_on(TEST_ON_BUFFER, TEST_IMAGE_SUCI);
    test_image_suci_info = "A0020000";
    test_image_routing = "F0FFFFFF";
    test_image_seed = TEST_SEED;
    /* Service 142 "5G NSWO support": byte 18, b6. */
    CHECK(urdos_fs_read(&ref_fs, tree.ust, (142u - 1u) / 8u, &byte, 1u));
    byte = nswo ? (uint8_t)(byte | 0x20u) : (uint8_t)(byte & ~0x20u);
    CHECK(urdos_fs_write(&ref_fs, tree.ust, (142u - 1u) / 8u, &byte, 1u));
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x9000);
}

/* P2 '02' or '82' ("Identity Context: SUCI 5G NSWO"), Le '00' then the length the card names. */
static unsigned nswo(uint8_t p2)
{
    unsigned sw = RUN(0x80, 0x78, 0x00, p2, 0x00);

    if ((sw & 0xFF00u) == 0x6C00u) {
        sw = RUN(0x80, 0x78, 0x00, p2, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

/* Steps a) to i) of each procedure: no PIN, then the MF, then the current ADF; step c) answers `first` or `also`. */
static void steps_a_to_i(unsigned first, unsigned also)
{
    unsigned sw;

    urdos_card_reset(&card);                             /* a) */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000); /* b) */
    sw = nswo(0x02u);                                    /* c) CR3 (procedure 4: CR7 or CR3) */
    CHECK(sw == first || sw == also);
    urdos_card_reset(&card);                             /* d) */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000); /* e) */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000); /* f) */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);  /* g) */
    CHECK_EQ_U(nswo(0x82u), 0x6985);                     /* h) CR2: aborted */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7FFF"), 0x9000);  /* i) */
}

static void hex_text(char *at, const uint8_t *b, size_t n)
{
    static const char digits[] = "0123456789ABCDEF";

    for (size_t i = 0u; i < n; i++) {
        at[2u * i] = digits[b[i] >> 4];
        at[2u * i + 1u] = digits[b[i] & 0x0Fu];
    }
    at[2u * n] = '\0';
}

/* The NAI the card answers for a known SUCI of the binary form: its scheme output written out (TS 23.003 v19.7 clause 28.7.3 b)). */
static size_t nai_of(const known *k, char *nai, size_t cap)
{
    uint8_t suci[128];
    size_t n = hex_bytes(k->suci, suci, sizeof(suci));
    size_t eph = (k->scheme == 1u) ? 32u : 33u;
    char e[2u * 33u + 1u];
    char c[2u * 5u + 1u];
    char m[2u * 8u + 1u];

    /* 'A1' L '01' MCC/MNC (3) RI (2) scheme key-id, then the scheme output: eph, the ciphertext of the 5-octet MSIN, the MAC. */
    CHECK(n == 2u + 8u + eph + 5u + 8u);
    hex_text(e, &suci[10], eph);
    hex_text(c, &suci[10u + eph], 5u);
    hex_text(m, &suci[15u + eph], 8u);
    return (size_t)snprintf(nai, cap, "type0.rid0.schid%u.hnkey%u.ecckey%s.cip%s.mac%s" REALM, k->scheme, k->key_id, e, c, m);
}

/* Procedures 1 (profile B) and 2 (profile A): the known answer, then another identity of the same scheme. */
static void concealing(const known *k, const char *info)
{
    char nai[300];
    uint8_t first[URDOS_RESPONSE_MAX];
    size_t first_len;
    size_t n = nai_of(k, nai, sizeof(nai));

    start_nswo(info, k->routing, k->seed, true);
    steps_a_to_i(0x6982, 0x6982);
    /* j) CR1 to CR4 with the exact Le: 'A1' '81' L, '01' and the NAI (the card draws its key before it holds the answer to Le). */
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x02, (uint8_t)(3u + 1u + n)), 0x9000);
    CHECK(out_len == 3u + 1u + n + 2u && out[0] == 0xA1u && out[1] == 0x81u && out[2] == 1u + n && out[3] == 0x01u &&
          memcmp(&out[4], nai, n) == 0);
    first_len = out_len;
    memcpy(first, out, first_len);
    /* k) CR5: another ephemeral key, the same form. */
    CHECK_EQ_U(nswo(0x82u), 0x9000);
    CHECK(out_len == first_len && out[0] == 0xA1u && memcmp(&out[4], nai, 31u) == 0 && memcmp(&out[4u + n - strlen(REALM)], REALM, strlen(REALM)) == 0);
    CHECK(memcmp(out, first, first_len) != 0);
}

/* The four procedures of 7.3.4.4. */
static void test_nswo_procedures(void)
{
    static const char NULL_NAI[] = "type0.rid0.schid0.userid0123456789" REALM;
    uint8_t first[96];

    CHECK(KNOWN[0].scheme == 1u && KNOWN[0].key_id == 0x1Bu && strcmp(KNOWN[0].key, KEY_A) == 0 && strcmp(KNOWN[0].routing, "F0FF") == 0);
    CHECK(KNOWN[1].scheme == 2u && KNOWN[1].key_id == 0x2Cu && strcmp(KNOWN[1].key, KEY_B) == 0 && strcmp(KNOWN[1].routing, "F0FF") == 0);
    concealing(&KNOWN[1], INFO_B); /* procedure 1, profile B */
    concealing(&KNOWN[0], INFO_A); /* procedure 2, profile A */
    /* Procedure 3: the null scheme, "the data returned shall be identical with data returned in step j)" (CR5, CR6). */
    start_nswo("A0020000", "F0FFFFFF", TEST_SEED, true);
    steps_a_to_i(0x6982, 0x6982);
    CHECK_EQ_U(nswo(0x02u), 0x9000); /* j) */
    CHECK(out_len == 2u + 1u + strlen(NULL_NAI) + 2u && out[0] == 0xA1u && out[1] == 1u + strlen(NULL_NAI) && out[2] == 0x01u &&
          memcmp(&out[3], NULL_NAI, strlen(NULL_NAI)) == 0);
    CHECK(out_len <= sizeof(first));
    memcpy(first, out, out_len);
    CHECK_EQ_U(nswo(0x82u), 0x9000); /* k) */
    CHECK(memcmp(out, first, 3u + strlen(NULL_NAI)) == 0);
    /* And "If the home network public key is not provisioned": profile A selected with no key list, the null scheme (CR6). */
    start_nswo("A0020101", "F0FFFFFF", TEST_SEED, true);
    CHECK_EQ_U(nswo(0x02u), 0x9000);
    CHECK(out_len == 2u + 1u + strlen(NULL_NAI) + 2u && memcmp(&out[3], NULL_NAI, strlen(NULL_NAI)) == 0);
    /* Procedure 4: service 142 not available, the key provisioned: '69 85' (CR7); then service 125 alone gone. */
    start_nswo(INFO_A, "F0FFFFFF", TEST_SEED, false);
    steps_a_to_i(0x6985, 0x6982);
    CHECK_EQ_U(nswo(0x02u), 0x6985); /* j) CR7 */
    start_nswo(INFO_A, "F0FFFFFF", TEST_SEED, true);
    {
        uint8_t byte;

        CHECK(urdos_fs_read(&ref_fs, tree.ust, (125u - 1u) / 8u, &byte, 1u));
        byte &= (uint8_t)~(1u << ((125u - 1u) % 8u));
        CHECK(urdos_fs_write(&ref_fs, tree.ust, (125u - 1u) / 8u, &byte, 1u));
    }
    steps_a_to_i(0x6985, 0x6982);
    CHECK_EQ_U(nswo(0x02u), 0x6985);
}

void test_conf_nswo(void)
{
    test_nswo_procedures();
}
