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
 * UrdOS tests: the parts of a subscription concealed identifier that need no file system. The
 * scheme identifiers of 3GPP TS 33.501 v19.7 Annex C.1, the choice among the schemes and keys
 * of EF.SUCI_Calc_Info (TS 31.102 v19.5 clause 4.4.11.8; TCA v3.4.1 clause 12.2), the IMSI's
 * parts (clauses 4.2.2 and 4.2.18), the Routing Indicator and the first eight octets (TS 24.501
 * v19.7 Figure 9.11.3.4.3). The IMSI and the scheme input of the annex's clause C.4.2.1 are a
 * known answer.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/suci.h"

static uint8_t file[512];
static size_t file_len;
/* Reads that reach this offset or beyond fail: a file whose storage gives out. */
static size_t file_fails_from = SIZE_MAX;
/* And after this many reads every read fails: a storage that gives out at a moment, not at a place. */
static unsigned file_reads_allowed = UINT32_MAX;
static unsigned file_reads;

static bool file_reader(void *context, uint32_t offset, uint8_t *into, size_t len)
{
    CHECK(context == file);
    file_reads++;
    if (offset > file_len || len > file_len - offset || offset + len > file_fails_from || file_reads > file_reads_allowed) {
        return false;
    }
    memcpy(into, &file[offset], len);
    return true;
}

static const urdos_suci_choice *choose(const char *hex)
{
    static urdos_suci_choice choice;

    file_len = hex_bytes(hex, file, sizeof(file));
    memset(&choice, 0xA5, sizeof(choice));
    urdos_suci_choose(file_reader, file, (uint32_t)file_len, &choice);
    return &choice;
}

#define KEY_A "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650"
#define KEY_B "0272da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1"
#define KEY_B_LONG "0472da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd15a7ded52fcbb097a4ed250e036c7b9c8c7004c4eedc4f068cd7bf8d3f900e3b4"
/* A key list of two entries: identifier '1B' with a key of profile A, identifier '2C' with a compressed key of profile B. */
#define TWO_KEYS "A1 4B 80011B 8120" KEY_A " 80012C 8121" KEY_B

static bool is_null(const urdos_suci_choice *c)
{
    return c->use == URDOS_SUCI_USE_NULL && c->scheme == 0u && c->key_id == 0u && c->key_len == 0u;
}

static bool is_ecies(const urdos_suci_choice *c, unsigned scheme, unsigned key_id, const char *key_hex)
{
    uint8_t key[URDOS_SUCI_KEY_MAX];
    size_t len = hex_bytes(key_hex, key, sizeof(key));

    return c->use == URDOS_SUCI_USE_ECIES && c->scheme == scheme && c->key_id == key_id && c->key_len == len && memcmp(c->key, key, len) == 0;
}

/* ---- Table 7.5.2-1 of TS 31.102 v19.5: 2 contexts, 2 of 2; the SUPI formats of clause 7.5.2.1: 4 of 4 ---- */
static void test_contexts_and_formats(void)
{
    /* This file's own copy: P2 '01' SUCI, '02' SUCI 5G NSWO, "All other codings are RFU". Built: both. */
    unsigned p2;
    unsigned first;

    for (p2 = 0; p2 < 256u; p2++) {
        CHECK_EQ_U(urdos_identity_context_known((uint8_t)p2), p2 == 0x01u || p2 == 0x02u);
        CHECK_EQ_U(urdos_identity_context_built((uint8_t)p2), p2 == 0x01u || p2 == 0x02u);
    }
    CHECK_EQ_U(URDOS_IDENTITY_SUCI, 0x01);
    CHECK_EQ_U(URDOS_IDENTITY_SUCI_NSWO, 0x02);
    /* Byte 1 of the SUCI value: '01' IMSI, '11' Network Specific Identifier, '31' Global Line Identifier, '21' Global Cable Identifier. */
    {
        unsigned rows = 0;
#define COUNT_FORMAT(value, name, built) rows++;
        URDOS_SUCI_SUPI_FORMAT_TABLE(COUNT_FORMAT)
#undef COUNT_FORMAT
        CHECK_EQ_U(rows, 4);
    }
    for (first = 0; first < 256u; first++) {
        CHECK_EQ_U(urdos_suci_supi_format_built((uint8_t)first), first == 0x01u || first == 0x11u || first == 0x21u || first == 0x31u);
    }
    {
        static const uint8_t named[] = { 0x01, 0x11, 0x31, 0x21 };
        unsigned found = 0;
        size_t i;

#define FIND_FORMAT(value, name, built)               \
    for (i = 0; i < sizeof(named); i++) {             \
        if (named[i] == (value)) {                    \
            found++;                                  \
        }                                             \
    }
        URDOS_SUCI_SUPI_FORMAT_TABLE(FIND_FORMAT)
#undef FIND_FORMAT
        CHECK_EQ_U(found, 4);
    }
    CHECK_EQ_U(URDOS_SUCI_FORMAT_IMSI, 0x01);
}

/* ---- Annex C.1: 16 identifiers, 16 of 16 ---- */
static void test_schemes(void)
{
    /* This file's own copy: 0 null-scheme, 1 Profile A, 2 Profile B, 3 to 11 reserved,
     * 12 to 15 the home operator's; 12 the hybrid scheme where the build has it. */
    static const bool in_this_build[16] = { true, true, true, false, false, false, false, false, false, false, false, false,
                                            URDOS_HAS_SUCI_HYBRID != 0, false, false, false };
    unsigned i;

    for (i = 0; i < 16u; i++) {
        CHECK_EQ_U(urdos_suci_scheme_supported((uint8_t)i), in_this_build[i]);
    }
    for (i = 16u; i < 256u; i++) {
        CHECK(!urdos_suci_scheme_supported((uint8_t)i));
    }
    CHECK_EQ_U(URDOS_SUCI_NULL_SCHEME, 0);
    CHECK_EQ_U(URDOS_SUCI_PROFILE_A, 1);
    CHECK_EQ_U(URDOS_SUCI_PROFILE_B, 2);
}

/* ---- which scheme and which key ---- */
static void test_choice(void)
{
    static char four_keys[1200];
    urdos_suci_choice none;
    size_t objects;
    size_t n;

    /* The file of the GSMA test profile: the null scheme with no key, and bytes never written after it. */
    CHECK(is_null(choose("A0020000 FFFFFFFFFFFFFFFF")));
    CHECK(is_null(choose("A0020000")));                      /* the file ends with the list */
    /* Profile A first, with the first key of the list: its identifier and its 32 octets. */
    CHECK(is_ecies(choose("A004 0101 0202 " TWO_KEYS), URDOS_SUCI_PROFILE_A, 0x1Bu, KEY_A));
    CHECK(is_ecies(choose("A004 0101 0202 " TWO_KEYS " FFFF"), URDOS_SUCI_PROFILE_A, 0x1Bu, KEY_A));
    /* The other order: the first entry has the highest priority. */
    CHECK(is_ecies(choose("A004 0202 0101 " TWO_KEYS), URDOS_SUCI_PROFILE_B, 0x2Cu, KEY_B));
    /* Schemes the card does not have are passed over: an operator's, a reserved one, one with an RFU bit set. */
    CHECK(is_ecies(choose("A008 0C01 0301 1101 0201 " TWO_KEYS), URDOS_SUCI_PROFILE_B, 0x1Bu, KEY_A));
    /* The null scheme is a scheme the card has: ahead of profile A it is the one selected. */
    CHECK(is_null(choose("A004 0000 0101 " TWO_KEYS)));
    /* A key list longer than 127 bytes has '81' and a length byte; one longer than 255 has '82' and two. */
    CHECK(is_ecies(choose("A002 0203 A1 8191 80011B 8120" KEY_A " 80012C 8121" KEY_B " 800133 8141" KEY_B_LONG), URDOS_SUCI_PROFILE_B, 0x33u,
                   KEY_B_LONG));
    snprintf(four_keys, sizeof(four_keys), "A002 0204 A1 820118 800141 8141%s 800142 8141%s 800143 8141%s 800144 8141%s FFFF", KEY_B_LONG,
             KEY_B_LONG, KEY_B_LONG, KEY_B_LONG);
    CHECK(is_ecies(choose(four_keys), URDOS_SUCI_PROFILE_B, 0x44u, KEY_B_LONG));
    CHECK_EQ_U(file_len, 4u + 4u + 280u + 2u);
    /* ISO/IEC 8825-1 lets a short length stand in the long form too. */
    CHECK(is_ecies(choose("A0 81 02 0101 A1 81 27 80 81 01 1B 81 81 20" KEY_A), URDOS_SUCI_PROFILE_A, 0x1Bu, KEY_A));
    CHECK(is_ecies(choose("A0 82 0002 0101 A1 25 80011B 8120" KEY_A), URDOS_SUCI_PROFILE_A, 0x1Bu, KEY_A));

    /* No key associated with the selected scheme: the null scheme (TCA v3.4.1 clause 12.2 names the three cases). */
    CHECK(is_null(choose("A002 0100 " TWO_KEYS)));           /* "the KeyIndex is "0"" */
    CHECK(is_null(choose("A002 0101 FFFFFFFF")));            /* "no key list is provided" */
    CHECK(is_null(choose("A002 0201")));
    CHECK(is_null(choose("A002 0103 " TWO_KEYS)));           /* "the index is pointing to a non existing key" */
    CHECK(is_null(choose("A002 01FF " TWO_KEYS)));
    /* The null scheme configured with a key index: still the null scheme, and no key identifier. */
    CHECK(is_null(choose("A002 0001 " TWO_KEYS)));
    /* A key of another scheme's length is the caller's to judge: it is handed over as the list has it. */
    CHECK(is_ecies(choose("A002 0201 " TWO_KEYS), URDOS_SUCI_PROFILE_B, 0x1Bu, KEY_A));
    /* A key no scheme of the card could take stands in the list without harm while it is not the one selected. */
    CHECK(is_ecies(choose("A002 0102 A1 6C 800107 8142" KEY_B_LONG "00 80011B 8120" KEY_A), URDOS_SUCI_PROFILE_A, 0x1Bu, KEY_A));

    /* Nothing the card can work with: an error, not the identifier in clear. */
#define NOT_CONFIGURED(hex) CHECK_EQ_U(choose(hex)->use, URDOS_SUCI_NOT_CONFIGURED)
    NOT_CONFIGURED("A000 " TWO_KEYS);                        /* an empty scheme list: "no supported protection scheme" */
    NOT_CONFIGURED("A000");
    NOT_CONFIGURED("A004 0C01 0D02 " TWO_KEYS);              /* only schemes the card does not have */
    NOT_CONFIGURED("A002 1101 " TWO_KEYS);                   /* profile A's number with an RFU bit set */
    NOT_CONFIGURED("A003 010102 " TWO_KEYS);                 /* a list that is not pairs */
    NOT_CONFIGURED("A004 0101 0102 " TWO_KEYS);              /* "maximum one Key Index entry per protection scheme" */
    NOT_CONFIGURED("A006 0201 0000 0202 " TWO_KEYS);
    NOT_CONFIGURED("A006 0000 0C01 0C02 " TWO_KEYS);         /* and that for a scheme the card does not have as well */
    NOT_CONFIGURED(TWO_KEYS);                                /* no scheme list */
    NOT_CONFIGURED("FFFFFFFFFFFF");                          /* a file never written */
    NOT_CONFIGURED("A0");                                    /* cut short */
    NOT_CONFIGURED("A005 0101");                             /* a length beyond the file */
    NOT_CONFIGURED("A0 80 0101 0000");                       /* length forms the files do not use */
    NOT_CONFIGURED("A0 83 000002 0101");
    {
        /* '84' is no length of one byte: were it read as 132, the 66 pairs behind it would give the null scheme. */
        static char pairs[2 * (2 + 132) + 1];
        unsigned p;
        size_t at = (size_t)snprintf(pairs, sizeof(pairs), "A084" "0000");

        for (p = 1; p < 66u; p++) {
            at += (size_t)snprintf(&pairs[at], sizeof(pairs) - at, "%02X00", 0x10u + p);
        }
        NOT_CONFIGURED(pairs);
        CHECK_EQ_U(file_len, 134);
    }
    NOT_CONFIGURED("A102 0000");                             /* a first data object with another tag */
    NOT_CONFIGURED("8002 0000");
    /* An entry of the key list that ends after the list, with the file going on: the key is not taken from what follows the list. */
    NOT_CONFIGURED("A0020101 A1 05 80011B 8120" KEY_A);
    NOT_CONFIGURED("A0020101 A1 03 80011B 8120" KEY_A);
    NOT_CONFIGURED("A0 81");
    NOT_CONFIGURED("A0 82 00");
    NOT_CONFIGURED("A002 0101 00");                          /* neither the key list nor bytes never written after the scheme list */
    NOT_CONFIGURED("A002 0000 A2 03 80011B");
    NOT_CONFIGURED("A002 0201 A100");                        /* a key list "shall contain at least one" key */
    NOT_CONFIGURED("A002 0000 A100");
    NOT_CONFIGURED("A002 0101 A1 4B 80011B 8120" KEY_A);     /* a key list longer than what is there */
    NOT_CONFIGURED("A002 0101 A1 25 80011B 8220" KEY_A);     /* a key list whose entries are not identifier and key */
    NOT_CONFIGURED("A002 0101 A1 25 81011B 8120" KEY_A);
    NOT_CONFIGURED("A002 0101 A1 26 80021B00 8120" KEY_A);   /* an identifier of two bytes */
    NOT_CONFIGURED("A002 0101 A1 24 8000 8120" KEY_A);       /* an identifier of none */
    NOT_CONFIGURED("A002 0101 A1 03 80011B");                /* an identifier without its key */
    NOT_CONFIGURED("A002 0000 A1 03 80011B");                /* and so beside a null scheme: the file is not one the card reads */
    NOT_CONFIGURED("A002 0101 A1 28 80011B 8120" KEY_A " 800107");  /* a second entry cut short */
    NOT_CONFIGURED("A002 0101 A1 47 800107 8142" KEY_B_LONG "00");  /* the selected key is longer than any scheme takes */
    NOT_CONFIGURED("A002 0101 A1 05 80011B 8100");           /* the selected key has no octets */
#undef NOT_CONFIGURED
    urdos_suci_choose(NULL, file, 8u, &none);
    CHECK_EQ_U(none.use, URDOS_SUCI_NOT_CONFIGURED);
    file_len = hex_bytes("A0020000", file, sizeof(file));
    urdos_suci_choose(file_reader, file, 0u, &none);         /* a file of no bytes */
    CHECK_EQ_U(none.use, URDOS_SUCI_NOT_CONFIGURED);
    urdos_suci_choose(file_reader, file, 1u, &none);
    CHECK_EQ_U(none.use, URDOS_SUCI_NOT_CONFIGURED);

    /* A storage that gives out anywhere in what the choice reads: never the null scheme, never a key half read. */
    objects = hex_bytes("A004 0C01 0202 " TWO_KEYS, file, sizeof(file));
    for (n = 0; n < objects; n++) {
        file_len = hex_bytes("A004 0C01 0202 " TWO_KEYS " FFFF", file, sizeof(file));
        file_fails_from = n;
        urdos_suci_choose(file_reader, file, (uint32_t)file_len, &none);
        CHECK_EQ_U(none.use, URDOS_SUCI_NOT_CONFIGURED);
    }
    file_fails_from = objects + 1u;
    urdos_suci_choose(file_reader, file, (uint32_t)file_len, &none);
    CHECK(is_ecies(&none, URDOS_SUCI_PROFILE_B, 0x2Cu, KEY_B));
    file_fails_from = SIZE_MAX;
    /* And at any moment: after the first read, the second, ... up to the last one the choice makes. */
    file_len = hex_bytes("A004 0C01 0202 " TWO_KEYS " FFFF", file, sizeof(file));
    file_reads = 0;
    urdos_suci_choose(file_reader, file, (uint32_t)file_len, &none);
    CHECK(is_ecies(&none, URDOS_SUCI_PROFILE_B, 0x2Cu, KEY_B));
    {
        unsigned whole = file_reads;
        unsigned allowed;

        CHECK(whole >= 12u);
        for (allowed = 0; allowed < whole; allowed++) {
            file_reads = 0;
            file_reads_allowed = allowed;
            urdos_suci_choose(file_reader, file, (uint32_t)file_len, &none);
            CHECK_EQ_U(none.use, URDOS_SUCI_NOT_CONFIGURED);
        }
        file_reads = 0;
        file_reads_allowed = whole;
        urdos_suci_choose(file_reader, file, (uint32_t)file_len, &none);
        CHECK(is_ecies(&none, URDOS_SUCI_PROFILE_B, 0x2Cu, KEY_B));
        file_reads_allowed = UINT32_MAX;
    }
    /* The choice reads headers and the one key it selects: a list of four keys of 65 octets costs no more than some tens of reads. */
    file_reads = 0;
    CHECK(is_ecies(choose(four_keys), URDOS_SUCI_PROFILE_B, 0x44u, KEY_B_LONG));
    CHECK(file_reads < 48u);
}

static bool supi(const char *imsi_hex, unsigned mnc_digits, urdos_supi_imsi *into)
{
    uint8_t imsi[URDOS_IMSI_FILE_LEN];

    return hex_bytes(imsi_hex, imsi, sizeof(imsi)) == sizeof(imsi) && urdos_supi_from_imsi(imsi, (uint8_t)mnc_digits, into);
}

/* ---- the IMSI: home network identifier and scheme input ---- */
static void test_imsi(void)
{
    urdos_supi_imsi s;
    unsigned bad;

    /*
     * TS 33.501 v19.7 clause C.4.2.1: MCC|MNC '274012', MSIN '001002086', scheme input '00012080F6'.
     * In EF.IMSI: 15 digits, odd, so byte 2 is the first digit and '9'.
     */
    CHECK(supi("082947100210000268", 3u, &s));
    CHECK(s.msin_len == 5u && memcmp(s.msin, "\x00\x01\x20\x80\xF6", 5) == 0);
    CHECK(memcmp(s.network, "\x72\x24\x10", 3) == 0);        /* MCC 2 7 4, MNC 0 1 2: octet 6 is MNC digit 3 and MCC digit 3 */
    /* The IMSI of the test images, 001 01 0123456789: an MNC of two digits has '1111' for its third. */
    CHECK(supi("080910101032547698", 2u, &s));
    CHECK(memcmp(s.network, "\x00\xF1\x10", 3) == 0);
    CHECK(s.msin_len == 5u && memcmp(s.msin, "\x10\x32\x54\x76\x98", 5) == 0);
    /* The same digits read with an MNC of three: 001 010 123456789, and nine digits of MSIN end in 'F'. */
    CHECK(supi("080910101032547698", 3u, &s));
    CHECK(memcmp(s.network, "\x00\x01\x10", 3) == 0);
    CHECK(s.msin_len == 5u && memcmp(s.msin, "\x21\x43\x65\x87\xF9", 5) == 0);
    /* An IMSI of 14 digits: the last nibble is a filler and the parity bit is clear. 001 01 012345678. */
    CHECK(supi("0801101010325476F8", 2u, &s));
    CHECK(s.msin_len == 5u && memcmp(s.msin, "\x10\x32\x54\x76\xF8", 5) == 0);
    /* The shortest: MCC, MNC and one digit of MSIN, six digits in four bytes. 001 01 7. */
    CHECK(supi("04011010F7FFFFFFFF", 2u, &s));
    CHECK(s.msin_len == 1u && s.msin[0] == 0xF7u);

    /* What is no IMSI. */
    for (bad = 0; bad < 2u; bad++) {
        CHECK(!supi("080910101032547698", bad, &s));         /* an MNC of no or one digit */
    }
    CHECK(!supi("080910101032547698", 4u, &s));
    CHECK(!supi("000910101032547698", 2u, &s));              /* a length of zero */
    CHECK(!supi("090910101032547698", 2u, &s));              /* a length beyond the file */
    CHECK(!supi("080A10101032547698", 2u, &s));              /* another type of identity */
    CHECK(!supi("0809101010A2547698", 2u, &s));              /* a nibble that is no digit */
    CHECK(!supi("08091010F032547698", 2u, &s));              /* a filler before the end */
    CHECK(!supi("08091010104F325476", 2u, &s));              /* and so when the digits before it would make an IMSI: 0010101 */
    CHECK(!supi("080110101032547698", 2u, &s));              /* 15 digits and a parity bit that says even */
    CHECK(!supi("0809101010325476F8", 2u, &s));              /* 14 digits and a parity bit that says odd */
    CHECK(!supi("0309101010FFFFFFFF", 2u, &s));              /* five digits: no MSIN after MCC and MNC */
    CHECK(!supi("04011010F7FFFFFFFF", 3u, &s));              /* six digits with an MNC of three: none either */
}

/* ---- the Routing Indicator ---- */
static void test_routing(void)
{
    static const struct {
        const char *file;
        bool ok;
    } cases[] = {
        { "F0FF", true },                                    /* the digit 0, as the GSMA test profile has it */
        { "F7FF", true },                                    /* one digit */
        { "71FF", true },                                    /* "17" */
        { "10F2", true },                                    /* "012": each digit is meaningful */
        { "21F3", true },                                    /* three digits */
        { "2143", true },                                    /* four digits */
        { "0000", true },                                    /* "0000" */
        { "9999", true },
        { "FFFF", false },                                   /* no digit: the file "shall contain at least one valid digit" */
        { "FAFF", false },                                   /* a nibble that is no digit */
        { "AFFF", false },
        { "21FA", false },
        { "21BF", false },
        { "1FFF", false },                                   /* a digit after a filler */
        { "F1F2", false },
        { "FF1F", false },
        { "F12F", false },
    };
    uint8_t bytes[2];
    uint8_t out2[2];
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        CHECK_EQ_U(hex_bytes(cases[i].file, bytes, sizeof(bytes)), 2);
        memset(out2, 0xA5, sizeof(out2));
        CHECK_EQ_U(urdos_routing_indicator(bytes, out2), cases[i].ok);
        if (cases[i].ok) {
            CHECK(memcmp(out2, bytes, 2) == 0);              /* octets 8 and 9 are the two bytes as the file has them */
        }
    }
}

/* ---- the first eight octets ---- */
static void test_header(void)
{
    urdos_supi_imsi s;
    uint8_t header[URDOS_SUCI_HEADER_LEN];

    CHECK(supi("082947100210000268", 3u, &s));
    urdos_suci_header(&s, (const uint8_t *)"\x71\xFF", URDOS_SUCI_PROFILE_B, 0x2Cu, header);
    /* '01', MCC and MNC, the Routing Indicator, the scheme with its spare bits zero, the key identifier. */
    CHECK(memcmp(header, "\x01\x72\x24\x10\x71\xFF\x02\x2C", 8) == 0);
    urdos_suci_header(&s, (const uint8_t *)"\xF0\xFF", 0xF1u, 0x00u, header);
    CHECK_EQ_U(header[6], 0x01);
}

/* ---- a SUPI in the form of a NAI: the three numberings, the grammar, the text ---- */

static void test_nai_parts(void)
{
    static const struct {
        const char *nai;
        bool ok;
        size_t at;
    } cases[] = {
        { "user17@example.com", true, 6u },
        { "verylongusername1@3gpp.com", true, 17u },
        { "00-00-5E-00-53-00@operator.com", true, 17u },
        { "a.b.c@x-y.example", true, 5u },
        { "!#$%&'*+-/=?^_`{|}~@example.com", true, 19u },
        { "\xC3\xBC" "ser@example.com", true, 5u },          /* a character beyond ASCII: a whole UTF-8 sequence */
        { "user@b\xC3\xBC" "cher.example", true, 4u },
        { "\xF0\x9F\x98\x80@example.com", true, 4u },         /* four octets */
        { "user17@example", false, 0u },                      /* a realm of one label */
        { "@example.com", false, 0u },                        /* no username */
        { "user17@", false, 0u },
        { "user17", false, 0u },
        { "user17@@example.com", false, 0u },
        { "us@er@example.com", false, 0u },
        { ".user@example.com", false, 0u },
        { "user.@example.com", false, 0u },
        { "us..er@example.com", false, 0u },
        { "user@-example.com", false, 0u },
        { "user@example-.com", false, 0u },
        { "user@example..com", false, 0u },
        { "user@.example.com", false, 0u },
        { "user@example.com.", false, 0u },
        { "us er@example.com", false, 0u },
        { "user@exa_mple.com", false, 0u },
        { "user\"@example.com", false, 0u },
        { "\xC3@example.com", false, 0u },                    /* a lead without its tail */
        { "\xC0\x80@example.com", false, 0u },                /* no lead of RFC 3629 */
        { "\xE0\x80\x80@example.com", false, 0u },            /* a three-octet sequence that is too long a form */
        { "\xED\xA0\x80@example.com", false, 0u },            /* a surrogate */
        { "\xF4\x90\x80\x80@example.com", false, 0u },        /* beyond U+10FFFF */
        { "\xE1\x80" "A@example.com", false, 0u },            /* a third octet that is no tail */
        { "\xF1\x80\x80" "A@example.com", false, 0u },        /* a fourth one */
    };
    static const struct {
        uint8_t routing[2];
        const char *digits;
    } routings[] = { { { 0xF0, 0xFF }, "0" }, { { 0x76, 0xF8 }, "678" }, { { 0x21, 0x43 }, "1234" }, { { 0x10, 0xF2 }, "012" } };
    urdos_suci_nai_parts parts;
    uint8_t text[URDOS_SUCI_NAI_MAX];
    char digits[5];
    unsigned tag;
    size_t i;
    size_t n;

    /* Clause 4.4.11.10 of TS 31.102 v19.5 against clause 2.2B of TS 23.003 v19.7 and clause 7.5.2.1 of TS 31.102. */
    for (tag = 0; tag < 256u; tag++) {
        uint8_t type = 0;
        uint8_t first = 0;
        bool ok = urdos_supi_nai_kind((uint8_t)tag, &type, &first);

        CHECK_EQ_U(ok, tag == 0x80u || tag == 0x81u || tag == 0x82u);
        if (tag == 0x80u) {
            CHECK(type == 1u && first == 0x11u);
        } else if (tag == 0x81u) {
            CHECK(type == 2u && first == 0x31u);
        } else if (tag == 0x82u) {
            CHECK(type == 3u && first == 0x21u);
        }
    }
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t at = 99u;

        CHECK_EQ_U(urdos_nai_split((const uint8_t *)cases[i].nai, strlen(cases[i].nai), &at), cases[i].ok);
        if (cases[i].ok) {
            CHECK_EQ_U(at, cases[i].at);
        }
    }
    for (i = 0; i < sizeof(routings) / sizeof(routings[0]); i++) {
        urdos_routing_digits(routings[i].routing, digits);
        CHECK(strcmp(digits, routings[i].digits) == 0);
    }
    /* The two examples of TS 23.003 v19.7 for the null scheme: clause 28.7.3 and clause 28.15.5 (example 2). */
    memset(&parts, 0, sizeof(parts));
    parts.type = 1u;
    parts.routing = "678";
    parts.username = (const uint8_t *)"user17";
    parts.username_len = 6u;
    parts.realm = (const uint8_t *)"example.com";
    parts.realm_len = 11u;
    n = urdos_suci_nai(&parts, text, sizeof(text));
    CHECK(n == strlen("type1.rid678.schid0.useriduser17@example.com") && memcmp(text, "type1.rid678.schid0.useriduser17@example.com", n) == 0);
    /* The exact room is room enough, one octet less is none. */
    CHECK_EQ_U(urdos_suci_nai(&parts, text, n), n);
    CHECK_EQ_U(urdos_suci_nai(&parts, text, n - 1u), 0u);
    parts.type = 3u;
    parts.routing = "0";
    parts.username = (const uint8_t *)"00-00-5E-00-53-00";
    parts.username_len = 17u;
    parts.realm = (const uint8_t *)"operator.com";
    parts.realm_len = 12u;
    n = urdos_suci_nai(&parts, text, sizeof(text));
    CHECK(n == strlen("type3.rid0.schid0.userid00-00-5E-00-53-00@operator.com") &&
          memcmp(text, "type3.rid0.schid0.userid00-00-5E-00-53-00@operator.com", n) == 0);
}

void test_suci(void)
{
    test_contexts_and_formats();
    test_schemes();
    test_choice();
    test_imsi();
    test_routing();
    test_header();
    test_nai_parts();
}
