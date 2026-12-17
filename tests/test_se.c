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
 * UrdOS tests: the universal PIN, the security environment and the access conditions of TS 102 221 v18.4 clause
 * 9 (9.1 to 9.5, Tables 9.0a to 9.6, Annexes E and G), with the tag table of ETSI TS 101 220 v19 Table 7.10;
 * the procedures of TS 102 230-2 v17.5 clauses 6.7.2.3, 6.7.4.3, 6.7.5.4 and 6.7.6.3 and of TS 31.122 v18.6
 * clauses 7.2.4 and 8.3.4 (test procedure 1) step by step, on the image of a multi-verification capable UICC
 * (TEST_IMAGE_UNIVERSAL); DISABLE PIN with the universal PIN as replacement under a power cut at every flash
 * operation. A clause alone is one of TS 102 221 v18.4; a step is one of the procedure the function names.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/access.h"

void test_se(void);

#define USIM "A0000000871002FF49FF0589"
#define ISIM "A0000000871004FF49FF0589"
#define PIN1 "30303030FFFFFFFF"
#define PUK1 "3131313131313131"
#define PIN2 "39393939FFFFFFFF"
#define UPIN TEST_UNIVERSAL_PIN
#define UPUK TEST_UNIVERSAL_PUK
#define WRONG "31323334FFFFFFFF"

/* ---- the evaluation of a rule against a set of key references ---- */

static uint8_t held[32];
static size_t held_count;

static bool in_held(void *ctx, uint8_t key_ref)
{
    size_t i;

    (void)ctx;
    for (i = 0u; i < held_count; i++) {
        if (held[i] == key_ref) {
            return true;
        }
    }
    return false;
}

/* A rule in hex against the key references in hex, in a SE, with the application PINs the universal PIN replaces. */
static bool rule_in(const char *rule_hex, uint8_t mode, uint8_t ins, const char *keys_hex, uint8_t se, uint8_t replaced)
{
    uint8_t rule[256];
    size_t len = hex_bytes(rule_hex, rule, sizeof(rule));
    urdos_access_context in;

    held_count = hex_bytes(keys_hex, held, sizeof(held));
    in.asker.satisfied = in_held;
    in.asker.ctx = NULL;
    in.asker.always = true;
    in.se = se;
    in.replaced = replaced;
    return urdos_access_rule_allows_in(rule, len, mode, ins, &in);
}

static bool rule(const char *rule_hex, uint8_t mode, const char *keys_hex)
{
    return rule_in(rule_hex, mode, 0u, keys_hex, URDOS_SE_ANY, 0u);
}

/*
 * ---- ETSI TS 101 220 v19 Table 7.10, transcribed a second time ----
 * The security attribute template's data objects: AM_DOs '80', '81' to '8F', '9C'; SC_DOs '90', '97', '9E', 'A4',
 * 'A0', 'AF'; and the NOT template 'A7' (D2).
 */
static const struct {
    uint8_t tag;
    char kind;
} TABLE_7_10[] = {
    { 0x80u, 'A' }, { 0x81u, 'A' }, { 0x8Fu, 'A' }, { 0x9Cu, 'A' }, { 0x90u, 'S' }, { 0x97u, 'S' },
    { 0x9Eu, 'S' }, { 0xA4u, 'S' }, { 0xA0u, 'T' }, { 0xAFu, 'T' }, { 0xA7u, 'T' },
};

static void test_table_7_10(void)
{
    static const struct {
        uint8_t tag;
        char kind;
    } code[] = {
#define ROW(tag, name, kind) { tag, kind },
        URDOS_ACCESS_TABLE_7_10(ROW)
#undef ROW
    };
    size_t i;
    unsigned tag;

    CHECK_EQ_U(sizeof(code) / sizeof(code[0]), sizeof(TABLE_7_10) / sizeof(TABLE_7_10[0]));
    for (i = 0u; i < sizeof(code) / sizeof(code[0]) && i < sizeof(TABLE_7_10) / sizeof(TABLE_7_10[0]); i++) {
        CHECK_EQ_U(code[i].tag, TABLE_7_10[i].tag);
        CHECK_EQ_U((unsigned)code[i].kind, (unsigned)TABLE_7_10[i].kind);
    }
    /* Every row by what it does. ALWays, NEVer, and both with a value. */
    CHECK(rule("800101 9000", URDOS_ACCESS_READ, ""));
    CHECK(!rule("800101 9700", URDOS_ACCESS_READ, "010A11"));
    CHECK(!rule("800101 900100", URDOS_ACCESS_READ, ""));
    CHECK(!rule("800101 970100", URDOS_ACCESS_READ, ""));
    /* The condition byte: '00' none (Annex E.2.2, E.2.3), 'FF' never, any other a mechanism the card cannot determine. */
    CHECK(rule("800101 9E0100", URDOS_ACCESS_READ, ""));
    CHECK(!rule("800101 9E01FF", URDOS_ACCESS_READ, "01"));
    CHECK(!rule("800101 9E0110", URDOS_ACCESS_READ, "010A"));
    CHECK(!rule("800101 9E0190", URDOS_ACCESS_READ, "010A"));
    CHECK(!rule("800101 9E020000", URDOS_ACCESS_READ, ""));
    CHECK(!rule("800101 9E00", URDOS_ACCESS_READ, ""));
    /* The CRT of clause 9.5.1 and Table 7.11. */
    CHECK(rule("800101 A406830101950108", URDOS_ACCESS_READ, "01"));
    CHECK(!rule("800101 A406830101950108", URDOS_ACCESS_READ, "02"));
    CHECK(!rule("800101 A40783010195020800", URDOS_ACCESS_READ, "01")); /* a usage qualifier of two octets */
    CHECK(!rule("800101 A409830101950108950108", URDOS_ACCESS_READ, "01")); /* two of them */
    /* OR, AND, NOT. */
    CHECK(rule("800101 A010 A406830101950108 A406830111950108", URDOS_ACCESS_READ, "11"));
    CHECK(!rule("800101 A010 A406830101950108 A406830111950108", URDOS_ACCESS_READ, "81"));
    CHECK(rule("800101 AF10 A406830101950108 A406830181950108", URDOS_ACCESS_READ, "0181"));
    CHECK(!rule("800101 AF10 A406830101950108 A406830181950108", URDOS_ACCESS_READ, "01"));
    CHECK(!rule("800101 AF10 A406830101950108 A406830181950108", URDOS_ACCESS_READ, "81"));
    CHECK(rule("800101 A708 A406830101950108", URDOS_ACCESS_READ, ""));
    CHECK(!rule("800101 A708 A406830101950108", URDOS_ACCESS_READ, "01"));
    CHECK(rule("800101 A710 A406830101950108 A406830181950108", URDOS_ACCESS_READ, "02"));
    CHECK(!rule("800101 A710 A406830101950108 A406830181950108", URDOS_ACCESS_READ, "81"));
    CHECK(!rule("800101 A702 9000", URDOS_ACCESS_READ, ""));
    CHECK(rule("800101 A702 9700", URDOS_ACCESS_READ, ""));
    /* Clause 9.2.4: "SC_DOs OR and AND relations shall contain at least two access conditions"; NOT at least one. */
    CHECK(!rule("800101 A008 A406830101950108", URDOS_ACCESS_READ, "01"));
    CHECK(!rule("800101 AF08 A406830101950108", URDOS_ACCESS_READ, "01"));
    CHECK(!rule("800101 A700", URDOS_ACCESS_READ, ""));
    CHECK(!rule("800101 A000", URDOS_ACCESS_READ, ""));
    /* A template in a template is not read: the rule grants nothing, also where another set would. */
    CHECK(!rule("800101 A00C A004 9000 9000 A40483010101", URDOS_ACCESS_READ, "01"));
    CHECK(!rule("800101 9000 800101 AF06 A70490009000", URDOS_ACCESS_READ, ""));
    /* Command descriptions '81' to '8F' (CLA b4, INS b3, P1 b2, P2 b1 of the tag); '9C' names nothing. */
    for (tag = 0x81u; tag <= 0x8Fu; tag++) {
        char text[64];
        unsigned bits = tag & 0x0Fu;
        unsigned size = ((bits >> 3) & 1u) + ((bits >> 2) & 1u) + ((bits >> 1) & 1u) + (bits & 1u);
        static const char octets[] = "32323232";

        snprintf(text, sizeof(text), "%02X%02X%.*s 9000", tag, size, (int)(2u * size), octets);
        CHECK(rule_in(text, 0u, 0x32u, "", URDOS_SE_ANY, 0u) == (tag == 0x84u));
        snprintf(text, sizeof(text), "%02X%02X%.*s 9000", tag, size + 1u, (int)(2u * (size + 1u)), "3232323232");
        /* A value that is no whole number of descriptions. */
        CHECK(size + 1u == 2u * size || !rule_in(text, 0u, 0x32u, "", URDOS_SE_ANY, 0u));
    }
    CHECK(!rule("8603 323232 9000 800101 9000", URDOS_ACCESS_READ, "")); /* P1 P2 and a third octet: malformed, the rule with it */
    CHECK(rule("8604 32323232 9000 800101 9000", URDOS_ACCESS_READ, ""));
    CHECK(!rule("9C0101 9000", URDOS_ACCESS_READ, ""));
    CHECK(rule("9C0101 9000 800101 9000", URDOS_ACCESS_READ, ""));
    CHECK(rule_in("8402 32D4 9000", 0u, 0xD4u, "", URDOS_SE_ANY, 0u));
    /* Clause 9.2.5 and E.2.1: with b8 set b7 to b4 are proprietary, b3 to b1 still name READ, UPDATE, WRITE. */
    CHECK(rule("800181 9000", URDOS_ACCESS_READ, ""));
    CHECK(rule("800182 9000", URDOS_ACCESS_UPDATE, ""));
    CHECK(!rule("8001F8 9000", URDOS_ACCESS_DEACTIVATE, ""));
    CHECK(!rule("8001F0 9000", URDOS_ACCESS_ACTIVATE, ""));
    CHECK(rule("800118 9000", URDOS_ACCESS_DEACTIVATE, ""));
    /* Clause 9.2.2: what no AM byte names is NEVer. */
    CHECK(!rule("800101 9000", URDOS_ACCESS_UPDATE, "010A11"));
    printf("access: TS 101 220 v19 Table 7.10, %zu of %zu rows built, each by what it does\n", sizeof(code) / sizeof(code[0]),
           sizeof(TABLE_7_10) / sizeof(TABLE_7_10[0]));
}

/* ---- Table 9.2 and Table 9.3, transcribed a second time: the level of each key reference, 0 for RFU and none ---- */
static uint8_t level_by_table_9_3(unsigned key_ref)
{
    if (key_ref >= 0x01u && key_ref <= 0x08u) {
        return 1u; /* PIN Appl 1 to 8 */
    }
    if (key_ref >= 0x0Au && key_ref <= 0x0Eu) {
        return 5u; /* ADM1 to ADM5 */
    }
    if (key_ref == 0x11u) {
        return 1u; /* PIN Universal PIN */
    }
    if (key_ref >= 0x81u && key_ref <= 0x88u) {
        return 2u; /* Second PIN Appl 1 to 8 */
    }
    if (key_ref >= 0x8Au && key_ref <= 0x8Eu) {
        return 6u; /* ADM6 to ADM10 */
    }
    /* '09', '12' to '1E' (level 3, RFU Global), '89', '90' to '9E' (level 4, RFU Local), and what no row has. */
    return 0u;
}

static void test_table_9_3(void)
{
    unsigned key_ref;
    unsigned rows = 0u;

    for (key_ref = 0u; key_ref <= 0xFFu; key_ref++) {
        CHECK_EQ_U(urdos_access_key_level((uint8_t)key_ref), level_by_table_9_3(key_ref));
        rows += level_by_table_9_3(key_ref) != 0u;
    }
    /* 8 + 5 + 1 + 8 + 5 key references of a level, and ALW and NEV, which are no CRT (Table 9.3's first and last rows). */
    CHECK_EQ_U(rows, 27u);
    CHECK(rule("800101 9000", URDOS_ACCESS_READ, ""));
    CHECK(!rule("800101 9700", URDOS_ACCESS_READ, ""));
    printf("access: TS 102 221 v18.4 Table 9.3, 256 key references against 9 rows of the code (27 key references of a level, ALW, NEV)\n");
}

/* ---- Table 9.1 and Table 9.0d, transcribed a second time ---- */
static void test_table_9_1(void)
{
    /* PIN to verify and SE for (APPL_PIN enabled, UUP, universal PIN enabled), in the order of the table's cells. */
    static const struct {
        bool appl, used, universal;
        char verify;
        uint8_t se;
    } cells[] = {
        { true, true, true, 'A', 0x01u },    { true, true, false, 'A', 0x01u },  { true, false, true, 'A', 0x01u },
        { true, false, false, 'A', 0x01u },  { false, true, true, 'U', 0x00u },  { false, true, false, '-', 0x00u },
        { false, false, true, '-', 0x01u },  { false, false, false, '-', 0x00u },
    };
    size_t i;

    for (i = 0u; i < sizeof(cells) / sizeof(cells[0]); i++) {
        char verify = 0;
        uint8_t se = urdos_access_se_of(cells[i].appl, cells[i].used, cells[i].universal, &verify);
        /* Table 9.0d: SE00 is (APPL disabled AND universal disabled) OR (APPL disabled AND universal enabled and used). */
        bool se00 = (!cells[i].appl && !cells[i].universal) || (!cells[i].appl && cells[i].universal && cells[i].used);

        CHECK_EQ_U(se, cells[i].se);
        CHECK_EQ_U((unsigned)verify, (unsigned)cells[i].verify);
        CHECK_EQ_U(se, se00 ? 0x00u : 0x01u);
    }
    printf("access: TS 102 221 v18.4 Table 9.1, 8 of 8 cells (6 of the table, the enabled row twice), each also by Table 9.0d\n");
}

/* ---- the replacement of clause 11.1.11.1 in the evaluation ---- */
static void test_replacement_rule(void)
{
    static const char pin1[] = "800103 A406830101950108";
    static const char either[] = "800101 A010 A406830101950108 A406830102950108";

    /* Only a reference to the replaced PIN: the universal PIN is the condition. */
    CHECK(rule_in(pin1, URDOS_ACCESS_READ, 0u, "11", URDOS_SE_01, 0x01u));
    CHECK(!rule_in(pin1, URDOS_ACCESS_READ, 0u, "01", URDOS_SE_01, 0x01u));
    CHECK(rule_in(pin1, URDOS_ACCESS_READ, 0u, "01", URDOS_SE_01, 0x00u));
    CHECK(!rule_in(pin1, URDOS_ACCESS_READ, 0u, "11", URDOS_SE_01, 0x02u));
    /* More than one global key reference: the replaced one is asked itself (a disabled PIN holds, as ALWAYS). */
    CHECK(rule_in(either, URDOS_ACCESS_READ, 0u, "01", URDOS_SE_01, 0x01u));
    CHECK(!rule_in(either, URDOS_ACCESS_READ, 0u, "11", URDOS_SE_01, 0x01u));
    /* A local PIN beside it is no global key reference: the replacement holds for PIN 1, PIN2 is still asked. */
    CHECK(rule_in("800101 A406830101950108 A406830181950108", URDOS_ACCESS_READ, 0u, "1181", URDOS_SE_00, 0x01u));
    CHECK(!rule_in("800101 A406830101950108 A406830181950108", URDOS_ACCESS_READ, 0u, "0181", URDOS_SE_00, 0x01u));
    /* ADM beside PIN 1 in an OR: two global key references. */
    CHECK(!rule_in("800101 A010 A406830101950108 A40683010A950108", URDOS_ACCESS_READ, 0u, "11", URDOS_SE_00, 0x01u));
}

/*
 * ---- Annex G, Table G.1 (records 1 to 19), Annex E.3.4 and the compact format of clause 9.2.5 and Annex E.2.3 ----
 * 'YZ' is ADM1 ('0A') and 'XX' '08' here; Table G.1 prints some lengths of a CRT as '00' and leaves some key
 * references out: those are taken as the column says (PIN Appl 1 global '01', Level 5/6 'YZ').
 */
#define CRT(key) "A40683" "01" key "950108"
static const struct {
    const char *rule;
    const char *read, *update, *deactivate, *activate, *increase; /* the key references each needs; NULL: never; "": always */
} TABLE_G_1[] = {
    { "800101 9000", "", NULL, NULL, NULL, NULL },
    { "800101 9000 800102 " CRT("01") " 800118 " CRT("0A"), "", "01", "0A", "0A", NULL },
    { "800101 " CRT("01") " 80011A " CRT("0A"), "01", "0A", "0A", "0A", NULL },
    { "800103 " CRT("01") " 800118 " CRT("0A"), "01", "01", "0A", "0A", NULL },
    { "800101 " CRT("01") " 800102 " CRT("81") " 800118 " CRT("0A"), "01", "81", "0A", "0A", NULL },
    { "800101 9000 80011A " CRT("0A"), "", "0A", "0A", "0A", NULL },
    { "800113 " CRT("01") " 800108 " CRT("0A"), "01", "01", "0A", "01", NULL },
    { "80011B " CRT("0A"), "0A", "0A", "0A", "0A", NULL },
    { "800103 " CRT("01") " 800118 " CRT("0A") " 840132 " CRT("01"), "01", "01", "0A", "0A", "01" },
    { "800103 " CRT("01") " 800118 " CRT("0A") " 840132 " CRT("81"), "01", "01", "0A", "0A", "81" },
    { "800101 9000 800102 " CRT("11") " 800118 " CRT("0A"), "", "11", "0A", "0A", NULL },
    { "800101 " CRT("11") " 80011A " CRT("0A"), "11", "0A", "0A", "0A", NULL },
    { "800103 " CRT("11") " 800118 " CRT("0A"), "11", "11", "0A", "0A", NULL },
    { "800101 " CRT("11") " 800102 " CRT("81") " 800118 " CRT("0A"), "11", "81", "0A", "0A", NULL },
    { "800101 9000 80011A " CRT("0A"), "", "0A", "0A", "0A", NULL },
    { "800113 " CRT("11") " 800108 " CRT("0A"), "11", "11", "0A", "11", NULL },
    { "80011B " CRT("0A"), "0A", "0A", "0A", "0A", NULL },
    { "800103 " CRT("11") " 800118 " CRT("0A") " 840132 " CRT("11"), "11", "11", "0A", "0A", "11" },
    { "800103 " CRT("11") " 800118 " CRT("0A") " 840132 " CRT("81"), "11", "11", "0A", "0A", "81" },
};

/* Does the rule give the operation exactly what the table names: not with nothing, not with every other key, with it. */
static bool needs(const char *rule_hex, uint8_t mode, uint8_t ins, const char *key)
{
    static const char others[] = "01 02 0A 0B 11 81 82 8A";
    char without[64];
    size_t i;
    size_t n = 0u;

    if (key == NULL) {
        return !rule_in(rule_hex, mode, ins, others, URDOS_SE_ANY, 0u);
    }
    if (key[0] == '\0') {
        return rule_in(rule_hex, mode, ins, "", URDOS_SE_ANY, 0u);
    }
    /* Each key reference is two digits and a space, the last one without its space. */
    for (i = 0u; i + 2u < sizeof(others) && n + 3u < sizeof(without); i += 3u) {
        if (strncmp(&others[i], key, 2u) != 0) {
            without[n++] = others[i];
            without[n++] = others[i + 1u];
            without[n++] = ' ';
        }
    }
    without[n] = '\0';
    return !rule_in(rule_hex, mode, ins, "", URDOS_SE_ANY, 0u) && !rule_in(rule_hex, mode, ins, without, URDOS_SE_ANY, 0u) &&
           rule_in(rule_hex, mode, ins, key, URDOS_SE_ANY, 0u);
}

static void test_annexes(void)
{
    size_t i;
    uint8_t compact[16];
    size_t n;
    urdos_access_asker terminal = { in_held, NULL, true };

    for (i = 0u; i < sizeof(TABLE_G_1) / sizeof(TABLE_G_1[0]); i++) {
        CHECK(needs(TABLE_G_1[i].rule, URDOS_ACCESS_READ, 0u, TABLE_G_1[i].read));
        CHECK(needs(TABLE_G_1[i].rule, URDOS_ACCESS_UPDATE, 0u, TABLE_G_1[i].update));
        CHECK(needs(TABLE_G_1[i].rule, URDOS_ACCESS_DEACTIVATE, 0u, TABLE_G_1[i].deactivate));
        CHECK(needs(TABLE_G_1[i].rule, URDOS_ACCESS_ACTIVATE, 0u, TABLE_G_1[i].activate));
        CHECK(needs(TABLE_G_1[i].rule, 0u, 0x32u, TABLE_G_1[i].increase));
    }
    /* Annex E.3.4: EF.PL, READ and SEARCH always, UPDATE with PIN Appl 1 or PIN Appl 2 (the value of its 'AB'). */
    CHECK(rule("80 01 02 A0 10 A4 06 83 01 01 95 01 08 A4 06 83 01 02 95 01 08 80 01 01 90 00", URDOS_ACCESS_UPDATE, "02"));
    CHECK(!rule("80 01 02 A0 10 A4 06 83 01 01 95 01 08 A4 06 83 01 02 95 01 08 80 01 01 90 00", URDOS_ACCESS_UPDATE, "11"));
    CHECK(rule("80 01 02 A0 10 A4 06 83 01 01 95 01 08 A4 06 83 01 02 95 01 08 80 01 01 90 00", URDOS_ACCESS_READ, ""));
    /* Clause 9.2.5 examples 1 and 2; Annex E.2.3, the three examples. */
    held_count = 0u;
    n = hex_bytes("01 00", compact, sizeof(compact));
    CHECK(urdos_access_compact_allows(compact, n, URDOS_ACCESS_READ, &terminal));
    CHECK(!urdos_access_compact_allows(compact, n, URDOS_ACCESS_UPDATE, &terminal));
    n = hex_bytes("03 10 00", compact, sizeof(compact));
    CHECK(urdos_access_compact_allows(compact, n, URDOS_ACCESS_READ, &terminal));
    CHECK(!urdos_access_compact_allows(compact, n, URDOS_ACCESS_UPDATE, &terminal)); /* user PIN by an implicit key (D5) */
    n = hex_bytes("03 00 00", compact, sizeof(compact));
    CHECK(urdos_access_compact_allows(compact, n, URDOS_ACCESS_UPDATE, &terminal));
    n = hex_bytes("1B 90 90 90 00", compact, sizeof(compact));
    CHECK(urdos_access_compact_allows(compact, n, URDOS_ACCESS_READ, &terminal));
    CHECK(!urdos_access_compact_allows(compact, n, URDOS_ACCESS_UPDATE, &terminal));
    CHECK(!urdos_access_compact_allows(compact, n, URDOS_ACCESS_ACTIVATE, &terminal));
    /* Several sets are an OR (clause 9.2.5); b8 proprietary for b7 to b4; 'FF' never; cut sets grant nothing. */
    n = hex_bytes("02 FF 02 00", compact, sizeof(compact));
    CHECK(urdos_access_compact_allows(compact, n, URDOS_ACCESS_UPDATE, &terminal));
    n = hex_bytes("02 FF", compact, sizeof(compact));
    CHECK(!urdos_access_compact_allows(compact, n, URDOS_ACCESS_UPDATE, &terminal));
    n = hex_bytes("C1 00 00", compact, sizeof(compact));
    CHECK(urdos_access_compact_allows(compact, n, URDOS_ACCESS_READ, &terminal));
    CHECK(!urdos_access_compact_allows(compact, n, URDOS_ACCESS_DELETE, &terminal));
    n = hex_bytes("03 00", compact, sizeof(compact));
    CHECK(!urdos_access_compact_allows(compact, n, URDOS_ACCESS_READ, &terminal));
    n = hex_bytes("00 01 00", compact, sizeof(compact));
    CHECK(!urdos_access_compact_allows(compact, n, URDOS_ACCESS_READ, &terminal));
    terminal.always = false;
    n = hex_bytes("01 00", compact, sizeof(compact));
    CHECK(!urdos_access_compact_allows(compact, n, URDOS_ACCESS_READ, &terminal));
    printf("access: Annex G Table G.1 19 of 19 records by every access mode, Annex E.3.4, clause 9.2.5 and Annex E.2.3 examples 5 of 5\n");
}

/* Every function that takes a length: nothing, one octet, a cut header, an over-claiming length. */
static void test_lengths(void)
{
    static const uint8_t whole[] = { 0x80, 0x01, 0x01, 0xAF, 0x07, 0x90, 0x00, 0xA4, 0x03, 0x83, 0x01, 0x11 };
    urdos_access_context in;
    urdos_access_asker terminal = { in_held, NULL, true };
    size_t len;

    held[0] = 0x11u;
    held_count = 1u;
    in.asker = terminal;
    in.se = URDOS_SE_01;
    in.replaced = 0u;
    CHECK(urdos_access_rule_allows_in(whole, sizeof(whole), URDOS_ACCESS_READ, 0u, &in));
    for (len = 0u; len < sizeof(whole); len++) {
        CHECK(!urdos_access_rule_allows_in(whole, len, URDOS_ACCESS_READ, 0u, &in));
    }
    CHECK(!rule("800101 AF09 9000 A40383011", URDOS_ACCESS_READ, "11"));
    CHECK(!rule("800101 AF7F 9000", URDOS_ACCESS_READ, ""));
    CHECK(!rule("80", URDOS_ACCESS_READ, ""));
    CHECK(!rule("8001", URDOS_ACCESS_READ, ""));
    CHECK(!urdos_access_compact_allows(whole, 0u, URDOS_ACCESS_READ, &terminal));
    CHECK(!urdos_access_compact_allows((const uint8_t[]){ 0x01 }, 1u, URDOS_ACCESS_READ, &terminal));
    CHECK(urdos_access_compact_allows((const uint8_t[]){ 0x01, 0x00 }, 2u, URDOS_ACCESS_READ, &terminal));
    CHECK(!urdos_access_compact_allows((const uint8_t[]){ 0x7F, 0x00, 0x00 }, 3u, URDOS_ACCESS_READ, &terminal));
}

/* ---- the card ---- */

/*
 * A command through a T = 0 terminal (TS 102 221 v18.4 clause 7.3.1.1): '6C xx' sends the header again with P3 'xx',
 * '61 xx' asks for the data by GET RESPONSE (clauses 7.3.1.1.5.1 and 7.3.1.1.4); a warning of a case 4 command is
 * followed by GET RESPONSE as well (clause 7.3.1.1.5.2). The status that ends the exchange; out holds the data.
 */
static unsigned exchange(const char *hex)
{
    uint8_t apdu[URDOS_COMMAND_MAX];
    size_t n = hex_bytes(hex, apdu, sizeof(apdu));
    unsigned sw = run(apdu, n);
    unsigned warning = 0u;
    int rounds;

    for (rounds = 0; rounds < 4; rounds++) {
        if ((sw & 0xFF00u) == 0x6C00u && n == 5u) {
            apdu[4] = (uint8_t)(sw & 0xFFu);
            sw = run(apdu, n);
        } else if ((sw & 0xFF00u) == 0x6100u) {
            sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
        } else if (warning == 0u && n > 5u && out_len == 2u && ((sw & 0xFF00u) == 0x6200u || (sw & 0xFF00u) == 0x6300u)) {
            warning = sw;
            sw = RUN(0x00, 0xC0, 0x00, 0x00, 0x00);
            if ((sw & 0xFF00u) == 0x6C00u) {
                sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
            }
        } else {
            break;
        }
    }
    return (warning != 0u && sw == 0x9000u) ? warning : sw;
}

static unsigned select_aid(const char *aid)
{
    char hex[64];

    snprintf(hex, sizeof(hex), "00 A4 04 04 0C %s", aid);
    return exchange(hex);
}

/* A data object of the FCP in out, one level down from '62': its value and length. */
static bool fcp_object(uint8_t tag, const uint8_t **value, size_t *len)
{
    size_t end;
    size_t i;

    if (out_len < 4u || out[0] != 0x62u || (size_t)out[1] + 4u != out_len) {
        return false;
    }
    end = (size_t)out[1] + 2u;
    for (i = 2u; i + 2u <= end && i + 2u + out[i + 1u] <= end; i += 2u + out[i + 1u]) {
        if (out[i] == tag) {
            *value = &out[i + 2u];
            *len = out[i + 1u];
            return true;
        }
    }
    return false;
}

/* What the PS template DO of the FCP in out says of a key reference: listed, enabled, its usage qualifier ('95'), -1 for none. */
typedef struct {
    bool listed;
    bool enabled;
    int usage;
} ps_entry;

static ps_entry ps_of(uint8_t key_ref)
{
    ps_entry e = { false, false, -1 };
    const uint8_t *v = NULL;
    size_t len = 0u;
    size_t at;
    unsigned position = 0u;
    int usage = -1;

    if (!fcp_object(0xC6u, &v, &len) || len < 3u || v[0] != 0x90u || v[1] != 0x01u) {
        return e;
    }
    for (at = 3u; at + 3u <= len; at += 3u) {
        if (v[at] == 0x95u && v[at + 1u] == 0x01u) {
            usage = v[at + 2u];
            continue;
        }
        if (v[at] != 0x83u || v[at + 1u] != 0x01u) {
            return e;
        }
        if (v[at + 2u] == key_ref) {
            e.listed = true;
            e.enabled = (v[2] & (0x80u >> position)) != 0u;
            e.usage = usage;
        }
        usage = -1;
        position++;
    }
    return e;
}

/* The '8B' of the FCP in out with SE IDs: the record of a SE, 0 for none, -1 when the '8B' is not of the form 2 + 2n. */
static int se_record(uint16_t arr_fid, uint8_t se)
{
    const uint8_t *v = NULL;
    size_t len = 0u;
    size_t i;

    if (!fcp_object(0x8Bu, &v, &len) || len < 4u || len % 2u != 0u || ((uint16_t)(v[0] << 8) | v[1]) != arr_fid) {
        return -1;
    }
    for (i = 2u; i + 1u < len; i += 2u) {
        if (v[i] == se) {
            return v[i + 1u];
        }
    }
    return 0;
}

/* The record a terminal reads from the EF.ARR under the MF; out holds it. */
static unsigned read_mf_arr(uint8_t record)
{
    char hex[24];

    if (run_hex("00 A4 00 0C 02 3F00") != 0x9000u || run_hex("00 A4 00 0C 02 2F06") != 0x9000u) {
        return 0u;
    }
    snprintf(hex, sizeof(hex), "00 B2 %02X 04 20", record);
    return run_hex(hex);
}

static bool out_names_key(uint8_t key_ref)
{
    size_t i;

    for (i = 0u; i + 2u < out_len; i++) {
        if (out[i] == 0x83u && out[i + 1u] == 0x01u && out[i + 2u] == key_ref) {
            return true;
        }
    }
    return false;
}

static bool out_has_always(void)
{
    size_t i;

    for (i = 0u; i + 1u < out_len; i++) {
        if (out[i] == 0x90u && out[i + 1u] == 0x00u) {
            return true;
        }
    }
    return false;
}

static void fresh_universal(void)
{
    fresh_with(TEST_IMAGE_UNIVERSAL);
}

/* ---- TS 102 230-2 v17.5 clause 6.7.2.3: supported security features, test procedure 1 (clause 6.7.2.1: every application) ---- */
static void test_conf_6_7_2_3(void)
{
    static const char *const applications[] = { USIM, ISIM };
    const uint8_t *v = NULL;
    size_t len = 0u;
    size_t i;

    fresh_universal();
    for (i = 0u; i < 2u; i++) {
        /* Step 1. */
        urdos_card_reset(&card);
        /* Step 2. */
        CHECK_EQ_U(select_aid(applications[i]), 0x9000);
        /* Step 3: '11' (the universal PIN), the first bullet of RQ09_0100; and the response has '8B'. */
        CHECK(ps_of(0x11u).listed);
        CHECK(ps_of(0x01u).listed && ps_of(0x81u).listed);
        CHECK(fcp_object(0x8Bu, &v, &len));
    }
}

/* ---- TS 102 230-2 v17.5 clause 6.7.4.3: security environment; ADF1 the USIM, EF_TRANSPARENT EF.IMSI ---- */
static void test_conf_6_7_4_3(void)
{
    int x;
    int y;
    bool pin1_for_se01;
    bool universal_for_se00;

    fresh_universal();
    /* Initial conditions (clause 6.7.4.2): SE01 active, PIN 1 enabled. */
    CHECK_EQ_U(urdos_se_for(&ref_fs, URDOS_NODE_NONE), URDOS_SE_01);
    /* Step 1. */
    urdos_card_reset(&card);
    /* Step 2. */
    CHECK_EQ_U(select_aid(USIM), 0x9000);
    /* Step 3: the application PINs and the universal PIN enabled; '8B' with the EF.ARR, SE ID1 X, SE ID2 Y. */
    CHECK(ps_of(0x01u).enabled && ps_of(0x11u).enabled);
    x = se_record(0x2F06u, 0x01u);
    y = se_record(0x2F06u, 0x00u);
    CHECK(x > 0 && y > 0);
    CHECK_EQ_U(urdos_se_current(&card), URDOS_SE_01);
    /* Steps 4 and 5, SE ID1 = 01: the key reference '01' or ALWays. */
    CHECK_EQ_U(read_mf_arr((uint8_t)x), 0x9000);
    pin1_for_se01 = out_names_key(0x01u);
    CHECK(pin1_for_se01 || out_has_always());
    /* Step 6: the same for record Y of SE ID2 = 00: '11' or ALWays. */
    CHECK_EQ_U(read_mf_arr((uint8_t)y), 0x9000);
    universal_for_se00 = out_names_key(0x11u);
    CHECK(universal_for_se00 || out_has_always());
    /* Step 7: '01' for SE01, so steps 8 to 32. */
    CHECK(pin1_for_se01);
    /* Steps 8 to 10. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 0A"), 0x9000);
    /* Steps 11 to 13. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7FFF 6F07"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 09"), 0x6982);
    /* Steps 14 to 17: the universal PIN verified, the rule of SE01 is PIN 1's. */
    CHECK_EQ_U(run_hex("00 20 00 11 08 " UPIN), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 09"), 0x6982);
    /* Steps 18 to 21. */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 09"), 0x9000);
    /* Step 22: DISABLE PIN, no replacement. */
    CHECK_EQ_U(run_hex("00 26 00 01 08 " PIN1), 0x9000);
    /* Steps 23 and 24: PIN 1 disabled, the universal PIN enabled with the usage qualifier '00'. */
    CHECK_EQ_U(select_aid(USIM), 0x9000);
    CHECK(!ps_of(0x01u).enabled && ps_of(0x11u).enabled && ps_of(0x11u).usage == 0x00);
    CHECK_EQ_U(urdos_se_current(&card), URDOS_SE_01);
    /* Steps 25 to 27. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 02 2FE2"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 0A"), 0x9000);
    /* Steps 28 to 30: in SE01 PIN 1 is disabled, so its rule is ALWAYS (clause 11.1.11.1). */
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7FFF 6F07"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 09"), 0x9000);
    /* Step 31: ENABLE PIN. Step 32: DISABLE PIN with the universal PIN as replacement (Table 11.16, P1 '91'). */
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(run_hex("00 26 91 01 08 " PIN1), 0x9000);
    /* Step 33. */
    urdos_card_reset(&card);
    /* Steps 34 and 35: PIN 1 disabled, the universal PIN enabled with the usage qualifier '08'. */
    CHECK_EQ_U(select_aid(USIM), 0x9000);
    CHECK(!ps_of(0x01u).enabled && ps_of(0x11u).enabled && ps_of(0x11u).usage == 0x08);
    CHECK_EQ_U(urdos_se_current(&card), URDOS_SE_00);
    /* Step 36: '11' for SE00, so steps 37 to 59. */
    CHECK(universal_for_se00);
    /* Steps 37 to 39. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 02 2FE2"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 0A"), 0x9000);
    /* Steps 40 to 42: the rule of SE00 asks for the universal PIN. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7FFF 6F07"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 09"), 0x6982);
    /* Steps 43 and 44: PIN 1 is disabled, its verification is refused (clause 11.1.9.1.1). */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x6984);
    /* Steps 45 to 48. */
    CHECK_EQ_U(run_hex("00 20 00 11 08 " UPIN), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 09"), 0x9000);
    /* Step 49: DISABLE PIN of the universal PIN. Steps 50 and 51: both disabled. */
    CHECK_EQ_U(run_hex("00 26 00 11 08 " UPIN), 0x9000);
    CHECK_EQ_U(select_aid(USIM), 0x9000);
    CHECK(!ps_of(0x01u).enabled && !ps_of(0x11u).enabled);
    CHECK_EQ_U(urdos_se_current(&card), URDOS_SE_00);
    /* Steps 52 to 54. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 02 2FE2"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 0A"), 0x9000);
    /* Steps 55 to 57: the universal PIN of SE00's rule is disabled, so the rule is ALWAYS. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7FFF 6F07"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 09"), 0x9000);
    /* Steps 58 and 59. */
    CHECK_EQ_U(run_hex("00 28 00 11 08 " UPIN), 0x9000);
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(select_aid(USIM), 0x9000);
    CHECK(ps_of(0x01u).enabled && ps_of(0x11u).enabled && ps_of(0x11u).usage == 0x00);
    CHECK_EQ_U(urdos_se_current(&card), URDOS_SE_01);
}

/* ---- TS 102 230-2 v17.5 clause 6.7.5.4: PIN definitions, test procedure 2 ---- */
static void test_conf_6_7_5_4(void)
{
    const uint8_t *v = NULL;
    size_t len = 0u;

    fresh_universal();
    /* Step 1. */
    urdos_card_reset(&card);
    /* Step 2. */
    CHECK_EQ_U(select_aid(USIM), 0x9000);
    /* Step 3: a PS template DO, with '11', '01' and '81' (RQ09_0402 with its first bullet). */
    CHECK(fcp_object(0xC6u, &v, &len));
    CHECK(ps_of(0x11u).listed);
    CHECK(ps_of(0x01u).listed);
    CHECK(ps_of(0x81u).listed);
}

/* An UPDATE RECORD of EF_LINEARFIXED ('6F44', records of 14 bytes) with one byte throughout, CURRENT mode. */
static unsigned update_current(uint8_t fill)
{
    char hex[80];
    size_t n;

    n = (size_t)snprintf(hex, sizeof(hex), "00 DC 00 04 0E ");
    for (; n + 2u < sizeof(hex) && n < 15u + 28u; n += 2u) {
        snprintf(&hex[n], sizeof(hex) - n, "%02X", fill);
    }
    return run_hex(hex);
}

static bool out_all(uint8_t fill, size_t len)
{
    size_t i;

    if (out_len != len + 2u) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        if (out[i] != fill) {
            return false;
        }
    }
    return true;
}

/*
 * ---- TS 102 230-2 v17.5 clause 6.7.6.3: PIN and key reference relationship, test procedure 1 ----
 * EF_LINEARFIXED is '6F44' of the image (the reference image's, clause 6.7.6.2's content): SE01's rule READ with PIN 1,
 * UPDATE with PIN2 ('81'); SE00's READ with the universal PIN, UPDATE with PIN2. Steps 36 and 37, 44 and 45, 49 and 50
 * are the card's FINDING (D1): the procedure expects '69 82' after the application is selected again (steps 28 and
 * 42), as if that reset the verification of PIN 1 and PIN2; TS 102 221 v18.4 clauses 8.5.2 and 8.5.4 leave that to
 * the application, and the card keeps the verification. The check holds what the card answers, so a change is seen.
 */
static void test_conf_6_7_6_3(void)
{
    fresh_universal();
    /* Step 1. */
    urdos_card_reset(&card);
    /* Steps 2 and 3: '95' before the universal PIN's '83'. */
    CHECK_EQ_U(select_aid(USIM), 0x9000);
    CHECK(ps_of(0x11u).listed && ps_of(0x11u).usage >= 0);
    /* Steps 4 and 5. */
    CHECK_EQ_U(exchange("80 F2 00 00 00"), 0x9000);
    CHECK(ps_of(0x11u).listed && ps_of(0x11u).usage >= 0);
    /* Steps 6 and 7. */
    CHECK_EQ_U(exchange("00 A4 00 04 02 6F44"), 0x9000);
    {
        const uint8_t *v = NULL;
        size_t len = 0u;

        CHECK(!fcp_object(0xC6u, &v, &len));
    }
    /* Steps 8 and 9. */
    CHECK_EQ_U(run_hex("00 B2 01 04 0E"), 0x6982);
    /* Step 10. Steps 11 and 12 (ABSOLUTE, which leaves the record pointer for step 15's NEXT). */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 0E"), 0x9000);
    CHECK(data_is("A0A1A2B0B1B2A0A1A2A0 FFFFFFFF"));
    /* Steps 13 and 14. */
    CHECK_EQ_U(update_current(0xB0u), 0x6982);
    /* Steps 15 and 16. */
    CHECK_EQ_U(run_hex("00 B2 00 02 0E"), 0x9000);
    CHECK(data_is("A0A1A2B0B1B2A0A1A2A0 FFFFFFFF"));
    /* Step 17. Steps 18 to 21. */
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    CHECK_EQ_U(update_current(0xB1u), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 0E"), 0x9000);
    CHECK(out_all(0xB1u, 14u));
    /* Steps 22 to 27. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 01"), 0x9000);
    CHECK_EQ_U(run_hex("00 D6 00 00 01 98"), 0x6982);
    /* Step 28. Step 29: DISABLE PIN with the universal PIN as replacement. */
    CHECK_EQ_U(select_aid(USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 26 91 01 08 " PIN1), 0x9000);
    /* Steps 30 to 32. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F44"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 0E"), 0x6982);
    /* Steps 33 to 35. */
    CHECK_EQ_U(run_hex("00 20 00 11 08 " UPIN), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 00 02 0E"), 0x9000);
    CHECK(out_all(0xB1u, 14u));
    /* Steps 36 and 37: FINDING (D1), the procedure's '69 82'. */
    CHECK_EQ_U(update_current(0xB2u), 0x9000);
    /* Steps 38 to 40. */
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    CHECK_EQ_U(update_current(0xB3u), 0x9000);
    /* Step 41. Steps 42 and 43. */
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(select_aid(USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F44"), 0x9000);
    /* Steps 44 and 45: FINDING (D1), the procedure's '69 82'. */
    CHECK_EQ_U(run_hex("00 B2 01 04 0E"), 0x9000);
    /* Steps 46 to 48: NEXT from no record pointer, the first record, which step 49's CURRENT then names. */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 00 02 0E"), 0x9000);
    CHECK(out_all(0xB3u, 14u));
    /* Steps 49 and 50: FINDING (D1), the procedure's '69 82'. */
    CHECK_EQ_U(update_current(0xB4u), 0x9000);
    /* Steps 51 and 52. */
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    CHECK_EQ_U(run_hex("00 DC 01 04 0E A0A1A2B0B1B2A0A1A2A0 FFFFFFFF"), 0x9000);
}

/* ---- TS 31.122 v18.6 clause 7.2.4 test procedure 1 and clause 8.3.4 test procedure 1 (C016, O_MULTI_VER) ---- */
static void test_conf_31122(void)
{
    urdos_file_info info;
    urdos_node node;
    unsigned efs = 0u;

    fresh_universal();
    /* 7.2.4 a) and b): the universal PIN's '95' is '00' or '08' [CR3]. */
    urdos_card_reset(&card);
    CHECK_EQ_U(select_aid(USIM), 0x9000);
    CHECK(ps_of(0x11u).usage == 0x00 || ps_of(0x11u).usage == 0x08);
    /* 8.3.4 a) to d): every EF of the USIM, its '8B' with records for SEID 0 and SEID 1 [CR1, CR2]. */
    for (node = 0u; node < ref_fs.node_count; node++) {
        urdos_node up;
        urdos_file_info p;
        char hex[64];
        unsigned depth;
        uint16_t path[4];
        unsigned n = 0u;
        size_t at;
        bool inside = false;

        if (!urdos_fs_info(&ref_fs, node, &info) || !urdos_fs_is_ef(info.kind)) {
            continue;
        }
        path[n++] = info.fid;
        for (up = info.parent, depth = 0u; depth < 4u && urdos_fs_info(&ref_fs, up, &p); depth++, up = p.parent) {
            if (up == tree.usim) {
                inside = true;
                break;
            }
            if (p.kind == URDOS_FILE_MF || n >= 3u) {
                break;
            }
            path[n++] = p.fid;
        }
        if (!inside) {
            continue;
        }
        at = (size_t)snprintf(hex, sizeof(hex), "00 A4 08 04 %02X 7FFF", 2u + 2u * n);
        while (n > 0u && at < sizeof(hex)) {
            n--;
            at += (size_t)snprintf(&hex[at], sizeof(hex) - at, "%04X", path[n]);
        }
        /* A deactivated EF is selected with the warning '62 83' (TS 102 221 v18.4 Table 10.9). */
        CHECK_EQ_U(exchange(hex), info.lcs == URDOS_LCS_DEACTIVATED ? 0x6283u : 0x9000u);
        CHECK(se_record(0x6F06u, 0x00u) > 0 && se_record(0x6F06u, 0x01u) > 0);
        efs++;
    }
    CHECK(efs >= 20u);
    printf("se: TS 31.122 v18.6 clause 8.3.4 test procedure 1 over %u EFs of the USIM, each with SEID 0 and SEID 1\n", efs);
}

/* ---- the universal PIN's commands, the replacement's refusals, channels and the SE of no application ---- */
static void test_universal_commands(void)
{
    fresh_universal();
    /* The universal PIN is the MF's: found from the MF, an ADF and a DF below (clause 9.4.1). */
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x11), 0x63C3);
    CHECK_EQ_U(select_aid(ISIM), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x11), 0x63C3);
    CHECK_EQ_U(RUN(0x00, 0x2C, 0x00, 0x11), 0x63CA);
    /* Table 11.16: only '91' replaces; another number, the RFU bits, or a PIN that is no application PIN, do not. */
    CHECK_EQ_U(run_hex("00 26 92 01 08 " PIN1), 0x6A81);
    CHECK_EQ_U(run_hex("00 26 81 01 08 " PIN1), 0x6A81);
    CHECK_EQ_U(run_hex("00 26 B1 01 08 " PIN1), 0x6A86);
    CHECK_EQ_U(run_hex("00 26 11 01 08 " PIN1), 0x6A86);
    CHECK_EQ_U(run_hex("00 26 91 81 08 " PIN2), 0x6A81);
    CHECK_EQ_U(run_hex("00 26 91 11 08 " UPIN), 0x6A81);
    CHECK_EQ_U(run_hex("00 26 91 00 08 " PIN1), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x01), 0x63C3); /* none of these cost an attempt */
    /* A wrong value: counted, and nothing replaced. */
    CHECK_EQ_U(run_hex("00 26 91 01 08 " WRONG), 0x63C2);
    CHECK_EQ_U(select_aid(USIM), 0x9000);
    CHECK(ps_of(0x01u).enabled && ps_of(0x11u).usage == 0x00);
    /* The replacement, seen in the other application with the same PIN 1 (clause 9.4.2) and at the MF. */
    CHECK_EQ_U(run_hex("00 26 91 01 08 " PIN1), 0x9000);
    CHECK(urdos_se_current(&card) == URDOS_SE_00);
    CHECK_EQ_U(select_aid(ISIM), 0x9000);
    CHECK(ps_of(0x11u).usage == 0x08);
    CHECK_EQ_U(exchange("00 A4 00 04 02 3F00"), 0x9000);
    CHECK(ps_of(0x11u).usage == 0x08); /* the application of the channel */
    /* Clause 9.3.2: a channel opened from the basic one starts as after the ATR, from another inherits. */
    urdos_card_reset(&card);
    CHECK_EQ_U(exchange("00 A4 00 04 02 3F00"), 0x9000);
    /* Clause 9.5.2: after the ATR, every disabled application PIN has '08', so the default is "use"; Table 9.1: SE00. */
    CHECK(ps_of(0x11u).usage == 0x08);
    CHECK_EQ_U(urdos_se_current(&card), URDOS_SE_00);
    /* The universal PIN's state is the card's on every channel (clause 9.4.4), its verification kept through activation. */
    CHECK_EQ_U(run_hex("00 20 00 11 08 " UPIN), 0x9000);
    CHECK_EQ_U(select_aid(USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 04 4C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(1u, "00 A4 08 0C 04 7FFF 6F07"), 0x6881);
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x9000);
    CHECK_EQ_U(out[0], 0x01u);
    CHECK_EQ_U(run_on(1u, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(1u, "00 B0 87 00 09"), 0x9000); /* EF.IMSI by SFI 7, SE00: the universal PIN, verified on channel 0 */
    /* ENABLE PIN clears the replacement (clause 11.1.12.1); UNBLOCK PIN enables and clears it as well. */
    CHECK_EQ_U(run_on(1u, "00 28 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(exchange("00 A4 04 04 0C " USIM), 0x9000);
    CHECK(ps_of(0x01u).enabled && ps_of(0x11u).usage == 0x00);
    CHECK_EQ_U(run_hex("00 26 91 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(run_hex("00 2C 00 01 10 " PUK1 PIN1), 0x9000);
    CHECK_EQ_U(exchange("00 A4 04 04 0C " USIM), 0x9000);
    CHECK(ps_of(0x01u).enabled && ps_of(0x11u).usage == 0x00);
    CHECK_EQ_U(urdos_se_current(&card), URDOS_SE_01);
    /* The universal PIN's own UNBLOCK PIN, CHANGE PIN and blocking. */
    CHECK_EQ_U(run_hex("00 24 00 11 10 " UPIN "35353535FFFFFFFF"), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 11 08 " UPIN), 0x63C2);
    CHECK_EQ_U(run_hex("00 20 00 11 08 " UPIN), 0x63C1);
    CHECK_EQ_U(run_hex("00 20 00 11 08 " UPIN), 0x63C0);
    CHECK_EQ_U(run_hex("00 20 00 11 08 35353535FFFFFFFF"), 0x6983);
    CHECK_EQ_U(run_hex("00 2C 00 11 10 " UPUK UPIN), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x11), 0x63C3);
    CHECK_EQ_U(RUN(0x00, 0x2C, 0x00, 0x11), 0x63CA);
    /* Table 9.1 without replacement: SE01 while the universal PIN is enabled, SE00 once it is not; after the ATR "do not use". */
    CHECK_EQ_U(run_hex("00 26 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(urdos_se_current(&card), URDOS_SE_01);
    CHECK_EQ_U(run_hex("00 26 00 11 08 " UPIN), 0x9000);
    CHECK_EQ_U(urdos_se_current(&card), URDOS_SE_00);
    CHECK_EQ_U(run_hex("00 28 00 11 08 " UPIN), 0x9000);
    urdos_card_reset(&card);
    CHECK_EQ_U(exchange("00 A4 00 04 02 3F00"), 0x9000);
    CHECK(ps_of(0x11u).usage == 0x00);
    CHECK_EQ_U(urdos_se_current(&card), URDOS_SE_01);
    /* An asker in no SE (an RFM instance, the image tool): every record the reference names has to grant (D4). */
    {
        static const uint8_t pin1_only[] = { 0x01u };
        static const uint8_t both[] = { 0x01u, 0x11u };

        held_count = sizeof(pin1_only);
        memcpy(held, pin1_only, sizeof(pin1_only));
        CHECK(!urdos_access_allowed(&ref_fs, tree.imsi, URDOS_ACCESS_READ, 0u, in_held, NULL));
        held_count = sizeof(both);
        memcpy(held, both, sizeof(both));
        CHECK(urdos_access_allowed(&ref_fs, tree.imsi, URDOS_ACCESS_READ, 0u, in_held, NULL));
    }
    /* No universal PIN on the card: the reference image answers as it did ('6A 88', '6A 81'). */
    fresh();
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x11), 0x6A88);
    CHECK_EQ_U(run_hex("00 26 91 01 08 " PIN1), 0x6A81);
    CHECK_EQ_U(urdos_se_for(&ref_fs, URDOS_NODE_NONE), URDOS_SE_00); /* PIN 1 disabled and no universal PIN: Table 9.1 */
}

/* ---- Table 9.0c in the FCP and at creation ---- */
static void test_table_9_0c(void)
{
    urdos_file_spec spec;
    urdos_node node = URDOS_NODE_NONE;
    urdos_file_info info;
    const uint8_t *v = NULL;
    size_t len = 0u;

    fresh_universal();
    test_work_begins();
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_EF_TRANSPARENT;
    spec.shareable = true;
    spec.fid = 0x6FE7u;
    spec.parent = tree.usim;
    spec.sfi_mode = URDOS_SFI_NONE;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.arr_fid = 0x6F06u;
    spec.arr_record = 1u;
    spec.size = 2u;
    spec.link = URDOS_NODE_NONE;
    /* One pair: n = 1 (Table 9.0c, '02' + n x '02'). */
    spec.arr_se_count = 1u;
    spec.arr_se_id[0] = 0x00u;
    spec.arr_se_record[0] = 1u;
    CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, &node), URDOS_FS_OK);
    CHECK(urdos_fs_info(&ref_fs, node, &info));
    CHECK_EQ_U(urdos_access_record_for(&info, URDOS_SE_00), 1u);
    CHECK_EQ_U(urdos_access_record_for(&info, URDOS_SE_01), 0u);
    /* Refused: a SE the card has not, the same SE twice, record 0, the first record not arr_record, three pairs. */
    spec.fid = 0x6FE8u;
    spec.arr_se_id[0] = 0x02u;
    CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec.arr_se_id[0] = 0x01u;
    spec.arr_se_count = 2u;
    spec.arr_se_id[1] = 0x01u;
    spec.arr_se_record[1] = 2u;
    CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec.arr_se_id[1] = 0x00u;
    spec.arr_se_record[1] = 0u;
    CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec.arr_se_record[1] = 2u;
    spec.arr_record = 3u;
    CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec.arr_record = 1u;
    spec.arr_se_count = 3u;
    CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec.arr_se_count = 2u;
    CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, NULL), URDOS_FS_OK);
    test_work_ends();
    /* In the FCP: 2 + 2n octets, the pairs as given. */
    CHECK_EQ_U(select_aid(USIM), 0x9000);
    CHECK_EQ_U(exchange("00 A4 00 04 02 6FE7"), 0x9000);
    CHECK(fcp_object(0x8Bu, &v, &len) && len == 4u && v[0] == 0x6Fu && v[1] == 0x06u && v[2] == 0x00u && v[3] == 0x01u);
    /* SE01 is current and the reference names no record for it: the access cannot be determined (clause 9.2.0). */
    CHECK_EQ_U(run_hex("00 B0 00 00 02"), 0x6982);
    CHECK_EQ_U(exchange("00 A4 00 04 02 6FE8"), 0x9000);
    CHECK(fcp_object(0x8Bu, &v, &len) && len == 6u && v[2] == 0x01u && v[3] == 0x01u && v[4] == 0x00u && v[5] == 0x02u);
    CHECK_EQ_U(run_hex("00 B0 00 00 02"), 0x9000); /* record 1 in SE01: READ always */
    /* The plain form of the reference image: three octets. */
    fresh();
    CHECK_EQ_U(select_aid(USIM), 0x9000);
    CHECK_EQ_U(exchange("00 A4 00 04 02 6F07"), 0x9000);
    CHECK(fcp_object(0x8Bu, &v, &len) && len == 3u);
    CHECK(!ps_of(0x11u).listed);
}

/*
 * ---- the attempts of TS 102 221 v18.4 clauses 11.1.9.1.1 and 11.1.13.1.1 (the pass-6 row, D7) ----
 * "reset to its initial value 3" and "10": the TCA v3.4.1 defaults (51 and 170, clauses 8.5.1 and 8.5.2) are those
 * values; a profile's own (SGP.23 v1.14 Annex E, pages 860 and 862: 9, 8 and 2) is the one the card resets to.
 */
static void test_attempts(void)
{
    urdos_pin_info pin;

    fresh_universal();
    CHECK_EQ_U(run_hex("00 20 00 01 08 " WRONG), 0x63C2);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x01), 0x63C3);
    CHECK_EQ_U(run_hex("00 2C 00 01 10 " WRONG PIN1), 0x63C9);
    CHECK_EQ_U(run_hex("00 2C 00 01 10 " PUK1 PIN1), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0x2C, 0x00, 0x01), 0x63CA);
    /* A PIN of two attempts, as SGP.23 v1.14's profile has PIN2: two, then blocked, and two again after the right one. */
    test_work_begins();
    memset(&pin, 0, sizeof(pin));
    pin.kind = URDOS_SECRET_PIN;
    pin.key_ref = 0x02u;
    pin.context = tree.mf;
    pin.flags = URDOS_PIN_ENABLED;
    pin.tries_max = 2u;
    pin.tries_left = 2u;
    CHECK_EQ_U(hex_bytes("37373737FFFFFFFF", pin.value, sizeof(pin.value)), 8u);
    CHECK_EQ_U(urdos_fs_pin_create(&ref_fs, &pin), URDOS_FS_OK);
    test_work_ends();
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x02), 0x63C2);
    CHECK_EQ_U(run_hex("00 20 00 02 08 " WRONG), 0x63C1);
    CHECK_EQ_U(run_hex("00 20 00 02 08 37373737FFFFFFFF"), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x02), 0x63C2);
}

/*
 * ---- DISABLE PIN with replacement and ENABLE PIN under a power cut at every flash operation ----
 * After the cut the card is as before (PIN 1 enabled, '00', an attempt counted or not) or as after (PIN 1 disabled,
 * '08'), never between: the state and the usage qualifier are one record of the PIN, written in the command's
 * transaction.
 */
static unsigned usim_state(bool *enabled, int *usage)
{
    unsigned sw;

    urdos_card_reset(&card);
    sw = select_aid(USIM);
    *enabled = ps_of(0x01u).enabled;
    *usage = ps_of(0x11u).usage;
    return sw;
}

static void test_power_cut(test_backing backing)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const char *const commands[] = { "00 26 91 01 08 " PIN1, "00 28 00 01 08 " PIN1 };
    unsigned which;
    unsigned long before_count = 0u;
    unsigned long after_count = 0u;

    fresh_on(backing, TEST_IMAGE_UNIVERSAL);
    for (which = 0u; which < 2u; which++) {
        unsigned long total;
        unsigned long cut;
        unsigned style;
        bool enabled;
        int usage;

        if (which == 1u) {
            CHECK_EQ_U(run_hex(commands[0]), 0x9000);
        }
        memcpy(image, card_flash.bytes, card_flash.api.size);
        CHECK(power_cycle());
        card_flash.ops = 0;
        CHECK_EQ_U(run_hex(commands[which]), 0x9000);
        total = card_flash.ops;
        CHECK(total > 0u);
        for (cut = 1u; cut <= total; cut++) {
            for (style = 0u; style < 3u; style++) {
                unsigned answer;
                bool after;

                memcpy(card_flash.bytes, image, card_flash.api.size);
                if (!power_cycle()) {
                    CHECK(false);
                    return;
                }
                card_flash.ops = 0;
                card_flash.cut_at = cut;
                card_flash.style = (cut_style)style;
                card_flash.rng = (uint32_t)(cut * 40503u + style) | 1u;
                answer = run_hex(commands[which]);
                if (!power_cycle() || usim_state(&enabled, &usage) != 0x9000u) {
                    CHECK(false);
                    printf("  no start after a cut at operation %lu of %s\n", cut, commands[which]);
                    return;
                }
                after = (which == 0u) ? (!enabled && usage == 0x08) : (enabled && usage == 0x00);
                if (!(after || (which == 0u ? (enabled && usage == 0x00) : (!enabled && usage == 0x08))) || (answer == 0x9000u && !after)) {
                    CHECK(false);
                    printf("  %s cut at operation %lu, style %u: answered %04X, PIN 1 %s, usage qualifier %d\n", commands[which], cut,
                           style, answer, enabled ? "enabled" : "disabled", usage);
                }
                before_count += !after;
                after_count += after;
                CHECK(!card_flash.violation);
            }
        }
    }
    CHECK(before_count > 0u && after_count > 0u);
    printf("se, %s: DISABLE PIN with the universal PIN as replacement and ENABLE PIN cut at every flash operation in 3 styles: %lu times "
           "the state before, %lu the one after, never between\n",
           test_backing_name(backing), before_count, after_count);
}

void test_se(void)
{
    unsigned b;

    test_table_7_10();
    test_table_9_3();
    test_table_9_1();
    test_replacement_rule();
    test_annexes();
    test_lengths();
    test_conf_6_7_2_3();
    test_conf_6_7_4_3();
    test_conf_6_7_5_4();
    test_conf_6_7_6_3();
    test_conf_31122();
    test_universal_commands();
    test_table_9_0c();
    test_attempts();
    for (b = 0u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        test_power_cut(test_stored_backing(b));
    }
    fresh();
}
