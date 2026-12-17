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
 * UrdOS tests: the specification tables, transcribed here a second time from
 * TS 102 221 v18.4 and compared row by row with the tables the code uses.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "check.h"
#include "urdos/cla.h"
#include "urdos/ins.h"
#include "urdos/sw.h"
#include "support.h"

/* ---- Tables 10.7 to 10.15, clause 10.2.1: 48 rows ---- */
typedef struct {
    uint16_t value;
    uint16_t mask;
} sw_row;

static const sw_row SPEC_SW[] = {
    /* 10.7 */ { 0x9000, 0xFFFF }, { 0x9100, 0xFF00 }, { 0x9200, 0xFF00 },
    /* 10.8 */ { 0x9300, 0xFFFF },
    /* 10.9 */ { 0x6200, 0xFFFF }, { 0x6281, 0xFFFF }, { 0x6282, 0xFFFF }, { 0x6283, 0xFFFF },
               { 0x6285, 0xFFFF }, { 0x62F1, 0xFFFF }, { 0x62F2, 0xFFFF }, { 0x62F3, 0xFFFF },
               { 0x63F1, 0xFFFF }, { 0x63F2, 0xFFFF }, { 0x63C0, 0xFFF0 },
    /* 10.10 */ { 0x6400, 0xFFFF }, { 0x6500, 0xFFFF }, { 0x6581, 0xFFFF },
    /* 10.11 */ { 0x6700, 0xFFFF }, { 0x6700, 0xFF00 }, { 0x6B00, 0xFFFF }, { 0x6D00, 0xFFFF },
                { 0x6E00, 0xFFFF }, { 0x6F00, 0xFFFF }, { 0x6F00, 0xFF00 },
    /* 10.12 */ { 0x6800, 0xFFFF }, { 0x6881, 0xFFFF }, { 0x6882, 0xFFFF },
    /* 10.13 */ { 0x6900, 0xFFFF }, { 0x6981, 0xFFFF }, { 0x6982, 0xFFFF }, { 0x6983, 0xFFFF },
                { 0x6984, 0xFFFF }, { 0x6985, 0xFFFF }, { 0x6986, 0xFFFF }, { 0x6989, 0xFFFF },
    /* 10.14 */ { 0x6A80, 0xFFFF }, { 0x6A81, 0xFFFF }, { 0x6A82, 0xFFFF }, { 0x6A83, 0xFFFF },
                { 0x6A84, 0xFFFF }, { 0x6A86, 0xFFFF }, { 0x6A87, 0xFFFF }, { 0x6A88, 0xFFFF },
    /* 10.15 */ { 0x9850, 0xFFFF }, { 0x9862, 0xFFFF }, { 0x9863, 0xFFFF }, { 0x9864, 0xFFFF },
};

static const sw_row CODE_SW[] = {
#define ROW(name, value, mask, table) { (uint16_t)(value), (uint16_t)(mask) },
    URDOS_SW_TABLE(ROW)
#undef ROW
};

static void test_status_words(void)
{
    size_t spec_rows = sizeof(SPEC_SW) / sizeof(SPEC_SW[0]);
    size_t code_rows = sizeof(CODE_SW) / sizeof(CODE_SW[0]);
    size_t i;
    size_t j;

    CHECK_EQ_U(spec_rows, 48);
    CHECK_EQ_U(code_rows, spec_rows);
    for (i = 0; i < spec_rows; i++) {
        bool found = false;

        for (j = 0; j < code_rows; j++) {
            if (CODE_SW[j].value == SPEC_SW[i].value && CODE_SW[j].mask == SPEC_SW[i].mask) {
                found = true;
            }
        }
        CHECK(found);
    }
    for (j = 0; j < code_rows; j++) {
        bool found = false;

        for (i = 0; i < spec_rows; i++) {
            if (CODE_SW[j].value == SPEC_SW[i].value && CODE_SW[j].mask == SPEC_SW[i].mask) {
                found = true;
            }
        }
        CHECK(found);
    }
}

/* ---- Table 10.5, clause 10.1.2: 32 commands, 33 instruction codes ---- */
const urdos_test_ins_row SPEC_INS[] = {
    { "SELECT FILE", 0xA4, 'I' },
    { "STATUS", 0xF2, 'P' },
    { "READ BINARY", 0xB0, 'I' },
    { "UPDATE BINARY", 0xD6, 'I' },
    { "READ RECORD", 0xB2, 'I' },
    { "UPDATE RECORD", 0xDC, 'I' },
    { "SEARCH RECORD", 0xA2, 'I' },
    { "INCREASE", 0x32, 'P' },
    { "RETRIEVE DATA", 0xCB, 'P' },
    { "SET DATA", 0xDB, 'P' },
    { "VERIFY PIN", 0x20, 'I' },
    { "CHANGE PIN", 0x24, 'I' },
    { "DISABLE PIN", 0x26, 'I' },
    { "ENABLE PIN", 0x28, 'I' },
    { "UNBLOCK PIN", 0x2C, 'I' },
    { "DEACTIVATE FILE", 0x04, 'I' },
    { "ACTIVATE FILE", 0x44, 'I' },
    { "AUTHENTICATE", 0x88, 'I' },
    { "AUTHENTICATE", 0x89, 'I' },
    { "GET CHALLENGE", 0x84, 'I' },
    { "TERMINAL CAPABILITY", 0xAA, 'P' },
    { "TERMINAL PROFILE", 0x10, '8' },
    { "ENVELOPE", 0xC2, '8' },
    { "FETCH", 0x12, '8' },
    { "TERMINAL RESPONSE", 0x14, '8' },
    { "MANAGE CHANNEL", 0x70, 'I' },
    { "MANAGE SECURE CHANNEL", 0x73, 'I' },
    { "TRANSACT DATA", 0x75, 'I' },
    { "SUSPEND UICC", 0x76, '8' },
    { "GET IDENTITY", 0x78, 'P' },
    { "EXCHANGE CAPABILITIES", 0x7A, '8' },
    { "MANAGE LSI", 0x7C, '8' },
    { "GET RESPONSE", 0xC0, 'I' },
};
const unsigned long SPEC_INS_ROWS = sizeof(SPEC_INS) / sizeof(SPEC_INS[0]);

/* ---- TS 102 222 v17.1 Table 1, clause 6.1: eight commands; DEACTIVATE and ACTIVATE FILE are Table 10.5's as well ---- */
const urdos_test_ins_row SPEC_INS_102222[] = {
    { "CREATE FILE", 0xE0, 'I' },
    { "DELETE FILE", 0xE4, 'I' },
    { "DEACTIVATE FILE", 0x04, 'I' },
    { "ACTIVATE FILE", 0x44, 'I' },
    { "TERMINATE DF", 0xE6, 'I' },
    { "TERMINATE EF", 0xE8, 'I' },
    { "TERMINATE CARD USAGE", 0xFE, 'I' },
    { "RESIZE FILE", 0xD4, 'P' },
};
const unsigned long SPEC_INS_102222_ROWS = sizeof(SPEC_INS_102222) / sizeof(SPEC_INS_102222[0]);

static char class_letter(uint8_t ins_class)
{
    switch ((urdos_ins_class)ins_class) {
    case URDOS_INS_CLASS_INTERINDUSTRY:
        return 'I';
    case URDOS_INS_CLASS_PROPRIETARY:
        return 'P';
    case URDOS_INS_CLASS_80:
        return '8';
    default:
        return '?';
    }
}

static void test_instruction_table(void)
{
    size_t i;
    size_t j;
    size_t commands = 0;

    CHECK_EQ_U(SPEC_INS_ROWS, 33);
    CHECK_EQ_U(SPEC_INS_102222_ROWS, 8);
    /*
     * The card's table: Table 10.5's 33 rows, the six of Table 1 that Table 10.5 does not have, STORE DATA of
     * GlobalPlatform Card Specification v2.4 Table 11-88 ('E2' in the proprietary classes) and INITIALIZE UPDATE of
     * Amendment D v1.1.2 Table 7-2 ('50', CLA '80' to '83').
     */
    CHECK_EQ_U(URDOS_CMD_COUNT, SPEC_INS_ROWS + 6u + 2u);
    CHECK_EQ_U(urdos_ins_rows[URDOS_CMD_STORE_DATA].ins, 0xE2u);
    CHECK_EQ_U(urdos_ins_rows[URDOS_CMD_STORE_DATA].ins_class, URDOS_INS_CLASS_PROPRIETARY);
    CHECK_EQ_U(urdos_ins_rows[URDOS_CMD_INITIALIZE_UPDATE].ins, 0x50u);
    CHECK_EQ_U(urdos_ins_rows[URDOS_CMD_INITIALIZE_UPDATE].ins_class, URDOS_INS_CLASS_PROPRIETARY);
    for (i = 0; i < SPEC_INS_102222_ROWS; i++) {
        bool in_card = false;

        for (j = 0; j < (size_t)URDOS_CMD_COUNT; j++) {
            in_card = in_card || (urdos_ins_rows[j].ins == SPEC_INS_102222[i].ins && class_letter(urdos_ins_rows[j].ins_class) == SPEC_INS_102222[i].klass);
        }
        CHECK(in_card);
    }
    for (i = 0; i < SPEC_INS_ROWS; i++) {
        bool found = false;
        bool first_of_its_name = true;

        for (j = 0; j < (size_t)URDOS_CMD_COUNT; j++) {
            if (urdos_ins_rows[j].ins == SPEC_INS[i].ins && class_letter(urdos_ins_rows[j].ins_class) == SPEC_INS[i].klass) {
                found = true;
            }
        }
        CHECK(found);
        for (j = 0; j < i; j++) {
            if (strcmp(SPEC_INS[j].command, SPEC_INS[i].command) == 0) {
                first_of_its_name = false;
            }
        }
        if (first_of_its_name) {
            commands++;
        }
    }
    CHECK_EQ_U(commands, 32);
    /* No instruction code twice in the code's table. */
    for (i = 0; i < (size_t)URDOS_CMD_COUNT; i++) {
        for (j = i + 1; j < (size_t)URDOS_CMD_COUNT; j++) {
            CHECK(urdos_ins_rows[i].ins != urdos_ins_rows[j].ins);
        }
    }
}

/* ---- Tables 10.3, 10.4, 10.4a, 10.4b, clause 10.1.1 ---- */
typedef struct {
    const char *bits; /* b8 .. b1: '0', '1' or '-' */
    urdos_cla_group group;
    bool extended;
} cla_row;

static const cla_row SPEC_CLA[] = {
    { "0000----", URDOS_CLA_GROUP_INTERINDUSTRY, false }, /* Table 10.3: '0X' */
    { "1010----", URDOS_CLA_GROUP_AX, false },            /* Table 10.3: 'AX' */
    { "1000----", URDOS_CLA_GROUP_PROPRIETARY, false },   /* Table 10.3: '8X' */
    { "01-0----", URDOS_CLA_GROUP_INTERINDUSTRY, true },  /* Table 10.4a: '01x0 xxxx' */
    { "11-0----", URDOS_CLA_GROUP_PROPRIETARY, true },    /* Table 10.4a: '11x0 xxxx' */
};

static bool bits_match(const char *bits, unsigned value)
{
    int i;

    for (i = 0; i < 8; i++) {
        unsigned bit = (value >> (7 - i)) & 1u;

        if (bits[i] == '0' && bit != 0u) {
            return false;
        }
        if (bits[i] == '1' && bit != 1u) {
            return false;
        }
    }
    return true;
}

static void test_class_byte(void)
{
    unsigned value;
    unsigned valid = 0;

    for (value = 0; value < 256u; value++) {
        urdos_cla got = urdos_cla_decode((uint8_t)value);
        const cla_row *row = NULL;
        size_t i;

        for (i = 0; i < sizeof(SPEC_CLA) / sizeof(SPEC_CLA[0]); i++) {
            if (bits_match(SPEC_CLA[i].bits, value)) {
                CHECK(row == NULL); /* the rows do not overlap */
                row = &SPEC_CLA[i];
            }
        }
        if (row == NULL) {
            CHECK_EQ_U(got.group, URDOS_CLA_GROUP_NONE);
            continue;
        }
        valid++;
        CHECK_EQ_U(got.group, row->group);
        if (row->extended) {
            /* Table 10.4a: b4 to b1 plus four; Table 10.4b: b6. */
            CHECK_EQ_U(got.channel, 4u + (value & 0x0Fu));
            CHECK_EQ_U(got.secure_messaging, (value & 0x20u) != 0u);
        } else {
            /* Table 10.3: b2 b1; Table 10.4: b4 b3. */
            CHECK_EQ_U(got.channel, value & 0x03u);
            CHECK_EQ_U(got.secure_messaging, (value & 0x0Cu) != 0u);
        }
    }
    /* 3 x 16 values of Table 10.3 and 2 x 32 of Table 10.4a. */
    CHECK_EQ_U(valid, 112);
}

/* ---- Table 10.16: the header's reading by columns against a second reading by rows ---- */
static const struct {
    const char *word;
    const char *commands;
} SPEC_10_16_ROWS[] = {
#include "table_10_16_rows.inc"
};

static bool listed(const char *list, const char *name)
{
    size_t len = strlen(name);
    const char *at = list;

    while ((at = strstr(at, name)) != NULL) {
        if ((at == list || at[-1] == ' ') && (at[len] == ' ' || at[len] == '\0')) {
            return true;
        }
        at += len;
    }
    return false;
}

static void test_status_words_by_command(void)
{
    static const char *const COMMANDS[] = {
        "SELECT", "STATUS", "UPDATE_BINARY", "UPDATE_RECORD", "READ_BINARY", "READ_RECORD", "SEARCH_RECORD", "INCREASE",
        "VERIFY_PIN", "CHANGE_PIN", "DISABLE_PIN", "ENABLE_PIN", "UNBLOCK_PIN", "DEACTIVATE_FILE", "ACTIVATE_FILE",
        "AUTHENTICATE", "GET_CHALLENGE", "TERMINAL_PROFILE", "ENVELOPE", "FETCH", "TERMINAL_RESPONSE", "MANAGE_CHANNEL",
        "RETRIEVE_DATA", "SET_DATA", "TERMINAL_CAPABILITY", "MANAGE_SECURE_CHANNEL", "TRANSACT_DATA", "SUSPEND_UICC",
        "GET_IDENTITY", "MANAGE_LSI",
    };
    size_t rows = sizeof(SPEC_10_16_ROWS) / sizeof(SPEC_10_16_ROWS[0]);
    size_t commands = sizeof(COMMANDS) / sizeof(COMMANDS[0]);
    size_t r;
    size_t c;
    unsigned marks = 0;

    CHECK_EQ_U(rows, 45);
    CHECK_EQ_U(commands, 30);
    for (r = 0; r < rows; r++) {
        unsigned sw = 0;
        size_t i;

        /* A row label with X stands for a family; any member will do to ask the other reading. */
        for (i = 0; i < 4u; i++) {
            char ch = SPEC_10_16_ROWS[r].word[i];

            sw = (sw << 4) | (unsigned)((ch == 'X') ? 0x5 : (ch <= '9') ? ch - '0' : ch - 'A' + 10);
        }
        for (c = 0; c < commands; c++) {
            bool by_row = listed(SPEC_10_16_ROWS[r].commands, COMMANDS[c]);
            bool by_column = table_10_16_allows(COMMANDS[c], sw);

            if (by_row) {
                marks++;
            }
            if (by_row != by_column) {
                CHECK_EQ_U(by_column, by_row);
                printf("  at %s, %s\n", SPEC_10_16_ROWS[r].word, COMMANDS[c]);
            }
        }
    }
    urdos_test_checks += (int)(rows * commands);
    CHECK_EQ_U(marks, 620);
    /* What the table does not have: no command may return these as its own status. */
    for (c = 0; c < commands; c++) {
        CHECK(!table_10_16_allows(COMMANDS[c], 0x6D00));
        CHECK(!table_10_16_allows(COMMANDS[c], 0x6A85));
        CHECK(!table_10_16_allows(COMMANDS[c], 0x6300));
    }
    /* Every row of the table is a row of Tables 10.7 to 10.15, word or family. */
    for (r = 0; r < rows; r++) {
        unsigned value = 0;
        unsigned mask = 0;
        size_t i;
        bool known = false;

        for (i = 0; i < 4u; i++) {
            char ch = SPEC_10_16_ROWS[r].word[i];

            value = (value << 4) | (unsigned)((ch == 'X') ? 0 : (ch <= '9') ? ch - '0' : ch - 'A' + 10);
            mask = (mask << 4) | ((ch == 'X') ? 0u : 0xFu);
        }
        for (i = 0; i < sizeof(SPEC_SW) / sizeof(SPEC_SW[0]); i++) {
            if (SPEC_SW[i].value == value && SPEC_SW[i].mask == mask) {
                known = true;
            }
        }
        CHECK(known);
    }
}

void test_tables(void)
{
    test_status_words();
    test_instruction_table();
    test_class_byte();
    test_status_words_by_command();
}
