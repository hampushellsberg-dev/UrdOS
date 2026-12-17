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
 * UrdOS tests: the card's toolkit tables (core/include/urdos/cat.h) against the library's, row by
 * row. tests/cat_rows.inc is what tools/cat_tables.py reads from the pages of TS 102 223 v18.3,
 * TS 31.111 v19.4 and TS 101 220 v19 (the gate reads them again).
 */
#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "cat_rows.inc"
#include "urdos/bip.h"
#include "urdos/cat.h"
#include "urdos/toolkit.h"

/* The ten types of command SGP.32 v1.3 Annex A.2 Table 30 has the IPAe use, read again here. */
static const unsigned TABLE_30_COMMANDS[] = { 0x01, 0x05, 0x13, 0x26, 0x27, 0x40, 0x41, 0x42, 0x43, 0x44 };
/*
 * What the card's own code issues besides (core/src/bip.c: SERVICE SEARCH, GET SERVICE INFORMATION,
 * DECLARE SERVICE; core/src/ecat.c: COMMAND CONTAINER, ENCAPSULATED SESSION CONTROL), and the events
 * its applications ask besides Table 30's (BIP: Local Connection; eCAT: the two Profile Containers).
 */
static const unsigned OWN_COMMANDS[] = { 0x45, 0x46, 0x47, 0x72, 0x73 };
/* '12' Network Rejection, the IPAe's network status event. */
static const unsigned OWN_EVENTS[] = { 0x0D, 0x19, 0x1B, 0x12 };
/*
 * The system proactive commands of TS 102 241 v18.1 clause 6.7.1 an applet may not send (clause 6.4, page 23: POLL
 * INTERVAL, POLLING OFF, SET UP MENU, LSI COMMAND; SET UP EVENT LIST is of Table 30 as well), and the two Immediate
 * and Error Actions of core/include/urdos/rfm.h beside REFRESH (DISPLAY TEXT, PLAY TONE), read again here.
 */
static const unsigned SYSTEM_COMMANDS[] = { 0x03, 0x04, 0x25, 0x79 };
static const unsigned RFM_ACTIONS[] = { 0x20, 0x21 };
/* Its three events: Location status, Data available, Channel status. */
static const unsigned TABLE_30_EVENTS[] = { 0x03, 0x09, 0x0A };

/* Whether bip.h issues a bearer of clause 8.52. */
static bool bip_bearer_issued(unsigned value)
{
#define ROW(v, name, kind, use, byte, bit, low, high) \
    if ((v) == value) {                               \
        return (use) == URDOS_BIP_ISSUED;             \
    }
    URDOS_BIP_BEARER_TABLE(ROW)
#undef ROW
    return false;
}

static bool in_list(const unsigned *list, size_t count, unsigned value)
{
    size_t i;

    for (i = 0; i < count; i++) {
        if (list[i] == value) {
            return true;
        }
    }
    return false;
}

/* The words of a text in capitals: letters and digits, everything else a separator. */
static size_t words_of(const char *text, char words[][48], size_t cap)
{
    size_t count = 0;
    size_t len = 0;

    for (;; text++) {
        if (*text != '\0' && isalnum((unsigned char)*text)) {
            if (len < 47) {
                words[count][len++] = (char)toupper((unsigned char)*text);
            }
            continue;
        }
        if (len > 0 && count < cap) {
            words[count][len] = '\0';
            count++;
        }
        len = 0;
        if (*text == '\0' || count == cap) {
            return count;
        }
    }
}

static bool is_hex_word(const char *word)
{
    size_t i;

    for (i = 0; word[i] != '\0'; i++) {
        if (!isxdigit((unsigned char)word[i])) {
            return false;
        }
    }
    return i > 0 && i <= 2;
}

/*
 * The card's name of a row is its words in the library's order: every word of the token appears
 * in the name of the page, one after the other. A last word of one or two hex digits only numbers
 * rows of the same name ("VOID_74", "RESERVED_3GPP_3E"); NONE stands for a row without a name.
 */
static bool same_name(const char *token, const char *name)
{
    static char mine[16][48];
    static char theirs[48][48];
    size_t m = words_of(token, mine, 16);
    size_t t = words_of(name, theirs, 48);
    size_t i;
    size_t j = 0;

    if (strcmp(token, "NONE") == 0) {
        return name[0] == '\0';
    }
    if (m > 1 && is_hex_word(mine[m - 1]) && strspn(mine[m - 1], "0123456789ABCDEF") == strlen(mine[m - 1])) {
        m--;
    }
    for (i = 0; i < m; i++) {
        while (j < t && strcmp(mine[i], theirs[j]) != 0) {
            j++;
        }
        if (j == t) {
            return false;
        }
        j++;
    }
    return m > 0 || t == 0;
}

/* Two hex digits of a library row into *value. */
static void sscanf_hex(const char *text, unsigned *value)
{
    unsigned v = 0;
    size_t i;

    for (i = 0; i < 2 && text[i] != '\0'; i++) {
        char c = text[i];

        v = (v << 4) | (unsigned)((c >= 'A') ? c - 'A' + 10 : c - '0');
    }
    *value = v;
}

/* ---- TS 102 223 v18.3 clause 9.4 ---- */
static const struct {
    unsigned first, last;
    const char *name, *used, *nai;
} COMMANDS[] = {
#define ROW(first, last, name, used, nai) { (first), (last), (name), (used), (nai) },
    CAT_COMMAND_ROWS(ROW)
#undef ROW
};
static const struct {
    unsigned first, last;
    const char *token;
    unsigned use;
} CARD_COMMANDS[] = {
#define ROW(first, last, name, use) { (first), (last), #name, (use) },
    URDOS_CAT_COMMAND_TABLE(ROW)
#undef ROW
};

static void test_commands(void)
{
    size_t i;
    unsigned issued = 0;
    unsigned later = 0;

    CHECK_EQ_U(sizeof(COMMANDS) / sizeof(COMMANDS[0]), 53);
    CHECK_EQ_U(sizeof(CARD_COMMANDS) / sizeof(CARD_COMMANDS[0]), 53);
    CHECK_EQ_U(urdos_cat_command_row_count, 53);
    for (i = 0; i < 53 && i < urdos_cat_command_row_count; i++) {
        unsigned want;

        CHECK_EQ_U(CARD_COMMANDS[i].first, COMMANDS[i].first);
        CHECK_EQ_U(CARD_COMMANDS[i].last, COMMANDS[i].last);
        CHECK_EQ_U(urdos_cat_command_rows[i].first, COMMANDS[i].first);
        CHECK_EQ_U(urdos_cat_command_rows[i].use, CARD_COMMANDS[i].use);
        if (!same_name(CARD_COMMANDS[i].token, COMMANDS[i].name)) {
            URDOS_TEST_FAIL("FAILED type of command %02X: the card calls it %s, clause 9.4 \"%s\"\n", COMMANDS[i].first,
                            CARD_COMMANDS[i].token, COMMANDS[i].name);
        }
        if (strcmp(COMMANDS[i].used, "not available") == 0) {
            want = URDOS_CAT_RESERVED;
        } else if (strcmp(COMMANDS[i].name, "Void") == 0) {
            want = URDOS_CAT_VOID;
        } else if (COMMANDS[i].first == 0x00 || strcmp(COMMANDS[i].used, "not applicable") == 0) {
            want = URDOS_CAT_NO_COMMAND;
        } else if (COMMANDS[i].first != COMMANDS[i].last) {
            want = URDOS_CAT_PROPRIETARY;
        } else if (in_list(TABLE_30_COMMANDS, 10, COMMANDS[i].first) || in_list(OWN_COMMANDS, 5, COMMANDS[i].first)) {
            want = URDOS_CAT_ISSUED;
        } else if (in_list(SYSTEM_COMMANDS, 4, COMMANDS[i].first)) {
            want = URDOS_CAT_SYSTEM;
        } else if (in_list(RFM_ACTIONS, 2, COMMANDS[i].first)) {
            want = URDOS_CAT_RFM_ACTION;
        } else {
            want = URDOS_CAT_AS_BUILT;
        }
        CHECK_EQ_U(CARD_COMMANDS[i].use, want);
        issued += CARD_COMMANDS[i].use == URDOS_CAT_ISSUED;
        later += CARD_COMMANDS[i].use == URDOS_CAT_AS_BUILT || CARD_COMMANDS[i].use == URDOS_CAT_RFM_ACTION;
    }
    CHECK_EQ_U(issued, 15);
    printf("toolkit, TS 102 223 v18.3 clause 9.4: 53 of 53 rows; %u types of command issued by the card's own code (SGP.32 v1.3 "
           "Table 30, the BIP agent's three service commands, eCAT's two), 4 system commands of the CAT runtime refused to applets, %u sent as an applet built them (TS 102 241 v18.1 "
           "clause 6.4; two also RFM actions), 8 that are no command (void, reserved, proprietary)\n",
           issued, later);
}

/* ---- clause 8.12.0 ---- */
static const struct {
    unsigned value;
    const char *text;
} RESULTS[] = {
#define ROW(value, text) { (value), (text) },
    CAT_RESULT_ROWS(ROW)
#undef ROW
};
static const struct {
    unsigned value;
    const char *token;
    unsigned klass;
} CARD_RESULTS[] = {
#define ROW(value, name, klass) { (value), #name, (klass) },
    URDOS_CAT_RESULT_TABLE(ROW)
#undef ROW
};

static void test_results(void)
{
    size_t i;
    unsigned v;
    unsigned known = 0;

    CHECK_EQ_U(sizeof(RESULTS) / sizeof(RESULTS[0]), 43);
    CHECK_EQ_U(sizeof(CARD_RESULTS) / sizeof(CARD_RESULTS[0]), 43);
    CHECK_EQ_U(urdos_cat_result_row_count, 43);
    for (i = 0; i < 43 && i < urdos_cat_result_row_count; i++) {
        unsigned want;

        CHECK_EQ_U(CARD_RESULTS[i].value, RESULTS[i].value);
        CHECK_EQ_U(urdos_cat_result_rows[i].value, RESULTS[i].value);
        CHECK_EQ_U(urdos_cat_result_rows[i].klass, CARD_RESULTS[i].klass);
        if (!same_name(CARD_RESULTS[i].token, RESULTS[i].text)) {
            URDOS_TEST_FAIL("FAILED general result %02X: the card calls it %s, clause 8.12.0 \"%s\"\n", RESULTS[i].value,
                            CARD_RESULTS[i].token, RESULTS[i].text);
        }
        if (strstr(RESULTS[i].text, "for future usage") != NULL) {
            want = URDOS_CAT_RESULT_FUTURE;
        } else {
            static const unsigned by_digit[] = { URDOS_CAT_RESULT_PERFORMED, URDOS_CAT_RESULT_USER, URDOS_CAT_RESULT_TEMPORARY,
                                                 URDOS_CAT_RESULT_PERMANENT };

            want = by_digit[RESULTS[i].value >> 4];
        }
        CHECK_EQ_U(CARD_RESULTS[i].klass, want);
    }
    /* Every other value is one the card does not understand (clause 6.10.1). */
    for (v = 0; v < 256; v++) {
        bool listed = false;

        for (i = 0; i < 43; i++) {
            listed = listed || RESULTS[i].value == v;
        }
        CHECK_EQ_U(urdos_cat_result_class_of((uint8_t)v) != 0, listed);
        known += listed;
    }
    CHECK_EQ_U(known, 43);
    printf("toolkit, TS 102 223 v18.3 clause 8.12.0: 43 of 43 general results, each in its class; the 213 other values not understood\n");
}

/* ---- clause 8.25 ---- */
static const struct {
    unsigned value;
    const char *name;
} EVENTS[] = {
#define ROW(value, name) { (value), (name) },
    CAT_EVENT_ROWS(ROW)
#undef ROW
};
static const struct {
    unsigned value;
    const char *token;
    unsigned use;
} CARD_EVENTS[] = {
#define ROW(value, name, use) { (value), #name, (use) },
    URDOS_CAT_EVENT_TABLE(ROW)
#undef ROW
};

static void test_events(void)
{
    size_t i;
    unsigned asked = 0;
    unsigned later = 0;

    CHECK_EQ_U(sizeof(EVENTS) / sizeof(EVENTS[0]), 35);
    CHECK_EQ_U(sizeof(CARD_EVENTS) / sizeof(CARD_EVENTS[0]), 35);
    CHECK_EQ_U(urdos_cat_event_row_count, 35);
    for (i = 0; i < 35 && i < urdos_cat_event_row_count; i++) {
        unsigned want;

        CHECK_EQ_U(CARD_EVENTS[i].value, EVENTS[i].value);
        CHECK_EQ_U(urdos_cat_event_rows[i].value, EVENTS[i].value);
        CHECK_EQ_U(urdos_cat_event_rows[i].use, CARD_EVENTS[i].use);
        if (!same_name(CARD_EVENTS[i].token, EVENTS[i].name)) {
            URDOS_TEST_FAIL("FAILED event %02X: the card calls it %s, clause 8.25 \"%s\"\n", EVENTS[i].value, CARD_EVENTS[i].token,
                            EVENTS[i].name);
        }
        if (strcmp(EVENTS[i].name, "Void") == 0) {
            want = URDOS_CAT_EVENT_VOID;
        } else if (strstr(EVENTS[i].name, "for future usage") != NULL) {
            want = URDOS_CAT_EVENT_RESERVED;
        } else if (in_list(TABLE_30_EVENTS, 3, EVENTS[i].value)) {
            want = (CARD_EVENTS[i].use == URDOS_CAT_EVENT_ASKED) ? URDOS_CAT_EVENT_ASKED : URDOS_CAT_EVENT_TABLE_30_LATER;
        } else if (in_list(OWN_EVENTS, 4, EVENTS[i].value)) {
            want = URDOS_CAT_EVENT_ASKED;
        } else {
            want = URDOS_CAT_EVENT_NOT_ASKED;
        }
        CHECK_EQ_U(CARD_EVENTS[i].use, want);
        asked += CARD_EVENTS[i].use == URDOS_CAT_EVENT_ASKED;
        later += CARD_EVENTS[i].use == URDOS_CAT_EVENT_TABLE_30_LATER;
    }
    CHECK_EQ_U(asked + later, 7);
    printf("toolkit, TS 102 223 v18.3 clause 8.25: 35 of 35 events; %u asked for (by the echo, a test application of the host port, "
           "then by the IPAe, the BIP agent, eCAT and the IPAe's Network Rejection), %u of SGP.32 v1.3 Table 30 still to build, "
           "24 never asked for, 4 void or reserved\n",
           asked, later);
}

/* ---- clause 8.7 ---- */
static const struct {
    unsigned first, last;
    const char *name;
} DEVICES[] = {
#define ROW(first, last, name) { (first), (last), (name) },
    CAT_DEVICE_ROWS(ROW)
#undef ROW
};
static const struct {
    unsigned first, last;
    const char *token;
} CARD_DEVICES[] = {
#define ROW(first, last, name) { (first), (last), #name },
    URDOS_CAT_DEVICE_TABLE(ROW)
#undef ROW
};

static void test_devices(void)
{
    size_t i;
    unsigned v;
    unsigned values = 0;

    CHECK_EQ_U(sizeof(DEVICES) / sizeof(DEVICES[0]), 9);
    CHECK_EQ_U(sizeof(CARD_DEVICES) / sizeof(CARD_DEVICES[0]), 9);
    CHECK_EQ_U(urdos_cat_device_row_count, 9);
    for (i = 0; i < 9 && i < urdos_cat_device_row_count; i++) {
        CHECK_EQ_U(CARD_DEVICES[i].first, DEVICES[i].first);
        CHECK_EQ_U(CARD_DEVICES[i].last, DEVICES[i].last);
        CHECK_EQ_U(urdos_cat_device_rows[i].first, DEVICES[i].first);
        CHECK_EQ_U(urdos_cat_device_rows[i].last, DEVICES[i].last);
        if (!same_name(CARD_DEVICES[i].token, DEVICES[i].name)) {
            URDOS_TEST_FAIL("FAILED device %02X: the card calls it %s, clause 8.7 \"%s\"\n", DEVICES[i].first, CARD_DEVICES[i].token,
                            DEVICES[i].name);
        }
    }
    for (v = 0; v < 256; v++) {
        bool listed = false;

        for (i = 0; i < 9; i++) {
            listed = listed || (v >= DEVICES[i].first && v <= DEVICES[i].last);
        }
        CHECK_EQ_U(urdos_cat_is_device((uint8_t)v), listed);
        values += listed;
    }
    CHECK_EQ_U(values, 1 + 1 + 1 + 8 + 7 + 15 + 1 + 1 + 1);
    CHECK_EQ_U(URDOS_CAT_DEVICE_UICC, 0x81);
    CHECK_EQ_U(URDOS_CAT_DEVICE_TERMINAL, 0x82);
    CHECK_EQ_U(URDOS_CAT_DEVICE_NETWORK, 0x83);
    printf("toolkit, TS 102 223 v18.3 clause 8.7: 9 of 9 entries (%u values); every other value reserved\n", values);
}

/* ---- clause 6.8.0 of both documents, with Table 7.23 ---- */
static const struct {
    const char *document, *clause, *title;
    unsigned tag;
} RESPONSE_OBJECTS[] = {
#define ROW(document, clause, title, tag) { (document), (clause), (title), (tag) },
    CAT_RESPONSE_OBJECT_ROWS(ROW)
#undef ROW
};
static const struct {
    unsigned first, last;
    int cr_only;
    const char *names, *reassign;
} TAGS[] = {
#define ROW(first, last, cr_only, names, reassign) { (first), (last), (cr_only), (names), (reassign) },
    CAT_TAG_ROWS(ROW)
#undef ROW
};
#define TAG_ROWS (sizeof(TAGS) / sizeof(TAGS[0]))

/*
 * A151: URDOS_CAT_DEFINED_LENGTH_TABLE (urdos/cat.h) transcribed a second time from TS 102 223
 * v18.3 (the clause of each object, "Length (n)" or "Length = '0n'"), compared row by row;
 * urdos_cat_object_defined reads each one octet longer than defined at its defined length (clause
 * 6.10.8), one shorter at its own, and a tag outside the table at its own whatever its length.
 */
static void test_defined_lengths(void)
{
    static const struct {
        unsigned tag;
        unsigned length;
    } rows[] = { { 0x14u, 8u }, { 0x1Bu, 1u }, { 0x24u, 1u }, { 0x25u, 3u }, { 0x26u, 7u },
                 { 0x37u, 1u }, { 0x38u, 2u }, { 0x39u, 2u }, { 0x3Cu, 3u } };
    static const struct {
        unsigned tag;
        unsigned length;
    } card_rows[] = {
#define ROW(t, length, name) { (t), (length) },
        URDOS_CAT_DEFINED_LENGTH_TABLE(ROW)
#undef ROW
    };
    size_t i;
    unsigned tag;
    unsigned defined = 0u;

    CHECK_EQ_U(sizeof(card_rows) / sizeof(card_rows[0]), sizeof(rows) / sizeof(rows[0]));
    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]) && i < sizeof(card_rows) / sizeof(card_rows[0]); i++) {
        CHECK_EQ_U(card_rows[i].tag, rows[i].tag);
        CHECK_EQ_U(card_rows[i].length, rows[i].length);
    }
    for (tag = 0u; tag < 0x100u; tag++) {
        unsigned want = 0u;

        for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
            want = (rows[i].tag == tag) ? rows[i].length : want;
        }
        CHECK_EQ_U(urdos_cat_defined_length((uint8_t)tag), want);
        defined += (want != 0u) ? 1u : 0u;
    }
    CHECK_EQ_U(defined, 9u);
    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        uint8_t objects[16];
        const uint8_t *v = NULL;
        uint16_t n = 0u;
        unsigned k;

        /* Behind a Device identities, with its comprehension required flag set: one octet longer, then one shorter. */
        objects[0] = 0x82u;
        objects[1] = 2u;
        objects[2] = 0x82u;
        objects[3] = 0x81u;
        objects[4] = (uint8_t)(rows[i].tag | 0x80u);
        objects[5] = (uint8_t)(rows[i].length + 1u);
        for (k = 0u; k <= rows[i].length; k++) {
            objects[6u + k] = (uint8_t)(0x10u + k);
        }
        CHECK(urdos_cat_object_defined(objects, (uint16_t)(7u + rows[i].length), (uint8_t)rows[i].tag, &v, &n));
        CHECK_EQ_U(n, rows[i].length);
        CHECK(v == &objects[6]);
        CHECK(urdos_cat_object(objects, (uint16_t)(7u + rows[i].length), (uint8_t)rows[i].tag, &v, &n));
        CHECK_EQ_U(n, rows[i].length + 1u);
        objects[5] = (uint8_t)(rows[i].length - 1u);
        CHECK(urdos_cat_object_defined(objects, (uint16_t)(5u + rows[i].length), (uint8_t)rows[i].tag, &v, &n));
        CHECK_EQ_U(n, rows[i].length - 1u);
    }
    {
        /* Not in the table: a Channel data of 9 octets stays 9; absent: false. */
        static const uint8_t data[] = { 0x36u, 9u, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
        const uint8_t *v = NULL;
        uint16_t n = 0u;

        CHECK(urdos_cat_object_defined(data, sizeof(data), 0x36u, &v, &n) && n == 9u);
        CHECK(!urdos_cat_object_defined(data, sizeof(data), 0x38u, &v, &n));
        CHECK(!urdos_cat_object_defined(NULL, 0u, 0x38u, &v, &n));
    }
    printf("toolkit, TS 102 223 v18.3 clause 6.10.8: 9 objects of a fixed length, each read at it when longer\n");
}

static void test_response_objects(void)
{
    size_t i;
    size_t j;
    unsigned tag;
    unsigned distinct = 0;
    unsigned without = 0;
    bool in_library[128];

    CHECK_EQ_U(sizeof(RESPONSE_OBJECTS) / sizeof(RESPONSE_OBJECTS[0]), 96);
    CHECK_EQ_U(TAG_ROWS, 116);
    memset(in_library, 0, sizeof(in_library));
    for (i = 0; i < sizeof(RESPONSE_OBJECTS) / sizeof(RESPONSE_OBJECTS[0]); i++) {
        if (RESPONSE_OBJECTS[i].tag == 0) {
            /* ESN and MEID: no tag in the library (clauses 8.69 and 8.81 of TS 102 223 v18.3). */
            CHECK(strcmp(RESPONSE_OBJECTS[i].title, "ESN") == 0 || strcmp(RESPONSE_OBJECTS[i].title, "MEID") == 0);
            without++;
            continue;
        }
        in_library[RESPONSE_OBJECTS[i].tag & 0x7F] = true;
    }
    CHECK_EQ_U(without, 2);
    /* The card's list is that set, in ascending order and without a repeat. */
    for (tag = 1; tag < 128; tag++) {
        CHECK_EQ_U(urdos_cat_is_response_object((uint16_t)tag), in_library[tag]);
        distinct += in_library[tag];
    }
    CHECK_EQ_U(urdos_cat_response_object_count, distinct);
    CHECK_EQ_U(distinct, 54);
    for (i = 1; i < urdos_cat_response_object_count; i++) {
        CHECK(urdos_cat_response_objects[i] > urdos_cat_response_objects[i - 1]);
    }
    /* Every one of them is a tag of Table 7.23 that names a data object. */
    for (i = 0; i < urdos_cat_response_object_count; i++) {
        bool found = false;

        for (j = 0; j < TAG_ROWS; j++) {
            found = found || (TAGS[j].first == urdos_cat_response_objects[i] && TAGS[j].last == urdos_cat_response_objects[i]
                              && strncmp(TAGS[j].names, "RFU", 3) != 0 && strcmp(TAGS[j].names, "Not used") != 0);
        }
        CHECK(found);
    }
    /* The objects every TERMINAL RESPONSE has: their tags as Table 7.23 gives them. */
    CHECK_EQ_U(URDOS_CAT_TAG_COMMAND_DETAILS, TAGS[0].first);
    CHECK(strcmp(TAGS[0].names, "Command details tag") == 0);
    CHECK_EQ_U(URDOS_CAT_TAG_DEVICE_IDENTITIES, TAGS[1].first);
    CHECK(strcmp(TAGS[1].names, "Device identity tag") == 0);
    CHECK_EQ_U(URDOS_CAT_TAG_RESULT, TAGS[2].first);
    CHECK(strcmp(TAGS[2].names, "Result tag") == 0);
    printf("toolkit, TS 102 223 v18.3 and TS 31.111 v19.4 clause 6.8.0: 93 rows, 52 tags a TERMINAL RESPONSE can carry, "
           "%u objects without a tag in the library; TS 101 220 v19 Table 7.23: %zu rows\n",
           without, TAG_ROWS);
}

/* ---- clause 5.2 and clause 10: what the card consults ---- */
static const struct {
    unsigned byte, bit, width;
    const char *kind, *name;
} PROFILE[] = {
#define ROW(byte, bit, width, kind, name) { (byte), (bit), (width), (kind), (name) },
    CAT_PROFILE_ROWS(ROW)
#undef ROW
};
static const struct {
    const char *what, *source, *destination;
} COMBINATIONS[] = {
#define ROW(what, source, destination) { (what), (source), (destination) },
    CAT_COMBINATION_ROWS(ROW)
#undef ROW
};

static const struct {
    const char *command, *field, *coding, *meaning;
} QUALIFIERS[] = {
#define ROW(command, field, coding, meaning) { (command), (field), (coding), (meaning) },
    CAT_QUALIFIER_ROWS(ROW)
#undef ROW
};
#define QUALIFIER_ROWS (sizeof(QUALIFIERS) / sizeof(QUALIFIERS[0]))

/* The bits of the profile the card consults, against the library's rows: one bit, a facility, its words. */
static const struct {
    unsigned byte, bit;
    const char *token;
} CONSULTED[] = {
#define ROW(byte, bit, name) { (byte), (bit), #name },
    URDOS_CAT_PROFILE_CONSULTED(ROW)
#undef ROW
};
#define CONSULTED_ROWS (sizeof(CONSULTED) / sizeof(CONSULTED[0]))

static bool consulted(unsigned byte, unsigned bit)
{
    size_t i;

    for (i = 0; i < CONSULTED_ROWS; i++) {
        if (CONSULTED[i].byte == byte && CONSULTED[i].bit == bit) {
            return true;
        }
    }
    return false;
}

/*
 * What each command the card issues needs of the profile (clause 5.2), read again here: the type of
 * command, its qualifier ('FF' for any), the byte and bit.
 */
static const struct {
    unsigned type, qualifier, byte, bit;
} NEEDS[] = {
    { 0x01, 0xFF, 3, 8 }, { 0x01, 0x09, 34, 6 }, { 0x05, 0xFF, 5, 1 }, { 0x26, 0x00, 4, 7 }, { 0x26, 0x01, 4, 7 },
    { 0x26, 0x03, 8, 3 }, { 0x27, 0x00, 8, 1 }, { 0x27, 0x00, 1, 6 }, { 0x27, 0x01, 8, 1 }, { 0x27, 0x02, 8, 2 },
    { 0x40, 0xFF, 12, 1 }, { 0x40, 0xFF, 13, 2 }, { 0x40, 0xFF, 17, 1 }, { 0x40, 0xFF, 17, 2 }, { 0x41, 0xFF, 12, 2 },
    { 0x42, 0xFF, 12, 3 }, { 0x43, 0xFF, 12, 4 }, { 0x44, 0xFF, 12, 5 }, { 0x13, 0x00, 4, 2 },
    /* The OPEN CHANNEL of the IPAe that asks for DNS servers (qualifier '09'), clause 6.6.27.2. */
    { 0x40, 0x09, 33, 1 },
    /* The service commands of core/src/bip.c (clause 5.2 byte 12), the eCAT commands of core/src/ecat.c (byte 31 bit 8, class "u"). */
    { 0x45, 0xFF, 12, 6 }, { 0x46, 0xFF, 12, 7 }, { 0x47, 0xFF, 12, 8 }, { 0x72, 0xFF, 31, 8 }, { 0x73, 0xFF, 31, 8 },
};

/* A qualifier the card uses is a row of clause 8.6 for its command, and its name is the row's meaning. */
static void used_qualifier(const char *command, const char *field, const char *coding, const char *token, unsigned *count)
{
    size_t i;
    bool found = false;

    for (i = 0; i < QUALIFIER_ROWS; i++) {
        if (strcmp(QUALIFIERS[i].command, command) == 0 && strcmp(QUALIFIERS[i].field, field) == 0
            && strcmp(QUALIFIERS[i].coding, coding) == 0) {
            found = true;
            if (!same_name(token, QUALIFIERS[i].meaning) || strstr(QUALIFIERS[i].meaning, "eserved") != NULL
                || strcmp(QUALIFIERS[i].meaning, "RFU") == 0) {
                URDOS_TEST_FAIL("FAILED qualifier %s of %s: the card calls it %s, clause 8.6 \"%s\"\n", coding, command, token,
                                QUALIFIERS[i].meaning);
            }
        }
    }
    if (!found) {
        URDOS_TEST_FAIL("FAILED qualifier %s %s of %s is no row of clause 8.6\n", field, coding, command);
    }
    (*count)++;
}

static void test_profile_and_devices(void)
{
    size_t i;
    size_t j;
    unsigned bits = 0;
    unsigned from_uicc = 0;
    unsigned used = 0;
    unsigned issued = 0;
    unsigned matched = 0;

    CHECK_EQ_U(sizeof(PROFILE) / sizeof(PROFILE[0]), 232);
    for (i = 0; i < sizeof(PROFILE) / sizeof(PROFILE[0]); i++) {
        CHECK(PROFILE[i].byte >= 1 && PROFILE[i].byte <= 39 && PROFILE[i].bit >= 1 && PROFILE[i].bit + PROFILE[i].width <= 9);
        bits += PROFILE[i].width;
    }
    CHECK_EQ_U(bits, 39 * 8);
    /* Every bit the card consults is a row of one bit that names a facility, by the card's own words. */
    for (i = 0; i < CONSULTED_ROWS; i++) {
        bool found = false;

        for (j = 0; j < sizeof(PROFILE) / sizeof(PROFILE[0]); j++) {
            if (PROFILE[j].byte == CONSULTED[i].byte && PROFILE[j].bit == CONSULTED[i].bit) {
                found = true;
                CHECK_EQ_U(PROFILE[j].width, 1);
                CHECK(strcmp(PROFILE[j].kind, "facility") == 0);
                if (!same_name(CONSULTED[i].token, PROFILE[j].name)) {
                    URDOS_TEST_FAIL("FAILED profile byte %u bit %u: the card calls it %s, clause 5.2 \"%s\"\n", CONSULTED[i].byte,
                                    CONSULTED[i].bit, CONSULTED[i].token, PROFILE[j].name);
                }
            }
        }
        CHECK(found);
    }
    /* What every command the card issues needs of the profile is consulted, and only commands it issues need any. */
    for (i = 0; i < sizeof(NEEDS) / sizeof(NEEDS[0]); i++) {
        CHECK(consulted(NEEDS[i].byte, NEEDS[i].bit));
        for (j = 0; j < urdos_cat_command_row_count; j++) {
            if (urdos_cat_command_rows[j].first == NEEDS[i].type) {
                CHECK_EQ_U(urdos_cat_command_rows[j].use, URDOS_CAT_ISSUED);
            }
        }
    }
    for (j = 0; j < urdos_cat_command_row_count; j++) {
        if (urdos_cat_command_rows[j].use == URDOS_CAT_ISSUED) {
            bool needs = false;

            for (i = 0; i < sizeof(NEEDS) / sizeof(NEEDS[0]); i++) {
                needs = needs || NEEDS[i].type == urdos_cat_command_rows[j].first;
            }
            CHECK(needs);
            issued++;
        }
    }
    /* The three events of Table 30, each with its bit (5.5, 6.3, 6.4). */
    CHECK(consulted(5, 5) && consulted(6, 3) && consulted(6, 4));
    /* And the BIP agent's and eCAT's events (6.7; 31.8, 32.6), each with its bit. */
    CHECK(consulted(6, 7) && consulted(31, 8) && consulted(32, 6));
    CHECK_EQ_U(CONSULTED_ROWS, 27);
    /* A field of more than one bit is a row of that width, by the card's own words: the one OPEN CHANNEL reads. */
    {
        unsigned fields = 0;

#define FIELD(f_byte, f_bit, f_width, f_name)                                                                             \
        {                                                                                                       \
            bool found = false;                                                                                 \
            for (j = 0; j < sizeof(PROFILE) / sizeof(PROFILE[0]); j++) {                                        \
                if (PROFILE[j].byte == (f_byte) && PROFILE[j].bit == (f_bit)) {                                     \
                    found = true;                                                                               \
                    CHECK_EQ_U(PROFILE[j].width, (f_width));                                                      \
                    CHECK(strcmp(PROFILE[j].kind, "count") == 0);                                               \
                    if (!same_name(#f_name, PROFILE[j].name)) {                                                   \
                        URDOS_TEST_FAIL("FAILED profile byte %u bits %u to %u: the card calls it %s, clause 5.2 \"%s\"\n", \
                                        (unsigned)(f_byte), (unsigned)(f_bit), (unsigned)((f_bit) + (f_width) - 1u), #f_name,  \
                                        PROFILE[j].name);                                                       \
                    }                                                                                           \
                }                                                                                               \
            }                                                                                                   \
            CHECK(found);                                                                                       \
            fields++;                                                                                           \
        }
        URDOS_CAT_PROFILE_FIELDS(FIELD)
#undef FIELD
        CHECK_EQ_U(fields, 1);
    }

    /* Clause 8.6: the qualifiers the card uses, each a row of its command. */
    CHECK_EQ_U(QUALIFIER_ROWS, 66);
#define PLI(value, name, byte, bit)                                                        \
    {                                                                                      \
        char coding[3];                                                                    \
        snprintf(coding, sizeof(coding), "%02X", (value));                                 \
        used_qualifier("PROVIDE LOCAL INFORMATION", "value", coding, #name, &used);         \
    }
    URDOS_CAT_PLI_QUALIFIERS(PLI)
#undef PLI
#define MODE(value, name)                                                                  \
    {                                                                                      \
        char coding[3];                                                                    \
        snprintf(coding, sizeof(coding), "%02X", (value));                                 \
        used_qualifier("REFRESH", "value", coding, #name, &used);                           \
    }
    URDOS_CAT_REFRESH_MODES(MODE)
#undef MODE
#define ACTION(value, name, byte, bit)                                                     \
    {                                                                                      \
        char coding[3] = { (char)('0' + (((value) >> 1) & 1)), (char)('0' + ((value) & 1)), '\0' }; \
        used_qualifier("TIMER MANAGEMENT", "bits 1-2", coding, #name, &used);              \
    }
    URDOS_CAT_TIMER_ACTIONS(ACTION)
#undef ACTION
#define BIT(command, bit, value, name)                                                     \
    {                                                                                      \
        char field[8];                                                                     \
        char coding[2] = { (char)('0' + (value)), '\0' };                                  \
        snprintf(field, sizeof(field), "bits %u", (unsigned)(bit));                        \
        used_qualifier((command), field, coding, #name, &used);                            \
    }
#define OPEN(bit, value, name) BIT("OPEN CHANNEL", bit, value, name)
#define OPEN_DNS(bit, value, name) BIT("OPEN CHANNEL", bit, value, name)
#define SEND(bit, value, name) BIT("SEND DATA", bit, value, name)
#define CLOSE(bit, value, name) BIT("CLOSE CHANNEL", bit, value, name)
#define SMS(bit, value, name) BIT("SEND SHORT MESSAGE", bit, value, name)
    URDOS_CAT_OPEN_CHANNEL_QUALIFIER(OPEN)
    URDOS_CAT_OPEN_CHANNEL_DNS_QUALIFIER(OPEN_DNS)
    URDOS_CAT_SEND_DATA_QUALIFIER(SEND)
    URDOS_CAT_CLOSE_CHANNEL_QUALIFIER(CLOSE)
    URDOS_CAT_SEND_SHORT_MESSAGE_QUALIFIER(SMS)
#undef OPEN
#undef OPEN_DNS
#undef SEND
#undef CLOSE
#undef SMS
#undef BIT
    CHECK_EQ_U(used, 19);

    /*
     * Clause 10: six of the commands go from the UICC to the terminal, the three of a channel to the channel
     * ("Channel x", '21' to '27' in clause 8.7), SEND SHORT MESSAGE (the Proof of Receipt of core/src/ota.c) to the
     * network, and the envelopes the runtime takes come from the terminal.
     */
    CHECK_EQ_U(sizeof(COMBINATIONS) / sizeof(COMBINATIONS[0]), 75);
    for (i = 0; i < sizeof(COMBINATIONS) / sizeof(COMBINATIONS[0]); i++) {
        static const char *const to_terminal[] = { "SET UP EVENT LIST", "TIMER MANAGEMENT", "PROVIDE LOCAL INFORMATION", "REFRESH",
                                                   "OPEN CHANNEL", "GET CHANNEL STATUS" };
        static const char *const to_channel[] = { "CLOSE CHANNEL", "RECEIVE DATA", "SEND DATA" };
        static const char *const from_terminal[] = { "ENVELOPE(TIMER EXPIRATION)", "EVENT DOWNLOAD - Location status",
                                                     "EVENT DOWNLOAD - Data available", "EVENT DOWNLOAD - Channel status" };
        size_t k;

        from_uicc += strcmp(COMBINATIONS[i].source, "UICC") == 0;
        for (k = 0; k < 6; k++) {
            if (strcmp(COMBINATIONS[i].what, to_terminal[k]) == 0) {
                CHECK(strcmp(COMBINATIONS[i].source, "UICC") == 0 && strcmp(COMBINATIONS[i].destination, "Terminal") == 0);
                matched++;
            }
        }
        for (k = 0; k < 3; k++) {
            if (strcmp(COMBINATIONS[i].what, to_channel[k]) == 0) {
                CHECK(strcmp(COMBINATIONS[i].source, "UICC") == 0 && strcmp(COMBINATIONS[i].destination, "Channel x") == 0);
                matched++;
            }
        }
        if (strcmp(COMBINATIONS[i].what, "SEND SHORT MESSAGE") == 0) {
            CHECK(strcmp(COMBINATIONS[i].source, "UICC") == 0 && strcmp(COMBINATIONS[i].destination, "Network") == 0);
            matched++;
        }
        for (k = 0; k < 4; k++) {
            if (strcmp(COMBINATIONS[i].what, from_terminal[k]) == 0) {
                CHECK(strcmp(COMBINATIONS[i].source, "Terminal") == 0 && strcmp(COMBINATIONS[i].destination, "UICC") == 0);
                matched++;
            }
        }
    }
    CHECK_EQ_U(matched, 14);
    printf("toolkit, TS 102 223 v18.3 clause 5.2: 232 rows over 39 bytes, %zu consulted, the others the facilities of commands and "
           "events the card does not use; clause 8.6: %zu rows for the ten commands of Table 30, %u used by the %u issued; clause 10: "
           "75 rows, %u used, %u from the UICC\n",
           CONSULTED_ROWS, QUALIFIER_ROWS, used, issued, matched, from_uicc);
}

/* ---- the objects of BIP: clauses 8.12.11, 8.52 with TS 31.111 v19.4 clause 8.52.0, 8.56, 8.58 and 8.59 ---- */
static const struct {
    unsigned value;
    const char *meaning;
} BIP_ERRORS[] = {
#define ROW(value, meaning) { (value), (meaning) },
    CAT_BIP_ERROR_ROWS(ROW)
#undef ROW
}, TERMINAL_PROBLEMS[] = {
#define ROW(value, meaning) { (value), (meaning) },
    CAT_TERMINAL_PROBLEM_ROWS(ROW)
#undef ROW
}, ADDRESSES[] = {
#define ROW(value, meaning) { (value), (meaning) },
    CAT_ADDRESS_ROWS(ROW)
#undef ROW
}, TRANSPORTS[] = {
#define ROW(value, meaning) { (value), (meaning) },
    CAT_TRANSPORT_ROWS(ROW)
#undef ROW
};
static const struct {
    unsigned value;
    const char *ours, *gpp;
} BEARERS[] = {
#define ROW(value, ours, gpp) { (value), (ours), (gpp) },
    CAT_BEARER_ROWS(ROW)
#undef ROW
};
static const struct {
    const char *where, *kind, *bits, *meaning;
} CHANNEL_STATUS[] = {
#define ROW(where, kind, bits, meaning) { (where), (kind), (bits), (meaning) },
    CAT_CHANNEL_STATUS_ROWS(ROW)
#undef ROW
};
#define ROWS_OF(table) (sizeof(table) / sizeof((table)[0]))

/* The card's row n of a table of values against the library's: its value, and its name in the library's words. */
static void coded_row(const char *table, size_t n, size_t count, unsigned value, const char *token, unsigned library_value,
                      const char *library_name)
{
    if (n >= count) {
        URDOS_TEST_FAIL("FAILED %s: the card has a row %02X more than the library\n", table, value);
        return;
    }
    if (value != library_value || !same_name(token, library_name)) {
        URDOS_TEST_FAIL("FAILED %s row %zu: the card has %02X %s, the library %02X \"%s\"\n", table, n, value, token, library_value,
                        library_name);
    }
}

static void test_bip_tables(void)
{
    size_t i;
    size_t n;
    unsigned value;
    unsigned used = 0;
    unsigned kinds_used = 0;
    unsigned info_used = 0;
    unsigned transports_used = 0;
    size_t kinds = 0;
    size_t infos = 0;

    /* Clause 8.12.11: the 17 rows, and every other value read as '00'. */
    n = 0;
#define ERR(v, name) coded_row("clause 8.12.11", n, ROWS_OF(BIP_ERRORS), (v), #name, BIP_ERRORS[n < ROWS_OF(BIP_ERRORS) ? n : 0].value, BIP_ERRORS[n < ROWS_OF(BIP_ERRORS) ? n : 0].meaning); n++;
    URDOS_CAT_BIP_ERROR_TABLE(ERR)
#undef ERR
    CHECK_EQ_U(n, ROWS_OF(BIP_ERRORS));
    CHECK_EQ_U(n, 17);
    for (value = 0; value < 256u; value++) {
        bool row = false;

        for (i = 0; i < ROWS_OF(BIP_ERRORS); i++) {
            row = row || BIP_ERRORS[i].value == value;
        }
        CHECK_EQ_U(urdos_cat_bip_error_of((uint8_t)value), row ? value : 0u);
    }

    /* Clause 8.12.2, the 11 rows of the general result '20', and every other value read as '00'. */
    n = 0;
#define PROBLEM(v, name) coded_row("clause 8.12.2", n, ROWS_OF(TERMINAL_PROBLEMS), (v), #name, TERMINAL_PROBLEMS[n < ROWS_OF(TERMINAL_PROBLEMS) ? n : 0].value, TERMINAL_PROBLEMS[n < ROWS_OF(TERMINAL_PROBLEMS) ? n : 0].meaning); n++;
    URDOS_CAT_TERMINAL_PROBLEM_TABLE(PROBLEM)
#undef PROBLEM
    CHECK_EQ_U(n, ROWS_OF(TERMINAL_PROBLEMS));
    CHECK_EQ_U(n, 11);
    for (value = 0; value < 256u; value++) {
        bool row = false;

        for (i = 0; i < ROWS_OF(TERMINAL_PROBLEMS); i++) {
            row = row || TERMINAL_PROBLEMS[i].value == value;
        }
        CHECK_EQ_U(urdos_cat_terminal_problem_of((uint8_t)value), row ? value : 0u);
    }

    /* Clause 8.52 with TS 31.111 v19.4 clause 8.52.0: 15 rows, a value reserved for 3GPP by its TS 31.111 name; '02' used. */
    n = 0;
#define BEARER(v, name, use)                                                                                          \
    coded_row("clause 8.52", n, ROWS_OF(BEARERS), (v), #name, BEARERS[n < ROWS_OF(BEARERS) ? n : 0].value,             \
              strcmp(BEARERS[n < ROWS_OF(BEARERS) ? n : 0].gpp, "-") != 0 ? BEARERS[n < ROWS_OF(BEARERS) ? n : 0].gpp   \
                                                                        : BEARERS[n < ROWS_OF(BEARERS) ? n : 0].ours); \
    if ((use) == URDOS_CAT_CODING_USED) {                                                                             \
        used++;                                                                                                       \
    }                                                                                                                 \
    CHECK_EQ_U((use) == URDOS_CAT_CODING_USED, bip_bearer_issued(v));                                                 \
    n++;
    URDOS_CAT_BEARER_TABLE(BEARER)
#undef BEARER
    CHECK_EQ_U(n, ROWS_OF(BEARERS));
    CHECK_EQ_U(n, 15);
    /* Every bearer B's bip.h issues, all but '08', '0D' and '0E'. */
    CHECK_EQ_U(used, 12);

    /* Clause 8.56: the kinds of channel of byte 3, the first the card's; the values of byte 4. */
    n = 0;
    for (i = 0; i < ROWS_OF(CHANNEL_STATUS); i++) {
        if (strcmp(CHANNEL_STATUS[i].where, "byte 4") == 0) {
            infos++;
        } else if (strcmp(CHANNEL_STATUS[i].kind, "all") != 0 && (i == 0 || strcmp(CHANNEL_STATUS[i].kind, CHANNEL_STATUS[i - 1].kind) != 0)) {
            kinds++;
        }
    }
    CHECK_EQ_U(kinds, 4);
    CHECK_EQ_U(infos, 6);
    {
        size_t row = 0;
        size_t seen = 0;

#define KIND(name, use)                                                                                               \
        while (row < ROWS_OF(CHANNEL_STATUS) && (strcmp(CHANNEL_STATUS[row].where, "byte 3") != 0                     \
                                                 || strcmp(CHANNEL_STATUS[row].kind, "all") == 0                      \
                                                 || (row > 0 && strcmp(CHANNEL_STATUS[row].kind, CHANNEL_STATUS[row - 1].kind) == 0))) { \
            row++;                                                                                                    \
        }                                                                                                             \
        CHECK(row < ROWS_OF(CHANNEL_STATUS));                                                                         \
        if (row < ROWS_OF(CHANNEL_STATUS) && !same_name(#name, CHANNEL_STATUS[row].kind)) {                          \
            URDOS_TEST_FAIL("FAILED clause 8.56 kind %zu: the card has %s, the library \"%s\"\n", seen, #name, CHANNEL_STATUS[row].kind); \
        }                                                                                                             \
        if ((use) == URDOS_CAT_CODING_USED) {                                                                         \
            kinds_used++;                                                                                             \
        }                                                                                                             \
        row++;                                                                                                        \
        seen++;
        URDOS_CAT_CHANNEL_KIND_TABLE(KIND)
#undef KIND
        CHECK_EQ_U(seen, 4);
    }
    /* Every kind (the UICC and Terminal Server Modes of core/src/bip.c). */
    CHECK_EQ_U(kinds_used, 4);
    /* What the card reads of byte 3 of its kind: the identifier in bits 1 to 3 (all kinds), the link in bit 8. */
    CHECK(strcmp(CHANNEL_STATUS[0].kind, "all") == 0 && strcmp(CHANNEL_STATUS[0].bits, "1 to 3") == 0
          && strstr(CHANNEL_STATUS[0].meaning, "Channel identifier") != NULL);
    CHECK(strcmp(CHANNEL_STATUS[2].bits, "8") == 0 && strstr(CHANNEL_STATUS[2].meaning, "1 = Link established") != NULL);
    n = ROWS_OF(CHANNEL_STATUS) - infos;
#define INFO(v, name, use)                                                                                            \
    if (n < ROWS_OF(CHANNEL_STATUS)) {                                                                               \
        unsigned library_value = 0;                                                                                   \
        sscanf_hex(CHANNEL_STATUS[n].bits, &library_value);                                                          \
        coded_row("clause 8.56 byte 4", n - (ROWS_OF(CHANNEL_STATUS) - infos), infos, (v), #name, library_value,     \
                  CHANNEL_STATUS[n].meaning);                                                                         \
    }                                                                                                                 \
    if ((use) == URDOS_CAT_CODING_USED) {                                                                             \
        info_used++;                                                                                                  \
        CHECK((v) == 0x00u || (v) == URDOS_CAT_CHANNEL_LINK_DROPPED);                                                 \
    }                                                                                                                 \
    n++;
    URDOS_CAT_CHANNEL_FURTHER_INFO_TABLE(INFO)
#undef INFO
    CHECK_EQ_U(n, ROWS_OF(CHANNEL_STATUS));
    CHECK_EQ_U(info_used, 2);

    /* Clause 8.58: two types of address; the card writes IPv4. */
    n = 0;
    used = 0;
#define ADDRESS(v, name, use)                                                                                         \
    coded_row("clause 8.58", n, ROWS_OF(ADDRESSES), (v), #name, ADDRESSES[n < ROWS_OF(ADDRESSES) ? n : 0].value,       \
              ADDRESSES[n < ROWS_OF(ADDRESSES) ? n : 0].meaning);                                                    \
    if ((use) == URDOS_CAT_CODING_USED) {                                                                             \
        used++;                                                                                                       \
    }                                                                                                                 \
    n++;
    URDOS_CAT_ADDRESS_TABLE(ADDRESS)
#undef ADDRESS
    CHECK_EQ_U(n, ROWS_OF(ADDRESSES));
    CHECK_EQ_U(n, 2);
    /* IPv4 and IPv6 (the OPEN CHANNEL objects of core/src/bip.c). */
    CHECK_EQ_U(used, 2);

    /* Clause 8.59: six transports, the two of clause 6.6.27.2 used, each with the bit of byte 17 that has its words. */
    n = 0;
#define TRANSPORT(v, t_name, t_use, t_byte, t_bit)                                                                              \
    coded_row("clause 8.59", n, ROWS_OF(TRANSPORTS), (v), #t_name, TRANSPORTS[n < ROWS_OF(TRANSPORTS) ? n : 0].value,    \
              TRANSPORTS[n < ROWS_OF(TRANSPORTS) ? n : 0].meaning);                                                   \
    {                                                                                                                 \
        bool found = false;                                                                                           \
        for (i = 0; i < sizeof(PROFILE) / sizeof(PROFILE[0]); i++) {                                                  \
            if (PROFILE[i].byte == (t_byte) && PROFILE[i].bit == (t_bit)) {                                               \
                found = PROFILE[i].width == 1 && same_name(#t_name, PROFILE[i].name);                                   \
            }                                                                                                         \
        }                                                                                                             \
        if (!found) {                                                                                                 \
            URDOS_TEST_FAIL("FAILED clause 8.59 %02X: byte %u bit %u of clause 5.2 is not %s\n", (v), (unsigned)(t_byte), \
                            (unsigned)(t_bit), #t_name);                                                                  \
        }                                                                                                             \
    }                                                                                                                 \
    if ((t_use) == URDOS_CAT_CODING_USED) {                                                                             \
        transports_used++;                                                                                            \
    }                                                                                                                 \
    n++;
    URDOS_CAT_TRANSPORT_TABLE(TRANSPORT)
#undef TRANSPORT
    CHECK_EQ_U(n, ROWS_OF(TRANSPORTS));
    CHECK_EQ_U(n, 6);
    /* All six (bip.h, clause 8.59). */
    CHECK_EQ_U(transports_used, 6);
    printf("toolkit, BIP: TS 102 223 v18.3 clause 8.12.11: 17 of 17, any other value read as '00'; clause 8.12.2: 11 of 11, any "
           "other value read as '00'; clause 8.52 with TS 31.111 v19.4 "
           "clause 8.52.0: 15 of 15, 12 used (bip.h); clause 8.56: byte 3 in 4 kinds of channel, 4 used, byte 4: 6 of 6, 2 used; "
           "clause 8.58: 2 of 2, 2 used; clause 8.59: 6 of 6, 6 used, each held to its bit of clause 5.2\n");
}

/*
 * Row A223: urdos/cat.h URDOS_CAT_COMMAND_PROFILE, transcribed a second time here and held row by row to
 * the code (urdos_cat_profile_offers_command) and to the library: each row's bit is a facility of clause 5.2 whose name
 * carries the row's words, the command's name of clause 9.4 among them; every command type of clause 9.4 that is not void,
 * reserved for future use, the end of the session or proprietary has a row; URDOS_CAT_INTERPRETER_COMMANDS are of clause 9.4.
 */
static const struct {
    unsigned type, byte, bit;
    const char *token;
} COMMAND_PROFILE[] = {
    { 0x01u, 3u, 8u, "REFRESH" }, { 0x02u, 3u, 4u, "MORE TIME" }, { 0x03u, 3u, 6u, "POLL INTERVAL" }, { 0x04u, 3u, 7u, "POLLING OFF" },
    { 0x05u, 5u, 1u, "SET UP EVENT LIST" }, { 0x10u, 4u, 5u, "SET UP CALL" }, { 0x11u, 4u, 3u, "SEND SS" }, { 0x12u, 4u, 4u, "SEND USSD" },
    { 0x13u, 4u, 2u, "SEND SHORT MESSAGE" }, { 0x14u, 9u, 2u, "SEND DTMF" }, { 0x15u, 9u, 7u, "LAUNCH BROWSER" },
    { 0x16u, 30u, 6u, "GEOGRAPHICAL LOCATION REQUEST" }, { 0x20u, 3u, 5u, "PLAY TONE" }, { 0x21u, 3u, 1u, "DISPLAY TEXT" },
    { 0x22u, 3u, 2u, "GET INKEY" }, { 0x23u, 3u, 3u, "GET INPUT" }, { 0x24u, 4u, 1u, "SELECT ITEM" }, { 0x25u, 4u, 6u, "SET UP MENU" },
    { 0x26u, 4u, 7u, "PROVIDE LOCAL INFORMATION MCC MNC LAC Cell ID IMEI" }, { 0x26u, 4u, 8u, "PROVIDE LOCAL INFORMATION NMR" },
    { 0x26u, 8u, 3u, "PROVIDE LOCAL INFORMATION date time time zone" }, { 0x26u, 9u, 3u, "PROVIDE LOCAL INFORMATION NMR" },
    { 0x26u, 9u, 4u, "PROVIDE LOCAL INFORMATION language" }, { 0x26u, 9u, 5u, "PROVIDE LOCAL INFORMATION Timing Advance" },
    { 0x26u, 9u, 8u, "PROVIDE LOCAL INFORMATION Access Technology" }, { 0x26u, 18u, 5u, "PROVIDE LOCAL INFORMATION ESN" },
    { 0x26u, 18u, 7u, "PROVIDE LOCAL INFORMATION IMEISV" }, { 0x26u, 18u, 8u, "PROVIDE LOCAL INFORMATION Search Mode change" },
    { 0x26u, 22u, 2u, "PROVIDE LOCAL INFORMATION battery state" }, { 0x26u, 23u, 6u, "PROVIDE LOCAL INFORMATION MEID" },
    { 0x26u, 23u, 7u, "PROVIDE LOCAL INFORMATION NMR UTRAN E UTRAN NG RAN" }, { 0x26u, 30u, 2u, "PROVIDE LOCAL INFORMATION WSID" },
    { 0x26u, 30u, 7u, "PROVIDE LOCAL INFORMATION Broadcast Network Information" },
    { 0x26u, 32u, 2u, "Support of PROVIDE LOCAL INFORMATION H e NB IP address" },
    { 0x26u, 32u, 3u, "Support of PROVIDE LOCAL INFORMATION H e NB surrounding macrocells" },
    { 0x26u, 33u, 5u, "PROVIDE LOCAL INFORMATION Supported Radio Access Technologies" },
    { 0x26u, 33u, 8u, "PROVIDE LOCAL INFORMATION WLAN identifier" },
    { 0x26u, 34u, 5u, "PROVIDE LOCAL INFORMATION E UTRAN Timing Advance Information" },
    { 0x26u, 36u, 4u, "Support of PROVIDE LOCAL INFORMATION Slice s information" },
    { 0x26u, 37u, 1u, "Support of PROVIDE LOCAL INFORMATION Rejected Slice s Information" },
    { 0x26u, 39u, 1u, "PROVIDE LOCAL INFORMATION NG RAN Timing Advance Information" },
    { 0x27u, 8u, 1u, "TIMER MANAGEMENT start stop" }, { 0x27u, 8u, 2u, "TIMER MANAGEMENT get current value" },
    { 0x28u, 8u, 5u, "SET UP IDLE MODE TEXT" }, { 0x30u, 7u, 3u, "PERFORM CARD APDU" }, { 0x31u, 7u, 1u, "POWER ON CARD" },
    { 0x32u, 7u, 2u, "POWER OFF CARD" }, { 0x33u, 7u, 4u, "GET READER STATUS Card reader status" },
    { 0x33u, 7u, 5u, "GET READER STATUS Card reader identifier" }, { 0x34u, 8u, 6u, "RUN AT COMMAND" },
    { 0x35u, 9u, 6u, "LANGUAGE NOTIFICATION" }, { 0x40u, 12u, 1u, "OPEN CHANNEL" }, { 0x41u, 12u, 2u, "CLOSE CHANNEL" },
    { 0x42u, 12u, 3u, "RECEIVE DATA" }, { 0x43u, 12u, 4u, "SEND DATA" }, { 0x44u, 12u, 5u, "GET CHANNEL STATUS" },
    { 0x45u, 12u, 6u, "SERVICE SEARCH" }, { 0x46u, 12u, 7u, "GET SERVICE INFORMATION" }, { 0x47u, 12u, 8u, "DECLARE SERVICE" },
    { 0x50u, 23u, 1u, "SET FRAMES" }, { 0x51u, 23u, 2u, "GET FRAMES STATUS" }, { 0x60u, 22u, 6u, "RETRIEVE MULTIMEDIA MESSAGE" },
    { 0x61u, 22u, 7u, "SUBMIT MULTIMEDIA MESSAGE" }, { 0x62u, 22u, 8u, "DISPLAY MULTIMEDIA MESSAGE" }, { 0x70u, 30u, 5u, "ACTIVATE" },
    { 0x71u, 31u, 1u, "CONTACTLESS STATE CHANGED" }, { 0x72u, 31u, 8u, "COMMAND CONTAINER" },
    { 0x73u, 31u, 8u, "ENCAPSULATED SESSION CONTROL" }, { 0x79u, 35u, 5u, "LSI COMMAND Proactive session request" },
    { 0x79u, 35u, 6u, "LSI COMMAND UICC Platform Reset" },
};
#define COMMAND_PROFILE_ROWS (sizeof(COMMAND_PROFILE) / sizeof(COMMAND_PROFILE[0]))

static void test_command_profile(void)
{
    static const struct {
        unsigned type, byte, bit;
    } code[] = {
#define ROW(type, byte, bit, name) { (type), (byte), (bit) },
        URDOS_CAT_COMMAND_PROFILE(ROW)
#undef ROW
    };
    static const unsigned interpreter[] = {
#define ROW(type, name) (type),
        URDOS_CAT_INTERPRETER_COMMANDS(ROW)
#undef ROW
    };
    uint8_t profile[40];
    size_t i;
    size_t j;
    unsigned matched = 0u;

    CHECK_EQ_U(sizeof(code) / sizeof(code[0]), COMMAND_PROFILE_ROWS);
    for (i = 0; i < COMMAND_PROFILE_ROWS && i < sizeof(code) / sizeof(code[0]); i++) {
        bool found = false;
        size_t c;

        CHECK(code[i].type == COMMAND_PROFILE[i].type && code[i].byte == COMMAND_PROFILE[i].byte && code[i].bit == COMMAND_PROFILE[i].bit);
        for (j = 0; j < sizeof(PROFILE) / sizeof(PROFILE[0]); j++) {
            if (PROFILE[j].byte == COMMAND_PROFILE[i].byte && PROFILE[j].bit == COMMAND_PROFILE[i].bit && PROFILE[j].width == 1u
                && strcmp(PROFILE[j].kind, "facility") == 0 && same_name(COMMAND_PROFILE[i].token, PROFILE[j].name)) {
                found = true;
            }
        }
        if (!found) {
            printf("command profile row %zu (%s): no facility of clause 5.2 at byte %u bit %u carries its words\n", i,
                   COMMAND_PROFILE[i].token, COMMAND_PROFILE[i].byte, COMMAND_PROFILE[i].bit);
        }
        CHECK(found);
        /* The command's own name of clause 9.4 (the words in brackets of a reserved row) is in the row's words. */
        for (c = 0; c < sizeof(COMMANDS) / sizeof(COMMANDS[0]); c++) {
            const char *name = COMMANDS[c].name;
            const char *open = strchr(name, '(');

            if (COMMANDS[c].first != COMMAND_PROFILE[i].type) {
                continue;
            }
            if (open != NULL && (strncmp(name, "Reserved", 8u) == 0 || name[0] == '(')) {
                name = open + 1;
            }
            CHECK(same_name(name, COMMAND_PROFILE[i].token));
        }
        /* The code: offered with its bit alone, not with every other bit of the profile but its type's. */
        memset(profile, 0, sizeof(profile));
        profile[COMMAND_PROFILE[i].byte - 1u] = (uint8_t)(1u << (COMMAND_PROFILE[i].bit - 1u));
        CHECK(urdos_cat_profile_offers_command(profile, (uint16_t)sizeof(profile), (uint8_t)COMMAND_PROFILE[i].type));
        CHECK(!urdos_cat_profile_offers_command(profile, (uint16_t)(COMMAND_PROFILE[i].byte - 1u), (uint8_t)COMMAND_PROFILE[i].type));
        memset(profile, 0xFF, sizeof(profile));
        for (j = 0; j < COMMAND_PROFILE_ROWS; j++) {
            if (COMMAND_PROFILE[j].type == COMMAND_PROFILE[i].type) {
                profile[COMMAND_PROFILE[j].byte - 1u] = (uint8_t)(profile[COMMAND_PROFILE[j].byte - 1u] & ~(1u << (COMMAND_PROFILE[j].bit - 1u)));
            }
        }
        CHECK(!urdos_cat_profile_offers_command(profile, (uint16_t)sizeof(profile), (uint8_t)COMMAND_PROFILE[i].type));
    }
    /* Every command of clause 9.4 has a row. */
    for (i = 0; i < sizeof(COMMANDS) / sizeof(COMMANDS[0]); i++) {
        bool has = false;
        const char *name = COMMANDS[i].name;

        if (name[0] == '\0' || strcmp(name, "Void") == 0 || strstr(name, "future usage") != NULL || strncmp(name, "End of", 6u) == 0
            || strstr(name, "proprietary") != NULL) {
            continue;
        }
        for (j = 0; j < COMMAND_PROFILE_ROWS; j++) {
            has = has || COMMAND_PROFILE[j].type == COMMANDS[i].first;
        }
        if (!has) {
            printf("command '%02X' %s: no bit of clause 5.2\n", COMMANDS[i].first, name);
        }
        CHECK(has);
        matched++;
    }
    CHECK_EQ_U(matched, 45u);
    /* A type with no row is never offered. */
    memset(profile, 0xFF, sizeof(profile));
    CHECK(!urdos_cat_profile_offers_command(profile, (uint16_t)sizeof(profile), 0x81u));
    CHECK(!urdos_cat_profile_offers_command(profile, (uint16_t)sizeof(profile), 0x74u));
    for (i = 0; i < sizeof(interpreter) / sizeof(interpreter[0]); i++) {
        bool known = false;

        for (j = 0; j < COMMAND_PROFILE_ROWS; j++) {
            known = known || COMMAND_PROFILE[j].type == interpreter[i];
        }
        CHECK(known);
    }
    printf("toolkit, TS 102 223 v18.3 clauses 5.2 and 9.4: %zu bits naming %u commands, each held to the library\n",
           COMMAND_PROFILE_ROWS, matched);
}

void test_cat_tables(void)
{
    test_defined_lengths();
    test_command_profile();
    test_bip_tables();
    test_commands();
    test_results();
    test_events();
    test_devices();
    test_response_objects();
    test_profile_and_devices();
}
