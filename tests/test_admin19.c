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
 * UrdOS tests: the FCP objects of TS 102 221 v18.4 clause 11.1.1.4 whole (C6, A77, A78), compact
 * and expanded security attributes in CREATE FILE (TS 102 222 v17.1 clause 6.3), TERMINATE DF, EF
 * and CARD USAGE (clauses 6.7 to 6.9, C11), SUSPEND UICC (TS 102 221 v18.4 clause 11.1.22, C9) with
 * EF UMPC (SGP.22 v2.7 and v3.1 clause 3.4.3), DF links and shared PINs (TCA v3.4.1 clauses 8.3.5
 * and 8.5.1, C5), clause 8.3's identifiers, the last applications of TS 31.102 v19.5 clause 5.1.1.1
 * and the test configuration state (Annex N); each write under the power cuts of the stores.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "flash_model.h"
#include "support.h"
#include "../core/src/admin.h"
#include "urdos/atr.h"
#include "urdos/platform.h"

#define ADM1 "0020000A08 3535353535353535"
#define USIM "A0000000871002FF49FF0589"

/* The FCPs this file read, for the outside decoder (results: pySim's FcpTemplate on each). */
static FILE *dump;

/* An answer held to its command's column (urdos/sw_by_command.h), as test_admin.c does. */
static unsigned cmd(const char *hex, const char *name)
{
    unsigned sw = run_hex(hex);

    if (!table_10_16_allows(name, sw)) {
        CHECK(false);
        printf("  %s answered %04X, which its table does not have (%s)\n", name, sw, hex);
    }
    return sw;
}

/* A CREATE FILE (or RESIZE FILE) with its template made from the objects. */
static unsigned with_template(const char *header, const char *objects, const char *name)
{
    static uint8_t inner[300];
    static char hex[700];
    size_t n = hex_bytes(objects, inner, sizeof(inner));
    size_t at = (size_t)snprintf(hex, sizeof(hex), "%s%02X62%02X", header, (unsigned)(n + 2u), (unsigned)n);
    size_t i;

    for (i = 0u; i < n && at + 3u < sizeof(hex); i++) {
        at += (size_t)snprintf(&hex[at], sizeof(hex) - at, "%02X", inner[i]);
    }
    return cmd(hex, name);
}

static unsigned with_resize(const char *objects)
{
    return with_template("80D40000", objects, "RESIZE_FILE");
}

static unsigned create(const char *objects)
{
    return with_template("00E00000", objects, "CREATE_FILE");
}

/* The FCP a SELECT with P2 '04' returns, fetched whole: its length, 0 when none came. */
static size_t fcp_of(const char *select)
{
    unsigned sw = run_hex(select);
    uint8_t le = (uint8_t)(sw & 0xFFu);
    size_t i;

    /* A warning ('62 83', '62 85') comes first; GET RESPONSE with Le '00' then says how much there is ('6C xx'). */
    if ((sw & 0xFF00u) == 0x6200u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, 0x00);
        if ((sw & 0xFF00u) != 0x6C00u) {
            return 0u;
        }
        le = (uint8_t)(sw & 0xFFu);
        sw = 0x6100u;
    }
    if ((sw & 0xFF00u) != 0x6100u || RUN(0x00, 0xC0, 0x00, 0x00, le) != 0x9000u || out_len < 4u) {
        return 0u;
    }
    if (dump != NULL) {
        fprintf(dump, "%s\t", select);
        for (i = 0u; i + 2u < out_len; i++) {
            fprintf(dump, "%02X", out[i]);
        }
        fprintf(dump, "\n");
    }
    return out_len - 2u;
}

/* A data object of a constructed value: where its value begins and how long it is; false when it is not there. */
static bool find(const uint8_t *value, size_t len, uint8_t tag, size_t *at, size_t *n)
{
    size_t i = 0u;

    while (i + 2u <= len) {
        size_t l = value[i + 1u];
        size_t head = 2u;

        if (l == 0x81u && i + 3u <= len) {
            l = value[i + 2u];
            head = 3u;
        }
        if (i + head + l > len) {
            return false;
        }
        if (value[i] == tag) {
            *at = i + head;
            *n = l;
            return true;
        }
        i += head + l;
    }
    return false;
}

static uint32_t number(const uint8_t *p, size_t n)
{
    uint32_t v = 0u;
    size_t i;

    for (i = 0u; i < n; i++) {
        v = (v << 8) | p[i];
    }
    return v;
}

/* The tags of an FCP in their order, the template's value from `out`. */
static size_t tags_of(uint8_t *tags, size_t cap)
{
    size_t start = (out[1] == 0x81u) ? 3u : 2u;
    size_t end = start + ((out[1] == 0x81u) ? out[2] : out[1]);
    size_t i = start;
    size_t count = 0u;

    while (i + 2u <= end && count < cap) {
        size_t l = out[i + 1u];
        size_t head = 2u;

        if (l == 0x81u) {
            l = out[i + 2u];
            head = 3u;
        }
        tags[count++] = out[i];
        i += head + l;
    }
    return count;
}

/*
 * ---- clause 11.1.1.4.6: the twelve objects of the proprietary template, each by its condition ----
 * Second transcription of the table (core/src/fcp.c directory_proprietary is the first): per row, for the MF, a DF, an
 * ADF, a transparent EF and a BER-TLV EF, whether the card writes it (1) or not (0), with the reason in the comment.
 */
static const struct {
    uint8_t tag;
    uint8_t mf, df, adf, ef, ber;
} proprietary_rows[] = {
    { 0x80u, 1, 0, 0, 0, 0 }, /* C1 mandatory for the MF */
    { 0x81u, 0, 0, 1, 0, 0 }, /* C2 optional for ADFs, the build's power figure */
    { 0x82u, 0, 0, 0, 0, 0 }, /* C3 optional for an ADF; 'FF' (no minimum) is its absence (TS 31.122 8.2.3) */
    { 0x83u, 1, 1, 1, 0, 1 }, /* C4 mandatory for BER-TLV, optional for ADF, DF, MF; not for other EFs */
    { 0x84u, 0, 0, 0, 0, 1 }, /* C5 */
    { 0x85u, 0, 0, 0, 0, 1 }, /* C5 */
    { 0x86u, 0, 0, 0, 0, 0 }, /* C6 optional, the test image's BER-TLV EF has no maximum */
    { 0x87u, 1, 1, 1, 0, 0 }, /* C7 mandatory for the MF, optional for any other DF */
    { 0x88u, 0, 0, 0, 0, 0 }, /* C8 only if specific environmental conditions are supported: they are not */
    { 0x89u, 0, 0, 0, 0, 0 }, /* C9 a TS 102 484 secure channel is not requested */
    { 0x8Au, 1, 0, 0, 0, 0 }, /* C9 the MF's test configuration state, Annex N */
    { 0x8Bu, 0, 0, 0, 0, 0 }, /* C9 Table 11.7a2 defines no criterion type */
};

static void check_proprietary(int column, const char *what)
{
    size_t a5 = 0u;
    size_t a5_len = 0u;
    size_t start = (out[1] == 0x81u) ? 3u : 2u;
    size_t i;
    bool has = find(&out[start], out_len - 2u - start, 0xA5u, &a5, &a5_len);

    for (i = 0u; i < sizeof(proprietary_rows) / sizeof(proprietary_rows[0]); i++) {
        uint8_t want = (column == 0) ? proprietary_rows[i].mf
                       : (column == 1) ? proprietary_rows[i].df
                       : (column == 2) ? proprietary_rows[i].adf
                       : (column == 3) ? proprietary_rows[i].ef
                                       : proprietary_rows[i].ber;
        size_t at;
        size_t n;
        bool there = has && find(&out[start + a5], a5_len, proprietary_rows[i].tag, &at, &n);

        if (there != (want != 0u)) {
            CHECK(false);
            printf("  %s: proprietary '%02X' %s\n", what, proprietary_rows[i].tag, there ? "present" : "missing");
        }
    }
}

/* Tables 11.3 and 11.4: the order of the objects; exactly one security attribute. */
static void check_order(bool directory, const char *what)
{
    static const uint8_t dir_order[] = { 0x82u, 0x83u, 0x84u, 0xA5u, 0x8Au, 0x8Bu, 0xC6u, 0x81u };
    static const uint8_t ef_order[] = { 0x82u, 0x83u, 0xA5u, 0x8Au, 0x8Bu, 0x80u, 0x81u, 0x88u };
    const uint8_t *order = directory ? dir_order : ef_order;
    uint8_t tags[16];
    size_t count = tags_of(tags, sizeof(tags));
    size_t pos = 0u;
    unsigned security = 0u;
    size_t i;

    for (i = 0u; i < count; i++) {
        uint8_t t = (tags[i] == 0x8Cu || tags[i] == 0xABu) ? 0x8Bu : tags[i];

        security += (t == 0x8Bu);
        while (pos < 8u && order[pos] != t) {
            pos++;
        }
        if (pos == 8u) {
            CHECK(false);
            printf("  %s: tag '%02X' out of the order of its table\n", what, tags[i]);
            return;
        }
    }
    CHECK_EQ_U(security, 1u);
    /* '81', the total file size (clause 11.1.1.4.2), on every file now. */
    {
        bool total = false;

        for (i = 0u; i < count; i++) {
            total = total || tags[i] == 0x81u;
        }
        CHECK(total);
    }
}

static void test_fcp_objects(void)
{
    size_t at;
    size_t n;
    size_t at2;
    size_t n2;

    fresh();
    CHECK(fcp_of("00 A4 00 04 02 3F00") > 0u);
    check_order(true, "MF");
    check_proprietary(0, "MF");
    /* The MF's '8A' in 'A5' is the test configuration state: inactive in a profile no one asked to activate. */
    CHECK(find(&out[2], out_len - 4u, 0xA5u, &at, &n) && find(&out[2 + at], n, 0x8Au, &at2, &n2) && n2 == 1u && out[2 + at + at2] == 0x00u);
    /* The directory's total file size is at least its available memory (clause 11.1.1.4.2: the files below plus it). */
    {
        size_t am;
        size_t am_len;
        uint32_t room;

        CHECK(find(&out[2 + at], n, 0x83u, &am, &am_len) && am_len >= 2u);
        room = number(&out[2 + at + am], am_len);
        CHECK_EQ_U(room, urdos_fs_room(card.fs));
        CHECK(find(&out[2], out_len - 4u, 0x81u, &at2, &n2) && n2 >= 2u);
        CHECK(number(&out[2 + at2], n2) > room);
        CHECK_EQ_U(number(&out[2 + at2], n2), urdos_fs_total_size(card.fs, tree.mf));
    }
    CHECK(fcp_of("00 A4 00 04 02 7F10") > 0u);
    check_order(true, "DF TELECOM");
    check_proprietary(1, "DF TELECOM");
    CHECK(fcp_of("00 A4 04 04 0C " USIM) > 0u);
    check_order(true, "ADF USIM");
    check_proprietary(2, "ADF USIM");
    /* '81' application power consumption: the lowest class, the card's most in mA (EF UMPC's figure), no frequency. */
    CHECK(find(&out[2], out_len - 4u, 0xA5u, &at, &n) && find(&out[2 + at], n, 0x81u, &at2, &n2) && n2 == 3u);
    CHECK_EQ_U(out[2 + at + at2 + 1u], urdos_build_features.max_power_ma);
    CHECK_EQ_U(out[2 + at + at2 + 2u], 0xFFu);
    CHECK(!find(&out[2 + at], n, 0x82u, &at2, &n2)); /* no minimum clock frequency: the object left out (clause 11.1.1.4.6.3) */
    CHECK(fcp_of("00 A4 00 04 02 6F07") > 0u);
    check_order(false, "EF IMSI");
    check_proprietary(3, "EF IMSI");
    /* An EF's total: its body ('80') and its 32 octets of node. */
    CHECK(find(&out[2], out_len - 4u, 0x80u, &at, &n) && find(&out[2], out_len - 4u, 0x81u, &at2, &n2));
    CHECK_EQ_U(number(&out[2 + at2], n2), number(&out[2 + at], n) + 32u);
    fresh_with(TEST_IMAGE_BERTLV);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000u);
    CHECK(fcp_of("00 A4 00 04 02 6FF1") > 0u);
    check_order(false, "EF BER-TLV");
    check_proprietary(4, "EF BER-TLV");
}

/* ---- CREATE FILE with '8C' and 'AB' (TS 102 222 v17.1 Tables 3 and 4) ---- */
static void test_own_attributes(void)
{
    uint8_t rule[URDOS_OWN_RULE_MAX];
    size_t len = 0u;
    urdos_node made;
    static const uint8_t compact_rule[] = { 0x80, 0x01, 0x02, 0xA4, 0x06, 0x83, 0x01, 0x01, 0x95, 0x01, 0x08, 0x80, 0x01, 0x01, 0x90, 0x00 };

    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    /* Compact: READ always, nothing else (Example 1 of clause 9.2.5). */
    CHECK_EQ_U(create("82024121 83026F31 8A0105 8C020100 800104"), 0x9000u);
    CHECK_EQ_U(cmd("00B0000004", "READ_BINARY"), 0x9000u);
    CHECK_EQ_U(cmd("00D6000001 00", "UPDATE_BINARY"), 0x6982u);
    CHECK(fcp_of("00 A4 00 04 02 6F31") > 0u);
    {
        size_t at;
        size_t n;

        CHECK(find(&out[2], out_len - 4u, 0x8Cu, &at, &n) && n == 2u && out[2 + at] == 0x01u && out[3 + at] == 0x00u);
        CHECK(!find(&out[2], out_len - 4u, 0x8Bu, &at, &n));
    }
    /* Example 2: UPDATE by the user PIN, READ always; the PIN is the application PIN of the directory (PIN Appl 1). */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(create("82024121 83026F32 8A0105 8C03031000 800104"), 0x9000u);
    made = card.sel.ef;
    CHECK(urdos_fs_own_rule(card.fs, made, rule, sizeof(rule), &len));
    CHECK(len == sizeof(compact_rule) && memcmp(rule, compact_rule, len) == 0);
    /* Expanded: READ always, UPDATE never. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(create("82024121 83026F33 8A0105 AB0A80010190008001029700 800104"), 0x9000u);
    CHECK_EQ_U(cmd("00B0000004", "READ_BINARY"), 0x9000u);
    CHECK_EQ_U(cmd("00D6000001 00", "UPDATE_BINARY"), 0x6982u);
    CHECK(fcp_of("00 A4 00 04 02 6F33") > 0u);
    {
        size_t at;
        size_t n;

        CHECK(find(&out[2], out_len - 4u, 0xABu, &at, &n) && n == 10u && out[2 + at] == 0x80u);
    }
    /* '8B' with SE IDs (Table 9.0c, row C3): made, and its FCP shows the pairs in their order; an odd length refused. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(create("82024121 83026F38 8A0105 8B066F06 0001 0102 800104"), 0x9000u);
    CHECK(fcp_of("00 A4 00 04 02 6F38") > 0u);
    {
        size_t at;
        size_t n;

        CHECK(find(&out[2], out_len - 4u, 0x8Bu, &at, &n) && n == 6u && out[2 + at + 2u] == 0x00u && out[2 + at + 4u] == 0x01u);
    }
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(create("82024121 83026F39 8A0105 8B056F06000101 800104"), 0x6A80u);
    /* Malformed: an SC byte short, a rule without its SC_DO, a lone SC_DO, no AM bit at all: '6A 80'. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(create("82024121 83026F34 8A0105 8C020310 800104"), 0x6A80u);
    CHECK_EQ_U(create("82024121 83026F34 8A0105 AB03800101 800104"), 0x6A80u);
    CHECK_EQ_U(create("82024121 83026F34 8A0105 AB029000 800104"), 0x6A80u);
    CHECK_EQ_U(create("82024121 83026F34 8A0105 8C0100 800104"), 0x6A80u);
    CHECK_EQ_U(create("82024121 83026F34 8A0105 8C00 800104"), 0x6A80u);
    /* A DF with its own rule: CREATE FILE in it goes by that rule. */
    CHECK_EQ_U(create("82027821 83025F31 8A0105 AB0580010690 00 81020100 C603900100"), 0x9000u);
    CHECK_EQ_U(create("82024121 83026F35 8A0105 8B036F0601 800102"), 0x9000u);
    /* Deleted with its file: the object goes, its entry is taken again (fs.c); no entry left: '6A 84'. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    {
        uint16_t objects = card.fs->object_count;
        unsigned made_count = 0u;
        char fcp[96];

        CHECK_EQ_U(create("82024121 83026F36 8A0105 8C03410000 800102"), 0x9000u);
        made = card.sel.ef;
        CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
        CHECK_EQ_U(cmd("00E4000002 6F36", "DELETE_FILE"), 0x9000u);
        CHECK_EQ_U(urdos_fs_object_find(card.fs, URDOS_OBJECT_SECURITY, made), URDOS_OBJECT_NONE);
        CHECK_EQ_U(create("82024121 83026F37 8A0105 8C03410000 800102"), 0x9000u);
        CHECK_EQ_U(card.fs->object_count, objects + 1u);
        /* Until the table of objects is full: then the file is not made either. */
        while (made_count < 64u) {
            unsigned sw;

            CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
            (void)snprintf(fcp, sizeof(fcp), "82024121 83026E%02X 8A0105 8C03410000 800101", made_count);
            sw = create(fcp);
            if (sw != 0x9000u) {
                CHECK_EQ_U(sw, 0x6A84u);
                (void)snprintf(fcp, sizeof(fcp), "00A4000C026E%02X", made_count);
                CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
                CHECK_EQ_U(run_hex(fcp), 0x6A82u);
                break;
            }
            made_count++;
        }
        CHECK_EQ_U(card.fs->object_count, card.fs->object_capacity);
        /*
         * Row A138: the limit is the entries of the table the image gave the profile, not its memory. The
         * refused file leaves no node and takes no memory; a file whose rule is referenced ('8B') takes
         * no entry and is made on the full table; an entry a deletion gives back is the next file's.
         */
        {
            uint16_t nodes = card.fs->node_count;
            uint32_t room = urdos_fs_room(card.fs);

            CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
            CHECK_EQ_U(create("82024121 83026DF0 8A0105 AB0580010190 00 800101"), 0x6A84u);
            CHECK_EQ_U(card.fs->node_count, nodes);
            CHECK_EQ_U(urdos_fs_room(card.fs), room);
            CHECK_EQ_U(run_hex("00A4000C026DF0"), 0x6A82u);
            CHECK_EQ_U(create("82024121 83026DF1 8A0105 8B036F0601 800101"), 0x9000u);
            CHECK_EQ_U(card.fs->object_count, card.fs->object_capacity);
            CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
            CHECK_EQ_U(cmd("00E4000002 6E00", "DELETE_FILE"), 0x9000u);
            CHECK_EQ_U(create("82024121 83026DF0 8A0105 AB0580010190 00 800101"), 0x9000u);
            CHECK_EQ_U(card.fs->object_count, card.fs->object_capacity);
        }
    }
}

/*
 * ---- clause 6.2: what may follow '85' or 'A5' in CREATE FILE and RESIZE FILE (row A137) ---- An object of
 * the command's table that has not come is taken ('88' of Table 4, '80' and '81' of Table 17), one that has is
 * refused, any other well-formed object skipped; a malformed one, or any object without '85' or 'A5', '6A 80'.
 */
static void test_after_proprietary(void)
{
    static const char *const refused_ef[] = {
        /* the objects of Table 4 a second time, '84' (an ADF's only), a second '85' or 'A5' */
        "800104 8500 800104", "800104 A500 82024121", "800104 8500 83026F53", "800104 8500 8A0105", "800104 8500 8B036F0601",
        "800104 8500 8C020100", "800104 8500 AB0580010190 00", "800104 8500 8401A0", "800104 8500 A500", "800104 A500 8500",
        /* '88' twice, in its place and after 'A5' or both after it */
        "800104 880158 A500 880160", "800104 A500 880158 880160",
        /* malformed: a length past the end, no length, a two-octet tag numbered zero, a tag of four octets */
        "800104 8500 870501", "800104 8500 87", "800104 8500 9F800100", "800104 8500 9F000100", "800104 8500 9F81810100",
        /* no '85' or 'A5': nothing follows the table's objects */
        "800104 870101", "800104 880158 870101",
    };
    urdos_file_info info;
    char fcp[128];
    size_t i;

    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    /* Table 4 with '88' after 'A5': the SFI the one given, the filling pattern of 'A5' in the file. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(create("82024121 83026F51 8A0105 8B036F0601 800104 A504C10255AA 880158"), 0x9000u);
    CHECK(urdos_fs_info(card.fs, card.sel.ef, &info) && info.sfi_mode == URDOS_SFI_EXPLICIT && info.sfi == 0x0Bu);
    CHECK_EQ_U(cmd("00B0000004", "READ_BINARY"), 0x9000u);
    CHECK(out_len == 6u && out[0] == 0x55u && out[1] == 0xAAu && out[3] == 0xAAu);
    /* '88' with no value after '85': no SFI; an ISO/IEC object with a tag of one octet and one of two after it: skipped. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(create("82024121 83026F52 8A0105 8B036F0601 800104 8500 8800 870101 5F2D02656E"), 0x9000u);
    CHECK(urdos_fs_info(card.fs, card.sel.ef, &info) && info.sfi_mode == URDOS_SFI_NONE && info.size == 4u);
    /* An object of another table ('C6', '81' of Table 3) after 'A5' is no object of Table 4: skipped. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(create("82024121 83026F54 8A0105 8B036F0601 800104 A500 C603900100 81020100 DF2001FF"), 0x9000u);
    CHECK(urdos_fs_info(card.fs, card.sel.ef, &info) && info.sfi_mode == URDOS_SFI_FROM_FID);
    for (i = 0u; i < sizeof(refused_ef) / sizeof(refused_ef[0]); i++) {
        (void)snprintf(fcp, sizeof(fcp), "82024121 83026F53 8A0105 8B036F0601 %s", refused_ef[i]);
        CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
        if (create(fcp) != 0x6A80u) {
            CHECK(false);
            printf("  CREATE FILE with %s taken\n", refused_ef[i]);
        }
        CHECK_EQ_U(run_hex("00A4000C026F53"), 0x6A82u);
    }
    /* A DF: '88' (not Table 3's) after '85' skipped; before it refused; '84' after it refused (its place is before '8A'). */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(create("82027821 83025F51 8A0105 8B032F0605 81020100 C603900100 8500 880158"), 0x9000u);
    CHECK(urdos_fs_info(card.fs, card.sel.df, &info) && info.kind == URDOS_FILE_DF);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(create("82027821 83025F52 8A0105 8B032F0605 81020100 C603900100 880158 8500"), 0x6A80u);
    CHECK_EQ_U(create("82027821 83025F52 8A0105 8B032F0605 81020100 C603900100 8500 8401A0"), 0x6A80u);
    CHECK_EQ_U(create("82027821 83025F52 8A0105 8B032F0605 81020100 C603900100 8500 C603900100"), 0x6A80u);
    CHECK_EQ_U(run_hex("00A4000C025F52"), 0x6A82u);

    /* RESIZE FILE: an ISO/IEC object after 'A5' skipped, the pattern of 'A5' taken. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(with_resize("83026F51 800108 A504C202BEEF 870101"), 0x9000u);
    CHECK(urdos_fs_info(card.fs, card.sel.ef, &info) && info.size == 8u);
    CHECK_EQ_U(cmd("00B0000008", "READ_BINARY"), 0x9000u);
    CHECK(out_len == 10u && out[3] == 0xAAu && out[4] == 0xBEu && out[5] == 0xEFu && out[6] == 0xBEu);
    /* '80' after 'A5' taken; a second '80', a second '85', '83' again, a malformed object, an object without '85': refused. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(with_resize("83026F51 A500 80010A"), 0x9000u);
    CHECK(urdos_fs_info(card.fs, card.sel.ef, &info) && info.size == 10u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(with_resize("83026F51 80010C A500 80010C"), 0x6A80u);
    CHECK_EQ_U(with_resize("83026F51 80010C 8500 8500"), 0x6A80u);
    CHECK_EQ_U(with_resize("83026F51 80010C 8500 83026F51"), 0x6A80u);
    CHECK_EQ_U(with_resize("83026F51 80010C 8500 870501"), 0x6A80u);
    CHECK_EQ_U(with_resize("83026F51 80010C 870101"), 0x6A80u);
    /* A malformed 'A5' (Table 18, note 1: 'C1' and 'C2' not both) before an object that is skipped: refused. */
    CHECK_EQ_U(with_resize("83026F51 80010C A506C10155C20155 870101"), 0x6A80u);
    /* '81' after 'A5' is taken as '81': on an EF refused as in its place (Table 17: only for the MF, a DF or an ADF). */
    CHECK_EQ_U(with_resize("83026F51 80010C A500 81020100"), 0x6A80u);
    CHECK(urdos_fs_info(card.fs, urdos_fs_child(card.fs, card.sel.df, 0x6F51u), &info) && info.size == 10u);
    /* Before '85' or 'A5' the order of Table 17: '80' after '81' refused, where '81' then '80' after 'A5' goes on. */
    CHECK_EQ_U(run_hex("00A4000C023F00"), 0x9000u);
    CHECK_EQ_U(with_resize("83027F4A 81020100 800104"), 0x6A80u);
    CHECK_EQ_U(with_resize("83027F4A 81020100 8500 800104"), 0x6985u);
    CHECK_EQ_U(with_resize("83027F4A 81020100 8500 81020100"), 0x6A80u);
    CHECK_EQ_U(with_resize("83027F4A 800104 8500 800104"), 0x6A80u);
    CHECK_EQ_U(with_resize("83027F4A 8500 9F81"), 0x6A80u);
}

/*
 * ---- clause 6.4.1 and its NOTE 2: a shareable DF is deleted whatever its files are current on (A141) ----
 * Only an ADF another channel has as its application refuses it (clause 6.4.1, test_admin.c); a not-shareable
 * DF current on another channel is refused, and so is one with a not-shareable file of its tree current there.
 */
static void test_shareable_df(void)
{
    urdos_file_info info;
    urdos_node dftest;
    urdos_node held;

    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    dftest = card.sel.df;
    /* A shareable DF ('78') whose own rule grants DELETE FILE (self) and the creations, a not-shareable EF ('01') in it. */
    CHECK_EQ_U(create("82027821 83025F41 8A0105 AB0580017E9000 81020100 C603900100"), 0x9000u);
    CHECK(urdos_fs_info(card.fs, card.sel.df, &info) && (info.flags & URDOS_FILE_SHAREABLE) != 0u);
    CHECK_EQ_U(create("82020121 83026F41 8A0105 AB0580010190 00 800104"), 0x9000u);
    held = card.sel.ef;
    CHECK(urdos_fs_info(card.fs, held, &info) && (info.flags & URDOS_FILE_SHAREABLE) == 0u);
    /* Channel 1 has the EF current; channel 0 deletes the DF from DFTEST. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001") & 0xFF00u, 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C025F41"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C026F41"), 0x9000u);
    CHECK_EQ_U(run_hex("01B0000001"), 0x9000u);
    CHECK_EQ_U(cmd("00E4000002 5F41", "DELETE_FILE"), 0x9000u);
    CHECK(urdos_fs_child(card.fs, dftest, 0x5F41u) == URDOS_NODE_NONE && !urdos_fs_info(card.fs, held, &info));
    /* Channel 1 in the DF's parent with no EF. */
    CHECK(card.channels[1].df == dftest && card.channels[1].ef == URDOS_NODE_NONE);
    CHECK_EQ_U(run_hex("01B0000001"), 0x6986u);
    CHECK_EQ_U(run_hex("01A4000C026F03"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C025F41"), 0x6A82u);

    /* A not-shareable DF ('38') inside a shareable one, current on channel 1: the shareable one is deleted. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(create("82027821 83025F42 8A0105 AB0580017E9000 81020100 C603900100"), 0x9000u);
    CHECK_EQ_U(create("82023821 83025F43 8A0105 AB0580017E9000 81020100 C603900100"), 0x9000u);
    CHECK(urdos_fs_info(card.fs, card.sel.df, &info) && (info.flags & URDOS_FILE_SHAREABLE) == 0u);
    CHECK_EQ_U(run_hex("00A4000C023F00"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C025F42"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C025F43"), 0x9000u);
    CHECK_EQ_U(cmd("00E4000002 5F42", "DELETE_FILE"), 0x9000u);
    CHECK(card.channels[1].df == dftest && card.channels[1].ef == URDOS_NODE_NONE);

    /* A not-shareable DF current on channel 1: '69 00' while it is, deleted once channel 1 has left it. */
    CHECK_EQ_U(create("82023821 83025F44 8A0105 AB0580017E9000 81020100 C603900100"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C025F44"), 0x9000u);
    CHECK_EQ_U(cmd("00E4000002 5F44", "DELETE_FILE"), 0x6900u);
    CHECK_EQ_U(run_hex("00A4000C025F44"), 0x6985u);
    CHECK_EQ_U(run_hex("01A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(cmd("00E4000002 5F44", "DELETE_FILE"), 0x9000u);

    /* A not-shareable DF with a not-shareable EF of a shareable DF in it current on channel 1: refused (NOTE 2 is a shareable DF's). */
    CHECK_EQ_U(create("82023821 83025F45 8A0105 AB0580017E9000 81020100 C603900100"), 0x9000u);
    CHECK_EQ_U(create("82027821 83025F46 8A0105 AB0580017E9000 81020100 C603900100"), 0x9000u);
    CHECK_EQ_U(create("82020121 83026F46 8A0105 AB0580010190 00 800104"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C023F00"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C025F45"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C025F46"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C026F46"), 0x9000u);
    CHECK_EQ_U(cmd("00E4000002 5F45", "DELETE_FILE"), 0x6900u);
    CHECK_EQ_U(run_hex("01B0000001"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C023F00"), 0x9000u);
    CHECK_EQ_U(cmd("00E4000002 5F45", "DELETE_FILE"), 0x9000u);
    CHECK_EQ_U(run_hex("0070800100"), 0x9000u);
}

/* ---- clause 8.3 in CREATE FILE ---- */
static void test_identifiers(void)
{
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    /* The parent's own identifier, a child of the grandparent (the MF's EF ICCID), a DF beside the parent: '6A 89'. */
    CHECK_EQ_U(create("82024121 83027F4A 8A0105 8B036F0601 800102"), 0x6A89u);
    CHECK_EQ_U(create("82024121 83022FE2 8A0105 8B036F0601 800102"), 0x6A89u);
    /* A child of a DF beside the new file. */
    CHECK_EQ_U(create("82027821 83025F41 8A0105 8B036F0601 81020100 C603900100"), 0x9000u);
    CHECK_EQ_U(create("82024121 83026F41 8A0105 8B036F0601 800102"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(create("82024121 83026F41 8A0105 8B036F0601 800102"), 0x6A89u);
    /* And in the DF, a FID the DF itself has, or one of the files beside the DF. */
    CHECK_EQ_U(run_hex("00A4000C025F41"), 0x9000u);
    CHECK_EQ_U(create("82024121 83025F41 8A0105 8B036F0601 800102"), 0x6A89u);
    CHECK_EQ_U(create("82024121 83026F03 8A0105 8B036F0601 800102"), 0x6A89u);
    /* Another identifier is no conflict. */
    CHECK_EQ_U(create("82024121 83026F42 8A0105 8B036F0601 800102"), 0x9000u);
    /* At the fs level the same relations, each once (urdos_fs_fid_collides). */
    CHECK(urdos_fs_fid_collides(card.fs, tree.mf, 0x2FE2u));
    CHECK(!urdos_fs_fid_collides(card.fs, tree.mf, 0x2FE9u));
    CHECK(!urdos_fs_fid_collides(card.fs, tree.usim, 0x7F10u)); /* an ADF has no neighbours */
}

/* ---- TERMINATE EF, DF and CARD USAGE (Tables 10 to 15) ---- */
static void test_terminate(void)
{
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    /* An EF whose rule grants READ, UPDATE, TERMINATE and DELETE FILE (b1, b2, b6, b7). */
    CHECK_EQ_U(create("82024121 83026F51 8A0105 AB0580016390 00 800104"), 0x9000u);
    CHECK_EQ_U(cmd("00E8010000", "TERMINATE_EF"), 0x6B00u);
    CHECK_EQ_U(cmd("00E8000001 00", "TERMINATE_EF"), 0x6700u);
    CHECK_EQ_U(cmd("00E80000", "TERMINATE_EF"), 0x9000u);
    CHECK_EQ_U(cmd("00B0000004", "READ_BINARY"), 0x6900u);
    CHECK_EQ_U(cmd("00D6000001 00", "UPDATE_BINARY"), 0x6900u);
    CHECK_EQ_U(cmd("00E80000", "TERMINATE_EF"), 0x6900u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(cmd("00A4000C026F51", "SELECT"), 0x6285u);
    CHECK(fcp_of("00 A4 00 04 02 6F51") > 0u);
    {
        size_t at;
        size_t n;

        CHECK(find(&out[2], out_len - 4u, 0x8Au, &at, &n) && n == 1u && out[2 + at] == 0x0Cu);
    }
    /* ACTIVATE FILE takes nothing out of the termination state. */
    CHECK(cmd("00440000", "ACTIVATE_FILE") != 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(cmd("00E4000002 6F51", "DELETE_FILE"), 0x9000u);
    /* No EF selected; a rule without TERMINATE. */
    CHECK_EQ_U(cmd("00E80000", "TERMINATE_EF"), 0x6986u);
    CHECK_EQ_U(create("82024121 83026F52 8A0105 AB0580014390 00 800104"), 0x9000u);
    CHECK_EQ_U(cmd("00E80000", "TERMINATE_EF"), 0x6982u);

    /* A DF whose rule grants everything; an EF in it. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(create("82027821 83025F51 8A0105 AB0580017F90 00 81020100 C603900100"), 0x9000u);
    CHECK_EQ_U(create("82024121 83026F53 8A0105 AB0580016390 00 800104"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C025F51"), 0x9000u);
    CHECK_EQ_U(cmd("00E6000100", "TERMINATE_DF"), 0x6B00u);
    CHECK_EQ_U(cmd("00E60000", "TERMINATE_DF"), 0x9000u);
    CHECK_EQ_U(cmd("80F20000 00", "STATUS") & 0xFF00u, 0x6900u);
    CHECK_EQ_U(create("82024121 83026F54 8A0105 8B036F0601 800102"), 0x6900u);
    CHECK_EQ_U(cmd("00A4000C026F53", "SELECT"), 0x6900u);
    CHECK_EQ_U(cmd("00E60000", "TERMINATE_DF"), 0x6900u);
    /* Nor DELETE FILE of a file of its subtree; the DF itself goes below. */
    CHECK_EQ_U(cmd("00E4000002 6F53", "DELETE_FILE"), 0x6900u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(cmd("00A4000C025F51", "SELECT"), 0x6285u);
    CHECK_EQ_U(cmd("00A4080C047F4A5F51", "SELECT"), 0x6285u);
    CHECK_EQ_U(cmd("00A4080C067F4A5F516F53", "SELECT"), 0x6900u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(cmd("00E4000002 5F51", "DELETE_FILE"), 0x9000u);
    /* A DF whose rule grants all but TERMINATE (b6): '69 82'. */
    CHECK_EQ_U(create("82027821 83025F52 8A0105 AB0580015F9000 81020100 C603900100"), 0x9000u);
    CHECK_EQ_U(cmd("00E60000", "TERMINATE_DF"), 0x6982u);
    /* RESIZE FILE of a terminated EF: '69 00'. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(create("82024121 83026F55 8A0105 AB0580016390 00 800104"), 0x9000u);
    CHECK_EQ_U(cmd("00E80000", "TERMINATE_EF"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(with_resize("83026F55 800102"), 0x6900u);
    /* The MF: TERMINATE CARD USAGE's, not TERMINATE DF's. */
    CHECK_EQ_U(run_hex("00A4000C023F00"), 0x9000u);
    CHECK_EQ_U(cmd("00E60000", "TERMINATE_DF"), 0x6900u);
}

/* The MF's rule given TERMINATE CARD USAGE: its EF.ARR record with an AM_DO '84' naming 'FE' (clause 9.2.2). */
static bool grant_card_usage(void)
{
    urdos_file_info mf;
    urdos_file_info arr;
    uint8_t record[URDOS_RECORD_LENGTH_MAX];
    urdos_node node;
    size_t at;
    static const uint8_t grant[] = { 0x84u, 0x01u, 0xFEu, 0x90u, 0x00u };

    if (!urdos_fs_info(&ref_fs, tree.mf, &mf) || (node = urdos_access_arr(&ref_fs, tree.mf)) == URDOS_NODE_NONE ||
        !urdos_fs_info(&ref_fs, node, &arr) || !urdos_fs_read_record(&ref_fs, node, mf.arr_record, record)) {
        return false;
    }
    for (at = 0u; at < arr.record_length && record[at] != 0xFFu; at++) {
    }
    if (at + sizeof(grant) > arr.record_length) {
        return false;
    }
    memcpy(&record[at], grant, sizeof(grant));
    test_work_begins();
    {
        bool ok = urdos_fs_write_record(&ref_fs, node, mf.arr_record, record);

        test_work_ends();
        return ok;
    }
}

static void test_terminate_card_usage(test_backing backing)
{
    fresh_on(backing, 0u);
    CHECK_EQ_U(cmd("00FE0100", "TERMINATE_CARD_USAGE"), 0x6B00u);
    CHECK_EQ_U(cmd("00FE0000", "TERMINATE_CARD_USAGE"), 0x6982u);
    CHECK(grant_card_usage());
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000u);
    CHECK_EQ_U(cmd("00FE0000", "TERMINATE_CARD_USAGE"), 0x9000u);
    /* "an implicit selection of the MF"; then "no other than the STATUS command". */
    CHECK_EQ_U(card.sel.df, tree.mf);
    CHECK_EQ_U(card.sel.adf, URDOS_NODE_NONE);
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x0C, 0x00), 0x9000u);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x6E00u);
    CHECK_EQ_U(run_hex("00 B0 00 00 01"), 0x6E00u);
    CHECK_EQ_U(run_hex(ADM1), 0x6E00u);
    CHECK_EQ_U(run_hex("00FE0000"), 0x6E00u);
    /* Irreversible: after a power cycle the same. */
    if (backing != TEST_ON_BUFFER) {
        CHECK(power_cycle());
        CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x6E00u);
        CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x0C, 0x00), 0x9000u);
        CHECK(urdos_card_usage_terminated(&card));
    }
}

/* The power cut at each flash operation of one command, in the three styles: the state before or after, never between. */
static void cut_each(test_backing backing, void (*prepare)(void), const char *setup, const char *command, bool (*before)(void),
                     bool (*after)(void), const char *what)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned long total;
    unsigned long cut;
    unsigned s;
    unsigned olds = 0u;
    unsigned news = 0u;

    fresh_on(backing, 0u);
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    if (prepare != NULL) {
        prepare();
    }
    CHECK(power_cycle());
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    if (setup != NULL) {
        CHECK_EQ_U(run_hex(setup), 0x9000u);
    }
    card_flash.ops = 0u;
    (void)run_hex(command);
    total = card_flash.ops;
    CHECK(after());
    for (s = 0u; s < 3u; s++) {
        for (cut = 1u; cut <= total; cut++) {
            memcpy(card_flash.bytes, image, card_flash.api.size);
            if (!power_cycle()) {
                CHECK(false);
                return;
            }
            (void)run_hex(ADM1);
            if (setup != NULL) {
                (void)run_hex(setup);
            }
            card_flash.ops = 0u;
            card_flash.cut_at = cut;
            card_flash.style = styles[s];
            card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
            (void)run_hex(command);
            card_flash.cut_at = 0u;
            if (!power_cycle()) {
                CHECK(false);
                printf("  %s: the card did not start after a cut at operation %lu\n", what, cut);
                return;
            }
            if (before()) {
                olds++;
            } else if (after()) {
                news++;
            } else {
                CHECK(false);
                printf("  %s: a cut at operation %lu (style %u) left neither the state before nor the one after\n", what, cut, s);
            }
            CHECK(!card_flash.violation);
        }
    }
    printf("%s on the %s: the power cut at each of %lu flash operations in 3 styles: %u times as before, %u times whole\n", what,
           test_backing_name(backing), total, olds, news);
}

/* An EF of the MF that TERMINATE EF may terminate: its own rule grants READ, UPDATE, TERMINATE and DELETE FILE. */
static void make_terminable(void)
{
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000u);
    CHECK_EQ_U(create("82024121 83022F51 8A0105 AB058001639000 800104"), 0x9000u);
}

static bool lcs_is(uint8_t lcs)
{
    urdos_file_info info;
    urdos_node node = urdos_fs_child(card.fs, urdos_fs_mf(card.fs), 0x2F51u);

    return node != URDOS_NODE_NONE && urdos_fs_info(card.fs, node, &info) && info.lcs == lcs;
}

static bool iccid_active(void)
{
    return lcs_is(0x05u);
}

static bool iccid_terminated(void)
{
    return lcs_is(0x0Cu);
}


/* ---- SUSPEND UICC (clause 11.1.22) ---- */
static uint8_t token[8];

static unsigned suspend(const char *durations)
{
    char hex[64];
    unsigned sw;

    (void)snprintf(hex, sizeof(hex), "80 76 00 00 04 %s", durations);
    sw = run_hex(hex);
    /* A case 4 command over T = 0: '61 0A', then GET RESPONSE (TS 102 221 v18.4 clause 7.3.1.1.4). */
    if ((sw & 0xFF00u) == 0x6100u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    }
    if (!table_10_16_allows("SUSPEND_UICC", sw)) {
        CHECK(false);
        printf("  SUSPEND_UICC answered %04X (%s)\n", sw, hex);
    }
    if (sw == 0x9000u && out_len == 12u) {
        memcpy(token, &out[2], sizeof(token));
    }
    return sw;
}

static unsigned resume(const uint8_t with[8])
{
    uint8_t apdu[13] = { 0x80u, 0x76u, 0x01u, 0x00u, 0x08u };
    unsigned sw;

    memcpy(&apdu[5], with, 8u);
    sw = run(apdu, sizeof(apdu));
    if (!table_10_16_allows("SUSPEND_UICC", sw)) {
        CHECK(false);
        printf("  SUSPEND UICC (resume) answered %04X\n", sw);
    }
    return sw;
}

static bool status_stored(void)
{
    return urdos_fs_child(&test_card_platform()->fs, urdos_fs_mf(&test_card_platform()->fs), URDOS_PLATFORM_SUSPENDED_FID) !=
           URDOS_NODE_NONE;
}

static bool status_absent(void)
{
    return !status_stored();
}

static void test_suspend(test_backing backing)
{
    uint8_t wrong[8];
    uint8_t pins[sizeof(card.pin_verified)];
    urdos_node ef;
    urdos_node adf;

    fresh_on(backing, 0u);
    CHECK(urdos_build_features.uicc_suspension);
    /* EF UMPC says so: byte 3, b2 (clause 13.6), as the installation settles it. */
    CHECK_EQ_U(cmd("80 76 02 00 04 00 0A 01 05", "SUSPEND_UICC"), 0x6B00u);
    CHECK_EQ_U(cmd("80 76 00 01 04 00 0A 01 05", "SUSPEND_UICC"), 0x6B00u);
    CHECK_EQ_U(cmd("80 76 00 00 03 00 0A 01", "SUSPEND_UICC"), 0x6700u);
    CHECK_EQ_U(cmd("80 76 01 00 07 00 0A 01 05 00 00 00", "SUSPEND_UICC"), 0x6700u);
    /* A unit Table of clause 11.1.22.2.3 does not have; a minimum above the maximum: '6A 80'. */
    CHECK_EQ_U(suspend("05 01 05 01"), 0x6A80u);
    CHECK_EQ_U(suspend("01 05 00 0A"), 0x6A80u);
    /* A minimum of 31 days: more than this card accepts, '98 64'. */
    CHECK_EQ_U(suspend("03 1F 04 05"), 0x9864u);
    /* Nothing to resume: '69 85'. */
    memset(wrong, 0x5A, sizeof(wrong));
    CHECK_EQ_U(resume(wrong), 0x6985u);
    /* During a proactive session, or with a BIP channel: '69 85'. */
    card.proactive.state = 1u;
    CHECK_EQ_U(suspend("00 0A 01 05"), 0x6985u);
    card.proactive.state = 0u;
    card.ipae.channel = 1u;
    CHECK_EQ_U(suspend("00 0A 01 05"), 0x6985u);
    card.ipae.channel = 0u;
    /* S's N12 (a): a toolkit applet's BIP channel, or its OPEN CHANNEL not yet answered, holds it off too. */
    card.toolkit.channel_owner[2] = URDOS_TK_OWNER_ENTRY(3u);
    CHECK_EQ_U(suspend("00 0A 01 05"), 0x6985u);
    card.toolkit.channel_owner[2] = 0u;
    card.toolkit.session[3].opened = 1u;
    CHECK_EQ_U(suspend("00 0A 01 05"), 0x6985u);
    card.toolkit.session[3].opened = 0u;
    /*
     * Agreed by S: a card whose ATR offers LSIs supports LSEs and does not suspend
     * (TS 102 221 v18.4 clause 11.1.22.1): '69 85'; T = 1 alone changes nothing.
     */
    card.interfaces = (uint8_t)(URDOS_ATR_T1 | URDOS_ATR_LSI);
    CHECK_EQ_U(suspend("00 0A 01 05"), 0x6985u);
    card.interfaces = (uint8_t)URDOS_ATR_T1;
    CHECK_EQ_U(suspend("03 1F 04 05"), 0x9864u);
    card.interfaces = 0u;

    /* A state worth keeping: the USIM, an EF with its record pointer, the PIN verified. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000u);
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0B"), 0x9000u);
    CHECK_EQ_U(run_hex("00 B2 00 02 14"), 0x9000u);
    CHECK_EQ_U(run_hex("00 B2 00 02 14"), 0x9000u);
    ef = card.sel.ef;
    adf = card.sel.adf;
    /* The maximum above the ceiling: the ceiling, 30 days. */
    CHECK_EQ_U(suspend("00 0A 04 05"), 0x9000u);
    CHECK(out[0] == 0x03u && out[1] == 0x1Eu);
    CHECK_EQ_U(suspend("00 0A 01 05"), 0x9000u);
    CHECK(out[0] == 0x01u && out[1] == 0x05u);
    CHECK(status_stored());
    /* Power off and on: SELECT, READ BINARY, READ RECORD, TERMINAL CAPABILITY keep it; a wrong token: '69 82' and gone. */
    CHECK(power_cycle());
    CHECK_EQ_U(card.sel.adf, URDOS_NODE_NONE);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x9000u);
    CHECK_EQ_U(run_hex("00 B0 00 00 01"), 0x9000u);
    CHECK(status_stored());
    memcpy(wrong, token, sizeof(wrong));
    wrong[7] ^= 0x01u;
    CHECK_EQ_U(resume(wrong), 0x6982u);
    CHECK_EQ_U(resume(token), 0x6985u);
    CHECK(!status_stored());

    /* Again, and resumed: the state is the one before the suspension. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000u);
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0B"), 0x9000u);
    CHECK_EQ_U(run_hex("00 B2 00 02 14"), 0x9000u);
    CHECK_EQ_U(run_hex("00 B2 00 02 14"), 0x9000u);
    memcpy(pins, card.pin_verified, sizeof(pins));
    CHECK_EQ_U(suspend("00 0A 01 05"), 0x9000u);
    CHECK(power_cycle());
    CHECK(memcmp(pins, card.pin_verified, sizeof(pins)) != 0); /* a new card session verified nothing */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x9000u);
    CHECK_EQ_U(resume(token), 0x9000u);
    CHECK_EQ_U(card.sel.adf, adf);
    CHECK_EQ_U(card.sel.ef, ef);
    CHECK_EQ_U(card.sel.record, 2u);
    CHECK(memcmp(pins, card.pin_verified, sizeof(pins)) == 0); /* ADM1 verified again */
    CHECK_EQ_U(run_hex("00 B2 00 02 14"), 0x9000u); /* the record pointer goes on from record 2 */
    CHECK(!status_stored());
    CHECK_EQ_U(resume(token), 0x6985u);

    /* Any other command before the resume deletes the status and runs (clause 14.5.6): STATUS here. */
    CHECK_EQ_U(suspend("00 0A 01 05"), 0x9000u);
    CHECK(power_cycle());
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x0C, 0x00), 0x9000u);
    CHECK(!status_stored());
    CHECK_EQ_U(resume(token), 0x6985u);
    /* SELECT by DF name is no command of the four either. */
    CHECK_EQ_U(suspend("00 0A 01 05"), 0x9000u);
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000u);
    CHECK_EQ_U(resume(token), 0x6985u);
    /* A second SUSPEND replaces the first: its token is the one. */
    CHECK_EQ_U(suspend("00 0A 01 05"), 0x9000u);
    memcpy(wrong, token, sizeof(wrong));
    CHECK_EQ_U(suspend("00 0A 01 05"), 0x9000u);
    CHECK(memcmp(wrong, token, sizeof(wrong)) != 0);
    CHECK(power_cycle());
    CHECK_EQ_U(resume(wrong), 0x6982u);
}

static bool suspended_whole(void)
{
    uint8_t status[1024];
    size_t len = 0u;

    /* Whole: the item is there with the length the card writes, or not at all. */
    return urdos_platform_get(test_card_platform(), URDOS_PLATFORM_SUSPENDED, status, sizeof(status), &len) && len > 100u &&
           status[0] == 0x01u;
}

/* ---- EF UMPC (SGP.22 v2.7 and v3.1 clause 3.4.3) ---- */
static void test_umpc(void)
{
    struct urdos_rfm_session *fake = (struct urdos_rfm_session *)&card;

    fresh();
    CHECK(!urdos_umpc_protected(&card, tree.iccid));
    /*
     * "It SHALL not be possible to modify either file via ES6 of a Profile": in an RFM command session, no access but
     * READ; asked before the instance's own condition, which the stand-in session here could not answer.
     */
    if (urdos_umpc_protected(&card, tree.umpc)) {
        card.rfm = fake;
        CHECK_EQ_U(urdos_access_check(&card, tree.umpc, URDOS_ACCESS_UPDATE), 0x6982u);
        CHECK_EQ_U(urdos_access_check(&card, tree.umpc, URDOS_ACCESS_DEACTIVATE), 0x6982u);
        CHECK_EQ_U(urdos_access_check_ins(&card, tree.umpc, 0xD4u), 0x6982u);
        card.rfm = NULL;
    } else {
        CHECK(false);
    }
    /* The higher of both values for T_OP (v3.1). */
    CHECK_EQ_U(urdos_umpc_t_op(0x01u), URDOS_UMPC_DEFAULT_T_OP);
    CHECK_EQ_U(urdos_umpc_t_op(0x3Cu), 0x3Cu);
    CHECK_EQ_U(urdos_umpc_t_op(URDOS_UMPC_DEFAULT_T_OP), URDOS_UMPC_DEFAULT_T_OP);
    /* The default file system has it, with the card's values: with no profile enabled the Device reads them. */
    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    if (test_disable_profile()) {
        uint8_t want[URDOS_UMPC_SIZE];

        urdos_features_umpc(&urdos_build_features, URDOS_UMPC_DEFAULT_T_OP, want);
        CHECK_EQ_U(run_hex("00 A4 00 0C 02 2F08"), 0x9000u);
        CHECK_EQ_U(run_hex("00 B0 00 00 05"), 0x9000u);
        CHECK(out_len == 7u && memcmp(out, want, URDOS_UMPC_SIZE) == 0);
        CHECK_EQ_U((unsigned)(out[2] & 0x02u), 0x02u); /* the suspension procedure */
        CHECK_EQ_U(run_hex("00 D6 00 00 01 00"), 0x6982u);
        CHECK_EQ_U(run_hex("00 B0 88 00 05"), 0x9000u); /* by its SFI '08' */
        /*
         * On a card whose ATR offers LSIs byte 3 b2 reads 0 (TS 102 221 v18.4 clause 11.1.22.1, page
         * 134), from offset 0 and from offset 2, the other octets as they are; the file is unchanged.
         */
        card.interfaces = (uint8_t)(URDOS_ATR_T1 | URDOS_ATR_LSI);
        CHECK_EQ_U(run_hex("00 B0 00 00 05"), 0x9000u);
        CHECK(out_len == 7u && out[2] == (uint8_t)(want[2] & 0xFDu) && out[0] == want[0] && out[1] == want[1] && out[3] == want[3]);
        CHECK_EQ_U(run_hex("00 B0 00 02 01"), 0x9000u);
        CHECK(out_len == 3u && out[0] == (uint8_t)(want[2] & 0xFDu));
        CHECK_EQ_U(run_hex("00 B0 00 01 01"), 0x9000u);
        CHECK(out_len == 3u && out[0] == want[1]);
        card.interfaces = (uint8_t)URDOS_ATR_T1;
        CHECK_EQ_U(run_hex("00 B0 00 00 05"), 0x9000u);
        CHECK(out_len == 7u && memcmp(out, want, URDOS_UMPC_SIZE) == 0);
        card.interfaces = 0u;
    } else {
        CHECK(false);
    }
}

/* ---- DF links and shared PINs (TCA v3.4.1 clauses 8.3.5 and 8.5.1) ---- */
static void test_links(void)
{
    urdos_file_spec spec;
    urdos_file_info info;
    urdos_node link = URDOS_NODE_NONE;
    urdos_node df = URDOS_NODE_NONE;
    uint8_t refs[URDOS_PIN_REFS_MAX];
    uint8_t mine[URDOS_PIN_REFS_MAX];
    static const uint8_t local[] = { 0x81u };

    fresh();
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_DF;
    spec.fid = 0x7FA1u;
    spec.parent = tree.mf;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.arr_fid = 0x2F06u;
    spec.arr_record = 1u;
    spec.link = tree.telecom;
    test_work_begins();
    CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, &link), URDOS_FS_OK);
    /* No PIN template of its own: the named DF's. */
    spec.fid = 0x7FA2u;
    spec.pin_refs = local;
    spec.pin_ref_count = 1u;
    CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, NULL), URDOS_FS_ERR_LINK);
    /* An EF is no DF to name. */
    spec.pin_ref_count = 0u;
    spec.link = tree.iccid;
    CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, NULL), URDOS_FS_ERR_LINK);
    test_work_ends();
    CHECK(urdos_fs_info(&ref_fs, link, &info) && info.kind == URDOS_FILE_DF && (info.flags & URDOS_FILE_LINK) != 0u && info.fid == 0x7FA1u);
    CHECK_EQ_U(urdos_fs_children_of(&ref_fs, link), tree.telecom);
    CHECK_EQ_U(urdos_fs_child(&ref_fs, link, 0x6F06u), tree.telecom_arr);
    CHECK_EQ_U(urdos_fs_pin_refs(&ref_fs, link, refs), urdos_fs_pin_refs(&ref_fs, tree.telecom, mine));
    /* Through the terminal: its FCP has its own identifier; its files are the named DF's (TCA 8.2.3.9 steps 6 to 8). */
    CHECK(fcp_of("00 A4 00 04 02 7FA1") > 0u);
    CHECK(out[6] == 0x83u && out[8] == 0x7Fu && out[9] == 0xA1u);
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7FA1 6F06"), 0x9000u);
    CHECK_EQ_U(card.sel.ef, tree.telecom_arr);
    /* The DF it names is not deleted while the link is there; the link is, and the files stay. */
    test_work_begins();
    CHECK_EQ_U(urdos_fs_delete(&ref_fs, tree.telecom), URDOS_FS_ERR_LINK);
    CHECK_EQ_U(urdos_fs_delete(&ref_fs, link), URDOS_FS_OK);
    test_work_ends();
    CHECK(urdos_fs_info(&ref_fs, tree.telecom_arr, &info));

    /* A DF that shares the ADF USIM's local PINs: '81' found there. */
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_DF;
    spec.fid = 0x7FA3u;
    spec.parent = tree.mf;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.arr_fid = 0x2F06u;
    spec.arr_record = 1u;
    spec.pin_refs = local;
    spec.pin_ref_count = 1u;
    spec.link = URDOS_NODE_NONE;
    test_work_begins();
    CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, &df), URDOS_FS_OK);
    CHECK_EQ_U(urdos_fs_pin_find(&ref_fs, URDOS_SECRET_PIN, 0x81u, df), URDOS_PIN_NONE);
    CHECK_EQ_U(urdos_fs_share_pins(&ref_fs, df, tree.usim), URDOS_FS_OK);
    CHECK(urdos_fs_pin_find(&ref_fs, URDOS_SECRET_PIN, 0x81u, df) != URDOS_PIN_NONE);
    CHECK_EQ_U(urdos_fs_pin_find(&ref_fs, URDOS_SECRET_PIN, 0x81u, df), urdos_fs_pin_find(&ref_fs, URDOS_SECRET_PIN, 0x81u, tree.usim));
    /* Once; not a directory with codes of its own; not the MF; the source stays while it is shared. */
    CHECK_EQ_U(urdos_fs_share_pins(&ref_fs, df, tree.usim), URDOS_FS_ERR_DUPLICATE_FID);
    CHECK_EQ_U(urdos_fs_share_pins(&ref_fs, tree.usim, tree.isim), URDOS_FS_ERR_DUPLICATE_FID);
    CHECK_EQ_U(urdos_fs_share_pins(&ref_fs, tree.mf, tree.usim), URDOS_FS_ERR_PARENT);
    CHECK(urdos_fs_linked_into(&ref_fs, tree.usim));
    CHECK_EQ_U(urdos_fs_delete(&ref_fs, tree.usim), URDOS_FS_ERR_LINK);
    test_work_ends();
}

/* ---- the test configuration state (Annex N) ---- */
static void test_configuration(void)
{
    urdos_object_info info;
    uint8_t one = 0x01u;

    /* The reference image's applications run the USIM test algorithm: the criterion holds; the request activates. */
    fresh();
    CHECK(urdos_test_config_criterion(&card));
    CHECK_EQ_U(urdos_test_config_state(&card), 0u);
    test_work_begins();
    CHECK_EQ_U(urdos_test_config_request(&card), 0x9000u);
    test_work_ends();
    CHECK_EQ_U(urdos_test_config_state(&card), 1u);
    CHECK(fcp_of("00 A4 00 04 02 3F00") > 0u);
    {
        size_t at;
        size_t n;
        size_t at2;
        size_t n2;

        CHECK(find(&out[2], out_len - 4u, 0xA5u, &at, &n) && find(&out[2 + at], n, 0x8Au, &at2, &n2) && out[2 + at + at2] == 0x01u);
    }
    /* With Milenage for the USIM it does not hold: refused, and an active state found so becomes inactive. */
    fresh_with(TEST_IMAGE_MILENAGE);
    CHECK(!urdos_test_config_criterion(&card));
    test_work_begins();
    CHECK_EQ_U(urdos_test_config_request(&card), 0x6985u);
    info.kind = URDOS_OBJECT_TEST_CONFIG;
    info.variant = 0u;
    info.options = 0u;
    info.owner = tree.mf;
    info.size = 1u;
    CHECK_EQ_U(urdos_fs_object_create(&ref_fs, &info, &one), URDOS_FS_OK);
    test_work_ends();
    CHECK_EQ_U(urdos_test_config_state(&card), 1u);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x9000u);
    CHECK_EQ_U(urdos_test_config_state(&card), 0u);
}

void test_admin19(void)
{
    static const test_backing stored[] = TEST_BACKINGS_STORED;
    unsigned b;

    dump = (getenv("URDOS_FCP_DUMP") != NULL) ? fopen(getenv("URDOS_FCP_DUMP"), "w") : NULL;
    test_fcp_objects();
    test_own_attributes();
    test_after_proprietary();
    test_shareable_df();
    test_identifiers();
    test_terminate();
    test_terminate_card_usage(TEST_ON_BUFFER);
    test_terminate_card_usage(TEST_ON_SLICE_SECTOR);
    test_suspend(TEST_ON_SLICE_PAGE);
    test_suspend(TEST_ON_SLICE_SECTOR);
    test_umpc();
    test_links();
    test_configuration();
    /* Every write here under the cuts: the life cycle byte of TERMINATE EF on every store, the status of SUSPEND. */
    for (b = 0u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        cut_each(stored[b], make_terminable, "00 A4 00 0C 02 2F51", "00 E8 00 00", iccid_active, iccid_terminated, "TERMINATE EF");
        if (stored[b] == TEST_ON_SLICE_PAGE || stored[b] == TEST_ON_SLICE_SECTOR) {
            cut_each(stored[b], NULL, NULL, "80 76 00 00 04 00 0A 01 05", status_absent, suspended_whole, "SUSPEND UICC");
        }
    }
    if (dump != NULL) {
        fclose(dump);
    }
}
