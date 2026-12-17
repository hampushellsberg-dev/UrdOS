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
 * UrdOS tests: CREATE FILE, DELETE FILE and RESIZE FILE from the terminal. TS 102 222 v17.1 clauses 6.3, 6.4 and 6.10
 * (choices 228 to 232); the commands as Table C.1 of TS 103 481 v16.6 Annex C codes them, then every row of their tables.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "flash_model.h"
#include "urdos/aka.h"
#include "support.h"

#define ADM1 "0020000A08 3535353535353535"

/* A command of TS 102 222, its answer held to the status conditions of its table (urdos/sw_by_command.h). */
static unsigned admin(const char *hex, const char *command)
{
    unsigned sw = run_hex(hex);

    if (!table_10_16_allows(command, sw)) {
        CHECK(false);
        printf("  %s answered %04X, which its table does not have (%s)\n", command, sw, hex);
    }
    return sw;
}

/* The same with the FCP template built from its objects: '62', its length, and Lc computed, never written by hand. */
static unsigned with_fcp(const char *header, const char *objects, const char *command)
{
    static uint8_t inner[300];
    static char hex[700];
    size_t n = hex_bytes(objects, inner, sizeof(inner));
    size_t at = 0u;
    size_t i;

    at += (size_t)snprintf(&hex[at], sizeof(hex) - at, "%s%02X62%02X", header, (unsigned)(n + 2u), (unsigned)n);
    for (i = 0u; i < n && at + 3u < sizeof(hex); i++) {
        at += (size_t)snprintf(&hex[at], sizeof(hex) - at, "%02X", inner[i]);
    }
    return admin(hex, command);
}

#define CREATE(objects) with_fcp("00E00000", (objects), "CREATE_FILE")
#define RESIZE(objects) with_fcp("80D40000", (objects), "RESIZE_FILE")
#define DELETE(hex) admin((hex), "DELETE_FILE")

/* ---- TS 103 481 v16.6 Table C.1 (Annex C): EFCREATED created, read, resized, read, deleted (test case 6.4.1.9 from the terminal) ---- */
static void test_annex_d(void)
{
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    /*
     * Annex D writes Lc '14' before a template '62 13' of 21 octets: as printed it is a command whose data runs past its
     * Lc, '67 00' on any card. The tests send the template with Lc '15'.
     */
    CHECK_EQ_U(admin("00E0000014 6213 82024121 83026F09 8A0105 8B036F0601 800105", "CREATE_FILE"), 0x6700u);
    /* DFTEST's rule grants CREATE FILE always (Annex B.1.1.1), with no PIN verified. */
    CHECK_EQ_U(CREATE("82024121 83026F09 8A0105 8B036F0601 800105"), 0x9000u);
    /* "the current EF shall be on the newly created file": READ BINARY without a SELECT reads it; 'FF' throughout. */
    CHECK_EQ_U(run_hex("00B0000005"), 0x9000u);
    CHECK(data_is("FFFFFFFFFF"));
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C026F09"), 0x9000u);
    CHECK_EQ_U(run_hex("00B0000005"), 0x9000u);
    CHECK(data_is("FFFFFFFFFF"));
    CHECK_EQ_U(run_hex("00D6000003 010203"), 0x9000u);
    /* Resized to 3: the first three kept, the EF selected. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(RESIZE("83026F09 800103"), 0x9000u);
    CHECK_EQ_U(run_hex("00B0000003"), 0x9000u);
    CHECK(data_is("010203"));
    CHECK_EQ_U(run_hex("00B0000004"), 0x6C03u);
    /* Deleted: no EF selected, and the file not there. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(DELETE("00E4000002 6F09"), 0x9000u);
    CHECK_EQ_U(run_hex("00B0000001"), 0x6986u);
    CHECK_EQ_U(run_hex("00A4000C026F09"), 0x6A82u);
    CHECK_EQ_U(DELETE("00E4000002 6F09"), 0x6A82u);
}

/* ---- the rows of Tables 2 to 19 one by one ---- */
static void test_rows(void)
{
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    /* P1 and P2 '00' (Tables 2, 7, 16 and 16a). */
    CHECK_EQ_U(with_fcp("00E00100", "82024121 83026F09 8A0105 8B036F0601 800105", "CREATE_FILE"), 0x6B00u);
    CHECK_EQ_U(DELETE("00E4000102 6F03"), 0x6B00u);
    CHECK_EQ_U(with_fcp("80D40200", "83026F03 800103", "RESIZE_FILE"), 0x6B00u);
    /* Lengths: a template that does not fill the data field; a DELETE FILE of other than two octets. */
    CHECK_EQ_U(admin("00E0000016 6213 82024121 83026F09 8A0105 8B036F0601 800105 00", "CREATE_FILE"), 0x6700u);
    CHECK_EQ_U(DELETE("00E4000003 6F0300"), 0x6700u);
    CHECK_EQ_U(DELETE("00E4000001 6F"), 0x6700u);
    /* Table 4 in its order: '83' before '82' is no FCP of this command. */
    CHECK_EQ_U(CREATE("83026F09 82024121 8A0105 8B036F0601 800105"), 0x6A80u);
    /*
     * A compact or an expanded security attribute (C6): kept as given, the file
     * made; a malformed one refused (tests/test_admin19.c holds what they grant).
     */
    CHECK_EQ_U(CREATE("82024121 83026F09 8A0105 8C03410000 800105"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(DELETE("00E4000002 6F09"), 0x9000u);
    CHECK_EQ_U(CREATE("82024121 83026F09 8A0105 AB058001419000 800105"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(DELETE("00E4000002 6F09"), 0x9000u);
    CHECK_EQ_U(CREATE("82024121 83026F09 8A0105 8C020301 800105"), 0x6A80u);
    CHECK_EQ_U(CREATE("82024121 83026F09 8A0105 AB03800101 800105"), 0x6A80u);
    /* LCSI: no information given, and the termination state, are no state a file is created in (Table 11.7b). */
    CHECK_EQ_U(CREATE("82024121 83026F09 8A0100 8B036F0601 800105"), 0x6A80u);
    CHECK_EQ_U(CREATE("82024121 83026F09 8A010C 8B036F0601 800105"), 0x6A80u);
    /* An internal EF, a structure Table 11.5 does not have. */
    CHECK_EQ_U(CREATE("82020921 83026F09 8A0105 8B036F0601 800105"), 0x6A80u);
    /* The file identifier that is there already; a DF name another application has. */
    CHECK_EQ_U(CREATE("82024121 83026F03 8A0105 8B036F0601 800105"), 0x6A89u);
    /* No room for 65 535 octets; more than that is no size this card's file system gives a transparent EF (fs.c). */
    CHECK_EQ_U(CREATE("82024121 83026F09 8A0105 8B036F0601 8002FFFF"), 0x6A84u);
    CHECK_EQ_U(CREATE("82024121 83026F09 8A0105 8B036F0601 8003010000"), 0x6A80u);
    /* A linear fixed EF: the size a whole number of records, at least one. */
    CHECK_EQ_U(CREATE("820442210004 83026F0A 8A0105 8B036F0601 800107"), 0x6A80u);
    CHECK_EQ_U(CREATE("820442210004 83026F0A 8A0105 8B036F0601 800100"), 0x6A80u);
    CHECK_EQ_U(CREATE("820442210004 83026F0A 8A0105 8B036F0601 80010C"), 0x9000u);
    /* A transparent EF of size 0. */
    CHECK_EQ_U(CREATE("82024121 83026F0B 8A0105 8B036F0601 800100"), 0x9000u);
    CHECK_EQ_U(run_hex("00B0000001") & 0xFF00u, 0x6B00u);
    /* RESIZE FILE: a cyclic EF '69 81'; a directory '69 85' (dynamic allocation); not found '6A 82'. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(CREATE("820446210004 83026F0C 8A0105 8B036F0601 800108"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(RESIZE("83026F0C 800104"), 0x6981u);
    CHECK_EQ_U(run_hex("00A4000C023F00"), 0x9000u);
    CHECK_EQ_U(RESIZE("83027F4A 800104"), 0x6985u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(RESIZE("83026F99 800104"), 0x6A82u);
    /* '81' is for a directory only; a linear fixed EF by whole records. */
    CHECK_EQ_U(RESIZE("83026F03 800104 81020010"), 0x6A80u);
    CHECK_EQ_U(RESIZE("83026F0A 800105"), 0x6A80u);
    CHECK_EQ_U(RESIZE("83026F0A 800108"), 0x9000u);
    /* An EF whose rule has no 'D4': EFTARU's record grants it, the MF's EF PL has no rule for it. */
    CHECK_EQ_U(run_hex("00A4000C023F00"), 0x9000u);
    CHECK_EQ_U(RESIZE("83022F05 800108"), 0x6982u);
    /* DELETE FILE of an EF whose rule has no DELETE FILE. */
    CHECK_EQ_U(DELETE("00E4000002 2F05"), 0x6982u);
}

/* ---- directories, applications, patterns, BER-TLV EFs ---- */
static void test_kinds(void)
{
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    /* A DF (Table 3): its PIN status template's key references kept; it becomes the current directory. */
    CHECK_EQ_U(CREATE("82027821 83025F01 8A0105 8B032F0601 81020100 C606900180830101"), 0x9000u);
    CHECK_EQ_U(run_hex("00A40004025F01") & 0xFF00u, 0x6100u);
    CHECK_EQ_U(run_hex("00A4000C023F00"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C025F01"), 0x9000u);
    /* An EF made in it, by its own access rule: DFTEST's EF.ARR is found from the EF's directory upwards. */
    CHECK_EQ_U(CREATE("82024121 83026F01 8A0105 8B036F0601 800104 A504C10255AA"), 0x9000u);
    /* The filling pattern: the first W-1 octets from it, the rest its last octet (Table 4a, 'C1'). */
    CHECK_EQ_U(run_hex("00B0000004"), 0x9000u);
    CHECK(data_is("55AAAAAA"));
    /* Grown with the repeat pattern for the new octets only (Table 18, 'C2'). */
    CHECK_EQ_U(run_hex("00A4000C025F01"), 0x9000u);
    CHECK_EQ_U(RESIZE("83026F01 800109 A504C202BEEF"), 0x9000u);
    CHECK_EQ_U(run_hex("00B0000009"), 0x9000u);
    CHECK(data_is("55AAAAAABEEFBEEFBE"));
    /* Both patterns, or a pattern in a BER-TLV EF: refused (notes 1 of Tables 4a and 18). */
    CHECK_EQ_U(run_hex("00A4000C025F01"), 0x9000u);
    CHECK_EQ_U(CREATE("82024121 83026F02 8A0105 8B036F0601 800104 A506C10155C20155"), 0x6A80u);
    /* A linear fixed EF with a repeat pattern in every record. */
    /* 6F13, not 6F03: DFTEST has an EF 6F03, which TS 102 221 v18.4 clause 8.3 keeps from its DF 5F01. */
    CHECK_EQ_U(CREATE("820442210003 83026F13 8A0105 8B036F0601 800106 A504C2020102"), 0x9000u);
    CHECK_EQ_U(run_hex("00B2010403"), 0x9000u);
    CHECK(data_is("010201"));
    CHECK_EQ_U(run_hex("00B2020403"), 0x9000u);
    CHECK(data_is("010201"));
    /* A BER-TLV EF: 'A5' with the file details '84 01 01' is mandatory, '86' its maximum. */
    CHECK_EQ_U(run_hex("00A4000C025F01"), 0x9000u);
    CHECK_EQ_U(CREATE("82027921 83026F04 8A0105 8B036F0601 800110 A506860120840101"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C025F01"), 0x9000u);
    CHECK_EQ_U(CREATE("82027921 83026F05 8A0105 8B036F0601 800110 A503860120"), 0x6A80u);
    /* An object of 20 octets in it (SET DATA), then the maximum below what it takes: mode 1 refuses, mode 0 deletes it. */
    CHECK_EQ_U(run_hex("00A4000C026F04"), 0x9000u);
    CHECK_EQ_U(run_hex("80DB0080 16 8114 0102030405060708090A0B0C0D0E0F1011121314") & 0xFF00u, 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C025F01"), 0x9000u);
    CHECK_EQ_U(with_fcp("80D40100", "83026F04 A503860110", "RESIZE_FILE"), 0x6985u);
    /* Refused: the current file is the one before (the DF), and the object is there. */
    CHECK_EQ_U(run_hex("00A4000C026F04"), 0x9000u);
    CHECK_EQ_U(run_hex("80CB008001 81") & 0xFF00u, 0x6100u);
    CHECK_EQ_U(run_hex("00A4000C025F01"), 0x9000u);
    CHECK_EQ_U(with_fcp("80D40000", "83026F04 A503860110", "RESIZE_FILE"), 0x9000u);
    CHECK_EQ_U(run_hex("80CB008001 81"), 0x6A88u);
    /* Grown again, the content (none now) kept. */
    CHECK_EQ_U(run_hex("00A4000C025F01"), 0x9000u);
    CHECK_EQ_U(with_fcp("80D40000", "83026F04 A503860140", "RESIZE_FILE"), 0x9000u);
    /*
     * An ADF: its name is its own (Table 3, '84'), under the MF; a name another application has is '6A 8A'. The MF's rule
     * has no CREATE FILE (DF): refused, then given it here (record 1 with '1E', '04' added, under ADM1).
     */
    CHECK_EQ_U(run_hex("00A4000C023F00"), 0x9000u);
    CHECK_EQ_U(CREATE("82027821 83027F01 840CA0000000871002FF49FF0599 8A0105 8B032F0601 81020100 C606900180830101"), 0x6982u);
    {
        uint8_t record[32];

        CHECK(urdos_fs_read_record(card.fs, tree.arr, 1u, record));
        record[7] = 0x1Eu;
        CHECK(record[5] == 0x80u && urdos_fs_write_record(card.fs, tree.arr, 1u, record));
    }
    CHECK_EQ_U(CREATE("82027821 83027F01 840CA0000000871002FF49FF0589 8A0105 8B032F0601 81020100 C606900180830101"), 0x6A8Au);
    CHECK_EQ_U(CREATE("82027821 83027F01 840CA0000000871002FF49FF0599 8A0105 8B032F0601 81020100 C606900180830101"), 0x9000u);
    /* "the current directory shall be on the newly created file": an ADF, so the application is the new one ('7FFF'). */
    CHECK(card.sel.adf != URDOS_NODE_NONE && card.sel.adf == card.sel.df);
    CHECK_EQ_U(run_hex("00A4000C027FFF"), 0x9000u);
    CHECK(card.sel.df == card.sel.adf);
    CHECK_EQ_U(run_hex("00A404040CA0000000871002FF49FF0599") & 0xFF00u, 0x6100u);
    /* A DF name with an EF's descriptor, where CREATE FILE (DF) would be granted: '84' is an ADF's only (Note of Table 3). */
    CHECK_EQ_U(run_hex("00A4000C023F00"), 0x9000u);
    CHECK_EQ_U(CREATE("82024121 83026F09 840CA0000000871002FF49FF0597 8A0105 8B032F0601 800104"), 0x6A80u);
}

/* ---- what a deletion leaves: other channels, verification states, the node another file takes ---- */
static void test_holders(void)
{
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(CREATE("82024121 83026F09 8A0105 8B036F0601 800105"), 0x9000u);
    /* Channel 1 has EFCREATED current; it is not shareable (b7 of '41' is shareable: this one is '01'). */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(CREATE("82020121 83026F0A 8A0105 8B036F0601 800105"), 0x9000u);
    /* Channel 0 leaves it, channel 1 takes it. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001") & 0xFF00u, 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C026F0A"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C026F0A"), 0x9000u);
    /* Not shareable and current on channel 1: another channel does not delete it (clause 6.4.1). */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(DELETE("00E4000002 6F0A"), 0x6900u);
    /* Shareable and current on channel 1: deleted, and channel 1 has no EF any more. */
    CHECK_EQ_U(run_hex("01A4000C026F09"), 0x9000u);
    CHECK_EQ_U(DELETE("00E4000002 6F09"), 0x9000u);
    CHECK_EQ_U(run_hex("01B0000001"), 0x6986u);
    /* A new file takes the freed node: channel 1 does not see it as its EF. */
    CHECK_EQ_U(CREATE("82024121 83026F0B 8A0105 8B036F0601 800105"), 0x9000u);
    CHECK_EQ_U(run_hex("01B0000001"), 0x6986u);
    /* A DF with the channel inside it: deleted with its tree, the channel finds itself in the DF's parent. */
    CHECK_EQ_U(run_hex("00A4000C023F00"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C026F03"), 0x9000u);
    CHECK_EQ_U(DELETE("00E4000002 7F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("01B0000001"), 0x6986u);
    CHECK_EQ_U(run_hex("01A4000C022FE2"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x6A82u);
}

/* ---- a deleted directory's PIN is not verified any more: its slot may be another PIN's next ---- */
static void test_pin_states(void)
{
    urdos_pin_info pin;
    urdos_node df;
    urdos_pin slot;

    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    /* Its rule DFTEST's, the MF's EF.ARR record 5, which grants DELETE FILE (self). */
    CHECK_EQ_U(CREATE("82027821 83025F01 8A0105 8B032F0605 81020100 C606900180830181"), 0x9000u);
    df = card.sel.df;
    memset(&pin, 0, sizeof(pin));
    pin.kind = URDOS_SECRET_PIN;
    pin.key_ref = 0x81u;
    pin.context = df;
    pin.flags = URDOS_PIN_ENABLED;
    pin.tries_max = 3u;
    pin.tries_left = 3u;
    memset(pin.value, 0x31, sizeof(pin.value));
    CHECK_EQ_U(urdos_fs_pin_create(card.fs, &pin), URDOS_FS_OK);
    slot = urdos_fs_pin_find(card.fs, URDOS_SECRET_PIN, 0x81u, df);
    CHECK(slot != URDOS_PIN_NONE);
    CHECK_EQ_U(run_hex("0020008108 3131313131313131"), 0x9000u);
    CHECK(urdos_pin_is_verified(&card, slot));
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(DELETE("00E4000002 5F01"), 0x9000u);
    CHECK(!urdos_pin_is_verified(&card, slot) && !urdos_fs_pin_info(card.fs, slot, &pin));
}

/* An ADF's rule with DELETE FILE (self) added: record 1 of the MF's EF.ARR, '1A' and '40', under ADM1. */
static void adfs_deletable(void)
{
    uint8_t record[32];

    CHECK(urdos_fs_read_record(card.fs, tree.arr, 1u, record));
    record[7] = 0x5Au;
    CHECK(record[5] == 0x80u && urdos_fs_write_record(card.fs, tree.arr, 1u, record));
}

/*
 * An application whose key another one takes (an AKA mapping) is not deleted while that one is there. The USIM
 * mapped from the ISIM: nothing links into the ISIM, so the mapping alone refuses its deletion; on the image
 * without the mapping the same deletion is done. The USIM itself is linked into (DF.TELECOM's EF FDN), so its
 * deletion says nothing about the mapping. "DELETE FILE (child)" of a directory grants no deletion of a file in it.
 */
static void test_mapping_and_child(void)
{
    static const test_aka_layout layout = { TEST_AKA_MAPPED, TEST_AKA_MILENAGE, URDOS_AKA_MAP_RULES_AND_ARRAY, NULL, NULL, NULL, NULL };

    test_image_aka = layout;
    fresh_with(TEST_IMAGE_AKA_LAYOUT);
    adfs_deletable();
    CHECK(!urdos_fs_linked_into(card.fs, tree.isim) && urdos_aka_maps_into(card.fs, tree.isim));
    CHECK(urdos_fs_linked_into(card.fs, tree.usim) && !urdos_aka_maps_into(card.fs, tree.usim));
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040C0CA0000000871004FF49FF0589"), 0x9000u);
    CHECK_EQ_U(DELETE("00E4000002 7FFF"), 0x6900u);
    /* Refused: the ISIM still answers, its EF IMPI there. */
    CHECK_EQ_U(run_hex("00A4000C026F02"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040C0CA0000000871002FF49FF0589"), 0x9000u);
    CHECK_EQ_U(DELETE("00E4000002 7FFF"), 0x6900u);
    test_image_aka = (test_aka_layout){ 0 };

    /* The default image: the USIM has its own key, nothing maps from the ISIM, which is deleted. */
    fresh_with(0u);
    adfs_deletable();
    CHECK(!urdos_fs_linked_into(card.fs, tree.isim) && !urdos_aka_maps_into(card.fs, tree.isim));
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040C0CA0000000871004FF49FF0589"), 0x9000u);
    CHECK_EQ_U(DELETE("00E4000002 7FFF"), 0x9000u);
    /* After an ADF the MF is current and no application is. */
    CHECK_EQ_U(run_hex("00A4000C022FE2"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040C0CA0000000871004FF49FF0589"), 0x6A82u);
    CHECK(!urdos_fs_info(card.fs, tree.isim, &(urdos_file_info){ 0 }));
    /* Clause 6.4.1: "After successful completion the MF is selected and no EF is selected." */
    fresh_with(0u);
    adfs_deletable();
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040C0CA0000000871004FF49FF0589"), 0x9000u);
    CHECK_EQ_U(DELETE("00E4000002 7FFF"), 0x9000u);
    CHECK(card.sel.df == urdos_fs_mf(card.fs) && card.sel.ef == URDOS_NODE_NONE && card.sel.adf == URDOS_NODE_NONE);
    /* The same with DF.TELECOM the current directory and the ISIM still the application: the MF, not DF.TELECOM. */
    fresh_with(0u);
    adfs_deletable();
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040C0CA0000000871004FF49FF0589"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4080C027F10"), 0x9000u);
    CHECK(card.sel.df == tree.telecom && card.sel.adf == tree.isim);
    CHECK_EQ_U(DELETE("00E4000002 7FFF"), 0x9000u);
    CHECK(card.sel.df == urdos_fs_mf(card.fs) && card.sel.adf == URDOS_NODE_NONE);

    /* The MF's record 1 gives a DF '01' always: DELETE FILE (child), which "shall not be used". EF PL's rule has no DELETE. */
    fresh_with(0u);
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C023F00"), 0x9000u);
    CHECK_EQ_U(DELETE("00E4000002 2F05"), 0x6982u);
}

/* The size of EFCREATED in DFTEST, -1 when it is not there, -2 when DFTEST cannot be selected: what a power cut is judged by. */
static int size_now(void)
{
    urdos_file_info info;
    unsigned sw;

    if (run_hex("00A4000C027F4A") != 0x9000u) {
        return -2;
    }
    sw = run_hex("00A4000C026F09");
    if (sw == 0x6A82u) {
        return -1;
    }
    return (sw == 0x9000u && urdos_fs_info(card.fs, card.sel.ef, &info)) ? (int)info.size : -2;
}

/*
 * On the store, every flash operation of a CREATE FILE, a RESIZE FILE and a DELETE FILE refused in turn, both
 * geometries: the answer is '65 81' and the file as before, or '90 00' and the file as after; after the power is back the
 * same (Tables 6, 9 and 19 have '65 81', card.c).
 */
static void test_power(void)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const struct {
        const char *objects;
        const char *delete_hex;
        int before;
        int after;
        const char *name;
    } steps[3] = {
        { "82024121 83026F09 8A0105 8B036F0601 800105", NULL, -1, 5, "CREATE FILE" },
        { "83026F09 800140", NULL, 5, 64, "RESIZE FILE" },
        { NULL, "00E4000002 6F09", 64, -1, "DELETE FILE" },
    };
    unsigned b;
    unsigned st;

    for (b = 0u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        fresh_on(test_stored_backing(b), TEST_IMAGE_RFM);
        for (st = 0u; st < 3u; st++) {
            unsigned long k;
            urdos_selection selected;
            uint32_t used_before = 0u;
            uint32_t room_before = 0u;
            uint16_t nodes_before = 0u;
            unsigned before = 0u;
            bool whole = false;

            memcpy(image, card_flash.bytes, card_flash.api.size);
            for (k = 1u; k < 600u && !whole; k++) {
                unsigned sw;
                int now;

                memcpy(card_flash.bytes, image, card_flash.api.size);
                if (!power_cycle() || run_hex("00A4000C027F4A") != 0x9000u) {
                    CHECK(false);
                    return;
                }
                selected = card.sel;
                used_before = ref_fs.data_used;
                nodes_before = ref_fs.node_count;
                room_before = urdos_fs_room(&ref_fs);
                card_flash.refuse_from = card_flash.ops + k;
                if (steps[st].objects != NULL && st == 0u) {
                    sw = CREATE(steps[st].objects);
                } else if (steps[st].objects != NULL) {
                    sw = RESIZE(steps[st].objects);
                } else {
                    sw = DELETE(steps[st].delete_hex);
                }
                card_flash.refuse_from = 0u;
                /* While the card keeps running: after '65 81' the selection and the file as before the command. */
                /*
                 * And what the file system counts in RAM is what the storage holds again: the transaction's owner
                 * mounts it again after a commit that did not hold (urdos/tx.h), or the room the command took in RAM
                 * would be written out by the next one.
                 */
                if (sw == 0x6581u && (ref_fs.data_used != used_before || ref_fs.node_count != nodes_before || urdos_fs_room(&ref_fs) != room_before)) {
                    CHECK(false);
                    printf("  %s on the %s store refused from operation %lu: '65 81', and the file system counts %lu octets and %u nodes, %lu and %u before\n",
                           steps[st].name, test_stored_name(b), k, (unsigned long)ref_fs.data_used, (unsigned)ref_fs.node_count,
                           (unsigned long)used_before, (unsigned)nodes_before);
                    return;
                }
                if (sw == 0x6581u && (card.sel.df != selected.df || card.sel.ef != selected.ef || size_now() != steps[st].before)) {
                    CHECK(false);
                    printf("  %s on the %s store refused from operation %lu: '65 81', and the card running on is not as before\n",
                           steps[st].name, test_stored_name(b), k);
                    return;
                }
                if (!power_cycle()) {
                    CHECK(false);
                    return;
                }
                now = size_now();
                whole = sw == 0x9000u;
                if ((sw == 0x9000u && now != steps[st].after) || (sw == 0x6581u && now != steps[st].before) ||
                    (sw != 0x9000u && sw != 0x6581u)) {
                    CHECK(false);
                    printf("  %s on the %s store refused from operation %lu: %04X, the file of size %d\n", steps[st].name,
                           test_stored_name(b), k, sw, now);
                    return;
                }
                before += (sw == 0x6581u) ? 1u : 0u;
                CHECK(!card_flash.violation);
            }
            CHECK(whole && before > 0u);
            printf("admin: %s on the %s store: refused at each of %lu flash operations, %u times answered '65 81' and as before, "
                   "then whole\n", steps[st].name, test_stored_name(b), k - 1u, before);
            /* The next step starts from the whole result of this one, on the flash. */
        }
    }
}

/* The fuzz target's own strings for RESIZE FILE, after its CREATE FILE: they do what they say. */
static void test_fuzz_strings(void)
{
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("00 E0 00 00 15 62138202412183026F098A01058B036F0601800105"), 0x9000u);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("80 D4 00 00 09 620783026F09800110"), 0x9000u);
}

/* The life cycle state of EFCREATED, as the file system holds it. */
static uint8_t lcs_of(uint16_t fid)
{
    urdos_file_info info;
    urdos_node node = urdos_fs_child(card.fs, card.sel.df, fid);

    return (node != URDOS_NODE_NONE && urdos_fs_info(card.fs, node, &info)) ? info.lcs : 0xFFu;
}

/*
 * Each life cycle state CREATE FILE takes (Table 11.7b of TS 102 221 v18.4) and what the card does with
 * it: activated read, deactivated refused until ACTIVATE FILE, the initialization state left by ACTIVATE
 * FILE only (TS 102 222 v17.1 clause 6.6), the creation state left by none. The others refused.
 */
static void test_life_cycles(void)
{
    static const struct {
        const char *lcsi;
        unsigned read;
        unsigned activate;
        uint8_t after;
    } states[] = {
        { "8A0105", 0x9000u, 0x9000u, 0x05u }, { "8A0107", 0x9000u, 0x9000u, 0x07u }, { "8A0104", 0x6984u, 0x9000u, 0x05u },
        { "8A0106", 0x6984u, 0x9000u, 0x07u }, { "8A0103", 0x6985u, 0x9000u, 0x05u }, { "8A0101", 0x6985u, 0x6985u, 0x01u },
    };
    static const char *const refused[] = { "8A0100", "8A0102", "8A0108", "8A010C", "8A010F", "8A01FF", "8A020005" };
    char objects[96];
    size_t i;

    fresh_with(TEST_IMAGE_RFM);
    for (i = 0u; i < sizeof(states) / sizeof(states[0]); i++) {
        CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
        snprintf(objects, sizeof(objects), "82024121 83026F09 %s 8B036F0601 800104", states[i].lcsi);
        CHECK_EQ_U(CREATE(objects), 0x9000u);
        CHECK_EQ_U(lcs_of(0x6F09u), (unsigned)(uint8_t)strtoul(&states[i].lcsi[4], NULL, 16));
        CHECK_EQ_U(run_hex("00B0000004") & 0xFF00u, states[i].read & 0xFF00u);
        /* DEACTIVATE FILE does not take a file out of the initialization or the creation state. */
        if (states[i].read == 0x6985u) {
            CHECK_EQ_U(run_hex("0004000002 6F09"), 0x6985u);
            CHECK_EQ_U(lcs_of(0x6F09u), (unsigned)(uint8_t)strtoul(&states[i].lcsi[4], NULL, 16));
        }
        CHECK_EQ_U(run_hex("0044000002 6F09"), states[i].activate);
        CHECK_EQ_U(lcs_of(0x6F09u), states[i].after);
        CHECK_EQ_U(run_hex("00B0000004") & 0xFF00u, (states[i].after == 0x01u) ? 0x6900u : 0x9000u);
        CHECK_EQ_U(DELETE("00E4000002 6F09"), 0x9000u);
    }
    for (i = 0u; i < sizeof(refused) / sizeof(refused[0]); i++) {
        CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
        snprintf(objects, sizeof(objects), "82024121 83026F09 %s 8B036F0601 800104", refused[i]);
        CHECK_EQ_U(CREATE(objects), 0x6A80u);
    }
}

/*
 * The patterns of Table 18 start at "the newly allocated memory space" of a transparent EF and at each new record: from
 * an odd old size, 'C1' gives its first octet first, 'C2' its octets in turn from the old end, not from the file's start.
 */
static void test_patterns(void)
{
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(CREATE("82024121 83026F09 8A0105 8B036F0601 800103 A503C10155"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(RESIZE("83026F09 800108 A504C102BEEF"), 0x9000u);
    CHECK_EQ_U(run_hex("00B0000008"), 0x9000u);
    CHECK(data_is("555555BEEFEFEFEF"));
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(RESIZE("83026F09 80010D A504C202BEEF"), 0x9000u);
    CHECK_EQ_U(run_hex("00B000000D"), 0x9000u);
    CHECK(data_is("555555BEEFEFEFEF BEEFBEEFBE"));
    /* A linear fixed EF of records of 4: each record from the pattern's start, when made and when added. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(CREATE("820442210004 83026F0A 8A0105 8B036F0601 80010C A504C10255AA"), 0x9000u);
    CHECK_EQ_U(run_hex("00B2030404"), 0x9000u);
    CHECK(data_is("55AAAAAA"));
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(RESIZE("83026F0A 800114 A505C203010203"), 0x9000u);
    CHECK_EQ_U(run_hex("00B2040404"), 0x9000u);
    CHECK(data_is("01020301"));
    CHECK_EQ_U(run_hex("00B2050404"), 0x9000u);
    CHECK(data_is("01020301"));
    CHECK_EQ_U(run_hex("00B2010404"), 0x9000u);
    CHECK(data_is("55AAAAAA"));
}

/* A channel's record pointer: the live selection when it is the channel of the last command, else the one kept for it. */
static uint8_t record_of(uint8_t channel)
{
    return (card.channel == channel) ? card.sel.record : card.channels[channel].record;
}

/*
 * RESIZE FILE through a link and of a link's target: one content, so every selection of it, under either name, has its
 * record pointer judged against the new size (TCA v3.4.1 clause 8.3.5, clause 6.10.1). The link is made in DFTEST,
 * whose rule grants RESIZE FILE, to the USIM's EF FDN (two records of five).
 */
static void test_resize_and_links(void)
{
    urdos_file_spec spec;
    urdos_file_info info;
    urdos_node dftest;
    urdos_node link;
    urdos_node usim_arr;
    uint8_t record[64];

    fresh_with(TEST_IMAGE_RFM);
    dftest = urdos_fs_child(card.fs, urdos_fs_mf(card.fs), 0x7F4Au);
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_EF_LINEAR_FIXED;
    spec.shareable = true;
    spec.fid = 0x6F0Du;
    spec.parent = dftest;
    spec.sfi_mode = URDOS_SFI_NONE;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.arr_fid = 0x6F06u;
    spec.arr_record = 1u;
    spec.link = tree.fdn;
    CHECK_EQ_U(urdos_fs_create(card.fs, &spec, &link), URDOS_FS_OK);
    /* The USIM's rule for EF FDN with RESIZE FILE always, for the second half. */
    usim_arr = urdos_fs_child(card.fs, tree.usim, 0x6F06u);
    CHECK(urdos_fs_info(card.fs, usim_arr, &info) && info.record_length <= sizeof(record));
    memset(record, 0xFF, sizeof(record));
    memcpy(record, (const uint8_t[]){ 0x80, 0x01, 0x5B, 0x90, 0x00, 0x84, 0x01, 0xD4, 0x90, 0x00 }, 10u);
    CHECK(urdos_fs_write_record(card.fs, usim_arr, 3u, record));
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);

    /* Channel 1 on the target, its record pointer on record 2. */
    CHECK_EQ_U(run_hex("0070000001") & 0xFF00u, 0x9000u);
    CHECK_EQ_U(run_hex("01A4040C0CA0000000871002FF49FF0589"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C026F3B"), 0x9000u);
    CHECK_EQ_U(run_hex("01B2000205"), 0x9000u);
    CHECK_EQ_U(run_hex("01B2000205"), 0x9000u);
    CHECK(data_is("2222222222") && record_of(1u) == 2u);
    /* Channel 0 makes it one record through the link: the pointer of channel 1 is past the end and goes. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(RESIZE("83026F0D 800105"), 0x9000u);
    CHECK(urdos_fs_info(card.fs, tree.fdn, &info) && info.record_count == 1u && record_of(1u) == 0u);
    CHECK(card.sel.ef == link);
    /* Back to three records, from the target this time, with the link current on channel 1 on record 1. */
    CHECK_EQ_U(run_hex("01A4000C023F00"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C026F0D"), 0x9000u);
    CHECK_EQ_U(run_hex("01B2000205"), 0x9000u);
    CHECK(data_is("1111111111") && record_of(1u) == 1u);
    CHECK_EQ_U(run_hex("00A4040C0CA0000000871002FF49FF0589"), 0x9000u);
    CHECK_EQ_U(RESIZE("83026F3B 80010F"), 0x9000u);
    CHECK(urdos_fs_info(card.fs, link, &info) && info.record_count == 3u && record_of(1u) == 1u);
    CHECK_EQ_U(run_hex("01B2030405"), 0x9000u);
    CHECK(data_is("FFFFFFFFFF"));
    /* And to one again: record 1 stays the pointer of channel 1, inside the file. */
    CHECK_EQ_U(RESIZE("83026F3B 800105"), 0x9000u);
    CHECK(record_of(1u) == 1u);
    CHECK_EQ_U(run_hex("01B2000405"), 0x9000u);
    CHECK(data_is("1111111111"));
}

/*
 * The data field's rows one at a time, each refused where the tables do not have it (Tables 3, 4, 4a, 17, 18; TS 102 221
 * v18.4 clauses 11.1.1.4.3 and 11.1.1.4.10; TS 101 220 v19 clause 7.1.2), each beside one that is taken.
 */
static void test_data_field_rows(void)
{
    static const struct {
        const char *objects;
        unsigned sw;
        const char *what;
    } rows[] = {
        /* A PS_DO claiming five octets in a 'C6' of three: the octets after the template are not its value. */
        { "82027821 83025F01 8A0105 8B032F0605 81020100 C603900583 A503C30100", 0x6A80u, "a length past its template" },
        { "82027821 83025F01 8A0105 8B032F0605 81020100 C603900183 A503C30100", 0x9000u, "a private object in a DF's 'A5'" },
        { "82024121 83026F09 8A0105 8B036F0601 80810105", 0x6A80u, "'81' with a length below 128" },
        { "82024121 83026F0A 8A0105 8B036F0601 8005 0000000005", 0x6A80u, "a size of five octets" },
        { "82024121 83026F0A 8A0105 8B036F0601 8004 00000005", 0x9000u, "a size of four octets" },
        { "82024121 83026F09 8A0105 8B036F0601 800104 A503C00101", 0x6A80u, "RFU bits of 'C0'" },
        { "82024121 83026F09 8A0105 8B036F0601 800104 A503C00140", 0x9000u, "'C0' readable when deactivated" },
        { "82027921 83026F04 8A0105 8B036F0601 800110 A506860100840101", 0x6A80u, "a maximum size of 0" },
        { "82027921 83026F04 8A0105 8B036F0601 800110 A503840102", 0x6A80u, "file details '02'" },
        { "82024121 83026F09 8A0105 8B036F0601 800104 A503870100", 0x6A80u, "an undefined object in 'A5'" },
        /*
         * Row A136: the objects of 'A5' are BER-TLVs with tags of up to three octets (TS 102 222 v17.1 clauses 6.2 and
         * 6.3.2.2.2): a private one of two or three octets skipped, after the defined ones or alone; any other refused, and
         * one cut short.
         */
        { "82024121 83026F09 8A0105 8B036F0601 800104 A507C00140 DF210100", 0x9000u, "a private object of a two-octet tag in 'A5'" },
        { "82024121 83026F09 8A0105 8B036F0601 800104 A505FF81010100", 0x9000u, "a private object of a three-octet tag in 'A5'" },
        { "82024121 83026F09 8A0105 8B036F0601 800104 A50BDF210100 FF2001AA C30100", 0x9000u, "private objects of every tag length" },
        { "82024121 83026F09 8A0105 8B036F0601 800104 A5049F210100", 0x6A80u, "a context object of a two-octet tag in 'A5'" },
        { "82024121 83026F09 8A0105 8B036F0601 800104 A5045F210100", 0x6A80u, "an application object of a two-octet tag in 'A5'" },
        { "82024121 83026F09 8A0105 8B036F0601 800104 A501DF", 0x6A80u, "a private tag cut short in 'A5'" },
        { "82024121 83026F09 8A0105 8B036F0601 800104 A503DF8101", 0x6A80u, "a private tag of three octets with no length in 'A5'" },
        { "82024121 83026F09 8A0105 8B036F0601 800104 A505DF80010100", 0x6A80u, "a private tag numbered with a leading zero in 'A5'" },
        { "82027821 83025F02 8A0105 8B032F0605 81020100 C606900180950108", 0x6A80u, "a usage qualifier last" },
        { "82027821 83025F02 8A0105 8B032F0605 81020100 C605900083 0101", 0x6A80u, "an empty PS_DO" },
        { "82027821 83025F02 8A0105 8B032F0605 81020100 C609900180950108830101", 0x9000u, "a usage qualifier, a key" },
        { "8204 41210000 83026F09 8A0105 8B036F0601 800104", 0x6A80u, "a transparent EF with a record length" },
        { "8202 4221 83026F0B 8A0105 8B036F0601 800104", 0x6A80u, "a linear fixed EF without one" },
        { "82024121 83026F09 8405A000000087 8A0105 8B036F0601 800104", 0x6A80u, "an EF with a DF name" },
        { "82024121 83026F09 8A0105 8B036F0600 800104", 0x6A80u, "an access rule in record 0" },
        { "82024121 83026F09 8A0105 8B036F0601 800104 880109", 0x6A80u, "an SFI with b3 to b1 set" },
        { "82024121 83026F09 8A0105 8B036F0601 800104 A503860110", 0x6A80u, "a maximum for a transparent EF" },
        { "82027821 83025F02 8A0105 8B032F0605 81020100 C606900180830101 A503C10155", 0x6A80u, "a pattern for a DF" },
    };
    size_t i;

    fresh_with(TEST_IMAGE_RFM);
    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        unsigned sw;

        CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
        sw = CREATE(rows[i].objects);
        if (sw != rows[i].sw) {
            CHECK(false);
            printf("  CREATE FILE, %s: %04X where %04X\n", rows[i].what, sw, rows[i].sw);
        }
        /* What was made goes again: the image has few nodes to spare. */
        if (sw == 0x9000u) {
            char delete_hex[24];
            const char *fid = strstr(rows[i].objects, "8302");

            CHECK(fid != NULL);
            snprintf(delete_hex, sizeof(delete_hex), "00E4000002 %.4s", fid + 4);
            CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
            CHECK_EQ_U(DELETE(delete_hex), 0x9000u);
        }
    }
    /* An empty '88': no SFI, so the identifier's five low bits are none (Table 3). */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(CREATE("82024121 83026F0C 8A0105 8B036F0601 800104 8800"), 0x9000u);
    CHECK_EQ_U(run_hex("00B08C0001"), 0x6A82u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(CREATE("82024121 83026F0D 8A0105 8B036F0601 800104 880158"), 0x9000u);
    CHECK_EQ_U(run_hex("00B08B0001"), 0x9000u);

    /* RESIZE FILE: a BER-TLV EF, then a transparent one. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(CREATE("82027921 83026F04 8A0105 8B036F0601 800110 A506860120840101"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(RESIZE("83026F04"), 0x6A80u);
    CHECK_EQ_U(RESIZE("83026F04 800120 A503860110"), 0x6A80u);
    CHECK_EQ_U(RESIZE("83026F04 A506860120840101"), 0x6A80u);
    CHECK_EQ_U(with_fcp("80D40200", "83026F04 A503860140", "RESIZE_FILE"), 0x6B00u);
    CHECK_EQ_U(RESIZE("83026F04 800110 A503860140"), 0x9000u);
    /* Row A136: private objects of two and three octets of tag in RESIZE FILE's 'A5' (Table 18) skipped; another refused. */
    CHECK_EQ_U(RESIZE("83026F04 800110 A50C860140 DF210100 FF81010100"), 0x9000u);
    CHECK_EQ_U(RESIZE("83026F04 800110 A507860140 9F210100"), 0x6A80u);
    CHECK_EQ_U(RESIZE("83026F04 800110 A504860140 DF"), 0x6A80u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(CREATE("82024121 83026F21 8A0105 8B036F0601 800104"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(RESIZE("83026F21"), 0x6A80u);
    CHECK_EQ_U(with_fcp("80D40100", "83026F21 800108", "RESIZE_FILE"), 0x6B00u);
    CHECK_EQ_U(RESIZE("83026F21 800108"), 0x9000u);
    /* A BER-TLV EF with no maximum: a reserved size below what its objects take keeps them (the body is what they take). */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(CREATE("82027921 83026F05 8A0105 8B036F0601 800130 A503840101"), 0x9000u);
    CHECK_EQ_U(run_hex("80DB0080 16 8114 0102030405060708090A0B0C0D0E0F1011121314") & 0xFF00u, 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(RESIZE("83026F05 800104"), 0x9000u);
    CHECK_EQ_U(run_hex("80CB008001 81") & 0xFF00u, 0x6100u);
    /*
     * Mode 0 with a maximum below the reserved size: refused before anything is deleted, the object still there. With a
     * transfer on the object, mode 0 that deletes it ends the transfer: no tag pointer (clause 6.10.1).
     */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(RESIZE("83026F05 800140 A503860110"), 0x6A80u);
    CHECK_EQ_U(run_hex("00A4000C026F05"), 0x9000u);
    CHECK_EQ_U(run_hex("80CB008001 81") & 0xFF00u, 0x6100u);
    CHECK(card.sel.tag.tag == 0x81u);
    CHECK_EQ_U(RESIZE("83026F05 A503860110"), 0x9000u);
    CHECK(card.sel.tag.tag == 0u && card.sel.tag.mode == 0u);
    CHECK_EQ_U(run_hex("80CB008001 81"), 0x6A88u);
}

/* What is selected after each command, on this channel and on another (clauses 6.3.1, 6.4.1, 6.10.1). */
static void test_selections_after(void)
{
    urdos_file_info info;
    urdos_node usim_arr;
    uint8_t record[64];

    /* A cyclic EF made: its record pointer on the last created record. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(CREATE("820446210004 83026F0B 8A0105 8B036F0601 80010C"), 0x9000u);
    CHECK_EQ_U(card.sel.record, 3u);
    CHECK_EQ_U(run_hex("00B2000404"), 0x9000u);
    /* An EF deleted while another is current: the directory stays and no EF is selected. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(CREATE("82024121 83026F09 8A0105 8B036F0601 800104"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C026F03"), 0x9000u);
    CHECK_EQ_U(DELETE("00E4000002 6F09"), 0x9000u);
    CHECK(card.sel.ef == URDOS_NODE_NONE);
    CHECK_EQ_U(run_hex("00B0000001"), 0x6986u);
    /* RESIZE FILE selects its EF afresh: no record pointer of the EF that was current. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(CREATE("82024121 83026F09 8A0105 8B036F0601 800104"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C026F0B"), 0x9000u);
    CHECK_EQ_U(run_hex("00B2000204"), 0x9000u);
    CHECK(card.sel.record != 0u);
    CHECK_EQ_U(RESIZE("83026F09 800108"), 0x9000u);
    CHECK(card.sel.record == 0u && card.sel.ef == urdos_fs_child(card.fs, card.sel.df, 0x6F09u));

    /* A file another channel holds alone: not resized, not deleted; once that channel is closed, deleted. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(CREATE("82020121 83026F0E 8A0105 8B036F0601 800104"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001") & 0xFF00u, 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C026F0E"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(RESIZE("83026F0E 800108"), 0x6900u);
    CHECK_EQ_U(DELETE("00E4000002 6F0E"), 0x6900u);
    CHECK_EQ_U(run_hex("0070800100"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(DELETE("00E4000002 6F0E"), 0x9000u);

    /* A target of a link refused ('69 00'): what other channels hold of it stays as it was. */
    fresh_with(TEST_IMAGE_RFM);
    usim_arr = urdos_fs_child(card.fs, tree.usim, 0x6F06u);
    CHECK(urdos_fs_info(card.fs, usim_arr, &info) && info.record_length <= sizeof(record));
    memset(record, 0xFF, sizeof(record));
    memcpy(record, (const uint8_t[]){ 0x80, 0x01, 0x5B, 0x90, 0x00, 0x84, 0x01, 0xD4, 0x90, 0x00 }, 10u);
    CHECK(urdos_fs_write_record(card.fs, usim_arr, 3u, record));
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001") & 0xFF00u, 0x9000u);
    CHECK_EQ_U(run_hex("01A4040C0CA0000000871002FF49FF0589"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4000C026F3B"), 0x9000u);
    CHECK_EQ_U(run_hex("01B2000205"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040C0CA0000000871002FF49FF0589"), 0x9000u);
    CHECK_EQ_U(DELETE("00E4000002 6F3B"), 0x6900u);
    CHECK(card.channels[1].ef == tree.fdn && card.channels[1].record == 1u);
    CHECK(urdos_fs_info(card.fs, tree.fdn, &info));

    /* An ADF current on another channel is not deleted, shareable or not (clause 6.4.1). */
    fresh_with(0u);
    adfs_deletable();
    CHECK(urdos_fs_info(card.fs, tree.isim, &info) && (info.flags & URDOS_FILE_SHAREABLE) != 0u);
    CHECK_EQ_U(run_hex(ADM1), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001") & 0xFF00u, 0x9000u);
    CHECK_EQ_U(run_hex("01A4040C0CA0000000871004FF49FF0589"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040C0CA0000000871004FF49FF0589"), 0x9000u);
    CHECK_EQ_U(DELETE("00E4000002 7FFF"), 0x6900u);
    CHECK(urdos_fs_info(card.fs, tree.isim, &info));
}

/* A transaction that does not begin: TS 102 222's commands answer '65 81', the others of the table '64 00' (card.c). */
static void test_begin_refused(void)
{
    fresh_on(TEST_ON_STORE_PAGE, TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    card_store.open = true;
    CHECK_EQ_U(CREATE("82024121 83026F09 8A0105 8B036F0601 800104"), 0x6581u);
    CHECK_EQ_U(RESIZE("83026F03 800104"), 0x6581u);
    CHECK_EQ_U(DELETE("00E4000002 6F03"), 0x6581u);
    CHECK_EQ_U(run_hex("00D6000001 00"), 0x6400u);
    card_store.open = false;
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(CREATE("82024121 83026F09 8A0105 8B036F0601 800104"), 0x9000u);
}

/*
 * A write that the owner of a slice has no page for: the command is refused and nothing of it is stored, also
 * not the part that was written before the page ran out. A command is committed whatever its status word, so the
 * refusal has to reach the transaction itself.
 */
static void test_refused_page(void)
{
    static const char UPDATE_255[] =
        "00D60000FF"
        "5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A"
        "5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A"
        "5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A"
        "5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A"
        "5A5A5A";
    unsigned b;

    for (b = 2u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        unsigned sw;
        size_t i;
        bool all_ff;

        fresh_on(test_stored_backing(b), TEST_IMAGE_RFM);
        /* A file of 600 octets in DFTEST: room given and not written, so it has no page yet. */
        CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
        CHECK_EQ_U(run_hex("00E0000016 6214 82024121 83026F09 8A0105 8B036F0601 80020258"), 0x9000u);
        CHECK_EQ_U(run_hex("00A4000C026F09"), 0x9000u);
        /*
         * 255 octets reach into a second unit of the slice at least (a unit is 240 octets), and the owner has no page
         * to give: where the file begins inside a unit that has its page, that part is written before the refusal.
         */
        test_slice_pages(0u);
        sw = run_hex(UPDATE_255);
        test_slice_pages(TEST_SLICE_PAGES_ALL);
        CHECK(sw == 0x6400u || sw == 0x6581u);
        if (sw != 0x6400u && sw != 0x6581u) {
            printf("  a write the owner had no page for was answered %04X\n", sw);
        }
        for (i = 0u; i < 2u; i++) {
            size_t k;

            /* While the card runs on, and after the power was lost: the file as it was, nothing of the first unit's part. */
            CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
            CHECK_EQ_U(run_hex("00A4000C026F09"), 0x9000u);
            CHECK_EQ_U(run_hex("00B00000FF"), 0x9000u);
            all_ff = out_len == 257u;
            for (k = 0u; all_ff && k < 255u; k++) {
                all_ff = out[k] == 0xFFu;
            }
            CHECK(all_ff);
            CHECK(power_cycle());
        }
        /* With pages to give, the same command is taken. */
        CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
        CHECK_EQ_U(run_hex("00A4000C026F09"), 0x9000u);
        CHECK_EQ_U(run_hex(UPDATE_255), 0x9000u);
        CHECK_EQ_U(run_hex("00B00000FF"), 0x9000u);
        CHECK(out_len == 257u && out[0] == 0x5Au && out[254] == 0x5Au);
    }
}

void test_admin(void)
{
    test_annex_d();
    test_rows();
    test_kinds();
    test_holders();
    test_pin_states();
    test_mapping_and_child();
    test_power();
    test_fuzz_strings();
    test_life_cycles();
    test_patterns();
    test_resize_and_links();
    test_data_field_rows();
    test_selections_after();
    test_begin_refused();
    test_refused_page();
}
