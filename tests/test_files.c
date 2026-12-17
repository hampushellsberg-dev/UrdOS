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

/* UrdOS tests: SELECT and the FCP, STATUS, READ BINARY, READ RECORD, SEARCH RECORD on the reference image. */
#include <string.h>

#include "check.h"
#include "urdos/atr.h"
#include "support.h"

#define USIM "A0000000871002FF49FF0589"
#define ISIM "A0000000871004FF49FF0589"

/* A case 4 command and the GET RESPONSE its '61 xx' asks for; the status of the last of the two. */
static unsigned with_response(const char *hex)
{
    unsigned sw = run_hex(hex);

    if ((sw & 0xFF00u) == 0x6100u) {
        uint8_t get[5] = { 0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu) };

        return run(get, sizeof(get));
    }
    return sw;
}

static void select_usim(void)
{
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
}

/* ---- the FCP template, clause 11.1.1.3 and 11.1.1.4, byte for byte ---- */
static void test_fcp(void)
{
    fresh();
    /*
     * MF, Table 11.3: file descriptor '78 21', identifier, proprietary information with the UICC
     * characteristics (clock stop allowed, classes B and C: '61') and the supported system commands
     * (no TERMINAL CAPABILITY yet: '00'), life cycle, EF.ARR '2F06' record 1, PIN status: of the
     * key references 01, 0A, 0B the second and third are enabled ('60').
     */
    CHECK_EQ_U(with_response("00 A4 00 04 02 3F00"), 0x9000);
    CHECK(data_is("62 31 82 02 78 21 83 02 3F 00 A5 0D 80 01 61 83 02 32 5E 87 01 01 8A 01 00 8A 01 05 8B 03 2F 06 01 C6 0C 90 01 60 83 01 01 83 01 0A 83 01 0B 81 02 3D AB"));
    /* A transparent EF, Table 11.4: '41 21', identifier, life cycle, access rule, file size, SFI 2 in b8 to b4. */
    CHECK_EQ_U(with_response("00 A4 00 04 02 2FE2"), 0x9000);
    CHECK(data_is("62 1B 82 02 41 21 83 02 2F E2 8A 01 05 8B 03 2F 06 03 80 02 00 0A 81 02 00 2A 88 01 10"));
    /* An ADF: no file identifier, its DF name; four key references, PIN 2 and both ADM enabled ('B0'). */
    CHECK_EQ_U(with_response("00 A4 04 04 0C " USIM), 0x9000);
    CHECK(data_is("62 3D 82 02 78 21 84 0C A0 00 00 00 87 10 02 FF 49 FF 05 89 A5 0C 81 03 04 0A FF 83 02 32 5E 87 01 01 8A 01 05 8B 03 2F 06 01 C6 0F 90 01 B0 83 01 81 83 01 01 83 01 0A 83 01 0B 81 02 3A 02"));
    /* A linear fixed EF: descriptor with record length and count; its SFI is in the identifier, so no '88'. */
    CHECK_EQ_U(with_response("00 A4 00 04 02 6F0B"), 0x9000);
    CHECK(data_is("62 1B 82 05 42 21 00 14 04 83 02 6F 0B 8A 01 05 8B 03 6F 06 02 80 02 00 50 81 02 00 70"));
    /* A cyclic EF without SFI: structure '6', and an empty '88'. */
    CHECK_EQ_U(with_response("00 A4 00 04 02 6F0C"), 0x9000);
    CHECK(data_is("62 1D 82 05 46 21 00 04 03 83 02 6F 0C 8A 01 05 8B 03 6F 06 02 80 02 00 0C 81 02 00 2C 88 00"));
    /* '6FE0': the low bits give no SFI, and the FCP says so instead of leaving '88' out. */
    CHECK_EQ_U(with_response("00 A4 00 04 02 6FE0"), 0x9000);
    CHECK(data_is("62 1A 82 02 41 21 83 02 6F E0 8A 01 05 8B 03 6F 06 02 80 02 00 02 81 02 00 22 88 00"));
    /* A file larger than 255 bytes: the size takes both bytes. */
    CHECK_EQ_U(with_response("00 A4 00 04 02 6F20"), 0x9000);
    CHECK(data_is("62 1B 82 02 41 21 83 02 6F 20 8A 01 05 8B 03 6F 06 02 80 02 01 2C 81 02 01 4C 88 01 08"));
    /* A DF below the ADF. */
    CHECK_EQ_U(with_response("00 A4 00 04 02 5F3B"), 0x9000);
    CHECK(data_is("62 2E 82 02 78 21 83 02 5F 3B A5 07 83 02 32 5E 87 01 01 8A 01 05 8B 03 6F 06 01 C6 0F 90 01 B0 83 01 81 83 01 01 83 01 0A 83 01 0B 81 02 32 87"));
    /* The other application: the same key reference 81 is another PIN there, and it is disabled ('30'). */
    CHECK_EQ_U(with_response("00 A4 04 04 0C " ISIM), 0x9000);
    CHECK(data_is("62 3D 82 02 78 21 84 0C A0 00 00 00 87 10 04 FF 49 FF 05 89 A5 0C 81 03 04 0A FF 83 02 32 5E 87 01 01 8A 01 05 8B 03 2F 06 01 C6 0F 90 01 30 83 01 81 83 01 01 83 01 0A 83 01 0B 81 02 33 34"));
    /* A linked file: its own identifier and access rule, the structure of the file it links to. */
    CHECK_EQ_U(with_response("00 A4 08 04 04 7F10 6F3B"), 0x9000);
    CHECK(data_is("62 1D 82 05 42 21 00 05 02 83 02 6F 3B 8A 01 05 8B 03 6F 06 02 80 02 00 0A 81 02 00 20 88 00"));
    /* A deactivated file is selected with the warning, and its FCP shows the state. */
    select_usim();
    CHECK_EQ_U(run_hex("00 A4 00 04 02 6F1E"), 0x6283);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x1C), 0x9000);
    CHECK(data_is("62 1A 82 02 41 21 83 02 6F 1E 8A 01 04 8B 03 6F 06 02 80 02 00 02 81 02 00 22 88 00"));
    CHECK_EQ_U(card.sel.ef, tree.deactivated);
}

/* The MF's FCP and the ATR state the same electrical facts, each in its own coding. */
static void test_fcp_follows_features(void)
{
    static urdos_features other;
    uint8_t atr[URDOS_ATR_MAX];

    other = urdos_build_features;
    other.clock_stop = URDOS_CLOCK_STOP_LOW;
    other.voltage_classes = URDOS_VOLTAGE_CLASS_A;
    other.terminal_capability = true;
    test_image_build();
    urdos_card_init(&card, &other, &ref_fs);
    urdos_card_power_on(&card);
    /* A plain image: no platform, so no TB3 (the eUICC's functions, core/src/card.c). */
    CHECK_EQ_U(urdos_card_atr(&card, atr, sizeof(atr)), 14);
    CHECK_EQ_U(atr[5], 0x41); /* TA3: clock stop in state low, class A */
    CHECK_EQ_U(with_response("00 A4 00 04 02 3F00"), 0x9000);
    CHECK_EQ_U(out[12], 0x80);
    CHECK_EQ_U(out[14], 0x18); /* Table 11.6: not allowed unless at low level, class A */
    CHECK_EQ_U(out[19], 0x87); /* after '80' and '83', the available memory */
    CHECK_EQ_U(out[21], 0x01); /* TERMINAL CAPABILITY is supported */
    CHECK_EQ_U(urdos_features_uicc_characteristics(&urdos_build_features), 0x61);
    other.clock_stop = URDOS_CLOCK_STOP_HIGH;
    other.voltage_classes = URDOS_VOLTAGE_CLASS_A | URDOS_VOLTAGE_CLASS_B | URDOS_VOLTAGE_CLASS_C;
    CHECK_EQ_U(urdos_features_uicc_characteristics(&other), 0x74);
    other.clock_stop = URDOS_CLOCK_STOP_NOT_SUPPORTED;
    other.voltage_classes = URDOS_VOLTAGE_CLASS_C;
    CHECK_EQ_U(urdos_features_uicc_characteristics(&other), 0x40);
}

/* ---- SELECT by file identifier: Table 8.1 on the reference tree ---- */
static void test_select_by_file_id(void)
{
    fresh();
    /* From the MF: its children; an application has no identifier until it is the current one. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x9000);
    CHECK_EQ_U(card.sel.df, tree.mf);
    CHECK_EQ_U(card.sel.ef, tree.iccid);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2F00"), 0x9000); /* from an EF: the files beside it */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7FFF"), 0x6A82);
    CHECK_EQ_U(card.sel.ef, tree.dir);                  /* a failed selection changes nothing */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x6A82); /* a file of the USIM, not reachable from here */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 5F3A"), 0x6A82); /* a grandchild */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7F10"), 0x9000);
    CHECK_EQ_U(card.sel.df, tree.telecom);
    CHECK_EQ_U(card.sel.ef, URDOS_NODE_NONE);           /* a directory: no current EF */
    /* From DF.TELECOM (a child of the MF): itself, its children, the MF. Not the MF's files. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7F10"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x6A82);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 5F3A"), 0x9000);
    CHECK_EQ_U(card.sel.df, tree.phonebook);
    /* From the phone book: its parent by identifier, its own file. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 4F30"), 0x9000);
    CHECK_EQ_U(card.sel.ef, tree.pbr);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F06"), 0x6A82); /* a file of the parent */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7F10"), 0x9000); /* the parent */
    CHECK_EQ_U(card.sel.df, tree.telecom);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(card.sel.df, tree.mf);

    /* With an application: '7FFF' is its ADF from anywhere. */
    select_usim();
    CHECK_EQ_U(card.sel.df, tree.usim);
    CHECK_EQ_U(card.sel.adf, tree.usim);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x9000);
    CHECK_EQ_U(card.sel.ef, tree.imsi);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7F10"), 0x6A82); /* Table 8.1: from ADF1 no DF of the MF */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x6A82);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 5F3B"), 0x9000);
    CHECK_EQ_U(card.sel.df, tree.gsm_access);
    /* From DF3: MF, ADF1, the DF beside it, its own file. Not the ADF's files. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 4F20"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x6A82);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 5F3C"), 0x9000); /* the DF beside the current one */
    CHECK_EQ_U(card.sel.df, tree.df_other);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 4F20"), 0x6A82); /* a file of the DF beside it */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7FFF"), 0x9000);
    CHECK_EQ_U(card.sel.df, tree.usim);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(card.sel.adf, tree.usim); /* the application stays active */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7FFF"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7F10"), 0x6A82);
    /* The link is found under its own name in DF.TELECOM. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7F10"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F3B"), 0x9000);
    CHECK_EQ_U(card.sel.ef, tree.telecom_fdn_link);
    CHECK_EQ_U(card.sel.df, tree.telecom);

    /* Empty data field: only with P2 = '0C', and the MF becomes current. */
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x00, 0x0C), 0x9000);
    CHECK_EQ_U(card.sel.df, tree.mf);
    CHECK_EQ_U(card.sel.ef, URDOS_NODE_NONE);
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x00, 0x0C, 0x00), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x00, 0x04), 0x6A86);
    /* A file identifier is two bytes. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 01 3F"), 0x6A87);
    CHECK_EQ_U(run_hex("00 A4 00 0C 03 3F0000"), 0x6A87);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00 00"), 0x9000); /* with an Le byte */

    /* Table 11.1: P1 values that are not defined. */
    CHECK_EQ_U(run_hex("00 A4 02 0C 02 3F00"), 0x6A86);
    CHECK_EQ_U(run_hex("00 A4 05 0C 02 3F00"), 0x6A86);
    CHECK_EQ_U(run_hex("00 A4 0C 0C 02 3F00"), 0x6A86);
    CHECK_EQ_U(run_hex("00 A4 80 0C 02 3F00"), 0x6A86);
    /* Table 11.2: return forms that are not defined; name bits without P1 = '04'. */
    CHECK_EQ_U(run_hex("00 A4 00 00 02 3F00"), 0x6A86);
    CHECK_EQ_U(run_hex("00 A4 00 08 02 3F00"), 0x6A86);
    CHECK_EQ_U(run_hex("00 A4 00 8C 02 3F00"), 0x6A86);
    CHECK_EQ_U(run_hex("00 A4 00 14 02 3F00"), 0x6A86);
    CHECK_EQ_U(run_hex("00 A4 00 0D 02 3F00"), 0x6A86);
    CHECK_EQ_U(run_hex("00 A4 00 4C 02 3F00"), 0x6A86);
    CHECK_EQ_U(run_hex("00 A4 08 0E 02 2FE2"), 0x6A86);
}

/* ---- SELECT child DF, parent DF ---- */
static void test_select_child_and_parent(void)
{
    fresh();
    CHECK_EQ_U(run_hex("00 A4 01 0C 02 7F10"), 0x9000);
    CHECK_EQ_U(card.sel.df, tree.telecom);
    CHECK_EQ_U(run_hex("00 A4 01 0C 02 6F06"), 0x6A82); /* an EF is no child DF */
    CHECK_EQ_U(run_hex("00 A4 01 0C 02 5F3A"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 01 0C 02 7F10"), 0x6A82); /* the parent is no child */
    CHECK_EQ_U(run_hex("00 A4 01 0C 01 7F"), 0x6A87);
    CHECK_EQ_U(run_hex("00 A4 01 0C 00"), 0x6A87);
    /* Up again, one level at a time; the MF has nothing above it. */
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x03, 0x0C), 0x9000);
    CHECK_EQ_U(card.sel.df, tree.telecom);
    CHECK_EQ_U(with_response("00 A4 03 04 00"), 0x9000);
    CHECK_EQ_U(out[8], 0x3F);
    CHECK_EQ_U(card.sel.df, tree.mf);
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x03, 0x0C), 0x6A82);
    CHECK_EQ_U(run_hex("00 A4 03 0C 02 3F00"), 0x6A87); /* no data field with this P1 */
    /* The parent of a DF in an application is the ADF, and the ADF hangs off the MF. */
    select_usim();
    CHECK_EQ_U(run_hex("00 A4 01 0C 02 5F3B"), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x03, 0x0C), 0x9000);
    CHECK_EQ_U(card.sel.df, tree.usim);
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x03, 0x0C), 0x9000);
    CHECK_EQ_U(card.sel.df, tree.mf);
}

/* ---- SELECT by path: Table 8.2 and the restrictions below it ---- */
static void test_select_by_path(void)
{
    fresh();
    /* From the MF, whatever is current. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 02 2FE2"), 0x9000);
    CHECK_EQ_U(card.sel.ef, tree.iccid);
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7F10 5F3A"), 0x9000);
    CHECK_EQ_U(card.sel.df, tree.phonebook);
    CHECK_EQ_U(run_hex("00 A4 08 0C 06 7F10 5F3A 4F30"), 0x9000);
    CHECK_EQ_U(card.sel.ef, tree.pbr);
    CHECK_EQ_U(card.sel.df, tree.phonebook);
    CHECK_EQ_U(run_hex("00 A4 08 0C 02 2F05"), 0x9000);
    CHECK_EQ_U(card.sel.df, tree.mf);
    /* '7FFF' needs a current application. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7FFF 6F07"), 0x6A82);
    CHECK_EQ_U(run_hex("00 A4 08 0C 02 7FFF"), 0x6A82);
    CHECK_EQ_U(card.sel.ef, tree.pl);
    select_usim();
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7FFF 6F07"), 0x9000);
    CHECK_EQ_U(card.sel.ef, tree.imsi);
    CHECK_EQ_U(card.sel.df, tree.usim);
    CHECK_EQ_U(run_hex("00 A4 08 0C 06 7FFF 5F3B 4F20"), 0x9000);
    CHECK_EQ_U(card.sel.df, tree.gsm_access);
    CHECK_EQ_U(run_hex("00 A4 08 0C 02 7FFF"), 0x9000);
    CHECK_EQ_U(card.sel.df, tree.usim);
    CHECK_EQ_U(card.sel.ef, URDOS_NODE_NONE);
    /* A path leaves the application without ending it. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7F10 6F06"), 0x9000);
    CHECK_EQ_U(card.sel.adf, tree.usim);
    /* What a path does not reach. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7FFF 6F99"), 0x6A82);
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7F6F 6F7E"), 0x6A82); /* a DF the card does not have */
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 2FE2 2F00"), 0x6A82); /* an EF in the middle */
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 3F00 2FE2"), 0x6A82); /* the MF's own identifier at the start */
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7F10 7FFF"), 0x6A82); /* '7FFF' anywhere but at the start */
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7FD0 6F07"), 0x6A82); /* a package's temporary identifier is no file */
    CHECK_EQ_U(card.sel.ef, tree.telecom_arr);
    /* An empty or odd path. */
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x08, 0x0C), 0x6A87);
    CHECK_EQ_U(run_hex("00 A4 08 0C 03 7F106F"), 0x6A87);
    CHECK_EQ_U(run_hex("00 A4 09 0C 01 6F"), 0x6A87);

    /* From the current directory. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 02 7F10"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 09 0C 04 5F3A 4F30"), 0x9000);
    CHECK_EQ_U(card.sel.ef, tree.pbr);
    CHECK_EQ_U(run_hex("00 A4 09 0C 02 4F30"), 0x9000);     /* the phone book is current now */
    CHECK_EQ_U(run_hex("00 A4 09 0C 02 6F06"), 0x6A82);     /* not below it */
    CHECK_EQ_U(run_hex("00 A4 09 0C 04 5F3A 4F30"), 0x6A82); /* the current DF's own identifier */
    CHECK_EQ_U(run_hex("00 A4 09 0C 04 7FFF 6F07"), 0x6A82); /* '7FFF' is for paths from the MF */
    CHECK_EQ_U(run_hex("00 A4 08 0C 02 7FFF"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 09 0C 04 5F3B 4F20"), 0x9000);
    CHECK_EQ_U(card.sel.ef, tree.kc);
    /* With the FCP. */
    CHECK_EQ_U(with_response("00 A4 08 04 04 7FFF 6F07"), 0x9000);
    CHECK(data_is("62 1B 82 02 41 21 83 02 6F 07 8A 01 05 8B 03 6F 06 02 80 02 00 09 81 02 00 29 88 01 38"));
}

/* ---- SELECT by DF name: clauses 8.5.1 to 8.5.4 ---- */
static void test_select_by_name(void)
{
    fresh();
    /* The full name, and right truncated ones down to one byte. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " ISIM), 0x9000);
    CHECK_EQ_U(card.sel.adf, tree.isim);
    CHECK_EQ_U(card.sel.df, tree.isim);
    CHECK_EQ_U(urdos_fs_last_application(&ref_fs), tree.isim);
    CHECK_EQ_U(run_hex("00 A4 04 0C 07 A0000000871004"), 0x9000);
    CHECK_EQ_U(card.sel.adf, tree.isim);
    CHECK_EQ_U(run_hex("00 A4 04 0C 01 A0"), 0x9000); /* first or only occurrence: the first application */
    CHECK_EQ_U(card.sel.adf, tree.usim);
    /* Not a name on this card; longer than any name; no name at all. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 07 A0000000871003"), 0x6A82);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0D " USIM "00"), 0x6A82);
    CHECK_EQ_U(run_hex("00 A4 04 0C 10 " USIM "00000000"), 0x6A82);
    CHECK_EQ_U(run_hex("00 A4 04 0C 11 " USIM "0000000000"), 0x6A87);
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x04, 0x0C), 0x6A87);
    CHECK_EQ_U(card.sel.adf, tree.usim);

    /* Next and previous from the active application; no further one in that direction. */
    CHECK_EQ_U(run_hex("00 A4 04 0E 05 A000000087"), 0x9000);
    CHECK_EQ_U(card.sel.adf, tree.isim);
    CHECK_EQ_U(run_hex("00 A4 04 0E 05 A000000087"), 0x6A82);
    CHECK_EQ_U(card.sel.adf, tree.isim);
    CHECK_EQ_U(run_hex("00 A4 04 0F 05 A000000087"), 0x9000);
    CHECK_EQ_U(card.sel.adf, tree.usim);
    CHECK_EQ_U(run_hex("00 A4 04 0F 05 A000000087"), 0x6A82);
    CHECK_EQ_U(run_hex("00 A4 04 0E 07 A0000000871002"), 0x6A82); /* the next one is not a USIM */
    /* Last: the application that was active last, also after a reset. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " ISIM), 0x9000);
    urdos_card_reset(&card);
    CHECK_EQ_U(card.sel.adf, URDOS_NODE_NONE);
    CHECK_EQ_U(run_hex("00 A4 04 0D 05 A000000087"), 0x9000);
    CHECK_EQ_U(card.sel.adf, tree.isim);
    /*
     * The last USIM is the USIM selected before the ISIM (TS 31.102 v19.5 clause
     * 5.1.1.1: "the USIM application stored as the last USIM application").
     */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0D 07 A0000000871002"), 0x9000);
    CHECK_EQ_U(card.sel.adf, tree.usim);
    /* And now the USIM is the most recent: the partial name of both finds it. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0D 05 A000000087"), 0x9000);
    CHECK_EQ_U(card.sel.adf, tree.usim);
    /*
     * With no application active, next and previous "have no meaning if an application has not been previously selected
     * in the same session and shall return an appropriate error code" (clause 5.1.1.1): '6A 82'.
     */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0E 05 A000000087"), 0x6A82);
    CHECK_EQ_U(card.sel.adf, URDOS_NODE_NONE);
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0F 05 A000000087"), 0x6A82);
    CHECK_EQ_U(card.sel.adf, URDOS_NODE_NONE);

    /* Selecting another application ends the session of the first; reselecting starts it again. */
    select_usim();
    CHECK_EQ_U(run_hex("80 F2 01 0C 00"), 0x9000);
    CHECK(card.sel.application_initialized);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x9000);
    select_usim();
    CHECK(!card.sel.application_initialized);
    CHECK_EQ_U(card.sel.ef, URDOS_NODE_NONE);

    /* Termination: only of the active application, and then all is as after the ATR. */
    CHECK_EQ_U(run_hex("00 A4 04 4C 0C " ISIM), 0x6985);
    CHECK_EQ_U(card.sel.adf, tree.usim);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 04 4C 0C " USIM), 0x9000);
    CHECK_EQ_U(card.sel.adf, URDOS_NODE_NONE);
    CHECK_EQ_U(card.sel.df, tree.mf);
    CHECK_EQ_U(card.sel.ef, URDOS_NODE_NONE);
    CHECK_EQ_U(run_hex("00 A4 04 4C 0C " USIM), 0x6985); /* nothing is active any more */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7FFF"), 0x6A82);
    CHECK_EQ_U(urdos_fs_last_application(&ref_fs), tree.usim);
    /* Session control values Table 11.2 does not define. */
    CHECK_EQ_U(run_hex("00 A4 04 2C 0C " USIM), 0x6A86);
    CHECK_EQ_U(run_hex("00 A4 04 6C 0C " USIM), 0x6A86);
}

/* ---- STATUS, clause 11.1.2 ---- */
static void test_status(void)
{
    fresh();
    /* The FCP of the current directory, under the rules of clause 7.3.1.1.5.1. */
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x00, 0x00), 0x6C33);
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x00, 0x33), 0x9000);
    CHECK(data_is("62 31 82 02 78 21 83 02 3F 00 A5 0D 80 01 61 83 02 32 5E 87 01 01 8A 01 00 8A 01 05 8B 03 2F 06 01 C6 0C 90 01 60 83 01 01 83 01 0A 83 01 0B 81 02 3D AB"));
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x00, 0x40), 0x6C33);
    /* Fewer bytes than there are: Le bytes, and '61 xx' for the rest. */
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x00, 0x04), 0x612F);
    CHECK(data_is("62 31 82 02"));
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x2F), 0x9000);
    CHECK_EQ_U(out[0], 0x78);
    /* It is the directory, also while an EF is selected. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7F10 6F06"), 0x9000);
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x00, 0x00), 0x6C2D);
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x00, 0x2D), 0x9000);
    CHECK_EQ_U(out[8], 0x7F);
    CHECK_EQ_U(out[9], 0x10);
    CHECK_EQ_U(card.sel.ef, tree.telecom_arr); /* and STATUS selects nothing */
    /* No data. */
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x0C, 0x00), 0x9000);
    CHECK_EQ_U(out_len, 2);
    /* The DF name of the application: none is active yet. */
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x01, 0x00), 0x6900);
    select_usim();
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x01, 0x00), 0x6C0E);
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x01, 0x01, 0x0E), 0x9000);
    CHECK(data_is("84 0C " USIM));
    CHECK(card.sel.application_initialized);
    /* The name is that of the application, wherever the current directory is. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x01, 0x0E), 0x9000);
    CHECK(data_is("84 0C " USIM));
    /* The terminal announces the end of the session. */
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x02, 0x0C, 0x00), 0x9000);
    CHECK(!card.sel.application_initialized);
    /* Tables 11.8 and 11.9: any other value is RFU. */
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x03, 0x00, 0x00), 0x6A86);
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x80, 0x00, 0x00), 0x6A86);
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x02, 0x00), 0x6A86);
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x04, 0x00), 0x6A86);
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x8C, 0x00), 0x6A86);
}

/* ---- READ BINARY, clause 11.1.3 ---- */
static void test_read_binary(void)
{
    unsigned i;

    fresh();
    /* Nothing is selected yet. */
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x0A), 0x6986);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x0A), 0x9000);
    CHECK(data_is("98 88 02 21 43 65 87 09 21 F3"));
    /* A part, from an offset. No '61 xx' follows: Le bytes were asked for and given. */
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x02, 0x03), 0x9000);
    CHECK(data_is("02 21 43"));
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x09, 0x01), 0x9000);
    CHECK(data_is("F3"));
    /* More than the file has from there: '6C' with what it has (clause 7.3.1.1.5.1 rule 1). */
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x00), 0x6C0A);
    CHECK_EQ_U(out_len, 2);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x0B), 0x6C0A);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x04, 0x0A), 0x6C06);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x04, 0x06), 0x9000);
    /* An offset that is not in the file. */
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x0A, 0x01), 0x6B00);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x7F, 0xFF, 0x01), 0x6B00);
    /* A record file is not read this way; neither is a directory's "current EF". */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2F00"), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x18), 0x6981);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x0A), 0x6986);

    /* By SFI in the current directory; the file becomes the current EF. */
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x82, 0x00, 0x0A), 0x9000);
    CHECK(data_is("98 88 02 21 43 65 87 09 21 F3"));
    CHECK_EQ_U(card.sel.ef, tree.iccid);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x08, 0x02), 0x9000);
    CHECK(data_is("21 F3"));
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x85, 0x01, 0x02), 0x9000); /* EF.PL: '2F05', SFI 5 from the identifier */
    CHECK(data_is("6E FF"));
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x87, 0x00, 0x09), 0x6A82); /* SFI 7 is in the USIM, not here */
    CHECK_EQ_U(card.sel.ef, tree.pl);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x9E, 0x00, 0x18), 0x6981); /* SFI 30 is EF.DIR, a record file; it is selected */
    CHECK_EQ_U(card.sel.ef, tree.dir);
    /* Table 11.10: with b8 set, b7 and b6 are zero and b5 to b1 are an SFI from 1 to 30. */
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x80, 0x00, 0x01), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x9F, 0x00, 0x01), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0xC2, 0x00, 0x01), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0xA2, 0x00, 0x01), 0x6A86);

    select_usim();
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x87, 0x00, 0x09), 0x9000);
    CHECK(data_is("08 09 10 10 10 32 54 76 98"));
    /* A file of 300 bytes: Le = '00' is 256 bytes; the offset takes 15 bits. */
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x81, 0x00, 0x00), 0x9000);
    CHECK_EQ_U(out_len, 258);
    for (i = 0; i < 256u; i++) {
        if (out[i] != (uint8_t)i) {
            break;
        }
    }
    CHECK_EQ_U(i, 256);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x01, 0x00, 0x00), 0x6C2C); /* 44 bytes from offset 256 */
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x01, 0x00, 0x2C), 0x9000);
    CHECK_EQ_U(out[0], 0x00);
    CHECK_EQ_U(out[43], 0x2B);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x01, 0x2B, 0x01), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x01, 0x2C, 0x01), 0x6B00);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x2D, 0xFF), 0x9000);
    CHECK_EQ_U(out_len, 257);
    CHECK_EQ_U(out[254], 0x2B);

    /* A deactivated file is not read, unless it is marked readable in that state. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F1E"), 0x6283);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x02), 0x6984);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F1D"), 0x6283);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x02), 0x9000);
    CHECK(data_is("E0 E1"));
    /* A link reads the content of the file it links to. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7F10 6F3B"), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x02, 0x04, 0x05), 0x9000);
    CHECK(data_is("22 22 22 22 22"));
}

/* ---- READ RECORD, clause 11.1.5 ---- */
static void test_read_record(void)
{
    fresh();
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x01, 0x04, 0x18), 0x6986);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2F00"), 0x9000);
    /* Absolute mode. */
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x02, 0x04, 0x18), 0x9000);
    CHECK(data_is("6112 4F0C " ISIM " 5004 4953494D FFFF"));
    CHECK_EQ_U(card.sel.record, 0); /* the record pointer is not affected */
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x03, 0x04, 0x18), 0x6A83);
    /* Current mode with no current record. */
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x04, 0x18), 0x6A83);
    /* One complete record: a longer Le, or '00', gets '6C' with its length. */
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x01, 0x04, 0x00), 0x6C18);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x01, 0x04, 0x19), 0x6C18);
    /* A shorter one gets that many bytes and '61 xx' for the rest (rule 3). */
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x01, 0x04, 0x04), 0x6114);
    CHECK(data_is("6112 4F0C"));
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x14), 0x9000);
    CHECK_EQ_U(out[0], 0xA0);
    /* Modes Table 11.11 does not define; a record number with next or previous. */
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x01, 0x00, 0x18), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x01, 0x01, 0x18), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x01, 0x05, 0x18), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x01, 0x06, 0x18), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x01, 0x07, 0x18), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x01, 0x02, 0x18), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x01, 0x03, 0x18), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x01, 0xFC, 0x18), 0x6A86); /* SFI 31 */
    /* A transparent file has no records. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x01, 0x04, 0x0A), 0x6981);

    /* Next and previous on a linear fixed EF of four records. */
    select_usim();
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0B"), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x02, 0x00), 0x6C14); /* '6C': nothing has been read, so nothing moves */
    CHECK_EQ_U(card.sel.record, 0);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x02, 0x14), 0x9000); /* next with no pointer: the first record */
    CHECK_EQ_U(out[0], 0xA0);
    CHECK_EQ_U(out[13], 0xA0);
    CHECK_EQ_U(card.sel.record, 1);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x04, 0x14), 0x9000); /* current */
    CHECK_EQ_U(out[13], 0xA0);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x03, 0x14), 0x6A83); /* previous at the first record: no data, no move */
    CHECK_EQ_U(card.sel.record, 1);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x02, 0x14), 0x9000);
    CHECK_EQ_U(out[13], 0xB0);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x02, 0x14), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x02, 0x14), 0x9000);
    CHECK_EQ_U(out[13], 0xD0);
    CHECK_EQ_U(card.sel.record, 4);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x02, 0x14), 0x6A83); /* next at the last record */
    CHECK_EQ_U(card.sel.record, 4);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x03, 0x14), 0x9000);
    CHECK_EQ_U(out[13], 0xC0);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x02, 0x04, 0x14), 0x9000); /* absolute: the pointer stays at 3 */
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x04, 0x14), 0x9000);
    CHECK_EQ_U(out[13], 0xC0);
    /* A selection resets the pointer; previous with no pointer is the last record. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0B"), 0x9000);
    CHECK_EQ_U(card.sel.record, 0);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x03, 0x14), 0x9000);
    CHECK_EQ_U(out[13], 0xD0);
    CHECK_EQ_U(card.sel.record, 4);

    /* A cyclic EF goes round in both directions (clause 8.2.2.3). */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0C"), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x02, 0x04), 0x9000);
    CHECK(data_is("01 01 01 01"));
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x03, 0x04), 0x9000); /* previous from the first: the last */
    CHECK(data_is("03 03 03 03"));
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x02, 0x04), 0x9000); /* next from the last: the first */
    CHECK(data_is("01 01 01 01"));
    CHECK_EQ_U(card.sel.record, 1);

    /* By SFI: the file becomes current and its pointer is reset. */
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x03, 0x5C, 0x14), 0x9000); /* SFI 11, record 3 */
    CHECK_EQ_U(out[13], 0xC0);
    CHECK_EQ_U(card.sel.ef, tree.lf);
    CHECK_EQ_U(card.sel.record, 0);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x02, 0x14), 0x9000);
    CHECK_EQ_U(card.sel.record, 1);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x5A, 0x14), 0x9000); /* SFI 11 again with next: from the start again */
    CHECK_EQ_U(out[13], 0xA0);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x01, 0x64, 0x14), 0x6A82); /* SFI 12: the cyclic file has none */
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x01, 0x3C, 0x09), 0x6981); /* SFI 7 is the IMSI, a transparent file */
}

/* ---- SEARCH RECORD, clause 11.1.7, by the procedures of TS 102 230-2 v17.5 clause 6.9.1.7 ---- */
static void test_search_simple(void)
{
    fresh();
    select_usim();
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0B"), 0x9000);
    /* Procedure 1, steps 7 to 9: forward from record 1. */
    CHECK_EQ_U(with_response("00 A2 01 04 04 A0A1A2B0"), 0x9000);
    CHECK(data_is("01 02 03 04"));
    /* Steps 10 to 13: backward from record 2; the pointer is at the first record found. */
    CHECK_EQ_U(with_response("00 A2 02 05 04 A0A1A2B0"), 0x9000);
    CHECK(data_is("02 01"));
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x04, 0x14), 0x9000);
    CHECK_EQ_U(out[13], 0xB0);
    /* Steps 14 to 17: nothing found, no data, and the pointer stays. */
    CHECK_EQ_U(run_hex("00 A2 01 04 04 A0A2A3A4"), 0x9000);
    CHECK_EQ_U(out_len, 2);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x04, 0x14), 0x9000);
    CHECK_EQ_U(out[13], 0xB0);
    /* Steps 18 to 23: P1 = '00' is the current record; there is none after a selection. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0B"), 0x9000);
    CHECK_EQ_U(run_hex("00 A2 00 04 04 A0A1A2B0"), 0x6A83);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x02, 0x14), 0x9000);
    CHECK_EQ_U(with_response("00 A2 00 04 04 A0A1A2B0"), 0x9000);
    CHECK(data_is("01 02 03 04"));
    /* Steps 24 to 29: the same backward. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0B"), 0x9000);
    CHECK_EQ_U(run_hex("00 A2 00 05 04 A0A1A2B0"), 0x6A83);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x03, 0x14), 0x9000);
    CHECK_EQ_U(with_response("00 A2 00 05 04 A0A1A2B0"), 0x9000);
    CHECK(data_is("04 03 02 01"));

    /* Procedure 3: by SFI. A failed search still made the file current and reset its pointer. */
    CHECK_EQ_U(with_response("00 A2 01 B4 03 21F2FF"), 0x9000);
    CHECK(data_is("01"));
    CHECK_EQ_U(card.sel.ef, tree.sfi_file);
    CHECK_EQ_U(run_hex("00 A2 01 B4 03 22F2FF"), 0x9000);
    CHECK_EQ_U(out_len, 2);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x02, 0x08), 0x9000);
    CHECK(data_is("21 F2 FF 54 45 53 54 00"));

    /* What the modem of the recorded bring-up asks: the records that are all 'FF' or all '00'. */
    CHECK_EQ_U(with_response("00 A2 01 B4 08 FFFFFFFFFFFFFF00"), 0x9000);
    CHECK(data_is("02"));
    CHECK_EQ_U(run_hex("00 A2 01 B4 08 FFFFFFFFFFFFFFFF"), 0x9000);
    CHECK_EQ_U(out_len, 2);

    /* A record number past the end; a string longer than a record; no string. */
    CHECK_EQ_U(run_hex("00 A2 05 5C 01 A0"), 0x6A83);
    CHECK_EQ_U(run_hex("00 A2 01 B4 09 FFFFFFFFFFFFFFFFFF"), 0x6A80);
    CHECK_EQ_U(RUN(0x00, 0xA2, 0x01, 0x04), 0x6700);
    /* Table 11.12: reserved modes, the proprietary one, SFI 31. */
    CHECK_EQ_U(run_hex("00 A2 01 00 01 A0"), 0x6A86);
    CHECK_EQ_U(run_hex("00 A2 01 03 01 A0"), 0x6A86);
    CHECK_EQ_U(run_hex("00 A2 01 07 01 A0"), 0x6A81);
    CHECK_EQ_U(run_hex("00 A2 01 FC 01 A0"), 0x6A86);
    /* Not a record file; no file. */
    CHECK_EQ_U(run_hex("00 A2 01 3C 01 08"), 0x6981);
    CHECK_EQ_U(run_hex("00 A2 01 64 01 01"), 0x6A82);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7FFF"), 0x9000);
    CHECK_EQ_U(run_hex("00 A2 01 04 01 A0"), 0x6986);
    /* A cyclic file is searched like a linear one. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0C"), 0x9000);
    CHECK_EQ_U(with_response("00 A2 01 04 02 0202"), 0x9000);
    CHECK(data_is("02"));
}

static void test_search_enhanced(void)
{
    fresh();
    select_usim();
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0B"), 0x9000);
    /*
     * Procedure 2, step 5: from offset 3, forward from record 1, 'A0 A1 A2'. Records 1,
     * 2 and 3 hold it at or after offset 3. The test specification expects '02 03' here,
     * which contradicts what its own steps 7, 9, 15 and 23 expect of the same rule.
     */
    CHECK_EQ_U(with_response("00 A2 01 06 05 04 03 A0A1A2"), 0x9000);
    CHECK(data_is("01 02 03"));
    /* Step 7: backward from record 2, from offset 3, 'A0 A1 A2 B0'. */
    CHECK_EQ_U(with_response("00 A2 02 06 06 05 03 A0A1A2B0"), 0x9000);
    CHECK(data_is("02"));
    /* Step 9: forward from the next record, from offset 7, 'A1 A2'. */
    CHECK_EQ_U(with_response("00 A2 00 06 04 06 07 A1A2"), 0x9000);
    CHECK(data_is("03"));
    /* Steps 11 and 13: with next or previous, P1 is '00'. */
    CHECK_EQ_U(run_hex("00 A2 01 06 04 06 07 A1A2"), 0x6A86);
    CHECK_EQ_U(run_hex("00 A2 04 06 04 07 07 A1A2"), 0x6A86);
    /* Step 15: backward from the previous record, from offset 7, 'B1 B2'. */
    CHECK_EQ_U(with_response("00 A2 00 06 04 07 07 B1B2"), 0x9000);
    CHECK(data_is("02"));
    /* Steps 17 and 19: after the first 'B0', 'B1 B2 A0'. */
    CHECK_EQ_U(with_response("00 A2 03 06 05 0C B0 B1B2A0"), 0x9000);
    CHECK(data_is("03"));
    CHECK_EQ_U(with_response("00 A2 02 06 05 0D B0 B1B2A0"), 0x9000);
    CHECK(data_is("02 01"));
    /* Steps 21 and 23: after the first 'A2', 'B0 B1', from the next and from the previous record. */
    CHECK_EQ_U(with_response("00 A2 00 06 04 0E A2 B0B1"), 0x9000);
    CHECK(data_is("03 04"));
    CHECK_EQ_U(with_response("00 A2 00 06 04 0F A2 B0B1"), 0x9000);
    CHECK(data_is("02 01"));
    /* Step 25: after the first 'FF', 'FF B0': in no record. */
    CHECK_EQ_U(run_hex("00 A2 00 06 04 0E FF FFB0"), 0x9000);
    CHECK_EQ_U(out_len, 2);
    /* Steps 27 to 33: no current record after a selection; next then starts at the first record. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0B"), 0x9000);
    CHECK_EQ_U(run_hex("00 A2 00 06 05 04 00 A0A1A2"), 0x6A83);
    CHECK_EQ_U(with_response("00 A2 00 06 05 06 00 A0A1A2"), 0x9000);
    CHECK(data_is("01 02 03 04"));
    CHECK_EQ_U(with_response("00 A2 00 06 05 06 00 A0A1A2"), 0x9000);
    CHECK(data_is("02 03 04"));
    /* Steps 34 to 40: the same backward; previous starts at the last record. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0B"), 0x9000);
    CHECK_EQ_U(run_hex("00 A2 00 06 05 05 00 A0A1A2"), 0x6A83);
    CHECK_EQ_U(with_response("00 A2 00 06 05 07 00 A0A1A2"), 0x9000);
    CHECK(data_is("04 03 02 01"));
    CHECK_EQ_U(with_response("00 A2 00 06 05 07 00 A0A1A2"), 0x9000);
    CHECK(data_is("03 02 01"));
    /* Steps 41 to 44. */
    CHECK_EQ_U(run_hex("00 A2 01 06 05 06 00 A0A1A2"), 0x6A86);
    CHECK_EQ_U(run_hex("00 A2 01 06 05 07 00 A0A1A2"), 0x6A86);
    /* Steps 45 to 48: nothing found, and the current record is still the third. */
    CHECK_EQ_U(run_hex("00 A2 01 06 06 04 03 A0A2A3A4"), 0x9000);
    CHECK_EQ_U(out_len, 2);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x00, 0x04, 0x14), 0x9000);
    CHECK_EQ_U(out[13], 0xC0);

    /* The pointer at the last record: nothing lies after it; at the first: nothing before it. */
    CHECK_EQ_U(with_response("00 A2 04 04 01 A0"), 0x9000);
    CHECK(data_is("04"));
    CHECK_EQ_U(run_hex("00 A2 00 06 03 06 00 A0"), 0x9000);
    CHECK_EQ_U(out_len, 2);
    CHECK_EQ_U(with_response("00 A2 01 05 01 A0"), 0x9000);
    CHECK(data_is("01"));
    CHECK_EQ_U(run_hex("00 A2 00 06 03 07 00 A0"), 0x9000);
    CHECK_EQ_U(out_len, 2);

    /* Table 11.13: reserved bits and start modes; an indication without a string; an offset past the record. */
    CHECK_EQ_U(run_hex("00 A2 01 06 03 14 00 A0"), 0x6A80);
    CHECK_EQ_U(run_hex("00 A2 01 06 03 84 00 A0"), 0x6A80);
    CHECK_EQ_U(run_hex("00 A2 01 06 03 00 00 A0"), 0x6A80);
    CHECK_EQ_U(run_hex("00 A2 01 06 03 03 00 A0"), 0x6A80);
    CHECK_EQ_U(run_hex("00 A2 01 06 02 04 00"), 0x6A80);
    CHECK_EQ_U(run_hex("00 A2 01 06 01 04"), 0x6A80);
    CHECK_EQ_U(run_hex("00 A2 01 06 03 04 14 A0"), 0x6A80);
    CHECK_EQ_U(with_response("00 A2 01 06 03 04 13 A6"), 0x9000); /* the last byte of record 1 */
    CHECK(data_is("01"));
    /* A value that ends a record leaves nothing after it to match. */
    CHECK_EQ_U(run_hex("00 A2 01 06 03 0C A6 A6"), 0x9000);
    CHECK_EQ_U(out_len, 2);
}

void test_files(void)
{
    test_fcp();
    test_fcp_follows_features();
    test_select_by_file_id();
    test_select_child_and_parent();
    test_select_by_path();
    test_select_by_name();
    test_status();
    test_read_binary();
    test_read_record();
    test_search_simple();
    test_search_enhanced();
}
