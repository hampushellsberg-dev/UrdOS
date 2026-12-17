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

/* UrdOS tests: every row of Table 10.5 has a handler or a reason; DEACTIVATE FILE, ACTIVATE FILE and INCREASE. */
#include <string.h>

#include "check.h"
#include "support.h"

#define USIM "A0000000871002FF49FF0589"
#define ADM1 "3535353535353535"
#define PIN2 "39393939FFFFFFFF"

/* ---- Table 10.5 and TS 102 222 v17.1 Table 1: 39 rows, each in the build or named as not in it ---- */
static void test_every_row_has_a_word(void)
{
    /* This file's own list of what is not in the build: the instruction, a class that reaches it, and why. */
    static const struct {
        uint8_t cla;
        uint8_t ins;
        uint8_t why;
        const char *command;
    } absent[] = {
        { 0x80, 0x7A, URDOS_ABSENT_NOT_SSP, "EXCHANGE CAPABILITIES" },
        { 0x80, 0x7C, URDOS_ABSENT_LSE_BASE, "MANAGE LSI" },
    };
    unsigned row;
    unsigned built = 0;
    unsigned named = 0;
    unsigned i;

    /* 39 of the two ETSI tables, STORE DATA and INITIALIZE UPDATE of GlobalPlatform (urdos/ins.h). */
    CHECK_EQ_U(URDOS_CMD_COUNT, 41);
    for (row = 0; row < URDOS_CMD_COUNT; row++) {
        bool has_handler = urdos_cmd_impls[row].handler != NULL;
        bool has_reason = urdos_cmd_absent[row] != URDOS_ABSENT_NO;

        /* Exactly one of the two. */
        if (has_handler == has_reason) {
            CHECK(false);
            printf("  row %u (INS %02X) has %s\n", row, urdos_ins_rows[row].ins, has_handler ? "a handler and a reason" : "neither");
        }
        built += has_handler;
        named += has_reason;
        if (has_reason) {
            bool listed = false;

            for (i = 0; i < sizeof(absent) / sizeof(absent[0]); i++) {
                if (absent[i].ins == urdos_ins_rows[row].ins) {
                    listed = true;
                    CHECK_EQ_U(urdos_cmd_absent[row], absent[i].why);
                }
            }
            CHECK(listed);
        }
    }
    /* MANAGE SECURE CHANNEL and TRANSACT DATA built: the odd AUTHENTICATE. */
    CHECK_EQ_U(built, 39);
    CHECK_EQ_U(named, 2);
    CHECK_EQ_U(named, sizeof(absent) / sizeof(absent[0]));
    /* What is not in the build is answered as an instruction the card does not have, with and without data. */
    fresh();
    for (i = 0; i < sizeof(absent) / sizeof(absent[0]); i++) {
        CHECK_EQ_U(RUN(absent[i].cla, absent[i].ins, 0x00, 0x00), 0x6D00);
        CHECK_EQ_U(RUN(absent[i].cla, absent[i].ins, 0x00, 0x00, 0x02, 0x00, 0x00), 0x6D00);
    }
    /* The feature table says the same of two of them; EF.UMPC of an image is held to the second when the image is made. */
    CHECK_EQ_U(urdos_build_features.logical_channels > 1u, urdos_cmd_impls[URDOS_CMD_MANAGE_CHANNEL].handler != NULL);
    CHECK_EQ_U(urdos_build_features.uicc_suspension, urdos_cmd_impls[URDOS_CMD_SUSPEND_UICC].handler != NULL);
}

static unsigned lcs_in_fcp(const char *select_with_fcp)
{
    unsigned sw = run_hex(select_with_fcp);
    size_t i;

    if ((sw & 0xFF00u) == 0x6100u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    } else if (sw == 0x6283) {
        /* A warning goes out as it is and the FCP waits: GET RESPONSE says how long it is, then gives it. */
        sw = RUN(0x00, 0xC0, 0x00, 0x00, 0x00);
        if ((sw & 0xFF00u) == 0x6C00u) {
            sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
        }
    }
    /* Tag '8A', one byte: the life cycle status integer (Table 11.7b). */
    for (i = 2; i + 2 < out_len; i += 2u + out[i + 1u]) {
        if (out[i] == 0x8A) {
            return out[i + 2u];
        }
    }
    return 0xFFu;
}

/* ---- DEACTIVATE FILE and ACTIVATE FILE, clauses 11.1.14 and 11.1.15 ---- */
static void test_deactivate_activate(void)
{
    fresh();
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    /* Without its condition: refused, and nothing is selected by it. */
    CHECK_EQ_U(run_hex("00 04 00 00 02 6F39"), 0x6982);
    CHECK_EQ_U(run_hex("00 B2 01 04 03"), 0x6986);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    /* By identifier in the current directory; the EF becomes the current one. */
    CHECK_EQ_U(run_hex("00 04 00 00 02 6F39"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 03"), 0x6984); /* deactivated, and current */
    CHECK_EQ_U(lcs_in_fcp("00 A4 00 04 02 6F39"), 0x04);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F39"), 0x6283);
    /* Again: nothing to do, and the warning says what the file is. */
    CHECK_EQ_U(run_hex("00 04 00 00 02 6F39"), 0x6283);
    /* The state is in the storage: it is there after the power was off. */
    urdos_card_power_off(&card);
    urdos_card_power_on(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(lcs_in_fcp("00 A4 00 04 02 6F39"), 0x04);
    /* ACTIVATE on the current EF, with no data. */
    CHECK_EQ_U(run_hex("00 44 00 00"), 0x6982);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    CHECK_EQ_U(run_hex("00 44 00 00"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 03"), 0x9000);
    CHECK(data_is("000001"));
    CHECK_EQ_U(lcs_in_fcp("00 A4 00 04 02 6F39"), 0x05);
    CHECK_EQ_U(run_hex("00 44 00 00"), 0x9000); /* activated already: nothing to do */

    /* By path from the MF and from the current directory; the file's directory becomes the current one. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(run_hex("00 04 08 00 04 7FFF 6F39"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 03"), 0x6984);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x9000); /* a file of the USIM: the USIM is the current directory */
    CHECK_EQ_U(run_hex("00 44 09 00 02 6F39"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 03"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 5F3B"), 0x9000);
    CHECK_EQ_U(run_hex("00 04 09 00 02 6F39"), 0x6A82); /* not below this directory */
    CHECK_EQ_U(run_hex("00 04 08 00 06 7FFF 5F3B 4F20"), 0x6982); /* found, and its rule names no DEACTIVATE */

    /* Table 11.17 and the data field. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    CHECK_EQ_U(run_hex("00 04 00 01 02 6F39"), 0x6A86);
    CHECK_EQ_U(run_hex("00 04 04 00 02 6F39"), 0x6A86);
    CHECK_EQ_U(run_hex("00 04 01 00 02 6F39"), 0x6A86);
    CHECK_EQ_U(run_hex("00 44 0A 00 02 6F39"), 0x6A86);
    CHECK_EQ_U(run_hex("00 04 00 00 01 6F"), 0x6A87);
    CHECK_EQ_U(run_hex("00 04 00 00 04 7FFF 6F39"), 0x6A87); /* an identifier is two bytes */
    CHECK_EQ_U(run_hex("00 04 08 00 03 7FFF 6F"), 0x6A87);
    CHECK_EQ_U(run_hex("00 04 08 00"), 0x6A87);            /* a path is never empty */
    CHECK_EQ_U(run_hex("00 04 00 00 02 6F77"), 0x6A82);
    CHECK_EQ_U(run_hex("00 04 00 00 02 5F3B"), 0x6A82);    /* a directory is no EF */
    CHECK_EQ_U(run_hex("00 04 08 00 02 7FFF"), 0x6A82);
    CHECK_EQ_U(run_hex("00 04 00 00 02 6F07"), 0x6982);    /* the IMSI: its rule names neither */
    CHECK_EQ_U(run_hex("00 44 00 00 02 6F07"), 0x6982);
    /* After a refusal the current EF and directory are what they were. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x9000);
    CHECK_EQ_U(run_hex("00 04 00 00 02 6F77"), 0x6A82);
    CHECK_EQ_U(run_hex("00 B0 00 00 09"), 0x9000);
    CHECK(data_is("080910101032547698"));
    /* A directory is current and no EF: the form without data has nothing to apply to. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 5F3B"), 0x9000);
    CHECK_EQ_U(run_hex("00 04 00 00"), 0x6986);
    CHECK_EQ_U(run_hex("00 44 00 00"), 0x6986);

    /* A file anyone may deactivate and nobody may activate: the rule names no ACTIVATE at all. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 04 00 00 02 6F3A"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 02"), 0x6984);
    CHECK_EQ_U(run_hex("00 44 00 00"), 0x6982);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    CHECK_EQ_U(run_hex("00 44 00 00"), 0x6982);
    /* A file created deactivated that stays readable in that state (TS 102 222 Table 5) is activated like any other. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F1D"), 0x6283);
    CHECK_EQ_U(run_hex("00 B0 00 00 02"), 0x9000);

    /*
     * The two functions move a file between activated and deactivated (Table 11.7b: '05' or '07',
     * '04' or '06'). A file in another state, terminated or in creation, is left there; the initialization state
     * ACTIVATE FILE leaves (TS 102 222 v17.1 clause 6.6).
     */
    {
        static const uint8_t other[] = { 0x01u, 0x0Cu, 0x0Du, 0x00u };
        size_t i;

        fresh();
        CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
        CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
        for (i = 0; i < sizeof(other); i++) {
            urdos_file_info info;

            CHECK(urdos_fs_set_lcs(&ref_fs, tree.counter, other[i]));
            CHECK_EQ_U(run_hex("00 04 00 00 02 6F39"), 0x6985);
            CHECK_EQ_U(run_hex("00 44 00 00 02 6F39"), 0x6985);
            CHECK(urdos_fs_info(&ref_fs, tree.counter, &info));
            CHECK_EQ_U(info.lcs, other[i]);
        }
        /* The initialization state: DEACTIVATE FILE leaves it there, ACTIVATE FILE makes it activated (TS 102 222 v17.1 clause 6.6). */
        {
            urdos_file_info info;

            CHECK(urdos_fs_set_lcs(&ref_fs, tree.counter, 0x03u));
            CHECK_EQ_U(run_hex("00 04 00 00 02 6F39"), 0x6985);
            CHECK(urdos_fs_info(&ref_fs, tree.counter, &info));
            CHECK_EQ_U(info.lcs, 0x03u);
            CHECK_EQ_U(run_hex("00 44 00 00 02 6F39"), 0x9000);
            CHECK(urdos_fs_info(&ref_fs, tree.counter, &info));
            CHECK_EQ_U(info.lcs, 0x05u);
        }
        /* The operational state with bit 2 set is the same state: '07' goes to '06' and back. */
        CHECK(urdos_fs_set_lcs(&ref_fs, tree.counter, 0x07u));
        CHECK_EQ_U(run_hex("00 04 00 00 02 6F39"), 0x9000);
        CHECK_EQ_U(lcs_in_fcp("00 A4 00 04 02 6F39"), 0x06);
        CHECK_EQ_U(run_hex("00 44 00 00"), 0x9000);
        CHECK_EQ_U(lcs_in_fcp("00 A4 00 04 02 6F39"), 0x07);
    }

    /*
     * A linked file has its own life cycle status (TCA v3.4.1 clause 8.3.5): deactivated under
     * one name, the content is still read under the other.
     */
    fresh();
    CHECK(urdos_fs_set_lcs(&ref_fs, tree.telecom_fdn_link, URDOS_LCS_DEACTIVATED));
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7F10 6F3B"), 0x6283);
    CHECK_EQ_U(run_hex("00 B2 01 04 05"), 0x6984);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F3B"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 05"), 0x9000);
    CHECK(data_is("1111111111"));
    CHECK(urdos_fs_set_lcs(&ref_fs, tree.telecom_fdn_link, URDOS_LCS_ACTIVATED));
    CHECK(urdos_fs_set_lcs(&ref_fs, tree.fdn, URDOS_LCS_DEACTIVATED));
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F3B"), 0x6283);
    CHECK_EQ_U(run_hex("00 B2 01 04 05"), 0x6984);
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7F10 6F3B"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 05"), 0x9000);
    CHECK(data_is("1111111111"));
    /* The link's own rule names no DEACTIVATE, whatever the rule of the file it links to says. */
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    CHECK_EQ_U(run_hex("00 04 00 00"), 0x6982);

    /* A storage that refuses the write: '64 00', and the file is as it was. */
    fresh();
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    test_store.refuse_writes = true;
    CHECK_EQ_U(run_hex("00 04 00 00 02 6F39"), 0x6400);
    test_store.refuse_writes = false;
    CHECK_EQ_U(lcs_in_fcp("00 A4 00 04 02 6F39"), 0x05);
    /* A card without files. */
    urdos_card_init(&card, &urdos_build_features, NULL);
    urdos_card_power_on(&card);
    CHECK_EQ_U(run_hex("00 04 00 00"), 0x6986);
    CHECK_EQ_U(run_hex("00 04 00 00 02 6F39"), 0x6A82);
    CHECK_EQ_U(run_hex("00 44 08 00 02 2FE2"), 0x6A82);
}

static unsigned increase(const char *command, const char *expected)
{
    unsigned sw = run_hex(command);

    if ((sw & 0xFF00u) == 0x6100u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
        if (sw == 0x9000 && !data_is(expected)) {
            return 0xFFFF;
        }
    }
    return sw;
}

/* ---- INCREASE, clause 11.1.8 ---- */
static void test_increase(void)
{
    static const uint8_t nearly[] = { 0xFF, 0xFF, 0xFE };
    unsigned long writes;

    fresh();
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F39"), 0x9000);
    /* The rule gives INCREASE to PIN 2. */
    CHECK_EQ_U(run_hex("80 32 00 00 03 000001"), 0x6982);
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    /* The newest record plus the value goes into the oldest record, which becomes record 1; both come back. */
    CHECK_EQ_U(run_hex("80 32 00 00 03 000001"), 0x6106);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x06), 0x9000);
    CHECK(data_is("000002 000001"));
    CHECK_EQ_U(card.sel.record, 1);
    CHECK_EQ_U(run_hex("00 B2 00 04 03"), 0x9000); /* the record pointer is on the new record */
    CHECK(data_is("000002"));
    CHECK_EQ_U(run_hex("00 B2 02 04 03"), 0x9000);
    CHECK(data_is("000001"));
    CHECK_EQ_U(run_hex("00 B2 03 04 03"), 0x9000);
    CHECK(data_is("000001"));
    /* By SFI, with a carry over a byte; a value shorter and one longer than the record. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x9000);
    CHECK_EQ_U(increase("80 32 89 00 03 0000FF", "000101 0000FF"), 0x9000);
    CHECK_EQ_U(increase("80 32 00 00 01 0F", "000110 0F"), 0x9000);
    CHECK_EQ_U(increase("80 32 00 00 05 0000010000", "010110 0000010000"), 0x9000);
    CHECK_EQ_U(increase("80 32 00 00 02 FEF0", "020000 FEF0"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 03 04 03"), 0x9000);
    CHECK(data_is("000110")); /* three records: the two before the last are still there */

    /* The result may be all 'FF' and not more; a refused increase writes nothing. */
    CHECK(urdos_fs_cyclic_write(&ref_fs, tree.counter, nearly));
    CHECK_EQ_U(increase("80 32 00 00 03 000001", "FFFFFF 000001"), 0x9000);
    writes = test_store.writes;
    CHECK_EQ_U(run_hex("80 32 00 00 03 000001"), 0x9850);
    CHECK_EQ_U(run_hex("80 32 00 00 01 01"), 0x9850);
    CHECK_EQ_U(run_hex("80 32 00 00 04 01000000"), 0x9850); /* more significant bytes than the record has */
    CHECK_EQ_U(test_store.writes, writes);
    CHECK_EQ_U(increase("80 32 00 00 03 000000", "FFFFFF 000000"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 03"), 0x9000);
    CHECK(data_is("FFFFFF"));

    /* Table 11.14 and the length of the value. */
    CHECK_EQ_U(run_hex("80 32 01 00 03 000001"), 0x6A86);
    CHECK_EQ_U(run_hex("80 32 80 00 03 000001"), 0x6A86); /* SFI 0 */
    CHECK_EQ_U(run_hex("80 32 9F 00 03 000001"), 0x6A86); /* SFI 31 */
    CHECK_EQ_U(run_hex("80 32 C9 00 03 000001"), 0x6A86);
    CHECK_EQ_U(run_hex("80 32 A9 00 03 000001"), 0x6A86);
    CHECK_EQ_U(run_hex("80 32 00 01 03 000001"), 0x6A86);
    CHECK_EQ_U(run_hex("80 32 00 00"), 0x6700);
    {
        uint8_t apdu[5 + 128];

        memset(apdu, 0, sizeof(apdu));
        apdu[0] = 0x80;
        apdu[1] = 0x32;
        apdu[4] = 128;
        CHECK_EQ_U(run(apdu, sizeof(apdu)), 0x6700);
        apdu[4] = 127;
        CHECK_EQ_U(run(apdu, 5u + 127u), 0x6182); /* 127 bytes of zeros are a value: 3 + 127 bytes come back */
    }
    /* Only a cyclic file, only one whose rule names the instruction, only a file that is there and usable. */
    CHECK_EQ_U(run_hex("80 32 9E 00 03 000001"), 0x6A82);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x9000);
    CHECK_EQ_U(run_hex("80 32 00 00 03 000001"), 0x6981);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0B"), 0x9000);
    CHECK_EQ_U(run_hex("80 32 00 00 03 000001"), 0x6981);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0C"), 0x9000);
    CHECK_EQ_U(run_hex("80 32 00 00 04 00000001"), 0x6982); /* a cyclic file whose rule has no INCREASE */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 5F3B"), 0x9000);
    CHECK_EQ_U(run_hex("80 32 00 00 03 000001"), 0x6986);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    CHECK_EQ_U(run_hex("00 04 00 00 02 6F39"), 0x9000);
    CHECK_EQ_U(run_hex("80 32 00 00 03 000000"), 0x6984); /* deactivated */
    CHECK_EQ_U(run_hex("00 44 00 00"), 0x9000);
    /* A reset ends the verification of PIN 2, and with it the right to increase. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("80 32 89 00 03 000000"), 0x6982);
    /* A storage that refuses the write. */
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    CHECK(urdos_fs_cyclic_write(&ref_fs, tree.counter, (const uint8_t[]){ 0x00, 0x00, 0x07 }));
    test_store.refuse_writes = true;
    CHECK_EQ_U(run_hex("80 32 89 00 03 000001"), 0x6581);
    test_store.refuse_writes = false;
    CHECK_EQ_U(run_hex("00 B2 01 4C 03"), 0x9000);
    CHECK(data_is("000007"));
}

/* The life cycle status integer in the FCP of EF_LINEARFIXED, selected by identifier in the USIM; 0xFF when the SELECT is not answered as `expected`. */
static unsigned lf_state(unsigned expected)
{
    unsigned sw = run_hex("00 A4 00 04 02 6F4E");

    if (expected == 0x6283u) {
        if (sw != 0x6283u) {
            return 0xFFu;
        }
    } else if ((sw & 0xFF00u) != 0x6100u) {
        return 0xFFu;
    }
    return lcs_in_fcp("00 A4 00 04 02 6F4E");
}

/* ---- TS 102 230-2 v17.5 clause 6.9.1.8.3: INCREASE, step by step ---- */
static void test_conformance_increase(void)
{
    fresh();
    /* Steps 2 to 5. EF_CYCLIC is the counter; its condition for INCREASE is PIN 2. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F39"), 0x9000);
    CHECK_EQ_U(run_hex("80 32 00 00 03 000002"), 0x6982);
    /* Steps 6 to 8. */
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    CHECK_EQ_U(increase("80 32 00 00 03 000003", "000004 000003"), 0x9000);
    /* Steps 9 to 12. */
    CHECK_EQ_U(increase("80 32 00 00 03 010200", "010204 010200"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 03"), 0x9000);
    CHECK(data_is("010204"));
    /* Steps 13 and 14: the maximum value. */
    CHECK_EQ_U(run_hex("80 32 00 00 03 FF0000"), 0x9850);
    /* Steps 15 and 16. */
    CHECK_EQ_U(increase("80 32 00 00 03 00FFFD", "020201 00FFFD"), 0x9000);
    /* Steps 17 to 19: EF_NO_INCREASE, a cyclic file whose rule names no INCREASE and whose records are longer. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0C"), 0x9000);
    CHECK_EQ_U(run_hex("80 32 00 00 03 010200"), 0x6982);
}

/* ---- clause 6.9.1.14.4: DEACTIVATE FILE, step by step ---- */
static void test_conformance_deactivate(void)
{
    fresh();
    /* Steps 2 to 4: without the condition for DEACTIVATE. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 04 00 00 02 6F4E"), 0x6982);
    /* Steps 5 to 7: the refused command selected nothing. */
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 0F"), 0x6986);
    /* Steps 8 to 14: with the condition (ADM1 for both functions), by file identifier. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    CHECK_EQ_U(lf_state(0x9000), 0x05);
    CHECK_EQ_U(run_hex("00 04 00 00 02 6F4E"), 0x9000);
    /* Steps 15 to 17: the PIN does not help against the state of the file. */
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    CHECK_EQ_U(run_hex("00 DC 01 04 0F C1C1C1C1C1C1C1C1C1C1C1C1C1C1C1"), 0x6984);
    /* Steps 18 to 21. */
    CHECK_EQ_U(lf_state(0x6283), 0x04);
    CHECK_EQ_U(run_hex("00 DC 01 04 0F C1C1C1C1C1C1C1C1C1C1C1C1C1C1C1"), 0x6984);
    /* Step 22. */
    CHECK_EQ_U(run_hex("00 44 00 00 02 6F4E"), 0x9000);
    /* Steps 23 to 30: by path from the MF. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    CHECK_EQ_U(run_hex("00 04 08 00 04 7FFF 6F4E"), 0x9000);
    CHECK_EQ_U(lf_state(0x6283), 0x04);
    CHECK_EQ_U(run_hex("00 44 00 00 02 6F4E"), 0x9000);
    /* Steps 31 to 38: by path from the current directory. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    CHECK_EQ_U(run_hex("00 04 09 00 02 6F4E"), 0x9000);
    CHECK_EQ_U(lf_state(0x6283), 0x04);
    CHECK_EQ_U(run_hex("00 44 00 00 02 6F4E"), 0x9000);
    /* Steps 39 to 47: the current EF, with P1 = P2 = '00' and no data. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F4E"), 0x9000);
    CHECK_EQ_U(run_hex("00 04 00 00"), 0x9000);
    CHECK_EQ_U(lf_state(0x6283), 0x04);
    CHECK_EQ_U(run_hex("00 44 00 00 02 6F4E"), 0x9000);
    CHECK_EQ_U(lf_state(0x9000), 0x05);
    /* The content came through all of it. */
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 0F"), 0x9000);
    CHECK(data_is("101112131415161718191A1B1C1D1E"));
}

/* ---- clause 6.9.1.15.4: ACTIVATE FILE, step by step ---- */
static void test_conformance_activate(void)
{
    fresh();
    /* Steps 2 to 5: the file is deactivated first. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F4E"), 0x9000);
    CHECK_EQ_U(run_hex("00 04 00 00"), 0x9000);
    /* Steps 6 to 9: without the condition for ACTIVATE. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 44 00 00 02 6F4E"), 0x6982);
    /* Steps 10 to 12: the refused command selected nothing. */
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 0F"), 0x6986);
    /* Steps 13 to 19: with the condition, by file identifier. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    CHECK_EQ_U(lf_state(0x6283), 0x04);
    CHECK_EQ_U(run_hex("00 44 00 00 02 6F4E"), 0x9000);
    /* Steps 20 to 24: the file is selected by the command and reads again. */
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 0F"), 0x9000);
    CHECK(data_is("101112131415161718191A1B1C1D1E"));
    CHECK_EQ_U(lf_state(0x9000), 0x05);
    /* Steps 25 to 32: by path from the MF. */
    CHECK_EQ_U(run_hex("00 04 00 00 02 6F4E"), 0x9000);
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    CHECK_EQ_U(run_hex("00 44 08 00 04 7FFF 6F4E"), 0x9000);
    CHECK_EQ_U(lf_state(0x9000), 0x05);
    /* Steps 33 to 40: by path from the current directory. */
    CHECK_EQ_U(run_hex("00 04 00 00 02 6F4E"), 0x9000);
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    CHECK_EQ_U(run_hex("00 44 09 00 02 6F4E"), 0x9000);
    CHECK_EQ_U(lf_state(0x9000), 0x05);
    /* Steps 41 to 45: deactivated again, reset, the conditions, and the file selected. */
    CHECK_EQ_U(run_hex("00 04 00 00 02 6F4E"), 0x9000);
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F4E"), 0x6283);
    /* Steps 46 and 47: the current EF, with P1 = P2 = '00' and no data. */
    CHECK_EQ_U(run_hex("00 44 00 00"), 0x9000);
    /* Steps 48 and 49. */
    CHECK_EQ_U(lf_state(0x9000), 0x05);
}

void test_lifecycle(void)
{
    test_every_row_has_a_word();
    test_deactivate_activate();
    test_increase();
    test_conformance_increase();
    test_conformance_deactivate();
    test_conformance_activate();
}
