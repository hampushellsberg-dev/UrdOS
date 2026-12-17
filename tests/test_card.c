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

/* UrdOS tests: ATR, the command layer, SELECT, GET RESPONSE and the response stage. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "urdos/atr.h"
#include "urdos/card.h"
#include "urdos/cla.h"
#include "support.h"

/* ---- ATR, TS 102 221 v18.4 clause 6.3 and Annex D ---- */
static void test_atr(void)
{
    /*
     * This build: T=0, (512,16), classes B and C; selection by full and partial DF name, EF.DIR;
     * by path and file identifier, SFI, record number; channel numbers assigned by the card, and
     * "more than 8" of them, which Annex D example 2 codes '17'.
     */
    /* TB3 '82' after TA3: eUICC-related functions supported (Table 6.7; SGP.22 v2.7 clause 3.4.1). */
    static const uint8_t expected[] = { 0x3B, 0x97, 0x95, 0x80, 0x3F, 0xC6, 0x82, 0x80, 0x31,
                                        0xE0, 0x73, 0xF6, 0x21, 0x17, 0x1B };
    /* Annex D example 1 with its features: (512,16), clock stop low, class B, AID, EF.DIR, SFI, six channels. */
    static const urdos_features annex_d = {
        .ta1 = 0x95, .clock_stop = URDOS_CLOCK_STOP_LOW, .voltage_classes = URDOS_VOLTAGE_CLASS_B,
        .select_by_file_id = true, .select_by_path = true, .select_by_aid = true, .select_returns_fcp = true,
        .ef_dir = true, .sfi = true, .record_number = true, .logical_channels = 6, .euicc_functions = false,
    };
    urdos_features euicc = annex_d;
    uint8_t atr[URDOS_ATR_MAX];
    uint8_t x = 0;
    size_t n;
    size_t i;

    n = urdos_atr_build(&urdos_build_features, atr, sizeof(atr));
    CHECK_EQ_U(n, sizeof(expected));
    CHECK(memcmp(atr, expected, sizeof(expected)) == 0);

    /* '3B 97 95 80 1F 42 80 31 A0 73 .. 21 15': every byte of the example but the selection byte. */
    n = urdos_atr_build(&annex_d, atr, sizeof(atr));
    CHECK_EQ_U(n, 14);
    CHECK_EQ_U(atr[1], 0x97);
    CHECK_EQ_U(atr[2], 0x95);
    CHECK_EQ_U(atr[3], 0x80);
    CHECK_EQ_U(atr[4], 0x1F);
    CHECK_EQ_U(atr[5], 0x42);
    CHECK_EQ_U(atr[6], 0x80);
    CHECK_EQ_U(atr[7], 0x31);
    CHECK_EQ_U(atr[8], 0xA0);
    CHECK_EQ_U(atr[9], 0x73);
    /* The example's 'BE' also claims implicit DF selection (b4), which no feature of ours sets. */
    CHECK_EQ_U(atr[10], 0xB6);
    CHECK_EQ_U(atr[11], 0x21);
    CHECK_EQ_U(atr[12], 0x15);

    /* eUICC functions add TB3 = '82' (Table 6.7) and announce it in TD2. */
    euicc.euicc_functions = true;
    n = urdos_atr_build(&euicc, atr, sizeof(atr));
    CHECK_EQ_U(n, 15);
    CHECK_EQ_U(atr[4], 0x3F);
    CHECK_EQ_U(atr[6], 0x82);
    /* TCK makes the XOR of T0 to TCK zero. */
    for (i = 1; i < n; i++) {
        x ^= atr[i];
    }
    CHECK_EQ_U(x, 0);

    CHECK_EQ_U(urdos_atr_build(&euicc, atr, 14), 0);
}

/* ---- the whole class and instruction space, Tables 10.3, 10.4a, 10.5 ---- */
static bool spec_pair(unsigned cla, unsigned ins, urdos_cla decoded)
{
    unsigned long i;

    for (i = 0; i < SPEC_INS_ROWS; i++) {
        if (SPEC_INS[i].ins != ins) {
            continue;
        }
        if (SPEC_INS[i].klass == 'I' && decoded.group == URDOS_CLA_GROUP_INTERINDUSTRY) {
            return true;
        }
        if (SPEC_INS[i].klass == 'P' && decoded.group == URDOS_CLA_GROUP_PROPRIETARY) {
            return true;
        }
        if (SPEC_INS[i].klass == '8' && cla == 0x80u) {
            return true;
        }
    }
    for (i = 0; i < SPEC_INS_102222_ROWS; i++) {
        if (SPEC_INS_102222[i].ins == ins && ((SPEC_INS_102222[i].klass == 'I' && decoded.group == URDOS_CLA_GROUP_INTERINDUSTRY) ||
                                              (SPEC_INS_102222[i].klass == 'P' && decoded.group == URDOS_CLA_GROUP_PROPRIETARY))) {
            return true;
        }
    }
    return false;
}

static void test_dispatch_sweep(void)
{
    unsigned cla;
    unsigned ins;
    unsigned implemented = 0;

    fresh();
    for (cla = 0; cla < 256u; cla++) {
        urdos_cla decoded = urdos_cla_decode((uint8_t)cla);

        for (ins = 0; ins < 256u; ins++) {
            uint8_t apdu[4] = { (uint8_t)cla, (uint8_t)ins, 0x00, 0x00 };
            unsigned expected;
            unsigned got;

            got = run(apdu, sizeof(apdu));
            if (decoded.group == URDOS_CLA_GROUP_NONE || decoded.group == URDOS_CLA_GROUP_AX) {
                expected = 0x6E00;
            } else if (decoded.secure_messaging) {
                expected = 0x6882;
            } else if (decoded.channel != 0u) {
                expected = 0x6881;
            } else if (!spec_pair(cla, ins, decoded)) {
                expected = 0x6D00;
            } else if (ins == 0xA4u) {
                expected = 0x6A86; /* SELECT with P2 = '00': not a return form of Table 11.2 */
                implemented++;
            } else if (ins == 0xA2u || ins == 0xDCu) {
                expected = 0x6A86; /* SEARCH RECORD, UPDATE RECORD with P2 = '00': a reserved mode (Tables 11.12, 11.11) */
                implemented++;
            } else if (ins == 0x20u || ins == 0x24u || ins == 0x26u || ins == 0x28u || ins == 0x2Cu) {
                expected = 0x6A86; /* the PIN commands with P2 = '00': "not supported" in Table 11.15 */
                implemented++;
            } else if (ins == 0x88u || ins == 0x89u) {
                expected = 0x6A86; /* AUTHENTICATE with P2 = '00': no context of TS 31.102 Tables 7.1.2-1 and 7.1.2-2 ('89') */
                implemented++;
            } else if (ins == 0xC0u || ins == 0xB0u || ins == 0xB2u || ins == 0xF2u || ins == 0xD6u || ins == 0x84u || ins == 0x78u) {
                /* GET RESPONSE, READ BINARY, READ RECORD, STATUS, GET CHALLENGE, GET IDENTITY without their Le byte; UPDATE BINARY without data */
                expected = 0x6700;
                implemented++;
            } else if (ins == 0xAAu || ins == 0x10u || ins == 0xC2u || ins == 0x14u || ins == 0x12u || ins == 0x32u || ins == 0x70u) {
                /*
                 * TERMINAL CAPABILITY, TERMINAL PROFILE, ENVELOPE, TERMINAL RESPONSE, INCREASE without data; FETCH without Le;
                 * MANAGE CHANNEL with P1 = '00' opens a channel, and has no Le for its number
                 */
                expected = 0x6700;
                implemented++;
            } else if (ins == 0xCBu || ins == 0xDBu) {
                /* RETRIEVE DATA with P2 = '00', a next block, without its Le byte; SET DATA without data */
                expected = 0x6700;
                implemented++;
            } else if (ins == 0x04u || ins == 0x44u) {
                expected = 0x6986; /* DEACTIVATE FILE and ACTIVATE FILE without data mean the current EF, and there is none */
                implemented++;
            } else if (ins == 0xE6u) {
                expected = 0x6900; /* TERMINATE DF with the MF current: the MF's termination is TERMINATE CARD USAGE's */
                implemented++;
            } else if (ins == 0xE8u) {
                expected = 0x6986; /* TERMINATE EF with no EF selected (TS 102 222 v17.1 Table 13) */
                implemented++;
            } else if (ins == 0xFEu) {
                expected = 0x6982; /* TERMINATE CARD USAGE: no rule of the MF names 'FE' (clause 6.9.1) */
                implemented++;
            } else if (ins == 0x76u) {
                expected = 0x6700; /* SUSPEND UICC without its four octets of durations (TS 102 221 v18.4 clause 11.1.22.2.3) */
                implemented++;
            } else if (ins == 0xE0u || ins == 0xE4u || ins == 0xD4u) {
                expected = 0x6700; /* CREATE FILE, DELETE FILE and RESIZE FILE without their data field (TS 102 222 v17.1) */
                implemented++;
            } else if ((ins == 0x73u || ins == 0x75u) && card.features->secure_channel) {
                /*
                 * MANAGE SECURE CHANNEL with P1 '00' and a block of command data, which Retrieve UICC Endpoints
                 * has none of; TRANSACT DATA for session 0, which no channel has. only in a build
                 * whose features claim the secure channel; the release's do not, and both are then '6D 00' below.
                 */
                expected = 0x6A86;
                implemented++;
            } else {
                expected = 0x6D00; /* a command of Table 10.5 that this build does not have */
            }
            if (got != expected) {
                CHECK_EQ_U(got, expected);
                printf("  at CLA %02X INS %02X\n", cla, ins);
                return;
            }
        }
    }
    /* On the basic channel, 16 commands with class '00', and STATUS, INCREASE, RETRIEVE DATA, SET DATA
     * and the five toolkit and terminal commands with '80': the odd AUTHENTICATE.
     * MANAGE SECURE CHANNEL and TRANSACT DATA count only in a build that claims the secure channel. */
    CHECK_EQ_U(implemented, card.features->secure_channel ? 37u : 35u);
}

/* ---- the class byte and the lengths of a short APDU, clauses 10.1.1 and 10.1.4 ---- */
static void test_command_layer(void)
{
    fresh();
    /* Lengths that are no short APDU. */
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x00, 0x0C, 0x02), 0x6700);
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x00, 0x0C, 0x02, 0x3F), 0x6700);
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x00, 0x0C, 0x02, 0x3F, 0x00, 0x00, 0x00), 0x6700);
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x00, 0x0C, 0x00, 0x00, 0x02, 0x3F, 0x00), 0x6700); /* extended length */
    /* A command whose fifth byte is Le has nothing after it. */
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x0C, 0x00, 0x00), 0x6700);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x01, 0x00), 0x6700);
    /* Class bytes. */
    CHECK_EQ_U(RUN(0x80, 0xA4, 0x00, 0x0C), 0x6D00);
    CHECK_EQ_U(RUN(0x00, 0xF2, 0x00, 0x0C, 0x00), 0x6D00);
    CHECK_EQ_U(RUN(0xA0, 0xA4, 0x00, 0x0C), 0x6E00);
    CHECK_EQ_U(RUN(0x10, 0xA4, 0x00, 0x0C), 0x6E00);
    CHECK_EQ_U(RUN(0x01, 0xA4, 0x00, 0x0C), 0x6881);
    CHECK_EQ_U(RUN(0x40, 0xA4, 0x00, 0x0C), 0x6881);
    CHECK_EQ_U(RUN(0x04, 0xA4, 0x00, 0x0C), 0x6882);
    CHECK_EQ_U(RUN(0x60, 0xA4, 0x00, 0x0C), 0x6882);

    /* A card without a file system answers every file command with a technical problem, and nothing else. */
    urdos_card_init(&card, &urdos_build_features, NULL);
    urdos_card_power_on(&card);
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x00, 0x0C), 0x6F00);
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00), 0x6F00);
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x00, 0x00), 0x6F00);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x00), 0x6F00);
    CHECK_EQ_U(RUN(0x00, 0xB2, 0x01, 0x04, 0x00), 0x6F00);
    CHECK_EQ_U(RUN(0x00, 0xA2, 0x01, 0x04, 0x01, 0xFF), 0x6F00);
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x00, 0x00), 0x6A86); /* the parameters are judged first */
}

/* ---- decode boundaries: nothing, one byte, a cut header ---- */
static void test_boundaries(void)
{
    static const uint8_t header[] = { 0x00, 0xA4, 0x00, 0x0C };
    uint8_t big[URDOS_COMMAND_MAX];

    fresh();
    CHECK_EQ_U(run(header, 0), 0x6700);
    CHECK_EQ_U(run(header, 1), 0x6700);
    CHECK_EQ_U(run(header, 2), 0x6700);
    CHECK_EQ_U(run(header, 3), 0x6700);
    /* A length byte that claims more than there is, and less. */
    memset(big, 0, sizeof(big));
    big[1] = 0xA4;
    big[3] = 0x0C;
    big[4] = 0xFF;
    CHECK_EQ_U(run(big, 5u + 0x10u), 0x6700);
    big[4] = 0x02;
    CHECK_EQ_U(run(big, 5u + 0x10u), 0x6700);
    /* The longest short APDU: 255 data bytes and Le. A file identifier it is not. */
    big[4] = 0xFF;
    CHECK_EQ_U(run(big, URDOS_COMMAND_MAX), 0x6A87);

    /* A card that is not powered answers nothing. */
    urdos_card_power_off(&card);
    CHECK_EQ_U(run(header, sizeof(header)), 0);
    CHECK_EQ_U(out_len, 0);
    /* An output buffer that can not hold a full response is refused. */
    urdos_card_power_on(&card);
    CHECK_EQ_U(urdos_card_apdu(&card, header, sizeof(header), out, 16), 0);
}

/* ---- GET RESPONSE and the response stage, clauses 12.1.1 and 7.3.1.1.5 ---- */
static void fill_pending(uint16_t len, urdos_sw sw)
{
    uint8_t data[URDOS_RESPONSE_MAX];
    uint16_t i;

    for (i = 0; i < len; i++) {
        data[i] = (uint8_t)(i + 1u);
    }
    urdos_pending_set(&card, data, len, sw);
}

static void test_get_response(void)
{
    fresh();
    /* Not after a command with response data: technical problem (clause 12.1.1.1). */
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x00), 0x6F00);
    /* Table 12.1: P1 = P2 = '00'; the Le byte is there. */
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x01, 0x00, 0x00), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x01, 0x00), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00), 0x6700);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x02, 0x00, 0x00), 0x6700);

    /* Clause 7.3.1.1.5.1 rule 2: Le = Luicc gives the data and the status. */
    fill_pending(10, URDOS_SW_OK);
    CHECK_EQ_U(run((const uint8_t[]){ 0x00, 0xC0, 0x00, 0x00, 0x0A }, 5), 0x9000);
    CHECK_EQ_U(out_len, 12);
    CHECK_EQ_U(out[0], 1);
    CHECK_EQ_U(out[9], 10);
    /* Delivered once. */
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x0A), 0x6F00);

    /* Rule 1: Le = '00' with less than 256 bytes, or Le above Luicc: '6C Luicc', data kept. */
    fill_pending(10, URDOS_SW_OK);
    CHECK_EQ_U(run((const uint8_t[]){ 0x00, 0xC0, 0x00, 0x00, 0x00 }, 5), 0x6C0A);
    CHECK_EQ_U(out_len, 2);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x0B), 0x6C0A);
    CHECK_EQ_U(run((const uint8_t[]){ 0x00, 0xC0, 0x00, 0x00, 0x0A }, 5), 0x9000);
    CHECK_EQ_U(out_len, 12);

    /* Rule 3: Le below Luicc gives Le bytes and '61 xx' for the rest. */
    fill_pending(10, URDOS_SW_OK);
    CHECK_EQ_U(run((const uint8_t[]){ 0x00, 0xC0, 0x00, 0x00, 0x04 }, 5), 0x6106);
    CHECK_EQ_U(out_len, 6);
    CHECK_EQ_U(out[3], 4);
    CHECK_EQ_U(run((const uint8_t[]){ 0x00, 0xC0, 0x00, 0x00, 0x06 }, 5), 0x9000);
    CHECK_EQ_U(out_len, 8);
    CHECK_EQ_U(out[0], 5);
    CHECK_EQ_U(out[5], 10);

    /* 256 bytes: Le = '00' is exactly that. */
    fill_pending(256, URDOS_SW_OK);
    CHECK_EQ_U(run((const uint8_t[]){ 0x00, 0xC0, 0x00, 0x00, 0x00 }, 5), 0x9000);
    CHECK_EQ_U(out_len, 258);
    CHECK_EQ_U(out[255], 0);
    /* 256 bytes in two parts: 255, then '61 01'. */
    fill_pending(256, URDOS_SW_OK);
    CHECK_EQ_U(run((const uint8_t[]){ 0x00, 0xC0, 0x00, 0x00, 0xFF }, 5), 0x6101);
    CHECK_EQ_U(out_len, 257);
    CHECK_EQ_U(run((const uint8_t[]){ 0x00, 0xC0, 0x00, 0x00, 0x01 }, 5), 0x9000);
    CHECK_EQ_U(out_len, 3);

    /* Any other command drops the data (clause 12.1.1.1). */
    fill_pending(10, URDOS_SW_OK);
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x00, 0x0C), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x0A), 0x6F00);
    /* So does a command the card refuses, and a reset. */
    fill_pending(10, URDOS_SW_OK);
    CHECK_EQ_U(RUN(0x00, 0x88, 0x00, 0x81, 0x01, 0x00), 0x6985);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x0A), 0x6F00);
    fill_pending(10, URDOS_SW_OK);
    urdos_card_reset(&card);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x0A), 0x6F00);
    /* A wrong GET RESPONSE drops it as well. */
    fill_pending(10, URDOS_SW_OK);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x01, 0x00, 0x0A), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x0A), 0x6F00);
}

/* ---- activation, deactivation and reset leave nothing volatile behind (clauses 6.5 and 8.4.0) ---- */
static void test_power_cycle(void)
{
    /* Power off, power on: what a PC/SC power cycle does to the card. */
    fresh();
    fill_pending(10, URDOS_SW_OK);
    CHECK_EQ_U(run_hex("00 A4 04 0C 07 A0000000871002"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 5C 14"), 0x9000); /* SFI 11, record 1: an EF and a record pointer */
    CHECK_EQ_U(run_hex("00 B2 00 02 14"), 0x9000);
    CHECK_EQ_U(run_hex("80 F2 01 0C 00"), 0x9000);
    CHECK_EQ_U(card.sel.df, tree.usim);
    CHECK_EQ_U(card.sel.ef, tree.lf);
    CHECK_EQ_U(card.sel.adf, tree.usim);
    CHECK_EQ_U(card.sel.record, 1);
    CHECK(card.sel.application_initialized);
    fill_pending(10, URDOS_SW_OK);
    urdos_card_power_off(&card);
    CHECK_EQ_U(card.pending_len, 0);
    CHECK_EQ_U(card.sel.ef, URDOS_NODE_NONE);
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x00, 0x0C), 0); /* no answer while off */
    urdos_card_power_on(&card);
    /* Clause 8.4.0: the MF is the current directory; clause 8.5.3: the application session has ended. */
    CHECK_EQ_U(card.sel.df, tree.mf);
    CHECK_EQ_U(card.sel.ef, URDOS_NODE_NONE);
    CHECK_EQ_U(card.sel.adf, URDOS_NODE_NONE);
    CHECK_EQ_U(card.sel.record, 0);
    CHECK(!card.sel.application_initialized);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x0A), 0x6F00);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7FFF"), 0x6A82);
    CHECK_EQ_U(run_hex("00 B2 00 04 14"), 0x6986);
    /* Which application was active last is remembered across a reset (clause 8.5.1.2). */
    CHECK_EQ_U(urdos_fs_last_application(&ref_fs), tree.usim);

    /* Activation is a clean start whatever was there before it, also twice in a row. */
    urdos_card_power_off(&card);
    fill_pending(10, URDOS_SW_OK);
    card.sel.ef = tree.iccid;
    card.sel.adf = tree.usim;
    card.sel.record = 3u;
    urdos_card_power_on(&card);
    urdos_card_power_off(&card);
    urdos_card_power_on(&card);
    CHECK_EQ_U(card.sel.ef, URDOS_NODE_NONE);
    CHECK_EQ_U(card.sel.adf, URDOS_NODE_NONE);
    CHECK_EQ_U(card.sel.record, 0);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x0A), 0x6F00);

    /* Warm reset. */
    fill_pending(10, URDOS_SW_OK);
    CHECK_EQ_U(run_hex("00 A4 04 0C 07 A0000000871002"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x9000);
    urdos_card_reset(&card);
    CHECK_EQ_U(card.sel.df, tree.mf);
    CHECK_EQ_U(card.sel.ef, URDOS_NODE_NONE);
    CHECK_EQ_U(card.sel.adf, URDOS_NODE_NONE);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x0A), 0x6F00);
}

void test_card(void)
{
    test_atr();
    test_dispatch_sweep();
    test_command_layer();
    test_boundaries();
    test_get_response();
    test_power_cycle();
}
