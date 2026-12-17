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
 * UrdOS tests: Remote File Management (core/src/rfm.c), TS 102 226 v19 clauses 4 to 7, on the reference image.
 *
 * The tables of urdos/rfm.h are held to the library's rows (tests/ota_rows.inc, written by tools/ota_tables.py): TS 102
 * 221 v18.4 Table 9.3 with the Access Domain Data bits, TS 101 220 v19 Table D.1's RFM TARs, TS 102 226 v19 Table 7.1. The
 * command sessions run directly on the card of the reference image, as an RFM instance of the MF or of the USIM, in the
 * compact and the expanded format; the secured packets around them are tests/test_ota.c's and tests/test_upp_rfm.py's.
 */
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "ota_rows.inc"
#include "data/ota_vectors.inc"
#include "support.h"
#include "urdos/ota_counter.h"
#include "urdos/rfm.h"
#include "urdos/toolkit.h"

static urdos_rfm instance;
static uint8_t answer[600];
static uint16_t answer_len;

static const uint8_t COMPACT_TAR[3] = { 0xB0u, 0x00u, 0x00u };
static const uint8_t AUTO_TAR[3] = { 0xB0u, 0x01u, 0x20u };
static const uint8_t USIM_AID[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x49, 0xFF, 0x05, 0x89 };
#define ICCID "98880221436587092 1F3"

static void domain_set(urdos_access_domain *domain, const char *hex)
{
    memset(domain, 0, sizeof(*domain));
    domain->len = (uint8_t)hex_bytes(hex, domain->value, sizeof(domain->value));
}

/* An instance of the UICC's file system, or of the USIM, with these access domains. */
static void mf_instance(const char *uicc)
{
    memset(&instance, 0, sizeof(instance));
    instance.aid_len = 9u;
    instance.msl = 0x02u;
    domain_set(&instance.uicc_access, uicc);
    domain_set(&instance.uicc_admin, "00");
}

static void adf_instance(const char *uicc, const char *adf)
{
    mf_instance(uicc);
    memcpy(instance.adf_aid, USIM_AID, sizeof(USIM_AID));
    instance.adf_aid_len = sizeof(USIM_AID);
    domain_set(&instance.adf_access, adf);
    domain_set(&instance.adf_admin, "00");
}

static void script(const uint8_t tar[3], const char *hex, uint16_t cap)
{
    static uint8_t bytes[512];
    size_t n = hex_bytes(hex, bytes, sizeof(bytes));

    answer_len = 0xFFFFu;
    test_work_begins();
    urdos_rfm_run(&card, &instance, tar, bytes, (uint16_t)n, answer, cap, &answer_len);
    test_work_ends();
}

static bool answer_is(const char *hex)
{
    uint8_t want[600];
    size_t n = hex_bytes(hex, want, sizeof(want));
    bool same = answer_len == n && memcmp(answer, want, n) == 0;
    uint16_t i;

    if (!same) {
        fprintf(stderr, "  the session answered ");
        for (i = 0u; i < answer_len && i < sizeof(answer); i++) {
            fprintf(stderr, "%02X", answer[i]);
        }
        fprintf(stderr, "\n");
    }
    return same;
}

#define COMPACT(hex, want)                     \
    do {                                       \
        script(COMPACT_TAR, (hex), 120u);      \
        CHECK(answer_is(want));                \
    } while (0)
#define EXPANDED(hex, want)                    \
    do {                                       \
        script(AUTO_TAR, (hex), 120u);         \
        CHECK(answer_is(want));                \
    } while (0)

/* ---- the tables ---- */

static void test_rfm_tables(void)
{
#define LIB_KEY(first, last, name) { first, last, name },
    static const struct {
        unsigned first, last;
        const char *name;
    } keys[] = { OTA_KEY_REFERENCE_ROWS(LIB_KEY) };
#undef LIB_KEY
#define CARD_KEY(first, last, name, byte, bit) { first, last, byte, bit },
    static const struct {
        unsigned first, last, byte, bit;
    } card_keys[] = { URDOS_RFM_KEY_REFERENCE_TABLE(CARD_KEY) };
#undef CARD_KEY
#define LIB_TAR(first, last, application, format) { first, last, application, format },
    static const struct {
        unsigned long first, last;
        const char *application, *format;
    } tars[] = { OTA_RFM_TAR_ROWS(LIB_TAR) };
#undef LIB_TAR
#define CARD_TAR(first, last, name, format) { first, last, format },
    static const struct {
        unsigned long first, last;
        urdos_rfm_tar_format format;
    } card_tars[] = { URDOS_RFM_TAR_TABLE(CARD_TAR) };
#undef CARD_TAR
#define LIB_COMMAND(name, support) { name, support },
    static const struct {
        const char *name, *support;
    } commands[] = { OTA_RFM_COMMAND_ROWS(LIB_COMMAND) };
#undef LIB_COMMAND
#define CARD_COMMAND(name, command, use) { name, command, use },
    static const struct {
        const char *name;
        unsigned command;
        bool taken;
    } card_commands[] = { URDOS_RFM_COMMAND_TABLE(CARD_COMMAND) };
#undef CARD_COMMAND
    size_t i;

    /* Table 9.3: 31 key references, each with the bit its name says (clause 8.2.1.3.2.5.2). */
    CHECK_EQ_U(sizeof(keys) / sizeof(keys[0]), 31u);
    CHECK_EQ_U(sizeof(card_keys) / sizeof(card_keys[0]), 31u);
    for (i = 0u; i < 31u; i++) {
        unsigned n = 0u;

        CHECK_EQ_U(card_keys[i].first, keys[i].first);
        CHECK_EQ_U(card_keys[i].last, keys[i].last);
        if (strncmp(keys[i].name, "PIN Appl ", 9u) == 0) {
            n = (unsigned)(keys[i].name[9] - '0');
            CHECK(card_keys[i].byte == 1u && card_keys[i].bit == n);
        } else if (strncmp(keys[i].name, "Second PIN Appl ", 16u) == 0) {
            CHECK(card_keys[i].byte == URDOS_RFM_ADD_LOCAL_BYTE && card_keys[i].bit == URDOS_RFM_ADD_LOCAL_BIT);
        } else if (strncmp(keys[i].name, "ADM", 3u) == 0) {
            n = (unsigned)(keys[i].name[3] - '0');
            if (keys[i].name[4] == '0') {
                n = 10u;
            }
            CHECK(card_keys[i].byte == ((n <= 8u) ? 2u : 3u) && card_keys[i].bit == ((n <= 8u) ? n : n - 8u));
        } else {
            CHECK(card_keys[i].byte == 0u && card_keys[i].bit == 0u);
        }
    }
    /* TS 101 220 v19: 9 ranges, compact or "expanded or automatic". */
    CHECK_EQ_U(sizeof(tars) / sizeof(tars[0]), 9u);
    CHECK_EQ_U(sizeof(card_tars) / sizeof(card_tars[0]), sizeof(tars) / sizeof(tars[0]));
    for (i = 0u; i < sizeof(tars) / sizeof(tars[0]) && i < sizeof(card_tars) / sizeof(card_tars[0]); i++) {
        uint8_t first[3] = { (uint8_t)(tars[i].first >> 16), (uint8_t)(tars[i].first >> 8), (uint8_t)tars[i].first };
        uint8_t last[3] = { (uint8_t)(tars[i].last >> 16), (uint8_t)(tars[i].last >> 8), (uint8_t)tars[i].last };
        urdos_rfm_tar_format want = (strcmp(tars[i].format, "compact") == 0) ? URDOS_RFM_COMPACT
                                    : (strcmp(tars[i].format, "RFU") == 0)   ? URDOS_RFM_RFU
                                                                             : URDOS_RFM_AUTOMATIC;

        CHECK(card_tars[i].first == tars[i].first && card_tars[i].last == tars[i].last && card_tars[i].format == want);
        CHECK_EQ_U(urdos_rfm_format_of(first), want);
        CHECK_EQ_U(urdos_rfm_format_of(last), want);
    }
    {
        static const uint8_t outside[][3] = { { 0x00u, 0x00u, 0x01u }, { 0xAFu, 0xFFu, 0xFFu }, { 0xB1u, 0x00u, 0x00u }, { 0xFFu, 0xFFu, 0xFFu } };

        for (i = 0u; i < sizeof(outside) / sizeof(outside[0]); i++) {
            CHECK_EQ_U(urdos_rfm_format_of(outside[i]), URDOS_RFM_AUTOMATIC);
        }
    }
    /* Table 7.1: 19 rows, every one taken, the optional PIN commands and the three of TS 102 222 among them (4e). */
    CHECK_EQ_U(sizeof(commands) / sizeof(commands[0]), 19u);
    CHECK_EQ_U(sizeof(card_commands) / sizeof(card_commands[0]), 19u);
    for (i = 0u; i < 19u; i++) {
        CHECK(strcmp(card_commands[i].name, commands[i].name) == 0);
        CHECK(card_commands[i].taken);
        CHECK(card_commands[i].command != URDOS_CMD_COUNT);
    }
    for (i = 0u; i < 19u; i++) {
        if (strcmp(card_commands[i].name, "CREATE FILE") == 0) {
            CHECK(card_commands[i].command == URDOS_CMD_CREATE_FILE);
        } else if (strcmp(card_commands[i].name, "DELETE FILE") == 0) {
            CHECK(card_commands[i].command == URDOS_CMD_DELETE_FILE);
        } else if (strcmp(card_commands[i].name, "RESIZE FILE") == 0) {
            CHECK(card_commands[i].command == URDOS_CMD_RESIZE_FILE);
        }
    }
}

static void test_grants(void)
{
    urdos_access_domain d;
    unsigned key;
    unsigned byte;
    unsigned bit;
    unsigned granted = 0u;

    /* TS 102 226 v19 clause 8.2.1.3.2.5.2, byte 3 of the Access Domain Data: b3 ALWAYS, b4 Local PIN (ADF only). */
    CHECK(URDOS_RFM_ADD_ALWAYS_BYTE == 3u && URDOS_RFM_ADD_ALWAYS_BIT == 3u);
    CHECK(URDOS_RFM_ADD_LOCAL_BYTE == 3u && URDOS_RFM_ADD_LOCAL_BIT == 4u);

    /* Every key reference against '00', 'FF', and the UICC access mechanism with one bit set at a time. */
    for (key = 0u; key <= 0xFFu; key++) {
        domain_set(&d, "00");
        CHECK(urdos_rfm_grants_key(&d, (uint8_t)key, false));
        domain_set(&d, "FF");
        CHECK(!urdos_rfm_grants_key(&d, (uint8_t)key, true));
        domain_set(&d, "02 000000");
        CHECK(!urdos_rfm_grants_key(&d, (uint8_t)key, true));
    }
    for (byte = 1u; byte <= 3u; byte++) {
        for (bit = 1u; bit <= 8u; bit++) {
            domain_set(&d, "02 000000");
            d.value[byte] = (uint8_t)(1u << (bit - 1u));
            for (key = 0u; key <= 0xFFu; key++) {
                bool want = false;

                if (byte == 1u) {
                    want = key == bit;
                } else if (byte == 2u) {
                    want = (bit <= 5u) ? key == 0x09u + bit : key == 0x84u + bit;
                } else if (bit <= 2u) {
                    want = key == 0x8Cu + bit;
                } else if (bit == URDOS_RFM_ADD_LOCAL_BIT) {
                    want = key >= 0x81u && key <= 0x88u;
                }
                CHECK(urdos_rfm_grants_key(&d, (uint8_t)key, true) == want);
                /* The Local PIN is "only applicable for ADF". */
                CHECK(urdos_rfm_grants_key(&d, (uint8_t)key, false) == (want && !(byte == 3u && bit == URDOS_RFM_ADD_LOCAL_BIT)));
                granted += want ? 1u : 0u;
            }
            CHECK(urdos_rfm_grants_always(&d) == (byte == URDOS_RFM_ADD_ALWAYS_BYTE && bit == URDOS_RFM_ADD_ALWAYS_BIT));
        }
    }
    /* 8 PINs, 10 ADMs, 8 local PINs. */
    CHECK_EQ_U(granted, 26u);
    domain_set(&d, "00");
    CHECK(urdos_rfm_grants_always(&d));
    domain_set(&d, "FF");
    CHECK(!urdos_rfm_grants_always(&d));
    domain_set(&d, "02 0000");
    CHECK(!urdos_rfm_grants_always(&d) && !urdos_rfm_grants_key(&d, 0x01u, true));
    domain_set(&d, "00 00");
    CHECK(!urdos_rfm_grants_always(&d) && !urdos_rfm_grants_key(&d, 0x01u, true));
    /* Data of the length the UICC access mechanism has, under another parameter, grants nothing. */
    domain_set(&d, "FE 01010C");
    CHECK(!urdos_rfm_grants_always(&d) && !urdos_rfm_grants_key(&d, 0x01u, true) && !urdos_rfm_grants_key(&d, 0x81u, true));
}

/* ---- the compact format ---- */

static void test_compact(void)
{
    fresh();
    mf_instance("00");
    /* SELECT without an answer, then READ BINARY: two commands, '90 00', the ICCID (Table 5.1). */
    COMPACT("00A4000C022FE2 00B000000A", "02 9000" ICCID);
    /* P3 '00': all of it (clause 7.1). */
    COMPACT("00A4000C022FE2 00B0000000", "02 9000" ICCID);
    /* Data only when the last command is a case 2 command (Table 5.1), however many there were before it. */
    COMPACT("00A4000C022FE2 00B000000A 00A4000C022F05", "03 9000");
    COMPACT("00A4000C022FE2 00B0000002 00B000000A", "03 9000" ICCID);
    /* Data one octet longer than the room: as much as fits, '62 F1' (clause 5.1.1). */
    script(COMPACT_TAR, "00A4000C022FE2 00B000000A", 12u);
    CHECK(answer_is("02 62F1 988802214365870921"));
    /* GET RESPONSE one octet longer than what waits: '6C' with what does. */
    COMPACT("00A4000C022F00 00A20104 04 4F0CA000 00C0000003", "03 6C02");
    /* '6C xx' to a READ RECORD longer than its record, and a warning, are no error: the session goes on (clause 4). */
    COMPACT("00A4000C022F00 00B2010420 00A4000C022FE2 00B000000A", "04 9000" ICCID);
    COMPACT("00A4000C022F05 0004000000 00A4000C022F05 0044000000", "04 9000");
    /* READ RECORD with P3 '00': the whole record, which the card's handler answers '6C 18' first. */
    COMPACT("00A4000C022F00 00B2010400", "02 9000 61124F0CA0000000871002FF49FF05895004 5553494D FFFF");
    /* A case 4 command: '61 xx', and GET RESPONSE takes it, all of it with '00' or part with a shorter P3. */
    script(COMPACT_TAR, "00A40004022FE2", 120u);
    CHECK(answer_len == 3u && answer[0] == 1u && answer[1] == 0x61u);
    script(COMPACT_TAR, "00A40004022FE2 00C0000000", 120u);
    CHECK(answer_len > 3u && answer[0] == 2u && answer[1] == 0x90u && answer[2] == 0x00u && answer[3] == 0x62u);
    script(COMPACT_TAR, "00A40004022FE2 00C0000004", 120u);
    CHECK(answer_len == 7u && answer[0] == 2u && answer[1] == 0x61u && answer[3] == 0x62u);
    /* GET RESPONSE with nothing waiting; and a longer P3 than waits: '6C xx', a procedure byte, which does not end it. */
    COMPACT("00C0000000", "01 6985");
    /* What GET RESPONSE took is not there for a second one. */
    COMPACT("00A40004022FE2 00C0000000 00C0000000", "03 6985");
    script(COMPACT_TAR, "00A40004022FE2 00C00000FF 00A4000C022FE2", 120u);
    CHECK(answer_len == 3u && answer[0] == 3u && answer[1] == 0x90u);
    /* A case 2 command that is not the last: its data does not go out. */
    COMPACT("00A4000C022FE2 00B000000A 00A4000C022F05", "03 9000");
    /* The answer's room: what does not fit is lost, '62 F1'. */
    script(COMPACT_TAR, "00A4000C022FE2 00B000000A", 8u);
    CHECK(answer_is("02 62F1 9888022143"));
    script(COMPACT_TAR, "00A4000C022FE2 00B000000A", 2u);
    CHECK(answer_len == 0u);
    /* An error ends the session (clause 4); a warning does not: a file not activated is selected with '62 83'. */
    COMPACT("00A4000C026F99 00A4000C022FE2", "01 6A82");
    adf_instance("00", "00");
    COMPACT("00A4000C026F1E 00A4000C026F07", "02 9000");
    mf_instance("00");
    /* The three of TS 102 222 reach their handlers: a template cut short, a file not there, no template. */
    COMPACT("00E0000002 6211", "01 6700");
    COMPACT("00E4000002 6F99", "01 6A82");
    COMPACT("80D4000002 0000", "01 6A80");
    /* What Table 7.1 leaves out: '6D 00'; SELECT by DF name '6A 86'. */
    COMPACT("80F2000000", "01 6D00");
    COMPACT("0070000001", "01 6D00");
    COMPACT("0084000008", "01 6D00");
    /* SELECT by DF name, with a P2 the card's own SELECT takes ('0C'), so only the session refuses it. */
    COMPACT("00A4040C0CA0000000871002FF49FF0589", "01 6A86");
    /* The class: no logical channel, no secure messaging, no 'AX'. */
    COMPACT("01A4000C022FE2", "01 6881");
    COMPACT("0CA4000C022FE2", "01 6882");
    COMPACT("A0A4000C022FE2", "01 6E00");
    /* A command cut short, data short of its Lc, no command at all. */
    COMPACT("00A40000", "01 6700");
    COMPACT("00A4000C022FE2 00D6000005 0102", "02 6700");
    COMPACT("00A4000C022F", "01 6700");
    COMPACT("", "00");
}

/* ---- access domains in place of the terminal's PINs ---- */

static void test_access(void)
{
    fresh();
    /* EF PL: READ always, UPDATE with PIN 1 (record 4 of the MF's EF.ARR), PIN 1 disabled at the terminal. */
    mf_instance("00");
    COMPACT("00A4000C022F05 00D6000002 6465", "02 9000");
    /* Full access does not reach what NEVER keeps: EF ICCID has no UPDATE (record 3). */
    COMPACT("00A4000C022FE2 00D6000002 0102", "02 6982");
    /* The UICC access mechanism: ALWAYS alone reads; with PIN 1 it updates; without ALWAYS it does not read. */
    mf_instance("02 000004");
    COMPACT("00A4000C022F05 00B0000002", "02 9000 6465");
    COMPACT("00A4000C022F05 00D6000002 6162", "02 6982");
    mf_instance("02 010004");
    COMPACT("00A4000C022F05 00D6000002 6162", "02 9000");
    mf_instance("02 010000");
    COMPACT("00A4000C022F05 00B0000002", "02 6982");
    /* ADM1 is byte 2 bit 1: EF DIR's UPDATE RECORD and DEACTIVATE with it, not without. */
    mf_instance("02 000104");
    COMPACT("00A4000C022F00 00DC0104 18 61124F0CA0000000871002FF49FF05895004 5553494D FFFF", "02 9000");
    mf_instance("02 000004");
    COMPACT("00A4000C022F00 00DC0104 18 61124F0CA0000000871002FF49FF05895004 5553494D FFFF", "02 6982");
    /* The terminal's PINs do not count (clause 6.2): ADM1 verified at the terminal grants the session nothing. */
    CHECK_EQ_U(run_hex("0020000A08 3535353535353535"), 0x9000u);
    COMPACT("00A4000C022F00 00DC0104 18 61124F0CA0000000871002FF49FF05895004 5553494D FFFF", "02 6982");
    /* No access ('FF'): the file is not even selected, and what was selected stays. */
    mf_instance("FF");
    COMPACT("00A4000C022FE2 00B000000A", "01 6982");
    /* The USIM's files: PIN 1 is disabled at the terminal, which reads EF IMSI; the session needs its bit. */
    CHECK((run_hex("00A40404 0C A0000000871002FF49FF0589") & 0xFF00u) == 0x6100u);
    CHECK_EQ_U(run_hex("00A4000C026F07"), 0x9000u);
    CHECK_EQ_U(run_hex("00B0000008"), 0x9000u);
    adf_instance("00", "02 000004");
    COMPACT("00A4000C026F07 00B0000008", "02 6982");
    adf_instance("00", "02 010004");
    COMPACT("00A4000C026F07 00B0000008", "02 9000 0809101010325476");
    /* The local PIN ('81', byte 3 bit 4) for the ADF's files: EF 6F4E reads with it. */
    adf_instance("00", "02 00000C");
    COMPACT("00A4000C026F4E 00B2010400", "02 9000 101112131415161718191A1B1C1D1E");
    adf_instance("00", "02 000004");
    COMPACT("00A4000C026F4E 00B2010400", "02 6982");
    /* The MF's tree from an ADF instance goes by the UICC's access domain. */
    adf_instance("FF", "00");
    COMPACT("00A4000C023F00 00A4000C022FE2", "01 6982");
    adf_instance("00", "00");
    COMPACT("00A4000C023F00 00A4000C022FE2 00B000000A", "03 9000" ICCID);
}

/* ---- the session's context ---- */

static void test_context(void)
{
    urdos_selection before;
    urdos_selection slot;
    uint8_t pins[sizeof(card.pin_verified)];
    uint8_t channel;
    uint32_t open;

    fresh();
    /* An instance of the MF starts at the MF and reaches no ADF; one of the USIM starts at the USIM. */
    mf_instance("00");
    COMPACT("00A4000C027FFF", "01 6A82");
    COMPACT("00A4000C026F07", "01 6A82");
    adf_instance("00", "00");
    COMPACT("00A4000C026F07 00B0000008", "02 9000 0809101010325476");
    COMPACT("00A4000C027FFF 00A4000C026F07 00B0000008", "03 9000 0809101010325476");
    /* An instance whose ADF is not on the card, and a card whose channels are all open: '69 85' at the first. */
    instance.adf_aid[11] = 0x88u;
    COMPACT("00A4000C026F07 00B0000008", "01 6985");
    adf_instance("00", "00");
    open = card.channels_open;
    card.channels_open = (1u << URDOS_CHANNELS_MAX) - 1u;
    COMPACT("00A4000C022FE2", "01 6985");
    card.channels_open = open;
    /* What the terminal selected and verified is as it was (clause 4, item 4). */
    CHECK_EQ_U(run_hex("00A4000C026F07"), 0x6A82u);
    CHECK((run_hex("00A40404 0C A0000000871002FF49FF0589") & 0xFF00u) == 0x6100u);
    CHECK_EQ_U(run_hex("00A4000C026F3C"), 0x9000u);
    before = card.sel;
    channel = card.channel;
    slot = card.channels[channel];
    memcpy(pins, card.pin_verified, sizeof(pins));
    mf_instance("00");
    COMPACT("00A4000C022FE2 00B000000A", "02 9000" ICCID);
    CHECK(memcmp(&card.sel, &before, sizeof(before)) == 0 && card.channel == channel && card.rfm == NULL);
    CHECK(memcmp(&card.channels[channel], &slot, sizeof(slot)) == 0);
    CHECK(memcmp(card.pin_verified, pins, sizeof(pins)) == 0);
    /* A file the terminal holds that is not shareable: the session is another application (clause 8.8). */
    adf_instance("00", "00");
    COMPACT("00A4000C026F3C", "01 6985");
    COMPACT("00A4000C026F07 00B0000008", "02 9000 0809101010325476");
    /* What the commands before an error did stands: the update is there after it. */
    fresh();
    mf_instance("00");
    COMPACT("00A4000C022F05 00D6000002 7A7A 00A4000C026F99", "03 6A82");
    CHECK_EQ_U(run_hex("00A4000C022F05"), 0x9000u);
    CHECK_EQ_U(run_hex("00B0000002"), 0x9000u);
    CHECK(data_is("7A7A"));
}

/* ---- the expanded format ---- */

static void test_expanded(void)
{
    fresh();
    mf_instance("00");
    /* Definite: the number of executed TLVs, an R-APDU for the command with an Le and for the last (Table 5.10). */
    EXPANDED("AA10 2207 00A4000C022FE2 2205 00B000000A", "AB11 800102 230C" ICCID "9000");
    EXPANDED("AA07 2205 00B000000A", "AB07 800101 23026986");
    /* Indefinite: an R-APDU for every command, no number, the end of contents (Table 5.10a). */
    EXPANDED("AE80 2207 00A4000C022FE2 2205 00B000000A 0000", "AF80 23029000 230C" ICCID "9000 0000");
    EXPANDED("AE80 2207 00A4000C022FE2 2205 00B000000A", "AF80 23029000 230C" ICCID "9000 900103 0000");
    EXPANDED("AE 2207 00A4000C022FE2", "AF80 900102 0000");
    /* Bad format (Table 5.12): an unknown tag, the C-APDU tag with the CR flag, a C-APDU of three octets, a length too long. */
    /* The last element is the Bad format TLV, which stands in for the last command's R-APDU (Table 5.10). */
    EXPANDED("AA0B 2207 00A4000C022FE2 A100", "AB06 800102 900101");
    /* What follows the template is not read. */
    EXPANDED("AA09 2207 00A4000C022FE2 A100", "AB07 800101 23029000");
    EXPANDED("AA09 A207 00A4000C022FE2", "AB06 800101 900101");
    EXPANDED("AA05 2203 00A400", "AB06 800101 900102");
    EXPANDED("AA05 2209 00A4000C", "AB06 800101 900102");
    EXPANDED("AA30 2207 00A4000C022FE2", "AB06 800101 900102");
    EXPANDED("AA", "AB06 800101 900103");
    /* A C-APDU that is no APDU: '67 00' in its R-APDU, and the script ends. */
    EXPANDED("AA0D 2206 00A4000C032F 2203 00B000", "AB07 800101 23026700");
    /* After a bad TLV in definite coding, no R-APDU of the good command before it (TS 103 481 v16.6 6.2.2.2 step 1). */
    EXPANDED("AA19 2207 00A4000C022F00 2207 00A4000C022FE2 2305 00B0000000", "AB06 800103 900101");
    /* A C-APDU TLV of no length: '02' or '03' (its step 3). */
    EXPANDED("AA0D 2207 00A4000C022FE2 2200 B0000000", "AB06 800102 900102");
    /* Lc '00' followed by an octet: no APDU of ISO/IEC 7816-4 either. */
    EXPANDED("AA08 2206 00D6000000 01", "AB07 800101 23026700");
    EXPANDED("AA11 2207 00A4000C022FE2 2206 00B0000000 0A", "AB07 800102 23026700");
    /* An R-APDU one octet longer than the room: cut, '62 F1', and the script ends (clause 5.2.1.1). */
    script(AUTO_TAR, "AA10 2207 00A4000C022FE2 2205 00B000000A", 18u);
    CHECK(answer_is("AB10 800102 230B 988802214365870921 62F1"));
    /* A command TLV one octet longer than what is left of its template. */
    EXPANDED("AA09 2208 00A4000C022FE2", "AB06 800101 900102");
    /*
     * An Error Action of no action, and one that names EF.RMA's record 1 before a C-APDU that does not fail, are kept and
     * nothing more; an early response first fixes the answer at one TLV executed (choices 213, 214); Script Chaining that
     * is not first: Bad format.
     */
    EXPANDED("AA0B 8200 2207 00A4000C022FE2", "AB07 800102 23029000");
    /* Table 5.10: the R-APDU of the last executed C-APDU, of any case, also when an action TLV comes after it. */
    EXPANDED("AA0B 2207 00A4000C022FE2 8200", "AB07 800102 23029000");
    EXPANDED("AA0C 820101 2207 00A4000C022FE2", "AB07 800102 23029000");
    EXPANDED("AA0C 810182 2207 00A4000C022FE2", "AB03 800101");
    EXPANDED("AA0C 2207 00A4000C022FE2 830101", "AB06 800102 900101");
    /*
     * Script Chaining first (A62): '01' opens a chain and the script runs, counted with it (TS 103
     * 481 v16.6 6.2.2.15 step 1); '11', a chain kept across a card reset, is "unable to process"
     * (Tables 5.15 and 5.16), and nothing of that script runs. tests/test_rfm_chain.c has the rest.
     */
    EXPANDED("AA0C 830101 2207 00A4000C022FE2", "AB07 800102 23029000");
    EXPANDED("AE80 830111 2207 00A4000C022FE2 0000", "AF80 830103 0000");
    /* Le: '00' all, a shorter one gives that much and '62 F1' when the card has more (a case 4 SELECT here). */
    EXPANDED("AA07 2205 00B0000000", "AB07 800101 23026986");
    script(AUTO_TAR, "AA0A 2208 00A40004022FE2 05", 120u);
    CHECK(answer_len == 14u && answer[0] == 0xABu && answer[1] == 0x0Cu && answer[6] == 0x07u && answer[7] == 0x62u && answer[12] == 0x62u &&
          answer[13] == 0xF1u);
    /* An R-APDU that fills the answer: as much as fits, '62 F1', and the end. */
    script(AUTO_TAR, "AA19 2207 00A4000C022FE2 2205 00B000000A 2207 00A4000C022F05", 16u);
    CHECK(answer_is("AB0E 800102 2309 9888022143 6587 62F1"));
    /* Automatic detection (clause 5.3): b2b1 '00' is compact; another first byte is no format the instance has. */
    EXPANDED("00A4000C022FE2", "01 9000");
    EXPANDED("B1 00", "AB06 800101 900101");
    /* A compact TAR takes its data as compact whatever the first byte. */
    COMPACT("AA10 2207 00A4000C022FE2 2205 00B000000A", "01 6E00");
}

/* ---- the taken commands Table 7.1 has besides SELECT, the READs and the UPDATEs ---- */

static void test_more_commands(void)
{
    fresh();
    /* SEARCH RECORD: a case 4 command, its record numbers behind '61 xx' or in an R-APDU. */
    mf_instance("00");
    COMPACT("00A4000C022F00 00A20104 04 4F0CA000 00C0000000", "03 9000 0102");
    EXPANDED("AA15 2207 00A4000C022F00 220A 00A20104 04 4F0CA000 00", "AB09 800102 2304 0102 9000");
    /* DEACTIVATE and ACTIVATE FILE with full access; EF PL's ADM1 is not granted by ALWAYS alone. */
    COMPACT("00A4000C022F05 0004000000 0044000000", "03 9000");
    mf_instance("02 000004");
    COMPACT("00A4000C022F05 0004000000", "02 6982");
    /* INCREASE on the USIM's cyclic EF '6F39' (INCREASE with the local PIN): the record and what was added. */
    adf_instance("00", "00");
    COMPACT("00A4000C026F39 8032000003 000001 00C0000000", "03 9000 000002 000001");
    adf_instance("00", "02 000004");
    COMPACT("00A4000C026F39 8032000003 000001", "02 6982");
    adf_instance("00", "02 00000C");
    COMPACT("00A4000C026F39 8032000003 000001 00C0000000", "03 9000 000003 000001");

    /* SET DATA and RETRIEVE DATA on the BER-TLV EFs of the USIM (READ and UPDATE with PIN 1, record 2). */
    fresh_with(TEST_IMAGE_BERTLV);
    adf_instance("00", "00");
    COMPACT("00A4000C026FF2 80DB008004 81020304", "02 9000");
    /* The terminal reads what the session set: the data object, tag and length with its value. */
    CHECK_EQ_U(run_hex("00A4040C0C A0000000871002FF49FF0589"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C026FF2"), 0x9000u);
    CHECK_EQ_U(run_hex("80CB008001 81"), 0x6104u);
    CHECK_EQ_U(run_hex("00C0000004"), 0x9000u);
    CHECK(data_is("81020304"));
    /* The session reads it back, compact behind '61 xx', expanded with Le '00' in its R-APDU (clause 7.1). */
    COMPACT("00A4000C026FF2 80CB008001 81 00C0000000", "03 9000 81020304");
    EXPANDED("AA12 2207 00A4000C026FF2 2207 80CB008001 81 00", "AB0B 800102 2306 81020304 9000");
    /* SET DATA in two blocks in one script: the first is answered '63 F1' (more data expected), and the session goes on. */
    COMPACT("00A4000C026FF2 80DB008003 8503AA 80DB000002 BBCC 80CB008001 85 00C0000000", "05 9000 8503AABBCC");
    /* An object longer than the answer's room: as much as fits, '62 F1' (EF_BER-TLV_1's 'A2' of 1440 octets). */
    script(AUTO_TAR, "AA12 2207 00A4000C026FF1 2207 80CB008001 A2 00", 40u);
    CHECK(answer_len == 40u && answer[0] == 0xABu && answer[38] == 0x62u && answer[39] == 0xF1u);
    /*
     * At the edge of a body of 130 octets: the 126 octets asked for would take a length of two octets, 131 in all; 125 go,
     * with a length of one, and '62 F1'.
     */
    script(AUTO_TAR, "AA12 2207 00A4000C026FF1 2207 80CB008001 A2 7E", 139u);
    CHECK(answer_len == 135u && answer[6] == 0x23u && answer[7] == 0x7Fu && answer[8] == 0xA2u && answer[133] == 0x62u
          && answer[134] == 0xF1u);
    /* Nothing of the session's RETRIEVE DATA waits, and its 'A2' has no next block for the terminal, whose own object is read. */
    CHECK(!card.pending_retrieve && card.pending_len == 0u);
    CHECK_EQ_U(run_hex("80CB000000"), 0x6A86u);
    /* A transfer the session leaves unfinished in EF_BER-TLV_1 is free space afterwards, and nothing of RETRIEVE DATA waits. */
    COMPACT("00A4000C026FF1 80DB008005 8582010000", "02 63F1");
    CHECK(!card.pending_retrieve && card.pending_len == 0u);
    CHECK_EQ_U(run_hex("00A4000C026FF1"), 0x9000u);
    CHECK_EQ_U(run_hex("80CB008001 85"), 0x6A88u);
    CHECK_EQ_U(run_hex("80DB008004 84020506"), 0x9000u);
}

/* ---- the store's receiver ---- */

static void test_receiver(void)
{
    static const uint8_t tar_mf[3] = { 0xB0u, 0x01u, 0x20u };
    static const uint8_t tar_usim[3] = { 0xB0u, 0x01u, 0x40u };
    static const uint8_t tar_none[3] = { 0xB0u, 0x01u, 0x41u };
    static const uint8_t select_iccid[] = { 0x00, 0xA4, 0x00, 0x0C, 0x02, 0x2F, 0xE2 };
    static const uint8_t nine[URDOS_OTA_COUNTER] = { 0u, 0u, 0u, 0u, 9u };
    uint8_t kic[16];
    uint8_t kid[16];
    uint8_t counter[URDOS_OTA_COUNTER];
    urdos_rfm_receiver r;
    urdos_rfm_receiver other;
    urdos_ota_keys keys;
    uint8_t small[16];
    uint16_t small_len = 0u;

    CHECK_EQ_U(hex_bytes(TEST_RFM_KIC, kic, sizeof(kic)), 16u);
    CHECK_EQ_U(hex_bytes(TEST_RFM_KID, kid, sizeof(kid)), 16u);
    fresh_with(TEST_IMAGE_RFM);
    CHECK(urdos_rfm_receiver_find(card.fs, tar_mf, &r));
    CHECK(memcmp(r.base.tar, tar_mf, 3u) == 0 && r.base.msl_len == 2u && r.base.msl[0] == 0x01u && r.base.msl[1] == 0x02u);
    /* Key version 2: KIc key '01', KID key '02' and its checksum length. */
    CHECK(r.base.keys(&r.base, &card, 2u, &keys));
    CHECK(keys.kic_len == 16u && memcmp(keys.kic, kic, 16u) == 0 && keys.kid_len == 16u && memcmp(keys.kid, kid, 16u) == 0 && keys.cc_len == 8u);
    /* Key versions 1 and 3 are not there (the image's DES set '01' is no more: the store takes no DES key). */
    CHECK(!r.base.keys(&r.base, &card, 1u, &keys));
    CHECK(!r.base.keys(&r.base, &card, 3u, &keys));
    /*
     * The counter of the domain's key version and of the receiver's own TAR: read, written, and the USIM's
     * instance under the same key set keeps its own, untouched; the key set's counter is not moved either.
     */
    CHECK(r.base.counter(&r.base, &card, 2u, counter) && memcmp(counter, "\0\0\0\0\0", 5u) == 0);
    CHECK(!r.base.counter(&r.base, &card, 3u, counter));
    CHECK(r.base.set_counter(&r.base, &card, 2u, nine));
    CHECK(r.base.counter(&r.base, &card, 2u, counter) && memcmp(counter, nine, 5u) == 0);
    CHECK(urdos_rfm_receiver_find(card.fs, tar_usim, &other) && other.instance.adf_aid_len == 12u);
    CHECK(other.base.counter(&other.base, &card, 2u, counter) && memcmp(counter, "\0\0\0\0\0", 5u) == 0);
    CHECK(!other.base.set_counter(&other.base, &card, 3u, nine));
    {
        urdos_sd_keyset set;

        CHECK(urdos_sd_keyset_read(card.fs, 0u, 2u, &set) && memcmp(set.counter, "\0\0\0\0\0", 5u) == 0);
    }
    /* "It shall only be incremented": the same value again, or a lower one, is not written. */
    CHECK(!r.base.set_counter(&r.base, &card, 2u, nine));
    CHECK(!r.base.set_counter(&r.base, &card, 2u, (const uint8_t[URDOS_OTA_COUNTER]){ 0u, 0u, 0u, 0u, 8u }));
    CHECK(other.base.set_counter(&other.base, &card, 2u, (const uint8_t[URDOS_OTA_COUNTER]){ 0u, 0u, 0u, 0u, 3u }));
    CHECK(r.base.counter(&r.base, &card, 2u, counter) && memcmp(counter, nine, 5u) == 0);
    CHECK(!urdos_rfm_receiver_find(card.fs, tar_none, &other));
    /* A KID key whose checksums are 4 octets: the receiver says so (TS 102 225 v19 clause 5.1.3.1). */
    {
        urdos_sd_key four;

        memset(&four, 0, sizeof(four));
        four.type = 0x88u;
        four.len = 16u;
        four.mac_len = 4u;
        memcpy(four.data, kid, 16u);
        CHECK_EQ_U(urdos_sd_key_put(card.fs, 0u, 3u, 2u, &four, NULL), URDOS_FS_OK);
        CHECK(r.base.keys(&r.base, &card, 3u, &keys) && keys.kid_len == 16u && keys.cc_len == 4u && keys.kic_len == 0u);
    }
    /* The message runs as a session of the instance. */
    test_work_begins();
    r.base.process(&r.base, &card, select_iccid, sizeof(select_iccid), small, sizeof(small), &small_len);
    test_work_ends();
    CHECK(small_len == 3u && small[0] == 1u && small[1] == 0x90u && small[2] == 0x00u);
}

/* ---- secured packets: the minimum security level, and a store whose writes fail ---- */

/* The counter the MNO-SD's key version 2 keeps for 'B0 01 20' (urdos/ota_counter.h), its last octet; 0xFF for none. */
static unsigned mf_counter(void)
{
    static const urdos_ota_counter_ref ref = { URDOS_OTA_HOLDER_PROFILE, 0u, { 0xB0u, 0x01u, 0x20u }, 2u };
    uint8_t value[URDOS_OTA_COUNTER];

    return urdos_ota_counter_read(&card, &ref, value) ? value[4] : 0xFFu;
}

static bool pl_is(const char *hex)
{
    return run_hex("00A4000C022F05") == 0x9000u && run_hex("00B0000002") == 0x9000u && data_is(hex);
}

static void test_secured(void)
{
    static const char *const backings[] = { "page", "sector" };
    int failed = urdos_test_failures;
    unsigned b;

    /* The instance's minimum level '02' asks for a checksum: under a redundancy check nothing is done; under one it is. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(OTA_RFM_UPDATE_ENVELOPE_RC), 0x9000u);
    CHECK(pl_is("656E"));
    CHECK_EQ_U(run_hex(OTA_RFM_UPDATE_ENVELOPE), 0x9000u);
    CHECK(pl_is("7A7A"));
    CHECK(mf_counter() == 1u);
    /* Once more with the same counter: low, nothing done. */
    CHECK(run_hex("00A4000C022F05") == 0x9000u && run_hex("00D6000002 6565") == 0x9000u);
    CHECK_EQ_U(run_hex(OTA_RFM_UPDATE_ENVELOPE), 0x9000u);
    CHECK(pl_is("6565"));
    /* The Proof of Receipt in the SMS-DELIVER-REPORT behind a session: the RP-ACK the reference builds for it. */
    {
        static const char ack[] = OTA_RFM_READ_REPORT_ACK;
        unsigned len = (unsigned)(sizeof(ack) - 1u) / 2u;
        char get[16];

        fresh_with(TEST_IMAGE_RFM);
        CHECK_EQ_U(run_hex(OTA_RFM_READ_REPORT_ENVELOPE), 0x6100u | len);
        (void)snprintf(get, sizeof(get), "00C00000%02X", len);
        CHECK_EQ_U(run_hex(get), 0x9000u);
        CHECK(data_is(OTA_RFM_READ_REPORT_ACK));
    }
    /*
     * On the store, every operation of the flash in turn the first refused: the packet's counter and the file it updates
     * are there together after a power cut, or neither is.
     */
    for (b = 0u; b < TEST_BACKINGS_STORED_COUNT && urdos_test_failures == failed; b++) {
        unsigned long k;
        unsigned whole = 0u;
        unsigned none = 0u;

        /* A failed step ends the sweep: under a fault nothing comes out whole, and 200 rebuilt stores outlast the test's time. */
        for (k = 1u; k < 200u && whole == 0u && urdos_test_failures == failed; k++) {
            unsigned sw;
            bool counted;
            bool updated;

            fresh_on(test_stored_backing(b), TEST_IMAGE_RFM);
            card_flash.refuse_from = card_flash.ops + k;
            sw = run_hex(OTA_RFM_UPDATE_ENVELOPE);
            card_flash.refuse_from = 0u;
            CHECK(power_cycle());
            counted = mf_counter() == 1u;
            updated = pl_is("7A7A");
            if (counted != updated || (sw == 0x9000u) != counted) {
                CHECK(false);
                printf("  on the %s store, refused from operation %lu: answered %04X, counter %s, file %s\n", backings[b], k, sw,
                       counted ? "taken" : "not taken", updated ? "updated" : "not updated");
            }
            whole += (counted && updated) ? 1u : 0u;
            none += (!counted && !updated) ? 1u : 0u;
        }
        CHECK(whole == 1u && none > 0u);
    }
}

/*
 * ---- a PIN command inside a packet: its attempt is committed before it is compared (core/src/pin.c), and with it what
 * the transaction holds so far, the packet's counter first (core/src/ota.c writes it before the script runs) ----
 */

static void test_part_commit(void)
{
    static const char *const backings[] = { "page", "sector" };
    int failed = urdos_test_failures;
    unsigned b;

    for (b = 0u; b < TEST_BACKINGS_STORED_COUNT && urdos_test_failures == failed; b++) {
        unsigned long k;
        unsigned states[3] = { 0u, 0u, 0u }; /* nothing, up to the PIN command, whole */
        bool whole = false;

        for (k = 1u; k < 300u && !whole && urdos_test_failures == failed; k++) {
            unsigned sw;
            bool counted;
            bool first;
            bool second;
            bool tried;
            const char *state;

            fresh_on(test_stored_backing(b), TEST_IMAGE_RFM);
            card_flash.refuse_from = card_flash.ops + k;
            sw = run_hex(OTA_RFM_PIN_ENVELOPE);
            card_flash.refuse_from = 0u;
            CHECK(power_cycle());
            counted = mf_counter() == 1u;
            CHECK_EQ_U(run_hex("00A4000C022F05"), 0x9000u);
            CHECK_EQ_U(run_hex("00B0000002"), 0x9000u);
            first = out_len == 4u && out[0] == 0x7Au;
            second = out_len == 4u && out[1] == 0x7Bu;
            tried = run_hex("0020000A00") == 0x63C9u;
            state = "neither";
            if (!counted && !first && !second && !tried) {
                states[0]++;
            } else if (counted && first && !second && tried) {
                states[1]++;
                state = "up to the PIN command";
                /* The memory changed, and the ENVELOPE's column of Table 10.16 has '65 00' for it, not '65 81'. */
                CHECK_EQ_U(sw, 0x6500u);
            } else if (counted && first && second && tried) {
                states[2]++;
                whole = true;
                state = "whole";
            } else {
                CHECK(false);
                printf("  on the %s store, refused from operation %lu: counter %s, first %s, PIN %s, second %s\n", backings[b], k,
                       counted ? "taken" : "not", first ? "updated" : "not", tried ? "counted" : "not", second ? "updated" : "not");
            }
            /* '90 00' when the packet is whole, a memory status otherwise. */
            if ((sw == 0x9000u) != (strcmp(state, "whole") == 0)) {
                CHECK(false);
                printf("  on the %s store, refused from operation %lu: answered %04X, the packet %s\n", backings[b], k, sw, state);
            }
        }
        CHECK(whole && states[0] > 0u && states[1] > 0u && states[2] == 1u);
    }
}

/*
 * ---- the proactive commands of a script (TS 102 226 v19 clauses 5.2.1.2 and 5.2.1.3; TS 103 481 v16.6 6.2.2.5 to
 * 6.2.2.12; choices 209 to 217) ----
 */

/*
 * The command a status announced ('91 xx'): FETCH it, check its type and the objects after the two the card writes, and
 * answer "performed"; the status of that TERMINAL RESPONSE, 0 when the command is not the one expected.
 */
static unsigned goes_out(unsigned sw, uint8_t type, const char *objects)
{
    uint8_t want[128];
    size_t n = hex_bytes(objects, want, sizeof(want));
    char hex[80];

    if ((sw & 0xFF00u) != 0x9100u) {
        printf("  no command is announced: %04X\n", sw);
        return 0u;
    }
    (void)snprintf(hex, sizeof(hex), "80120000%02X", sw & 0xFFu);
    if (run_hex(hex) != 0x9000u || out_len < 13u || out[0] != 0xD0u || out[2] != 0x81u || out[3] != 0x03u || out[5] != type
        || out[7] != 0x82u || out[8] != 0x02u || out[9] != 0x81u || out_len - 2u != 11u + n || memcmp(&out[11], want, n) != 0) {
        printf("  fetched %u octets, type %02X\n", (unsigned)out_len, (out_len > 5u) ? out[5] : 0u);
        return 0u;
    }
    (void)snprintf(hex, sizeof(hex), "801400000C 8103%02X%02X%02X 82028281 830100", out[4], out[5], out[6]);
    return run_hex(hex);
}

static void test_actions(void)
{
    uint8_t issued = urdos_rfm_actions_issued;
    unsigned sw;
    unsigned t;

    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex("8010000004 FFFFFFFF"), 0x9000u);
    mf_instance("00");
    CHECK_EQ_U(urdos_rfm_actions_issued, URDOS_RFM_ISSUE_ALL);
    urdos_rfm_actions_issued = URDOS_RFM_ISSUE_REFRESH;
    /* REFRESH alone: no DISPLAY TEXT, the script runs, nothing is owed. */
    EXPANDED("AA19810E8103012180820281028D03044869220700A4000C023F00", "AB07 800102 23029000");
    CHECK(card.ota.owed_count == 0u);
    urdos_rfm_actions_issued = URDOS_RFM_ISSUE_ALL;
    /* TS 103 481 v16.6 6.2.2.5: DISPLAY TEXT, SELECT MF; the action owed with the card's own Command details and Device identities. */
    EXPANDED("AA19810E8103012180820281028D03044869220700A4000C023F00", "AB07 800102 23029000");
    CHECK(card.ota.owed_count == 1u && card.owed[0].type == 0x21u && card.owed[0].qualifier == 0x80u && card.owed[0].destination == 0x02u
          && card.owed[0].len == 5u && memcmp(card.owed[0].objects, "\x8D\x03\x04\x48\x69", 5u) == 0);
    /* The next command takes it out: announced, fetched, answered; then nothing is owed. */
    CHECK(goes_out(run_hex("00A4000C023F00"), 0x21u, "8D03044869") == 0x9000u);
    CHECK(card.ota.owed_count == 0u && card.ota.owed_head == 0u);
    /* 6.2.2.6 step 2: SELECT MF, PLAY TONE, early response, SELECT EF PL, UPDATE, DISPLAY TEXT, EF.RMA record 2: the answer of three TLVs, the R-APDU of SELECT MF, the rest run. */
    EXPANDED("AA3E220700A4000C023F00810C8103012000820281038E0101810182220700A4000C022F05220600D60000017A810E8103012180820281028D03044869810102", "AB07 800103 23029000");
    CHECK(card.ota.owed_count == 3u && card.ota.submit_at == 1u && card.owed[0].type == 0x20u && card.owed[1].type == 0x21u
          && card.owed[2].type == 0x01u && card.owed[2].qualifier == 0x01u);
    sw = goes_out(run_hex("00A4000C023F00"), 0x20u, "8E0101");
    CHECK_EQ_U(sw, 0x9110u);
    sw = goes_out(sw, 0x21u, "8D03044869");
    CHECK_EQ_U(sw, 0x9112u);
    CHECK(goes_out(sw, 0x01u, "9205013F002F05") == 0x9000u);
    CHECK(pl_is("7A6E"));
    /* 6.2.2.6 step 1: the proactive session indication with no session ongoing has no effect. */
    EXPANDED("AA1C810181810E8103012180820281028D03044869220700A4000C023F00", "AB07 800103 23029000");
    CHECK(goes_out(run_hex("00A4000C023F00"), 0x21u, "8D03044869") == 0x9000u);
    /* 6.2.2.7: with a command waiting in the slot, the indication gives the suspension error, and nothing of the script runs. */
    script(AUTO_TAR, "AA19810E8103012180820281028D03044869220700A4000C023F00", 120u);
    sw = run_hex("00A4000C023F00");
    CHECK_EQ_U(sw, 0x9110u);
    EXPANDED("AA0B810181220600D60000017B", "AB06 800101 810101");
    /* Without the indication and with a session ongoing, the action is silently ignored and the rest runs (clause 5.2.1.2). */
    EXPANDED("AA17810C8103012000820281038E0101220700A4000C023F00", "AB07 800102 23029000");
    CHECK(card.ota.owed_count == 1u);
    /* The indication that is not first has no effect, with a session ongoing too: the script runs, no suspension error. */
    EXPANDED("AA15 2207 00A4000C023F00 810181 2207 00A4000C023F00", "AB07 800103 23029000");
    CHECK(goes_out(sw, 0x21u, "8D03044869") == 0x9000u);
    CHECK(pl_is("7A6E"));
    /* A second early response has no effect: the answer stays the first one's. */
    EXPANDED("AA18 2207 00A4000C023F00 810182 2207 00A4000C022F05 810182", "AB07 800102 23029000");
    card.ota.submit_at = URDOS_OTA_SUBMIT_LAST;
    /* 6.2.2.11 step 1: an Error Action, and a READ RECORD of a transparent EF fails: its DISPLAY TEXT goes. */
    EXPANDED("AA29820E8103012180820281028D03044869220700A4000C023F00220700A4000C022FE2220500B2010400", "AB07 800104 23026981");
    CHECK(card.ota.owed_count == 1u && card.owed[0].type == 0x21u);
    CHECK(goes_out(run_hex("00A4000C023F00"), 0x21u, "8D03044869") == 0x9000u);
    /* Step 2: an Error Action of no action after it: nothing goes. */
    EXPANDED("AA2B820E8103012180820281028D03044869220700A4000C023F00220700A4000C022FE28200220500B2010400", "AB07 800105 23026981");
    CHECK(card.ota.owed_count == 0u);
    /* 6.2.2.12: the Error Action is EF.RMA's record 3, PLAY TONE. */
    EXPANDED("AA1C820103220700A4000C023F00220700A4000C022FE2220500B2010400", "AB07 800104 23026981");
    CHECK(card.ota.owed_count == 1u && card.owed[0].type == 0x20u);
    CHECK(goes_out(run_hex("00A4000C023F00"), 0x20u, "8E0101") == 0x9000u);
    /*
     * The indefinite form (TS 103 481 v16.6 6.2.2.8, 6.2.2.10, 6.2.2.13): an R-APDU for every C-APDU and no Number
     * executed; the suspension error as Table 5.13a has it; an early response's answer ended where it is.
     */
    EXPANDED("AE80 810E 8103012180 82028102 8D03044869 2207 00A4000C023F00 0000", "AF80 23029000 0000");
    CHECK(card.ota.owed_count == 1u && card.owed[0].type == 0x21u);
    sw = run_hex("00A4000C023F00");
    CHECK_EQ_U(sw, 0x9110u);
    EXPANDED("AE80 810181 2207 00A4000C023F00 0000", "AF80 810101 0000");
    CHECK(goes_out(sw, 0x21u, "8D03044869") == 0x9000u);
    EXPANDED("AE80 2207 00A4000C023F00 810C 8103012000 82028103 8E0101 810182 2207 00A4000C022F05 0000", "AF80 23029000 0000");
    CHECK(card.ota.owed_count == 1u && card.ota.submit_at == 1u);
    CHECK(goes_out(run_hex("00A4000C023F00"), 0x20u, "8E0101") == 0x9000u);
    EXPANDED("AE80 820E 8103012180 82028102 8D03044869 2207 00A4000C022FE2 2205 00B2010400 0000", "AF80 23029000 23026981 0000");
    CHECK(card.ota.owed_count == 1u && card.owed[0].type == 0x21u);
    CHECK(goes_out(run_hex("00A4000C023F00"), 0x21u, "8D03044869") == 0x9000u);
    /* REFRESH is not an Error Action (Table 5.9): not performable. */
    EXPANDED("AA1B8209810301010482028182220700A4000C022FE2220500B2010400", "AB07 800103 23026981");
    /* EF.RMA's record 2 is a REFRESH: not an Error Action either, though it is an Immediate one. */
    EXPANDED("AA13 820102 2207 00A4000C022FE2 2205 00B2010400", "AB07 800103 23026981");
    CHECK(card.ota.owed_count == 0u);
    /* No C-APDU fails: no Error Action. */
    EXPANDED("AA19820E8103012180820281028D03044869220700A4000C022FE2", "AB07 800102 23029000");
    CHECK(card.ota.owed_count == 0u);
    /* An answer cut with '62 F1' is no error of a C-APDU. */
    script(AUTO_TAR, "AA20820E8103012180820281028D03044869220700A4000C022FE2220500B000000A", 18u);
    CHECK(answer_len == 18u && answer[16] == 0x62u && answer[17] == 0xF1u && card.ota.owed_count == 0u);
    /* Malformed by its own table: Bad format, the script ends (choices 210, 211). */
    EXPANDED("AA0B8100220700A4000C023F00", "AB06 800101 900102");
    EXPANDED("AA0C810100220700A4000C023F00", "AB06 800101 900101");
    EXPANDED("AA0C810180220700A4000C023F00", "AB06 800101 900101");
    EXPANDED("AA0C810183220700A4000C023F00", "AB06 800101 900101");
    EXPANDED("AA0C820180220700A4000C023F00", "AB06 800101 900101");
    EXPANDED("AA148109820281028D03044869220700A4000C023F00", "AB06 800101 900101");
    EXPANDED("AA19810E81030121808D0304486982028102220700A4000C023F00", "AB06 800101 900101");
    EXPANDED("AA19810E8103012180820281028D05044869220700A4000C023F00", "AB06 800101 900101");
    EXPANDED("AA1082058103012180220700A4000C023F00", "AB06 800101 900101");
    /* The first object of length 3 that is no Command details, the second of length 2 that is no Device identities. */
    EXPANDED("AA14 8109 8D03044869 82028102 2207 00A4000C023F00", "AB06 800101 900101");
    EXPANDED("AA19 810E 8103012180 84020101 8D03044869 2207 00A4000C023F00", "AB06 800101 900101");
    /* Well formed, not performable: nothing owed, the script goes on (EF.RMA has three records; a type outside Table 5.5). */
    EXPANDED("AA0C810109220700A4000C023F00", "AB07 800102 23029000");
    EXPANDED("AA148109810301130082028183220700A4000C023F00", "AB07 800102 23029000");
    CHECK(card.ota.owed_count == 0u);
    /* Four actions at most: the fifth is not owed, the script runs on. */
    EXPANDED("AA59810E8103012180820281028D03044869810E8103012180820281028D03044869810E8103012180820281028D03044869810E8103012180820281028D03044869810E8103012180820281028D03044869220700A4000C023F00", "AB07 800106 23029000");
    CHECK(card.ota.owed_count == URDOS_OTA_OWED_MAX);
    card.ota.owed_count = 0u;
    card.ota.owed_head = 0u;

    /* Every command type as an Immediate and as an Error Action: only Table 5.5's three and Table 5.9's two are owed. */
    for (t = 0u; t < 256u; t++) {
        char set[80];
        unsigned kind;

        for (kind = 0u; kind < 2u; kind++) {
            bool want = (t == 0x21u || t == 0x20u || (t == 0x01u && kind == 0u));

            /* The destination TS 102 223 v18.3 clause 10 gives each (another one is not performable). */
            unsigned device = (t == 0x21u) ? 0x02u : ((t == 0x20u) ? 0x03u : 0x82u);

            (void)snprintf(set, sizeof(set), "AA14 %02X09 810301%02X04 820281%02X 2207 00A4000C023F00", (kind == 0u) ? 0x81u : 0x82u, t, device);
            card.ota.owed_count = 0u;
            card.ota.owed_head = 0u;
            if (kind == 1u) {
                /* An Error Action is owed when a C-APDU fails: SELECT of a file that is not there. */
                (void)snprintf(set, sizeof(set), "AA14 8209 810301%02X04 820281%02X 2207 00A4000C024F4F", t, device);
            }
            script(AUTO_TAR, set, 120u);
            if ((card.ota.owed_count == 1u) != want) {
                CHECK(false);
                printf("  type %02X as an %s Action: %s\n", t, (kind == 0u) ? "Immediate" : "Error", want ? "not owed" : "owed");
            }
        }
    }
    card.ota.owed_count = 0u;
    card.ota.owed_head = 0u;

    /* REFRESH in a mode outside Table 30 only with the build's flag for it, and with the bit of its mode for '07' to '0A'. */
    urdos_rfm_actions_issued = URDOS_RFM_ISSUE_REFRESH;
    CHECK(!urdos_rfm_action_allowed(0x01u, 0x01u, true) && urdos_rfm_action_allowed(0x01u, 0x04u, true));
    CHECK(urdos_rfm_action_allowed(0x01u, 0x09u, true) && !urdos_rfm_action_allowed(0x01u, 0x0Bu, true));
    urdos_rfm_actions_issued = URDOS_RFM_ISSUE_ALL;
    CHECK(urdos_rfm_action_allowed(0x01u, 0x01u, true) && urdos_rfm_action_allowed(0x01u, 0x0Au, true));
    CHECK(!urdos_rfm_action_allowed(0x01u, 0x0Bu, true) && !urdos_rfm_action_allowed(0x01u, 0x04u, false));
    CHECK(!urdos_rfm_action_offered(&card, 0x01u, 0x07u) && !urdos_rfm_action_offered(&card, 0x01u, 0x0Au));
    CHECK(urdos_rfm_action_offered(&card, 0x01u, 0x01u) && urdos_rfm_action_offered(&card, 0x21u, 0x80u));
    /* Each command's own bit of byte 3 (TS 102 223 v18.3 clause 5.2): b1 DISPLAY TEXT, b5 PLAY TONE, b8 REFRESH. */
    CHECK_EQ_U(run_hex("8010000004 FFFF01FF"), 0x9000u);
    CHECK(urdos_rfm_action_offered(&card, 0x21u, 0x80u) && !urdos_rfm_action_offered(&card, 0x20u, 0x00u) && !urdos_rfm_action_offered(&card, 0x01u, 0x04u));
    CHECK_EQ_U(run_hex("8010000004 FFFF10FF"), 0x9000u);
    CHECK(!urdos_rfm_action_offered(&card, 0x21u, 0x80u) && urdos_rfm_action_offered(&card, 0x20u, 0x00u) && !urdos_rfm_action_offered(&card, 0x01u, 0x04u));
    CHECK_EQ_U(run_hex("8010000004 FFFF80FF"), 0x9000u);
    CHECK(!urdos_rfm_action_offered(&card, 0x21u, 0x80u) && !urdos_rfm_action_offered(&card, 0x20u, 0x00u) && urdos_rfm_action_offered(&card, 0x01u, 0x04u));
    /* REFRESH's modes with a bit of their own: byte 30 b4 ('07') and b8 ('08'), byte 34 b6 ('09'), byte 35 b4 ('0A'). */
    CHECK_EQ_U(run_hex("8010000023 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF 08 FFFFFF 00 08"), 0x9000u);
    CHECK(urdos_rfm_action_offered(&card, 0x01u, 0x07u) && !urdos_rfm_action_offered(&card, 0x01u, 0x08u));
    CHECK(!urdos_rfm_action_offered(&card, 0x01u, 0x09u) && urdos_rfm_action_offered(&card, 0x01u, 0x0Au));
    CHECK_EQ_U(run_hex("8010000023 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF 80 FFFFFF 20 00"), 0x9000u);
    CHECK(!urdos_rfm_action_offered(&card, 0x01u, 0x07u) && urdos_rfm_action_offered(&card, 0x01u, 0x08u));
    CHECK(urdos_rfm_action_offered(&card, 0x01u, 0x09u) && !urdos_rfm_action_offered(&card, 0x01u, 0x0Au));

    /* A head the terminal's profile refuses (no DISPLAY TEXT: byte 3 bit 1 clear) is dropped and the next one goes. */
    CHECK_EQ_U(run_hex("8010000004 FFFFFEFF"), 0x9000u);
    EXPANDED("AA24 810E 8103012180 82028102 8D03044869 8109 8103010104 82028182 2207 00A4000C023F00", "AB07 800103 23029000");
    CHECK(card.ota.owed_count == 2u);
    CHECK(goes_out(run_hex("00A4000C023F00"), 0x01u, "") == 0x9000u);
    CHECK(card.ota.owed_count == 0u);

    /*
     * Through the secured packet, its PoR by SMS-SUBMIT (TS 103 481 6.2.2.6 step 2): PLAY TONE, the SEND SHORT MESSAGE
     * with the answer of the early response, DISPLAY TEXT, REFRESH, in that order; a later packet is not refused busy.
     */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex("8010000004 FFFFFFFF"), 0x9000u);
    {
        unsigned got = run_hex(OTA_RFM_ACTIONS_ENVELOPE);
        static const uint8_t frozen[] = { 0xAB, 0x07, 0x80, 0x01, 0x03, 0x23, 0x02, 0x90, 0x00 };
        char hex[80];
        size_t i;
        bool found = false;

        got = goes_out(got, 0x20u, "8E0101");
        CHECK((got & 0xFF00u) == 0x9100u);
        (void)snprintf(hex, sizeof(hex), "80120000%02X", got & 0xFFu);
        CHECK_EQ_U(run_hex(hex), 0x9000u);
        CHECK(out[5] == 0x13u);
        for (i = 0u; i + sizeof(frozen) <= out_len; i++) {
            found = found || memcmp(&out[i], frozen, sizeof(frozen)) == 0;
        }
        CHECK(found);
        (void)snprintf(hex, sizeof(hex), "801400000C 8103%02X%02X%02X 82028281 830100", out[4], out[5], out[6]);
        got = goes_out(run_hex(hex), 0x21u, "8D03044869");
        CHECK(goes_out(got, 0x01u, "9205013F002F05") == 0x9000u);
        CHECK(pl_is("7A6E"));
        CHECK_EQ_U(run_hex(OTA_RFM_UPDATE_ENVELOPE), 0x9000u);
    }

    /* Actions alone hold the next packet off: '93 00' until they have gone, then it is taken (its counter is then low). */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex("8010000004 FFFFFFFF"), 0x9000u);
    sw = run_hex(OTA_RFM_TWO_ACTIONS_ENVELOPE);
    CHECK_EQ_U(sw, 0x910Eu);
    CHECK(!card.ota.submit_owed && card.ota.owed_head < card.ota.owed_count);
    CHECK_EQ_U(run_hex(OTA_RFM_UPDATE_ENVELOPE), 0x9300u);
    sw = goes_out(sw, 0x20u, "8E0101");
    CHECK(goes_out(sw, 0x21u, "8D03044869") == 0x9000u);
    CHECK_EQ_U(run_hex(OTA_RFM_UPDATE_ENVELOPE), 0x9000u);
    CHECK(pl_is("656E"));

    /* A PoR the terminal's new profile no longer takes is dropped, and the actions after it still go. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex("8010000004 FFFFFFFF"), 0x9000u);
    sw = run_hex(OTA_RFM_ACTIONS_ENVELOPE);
    CHECK_EQ_U(sw, 0x910Eu);
    sw = run_hex("8010000004 FFFFFFFD");
    sw = goes_out(sw, 0x20u, "8E0101");
    CHECK(!card.ota.submit_owed);
    sw = goes_out(sw, 0x21u, "8D03044869");
    CHECK(goes_out(sw, 0x01u, "9205013F002F05") == 0x9000u);

    /* An early response with the PoR by SMS-DELIVER-REPORT: the RP-ACK carries its answer, PLAY TONE comes after it. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex("8010000004 FFFFFFFF"), 0x9000u);
    {
        static const char ack[] = OTA_RFM_EARLY_REPORT_ACK;
        unsigned len = (unsigned)(sizeof(ack) - 1u) / 2u;
        char get[16];

        CHECK_EQ_U(run_hex(OTA_RFM_EARLY_REPORT_ENVELOPE), 0x6100u | len);
        (void)snprintf(get, sizeof(get), "00C00000%02X", len);
        sw = run_hex(get);
        CHECK(data_is(OTA_RFM_EARLY_REPORT_ACK));
        CHECK(goes_out(sw, 0x20u, "8E0101") == 0x9000u);
    }

    /* A storage failure inside the packet: after a commit that did not hold, nothing of it is owed. */
    {
        int failed = urdos_test_failures;
        unsigned long k;
        bool whole = false;

        for (k = 1u; k < 200u && !whole && urdos_test_failures == failed; k++) {
            unsigned got;

            fresh_on(TEST_ON_STORE_PAGE, TEST_IMAGE_RFM);
            CHECK_EQ_U(run_hex("8010000004 FFFFFFFF"), 0x9000u);
            card_flash.refuse_from = card_flash.ops + k;
            got = run_hex(OTA_RFM_ACTIONS_ENVELOPE);
            card_flash.refuse_from = 0u;
            whole = (got & 0xFF00u) == 0x9100u;
            if (!whole && (card.ota.owed_head < card.ota.owed_count || card.ota.submit_owed || card.proactive.state != URDOS_PROACTIVE_IDLE)) {
                CHECK(false);
                printf("  refused from operation %lu: answered %04X with something owed\n", k, got);
            }
        }
        CHECK(whole);
    }
    urdos_rfm_actions_issued = issued;
}

/*
 * ---- a Command Packet in concatenated SMS (TS 31.115 v19 clause 4.3; TS 23.040 v19 clauses 9.2.3.24.1 and 9.2.3.24.8;
 * choices 218 to 220) ----
 */

/* Nothing of a message is left in the card's octets of the secured packets. */
static bool octets_clear(void)
{
    const uint8_t *b = (const uint8_t *)&card.ota_octets;
    size_t i;

    /* Up to the USAT Interpreter's octets, which are the port's and stay the card's. */
    for (i = 0u; i < offsetof(urdos_ota_octets, ui); i++) {
        if (b[i] != 0u) {
            return false;
        }
    }
    return true;
}

/* The counter of key version 2 of the MNO-SD for the TAR 'B0 01 20', its last octet (per TAR). */
static unsigned counter_of(void)
{
    return mf_counter();
}

static void test_concatenated(void)
{
    /* In order, an 8-bit reference: '90 00' and nothing done before the last, then the packet; nothing of it left. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(OTA_CAT8_1), 0x9000u);
    CHECK(pl_is("656E") && counter_of() == 0u && card.ota.cat_mask == 0x01u && card.ota.cat_max == 2u);
    CHECK_EQ_U(run_hex(OTA_CAT8_2), 0x9000u);
    CHECK(pl_is("7A7A") && counter_of() == 1u && card.ota.cat_max == 0u && octets_clear());
    /* A 16-bit reference, the second segment first (the network may reorder them). */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(OTA_CAT16_2), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CAT16_1), 0x9000u);
    CHECK(pl_is("7A7A") && counter_of() == 1u && octets_clear());
    /* Three segments, the middle one short, sent 3, 1, 1 again (not taken twice), 2. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(OTA_CAT3_3), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CAT3_1), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CAT3_1), 0x9000u);
    CHECK(card.ota.cat_mask == 0x05u && counter_of() == 0u);
    CHECK_EQ_U(run_hex(OTA_CAT3_2), 0x9000u);
    CHECK(pl_is("7A7A") && counter_of() == 1u);
    /* YggdraSIM's OTA shell writes the CPI into every segment, where clause 4.3 has it in the first only: taken. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(OTA_CATSHELL_1), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CATSHELL_2), 0x9000u);
    CHECK(pl_is("7A7A") && counter_of() == 1u);
    /* A first segment without the CPI drops its message; the second then starts a message of its own. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(OTA_CATNOCPI_1), 0x9000u);
    CHECK(card.ota.cat_max == 0u && octets_clear());
    CHECK_EQ_U(run_hex(OTA_CATNOCPI_2), 0x9000u);
    CHECK(pl_is("656E") && counter_of() == 0u && card.ota.cat_mask == 0x02u);
    /*
     * An element of maximum 0, of sequence number 0 or above its maximum, or of
     * another length, is ignored: the SM is read alone, and its packet is not whole;
     * a message of six segments is not taken (five); the message in the slot stays.
     */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(OTA_CAT8_1), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CATMAX0_1), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CATSEQ0_1), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CATSEQHIGH_1), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CATBADLEN_1), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CATBADLEN16_1), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CATMAX6_1), 0x9000u);
    CHECK(card.ota.cat_max == 2u && card.ota.cat_ref == 0x2Au && card.ota.cat_mask == 0x01u && counter_of() == 0u);
    CHECK_EQ_U(run_hex(OTA_CAT8_2), 0x9000u);
    CHECK(pl_is("7A7A") && counter_of() == 1u);
    /* A single packet between two segments is processed, and the message stays (CATTWO has counter 2). */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(OTA_CATTWO_1), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_RFM_UPDATE_ENVELOPE), 0x9000u);
    CHECK(pl_is("7A7A") && counter_of() == 1u && card.ota.cat_mask == 0x01u);
    CHECK(run_hex("00A4000C022F05") == 0x9000u && run_hex("00D6000002 6565") == 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CATTWO_2), 0x9000u);
    CHECK(pl_is("7A7A") && counter_of() == 2u);
    /* A segment of another message, here from another TP-OA, drops the incomplete one and starts its own. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(OTA_CAT8_1), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CATOA_2), 0x9000u);
    CHECK(card.ota.cat_mask == 0x02u && counter_of() == 0u);
    CHECK_EQ_U(run_hex(OTA_CAT8_2), 0x9000u);
    CHECK(card.ota.cat_mask == 0x02u && pl_is("656E") && counter_of() == 0u);
    /*
     * Another message is another reference, the other form of the same number, or another maximum: each replaces the slot;
     * a repeated sequence number with other octets is not taken (the message it would spoil completes as sent).
     */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(OTA_CAT8_1), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CATTWO_2), 0x9000u);
    CHECK(card.ota.cat_ref == 0x32u && card.ota.cat_mask == 0x02u && counter_of() == 0u);
    CHECK_EQ_U(run_hex(OTA_CAT8_1), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CATW2A_2), 0x9000u);
    CHECK(card.ota.cat_wide && card.ota.cat_ref == 0x2Au && card.ota.cat_mask == 0x02u && counter_of() == 0u);
    CHECK_EQ_U(run_hex(OTA_CAT8_1), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CATMAX3_2), 0x9000u);
    CHECK(card.ota.cat_max == 3u && card.ota.cat_mask == 0x02u && counter_of() == 0u);
    CHECK_EQ_U(run_hex(OTA_CAT8_1), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CATTWO2A_1), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CAT8_2), 0x9000u);
    CHECK(counter_of() == 1u && pl_is("7A7A"));
    /* A message of one segment is read as a single SM: it is processed, and an incomplete message stays. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(OTA_CAT8_1), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CATONE_1), 0x9000u);
    CHECK(pl_is("7A7A") && card.ota.cat_max == 2u && card.ota.cat_ref == 0x2Au && card.ota.cat_mask == 0x01u);
    /* Of '08' and '00' in one header the last is taken (TS 23.040 v19 clause 9.2.3.24): an 8-bit reference '2A'. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(OTA_CATBOTH_1), 0x9000u);
    CHECK(!card.ota.cat_wide && card.ota.cat_ref == 0x2Au && card.ota.cat_mask == 0x01u);
    CHECK_EQ_U(run_hex(OTA_CATBOTH_2), 0x9000u);
    CHECK(pl_is("7A7A"));
    /* The PoR of the whole packet goes in the RP-ACK of the ENVELOPE that completes it, as the reference builds it. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(OTA_CATPOR_1), 0x9000u);
    {
        static const char ack[] = OTA_CATPOR_ACK;
        unsigned len = (unsigned)(sizeof(ack) - 1u) / 2u;
        char get[16];

        CHECK_EQ_U(run_hex(OTA_CATPOR_2), 0x6100u | len);
        (void)snprintf(get, sizeof(get), "00C00000%02X", len);
        CHECK_EQ_U(run_hex(get), 0x9000u);
        CHECK(data_is(OTA_CATPOR_ACK));
    }
    /*
     * While actions and a PoR are owed, a segment is '93 00' too, and the slot is not touched; with
     * the build's default nothing but the PoR would be owed, and it goes into the slot at once.
     */
    fresh_with(TEST_IMAGE_RFM);
    urdos_rfm_actions_issued = URDOS_RFM_ISSUE_ALL;
    CHECK_EQ_U(run_hex("8010000004 FFFFFFFF"), 0x9000u);
    CHECK((run_hex(OTA_RFM_ACTIONS_ENVELOPE) & 0xFF00u) == 0x9100u);
    CHECK(card.ota.submit_owed && card.ota.owed_head < card.ota.owed_count);
    CHECK_EQ_U(run_hex(OTA_CAT8_1), 0x9300u);
    CHECK(card.ota.cat_max == 0u);
    /* Back to the build's default. */
    urdos_rfm_actions_issued = URDOS_RFM_ISSUE_ALL;
    /*
     * The largest message, five segments of 668 octets in all (644 of secured data, OMA SCWS V1.2.1
     * clause 14.3.1's 512 and more): with a checksum and no ciphering it fills the buffers exactly;
     * ciphered, to its last whole block. Each is processed whole, and its PoR is the reference's.
     */
    {
        static const char *const fulls[2][5] = { { OTA_CATFULL_1, OTA_CATFULL_2, OTA_CATFULL_3, OTA_CATFULL_4, OTA_CATFULL_5 },
                                                 { OTA_CATFULLC_1, OTA_CATFULLC_2, OTA_CATFULLC_3, OTA_CATFULLC_4, OTA_CATFULLC_5 } };
        static const char *const acks[2] = { OTA_CATFULL_ACK, OTA_CATFULLC_ACK };
        static const char *const pls[2] = { "7A7A", "7A7A" };
        static const char *const over[6] = { OTA_CATOVER_1, OTA_CATOVER_2, OTA_CATOVER_3, OTA_CATOVER_4, OTA_CATOVER_5, OTA_CATOVER_6 };
        unsigned f;

        CHECK(OTA_CATFULL_COUNT == 5u && OTA_CATFULLC_COUNT == 5u && OTA_CATOVER_COUNT == 6u && URDOS_OTA_SEGMENTS_MAX == 5u);
        /* One octet past five segments takes a sixth: none of its segments is kept, nothing runs, no counter moves. */
        fresh_with(TEST_IMAGE_RFM);
        for (f = 0u; f < 6u; f++) {
            CHECK_EQ_U(run_hex(over[f]), 0x9000u);
            CHECK(card.ota.cat_max == 0u && card.ota.cat_mask == 0u);
        }
        CHECK(pl_is("656E") && counter_of() == 0u);
        for (f = 0u; f < 2u; f++) {
            unsigned len = (unsigned)strlen(acks[f]) / 2u;
            char get[16];
            unsigned k;

            fresh_with(TEST_IMAGE_RFM);
            for (k = 0u; k < 4u; k++) {
                CHECK_EQ_U(run_hex(fulls[f][k]), 0x9000u);
            }
            CHECK_EQ_U(run_hex(fulls[f][4]), 0x6100u | len);
            (void)snprintf(get, sizeof(get), "00C00000%02X", len & 0xFFu);
            CHECK_EQ_U(run_hex(get), 0x9000u);
            CHECK(data_is(acks[f]));
            CHECK(pl_is(pls[f]) && counter_of() == 1u && octets_clear());
        }
    }
    /*
     * A segment that does not complete its message writes nothing to the storage: with every operation of the flash
     * refused from the first, it is taken all the same, and so is a first segment without the CPI after its second (the
     * reason the slot's generation and a drop's restore need no fault of their own).
     */
    fresh_on(TEST_ON_STORE_PAGE, TEST_IMAGE_RFM);
    card_flash.refuse_from = card_flash.ops + 1u;
    CHECK_EQ_U(run_hex(OTA_CAT8_1), 0x9000u);
    CHECK(card.ota.cat_max == 2u && card.ota.cat_mask == 0x01u);
    CHECK_EQ_U(run_hex(OTA_CATNOCPI_2), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_CATNOCPI_1), 0x9000u);
    CHECK(card.ota.cat_max == 0u && octets_clear());
    card_flash.refuse_from = 0u;
    /*
     * A storage failure on the completing segment, every operation of the flash refused in turn, on both stores: nothing
     * of the packet is there, the slot is as before it, and the same segment again completes the message (216, 218).
     */
    {
        int failed = urdos_test_failures;
        unsigned long k;
        unsigned b;

        for (b = 0u; b < TEST_BACKINGS_STORED_COUNT && urdos_test_failures == failed; b++) {
            bool whole = false;

            for (k = 1u; k < 200u && !whole && urdos_test_failures == failed; k++) {
                unsigned sw;

                fresh_on(test_stored_backing(b), TEST_IMAGE_RFM);
                CHECK_EQ_U(run_hex(OTA_CAT8_1), 0x9000u);
                card_flash.refuse_from = card_flash.ops + k;
                sw = run_hex(OTA_CAT8_2);
                card_flash.refuse_from = 0u;
                whole = sw == 0x9000u && counter_of() == 1u;
                if (!whole) {
                    if (counter_of() != 0u || card.ota.cat_max != 2u || card.ota.cat_mask != 0x01u) {
                        CHECK(false);
                        printf("  refused from operation %lu: answered %04X, the slot not as before\n", k, sw);
                    }
                    CHECK_EQ_U(run_hex(OTA_CAT8_2), 0x9000u);
                    CHECK(counter_of() == 1u && pl_is("7A7A") && octets_clear());
                }
            }
            CHECK(whole);
        }
    }
}

/* ---- many TLVs: a number of 128 and more, and a template longer than 255 ---- */

static void test_many_tlvs(void)
{
    static uint8_t long_script[400];
    size_t at = 0u;
    unsigned i;

    fresh();
    mf_instance("00");
    long_script[at++] = 0xAAu;
    long_script[at++] = 0x82u;
    long_script[at++] = 0x01u;
    long_script[at++] = 0x0Du; /* 130 times '82 00', then a C-APDU of 9: 269 octets */
    for (i = 0u; i < 130u; i++) {
        long_script[at++] = 0x82u;
        long_script[at++] = 0x00u;
    }
    at += hex_bytes("2207 00A4000C022FE2", &long_script[at], sizeof(long_script) - at);
    answer_len = 0xFFFFu;
    test_work_begins();
    urdos_rfm_run(&card, &instance, AUTO_TAR, long_script, (uint16_t)at, answer, 120u, &answer_len);
    CHECK(answer_is("AB08 80020083 23029000"));
    urdos_rfm_run(&card, &instance, AUTO_TAR, long_script, (uint16_t)at, answer, 9u, &answer_len);
    test_work_ends();
    CHECK(answer_len == 0u);
}

/* ---- the five PIN commands, as TS 103 481 v16.6 6.4.1.6 to 6.4.1.8 and 6.4.2.6 to 6.4.2.8 perform them ---- */

static void test_pins(void)
{
    fresh();
    mf_instance("00");
    /* PIN 1 is disabled in the image: ENABLE PIN with its value, then a session's VERIFY. */
    COMPACT("0028000108 30303030FFFFFFFF", "01 9000");
    COMPACT("0020000108 30303030FFFFFFFF", "01 9000");
    /* What a session verified is gone with it: the terminal has not verified PIN 1, which UPDATE of EF PL asks. */
    CHECK_EQ_U(run_hex("00A4000C022F05"), 0x9000u);
    CHECK_EQ_U(run_hex("00D6000002 6565"), 0x6982u);
    /* Wrong values count on the card, across sessions, and the terminal sees the same counter. */
    COMPACT("0020000108 31313131FFFFFFFF", "01 63C2");
    COMPACT("0020000108 31313131FFFFFFFF", "01 63C1");
    COMPACT("0020000108 31313131FFFFFFFF", "01 63C0");
    COMPACT("0020000108 30303030FFFFFFFF", "01 6983");
    CHECK_EQ_U(run_hex("0020000100"), 0x63C0u);
    /* UNBLOCK PIN with the PUK and a new value, VERIFY with it, CHANGE PIN back in the same script, DISABLE PIN. */
    COMPACT("002C000110 3131313131313131 32323232FFFFFFFF", "01 9000");
    COMPACT("0020000108 32323232FFFFFFFF", "01 9000");
    COMPACT("0024000110 32323232FFFFFFFF 30303030FFFFFFFF 0020000108 30303030FFFFFFFF", "02 9000");
    COMPACT("0026000108 30303030FFFFFFFF", "01 9000");
    CHECK_EQ_U(run_hex("0020000100"), 0x63C3u);
    /* A session's VERIFY of the PIN it disabled is a security error (TS 103 481 v16.6 6.4.1.7 step 2): '69 84'. */
    COMPACT("0020000108 30303030FFFFFFFF", "01 6984");
    /*
     * A PIN the terminal verified and a session blocked is not verified for the terminal any more: "the access condition
     * can never be fulfilled until the UNBLOCK PIN function has been successfully performed" (TS 102 221 v18.4 clause
     * 11.1.9.1.1). ADM1 (ten tries) is what DEACTIVATE FILE of EF PL asks.
     */
    CHECK_EQ_U(run_hex("00A4000C022F05"), 0x9000u);
    CHECK_EQ_U(run_hex("0020000A08 3535353535353535"), 0x9000u);
    CHECK_EQ_U(run_hex("0004000000"), 0x9000u);
    CHECK_EQ_U(run_hex("0044000000"), 0x9000u);
    COMPACT("0020000A08 3131313131313131 0020000A08 3131313131313131 0020000A08 3131313131313131 0020000A08 3131313131313131"
            "0020000A08 3131313131313131 0020000A08 3131313131313131 0020000A08 3131313131313131 0020000A08 3131313131313131"
            "0020000A08 3131313131313131 0020000A08 3131313131313131",
            "0A 63C0");
    CHECK_EQ_U(run_hex("00A4000C022F05"), 0x9000u);
    CHECK_EQ_U(run_hex("0004000000"), 0x6982u);
    CHECK_EQ_U(run_hex("0020000A00"), 0x63C0u);
    /* The USIM's local PIN in the USIM's instance; in the UICC's instance there is no application for it. */
    adf_instance("00", "00");
    COMPACT("0020008108 39393939FFFFFFFF", "01 9000");
    mf_instance("00");
    COMPACT("0020008108 39393939FFFFFFFF", "01 6A88");
}

/* ---- selection at the edges of an instance's file system (TS 103 481 v16.6 6.4.1.1, 6.4.1.2, 6.4.2.1) ---- */

static void test_reach(void)
{
    fresh();
    mf_instance("00");
    /* In the UICC's instance '7FFF' names no application, and READ BINARY with no EF selected fails. */
    COMPACT("00A4000C027FFF", "01 6A82");
    COMPACT("00B0000000", "01 6986");
    /* In the USIM's, a path from the MF reaches the UICC's files, and '7FFF' is the instance's ADF. */
    adf_instance("00", "00");
    COMPACT("00A4080C02 2F05", "01 9000");
    COMPACT("00A4080C02 7FFF", "01 9000");
    COMPACT("00A4080C04 7FFF 6F07 00B0000009", "02 9000 080910101032547698");
}

/* ---- TS 103 481 v16.6 6.2.2.1 through the store's MF instance: an answer of 129 octets whole ---- */

/* The SEND SHORT MESSAGEs a vector lists ('|' between), each fetched from what '91 xx' announced and answered: the last sw. */
static unsigned sms_out(unsigned announced, const char *all)
{
    char one[600];
    char text[64];
    const char *at = all;
    unsigned k = 0u;

    while (at != NULL && *at != '\0') {
        size_t n = strcspn(at, "|");

        k++;
        CHECK(n + 1u <= sizeof(one));
        if (n + 1u > sizeof(one)) {
            return 0u;
        }
        memcpy(one, at, n);
        one[n] = '\0';
        CHECK_EQ_U(announced & 0xFF00u, 0x9100u);
        (void)snprintf(text, sizeof(text), "80120000%02X", announced & 0xFFu);
        CHECK_EQ_U(run_hex(text), 0x9000u);
        CHECK(data_is(one));
        (void)snprintf(text, sizeof(text), "801400000C 8103%02X1300 82028281 830100", k);
        announced = run_hex(text);
        at = (at[n] == '|') ? &at[n + 1u] : NULL;
    }
    return announced;
}

/* The RP-ACK of an envelope that answered '61 xx', its data the vector's: the sw of the GET RESPONSE. */
static unsigned ack_is(unsigned sw, const char *ack)
{
    char get[16];
    unsigned got;

    CHECK_EQ_U(sw, 0x6100u | (unsigned)(strlen(ack) / 2u));
    (void)snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
    got = run_hex(get);
    CHECK(data_is(ack));
    return got;
}

static void test_6221(void)
{
    /* Step 1: SELECT MF and DFTEST, 'AB 07 80 01 02 23 02 90 00' in the RP-ACK. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex("8010000004 FFFFFFFF"), 0x9000u);
    CHECK_EQ_U(ack_is(run_hex(OTA_RFM_6221_STEP1_ENVELOPE), OTA_RFM_6221_STEP1_ACK), 0x9000u);
    CHECK(octets_clear());
    /* Step 2, its PoR asked for in the RP-ACK: '0B' there, then the Response Packet whole over two SMS-SUBMITs. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex("8010000004 FFFFFFFF"), 0x9000u);
    CHECK_EQ_U(sms_out(ack_is(run_hex(OTA_RFM_6221_STEP2_ENVELOPE), OTA_RFM_6221_STEP2_ACK), OTA_RFM_6221_STEP2_SMS), 0x9000u);
    CHECK(counter_of() == 1u && octets_clear());
    /* Step 2, its PoR by SMS-SUBMIT: the same two SMs. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex("8010000004 FFFFFFFF"), 0x9000u);
    CHECK_EQ_U(sms_out(run_hex(OTA_RFM_6221_STEP2_SUBMIT_ENVELOPE), OTA_RFM_6221_STEP2_SUBMIT_SMS), 0x9000u);
    CHECK(counter_of() == 1u && octets_clear());
    /* Step 3: UPDATE BINARY of EFTARU, 'AB 07 80 01 04 23 02 90 00'; the octet is there. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex("8010000004 FFFFFFFF"), 0x9000u);
    CHECK_EQ_U(ack_is(run_hex(OTA_RFM_6221_STEP3_ENVELOPE), OTA_RFM_6221_STEP3_ACK), 0x9000u);
    CHECK(octets_clear());
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C026F03"), 0x9000u);
    CHECK_EQ_U(run_hex("00B0000002"), 0x9000u);
    CHECK(data_is("00FF"));
    /* DFTEST's own EF.ARR: the terminal too updates EFTARU always (Annex B.1.3). */
    CHECK_EQ_U(run_hex("00D6000001 11"), 0x9000u);
}

/* ---- the room of an R-APDU: its BER length of one, two and three octets (advisor 23:55, before the room grows) ---- */

static uint16_t ber_size(uint16_t value)
{
    return (value < 0x80u) ? 1u : ((value <= 0xFFu) ? 2u : 3u);
}

static uint16_t ber_put(uint8_t *into, uint16_t value)
{
    uint16_t n = ber_size(value);

    if (n == 1u) {
        into[0] = (uint8_t)value;
    } else if (n == 2u) {
        into[0] = 0x81u;
        into[1] = (uint8_t)value;
    } else {
        into[0] = 0x82u;
        into[1] = (uint8_t)(value >> 8);
        into[2] = (uint8_t)value;
    }
    return n;
}

/* An R-APDU of the USIM's EF '6F20' (octet i is i) from offset 0: the most of `asked` that fits in `room`, by trying. */
static uint16_t r_apdu_into(uint8_t *into, uint16_t room, uint16_t asked)
{
    uint16_t give = asked;
    uint16_t n;
    uint16_t i;

    while (give > 0u && 1u + ber_size((uint16_t)(give + 2u)) + give + 2u > room) {
        give--;
    }
    if (1u + ber_size((uint16_t)(give + 2u)) + give + 2u > room) {
        return 0u;
    }
    into[0] = 0x23u;
    n = (uint16_t)(1u + ber_put(&into[1], (uint16_t)(give + 2u)));
    for (i = 0u; i < give; i++) {
        into[n + i] = (uint8_t)i;
    }
    into[n + give] = (give < asked) ? 0x62u : 0x90u;
    into[n + give + 1u] = (give < asked) ? 0xF1u : 0x00u;
    return (uint16_t)(n + give + 2u);
}

static bool answer_equals(const uint8_t *want, uint16_t want_len, uint16_t cap, unsigned asked, const char *form)
{
    bool same = answer_len == want_len && memcmp(answer, want, want_len) == 0;

    if (!same) {
        fprintf(stderr, "  %s, %u octets asked, room %u: answered %u octets, %u expected\n", form, asked, (unsigned)cap,
                (unsigned)answer_len, (unsigned)want_len);
        if (answer_len < 12u) {
            uint16_t i;

            for (i = 0u; i < answer_len; i++) {
                fprintf(stderr, "%02X", answer[i]);
            }
            fprintf(stderr, "\n");
        }
    }
    return same && answer_len <= cap;
}

/*
 * READ BINARY of 125, 126, 127, 253, 254, 255 and 256 octets (an R-APDU value of 127 to 258: one, two and three octets
 * of length), the room from short of a full fit to past it: in each form the answer is the most that fits with its
 * real length, '62 F1' when cut (TS 102 226 v19 clause 5.2.1.1), never an octet past the room.
 */
static void test_r_apdu_room(void)
{
    static const uint16_t asked[] = { 125u, 126u, 127u, 253u, 254u, 255u, 256u };
    static uint8_t want[600];
    char hex[160];
    size_t a;

    fresh();
    adf_instance("00", "00");
    for (a = 0u; a < sizeof(asked) / sizeof(asked[0]); a++) {
        /*
         * Le '00' asks for all of the file, 300 octets, past 256 (TS 102 226 v19 clauses 5.1.1
         * and 7.1: "The limitation of 256 bytes does not apply", the TS 102 226 reader's DEFECT).
         */
        uint16_t d = (asked[a] == 256u) ? 300u : asked[a];
        uint8_t le = (uint8_t)(asked[a] & 0xFFu);
        uint16_t cap;

        for (cap = (uint16_t)(d - 6u); cap <= d + 16u; cap++) {
            uint16_t reserve = (cap < 130u) ? 5u : 9u;
            uint16_t body;
            uint16_t n = 0u;
            uint16_t x;

            /* Definite: the READ BINARY is the last C-APDU and has an Le; the SELECT before it gives no R-APDU. */
            (void)snprintf(hex, sizeof(hex), "AA10 2207 00A4000C026F20 2205 00B00000%02X", le);
            script(AUTO_TAR, hex, cap);
            body = r_apdu_into(&want[9], (uint16_t)(cap - reserve), d);
            if (body != 0u) {
                want[n++] = 0xABu;
                n = (uint16_t)(n + ber_put(&want[n], (uint16_t)(3u + body)));
                want[n++] = 0x80u;
                want[n++] = 0x01u;
                want[n++] = 0x02u;
                memmove(&want[n], &want[9], body);
                CHECK(answer_equals(want, (uint16_t)(n + body), cap, d, "definite"));
            }
            /* Indefinite: an R-APDU for the SELECT too, 'AF 80' before and '00 00' after. */
            (void)snprintf(hex, sizeof(hex), "AE80 2207 00A4000C026F20 2205 00B00000%02X 0000", le);
            script(AUTO_TAR, hex, cap);
            body = r_apdu_into(&want[6], (uint16_t)(cap - 4u - 4u), d);
            if (body != 0u) {
                memcpy(want, "\xAF\x80\x23\x02\x90\x00", 6u);
                want[6u + body] = 0x00u;
                want[7u + body] = 0x00u;
                CHECK(answer_equals(want, (uint16_t)(8u + body), cap, d, "indefinite"));
            }
            /* Compact (Table 5.1): the count, the status, and the data as far as the room goes. */
            (void)snprintf(hex, sizeof(hex), "00A4000C026F20 00B00000%02X", le);
            script(COMPACT_TAR, hex, cap);
            x = (uint16_t)((d <= cap - 3u) ? d : cap - 3u);
            want[0] = 0x02u;
            want[1] = (x < d) ? 0x62u : 0x90u;
            want[2] = (x < d) ? 0xF1u : 0x00u;
            for (n = 0u; n < x; n++) {
                want[3u + n] = (uint8_t)n;
            }
            CHECK(answer_equals(want, (uint16_t)(3u + x), cap, d, "compact"));
        }
    }
}

/* ---- CREATE FILE, DELETE FILE and RESIZE FILE in a command session ---- */

/* TS 103 481 v16.6 6.4.1.9 steps 1 to 5 as Table C.1 of its Annex C codes the commands (Lc '15' for the template of 21 octets), DFTEST. */
static void test_6419(void)
{
    fresh_with(TEST_IMAGE_RFM);
    mf_instance("00");
    COMPACT("00A4000C027F4A 00E0000015 6213 82024121 83026F09 8A0105 8B036F0601 800105", "02 9000");
    COMPACT("00A4000C027F4A 00A4000C026F09 00B0000000", "03 9000 FFFFFFFFFF");
    COMPACT("00A4000C027F4A 80D4000009 6207 83026F09 800103 00A4000C026F09 00B0000000", "04 9000 FFFFFF");
    COMPACT("00A4000C027F4A 00E4000002 6F09", "02 9000");
    COMPACT("00A4000C027F4A 00A4000C026F09", "02 6A82");
}

/* 6.4.2.9 steps 1 to 5 in the USIM's instance, DFTESTB '7F4B' under its ADF, EFCREATED's rule record 10 of the ADF's EF.ARR. */
static void test_6429(void)
{
    fresh_with(TEST_IMAGE_RFM);
    adf_instance("00", "00");
    COMPACT("00A4000C027F4B 00E0000015 6213 82024121 83026F09 8A0105 8B036F060A 800105", "02 9000");
    COMPACT("00A4000C027F4B 00A4000C026F09 00B0000000", "03 9000 FFFFFFFFFF");
    COMPACT("00A4000C027F4B 80D4000009 6207 83026F09 800103 00A4000C026F09 00B0000000", "04 9000 FFFFFF");
    COMPACT("00A4000C027F4B 00E4000002 6F09", "02 9000");
    COMPACT("00A4000C027F4B 00A4000C026F09", "02 6A82");
}

/*
 * The three go by the administrative access domains, every other command by the
 * access domain (TCA v2.3.1 clause 8.8); no ADF is made or deleted in a session.
 */
static void test_admin_domains(void)
{
    fresh_with(TEST_IMAGE_RFM);
    /* Full access, no administrative access: DFTEST's EFTARU read and written, nothing made, deleted or resized. */
    mf_instance("00");
    domain_set(&instance.uicc_admin, "FF");
    COMPACT("00A4000C027F4A 00A4000C026F03 00D6000001 AA 00B0000001", "04 9000 AA");
    COMPACT("00A4000C027F4A 00E0000015 6213 82024121 83026F09 8A0105 8B036F0601 800105", "02 6982");
    COMPACT("00A4000C027F4A 00E4000002 6F03", "02 6982");
    COMPACT("00A4000C027F4A 80D4000009 6207 83026F03 800103", "02 6982");
    /*
     * Administrative access and no other: DFTEST cannot be selected (an access domain 'FF' reaches no file there), but an
     * EF is made in the MF, the session's directory, under the MF's rule; selecting it then is refused like any file.
     */
    mf_instance("FF");
    COMPACT("00A4000C027F4A", "01 6982");
    COMPACT("00E0000015 6213 82024121 83026F09 8A0105 8B032F0601 800105", "01 9000");
    COMPACT("00A4000C026F09", "01 6982");
    /* The administrative domain is the command's only: the SELECT after a CREATE FILE in the same script goes by 'FF'. */
    COMPACT("00E0000015 6213 82024121 83026F0D 8A0105 8B032F0601 800105 00A4000C026F0D", "02 6982");
    CHECK(urdos_fs_child(card.fs, urdos_fs_mf(card.fs), 0x6F09u) != URDOS_NODE_NONE);
    /* Both full: in the USIM's instance the ADF's administrative domain is the one for its tree, the UICC's for the MF's. */
    adf_instance("00", "00");
    domain_set(&instance.adf_admin, "FF");
    /* 6F19: the MF has a 6F09 now, which TS 102 221 v18.4 clause 8.3 keeps from DFTEST's children. */
    COMPACT("00A4000C027F4B 00E0000015 6213 82024121 83026F19 8A0105 8B036F060A 800105", "02 6982");
    COMPACT("00A4080C027F4A 00E0000015 6213 82024121 83026F19 8A0105 8B036F0601 800105", "02 9000");
    /*
     * No ADF: one made under the MF, the instance's own ADF deleted by '7FFF'. The MF's rule is given CREATE
     * FILE (DF) and DELETE FILE (self) first ('5E' in record 1 of its EF.ARR, which the ADFs go by), and the
     * ISIM's instance is used, nothing linking into the ISIM: the session's rule is then what refuses.
     */
    {
        static const uint8_t isim[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x04, 0xFF, 0x49, 0xFF, 0x05, 0x89 };
        uint8_t record[32];

        CHECK(urdos_fs_read_record(card.fs, tree.arr, 1u, record) && record[5] == 0x80u);
        record[7] = 0x5Eu;
        CHECK(urdos_fs_write_record(card.fs, tree.arr, 1u, record));
        mf_instance("00");
        COMPACT("00E0000029 6227 82027821 83027F01 840CA0000000871002FF49FF0599 8A0105 8B032F0605 81020100 C603900181", "01 6982");
        CHECK_EQ_U(run_hex("00A40404 0C A0000000871002FF49FF0599") & 0xFF00u, 0x6A00u);
        adf_instance("00", "00");
        memcpy(instance.adf_aid, isim, sizeof(isim));
        COMPACT("00E4000002 7FFF", "01 6982");
        CHECK(urdos_fs_info(card.fs, tree.isim, &(urdos_file_info){ 0 }));
    }
}

/*
 * What the terminal had when the session came: a file the session deletes is no EF any more
 * after it, a non-shareable file the terminal holds is not deleted, a PIN of a deleted
 * directory is not verified any more, and a record pointer past a file the session shrank goes.
 */
static void test_session_holders(void)
{
    urdos_pin_info pin;
    urdos_node df;
    urdos_pin slot;

    fresh_with(TEST_IMAGE_RFM);
    mf_instance("00");
    /* EFTARU is shareable: the terminal has it current, the session deletes it. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C026F03"), 0x9000u);
    COMPACT("00A4000C027F4A 00E4000002 6F03", "02 9000");
    CHECK(card.sel.ef == URDOS_NODE_NONE && card.sel.df == urdos_fs_child(card.fs, urdos_fs_mf(card.fs), 0x7F4Au));
    CHECK_EQ_U(run_hex("00B0000001"), 0x6986u);
    /* A non-shareable EF the terminal holds: the session's DELETE FILE '69 00'. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("00E0000015 6213 82020121 83026F0E 8A0105 8B036F0601 800104"), 0x9000u);
    COMPACT("00A4000C027F4A 00E4000002 6F0E", "02 6900");
    CHECK_EQ_U(run_hex("00B0000001"), 0x9000u);
    /* A linear fixed EF of three records, the terminal's pointer on the third; the session leaves one. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("00E0000017 6215 820442210004 83026F0A 8A0105 8B036F0601 80010C"), 0x9000u);
    CHECK_EQ_U(run_hex("00B2030404"), 0x9000u);
    CHECK_EQ_U(run_hex("00B2000204"), 0x9000u);
    CHECK_EQ_U(card.sel.record, 1u);
    CHECK_EQ_U(run_hex("00B2000204"), 0x9000u);
    CHECK_EQ_U(run_hex("00B2000204"), 0x9000u);
    CHECK_EQ_U(card.sel.record, 3u);
    COMPACT("00A4000C027F4A 80D4000009 6207 83026F0A 800104", "02 9000");
    CHECK_EQ_U(card.sel.record, 0u);
    CHECK(card.sel.ef == urdos_fs_child(card.fs, card.sel.df, 0x6F0Au));
    /* A DF with a PIN of its own the terminal verified: deleted in a session, the PIN is not verified after it. */
    CHECK_EQ_U(run_hex("00A4000C027F4A"), 0x9000u);
    CHECK_EQ_U(run_hex("00E000001E 621C 82027821 83025F01 8A0105 8B032F0605 81020100 C606900180830181"), 0x9000u);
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
    CHECK_EQ_U(run_hex("0020008108 3131313131313131"), 0x9000u);
    CHECK(slot != URDOS_PIN_NONE && urdos_pin_is_verified(&card, slot));
    COMPACT("00A4000C027F4A 00E4000002 5F01", "02 9000");
    CHECK(!urdos_pin_is_verified(&card, slot) && !urdos_fs_pin_info(card.fs, slot, &pin));
    /* The terminal was in the deleted DF: it finds itself in DFTEST, no EF selected. */
    CHECK(card.sel.df == urdos_fs_child(card.fs, urdos_fs_mf(card.fs), 0x7F4Au) && card.sel.ef == URDOS_NODE_NONE);
}

/* Whether entry `i` of the queue is an RFM string's update of `path` (under the USIM) with File Update Information `info`. */
static bool remote_entry(unsigned i, const char *path, const char *info)
{
    uint8_t p[16];
    uint8_t f[16];
    size_t pn = hex_bytes(path, p, sizeof(p));
    size_t fn = hex_bytes(info, f, sizeof(f));
    const urdos_tk_update *u = &card.file_updates[i];

    return i < card.toolkit.updates && u->kind == URDOS_TK_UPDATE_REMOTE && u->path_len == pn && memcmp(u->path, p, pn) == 0 &&
           u->info_len == fn && memcmp(u->info, f, fn) == 0 && u->aid_len == sizeof(USIM_AID) && memcmp(u->aid, USIM_AID, sizeof(USIM_AID)) == 0;
}

/*
 * Row A169: a SET DATA transfer an RFM command string's command aborts (TS 102 221 v18.4 clause 11.3.0) is an update of
 * EVENT_REMOTE_FILE_UPDATE (TS 102 241 v18.1 clause 6.2, NOTE 2 (3)): the tag alone, in the queue after the string's command,
 * before that command's own update; a first block of the same tag aborts nothing reported.
 */
static void test_file_aborts(void)
{
    fresh_with(TEST_IMAGE_BERTLV);
    adf_instance("00", "00");
    card.toolkit.updates = 0u;
    card.toolkit.updates_command = 5u;
    /* A SELECT of another EF. */
    COMPACT("00A4000C026FF1 80DB008005 8882010077 00A4000C026FF2", "03 9000");
    CHECK_EQ_U(card.toolkit.updates, 1u);
    CHECK(remote_entry(0u, "3F00 7FFF 6FF1", "BB0188"));
    card.toolkit.updates = 0u;
    /* Another tag's first block, itself '63 F1'. */
    COMPACT("00A4000C026FF1 80DB008005 8882010077 80DB008005 8982010066", "03 63F1");
    CHECK_EQ_U(card.toolkit.updates, 1u);
    CHECK(remote_entry(0u, "3F00 7FFF 6FF1", "BB0188"));
    card.toolkit.updates = 0u;
    /* The same tag's first block: no abort. */
    COMPACT("00A4000C026FF1 80DB008005 8882010077 80DB008005 8882010066", "03 63F1");
    CHECK_EQ_U(card.toolkit.updates, 0u);
    /* UPDATE BINARY by SFI of another EF: the abort, then the update, both of the one command. */
    COMPACT("00A4000C026FF1 80DB008005 8882010077 00D6850001AA", "03 9000");
    CHECK_EQ_U(card.toolkit.updates, 2u);
    CHECK(remote_entry(0u, "3F00 7FFF 6FF1", "BB0188") && remote_entry(1u, "3F00 7FFF 6F0A", "BB0400000001"));
    CHECK(card.file_updates[0].command == 5u && card.file_updates[1].command == 5u);
    card.toolkit.updates = 0u;
    /* RETRIEVE DATA of another tag, its first block, in both ways (a short Le and P3 '00' of the expanded format). */
    COMPACT("00A4000C026FF1 80DB008003 890155", "02 9000");
    card.toolkit.updates = 0u;
    COMPACT("00A4000C026FF1 80DB008005 8882010077 80CB008001 89", "03 6103");
    CHECK_EQ_U(card.toolkit.updates, 1u);
    CHECK(remote_entry(0u, "3F00 7FFF 6FF1", "BB0188"));
    card.toolkit.updates = 0u;
    EXPANDED("AA1E 2207 00A4000C026FF1 220A 80DB008005 8882010077 2207 80CB008001 89 00", "AB0A 800103 2305 890155 9000");
    CHECK_EQ_U(card.toolkit.updates, 1u);
    CHECK(remote_entry(0u, "3F00 7FFF 6FF1", "BB0188"));
    card.toolkit.updates = 0u;
    /* A queue that is full takes no abort (NOTE 4). */
    card.toolkit.updates = URDOS_TK_UPDATES_MAX;
    COMPACT("00A4000C026FF1 80DB008005 8882010077 00A4000C026FF2", "03 9000");
    CHECK_EQ_U(card.toolkit.updates, URDOS_TK_UPDATES_MAX);
    card.toolkit.updates = 0u;
    printf("rfm: SET DATA transfers aborted in a string by SELECT, another tag's first block ('63 F1'), an SFI and RETRIEVE DATA "
           "(both ways) queued for EVENT_REMOTE_FILE_UPDATE, before the command's own update (A169)\n");
}

void test_rfm(void)
{
    test_file_aborts();
    test_rfm_tables();
    test_grants();
    test_compact();
    test_access();
    test_context();
    test_expanded();
    test_more_commands();
    test_receiver();
    test_secured();
    test_many_tlvs();
    test_pins();
    test_reach();
    test_part_commit();
    test_actions();
    test_concatenated();
    test_r_apdu_room();
    test_6221();
    test_6419();
    test_6429();
    test_admin_domains();
    test_session_holders();
}
