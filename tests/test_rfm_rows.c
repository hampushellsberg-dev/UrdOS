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
 * UrdOS tests: rows of remote management in core/src/rfm.c, on the reference image.
 *
 * - Script Chaining (TS 102 226 v19 clause 5.2.1.4, Tables 5.9a, 5.15, 5.16; clause 7.0): ETSI TS 103 481 v16.6 test cases
 *   6.2.2.15 to 6.2.2.18 (pages 66 to 68) step by step, mapped as tests/test_ts103481_622.c maps 6.2.2.1 to 6.2.2.14
 *   (the Exercising RFM application at TAR3 'B0 01 20', DFTEST '7F4A', EFTARU '6F03'), and the rest of the tables: each
 *   value for RFM and RAM, the chain of another receiver, a script without chaining between two of a chain, a reset.
 * - GET DATA in the ISO class in a RAM script (clause 8.2.1.7.0, A104), held to the same object in the GlobalPlatform class.
 * - TS 102 223 v18.3 clause 10 for the actions (URDOS_RFM_ACTION_DEVICE_TABLE), every destination and two sources.
 * - TS 31.111 v19.4 clause 6.4.7.1, 6.4.7.6 and 6.4.7.7: a script that writes EF IMSI, EF SUPI_NAI or EF Routing Indicator.
 * - SELECT by DF name of an instance's own ADF (C16).
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "data/ota_vectors.inc"
#include "urdos/domain.h"
#include "urdos/ota.h"
#include "urdos/rfm.h"

void test_rfm_rows(void);

static const uint8_t TAR3[3] = { 0xB0u, 0x01u, 0x20u };
static const uint8_t USIM_TAR[3] = { 0xB0u, 0x01u, 0x40u };
static const uint8_t ISD_TAR[3] = { 0xB2u, 0x01u, 0x00u };

static urdos_rfm_receiver receiver;
static uint8_t answer[URDOS_OTA_ANSWER_MAX];
static uint16_t answer_len;

static bool take(const uint8_t tar[3])
{
    memset(&receiver, 0, sizeof(receiver));
    return urdos_rfm_receiver_find(card.fs, tar, &receiver) || urdos_rfm_domain_receiver_find(card.fs, tar, &receiver);
}

/*
 * A script as the message of a Command Packet, inside the ENVELOPE's transaction (tests/test_ts103481_622.c's send): its
 * Command TLVs in hex, inside the Command Scripting template in definite coding ('AA' and the length made here) or in
 * indefinite coding ('AE 80' ... '00 00').
 */
static void send_bytes(const uint8_t *bytes, size_t n)
{
    answer_len = 0xFFFFu;
    test_work_begins();
    receiver.base.process(&receiver.base, &card, bytes, (uint16_t)n, answer, sizeof(answer), &answer_len);
    test_work_ends();
}

static void send_as(const char *tlvs, bool indefinite)
{
    static uint8_t bytes[400];
    size_t n = hex_bytes(tlvs, &bytes[3], sizeof(bytes) - 5u);
    size_t at;

    CHECK(n < sizeof(bytes) - 5u);
    if (indefinite) {
        bytes[1] = 0xAEu;
        bytes[2] = 0x80u;
        bytes[3u + n] = 0x00u;
        bytes[4u + n] = 0x00u;
        send_bytes(&bytes[1], n + 4u);
        return;
    }
    if (n < 0x80u) {
        at = 1u;
        bytes[1] = 0xAAu;
        bytes[2] = (uint8_t)n;
    } else {
        at = 0u;
        bytes[0] = 0xAAu;
        bytes[1] = 0x81u;
        bytes[2] = (uint8_t)n;
    }
    send_bytes(&bytes[at], n + 3u - at);
}

#define send(tlvs) send_as((tlvs), false)
#define send_indefinite(tlvs) send_as((tlvs), true)

static bool answer_is(const char *hex)
{
    uint8_t want[URDOS_OTA_ANSWER_MAX];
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

#define C_SELECT_MF "2207 00A4000C023F00 "
#define C_SELECT_DFTEST "2207 00A4000C027F4A "
#define C_SELECT_EFTARU "2207 00A4000C026F03 "
#define C_THREE_SELECTS C_SELECT_MF C_SELECT_DFTEST C_SELECT_EFTARU
#define ONES10 "01010101010101010101"
#define ONES17 ONES10 "01010101010101"
#define ONES100 ONES10 ONES10 ONES10 ONES10 ONES10 ONES10 ONES10 ONES10 ONES10 ONES10
#define ONES3 "010101"
#define ONES120 ONES100 ONES10 ONES10

/* The Exercising RFM application on a fresh image, nothing of a chain before it. */
static void initial(void)
{
    fresh_with(TEST_IMAGE_RFM);
    CHECK(!card.ota.chain_open);
    CHECK(take(TAR3));
}

/* 6.2.2.15 (page 66): a chain of three scripts in definite coding; the last reads what the three wrote. */
static void case_6_2_2_15(void)
{
    initial();
    /* Step 1: 'AB 07 80 01 05 23 02 90 00': five Command TLVs, the Script Chaining TLV counted with them. */
    send("830101 " C_THREE_SELECTS "2216 00D6000011" ONES17);
    CHECK(answer_is("AB07 800105 23029000"));
    CHECK(card.ota.chain_open);
    /* Step 2: the file context of step 1 restored: EFTARU is current, UPDATE BINARY at 17. */
    send("830102 2269 00D6001164" ONES100);
    CHECK(answer_is("AB07 800102 23029000"));
    /* Step 3: the last script; READ BINARY of 120 octets: 'AB 7F 80 01 03 23 LEN [Data 90 00]'. */
    send("830103 2208 00D6007503" ONES3 "2205 00B0000078");
    CHECK(answer_is("AB7F 800103 237A" ONES120 "9000"));
    CHECK(!card.ota.chain_open);
    /* After the last script the chain is gone: a subsequent one is a chaining error. */
    send("830102 2207 00A4000C023F00");
    CHECK(answer_is("AB06 800101 830101"));
}

/* 6.2.2.16 (pages 66, 67): a subsequent script with no first before it, 'AB 06 80 01 01 83 01 01'. */
static void case_6_2_2_16(void)
{
    initial();
    send("830102 " C_THREE_SELECTS "2208 00D6000003" ONES3);
    CHECK(answer_is("AB06 800101 830101"));
    /* Nothing of the script ran. */
    send(C_THREE_SELECTS "2205 00B0000003");
    CHECK(answer_is("AB0A 800104 2305 FFFFFF9000"));
}

/* 6.2.2.17 (page 67): the same chain in indefinite coding: an R-APDU for every C-APDU. */
static void case_6_2_2_17(void)
{
    initial();
    send_indefinite("830101 " C_THREE_SELECTS "2216 00D6000011" ONES17);
    CHECK(answer_is("AF80 23029000 23029000 23029000 23029000 0000"));
    send_indefinite("830102 2269 00D6001164" ONES100);
    CHECK(answer_is("AF80 23029000 0000"));
    send_indefinite("830103 2208 00D6007503" ONES3 "2205 00B0000078");
    CHECK(answer_is("AF80 23029000 237A" ONES120 "9000 0000"));
}

/* 6.2.2.18 (page 68): 'AF 80 83 01 01 00 00'. */
static void case_6_2_2_18(void)
{
    initial();
    send_indefinite("830102 " C_THREE_SELECTS "2208 00D6000003" ONES3);
    CHECK(answer_is("AF80 830101 0000"));
}

/* Table 5.9a's values and Table 5.16's results whole, and the chain's bounds. */
static void test_chaining_tables(void)
{
    /* The transcription of Table 5.9a (page 15): value, valid for RFM, valid for RAM, first, kept across reset. */
    static const struct {
        uint8_t value;
        bool rfm, ram, first, kept;
    } values[] = {
        { 0x01u, true, true, true, false },
        { 0x11u, true, false, true, true },
        { 0x02u, true, true, false, false },
        { 0x03u, true, true, false, false },
    };
    static const uint8_t results[] = { 0x01u, 0x02u, 0x03u };
    unsigned i = 0u;
    unsigned v;

#define ROW(v_, name, rfm_, ram_, first_, kept_)                                                                       \
    CHECK(i < 4u && values[i].value == (v_) && values[i].rfm == (rfm_) && values[i].ram == (ram_) && values[i].first == (first_) \
          && values[i].kept == (kept_));                                                                               \
    i++;
    URDOS_RFM_CHAINING_VALUE_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(i, 4u);
    i = 0u;
#define ROW(v_, name)                                \
    CHECK(i < sizeof(results) && results[i] == (v_)); \
    i++;
    URDOS_RFM_CHAINING_RESULT_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(i, sizeof(results));

    /* Every value as a first Command TLV, for RFM: the rows run, '11' is "unable to process", every other value too. */
    for (v = 0u; v < 256u; v++) {
        char hex[64];

        initial();
        (void)snprintf(hex, sizeof(hex), "8301%02X 2207 00A4000C023F00", v);
        send(hex);
        if (v == 0x01u) {
            CHECK(answer_is("AB07 800102 23029000"));
        } else if (v == 0x02u || v == 0x03u) {
            CHECK(answer_is("AB06 800101 830101"));
        } else if (v == 0x11u) {
            CHECK(answer_is("AB06 800101 830103"));
            CHECK(!card.ota.chain_open);
        } else if (!answer_is("AB06 800101 830103")) {
            CHECK(false);
            printf("  Script Chaining value %02X\n", v);
        }
    }
    /* A Script Chaining TLV of another length: Bad format, wrong length. */
    initial();
    send("83020101 2207 00A4000C023F00");
    CHECK(answer_is("AB06 800101 900102"));
    /* Not the first Command TLV: Bad format, unknown tag (UrdOS's reading of clause 5.2.1.4: "shall be the first"). */
    send("2207 00A4000C023F00 830101");
    CHECK(answer_is("AB06 800102 900101"));

    /* RAM: '01', '02', '03' are taken, '11' is "valid for RFM only": "not supported by this application". */
    initial();
    CHECK(take(ISD_TAR));
    card.ota.packet_spi1 = 0x16u;
    card.ota.packet_kid = 0x22u;
    send("830111 2205 80CA006600");
    CHECK(answer_is("AB06 800101 830102"));
    send("830101 2205 80CA006600");
    CHECK(answer_len > 5u && answer[0] == 0xABu && answer[2] == 0x80u && answer[4] == 0x02u);
    CHECK(card.ota.chain_open && card.ota.chain_ram);
    send("830103 2205 80CA006600");
    CHECK(answer_len > 5u && answer[4] == 0x02u);
    CHECK(!card.ota.chain_open);

    /* The chain of one receiver is no chain of another: the USIM's instance gets "no previous script". */
    initial();
    send("830101 2207 00A4000C023F00");
    CHECK(card.ota.chain_open);
    CHECK(take(USIM_TAR));
    send("830102 2207 00A4000C023F00");
    CHECK(answer_is("AB06 800101 830101"));
    /* ... and leaves the first receiver's chain open. */
    CHECK(take(TAR3));
    send("830103 2207 00A4000C023F00");
    CHECK(answer_is("AB07 800102 23029000"));

    /* A script without chaining to the same receiver ends the chain (clause 7.0: "Else the default context shall be used"). */
    initial();
    send("830101 " C_SELECT_MF);
    send(C_SELECT_MF);
    CHECK(!card.ota.chain_open);
    send("830102 " C_SELECT_MF);
    CHECK(answer_is("AB06 800101 830101"));

    /*
     * A card reset between two scripts of a '01' chain: "The first script of the chain indicating '01' was processed in an
     * earlier card session" is a chaining error.
     */
    initial();
    send("830101 " C_SELECT_MF);
    CHECK(card.ota.chain_open);
    CHECK(power_cycle());
    CHECK(take(TAR3));
    CHECK(!card.ota.chain_open);
    send("830103 " C_SELECT_MF);
    CHECK(answer_is("AB06 800101 830101"));

    /* The PIN verification status the chain left is restored (clause 7.0): a VERIFY in the first script holds in the next. */
    initial();
    CHECK(take(USIM_TAR));
    send("830101 220D 0020000108 31323334FFFFFFFF");
    CHECK(card.ota.chain_open);
    CHECK(answer_len >= 7u);
}

/* GET DATA of the ISO class in a RAM script (clause 8.2.1.7.0, A104): the object's value alone. */
static void test_get_data_iso(void)
{
    uint8_t gp[URDOS_OTA_ANSWER_MAX];
    uint16_t gp_len;

    initial();
    CHECK(take(ISD_TAR));
    card.ota.packet_spi1 = 0x16u;
    card.ota.packet_kid = 0x22u;
    /* The GlobalPlatform class first: '66' and its value. */
    send("2205 80CA006600");
    CHECK(answer_len > 9u && answer[0] == 0xABu);
    gp_len = answer_len;
    memcpy(gp, answer, answer_len < sizeof(gp) ? answer_len : sizeof(gp));

    /* The ISO class: taken, the same object without its tag and length (CIC v2.1 clause 5.5.2.4). */
    send("2205 00CA006600");

    CHECK(answer_len > 7u && answer[0] == 0xABu && answer[5] == 0x23u);
    /* 'AB' L '80 01 01' '23' L2 <value> '90 00', against 'AB' L '80 01 01' '23' L1 '66' L <value> '90 00'. */
    if (gp_len > 9u && answer_len > 7u) {
        uint16_t gp_value = (uint16_t)(gp[6] - 2u - 2u);
        uint16_t iso_value = (uint16_t)(answer[6] - 2u);

        CHECK(gp[7] == 0x66u);
        CHECK_EQ_U(iso_value, gp_value);
        CHECK(memcmp(&answer[7], &gp[9], iso_value) == 0);
        CHECK(answer[7u + iso_value] == 0x90u && answer[8u + iso_value] == 0x00u);
    }
    /* Another command in the ISO class is still refused: '6E 00'. */
    send("2205 00F2800000");
    CHECK(answer_is("AB07 800101 23026E00"));
}

/* TS 102 223 v18.3 clause 10 for the actions: the table, then every destination and two sources. */
static void test_devices(void)
{
    static const struct {
        uint8_t type;
        uint8_t destination;
    } clause10[] = { { 0x21u, 0x02u }, { 0x20u, 0x03u }, { 0x01u, 0x82u } };
    unsigned i = 0u;
    unsigned d;
    unsigned t;

#define ROW(type_, destination_)                                                                            \
    CHECK(i < 3u && clause10[i].type == (type_) && clause10[i].destination == (destination_));            \
    i++;
    URDOS_RFM_ACTION_DEVICE_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(i, 3u);
    initial();
    CHECK_EQ_U(run_hex("8010000004 FFFFFFFF"), 0x9000u);
    for (t = 0u; t < 3u; t++) {
        for (d = 0u; d < 256u; d++) {
            unsigned source;

            for (source = 0x81u; source <= 0x82u; source++) {
                char hex[96];
                bool want = d == clause10[t].destination && source == 0x81u;
                bool refresh = clause10[t].type == 0x01u;

                card.ota.owed_count = 0u;
                card.ota.owed_head = 0u;
                /* The action: Command details, Device identities, for REFRESH a File List; then SELECT MF. */
                (void)snprintf(hex, sizeof(hex), "81%02X 810301%02X%s 8202%02X%02X %s 2207 00A4000C023F00", refresh ? 0x10u : 0x0Cu,
                               clause10[t].type, refresh ? "01" : "80", source, d, refresh ? "9205013F002FE2" : "8D0104");
                send(hex);
                if ((card.ota.owed_count == 1u) != want) {
                    CHECK(false);
                    printf("  type %02X from %02X to %02X: %s\n", clause10[t].type, source, d, want ? "not owed" : "owed");
                }
            }
        }
    }
    card.ota.owed_count = 0u;
    card.ota.owed_head = 0u;
}

/* TS 31.111 v19.4 clauses 6.4.7.1 and 6.4.7.7: the table, then a script that writes the file and asks for each mode. */
static void test_identity_refresh(void)
{
    static const struct {
        uint8_t mode;
        bool issued;
    } rows[] = { { 0x03u, false }, { 0x01u, false }, { 0x02u, false }, { 0x00u, false }, { 0x04u, true }, { 0x05u, true }, { 0x06u, true } };
    unsigned i = 0u;
    unsigned mode;
    unsigned file;

#define ROW(code_, name, issued_)                                                       \
    CHECK(i < 7u && rows[i].mode == (code_) && rows[i].issued == (issued_));            \
    i++;
    URDOS_RFM_IDENTITY_REFRESH_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(i, 7u);
    for (file = 0u; file < 3u; file++) {
        for (mode = 0u; mode <= 0x0Au; mode++) {
            char hex[200];
            bool forbidden = file < 2u && mode <= 0x03u;

            fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_SUCI);
            CHECK_EQ_U(run_hex("8010000004 FFFFFFFF"), 0x9000u);
            CHECK(take(USIM_TAR));
            card.ota.owed_count = 0u;
            card.ota.owed_head = 0u;
            if (file == 0u) {
                /* EF IMSI, the USIM's '6F07'. */
                (void)snprintf(hex, sizeof(hex), "8109 810301 01%02X 82028182 2207 00A4000C026F07 220E 00D6000009 080910100000000010",
                               mode);
            } else if (file == 1u) {
                /* EF SUPI_NAI, '4F09' in DF 5GS. */
                (void)snprintf(hex, sizeof(hex), "8109 810301 01%02X 82028182 2207 00A4000C025FC0 2207 00A4000C024F09 2208 00D6000003 820141",
                               mode);
            } else {
                /* An EF of the USIM that is neither: EF.UST's neighbour, the image's EF of the ADF '6F05' (LI). */
                (void)snprintf(hex, sizeof(hex), "8109 810301 01%02X 82028182 2207 00A4000C026F05 220B 00D6000006 FFFFFFFFFFFF",
                               mode);
            }
            send(hex);
            if (answer_len < 7u || answer[5] != 0x23u) {
                CHECK(false);
                printf("  file %u mode %02X: the script did not run\n", file, mode);
                continue;
            }
            /* The script's REFRESH is owed in the modes the build issues; after a change of the identity not in the four. */
            if (forbidden && card.ota.owed_count != 0u) {
                CHECK(false);
                printf("  file %u: REFRESH mode %02X owed after a change of the identity\n", file, mode);
            }
            if (!forbidden && urdos_rfm_action_allowed(0x01u, (uint8_t)mode, true) && card.ota.owed_count != 1u) {
                CHECK(false);
                printf("  file %u: REFRESH mode %02X not owed\n", file, mode);
            }
        }
    }
}

/* TS 31.111 v19.4 clause 6.4.7.6: an update of EF Routing Indicator owes a File Change Notification naming it. */
static void test_routing_refresh(void)
{
    static const char *const fcn = "92 09 01 3F00 7FFF 5FC0 4F0A";
    uint8_t want[16];
    size_t n = hex_bytes(fcn, want, sizeof(want));

    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_SUCI);
    CHECK_EQ_U(run_hex("8010000004 FFFFFFFF"), 0x9000u);
    CHECK(take(USIM_TAR));
    card.ota.owed_count = 0u;
    card.ota.owed_head = 0u;
    send("2207 00A4000C025FC0 2207 00A4000C024F0A 2209 00D6000004 00F1FFFF");
    CHECK(answer_is("AB07 800103 23029000"));
    CHECK(card.ota.owed_count == 1u && card.owed[0].type == 0x01u && card.owed[0].qualifier == 0x01u
          && card.owed[0].destination == 0x82u && card.owed[0].len >= n && memcmp(card.owed[0].objects, want, n) == 0);
    /* The AID of the USIM after the list. */
    CHECK(card.owed[0].len > n + 2u && card.owed[0].objects[n] == 0x2Fu);
    /* An update that fails gives none. */
    card.ota.owed_count = 0u;
    send("2207 00A4000C025FC0 2207 00A4000C024F0A 2209 00D6000204 00F1FFFF");
    CHECK(card.ota.owed_count == 0u);
    /* An EF '4F0A' in another DF ('5FD0', made by the script) is not the Routing Indicator: none. */
    send("2207 00A4000C025FD0 221B 00E0000016 6214 82024121 83024F0A 8A0105 8B036F0601 80020004 2209 00D6000004 00F1FFFF");
    CHECK(answer_is("AB07 800103 23029000"));
    CHECK(card.ota.owed_count == 0u);
    /* The script's own File Change Notification of the file: one REFRESH, not two. */
    send("8114 8103010101 82028182 9209013F007FFF5FC04F0A 2207 00A4000C025FC0 2207 00A4000C024F0A 2209 00D6000004 00F1FFFF");
    CHECK(card.ota.owed_count == 1u);
    /* A UICC Reset of the script covers it too. */
    card.ota.owed_count = 0u;
    send("8109 8103010104 82028182 2207 00A4000C025FC0 2207 00A4000C024F0A 2209 00D6000004 00F1FFFF");
    CHECK(card.ota.owed_count == 1u && card.owed[0].qualifier == 0x04u);
    /* A terminal whose profile has no REFRESH gets none, and the update stands. */
    card.ota.owed_count = 0u;
    card.ota.owed_head = 0u;
    CHECK_EQ_U(run_hex("8010000004 FFFF7FFF"), 0x9000u);
    send("2207 00A4000C025FC0 2207 00A4000C024F0A 2209 00D6000004 00F2FFFF");
    CHECK(answer_is("AB07 800103 23029000"));
    CHECK(card.ota.owed_head >= card.ota.owed_count || !urdos_rfm_action_offered(&card, 0x01u, 0x01u));
    card.ota.owed_count = 0u;
    card.ota.owed_head = 0u;
}

/*
 * TS 31.103 v19 Annex A NOTES 1 and 2 (and TS 31.102 v19.5 Annex A NOTE 3): a script that changes the ISIM's EF DOMAIN owes a
 * REFRESH of File Change Notification naming it under the ISIM's ADF, with its AID; one of EF IMPU and EF DOMAIN, one REFRESH
 * naming both; the script's own covering REFRESH, none more.
 */
static void test_isim_refresh(void)
{
    urdos_rfm isim;
    uint8_t name[URDOS_DF_NAME_MAX];
    size_t n;
    static uint8_t bytes[300];
    char body[400];
    char record[260];
    size_t len;
    unsigned i;
    unsigned k;
    urdos_file_info impu;

    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex("8010000004 FFFFFFFF"), 0x9000u);
    memset(&isim, 0, sizeof(isim));
    isim.aid_len = 9u;
    isim.msl = 0x02u;
    isim.uicc_access.len = 1u;
    isim.uicc_admin.len = 1u;
    isim.adf_access.len = 1u;
    isim.adf_admin.len = 1u;
    n = urdos_fs_df_name(card.fs, tree.isim, name);
    CHECK(n != 0u && n <= sizeof(isim.adf_aid));
    memcpy(isim.adf_aid, name, n);
    isim.adf_aid_len = (uint8_t)n;
    CHECK(urdos_fs_info(card.fs, tree.impu, &impu) && impu.record_length != 0u && impu.record_length < 100u);
    for (k = 0u; k < impu.record_length; k++) {
        (void)snprintf(&record[2u * k], 3u, "FF");
    }
    for (i = 0u; i < 3u; i++) {
        if (i == 0u) {
            (void)snprintf(body, sizeof(body), "2207 00A4000C026F03 2207 00D6000002 4142");
        } else if (i == 1u) {
            (void)snprintf(body, sizeof(body), "2207 00A4000C026F03 2207 00D6000002 4142 2207 00A4000C026F04 22%02X 00DC0104%02X %s",
                           5u + impu.record_length, impu.record_length, record);
        } else {
            (void)snprintf(body, sizeof(body), "810E 8103010100 82028182 9203013F00 2207 00A4000C026F03 2207 00D6000002 4142");
        }
        card.ota.owed_count = 0u;
        card.ota.owed_head = 0u;
        len = hex_bytes(body, &bytes[2], sizeof(bytes) - 2u);
        bytes[0] = 0xAAu;
        bytes[1] = (uint8_t)len;
        answer_len = 0xFFFFu;
        test_work_begins();
        urdos_rfm_run(&card, &isim, USIM_TAR, bytes, (uint16_t)(len + 2u), answer, sizeof(answer), &answer_len);
        test_work_ends();
        CHECK(answer_len > 5u && answer[0] == 0xABu && answer[answer_len - 2u] == 0x90u);
        if (i == 0u) {
            CHECK(card.ota.owed_count == 1u && card.owed[0].type == 0x01u && card.owed[0].qualifier == 0x01u
                  && memcmp(card.owed[0].objects, "\x92\x07\x01\x3F\x00\x7F\xFF\x6F\x03\x2F", 10u) == 0
                  && card.owed[0].objects[10] == n && memcmp(&card.owed[0].objects[11], name, n) == 0);
        } else if (i == 1u) {
            CHECK(card.ota.owed_count == 1u
                  && memcmp(card.owed[0].objects, "\x92\x0D\x02\x3F\x00\x7F\xFF\x6F\x03\x3F\x00\x7F\xFF\x6F\x04", 15u) == 0);
        } else {
            /* The script's own REFRESH in mode '00' (full notification) covers the file: that one alone. */
            CHECK(card.ota.owed_count == 1u && card.owed[0].qualifier == 0x00u);
        }
    }
    card.ota.owed_count = 0u;
    card.ota.owed_head = 0u;
}

/*
 * SELECT by DF name stays refused in a script (clause 7.1: "The SELECT command shall not
 * include the selection by DF name"; C16's item withdrawn): the instance's own ADF too.
 */
static void test_select_by_name(void)
{
    initial();
    CHECK(take(USIM_TAR));
    send("2211 00A4040C0CA0000000871002FF49FF0589");
    CHECK(answer_is("AB07 800101 23026A86"));
    CHECK(take(TAR3));
    send("2211 00A4040C0CA0000000871002FF49FF0589");
    CHECK(answer_is("AB07 800101 23026A86"));
}

/* A script whose answer cap is given (the room a Response Packet leaves). */
static void send_room(const char *tlvs, uint16_t cap)
{
    static uint8_t bytes[300];
    size_t n = hex_bytes(tlvs, &bytes[2], sizeof(bytes) - 2u);

    bytes[0] = 0xAAu;
    bytes[1] = (uint8_t)n;
    answer_len = 0xFFFFu;
    test_work_begins();
    receiver.base.process(&receiver.base, &card, bytes, (uint16_t)(n + 2u), answer, cap, &answer_len);
    test_work_ends();
}

/*
 * Clause 5.2.1.1 (the TS 102 226 reader's DEFECT): an R-APDU that leaves no room for another ends the processing; the
 * next C-APDU (an UPDATE BINARY of EF PL) does not run. 'AB' L '80 01 02' (5 octets kept) and '23 04 xx xx 90 00'.
 */
static void test_full_answer(void)
{
    unsigned left;

    for (left = 0u; left <= 5u; left++) {
        initial();
        send_room("2207 00A4000C022F05 2205 00B0000002 2207 00D6000002 4242", (uint16_t)(5u + 6u + left));
        CHECK(answer_len == 11u + ((left >= 4u) ? 4u : 0u) && answer[0] == 0xABu);
        /* The count: two TLVs when the answer was full, three when the update ran. */
        CHECK_EQ_U(answer[4], (left >= 4u) ? 3u : 2u);
        CHECK_EQ_U(run_hex("00A4000C022F05"), 0x9000u);
        CHECK_EQ_U(run_hex("00B0000002"), 0x9000u);
        CHECK((out[0] == 0x42u && out[1] == 0x42u) == (left >= 4u));
    }
}

/*
 * Clauses 5.1.1 and 7.1 (the TS 102 226 reader's DEFECT): READ BINARY with P3 '00' gives the file to
 * its end, past 256 octets, as far as the answer's room; what the room cannot hold is cut with '62 F1'.
 * EF of the USIM with TEST_IMAGE_SUCI: EF.SUCI_Calc_Info_USIM '4F01' of 320 octets in DF.SAIP '5FD0'.
 */
static void test_long_read(void)
{
    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_SUCI);
    CHECK(take(USIM_TAR));
    /* Expanded: all 320 octets in one R-APDU, its length in three octets: 'AB 82 01 49' '80 01 03' '23 82 01 42' ... '90 00'. */
    send("2207 00A4000C025FD0 2207 00A4000C024F01 2205 00B0000000");
    CHECK(answer_len == 4u + 3u + 4u + 322u && answer[0] == 0xABu && answer[1] == 0x82u && answer[7] == 0x23u && answer[8] == 0x82u
          && answer[9] == 0x01u && answer[10] == 0x42u);
    CHECK(answer[answer_len - 2u] == 0x90u && answer[answer_len - 1u] == 0x00u);
    /* From an offset of 10: 310. */
    send("2207 00A4000C025FD0 2207 00A4000C024F01 2205 00B0000A00");
    CHECK(answer_len == 4u + 3u + 4u + 312u && answer[9] == 0x01u && answer[10] == 0x38u);
    /* A room of 200: cut, '62 F1', the processing ended. */
    send_room("2207 00A4000C025FD0 2207 00A4000C024F01 2205 00B0000000", 200u);
    CHECK(answer_len <= 200u && answer_len > 190u && answer[answer_len - 2u] == 0x62u && answer[answer_len - 1u] == 0xF1u);
    /* Compact: the count, '62 F1' past the room, else all of it with '90 00' (TS 102 226 clause 5.1.1). */
    {
        static const uint8_t compact[] = { 0x00, 0xA4, 0x00, 0x0C, 0x02, 0x5F, 0xD0, 0x00, 0xA4, 0x00, 0x0C, 0x02, 0x4F, 0x01,
                                           0x00, 0xB0, 0x00, 0x00, 0x00 };

        answer_len = 0xFFFFu;
        test_work_begins();
        receiver.base.process(&receiver.base, &card, compact, sizeof(compact), answer, 400u, &answer_len);
        test_work_ends();
        CHECK(answer_len == 3u + 320u && answer[0] == 3u && answer[1] == 0x90u && answer[2] == 0x00u);
        answer_len = 0xFFFFu;
        test_work_begins();
        receiver.base.process(&receiver.base, &card, compact, sizeof(compact), answer, 100u, &answer_len);
        test_work_ends();
        CHECK(answer_len == 100u && answer[1] == 0x62u && answer[2] == 0xF1u);
    }
}

/* An ENVELOPE (USSD DATA DOWNLOAD) of tests/ota_reference.py handed to urdos_ota_ussd (the card's envelope routing calls it). */
static unsigned ussd(const char *apdu_hex, uint8_t *response, uint16_t *response_len)
{
    static uint8_t apdu[300];
    static uint8_t buf[URDOS_RESPONSE_MAX];
    size_t n = hex_bytes(apdu_hex, apdu, sizeof(apdu));
    urdos_response resp;
    urdos_sw sw;
    size_t head = (apdu[6] == 0x81u) ? 8u : 7u;

    CHECK(n > 8u && apdu[5] == 0xD9u);
    resp.buf = buf;
    resp.len = 0u;
    test_work_begins();
    sw = urdos_ota_ussd(&card, &apdu[head], (uint16_t)(n - head), &resp);
    test_work_ends();
    memcpy(response, buf, resp.len);
    *response_len = resp.len;
    return sw;
}

/* TS 31.115 v19 clause 6 and TS 31.111 v19.4 clause 7.6.2: a Command Packet over USSD and its Response Packet. */
static void test_ussd(void)
{
    uint8_t got[URDOS_RESPONSE_MAX];
    uint16_t got_len = 0u;
    uint8_t want[URDOS_RESPONSE_MAX];
    size_t want_len = hex_bytes(OTA_USSD_RESPONSE, want, sizeof(want));

    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(TEST_MAXIMAL_PROFILE), 0x9000u);
    /* The PFI with a CCF of total 0 (TS 31.115 v19 Annex A: ignored whole), another DCS, the checksum of SMS: nothing. */
    CHECK_EQ_U(ussd(OTA_USSD_ENVELOPE_PFI_CCF, got, &got_len), 0x9000u);
    CHECK_EQ_U(got_len, 0u);
    CHECK_EQ_U(ussd(OTA_USSD_ENVELOPE_OTHER_DCS, got, &got_len), 0x9000u);
    CHECK_EQ_U(got_len, 0u);
    CHECK_EQ_U(ussd(OTA_USSD_ENVELOPE_SMS_CHECKSUM, got, &got_len), 0x9000u);
    CHECK_EQ_U(got_len, 0u);
    CHECK_EQ_U(run_hex("00A4000C022F05"), 0x9000u);
    CHECK_EQ_U(run_hex("00B0000002"), 0x9000u);
    CHECK(out_len == 4u && !(out[0] == 0x7Au && out[1] == 0x7Au));
    /* The packet of the reference: EF PL updated, the UICC response the PFI and the reference's Response Packet. */
    CHECK_EQ_U(ussd(OTA_USSD_ENVELOPE, got, &got_len), 0x9000u);
    CHECK(got_len == want_len && memcmp(got, want, want_len) == 0);
    /* A packet over USSD has no TP-OA: no origin for the SCWS (core/src/ota.c packet_sms). */
    CHECK(!card.ota.packet_sms);
    CHECK(got_len <= URDOS_OTA_USSD_RESPONSE_MAX);
    CHECK_EQ_U(run_hex("00A4000C022F05"), 0x9000u);
    CHECK_EQ_U(run_hex("00B0000002"), 0x9000u);
    CHECK(out_len == 4u && out[0] == 0x7Au && out[1] == 0x7Au);
    /* The same again: the counter is not higher, "Counter low" ('02') in a Response Packet, and nothing processed. */
    CHECK_EQ_U(ussd(OTA_USSD_ENVELOPE, got, &got_len), 0x9000u);
    CHECK(got_len != 0u && got_len < want_len && got[0] == 0x01u && got[1] == 0x04u);
    /* Nothing, a cut object, no USSD string. */
    {
        urdos_response resp;
        uint8_t buf[URDOS_RESPONSE_MAX];

        resp.buf = buf;
        resp.len = 0u;
        CHECK_EQ_U(urdos_ota_ussd(&card, (const uint8_t *)"", 0u, &resp), 0x9000u);
        CHECK_EQ_U(resp.len, 0u);
        CHECK_EQ_U(urdos_ota_ussd(&card, (const uint8_t *)"\x8A", 1u, &resp), 0x9000u);
        CHECK_EQ_U(urdos_ota_ussd(&card, (const uint8_t *)"\x8A\x10\x96\x01\x03", 5u, &resp), 0x9000u);
        CHECK_EQ_U(urdos_ota_ussd(&card, (const uint8_t *)"\x82\x02\x83\x81", 4u, &resp), 0x9000u);
        CHECK_EQ_U(urdos_ota_ussd(&card, (const uint8_t *)"\x8A\x04\x96\x01\x03\x00", 6u, &resp), 0x9000u);
        CHECK_EQ_U(resp.len, 0u);
    }
    /*
     * The same ENVELOPE (USSD DATA DOWNLOAD) as the terminal sends it reaches urdos_ota_ussd
     * through the card's envelope table: '61 XX' with the reference's response, EF PL updated.
     */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(TEST_MAXIMAL_PROFILE), 0x9000u);
    CHECK_EQ_U(run_hex(OTA_USSD_ENVELOPE), 0x6100u | (unsigned)want_len);
    {
        char get[16];

        snprintf(get, sizeof(get), "00C00000%02X", (unsigned)want_len);
        CHECK_EQ_U(run_hex(get), 0x9000u);
        CHECK(out_len == want_len + 2u && memcmp(out, want, want_len) == 0);
    }
    CHECK_EQ_U(run_hex("00A4000C022F05"), 0x9000u);
    CHECK_EQ_U(run_hex("00B0000002"), 0x9000u);
    CHECK(out_len == 4u && out[0] == 0x7Au && out[1] == 0x7Au);
}

/* An ENVELOPE (CELL BROADCAST DOWNLOAD) of tests/ota_reference.py handed to urdos_ota_cell_broadcast. */
static unsigned cell_broadcast(const char *apdu_hex, uint16_t *response_len)
{
    static uint8_t apdu[300];
    static uint8_t buf[URDOS_RESPONSE_MAX];
    size_t n = hex_bytes(apdu_hex, apdu, sizeof(apdu));
    urdos_response resp;
    urdos_sw sw;
    size_t head = (apdu[6] == 0x81u) ? 8u : 7u;

    CHECK(n > 8u && apdu[5] == 0xD2u);
    resp.buf = buf;
    resp.len = 0u;
    test_work_begins();
    sw = urdos_ota_cell_broadcast(&card, &apdu[head], (uint16_t)(n - head), &resp);
    test_work_ends();
    *response_len = resp.len;
    return sw;
}

static bool pl_reads(uint8_t a, uint8_t b)
{
    return run_hex("00A4000C022F05") == 0x9000u && run_hex("00B0000002") == 0x9000u && out_len == 4u && out[0] == a && out[1] == b;
}

/* TS 31.115 v19 clause 5 and TS 31.111 v19.4 clause 7.1.2.2: a Command Packet over SMS-CB, one page and two; no response. */
static void test_cell_broadcast(void)
{
    uint16_t len = 0xFFFFu;

    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(TEST_MAXIMAL_PROFILE), 0x9000u);
    /* A Message Identifier outside '1080' to '109F': no packet. */
    CHECK_EQ_U(cell_broadcast(OTA_CB_ENVELOPE_OTHER_MID, &len), 0x9000u);
    CHECK(len == 0u && !pl_reads(0x7Bu, 0x7Bu));
    CHECK_EQ_U(cell_broadcast(OTA_CB_ENVELOPE, &len), 0x9000u);
    CHECK(len == 0u && pl_reads(0x7Bu, 0x7Bu));
    /* Two pages, the second first: kept, then the whole packet with the first. */
    CHECK_EQ_U(cell_broadcast(OTA_CB_ENVELOPE_PAGE_2, &len), 0x9000u);
    CHECK(len == 0u && pl_reads(0x7Bu, 0x7Bu));
    CHECK_EQ_U(cell_broadcast(OTA_CB_ENVELOPE_PAGE_1, &len), 0x9000u);
    CHECK(len == 0u && pl_reads(0x7Cu, 0x7Cu));
    /* The same pages again: the counter is not higher, nothing processed, nothing answered. */
    CHECK_EQ_U(cell_broadcast(OTA_CB_ENVELOPE, &len), 0x9000u);
    CHECK(len == 0u && pl_reads(0x7Cu, 0x7Cu));
    /* Nothing, a page of another length. */
    {
        urdos_response resp;
        uint8_t buf[URDOS_RESPONSE_MAX];

        resp.buf = buf;
        resp.len = 0u;
        CHECK_EQ_U(urdos_ota_cell_broadcast(&card, (const uint8_t *)"", 0u, &resp), 0x9000u);
        CHECK_EQ_U(urdos_ota_cell_broadcast(&card, (const uint8_t *)"\x8C\x02\x10\x80", 4u, &resp), 0x9000u);
        CHECK_EQ_U(resp.len, 0u);
    }
    /* The ENVELOPE (CELL BROADCAST DOWNLOAD) through the card's envelope table. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(TEST_MAXIMAL_PROFILE), 0x9000u);
    CHECK(!pl_reads(0x7Bu, 0x7Bu));
    CHECK_EQ_U(run_hex(OTA_CB_ENVELOPE), 0x9000u);
    CHECK(pl_reads(0x7Bu, 0x7Bu));
}

/*
 * TS 102 225 v19 clause 7 (TCP/IP): Command Packets of the generic form (CPI '01', CPL of one, two and three
 * BER-TV octets) to 'B0 01 20', each answered with tests/ota_reference.py's Response Packet (RPI '02'); a
 * packet whose CC fails gets nothing (rule 4's second option); cuts and an over-claiming CPL take nothing.
 */
static void test_tcp(void)
{
    uint8_t packet[400];
    uint8_t want[400];
    size_t n;
    size_t w;
    uint16_t used;
    uint16_t out_len_ = 0xFFFFu;
    unsigned rows = 0u;

    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(run_hex(TEST_MAXIMAL_PROFILE), 0x9000u);
#define ROW(name, command_hex, response_hex)                                                        \
    n = hex_bytes(command_hex, packet, sizeof(packet));                                             \
    w = hex_bytes(response_hex, want, sizeof(want));                                                    \
    test_work_begins();                                                                             \
    used = urdos_ota_tcp(&card, packet, (uint16_t)n, &out_len_);                                     \
    test_work_ends();                                                                               \
    rows++;                                                                                         \
    CHECK(used == n && out_len_ == w && memcmp(card.ota_octets.response, want, w) == 0);
    OTA_TCP_ROWS(ROW)
#undef ROW
    CHECK_EQ_U(rows, 3u);
    n = hex_bytes(OTA_TCP_BAD_CC, packet, sizeof(packet));
    test_work_begins();
    used = urdos_ota_tcp(&card, packet, (uint16_t)n, &out_len_);
    test_work_ends();
    CHECK(used == n && out_len_ == 0u);
    /* Every cut of a packet: nothing taken (the stream waits for the rest). */
    for (w = 0u; w < n; w++) {
        CHECK_EQ_U(urdos_ota_tcp(&card, packet, (uint16_t)w, &out_len_), 0u);
    }
    /* Another CPI, a CPL of a length that does not read. */
    packet[0] = 0x03u;
    CHECK_EQ_U(urdos_ota_tcp(&card, packet, (uint16_t)n, &out_len_), 0u);
    CHECK_EQ_U(urdos_ota_tcp(&card, (const uint8_t *)"\x01\x81\x10", 3u, &out_len_), 0u);
    CHECK_EQ_U(urdos_ota_tcp(&card, (const uint8_t *)"\x01\x83\x00\x00\x10", 5u, &out_len_), 0u);
    /* Responses of 147 and 323 octets of data: RPL in two and three octets ('81', '82'). */
    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_SUCI);
    CHECK_EQ_U(run_hex(TEST_MAXIMAL_PROFILE), 0x9000u);
    rows = 0u;
#define ROW(name, command_hex, response_hex)                                                        \
    n = hex_bytes(command_hex, packet, sizeof(packet));                                             \
    w = hex_bytes(response_hex, want, sizeof(want));                                                \
    test_work_begins();                                                                             \
    used = urdos_ota_tcp(&card, packet, (uint16_t)n, &out_len_);                                     \
    test_work_ends();                                                                               \
    rows++;                                                                                         \
    CHECK(used == n && out_len_ == w && memcmp(card.ota_octets.response, want, w) == 0);
    OTA_TCP_LONG_ROWS(ROW)
#undef ROW
    CHECK_EQ_U(rows, 2u);
}

/*
 * A domain takes the object of its OTA counters with it; the image's two RFM instances, which the hierarchy
 * test does not address (it finds the domains' own receivers), are removed for the room the two domains need.
 */
static void room_for_domains(void)
{
    test_work_begins();
    CHECK_EQ_U(urdos_rfm_remove(card.fs, 0u), URDOS_FS_OK);
    CHECK_EQ_U(urdos_rfm_remove(card.fs, 1u), URDOS_FS_OK);
    test_work_ends();
}

/* A supplementary domain of the profile for the hierarchy test: its index, the domain it is associated with, its TAR. */
static void make_domain(uint8_t index, uint8_t associated, uint8_t tar_last)
{
    urdos_sd sd;

    memset(&sd, 0, sizeof(sd));
    sd.aid_len = 16u;
    (void)hex_bytes("A000000151535041B2000000000000", sd.aid, sizeof(sd.aid));
    sd.aid[15] = index;
    sd.life_cycle = URDOS_SD_PERSONALIZED;
    sd.associated = associated;
    sd.tar_count = 1u;
    sd.tars[0][0] = 0xB2u;
    sd.tars[0][1] = tar_last;
    sd.tars[0][2] = 0x00u;
    CHECK_EQ_U(urdos_sd_create(card.fs, index, &sd), URDOS_FS_OK);
}

/*
 * GP UICC Configuration v2.0 and TS 102 226 v19 clause 6.1's NOTE: a domain without SCP80 keys
 * has its packets opened by its closest ascendant with keys: a keyless chain of two to the MNO-SD (the ISD), a two-level
 * hierarchy under a supplementary domain with keys of its own, and a keyless domain with no keyed ascendant (no receiver:
 * over SMS-PP nothing is sent back).
 */
static void test_key_hierarchy(void)
{
    urdos_rfm_receiver r;
    urdos_ota_keys keys;
    urdos_sd_keyset set;
    urdos_sd_key key;
    unsigned k;

    /* A keyless chain to the ISD: 2 -> 1 -> 0, the MNO-SD's keys (the image's room holds three more objects, and the two RFM instances this test does not address make room for the domains' counters: room_for_domains). */
    fresh_with(TEST_IMAGE_RFM);
    room_for_domains();
    test_work_begins();
    make_domain(1u, 0u, 0x11u);
    make_domain(2u, 1u, 0x12u);
    test_work_ends();
    CHECK(urdos_rfm_domain_receiver_find(card.fs, (const uint8_t *)"\xB2\x12\x00", &r) && r.key_domain == 0u && r.instance.sd == 2u);
    CHECK(urdos_sd_keyset_read(card.fs, 0u, 2u, &set));
    memset(&keys, 0, sizeof(keys));
    CHECK(r.base.keys != NULL && r.base.keys(&r.base, &card, 2u, &keys) && keys.kic_len == set.keys[0].len
          && memcmp(keys.kic, set.keys[0].data, keys.kic_len) == 0);
    CHECK(urdos_rfm_domain_receiver_find(card.fs, (const uint8_t *)"\xB2\x11\x00", &r) && r.key_domain == 0u && r.instance.sd == 1u);
    /* The walk is urdos_domain_associated, 2 -> 1 -> 0 and none above the MNO-SD or past the records. */
    {
        uint8_t up = 0xFFu;

        CHECK(urdos_domain_associated(card.fs, 2u, &up) && up == 1u);
        CHECK(urdos_domain_associated(card.fs, 1u, &up) && up == 0u);
        CHECK(!urdos_domain_associated(card.fs, 0u, &up) && up == 0u);
        CHECK(!urdos_domain_associated(card.fs, (uint8_t)(URDOS_SD_MAX - 1u), &up));
        CHECK(!urdos_domain_associated(NULL, 1u, &up) && !urdos_domain_associated(card.fs, 1u, NULL));
    }
    /* A script for domain 2 runs as domain 2's (GET DATA of its card data), the packet opened by the MNO-SD's keys. */
    CHECK(urdos_rfm_domain_receiver_find(card.fs, (const uint8_t *)"\xB2\x12\x00", &r));
    receiver = r;
    card.ota.packet_spi1 = 0x16u;
    card.ota.packet_kid = 0x22u;
    send("2205 80CA006600");
    CHECK(answer_len > 7u && answer[0] == 0xABu && answer[answer_len - 2u] == 0x90u);
    /*
     * 2's keyed ascendant is not its directly associated domain (1): the string is not trusted, its commands carry no
     * Security Level and PUT KEY (C-MAC needed, CIC v2.1 5.11.1) is refused; for 1, whose associated domain 0 opened the
     * packet, the string is trusted and PUT KEY passes that check.
     */
    CHECK(!r.trusted);
    send("2206 80D8000101 00");
    CHECK(answer_len > 4u && answer[answer_len - 2u] == 0x69u && answer[answer_len - 1u] == 0x82u);
    CHECK(urdos_rfm_domain_receiver_find(card.fs, (const uint8_t *)"\xB2\x11\x00", &r) && r.trusted);
    receiver = r;
    send("2206 80D8000101 00");
    CHECK(answer_len > 4u && !(answer[answer_len - 2u] == 0x69u && answer[answer_len - 1u] == 0x82u));

    /* Two levels under a supplementary domain with keys of its own: 2 -> 1, 1's keys (version 2, 16 octets 'A3'). */
    fresh_with(TEST_IMAGE_RFM);
    room_for_domains();
    test_work_begins();
    make_domain(1u, 0u, 0x11u);
    make_domain(2u, 1u, 0x12u);
    memset(&key, 0, sizeof(key));
    key.type = URDOS_SD_AES_TYPE;
    key.len = 16u;
    key.mac_len = 8u;
    memset(key.data, 0xA3, 16u);
    CHECK_EQ_U(urdos_sd_key_put(card.fs, 1u, 2u, 1u, &key, NULL), URDOS_FS_OK);
    CHECK_EQ_U(urdos_sd_key_put(card.fs, 1u, 2u, 2u, &key, NULL), URDOS_FS_OK);
    test_work_ends();
    CHECK(urdos_rfm_domain_receiver_find(card.fs, (const uint8_t *)"\xB2\x12\x00", &r) && r.key_domain == 1u && r.instance.sd == 2u && r.trusted);
    memset(&keys, 0, sizeof(keys));
    CHECK(r.base.keys != NULL && r.base.keys(&r.base, &card, 2u, &keys) && keys.kic_len == 16u);
    for (k = 0u; k < 16u; k++) {
        CHECK_EQ_U(keys.kic[k], 0xA3u);
    }
    CHECK(urdos_rfm_domain_receiver_find(card.fs, (const uint8_t *)"\xB2\x11\x00", &r) && r.key_domain == 1u);

    /*
     * None with keys: 1 is associated with itself and keyless, 2 -> 1: the TAR is known, the packet "rejected with the
     * status code 'unidentified security error'" (3.1.2.1.3): no key, no counter, the status '06' recorded and, the
     * sender not authenticated, nothing sent (rule 4).
     */
    fresh_with(TEST_IMAGE_RFM);
    room_for_domains();
    test_work_begins();
    make_domain(1u, 1u, 0x11u);
    make_domain(2u, 1u, 0x12u);
    test_work_ends();
    CHECK(urdos_rfm_domain_receiver_find(card.fs, (const uint8_t *)"\xB2\x12\x00", &r) && r.key_domain == URDOS_RFM_NO_KEY_DOMAIN);
    card.ota.last_status = 0xFFu;
    CHECK(r.base.keys != NULL && !r.base.keys(&r.base, &card, 2u, &keys) && keys.kic_len == 0u && keys.kid_len == 0u);
    CHECK_EQ_U(card.ota.last_status, URDOS_OTA_UNIDENTIFIED_SECURITY_ERROR);
    {
        uint8_t counter[URDOS_OTA_COUNTER] = { 0u, 0u, 0u, 0u, 1u };

        CHECK(!r.base.counter(&r.base, &card, 2u, counter) && !r.base.set_counter(&r.base, &card, 2u, counter));
    }
    CHECK(urdos_rfm_domain_receiver_find(card.fs, (const uint8_t *)"\xB2\x11\x00", &r) && r.key_domain == URDOS_RFM_NO_KEY_DOMAIN);
    /* Through the SMS-PP path: a packet with a CC for domain 2 opens nothing and sends nothing back. */
    {
        urdos_response resp;
        uint8_t envelope[64];
        /* tests/ota_reference.py: envelope(deliver_tpdu('027000' + command_packet(0x12, 0x00, 0x00, 0x22, 'B21200', CNTR 1, 'AA0380CA00'))). */
        uint16_t n = (uint16_t)hex_bytes("D13E82028381860591515510998B31400891515510007FF66211422143000020027000001B15"
                                         "12000022B212000000000001001C1DC14BC2463554AA0380CA00",
                                         envelope, sizeof(envelope));

        CHECK(n > 4u);
        card.ota.last_status = 0xFFu;
        (void)urdos_ota_sms_pp(&card, &envelope[2], (uint16_t)(n - 2u), &resp);
        CHECK_EQ_U(card.ota.last_status, URDOS_OTA_UNIDENTIFIED_SECURITY_ERROR);
        CHECK(!card.ota.submit_owed);
    }
}

void test_rfm_rows(void)
{
    test_ussd();
    test_key_hierarchy();
    test_tcp();
    test_cell_broadcast();
    case_6_2_2_15();
    case_6_2_2_16();
    case_6_2_2_17();
    case_6_2_2_18();
    test_chaining_tables();
    test_get_data_iso();
    test_devices();
    test_identity_refresh();
    test_routing_refresh();
    test_select_by_name();
    test_isim_refresh();
    test_full_answer();
    test_long_read();
}
