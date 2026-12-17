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
 * UrdOS tests: the security domains of the enabled profile as applications (core/src/domain.c). Their selection
 * by full and partial AID, first and next occurrence (GlobalPlatform Card Specification v2.4 clauses 6.4.2.1.2 and
 * 11.9), the life cycle states the search passes over (Table 11-5), the FCI (Table 11-82), MANAGE CHANNEL from a
 * channel with a domain, and the profile's domain closed with the profile (SGP.22 v2.7 clauses 2.4.5 and 5.7.17).
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/ota_counter.h"
#include "urdos/crypto.h"
#include "urdos/domain.h"
#include "urdos/scp03.h"
#include "urdos/platform.h"
#include "flash_model.h"
#include "data/ota_vectors.inc"
#include "urdos/rfm.h"
#include "urdos/sd.h"
#include "sd_metadata.h"
#include "sd_key.h"
#include "urdos/wipe.h"
#include "dap.h"

#define ISD_R "A0000005591010FFFFFFFF8900000100"
#define DECLARE_LPAD "80AA000005A903830107"
#define DISABLE(iccid, refresh) "14" "BF3211" "A00C" "5A0A" iccid "8101" refresh
/* '6F' { '84' the AID, 'A5' { '9F65' 'FF' } }: 18 octets, '61 12' over T=0. */
/*
 * A83: CIC v2.1 Table 5-3 puts the recognition data '73' in 'A5' before '9F65': UICC-C v2.0 Table 3-3 for
 * the MNO-SD (with '66' Card/Chip Details), Table 3-4 for a supplementary domain (core/src/sd_cmd.c).
 */
#define REC_COMMON "06072A864886FC6B01" "600B06092A864886FC6B020203" "630906072A864886FC6B03" "640B06092A864886FC6B040360" "640B06092A864886FC6B048000"
#define REC_SSD "733B" REC_COMMON
#if URDOS_APPLET_RUNTIME
#define REC_ISSUER "7358" REC_COMMON "650D060B2A864886FC6B0504020000" "660C060A2B060104012A026E0103"
#define FCI_MNO(aid) "6F6A" "8408" aid "A55E" REC_ISSUER "9F6501FF"
#else
/* A build without the applet runtime: no '65' and no '66' in the issuer's '73' (register page UD-24). */
#define REC_ISSUER REC_SSD
#define FCI_MNO(aid) "6F4D" "8408" aid "A541" REC_ISSUER "9F6501FF"
#endif
#define FCI(aid) "6F4D" "8408" aid "A541" REC_SSD "9F6501FF"
#define SSD_1 "A000000151000001"
#define SSD_2 "A000000151000002"
#define SSD_3 "A000000151000003"

/* GPCS v2.4 Table 11-5 whole, 4 rows, and every other value of the octet: the two that select. */
static void test_domain_life_cycle(void)
{
    unsigned v;

    for (v = 0u; v <= 0xFFu; v++) {
        CHECK(urdos_domain_selectable((uint8_t)v) == (v == 0x07u || v == 0x0Fu));
    }
}

static bool selected(uint8_t index)
{
    return card.sel.application == URDOS_APPLICATION_SD && card.sel.domain == index;
}

/* GET DATA of a tag at the selected domain with the class given, an answer behind '6C' or '61' fetched; the status word. */
static unsigned domain_get_data(const char *cla, uint8_t p1, uint8_t p2)
{
    char text[24];
    unsigned sw;

    snprintf(text, sizeof(text), "%sCA%02X%02X00", cla, p1, p2);
    sw = run_hex(text);
    if ((sw & 0xFF00u) == 0x6C00u) {
        snprintf(text, sizeof(text), "%sCA%02X%02X%02X", cla, p1, p2, sw & 0xFFu);
        sw = run_hex(text);
    } else if ((sw & 0xFF00u) == 0x6100u) {
        snprintf(text, sizeof(text), "%sC00000%02X", cla, sw & 0xFFu);
        sw = run_hex(text);
    }
    return sw;
}

/*
 * GET DATA with an ISO class at a domain of the profile, outside any session.
 * GPCS v2.4 clause 11.3.2, Table 11-27 gives INS 'CA' the classes '00' - '0F', '40' - '4F' and '60' - '6F' beside the
 * GlobalPlatform ones, and TS 102 226 v19 clause 8.2.1.7.0: "The value '00' for the CLA byte is optional"; the answer is
 * the object's value alone (GPCS v2.4 clause 11.3.3.1, CIC v2.1 clause 5.5.2.4). 'CB' stays '6D 00' (CIC v2.1 clause
 * 5.5.2.1), and no other instruction of the domain is taken with an ISO class.
 */
static void test_domain_iso_get_data(void)
{
    static const char *const iso[2] = { "00", "01" };
    static const char *const gp[2] = { "80", "81" };
    uint8_t whole[URDOS_RESPONSE_MAX];
    size_t whole_len;
    size_t head;
    unsigned c;

    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(run_hex("01A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    for (c = 0u; c < 2u; c++) {
        CHECK(selected(0u) || c == 1u);
        CHECK_EQ_U(domain_get_data(gp[c], 0x00u, 0x66u), 0x9000u);
        whole_len = out_len;
        memcpy(whole, out, out_len);
        head = (whole_len > 2u && whole[1] == 0x81u) ? 3u : 2u;
        CHECK(whole_len > head && whole[0] == 0x66u && whole[head] == 0x73u);
        CHECK_EQ_U(domain_get_data(iso[c], 0x00u, 0x66u), 0x9000u);
        CHECK(whole_len > head && out_len == whole_len - head && memcmp(out, &whole[head], out_len) == 0);
        /* The Key Information Template: with the GlobalPlatform class as its TLV, with an ISO one its value. */
        CHECK_EQ_U(domain_get_data(gp[c], 0x00u, 0xE0u), 0x9000u);
        whole_len = out_len;
        memcpy(whole, out, out_len);
        head = (whole_len > 2u && whole[1] == 0x81u) ? 3u : 2u;
        CHECK_EQ_U(domain_get_data(iso[c], 0x00u, 0xE0u), 0x9000u);
        CHECK(whole_len >= head && whole[0] == 0xE0u && out_len == whole_len - head && memcmp(out, &whole[head], out_len) == 0);
        /* A tag the domain does not hold, as with the GlobalPlatform class. */
        CHECK_EQ_U(domain_get_data(iso[c], 0x00u, 0xFEu), 0x6A88u);
        CHECK_EQ_U(domain_get_data(gp[c], 0x00u, 0xFEu), 0x6A88u);
    }
    /* Over T=0 the header alone: with an ISO class '2F00' carries data and '66' an Le, as with the GlobalPlatform class. */
    {
        static const uint8_t applications[5] = { 0x00u, 0xCAu, 0x2Fu, 0x00u, 0x02u };
        static const uint8_t recognition[5] = { 0x00u, 0xCAu, 0x00u, 0x66u, 0x00u };

        CHECK(!urdos_card_p3_is_le(&card, applications));
        CHECK(urdos_card_p3_is_le(&card, recognition));
    }
    /* 'CB' and the domain's other instructions keep '6D 00' with an ISO class; GET STATUS is the GlobalPlatform class's. */
    CHECK_EQ_U(run_hex("00CB006600"), 0x6D00u);
    CHECK_EQ_U(run_hex("01CB006600"), 0x6D00u);
    CHECK_EQ_U(run_hex("00F24000024F0000"), 0x6D00u);
    CHECK_EQ_U(run_hex("0070800100"), 0x9000u);
}

static void test_domain_selection(void)
{
    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(run_hex("00C00000" TEST_MNO_SD_FCI_LE), 0x9000u);
    CHECK(data_is(FCI_MNO(TEST_MNO_SD)));
    CHECK(selected(0u));
    /* P2 '02' from the MNO-SD: the next of the name is the supplementary domain, SELECTABLE. */
    CHECK_EQ_U(run_hex("00A4040205A000000151"), 0x614Fu);
    CHECK_EQ_U(run_hex("00C000004F"), 0x9000u);
    CHECK(data_is(FCI(SSD_1)));
    CHECK(selected(1u));
    /* After it a LOCKED and an INSTALLED one, passed over: "Selected Application / file not found", the selection kept. */
    CHECK_EQ_U(run_hex("00A4040205A000000151"), 0x6A82u);
    CHECK(selected(1u));
    CHECK_EQ_U(run_hex("00A4040008" SSD_2), 0x6A82u);
    CHECK_EQ_U(run_hex("00A4040008" SSD_3), 0x6A82u);
    CHECK(selected(1u));
    /* P2 '00' always from the start: the partial name finds the MNO-SD again. */
    CHECK_EQ_U(run_hex("00A4040005A000000151"), TEST_MNO_SD_FCI_SW);
    CHECK(selected(0u));
    /* A full name, the next occurrence of it: the MNO-SD is the only one. */
    CHECK_EQ_U(run_hex("00A4040208" TEST_MNO_SD), 0x6A82u);
    CHECK(selected(0u));
    /* Shorter than five octets, longer than an AID, or no domain's: the file system's, which leaves the domain alone. */
    CHECK(run_hex("00A4040004A0000001") != TEST_MNO_SD_FCI_SW);
    CHECK(selected(0u));
    CHECK(run_hex("00A4040011" TEST_MNO_SD "000000000000000000") != TEST_MNO_SD_FCI_SW);
    CHECK(selected(0u));
    CHECK(run_hex("00A4040008A000000151000009") != TEST_MNO_SD_FCI_SW);
    CHECK(selected(0u));
    /* A file by its identifier is no application's selection: the domain stays, as the ISD-R does (GPCS v2.4 clause 11.9.1). */
    CHECK_EQ_U(run_hex("00A4000C023F00"), 0x9000u);
    CHECK(selected(0u));
    /* An application of the file system selected by its name: no domain on the channel any more. */
    CHECK_EQ_U(run_hex("00A4040C0C" "A0000000871002FF49FF0589"), 0x9000u);
    CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_NONE);
    /* A card without domains: the name is nobody's. */
    fresh();
    CHECK(run_hex("00A4040008" TEST_MNO_SD) != TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_NONE);
}

/*
 * GP CIC v2.1 clause 5.12.2.2 (page 71): "If this parameter contains a value of '02' (SELECT [next occurrence] command)
 * but a previous SELECT [first or only occurrence] command has not been since the last card reset, a response of '6A86'
 * shall be returned." Kept in RAM from the reset on, for the card and not the channel; any SELECT by name of the first or
 * only occurrence counts, whatever it found. The file system's next occurrence of an ADF keeps its own rule ('6A82').
 */
static void test_domain_next_needs_first(void)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    CHECK(card.platform != NULL);
    CHECK(!card.gp_first_selected);
    /* After the reset: the next occurrence of a domain's name, of the ISD-R's and of the ECASD's is '6A86', nothing selected. */
    CHECK_EQ_U(run_hex("00A4040205A000000151"), 0x6A86u);
    CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_NONE);
    CHECK_EQ_U(run_hex("00A4040210" ISD_R), 0x6A86u);
    CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_NONE);
    CHECK_EQ_U(run_hex("00A4040210" "A0000005591010FFFFFFFF8900000200"), 0x6A86u);
    CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_NONE);
    /* An ADF's next occurrence (P2 '06') is the file system's, under TS 31.102's rule: not found, not '6A86'. */
    CHECK_EQ_U(run_hex("00A404060C" "A0000000871002FF49FF0589"), 0x6A82u);
    CHECK(!card.gp_first_selected);
    /* A SELECT by file identifier is no SELECT [first or only occurrence] of a name. */
    CHECK_EQ_U(run_hex("00A4000C023F00"), 0x9000u);
    CHECK(!card.gp_first_selected);
    /*
     * A first occurrence by name that finds nothing counts too (here the file system's, P2 '04'); then '02' from no domain
     * searches from the first one.
     */
    CHECK_EQ_U(run_hex("00A4040408A000000151000009"), 0x6A82u);
    CHECK(card.gp_first_selected);
    CHECK_EQ_U(run_hex("00A4040205A000000151"), TEST_MNO_SD_FCI_SW);
    CHECK(selected(0u));
    /* A reset forgets it. */
    CHECK(power_cycle());
    CHECK(!card.gp_first_selected);
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4040205A000000151"), 0x6A86u);
    CHECK_EQ_U(card.channels[1].application, URDOS_APPLICATION_NONE);
    /* The first occurrence on the basic channel, the next on channel 1: the card's, not the channel's. */
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(run_hex("01A4040205A000000151"), TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_SD);
    CHECK_EQ_U(run_hex("01A4040210" ISD_R), 0x6A82u);
    CHECK_EQ_U(run_hex("01A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("01A4040210" "A0000005591010FFFFFFFF8900000200") & 0xFF00u, 0x6100u);
    CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_ECASD);
    /* A warm reset forgets it as well: the card itself, not a card made again (power_cycle). */
    CHECK(card.gp_first_selected);
    urdos_card_reset(&card);
    CHECK(!card.gp_first_selected);
    CHECK_EQ_U(run_hex("00A4040205A000000151"), 0x6A86u);
}

/* TS 102 221 v18.4 Table 8.3: from the basic channel, no application; from another, that channel's, the domain's index with it. */
static void test_domain_channels(void)
{
    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK(data_is("01"));
    CHECK_EQ_U(run_hex("01A4040008" SSD_1), 0x614Fu);
    CHECK(selected(1u));
    CHECK_EQ_U(run_hex("0170000001"), 0x9000u);
    CHECK(data_is("02"));
    CHECK_EQ_U(card.channels[2].application, URDOS_APPLICATION_SD);
    CHECK_EQ_U(card.channels[2].domain, 1u);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK(selected(0u));
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK(data_is("03"));
    CHECK_EQ_U(card.channels[3].application, URDOS_APPLICATION_NONE);
}

/*
 * On an eUICC: the enabled profile's domains are selectable; disabled on the ISD-R's channel, the profile takes its
 * domain's channel with it ("close all logical channels which still have an application of the currently enabled
 * Profile selected"), the basic channel is at the default file system's MF, and the domain is not selectable there.
 */
static void test_domain_profile_disabled(void)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    CHECK(card.platform != NULL);
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("02A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK(selected(0u));
    CHECK_EQ_U(run_hex("81E29100" DISABLE(TEST_ICCID, "00")), 0x6106u);
    CHECK(urdos_channel_is_open(&card, 1u));
    CHECK(!urdos_channel_is_open(&card, 2u));
    CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_ISD_R);
    CHECK_EQ_U(card.channels[0].application, URDOS_APPLICATION_NONE);
    CHECK(run_hex("00A4040008" TEST_MNO_SD) != TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_NONE);
}

static unsigned sessions_used(void)
{
    unsigned s;
    unsigned n = 0u;

    for (s = 0u; s < URDOS_DOMAIN_SESSIONS; s++) {
        n += card.sessions[s].used ? 1u : 0u;
    }
    return n;
}

/*
 * The sessions' ends the host cannot see from outside (tests/test_domain_scp03.py has pySim's view): an INITIALIZE
 * UPDATE whose commit does not hold leaves no session (its card challenge came from a seed still on the storage), a
 * channel closed takes its own, a change of the enabled profile and a reset every one.
 */
static void test_domain_sessions(void)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    /* The first random number of the card session replaces the seed on the storage: the commit is cut. */
    card_flash.ops = 0;
    card_flash.cut_at = 1u;
    card_flash.style = CUT_ALL;
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x6400u);
    card_flash.cut_at = 0u;
    CHECK_EQ_U(sessions_used(), 0u);
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    /* Then it holds: '61 1D', the response of Table 7-3 without a sequence counter ("i" '60'). */
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x611Du);
    CHECK_EQ_U(sessions_used(), 1u);
    CHECK_EQ_U(run_hex("00C000001D"), 0x9000u);
    CHECK(out_len == 31u && out[0] == 0x00u && out[1] == 0x00u && out[10] == 0x30u && out[11] == 0x03u && out[12] == 0x60u);
    /* The diversification data's unique part is the profile's: the last eight octets of its EF.ICCID. */
    CHECK(memcmp(&out[2], (const uint8_t[]){ 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0xF3 }, 8u) == 0);
    /* A supplementary domain without keys on channel 1: the MNO-SD's key set, a second session; closing the channel ends it. */
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4040008" SSD_1), 0x614Fu);
    CHECK_EQ_U(run_hex("8150300008" "1112131415161718"), 0x611Du);
    CHECK_EQ_U(sessions_used(), 2u);
    CHECK_EQ_U(run_hex("0070800100"), 0x9000u);
    CHECK_EQ_U(sessions_used(), 1u);
    /* The profile disabled from the ISD-R on channel 1: the MNO-SD's session on the basic channel is gone with it. */
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("81E29100" DISABLE(TEST_ICCID, "00")), 0x6106u);
    CHECK_EQ_U(sessions_used(), 0u);
    /* A reset ends every one. */
    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x611Du);
    CHECK_EQ_U(sessions_used(), 1u);
    CHECK(power_cycle());
    CHECK_EQ_U(sessions_used(), 0u);
}

/* An envelope to the MNO-SD whose Proof of Receipt comes back in the SMS-DELIVER-REPORT: '61 XX', then the report. */
static bool reported(const char *envelope, const char *ack)
{
    unsigned len = ((unsigned)strlen(ack) / 2u) & 0xFFu;
    char get[24];

    unsigned sw = run_hex(envelope);
    size_t i;

    if ((sw & 0xFF00u) == 0x6100u) {
        (void)snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
        if (run_hex(get) == 0x9000u && sw == (0x6100u | len) && data_is(ack)) {
            return true;
        }
    }
    /* What the card answered instead, for the reader of the failure. */
    printf("  the envelope got %04X and the report", sw);
    for (i = 0u; i + 2u < out_len; i++) {
        printf("%02X", out[i]);
    }
    printf(", where the reference has %s\n", ack);
    return false;
}

/*
 * The MNO-SD as the receiving application of the Issuer Security Domain's TARs (TS 101 220 v19 Table D.1), against
 * tests/ota_reference.py: its key set '02' opens the packet and counts it; TS 102 226 v19 Table 8.1's commands are
 * the session's, '6D 00' for one with no handler yet, and a class other than '80' is '6E 00'; '00 00 00' answers
 * in the compact format, 'B2 01 00' in the expanded one. Table 8.1 whole: each of its rows is found by its INS.
 */
/* Octets of a domain's record written on the storage, for a test only (core/src/sd.c's layout). */
static void record_set(uint8_t index, uint16_t at, const uint8_t *octets, uint16_t len)
{
    urdos_object object = urdos_fs_object_find_variant(card.fs, URDOS_OBJECT_SD, urdos_fs_mf(card.fs), index);

    CHECK(object != URDOS_OBJECT_NONE && urdos_fs_object_write(card.fs, object, at, octets, len));
}

/*
 * A supplementary domain as a receiving application (TCA v3.4.1 clause 8.6.5): at the
 * TARs of its UICC Toolkit Application specific parameters, not then at its AID's octets
 * 13 to 15; without any, at those octets of an AID that has them; its Minimum SPI1, never
 * below integrity by CC (TS 102 226 v19 clause 8.2.1); two at one TAR: the first made.
 */
static void test_domain_receiver_ssd(void)
{
    static const uint8_t lue[3] = { 0x6C, 0x75, 0x65 };
    static const uint8_t from_aid[3] = { 0x61, 0x6C, 0x75 };
    static const uint8_t long_aid[16] = { 0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0x01, 0x02, 0x73, 0x64, 0x56, 0x61, 0x6C, 0x75, 0x65 };
    const uint8_t tars[5] = { 1u, 0x6C, 0x75, 0x65, 0u };
    const uint8_t msl[3] = { 2u, 0x01u, 0x16u };
    const uint8_t weak[3] = { 2u, 0x01u, 0x10u };
    const uint8_t aid_len = 16u;
    urdos_rfm_receiver r;

    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    test_work_begins();
    record_set(1u, 0u, &aid_len, 1u);
    record_set(1u, 1u, long_aid, sizeof(long_aid));
    record_set(1u, 25u, tars, 4u);
    record_set(1u, 22u, msl, 3u);
    test_work_ends();
    CHECK(urdos_rfm_domain_receiver_find(card.fs, lue, &r) && r.instance.sd == 1u && r.base.msl[1] == 0x16u);
    CHECK(!urdos_rfm_domain_receiver_find(card.fs, from_aid, &r));
    test_work_begins();
    record_set(1u, 25u, &tars[4], 1u);
    record_set(1u, 22u, weak, 3u);
    test_work_ends();
    CHECK(urdos_rfm_domain_receiver_find(card.fs, from_aid, &r) && r.instance.sd == 1u && r.base.msl[1] == 0x12u);
    CHECK(!urdos_rfm_domain_receiver_find(card.fs, lue, &r));
    /* The second domain with the same AID's octets: the first one made answers. */
    test_work_begins();
    record_set(2u, 0u, &aid_len, 1u);
    record_set(2u, 1u, long_aid, sizeof(long_aid));
    test_work_ends();
    CHECK(urdos_rfm_domain_receiver_find(card.fs, from_aid, &r) && r.instance.sd == 1u);
}


/* The counter of the MNO-SD's key version '02' for the ISD's TAR '00 00 00' (urdos/ota_counter.h), its last octet. */
static unsigned isd_counter(void)
{
    static const urdos_ota_counter_ref ref = { URDOS_OTA_HOLDER_PROFILE, 0u, { 0x00u, 0x00u, 0x00u }, 2u };
    uint8_t value[URDOS_OTA_COUNTER];

    return urdos_ota_counter_read(&card, &ref, value) ? value[4] : 0xFFu;
}

static void test_domain_receiver(void)
{
    static const uint8_t isd[3] = { 0x00, 0x00, 0x00 };
    static const uint8_t expanded[3] = { 0xB2, 0x01, 0x00 };
    static const uint8_t other[3] = { 0xB2, 0x01, 0x01 };
    static const struct {
        uint8_t ins;
        uint8_t p1;
        uint8_t p2;
        urdos_ram_command row;
    } rows[] = {
        { 0xE4u, 0x00u, 0x00u, URDOS_RAM_DELETE },      { 0xF0u, 0x40u, 0x07u, URDOS_RAM_SET_STATUS },
        { 0xE6u, 0x0Cu, 0x00u, URDOS_RAM_INSTALL },     { 0xE8u, 0x00u, 0x00u, URDOS_RAM_LOAD },
        { 0xD8u, 0x00u, 0x81u, URDOS_RAM_PUT_KEY },     { 0xF2u, 0x80u, 0x00u, URDOS_RAM_GET_STATUS },
        { 0xCAu, 0x00u, 0x66u, URDOS_RAM_GET_DATA_CASE_2 }, { 0xCAu, 0xFFu, 0x1Fu, URDOS_RAM_GET_DATA_CASE_4 },
        { 0xCAu, 0xFFu, 0x20u, URDOS_RAM_GET_DATA_CASE_4 }, { 0xE2u, 0x80u, 0x00u, URDOS_RAM_STORE_DATA },
        /* 'BF21' and '0083' with 'A6', 'BF30' with '5C', in a script too. */
        { 0xCAu, 0xBFu, 0x21u, URDOS_RAM_GET_DATA_CASE_4 }, { 0xCAu, 0x00u, 0x83u, URDOS_RAM_GET_DATA_CASE_4 },
        { 0xCAu, 0xBFu, 0x30u, URDOS_RAM_GET_DATA_CASE_4 }, { 0xCAu, 0xBFu, 0x22u, URDOS_RAM_GET_DATA_CASE_2 },
    };
    urdos_rfm_receiver r;
    urdos_sd_keyset set;
    size_t i;

    CHECK_EQ_U(URDOS_RAM_COUNT, 9u);
    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        CHECK_EQ_U(urdos_ram_command_of(rows[i].ins, rows[i].p1, rows[i].p2), rows[i].row);
    }
    CHECK_EQ_U(urdos_ram_command_of(0xB0u, 0x00u, 0x00u), URDOS_RAM_COUNT);
    CHECK_EQ_U(urdos_ram_command_of(0x50u, 0x00u, 0x00u), URDOS_RAM_COUNT);

    fresh_with(TEST_IMAGE_RFM);
    CHECK(urdos_rfm_domain_receiver_find(card.fs, isd, &r) && r.domain && r.instance.sd == 0u && r.base.msl[1] == 0x02u);
    CHECK(urdos_rfm_domain_receiver_find(card.fs, expanded, &r));
    CHECK(!urdos_rfm_domain_receiver_find(card.fs, other, &r));
    CHECK(reported(OTA_DOMAIN_COMPACT_LOAD_ENVELOPE, OTA_DOMAIN_COMPACT_LOAD_ACK));
    /* The counter of the ISD's TAR '00 00 00' under key version '02', the key set's own unmoved. */
    CHECK(isd_counter() == 1u);
    CHECK(urdos_sd_keyset_read(card.fs, 0u, 2u, &set) && set.counter[4] == 0u);
    fresh_with(TEST_IMAGE_RFM);
    CHECK(reported(OTA_DOMAIN_COMPACT_CLASS_ENVELOPE, OTA_DOMAIN_COMPACT_CLASS_ACK));
    fresh_with(TEST_IMAGE_RFM);
    CHECK(reported(OTA_DOMAIN_EXPANDED_LOAD_ENVELOPE, OTA_DOMAIN_EXPANDED_LOAD_ACK));
    /*
     * PUT KEY over SCP80 through the receiver (the Key-DEK of core/src/rfm.c): TS 103 481
     * v16.6 6.5.5.4's new key set '03' under the DEK of the packet's version '02', and key '01' of that very set replaced
     * under its own DEK, the report still under the keys the packet came with. Then the new set opens a packet of its own.
     */
    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_CMD);
    CHECK(reported(OTA_DOMAIN_PUT_KEY_NEW_ENVELOPE, OTA_DOMAIN_PUT_KEY_NEW_ACK));
    {
        urdos_sd_keyset three;

        CHECK(urdos_sd_keyset_read(card.fs, 0u, 0x03u, &three) && three.keys[0].type == 0x88u && three.keys[2].len == 16u);
    }
    CHECK(reported(OTA_DOMAIN_NEW_SET_ENVELOPE, OTA_DOMAIN_NEW_SET_ACK));
    /*
     * Triple DES through the receiver. PUT KEY under '02' makes the set '0A' (two keys) or '0B'
     * (three); a packet under it (core/src/rfm.c urdos_ota_keys_from_set) carries TS 103 481 v16.6
     * Annex C.1's PUT KEY, deciphered under its triple DES Key-DEK in ECB (scp80_dek), which makes '0C'
     * or '0D'; that set opens a packet of its own. tests/ota_reference.py made every packet and report.
     */
    {
        /* Three keys of 24 do not fit one SM: keys '01' and '02', then '03' added, for '0B' and for '0D'. */
        static const char *const des16[3][2] = {
            { OTA_DOMAIN_DES16_1_ENVELOPE, OTA_DOMAIN_DES16_1_ACK },
            { OTA_DOMAIN_DES16_2_ENVELOPE, OTA_DOMAIN_DES16_2_ACK },
            { OTA_DOMAIN_DES16_3_ENVELOPE, OTA_DOMAIN_DES16_3_ACK },
        };
        static const char *const des24[5][2] = {
            { OTA_DOMAIN_DES24_1_ENVELOPE, OTA_DOMAIN_DES24_1_ACK }, { OTA_DOMAIN_DES24_2_ENVELOPE, OTA_DOMAIN_DES24_2_ACK },
            { OTA_DOMAIN_DES24_3_ENVELOPE, OTA_DOMAIN_DES24_3_ACK }, { OTA_DOMAIN_DES24_4_ENVELOPE, OTA_DOMAIN_DES24_4_ACK },
            { OTA_DOMAIN_DES24_5_ENVELOPE, OTA_DOMAIN_DES24_5_ACK },
        };
        urdos_sd_keyset made;
        size_t n;

        fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_CMD);
        for (n = 0u; n < 3u; n++) {
            CHECK(reported(des16[n][0], des16[n][1]));
        }
        CHECK(urdos_sd_keyset_read(card.fs, 0u, 0x0Au, &made) && made.keys[0].type == 0x80u && made.keys[2].len == 16u);
        CHECK(urdos_sd_keyset_read(card.fs, 0u, 0x0Cu, &made) && made.keys[1].type == 0x80u && made.keys[1].len == 16u);
        fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_CMD);
        for (n = 0u; n < 5u; n++) {
            CHECK(reported(des24[n][0], des24[n][1]));
        }
        CHECK(urdos_sd_keyset_read(card.fs, 0u, 0x0Bu, &made) && made.keys[0].type == 0x80u && made.keys[2].len == 24u);
        CHECK(urdos_sd_keyset_read(card.fs, 0u, 0x0Du, &made) && made.keys[2].type == 0x80u && made.keys[2].len == 24u);
        urdos_wipe(&made, sizeof(made));
    }
    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_CMD);
    CHECK(reported(OTA_DOMAIN_PUT_KEY_OWN_ENVELOPE, OTA_DOMAIN_PUT_KEY_OWN_ACK));
    CHECK(isd_counter() == 1u);
    /* GET DATA 'E0' of the MNO-SD over SCP80: its two SCP80 key sets, in a case 2 answer. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK(reported(OTA_DOMAIN_GET_DATA_ENVELOPE, OTA_DOMAIN_GET_DATA_ACK));
    /*
     * ES6 UpdateMetadata in one packet to the MNO-SD of the enabled profile (SGP.22 v2.7 clause
     * 5.4): answered '90 00', and GetProfilesInfo names the new service provider.
     */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
    CHECK(card.platform != NULL);
    CHECK(reported(OTA_DOMAIN_ES6_ENVELOPE, OTA_DOMAIN_ES6_ACK));
    CHECK_EQ_U(run_hex("80AA000005A903830107"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    /* GetProfilesInfo for the serviceProviderName alone ('91'): the one profile, its new name. */
    CHECK_EQ_U(run_hex("80E2910006BF2D035C0191"), 0x6112u);
    CHECK_EQ_U(run_hex("00C0000012"), 0x9000u);
    CHECK(data_is("BF2D0FA00DE30B" "91095350204E616D652032"));
    /* A profile without domains: the TAR is nobody's, and nothing is answered over SMS-PP. */
    fresh();
    CHECK(!urdos_rfm_domain_receiver_find(card.fs, isd, &r));
    CHECK_EQ_U(run_hex(OTA_DOMAIN_COMPACT_LOAD_ENVELOPE), 0x9000u);
}

/*
 * The glue around the domains' commands (core/src/card.c, core/src/domain.c): 'F2' is STATUS for P1 '00' to '02' and
 * GET STATUS otherwise; a domain locked while selected refuses INITIALIZE UPDATE and its commands ('69 85'); SET STATUS
 * in a secured packet (the receiver's level carries AUTHENTICATED); a half-made ES6 request ends with the profile.
 */
static void test_domain_glue(void)
{
    urdos_sd sd;
    unsigned sw;

    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    /* STATUS with the MNO-SD selected: the file system's answer, as with nothing selected (TS 102 221 v18.4 Table 11.8). */
    sw = run_hex("80F2000C00");
    CHECK_EQ_U(sw, 0x9000u);
    /* GET STATUS outside a session: the domain's, refused for want of AUTHENTICATED (GPCS v2.4 Table 11-2). */
    CHECK_EQ_U(run_hex("80F24002024F0000"), 0x6982u);
    /* The first supplementary domain on channel 1, then locked behind its back: everything it is sent is '69 85'. */
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4040008" SSD_1), 0x614Fu);
    test_work_begins();
    CHECK(urdos_sd_life_cycle_write(card.fs, 1u, 0x87u));
    test_work_ends();
    CHECK_EQ_U(run_hex("8150300008" "0102030405060708"), 0x6985u);
    CHECK_EQ_U(run_hex("81CA00E000"), 0x6985u);

    /* SET STATUS in a packet to '00 00 00': the first supplementary domain LOCKED. */
    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    CHECK(reported(OTA_DOMAIN_SET_STATUS_ENVELOPE, OTA_DOMAIN_SET_STATUS_ACK));
    CHECK(urdos_sd_read(card.fs, 1u, &sd) && (sd.life_cycle & 0x80u) != 0u);
    CHECK(run_hex("00A4040008" SSD_1) != 0x614Fu);

    /* ES6's first block on the eUICC, then the profile disabled: the request is gone with it. */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
    CHECK(reported(OTA_DOMAIN_ES6_FIRST_ENVELOPE, OTA_DOMAIN_ES6_FIRST_ACK));
    CHECK(urdos_sd_personalising(&card));
    CHECK_EQ_U(run_hex("80AA000005A903830107"), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("81E29100" DISABLE(TEST_ICCID, "00")), 0x6106u);
    CHECK(!urdos_sd_personalising(&card));
}

/*
 * A case 2 command of a domain inside a session whose level has C-MAC (the runner's row "domain: a wrapped case 2
 * command answered by its Le" survived without it). Amendment D v1.1.2 clause 6.2.4: "The length of the command
 * message (Lc) shall be incremented by 8 to indicate the inclusion of the C-MAC in the data field": on the wire
 * the command has a data field, a case 4 command, whose Le TS 102 221 v18.4 clause 7.3.1.1.4 cuts off over T = 0.
 * Its answer is that of a case 4 command, clause 7.3.1.1.5.2: "procedure bytes '61 xx' instructing the transport
 * layer of the terminal to issue a GET RESPONSE command", the data on that GET RESPONSE; never '6C xx' (clause
 * 7.3.1.1.5.1, a case 2 header's, whose resent header would need a C-MAC of its own) nor the data at once. Both
 * forms: the header the transport delivers, and one that kept Le '00'. The host's C-MAC is the off-card entity of
 * tests/test_scp03.c, on the card's own session keys (the derivation is pinned there against pySim).
 */
static void cmac_wrap(urdos_scp03 *keys, uint8_t chaining[URDOS_SCP03_BLOCK], const uint8_t header[5], uint8_t apdu[13])
{
    uint8_t input[URDOS_SCP03_BLOCK + 5u];
    uint8_t mac[URDOS_SCP03_BLOCK];

    memcpy(input, chaining, URDOS_SCP03_BLOCK);
    memcpy(&input[URDOS_SCP03_BLOCK], header, 5u);
    CHECK(urdos_aes_cmac(keys->s_mac, keys->key_len, input, sizeof(input), mac, sizeof(mac)));
    memcpy(chaining, mac, URDOS_SCP03_BLOCK);
    memcpy(apdu, header, 5u);
    memcpy(&apdu[5], mac, 8u);
}

static void test_domain_wrapped_case_2(void)
{
    static const uint8_t get_data[5] = { 0x84u, 0xCAu, 0x00u, 0xE0u, 0x08u };
    uint8_t reference[URDOS_RESPONSE_MAX];
    size_t reference_len = 0u;
    uint8_t chaining[URDOS_SCP03_BLOCK] = { 0u };
    uint8_t ea[21] = { 0x84u, 0x82u, 0x01u, 0x00u, 0x10u };
    uint8_t input[URDOS_SCP03_BLOCK + 13u];
    uint8_t mac[URDOS_SCP03_BLOCK];
    uint8_t apdu[14];
    urdos_scp03 *session;
    unsigned sw;
    unsigned form;
    uint32_t counted;
    char get[16];

    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    /* GET DATA 'E0' outside a session, a case 2 command with Le '00': '6C xx', then the Key Information Template. */
    sw = run_hex("80CA00E000");
    CHECK_EQ_U(sw & 0xFF00u, 0x6C00u);
    snprintf(get, sizeof(get), "80CA00E0%02X", sw & 0xFFu);
    CHECK_EQ_U(run_hex(get), 0x9000u);
    if (out_len >= 2u) {
        reference_len = out_len - 2u;
        memcpy(reference, out, reference_len);
    }
    CHECK(reference_len > 0u && reference[0] == 0xE0u);
    /* A session at level '01', C-MAC (Table 7-5): INITIALIZE UPDATE, then EXTERNAL AUTHENTICATE with the host cryptogram. */
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x611Du);
    CHECK_EQ_U(run_hex("00C000001D"), 0x9000u);
    session = urdos_domain_session_of(&card, 0u);
    CHECK(session != NULL);
    if (session == NULL || reference_len == 0u) {
        return;
    }
    memcpy(&ea[5], session->host_cryptogram, 8u);
    memcpy(input, chaining, URDOS_SCP03_BLOCK);
    memcpy(&input[URDOS_SCP03_BLOCK], ea, 13u);
    CHECK(urdos_aes_cmac(session->s_mac, session->key_len, input, sizeof(input), mac, sizeof(mac)));
    memcpy(chaining, mac, URDOS_SCP03_BLOCK);
    memcpy(&ea[13], mac, 8u);
    CHECK_EQ_U(run(ea, sizeof(ea)), 0x9000u);
    CHECK_EQ_U(urdos_scp03_level(session), URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
    counted = session->counter;
    for (form = 0u; form < 2u; form++) {
        cmac_wrap(session, chaining, get_data, apdu);
        apdu[13] = 0x00u;
        sw = run(apdu, (form == 0u) ? 13u : 14u);
        CHECK_EQ_U(sw, 0x6100u | (unsigned)reference_len);
        CHECK_EQ_U(out_len, 2u);
        snprintf(get, sizeof(get), "00C00000%02X", (unsigned)reference_len & 0xFFu);
        CHECK_EQ_U(run_hex(get), 0x9000u);
        CHECK(out_len == reference_len + 2u && memcmp(out, reference, reference_len) == 0);
    }
    /* The session went on through both: its counter counted them (clause 6.2.6). */
    CHECK_EQ_U(session->counter - counted, 2u);
}

/* ---- EXTERNAL AUTHENTICATE at SECURED, the R-MAC session, the pseudo-random card challenge ---- */

#include "sd_load.h"

/* EXTERNAL AUTHENTICATE of `level` with its C-MAC over the zero chaining value (Amendment D v1.1.2 clause 6.2.3). */
static unsigned external_authenticate(urdos_scp03 *session, uint8_t level, uint8_t chaining[URDOS_SCP03_BLOCK])
{
    uint8_t ea[21] = { 0x84u, 0x82u, 0x00u, 0x00u, 0x10u };
    uint8_t input[URDOS_SCP03_BLOCK + 13u];
    uint8_t mac[URDOS_SCP03_BLOCK];

    ea[2] = level;
    memcpy(&ea[5], session->host_cryptogram, 8u);
    memset(chaining, 0, URDOS_SCP03_BLOCK);
    memcpy(input, chaining, URDOS_SCP03_BLOCK);
    memcpy(&input[URDOS_SCP03_BLOCK], ea, 13u);
    CHECK(urdos_aes_cmac(session->s_mac, session->key_len, input, sizeof(input), mac, sizeof(mac)));
    memcpy(chaining, mac, URDOS_SCP03_BLOCK);
    memcpy(&ea[13], mac, 8u);
    return run(ea, sizeof(ea));
}

/*
 * UICCC-07, CIC-08: CIC v2.1 clause 5.4.2.1 (page 43), "If the card is in Life Cycle State SECURED or CARD_LOCKED, then
 * this parameter shall indicate a security level of C_MAC or higher ... If not, a response of '6985'": the card is
 * SECURED, so P1 '00' is refused and the session ends; '01' is taken.
 */
static void test_domain_level_00(void)
{
    uint8_t chaining[URDOS_SCP03_BLOCK];
    urdos_scp03 *session;

    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x611Du);
    CHECK_EQ_U(run_hex("00C000001D"), 0x9000u);
    session = urdos_domain_session_of(&card, 0u);
    CHECK(session != NULL);
    if (session == NULL) {
        return;
    }
    CHECK_EQ_U(external_authenticate(session, 0x00u, chaining), 0x6985u);
    CHECK(urdos_domain_session_of(&card, 0u) == NULL || urdos_scp03_level(urdos_domain_session_of(&card, 0u)) == 0u);
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x611Du);
    CHECK_EQ_U(run_hex("00C000001D"), 0x9000u);
    session = urdos_domain_session_of(&card, 0u);
    CHECK(session != NULL && external_authenticate(session, 0x01u, chaining) == 0x9000u);
    printf("domain: EXTERNAL AUTHENTICATE at SECURED: P1 '00' '69 85' and the session ended, '01' taken (CIC v2.1 5.4.2.1)\n");
}

/*
 * SCP03D-02: BEGIN R-MAC SESSION ('7A', P1 '10', P2 '01') and END R-MAC SESSION ('78', P1 '00', P2 '03') of the
 * domain (Amendment D v1.1.2 clauses 7.1.3, 7.1.4): '69 85' with no session; in a session at C-MAC, BEGIN taken with its
 * own response unprotected, END taken with an R-MAC on its response (eight octets, '61 08' over T=0), a second END '69 85'.
 */
static void test_domain_rmac_session(void)
{
    static const uint8_t begin[5] = { 0x84u, 0x7Au, 0x10u, 0x01u, 0x08u };
    static const uint8_t end[5] = { 0x84u, 0x78u, 0x00u, 0x03u, 0x08u };
    uint8_t chaining[URDOS_SCP03_BLOCK];
    uint8_t apdu[14];
    urdos_scp03 *session;
    unsigned sw;

    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(run_hex("807A100100"), 0x6985u);
    CHECK_EQ_U(run_hex("8078000300"), 0x6985u);
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x611Du);
    CHECK_EQ_U(run_hex("00C000001D"), 0x9000u);
    session = urdos_domain_session_of(&card, 0u);
    CHECK(session != NULL);
    if (session == NULL || external_authenticate(session, 0x01u, chaining) != 0x9000u) {
        CHECK(false);
        return;
    }
    cmac_wrap(session, chaining, begin, apdu);
    CHECK_EQ_U(run(apdu, 13u), 0x9000u);
    CHECK_EQ_U(urdos_scp03_level(session) & URDOS_SCP03_C_MAC, URDOS_SCP03_C_MAC);
    cmac_wrap(session, chaining, end, apdu);
    sw = run(apdu, 13u);
    CHECK_EQ_U(sw, 0x6108u);
    cmac_wrap(session, chaining, end, apdu);
    sw = run(apdu, 13u);
    CHECK_EQ_U(sw, 0x6985u);
    printf("domain: BEGIN and END R-MAC SESSION routed to the domain's session (Amendment D v1.1.2 7.1.3, 7.1.4)\n");
}

/*
 * SCP03D-01: a supplementary domain installed with "i" '70' (CIC v2.1 Table 3-4 '81'; pseudo-random challenge, R-MAC,
 * R-ENCRYPTION), keyless, takes the MNO-SD's key set '30' (key_owner); its INITIALIZE UPDATE answers 32 octets with the
 * sequence counter last (Amendment D v1.1.2 Table 7-3), counted '000001' then '000002' on the key set; GET DATA 'C1' the
 * counter; the MNO-SD itself, '60', answers 29 octets.
 */
static void test_domain_pseudo_random(void)
{
    static const char NEW_SD[] = "A00000015100000D";
    uint8_t data[64];
    size_t len;
    urdos_command cmd;
    urdos_response resp;
    urdos_sd_call call;
    uint8_t answer_buf[URDOS_RESPONSE_MAX];
    urdos_sd_keyset set;
    char sel_apdu[64];

    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    len = hex_bytes("07A0000001515350" "08A000000151535041" "08" "A00000015100000D" "0180" "06C904810203" "70" "00", data, sizeof(data));
    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
    cmd.ins = 0xE6u;
    cmd.p1 = 0x0Cu;
    cmd.has_p3 = true;
    cmd.p3 = (uint8_t)len;
    cmd.data = data;
    cmd.data_len = (uint16_t)len;
    memset(&call, 0, sizeof(call));
    call.transport = URDOS_SD_BY_SCP80;
    call.key_version = 0x02u;
    call.level = (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
    call.response_room = URDOS_RESPONSE_MAX;
    resp.buf = answer_buf;
    resp.len = 0u;
    test_work_begins();
    CHECK_EQ_U(urdos_sd_install(&card, &call, &cmd, &resp), 0x9000u);
    test_work_ends();
    (void)snprintf(sel_apdu, sizeof(sel_apdu), "00A4040008%s", NEW_SD);
    CHECK_EQ_U(run_hex(sel_apdu) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(run_hex("8050000008" "0102030405060708"), 0x6120u);
    CHECK_EQ_U(run_hex("00C0000020"), 0x9000u);
    CHECK(out_len == 34u && out[10] == 0x30u && out[11] == 0x03u && out[12] == 0x70u && out[29] == 0x00u && out[30] == 0x00u && out[31] == 0x01u);
    CHECK_EQ_U(run_hex("8050000008" "0102030405060708"), 0x6120u);
    CHECK_EQ_U(run_hex("00C0000020"), 0x9000u);
    CHECK(out_len == 34u && out[31] == 0x02u);
    CHECK(urdos_sd_keyset_read(card.fs, 0u, 0x30u, &set) && set.counter[2] == 0x02u);
    CHECK_EQ_U(run_hex("80CA00C100") & 0xFF00u, 0x6C00u);
    CHECK_EQ_U(run_hex("80CA00C105"), 0x9000u);
    CHECK(out_len == 7u && out[0] == 0xC1u && out[1] == 0x03u && out[4] == 0x02u);
    /*
     * SCP03D-01's untested parts: at 'FFFFFF' INITIALIZE UPDATE is '69 85' and the counter stays
     * (Amendment D v1.1.2 clause 6.2.2.1 via urdos_scp03_sequence_next); a key of the set replaced
     * resets it to zero (CIC v2.1 clause 5.11.2.1, core/src/sd_key.c urdos_sd_keyset_keep).
     */
    {
        static const uint8_t full[URDOS_SD_COUNTER] = { 0xFFu, 0xFFu, 0xFFu, 0x00u, 0x00u };
        urdos_sd_key key;

        test_work_begins();
        CHECK(urdos_sd_counter_write(card.fs, 0u, 0x30u, full));
        test_work_ends();
        CHECK_EQ_U(run_hex(sel_apdu) & 0xFF00u, 0x6100u);
        CHECK_EQ_U(run_hex("8050000008" "0102030405060708"), 0x6985u);
        CHECK(urdos_sd_keyset_read(card.fs, 0u, 0x30u, &set) && set.counter[0] == 0xFFu && set.counter[1] == 0xFFu && set.counter[2] == 0xFFu);
        key = set.keys[0];
        key.data[0] ^= 0x01u;
        test_work_begins();
        CHECK_EQ_U(urdos_sd_keyset_keep(&card, card.fs, 0u, 0x30u, 1u, &key, false), 0x9000u);
        test_work_ends();
        CHECK(urdos_sd_keyset_read(card.fs, 0u, 0x30u, &set) && set.counter[0] == 0u && set.counter[1] == 0u && set.counter[2] == 0u);
        urdos_wipe(&key, sizeof(key));
    }
    /* The MNO-SD, '60': a random challenge, no counter in its response. */
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x611Du);
    printf("domain: a domain of \"i\" '70' answers INITIALIZE UPDATE with the sequence counter, counted on the key set it uses, GET DATA 'C1', '6985' at 'FFFFFF', zero after a key replaced\n");
}

/*
 * UICCC-04 / CIC-04 (key_owner): a domain that has a key set of its own uses it and borrows nothing around it: the first
 * supplementary domain given a set '31' (associated with the MNO-SD, which holds '30') answers INITIALIZE UPDATE '31' with
 * its own, and '30' with '6A 88' (CIC v2.1 clause 3.3.2: "When one complete Secure Channel Key Set has been successfully
 * loaded, the Security Domain uses this newly loaded Key Set ... independent of the associated Security Domain").
 */
static void test_domain_own_keys(void)
{
    urdos_sd_key key;
    uint8_t id;

    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    test_work_begins();
    for (id = 1u; id <= 3u; id++) {
        memset(&key, 0, sizeof(key));
        key.type = URDOS_SD_AES_TYPE;
        key.len = 16u;
        memset(key.data, 0x40 + id, 16u);
        CHECK_EQ_U(urdos_sd_key_put(card.fs, 1u, 0x31u, id, &key, NULL), URDOS_FS_OK);
    }
    test_work_ends();
    CHECK_EQ_U(run_hex("00A4040008" SSD_1) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x6A88u);
    CHECK_EQ_U(run_hex("8050310008" "0102030405060708"), 0x611Du);
    CHECK_EQ_U(run_hex("00C000001D"), 0x9000u);
    CHECK(out_len == 31u && out[10] == 0x31u);
    printf("domain: a supplementary domain with a key set of its own borrows no other version from its associated domain\n");
}

/*
 * An SCP03 key set's Key Access (GPCS v2.4 Table 11-19; CIC v2.1 clause 5.14.4.1): '01' serves its holder
 * alone, '02' the domains associated with it alone, 'FF' nobody. The MNO-SD's set '30' with '01': the
 * MNO-SD opens a session on it, the keyless SSD 1 that borrows it gets '6A 88'; with '02' the reverse; SSD
 * 1's own set '31' with '02' is no set of its own use ('6A 88'), and it still borrows nothing around it.
 */
static void access_of(uint8_t domain, uint8_t version, uint8_t access)
{
    urdos_sd_keyset set;
    uint8_t k;

    test_work_begins();
    CHECK(urdos_sd_keyset_read(card.fs, domain, version, &set));
    for (k = 0u; k < URDOS_SD_KEYS; k++) {
        set.keys[k].attr.access = access;
        set.keys[k].attr.access_given = 1u;
    }
    CHECK_EQ_U(urdos_sd_keyset_write(card.fs, domain, version, &set), URDOS_FS_OK);
    test_work_ends();
}

static void test_domain_key_access(void)
{
    urdos_sd_key key;
    uint8_t id;

    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    access_of(0u, 0x30u, URDOS_SD_ACCESS_DOMAIN);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x611Du);
    CHECK_EQ_U(run_hex("00A4040008" SSD_1) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x6A88u);
    CHECK_EQ_U(run_hex("8050000008" "0102030405060708"), 0x6A88u);
    access_of(0u, 0x30u, URDOS_SD_ACCESS_APPLICATIONS);
    CHECK_EQ_U(run_hex("00A4040008" SSD_1) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(run_hex("8050000008" "0102030405060708"), 0x611Du);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x6A88u);
    CHECK_EQ_U(run_hex("8050000008" "0102030405060708"), 0x6A88u);
    access_of(0u, 0x30u, 0xFFu);
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x6A88u);
    CHECK_EQ_U(run_hex("00A4040008" SSD_1) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x6A88u);
    access_of(0u, 0x30u, URDOS_SD_ACCESS_ANY);
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x611Du);
    test_work_begins();
    for (id = 1u; id <= 3u; id++) {
        memset(&key, 0, sizeof(key));
        key.type = URDOS_SD_AES_TYPE;
        key.len = 16u;
        memset(key.data, 0x40 + id, 16u);
        key.attr.access = URDOS_SD_ACCESS_APPLICATIONS;
        key.attr.access_given = 1u;
        CHECK_EQ_U(urdos_sd_key_put(card.fs, 1u, 0x31u, id, &key, NULL), URDOS_FS_OK);
    }
    test_work_ends();
    CHECK_EQ_U(run_hex("00A4040008" SSD_1) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(run_hex("8050310008" "0102030405060708"), 0x6A88u);
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x6A88u);
    access_of(1u, 0x31u, URDOS_SD_ACCESS_DOMAIN);
    CHECK_EQ_U(run_hex("8050310008" "0102030405060708"), 0x611Du);
    /* A key record the domain uses itself (its DAP key '73' '01', CIC v2.1 Table 4-2): '02' or 'FF' keeps it from the domain as no key does. */
    {
        static const uint8_t hash[32] = { 0x11u };
        uint8_t sig[16] = { 0 };
        urdos_sd_record r;
        uint8_t a;

        for (a = 0u; a < 4u; a++) {
            static const uint8_t access[4] = { URDOS_SD_ACCESS_ANY, URDOS_SD_ACCESS_DOMAIN, URDOS_SD_ACCESS_APPLICATIONS, 0xFFu };

            memset(&r, 0, sizeof(r));
            r.version = 0x73u;
            r.id = 0x01u;
            r.attr.access = access[a];
            r.attr.access_given = 1u;
            r.count = 1u;
            r.c[0].type = URDOS_SD_AES_TYPE;
            r.c[0].len = 16u;
            r.values_len = 16u;
            memset(r.values, 0x5Au, 16u);
            test_work_begins();
            CHECK_EQ_U(urdos_sd_record_write(card.fs, 2u, &r), URDOS_FS_OK);
            test_work_ends();
            CHECK_EQ_U(urdos_sd_record_for_holder(card.fs, 2u, 0x73u, 0x01u, &r), a < 2u);
            CHECK_EQ_U(urdos_dap_verify(card.fs, 2u, hash, sizeof(hash), sig, sizeof(sig)) == URDOS_GP_SIG_NO_KEY, a >= 2u);
        }
    }
    printf("domain: an SCP03 key set's Key Access '01' serves its holder alone, '02' the domains that borrow it, 'FF' none\n");
}

/*
 * The Default Key Set DGI '7F0D' under both readings that met in core/src/domain.c key_set(). The MNO-SD's set '30'
 * with '01' (its own use alone) and a set '31' with '00'. A domain borrowing the MNO-SD's keys (the keyless SSD 1)
 * gets the first reading: with '7F0D' naming '30' nothing stands in for it under P1 '00' ('6A 88'), without it the
 * lowest set it may use ('31'). The holder gets the second: a named set it may not use ('02', as the LwM2M Bootstrap
 * application's, or 'FF') is passed over for its lowest set of its own use; a named set it may use is taken.
 */
/* INITIALIZE UPDATE P1 '00' on the selected domain: the key version its answer names (octet 11 of 29), 0 for none. */
static uint8_t default_opened(void)
{
    if (run_hex("8050000008" "0102030405060708") != 0x611Du) {
        return 0u;
    }
    CHECK_EQ_U(run_hex("00C000001D"), 0x9000u);
    return (out_len == 31u) ? out[10] : 0u;
}

static void test_domain_default_key_access(void)
{
    static const uint8_t names_30[4] = { 0x7Fu, 0x0Du, 0x01u, 0x30u };
    urdos_sd_key key;
    uint8_t id;

    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    test_work_begins();
    for (id = 1u; id <= 3u; id++) {
        memset(&key, 0, sizeof(key));
        key.type = URDOS_SD_AES_TYPE;
        key.len = 16u;
        memset(key.data, 0x50 + id, 16u);
        key.attr.access = URDOS_SD_ACCESS_ANY;
        key.attr.access_given = 1u;
        CHECK_EQ_U(urdos_sd_key_put(card.fs, 0u, 0x31u, id, &key, NULL), URDOS_FS_OK);
    }
    test_work_ends();
    access_of(0u, 0x30u, URDOS_SD_ACCESS_DOMAIN);
    /* No '7F0D': SSD 1 borrows the lowest set it may use, '31'; the MNO-SD opens on its lowest, '30'. */
    CHECK_EQ_U(run_hex("00A4040008" SSD_1) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(default_opened(), 0x31u);
    test_work_begins();
    CHECK_EQ_U(urdos_sd_store_dgis(card.fs, 0u, names_30, sizeof(names_30)), URDOS_SD_STORE_OK);
    test_work_ends();
    CHECK_EQ_U(urdos_sd_default_kvn(card.fs, 0u), 0x30u);
    /* '7F0D' names '30', which SSD 1 may not use: GP7's rule, nothing stands in. */
    CHECK_EQ_U(run_hex("00A4040008" SSD_1) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(run_hex("8050000008" "0102030405060708"), 0x6A88u);
    CHECK_EQ_U(run_hex("8050310008" "0102030405060708"), 0x611Du);
    /* The holder may use '30': it is taken under P1 '00'. */
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(default_opened(), 0x30u);
    /* '30' of '02' and then of 'FF', still named: the holder passes it over for '31'. */
    access_of(0u, 0x30u, URDOS_SD_ACCESS_APPLICATIONS);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(default_opened(), 0x31u);
    access_of(0u, 0x30u, 0xFFu);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(default_opened(), 0x31u);
    /* And SSD 1, borrowing: '02' named is its to use, so it is taken ('30'); 'FF' named, nothing. */
    access_of(0u, 0x30u, URDOS_SD_ACCESS_APPLICATIONS);
    CHECK_EQ_U(run_hex("00A4040008" SSD_1) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(default_opened(), 0x30u);
    access_of(0u, 0x30u, 0xFFu);
    CHECK_EQ_U(run_hex("00A4040008" SSD_1) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(run_hex("8050000008" "0102030405060708"), 0x6A88u);
    printf("domain: '7F0D' naming a set its user may not use: the holder takes its lowest own, a borrower nothing\n");
}

void test_domain(void)
{
    test_domain_key_access();
    test_domain_default_key_access();
    test_domain_life_cycle();
    test_domain_selection();
    test_domain_next_needs_first();
    test_domain_iso_get_data();
    test_domain_channels();
    test_domain_profile_disabled();
    test_domain_sessions();
    test_domain_receiver();
    test_domain_receiver_ssd();
    test_domain_glue();
    test_domain_wrapped_case_2();
    test_domain_level_00();
    test_domain_rmac_session();
    test_domain_pseudo_random();
    test_domain_own_keys();
}
