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

/* UrdOS tests: TERMINAL CAPABILITY, TERMINAL PROFILE, ENVELOPE, FETCH and TERMINAL RESPONSE. */
#include <string.h>

#include "check.h"
#include "support.h"

#define USIM "A0000000871002FF49FF0589"

/*
 * TS 101 220 v19 Table 7.17 a second time, with the answer each row gets from a card that has
 * no toolkit application: 22 rows.
 */
static const struct {
    uint8_t tag;
    unsigned sw;
    const char *what;
} ENVELOPES[] = {
    { 0xCF, 0x6A81, "Reserved for proprietary use (direction terminal to UICC)" },
    { 0xD0, 0x6A81, "Proactive Command" },
    { 0xD1, 0x9000, "GSM/3GPP/3GPP2 - SMS-PP Download" },
    { 0xD2, 0x9000, "GSM/3GPP/3GPP2 - Cell Broadcast Download" },
    { 0xD3, 0x9000, "Menu Selection" },
    { 0xD4, 0x9000, "Call Control" },
    { 0xD5, 0x9000, "GSM/3GPP/3GPP2 - MO Short Message control" },
    { 0xD6, 0x9000, "Event Download" },
    { 0xD7, 0x9000, "Timer Expiration" },
    { 0xD8, 0x6A81, "Reserved for intra-UICC communication and not visible on the card interface" },
    { 0xD9, 0x9000, "3GPP/3GPP2 - USSD Download" },
    { 0xDA, 0x9000, "MMS Transfer status" },
    { 0xDB, 0x6F00, "MMS notification download" },
    { 0xDC, 0x9000, "Terminal application tag" },
    { 0xDD, 0x9000, "3GPP - Geographical Location Reporting tag" },
    { 0xDE, 0x6A81, "Envelope Container" },
    { 0xDF, 0x9000, "3GPP - ProSe Report tag" },
    { 0xE0, 0x9000, "3GPP - 5G ProSe Report tag" },
    { 0xE1, 0x6A81, "Reserved for 3GPP (for future usage)" },
    { 0xE2, 0x6A81, "Reserved for 3GPP (for future usage)" },
    { 0xE3, 0x6A81, "Reserved for 3GPP (for future usage)" },
    { 0xE4, 0x6A81, "Reserved for GSMA (direction terminal to UICC)" },
};
#define ENVELOPE_COUNT (sizeof(ENVELOPES) / sizeof(ENVELOPES[0]))

static unsigned kind_sw(uint8_t kind)
{
    switch ((urdos_envelope_kind)kind) {
    case URDOS_ENVELOPE_REPORT:
    case URDOS_ENVELOPE_DECISION:
    case URDOS_ENVELOPE_SECURED_PACKET:
        return 0x9000;
    case URDOS_ENVELOPE_DATA:
        return 0x6F00;
    case URDOS_ENVELOPE_NOT_SUPPORTED:
        return 0x6A81;
    default:
        return 0;
    }
}

/* ---- TERMINAL CAPABILITY, clause 11.1.19 ---- */
static void test_terminal_capability(void)
{
    urdos_terminal before;

    fresh();
    CHECK(!card.terminal.capability_received);
    /* The power supply: class, maximum power, clock (clause 11.1.19.2.1). */
    CHECK_EQ_U(run_hex("80 AA 00 00 07 A9 05 80 03 01 3C FF"), 0x9000);
    CHECK_EQ_U(out_len, 2);
    CHECK(card.terminal.capability_received);
    CHECK(card.terminal.has_power_supply);
    CHECK_EQ_U(card.terminal.supply_class, 0x01);
    CHECK_EQ_U(card.terminal.supply_ma, 0x3C);
    CHECK_EQ_U(card.terminal.clock, 0xFF);
    CHECK(!card.terminal.extended_channels);
    CHECK(!card.terminal.has_interfaces);
    CHECK(!card.terminal.has_sgp22);
    CHECK(!card.terminal.has_sgp32);

    /* The other objects of Table 7.16 of TS 101 220; a later command is the terminal's whole statement. */
    CHECK_EQ_U(run_hex("80 AA 00 00 0D A9 0B 81 00 82 01 01 83 01 07 84 01 05"), 0x9000);
    CHECK(!card.terminal.has_power_supply);
    CHECK(card.terminal.extended_channels);
    CHECK(card.terminal.has_interfaces);
    CHECK_EQ_U(card.terminal.interfaces, 0x01);
    CHECK(card.terminal.has_sgp22);
    CHECK_EQ_U(card.terminal.sgp22_len, 1);
    CHECK_EQ_U(card.terminal.sgp22[0], 0x07);
    CHECK(card.terminal.has_sgp32);
    CHECK_EQ_U(card.terminal.sgp32_len, 1);
    CHECK_EQ_U(card.terminal.sgp32[0], 0x05);
    /* Tag '81' is read "as if it was sent with zero length"; further bytes of tag '82' are ignored. */
    CHECK_EQ_U(run_hex("80 AA 00 00 09 A9 07 81 01 55 82 02 00 FF"), 0x9000);
    CHECK(card.terminal.extended_channels);
    CHECK(card.terminal.has_interfaces);
    CHECK_EQ_U(card.terminal.interfaces, 0x00);
    CHECK(!card.terminal.has_sgp22);
    /* Private objects and objects of a later release are passed over. */
    CHECK_EQ_U(run_hex("80 AA 00 00 0E A9 0C C1 02 AA BB 85 01 00 80 03 02 1E 28"), 0x9000);
    CHECK(card.terminal.has_power_supply);
    CHECK_EQ_U(card.terminal.supply_class, 0x02);
    CHECK_EQ_U(card.terminal.supply_ma, 0x1E);
    CHECK_EQ_U(card.terminal.clock, 0x28);
    CHECK(!card.terminal.extended_channels);
    /* An eUICC object longer than the card keeps: the first bytes, and the length it kept. */
    CHECK_EQ_U(run_hex("80 AA 00 00 0A A9 08 84 06 01 02 03 04 05 06"), 0x9000);
    CHECK(card.terminal.has_sgp32);
    CHECK_EQ_U(card.terminal.sgp32_len, URDOS_EUICC_CAPABILITY_MAX);
    CHECK_EQ_U(card.terminal.sgp32[0], 0x01);
    CHECK_EQ_U(card.terminal.sgp32[3], 0x04);
    CHECK_EQ_U(run_hex("80 AA 00 00 04 A9 02 83 00"), 0x9000);
    CHECK(card.terminal.has_sgp22);
    CHECK_EQ_U(card.terminal.sgp22_len, 0);
    CHECK(!card.terminal.has_sgp32);
    /* A template with nothing in it. */
    CHECK_EQ_U(run_hex("80 AA 00 00 02 A9 00"), 0x9000);
    CHECK(card.terminal.capability_received);
    CHECK(!card.terminal.has_sgp22);

    /* What cannot be read is refused whole, and what the terminal said before stays. */
    CHECK_EQ_U(run_hex("80 AA 00 00 0A A9 08 80 03 01 3C FF 84 01 01"), 0x9000);
    before = card.terminal;
    CHECK_EQ_U(run_hex("80 AA 00 00"), 0x6700);
    CHECK_EQ_U(run_hex("80 AA 00 00 01 A9"), 0x6A80);
    CHECK_EQ_U(run_hex("80 AA 00 00 07 A8 05 80 03 01 3C FF"), 0x6A80); /* another tag */
    CHECK_EQ_U(run_hex("80 AA 00 00 07 A9 04 80 03 01 3C FF"), 0x6A80); /* a byte after the template */
    CHECK_EQ_U(run_hex("80 AA 00 00 07 A9 06 80 03 01 3C FF"), 0x6A80); /* a template longer than the data */
    CHECK_EQ_U(run_hex("80 AA 00 00 08 A9 81 05 80 03 01 3C FF"), 0x6A80); /* the length is one byte */
    CHECK_EQ_U(run_hex("80 AA 00 00 06 A9 04 80 03 01 3C"), 0x6A80);    /* an object past the end */
    CHECK_EQ_U(run_hex("80 AA 00 00 08 A9 06 82 01 01 84 02 01"), 0x6A80); /* and after a good one */
    CHECK_EQ_U(run_hex("80 AA 00 00 03 A9 01 80"), 0x6A80);             /* a cut object */
    CHECK_EQ_U(run_hex("80 AA 00 00 06 A9 04 80 02 01 3C"), 0x6A80);    /* a power supply of two bytes */
    CHECK_EQ_U(run_hex("80 AA 00 00 08 A9 06 80 04 01 3C FF 00"), 0x6A80); /* and of four */
    CHECK_EQ_U(run_hex("80 AA 00 00 04 A9 02 82 00"), 0x6A80);          /* no interface byte */
    CHECK_EQ_U(run_hex("80 AA 01 00 07 A9 05 80 03 01 3C FF"), 0x6A86);
    CHECK_EQ_U(run_hex("80 AA 00 01 07 A9 05 80 03 01 3C FF"), 0x6A86);
    CHECK(memcmp(&before, &card.terminal, sizeof(before)) == 0);

    /* A new card session starts without it. */
    urdos_card_reset(&card);
    CHECK(!card.terminal.capability_received);
    CHECK(!card.terminal.has_power_supply);
    CHECK(!card.terminal.has_sgp32);
    CHECK_EQ_U(run_hex("80 AA 00 00 07 A9 05 80 03 01 3C FF"), 0x9000);
    urdos_card_power_off(&card);
    urdos_card_power_on(&card);
    CHECK(!card.terminal.capability_received);
    /* The card takes it after an application was selected as well: the duty to send it first is the terminal's. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("80 AA 00 00 07 A9 05 80 03 01 3C FF"), 0x9000);
}

/* ---- TERMINAL PROFILE, clauses 11.2.1 and 14.6.1 ---- */
static void test_terminal_profile(void)
{
    uint8_t apdu[5 + 80];
    unsigned i;

    fresh();
    CHECK(!card.terminal.profile_received);
    CHECK_EQ_U(run_hex("80 10 00 00 04 FF FF FF 7F"), 0x9000); /* never '91 XX': nothing is pending */
    CHECK_EQ_U(out_len, 2);
    CHECK(card.terminal.profile_received);
    CHECK_EQ_U(card.terminal.profile_len, 4);
    CHECK_EQ_U(card.terminal.profile[3], 0x7F);
    /* A second one replaces the first. */
    CHECK_EQ_U(run_hex("80 10 00 00 02 01 02"), 0x9000);
    CHECK_EQ_U(card.terminal.profile_len, 2);
    CHECK_EQ_U(card.terminal.profile[0], 0x01);
    /* More bytes than the card keeps: the first ones, without an error. */
    apdu[0] = 0x80;
    apdu[1] = 0x10;
    apdu[2] = 0x00;
    apdu[3] = 0x00;
    apdu[4] = 80;
    for (i = 0; i < 80; i++) {
        apdu[5 + i] = (uint8_t)(i + 1u);
    }
    CHECK_EQ_U(run(apdu, sizeof(apdu)), 0x9000);
    CHECK_EQ_U(card.terminal.profile_len, URDOS_TERMINAL_PROFILE_MAX);
    CHECK_EQ_U(card.terminal.profile[0], 1);
    CHECK_EQ_U(card.terminal.profile[URDOS_TERMINAL_PROFILE_MAX - 1u], URDOS_TERMINAL_PROFILE_MAX);
    apdu[4] = (uint8_t)URDOS_TERMINAL_PROFILE_MAX;
    CHECK_EQ_U(run(apdu, 5u + URDOS_TERMINAL_PROFILE_MAX), 0x9000);
    CHECK_EQ_U(card.terminal.profile_len, URDOS_TERMINAL_PROFILE_MAX);
    /* Refused ones change nothing. */
    CHECK_EQ_U(run_hex("80 10 00 00"), 0x6700);
    CHECK_EQ_U(run_hex("80 10 01 00 02 01 02"), 0x6A86);
    CHECK_EQ_U(run_hex("80 10 00 01 02 01 02"), 0x6A86);
    CHECK_EQ_U(card.terminal.profile_len, URDOS_TERMINAL_PROFILE_MAX);
    /* The capability and the profile are kept side by side. */
    CHECK_EQ_U(run_hex("80 AA 00 00 07 A9 05 80 03 01 3C FF"), 0x9000);
    CHECK(card.terminal.profile_received);
    CHECK_EQ_U(run_hex("80 10 00 00 02 01 02"), 0x9000);
    CHECK(card.terminal.capability_received);
    CHECK(card.terminal.has_power_supply);
    urdos_card_reset(&card);
    CHECK(!card.terminal.profile_received);
    CHECK_EQ_U(card.terminal.profile_len, 0);
}

/* ---- FETCH and TERMINAL RESPONSE with no proactive session, clauses 11.2.3 and 11.2.4 ---- */
static void test_no_proactive_session(void)
{
    fresh();
    CHECK_EQ_U(run_hex("80 10 00 00 04 FF FF FF 7F"), 0x9000);
    /* Nothing was announced with '91 XX', so there is nothing to fetch and nothing to respond to. */
    CHECK_EQ_U(run_hex("80 12 00 00 00"), 0x6900);
    CHECK_EQ_U(run_hex("80 12 00 00 0F"), 0x6900);
    CHECK_EQ_U(out_len, 2);
    CHECK_EQ_U(run_hex("80 12 00 00"), 0x6700);
    CHECK_EQ_U(run_hex("80 12 01 00 0F"), 0x6A86);
    CHECK_EQ_U(run_hex("80 12 00 01 0F"), 0x6A86);
    CHECK_EQ_U(run_hex("80 14 00 00 0C 81 03 01 26 00 82 02 82 81 83 01 00"), 0x6900);
    CHECK_EQ_U(run_hex("80 14 00 00"), 0x6700);
    CHECK_EQ_U(run_hex("80 14 01 00 0C 81 03 01 26 00 82 02 82 81 83 01 00"), 0x6A86);
    CHECK_EQ_U(run_hex("80 14 00 01 0C 81 03 01 26 00 82 02 82 81 83 01 00"), 0x6A86);
    /* STATUS still says '90 00': no proactive command waits. */
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9000);
}

/* ---- ENVELOPE, clause 11.2.2 and TS 101 220 v19 Table 7.17 ---- */
static void test_envelope(void)
{
    unsigned tag;
    unsigned i;
    uint8_t apdu[5 + 255];

    fresh();
    /* The table of the code, row by row against this file's. */
    CHECK_EQ_U(urdos_envelope_row_count, ENVELOPE_COUNT);
    for (i = 0; i < ENVELOPE_COUNT && i < urdos_envelope_row_count; i++) {
        CHECK_EQ_U(urdos_envelope_rows[i].tag, ENVELOPES[i].tag);
        CHECK_EQ_U(kind_sw(urdos_envelope_rows[i].kind), ENVELOPES[i].sw);
    }
    /* Every tag there is, with the device identities of a terminal: its row's answer, or "not supported". */
    for (tag = 0; tag < 256u; tag++) {
        unsigned expected = 0x6A81;

        for (i = 0; i < ENVELOPE_COUNT; i++) {
            if (ENVELOPES[i].tag == tag) {
                expected = ENVELOPES[i].sw;
            }
        }
        apdu[0] = 0x80;
        apdu[1] = 0xC2;
        apdu[2] = 0x00;
        apdu[3] = 0x00;
        apdu[4] = 0x06;
        apdu[5] = (uint8_t)tag;
        apdu[6] = 0x04;
        apdu[7] = 0x82;
        apdu[8] = 0x02;
        apdu[9] = 0x82;
        apdu[10] = 0x81;
        if (run(apdu, 11) != expected) {
            CHECK_EQ_U(run(apdu, 11), expected);
            printf("  at envelope tag %02X\n", tag);
        }
        CHECK_EQ_U(out_len, 2); /* never response data: no application made any */
    }
    /* An event download as a terminal sends it (location status, normal service). */
    CHECK_EQ_U(run_hex("80 C2 00 00 0C D6 0A 99 01 03 82 02 82 81 9B 01 00"), 0x9000);
    /*
     * TS 102 223 v18.3 clause 6.10.6: objects whose lengths run past the BER-TLV's are a length error,
     * and the whole envelope is rejected: the Location status object above cut to its tag and length.
     */
    CHECK_EQ_U(run_hex("80 C2 00 00 0B D6 09 99 01 03 82 02 82 81 9B 01"), 0x6700);
    /* An envelope with nothing in it is still its kind. */
    CHECK_EQ_U(run_hex("80 C2 00 00 02 D6 00"), 0x9000);

    /* The object is the whole data field (TS 101 220 v19 Table 7.6 for its length). */
    CHECK_EQ_U(run_hex("80 C2 00 00"), 0x6700);
    CHECK_EQ_U(run_hex("80 C2 00 00 01 D6"), 0x6700);
    CHECK_EQ_U(run_hex("80 C2 00 00 06 D6 03 82 02 82 81"), 0x6700); /* a byte after it */
    CHECK_EQ_U(run_hex("80 C2 00 00 06 D6 05 82 02 82 81"), 0x6700); /* longer than the data */
    CHECK_EQ_U(run_hex("80 C2 00 00 07 D6 81 04 82 02 82 81"), 0x6700); /* '81' is for 128 and more */
    CHECK_EQ_U(run_hex("80 C2 00 00 02 D6 81"), 0x6700);
    CHECK_EQ_U(run_hex("80 C2 00 00 08 D6 82 00 04 82 02 82 81"), 0x6700); /* 256 and more do not fit */
    CHECK_EQ_U(run_hex("80 C2 00 00 03 D6 80 00"), 0x6700);            /* the indefinite form */
    /* 127 bytes on one length byte, 128 and 252 on two. */
    memset(apdu, 0, sizeof(apdu));
    apdu[0] = 0x80;
    apdu[1] = 0xC2;
    apdu[4] = 129;
    apdu[5] = 0xD6;
    apdu[6] = 127;
    CHECK_EQ_U(run(apdu, 5u + 129u), 0x9000);
    apdu[4] = 131;
    apdu[6] = 0x81;
    apdu[7] = 128;
    CHECK_EQ_U(run(apdu, 5u + 131u), 0x9000);
    apdu[4] = 130;
    CHECK_EQ_U(run(apdu, 5u + 130u), 0x6700);
    /* Only '81' opens the two-byte form: the same bytes behind '82', '80' or 'FF' are no length. */
    apdu[4] = 131;
    apdu[6] = 0x82;
    CHECK_EQ_U(run(apdu, 5u + 131u), 0x6700);
    apdu[6] = 0x80;
    CHECK_EQ_U(run(apdu, 5u + 131u), 0x6700);
    apdu[6] = 0xFF;
    CHECK_EQ_U(run(apdu, 5u + 131u), 0x6700);
    apdu[6] = 0x81;
    CHECK_EQ_U(run(apdu, 5u + 131u), 0x9000);
    apdu[4] = 255;
    apdu[7] = 252;
    CHECK_EQ_U(run(apdu, 5u + 255u), 0x9000);
    apdu[7] = 253;
    CHECK_EQ_U(run(apdu, 5u + 255u), 0x6700);
    CHECK_EQ_U(run_hex("80 C2 01 00 06 D6 04 82 02 82 81"), 0x6A86);
    CHECK_EQ_U(run_hex("80 C2 00 01 06 D6 04 82 02 82 81"), 0x6A86);
}

/* ---- clause 14.6.5: toolkit commands leave the selection of the application alone ---- */
static void test_independence(void)
{
    fresh();
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F3B"), 0x9000); /* the linear fixed file of the reference image */
    CHECK_EQ_U(run_hex("00 B2 00 02 05"), 0x9000);       /* next: record 1 */
    CHECK_EQ_U(card.sel.record, 1);
    {
        urdos_selection before = card.sel;

        CHECK_EQ_U(run_hex("80 AA 00 00 07 A9 05 80 03 01 3C FF"), 0x9000);
        CHECK_EQ_U(run_hex("80 10 00 00 04 FF FF FF 7F"), 0x9000);
        CHECK_EQ_U(run_hex("80 C2 00 00 06 D6 04 82 02 82 81"), 0x9000);
        /* An SMS-PP download that carries no SMS TPDU: nothing the card acts on (core/src/ota.c). */
        CHECK_EQ_U(run_hex("80 C2 00 00 06 D1 04 82 02 82 81"), 0x9000);
        CHECK_EQ_U(run_hex("80 12 00 00 0F"), 0x6900);
        CHECK_EQ_U(run_hex("80 14 00 00 0C 81 03 01 26 00 82 02 82 81 83 01 00"), 0x6900);
        CHECK(memcmp(&before, &card.sel, sizeof(before)) == 0);
    }
    CHECK_EQ_U(run_hex("00 B2 00 02 05"), 0x9000); /* next: record 2 */
    CHECK_EQ_U(card.sel.record, 2);
}

void test_terminal(void)
{
    test_terminal_capability();
    test_terminal_profile();
    test_no_proactive_session();
    test_envelope();
    test_independence();
}
