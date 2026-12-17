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
 * UrdOS tests: the proactive session. TS 102 223 v18.3 clauses 6.2, 6.3, 6.5.1, 6.8 and 6.10;
 * TS 102 221 v18.4 clauses 7.4.2.1, 11.2.3 and 11.2.4. No toolkit application of this build issues a
 * command yet, so the tests put one in the slot as an application will.
 */
#include <string.h>

#include "check.h"
#include "internal.h"
#include "urdos/cat.h"
#include "urdos/sw_by_command.h"
#include "support.h"

#define USIM "A0000000871002FF49FF0589"
#define OWNER 0x07u

/* PROVIDE LOCAL INFORMATION (location), to the terminal: 'D0 09 81 03 nn 26 00 82 02 81 82', 11 bytes. */
static bool issue_pli(void)
{
    return urdos_proactive_issue(&card, OWNER, 0x26u, 0x00u, URDOS_CAT_DEVICE_TERMINAL, NULL, 0u);
}

static void profile(void)
{
    CHECK_EQ_U(run_hex("80 10 00 00 04 FF FF FF 7F"), 0x9000);
}

/* A card that has had its TERMINAL PROFILE and holds the PLI command, number 01, waiting for FETCH. */
static void pending(void)
{
    fresh();
    profile();
    CHECK(issue_pli());
}

/* The same, fetched. */
static void fetched(void)
{
    pending();
    CHECK_EQ_U(run_hex("80 12 00 00 0B"), 0x9000);
}

static void test_issue(void)
{
    fresh();
    /* Clause 6.2: nothing for a terminal that has not said it takes proactive commands. */
    CHECK(!issue_pli());
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_IDLE);
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9000);
    profile();
    CHECK(issue_pli());
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_PENDING);
    CHECK_EQ_U(card.proactive.len, 11);
    CHECK(memcmp(card.proactive.command, "\xD0\x09\x81\x03\x01\x26\x00\x82\x02\x81\x82", 11) == 0);
    /* One at a time. */
    CHECK(!issue_pli());
    /* Objects of the command follow the two every command has; a longer one takes '81' for its length. */
    {
        uint8_t objects[3 + 144];

        objects[0] = 0xB6;
        objects[1] = 0x81;
        objects[2] = 144;
        memset(&objects[3], 0x5A, 144);
        fresh();
        profile();
        CHECK(urdos_proactive_issue(&card, OWNER, 0x43u, 0x01u, 0x21u, objects, sizeof(objects)));
        CHECK_EQ_U(card.proactive.len, 3 + 9 + 147);
        CHECK(memcmp(card.proactive.command, "\xD0\x81\x9C\x81\x03\x01\x43\x01\x82\x02\x81\x21\xB6\x81\x90", 15) == 0);
        /* What does not fit is not issued. */
        fresh();
        profile();
        {
            uint8_t big[250];

            memset(big, 0, sizeof(big));
            CHECK(!urdos_proactive_issue(&card, OWNER, 0x43u, 0x01u, 0x21u, big, sizeof(big)));
            CHECK(urdos_proactive_issue(&card, OWNER, 0x43u, 0x01u, 0x21u, big, 255u - 3u - 9u));
            CHECK_EQ_U(card.proactive.len, 255);
        }
    }
}

/* Clause 6.3 and TS 102 221 v18.4 clause 7.4.2.1: '91 XX' wherever '90 00' would be, until the command is fetched. */
static void test_announce(void)
{
    pending();
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x910B);
    CHECK_EQ_U(out_len, 2);
    /* After the data of a case 2 command. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x910B);
    CHECK_EQ_U(run_hex("00 B0 00 00 0A"), 0x910B);
    CHECK_EQ_U(out_len, 12);
    /* A case 4 command: '61 xx' first, '91 XX' after GET RESPONSE has the data. */
    {
        unsigned sw = run_hex("00 A4 00 04 02 3F00");

        CHECK_EQ_U(sw & 0xFF00u, 0x6100);
        CHECK_EQ_U(run_hex("00 C0 00 00 00") & 0xFF00u, 0x6C00);
        CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu)), 0x910B);
    }
    /* Errors and warnings stay as they are. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 1234"), 0x6A82);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x910B);
    CHECK_EQ_U(run_hex("00 B0 00 00 FF"), 0x6C0A);
    CHECK_EQ_U(run_hex("80 10 00 00 04 FF FF FF 7F"), 0x910B);
    /* On a logical channel as on the basic one. */
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x910B);
    CHECK_EQ_U(out[0], 0x01);
    CHECK_EQ_U(run_hex("01 A4 04 0C 0C " USIM), 0x910B);
    CHECK_EQ_U(run_hex("00 70 80 01"), 0x910B);
    /* A reset ends the session: the command is gone, and nothing is announced. */
    urdos_card_reset(&card);
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_IDLE);
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9000);
    profile();
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9000);
    CHECK(issue_pli());
    CHECK_EQ_U(card.proactive.number, 1);
}

/* '62 F1' and '63 F1' have their forms with a proactive command pending (Table 10.9). */
static void test_announce_with_data_objects(void)
{
    uint8_t apdu[5 + 255];

    fresh_with(TEST_IMAGE_BERTLV);
    profile();
    CHECK(issue_pli());
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x910B);
    CHECK_EQ_U(run_hex("00 28 00 01 08 30303030FFFFFFFF"), 0x910B);
    CHECK_EQ_U(run_hex("00 20 00 01 08 30303030FFFFFFFF"), 0x910B);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6FF1"), 0x910B);
    /* A first block of a data object longer than one answer (tests/test_bertlv.c): more data available, and a command waiting. */
    CHECK_EQ_U(run_hex("80 CB 00 80 01 A2"), 0x62F2);
    /* A first block of SET DATA that leaves data to come (tests/test_conf_bertlv.c, 6.9.2.2.3 step 26): more data expected. */
    memcpy(apdu, "\x80\xDB\x00\x80\xFF\x88\x82\x02\x0E", 9);
    memset(&apdu[9], 0x77, 251);
    CHECK_EQ_U(run(apdu, sizeof(apdu)), 0x63F2);
    /* Without a command waiting, the plain forms. */
    CHECK_EQ_U(run_hex("80 12 00 00 0B"), 0x9000);
    CHECK_EQ_U(run_hex("80 14 00 00 0C 81 03 01 26 00 82 02 82 81 83 01 00"), 0x9000);
    CHECK_EQ_U(run_hex("80 CB 00 80 01 A2"), 0x62F1);
}

/* FETCH, TS 102 221 v18.4 clause 11.2.3. */
static void test_fetch(void)
{
    pending();
    /* An Le that is not the command's: '6C XX', and it still waits. */
    CHECK_EQ_U(run_hex("80 12 00 00 00"), 0x6C0B);
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_PENDING);
    CHECK_EQ_U(run_hex("80 12 00 00 0C"), 0x6C0B);
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x910B);
    /* With its length: the command, and '90 00', not '91 XX'. */
    CHECK_EQ_U(run_hex("80 12 00 00 0B"), 0x9000);
    CHECK(data_is("D009810301260082028182"));
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_FETCHED);
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9000);
    /* Fetched and not answered: the same command again. */
    CHECK_EQ_U(run_hex("80 12 00 00 0B"), 0x9000);
    CHECK(data_is("D009810301260082028182"));
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_FETCHED);
    /* A shorter Le: part of it, '61 XX', the rest by GET RESPONSE; fetched from the first byte on. */
    pending();
    CHECK_EQ_U(run_hex("80 12 00 00 05"), 0x6106);
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_FETCHED);
    CHECK_EQ_U(run_hex("00 C0 00 00 06"), 0x9000);
    CHECK(data_is("260082028182"));
    /* Parameters before the session. */
    pending();
    CHECK_EQ_U(run_hex("80 12 01 00 0B"), 0x6A86);
    CHECK_EQ_U(run_hex("80 12 00 01 0B"), 0x6A86);
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_PENDING);
    /*
     * Table 10.5 gives FETCH the class '80' alone, which is the basic channel (TS 102 221 v18.4 clause 7.4.2.1):
     * with the class of a logical channel it is an instruction the class does not have, and the command still waits.
     */
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x910B);
    CHECK_EQ_U(run_hex("81 12 00 00 0B"), 0x6D00);
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_PENDING);
    CHECK_EQ_U(run_hex("81 F2 00 0C 00"), 0x910B);
}

static unsigned respond(const char *hex)
{
    fetched();
    return run_hex(hex);
}

/* TERMINAL RESPONSE, TS 102 223 v18.3 clauses 6.8 and 6.10. */
static void test_response(void)
{
    /* As a polling terminal and the OTA shell answer: Command details echoed, terminal to UICC, a result. */
    CHECK_EQ_U(respond("80 14 00 00 0C 81 03 01 26 00 82 02 82 81 83 01 00"), 0x9000);
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_IDLE);
    CHECK_EQ_U(card.proactive.outcome.kind, URDOS_OUTCOME_ANSWERED);
    CHECK_EQ_U(card.proactive.outcome.owner, OWNER);
    CHECK_EQ_U(card.proactive.outcome.number, 1);
    CHECK_EQ_U(card.proactive.outcome.type, 0x26);
    CHECK(card.proactive.outcome.has_result);
    CHECK_EQ_U(card.proactive.outcome.general, 0x00);
    CHECK_EQ_U(card.proactive.outcome.additional_len, 0);
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9000);
    /* The transaction is over: a second response finds nothing. */
    CHECK_EQ_U(run_hex("80 14 00 00 0C 81 03 01 26 00 82 02 82 81 83 01 00"), 0x6900);
    /* The tags without their flag, as the OTA shell's '03 01 00'. */
    CHECK_EQ_U(respond("80 14 00 00 0C 01 03 01 26 00 02 02 82 81 03 01 00"), 0x9000);
    CHECK_EQ_U(card.proactive.outcome.kind, URDOS_OUTCOME_ANSWERED);
    /* Additional information is kept with the result. */
    CHECK_EQ_U(respond("80 14 00 00 0D 81 03 01 26 00 82 02 82 81 83 02 20 04"), 0x9000);
    CHECK_EQ_U(card.proactive.outcome.general, 0x20);
    CHECK_EQ_U(card.proactive.outcome.additional_len, 1);
    CHECK_EQ_U(card.proactive.outcome.additional[0], 0x04);
    /* Clause 6.8.1: a command number '00' is the last command the card sent. */
    CHECK_EQ_U(respond("80 14 00 00 0C 81 03 00 00 00 82 02 82 81 83 01 32"), 0x9000);
    CHECK_EQ_U(card.proactive.outcome.kind, URDOS_OUTCOME_ANSWERED);
    CHECK_EQ_U(card.proactive.outcome.general, 0x32);
    /* Device identities is Min = N: without it, or with another pair, the response still counts. */
    CHECK_EQ_U(respond("80 14 00 00 08 81 03 01 26 00 83 01 00"), 0x9000);
    CHECK_EQ_U(card.proactive.outcome.kind, URDOS_OUTCOME_ANSWERED);
    CHECK_EQ_U(respond("80 14 00 00 0C 81 03 01 26 00 82 02 81 82 83 01 00"), 0x9000);
    CHECK_EQ_U(card.proactive.outcome.kind, URDOS_OUTCOME_ANSWERED);
    /* Clause 6.10.8: a longer object is read to its known end. */
    CHECK_EQ_U(respond("80 14 00 00 0D 81 04 01 26 00 FF 82 02 82 81 83 01 00"), 0x9000);
    CHECK_EQ_U(card.proactive.outcome.kind, URDOS_OUTCOME_ANSWERED);
    /* Clause 6.10.5: the first of two of a tag is used. */
    CHECK_EQ_U(respond("80 14 00 00 0F 81 03 01 26 00 82 02 82 81 83 01 00 83 01 20"), 0x9000);
    CHECK_EQ_U(card.proactive.outcome.general, 0x00);
    CHECK_EQ_U(respond("80 14 00 00 11 81 03 01 26 00 81 03 02 26 00 82 02 82 81 83 01 00"), 0x9000);
    CHECK_EQ_U(card.proactive.outcome.kind, URDOS_OUTCOME_ANSWERED);
    CHECK_EQ_U(respond("80 14 00 00 11 81 03 02 26 00 81 03 01 26 00 82 02 82 81 83 01 00"), 0x6F00);
    CHECK_EQ_U(card.proactive.outcome.kind, URDOS_OUTCOME_NOT_UNDERSTOOD);
    /* Clause 6.10.2: an end that is no whole tag and length is ignored. */
    CHECK_EQ_U(respond("80 14 00 00 0D 81 03 01 26 00 82 02 82 81 83 01 00 AA"), 0x9000);
    CHECK_EQ_U(card.proactive.outcome.kind, URDOS_OUTCOME_ANSWERED);
    /* Clause 6.8.0: an object of the table where it does not apply is ignored, flag or not (Channel data, 'B6'). */
    CHECK_EQ_U(respond("80 14 00 00 0F 81 03 01 26 00 82 02 82 81 83 01 00 B6 01 AA"), 0x9000);
    CHECK_EQ_U(card.proactive.outcome.kind, URDOS_OUTCOME_ANSWERED);
    /* Clause 6.10.4: an object the card does not know without its flag is passed over. */
    CHECK_EQ_U(respond("80 14 00 00 0F 81 03 01 26 00 82 02 82 81 83 01 00 4C 01 00"), 0x9000);
    CHECK_EQ_U(card.proactive.outcome.kind, URDOS_OUTCOME_ANSWERED);
    CHECK_EQ_U(respond("80 14 00 00 10 81 03 01 26 00 82 02 82 81 83 01 00 7F 00 01 00"), 0x9000);
    CHECK_EQ_U(card.proactive.outcome.kind, URDOS_OUTCOME_ANSWERED);
    /* A general result TS 31.111 v19.4 codes in a value TS 102 223 reserves for GSM/3G: read by its class. */
    CHECK_EQ_U(respond("80 14 00 00 0C 81 03 01 26 00 82 02 82 81 83 01 35"), 0x9000);
    CHECK_EQ_U(card.proactive.outcome.general, 0x35);
}

/* Clause 6.10.1: a response the card does not understand gets an error, and the transaction is complete. */
static void not_understood(const char *hex)
{
    CHECK_EQ_U(respond(hex), 0x6F00);
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_IDLE);
    CHECK_EQ_U(card.proactive.outcome.kind, URDOS_OUTCOME_NOT_UNDERSTOOD);
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9000);
    CHECK_EQ_U(run_hex("80 14 00 00 0C 81 03 01 26 00 82 02 82 81 83 01 00"), 0x6900);
}

static void test_not_understood(void)
{
    /* Another command's details: number, type, qualifier. */
    not_understood("80 14 00 00 0C 81 03 02 26 00 82 02 82 81 83 01 00");
    not_understood("80 14 00 00 0C 81 03 01 27 00 82 02 82 81 83 01 00");
    not_understood("80 14 00 00 0C 81 03 01 26 01 82 02 82 81 83 01 00");
    /* The minimum set (clause 6.10.3): no Command details, short ones, no Result, a Result without a general result. */
    not_understood("80 14 00 00 07 82 02 82 81 83 01 00");
    not_understood("80 14 00 00 0B 81 02 01 26 82 02 82 81 83 01 00");
    not_understood("80 14 00 00 09 81 03 01 26 00 82 02 82 81");
    not_understood("80 14 00 00 0B 81 03 01 26 00 82 02 82 81 83 00");
    /*
     * Command details of two bytes are short even when the byte after them would make up the command's: a command whose
     * qualifier is '83', the first byte of the Result that follows.
     */
    fresh();
    profile();
    CHECK(urdos_proactive_issue(&card, OWNER, 0x26u, 0x83u, URDOS_CAT_DEVICE_TERMINAL, NULL, 0u));
    CHECK_EQ_U(run_hex("80 12 00 00 0B"), 0x9000);
    CHECK_EQ_U(run_hex("80 14 00 00 07 81 02 01 26 83 01 00"), 0x6F00);
    CHECK_EQ_U(card.proactive.outcome.kind, URDOS_OUTCOME_NOT_UNDERSTOOD);
    /* A length past the end (clause 6.10.6), a tag Table 7.2 does not have. */
    not_understood("80 14 00 00 0C 81 03 01 26 00 82 02 82 81 83 05 00");
    not_understood("80 14 00 00 0E 81 03 01 26 00 82 02 82 81 83 01 00 80 00");
    /* An object the card does not know, with its flag: a one-byte tag of an RFU range of Table 7.23, a three-byte tag. */
    not_understood("80 14 00 00 0F 81 03 01 26 00 82 02 82 81 83 01 00 CC 01 00");
    not_understood("80 14 00 00 10 81 03 01 26 00 82 02 82 81 83 01 00 7F 80 7F 00");
    /*
     * '7F 80 01' is Command details in the three-byte format (TS 101 220 v19 clause 7.1.1.0,
     * row A123): a second instance, discarded (clause 6.10.5), and the response is understood.
     */
    CHECK_EQ_U(respond("80 14 00 00 10 81 03 01 26 00 82 02 82 81 83 01 00 7F 80 01 00"), 0x9000);
    CHECK_EQ_U(card.proactive.outcome.kind, URDOS_OUTCOME_ANSWERED);
    CHECK(card.proactive.outcome.has_result && card.proactive.outcome.general == 0x00);
    /* And the objects all in that format: Command details, Device identities, Result. */
    CHECK_EQ_U(respond("80 14 00 00 12 7F 80 01 03 01 26 00 7F 80 02 02 82 81 7F 80 03 01 00"), 0x9000);
    CHECK_EQ_U(card.proactive.outcome.kind, URDOS_OUTCOME_ANSWERED);
    /* A known object that a TERMINAL RESPONSE never carries, with its flag (Alpha identifier, '85'): clause 6.10.5. */
    not_understood("80 14 00 00 0F 81 03 01 26 00 82 02 82 81 83 01 00 85 01 41");
    /* General results the card does not know: reserved for future usage, and a value of no row. */
    not_understood("80 14 00 00 0C 81 03 01 26 00 82 02 82 81 83 01 15");
    CHECK(card.proactive.outcome.has_result);
    CHECK_EQ_U(card.proactive.outcome.general, 0x15);
    not_understood("80 14 00 00 0C 81 03 01 26 00 82 02 82 81 83 01 0A");
    not_understood("80 14 00 00 0C 81 03 01 26 00 82 02 82 81 83 01 40");
}

static void test_response_without_session(void)
{
    /* Nothing fetched: a command that waits is not answered by a response to it. */
    pending();
    CHECK_EQ_U(run_hex("80 14 00 00 0C 81 03 01 26 00 82 02 82 81 83 01 00"), 0x6900);
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_PENDING);
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x910B);
    /* Malformed APDUs before anything else. */
    fetched();
    CHECK_EQ_U(run_hex("80 14 00 00"), 0x6700);
    CHECK_EQ_U(run_hex("80 14 01 00 0C 81 03 01 26 00 82 02 82 81 83 01 00"), 0x6A86);
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_FETCHED);
}

/* Clause 6.8.0: the card does not wait for ever; it gives up after URDOS_PROACTIVE_PATIENCE commands. */
static void test_patience(void)
{
    unsigned i;

    fetched();
    for (i = 0; i + 1u < URDOS_PROACTIVE_PATIENCE; i++) {
        CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9000);
    }
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_FETCHED);
    /* A response now still counts. */
    CHECK_EQ_U(run_hex("80 14 00 00 0C 81 03 01 26 00 82 02 82 81 83 01 00"), 0x9000);
    CHECK_EQ_U(card.proactive.outcome.kind, URDOS_OUTCOME_ANSWERED);
    fetched();
    for (i = 0; i < URDOS_PROACTIVE_PATIENCE; i++) {
        CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9000);
    }
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_IDLE);
    CHECK_EQ_U(card.proactive.outcome.kind, URDOS_OUTCOME_UNANSWERED);
    CHECK_EQ_U(card.proactive.outcome.owner, OWNER);
    CHECK(!card.proactive.outcome.has_result);
    CHECK_EQ_U(run_hex("80 14 00 00 0C 81 03 01 26 00 82 02 82 81 83 01 00"), 0x6900);
    /* A FETCH again counts too; a command that waits for its FETCH waits as long as it takes (clause 6.3). */
    fetched();
    for (i = 0; i < URDOS_PROACTIVE_PATIENCE; i++) {
        (void)run_hex("80 12 00 00 0B");
    }
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_IDLE);
    pending();
    for (i = 0; i < 3u * URDOS_PROACTIVE_PATIENCE; i++) {
        CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x910B);
    }
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_PENDING);
}

/* Clause 6.5.1: each command of a card session its own number, '01' to 'FE'. */
static void test_numbers(void)
{
    unsigned i;

    fresh();
    profile();
    for (i = 1; i <= 0xFEu + 2u; i++) {
        char response[80];

        CHECK(issue_pli());
        CHECK_EQ_U(card.proactive.number, (i <= 0xFEu) ? i : i - 0xFEu);
        CHECK_EQ_U(run_hex("80 12 00 00 0B"), 0x9000);
        snprintf(response, sizeof(response), "80 14 00 00 0C 81 03 %02X 26 00 82 02 82 81 83 01 00", card.proactive.number);
        CHECK_EQ_U(run_hex(response), 0x9000);
    }
}

/*
 * Row A132: the status of a command while a proactive command waits takes the F2 form only where the command's
 * column of TS 102 221 v18.4 Table 10.16 has it. Each column of urdos/sw_by_command.h that has '62 F1' or '63
 * F1' against the card's predicate, row by row; AUTHENTICATE's odd instruction code shares its column.
 */
static int has_word(const char *words, const char *word)
{
    return strstr(words, word) != NULL;
}

static void test_f2_by_column(void)
{
    static const struct {
        int index;
        const char *name;
        const char *words;
    } columns[] = {
#define COLUMN(name, words) { (int)URDOS_CMD_##name, #name, words },
        URDOS_SW_BY_COMMAND(COLUMN)
        URDOS_SW_BY_COMMAND_TS102222(COLUMN)
#undef COLUMN
    };
    size_t i;
    unsigned looked = 0u;

    for (i = 0u; i < sizeof(columns) / sizeof(columns[0]); i++) {
        bool f2 = urdos_proactive_f2_form(columns[i].index);

        if (has_word(columns[i].words, "62F1")) {
            looked++;
            if (f2 != (has_word(columns[i].words, "62F2") != 0)) {
                CHECK(false);
                printf("  %s: '62 F1' in its column, '62 F2' %s, the card's form %s\n", columns[i].name,
                       has_word(columns[i].words, "62F2") ? "too" : "not", f2 ? "F2" : "F1");
            }
        }
        if (has_word(columns[i].words, "63F1")) {
            looked++;
            if (f2 != (has_word(columns[i].words, "63F2") != 0)) {
                CHECK(false);
                printf("  %s: '63 F1' in its column, '63 F2' %s, the card's form %s\n", columns[i].name,
                       has_word(columns[i].words, "63F2") ? "too" : "not", f2 ? "F2" : "F1");
            }
        }
    }
    /* AUTHENTICATE, MANAGE SECURE CHANNEL, RETRIEVE DATA, SET DATA, TRANSACT DATA: 7 marks. */
    CHECK_EQ_U(looked, 7u);
    CHECK(urdos_proactive_f2_form((int)URDOS_CMD_AUTHENTICATE_ODD) == urdos_proactive_f2_form((int)URDOS_CMD_AUTHENTICATE));
    /* A command of no column (an applet's) keeps the form that announces the command. */
    CHECK(urdos_proactive_f2_form((int)URDOS_CMD_COUNT));
    /* And the status itself: the F2 forms for SET DATA and RETRIEVE DATA, the F1 forms for MANAGE SECURE CHANNEL. */
    fresh();
    profile();
    CHECK(issue_pli());
    CHECK_EQ_U(urdos_proactive_status(&card, (int)URDOS_CMD_RETRIEVE_DATA, 0x62F1u), 0x62F2u);
    CHECK_EQ_U(urdos_proactive_status(&card, (int)URDOS_CMD_SET_DATA, 0x63F1u), 0x63F2u);
    CHECK_EQ_U(urdos_proactive_status(&card, (int)URDOS_CMD_MANAGE_SECURE_CHANNEL, 0x62F1u), 0x62F1u);
    CHECK_EQ_U(urdos_proactive_status(&card, (int)URDOS_CMD_MANAGE_SECURE_CHANNEL, 0x63F1u), 0x63F1u);
    CHECK_EQ_U(urdos_proactive_status(&card, (int)URDOS_CMD_AUTHENTICATE, 0x63F1u), 0x63F1u);
    printf("proactive: the F2 forms of '62 F1' and '63 F1' only where the command's column of Table 10.16 has them (A132)\n");
}

void test_proactive(void)
{
    test_f2_by_column();
    test_issue();
    test_announce();
    test_announce_with_data_objects();
    test_fetch();
    test_response();
    test_not_understood();
    test_response_without_session();
    test_patience();
    test_numbers();
}
