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
 * UrdOS tests: the toolkit runtime (core/src/toolkit.c). A test application asks for the three events
 * of SGP.32 v1.3 Annex A.2 Table 30, owns timers 1 and 2, and issues what a test queues for it.
 * TS 102 223 v18.3 clauses 5.2, 6.4.7, 6.4.15, 6.4.16, 6.4.21, 7.4 and 7.5.
 */
#include <string.h>

#include "check.h"
#include "internal.h"
#include "urdos/cat.h"
#include "support.h"

#define USIM "A0000000871002FF49FF0589"
#define APP 0x10u
#define OTHER 0x11u
#define MAXIMAL TEST_MAXIMAL_PROFILE

/* What the test application saw, and what it is to issue at its next turn. */
static struct {
    unsigned profiles;
    unsigned outcomes;
    uint8_t outcome_kind;
    uint8_t outcome_type;
    uint8_t outcome_general;
    bool had_response;
    uint8_t response[64];
    uint16_t response_len;
    unsigned events;
    uint8_t event;
    uint8_t event_objects[32];
    uint16_t event_len;
    urdos_sw event_answer;
    unsigned timers_fired;
    uint8_t timer;
    uint8_t timer_value[3];
    urdos_sw timer_answer;
    unsigned turns;
    /* 0: nothing; else the command to issue at the next turn. */
    uint8_t want;
    uint8_t want_qualifier;
    uint8_t want_timer;
    uint32_t want_seconds;
    bool issued;
} seen;

static void on_profile(urdos_card *c)
{
    (void)c;
    seen.profiles++;
}

static void on_outcome(urdos_card *c, const uint8_t *response, uint16_t len)
{
    seen.outcomes++;
    seen.outcome_kind = c->proactive.outcome.kind;
    seen.outcome_type = c->proactive.outcome.type;
    seen.outcome_general = c->proactive.outcome.general;
    seen.had_response = response != NULL;
    seen.response_len = (len > sizeof(seen.response)) ? (uint16_t)sizeof(seen.response) : len;
    if (response != NULL) {
        memcpy(seen.response, response, seen.response_len);
    }
}

static urdos_sw on_event(urdos_card *c, uint8_t event, const uint8_t *objects, uint16_t len)
{
    (void)c;
    seen.events++;
    seen.event = event;
    seen.event_len = (len > sizeof(seen.event_objects)) ? (uint16_t)sizeof(seen.event_objects) : len;
    memcpy(seen.event_objects, objects, seen.event_len);
    return seen.event_answer;
}

static urdos_sw on_timer(urdos_card *c, uint8_t timer, const uint8_t value[3])
{
    (void)c;
    seen.timers_fired++;
    seen.timer = timer;
    memcpy(seen.timer_value, value, 3);
    return seen.timer_answer;
}

static void run_app(urdos_card *c)
{
    seen.turns++;
    switch (seen.want) {
    case URDOS_CAT_TIMER_MANAGEMENT:
        seen.issued = urdos_cat_timer(c, APP, seen.want_qualifier, seen.want_timer, seen.want_seconds);
        break;
    case URDOS_CAT_PROVIDE_LOCAL_INFORMATION:
        seen.issued = urdos_cat_provide_local_information(c, APP, seen.want_qualifier);
        break;
    case URDOS_CAT_REFRESH:
        seen.issued = urdos_cat_refresh(c, APP, seen.want_qualifier);
        break;
    default:
        return;
    }
    seen.want = 0;
}

static const uint8_t APP_EVENTS[] = { 0x03, 0x09, 0x0A };
static const urdos_toolkit_application test_app = {
    APP, APP_EVENTS, sizeof(APP_EVENTS), 0x03u, on_profile, on_outcome, on_event, on_timer, run_app, NULL,
    NULL,
};

/* A second application, which only takes its turns: the order of the turns. */
static unsigned other_turns;
static void run_other(urdos_card *c)
{
    (void)c;
    other_turns++;
}
static const urdos_toolkit_application other_app = { OTHER, NULL, 0u, 0u, NULL, NULL, NULL, NULL, run_other, NULL, NULL };

static const urdos_toolkit_application *const one_app[] = { &test_app, NULL };
static const urdos_toolkit_application *const two_apps[] = { &test_app, &other_app, NULL };
static const urdos_toolkit_application *const *default_apps;

static void start(const urdos_toolkit_application *const *apps)
{
    if (default_apps == NULL) {
        default_apps = urdos_toolkit_applications;
    }
    memset(&seen, 0, sizeof(seen));
    seen.event_answer = URDOS_SW_OK;
    seen.timer_answer = URDOS_SW_OK;
    other_turns = 0;
    urdos_toolkit_applications = apps;
    fresh();
}

static void finish(void)
{
    urdos_toolkit_applications = default_apps;
}

/* After the maximal profile the list of the three events is owed and goes out: FETCH it, answer it. */
static void listed(void)
{
    CHECK_EQ_U(run_hex(MAXIMAL), 0x9110);
    CHECK_EQ_U(run_hex("80 12 00 00 10"), 0x9000);
    CHECK(data_is("D00E81030105008202818299030309 0A"));
    CHECK_EQ_U(run_hex("80 14 00 00 0C 81 03 01 05 00 82 02 82 81 83 01 00"), 0x9000);
}

/* ---- clause 6.4.16: the event list ---- */
static void test_event_list(void)
{
    /* No application: nothing to ask for, nothing issued. */
    start(default_apps != NULL ? default_apps : urdos_toolkit_applications);
    CHECK_EQ_U(run_hex(MAXIMAL), 0x9000);
    CHECK_EQ_U(card.toolkit.asked, 0);
    finish();

    start(one_app);
    listed();
    CHECK_EQ_U(seen.profiles, 1);
    CHECK_EQ_U(card.toolkit.registered, (1u << 3) | (1u << 9) | (1u << 10));
    /* The runtime's own command: the application hears nothing of its end. */
    CHECK_EQ_U(seen.outcomes, 0);
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9000);
    finish();

    /* Only the events the profile offers (bytes 5 and 6), and only when it offers SET UP EVENT LIST (byte 5 bit 1). */
    start(one_app);
    CHECK_EQ_U(run_hex("80 10 00 00 06 00 00 00 00 01 04"), 0x910E);
    CHECK_EQ_U(run_hex("80 12 00 00 0E"), 0x9000);
    CHECK(data_is("D00C810301050082028182990109"));
    finish();
    /* Each event is held to its own bit: without byte 6 bit 3 the list leaves Data available out. */
    start(one_app);
    CHECK_EQ_U(run_hex("80 10 00 00 06 00 00 00 00 11 08"), 0x910F);
    CHECK_EQ_U(run_hex("80 12 00 00 0F"), 0x9000);
    CHECK(data_is("D00D8103010500820281829902030A"));
    finish();
    /*
     * The card's reading of a shorter profile: it offers nothing of the bytes it leaves
     * out, whatever the longer one before it said there. Clause 5.1 has the profile state
     * the facilities the terminal supports and the terminal send it again when they
     * change; neither it nor clause 5.2 says what a byte the profile does not carry means.
     */
    start(one_app);
    listed();
    CHECK_EQ_U(run_hex("80 10 00 00 04 FF FF FF FF"), 0x9000);
    CHECK(!card.toolkit.list_owed);
    CHECK_EQ_U(card.toolkit.asked, 0);
    finish();
    start(one_app);
    CHECK_EQ_U(run_hex("80 10 00 00 06 00 00 00 00 10 0C"), 0x9000);
    CHECK_EQ_U(card.toolkit.asked, (1u << 3) | (1u << 9) | (1u << 10));
    CHECK(!card.toolkit.list_owed);
    CHECK_EQ_U(run_hex("80 C2 00 00 0C D6 0A 99 01 03 82 02 82 81 9B 01 00"), 0x9000);
    CHECK_EQ_U(seen.events, 0);
    finish();

    /* A terminal that does not take the list: no event is registered (clause 6.4.16, "beyond terminal's capabilities"). */
    start(one_app);
    CHECK_EQ_U(run_hex(MAXIMAL), 0x9110);
    CHECK_EQ_U(run_hex("80 12 00 00 10"), 0x9000);
    CHECK_EQ_U(run_hex("80 14 00 00 0C 81 03 01 05 00 82 02 82 81 83 01 30"), 0x9000);
    CHECK_EQ_U(card.toolkit.registered, 0);
    CHECK_EQ_U(run_hex("80 C2 00 00 0C D6 0A 99 01 03 82 02 82 81 9B 01 00"), 0x9000);
    CHECK_EQ_U(seen.events, 0);
    finish();

    /* A second TERMINAL PROFILE is a new CAT session of the terminal: the list is owed again, and nothing is registered meanwhile. */
    start(one_app);
    listed();
    CHECK_EQ_U(run_hex(MAXIMAL), 0x9110);
    CHECK_EQ_U(card.toolkit.registered, 0);
    CHECK_EQ_U(seen.profiles, 2);
    finish();

    /* A TERMINAL PROFILE while the slot is taken owes the list: it goes out when the slot is free. */
    start(one_app);
    listed();
    seen.want = URDOS_CAT_PROVIDE_LOCAL_INFORMATION;
    seen.want_qualifier = 0x00;
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x910B);
    CHECK_EQ_U(run_hex(MAXIMAL), 0x910B);
    CHECK(card.toolkit.list_owed);
    CHECK_EQ_U(run_hex("80 12 00 00 0B"), 0x9000);
    CHECK_EQ_U(run_hex("80 14 00 00 0C 81 03 02 26 00 82 02 82 81 83 01 00"), 0x9110);
    CHECK(!card.toolkit.list_owed);
    CHECK_EQ_U(run_hex("80 12 00 00 10"), 0x9000);
    CHECK(data_is("D00E81030305008202818299030309 0A"));
    finish();
}

/* ---- clause 7.5: event downloads ---- */
static void test_events(void)
{
    start(one_app);
    listed();
    /* Location status, with Location information: to the application that asked, with the objects after the Event list. */
    CHECK_EQ_U(run_hex("80 C2 00 00 15 D6 13 99 01 03 82 02 82 81 9B 01 00 93 07 00F110 0001 0002"), 0x9000);
    CHECK_EQ_U(seen.events, 1);
    CHECK_EQ_U(seen.event, 0x03);
    CHECK_EQ_U(seen.event_len, 4 + 3 + 9);
    CHECK(memcmp(seen.event_objects, "\x82\x02\x82\x81\x9B\x01\x00", 7) == 0);
    /* Data available as a polling terminal sends it: the tags without their flag. */
    CHECK_EQ_U(run_hex("80 C2 00 00 10 D6 0E 19 01 09 02 02 82 81 38 02 81 00 37 01 10"), 0x9000);
    CHECK_EQ_U(seen.events, 2);
    CHECK_EQ_U(seen.event, 0x09);
    /* An application that needs the slot for it while the slot is taken: '93 00', and the terminal sends it again. */
    seen.event_answer = URDOS_SW_TOOLKIT_BUSY;
    CHECK_EQ_U(run_hex("80 C2 00 00 0D D6 0B 99 01 0A 82 02 82 81 B8 02 81 05"), 0x9300);
    seen.event_answer = URDOS_SW_OK;
    CHECK_EQ_U(seen.events, 3);
    /* What nobody asked for, or what cannot be read, is a report nobody takes. */
    CHECK_EQ_U(run_hex("80 C2 00 00 0C D6 0A 99 01 04 82 02 82 81 9B 01 00"), 0x9000);
    CHECK_EQ_U(run_hex("80 C2 00 00 0D D6 0B 99 02 03 09 82 02 82 81 9B 01 00"), 0x9000);
    CHECK_EQ_U(run_hex("80 C2 00 00 08 D6 06 82 02 82 81 99 00"), 0x9000);
    CHECK_EQ_U(run_hex("80 C2 00 00 03 D6 01 99"), 0x9000);
    CHECK_EQ_U(run_hex("80 C2 00 00 02 D6 00"), 0x9000);
    CHECK_EQ_U(run_hex("80 C2 00 00 0C D6 0A 99 01 23 82 02 82 81 9B 01 00"), 0x9000);
    /* The Event list has to come first: a Location status object of one byte in its place is no event. */
    CHECK_EQ_U(run_hex("80 C2 00 00 0C D6 0A 9B 01 03 82 02 82 81 99 01 03"), 0x9000);
    CHECK_EQ_U(seen.events, 3);
    /*
     * An Event list in the three-byte format ('7F 80 19') is the Event list (TS
     * 101 220 v19 clause 7.1.1.0, row A123); one of a value above '00 7E' is not.
     */
    CHECK_EQ_U(run_hex("80 C2 00 00 0E D6 0C 7F 80 19 01 03 82 02 82 81 9B 01 00"), 0x9000);
    CHECK_EQ_U(seen.events, 4);
    CHECK_EQ_U(seen.event, 0x03);
    CHECK_EQ_U(run_hex("80 C2 00 00 0E D6 0C 7F 80 99 01 03 82 02 82 81 9B 01 00"), 0x9000);
    CHECK_EQ_U(seen.events, 4);
    finish();
}

/* ---- clauses 6.4.21 and 7.4: timers ---- */
static void test_timers(void)
{
    start(one_app);
    listed();
    /* Start timer 1 for one second: the Timer value as the TP-Service-Centre-Time-Stamp codes hour, minute, second. */
    seen.want = URDOS_CAT_TIMER_MANAGEMENT;
    seen.want_qualifier = 0x00;
    seen.want_timer = 1;
    seen.want_seconds = 1;
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9113);
    CHECK(seen.issued);
    CHECK_EQ_U(run_hex("80 12 00 00 13"), 0x9000);
    CHECK(data_is("D0118103022700820281 82A40101A503000010"));
    /* As a polling terminal answers: the timer's identifier back. */
    CHECK_EQ_U(run_hex("80 14 00 00 0F 81 03 02 27 00 82 02 82 81 83 01 00 24 01 01"), 0x9000);
    CHECK_EQ_U(seen.outcomes, 1);
    CHECK_EQ_U(seen.outcome_kind, URDOS_OUTCOME_ANSWERED);
    CHECK_EQ_U(seen.outcome_type, URDOS_CAT_TIMER_MANAGEMENT);
    CHECK(seen.had_response);
    CHECK_EQ_U(seen.response_len, 15);
    /* 1 h 1 min 1 s, and 24 h, the longest; 0 s and more than 24 h are no duration. */
    {
        static const struct {
            uint32_t seconds;
            const char *value;
        } durations[] = { { 3661u, "101010" }, { 86400u, "420000" }, { 59u, "000095" }, { 600u, "000100" } };
        unsigned i;

        for (i = 0; i < sizeof(durations) / sizeof(durations[0]); i++) {
            char hex[64];

            seen.want = URDOS_CAT_TIMER_MANAGEMENT;
            seen.want_qualifier = 0x00;
            seen.want_timer = 2;
            seen.want_seconds = durations[i].seconds;
            CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9113);
            CHECK_EQ_U(run_hex("80 12 00 00 13"), 0x9000);
            CHECK_EQ_U(out_len, 0x13 + 2);
            snprintf(hex, sizeof(hex), "%02X%02X%02X", out[16], out[17], out[18]);
            CHECK(strcmp(hex, durations[i].value) == 0);
            CHECK_EQ_U(out[13], 0x02);
            snprintf(hex, sizeof(hex), "80 14 00 00 0C 81 03 %02X 27 00 82 02 82 81 83 01 00", out[4]);
            CHECK_EQ_U(run_hex(hex), 0x9000);
        }
    }
    seen.want_seconds = 0;
    CHECK(!urdos_cat_timer(&card, APP, 0x00, 1, 0u));
    CHECK(!urdos_cat_timer(&card, APP, 0x00, 1, 86401u));
    /* Only a timer the application owns, of '01' to '08'; and a known action. */
    CHECK(!urdos_cat_timer(&card, APP, 0x00, 3, 10u));
    CHECK(!urdos_cat_timer(&card, APP, 0x00, 0, 10u));
    CHECK(!urdos_cat_timer(&card, APP, 0x00, 9, 10u));
    CHECK(!urdos_cat_timer(&card, APP, 0x03, 1, 10u));
    CHECK(!urdos_cat_timer(&card, 0x77, 0x00, 1, 10u));
    /* Deactivate and get the value: the identifier alone. */
    CHECK(urdos_cat_timer(&card, APP, 0x01, 1, 0u));
    CHECK_EQ_U(card.proactive.len, 14);
    CHECK(memcmp(&card.proactive.command[5], "\x27\x01", 2) == 0);
    finish();

    /*
     * The profile has to offer them: byte 8 bit 1 for start and deactivate, bit 2
     * for the value, and for a start the Timer expiration envelope, byte 1 bit 6.
     */
    start(one_app);
    CHECK_EQ_U(run_hex("80 10 00 00 08 00 00 00 00 00 00 00 01"), 0x9000);
    CHECK(!urdos_cat_timer(&card, APP, 0x02, 1, 0u));
    CHECK(!urdos_cat_timer(&card, APP, 0x00, 1, 5u));
    CHECK(urdos_cat_timer(&card, APP, 0x01, 1, 0u));
    finish();
    start(one_app);
    CHECK_EQ_U(run_hex("80 10 00 00 08 20 00 00 00 00 00 00 01"), 0x9000);
    CHECK(urdos_cat_timer(&card, APP, 0x00, 1, 5u));
    finish();
    start(one_app);
    CHECK_EQ_U(run_hex("80 10 00 00 08 00 00 00 00 00 00 00 02"), 0x9000);
    CHECK(!urdos_cat_timer(&card, APP, 0x00, 1, 5u));
    CHECK(urdos_cat_timer(&card, APP, 0x02, 1, 0u));
    finish();

    /* ENVELOPE (TIMER EXPIRATION): to the owner of the timer, with its value. */
    start(one_app);
    listed();
    CHECK_EQ_U(run_hex("80 C2 00 00 0E D7 0C 82 02 82 81 A4 01 02 A5 03 00 00 50"), 0x9000);
    CHECK_EQ_U(seen.timers_fired, 1);
    CHECK_EQ_U(seen.timer, 2);
    CHECK(memcmp(seen.timer_value, "\x00\x00\x50", 3) == 0);
    /* As a polling terminal sends it: the tags without their flag. */
    CHECK_EQ_U(run_hex("80 C2 00 00 0E D7 0C 02 02 82 81 24 01 01 25 03 00 00 10"), 0x9000);
    CHECK_EQ_U(seen.timers_fired, 2);
    seen.timer_answer = URDOS_SW_TOOLKIT_BUSY;
    CHECK_EQ_U(run_hex("80 C2 00 00 0E D7 0C 82 02 82 81 A4 01 01 A5 03 00 00 10"), 0x9300);
    seen.timer_answer = URDOS_SW_OK;
    /* A timer nobody owns, one of no number, one without its value: a report nobody takes. */
    CHECK_EQ_U(run_hex("80 C2 00 00 0E D7 0C 82 02 82 81 A4 01 03 A5 03 00 00 10"), 0x9000);
    CHECK_EQ_U(run_hex("80 C2 00 00 0E D7 0C 82 02 82 81 A4 01 09 A5 03 00 00 10"), 0x9000);
    CHECK_EQ_U(run_hex("80 C2 00 00 09 D7 07 82 02 82 81 A4 01 01"), 0x9000);
    CHECK_EQ_U(run_hex("80 C2 00 00 0D D7 0B 82 02 82 81 A4 01 01 A5 02 00 10"), 0x9000);
    CHECK_EQ_U(seen.timers_fired, 3);
    /* The first of two Timer identifiers counts (TS 102 223 v18.3 clause 6.10.5). */
    CHECK_EQ_U(run_hex("80 C2 00 00 11 D7 0F 82 02 82 81 A4 01 02 A4 01 01 A5 03 00 00 10"), 0x9000);
    CHECK_EQ_U(seen.timers_fired, 4);
    CHECK_EQ_U(seen.timer, 2);
    finish();
}

/* ---- clause 6.4.15: PROVIDE LOCAL INFORMATION ---- */
static void test_local_information(void)
{
    start(one_app);
    listed();
    seen.want = URDOS_CAT_PROVIDE_LOCAL_INFORMATION;
    seen.want_qualifier = 0x03;
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x910B);
    CHECK_EQ_U(run_hex("80 12 00 00 0B"), 0x9000);
    CHECK(data_is("D009810302260382028182"));
    /* The answer's objects reach the application: the date, time and time zone of clause 8.39. */
    CHECK_EQ_U(run_hex("80 14 00 00 15 81 03 02 26 03 82 02 82 81 83 01 00 26 07 52 11 42 80 00 00 FF"), 0x9000);
    CHECK(seen.had_response);
    CHECK_EQ_U(seen.response[12], 0x26);
    CHECK_EQ_U(seen.response[13], 0x07);
    /* Only the qualifiers of Table 30, each with its bit of the profile (byte 4 bit 7; byte 8 bit 3). */
    CHECK(!urdos_cat_provide_local_information(&card, APP, 0x02));
    CHECK(!urdos_cat_provide_local_information(&card, APP, 0x06));
    CHECK(!urdos_cat_provide_local_information(&card, 0x77, 0x00));
    CHECK(urdos_cat_provide_local_information(&card, APP, 0x01));
    finish();
    start(one_app);
    CHECK_EQ_U(run_hex("80 10 00 00 04 00 00 00 40"), 0x9000);
    CHECK(!urdos_cat_provide_local_information(&card, APP, 0x03));
    CHECK(urdos_cat_provide_local_information(&card, APP, 0x00));
    finish();
    start(one_app);
    CHECK_EQ_U(run_hex("80 10 00 00 08 00 00 00 00 00 00 00 04"), 0x9000);
    CHECK(!urdos_cat_provide_local_information(&card, APP, 0x01));
    CHECK(urdos_cat_provide_local_information(&card, APP, 0x03));
    finish();
}

/* ---- clause 6.4.7: REFRESH ---- */
static void test_refresh(void)
{
    start(one_app);
    CHECK_EQ_U(run_hex("80 AA 00 00 07 A9 05 80 03 01 3C FF"), 0x9000);
    listed();
    /* eUICC Profile State Change, performed: no proactive session before the next TERMINAL PROFILE, and no event list. */
    seen.want = URDOS_CAT_REFRESH;
    seen.want_qualifier = 0x09;
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x910B);
    CHECK_EQ_U(run_hex("80 12 00 00 0B"), 0x9000);
    CHECK(data_is("D009810302010982028182"));
    CHECK_EQ_U(run_hex("80 14 00 00 0C 81 03 02 01 09 82 02 82 81 83 01 00"), 0x9000);
    CHECK(!card.terminal.profile_received);
    CHECK_EQ_U(card.terminal.profile_len, 0);
    CHECK_EQ_U(card.terminal.profile[0], 0);
    CHECK(card.terminal.capability_received && card.terminal.has_power_supply);
    CHECK_EQ_U(card.toolkit.registered, 0);
    CHECK_EQ_U(seen.outcomes, 1);
    CHECK(!urdos_cat_provide_local_information(&card, APP, 0x00));
    CHECK_EQ_U(run_hex("80 C2 00 00 0C D6 0A 99 01 03 82 02 82 81 9B 01 00"), 0x9000);
    CHECK_EQ_U(seen.events, 0);
    /* The next TERMINAL PROFILE opens the toolkit again, and the list is owed. */
    CHECK_EQ_U(run_hex(MAXIMAL), 0x9110);
    finish();

    /* Refused by the terminal: the session goes on. */
    start(one_app);
    listed();
    seen.want = URDOS_CAT_REFRESH;
    seen.want_qualifier = 0x09;
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x910B);
    CHECK_EQ_U(run_hex("80 12 00 00 0B"), 0x9000);
    CHECK_EQ_U(run_hex("80 14 00 00 0D 81 03 02 01 09 82 02 82 81 83 02 20 02"), 0x9000);
    CHECK(card.terminal.profile_received);
    CHECK_EQ_U(card.toolkit.registered, (1u << 3) | (1u << 9) | (1u << 10));
    finish();

    /* UICC Reset: the reset is the answer (no TERMINAL RESPONSE comes); after it a new card session. */
    start(one_app);
    listed();
    seen.want = URDOS_CAT_REFRESH;
    seen.want_qualifier = 0x04;
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x910B);
    CHECK_EQ_U(run_hex("80 12 00 00 0B"), 0x9000);
    CHECK(data_is("D009810302010482028182"));
    urdos_card_reset(&card);
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_IDLE);
    CHECK(!card.terminal.profile_received);
    CHECK_EQ_U(card.toolkit.registered, 0);
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9000);
    finish();

    /* The two modes of Table 30 only; byte 3 bit 8, and byte 34 bit 6 for the second. */
    start(one_app);
    listed();
    CHECK(!urdos_cat_refresh(&card, APP, 0x00));
    CHECK(!urdos_cat_refresh(&card, APP, 0x01));
    CHECK(!urdos_cat_refresh(&card, 0x77, 0x04));
    finish();
    start(one_app);
    CHECK_EQ_U(run_hex("80 10 00 00 03 00 00 80"), 0x9000);
    CHECK(!urdos_cat_refresh(&card, APP, 0x09));
    CHECK(urdos_cat_refresh(&card, APP, 0x04));
    finish();
    start(one_app);
    {
        uint8_t profile[5 + 34];

        memset(profile, 0, sizeof(profile));
        memcpy(profile, "\x80\x10\x00\x00\x22", 5);
        profile[5 + 2] = 0x80;  /* byte 3 bit 8 */
        profile[5 + 33] = 0x20; /* byte 34 bit 6 */
        CHECK_EQ_U(run(profile, sizeof(profile)), 0x9000);
    }
    CHECK(urdos_cat_refresh(&card, APP, 0x09));
    finish();
    /* Byte 34 bit 6 alone offers no REFRESH: byte 3 bit 8 is REFRESH itself. */
    start(one_app);
    {
        uint8_t profile[5 + 34];

        memset(profile, 0, sizeof(profile));
        memcpy(profile, "\x80\x10\x00\x00\x22", 5);
        profile[5 + 33] = 0x20;
        CHECK_EQ_U(run(profile, sizeof(profile)), 0x9000);
    }
    CHECK(!urdos_cat_refresh(&card, APP, 0x09));
    CHECK(!urdos_cat_refresh(&card, APP, 0x04));
    finish();
}

/* ---- the turns, the outcomes that come late, and the commit ---- */
static void test_turns(void)
{
    unsigned i;

    /* Two applications both take a turn after every command while the slot is free, one after the other. */
    start(two_apps);
    listed();
    for (i = 0; i < 4; i++) {
        unsigned mine = seen.turns;
        unsigned others = other_turns;

        CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9000);
        CHECK_EQ_U(seen.turns, mine + 1u);
        CHECK_EQ_U(other_turns, others + 1u);
    }
    finish();

    /* A command never answered: its owner hears so when the card stops waiting. */
    start(one_app);
    listed();
    seen.want = URDOS_CAT_PROVIDE_LOCAL_INFORMATION;
    seen.want_qualifier = 0x00;
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x910B);
    CHECK_EQ_U(run_hex("80 12 00 00 0B"), 0x9000);
    for (i = 0; i < URDOS_PROACTIVE_PATIENCE; i++) {
        (void)run_hex("80 F2 00 0C 00");
    }
    CHECK_EQ_U(seen.outcomes, 1);
    CHECK_EQ_U(seen.outcome_kind, URDOS_OUTCOME_UNANSWERED);
    CHECK(!seen.had_response);
    /* One not understood: the owner hears that, without the response. */
    seen.want = URDOS_CAT_PROVIDE_LOCAL_INFORMATION;
    seen.want_qualifier = 0x00;
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x910B);
    CHECK_EQ_U(run_hex("80 12 00 00 0B"), 0x9000);
    CHECK_EQ_U(run_hex("80 14 00 00 0C 81 03 03 26 01 82 02 82 81 83 01 00"), 0x6F00);
    CHECK_EQ_U(seen.outcomes, 2);
    CHECK_EQ_U(seen.outcome_kind, URDOS_OUTCOME_NOT_UNDERSTOOD);
    CHECK(!seen.had_response);
    finish();

    /* A command whose commit fails did not happen, and neither did what it did to the session: here the wait it counted. */
    memset(&seen, 0, sizeof(seen));
    if (default_apps == NULL) {
        default_apps = urdos_toolkit_applications;
    }
    urdos_toolkit_applications = one_app;
    fresh_on(TEST_ON_STORE_PAGE, 0u);
    CHECK_EQ_U(run_hex(MAXIMAL), 0x9110);
    CHECK_EQ_U(run_hex("80 12 00 00 10"), 0x9000);
    CHECK_EQ_U(card.proactive.waited, 0);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(card.proactive.waited, 1);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0C"), 0x9000);
    card_flash.refuse_from = card_flash.ops + 1u;
    CHECK_EQ_U(run_hex("00 DC 00 03 04 DDCCBBAA"), 0x6400);
    card_flash.refuse_from = 0u;
    CHECK_EQ_U(card.proactive.waited, 2);
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_FETCHED);
    CHECK_EQ_U(run_hex("80 14 00 00 0C 81 03 01 05 00 82 02 82 81 83 01 00"), 0x9000);
    CHECK_EQ_U(card.toolkit.registered, (1u << 3) | (1u << 9) | (1u << 10));
    /*
     * The card's wait ends in a command whose commit fails: the command did not happen, so the wait did
     * not end, and its owner hears of nothing yet.
     */
    seen.want = URDOS_CAT_PROVIDE_LOCAL_INFORMATION;
    seen.want_qualifier = 0x00;
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x910B);
    CHECK_EQ_U(run_hex("80 12 00 00 0B"), 0x9000);
    for (i = 0; i + 1u < URDOS_PROACTIVE_PATIENCE; i++) {
        (void)run_hex("80 F2 00 0C 00");
    }
    CHECK_EQ_U(card.proactive.waited, URDOS_PROACTIVE_PATIENCE - 1u);
    /* EF 6F0C of the USIM is still the current file: the update below is the command the wait ends in. */
    card_flash.refuse_from = card_flash.ops + 1u;
    CHECK_EQ_U(run_hex("00 DC 00 03 04 DDCCBBAA"), 0x6400);
    card_flash.refuse_from = 0u;
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_FETCHED);
    CHECK(!card.proactive.outcome_due);
    CHECK_EQ_U(seen.outcomes, 0);
    CHECK_EQ_U(card.proactive.waited, URDOS_PROACTIVE_PATIENCE - 1u);
    /* The next command that holds ends the wait, and the owner hears it then. */
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9000);
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_IDLE);
    CHECK_EQ_U(seen.outcomes, 1);
    CHECK_EQ_U(seen.outcome_kind, URDOS_OUTCOME_UNANSWERED);
    CHECK(!card_flash.violation);
    finish();
}

void test_toolkit(void)
{
    test_event_list();
    test_events();
    test_timers();
    test_local_information();
    test_refresh();
    test_turns();
}
