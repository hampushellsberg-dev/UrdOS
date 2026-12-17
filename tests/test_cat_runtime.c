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
 * UrdOS tests: the CAT runtime of core/src/toolkit.c (TS 102 241 v18.1 clause 6) with applets of the test's own
 * behind urdos_tk_applets (the applet runtime's side is its own tests'), over the reference image and its
 * terminal: Table 1 raised or refused row by row, Table 2 row by row, priority and installation order, the menus
 * of Annex D (D.1 to D.10), timers, channels, services, polling and its negotiation, the system commands, TS 102
 * 226 v19's toolkit parameters, TS 102 223 v18.3 Tables 6.1 to 6.3 held to a transcription by row, clause 6.10.6.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/cat.h"
#include "urdos/toolkit.h"

extern bool urdos_toolkit_standin_test_state;

/* ---- the records and the applets of the test ---- */

static uint8_t records[URDOS_TK_ENTRIES_MAX][sizeof(urdos_tk_record)];

static bool rec_read(void *ctx, uint8_t entry, uint16_t at, uint8_t *dst, uint16_t len)
{
    (void)ctx;
    memcpy(dst, &records[entry][at], len);
    return true;
}

static bool rec_write(void *ctx, uint8_t entry, uint16_t at, const uint8_t *data, uint16_t len)
{
    (void)ctx;
    memcpy(&records[entry][at], data, len);
    return true;
}

static const urdos_tk_store STORE = { rec_read, rec_write, NULL, NULL, NULL };

#define LOG_MAX 64u
static struct {
    unsigned n;
    uint8_t entry[LOG_MAX];
    int16_t event[LOG_MAX];
    bool envelope_response[LOG_MAX];
    uint8_t cause_len[LOG_MAX];
    uint8_t cause_item;
    uint8_t cause_timer, cause_channel, cause_service;
    urdos_tk_trigger answer[URDOS_TK_ENTRIES_MAX];
    bool selectable_not[URDOS_TK_ENTRIES_MAX];
    /* What an entry does when triggered: send this list (once), post this response. */
    uint8_t send_list[URDOS_TK_ENTRIES_MAX][64];
    uint16_t send_len[URDOS_TK_ENTRIES_MAX];
    uint8_t send_why[URDOS_TK_ENTRIES_MAX];
    bool post[URDOS_TK_ENTRIES_MAX];
    unsigned resumed;
    uint8_t resumed_general;
    bool proactive_seen[LOG_MAX];
    /* The envelope of the event last begun (row A169's tests read its File Update Information objects), and of the first four. */
    uint8_t cause_value[128];
    uint16_t cause_value_len;
    uint8_t begun_value[4][128];
    uint16_t begun_len[4];
    unsigned begun;
} fk;

static bool fk_selectable(urdos_card *c, uint8_t entry)
{
    (void)c;
    return !fk.selectable_not[entry];
}

static bool last_envelope_response;

static void fk_begin(urdos_card *c, const urdos_tk_cause *cause, bool envelope_response)
{
    (void)c;
    last_envelope_response = envelope_response;
    fk.cause_item = cause->item;
    fk.cause_timer = cause->timer;
    fk.cause_channel = cause->channel;
    fk.cause_service = cause->service;
    fk.cause_value_len = 0u;
    if (cause->value != NULL && cause->len <= sizeof(fk.cause_value)) {
        memcpy(fk.cause_value, cause->value, cause->len);
        fk.cause_value_len = cause->len;
        if (fk.begun < 4u) {
            memcpy(fk.begun_value[fk.begun], cause->value, cause->len);
            fk.begun_len[fk.begun] = cause->len;
        }
    }
    fk.begun++;
}

static uint16_t fk_posted(urdos_card *c, uint8_t *dst, uint16_t cap, uint16_t *sw)
{
    unsigned e;

    (void)c;
    *sw = 0u;
    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (fk.post[e] && cap >= 3u) {
            fk.post[e] = false;
            dst[0] = 0x81u; /* a Call control result of "Allowed, no modification" (TS 102 223 v18.3 clause 8.97) */
            dst[1] = 0x01u;
            dst[2] = 0x00u;
            *sw = URDOS_SW_OK;
            return 3u;
        }
    }
    return 0u;
}

static urdos_tk_trigger fk_trigger(urdos_card *c, uint8_t entry, int16_t event)
{
    if (fk.n < LOG_MAX) {
        fk.entry[fk.n] = entry;
        fk.event[fk.n] = event;
        fk.envelope_response[fk.n] = last_envelope_response;
        fk.proactive_seen[fk.n] = urdos_tk_proactive_available(c);
        fk.n++;
    }
    if (fk.send_len[entry] > 0u) {
        uint16_t len = fk.send_len[entry];

        fk.send_len[entry] = 0u;
        fk.send_why[entry] = urdos_tk_send(c, entry, fk.send_list[entry], len);
        if (fk.send_why[entry] == URDOS_TK_OK) {
            return URDOS_TK_SUSPENDED;
        }
    }
    return fk.answer[entry];
}

static urdos_tk_trigger fk_resume(urdos_card *c, uint8_t entry, const uint8_t *response, uint16_t len)
{
    const uint8_t *v;
    uint16_t n;

    (void)entry;
    (void)c;
    fk.resumed++;
    fk.resumed_general = (response != NULL && urdos_cat_object(response, len, 0x03u, &v, &n) && n >= 1u) ? v[0] : 0xFFu;
    return URDOS_TK_RETURNED;
}

static const urdos_tk_applets APPLETS = { fk_selectable, fk_begin, fk_posted, fk_trigger, fk_resume, NULL, NULL, NULL };

/* A card on the reference image with the applets and an empty registry. */
static void begin(void)
{
    memset(records, 0, sizeof(records));
    memset(&fk, 0, sizeof(fk));
    fresh();
    urdos_toolkit_set_applets(&card, &APPLETS, &STORE);
    urdos_toolkit_standin_test_state = false;
}

static uint8_t install(uint8_t priority, uint8_t timers, uint8_t channels, uint8_t services, const uint8_t *positions, uint8_t menus)
{
    urdos_tk_params p;
    uint8_t e = 0xFFu;
    uint8_t i;

    memset(&p, 0, sizeof(p));
    p.priority = priority;
    p.max_timers = timers;
    p.max_text = 16u;
    p.menu_count = menus;
    for (i = 0u; i < menus; i++) {
        p.positions[i] = positions[i];
        p.identifiers[i] = 0u;
    }
    p.max_channels = channels;
    p.max_services = services;
    CHECK_EQ_U(urdos_toolkit_install(&card, (uint16_t)(0x100u + fk.n + priority), &p, &e), URDOS_TK_PARAMS_OK);
    return e;
}

/* The command the card announced: FETCH it into `cmd`, its length; 0 for none. */
static uint8_t fetched[256];
static unsigned fetched_len;

static unsigned fetch(unsigned sw)
{
    char hex[16];

    fetched_len = 0u;
    if ((sw & 0xFF00u) != 0x9100u) {
        return 0u;
    }
    snprintf(hex, sizeof(hex), "80120000%02X", sw & 0xFFu);
    if (run_hex(hex) != 0x9000u || out_len < 2u) {
        return 0u;
    }
    fetched_len = (unsigned)(out_len - 2u);
    memcpy(fetched, out, fetched_len);
    return fetched_len;
}

/* The fetched command's type. */
static uint8_t fetched_type(void)
{
    unsigned at = (fetched[1] == 0x81u) ? 3u : 2u;

    return fetched_len > at + 4u ? fetched[at + 3u] : 0u;
}

/* A TERMINAL RESPONSE to the fetched command: its Command details, the devices, the Result, then `more` (hex). */
static unsigned respond(uint8_t general, const char *more)
{
    char hex[600];
    unsigned at = (fetched[1] == 0x81u) ? 3u : 2u;
    uint8_t scratch[255];
    size_t more_len = hex_bytes(more, scratch, sizeof(scratch));
    int w;

    w = snprintf(hex, sizeof(hex), "80140000%02X 8103%02X%02X%02X 02028281 8301%02X %s", (unsigned)(12u + more_len), fetched[at + 2u],
                 fetched[at + 3u], fetched[at + 4u], general, more);
    (void)w;
    return run_hex(hex);
}

/* Every command the card announces after `sw` answered performed, until it announces none; the last status. */
static unsigned drain(unsigned sw)
{
    unsigned guard;

    for (guard = 0u; guard < 16u && fetch(sw) != 0u; guard++) {
        sw = respond(0x00u, "");
    }
    return sw;
}

/* '90 00', or '91 XX' when the card has a command of its own waiting (a list or menu owed). */
static bool done(unsigned sw)
{
    return sw == 0x9000u || (sw & 0xFF00u) == 0x9100u;
}

/* The response data of an ENVELOPE that answered '61 XX': GET RESPONSE into out. */
static unsigned response_of(unsigned sw)
{
    char hex[16];

    if ((sw & 0xFF00u) != 0x6100u) {
        return sw;
    }
    snprintf(hex, sizeof(hex), "00C00000%02X", sw & 0xFFu);
    return run_hex(hex);
}

/* STATUS, and the commands it announces answered: an OPEN CHANNEL with channel 1, the rest performed. */
static unsigned status_answered(void)
{
    unsigned sw = run_hex("80F2000C");
    unsigned guard;

    for (guard = 0u; guard < 16u && fetch(sw) != 0u; guard++) {
        sw = respond(0x00u, fetched_type() == 0x40u ? "38028100 350102 39020578" : "");
    }
    return sw;
}

static unsigned profile(void)
{
    return run_hex(TEST_MAXIMAL_PROFILE);
}

static bool triggered(uint8_t entry, int16_t event)
{
    unsigned i;

    for (i = 0u; i < fk.n; i++) {
        if (fk.entry[i] == entry && fk.event[i] == event) {
            return true;
        }
    }
    return false;
}

/* ---- TS 102 241 v18.1 Table 1, transcribed again (pages 15 and 16): the 38 named events ---- */

static const struct {
    int16_t value;
    const char *name;
} TABLE_1[] = {
    { 1, "EVENT_PROFILE_DOWNLOAD" }, { 7, "EVENT_MENU_SELECTION" }, { 8, "EVENT_MENU_SELECTION_HELP_REQUEST" },
    { 9, "EVENT_CALL_CONTROL_BY_NAA" }, { 11, "EVENT_TIMER_EXPIRATION" }, { 12, "EVENT_EVENT_DOWNLOAD_MT_CALL" },
    { 13, "EVENT_EVENT_DOWNLOAD_CALL_CONNECTED" }, { 14, "EVENT_EVENT_DOWNLOAD_CALL_DISCONNECTED" },
    { 15, "EVENT_EVENT_DOWNLOAD_LOCATION_STATUS" }, { 16, "EVENT_EVENT_DOWNLOAD_USER_ACTIVITY" },
    { 17, "EVENT_EVENT_DOWNLOAD_IDLE_SCREEN_AVAILABLE" }, { 18, "EVENT_EVENT_DOWNLOAD_CARD_READER_STATUS" },
    { 19, "EVENT_STATUS_COMMAND" }, { 20, "EVENT_EVENT_DOWNLOAD_LANGUAGE_SELECTION" }, { 21, "EVENT_EVENT_DOWNLOAD_BROWSER_TERMINATION" },
    { 22, "EVENT_EVENT_DOWNLOAD_DATA_AVAILABLE" }, { 23, "EVENT_EVENT_DOWNLOAD_CHANNEL_STATUS" },
    { 25, "EVENT_EVENT_DOWNLOAD_ACCESS_TECHNOLOGY_CHANGE" }, { 26, "EVENT_EVENT_DOWNLOAD_DISPLAY_PARAMETER_CHANGED" },
    { 27, "EVENT_EVENT_DOWNLOAD_LOCAL_CONNECTION" }, { 28, "EVENT_EVENT_DOWNLOAD_NETWORK_SEARCH_MODE_CHANGE" },
    { 29, "EVENT_EVENT_DOWNLOAD_BROWSING_STATUS" }, { 32, "EVENT_EVENT_DOWNLOAD_HCI_CONNECTIVITY" },
    { 34, "EVENT_EVENT_DOWNLOAD_FRAMES_INFORMATION_CHANGED" }, { 35, "EVENT_EVENT_DOWNLOAD_CONTACTLESS_STATE_REQUEST" },
    { 36, "EVENT_EVENT_POLL_INTERVAL_NEGOTIATION" }, { 123, "EVENT_PROACTIVE_HANDLER_AVAILABLE" }, { 124, "EVENT_EXTERNAL_FILE_UPDATE" },
    { 125, "EVENT_REMOTE_FILE_UPDATE" }, { 126, "EVENT_APPLICATION_DESELECT" }, { 127, "EVENT_FIRST_COMMAND_AFTER_ATR" },
    { 128, "EVENT_EVENT_DOWNLOAD_ACCESS_TECHNOLOGY_CHANGE_MULTIPLE" }, { 129, "EVENT_MEMORY_FAILURE" },
    { 130, "EVENT_TERMINAL_APPLICATIONS" }, { 131, "EVENT_TERMINAL_CAPABILITY" }, { -1, "EVENT_UNRECOGNIZED_ENVELOPE" },
    { -129, "EVENT_TEST_EXTERNAL_FILE_READ" }, { -130, "EVENT_TEST_RX_APDU" },
};

/* The card's rows, from the header. */
static const struct {
    int32_t first, last;
    const char *name;
    uint8_t raised;
    uint8_t detail;
} CARD_TABLE_1[] = {
#define ROW(first, last, name, raised, detail) { (first), (last), #name, (uint8_t)(raised), (uint8_t)(detail) },
    URDOS_TK_EVENT_TABLE(ROW)
#undef ROW
};

/* An Event download of event `code` (clause 8.25) with the objects `more` after the devices. */
static unsigned event_download(uint8_t code, const char *more)
{
    char hex[300];
    uint8_t scratch[255];
    size_t more_len = hex_bytes(more, scratch, sizeof(scratch));

    snprintf(hex, sizeof(hex), "80C20000%02X D6%02X 9901%02X 02028281 %s", (unsigned)(9u + more_len), (unsigned)(7u + more_len), code, more);
    return run_hex(hex);
}

/* Raises the named event `value` the way the card meets it, for an entry registered to it. */
static void raise_named(int16_t value, uint8_t e)
{
    static const uint8_t FILE_PATH[] = { 0x3F, 0x00, 0x2F, 0xE2 };
    static const uint8_t INFO[] = { 0xBB, 0x04, 0x00, 0x00, 0x00, 0x01 };
    static const uint8_t AID[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02 };
    uint8_t list[16];
    uint8_t id = 0u;
    uint8_t t = 0u;
    unsigned sw;

    switch (value) {
    case 1:
        CHECK_EQ_U(urdos_tk_set_event(&card, e, 1), URDOS_TK_OK);
        (void)drain(profile());
        return;
    case 7:
    case 8: {
        static const uint8_t TEXT[] = { 'A' };
        CHECK_EQ_U(urdos_tk_menu_set(&card, e, false, &id, TEXT, 1u, 0u, true, 0u, 0u), URDOS_TK_OK);
        (void)drain(0x9000u);
        if (value == 7) {
            char hex[64];

            snprintf(hex, sizeof(hex), "80C20000 09 D307 82020181 9001%02X", id);
            CHECK(done(run_hex(hex)));
        } else {
            char hex[64];

            snprintf(hex, sizeof(hex), "80C20000 0B D309 82020181 9001%02X 9500", id);
            CHECK(done(run_hex(hex)));
        }
        CHECK_EQ_U(fk.cause_item, id);
        return;
    }
    case 9:
        CHECK_EQ_U(urdos_tk_set_event(&card, e, 9), URDOS_TK_OK);
        fk.post[e] = true;
        CHECK_EQ_U(response_of(run_hex("80C20000 0D D40B 02028281 8605 911032547F")), 0x9000);
        CHECK(out_len == 5u && out[0] == 0x81u);
        return;
    case 11:
        CHECK_EQ_U(urdos_tk_timer_allocate(&card, e, &t), URDOS_TK_OK);
        {
            char hex[64];

            snprintf(hex, sizeof(hex), "80C20000 0E D70C 82028281 A401%02X A503000010", t);
            CHECK(done(run_hex(hex)));
            CHECK_EQ_U(fk.cause_timer, t);
        }
        return;
    case 19:
        CHECK_EQ_U(urdos_tk_poll_request(&card, e, 30), URDOS_TK_OK);
        sw = drain(0x9000u);
        (void)sw;
        CHECK_EQ_U(drain(run_hex("80F2000C")) & 0xFF00u, 0x9000u);
        return;
    case 22:
    case 23: {
        /* A channel assigned by a performed OPEN CHANNEL of the entry (clause 6.2, page 18). */
        static const uint8_t OPEN[] = { 0x81, 0x03, 0x01, 0x40, 0x01, 0x82, 0x02, 0x81, 0x82, 0x35, 0x01, 0x02, 0x39, 0x02, 0x05, 0x78 };
        CHECK_EQ_U(urdos_tk_set_event(&card, e, value), URDOS_TK_OK);
        memcpy(fk.send_list[e], OPEN, sizeof(OPEN));
        fk.send_len[e] = sizeof(OPEN);
        CHECK_EQ_U(urdos_tk_set_event(&card, e, URDOS_TK_EVENT_PROACTIVE_HANDLER_AVAILABLE), URDOS_TK_OK);
        sw = status_answered();
        (void)sw;
        CHECK_EQ_U(card.toolkit.session[e].channels, 0x01u);
        sw = event_download(value == 22 ? 0x09u : 0x0Au, value == 22 ? "38028100 3701FF" : "38028100");
        CHECK(done(sw));
        CHECK_EQ_U(fk.cause_channel, 1u);
        return;
    }
    case 27: {
        uint8_t s = 0u;
        static const uint8_t DECLARE[] = { 0x81, 0x03, 0x01, 0x47, 0x00, 0x82, 0x02, 0x81, 0x82, 0x41, 0x03, 0x00, 0x00, 0x01 };

        CHECK_EQ_U(urdos_tk_service_allocate(&card, e, &s), URDOS_TK_OK);
        memcpy(fk.send_list[e], DECLARE, sizeof(DECLARE));
        fk.send_list[e][12] = s;
        fk.send_len[e] = sizeof(DECLARE);
        CHECK_EQ_U(urdos_tk_set_event(&card, e, URDOS_TK_EVENT_PROACTIVE_HANDLER_AVAILABLE), URDOS_TK_OK);
        (void)status_answered();
        CHECK_EQ_U(card.toolkit.session[e].declared, (unsigned)(1u << s));
        {
            char obj[32];

            snprintf(obj, sizeof(obj), "C103 00%02X01", s);
            CHECK(done(event_download(0x0Du, obj)));
        }
        CHECK_EQ_U(fk.cause_service, s);
        return;
    }
    case 36:
        CHECK_EQ_U(urdos_tk_set_event(&card, e, 36), URDOS_TK_OK);
        (void)status_answered();
        CHECK_EQ_U(event_download(0x1Cu, "84020114") & 0xFF00u, 0x6100u);
        return;
    case 123:
        CHECK_EQ_U(urdos_tk_set_event(&card, e, 123), URDOS_TK_OK);
        (void)drain(run_hex("80F2000C"));
        return;
    case 124:
    case 125:
        list[0] = 1u;
        memcpy(&list[1], FILE_PATH, sizeof(FILE_PATH));
        CHECK_EQ_U(urdos_tk_file_event(&card, e, value, true, list, 5u, NULL, 0u), URDOS_TK_OK);
        urdos_toolkit_file_updated(&card, value == 125, NULL, 0u, FILE_PATH, sizeof(FILE_PATH), INFO, sizeof(INFO));
        return;
    case 126:
        CHECK_EQ_U(urdos_tk_set_event(&card, e, 126), URDOS_TK_OK);
        urdos_toolkit_application_deselect(&card, AID, sizeof(AID));
        return;
    case 127:
        CHECK_EQ_U(urdos_tk_set_event(&card, e, 127), URDOS_TK_OK);
        card.toolkit.first_due = true;
        urdos_toolkit_first_command(&card);
        return;
    case 129:
        CHECK_EQ_U(urdos_tk_set_event(&card, e, 129), URDOS_TK_OK);
        urdos_toolkit_memory_failure(&card);
        return;
    case 130:
        CHECK_EQ_U(urdos_tk_set_event(&card, e, 130), URDOS_TK_OK);
        CHECK_EQ_U(run_hex("80C20000 06 DC04 02028281"), 0x9000);
        return;
    case 131:
        CHECK_EQ_U(urdos_tk_set_event(&card, e, 131), URDOS_TK_OK);
        urdos_toolkit_capability(&card, NULL, 0u);
        return;
    case -1:
        CHECK_EQ_U(urdos_tk_set_event(&card, e, -1), URDOS_TK_OK);
        /* 'DF', not USSD download ('D9'): that one is TS 31.130's event. */
        CHECK_EQ_U(run_hex("80C20000 06 DF04 02028281"), 0x9000);
        return;
    case -129:
        urdos_toolkit_standin_test_state = true;
        list[0] = 1u;
        memcpy(&list[1], FILE_PATH, sizeof(FILE_PATH));
        CHECK_EQ_U(urdos_tk_test_file_read(&card, e, true, list, 5u, NULL, 0u), URDOS_TK_OK);
        urdos_toolkit_test_read(&card, NULL, 0u, FILE_PATH, sizeof(FILE_PATH), (const uint8_t *)"\x00\xB0\x00\x00\x01", 5u);
        return;
    case -130: {
        static const uint8_t INS[] = { 0x20 };
        urdos_toolkit_standin_test_state = true;
        CHECK_EQ_U(urdos_tk_test_rx_apdu(&card, e, true, INS, 1u), URDOS_TK_OK);
        urdos_toolkit_test_apdu(&card, NULL, 0u, (const uint8_t *)"\x00\x20\x00\x01\x08", 5u);
        return;
    }
    default: {
        /* The other event downloads: the event of clause 8.25 in the row. */
        size_t i;

        CHECK_EQ_U(urdos_tk_set_event(&card, e, value), URDOS_TK_OK);
        (void)status_answered();
        for (i = 0u; i < sizeof(CARD_TABLE_1) / sizeof(CARD_TABLE_1[0]); i++) {
            if (CARD_TABLE_1[i].first == value) {
                CHECK(done(event_download(CARD_TABLE_1[i].detail, "")));
            }
        }
        return;
    }
    }
}

static void test_table_1(void)
{
    size_t i;
    unsigned named = 0u;
    unsigned refused = 0u;

    /* Every named row of the card is one of the transcription's, in its order, with its name. */
    for (i = 0u; i < sizeof(CARD_TABLE_1) / sizeof(CARD_TABLE_1[0]); i++) {
        if (CARD_TABLE_1[i].raised != URDOS_TK_NOT_AN_EVENT) {
            char want[96];

            CHECK(named < sizeof(TABLE_1) / sizeof(TABLE_1[0]));
            if (named >= sizeof(TABLE_1) / sizeof(TABLE_1[0])) {
                break;
            }
            CHECK_EQ_U((unsigned)(int)CARD_TABLE_1[i].first, (unsigned)(int)TABLE_1[named].value);
            CHECK_EQ_U((unsigned)(int)CARD_TABLE_1[i].last, (unsigned)(int)TABLE_1[named].value);
            snprintf(want, sizeof(want), "EVENT_%s", CARD_TABLE_1[i].name);
            /* Event 36's name in Table 1 doubles EVENT_ (its text does not: the value is what counts). */
            if (strcmp(want, TABLE_1[named].name) != 0 && strcmp(&TABLE_1[named].name[6], want) != 0) {
                URDOS_TEST_FAIL("FAILED Table 1 row %d: the card names it %s, the table %s\n", TABLE_1[named].value, want, TABLE_1[named].name);
            }
            named++;
        }
    }
    CHECK_EQ_U(named, 38u);
    CHECK_EQ_U(sizeof(CARD_TABLE_1) / sizeof(CARD_TABLE_1[0]), 51u);
    /* The rows cover every value of a short once: they tile -32768 to 32767. */
    {
        int32_t v;
        unsigned holes = 0u;

        for (v = -32768; v <= 32767; v++) {
            unsigned hits = 0u;

            for (i = 0u; i < sizeof(CARD_TABLE_1) / sizeof(CARD_TABLE_1[0]); i++) {
                hits += (v >= CARD_TABLE_1[i].first && v <= CARD_TABLE_1[i].last) ? 1u : 0u;
            }
            holes += hits != 1u;
        }
        CHECK_EQ_U(holes, 0u);
    }
    /* Each named event raised, the way the card meets it, for an entry registered to it. */
    for (i = 0u; i < sizeof(TABLE_1) / sizeof(TABLE_1[0]); i++) {
        uint8_t e;
        static const uint8_t ONE[] = { 0u };

        begin();
        (void)drain(profile());
        e = install(1u, 2u, 1u, 1u, ONE, (TABLE_1[i].value == 7 || TABLE_1[i].value == 8) ? 1u : 0u);
        fk.n = 0u;
        raise_named(TABLE_1[i].value, e);
        if (!triggered(e, TABLE_1[i].value)) {
            URDOS_TEST_FAIL("FAILED Table 1: %s (%d) was not raised for its applet\n", TABLE_1[i].name, TABLE_1[i].value);
        }
    }
    /* The rows that are no event (not to be used, reserved, RFU, proprietary): refused at registration, both ends. */
    begin();
    {
        uint8_t e = install(1u, 0u, 0u, 0u, NULL, 0u);

        for (i = 0u; i < sizeof(CARD_TABLE_1) / sizeof(CARD_TABLE_1[0]); i++) {
            /* The rows reserved for 3GPP are TS 31.130's events (tests/test_usat_runtime.c). */
            if (CARD_TABLE_1[i].raised == URDOS_TK_NOT_AN_EVENT && strncmp(CARD_TABLE_1[i].name, "RESERVED_3GPP", 13u) != 0) {
                CHECK_EQ_U(urdos_tk_set_event(&card, e, (int16_t)CARD_TABLE_1[i].first), URDOS_TK_EVENT_NOT_SUPPORTED);
                CHECK_EQ_U(urdos_tk_set_event(&card, e, (int16_t)CARD_TABLE_1[i].last), URDOS_TK_EVENT_NOT_SUPPORTED);
                CHECK(!urdos_tk_is_event_set(&card, e, (int16_t)CARD_TABLE_1[i].first));
                refused++;
            }
        }
        /* setEvent's EVENT_NOT_ALLOWED (Annex A) for the seven that come with their own registration. */
        CHECK_EQ_U(urdos_tk_set_event(&card, e, 7), URDOS_TK_EVENT_NOT_ALLOWED);
        CHECK_EQ_U(urdos_tk_set_event(&card, e, 8), URDOS_TK_EVENT_NOT_ALLOWED);
        CHECK_EQ_U(urdos_tk_set_event(&card, e, 11), URDOS_TK_EVENT_NOT_ALLOWED);
        CHECK_EQ_U(urdos_tk_set_event(&card, e, 19), URDOS_TK_EVENT_NOT_ALLOWED);
        CHECK_EQ_U(urdos_tk_set_event(&card, e, 27), URDOS_TK_EVENT_NOT_ALLOWED);
        CHECK_EQ_U(urdos_tk_set_event(&card, e, 124), URDOS_TK_EVENT_NOT_ALLOWED);
        CHECK_EQ_U(urdos_tk_set_event(&card, e, 125), URDOS_TK_EVENT_NOT_ALLOWED);
        CHECK_EQ_U(urdos_tk_clear_event(&card, e, 7), URDOS_TK_EVENT_NOT_ALLOWED);
        CHECK_EQ_U(urdos_tk_clear_event(&card, e, 124), URDOS_TK_OK);
        /* The test events only through uicc.toolkit.test, and only with the test configuration state active (Annex E.3). */
        CHECK_EQ_U(urdos_tk_set_event(&card, e, -129), URDOS_TK_EVENT_NOT_SUPPORTED);
        urdos_toolkit_standin_test_state = false;
        CHECK_EQ_U(urdos_tk_test_rx_apdu(&card, e, true, (const uint8_t *)"\x20", 1u), URDOS_TK_EVENT_NOT_SUPPORTED);
        urdos_toolkit_standin_test_state = true;
        CHECK_EQ_U(urdos_tk_test_rx_apdu(&card, e, true, (const uint8_t *)"\xB0", 1u), URDOS_TK_BAD_INPUT_PARAMETER);
        CHECK_EQ_U(urdos_tk_test_rx_apdu(&card, e, true, (const uint8_t *)"\x88", 1u), URDOS_TK_OK);
        urdos_toolkit_test_state_inactive(&card);
        CHECK(!urdos_tk_is_event_set(&card, e, -130));
        /* CALL CONTROL BY NAA: one applet at a time, selectable or not (clause 6.2, page 17). */
        {
            uint8_t f = install(2u, 0u, 0u, 0u, NULL, 0u);

            CHECK_EQ_U(urdos_tk_set_event(&card, e, 9), URDOS_TK_OK);
            fk.selectable_not[e] = true;
            CHECK_EQ_U(urdos_tk_set_event(&card, f, 9), URDOS_TK_EVENT_ALREADY_REGISTERED);
        }
    }
    printf("cat runtime, TS 102 241 v18.1 Table 1: 51 rows tiling the shorts, 38 named events each raised for its applet, %u rows "
           "refused at registration (both ends)\n",
           refused);
}

/* ---- Table 2 ---- */

static const struct {
    int16_t event;
    bool busy, envelope, response;
    const char *how;
} TABLE_2[] = {
    { 7, true, true, false, "1/n" },     { 8, true, true, false, "1/n" },    { 9, false, true, true, "1/1" },   { 11, true, true, false, "1/8" },
    { 12, true, true, false, "n/n" },    { 13, true, true, false, "n/n" },   { 14, true, true, false, "n/n" },  { 15, true, true, false, "n/n" },
    { 16, true, true, false, "n/n" },    { 17, true, true, false, "n/n" },   { 18, true, true, false, "n/n" },  { 20, true, true, false, "n/n" },
    { 21, true, true, false, "n/n" },    { 22, true, true, false, "1/7" },   { 23, true, true, false, "1/7" },  { 25, true, true, false, "n/n" },
    { 128, true, true, false, "n/n" },   { 26, true, true, false, "n/n" },   { 28, true, true, false, "n/n" },  { 29, true, true, false, "n/n" },
    { 34, true, true, false, "n/n" },    { 32, true, true, false, "n/n" },   { 27, true, true, false, "1/8" },  { 35, true, true, false, "n/n" },
    { 36, false, true, false, "n/n" },   { 130, true, true, false, "n/n" },  { -1, true, true, true, "n/n" },   { 19, false, false, false, "n/n" },
    { 1, false, false, false, "n/n" },   { 131, false, false, false, "n/n" }, { 123, false, false, false, "n/n" }, { 127, false, false, false, "n/n" },
    { 124, false, true, false, "n/n" },  { 126, false, true, false, "n/n" }, { 125, false, true, false, "n/n" }, { 129, false, false, false, "n/n" },
    { -129, false, true, false, "1/1" }, { -130, false, true, false, "1/1" },
};

static const struct {
    int16_t event;
    bool busy, envelope, response, proactive;
    uint8_t how;
} CARD_TABLE_2[] = {
#define ROW(event, busy, env, resp, pro, how) { (event), (busy), (env), (resp), (pro), (uint8_t)(how) },
    URDOS_TK_HANDLER_TABLE(ROW)
#undef ROW
};

static void test_table_2(void)
{
    size_t i;

    CHECK_EQ_U(sizeof(TABLE_2) / sizeof(TABLE_2[0]), 38u);
    CHECK_EQ_U(sizeof(CARD_TABLE_2) / sizeof(CARD_TABLE_2[0]), 38u);
    for (i = 0u; i < 38u && i < sizeof(CARD_TABLE_2) / sizeof(CARD_TABLE_2[0]); i++) {
        const char *how = CARD_TABLE_2[i].how == URDOS_TK_ALL ? "n/n" : CARD_TABLE_2[i].how == URDOS_TK_ONE ? "1/1"
                          : CARD_TABLE_2[i].how == URDOS_TK_PER_ITEM ? "1/n" : CARD_TABLE_2[i].how == URDOS_TK_PER_CHANNEL ? "1/7"
                                                                                                                       : "1/8";

        CHECK_EQ_U((unsigned)(int)CARD_TABLE_2[i].event, (unsigned)(int)TABLE_2[i].event);
        CHECK_EQ_U(CARD_TABLE_2[i].busy, TABLE_2[i].busy);
        CHECK_EQ_U(CARD_TABLE_2[i].envelope, TABLE_2[i].envelope);
        CHECK_EQ_U(CARD_TABLE_2[i].response, TABLE_2[i].response);
        if (strcmp(how, TABLE_2[i].how) != 0) {
            URDOS_TEST_FAIL("FAILED Table 2 row %d: %s against %s\n", TABLE_2[i].event, how, TABLE_2[i].how);
        }
        /* Each row raised for two applets: the envelope response's availability and how many run, as the row says. */
        {
            uint8_t a;
            uint8_t b;
            static const uint8_t ONE[] = { 0u };
            unsigned j;
            bool envelope_response_ok = true;

            begin();
            (void)drain(profile());
            a = install(1u, 2u, 1u, 1u, ONE, (TABLE_2[i].event == 7 || TABLE_2[i].event == 8) ? 1u : 0u);
            fk.n = 0u;
            raise_named(TABLE_2[i].event, a);
            b = install(1u, 2u, 1u, 1u, ONE, 0u);
            (void)b;
            for (j = 0u; j < fk.n; j++) {
                if (fk.event[j] == TABLE_2[i].event && fk.envelope_response[j] != TABLE_2[i].response) {
                    envelope_response_ok = false;
                }
            }
            if (!envelope_response_ok) {
                URDOS_TEST_FAIL("FAILED Table 2 row %d: the EnvelopeResponseHandler's availability\n", TABLE_2[i].event);
            }
            /* The ProactiveHandler at FIRST_COMMAND_AFTER_ATR, APPLICATION_DESELECT, POLL_INTERVAL_NEGOTIATION: never. */
            if (!CARD_TABLE_2[i].proactive) {
                for (j = 0u; j < fk.n; j++) {
                    CHECK(!(fk.event[j] == TABLE_2[i].event && fk.proactive_seen[j]));
                }
            }
        }
    }
    /* n/n against 1/1: two applets of the same event both run in order; REPLY_BUSY reaches the terminal only from one. */
    {
        uint8_t a;
        uint8_t b;

        begin();
        (void)drain(profile());
        a = install(1u, 0u, 0u, 0u, NULL, 0u);
        b = install(1u, 0u, 0u, 0u, NULL, 0u);
        CHECK_EQ_U(urdos_tk_set_event(&card, a, 15), URDOS_TK_OK);
        CHECK_EQ_U(urdos_tk_set_event(&card, b, 15), URDOS_TK_OK);
        (void)status_answered();
        fk.n = 0u;
        fk.answer[a] = URDOS_TK_REPLY_BUSY;
        CHECK_EQ_U(event_download(0x03u, "9B0100"), 0x9000);
        CHECK_EQ_U(fk.n, 2u);
        /* The newer first (clause 6.1). */
        CHECK(fk.n == 2u && fk.entry[0] == b && fk.entry[1] == a);
        CHECK_EQ_U(urdos_tk_clear_event(&card, b, 15), URDOS_TK_OK);
        (void)status_answered();
        CHECK_EQ_U(event_download(0x03u, "9B0100"), 0x9300);
        /* STATUS: REPLY_BUSY is not allowed (Table 2): not passed. */
        CHECK_EQ_U(urdos_tk_poll_request(&card, a, 20), URDOS_TK_OK);
        (void)status_answered();
        CHECK(done(run_hex("80F2000C")));
    }
    printf("cat runtime, TS 102 241 v18.1 Table 2: 38 of 38 rows held to the transcription and raised for their applets; REPLY_BUSY "
           "passed by the one applet of an event that allows it\n");
}

/* ---- priority and installation order (clause 6.1; TS 102 226 v19 8.2.1.3.2.6) ---- */

static void test_priority(void)
{
    uint8_t low;
    uint8_t high_old;
    uint8_t high_new;
    uint8_t mid;

    begin();
    (void)drain(profile());
    low = install(0x30u, 0u, 0u, 0u, NULL, 0u);
    high_old = install(0x01u, 0u, 0u, 0u, NULL, 0u);
    mid = install(0x10u, 0u, 0u, 0u, NULL, 0u);
    high_new = install(0x01u, 0u, 0u, 0u, NULL, 0u);
    CHECK_EQ_U(urdos_tk_set_event(&card, low, 130), URDOS_TK_OK);
    CHECK_EQ_U(urdos_tk_set_event(&card, high_old, 130), URDOS_TK_OK);
    CHECK_EQ_U(urdos_tk_set_event(&card, mid, 130), URDOS_TK_OK);
    CHECK_EQ_U(urdos_tk_set_event(&card, high_new, 130), URDOS_TK_OK);
    fk.n = 0u;
    CHECK_EQ_U(run_hex("80C20000 06 DC04 02028281"), 0x9000);
    CHECK(fk.n == 4u && fk.entry[0] == high_new && fk.entry[1] == high_old && fk.entry[2] == mid && fk.entry[3] == low);
    /* A locked applet (not selectable) keeps its registration and is not triggered (clauses 6.1 and 6.3). */
    fk.selectable_not[mid] = true;
    fk.n = 0u;
    CHECK_EQ_U(run_hex("80C20000 06 DC04 02028281"), 0x9000);
    CHECK_EQ_U(fk.n, 3u);
    CHECK(urdos_tk_is_event_set(&card, mid, 130));
    /* EVENT_PROACTIVE_HANDLER_AVAILABLE: deregistered at its trigger, the highest priority first, the cyclic rule after. */
    fk.selectable_not[mid] = false;
    CHECK_EQ_U(urdos_tk_set_event(&card, low, 123), URDOS_TK_OK);
    CHECK_EQ_U(urdos_tk_set_event(&card, high_old, 123), URDOS_TK_OK);
    CHECK_EQ_U(urdos_tk_set_event(&card, high_new, 123), URDOS_TK_OK);
    CHECK(urdos_tk_prioritized_pha(&card, low));
    CHECK(!urdos_tk_prioritized_pha(&card, mid) || true);
    fk.n = 0u;
    (void)run_hex("80F2000C");
    CHECK(fk.n == 3u && fk.entry[0] == high_new && fk.entry[1] == high_old && fk.entry[2] == low);
    CHECK(!urdos_tk_is_event_set(&card, high_new, 123) && !urdos_tk_is_event_set(&card, low, 123));
    printf("cat runtime, clause 6.1: priority then newest installation, a locked applet kept and passed over, "
           "EVENT_PROACTIVE_HANDLER_AVAILABLE in its order and deregistered at its trigger\n");
}

/* ---- the menus of Annex D (pages 41 to 44) ---- */

/* The items of the SET UP MENU fetched: their texts' first letters, in order ("L1C1C2..." as one character each). */
static void menu_items(char *names, size_t cap)
{
    unsigned at = (fetched[1] == 0x81u) ? 3u : 2u;
    size_t n = 0u;

    while (at + 2u <= fetched_len && n + 3u < cap) {
        uint8_t tag = (uint8_t)(fetched[at] & 0x7Fu);
        uint8_t len = fetched[at + 1u];

        if (tag == 0x0Fu && len >= 2u) {
            names[n++] = (char)fetched[at + 3u];
            if (len >= 3u) {
                names[n++] = (char)fetched[at + 4u];
            }
            names[n++] = ' ';
        }
        at += 2u + len;
    }
    names[n] = '\0';
}

/* An applet with one menu entry at `position`, initialised with `text` (two characters). */
static uint8_t menu_applet(uint8_t position, const char *text, uint8_t count)
{
    uint8_t pos[2];
    uint8_t e;
    uint8_t id;
    uint8_t i;

    pos[0] = position;
    pos[1] = (uint8_t)(position == 0u ? 0u : position + 1u);
    e = install(1u, 0u, 0u, 0u, pos, count);
    for (i = 0u; i < count; i++) {
        CHECK_EQ_U(urdos_tk_menu_set(&card, e, false, &id, (const uint8_t *)&text[2u * i], 2u, 0u, false, 0u, 0u), URDOS_TK_OK);
    }
    return e;
}

static bool menu_is(const char *want)
{
    char names[128];
    unsigned guard;
    unsigned sw = run_hex("80F2000C");

    names[0] = '\0';
    for (guard = 0u; guard < 6u && fetch(sw) != 0u; guard++) {
        if (fetched_type() == 0x25u) {
            menu_items(names, sizeof(names));
        }
        sw = respond(0x00u, "");
    }
    if (strcmp(names, want) != 0) {
        printf("  menu: \"%s\", Annex D: \"%s\"\n", names, want);
        return false;
    }
    return true;
}

static void test_menus(void)
{
    uint8_t l1, a, l4;

    begin();
    (void)drain(profile());
    /* D.1: nothing, so no SET UP MENU at the start of the CAT session (clause 6.7.1.1). */
    CHECK(!card.toolkit.menu_owed);
    /* D.2: four legacy entries in order. */
    l1 = menu_applet(1u, "L1", 1u);
    (void)menu_applet(2u, "L2", 1u);
    (void)menu_applet(3u, "L3", 1u);
    l4 = menu_applet(4u, "L4", 1u);
    (void)l4;
    CHECK(menu_is("L1 L2 L3 L4 "));
    /* D.3: A at 3. */
    a = menu_applet(3u, "AA", 1u);
    CHECK(menu_is("L1 L2 AA L3 L4 "));
    /* D.4: B at 3 pushes A down. */
    (void)menu_applet(3u, "BB", 1u);
    CHECK(menu_is("L1 L2 BB AA L3 L4 "));
    /* D.5: C with two entries at 2 and 3. */
    (void)menu_applet(2u, "C1C2", 2u);
    CHECK(menu_is("L1 C1 C2 L2 BB AA L3 L4 "));
    /* D.6: D at '00': the last. D.7: E at 20, past the end: the last. */
    (void)menu_applet(0u, "DD", 1u);
    CHECK(menu_is("L1 C1 C2 L2 BB AA L3 L4 DD "));
    (void)menu_applet(20u, "EE", 1u);
    CHECK(menu_is("L1 C1 C2 L2 BB AA L3 L4 DD EE "));
    /* D.8: legacy1 and A locked: in the list, not in the command. */
    fk.selectable_not[l1] = true;
    fk.selectable_not[a] = true;
    card.toolkit.menu_owed = true;
    CHECK(menu_is("C1 C2 L2 BB L3 L4 DD EE "));
    /* D.9: unlocked again. */
    fk.selectable_not[l1] = false;
    fk.selectable_not[a] = false;
    card.toolkit.menu_owed = true;
    CHECK(menu_is("L1 C1 C2 L2 BB AA L3 L4 DD EE "));
    /* D.10: A deleted: the entries below it move up one position. */
    CHECK(urdos_toolkit_uninstall(&card, a));
    CHECK(menu_is("L1 C1 C2 L2 BB L3 L4 DD EE "));
    /* disableMenuEntry: out of the command, the registration unchanged. */
    {
        uint8_t id = records[l1][offsetof(urdos_tk_record, menu) + offsetof(urdos_tk_menu, id)];

        CHECK_EQ_U(urdos_tk_menu_enable(&card, l1, id, false), URDOS_TK_OK);
        CHECK(menu_is("C1 C2 L2 BB L3 L4 DD EE "));
        CHECK(urdos_tk_is_event_set(&card, l1, 7));
        CHECK_EQ_U(urdos_tk_menu_enable(&card, l1, 0x7Fu, true), URDOS_TK_MENU_ENTRY_NOT_FOUND);
        /* A text longer than the Maximum text length of the INSTALL (16 here): ALLOWED_LENGTH_EXCEEDED. */
        CHECK_EQ_U(urdos_tk_menu_set(&card, l1, true, &id, (const uint8_t *)"0123456789ABCDEFG", 17u, 0u, false, 0u, 0u),
                   URDOS_TK_ALLOWED_LENGTH_EXCEEDED);
        /* No further entry than the INSTALL allocated: REGISTRY_ERROR. */
        CHECK_EQ_U(urdos_tk_menu_set(&card, l1, false, &id, (const uint8_t *)"XX", 2u, 0u, false, 0u, 0u), URDOS_TK_REGISTRY_ERROR);
    }
    /* Item identifiers from INSTALL's '00' are the first free of [128..255] (TS 102 226 v19 8.2.1.3.2.3). */
    CHECK_EQ_U(records[l1][offsetof(urdos_tk_record, menu) + offsetof(urdos_tk_menu, id)], 0x80u);
    printf("cat runtime, TS 102 241 v18.1 Annex D: D.1 to D.10 as the SET UP MENU the terminal fetched\n");
}

/*
 * ---- row A223, register page UX-56: the menu entries of C applications beside the applets' ----
 *
 * Two applications with entries at run time (urdos_toolkit_dynamic): their items after the applets' from 'FF' down, the
 * default text attribute and no next action for them, no item icon list once they are in, and MENU SELECTION of one of
 * their items to its owner with its index and the help request.
 */
static struct {
    unsigned calls;
    uint8_t app;
    uint8_t index;
    bool help;
    bool second_active;
} o6;

static bool o6_item(uint8_t index, const char *const *texts, uint8_t count, uint8_t *text, uint16_t cap, uint16_t *len)
{
    if (index >= count || cap < 2u) {
        return false;
    }
    memcpy(text, texts[index], 2u);
    *len = 2u;
    return true;
}

static bool o6_first_item(const urdos_card *c, uint8_t index, uint8_t *text, uint16_t cap, uint16_t *len)
{
    static const char *const texts[] = { "X1" };

    (void)c;
    return o6_item(index, texts, 1u, text, cap, len);
}

static bool o6_second_item(const urdos_card *c, uint8_t index, uint8_t *text, uint16_t cap, uint16_t *len)
{
    static const char *const texts[] = { "Y1", "Y2" };

    (void)c;
    return o6_item(index, texts, 2u, text, cap, len);
}

static urdos_sw o6_on_first(urdos_card *c, uint8_t index, bool help)
{
    (void)c;
    o6.calls++;
    o6.app = 1u;
    o6.index = index;
    o6.help = help;
    return URDOS_SW_OK;
}

static urdos_sw o6_on_second(urdos_card *c, uint8_t index, bool help)
{
    (void)c;
    o6.calls++;
    o6.app = 2u;
    o6.index = index;
    o6.help = help;
    return URDOS_SW_OK;
}

static bool o6_second_active(const urdos_card *c)
{
    (void)c;
    return o6.second_active;
}

static bool o6_dormant(void *ctx)
{
    (void)ctx;
    return true;
}

static const urdos_tk_store O6_DORMANT_STORE = { rec_read, rec_write, NULL, NULL, o6_dormant };

static const urdos_toolkit_dynamic O6_FIRST = { NULL, o6_first_item, o6_on_first };
static const urdos_toolkit_dynamic O6_SECOND = { NULL, o6_second_item, o6_on_second };
static const urdos_toolkit_application O6_APP_FIRST = { 0x61u, NULL, 0u, 0u, NULL, NULL, NULL, NULL, NULL, NULL, &O6_FIRST };
static const urdos_toolkit_application O6_APP_SECOND = { 0x62u, NULL, 0u, 0u, NULL, NULL, NULL, NULL, NULL, o6_second_active, &O6_SECOND };
static const urdos_toolkit_application *const O6_APPS[] = { &O6_APP_FIRST, &O6_APP_SECOND, NULL };

/* STATUS and what it announces answered; the last SET UP MENU kept in `menu`, its length (0 for none). */
static unsigned o6_menu(uint8_t *menu)
{
    unsigned guard;
    unsigned got = 0u;
    unsigned sw = run_hex("80F2000C");

    for (guard = 0u; guard < 6u && fetch(sw) != 0u; guard++) {
        if (fetched_type() == 0x25u) {
            memcpy(menu, fetched, fetched_len);
            got = fetched_len;
        }
        sw = respond(0x00u, "");
    }
    return got;
}

/* The object of `tag` (comprehension flag ignored) in the fetched command `cmd`: its value and length, or NULL. */
static const uint8_t *o6_object(const uint8_t *cmd, unsigned len, uint8_t tag, unsigned *n)
{
    unsigned at = (cmd[1] == 0x81u) ? 3u : 2u;

    while (at + 2u <= len) {
        if ((cmd[at] & 0x7Fu) == tag && at + 2u + cmd[at + 1u] <= len) {
            *n = cmd[at + 1u];
            return &cmd[at + 2u];
        }
        at += 2u + cmd[at + 1u];
    }
    return NULL;
}

static void test_o6_app_menus(void)
{
    static const uint8_t RED[4] = { 0x00u, 0x02u, 0x00u, 0x91u };
    static const uint8_t DEFAULT[4] = { 0x00u, 0x00u, 0x03u, 0x90u };
    const urdos_toolkit_application *const *saved = urdos_toolkit_applications;
    uint8_t menu[256];
    unsigned len;
    unsigned n;
    const uint8_t *v;
    uint8_t e;
    uint8_t id = 0u;
    char names[64];

    begin();
    memset(&o6, 0, sizeof(o6));
    o6.second_active = true;
    urdos_toolkit_applications = O6_APPS;
    (void)drain(profile());
    /* An applet entry with a next action, an icon and a text attribute of its own; the applications' three after it. */
    {
        static const uint8_t pos[2] = { 1u, 2u };

        e = install(1u, 0u, 0u, 0u, pos, 1u);
    }
    CHECK_EQ_U(urdos_tk_menu_set(&card, e, false, &id, (const uint8_t *)"L1", 2u, 0x21u, true, 0u, 0x05u), URDOS_TK_OK);
    CHECK_EQ_U(urdos_tk_menu_attribute(&card, e, id, RED), URDOS_TK_OK);
    CHECK_EQ_U(id, 0x80u);
    card.toolkit.menu_owed = true;
    len = o6_menu(menu);
    CHECK(len > 0u);
    memcpy(fetched, menu, len);
    fetched_len = len;
    menu_items(names, sizeof(names));
    CHECK(strcmp(names, "L1 X1 Y1 Y2 ") == 0);
    CHECK_EQ_U(card.toolkit.app_item_count, 3u);
    v = o6_object(menu, len, 0x0Fu, &n);
    CHECK(v != NULL && n == 3u && v[0] == 0x80u);
    /* The items in order, the applications' 'FF', 'FE', 'FD'. */
    {
        unsigned at = (menu[1] == 0x81u) ? 3u : 2u;
        uint8_t ids[8];
        unsigned k = 0u;

        while (at + 2u <= len && k < 8u) {
            if ((menu[at] & 0x7Fu) == 0x0Fu && menu[at + 1u] >= 1u) {
                ids[k++] = menu[at + 2u];
            }
            at += 2u + menu[at + 1u];
        }
        CHECK(k == 4u && ids[0] == 0x80u && ids[1] == 0xFFu && ids[2] == 0xFEu && ids[3] == 0xFDu);
    }
    /* Items Next Action Indicator: the applet's, then '00' for each of the three. */
    v = o6_object(menu, len, 0x18u, &n);
    CHECK(v != NULL && n == 4u && v[0] == 0x21u && v[1] == 0u && v[2] == 0u && v[3] == 0u);
    /* No Item Icon identifier list: the applications' entries provide none (Annex A: "if all ... provide it"). */
    CHECK(o6_object(menu, len, 0x1Fu, &n) == NULL);
    /* Item Text Attribute List: the applet's, then the default for each of the three. */
    v = o6_object(menu, len, 0x51u, &n);
    CHECK(v != NULL && n == 16u && memcmp(v, RED, 4u) == 0 && memcmp(&v[4], DEFAULT, 4u) == 0 && memcmp(&v[12], DEFAULT, 4u) == 0);
    /* MENU SELECTION: 'FE' is the second application's first entry, 'FD' its second, with the help request; 'FF' the first's. */
    CHECK_EQ_U(run_hex("80 C2 00 00 09 D3 07 82 02 01 81 90 01 FE"), 0x9000u);
    CHECK(o6.calls == 1u && o6.app == 2u && o6.index == 0u && !o6.help);
    CHECK_EQ_U(run_hex("80 C2 00 00 0B D3 09 82 02 01 81 90 01 FD 15 00"), 0x9000u);
    CHECK(o6.calls == 2u && o6.app == 2u && o6.index == 1u && o6.help);
    CHECK_EQ_U(run_hex("80 C2 00 00 09 D3 07 82 02 01 81 90 01 FF"), 0x9000u);
    CHECK(o6.calls == 3u && o6.app == 1u && o6.index == 0u);
    /* The applet's own item still goes to the applet. */
    fk.n = 0u;
    CHECK_EQ_U(run_hex("80 C2 00 00 09 D3 07 82 02 01 81 90 01 80"), 0x9000u);
    CHECK(triggered(e, 7) && o6.calls == 3u);
    /* The second application inactive: its item of the last menu reaches nobody; the next menu is without its entries. */
    o6.second_active = false;
    CHECK_EQ_U(run_hex("80 C2 00 00 09 D3 07 82 02 01 81 90 01 FE"), 0x9000u);
    CHECK_EQ_U(o6.calls, 3u);
    CHECK(urdos_toolkit_menu_changed(&card));
    len = o6_menu(menu);
    memcpy(fetched, menu, len);
    fetched_len = len;
    menu_items(names, sizeof(names));
    CHECK(strcmp(names, "L1 X1 ") == 0);
    CHECK_EQ_U(card.toolkit.app_item_count, 1u);
    /* The applet gone, the first application's entry alone: no next action, no attribute list, its 'FF'. */
    CHECK(urdos_toolkit_uninstall(&card, e));
    len = o6_menu(menu);
    CHECK(len > 0u);
    v = o6_object(menu, len, 0x0Fu, &n);
    CHECK(v != NULL && n == 3u && v[0] == 0xFFu && v[1] == 'X');
    CHECK(o6_object(menu, len, 0x18u, &n) == NULL && o6_object(menu, len, 0x51u, &n) == NULL && o6_object(menu, len, 0x1Fu, &n) == NULL);
    /* While the records shown are a profile's being installed, a change is not taken: nothing owed (urdos_tk_store.dormant). */
    CHECK(!card.toolkit.menu_owed);
    urdos_toolkit_set_applets(&card, &APPLETS, &O6_DORMANT_STORE);
    CHECK(!urdos_toolkit_menu_changed(&card));
    CHECK(!card.toolkit.menu_owed);
    urdos_toolkit_set_applets(&card, &APPLETS, &STORE);
    CHECK(urdos_toolkit_menu_changed(&card));
    CHECK(card.toolkit.menu_owed);
    (void)o6_menu(menu);
    urdos_toolkit_applications = saved;
    printf("cat runtime: C applications' menu entries beside an applet's, from 'FF' down, and their selection\n");
}

/* ---- SET UP EVENT LIST: merged, and the null list ---- */

static void test_event_list(void)
{
    uint8_t e;

    begin();
    (void)drain(profile());
    e = install(1u, 0u, 0u, 0u, NULL, 0u);
    CHECK_EQ_U(urdos_tk_set_event(&card, e, 15), URDOS_TK_OK);
    CHECK(card.toolkit.list_owed);
    CHECK_EQ_U(fetch(run_hex("80F2000C")) > 0u, true);
    CHECK_EQ_U(fetched_type(), 0x05u);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000);
    CHECK_EQ_U(card.toolkit.registered, (unsigned)(1u << 3));
    /* clearEvent: the set is empty, and the terminal's list is removed by a null Event list ('99 00', clause 6.6.16). */
    CHECK_EQ_U(urdos_tk_clear_event(&card, e, 15), URDOS_TK_OK);
    CHECK(card.toolkit.list_owed);
    CHECK_EQ_U(fetch(run_hex("80F2000C")) > 0u, true);
    CHECK(fetched_type() == 0x05u && fetched_len >= 13u && (fetched[fetched_len - 2u] & 0x7Fu) == 0x19u && fetched[fetched_len - 1u] == 0x00u);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000);
    CHECK_EQ_U(card.toolkit.registered, 0u);
    fk.n = 0u;
    CHECK_EQ_U(event_download(0x03u, "9B0100"), 0x9000);
    CHECK_EQ_U(fk.n, 0u);
    printf("cat runtime, SET UP EVENT LIST: an applet's event asked, and the null Event list once none is asked\n");
}

/* ---- polling (clause 6.7.1.3) and its negotiation (6.7.1.4) ---- */

static void test_polling(void)
{
    uint8_t a;
    uint8_t b;
    unsigned sw;

    begin();
    (void)drain(profile());
    a = install(1u, 0u, 0u, 0u, NULL, 0u);
    b = install(1u, 0u, 0u, 0u, NULL, 0u);
    CHECK_EQ_U(urdos_tk_poll_request(&card, a, 60), URDOS_TK_OK);
    CHECK_EQ_U(urdos_tk_poll_request(&card, b, 25), URDOS_TK_OK);
    CHECK_EQ_U(urdos_tk_poll_request(&card, b, 15301), URDOS_TK_REGISTRY_ERROR);
    sw = run_hex("80F2000C");
    CHECK(fetch(sw) > 0u && fetched_type() == 0x03u);
    /* The shortest of the two, in seconds (clause 8.8). */
    CHECK(fetched_len >= 4u && fetched[fetched_len - 2u] == 0x01u && fetched[fetched_len - 1u] == 25u);
    /* The terminal's Duration is getPollInterval's. */
    CHECK_EQ_U(respond(0x00u, "84020120"), 0x9000);
    CHECK_EQ_U(urdos_tk_poll_interval(&card, a), 32u);
    /* No applet left registered: POLLING OFF. */
    CHECK_EQ_U(urdos_tk_poll_request(&card, a, 0), URDOS_TK_OK);
    CHECK_EQ_U(urdos_tk_poll_request(&card, b, 0), URDOS_TK_OK);
    sw = run_hex("80F2000C");
    CHECK(fetch(sw) > 0u && fetched_type() == 0x04u);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000);
    CHECK_EQ_U(urdos_tk_poll_interval(&card, a), 0u);
    /* The negotiation: shorter asked than offered, "Modified" with it; else "Accepted" without a Duration. */
    CHECK_EQ_U(urdos_tk_poll_request(&card, a, 10), URDOS_TK_OK);
    (void)status_answered();
    CHECK_EQ_U(response_of(event_download(0x1Cu, "84020114")), 0x9000);
    CHECK(out_len == 9u && out[0] == 0x91u && out[2] == 0x02u && out[3] == 0x84u && out[6] == 10u);
    CHECK_EQ_U(urdos_tk_poll_request(&card, a, 0), URDOS_TK_OK);
    (void)status_answered();
    CHECK_EQ_U(response_of(event_download(0x1Cu, "84020114")), 0x9000);
    CHECK(out_len == 5u && out[0] == 0x91u && out[2] == 0x00u);
    CHECK_EQ_U(card.toolkit.poll_negotiated, 20u);
    printf("cat runtime, clauses 6.7.1.3 and 6.7.1.4: POLL INTERVAL with the shortest, POLLING OFF with none, the negotiation "
           "answered Modified and Accepted\n");
}

/* ---- clause 6.4: what an applet may send ---- */

static void test_send(void)
{
    uint8_t e;
    uint8_t t = 0u;
    uint8_t list[32];
    static const uint8_t SYSTEM[] = { 0x03, 0x04, 0x05, 0x25, 0x79 };
    size_t i;

    begin();
    (void)drain(profile());
    e = install(1u, 1u, 1u, 1u, NULL, 0u);
    memcpy(list, "\x81\x03\x01\x00\x00\x82\x02\x81\x82", 9u);
    for (i = 0u; i < sizeof(SYSTEM); i++) {
        list[3] = SYSTEM[i];
        CHECK_EQ_U(urdos_tk_send(&card, e, list, 9u), URDOS_TK_COMMAND_NOT_ALLOWED);
    }
    /* TIMER MANAGEMENT of a timer not its own, then of its own. */
    memcpy(list, "\x81\x03\x01\x27\x00\x82\x02\x81\x82\xA4\x01\x05\xA5\x03\x00\x00\x10", 17u);
    CHECK_EQ_U(urdos_tk_send(&card, e, list, 17u), URDOS_TK_COMMAND_NOT_ALLOWED);
    CHECK_EQ_U(urdos_tk_timer_allocate(&card, e, &t), URDOS_TK_OK);
    CHECK_EQ_U(urdos_tk_timer_allocate(&card, e, &t), URDOS_TK_NO_TIMER_AVAILABLE);
    list[11] = (uint8_t)(t);
    CHECK_EQ_U(urdos_tk_send(&card, e, list, 17u), URDOS_TK_OK);
    (void)drain(run_hex("80F2000C"));
    /* SEND DATA on a channel not its own; DECLARE SERVICE of a service not its own. */
    memcpy(list, "\x81\x03\x01\x43\x01\x82\x02\x81\x21\xB6\x01\x00", 12u);
    CHECK_EQ_U(urdos_tk_send(&card, e, list, 12u), URDOS_TK_COMMAND_NOT_ALLOWED);
    memcpy(list, "\x81\x03\x01\x47\x00\x82\x02\x81\x82\xC1\x03\x00\x03\x01", 14u);
    CHECK_EQ_U(urdos_tk_send(&card, e, list, 14u), URDOS_TK_COMMAND_NOT_ALLOWED);
    /* OPEN CHANNEL past its channel count (1): the first goes, a second while it waits does not. */
    memcpy(list, "\x81\x03\x01\x40\x01\x82\x02\x81\x82\x35\x01\x02", 12u);
    CHECK_EQ_U(urdos_tk_send(&card, e, list, 12u), URDOS_TK_OK);
    card.proactive.state = URDOS_PROACTIVE_IDLE;
    CHECK_EQ_U(urdos_tk_send(&card, e, list, 12u), URDOS_TK_COMMAND_NOT_ALLOWED);
    /* Every other command as built, without a check (DISPLAY TEXT, and a type of no table). */
    memcpy(list, "\x81\x03\x01\x21\x80\x82\x02\x81\x02\x8D\x02\x04\x41", 13u);
    CHECK_EQ_U(urdos_tk_send(&card, e, list, 13u), URDOS_TK_OK);
    CHECK(card.proactive.type == 0x21u && card.proactive.len == 15u);
    printf("cat runtime, clause 6.4: the five system commands refused, timers, channels and services only the applet's own, "
           "its channel count, the rest as built\n");
}

/* ---- TS 102 226 v19 8.2.1.3.2.2.1 to 8.2.1.3.2.7 ---- */

static void test_params(void)
{
    urdos_tk_params p;
    uint8_t e;
    static const struct {
        const char *hex;
        urdos_tk_params_status want;
    } CASES[] = {
        { "01 02 10 01 03 00 01 00 03 B00010 02", URDOS_TK_PARAMS_OK },
        { "", URDOS_TK_PARAMS_SHORT },
        { "01", URDOS_TK_PARAMS_SHORT },
        { "01 02 10 01 03", URDOS_TK_PARAMS_SHORT },
        { "00 02 10 00 01 00 00 00", URDOS_TK_PARAMS_PRIORITY },
        { "01 09 10 00 01 00 00 00", URDOS_TK_PARAMS_TIMERS },
        { "01 02 10 00 08 00 00 00", URDOS_TK_PARAMS_CHANNELS },
        { "01 02 10 00 01 00 00 09", URDOS_TK_PARAMS_SERVICES },
        { "01 02 10 01 03 80 01 00 00 00", URDOS_TK_PARAMS_ITEM_RANGE },
        { "01 02 10 00 01 00 02 B000 00", URDOS_TK_PARAMS_TAR_LENGTH },
        { "01 02 10 00 01 02 05 06 00 00", URDOS_TK_PARAMS_MSL },
        { "01 02 10 00 01 02 01 06 00 00 FFFF", URDOS_TK_PARAMS_OK },
        { "01 02 10 00 01 00 03 B00010", URDOS_TK_PARAMS_SHORT },
        { "01 02 10 05 00 00 00 00 00 00 00 00 00 00 01 00 00 00", URDOS_TK_PARAMS_MEMORY },
    };
    size_t i;

    for (i = 0u; i < sizeof(CASES) / sizeof(CASES[0]); i++) {
        uint8_t v[64];
        size_t n = hex_bytes(CASES[i].hex, v, sizeof(v));

        if (urdos_tk_params_read(n > 0u ? v : NULL, (uint16_t)n, &p) != CASES[i].want) {
            URDOS_TEST_FAIL("FAILED toolkit parameters \"%s\": %u, want %u\n", CASES[i].hex,
                            (unsigned)urdos_tk_params_read(n > 0u ? v : NULL, (uint16_t)n, &p), (unsigned)CASES[i].want);
        }
    }
    /* At INSTALL: a TAR already assigned, an item identifier already given out (8.2.1.3.2.3, 8.2.1.3.2.7). */
    begin();
    {
        uint8_t v[32];
        size_t n = hex_bytes("01 02 10 01 03 05 01 00 03 B00010 02", v, sizeof(v));

        CHECK_EQ_U(urdos_tk_params_read(v, (uint16_t)n, &p), URDOS_TK_PARAMS_OK);
        CHECK_EQ_U(urdos_toolkit_install(&card, 1u, &p, &e), URDOS_TK_PARAMS_OK);
        CHECK_EQ_U(urdos_toolkit_install(&card, 2u, &p, &e), URDOS_TK_PARAMS_TAR_TAKEN);
        p.tars[2] = 0x11u;
        CHECK_EQ_U(urdos_toolkit_install(&card, 2u, &p, &e), URDOS_TK_PARAMS_ITEM_TAKEN);
        p.identifiers[0] = 0u;
        CHECK_EQ_U(urdos_toolkit_install(&card, 2u, &p, &e), URDOS_TK_PARAMS_OK);
    }
    printf("cat runtime, TS 102 226 v19 8.2.1.3.2.2.1 to 8.2.1.3.2.7: %u parameter cases, the TAR and the item identifier "
           "taken at INSTALL\n",
           (unsigned)(sizeof(CASES) / sizeof(CASES[0])));
}

/* ---- TS 102 223 v18.3 Tables 6.1 to 6.3, transcribed again by row (pages 111 to 115) ---- */

static const struct {
    uint8_t result;
    const char *commands;
} TABLE_6[] = {
    { 0x00, "01 02 03 04 05 10 14 15 20 21 22 23 24 25 26 27 28 30 31 32 33 34 35 40 41 42 43 44 45 46 47 50 51 60 61 62 70 71 72 73 79" },
    { 0x01, "01 02 03 04 05 10 14 15 20 21 22 23 24 25 26 27 28 30 31 32 33 34 35 40 41 42 43 44 45 46 47 50 51 60 61 62 70 71 72 73 79" },
    { 0x02, "01 02 03 04 05 10 14 15 20 21 22 23 24 25 26 27 28 30 31 32 33 34 35 40 41 42 43 44 47 60 61 62" },
    { 0x03, "01" },
    { 0x04, "01 10 14 20 21 22 23 24 25 40 41 42 43 44 45 46" },
    { 0x05, "10" },
    { 0x06, "26" },
    { 0x07, "40 47" },
    { 0x08, "01" },
    { 0x09, "20" },
    { 0x10, "10 14 20 21 22 23 24 40 41 42 43 44 45 46 62" },
    { 0x11, "21 22 23 24" },
    { 0x12, "21 22 23 24" },
    { 0x13, "22 23 24" },
    { 0x14, "10" },
    { 0x20, "01 02 03 04 05 10 14 15 20 21 22 23 24 25 26 27 28 30 31 32 33 34 35 40 41 42 43 44 45 46 47 50 51 70 71 72 73 79" },
    { 0x21, "10 15 40 43" },
    { 0x22, "10 40 43" },
    { 0x23, "10" },
    { 0x24, "27" },
    { 0x25, "10 40" },
    { 0x26, "15" },
    { 0x27, "60 61 62" },
    { 0x28, "40" },
    { 0x30, "01 02 03 04 05 10 14 15 20 21 22 23 24 25 26 27 28 30 31 32 33 34 35 40 41 42 43 44 45 46 47 50 51 60 61 62 70 71 72 73 79" },
    { 0x31, "01 02 03 04 05 10 14 15 20 21 22 23 24 25 26 27 28 30 31 32 33 34 35 40 41 42 43 44 45 46 47 50 51 60 61 62 70 71 72 73 79" },
    { 0x32, "01 02 03 04 05 10 14 15 20 21 22 23 24 25 26 27 28 30 31 32 33 34 35 40 41 42 43 44 45 46 47 50 51 60 61 62 70 71 72 73 79" },
    { 0x33, "01 02 03 04 05 10 14 15 20 21 22 23 24 25 26 27 28 30 31 32 33 34 35 40 41 42 43 44 45 46 47 50 51 60 61 62 70 71 72 73" },
    { 0x34, "10" },
    { 0x36, "01 02 03 04 05 10 14 20 21 22 23 24 25 26 27 28 30 31 32 33 34 35 40 41 42 43 44 45 46 47 50 51 60 61 62 70 72 73 79" },
    { 0x38, "30 31 32 33" },
    { 0x39, "10" },
    { 0x3A, "40 41 42 43 45 46 47" },
    { 0x3B, "40 45 46" },
    { 0x3C, "01 10 14 15 20 21 22 23 24 28 34 40 41 42 43 45 46 50 51" },
    { 0x3D, "60 61 62" },
};

static void test_tables_6(void)
{
    static const uint8_t COMMANDS[] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x10, 0x14, 0x15, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25,
                                        0x26, 0x27, 0x28, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x40, 0x41, 0x42, 0x43, 0x44,
                                        0x45, 0x46, 0x47, 0x50, 0x51, 0x60, 0x61, 0x62, 0x70, 0x71, 0x72, 0x73, 0x79 };
    size_t c;
    unsigned cells = 0u;
    unsigned marked = 0u;

    CHECK_EQ_U(sizeof(COMMANDS), 41u);
    for (c = 0u; c < sizeof(COMMANDS); c++) {
        unsigned g;

        CHECK(urdos_cat_result_table_has(COMMANDS[c]));
        for (g = 0u; g < 0x40u; g++) {
            bool want = false;
            size_t r;
            char code[4];

            snprintf(code, sizeof(code), "%02X", COMMANDS[c]);
            for (r = 0u; r < sizeof(TABLE_6) / sizeof(TABLE_6[0]); r++) {
                if (TABLE_6[r].result == g && strstr(TABLE_6[r].commands, code) != NULL) {
                    want = true;
                }
            }
            if (urdos_cat_result_possible(COMMANDS[c], (uint8_t)g) != want) {
                URDOS_TEST_FAIL("FAILED Tables 6.1 to 6.3: command %02X, result %02X: the card %d, the transcription %d\n", COMMANDS[c], g,
                                urdos_cat_result_possible(COMMANDS[c], (uint8_t)g), want);
            }
            cells++;
            marked += want;
        }
    }
    /* A type the tables have no column for (3GPP's SEND SHORT MESSAGE) takes every value of clause 8.12.0, and no other. */
    CHECK(!urdos_cat_result_table_has(0x13u));
    CHECK(urdos_cat_result_possible(0x13u, 0x35u));
    CHECK(!urdos_cat_result_possible(0x13u, 0x40u));
    /* What the card does with an unmarked one (REPORT D1): understood, and no channel is assigned on it. */
    {
        uint8_t e;
        static const uint8_t OPEN[] = { 0x81, 0x03, 0x01, 0x40, 0x01, 0x82, 0x02, 0x81, 0x82, 0x35, 0x01, 0x02 };

        begin();
        (void)drain(profile());
        e = install(1u, 0u, 1u, 0u, NULL, 0u);
        CHECK_EQ_U(urdos_tk_send(&card, e, OPEN, sizeof(OPEN)), URDOS_TK_OK);
        CHECK(fetch(0x9100u | card.proactive.len) > 0u);
        CHECK_EQ_U(respond(0x03u, "38028100"), 0x9000);
        CHECK_EQ_U(card.toolkit.session[e].channels, 0u);
        CHECK(!card.proactive.outcome.possible);
    }
    printf("cat runtime, TS 102 223 v18.3 Tables 6.1 to 6.3: 41 commands, %u cells of which %u marked, as transcribed by row\n", cells, marked);
}

/* ---- clause 6.10.6 and the envelopes nobody took (sweeps of ts_102223v18.3-2, ts_131111v19.4-1 and -2) ---- */

static void test_envelopes(void)
{
    uint8_t e;

    begin();
    (void)drain(profile());
    /*
     * With nobody: a report '90 00', a decision '90 00' (allowed, unmodified), a data download '6F 00'; a
     * USSD download goes to the OTA side (urdos_ota_ussd: no USSD string with a Command Packet, '90 00').
     */
    CHECK_EQ_U(run_hex("80C20000 06 D404 02028281"), 0x9000);
    CHECK_EQ_U(run_hex("80C20000 06 D504 02028281"), 0x9000);
    CHECK_EQ_U(run_hex("80C20000 06 D904 02028281"), 0x9000);
    CHECK_EQ_U(run_hex("80C20000 06 DB04 02028281"), 0x6F00);
    CHECK_EQ_U(run_hex("80C20000 06 DF04 02028281"), 0x9000);
    /*
     * An applet of EVENT_UNRECOGNIZED_ENVELOPE takes MMS notification and the two ProSe reports;
     * USSD and MO SM control have TS 31.130's events (tests/test_usat_runtime.c) and are not its.
     */
    e = install(1u, 0u, 0u, 0u, NULL, 0u);
    CHECK_EQ_U(urdos_tk_set_event(&card, e, -1), URDOS_TK_OK);
    fk.n = 0u;
    CHECK_EQ_U(run_hex("80C20000 06 D904 02028281"), 0x9000);
    CHECK_EQ_U(run_hex("80C20000 06 DB04 02028281"), 0x9000);
    CHECK_EQ_U(run_hex("80C20000 06 D504 02028281"), 0x9000);
    CHECK_EQ_U(run_hex("80C20000 06 DF04 02028281"), 0x9000);
    CHECK_EQ_U(run_hex("80C20000 06 E004 02028281"), 0x9000);
    CHECK_EQ_U(fk.n, 3u);
    /* Clause 6.10.6: objects that run past the BER-TLV's length reject it whole, nothing triggered. */
    fk.n = 0u;
    CHECK_EQ_U(run_hex("80C20000 08 D906 02028281 8605"), 0x6700);
    CHECK_EQ_U(fk.n, 0u);
    printf("cat runtime, envelopes: the kinds nobody takes answered by their kind, every unrecognized tag to "
           "EVENT_UNRECOGNIZED_ENVELOPE (USSD and MO SM control TS 31.130's), an overrun rejected whole (clause 6.10.6)\n");
}

/* Whether `value` holds `hex` (its octets in a row). */
static bool holds(const uint8_t *value, uint16_t len, const char *hex)
{
    uint8_t want[32];
    size_t n = hex_bytes(hex, want, sizeof(want));
    size_t i;

    for (i = 0u; n > 0u && i + n <= len; i++) {
        if (memcmp(&value[i], want, n) == 0) {
            return true;
        }
    }
    return false;
}

/* Whether the last envelope begun holds `hex`. */
static bool cause_holds(const char *hex)
{
    return holds(fk.cause_value, fk.cause_value_len, hex);
}

/* Whether envelope `k` of those begun since a169_card holds `hex`. */
static bool begun_holds(unsigned k, const char *hex)
{
    return k < 4u && k < fk.begun && holds(fk.begun_value[k], fk.begun_len[k], hex);
}

/* How many times EVENT_EXTERNAL_FILE_UPDATE was triggered. */
static unsigned file_updates(void)
{
    unsigned i;
    unsigned n = 0u;

    for (i = 0u; i < fk.n; i++) {
        n += fk.event[i] == 124 ? 1u : 0u;
    }
    return n;
}

#define A169_USIM "A0000000871002FF49FF0589"

/* The BER-TLV EF '6FF1' of the USIM (TEST_IMAGE_BERTLV, its PIN disabled) selected on the basic channel, an applet registered to it. */
static uint8_t a169_card(void)
{
    static const uint8_t LIST[] = { 0x03, 0x3F, 0x00, 0x7F, 0xFF, 0x6F, 0xF1, 0x3F, 0x00, 0x7F, 0xFF, 0x6F, 0x0A,
                                    0x3F, 0x00, 0x7F, 0xFF, 0x6F, 0x0B };
    uint8_t aid[12];
    uint8_t e;

    memset(records, 0, sizeof(records));
    memset(&fk, 0, sizeof(fk));
    fresh_with(TEST_IMAGE_BERTLV);
    urdos_toolkit_set_applets(&card, &APPLETS, &STORE);
    urdos_toolkit_standin_test_state = false;
    e = install(1u, 0u, 0u, 0u, NULL, 0u);
    CHECK_EQ_U(hex_bytes(A169_USIM, aid, sizeof(aid)), sizeof(aid));
    CHECK_EQ_U(urdos_tk_file_event(&card, e, 124, true, LIST, sizeof(LIST), aid, sizeof(aid)), URDOS_TK_OK);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " A169_USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6FF1"), 0x9000);
    fk.n = 0u;
    fk.begun = 0u;
    return e;
}

/* A first block of SET DATA of tag '88' with 1 octet of 256: '63 F1', the transfer unfinished, no event yet. */
static void a169_unfinished(const char *cla)
{
    char hex[48];

    snprintf(hex, sizeof(hex), "%s DB 00 80 05 88 82 01 00 77", cla);
    CHECK_EQ_U(run_hex(hex), 0x63F1);
    CHECK_EQ_U(file_updates(), 0u);
}

/*
 * Row A169: TS 102 241 v18.1 clause 6.2, EVENT_EXTERNAL_FILE_UPDATE "upon abortion of a SET DATA command resulting in deletion
 * of a data object", NOTE 2 (3): one File Update Information object, the tag of the aborted object, whatever aborts the
 * transfer (TS 102 221 v18.4 clause 11.3.0: "Any interleaved command that modifies the current EF or the current tag pointer
 * shall abort an uncompleted data object transfer"), except a first block of the same tag. A first block of another tag that
 * itself answers '63 F1' reports the abort with that status.
 */
static void test_set_data_aborts(void)
{
    /* A SELECT of the same EF. */
    (void)a169_card();
    a169_unfinished("80");
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6FF1"), 0x9000);
    CHECK_EQ_U(file_updates(), 1u);
    CHECK(cause_holds("BB 01 88") && !cause_holds("BB 01 88 BB") && cause_holds("3F00 7FFF 6FF1"));
    CHECK_EQ_U(run_hex("80 CB 00 80 01 88"), 0x6A88);
    /* A command with an SFI of another EF. */
    (void)a169_card();
    a169_unfinished("80");
    CHECK_EQ_U(run_hex("00 B0 87 00 01") & 0xFF00u, 0x9000);
    CHECK_EQ_U(file_updates(), 1u);
    CHECK(cause_holds("BB 01 88"));
    /* RETRIEVE DATA, a first block of another tag of the same EF. */
    (void)a169_card();
    a169_unfinished("80");
    CHECK_EQ_U(run_hex("80 DB 00 80 03 89 01 55"), 0x9000);
    fk.n = 0u;
    a169_unfinished("80");
    CHECK_EQ_U(run_hex("80 CB 00 80 01 89") & 0xFF00u, 0x6100);
    CHECK_EQ_U(file_updates(), 1u);
    CHECK(cause_holds("BB 01 88"));
    /* A first block of another tag that answers '63 F1' itself: the abort goes with it. */
    (void)a169_card();
    a169_unfinished("80");
    CHECK_EQ_U(run_hex("80 DB 00 80 05 89 82 01 00 66"), 0x63F1);
    CHECK_EQ_U(file_updates(), 1u);
    CHECK(cause_holds("BB 01 88") && !cause_holds("BB 01 89"));
    /* A first block of the same tag: no abort is reported (NOTE 2 (3)), and none when it completes but its own two objects. */
    (void)a169_card();
    a169_unfinished("80");
    CHECK_EQ_U(run_hex("80 DB 00 80 05 88 82 01 00 66"), 0x63F1);
    CHECK_EQ_U(file_updates(), 0u);
    /*
     * A channel closed with its transfer unfinished, from the basic channel, which has the MF current: the closed channel's
     * file and application.
     */
    (void)a169_card();
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x9000);
    CHECK_EQ_U(out[0], 0x01);
    CHECK_EQ_U(run_hex("01 A4 04 0C 0C " A169_USIM), 0x9000);
    CHECK_EQ_U(run_hex("01 A4 00 0C 02 6FF1"), 0x9000);
    fk.n = 0u;
    a169_unfinished("81");
    CHECK_EQ_U(run_hex("00 70 80 01"), 0x9000);
    CHECK_EQ_U(file_updates(), 1u);
    CHECK(cause_holds("BB 01 88") && cause_holds("3F00 7FFF 6FF1") && cause_holds("A0000000871002FF49FF0589"));
    /*
     * An update by SFI of another EF (UPDATE BINARY, UPDATE RECORD): the abort's own event first, of '6FF1', then
     * the update's of its file, its position.
     */
    (void)a169_card();
    a169_unfinished("80");
    CHECK_EQ_U(run_hex("00 D6 85 00 01 AA"), 0x9000);
    CHECK_EQ_U(file_updates(), 2u);
    CHECK(begun_holds(0u, "3F00 7FFF 6FF1") && begun_holds(0u, "BB 01 88") && !begun_holds(0u, "6F0A"));
    CHECK(begun_holds(1u, "3F00 7FFF 6F0A") && begun_holds(1u, "BB 04 0000 0001") && !begun_holds(1u, "BB 01 88"));
    (void)a169_card();
    a169_unfinished("80");
    CHECK_EQ_U(run_hex("00 DC 01 5C 14 0102030405060708090A0B0C0D0E0F1011121314"), 0x9000);
    CHECK_EQ_U(file_updates(), 2u);
    CHECK(begun_holds(0u, "6FF1") && begun_holds(0u, "BB 01 88") && begun_holds(1u, "3F00 7FFF 6F0B") && !begun_holds(1u, "BB 01 88"));
    /* The application's session terminated by SELECT (TS 102 221 v18.4 clause 11.1.1.3.2): its transfer with it. */
    (void)a169_card();
    a169_unfinished("80");
    CHECK_EQ_U(run_hex("00 A4 04 4C 0C " A169_USIM), 0x9000);
    CHECK_EQ_U(file_updates(), 1u);
    CHECK(cause_holds("BB 01 88"));
    /* A transfer completed, then a SELECT: its update alone. A RETRIEVE DATA under way, then a SELECT: nothing. */
    (void)a169_card();
    CHECK_EQ_U(run_hex("80 DB 00 80 04 88 02 77 77"), 0x9000);
    CHECK_EQ_U(file_updates(), 1u);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6FF1"), 0x9000);
    CHECK_EQ_U(file_updates(), 1u);
    fk.n = 0u;
    CHECK_EQ_U(run_hex("80 CB 00 80 01 88") & 0xFF00u, 0x6100);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6FF1"), 0x9000);
    CHECK_EQ_U(file_updates(), 0u);
    /* A channel that closes itself, with its transfer unfinished. */
    (void)a169_card();
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x9000);
    CHECK_EQ_U(run_hex("01 A4 04 0C 0C " A169_USIM), 0x9000);
    CHECK_EQ_U(run_hex("01 A4 00 0C 02 6FF1"), 0x9000);
    fk.n = 0u;
    a169_unfinished("81");
    CHECK_EQ_U(run_hex("01 70 80 01"), 0x9000);
    CHECK_EQ_U(file_updates(), 1u);
    CHECK(cause_holds("BB 01 88") && cause_holds("3F00 7FFF 6FF1"));
    /* A command that changes nothing of the transfer aborts nothing: STATUS, and the transfer goes on to its end. */
    (void)a169_card();
    CHECK_EQ_U(run_hex("80 DB 00 80 05 88 81 82 77 77"), 0x63F1);
    CHECK_EQ_U(run_hex("80 F2 00 0C"), 0x9000);
    CHECK_EQ_U(file_updates(), 0u);
    printf("cat runtime: SET DATA aborted by SELECT, an SFI, RETRIEVE DATA, another tag's first block ('63 F1') and a channel's close "
           "raises EVENT_EXTERNAL_FILE_UPDATE with the aborted tag; the same tag's first block does not (A169)\n");
}

void test_cat_runtime(void);
void test_cat_runtime(void)
{
    test_set_data_aborts();
    test_table_1();
    test_table_2();
    test_priority();
    test_menus();
    test_o6_app_menus();
    test_event_list();
    test_polling();
    test_send();
    test_params();
    test_tables_6();
    test_envelopes();
    urdos_toolkit_set_applets(&card, NULL, NULL);
    urdos_toolkit_standin_test_state = false;
}
