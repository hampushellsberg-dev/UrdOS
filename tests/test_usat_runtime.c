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
 * UrdOS tests: the (U)SAT Framework of 3GPP TS 31.130 v19.2.0 clauses 6.1.1 to 6.7 in the CAT runtime
 * (core/src/toolkit.c, core/src/usim_toolkit.c), with stand-in applets as tests/test_cat_runtime.c has them.
 * - Table 1, Table 2 and the TERMINAL PROFILE bits transcribed again here and held to urdos/toolkit.h row by row.
 * - Registration (clause 6.3): every named event for an applet with a TAR, TAR_NOT_DEFINED for the formatted ones without
 *   one, the reserved values refused, MO SHORT MESSAGE CONTROL one applet at a time.
 * - Raising (clause 6.2): the unformatted SMS-PP, Cell Broadcast and USSD downloads to every applet registered, the
 *   formatted ones left to the OTA, MO SHORT MESSAGE CONTROL to its one applet with its response, the Event downloads, the
 *   formatted events per TAR with clause 6.1.1's '6F XX', and SET UP EVENT LIST with the 3GPP events (clause 6.7).
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/cat.h"
#include "urdos/ota.h"
#include "urdos/toolkit.h"
#include "urdos/usim_toolkit.h"

/* core/src/toolkit.c's stand-in of the test configuration state (as tests/test_cat_runtime.c declares it). */
extern bool urdos_toolkit_standin_test_state;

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

#define LOG_MAX 32u
static struct {
    unsigned n;
    uint8_t entry[LOG_MAX];
    int16_t event[LOG_MAX];
    bool envelope_response[LOG_MAX];
    uint8_t tag[LOG_MAX];
    uint16_t len[LOG_MAX];
    bool selectable_not[URDOS_TK_ENTRIES_MAX];
    bool post[URDOS_TK_ENTRIES_MAX];
    uint16_t iso[URDOS_TK_ENTRIES_MAX];
    bool begun_response;
    uint8_t begun_tag;
    uint16_t begun_len;
    /* Row A237: the list of the event last begun, and an entry that answers REPLY_BUSY. */
    uint8_t begun_value[URDOS_OTA_CB_LIST_MAX];
    bool busy[URDOS_TK_ENTRIES_MAX];
} fk;

static bool fk_selectable(urdos_card *c, uint8_t entry)
{
    (void)c;
    return !fk.selectable_not[entry];
}

static void fk_begin(urdos_card *c, const urdos_tk_cause *cause, bool envelope_response)
{
    (void)c;
    fk.begun_response = envelope_response;
    fk.begun_tag = cause->tag;
    fk.begun_len = cause->len;
    if (cause->value != NULL && cause->len <= sizeof(fk.begun_value)) {
        memcpy(fk.begun_value, cause->value, cause->len);
    }
}

static uint16_t fk_posted(urdos_card *c, uint8_t *dst, uint16_t cap, uint16_t *sw)
{
    unsigned e;

    (void)c;
    *sw = 0u;
    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (fk.post[e] && cap >= 3u) {
            fk.post[e] = false;
            dst[0] = 0x81u; /* MO SHORT MESSAGE CONTROL's result "Allowed, no modification" (TS 31.111 v19.4 clause 7.3.2.2) */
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
        fk.envelope_response[fk.n] = fk.begun_response;
        fk.tag[fk.n] = fk.begun_tag;
        fk.len[fk.n] = fk.begun_len;
        fk.n++;
    }
    /* What the runtime records of the reason code of an applet's exception (TS 102 241 v18.1). */
    c->toolkit.iso_status = fk.iso[entry];
    if (fk.busy[entry]) {
        fk.busy[entry] = false;
        return URDOS_TK_REPLY_BUSY;
    }
    return URDOS_TK_RETURNED;
}

static urdos_tk_trigger fk_resume(urdos_card *c, uint8_t entry, const uint8_t *response, uint16_t len)
{
    (void)c;
    (void)entry;
    (void)response;
    (void)len;
    return URDOS_TK_RETURNED;
}

static const urdos_tk_applets APPLETS = { fk_selectable, fk_begin, fk_posted, fk_trigger, fk_resume, NULL, NULL, NULL };

static void begin(void)
{
    memset(records, 0, sizeof(records));
    memset(&fk, 0, sizeof(fk));
    fresh();
    urdos_toolkit_set_applets(&card, &APPLETS, &STORE);
    urdos_toolkit_standin_test_state = false;
}

/* An applet entry with `tar` (3 octets) or none. */
static uint8_t install(uint8_t priority, const uint8_t *tar)
{
    urdos_tk_params p;
    uint8_t e = 0xFFu;

    memset(&p, 0, sizeof(p));
    p.priority = priority;
    p.max_text = 16u;
    if (tar != NULL) {
        p.tar_count = 1u;
        memcpy(p.tars, tar, 3u);
    }
    CHECK_EQ_U(urdos_toolkit_install(&card, (uint16_t)(0x200u + priority), &p, &e), URDOS_TK_PARAMS_OK);
    return e;
}

static unsigned triggers_of(uint8_t entry, int16_t event)
{
    unsigned i;
    unsigned k = 0u;

    for (i = 0u; i < fk.n && i < LOG_MAX; i++) {
        k += (fk.entry[i] == entry && fk.event[i] == event) ? 1u : 0u;
    }
    return k;
}

/* Every command the card announces fetched and answered "performed"; the SET UP EVENT LIST's events kept. */
static uint8_t event_list[40];
static unsigned event_list_len;

static unsigned drain(unsigned sw)
{
    unsigned guard;

    for (guard = 0u; guard < 16u && (sw & 0xFF00u) == 0x9100u; guard++) {
        char hex[64];
        uint8_t got[256];
        unsigned got_len;
        unsigned at;
        const uint8_t *v;
        uint16_t n;

        snprintf(hex, sizeof(hex), "80120000%02X", sw & 0xFFu);
        if (run_hex(hex) != 0x9000u || out_len < 2u || out_len - 2u > sizeof(got)) {
            return 0u;
        }
        got_len = (unsigned)(out_len - 2u);
        memcpy(got, out, got_len);
        at = (got[1] == 0x81u) ? 3u : 2u;
        if (got_len > at + 4u && got[at + 3u] == URDOS_CAT_SET_UP_EVENT_LIST &&
            urdos_cat_object(&got[at], (uint16_t)(got_len - at), URDOS_CAT_TAG_EVENT_LIST, &v, &n) && n <= sizeof(event_list)) {
            memcpy(event_list, v, n);
            event_list_len = n;
        }
        snprintf(hex, sizeof(hex), "80140000 0C 8103%02X%02X%02X 02028281 830100", got[at + 2u], got[at + 3u], got[at + 4u]);
        sw = run_hex(hex);
    }
    return sw;
}

static bool listed(uint8_t code)
{
    unsigned i;

    for (i = 0u; i < event_list_len; i++) {
        if (event_list[i] == code) {
            return true;
        }
    }
    return false;
}

/* ---- TS 31.130 v19.2.0 Table 1, transcribed again (page 9) ---- */

static const struct {
    int16_t value;
    const char *name;
} TABLE_1[] = {
    { 2, "EVENT_FORMATTED_SMS_PP_ENV" },
    { 3, "EVENT_FORMATTED_SMS_PP_UPD" },
    { 4, "EVENT_UNFORMATTED_SMS_PP_ENV" },
    { 5, "EVENT_UNFORMATTED_SMS_PP_UPD" },
    { 6, "EVENT_UNFORMATTED_SMS_CB" },
    { 10, "EVENT_MO_SHORT_MESSAGE_CONTROL_BY_NAA" },
    { 24, "EVENT_FORMATTED_SMS_CB" },
    { 30, "EVENT_EVENT_DOWNLOAD_IWLAN_ACCESS_STATUS" },
    { 31, "EVENT_EVENT_DOWNLOAD_NETWORK_REJECTION" },
    { 33, "EVENT_EVENT_DOWNLOAD_CSG_CELL_SELECTION" },
    { 37, "EVENT_EVENT_DOWNLOAD_DATA_CONNECTION_STATUS_CHANGE" },
    { 113, "Reserved for 3GPP (for future usage)" },
    { 114, "Reserved for 3GPP (for future usage)" },
    { 115, "Reserved for 3GPP (for future usage)" },
    { 116, "Reserved for 3GPP (for future usage)" },
    { 117, "EVENT_EVENT_DOWNLOAD_SLICES_STATUS_CHANGE" },
    { 118, "EVENT_EVENT_DOWNLOAD_CAG_CELL_SELECTION" },
    { 119, "EVENT_EVENT_DOWNLOAD_IMS_REGISTRATION" },
    { 120, "EVENT_EVENT_DOWNLOAD_INCOMING_IMS_DATA" },
    { 121, "EVENT_FORMATTED_USSD" },
    { 122, "EVENT_UNFORMATTED_USSD" },
};

static const struct {
    int16_t value;
    const char *name;
    uint8_t raised;
    uint8_t detail;
} CARD_TABLE_1[] = {
#define ROW(value, name, raised, detail) { (value), #name, (uint8_t)(raised), (uint8_t)(detail) },
    URDOS_USAT_EVENT_TABLE(ROW)
#undef ROW
};

/* TS 31.111 v19.4 clause 8.25, the codes of the Event downloads (page 107), by Table 1's value. */
static const struct {
    int16_t value;
    uint8_t code;
} DOWNLOADS[] = { { 30, 0x11u }, { 31, 0x12u }, { 33, 0x15u }, { 37, 0x1Du }, { 117, 0x1Fu }, { 118, 0x1Eu }, { 119, 0x17u }, { 120, 0x18u } };

static void test_table_1(void)
{
    size_t i;

    CHECK_EQ_U(sizeof(CARD_TABLE_1) / sizeof(CARD_TABLE_1[0]), sizeof(TABLE_1) / sizeof(TABLE_1[0]));
    for (i = 0u; i < sizeof(TABLE_1) / sizeof(TABLE_1[0]) && i < sizeof(CARD_TABLE_1) / sizeof(CARD_TABLE_1[0]); i++) {
        char want[96];
        bool reserved = strncmp(TABLE_1[i].name, "Reserved", 8u) == 0;

        CHECK_EQ_U((unsigned)CARD_TABLE_1[i].value, (unsigned)TABLE_1[i].value);
        snprintf(want, sizeof(want), "EVENT_%s", CARD_TABLE_1[i].name);
        if (reserved ? CARD_TABLE_1[i].raised != URDOS_TK_NOT_AN_EVENT : strcmp(want, TABLE_1[i].name) != 0) {
            URDOS_TEST_FAIL("FAILED TS 31.130 Table 1 row %d: the card has %s, the table %s\n", TABLE_1[i].value, want, TABLE_1[i].name);
        }
    }
    /* The Event downloads' codes of clause 8.25, and the envelopes' BTAGs (TS 101 220 v19 Table 7.17). */
    for (i = 0u; i < sizeof(CARD_TABLE_1) / sizeof(CARD_TABLE_1[0]); i++) {
        size_t k;
        int code = -1;

        for (k = 0u; k < sizeof(DOWNLOADS) / sizeof(DOWNLOADS[0]); k++) {
            code = DOWNLOADS[k].value == CARD_TABLE_1[i].value ? DOWNLOADS[k].code : code;
        }
        if (code >= 0) {
            CHECK_EQ_U(CARD_TABLE_1[i].raised, URDOS_TK_BY_EVENT_DOWNLOAD);
            CHECK_EQ_U(CARD_TABLE_1[i].detail, (unsigned)code);
        } else if (strstr(CARD_TABLE_1[i].name, "SMS_PP_ENV") != NULL) {
            CHECK_EQ_U(CARD_TABLE_1[i].detail, 0xD1u);
        } else if (strstr(CARD_TABLE_1[i].name, "SMS_PP_UPD") != NULL) {
            CHECK_EQ_U(CARD_TABLE_1[i].detail, 0xDCu); /* UPDATE RECORD */
        } else if (strstr(CARD_TABLE_1[i].name, "SMS_CB") != NULL) {
            CHECK_EQ_U(CARD_TABLE_1[i].detail, 0xD2u);
        } else if (strstr(CARD_TABLE_1[i].name, "USSD") != NULL) {
            CHECK_EQ_U(CARD_TABLE_1[i].detail, 0xD9u);
        } else if (strstr(CARD_TABLE_1[i].name, "MO_SHORT") != NULL) {
            CHECK_EQ_U(CARD_TABLE_1[i].detail, 0xD5u);
        } else {
            CHECK_EQ_U(CARD_TABLE_1[i].raised, URDOS_TK_NOT_AN_EVENT);
        }
    }
    printf("usat runtime, TS 31.130 v19.2.0 Table 1: 21 rows as transcribed, 8 Event downloads with their codes of TS 31.111 "
           "clause 8.25\n");
}

/* ---- Table 2, transcribed again (page 15) ---- */

static const struct {
    int16_t value;
    bool busy, envelope, response;
    uint8_t how;
} TABLE_2[] = {
    { 2, true, true, true, URDOS_TK_PER_TAR },     { 3, false, true, false, URDOS_TK_PER_TAR }, { 4, true, true, true, URDOS_TK_ALL },
    { 5, false, true, false, URDOS_TK_ALL },       { 24, true, true, false, URDOS_TK_PER_TAR }, { 6, true, true, false, URDOS_TK_ALL },
    { 10, false, true, true, URDOS_TK_ONE },       { 121, true, true, true, URDOS_TK_PER_TAR }, { 122, true, true, true, URDOS_TK_ALL },
    { 30, true, true, false, URDOS_TK_ALL },       { 31, true, true, false, URDOS_TK_ALL },     { 119, true, true, false, URDOS_TK_ALL },
    { 120, true, true, false, URDOS_TK_ALL },      { 37, true, true, false, URDOS_TK_ALL },     { 118, true, true, false, URDOS_TK_ALL },
    { 117, true, true, false, URDOS_TK_ALL },
};

static const struct {
    int16_t value;
    bool busy, envelope, response, proactive;
    uint8_t how;
} CARD_TABLE_2[] = {
#define ROW(value, busy, env, resp, proactive, how) { (value), (busy), (env), (resp), (proactive), (uint8_t)(how) },
    URDOS_USAT_HANDLER_TABLE(ROW)
#undef ROW
};

static void test_table_2(void)
{
    size_t i;

    CHECK_EQ_U(sizeof(CARD_TABLE_2) / sizeof(CARD_TABLE_2[0]), 16u);
    for (i = 0u; i < 16u && i < sizeof(CARD_TABLE_2) / sizeof(CARD_TABLE_2[0]); i++) {
        CHECK_EQ_U((unsigned)CARD_TABLE_2[i].value, (unsigned)TABLE_2[i].value);
        CHECK(CARD_TABLE_2[i].busy == TABLE_2[i].busy && CARD_TABLE_2[i].envelope == TABLE_2[i].envelope &&
              CARD_TABLE_2[i].response == TABLE_2[i].response && CARD_TABLE_2[i].proactive);
        CHECK_EQ_U(CARD_TABLE_2[i].how, TABLE_2[i].how);
    }
    printf("usat runtime, TS 31.130 v19.2.0 Table 2: 16 rows as transcribed\n");
}

/* ---- TS 31.111 v19.4 clause 5.2, the bits of the Event downloads (pages 26 to 28), transcribed again ---- */

static const struct {
    uint8_t code, byte, bit;
} BITS[] = {
    { 0x11u, 25u, 4u }, { 0x11u, 33u, 6u }, { 0x12u, 25u, 5u }, { 0x12u, 25u, 7u }, { 0x12u, 36u, 2u },
    { 0x12u, 36u, 6u }, { 0x15u, 26u, 1u }, { 0x17u, 31u, 7u }, { 0x18u, 31u, 6u }, { 0x1Du, 35u, 2u },
    { 0x1Du, 35u, 3u }, { 0x1Du, 36u, 1u }, { 0x1Eu, 36u, 7u }, { 0x1Fu, 36u, 8u },
};

static const struct {
    uint8_t code, byte, bit;
} CARD_BITS[] = {
#define ROW(code, byte, bit) { (code), (byte), (bit) },
    URDOS_USAT_EVENT_PROFILE_TABLE(ROW)
#undef ROW
};

static void test_profile_bits(void)
{
    size_t i;
    unsigned offered = 0u;

    CHECK_EQ_U(sizeof(CARD_BITS) / sizeof(CARD_BITS[0]), sizeof(BITS) / sizeof(BITS[0]));
    for (i = 0u; i < sizeof(BITS) / sizeof(BITS[0]) && i < sizeof(CARD_BITS) / sizeof(CARD_BITS[0]); i++) {
        CHECK(CARD_BITS[i].code == BITS[i].code && CARD_BITS[i].byte == BITS[i].byte && CARD_BITS[i].bit == BITS[i].bit);
    }
    /*
     * Each row alone offers its event: a profile of only that bit, an applet registered to the event, the SET UP EVENT LIST
     * holds the code; with no bit of the event, the list does not (clause 6.7).
     */
    for (i = 0u; i < sizeof(BITS) / sizeof(BITS[0]); i++) {
        char hex[128];
        size_t k;
        int16_t value = 0;
        uint8_t e;

        for (k = 0u; k < sizeof(DOWNLOADS) / sizeof(DOWNLOADS[0]); k++) {
            value = DOWNLOADS[k].code == BITS[i].code ? DOWNLOADS[k].value : value;
        }
        begin();
        e = install(1u, NULL);
        CHECK_EQ_U(urdos_tk_set_event(&card, e, value), URDOS_TK_OK);
        /* Byte 5 bit 1 (SET UP EVENT LIST) and the row's bit, nothing else. */
        snprintf(hex, sizeof(hex), "80100000 28 00000000 01");
        for (k = 6u; k <= 40u; k++) {
            snprintf(&hex[strlen(hex)], sizeof(hex) - strlen(hex), "%02X", k == BITS[i].byte ? 1u << (BITS[i].bit - 1u) : 0u);
        }
        event_list_len = 0u;
        (void)drain(run_hex(hex));
        if (!listed(BITS[i].code)) {
            URDOS_TEST_FAIL("FAILED profile bit %u.%u does not offer event '%02X'\n", BITS[i].byte, BITS[i].bit, BITS[i].code);
        }
        offered++;
        begin();
        e = install(1u, NULL);
        CHECK_EQ_U(urdos_tk_set_event(&card, e, value), URDOS_TK_OK);
        event_list_len = 0u;
        (void)drain(run_hex("80100000 05 0000000001"));
        CHECK(!listed(BITS[i].code));
    }
    printf("usat runtime, TS 31.111 v19.4 clause 5.2: %u profile bits, each offering its Event download to SET UP EVENT LIST alone\n",
           offered);
}

/* ---- clause 6.3, registration ---- */

static void test_registration(void)
{
    static const uint8_t TAR_A[3] = { 0xB0, 0x00, 0x10 };
    size_t i;
    uint8_t with;
    uint8_t without;
    uint8_t other;

    begin();
    with = install(1u, TAR_A);
    without = install(2u, NULL);
    for (i = 0u; i < sizeof(TABLE_1) / sizeof(TABLE_1[0]); i++) {
        int16_t v = TABLE_1[i].value;
        bool reserved = v >= 113 && v <= 116;
        bool formatted = v == 2 || v == 3 || v == 24 || v == 121;

        CHECK_EQ_U(urdos_tk_set_event(&card, with, v), reserved ? URDOS_TK_EVENT_NOT_SUPPORTED : URDOS_TK_OK);
        CHECK(urdos_tk_is_event_set(&card, with, v) == !reserved);
        if (v != 10) {
            CHECK_EQ_U(urdos_tk_set_event(&card, without, v),
                       reserved ? URDOS_TK_EVENT_NOT_SUPPORTED : (formatted ? URDOS_TK_TAR_NOT_DEFINED : URDOS_TK_OK));
            CHECK(urdos_tk_is_event_set(&card, without, v) == (!reserved && !formatted));
        }
    }
    /* MO SHORT MESSAGE CONTROL: one applet at a time, "if a Toolkit Applet is registered to this event but not in selectable state". */
    fk.selectable_not[with] = true;
    CHECK_EQ_U(urdos_tk_set_event(&card, without, 10), URDOS_TK_EVENT_ALREADY_REGISTERED);
    other = install(3u, NULL);
    CHECK_EQ_U(urdos_tk_set_events(&card, other, (const int16_t[]){ 4, 10 }, 2u), URDOS_TK_EVENT_ALREADY_REGISTERED);
    CHECK(!urdos_tk_is_event_set(&card, other, 4));
    CHECK_EQ_U(urdos_tk_clear_event(&card, with, 10), URDOS_TK_OK);
    CHECK_EQ_U(urdos_tk_set_event(&card, without, 10), URDOS_TK_OK);
    printf("usat runtime, clause 6.3: 17 events registered with a TAR, TAR_NOT_DEFINED for the 4 formatted ones without, the 4 "
           "reserved refused, MO SHORT MESSAGE CONTROL one applet at a time\n");
}

/* ---- clause 6.2, raising ---- */

/* An SMS-PP download: device identities, the SMS TPDU of an SMS-DELIVER from TP-OA "1234" with `first`, `pid` and user data `ud`. */
static unsigned sms_pp(uint8_t first, uint8_t pid, const char *ud)
{
    char hex[600];
    uint8_t scratch[200];
    size_t n = hex_bytes(ud, scratch, sizeof(scratch));
    unsigned tpdu = (unsigned)(1u + 4u + 1u + 1u + 7u + 1u + n);

    snprintf(hex, sizeof(hex), "80C20000 %02X D1%02X 82028381 8B%02X %02X 04812143 %02X F6 11111111111111 %02X %s", 6u + tpdu + 2u,
             4u + 2u + tpdu, tpdu, first, pid, (unsigned)n, ud);
    return run_hex(hex);
}

/* A Cell Broadcast download of Message Identifier `mid`: its 88-octet page. */
static unsigned cell_broadcast(unsigned mid)
{
    char hex[600];
    unsigned k;

    snprintf(hex, sizeof(hex), "80C20000 60 D25E 82028381 8C58 0000 %04X F6 11", mid);
    for (k = 0u; k < 82u; k++) {
        snprintf(&hex[strlen(hex)], sizeof(hex) - strlen(hex), "%02X", k);
    }
    return run_hex(hex);
}

static void test_raising(void)
{
    static const uint8_t TAR_A[3] = { 0xB0, 0x00, 0x10 };
    static const uint8_t TAR_B[3] = { 0xB0, 0x00, 0x20 };
    static const uint8_t TAR_C[3] = { 0xB0, 0x00, 0x30 };
    uint8_t a;
    uint8_t b;
    uint8_t posted[8];
    uint16_t posted_len = 0u;

    begin();
    (void)drain(run_hex(TEST_MAXIMAL_PROFILE));
    a = install(1u, TAR_A);
    b = install(2u, TAR_B);
    CHECK_EQ_U(urdos_tk_set_events(&card, a, (const int16_t[]){ 2, 4, 6, 24, 121, 122, 119, 33 }, 8u), URDOS_TK_OK);
    CHECK_EQ_U(urdos_tk_set_events(&card, b, (const int16_t[]){ 2, 4, 6, 10 }, 4u), URDOS_TK_OK);
    (void)drain(run_hex("80F2000C00"));
    /* Unformatted SMS-PP: both applets (n/n), the first with the EnvelopeResponseHandler, the envelope's list in the handler. */
    fk.n = 0u;
    CHECK_EQ_U(sms_pp(0x04u, 0x00u, "48656C6C6F"), 0x9000);
    CHECK_EQ_U(triggers_of(a, 4), 1u);
    CHECK_EQ_U(triggers_of(b, 4), 1u);
    CHECK_EQ_U(fk.n, 2u);
    CHECK(fk.envelope_response[0] && fk.tag[0] == 0xD1u && fk.len[0] == 4u + 2u + 20u);
    /* A data download with a CPI is formatted: the OTA's, no applet's unformatted event (no receiver: nothing). */
    fk.n = 0u;
    CHECK_EQ_U(sms_pp(0x44u, 0x7Fu, "027000 0005 0D00 00"), 0x9000);
    CHECK_EQ_U(fk.n, 0u);
    /* A data download with no header, or with one without the CPI or a concatenation, is unformatted. */
    CHECK_EQ_U(sms_pp(0x04u, 0x7Fu, "0102"), 0x9000);
    CHECK_EQ_U(sms_pp(0x44u, 0x7Fu, "0224000102"), 0x9000);
    CHECK_EQ_U(fk.n, 4u);
    /* Cell Broadcast: unformatted to both, a Message Identifier of '1080' to '109F' left to the OTA. */
    fk.n = 0u;
    CHECK_EQ_U(cell_broadcast(0x1000u), 0x9000);
    CHECK_EQ_U(cell_broadcast(0x107Fu), 0x9000);
    CHECK_EQ_U(cell_broadcast(0x10A0u), 0x9000);
    CHECK_EQ_U(triggers_of(a, 6) + triggers_of(b, 6), 6u);
    fk.n = 0u;
    CHECK_EQ_U(cell_broadcast(0x1080u), 0x9000);
    CHECK_EQ_U(cell_broadcast(0x109Fu), 0x9000);
    CHECK_EQ_U(fk.n, 0u);
    /* USSD: unformatted to its applet; DCS '96' with the PFI's "formatted" left to the OTA. */
    fk.n = 0u;
    CHECK_EQ_U(run_hex("80C20000 0B D909 82028381 8A03 0F4142"), 0x9000);
    CHECK_EQ_U(run_hex("80C20000 0B D909 82028381 8A03 960003"), 0x9000);
    CHECK_EQ_U(run_hex("80C20000 0B D909 82028381 8A03 960103"), 0x9000);
    CHECK_EQ_U(triggers_of(a, 122), 2u);
    CHECK_EQ_U(fk.n, 2u);
    /* MO SHORT MESSAGE CONTROL to its one applet, its posted response the ENVELOPE's ('61 XX'). */
    fk.n = 0u;
    fk.post[b] = true;
    CHECK_EQ_U(run_hex("80C20000 06 D504 02028281"), 0x6103);
    CHECK_EQ_U(triggers_of(b, 10), 1u);
    CHECK_EQ_U(fk.n, 1u);
    /* The Event downloads: IMS Registration ('17') and CSG cell selection ('15', the row Table 2 lacks: n/n). */
    fk.n = 0u;
    CHECK_EQ_U(run_hex("80C20000 09 D607 990117 02028281"), 0x9000);
    CHECK_EQ_U(run_hex("80C20000 09 D607 990115 02028281"), 0x9000);
    CHECK_EQ_U(triggers_of(a, 119), 1u);
    CHECK_EQ_U(triggers_of(a, 33), 1u);
    /* The formatted events per TAR (urdos_usat_trigger_tar, what the OTA calls once the security is verified). */
    fk.n = 0u;
    CHECK_EQ_U(urdos_usat_trigger_tar(&card, 2, TAR_B, 0xD1u, NULL, 0u, posted, sizeof(posted), &posted_len), URDOS_SW_OK);
    CHECK_EQ_U(triggers_of(b, 2), 1u);
    CHECK_EQ_U(fk.n, 1u);
    CHECK_EQ_U(urdos_usat_trigger_tar(&card, 2, TAR_C, 0xD1u, NULL, 0u, posted, sizeof(posted), &posted_len), URDOS_TK_NOT_TAKEN);
    CHECK_EQ_U(urdos_usat_trigger_tar(&card, 4, TAR_A, 0xD1u, NULL, 0u, posted, sizeof(posted), &posted_len), URDOS_TK_NOT_TAKEN);
    CHECK_EQ_U(urdos_usat_trigger_tar(&card, 24, TAR_B, 0xD2u, NULL, 0u, posted, sizeof(posted), &posted_len), URDOS_TK_NOT_TAKEN);
    CHECK_EQ_U(fk.n, 1u);
    /* Its post() is the PoR's additional data; clause 6.1.1: '6F XX' passes for EVENT_FORMATTED_SMS_PP_ENV only. */
    fk.post[a] = true;
    CHECK_EQ_U(urdos_usat_trigger_tar(&card, 2, TAR_A, 0xD1u, NULL, 0u, posted, sizeof(posted), &posted_len), URDOS_SW_OK);
    CHECK(posted_len == 3u && posted[0] == 0x81u);
    fk.iso[a] = 0x6F42u;
    CHECK_EQ_U(urdos_usat_trigger_tar(&card, 2, TAR_A, 0xD1u, NULL, 0u, posted, sizeof(posted), &posted_len), 0x6F42u);
    CHECK_EQ_U(urdos_usat_trigger_tar(&card, 24, TAR_A, 0xD2u, NULL, 0u, posted, sizeof(posted), &posted_len), URDOS_SW_OK);
    CHECK_EQ_U(urdos_usat_trigger_tar(&card, 121, TAR_A, 0xD9u, NULL, 0u, posted, sizeof(posted), &posted_len), URDOS_SW_OK);
    fk.iso[a] = 0x6A80u;
    CHECK_EQ_U(urdos_usat_trigger_tar(&card, 2, TAR_A, 0xD1u, NULL, 0u, posted, sizeof(posted), &posted_len), URDOS_SW_OK);
    printf("usat runtime, clause 6.2: unformatted SMS-PP, Cell Broadcast and USSD to every applet registered and the formatted to "
           "the OTA, MO SHORT MESSAGE CONTROL to its applet with its response, the Event downloads, the formatted events per TAR "
           "with '6F XX' (clause 6.1.1)\n");
}

/* The classifier, at its edges (TS 31.115 v19 clauses 4.2, 5.2 and Annex A). */
static void test_formatted(void)
{
    uint8_t v[120];
    size_t n;

    n = hex_bytes("82028381 8B16 44 04812143 7F F6 11111111111111 07 0500030A0201 00", v, sizeof(v));
    CHECK(urdos_usat_formatted(0xD1u, v, (uint16_t)n)); /* a concatenated segment without the CPI */
    n = hex_bytes("82028381 8B13 44 04812143 7F F6 11111111111111 04 03700100", v, sizeof(v));
    CHECK(!urdos_usat_formatted(0xD1u, v, (uint16_t)n)); /* a CPI with data is no CPI */
    n = hex_bytes("82028381 8B12 45 04812143 7F F6 11111111111111 03 027000", v, sizeof(v));
    CHECK(!urdos_usat_formatted(0xD1u, v, (uint16_t)n)); /* an SMS-SUBMIT's MTI */
    n = hex_bytes("82028381 8B12 44 04812143 7F F6 11111111111111 03 037000", v, sizeof(v));
    CHECK(!urdos_usat_formatted(0xD1u, v, (uint16_t)n)); /* a header past the TPDU */
    n = hex_bytes("82028381 8B12 44 04812143 7F F6 11111111111111 03 027000", v, sizeof(v));
    CHECK(urdos_usat_formatted(0xD1u, v, (uint16_t)n));
    CHECK(!urdos_usat_formatted(0xD6u, v, (uint16_t)n));
    n = hex_bytes("82028381 8B12 44 04812143 00 F6 11111111111111 03 027000", v, sizeof(v));
    CHECK(!urdos_usat_formatted(0xD1u, v, (uint16_t)n)); /* a CPI without TP-PID '7F' */
    printf("usat runtime, the formatted messages: CPI, concatenation, MTI and header bounds\n");
}

/* TERMINAL CAPABILITY: the template's value kept as sent, for TerminalCapabilityHandler (TS 102 241 v18.1 Annex A). */
static void test_capability(void)
{
    begin();
    CHECK(!card.terminal.capability_received);
    CHECK_EQ_U(run_hex("80 AA 00 00 07 A9 05 80 03 01 3C FF"), 0x9000);
    CHECK(card.terminal.capability_received && card.terminal_capability.kept && card.terminal_capability.len == 5u &&
          card.terminal_capability.value[0] == 0x80u && card.terminal_capability.value[4] == 0xFFu);
    printf("usat runtime, TERMINAL CAPABILITY's template kept as sent\n");
}

/* Page `number` of `total` of a Cell Broadcast message, Serial Number `serial`, Message Identifier `mid`: user octet k is fill + k. */
static unsigned cb_page(unsigned serial, unsigned mid, unsigned number, unsigned total, unsigned fill)
{
    char hex[600];
    unsigned k;

    snprintf(hex, sizeof(hex), "80C20000 60 D25E 82028381 8C58 %04X %04X F6 %X%X", serial, mid, number, total);
    for (k = 0u; k < 82u; k++) {
        snprintf(&hex[strlen(hex)], sizeof(hex) - strlen(hex), "%02X", (fill + k) & 0xFFu);
    }
    return run_hex(hex);
}

/* Whether the list last begun is the message of `total` pages (fill 16 * n for page n) after the header of page `last`. */
static bool cb_linked(unsigned serial, unsigned mid, unsigned last, unsigned total)
{
    const uint8_t *v = fk.begun_value;
    unsigned object = 6u + total * 82u;
    unsigned at = 0u;
    unsigned n;
    unsigned k;

    if (fk.begun_tag != 0xD2u || v[0] != 0x82u || v[1] != 0x02u || v[2] != 0x83u || v[3] != 0x81u || v[4] != 0x8Cu) {
        return false;
    }
    at = 5u;
    if (object > 0xFFu) {
        if (v[at] != 0x82u || v[at + 1u] != (uint8_t)(object >> 8) || v[at + 2u] != (uint8_t)object) {
            return false;
        }
        at += 3u;
    } else {
        if (v[at] != 0x81u || v[at + 1u] != (uint8_t)object) {
            return false;
        }
        at += 2u;
    }
    if (fk.begun_len != at + object || v[at] != (uint8_t)(serial >> 8) || v[at + 1u] != (uint8_t)serial ||
        v[at + 2u] != (uint8_t)(mid >> 8) || v[at + 3u] != (uint8_t)mid || v[at + 4u] != 0xF6u ||
        v[at + 5u] != (uint8_t)((last << 4) | total)) {
        return false;
    }
    at += 6u;
    for (n = 1u; n <= total; n++) {
        for (k = 0u; k < 82u; k++) {
            if (v[at++] != (uint8_t)(16u * n + k)) {
                return false;
            }
        }
    }
    return true;
}

static bool cb_place_clear(void)
{
    size_t i;

    for (i = 0u; i < sizeof(card.ota_octets.cb_list); i++) {
        if (card.ota_octets.cb_list[i] != 0u) {
            return false;
        }
    }
    return true;
}

/*
 * Row A237: TS 31.130 v19.2.0 clause 6.2, "it is the responsibility of the (U)SAT Framework to link single pages together
 * to re-assemble the original message ... placed in one Cell Broadcast page TLV ... The message parameters shall correspond
 * to the ones in the last received Cell Broadcast page"; TS 23.041 v19.4 clause 9.4.1.2.4: up to 15 pages, linked by their
 * Serial Number and Message Identifier (clause 9.4.1.2.1). Two applets of EVENT_UNFORMATTED_SMS_CB each get it whole.
 */
static void test_cb_pages(void)
{
    static const uint8_t TAR_A[3] = { 0xB0, 0x00, 0x10 };
    static const uint8_t TAR_B[3] = { 0xB0, 0x00, 0x20 };
    static const unsigned ORDER[15] = { 15u, 6u, 1u, 14u, 2u, 13u, 3u, 12u, 4u, 11u, 5u, 10u, 7u, 9u, 8u };
    uint8_t a;
    uint8_t b;
    unsigned i;
    unsigned total;

    begin();
    (void)drain(run_hex(TEST_MAXIMAL_PROFILE));
    a = install(1u, TAR_A);
    b = install(2u, TAR_B);
    CHECK_EQ_U(urdos_tk_set_events(&card, a, (const int16_t[]){ 6 }, 1u), URDOS_TK_OK);
    CHECK_EQ_U(urdos_tk_set_events(&card, b, (const int16_t[]){ 6 }, 1u), URDOS_TK_OK);
    (void)drain(run_hex("80F2000C00"));
    /*
     * As many pages as the runtime's list holds (URDOS_OTA_CB_PAGES_MAX, 8), out of order, one of them twice: nothing until
     * the last, then the whole to both.
     */
    CHECK_EQ_U(URDOS_OTA_CB_PAGES_MAX, 8u);
    CHECK(URDOS_OTA_CB_LIST_MAX <= URDOS_OTA_APPLET_LIST_MAX);
    fk.n = 0u;
    for (i = 0u; i < 15u; i++) {
        if (ORDER[i] > URDOS_OTA_CB_PAGES_MAX) {
            continue;
        }
        CHECK_EQ_U(fk.n, 0u);
        CHECK_EQ_U(cb_page(0x4001u, 0x1000u, ORDER[i], URDOS_OTA_CB_PAGES_MAX, 16u * ORDER[i]), 0x9000);
        if (ORDER[i] == 2u) {
            CHECK_EQ_U(cb_page(0x4001u, 0x1000u, ORDER[i], URDOS_OTA_CB_PAGES_MAX, 0xEEu), 0x9000);
        }
    }
    CHECK_EQ_U(triggers_of(a, 6), 1u);
    CHECK_EQ_U(triggers_of(b, 6), 1u);
    CHECK_EQ_U(fk.len[0], 4u + 1u + 3u + 6u + URDOS_OTA_CB_PAGES_MAX * 82u);
    CHECK(cb_linked(0x4001u, 0x1000u, 8u, URDOS_OTA_CB_PAGES_MAX));
    CHECK(card.ota.cat_max == 0u && card.ota.cat_mask == 0u && !card.ota.cat_dirty && cb_place_clear());
    /* Every count of pages from 2 on in order, its length in two octets or three. */
    for (total = 2u; total <= URDOS_OTA_CB_PAGES_MAX; total++) {
        fk.n = 0u;
        for (i = 1u; i <= total; i++) {
            CHECK_EQ_U(cb_page(0x4100u + total, 0x1001u, i, total, 16u * i), 0x9000);
        }
        CHECK_EQ_U(fk.n, 2u);
        CHECK(cb_linked(0x4100u + total, 0x1001u, total, total));
    }
    /* A message of more pages than the list holds (9 to 15) is not taken, nor does it touch the slot: "Insufficient memory". */
    CHECK_EQ_U(cb_page(0x4801u, 0x1008u, 1u, 3u, 16u), 0x9000);
    for (total = URDOS_OTA_CB_PAGES_MAX + 1u; total <= 15u; total++) {
        fk.n = 0u;
        card.ota.last_status = 0u;
        for (i = 1u; i <= total; i++) {
            CHECK_EQ_U(cb_page(0x4200u + total, 0x1001u, i, total, 16u * i), 0x9000);
        }
        CHECK_EQ_U(fk.n, 0u);
        CHECK_EQ_U(card.ota.last_status, URDOS_OTA_INSUFFICIENT_MEMORY);
        CHECK(card.ota.cat_max == 3u && card.ota.cat_mask == 0x01u);
    }
    /* A page of another Serial Number drops the message in the slot; its own pages complete it. */
    fk.n = 0u;
    CHECK_EQ_U(cb_page(0x4201u, 0x1002u, 1u, 3u, 16u), 0x9000);
    CHECK_EQ_U(cb_page(0x4201u, 0x1002u, 2u, 3u, 32u), 0x9000);
    CHECK_EQ_U(cb_page(0x4202u, 0x1002u, 1u, 3u, 16u), 0x9000);
    CHECK_EQ_U(cb_page(0x4201u, 0x1002u, 3u, 3u, 48u), 0x9000);
    CHECK_EQ_U(fk.n, 0u);
    CHECK_EQ_U(cb_page(0x4202u, 0x1002u, 3u, 3u, 48u), 0x9000);
    CHECK_EQ_U(cb_page(0x4202u, 0x1002u, 2u, 3u, 32u), 0x9000);
    CHECK_EQ_U(fk.n, 0u);
    CHECK_EQ_U(cb_page(0x4202u, 0x1002u, 1u, 3u, 16u), 0x9000);
    CHECK_EQ_U(fk.n, 2u);
    CHECK(cb_linked(0x4202u, 0x1002u, 1u, 3u));
    /* And one of another Message Identifier. */
    fk.n = 0u;
    CHECK_EQ_U(cb_page(0x4301u, 0x1003u, 1u, 2u, 16u), 0x9000);
    CHECK_EQ_U(cb_page(0x4301u, 0x1004u, 2u, 2u, 32u), 0x9000);
    CHECK_EQ_U(cb_page(0x4301u, 0x1003u, 2u, 2u, 32u), 0x9000);
    CHECK_EQ_U(fk.n, 0u);
    /* A page numbered past its total is not one of the message (the runtime gives it as it is); the slot keeps its own. */
    CHECK_EQ_U(cb_page(0x4401u, 0x1005u, 1u, 2u, 16u), 0x9000);
    CHECK_EQ_U(cb_page(0x4401u, 0x1005u, 3u, 2u, 48u), 0x9000);
    CHECK(fk.n == 2u && fk.len[0] == 4u + 2u + 88u);
    CHECK_EQ_U(cb_page(0x4401u, 0x1005u, 2u, 2u, 32u), 0x9000);
    CHECK_EQ_U(fk.n, 4u);
    CHECK(cb_linked(0x4401u, 0x1005u, 2u, 2u));
    /*
     * REPLY_BUSY of the one applet registered on the last page (TS 31.130 v19.2.0 Table 2, "Reply busy allowed": with one
     * applet triggered): '93 00', the other pages kept, the retry of that page completes it.
     */
    CHECK_EQ_U(urdos_tk_clear_event(&card, b, 6), URDOS_TK_OK);
    (void)drain(run_hex("80F2000C00"));
    fk.n = 0u;
    for (i = 1u; i <= 7u; i++) {
        if (i == 7u) {
            fk.busy[a] = true;
            CHECK_EQ_U(cb_page(0x4501u, 0x1006u, i, 7u, 16u * i), 0x9300);
            CHECK(card.ota.cat_max == 7u && card.ota.cat_mask == 0x003Fu);
            fk.n = 0u;
        }
        CHECK_EQ_U(cb_page(0x4501u, 0x1006u, i, 7u, 16u * i), 0x9000);
    }
    CHECK_EQ_U(fk.n, 1u);
    CHECK(cb_linked(0x4501u, 0x1006u, 7u, 7u));
    /* An unformatted short message of two segments is linked in the slot of segments, as an SMS TPDU ('8B'). */
    CHECK_EQ_U(urdos_tk_set_events(&card, a, (const int16_t[]){ 4 }, 1u), URDOS_TK_OK);
    (void)drain(run_hex("80F2000C00"));
    fk.n = 0u;
    CHECK_EQ_U(sms_pp(0x44u, 0x7Fu, "0500032A0201 4142"), 0x9000);
    CHECK_EQ_U(sms_pp(0x44u, 0x7Fu, "0500032A0202 4344"), 0x9000);
    CHECK_EQ_U(fk.n, 1u);
    CHECK(fk.tag[0] == 0xD1u && fk.len[0] > 4u && fk.begun_value[4] == 0x8Bu && cb_place_clear());
    /* With no applet registered the pages are not kept. */
    CHECK_EQ_U(urdos_tk_clear_event(&card, a, 6), URDOS_TK_OK);
    (void)drain(run_hex("80F2000C00"));
    fk.n = 0u;
    CHECK_EQ_U(cb_page(0x4601u, 0x1007u, 1u, 7u, 16u), 0x9000);
    CHECK(card.ota.cat_max == 0u && cb_place_clear());
    /* A Command Packet over Cell Broadcast stays within the slot's five pages: a sixth is not taken (UX-49). */
    CHECK_EQ_U(cb_page(0x4701u, 0x1080u, 1u, 6u, 16u), 0x9000);
    CHECK_EQ_U(card.ota.last_status, URDOS_OTA_INSUFFICIENT_MEMORY);
    CHECK_EQ_U(card.ota.cat_max, 0u);
    CHECK_EQ_U(fk.n, 0u);
    printf("usat runtime: unformatted Cell Broadcast messages of 2 to 8 pages linked in place for two applets, in and out of order, "
           "9 to 15 not taken, another Serial Number or Message Identifier dropping the slot, REPLY_BUSY retried; a Command Packet at 5 "
           "pages (A237)\n");
}

void test_usat_runtime(void);
void test_usat_runtime(void)
{
    test_cb_pages();
    test_table_1();
    test_table_2();
    test_profile_bits();
    test_registration();
    test_raising();
    test_formatted();
    test_capability();
}
