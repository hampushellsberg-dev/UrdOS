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
 * UrdOS: the card application toolkit as far as this build has it.
 *
 * The card takes the terminal's capabilities and profile and keeps them for the card session, and
 * holds one proactive command at a time for FETCH and its TERMINAL RESPONSE (TS 102 223 v18.3
 * clauses 6.2 to 6.10). The commands come from the toolkit applications of the build (C code, not
 * applets), through the runtime of core/src/toolkit.c, which keeps the event list and the timers they
 * share. The default image has no application. How each kind of envelope is answered when none takes
 * it is part of the table below, so that no kind falls through to a default.
 */
#ifndef URDOS_TOOLKIT_H
#define URDOS_TOOLKIT_H

#include <stdbool.h>
#include <stdint.h>

#include "urdos/sw.h"

/* Bytes of a TERMINAL PROFILE the card keeps (TS 102 223 v18.3 clause 5.2 names 39 and reserves the ones after). */
#define URDOS_TERMINAL_PROFILE_MAX 64u
/* Octets of the Terminal capability template's value a short TERMINAL CAPABILITY can carry: 255 less 'A9', '81' and the length. */
#define URDOS_TERMINAL_CAPABILITY_MAX 252u
/* Bytes kept of each eUICC-related capability object (TS 102 221 v18.4 clause 11.1.19.2.4). */
#define URDOS_EUICC_CAPABILITY_MAX 4u

/* What the terminal told with TERMINAL CAPABILITY and TERMINAL PROFILE in this card session. */
typedef struct urdos_terminal {
    bool capability_received;
    bool has_power_supply;       /* tag '80' */
    uint8_t supply_class;        /* as in the ATR, Table 6.1 */
    uint8_t supply_ma;
    uint8_t clock;               /* in 0,1 MHz; 'FF': not indicated */
    bool extended_channels;      /* tag '81' */
    bool has_interfaces;         /* tag '82' */
    uint8_t interfaces;
    bool has_sgp22;              /* tag '83' */
    uint8_t sgp22_len;
    uint8_t sgp22[URDOS_EUICC_CAPABILITY_MAX];
    bool has_sgp32;              /* tag '84' */
    uint8_t sgp32_len;
    uint8_t sgp32[URDOS_EUICC_CAPABILITY_MAX];
    bool profile_received;
    uint8_t profile_len;
    uint8_t profile[URDOS_TERMINAL_PROFILE_MAX];
} urdos_terminal;

/*
 * The value of the Terminal capability template ('A9') as the terminal sent it, for uicc.system's
 * TerminalCapabilityHandler (TS 102 241 v18.1 Annex A). Beside urdos_terminal, not in it: SUSPEND
 * UICC keeps urdos_terminal in an item of URDOS_PLATFORM_SUSPENDED_MOST octets that has no room
 * for it; after a RESUME the handler is unavailable until the terminal sends the command again.
 */
typedef struct {
    bool kept;
    uint8_t len;
    uint8_t value[URDOS_TERMINAL_CAPABILITY_MAX];
} urdos_terminal_capability;

/*
 * How an envelope is answered while no toolkit application exists on the card.
 *
 * The answer is chosen by what the terminal does with it. An error on a request for a decision
 * makes the terminal drop the call, the message or the data connection (TS 31.111 v19.4 clauses
 * 7.3.1.1 and 7.3.2.1), so a card without an application answers '90 00': allowed, not modified.
 * A data download is acknowledged to the network with '90 00' and with '6F XX' alike (clause
 * 7.1.1.1); the card says '6F 00' because it did not process it.
 */
typedef enum {
    /* A report of something that happened: there is nobody to tell, and nothing is owed. '90 00'. */
    URDOS_ENVELOPE_REPORT = 1,
    /* The terminal asks for a decision: no data with '90 00' lets it go ahead unchanged. */
    URDOS_ENVELOPE_DECISION,
    /* Data for an application. None is here to take it, and the card does not pretend it did: '6F 00'. */
    URDOS_ENVELOPE_DATA,
    /* No envelope this card takes: the other direction, reserved, or a class it does not support. '6A 81'. */
    URDOS_ENVELOPE_NOT_SUPPORTED,
    /*
     * A data download that may carry a secured packet (core/src/ota.c, G4): the packet is acted on, or the envelope
     * carries none the card takes; '90 00', with the response packet as its data when one goes back in it.
     */
    URDOS_ENVELOPE_SECURED_PACKET
} urdos_envelope_kind;

/*
 * X(tag, name, kind): TS 101 220 v19 Table 7.17 whole, 22 rows. 'D2' CELL BROADCAST
 * DOWNLOAD and 'D9' USSD DOWNLOAD are data downloads that may carry a secured packet (TS
 * 31.115 v19 clauses 5 and 6; core/src/ota.c urdos_ota_cell_broadcast, urdos_ota_ussd),
 * as 'D1' is. tests/test_terminal.c enumerates them against its own transcription.
 */
#define URDOS_ENVELOPE_TABLE(X)                                              \
    X(0xCFu, PROPRIETARY, URDOS_ENVELOPE_NOT_SUPPORTED)                      \
    X(0xD0u, PROACTIVE_COMMAND, URDOS_ENVELOPE_NOT_SUPPORTED)                \
    X(0xD1u, SMS_PP_DOWNLOAD, URDOS_ENVELOPE_SECURED_PACKET)                 \
    X(0xD2u, CELL_BROADCAST_DOWNLOAD, URDOS_ENVELOPE_SECURED_PACKET)         \
    X(0xD3u, MENU_SELECTION, URDOS_ENVELOPE_REPORT)                          \
    X(0xD4u, CALL_CONTROL, URDOS_ENVELOPE_DECISION)                          \
    X(0xD5u, MO_SHORT_MESSAGE_CONTROL, URDOS_ENVELOPE_DECISION)              \
    X(0xD6u, EVENT_DOWNLOAD, URDOS_ENVELOPE_REPORT)                          \
    X(0xD7u, TIMER_EXPIRATION, URDOS_ENVELOPE_REPORT)                        \
    X(0xD8u, INTRA_UICC, URDOS_ENVELOPE_NOT_SUPPORTED)                       \
    X(0xD9u, USSD_DOWNLOAD, URDOS_ENVELOPE_SECURED_PACKET)                   \
    X(0xDAu, MMS_TRANSFER_STATUS, URDOS_ENVELOPE_REPORT)                     \
    X(0xDBu, MMS_NOTIFICATION_DOWNLOAD, URDOS_ENVELOPE_DATA)                 \
    X(0xDCu, TERMINAL_APPLICATION, URDOS_ENVELOPE_REPORT)                    \
    X(0xDDu, GEOGRAPHICAL_LOCATION_REPORTING, URDOS_ENVELOPE_REPORT)         \
    X(0xDEu, ENVELOPE_CONTAINER, URDOS_ENVELOPE_NOT_SUPPORTED)               \
    X(0xDFu, PROSE_REPORT, URDOS_ENVELOPE_REPORT)                            \
    X(0xE0u, PROSE_5G_REPORT, URDOS_ENVELOPE_REPORT)                         \
    X(0xE1u, RESERVED_3GPP_1, URDOS_ENVELOPE_NOT_SUPPORTED)                  \
    X(0xE2u, RESERVED_3GPP_2, URDOS_ENVELOPE_NOT_SUPPORTED)                  \
    X(0xE3u, RESERVED_3GPP_3, URDOS_ENVELOPE_NOT_SUPPORTED)                  \
    X(0xE4u, RESERVED_GSMA, URDOS_ENVELOPE_NOT_SUPPORTED)

typedef struct {
    uint8_t tag;
    uint8_t kind; /* urdos_envelope_kind */
} urdos_envelope_row;

extern const urdos_envelope_row urdos_envelope_rows[];
extern const unsigned urdos_envelope_row_count;

/* A proactive command, the 'D0' object of TS 102 223 v18.3 clause 6.6: at most what '91 XX' can announce. */
#define URDOS_PROACTIVE_MAX 255u
/* The bytes of additional information on a result the card keeps (TS 102 223 v18.3 clause 8.12). */
#define URDOS_RESULT_ADDITIONAL_MAX 8u
/*
 * The commands the card takes after a FETCH before it stops waiting for the TERMINAL
 * RESPONSE: "Under no circumstances shall the UICC wait indefinitely for a TERMINAL
 * RESPONSE" (TS 102 223 v18.3 clause 6.8.0). A count, because the card has no clock.
 */
#define URDOS_PROACTIVE_PATIENCE 32u

typedef enum {
    URDOS_PROACTIVE_IDLE = 0,
    /* Issued and not fetched: '91 XX' reminds the terminal until it is (clause 6.3). */
    URDOS_PROACTIVE_PENDING,
    /* Fetched, waiting for its TERMINAL RESPONSE. */
    URDOS_PROACTIVE_FETCHED
} urdos_proactive_state;

/* How the last proactive command ended, for the application that issued it. */
typedef enum {
    URDOS_OUTCOME_NONE = 0,
    /* A TERMINAL RESPONSE the card understood: its result is below. */
    URDOS_OUTCOME_ANSWERED,
    /*
     * A TERMINAL RESPONSE the card did not understand. Clause 6.10.1: the transaction is complete,
     * and unless the general result (when one was read) says "performed", the command was not
     * carried out and a permanent error exists for it.
     */
    URDOS_OUTCOME_NOT_UNDERSTOOD,
    /* No TERMINAL RESPONSE within URDOS_PROACTIVE_PATIENCE commands after the FETCH. */
    URDOS_OUTCOME_UNANSWERED
} urdos_outcome_kind;

typedef struct {
    uint8_t kind;  /* urdos_outcome_kind */
    uint8_t owner; /* who issued the command */
    uint8_t number;
    uint8_t type;
    uint8_t qualifier;
    uint8_t destination; /* The Device identities' destination of the command ('21' to '27': a channel) */
    bool has_result;
    uint8_t general;
    bool possible; /* TS 102 223 v18.3 Tables 6.1 to 6.3 mark `general` for the command (urdos_cat_result_possible) */
    uint8_t additional_len; /* as received; the first URDOS_RESULT_ADDITIONAL_MAX bytes are kept */
    uint8_t additional[URDOS_RESULT_ADDITIONAL_MAX];
} urdos_proactive_outcome;

typedef struct {
    uint8_t state; /* urdos_proactive_state */
    uint8_t len;
    uint8_t command[URDOS_PROACTIVE_MAX];
    uint8_t number;
    uint8_t type;
    uint8_t qualifier;
    /* The command number handed out last; each command of a card session has its own (clause 6.5.1). */
    uint8_t last_number;
    uint8_t owner;
    uint8_t destination; /* the destination device of urdos_proactive_issue's command; 0 for a list an applet gave */
    /* Commands since the FETCH, against URDOS_PROACTIVE_PATIENCE. */
    uint8_t waited;
    urdos_proactive_outcome outcome;
    /* The outcome is new: its owner hears of it after the command that ended it is committed. */
    bool outcome_due;
} urdos_proactive;

struct urdos_card;
struct urdos_selection;

/*
 * Row A227: what a C toolkit application changes at run time beside the events its entry below
 * fixes: the events it asks the terminal for now and its entries of the main menu (TS 102 223 v18.3 clauses 6.6.16 and
 * 6.6.7). The USAT Interpreter's (TS 31.114 v8.0.0 clauses 6.1.1, 6.1.2.4, 6.1.2.6) change by administration. Each hook
 * may be NULL. The runtime asks for its events and builds the SET UP MENU anew when the application says that they changed
 * (urdos_toolkit_events_changed, urdos_toolkit_menu_changed) and at each TERMINAL PROFILE.
 */
typedef struct urdos_toolkit_dynamic {
    /* The events of clause 8.25 it asks for now, bit n for event n (the runtime reads those it knows, '00' to '22'). */
    uint64_t (*events)(const struct urdos_card *card);
    /*
     * The text of its menu entry `index` (0 the first) as an Item's text (clause 8.9: TS 102 221 v18.4 Annex A coding), at
     * most `cap` octets, in `text`; false past its last entry.
     */
    bool (*menu_item)(const struct urdos_card *card, uint8_t index, uint8_t *text, uint16_t cap, uint16_t *len);
    /* MENU SELECTION of its entry `index` (clause 7.2), `help` when the Help request came with it: '90 00' or '93 00'. */
    urdos_sw (*on_menu)(struct urdos_card *card, uint8_t index, bool help);
} urdos_toolkit_dynamic;

/*
 * A toolkit application of the build. The runtime gives it the slot when the slot is free, the end
 * of its commands, the events it asked for and the expiry of its timers. Its own state lives in the
 * card's RAM and ends with the card session; in G4 no application writes to the storage.
 */
typedef struct urdos_toolkit_application {
    uint8_t id; /* the owner of its commands, '01' to 'FF'; '00' is the runtime's own */
    /* The events it asks the terminal to report (TS 102 223 v18.3 clause 8.25 values), none twice. */
    const uint8_t *events;
    uint8_t event_count;
    /* The timers of TIMER MANAGEMENT it owns, a bit each: b1 is timer '01' (clause 8.37). */
    uint8_t timers;
    /* A TERMINAL PROFILE came: a new CAT session of the terminal. */
    void (*on_profile)(struct urdos_card *card);
    /*
     * Its command ended (card->proactive.outcome). `response` is the data field of the TERMINAL
     * RESPONSE for the objects of its command, NULL when no response was read.
     */
    void (*on_outcome)(struct urdos_card *card, const uint8_t *response, uint16_t len);
    /*
     * An Event download of an event it asked for, and the objects after the Event list. It answers
     * '90 00', or '93 00' when it needs the slot for it and the slot is taken (TS 102 221 v18.4
     * clause 14.6.6); the terminal then sends it again (TS 102 223 v18.3 clause 7.5.0).
     */
    urdos_sw (*on_event)(struct urdos_card *card, uint8_t event, const uint8_t *objects, uint16_t len);
    /* An ENVELOPE (TIMER EXPIRATION) of one of its timers (clause 7.4.2): its identifier and its value. */
    urdos_sw (*on_timer)(struct urdos_card *card, uint8_t timer, const uint8_t value[3]);
    /* The slot is free: issue a command, or not. */
    void (*run)(struct urdos_card *card);
    /*
     * Whether it is active in this card session (NULL: always). An application that is not asks for no event; the IPAe
     * is active only as SGP.32 v1.3 clause 3.8.4 has it (core/src/ipae_activation.c).
     */
    bool (*active)(const struct urdos_card *card);
    /* Its events and menu entries at run time (NULL: none but `events` above). */
    const urdos_toolkit_dynamic *dynamic;
} urdos_toolkit_application;

/* ---- The CAT runtime of TS 102 241 v18.1 clause 6 ---------------------------------------
 *
 * The C applications above and the Toolkit applets share one proactive session (core/src/proactive.c) and one
 * event table: the C applications first, in the order of their list, then the applets by priority and newest
 * installation. An applet is an entry of the Toolkit Registry: its record is persistent (urdos_tk_store, the
 * place that keeps it is the installer's), its state for the card session is in urdos_toolkit below.
 */

/* How the card comes to raise an event of Table 1. */
typedef enum {
    URDOS_TK_BY_COMMAND = 1,     /* an APDU of the terminal (TERMINAL PROFILE, TERMINAL CAPABILITY, STATUS, a file update) */
    URDOS_TK_BY_ENVELOPE,        /* an ENVELOPE of the BER-TLV tag in `detail` */
    URDOS_TK_BY_EVENT_DOWNLOAD,  /* an ENVELOPE (EVENT DOWNLOAD) of the event of TS 102 223 v18.3 clause 8.25 in `detail` */
    URDOS_TK_BY_RUNTIME,         /* the runtime itself (the ProactiveHandler free, the first command, a memory failure) */
    URDOS_TK_BY_TEST,            /* Annex E: only while the test configuration state is active (TS 102 221 v18.4 Annex N) */
    URDOS_TK_NOT_AN_EVENT        /* "Not to be used", reserved, RFU or proprietary: refused at registration (EVENT_NOT_SUPPORTED) */
} urdos_tk_raised;

/*
 * X(first, last, name, raised, detail): TS 102 241 v18.1 clause 6.2 Table 1 whole (pages 15 and 16), 51 rows: 38 named
 * events and the ranges around them. Every named event is raised by the card; the 3GPP rows are TS 31.130's
 * (uicc.usim.toolkit, G9) and refused until then. Table 1 names event 36 EVENT_EVENT_POLL_INTERVAL_NEGOTIATION and
 * its text EVENT_POLL_INTERVAL_NEGOTIATION; the value is what counts. tests/test_cat_runtime.c holds it to its own
 * transcription and raises or refuses each row.
 */
#define URDOS_TK_EVENT_TABLE(X)                                                                         \
    X(0, 0, NOT_TO_BE_USED, URDOS_TK_NOT_AN_EVENT, 0)                                                   \
    X(1, 1, PROFILE_DOWNLOAD, URDOS_TK_BY_COMMAND, 0x10)                                                \
    X(2, 6, RESERVED_3GPP_2_6, URDOS_TK_NOT_AN_EVENT, 0)                                                \
    X(7, 7, MENU_SELECTION, URDOS_TK_BY_ENVELOPE, 0xD3)                                                 \
    X(8, 8, MENU_SELECTION_HELP_REQUEST, URDOS_TK_BY_ENVELOPE, 0xD3)                                    \
    X(9, 9, CALL_CONTROL_BY_NAA, URDOS_TK_BY_ENVELOPE, 0xD4)                                            \
    X(10, 10, RESERVED_3GPP_10, URDOS_TK_NOT_AN_EVENT, 0)                                               \
    X(11, 11, TIMER_EXPIRATION, URDOS_TK_BY_ENVELOPE, 0xD7)                                             \
    X(12, 12, EVENT_DOWNLOAD_MT_CALL, URDOS_TK_BY_EVENT_DOWNLOAD, 0x00)                                 \
    X(13, 13, EVENT_DOWNLOAD_CALL_CONNECTED, URDOS_TK_BY_EVENT_DOWNLOAD, 0x01)                          \
    X(14, 14, EVENT_DOWNLOAD_CALL_DISCONNECTED, URDOS_TK_BY_EVENT_DOWNLOAD, 0x02)                       \
    X(15, 15, EVENT_DOWNLOAD_LOCATION_STATUS, URDOS_TK_BY_EVENT_DOWNLOAD, 0x03)                         \
    X(16, 16, EVENT_DOWNLOAD_USER_ACTIVITY, URDOS_TK_BY_EVENT_DOWNLOAD, 0x04)                           \
    X(17, 17, EVENT_DOWNLOAD_IDLE_SCREEN_AVAILABLE, URDOS_TK_BY_EVENT_DOWNLOAD, 0x05)                   \
    X(18, 18, EVENT_DOWNLOAD_CARD_READER_STATUS, URDOS_TK_BY_EVENT_DOWNLOAD, 0x06)                      \
    X(19, 19, STATUS_COMMAND, URDOS_TK_BY_COMMAND, 0xF2)                                                \
    X(20, 20, EVENT_DOWNLOAD_LANGUAGE_SELECTION, URDOS_TK_BY_EVENT_DOWNLOAD, 0x07)                      \
    X(21, 21, EVENT_DOWNLOAD_BROWSER_TERMINATION, URDOS_TK_BY_EVENT_DOWNLOAD, 0x08)                     \
    X(22, 22, EVENT_DOWNLOAD_DATA_AVAILABLE, URDOS_TK_BY_EVENT_DOWNLOAD, 0x09)                          \
    X(23, 23, EVENT_DOWNLOAD_CHANNEL_STATUS, URDOS_TK_BY_EVENT_DOWNLOAD, 0x0A)                          \
    X(24, 24, RESERVED_3GPP_24, URDOS_TK_NOT_AN_EVENT, 0)                                               \
    X(25, 25, EVENT_DOWNLOAD_ACCESS_TECHNOLOGY_CHANGE, URDOS_TK_BY_EVENT_DOWNLOAD, 0x0B)                \
    X(26, 26, EVENT_DOWNLOAD_DISPLAY_PARAMETER_CHANGED, URDOS_TK_BY_EVENT_DOWNLOAD, 0x0C)               \
    X(27, 27, EVENT_DOWNLOAD_LOCAL_CONNECTION, URDOS_TK_BY_EVENT_DOWNLOAD, 0x0D)                        \
    X(28, 28, EVENT_DOWNLOAD_NETWORK_SEARCH_MODE_CHANGE, URDOS_TK_BY_EVENT_DOWNLOAD, 0x0E)              \
    X(29, 29, EVENT_DOWNLOAD_BROWSING_STATUS, URDOS_TK_BY_EVENT_DOWNLOAD, 0x0F)                         \
    X(30, 31, RESERVED_3GPP_30_31, URDOS_TK_NOT_AN_EVENT, 0)                                            \
    X(32, 32, EVENT_DOWNLOAD_HCI_CONNECTIVITY, URDOS_TK_BY_EVENT_DOWNLOAD, 0x13)                        \
    X(33, 33, RESERVED_3GPP_33, URDOS_TK_NOT_AN_EVENT, 0)                                               \
    X(34, 34, EVENT_DOWNLOAD_FRAMES_INFORMATION_CHANGED, URDOS_TK_BY_EVENT_DOWNLOAD, 0x10)              \
    X(35, 35, EVENT_DOWNLOAD_CONTACTLESS_STATE_REQUEST, URDOS_TK_BY_EVENT_DOWNLOAD, 0x16)               \
    X(36, 36, EVENT_POLL_INTERVAL_NEGOTIATION, URDOS_TK_BY_EVENT_DOWNLOAD, 0x1C)                        \
    X(37, 37, RESERVED_3GPP_37, URDOS_TK_NOT_AN_EVENT, 0)                                               \
    X(38, 112, RFU_38_112, URDOS_TK_NOT_AN_EVENT, 0)                                                    \
    X(113, 122, RESERVED_3GPP_113_122, URDOS_TK_NOT_AN_EVENT, 0)                                        \
    X(123, 123, PROACTIVE_HANDLER_AVAILABLE, URDOS_TK_BY_RUNTIME, 0)                                    \
    X(124, 124, EXTERNAL_FILE_UPDATE, URDOS_TK_BY_COMMAND, 0xD6)                                        \
    X(125, 125, REMOTE_FILE_UPDATE, URDOS_TK_BY_COMMAND, 0xD6)                                          \
    X(126, 126, APPLICATION_DESELECT, URDOS_TK_BY_COMMAND, 0xA4)                                        \
    X(127, 127, FIRST_COMMAND_AFTER_ATR, URDOS_TK_BY_RUNTIME, 0)                                        \
    X(128, 128, EVENT_DOWNLOAD_ACCESS_TECHNOLOGY_CHANGE_MULTIPLE, URDOS_TK_BY_EVENT_DOWNLOAD, 0x14)     \
    X(129, 129, MEMORY_FAILURE, URDOS_TK_BY_RUNTIME, 0)                                                 \
    X(130, 130, TERMINAL_APPLICATIONS, URDOS_TK_BY_ENVELOPE, 0xDC)                                      \
    X(131, 131, TERMINAL_CAPABILITY, URDOS_TK_BY_COMMAND, 0xAA)                                         \
    X(132, 32767, RFU_132_32767, URDOS_TK_NOT_AN_EVENT, 0)                                              \
    X(-1, -1, UNRECOGNIZED_ENVELOPE, URDOS_TK_BY_ENVELOPE, 0)                                           \
    X(-64, -2, PROPRIETARY_CARD_MANUFACTURER, URDOS_TK_NOT_AN_EVENT, 0)                                 \
    X(-128, -65, PROPRIETARY_CARD_ISSUER, URDOS_TK_NOT_AN_EVENT, 0)                                     \
    X(-129, -129, TEST_EXTERNAL_FILE_READ, URDOS_TK_BY_TEST, 0xB0)                                      \
    X(-130, -130, TEST_RX_APDU, URDOS_TK_BY_TEST, 0)                                                    \
    X(-32768, -131, RFU_NEGATIVE, URDOS_TK_NOT_AN_EVENT, 0)

/*
 * X(event, name, raised, detail): 3GPP TS 31.130 v19.2.0 clause 6.2 Table 1 whole (page 9), 21 rows, the events of
 * the (U)SAT Framework in the short values TS 102 241 Table 1 reserves for 3GPP. `detail` as there: the BTAG of the
 * envelope (TS 101 220 v19 Table 7.17), UPDATE RECORD's INS ('DC') for the EF.SMS rows, the event of TS 31.111 v19.4
 * clause 8.25 for an Event download. 113 to 116 stay reserved ("for future usage"). A value of this table is read
 * here before TS 102 241's (core/src/toolkit.c raised_of); the runtime's own tests hold it to their transcription.
 */
#define URDOS_USAT_EVENT_TABLE(X)                                                                  \
    X(2, FORMATTED_SMS_PP_ENV, URDOS_TK_BY_ENVELOPE, 0xD1)                                         \
    X(3, FORMATTED_SMS_PP_UPD, URDOS_TK_BY_COMMAND, 0xDC)                                          \
    X(4, UNFORMATTED_SMS_PP_ENV, URDOS_TK_BY_ENVELOPE, 0xD1)                                       \
    X(5, UNFORMATTED_SMS_PP_UPD, URDOS_TK_BY_COMMAND, 0xDC)                                        \
    X(6, UNFORMATTED_SMS_CB, URDOS_TK_BY_ENVELOPE, 0xD2)                                           \
    X(10, MO_SHORT_MESSAGE_CONTROL_BY_NAA, URDOS_TK_BY_ENVELOPE, 0xD5)                             \
    X(24, FORMATTED_SMS_CB, URDOS_TK_BY_ENVELOPE, 0xD2)                                            \
    X(30, EVENT_DOWNLOAD_IWLAN_ACCESS_STATUS, URDOS_TK_BY_EVENT_DOWNLOAD, 0x11)                    \
    X(31, EVENT_DOWNLOAD_NETWORK_REJECTION, URDOS_TK_BY_EVENT_DOWNLOAD, 0x12)                      \
    X(33, EVENT_DOWNLOAD_CSG_CELL_SELECTION, URDOS_TK_BY_EVENT_DOWNLOAD, 0x15)                     \
    X(37, EVENT_DOWNLOAD_DATA_CONNECTION_STATUS_CHANGE, URDOS_TK_BY_EVENT_DOWNLOAD, 0x1D)          \
    X(113, RESERVED_3GPP_113, URDOS_TK_NOT_AN_EVENT, 0)                                            \
    X(114, RESERVED_3GPP_114, URDOS_TK_NOT_AN_EVENT, 0)                                            \
    X(115, RESERVED_3GPP_115, URDOS_TK_NOT_AN_EVENT, 0)                                            \
    X(116, RESERVED_3GPP_116, URDOS_TK_NOT_AN_EVENT, 0)                                            \
    X(117, EVENT_DOWNLOAD_SLICES_STATUS_CHANGE, URDOS_TK_BY_EVENT_DOWNLOAD, 0x1F)                  \
    X(118, EVENT_DOWNLOAD_CAG_CELL_SELECTION, URDOS_TK_BY_EVENT_DOWNLOAD, 0x1E)                    \
    X(119, EVENT_DOWNLOAD_IMS_REGISTRATION, URDOS_TK_BY_EVENT_DOWNLOAD, 0x17)                      \
    X(120, EVENT_DOWNLOAD_INCOMING_IMS_DATA, URDOS_TK_BY_EVENT_DOWNLOAD, 0x18)                     \
    X(121, FORMATTED_USSD, URDOS_TK_BY_ENVELOPE, 0xD9)                                             \
    X(122, UNFORMATTED_USSD, URDOS_TK_BY_ENVELOPE, 0xD9)

#define URDOS_USAT_EVENT_FORMATTED_SMS_PP_ENV 2
#define URDOS_USAT_EVENT_FORMATTED_SMS_PP_UPD 3
#define URDOS_USAT_EVENT_UNFORMATTED_SMS_PP_ENV 4
#define URDOS_USAT_EVENT_UNFORMATTED_SMS_PP_UPD 5
#define URDOS_USAT_EVENT_UNFORMATTED_SMS_CB 6
#define URDOS_USAT_EVENT_MO_SHORT_MESSAGE_CONTROL_BY_NAA 10
#define URDOS_USAT_EVENT_FORMATTED_SMS_CB 24
#define URDOS_USAT_EVENT_CSG_CELL_SELECTION 33
#define URDOS_USAT_EVENT_FORMATTED_USSD 121
#define URDOS_USAT_EVENT_UNFORMATTED_USSD 122

#define URDOS_TK_EVENT_PROFILE_DOWNLOAD 1
#define URDOS_TK_EVENT_MENU_SELECTION 7
#define URDOS_TK_EVENT_MENU_SELECTION_HELP_REQUEST 8
#define URDOS_TK_EVENT_CALL_CONTROL_BY_NAA 9
#define URDOS_TK_EVENT_TIMER_EXPIRATION 11
#define URDOS_TK_EVENT_STATUS_COMMAND 19
#define URDOS_TK_EVENT_DATA_AVAILABLE 22
#define URDOS_TK_EVENT_CHANNEL_STATUS 23
#define URDOS_TK_EVENT_LOCAL_CONNECTION 27
#define URDOS_TK_EVENT_POLL_INTERVAL_NEGOTIATION 36
#define URDOS_TK_EVENT_PROACTIVE_HANDLER_AVAILABLE 123
#define URDOS_TK_EVENT_EXTERNAL_FILE_UPDATE 124
#define URDOS_TK_EVENT_REMOTE_FILE_UPDATE 125
#define URDOS_TK_EVENT_APPLICATION_DESELECT 126
#define URDOS_TK_EVENT_FIRST_COMMAND_AFTER_ATR 127
#define URDOS_TK_EVENT_MEMORY_FAILURE 129
#define URDOS_TK_EVENT_TERMINAL_APPLICATIONS 130
#define URDOS_TK_EVENT_TERMINAL_CAPABILITY 131
#define URDOS_TK_EVENT_UNRECOGNIZED_ENVELOPE (-1)
#define URDOS_TK_EVENT_TEST_EXTERNAL_FILE_READ (-129)
#define URDOS_TK_EVENT_TEST_RX_APDU (-130)
/* The positive values a registry entry keeps a bit for (Table 1's named events are 1 to 131). */
#define URDOS_TK_EVENT_BITS 132

/* How many applets one event triggers (Table 2's last column). */
typedef enum {
    URDOS_TK_ALL = 1,       /* n/n */
    URDOS_TK_ONE,           /* 1/1: one applet may be registered at a time */
    URDOS_TK_PER_ITEM,      /* 1/n, the applet of the menu item */
    URDOS_TK_PER_TIMER,     /* 1/8, the applet of the timer */
    URDOS_TK_PER_CHANNEL,   /* 1/7, the applet of the channel */
    URDOS_TK_PER_SERVICE,   /* 1/8, the applet of the service identifier */
    URDOS_TK_PER_TAR        /* 1/n (per TAR), the applet whose TAR the secured packet names (TS 31.130 v19.2.0 Table 2) */
} urdos_tk_how_many;

/*
 * X(event, reply_busy, envelope, envelope_response, proactive, how_many): TS 102 241 v18.1 clause 6.6 Table 2 whole
 * (pages 25 and 26), 38 rows: whether the exception with reason code REPLY_BUSY may pass, whether the EnvelopeHandler and the
 * EnvelopeResponseHandler are available at the invocation of processToolkit, and how many applets are triggered.
 * `proactive` is the ProactiveHandler, which Table 2 leaves to the event texts of clause 6.2 (pages 16 to 22): not
 * available on APPLICATION_DESELECT, FIRST_COMMAND_AFTER_ATR and POLL_INTERVAL_NEGOTIATION, and, by clause 6.6, never
 * before a TERMINAL PROFILE or while a proactive command is pending.
 */
#define URDOS_TK_HANDLER_TABLE(X)                                                      \
    X(7, true, true, false, true, URDOS_TK_PER_ITEM)                                   \
    X(8, true, true, false, true, URDOS_TK_PER_ITEM)                                   \
    X(9, false, true, true, true, URDOS_TK_ONE)                                        \
    X(11, true, true, false, true, URDOS_TK_PER_TIMER)                                 \
    X(12, true, true, false, true, URDOS_TK_ALL)                                       \
    X(13, true, true, false, true, URDOS_TK_ALL)                                       \
    X(14, true, true, false, true, URDOS_TK_ALL)                                       \
    X(15, true, true, false, true, URDOS_TK_ALL)                                       \
    X(16, true, true, false, true, URDOS_TK_ALL)                                       \
    X(17, true, true, false, true, URDOS_TK_ALL)                                       \
    X(18, true, true, false, true, URDOS_TK_ALL)                                       \
    X(20, true, true, false, true, URDOS_TK_ALL)                                       \
    X(21, true, true, false, true, URDOS_TK_ALL)                                       \
    X(22, true, true, false, true, URDOS_TK_PER_CHANNEL)                               \
    X(23, true, true, false, true, URDOS_TK_PER_CHANNEL)                               \
    X(25, true, true, false, true, URDOS_TK_ALL)                                       \
    X(128, true, true, false, true, URDOS_TK_ALL)                                      \
    X(26, true, true, false, true, URDOS_TK_ALL)                                       \
    X(28, true, true, false, true, URDOS_TK_ALL)                                       \
    X(29, true, true, false, true, URDOS_TK_ALL)                                       \
    X(34, true, true, false, true, URDOS_TK_ALL)                                       \
    X(32, true, true, false, true, URDOS_TK_ALL)                                       \
    X(27, true, true, false, true, URDOS_TK_PER_SERVICE)                               \
    X(35, true, true, false, true, URDOS_TK_ALL)                                       \
    X(36, false, true, false, false, URDOS_TK_ALL)                                     \
    X(130, true, true, false, true, URDOS_TK_ALL)                                      \
    X(-1, true, true, true, true, URDOS_TK_ALL)                                        \
    X(19, false, false, false, true, URDOS_TK_ALL)                                     \
    X(1, false, false, false, true, URDOS_TK_ALL)                                      \
    X(131, false, false, false, true, URDOS_TK_ALL)                                    \
    X(123, false, false, false, true, URDOS_TK_ALL)                                    \
    X(127, false, false, false, false, URDOS_TK_ALL)                                   \
    X(124, false, true, false, true, URDOS_TK_ALL)                                     \
    X(126, false, true, false, false, URDOS_TK_ALL)                                    \
    X(125, false, true, false, true, URDOS_TK_ALL)                                     \
    X(129, false, false, false, true, URDOS_TK_ALL)                                    \
    X(-129, false, true, false, true, URDOS_TK_ONE)                                    \
    X(-130, false, true, false, true, URDOS_TK_ONE)

/*
 * X(event, reply_busy, envelope, envelope_response, proactive, how_many): 3GPP TS 31.130 v19.2.0 clause
 * 6.6 Table 2 whole (page 15), 16 rows, read after TS 102 241's. `envelope` is the EnvelopeHandler and
 * the USATEnvelopeHandler ("the same handler availability"); `proactive` is left to the event texts of
 * clause 6.2, which restrict none. Table 2 has no row for EVENT_EVENT_DOWNLOAD_CSG_CELL_SELECTION (33),
 * which Table 1 lists: its row is URDOS_USAT_CSG_ROW below, the other event downloads'.
 */
#define URDOS_USAT_HANDLER_TABLE(X)                     \
    X(2, true, true, true, true, URDOS_TK_PER_TAR)      \
    X(3, false, true, false, true, URDOS_TK_PER_TAR)    \
    X(4, true, true, true, true, URDOS_TK_ALL)          \
    X(5, false, true, false, true, URDOS_TK_ALL)        \
    X(24, true, true, false, true, URDOS_TK_PER_TAR)    \
    X(6, true, true, false, true, URDOS_TK_ALL)         \
    X(10, false, true, true, true, URDOS_TK_ONE)        \
    X(121, true, true, true, true, URDOS_TK_PER_TAR)    \
    X(122, true, true, true, true, URDOS_TK_ALL)        \
    X(30, true, true, false, true, URDOS_TK_ALL)        \
    X(31, true, true, false, true, URDOS_TK_ALL)        \
    X(119, true, true, false, true, URDOS_TK_ALL)       \
    X(120, true, true, false, true, URDOS_TK_ALL)       \
    X(37, true, true, false, true, URDOS_TK_ALL)        \
    X(118, true, true, false, true, URDOS_TK_ALL)       \
    X(117, true, true, false, true, URDOS_TK_ALL)
#define URDOS_USAT_CSG_ROW(X) X(33, true, true, false, true, URDOS_TK_ALL)

/*
 * X(event, byte, bit): the bits of the TERMINAL PROFILE (TS 31.111 v19.4 clause 5.2, pages 26
 * to 28) that offer an Event download of TS 31.130's; an event with more than one row is offered by any of
 * them (the access technologies' variants: I-WLAN and WLAN; Network Rejection for GERAN/UTRAN, E-UTRAN,
 * NG-RAN and satellite NG-RAN; Data Connection Status Change for PDP, PDN and PDU connections).
 */
#define URDOS_USAT_EVENT_PROFILE_TABLE(X)                                                           \
    X(0x11u, 25u, 4u) X(0x11u, 33u, 6u) X(0x12u, 25u, 5u) X(0x12u, 25u, 7u) X(0x12u, 36u, 2u)       \
    X(0x12u, 36u, 6u) X(0x15u, 26u, 1u) X(0x17u, 31u, 7u) X(0x18u, 31u, 6u) X(0x1Du, 35u, 2u)       \
    X(0x1Du, 35u, 3u) X(0x1Du, 36u, 1u) X(0x1Eu, 36u, 7u) X(0x1Fu, 36u, 8u)

/*
 * X(event, byte, bit): the bit of the TERMINAL PROFILE (TS 102 223 v18.3 clause 5.2, pages 28, 32
 * and 34) without which the card puts an event of clause 8.25 in no SET UP EVENT LIST, for every
 * event an applet can register (Table 1's EVENT_DOWNLOAD rows); the Access Technology Change for
 * multiple access technologies needs byte 25 bit 8 as well. core/src/ecat.c asks for them: '19'
 * Profile Container, byte 31 bit 8 (class "u"), and '1B' Secured Profile Container, byte 32 bit 6
 * (class "x") with byte 31 bit 8 as well (TS 102 223 v18.3 clause 5.2, pages 33 and 34).
 */
#define URDOS_TK_EVENT_PROFILE_TABLE(X)                                                \
    X(0x00u, 5u, 2u) X(0x01u, 5u, 3u) X(0x02u, 5u, 4u) X(0x03u, 5u, 5u) X(0x04u, 5u, 6u) \
    X(0x05u, 5u, 7u) X(0x06u, 5u, 8u) X(0x07u, 6u, 1u) X(0x08u, 6u, 2u) X(0x09u, 6u, 3u) \
    X(0x0Au, 6u, 4u) X(0x0Bu, 6u, 5u) X(0x0Cu, 6u, 6u) X(0x0Du, 6u, 7u) X(0x0Eu, 6u, 8u) \
    X(0x0Fu, 25u, 1u) X(0x10u, 25u, 3u) X(0x13u, 25u, 6u) X(0x14u, 6u, 5u) X(0x16u, 26u, 2u) \
    X(0x19u, 31u, 8u) X(0x1Bu, 32u, 6u) X(0x1Cu, 33u, 3u)

/* ToolkitException's reason codes (TS 102 241 v18.1 Annex A, uicc.toolkit.ToolkitException). */
#define URDOS_TK_HANDLER_OVERFLOW 1
#define URDOS_TK_HANDLER_NOT_AVAILABLE 2
#define URDOS_TK_UNAVAILABLE_ELEMENT 3
#define URDOS_TK_MENU_ENTRY_NOT_FOUND 4
#define URDOS_TK_REGISTRY_ERROR 5
#define URDOS_TK_EVENT_NOT_SUPPORTED 6
#define URDOS_TK_EVENT_ALREADY_REGISTERED 7
#define URDOS_TK_OUT_OF_TLV_BOUNDARIES 8
#define URDOS_TK_TERMINAL_PROFILE_NOT_AVAILABLE 9
#define URDOS_TK_ALLOWED_LENGTH_EXCEEDED 10
#define URDOS_TK_NO_TIMER_AVAILABLE 11
#define URDOS_TK_INVALID_TIMER_ID 12
#define URDOS_TK_EVENT_NOT_ALLOWED 13
#define URDOS_TK_BAD_INPUT_PARAMETER 14
#define URDOS_TK_COMMAND_NOT_ALLOWED 15
#define URDOS_TK_NO_SERVICE_ID_AVAILABLE 16
#define URDOS_TK_INVALID_SERVICE_ID 17
#define URDOS_TK_TAR_NOT_DEFINED 18
/* 0 is no reason: the call succeeded. */
#define URDOS_TK_OK 0

/* The bounds of this card (16 instances). */
#define URDOS_TK_ENTRIES_MAX 16u
#define URDOS_TK_MENU_PER_ENTRY 4u
#define URDOS_TK_MENU_TEXT_MAX 32u
/*
 * Row A223: the C applications' entries one SET UP MENU carries at most, after the applets' (urdos_toolkit_dynamic).
 * Their item identifiers are the highest values no applet holds, from 'FF' down, given anew at each SET UP MENU.
 */
#define URDOS_TK_APP_ITEMS_MAX 8u
#define URDOS_TK_FILES_PER_ENTRY 8u
#define URDOS_TK_TARS_MAX 4u
#define URDOS_TK_MSL_MAX 4u
#define URDOS_TK_TEST_INS_MAX 8u
/* TS 102 226 v19 clause 8.2.1.3.2.3: at most 8 timers, 7 channels, 8 services. */
#define URDOS_TK_TIMERS 8u
#define URDOS_TK_CHANNELS 7u
#define URDOS_TK_SERVICES 8u
/* ToolkitRegistry.requestPollInterval: "The maximum value of duration is 15300 (255 minutes)". */
#define URDOS_TK_POLL_MAX 15300u
#define URDOS_TK_POLL_SYSTEM 0xFFFFu

/* The UICC Toolkit Application specific parameters of an INSTALL [for install] (TS 102 226 v19 8.2.1.3.2.2.1), decoded. */
typedef struct {
    uint8_t priority;
    uint8_t max_timers;
    uint8_t max_text;
    uint8_t menu_count;
    uint8_t positions[URDOS_TK_MENU_PER_ENTRY];
    uint8_t identifiers[URDOS_TK_MENU_PER_ENTRY];
    uint8_t max_channels;
    uint8_t msl_len;
    uint8_t msl[URDOS_TK_MSL_MAX];
    uint8_t tar_count;
    uint8_t tars[3u * URDOS_TK_TARS_MAX];
    uint8_t max_services;
} urdos_tk_params;

/* Why toolkit parameters are refused at INSTALL: each is '6A 80' (8.2.1.3.2.2.1 to 8.2.1.3.2.7), but MEMORY '6A 84'. */
typedef enum {
    URDOS_TK_PARAMS_OK = 0,
    URDOS_TK_PARAMS_SHORT,        /* a field the coding has is cut off */
    URDOS_TK_PARAMS_PRIORITY,     /* '00' is RFU (8.2.1.3.2.6) */
    URDOS_TK_PARAMS_TIMERS,       /* more than 8 */
    URDOS_TK_PARAMS_CHANNELS,     /* more than 7 */
    URDOS_TK_PARAMS_SERVICES,     /* more than 8 */
    URDOS_TK_PARAMS_ITEM_TAKEN,   /* an item identifier already allocated */
    URDOS_TK_PARAMS_ITEM_RANGE,   /* an item identifier in [128..255] */
    URDOS_TK_PARAMS_TAR_LENGTH,   /* a TAR Value(s) field that is not a whole number of TARs */
    URDOS_TK_PARAMS_TAR_TAKEN,    /* a TAR already assigned to a Toolkit Application instance */
    URDOS_TK_PARAMS_MSL,          /* an MSL parameter the card does not support (8.2.1.3.2.4.1) */
    URDOS_TK_PARAMS_MEMORY,       /* past this card's bounds above: menus, text, TARs, entries */
    URDOS_TK_PARAMS_STORE         /* the record could not be written */
} urdos_tk_params_status;

/* A menu entry of a registry record (clause 6.7.1.1, ToolkitRegistry.initMenuEntry). */
#define URDOS_TK_MENU_INITIALIZED 0x01u
#define URDOS_TK_MENU_ENABLED 0x02u
#define URDOS_TK_MENU_HELP 0x04u
#define URDOS_TK_MENU_ATTRIBUTE 0x08u
typedef struct {
    uint8_t flags;
    uint8_t position;    /* asked at INSTALL */
    uint8_t id;          /* given at INSTALL (8.2.1.3.2.3) */
    uint8_t rank;        /* its place in the Menu Entries' list, 1 the first; 0: not in it */
    uint8_t next_action;
    uint8_t icon_qualifier;
    uint8_t icon_id;
    uint8_t attribute[4];
    uint8_t text_len;
    uint8_t text[URDOS_TK_MENU_TEXT_MAX];
} urdos_tk_menu;

/* A file registration (registerFileEvent, registerTestEventFileRead): which events, the ADF, the path. */
#define URDOS_TK_FILE_EXTERNAL 0x01u
#define URDOS_TK_FILE_REMOTE 0x02u
#define URDOS_TK_FILE_TEST_READ 0x04u
typedef struct {
    uint8_t events;
    uint8_t aid_len;     /* 0: the UICC shared file system */
    uint8_t aid[16];
    uint8_t path_len;    /* octets, two a file identifier, from '3F00' (or '7FFF' for the ADF) */
    uint8_t path[16];
} urdos_tk_file;

/* A registry entry's flags. */
#define URDOS_TK_REC_UNRECOGNIZED 0x01u   /* EVENT_UNRECOGNIZED_ENVELOPE (-1) */
#define URDOS_TK_REC_TEST_READ 0x02u      /* EVENT_TEST_EXTERNAL_FILE_READ (-129) */
#define URDOS_TK_REC_TEST_RX 0x04u        /* EVENT_TEST_RX_APDU (-130) */
#define URDOS_TK_REC_MEMORY_TOLD 0x08u    /* EVENT_MEMORY_FAILURE reported (once in its life cycle, clause 6.2) */
#define URDOS_TK_REC_INTERFACE 0x10u      /* `interface` holds its ToolkitInterface object (clause 6.7.0) */
#define URDOS_TK_REC_TOOLKIT 0x20u        /* installed with toolkit parameters: the toolkit resources are its */
#define URDOS_TK_RECORD_USED 0x54u

/*
 * The persistent record of a registry entry, octets only (no padding), read and written field by field through
 * urdos_tk_store inside the transaction that is open.
 */
typedef struct {
    uint8_t used;                 /* URDOS_TK_RECORD_USED */
    uint8_t instance[2];          /* the installer's handle of the applet instance */
    uint8_t installed[2];         /* the order of installation: a larger value is a newer applet */
    uint8_t priority;
    uint8_t max_timers;
    uint8_t max_text;
    uint8_t menu_count;
    uint8_t max_channels;
    uint8_t max_services;
    uint8_t msl_len;
    uint8_t msl[URDOS_TK_MSL_MAX];
    uint8_t tar_count;
    uint8_t tars[3u * URDOS_TK_TARS_MAX];
    uint8_t events[(URDOS_TK_EVENT_BITS + 7) / 8];
    uint8_t flags;
    uint8_t interface[2];
    uint8_t poll[2];              /* the duration asked, seconds; 0: none; 'FFFF': the system's */
    uint8_t timers;               /* bit t-1: timer t allocated to it */
    uint8_t services;             /* bit s: service identifier s allocated to it */
    uint8_t test_ins[URDOS_TK_TEST_INS_MAX];
    urdos_tk_menu menu[URDOS_TK_MENU_PER_ENTRY];
    urdos_tk_file files[URDOS_TK_FILES_PER_ENTRY];
} urdos_tk_record;

/* Where the records are kept (the port's: the installer's record of the instance). */
typedef struct {
    bool (*read)(void *ctx, uint8_t entry, uint16_t at, uint8_t *out, uint16_t len);
    /* Inside the platform's transaction that is open; false dooms it. */
    bool (*write)(void *ctx, uint8_t entry, uint16_t at, const uint8_t *data, uint16_t len);
    void *ctx;
    /*
     * The entry the place keeps an instance's record at (the applet life's store keeps it beside the
     * instance, in its owner's heap: the runtime's); false for none. NULL: the first free entry is taken.
     */
    bool (*entry_for)(void *ctx, uint16_t instance, uint8_t *entry);
    /*
     * Whether the records shown now are those of a profile being installed (the applet
     * life shows them while an instance of it is installed); a registration changed then
     * owes the terminal no SET UP EVENT LIST, POLL INTERVAL or SET UP MENU. NULL: never.
     */
    bool (*dormant)(void *ctx);
} urdos_tk_store;

/* What a trigger of an applet came to. */
typedef enum {
    URDOS_TK_RETURNED = 0,   /* processToolkit returned, or threw what the runtime catches (clause 6.1.1) */
    URDOS_TK_REPLY_BUSY,     /* it threw the exception with reason code REPLY_BUSY ('93 00') */
    URDOS_TK_SUSPENDED,      /* it is in ProactiveHandler.send(): its command is in the slot */
    URDOS_TK_NOT_RUN         /* it could not be run (not selectable, no ToolkitInterface, the runtime locked) */
} urdos_tk_trigger;

/* What the current event is about, for the triggering rules of Table 2 (an item, a timer, a channel, a service). */
typedef struct {
    int16_t event;
    uint8_t item;
    uint8_t timer;
    uint8_t channel;
    uint8_t service;
    /* The TAR of a formatted message (TS 31.130 v19.2.0 Table 2, "1 / n (per TAR)"). */
    uint8_t tar[3];
    /* The envelope, for the EnvelopeHandler (clause 6.6): its BER-TLV tag and its COMPREHENSION-TLV list. */
    uint8_t tag;
    const uint8_t *value;
    uint16_t len;
} urdos_tk_cause;

/*
 * The applet runtime's side: runs an applet's processToolkit, resumes one that waits in send(), and says
 * whether an entry's applet is selectable. NULL members: no applet runs (a card without the applet runtime).
 */
typedef struct urdos_tk_applets {
    bool (*selectable)(struct urdos_card *card, uint8_t entry);
    /*
     * A new event: the EnvelopeHandler takes the envelope's list (none for an event of no envelope), the
     * EnvelopeResponseHandler is cleared and made available as Table 2 says (clause 6.6).
     */
    void (*begin_event)(struct urdos_card *card, const urdos_tk_cause *cause, bool envelope_response);
    /* What an applet posted with EnvelopeResponseHandler.post (clause 6.5): its length into `out`, the status in `sw`; 0: none. */
    uint16_t (*posted)(struct urdos_card *card, uint8_t *out, uint16_t cap, uint16_t *sw);
    urdos_tk_trigger (*trigger)(struct urdos_card *card, uint8_t entry, int16_t event);
    /* The TERMINAL RESPONSE (or none) of the send() of `entry` is in: the applet goes on. */
    urdos_tk_trigger (*resume)(struct urdos_card *card, uint8_t entry, const uint8_t *response, uint16_t len);
    void *ctx;
    /*
     * The AID of the security domain `entry`'s applet is associated with (GPCS v2.4
     * clause 6.5, INSTALL's 'CC' or its load file's), into `aid` (16 octets of room);
     * false for none. NULL: no applet receives a formatted message (core/src/ota.c).
     */
    bool (*associated)(struct urdos_card *card, uint8_t entry, uint8_t *aid, uint8_t *aid_len);
    /*
     * The applet of `entry` (0xFF: every applet) that waits in send() will not be resumed: a new
     * card session or a change of the enabled profile (urdos_toolkit_clear), a command that did
     * not hold (urdos_toolkit_undo_suspension); an instance that waits is active and its deletion
     * refused (the runtime's rule). Its invocation ends without going on. NULL: nothing to end.
     */
    void (*drop)(struct urdos_card *card, uint8_t entry);
} urdos_tk_applets;

/* The owner of the proactive commands of a registry entry: '80' and up (the C applications have '01' to '7F'). */
#define URDOS_TK_OWNER_ENTRY(e) ((uint8_t)(0x80u + (e)))
#define URDOS_TK_OWNER_IS_ENTRY(o) ((o) >= 0x80u && (o) < 0x80u + URDOS_TK_ENTRIES_MAX)


/* What the runtime keeps of a registry entry for the card session (the rest is its record). */
typedef struct {
    uint8_t channels;      /* bit c-1: channel c assigned to it by a performed OPEN CHANNEL (clause 6.2) */
    uint8_t declared;      /* bit s: service s added by a performed DECLARE SERVICE (clause 6.2) */
    uint8_t opened;        /* OPEN CHANNELs it has sent and not yet seen answered */
    uint8_t closing;       /* the channel of its CLOSE CHANNEL in the slot, 0 none */
    uint8_t service;       /* the service identifier of its DECLARE SERVICE in the slot, 0xFF none */
    uint8_t service_action; /* that command's qualifier: '00' add, '01' delete (clause 8.6) */
} urdos_tk_session;

/*
 * The file updates of TS 102 241 v18.1 clause 6.2 (EVENT_EXTERNAL_FILE_UPDATE, EVENT_REMOTE_FILE_UPDATE) and the short
 * messages stored in EF SMS of 3GPP TS 31.130 v19.2.0 clause 6.2 (EVENT_UNFORMATTED_SMS_PP_UPD), noted by the command
 * that made them (core/src/file_events.c) and raised after it (urdos_toolkit_after_command): the queue is RAM of the card
 * session; its count is in urdos_toolkit, so a command that does not hold takes its own entries back with the rest of it.
 */
#define URDOS_TK_UPDATES_MAX 8u
#define URDOS_TK_UPDATE_INFO_MAX 16u
typedef enum {
    URDOS_TK_UPDATE_EXTERNAL = 1, /* a command of the terminal: one entry, one event */
    URDOS_TK_UPDATE_REMOTE,       /* a command of an RFM command string: the entries of one command, one event per applet */
    URDOS_TK_UPDATE_SMS           /* UPDATE RECORD of EF SMS by the terminal: `info` the record number and status byte */
} urdos_tk_update_kind;
typedef struct {
    uint8_t kind;        /* urdos_tk_update_kind */
    uint8_t command;     /* urdos_toolkit.updates_command when it was noted */
    uint16_t node;       /* the EF (EF SMS: read when the event is raised) */
    uint8_t aid_len;     /* 0: the UICC shared file system */
    uint8_t aid[16];
    uint8_t path_len;    /* octets, from '3F00' ('3F00 7FFF' for a file of the ADF of `aid`) */
    uint8_t path[16];
    uint8_t info_len;    /* the File Update Information object(s), whole */
    uint8_t info[URDOS_TK_UPDATE_INFO_MAX];
} urdos_tk_update;

/* The runtime's state, in RAM for the card session (core/src/toolkit.c). Bit n of an event set is event n (clause 8.25, '00' to '22'). */
typedef struct {
    /* The events the applications ask for and the terminal's profile offers. */
    uint64_t asked;
    /*
     * The reason code of the exception the last triggered applet left processToolkit with, 0 for none (the
     * runtime's): TS 31.130 v19.2.0 clause 6.1.1 sends a '6F XX' of EVENT_FORMATTED_SMS_PP_ENV to the terminal.
     */
    uint16_t iso_status;
    /* The events of the last SET UP EVENT LIST the card issued, and of the one the terminal took. */
    uint64_t listed;
    uint64_t registered;
    /* A SET UP EVENT LIST is owed: a TERMINAL PROFILE came, and it goes out when the slot is free. */
    bool list_owed;
    bool refresh_owed; /* the ISD-R's REFRESH found the proactive slot taken: the runtime issues it first at the next free turn */
    /* The application whose turn it is next. */
    uint8_t next;
    /* The command whose turn this is was STATUS (TS 102 221 v18.4 clause 11.1.2): a trigger of the IPAe (SGP.32 v1.3 clause 3.8.5). */
    bool status;
    /* ---- the CAT runtime of TS 102 241 v18.1 clause 6 ---- */
    /* The first APDU after the ATR, or after the TERMINAL RESPONSE of a REFRESH in eUICC Profile State Change mode, is due. */
    bool first_due;
    /* System proactive commands owed (clause 6.7.1): SET UP MENU, and POLL INTERVAL or POLLING OFF. */
    bool menu_owed;
    bool poll_owed;
    bool menu_sent;          /* a SET UP MENU of items went out in this CAT session: a list without any is a removal */
    uint16_t poll_sent;      /* the duration of the last POLL INTERVAL the card sent (seconds), 0 none or POLLING OFF */
    uint16_t poll_adjusted;  /* the duration the terminal gave back (its TERMINAL RESPONSE's Duration), seconds */
    uint16_t poll_negotiated; /* clause 6.7.1.4's negotiated duration, persistent in the card session; 0 none */
    bool negotiating;        /* EVENT_POLL_INTERVAL_NEGOTIATION is being processed */
    uint16_t negotiation_offer; /* the Duration of that envelope, seconds */
    /* An applet waits in ProactiveHandler.send(): its entry, or 0xFF. */
    uint8_t suspended;
    /* The event the triggering of which an applet's send() interrupted, and the entries still to trigger on it. */
    urdos_tk_cause pending;
    uint16_t pending_left;
    /* The applet triggered last on EVENT_PROACTIVE_HANDLER_AVAILABLE (clause 6.2's cyclic rule), 0xFF none. */
    uint8_t pha_last;
    /* The applets: their state for the card session, who owns each timer and channel (0 none). */
    urdos_tk_session session[URDOS_TK_ENTRIES_MAX];
    uint8_t timer_owner[URDOS_TK_TIMERS];   /* owner id: a C application's, or URDOS_TK_OWNER_ENTRY */
    uint8_t channel_owner[URDOS_TK_CHANNELS];
    /* The port's applet side and the records' place (urdos_toolkit_set_applets); kept over urdos_toolkit_clear. */
    const struct urdos_tk_applets *applets;
    const urdos_tk_store *store;
    /* The entries of the card's queue of updates (urdos_card.file_updates), the command they are noted in, and the
     * applets an RFM command string's EVENT_REMOTE_FILE_UPDATE has been raised for while one of them waits in send(). */
    uint8_t updates;
    uint8_t updates_command;
    uint16_t updates_remote_done;
    /*
     * Row A223: the C applications' entries of the last SET UP MENU the terminal was sent: item identifier, the
     * application's id, the application's index of the entry (urdos_toolkit_dynamic.menu_item).
     */
    uint8_t app_item_count;
    uint8_t app_items[URDOS_TK_APP_ITEMS_MAX][3];
} urdos_toolkit;

/* The toolkit applications of the build, a list that ends with NULL (none in the default image). */
extern const urdos_toolkit_application *const *urdos_toolkit_applications;

/*
 * The commands an application issues (owner: its id), from its turn or its callbacks: false when the
 * profile does not offer it, the qualifier is not one the card uses (core/include/urdos/cat.h), the owner
 * is no application of the build, or the slot is taken.
 * urdos_cat_timer: action '00' start (seconds, 1 s to 24 h), '01' deactivate, '02' get the value.
 * urdos_cat_open_channel: the packet data service bearer, transport '01' UDP or '02' TCP (UICC in client
 * mode, remote connection) to an IPv4 address and port, the buffer asked for. The others name the channel
 * the terminal assigned, 1 to 7.
 */
bool urdos_cat_timer(struct urdos_card *card, uint8_t owner, uint8_t action, uint8_t timer, uint32_t seconds);
bool urdos_cat_provide_local_information(struct urdos_card *card, uint8_t owner, uint8_t qualifier);
bool urdos_cat_refresh(struct urdos_card *card, uint8_t owner, uint8_t mode);
bool urdos_cat_open_channel(struct urdos_card *card, uint8_t owner, uint8_t transport, const uint8_t address[4], uint16_t port,
                            uint16_t buffer);
/*
 * OPEN CHANNEL that asks for the DNS server addresses of the link (TS 102 223 v18.3 clause 6.6.27.2: no transport level and
 * no data destination address; "immediate link establishment" and "no background mode"), only to a terminal whose profile
 * offers it (byte 33 bit 1) besides what urdos_cat_open_channel needs of it but a transport.
 */
bool urdos_cat_open_channel_dns(struct urdos_card *card, uint8_t owner, uint16_t buffer);
bool urdos_cat_send_data(struct urdos_card *card, uint8_t owner, uint8_t channel, const uint8_t *data, uint16_t len);
bool urdos_cat_receive_data(struct urdos_card *card, uint8_t owner, uint8_t channel, uint8_t len);
bool urdos_cat_close_channel(struct urdos_card *card, uint8_t owner, uint8_t channel);
bool urdos_cat_get_channel_status(struct urdos_card *card, uint8_t owner);
/* The first object of a one-byte tag (its flag not compared) in a TERMINAL RESPONSE or an envelope's objects. */
bool urdos_cat_object(const uint8_t *objects, uint16_t len, uint8_t tag, const uint8_t **value, uint16_t *value_len);
/*
 * The same, for the card's own readers: an object of URDOS_CAT_DEFINED_LENGTH_TABLE (urdos/cat.h) longer than its
 * defined length is read at that length, the rest passed over (TS 102 223 v18.3 clause 6.10.8); any other as it is.
 */
bool urdos_cat_object_defined(const uint8_t *objects, uint16_t len, uint8_t tag, const uint8_t **value, uint16_t *value_len);
/* The defined length of an object of that table, or 0 for a tag it does not have. */
uint8_t urdos_cat_defined_length(uint8_t tag);

/* ---- the CAT runtime's functions (core/src/toolkit.c) ---- */

/*
 * Row A223: an application's menu entries changed (urdos_toolkit_dynamic.menu_item): SET UP MENU owed again, as for
 * an applet's entry (TS 102 241 v18.1 clause 6.7.1.1), where the profile offers it. False while the registry shows a
 * profile being installed (urdos_tk_store.dormant): nothing is owed then, and the application tells it again later.
 */
bool urdos_toolkit_menu_changed(struct urdos_card *card);
/* Row A223: whether the TERMINAL PROFILE of the card session offers a command of `type` (urdos/cat.h URDOS_CAT_COMMAND_PROFILE). */
bool urdos_toolkit_offers_command(const struct urdos_card *card, uint8_t type);

/*
 * The port's applet side and the records' place (both NULL: no applet). Kept over urdos_toolkit_clear: they are the
 * card's, not the card session's.
 */
void urdos_toolkit_set_applets(struct urdos_card *card, const urdos_tk_applets *applets, const urdos_tk_store *store);

/* TS 102 226 v19 8.2.1.3.2.2.1: the UICC Toolkit Application specific parameters ('80' of 'EA'), read and checked. */
urdos_tk_params_status urdos_tk_params_read(const uint8_t *value, uint16_t len, urdos_tk_params *out);
/*
 * An applet instance installed with toolkit parameters (INSTALL [for install]): its registry entry
 * made (the item identifiers given out, 8.2.1.3.2.3; the TARs checked against every other entry,
 * 8.2.1.3.2.7), inside the transaction that is open. `entry` gets the entry. A refusal writes nothing.
 */
urdos_tk_params_status urdos_toolkit_install(struct urdos_card *card, uint16_t instance, const urdos_tk_params *params, uint8_t *entry);
/*
 * The same record made dormant, for an instance of a profile being installed while another is enabled: the
 * checks and the record as urdos_toolkit_install makes them, over the entries the store shows (the applet
 * life shows the ISD-A's and the installing profile's for the call), and no session of the entry touched.
 */
urdos_tk_params_status urdos_toolkit_install_record(struct urdos_card *card, uint16_t instance, const urdos_tk_params *params, uint8_t *entry);
/*
 * A command that did not hold (core/src/card.c: its writes undone, the toolkit's state and the proactive session
 * as before it, urdos_proactive_restore) takes back the invocation it suspended in send() (`suspended_now`, the
 * suspension it ended with), whose frames rest on writes that are undone: the CAT runtime drops it. A resume
 * runs after the command, in a transaction of the card's own, never inside one (urdos_toolkit_after_command).
 */
void urdos_toolkit_undo_suspension(struct urdos_card *card, uint8_t suspended_now);
/* The registry entry of an applet that is deleted: its menu entries leave the list (clause 6.7.1.1), its resources go. */
bool urdos_toolkit_uninstall(struct urdos_card *card, uint8_t entry);
/* The entry of an instance; false for none. */
bool urdos_toolkit_entry_of(struct urdos_card *card, uint16_t instance, uint8_t *entry);
bool urdos_toolkit_record_read(struct urdos_card *card, uint8_t entry, uint16_t at, uint8_t *out, uint16_t len);
bool urdos_toolkit_record_write(struct urdos_card *card, uint8_t entry, uint16_t at, const uint8_t *data, uint16_t len);

/* The ToolkitRegistry of an entry (Annex A): each answers a ToolkitException reason (URDOS_TK_OK for none). */
uint8_t urdos_tk_set_event(struct urdos_card *card, uint8_t entry, int16_t event);
uint8_t urdos_tk_set_events(struct urdos_card *card, uint8_t entry, const int16_t *events, uint16_t count);
uint8_t urdos_tk_clear_event(struct urdos_card *card, uint8_t entry, int16_t event);
bool urdos_tk_is_event_set(struct urdos_card *card, uint8_t entry, int16_t event);
uint8_t urdos_tk_menu_enable(struct urdos_card *card, uint8_t entry, uint8_t id, bool enable);
/* initMenuEntry (change false) and changeMenuEntry (change true, `*id` in); `*id` out for initMenuEntry. */
uint8_t urdos_tk_menu_set(struct urdos_card *card, uint8_t entry, bool change, uint8_t *id, const uint8_t *text, uint16_t len,
                          uint8_t next_action, bool help, uint8_t icon_qualifier, uint8_t icon_id);
uint8_t urdos_tk_menu_attribute(struct urdos_card *card, uint8_t entry, uint8_t id, const uint8_t attribute[4]);
uint8_t urdos_tk_timer_allocate(struct urdos_card *card, uint8_t entry, uint8_t *timer);
uint8_t urdos_tk_timer_release(struct urdos_card *card, uint8_t entry, uint8_t timer);
uint8_t urdos_tk_service_allocate(struct urdos_card *card, uint8_t entry, uint8_t *service);
uint8_t urdos_tk_service_release(struct urdos_card *card, uint8_t entry, uint8_t service);
uint8_t urdos_tk_poll_request(struct urdos_card *card, uint8_t entry, int16_t duration);
int16_t urdos_tk_poll_interval(struct urdos_card *card, uint8_t entry);
/* registerFileEvent and deregisterFileEvent with a File List value and an AID (NULL, 0: the UICC shared file system). */
uint8_t urdos_tk_file_event(struct urdos_card *card, uint8_t entry, int16_t event, bool add, const uint8_t *list, uint16_t list_len,
                            const uint8_t *aid, uint8_t aid_len);
/* isPrioritizedProactiveHandlerAvailableEventSet: another entry of higher or the same priority registered to it. */
bool urdos_tk_prioritized_pha(struct urdos_card *card, uint8_t entry);
/* The uicc.toolkit.test registration (TS 102 241 v18.1 E.3): only while the test configuration state is active. */
uint8_t urdos_tk_test_file_read(struct urdos_card *card, uint8_t entry, bool add, const uint8_t *list, uint16_t list_len,
                                const uint8_t *aid, uint8_t aid_len);
uint8_t urdos_tk_test_rx_apdu(struct urdos_card *card, uint8_t entry, bool add, const uint8_t *ins, uint16_t count);

/*
 * An applet's proactive command (ProactiveHandler.send, clause 6.4): the checks of clause 6.4 (system commands, the
 * timers, services and channels that are not its own, its channel count), then the command into the slot as it built
 * it. `list` is the COMPREHENSION-TLV list from its Command details on. URDOS_TK_OK, COMMAND_NOT_ALLOWED, or
 * HANDLER_NOT_AVAILABLE when the slot is taken.
 */
uint8_t urdos_tk_send(struct urdos_card *card, uint8_t entry, const uint8_t *list, uint16_t len);
/*
 * The slot's command as a toolkit applet built it (core/src/proactive.c): `list` from its Command details on, wrapped in
 * the 'D0' object; the number, type and qualifier read from its Command details. False when the slot is taken, no TERMINAL
 * PROFILE came, or it does not fit the 255 octets of a proactive command.
 */
bool urdos_proactive_issue_list(struct urdos_card *card, uint8_t owner, const uint8_t *list, uint16_t len);
/* The command number the next command of the card gets (ProactiveHandler.init: "The command number is generated"). */
uint8_t urdos_tk_next_number(const struct urdos_card *card);
/* Whether the ProactiveHandler is available to an applet triggered now on the current event (clause 6.6). */
bool urdos_tk_proactive_available(const struct urdos_card *card);

/*
 * The triggers the rest of the card raises: each runs the applets registered
 * to the event (Table 2), inside the command's transaction, before the
 * command's status is made. An ENVELOPE's answer is urdos_toolkit_envelope's.
 */
void urdos_toolkit_first_command(struct urdos_card *card);
void urdos_toolkit_capability(struct urdos_card *card, const uint8_t *tlv, uint16_t len);
void urdos_toolkit_application_deselect(struct urdos_card *card, const uint8_t *aid, uint8_t aid_len);
/* A file updated by the terminal (external) or an RFM command string (remote); `info` the File Update Information value(s). */
void urdos_toolkit_file_updated(struct urdos_card *card, bool remote, const uint8_t *aid, uint8_t aid_len, const uint8_t *path,
                                uint8_t path_len, const uint8_t *info, uint16_t info_len);
/* The test toolkit events (Annex E): a READ BINARY, READ RECORD, RETRIEVE DATA or SEARCH RECORD of a file, any command. */
void urdos_toolkit_test_read(struct urdos_card *card, const uint8_t *aid, uint8_t aid_len, const uint8_t *path, uint8_t path_len,
                             const uint8_t *apdu, uint16_t apdu_len);
void urdos_toolkit_test_apdu(struct urdos_card *card, const uint8_t *aid, uint8_t aid_len, const uint8_t *apdu, uint16_t apdu_len);
/* The test configuration state became inactive (TS 102 241 v18.1 E.3): every test event deregistered. */
void urdos_toolkit_test_state_inactive(struct urdos_card *card);
/* The store found persistent memory it can no longer read or write (clause 6.7.2): EVENT_MEMORY_FAILURE, once per applet. */
void urdos_toolkit_memory_failure(struct urdos_card *card);

/*
 * core/src/file_events.c: what an UPDATE BINARY, UPDATE RECORD, INCREASE or SET DATA did, noted by its handler into the
 * card's scratch whoever called it (the terminal, an RFM command string, a FileView of uicc.access), and taken into the
 * queue only by the terminal's dispatch (core/src/card.c, `remote` false) and the RFM session's (core/src/rfm.c,
 * `remote` true), so that an applet's own file access raises nothing. begin() clears the scratch before a command.
 */
void urdos_file_event_begin(struct urdos_card *card);
/* Transparent or record EF: Position (the offset, or the absolute record number) and Number of bytes updated (clause 6.2). */
void urdos_file_event_position(struct urdos_card *card, uint16_t ef, uint16_t position, uint16_t count);
/* BER-TLV EF: a data object's tag and, completed, its value's length; deleted or aborted (`deleted`), the tag alone. */
void urdos_file_event_object(struct urdos_card *card, uint16_t ef, uint32_t tag, uint32_t value_len, bool deleted);
/* The scratch into the queue, after the command's handler answered '90 00'; EF SMS also as a short message stored. */
void urdos_file_event_take(struct urdos_card *card, bool remote);
/*
 * Row A169: a SET DATA transfer that a command ends unfinished (TS 102 221 v18.4 clause 11.3.0), noted from its selection
 * (urdos_tag_pointer_end), and once the command has run its own entry of the queue, the tag alone (clause 6.2, NOTE 2 (3)),
 * before the command's own updates.
 */
void urdos_file_event_abort(struct urdos_card *card, const struct urdos_selection *sel);
void urdos_file_event_take_abort(struct urdos_card *card, bool remote);
/*
 * DELETE FILE in an RFM command string: the path of the file it names, taken before (false: none), and once it is deleted the
 * updates the same string noted of it and under it leave the queue (clause 6.2).
 */
bool urdos_file_event_path(const struct urdos_card *card, uint16_t node, urdos_tk_update *out);
void urdos_file_event_drop(struct urdos_card *card, const urdos_tk_update *gone);
/* After a command (urdos_toolkit_after_command): the queue raised in order while no applet waits; core/src/toolkit.c. */
void urdos_toolkit_raise_updates(struct urdos_card *card);
/* The test configuration state (TS 102 221 v18.4 Annex N, '8A'; core/src/test_config.c). */
bool urdos_test_configuration_active(const struct urdos_card *card);

/*
 * Any ENVELOPE (TS 102 241 v18.1 clause 6.2; core/src/terminal.c's stand-in calls it for every
 * tag): the C applications and the applets that take it, its response data into `out` (at most
 * `cap`). URDOS_TK_NOT_TAKEN when nothing on the card took it: terminal.c answers it by its kind.
 */
#define URDOS_TK_NOT_TAKEN 0x0000u
uint16_t urdos_toolkit_take_envelope(struct urdos_card *card, uint8_t tag, const uint8_t *value, uint16_t len, uint8_t *out,
                                     uint16_t cap, uint16_t *out_len);

#endif
