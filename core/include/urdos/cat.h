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
 * UrdOS: the tables of the card application toolkit, as the card uses them.
 *
 * Each table is one list here and is held row by row to the library's by tests/test_cat_tables.c,
 * through tests/cat_rows.inc, which tools/cat_tables.py writes from the pages. A row the card does
 * not act on says why, so that no value falls through to a default.
 */
#ifndef URDOS_CAT_H
#define URDOS_CAT_H

#include <stdbool.h>
#include <stdint.h>

/*
 * What the card does with a type of command of TS 102 223 v18.3 clause 9.4 (the CAT
 * runtime of TS 102 241 v18.1 clause 6 gives the applets every type the clause has).
 */
typedef enum {
    /* Built and issued by the card's own code: the toolkit runtime, the ISD-R, the OTA, a C application (the IPAe). */
    URDOS_CAT_ISSUED = 1,
    /* A system proactive command of the CAT runtime (TS 102 241 v18.1 clause 6.7.1), issued by it; an applet that tries to
     * send one gets a ToolkitException (clause 6.4). */
    URDOS_CAT_SYSTEM,
    /* Built by an applet through the ProactiveHandler and "sent to the terminal as constructed by the Toolkit applet
     * without any check by the CAT Runtime Environment" (TS 102 241 v18.1 clause 6.4); the card's own code issues none,
     * but for the USAT Interpreter's GET INPUT and SELECT ITEM (URDOS_CAT_INTERPRETER_COMMANDS below, which names
     * what the interpreter issues beside the use a type has here). */
    URDOS_CAT_AS_BUILT,
    /* An applet's, as URDOS_CAT_AS_BUILT, and also an Immediate or Error
     * Action of a remote management script (core/include/urdos/rfm.h). */
    URDOS_CAT_RFM_ACTION,
    /* '00' has no name, and '81' codes the end of a session for the next action indicator only. */
    URDOS_CAT_NO_COMMAND,
    URDOS_CAT_VOID,
    /* Reserved for 3GPP for future usage: "not available" in both columns. */
    URDOS_CAT_RESERVED,
    URDOS_CAT_PROPRIETARY
} urdos_cat_command_use;

/*
 * X(first, last, name, use): TS 102 223 v18.3 clause 9.4 whole, 53 rows; a row of one value has first ==
 * last. SERVICE SEARCH, GET SERVICE INFORMATION and DECLARE SERVICE are issued by core/src/bip.c, COMMAND
 * CONTAINER and ENCAPSULATED SESSION CONTROL by core/src/ecat.c. SET UP EVENT LIST is the runtime's and a
 * system command (refused to applets) both; LSI COMMAND is an applet's command that clause 6.4 refuses
 * (the card has no LSI). tests/test_cat_tables.c enumerates them against the library's.
 */
#define URDOS_CAT_COMMAND_TABLE(X)                                                \
    X(0x00u, 0x00u, NONE, URDOS_CAT_NO_COMMAND)                                   \
    X(0x01u, 0x01u, REFRESH, URDOS_CAT_ISSUED)                             \
    X(0x02u, 0x02u, MORE_TIME, URDOS_CAT_AS_BUILT)                        \
    X(0x03u, 0x03u, POLL_INTERVAL, URDOS_CAT_SYSTEM)                    \
    X(0x04u, 0x04u, POLLING_OFF, URDOS_CAT_SYSTEM)                      \
    X(0x05u, 0x05u, SET_UP_EVENT_LIST, URDOS_CAT_ISSUED)                  \
    X(0x10u, 0x10u, SET_UP_CALL, URDOS_CAT_AS_BUILT)                      \
    X(0x11u, 0x11u, SEND_SS, URDOS_CAT_AS_BUILT)                          \
    X(0x12u, 0x12u, SEND_USSD, URDOS_CAT_AS_BUILT)                        \
    X(0x13u, 0x13u, SEND_SHORT_MESSAGE, URDOS_CAT_ISSUED)                         \
    X(0x14u, 0x14u, SEND_DTMF, URDOS_CAT_AS_BUILT)                        \
    X(0x15u, 0x15u, LAUNCH_BROWSER, URDOS_CAT_AS_BUILT)                   \
    X(0x16u, 0x16u, GEOGRAPHICAL_LOCATION_REQUEST, URDOS_CAT_AS_BUILT)    \
    X(0x20u, 0x20u, PLAY_TONE, URDOS_CAT_RFM_ACTION)                        \
    X(0x21u, 0x21u, DISPLAY_TEXT, URDOS_CAT_RFM_ACTION)                     \
    X(0x22u, 0x22u, GET_INKEY, URDOS_CAT_AS_BUILT)                        \
    X(0x23u, 0x23u, GET_INPUT, URDOS_CAT_AS_BUILT)                        \
    X(0x24u, 0x24u, SELECT_ITEM, URDOS_CAT_AS_BUILT)                      \
    X(0x25u, 0x25u, SET_UP_MENU, URDOS_CAT_SYSTEM)                      \
    X(0x26u, 0x26u, PROVIDE_LOCAL_INFORMATION, URDOS_CAT_ISSUED)          \
    X(0x27u, 0x27u, TIMER_MANAGEMENT, URDOS_CAT_ISSUED)                   \
    X(0x28u, 0x28u, SET_UP_IDLE_MODE_TEXT, URDOS_CAT_AS_BUILT)            \
    X(0x30u, 0x30u, PERFORM_CARD_APDU, URDOS_CAT_AS_BUILT)                \
    X(0x31u, 0x31u, POWER_ON_CARD, URDOS_CAT_AS_BUILT)                    \
    X(0x32u, 0x32u, POWER_OFF_CARD, URDOS_CAT_AS_BUILT)                   \
    X(0x33u, 0x33u, GET_READER_STATUS, URDOS_CAT_AS_BUILT)                \
    X(0x34u, 0x34u, RUN_AT_COMMAND, URDOS_CAT_AS_BUILT)                   \
    X(0x35u, 0x35u, LANGUAGE_NOTIFICATION, URDOS_CAT_AS_BUILT)            \
    X(0x40u, 0x40u, OPEN_CHANNEL, URDOS_CAT_ISSUED)                               \
    X(0x41u, 0x41u, CLOSE_CHANNEL, URDOS_CAT_ISSUED)                              \
    X(0x42u, 0x42u, RECEIVE_DATA, URDOS_CAT_ISSUED)                               \
    X(0x43u, 0x43u, SEND_DATA, URDOS_CAT_ISSUED)                                  \
    X(0x44u, 0x44u, GET_CHANNEL_STATUS, URDOS_CAT_ISSUED)                         \
    X(0x45u, 0x45u, SERVICE_SEARCH, URDOS_CAT_ISSUED)                     \
    X(0x46u, 0x46u, GET_SERVICE_INFORMATION, URDOS_CAT_ISSUED)            \
    X(0x47u, 0x47u, DECLARE_SERVICE, URDOS_CAT_ISSUED)                    \
    X(0x50u, 0x50u, SET_FRAMES, URDOS_CAT_AS_BUILT)                       \
    X(0x51u, 0x51u, GET_FRAMES_STATUS, URDOS_CAT_AS_BUILT)                \
    X(0x60u, 0x60u, RETRIEVE_MULTIMEDIA_MESSAGE, URDOS_CAT_AS_BUILT)      \
    X(0x61u, 0x61u, SUBMIT_MULTIMEDIA_MESSAGE, URDOS_CAT_AS_BUILT)        \
    X(0x62u, 0x62u, DISPLAY_MULTIMEDIA_MESSAGE, URDOS_CAT_AS_BUILT)       \
    X(0x70u, 0x70u, ACTIVATE, URDOS_CAT_AS_BUILT)                         \
    X(0x71u, 0x71u, CONTACTLESS_STATE_CHANGED, URDOS_CAT_AS_BUILT)        \
    X(0x72u, 0x72u, COMMAND_CONTAINER, URDOS_CAT_ISSUED)                  \
    X(0x73u, 0x73u, ENCAPSULATED_SESSION_CONTROL, URDOS_CAT_ISSUED)       \
    X(0x74u, 0x74u, VOID_74, URDOS_CAT_VOID)                                      \
    X(0x75u, 0x75u, RESERVED_75, URDOS_CAT_RESERVED)                              \
    X(0x76u, 0x76u, RESERVED_76, URDOS_CAT_RESERVED)                              \
    X(0x77u, 0x77u, RESERVED_77, URDOS_CAT_RESERVED)                              \
    X(0x78u, 0x78u, RESERVED_78, URDOS_CAT_RESERVED)                              \
    X(0x79u, 0x79u, LSI_COMMAND, URDOS_CAT_SYSTEM)                      \
    X(0x81u, 0x81u, END_OF_SESSION, URDOS_CAT_NO_COMMAND)                         \
    X(0xF0u, 0xFEu, PROPRIETARY, URDOS_CAT_PROPRIETARY)

/*
 * How the card reads a general result in a TERMINAL RESPONSE (TS 102 223 v18.3 clauses 6.7 and
 * 8.12.0). The class is that of the value's first digit: '0X' performed, '1X' the user stopped or
 * asked for something, '2X' a temporary problem, '3X' a permanent one. A value reserved "for future
 * usage" is one this card's release does not know, which clause 6.10.1 makes a response the card
 * does not understand; a value "reserved for GSM/3G" is coded by TS 31.111 v19.4 clause 8.12 ('14', '34',
 * '35', '37') and read by its class.
 */
typedef enum {
    URDOS_CAT_RESULT_PERFORMED = 1,
    URDOS_CAT_RESULT_USER,
    URDOS_CAT_RESULT_TEMPORARY,
    URDOS_CAT_RESULT_PERMANENT,
    URDOS_CAT_RESULT_FUTURE
} urdos_cat_result_class;

/* X(value, name, class): TS 102 223 v18.3 clause 8.12.0 whole, 43 values. Any other value is not understood. */
#define URDOS_CAT_RESULT_TABLE(X)                                                 \
    X(0x00u, PERFORMED, URDOS_CAT_RESULT_PERFORMED)                               \
    X(0x01u, PARTIAL_COMPREHENSION, URDOS_CAT_RESULT_PERFORMED)                   \
    X(0x02u, MISSING_INFORMATION, URDOS_CAT_RESULT_PERFORMED)                     \
    X(0x03u, REFRESH_ADDITIONAL_EFS_READ, URDOS_CAT_RESULT_PERFORMED)             \
    X(0x04u, ICON_NOT_DISPLAYED, URDOS_CAT_RESULT_PERFORMED)                      \
    X(0x05u, MODIFIED_BY_CALL_CONTROL, URDOS_CAT_RESULT_PERFORMED)                \
    X(0x06u, LIMITED_SERVICE, URDOS_CAT_RESULT_PERFORMED)                         \
    X(0x07u, WITH_MODIFICATION, URDOS_CAT_RESULT_PERFORMED)                       \
    X(0x08u, REFRESH_NAA_NOT_ACTIVE, URDOS_CAT_RESULT_PERFORMED)                  \
    X(0x09u, TONE_NOT_PLAYED, URDOS_CAT_RESULT_PERFORMED)                         \
    X(0x10u, TERMINATED_BY_USER, URDOS_CAT_RESULT_USER)                           \
    X(0x11u, BACKWARD_MOVE, URDOS_CAT_RESULT_USER)                                \
    X(0x12u, NO_RESPONSE_FROM_USER, URDOS_CAT_RESULT_USER)                        \
    X(0x13u, HELP_REQUIRED, URDOS_CAT_RESULT_USER)                                \
    X(0x14u, RESERVED_GSM_3G_14, URDOS_CAT_RESULT_USER)                           \
    X(0x15u, RESERVED_3GPP_15, URDOS_CAT_RESULT_FUTURE)                           \
    X(0x16u, RESERVED_3GPP_16, URDOS_CAT_RESULT_FUTURE)                           \
    X(0x20u, TERMINAL_UNABLE, URDOS_CAT_RESULT_TEMPORARY)                         \
    X(0x21u, NETWORK_UNABLE, URDOS_CAT_RESULT_TEMPORARY)                          \
    X(0x22u, USER_DID_NOT_ACCEPT, URDOS_CAT_RESULT_TEMPORARY)                     \
    X(0x23u, USER_CLEARED_CALL, URDOS_CAT_RESULT_TEMPORARY)                       \
    X(0x24u, CONTRADICTION_TIMER_STATE, URDOS_CAT_RESULT_TEMPORARY)               \
    X(0x25u, CALL_CONTROL_TEMPORARY, URDOS_CAT_RESULT_TEMPORARY)                  \
    X(0x26u, LAUNCH_BROWSER_ERROR, URDOS_CAT_RESULT_TEMPORARY)                    \
    X(0x27u, MMS_TEMPORARY, URDOS_CAT_RESULT_TEMPORARY)                           \
    X(0x28u, BEARER_INDEPENDENT_PROTOCOL_TEMPORARY, URDOS_CAT_RESULT_TEMPORARY)                           \
    X(0x29u, RESERVED_3GPP_29, URDOS_CAT_RESULT_FUTURE)                           \
    X(0x30u, BEYOND_CAPABILITIES, URDOS_CAT_RESULT_PERMANENT)                     \
    X(0x31u, TYPE_NOT_UNDERSTOOD, URDOS_CAT_RESULT_PERMANENT)                     \
    X(0x32u, DATA_NOT_UNDERSTOOD, URDOS_CAT_RESULT_PERMANENT)                     \
    X(0x33u, NUMBER_NOT_KNOWN, URDOS_CAT_RESULT_PERMANENT)                        \
    X(0x34u, RESERVED_GSM_3G_34, URDOS_CAT_RESULT_PERMANENT)                      \
    X(0x35u, RESERVED_GSM_3G_35, URDOS_CAT_RESULT_PERMANENT)                      \
    X(0x36u, REQUIRED_VALUES_MISSING, URDOS_CAT_RESULT_PERMANENT)                 \
    X(0x37u, RESERVED_GSM_3G_37, URDOS_CAT_RESULT_PERMANENT)                      \
    X(0x38u, MULTIPLECARD_ERROR, URDOS_CAT_RESULT_PERMANENT)                     \
    X(0x39u, CALL_CONTROL_PERMANENT, URDOS_CAT_RESULT_PERMANENT)                  \
    X(0x3Au, BEARER_INDEPENDENT_PROTOCOL_PERMANENT, URDOS_CAT_RESULT_PERMANENT)                           \
    X(0x3Bu, ACCESS_TECHNOLOGY_UNABLE, URDOS_CAT_RESULT_PERMANENT)                \
    X(0x3Cu, FRAMES_ERROR, URDOS_CAT_RESULT_PERMANENT)                            \
    X(0x3Du, MMS_ERROR, URDOS_CAT_RESULT_PERMANENT)                               \
    X(0x3Eu, RESERVED_3GPP_3E, URDOS_CAT_RESULT_FUTURE)                           \
    X(0x3Fu, RESERVED_3GPP_3F, URDOS_CAT_RESULT_FUTURE)

/*
 * X(type, name, results): TS 102 223 v18.3 clause 6.11, Tables 6.1, 6.2 and 6.3 whole (pages 111 to 115), 41
 * commands: "for each proactive command the possible terminal response returned". Bit v of `results` is the general
 * result v of clause 8.12.0 ('00' to '3F'). A TERMINAL RESPONSE whose general result is not marked for the command it
 * answers is one the card does not understand (core/src/proactive.c). The four types of clause 9.4 the tables have no
 * column for (SEND SS, SEND USSD, SEND SHORT MESSAGE, GEOGRAPHICAL LOCATION REQUEST, 3GPP's of TS 31.111) and a
 * proprietary type are held to clause 8.12.0 alone. tests/test_cat_responses.c holds it to a transcription by row.
 */
#define URDOS_CAT_POSSIBLE_RESULT_TABLE(X)                                                                         \
    X(0x01u, REFRESH, 0x104F00010000011Full)                      /* 6.1: 00 01 02 03 04 08 20 30 31 32 33 36 3C */ \
    X(0x02u, MORE_TIME, 0x004F000100000007ull)                    /* 6.1: 00 01 02 20 30 31 32 33 36 */ \
    X(0x03u, POLL_INTERVAL, 0x004F000100000007ull)                /* 6.1: 00 01 02 20 30 31 32 33 36 */ \
    X(0x04u, POLLING_OFF, 0x004F000100000007ull)                  /* 6.1: 00 01 02 20 30 31 32 33 36 */ \
    X(0x05u, SET_UP_EVENT_LIST, 0x004F000100000007ull)            /* 6.1: 00 01 02 20 30 31 32 33 36 */ \
    X(0x10u, SET_UP_CALL, 0x125F002F00110037ull)  /* 6.1: 00 01 02 04 05 10 14 20 21 22 23 25 30 31 32 33 34 36 39 3C */ \
    X(0x14u, SEND_DTMF, 0x104F000100010017ull)                    /* 6.1: 00 01 02 04 10 20 30 31 32 33 36 3C */ \
    X(0x15u, LAUNCH_BROWSER, 0x100F004300000007ull)               /* 6.1: 00 01 02 20 21 26 30 31 32 33 3C */ \
    X(0x20u, PLAY_TONE, 0x104F000100010217ull)                    /* 6.1: 00 01 02 04 09 10 20 30 31 32 33 36 3C */ \
    X(0x21u, DISPLAY_TEXT, 0x104F000100070017ull)                 /* 6.1: 00 01 02 04 10 11 12 20 30 31 32 33 36 3C */ \
    X(0x22u, GET_INKEY, 0x104F0001000F0017ull)                    /* 6.1: 00 01 02 04 10 11 12 13 20 30 31 32 33 36 3C */ \
    X(0x23u, GET_INPUT, 0x104F0001000F0017ull)                    /* 6.1: 00 01 02 04 10 11 12 13 20 30 31 32 33 36 3C */ \
    X(0x24u, SELECT_ITEM, 0x104F0001000F0017ull)                  /* 6.1: 00 01 02 04 10 11 12 13 20 30 31 32 33 36 3C */ \
    X(0x25u, SET_UP_MENU, 0x004F000100000017ull)                  /* 6.1: 00 01 02 04 20 30 31 32 33 36 */ \
    X(0x26u, PROVIDE_LOCAL_INFORMATION, 0x004F000100000047ull)    /* 6.1: 00 01 02 06 20 30 31 32 33 36 */ \
    X(0x27u, TIMER_MANAGEMENT, 0x004F001100000007ull)             /* 6.1: 00 01 02 20 24 30 31 32 33 36 */ \
    X(0x28u, SET_UP_IDLE_MODE_TEXT, 0x104F000100000007ull)        /* 6.1: 00 01 02 20 30 31 32 33 36 3C */ \
    X(0x30u, PERFORM_CARD_APDU, 0x014F000100000007ull)            /* 6.2: 00 01 02 20 30 31 32 33 36 38 */ \
    X(0x31u, POWER_ON_CARD, 0x014F000100000007ull)                /* 6.2: 00 01 02 20 30 31 32 33 36 38 */ \
    X(0x32u, POWER_OFF_CARD, 0x014F000100000007ull)               /* 6.2: 00 01 02 20 30 31 32 33 36 38 */ \
    X(0x33u, GET_READER_STATUS, 0x014F000100000007ull)            /* 6.2: 00 01 02 20 30 31 32 33 36 38 */ \
    X(0x34u, RUN_AT_COMMAND, 0x104F000100000007ull)               /* 6.2: 00 01 02 20 30 31 32 33 36 3C */ \
    X(0x35u, LANGUAGE_NOTIFICATION, 0x004F000100000007ull)        /* 6.2: 00 01 02 20 30 31 32 33 36 */ \
    X(0x40u, OPEN_CHANNEL, 0x1C4F012700010097ull) /* 6.2: 00 01 02 04 07 10 20 21 22 25 28 30 31 32 33 36 3A 3B 3C */ \
    X(0x41u, CLOSE_CHANNEL, 0x144F000100010017ull)                /* 6.2: 00 01 02 04 10 20 30 31 32 33 36 3A 3C */ \
    X(0x42u, RECEIVE_DATA, 0x144F000100010017ull)                 /* 6.2: 00 01 02 04 10 20 30 31 32 33 36 3A 3C */ \
    X(0x43u, SEND_DATA, 0x144F000700010017ull)                    /* 6.2: 00 01 02 04 10 20 21 22 30 31 32 33 36 3A 3C */ \
    X(0x44u, GET_CHANNEL_STATUS, 0x004F000100010017ull)           /* 6.2: 00 01 02 04 10 20 30 31 32 33 36 */ \
    X(0x45u, SERVICE_SEARCH, 0x1C4F000100010013ull)               /* 6.2: 00 01 04 10 20 30 31 32 33 36 3A 3B 3C */ \
    X(0x46u, GET_SERVICE_INFORMATION, 0x1C4F000100010013ull)      /* 6.2: 00 01 04 10 20 30 31 32 33 36 3A 3B 3C */ \
    X(0x47u, DECLARE_SERVICE, 0x044F000100000087ull)              /* 6.2: 00 01 02 07 20 30 31 32 33 36 3A */ \
    X(0x50u, SET_FRAMES, 0x104F000100000003ull)                   /* 6.2: 00 01 20 30 31 32 33 36 3C */ \
    X(0x51u, GET_FRAMES_STATUS, 0x104F000100000003ull)            /* 6.2: 00 01 20 30 31 32 33 36 3C */ \
    X(0x60u, RETRIEVE_MULTIMEDIA_MESSAGE, 0x204F008000000007ull)  /* 6.2: 00 01 02 27 30 31 32 33 36 3D */ \
    X(0x61u, SUBMIT_MULTIMEDIA_MESSAGE, 0x204F008000000007ull)    /* 6.2: 00 01 02 27 30 31 32 33 36 3D */ \
    X(0x62u, DISPLAY_MULTIMEDIA_MESSAGE, 0x204F008000010007ull)   /* 6.2: 00 01 02 10 27 30 31 32 33 36 3D */ \
    X(0x70u, ACTIVATE, 0x004F000100000003ull)                     /* 6.2: 00 01 20 30 31 32 33 36 */ \
    X(0x71u, CONTACTLESS_STATE_CHANGED, 0x000F000100000003ull)    /* 6.3: 00 01 20 30 31 32 33 */ \
    X(0x72u, COMMAND_CONTAINER, 0x004F000100000003ull)            /* 6.3: 00 01 20 30 31 32 33 36 */ \
    X(0x73u, ENCAPSULATED_SESSION_CONTROL, 0x004F000100000003ull) /* 6.3: 00 01 20 30 31 32 33 36 */ \
    X(0x79u, LSI_COMMAND, 0x0047000100000003ull)                  /* 6.3: 00 01 20 30 31 32 36 */

/* The system proactive commands an applet may not send (TS 102 241 v18.1 clause 6.4, page 23): a ToolkitException. */
#define URDOS_CAT_REFUSED_TO_APPLETS(X) X(0x03u) X(0x04u) X(0x05u) X(0x25u) X(0x79u)

/* Whether one of the card's toolkit applications asks the terminal for an event of TS 102 223 v18.3 clause 8.25. */
typedef enum {
    /* Asked for by an application of this build, in its SET UP EVENT LIST. */
    URDOS_CAT_EVENT_ASKED = 1,
    /* Named by SGP.32 v1.3 Annex A.2 Table 30 for the IPAe; asked for once the part that needs it is built. */
    URDOS_CAT_EVENT_TABLE_30_LATER,
    /* Not needed by anything the card does: never in its event list. */
    URDOS_CAT_EVENT_NOT_ASKED,
    URDOS_CAT_EVENT_VOID,
    URDOS_CAT_EVENT_RESERVED
} urdos_cat_event_use;

/*
 * X(value, name, use): TS 102 223 v18.3 clause 8.25 whole, 35 values; a value it reserves for 3GPP is
 * named by its parenthesis. '0D' Local Connection is asked by the BIP side (core/src/cattp_link.c),
 * '19' and '1B' by the eCAT (core/src/ecat.c), '12' Network Rejection by the IPAe.
 */
#define URDOS_CAT_EVENT_TABLE(X)                                                  \
    X(0x00u, MT_CALL, URDOS_CAT_EVENT_NOT_ASKED)                                  \
    X(0x01u, CALL_CONNECTED, URDOS_CAT_EVENT_NOT_ASKED)                           \
    X(0x02u, CALL_DISCONNECTED, URDOS_CAT_EVENT_NOT_ASKED)                        \
    X(0x03u, LOCATION_STATUS, URDOS_CAT_EVENT_ASKED)                              \
    X(0x04u, USER_ACTIVITY, URDOS_CAT_EVENT_NOT_ASKED)                            \
    X(0x05u, IDLE_SCREEN_AVAILABLE, URDOS_CAT_EVENT_NOT_ASKED)                    \
    X(0x06u, CARD_READER_STATUS, URDOS_CAT_EVENT_NOT_ASKED)                       \
    X(0x07u, LANGUAGE_SELECTION, URDOS_CAT_EVENT_NOT_ASKED)                       \
    X(0x08u, BROWSER_TERMINATION, URDOS_CAT_EVENT_NOT_ASKED)                      \
    X(0x09u, DATA_AVAILABLE, URDOS_CAT_EVENT_ASKED)                               \
    X(0x0Au, CHANNEL_STATUS, URDOS_CAT_EVENT_ASKED)                               \
    X(0x0Bu, ACCESS_TECHNOLOGY_CHANGE_SINGLE, URDOS_CAT_EVENT_NOT_ASKED)          \
    X(0x0Cu, DISPLAY_PARAMETERS_CHANGED, URDOS_CAT_EVENT_NOT_ASKED)               \
    X(0x0Du, LOCAL_CONNECTION, URDOS_CAT_EVENT_ASKED)                             \
    X(0x0Eu, NETWORK_SEARCH_MODE_CHANGE, URDOS_CAT_EVENT_NOT_ASKED)               \
    X(0x0Fu, BROWSING_STATUS, URDOS_CAT_EVENT_NOT_ASKED)                          \
    X(0x10u, FRAMES_INFORMATION_CHANGE, URDOS_CAT_EVENT_NOT_ASKED)                \
    X(0x11u, I_WLAN_ACCESS_STATUS, URDOS_CAT_EVENT_NOT_ASKED)                     \
    X(0x12u, NETWORK_REJECTION, URDOS_CAT_EVENT_ASKED)                            \
    X(0x13u, HCI_CONNECTIVITY, URDOS_CAT_EVENT_NOT_ASKED)                         \
    X(0x14u, ACCESS_TECHNOLOGY_CHANGE_MULTIPLE, URDOS_CAT_EVENT_NOT_ASKED)        \
    X(0x15u, CSG_CELL_SELECTION, URDOS_CAT_EVENT_NOT_ASKED)                       \
    X(0x16u, CONTACTLESS_STATE_REQUEST, URDOS_CAT_EVENT_NOT_ASKED)                \
    X(0x17u, IMS_REGISTRATION, URDOS_CAT_EVENT_NOT_ASKED)                         \
    X(0x18u, IMS_INCOMING_DATA, URDOS_CAT_EVENT_NOT_ASKED)                        \
    X(0x19u, PROFILE_CONTAINER, URDOS_CAT_EVENT_ASKED)                            \
    X(0x1Au, VOID_1A, URDOS_CAT_EVENT_VOID)                                       \
    X(0x1Bu, SECURED_PROFILE_CONTAINER, URDOS_CAT_EVENT_ASKED)                    \
    X(0x1Cu, POLL_INTERVAL_NEGOTIATION, URDOS_CAT_EVENT_NOT_ASKED)                \
    X(0x1Du, DATA_CONNECTION_STATUS_CHANGE, URDOS_CAT_EVENT_NOT_ASKED)            \
    X(0x1Eu, CAG_CELL_SELECTION, URDOS_CAT_EVENT_NOT_ASKED)                       \
    X(0x1Fu, SLICES_STATUS_CHANGE, URDOS_CAT_EVENT_NOT_ASKED)                     \
    X(0x20u, RESERVED_20, URDOS_CAT_EVENT_RESERVED)                               \
    X(0x21u, RESERVED_21, URDOS_CAT_EVENT_RESERVED)                               \
    X(0x22u, RESERVED_22, URDOS_CAT_EVENT_RESERVED)

/* X(first, last, name): TS 102 223 v18.3 clause 8.7 whole, 9 entries; every other value is reserved. */
#define URDOS_CAT_DEVICE_TABLE(X)                                                 \
    X(0x01u, 0x01u, KEYPAD)                                                       \
    X(0x02u, 0x02u, DISPLAY)                                                      \
    X(0x03u, 0x03u, EARPIECE)                                                     \
    X(0x10u, 0x17u, CARD_READER)                                                  \
    X(0x21u, 0x27u, CHANNEL)                                                      \
    X(0x31u, 0x3Fu, ECAT_CLIENT)                                                  \
    X(0x81u, 0x81u, UICC)                                                         \
    X(0x82u, 0x82u, TERMINAL)                                                     \
    X(0x83u, 0x83u, NETWORK)

#define URDOS_CAT_DEVICE_UICC 0x81u
#define URDOS_CAT_DEVICE_TERMINAL 0x82u
#define URDOS_CAT_DEVICE_NETWORK 0x83u
/* Channel 1 to 7 of BIP (clause 8.7: '21' to '27'). */
#define URDOS_CAT_DEVICE_CHANNEL(n) ((uint8_t)(0x20u + (n)))

/*
 * X(tag): the tags (bits 1 to 7, TS 101 220 v19 Table 7.23) of every data object a TERMINAL RESPONSE
 * can carry, by the tables of TS 102 223 v18.3 and TS 31.111 v19.4 clause 6.8.0, the encapsulated
 * ones of eCAT included ('22' Encrypted TLV list and '60' MAC; '21' and '23' were there for Card ATR
 * and R-APDU): 54 tags. One that does not apply to the command answered is ignored, whatever its
 * comprehension required flag (clause 6.8.0, "if one is present, the UICC shall ignore it"); any
 * other object is read by that flag (clauses 6.10.4 and 6.10.5). ESN and MEID (clauses 8.69 and 8.81)
 * are coded by 3GPP2 C.S0035-B, which the library does not have; the card never asks for either.
 */
#define URDOS_CAT_RESPONSE_OBJECT_TABLE(X)                                        \
    X(0x01u) X(0x02u) X(0x03u) X(0x04u) X(0x09u) X(0x0Au) X(0x0Du) X(0x10u)     \
    X(0x13u) X(0x14u) X(0x16u) X(0x1Du) X(0x20u) X(0x21u) X(0x22u) X(0x23u) X(0x24u) \
    X(0x25u) X(0x26u) X(0x27u) X(0x29u) X(0x2Du) X(0x2Eu) X(0x31u) X(0x34u)     \
    X(0x35u) X(0x36u) X(0x37u) X(0x38u) X(0x39u) X(0x3Au) X(0x3Eu) X(0x3Fu)     \
    X(0x40u) X(0x41u) X(0x45u) X(0x4Au) X(0x4Bu) X(0x52u) X(0x55u) X(0x56u)     \
    X(0x57u) X(0x60u) X(0x62u) X(0x63u) X(0x65u) X(0x67u) X(0x69u) X(0x77u) X(0x78u) \
    X(0x79u) X(0x7Au) X(0x7Cu) X(0x7Eu)

/*
 * X(tag, length, name): the objects of a fixed length the card reads (TS 102 223 v18.3, each clause's table: "Length
 * (2)", "Length = '03'"), for clause 6.10.8: "If a COMPREHENSION-TLV data object has a length longer than expected (i.e.
 * more information has been added), then the receiver shall ignore this extra information to the end of the object".
 * urdos_cat_object_defined (urdos/toolkit.h) reads one of these at its defined length when it is longer; shorter, it
 * keeps its own length, which the caller refuses. tests/test_cat_tables.c holds the table to its transcription.
 */
#define URDOS_CAT_DEFINED_LENGTH_TABLE(X)                                         \
    X(0x14u, 8u, IMEI)                       /* clause 8.20 */                    \
    X(0x1Bu, 1u, LOCATION_STATUS)            /* clause 8.27 */                    \
    X(0x24u, 1u, TIMER_IDENTIFIER)           /* clause 8.37 */                    \
    X(0x25u, 3u, TIMER_VALUE)                /* clause 8.38 */                    \
    X(0x26u, 7u, DATE_TIME_AND_TIME_ZONE)    /* clause 8.39 */                    \
    X(0x37u, 1u, CHANNEL_DATA_LENGTH)        /* clause 8.54 */                    \
    X(0x38u, 2u, CHANNEL_STATUS)             /* clause 8.56 */                    \
    X(0x39u, 2u, BUFFER_SIZE)                /* clause 8.55 */                    \
    X(0x3Cu, 3u, TRANSPORT_LEVEL)            /* clause 8.59 */

/*
 * X(byte, bit, name): the bits of the TERMINAL PROFILE (TS 102 223 v18.3 clause 5.2) the card looks at
 * before it issues a command, asks for an event, or counts on an envelope. tests/test_cat_tables.c holds
 * each to the library's row, and requires one for every command the card issues.
 */
#define URDOS_CAT_PROFILE_CONSULTED(X)                                            \
    X(1u, 6u, TIMER_EXPIRATION)                                                   \
    X(3u, 8u, REFRESH)                                                            \
    X(4u, 2u, SEND_SHORT_MESSAGE_WITH_3GPP_SMS_TPDU)                              \
    X(4u, 7u, PROVIDE_LOCAL_INFORMATION_IMEI)                                     \
    X(5u, 1u, SET_UP_EVENT_LIST)                                                  \
    X(5u, 5u, EVENT_LOCATION_STATUS)                                              \
    X(6u, 3u, EVENT_DATA_AVAILABLE)                                               \
    X(6u, 4u, EVENT_CHANNEL_STATUS)                                               \
    X(6u, 7u, EVENT_LOCAL_CONNECTION)                                             \
    X(8u, 1u, TIMER_MANAGEMENT_START_STOP)                                        \
    X(8u, 2u, TIMER_MANAGEMENT_GET_CURRENT_VALUE)                                 \
    X(8u, 3u, PROVIDE_LOCAL_INFORMATION_DATE_TIME_TIME_ZONE)                      \
    X(12u, 1u, OPEN_CHANNEL)                                                      \
    X(12u, 2u, CLOSE_CHANNEL)                                                     \
    X(12u, 3u, RECEIVE_DATA)                                                      \
    X(12u, 4u, SEND_DATA)                                                         \
    X(12u, 5u, GET_CHANNEL_STATUS)                                                \
    X(12u, 6u, SERVICE_SEARCH)                                                    \
    X(12u, 7u, GET_SERVICE_INFORMATION)                                           \
    X(12u, 8u, DECLARE_SERVICE)                                                   \
    X(13u, 2u, GPRS)                                                              \
    X(17u, 1u, TCP_UICC_IN_CLIENT_MODE_REMOTE_CONNECTION)                         \
    X(17u, 2u, UDP_UICC_IN_CLIENT_MODE_REMOTE_CONNECTION)                         \
    X(33u, 1u, DNS_SERVER_ADDRESS_REQUEST_FOR_OPEN_CHANNEL_RELATED_TO_PACKET_DATA_SERVICE_BEARER) \
    X(31u, 8u, PROFILE_CONTAINER_ENVELOPE_CONTAINER_COMMAND_CONTAINER_ENCAPSULATED_SESSION_CONTROL) \
    X(32u, 6u, SECURITY_FOR_PROFILE_CONTAINER)                                    \
    X(34u, 6u, REFRESH_EUICC_PROFILE_STATE_CHANGE)

/* X(byte, lowest bit, width, name): a field of more than one bit the card reads (clause 5.2), held to its row the same way. */
#define URDOS_CAT_PROFILE_FIELDS(X)                                               \
    X(13u, 6u, 3u, NUMBER_OF_CHANNELS_SUPPORTED_BY_TERMINAL)

/*
 * Sheet row A223: X(type, byte, bit, name), every command of clause 9.4 with the bits of clause 5.2
 * that name it, for a command the card builds from what an application gives it: the USAT
 * Interpreter's Execute USAT Command (3GPP TS 31.113 v8.0.0 clause 8.7) and its own DISPLAY TEXT,
 * GET INPUT and SELECT ITEM. A type is offered when one of its rows is (urdos_cat_command_offered):
 * the bits a qualifier needs of PROVIDE LOCAL INFORMATION, TIMER MANAGEMENT, GET READER STATUS and
 * LSI COMMAND are not told apart (register page UX-56, Limits). tests/test_cat_tables.c holds each
 * row to the library's row of clause 5.2 and every command type of clause 9.4 to a row.
 */
#define URDOS_CAT_COMMAND_PROFILE(X)                                                                    \
    X(0x01u, 3u, 8u, REFRESH)                                                                         \
    X(0x02u, 3u, 4u, MORE_TIME)                                                                       \
    X(0x03u, 3u, 6u, POLL_INTERVAL)                                                                   \
    X(0x04u, 3u, 7u, POLLING_OFF)                                                                     \
    X(0x05u, 5u, 1u, SET_UP_EVENT_LIST)                                                               \
    X(0x10u, 4u, 5u, SET_UP_CALL)                                                                     \
    X(0x11u, 4u, 3u, SEND_SS)                                                                         \
    X(0x12u, 4u, 4u, SEND_USSD)                                                                       \
    X(0x13u, 4u, 2u, SEND_SHORT_MESSAGE)                                                              \
    X(0x14u, 9u, 2u, SEND_DTMF)                                                                       \
    X(0x15u, 9u, 7u, LAUNCH_BROWSER)                                                                  \
    X(0x16u, 30u, 6u, GEOGRAPHICAL_LOCATION_REQUEST)                                                  \
    X(0x20u, 3u, 5u, PLAY_TONE)                                                                       \
    X(0x21u, 3u, 1u, DISPLAY_TEXT)                                                                    \
    X(0x22u, 3u, 2u, GET_INKEY)                                                                       \
    X(0x23u, 3u, 3u, GET_INPUT)                                                                       \
    X(0x24u, 4u, 1u, SELECT_ITEM)                                                                     \
    X(0x25u, 4u, 6u, SET_UP_MENU)                                                                     \
    X(0x26u, 4u, 7u, PROVIDE_LOCAL_INFORMATION_MCC_MNC_LAC_CELL_ID_IMEI)                              \
    X(0x26u, 4u, 8u, PROVIDE_LOCAL_INFORMATION_NMR)                                                   \
    X(0x26u, 8u, 3u, PROVIDE_LOCAL_INFORMATION_DATE_TIME_TIME_ZONE)                                   \
    X(0x26u, 9u, 3u, PROVIDE_LOCAL_INFORMATION_NMR)                                                   \
    X(0x26u, 9u, 4u, PROVIDE_LOCAL_INFORMATION_LANGUAGE)                                              \
    X(0x26u, 9u, 5u, PROVIDE_LOCAL_INFORMATION_TIMING_ADVANCE)                                        \
    X(0x26u, 9u, 8u, PROVIDE_LOCAL_INFORMATION_ACCESS_TECHNOLOGY)                                     \
    X(0x26u, 18u, 5u, PROVIDE_LOCAL_INFORMATION_ESN)                                                  \
    X(0x26u, 18u, 7u, PROVIDE_LOCAL_INFORMATION_IMEISV)                                               \
    X(0x26u, 18u, 8u, PROVIDE_LOCAL_INFORMATION_SEARCH_MODE_CHANGE)                                   \
    X(0x26u, 22u, 2u, PROVIDE_LOCAL_INFORMATION_BATTERY_STATE)                                        \
    X(0x26u, 23u, 6u, PROVIDE_LOCAL_INFORMATION_MEID)                                                 \
    X(0x26u, 23u, 7u, PROVIDE_LOCAL_INFORMATION_NMR_UTRAN_E_UTRAN_NG_RAN)                             \
    X(0x26u, 30u, 2u, PROVIDE_LOCAL_INFORMATION_WSID)                                                 \
    X(0x26u, 30u, 7u, PROVIDE_LOCAL_INFORMATION_BROADCAST_NETWORK_INFORMATION)                        \
    X(0x26u, 32u, 2u, SUPPORT_OF_PROVIDE_LOCAL_INFORMATION_H_E_NB_IP_ADDRESS)                         \
    X(0x26u, 32u, 3u, SUPPORT_OF_PROVIDE_LOCAL_INFORMATION_H_E_NB_SURROUNDING_MACROCELLS)             \
    X(0x26u, 33u, 5u, PROVIDE_LOCAL_INFORMATION_SUPPORTED_RADIO_ACCESS_TECHNOLOGIES)                  \
    X(0x26u, 33u, 8u, PROVIDE_LOCAL_INFORMATION_WLAN_IDENTIFIER)                                      \
    X(0x26u, 34u, 5u, PROVIDE_LOCAL_INFORMATION_E_UTRAN_TIMING_ADVANCE_INFORMATION)                   \
    X(0x26u, 36u, 4u, SUPPORT_OF_PROVIDE_LOCAL_INFORMATION_SLICE_S_INFORMATION)                       \
    X(0x26u, 37u, 1u, SUPPORT_OF_PROVIDE_LOCAL_INFORMATION_REJECTED_SLICE_S_INFORMATION)              \
    X(0x26u, 39u, 1u, PROVIDE_LOCAL_INFORMATION_NG_RAN_TIMING_ADVANCE_INFORMATION)                    \
    X(0x27u, 8u, 1u, TIMER_MANAGEMENT_START_STOP)                                                     \
    X(0x27u, 8u, 2u, TIMER_MANAGEMENT_GET_CURRENT_VALUE)                                              \
    X(0x28u, 8u, 5u, SET_UP_IDLE_MODE_TEXT)                                                           \
    X(0x30u, 7u, 3u, PERFORM_CARD_APDU)                                                               \
    X(0x31u, 7u, 1u, POWER_ON_CARD)                                                                   \
    X(0x32u, 7u, 2u, POWER_OFF_CARD)                                                                  \
    X(0x33u, 7u, 4u, GET_READER_STATUS_CARD_READER_STATUS)                                            \
    X(0x33u, 7u, 5u, GET_READER_STATUS_CARD_READER_IDENTIFIER)                                        \
    X(0x34u, 8u, 6u, RUN_AT_COMMAND)                                                                  \
    X(0x35u, 9u, 6u, LANGUAGE_NOTIFICATION)                                                           \
    X(0x40u, 12u, 1u, OPEN_CHANNEL)                                                                   \
    X(0x41u, 12u, 2u, CLOSE_CHANNEL)                                                                  \
    X(0x42u, 12u, 3u, RECEIVE_DATA)                                                                   \
    X(0x43u, 12u, 4u, SEND_DATA)                                                                      \
    X(0x44u, 12u, 5u, GET_CHANNEL_STATUS)                                                             \
    X(0x45u, 12u, 6u, SERVICE_SEARCH)                                                                 \
    X(0x46u, 12u, 7u, GET_SERVICE_INFORMATION)                                                        \
    X(0x47u, 12u, 8u, DECLARE_SERVICE)                                                                \
    X(0x50u, 23u, 1u, SET_FRAMES)                                                                     \
    X(0x51u, 23u, 2u, GET_FRAMES_STATUS)                                                              \
    X(0x60u, 22u, 6u, RETRIEVE_MULTIMEDIA_MESSAGE)                                                    \
    X(0x61u, 22u, 7u, SUBMIT_MULTIMEDIA_MESSAGE)                                                      \
    X(0x62u, 22u, 8u, DISPLAY_MULTIMEDIA_MESSAGE)                                                     \
    X(0x70u, 30u, 5u, ACTIVATE)                                                                       \
    X(0x71u, 31u, 1u, CONTACTLESS_STATE_CHANGED)                                                      \
    X(0x72u, 31u, 8u, COMMAND_CONTAINER)                                                              \
    X(0x73u, 31u, 8u, ENCAPSULATED_SESSION_CONTROL)                                                   \
    X(0x79u, 35u, 5u, LSI_COMMAND_PROACTIVE_SESSION_REQUEST)                                          \
    X(0x79u, 35u, 6u, LSI_COMMAND_UICC_PLATFORM_RESET)

/*
 * X(type, name): what the USAT Interpreter (3GPP TS 31.113 and TS 31.114 v8.0.0; core/src/usat_*.c) issues of itself,
 * beside what an Execute USAT Command of a page names under its configuration's USAT command list (any type but the
 * runtime's system commands): the texts and choices of clauses 4.2.3, 7.1.8.3, 7.1.8.4.4, 8.11, 8.12 and TS 31.114
 * clause 5.6; its UIO messages by SEND SHORT MESSAGE through the OTA sender (core/src/ota.c
 * urdos_ota_send_packet); and, through the runtime, the SET UP MENU of its entries and the SET UP EVENT LIST of its events (TS 31.114 clauses
 * 6.1.1, 6.1.2.4, 6.1.2.6). Each only where the TERMINAL PROFILE offers it (URDOS_CAT_COMMAND_PROFILE).
 */
#define URDOS_CAT_INTERPRETER_COMMANDS(X) \
    X(0x05u, SET_UP_EVENT_LIST)           \
    X(0x13u, SEND_SHORT_MESSAGE)          \
    X(0x21u, DISPLAY_TEXT)                \
    X(0x23u, GET_INPUT)                   \
    X(0x24u, SELECT_ITEM)                 \
    X(0x25u, SET_UP_MENU)

/*
 * The Command Qualifiers the card uses (TS 102 223 v18.3 clause 8.6), each with the bit of the profile
 * that has to offer it. PROVIDE LOCAL INFORMATION: X(value, name, byte, bit), the three SGP.32 v1.3
 * Annex A.2 Table 30 names (location information, IMEI, date, time and time zone).
 */
#define URDOS_CAT_PLI_QUALIFIERS(X)                                               \
    X(0x00u, LOCATION_INFORMATION, 4u, 7u)                                        \
    X(0x01u, IMEI, 4u, 7u)                                                        \
    X(0x03u, DATE_TIME_AND_TIME_ZONE, 8u, 3u)
/* REFRESH: X(value, name), the two modes of Table 30; '09' also needs byte 34 bit 6. */
#define URDOS_CAT_REFRESH_MODES(X)                                                \
    X(0x04u, UICC_RESET)                                                          \
    X(0x09u, EUICC_PROFILE_STATE_CHANGE)
/*
 * The bits of the Command Qualifier the BIP commands carry (clause 8.6): X(bit, value, name), every bit
 * that is not RFU. RECEIVE DATA and GET CHANNEL STATUS have no bit that is not RFU, and carry '00'.
 */
#define URDOS_CAT_OPEN_CHANNEL_QUALIFIER(X)                                       \
    X(1u, 1u, IMMEDIATE_LINK_ESTABLISHMENT)                                       \
    X(2u, 0u, NO_AUTOMATIC_RECONNECTION)                                          \
    X(3u, 0u, NO_BACKGROUND_MODE)                                                 \
    X(4u, 0u, NO_DNS_SERVER_ADDRESS_ES_REQUESTED)
/*
 * The OPEN CHANNEL of the IPAe that asks for the DNS servers (clause 6.6.27.2: "the command qualifier shall indicate
 * 'immediate link establishment' and 'no background mode'"; bit 4 of clause 8.6 for packet data service only).
 */
#define URDOS_CAT_OPEN_CHANNEL_DNS_QUALIFIER(X)                                   \
    X(1u, 1u, IMMEDIATE_LINK_ESTABLISHMENT)                                       \
    X(2u, 0u, NO_AUTOMATIC_RECONNECTION)                                          \
    X(3u, 0u, NO_BACKGROUND_MODE)                                                 \
    X(4u, 1u, DNS_SERVER_ADDRESS_ES_REQUESTED)
#define URDOS_CAT_SEND_DATA_QUALIFIER(X)                                          \
    X(1u, 1u, SEND_DATA_IMMEDIATELY)
#define URDOS_CAT_CLOSE_CHANNEL_QUALIFIER(X)                                      \
    X(1u, 0u, NO_INDICATION)
/* SEND SHORT MESSAGE, the Proof of Receipt by SMS-SUBMIT of core/src/ota.c: its 8-bit data needs no packing. */
#define URDOS_CAT_SEND_SHORT_MESSAGE_QUALIFIER(X)                                 \
    X(1u, 0u, PACKING_NOT_REQUIRED)
/* TIMER MANAGEMENT, bits 1 and 2: X(value, name, byte, bit). */
#define URDOS_CAT_TIMER_ACTIONS(X)                                                \
    X(0x00u, START, 8u, 1u)                                                       \
    X(0x01u, DEACTIVATE, 8u, 1u)                                                  \
    X(0x02u, GET_CURRENT_VALUE, 8u, 2u)

/* Tags of TS 101 220 v19 Table 7.23 the card reads in every TERMINAL RESPONSE (TS 102 223 v18.3 clause 6.8.0). */
#define URDOS_CAT_TAG_COMMAND_DETAILS 0x01u
#define URDOS_CAT_TAG_DEVICE_IDENTITIES 0x02u
#define URDOS_CAT_TAG_RESULT 0x03u
/* And the objects of the commands and envelopes of the toolkit runtime (Table 7.23). */
#define URDOS_CAT_TAG_EVENT_LIST 0x19u
#define URDOS_CAT_TAG_TIMER_IDENTIFIER 0x24u
#define URDOS_CAT_TAG_TIMER_VALUE 0x25u
#define URDOS_CAT_TAG_LOCATION_STATUS 0x1Bu
/* And those of the BIP commands and their events (clauses 6.6.27 to 6.6.31, 7.5.10, 7.5.11). */
#define URDOS_CAT_TAG_BEARER_DESCRIPTION 0x35u
#define URDOS_CAT_TAG_CHANNEL_DATA 0x36u
#define URDOS_CAT_TAG_CHANNEL_DATA_LENGTH 0x37u
#define URDOS_CAT_TAG_CHANNEL_STATUS 0x38u
#define URDOS_CAT_TAG_BUFFER_SIZE 0x39u
#define URDOS_CAT_TAG_TRANSPORT_LEVEL 0x3Cu
#define URDOS_CAT_TAG_OTHER_ADDRESS 0x3Eu
/* The codings of those objects the card writes: bearer type '02' (TS 31.111 v19.4 clause 8.52.2, the packet
 * data service), the two transports clause 6.6.27.2 allows (clause 8.59), an IPv4 address (clause 8.58); and
 * byte 4 of a Channel status for a dropped link (clause 8.56). Each is the used row of its table below. */
#define URDOS_CAT_BEARER_PACKET_DATA 0x02u
#define URDOS_CAT_TRANSPORT_UDP_CLIENT_REMOTE 0x01u
#define URDOS_CAT_TRANSPORT_TCP_CLIENT_REMOTE 0x02u
#define URDOS_CAT_ADDRESS_IPV4 0x21u
#define URDOS_CAT_CHANNEL_LINK_DROPPED 0x05u
/* TS 101 220 v19 Table 7.23 '40': the DNS server address of TS 102 223 v18.3 clause 8.104 in a TERMINAL RESPONSE. */
#define URDOS_CAT_TAG_DNS_SERVER_ADDRESS 0x40u

/*
 * X(value, name): TS 102 223 v18.3 clause 8.12.2 whole, the additional information of the general result '20' "terminal
 * currently unable to process command" (11 rows); "All other values shall be interpreted by the UICC as '00'"
 * (urdos_cat_terminal_problem_of). Its first reader is the IPAe (core/src/ipae.c), which acts on '04' "No service".
 */
#define URDOS_CAT_TERMINAL_PROBLEM_TABLE(X)                                       \
    X(0x00u, NO_SPECIFIC_CAUSE_CAN_BE_GIVEN)                                      \
    X(0x01u, SCREEN_IS_BUSY)                                                      \
    X(0x02u, TERMINAL_CURRENTLY_BUSY_ON_CALL)                                     \
    X(0x03u, RESERVED_FOR_GSM_3G)                                                 \
    X(0x04u, NO_SERVICE)                                                          \
    X(0x05u, ACCESS_CONTROL_CLASS_BAR)                                            \
    X(0x06u, RADIO_RESOURCE_NOT_GRANTED)                                          \
    X(0x07u, NOT_IN_SPEECH_CALL)                                                  \
    X(0x08u, RESERVED_FOR_GSM_3G_08)                                              \
    X(0x09u, TERMINAL_CURRENTLY_BUSY_ON_SEND_DTMF_COMMAND)                        \
    X(0x0Au, NO_NAA_ACTIVE)

/* How the card uses a coding of the BIP objects. */
typedef enum {
    /* The card writes it, or reads it from the terminal and acts on it. */
    URDOS_CAT_CODING_USED = 1,
    /* A row of the whole table: the card writes none of it and acts on none of it. */
    URDOS_CAT_CODING_NOT_USED
} urdos_cat_coding_use;

/*
 * X(value, name): TS 102 223 v18.3 clause 8.12.11 whole, the additional information of the general result '3A'
 * (17 rows); the card reads any other value as '00', as the clause has the UICC do (urdos_cat_bip_error_of).
 */
#define URDOS_CAT_BIP_ERROR_TABLE(X)                                              \
    X(0x00u, NO_SPECIFIC_CAUSE_CAN_BE_GIVEN)                                      \
    X(0x01u, NO_CHANNEL_AVAILABLE)                                                \
    X(0x02u, CHANNEL_CLOSED)                                                      \
    X(0x03u, CHANNEL_IDENTIFIER_NOT_VALID)                                        \
    X(0x04u, REQUESTED_BUFFER_SIZE_NOT_AVAILABLE)                                 \
    X(0x05u, SECURITY_ERROR)                                                      \
    X(0x06u, REQUESTED_UICC_TERMINAL_INTERFACE_TRANSPORT_LEVEL_NOT_AVAILABLE)     \
    X(0x07u, REMOTE_DEVICE_IS_NOT_REACHABLE)                                      \
    X(0x08u, SERVICE_ERROR)                                                       \
    X(0x09u, SERVICE_IDENTIFIER_UNKNOWN)                                          \
    X(0x10u, PORT_NOT_AVAILABLE)                                                  \
    X(0x11u, LAUNCH_PARAMETERS_MISSING_OR_INCORRECT)                              \
    X(0x12u, APPLICATION_LAUNCH_FAILED)                                           \
    X(0x13u, RESERVED_BY_3GPP_CHANNEL_CANNOT_BE_ESTABLISHED_PERMANENTLY)          \
    X(0x14u, RESERVED_BY_3GPP_IPV4_ONLY_ALLOWED)                                  \
    X(0x15u, RESERVED_BY_3GPP_IPV6_ONLY_ALLOWED)                                  \
    X(0x16u, RESERVED_BY_3GPP_IPV6_NOT_ALLOWED_DUE_TO_IP_LAYER_FAILURES)

/*
 * X(value, name, use): clause 8.52 whole, the bearer types (15 rows), a value it reserves for 3GPP
 * named as TS 31.111 v19.4 clause 8.52.0 names it. The card opens every bearer of
 * URDOS_BIP_BEARER_TABLE (core/include/urdos/bip.h): all but cdma2000 '08' and the reserved '0D', '0E'.
 */
#define URDOS_CAT_BEARER_TABLE(X)                                                 \
    X(0x01u, CSD, URDOS_CAT_CODING_USED)                                      \
    X(0x02u, GPRS, URDOS_CAT_CODING_USED)                                         \
    X(0x03u, DEFAULT_BEARER_FOR_REQUESTED_TRANSPORT_LAYER, URDOS_CAT_CODING_USED) \
    X(0x04u, LOCAL_LINK_TECHNOLOGY_INDEPENDENT, URDOS_CAT_CODING_USED)        \
    X(0x05u, BLUETOOTH, URDOS_CAT_CODING_USED)                                \
    X(0x06u, IRDA, URDOS_CAT_CODING_USED)                                     \
    X(0x07u, RS232, URDOS_CAT_CODING_USED)                                    \
    X(0x08u, CDMA2000_PACKET_DATA_SERVICE, URDOS_CAT_CODING_NOT_USED)             \
    X(0x09u, UTRAN_PACKET_SERVICE_WITH_EXTENDED_PARAMETERS, URDOS_CAT_CODING_USED) \
    X(0x0Au, I_WLAN, URDOS_CAT_CODING_USED)                                   \
    X(0x0Bu, E_UTRAN, URDOS_CAT_CODING_USED)                                  \
    X(0x0Cu, NG_RAN, URDOS_CAT_CODING_USED)                                   \
    X(0x0Du, RESERVED_FOR_3GPP_0D, URDOS_CAT_CODING_NOT_USED)                     \
    X(0x0Eu, RESERVED_FOR_3GPP_0E, URDOS_CAT_CODING_NOT_USED)                     \
    X(0x10u, USB, URDOS_CAT_CODING_USED)

/*
 * Clause 8.56 whole. Byte 3 per kind of channel: X(name, use); the card opens every kind (core/src/bip.c reads
 * byte 3 per kind: urdos_bip_status_tcp_state, urdos_bip_status_established). Byte 4: X(value, name, use).
 */
#define URDOS_CAT_CHANNEL_KIND_TABLE(X)                                           \
    X(CS_PACKET_DATA_SERVICE_LOCAL_AND_DEFAULT_NETWORK_BEARER, URDOS_CAT_CODING_USED) \
    X(UICC_SERVER_MODE, URDOS_CAT_CODING_USED)                                    \
    X(TERMINAL_SERVER_MODE_AND_TCP_OR_DIRECT_COMMUNICATION_CHANNEL, URDOS_CAT_CODING_USED) \
    X(TERMINAL_SERVER_MODE_AND_UDP, URDOS_CAT_CODING_USED)
#define URDOS_CAT_CHANNEL_FURTHER_INFO_TABLE(X)                                   \
    X(0x00u, NO_FURTHER_INFO_CAN_BE_GIVEN, URDOS_CAT_CODING_USED)                 \
    X(0x01u, NOT_USED_01, URDOS_CAT_CODING_NOT_USED)                              \
    X(0x02u, NOT_USED_02, URDOS_CAT_CODING_NOT_USED)                              \
    X(0x03u, NOT_USED_03, URDOS_CAT_CODING_NOT_USED)                              \
    X(0x04u, NOT_USED_04, URDOS_CAT_CODING_NOT_USED)                              \
    X(0x05u, LINK_DROPPED, URDOS_CAT_CODING_USED)

/* X(value, name, use): clause 8.58 whole, the types of address ('others' are reserved); the card writes both. */
#define URDOS_CAT_ADDRESS_TABLE(X)                                                \
    X(0x21u, IPV4_ADDRESS, URDOS_CAT_CODING_USED)                                 \
    X(0x57u, IPV6_ADDRESS, URDOS_CAT_CODING_USED)

/*
 * X(value, name, use, byte, bit): clause 8.59 whole, the transport protocol types, each with the bit
 * of the TERMINAL PROFILE that offers it (byte 17, clause 5.2). The card uses every one (urdos/bip.h).
 */
#define URDOS_CAT_TRANSPORT_TABLE(X)                                              \
    X(0x01u, UDP_UICC_IN_CLIENT_MODE_REMOTE_CONNECTION, URDOS_CAT_CODING_USED, 17u, 2u) \
    X(0x02u, TCP_UICC_IN_CLIENT_MODE_REMOTE_CONNECTION, URDOS_CAT_CODING_USED, 17u, 1u) \
    X(0x03u, TCP_UICC_IN_SERVER_MODE, URDOS_CAT_CODING_USED, 17u, 3u)         \
    X(0x04u, UDP_UICC_IN_CLIENT_MODE_LOCAL_CONNECTION, URDOS_CAT_CODING_USED, 17u, 5u) \
    X(0x05u, TCP_UICC_IN_CLIENT_MODE_LOCAL_CONNECTION, URDOS_CAT_CODING_USED, 17u, 4u) \
    X(0x06u, DIRECT_COMMUNICATION_CHANNEL, URDOS_CAT_CODING_USED, 17u, 6u)

/* Clause 8.12.11: the additional information of '3A' as the card reads it, any value that is no row as '00'. */
uint8_t urdos_cat_bip_error_of(uint8_t additional);
/* The additional information of a general result '20' as clause 8.12.2 has the UICC read it. */
uint8_t urdos_cat_terminal_problem_of(uint8_t additional);

/* The types of command the runtime issues (clause 9.4). */
#define URDOS_CAT_REFRESH 0x01u
#define URDOS_CAT_SET_UP_EVENT_LIST 0x05u
#define URDOS_CAT_PROVIDE_LOCAL_INFORMATION 0x26u
#define URDOS_CAT_TIMER_MANAGEMENT 0x27u
#define URDOS_CAT_OPEN_CHANNEL 0x40u
#define URDOS_CAT_CLOSE_CHANNEL 0x41u
#define URDOS_CAT_RECEIVE_DATA 0x42u
#define URDOS_CAT_SEND_DATA 0x43u
#define URDOS_CAT_GET_CHANNEL_STATUS 0x44u
/* The events of Table 30 (clause 8.25). */
#define URDOS_CAT_EVENT_LOCATION_STATUS 0x03u
#define URDOS_CAT_EVENT_DATA_AVAILABLE 0x09u
#define URDOS_CAT_EVENT_CHANNEL_STATUS 0x0Au
/* TS 31.111 v19.4 clause 7.5.2, asked by the IPAe. */
#define URDOS_CAT_EVENT_NETWORK_REJECTION 0x12u

typedef struct {
    uint8_t first;
    uint8_t last;
    uint8_t use; /* urdos_cat_command_use */
} urdos_cat_command_row;

typedef struct {
    uint8_t value;
    uint8_t klass; /* urdos_cat_result_class */
} urdos_cat_result_row;

typedef struct {
    uint8_t value;
    uint8_t use; /* urdos_cat_event_use */
} urdos_cat_event_row;

typedef struct {
    uint8_t first;
    uint8_t last;
} urdos_cat_device_row;

extern const urdos_cat_command_row urdos_cat_command_rows[];
extern const unsigned urdos_cat_command_row_count;
extern const urdos_cat_result_row urdos_cat_result_rows[];
extern const unsigned urdos_cat_result_row_count;
extern const urdos_cat_event_row urdos_cat_event_rows[];
extern const unsigned urdos_cat_event_row_count;
extern const urdos_cat_device_row urdos_cat_device_rows[];
extern const unsigned urdos_cat_device_row_count;
extern const uint8_t urdos_cat_response_objects[];
extern const unsigned urdos_cat_response_object_count;

/* The class of a general result; 0 for a value outside clause 8.12.0. */
uint8_t urdos_cat_result_class_of(uint8_t general);
/*
 * Whether Tables 6.1 to 6.3 allow `general` in the TERMINAL RESPONSE to a command of `type`; a type the tables have no
 * column for allows every value of clause 8.12.0 (URDOS_CAT_POSSIBLE_RESULT_TABLE).
 */
bool urdos_cat_result_possible(uint8_t type, uint8_t general);
/* Whether the tables have a column for `type`. */
bool urdos_cat_result_table_has(uint8_t type);
/* Whether an applet may send a command of `type` (TS 102 241 v18.1 clause 6.4: the system commands are refused). */
bool urdos_cat_applet_may_send(uint8_t type);
/* A tag (bits 1 to 7) a TERMINAL RESPONSE can carry by clause 6.8.0 of either document. */
bool urdos_cat_is_response_object(uint16_t tag);
/* A value of clause 8.7 that is not reserved. */
bool urdos_cat_is_device(uint8_t value);
/*
 * Whether a TERMINAL PROFILE of `len` octets offers a command of `type` (URDOS_CAT_COMMAND_PROFILE: one of its
 * bits set); false for a type without a row.
 */
bool urdos_cat_profile_offers_command(const uint8_t *profile, uint16_t len, uint8_t type);

#endif
