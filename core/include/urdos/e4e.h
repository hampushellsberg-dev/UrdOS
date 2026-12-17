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
 * UrdOS: the LPAe with its LUIe using E4E, ENVELOPE commands with tag 'E4' (GSMA SGP.22 v3.1
 * clauses 5.7.1, 5.11 and 5.11.3, pages 322, 381 to 386; coverage row A96 b7).
 *
 * Clause 5.7.1 (page 322): "If the Device indicates support for LPAe using E4E, the eUICC SHALL activate the LPAe using
 * E4E", the Device saying so by b7 of the first octet under '83' of TERMINAL CAPABILITY (clause 3.4.2 Table 7, page 143;
 * "A device supporting LUIe using E4E SHALL NOT set bits 1 to 6 of byte 1", page 144). The Device then sends an
 * E4ERequest in an ENVELOPE ('E4', a CHOICE of twelve functions); every ENVELOPE is answered without data (Table 56a), and
 * the functions that have a response give it as an E4EResponse in a REFRESH "Application Update" with the ISD-R's AID
 * and the response as the Application specific refresh data (TS 102 223 v18.3 clauses 6.6.13 and 8.107; tag '3B' of
 * TS 101 220 v19 Table 7.23). A profile state change is followed by a REFRESH in "UICC Reset" or "eUICC Profile State
 * Change" mode: the ISD-R's own, as ES10c issues it with refreshFlag set.
 *
 * The NOTE of page 382 sets SGP.02's use of 'E4' apart: "the first byte of the value part of the TLV is limited to
 * '00' to '03'"; such an ENVELOPE is not E4E's (urdos_e4e_takes) and is answered as any ENVELOPE that is not E4E's.
 *
 * What is built: the codec of E4ERequest and E4EResponse whole, the result codes and Table 56a as tables;
 * listProfiles, enableProfile, disableProfile, deleteProfile and euiccMemReset carried out by the ISD-R's own
 * ES10c functions (urdos_isdr_function), so that every rule of those functions holds for E4E as for an LPAd;
 * cancelSession with nothing pending. What is not, and why: startDownload, confirmDownload, pollRpmPackage
 * and confirmRpmPackage need the LPAe's own client of ES9+ and ES11 (the LPDe and LDSe), and answer
 * undefinedError(127); no LPAe PIN is used, so a pinCode is not asked for and changeConfirmationPin is errorPin(7);
 * setRpmAllow answers undefinedError(127) (the card keeps no such switch). The card
 * does not declare lpaeUsingE4Esupported in 'E0' until startDownload is built.
 */
#ifndef URDOS_E4E_H
#define URDOS_E4E_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/card.h"
#include "urdos/sw.h"

/* The owner of the LPAe's proactive commands ('L'); no application of the build's list: their outcome is nobody's. */
#define URDOS_E4E_OWNER 0x4Cu
/* TERMINAL CAPABILITY '83' byte 1 b7: "LUIe using E4E supported" (SGP.22 v3.1 Table 7). */
#define URDOS_E4E_DEVICE_BIT 0x40u
/* The ENVELOPE's BER-TLV tag (TS 101 220 v19 Table 7.17: "Reserved for GSMA"). */
#define URDOS_E4E_TAG 0xE4u

/*
 * X(number, name, its response in the ENVELOPE's answer, its response in a later proactive command (0: none), built):
 * E4ERequest's alternatives (page 382) with Table 56a (pages 383 and 384), whole. The response named is resultData's
 * alternative ([0] startDownloadResponse, [3] listProfilesResponse, [4] pollRpmPackageResponse, [5]
 * confirmDownloadResponse), 0xFF for none. No function has data in the ENVELOPE's answer.
 */
#define URDOS_E4E_NO_RESPONSE 0xFFu
#define URDOS_E4E_FUNCTIONS(X)                                                   \
    X(0u, START_DOWNLOAD, URDOS_E4E_NO_RESPONSE, 0u, false)                      \
    X(1u, CONFIRM_DOWNLOAD, URDOS_E4E_NO_RESPONSE, 5u, false)                    \
    X(2u, LIST_PROFILES, URDOS_E4E_NO_RESPONSE, 3u, true)                        \
    X(3u, ENABLE_PROFILE, URDOS_E4E_NO_RESPONSE, URDOS_E4E_NO_RESPONSE, true)    \
    X(4u, DISABLE_PROFILE, URDOS_E4E_NO_RESPONSE, URDOS_E4E_NO_RESPONSE, true)   \
    X(5u, DELETE_PROFILE, URDOS_E4E_NO_RESPONSE, URDOS_E4E_NO_RESPONSE, true)    \
    X(6u, EUICC_MEM_RESET, URDOS_E4E_NO_RESPONSE, URDOS_E4E_NO_RESPONSE, true)   \
    X(7u, CHANGE_CONFIRMATION_PIN, URDOS_E4E_NO_RESPONSE, URDOS_E4E_NO_RESPONSE, true) \
    X(8u, SET_RPM_ALLOW, URDOS_E4E_NO_RESPONSE, URDOS_E4E_NO_RESPONSE, false)    \
    X(9u, POLL_RPM_PACKAGE, URDOS_E4E_NO_RESPONSE, 4u, false)                    \
    X(10u, CONFIRM_RPM_PACKAGE, URDOS_E4E_NO_RESPONSE, URDOS_E4E_NO_RESPONSE, false) \
    X(11u, CANCEL_SESSION, URDOS_E4E_NO_RESPONSE, URDOS_E4E_NO_RESPONSE, true)

enum {
#define URDOS_E4E_FUNCTION_ENUM(number, name, at_once, later, built) URDOS_E4E_##name = (number),
    URDOS_E4E_FUNCTIONS(URDOS_E4E_FUNCTION_ENUM)
#undef URDOS_E4E_FUNCTION_ENUM
    URDOS_E4E_FUNCTION_COUNT
};

/* X(value, name): E4EResultCode (page 384), whole. */
#define URDOS_E4E_RESULTS(X)              \
    X(0u, SUCCESS)                        \
    X(1u, ERROR_BUSY)                     \
    X(2u, ERROR_COMM)                     \
    X(3u, ERROR_AUTH)                     \
    X(4u, ERROR_NO_PROFILE)               \
    X(5u, ERROR_ELIGIBILITY)              \
    X(6u, ERROR_INSTALL)                  \
    X(7u, ERROR_PIN)                      \
    X(8u, ERROR_PROFILE_REF)              \
    X(9u, ERROR_ALREADY_ENABLED)          \
    X(10u, ERROR_ALREADY_DISABLED)        \
    X(11u, ERROR_CONFIRMATION_CODE)       \
    X(12u, ERROR_RPM_DISABLED)            \
    X(13u, ERROR_PROFILE_DOES_NOT_EXIST)  \
    X(127u, UNDEFINED_ERROR)

enum {
#define URDOS_E4E_RESULT_ENUM(value, name) URDOS_E4E_##name = (value),
    URDOS_E4E_RESULTS(URDOS_E4E_RESULT_ENUM)
#undef URDOS_E4E_RESULT_ENUM
};

/* What a request brought, read whole by urdos_e4e_decode. */
typedef struct urdos_e4e_request {
    uint8_t function;          /* URDOS_E4E_* of URDOS_E4E_FUNCTIONS */
    const uint8_t *iccid;      /* enable, disable, delete: '5A''s content, 10 octets; pollRpmPackage: optional (NULL) */
    const uint8_t *text;       /* startDownload's activationCode, changeConfirmationPin's string */
    uint16_t text_len;
    bool has_pin;              /* a pinCode came (deleteProfile, euiccMemReset, confirmDownload, confirmRpmPackage) */
    bool enable;               /* confirmDownload's enable; setRpmAllow's BOOLEAN */
} urdos_e4e_request;

/*
 * E4ERequest, `value` the ENVELOPE's value (one alternative of the CHOICE whole). Each alternative as page 382 has it:
 * the members in their order, the SIZE bounds of the strings (UTF-8 counted in characters), an ICCID of ten octets; a
 * member a later version adds is passed over (the module has EXTENSIBILITY IMPLIED). False for anything else.
 */
bool urdos_e4e_decode(const uint8_t *value, size_t len, urdos_e4e_request *request);

/*
 * E4EResponse with `result` and, for `response` other than URDOS_E4E_NO_RESPONSE, resultData's alternative with `data`
 * as its content (listProfilesResponse's SEQUENCE OF entries, already DER): into `out`, at most `cap` octets; 0 when it
 * does not fit.
 */
size_t urdos_e4e_encode(uint8_t result, uint8_t response, const uint8_t *data, size_t data_len, uint8_t *out, size_t cap);

/*
 * Whether the LPAe using E4E is active: the Device declared b7 under '83' in TERMINAL CAPABILITY, and its TERMINAL PROFILE
 * offers REFRESH with "Application Update" (TS 102 223 v18.3 clause 5.2, byte 35 b4, class "af"), the one way the card
 * gives a response (the EF AS-RD of DF GSMA '7F26' for a Device without it is not built).
 */
bool urdos_e4e_active(const urdos_card *card);
/* Whether an ENVELOPE of `tag` with `value` is E4E's: tag 'E4', the LPAe active, and a value not SGP.02's ('00' to '03' first). */
bool urdos_e4e_takes(const urdos_card *card, uint8_t tag, const uint8_t *value, uint16_t len);
/* A value of 'E4' that is no E4ERequest is not taken either: answered as the tag's row of TS 101 220 has it ('6A 81'). */

/*
 * The ENVELOPE (E4E), core/src/terminal.c's: '90 00' with no data for a request the card read (the
 * function carried out, its response, when it has one or failed, waiting as REFRESH "Application Update"
 * for the terminal's FETCH); '93 00' while the proactive slot is taken, so that the terminal sends it
 * again (TS 102 221 v18.4 clause 14.6.6; errorBusy is the toolkit's own word for it and needs the slot).
 */
urdos_sw urdos_e4e_envelope(urdos_card *card, const uint8_t *value, uint16_t len);

#endif
