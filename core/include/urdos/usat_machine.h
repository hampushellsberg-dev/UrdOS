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
 * UrdOS: the USAT Interpreter's machine (3GPP TS 31.113 v8.0.0 clauses 4, 6, 7, 8 and 12).
 *
 * The page model of clause 4.5 over the TLVs of clause 7, the four variable areas of clause 6 with the substitution of
 * clause 6.3 and the conversions of clause 7.5, the history list of clause 4.6 and the terminal response handler of
 * clauses 4.3 and 7.1.8. Each table of the document the machine reads is one X-macro list here; tests/test_usat_machine.c
 * transcribes each a second time and compares them row by row.
 *
 * Where the clauses leave a reading open, the reading taken
 * is named beside the code with its clause.
 */
#ifndef URDOS_USAT_MACHINE_H
#define URDOS_USAT_MACHINE_H

#include <stdbool.h>
#include <stdint.h>

#include "urdos/usat_interp.h"

struct urdos_card;

/* ---- clause 6.2: the types of a variable value --------------------------------------------------------------------- */

/* X(code, name): the table of clause 6.2 whole, its five types; '101' to '111' ("Other types") are RFU. */
#define URDOS_UI_TYPE_TABLE(X) \
    X(0u, UNKNOWN)             \
    X(1u, SMS_DEFAULT)         \
    X(2u, SMS_PACKED)          \
    X(3u, BINARY)              \
    X(4u, UCS2)

#define URDOS_UI_TYPE_ENUM(code, name) URDOS_UI_TYPE_##name = (code),
enum { URDOS_UI_TYPE_TABLE(URDOS_UI_TYPE_ENUM) };
#undef URDOS_UI_TYPE_ENUM
#define URDOS_UI_TYPES 5u
#define URDOS_UI_TYPE_MASK 0x07u

/* Clause 6.3: 'C0' to 'C7' a variable substitution indicator, its three low bits the type; 'C5' to 'C7' RFU. */
#define URDOS_UI_INDICATOR 0xC0u
#define URDOS_UI_INDICATOR_MASK 0xF8u

/* ---- clause 7.5: the conversion of a substituted value to the type of the Inline Value --------------------------------- */

typedef enum {
    URDOS_UI_CONV_SAME = 1,     /* "*": the same type */
    URDOS_UI_CONV_CAST,         /* "cast allowed, no change of sequence of bytes" */
    URDOS_UI_CONV_REFUSED,      /* "not supported, error generated": "Type mismatch" */
    URDOS_UI_CONV_CONVERT       /* "conversion supplied, according to TS 31.101" */
} urdos_ui_conversion;

/* X(from, to, rule): clause 7.5's table whole, 25 rows in its order (by the type converted to). */
#define URDOS_UI_CONVERSION_TABLE(X)                                                 \
    X(URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_CONV_SAME)      \
    X(URDOS_UI_TYPE_SMS_PACKED, URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_CONV_REFUSED)    \
    X(URDOS_UI_TYPE_BINARY, URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_CONV_CAST)           \
    X(URDOS_UI_TYPE_UCS2, URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_CONV_REFUSED)          \
    X(URDOS_UI_TYPE_UNKNOWN, URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_CONV_CAST)          \
    X(URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_TYPE_SMS_PACKED, URDOS_UI_CONV_REFUSED)    \
    X(URDOS_UI_TYPE_SMS_PACKED, URDOS_UI_TYPE_SMS_PACKED, URDOS_UI_CONV_SAME)        \
    X(URDOS_UI_TYPE_BINARY, URDOS_UI_TYPE_SMS_PACKED, URDOS_UI_CONV_CAST)            \
    X(URDOS_UI_TYPE_UCS2, URDOS_UI_TYPE_SMS_PACKED, URDOS_UI_CONV_REFUSED)           \
    X(URDOS_UI_TYPE_UNKNOWN, URDOS_UI_TYPE_SMS_PACKED, URDOS_UI_CONV_CAST)           \
    X(URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_TYPE_BINARY, URDOS_UI_CONV_CAST)           \
    X(URDOS_UI_TYPE_SMS_PACKED, URDOS_UI_TYPE_BINARY, URDOS_UI_CONV_CAST)            \
    X(URDOS_UI_TYPE_BINARY, URDOS_UI_TYPE_BINARY, URDOS_UI_CONV_SAME)                \
    X(URDOS_UI_TYPE_UCS2, URDOS_UI_TYPE_BINARY, URDOS_UI_CONV_CAST)                  \
    X(URDOS_UI_TYPE_UNKNOWN, URDOS_UI_TYPE_BINARY, URDOS_UI_CONV_CAST)               \
    X(URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_TYPE_UCS2, URDOS_UI_CONV_CONVERT)          \
    X(URDOS_UI_TYPE_SMS_PACKED, URDOS_UI_TYPE_UCS2, URDOS_UI_CONV_REFUSED)           \
    X(URDOS_UI_TYPE_BINARY, URDOS_UI_TYPE_UCS2, URDOS_UI_CONV_CAST)                  \
    X(URDOS_UI_TYPE_UCS2, URDOS_UI_TYPE_UCS2, URDOS_UI_CONV_SAME)                    \
    X(URDOS_UI_TYPE_UNKNOWN, URDOS_UI_TYPE_UCS2, URDOS_UI_CONV_CAST)                 \
    X(URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_TYPE_UNKNOWN, URDOS_UI_CONV_CAST)          \
    X(URDOS_UI_TYPE_SMS_PACKED, URDOS_UI_TYPE_UNKNOWN, URDOS_UI_CONV_CAST)           \
    X(URDOS_UI_TYPE_BINARY, URDOS_UI_TYPE_UNKNOWN, URDOS_UI_CONV_CAST)               \
    X(URDOS_UI_TYPE_UCS2, URDOS_UI_TYPE_UNKNOWN, URDOS_UI_CONV_CAST)                 \
    X(URDOS_UI_TYPE_UNKNOWN, URDOS_UI_TYPE_UNKNOWN, URDOS_UI_CONV_SAME)

/* The rule for a pair of types; URDOS_UI_CONV_REFUSED for an RFU type. */
urdos_ui_conversion urdos_ui_conversion_of(uint8_t from, uint8_t to);

/*
 * TS 23.038 v19 clause 6.2.1's GSM 7 bit default alphabet whole, X(code, ucs2), 128 rows; '1B' is the escape to the
 * extension table (its NOTE 1: shown as a space when not understood).
 */
#define URDOS_UI_GSM7_TABLE(X)                                                                                   \
    X(0x00u, 0x0040u) X(0x01u, 0x00A3u) X(0x02u, 0x0024u) X(0x03u, 0x00A5u) X(0x04u, 0x00E8u) X(0x05u, 0x00E9u) \
    X(0x06u, 0x00F9u) X(0x07u, 0x00ECu) X(0x08u, 0x00F2u) X(0x09u, 0x00C7u) X(0x0Au, 0x000Au) X(0x0Bu, 0x00D8u) \
    X(0x0Cu, 0x00F8u) X(0x0Du, 0x000Du) X(0x0Eu, 0x00C5u) X(0x0Fu, 0x00E5u) X(0x10u, 0x0394u) X(0x11u, 0x005Fu) \
    X(0x12u, 0x03A6u) X(0x13u, 0x0393u) X(0x14u, 0x039Bu) X(0x15u, 0x03A9u) X(0x16u, 0x03A0u) X(0x17u, 0x03A8u) \
    X(0x18u, 0x03A3u) X(0x19u, 0x0398u) X(0x1Au, 0x039Eu) X(0x1Bu, 0x0020u) X(0x1Cu, 0x00C6u) X(0x1Du, 0x00E6u) \
    X(0x1Eu, 0x00DFu) X(0x1Fu, 0x00C9u) X(0x20u, 0x0020u) X(0x21u, 0x0021u) X(0x22u, 0x0022u) X(0x23u, 0x0023u) \
    X(0x24u, 0x00A4u) X(0x25u, 0x0025u) X(0x26u, 0x0026u) X(0x27u, 0x0027u) X(0x28u, 0x0028u) X(0x29u, 0x0029u) \
    X(0x2Au, 0x002Au) X(0x2Bu, 0x002Bu) X(0x2Cu, 0x002Cu) X(0x2Du, 0x002Du) X(0x2Eu, 0x002Eu) X(0x2Fu, 0x002Fu) \
    X(0x30u, 0x0030u) X(0x31u, 0x0031u) X(0x32u, 0x0032u) X(0x33u, 0x0033u) X(0x34u, 0x0034u) X(0x35u, 0x0035u) \
    X(0x36u, 0x0036u) X(0x37u, 0x0037u) X(0x38u, 0x0038u) X(0x39u, 0x0039u) X(0x3Au, 0x003Au) X(0x3Bu, 0x003Bu) \
    X(0x3Cu, 0x003Cu) X(0x3Du, 0x003Du) X(0x3Eu, 0x003Eu) X(0x3Fu, 0x003Fu) X(0x40u, 0x00A1u) X(0x41u, 0x0041u) \
    X(0x42u, 0x0042u) X(0x43u, 0x0043u) X(0x44u, 0x0044u) X(0x45u, 0x0045u) X(0x46u, 0x0046u) X(0x47u, 0x0047u) \
    X(0x48u, 0x0048u) X(0x49u, 0x0049u) X(0x4Au, 0x004Au) X(0x4Bu, 0x004Bu) X(0x4Cu, 0x004Cu) X(0x4Du, 0x004Du) \
    X(0x4Eu, 0x004Eu) X(0x4Fu, 0x004Fu) X(0x50u, 0x0050u) X(0x51u, 0x0051u) X(0x52u, 0x0052u) X(0x53u, 0x0053u) \
    X(0x54u, 0x0054u) X(0x55u, 0x0055u) X(0x56u, 0x0056u) X(0x57u, 0x0057u) X(0x58u, 0x0058u) X(0x59u, 0x0059u) \
    X(0x5Au, 0x005Au) X(0x5Bu, 0x00C4u) X(0x5Cu, 0x00D6u) X(0x5Du, 0x00D1u) X(0x5Eu, 0x00DCu) X(0x5Fu, 0x00A7u) \
    X(0x60u, 0x00BFu) X(0x61u, 0x0061u) X(0x62u, 0x0062u) X(0x63u, 0x0063u) X(0x64u, 0x0064u) X(0x65u, 0x0065u) \
    X(0x66u, 0x0066u) X(0x67u, 0x0067u) X(0x68u, 0x0068u) X(0x69u, 0x0069u) X(0x6Au, 0x006Au) X(0x6Bu, 0x006Bu) \
    X(0x6Cu, 0x006Cu) X(0x6Du, 0x006Du) X(0x6Eu, 0x006Eu) X(0x6Fu, 0x006Fu) X(0x70u, 0x0070u) X(0x71u, 0x0071u) \
    X(0x72u, 0x0072u) X(0x73u, 0x0073u) X(0x74u, 0x0074u) X(0x75u, 0x0075u) X(0x76u, 0x0076u) X(0x77u, 0x0077u) \
    X(0x78u, 0x0078u) X(0x79u, 0x0079u) X(0x7Au, 0x007Au) X(0x7Bu, 0x00E4u) X(0x7Cu, 0x00F6u) X(0x7Du, 0x00F1u) \
    X(0x7Eu, 0x00FCu) X(0x7Fu, 0x00E0u)

/*
 * TS 23.038 v19 clause 6.2.1.1's extension table whole, X(code, ucs2), its eleven rows: '0A' the page break (NOTE 3), '1B'
 * reserved for a further table (NOTE 1: shown as a space). A code the table does not hold after '1B' is the character
 * of the main table (the paragraph under the table).
 */
#define URDOS_UI_GSM7_EXTENSION_TABLE(X)                                                                          \
    X(0x0Au, 0x000Cu) X(0x14u, 0x005Eu) X(0x1Bu, 0x0020u) X(0x28u, 0x007Bu) X(0x29u, 0x007Du) X(0x2Fu, 0x005Cu) \
    X(0x3Cu, 0x005Bu) X(0x3Du, 0x007Eu) X(0x3Eu, 0x005Du) X(0x40u, 0x007Cu) X(0x65u, 0x20ACu)

uint16_t urdos_ui_gsm7_ucs2(uint8_t code);
/* The extension table's character for `code`; false when the table holds none. */
bool urdos_ui_gsm7_extension_ucs2(uint8_t code, uint16_t *ucs2);

/*
 * Clause 7.5's "conversion supplied, according to TS 31.101": each character of the unpacked SMS default alphabet as its
 * 16-bit UCS2 character, the more significant octet first (TS 102 221 v18.4 Annex A form 1's characters, the coding TS 102
 * 223 v18.3 clause 8.15.3 gives a text of DCS '08'), without Annex A's '80' octet, which marks a whole alpha field and not a
 * piece of a UCS2 running text. False when it does not fit.
 */
bool urdos_ui_sms_to_ucs2(const uint8_t *in, uint16_t len, uint8_t *out, uint16_t cap, uint16_t *out_len);

/* ---- clauses 7.1, 7.2, 7.3: the page, its navigation units, anchors ------------------------------------------------ */

/* The largest page the machine renders, '06' (clause 6.1.1.1): what one secured packet of the receiver can carry. */
#define URDOS_UI_PAGE_MAX 512u

/* Clause 7.1.1: the page's attributes. */
#define URDOS_UI_PAGE_KEEP_ALL 0x01u
#define URDOS_UI_PAGE_DYNAMIC 0x02u
#define URDOS_UI_PAGE_DCS_UCS2 0x04u
/* Clause 7.2.1: the navigation unit's attributes. */
#define URDOS_UI_NU_RESET_VAR 0x01u
#define URDOS_UI_NU_DO_NOT_HISTORIZE 0x02u
#define URDOS_UI_NU_CHAIN_NEXT 0x04u
#define URDOS_UI_NU_SYSTEM_TRH_ONLY 0x08u
/* Clause 7.1.2, 7.2.2: "#" ('23') separates the page from the anchor in an anchor reference (clause 7.3). */
#define URDOS_UI_ANCHOR_SEPARATOR 0x23u

/* A page parsed in its buffer: offsets of the values in it. */
typedef struct {
    uint16_t octets;                 /* the Page TLV whole */
    uint32_t attributes;
    uint16_t id_at;
    uint16_t id_len;
    bool has_unlock;
    uint16_t unlock_at;              /* the code, after the octet the interpreter ignores (clause 7.1.3) */
    uint8_t unlock_len;
    bool has_otp;
    uint16_t otp_at;
    uint8_t otp_len;
    bool has_keep;
    uint16_t keep_at;
    uint8_t keep_len;
    bool has_service;
    uint16_t service_at;
    uint8_t service_len;
    bool has_pool;
    uint16_t pool_at;
    uint16_t pool_len;
    uint16_t modifiers_at;           /* the page-level terminal response handler modifiers, [modifiers_at, modifiers_end) */
    uint16_t modifiers_end;
    uint16_t units_at;               /* the first Navigation Unit TLV */
    uint16_t end;                    /* past the last TLV of the page's value */
} urdos_ui_page;

typedef struct {
    uint16_t at;                     /* the Navigation Unit TLV's first octet */
    uint16_t end;                    /* past it */
    uint32_t attributes;
    bool has_anchor;
    uint16_t anchor_at;
    uint16_t anchor_len;
    uint16_t modifiers_at;
    uint16_t modifiers_end;
    uint16_t codes_at;               /* the first byte code; codes_at == end: none */
} urdos_ui_unit;

/*
 * The Page TLV at the start of `buf[0..len)` (clause 7.1): its TLVs in the order of the table, every one optional but the
 * Page Identification and at least one Navigation Unit; a TLV no row names is skipped (clause 5: "TLVs not supported ...
 * shall be ignored"), one of a row before the last row taken, or a second of a row that takes one, is "Syntax error" (clause
 * 5: "TLVs shall appear in the order given"). The Page Unlock Code, OTP, Keep Alive List and Service ID at their bounds
 * (clauses 7.1.3 to 7.1.6). False: "Syntax error".
 */
bool urdos_ui_page_parse(const uint8_t *buf, uint16_t len, urdos_ui_page *page);
/* The Navigation Unit TLV at `at` (clause 7.2); false: "Syntax error". */
bool urdos_ui_unit_parse(const uint8_t *buf, const urdos_ui_page *page, uint16_t at, urdos_ui_unit *unit);
/* The unit after `unit` in the page; false when it is the last. */
bool urdos_ui_unit_next(const uint8_t *buf, const urdos_ui_page *page, const urdos_ui_unit *unit, urdos_ui_unit *next);
/*
 * The unit named `anchor` (clause 7.2.2), the first of the page that has it; an empty `anchor` names the first
 * unit (clause 7.3: "If the anchor name part is omitted the reference is to the first navigation unit"). False when none.
 */
bool urdos_ui_unit_find(const uint8_t *buf, const urdos_ui_page *page, const uint8_t *anchor, uint16_t anchor_len, urdos_ui_unit *unit);

/*
 * An anchor reference name (clause 7.3): the page identification part before "#" and the anchor part after it; either may
 * be omitted, not both. False for an empty name, a lone "#", or a second "#".
 */
typedef struct {
    const uint8_t *page;
    uint16_t page_len;               /* 0: the current page */
    const uint8_t *anchor;
    uint16_t anchor_len;             /* 0: the first navigation unit */
} urdos_ui_anchor_ref;
bool urdos_ui_anchor_ref_parse(const uint8_t *name, uint16_t len, urdos_ui_anchor_ref *out);

/* ---- clause 4.6: the history list ---------------------------------------------------------------------------------- */

/* N of clause 4.6 (8); an anchor reference of more than URDOS_UI_HISTORY_REF octets is not kept. */
#define URDOS_UI_HISTORY_N 8u
#define URDOS_UI_HISTORY_REF 40u
/* The Submit TLV that fetched a page not stored on the card (clause 4.6: "formatted in the same way"), up to this long. */
#define URDOS_UI_HISTORY_SUBMIT 64u

typedef struct {
    uint8_t ref_len;
    uint8_t ref[URDOS_UI_HISTORY_REF];
    uint8_t submit_len;              /* 0: the page is stored on the card, or its Submit TLV was not kept */
    uint8_t submit[URDOS_UI_HISTORY_SUBMIT];
} urdos_ui_history_entry;

typedef struct {
    urdos_ui_history_entry entries[URDOS_UI_HISTORY_N]; /* [0] the bottom-most */
} urdos_ui_history_octets;

void urdos_ui_history_reset(urdos_ui_history *h);
/*
 * A navigation unit completely rendered: its anchor reference on top, the entries above the pointer deleted first (a
 * navigation other than "go back", clause 4.6), the bottom-most removed when the list is full. False when it is not kept (too
 * long).
 */
bool urdos_ui_history_push(urdos_ui_history *h, urdos_ui_history_octets *o, const uint8_t *ref, uint16_t ref_len,
                           const uint8_t *submit, uint16_t submit_len);
/* The entry "go back" renders and the pointer moved down; false at the bottom or with no entry ('FF 03', clause 4.6). */
bool urdos_ui_history_back(urdos_ui_history *h, const urdos_ui_history_octets *o, const urdos_ui_history_entry **entry);

/* ---- clause 6.1.3.1: what the temporary variables of a page leave to the next ------------------------------------- */

typedef enum {
    URDOS_UI_KEEP_NONE = 1,
    URDOS_UI_KEEP_ALL,
    URDOS_UI_KEEP_LIST
} urdos_ui_keep;

/* X(keep_all, otp, list, keep, protect): the table of clause 6.1.3.1 whole, its 8 rows in its order. */
#define URDOS_UI_KEEP_TABLE(X)                         \
    X(true, true, true, URDOS_UI_KEEP_LIST, true)      \
    X(true, true, false, URDOS_UI_KEEP_ALL, true)      \
    X(true, false, true, URDOS_UI_KEEP_LIST, false)    \
    X(true, false, false, URDOS_UI_KEEP_ALL, false)    \
    X(false, true, true, URDOS_UI_KEEP_LIST, true)     \
    X(false, true, false, URDOS_UI_KEEP_NONE, false)   \
    X(false, false, true, URDOS_UI_KEEP_LIST, false)   \
    X(false, false, false, URDOS_UI_KEEP_NONE, false)

urdos_ui_keep urdos_ui_keep_of(bool keep_all, bool otp, bool list, bool *protect);

/* ---- clause 6.1: the variable areas -------------------------------------------------------------------------------- */

/*
 * The temporary area (clause 6.1.3), RAM of the card session: records of the variable ID, its type with the two marks of
 * clause 6.1.3.1 (kept for the next page, protected by its OTP), its length in two octets and its value.
 */
#define URDOS_UI_TEMP_MOST 512u
#define URDOS_UI_TEMP_HEAD 4u
#define URDOS_UI_TEMP_KEPT 0x10u
#define URDOS_UI_TEMP_PROTECTED 0x20u
/* Clause 7.1.4: the One Time Password, up to 8 octets. */
#define URDOS_UI_OTP_MAX 8u
/* Clause 7.1.6: "The length of a service ID shall not exceed 8 bytes." */
#define URDOS_UI_SERVICE_ID_MAX 8u
/*
 * The permanent area (clause 6.1.2), records of the item '7036' (URDOS_UI_REC_PERMANENT: key the service ID and the variable
 * ID, value the type and the content), "organised as a cyclic variable buffer" of this many octets of records.
 */
#define URDOS_UI_PERMANENT_MOST 256u

/* The variable's value: its type (clause 6.2) and its octets. */
typedef struct {
    uint8_t type;
    const uint8_t *value;
    uint16_t len;
} urdos_ui_value;

/* The interpreter issuer's version of variable '01' byte 1 (clause 6.1.1.1: "depends on the USAT Interpreter issuer"). */
#define URDOS_UI_ISSUER_VERSION 0x01u

/*
 * The variable `id` as the current page reads it (clause 6.1): the environment area's system partition made from the card
 * ('00' to '0B'), the issuer's and the end user's from the store, the permanent area by the page's Service ID, the temporary
 * area, the page's String Pool. Its value in `scratch` (at most `cap`) or in the buffer it lives in, valid until the next call
 * into the machine. The error code of clause 12.3: 0, '6F04' (a permanent variable read by a page without a Service ID,
 * clause 6.1.2.2), '6F05' (none such), '6F03' (it does not fit `cap`).
 */
uint16_t urdos_ui_var_get(struct urdos_card *card, uint8_t id, uint8_t *scratch, uint16_t cap, urdos_ui_value *out);
/*
 * The variable `id` set by the current page: temporary (clause 6.1.3.1: "Only the current page can allocate temporary
 * variables"), permanent (clause 6.1.2.1, the page needs a Service ID; the oldest records go when the area is full). The
 * environment area and the String Pool are not written by a page: '6F04' (clauses 6.1.1.1.1, 6.1.1.2.1, 6.1.1.3.1, 6.1.4.1;
 * a security problem). '6F03' when it does not fit (clause 6.1.3: "Problem in memory management"). A permanent variable is written
 * inside the caller's transaction, or in one of its own when none is open (the machine runs after the command's commit).
 */
uint16_t urdos_ui_var_set(struct urdos_card *card, uint8_t id, uint8_t type, const uint8_t *value, uint16_t len);
/* Every temporary variable gone (clause 7.2.1 ResetVar; the unlocked shared ones too). */
void urdos_ui_temp_clear(struct urdos_card *card);
/*
 * The current page is left for another (clause 6.1.3.1's table, clause 6.1.3.3): what it keeps, protected by its OTP or not;
 * a Keep Alive List entry that is no temporary ID is ignored.
 */
void urdos_ui_temp_leave(struct urdos_card *card);
/*
 * A page is entered (clause 6.1.3.2, 6.1.3.3): the kept variables become its own; protected ones only when its Page Unlock
 * Code equals the OTP they were kept under, else they are deleted before it runs.
 */
void urdos_ui_temp_enter(struct urdos_card *card);

/* ---- clause 6.3: variable substitution ----------------------------------------------------------------------------- */

/*
 * The running text `in` (Length - Value pairs and Variable Substitution Indicator - Variable ID pairs, clause 6.3) with its
 * substitutions made into `out`. Method 1 (`method2` false): each value's type checked against its indicator ("Type
 * mismatch" unless 'C0'), then converted to `type` by clause 7.5's table. Method 2: the pairs kept, an indicator 'C0' set to
 * the value's type, the variable ID replaced by the value's length and the value. A value inserted is not scanned again.
 * The error code: 0, '6F01' (a pair that does not parse, an indicator 'C5' to 'C7'), '6F03' (it does not fit),
 * '6F05', '6F04', '6F0C'.
 */
uint16_t urdos_ui_substitute(struct urdos_card *card, const uint8_t *in, uint16_t len, bool method2, uint8_t type, uint8_t *out,
                             uint16_t cap, uint16_t *out_len);
/*
 * An Inline Value or Inline Value 2 TLV rendered by method 1 (clause 7.5): its value type from its attribute, "unknown" the
 * page's DCS attribute. The text in `out`, its type in `*type`.
 */
uint16_t urdos_ui_inline_value(struct urdos_card *card, const urdos_ui_tlv *tlv, uint8_t *out, uint16_t cap, uint16_t *out_len,
                               uint8_t *type);

/* ---- clause 9: the native commands ------------------------------------------------------------------------------- */

typedef enum {
    URDOS_UI_NCI_RFU = 1,            /* RFU in clause 9's table */
    URDOS_UI_NCI_BUILT,              /* a plug-in of this build, listed in variable '03' */
    URDOS_UI_NCI_X7,                 /* excluded by decision (X7: the RP plug-in and the triple DES ones) */
    URDOS_UI_NCI_NOT_BUILT,          /* named by clause 9, not in this build (none: P7, FP, AD and CP are built) */
    URDOS_UI_NCI_PROPRIETARY         /* clause 8.8: "Other values may be used for proprietary implementations" (none) */
} urdos_ui_nci_status;

/*
 * X(first, last, name, status): clause 9's table of NCIs whole, its 11 rows, and the proprietary range of clause 8.8. An NCI
 * that is not URDOS_UI_NCI_BUILT is "Jump to undefined" for Execute Native Command (clause 8.8's "Execute element does not
 * exist").
 */
#define URDOS_UI_NCI_TABLE(X)                                    \
    X(0x0000u, 0x0000u, RFU_0000, URDOS_UI_NCI_RFU)              \
    X(0x0001u, 0x0001u, P7, URDOS_UI_NCI_BUILT)                  \
    X(0x0002u, 0x0002u, FP, URDOS_UI_NCI_BUILT)                  \
    X(0x0003u, 0x0003u, AD, URDOS_UI_NCI_BUILT)                  \
    X(0x0004u, 0x0004u, DE, URDOS_UI_NCI_X7)                     \
    X(0x0005u, 0x0005u, DD, URDOS_UI_NCI_X7)                     \
    X(0x0006u, 0x0006u, DS, URDOS_UI_NCI_X7)                     \
    X(0x0007u, 0x0007u, DU, URDOS_UI_NCI_X7)                     \
    X(0x0008u, 0x0008u, CP, URDOS_UI_NCI_BUILT)                  \
    X(0x0009u, 0x0009u, RP, URDOS_UI_NCI_X7)                     \
    X(0x000Au, 0x7FFFu, RFU_000A, URDOS_UI_NCI_RFU)              \
    X(0x8000u, 0xFFFFu, PROPRIETARY_8000, URDOS_UI_NCI_PROPRIETARY)

#define URDOS_UI_NCI_ENUM(first, last, name, status) URDOS_UI_NCI_##name = (first),
enum { URDOS_UI_NCI_TABLE(URDOS_UI_NCI_ENUM) };
#undef URDOS_UI_NCI_ENUM

urdos_ui_nci_status urdos_ui_nci_status_of(uint16_t nci);
/* Variable '03' (clause 6.1.1.1): the NCIs of the build, two octets each, most significant first; the octets written. */
uint16_t urdos_ui_native_list(uint8_t *out, uint16_t cap);

/* ---- clauses 4.3, 7.1.8: the terminal response handler ------------------------------------------------------------- */

/* Clause 7.1.8.4.1: the action's execution handling, b1. */
#define URDOS_UI_ACTION_AGAIN 0x01u
/* The actions one general result can hold at once; an Add that would pass it leaves the rest out. */
#define URDOS_UI_ACTIONS_MAX 8u

/* Where an action or a text comes from. */
typedef enum {
    URDOS_UI_FROM_NONE = 0,
    URDOS_UI_FROM_SYSTEM,            /* the system configuration: Table 4.1 or a personalised modifier (no TLV in the page) */
    URDOS_UI_FROM_PAGE               /* a modifier of the page or of its navigation unit: an offset in the page buffer */
} urdos_ui_from;

typedef struct {
    uint8_t id;
    uint8_t from;                    /* urdos_ui_from */
    uint16_t at;                     /* the Action TLV in its buffer (URDOS_UI_FROM_PAGE, or a personalised modifier) */
} urdos_ui_action;

/* AGR of clause 4.3.1.1: the set of actions of one general result, and its text for user notification (clause 7.1.8.3). */
typedef struct {
    uint8_t count;
    urdos_ui_action actions[URDOS_UI_ACTIONS_MAX];
    uint8_t text_from;               /* urdos_ui_from */
    uint16_t text_at;                /* the Inline Value TLV in its buffer */
} urdos_ui_agr;

/*
 * The AGR of a general result `gr` (or of the exception 'FF gr' when `exception`) in the current configuration (clause
 * 4.3.1.2, 7.1.8.1): Table 4.1 (urdos_ui_default_actions), then the modifiers of `system` (the system configuration's, as
 * personalised; their offsets are into `system`), then unless `unit` asks for the system configuration only (clause 7.2.1)
 * the page's, then the unit's (both into `page`). A modifier with a syntax or logical error changes nothing (clause 7.1.8,
 * NEW 3 (a)). A range whose first octet is 'FF' addresses the exceptions, any other the general results up to its second
 * octet. A system action ID '04' to '1F' and a service action under '20' are left out.
 */
void urdos_ui_trh_evaluate(const uint8_t *system, uint16_t system_len, const uint8_t *page, const urdos_ui_page *pg,
                           const urdos_ui_unit *unit, bool exception, uint8_t gr, urdos_ui_agr *out);
/*
 * One modifier TLV (clause 7.1.8) taken apart: its modification type, range, text and Action TLVs; false for a syntax or
 * logical error (clause 7.1.8.1's table of the Action TLV's presence, clause 7.1.8.4's of its parts, a range whose first
 * octet is above its second).
 */
typedef struct {
    uint8_t type;                    /* URDOS_UI_MODIFY_* */
    uint8_t first;
    uint8_t last;
    bool has_text;
    uint16_t text_at;                /* the Inline Value TLV, from the buffer's start */
    uint16_t actions_at;             /* the first Action TLV */
    uint16_t end;
} urdos_ui_modifier;
bool urdos_ui_modifier_parse(const uint8_t *buf, uint16_t at, uint16_t len, urdos_ui_modifier *out);

/*
 * An Action TLV (clause 7.1.8.4) taken apart: attributes, ID, the action to be performed (a TLV, or none for a system
 * action) and its description.
 */
typedef struct {
    uint32_t attributes;
    uint8_t id;
    bool has_perform;
    uint16_t perform_at;
    bool has_description;
    uint16_t description_at;
} urdos_ui_action_tlv;
bool urdos_ui_action_parse(const uint8_t *buf, uint16_t at, uint16_t len, urdos_ui_action_tlv *out);

/*
 * X(first, last, kind): the tables of clause 7.1.8.4.3 (after a single byte code action) and 7.1.8.4.4 (after the SELECT ITEM
 * of several actions) whole, 6 rows each, the same in both. GR '40' to 'FF', which neither names, go as clause 7.1.8.4's
 * "quit" rows do not say; they take the 'FF 00' exception.
 */
typedef enum {
    URDOS_UI_AFTER_OK = 1,           /* '00'-'0F': as the action's attribute says / the selected action */
    URDOS_UI_AFTER_AGAIN,            /* '11': the current proactive command again, or back to the wait state */
    URDOS_UI_AFTER_QUIT              /* quit the USAT Interpreter without user confirmation */
} urdos_ui_after;
#define URDOS_UI_AFTER_TABLE(X)              \
    X(0x00u, 0x0Fu, URDOS_UI_AFTER_OK)       \
    X(0x11u, 0x11u, URDOS_UI_AFTER_AGAIN)    \
    X(0x10u, 0x10u, URDOS_UI_AFTER_QUIT)     \
    X(0x12u, 0x1Fu, URDOS_UI_AFTER_QUIT)     \
    X(0x20u, 0x2Fu, URDOS_UI_AFTER_QUIT)     \
    X(0x30u, 0x3Fu, URDOS_UI_AFTER_QUIT)
/* 0 for a general result the table has no row for. */
uint8_t urdos_ui_after_of(uint8_t gr);

/* ---- the machine (core/src/usat_machine.c) ------------------------------------------------------------------------- */

/* A GO message's value received (TS 31.114 v8.0.0 clause 5.5.1: the Page, and the RequestID or the Push Information Text). */
#define URDOS_UI_INCOMING_MAX 600u
/* The Current Gateway Address kept (TS 31.114 v8.0.0 clause 5.4.1.3); a longer one is sent each time it is used. */
#define URDOS_UI_GATEWAY_MAX 32u

/* The interpreter as a toolkit application of the build (core/include/urdos/toolkit.h): its owner ID (the port lists it). */
#define URDOS_UI_OWNER 0x55u
struct urdos_toolkit_application;
extern const struct urdos_toolkit_application urdos_ui_application;
/*
 * The interpreter is a build option (meson usat_interpreter, the Pico 2's CMake URDOS_USAT_INTERPRETER), off in
 * the release. Its RAM (urdos_ui_octets, urdos/ota.h) is the port's, given after urdos_card_init by
 * urdos_ui_attach (wiped there; NULL takes it back). Without it the interpreter refuses to start: urdos_ui_refused
 * gives the reason (NULL: none); a TERMINAL PROFILE does not initialise it, so it publishes no menu entry and no
 * event and renders nothing, and its store's items are not read, so that its receiver admits no packet.
 */
#define URDOS_UI_NO_MEMORY "the USAT Interpreter has no memory: the port gives it only in a build with the option usat_interpreter"
struct urdos_card;
struct urdos_ui_octets;
void urdos_ui_attach(struct urdos_card *card, struct urdos_ui_octets *place);
const char *urdos_ui_refused(const struct urdos_card *card);

/* Clause 4.4: "The USAT Interpreter shall be able to queue at least one event" (4; a fifth is answered '93 00'). */
#define URDOS_UI_EVENTS_MAX 4u
/*
 * The byte codes the machine runs between two proactive commands of its own; past them the page is stopped with "General
 * unspecific error" (clause 12.3 '6FFF'): a page that branches to itself issues nothing and would hold the card.
 */
#define URDOS_UI_STEPS_MAX 256u
/* The wait state's DISPLAY TEXT repeated while no page comes (Figure 4.1); then the exception 'FF 02'. */
#define URDOS_UI_WAITS_MAX 16u

/* What became of the last UIO Pull Request (core/src/usat_admin.c's sender sets it). */
#define URDOS_UI_SENT_NONE 0u
#define URDOS_UI_SENT_OK 1u
#define URDOS_UI_SENT_FAILED 2u

/* A GO message the receiver handed over (urdos_ui_session.incoming_kind). */
#define URDOS_UI_INCOMING_PULL 1u
#define URDOS_UI_INCOMING_PUSH 2u

/* Clause 12.2: what follows an error of a byte code ("Exit" ends the interpreter on "No error", clause 8.6). */
typedef enum {
    URDOS_UI_ON_CONTINUE = 1,
    URDOS_UI_ON_STOP,
    URDOS_UI_ON_EXCEPTION,           /* clause 8.8 NOTE1: the "Error during plug-in execution" exception 'FF 04' */
    URDOS_UI_ON_EXIT
} urdos_ui_on_error;

/*
 * X(tag, code, action): the "Possible errors" tables of clauses 8.1 to 8.12 whole, 52 rows, each byte code's in its order.
 * An error a byte code's table does not name is "stop" (clause 12.2), and so is a byte code the configuration does not
 * allow ('6F0A', TS 31.114 v8.0.0 clause 5.3.1.1.9).
 */
#define URDOS_UI_BYTE_CODE_ERROR_TABLE(X)                                              \
    X(0x40u, 0x0000u, URDOS_UI_ON_CONTINUE) X(0x40u, 0x6F01u, URDOS_UI_ON_STOP)         \
    X(0x40u, 0x6F05u, URDOS_UI_ON_STOP) X(0x40u, 0x6F03u, URDOS_UI_ON_STOP)             \
    X(0x40u, 0x6F0Cu, URDOS_UI_ON_STOP)                                                 \
    X(0x41u, 0x0000u, URDOS_UI_ON_CONTINUE) X(0x41u, 0x6F05u, URDOS_UI_ON_STOP)         \
    X(0x41u, 0x6F03u, URDOS_UI_ON_STOP) X(0x41u, 0x6F01u, URDOS_UI_ON_STOP)             \
    X(0x41u, 0x6F09u, URDOS_UI_ON_STOP) X(0x41u, 0x6F0Cu, URDOS_UI_ON_STOP)             \
    X(0x42u, 0x0000u, URDOS_UI_ON_CONTINUE) X(0x42u, 0x6F01u, URDOS_UI_ON_STOP)         \
    X(0x42u, 0x6F03u, URDOS_UI_ON_STOP) X(0x42u, 0x6F05u, URDOS_UI_ON_STOP)             \
    X(0x42u, 0x6F06u, URDOS_UI_ON_STOP)                                                 \
    X(0x43u, 0x0000u, URDOS_UI_ON_CONTINUE) X(0x43u, 0x6F02u, URDOS_UI_ON_STOP)         \
    X(0x44u, 0x0000u, URDOS_UI_ON_CONTINUE) X(0x44u, 0x6F05u, URDOS_UI_ON_STOP)         \
    X(0x44u, 0x6F02u, URDOS_UI_ON_STOP) X(0x44u, 0x6F0Cu, URDOS_UI_ON_STOP)             \
    X(0x45u, 0x0000u, URDOS_UI_ON_EXIT) X(0x45u, 0x6F05u, URDOS_UI_ON_STOP)             \
    X(0x46u, 0x0000u, URDOS_UI_ON_CONTINUE) X(0x46u, 0x6F05u, URDOS_UI_ON_STOP)         \
    X(0x46u, 0x6F03u, URDOS_UI_ON_STOP) X(0x46u, 0x6F01u, URDOS_UI_ON_STOP)             \
    X(0x46u, 0x6F09u, URDOS_UI_ON_STOP) X(0x46u, 0x6F0Au, URDOS_UI_ON_STOP)             \
    X(0x46u, 0x6F0Cu, URDOS_UI_ON_STOP)                                                 \
    X(0x47u, 0x0000u, URDOS_UI_ON_CONTINUE) X(0x47u, 0x6F05u, URDOS_UI_ON_STOP)         \
    X(0x47u, 0x6F02u, URDOS_UI_ON_STOP) X(0x47u, 0x6F03u, URDOS_UI_ON_STOP)             \
    X(0x47u, 0x6F07u, URDOS_UI_ON_EXCEPTION) X(0x47u, 0x6F01u, URDOS_UI_ON_EXCEPTION)   \
    X(0x47u, 0x6F08u, URDOS_UI_ON_EXCEPTION) X(0x47u, 0x6F0Cu, URDOS_UI_ON_STOP)        \
    X(0x48u, 0x0000u, URDOS_UI_ON_CONTINUE) X(0x48u, 0x6F03u, URDOS_UI_ON_STOP)         \
    X(0x48u, 0x6F05u, URDOS_UI_ON_STOP)                                                 \
    X(0x49u, 0x0000u, URDOS_UI_ON_CONTINUE) X(0x49u, 0x6F03u, URDOS_UI_ON_STOP)         \
    X(0x49u, 0x6F05u, URDOS_UI_ON_STOP)                                                 \
    X(0x4Au, 0x0000u, URDOS_UI_ON_CONTINUE) X(0x4Au, 0x6F05u, URDOS_UI_ON_STOP)         \
    X(0x4Au, 0x6F0Cu, URDOS_UI_ON_STOP)                                                 \
    X(0x4Bu, 0x0000u, URDOS_UI_ON_CONTINUE) X(0x4Bu, 0x6F03u, URDOS_UI_ON_STOP)         \
    X(0x4Bu, 0x6F05u, URDOS_UI_ON_STOP) X(0x4Bu, 0x6F0Cu, URDOS_UI_ON_STOP)

urdos_ui_on_error urdos_ui_on_error_of(uint8_t tag, uint16_t code);

/*
 * X(value, gr_variable, stop_temporary, stop_fatal, handler): clause 8.7.1's Behaviour bits whole, 4 rows: whether the
 * General Result code variable ID is there, whether a temporary ('20'-'2F') or fatal ('30'-'3F') result stops (NEW 7 (b):
 * "USAT command failed", '6F09'), whether the terminal response handler runs otherwise.
 */
#define URDOS_UI_BEHAVIOUR_TABLE(X)          \
    X(0u, false, true, true, true)           \
    X(1u, true, false, false, false)         \
    X(2u, true, false, true, true)           \
    X(3u, true, false, false, true)

typedef struct {
    bool gr_variable;
    bool stop_temporary;
    bool stop_fatal;
    bool handler;
} urdos_ui_behaviour;
urdos_ui_behaviour urdos_ui_behaviour_of(uint8_t value);

/* Clause 8.2.3's table: what an Ordered TLV List of Assign and Branch does by the TLVs it holds. */
typedef enum {
    URDOS_UI_AB_DISPLAY_ASSIGN_BRANCH = 1,
    URDOS_UI_AB_SET_VARIABLE_SELECTED,
    URDOS_UI_AB_GO_SELECTED,
    URDOS_UI_AB_DISPLAY_NEXT,
    URDOS_UI_AB_ASSIGN_BRANCH,
    URDOS_UI_AB_SET_VARIABLE,
    URDOS_UI_AB_DIRECT_GO,
    URDOS_UI_AB_NOT_VALID
} urdos_ui_ab_case;

/* X(inline_value_2, inline_value, page_reference, kind): the table whole, 8 rows in its order. */
#define URDOS_UI_ASSIGN_TABLE(X)                                    \
    X(true, true, true, URDOS_UI_AB_DISPLAY_ASSIGN_BRANCH)          \
    X(true, true, false, URDOS_UI_AB_SET_VARIABLE_SELECTED)         \
    X(true, false, true, URDOS_UI_AB_GO_SELECTED)                   \
    X(true, false, false, URDOS_UI_AB_DISPLAY_NEXT)                 \
    X(false, true, true, URDOS_UI_AB_ASSIGN_BRANCH)                 \
    X(false, true, false, URDOS_UI_AB_SET_VARIABLE)                 \
    X(false, false, true, URDOS_UI_AB_DIRECT_GO)                    \
    X(false, false, false, URDOS_UI_AB_NOT_VALID)

urdos_ui_ab_case urdos_ui_ab_case_of(bool inline_value_2, bool inline_value, bool page_reference);

/*
 * The ways in (clause 4.4). A menu item's page (the SET UP MENU of the interpreter's entries and the routing of MENU
 * SELECTION are the toolkit runtime's): rendered when the interpreter is idle, else false; a page not stored is "Jump
 * to undefined" (clause 12). An event: the page linked to it rendered when idle, queued when not (four, in their order),
 * '93 00' when the queue is full, '90 00' for an event no page is linked to ("ignored").
 */
bool urdos_ui_activate_page(struct urdos_card *card, const uint8_t *id, uint16_t len);
uint16_t urdos_ui_activate_event(struct urdos_card *card, uint8_t event);

/*
 * Rows A223 and A227, register page UX-56: the menu entries the interpreter publishes (TS 31.114 v8.0.0 clause
 * 6.1.2.4's records, in their order, up to URDOS_UI_MENU_MAX): each its page identification of at most URDOS_UI_MENU_ID_MAX
 * octets and its text rendered by method 1 as an Item's text (TS 102 223 v18.3 clause 8.9) of at most URDOS_UI_MENU_TEXT_MAX
 * octets; a record past these bounds is not published. In urdos_ui_octets.ui_menu: [0] the identification's length, [1] the
 * text's, then the identification, then the text.
 */
#define URDOS_UI_MENU_MAX 8u
#define URDOS_UI_MENU_ID_MAX URDOS_UI_HISTORY_REF
#define URDOS_UI_MENU_TEXT_MAX 32u
#define URDOS_UI_MENU_SLOT (2u + URDOS_UI_MENU_ID_MAX + URDOS_UI_MENU_TEXT_MAX)
/*
 * Publish anew (clause 6.1.1: "Modifications shall be reflected after receiving an ADM Request with this bit set or after
 * reset"): the menu entries when `menu`, the events when `events`, and the toolkit runtime told.
 */
void urdos_ui_publish(struct urdos_card *card, bool menu, bool events);
/*
 * A GO Pull Response or GO Push the receiver took (core/src/usat_admin.c), its value whole: kept for the machine's next turn,
 * which runs after the command's commit (a page is never written over the one being rendered inside a transaction that may
 * be undone). False when it does not fit.
 */
bool urdos_ui_machine_incoming(struct urdos_card *card, uint8_t kind, const uint8_t *value, uint16_t len);
/*
 * A personalised text of the item '7036' (an Inline Value TLV of a record of `kind` and `key`) rendered by method 1 into
 * `text`; false when there is none (the plug-ins' prompts, core/src/usat_plugin.c).
 */
bool urdos_ui_stored_text(struct urdos_card *card, uint8_t kind, const uint8_t *key, uint8_t key_len, uint8_t *text, uint16_t cap,
                          uint16_t *len, uint8_t *type);
/* The machine stopped where it is (the interpreter quits, clause 4.3.2's system action '01'). */
void urdos_ui_machine_quit(struct urdos_card *card);

#endif
