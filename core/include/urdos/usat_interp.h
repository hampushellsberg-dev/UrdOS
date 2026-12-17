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
 * UrdOS: the USAT Interpreter of 3GPP TS 31.112, TS 31.113 and TS 31.114 v8.0.0 (sheet row A118;
 * V8.0.0 is the newest of the three in the library). This header holds the tables of TS 31.113 that the interpreter
 * reads, each whole as one X-macro list (tests/test_usat_interp.c transcribes each a second time and compares them
 * row by row), and the TLV codec of TS 31.113 clause 5, which TS 31.114 clause 4 takes for its UI-TLVs.
 */
#ifndef URDOS_USAT_INTERP_H
#define URDOS_USAT_INTERP_H

#include <stdbool.h>
#include <stdint.h>

/* ---- TS 31.113 v8.0.0 clause 5: the TLV ---------------------------------------------------------------------------- */

/* Clause 5.1: b8 of the tag byte says that attribute bytes lead the value; b7 to b1 are the tag value. */
#define URDOS_UI_ATTRIBUTES 0x80u
#define URDOS_UI_TAG_MASK 0x7Fu
/* Clause 5.3: b8 of an attribute byte is the follow bit; b7 to b1 carry attributes, attribute #1 from b1 up. */
#define URDOS_UI_FOLLOW 0x80u
/* Clause 5: "The length is BER coded onto 1, 2 or 3 bytes": at most '82 FF FF'. */
#define URDOS_UI_LENGTH_MAX 0xFFFFu
/*
 * The attribute bytes the card reads of one TLV: four, 28 attribute bits. The clause bounds their number by nothing;
 * attributes "not expected or not known ... shall be ignored" (clause 5.2), so bytes past the fourth are skipped as long
 * as their follow bits say so, and only their bits are lost.
 */
#define URDOS_UI_ATTRIBUTE_BYTES_READ 4u

typedef enum {
    URDOS_UI_TLV_OK = 0,
    /* Nothing left to read at the position. */
    URDOS_UI_TLV_END,
    /*
     * The octets do not hold a whole TLV: a length of more than three octets or one that is not BER (a first octet '80',
     * '83' to 'FF'), a value past the end, or attribute bytes whose follow bit runs past the value. Clause 12's "Syntax
     * error" for a byte code that reads it.
     */
    URDOS_UI_TLV_MALFORMED
} urdos_ui_tlv_result;

typedef struct {
    uint8_t tag;           /* b7 to b1: the tag value of clause 13 */
    bool has_attributes;   /* b8 of the tag byte */
    uint32_t attributes;   /* the attribute bits, attribute byte n's seven bits at bits 7(n-1) to 7n-1; 0 when absent */
    uint8_t attribute_bytes;
    const uint8_t *value;  /* the whole value field, attribute bytes included */
    uint16_t len;
    const uint8_t *data;   /* the value after the attribute bytes */
    uint16_t data_len;
    uint16_t octets;       /* tag, length and value */
} urdos_ui_tlv;

/* The TLV at `*at` of `buf[0..len)`; on OK `*at` moves past it. */
urdos_ui_tlv_result urdos_ui_tlv_next(const uint8_t *buf, uint16_t len, uint16_t *at, urdos_ui_tlv *out);
/*
 * The first TLV of tag `tag` (b8 ignored) from `*at` on, skipping others; false at the end or at a malformed one.
 * Clause 5: "TLVs not supported by the USAT Interpreter shall be ignored".
 */
bool urdos_ui_tlv_find(const uint8_t *buf, uint16_t len, uint16_t *at, uint8_t tag, urdos_ui_tlv *out);
/* The length field of `n` in the shortest BER form: 1, 2 or 3 octets into `out`. */
uint8_t urdos_ui_length_put(uint16_t n, uint8_t out[3]);
/*
 * A TLV appended at `*len` of `buf[0..cap)`: the tag (b8 set when `attribute_len` > 0), the length, the attribute bytes
 * as given and the data. False, and `*len` unchanged, when it does not fit.
 */
bool urdos_ui_tlv_put(uint8_t *buf, uint16_t cap, uint16_t *len, uint8_t tag, const uint8_t *attributes, uint8_t attribute_len,
                      const uint8_t *data, uint16_t data_len);

/* ---- TS 31.113 v8.0.0 clause 13: the tag values -------------------------------------------------------------------- */

typedef enum {
    URDOS_UI_DATA = 1,        /* a data structure of clause 7 */
    URDOS_UI_BYTE_CODE,       /* a USAT Interpreter byte code of clause 8 */
    URDOS_UI_RFU_DATA,        /* "RFU for data structures" */
    URDOS_UI_RFU_COMMAND,     /* "RFU for commands" */
    URDOS_UI_RFU              /* "All other Tag values are RFU": '00' */
} urdos_ui_tag_kind;

/*
 * X(first, last, name, kind, attributes): clause 13 whole, 34 named tags and the ranges around them, 37 rows. `attributes`
 * is true where the table gives the tag a second form with b8 set ('01' / '81'): only those carry attribute bytes.
 */
#define URDOS_UI_TAG_TABLE(X)                                                      \
    X(0x00u, 0x00u, RFU_00, URDOS_UI_RFU, false)                                   \
    X(0x01u, 0x01u, PAGE, URDOS_UI_DATA, true)                                     \
    X(0x02u, 0x02u, PAGE_IDENTIFICATION, URDOS_UI_DATA, false)                     \
    X(0x03u, 0x03u, PAGE_UNLOCK_CODE, URDOS_UI_DATA, false)                        \
    X(0x04u, 0x04u, ONE_TIME_PASSWORD, URDOS_UI_DATA, false)                       \
    X(0x05u, 0x05u, KEEP_ALIVE_LIST, URDOS_UI_DATA, false)                         \
    X(0x06u, 0x06u, SERVICE_ID, URDOS_UI_DATA, false)                              \
    X(0x07u, 0x07u, STRING_POOL, URDOS_UI_DATA, false)                             \
    X(0x08u, 0x08u, TRH_MODIFIER, URDOS_UI_DATA, true)                             \
    X(0x09u, 0x09u, ACTION, URDOS_UI_DATA, true)                                   \
    X(0x0Au, 0x0Au, NAVIGATION_UNIT, URDOS_UI_DATA, true)                          \
    X(0x0Bu, 0x0Bu, ANCHOR, URDOS_UI_DATA, false)                                  \
    X(0x0Cu, 0x0Cu, ANCHOR_REFERENCE, URDOS_UI_DATA, false)                        \
    X(0x0Du, 0x0Du, VARIABLE_IDENTIFIER_LIST, URDOS_UI_DATA, false)                \
    X(0x0Eu, 0x0Eu, INLINE_VALUE, URDOS_UI_DATA, true)                             \
    X(0x0Fu, 0x0Fu, INLINE_VALUE_2, URDOS_UI_DATA, true)                           \
    X(0x10u, 0x10u, INPUT_LIST, URDOS_UI_DATA, false)                              \
    X(0x11u, 0x11u, ORDERED_TLV_LIST, URDOS_UI_DATA, false)                        \
    X(0x12u, 0x12u, PAGE_REFERENCE, URDOS_UI_DATA, false)                          \
    X(0x13u, 0x13u, SUBMIT_CONFIGURATION, URDOS_UI_DATA, true)                     \
    X(0x14u, 0x14u, SUBMIT_DATA, URDOS_UI_DATA, false)                             \
    X(0x15u, 0x15u, GATEWAY_ADDRESS, URDOS_UI_DATA, true)                          \
    X(0x16u, 0x16u, SUBMIT, URDOS_UI_DATA, false)                                  \
    X(0x17u, 0x3Fu, RFU_DATA, URDOS_UI_RFU_DATA, false)                            \
    X(0x40u, 0x40u, SET_VARIABLE, URDOS_UI_BYTE_CODE, false)                       \
    X(0x41u, 0x41u, ASSIGN_AND_BRANCH, URDOS_UI_BYTE_CODE, false)                  \
    X(0x42u, 0x42u, EXTRACT, URDOS_UI_BYTE_CODE, false)                            \
    X(0x43u, 0x43u, GO_BACK, URDOS_UI_BYTE_CODE, true)                             \
    X(0x44u, 0x44u, BRANCH_ON_VARIABLE_VALUE, URDOS_UI_BYTE_CODE, false)           \
    X(0x45u, 0x45u, EXIT, URDOS_UI_BYTE_CODE, true)                                \
    X(0x46u, 0x46u, EXECUTE_USAT_COMMAND, URDOS_UI_BYTE_CODE, true)                \
    X(0x47u, 0x47u, EXECUTE_NATIVE_COMMAND, URDOS_UI_BYTE_CODE, true)              \
    X(0x48u, 0x48u, GET_LENGTH, URDOS_UI_BYTE_CODE, false)                         \
    X(0x49u, 0x49u, GET_TLV_VALUE, URDOS_UI_BYTE_CODE, false)                      \
    X(0x4Au, 0x4Au, DISPLAY_TEXT, URDOS_UI_BYTE_CODE, true)                        \
    X(0x4Bu, 0x4Bu, GET_INPUT, URDOS_UI_BYTE_CODE, true)                           \
    X(0x4Cu, 0x7Fu, RFU_COMMAND, URDOS_UI_RFU_COMMAND, false)

#define URDOS_UI_TAG_ENUM(first, last, name, kind, attributes) URDOS_UI_TAG_##name = (first),
enum { URDOS_UI_TAG_TABLE(URDOS_UI_TAG_ENUM) };
#undef URDOS_UI_TAG_ENUM

/* The row of a tag value (b8 ignored), and whether that tag may carry attribute bytes. */
urdos_ui_tag_kind urdos_ui_tag_kind_of(uint8_t tag);
bool urdos_ui_tag_takes_attributes(uint8_t tag);

/* ---- TS 31.113 v8.0.0 clause 12.3: the error codes ----------------------------------------------------------------- */

/* X(code, name): clause 12.3's table whole, 14 rows; the code is the value of the Error Code variable '05'. */
#define URDOS_UI_ERROR_TABLE(X)                         \
    X(0x0000u, NO_ERROR)                                \
    X(0x6F01u, SYNTAX_ERROR)                            \
    X(0x6F02u, JUMP_TO_UNDEFINED)                       \
    X(0x6F03u, MEMORY_MANAGEMENT)                       \
    X(0x6F04u, SECURITY_PROBLEM)                        \
    X(0x6F05u, REFERENCE_TO_UNDEFINED)                  \
    X(0x6F06u, OUT_OF_RANGE)                            \
    X(0x6F07u, USER_ABORT)                              \
    X(0x6F08u, EXECUTION_ERROR)                         \
    X(0x6F09u, USAT_COMMAND_FAILED)                     \
    X(0x6F0Au, USAT_COMMAND_NOT_ALLOWED)                \
    X(0x6F0Bu, TRANSMISSION_ERROR)                      \
    X(0x6F0Cu, TYPE_MISMATCH)                           \
    X(0x6FFFu, GENERAL_UNSPECIFIC)

#define URDOS_UI_ERROR_ENUM(code, name) URDOS_UI_ERR_##name = (code),
enum { URDOS_UI_ERROR_TABLE(URDOS_UI_ERROR_ENUM) };
#undef URDOS_UI_ERROR_ENUM

/* Whether a value is a code of the table. */
bool urdos_ui_error_known(uint16_t code);

/* ---- TS 31.113 v8.0.0 clause 6.1: the variable identifier ---------------------------------------------------------- */

/* b8 and b7 of a variable ID: its usage area; b6 to b1 the variable within it (64 per area). */
typedef enum {
    URDOS_UI_AREA_ENVIRONMENT = 0,
    URDOS_UI_AREA_PERMANENT = 1,
    URDOS_UI_AREA_TEMPORARY = 2,
    URDOS_UI_AREA_PAGE_STRING = 3
} urdos_ui_area;
#define URDOS_UI_AREA_OF(id) ((urdos_ui_area)((uint8_t)(id) >> 6))
#define URDOS_UI_VARIABLE_OF(id) ((uint8_t)((id) & 0x3Fu))

/* The partitions of the environment area (clauses 6.1.1.1 to 6.1.1.3), by the six low bits. */
typedef enum {
    URDOS_UI_PARTITION_SYSTEM = 1,      /* '00' to '13' */
    URDOS_UI_PARTITION_ISSUER,          /* '14' to '28' */
    URDOS_UI_PARTITION_END_USER,        /* '29' and '2A' */
    URDOS_UI_PARTITION_RFU              /* '2B' to '3F' */
} urdos_ui_partition;

/*
 * X(first, last, name, partition): the environment area whole (clauses 6.1.1.1, 6.1.1.2, 6.1.1.3), 17 rows: the twelve
 * system information variables, their RFU range, the USIM issuer's range, the two end user variables and their RFU
 * range.
 */
#define URDOS_UI_ENVIRONMENT_TABLE(X)                                                 \
    X(0x00u, 0x00u, ICCID, URDOS_UI_PARTITION_SYSTEM)                                 \
    X(0x01u, 0x01u, VERSION, URDOS_UI_PARTITION_SYSTEM)                               \
    X(0x02u, 0x02u, USAT_COMMAND_FILTER, URDOS_UI_PARTITION_SYSTEM)                   \
    X(0x03u, 0x03u, NATIVE_COMMANDS, URDOS_UI_PARTITION_SYSTEM)                       \
    X(0x04u, 0x04u, TERMINAL_PROFILE, URDOS_UI_PARTITION_SYSTEM)                      \
    X(0x05u, 0x05u, ERROR_CODE, URDOS_UI_PARTITION_SYSTEM)                            \
    X(0x06u, 0x06u, MAXIMUM_PAGE_SIZE, URDOS_UI_PARTITION_SYSTEM)                     \
    X(0x07u, 0x07u, ISSUER_IDENTIFICATION, URDOS_UI_PARTITION_SYSTEM)                 \
    X(0x08u, 0x08u, ISSUER_IDENTIFICATION_HASH, URDOS_UI_PARTITION_SYSTEM)            \
    X(0x09u, 0x09u, RECEPTION_BUFFER_SIZE, URDOS_UI_PARTITION_SYSTEM)                 \
    X(0x0Au, 0x0Au, BYTE_CODE_FILTER, URDOS_UI_PARTITION_SYSTEM)                      \
    X(0x0Bu, 0x0Bu, TRANSMISSION_BUFFER_SIZE, URDOS_UI_PARTITION_SYSTEM)              \
    X(0x0Cu, 0x13u, SYSTEM_RFU, URDOS_UI_PARTITION_SYSTEM)                            \
    X(0x14u, 0x28u, ISSUER, URDOS_UI_PARTITION_ISSUER)                                \
    X(0x29u, 0x29u, USER_NAME, URDOS_UI_PARTITION_END_USER)                           \
    X(0x2Au, 0x2Au, USER_EMAIL, URDOS_UI_PARTITION_END_USER)                          \
    X(0x2Bu, 0x3Fu, END_USER_RFU, URDOS_UI_PARTITION_RFU)

#define URDOS_UI_ENVIRONMENT_ENUM(first, last, name, partition) URDOS_UI_VAR_##name = (first),
enum { URDOS_UI_ENVIRONMENT_TABLE(URDOS_UI_ENVIRONMENT_ENUM) };
#undef URDOS_UI_ENVIRONMENT_ENUM

urdos_ui_partition urdos_ui_partition_of(uint8_t variable);

/* ---- TS 31.113 v8.0.0 clauses 4.3 and 7.1.8: the terminal response handler ----------------------------------------- */

/* X(id, name): the system actions of Table 4.1 and clause 7.1.8.4.3, '00' to '03'; '04' to '1F' are system IDs the clause names no action for (7.1.8.4.2). */
#define URDOS_UI_SYSTEM_ACTION_TABLE(X)          \
    X(0x00u, PROCESS_NEXT_BYTE_CODE)             \
    X(0x01u, QUIT)                               \
    X(0x02u, GO_BACK)                            \
    X(0x03u, RETRY)

#define URDOS_UI_SYSTEM_ACTION_ENUM(id, name) URDOS_UI_ACTION_##name = (id),
enum { URDOS_UI_SYSTEM_ACTION_TABLE(URDOS_UI_SYSTEM_ACTION_ENUM) };
#undef URDOS_UI_SYSTEM_ACTION_ENUM
/* Clause 7.1.8.4.2: '00' to '1F' predefined system action IDs, '20' to 'FF' service defined. */
#define URDOS_UI_SERVICE_ACTION_FIRST 0x20u

#define URDOS_UI_ACTION_BIT(id) (1u << (id))

/*
 * X(exception, first, last, actions): Table 4.1 whole, its nine columns with their system actions, read by column
 * position (the text conversion scatters its headings). `exception` true: the column 'FF FF', "General Exceptions",
 * which holds every exception range 'FF 00' to 'FF FE' (clause 7.1.8.2); false: a general result range. 'FF FF' quit;
 * '14 14' USSD/SS transaction terminated quit; '00 0F' ok process next byte code; '13 13' help request retry; '12 12'
 * no response from user quit; '11 11' backward move go back; '10 10' quit quit; '20 2F' worth to re-try quit and retry
 * (two actions: SELECT ITEM, clause 4.3.1.2; its NOTE on SET UP CALL); '30 3F' not worth to re-try quit. A general
 * result in no range has no action: the exception 'FF 00' (clause 7.1.8.2).
 */
#define URDOS_UI_DEFAULT_TRHC_TABLE(X)                                                                    \
    X(true, 0x00u, 0xFEu, URDOS_UI_ACTION_BIT(URDOS_UI_ACTION_QUIT))                                      \
    X(false, 0x14u, 0x14u, URDOS_UI_ACTION_BIT(URDOS_UI_ACTION_QUIT))                                     \
    X(false, 0x00u, 0x0Fu, URDOS_UI_ACTION_BIT(URDOS_UI_ACTION_PROCESS_NEXT_BYTE_CODE))                   \
    X(false, 0x13u, 0x13u, URDOS_UI_ACTION_BIT(URDOS_UI_ACTION_RETRY))                                    \
    X(false, 0x12u, 0x12u, URDOS_UI_ACTION_BIT(URDOS_UI_ACTION_QUIT))                                     \
    X(false, 0x11u, 0x11u, URDOS_UI_ACTION_BIT(URDOS_UI_ACTION_GO_BACK))                                  \
    X(false, 0x10u, 0x10u, URDOS_UI_ACTION_BIT(URDOS_UI_ACTION_QUIT))                                     \
    X(false, 0x20u, 0x2Fu, URDOS_UI_ACTION_BIT(URDOS_UI_ACTION_QUIT) | URDOS_UI_ACTION_BIT(URDOS_UI_ACTION_RETRY)) \
    X(false, 0x30u, 0x3Fu, URDOS_UI_ACTION_BIT(URDOS_UI_ACTION_QUIT))

/* X(range second byte, name): the exception ranges 'FF xx' of clause 7.1.8.2 whole: five cases and 'FF 05' to 'FF FE' RFU. */
#define URDOS_UI_EXCEPTION_TABLE(X)              \
    X(0x00u, 0x00u, NO_MATCHING_GRR)             \
    X(0x01u, 0x01u, NO_MORE_BYTE_CODE)           \
    X(0x02u, 0x02u, TRANSPORT_ERROR)             \
    X(0x03u, 0x03u, HISTORY_EMPTY)               \
    X(0x04u, 0x04u, PLUG_IN_ERROR)               \
    X(0x05u, 0xFEu, RFU)

#define URDOS_UI_EXCEPTION_ENUM(first, last, name) URDOS_UI_EXCEPTION_##name = (first),
enum { URDOS_UI_EXCEPTION_TABLE(URDOS_UI_EXCEPTION_ENUM) };
#undef URDOS_UI_EXCEPTION_ENUM
/* 'FF FF': every exception (clause 7.1.8.2, Table 4.1's "General Exceptions"). */
#define URDOS_UI_EXCEPTIONS_ALL 0xFFu

/* X(value, name): the modification types of clause 7.1.8.1, b2 b1 of the modifier's attribute, whole (4 rows). */
#define URDOS_UI_MODIFICATION_TABLE(X) \
    X(0u, REPLACE)                     \
    X(1u, ADD)                         \
    X(2u, RESTORE)                     \
    X(3u, REMOVE)

#define URDOS_UI_MODIFICATION_ENUM(value, name) URDOS_UI_MODIFY_##name = (value),
enum { URDOS_UI_MODIFICATION_TABLE(URDOS_UI_MODIFICATION_ENUM) };
#undef URDOS_UI_MODIFICATION_ENUM

/*
 * The system actions of a general result in the default configuration (Table 4.1), a bit per system action ID; 0 for a
 * result no range of the table holds. `exception` asks for the range 'FF xx' of an exception instead.
 */
uint32_t urdos_ui_default_actions(uint8_t general_result, bool exception);

/* ---- TS 31.114 v8.0.0: the transmission protocol's tables ---------------------------------------------------------- */

/* The access modes of Table 5.1 (clause 5.3.1), and what the rest of 'B2 00 00' to 'B2 00 FF' is. */
typedef enum {
    URDOS_UI_MODE_PULL = 1,
    URDOS_UI_MODE_PUSH,
    URDOS_UI_MODE_ADMINISTRATION,
    /* "Other TAR values in the USAT Interpreter range of 'B2 00 00' to 'B2 00 FF' are RFU" (clause 5.3.1). */
    URDOS_UI_MODE_RFU,
    /* Not a TAR of the interpreter's range (TS 101 220). */
    URDOS_UI_MODE_NONE
} urdos_ui_mode;

/* X(first, last, mode): Table 5.1 whole, the low octet of 'B2 00 xx'; with the RFU values between, 6 rows. */
#define URDOS_UI_TAR_TABLE(X)                        \
    X(0x00u, 0x0Fu, URDOS_UI_MODE_PULL)              \
    X(0x10u, 0x2Fu, URDOS_UI_MODE_RFU)               \
    X(0x30u, 0x3Fu, URDOS_UI_MODE_PUSH)              \
    X(0x40u, 0x6Fu, URDOS_UI_MODE_RFU)               \
    X(0x70u, 0x7Fu, URDOS_UI_MODE_ADMINISTRATION)    \
    X(0x80u, 0xFFu, URDOS_UI_MODE_RFU)

urdos_ui_mode urdos_ui_mode_of(const uint8_t tar[3]);

/*
 * X(tag, name, from_interpreter, mode): clause 7.1's BER-TLV tags whole (5 rows), with who sends each (clauses 5.4 and
 * 5.5) and the access mode it belongs to; a message whose Configuration Set does not match its tag is discarded (5.5).
 */
#define URDOS_UI_MESSAGE_TABLE(X)                                                  \
    X(0xC0u, UIO_PULL_REQUEST, true, URDOS_UI_MODE_PULL)                           \
    X(0xC1u, UIO_ADMINISTRATION, true, URDOS_UI_MODE_ADMINISTRATION)               \
    X(0xC2u, GO_PULL_RESPONSE, false, URDOS_UI_MODE_PULL)                          \
    X(0xC3u, GO_PUSH, false, URDOS_UI_MODE_PUSH)                                   \
    X(0xC4u, GO_ADMINISTRATION, false, URDOS_UI_MODE_ADMINISTRATION)

#define URDOS_UI_MESSAGE_ENUM(tag, name, from_interpreter, mode) URDOS_UI_MSG_##name = (tag),
enum { URDOS_UI_MESSAGE_TABLE(URDOS_UI_MESSAGE_ENUM) };
#undef URDOS_UI_MESSAGE_ENUM

typedef enum {
    URDOS_UI_KIND_31113 = 1,      /* "Reserved for data structures in TS 31.113": '01' to '3F' */
    URDOS_UI_KIND_STRUCTURE,      /* a data structure of TS 31.114 */
    URDOS_UI_KIND_STRUCTURE_RFU,  /* "RFU for data structures specified in the present document" */
    URDOS_UI_KIND_ADM,            /* the ADM Request and Response */
    URDOS_UI_KIND_COMMAND,        /* an administration command of clause 6.1.2 */
    URDOS_UI_KIND_COMMAND_RFU,    /* "RFU for commands specified in the present document" */
    URDOS_UI_KIND_NONE            /* '00': no tag of the table */
} urdos_ui_tlv_kind;

/*
 * X(first, last, name, kind, attributes): clause 7.2's UI-TLV tags whole, 25 rows and '00'; `attributes` where the table
 * gives the form with b8 set ('60' / 'E0').
 */
#define URDOS_UI_TLV_TABLE(X)                                                                 \
    X(0x00u, 0x00u, NONE, URDOS_UI_KIND_NONE, false)                                           \
    X(0x01u, 0x3Fu, TS31113, URDOS_UI_KIND_31113, false)                                       \
    X(0x40u, 0x40u, REQUEST_ID, URDOS_UI_KIND_STRUCTURE, false)                                \
    X(0x41u, 0x41u, ADDITIONAL_INFORMATION, URDOS_UI_KIND_STRUCTURE, false)                    \
    X(0x42u, 0x42u, TAR_VALUE, URDOS_UI_KIND_STRUCTURE, false)                                 \
    X(0x43u, 0x43u, ICON_IDENTIFIER, URDOS_UI_KIND_STRUCTURE, false)                           \
    X(0x44u, 0x44u, PARAMETER_LIST, URDOS_UI_KIND_STRUCTURE, false)                            \
    X(0x45u, 0x45u, ADM_RESULT, URDOS_UI_KIND_STRUCTURE, false)                                \
    X(0x46u, 0x46u, PLUG_IN_INSTALLATION_DATA, URDOS_UI_KIND_STRUCTURE, false)                 \
    X(0x47u, 0x5Fu, STRUCTURE_RFU, URDOS_UI_KIND_STRUCTURE_RFU, false)                         \
    X(0x60u, 0x60u, ADM_REQUEST, URDOS_UI_KIND_ADM, true)                                      \
    X(0x61u, 0x61u, ADM_RESPONSE, URDOS_UI_KIND_ADM, false)                                    \
    X(0x62u, 0x62u, INSTALL_PAGE, URDOS_UI_KIND_COMMAND, true)                                 \
    X(0x63u, 0x63u, REMOVE_PAGE, URDOS_UI_KIND_COMMAND, true)                                  \
    X(0x64u, 0x64u, CONFIGURE_ENTERING_MENU_TITLE, URDOS_UI_KIND_COMMAND, false)               \
    X(0x65u, 0x65u, CONFIGURE_MENU_TEXT, URDOS_UI_KIND_COMMAND, false)                         \
    X(0x66u, 0x66u, REMOVE_MENU_TEXT, URDOS_UI_KIND_COMMAND, false)                            \
    X(0x67u, 0x67u, INSTALL_EVENT, URDOS_UI_KIND_COMMAND, false)                               \
    X(0x68u, 0x68u, REMOVE_EVENT, URDOS_UI_KIND_COMMAND, false)                                \
    X(0x69u, 0x69u, MODIFY_ENVIRONMENT_VARIABLE, URDOS_UI_KIND_COMMAND, false)                 \
    X(0x6Au, 0x6Au, MODIFY_WAIT_STATE_MESSAGE, URDOS_UI_KIND_COMMAND, false)                   \
    X(0x6Bu, 0x6Bu, MODIFY_CONFIGURATION_DATA, URDOS_UI_KIND_COMMAND, false)                   \
    X(0x6Cu, 0x6Cu, MODIFY_BEARER_DATA, URDOS_UI_KIND_COMMAND, false)                          \
    X(0x6Du, 0x6Du, INSTALL_PLUG_IN, URDOS_UI_KIND_COMMAND, false)                             \
    X(0x6Eu, 0x6Eu, REMOVE_PLUG_IN, URDOS_UI_KIND_COMMAND, false)                              \
    X(0x6Fu, 0x7Fu, COMMAND_RFU, URDOS_UI_KIND_COMMAND_RFU, false)

#define URDOS_UI_TLV_ENUM(first, last, name, kind, attributes) URDOS_UI_TLV_##name = (first),
enum { URDOS_UI_TLV_TABLE(URDOS_UI_TLV_ENUM) };
#undef URDOS_UI_TLV_ENUM

urdos_ui_tlv_kind urdos_ui_tlv_kind_of(uint8_t tag);
bool urdos_ui_tlv_takes_attributes(uint8_t tag);

/*
 * X(code, name, additional): clause 6.3's error coding whole, 11 rows; `additional` the octets of additional information an
 * ADM Result carries with it (2: "Memory available binary coded in 2 bytes" for '6F20'; '0000' carries a command's own).
 */
#define URDOS_UI_ADM_ERROR_TABLE(X)                         \
    X(0x0000u, ADM_NO_ERROR, 0u)                            \
    X(0x6F03u, ADM_MEMORY_MANAGEMENT, 0u)                   \
    X(0x6F04u, ADM_SECURITY_PROBLEM, 0u)                    \
    X(0x6F05u, ADM_REFERENCE_TO_UNDEFINED, 0u)              \
    X(0x6F0Au, ADM_COMMAND_NOT_ALLOWED, 0u)                 \
    X(0x6F0Bu, ADM_MODIFY_NOT_ALLOWED, 0u)                  \
    X(0x6F20u, ADM_NOT_ENOUGH_MEMORY, 2u)                   \
    X(0x6F21u, ADM_COMMAND_NOT_KNOWN, 0u)                   \
    X(0x6F22u, ADM_CONFIGURATION_NOT_AVAILABLE, 0u)         \
    X(0x6F23u, ADM_BAD_TAR, 0u)                             \
    X(0x6F24u, ADM_NCI_IN_USE, 0u)

#define URDOS_UI_ADM_ERROR_ENUM(code, name, additional) URDOS_UI_##name = (code),
enum { URDOS_UI_ADM_ERROR_TABLE(URDOS_UI_ADM_ERROR_ENUM) };
#undef URDOS_UI_ADM_ERROR_ENUM

bool urdos_ui_adm_error_known(uint16_t code);

/* A bit per access mode, for the parameter table below. */
#define URDOS_UI_IN_PULL 0x01u
#define URDOS_UI_IN_PUSH 0x02u
#define URDOS_UI_IN_ADMINISTRATION 0x04u

/*
 * X(index, name, sets): the configuration parameters of clause 6.1.2.10.3 whole ('01' to '0A'), each with the Configuration
 * Sets Table 5.2 gives it ("--" denotes entries not applicable). The rows of Table 5.2 that no parameter carries (the
 * administration command list, the two modification lists) are the Administration Configurations' and are not modified
 * by any command (clause 5.3.1.1.11). '00' and '0B' to 'BF' are not configuration parameters; 'C0' to 'FF' are proprietary
 * (clause 6.1.2.10.3).
 */
#define URDOS_UI_PARAMETER_TABLE(X)                                                                         \
    X(0x01u, COUNTER_TERMINATED, URDOS_UI_IN_PULL | URDOS_UI_IN_PUSH | URDOS_UI_IN_ADMINISTRATION)          \
    X(0x02u, COUNTER_ORIGINATED, URDOS_UI_IN_PULL | URDOS_UI_IN_ADMINISTRATION)                             \
    X(0x03u, KIC_KEYS, URDOS_UI_IN_PULL | URDOS_UI_IN_PUSH | URDOS_UI_IN_ADMINISTRATION)                    \
    X(0x04u, KID_KEYS, URDOS_UI_IN_PULL | URDOS_UI_IN_PUSH | URDOS_UI_IN_ADMINISTRATION)                    \
    X(0x05u, ORIGINATED_SECURITY, URDOS_UI_IN_PULL | URDOS_UI_IN_ADMINISTRATION)                            \
    X(0x06u, TERMINATED_LIST, URDOS_UI_IN_PULL | URDOS_UI_IN_PUSH | URDOS_UI_IN_ADMINISTRATION)             \
    X(0x07u, USAT_COMMAND_LIST, URDOS_UI_IN_PULL | URDOS_UI_IN_PUSH)                                        \
    X(0x08u, BYTE_CODE_LIST, URDOS_UI_IN_PULL | URDOS_UI_IN_PUSH)                                           \
    X(0x09u, LINKED_PULL_TAR, URDOS_UI_IN_PUSH)                                                             \
    X(0x0Au, BEARER_DATA_SET, URDOS_UI_IN_PULL | URDOS_UI_IN_ADMINISTRATION)

#define URDOS_UI_PARAMETER_ENUM(index, name, sets) URDOS_UI_PARAM_##name = (index),
enum { URDOS_UI_PARAMETER_TABLE(URDOS_UI_PARAMETER_ENUM) };
#undef URDOS_UI_PARAMETER_ENUM

/* The Configuration Sets a parameter index applies to (URDOS_UI_IN_*); 0 for an index that is no configuration parameter. */
uint8_t urdos_ui_parameter_sets(uint8_t index);

/* A BER length of 1 to 3 octets at `*at` (clause 5's rule, which TS 31.114 v8.0.0 clause 4 takes for its BER-TLVs too). */
bool urdos_ui_length_read(const uint8_t *buf, uint16_t len, uint16_t *at, uint16_t *out);

/* ---- TS 31.114 v8.0.0 Table 5.2: a configuration as the store keeps it -------------------------- */

/*
 * X(name, parameter, sets, octets): Table 5.2 whole, its 14 rows in its order, each with the parameter index of clause
 * 6.1.2.10.3 that carries it (0: none, the row is not set by Modify Configuration Data), the Configuration Sets it applies
 * to ("--" denotes entries not applicable) and its octets in the stored record (core/src/usat_store.c). The keys of '03'
 * and '04' are records of their own (URDOS_PLATFORM_UI_KEYS): 0 octets here. The three Administration rows have no coding
 * in the document ("USAT Interpreter command list for administration", "Operational Configuration Modification",
 * "Bearer specific data set Modification"): a UrdOS coding, one bit per ADM command tag '62' to '6E' (b1 of
 * the first octet '62'), one bit per operational TAR (pull 'B2 00 00'-'0F' bits 0-15, push 'B2 00 30'-'3F' bits 16-31,
 * least significant octet first) and one bit per bearer specific data set index '00' to 'FF'. A presence octet leads '05',
 * '09' and '0A'; a count of entries leads '06'.
 */
#define URDOS_UI_CONFIG_TABLE(X)                                                                                   \
    X(TAR_VALUE, 0x00u, URDOS_UI_IN_PULL | URDOS_UI_IN_PUSH | URDOS_UI_IN_ADMINISTRATION, 1u)                       \
    X(COUNTER_TERMINATED, 0x01u, URDOS_UI_IN_PULL | URDOS_UI_IN_PUSH | URDOS_UI_IN_ADMINISTRATION, 5u)              \
    X(COUNTER_ORIGINATED, 0x02u, URDOS_UI_IN_PULL | URDOS_UI_IN_ADMINISTRATION, 5u)                                 \
    X(KIC_KEYS, 0x03u, URDOS_UI_IN_PULL | URDOS_UI_IN_PUSH | URDOS_UI_IN_ADMINISTRATION, 0u)                        \
    X(KID_KEYS, 0x04u, URDOS_UI_IN_PULL | URDOS_UI_IN_PUSH | URDOS_UI_IN_ADMINISTRATION, 0u)                        \
    X(ORIGINATED_SECURITY, 0x05u, URDOS_UI_IN_PULL | URDOS_UI_IN_ADMINISTRATION, 5u)                                \
    X(TERMINATED_LIST, 0x06u, URDOS_UI_IN_PULL | URDOS_UI_IN_PUSH | URDOS_UI_IN_ADMINISTRATION, 49u)                \
    X(USAT_COMMAND_LIST, 0x07u, URDOS_UI_IN_PULL | URDOS_UI_IN_PUSH, 32u)                                           \
    X(BYTE_CODE_LIST, 0x08u, URDOS_UI_IN_PULL | URDOS_UI_IN_PUSH, 4u)                                               \
    X(ADMINISTRATION_COMMANDS, 0x00u, URDOS_UI_IN_ADMINISTRATION, 2u)                                               \
    X(CONFIGURATION_MODIFICATION, 0x00u, URDOS_UI_IN_ADMINISTRATION, 4u)                                            \
    X(BEARER_MODIFICATION, 0x00u, URDOS_UI_IN_ADMINISTRATION, 32u)                                                  \
    X(LINKED_PULL_TAR, 0x09u, URDOS_UI_IN_PUSH, 2u)                                                                 \
    X(BEARER_REFERENCE, 0x0Au, URDOS_UI_IN_PULL | URDOS_UI_IN_ADMINISTRATION, 2u)

/* The rows by number, and their offsets in the record (each row after the one before). */
typedef enum {
#define URDOS_UI_CONFIG_ROW(name, parameter, sets, octets) URDOS_UI_ROW_##name,
    URDOS_UI_CONFIG_TABLE(URDOS_UI_CONFIG_ROW)
#undef URDOS_UI_CONFIG_ROW
    URDOS_UI_ROW_COUNT
} urdos_ui_config_row;

#define URDOS_UI_CONFIG_OCTETS_OF(name, parameter, sets, octets) +(octets)
#define URDOS_UI_CONFIG_OCTETS (0u URDOS_UI_CONFIG_TABLE(URDOS_UI_CONFIG_OCTETS_OF))

/* The sets a row applies to (URDOS_UI_IN_*), its parameter index, its octets and offset in the record. */
uint8_t urdos_ui_row_sets(urdos_ui_config_row row);
uint8_t urdos_ui_row_parameter(urdos_ui_config_row row);
uint8_t urdos_ui_row_octets(urdos_ui_config_row row);
uint16_t urdos_ui_row_offset(urdos_ui_config_row row);

/* The set bit (URDOS_UI_IN_*) of an access mode; 0 for RFU or none. */
uint8_t urdos_ui_set_of(urdos_ui_mode mode);

/* Clause 6.1.2.10.3.6: "The number of list entries is limited to 16." Clause 5.3.1.1.4/5: up to 16 keys of each, indexes 0-15. */
#define URDOS_UI_TERMINATED_ENTRIES_MAX 16u
#define URDOS_UI_KEY_INDEXES 16u
/* Clause 6.1.2.10.3.7: the USAT command list, 1 to 32 octets; clause 6.1.2.10.3.8: the byte code list, 1 to 4. */
#define URDOS_UI_COMMAND_LIST_MAX 32u
#define URDOS_UI_BYTE_CODE_LIST_MAX 4u
/* Clause 6.1.2.11.4: the SMS access data of parameter '0B', '1C' octets: TP-DA 12, TS-SC address 12, PID, DCS, VP, first octet. */
#define URDOS_UI_PARAM_SMS_ACCESS_DATA 0x0Bu
#define URDOS_UI_SMS_ACCESS_OCTETS 0x1Cu
/* Clause 6.1.2.11.1: the type of bearer '00' SMS-PP; '01'-'7F' RFU, '80'-'FF' proprietary. */
#define URDOS_UI_BEARER_SMS_PP 0x00u
/* Clause 6.1.2.6.2: the event 'A0', USAT Interpreter initialisation; 'A1'-'AF' RFU. */
#define URDOS_UI_EVENT_INITIALISATION 0xA0u

/*
 * The interpreter's store (core/src/usat_store.c): four platform items (URDOS_PLATFORM_UI_*, '7034' to
 * '7037'), each a version octet and records of a kind, a key and a value. The bounds are the issuer's choice
 * (TS 31.114 v8.0.0 clauses 5.1, 5.3.1.1.4, 6.1.2.1: "up to the card issuer", "up to issuer of the USAT
 * Interpreter"): at most 8 configurations of the three sets together, 16 keys of all of them, 1024 octets of
 * the other data (issuer variables, bearer specific data sets, texts, menu entries, events, plug-ins), a page
 * pool of 2048 octets. Each item is read and written whole through RAM of the card session (urdos_ui_octets,
 * which the port gives): the configurations, data and pages through `ui_item`, the keys through `ui_keys`.
 */
#define URDOS_UI_CONFIGS_MAX 8u
#define URDOS_UI_KEYS_MAX 16u
#define URDOS_UI_KEY_MAX 32u
/* A record: kind, key length, the key, the value's length in two octets, the value. */
#define URDOS_UI_RECORD_HEAD 4u
#define URDOS_UI_CONFIGS_MOST (1u + URDOS_UI_CONFIGS_MAX * (URDOS_UI_RECORD_HEAD + 1u + URDOS_UI_CONFIG_OCTETS))
#define URDOS_UI_KEYS_MOST (1u + URDOS_UI_KEYS_MAX * (URDOS_UI_RECORD_HEAD + 3u + URDOS_UI_KEY_MAX))
#define URDOS_UI_DATA_MOST 1024u
#define URDOS_UI_PAGES_MOST 2048u
#define URDOS_UI_ITEM_MAX 2048u
/*
 * The UIO message that waits: a UIO Administration message ('C1') of its ADM Response with the Results of the commands
 * that ran, or a UIO Pull Request ('C0'); what one Command Packet the card sends carries of it is the sender's to bound.
 */
#define URDOS_UI_OUTBOX_MAX 240u

/* ---- TS 31.114 v8.0.0 Tables 5.5 and 5.6: a GO message in each state of the interpreter ---------------------------- */

typedef enum {
    URDOS_UI_PUSH_RENDER = 1,               /* "render pushed page" */
    URDOS_UI_PUSH_ASK_USER,                 /* "ask user to execute received Push page" (DISPLAY TEXT '81', Figure 5.4) */
    URDOS_UI_PUSH_FINALISE_THEN_RENDER,     /* "finalise Administration Message, then execute received Push page" */
    /*
     * "Out of the scope of the present document": the push is kept (one; a newer replaces it) and asked about when the
     * slot is free.
     */
    URDOS_UI_PUSH_KEEP
} urdos_ui_push_handling;

typedef enum {
    URDOS_UI_ADM_EXECUTE = 1,               /* "execute Administration Message" */
    URDOS_UI_ADM_DISCARD                    /* "discard Administration Message without indicating an error" */
} urdos_ui_adm_handling;

/*
 * X(state, push, administration): the seven states of Tables 5.5 and 5.6 whole, in their order, with how each table
 * handles a message in it. An Administration Message is "about to parse administrative code" until its UIO response has
 * gone (core/src/usat_admin.c); "another running application" is the interpreter idle while another owner holds the
 * proactive session.
 */
#define URDOS_UI_STATE_TABLE(X)                                                       \
    X(IDLE, URDOS_UI_PUSH_RENDER, URDOS_UI_ADM_EXECUTE)                               \
    X(BYTE_CODE, URDOS_UI_PUSH_ASK_USER, URDOS_UI_ADM_DISCARD)                        \
    X(RESIDENT_PAGES, URDOS_UI_PUSH_ASK_USER, URDOS_UI_ADM_DISCARD)                   \
    X(WAIT_STATE, URDOS_UI_PUSH_ASK_USER, URDOS_UI_ADM_DISCARD)                       \
    X(TRH, URDOS_UI_PUSH_ASK_USER, URDOS_UI_ADM_DISCARD)                              \
    X(ADMINISTRATION, URDOS_UI_PUSH_FINALISE_THEN_RENDER, URDOS_UI_ADM_DISCARD)       \
    X(OTHER_APPLICATION, URDOS_UI_PUSH_KEEP, URDOS_UI_ADM_DISCARD)

typedef enum {
#define URDOS_UI_STATE_ENUM(name, push, adm) URDOS_UI_STATE_##name,
    URDOS_UI_STATE_TABLE(URDOS_UI_STATE_ENUM)
#undef URDOS_UI_STATE_ENUM
    URDOS_UI_STATE_COUNT
} urdos_ui_state;

urdos_ui_push_handling urdos_ui_push_handling_in(urdos_ui_state state);
urdos_ui_adm_handling urdos_ui_adm_handling_in(urdos_ui_state state);

/* The history list of TS 31.113 v8.0.0 clause 4.6 (core/src/usat_page.c): its entries are in urdos_ui_octets.ui_history. */
typedef struct {
    uint8_t count;                   /* entries in the list */
    uint8_t pointer;                 /* the entry the anchor reference pointer points to; 0 with none */
} urdos_ui_history;

/*
 * The interpreter's RAM of the card session: urdos_ota carries it (core/include/urdos/ota.h), so that card.c's copy around
 * each command takes it back with a command that does not hold, and a card reset clears it ("The Current Gateway Address
 * is set to "none" ... after a reset", TS 31.114 v8.0.0 clause 5.4.1.3). The UIO message that waits is in
 * urdos_ui_octets.ui_outbox, `outbox_len` octets of it.
 */
typedef struct {
    uint8_t state;            /* urdos_ui_state, the interpreter's own (never OTHER_APPLICATION) */
    /* The current configuration of the Operational Pull set (clause 5.3.1.2), the low octet of its TAR. */
    bool current;
    uint8_t current_tar;
    /* The configuration of the last received Operational Push message (clause 5.3.1.3). */
    bool pushed;
    uint8_t push_tar;
    /* Wait state: the RequestID of the UIO Pull Request that asked for an answer (clause 5.4.1.2). */
    bool waiting;
    uint8_t request_id;
    /* An ADM Request's attributes asked for a refresh (clause 6.1.1): owed once the request is done. */
    bool menu_refresh_due;
    bool events_refresh_due;
    /* The UIO message that waits to be sent: its BER-TLV tag ('C0' or 'C1') and the configuration it goes under. */
    uint8_t outbox_tag;
    uint8_t outbox_tar;
    uint16_t outbox_len;
    /* What became of the last GO message (urdos/usat_admin.h urdos_ui_go_outcome) and, for a push, Table 5.5's handling. */
    uint8_t last_outcome;
    uint8_t last_push;
    /*
     * The machine (core/src/usat_page.c, usat_vars.c, usat_machine.c): the current page's octets in
     * urdos_ui_octets.ui_page (0: none), the temporary area's in ui_temp, the OTP the kept variables wait under in
     * ui_otp, the history list, the error code of the last byte code (variable '05', TS 31.113 v8.0.0 clause 12.1).
     */
    uint16_t page_len;
    uint16_t temp_len;
    uint8_t otp_len;
    urdos_ui_history history;
    uint16_t error;
    /*
     * Where the machine stands (urdos/usat_machine.h): what its command in the proactive slot is for, what its next turn does,
     * the navigation unit and the next byte code, the byte code that issued the last command (system action '03'), a single
     * byte code action being run, a general result or exception waiting for its actions, the item chosen by a SELECT ITEM.
     */
    uint8_t await;
    uint8_t pending;
    uint8_t resume;
    uint16_t unit_at;
    uint16_t pc;
    uint16_t cmd_pc;
    uint16_t act_at;
    uint8_t gr;
    bool gr_exception;
    uint8_t item;
    /* A page received (GO Pull Response or GO Push value) in urdos_ui_octets.ui_incoming, `incoming_len` octets of it. */
    uint16_t incoming_len;
    uint8_t incoming_kind;
    /* Events that came while the interpreter was not idle (TS 31.113 v8.0.0 clause 4.4), in their order. */
    uint8_t events[4];
    uint8_t event_count;
    /* The wait state's DISPLAY TEXT so far; what became of the last UIO Pull Request (urdos/usat_machine.h URDOS_UI_SENT_*). */
    uint8_t waits;
    uint8_t sent;
    /* The wait state's text: an Inline Value TLV of the current page at `wait_text_at` (0: the default text). */
    uint16_t wait_text_at;
    /* The Current Gateway Address (TS 31.114 v8.0.0 clause 5.4.1.3; "none" after a reset), in ui_gateway. */
    bool gateway_set;
    uint8_t gateway_len;
    /* The anchor a page asked for by a Submit is rendered at (ui_target), and the Submit TLV that fetched the page (ui_submit). */
    uint8_t target_len;
    uint8_t submit_len;
    /* The current page is a resident page (TS 31.114 v8.0.0 clause 6.1.2.1.2's access attribute is checked against others). */
    bool resident;
    /*
     * The reverse Proof of Receipt (TS 31.114 v8.0.0 clause 5.2, "Support of PoR in the
     * other direction is optional"): the last UIO message whose SPI2 asked for one, its
     * security, TAR and counter; the status of the Response Packet that came for it.
     */
    /*
     * The configuration whose USAT command and byte code lists apply to the current page (TS 31.114 v8.0.0 clauses
     * 5.3.1.1.8, 5.3.1.1.9: "a page linked to the configuration"): a resident page's link, a pulled page's current
     * configuration, a pushed page's push configuration.
     */
    bool filter_set;
    uint8_t filter_tar;
    bool por_waiting;
    bool por_received;
    uint8_t por_status;
    uint8_t por_spi2;
    uint8_t por_kic;
    uint8_t por_kid;
    uint8_t por_tar;
    uint8_t por_counter[5];
    /*
     * A plug-in running (core/src/usat_plugin.c): its Execute Native Command at `plug_at` (a single
     * byte code action when `plug_action`), its NCI, where it stands, the key and PIN records it
     * took, what it holds of the user's entries (in urdos_ui_octets.ui_plugin_entry and
     * ui_plugin_new) and of its arguments (ui_plugin_args), the general result of its last command.
     */
    uint16_t plug_at;
    bool plug_action;
    uint8_t plug_step;
    uint16_t plug_nci;
    uint8_t plug_key;
    uint8_t plug_pin;
    uint8_t plug_flags;
    uint16_t plug_args_len;
    uint8_t plug_entry_len;
    uint8_t plug_new_len;
    uint8_t plug_gr;
    /*
     * Row A227: the card session's initialisation done (the first TERMINAL PROFILE: event 'A0' "Issued
     * once per initialisation", TS 31.114 v8.0.0 clause 6.1.2.6), and what it published to the toolkit runtime then or at
     * an ADM Request's refresh (clause 6.1.1): the events of clause 6.1.2.6's records (bit n, event n), the menu entries
     * (urdos_ui_octets.ui_menu, `menu_count` of them).
     */
    bool initialised;
    uint8_t menu_count;
    uint64_t published_events;
} urdos_ui_session;

#endif
