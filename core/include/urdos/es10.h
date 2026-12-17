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
 * UrdOS: what the ES10 codecs share, and nothing else. The codecs are urdos/es10_info.h (the eUICC's own data and the
 * table of every function), urdos/es10_profile.h (profiles, notifications, the Profile Installation Result) and
 * urdos/es10_rsp.h (the RSP session and the bound profile package); the eIM codec (urdos/eim_codec.h) keeps its own
 * names and status and takes its octets and the bounds of the common types from here.
 *
 * Here: which document's form of a function, what a decoder says of a request, octets that are somewhere else, the
 * value of a BIT STRING with named bits, each bound of the module's common types once (SGP.22 v2.7 clause 2.4a.1.0),
 * and ErrorReason, which two of the codecs name. The readers and writers of the single types are in urdos/der_out.h.
 */
#ifndef URDOS_ES10_H
#define URDOS_ES10_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/der_out.h"

/* Which document's form of a function: the tag, and the members and values its type has there. */
typedef enum {
    URDOS_ES10_SGP22 = 0, /* SGP.22 v2.7 clause 5.7 */
    URDOS_ES10_SGP32      /* SGP.32 v1.3 clauses 5.8 and 5.9 */
} urdos_es10_form;

/*
 * What a decoder says of a request. One enumeration for the three codecs; each member keeps the meaning of the codec
 * that returns it, and no decoder returns a member of another codec. The transport's answers are those of SGP.22 v2.7
 * clause 5.7.2: '6A 80' for "an incorrect/invalid data field encoding (i.e. not a DER data object)", and "All function
 * specific errors SHALL be indicated in the response data field". The first three keep the numbers 0, 1 and 2: the
 * vectors of the RSP session's codec (tests/vectors/es10_rsp.inc) have their verdicts as these numbers.
 */
typedef enum {
    /* Every decoder: the request is a value of its type, and what it says is handed out. */
    URDOS_ES10_FINE = 0,
    /*
     * The decoders of urdos/es10_info.h (urdos_es10_request_tag with them) and of urdos/es10_rsp.h, which do not tell
     * the two apart: not DER, or DER and not a value of the type. The card answers '6A 80'. The three requests of ES8+
     * come inside the bound profile package ('BF23', 'BF24', 'BF26'), where no status word answers a request: what the
     * Profile Installation Result says of one that is BAD is the session's to choose.
     */
    URDOS_ES10_BAD = 1,
    /*
     * urdos_es10_authenticate_request_decode alone: DER and the type, with an alternative of CtxParams1 that this
     * version does not have (SGP.22 v2.7 clause 5.7.13: "New contextual data objects MAY be defined for
     * extensibility"). The codec has no result for it; the session has.
     */
    URDOS_ES10_UNKNOWN = 2,
    /*
     * urdos_es10_eid_request alone: a tag list of the right shape that does not ask for '5A'. The card answers "an
     * error status word" (SGP.22 v2.7 clause 5.7.20), which the clause does not name.
     */
    URDOS_ES10_TAG_LIST,
    /*
     * The decoders of urdos/es10_profile.h, which tell the two apart so that the command layer maps them in one place.
     * NOT_DER: not DER, or cut, or octets behind the request. NOT_TYPE: DER, and no value of the request's type. The
     * card answers '6A 80' to both. Not so for the metadata of a bound profile package (urdos_es10_metadata_decode),
     * where both are errorReason incorrectInputValues of the Profile Installation Result.
     */
    URDOS_ES10_NOT_DER,
    URDOS_ES10_NOT_TYPE,
    /*
     * urdos_es10_profiles_decode, urdos_es10_remove_decode and urdos_es10_metadata_decode: a value of the type that
     * the function answers with a result code of its own, which is in `result` of what the decoder hands out. The card
     * answers the function's response with that code (the metadata: the Profile Installation Result with it).
     */
    URDOS_ES10_RESULT
} urdos_es10_status;

/*
 * Octets that are somewhere else: in a request, or in what the caller keeps for a response. `data` is NULL only for a
 * member that is not there; a member that is there with no octets has a place and a length of zero.
 */
typedef struct urdos_es10_octets {
    const uint8_t *data;
    size_t length;
} urdos_es10_octets;

/*
 * The value of a BIT STRING with named bits, as the one writer takes it (urdos_der_out_bits): bit 0 is the top bit of
 * the first octet (ITU-T X.690 (02/2021) clause 8.6.2.1), `count` bits are looked at. The encoder leaves the trailing 0
 * bits out (clause 11.2.2), so a table of a fixed size can be handed in as it is.
 */
typedef urdos_der_bits urdos_es10_bits;

/* ---- the bounds of the module's common types (SGP.22 v2.7 clause 2.4a.1.0), each once ---- */

/* VersionType ::= OCTET STRING(SIZE(3)): major, minor, revision. */
#define URDOS_ES10_VERSION 3u
/* Octet16: the EID, the eUICC's and the server's challenge. */
#define URDOS_ES10_OCTET16 16u
/* TransactionId ::= OCTET STRING (SIZE(1..16)). */
#define URDOS_ES10_TRANSACTION_ID_MAX 16u
/* Iccid ::= [APPLICATION 26] OCTET STRING (SIZE(10)). */
#define URDOS_ES10_ICCID 10u
/* OctetTo16: an AID (isdpAid, SGP.22 v2.7 clause 5.7.15). */
#define URDOS_ES10_AID_MAX 16u
/* mccMnc of an OperatorId (SGP.22 v2.7 clause 2.4a.1.2). */
#define URDOS_ES10_MCC_MNC 3u
/* DpProprietaryData: "maximum size including tag and length field: 128 bytes" (SGP.22 v2.7 clause 5.5.2). */
#define URDOS_ES10_DP_PROPRIETARY_DATA_MAX 128u

/*
 * ---- ErrorReason (SGP.22 v2.7 clause 2.5.6) ----
 *
 * What a request of ES8+ fails with, for the Profile Installation Result. The codec of that result has the tables that
 * are made of it (urdos/es10_profile.h: urdos_es10_pir_authorised, urdos_es10_pir_temporary, Table 4b); the RSP
 * session's codec hands out the values a decode of its own finds (urdos/es10_rsp.h: `reason`).
 */

/* The five ES8+ functions that are the columns of Table 4a. */
enum {
    URDOS_ES10_4A_INITIALISE = 0x01,
    URDOS_ES10_4A_CONFIGURE = 0x02,
    URDOS_ES10_4A_METADATA = 0x04,
    URDOS_ES10_4A_REPLACE = 0x08,
    URDOS_ES10_4A_LOAD = 0x10,
    URDOS_ES10_4A_EVERY = 0x1F
};

/*
 * X(value, name, the functions Table 4a authorises it for, temporary): ErrorReason whole (18 values; "values 16 to 30
 * are reserved") with Table 4a "Authorised combinations of ES8+ Errors", one row for each, and the two reasons the
 * SM-DP+ may treat as temporary (clause 2.5.6.1).
 */
#define URDOS_ES10_ERROR_REASONS(X)                                                                                        \
    X(1u, INCORRECT_INPUT_VALUES, URDOS_ES10_4A_EVERY, false)                                                              \
    X(2u, INVALID_SIGNATURE, URDOS_ES10_4A_INITIALISE, false)                                                              \
    X(3u, INVALID_TRANSACTION_ID, URDOS_ES10_4A_INITIALISE, false)                                                         \
    X(4u, UNSUPPORTED_CRT_VALUES, URDOS_ES10_4A_INITIALISE, false)                                                         \
    X(5u, UNSUPPORTED_REMOTE_OPERATION_TYPE, URDOS_ES10_4A_INITIALISE, false)                                              \
    X(6u, UNSUPPORTED_PROFILE_CLASS, URDOS_ES10_4A_METADATA, false)                                                        \
    X(7u, SCP03T_STRUCTURE_ERROR, URDOS_ES10_4A_CONFIGURE | URDOS_ES10_4A_METADATA | URDOS_ES10_4A_REPLACE | URDOS_ES10_4A_LOAD, false) \
    X(8u, SCP03T_SECURITY_ERROR, URDOS_ES10_4A_CONFIGURE | URDOS_ES10_4A_METADATA | URDOS_ES10_4A_REPLACE | URDOS_ES10_4A_LOAD, false)  \
    X(9u, ICCID_ALREADY_EXISTS, URDOS_ES10_4A_METADATA, false)                                                             \
    X(10u, INSUFFICIENT_MEMORY, URDOS_ES10_4A_CONFIGURE | URDOS_ES10_4A_METADATA | URDOS_ES10_4A_LOAD, true)               \
    X(11u, INTERRUPTION, URDOS_ES10_4A_EVERY, true)                                                                        \
    X(12u, PE_PROCESSING_ERROR, URDOS_ES10_4A_LOAD, false)                                                                 \
    X(13u, DATA_MISMATCH, URDOS_ES10_4A_LOAD, false)                                                                       \
    X(14u, INVALID_NAA_KEY, URDOS_ES10_4A_LOAD, false)                                                                     \
    X(15u, PPR_NOT_ALLOWED, URDOS_ES10_4A_METADATA, false)                                                                 \
    X(31u, INSUFFICIENT_MINIMUM_SECURITY_LEVEL, URDOS_ES10_4A_LOAD, false)                                                 \
    X(32u, SERVER_ADDRESS_ABSENT_IN_ALLOW_LIST, URDOS_ES10_4A_LOAD, false)                                                 \
    X(127u, UNKNOWN_ERROR, URDOS_ES10_4A_EVERY, false)

enum {
#define URDOS_ES10_REASON_NAME(value, name, functions, temporary) URDOS_ES10_REASON_##name = (value),
    URDOS_ES10_ERROR_REASONS(URDOS_ES10_REASON_NAME)
#undef URDOS_ES10_REASON_NAME
};
/*
 * A347: two ErrorReason values of SGP.22 v3.1 clause 2.5.6 (page 52) beside v2.7's table, a v3 peer's alone, Table 4a's
 * Store Metadata column (page 53): lprNotSupported(23), unknownTlvInMetadata(26). 17 to 22 are urdos/enterprise.h's.
 */
#define URDOS_ES10_REASON_LPR_NOT_SUPPORTED 23u
#define URDOS_ES10_REASON_UNKNOWN_TLV_IN_METADATA 26u
/* No value of ErrorReason: the request of ES8+ fails with none. */
#define URDOS_ES10_REASON_NONE 0u

#endif
