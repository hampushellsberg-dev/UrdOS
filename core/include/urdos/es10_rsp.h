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
 * UrdOS: the ES10 codec of the RSP session, card side. The messages of a profile download as the eUICC sees them:
 * AuthenticateServer, PrepareDownload, CancelSession (SGP.22 v2.7 clauses 5.7.13, 5.7.5, 5.7.14; SGP.32 v1.3 clauses
 * 5.9.6, 5.9.7, 5.9.9 have them unchanged), the bound profile package as the terminal cuts it into STORE DATA commands
 * (clauses 2.5.4, 2.5.5, 5.7.6) and the requests of ES8+ that are not profile elements (clauses 5.5.1, 5.5.2, 5.5.4).
 *
 * A request is decoded, a response encoded, nothing else: no state, no file, no key, no signature made or verified.
 * What a request says comes out in a struct whose pointers lead into the request's own octets; what a response is made
 * of goes in the same way. The module is RSPDefinitions of SGP.22 v2.7 (AUTOMATIC TAGS, EXTENSIBILITY IMPLIED, clause
 * 2.4a), read through the tree's one DER walker and written by its one DER writer (urdos/der_out.h).
 *
 * A member the module does not have is passed over where the module is extensible, behind the last member of a
 * SEQUENCE, and the request says so (`extended`): clause 2.4a frees the eUICC from that requirement, so the session may
 * refuse what was passed over. Anywhere else such a member makes the request not the type.
 */
#ifndef URDOS_ES10_RSP_H
#define URDOS_ES10_RSP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/der_out.h"
#include "urdos/es10.h"

/*
 * What a decoder of this file says of a request (urdos_es10_status): URDOS_ES10_FINE; URDOS_ES10_BAD, not DER or not the
 * type, to which the transport answers '6A 80' (SGP.22 v2.7 clause 5.7.2); and from AuthenticateServer alone
 * URDOS_ES10_UNKNOWN, DER and the type with an alternative of CtxParams1 that this version does not have.
 */

/* The bounds of the module beside those of urdos/es10.h (SGP.22 v2.7 clause 2.4a.1.0). */
#define URDOS_ES10_CHALLENGE URDOS_ES10_OCTET16 /* euiccChallenge and serverChallenge are an Octet16 each */
#define URDOS_ES10_HASH 32u               /* Octet32 */
#define URDOS_ES10_TAC 4u                 /* Octet4, clause 4.2 */
#define URDOS_ES10_IMEI 8u                /* Octet8, clause 4.2 */
#define URDOS_ES10_HOST_ID_MAX 16u        /* OctetTo16, clause 5.5.1 */
/* A signature is as long as the caller says, up to this, the most its place is made for. This file's choice, no
 * clause's; the signatures of the 256-bit curves of clause 2.6.7.1 that pySim's SM-DP+ writes are 64 octets. */
#define URDOS_ES10_SIGNATURE_MAX 132u

/*
 * ---- the enumerations, whole ----
 * X(NAME, value); tests/test_es10_rsp.c walks each against the list tools/vectors/es10_rsp.py transcribed.
 */
/* AuthenticateErrorCode, SGP.22 v2.7 clause 5.7.13. */
#define URDOS_ES10_AUTHENTICATE_ERRORS(X) \
    X(INVALID_CERTIFICATE, 1)             \
    X(INVALID_SIGNATURE, 2)               \
    X(UNSUPPORTED_CURVE, 3)               \
    X(NO_SESSION_CONTEXT, 4)              \
    X(INVALID_OID, 5)                     \
    X(EUICC_CHALLENGE_MISMATCH, 6)        \
    X(CI_PK_UNKNOWN, 7)                   \
    X(UNDEFINED_ERROR, 127)
/* DownloadErrorCode, clause 5.7.5. */
#define URDOS_ES10_DOWNLOAD_ERRORS(X) \
    X(INVALID_CERTIFICATE, 1)         \
    X(INVALID_SIGNATURE, 2)           \
    X(UNSUPPORTED_CURVE, 3)           \
    X(NO_SESSION_CONTEXT, 4)          \
    X(INVALID_TRANSACTION_ID, 5)      \
    X(UNDEFINED_ERROR, 127)
/* CancelSessionReason, clause 5.7.14. SGP.32 v1.3 clause 5.9.9: an IPA does not use the first three. */
#define URDOS_ES10_CANCEL_REASONS(X) \
    X(END_USER_REJECTION, 0)         \
    X(POSTPONED, 1)                  \
    X(TIMEOUT, 2)                    \
    X(PPR_NOT_ALLOWED, 3)            \
    X(METADATA_MISMATCH, 4)          \
    X(LOAD_BPP_EXECUTION_ERROR, 5)   \
    X(UNDEFINED_REASON, 127)
/* cancelSessionResponseError, clause 5.7.14. */
#define URDOS_ES10_CANCEL_ERRORS(X) \
    X(INVALID_TRANSACTION_ID, 5)    \
    X(UNDEFINED_ERROR, 127)
/* LoadCRLResponseError, SGP.22 v2.7 clause 5.7.12 (page 212), whole: the library's text, which has 5 and 6 where pySim's rsp.asn has not. */
#define URDOS_ES10_LOAD_CRL_ERRORS(X)  \
    X(INVALID_SIGNATURE, 1)            \
    X(INVALID_CRL_FORMAT, 2)           \
    X(NOT_ENOUGH_MEMORY_SPACE, 3)      \
    X(VERIFICATION_KEY_NOT_FOUND, 4)   \
    X(FRESHER_CRL_ALREADY_LOADED, 5)   \
    X(BASE_CRL_MISSING, 6)             \
    X(UNDEFINED_ERROR, 127)

typedef enum {
#define X(NAME, VALUE) URDOS_ES10_AUTHENTICATE_##NAME = VALUE,
    URDOS_ES10_AUTHENTICATE_ERRORS(X)
#undef X
} urdos_es10_authenticate_error;

typedef enum {
#define X(NAME, VALUE) URDOS_ES10_DOWNLOAD_##NAME = VALUE,
    URDOS_ES10_DOWNLOAD_ERRORS(X)
#undef X
} urdos_es10_download_error;

typedef enum {
#define X(NAME, VALUE) URDOS_ES10_CANCEL_##NAME = VALUE,
    URDOS_ES10_CANCEL_REASONS(X)
#undef X
} urdos_es10_cancel_reason;

typedef enum {
#define X(NAME, VALUE) URDOS_ES10_CANCEL_ERROR_##NAME = VALUE,
    URDOS_ES10_CANCEL_ERRORS(X)
#undef X
} urdos_es10_cancel_error;

/*
 * What a request of ES8+ fails with, by the clause that names it: a value of ErrorReason (SGP.22 v2.7 clause 2.5.6) for
 * the Profile Installation Result, of the one enumeration in urdos/es10.h. The three a decode here finds:
 * URDOS_ES10_REASON_INCORRECT_INPUT_VALUES (clause 5.5.2: dpProprietaryData beyond its size),
 * URDOS_ES10_REASON_UNSUPPORTED_CRT_VALUES (clause 5.5.1: the key type and length to verify) and
 * URDOS_ES10_REASON_UNSUPPORTED_REMOTE_OPERATION_TYPE (clause 5.5.1: "an error '05'"); and URDOS_ES10_REASON_NONE.
 */

/* ---- AuthenticateServer (SGP.22 v2.7 clause 5.7.13, SGP.32 v1.3 clause 5.9.6) ---- */

/* DeviceCapabilities (clause 4.2): its first twelve members are a VersionType each, [0] to [11] in this order. */
#define URDOS_ES10_DEVICE_RELEASES(X) \
    X(GSM, 0)                         \
    X(UTRAN, 1)                       \
    X(CDMA2000_ONEX, 2)               \
    X(CDMA2000_HRPD, 3)               \
    X(CDMA2000_EHRPD, 4)              \
    X(EUTRAN_EPC, 5)                  \
    X(CONTACTLESS, 6)                 \
    X(RSP_CRL, 7)                     \
    X(NR_EPC, 8)                      \
    X(NR_5GC, 9)                      \
    X(EUTRAN_5GC, 10)                 \
    X(LPA_SVN, 11)

typedef enum {
#define X(NAME, VALUE) URDOS_ES10_RELEASE_##NAME = VALUE,
    URDOS_ES10_DEVICE_RELEASES(X)
#undef X
    URDOS_ES10_RELEASE_COUNT
} urdos_es10_release;

/* DeviceInfo (clause 4.2). The session needs none of it for its answer: ctxParams1 goes into euiccSigned1 as octets. */
typedef struct urdos_es10_device_info {
    const uint8_t *tac;                               /* 4 octets */
    const uint8_t *imei;                              /* 8 octets, or NULL */
    const uint8_t *release[URDOS_ES10_RELEASE_COUNT]; /* 3 octets each, or NULL */
    /* catSupportedClasses, a BIT STRING without named bits ("Not defined in this version"): its octets, and how many
     * bits of the last are not of it. */
    urdos_es10_octets cat_supported_classes;
    uint8_t cat_unused_bits;
    /* euiccFormFactorType, an INTEGER without a range ("Not defined in this version"): its content, two's complement. */
    urdos_es10_octets form_factor;
    bool has_additional;               /* deviceAdditionalFeatureSupport is there */
    const uint8_t *nai_support;        /* 3 octets, or NULL */
    urdos_es10_octets manufacturer_oid; /* groupOfDeviceManufacturerOid: the content of the OBJECT IDENTIFIER */
    /* DeviceInfo, DeviceCapabilities or DeviceAdditionalFeatureSupport had a member behind its last: for a card that
     * does not declare deviceInfoExtensibilitySupport (clause 5.7.8) a reason to refuse. */
    bool extended;
} urdos_es10_device_info;

typedef struct urdos_es10_authenticate_request {
    urdos_es10_octets server_signed1;    /* the SEQUENCE with its tag and length: what serverSignature1 is made over */
    urdos_es10_octets transaction_id;    /* 1 to 16 octets */
    const uint8_t *euicc_challenge;      /* 16 octets */
    urdos_es10_octets server_address;    /* UTF8String; its characters are not looked at (clause 2.4a.2) */
    const uint8_t *server_challenge;     /* 16 octets */
    urdos_es10_octets server_signature1; /* the content of '5F37' */
    urdos_es10_octets ci_pkid;           /* euiccCiPKIdToBeUsed, the content of the SubjectKeyIdentifier */
    urdos_es10_octets server_certificate; /* the Certificate with its tag and length, not looked into */
    /* ctxParams1 with its tag and length: copied into euiccSigned1 as it is. */
    urdos_es10_octets ctx_params1;
    urdos_es10_octets matching_id; /* data NULL: no matchingId; length 0: an empty one */
    urdos_es10_device_info device_info;
    /* The request, serverSigned1 or CtxParamsForCommonAuthentication had a member behind its last. */
    bool extended;
} urdos_es10_authenticate_request;

urdos_es10_status urdos_es10_authenticate_request_decode(const uint8_t *data, size_t len, urdos_es10_authenticate_request *request);

/*
 * A response that carries a signature of the eUICC is made in two steps, because the signature stands in the middle of
 * it and is made over a part of it. The first step writes the response whole into the end of the caller's buffer with
 * a signature of zeros and says which octets to sign; the second puts the signature where it belongs and hands the
 * response out. Until then nothing in the buffer is a response.
 */
typedef struct urdos_es10_signed {
    /* What the caller signs: euiccSigned1, euiccSigned2 or euiccCancelSessionSigned with tag and length. euiccSignature2
     * is made over this and the request's smdpSignature2 object behind it (clause 5.7.5). */
    const uint8_t *signed_octets;
    size_t signed_length;
    /* The signature's data object, '5F37' with tag and length, as the SM-DP+ takes it into what it signs next
     * (smdpSignature2 is made over smdpSigned2 and this object of euiccSignature1, clause 5.7.5). Zeros until finished. */
    const uint8_t *signature_object;
    size_t signature_object_length;
    /* PrepareDownload: euiccOtpk's data object, '5F49' with tag and length: the last part of what smdpSign of
     * InitialiseSecureChannel is made over (clause 5.5.1). NULL in the other two. */
    const uint8_t *otpk_object;
    size_t otpk_object_length;
    /* Private to the two steps. */
    uint8_t *signature;
    size_t signature_length;
    const uint8_t *response;
    size_t response_length;
} urdos_es10_signed;

/* authenticateResponseOk. */
typedef struct urdos_es10_authenticate_ok {
    urdos_es10_octets transaction_id;
    urdos_es10_octets server_address;
    const uint8_t *server_challenge;     /* 16 octets */
    urdos_es10_octets euicc_info2;       /* 'BF22' with tag and length, as GetEuiccInfo2 answers (SGP.32 v1.3 clause 5.9.2) */
    urdos_es10_octets ctx_params1;       /* as the request had it, with tag and length */
    urdos_es10_octets euicc_certificate; /* CERT.EUICC.ECDSA, with tag and length */
    urdos_es10_octets eum_certificate;   /* CERT.EUM.ECDSA, with tag and length */
    size_t signature_length;             /* of the signature that will be made */
} urdos_es10_authenticate_ok;

bool urdos_es10_authenticate_ok_begin(urdos_es10_signed *response, uint8_t *buffer, size_t capacity, const urdos_es10_authenticate_ok *fields);
/* The response with its signature, or NULL when the signature is not of the length that was said. */
const uint8_t *urdos_es10_signed_finish(urdos_es10_signed *response, const uint8_t *signature, size_t signature_length, size_t *len);
/* authenticateResponseError. NULL when it does not fit, the transactionId is not 1 to 16 octets or the code is not one. */
const uint8_t *urdos_es10_authenticate_error_encode(uint8_t *buffer, size_t capacity, urdos_es10_octets transaction_id, unsigned code,
                                                    size_t *len);

/* ---- PrepareDownload (SGP.22 v2.7 clause 5.7.5, SGP.32 v1.3 clause 5.9.7) ---- */

typedef struct urdos_es10_prepare_request {
    urdos_es10_octets smdp_signed2; /* the SEQUENCE with tag and length: smdpSignature2 is made over it and euiccSignature1's object */
    urdos_es10_octets transaction_id;
    bool cc_required;
    urdos_es10_octets bpp_euicc_otpk;         /* data NULL: none */
    urdos_es10_octets smdp_signature2;        /* the content of '5F37' */
    urdos_es10_octets smdp_signature2_object; /* '5F37' with tag and length: what euiccSignature2 is made over, behind euiccSigned2 */
    /* 32 octets, or NULL. The clause wants it there when cc_required is set and names no code for its absence: the
     * session's to check. */
    const uint8_t *hash_cc;
    urdos_es10_octets smdp_certificate; /* CERT.DPpb.ECDSA with tag and length */
    bool extended;
} urdos_es10_prepare_request;

urdos_es10_status urdos_es10_prepare_request_decode(const uint8_t *data, size_t len, urdos_es10_prepare_request *request);

/* downloadResponseOk. */
typedef struct urdos_es10_prepare_ok {
    urdos_es10_octets transaction_id;
    urdos_es10_octets euicc_otpk; /* otPK.EUICC.ECKA */
    const uint8_t *hash_cc;       /* 32 octets, or NULL */
    size_t signature_length;
} urdos_es10_prepare_ok;

bool urdos_es10_prepare_ok_begin(urdos_es10_signed *response, uint8_t *buffer, size_t capacity, const urdos_es10_prepare_ok *fields);
/* downloadResponseError. */
const uint8_t *urdos_es10_prepare_error_encode(uint8_t *buffer, size_t capacity, urdos_es10_octets transaction_id, unsigned code, size_t *len);

/* ---- CancelSession (SGP.22 v2.7 clause 5.7.14, SGP.32 v1.3 clause 5.9.9) ---- */

typedef struct urdos_es10_cancel_request {
    urdos_es10_octets transaction_id;
    /* The reason is an INTEGER with seven names and no range: one of them, or not (then `reason` says nothing, and no
     * euiccCancelSessionSigned can repeat it). */
    bool reason_defined;
    uint8_t reason; /* urdos_es10_cancel_reason */
    bool extended;
} urdos_es10_cancel_request;

urdos_es10_status urdos_es10_cancel_request_decode(const uint8_t *data, size_t len, urdos_es10_cancel_request *request);

/* cancelSessionResponseOk. */
typedef struct urdos_es10_cancel_ok {
    urdos_es10_octets transaction_id;
    urdos_es10_octets smdp_oid; /* the content of the SM-DP+'s OBJECT IDENTIFIER, as CERT.DPauth.ECDSA has it */
    unsigned reason;            /* urdos_es10_cancel_reason */
    size_t signature_length;
} urdos_es10_cancel_ok;

bool urdos_es10_cancel_ok_begin(urdos_es10_signed *response, uint8_t *buffer, size_t capacity, const urdos_es10_cancel_ok *fields);
/* cancelSessionResponseError. */
const uint8_t *urdos_es10_cancel_error_encode(uint8_t *buffer, size_t capacity, unsigned code, size_t *len);

/*
 * LoadCRL (SGP.22 v2.7 clause 5.7.12; E1b). The request's crl: the content of [0], CertificateList's three members
 * (AUTOMATIC TAGS). loadCRLResponseOk with missingParts when `count` is not 0 (the part numbers, each below 128), and
 * loadCRLResponseError with a code of URDOS_ES10_LOAD_CRL_ERRORS (NULL for another).
 */
urdos_es10_status urdos_es10_load_crl_request_decode(const uint8_t *data, size_t len, urdos_es10_octets *crl);
const uint8_t *urdos_es10_load_crl_ok_encode(uint8_t *buffer, size_t capacity, const uint8_t *missing, size_t count, size_t *len);
const uint8_t *urdos_es10_load_crl_error_encode(uint8_t *buffer, size_t capacity, unsigned code, size_t *len);

/*
 * The data objects that go into a signature after their response is gone (clause 5.7.5: smdpSignature2 covers the
 * object of euiccSignature1; clause 5.5.1: smdpSign covers the object of euiccOtpk): '5F37' and '5F49' with tag and
 * length around what the session kept.
 */
const uint8_t *urdos_es10_signature_object(uint8_t *buffer, size_t capacity, const uint8_t *signature, size_t signature_length, size_t *len);
const uint8_t *urdos_es10_otpk_object(uint8_t *buffer, size_t capacity, const uint8_t *otpk, size_t otpk_length, size_t *len);

/* ---- ES8+ (SGP.22 v2.7 clause 5.5): what the package carries besides profile elements ---- */

/* InitialiseSecureChannelRequest, 'BF23' (clause 5.5.1). */
typedef struct urdos_es10_initialise_request {
    urdos_es10_octets transaction_id;
    uint8_t key_type;   /* '88' is the one to verify */
    uint8_t key_length; /* '10' is the one to verify */
    urdos_es10_octets host_id; /* 1 to 16 octets */
    urdos_es10_octets smdp_otpk;
    urdos_es10_octets smdp_sign;
    /* remoteOpId, transactionId, controlRefTemplate and smdpOtpk as they stand in the request, each with tag and
     * length: smdpSign is made over these and, behind them, the data object of euiccOtpk (urdos_es10_otpk_object). */
    urdos_es10_octets signed_part;
    /* URDOS_ES10_REASON_NONE, _UNSUPPORTED_REMOTE_OPERATION_TYPE (a remoteOpId that is not installBoundProfilePackage)
     * or _UNSUPPORTED_CRT_VALUES (another key type or length), the type first as the clause lists them. */
    uint8_t reason;
    bool extended;
} urdos_es10_initialise_request;

urdos_es10_status urdos_es10_initialise_request_decode(const uint8_t *data, size_t len, urdos_es10_initialise_request *request);

/* ConfigureISDPRequest, 'BF24' (clause 5.5.2), out of the first sequence of '87'. */

typedef struct urdos_es10_configure_request {
    urdos_es10_octets dp_proprietary_data; /* 'B8' with tag and length, as GetProfilesInfo gives it back; data NULL: none */
    urdos_es10_octets dp_oid;              /* the content of dpOid */
    uint8_t reason;                        /* URDOS_ES10_REASON_NONE or _INCORRECT_INPUT_VALUES (beyond 128 octets) */
    bool extended;
} urdos_es10_configure_request;

urdos_es10_status urdos_es10_configure_request_decode(const uint8_t *data, size_t len, urdos_es10_configure_request *request);

/*
 * ReplaceSessionKeysRequest, 'BF26' (clause 5.5.4), out of the second sequence of '87'. The type bounds no length: that
 * the keys are as long as those they replace is the session's to verify. The octets are secrets in the caller's buffer.
 */
typedef struct urdos_es10_replace_request {
    urdos_es10_octets initial_mac_chaining_value;
    urdos_es10_octets ppk_enc;
    urdos_es10_octets ppk_cmac;
    bool extended;
} urdos_es10_replace_request;

urdos_es10_status urdos_es10_replace_request_decode(const uint8_t *data, size_t len, urdos_es10_replace_request *request);

/*
 * ---- the bound profile package, command by command (SGP.22 v2.7 clauses 2.5.4, 2.5.5, 5.7.6) ----
 *
 * The package never is in memory whole. The terminal sends it as the segments of clause 2.5.5, each a chain of STORE
 * DATA commands whose block number begins at 0:
 *
 *   the header of 'BF36' and the InitialiseSecureChannelRequest 'BF23'
 *   the header of the first sequence of '87' ('A0') and its first '87'; a further '87' by itself
 *   the header of the sequence of '88' ('A1')
 *   each '88'
 *   the header of the second sequence of '87' ('A2') and its first '87'; a further '87' by itself   (the keys: optional)
 *   the header of the sequence of '86' ('A3')
 *   each '86'
 *
 * The recogniser is fed the data of each command in order. It says what the command holds, holds the lengths the
 * headers promise against what arrives, and refuses everything else; a refused command leaves it as it was (clause
 * 3.1.5: an unrecognised leading tag does not end the download). It opens no segment: it hands out, per command, the
 * part of the segment's TLV that the command brought.
 */
typedef enum {
    URDOS_ES10_BPP_NO_HEADER = 0,
    URDOS_ES10_BPP_PACKAGE,     /* 'BF36' */
    URDOS_ES10_BPP_FIRST_87,    /* 'A0' */
    URDOS_ES10_BPP_SEQUENCE_88, /* 'A1' */
    URDOS_ES10_BPP_SECOND_87,   /* 'A2' */
    URDOS_ES10_BPP_SEQUENCE_86  /* 'A3' */
} urdos_es10_bpp_header;

typedef enum {
    URDOS_ES10_BPP_NO_SEGMENT = 0,
    URDOS_ES10_BPP_INITIALISE, /* 'BF23', in clear: urdos_es10_initialise_request_decode takes it whole */
    URDOS_ES10_BPP_CONFIGURE,  /* a '87' of the first sequence: ConfigureISDP */
    URDOS_ES10_BPP_METADATA,   /* a '88': StoreMetadata */
    URDOS_ES10_BPP_KEYS,       /* a '87' of the second sequence: ReplaceSessionKeys */
    URDOS_ES10_BPP_PROFILE     /* a '86': profile elements */
} urdos_es10_bpp_segment;

typedef enum {
    URDOS_ES10_BPP_FINE = 0,
    /* A segment whose leading tag is not the one that is due: '6A 88' (clauses 3.1.5 and 5.7.6). */
    URDOS_ES10_BPP_UNEXPECTED,
    /* Not DER, a length that does not hold against what its header promised, a TLV beyond the size the caller takes, or
     * commands cut otherwise than clause 2.5.5 has it. */
    URDOS_ES10_BPP_BAD
} urdos_es10_bpp_status;

/* The size of a segment that every eUICC takes, tag, length and MAC included (clause 2.5.3). */
#define URDOS_ES10_BPP_SEGMENT 1020u

typedef struct urdos_es10_bpp {
    uint32_t segment_max;   /* the longest TLV the caller takes */
    uint32_t package_left;  /* of the content of 'BF36': what no header has accounted for yet */
    uint32_t sequence_left; /* of the open sequence's content */
    uint32_t tlv_length;    /* the open TLV with its tag and length */
    uint32_t tlv_left;      /* of it, still to come */
    uint32_t tlv_value_at;
    urdos_der_tag tlv_tag;
    uint8_t where;
    uint8_t segment;
    uint8_t next_block;
} urdos_es10_bpp;

/* What one command held. */
typedef struct urdos_es10_bpp_command {
    uint8_t header;    /* urdos_es10_bpp_header: the header the command began with */
    uint32_t promised; /* the octets of content that header promises */
    uint8_t segment;   /* urdos_es10_bpp_segment: whose TLV the octets below are part of; none after 'A1' and 'A3' */
    urdos_der_tag tag; /* of that TLV */
    /* The command's part of the TLV, tag and length included in the first part: what SCP03t is computed over. */
    const uint8_t *data;
    uint32_t length;
    uint32_t at;           /* where in the TLV this part begins: 0 for the first */
    uint32_t whole_length; /* the TLV with its tag and length */
    uint32_t value_at;     /* how many of those are tag and length */
    bool ends;             /* the TLV ends with this part: the command was the last block of its chain */
    bool package_ends;     /* and nothing of the package is to come */
    bool sequence_ends;    /* and nothing of its sequence ('A0', 'A1', 'A2', 'A3') is to come */
} urdos_es10_bpp_command;

void urdos_es10_bpp_begin(urdos_es10_bpp *bpp, uint32_t segment_max);
/* One command: its data, its block number (P2) and whether it is the last block of its chain (P1 b8). */
urdos_es10_bpp_status urdos_es10_bpp_feed(urdos_es10_bpp *bpp, const uint8_t *data, size_t len, uint8_t block, bool last_block,
                                          urdos_es10_bpp_command *command);
/* Whether the package has arrived whole. */
bool urdos_es10_bpp_done(const urdos_es10_bpp *bpp);

#endif
