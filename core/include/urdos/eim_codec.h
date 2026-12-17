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
 * UrdOS: the codec of the eIM's packages and of the IPA's own functions, the card's side (GSMA SGP.32 v1.3).
 *
 * What it reads and writes, each by the tag of its request (clause 5.9, the ASN.1 of Annex C as the clauses print it):
 *
 *   'BF51' LoadEuiccPackage                     5.9.1, 2.11.1.1, 2.11.2.1
 *   'BF55' GetEimConfigurationData              5.9.18
 *   'BF57' AddInitialEim                        5.9.4
 *   'BF58' ProfileRollback                      5.9.16
 *   'BF59' ConfigureImmediateProfileEnabling    5.9.17
 *   'BF5A' ImmediateEnable                      5.9.15
 *   'BF5D' ExecuteFallbackMechanism             5.9.20
 *   'BF5E' ReturnFromFallback                   5.9.21
 *   'BF5F' GetConnectivityParameters            5.9.24
 *
 * A codec and nothing more: it holds no state, reads no file and calls no cryptography. A request is in memory whole;
 * what it says is handed out in a plain struct whose pointers lead into the request's own octets. A response is made of
 * what the caller hands in, written with the one DER writer (urdos/der_out.h) into the caller's buffer, from its end:
 * so the members of a list are added last to first. No counter is compared and no signature made or checked here.
 *
 * The module is AUTOMATIC TAGS and EXTENSIBILITY IMPLIED. So a member behind the last one a type has here is passed
 * over (ITU-T X.680 (02/2021) clause 13.4), a member that is unknown anywhere else, out of its order or there twice is
 * refused (ITU-T X.690 (02/2021) clause 8.9.2), and a CHOICE that bears a tag is wrapped in it (X.680 clause 31.2.7 c).
 */
#ifndef URDOS_EIM_CODEC_H
#define URDOS_EIM_CODEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/der_out.h"
#include "urdos/es10.h"
#include "urdos/es10_profile.h"

/* What a decode answers. */
typedef enum {
    URDOS_EIM_FINE = 0,
    URDOS_EIM_END,     /* a walk through a list: nothing is left */
    /* Not DER, or not the type: the card answers '6A 80' (GSMA SGP.22 v2.7 clause 5.7.2). */
    URDOS_EIM_BAD,
    /*
     * An operation of a package that is unknown, or whose data cannot be read: the package's result ends with
     * processingTerminated unknownOrDamagedCommand (clause 5.9.1).
     */
    URDOS_EIM_DAMAGED,
    /*
     * A rule of the type that the text gives a result code for; the code is beside the status, and what was read is
     * handed out whole, because a check of the caller's may come before it in the text's order.
     */
    URDOS_EIM_REFUSED
} urdos_eim_status;

/* Octets inside the request (or the caller's own, for a response). data NULL: the member is not there. */
typedef urdos_es10_octets urdos_eim_octets;

/* eimId is UTF8String (SIZE(1..128)): characters (X.680 clause 51.5.4), each of one to four octets (RFC 3629 clause 3). */
#define URDOS_EIM_ID_CHARS 128u
#define URDOS_EIM_ID_OCTETS (4u * URDOS_EIM_ID_CHARS)
/* Iccid, Octet16 and TransactionId of GSMA SGP.22 v2.7 Annex H, as SGP.32 imports them: the bounds of urdos/es10.h. */
#define URDOS_EIM_ICCID URDOS_ES10_ICCID
#define URDOS_EIM_EID URDOS_ES10_OCTET16
#define URDOS_EIM_TRANSACTION_ID URDOS_ES10_TRANSACTION_ID_MAX

/*
 * ---- the result and error codes ----
 *
 * X(SET, NAME, value): every named number of every INTEGER the responses of this codec carry, as clauses 2.11.2.1,
 * 5.9.4, 5.9.15 to 5.9.17, 5.9.20, 5.9.21 and 5.9.24 print them, and eimIdType of clause 2.11.1.1.1. The constant is
 * URDOS_EIM_<SET>_<NAME>. tests/test_eim_codec.c holds the rows to the module's, both ways. 111 rows.
 */
#define URDOS_EIM_CODE_TABLE(X)                           \
    /* EuiccPackageErrorCode */                           \
    X(PACKAGE_ERROR, INVALID_EID, 3)                      \
    X(PACKAGE_ERROR, REPLAY_ERROR, 4)                     \
    X(PACKAGE_ERROR, COUNTER_VALUE_OUT_OF_RANGE, 6)       \
    X(PACKAGE_ERROR, SIZE_OVERFLOW, 15)                   \
    X(PACKAGE_ERROR, ECALL_ACTIVE, 104)                   \
    X(PACKAGE_ERROR, UNDEFINED_ERROR, 127)                \
    /* EuiccPackageUnsignedErrorCode */                   \
    X(PACKAGE_UNSIGNED_ERROR, SIZE_OVERFLOW, 15)          \
    X(PACKAGE_UNSIGNED_ERROR, UNDEFINED_ERROR, 127)       \
    /* EuiccResultData.processingTerminated */            \
    X(TERMINATED, RESULT_SIZE_OVERFLOW, 1)                \
    X(TERMINATED, UNKNOWN_OR_DAMAGED_COMMAND, 2)          \
    X(TERMINATED, INTERRUPTION, 3)                        \
    X(TERMINATED, UNDEFINED_ERROR, 127)                   \
    /* EnableProfileResult */                             \
    X(ENABLE, OK, 0)                                      \
    X(ENABLE, ICCID_OR_AID_NOT_FOUND, 1)                  \
    X(ENABLE, PROFILE_NOT_IN_DISABLED_STATE, 2)           \
    X(ENABLE, DISALLOWED_BY_POLICY, 3)                    \
    X(ENABLE, CAT_BUSY, 5)                                \
    X(ENABLE, ROLLBACK_NOT_AVAILABLE, 20)                 \
    X(ENABLE, UNDEFINED_ERROR, 127)                       \
    /* DisableProfileResult */                            \
    X(DISABLE, OK, 0)                                     \
    X(DISABLE, ICCID_OR_AID_NOT_FOUND, 1)                 \
    X(DISABLE, PROFILE_NOT_IN_ENABLED_STATE, 2)           \
    X(DISABLE, DISALLOWED_BY_POLICY, 3)                   \
    X(DISABLE, CAT_BUSY, 5)                               \
    X(DISABLE, UNDEFINED_ERROR, 127)                      \
    /* DeleteProfileResult */                             \
    X(DELETE, OK, 0)                                      \
    X(DELETE, ICCID_OR_AID_NOT_FOUND, 1)                  \
    X(DELETE, PROFILE_NOT_IN_DISABLED_STATE, 2)           \
    X(DELETE, DISALLOWED_BY_POLICY, 3)                    \
    X(DELETE, ROLLBACK_NOT_AVAILABLE, 20)                 \
    X(DELETE, RETURN_FALLBACK_PROFILE, 21)                \
    X(DELETE, UNDEFINED_ERROR, 127)                       \
    /* ProfileInfoListError */                            \
    X(PROFILE_LIST, INCORRECT_INPUT_VALUES, 1)            \
    X(PROFILE_LIST, PROFILE_CHANGE_ONGOING, 11)           \
    X(PROFILE_LIST, UNDEFINED_ERROR, 127)                 \
    /* ConfigureImmediateEnableResult */                  \
    X(CONFIGURE_IMMEDIATE, OK, 0)                         \
    X(CONFIGURE_IMMEDIATE, INSUFFICIENT_MEMORY, 1)        \
    X(CONFIGURE_IMMEDIATE, COMMAND_ERROR, 7)              \
    X(CONFIGURE_IMMEDIATE, UNDEFINED_ERROR, 127)          \
    /* AddEimResult.addEimResultCode */                   \
    X(ADD_EIM, OK, 0)                                     \
    X(ADD_EIM, INSUFFICIENT_MEMORY, 1)                    \
    X(ADD_EIM, ASSOCIATED_EIM_ALREADY_EXISTS, 2)          \
    X(ADD_EIM, CI_PK_UNKNOWN, 3)                          \
    X(ADD_EIM, INVALID_ASSOCIATION_TOKEN, 5)              \
    X(ADD_EIM, COUNTER_VALUE_OUT_OF_RANGE, 6)             \
    X(ADD_EIM, COMMAND_ERROR, 7)                          \
    X(ADD_EIM, UNDEFINED_ERROR, 127)                      \
    /* DeleteEimResult */                                 \
    X(DELETE_EIM, OK, 0)                                  \
    X(DELETE_EIM, EIM_NOT_FOUND, 1)                       \
    X(DELETE_EIM, LAST_EIM_DELETED, 2)                    \
    X(DELETE_EIM, COMMAND_ERROR, 7)                       \
    X(DELETE_EIM, UNDEFINED_ERROR, 127)                   \
    /* UpdateEimResult */                                 \
    X(UPDATE_EIM, OK, 0)                                  \
    X(UPDATE_EIM, EIM_NOT_FOUND, 1)                       \
    X(UPDATE_EIM, CI_PK_UNKNOWN, 3)                       \
    X(UPDATE_EIM, COUNTER_VALUE_OUT_OF_RANGE, 6)          \
    X(UPDATE_EIM, COMMAND_ERROR, 7)                       \
    X(UPDATE_EIM, UNDEFINED_ERROR, 127)                   \
    /* ListEimResult.listEimError */                      \
    X(LIST_EIM, UNDEFINED_ERROR, 127)                     \
    /* RollbackProfileResult */                           \
    X(ROLLBACK, OK, 0)                                    \
    X(ROLLBACK, UNDEFINED_ERROR, 127)                     \
    /* SetFallbackAttributeResult */                      \
    X(SET_FALLBACK, OK, 0)                                \
    X(SET_FALLBACK, ICCID_OR_AID_NOT_FOUND, 1)            \
    X(SET_FALLBACK, FALLBACK_NOT_ALLOWED, 2)              \
    X(SET_FALLBACK, FALLBACK_PROFILE_ENABLED, 3)          \
    X(SET_FALLBACK, UNDEFINED_ERROR, 127)                 \
    /* UnsetFallbackAttributeResult */                    \
    X(UNSET_FALLBACK, OK, 0)                              \
    X(UNSET_FALLBACK, NO_FALLBACK_ATTRIBUTE, 2)           \
    X(UNSET_FALLBACK, FALLBACK_PROFILE_ENABLED, 3)        \
    X(UNSET_FALLBACK, COMMAND_ERROR, 7)                   \
    X(UNSET_FALLBACK, UNDEFINED_ERROR, 127)               \
    /* SetDefaultDpAddressResponse.setDefaultDpAddressResult (clause 5.9.25), as a PSMO's result */ \
    X(SET_DP_ADDRESS, OK, 0)                              \
    X(SET_DP_ADDRESS, UNDEFINED_ERROR, 127)               \
    /* AddInitialEimResponse.addInitialEimError */        \
    X(ADD_INITIAL, INSUFFICIENT_MEMORY, 1)                \
    X(ADD_INITIAL, ASSOCIATED_EIM_ALREADY_EXISTS, 2)      \
    X(ADD_INITIAL, CI_PK_UNKNOWN, 3)                      \
    X(ADD_INITIAL, INVALID_ASSOCIATION_TOKEN, 5)          \
    X(ADD_INITIAL, COUNTER_VALUE_OUT_OF_RANGE, 6)         \
    X(ADD_INITIAL, COMMAND_ERROR, 7)                      \
    X(ADD_INITIAL, UNDEFINED_ERROR, 127)                  \
    /* ImmediateEnableResponse.immediateEnableResult */   \
    X(IMMEDIATE_ENABLE, OK, 0)                            \
    X(IMMEDIATE_ENABLE, IMMEDIATE_ENABLE_NOT_AVAILABLE, 1) \
    X(IMMEDIATE_ENABLE, NO_SESSION_CONTEXT, 4)            \
    X(IMMEDIATE_ENABLE, CAT_BUSY, 5)                      \
    X(IMMEDIATE_ENABLE, UNDEFINED_ERROR, 127)             \
    /* ProfileRollbackResponse.cmdResult */               \
    X(PROFILE_ROLLBACK, OK, 0)                            \
    X(PROFILE_ROLLBACK, ROLLBACK_NOT_ALLOWED, 1)          \
    X(PROFILE_ROLLBACK, CAT_BUSY, 5)                      \
    X(PROFILE_ROLLBACK, COMMAND_ERROR, 7)                 \
    X(PROFILE_ROLLBACK, UNDEFINED_ERROR, 127)             \
    /* ConfigureImmediateProfileEnablingResponse.configImmediateEnableResult */ \
    X(IMMEDIATE_ENABLING, OK, 0)                          \
    X(IMMEDIATE_ENABLING, INSUFFICIENT_MEMORY, 1)         \
    X(IMMEDIATE_ENABLING, ASSOCIATED_EIM_ALREADY_EXISTS, 2) \
    X(IMMEDIATE_ENABLING, UNDEFINED_ERROR, 127)           \
    /* ExecuteFallbackMechanismResponse.executeFallbackMechanismResult */ \
    X(EXECUTE_FALLBACK, OK, 0)                            \
    X(EXECUTE_FALLBACK, PROFILE_NOT_IN_DISABLED_STATE, 2) \
    X(EXECUTE_FALLBACK, CAT_BUSY, 5)                      \
    X(EXECUTE_FALLBACK, FALLBACK_NOT_AVAILABLE, 6)        \
    X(EXECUTE_FALLBACK, COMMAND_ERROR, 7)                 \
    X(EXECUTE_FALLBACK, ECALL_ACTIVE, 104)                \
    X(EXECUTE_FALLBACK, UNDEFINED_ERROR, 127)             \
    /* ReturnFromFallbackResponse.returnFromFallbackResult */ \
    X(RETURN_FROM_FALLBACK, OK, 0)                        \
    X(RETURN_FROM_FALLBACK, CAT_BUSY, 5)                  \
    X(RETURN_FROM_FALLBACK, FALLBACK_NOT_AVAILABLE, 6)    \
    X(RETURN_FROM_FALLBACK, COMMAND_ERROR, 7)             \
    X(RETURN_FROM_FALLBACK, UNDEFINED_ERROR, 127)         \
    /* ConnectivityParametersError */                     \
    X(CONNECTIVITY, PARAMETERS_NOT_AVAILABLE, 1)          \
    X(CONNECTIVITY, UNDEFINED_ERROR, 127)                 \
    /* EimIdType */                                       \
    X(ID_TYPE, OID, 1)                                    \
    X(ID_TYPE, FQDN, 2)                                   \
    X(ID_TYPE, PROPRIETARY, 3)

/* X(SET, the INTEGER's place in the module): one row for each run of rows above, in their order. */
#define URDOS_EIM_CODE_SETS(X)                                                                   \
    X(PACKAGE_ERROR, "EuiccPackageErrorCode")                                                    \
    X(PACKAGE_UNSIGNED_ERROR, "EuiccPackageUnsignedErrorCode")                                   \
    X(TERMINATED, "EuiccResultData.processingTerminated")                                        \
    X(ENABLE, "EnableProfileResult")                                                             \
    X(DISABLE, "DisableProfileResult")                                                           \
    X(DELETE, "DeleteProfileResult")                                                             \
    X(PROFILE_LIST, "ProfileInfoListError")                                                      \
    X(CONFIGURE_IMMEDIATE, "ConfigureImmediateEnableResult")                                     \
    X(ADD_EIM, "AddEimResult.addEimResultCode")                                                  \
    X(DELETE_EIM, "DeleteEimResult")                                                             \
    X(UPDATE_EIM, "UpdateEimResult")                                                             \
    X(LIST_EIM, "ListEimResult.listEimError")                                                    \
    X(ROLLBACK, "RollbackProfileResult")                                                         \
    X(SET_FALLBACK, "SetFallbackAttributeResult")                                                \
    X(UNSET_FALLBACK, "UnsetFallbackAttributeResult")                                            \
    X(SET_DP_ADDRESS, "SetDefaultDpAddressResponse.setDefaultDpAddressResult")                   \
    X(ADD_INITIAL, "AddInitialEimResponse.addInitialEimError")                                   \
    X(IMMEDIATE_ENABLE, "ImmediateEnableResponse.immediateEnableResult")                         \
    X(PROFILE_ROLLBACK, "ProfileRollbackResponse.cmdResult")                                     \
    X(IMMEDIATE_ENABLING, "ConfigureImmediateProfileEnablingResponse.configImmediateEnableResult") \
    X(EXECUTE_FALLBACK, "ExecuteFallbackMechanismResponse.executeFallbackMechanismResult")       \
    X(RETURN_FROM_FALLBACK, "ReturnFromFallbackResponse.returnFromFallbackResult")               \
    X(CONNECTIVITY, "ConnectivityParametersError")                                               \
    X(ID_TYPE, "EimIdType")

enum {
#define X(SET, NAME, VALUE) URDOS_EIM_##SET##_##NAME = VALUE,
    URDOS_EIM_CODE_TABLE(X)
#undef X
};

typedef enum {
#define X(SET, PLACE) URDOS_EIM_SET_##SET,
    URDOS_EIM_CODE_SETS(X)
#undef X
    URDOS_EIM_SETS,
    URDOS_EIM_SET_NONE = URDOS_EIM_SETS
} urdos_eim_code_set;

/* Whether `value` is a named number of the set. An encoder writes no other. */
bool urdos_eim_code_known(urdos_eim_code_set set, uint32_t value);

/* EimSupportedProtocol (clause 2.11.1.1.1), a named bit a bit of the mask: bit n of the BIT STRING is 1 << n. */
#define URDOS_EIM_PROTOCOL_TABLE(X) \
    X(RETRIEVE_HTTPS, 0)            \
    X(RETRIEVE_COAPS, 1)            \
    X(INJECT_HTTPS, 2)              \
    X(INJECT_COAPS, 3)              \
    X(PROPRIETARY, 4)

enum {
#define X(NAME, BIT) URDOS_EIM_PROTOCOL_##NAME = 1 << (BIT),
    URDOS_EIM_PROTOCOL_TABLE(X)
#undef X
    URDOS_EIM_PROTOCOL_ALL = 0x1F
};

/*
 * ---- EimConfigurationData (clause 2.11.1.1.1) ----
 *
 * One struct for both ways: read from AddInitialEim, addEim and updateEim, written in GetEimConfigurationData.
 */

/* An INTEGER of a request: the module bounds none of them, the card holds 32 bits. */
typedef enum {
    URDOS_EIM_INTEGER_ABSENT = 0,
    URDOS_EIM_INTEGER_VALUE,     /* 0 to 0xFFFFFFFF, in the field beside it */
    URDOS_EIM_INTEGER_MINUS_ONE, /* what asks for an association token (clause 5.9.4) */
    URDOS_EIM_INTEGER_OUTSIDE    /* DER, and negative or beyond 32 bits */
} urdos_eim_integer;

/* The largest counterValue this card holds; clause 2.11.1.1 asks for 8388607 at least. */
#define URDOS_EIM_COUNTER_MAX 0xFFFFFFFFu

/* Which alternative of eimPublicKeyData and of trustedPublicKeyDataTls. */
typedef enum {
    URDOS_EIM_KEY_ABSENT = 0,
    URDOS_EIM_KEY_PUBLIC,     /* SubjectPublicKeyInfo: eimPublicKey, trustedEimPkTls */
    URDOS_EIM_KEY_CERTIFICATE /* Certificate: eimCertificate, trustedCertificateTls */
} urdos_eim_key_kind;

typedef struct urdos_eim_config {
    urdos_eim_octets eim_id;   /* [0] */
    urdos_eim_octets eim_fqdn; /* [1] */
    bool has_id_type;          /* [2] */
    uint8_t id_type;           /* any INTEGER up to 255 is read; only URDOS_EIM_ID_TYPE_* are written */
    uint8_t counter_state;     /* [3], urdos_eim_integer; never MINUS_ONE: a negative counter is OUTSIDE */
    uint32_t counter;
    bool counter_negative;     /* [3] below zero (OUTSIDE): lower than any stored counter, for updateEim's item d */
    uint8_t token_state;       /* [4], urdos_eim_integer */
    uint32_t token;
    /*
     * [5] and [6]. The alternative's own tag ([0] or [1], automatic) takes the place of the SEQUENCE tag of the
     * PKIX type (X.690 clause 8.14.4), so these octets are the CONTENT of a SubjectPublicKeyInfo or a Certificate:
     * a parser of X.509 wants '30' and their length before them.
     */
    uint8_t key_kind; /* urdos_eim_key_kind */
    urdos_eim_octets key;
    uint8_t tls_kind;
    urdos_eim_octets tls;
    bool has_protocols; /* [7] */
    uint8_t protocols;  /* URDOS_EIM_PROTOCOL_*; a bit the module does not name is not kept */
    urdos_eim_octets ci_pkid; /* [8] SubjectKeyIdentifier */
    bool indirect_download;   /* [9] NULL */
    urdos_eim_octets proprietary; /* [10] VendorSpecificExtension: the content, not looked into */
} urdos_eim_config;

/*
 * ---- LoadEuiccPackage (clause 5.9.1) ----
 */
typedef struct urdos_eim_package {
    /* euiccPackageSigned whole, as it came: the eIM's signature is over these octets and then over the
     * associationToken data object (clause 2.11.1.1; urdos_eim_token_object). */
    urdos_eim_octets signed_octets;
    urdos_eim_octets eim_id;
    const uint8_t *eid;            /* URDOS_EIM_EID octets */
    uint8_t counter_state;         /* urdos_eim_integer: VALUE, or OUTSIDE for counterValueOutOfRange, which the
                                      text answers signed and so after the signature */
    uint32_t counter;
    urdos_eim_octets counter_octets; /* the counterValue's content octets as received: an error echoes them */
    urdos_eim_octets transaction_id;
    bool eco;                      /* ecoList; else psmoList */
    urdos_eim_octets operations;   /* the list's content, for urdos_eim_package_next */
    urdos_eim_octets signature;    /* eimSignature */
    /* The card reads the UrdOS alternatives (urdos/ipae_ext.h), set by the caller when the build has the IPAe. */
    bool urdos_ext;
} urdos_eim_package;

/* X(NAME, tag number): Psmo and Eco (clauses 2.11.1.1.3 and 2.11.1.1.2), every alternative. */
#define URDOS_EIM_PSMO_TABLE(X)      \
    X(ENABLE, 3)                     \
    X(DISABLE, 4)                    \
    X(DELETE, 5)                     \
    X(LIST_PROFILE_INFO, 45)         \
    X(GET_RAT, 6)                    \
    X(CONFIGURE_IMMEDIATE_ENABLE, 7) \
    X(SET_FALLBACK_ATTRIBUTE, 8)     \
    X(UNSET_FALLBACK_ATTRIBUTE, 9)   \
    X(SET_DEFAULT_DP_ADDRESS, 101)
#define URDOS_EIM_ECO_TABLE(X) \
    X(ADD_EIM, 8)              \
    X(DELETE_EIM, 9)           \
    X(UPDATE_EIM, 10)          \
    X(LIST_EIM, 11)

/* The kind of an operation: the list in the high octet (0 psmoList, 1 ecoList), the alternative's tag number below. */
typedef enum {
#define X(NAME, NUMBER) URDOS_EIM_PSMO_##NAME = (NUMBER),
    URDOS_EIM_PSMO_TABLE(X)
#undef X
#define X(NAME, NUMBER) URDOS_EIM_ECO_##NAME = 0x100 | (NUMBER),
    URDOS_EIM_ECO_TABLE(X)
#undef X
    URDOS_EIM_OPERATION_NONE = 0
} urdos_eim_operation_kind;

/* configureImmediateEnable (clause 2.11.1.1.3) and ConfigureImmediateProfileEnablingRequest (clause 5.9.17): the same members. */
typedef struct urdos_eim_immediate {
    bool enable;                    /* immediateEnableFlag is there */
    urdos_eim_octets smdp_oid;      /* the content of the OBJECT IDENTIFIER */
    urdos_eim_octets smdp_address;
} urdos_eim_immediate;

typedef struct urdos_eim_operation {
    uint16_t kind;           /* urdos_eim_operation_kind */
    /* With URDOS_EIM_REFUSED: the code of this operation's own result (URDOS_EIM_ADD_EIM_*, _DELETE_EIM_*, _UPDATE_EIM_*). */
    uint8_t code;
    const uint8_t *iccid;    /* URDOS_EIM_ICCID octets: enable, disable, delete, setFallbackAttribute */
    bool rollback;           /* enable: rollbackFlag */
    /*
     * listProfileInfo: the ProfileInfoListRequest (GSMA SGP.22 v2.7 clause 5.7.15) as the one decoder of it hands it out
     * (urdos_es10_profiles_decode, with the default tags of a PSMO, clause 2.11.1.1.3). A profileClass is read from 0 to
     * 255 as before, and is in `list.class_value`; `list.profile_class` is one of the three or
     * URDOS_ES10_CLASS_NO_PROFILE. `list.result` is not 0 when the tag list names a tag ProfileInfo does not have: the
     * operation is FINE, and its result is profileInfoListError with that code.
     */
    urdos_es10_profiles_request list;
    urdos_eim_immediate immediate; /* configureImmediateEnable */
    urdos_eim_octets address;      /* setDefaultDpAddress: defaultDpAddress, empty to remove it (clause 5.9.25) */
    urdos_eim_octets eim_id;       /* deleteEim */
    urdos_eim_config config;       /* addEim, updateEim */
    /*
     * urdos/ipae_ext.h: ipaeSetSettings, the settings it names (bit n: setting n, urdos/ipae_settings.h) and their
     * values as sent; a value no uint32_t holds, or below 0, is 0xFFFFFFFF, refused as out of range by the executor.
     */
    uint8_t settings_present;
    uint32_t settings[8];
} urdos_eim_operation;

/*
 * The request without its operations. BAD when the envelope is not the type; the operations are not looked into, since
 * the text checks the eIM, the signature, the EID and the counter before the first of them (clause 5.9.1).
 */
urdos_eim_status urdos_eim_decode_package(const uint8_t *request, size_t len, urdos_eim_package *package);
/*
 * The next operation; *at is 0 before the first. FINE, END, DAMAGED (also for one that is cut: the list is then left;
 * the operation is handed out empty), or REFUSED with operation->code where the text names the code of a malformed eCO:
 * no eimId, or one beyond its size, is commandError in addEim and eimNotFound in updateEim; no eimId in deleteEim is
 * commandError; an associationToken, or nothing to change, in updateEim is commandError (clauses 3.5.1.1 to 3.5.1.3); a
 * counterValue beyond the card's is counterValueOutOfRange and an associationToken that is not -1 in addEim
 * invalidAssociationToken. An operation that is REFUSED is handed out whole.
 */
urdos_eim_status urdos_eim_package_next(const urdos_eim_package *package, size_t *at, urdos_eim_operation *operation);

/*
 * ---- the eUICC Package Result (clause 2.11.2.1) ----
 */

/* X(NAME, tag number, code set): EuiccResultData, every alternative. processingTerminated bears no tag of its own. */
#define URDOS_EIM_RESULT_TABLE(X)                         \
    X(ENABLE, 3, ENABLE)                                  \
    X(DISABLE, 4, DISABLE)                                \
    X(DELETE, 5, DELETE)                                  \
    X(LIST_PROFILE_INFO, 45, PROFILE_LIST)                \
    X(GET_RAT, 6, NONE)                                   \
    X(CONFIGURE_IMMEDIATE_ENABLE, 7, CONFIGURE_IMMEDIATE) \
    X(ADD_EIM, 8, ADD_EIM)                                \
    X(DELETE_EIM, 9, DELETE_EIM)                          \
    X(UPDATE_EIM, 10, UPDATE_EIM)                         \
    X(LIST_EIM, 11, LIST_EIM)                             \
    X(ROLLBACK, 12, ROLLBACK)                             \
    X(SET_FALLBACK_ATTRIBUTE, 13, SET_FALLBACK)           \
    X(UNSET_FALLBACK_ATTRIBUTE, 14, UNSET_FALLBACK)       \
    X(PROCESSING_TERMINATED, 0, TERMINATED)               \
    X(SET_DEFAULT_DP_ADDRESS, 101, SET_DP_ADDRESS)

typedef enum {
#define X(NAME, NUMBER, SET) URDOS_EIM_RESULT_##NAME,
    URDOS_EIM_RESULT_TABLE(X)
#undef X
    URDOS_EIM_RESULTS
} urdos_eim_result_kind;

/* EimIdInfo */
typedef struct urdos_eim_id_info {
    urdos_eim_octets eim_id;
    bool has_id_type; /* "present in case of eimIdTypeOid and eimIdTypeFqdn" */
    uint8_t id_type;
} urdos_eim_id_info;

typedef struct urdos_eim_result {
    uint8_t kind; /* urdos_eim_result_kind */
    /*
     * The other form of a result that has two: addEimResult with the associationToken, listProfileInfoResult with the
     * list, listEimResult with the list. getRATResult has the table only, the rest the code only.
     */
    bool with_data;
    uint8_t code;  /* of the kind's set */
    uint32_t token;
    /*
     * listProfileInfoResult: the ProfileInfo values, each whole ('E3' ...), one behind the other;
     * getRATResult: the ProfilePolicyAuthorisationRule values, each whole. Written as they are: the encoders of
     * GetProfilesInfo and GetRAT make them.
     */
    urdos_eim_octets content;
    const urdos_eim_id_info *eims; /* listEimResult */
    size_t eim_count;
} urdos_eim_result;

/*
 * What an answer takes besides its results and its signature, at the most: an eimId of URDOS_EIM_ID_OCTETS, a
 * transaction identifier of 16 octets, a counter and a sequence number of 32 bits, every length in three octets (an
 * answer under 65536 octets) and the signature's in one (a signature under 128 octets). A buffer of the answer's own
 * length holds it: both steps work in place. An error may echo a counter of URDOS_EIM_COUNTER_ECHO_MAX content octets,
 * four more than a counter of 32 bits takes.
 */
#define URDOS_EIM_COUNTER_ECHO_MAX 9u
#define URDOS_EIM_RESULT_OVERHEAD_MAX 568u
#define URDOS_EIM_ERROR_OVERHEAD_MAX 564u
/* The same for euiccPackageErrorUnsigned, whole. */
#define URDOS_EIM_ERROR_UNSIGNED_MAX 553u

/* What the signed result and the signed error name of the package they answer. */
typedef struct urdos_eim_answer {
    urdos_eim_octets eim_id;
    uint32_t counter;
    /* When set (at most URDOS_EIM_COUNTER_ECHO_MAX octets), the counterValue as the package had it, in place of counter:
     * the error for a counter the card cannot hold names the package's own (clause 2.11.1.1). */
    urdos_eim_octets counter_octets;
    urdos_eim_octets transaction_id; /* as the package had it, or absent */
    uint32_t seq_number;             /* the result only */
    const urdos_eim_result *results; /* the result only: in the order of the operations */
    size_t count;
} urdos_eim_answer;

/* A signed answer between its two steps. */
typedef struct urdos_eim_signing {
    /* euiccPackageResultDataSigned or euiccPackageErrorDataSigned, whole: the signature is over these octets and then
     * over the associationToken data object (clause 2.11.2.1). */
    const uint8_t *data;
    size_t length;
    uint8_t *signature; /* where the signature goes: signature_length octets, zero until then */
    size_t signature_length;
    size_t mark;        /* the writer's place before the first step */
    uint8_t form;
} urdos_eim_signing;

/*
 * Step one: euiccSignEPR's room, and before it the data that is signed. Step two (urdos_eim_signed_finish) puts the
 * signature in and writes the heads, so one buffer holds the answer and nothing is encoded twice. The length of the
 * signature is the caller's (GSMA SGP.22 v2.7 clause 2.6.7.2 leaves its form to GlobalPlatform Amendment E).
 */
void urdos_eim_result_data(urdos_der_out *out, const urdos_eim_answer *answer, size_t signature_length, urdos_eim_signing *signing);
/* The same for euiccPackageErrorSigned; code is a URDOS_EIM_PACKAGE_ERROR_*. */
void urdos_eim_error_data(urdos_der_out *out, const urdos_eim_answer *answer, uint8_t code, size_t signature_length,
                          urdos_eim_signing *signing);
/* Step two. signature NULL leaves the room as it is, for a caller that signs into it. */
void urdos_eim_signed_finish(urdos_der_out *out, const urdos_eim_signing *signing, const uint8_t *signature);
/*
 * euiccPackageErrorUnsigned. The token only when one is configured for the eIM (clause 5.9.1); code 0 for none, else a
 * URDOS_EIM_PACKAGE_UNSIGNED_ERROR_*.
 */
void urdos_eim_error_unsigned(urdos_der_out *out, const urdos_eim_octets *eim_id, const urdos_eim_octets *transaction_id, bool with_token,
                              uint32_t token, uint8_t code);
/*
 * The associationToken data object that is signed behind the data, both ways: '84 01 00' when no token is configured
 * (clauses 2.11.1.1 and 2.11.2.1).
 */
#define URDOS_EIM_TOKEN_OBJECT_MAX 7u
void urdos_eim_token_object(urdos_der_out *out, bool configured, uint32_t token);

/*
 * ---- GetEimConfigurationData (clause 5.9.18) ----
 */
/* The eimId that is searched for; data NULL when every eIM is asked for. */
urdos_eim_status urdos_eim_decode_get_config(const uint8_t *request, size_t len, urdos_eim_octets *eim_id);
/*
 * The response, one EimConfigurationData at a time, the LAST one first: take urdos_der_out_mark, add each, finish with
 * the mark. An entry has to have what the clause asks of each (eimId, eimIdType, eimSupportedProtocol, euiccCiPKId) and
 * may not have a counterValue; a token is written when its state is VALUE.
 */
void urdos_eim_config_add(urdos_der_out *out, const urdos_eim_config *config);
void urdos_eim_config_finish(urdos_der_out *out, size_t mark);

/*
 * ---- AddInitialEim (clause 5.9.4) ----
 */
/*
 * The list, read through once: BAD when any entry is not the type; else REFUSED with the code of the check that comes
 * first in the clause, whichever entry fails it (a URDOS_EIM_ADD_INITIAL_*: counterValueOutOfRange for a counter beyond
 * the card's, then commandError for no eimId or one beyond its size, then invalidAssociationToken for a token that is
 * not -1); else FINE. The caller's own check that no eIM is there yet comes before all of them in the text.
 */
urdos_eim_status urdos_eim_decode_add_initial(const uint8_t *request, size_t len, urdos_eim_octets *list, uint8_t *code);
/* The next entry; *at is 0 before the first. FINE, END, BAD, or REFUSED with the code of this entry's own first fault. */
urdos_eim_status urdos_eim_add_initial_next(const urdos_eim_octets *list, size_t *at, urdos_eim_config *config, uint8_t *code);

/* An entry of addInitialEimOk: the token that was asked for, or addOk. */
typedef struct urdos_eim_added {
    bool with_token;
    uint32_t token;
} urdos_eim_added;

void urdos_eim_encode_add_initial_ok(urdos_der_out *out, const urdos_eim_added *entries, size_t count);
void urdos_eim_encode_add_initial_error(urdos_der_out *out, uint8_t code);

/*
 * ---- the IPA's functions with a refresh flag (clauses 5.9.15, 5.9.16, 5.9.20, 5.9.21) ----
 */
urdos_eim_status urdos_eim_decode_immediate_enable(const uint8_t *request, size_t len, bool *refresh);
urdos_eim_status urdos_eim_decode_rollback(const uint8_t *request, size_t len, bool *refresh);
urdos_eim_status urdos_eim_decode_execute_fallback(const uint8_t *request, size_t len, bool *refresh);
urdos_eim_status urdos_eim_decode_return_from_fallback(const uint8_t *request, size_t len, bool *refresh);

/* The responses of one code: 'BF5A', 'BF5D', 'BF5E' and 'BF59'. Each is URDOS_EIM_CODE_RESPONSE octets. */
#define URDOS_EIM_CODE_RESPONSE 6u
void urdos_eim_encode_immediate_enable(urdos_der_out *out, uint8_t code);
void urdos_eim_encode_execute_fallback(urdos_der_out *out, uint8_t code);
void urdos_eim_encode_return_from_fallback(urdos_der_out *out, uint8_t code);
/*
 * ProfileRollbackResponse. package_result is a whole EuiccPackageResult ('BF51' ...) outside the writer's buffer, or
 * NULL; it has to be there with ok (clause 5.9.16) and is written with no other code.
 */
void urdos_eim_encode_rollback(urdos_der_out *out, uint8_t code, const uint8_t *package_result, size_t len);

/*
 * ---- ConfigureImmediateProfileEnabling (clause 5.9.17) ----
 */
urdos_eim_status urdos_eim_decode_configure_immediate(const uint8_t *request, size_t len, urdos_eim_immediate *immediate);
void urdos_eim_encode_configure_immediate(urdos_der_out *out, uint8_t code);

/*
 * ---- GetConnectivityParameters (clause 5.9.24) ----
 */
urdos_eim_status urdos_eim_decode_connectivity(const uint8_t *request, size_t len);
/* connectivityParameters; http_params NULL for none of them (the member is OPTIONAL). */
void urdos_eim_encode_connectivity(urdos_der_out *out, const uint8_t *http_params, size_t len);
void urdos_eim_encode_connectivity_error(urdos_der_out *out, uint8_t code);

#endif
