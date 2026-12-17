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
 * UrdOS: the ES10 codec of the functions that read or set the eUICC's own data, and the table of every ES10 function.
 *
 * Card side only: a request (the terminal's) is decoded, a response (the card's) is encoded. Nothing here holds state,
 * reads a file or calls the crypto library: what a response is made of is handed in, and what a request says is handed
 * out with pointers into the request's own octets. The types are those of SGP.22 v2.7 clause 5.7 and of SGP.32 v1.3
 * clauses 5.8 and 5.9; where the two documents give a function another tag or another type, `urdos_es10_form` selects.
 *
 * A request arrives whole (STORE DATA is put together first, SGP.22 v2.7 clause 5.7.2) and is read with
 * `urdos_der_in_next`; a response is written with `urdos_der_out_*`, from the end of the caller's buffer.
 */
#ifndef URDOS_ES10_INFO_H
#define URDOS_ES10_INFO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/der_out.h"
#include "urdos/es10.h"

/*
 * What a decoder of this file says of a request (urdos_es10_status): URDOS_ES10_FINE; URDOS_ES10_BAD, not DER or not a
 * value of the type, '6A 80' (SGP.22 v2.7 clause 5.7.2); and from GetEID alone URDOS_ES10_TAG_LIST.
 */


/*
 * ---- the ES10 functions ----
 *
 * X(name, tag number, request type, SGP.22 v2.7 interface, clause, SGP.32 v1.3 interface, clause, who builds it)
 *
 * One row per request tag: every function of SGP.22 v2.7 clauses 5.7.3 to 5.7.22 (20 functions, 21 tags: GetEUICCInfo
 * has two) and of SGP.32 v1.3 clauses 5.8.1 and 5.9.1 to 5.9.25 (26 functions, 27 tags), and the one request that
 * comes to the ISD-R by the same transport without being a function of ES10: the activation of the LPAe (SGP.22 v2.7
 * clause 5.7.1) or of the IPAe (SGP.32 v1.3 clause 3.8.4), 'BF42'. Every tag is context-specific and constructed. An
 * interface of "" says the document does not have the function under this tag.
 *
 * Who builds it: INFO is this file; PROFILES (urdos/es10_profile.h), SESSION (urdos/es10_rsp.h) and
 * EIM (urdos/eim_codec.h) are the codecs beside it; NONE is a function the card does not have (there
 * is none: LoadCRL is the session's, core/src/rsp_session.c urdos_rsp_load_crl, claimed by crlSupport
 * to an SGP.22 LPAd alone, core/src/isdr.c urdos_isdr_rsp_capability); OPEN is a function no codec
 * has: the activation of the LPAe or IPAe (core/src/ipae_activation.c and core/src/lpae.c answer it
 * beside the codecs); the two functions of the Emergency Profile are EIM's (core/src/emergency.c).
 *
 * LoadBoundProfilePackage is the one function whose data is not one value: the first STORE DATA holds the tag and the
 * length of 'BF36' and only its first member, and the blocks after it begin with the tags of the package's parts
 * (SGP.22 v2.7 clauses 2.5.5 and 5.7.6).
 */
#define URDOS_ES10_FUNCTIONS(X)                                                                                                       \
    X(GET_EUICC_INFO1, 0x20u, "GetEuiccInfo1Request", "ES10b", "5.7.8", "ES10b", "5.9.2", INFO)                                       \
    X(PREPARE_DOWNLOAD, 0x21u, "PrepareDownloadRequest", "ES10b", "5.7.5", "ES10b", "5.9.7", SESSION)                                 \
    X(GET_EUICC_INFO2, 0x22u, "GetEuiccInfo2Request", "ES10b", "5.7.8", "ES10b", "5.9.2", INFO)                                       \
    X(LIST_NOTIFICATION, 0x28u, "ListNotificationRequest", "ES10b", "5.7.9", "", "", PROFILES)                                        \
    X(SET_NICKNAME, 0x29u, "SetNicknameRequest", "ES10c", "5.7.21", "", "", PROFILES)                                                 \
    X(RETRIEVE_NOTIFICATIONS_LIST, 0x2Bu, "RetrieveNotificationsListRequest", "ES10b", "5.7.10", "ES10b", "5.9.11", PROFILES)         \
    X(GET_PROFILES_INFO, 0x2Du, "ProfileInfoListRequest", "ES10c", "5.7.15", "ES10b", "5.9.14", PROFILES)                             \
    X(GET_EUICC_CHALLENGE, 0x2Eu, "GetEuiccChallengeRequest", "ES10b", "5.7.7", "ES10b", "5.9.3", INFO)                               \
    X(REMOVE_NOTIFICATION_FROM_LIST, 0x30u, "NotificationSentRequest", "ES10b", "5.7.11", "ES10b", "5.9.12", PROFILES)                \
    X(ENABLE_PROFILE, 0x31u, "EnableProfileRequest", "ES10c", "5.7.16", "", "", PROFILES)                                             \
    X(DISABLE_PROFILE, 0x32u, "DisableProfileRequest", "ES10c", "5.7.17", "", "", PROFILES)                                           \
    X(DELETE_PROFILE, 0x33u, "DeleteProfileRequest", "ES10c", "5.7.18", "", "", PROFILES)                                             \
    X(EUICC_MEMORY_RESET_SGP22, 0x34u, "EuiccMemoryResetRequest", "ES10c", "5.7.19", "", "", INFO)                                    \
    X(LOAD_CRL, 0x35u, "LoadCRLRequest", "ES10b", "5.7.12", "", "", SESSION)                                                             \
    X(LOAD_BOUND_PROFILE_PACKAGE, 0x36u, "BoundProfilePackage", "ES10b", "5.7.6", "ES10b", "5.9.8", SESSION)                          \
    X(AUTHENTICATE_SERVER, 0x38u, "AuthenticateServerRequest", "ES10b", "5.7.13", "ES10b", "5.9.6", SESSION)                          \
    X(GET_EUICC_CONFIGURED_ADDRESSES, 0x3Cu, "EuiccConfiguredAddressesRequest", "ES10a", "5.7.3", "ES10a", "5.8.1", INFO)             \
    X(GET_EID, 0x3Eu, "GetEuiccDataRequest", "ES10c", "5.7.20", "ES10b", "5.9.19", INFO)                                              \
    X(SET_DEFAULT_DP_ADDRESS_SGP22, 0x3Fu, "SetDefaultDpAddressRequest", "ES10a", "5.7.4", "", "", INFO)                              \
    X(CANCEL_SESSION, 0x41u, "CancelSessionRequest", "ES10b", "5.7.14", "ES10b", "5.9.9", SESSION)                                    \
    X(ACTIVATE_LPAE_OR_IPAE, 0x42u, "LpaeActivationRequest", "ISD-R", "5.7.1", "ISD-R", "3.8.4", OPEN)                                \
    X(GET_RAT, 0x43u, "GetRatRequest", "ES10b", "5.7.22", "ES10b", "5.9.13", INFO)                                                    \
    X(LOAD_EUICC_PACKAGE, 0x51u, "EuiccPackageRequest", "", "", "ES10b", "5.9.1", EIM)                                                \
    X(GET_EIM_CONFIGURATION_DATA, 0x55u, "GetEimConfigurationDataRequest", "", "", "ES10b", "5.9.18", EIM)                            \
    X(GET_CERTS, 0x56u, "GetCertsRequest", "", "", "ES10b", "5.9.10", INFO)                                                           \
    X(ADD_INITIAL_EIM, 0x57u, "AddInitialEimRequest", "", "", "ES10b", "5.9.4", EIM)                                                  \
    X(PROFILE_ROLLBACK, 0x58u, "ProfileRollbackRequest", "", "", "ES10b", "5.9.16", EIM)                                              \
    X(CONFIGURE_IMMEDIATE_PROFILE_ENABLING, 0x59u, "ConfigureImmediateProfileEnablingRequest", "", "", "ES10b", "5.9.17", EIM)        \
    X(IMMEDIATE_ENABLE, 0x5Au, "ImmediateEnableRequest", "", "", "ES10b", "5.9.15", EIM)                                              \
    X(ENABLE_EMERGENCY_PROFILE, 0x5Bu, "EnableEmergencyProfileRequest", "", "", "ES10b", "5.9.22", EIM)                               \
    X(DISABLE_EMERGENCY_PROFILE, 0x5Cu, "DisableEmergencyProfileRequest", "", "", "ES10b", "5.9.23", EIM)                             \
    X(EXECUTE_FALLBACK_MECHANISM, 0x5Du, "ExecuteFallbackMechanismRequest", "", "", "ES10b", "5.9.20", EIM)                           \
    X(RETURN_FROM_FALLBACK, 0x5Eu, "ReturnFromFallbackRequest", "", "", "ES10b", "5.9.21", EIM)                                       \
    X(GET_CONNECTIVITY_PARAMETERS, 0x5Fu, "GetConnectivityParametersRequest", "", "", "ES10b", "5.9.24", EIM)                         \
    X(EUICC_MEMORY_RESET_SGP32, 0x64u, "EuiccMemoryResetRequest", "", "", "ES10b", "5.9.5", INFO)                                     \
    X(SET_DEFAULT_DP_ADDRESS_SGP32, 0x65u, "SetDefaultDpAddressRequest", "", "", "ES10b", "5.9.25", INFO)

typedef enum {
    URDOS_ES10_BUILDER_INFO = 0, /* this file */
    URDOS_ES10_BUILDER_PROFILES, /* profiles and notifications */
    URDOS_ES10_BUILDER_SESSION,  /* the RSP session */
    URDOS_ES10_BUILDER_EIM,      /* eIM packages, eIM configuration and the IPA's own functions */
    URDOS_ES10_BUILDER_NONE,     /* the card does not have the function */
    URDOS_ES10_BUILDER_OPEN      /* no codec has it */
} urdos_es10_builder;

/* The tag of a function's request, as the DER reader and writer have it. */
#define URDOS_ES10_TAG(number) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (number))

typedef enum {
#define URDOS_ES10_FUNCTION_ENUM(name, number, type, if22, clause22, if32, clause32, builder) URDOS_ES10_##name = (number),
    URDOS_ES10_FUNCTIONS(URDOS_ES10_FUNCTION_ENUM)
#undef URDOS_ES10_FUNCTION_ENUM
    URDOS_ES10_NO_FUNCTION = 0
} urdos_es10_function;

/* A function as the card's dispatch needs it; the names and clauses of the table above are for its readers and tests. */
typedef struct urdos_es10_function_row {
    uint8_t number;  /* of the tag: 'BF' and this octet */
    uint8_t builder; /* urdos_es10_builder */
    bool sgp22;      /* SGP.22 v2.7 has the function under this tag */
    bool sgp32;      /* SGP.32 v1.3 has it */
} urdos_es10_function_row;

/*
 * The tag of the request's outermost value, read from its first octets alone. The length that follows the tag is not
 * judged here, because the first block of LoadBoundProfilePackage claims more than it holds (see the table); each
 * decoder below judges the whole of its request. URDOS_ES10_BAD: nothing, a tag that is cut or not in its shortest form.
 */
urdos_es10_status urdos_es10_request_tag(const uint8_t *data, size_t len, urdos_der_tag *tag);
/* The row of a request tag; NULL for a tag that is no function of either document ('6A 88', SGP.22 v2.7 clause 5.7.2). */
const urdos_es10_function_row *urdos_es10_function_of(urdos_der_tag tag);

/*
 * ---- result codes ----
 *
 * X(name, value, SGP.22 v2.7 has it, SGP.32 v1.3 has it). An encoder refuses a value its form does not have.
 */
/* setDefaultDpAddressResult (SGP.22 v2.7 clause 5.7.4, SGP.32 v1.3 clause 5.9.25). */
#define URDOS_ES10_SET_DEFAULT_DP_ADDRESS_RESULTS(X)                                                                                  \
    X(SET_DEFAULT_DP_ADDRESS_OK, 0u, true, true)                                                                                      \
    X(SET_DEFAULT_DP_ADDRESS_UNDEFINED_ERROR, 127u, true, true)
/* resetResult (SGP.22 v2.7 clause 5.7.19, SGP.32 v1.3 clause 5.9.5). */
#define URDOS_ES10_MEMORY_RESET_RESULTS(X)                                                                                            \
    X(MEMORY_RESET_OK, 0u, true, true)                                                                                                \
    X(MEMORY_RESET_NOTHING_TO_DELETE, 1u, true, true)                                                                                 \
    X(MEMORY_RESET_CAT_BUSY, 5u, true, true)                                                                                          \
    X(MEMORY_RESET_ECALL_ACTIVE, 104u, false, true)                                                                                   \
    X(MEMORY_RESET_UNDEFINED_ERROR, 127u, true, true)
/* resetEimResult (SGP.32 v1.3 clause 5.9.5). */
#define URDOS_ES10_RESET_EIM_RESULTS(X)                                                                                               \
    X(RESET_EIM_OK, 0u, false, true)                                                                                                  \
    X(RESET_EIM_NOTHING_TO_DELETE, 1u, false, true)                                                                                   \
    X(RESET_EIM_NOT_SUPPORTED, 2u, false, true)                                                                                       \
    X(RESET_EIM_UNDEFINED_ERROR, 127u, false, true)
/* resetImmediateEnableConfigResult (SGP.32 v1.3 clause 5.9.5). */
#define URDOS_ES10_RESET_IEC_RESULTS(X)                                                                                               \
    X(RESET_IEC_OK, 0u, false, true)                                                                                                  \
    X(RESET_IEC_NOT_SUPPORTED, 1u, false, true)                                                                                       \
    X(RESET_IEC_UNDEFINED_ERROR, 127u, false, true)
/* getCertsError (SGP.32 v1.3 clause 5.9.10). */
#define URDOS_ES10_CERTS_ERRORS(X)                                                                                                    \
    X(CERTS_INVALID_CI_PKID, 1u, false, true)                                                                                         \
    X(CERTS_UNDEFINED_ERROR, 127u, false, true)
/* euiccCategory of EUICCInfo2 (SGP.22 v2.7 clause 5.7.8, SGP.32 v1.3 clause 5.9.2). */
#define URDOS_ES10_EUICC_CATEGORIES(X)                                                                                                \
    X(CATEGORY_OTHER, 0u, true, true)                                                                                                 \
    X(CATEGORY_BASIC_EUICC, 1u, true, true)                                                                                           \
    X(CATEGORY_MEDIUM_EUICC, 2u, true, true)                                                                                          \
    X(CATEGORY_CONTACTLESS_EUICC, 3u, true, true)
/*
 * RspCapability (SGP.22 v2.7 clause 5.7.8, page 205), every named bit: X(name, bit). Bits 6 to 18 and 20 to 25 are "out
 * of scope of this version of the specification" ("reserved for SGP.22 v3.x", page 207) and are never set in this
 * type; SGP.32 v1.3 clause 5.9.2 takes the type unchanged. Which bit the card claims, each with the function behind it,
 * is core/src/isdr.c's (urdos_isdr_rsp_capability).
 */
#define URDOS_ES10_RSP_CAPABILITIES(X)                                                                                                \
    X(ADDITIONAL_PROFILE, 0u)                                                                                                         \
    X(CRL_SUPPORT, 1u)                                                                                                                \
    X(RPM_SUPPORT, 2u)                                                                                                                \
    X(TEST_PROFILE_SUPPORT, 3u)                                                                                                       \
    X(DEVICE_INFO_EXTENSIBILITY_SUPPORT, 4u)                                                                                          \
    X(SERVICE_SPECIFIC_DATA_SUPPORT, 5u)                                                                                              \
    X(OS_UPDATE_SUPPORT, 19u)                                                                                                         \
    X(IOT_SPECIFIC_METADATA_SUPPORT, 26u)                                                                                             \
    X(MSL_CHECK_SUPPORT, 27u)                                                                                                         \
    X(RSP_SERVER_TEST_PROFILE_ALLOWLIST_CHECK_SUPPORT, 28u)
/* The positions of the type, the last named one included. */
#define URDOS_ES10_RSP_CAPABILITY_BITS 29u

typedef enum {
#define URDOS_ES10_RSP_CAPABILITY_ENUM(name, bit) URDOS_ES10_RSP_##name = (bit),
    URDOS_ES10_RSP_CAPABILITIES(URDOS_ES10_RSP_CAPABILITY_ENUM)
#undef URDOS_ES10_RSP_CAPABILITY_ENUM
    URDOS_ES10_RSP_CAPABILITY_END = URDOS_ES10_RSP_CAPABILITY_BITS
} urdos_es10_rsp_capability;

/* treProperties of EUICCInfo2 (SGP.22 v2.7 clause 5.7.8, SGP.32 v1.3 clause 5.9.2): X(name, bit). */
#define URDOS_ES10_TRE_PROPERTIES(X)                                                                                                  \
    X(TRE_IS_DISCRETE, 0u)                                                                                                            \
    X(TRE_IS_INTEGRATED, 1u)                                                                                                          \
    X(TRE_USES_REMOTE_MEMORY, 2u)

typedef enum {
#define URDOS_ES10_TRE_ENUM(name, bit) URDOS_ES10_##name = (bit),
    URDOS_ES10_TRE_PROPERTIES(URDOS_ES10_TRE_ENUM)
#undef URDOS_ES10_TRE_ENUM
    URDOS_ES10_TRE_END
} urdos_es10_tre_property;

/* IpaMode (SGP.32 v1.3 clause 5.9.2). LpaMode, in its place in SGP.22 v2.7 clause 5.7.8, is an INTEGER with no names. */
#define URDOS_ES10_IPA_MODES(X)                                                                                                       \
    X(IPA_MODE_IPAD, 0u, false, true)                                                                                                 \
    X(IPA_MODE_IPAE, 1u, false, true)

#define URDOS_ES10_RESULT_ENUM(name, value, sgp22, sgp32) URDOS_ES10_##name = (value),
typedef enum { URDOS_ES10_SET_DEFAULT_DP_ADDRESS_RESULTS(URDOS_ES10_RESULT_ENUM) } urdos_es10_set_default_dp_address_result;
typedef enum { URDOS_ES10_MEMORY_RESET_RESULTS(URDOS_ES10_RESULT_ENUM) } urdos_es10_memory_reset_result;
typedef enum { URDOS_ES10_RESET_EIM_RESULTS(URDOS_ES10_RESULT_ENUM) } urdos_es10_reset_eim_result;
typedef enum { URDOS_ES10_RESET_IEC_RESULTS(URDOS_ES10_RESULT_ENUM) } urdos_es10_reset_iec_result;
typedef enum { URDOS_ES10_CERTS_ERRORS(URDOS_ES10_RESULT_ENUM) } urdos_es10_certs_error;
typedef enum { URDOS_ES10_EUICC_CATEGORIES(URDOS_ES10_RESULT_ENUM) } urdos_es10_euicc_category;
typedef enum { URDOS_ES10_IPA_MODES(URDOS_ES10_RESULT_ENUM) } urdos_es10_ipa_mode;
#undef URDOS_ES10_RESULT_ENUM

/*
 * resetOptions of EuiccMemoryResetRequest: X(name, bit, SGP.22 v2.7 has it, SGP.32 v1.3 has it). Three bits in SGP.22
 * v2.7 clause 5.7.19, seven in SGP.32 v1.3 clause 5.9.5. Bit n of the BIT STRING is 1 << n of `options` below.
 */
#define URDOS_ES10_RESET_OPTIONS(X)                                                                                                   \
    X(RESET_OPERATIONAL_PROFILES, 0u, true, true)                                                                                     \
    X(RESET_FIELD_LOADED_TEST_PROFILES, 1u, true, true)                                                                               \
    X(RESET_DEFAULT_SMDP_ADDRESS, 2u, true, true)                                                                                     \
    X(RESET_PRE_LOADED_TEST_PROFILES, 3u, false, true)                                                                                \
    X(RESET_PROVISIONING_PROFILES, 4u, false, true)                                                                                   \
    X(RESET_EIM_CONFIG_DATA, 5u, false, true)                                                                                         \
    X(RESET_IMMEDIATE_ENABLE_CONFIG, 6u, false, true)

typedef enum {
#define URDOS_ES10_OPTION_ENUM(name, bit, sgp22, sgp32) URDOS_ES10_##name = 1 << (bit),
    URDOS_ES10_RESET_OPTIONS(URDOS_ES10_OPTION_ENUM)
#undef URDOS_ES10_OPTION_ENUM
    URDOS_ES10_RESET_NOTHING = 0
} urdos_es10_reset_option;

/*
 * ---- requests ----
 *
 * Every decoder takes the request whole: its outermost value is the function's tag and ends where the data ends, its
 * members come in the order of the type, a member the type does not know is passed over behind the last member the type
 * has (the place where a later version adds members: both modules are EXTENSIBILITY IMPLIED) and is refused anywhere
 * else, and a member of the type that comes twice or out of its place is refused.
 */
/* The requests with no member: GetEuiccConfiguredAddresses, GetEUICCInfo1 and 2, GetEUICCChallenge, GetRAT. */
urdos_es10_status urdos_es10_configured_addresses_request(const uint8_t *data, size_t len);
urdos_es10_status urdos_es10_euicc_info1_request(const uint8_t *data, size_t len);
urdos_es10_status urdos_es10_euicc_info2_request(const uint8_t *data, size_t len);
urdos_es10_status urdos_es10_euicc_challenge_request(const uint8_t *data, size_t len);
urdos_es10_status urdos_es10_rat_request(const uint8_t *data, size_t len);

/*
 * SetDefaultDpAddress: 'BF3F' (SGP.22 v2.7 clause 5.7.4) or 'BF65' (SGP.32 v1.3 clause 5.9.25). The address is
 * well-formed UTF-8, in the request's octets; one of no octets removes the address the card has.
 */
urdos_es10_status urdos_es10_set_default_dp_address_request(const uint8_t *data, size_t len, urdos_es10_form form,
                                                            urdos_es10_octets *address);

/* GetEID (SGP.22 v2.7 clause 5.7.20): fine only for the tag list '5A'. */
urdos_es10_status urdos_es10_eid_request(const uint8_t *data, size_t len);

typedef struct urdos_es10_memory_reset {
    /* The bits set among the first 32, bit n as 1 << n: see URDOS_ES10_RESET_OPTIONS. */
    uint32_t options;
    /* A bit is set that the form's list does not name (or one beyond the 32). */
    bool unnamed;
} urdos_es10_memory_reset;

/* eUICCMemoryReset: 'BF34' (SGP.22 v2.7 clause 5.7.19) or 'BF64' (SGP.32 v1.3 clause 5.9.5). */
urdos_es10_status urdos_es10_memory_reset_request(const uint8_t *data, size_t len, urdos_es10_form form, urdos_es10_memory_reset *request);

typedef struct urdos_es10_certs {
    bool has_ci_pkid;
    urdos_es10_octets ci_pkid; /* in the request's octets */
} urdos_es10_certs;

/* GetCerts (SGP.32 v1.3 clause 5.9.10). */
urdos_es10_status urdos_es10_certs_request(const uint8_t *data, size_t len, urdos_es10_certs *request);

/*
 * ---- responses ----
 *
 * Each is written before what the writer holds, so a caller can put it inside a value of its own. An input that is no
 * value of the type (a string that is not UTF-8 or longer than its bound, a result the form does not have, a list with
 * no pointer) makes the writer's output void, as no room does; the answer is the writer's state after the call.
 */
typedef struct urdos_es10_configured_addresses {
    bool has_default_dp_address;
    urdos_es10_octets default_dp_address; /* UTF-8 */
    urdos_es10_octets root_ds_address;    /* UTF-8; the type has it always */
} urdos_es10_configured_addresses;

/* EuiccConfiguredAddressesResponse (SGP.22 v2.7 clause 5.7.3; SGP.32 v1.3 clause 5.8.1 has it unchanged). */
bool urdos_es10_configured_addresses_response(urdos_der_out *out, const urdos_es10_configured_addresses *addresses);

/* SetDefaultDpAddressResponse under 'BF3F' or 'BF65'. */
bool urdos_es10_set_default_dp_address_response(urdos_der_out *out, urdos_es10_form form, urdos_es10_set_default_dp_address_result result);

typedef struct urdos_es10_euicc_info1 {
    uint8_t svn[URDOS_ES10_VERSION];
    /* Each a SubjectKeyIdentifier, the most preferred first (SGP.22 v2.7 clause 5.7.8). */
    const urdos_es10_octets *ci_pkid_verification;
    size_t ci_pkid_verification_count;
    const urdos_es10_octets *ci_pkid_signing;
    size_t ci_pkid_signing_count;
} urdos_es10_euicc_info1;

/* EUICCInfo1 (SGP.22 v2.7 clause 5.7.8; SGP.32 v1.3 clause 5.9.2 has it unchanged). */
bool urdos_es10_euicc_info1_response(urdos_der_out *out, const urdos_es10_euicc_info1 *info);

/*
 * EUICCInfo2: every member of SGP.22 v2.7 clause 5.7.8 and of SGP.32 v1.3 clause 5.9.2, in the order of the type. The
 * two differ in two members: [16] is lpaMode (an INTEGER) in SGP.22 and ipaMode (ipad, ipae) in SGP.32, and [20]
 * iotSpecificInfo has no member in SGP.22 and four in SGP.32. Which members a card of either document may send
 * (neither lets it send [17], [18] and [19]; SGP.32 wants [16] and [20]) is the caller's to know: this writes the type.
 */
typedef struct urdos_es10_euicc_info2 {
    uint8_t profile_version[URDOS_ES10_VERSION];  /* [1] */
    uint8_t svn[URDOS_ES10_VERSION];              /* [2] */
    uint8_t firmware_version[URDOS_ES10_VERSION]; /* [3] */
    urdos_es10_octets ext_card_resource;          /* [4] */
    urdos_es10_bits uicc_capability;              /* [5] */
    bool has_ts102241_version;                    /* [6] */
    uint8_t ts102241_version[URDOS_ES10_VERSION];
    bool has_globalplatform_version; /* [7] */
    uint8_t globalplatform_version[URDOS_ES10_VERSION];
    urdos_es10_bits rsp_capability;                /* [8] */
    const urdos_es10_octets *ci_pkid_verification; /* [9] */
    size_t ci_pkid_verification_count;
    const urdos_es10_octets *ci_pkid_signing; /* [10] */
    size_t ci_pkid_signing_count;
    bool has_category; /* [11] */
    urdos_es10_euicc_category category;
    bool has_forbidden_pprs; /* [25] */
    urdos_es10_bits forbidden_pprs;
    uint8_t pp_version[URDOS_ES10_VERSION];     /* no tag of its own: an OCTET STRING */
    urdos_es10_octets sas_accreditation_number; /* UTF-8, 0 to 64 characters */
    bool has_certification_data;                /* [12] */
    urdos_es10_octets platform_label;           /* UTF-8 */
    urdos_es10_octets discovery_base_url;       /* UTF-8 */
    bool has_tre_properties;                    /* [13] */
    urdos_es10_bits tre_properties;
    bool has_tre_product_reference; /* [14] */
    urdos_es10_octets tre_product_reference; /* UTF-8 */
    bool has_additional_profile_versions; /* [15] */
    const uint8_t *additional_profile_versions; /* three octets each */
    size_t additional_profile_versions_count;
    bool has_ipa_mode; /* [16]: lpaMode in the SGP.22 form, where any value up to 32 bits goes */
    uint32_t ipa_mode; /* urdos_es10_ipa_mode in the SGP.32 form */
    bool has_ci_pkid_signing_v3; /* [17] */
    const urdos_es10_octets *ci_pkid_signing_v3;
    size_t ci_pkid_signing_v3_count;
    bool has_additional_euicc_info; /* [18] */
    urdos_es10_octets additional_euicc_info; /* 0 to 32 octets */
    bool has_highest_svn; /* [19] */
    uint8_t highest_svn[URDOS_ES10_VERSION];
    bool has_iot_specific_info; /* [20]; what follows is written in the SGP.32 form only */
    const uint8_t *iot_versions; /* three octets each, one at least */
    size_t iot_versions_count;
    bool ecall_supported;
    bool fallback_supported;
    bool fallback_allowed_update_supported;
    bool has_minimum_security_level; /* [21] */
    uint8_t minimum_security_level;
    /*
     * An extension of UrdOS's own (urdos/ipae_ext.h): urdosExtensions [PRIVATE 20] behind the type's last member
     * (SGP.32 v1.3's module is EXTENSIBILITY IMPLIED): the module's version, the operations the card has (a BIT STRING
     * of named bits) and pollNow. Set in the answer to GetEUICCInfo2 and IpaEuiccData only, never in euiccSigned1.
     */
    bool has_urdos_extensions;
    uint32_t urdos_version;
    uint32_t urdos_operations;
    bool urdos_poll_now;
} urdos_es10_euicc_info2;

bool urdos_es10_euicc_info2_response(urdos_der_out *out, urdos_es10_form form, const urdos_es10_euicc_info2 *info);

/* GetEuiccChallengeResponse (SGP.22 v2.7 clause 5.7.7). */
bool urdos_es10_euicc_challenge_response(urdos_der_out *out, const uint8_t challenge[URDOS_ES10_OCTET16]);

/* GetEuiccDataResponse (SGP.22 v2.7 clause 5.7.20). */
bool urdos_es10_eid_response(urdos_der_out *out, const uint8_t eid[URDOS_ES10_OCTET16]);

/* An OperatorId (SGP.22 v2.7 clause 2.4a.1.2). A gid that is there with no octets is a wildcard, one that is not there
 * matches only a profile owner without it (clause 2.9.2.1): the two are not the same. */
typedef struct urdos_es10_operator {
    uint8_t mcc_mnc[URDOS_ES10_MCC_MNC];
    bool has_gid1;
    urdos_es10_octets gid1;
    bool has_gid2;
    urdos_es10_octets gid2;
} urdos_es10_operator;

/* A ProfilePolicyAuthorisationRule (SGP.22 v2.7 clause 5.7.22). */
typedef struct urdos_es10_rat_rule {
    urdos_es10_bits ppr_ids; /* PprIds, clause 2.4a.1.1 */
    const urdos_es10_operator *allowed_operators;
    size_t allowed_operators_count;
    urdos_es10_bits ppr_flags; /* consentRequired is bit 0 */
} urdos_es10_rat_rule;

/* GetRatResponse (SGP.22 v2.7 clause 5.7.22): the rules in the order they are stored; none is a table too. */
bool urdos_es10_rat_response(urdos_der_out *out, const urdos_es10_rat_rule *rules, size_t count);
/* GetRatResponse with the rules of a table as they are stored, ProfilePolicyAuthorisationRules in DER one after the
 * other (urdos/rat.h); no octet is a table with no rule. */
bool urdos_es10_rat_response_stored(urdos_der_out *out, const uint8_t *rules, size_t len);

typedef struct urdos_es10_memory_reset_results {
    urdos_es10_memory_reset_result result;
    /* The two that follow are SGP.32's; the SGP.22 form refuses them. */
    bool has_eim_result;
    urdos_es10_reset_eim_result eim_result;
    bool has_iec_result;
    urdos_es10_reset_iec_result iec_result;
} urdos_es10_memory_reset_results;

/* EuiccMemoryResetResponse under 'BF34' (SGP.22 v2.7 clause 5.7.19) or 'BF64' (SGP.32 v1.3 clause 5.9.5). */
bool urdos_es10_memory_reset_response(urdos_der_out *out, urdos_es10_form form, const urdos_es10_memory_reset_results *results);

/*
 * GetCertsResponse, certs (SGP.32 v1.3 clause 5.9.10). Each certificate is handed in as it is stored, one DER
 * Certificate whole; its SEQUENCE tag gives way to 'A5' or 'A6', because the member's tag is implicit.
 */
bool urdos_es10_certs_response(urdos_der_out *out, urdos_es10_octets eum_certificate, urdos_es10_octets euicc_certificate);
/* GetCertsResponse, getCertsError. */
bool urdos_es10_certs_error_response(urdos_der_out *out, urdos_es10_certs_error error);

#endif
