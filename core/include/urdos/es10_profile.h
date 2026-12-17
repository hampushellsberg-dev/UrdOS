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
 * UrdOS: the ES10 codec of profiles and notifications, card side. It decodes what the terminal sends and encodes what
 * the card answers, for SGP.22 v2.7 (clauses 2.5.6, 5.5.3, 5.7.9 to 5.7.11, 5.7.15 to 5.7.18, 5.7.21) and SGP.32 v1.3
 * (clauses 4.4, 5.5, 5.9.11, 5.9.12, 5.9.14). It holds no state, reads no file and calls no crypto: a request is handed
 * out as a struct whose pointers lead into the request's own octets, and a response is made of what the caller hands in.
 *
 * A request is in memory whole and is walked with urdos_der_in_next; a response is written with urdos_der_out_* into the
 * caller's buffer, from its end (urdos/der_out.h). A list is written by one call for each entry and one for its end,
 * which takes the mark of the output from before the first entry; the entries come out in the reverse of the order of
 * the calls, and both documents let the card give them in any order.
 *
 * The module is RSPDefinitions with AUTOMATIC TAGS and EXTENSIBILITY IMPLIED (SGP.22 v2.7 clause 2.4a). A member no
 * document names is passed over where the extension marker of its SEQUENCE is, behind the last member of the type, and
 * refused anywhere else; a CHOICE alternative nobody names is refused.
 */
#ifndef URDOS_ES10_PROFILE_H
#define URDOS_ES10_PROFILE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/der_out.h"
#include "urdos/es10.h"
#include "urdos/sw.h"

/*
 * What a decode of this file says (urdos_es10_status). SGP.22 v2.7 clause 5.7.2 has '6A 80' for "an incorrect/invalid
 * data field encoding (i.e. not a DER data object)" and puts every "function specific error" in the response data.
 * URDOS_ES10_NOT_DER (not DER, or cut, or octets behind the request) and URDOS_ES10_NOT_TYPE (DER, and no value of the
 * request's type) are both '6A 80'; they are kept apart so that the command layer maps them in one place.
 * URDOS_ES10_RESULT is a value of the type that the function answers with a result code of its own: `result`.
 */

/* ---- lengths the module fixes (SGP.22 v2.7 clause 2.4a.1.0 and the types below) ---- */

/* SuccessResult.aid is SIZE (5..16) (clause 2.5.6). */
#define URDOS_ES10_PIR_AID_MIN 5u
/* UTF8String sizes count characters (ITU-T X.680 (02/2021) clause 51.5.4), each up to four octets (RFC 3629 clause 4). */
#define URDOS_ES10_NICKNAME_CHARACTERS 64u
#define URDOS_ES10_PROVIDER_CHARACTERS 32u
#define URDOS_ES10_NAME_CHARACTERS 64u
#define URDOS_ES10_ICON_MAX 1024u

/* ---- ProfileInfo ---- */

/*
 * X(name, class and form, tag number, the tag as the tag list writes it, in the default set of SGP.22 v2.7 clause
 * 5.7.15, in the default set of a listProfileInfo of SGP.32 v1.3 clause 2.11.1.1.3).
 *
 * ProfileInfo whole, in the order of the type: SGP.22 v2.7 clause 5.7.15 and SGP.32 v1.3 clause 4.4 have the same 18
 * members. A member's bit is its place here, in `present` of a profile and in the members a request asks for.
 */
#define URDOS_ES10_PROFILE_MEMBERS(X)                  \
    X(ICCID, 0x40u, 26u, "5A", 1, 1)                   \
    X(AID, 0x40u, 15u, "4F", 1, 1)                     \
    X(STATE, 0x80u, 112u, "9F70", 1, 1)                \
    X(NICKNAME, 0x80u, 16u, "90", 1, 0)                \
    X(PROVIDER, 0x80u, 17u, "91", 1, 1)                \
    X(NAME, 0x80u, 18u, "92", 1, 1)                    \
    X(ICON_TYPE, 0x80u, 19u, "93", 1, 0)               \
    X(ICON, 0x80u, 20u, "94", 1, 0)                    \
    X(CLASS, 0x80u, 21u, "95", 1, 1)                   \
    X(NOTIFICATIONS, 0xA0u, 22u, "B6", 0, 0)           \
    X(OWNER, 0xA0u, 23u, "B7", 0, 0)                   \
    X(DP_DATA, 0xA0u, 24u, "B8", 0, 0)                 \
    X(PPR, 0x80u, 25u, "99", 0, 0)                     \
    X(SERVICE_DATA, 0xA0u, 34u, "BF22", 0, 0)          \
    X(ECALL, 0x80u, 123u, "9F7B", 0, 1)                \
    X(FALLBACK_ATTRIBUTE, 0x80u, 38u, "9F26", 0, 1)    \
    X(FALLBACK_ALLOWED, 0x80u, 103u, "9F67", 0, 1)     \
    X(IOT, 0xA0u, 100u, "BF64", 0, 0)

enum {
#define URDOS_ES10_MEMBER_INDEX(name, form, number, text, sgp22, psmo) URDOS_ES10_MEMBER_##name,
    URDOS_ES10_PROFILE_MEMBERS(URDOS_ES10_MEMBER_INDEX)
#undef URDOS_ES10_MEMBER_INDEX
    URDOS_ES10_MEMBER_COUNT
};

enum {
#define URDOS_ES10_MEMBER_BIT(name, form, number, text, sgp22, psmo) URDOS_ES10_HAS_##name = 1 << URDOS_ES10_MEMBER_##name,
    URDOS_ES10_PROFILE_MEMBERS(URDOS_ES10_MEMBER_BIT)
#undef URDOS_ES10_MEMBER_BIT
    URDOS_ES10_HAS_EVERY = (1 << URDOS_ES10_MEMBER_COUNT) - 1
};

/* What a request with no tag list gets: the tags marked (*) in SGP.22 v2.7 clause 5.7.15. */
extern const uint32_t urdos_es10_members_default;
/* What a listProfileInfo of an eUICC Package with no tag list gets (SGP.32 v1.3 clause 2.11.1.1.3). */
extern const uint32_t urdos_es10_members_default_psmo;

/* IconType, ProfileState and ProfileClass (SGP.22 v2.7 clause 5.7.15), each whole. */
enum { URDOS_ES10_ICON_JPG = 0, URDOS_ES10_ICON_PNG = 1 };
enum { URDOS_ES10_STATE_DISABLED = 0, URDOS_ES10_STATE_ENABLED = 1 };
enum { URDOS_ES10_CLASS_TEST = 0, URDOS_ES10_CLASS_PROVISIONING = 1, URDOS_ES10_CLASS_OPERATIONAL = 2 };
/* A class in a search criterion that is an INTEGER and none of the three: no profile has it. */
#define URDOS_ES10_CLASS_NO_PROFILE 0xFFu

/*
 * NotificationEvent and PprIds are BIT STRINGs with named bits (SGP.22 v2.7 clauses 5.5.3 and 2.4a.1.1). Here a named
 * bit n is the bit 1 << n of a mask; at most 32 bits are kept and a longer string is refused.
 */
enum {
    URDOS_ES10_EVENT_INSTALL = 0,
    URDOS_ES10_EVENT_ENABLE = 1,
    URDOS_ES10_EVENT_DISABLE = 2,
    URDOS_ES10_EVENT_DELETE = 3,
    URDOS_ES10_EVENT_COUNT
};
enum { URDOS_ES10_PPR_UPDATE_CONTROL = 0, URDOS_ES10_PPR1 = 1, URDOS_ES10_PPR2 = 2, URDOS_ES10_PPR_COUNT };
#define URDOS_ES10_BIT(named) (1u << (named))

/*
 * A profile as ProfileInfo has it and as StoreMetadataRequest brings it: one struct for both. `present` says which
 * members hold a value (URDOS_ES10_HAS_*). The four nested members are the content octets of their tag, checked when
 * they are decoded and again before they are written; the readers below take them apart.
 */
typedef struct urdos_es10_profile {
    uint32_t present;
    const uint8_t *iccid; /* URDOS_ES10_ICCID octets */
    const uint8_t *aid;
    uint8_t aid_len;
    uint8_t state;
    uint8_t icon_type;
    uint8_t profile_class;
    bool ecall;
    bool fallback_attribute;
    bool fallback_allowed;
    const uint8_t *nickname;
    const uint8_t *provider;
    const uint8_t *name;
    const uint8_t *icon;
    uint16_t nickname_len;
    uint16_t provider_len;
    uint16_t name_len;
    uint16_t icon_len;
    uint32_t ppr; /* PprIds as a mask */
    const uint8_t *notifications; /* the content of 'B6': SEQUENCE OF NotificationConfigurationInformation */
    uint32_t notifications_len;
    const uint8_t *owner; /* the content of 'B7': the members of OperatorId */
    uint32_t owner_len;
    const uint8_t *dp_data; /* the content of 'B8': the members of DpProprietaryData */
    uint32_t dp_data_len;
    const uint8_t *service_data; /* the content of 'BF22': VendorSpecificExtension */
    uint32_t service_data_len;
    /* enterpriseConfiguration 'BD' whole, for a v3 peer that asked for it (core/src/isdr.c); NULL: none. */
    const uint8_t *enterprise;
    uint32_t enterprise_len;
    /*
     * MEP: enabledOnEsimPort [36] '9F24' (SGP.22 v3.1 clause 5.7.15, page 344), written when `esim_port_set`;
     * core/src/isdr.c sets it for a v3 peer whose tag list names it, in a card session that agreed an MEP mode, for an
     * Enabled Profile.
     */
    bool esim_port_set;
    uint8_t esim_port;
} urdos_es10_profile;

/* One NotificationConfigurationInformation of the content of 'B6'; *at is behind it. URDOS_DER_IN_BAD: not the type. */
urdos_der_in_status urdos_es10_notification_config_next(const uint8_t *content, size_t len, size_t *at, uint32_t *events,
                                                        const uint8_t **address, uint32_t *address_len);

/* OperatorId (SGP.22 v2.7 clause 2.4a.1.2). */
typedef struct urdos_es10_operator_id {
    const uint8_t *mcc_mnc; /* 3 octets */
    const uint8_t *gid1;    /* NULL: absent */
    const uint8_t *gid2;
    uint32_t gid1_len;
    uint32_t gid2_len;
} urdos_es10_operator_id;

/* The members of an OperatorId out of the content of 'B7'; false: not the type. */
bool urdos_es10_operator_id_decode(const uint8_t *content, size_t len, urdos_es10_operator_id *id);
/* The members of an OperatorId, to be kept as a profile's `owner`. */
void urdos_es10_operator_id_encode(urdos_der_out *out, const urdos_es10_operator_id *id);

/* ---- GetProfilesInfo (SGP.22 v2.7 clause 5.7.15, SGP.32 v1.3 clause 5.9.14) ---- */

enum { URDOS_ES10_EVERY_PROFILE = 0, URDOS_ES10_BY_AID, URDOS_ES10_BY_ICCID, URDOS_ES10_BY_CLASS };

/* X(value, name): ProfileInfoListError, SGP.22 v2.7 clause 5.7.15 with profileChangeOngoing of SGP.32 v1.3 clause 2.11.2.1. */
#define URDOS_ES10_PROFILES_ERRORS(X)        \
    X(1u, INCORRECT_INPUT_VALUES)            \
    X(11u, PROFILE_CHANGE_ONGOING)           \
    X(127u, UNDEFINED_ERROR)

enum {
#define URDOS_ES10_PROFILES_ERROR_NAME(value, name) URDOS_ES10_PROFILES_##name = (value),
    URDOS_ES10_PROFILES_ERRORS(URDOS_ES10_PROFILES_ERROR_NAME)
#undef URDOS_ES10_PROFILES_ERROR_NAME
};

typedef struct urdos_es10_profiles_request {
    uint8_t by;            /* URDOS_ES10_EVERY_PROFILE, _BY_AID, _BY_ICCID, _BY_CLASS */
    uint8_t id_len;        /* of the AID or the ICCID */
    uint8_t profile_class; /* by class: a ProfileClass or URDOS_ES10_CLASS_NO_PROFILE */
    /* By class: the INTEGER as it came, when it is one of 0 to 2^32 - 1 (`class_held`); for a caller with a rule of its
     * own for a class that is none of the three (the eIM codec's listProfileInfo). */
    bool class_held;
    uint32_t class_value;
    bool has_tag_list;
    bool has_iot_tag_list;
    const uint8_t *id;
    const uint8_t *tag_list;
    const uint8_t *iot_tag_list; /* tag '5D': as it came, the card names no tag for it */
    uint32_t tag_list_len;
    uint32_t iot_tag_list_len;
    uint32_t members; /* URDOS_ES10_HAS_*: what each ProfileInfo is to hold */
    uint32_t result;  /* URDOS_ES10_RESULT: a ProfileInfoListError */
    /* The members of SGP.22 v3.1 the tag list named, a bit per row of URDOS_ES10_V3_PROFILE_TAGS (a v3 peer only). */
    uint32_t v3_members;
} urdos_es10_profiles_request;

/*
 * X(name, identifier octets as hex, its length, what the card has of it): the tags SGP.22 v3.1 clause 5.7.15 (pages 342
 * and 343) adds to the tag list, in the clause's order, whole. "If a requested data object is not present for a matching
 * Profile, the data object SHALL simply be omitted in the response for that Profile": the card answers Enterprise
 * Configuration (A96) and, in a build with the option mep, on a card that is one port of several (urdos_card_beside) and
 * in a card session that agreed an MEP mode, Enabled on eSIM Port for an Enabled Profile (a base of one
 * LSE agrees MEP-B with one port and answers without it, as a card of one port); it keeps none of the others (RPM C20, the HRI server, LPR, Service Description
 * and Device Change A97, the Profile Size option), so a v3 peer's request for one is answered without it. A
 * v2 peer's tag list naming one is incorrectInputValues as before: SGP.22 v2.7 clause 5.7.15 does not define
 * them.
 */
#define URDOS_ES10_V3_PROFILE_TAGS(X)                                                    \
    X(RPM_CONFIGURATION, 0xBAu, 0x00u, 1u, "RPM Configuration")                 \
    X(HRI_SERVER_ADDRESS, 0x9Bu, 0x00u, 1u, "HRI Server address")               \
    X(LPR_CONFIGURATION, 0xBCu, 0x00u, 1u, "LPR Configuration")                 \
    X(ENTERPRISE_CONFIGURATION, 0xBDu, 0x00u, 1u, "Enterprise Configuration")   \
    X(SERVICE_DESCRIPTION, 0x9Fu, 0x1Fu, 2u, "Service Description")             \
    X(DEVICE_CHANGE_CONFIGURATION, 0xBFu, 0x20u, 2u, "Device Change configuration") \
    X(ENABLED_ON_ESIM_PORT, 0x9Fu, 0x24u, 2u, "Enabled on eSIM Port")           \
    X(PROFILE_SIZE, 0x9Fu, 0x25u, 2u, "Profile Size")

enum {
#define URDOS_ES10_V3_TAG_ENUM(name, first, second, length, text) URDOS_ES10_V3_##name,
    URDOS_ES10_V3_PROFILE_TAGS(URDOS_ES10_V3_TAG_ENUM)
#undef URDOS_ES10_V3_TAG_ENUM
    URDOS_ES10_V3_TAG_COUNT
};

/*
 * `default_members` is what a request with neither tag list asks for. A tag list that names a tag ProfileInfo does not
 * have is answered incorrectInputValues.
 */
urdos_es10_status urdos_es10_profiles_decode(const uint8_t *data, size_t len, uint32_t default_members,
                                             urdos_es10_profiles_request *request);
/*
 * The same for a peer of `v3` (SGP.22 v3.1): its tag list may name the tags of URDOS_ES10_V3_PROFILE_TAGS as
 * well, each kept in request->v3_members and answered by omission. urdos_es10_profiles_decode is this for a v2
 * peer. The ISD-R's GetProfilesInfo passes the version the peer has shown (urdos_rsp_peer_v3, urdos/es10_v3.h).
 */
urdos_es10_status urdos_es10_profiles_decode_peer(const uint8_t *data, size_t len, uint32_t default_members, bool v3,
                                                  urdos_es10_profiles_request *request);
/* One ProfileInfo before those written so far: the members that are both asked for and present. */
void urdos_es10_profiles_add(urdos_der_out *out, const urdos_es10_profile *profile, uint32_t members);
/* profileInfoListOk around every ProfileInfo added since `mark` (urdos_der_out_mark before the first; none: the empty list). */
void urdos_es10_profiles_end(urdos_der_out *out, size_t mark);
void urdos_es10_profiles_error(urdos_der_out *out, uint32_t error);

/* ---- EnableProfile, DisableProfile, DeleteProfile (SGP.22 v2.7 clauses 5.7.16 to 5.7.18) ---- */

/*
 * X(value, name, the status of the alternative Case 3 command). The result values of each response type whole, with the
 * "additional status bytes" each clause gives its Case 3 command. undefinedError has no status there: '6F 00' is ours.
 */
#define URDOS_ES10_ENABLE_RESULTS(X)                                     \
    X(0u, OK, URDOS_SW_OK)                                               \
    X(1u, ICCID_OR_AID_NOT_FOUND, URDOS_SW_FILE_NOT_FOUND)               \
    X(2u, PROFILE_NOT_IN_DISABLED_STATE, URDOS_SW_CONDITIONS_NOT_SATISFIED) \
    X(3u, DISALLOWED_BY_POLICY, URDOS_SW_CONDITIONS_NOT_SATISFIED)       \
    X(4u, WRONG_PROFILE_REENABLING, URDOS_SW_CONDITIONS_NOT_SATISFIED)   \
    X(5u, CAT_BUSY, URDOS_SW_TOOLKIT_BUSY)                               \
    X(127u, UNDEFINED_ERROR, URDOS_SW_TECHNICAL_PROBLEM)

#define URDOS_ES10_DISABLE_RESULTS(X)                                    \
    X(0u, OK, URDOS_SW_OK)                                               \
    X(1u, ICCID_OR_AID_NOT_FOUND, URDOS_SW_FILE_NOT_FOUND)               \
    X(2u, PROFILE_NOT_IN_ENABLED_STATE, URDOS_SW_CONDITIONS_NOT_SATISFIED) \
    X(3u, DISALLOWED_BY_POLICY, URDOS_SW_CONDITIONS_NOT_SATISFIED)       \
    X(5u, CAT_BUSY, URDOS_SW_TOOLKIT_BUSY)                               \
    X(127u, UNDEFINED_ERROR, URDOS_SW_TECHNICAL_PROBLEM)

#define URDOS_ES10_DELETE_RESULTS(X)                                     \
    X(0u, OK, URDOS_SW_OK)                                               \
    X(1u, ICCID_OR_AID_NOT_FOUND, URDOS_SW_FILE_NOT_FOUND)               \
    X(2u, PROFILE_NOT_IN_DISABLED_STATE, URDOS_SW_CONDITIONS_NOT_SATISFIED) \
    X(3u, DISALLOWED_BY_POLICY, URDOS_SW_CONDITIONS_NOT_SATISFIED)       \
    X(127u, UNDEFINED_ERROR, URDOS_SW_TECHNICAL_PROBLEM)

/*
 * The values SGP.22 v3.1 adds to the three results (clauses 5.7.16 to 5.7.18; the v3 module of
 * pySim), which the card answers a v3 peer: the Enterprise rule (6), commandError (7),
 * noEsimPortAvailable (10), disallowedInTestMode (4). The tables above stay v2.7's, held to its
 * module. The Case 3 command's status: '69 85' for disallowedInTestMode is DeleteProfile's own
 * ("command not allowed in Test Mode", SGP.22 v3.1 clause 5.7.18, page 354); for the others
 * v3.1 gives none and '69 85' is ours. disallowedForRpm (9) waits for RPM's enable (C20).
 */
#define URDOS_ES10_V3_ENABLE_RESULTS(X)                                  \
    X(6u, DISALLOWED_BY_ENTERPRISE_RULE, URDOS_SW_CONDITIONS_NOT_SATISFIED) \
    X(7u, COMMAND_ERROR, URDOS_SW_CONDITIONS_NOT_SATISFIED)              \
    X(10u, NO_ESIM_PORT_AVAILABLE, URDOS_SW_CONDITIONS_NOT_SATISFIED)

#define URDOS_ES10_V3_DISABLE_RESULTS(X)                                 \
    X(6u, DISALLOWED_BY_ENTERPRISE_RULE, URDOS_SW_CONDITIONS_NOT_SATISFIED) \
    X(7u, COMMAND_ERROR, URDOS_SW_CONDITIONS_NOT_SATISFIED)

#define URDOS_ES10_V3_DELETE_RESULTS(X)                                  \
    X(4u, DISALLOWED_IN_TEST_MODE, URDOS_SW_CONDITIONS_NOT_SATISFIED)    \
    X(7u, COMMAND_ERROR, URDOS_SW_CONDITIONS_NOT_SATISFIED)

enum {
#define URDOS_ES10_ENABLE_NAME(value, name, sw) URDOS_ES10_ENABLE_##name = (value),
    URDOS_ES10_V3_ENABLE_RESULTS(URDOS_ES10_ENABLE_NAME)
#undef URDOS_ES10_ENABLE_NAME
#define URDOS_ES10_DISABLE_NAME(value, name, sw) URDOS_ES10_DISABLE_##name = (value),
    URDOS_ES10_V3_DISABLE_RESULTS(URDOS_ES10_DISABLE_NAME)
#undef URDOS_ES10_DISABLE_NAME
#define URDOS_ES10_DELETE_NAME(value, name, sw) URDOS_ES10_DELETE_##name = (value),
    URDOS_ES10_V3_DELETE_RESULTS(URDOS_ES10_DELETE_NAME)
#undef URDOS_ES10_DELETE_NAME
};

enum {
#define URDOS_ES10_ENABLE_NAME(value, name, sw) URDOS_ES10_ENABLE_##name = (value),
    URDOS_ES10_ENABLE_RESULTS(URDOS_ES10_ENABLE_NAME)
#undef URDOS_ES10_ENABLE_NAME
#define URDOS_ES10_DISABLE_NAME(value, name, sw) URDOS_ES10_DISABLE_##name = (value),
    URDOS_ES10_DISABLE_RESULTS(URDOS_ES10_DISABLE_NAME)
#undef URDOS_ES10_DISABLE_NAME
#define URDOS_ES10_DELETE_NAME(value, name, sw) URDOS_ES10_DELETE_##name = (value),
    URDOS_ES10_DELETE_RESULTS(URDOS_ES10_DELETE_NAME)
#undef URDOS_ES10_DELETE_NAME
};

typedef struct urdos_es10_state_request {
    uint8_t by; /* URDOS_ES10_BY_AID or URDOS_ES10_BY_ICCID */
    uint8_t id_len;
    bool refresh; /* refreshFlag; DeleteProfile has none */
    /*
     * EnableProfileRequest's targetEsimPort [2] INTEGER OPTIONAL of SGP.22 v3.1 clause 5.7.16 (page 348;
     * "The LPA SHALL only provide targetEsimPort for MEP-A1"), 0 to 254; 0xFF (URDOS_MEP_PORT_NONE) when absent.
     * A v2.7 request has none; which peer may send it, and what a port means for the card, are core/src/isdr.c's.
     */
    uint8_t target_port;
    const uint8_t *id;
} urdos_es10_state_request;

urdos_es10_status urdos_es10_enable_decode(const uint8_t *data, size_t len, urdos_es10_state_request *request);
urdos_es10_status urdos_es10_disable_decode(const uint8_t *data, size_t len, urdos_es10_state_request *request);
urdos_es10_status urdos_es10_delete_decode(const uint8_t *data, size_t len, urdos_es10_state_request *request);
/* A result the response type does not name voids the output. */
void urdos_es10_enable_response(urdos_der_out *out, uint32_t result);
void urdos_es10_disable_response(urdos_der_out *out, uint32_t result);
void urdos_es10_delete_response(urdos_der_out *out, uint32_t result);
/* The status of the Case 3 command (P1 '90') for a result; false: the response type does not name the result. */
bool urdos_es10_enable_status(uint32_t result, urdos_sw *sw);
bool urdos_es10_disable_status(uint32_t result, urdos_sw *sw);
bool urdos_es10_delete_status(uint32_t result, urdos_sw *sw);

/* ---- SetNickname (SGP.22 v2.7 clause 5.7.21) ---- */

/* X(value, name): setNicknameResult. */
#define URDOS_ES10_NICKNAME_RESULTS(X) \
    X(0u, OK)                          \
    X(1u, ICCID_NOT_FOUND)             \
    X(127u, UNDEFINED_ERROR)

enum {
#define URDOS_ES10_NICKNAME_NAME(value, name) URDOS_ES10_NICKNAME_##name = (value),
    URDOS_ES10_NICKNAME_RESULTS(URDOS_ES10_NICKNAME_NAME)
#undef URDOS_ES10_NICKNAME_NAME
};

typedef struct urdos_es10_nickname_request {
    const uint8_t *iccid;    /* URDOS_ES10_ICCID octets */
    const uint8_t *nickname; /* UTF-8, at most URDOS_ES10_NICKNAME_CHARACTERS characters; none removes the nickname */
    uint16_t nickname_len;
} urdos_es10_nickname_request;

urdos_es10_status urdos_es10_nickname_decode(const uint8_t *data, size_t len, urdos_es10_nickname_request *request);
void urdos_es10_nickname_response(urdos_der_out *out, uint32_t result);

/* ---- NotificationMetadata (SGP.22 v2.7 clause 5.7.9) ---- */

typedef struct urdos_es10_notification {
    uint32_t seq;
    uint8_t event;        /* URDOS_ES10_EVENT_*: "only one bit SHALL be set" */
    const uint8_t *iccid; /* NULL: absent (a result that failed before the ICCID was known, clause 2.5.6) */
    const uint8_t *address;
    uint32_t address_len;
} urdos_es10_notification;

/* NotificationMetadata, tag 'BF2F': what the signature of an OtherSignedNotification is made over (clause 5.7.10). */
void urdos_es10_notification_metadata(urdos_der_out *out, const urdos_es10_notification *notification);
/* The card reading back what it stored. A sequence number beyond 32 bits or more than one event: NOT_TYPE. */
urdos_es10_status urdos_es10_notification_metadata_decode(const uint8_t *data, size_t len, urdos_es10_notification *notification);

/* ---- ListNotification (SGP.22 v2.7 clause 5.7.9; not a function of SGP.32 v1.3) ---- */

#define URDOS_ES10_NOTIFICATIONS_UNDEFINED_ERROR 127u

typedef struct urdos_es10_list_request {
    bool filtered;   /* profileManagementOperation is there */
    uint32_t events; /* its mask; none set: "an empty list or undefinedError(127)", the caller's choice */
} urdos_es10_list_request;

urdos_es10_status urdos_es10_list_decode(const uint8_t *data, size_t len, urdos_es10_list_request *request);
/* One stored NotificationMetadata ('BF2F', whole) before those written so far. */
void urdos_es10_list_add(urdos_der_out *out, const uint8_t *metadata, size_t len);
/* notificationMetadataList around those added since `mark`. */
void urdos_es10_list_end(urdos_der_out *out, size_t mark);
/* listNotificationsResultError names undefinedError(127) and nothing else. */
void urdos_es10_list_error(urdos_der_out *out, uint32_t error);

/* ---- RetrieveNotificationsList (SGP.22 v2.7 clause 5.7.10, SGP.32 v1.3 clause 5.9.11) ---- */

enum {
    URDOS_ES10_RETRIEVE_ALL = 0,
    URDOS_ES10_RETRIEVE_SEQ,
    URDOS_ES10_RETRIEVE_EVENTS,
    URDOS_ES10_RETRIEVE_PACKAGE_RESULTS /* euiccPackageResults, SGP.32 v1.3 only */
};

typedef struct urdos_es10_retrieve_request {
    uint8_t by;
    bool seq_held; /* by sequence number: false when the INTEGER is one no record of the card can have */
    uint32_t seq;
    uint32_t events;
} urdos_es10_retrieve_request;

urdos_es10_status urdos_es10_retrieve_decode(const uint8_t *data, size_t len, urdos_es10_retrieve_request *request);
/* One stored PendingNotification, whole, before those written so far: a ProfileInstallationResult 'BF37' or an OtherSignedNotification '30'. */
void urdos_es10_retrieve_add(urdos_der_out *out, const uint8_t *pending, size_t len);
/*
 * An OtherSignedNotification put together: the stored NotificationMetadata, the signature over it, CERT.EUICC.ECDSA and
 * CERT.EUM.ECDSA as they are. None of the four may lie in the output's buffer.
 */
void urdos_es10_retrieve_add_signed(urdos_der_out *out, const uint8_t *metadata, size_t metadata_len, const uint8_t *signature,
                                    size_t signature_len, const uint8_t *euicc_certificate, size_t euicc_certificate_len,
                                    const uint8_t *eum_certificate, size_t eum_certificate_len);
/* notificationList around what was added since `mark`. */
void urdos_es10_retrieve_end(urdos_der_out *out, size_t mark);
/* One stored EuiccPackageResult ('BF51', whole), and euiccPackageResultList around those added (SGP.32 v1.3 clause 5.9.11). */
void urdos_es10_retrieve_add_package_result(urdos_der_out *out, const uint8_t *result, size_t len);
void urdos_es10_retrieve_end_package_results(urdos_der_out *out, size_t mark);
/* notificationsListResultError names undefinedError(127) and nothing else. */
void urdos_es10_retrieve_error(urdos_der_out *out, uint32_t error);

/* ---- RemoveNotificationFromList (SGP.22 v2.7 clause 5.7.11, SGP.32 v1.3 clause 5.9.12) ---- */

/* X(value, name): deleteNotificationStatus. */
#define URDOS_ES10_REMOVE_RESULTS(X) \
    X(0u, OK)                        \
    X(1u, NOTHING_TO_DELETE)         \
    X(127u, UNDEFINED_ERROR)

enum {
#define URDOS_ES10_REMOVE_NAME(value, name) URDOS_ES10_REMOVE_##name = (value),
    URDOS_ES10_REMOVE_RESULTS(URDOS_ES10_REMOVE_NAME)
#undef URDOS_ES10_REMOVE_NAME
};

typedef struct urdos_es10_remove_request {
    uint32_t seq;
    uint32_t result; /* URDOS_ES10_RESULT: nothingToDelete, for an INTEGER no record of the card can have */
} urdos_es10_remove_request;

urdos_es10_status urdos_es10_remove_decode(const uint8_t *data, size_t len, urdos_es10_remove_request *request);
void urdos_es10_remove_response(urdos_der_out *out, uint32_t result);

/* ---- ProfileInstallationResult (SGP.22 v2.7 clauses 2.5.6 and 2.5.6.1) ---- */

/* X(value, name, its column of Table 4a): BppCommandId whole. storeMetadata2 has no column of its own: it is read as Store Metadata. */
#define URDOS_ES10_BPP_COMMANDS(X)                              \
    X(0u, INITIALISE_SECURE_CHANNEL, URDOS_ES10_4A_INITIALISE)  \
    X(1u, CONFIGURE_ISDP, URDOS_ES10_4A_CONFIGURE)              \
    X(2u, STORE_METADATA, URDOS_ES10_4A_METADATA)               \
    X(3u, STORE_METADATA2, URDOS_ES10_4A_METADATA)              \
    X(4u, REPLACE_SESSION_KEYS, URDOS_ES10_4A_REPLACE)          \
    X(5u, LOAD_PROFILE_ELEMENTS, URDOS_ES10_4A_LOAD)

/*
 * ErrorReason whole, with the functions Table 4a authorises each value for (URDOS_ES10_4A_*) and the two that are
 * temporary, is in urdos/es10.h: the RSP session's codec reports three of its values.
 */
enum {
#define URDOS_ES10_BPP_NAME(value, name, column) URDOS_ES10_BPP_##name = (value),
    URDOS_ES10_BPP_COMMANDS(URDOS_ES10_BPP_NAME)
#undef URDOS_ES10_BPP_NAME
};

/* Table 4a: may this function report this reason? False also for a value either type does not name. */
bool urdos_es10_pir_authorised(uint32_t bpp_command, uint32_t reason);
/* Clause 2.5.6.1: a reason the SM-DP+ may retry after (10 and 11); every other is permanent. */
bool urdos_es10_pir_temporary(uint32_t reason);

/*
 * X(first, last, name, the ErrorReason): Table 4b "Error status mapping to ErrorReason" whole, 12 rows; its last row,
 * "Other status codes except (0)", is the three ranges between the rows that name a PEStatus.
 */
#define URDOS_ES10_PE_STATUS_REASONS(X)                                     \
    X(1u, 1u, PE_NOT_SUPPORTED, URDOS_ES10_REASON_PE_PROCESSING_ERROR)      \
    X(2u, 2u, MEMORY_FAILURE, URDOS_ES10_REASON_PE_PROCESSING_ERROR)        \
    X(3u, 3u, BAD_VALUES, URDOS_ES10_REASON_PE_PROCESSING_ERROR)            \
    X(4u, 4u, NOT_ENOUGH_MEMORY, URDOS_ES10_REASON_INSUFFICIENT_MEMORY)     \
    X(5u, 5u, INVALID_REQUEST_FORMAT, URDOS_ES10_REASON_PE_PROCESSING_ERROR) \
    X(6u, 6u, INVALID_PARAMETER, URDOS_ES10_REASON_PE_PROCESSING_ERROR)     \
    X(7u, 7u, RUNTIME_NOT_SUPPORTED, URDOS_ES10_REASON_PE_PROCESSING_ERROR) \
    X(8u, 8u, LIB_NOT_SUPPORTED, URDOS_ES10_REASON_PE_PROCESSING_ERROR)     \
    X(9u, 9u, TEMPLATE_NOT_SUPPORTED, URDOS_ES10_REASON_PE_PROCESSING_ERROR) \
    X(10u, 10u, FEATURE_NOT_SUPPORTED, URDOS_ES10_REASON_PE_PROCESSING_ERROR) \
    X(31u, 31u, UNSUPPORTED_PROFILE_VERSION, URDOS_ES10_REASON_PE_PROCESSING_ERROR) \
    X(11u, 30u, OTHER_11_TO_30, URDOS_ES10_REASON_PE_PROCESSING_ERROR)      \
    X(32u, 0xFFFFFFFFu, OTHER_FROM_32, URDOS_ES10_REASON_PE_PROCESSING_ERROR)

/* Table 4b: the ErrorReason of a PEStatus that is an error; false for ok(0), which is none. */
bool urdos_es10_pir_reason(uint32_t pe_status, uint32_t *reason);

typedef struct urdos_es10_pir {
    const uint8_t *transaction_id; /* 1 to URDOS_ES10_TRANSACTION_ID_MAX octets */
    uint8_t transaction_id_len;
    bool success; /* finalResult: successResult or errorResult */
    uint8_t aid_len;
    uint8_t smdp_oid_len;
    urdos_es10_notification metadata;
    const uint8_t *smdp_oid; /* the content of the OBJECT IDENTIFIER, as CERT.DPpb.ECDSA has it; never absent in v2.7 */
    const uint8_t *aid;      /* success: the AID of the ISD-P, URDOS_ES10_PIR_AID_MIN to URDOS_ES10_AID_MAX octets */
    const uint8_t *sima_response; /* success: never NULL; error: NULL when absent */
    uint32_t sima_response_len;
    uint32_t bpp_command; /* error: a BppCommandId */
    uint32_t reason;      /* error: an ErrorReason that Table 4a authorises for the command */
} urdos_es10_pir;

/* ProfileInstallationResultData, tag 'BF27': what euiccSignPIR is made over (clause 2.5.6). */
void urdos_es10_pir_data(urdos_der_out *out, const urdos_es10_pir *pir);
/* ProfileInstallationResult, tag 'BF37', around the 'BF27' that was signed and the signature. Neither may lie in the output's buffer. */
void urdos_es10_pir_signed(urdos_der_out *out, const uint8_t *data, size_t data_len, const uint8_t *signature, size_t signature_len);

/* ---- StoreMetadataRequest (SGP.22 v2.7 clause 5.5.3, SGP.32 v1.3 clause 5.5) ---- */

typedef struct urdos_es10_metadata {
    urdos_es10_profile profile; /* never the AID, the state, the nickname or the fallback attribute */
    bool has_not_stored;        /* serviceSpecificDataNotStoredInEuicc: "SHALL not store" */
    bool has_iot;               /* iotSpecificMetadata is there; SGP.32 v1.3 has no member for it */
    const uint8_t *not_stored;
    uint32_t not_stored_len;
    /* enterpriseConfiguration [29] 'BD' of SGP.22 v3.1, whole (urdos/enterprise.h reads it); NULL: absent. */
    const uint8_t *enterprise;
    uint32_t enterprise_len;
    /*
     * A347: lprConfiguration [28] 'BC' was there (no LPA Proxy here: lprNotSupported for a v3 peer); a member no
     * version of the type names stood behind the last, deviceChangeConfiguration [32] and estimatedProfileSize
     * [33] (unknownTlvInMetadata for a v3 peer, passed over for a v2 peer: SGP.22 v3.1 clause 5.5.3, page 292).
     */
    bool has_lpr;
    bool extended;
    uint32_t result; /* URDOS_ES10_RESULT: an ErrorReason of the Store Metadata column of Table 4a */
} urdos_es10_metadata;

/*
 * The metadata inside a bound profile package. A failure here is not answered by a status: NOT_DER and NOT_TYPE are
 * incorrectInputValues(1) of storeMetadata in the Profile Installation Result, and RESULT carries the reason the text
 * gives the rule (unsupportedProfileClass, pprNotAllowed, incorrectInputValues).
 */
urdos_es10_status urdos_es10_metadata_decode(const uint8_t *data, size_t len, urdos_es10_metadata *metadata);

#endif
