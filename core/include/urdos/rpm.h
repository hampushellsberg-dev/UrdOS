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
 * UrdOS: Remote Profile Management, SGP.22 v3.1 clauses 2.10, 3.7 and 5.7.25.
 *
 * The SM-DP+ an Operator ordered an RPM from authenticates itself in an RSP session (AuthenticateServer), and the LPAd
 * hands the card ES10b.LoadRpmPackage ('BF44') with smdpSigned3 {transactionId, rpmPackage, rpmPending} and
 * smdpSignature3 over smdpSigned3 and euiccSignature1 (clause 5.7.25). The card runs the RPM Commands in their order
 * (clause 2.10.1: Enable, Disable, Delete, List Profile Info, Update Metadata, Contact PCMP; clause 3.7.3 their
 * procedures), each authorised by the target profile's RpmConfiguration (clause 2.4a.1.3: the Managing SM-DP+ List,
 * with per SM-DP+ OID the RpmType bits and the tagList of what Update Metadata may change, and the allowed CI), makes
 * the signed Load RPM Package Result (clause 2.10.2), keeps it until the LPA removes it, and ends the RSP session "in
 * any case". Enable and Disable mark the profiles; the REFRESH carries them out (clause 3.7.3 steps 3b and 3c).
 *
 * An IoT eUICC of SGP.32 v1.3 is managed by its eIM's PSMOs, and SGP.32 names no RPM; SGP.22 v2.7 clause 5.7.8 has
 * rpmSupport "reserved for future use and SHALL be set to '0'". So LoadRpmPackage is opened to an LPAd alone (the
 * gate, urdos/isdr.h) and rpmSupport is claimed only in SGP.22 v3.1's euiccRspCapability (urdos_rpm_supported), to
 * a peer of that version (urdos_rsp_peer_v3, urdos/es10_v3.h, tells when the card speaks v3.1).
 */
#ifndef URDOS_RPM_H
#define URDOS_RPM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/card.h"
#include "urdos/der_out.h"
#include "urdos/platform.h"
#include "urdos/rsp_pki.h"
#include "urdos/sw.h"

/* The slot's RpmConfiguration as it came, DER, one file of the platform's a slot, gone with the profile (core/src/platform.c). */
#define URDOS_RPM_FILE(slot) ((uint16_t)(0x7600u + (slot)))
/* The card's bound of one RpmConfiguration: four Managing SM-DP+s with a tag list each, an FQDN, a key identifier, an OID. */
#define URDOS_RPM_CONFIGURATION_MAX 512u
/* Clause 2.10.1: "The SM-DP+ SHALL limit the size of the value part of one RpmPackage to a maximum of 1057 bytes. The eUICC SHALL be able to handle at least this size." */
#define URDOS_RPM_PACKAGE_MAX 1057u
/* Clause 2.10.2: "The eUICC SHALL be able to create a finalResult with a value size of at least 1072 Bytes." */
#define URDOS_RPM_RESULT_MIN 1072u

/*
 * RpmCommand's rpmCommandDetails (clause 2.10.1), whole: X(name, its tag [n], its RpmType bit (clause 2.4a.1.3) or
 * URDOS_RPM_BY_TAG_LIST, the tag [n] of its result in RpmCommandResult (clause 2.10.2)).
 */
#define URDOS_RPM_BY_TAG_LIST 0xFFu
#define URDOS_RPM_COMMANDS(X)                         \
    X(ENABLE, 1u, 0u, 49u)                            \
    X(DISABLE, 2u, 1u, 50u)                           \
    X(DELETE, 3u, 2u, 51u)                            \
    X(LIST_PROFILE_INFO, 4u, 3u, 45u)                 \
    X(UPDATE_METADATA, 5u, URDOS_RPM_BY_TAG_LIST, 42u) \
    X(CONTACT_PCMP, 6u, 4u, 0u)

typedef enum {
#define URDOS_RPM_COMMAND_ENUM(name, tag, bit, result) URDOS_RPM_##name = (tag),
    URDOS_RPM_COMMANDS(URDOS_RPM_COMMAND_ENUM)
#undef URDOS_RPM_COMMAND_ENUM
    URDOS_RPM_NO_COMMAND = 0
} urdos_rpm_command;

/* RpmType (clause 2.4a.1.3), whole: X(name, bit). */
#define URDOS_RPM_TYPES(X)       \
    X(TYPE_ENABLE, 0u)           \
    X(TYPE_DISABLE, 1u)          \
    X(TYPE_DELETE, 2u)           \
    X(TYPE_LIST_PROFILE_INFO, 3u) \
    X(TYPE_CONTACT_PCMP, 4u)

/* rpmProcessingTerminated of RpmCommandResult (clause 2.10.2), whole: X(name, value). */
#define URDOS_RPM_TERMINATIONS(X)                \
    X(RESULT_SIZE_OVERFLOW, 1u)                  \
    X(UNKNOWN_OR_DAMAGED_COMMAND, 2u)            \
    X(INTERRUPTION, 3u)                          \
    X(COMMANDS_WITH_REFRESH_EXCEEDED, 4u)        \
    X(COMMAND_AFTER_CONTACT_PCMP, 5u)            \
    X(COMMAND_PACKAGE_TOO_LARGE, 6u)

/* LoadRpmPackageErrorCodeSigned and LoadRpmPackageErrorCodeNotSigned (clause 2.10.2), whole: X(name, value). */
#define URDOS_RPM_SIGNED_ERRORS(X)   \
    X(SIGNED_INVALID_SIGNATURE, 2u)  \
    X(SIGNED_INVALID_TRANSACTION_ID, 5u) \
    X(SIGNED_UNDEFINED_ERROR, 127u)
#define URDOS_RPM_UNSIGNED_ERRORS(X) \
    X(UNSIGNED_NO_SESSION, 4u)       \
    X(UNSIGNED_UNDEFINED_ERROR, 127u)

/* ContactPcmpResponse's contactPcmpResponseError (clause 2.10.2), whole: X(name, value); see urdos_rpm_load_package for which the card answers. */
#define URDOS_RPM_PCMP_ERRORS(X)  \
    X(PCMP_PROFILE_NOT_ENABLED, 2u) \
    X(PCMP_COMMAND_ERROR, 7u)     \
    X(PCMP_NO_LPR_CONFIGURATION, 13u) \
    X(PCMP_UNDEFINED_ERROR, 127u)

/* UpdateMetadataResponse (clause 5.4.1, '9F2A'), whole: X(name, value). */
#define URDOS_RPM_UPDATE_RESULTS(X)                    \
    X(UPDATE_OK, 0u)                                   \
    X(UPDATE_ENTERPRISE_CONFIGURATION_NOT_ALLOWED, 6u) \
    X(UPDATE_COMMAND_ERROR, 7u)                        \
    X(UPDATE_PPR_UPDATE_INVALID_SETTING, 12u)          \
    X(UPDATE_INVALID_RPM_CONFIGURATION, 14u)           \
    X(UPDATE_DELETE_NOT_ALLOWED, 15u)                  \
    X(UPDATE_UNDEFINED_ERROR, 127u)

#define URDOS_RPM_VALUE_ENUM(name, value) URDOS_RPM_##name = (value),
typedef enum { URDOS_RPM_TYPES(URDOS_RPM_VALUE_ENUM) URDOS_RPM_TYPE_END } urdos_rpm_type;
typedef enum { URDOS_RPM_TERMINATIONS(URDOS_RPM_VALUE_ENUM) URDOS_RPM_TERMINATION_END } urdos_rpm_termination;
typedef enum { URDOS_RPM_SIGNED_ERRORS(URDOS_RPM_VALUE_ENUM) URDOS_RPM_SIGNED_END } urdos_rpm_signed_error;
typedef enum { URDOS_RPM_UNSIGNED_ERRORS(URDOS_RPM_VALUE_ENUM) URDOS_RPM_UNSIGNED_END } urdos_rpm_unsigned_error;
typedef enum { URDOS_RPM_PCMP_ERRORS(URDOS_RPM_VALUE_ENUM) URDOS_RPM_PCMP_END } urdos_rpm_pcmp_error;
typedef enum { URDOS_RPM_UPDATE_RESULTS(URDOS_RPM_VALUE_ENUM) URDOS_RPM_UPDATE_END } urdos_rpm_update_result;
#undef URDOS_RPM_VALUE_ENUM

/* NotificationEvent loadRpmPackageResult(7) of SGP.22 v3.1 clause 5.5.3: the operation the result's NotificationMetadata names. */
#define URDOS_RPM_EVENT_RESULT 7u

/* RPM is built: what SGP.22 v3.1's euiccRspCapability rpmSupport(2) says to a peer of that version (clause 4.3). */
bool urdos_rpm_supported(void);

/*
 * RpmConfiguration (clause 2.4a.1.3) checked: a SEQUENCE { managingDpList [0] of one entry at least, each {[0] OID,
 * [1] RpmType OPTIONAL, tagList [APPLICATION 28] OPTIONAL}, pollingAddress [1] OPTIONAL, allowedCiPKId [2] OPTIONAL,
 * profileOwnerOid [3] }, its tag and length included, within URDOS_RPM_CONFIGURATION_MAX.
 */
bool urdos_rpm_configuration_valid(const uint8_t *der, size_t len);
/*
 * The slot's RpmConfiguration replaced (from StoreMetadata or UpdateMetadata of SGP.22
 * v3.1); none (len 0) removes it. Inside the transaction; ERR_PARAMETER for one that does not read.
 */
urdos_platform_error urdos_rpm_configuration_store(urdos_platform *platform, uint16_t slot, const uint8_t *der, size_t len);
bool urdos_rpm_configuration_load(const urdos_platform *platform, uint16_t slot, uint8_t *out, size_t cap, size_t *len);

/*
 * Whether the SM-DP+ of `dp` (CERT.DPauth.SIG of the session, its OID; `ci_skid` the Subject Key Identifier of the CI it
 * verified under) may run `command` on a profile of this RpmConfiguration: its OID in managingDpList with the command's
 * RpmType bit set, or, for Update Metadata, every tag of `update_tags` (the members of the UpdateMetadataRequest, one tag
 * after the other) in its tagList; and allowedCiPKId, when there, that CI's (clause 2.4a.1.3, clause 3.7.3.6 step 2).
 */
bool urdos_rpm_authorised(const uint8_t *config, size_t config_len, const uint8_t *oid, size_t oid_len, const uint8_t *ci_skid, size_t ci_skid_len,
                          urdos_rpm_command command, const uint8_t *update_tags, size_t update_tags_len);

/* ES10b.LoadRpmPackage ('BF44', SGP.22 v3.1 clause 5.7.25) in the shape of isdr.c's functions. */
urdos_sw urdos_rpm_load_package(urdos_card *card, size_t request_len, urdos_der_out *out);

#endif
