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
 * UrdOS: the ES10 messages of SGP.22 v3.1 that a card of v2.7 does not have, card side (decoders of requests,
 * encoders of responses; no state, no key). The card declares SGP.22 v2.7 and SGP.32 v1.3; a server of version
 * 3 is known by what it sends ("When the RSP capability is absent, it indicates a party implementing a version
 * prior to version 3", SGP.22 v3.1 clause 2.11), and only then does the card read a request as v3.1 has it.
 *
 * - AuthenticateServerRequest of v3.1 (clause 5.7.13): sessionContext and serverRspCapability in serverSigned1, an
 *   euiccCiPKIdToBeUsed that may be absent, the four CtxParams1, otherCertsInChain and crlList.
 * - The functions of the ISD-R that v3.1 adds and Annex J (Table 66) allocates a tag to: VerifySmdsResponse 'BF45'
 *   (clause 5.7.24), PrepareDeviceChange 'BF4D' (5.7.26), VerifyDeviceChange 'BF4B' (5.7.27), VerifySmdpResponse 'BF60'
 *   (5.7.28), VerifyProfileRecovery 'BF62' (5.7.29).
 * - What the card writes for others: AlertData 'BF4A' (clause 5.7.23, the application specific data of a REFRESH) and
 *   DeleteNotificationForDc 'BF63' (clause 4.1.3).
 * The other tags of Table 66's v3.1 rows are no function of the eUICC: CheckEvent 'BF46' is ES11 (clause 5.8.3),
 * ConfirmDeviceChange 'BF4C' and CheckProgress 'BF61' are ES9+ (clauses 5.6.6, 5.6.7): URDOS_ES10_V3_TAGS says so.
 */
#ifndef URDOS_ES10_V3_H
#define URDOS_ES10_V3_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/bsp.h"
#include "urdos/crl.h"
#include "urdos/der_out.h"
#include "urdos/es10.h"
#include "urdos/es10_rsp.h"
#include "urdos/rsp_pki.h"

/*
 * X(tag number, name, kind): every tag SGP.22 v3.1 Annex J (Table 66) allocates from 'BF45' on, with what it is to
 * the card: URDOS_ES10_V3_FUNCTION a request the ISD-R answers; URDOS_ES10_V3_WRITTEN a data object the card writes;
 * URDOS_ES10_V3_ELSEWHERE a function of another interface, which the card answers as any tag it has no function for.
 */
#define URDOS_ES10_V3_FUNCTION 1u
#define URDOS_ES10_V3_WRITTEN 2u
#define URDOS_ES10_V3_ELSEWHERE 3u
#define URDOS_ES10_V3_TAGS(X)                                            \
    X(0x45u, VERIFY_SMDS_RESPONSE, URDOS_ES10_V3_FUNCTION)               \
    X(0x46u, CHECK_EVENT, URDOS_ES10_V3_ELSEWHERE)                       \
    X(0x4Au, ALERT_DATA, URDOS_ES10_V3_WRITTEN)                          \
    X(0x4Bu, VERIFY_DEVICE_CHANGE, URDOS_ES10_V3_FUNCTION)               \
    X(0x4Cu, CONFIRM_DEVICE_CHANGE, URDOS_ES10_V3_ELSEWHERE)             \
    X(0x4Du, PREPARE_DEVICE_CHANGE, URDOS_ES10_V3_FUNCTION)              \
    X(0x60u, VERIFY_SMDP_RESPONSE, URDOS_ES10_V3_FUNCTION)               \
    X(0x61u, CHECK_PROGRESS, URDOS_ES10_V3_ELSEWHERE)                    \
    X(0x62u, VERIFY_PROFILE_RECOVERY, URDOS_ES10_V3_FUNCTION)            \
    X(0x63u, DELETE_NOTIFICATION_FOR_DC, URDOS_ES10_V3_WRITTEN)

/* What a tag number is to the card (URDOS_ES10_V3_*), 0 for one not in the table. */
unsigned urdos_es10_v3_tag_kind(uint32_t tag_number);

/* AuthenticateErrorCode of v3.1 (clause 5.7.13) beyond those of v2.7 (urdos/es10_rsp.h). */
#define URDOS_ES10_V3_AUTHENTICATE_ERRORS(X) \
    X(TRANSACTION_ID_ERROR, 8)               \
    X(MISSING_CRL, 9)                        \
    X(INVALID_CRL_SIGNATURE, 10)             \
    X(REVOKED_CERT, 11)                      \
    X(INVALID_CERT_OR_CRL_TIME, 12)          \
    X(INVALID_CERT_OR_CRL_CONFIGURATION, 13) \
    X(INVALID_ICCID, 14)

enum {
#define X(NAME, VALUE) URDOS_ES10_V3_AUTHENTICATE_##NAME = VALUE,
    URDOS_ES10_V3_AUTHENTICATE_ERRORS(X)
#undef X
    URDOS_ES10_V3_AUTHENTICATE_END
};

/*
 * CancelSessionReason of v3.1 (clause 5.7.14) beyond those of v2.7 (urdos/es10_rsp.h, URDOS_ES10_CANCEL_REASONS): the
 * card takes each of them from every LPA, also in a session of a version 2 server (sweep SGP.22-v3.1-1: a v3 LPAd
 * sends sessionAborted to a v2 card too, v3.1 page 90), and signs it in euiccCancelSessionSigned as it came.
 */
#define URDOS_ES10_V3_CANCEL_REASONS(X)          \
    X(SESSION_ABORTED, 16)                       \
    X(ENTERPRISE_PROFILES_NOT_SUPPORTED, 17)     \
    X(ENTERPRISE_RULES_NOT_ALLOWED, 18)          \
    X(ENTERPRISE_PROFILE_NOT_ALLOWED, 19)        \
    X(ENTERPRISE_OID_MISMATCH, 20)               \
    X(ENTERPRISE_RULES_ERROR, 21)                \
    X(ENTERPRISE_PROFILES_ONLY, 22)              \
    X(LPR_NOT_SUPPORTED, 23)                     \
    X(LPR_NETWORK_DATA_NOT_ALLOWED, 24)          \
    X(EMPTY_PROFILE_OR_SP_NAME, 25)              \
    X(RPM_DISABLED, 27)                          \
    X(INVALID_RPM_PACKAGE, 28)                   \
    X(LOAD_RPM_PACKAGE_ERROR, 29)                \
    X(OPERATION_ABANDONED, 30)

/* ServerRspCapability (clause 5.7.13) whole: bit n as 1 << n. */
#define URDOS_ES10_V3_SERVER_CAPABILITIES(X) \
    X(CRL_STAPLING, 0)                       \
    X(EVENT_LIST_SIGNING, 1)                 \
    X(PUSH_SERVICE, 2)                       \
    X(CANCEL_FOR_EMPTY_SPN_PN, 3)            \
    X(CANCEL_FOR_SESSION_ABORTED, 4)

/* CtxParams1's alternatives (clause 5.7.13), by their tag number. */
#define URDOS_ES10_V3_CTX_COMMON 0u
#define URDOS_ES10_V3_CTX_DEVICE_CHANGE 1u
#define URDOS_ES10_V3_CTX_PROFILE_RECOVERY 2u
#define URDOS_ES10_V3_CTX_PUSH_SERVICE 3u

typedef struct urdos_es10_v3_authenticate {
    urdos_es10_octets server_signed1;    /* with tag and length */
    urdos_es10_octets transaction_id;    /* data NULL when missing or damaged (transactionIdError) */
    const uint8_t *euicc_challenge;      /* 16 octets */
    urdos_es10_octets server_address;
    const uint8_t *server_challenge;     /* 16 octets */
    bool has_session_context;
    bool crl_stapling_used;
    urdos_es10_octets ci_pkid_v3;        /* euiccCiPKIdToBeUsedV3; data NULL: none */
    bool has_server_capability;
    uint32_t server_capability;
    urdos_es10_octets server_signature1; /* contents of '5F37' */
    urdos_es10_octets ci_pkid;           /* euiccCiPKIdToBeUsed; data NULL: absent (v3.1 has it OPTIONAL) */
    urdos_es10_octets server_certificate;
    urdos_es10_octets ctx_params1;       /* with tag and length, copied into euiccSigned1 */
    uint8_t ctx_kind;                    /* URDOS_ES10_V3_CTX_* */
    bool has_matching_id;                /* CtxParamsForCommonAuthentication's matchingId [0] is there */
    const uint8_t *iccid;                /* CtxParamsForDeviceChange and ...ProfileRecovery: 10 octets */
    urdos_rsp_span others[URDOS_RSP_CHAIN_OTHERS_MAX];
    uint8_t others_count;
    bool has_others;
    urdos_rsp_span crls[URDOS_CRL_MAX];
    uint8_t crl_count;
    bool has_crl_list;
    /* A member of v3.1 is in the request: the session is a version 3 server's. */
    bool v3;
} urdos_es10_v3_authenticate;

/*
 * URDOS_ES10_FINE, or URDOS_ES10_BAD for what is no AuthenticateServerRequest of v3.1 (otherCertsInChain beyond two
 * or crlList beyond URDOS_CRL_MAX is BAD as well: no server sends them). A missing or damaged transactionId is FINE
 * with `transaction_id.data` NULL, which the session answers transactionIdError.
 */
urdos_es10_status urdos_es10_v3_authenticate_decode(const uint8_t *data, size_t len, urdos_es10_v3_authenticate *request);

/* authenticateResponseError of v3.1: the transactionId may be empty for transactionIdError ("with the transactionId value being empty"). */
const uint8_t *urdos_es10_v3_authenticate_error_encode(uint8_t *buffer, size_t capacity, urdos_es10_octets transaction_id, unsigned code, size_t *len);

/*
 * A signed request of the five functions: the signed SEQUENCE with tag and length, the transactionId at its head, the
 * signature, and what each has beside.
 */
typedef struct urdos_es10_v3_signed_request {
    urdos_es10_octets signed_part;
    urdos_es10_octets transaction_id;
    urdos_es10_octets signature;          /* contents of '5F37' */
    urdos_es10_octets signature_object;   /* '5F37' with tag and length: euiccSignature3 is made over euiccSigned3 and this */
    bool cc_required;                     /* smdpSigned4's ccRequiredFlag */
    const uint8_t *hash_cc;               /* PrepareDeviceChange's hashCc, 32 octets, or NULL */
    /* VerifyDeviceChange: the DeviceChangeResponse alternative and, for deviceChangeData, its members. */
    bool encrypted;
    urdos_es10_octets device_change_data; /* the contents of deviceChangeData [0] */
    const uint8_t *iccid;
    bool delete_old_profile;
    bool delete_notification_support;
    urdos_es10_octets notification_address; /* data NULL: none */
    /*
     * encryptedDeviceChangeData [1] (clause 5.7.27): controlRefTemplate [6] { keyType [0], keyLen [1], hostId [4] },
     * eacSmdpOtpk '5F49' (otPK.DP.KAeac) and sequenceOf87 [1], here the contents of that [1]: the '87' TLVs whole.
     */
    uint8_t key_type;
    uint8_t key_length;
    urdos_es10_octets host_id;
    urdos_es10_octets smdp_otpk;
    urdos_es10_octets segments;
} urdos_es10_v3_signed_request;

/* Each request under its tag number ('BF45', 'BF4D', 'BF4B', 'BF60', 'BF62'). */
urdos_es10_status urdos_es10_v3_signed_decode(uint32_t tag_number, const uint8_t *data, size_t len, urdos_es10_v3_signed_request *request);

/*
 * The members of a DeviceChangeData (clause 5.7.27) whatever carried them: `device_change_data`, `iccid` and the flags
 * of `request` are set from them (the encrypted members are left as they are). URDOS_ES10_BAD for what is not the type.
 */
urdos_es10_status urdos_es10_v3_device_change_data_decode(const uint8_t *members, size_t len, urdos_es10_v3_signed_request *request);

/* The answers of VerifySmdsResponse, VerifySmdpResponse, VerifyProfileRecovery: ok [0] NULL or error [1] INTEGER (code 0: ok). */
bool urdos_es10_v3_verify_answer(urdos_der_out *out, uint32_t tag_number, unsigned code);
/* VerifyDeviceChange: verifyDeviceChangeOk [0] DeviceChangeData (as received) or verifyDeviceChangeError [1] INTEGER. */
bool urdos_es10_v3_device_change_answer(urdos_der_out *out, const urdos_es10_octets *device_change_data, unsigned code);
/* PrepareDeviceChange's error: [1] { transactionId [0], downloadErrorCode }. */
bool urdos_es10_v3_prepare_dc_error(urdos_der_out *out, urdos_es10_octets transaction_id, unsigned code);
/*
 * PrepareDeviceChange's ok, in two steps as the other signed responses (urdos/es10_rsp.h): euiccSigned3 { transactionId
 * [0], eacEuiccOtpk '5F49' (otPK.EUICC.KAeac; `otpk` NULL: none), hashCc } and a signature of `signature_length` zeros,
 * finished with urdos_es10_signed_finish.
 */
bool urdos_es10_v3_prepare_dc_ok_begin(urdos_es10_signed *response, uint8_t *buffer, size_t capacity, urdos_es10_octets transaction_id,
                                       const uint8_t *otpk, size_t otpk_len, const uint8_t *hash_cc, size_t signature_length);

/* AlertData (clause 5.7.23): metadataUpdateEnabledProfile { iccid (NULL: none), tagList }. */
bool urdos_es10_v3_alert_metadata(urdos_der_out *out, const uint8_t *iccid, const uint8_t *tags, size_t tags_len);
/* AlertData: pendingOperationAlert, ServerWithPendingOperation's alternative 0 to 3 (3: explicitAddress `address`). */
bool urdos_es10_v3_alert_pending(urdos_der_out *out, unsigned which, const uint8_t *address, size_t address_len);
/* DeleteNotificationForDc (clause 4.1.3) from the deleted profile's OtherSignedNotification: its NotificationMetadata ('BF2F') and EuiccSign ('5F37') TLVs, written as [0] and [1]. */
bool urdos_es10_v3_delete_notification_for_dc(urdos_der_out *out, const uint8_t *metadata, size_t metadata_len, const uint8_t *signature,
                                              size_t signature_len);

/*
 * E1's D1, the version this card declares: SGP.22 v2.7 for every peer. lowestSvn ([2], the place v2.7 calls svn)
 * is 2.7.0; highestSvn [19], EUICCInfo1's euiccRspCapability [8] and euiccCiPKIdListForSigningV3 [17] are not
 * declared, because the card is an SGP.32 v1.3 eUICC ("The euiccCiPKIdListForSigningV3, additionalEuiccInfo, and
 * highestSvn fields are not used in this version of the specification. The eUICC SHALL NOT include these fields
 * in euiccInfo2", SGP.32 v1.3 clause 5.9.2), and so that a v2 LPA and SM-DP+ get the octets they get today. What
 * v3.1 brings is taken when the peer shows it is of version 3 (SGP.22 v3.1 clause 2.11), never declared. A build
 * may declare v3.1 (URDOS_RSP_DECLARE_V3 defined to 1): then highestSvn 3.1.0 is declared too.
 *
 * `peer_v3`: the peer has shown it is a version 3 server in this session (urdos_rsp_v3_session.on); before a session,
 * at GetEUICCInfo1 and GetEUICCInfo2, no peer has shown anything ("The eUICC doesn't need to know the lpaSvn of the
 * LPAd", clause 2.11): false. Writes lowestSvn, and highestSvn when one is declared; says whether it was.
 */
#ifndef URDOS_RSP_DECLARE_V3
#define URDOS_RSP_DECLARE_V3 0
#endif
bool urdos_rsp_declared_svn(bool peer_v3, uint8_t lowest[3], uint8_t highest[3]);

/*
 * Whether the peer of the RSP session under way has shown it is a version 3 server (a member of
 * SGP.22 v3.1 in its AuthenticateServerRequest; rsp_session.c). False with no session, before
 * AuthenticateServer, and for every v2 peer: call it as urdos_rsp_peer_v3(&card->isdr.session).
 */
struct urdos_rsp_session;
bool urdos_rsp_peer_v3(const struct urdos_rsp_session *session);

/*
 * A347: the ErrorReason a version 3 peer's StoreMetadataRequest owes for what v3.1 clause 5.5.3 (page 292) adds,
 * after the verifications of v2.7 and the Enterprise ones: lprNotSupported(23) for an lprConfiguration (no LPA Proxy
 * here), unknownTlvInMetadata(26) for a member no version names; URDOS_ES10_REASON_NONE otherwise and for a v2 peer.
 */
struct urdos_es10_metadata;
uint32_t urdos_rsp_v3_metadata_reason(bool v3_peer, const struct urdos_es10_metadata *metadata);

/*
 * The encrypted Device Change data of VerifyDeviceChange (SGP.22 v3.1 clause 5.7.27; core/src/rsp_session.c): 0, or
 * unsupportedCrtValues (6) or invalidData (7). `ot_private` is otSK.EUICC.KAeac on `curve`; `work` is scratch of at
 * least URDOS_RSP_DC_WORK octets; the plaintext of sequenceOf87 is written to `plain`, wiped again on a failure.
 */
#define URDOS_RSP_DC_WORK (URDOS_BSP_HEAD + URDOS_BSP_SEGMENT_MAX)
unsigned urdos_rsp_dc_unprotect(uint8_t curve, const uint8_t ot_private[URDOS_RSP_PRIVATE_LEN], const urdos_es10_v3_signed_request *r, const uint8_t *eid,
                                size_t eid_len, urdos_bytes_source *blind, void *blind_context, uint8_t *work, size_t work_len, uint8_t *plain,
                                size_t plain_cap, size_t *plain_len);

/* What a session of a version 3 server keeps beside the v2.7 session (core/src/rsp_session.c). RAM only. */
typedef struct urdos_rsp_v3_session {
    bool on;
    uint8_t variant;           /* urdos_rsp_variant of CERT.XXauth.SIG's chain */
    bool crl_stapling;
    bool dc_prepared;          /* PrepareDeviceChange answered: VerifyDeviceChange may follow */
    urdos_rsp_public_key issuer_key; /* the key that verified CERT.DPauth.SIG: CERT.DPpb.SIG is "certified by the same certificate" */
    uint8_t issuer_id[URDOS_RSP_KEY_ID_MAX];
    uint8_t issuer_id_len;
    uint64_t window_low;       /* clause 4.6.3.2's window of the transaction, when CRLs were stapled */
    uint64_t window_high;
    uint8_t signature3[URDOS_RSP_SIGNATURE_LEN]; /* euiccSignature3: smdpSignature5 is made over smdpSigned5 and it */
} urdos_rsp_v3_session;

#endif
