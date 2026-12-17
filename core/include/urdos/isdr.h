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
 * UrdOS: the ISD-R as the terminal meets it: its selection, and the one command that carries every function of ES10.
 *
 * SGP.22 v2.7 clause 5.7.1 and SGP.32 v1.3 clause 3.8.4: the terminal opens a logical channel and selects the ISD-R by
 * its AID (SGP.02 v4.2 clause 2.2.3) with the SELECT of GlobalPlatform Card Specification v2.4 clause 11.9; the answer
 * is the File Control Information of its Table 11-82 with two objects of the eUICC's after it. Every function then
 * comes in STORE DATA (SGP.22 v2.7 clause 5.7.2, Tables 47 and 48): the request, one DER object, in one or more blocks,
 * and the response fetched in pieces of 256 octets where it is longer.
 *
 * Which functions the card takes depends on what the terminal said of itself in TERMINAL CAPABILITY before the
 * selection (SGP.22 v2.7 clause 3.4.2, tag '83'; SGP.32 v1.3 clause 3.8.2, tag '84'): the table below.
 */
#ifndef URDOS_ISDR_H
#define URDOS_ISDR_H

#include <stdbool.h>
#include <stdint.h>

#include "urdos/bsp.h"
#include "urdos/es10_profile.h"
#include "urdos/es10_rsp.h"
#include "urdos/es10_v3.h"
#include "urdos/rsp_pki.h"

/* The application a channel has selected beside its place in the file system. */
typedef enum {
    URDOS_APPLICATION_NONE = 0,
    URDOS_APPLICATION_ISD_R,
    URDOS_APPLICATION_ECASD,
    URDOS_APPLICATION_SD, /* a security domain of the enabled profile, its index the selection's `domain` (urdos/domain.h) */
    /* urdos/applet_rt.h: an applet instance, its place the selection's `domain`, its owner the ISD-A when `domain_platform`;
     * selected by SELECT or MANAGE CHANNEL, or implicitly (Implicit Selection, GPCS v2.4 clause 11.1.7). */
    URDOS_APPLICATION_APPLET,
    URDOS_APPLICATION_APPLET_IMPLICIT,
    /* The OS update application (core/src/osupdate_load.c), selected by its AID. */
    URDOS_APPLICATION_OS_UPDATE,
    /* urdos/ara.h: an access rule application of the enabled profile, the ARA-M or an ARA-C, its index the selection's `domain`. */
    URDOS_APPLICATION_ARA,
    /* urdos/sems.h: the SEMS Application of the platform (GP Amendment I v1.2), selected by its AID. */
    URDOS_APPLICATION_SEMS
} urdos_application;

/* SGP.02 v4.2 clause 2.2.3: both are 16 octets, the TAR included. */
#define URDOS_SD_AID_LEN 16u
#define URDOS_ISD_R_AID { 0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x01, 0x00 }
#define URDOS_ECASD_AID { 0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x02, 0x00 }

/*
 * The longest request the card puts together from its blocks, and the longest response it makes. A request with a
 * certificate of an SM-DP+ and a response with the eUICC's and the EUM's are the large ones; a segment of a bound
 * profile package is at most 1020 octets (SGP.22 v2.7 clause 2.5.3). Sized here once; the tests measure them on real
 * certificates.
 */
#define URDOS_ISDR_REQUEST_MAX 1536u
/* AuthenticateServerResponse carries euiccSigned1 with EUICCInfo2 and both certificates: about 1,500 octets with real ones. */
#define URDOS_ISDR_RESPONSE_MAX 2048u
/* The certificates and EUICCInfo2 while that response is made; a segment of the package while it is opened (1,020 and the BSP's head). */
#define URDOS_ISDR_WORK_MAX 2048u
/*
 * An eUICC Package's room for its results' content (SGP.32 v1.3 clause 2.11.2.1: listProfileInfo's ProfileInfo
 * values, getRAT's rules, listEim's list), urdos_eim_run.scratch, which no other part of a package writes, so
 * that every content stays until the package's result is signed; and ProfileRollback's basis, read back from the
 * platform (clause 5.9.16). Longer than the longest result (URDOS_ISDR_REQUEST_MAX), so that a list that does
 * not fit a result is found by the result's bound, and the basis of the longest result with its heads fits.
 */
#define URDOS_ISDR_RESULTS_MAX 2048u
/*
 * The request of a function whose response can be longer than URDOS_ISDR_RESPONSE_MAX, kept to make that response again a
 * window at a time (core/src/isdr.c, `made_again`): GetProfilesInfo's search criterion and tag list, RetrieveNotificationsList's
 * criterion, each far below this.
 */
#define URDOS_ISDR_AGAIN_MAX 128u
/*
 * A curve's EUM and eUICC certificates together at most: the room AuthenticateServer reads them into (core/src/rsp_session.c)
 * and what GetCerts answers whole within URDOS_ISDR_RESPONSE_MAX. The image tool refuses an identity beyond it.
 */
#define URDOS_ISDR_CERTIFICATES_MAX 1400u
/*
 * StoreMetadataRequest at its largest that the card keeps, put together from its '88' segments ("containing the
 * remainder of StoreMetadata if one '88' TLV is not able to contain the whole data structure", SGP.22 v2.7 clause
 * 2.5.4, Table 4): the string members at four octets a character, the icon, eight notification configurations in 512
 * octets, the profile owner, the service specific data (urdos/metadata.h has the same bounds), and 64 octets for the
 * tags, the lengths and the small members.
 */
#define URDOS_RSP_METADATA_MAX                                                                                                    \
    (64u + 4u * URDOS_ES10_PROVIDER_CHARACTERS + 4u * URDOS_ES10_NAME_CHARACTERS + URDOS_ES10_ICON_MAX + 512u + 41u + 128u)

/* What the terminal declared: the bits of the first octet under tag '83' and under tag '84'. */
#define URDOS_DEVICE_LUID 0x01u /* '83' b1: Local User Interface in the Device (SGP.22 v2.7 Table 7) */
#define URDOS_DEVICE_LPDD 0x02u /* '83' b2: Local Profile Download in the Device */
#define URDOS_DEVICE_LDSD 0x04u /* '83' b3: Local Discovery Service in the Device */
#define URDOS_DEVICE_IPAD 0x10u /* '84' b1: IPAd (SGP.32 v1.3 Table 6); kept apart from the bits of '83' in one octet */

/*
 * X(tag number, who opens it): the gate, per function tag 'BF xx'. ES10c is opened by the LUId, ES10b
 * by the LPDd, ES10a by the LDSd (SGP.22 v2.7 clause 3.4.2: "The eUICC SHALL only enable the functions
 * of ES10c if the Device indicates support for the LUId", and so on); the functions of SGP.32 v1.3
 * clauses 5.8 and 5.9 by the IPAd (clause 3.8.2: "The eUICC SHALL only enable the ES10 functions if
 * the IoT Device indicates support for IPAd"). A function both documents have is opened by either. A
 * tag that is not here is no function the gate knows: the request is unknown to the card.
 */
#define URDOS_ISDR_GATE(X)                                      \
    X(0x20u, URDOS_DEVICE_LPDD | URDOS_DEVICE_IPAD) /* GetEUICCInfo1 */ \
    X(0x21u, URDOS_DEVICE_LPDD | URDOS_DEVICE_IPAD) /* PrepareDownload */ \
    X(0x22u, URDOS_DEVICE_LPDD | URDOS_DEVICE_IPAD) /* GetEUICCInfo2 */ \
    X(0x28u, URDOS_DEVICE_LPDD)                     /* ListNotification */ \
    X(0x29u, URDOS_DEVICE_LUID)                     /* SetNickname */ \
    X(0x2Bu, URDOS_DEVICE_LPDD | URDOS_DEVICE_IPAD) /* RetrieveNotificationsList */ \
    X(0x2Du, URDOS_DEVICE_LUID | URDOS_DEVICE_IPAD) /* GetProfilesInfo */ \
    X(0x2Eu, URDOS_DEVICE_LPDD | URDOS_DEVICE_IPAD) /* GetEUICCChallenge */ \
    X(0x30u, URDOS_DEVICE_LPDD | URDOS_DEVICE_IPAD) /* RemoveNotificationFromList */ \
    X(0x31u, URDOS_DEVICE_LUID)                     /* EnableProfile */ \
    X(0x32u, URDOS_DEVICE_LUID)                     /* DisableProfile */ \
    X(0x33u, URDOS_DEVICE_LUID)                     /* DeleteProfile */ \
    X(0x34u, URDOS_DEVICE_LUID)                     /* eUICCMemoryReset of SGP.22 */ \
    X(0x35u, URDOS_DEVICE_LPDD)                     /* LoadCRL */ \
    X(0x36u, URDOS_DEVICE_LPDD | URDOS_DEVICE_IPAD) /* LoadBoundProfilePackage */ \
    X(0x38u, URDOS_DEVICE_LPDD | URDOS_DEVICE_IPAD) /* AuthenticateServer */ \
    X(0x3Cu, URDOS_DEVICE_LDSD | URDOS_DEVICE_IPAD) /* GetEuiccConfiguredAddresses */ \
    X(0x3Eu, URDOS_DEVICE_LUID | URDOS_DEVICE_IPAD) /* GetEID */ \
    X(0x3Fu, URDOS_DEVICE_LDSD)                     /* SetDefaultDpAddress of SGP.22 */ \
    X(0x41u, URDOS_DEVICE_LPDD | URDOS_DEVICE_IPAD) /* CancelSession */ \
    X(0x43u, URDOS_DEVICE_LPDD | URDOS_DEVICE_IPAD) /* GetRAT */ \
    X(0x44u, URDOS_DEVICE_LPDD)                     /* LoadRpmPackage of SGP.22 v3.1 (urdos/rpm.h) */ \
    X(0x45u, URDOS_DEVICE_LDSD)                     /* VerifySmdsResponse of SGP.22 v3.1 (ES10a, clause 5.7.24) */ \
    X(0x4Bu, URDOS_DEVICE_LPDD)                     /* VerifyDeviceChange of SGP.22 v3.1 (clause 5.7.27) */ \
    X(0x4Du, URDOS_DEVICE_LPDD)                     /* PrepareDeviceChange of SGP.22 v3.1 (clause 5.7.26) */ \
    X(0x51u, URDOS_DEVICE_IPAD)                     /* LoadEuiccPackage */ \
    X(0x55u, URDOS_DEVICE_IPAD)                     /* GetEimConfigurationData */ \
    X(0x56u, URDOS_DEVICE_IPAD)                     /* GetCerts */ \
    X(0x57u, URDOS_DEVICE_IPAD)                     /* AddInitialEim */ \
    X(0x58u, URDOS_DEVICE_IPAD)                     /* ProfileRollback */ \
    X(0x59u, URDOS_DEVICE_IPAD)                     /* ConfigureImmediateProfileEnabling */ \
    X(0x5Au, URDOS_DEVICE_IPAD)                     /* ImmediateEnable */ \
    X(0x5Bu, URDOS_DEVICE_IPAD)                     /* EnableEmergencyProfile (core/src/emergency.c) */ \
    X(0x5Cu, URDOS_DEVICE_IPAD)                     /* DisableEmergencyProfile */ \
    X(0x5Du, URDOS_DEVICE_IPAD)                     /* ExecuteFallbackMechanism */ \
    X(0x5Eu, URDOS_DEVICE_IPAD)                     /* ReturnFromFallback */ \
    X(0x5Fu, URDOS_DEVICE_IPAD)                     /* GetConnectivityParameters */ \
    X(0x60u, URDOS_DEVICE_LPDD)                     /* VerifySmdpResponse of SGP.22 v3.1 (clause 5.7.28) */ \
    X(0x62u, URDOS_DEVICE_LPDD)                     /* VerifyProfileRecovery of SGP.22 v3.1 (clause 5.7.29) */ \
    X(0x64u, URDOS_DEVICE_IPAD)                     /* eUICCMemoryReset of SGP.32 */ \
    X(0x65u, URDOS_DEVICE_IPAD)                     /* SetDefaultDpAddress of SGP.32 */

/* Who opens a function tag 'BF xx': a mask of URDOS_DEVICE_*, 0 for a tag the gate does not know. */
uint8_t urdos_isdr_gate(uint32_t tag_number);

/*
 * X(tag number): the functions the terminal is held from while the IPAe's own session is open (one RSP session at a
 * time, the one that began first runs to its end and the OS holds the other). The terminal's command cannot wait inside
 * the card, so "held" is the answer '69 85' (Conditions of use not satisfied), the status SGP.22 v2.7 clauses 3.1.5 and
 * 5.7.2 give an ES10 command the eUICC does not take now, and the IPAe's session is left as it was. Whoever the
 * terminal is, an LPAd or an IPAd that activated the IPAe, the functions are the same. In the list: what opens or joins
 * an RSP session (SGP.22 v2.7 clauses 5.7.5 to 5.7.7, 5.7.13, 5.7.14; v3.1 clauses 5.7.24 to 5.7.29), what changes the
 * profiles the IPAe's session may be changing (clauses 5.7.16 to 5.7.19; SGP.32 v1.3 clauses 5.9.1, 5.9.5, 5.9.15,
 * 5.9.16, 5.9.20 to 5.9.23), and RemoveNotificationFromList (SGP.22 v2.7 clause 5.7.11, SGP.32 v1.3 clause 5.9.12),
 * which removes what the IPAe's session may be delivering. What reads goes on (as while a change waits for its REFRESH,
 * clause 5.7.2). Not in the list, with the reason in the register page (site-docs/register/ud-05-rsp-one-session.md):
 * SetNickname, LoadCRL, the default SM-DP+ address, the eIM configuration and ConfigureImmediateProfileEnabling, which
 * neither open a session nor change a profile or a notification.
 */
#define URDOS_ISDR_HELD(X)                                   \
    X(0x21u) /* PrepareDownload */                           \
    X(0x2Eu) /* GetEUICCChallenge: a new session */          \
    X(0x30u) /* RemoveNotificationFromList */                \
    X(0x31u) /* EnableProfile */                             \
    X(0x32u) /* DisableProfile */                            \
    X(0x33u) /* DeleteProfile */                             \
    X(0x34u) /* eUICCMemoryReset of SGP.22 */                \
    X(0x36u) /* LoadBoundProfilePackage (its segments too) */ \
    X(0x38u) /* AuthenticateServer */                        \
    X(0x41u) /* CancelSession */                             \
    X(0x44u) /* LoadRpmPackage */                            \
    X(0x45u) /* VerifySmdsResponse */                        \
    X(0x4Bu) /* VerifyDeviceChange */                        \
    X(0x4Du) /* PrepareDeviceChange */                       \
    X(0x51u) /* LoadEuiccPackage */                          \
    X(0x58u) /* ProfileRollback */                           \
    X(0x5Au) /* ImmediateEnable */                           \
    X(0x5Bu) /* EnableEmergencyProfile */                    \
    X(0x5Cu) /* DisableEmergencyProfile */                   \
    X(0x5Du) /* ExecuteFallbackMechanism */                  \
    X(0x5Eu) /* ReturnFromFallback */                        \
    X(0x60u) /* VerifySmdpResponse */                        \
    X(0x62u) /* VerifyProfileRecovery */                     \
    X(0x64u) /* eUICCMemoryReset of SGP.32 */

/* Whether the terminal's function 'BF xx' is held while the IPAe's session is open (URDOS_ISDR_HELD). */
bool urdos_isdr_held(uint32_t tag_number);

/*
 * The version of GlobalPlatform Card Specification the card's security domains follow, v2.4, as a VersionType: what
 * EUICCInfo2's globalplatformVersion says (SGP.22 v2.7 clause 5.7.8) and what else names the card's GP version takes.
 */
#define URDOS_ISDR_GP_VERSION { 2u, 4u, 0u }

/* GET DATA, GPCS v2.4 Table 11-27: 'CA' with a GlobalPlatform class (a domain's, core/src/card.c). */
#define URDOS_ISDR_INS_GET_DATA 0xCAu

struct urdos_card;
/*
 * The bits of RspCapability (urdos/es10_info.h, URDOS_ES10_RSP_CAPABILITIES) the card claims now, bit n as 1 << n: each
 * one only while the function behind it is built (core/src/isdr.c says which is which).
 */
uint32_t urdos_isdr_rsp_capability(const struct urdos_card *card);
/* Whether the terminal speaks SGP.22 v3.1 (false until it is made). */
bool urdos_isdr_v3_peer(const struct urdos_card *card);
/*
 * The terminal's RSP session is open, from the GetEUICCChallenge of its own that opened it to its end
 * (the last segment of the bound profile package and its result, a CancelSession, a failure that ends
 * it, a reset, a new GetEUICCChallenge, which ends it and opens the next). While it is, the IPAe starts
 * no session of its own (core/src/ipae.c). RAM of the card session only (urdos_rsp_session.terminal).
 */
bool urdos_isdr_terminal_holds(const struct urdos_card *card);

/* The request being put together and the response being handed out; one for the card, on the channel that began it. */
/* The modes of REFRESH the ISD-R uses (TS 102 223 v18.3 clause 8.6). */
#define URDOS_REFRESH_UICC_RESET 0x04u
#define URDOS_REFRESH_PROFILE_STATE_CHANGE 0x09u

/* Where an RSP session stands (SGP.22 v2.7 clauses 5.7.7, 5.7.13, 5.7.5, 5.7.6). */
typedef enum {
    URDOS_RSP_IDLE = 0,
    URDOS_RSP_CHALLENGED,    /* GetEUICCChallenge: a context with its challenge */
    URDOS_RSP_AUTHENTICATED, /* AuthenticateServer: the server's certificate and the transaction */
    URDOS_RSP_PREPARED,      /* PrepareDownload: CERT.DPpb.ECDSA and the one-time key pair */
    URDOS_RSP_LOADING        /* InitialiseSecureChannel: the BSP's keys; the package arrives */
} urdos_rsp_state;

/* One RSP session at a time (clause 5.7.7: "Only one RSP session can be managed by the ISD-R at a time"). RAM only. */
typedef struct urdos_rsp_session {
    uint8_t state; /* urdos_rsp_state */
    /* The terminal opened it (its GetEUICCChallenge through STORE DATA); false: the IPAe's, in process. */
    bool terminal;
    uint8_t curve; /* of the CI the server named (euiccCiPKIdToBeUsed): the eUICC signs with its key on that curve */
    uint8_t challenge[URDOS_ES10_CHALLENGE];
    uint8_t transaction_id[URDOS_ES10_TRANSACTION_ID_MAX];
    uint8_t transaction_id_len;
    /* serverAddress of AuthenticateServer: the result's notificationAddress (clause 2.5.6). */
    uint8_t address[255];
    uint8_t address_len;
    uint8_t signature1[URDOS_RSP_SIGNATURE_LEN]; /* euiccSignature1: its object is in what smdpSignature2 covers (clause 5.7.5) */
    urdos_rsp_certificate dp_auth;
    urdos_rsp_certificate dp_pb;
    uint8_t ot_private[URDOS_RSP_PRIVATE_LEN]; /* otSK.EUICC.ECKA: a secret, wiped with the session */
    uint8_t ot_public[URDOS_RSP_PUBLIC_LEN];
    urdos_bsp bsp;
    urdos_es10_bpp bpp;
    uint16_t slot;        /* the ISD-P's, from ConfigureISDP on; 0xFFFF before */
    uint16_t segment_len; /* of the segment gathered behind the BSP's head in the work buffer */
    bool chain;           /* the command chain under way is the package's (core/src/rsp_session.c) */
    bool has_iccid;       /* StoreMetadata gave it: the result's metadata carries it (clause 2.5.6) */
    uint8_t iccid[URDOS_ES10_ICCID];
    /* ConfigureISDP's request and its proprietary data, kept until StoreMetadata stores the metadata with them. */
    urdos_es10_configure_request configure;
    uint8_t dp_data[URDOS_ES10_DP_PROPRIETARY_DATA_MAX];
    /* The plaintext of the '88' segments of the sequence under way, StoreMetadataRequest once the sequence ends. */
    uint8_t metadata[URDOS_RSP_METADATA_MAX];
    uint16_t metadata_len;
    /* What a session of a version 3 server keeps beside (urdos/es10_v3.h). */
    urdos_rsp_v3_session v3;
} urdos_rsp_session;

typedef struct urdos_isdr {
    uint8_t request[URDOS_ISDR_REQUEST_MAX];
    uint16_t request_len;
    uint8_t next_block; /* the block number the next STORE DATA has to carry */
    bool collecting;    /* blocks have come and the last one has not */
    bool case3;         /* P1 '10' or '90': the alternative Case 3 command, answered by its status alone */
    uint8_t channel;
    uint8_t response[URDOS_ISDR_RESPONSE_MAX];
    uint8_t work[URDOS_ISDR_WORK_MAX];
    uint8_t results[URDOS_ISDR_RESULTS_MAX]; /* an eUICC Package's results' content, ProfileRollback's basis */
    /* The request of a response made again for GET RESPONSE, and its function's tag number (0: none). */
    uint8_t again[URDOS_ISDR_AGAIN_MAX];
    uint16_t again_len;
    uint8_t again_tag;
    /*
     * The REFRESH the command owes is a memory reset's: "a REFRESH proactive command to the Device with mode "UICC
     * Reset"" (SGP.32 v1.3 clause 5.9.5; SGP.22 v3.1 clause 3.3.2 step 4), whatever the terminal offers besides. Set with
     * card->refresh_due, taken by urdos_isdr_issue_refresh, cleared when the next function begins.
     */
    bool refresh_reset;
    /*
     * (A338: the v3 peer's word for a change marked for a REFRESH was RAM here, v3_marks: it is a
     * bit of the platform's mark record, urdos_platform_mark_switch, and survives a power cut.)
     */
    urdos_rsp_session session;
} urdos_isdr;

#endif
