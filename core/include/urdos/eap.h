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
 * UrdOS: the card's EAP clients (TCA test specification v3.4 O_EAP, TCA v3.4.1 C17).
 *
 * Two places run an EAP method on the card. The UICC EAP client of ETSI TS 102 310 v9.1: EAP Authenticate in a DF EAP
 * of an application, the DF named in the application's EF DIR record with the method it is for (clause 5.2, Tables
 * 5.1 to 5.3), the derived keys in EF EAPKEYS and the status in EF EAPSTATUS (clause 7), installed by a profile's
 * PE-EAP (TCA v3.4.1 clause 8.3.4.7). And the SSIM of TS 31.105 v19.2 (urdos/ssim.h). Both carry the same methods,
 * core/src/eap_aka.c: EAP-AKA (IETF RFC 4187, type 23) and EAP-AKA' (RFC 9048, which obsoletes RFC 5448, type 50), on
 * the application's own AKA parameters, with the EAP layer of RFC 3748 the card's side of the conversation needs.
 *
 * TS 102 310's figure 5.1 splits the peer: the terminal has the EAP layer (duplicate detection and retransmission,
 * clause 4) and the card the method and its state machine (clause 6.1.1). What reaches the card is answered as RFC 3748
 * clause 5 has a peer answer it; a duplicate Request is the terminal's to catch.
 */
#ifndef URDOS_EAP_H
#define URDOS_EAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/crypto_sha1.h"
#include "urdos/fs.h"

/* RFC 4187 clause 11 ("IANA has assigned the EAP type number 23") and RFC 9048 clause 3 ("Type code 0x32"). */
#define URDOS_EAP_TYPE_AKA 0x17u
#define URDOS_EAP_TYPE_AKA_PRIME 0x32u
/* RFC 3748 clause 5: Expanded Types (254), which this card does not take (a legacy Nak answers them, clause 5.3.1). */
#define URDOS_EAP_TYPE_EXPANDED 0xFEu

/* An identity the card keeps or sends: at most this many octets (a longer one given by a server is not kept). */
#define URDOS_EAP_IDENTITY_MAX 128u
/* MSK and EMSK, 64 octets each (RFC 4187 clause 7, RFC 9048 clause 3.3). */
#define URDOS_EAP_MSK_LEN 64u

/* The identity a conversation used, coded as EF CurID's "Current user identity Type" (TS 102 310 v9.1 clause 7.5). */
typedef enum {
    URDOS_EAP_ID_PERMANENT = 0,
    URDOS_EAP_ID_PSEUDONYM = 1,
    URDOS_EAP_ID_REAUTH = 2
} urdos_eap_identity_kind;

/*
 * What a fast re-authentication needs of the full authentication before it: "the peer and the EAP server need to store
 * the following values: Master Key, latest counter value and the next fast re-authentication identity. K_aut and
 * K_encr may either be stored or derived again from MK" (RFC 4187 clause 5.1); EAP-AKA' keeps K_re in MK's place (RFC
 * 9048 clause 3.3). `counter` is the least counter the next fast re-authentication may bring.
 */
typedef struct {
    uint8_t method;
    uint16_t counter;
    uint8_t k_encr[16];
    uint8_t k_aut[32];
    uint8_t master[32]; /* EAP-AKA: MK (20 octets); EAP-AKA': K_re */
} urdos_eap_reauth;
/* The state as it is kept (eap.c's object): the method, the counter, K_encr, K_aut and the master key, one after the other. */
#define URDOS_EAP_REAUTH_SIZE (1u + 2u + 16u + 32u + 32u)

/* One EAP conversation, RAM, between AUTHENTICATE commands. */
typedef struct urdos_eap_conversation {
    uint8_t method;        /* 23 or 50; 0 before the first method Request */
    uint8_t state;         /* eap_aka.c's */
    uint8_t rounds;        /* EAP/AKA-Identity rounds answered: "at most three" (RFC 4187 clause 4.1.5) */
    uint8_t last_request;  /* the identity-requesting attribute of the last round */
    uint16_t flags;        /* eap_aka.c's */
    uint8_t identity_kind; /* urdos_eap_identity_kind of `identity` */
    uint8_t identity_len;
    uint8_t identity[URDOS_EAP_IDENTITY_MAX]; /* "the identity from the last AT_IDENTITY attribute sent by the peer", else the EAP-Response/Identity's (RFC 4187 clause 7) */
    urdos_eap_reauth keys;  /* K_encr, K_aut and MK or K_re of this conversation's full authentication, or of the one before a fast one */
    uint8_t session[32];    /* where MSK and EMSK come from at the end: EAP-AKA' IK' | CK', or a fast re-authentication's NONCE_S */
    uint16_t counter;       /* a fast re-authentication's AT_COUNTER */
    urdos_hash_stream checkcode; /* the AKA-Identity packets so far (RFC 4187 clause 10.13, RFC 9048 clause 3.4.3) */
} urdos_eap_conversation;

struct urdos_card;

/* What a round left the application to keep: a pseudonym, a fast re-authentication identity with its state, or neither. */
typedef struct {
    const uint8_t *pseudonym; /* AT_NEXT_PSEUDONYM's username (RFC 4187 clause 10.10), NULL for none */
    size_t pseudonym_len;
    const uint8_t *reauth_id; /* AT_NEXT_REAUTH_ID's identity (clause 10.11), NULL for none: the state is to be forgotten */
    size_t reauth_id_len;
    const urdos_eap_reauth *state;
} urdos_eap_kept;

/* How far the conversation has come, for the application's status (EF EAPSTATUS). */
typedef enum {
    URDOS_EAP_STARTED = 1,  /* the first method Request of the conversation is answered */
    URDOS_EAP_ANSWERED = 2  /* a challenge (or fast re-authentication) is answered: the peer authenticated the server */
} urdos_eap_progress;

/* The application that runs the method, and what it holds of it. */
typedef struct urdos_eap_peer {
    struct urdos_card *card;
    urdos_node adf;         /* whose AKA parameters run (urdos/aka.h) */
    uint8_t method;         /* URDOS_EAP_TYPE_AKA or URDOS_EAP_TYPE_AKA_PRIME */
    bool prime_offered;     /* EAP-AKA: the application offers EAP-AKA' too (AT_BIDDING, RFC 9048 clause 4) */
    /* EAP-AKA': the KDFs taken and the network name held to (the SSIM's ssimParameters, TCA v3.4.1 clause 8.4.2). */
    const uint8_t *kdfs;
    uint8_t kdf_count;
    bool name_given;
    const uint8_t *name;
    uint8_t name_len;
    /* An identity of a kind into `out` (URDOS_EAP_IDENTITY_MAX); false when the application has none of it. */
    bool (*identity)(void *ctx, urdos_eap_identity_kind kind, uint8_t *out, uint8_t *len);
    /* The fast re-authentication state the application keeps; false for none. */
    bool (*reauth_load)(void *ctx, urdos_eap_reauth *state);
    /* Keep what a round gave (urdos_eap_kept); the SSIM keeps nothing. A status word other than '90 00' ends the command with it. */
    uint16_t (*keep)(void *ctx, const urdos_eap_kept *kept);
    /* The fast re-authentication identity was sent: "the peer MUST discard" it (RFC 4187 clause 4.1.1.8). */
    uint16_t (*reauth_used)(void *ctx);
    uint16_t (*progress)(void *ctx, urdos_eap_progress progress);
    void *ctx;
} urdos_eap_peer;

/* How a packet left the conversation. */
typedef enum {
    URDOS_EAP_GOES_ON = 0,
    URDOS_EAP_SUCCEEDED, /* EAP-Success accepted: `keys` holds MSK then EMSK */
    URDOS_EAP_FAILED     /* EAP-Failure accepted ('98 62') */
} urdos_eap_end;

/*
 * One EAP packet (RFC 3748 clause 4) of the conversation: `packet` its octets as far as its Length (what follows is the
 * "EAP method related data" of TS 102 310 Table 6.2, which no application defines and the card passes over), `out` the
 * response packet, or nothing. The status word: '90 00'; '62 00' for a packet silently discarded (TS 102 310 Table 6.4);
 * '98 62' for EAP-Failure (Table 6.5); an error of the AKA run or the storage. A new conversation (another method or
 * application) is the caller's to begin: urdos_eap_conversation_end.
 */
uint16_t urdos_eap_take(const urdos_eap_peer *peer, urdos_eap_conversation *c, const uint8_t *packet, size_t len, uint8_t *out,
                        size_t max, size_t *out_len, urdos_eap_end *end, uint8_t keys[2u * URDOS_EAP_MSK_LEN]);
void urdos_eap_conversation_end(urdos_eap_conversation *c);

/*
 * RFC 4187 clause 10.1's table and RFC 9048's Tables 1 and 2: which attribute a message may have, and how many. The
 * columns are the messages (1) EAP-Request/AKA-Identity, (2) Response/AKA-Identity, (3) Request/AKA-Challenge, (4)
 * Response/AKA-Challenge, (5) Request/AKA-Notification, (6) Response/AKA-Notification, (7) Response/AKA-Client-Error,
 * (8) Request/AKA-Reauthentication, (9) Response/AKA-Reauthentication, (10) Response/AKA-Authentication-Reject, (11)
 * Response/AKA-Synchronization-Failure; E whether it is nested in AT_ENCR_DATA. Z "0", O "1", Q "0-1", F "0*", P "0+",
 * M "1+".
 */
typedef enum {
    URDOS_EAP_Z = 0,
    URDOS_EAP_O,
    URDOS_EAP_Q,
    URDOS_EAP_F,
    URDOS_EAP_P,
    URDOS_EAP_M
} urdos_eap_quantity;
#define URDOS_EAP_MESSAGES 11u

/* X(NAME, type, (1), ..., (11), E): EAP-AKA, RFC 4187 clause 10.1 (page 53), and AT_BIDDING of RFC 9048 Table 2. */
#define URDOS_EAP_AKA_ATTRIBUTES(X)                                                                                         \
    X(PERMANENT_ID_REQ, 10u, Q, Z, Z, Z, Z, Z, Z, Z, Z, Z, Z, false)                                                         \
    X(ANY_ID_REQ, 13u, Q, Z, Z, Z, Z, Z, Z, Z, Z, Z, Z, false)                                                               \
    X(FULLAUTH_ID_REQ, 17u, Q, Z, Z, Z, Z, Z, Z, Z, Z, Z, Z, false)                                                          \
    X(IDENTITY, 14u, Z, Q, Z, Z, Z, Z, Z, Z, Z, Z, Z, false)                                                                 \
    X(RAND, 1u, Z, Z, O, Z, Z, Z, Z, Z, Z, Z, Z, false)                                                                      \
    X(AUTN, 2u, Z, Z, O, Z, Z, Z, Z, Z, Z, Z, Z, false)                                                                      \
    X(RES, 3u, Z, Z, Z, O, Z, Z, Z, Z, Z, Z, Z, false)                                                                       \
    X(AUTS, 4u, Z, Z, Z, Z, Z, Z, Z, Z, Z, Z, O, false)                                                                      \
    X(NEXT_PSEUDONYM, 132u, Z, Z, Q, Z, Z, Z, Z, Z, Z, Z, Z, true)                                                           \
    X(NEXT_REAUTH_ID, 133u, Z, Z, Q, Z, Z, Z, Z, Q, Z, Z, Z, true)                                                           \
    X(IV, 129u, Z, Z, Q, F, Q, Q, Z, O, O, Z, Z, false)                                                                      \
    X(ENCR_DATA, 130u, Z, Z, Q, F, Q, Q, Z, O, O, Z, Z, false)                                                               \
    X(PADDING, 6u, Z, Z, Q, F, Q, Q, Z, Q, Q, Z, Z, true)                                                                    \
    X(CHECKCODE, 134u, Z, Z, Q, Q, Z, Z, Z, Q, Q, Z, Z, false)                                                               \
    X(RESULT_IND, 135u, Z, Z, Q, Q, Z, Z, Z, Q, Q, Z, Z, false)                                                              \
    X(MAC, 11u, Z, Z, O, O, Q, Q, Z, O, O, Z, Z, false)                                                                      \
    X(COUNTER, 19u, Z, Z, Z, Z, Q, Q, Z, O, O, Z, Z, true)                                                                   \
    X(COUNTER_TOO_SMALL, 20u, Z, Z, Z, Z, Z, Z, Z, Z, Q, Z, Z, true)                                                         \
    X(NONCE_S, 21u, Z, Z, Z, Z, Z, Z, Z, O, Z, Z, Z, true)                                                                   \
    X(NOTIFICATION, 12u, Z, Z, Z, Z, O, Z, Z, Z, Z, Z, Z, false)                                                             \
    X(CLIENT_ERROR_CODE, 22u, Z, Z, Z, Z, Z, Z, O, Z, Z, Z, Z, false)                                                        \
    X(BIDDING, 136u, Z, Z, O, Z, Z, Z, Z, Z, Z, Z, Z, false)

/* X(...): EAP-AKA', RFC 9048 Table 1 (section 3.5): AT_MAC "0-1" in (4), AT_KDF and AT_KDF_INPUT, no AT_BIDDING. */
#define URDOS_EAP_AKA_PRIME_ATTRIBUTES(X)                                                                                   \
    X(PERMANENT_ID_REQ, 10u, Q, Z, Z, Z, Z, Z, Z, Z, Z, Z, Z, false)                                                         \
    X(ANY_ID_REQ, 13u, Q, Z, Z, Z, Z, Z, Z, Z, Z, Z, Z, false)                                                               \
    X(FULLAUTH_ID_REQ, 17u, Q, Z, Z, Z, Z, Z, Z, Z, Z, Z, Z, false)                                                          \
    X(IDENTITY, 14u, Z, Q, Z, Z, Z, Z, Z, Z, Z, Z, Z, false)                                                                 \
    X(RAND, 1u, Z, Z, O, Z, Z, Z, Z, Z, Z, Z, Z, false)                                                                      \
    X(AUTN, 2u, Z, Z, O, Z, Z, Z, Z, Z, Z, Z, Z, false)                                                                      \
    X(RES, 3u, Z, Z, Z, O, Z, Z, Z, Z, Z, Z, Z, false)                                                                       \
    X(AUTS, 4u, Z, Z, Z, Z, Z, Z, Z, Z, Z, Z, O, false)                                                                      \
    X(NEXT_PSEUDONYM, 132u, Z, Z, Q, Z, Z, Z, Z, Z, Z, Z, Z, true)                                                           \
    X(NEXT_REAUTH_ID, 133u, Z, Z, Q, Z, Z, Z, Z, Q, Z, Z, Z, true)                                                           \
    X(IV, 129u, Z, Z, Q, F, Q, Q, Z, O, O, Z, Z, false)                                                                      \
    X(ENCR_DATA, 130u, Z, Z, Q, F, Q, Q, Z, O, O, Z, Z, false)                                                               \
    X(PADDING, 6u, Z, Z, Q, F, Q, Q, Z, Q, Q, Z, Z, true)                                                                    \
    X(CHECKCODE, 134u, Z, Z, Q, Q, Z, Z, Z, Q, Q, Z, Z, false)                                                               \
    X(RESULT_IND, 135u, Z, Z, Q, Q, Z, Z, Z, Q, Q, Z, Z, false)                                                              \
    X(MAC, 11u, Z, Z, O, Q, Q, Q, Z, O, O, Z, Z, false)                                                                      \
    X(COUNTER, 19u, Z, Z, Z, Z, Q, Q, Z, O, O, Z, Z, true)                                                                   \
    X(COUNTER_TOO_SMALL, 20u, Z, Z, Z, Z, Z, Z, Z, Z, Q, Z, Z, true)                                                         \
    X(NONCE_S, 21u, Z, Z, Z, Z, Z, Z, Z, O, Z, Z, Z, true)                                                                   \
    X(NOTIFICATION, 12u, Z, Z, Z, Z, O, Z, Z, Z, Z, Z, Z, false)                                                             \
    X(CLIENT_ERROR_CODE, 22u, Z, Z, Z, Z, Z, Z, O, Z, Z, Z, Z, false)                                                        \
    X(KDF, 24u, Z, Z, M, P, Z, Z, Z, Z, Z, Z, M, false)                                                                      \
    X(KDF_INPUT, 23u, Z, Z, O, Z, Z, Z, Z, Z, Z, Z, Z, false)

/* A row of a table, for the tests' second transcription and the card's own checks. */
typedef struct {
    uint8_t type;
    uint8_t quantity[URDOS_EAP_MESSAGES];
    bool nested;
} urdos_eap_attribute_row;
/* The rows of a method's table (23 or 50) and their count; NULL for another method. */
const urdos_eap_attribute_row *urdos_eap_attributes(uint8_t method, size_t *count);

/*
 * ---- the UICC EAP client of TS 102 310 v9.1 (core/src/eap.c) ----
 */

/* The EAP methods a DF EAP may be for, as this card runs them (TS 102 310 clause 5.2: "EAP type (as defined in RFC 3748)"). */
bool urdos_eap_method_built(uint8_t type);

/*
 * The application EAP data objects of an EF DIR record (Tables 5.1 to 5.3): '73', in it 'A0', in it '80' the supported
 * types (one octet each, eight for an expanded type), '81' the DF EAP of each (two octets each), '82' the label. Each of
 * the three is mandatory. `record` is the record's octets; for the DF of FID `fid`, its method (0 for an expanded type)
 * into *type. False when the record has no such objects, they do not read, or `fid` is not among the DFs.
 */
bool urdos_eap_dir_method(const uint8_t *record, size_t len, uint16_t fid, uint8_t *type);
/* Whether the record lists a type at all (for AT_BIDDING: an application that offers EAP-AKA'). */
bool urdos_eap_dir_lists(const uint8_t *record, size_t len, uint8_t type);

/*
 * Whether the current directory is a DF EAP: a DF of the selected application named in its EF DIR record (TS 102 310
 * clause 6.1.1: "the current directory is a DFEAP corresponding to a specific EAP method. The correspondence between EAP
 * type and the current DFEAP is defined in EFDIR"). Its method into *type, 0 for an expanded type.
 */
bool urdos_eap_df_current(const struct urdos_card *card, urdos_node *df, uint8_t *type);

/*
 * The EAP packet of an EAP Authenticate in the current DF EAP (Table 6.2: the packet, then method related data), the
 * response packet into `out` (Table 6.3), nothing on success. As urdos_eap_take's status words, with the files of clause
 * 7 written. The odd instruction's chain (core/src/ssim.c) calls it with the '53' object's content.
 */
uint16_t urdos_eap_packet(struct urdos_card *card, const uint8_t *in, size_t in_len, uint8_t *out, size_t max, size_t *out_len);

/* EF DIR, and DF EAP's files (TS 102 310 clause 7, Annex A.1). */
#define URDOS_EAP_FID_DIR 0x2F00u
#define URDOS_EAP_FID_KEYS 0x4F01u
#define URDOS_EAP_FID_STATUS 0x4F02u
#define URDOS_EAP_FID_PUID 0x4F03u
#define URDOS_EAP_FID_PS 0x4F04u
#define URDOS_EAP_FID_CURID 0x4F20u
#define URDOS_EAP_FID_REID 0x4F21u
#define URDOS_EAP_FID_REALM 0x4F22u
/* Table 7.2's Authentication Status. */
#define URDOS_EAP_STATUS_NONE 0x00u
#define URDOS_EAP_STATUS_AUTHENTICATING 0x01u
#define URDOS_EAP_STATUS_AUTHENTICATED 0x02u
#define URDOS_EAP_STATUS_HELD 0x03u
/* Clause 7.1's key tags. */
#define URDOS_EAP_TAG_MSK 0x80u
#define URDOS_EAP_TAG_EMSK 0x81u
/* Clause 7.6's TLVs of EF ReID. */
#define URDOS_EAP_TAG_REAUTH_ID 0x80u
#define URDOS_EAP_TAG_REAUTH_COUNTER 0x81u

#endif
