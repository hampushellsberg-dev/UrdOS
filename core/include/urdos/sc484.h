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
 * UrdOS: the secure channel between the UICC and an end-point terminal, ETSI TS 102 484 v11.2, over the commands MANAGE
 * SECURE CHANNEL and TRANSACT DATA of ETSI TS 102 221 v18.4 clauses 11.1.20 and 11.1.21.
 *
 * Three of the document's six secured data transport protocols run over the APDU interface the card has (clause 4,
 * page 9): Secured APDU - Application to Application (clause 7), Secured APDU - Platform to Platform (clause 9.1) and
 * Secured APDU - Platform to Platform CAT (clause 9.2); the eCAT Secure Channel (clause 12) reuses their Master SA and
 * Connection SA over the encapsulated CAT of urdos/ecat.h. TLS - Application to Application (clause 6) is the TLS 1.1 of
 * urdos/sc484_tls.h, which waits for the BIP UICC server mode of TS 102 223 as its transport; IPsec (clause 8) needs the
 * USB interface of TS 102 600 and is excluded (sheet X11). Of the four key agreements of clause 5.1.4 the strong
 * pre-shared keys of a proprietary pre-agreement are built (MS = HMAC-SHA-256(PSK, MSA_ID), clause 7.2); weak keys and
 * certificates go through TLS (urdos_sc484_master_from_tls), GBA waits for GBA_U.
 *
 * Every table of the clauses is one list here, held row by row to a transcription of its own in tests/test_sc484.c.
 */
#ifndef URDOS_SC484_H
#define URDOS_SC484_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/fs.h"
#include "urdos/sw.h"

/* What the card does with a row of a table of the secure channel. */
typedef enum {
    URDOS_SC484_BUILT = 1,
    /* GBA (TS 133 110): the card has no GBA_U (urdos/features.h URDOS_HAS_AKA_GBA 0). */
    URDOS_SC484_NEEDS_GBA,
    /* A TLS handshake over the BIP UICC server mode of TS 102 223 (TS 102 484 v11.2 clauses 6 and 7.2): coverage C13. */
    URDOS_SC484_NEEDS_TLS,
    /* The USB interface of TS 102 600: excluded with Inter-Chip USB (sheet X11), IPsec of clause 8 with it. */
    URDOS_SC484_NEEDS_USB,
    /* DES, and everything built on it, is out of the card. */
    URDOS_SC484_EXCLUDED_DES,
    /* "reserved (used for ... as defined in previous releases)": no current meaning. */
    URDOS_SC484_RESERVED,
    /* "Proprietary ... (known to both parties)": none is agreed with any terminal. */
    URDOS_SC484_NO_PROPRIETARY
} urdos_sc484_use;

/* TS 102 221 v18.4 Table 11.21a (page 121), P1 b4 to b1: X(value, name). b8 to b5 are RFU and ignored (clause 11.1.20.1). */
#define URDOS_SC484_P1_TABLE(X)          \
    X(0x00u, RETRIEVE_ENDPOINTS)         \
    X(0x01u, MASTER_SA)                  \
    X(0x02u, CONNECTION_SA)              \
    X(0x03u, START_SECURE_CHANNEL)       \
    X(0x04u, TERMINATE_SA)

/* Table 11.21b (page 121), P2 b8 to b6: X(value, name, response). b5 to b1 are RFU and ignored; '11X' is RFU. */
#define URDOS_SC484_P2_TABLE(X)          \
    X(0x80u, FIRST_COMMAND, false)       \
    X(0x00u, NEXT_COMMAND, false)        \
    X(0x40u, AGAIN_COMMAND, false)       \
    X(0xA0u, FIRST_RESPONSE, true)       \
    X(0x20u, NEXT_RESPONSE, true)        \
    X(0x60u, AGAIN_RESPONSE, true)
#define URDOS_SC484_P2_BLOCK 0xE0u

/* TS 101 220 v19 Table 7.21 (page 19), the BER-TLV tags of MANAGE SECURE CHANNEL, whole: X(tag, name). */
#define URDOS_SC484_TAG_TABLE(X)         \
    X(0x81u, UICC_ID)                    \
    X(0x82u, ENDPOINT)                   \
    X(0x83u, TERMINAL_ID)                \
    X(0x84u, TERMINAL_APPLI_ID)          \
    X(0x85u, UICC_IDENTIFIER)            \
    X(0x86u, UICC_APPLI_ID)              \
    X(0x87u, KEY_AGREEMENT)              \
    X(0x88u, MSA_ID)                     \
    X(0x89u, ALGORITHMS)                 \
    X(0x8Au, TNONCE)                     \
    X(0x8Bu, CSA_ID)                     \
    X(0x8Cu, UNONCE)                     \
    X(0x8Du, SSCMAC)                     \
    X(0x8Eu, CONTAINER_SIZE)             \
    X(0x8Fu, CSAMAC)
enum {
#define URDOS_SC484_TAG_ENUM(tag, name) URDOS_SC484_TAG_##name = (tag),
    URDOS_SC484_TAG_TABLE(URDOS_SC484_TAG_ENUM)
#undef URDOS_SC484_TAG_ENUM
    URDOS_SC484_TAG_NONE = 0
};
/* TS 102 221 v18.4 clause 11.1.20.1: the command and response data "using tag '73' for BER-TLV structured data and tag '53' otherwise". */
#define URDOS_SC484_TAG_STRUCTURED 0x73u
#define URDOS_SC484_TAG_PLAIN 0x53u

/* TS 101 220 v19 Table 7.22 (page 19), the BER-TLV tags of TRANSACT DATA, whole: X(tag, name). */
#define URDOS_SC484_DATA_TAG_TABLE(X)    \
    X(0x80u, SECURE_CHANNEL_DATA)        \
    X(0x81u, ENCRYPTED_DATA)             \
    X(0x82u, COMMAND_APDU)               \
    X(0x83u, RESPONSE_APDU)

/*
 * The key agreement methods: byte 3 of the endpoint's capability (TS 102 221 v18.4 clause 11.1.20.2.2, page 123) and
 * byte 1 of tag '87' (clause 11.1.20.3.2, pages 124 and 126); TS 102 484 v11.2 clause 5.1.4. X(bit, name, use).
 */
#define URDOS_SC484_KEY_AGREEMENT_TABLE(X)               \
    X(0x01u, GBA, URDOS_SC484_NEEDS_GBA)                 \
    X(0x02u, STRONG_PSK, URDOS_SC484_BUILT)              \
    X(0x04u, WEAK_PSK, URDOS_SC484_NEEDS_TLS)            \
    X(0x08u, CERTIFICATE, URDOS_SC484_NEEDS_TLS)
/* Table 11.24's coding of '87' in the response: b8, "Pre shared key exists". */
#define URDOS_SC484_PSK_EXISTS 0x80u

/* Byte 1 of tag '89', TSCA and UCA (clause 11.1.20.4.2, pages 127 and 129): X(bit, name, use). */
#define URDOS_SC484_CIPHER_TABLE(X)                       \
    X(0x01u, TDES_2KEY_RESERVED, URDOS_SC484_RESERVED)    \
    X(0x02u, TDES_3KEY, URDOS_SC484_EXCLUDED_DES)         \
    X(0x04u, AES128_CBC, URDOS_SC484_BUILT)               \
    X(0x80u, PROPRIETARY, URDOS_SC484_NO_PROPRIETARY)

/* Byte 2 of tag '89', TSIM and UIM (pages 127 to 129): X(bit, name, use). */
#define URDOS_SC484_INTEGRITY_TABLE(X)                    \
    X(0x01u, CRC32, URDOS_SC484_BUILT)                    \
    X(0x02u, DES_MAC_RESERVED, URDOS_SC484_RESERVED)      \
    X(0x04u, AES128_CMAC, URDOS_SC484_BUILT)              \
    X(0x80u, PROPRIETARY, URDOS_SC484_NO_PROPRIETARY)

/* Byte 1 of the endpoint's secure channel capability, transport support (page 123): X(bit, name, use). */
#define URDOS_SC484_TRANSPORT_TABLE(X)                    \
    X(0x01u, APDU, URDOS_SC484_BUILT)                     \
    X(0x02u, USB_IP, URDOS_SC484_NEEDS_USB)               \
    X(0x04u, BIP_IP, URDOS_SC484_NEEDS_TLS)

/* Byte 2, the supported secure channel types (page 123): X(bit, name, use). */
#define URDOS_SC484_TYPE_TABLE(X)                         \
    X(0x01u, TLS, URDOS_SC484_NEEDS_TLS)                  \
    X(0x02u, IPSEC, URDOS_SC484_NEEDS_USB)                \
    X(0x04u, APDU, URDOS_SC484_BUILT)                     \
    X(0x08u, PROPRIETARY, URDOS_SC484_NO_PROPRIETARY)
/* Byte 2 b6 b5: "No information given", two, three or four connection SAs supported concurrently. */
#define URDOS_SC484_CONCURRENT(n) ((uint8_t)((((n) >= 4u) ? 3u : ((n) >= 2u) ? (n) - 1u : 0u) << 4))
/* Byte 2 b8: "Secure channel required for all communication to this endpoint". */
#define URDOS_SC484_REQUIRED 0x80u

/* The endpoint type value of the Endpoint information TLV (page 122): X(value, name). */
#define URDOS_SC484_ENDPOINT_TYPE_TABLE(X)               \
    X(0x01u, PLATFORM)                                   \
    X(0x02u, APPLICATION)

/* TS 102 221 v18.4 Table 11.30 (page 132), P1 of TRANSACT DATA. b6 to b4 are RFU. */
#define URDOS_SC484_TD_SESSION(p1) ((uint8_t)((p1) >> 6))
#define URDOS_SC484_TD_DATA 0x04u
#define URDOS_SC484_TD_ABORT 0x02u
#define URDOS_SC484_TD_AGAIN 0x01u
/* Table 11.33 (page 133), SW2 of '92 XX'. b8 to b6 are RFU. */
#define URDOS_SC484_92_RESEND 0x10u
#define URDOS_SC484_92_PROACTIVE 0x08u
#define URDOS_SC484_92_SESSION(n) ((uint8_t)(((n) & 0x03u) << 1))
#define URDOS_SC484_92_MORE 0x01u

/*
 * TS 102 484 v11.2 Table 9.1 (page 23): what a card that requires a Platform to Platform APDU secure channel processes
 * outside it, as rows of urdos/ins.h ("TRANSACT SECURE DATA" is TRANSACT DATA of TS 102 221 v18.4 clause 11.1.21).
 */
#define URDOS_SC484_OUTSIDE_PLATFORM(X) X(GET_RESPONSE) X(MANAGE_SECURE_CHANNEL) X(TRANSACT_DATA)
/* Table 9.2 (page 24): the APDUs inside a Platform to Platform CAT APDU secure channel, and no others. */
#define URDOS_SC484_INSIDE_CAT(X) X(TERMINAL_PROFILE) X(ENVELOPE) X(FETCH) X(TERMINAL_RESPONSE)

/* The sizes of the clauses. */
#define URDOS_SC484_ID_LEN 16u           /* MSA_ID, CSA_ID, Tnonce, Unonce, CSAMAC, SSCMAC (pages 126 to 129) */
#define URDOS_SC484_MS_LEN 32u           /* the 256 bit Master Secret, TS 102 484 v11.2 clause 7.2 */
#define URDOS_SC484_KMATERIAL 58u        /* 464 bits of KMaterial, clause 7.3 */
#define URDOS_SC484_KEY_LEN 16u          /* K_MAC, and the AES-128 keys of KIC and KID */
#define URDOS_SC484_NONCE 8u             /* Tables 10.1 and 10.4: the nonce, the counter and the checksum */
#define URDOS_SC484_CHECKSUM 8u
#define URDOS_SC484_LIMITS_LEN 16u       /* the Key Counter Limit, clause 5.1.4 */
/* At least four of each (clause 5.1.3.1). */
#define URDOS_SC484_MASTER_SAS 4u
#define URDOS_SC484_CONNECTION_SAS 4u
/* P1 b8 b7 of TRANSACT DATA: "up to four transfer sessions to be interleaved" (TS 102 221 v18.4 clause 11.1.21.1). */
#define URDOS_SC484_SESSIONS 4u
/* The value of '80' in a TRANSACT DATA of 255 octets at most: '80', '81', the length, and 252. */
#define URDOS_SC484_CONTAINER_MAX 252u
/* An encrypted blob TLV of an APDU of 255 data octets and Le (clause 7.4), and of its response. */
#define URDOS_SC484_BLOB_MAX 320u
/* The data of one MANAGE SECURE CHANNEL operation, its blocks put together (clause 11.1.20.1). */
#define URDOS_SC484_MSC_MAX 512u
/* What a key of a proprietary pre-agreement holds (clause 5.1.4, page 13; GBA's sizes in clause 5.1.4.1). */
#define URDOS_SC484_PSK_MAX 32u
#define URDOS_SC484_PSK_STRONG_MIN 16u   /* "keys with an entropy of at least 128 bits" (clause 4, page 10) */
#define URDOS_SC484_TERMINAL_ID_MAX 16u
#define URDOS_SC484_TERMINAL_APPLI_MAX 32u
#define URDOS_SC484_UICC_APPLI_MAX 16u
/* The keys a card holds, each an object of the MF by its variant (urdos/fs.h URDOS_OBJECT_SC484_KEY). */
#define URDOS_SC484_KEYS 8u
/* Two levels at most: an application to application channel passing through the platform's (clause 5.2). */
#define URDOS_SC484_DEPTH 2u
/* The commands card.c runs for the APDUs of the levels, their GET RESPONSE and their repetition with Le included. */
#define URDOS_SC484_STEPS 12u

/* The kinds of endpoint, by the UICC_appli_ID their key agreement names (clauses 5.1.4, 9.1, 9.2, 12). */
typedef enum {
    URDOS_SC484_ENDPOINT_PLATFORM = 1, /* "platform": Secured APDU - Platform to Platform, logical channel 0 only */
    URDOS_SC484_ENDPOINT_CAT,          /* "CAT": Secured APDU - Platform to Platform CAT */
    URDOS_SC484_ENDPOINT_APPLICATION,  /* the AID of the ADF that hosts it: Secured APDU - Application to Application */
    URDOS_SC484_ENDPOINT_ECAT          /* the UICC application an eCAT client talks to (urdos/ecat.h) */
} urdos_sc484_endpoint;

/*
 * A pre-shared key as an image is made with it: the values a proprietary mechanism "shall agree" (clause 5.1.4, page 13).
 * UICC_ID is the card's ICCID and is not kept twice; UICC_appli_ID is "platform" or "CAT" for those endpoints (clauses
 * 5.1.4, 9.2), an ADF's AID for an application's. Key Lifetime is the terminal's ("for use in the terminal", clause
 * 5.1.4.1): the card counts (clause 5.1.4.5).
 */
typedef struct {
    uint8_t endpoint;  /* urdos_sc484_endpoint */
    bool weak;         /* Weak Key: less than 128 bits of entropy */
    /*
     * The card requires the channel: in the ATR for the platform (TS 102 221 v18.4 Table 6.7), in the MF's FCP for the
     * CAT (clause 11.1.1.4.6.10), in the endpoint's capability for an application (page 123, byte 2 b8).
     */
    bool required;
    uint8_t key_len;
    uint8_t key[URDOS_SC484_PSK_MAX];
    uint8_t terminal_id_len;
    uint8_t terminal_id[URDOS_SC484_TERMINAL_ID_MAX];
    uint8_t terminal_appli_len;
    uint8_t terminal_appli[URDOS_SC484_TERMINAL_APPLI_MAX];
    uint8_t uicc_appli_len;
    uint8_t uicc_appli[URDOS_SC484_UICC_APPLI_MAX];
    uint8_t limits[URDOS_SC484_LIMITS_LEN]; /* Key Counter Limit, clause 5.1.4: bytes 1 and 2 RFU */
} urdos_sc484_key;

/* The key's object and the Master SAs' (URDOS_OBJECT_SC484_MASTER), as stored. */
#define URDOS_SC484_KEY_OCTETS 122u
#define URDOS_SC484_MASTER_RECORD 58u
#define URDOS_SC484_MASTER_OCTETS (1u + URDOS_SC484_MASTER_SAS * URDOS_SC484_MASTER_RECORD)

/*
 * A key into the file system being made, at `index` below URDOS_SC484_KEYS; the Master SAs' table is made with the first.
 * Inside the image's transaction. An application's key names an ADF of the file system.
 */
urdos_fs_error urdos_sc484_key_create(urdos_fs *fs, uint8_t index, const urdos_sc484_key *key);

/* The states of a Connection SA (clause 7.3): agreed, then started by Start Secure Channel. */
typedef enum {
    URDOS_SC484_CSA_FREE = 0,
    URDOS_SC484_CSA_AGREED,
    URDOS_SC484_CSA_STARTED
} urdos_sc484_csa_state;

/* Where a session's transfer stands (TS 102 221 v18.4 clause 11.1.21). */
typedef enum {
    URDOS_SC484_IDLE = 0,
    URDOS_SC484_RECEIVING,
    URDOS_SC484_RUNNING,   /* its APDU is with the card (card.c) */
    URDOS_SC484_ANSWERING
} urdos_sc484_phase;

/* A Connection SA and the transfer session it carries; RAM of the card session (clause 5.1.3.3). */
typedef struct {
    uint8_t state;     /* urdos_sc484_csa_state */
    uint8_t master;    /* its Master SA, an index of the table */
    uint8_t endpoint;  /* urdos_sc484_endpoint */
    uint8_t channel;   /* the logical channel it secures */
    uint8_t session;   /* the session number Start Secure Channel gave it */
    uint8_t uca;
    uint8_t uim;
    uint8_t container; /* the endpoint data container size */
    urdos_node adf;    /* an application's endpoint: its ADF */
    uint8_t csa_id[URDOS_SC484_ID_LEN];
    uint8_t unonce[URDOS_SC484_ID_LEN];
    uint8_t csamac[URDOS_SC484_ID_LEN];
    uint8_t k_mac[URDOS_SC484_KEY_LEN];
    uint8_t kic[URDOS_SC484_KEY_LEN];
    uint8_t kid[URDOS_SC484_KEY_LEN];
    uint64_t counter;  /* the last message's transaction counter, either direction (clause 7.4) */
    uint64_t done;     /* transactions handled (clause 5.1.4.5) */
    uint64_t limit;    /* the Transmission counter limit, bytes 9 to 16 of the CL */
    uint8_t phase;     /* urdos_sc484_phase */
    uint8_t left;      /* the blocks the terminal said remain (P2 of the block before) */
    uint16_t total;    /* octets of the encrypted blob TLV */
    uint16_t at;       /* octets received or sent of it */
    uint16_t previous; /* where the block before began */
    uint8_t blob[URDOS_SC484_BLOB_MAX];
} urdos_sc484_csa;

/* An APDU a TRANSACT DATA brought, at its level (clause 5.2): its command, and what the card answered so far. */
typedef struct {
    uint8_t csa;       /* the Connection SA it came through */
    bool ready;        /* `command` waits to be run */
    uint16_t command_len;
    urdos_sw warning;  /* a warning a case 4 command ended with, which goes out with the data GET RESPONSE brings */
    uint8_t command[262];
    /* The nonce and the padding of the response, drawn while the TRANSACT DATA was the command (urdos_card_random). */
    uint8_t random[URDOS_SC484_NONCE + 16u];
} urdos_sc484_level;

typedef struct urdos_sc484 {
    urdos_sc484_csa csa[URDOS_SC484_CONNECTION_SAS];
    /* Session numbers whose Connection SA ended at its counter limit: '98 63' until one is started again. */
    uint8_t expired;
    /* The chained data of MANAGE SECURE CHANNEL (TS 102 221 v18.4 clause 11.1.20.1). */
    uint8_t msc_state;
    uint8_t msc_p1;
    uint8_t msc_channel;
    uint16_t msc_total;
    uint16_t msc_len;
    uint16_t msc_previous;
    uint16_t msc_sent;
    uint8_t msc[URDOS_SC484_MSC_MAX];
    /* A card that requires the platform's channel: whether the terminal took it up (TS 102 484 v11.2 clause 9.1). */
    uint8_t platform_policy;
    /* The APDUs in hand, a level each; `running` is the level whose command card.c runs, or URDOS_SC484_DEPTH. */
    uint8_t depth;
    uint8_t running;
    bool finished;
    urdos_sw final_sw;
    urdos_sc484_level level[URDOS_SC484_DEPTH];
} urdos_sc484;

struct urdos_card;

/* A new card session: every Connection SA ends (clause 5.1.3.3), their keys wiped; the Master SAs stay in the store. */
void urdos_sc484_clear(struct urdos_card *card);

/*
 * The security policy (TS 102 484 v11.2 clauses 5.3, 9.1, 9.2; 3GPP TS 31.102 v19.5 Annex L.3): URDOS_SW_OK, or the
 * status that refuses the command of row `index` of urdos/ins.h (URDOS_CMD_COUNT for a security domain's) on `channel`.
 */
urdos_sw urdos_sc484_check(struct urdos_card *card, int index, uint8_t channel, uint8_t p1);

/* The status that refuses the command of row `index` (Table 10.16's column: '69 89', else '69 85', else '69 00'). */
urdos_sw urdos_sc484_refusal(int index);

/*
 * The APDUs that TRANSACT DATA brings run as commands of their own after it (card.c): urdos_sc484_next gives the next
 * command to run (0: none), urdos_sc484_answer takes its response, and urdos_sc484_finish puts the status of the
 * TRANSACT DATA that began it all into out, its length returned (0: nothing to change in the answer card.c has).
 */
size_t urdos_sc484_next(struct urdos_card *card, uint8_t *command, size_t cap);
void urdos_sc484_answer(struct urdos_card *card, const uint8_t *response, size_t len);
size_t urdos_sc484_finish(struct urdos_card *card, uint8_t *out, size_t cap);

/* The TLS PSK of TS 102 484 v11.2 clause 6.2.1 for urdos_tls11_config.psk (context: the card): the key of a Ks_Local_Ref. */
bool urdos_sc484_tls_psk(void *context, const uint8_t *identity, uint16_t identity_len, uint8_t *key, uint8_t *key_len, bool *weak);

/* Whether the card requires the platform's channel (the ATR's TB3 b3) and the CAT's (the MF's '89'), by its keys. */
bool urdos_sc484_platform_required(const struct urdos_card *card);
bool urdos_sc484_cat_requested(const struct urdos_card *card);

/* Kexp of TS 102 484 v11.2 clause 11: `len` octets of key material from key and str (str at most 64 octets). */
bool urdos_sc484_kexp(const uint8_t *key, size_t key_len, const uint8_t *str, size_t str_len, uint8_t *out, size_t len);

/* The eCAT secure channel (clause 12) shares the Master and Connection SA steps (urdos/ecat.h, core/src/ecat.c). */
typedef struct {
    uint8_t msa_id[URDOS_SC484_ID_LEN];
    uint8_t ms[URDOS_SC484_MS_LEN];
    uint8_t tnonce[URDOS_SC484_ID_LEN];
    uint8_t unonce[URDOS_SC484_ID_LEN];
    uint8_t csa_id[URDOS_SC484_ID_LEN];
    uint8_t csamac[URDOS_SC484_ID_LEN];
    uint8_t k_mac[URDOS_SC484_KEY_LEN];
    uint8_t kic[URDOS_SC484_KEY_LEN];
    uint8_t kid[URDOS_SC484_KEY_LEN];
    uint8_t uca;
    uint8_t uim;
} urdos_sc484_agreement;

/* The labels of a key agreement (TS 102 221 v18.4 Table 11.23: '83', '84', '85', '86'). */
typedef struct {
    const uint8_t *terminal_id;
    size_t terminal_id_len;
    const uint8_t *terminal_appli;
    size_t terminal_appli_len;
    const uint8_t *uicc_id;
    size_t uicc_id_len;
    const uint8_t *uicc_appli;
    size_t uicc_appli_len;
} urdos_sc484_labels;

/*
 * A Master SA from the strong key of the card's whose Ks_Local_Ref the labels make (clauses 5.1.4 and 7.2): a new MSA_ID
 * drawn, MS = HMAC-SHA-256(PSK, MSA_ID), the key's count of Master SAs taken in the store (clause 5.1.4.5) and its CL
 * given. URDOS_SW_OK; '98 63' when the key reached its limit (it is deleted); '64 00' for no key or another refusal.
 * `index`: the key's.
 */
urdos_sw urdos_sc484_master(struct urdos_card *card, uint8_t endpoint, const urdos_sc484_labels *labels, uint8_t *index,
                            uint8_t msa_id[URDOS_SC484_ID_LEN], uint8_t ms[URDOS_SC484_MS_LEN], uint8_t limits[URDOS_SC484_LIMITS_LEN]);
bool urdos_sc484_master_secret(const uint8_t *psk, size_t psk_len, const uint8_t msa_id[URDOS_SC484_ID_LEN],
                               uint8_t ms[URDOS_SC484_MS_LEN]);
/* The card's ICCID, the UICC_ID of every label (TS 102 221 v18.4 clause 11.1.20.2.2): 10 octets, or false. */
bool urdos_sc484_uicc_id(const struct urdos_card *card, uint8_t out[10]);
/* KMaterial from MS, Unonce and Tnonce, split as clause 7.3 has it: K_MAC, then KIC and KID for UCA and UIM. */
bool urdos_sc484_keys(urdos_sc484_agreement *a);
/* CSAMAC (clause 7.3) and SSCMAC; the terminal's TSCA and TSIM go into CSAMAC. */
bool urdos_sc484_csamac(const urdos_sc484_agreement *a, uint8_t tsca, uint8_t tsim, uint8_t out[URDOS_SC484_ID_LEN]);
bool urdos_sc484_sscmac(const urdos_sc484_agreement *a, uint8_t out[URDOS_SC484_ID_LEN]);
/* UCA and UIM the card takes from what the terminal offers: AES-128 CBC; AES-128 CMAC before CRC32. 0: none. */
uint8_t urdos_sc484_choose_cipher(uint8_t tsca);
uint8_t urdos_sc484_choose_integrity(uint8_t tsim);
/* The 8 octet checksum of Tables 10.1 and 10.4 by the integrity mechanism `uim`. */
bool urdos_sc484_checksum(uint8_t uim, const uint8_t kid[URDOS_SC484_KEY_LEN], const uint8_t *data, size_t len,
                          uint8_t out[URDOS_SC484_CHECKSUM]);

#endif
