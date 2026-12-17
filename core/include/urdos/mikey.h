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
 * UrdOS: MIKEY with a pre-shared key as the MBMS key Generation and Validation Function takes it: IETF RFC
 * 3830 (sections 3.1, 4.1.2, 4.1.4, 4.2.3, 4.2.4, 5.2, 5.3, 6) with the General Extension type of RFC 4563
 * (sections 4 and 5), as 3GPP TS 33.246 v19.0.0 clauses 6.4 and 6.5 use them: the MSK message (Figure
 * 6.5), the MTK message (Figure 6.7) and the MSK Verification message (Figure 6.6). The card's side only:
 * it parses and checks a message, derives the keys of section 4.1.4 from the pre-shared key, takes the Key
 * data out of KEMAC, and builds the verification message. What is kept, and when, is core/src/mbms.c's.
 */
#ifndef URDOS_MIKEY_H
#define URDOS_MIKEY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* RFC 3830 section 6.1: "version = 0x01 refers to MIKEY as defined in this document". */
#define URDOS_MIKEY_VERSION 0x01u

/*
 * The tables of RFC 3830 section 6 and RFC 4563, whole: X(name, value, taken). `taken` false is a row the card refuses,
 * each with its reason beside it; tests/test_mikey.c holds every table to its own transcription.
 */

/* Table 6.1.a, data type. The card takes the pre-shared key message and builds its verification message (section 3.1);
 * the public-key and Diffie-Hellman methods are not used by MBMS (TS 33.246 v19.0.0 Annex E, first item; clause 6.4.1
 * "MIKEY shall be used with pre-shared keys"), and an error message is the Initiator's to receive, not the card's. */
#define URDOS_MIKEY_DATA_TYPES(X) \
    X(PRE_SHARED, 0u, true)       \
    X(PSK_VERIFY, 1u, true)       \
    X(PUBLIC_KEY, 2u, false)      \
    X(PK_VERIFY, 3u, false)       \
    X(DH_INIT, 4u, false)         \
    X(DH_RESP, 5u, false)         \
    X(ERROR, 6u, false)

/* Table 6.1.b, next payload. Taken in the messages of Figures 6.5 and 6.7 (and Key data inside KEMAC, V built in
 * Figure 6.6); PKE, DH, SIGN, CERT and CHASH belong to the methods Annex E leaves out, and ERR to an error message. */
#define URDOS_MIKEY_PAYLOADS(X) \
    X(LAST, 0u, true)           \
    X(KEMAC, 1u, true)          \
    X(PKE, 2u, false)           \
    X(DH, 3u, false)            \
    X(SIGN, 4u, false)          \
    X(T, 5u, true)              \
    X(ID, 6u, true)             \
    X(CERT, 7u, false)          \
    X(CHASH, 8u, false)         \
    X(V, 9u, true)              \
    X(SP, 10u, true)            \
    X(RAND, 11u, true)          \
    X(ERR, 12u, false)          \
    X(KEY_DATA, 20u, true)      \
    X(GENERAL_EXT, 21u, true)

/* Table 6.1.c, PRF func: MIKEY-1 alone (section 4.1.2). */
#define URDOS_MIKEY_PRFS(X) X(MIKEY_1, 0u, true)

/* Table 6.1.d with RFC 4563 Table 3, CS ID map type: SRTP-ID for a streaming MSK, the empty map for the rest
 * (TS 33.246 v19.0.0 clauses 6.4.5.1, 6.4.5.2, 6.4.5.3). */
#define URDOS_MIKEY_MAP_TYPES(X) \
    X(SRTP_ID, 0u, true)         \
    X(EMPTY, 1u, true)

/* Table 6.2.a, Encr alg. NULL: "The use of NULL algorithm in the Encr alg field is not allowed" (TS 33.246 v19.0.0
 * clauses 6.4.5.1 and 6.4.5.3); AES-KW-128: "do not need to implement the AES Key Wrap" (Annex E, third item). */
#define URDOS_MIKEY_ENCR_ALGS(X) \
    X(NULL_ENCR, 0u, false)      \
    X(AES_CM_128, 1u, true)      \
    X(AES_KW_128, 2u, false)

/* Table 6.2.b, MAC alg, with the length of its MAC in octets. NULL: "The use of NULL algorithm in the MAC alg field is
 * not allowed" (TS 33.246 v19.0.0 clauses 6.4.5.1, 6.4.5.2, 6.4.5.3). */
#define URDOS_MIKEY_MAC_ALGS(X)       \
    X(NULL_MAC, 0u, false, 0u)        \
    X(HMAC_SHA_1_160, 1u, true, 20u)

/* Table 6.6, TS type, with the length of its value in octets. The NTP types: "do not need to implement the Time Stamp
 * payload types NTP-UTC and NTP" (TS 33.246 v19.0.0 Annex E, second item); clause 6.4.3: "the timestamp field (TS) of
 * type 2". */
#define URDOS_MIKEY_TS_TYPES(X) \
    X(NTP_UTC, 0u, false, 8u)   \
    X(NTP, 1u, false, 8u)       \
    X(COUNTER, 2u, true, 4u)

/* Table 6.7.a, ID Type: "The ID Type field of IDi and IDr payloads shall be set to value 0 (=NAI)", and the IDi's
 * "shall be ignored by the receiver" (TS 33.246 v19.0.0 clause 6.4.5.1): either type is taken, the ID as octets. */
#define URDOS_MIKEY_ID_TYPES(X) \
    X(NAI, 0u, true)            \
    X(URI, 1u, true)

/* Table 6.13.a, Key data Type. TGK for an MTK of a download service, TEK+SALT for one of a streaming service
 * (TS 33.246 v19.0.0 clause 6.4.5.3); the MSK's type is not given there, and any is taken for it (the salt then unused). */
#define URDOS_MIKEY_KEY_TYPES(X) \
    X(TGK, 0u, true)             \
    X(TGK_SALT, 1u, true)        \
    X(TEK, 2u, true)             \
    X(TEK_SALT, 3u, true)

/* Table 6.13.b, KV. Interval for an MSK ("The Key Validity Data subfield is present in the KEMAC payload when MSK is
 * transported"), NULL for an MTK ("The KV ... subfield shall be set to NULL"); an SPI is no part of MBMS. */
#define URDOS_MIKEY_KV_TYPES(X) \
    X(KV_NULL, 0u, true)        \
    X(KV_SPI, 1u, false)        \
    X(KV_INTERVAL, 2u, true)

/* Table 6.15 with RFC 4563 Table 1, General Extension Type. Key ID is the one MBMS reads; the others are "an extension
 * payload with unknown type" to the MGV-F, kept in the MAC and not refused (TS 33.246 v19.0.0 clauses 6.5.3 and 6.5.4). */
#define URDOS_MIKEY_EXT_TYPES(X) \
    X(VENDOR_ID, 0u, true)       \
    X(SDP_IDS, 1u, true)         \
    X(KEY_ID, 3u, true)

/* RFC 4563 Table 2, Key ID Type, with the length TS 33.246 v19.0.0 gives the identity (clauses 6.3.2.1, 6.3.3.1). */
#define URDOS_MIKEY_KEY_ID_TYPES(X) \
    X(KEY_DOMAIN, 0u, true, 3u)     \
    X(MSK_ID, 1u, true, 4u)         \
    X(MTK_ID, 2u, true, 2u)

/* Table 6.12, Error no. The card answers with a status word and sends no error message (section 5.3: "MAY be sent"). */
#define URDOS_MIKEY_ERRORS(X)   \
    X(AUTH_FAILURE, 0u, false)  \
    X(INVALID_TS, 1u, false)    \
    X(INVALID_PRF, 2u, false)   \
    X(INVALID_MAC, 3u, false)   \
    X(INVALID_EA, 4u, false)    \
    X(INVALID_HA, 5u, false)    \
    X(INVALID_DH, 6u, false)    \
    X(INVALID_ID, 7u, false)    \
    X(INVALID_CERT, 8u, false)  \
    X(INVALID_SP, 9u, false)    \
    X(INVALID_SPPAR, 10u, false) \
    X(INVALID_DT, 11u, false)   \
    X(UNSPECIFIED, 12u, false)

#define URDOS_MIKEY_ENUM3(name, value, taken) URDOS_MIKEY_##name = value,
#define URDOS_MIKEY_ENUM4(name, value, taken, len) URDOS_MIKEY_##name = value,
enum { URDOS_MIKEY_DATA_TYPES(URDOS_MIKEY_ENUM3) URDOS_MIKEY_DATA_TYPE_END };
enum { URDOS_MIKEY_PAYLOADS(URDOS_MIKEY_ENUM3) URDOS_MIKEY_PAYLOAD_END };
enum { URDOS_MIKEY_PRFS(URDOS_MIKEY_ENUM3) URDOS_MIKEY_PRF_END };
enum { URDOS_MIKEY_MAP_TYPES(URDOS_MIKEY_ENUM3) URDOS_MIKEY_MAP_TYPE_END };
enum { URDOS_MIKEY_ENCR_ALGS(URDOS_MIKEY_ENUM3) URDOS_MIKEY_ENCR_ALG_END };
enum { URDOS_MIKEY_MAC_ALGS(URDOS_MIKEY_ENUM4) URDOS_MIKEY_MAC_ALG_END };
enum { URDOS_MIKEY_TS_TYPES(URDOS_MIKEY_ENUM4) URDOS_MIKEY_TS_TYPE_END };
enum { URDOS_MIKEY_ID_TYPES(URDOS_MIKEY_ENUM3) URDOS_MIKEY_ID_TYPE_END };
enum { URDOS_MIKEY_KEY_TYPES(URDOS_MIKEY_ENUM3) URDOS_MIKEY_KEY_TYPE_END };
enum { URDOS_MIKEY_KV_TYPES(URDOS_MIKEY_ENUM3) URDOS_MIKEY_KV_TYPE_END };
enum { URDOS_MIKEY_EXT_TYPES(URDOS_MIKEY_ENUM3) URDOS_MIKEY_EXT_TYPE_END };
enum { URDOS_MIKEY_KEY_ID_TYPES(URDOS_MIKEY_ENUM4) URDOS_MIKEY_KEY_ID_TYPE_END };
enum { URDOS_MIKEY_ERRORS(URDOS_MIKEY_ENUM3) URDOS_MIKEY_ERROR_END };
#undef URDOS_MIKEY_ENUM3
#undef URDOS_MIKEY_ENUM4

/* One row of a table: its value, whether the card takes it, and for the tables that have one the length it gives. */
typedef struct {
    uint8_t value;
    bool taken;
    uint8_t len;
} urdos_mikey_row;

typedef enum {
    URDOS_MIKEY_TABLE_DATA_TYPE = 0,
    URDOS_MIKEY_TABLE_PAYLOAD,
    URDOS_MIKEY_TABLE_PRF,
    URDOS_MIKEY_TABLE_MAP_TYPE,
    URDOS_MIKEY_TABLE_ENCR_ALG,
    URDOS_MIKEY_TABLE_MAC_ALG,
    URDOS_MIKEY_TABLE_TS_TYPE,
    URDOS_MIKEY_TABLE_ID_TYPE,
    URDOS_MIKEY_TABLE_KEY_TYPE,
    URDOS_MIKEY_TABLE_KV_TYPE,
    URDOS_MIKEY_TABLE_EXT_TYPE,
    URDOS_MIKEY_TABLE_KEY_ID_TYPE,
    URDOS_MIKEY_TABLE_ERROR,
    URDOS_MIKEY_TABLE_COUNT
} urdos_mikey_table;

/* A table's rows and their count. */
const urdos_mikey_row *urdos_mikey_rows(urdos_mikey_table table, size_t *count);
/* The row of a value in a table; NULL for a value the table does not have. */
const urdos_mikey_row *urdos_mikey_row_of(urdos_mikey_table table, uint8_t value);

/* Section 4.1.4, Table 4.1.4: the constants for the keys of a message from a pre-shared key. Section 4.1.3, Table
 * 4.1.3: the constants for keys from a TGK, which the card does not derive (an MTK is handed to the ME whole, TS 33.246
 * v19.0.0 clause 6.5.4: the ME derives the download keys "in the ME"); listed for the table's whole. */
#define URDOS_MIKEY_CONST_ENCR 0x150533E1u
#define URDOS_MIKEY_CONST_AUTH 0x2D22AC75u
#define URDOS_MIKEY_CONST_SALT 0x29B88916u
#define URDOS_MIKEY_CONST_TGK_TEK 0x2AD01C64u
#define URDOS_MIKEY_CONST_TGK_AUTH 0x1B5C7973u
#define URDOS_MIKEY_CONST_TGK_ENCR 0x15798CEFu
#define URDOS_MIKEY_CONST_TGK_SALT 0x39A2C14Bu

/* The sizes of the keys of a message: "AES in counter mode ... using a 128-bit key", "S is a 112-bit salting key"
 * (section 4.2.3), "The size of the authentication key ... shall be 160 bits" (TS 33.246 v19.0.0 clause 6.4.1). */
#define URDOS_MIKEY_ENCR_KEY_LEN 16u
#define URDOS_MIKEY_SALT_KEY_LEN 14u
#define URDOS_MIKEY_AUTH_KEY_LEN 20u
#define URDOS_MIKEY_MAC_LEN 20u
/* The longest pre-shared key and RAND the card takes: a MUK is a Ks_int_NAF of 32 octets (TS 33.246 v19.0.0 clause 6.1);
 * "A UE and BM-SC shall support a MIKEY-RAND of 128-bit" (clause 6.4.5.1), and RFC 3830 6.11 "SHOULD be at least 16". */
#define URDOS_MIKEY_PSK_MAX 32u
#define URDOS_MIKEY_RAND_MIN 16u
#define URDOS_MIKEY_RAND_MAX 32u
/* The key of a Key data sub-payload the card takes: an MSK or an MTK of 32 octets at most; a salt of 14 ("A 112 bit
 * salt", TS 33.246 v19.0.0 clause 6.4.5.3). */
#define URDOS_MIKEY_KEY_MAX 32u
#define URDOS_MIKEY_SALT_LEN 14u

/*
 * Section 4.1.2: PRF(inkey, label) = P(s_1, label, m) XOR ... XOR P(s_n, label, m), the inkey in blocks of 256 bits,
 * m = outkey_len / 160 rounded up, P(s, label, m) = HMAC(s, A_1 || label) || ... || HMAC(s, A_m || label) with A_0 =
 * label and A_i = HMAC(s, A_(i-1)), HMAC with SHA-1; the first `out_len` octets. `inkey_len` 1 to URDOS_MIKEY_PSK_MAX,
 * `label_len` at most 64, `out_len` at most 40. False otherwise or when the hash fails.
 */
bool urdos_mikey_prf(const uint8_t *inkey, size_t inkey_len, const uint8_t *label, size_t label_len, uint8_t *out, size_t out_len);

/* The keys of a message (section 4.1.4): label = constant || 0xFF || csb_id || RAND. */
typedef struct {
    uint8_t encr[URDOS_MIKEY_ENCR_KEY_LEN];
    uint8_t salt[URDOS_MIKEY_SALT_KEY_LEN];
    uint8_t auth[URDOS_MIKEY_AUTH_KEY_LEN];
} urdos_mikey_keys;
bool urdos_mikey_keys_derive(const uint8_t *psk, size_t psk_len, uint32_t csb_id, const uint8_t *rand, size_t rand_len, urdos_mikey_keys *keys);
void urdos_mikey_keys_wipe(urdos_mikey_keys *keys);

/* What a message of Figure 6.5 or 6.7 holds, pointing into the octets it was parsed from. */
typedef struct {
    const uint8_t *octets;
    size_t len;
    uint8_t data_type;
    bool v;                  /* a verification message is expected (section 6.1) */
    uint32_t csb_id;
    uint8_t cs_count;
    uint8_t map_type;
    /* The Key ID General Extension (RFC 4563 section 4): the Key Domain ID and one or two Key ID Type sub-payloads. */
    uint8_t key_domain[3];
    uint8_t key_ids;         /* 1 (MSK ID) or 2 (MSK ID, then MTK ID) */
    uint32_t msk_id;
    uint16_t mtk_id;
    uint32_t ts;             /* the COUNTER of the T payload */
    const uint8_t *rand;
    uint8_t rand_len;        /* 0: no RAND payload */
    const uint8_t *idi;
    uint16_t idi_len;
    const uint8_t *idr;
    uint16_t idr_len;
    uint8_t ids;             /* ID payloads: 0 or 2 */
    uint8_t sps;             /* SP payloads */
    uint8_t encr_alg;
    const uint8_t *encr;     /* the Encr data of KEMAC */
    uint16_t encr_len;
    uint8_t mac_alg;
    size_t mac_at;           /* where the MAC field starts: the MAC covers octets[0 .. mac_at) */
} urdos_mikey_message;

typedef enum {
    URDOS_MIKEY_OK = 0,
    URDOS_MIKEY_MALFORMED,   /* not a message of Figure 6.5 or 6.7: a payload cut, out of place, of a kind not taken */
    URDOS_MIKEY_UNSUPPORTED  /* well formed, with an algorithm or a type the card cannot validate it with (NULL, AES-KW, NTP) */
} urdos_mikey_parse_result;

/*
 * The payloads one after the other by their Next payload fields (section 5.2, "byte aligned"), up to KEMAC, which ends
 * the message with its MAC (section 6.2: "this Key data transport payload is the last payload"): one Key ID General
 * Extension, one T, at most one RAND, none or two ID (IDi then IDr), any SP, any General Extension of another type
 * (kept in the MAC, TS 33.246 v19.0.0 clause 6.5.3). Which of them a message must have is the caller's: urdos_mikey_shape.
 */
urdos_mikey_parse_result urdos_mikey_parse(const uint8_t *octets, size_t len, urdos_mikey_message *msg);

typedef enum {
    URDOS_MIKEY_SHAPE_MSK = 0,  /* Figure 6.5 */
    URDOS_MIKEY_SHAPE_MTK       /* Figure 6.7 */
} urdos_mikey_shape_kind;
/* Whether a parsed message has the payloads and header fields of its figure (TS 33.246 v19.0.0 clauses 6.4.4, 6.4.5.1, 6.4.5.3). */
bool urdos_mikey_shape(const urdos_mikey_message *msg, urdos_mikey_shape_kind kind);

/* The MAC of a message with HMAC-SHA-1-160 under the authentication key, checked in constant time (sections 4.2.4, 5.2). */
bool urdos_mikey_mac_ok(const urdos_mikey_message *msg, const urdos_mikey_keys *keys);

/* One Key data sub-payload taken out of KEMAC (section 6.13) with its Key validity data (section 6.14). */
typedef struct {
    uint8_t type;
    uint8_t kv;
    uint8_t key[URDOS_MIKEY_KEY_MAX];
    uint8_t key_len;
    uint8_t salt[URDOS_MIKEY_SALT_LEN];
    uint8_t salt_len;
    uint32_t valid_from;     /* KV Interval: SEQl */
    uint32_t valid_to;       /* KV Interval: SEQu */
} urdos_mikey_key_data;

/*
 * KEMAC's Encr data deciphered with AES-CM-128 (section 4.2.3: IV = (S XOR (0x0000 || CSB ID || T)) || 0x0000, T the
 * COUNTER padded with leading zeros to 64 bits, section 6.6), and its Key data sub-payloads read: none (`*count` 0, an
 * Encr data len of 0) or exactly one ("Only one MSK key shall be transported", "Only one MTK key can be transported").
 * A salt of other than 14 octets, a key longer than URDOS_MIKEY_KEY_MAX, a VF or VT of more than 4 octets, an SPI:
 * false. The deciphered octets are wiped before it returns.
 */
bool urdos_mikey_key_data_take(const urdos_mikey_message *msg, const urdos_mikey_keys *keys, urdos_mikey_key_data *out, uint8_t *count);

/*
 * The MSK Verification message (TS 33.246 v19.0.0 clause 6.4.5.2, Figure 6.6): HDR (data type PSK ver msg, the CSB ID
 * received, #CS 0, the empty map with no map info) || T (the counter received) || IDr (type NAI) || V (HMAC-SHA-1-160),
 * the MAC over the message up to the MAC field followed by IDi, IDr and the counter (RFC 3830 section 5.2: "the
 * Identity_i || Identity_r || Timestamp MUST directly follow the MIKEY message in the Verification MAC calculation").
 * The identities and the counter are taken from `msg`, which may point into `out`: everything is read before `out` is
 * written. Its length into `*out_len`; false when it does not fit `cap` or the hash fails.
 */
bool urdos_mikey_verification(const urdos_mikey_message *msg, const urdos_mikey_keys *keys, uint8_t *out, size_t cap, size_t *out_len);

#endif
