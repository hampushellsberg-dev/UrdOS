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
 * UrdOS: TLS 1.1 (IETF RFC 4346) as ETSI TS 102 484 v11.2 clauses 6 and 7.2 have it: "The reference to IETF RFC 4346
 * is intentional, even though the RFC is obsolete" (clause 2.1, page 6). The pinned Mbed TLS 3.6.8 has TLS 1.2 and 1.3
 * only, so this is the card's own layer on the library's primitives (MD5, SHA-1, SHA-256, AES, its numbers for
 * Diffie-Hellman) and the card's one RSA (core/src/crypto_rsa.c), with HMAC of its own (RFC 2104): the record
 * protocol with the explicit IV of RFC 4346 clause 6.2.3.2, the handshake of clause 7.4 as server and as client, the
 * four cipher suites of TS 102 484 v11.2 clause 6.2.2 (page 17) with the PSK key exchanges of RFC 4279, the Maximum
 * Fragment Length of RFC 6066 clause 4 (TS 102 484: "accept fragment length down to the minimum of 512 bytes"), session
 * resumption (clause 6.5), close_notify, and the Transmission counter limit of clause 6.4.
 *
 * The same layer for OMA's Smartcard Web Server (OMA-TS-Smartcard_Web_Server-V1_2_1-20130913-A clause 12.1),
 * whose card administration agent "SHALL implement [HTTP over TLS] on top of [TLS 1.0] using [PSK-TLS]" and
 * MAY on TLS 1.2, and whose local HTTPS server takes both: a version range (TLS 1.0 of RFC 2246, 1.1, 1.2 of
 * RFC 5246) negotiated in one ClientHello (RFC 5246 Appendix E.1), the implicit IV of RFC 2246 clause
 * 6.2.3.2, the PRF and Finished of RFC 5246 clauses 5 and 7.4.9, HMAC-SHA-256 (RFC 5487 clause 3.1), and the
 * NULL cipher of RFC 4785. A configuration that names no version keeps TLS 1.1 alone, as TS 102 484 wants it.
 *
 * A session is a state machine over octets: urdos_tls11_feed takes what the transport received, urdos_tls11_pull gives
 * what it has to send. The transport (BIP UICC server mode, TS 102 223; or a test) is the caller's.
 */
#ifndef URDOS_SC484_TLS_H
#define URDOS_SC484_TLS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/crypto.h"

/*
 * The cipher suites of the layer, X(value, name, bit, key exchange, MAC, cipher, lowest version): TS 102 484 v11.2 clause
 * 6.2.2 (page 17), the four that "shall be supported", with their code points (RFC 4279 clause 6, page 8; RFC 5246
 * Appendix A.5 for TLS_RSA_WITH_AES_128_CBC_SHA), then those of OMA SCWS V1.2.1 clauses 12.1.1.1 and 12.1.2.1 (page 29-30)
 * that the first four are not: TLS_PSK_WITH_NULL_SHA (RFC 4785 clauses 3 and 5), TLS_PSK_WITH_AES_128_CBC_SHA256 and
 * TLS_PSK_WITH_NULL_SHA256 (RFC 5487 clause 3.1: "When negotiated in a version of TLS prior to 1.2, the PRF from that
 * version is used"), TLS_RSA_WITH_AES_128_CBC_SHA256 (RFC 5246 Appendix A.5, a TLS 1.2 suite: SCWS clause 12.1.2.1 lists it
 * "When using TLS 1.2"). 3DES and RC4 are not among them (the 3DES rows of the SCWS tables are X7 of the coverage sheet).
 */
#define URDOS_TLS11_KX_PSK 1u
#define URDOS_TLS11_KX_RSA 2u
#define URDOS_TLS11_KX_RSA_PSK 3u
#define URDOS_TLS11_KX_DHE_PSK 4u
#define URDOS_TLS11_SUITE_TABLE(X)                                                   \
    X(0x008Cu, PSK, 0x01u, URDOS_TLS11_KX_PSK, 20u, 16u, 1u)                         \
    X(0x002Fu, RSA, 0x02u, URDOS_TLS11_KX_RSA, 20u, 16u, 1u)                         \
    X(0x0094u, RSA_PSK, 0x04u, URDOS_TLS11_KX_RSA_PSK, 20u, 16u, 1u)                 \
    X(0x0090u, DHE_PSK, 0x08u, URDOS_TLS11_KX_DHE_PSK, 20u, 16u, 1u)                 \
    X(0x002Cu, PSK_NULL, 0x10u, URDOS_TLS11_KX_PSK, 20u, 0u, 1u)                     \
    X(0x00AEu, PSK_SHA256, 0x20u, URDOS_TLS11_KX_PSK, 32u, 16u, 1u)                  \
    X(0x00B0u, PSK_NULL_SHA256, 0x40u, URDOS_TLS11_KX_PSK, 32u, 0u, 1u)              \
    X(0x003Cu, RSA_SHA256, 0x80u, URDOS_TLS11_KX_RSA, 32u, 16u, 3u)
enum {
#define URDOS_TLS11_SUITE_ENUM(value, name, bit, kx, mac, key, lowest) URDOS_TLS11_##name = (value), URDOS_TLS11_BIT_##name = (bit),
    URDOS_TLS11_SUITE_TABLE(URDOS_TLS11_SUITE_ENUM)
#undef URDOS_TLS11_SUITE_ENUM
    URDOS_TLS11_SUITE_NONE = 0
};

/* The protocol versions by their minor number: RFC 2246 {3, 1}, RFC 4346 {3, 2}, RFC 5246 {3, 3}. */
#define URDOS_TLS11_VERSION_1_0 1u
#define URDOS_TLS11_VERSION_1_1 2u
#define URDOS_TLS11_VERSION_1_2 3u
/*
 * GP Amendment B v1.2 Table 3-2 and RFC 8996: TLS 1.0 and 1.1 are deprecated, so the SCWS and
 * its administration agent run TLS 1.2 alone (against SCWS-AC-019-M, rows A383 and A384).
 * URDOS_SCWS_TLS_LEGACY (meson option scws_tls_legacy, off by default) builds TLS 1.0 back in (RFC 2246's implicit IV)
 * and lets the SCWS take 1.0 and 1.1 again. TLS 1.1 itself stays: it is TS 102 484's (a configuration that names no version).
 */
#ifndef URDOS_SCWS_TLS_LEGACY
#define URDOS_SCWS_TLS_LEGACY 0
#endif
/* The lowest version a configuration may name, and the lowest the SCWS (server and agent) takes. */
#define URDOS_TLS11_VERSION_LOWEST (URDOS_SCWS_TLS_LEGACY ? URDOS_TLS11_VERSION_1_0 : URDOS_TLS11_VERSION_1_1)
#define URDOS_SCWS_TLS_VERSION_MIN (URDOS_SCWS_TLS_LEGACY ? URDOS_TLS11_VERSION_1_0 : URDOS_TLS11_VERSION_1_2)

/* RFC 4346 clause 6.2.1: ContentType; clause 7.4: HandshakeType; clause 7.2: AlertDescription (and RFC 4279's 115). */
#define URDOS_TLS11_CONTENT_TABLE(X) X(20u, CHANGE_CIPHER_SPEC) X(21u, ALERT) X(22u, HANDSHAKE) X(23u, APPLICATION_DATA)
#define URDOS_TLS11_HANDSHAKE_TABLE(X)                                                                           \
    X(0u, HELLO_REQUEST) X(1u, CLIENT_HELLO) X(2u, SERVER_HELLO) X(11u, CERTIFICATE) X(12u, SERVER_KEY_EXCHANGE)  \
    X(13u, CERTIFICATE_REQUEST) X(14u, SERVER_HELLO_DONE) X(15u, CERTIFICATE_VERIFY) X(16u, CLIENT_KEY_EXCHANGE)  \
    X(20u, FINISHED)
#define URDOS_TLS11_ALERT_TABLE(X)                                                                               \
    X(0u, CLOSE_NOTIFY) X(10u, UNEXPECTED_MESSAGE) X(20u, BAD_RECORD_MAC) X(21u, DECRYPTION_FAILED)              \
    X(22u, RECORD_OVERFLOW) X(30u, DECOMPRESSION_FAILURE) X(40u, HANDSHAKE_FAILURE) X(41u, NO_CERTIFICATE_RESERVED) \
    X(42u, BAD_CERTIFICATE) X(43u, UNSUPPORTED_CERTIFICATE) X(44u, CERTIFICATE_REVOKED) X(45u, CERTIFICATE_EXPIRED) \
    X(46u, CERTIFICATE_UNKNOWN) X(47u, ILLEGAL_PARAMETER) X(48u, UNKNOWN_CA) X(49u, ACCESS_DENIED)                \
    X(50u, DECODE_ERROR) X(51u, DECRYPT_ERROR) X(60u, EXPORT_RESTRICTION_RESERVED) X(70u, PROTOCOL_VERSION)        \
    X(71u, INSUFFICIENT_SECURITY) X(80u, INTERNAL_ERROR) X(90u, USER_CANCELED) X(100u, NO_RENEGOTIATION)          \
    X(115u, UNKNOWN_PSK_IDENTITY)
enum {
#define URDOS_TLS11_CODE_ENUM(value, name) URDOS_TLS11_ALERT_##name = (value),
    URDOS_TLS11_ALERT_TABLE(URDOS_TLS11_CODE_ENUM)
#undef URDOS_TLS11_CODE_ENUM
    URDOS_TLS11_ALERT_NONE = 255
};

/* The sizes. */
#define URDOS_TLS11_FRAGMENT_DEFAULT 512u /* TS 102 484 v11.2 clause 6.4: "the predefined length of 512 bytes" */
#define URDOS_TLS11_FRAGMENT_MAX 1024u    /* the most the card takes: RFC 6066 2^9 and 2^10 */
#define URDOS_TLS11_RECORD_MAX (5u + 16u + URDOS_TLS11_FRAGMENT_MAX + 32u + 256u)
/*
 * A buffer of the caller's (urdos_tls11_config.buffer), for a server that takes the records of RFC 6066's default, 2^14
 * octets of plaintext ("If the client does not negotiate, the SCWS SHALL accept TLS fragment length with the predefined
 * length of 16 KB", OMA SCWS V1.2.1 clause 12.1.3), and the ClientHello of today's clients: the record (header, the
 * explicit IV, the fragment, the MAC, the padding) and, after it, URDOS_TLS11_HANDSHAKE_LARGE octets for the handshake
 * messages (a ClientHello with a post-quantum key share is over 1500 octets).
 */
#define URDOS_TLS11_FRAGMENT_LARGE 16384u
#define URDOS_TLS11_HANDSHAKE_LARGE 2048u
#define URDOS_TLS11_BUFFER_FOR(fragment) (5u + 16u + (fragment) + 32u + 256u + URDOS_TLS11_HANDSHAKE_LARGE)
#define URDOS_TLS11_OUT_MAX 2048u
#define URDOS_TLS11_HANDSHAKE_MAX 640u
#define URDOS_TLS11_PSK_MAX 64u
#define URDOS_TLS11_IDENTITY_MAX 96u
#define URDOS_TLS11_MASTER 48u

/*
 * A server's RSA credential: the certificate it sends (DER) and its private key in the CRT form of the card's one RSA
 * (urdos/crypto.h, core/src/crypto_rsa.c: p, q, q^-1 mod p, d mod (p - 1), d mod (q - 1), big-endian, `half` octets each).
 */
typedef struct {
    const uint8_t *certificate;
    uint16_t certificate_len;
    urdos_rsa_crt_key key;
} urdos_tls11_rsa;

typedef struct {
    bool server;
    uint8_t suites;          /* URDOS_TLS11_BIT_* this end takes */
    /*
     * The versions this end takes, URDOS_TLS11_VERSION_*: a client offers the highest and takes what the server chooses
     * between the two; a server chooses the client's, at most the highest. 0 for both: TLS 1.1 alone (TS 102 484).
     */
    uint8_t version_min;
    uint8_t version_max;
    /*
     * The fragment this end takes until a Maximum Fragment Length is agreed; 0: TS 102 484 v11.2 clause 6.4's 512. The
     * records this end sends are at most this and URDOS_TLS11_FRAGMENT_MAX.
     */
    uint16_t fragment_default;
    /*
     * The record and handshake buffer (URDOS_TLS11_BUFFER_FOR), NULL for the session's own (records of
     * URDOS_TLS11_FRAGMENT_MAX, handshake messages of URDOS_TLS11_HANDSHAKE_MAX). With one, an application record that
     * does not fit `app` waits in it, decrypted, until it is read (urdos_tls11_take stops at it).
     */
    uint8_t *buffer;
    uint16_t buffer_len;
    /* Random octets; the card's are urdos_card_random's, drawn inside a command. */
    bool (*random)(void *context, uint8_t *out, size_t len);
    /* The server's: the key of a PSK identity (TS 102 484 v11.2 clause 6.2.1: the identity is Ks_Local_Ref). */
    bool (*psk)(void *context, const uint8_t *identity, uint16_t identity_len, uint8_t *key, uint8_t *key_len, bool *weak);
    void *context;
    const urdos_tls11_rsa *rsa; /* the server's credential, NULL for none */
    /* The client's PSK identity and key. */
    const uint8_t *identity;
    uint16_t identity_len;
    const uint8_t *key;
    uint8_t key_len;
    /* The client asks for this Maximum Fragment Length (RFC 6066 value 1 to 4; 0 none). */
    uint8_t fragment_request;
    /* TS 102 484 v11.2 clause 6.4: the Transmission counter limit of the connection state; 0 for none. */
    uint64_t transmission_limit;
} urdos_tls11_config;

typedef enum {
    URDOS_TLS11_HANDSHAKING = 0,
    URDOS_TLS11_OPEN,
    URDOS_TLS11_CLOSED,     /* close_notify both ways, or the transmission limit reached */
    URDOS_TLS11_FAILED      /* a fatal alert sent or received */
} urdos_tls11_state;

/*
 * A cipher state of one direction (RFC 4346 clause 6.1): the MAC's length (20 for SHA-1, 32 for SHA-256), the key's (16
 * for AES-128, 0 for the NULL cipher), and for TLS 1.0 the IV the next record is chained to (RFC 2246 clause 6.2.3.2).
 */
typedef struct {
    bool active;
    uint8_t mac_len;
    uint8_t key_len;
    uint8_t mac_secret[32];
    uint8_t key[16];
    uint8_t iv[16];
    uint64_t sequence;
} urdos_tls11_direction;

typedef struct urdos_tls11 {
    urdos_tls11_config config;
    uint8_t state;           /* urdos_tls11_state */
    uint8_t step;            /* where the handshake is */
    uint8_t alert;           /* the last alert sent or received */
    uint16_t suite;
    uint8_t version;         /* the minor version agreed (URDOS_TLS11_VERSION_*), before that the one records carry */
    uint16_t fragment;       /* the maximum plaintext fragment, both ways */
    uint8_t fragment_code;   /* the MFL the server echoed, 0 for none */
    bool resumed;
    bool peer_closed;
    uint8_t client_random[32];
    uint8_t server_random[32];
    uint8_t client_version[2]; /* ClientHello.client_version: the version an RSA premaster carries (clause 7.4.7.1) */
    uint8_t session_id_len;
    uint8_t session_id[32];
    uint8_t premaster[2u + 256u + 2u + URDOS_TLS11_PSK_MAX];
    uint16_t premaster_len;
    uint8_t master[URDOS_TLS11_MASTER];
    /* The session resumable after this one (clause 7.3): its identifier, suite and master secret. */
    uint8_t cached_id_len;
    uint8_t cached_id[32];
    uint16_t cached_suite;
    uint8_t cached_version;
    uint8_t cached_master[URDOS_TLS11_MASTER];
    urdos_tls11_direction read;
    urdos_tls11_direction write;
    urdos_tls11_direction pending_read;
    urdos_tls11_direction pending_write;
    uint64_t sent;           /* records sent in the connection state (clause 6.4) */
    /*
     * MD5 and SHA-1 over the handshake messages (TLS 1.0 and 1.1), SHA-256 (TLS 1.2), all three until the ServerHello says
     * the version: the library's running contexts (opaque here, held to size by sc484_tls.c).
     */
    uint64_t md5[16];
    uint64_t sha1[16];
    uint64_t sha256[16];
    /* DHE (RFC 4346 clause 8.1.2): the group (the server's 2048-bit MODP group, RFC 3526), this end's exponent, the peer's value. */
    bool dh_params;
    uint16_t dh_p_len;
    uint8_t dh_p[256];
    uint8_t dh_g_len;
    uint8_t dh_g[4];
    uint16_t dh_peer_len;
    uint8_t dh_peer[256];
    uint8_t dh_x[32];
    /* The record being received, the handshake message being put together, what goes out. */
    uint16_t in_len;
    uint8_t in[URDOS_TLS11_RECORD_MAX];
    uint16_t hs_len;
    uint8_t hs[URDOS_TLS11_HANDSHAKE_MAX];
    uint16_t out_len;
    uint8_t out[URDOS_TLS11_OUT_MAX];
    uint16_t app_len;
    uint8_t app[URDOS_TLS11_FRAGMENT_MAX];
    /* An application record held in the caller's buffer: where its plaintext starts and how much of it is left. */
    uint16_t held_at;
    uint16_t held_len;
} urdos_tls11;

/*
 * A resumable session apart from its connection (RFC 5246 clause 7.4.1.2: "the session ID, the cipher suite and
 * the master secret"; the version, since a session resumes in its own version only), so that a server keeps one
 * for its next connection without the whole session state. RAM only: "Applications that may be run in
 * relatively insecure environments should not write session IDs to stable storage" (RFC 2246 Appendix F.1.4).
 */
typedef struct {
    uint8_t id_len;
    uint8_t id[32];
    uint16_t suite;
    uint8_t version;
    uint8_t master[URDOS_TLS11_MASTER];
} urdos_tls11_session;
/* The session `t` can be resumed with (the handshake done, no fatal alert): copied out; false when there is none. */
bool urdos_tls11_session_get(const urdos_tls11 *t, urdos_tls11_session *out);
/* A session begins that can resume `s` (as urdos_tls11_resume); `s` NULL or empty: a full handshake. */
bool urdos_tls11_resume_session(urdos_tls11 *t, const urdos_tls11_session *s, const urdos_tls11_config *config);
/* A session begins: a client queues its ClientHello. False when the configuration cannot work. */
bool urdos_tls11_start(urdos_tls11 *t, const urdos_tls11_config *config);
/* The same, resuming the session `previous` ended with (its cached identifier and master secret). */
bool urdos_tls11_resume(urdos_tls11 *t, const urdos_tls11 *previous, const urdos_tls11_config *config);
/* Octets from the transport: false when the session failed (an alert is queued to go out), or did not take them all. */
bool urdos_tls11_feed(urdos_tls11 *t, const uint8_t *in, size_t len);
/*
 * The same, returning how many octets were taken: fewer than `len` only while an application record waits to be read (a
 * session with a buffer of its caller's), the rest to be given again after urdos_tls11_receive. The state says a failure.
 */
size_t urdos_tls11_take(urdos_tls11 *t, const uint8_t *in, size_t len);
/* Octets for the transport, up to cap; 0 when nothing waits. */
size_t urdos_tls11_pull(urdos_tls11 *t, uint8_t *out, size_t cap);
/* Application data out (one record, at most the fragment) and in. */
bool urdos_tls11_send(urdos_tls11 *t, const uint8_t *data, size_t len);
size_t urdos_tls11_receive(urdos_tls11 *t, uint8_t *out, size_t cap);
/* close_notify (clause 7.2.1). */
bool urdos_tls11_close(urdos_tls11 *t);
/* The master secret of an open session (MS_TLS of TS 102 484 v11.2 clause 7.2). */
bool urdos_tls11_master(const urdos_tls11 *t, uint8_t out[URDOS_TLS11_MASTER]);
/* The session ends: its secrets wiped (the cached ones with them). */
void urdos_tls11_wipe(urdos_tls11 *t);

/* RFC 4346 clause 5: PRF(secret, label, seed) = P_MD5(S1, label + seed) XOR P_SHA-1(S2, label + seed). */
bool urdos_tls11_prf(const uint8_t *secret, size_t secret_len, const char *label, const uint8_t *seed, size_t seed_len, uint8_t *out,
                     size_t len);

/* TS 102 484 v11.2 clause 7.2: MS = HMAC-SHA-256(MS_TLS, Ks_Local_Ref || MSA_ID) (the three-argument form read as key, data). */
bool urdos_sc484_master_from_tls(const uint8_t ms_tls[URDOS_TLS11_MASTER], const uint8_t *ks_local_ref, size_t ref_len,
                                 const uint8_t msa_id[16], uint8_t ms[32]);

#endif
