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
 * UrdOS: the IPAe's TLS client: the CONTRACT between the IPAe's state
 * machine (core/src/ipae.c) and the TLS client
 * (core/src/tls_client.c): the random source and the check of the
 * server's chain, the unit of `now`, and the steps without MORE TIME.
 *
 * The client knows no channel. It is fed the octets that came in (RECEIVE DATA) and hands out the octets that
 * are to go out (SEND DATA); between the two, one call of urdos_tls_step does one bounded slice of work and says
 * what it waits for. The IPAe calls it from the toolkit application, which never waits: a long piece of work is
 * several steps, one at each of the IPAe's turns (no MORE TIME: it is not among the mechanisms of SGP.32 v1.3
 * Annex A.2 Table 30 that a device has to have for the IPAe). The certificate checks are the policy library's
 * (urdos/tls_policy.h), called from the client's check step (urdos_tls_policy_hook, urdos/tls_hooks.h). Nothing
 * here allocates; the session's memory is the caller's struct and the crypto library's fixed arena.
 */
#ifndef URDOS_TLS_CLIENT_H
#define URDOS_TLS_CLIENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/crypto.h"

/* What the session waits for after a step. */
typedef enum {
    URDOS_TLS_WANT_INPUT = 1, /* more octets from the server (urdos_tls_put_input), then a step */
    URDOS_TLS_WANT_OUTPUT,    /* octets to send (urdos_tls_take_output), then a step */
    URDOS_TLS_WANT_STEP,      /* a slice was done and more work is left: a step again, at the caller's next turn */
    URDOS_TLS_OPEN,           /* the handshake is done: application data both ways */
    URDOS_TLS_CLOSED,         /* closed by either side, cleanly: take the output (a close_notify) before the end */
    URDOS_TLS_FAILED          /* refused or broken: urdos_tls_reason says why; nothing more is sent but a fatal alert,
                                 which the output holds until it is taken */
} urdos_tls_state;

/* Why a session failed, readable (no silent failure). */
typedef enum {
    URDOS_TLS_REASON_NONE = 0,
    URDOS_TLS_REASON_POLICY,     /* the server's certificate, by the policy library: urdos_tls_policy_reason has the rule */
    URDOS_TLS_REASON_ALERT,      /* the server sent a fatal alert: urdos_tls_alert has its description */
    URDOS_TLS_REASON_PROTOCOL,   /* the server's messages are not TLS as the version has it */
    URDOS_TLS_REASON_RESOURCES,  /* the arena or a record buffer was too small */
    URDOS_TLS_REASON_CALLER,     /* the caller broke the contract (a step after FAILED, input beyond the room) */
    URDOS_TLS_REASON_NO_TRUST,   /* the entry holds no trust for TLS: no connection (SGP.32 v1.3 clause 2.6.3.2), nothing sent */
    URDOS_TLS_REASON_RANDOM,     /* the card's random numbers gave none: internal_error sent where a record could go */
    URDOS_TLS_REASON_TIMEOUT     /* DTLS: no flight of the server came within the retransmissions (RFC 6347 clause 4.2.4) */
} urdos_tls_reason;

/*
 * The session, opaque to the IPAe: 936 octets on a 64-bit host, a size
 * for which tls_client.c's and scp81_tls.c's assertions hold. It
 * carries the peer's no_server_name (the retry of SGP.32 v1.3 clause
 * 2.6.5) and offer_tls13, the library's context with TLS 1.3's fields
 * and DTLS's (the epoch, the replay window, the Connection ID), the
 * datagram and its timer, the PSK key exchange of SCP81
 * (core/crypto/urdos_mbedtls_config.h) and MBEDTLS_SSL_SESSION_TICKETS
 * (the session's own marks of resumption are bits in its padding); the
 * Cortex-M33's size is not measured here. The #ifndef lets a compile
 * ask for another size (a probe); the build takes this one.
 */
#ifndef URDOS_TLS_SESSION_SIZE
#define URDOS_TLS_SESSION_SIZE 936u
#endif
typedef struct urdos_tls {
    _Alignas(8) uint8_t opaque[URDOS_TLS_SESSION_SIZE];
} urdos_tls;

/*
 * What the session is to check the server against: the eIM's entry as the IPAe hands it on. The client keeps the
 * struct and reads `host` in place until urdos_tls_end; `trust` is read only in urdos_tls_begin, to refuse an entry
 * without one before anything is sent (the anchor the policy holds the chain to is the check's context).
 */
/*
 * trust_kind of an RSP server's session (C23's direct download): `trust` holds the GSMA CI keys the card has
 * (platform item CI_KEYS's records) and the check's policy is URDOS_TLS_TRUST_CI_KEYS (urdos/tls_policy.h).
 */
#define URDOS_TLS_PEER_TRUST_CI_KEYS 0x10u

typedef struct urdos_tls_peer {
    const char *host;            /* the eIM's FQDN, for SNI and the identity check */
    size_t host_len;
    const uint8_t *trust;        /* trustedPublicKeyDataTls of the eIM's configuration, as G7 stores it (the content) */
    size_t trust_len;
    uint8_t trust_kind;          /* urdos_eim_key_kind (urdos/eim_codec.h), or URDOS_TLS_PEER_TRUST_CI_KEYS */
    /*
     * The terminal's date and time (PROVIDE LOCAL INFORMATION, TS 102 223 v18.3 clause 8.39) as seconds since
     * 1970-01-01T00:00:00Z (Unix time, UTC), for the validity check; 0 when it gave none.
     */
    uint32_t now;
    /*
     * The ClientHello without the server_name extension (RFC 6066 clause 3): the retry of SGP.32 v1.3 clause 2.6.5 after a
     * fatal alert other than unrecognized_name(112). The identity check still holds the chain to `host`.
     */
    bool no_server_name;
    /*
     * TLS 1.3 (RFC 8446) offered beside 1.2, with TLS_AES_128_GCM_SHA256 and TLS_AES_256_GCM_SHA384 (SGP.32
     * v1.3 clause 2.6.3.2). Its elliptic curve work is the PSA core's and is not sliced as 1.2's is: the key
     * share is made in the ClientHello's step (so a session that ends in 1.2 pays it too), the key agreement
     * in the ServerHello's, the CertificateVerify's signature in its own. False: TLS 1.2 alone, sliced.
     */
    bool offer_tls13;
    /*
     * DTLS 1.2 (RFC 6347) instead of TLS, for ESipa over CoAP (SGP.32 v1.3 clause 3.1.2.2): the same suites,
     * the same check, the Connection ID of RFC 9146 offered; never 1.3 (the library has no DTLS 1.3). Octets
     * come and go as datagrams: urdos_tls_put_input takes the pieces of one, urdos_tls_datagram_end says it
     * is whole; what urdos_tls_take_output hands out until urdos_tls_output_left is 0 is one datagram. The
     * retransmission timer is the caller's to run (urdos_tls_timer, urdos_tls_expire). A datagram that
     * arrives with no record of the session is dropped without an alert (RFC 6347 clause 4.1.2.7).
     */
    bool datagram;
    /*
     * DTLS: the most octets a datagram of the client's may have (mbedtls_ssl_set_mtu: the handshake's messages are cut
     * into fragments to fit, RFC 6347 clause 4.2.3, and a record of application data is no longer); 0 for the output
     * buffer's own bound. The IPAe gives the most one SEND DATA carries, so that each datagram is one command.
     */
    uint16_t mtu;
} urdos_tls_peer;

/* One certificate of the server's Certificate message, DER, in its order (the leaf first). */
typedef struct urdos_tls_der {
    const uint8_t *der;
    size_t len;
} urdos_tls_der;

/*
 * The most certificates of a Certificate message handed to the check, the leaf among them; certificates beyond are not
 * handed on. The policy goes through URDOS_TLS_PATH_MAX (urdos/tls_policy.h) at most; twice that leaves room for a server
 * that sends its whole chain and a cross certificate.
 */
#define URDOS_TLS_CHAIN_MAX 8u

/* What the check found. */
typedef enum {
    URDOS_TLS_CHECK_ACCEPTED = 0, /* the chain is the eIM the card was told to trust */
    URDOS_TLS_CHECK_REFUSED,      /* it is not: `alert` is the description to send, `rule` the policy's verdict */
    URDOS_TLS_CHECK_NOT_CHECKED   /* the crypto library had no memory to look: no statement about the chain */
} urdos_tls_check_answer;

/*
 * The check of the server's chain against the peer, once per session, after the Certificate message and before the
 * ServerKeyExchange is looked at. `chain` has `count` certificates, 1 to URDOS_TLS_CHAIN_MAX; the octets are read in
 * place and are gone after the call. On a refusal `alert` is set to a description of urdos/tls_alert.h and `rule` to
 * what the check names the refusal by.
 */
typedef urdos_tls_check_answer urdos_tls_check(void *context, const urdos_tls_peer *peer, const urdos_tls_der *chain,
                                               size_t count, uint8_t *alert, uint16_t *rule);

/*
 * What the client is given beside the peer: the card's random numbers (the ClientHello's random, the
 * key exchange's private key, the blinding of a point multiplication; the client keeps no generator of its own) and the
 * check (the card's policy through urdos_tls_policy_hook; a function, so that a test can hand in another). The client
 * keeps the struct; both contexts stay valid until urdos_tls_end.
 */
typedef struct urdos_tls_hooks {
    urdos_bytes_source *random;
    void *random_context;
    urdos_tls_check *check;
    void *check_context;
} urdos_tls_hooks;

/*
 * A new session to `peer` with `hooks`; false when the arena cannot hold one or the peer is no peer. A NULL `hooks` or a
 * NULL member is no connection: the session is begun, and its first step fails with URDOS_TLS_REASON_CALLER having sent
 * nothing. The first step writes the ClientHello.
 */
bool urdos_tls_begin_with(urdos_tls *tls, const urdos_tls_peer *peer, const urdos_tls_hooks *hooks);
/*
 * SCP82, GP Amendment M v1.0 clauses 3.1, 3.3: a session of DTLS 1.2 with a pre-shared key (RFC 4279 clause 2, the
 * PSK key exchange) and the suites Amendment B v1.2 Table 3-2 lists for TLS 1.2, which "apply respectively to DTLS
 * 1.2" (TLS_PSK_WITH_AES_128_CBC_SHA256, TLS_PSK_WITH_NULL_SHA256; RFC 5487 clause 3.2). No certificate and no check:
 * the PSK authenticates both sides. The peer gives the datagram mode and its MTU (`datagram` must be set; host and
 * trust are not read); the hooks need the random source alone. The rest of the contract (steps, datagrams, the timer,
 * the end) is the certificate mode's. `max_fragment` is RFC 6066 clause 4's code (1: 512, 2: 1024; 0: none asked).
 */
typedef struct urdos_tls_psk {
    const uint8_t *identity;
    size_t identity_len;
    const uint8_t *key;
    size_t key_len;
    uint8_t max_fragment;
} urdos_tls_psk;
bool urdos_tls_begin_psk(urdos_tls *tls, const urdos_tls_peer *peer, const urdos_tls_psk *psk, const urdos_tls_hooks *hooks);
/* The suite agreed (its IANA code) once the session is OPEN; 0 before or for none. */
uint16_t urdos_tls_suite(const urdos_tls *tls);
/*
 * Session resumption of DTLS 1.2 (SGP.32 v1.3 clause 3.1.2.2, page 50: "IPA SHOULD implement both" the Session
 * Identifiers of RFC 5246 and the Session Tickets of RFC 5077), for a certificate session over datagrams only.
 *  - urdos_tls_offer, after urdos_tls_begin_with and before the first step: the ClientHello carries the SessionTicket
 *    extension (RFC 5077 clause 3.2), and, when `kept` holds what urdos_tls_keep gave of an earlier session with the
 *    same peer, that session's ID and ticket (RFC 5246 clause 7.4.1.2). True when a session is offered; false when none
 *    is (a full handshake follows either way). A server that takes it answers with the abbreviated handshake (RFC 5246
 *    clause 7.3, Figure 2): no Certificate comes and none is checked (the check accepted it when the session was made),
 *    and a ServerHello whose extended_master_secret differs from the session's is refused (RFC 7627 clause 5.3,
 *    handshake_failure). The caller keeps a session for one peer only: its host, its trust, and no longer than it trusts
 *    a master secret (RFC 5246 Appendix F.1.4: "An upper limit of 24 hours is suggested for session ID lifetimes").
 *  - urdos_tls_keep, once OPEN: the session in its kept form into `out` (at most `cap` octets;
 *    URDOS_TLS_KEPT_MAX holds a session with a ticket of up to 160 octets); 0 when there is none to keep:
 *    no session ID and no ticket, a ticket longer than `ticket_max` (the ClientHello that carries it would
 *    not fit the caller's datagram) or the room (RFC 5077 clause 3.4 has the ticket replace the session
 *    ID, so nothing else resumes). It holds the master secret: the caller wipes it when it forgets it.
 *  - urdos_tls_resumed: the handshake was the abbreviated one.
 */
#define URDOS_TLS_KEPT_MAX 288u
bool urdos_tls_offer(urdos_tls *tls, const uint8_t *kept, size_t kept_len);
size_t urdos_tls_keep(urdos_tls *tls, size_t ticket_max, uint8_t *out, size_t cap);
bool urdos_tls_resumed(const urdos_tls *tls);
/* urdos_tls_begin_with with no hooks: a session that makes no connection. */
bool urdos_tls_begin(urdos_tls *tls, const urdos_tls_peer *peer);
/* One slice of work. */
urdos_tls_state urdos_tls_step(urdos_tls *tls);
/* Octets that came in; returns how many were taken (fewer when the record being read lacks fewer: a step, then the rest). */
size_t urdos_tls_put_input(urdos_tls *tls, const uint8_t *in, size_t len);
/* Octets to send, at most `cap`; returns how many. */
size_t urdos_tls_take_output(urdos_tls *tls, uint8_t *out, size_t cap);
/* Application data, once OPEN: taken to be sent (then WANT_OUTPUT), and read as it came. */
size_t urdos_tls_write(urdos_tls *tls, const uint8_t *data, size_t len);
size_t urdos_tls_read(urdos_tls *tls, uint8_t *data, size_t cap);
/*
 * DTLS (urdos_tls_peer.datagram): the octets put since the last call are one datagram, whole, for the next step. A datagram
 * longer than the library's input buffer (MBEDTLS_SSL_IN_CONTENT_LEN and a record's overhead) is dropped here.
 */
void urdos_tls_datagram_end(urdos_tls *tls);
/* DTLS: the session waits for a datagram (urdos_tls_put_input takes octets now). */
bool urdos_tls_waits_datagram(const urdos_tls *tls);
/*
 * DTLS: the retransmission timer that runs while the client waits for the server's next flight, in milliseconds (RFC 6347
 * clause 4.2.4.1: from URDOS_TLS_DTLS_TIMER_MIN_MS, doubled at each expiry up to URDOS_TLS_DTLS_TIMER_MAX_MS); 0 when none
 * runs. The caller starts it when it waits for input, and calls urdos_tls_expire when it ran out with no datagram; the next
 * step then sends the last flight again (WANT_OUTPUT), or fails with URDOS_TLS_REASON_TIMEOUT after the last.
 */
#define URDOS_TLS_DTLS_TIMER_MIN_MS 1000u
#define URDOS_TLS_DTLS_TIMER_MAX_MS 60000u
uint32_t urdos_tls_timer(const urdos_tls *tls);
void urdos_tls_expire(urdos_tls *tls);
/* The octets handed out and not yet taken: in DTLS, 0 after a take means the datagram taken is whole. */
size_t urdos_tls_output_left(const urdos_tls *tls);
/* Octets of the record being read that urdos_tls_read has not handed out (a CoAP message is one record, whole). */
size_t urdos_tls_record_left(const urdos_tls *tls);
/* A close_notify to send; the state goes to CLOSED once it is out. */
void urdos_tls_close(urdos_tls *tls);
/* Why it failed, and the alert or rule where there is one. */
urdos_tls_reason urdos_tls_why(const urdos_tls *tls, uint8_t *alert, uint16_t *rule);
/*
 * Everything of the session wiped (keys, secrets) and its memory in the arena given back, whatever its state. Every
 * session that was begun is ended once, also when its channel closed under it (a connection that ends
 * without close_notify is no clean close, RFC 5246 clause 7.2.1).
 */
void urdos_tls_end(urdos_tls *tls);

#endif
