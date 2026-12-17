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
 * UrdOS: the IPAe's TLS client towards the eIM (urdos/tls_client.h, urdos/tls_hooks.h),
 * on the crypto library's TLS 1.2 client with its input and output by callbacks.
 *
 * Sans-IO. The library reads into and writes from its own record buffers (4096 octets in, 1024 out), and this
 * file holds no copy of what passes: the receive callback leaves the place the library wants the next octets at
 * in the session (urdos_tls_put_input writes them there), the send callback leaves the octets the library hands
 * out in its own buffer (urdos_tls_take_output copies them from there), and each answers "want read" or "want
 * write" until the caller has done its part. Between two calls nothing of a session is on any stack: a blocked
 * call has returned, and what it is waiting for is in the session and in the library's buffers (the arena).
 *
 * One step does one piece of work: one state of the library's handshake, or the slice of one that its elliptic curve
 * budget allows (MBEDTLS_ECP_RESTARTABLE: the ServerKeyExchange's signature and the key exchange's two point
 * multiplications stop after URDOS_TLS_ECP_OPS and go on at the next step), the certificate check, or one record once
 * the session is open.
 *
 * The server's chain is checked by the card's policy in a step of its own, after the Certificate message and
 * before the ServerKeyExchange: the library is told to verify nothing (MBEDTLS_SSL_VERIFY_NONE), so that it
 * neither verifies the chain's signatures a second time nor picks an alert from its own flags, and keeps the chain
 * it read (MBEDTLS_SSL_KEEP_PEER_CERTIFICATE) for that step. The session is OPEN only once the check accepted.
 *
 * Fields of the library's contexts that it gives no function for (its handshake state, the chain read, the alert
 * received, the record header of an oversized record) are read through MBEDTLS_PRIVATE, against the pinned version
 * (vendor/README.md); each read says what it is for.
 */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include <string.h>

#include "mbedtls/ecp.h"
#include "mbedtls/platform.h"
#include "mbedtls/platform_util.h"
/* The library's TLS header tests a DTLS switch the card does not set with #if (-Wundef). */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wundef"
#include "mbedtls/ssl.h"
#pragma GCC diagnostic pop
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"

#include "urdos/eim_codec.h"
#include "urdos/tls_alert.h"
#include "urdos/tls_client.h"
#include "urdos/tls_hooks.h"
#include "urdos/tls_policy.h"
#include "urdos/wipe.h"

/*
 * The library's own flush (library/ssl_misc.h, which is not on the card's include path): it hands the octets of the
 * records already made to the send callback. Called only when everything handed out before was taken.
 */
int mbedtls_ssl_flush_output(mbedtls_ssl_context *ssl);

/*
 * The budget of one step's elliptic curve work, in the library's operations (mbedtls_ecp_set_max_ops:
 * a point doubling counts 8, an addition 11, an inversion 120 on a 256-bit curve). A multiplication
 * on secp256r1 or brainpoolP256r1 is some 4000 of them with the card's window of 2
 * (MBEDTLS_ECP_WINDOW_SIZE); the tests measure what a step takes (tests/test_tls_client.c).
 */
#define URDOS_TLS_ECP_OPS 1000u

/* What the client offers. */
static const int suites[] = {
    /*
     * SGP.32 v1.3 clause 2.6.3.2, both SHALL for TLS 1.3; RFC 8446 clause B.4: {0x13,0x01}, {0x13,0x02}.
     * The library sends a suite only for a version it offers: a session of 1.2 alone has the two below.
     */
    MBEDTLS_TLS1_3_AES_128_GCM_SHA256,
    MBEDTLS_TLS1_3_AES_256_GCM_SHA384,
    /* SGP.32 v1.3 clause 2.6.3.2, both SHALL for TLS 1.2; RFC 5289 clause 3: {0xC0,0x2B}, {0xC0,0x2C}. */
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    0
};
static const uint16_t groups[] = {
    /* Clause 2.6.3.2: secp256r1 (23) SHALL (RFC 8422 clause 5.1.1), brainpoolP256r1 (26) MAY (RFC 7027). */
    MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1,
    MBEDTLS_SSL_IANA_TLS_GROUP_BP256R1,
    MBEDTLS_SSL_IANA_TLS_GROUP_NONE
};
static const uint16_t signature_algorithms[] = {
    /* SGP.22 v2.7 clause 2.6.6: "the client SHALL offer sha256/ecdsa in the supported_signature_algorithms". */
    MBEDTLS_TLS1_3_SIG_ECDSA_SECP256R1_SHA256,
    MBEDTLS_TLS1_3_SIG_NONE
};

/* The record header (RFC 5246 clause 6.2.1): type, version, length. */
#define RECORD_HEADER 5u
/* DTLS's (RFC 6347 clause 4.1): type, version, epoch, sequence_number, length. */
#define DATAGRAM_HEADER 13u
#define RECORD_ALERT 21u
/* RFC 9146 clause 4: tls12_cid, the record of a Connection ID, its inner type under the protection. */
#define RECORD_CID 25u
/* The longest host name the library takes for the server name, and the one this file copies. */
#define HOST_MAX 255u

#define MAGIC 0x55544C53u

typedef enum {
    PHASE_HANDSHAKE = 1,
    PHASE_OPEN,
    PHASE_CLOSING,
    PHASE_CLOSED,
    PHASE_FAILED
} phase;

typedef struct session {
    uint32_t magic;
    uint8_t phase;
    uint8_t reason;     /* urdos_tls_reason */
    uint8_t alert;      /* received (reason ALERT) or sent; URDOS_TLS_ALERT_NONE, URDOS_TLS_ALERT_PROTECTED */
    bool alert_out;     /* an alert record went to the send callback */
    bool hooked;        /* random numbers and a check were given */
    bool checked;       /* the check accepted the chain */
    bool close_sent;
    bool random_failed;
    bool overflow;      /* a record longer than the input buffer, or than the length agreed, was announced */
    bool over_agreed;   /* longer than the length agreed: the server broke its own answer */
    bool sent_any;      /* the ClientHello went to the send callback: there is a connection to send an alert on */
    bool fragment_agreed; /* the ServerHello took the maximum fragment length (RFC 6066 clause 4) */
    bool psk;           /* A PSK session (urdos_tls_begin_psk), no certificate to check */
    /*
     * Session resumption (SGP.32 v1.3 clause 3.1.2.2; urdos_tls_offer, urdos_tls_keep): the
     * SessionTicket extension offered (RFC 5077 clause 3.2), a session offered and whether its
     * master secret was an extended one (RFC 7627 clause 5.3), the server's extended_master_secret
     * in this ServerHello, the handshake abbreviated (RFC 5246 clause 7.3, Figure 2).
     */
    bool tickets : 1;
    bool offered : 1;
    bool offered_ems : 1;
    bool ems_agreed : 1;
    bool resumed : 1;
    /*
     * DTLS (urdos_tls_peer.datagram): the octets put since the last urdos_tls_datagram_end are one datagram, whole; it was
     * longer than the library's room (and is dropped at its end); the retransmission timer of RFC 6347 clause 4.2.4 as the
     * library set it (its final delay in milliseconds, 0: none runs) and whether the caller said it ran out.
     */
    bool datagram_whole;
    bool datagram_cut;
    bool timer_expired;
    bool cid_used;
    uint8_t cid_out;
    uint32_t timer_ms;
    uint32_t datagrams_dropped;
    uint8_t header_at;    /* octets of the record header being read, of the stream the library is given */
    uint8_t header[RECORD_HEADER];
    size_t body_left;     /* octets of the record body after it */
    uint16_t rule;
    int library_error;
    uint32_t steps;
    uint32_t paused;
    urdos_tls_peer peer;
    urdos_tls_hooks hooks;
    /* Input: where the library wants the octets it reads next, how many, and how many urdos_tls_put_input wrote there. */
    unsigned char *want;
    size_t want_len;
    size_t filled;
    /* Output: the octets the library handed out, in its buffer, and how many of them were taken. */
    const unsigned char *view;
    size_t view_len;
    size_t taken;
    bool pending;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
} session;

_Static_assert(sizeof(session) <= URDOS_TLS_SESSION_SIZE, "the session fits urdos_tls (URDOS_TLS_SESSION_SIZE)");
_Static_assert(_Alignof(session) <= 8u, "urdos_tls is aligned to 8");

static session *of(urdos_tls *tls)
{
    return (session *)(void *)tls->opaque;
}

static const session *of_const(const urdos_tls *tls)
{
    return (const session *)(const void *)tls->opaque;
}

static bool live(const session *s)
{
    return s->magic == MAGIC;
}

bool urdos_tls_alert_known(uint8_t value)
{
    switch (value) {
#define X(name, v, sender, when) \
    case (v):                    \
        return true;
        URDOS_TLS_ALERT_ROWS(X)
#undef X
    default:
        return false;
    }
}

urdos_tls_sender urdos_tls_alert_sender(uint8_t value)
{
    switch (value) {
#define X(name, v, sender, when) \
    case (v):                    \
        return (sender);
        URDOS_TLS_ALERT_ROWS(X)
#undef X
    default:
        return URDOS_TLS_SENT_NEVER;
    }
}

/*
 * The records of a fresh hand-out: each starts at a record header, because the library writes whole records and hands
 * them out only once what it handed out before is gone. An alert in the clear is two octets, level and description
 * (RFC 5246 clause 7.2); one under the record protection is longer and its description cannot be read here.
 */
static size_t header_of(const session *s)
{
    return s->peer.datagram ? DATAGRAM_HEADER : RECORD_HEADER;
}

static void note_records(session *s, const unsigned char *buf, size_t len)
{
    size_t at = 0u;
    size_t h = header_of(s);

    while (len - at >= h) {
        size_t body;

        if (s->peer.datagram && buf[at] == RECORD_CID) {
            /*
             * RFC 9146 clause 4: the eIM's Connection ID sits between the sequence number and the length, and the real type
             * is inside the protection. The library writes an alert alone and last; its type is the one it wrote last.
             */
            if (s->ssl.MBEDTLS_PRIVATE(out_msgtype) == RECORD_ALERT) {
                s->alert_out = true;
                if (s->reason != URDOS_TLS_REASON_ALERT) {
                    s->alert = URDOS_TLS_ALERT_PROTECTED;
                }
            }
            break;
        }
        body = ((size_t)buf[at + h - 2u] << 8) | buf[at + h - 1u];
        if (buf[at] == RECORD_ALERT) {
            s->alert_out = true;
            if (s->reason != URDOS_TLS_REASON_ALERT) {
                s->alert = (body == 2u && len - at >= h + 2u) ? buf[at + h + 1u] : URDOS_TLS_ALERT_PROTECTED;
            }
        }
        if (body > len - at - h) {
            break;
        }
        at += h + body;
    }
}

/* The library's send callback: "sent" only what the caller has taken. */
static int send_cb(void *context, const unsigned char *buf, size_t len)
{
    session *s = context;

    if (!s->pending) {
        s->sent_any = true;
        note_records(s, buf, len);
        s->view = buf;
        s->view_len = len;
        s->taken = 0u;
        s->pending = true;
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    if (s->taken == 0u) {
        /* The same octets offered again before any was taken. */
        s->view = buf;
        s->view_len = len;
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    {
        size_t n = s->taken < len ? s->taken : len;

        if (n == len) {
            s->pending = false;
            s->view = NULL;
            s->view_len = 0u;
        } else {
            /* The library offers the rest at once: the same view, its front taken. */
            s->view = buf + n;
            s->view_len = len - n;
        }
        s->taken = 0u;
        return (int)n;
    }
}

static bool tls13(const session *s);

/*
 * The longest record body the client takes when no maximum fragment length was agreed: the input buffer's
 * MBEDTLS_SSL_IN_CONTENT_LEN of plaintext, and what protection adds to it. TLS 1.2's GCM suites add an explicit
 * nonce of 8 and a tag of 16. In TLS 1.3 the input buffer's length is also the record_size_limit the client sends
 * (mbedtls_ssl_tls13_write_record_size_limit_ext; RFC 8449 clause 4: the limit is the TLSInnerPlaintext's length,
 * content type and padding included, and a TLS endpoint that receives a longer record sends record_overflow), and
 * RFC 8446 clause 5.4 has a reduced limit apply "to the full plaintext, including the content type and padding":
 * the TLSInnerPlaintext, which with the tag of 16 of both suites offered (RFC 8446 clause 5.2) is the whole
 * record body. A longer one decrypts beyond "some other negotiated limit", record_overflow (RFC 8446 clause 6.2),
 * and is refused at its header as a 1.2 record is. With the 24 of 1.2 for 1.3 too a 1.3 body of 4113 would be
 * taken, and the library's own check after decryption would make bodies of 4114 to 4120 decode_error, which
 * clause 6.2 keeps for a message that "does not conform to the formal protocol syntax".
 */
static size_t longest_record(const session *s)
{
    if (s->ssl.MBEDTLS_PRIVATE(transform_in) == NULL) {
        return MBEDTLS_SSL_IN_CONTENT_LEN;
    }
    return MBEDTLS_SSL_IN_CONTENT_LEN + (tls13(s) ? 16u : 24u);
}

/*
 * The records as they are handed to the library, each octet once and in order. RFC 6066 clause 4: once the length is
 * agreed, a record "larger than" it is to be refused with record_overflow "without decrypting the message"; the library
 * holds a record to its buffer only, so the client holds it to the length agreed, at its header.
 */
static bool records_fit(session *s, const unsigned char *in, size_t n)
{
    size_t at = 0u;

    while (at < n) {
        if (s->body_left != 0u) {
            size_t take = n - at < s->body_left ? n - at : s->body_left;

            s->body_left -= take;
            at += take;
            continue;
        }
        s->header[s->header_at++] = in[at++];
        if (s->header_at == RECORD_HEADER) {
            size_t body = ((size_t)s->header[3] << 8) | s->header[4];
            /* 2^10 of plaintext, and the explicit nonce and tag of the GCM suites once the server's records are protected. */
            size_t longest = 1024u + (s->ssl.MBEDTLS_PRIVATE(transform_in) != NULL ? 24u : 0u);

            s->header_at = 0u;
            s->body_left = body;
            if (s->fragment_agreed && body > longest) {
                s->overflow = true;
                s->over_agreed = true;
                return false;
            }
            /*
             * The client's input of MBEDTLS_SSL_IN_CONTENT_LEN held here too. With the CBC mode of the
             * SCP81 suites in the configuration the library's input buffer is larger by the CBC expansion
             * and does not refuse such a record at its header, as it would for the GCM suites alone.
             */
            if (!s->fragment_agreed && body > longest_record(s)) {
                s->overflow = true;
                return false;
            }
        }
    }
    return true;
}

/* The library's receive callback: the octets urdos_tls_put_input wrote where the library wanted them. */
static int recv_cb(void *context, unsigned char *buf, size_t len)
{
    session *s = context;

    if (s->peer.datagram) {
        /*
         * DTLS: the library reads a datagram whole (RFC 6347 clause 4.1.1, "each DTLS record MUST fit within a single
         * datagram"), so the octets are handed over once urdos_tls_datagram_end said the datagram is all there. No length
         * check of the client's own: an invalid record "SHOULD be silently discarded" (clause 4.1.2.7), which the library
         * does.
         */
        if (s->filled != 0u && s->datagram_whole) {
            size_t n = s->filled;

            if (buf != s->want || n > len) {
                return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
            }
            s->want = NULL;
            s->want_len = 0u;
            s->filled = 0u;
            s->datagram_whole = false;
            return (int)n;
        }
        if (s->filled != 0u && buf != s->want) {
            return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
        }
        s->want = buf;
        s->want_len = len;
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    if (s->filled != 0u) {
        size_t n = s->filled;

        if (buf != s->want || n > len) {
            /* The library asks for another place than the one it was given octets for: never seen, refused. */
            return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
        }
        s->want = NULL;
        s->want_len = 0u;
        s->filled = 0u;
        if (!records_fit(s, buf, n)) {
            return MBEDTLS_ERR_SSL_INVALID_RECORD;
        }
        return (int)n;
    }
    s->want = buf;
    s->want_len = len;
    return MBEDTLS_ERR_SSL_WANT_READ;
}

/* The card's random numbers, asked for 32 octets at a time: a request of the generator stays well under URDOS_RANDOM_REQUEST_MAX. */
static int random_cb(void *context, unsigned char *out, size_t len)
{
    session *s = context;
    size_t at = 0u;

    while (at < len) {
        size_t n = len - at < 32u ? len - at : 32u;

        if (!s->hooks.random(s->hooks.random_context, out + at, n)) {
            s->random_failed = true;
            mbedtls_platform_zeroize(out, len);
            return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
        }
        at += n;
    }
    return 0;
}

#if defined(MBEDTLS_SSL_PROTO_DTLS)
/*
 * DTLS's retransmission timer (RFC 6347 clause 4.2.4), as the library's timer callbacks (mbedtls_ssl_set_timer_cb): the
 * session keeps the delay the library set, the caller reads it (urdos_tls_timer) and runs it on its own clock (the IPAe on
 * TIMER MANAGEMENT), and says when it ran out (urdos_tls_expire). The library's intermediate delay is not used: it asks
 * only whether the final one passed.
 */
static void set_timer_cb(void *context, uint32_t intermediate, uint32_t final)
{
    session *s = context;

    (void)intermediate;
    s->timer_ms = final;
    s->timer_expired = false;
}

static int get_timer_cb(void *context)
{
    const session *s = context;

    if (s->timer_ms == 0u) {
        return -1;
    }
    return s->timer_expired ? 2 : 0;
}
#endif

#if defined(MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG)
/*
 * The PSA core's random numbers (MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG). TLS 1.3's key share is made by
 * psa_generate_key, which draws from the core's one generator and not from the session's callback:
 * the session whose step runs lends its hook for that step, and nothing is lent between steps (the
 * one pointer of the card's code that is not a constant, valid only inside urdos_tls_step).
 */
static session *lent;

psa_status_t mbedtls_psa_external_get_random(mbedtls_psa_external_random_context_t *context, uint8_t *output, size_t output_size,
                                             size_t *output_length)
{
    (void)context;
    *output_length = 0u;
    if (lent == NULL || random_cb(lent, output, output_size) != 0) {
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    }
    *output_length = output_size;
    return PSA_SUCCESS;
}
#endif

/* Whether a host name is an address literal, which RFC 6066 clause 3 keeps out of the server name. */
static bool address_literal(const char *host, size_t len)
{
    size_t i;
    unsigned dots = 0u;

    for (i = 0u; i < len; i++) {
        if (host[i] == ':') {
            return true;
        }
        if (host[i] == '.') {
            dots++;
        } else if (host[i] < '0' || host[i] > '9') {
            return false;
        }
    }
    return dots == 3u;
}

/*
 * An allocation failure of any layer of the library: its codes are a high-level part and a low-level part added
 * (include/mbedtls/error.h).
 */
static bool out_of_memory(int ret)
{
    unsigned code = (unsigned)(-ret);
    unsigned high = code & 0x7F80u;
    unsigned low = code & 0x007Fu;

    return high == 0x7F00u    /* MBEDTLS_ERR_SSL_ALLOC_FAILED */
           || high == 0x4D80u /* MBEDTLS_ERR_ECP_ALLOC_FAILED */
           || high == 0x2880u /* MBEDTLS_ERR_X509_ALLOC_FAILED */
           || high == 0x3F80u /* MBEDTLS_ERR_PK_ALLOC_FAILED */
           || high == 0x5180u /* MBEDTLS_ERR_MD_ALLOC_FAILED */
           || high == 0x6180u /* MBEDTLS_ERR_CIPHER_ALLOC_FAILED */
           || low == 0x0010u; /* MBEDTLS_ERR_MPI_ALLOC_FAILED */
}

/* The alert of the client's own for a failure after which the library sent none (RFC 5246 clause 7.2.2: it MUST be sent). */
static uint8_t own_alert(const session *s, int ret)
{
    if (s->overflow) {
        return URDOS_TLS_AD_RECORD_OVERFLOW;
    }
    if (s->random_failed || out_of_memory(ret)) {
        return URDOS_TLS_AD_INTERNAL_ERROR;
    }
    if (ret == MBEDTLS_ERR_SSL_INVALID_RECORD) {
        /* RFC 5246 clause 6: an unexpected record type "MUST send an unexpected_message alert". */
        unsigned char type = s->ssl.MBEDTLS_PRIVATE(in_hdr)[0];

        if (type < 20u || type > 23u) {
            return URDOS_TLS_AD_UNEXPECTED_MESSAGE;
        }
        return URDOS_TLS_AD_DECODE_ERROR;
    }
    return URDOS_TLS_AD_INTERNAL_ERROR;
}

/*
 * The session fails: nothing more goes out but a fatal alert. `send` is the alert of the client's own, or
 * URDOS_TLS_ALERT_NONE for none; it is sent only when the library sent none and a connection is there to send it on.
 */
static void fail(session *s, urdos_tls_reason reason, uint8_t send)
{
    s->phase = PHASE_FAILED;
    s->reason = (uint8_t)reason;
    /*
     * A failure is met inside the library, which the client enters only with everything it handed out before taken
     * and the library told so (urdos_tls_step): the alert goes out behind nothing.
     */
    if (send != URDOS_TLS_ALERT_NONE && !s->alert_out && !s->pending && s->sent_any) {
        (void)mbedtls_ssl_send_alert_message(&s->ssl, MBEDTLS_SSL_ALERT_LEVEL_FATAL, send);
        /* The client's own: its description is known, in the clear or not. */
        s->alert = send;
    }
}

/* Why the library failed, and what the client adds. */
static void library_failed(session *s, int ret)
{
    s->library_error = ret;
    if (ret == MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE) {
        /* The description of the alert received, in the clear or deciphered: the record the library read last. */
        s->alert = s->ssl.MBEDTLS_PRIVATE(in_msg)[1];
        fail(s, URDOS_TLS_REASON_ALERT, URDOS_TLS_ALERT_NONE);
        return;
    }
    if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
        /*
         * A close before the handshake is done is no session; RFC 5246 clause 7.2.1: "The other party MUST respond with a
         * close_notify alert of its own", which goes out in the clear.
         */
        fail(s, URDOS_TLS_REASON_ALERT, URDOS_TLS_ALERT_NONE);
        if (!s->pending) {
            (void)mbedtls_ssl_send_alert_message(&s->ssl, MBEDTLS_SSL_ALERT_LEVEL_WARNING, MBEDTLS_SSL_ALERT_MSG_CLOSE_NOTIFY);
        }
        s->alert = URDOS_TLS_AD_CLOSE_NOTIFY;
        return;
    }
    if (ret == MBEDTLS_ERR_SSL_TIMEOUT) {
        /*
         * DTLS: the last flight was sent again at each expiry, the timer doubled up to its most (RFC 6347 clause 4.2.4.1),
         * and nothing came: no association, and nobody to send an alert to.
         */
        fail(s, URDOS_TLS_REASON_TIMEOUT, URDOS_TLS_ALERT_NONE);
        return;
    }
    if (ret == MBEDTLS_ERR_SSL_BAD_INPUT_DATA || ret == MBEDTLS_ERR_SSL_INVALID_RECORD) {
        /*
         * A record header whose length is beyond the input buffer: the library refuses it before it reads the body and
         * sends nothing. RFC 6066 clause 4 asks for record_overflow, "without decrypting the message".
         */
        const unsigned char *length = s->ssl.MBEDTLS_PRIVATE(in_len);
        size_t body = ((size_t)length[0] << 8) | length[1];
        if (body > longest_record(s)) {
            s->overflow = true;
        }
    }
    if (out_of_memory(ret) && s->pending && s->taken == 0u && s->view_len == header_of(s) + 2u) {
        /*
         * The library names a failure of its memory by the step it was in: decrypt_error for the ServerKeyExchange's
         * signature, bad_certificate for the Certificate's reading, which are statements about the server. RFC 5246 clause
         * 7.2.2 has internal_error for "a memory allocation failure": the alert, still in the library's buffer, in the
         * clear and not taken, says so instead.
         */
        unsigned char *record = s->ssl.MBEDTLS_PRIVATE(out_hdr) - s->ssl.MBEDTLS_PRIVATE(out_left);

        size_t h = header_of(s);

        if (record == s->view && record[0] == RECORD_ALERT && record[h - 2u] == 0u && record[h - 1u] == 2u) {
            record[h + 1u] = URDOS_TLS_AD_INTERNAL_ERROR;
            s->alert = URDOS_TLS_AD_INTERNAL_ERROR;
        }
    }
    if (s->random_failed) {
        fail(s, URDOS_TLS_REASON_RANDOM, own_alert(s, ret));
    } else if (s->over_agreed) {
        fail(s, URDOS_TLS_REASON_PROTOCOL, own_alert(s, ret));
    } else if (s->overflow || out_of_memory(ret)) {
        fail(s, URDOS_TLS_REASON_RESOURCES, own_alert(s, ret));
    } else {
        fail(s, URDOS_TLS_REASON_PROTOCOL, own_alert(s, ret));
    }
}

/*
 * The extension types of the client's ClientHello (the library writes them from the configuration of
 * urdos_tls_begin_with): server_name (0), max_fragment_length (1), supported_groups (10), ec_point_formats (11),
 * signature_algorithms (13), extended_master_secret (23); and renegotiation_info (0xFF01), which the SCSV stands for
 * (RFC 5746 clause 3.4: the client "MUST check if it includes the renegotiation_info extension").
 */
static const uint16_t offered_extensions[] = { 0u, 1u, 10u, 11u, 13u, 23u, 0xFF01u };
/* DTLS offers connection_id (54, RFC 9146 clause 3) beside them. */
#define EXTENSION_CONNECTION_ID 54u
/* And SessionTicket (35, RFC 5077 clause 3.2) when urdos_tls_offer asked for it; extended_master_secret (23). */
#define EXTENSION_SESSION_TICKET 35u
#define EXTENSION_EXTENDED_MASTER_SECRET 23u

/*
 * RFC 5246 clause 7.4.1.4: "If a client receives an extension type in ServerHello that it did not request in the
 * associated ClientHello, it MUST abort the handshake with an unsupported_extension fatal alert." The library passes over
 * an extension it does not know, so the ServerHello it has just read (still its current message) is read again here for
 * the types alone; everything else of it the library has checked. The alert to send, or URDOS_TLS_ALERT_NONE when every
 * type was offered; a message that does not read here as the library read it is refused (decode_error), never passed.
 */
static uint8_t server_hello_extensions(session *s)
{
    const unsigned char *m = s->ssl.MBEDTLS_PRIVATE(in_msg);
    size_t len = s->ssl.MBEDTLS_PRIVATE(in_hslen);
    size_t at;
    size_t end;

    /* Handshake header 4 (12 in DTLS, RFC 6347 clause 4.2.2), version 2, random 32, the session id with its length octet. */
    size_t hs = s->peer.datagram ? 12u : 4u;

    if (len < hs + 2u + 32u + 1u || m[0] != 2u) {
        return URDOS_TLS_AD_DECODE_ERROR;
    }
    at = hs + 2u + 32u;
    at += 1u + m[at];
    /* Suite 2, compression 1, then the extensions' length when there are any. */
    at += 3u;
    if (at == len) {
        return URDOS_TLS_ALERT_NONE; /* no extensions: clause 7.4.1.3, "select (extensions_present)" */
    }
    if (at + 2u > len) {
        return URDOS_TLS_AD_DECODE_ERROR;
    }
    end = at + 2u + (((size_t)m[at] << 8) | m[at + 1u]);
    if (end != len) {
        return URDOS_TLS_AD_DECODE_ERROR;
    }
    at += 2u;
    while (at + 4u <= end) {
        uint16_t type = (uint16_t)(((unsigned)m[at] << 8) | m[at + 1u]);
        size_t i;
        bool known = false;

        for (i = 0u; i < sizeof(offered_extensions) / sizeof(offered_extensions[0]); i++) {
            known = known || offered_extensions[i] == type;
        }
        known = known || (s->peer.datagram && type == EXTENSION_CONNECTION_ID);
        known = known || (s->tickets && type == EXTENSION_SESSION_TICKET);
        if (!known) {
            return URDOS_TLS_AD_UNSUPPORTED_EXTENSION;
        }
        if (type == EXTENSION_EXTENDED_MASTER_SECRET) {
            s->ems_agreed = true;
        }
        /* max_fragment_length: the library has held its value to the one offered. */
        if (type == 1u) {
            s->fragment_agreed = true;
        }
        at += 4u + (((size_t)m[at + 2u] << 8) | m[at + 3u]);
    }
    return at == end ? URDOS_TLS_ALERT_NONE : URDOS_TLS_AD_DECODE_ERROR;
}

/* The library's handshake state: whether the server's Certificate message was read. */
static bool tls13(const session *s)
{
    return s->ssl.MBEDTLS_PRIVATE(tls_version) == MBEDTLS_SSL_VERSION_TLS1_3;
}

/*
 * Whether the server's Certificate has been read and nothing that rests on its key yet: in TLS 1.2 the states after it
 * (the ServerKeyExchange's signature is verified with the leaf's key); in TLS 1.3 the CertificateVerify's, which follows
 * the Certificate (RFC 8446 clause 4.4.3) and whose own states come after the EncryptedExtensions' and the
 * CertificateRequest's, numbered above the Certificate's in the library's enumeration.
 */
static bool certificate_read(const session *s)
{
    if (tls13(s)) {
        return s->ssl.MBEDTLS_PRIVATE(state) == MBEDTLS_SSL_CERTIFICATE_VERIFY;
    }
    return s->ssl.MBEDTLS_PRIVATE(state) > MBEDTLS_SSL_SERVER_CERTIFICATE;
}

/* The check of the chain, a step of its own. */
static urdos_tls_state check_chain(session *s)
{
    urdos_tls_der chain[URDOS_TLS_CHAIN_MAX];
    size_t count = 0u;
    const mbedtls_x509_crt *crt = NULL;
    uint8_t alert = URDOS_TLS_AD_INTERNAL_ERROR;
    uint16_t rule = 0u;
    urdos_tls_check_answer answer;

    if (s->ssl.MBEDTLS_PRIVATE(session_negotiate) != NULL) {
        crt = s->ssl.MBEDTLS_PRIVATE(session_negotiate)->MBEDTLS_PRIVATE(peer_cert);
    }
    for (; crt != NULL && crt->raw.p != NULL && count < URDOS_TLS_CHAIN_MAX; crt = crt->next) {
        chain[count].der = crt->raw.p;
        chain[count].len = crt->raw.len;
        count++;
    }
    if (count == 0u) {
        /* Only the suites with a server certificate are offered: a handshake past it without one is not TLS as offered. */
        fail(s, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_HANDSHAKE_FAILURE);
        return URDOS_TLS_FAILED;
    }
    answer = s->hooks.check(s->hooks.check_context, &s->peer, chain, count, &alert, &rule);
    if (answer == URDOS_TLS_CHECK_ACCEPTED) {
        mbedtls_x509_crt *leaf = s->ssl.MBEDTLS_PRIVATE(session_negotiate)->MBEDTLS_PRIVATE(peer_cert);

        /*
         * Only the leaf's key is used from here on (the ServerKeyExchange's signature): the rest of the chain goes back
         * to the arena before the key exchange's work, which is the handshake's peak.
         */
        if (leaf->next != NULL) {
            mbedtls_x509_crt_free(leaf->next);
            mbedtls_free(leaf->next);
            leaf->next = NULL;
        }
        s->checked = true;
        return URDOS_TLS_WANT_STEP;
    }
    s->rule = rule;
    if (answer == URDOS_TLS_CHECK_REFUSED) {
        if (!urdos_tls_alert_known(alert) || alert == URDOS_TLS_AD_CLOSE_NOTIFY) {
            alert = URDOS_TLS_AD_INTERNAL_ERROR;
        }
        fail(s, URDOS_TLS_REASON_POLICY, alert);
    } else {
        fail(s, URDOS_TLS_REASON_RESOURCES, URDOS_TLS_AD_INTERNAL_ERROR);
    }
    return URDOS_TLS_FAILED;
}

urdos_tls_check_answer urdos_tls_policy_hook(void *context, const urdos_tls_peer *peer, const urdos_tls_der *chain,
                                             size_t count, uint8_t *alert, uint16_t *rule)
{
    urdos_tls_policy policy = *(const urdos_tls_policy *)context;
    urdos_tls_certificate certificates[URDOS_TLS_CHAIN_MAX];
    urdos_tls_report report;
    urdos_tls_verdict verdict;
    size_t i;

    if (count > URDOS_TLS_CHAIN_MAX) {
        count = URDOS_TLS_CHAIN_MAX;
    }
    for (i = 0u; i < count; i++) {
        certificates[i].der = chain[i].der;
        certificates[i].len = chain[i].len;
    }
    if (policy.host == NULL) {
        policy.host = (const uint8_t *)peer->host;
        policy.host_len = peer->host_len;
    }
    if (!policy.has_time && peer->now != 0u) {
        policy.has_time = true;
        policy.now = (int64_t)peer->now;
    }
    verdict = urdos_tls_policy_check(&policy, certificates, count, &report);
    if (verdict == URDOS_TLS_ACCEPTED) {
        return URDOS_TLS_CHECK_ACCEPTED;
    }
    *rule = (uint16_t)verdict;
    if (verdict == URDOS_TLS_NOT_CHECKED) {
        return URDOS_TLS_CHECK_NOT_CHECKED;
    }
    *alert = urdos_tls_policy_alert(verdict);
    return URDOS_TLS_CHECK_REFUSED;
}

/* Whether octets handed out are still to be taken. */
static bool output_waits(const session *s)
{
    return s->pending && s->taken < s->view_len;
}

/* What the caller is told after a piece of work. */
static urdos_tls_state told(const session *s, urdos_tls_state otherwise)
{
    if (s->phase == PHASE_FAILED) {
        return URDOS_TLS_FAILED;
    }
    if (s->phase == PHASE_CLOSED) {
        return URDOS_TLS_CLOSED;
    }
    if (output_waits(s)) {
        return URDOS_TLS_WANT_OUTPUT;
    }
    return otherwise;
}

/*
 * TLS 1.3's way of failing in the library (MBEDTLS_SSL_PEND_FATAL_ALERT): the fatal alert is kept pending and written at
 * the library's next call, and the failure is returned only once the alert went out. Our send callback answers "want
 * write" until the caller has taken the record, and the library then keeps the alert pending and writes it again at
 * every call, a record each time. So the alert just handed to the send callback ends the session here: its description
 * the library's, the failure its reason, the alert pending no longer (the record is out, as fail()'s own is).
 */
static bool library_alert_out(session *s)
{
    int reason;

    if (s->ssl.MBEDTLS_PRIVATE(send_alert) == 0 || !s->pending) {
        return false;
    }
    reason = s->ssl.MBEDTLS_PRIVATE(alert_reason);
    s->ssl.MBEDTLS_PRIVATE(send_alert) = 0;
    s->library_error = reason;
    s->phase = PHASE_FAILED;
    s->reason = (uint8_t)(out_of_memory(reason) ? URDOS_TLS_REASON_RESOURCES : URDOS_TLS_REASON_PROTOCOL);
    s->alert = s->ssl.MBEDTLS_PRIVATE(alert_type);
    s->alert_out = true;
    return true;
}

static urdos_tls_state handshake_step(session *s)
{
    int ret;

    if (!s->checked && certificate_read(s)) {
        return check_chain(s);
    }
    {
        int before = s->ssl.MBEDTLS_PRIVATE(state);

        ret = mbedtls_ssl_handshake_step(&s->ssl);
        /*
         * TLS 1.3's ServerHello carries supported_versions and key_share, and its other extensions come in the
         * EncryptedExtensions; the library holds each to RFC 8446 clause 4.2 itself (unsupported_extension for one not
         * offered, illegal_parameter for one not allowed in the message).
         */
        /*
         * DTLS: a HelloVerifyRequest is read in the ServerHello's state, which goes back to the ClientHello's (RFC 6347
         * clause 4.2.1): only a state past the ServerHello's means a ServerHello was read.
         */
        if (ret == 0 && before == MBEDTLS_SSL_SERVER_HELLO && s->ssl.MBEDTLS_PRIVATE(state) > MBEDTLS_SSL_SERVER_HELLO && !tls13(s)) {
            uint8_t refused = server_hello_extensions(s);

            if (refused != URDOS_TLS_ALERT_NONE) {
                fail(s, URDOS_TLS_REASON_PROTOCOL, refused);
                return URDOS_TLS_FAILED;
            }
            /*
             * The server took the session offered (RFC 5246 clause 7.3, Figure 2: ServerHello, then its ChangeCipherSpec
             * and Finished; the library goes straight to the ChangeCipherSpec's state), by its session ID or its ticket
             * (RFC 5077 clause 3.4: "it MUST respond with the same Session ID present in the ClientHello"). RFC 7627
             * clause 5.3: "If the original session did not use the "extended_master_secret" extension but the new
             * ServerHello contains the extension, the client MUST abort the handshake", and the same the other way round;
             * the library keeps no such mark with a session, the kept session carries it (urdos_tls_keep). The chain was
             * checked by the card's policy in the handshake that made the session: no Certificate comes, none is checked.
             */
            if (s->offered && s->ssl.MBEDTLS_PRIVATE(state) == MBEDTLS_SSL_SERVER_CHANGE_CIPHER_SPEC) {
                if (s->ems_agreed != s->offered_ems) {
                    fail(s, URDOS_TLS_REASON_PROTOCOL, URDOS_TLS_AD_HANDSHAKE_FAILURE);
                    return URDOS_TLS_FAILED;
                }
                s->resumed = true;
                s->checked = true;
            }
        }
    }
    switch (ret) {
    case 0:
        if (mbedtls_ssl_is_handshake_over(&s->ssl)) {
            if (!s->checked) {
                /* Never: the check comes before the ServerKeyExchange. A session the check did not accept is not opened. */
                fail(s, URDOS_TLS_REASON_POLICY, URDOS_TLS_AD_INTERNAL_ERROR);
                return URDOS_TLS_FAILED;
            }
            s->phase = PHASE_OPEN;
#if defined(MBEDTLS_SSL_DTLS_CONNECTION_ID)
            if (s->peer.datagram) {
                /* Whether the eIM took the Connection ID (RFC 9146 clause 3), and the length of the one it chose. */
                int enabled = MBEDTLS_SSL_CID_DISABLED;
                unsigned char cid[MBEDTLS_SSL_CID_OUT_LEN_MAX];
                size_t cid_len = 0u;

                if (mbedtls_ssl_get_peer_cid(&s->ssl, &enabled, cid, &cid_len) == 0 && enabled == MBEDTLS_SSL_CID_ENABLED) {
                    s->cid_used = true;
                    s->cid_out = (uint8_t)cid_len;
                }
            }
#endif
            return told(s, URDOS_TLS_OPEN);
        }
        return told(s, URDOS_TLS_WANT_STEP);
    case MBEDTLS_ERR_SSL_WANT_READ:
        return told(s, URDOS_TLS_WANT_INPUT);
    case MBEDTLS_ERR_SSL_WANT_WRITE:
        if (library_alert_out(s)) {
            return URDOS_TLS_FAILED;
        }
        return told(s, URDOS_TLS_WANT_OUTPUT);
    case MBEDTLS_ERR_SSL_CRYPTO_IN_PROGRESS:
        s->paused++;
        return told(s, URDOS_TLS_WANT_STEP);
    default:
        library_failed(s, ret);
        return URDOS_TLS_FAILED;
    }
}

static urdos_tls_state open_step(session *s)
{
    unsigned char none = 0u;
    int ret;

    if (mbedtls_ssl_get_bytes_avail(&s->ssl) != 0u) {
        return URDOS_TLS_OPEN;
    }
    /* One record: application data kept for urdos_tls_read, an alert, a HelloRequest answered with no_renegotiation. */
    ret = mbedtls_ssl_read(&s->ssl, &none, 0u);
    if (ret >= 0 || ret == MBEDTLS_ERR_SSL_WANT_READ) {
        return told(s, URDOS_TLS_OPEN);
    }
    if (ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
        if (library_alert_out(s)) {
            return URDOS_TLS_FAILED;
        }
        return told(s, URDOS_TLS_WANT_OUTPUT);
    }
    if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
        /* RFC 5246 clause 7.2.1: "The other party MUST respond with a close_notify alert of its own". */
        s->phase = PHASE_CLOSING;
        return URDOS_TLS_WANT_STEP;
    }
    library_failed(s, ret);
    return URDOS_TLS_FAILED;
}

static urdos_tls_state closing_step(session *s)
{
    if (!s->close_sent) {
        s->close_sent = true;
        (void)mbedtls_ssl_send_alert_message(&s->ssl, MBEDTLS_SSL_ALERT_LEVEL_WARNING, MBEDTLS_SSL_ALERT_MSG_CLOSE_NOTIFY);
        s->alert = URDOS_TLS_AD_CLOSE_NOTIFY;
        if (output_waits(s)) {
            return URDOS_TLS_WANT_OUTPUT;
        }
    }
    s->phase = PHASE_CLOSED;
    return URDOS_TLS_CLOSED;
}

urdos_tls_state urdos_tls_step(urdos_tls *tls)
{
    session *s;
    urdos_tls_state state;

    if (tls == NULL || !live(of(tls))) {
        return URDOS_TLS_FAILED;
    }
    s = of(tls);
    if (s->phase == PHASE_FAILED) {
        return URDOS_TLS_FAILED;
    }
    if (s->phase == PHASE_CLOSED) {
        return URDOS_TLS_CLOSED;
    }
    if (output_waits(s)) {
        return URDOS_TLS_WANT_OUTPUT;
    }
    if (!s->hooked) {
        fail(s, URDOS_TLS_REASON_CALLER, URDOS_TLS_ALERT_NONE);
        return URDOS_TLS_FAILED;
    }
    s->steps++;
    if (s->pending) {
        /* Everything handed out was taken: the library is told so before anything else. */
        int ret = mbedtls_ssl_flush_output(&s->ssl);

        if (ret != 0 && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
            library_failed(s, ret);
            return URDOS_TLS_FAILED;
        }
        if (s->phase == PHASE_CLOSING && s->close_sent && !s->pending) {
            s->phase = PHASE_CLOSED;
            return URDOS_TLS_CLOSED;
        }
    }
    mbedtls_ecp_set_max_ops(URDOS_TLS_ECP_OPS);
#if defined(MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG)
    lent = s;
#endif
    switch (s->phase) {
    case PHASE_HANDSHAKE:
        state = handshake_step(s);
        break;
    case PHASE_OPEN:
        state = open_step(s);
        break;
    default:
        state = closing_step(s);
        break;
    }
    /* The card's other users of the curves are never budgeted (they pass no restart context either way). */
    mbedtls_ecp_set_max_ops(0u);
#if defined(MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG)
    lent = NULL;
#endif
    return state;
}

bool urdos_tls_begin_with(urdos_tls *tls, const urdos_tls_peer *peer, const urdos_tls_hooks *hooks)
{
    session *s;
    char host[HOST_MAX + 1u];
    size_t host_len;
    size_t i;
    int ret;

    if (tls == NULL) {
        return false;
    }
    urdos_wipe(tls, sizeof(*tls));
    s = of(tls);
    s->magic = MAGIC;
    s->phase = PHASE_HANDSHAKE;
    s->alert = URDOS_TLS_ALERT_NONE;
    mbedtls_ssl_init(&s->ssl);
    mbedtls_ssl_config_init(&s->conf);
    if (peer == NULL || peer->host == NULL) {
        fail(s, URDOS_TLS_REASON_CALLER, URDOS_TLS_ALERT_NONE);
        return false;
    }
    host_len = peer->host_len;
    /* RFC 6066 clause 3: the host name "without a trailing dot". */
    if (host_len != 0u && peer->host[host_len - 1u] == '.') {
        host_len--;
    }
    if (host_len == 0u || host_len > HOST_MAX) {
        fail(s, URDOS_TLS_REASON_CALLER, URDOS_TLS_ALERT_NONE);
        return false;
    }
    for (i = 0u; i < host_len; i++) {
        unsigned char c = (unsigned char)peer->host[i];

        if (c <= 0x20u || c >= 0x7Fu) {
            fail(s, URDOS_TLS_REASON_CALLER, URDOS_TLS_ALERT_NONE);
            return false;
        }
        host[i] = (char)c;
    }
    host[host_len] = '\0';
    s->peer = *peer;
    if (hooks != NULL) {
        s->hooks = *hooks;
        s->hooked = hooks->random != NULL && hooks->check != NULL;
    }
    if (s->peer.trust == NULL || s->peer.trust_len == 0u ||
        (s->peer.trust_kind != URDOS_EIM_KEY_PUBLIC && s->peer.trust_kind != URDOS_EIM_KEY_CERTIFICATE &&
         s->peer.trust_kind != URDOS_TLS_PEER_TRUST_CI_KEYS)) {
        /*
         * A key, a certificate, or no connection: SGP.32 v1.3 clause 2.6.3.2, "TLS with server authentication SHALL be
         * used". The session is there for urdos_tls_why.
         */
        fail(s, URDOS_TLS_REASON_NO_TRUST, URDOS_TLS_ALERT_NONE);
        return true;
    }
    /* TLS 1.3 works through the PSA core (its key shares, HKDF, the AEAD): set up once, and again after a failure. */
    if (s->peer.offer_tls13 && psa_crypto_init() != PSA_SUCCESS) {
        fail(s, URDOS_TLS_REASON_RESOURCES, URDOS_TLS_ALERT_NONE);
        return false;
    }
    if (s->peer.datagram) {
        /* The library has DTLS 1.2 alone (RFC 6347; no RFC 9147): a datagram session never offers 1.3. */
        s->peer.offer_tls13 = false;
    }
    ret = mbedtls_ssl_config_defaults(&s->conf, MBEDTLS_SSL_IS_CLIENT,
                                      s->peer.datagram ? MBEDTLS_SSL_TRANSPORT_DATAGRAM : MBEDTLS_SSL_TRANSPORT_STREAM,
                                      MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret == 0) {
        /*
         * SGP.32 v1.3 clause 2.6.3: TLS 1.2 at least; clause 2.6.3.2: "TLS v1.3 as defined in RFC 8446 ... MAY
         * be supported": offered when the caller asks (urdos_tls_peer.offer_tls13), then both, 1.3 first (RFC
         * 8446 clause 4.2.1), and a 1.2 answer is held to the downgrade sentinel of clause 4.1.3 by the library.
         */
        mbedtls_ssl_conf_min_tls_version(&s->conf, MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_max_tls_version(&s->conf, s->peer.offer_tls13 ? MBEDTLS_SSL_VERSION_TLS1_3 : MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_ciphersuites(&s->conf, suites);
        mbedtls_ssl_conf_groups(&s->conf, groups);
        mbedtls_ssl_conf_sig_algs(&s->conf, signature_algorithms);
        mbedtls_ssl_conf_authmode(&s->conf, MBEDTLS_SSL_VERIFY_NONE);
        mbedtls_ssl_conf_rng(&s->conf, random_cb, s);
        /*
         * RFC 6066 clause 4: the length applies to both directions, so the library offers no more than the
         * lesser of its two buffers (MBEDTLS_TLS_EXT_ADV_CONTENT_LEN): 2^10, the output buffer. The input
         * buffer's 4096 are for a server that does not accept it. RFC 7627: the extended master secret offered.
         *
         * With TLS 1.3 offered no maximum fragment length is: the library writes it with the 1.2 extensions
         * and does not count it among those sent, so a 1.3 server's answer in its EncryptedExtensions (RFC
         * 8446 clause 4.2 allows it there) would be refused as unsolicited. A 1.3 session limits the
         * server's records by record_size_limit instead (RFC 8449, MBEDTLS_SSL_RECORD_SIZE_LIMIT: the input
         * buffer); a 1.2 session of a client that offered 1.3 has the input buffer's 4096 alone.
         */
        ret = mbedtls_ssl_conf_max_frag_len(&s->conf, s->peer.offer_tls13 ? MBEDTLS_SSL_MAX_FRAG_LEN_NONE : MBEDTLS_SSL_MAX_FRAG_LEN_1024);
        mbedtls_ssl_conf_extended_master_secret(&s->conf, MBEDTLS_SSL_EXTENDED_MS_ENABLED);
#if defined(MBEDTLS_SSL_SESSION_TICKETS)
        /* No SessionTicket extension unless urdos_tls_offer asks for one (the library's default offers it). */
        mbedtls_ssl_conf_session_tickets(&s->conf, MBEDTLS_SSL_SESSION_TICKETS_DISABLED);
#endif
    }
#if defined(MBEDTLS_SSL_PROTO_DTLS)
    if (ret == 0 && s->peer.datagram) {
        /*
         * RFC 6347 clause 4.2.4.1: "an initial timer value of 1 second ... and double the value at each retransmission, up
         * to no less than the RFC 6298 maximum of 60 seconds". After the flight sent at 60 s the handshake times out.
         */
        mbedtls_ssl_conf_handshake_timeout(&s->conf, URDOS_TLS_DTLS_TIMER_MIN_MS, URDOS_TLS_DTLS_TIMER_MAX_MS);
#if defined(MBEDTLS_SSL_DTLS_CONNECTION_ID)
        /*
         * SGP.32 v1.3 clause 3.1.2.2: "IPA and eIM SHOULD use Connection ID (CID) as per RFC 9146". The client's own is
         * empty (RFC 9146 clause 3: "A zero-length CID value indicates that the client is prepared to send using a CID but
         * does not wish the server to use one when sending"); a record with a CID the client did not ask for is dropped.
         */
        ret = mbedtls_ssl_conf_cid(&s->conf, 0u, MBEDTLS_SSL_UNEXPECTED_CID_IGNORE);
#endif
    }
#endif
    if (ret == 0) {
        ret = mbedtls_ssl_setup(&s->ssl, &s->conf);
    }
    if (ret == 0 && !peer->no_server_name && !address_literal(host, host_len)) {
        ret = mbedtls_ssl_set_hostname(&s->ssl, host);
    }
    urdos_wipe(host, sizeof(host));
    if (ret != 0) {
        s->library_error = ret;
        fail(s, out_of_memory(ret) ? URDOS_TLS_REASON_RESOURCES : URDOS_TLS_REASON_CALLER, URDOS_TLS_ALERT_NONE);
        mbedtls_ssl_free(&s->ssl);
        mbedtls_ssl_config_free(&s->conf);
        return false;
    }
#if defined(MBEDTLS_SSL_DTLS_CONNECTION_ID)
    if (ret == 0 && s->peer.datagram) {
        /* An empty CID, from a place that is there (the library copies it with memcpy, which takes no NULL). */
        static const unsigned char no_cid[1] = { 0u };

        ret = mbedtls_ssl_set_cid(&s->ssl, MBEDTLS_SSL_CID_ENABLED, no_cid, 0u);
    }
    if (ret != 0) {
        s->library_error = ret;
        fail(s, out_of_memory(ret) ? URDOS_TLS_REASON_RESOURCES : URDOS_TLS_REASON_CALLER, URDOS_TLS_ALERT_NONE);
        mbedtls_ssl_free(&s->ssl);
        mbedtls_ssl_config_free(&s->conf);
        return false;
    }
#endif
    mbedtls_ssl_set_bio(&s->ssl, s, send_cb, recv_cb, NULL);
#if defined(MBEDTLS_SSL_PROTO_DTLS)
    if (s->peer.datagram) {
        mbedtls_ssl_set_timer_cb(&s->ssl, s, set_timer_cb, get_timer_cb);
        if (s->peer.mtu != 0u) {
            mbedtls_ssl_set_mtu(&s->ssl, s->peer.mtu);
        }
    }
#endif
    return true;
}

/* Amendment B v1.2 Table 3-2's suites of TLS 1.2 for DTLS 1.2 (Amendment M v1.0 clause 3.3), the enciphering one first. */
static const int psk_suites[] = { MBEDTLS_TLS_PSK_WITH_AES_128_CBC_SHA256, MBEDTLS_TLS_PSK_WITH_NULL_SHA256, 0 };

bool urdos_tls_begin_psk(urdos_tls *tls, const urdos_tls_peer *peer, const urdos_tls_psk *psk, const urdos_tls_hooks *hooks)
{
    session *s;
    int ret;

    if (tls == NULL) {
        return false;
    }
    urdos_wipe(tls, sizeof(*tls));
    s = of(tls);
    s->magic = MAGIC;
    s->phase = PHASE_HANDSHAKE;
    s->alert = URDOS_TLS_ALERT_NONE;
    mbedtls_ssl_init(&s->ssl);
    mbedtls_ssl_config_init(&s->conf);
    if (peer == NULL || !peer->datagram || psk == NULL || psk->key == NULL || psk->key_len == 0u || psk->identity == NULL ||
        psk->identity_len == 0u) {
        fail(s, URDOS_TLS_REASON_CALLER, URDOS_TLS_ALERT_NONE);
        return true;
    }
    s->peer = *peer;
    s->peer.host = NULL;
    s->peer.host_len = 0u;
    s->peer.trust = NULL;
    s->peer.trust_len = 0u;
    s->peer.offer_tls13 = false;
    s->psk = true;
    /* RFC 4279 clause 2: the PSK authenticates the server; there is no chain for a check to accept. */
    s->checked = true;
    if (hooks != NULL) {
        s->hooks = *hooks;
        s->hooked = hooks->random != NULL;
    }
#if defined(MBEDTLS_SSL_PROTO_DTLS)
    ret = mbedtls_ssl_config_defaults(&s->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_DATAGRAM, MBEDTLS_SSL_PRESET_DEFAULT);
#else
    ret = MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
#endif
    if (ret == 0) {
        /* Amendment M v1.0 Table 3-2: DTLS 1.2 (b3) alone; the library's DTLS 1.2 is its TLS 1.2 on datagrams. */
        mbedtls_ssl_conf_min_tls_version(&s->conf, MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_max_tls_version(&s->conf, MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_ciphersuites(&s->conf, psk_suites);
        mbedtls_ssl_conf_rng(&s->conf, random_cb, s);
        /*
         * Amendment M v1.0 clause 3.3: "The server shall support a maximum fragment length negotiated down to 512 bytes. The
         * client may negotiate a larger maximum fragment size" (RFC 6066 clause 4); RFC 7627 the extended master secret.
         */
        ret = mbedtls_ssl_conf_max_frag_len(&s->conf, psk->max_fragment == 1u   ? MBEDTLS_SSL_MAX_FRAG_LEN_512
                                                      : psk->max_fragment == 2u ? MBEDTLS_SSL_MAX_FRAG_LEN_1024
                                                                                : MBEDTLS_SSL_MAX_FRAG_LEN_NONE);
        mbedtls_ssl_conf_extended_master_secret(&s->conf, MBEDTLS_SSL_EXTENDED_MS_ENABLED);
#if defined(MBEDTLS_SSL_SESSION_TICKETS)
        /* SCP82's ClientHello without the SessionTicket extension the library would offer. */
        mbedtls_ssl_conf_session_tickets(&s->conf, MBEDTLS_SSL_SESSION_TICKETS_DISABLED);
#endif
    }
#if defined(MBEDTLS_SSL_PROTO_DTLS)
    if (ret == 0) {
        /* RFC 6347 clause 4.2.4.1, as for the certificate mode: 1 s doubled up to 60 s. */
        mbedtls_ssl_conf_handshake_timeout(&s->conf, URDOS_TLS_DTLS_TIMER_MIN_MS, URDOS_TLS_DTLS_TIMER_MAX_MS);
    }
#endif
    if (ret == 0) {
        ret = mbedtls_ssl_conf_psk(&s->conf, psk->key, psk->key_len, psk->identity, psk->identity_len);
    }
    if (ret == 0) {
        ret = mbedtls_ssl_setup(&s->ssl, &s->conf);
    }
    if (ret != 0) {
        s->library_error = ret;
        fail(s, out_of_memory(ret) ? URDOS_TLS_REASON_RESOURCES : URDOS_TLS_REASON_CALLER, URDOS_TLS_ALERT_NONE);
        mbedtls_ssl_free(&s->ssl);
        mbedtls_ssl_config_free(&s->conf);
        return false;
    }
    mbedtls_ssl_set_bio(&s->ssl, s, send_cb, recv_cb, NULL);
#if defined(MBEDTLS_SSL_PROTO_DTLS)
    mbedtls_ssl_set_timer_cb(&s->ssl, s, set_timer_cb, get_timer_cb);
    if (s->peer.mtu != 0u) {
        mbedtls_ssl_set_mtu(&s->ssl, s->peer.mtu);
    }
#endif
    return true;
}

uint16_t urdos_tls_suite(const urdos_tls *tls)
{
    int id;

    if (tls == NULL || !live(of_const(tls)) || of_const(tls)->phase != PHASE_OPEN) {
        return 0u;
    }
    id = mbedtls_ssl_get_ciphersuite_id_from_ssl(&of_const(tls)->ssl);
    return id > 0 ? (uint16_t)id : 0u;
}

/*
 * Session resumption for DTLS 1.2 (SGP.32 v1.3 clause 3.1.2.2, page 50: "IPA SHOULD implement both ... The Session
 * Identifiers as defined in RFC 5246 [8], or The Session Tickets as defined in RFC 5077 [20]"). The kept form is
 * one octet of the client's own (bit 1: the session's master secret is an extended one, RFC 7627) and the library's
 * serialisation of the session (mbedtls_ssl_session_save) without the server's certificate: what resumes it is the
 * session ID, the ticket, the suite and the master secret; the chain was checked when the session was made.
 */
#define KEPT_EMS 0x01u

bool urdos_tls_offer(urdos_tls *tls, const uint8_t *kept, size_t kept_len)
{
    session *s;
    mbedtls_ssl_session *loaded;
    int ret;

    if (tls == NULL || !live(of(tls))) {
        return false;
    }
    s = of(tls);
    /* Before the ClientHello, of a certificate session over datagrams (the PSK sessions of SCP82 keep none). */
    if (s->phase != PHASE_HANDSHAKE || s->sent_any || s->steps != 0u || !s->peer.datagram || s->psk) {
        return false;
    }
#if defined(MBEDTLS_SSL_SESSION_TICKETS)
    /* RFC 5077 clause 3.2: the SessionTicket extension, empty for a ticket to come or with the ticket kept. */
    mbedtls_ssl_conf_session_tickets(&s->conf, MBEDTLS_SSL_SESSION_TICKETS_ENABLED);
    s->tickets = true;
#endif
    if (kept == NULL || kept_len < 2u || (kept[0] & (uint8_t)~KEPT_EMS) != 0u) {
        return false;
    }
    /* The session is read in the arena (it is a few hundred octets on the host) and copied into the handshake's. */
    loaded = mbedtls_calloc(1u, sizeof(*loaded));
    if (loaded == NULL) {
        return false;
    }
    mbedtls_ssl_session_init(loaded);
    ret = mbedtls_ssl_session_load(loaded, &kept[1], kept_len - 1u);
    /* Only what this client makes: a session of DTLS 1.2 as the client, with one of the two suites it offers. */
    if (ret == 0 && (loaded->MBEDTLS_PRIVATE(tls_version) != MBEDTLS_SSL_VERSION_TLS1_2 ||
                     loaded->MBEDTLS_PRIVATE(endpoint) != MBEDTLS_SSL_IS_CLIENT ||
                     (loaded->MBEDTLS_PRIVATE(ciphersuite) != MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 &&
                      loaded->MBEDTLS_PRIVATE(ciphersuite) != MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384))) {
        ret = MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    if (ret == 0) {
        ret = mbedtls_ssl_set_session(&s->ssl, loaded);
    }
    mbedtls_ssl_session_free(loaded);
    mbedtls_free(loaded);
    if (ret != 0) {
        return false;
    }
    s->offered = true;
    s->offered_ems = (kept[0] & KEPT_EMS) != 0u;
    return true;
}

size_t urdos_tls_keep(urdos_tls *tls, size_t ticket_max, uint8_t *out, size_t cap)
{
    session *s;
    mbedtls_ssl_session *now;
    mbedtls_x509_crt *chain;
    size_t len = 0u;
    int ret;

    if (tls == NULL || out == NULL || cap < 2u || !live(of(tls))) {
        return 0u;
    }
    s = of(tls);
    if (s->phase != PHASE_OPEN || !s->peer.datagram || s->psk || !s->checked || tls13(s)) {
        return 0u;
    }
    now = s->ssl.MBEDTLS_PRIVATE(session);
    if (now == NULL) {
        return 0u;
    }
    /*
     * Something that resumes: a session ID, or a ticket (RFC 5077 clause 3.4: a client that receives a ticket "discards any
     * Session ID that was sent in the ServerHello", and the library does).
     */
    if (now->MBEDTLS_PRIVATE(id_len) == 0u
#if defined(MBEDTLS_SSL_SESSION_TICKETS)
        && (now->MBEDTLS_PRIVATE(ticket) == NULL || now->MBEDTLS_PRIVATE(ticket_len) == 0u)
#endif
    ) {
        return 0u;
    }
#if defined(MBEDTLS_SSL_SESSION_TICKETS)
    /* A ticket longer than the caller's bound (its ClientHello would not fit the caller's datagram): nothing kept. */
    if (now->MBEDTLS_PRIVATE(ticket) != NULL && now->MBEDTLS_PRIVATE(ticket_len) > ticket_max) {
        return 0u;
    }
#else
    (void)ticket_max;
#endif
    out[0] = s->ems_agreed ? (uint8_t)KEPT_EMS : 0u;
    /*
     * The certificate is no part of what resumes (RFC 5246 clause 7.3); the library writes none for a session without one.
     * A session longer than the room is not kept: nothing is (the next association makes a full handshake).
     */
    chain = now->MBEDTLS_PRIVATE(peer_cert);
    now->MBEDTLS_PRIVATE(peer_cert) = NULL;
    ret = mbedtls_ssl_session_save(now, &out[1], cap - 1u, &len);
    now->MBEDTLS_PRIVATE(peer_cert) = chain;
    if (ret != 0 || len == 0u) {
        urdos_wipe(out, cap);
        return 0u;
    }
    return 1u + len;
}

bool urdos_tls_resumed(const urdos_tls *tls)
{
    return tls != NULL && live(of_const(tls)) && of_const(tls)->resumed;
}

bool urdos_tls_begin(urdos_tls *tls, const urdos_tls_peer *peer)
{
    return urdos_tls_begin_with(tls, peer, NULL);
}

size_t urdos_tls_put_input(urdos_tls *tls, const uint8_t *in, size_t len)
{
    session *s;
    size_t n;

    if (tls == NULL || !live(of(tls)) || len == 0u) {
        return 0u;
    }
    s = of(tls);
    if (s->phase != PHASE_HANDSHAKE && s->phase != PHASE_OPEN) {
        /* RFC 5246 clause 7.2.1: what comes after a closure, and after a failure, is not read. */
        return 0u;
    }
    if (in == NULL) {
        fail(s, URDOS_TLS_REASON_CALLER, URDOS_TLS_ALERT_NONE);
        return 0u;
    }
    if (s->want == NULL || s->filled >= s->want_len) {
        return 0u;
    }
    if (s->peer.datagram && s->datagram_whole) {
        /* The datagram before is whole and not yet read: a step first. */
        return 0u;
    }
    n = s->want_len - s->filled;
    if (n > len) {
        n = len;
    }
    if (s->peer.datagram && n < len) {
        /*
         * A datagram longer than the library's room cannot be read whole: dropped at its end, as an invalid record is
         * (RFC 6347 clause 4.1.2.7), and every octet of it counted as taken.
         */
        s->datagram_cut = true;
        memcpy(s->want + s->filled, in, n);
        s->filled += n;
        return len;
    }
    memcpy(s->want + s->filled, in, n);
    s->filled += n;
    return n;
}

void urdos_tls_datagram_end(urdos_tls *tls)
{
    session *s;

    if (tls == NULL || !live(of(tls))) {
        return;
    }
    s = of(tls);
    if (!s->peer.datagram || s->filled == 0u || s->datagram_whole) {
        return;
    }
    if (s->datagram_cut) {
        mbedtls_platform_zeroize(s->want, s->filled);
        s->filled = 0u;
        s->datagram_cut = false;
        s->datagrams_dropped++;
        return;
    }
    s->datagram_whole = true;
}

bool urdos_tls_waits_datagram(const urdos_tls *tls)
{
    const session *s;

    if (tls == NULL || !live(of_const(tls))) {
        return false;
    }
    s = of_const(tls);
    return s->peer.datagram && s->want != NULL && !s->datagram_whole;
}

uint32_t urdos_tls_timer(const urdos_tls *tls)
{
    const session *s;

    if (tls == NULL || !live(of_const(tls))) {
        return 0u;
    }
    s = of_const(tls);
    return (s->phase == PHASE_HANDSHAKE && s->peer.datagram && !s->timer_expired) ? s->timer_ms : 0u;
}

void urdos_tls_expire(urdos_tls *tls)
{
    session *s;

    if (tls == NULL || !live(of(tls))) {
        return;
    }
    s = of(tls);
    if (s->peer.datagram && s->timer_ms != 0u) {
        s->timer_expired = true;
    }
}

size_t urdos_tls_record_left(const urdos_tls *tls)
{
    const session *s;

    if (tls == NULL || !live(of_const(tls))) {
        return 0u;
    }
    s = of_const(tls);
    return (s->phase == PHASE_OPEN || s->phase == PHASE_CLOSING) ? mbedtls_ssl_get_bytes_avail(&s->ssl) : 0u;
}

size_t urdos_tls_output_left(const urdos_tls *tls)
{
    const session *s;

    if (tls == NULL || !live(of_const(tls))) {
        return 0u;
    }
    s = of_const(tls);
    return output_waits(s) ? s->view_len - s->taken : 0u;
}

size_t urdos_tls_take_output(urdos_tls *tls, uint8_t *out, size_t cap)
{
    session *s;
    size_t n;

    if (tls == NULL || !live(of(tls)) || cap == 0u) {
        return 0u;
    }
    s = of(tls);
    if (!output_waits(s)) {
        return 0u;
    }
    if (out == NULL) {
        fail(s, URDOS_TLS_REASON_CALLER, URDOS_TLS_ALERT_NONE);
        return 0u;
    }
    n = s->view_len - s->taken;
    if (n > cap) {
        n = cap;
    }
    memcpy(out, s->view + s->taken, n);
    s->taken += n;
    if (s->phase == PHASE_CLOSING && s->close_sent && !output_waits(s)) {
        s->phase = PHASE_CLOSED;
    }
    return n;
}

size_t urdos_tls_write(urdos_tls *tls, const uint8_t *data, size_t len)
{
    session *s;
    int room;
    int ret;

    if (tls == NULL || !live(of(tls)) || len == 0u) {
        return 0u;
    }
    s = of(tls);
    if (s->phase != PHASE_OPEN || s->pending) {
        /* Before the session is open, or while a record waits to go out: nothing taken; take the output, then a step. */
        return 0u;
    }
    if (data == NULL) {
        fail(s, URDOS_TLS_REASON_CALLER, URDOS_TLS_ALERT_NONE);
        return 0u;
    }
    room = mbedtls_ssl_get_max_out_record_payload(&s->ssl);
    if (room <= 0) {
        library_failed(s, room < 0 ? room : MBEDTLS_ERR_SSL_INTERNAL_ERROR);
        return 0u;
    }
    if (len > (size_t)room) {
        if (s->peer.datagram) {
            /* A datagram's message is one record (RFC 7252 clause 9.1 for CoAP): never cut. */
            fail(s, URDOS_TLS_REASON_CALLER, URDOS_TLS_ALERT_NONE);
            return 0u;
        }
        len = (size_t)room;
    }
    /* One record of the caller's octets, ciphered in the library's output buffer: the send callback keeps it there. */
    ret = mbedtls_ssl_write(&s->ssl, data, len);
    if (ret == MBEDTLS_ERR_SSL_WANT_WRITE && s->pending) {
        return len;
    }
    if (ret >= 0) {
        return (size_t)ret;
    }
    library_failed(s, ret);
    return 0u;
}

size_t urdos_tls_read(urdos_tls *tls, uint8_t *data, size_t cap)
{
    session *s;
    size_t avail;
    int ret;

    if (tls == NULL || !live(of(tls)) || cap == 0u) {
        return 0u;
    }
    s = of(tls);
    if (s->phase != PHASE_OPEN && s->phase != PHASE_CLOSING) {
        return 0u;
    }
    avail = mbedtls_ssl_get_bytes_avail(&s->ssl);
    if (avail == 0u) {
        /* No record read and kept by a step: reading one is a step's work. */
        return 0u;
    }
    if (data == NULL) {
        fail(s, URDOS_TLS_REASON_CALLER, URDOS_TLS_ALERT_NONE);
        return 0u;
    }
    ret = mbedtls_ssl_read(&s->ssl, data, cap < avail ? cap : avail);
    return ret > 0 ? (size_t)ret : 0u;
}

void urdos_tls_close(urdos_tls *tls)
{
    session *s;

    if (tls == NULL || !live(of(tls))) {
        return;
    }
    s = of(tls);
    if (s->phase == PHASE_HANDSHAKE || s->phase == PHASE_OPEN) {
        if (!s->sent_any) {
            /* Nothing was sent: there is no connection to close. */
            s->phase = PHASE_CLOSED;
            return;
        }
        s->phase = PHASE_CLOSING;
    }
}

urdos_tls_reason urdos_tls_why(const urdos_tls *tls, uint8_t *alert, uint16_t *rule)
{
    const session *s;

    if (alert != NULL) {
        *alert = URDOS_TLS_ALERT_NONE;
    }
    if (rule != NULL) {
        *rule = 0u;
    }
    if (tls == NULL || !live(of_const(tls))) {
        return URDOS_TLS_REASON_CALLER;
    }
    s = of_const(tls);
    if (alert != NULL) {
        *alert = s->alert;
    }
    if (rule != NULL) {
        *rule = s->rule;
    }
    return (urdos_tls_reason)s->reason;
}

int urdos_tls_library_error(const urdos_tls *tls)
{
    if (tls == NULL || !live(of_const(tls))) {
        return 0;
    }
    return of_const(tls)->library_error;
}

void urdos_tls_figures_of(const urdos_tls *tls, urdos_tls_figures *figures)
{
    const session *s;

    memset(figures, 0, sizeof(*figures));
    if (tls == NULL || !live(of_const(tls))) {
        return;
    }
    s = of_const(tls);
    figures->steps = s->steps;
    figures->paused = s->paused;
    figures->fragment_agreed = s->fragment_agreed;
    if (s->ssl.MBEDTLS_PRIVATE(session_negotiate) != NULL || s->ssl.MBEDTLS_PRIVATE(session) != NULL) {
        int id = mbedtls_ssl_get_ciphersuite_id_from_ssl(&s->ssl);

        figures->suite = id > 0 ? (uint16_t)id : 0u;
    }
    if (figures->suite != 0u) {
        figures->version = (uint16_t)s->ssl.MBEDTLS_PRIVATE(tls_version);
    }
    figures->datagram = s->peer.datagram;
    figures->datagrams_dropped = s->datagrams_dropped;
    figures->cid_out = s->cid_out;
    figures->cid_used = s->cid_used;
    figures->resumed = s->resumed;
}

void urdos_tls_end(urdos_tls *tls)
{
    session *s;

    if (tls == NULL) {
        return;
    }
    s = of(tls);
    if (live(s)) {
        /* The library zeroes its keys, buffers and handshake secrets as it frees them. */
        mbedtls_ssl_free(&s->ssl);
        mbedtls_ssl_config_free(&s->conf);
    }
    urdos_wipe(tls, sizeof(*tls));
}
