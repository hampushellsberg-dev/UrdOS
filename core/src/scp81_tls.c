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
 * UrdOS: the TLS client in its PSK mode (urdos/scp81.h urdos_scp81_tls_ops), for SCP81 (GP
 * Amendment B v1.2 clause 3.3.2): TLS 1.2 with the PSK key exchange of RFC 4279 and the two
 * suites of Table 3-2 for TLS 1.2 (RFC 5487 clause 3.2), on the crypto library's client,
 * sans-IO as core/src/tls_client.c is: the receive callback leaves where the library wants
 * its next octets in the session and the caller's input is written there; the send callback
 * leaves the octets handed out in the library's buffer until the caller has taken them.
 *
 * What the PSK mode has besides the certificate mode: no certificate and no check (the PSK authenticates both sides,
 * RFC 4279 clause 2), the PSK Identity of the session's Security Parameters in the ClientKeyExchange (clause 2), and the
 * suite agreed, which sets the security level of clause 3.3.3.1.
 */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include <string.h>

#include "mbedtls/platform.h"
#include "mbedtls/platform_util.h"
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wundef"
#include "mbedtls/ssl.h"
#pragma GCC diagnostic pop
#include "psa/crypto.h"

#include "urdos/scp81.h"
#include "urdos/tls_alert.h"
#include "urdos/wipe.h"

/* The library's own flush (library/ssl_misc.h): the records already made handed to the send callback. */
int mbedtls_ssl_flush_output(mbedtls_ssl_context *ssl);

#define MAGIC 0x50534B31u

/*
 * Table 3-2's suites of TLS 1.3 "(operated in PSK mode)" and of TLS 1.2, the enciphering one first.
 * The library sends a suite only for a version it offers ("The TLS "Client Hello" handshake message
 * is allowed to present all the cipher suites supported by the implementation", clause 3.3.2).
 */
static const int suites[] = { MBEDTLS_TLS1_3_AES_128_GCM_SHA256, MBEDTLS_TLS1_3_AES_128_CCM_SHA256, MBEDTLS_TLS_PSK_WITH_AES_128_CBC_SHA256,
                              MBEDTLS_TLS_PSK_WITH_NULL_SHA256, 0 };
/* Table 3-1: b3 TLS 1.2, b4 TLS 1.3. */
#define I_TLS_1_2 0x04u
#define I_TLS_1_3 0x08u

typedef enum {
    PHASE_HANDSHAKE = 1,
    PHASE_OPEN,
    PHASE_CLOSING,
    PHASE_CLOSED,
    PHASE_FAILED
} phase;

typedef struct {
    uint32_t magic;
    uint8_t phase;
    uint8_t reason;
    uint8_t alert;
    bool close_sent;
    bool sent_any;
    bool pending;
    bool random_failed;
    urdos_tls_hooks hooks;
    unsigned char *want;
    size_t want_len;
    size_t filled;
    const unsigned char *view;
    size_t view_len;
    size_t taken;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
} session;

_Static_assert(sizeof(session) <= URDOS_TLS_SESSION_SIZE, "the session fits urdos_tls");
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

static int send_cb(void *context, const unsigned char *buf, size_t len)
{
    session *s = context;

    if (!s->pending) {
        s->sent_any = true;
        s->view = buf;
        s->view_len = len;
        s->taken = 0u;
        s->pending = true;
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    if (s->taken == 0u) {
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
            s->view = buf + n;
            s->view_len = len - n;
        }
        s->taken = 0u;
        return (int)n;
    }
}

static int recv_cb(void *context, unsigned char *buf, size_t len)
{
    session *s = context;

    if (s->filled != 0u) {
        size_t n = s->filled;

        if (buf != s->want || n > len) {
            return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
        }
        s->want = NULL;
        s->want_len = 0u;
        s->filled = 0u;
        return (int)n;
    }
    s->want = buf;
    s->want_len = len;
    return MBEDTLS_ERR_SSL_WANT_READ;
}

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

static bool output_waits(const session *s)
{
    return s->pending && s->taken < s->view_len;
}

static void fail(session *s, urdos_tls_reason reason)
{
    s->phase = PHASE_FAILED;
    s->reason = (uint8_t)reason;
}

static void library_failed(session *s, int ret)
{
    if (ret == MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE) {
        s->alert = s->ssl.MBEDTLS_PRIVATE(in_msg)[1];
        fail(s, URDOS_TLS_REASON_ALERT);
        return;
    }
    if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
        s->alert = URDOS_TLS_AD_CLOSE_NOTIFY;
        fail(s, URDOS_TLS_REASON_ALERT);
        return;
    }
    if (s->random_failed) {
        fail(s, URDOS_TLS_REASON_RANDOM);
        return;
    }
    if (ret == MBEDTLS_ERR_SSL_ALLOC_FAILED) {
        fail(s, URDOS_TLS_REASON_RESOURCES);
        return;
    }
    fail(s, URDOS_TLS_REASON_PROTOCOL);
}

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

static bool psk_begin(urdos_tls *tls, const urdos_scp81_psk *psk, const urdos_tls_hooks *hooks)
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
    /*
     * Clause 3.2.1: "a TLS "ClientHello" handshake message formatted as required by the highest TLS version
     * supported by the Security Domain", and a ServerHello of a version the domain does not support aborts the
     * handshake; of Table 3-1 the card builds TLS 1.2 and TLS 1.3, which the domain's "i" switches on each.
     */
    if (psk == NULL || hooks == NULL || hooks->random == NULL || psk->key == NULL || psk->key_len == 0u || psk->identity == NULL
        || psk->identity_len == 0u || (psk->versions & (I_TLS_1_2 | I_TLS_1_3)) == 0u) {
        fail(s, URDOS_TLS_REASON_CALLER);
        return true;
    }
    s->hooks = *hooks;
    ret = mbedtls_ssl_config_defaults(&s->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    /* TLS 1.3's key schedule and record protection are the PSA core's. */
    if (ret == 0 && (psk->versions & I_TLS_1_3) != 0u && psa_crypto_init() != PSA_SUCCESS) {
        ret = MBEDTLS_ERR_SSL_ALLOC_FAILED;
    }
    if (ret == 0) {
        bool tls13 = (psk->versions & I_TLS_1_3) != 0u;

        mbedtls_ssl_conf_min_tls_version(&s->conf, (psk->versions & I_TLS_1_2) != 0u ? MBEDTLS_SSL_VERSION_TLS1_2 : MBEDTLS_SSL_VERSION_TLS1_3);
        mbedtls_ssl_conf_max_tls_version(&s->conf, tls13 ? MBEDTLS_SSL_VERSION_TLS1_3 : MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_ciphersuites(&s->conf, suites);
        mbedtls_ssl_conf_rng(&s->conf, random_cb, s);
        /* TLS 1.3 in PSK mode: psk_ke (RFC 8446 clause 4.2.9), the external PSK and no key share. */
        mbedtls_ssl_conf_tls13_key_exchange_modes(&s->conf, MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK);
        /*
         * RFC 6066 clause 4: "The Remote Administration Server shall ... accept requests ... down to
         * 512 bytes" (clause 3.3.2). With TLS 1.3 offered the library sends no max_fragment_length
         * it can take back: record_size_limit of RFC 8449 says the card's input instead.
         */
        ret = mbedtls_ssl_conf_max_frag_len(&s->conf, tls13 ? MBEDTLS_SSL_MAX_FRAG_LEN_NONE
                                                      : (psk->max_fragment == 1u ? MBEDTLS_SSL_MAX_FRAG_LEN_512 : MBEDTLS_SSL_MAX_FRAG_LEN_1024));
        mbedtls_ssl_conf_extended_master_secret(&s->conf, MBEDTLS_SSL_EXTENDED_MS_ENABLED);
#if defined(MBEDTLS_SSL_SESSION_TICKETS)
        /* MBEDTLS_SSL_SESSION_TICKETS is on for the IPAe's DTLS: SCP81's ClientHello offers no SessionTicket. */
        mbedtls_ssl_conf_session_tickets(&s->conf, MBEDTLS_SSL_SESSION_TICKETS_DISABLED);
#endif
    }
    if (ret == 0) {
        ret = mbedtls_ssl_conf_psk(&s->conf, psk->key, psk->key_len, psk->identity, psk->identity_len);
    }
    if (ret == 0) {
        ret = mbedtls_ssl_setup(&s->ssl, &s->conf);
    }
    if (ret != 0) {
        fail(s, ret == MBEDTLS_ERR_SSL_ALLOC_FAILED ? URDOS_TLS_REASON_RESOURCES : URDOS_TLS_REASON_CALLER);
        return false;
    }
    mbedtls_ssl_set_bio(&s->ssl, s, send_cb, recv_cb, NULL);
    return true;
}

static urdos_tls_state psk_step(urdos_tls *tls)
{
    session *s;
    int ret;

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
    if (s->pending) {
        ret = mbedtls_ssl_flush_output(&s->ssl);
        if (ret != 0 && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
            library_failed(s, ret);
            return URDOS_TLS_FAILED;
        }
        if (s->phase == PHASE_CLOSING && s->close_sent && !s->pending) {
            s->phase = PHASE_CLOSED;
            return URDOS_TLS_CLOSED;
        }
    }
    if (s->phase == PHASE_HANDSHAKE) {
        ret = mbedtls_ssl_handshake_step(&s->ssl);
        if (ret == 0) {
            if (mbedtls_ssl_is_handshake_over(&s->ssl)) {
                s->phase = PHASE_OPEN;
                return told(s, URDOS_TLS_OPEN);
            }
            return told(s, URDOS_TLS_WANT_STEP);
        }
        if (ret == MBEDTLS_ERR_SSL_WANT_READ) {
            return told(s, URDOS_TLS_WANT_INPUT);
        }
        if (ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            return told(s, URDOS_TLS_WANT_OUTPUT);
        }
        library_failed(s, ret);
        return URDOS_TLS_FAILED;
    }
    if (s->phase == PHASE_OPEN) {
        unsigned char none = 0u;

        if (mbedtls_ssl_get_bytes_avail(&s->ssl) != 0u) {
            return URDOS_TLS_OPEN;
        }
        ret = mbedtls_ssl_read(&s->ssl, &none, 0u);
        if (ret >= 0 || ret == MBEDTLS_ERR_SSL_WANT_READ) {
            return told(s, URDOS_TLS_OPEN);
        }
        if (ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            return told(s, URDOS_TLS_WANT_OUTPUT);
        }
        if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
            /* RFC 5246 clause 7.2.1: the other party responds with a close_notify of its own. */
            s->phase = PHASE_CLOSING;
            return URDOS_TLS_WANT_STEP;
        }
        library_failed(s, ret);
        return URDOS_TLS_FAILED;
    }
    if (!s->close_sent) {
        s->close_sent = true;
        (void)mbedtls_ssl_send_alert_message(&s->ssl, MBEDTLS_SSL_ALERT_LEVEL_WARNING, MBEDTLS_SSL_ALERT_MSG_CLOSE_NOTIFY);
        if (output_waits(s)) {
            return URDOS_TLS_WANT_OUTPUT;
        }
    }
    s->phase = PHASE_CLOSED;
    return URDOS_TLS_CLOSED;
}

static size_t psk_put_input(urdos_tls *tls, const uint8_t *in, size_t len)
{
    session *s;
    size_t n;

    if (tls == NULL || !live(of(tls)) || len == 0u || in == NULL) {
        return 0u;
    }
    s = of(tls);
    if ((s->phase != PHASE_HANDSHAKE && s->phase != PHASE_OPEN) || s->want == NULL || s->filled >= s->want_len) {
        return 0u;
    }
    n = s->want_len - s->filled;
    if (n > len) {
        n = len;
    }
    memcpy(s->want + s->filled, in, n);
    s->filled += n;
    return n;
}

static size_t psk_take_output(urdos_tls *tls, uint8_t *out, size_t cap)
{
    session *s;
    size_t n;

    if (tls == NULL || !live(of(tls)) || cap == 0u || out == NULL) {
        return 0u;
    }
    s = of(tls);
    if (!output_waits(s)) {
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

static size_t psk_write(urdos_tls *tls, const uint8_t *data, size_t len)
{
    session *s;
    int room;
    int ret;

    if (tls == NULL || !live(of(tls)) || len == 0u || data == NULL) {
        return 0u;
    }
    s = of(tls);
    if (s->phase != PHASE_OPEN || s->pending) {
        return 0u;
    }
    room = mbedtls_ssl_get_max_out_record_payload(&s->ssl);
    if (room <= 0) {
        library_failed(s, room < 0 ? room : MBEDTLS_ERR_SSL_INTERNAL_ERROR);
        return 0u;
    }
    if (len > (size_t)room) {
        len = (size_t)room;
    }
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

static size_t psk_read(urdos_tls *tls, uint8_t *data, size_t cap)
{
    session *s;
    size_t avail;
    int ret;

    if (tls == NULL || !live(of(tls)) || cap == 0u || data == NULL) {
        return 0u;
    }
    s = of(tls);
    if (s->phase != PHASE_OPEN && s->phase != PHASE_CLOSING) {
        return 0u;
    }
    avail = mbedtls_ssl_get_bytes_avail(&s->ssl);
    if (avail == 0u) {
        return 0u;
    }
    ret = mbedtls_ssl_read(&s->ssl, data, cap < avail ? cap : avail);
    return ret > 0 ? (size_t)ret : 0u;
}

static void psk_close(urdos_tls *tls)
{
    session *s;

    if (tls == NULL || !live(of(tls))) {
        return;
    }
    s = of(tls);
    if (s->phase == PHASE_HANDSHAKE || s->phase == PHASE_OPEN) {
        s->phase = s->sent_any ? PHASE_CLOSING : PHASE_CLOSED;
    }
}

static urdos_tls_reason psk_why(const urdos_tls *tls, uint8_t *alert, uint16_t *rule)
{
    if (alert != NULL) {
        *alert = URDOS_TLS_ALERT_NONE;
    }
    if (rule != NULL) {
        *rule = 0u;
    }
    if (tls == NULL || !live(of_const(tls))) {
        return URDOS_TLS_REASON_CALLER;
    }
    if (alert != NULL) {
        *alert = of_const(tls)->alert;
    }
    return (urdos_tls_reason)of_const(tls)->reason;
}

static uint16_t psk_suite(const urdos_tls *tls)
{
    const session *s;
    int id;

    if (tls == NULL || !live(of_const(tls)) || of_const(tls)->phase != PHASE_OPEN) {
        return 0u;
    }
    s = of_const(tls);
    id = mbedtls_ssl_get_ciphersuite_id_from_ssl(&s->ssl);
    return id > 0 ? (uint16_t)id : 0u;
}

static void psk_end(urdos_tls *tls)
{
    session *s;

    if (tls == NULL) {
        return;
    }
    s = of(tls);
    if (live(s)) {
        /* The library zeroes the PSK, the keys and the buffers as it frees them. */
        mbedtls_ssl_free(&s->ssl);
        mbedtls_ssl_config_free(&s->conf);
    }
    urdos_wipe(tls, sizeof(*tls));
}

const urdos_scp81_tls_ops urdos_scp81_tls_psk = {
    psk_begin, psk_step, psk_put_input, psk_take_output, psk_write, psk_read, psk_close, psk_why, psk_suite, psk_end,
};

const urdos_scp81_tls_ops *urdos_scp81_tls = &urdos_scp81_tls_psk;
