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
 * UrdOS: the Smartcard Web Server's HTTPS channel (OMA SCWS V1.2.1 clause 8.1: "The HTTP over TLS BIP channel shall be
 * opened to listen on TCP port 4116"), beside the HTTP channel of core/src/scws_local.c in the same toolkit
 * application: OPEN CHANNEL in UICC Server Mode (TS 102 223 v18.3 clause 6.4.27.5) while the configuration has https
 * on (clause 14.1.6.1) and the profile's SCWS has a device certificate that holds to the WAP profile (clause 12.1.2.2,
 * core/src/scws_cert.c) for its private key; for each connection the card's TLS layer as server (core/src/sc484_tls.c:
 * TLS 1.2 alone.0 to 1.2 with URDOS_SCWS_TLS_LEGACY; the public key suites of clause 12.1.2.1, records of 2^14 by
 * default, clause 12.1.3), the request read from the TLS application data, served as the HTTP channel serves (the
 * call's way URDOS_SCWS_VIA_HTTPS, so that a protection set of https takes it, clause 11), the response in records,
 * close_notify, and the channel closed back to LISTEN. The two channels serve one request at a time
 * (urdos_scws_local.busy): a request of the other waits in the terminal's buffer. The key pair is read for each
 * connection and wiped after it (clause 12.1.2: "SHALL allow the usage of these keys only to the TLS implementation").
 */
#include "urdos/scws.h"

#include <string.h>

#include "internal.h"
#include "urdos/bip.h"
#include "urdos/cat.h"
#include "urdos/toolkit.h"
#include "urdos/wipe.h"

typedef enum {
    H_IDLE = 0,
    H_OPEN,
    H_OPENING,
    H_LISTEN,
    H_RECEIVE,
    H_RECEIVING,
    H_SEND,
    H_SENDING,
    H_BACK,
    H_BACKING,
    H_STOP,
    H_STOPPING
} https_step;

static bool none_read(struct urdos_card *card, uint8_t slot, urdos_scws_credential *out)
{
    (void)card;
    (void)slot;
    (void)out;
    return false;
}

const urdos_scws_credentials urdos_scws_no_credentials = { none_read, NULL };
const urdos_scws_credentials *urdos_scws_credential_source = &urdos_scws_no_credentials;

static urdos_scws_local *local_of(urdos_card *card)
{
    return card->scws_local;
}

static urdos_scws_https *of(urdos_card *card)
{
    return &card->scws_local->https;
}

void urdos_scws_https_start(urdos_card *card)
{
    of(card)->step = H_OPEN;
}

/* Whether the enabled profile's SCWS has https on (clause 14.1.6.1). */
static bool https_on(urdos_card *card)
{
    urdos_scws s;
    urdos_scws_store store;
    urdos_scws_config c;

    return urdos_scws_card_read(card, &s, &store) && urdos_scws_config_get(&s, &c) && c.https;
}

#if URDOS_SCWS_HTTPS

/* The credential of the enabled profile's SCWS read and held to the profile and to its key; wiped when it does not hold. */
static bool credential(urdos_card *card)
{
    urdos_scws_https *h = of(card);
    urdos_scws s;
    urdos_scws_store store;
    urdos_scws_cert_view view;
    urdos_scws_credential *c = &h->credential;

    memset(c, 0, sizeof(*c));
    h->verdict = (uint8_t)URDOS_SCWS_CERT_DER;
    if (urdos_scws_credential_source == NULL || urdos_scws_credential_source->read == NULL || !urdos_scws_card_read(card, &s, &store) ||
        !urdos_scws_credential_source->read(card, s.slot, c) || c->certificate_len > sizeof(c->certificate) || c->half == 0u ||
        c->half > URDOS_SCWS_RSA_HALF_MAX) {
        urdos_wipe(c, sizeof(*c));
        return false;
    }
    h->verdict = (uint8_t)urdos_scws_cert_check(c->certificate, c->certificate_len, &view);
    if (h->verdict == URDOS_SCWS_CERT_OK) {
        urdos_scws_key_match m = urdos_scws_cert_matches(&view, c->p, c->q, c->half);

        h->verdict = (uint8_t)((m == URDOS_SCWS_KEY_MATCH) ? URDOS_SCWS_CERT_OK
                               : (m == URDOS_SCWS_KEY_NOT_LOOKED) ? URDOS_SCWS_CERT_NOT_LOOKED : URDOS_SCWS_CERT_NO_MATCH);
    }
    if (h->verdict != URDOS_SCWS_CERT_OK) {
        urdos_wipe(c, sizeof(*c));
        return false;
    }
    h->rsa.certificate = c->certificate;
    h->rsa.certificate_len = c->certificate_len;
    h->rsa.key.p = c->p;
    h->rsa.key.q = c->q;
    h->rsa.key.pq = c->pq;
    h->rsa.key.dp = c->dp;
    h->rsa.key.dq = c->dq;
    h->rsa.key.half = c->half;
    /* What a kept session was made under (D20): a new certificate makes the next connection a full handshake. */
    if (!urdos_sha256(c->certificate, c->certificate_len, h->cert_digest)) {
        urdos_wipe(c, sizeof(*c));
        memset(&h->rsa, 0, sizeof(h->rsa));
        return false;
    }
    return true;
}

/* Whether the source gives PSK keys (clause 12.1). */
static bool psk_source(void)
{
    return urdos_scws_credential_source != NULL && urdos_scws_credential_source->psk != NULL;
}

/* The layer's PSK lookup on the source's, for the enabled profile's SCWS. The key is at most URDOS_TLS11_PSK_MAX octets. */
static bool https_psk(void *context, const uint8_t *identity, uint16_t identity_len, uint8_t *key, uint8_t *key_len, bool *weak)
{
    urdos_card *card = context;
    urdos_scws s;
    urdos_scws_store store;

    *weak = false;
    return psk_source() && urdos_scws_card_read(card, &s, &store) &&
           urdos_scws_credential_source->psk(card, s.slot, identity, identity_len, key, key_len);
}

/* The card's random numbers for the TLS session, in a transaction of their own on a platform (as SCP81's and the IPAe's). */
static bool https_random(void *context, uint8_t *out, size_t len)
{
    urdos_card *card = context;
    bool seeded;
    bool ok;

    if (card->random.seeded || card->platform == NULL) {
        return urdos_card_random(card, out, len) == URDOS_SW_OK;
    }
    if (!urdos_card_own_begin(card, &seeded)) {
        return false;
    }
    ok = urdos_card_random(card, out, len) == URDOS_SW_OK;
    if (!urdos_card_own_commit(card, seeded, ok)) {
        urdos_wipe(out, len);
        return false;
    }
    return true;
}

/* The connection's end: the TLS session, the key pair and what the request left wiped; the buffers free for the other. */
static void connection_ends(urdos_card *card)
{
    urdos_scws_https *h = of(card);
    urdos_scws_local *l = local_of(card);

    if (h->tls_begun) {
        urdos_tls11_session k;

        if (h->tls.resumed && (h->tls.state == URDOS_TLS11_OPEN || h->tls.state == URDOS_TLS11_CLOSED)) {
            h->resumed++;
        }
        /*
         * Clause 12.1.4: "The SCWS SHOULD support the session resume". Kept when the layer can resume it (no fatal alert:
         * "Servers and clients MUST forget any session-identifiers, keys, and secrets associated with a failed
         * connection", RFC 5246 clause 7.2.2); in TLS 1.0 also only after the card's close_notify, since "The session
         * becomes unresumable if any connection is terminated without proper close_notify messages" (RFC 2246 clause
         * 7.2.1), which RFC 4346 clause 7.2.1 "no longer requires" for 1.1 and 1.2.
         */
        if (urdos_tls11_session_get(&h->tls, &k) && (h->tls.version != URDOS_TLS11_VERSION_1_0 || h->tls.state == URDOS_TLS11_CLOSED)) {
            h->resume = k;
        } else {
            urdos_wipe(&h->resume, sizeof(h->resume));
        }
        urdos_wipe(&k, sizeof(k));
        urdos_tls11_wipe(&h->tls);
    }
    urdos_wipe(&h->credential, sizeof(h->credential));
    memset(&h->rsa, 0, sizeof(h->rsa));
    h->tls_begun = false;
    h->responding = false;
    h->answered = false;
    h->chunk_len = 0u;
    if (l->busy == 2u) {
        urdos_wipe(l->in, sizeof(l->in));
        l->in_len = 0u;
        l->out_len = 0u;
        l->out_at = 0u;
        l->body_left = 0u;
        l->busy = 0u;
    }
}

static bool begin_tls(urdos_card *card)
{
    urdos_scws_https *h = of(card);
    urdos_tls11_config c;
    urdos_scws s;
    urdos_scws_store store;
    bool rsa_ok;
    bool psk_ok = psk_source();

    if (!urdos_scws_card_read(card, &s, &store)) {
        return false;
    }
    rsa_ok = credential(card);
    if (!rsa_ok) {
        memset(h->cert_digest, 0, sizeof(h->cert_digest));
    }
    /* A source of PSK keys alone serves the PSK suites; one of neither serves nothing. */
    if (!rsa_ok && !psk_ok) {
        return false;
    }
    memset(&c, 0, sizeof(c));
    c.server = true;
    c.suites = (uint8_t)(psk_ok ? URDOS_SCWS_SERVER_SUITES : URDOS_SCWS_PK_SUITES);
    c.psk = psk_ok ? https_psk : NULL;
    c.version_min = URDOS_SCWS_TLS_VERSION_MIN; /* TLS 1.2 alone unless URDOS_SCWS_TLS_LEGACY */
    c.version_max = URDOS_TLS11_VERSION_1_2;
    c.fragment_default = URDOS_TLS11_FRAGMENT_LARGE;
    c.buffer = h->buffer;
    c.buffer_len = (uint16_t)sizeof(h->buffer);
    c.random = https_random;
    c.context = card;
    c.rsa = rsa_ok ? &h->rsa : NULL;
    /* A kept session is offered for resumption when the profile and the certificate are the ones it was made under. */
    if (h->resume.id_len != 0u && h->resume_slot == s.slot && memcmp(h->resume_cert, h->cert_digest, sizeof(h->cert_digest)) == 0) {
        h->tls_begun = urdos_tls11_resume_session(&h->tls, &h->resume, &c);
    } else {
        urdos_wipe(&h->resume, sizeof(h->resume));
        h->resume_slot = s.slot;
        memcpy(h->resume_cert, h->cert_digest, sizeof(h->cert_digest));
        h->tls_begun = urdos_tls11_start(&h->tls, &c);
    }
    return h->tls_begun;
}

/* The application data that came, into the request's buffer; a request larger than it is answered 413. */
static void read_request(urdos_card *card)
{
    urdos_scws_https *h = of(card);
    urdos_scws_local *l = local_of(card);
    urdos_scws_request rq;
    size_t body = 0u;
    urdos_scws_read r;

    if (h->responding) {
        return;
    }
    l->in_len = (uint16_t)(l->in_len + urdos_tls11_receive(&h->tls, &l->in[l->in_len], sizeof(l->in) - l->in_len));
    r = urdos_scws_local_whole(l, &rq, &body);
    if (r == URDOS_SCWS_READ_MORE && l->in_len < sizeof(l->in)) {
        return;
    }
    if (r == URDOS_SCWS_READ_MORE) {
        l->out_len = (uint16_t)urdos_scws_status_only((urdos_scws_read_request(l->in, l->in_len, &rq) == URDOS_SCWS_READ_MORE) ? 414u : 413u,
                                                      l->out, sizeof(l->out));
        l->out_at = 0u;
        l->body_left = 0u;
        urdos_wipe(l->in, sizeof(l->in));
        l->in_len = 0u;
    } else {
        urdos_scws_local_serve(card, URDOS_SCWS_VIA_HTTPS);
        h->requests++;
    }
    h->responding = true;
}

/* The response into records while the layer's output has room: the head, then the page's body from the store. */
static void write_response(urdos_card *card)
{
    urdos_scws_https *h = of(card);
    urdos_scws_local *l = local_of(card);
    unsigned guard;

    for (guard = 0u; guard < 32u && !h->answered; guard++) {
        if (l->out_at < l->out_len) {
            uint16_t n = (uint16_t)(l->out_len - l->out_at);

            n = (n > URDOS_TLS11_FRAGMENT_MAX) ? (uint16_t)URDOS_TLS11_FRAGMENT_MAX : n;
            if (!urdos_tls11_send(&h->tls, &l->out[l->out_at], n)) {
                return;
            }
            l->out_at = (uint16_t)(l->out_at + n);
        } else if (l->body_left != 0u) {
            uint8_t chunk[256];
            uint32_t n = (l->body_left > sizeof(chunk)) ? (uint32_t)sizeof(chunk) : l->body_left;
            urdos_scws s;
            urdos_scws_store store;

            if (!urdos_scws_card_read(card, &s, &store) || !store.read(store.context, l->body_at, chunk, n)) {
                /* The page cannot be read: the response ends short (its Content-Length shows it to the client). */
                l->body_left = 0u;
                continue;
            }
            if (!urdos_tls11_send(&h->tls, chunk, n)) {
                urdos_wipe(chunk, sizeof(chunk));
                return;
            }
            urdos_wipe(chunk, sizeof(chunk));
            l->body_at += n;
            l->body_left -= n;
        } else {
            /* No persistent connection (clause 9.5.2): close_notify after the response (RFC 4346 clause 7.2.1). */
            h->answered = true;
            (void)urdos_tls11_close(&h->tls);
        }
    }
}

/* What comes next after an outcome: send what TLS has, serve, read more, or end the connection. */
static void progress(urdos_card *card)
{
    urdos_scws_https *h = of(card);

    if (!h->tls_begun) {
        h->step = H_BACK;
        return;
    }
    if (h->tls.state == URDOS_TLS11_OPEN) {
        read_request(card);
        if (h->responding) {
            write_response(card);
        }
    }
    if (h->tls.out_len != 0u) {
        h->step = H_SEND;
        return;
    }
    if (h->tls.state == URDOS_TLS11_FAILED || h->tls.state == URDOS_TLS11_CLOSED) {
        h->step = H_BACK;
        return;
    }
    h->step = (h->available != 0u) ? H_RECEIVE : H_LISTEN;
}

void urdos_scws_https_run(urdos_card *card)
{
    urdos_scws_https *h = of(card);
    urdos_scws_local *l = local_of(card);

    switch ((https_step)h->step) {
    case H_OPEN: {
        urdos_bip_open r;
        bool ok;

        if (!https_on(card)) {
            return;
        }
        /* The credential is held to the profile before the channel is opened, and not kept between connections. */
        ok = credential(card);
        urdos_wipe(&h->credential, sizeof(h->credential));
        memset(&h->rsa, 0, sizeof(h->rsa));
        /* No room to look (NOT_LOOKED) is not a refusal: the next turn looks again. */
        if (!ok && h->verdict == URDOS_SCWS_CERT_NOT_LOOKED) {
            return;
        }
        /* The PSK suites alone open the channel too. */
        if (!ok && !psk_source()) {
            h->step = H_IDLE;
            return;
        }
        memset(&r, 0, sizeof(r));
        r.kind = (uint8_t)URDOS_BIP_UICC_SERVER;
        r.buffer = URDOS_SCWS_LOCAL_BUFFER;
        r.has_transport = true;
        r.transport = URDOS_BIP_TRANSPORT_TCP_SERVER;
        r.port = URDOS_SCWS_PORT_HTTPS;
        if (urdos_bip_open_channel(card, URDOS_SCWS_OWNER, &r)) {
            l->https_pending = true;
            h->step = H_OPENING;
        } else {
            h->step = H_IDLE;
        }
        return;
    }
    case H_LISTEN:
        if (h->tls_begun || l->busy == 2u) {
            if (h->available != 0u) {
                h->step = H_RECEIVE;
                urdos_scws_https_run(card);
            }
            return;
        }
        if (!https_on(card)) {
            h->step = H_STOP;
            urdos_scws_https_run(card);
            return;
        }
        if (h->available != 0u && l->busy == 0u) {
            l->busy = 2u;
            h->step = H_RECEIVE;
            urdos_scws_https_run(card);
        }
        return;
    case H_RECEIVE:
        if (urdos_cat_receive_data(card, URDOS_SCWS_OWNER, h->channel,
                                   (h->available > URDOS_SCWS_LOCAL_SEND) ? (uint8_t)URDOS_SCWS_LOCAL_SEND : h->available)) {
            l->https_pending = true;
            h->step = H_RECEIVING;
        }
        return;
    case H_SEND:
        if (h->chunk_len == 0u) {
            h->chunk_len = (uint16_t)urdos_tls11_pull(&h->tls, h->chunk, sizeof(h->chunk));
        }
        if (h->chunk_len != 0u && urdos_cat_send_data(card, URDOS_SCWS_OWNER, h->channel, h->chunk, h->chunk_len)) {
            l->https_pending = true;
            h->step = H_SENDING;
        }
        return;
    case H_BACK:
        if (urdos_bip_close_channel(card, URDOS_SCWS_OWNER, h->channel, URDOS_BIP_CLOSE_TO_LISTEN, NULL)) {
            l->https_pending = true;
            h->step = H_BACKING;
        }
        return;
    case H_STOP:
        if (urdos_bip_close_channel(card, URDOS_SCWS_OWNER, h->channel, 0x00u, NULL)) {
            l->https_pending = true;
            h->step = H_STOPPING;
        }
        return;
    default:
        return;
    }
}

void urdos_scws_https_outcome(urdos_card *card, const uint8_t *response, uint16_t len)
{
    urdos_scws_https *h = of(card);
    const urdos_proactive_outcome *o = &card->proactive.outcome;
    bool performed = o->kind == URDOS_OUTCOME_ANSWERED && o->has_result && urdos_cat_result_class_of(o->general) == URDOS_CAT_RESULT_PERFORMED;
    const uint8_t *v = NULL;
    uint16_t vl = 0u;

    switch ((https_step)h->step) {
    case H_OPENING:
        if (performed && response != NULL && urdos_cat_object_defined(response, len, URDOS_CAT_TAG_CHANNEL_STATUS, &v, &vl) && vl >= 1u &&
            (v[0] & 0x07u) != 0u) {
            h->channel = (uint8_t)(v[0] & 0x07u);
            h->listening = true;
            urdos_scws_channel_record(card, h->channel, true, v[0], (vl >= 2u) ? v[1] : 0u);
            h->step = H_LISTEN;
        } else {
            h->step = H_IDLE;
        }
        return;
    case H_RECEIVING: {
        size_t at = 0u;
        unsigned guard;

        if (!performed || response == NULL || !urdos_cat_object(response, len, URDOS_CAT_TAG_CHANNEL_DATA, &v, &vl)) {
            h->step = H_BACK;
            return;
        }
        h->available = 0u;
        {
            const uint8_t *dl = NULL;
            uint16_t dll = 0u;

            if (urdos_cat_object_defined(response, len, URDOS_CAT_TAG_CHANNEL_DATA_LENGTH, &dl, &dll) && dll == 1u) {
                h->available = dl[0];
            }
        }
        if (!h->tls_begun && !begin_tls(card)) {
            h->step = H_BACK;
            return;
        }
        /* Every octet into the layer; an application record that waits there is read into the request between. */
        for (guard = 0u; at < vl && guard < 64u && h->tls.state != URDOS_TLS11_FAILED; guard++) {
            at += urdos_tls11_take(&h->tls, &v[at], vl - at);
            if (at < vl) {
                read_request(card);
                if (h->responding) {
                    /* The request is whole or refused: what else the client sends is not read. */
                    break;
                }
            }
        }
        progress(card);
        return;
    }
    case H_SENDING:
        if (!performed) {
            h->step = H_BACK;
            return;
        }
        h->chunk_len = 0u;
        progress(card);
        return;
    case H_BACKING:
        connection_ends(card);
        h->available = 0u;
        /* Refused, the channel is given up and a new one opened at the next turn (as on "TCP in CLOSED state"). */
        h->step = performed ? H_LISTEN : H_OPEN;
        if (!performed) {
            urdos_scws_channel_record(card, h->channel, false, 0u, 0u);
            h->channel = 0u;
            h->listening = false;
        }
        return;
    case H_STOPPING:
        connection_ends(card);
        /* https went off: no session of it is kept for a later channel. */
        urdos_wipe(&h->resume, sizeof(h->resume));
        urdos_scws_channel_record(card, h->channel, false, 0u, 0u);
        h->channel = 0u;
        h->listening = false;
        h->step = H_OPEN;
        return;
    default:
        return;
    }
}

#else

/* A build without the HTTPS channel (URDOS_SCWS_HTTPS 0): it never opens. */
void urdos_scws_https_run(urdos_card *card)
{
    (void)card;
    (void)https_on;
}

void urdos_scws_https_outcome(urdos_card *card, const uint8_t *response, uint16_t len)
{
    (void)card;
    (void)response;
    (void)len;
}

static void connection_ends(urdos_card *card)
{
    (void)card;
}

#endif

bool urdos_scws_https_event(urdos_card *card, uint8_t event, const uint8_t *objects, uint16_t len)
{
    urdos_scws_https *h = of(card);
    uint8_t channel = 0u;
    uint8_t value = 0u;
    uint8_t further = 0u;

    if (h->channel == 0u) {
        return false;
    }
    if (event == URDOS_CAT_EVENT_DATA_AVAILABLE && urdos_bip_read_data_available(objects, len, &channel, &value) && channel == h->channel) {
        h->available = value;
        return true;
    }
    if (event == URDOS_CAT_EVENT_CHANNEL_STATUS && urdos_bip_read_channel_status(objects, len, &channel, &value, &further) &&
        channel == h->channel) {
        uint8_t tcp = urdos_bip_status_tcp_state(value);

        if (tcp == URDOS_BIP_TCP_LISTEN && (h->step == H_LISTEN || h->step == H_RECEIVE || h->step == H_SEND || h->step == H_BACK)) {
            /* The client went: its connection ends here. */
            connection_ends(card);
            h->available = 0u;
            h->step = H_LISTEN;
        } else if (tcp == URDOS_BIP_TCP_CLOSED &&
                   (h->step == H_LISTEN || h->step == H_RECEIVE || h->step == H_SEND || h->step == H_BACK)) {
            /* "TCP in CLOSED state" (TS 102 223 v18.3 clause 8.56): the channel is gone, a new one at the next turn. */
            connection_ends(card);
            urdos_scws_channel_record(card, h->channel, false, 0u, 0u);
            h->channel = 0u;
            h->listening = false;
            h->available = 0u;
            h->step = H_OPEN;
        }
        return true;
    }
    return false;
}
