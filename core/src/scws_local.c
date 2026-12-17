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
 * UrdOS: the Smartcard Web Server's local transport (OMA SCWS V1.2.1 clause 8.1; urdos/scws.h): a toolkit application of
 * the build that opens the HTTP BIP channel "related to UICC server mode" on TCP port 3516 (TS 102 223 v18.3 clause
 * 6.4.27.5), reads each request of the terminal's HTTP application with RECEIVE DATA (6.4.29) as Data available events
 * (7.5.10) announce it, answers it with SEND DATA (6.4.30), and then closes the channel back to "TCP in LISTEN state"
 * (6.4.28, qualifier bit 1) for the next client: the server keeps no persistent connection and says "Connection: close"
 * (clause 9.5.2). The configuration's "http=off" closes the channel and stops listening (clause 14.1.6.1).
 */
#include "urdos/scws.h"

#include <string.h>

#include "internal.h"
#include "urdos/bip.h"
#include "urdos/cat.h"
#include "urdos/toolkit.h"
#include "urdos/wipe.h"

typedef enum {
    L_IDLE = 0,
    L_OPEN,       /* OPEN CHANNEL due */
    L_OPENING,
    L_LISTEN,     /* listening, or a request half read with nothing waiting */
    L_RECEIVE,    /* RECEIVE DATA due */
    L_RECEIVING,
    L_SEND,       /* SEND DATA due */
    L_SENDING,
    L_BACK,       /* CLOSE CHANNEL back to LISTEN due */
    L_BACKING,
    L_STOP,       /* CLOSE CHANNEL for good due (http=off) */
    L_STOPPING
} local_step;

static urdos_scws_local *of(urdos_card *card) { return card->scws_local; }

void urdos_scws_local_attach(urdos_card *card, urdos_scws_local *place)
{
    if (place != NULL) {
        urdos_wipe(place, sizeof(*place));
    }
    card->scws_local = place;
}

const char *urdos_scws_local_refused(const urdos_card *card)
{
    return (card->scws_local == NULL) ? URDOS_SCWS_LOCAL_NO_MEMORY : NULL;
}

/* Without its memory the server is not active: no event of its list reaches local_event. */
static bool local_active(const urdos_card *card)
{
    return urdos_scws_local_refused(card) == NULL;
}

void urdos_scws_local_clear(urdos_card *card)
{
    urdos_wipe(of(card), sizeof(urdos_scws_local));
}

/* Whether the enabled profile's SCWS has http on (clause 14.1.6.1); false without one. */
static bool http_on(urdos_card *card)
{
    urdos_scws s;
    urdos_scws_store store;
    urdos_scws_config c;
    /* A read: no file is made for it and no transaction is opened (a store without the file reads the defaults). */
    return urdos_scws_card_read(card, &s, &store) && urdos_scws_config_get(&s, &c) && c.http;
}

/* The request in `in` is whole: its head read and its body there (Content-Length or the last chunk). */
urdos_scws_read urdos_scws_local_whole(const urdos_scws_local *l, urdos_scws_request *rq, size_t *body_len)
{
    urdos_scws_read r = urdos_scws_read_request(l->in, l->in_len, rq);
    *body_len = 0;
    if (r != URDOS_SCWS_READ_OK) {
        return r;
    }
    if (rq->chunked) {
        size_t used, n;
        /* Measured only: the data is joined in place when the request is served. */
        urdos_scws_read c = urdos_scws_chunked(&l->in[rq->head_len], l->in_len - rq->head_len, NULL, 0u, &used, &n);
        return (c == URDOS_SCWS_READ_MORE && l->in_len == sizeof(l->in)) ? URDOS_SCWS_READ_LARGE : c;
    }
    *body_len = rq->has_length ? rq->content_length : 0u;
    if (*body_len > (size_t)(l->in_len - rq->head_len)) {
        return (rq->head_len + *body_len > sizeof(l->in)) ? URDOS_SCWS_READ_LARGE : URDOS_SCWS_READ_MORE;
    }
    return URDOS_SCWS_READ_OK;
}

/* The request served into `out` (the page's body named for streaming), in a transaction of its own. */
void urdos_scws_local_serve(urdos_card *card, urdos_scws_via via)
{
    urdos_scws_local *l = of(card);
    urdos_scws_request rq;
    size_t body_len = 0;
    urdos_scws_read r = urdos_scws_local_whole(l, &rq, &body_len);
    urdos_scws_response rsp = { l->out, sizeof(l->out), 0u, false, true, 0u, 0u };
    uint16_t status = 0u;

    if (r == URDOS_SCWS_READ_OK && rq.chunked) {
        size_t used;
        r = urdos_scws_chunked(&l->in[rq.head_len], l->in_len - rq.head_len, &l->in[rq.head_len], l->in_len - rq.head_len, &used, &body_len);
    }
    status = (uint16_t)((r == URDOS_SCWS_READ_OK) ? 0u : (r == URDOS_SCWS_READ_LONG_URI) ? 414u : (r == URDOS_SCWS_READ_VERSION) ? 505u
           : (r == URDOS_SCWS_READ_LENGTH) ? 411u : (r == URDOS_SCWS_READ_LARGE) ? 413u : 400u);
    l->body_left = 0u;
    if (status == 0u) {
        urdos_scws s;
        urdos_scws_store store;
        urdos_scws_call call = { via, 0u, false, &rq, &l->in[rq.head_len], body_len };
        if (!urdos_tx_begin(urdos_card_tx(card))) {
            status = 500u;
        } else if (!urdos_scws_card(card, &s, &store)) {
            urdos_tx_abort(urdos_card_tx(card));
            status = 503u;
        } else {
            (void)urdos_scws_serve(&s, &call, &rsp);
            if (!urdos_tx_commit(urdos_card_tx(card)) || rsp.overflow) {
                status = 500u;
            } else {
                l->body_at = rsp.body_at;
                l->body_left = rsp.body_len;
            }
        }
    }
    if (status != 0u) {
        rsp.len = urdos_scws_status_only(status, l->out, sizeof(l->out));
        l->body_left = 0u;
    }
    l->out_len = (uint16_t)rsp.len;
    l->out_at = 0u;
    l->requests++;
    urdos_wipe(l->in, sizeof(l->in));
    l->in_len = 0u;
}

/* The listening channel's record in B's channel table (card->bip.channels), as the IPAe keeps its own: set or cleared. */
void urdos_scws_channel_record(urdos_card *card, uint8_t channel, bool open, uint8_t status, uint8_t further)
{
    urdos_bip_channel *c = urdos_bip_channel_of(card, channel);
    if (c == NULL) {
        return;
    }
    memset(c, 0, sizeof(*c));
    if (open) {
        c->open = true;
        c->owner = URDOS_SCWS_OWNER;
        c->kind = (uint8_t)URDOS_BIP_UICC_SERVER;
        c->transport = URDOS_BIP_TRANSPORT_TCP_SERVER;
        c->status = status;
        c->further = further;
        c->buffer = URDOS_SCWS_LOCAL_BUFFER;
    }
}

static const uint8_t local_events[] = { URDOS_CAT_EVENT_DATA_AVAILABLE, URDOS_CAT_EVENT_CHANNEL_STATUS };

static void local_profile(urdos_card *card)
{
    urdos_scws_local *l = of(card);
    /* No memory, no start (urdos_scws_local_refused). */
    if (l == NULL) {
        return;
    }
    urdos_scws_local_clear(card);
    /* "The SCWS may start after a Terminal Profile event" (clause 8.1). */
    l->step = L_OPEN;
    urdos_scws_https_start(card);
}

/* The next part of the response: the head, then the page's body read from the store. */
static bool send_next(urdos_card *card)
{
    urdos_scws_local *l = of(card);
    uint8_t chunk[URDOS_SCWS_LOCAL_SEND];
    uint16_t n = 0u;
    if (l->out_at < l->out_len) {
        uint16_t left = (uint16_t)(l->out_len - l->out_at);
        n = (left > URDOS_SCWS_LOCAL_SEND) ? (uint16_t)URDOS_SCWS_LOCAL_SEND : left;
        memcpy(chunk, &l->out[l->out_at], n);
    } else if (l->body_left != 0u) {
        urdos_scws s;
        urdos_scws_store store;
        n = (uint16_t)((l->body_left > URDOS_SCWS_LOCAL_SEND) ? URDOS_SCWS_LOCAL_SEND : l->body_left);
        if (!urdos_scws_card_read(card, &s, &store) || !store.read(store.context, l->body_at, chunk, n)) {
            /* The page cannot be read: the connection ends short (its Content-Length shows it to the client). */
            l->body_left = 0u;
            l->step = L_BACK;
            return false;
        }
    }
    if (n == 0u) {
        l->step = L_BACK;
        return false;
    }
    return urdos_cat_send_data(card, URDOS_SCWS_OWNER, l->channel, chunk, n);
}

static void local_run(urdos_card *card)
{
    urdos_scws_local *l = of(card);
    if (l == NULL) {
        return;
    }
    switch ((local_step)l->step) {
    case L_OPEN: {
        if (!http_on(card)) {
            urdos_scws_https_run(card);
            return;
        }
        urdos_bip_open r;
        memset(&r, 0, sizeof(r));
        r.kind = (uint8_t)URDOS_BIP_UICC_SERVER;
        r.buffer = URDOS_SCWS_LOCAL_BUFFER;
        r.has_transport = true;
        r.transport = URDOS_BIP_TRANSPORT_TCP_SERVER;
        r.port = URDOS_SCWS_PORT_HTTP;
        if (urdos_bip_open_channel(card, URDOS_SCWS_OWNER, &r)) {
            l->step = L_OPENING;
        } else {
            /* The terminal offers no UICC Server Mode (or the slot is taken by another kind): nothing to listen on. */
            l->step = L_IDLE;
        }
        return;
    }
    case L_LISTEN:
        if (l->in_len == 0u && l->busy != 1u && !http_on(card)) {
            l->step = L_STOP;
            local_run(card);
            return;
        }
        /* A request waits while the HTTPS channel's has the buffers; then it is read. */
        if (l->available != 0u && l->busy != 2u) {
            l->busy = 1u;
            l->step = L_RECEIVE;
            local_run(card);
            return;
        }
        urdos_scws_https_run(card);
        return;
    case L_IDLE:
        urdos_scws_https_run(card);
        return;
    case L_RECEIVE:
        l->busy = 1u;
        /* At most what one TERMINAL RESPONSE carries well ('FF' means more than 255 octets wait, TS 102 223 v18.3 clause 8.54). */
        if (urdos_cat_receive_data(card, URDOS_SCWS_OWNER, l->channel,
                                   (l->available > URDOS_SCWS_LOCAL_SEND) ? (uint8_t)URDOS_SCWS_LOCAL_SEND : l->available)) {
            l->step = L_RECEIVING;
        }
        return;
    case L_SEND:
        if (send_next(card)) {
            l->step = L_SENDING;
        } else if (l->step == L_BACK) {
            local_run(card);
        }
        return;
    case L_BACK:
        if (urdos_bip_close_channel(card, URDOS_SCWS_OWNER, l->channel, URDOS_BIP_CLOSE_TO_LISTEN, NULL)) {
            l->step = L_BACKING;
        }
        return;
    case L_STOP:
        if (urdos_bip_close_channel(card, URDOS_SCWS_OWNER, l->channel, 0x00u, NULL)) {
            l->step = L_STOPPING;
        }
        return;
    default:
        return;
    }
}

static void local_outcome(urdos_card *card, const uint8_t *response, uint16_t len)
{
    urdos_scws_local *l = of(card);
    const urdos_proactive_outcome *o = &card->proactive.outcome;
    bool performed = o->kind == URDOS_OUTCOME_ANSWERED && o->has_result && urdos_cat_result_class_of(o->general) == URDOS_CAT_RESULT_PERFORMED;
    const uint8_t *v = NULL;
    uint16_t vl = 0u;

    if (l->https_pending) {
        l->https_pending = false;
        urdos_scws_https_outcome(card, response, len);
        return;
    }
    switch ((local_step)l->step) {
    case L_OPENING:
        /* TS 102 223 v18.3 clause 6.8: the Channel status names the channel the terminal assigned (bits 1 to 3). */
        if (performed && response != NULL && urdos_cat_object_defined(response, len, URDOS_CAT_TAG_CHANNEL_STATUS, &v, &vl) && vl >= 1u &&
            (v[0] & 0x07u) != 0u) {
            l->channel = (uint8_t)(v[0] & 0x07u);
            l->listening = true;
            urdos_scws_channel_record(card, l->channel, true, v[0], (vl >= 2u) ? v[1] : 0u);
            l->step = L_LISTEN;
        } else {
            l->step = L_IDLE;
        }
        return;
    case L_RECEIVING: {
        if (!performed || response == NULL || !urdos_cat_object(response, len, URDOS_CAT_TAG_CHANNEL_DATA, &v, &vl)) {
            l->step = L_BACK;
            return;
        }
        if (vl > sizeof(l->in) - l->in_len) {
            /* More than the server holds: 413 (or 414 when the head alone is too long) and the connection closed. */
            urdos_scws_request rq;
            urdos_scws_read r = urdos_scws_read_request(l->in, l->in_len, &rq);
            l->out_len = (uint16_t)urdos_scws_status_only((uint16_t)((r == URDOS_SCWS_READ_MORE) ? 414u : 413u), l->out, sizeof(l->out));
            l->out_at = 0u;
            l->body_left = 0u;
            l->in_len = 0u;
            l->step = L_SEND;
            return;
        }
        memcpy(&l->in[l->in_len], v, vl);
        l->in_len = (uint16_t)(l->in_len + vl);
        l->available = 0u;
        if (urdos_cat_object_defined(response, len, URDOS_CAT_TAG_CHANNEL_DATA_LENGTH, &v, &vl) && vl == 1u) {
            l->available = v[0];
        }
        urdos_scws_request rq;
        size_t body;
        urdos_scws_read r = urdos_scws_local_whole(l, &rq, &body);
        if (r == URDOS_SCWS_READ_MORE) {
            l->step = (l->available != 0u) ? L_RECEIVE : L_LISTEN;
            return;
        }
        urdos_scws_local_serve(card, URDOS_SCWS_VIA_HTTP);
        l->step = L_SEND;
        return;
    }
    case L_SENDING:
        if (!performed) {
            l->step = L_BACK;
            return;
        }
        if (l->out_at < l->out_len) {
            uint16_t left = (uint16_t)(l->out_len - l->out_at);
            uint16_t n = (left > URDOS_SCWS_LOCAL_SEND) ? (uint16_t)URDOS_SCWS_LOCAL_SEND : left;
            l->out_at = (uint16_t)(l->out_at + n);
        } else {
            uint32_t n = (l->body_left > URDOS_SCWS_LOCAL_SEND) ? URDOS_SCWS_LOCAL_SEND : l->body_left;
            l->body_at += n;
            l->body_left -= n;
        }
        l->step = (l->out_at < l->out_len || l->body_left != 0u) ? L_SEND : L_BACK;
        return;
    case L_BACKING:
        /* Back to LISTEN (6.4.28); refused, the channel is given up. */
        l->in_len = 0u;
        l->available = 0u;
        l->busy = 0u;
        l->step = performed ? L_LISTEN : L_IDLE;
        if (!performed) {
            urdos_scws_channel_record(card, l->channel, false, 0u, 0u);
            l->channel = 0u;
            l->listening = false;
        }
        return;
    case L_STOPPING:
        urdos_scws_channel_record(card, l->channel, false, 0u, 0u);
        l->channel = 0u;
        l->listening = false;
        l->step = L_OPEN;
        return;
    default:
        return;
    }
}

static urdos_sw local_event(urdos_card *card, uint8_t event, const uint8_t *objects, uint16_t len)
{
    urdos_scws_local *l = of(card);
    uint8_t channel = 0u, value = 0u, further = 0u;
    /* An event of the HTTPS channel is its own. */
    if (urdos_scws_https_event(card, event, objects, len)) {
        return URDOS_SW_OK;
    }
    if (l->channel == 0u) {
        return URDOS_SW_OK;
    }
    if (event == URDOS_CAT_EVENT_DATA_AVAILABLE && urdos_bip_read_data_available(objects, len, &channel, &value) && channel == l->channel) {
        l->available = value;
        if (l->step == L_LISTEN && value != 0u && l->busy != 2u) {
            l->busy = 1u;
            l->step = L_RECEIVE;
        }
    } else if (event == URDOS_CAT_EVENT_CHANNEL_STATUS && urdos_bip_read_channel_status(objects, len, &channel, &value, &further) &&
               channel == l->channel) {
        uint8_t tcp = urdos_bip_status_tcp_state(value);
        if (tcp == URDOS_BIP_TCP_LISTEN && l->step == L_LISTEN) {
            /* The client went before its request was whole: what came of it is dropped. */
            urdos_wipe(l->in, sizeof(l->in));
            l->in_len = 0u;
            if (l->busy == 1u) {
                l->busy = 0u;
            }
        } else if (tcp == URDOS_BIP_TCP_CLOSED && (l->step == L_LISTEN || l->step == L_RECEIVE || l->step == L_SEND || l->step == L_BACK)) {
            /* The terminal closed the channel ("TCP in CLOSED state", 8.56): it is gone; the server opens a new one at its next turn. */
            urdos_scws_channel_record(card, l->channel, false, 0u, 0u);
            urdos_wipe(l->in, sizeof(l->in));
            l->in_len = 0u;
            l->channel = 0u;
            l->listening = false;
            if (l->busy == 1u) {
                l->busy = 0u;
            }
            l->step = L_OPEN;
        }
    }
    return URDOS_SW_OK;
}

const urdos_toolkit_application urdos_scws_application = {
    URDOS_SCWS_OWNER,
    local_events,
    (uint8_t)sizeof(local_events),
    0u,
    local_profile,
    local_outcome,
    local_event,
    NULL,
    local_run,
    local_active,
    NULL,
};
