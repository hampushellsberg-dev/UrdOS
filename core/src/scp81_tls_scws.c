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
 * UrdOS: the TLS of the SCWS's card administration agent (OMA-TS-Smartcard_Web_Server-V1_2_1-20130913-A
 * clause 12.1, page 29: "A card administration agent acting as an HTTPS client SHALL implement [HTTP over
 * TLS] on top of [TLS 1.0] using [PSK-TLS]. It SHOULD implement ... [TLS 1.1] ... It MAY implement ... [TLS
 * 1.2]"), as the SCP81 session's TLS client (urdos/scp81.h urdos_scp81_tls_ops) for a session an SCWS trigger
 * started. It works on the card's own TLS layer (core/src/sc484_tls.c): one ClientHello of TLS 1.2 with the
 * PSK suites of clause 12.1.1.1 that the card builds (urdos/scws.h URDOS_SCWS_AGENT_SUITES), and the server's
 * choice taken (RFC 5246 Appendix E.1): 1.2 alone by default, 1.2, 1.1 or 1.0 with URDOS_SCWS_TLS_LEGACY
 * (urdos/sc484_tls.h), so the version is agreed in one authenticated handshake and never by a second
 * connection at a lower version. The PSK Identity and key are the session's (clause 14.3.2.9.4 and
 * 14.3.2.9.5: the Card Key-Identifier names the SCP81 key set's PSK TLS key), the Maximum Fragment Length
 * asked for the card's 1024 octets (clause 12.1.3: the card administration agent "MAY use the Maximum
 * Fragment Length Negotiation"; the server "SHALL accept fragment length down to the minimum of 512 bytes").
 *
 * The layer's session (several kilobytes) is the SCP81 session's (urdos_scp81.layer, handed over in urdos_scp81_psk.layer);
 * the urdos_tls handed to the operations holds where it is and why a session failed.
 */
#include <string.h>

#include "urdos/sc484_tls.h"
#include "urdos/scp81.h"
#include "urdos/scws.h"
#include "urdos/tls_alert.h"
#include "urdos/wipe.h"

#define MAGIC 0x53435753u

typedef struct {
    uint32_t magic;
    uint8_t reason;          /* urdos_tls_reason once the session failed */
    bool random_failed;
    urdos_tls_hooks hooks;
    urdos_tls11 *t;
    /*
     * The PSK and its identity, copied at the begin: the session wipes its copy of the key once the begin returns (as the
     * library's client keeps its own), and the layer reads both when the ServerHelloDone comes.
     */
    uint8_t key[URDOS_TLS11_PSK_MAX];
    uint8_t identity[URDOS_TLS11_IDENTITY_MAX];
} layer;

_Static_assert(sizeof(layer) <= URDOS_TLS_SESSION_SIZE, "the layer's handle fits urdos_tls");

static layer *of(urdos_tls *tls)
{
    return (layer *)(void *)tls->opaque;
}

static const layer *of_const(const urdos_tls *tls)
{
    return (const layer *)(const void *)tls->opaque;
}

static bool live(const layer *s)
{
    return s->magic == MAGIC && s->t != NULL;
}

/* The card's random octets for the layer, the failure noted (URDOS_TLS_REASON_RANDOM). */
static bool draw(void *context, uint8_t *out, size_t len)
{
    layer *s = context;

    if (!s->hooks.random(s->hooks.random_context, out, len)) {
        s->random_failed = true;
        return false;
    }
    return true;
}

/* Why the layer failed: an alert it sent (a protocol fault, or no random octets), or one the server sent. */
static void failed(layer *s, bool sent_alert)
{
    if (s->reason != URDOS_TLS_REASON_NONE) {
        return;
    }
    if (s->random_failed) {
        s->reason = URDOS_TLS_REASON_RANDOM;
    } else {
        s->reason = sent_alert ? URDOS_TLS_REASON_PROTOCOL : URDOS_TLS_REASON_ALERT;
    }
}

static bool layer_begin(urdos_tls *tls, const urdos_scp81_psk *psk, const urdos_tls_hooks *hooks)
{
    urdos_tls11_config c;
    layer *s;

    if (tls == NULL) {
        return false;
    }
    urdos_wipe(tls, sizeof(*tls));
    s = of(tls);
    s->magic = MAGIC;
    if (psk == NULL || psk->layer == NULL || hooks == NULL || hooks->random == NULL || psk->key == NULL || psk->key_len == 0u ||
        psk->key_len > URDOS_TLS11_PSK_MAX || psk->identity == NULL || psk->identity_len == 0u ||
        psk->identity_len > URDOS_TLS11_IDENTITY_MAX) {
        s->reason = URDOS_TLS_REASON_CALLER;
        return true;
    }
    s->hooks = *hooks;
    s->t = psk->layer;
    memset(&c, 0, sizeof(c));
    c.server = false;
    c.suites = (uint8_t)URDOS_SCWS_AGENT_SUITES;
    c.version_min = URDOS_SCWS_TLS_VERSION_MIN; /* TLS 1.2 alone unless URDOS_SCWS_TLS_LEGACY */
    c.version_max = URDOS_TLS11_VERSION_1_2;
    c.fragment_default = URDOS_TLS11_FRAGMENT_MAX;
    c.random = draw;
    c.context = s;
    memcpy(s->identity, psk->identity, psk->identity_len);
    memcpy(s->key, psk->key, psk->key_len);
    c.identity = s->identity;
    c.identity_len = (uint16_t)psk->identity_len;
    c.key = s->key;
    c.key_len = (uint8_t)psk->key_len;
    /* RFC 6066 clause 4: 2^10 (code 2), what the layer's record buffer takes; 2^9 when the session asks for it. */
    c.fragment_request = (psk->max_fragment == 1u) ? 1u : 2u;
    if (!urdos_tls11_start(s->t, &c)) {
        failed(s, false);
        if (s->reason == URDOS_TLS_REASON_ALERT) {
            s->reason = URDOS_TLS_REASON_CALLER;
        }
    }
    return true;
}

static urdos_tls_state layer_step(urdos_tls *tls)
{
    layer *s = of(tls);

    if (!live(s) || s->reason != URDOS_TLS_REASON_NONE) {
        if (live(s) && s->reason == URDOS_TLS_REASON_NONE) {
            s->reason = URDOS_TLS_REASON_CALLER;
        }
        return URDOS_TLS_FAILED;
    }
    if (s->t->state == URDOS_TLS11_FAILED) {
        failed(s, s->t->out_len != 0u);
        return URDOS_TLS_FAILED;
    }
    if (s->t->out_len != 0u) {
        return URDOS_TLS_WANT_OUTPUT;
    }
    if (s->t->state == URDOS_TLS11_CLOSED) {
        return URDOS_TLS_CLOSED;
    }
    return (s->t->state == URDOS_TLS11_OPEN) ? URDOS_TLS_OPEN : URDOS_TLS_WANT_INPUT;
}

/* The layer reads every octet it is given (a record is put together inside it): all are taken. */
static size_t layer_put_input(urdos_tls *tls, const uint8_t *in, size_t len)
{
    layer *s = of(tls);
    uint16_t before;

    if (!live(s) || s->reason != URDOS_TLS_REASON_NONE) {
        return 0u;
    }
    before = s->t->out_len;
    if (!urdos_tls11_feed(s->t, in, len)) {
        failed(s, s->t->out_len > before);
    }
    return len;
}

static size_t layer_take_output(urdos_tls *tls, uint8_t *out, size_t cap)
{
    layer *s = of(tls);

    return live(s) ? urdos_tls11_pull(s->t, out, cap) : 0u;
}

/* Application data in records of the fragment agreed, as many as the layer's output has room for. */
static size_t layer_write(urdos_tls *tls, const uint8_t *data, size_t len)
{
    layer *s = of(tls);
    size_t taken = 0u;
    unsigned guard;

    if (!live(s) || s->reason != URDOS_TLS_REASON_NONE || s->t->state != URDOS_TLS11_OPEN) {
        return 0u;
    }
    for (guard = 0u; taken < len && guard < 64u; guard++) {
        size_t n = (len - taken < s->t->fragment) ? len - taken : s->t->fragment;

        if (!urdos_tls11_send(s->t, &data[taken], n)) {
            break;
        }
        taken += n;
    }
    return taken;
}

static size_t layer_read(urdos_tls *tls, uint8_t *data, size_t cap)
{
    layer *s = of(tls);

    return live(s) ? urdos_tls11_receive(s->t, data, cap) : 0u;
}

static void layer_close(urdos_tls *tls)
{
    layer *s = of(tls);

    if (live(s)) {
        (void)urdos_tls11_close(s->t);
    }
}

static urdos_tls_reason layer_why(const urdos_tls *tls, uint8_t *alert, uint16_t *rule)
{
    const layer *s = of_const(tls);

    if (alert != NULL) {
        *alert = (live(s) && s->t->alert != URDOS_TLS11_ALERT_NONE) ? s->t->alert : URDOS_TLS_ALERT_NONE;
    }
    if (rule != NULL) {
        *rule = 0u;
    }
    return (s->magic == MAGIC) ? (urdos_tls_reason)s->reason : URDOS_TLS_REASON_CALLER;
}

static uint16_t layer_suite(const urdos_tls *tls)
{
    const layer *s = of_const(tls);

    return (live(s) && (s->t->state == URDOS_TLS11_OPEN || s->t->state == URDOS_TLS11_CLOSED)) ? s->t->suite : 0u;
}

static void layer_end(urdos_tls *tls)
{
    layer *s = of(tls);

    if (live(s)) {
        urdos_tls11_wipe(s->t);
    }
    urdos_wipe(tls, sizeof(*tls));
}

const urdos_scp81_tls_ops urdos_scp81_tls_layer = { layer_begin, layer_step,  layer_put_input, layer_take_output, layer_write,
                                                    layer_read,  layer_close, layer_why,       layer_suite,       layer_end };
const urdos_scp81_tls_ops *urdos_scp81_tls_scws = &urdos_scp81_tls_layer;
