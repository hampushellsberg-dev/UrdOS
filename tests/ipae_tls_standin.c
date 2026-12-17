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
 * UrdOS tests: A STAND-IN of the TLS client of urdos/tls_client.h, for the tests of the IPAe's chain only. It is
 * not TLS: it passes octets through unchanged, so that the state machine of core/src/ipae.c is proven on plain octets.
 * What the IPAe writes is what goes out, what comes in is what it reads. A test steers it through ipae_tls_standin
 * (tests/ipae_terminal.h): a session that cannot begin, one that fails at a step, slices of work (WANT_STEP) and an input
 * it takes only in part. It is a test double the IPAe is
 * handed through urdos_ipae_esipa.tls (ipae_tls_standin_ops), its functions of its own names, its state in this file
 * (one session at a time), and the client's own functions are the default; tests/test_ipae_tls.c runs the chain on them.
 */
#include <string.h>

#include "ipae_terminal.h"
#include "urdos/ipae.h"
#include "urdos/tls_client.h"
#include "urdos/wipe.h"

ipae_tls_control ipae_tls_standin;

typedef struct {
    bool refused;
    bool open;
    bool closing;
    bool closed;
    bool failed;
    uint16_t steps;
    size_t out_len;
    uint8_t out[1900];
    size_t in_len;
    uint8_t in[1900];
} standin;

/* Its one session; the IPAe's urdos_tls is only the key to it. */
static standin the_session;

static standin *of(const urdos_tls *tls)
{
    (void)tls;
    return &the_session;
}

static bool standin_begin(urdos_tls *tls, const urdos_tls_peer *peer, const urdos_tls_hooks *hooks)
{
    standin *s = of(tls);

    (void)hooks;
    ipae_tls_standin.begun++;
    memset(s, 0, sizeof(*s));
    if (peer != NULL && peer->host_len < sizeof(ipae_tls_standin.host)) {
        memcpy(ipae_tls_standin.host, peer->host, peer->host_len);
        ipae_tls_standin.host[peer->host_len] = '\0';
        ipae_tls_standin.now = peer->now;
    }
    if (ipae_tls_standin.refuse_begin) {
        s->refused = true;
        return false;
    }
    s->open = true;
    return true;
}

static urdos_tls_state standin_step(urdos_tls *tls)
{
    standin *s = of(tls);

    s->steps++;
    ipae_tls_standin.steps++;
    if (s->failed || (ipae_tls_standin.fail_at_step != 0u && ipae_tls_standin.steps >= ipae_tls_standin.fail_at_step)) {
        s->failed = true;
        return URDOS_TLS_FAILED;
    }
    if (ipae_tls_standin.slices > 0u && (s->steps % 2u) == 1u) {
        ipae_tls_standin.slices--;
        return URDOS_TLS_WANT_STEP;
    }
    if (s->out_len > 0u) {
        return URDOS_TLS_WANT_OUTPUT;
    }
    if (s->closing) {
        s->closed = true;
        return URDOS_TLS_CLOSED;
    }
    if (ipae_tls_standin.peer_closes && s->in_len == 0u && ipae_tls_standin.received > 0u) {
        s->closed = true;
        return URDOS_TLS_CLOSED;
    }
    return URDOS_TLS_OPEN;
}

static size_t standin_put_input(urdos_tls *tls, const uint8_t *in, size_t len)
{
    standin *s = of(tls);
    size_t room = sizeof(s->in) - s->in_len;
    size_t n = len;

    if (ipae_tls_standin.take_at_most != 0u && n > ipae_tls_standin.take_at_most) {
        n = ipae_tls_standin.take_at_most;
    }
    if (n > room) {
        n = room;
    }
    memcpy(&s->in[s->in_len], in, n);
    s->in_len += n;
    ipae_tls_standin.received += n;
    return n;
}

static size_t standin_take_output(urdos_tls *tls, uint8_t *out, size_t cap)
{
    standin *s = of(tls);
    size_t n = (s->out_len < cap) ? s->out_len : cap;

    memcpy(out, s->out, n);
    memmove(s->out, &s->out[n], s->out_len - n);
    s->out_len -= n;
    return n;
}

static size_t standin_write(urdos_tls *tls, const uint8_t *data, size_t len)
{
    standin *s = of(tls);
    size_t room = sizeof(s->out) - s->out_len;
    size_t n = (len < room) ? len : room;

    memcpy(&s->out[s->out_len], data, n);
    s->out_len += n;
    return n;
}

static size_t standin_read(urdos_tls *tls, uint8_t *data, size_t cap)
{
    standin *s = of(tls);
    size_t n = (s->in_len < cap) ? s->in_len : cap;

    memcpy(data, s->in, n);
    memmove(s->in, &s->in[n], s->in_len - n);
    s->in_len -= n;
    return n;
}

static void standin_close(urdos_tls *tls)
{
    of(tls)->closing = true;
    ipae_tls_standin.closes++;
}

static urdos_tls_reason standin_why(const urdos_tls *tls, uint8_t *alert, uint16_t *rule)
{
    *alert = ipae_tls_standin.alert;
    *rule = 0u;
    if (of(tls)->refused) {
        return URDOS_TLS_REASON_RESOURCES;
    }
    /* As the client's: no reason while the session has not failed. */
    if (!of(tls)->failed) {
        return URDOS_TLS_REASON_NONE;
    }
    return ipae_tls_standin.alert != 0u ? URDOS_TLS_REASON_ALERT : URDOS_TLS_REASON_PROTOCOL;
}

static void standin_end(urdos_tls *tls)
{
    ipae_tls_standin.ended++;
    urdos_wipe(of(tls), sizeof(standin));
    urdos_wipe(tls, sizeof(*tls));
}

const urdos_ipae_tls_ops ipae_tls_standin_ops = {
    standin_begin, standin_step, standin_put_input, standin_take_output, standin_write, standin_read, standin_close,
    standin_why,   standin_end,  NULL,              NULL,
};
