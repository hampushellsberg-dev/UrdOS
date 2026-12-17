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
 * UrdOS tests: SCP82, Remote Application Management over CoAP (GP Card Specification v2.3 Amendment M v1.0, GPC_SPE_207;
 * urdos/scp82.h, core/src/scp82.c, core/src/scp82_session.c and the CoAP transport of core/src/scp81.c's session).
 *
 * The outside references here are the amendment's own octets: Annex A.1 to A.4 (pages 16 to 19), the requests the card
 * writes compared octet by octet (but for the token the card adds, RFC 7252 clause 5.3.1), and the responses read as the
 * card reads them; TCA test specification v3.4 PE-SecurityDomain-MNO-SD-12 (clause 6.14.10.12) for the domain's
 * parameters. The session runs against a RAS of this file with a CoAP codec of its own (no code of core/src/coap.c) behind
 * the scripted terminal of tests/scp81_terminal.c with UDP datagrams, through a DTLS double that keeps the datagram
 * contract of urdos/tls_client.h; the card's real DTLS client and an outside server are tests/scp82_ras.py's.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "ram_long.h"
#include "internal.h"
#include "scp81_terminal.h"
#include "sd_key.h"
#include "support.h"
#include "urdos/coap.h"
#include "urdos/rfm.h"
#include "urdos/scp81.h"
#include "urdos/scp82.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"
#include "urdos/toolkit.h"
#include "urdos/wipe.h"

void test_scp82(void);

/*
 * TCA test specification v3.4 clause 6.14.10.12 (pages 281 to 283), PE-SecurityDomain-MNO-SD-12: the '85' value of its
 * sdPersoData (DGI '0070', '85' '81 B3'): '84' with UDP to port 8001 and 127.0.0.1, '85' PSKID1 at '40' '01', '89' with
 * '8A' localhost, the 88-octet '8B' and 'AC' /ram/admin?cmd=first; its PSK and its DEK.
 */
#define MNO_SD_12_VALUE                                                                                                        \
    "842535070200000300000239020578470A0947534D4165554943433C03011F413E05217F000001850A0650534B494431024001897E8A096C"         \
    "6F63616C686F73748B582F2F73652D69642F6569642F30303633363835363030303030303030303030303030303030303030303737373B2F2F61612D69" \
    "642F6169642F413030303030303031382F3433344430383039304130423043303030303030AC178C0372616D8C0561646D696E8D09636D643D6669727374"
#define MNO_SD_12_PSK "F0C0FAAC0EF1364A3E5EB4229CF797A3752CD0C8277844576B3E05D505A03F21"
#define MNO_SD_12_DEK "11223344556677889910111213141516"
#define MNO_SD_12_AGENT "//se-id/eid/00636856000000000000000000000777;//aa-id/aid/A000000018/434D08090A0B0C000000"

/* ---- the stores ---- */

static uint8_t stored[URDOS_SCP81_STORED_MAX];
static uint16_t stored_len;
static uint8_t scp82_i = 0x04u;
static bool scp82_none;

static bool t_parameters(const urdos_card *c, uint8_t domain, uint8_t tag, uint8_t *out_, uint16_t cap, uint16_t *len)
{
    (void)c;
    if (domain != 0u || tag != 0x85u || stored_len == 0u || stored_len > cap) {
        return false;
    }
    memcpy(out_, stored, stored_len);
    *len = stored_len;
    return true;
}

static bool t_key(const urdos_card *c, uint8_t domain, uint8_t kvn, uint8_t kid, uint8_t *type, uint8_t *out_, uint8_t cap, uint8_t *len)
{
    (void)c;
    if (domain != 0u || kvn != 0x40u || cap < 32u) {
        return false;
    }
    if (kid == 1u) {
        *type = 0x85u;
        *len = (uint8_t)hex_bytes(MNO_SD_12_PSK, out_, cap);
        return true;
    }
    if (kid == 2u) {
        *type = 0x88u;
        *len = (uint8_t)hex_bytes(MNO_SD_12_DEK, out_, cap);
        return true;
    }
    return false;
}

static bool t_options(const urdos_card *c, uint8_t domain, uint8_t *i)
{
    (void)c;
    (void)domain;
    /* MNO-SD-12 has no SCP81 ('81 02 80 00 81 02 82 04'). */
    *i = 0x04u;
    return false;
}

static bool t_options82(const urdos_card *c, uint8_t domain, uint8_t *i)
{
    (void)c;
    *i = scp82_i;
    return domain == 0u && !scp82_none;
}

static const urdos_scp81_store t_store = { t_parameters, t_key, t_options };
static const urdos_scp82_store t_store82 = { t_options82 };

static void store_hex(const char *hex)
{
    stored_len = (uint16_t)hex_bytes(hex, stored, sizeof(stored));
}

/* MNO-SD-12's value with TLVs appended (hex). */
static void store_mno_sd_12(const char *extra)
{
    char all[1200];

    (void)snprintf(all, sizeof(all), "%s%s", MNO_SD_12_VALUE, extra);
    store_hex(all);
}

/* ---- the DTLS double: the datagram contract of urdos/tls_client.h, records marked '16' (handshake) and '17' (data) ---- */

typedef struct {
    bool refuse;
    bool hello_sent;
    bool open;
    bool closing;
    bool closed;
    bool expired;
    bool timed_out;
    unsigned begun;
    unsigned ends;
    unsigned hellos;
    unsigned expiries;
    unsigned expiries_max;
    uint8_t out[2048];
    size_t out_len;
    size_t out_at;
    uint8_t in[2048];
    size_t in_len;
    bool in_whole;
    uint8_t identity[64];
    size_t identity_len;
    uint8_t key[64];
    size_t key_len;
    uint8_t versions;
    uint8_t max_fragment;
    bool layer_given;
} dg_t;

static dg_t dg;

/* The double's handshake datagram: longer than one SEND DATA (URDOS_SCP81_SEND_MAX), so it goes in pieces. */
#define DG_HELLO 300u

static bool dg_begin(urdos_tls *tls, const urdos_scp81_psk *psk, const urdos_tls_hooks *hooks)
{
    (void)tls;
    (void)hooks;
    dg.begun++;
    dg.hello_sent = false;
    dg.open = false;
    dg.closing = false;
    dg.closed = false;
    dg.expired = false;
    dg.timed_out = false;
    dg.expiries = 0u;
    dg.out_len = 0u;
    dg.out_at = 0u;
    dg.in_len = 0u;
    dg.in_whole = false;
    dg.identity_len = psk->identity_len;
    memcpy(dg.identity, psk->identity, psk->identity_len);
    dg.key_len = psk->key_len;
    memcpy(dg.key, psk->key, psk->key_len);
    dg.versions = psk->versions;
    dg.max_fragment = psk->max_fragment;
    dg.layer_given = psk->layer != NULL;
    return !dg.refuse;
}

static void dg_hello(void)
{
    memset(dg.out, 0x16, DG_HELLO);
    dg.out_len = DG_HELLO;
    dg.out_at = 0u;
    dg.hellos++;
}

static urdos_tls_state dg_step(urdos_tls *tls)
{
    (void)tls;
    if (dg.closed) {
        return URDOS_TLS_CLOSED;
    }
    if (dg.timed_out) {
        return URDOS_TLS_FAILED;
    }
    if (dg.out_at < dg.out_len) {
        return URDOS_TLS_WANT_OUTPUT;
    }
    dg.out_len = 0u;
    dg.out_at = 0u;
    if (dg.closing) {
        dg.closed = true;
        dg.open = false;
        return URDOS_TLS_CLOSED;
    }
    if (!dg.hello_sent) {
        dg.hello_sent = true;
        dg_hello();
        return URDOS_TLS_WANT_OUTPUT;
    }
    if (!dg.open) {
        if (dg.in_whole && dg.in_len != 0u && dg.in[0] == 0x16u) {
            dg.open = true;
            dg.in_len = 0u;
            dg.in_whole = false;
            return URDOS_TLS_OPEN;
        }
        if (dg.expired) {
            dg.expired = false;
            if (dg.expiries > dg.expiries_max) {
                dg.timed_out = true;
                return URDOS_TLS_FAILED;
            }
            dg_hello();
            return URDOS_TLS_WANT_OUTPUT;
        }
        return URDOS_TLS_WANT_INPUT;
    }
    return URDOS_TLS_OPEN;
}

static size_t dg_put_input(urdos_tls *tls, const uint8_t *in, size_t len)
{
    (void)tls;
    if (dg.in_whole) {
        /* The last datagram not yet read: the session waits until it is (a datagram is read whole). */
        return 0u;
    }
    if (len > sizeof(dg.in) - dg.in_len) {
        len = sizeof(dg.in) - dg.in_len;
    }
    memcpy(&dg.in[dg.in_len], in, len);
    dg.in_len += len;
    return len;
}

static void dg_datagram_end(urdos_tls *tls)
{
    (void)tls;
    dg.in_whole = true;
}

static size_t dg_take_output(urdos_tls *tls, uint8_t *buf, size_t cap)
{
    size_t n = dg.out_len - dg.out_at;

    (void)tls;
    n = (n < cap) ? n : cap;
    memcpy(buf, &dg.out[dg.out_at], n);
    dg.out_at += n;
    return n;
}

static size_t dg_output_left(const urdos_tls *tls)
{
    (void)tls;
    return dg.out_len - dg.out_at;
}

static size_t dg_write(urdos_tls *tls, const uint8_t *data, size_t len)
{
    (void)tls;
    if (!dg.open || dg.out_len != 0u || len + 1u > sizeof(dg.out) || len > URDOS_SCP82_FRAGMENT) {
        return 0u;
    }
    dg.out[0] = 0x17u;
    memcpy(&dg.out[1], data, len);
    dg.out_len = len + 1u;
    dg.out_at = 0u;
    return len;
}

static size_t dg_read(urdos_tls *tls, uint8_t *data, size_t cap)
{
    size_t n;

    (void)tls;
    if (!dg.open || !dg.in_whole) {
        return 0u;
    }
    if (dg.in_len == 0u || dg.in[0] != 0x17u || dg.in_len - 1u > cap) {
        /* Not a record of data (a handshake datagram again): dropped, as RFC 6347 clause 4.1.2.7 drops what is invalid. */
        dg.in_len = 0u;
        dg.in_whole = false;
        return 0u;
    }
    n = dg.in_len - 1u;
    memcpy(data, &dg.in[1], n);
    dg.in_len = 0u;
    dg.in_whole = false;
    return n;
}

static size_t dg_record_left(const urdos_tls *tls)
{
    (void)tls;
    return 0u;
}

static uint32_t dg_timer(const urdos_tls *tls)
{
    (void)tls;
    return (dg.hello_sent && !dg.open && !dg.timed_out) ? 1000u : 0u;
}

static void dg_expire(urdos_tls *tls)
{
    (void)tls;
    dg.expired = true;
    dg.expiries++;
}

static void dg_close(urdos_tls *tls)
{
    (void)tls;
    dg.closing = true;
}

static urdos_tls_reason dg_why(const urdos_tls *tls, uint8_t *alert, uint16_t *rule)
{
    (void)tls;
    (void)alert;
    (void)rule;
    return dg.timed_out ? URDOS_TLS_REASON_TIMEOUT : URDOS_TLS_REASON_PROTOCOL;
}

static uint16_t dg_suite(const urdos_tls *tls)
{
    (void)tls;
    return 0x00AEu;
}

static void dg_end(urdos_tls *tls)
{
    (void)tls;
    dg.ends++;
    dg.open = false;
}

static const urdos_scp82_tls_ops dg_ops = {
    { dg_begin, dg_step, dg_put_input, dg_take_output, dg_write, dg_read, dg_close, dg_why, dg_suite, dg_end },
    dg_datagram_end,
    dg_timer,
    dg_expire,
    dg_output_left,
    dg_record_left,
};

/* ---- the test's own CoAP codec (RFC 7252 clause 3), sharing nothing with core/src/coap.c ---- */

typedef struct {
    uint8_t type;
    uint8_t code;
    uint16_t mid;
    uint8_t token_len;
    uint8_t token[8];
    char host[64];
    char path[128];  /* the Uri-Path segments joined by '/' */
    char query[128]; /* the Uri-Query options joined by '&' */
    bool has_params;
    unsigned params_count;
    uint8_t params[600];
    size_t params_len;
    bool has_block1;
    uint32_t block1;
    bool has_block2;
    uint32_t block2;
    bool has_tag;
    unsigned other_critical;
    const uint8_t *payload;
    size_t payload_len;
} msg_t;

static uint32_t uint_of(const uint8_t *v, size_t n)
{
    uint32_t x = 0u;
    size_t i;

    for (i = 0u; i < n; i++) {
        x = (x << 8) | v[i];
    }
    return x;
}

static void join(char *into, size_t cap, char sep, const uint8_t *v, size_t n)
{
    size_t at = strlen(into);

    if (at != 0u && at + 1u < cap) {
        into[at++] = sep;
    }
    if (at + n + 1u > cap) {
        return;
    }
    memcpy(&into[at], v, n);
    into[at + n] = '\0';
}

/* One message decoded; false when it does not read. */
static bool decode(const uint8_t *m, size_t len, msg_t *res)
{
    size_t at;
    unsigned number = 0u;

    memset(res, 0, sizeof(*res));
    if (len < 4u || (m[0] >> 6) != 1u || (m[0] & 0x0Fu) > 8u) {
        return false;
    }
    res->type = (uint8_t)((m[0] >> 4) & 3u);
    res->token_len = (uint8_t)(m[0] & 0x0Fu);
    res->code = m[1];
    res->mid = (uint16_t)((m[2] << 8) | m[3]);
    at = 4u;
    if (len - at < res->token_len) {
        return false;
    }
    memcpy(res->token, &m[at], res->token_len);
    at += res->token_len;
    while (at < len) {
        unsigned d;
        unsigned l;

        if (m[at] == 0xFFu) {
            res->payload = &m[at + 1u];
            res->payload_len = len - at - 1u;
            return res->payload_len != 0u;
        }
        d = m[at] >> 4;
        l = m[at] & 0x0Fu;
        at++;
        if (d == 13u) {
            d = 13u + m[at++];
        } else if (d == 14u) {
            d = 269u + (unsigned)((m[at] << 8) | m[at + 1u]);
            at += 2u;
        }
        if (l == 13u) {
            l = 13u + m[at++];
        } else if (l == 14u) {
            l = 269u + (unsigned)((m[at] << 8) | m[at + 1u]);
            at += 2u;
        }
        if (d == 15u || l == 15u || at > len || len - at < l) {
            return false;
        }
        number += d;
        switch (number) {
        case 3u:
            join(res->host, sizeof(res->host), '?', &m[at], l);
            break;
        case 11u:
            join(res->path, sizeof(res->path), '/', &m[at], l);
            break;
        case 15u:
            join(res->query, sizeof(res->query), '&', &m[at], l);
            break;
        case 2055u:
            res->has_params = true;
            res->params_count++;
            if (l <= sizeof(res->params)) {
                memcpy(res->params, &m[at], l);
                res->params_len = l;
            }
            break;
        case 27u:
            res->has_block1 = true;
            res->block1 = uint_of(&m[at], l);
            break;
        case 23u:
            res->has_block2 = true;
            res->block2 = uint_of(&m[at], l);
            break;
        case 292u:
            res->has_tag = true;
            break;
        default:
            if ((number & 1u) != 0u) {
                res->other_critical++;
            }
            break;
        }
        at += l;
    }
    return true;
}

/* One option written after `previous`; the new length. */
static size_t enc_option(uint8_t *m, size_t at, unsigned previous, unsigned number, const uint8_t *v, size_t len)
{
    unsigned d = number - previous;
    size_t head = at++;
    uint8_t dn;
    uint8_t ln;

    if (d < 13u) {
        dn = (uint8_t)d;
    } else if (d < 269u) {
        dn = 13u;
        m[at++] = (uint8_t)(d - 13u);
    } else {
        dn = 14u;
        m[at++] = (uint8_t)((d - 269u) >> 8);
        m[at++] = (uint8_t)(d - 269u);
    }
    if (len < 13u) {
        ln = (uint8_t)len;
    } else if (len < 269u) {
        ln = 13u;
        m[at++] = (uint8_t)(len - 13u);
    } else {
        ln = 14u;
        m[at++] = (uint8_t)((len - 269u) >> 8);
        m[at++] = (uint8_t)(len - 269u);
    }
    m[head] = (uint8_t)((dn << 4) | ln);
    memcpy(&m[at], v, len);
    return at + len;
}

static size_t enc_uint_option(uint8_t *m, size_t at, unsigned previous, unsigned number, uint32_t value)
{
    uint8_t v[4];
    size_t n = 0u;

    if (value > 0xFFFFu) {
        v[n++] = (uint8_t)(value >> 16);
    }
    if (value > 0xFFu) {
        v[n++] = (uint8_t)(value >> 8);
    }
    if (value != 0u) {
        v[n++] = (uint8_t)value;
    }
    return enc_option(m, at, previous, number, v, n);
}

/* ---- the RAS behind the terminal's UDP channel ---- */

#define PLAN_MAX 8u
#define SEEN_MAX 12u
typedef struct {
    uint8_t code;
    char location_path[64];  /* segments by '/', "" for none */
    char location_query[64]; /* "" for none */
    bool params;             /* an SCP82-Params option, with the octets of params_hex */
    char params_hex[96];
    uint8_t payload[1200];
    size_t payload_len;
} plan_t;

typedef struct {
    plan_t plan[PLAN_MAX];
    unsigned planned;
    unsigned answered;        /* requests (whole, after their blocks) answered */
    msg_t seen[SEEN_MAX];     /* the requests' messages, blocks and repeats included */
    uint8_t seen_body[SEEN_MAX][1100];
    size_t seen_body_len[SEEN_MAX];
    unsigned messages;
    unsigned hellos;
    size_t hello_len;
    unsigned drop_hellos;
    unsigned ignore;          /* the next data messages left unanswered */
    unsigned ignore_from;     /* from this request on (1-based) every message is unanswered; 0 never */
    uint8_t body[1200];       /* the request's body as its Block1 blocks came */
    size_t body_len;
    unsigned block1s;
    unsigned block2s;
    unsigned tags;
    uint16_t last_mid;
    unsigned repeats;
} ras82_t;

static ras82_t ras;

static void plan(uint8_t code, const char *path, const char *query, const char *params_hex, const char *payload_hex)
{
    plan_t *p;

    if (ras.planned >= PLAN_MAX) {
        return;
    }
    p = &ras.plan[ras.planned++];
    memset(p, 0, sizeof(*p));
    p->code = code;
    (void)snprintf(p->location_path, sizeof(p->location_path), "%s", path != NULL ? path : "");
    (void)snprintf(p->location_query, sizeof(p->location_query), "%s", query != NULL ? query : "");
    p->params = params_hex != NULL;
    (void)snprintf(p->params_hex, sizeof(p->params_hex), "%s", params_hex != NULL ? params_hex : "");
    p->payload_len = (payload_hex != NULL) ? hex_bytes(payload_hex, p->payload, sizeof(p->payload)) : 0u;
}

/* The response message (piggybacked in the ACK, RFC 7252 clause 5.2.1) with the block `num` of its payload. */
static size_t respond(const msg_t *q, const plan_t *p, uint8_t code, bool block2, uint32_t num, uint8_t *reply, size_t cap)
{
    uint8_t m[1400];
    size_t at = 0u;
    unsigned prev = 0u;
    char seg[64];
    char *s;
    size_t first = 0u;
    size_t len = 0u;

    m[at++] = (uint8_t)(0x60u | q->token_len);
    m[at++] = code;
    m[at++] = (uint8_t)(q->mid >> 8);
    m[at++] = (uint8_t)q->mid;
    memcpy(&m[at], q->token, q->token_len);
    at += q->token_len;
    if (p != NULL) {
        (void)snprintf(seg, sizeof(seg), "%s", p->location_path);
        s = seg;
        while (*s != '\0') {
            char *slash = strchr(s, '/');
            size_t n = (slash != NULL) ? (size_t)(slash - s) : strlen(s);

            at = enc_option(m, at, prev, 8u, (const uint8_t *)s, n);
            prev = 8u;
            s += n + ((slash != NULL) ? 1u : 0u);
        }
        if (p->location_query[0] != '\0') {
            at = enc_option(m, at, prev, 20u, (const uint8_t *)p->location_query, strlen(p->location_query));
            prev = 20u;
        }
        if (p->payload_len > 256u || block2) {
            /* RFC 7959 clause 2.2: SZX 4, blocks of 256. */
            first = num * 256u;
            len = (p->payload_len - first > 256u) ? 256u : p->payload_len - first;
            at = enc_uint_option(m, at, prev, 23u, (num << 4) | ((first + len < p->payload_len) ? 8u : 0u) | 4u);
            prev = 23u;
        } else {
            len = p->payload_len;
        }
        if (p->params) {
            uint8_t v[64];
            size_t n = hex_bytes(p->params_hex, v, sizeof(v));

            at = enc_option(m, at, prev, 2055u, v, n);
        }
        if (len != 0u) {
            m[at++] = 0xFFu;
            memcpy(&m[at], &p->payload[first], len);
            at += len;
        }
    }
    if (at + 1u > cap) {
        return 0u;
    }
    reply[0] = 0x17u;
    memcpy(&reply[1], m, at);
    return at + 1u;
}

static size_t ras_exchange(void *ctx, bool udp, const uint8_t *sent, size_t len, uint8_t *reply, size_t cap)
{
    msg_t *q;
    msg_t one;

    (void)ctx;
    if (!udp || len == 0u) {
        return 0u;
    }
    if (sent[0] == 0x16u) {
        ras.hellos++;
        ras.hello_len = len;
        if (ras.drop_hellos > 0u) {
            ras.drop_hellos--;
            return 0u;
        }
        if (cap < 250u) {
            return 0u;
        }
        memset(reply, 0x16, 250u);
        return 250u;
    }
    if (sent[0] != 0x17u || !decode(&sent[1], len - 1u, &one)) {
        return 0u;
    }
    if (ras.messages < SEEN_MAX) {
        ras.seen[ras.messages] = one;
        ras.seen_body_len[ras.messages] = (one.payload_len <= sizeof(ras.seen_body[0])) ? one.payload_len : 0u;
        if (ras.seen_body_len[ras.messages] != 0u) {
            memcpy(ras.seen_body[ras.messages], one.payload, ras.seen_body_len[ras.messages]);
        }
        q = &ras.seen[ras.messages];
        q->payload = ras.seen_body[ras.messages];
    } else {
        q = &one;
    }
    ras.messages++;
    if (ras.messages > 1u && one.mid == ras.last_mid) {
        ras.repeats++;
    }
    ras.last_mid = one.mid;
    if (ras.ignore > 0u) {
        ras.ignore--;
        return 0u;
    }
    if (ras.ignore_from != 0u && ras.answered + 1u >= ras.ignore_from) {
        return 0u;
    }
    ras.tags += one.has_tag ? 1u : 0u;
    if (one.has_block1) {
        uint32_t num = one.block1 >> 4;
        size_t size = (size_t)16u << (one.block1 & 7u);

        ras.block1s++;
        if (num == 0u) {
            ras.body_len = 0u;
        }
        if (one.payload_len <= sizeof(ras.body) - ras.body_len) {
            memcpy(&ras.body[ras.body_len], one.payload, one.payload_len);
            ras.body_len += one.payload_len;
        }
        if ((one.block1 & 8u) != 0u) {
            /* RFC 7959 clause 2.9.1: 2.31 Continue, the block taken. */
            uint8_t m[64];
            size_t at = 0u;

            (void)size;
            m[at++] = (uint8_t)(0x60u | one.token_len);
            m[at++] = 0x5Fu;
            m[at++] = (uint8_t)(one.mid >> 8);
            m[at++] = (uint8_t)one.mid;
            memcpy(&m[at], one.token, one.token_len);
            at += one.token_len;
            at = enc_uint_option(m, at, 0u, 27u, one.block1);
            reply[0] = 0x17u;
            memcpy(&reply[1], m, at);
            return at + 1u;
        }
    } else if (!one.has_block2) {
        ras.body_len = (one.payload_len <= sizeof(ras.body)) ? one.payload_len : 0u;
        if (ras.body_len != 0u) {
            memcpy(ras.body, one.payload, ras.body_len);
        }
    }
    if (one.has_block2 && (one.block2 >> 4) != 0u) {
        /* The next block of the last response (RFC 7959 clause 2.4). */
        ras.block2s++;
        if (ras.answered == 0u) {
            return 0u;
        }
        return respond(&one, &ras.plan[ras.answered - 1u], ras.plan[ras.answered - 1u].code, true, one.block2 >> 4, reply, cap);
    }
    if (ras.answered >= ras.planned) {
        return respond(&one, NULL, 0x44u, false, 0u, reply, cap);
    }
    ras.answered++;
    return respond(&one, &ras.plan[ras.answered - 1u], ras.plan[ras.answered - 1u].code, false, 0u, reply, cap);
}

static bool ras_opened(void *ctx, bool udp, const uint8_t *address, uint8_t address_len, uint16_t port)
{
    (void)ctx;
    (void)address;
    (void)address_len;
    (void)port;
    return udp;
}

/* ---- the session's setting ---- */

static const urdos_toolkit_application *const with_scp81[] = { &urdos_scp81_application, NULL };

static void session_fresh_image(bool stored_backing, unsigned b, uint32_t image)
{
    if (stored_backing) {
        fresh_on(test_stored_backing(b), image);
    } else {
        fresh_with(image);
    }
    memset(&dg, 0, sizeof(dg));
    dg.expiries_max = 3u;
    memset(&ras, 0, sizeof(ras));
    scp82_i = 0x04u;
    scp82_none = false;
    store_mno_sd_12("");
    urdos_scp81_stored = &t_store;
    urdos_scp82_stored = &t_store82;
    urdos_scp82_tls = &dg_ops;
    urdos_toolkit_applications = with_scp81;
    memset(&srig, 0, sizeof(srig));
    srig.exchange = ras_exchange;
    srig.opened = ras_opened;
    scp81_rig_reset();
}

static void session_fresh_on(bool stored_backing, unsigned b)
{
    session_fresh_image(stored_backing, b, TEST_IMAGE_RFM);
}

static void session_fresh(void)
{
    session_fresh_on(false, 0u);
}

static bool idle(void)
{
    return card.scp81.step == URDOS_SCP81_IDLE && card.proactive.state == URDOS_PROACTIVE_IDLE && !card.scp81.queued;
}

static unsigned trigger_hex(const char *hex)
{
    uint8_t message[256];
    size_t n = hex_bytes(hex, message, sizeof(message));

    return (unsigned)urdos_scp81_trigger(&card, 0u, message, (uint16_t)n);
}

/* The request messages' SCP82-Params, as hex, against what is expected. */
static bool params_are(unsigned i, const char *hex)
{
    uint8_t want[300];
    size_t n = hex_bytes(hex, want, sizeof(want));
    bool same = i < ras.messages && i < SEEN_MAX && ras.seen[i].has_params && ras.seen[i].params_len == n && memcmp(ras.seen[i].params, want, n) == 0;

    if (!same) {
        printf("  message %u: SCP82-Params differ (%zu octets)\n", i, (i < SEEN_MAX) ? ras.seen[i].params_len : 0u);
    }
    return same;
}

/* The Agent ID of MNO-SD-12 as '80' L V. */
static void agent_tlv(char *hex, size_t cap)
{
    size_t i;
    size_t n = strlen(MNO_SD_12_AGENT);

    (void)snprintf(hex, cap, "80%02X", (unsigned)n);
    for (i = 0u; i < n && 4u + 2u * i + 3u <= cap; i++) {
        (void)snprintf(&hex[4u + 2u * i], 3u, "%02X", (unsigned)(uint8_t)MNO_SD_12_AGENT[i]);
    }
}

/* ---- the tables ---- */

static void scp82_tables(void)
{
    /* Table 3-2 (page 9) by bit: b3 DTLS 1.2, b4 DTLS 1.3 (not in the pinned library), b1, b2, b5 to b7 RFU, b8 reserved. */
    static const uint8_t i_use[8] = { URDOS_SCP82_I_RFU, URDOS_SCP82_I_RFU, URDOS_SCP82_I_BUILT, URDOS_SCP82_I_NOT_BUILT,
                                      URDOS_SCP82_I_RFU, URDOS_SCP82_I_RFU, URDOS_SCP82_I_RFU, URDOS_SCP82_I_RESERVED };
    /* Table 3-5 (page 12): tag, length bounds ("1-n" as 1 to 255), in a request, in a response. */
    static const struct {
        uint8_t tag, min, max;
        bool request, response;
    } params[5] = { { 0x80u, 1u, 255u, true, false },
                    { 0x81u, 5u, 16u, false, true },
                    { 0x82u, 1u, 255u, true, true },
                    { 0x83u, 1u, 1u, true, false },
                    { 0x84u, 0u, 0u, true, false } };
    static const uint8_t contents[6] = { 0x00u, 0x01u, 0x02u, 0x03u, 0x80u, 0x81u };
    static const uint8_t ranges[4][2] = { { 0x04u, 0x7Fu }, { 0x80u, 0x8Fu }, { 0x90u, 0x9Fu }, { 0xA0u, 0xFFu } };
    /* Table 3-6 (page 13): tag and parent. */
    static const uint8_t post[6][2] = { { 0x89u, 0x00u }, { 0x8Au, 0x89u }, { 0x8Bu, 0x89u }, { 0xACu, 0x89u }, { 0x8Cu, 0xACu }, { 0x8Du, 0xACu } };
    unsigned i = 0u;

#define ROW(bit_, name, use_)                                    \
    CHECK(i < 8u && (bit_) == i + 1u && i_use[i] == (use_));     \
    i++;
    URDOS_SCP82_I_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(i, 8u);
    i = 0u;
#define ROW(tag_, name, min_, max_, rq_, rs_)                                                                                       \
    CHECK(i < 5u && params[i].tag == (tag_) && params[i].min == (min_) && params[i].max == (max_) && params[i].request == (rq_) && \
          params[i].response == (rs_));                                                                                             \
    i++;
    URDOS_SCP82_PARAMETER_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(i, 5u);
    i = 0u;
#define ROW(value_, name)                          \
    CHECK(i < 6u && contents[i] == (value_));      \
    i++;
    URDOS_SCP82_CONTENT_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(i, 6u);
    i = 0u;
#define ROW(first_, last_, owner)                                         \
    CHECK(i < 4u && ranges[i][0] == (first_) && ranges[i][1] == (last_)); \
    i++;
    URDOS_SCP82_CONTENT_RANGE_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(i, 4u);
    i = 0u;
#define ROW(tag_, parent_, name)                                       \
    CHECK(i < 6u && post[i][0] == (tag_) && post[i][1] == (parent_));  \
    i++;
    URDOS_SCP82_POST_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(i, 6u);
    /* Table 3-5 '83': the four values, Amendment B's statuses one up. */
    CHECK(URDOS_SCP82_STATUS_OK == 1u && URDOS_SCP82_STATUS_UNKNOWN_APPLICATION == 2u && URDOS_SCP82_STATUS_NOT_A_SECURITY_DOMAIN == 3u &&
          URDOS_SCP82_STATUS_SECURITY_ERROR == 4u);
    CHECK_EQ_U(URDOS_SCP82_IDENTIFIER, 0x82u);
    /* Clauses 3.2.1 and 3.2.2: the "i" the card takes and the update rule over it. */
    CHECK(urdos_scp82_options_taken(0x04u));
    CHECK(!urdos_scp82_options_taken(0x00u) && !urdos_scp82_options_taken(0x08u) && !urdos_scp82_options_taken(0x0Cu) &&
          !urdos_scp82_options_taken(0x05u) && !urdos_scp82_options_taken(0x84u));
    CHECK(urdos_scp82_options_update_allowed(0x04u, 0x04u));
    CHECK(!urdos_scp82_options_update_allowed(0x04u, 0x08u) && !urdos_scp82_options_update_allowed(0x04u, 0x0Cu) &&
          !urdos_scp82_options_update_allowed(0x04u, 0x00u) && !urdos_scp82_options_update_allowed(0x08u, 0x04u));
}

/* ---- the codecs ---- */

static void test_params(void)
{
    static const struct {
        const char *hex;
        urdos_scp82_read result;
    } refused[] = {
        { "80", URDOS_SCP82_READ_MALFORMED },                     /* one octet */
        { "8005", URDOS_SCP82_READ_MALFORMED },                   /* a cut header */
        { "800530", URDOS_SCP82_READ_MALFORMED },                 /* a length that claims more than there is */
        { "808200010031", URDOS_SCP82_READ_MALFORMED },           /* a length of '82' form */
        { "8081053030303030", URDOS_SCP82_READ_MALFORMED },     /* '81' with a length under 128 (its five octets there) */
        { "8500", URDOS_SCP82_READ_MALFORMED },                   /* a tag of no row */
        { "820100 8107A0000000180001", URDOS_SCP82_READ_ORDER },  /* '81' after '82' */
        { "8400 8400", URDOS_SCP82_READ_ORDER },                  /* twice */
        { "8104A0000000", URDOS_SCP82_READ_LENGTH },              /* a target of 4 */
        { "8111A0000000180001020304050607080910111213", URDOS_SCP82_READ_LENGTH }, /* of 17 */
        { "83020101", URDOS_SCP82_READ_LENGTH },
        { "840100", URDOS_SCP82_READ_LENGTH },
        { "8000", URDOS_SCP82_READ_LENGTH },
        { "8200", URDOS_SCP82_READ_LENGTH },
        { "830100", URDOS_SCP82_READ_VALUE },
        { "830105", URDOS_SCP82_READ_VALUE },
    };
    urdos_scp82_params p;
    uint8_t v[300];
    uint8_t w[300];
    size_t n;
    size_t i;
    bool ok;
    char agent[400];

    /* Nothing, an empty option (Annex A.1's response: "null (default values)"). */
    CHECK_EQ_U(urdos_scp82_params_read(NULL, 0u, &p), URDOS_SCP82_READ_OK);
    CHECK(!p.has_admin_from && !p.has_target && !p.has_content && !p.has_status && !p.resume);
    CHECK_EQ_U(urdos_scp82_response_content(&p), URDOS_SCP81_CONTENT_RAM);
    CHECK_EQ_U(urdos_scp82_params_read(NULL, 1u, &p), URDOS_SCP82_READ_MALFORMED);
    /* Annex A.1 to A.4's values. */
    n = hex_bytes("800A30313233343536373839", v, sizeof(v));
    CHECK_EQ_U(urdos_scp82_params_read(v, n, &p), URDOS_SCP82_READ_OK);
    CHECK(p.has_admin_from && p.admin_from_len == 10u && memcmp(p.admin_from, "0123456789", 10u) == 0);
    n = hex_bytes("8107A0000000180001", v, sizeof(v));
    CHECK_EQ_U(urdos_scp82_params_read(v, n, &p), URDOS_SCP82_READ_OK);
    CHECK(p.has_target && p.target_len == 7u && p.target[0] == 0xA0u && p.target[6] == 0x01u);
    n = hex_bytes("800A30313233343536373839 830104", v, sizeof(v));
    CHECK_EQ_U(urdos_scp82_params_read(v, n, &p), URDOS_SCP82_READ_OK);
    CHECK(p.has_status && p.status == URDOS_SCP82_STATUS_SECURITY_ERROR);
    n = hex_bytes("800A30313233343536373839 8400", v, sizeof(v));
    CHECK_EQ_U(urdos_scp82_params_read(v, n, &p), URDOS_SCP82_READ_OK);
    CHECK(p.resume && !p.has_status);
    /* Every row once, in order; a target of 5 and of 16; a proprietary content type of two octets. */
    n = hex_bytes("8001 61 8105 A000000001 820102 830101 8400", v, sizeof(v));
    CHECK_EQ_U(urdos_scp82_params_read(v, n, &p), URDOS_SCP82_READ_OK);
    CHECK(p.has_admin_from && p.has_target && p.target_len == 5u && p.has_content && p.content == 2u && p.has_status && p.resume);
    CHECK_EQ_U(urdos_scp82_response_content(&p), URDOS_SCP81_CONTENT_ETSI);
    n = hex_bytes("8110A0000000180001020304050607080910", v, sizeof(v));
    CHECK_EQ_U(urdos_scp82_params_read(v, n, &p), URDOS_SCP82_READ_OK);
    CHECK_EQ_U(p.target_len, 16u);
    n = hex_bytes("82029001", v, sizeof(v));
    CHECK_EQ_U(urdos_scp82_params_read(v, n, &p), URDOS_SCP82_READ_OK);
    CHECK_EQ_U(urdos_scp82_response_content(&p), URDOS_SCP81_CONTENT_OTHER);
    for (i = 0u; i < 6u; i++) {
        static const uint8_t c[6] = { 0x00u, 0x01u, 0x02u, 0x03u, 0x80u, 0x81u };
        static const uint8_t want[6] = { URDOS_SCP81_CONTENT_RAM, URDOS_SCP81_CONTENT_OTHER, URDOS_SCP81_CONTENT_ETSI,
                                         URDOS_SCP81_CONTENT_OTHER, URDOS_SCP81_CONTENT_OTHER, URDOS_SCP81_CONTENT_OTHER };

        v[0] = 0x82u;
        v[1] = 1u;
        v[2] = c[i];
        CHECK_EQ_U(urdos_scp82_params_read(v, 3u, &p), URDOS_SCP82_READ_OK);
        CHECK_EQ_U(urdos_scp82_response_content(&p), want[i]);
    }
    /* An Agent ID of 128 and more: the BER length '81' xx. */
    memset(v, 0, sizeof(v));
    v[0] = 0x80u;
    v[1] = 0x81u;
    v[2] = 0xC8u;
    memset(&v[3], 'a', 200u);
    CHECK_EQ_U(urdos_scp82_params_read(v, 203u, &p), URDOS_SCP82_READ_OK);
    CHECK_EQ_U(p.admin_from_len, 200u);
    for (i = 0u; i < sizeof(refused) / sizeof(refused[0]); i++) {
        n = hex_bytes(refused[i].hex, v, sizeof(v));
        if (urdos_scp82_params_read(v, n, &p) != refused[i].result) {
            CHECK(false);
            printf("  SCP82-Params %s: %u, not %u\n", refused[i].hex, (unsigned)urdos_scp82_params_read(v, n, &p), (unsigned)refused[i].result);
        }
    }
    /* Written: Annex A.1, A.3 and A.4's values from the session's own function; an RFM response's '82 03'. */
    n = urdos_scp82_request_params("0123456789", 10u, false, 0u, false, false, w, sizeof(w));
    CHECK(n == 12u && hex_bytes("800A30313233343536373839", v, sizeof(v)) == 12u && memcmp(w, v, 12u) == 0);
    n = urdos_scp82_request_params("0123456789", 10u, true, URDOS_SCP81_STATUS_OK, false, false, w, sizeof(w));
    CHECK_EQ_U(n, 12u);
    n = urdos_scp82_request_params("0123456789", 10u, true, URDOS_SCP81_STATUS_SECURITY_ERROR, false, false, w, sizeof(w));
    CHECK(n == 15u && w[12] == 0x83u && w[13] == 1u && w[14] == 4u);
    n = urdos_scp82_request_params("0123456789", 10u, false, 0u, false, true, w, sizeof(w));
    CHECK(n == 14u && w[12] == 0x84u && w[13] == 0u);
    n = urdos_scp82_request_params("0123456789", 10u, true, URDOS_SCP81_STATUS_OK, true, false, w, sizeof(w));
    CHECK(n == 15u && w[12] == 0x82u && w[13] == 1u && w[14] == 3u);
    n = urdos_scp82_request_params("0123456789", 10u, true, URDOS_SCP81_STATUS_UNKNOWN_APPLICATION, true, true, w, sizeof(w));
    CHECK(n == 20u && w[15] == 0x83u && w[17] == 2u && w[18] == 0x84u);
    CHECK_EQ_U(urdos_scp82_request_params("0123456789", 10u, false, 0u, false, false, w, 11u), 0u);
    CHECK_EQ_U(urdos_scp82_request_params(NULL, 1u, false, 0u, false, false, w, sizeof(w)), 0u);
    agent_tlv(agent, sizeof(agent));
    n = urdos_scp82_request_params(MNO_SD_12_AGENT, strlen(MNO_SD_12_AGENT), false, 0u, false, false, w, sizeof(w));
    CHECK(n == 90u && hex_bytes(agent, v, sizeof(v)) == 90u && memcmp(w, v, 90u) == 0);
    /* The writer and the reader agree, and a writer with no room says so. */
    memset(&p, 0, sizeof(p));
    p.has_target = true;
    p.target_len = 4u;
    CHECK(urdos_scp82_params_write(&p, w, sizeof(w), &ok) == 0u && !ok);
    p.target_len = 5u;
    CHECK(urdos_scp82_params_write(&p, w, 6u, &ok) == 0u && !ok);
    CHECK(urdos_scp82_params_write(&p, w, 7u, &ok) == 7u && ok);
    CHECK(urdos_scp82_params_write(NULL, w, 7u, &ok) == 0u && !ok);
}

static void test_uri(void)
{
    static const struct {
        const char *hex;
        bool sound;
    } rows[] = {
        { "8C0372616D8C0561646D696E8D09636D643D6669727374", true }, /* TCA MNO-SD-12 and clause 3.7: /ram/admin?cmd=first */
        { "8C0372616D", true },                                     /* /ram */
        { "", true },                                               /* "/" */
        { "8D0161", true },                                         /* /?a */
        { "8D01618C0162", false },                                  /* a path after a query */
        { "8C00", false },                                          /* "1-n" */
        { "8E0161", false },                                        /* another tag */
        { "8C056162", false },                                      /* a length past the end */
        { "8C", false },                                            /* one octet */
        { "8C8203", false },                                        /* a cut long form */
    };
    uint8_t v[64];
    size_t i;

    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        size_t n = hex_bytes(rows[i].hex, v, sizeof(v));

        if (urdos_scp82_uri_sound(v, n) != rows[i].sound) {
            CHECK(false);
            printf("  'AC' %s: sound %d\n", rows[i].hex, (int)!rows[i].sound);
        }
    }
    CHECK(urdos_scp82_uri_sound(NULL, 0u));
    CHECK(!urdos_scp82_uri_sound(NULL, 2u));
}

/* Annex A's requests as the card's CoAP client writes them, the token aside (the Annex's have none). */
static bool annex_request(const char *annex_hex, const char *uri_hex, const char *params_hex, const char *body_hex, uint16_t mid)
{
    urdos_coap c;
    uint8_t uri[64];
    uint8_t params[64];
    uint8_t body[64];
    uint8_t want[200];
    uint8_t got[300];
    size_t want_len = hex_bytes(annex_hex, want, sizeof(want));
    size_t uri_len = hex_bytes(uri_hex, uri, sizeof(uri));
    size_t params_len = hex_bytes(params_hex, params, sizeof(params));
    size_t body_len = (body_hex != NULL) ? hex_bytes(body_hex, body, sizeof(body)) : 0u;
    size_t n;
    size_t tkl;
    bool same;

    urdos_coap_init(&c, mid, 0x1234u);
    urdos_coap_limit(&c, (uint16_t)URDOS_SCP82_COAP_MESSAGE, URDOS_SCP82_SZX_RESPONSE);
    if (!urdos_coap_begin_scp82(&c, "172.96.0.1", 10u, uri, uri_len, params, params_len, body_len != 0u ? body : NULL, body_len)) {
        return false;
    }
    n = urdos_coap_next(&c, got, sizeof(got), 0u);
    tkl = (n != 0u) ? (got[0] & 0x0Fu) : 0u;
    /* "4002 0001": version 1, Confirmable, POST, the Message ID; the token after the header (RFC 7252 clause 3). */
    same = n == want_len + tkl && (got[0] & 0xF0u) == (want[0] & 0xF0u) && got[1] == want[1] && got[2] == want[2] && got[3] == want[3] &&
           memcmp(&got[4u + tkl], &want[4], want_len - 4u) == 0;
    if (!same) {
        size_t i;

        printf("  annex request differs:");
        for (i = 0u; i < n; i++) {
            printf("%02X", got[i]);
        }
        printf("\n");
    }
    return same;
}

#define ANNEX_HOST "3A3137322E39362E302E31"
#define ANNEX_PATH "86736572766572 0A61646D696E6167656E74"
#define ANNEX_FROM "800A30313233343536373839"
#define ANNEX_URI(q) "8C06736572766572 8C0A61646D696E6167656E74 8D05" q

static void test_annex(void)
{
    urdos_coap c;
    urdos_coap_message m;
    uint8_t in[200];
    uint8_t next[64];
    uint8_t want[64];
    uint8_t first[300];
    size_t n;
    size_t next_len = 0u;
    size_t tkl;
    bool has_next = false;
    const uint8_t *piece = NULL;
    size_t piece_len = 0u;
    urdos_scp82_params p;
    uint8_t uri[64];
    uint8_t params[16];
    size_t uri_len;
    size_t params_len;
    size_t at = 0u;
    uint16_t number = 0u;
    const uint8_t *value = NULL;
    size_t value_len = 0u;

    /* A.1, A.2, A.3: the first request; A.1's second with its response string as body; A.3's error; A.4's resume. */
    CHECK(annex_request("4002 0001" ANNEX_HOST ANNEX_PATH "45636D643D31 EC06EB" ANNEX_FROM, ANNEX_URI("636D643D31"), ANNEX_FROM, NULL, 1u));
    CHECK(annex_request("4002 0002" ANNEX_HOST ANNEX_PATH "45636D643D32 EC06EB" ANNEX_FROM "FF AB07800101230290 00", ANNEX_URI("636D643D32"),
                        ANNEX_FROM, "AB07800101230290 00", 2u));
    CHECK(annex_request("4002 0002" ANNEX_HOST ANNEX_PATH "45636D643D32 ED06EB02" ANNEX_FROM "830104", ANNEX_URI("636D643D32"),
                        ANNEX_FROM "830104", NULL, 2u));
    CHECK(annex_request("4002 0001" ANNEX_HOST ANNEX_PATH "45636D643D33 ED06EB01" ANNEX_FROM "8400", ANNEX_URI("636D643D33"), ANNEX_FROM "8400",
                        NULL, 1u));
    /* An empty SCP82-Params is written all the same ("even if empty"): option 2055 of length 0 after Uri-Query. */
    CHECK(annex_request("4002 0003" ANNEX_HOST ANNEX_PATH "45636D643D31 E006EB", ANNEX_URI("636D643D31"), "", NULL, 3u));
    /* The path "/" (an 'AC' of nothing): no Uri-Path, no Uri-Query. */
    CHECK(annex_request("4002 0004" ANNEX_HOST "EC 06F7" ANNEX_FROM, "", ANNEX_FROM, NULL, 4u));
    /* A.1's response: Location-Path, Location-Query and an empty SCP82-Params; the next URI as an 'AC' value. */
    uri_len = hex_bytes(ANNEX_URI("636D643D31"), uri, sizeof(uri));
    params_len = hex_bytes(ANNEX_FROM, params, sizeof(params));
    urdos_coap_init(&c, 1u, 0x1234u);
    CHECK(urdos_coap_begin_scp82(&c, "172.96.0.1", 10u, uri, uri_len, params, params_len, NULL, 0u));
    n = urdos_coap_next(&c, first, sizeof(first), 0u);
    tkl = (n != 0u) ? (first[0] & 0x0Fu) : 0u;
    n = hex_bytes("60440001", in, sizeof(in));
    in[0] = (uint8_t)(0x60u | tkl);
    memcpy(&in[4], &first[4], tkl);
    n = 4u + tkl;
    n += hex_bytes("86736572766572 0A61646D696E6167656E74 C5636D643D32 E006E6 FF AA0722058 0CA006600", &in[n], sizeof(in) - n);
    CHECK_EQ_U(urdos_coap_take_message(&c, in, n, &piece, &piece_len, &m), URDOS_COAP_DONE);
    CHECK_EQ_U(urdos_coap_code(&c), 0x44u);
    CHECK(piece_len == 9u && piece != NULL && piece[0] == 0xAAu);
    CHECK(m.has_scp82 && m.scp82_len == 0u && m.location_paths == 2u && m.location_queries == 1u);
    CHECK(urdos_scp82_next_uri(&m, next, sizeof(next), &next_len, &has_next) && has_next);
    CHECK(next_len == hex_bytes(ANNEX_URI("636D643D32"), want, sizeof(want)) && memcmp(next, want, next_len) == 0);
    CHECK(!urdos_scp82_next_uri(&m, next, 10u, &next_len, &has_next));
    CHECK(urdos_coap_option_next(&m, &at, &number, &value, &value_len) && number == 8u && value_len == 6u);
    CHECK(urdos_coap_option_next(&m, &at, &number, &value, &value_len) && number == 8u && value_len == 10u);
    CHECK(urdos_coap_option_next(&m, &at, &number, &value, &value_len) && number == 20u && value_len == 5u);
    CHECK(urdos_coap_option_next(&m, &at, &number, &value, &value_len) && number == 2055u && value_len == 0u);
    CHECK(!urdos_coap_option_next(&m, &at, &number, &value, &value_len));
    urdos_coap_finish(&c);
    /* A.2's response: the targeted application in SCP82-Params. */
    CHECK(urdos_coap_begin_scp82(&c, "172.96.0.1", 10u, uri, uri_len, params, params_len, NULL, 0u));
    n = urdos_coap_next(&c, first, sizeof(first), 0u);
    in[0] = (uint8_t)(0x60u | tkl);
    in[2] = first[2];
    in[3] = first[3];
    memcpy(&in[4], &first[4], tkl);
    n = 4u + tkl;
    n += hex_bytes("86736572766572 0A61646D696E6167656E74 C5636D643D32 E906E6 8107A0000000180001 FF AA0722058 0CA006600", &in[n], sizeof(in) - n);
    CHECK_EQ_U(urdos_coap_take_message(&c, in, n, &piece, &piece_len, &m), URDOS_COAP_DONE);
    CHECK(m.has_scp82 && m.scp82_len == 9u && urdos_scp82_params_read(m.scp82, m.scp82_len, &p) == URDOS_SCP82_READ_OK && p.has_target &&
          p.target_len == 7u);
    urdos_coap_finish(&c);
    /* A.1's last response, "6044 0002" and nothing: the defaults, no next URI (the session's end). */
    CHECK(urdos_coap_begin_scp82(&c, "172.96.0.1", 10u, uri, uri_len, params, params_len, NULL, 0u));
    n = urdos_coap_next(&c, first, sizeof(first), 0u);
    in[0] = (uint8_t)(0x60u | tkl);
    in[1] = 0x44u;
    in[2] = first[2];
    in[3] = first[3];
    memcpy(&in[4], &first[4], tkl);
    CHECK_EQ_U(urdos_coap_take_message(&c, in, 4u + tkl, &piece, &piece_len, &m), URDOS_COAP_DONE);
    CHECK(!m.has_scp82 && piece_len == 0u);
    CHECK(urdos_scp82_next_uri(&m, next, sizeof(next), &next_len, &has_next) && !has_next && next_len == 0u);
    urdos_coap_finish(&c);
    /* SCP82-Params twice ("shall occur once"): the second is a supernumerary critical option, the response rejected (RFC 7252 clause 5.4.5). */
    CHECK(urdos_coap_begin_scp82(&c, "172.96.0.1", 10u, uri, uri_len, params, params_len, NULL, 0u));
    n = urdos_coap_next(&c, first, sizeof(first), 0u);
    in[0] = (uint8_t)(0x60u | tkl);
    in[1] = 0x44u;
    in[2] = first[2];
    in[3] = first[3];
    memcpy(&in[4], &first[4], tkl);
    n = 4u + tkl;
    n += hex_bytes("E006FA 00", &in[n], sizeof(in) - n);
    CHECK_EQ_U(urdos_coap_take_message(&c, in, n, &piece, &piece_len, &m), URDOS_COAP_WAIT);
    /* The same response with the option once is taken. */
    n = 4u + tkl;
    n += hex_bytes("E006FA", &in[n], sizeof(in) - n);
    CHECK_EQ_U(urdos_coap_take_message(&c, in, n, &piece, &piece_len, &m), URDOS_COAP_DONE);
    urdos_coap_finish(&c);
    /* An ESipa exchange still rejects a response with SCP82-Params (critical, unknown to it: RFC 7252 clause 5.4.1). */
    urdos_coap_init(&c, 1u, 0x1234u);
    CHECK(urdos_coap_begin(&c, "eim.example.test", 16u, false, 5684u, (const uint8_t *)"\x30\x00", 2u));
    n = urdos_coap_next(&c, first, sizeof(first), 0u);
    tkl = first[0] & 0x0Fu;
    in[0] = (uint8_t)(0x60u | tkl);
    in[1] = 0x44u;
    in[2] = first[2];
    in[3] = first[3];
    memcpy(&in[4], &first[4], tkl);
    n = 4u + tkl;
    n += hex_bytes("E006FA", &in[n], sizeof(in) - n);
    CHECK_EQ_U(urdos_coap_take_message(&c, in, n, &piece, &piece_len, &m), URDOS_COAP_WAIT);
    CHECK_EQ_U(m.code, 0u);
    /* begin_scp82's refusals: an 'AC' that does not read, an SCP82-Params too long, an exchange under way, a NULL body. */
    urdos_coap_init(&c, 1u, 0x1234u);
    CHECK(!urdos_coap_begin_scp82(&c, NULL, 0u, (const uint8_t *)"\x8C\x05\x61", 3u, NULL, 0u, NULL, 0u));
    CHECK(!urdos_coap_begin_scp82(&c, NULL, 0u, (const uint8_t *)"\x8E\x01\x61", 3u, NULL, 0u, NULL, 0u));
    CHECK(!urdos_coap_begin_scp82(&c, NULL, 0u, NULL, 0u, first, URDOS_COAP_SCP82_PARAMS_MAX + 1u, NULL, 0u));
    CHECK(!urdos_coap_begin_scp82(&c, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 3u));
    CHECK(!urdos_coap_begin_scp82(NULL, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u));
    CHECK(urdos_coap_begin_scp82(&c, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u));
    CHECK(!urdos_coap_begin_scp82(&c, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u));
    /* The option walker on nothing and on a cut message. */
    memset(&m, 0, sizeof(m));
    at = 0u;
    CHECK(!urdos_coap_option_next(&m, &at, &number, &value, &value_len));
    CHECK(!urdos_coap_option_next(NULL, &at, &number, &value, &value_len));
    m.options = (const uint8_t *)"\xE0\x06";
    m.options_len = 2u;
    at = 0u;
    CHECK(!urdos_coap_option_next(&m, &at, &number, &value, &value_len));
    m.options = (const uint8_t *)"\x85\x61";
    m.options_len = 2u;
    at = 0u;
    CHECK(!urdos_coap_option_next(&m, &at, &number, &value, &value_len));
    m.options = (const uint8_t *)"\x81";
    m.options_len = 1u;
    at = 0u;
    CHECK(!urdos_coap_option_next(&m, &at, &number, &value, &value_len));
}

/* ---- the parameters (clause 3.7, Table 3-6; Amendment B's completion) ---- */

static void test_parameters(void)
{
    urdos_scp81_params p;
    uint8_t v[400];
    size_t n;

    session_fresh();
    CHECK_EQ_U(urdos_scp81_check_stored(0x85u, stored, stored_len), URDOS_SCP81_TAKEN);
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_TAKEN);
    CHECK(p.coap && p.uri_len == 23u && (uint8_t)p.uri[0] == 0x8Cu && p.kvn == 0x40u && p.kid == 0x01u && p.identity_len == 6u);
    CHECK(p.host_len == 9u && memcmp(p.host, "localhost", 9u) == 0 && p.agent_len == 88u && p.has_ras_ip);
    /* The trigger's '84' with TCP to the same address: Amendment B's session, whose '8C' no one gives. */
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x09\x83\x07\x84\x05\x3C\x03\x02\x1F\x41", 11u, &p), URDOS_SCP81_MISSING);
    /* The trigger's own 'AC' replaces the domain's (clause 3.7's completion, Table 3-6). */
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x0B\x83\x09\x89\x07\xAC\x05\x8C\x03\x72\x61\x6D", 13u, &p), URDOS_SCP81_TAKEN);
    CHECK(p.coap && p.uri_len == 5u && (uint8_t)p.uri[4] == 0x6Du);
    /* An 'AC' that does not read: refused in a trigger and in what a domain stores. */
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x0E\x83\x0C\x89\x0A\xAC\x08\x8D\x01\x61\x8C\x03\x72\x61\x6D", 16u, &p),
               URDOS_SCP81_MALFORMED);
    n = hex_bytes("89 07 AC05 8C03 72616D AC02 8D00", v, sizeof(v));
    CHECK_EQ_U(urdos_scp81_check_stored(0x85u, v, (uint16_t)n), URDOS_SCP81_MALFORMED);
    n = hex_bytes("89 09 AC05 8C03 72616D AC00", v, sizeof(v));
    CHECK_EQ_U(urdos_scp81_check_stored(0x85u, v, (uint16_t)n), URDOS_SCP81_MALFORMED);
    n = hex_bytes("89 04 AC02 8C00", v, sizeof(v));
    CHECK_EQ_U(urdos_scp81_check_stored(0x85u, v, (uint16_t)n), URDOS_SCP81_MALFORMED);
    n = hex_bytes("89 08 8C01 2F AC03 8C0161", v, sizeof(v));
    CHECK_EQ_U(urdos_scp81_check_stored(0x85u, v, (uint16_t)n), URDOS_SCP81_TAKEN);
    /* No 'AC' anywhere: the path "/". */
    store_hex("842535070200000300000239020578470A0947534D4165554943433C03011F413E05217F000001850A0650534B494431024001"
              "890E8A096C6F63616C686F73748B0161");
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_TAKEN);
    CHECK(p.coap && p.uri_len == 0u);
    /* An 'AC' longer than the card keeps (URDOS_SCP81_URI_MAX, 128): '8C' of 127 in an 'AC' of 129. */
    {
        char hex[700];
        size_t i;
        size_t k = (size_t)snprintf(hex, sizeof(hex), "%.*s8981928A096C6F63616C686F73748B0161AC81818C7F", 102, MNO_SD_12_VALUE);

        for (i = 0u; i < 0x7Fu; i++) {
            k += (size_t)snprintf(&hex[k], sizeof(hex) - k, "61");
        }
        store_hex(hex);
        CHECK_EQ_U(stored_len, 51u + 3u + 0x92u);
        CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_TOO_LONG);
    }
    /* No SCP82 at the domain, or an "i" of none the card has: no session. */
    store_mno_sd_12("");
    scp82_none = true;
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_NO_SCP81);
    scp82_none = false;
    scp82_i = 0x08u;
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_NO_SCP81);
    scp82_i = 0x04u;
    urdos_scp82_stored = NULL;
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_NO_SCP81);
    urdos_scp82_stored = &t_store82;
    /* A domain of SCP82 alone is no domain of SCP81: the TCP trigger is refused (MNO-SD-12 has no '81 02 81'). */
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x13\x83\x11\x84\x05\x3C\x03\x02\x1F\x41\x89\x08\xAC\x00\x8C\x04\x2F\x72\x61\x6D", 21u,
                                     &p),
               URDOS_SCP81_NO_SCP81);
}

/*
 * The default stores (C15): MNO-SD-12's sdPersoData as the profile's STORE DATA writes it (DGI '0070', its '85' with 'AC'
 * held to Table 3-6), its key records ('40' '01' the PSK, '40' '02' the DEK) and its install parameters' '81 02 82 04';
 * the session's parameters and key read through the build's own stores, and a session on them.
 */
static void test_default_store(void)
{
    static const char perso[] = "0070B68581B3" MNO_SD_12_VALUE;
    urdos_sd_record record;
    urdos_sd_install_params ip;
    urdos_scp81_params p;
    uint8_t dgis[200];
    uint8_t value[200];
    uint8_t want[200];
    size_t n;
    size_t got = 0u;
    uint8_t i = 0u;

    /* An image with room for the Data Store's parts and the key records (TEST_IMAGE_SD_PERSO). */
    session_fresh_image(false, 0u, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_PERSO);
    n = hex_bytes(perso, dgis, sizeof(dgis));
    CHECK_EQ_U(n, 185u);
    test_work_begins();
    CHECK_EQ_U(urdos_sd_store_dgis(card.fs, 0u, dgis, n), URDOS_SD_STORE_OK);
    memset(&record, 0, sizeof(record));
    record.version = 0x40u;
    record.id = 0x01u;
    record.count = 1u;
    record.c[0].type = 0x85u;
    record.c[0].len = 32u;
    record.values_len = 32u;
    CHECK_EQ_U(hex_bytes(MNO_SD_12_PSK, record.values, sizeof(record.values)), 32u);
    CHECK_EQ_U(urdos_sd_record_profile(card.fs, 0u, &record), URDOS_SW_OK);
    memset(&record, 0, sizeof(record));
    record.version = 0x40u;
    record.id = 0x02u;
    record.count = 1u;
    record.c[0].type = 0x88u;
    record.c[0].len = 16u;
    record.values_len = 16u;
    CHECK_EQ_U(hex_bytes(MNO_SD_12_DEK, record.values, sizeof(record.values)), 16u);
    CHECK_EQ_U(urdos_sd_record_profile(card.fs, 0u, &record), URDOS_SW_OK);
    CHECK(urdos_sd_install_params_read(card.fs, 0u, true, &ip));
    ip.scp_count = 2u;
    ip.scp[0][0] = 0x80u;
    ip.scp[0][1] = 0x00u;
    ip.scp[1][0] = 0x82u;
    ip.scp[1][1] = 0x04u;
    CHECK_EQ_U(urdos_sd_install_params_write(card.fs, 0u, &ip), URDOS_FS_OK);
    test_work_ends();
    /* TCA v3.4 clause 8.2.6.24's check: the domain gives back its '85' as the sdPersoData wrote it. */
    CHECK(urdos_sd_store_get(card.fs, 0u, 0x85u, value, sizeof(value), &got));
    CHECK(got == hex_bytes(MNO_SD_12_VALUE, want, sizeof(want)) && memcmp(value, want, got) == 0);
    CHECK(urdos_scp82_domain_options(&card, 0u, &i) && i == 0x04u);
    CHECK(!urdos_scp82_domain_options(&card, 3u, &i));
    CHECK(!urdos_scp82_domain_options(NULL, 0u, &i));
    CHECK(!urdos_scp82_domain_options(&card, URDOS_SCP81_DOMAIN_PLATFORM, &i));
    urdos_scp81_stored = &urdos_scp81_default_store;
    urdos_scp82_stored = &urdos_scp82_default_store;
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_TAKEN);
    CHECK(p.coap && p.uri_len == 23u && p.agent_len == 88u);
    /* The key the default store gives (C15): the record's, wiped from the copy the session takes. */
    {
        uint8_t type = 0u;
        uint8_t key[64];
        uint8_t key_len = 0u;

        CHECK(urdos_sd_scp81_key(&card, 0u, 0x40u, 0x01u, &type, key, sizeof(key), &key_len));
        CHECK(type == 0x85u && key_len == 32u && key[0] == 0xF0u && key[31] == 0x21u);
        CHECK(!urdos_sd_scp81_key(&card, 0u, 0x40u, 0x05u, &type, key, sizeof(key), &key_len));
        urdos_wipe(key, sizeof(key));
    }
    plan(0x44u, NULL, NULL, "", NULL);
    CHECK_EQ_U(trigger_hex("8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(600u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && dg.key_len == 32u && dg.key[0] == 0xF0u && dg.key[31] == 0x21u);
    /* Without the PSK record the domain has no key of the parameters' KVN and KID: no session. */
    test_work_begins();
    CHECK_EQ_U(urdos_sd_record_delete(card.fs, 0u, 0x40u, 0x01u), URDOS_FS_OK);
    test_work_ends();
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_NO_SCP81);
    /* Without '81 02 82' in the install parameters the domain has no SCP82. */
    urdos_scp81_stored = &t_store;
    test_work_begins();
    ip.scp_count = 1u;
    CHECK_EQ_U(urdos_sd_install_params_write(card.fs, 0u, &ip), URDOS_FS_OK);
    test_work_ends();
    CHECK(!urdos_scp82_domain_options(&card, 0u, &i));
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_NO_SCP81);
}

/* ---- the session ---- */

#define RAM_GET_DATA "AA07 2205 80CA006600"

static void test_nominal(void)
{
    char agent[200];
    char hex[400];

    session_fresh();
    agent_tlv(agent, sizeof(agent));
    plan(0x44u, "ram/admin", "cmd=2", "", RAM_GET_DATA);
    plan(0x44u, NULL, NULL, NULL, NULL);
    CHECK_EQ_U(trigger_hex("8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(600u, idle);
    CHECK(idle());
    CHECK_EQ_U(card.scp81.ended, URDOS_SCP81_END_DONE);
    /* The OPEN CHANNEL of MNO-SD-12's '84': UDP to 127.0.0.1 port 8001 (clause 3.7). */
    CHECK(srig.opens == 1u && srig.udp && srig.port == 8001u && srig.address_len == 5u && srig.address[1] == 0x7Fu && srig.address[4] == 1u);
    /* The DTLS session with the domain's PSK, "i" '04' and the fragment of 512 (clause 3.3). */
    CHECK(dg.begun == 1u && dg.identity_len == 6u && memcmp(dg.identity, "PSKID1", 6u) == 0 && dg.key_len == 32u && dg.versions == 0x04u &&
          dg.max_fragment == 1u && !dg.layer_given);
    /* The handshake datagram of 300 went whole, in a stored piece and one sent immediately (TS 102 223 clause 6.4.30). */
    CHECK(ras.hellos == 1u && ras.hello_len == DG_HELLO && srig.stored >= 1u && srig.sdu_max >= DG_HELLO);
    /* The first request: POST, Confirmable, Uri-Host localhost, /ram/admin?cmd=first, SCP82-Params '80' the Agent ID. */
    CHECK_EQ_U(ras.messages, 2u);
    CHECK(ras.seen[0].type == 0u && ras.seen[0].code == 0x02u && strcmp(ras.seen[0].host, "localhost") == 0 &&
          strcmp(ras.seen[0].path, "ram/admin") == 0 && strcmp(ras.seen[0].query, "cmd=first") == 0 && ras.seen[0].payload_len == 0u &&
          ras.seen[0].params_count == 1u && ras.seen[0].other_critical == 0u);
    CHECK(params_are(0u, agent));
    /* The second: the next URI of Location-Path and Location-Query, the response string, no '82' (RAM response is the default). */
    CHECK(strcmp(ras.seen[1].path, "ram/admin") == 0 && strcmp(ras.seen[1].query, "cmd=2") == 0);
    CHECK(params_are(1u, agent));
    CHECK(ras.seen[1].payload_len > 7u && ras.seen[1].payload[0] == 0xABu && ras.seen[1].payload[2] == 0x80u &&
          ras.seen[1].payload[ras.seen[1].payload_len - 2u] == 0x90u && ras.seen[1].payload[ras.seen[1].payload_len - 1u] == 0x00u);
    CHECK(ras.seen[0].mid != ras.seen[1].mid && ras.seen[0].token_len != 0u);
    CHECK_EQ_U(srig.closes, 1u);
    CHECK(dg.ends >= 1u);
    CHECK_EQ_U(card.scp81.strings, 1u);
    CHECK_EQ_U(card.scp81.requests, 2u);
    /* TIMER 07 armed while the card waits for each answer (RTX), never run out: nothing sent twice. */
    CHECK(srig.timer_starts[7] >= 1u && srig.expiries == 0u && ras.repeats == 0u && ras.hellos == 1u);
    /* The same over a trigger whose '84' is the domain's and whose 'AC' is its own. */
    session_fresh();
    plan(0x44u, NULL, NULL, NULL, NULL);
    CHECK_EQ_U(trigger_hex("810B 8309 8907 AC05 8C03 72616D"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && ras.messages == 1u && strcmp(ras.seen[0].path, "ram") == 0 &&
          ras.seen[0].query[0] == '\0');
    /* A Location-Query alone is a next URI too: the path "/" and the query (Table 3-3). */
    session_fresh();
    plan(0x44u, NULL, "cmd=9", "", RAM_GET_DATA);
    plan(0x44u, NULL, NULL, NULL, NULL);
    CHECK_EQ_U(trigger_hex("8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(600u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && ras.messages == 2u && card.scp81.strings == 1u);
    CHECK(ras.messages == 2u && ras.seen[1].path[0] == '\0' && strcmp(ras.seen[1].query, "cmd=9") == 0);
    (void)hex;
}

static void test_targets(void)
{
    char agent[200];
    char hex[400];
    char params[96];
    urdos_rfm instance;
    size_t i;

    /* An RFM instance by its AID with SCP82-Content-Type '02' (TS 102 226 v19 Annex D): the response's '82 03'. */
    session_fresh();
    agent_tlv(agent, sizeof(agent));
    CHECK(urdos_rfm_read(card.fs, 0u, &instance));
    i = (size_t)snprintf(params, sizeof(params), "81%02X", (unsigned)instance.aid_len);
    for (size_t k = 0u; k < instance.aid_len; k++) {
        i += (size_t)snprintf(&params[i], sizeof(params) - i, "%02X", instance.aid[k]);
    }
    (void)snprintf(&params[i], sizeof(params) - i, "820102");
    plan(0x44u, "2", NULL, params, "AA09 2207 00A4000C023F00");
    /* An unknown application (a target of 5), then the MNO-SD by its own AID with RAM. */
    plan(0x44u, "3", NULL, "8105A000000099", RAM_GET_DATA);
    plan(0x44u, "4", NULL, "8108A000000151000000", RAM_GET_DATA);
    plan(0x44u, NULL, NULL, "", NULL);
    CHECK_EQ_U(trigger_hex("8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(900u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && ras.messages == 4u);
    (void)snprintf(hex, sizeof(hex), "%s820103", agent);
    CHECK(params_are(1u, hex));
    CHECK(ras.seen[1].payload_len == 9u && ras.seen[1].payload[0] == 0xABu && ras.seen[1].payload[5] == 0x23u);
    (void)snprintf(hex, sizeof(hex), "%s830102", agent);
    CHECK(params_are(2u, hex));
    CHECK_EQ_U(ras.seen[2].payload_len, 0u);
    CHECK(params_are(3u, agent));
    CHECK(ras.seen[3].payload_len > 7u && ras.seen[3].payload[0] == 0xABu);
    CHECK(strcmp(ras.seen[1].path, "2") == 0 && strcmp(ras.seen[2].path, "3") == 0 && strcmp(ras.seen[3].path, "4") == 0);
}

static void test_refusals(void)
{
    static const struct {
        uint8_t code;
        const char *params;
        const char *payload;
        uint8_t end;
        const char *why;
    } rows[] = {
        { 0x84u, "", NULL, URDOS_SCP81_END_HTTP, "4.04: only 2.04 is success" },
        { 0xA0u, "", NULL, URDOS_SCP81_END_HTTP, "5.00" },
        { 0x45u, "", NULL, URDOS_SCP81_END_HTTP, "2.05 is no success of SCP82 either" },
        { 0x44u, "8105A0", RAM_GET_DATA, URDOS_SCP81_END_HTTP, "a cut TLV" },
        { 0x44u, "820100 8105A000000001", RAM_GET_DATA, URDOS_SCP81_END_HTTP, "out of Table 3-5's order" },
        { 0x44u, "8104A0000000", RAM_GET_DATA, URDOS_SCP81_END_HTTP, "a target of 4" },
        { 0x44u, "830109", RAM_GET_DATA, URDOS_SCP81_END_HTTP, "a status of no row" },
        { 0x44u, "8500", RAM_GET_DATA, URDOS_SCP81_END_HTTP, "a tag of no row" },
        { 0x44u, "820101", RAM_GET_DATA, URDOS_SCP81_END_HTTP, "a body of the content type RAM response" },
        { 0x44u, "82029001", RAM_GET_DATA, URDOS_SCP81_END_HTTP, "a proprietary content type" },
    };
    size_t i;

    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        session_fresh();
        plan(rows[i].code, "2", NULL, rows[i].params, rows[i].payload);
        CHECK_EQ_U(trigger_hex("8100"), URDOS_SCP81_TAKEN);
        (void)scp81_rig_run(500u, idle);
        if (!idle() || card.scp81.ended != rows[i].end || card.scp81.strings != 0u || ras.messages != 1u) {
            CHECK(false);
            printf("  refusal %zu (%s): idle %d end %u strings %u messages %u\n", i, rows[i].why, (int)idle(), card.scp81.ended,
                   card.scp81.strings, ras.messages);
        }
    }
    /* A request-only TLV in a response is passed over: '80' and '84' there change nothing. */
    session_fresh();
    plan(0x44u, NULL, NULL, "800161 8400", NULL);
    CHECK_EQ_U(trigger_hex("8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(500u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE);
    /* An empty Location-Path segment (the RAS's "/") has no 'AC' form ('8C' is "1-n", Table 3-6): the session closes. */
    session_fresh();
    plan(0x44u, "/", NULL, "", RAM_GET_DATA);
    CHECK_EQ_U(trigger_hex("8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(500u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_HTTP && card.scp81.strings == 0u && ras.messages == 1u);
    /* A DTLS client that cannot begin: resources. */
    session_fresh();
    dg.refuse = true;
    CHECK_EQ_U(trigger_hex("8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_RESOURCES);
    /* No DTLS client in the build: the same. */
    session_fresh();
    urdos_scp82_tls = NULL;
    CHECK_EQ_U(trigger_hex("8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_RESOURCES);
    urdos_scp82_tls = &dg_ops;
}

/* Retransmission (RFC 6347 clause 4.2.4, RFC 7252 clause 4.2) through TIMER MANAGEMENT; a handshake that never ends. */
static void test_retransmission(void)
{
    char agent[200];

    /* The first handshake datagram lost: the timer, the datagram again, the session. */
    session_fresh();
    ras.drop_hellos = 1u;
    plan(0x44u, NULL, NULL, "", NULL);
    CHECK_EQ_U(trigger_hex("8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(600u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && ras.hellos == 2u && dg.hellos == 2u && srig.timer_starts[7] >= 1u &&
          srig.timer_value[7] == 1u && srig.expiries >= 1u);
    /* The first CoAP request unanswered: the same message again, the same Message ID. */
    session_fresh();
    agent_tlv(agent, sizeof(agent));
    ras.ignore = 1u;
    plan(0x44u, NULL, NULL, "", NULL);
    CHECK_EQ_U(trigger_hex("8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(800u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && ras.messages == 2u && ras.repeats == 1u && srig.timer_starts[7] >= 1u &&
          card.scp81.requests == 1u);
    CHECK(params_are(1u, agent));
    /* No server at all: the handshake times out, a connection failure, no session retry, not a security end. */
    session_fresh();
    ras.drop_hellos = 100u;
    CHECK_EQ_U(trigger_hex("8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(2000u, idle);
    CHECK(idle() && card.scp81.ended != URDOS_SCP81_END_SECURITY && card.scp81.ended != URDOS_SCP81_END_NONE && ras.messages == 0u &&
          dg.hellos == 4u);
    printf("  scp82: a RAS that never answers the handshake ends the session with %u after %u attempts\n", card.scp81.ended, srig.opens);
    /* With the RAS IP Retry Policy of the domain ('8A' of Table 3-4: two retries): three connections. */
    session_fresh();
    store_mno_sd_12("8A07000225030000 00");
    ras.drop_hellos = 100u;
    CHECK_EQ_U(trigger_hex("8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(4000u, idle);
    CHECK(idle() && srig.opens == 3u && card.scp81.ended != URDOS_SCP81_END_SECURITY);
    /* A terminal without TIMER MANAGEMENT: the wait goes on with no timer (the server's own retransmissions). */
}

/* A breakdown after the first request (clause 3.5): the Session Retry Policy, a new DTLS session, '84' and the last URI. */
static void test_breakdown(void)
{
    char agent[200];
    char hex[300];

    session_fresh();
    agent_tlv(agent, sizeof(agent));
    store_mno_sd_12("8607000125030000 00");
    plan(0x44u, "ram/admin", "cmd=2", "", RAM_GET_DATA);
    plan(0x44u, NULL, NULL, "", NULL);
    /* Every message of the second request lost, MAX_RETRANSMIT and more: the exchange fails with a timeout. */
    ras.ignore_from = 2u;
    CHECK_EQ_U(trigger_hex("8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(3000u, NULL);
    printf("  scp82 breakdown: end %u, %u messages, %u opens, %u begun\n", card.scp81.ended, ras.messages, srig.opens, dg.begun);
    CHECK(srig.opens >= 2u && dg.begun >= 2u);
    /* The resumed request: the URI of the last string's next, '84' after the Agent ID, no body. */
    if (ras.messages >= 7u && ras.messages <= SEEN_MAX) {
        msg_t *r = &ras.seen[ras.messages - 1u];

        (void)snprintf(hex, sizeof(hex), "%s8400", agent);
        CHECK(strcmp(r->query, "cmd=2") == 0);
        CHECK(params_are(ras.messages - 1u, hex));
        CHECK_EQ_U(r->payload_len, 0u);
    } else {
        CHECK(false);
    }
}

/* Block-wise transfers (clause 3.3: "Support of block-wise CoAP ... is mandatory"), and Request-Tag. */
static void test_blocks(void)
{
    char script[1400];
    size_t at;
    unsigned i;

    /* A command string of 3 blocks of 256 octets in Block2 (RFC 7959 clause 2.4): 34 SELECT MF of RFM. */
    session_fresh();
    at = (size_t)snprintf(script, sizeof(script), "AA820132");
    for (i = 0u; i < 34u; i++) {
        at += (size_t)snprintf(&script[at], sizeof(script) - at, "2207 00A4000C023F00");
    }
    {
        urdos_rfm instance;
        char params[96];
        size_t k;
        size_t n;

        CHECK(urdos_rfm_read(card.fs, 0u, &instance));
        n = (size_t)snprintf(params, sizeof(params), "81%02X", (unsigned)instance.aid_len);
        for (k = 0u; k < instance.aid_len; k++) {
            n += (size_t)snprintf(&params[n], sizeof(params) - n, "%02X", instance.aid[k]);
        }
        (void)snprintf(&params[n], sizeof(params) - n, "820102");
        plan(0x44u, "2", NULL, params, script);
    }
    plan(0x44u, NULL, NULL, "", NULL);
    CHECK_EQ_U(ras.plan[0].payload_len, 310u);
    CHECK_EQ_U(trigger_hex("8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(1500u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && ras.block2s == 1u && card.scp81.strings == 1u);
    CHECK(ras.answered == 2u && ras.seen[ras.messages - 1u].payload_len != 0u);
    /* A response string longer than one request's room: Block1 with Request-Tag (RFC 9175), 2.31 Continue between. */
    session_fresh();
    at = (size_t)snprintf(script, sizeof(script), "AA%02X", 7u * 30u > 127u ? 0x81u : 0u);
    at = (size_t)snprintf(script, sizeof(script), "AA81D2");
    for (i = 0u; i < 30u; i++) {
        at += (size_t)snprintf(&script[at], sizeof(script) - at, "2205 80CA006600");
    }
    plan(0x44u, "2", NULL, "", script);
    plan(0x44u, NULL, NULL, "", NULL);
    CHECK_EQ_U(trigger_hex("8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(2000u, idle);
    printf("  scp82 blocks: body %zu octets in %u Block1 messages, %u with Request-Tag, end %u\n", ras.body_len, ras.block1s, ras.tags,
           card.scp81.ended);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && ras.block1s >= 2u && ras.tags == ras.block1s && ras.body_len > 300u &&
          ras.body[0] == 0xABu);    /*
     * The response string is the room's (URDOS_SCP81_RESPONSE_MAX) and ends as TS 102 226 v19 clause 5.2.1.1 says:
     * the eleventh GET DATA's R-APDU cut with '62 F1', the processing terminated there ('80 01 0B', not thirty),
     * every R-APDU before it whole with '90 00' (read by tests/ram_long.h, Tables 5.10 and 5.11); the sixteenth in
     * a build without the applet runtime, whose '66' is shorter (tests/support.h TEST_MNO_SD_GD66_WHOLE).
     */
    {
        ram_long r = ram_long_read(ras.body, ras.body_len);

        CHECK(ras.body_len <= URDOS_SCP81_RESPONSE_MAX && ras.body_len + 9u >= URDOS_SCP81_RESPONSE_MAX);
        CHECK(r.reads && r.executed == TEST_MNO_SD_GD66_WHOLE + 1u && r.r_apdus == TEST_MNO_SD_GD66_WHOLE + 1u &&
              r.ok == TEST_MNO_SD_GD66_WHOLE && r.last_sw == 0x62F1u && r.last_data > 0u && r.last_data < TEST_MNO_SD_GD66_LEN);
    }
    /* The same in the indefinite form (Table 5.10a): every C-APDU's R-APDU, the last cut with '62 F1', then '00 00'. */
    session_fresh();
    at = (size_t)snprintf(script, sizeof(script), "AE80");
    for (i = 0u; i < 30u; i++) {
        at += (size_t)snprintf(&script[at], sizeof(script) - at, "2205 80CA006600");
    }
    (void)snprintf(&script[at], sizeof(script) - at, "0000");
    plan(0x44u, "2", NULL, "", script);
    plan(0x44u, NULL, NULL, "", NULL);
    CHECK_EQ_U(trigger_hex("8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(2000u, idle);
    {
        ram_long r = ram_long_read(ras.body, ras.body_len);

        CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && ras.body_len <= URDOS_SCP81_RESPONSE_MAX);
        CHECK(r.reads && ras.body[0] == 0xAFu && r.r_apdus == TEST_MNO_SD_GD66_WHOLE + 1u && r.ok == TEST_MNO_SD_GD66_WHOLE &&
              r.last_sw == 0x62F1u && r.last_data < TEST_MNO_SD_GD66_LEN);
    }
}

/* ---- power cuts through the session's commit points ---- */

/* EF PL (2F05) through the card's own commands: its first two octets. */
static uint16_t ef_pl(void)
{
    if (run_hex("00A4000C022F05") != 0x9000u || run_hex("00B0000002") != 0x9000u || out_len < 4u) {
        return 0xFFFFu;
    }
    return (uint16_t)((out[0] << 8) | out[1]);
}

/* A session of one RFM string that writes EF PL "6465" (TS 102 226 v19 clause 7.5), on the stored backing b. */
static bool pl_session(void)
{
    urdos_rfm instance;
    char params[96];
    size_t k;
    size_t n;

    memset(&dg, 0, sizeof(dg));
    dg.expiries_max = 3u;
    memset(&ras, 0, sizeof(ras));
    if (!urdos_rfm_read(card.fs, 0u, &instance)) {
        return false;
    }
    n = (size_t)snprintf(params, sizeof(params), "81%02X", (unsigned)instance.aid_len);
    for (k = 0u; k < instance.aid_len; k++) {
        n += (size_t)snprintf(&params[n], sizeof(params) - n, "%02X", instance.aid[k]);
    }
    (void)snprintf(&params[n], sizeof(params) - n, "820102");
    plan(0x44u, "2", NULL, params, "AA12 2207 00A4000C022F05 2207 00D60000026465");
    plan(0x44u, NULL, NULL, "", NULL);
    urdos_scp81_stored = &t_store;
    urdos_scp82_stored = &t_store82;
    urdos_scp82_tls = &dg_ops;
    urdos_toolkit_applications = with_scp81;
    memset(&srig, 0, sizeof(srig));
    srig.exchange = ras_exchange;
    srig.opened = ras_opened;
    scp81_rig_reset();
    if (trigger_hex("8100") != URDOS_SCP81_TAKEN) {
        return false;
    }
    (void)scp81_rig_run(800u, idle);
    return idle() && card.scp81.ended == URDOS_SCP81_END_DONE;
}

static void test_power_cuts(void)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    unsigned b;

    for (b = 0u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        uint16_t before;
        uint16_t after;
        unsigned long total;
        unsigned long cut;
        unsigned n_before = 0u;
        unsigned n_after = 0u;
        unsigned refusals = 0u;

        session_fresh_on(true, b);
        /* EF PL as the image has it, then the session's whole run: its flash operations counted. */
        before = ef_pl();
        if (card_flash.api.size > sizeof(image)) {
            CHECK(false);
            return;
        }
        memcpy(image, card_flash.bytes, card_flash.api.size);
        CHECK(power_cycle());
        card_flash.ops = 0u;
        CHECK(pl_session());
        total = card_flash.ops;
        after = ef_pl();
        CHECK(total > 0u && before != 0xFFFFu && after == 0x6465u && before != after);
        for (cut = 1u; cut <= total; cut++) {
            uint16_t now;
            unsigned style;

            /* Each operation cut in each of the flash model's three ways: nothing of it done, a part, all of it. */
            for (style = 0u; style < 3u; style++) {
                memcpy(card_flash.bytes, image, card_flash.api.size);
                if (!power_cycle()) {
                    CHECK(false);
                    return;
                }
                card_flash.ops = 0u;
                card_flash.cut_at = cut;
                card_flash.style = (style == 0u) ? CUT_NOTHING : (style == 1u) ? CUT_PART : CUT_ALL;
                card_flash.rng = (uint32_t)((cut * 3u + style) * 104729u) | 1u;
                (void)pl_session();
                card_flash.cut_at = 0u;
                if (!power_cycle()) {
                    CHECK(false);
                    printf("  scp82 %s store: after a cut at operation %lu the card does not start\n", test_stored_name(b), cut);
                    return;
                }
                /* The session is RAM: a cut ends it (clause 3.6, "A Card Reset occurs"); the file is the one before or after. */
                CHECK(!urdos_scp81_active(&card));
                now = ef_pl();
                if (now != before && now != after) {
                    CHECK(false);
                    printf("  scp82 %s store: after a cut at operation %lu EF PL is %04X\n", test_stored_name(b), cut, now);
                    return;
                }
                n_before += (now == before) ? 1u : 0u;
                n_after += (now == after) ? 1u : 0u;
                CHECK(!card_flash.violation);
            }
        }
        /* Again after the cuts: the session runs whole. */
        memcpy(card_flash.bytes, image, card_flash.api.size);
        CHECK(power_cycle());
        CHECK(pl_session() && ef_pl() == 0x6465u);
        /* A flash that refuses while the card stays powered: from each operation on (tests/test_card_store.c's rule). */
        for (cut = 1u; cut <= total; cut++) {
            memcpy(card_flash.bytes, image, card_flash.api.size);
            if (!power_cycle()) {
                CHECK(false);
                return;
            }
            card_flash.ops = 0u;
            card_flash.refuse_from = cut;
            if (!pl_session()) {
                refusals++;
                CHECK(idle() && card.scp81.ended != URDOS_SCP81_END_DONE);
            }
            card_flash.refuse_from = 0u;
            CHECK(power_cycle());
            CHECK(ef_pl() == before || ef_pl() == after);
        }
        CHECK(n_before > 0u && n_after > 0u);
        printf("  scp82 %s store: the session's %lu flash operations each cut three ways: %u times EF PL before, %u after; %u refusals ended it\n",
               test_stored_name(b), total, n_before, n_after, refusals);
    }
}

void test_scp82(void)
{
    const urdos_scp81_store *store = urdos_scp81_stored;
    const urdos_scp82_store *store82 = urdos_scp82_stored;
    const urdos_scp82_tls_ops *tls = urdos_scp82_tls;
    const urdos_toolkit_application *const *apps = urdos_toolkit_applications;

    scp82_tables();
    test_params();
    test_uri();
    test_annex();
    test_parameters();
    test_default_store();
    test_nominal();
    test_targets();
    test_refusals();
    test_retransmission();
    test_breakdown();
    test_blocks();
    test_power_cuts();
    urdos_scp81_stored = store;
    urdos_scp82_stored = store82;
    urdos_scp82_tls = tls;
    urdos_toolkit_applications = apps;
    printf("scp82: Tables 3-2 (8 of 8), 3-5 (5 of 5), 3-6 (6 of 6), the content types (6) and their ranges (4); Annex A.1 to A.4's "
           "octets; MNO-SD-12's parameters; sessions over UDP with RAM, RFM, targets, refusals, retransmissions, a breakdown, blocks "
           "and power cuts\n");
}
