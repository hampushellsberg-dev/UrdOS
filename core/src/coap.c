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
 * UrdOS: the CoAP client of ESipa over CoAP (urdos/coap.h; SGP.32 v1.3 clause 6.2; RFC 7252, RFC 7959, RFC 9175).
 * Nothing here allocates or keeps a message: a message to send is written into the caller's buffer from the exchange's
 * state each time (a retransmission is the same message written again), and a message read hands its payload out in
 * place.
 */
#include <string.h>

#include "urdos/coap.h"

/* RFC 7252 clause 3: Ver 1, the 4-octet header, the payload marker. */
#define VERSION 1u
#define HEADER 4u
#define MARKER 0xFFu
/* The token of the client's requests: 2 octets, a counter (clause 5.3.1: over DTLS no randomness is needed against spoofing). */
#define TOKEN_LEN 2u
#define TAG_LEN 2u

/* SGP.32 v1.3 clause 6.1.1: "POST /gsma/rsp2/asn1", one Uri-Path a segment (clause 6.2; RFC 7252 clause 6.4 step 8). */
static const char *const path[] = { "gsma", "rsp2", "asn1" };
/* SGP.32 v1.3 clause 6.2: X-Admin-Protocol, "'01 03 00' for v1.3.0". */
static const uint8_t admin_protocol[3] = { 0x01u, 0x03u, 0x00u };

typedef struct {
    uint16_t number;
    bool critical;
    bool repeatable;
    uint16_t min;
    uint16_t max;
} option_row;

static const option_row option_rows[] = {
#define URDOS_COAP_OPTION_ROW(number, name, critical, repeatable, min, max) { (number), (critical), (repeatable), (min), (max) },
    URDOS_COAP_OPTION_TABLE(URDOS_COAP_OPTION_ROW)
#undef URDOS_COAP_OPTION_ROW
};

size_t urdos_coap_uint(uint32_t value, uint8_t out[4])
{
    size_t n = 0u;
    size_t i;

    while (n < 4u && (value >> (8u * n)) != 0u) {
        n++;
    }
    for (i = 0u; i < n; i++) {
        out[i] = (uint8_t)(value >> (8u * (n - 1u - i)));
    }
    return n;
}

/* RFC 7252 clause 3.1: a delta or length as its nibble and the octets after it. */
static size_t extended(uint32_t v, uint8_t *nibble, uint8_t ext[2])
{
    if (v < 13u) {
        *nibble = (uint8_t)v;
        return 0u;
    }
    if (v < 269u) {
        *nibble = 13u;
        ext[0] = (uint8_t)(v - 13u);
        return 1u;
    }
    *nibble = 14u;
    ext[0] = (uint8_t)((v - 269u) >> 8);
    ext[1] = (uint8_t)(v - 269u);
    return 2u;
}

size_t urdos_coap_put_option(uint8_t *out, size_t cap, uint16_t previous, uint16_t number, const uint8_t *value, size_t len)
{
    uint8_t dn;
    uint8_t ln;
    uint8_t dext[2];
    uint8_t lext[2];
    size_t dl;
    size_t ll;
    size_t total;

    if (number < previous || len > 0xFFFFu + 269u || (len != 0u && value == NULL)) {
        return 0u;
    }
    dl = extended((uint32_t)(number - previous), &dn, dext);
    ll = extended((uint32_t)len, &ln, lext);
    total = 1u + dl + ll + len;
    if (out == NULL) {
        /* Counted only. */
        return total;
    }
    if (total > cap) {
        return 0u;
    }
    out[0] = (uint8_t)((dn << 4) | ln);
    memcpy(&out[1], dext, dl);
    memcpy(&out[1u + dl], lext, ll);
    if (len != 0u) {
        memcpy(&out[1u + dl + ll], value, len);
    }
    return total;
}

/* ---- reading ---- */

static uint32_t read_uint(const uint8_t *v, size_t n)
{
    uint32_t x = 0u;
    size_t i;

    for (i = 0u; i < n; i++) {
        x = (x << 8) | v[i];
    }
    return x;
}

/* One option of a message read: the table's rows kept, an unknown or misfit one passed over or marked (clause 5.4.1). */
static void take_option(urdos_coap_message *m, uint16_t number, const uint8_t *v, size_t len, uint32_t *seen)
{
    size_t i;
    const option_row *row = NULL;

    for (i = 0u; i < sizeof(option_rows) / sizeof(option_rows[0]); i++) {
        if (option_rows[i].number == number) {
            row = &option_rows[i];
            break;
        }
    }
    /*
     * RFC 7252 clause 5.4.3: a length outside the defined range "MUST be treated like an unrecognized option"; clause
     * 5.4.5: each supernumerary occurrence of a non-repeatable option likewise. Unrecognized: critical rejects (clause
     * 5.4.1), elective is "silently ignored".
     */
    if (row != NULL && (len < row->min || len > row->max || (!row->repeatable && (*seen & ((uint32_t)1u << i)) != 0u))) {
        m->bad_option = true;
        row = NULL;
    }
    if (row == NULL) {
        if ((number & 1u) != 0u) {
            m->unknown_critical = true;
        }
        return;
    }
    *seen |= (uint32_t)1u << i;
    switch (number) {
    case URDOS_COAP_OPTION_LOCATION_PATH:
        /* Counted, walked in order by urdos_coap_option_next (Amendment M v1.0 Table 3-3). */
        m->location_paths = (uint8_t)(m->location_paths < 0xFFu ? m->location_paths + 1u : 0xFFu);
        break;
    case URDOS_COAP_OPTION_LOCATION_QUERY:
        m->location_queries = (uint8_t)(m->location_queries < 0xFFu ? m->location_queries + 1u : 0xFFu);
        break;
    case URDOS_COAP_OPTION_URI_QUERY:
        m->scp82_only = true;
        break;
    case URDOS_COAP_OPTION_SCP82_PARAMS:
        m->scp82_only = true;
        m->has_scp82 = true;
        m->scp82 = v;
        m->scp82_len = (uint16_t)len;
        break;
    case URDOS_COAP_OPTION_BLOCK1:
        m->has_block1 = true;
        m->block1 = read_uint(v, len);
        break;
    case URDOS_COAP_OPTION_BLOCK2:
        m->has_block2 = true;
        m->block2 = read_uint(v, len);
        break;
    case URDOS_COAP_OPTION_SIZE2:
        m->has_size2 = true;
        m->size2 = read_uint(v, len);
        break;
    case URDOS_COAP_OPTION_ECHO:
        m->has_echo = true;
        m->echo_len = (uint8_t)len;
        memcpy(m->echo, v, len);
        break;
    default:
        /* Known and of no use to a response's reader (Content-Format, Max-Age, ...), or a request's own. */
        break;
    }
}

urdos_coap_parse_result urdos_coap_parse(const uint8_t *in, size_t len, urdos_coap_message *m)
{
    size_t at = HEADER;
    uint32_t number = 0u;
    uint32_t seen = 0u;

    memset(m, 0, sizeof(*m));
    if (in == NULL || len < HEADER || (in[0] >> 6) != VERSION) {
        /* Clause 3: "Messages with unknown version numbers MUST be silently ignored." */
        return URDOS_COAP_NOT_COAP;
    }
    m->type = (uint8_t)((in[0] >> 4) & 3u);
    m->token_len = (uint8_t)(in[0] & 0x0Fu);
    m->code = in[1];
    m->mid = (uint16_t)((in[2] << 8) | in[3]);
    /* Clause 3: "Lengths 9-15 are reserved, MUST NOT be sent, and MUST be processed as a message format error." */
    if (m->token_len > 8u || len - at < m->token_len) {
        return URDOS_COAP_FORMAT_ERROR;
    }
    /* Clause 4.1: an Empty message "MUST" have TKL 0 and nothing after the Message ID. */
    if (m->code == URDOS_COAP_EMPTY && (m->token_len != 0u || len != HEADER)) {
        return URDOS_COAP_FORMAT_ERROR;
    }
    memcpy(m->token, &in[at], m->token_len);
    at += m->token_len;
    m->options = &in[at];
    m->options_len = len - at;
    while (at < len) {
        uint8_t first = in[at++];
        uint32_t delta = first >> 4;
        uint32_t olen = first & 0x0Fu;

        if (first == MARKER) {
            /* Clause 3: "a marker followed by a zero-length payload MUST be processed as a message format error". */
            if (at == len) {
                return URDOS_COAP_FORMAT_ERROR;
            }
            m->payload = &in[at];
            m->payload_len = len - at;
            m->options_len = (size_t)(&in[at - 1u] - m->options);
            return URDOS_COAP_PARSED;
        }
        /* Clause 3.1: 13 an octet more, 14 two more, 15 reserved ("MUST be processed as a message format error"). */
        if (delta == 15u || olen == 15u) {
            return URDOS_COAP_FORMAT_ERROR;
        }
        if (delta == 13u) {
            if (len - at < 1u) {
                return URDOS_COAP_FORMAT_ERROR;
            }
            delta = 13u + in[at++];
        } else if (delta == 14u) {
            if (len - at < 2u) {
                return URDOS_COAP_FORMAT_ERROR;
            }
            delta = 269u + (((uint32_t)in[at] << 8) | in[at + 1u]);
            at += 2u;
        }
        if (olen == 13u) {
            if (len - at < 1u) {
                return URDOS_COAP_FORMAT_ERROR;
            }
            olen = 13u + in[at++];
        } else if (olen == 14u) {
            if (len - at < 2u) {
                return URDOS_COAP_FORMAT_ERROR;
            }
            olen = 269u + (((uint32_t)in[at] << 8) | in[at + 1u]);
            at += 2u;
        }
        number += delta;
        if (number > 0xFFFFu || len - at < olen) {
            return URDOS_COAP_FORMAT_ERROR;
        }
        take_option(m, (uint16_t)number, &in[at], olen, &seen);
        at += olen;
    }
    return URDOS_COAP_PARSED;
}

bool urdos_coap_option_next(const urdos_coap_message *m, size_t *at, uint16_t *number, const uint8_t **value, size_t *len)
{
    /*
     * The cursor holds the offset of the next option's header in its low 16 bits and the number of the option before it
     * in the next 16 (a message is at most URDOS_COAP_MESSAGE_MAX octets long). The options were read whole by
     * urdos_coap_parse; each length is held to the options' end again all the same.
     */
    size_t i;
    uint32_t n;
    uint32_t d;
    uint32_t l;
    uint8_t first;

    if (m == NULL || at == NULL || number == NULL || value == NULL || len == NULL || m->options == NULL) {
        return false;
    }
    i = *at & 0xFFFFu;
    n = (uint32_t)((*at >> 16) & 0xFFFFu);
    if (i >= m->options_len || m->options_len > 0xFFFFu) {
        return false;
    }
    first = m->options[i++];
    d = first >> 4;
    l = first & 0x0Fu;
    if (d == 13u && i < m->options_len) {
        d = 13u + m->options[i++];
    } else if (d == 14u && m->options_len - i >= 2u) {
        d = 269u + (((uint32_t)m->options[i] << 8) | m->options[i + 1u]);
        i += 2u;
    } else if (d >= 13u) {
        return false;
    }
    if (l == 13u && i < m->options_len) {
        l = 13u + m->options[i++];
    } else if (l == 14u && m->options_len - i >= 2u) {
        l = 269u + (((uint32_t)m->options[i] << 8) | m->options[i + 1u]);
        i += 2u;
    } else if (l >= 13u) {
        return false;
    }
    n += d;
    if (n > 0xFFFFu || l > m->options_len - i) {
        return false;
    }
    *number = (uint16_t)n;
    *value = &m->options[i];
    *len = l;
    *at = (size_t)(((size_t)n << 16) | ((i + l) & 0xFFFFu));
    return true;
}

/* ---- the client ---- */

void urdos_coap_init(urdos_coap *c, uint16_t mid, uint16_t token)
{
    memset(c, 0, sizeof(*c));
    c->message_max = (uint16_t)URDOS_COAP_MESSAGE_MAX;
    c->szx_response = URDOS_COAP_SZX_RESPONSE;
    c->next_mid = mid;
    c->next_token = token;
    c->next_tag = token;
}

static size_t block_size(uint8_t szx)
{
    return (size_t)1u << (szx + 4u);
}

/* The request block's octets (or the whole body). */
static void request_payload(const urdos_coap *c, const uint8_t **p, size_t *n)
{
    size_t size;
    size_t at;

    *p = NULL;
    *n = 0u;
    if (c->block2_phase) {
        /* RFC 7959 clause 3.3 Figure 10: "no payload for requests with Block2 with NUM != 0". */
        return;
    }
    if (!c->blockwise) {
        *p = c->body;
        *n = c->body_len;
        return;
    }
    size = block_size(c->szx1);
    at = (size_t)c->block1 * size;
    *p = c->body + at;
    *n = c->body_len - at < size ? c->body_len - at : size;
}

static bool last_block(const urdos_coap *c)
{
    return !c->blockwise || ((size_t)c->block1 + 1u) * block_size(c->szx1) >= c->body_len;
}

typedef struct {
    uint8_t *out; /* NULL: counted only */
    size_t cap;
    size_t at;
    uint16_t previous;
    bool ok;
} writer;

static void put_raw(writer *w, const uint8_t *data, size_t n)
{
    if (!w->ok) {
        return;
    }
    if (w->out != NULL) {
        if (n > w->cap - w->at) {
            w->ok = false;
            return;
        }
        memcpy(&w->out[w->at], data, n);
    }
    w->at += n;
}

static void put_opt(writer *w, uint16_t number, const uint8_t *value, size_t len)
{
    size_t n;

    if (!w->ok) {
        return;
    }
    n = urdos_coap_put_option(w->out != NULL ? &w->out[w->at] : NULL, w->out != NULL ? w->cap - w->at : 0u, w->previous, number,
                              value, len);
    if (n == 0u) {
        w->ok = false;
        return;
    }
    w->at += n;
    w->previous = number;
}

static void put_uint_opt(writer *w, uint16_t number, uint32_t value)
{
    uint8_t v[4];

    put_opt(w, number, v, urdos_coap_uint(value, v));
}

/*
 * The Uri-Path and Uri-Query options of an 'AC' value (Amendment M v1.0 Table 3-6: '8C' "Value of Uri-Path", "<Repeat
 * tag '8C' as required>", then '8D' likewise), the paths first so that the numbers rise (RFC 7252 clause 3.1). Each
 * TLV a one-octet tag and a length of one octet, or '81' and one; false for an 'AC' value that does not read so.
 */
static bool uri_walk(const uint8_t *uri, size_t len, writer *w)
{
    static const struct {
        uint8_t tag;
        uint16_t option;
    } kinds[2] = { { 0x8Cu, URDOS_COAP_OPTION_URI_PATH }, { 0x8Du, URDOS_COAP_OPTION_URI_QUERY } };
    size_t k;

    for (k = 0u; k < 2u; k++) {
        size_t at = 0u;

        while (at < len) {
            uint8_t tag = uri[at];
            size_t n;

            if (len - at < 2u) {
                return false;
            }
            n = uri[at + 1u];
            at += 2u;
            if (n == 0x81u) {
                if (at >= len) {
                    return false;
                }
                n = uri[at++];
            } else if (n > 0x7Fu) {
                return false;
            }
            if (n > len - at || (tag != 0x8Cu && tag != 0x8Du)) {
                return false;
            }
            if (w != NULL && tag == kinds[k].tag) {
                put_opt(w, kinds[k].option, &uri[at], n);
            }
            at += n;
        }
    }
    return true;
}

/* The request message of the exchange as it stands (or its length, out NULL). */
static size_t request(const urdos_coap *c, uint8_t *out, size_t cap)
{
    writer w = { out, cap, 0u, 0u, true };
    uint8_t head[HEADER + TOKEN_LEN];
    uint8_t tag[TAG_LEN];
    const uint8_t *payload;
    size_t payload_len;
    size_t i;

    head[0] = (uint8_t)((VERSION << 6) | (URDOS_COAP_CON << 4) | TOKEN_LEN);
    head[1] = URDOS_COAP_POST;
    head[2] = (uint8_t)(c->mid >> 8);
    head[3] = (uint8_t)c->mid;
    head[4] = (uint8_t)(c->token >> 8);
    head[5] = (uint8_t)c->token;
    put_raw(&w, head, sizeof(head));
    /* SGP.32 v1.3 clause 6.2: Uri-Host "if necessary" (not for an address), Uri-Port "in case nonstandard port is used". */
    if (c->host_len != 0u) {
        put_opt(&w, URDOS_COAP_OPTION_URI_HOST, (const uint8_t *)c->host, c->host_len);
    }
    if (!c->scp82 && c->port != URDOS_COAP_PORT) {
        put_uint_opt(&w, URDOS_COAP_OPTION_URI_PORT, c->port);
    }
    if (c->scp82) {
        /* Amendment M v1.0 Table 3-3, Uri-Path and Uri-Query from the 'AC' value (no Uri-Port in the table). */
        if (!uri_walk(c->uri, c->uri_len, &w)) {
            w.ok = false;
        }
    } else {
        for (i = 0u; i < sizeof(path) / sizeof(path[0]); i++) {
            put_opt(&w, URDOS_COAP_OPTION_URI_PATH, (const uint8_t *)path[i], strlen(path[i]));
        }
    }
    if (c->block2_phase) {
        /* RFC 7959 clause 2.4: the block wanted, M 0, the size the server used. */
        put_uint_opt(&w, URDOS_COAP_OPTION_BLOCK2, URDOS_COAP_BLOCK(c->block2, false, c->szx2));
    } else if (last_block(c) && !c->scp82) {
        /* Clause 2.4: "the requester MAY also use the Block2 Option on the initial request, giving the desired size". */
        put_uint_opt(&w, URDOS_COAP_OPTION_BLOCK2, URDOS_COAP_BLOCK(0u, false, c->szx2));
    }
    if (c->blockwise && !c->block2_phase) {
        put_uint_opt(&w, URDOS_COAP_OPTION_BLOCK1, URDOS_COAP_BLOCK(c->block1, !last_block(c), c->szx1));
    }
    if (c->echo_len != 0u) {
        put_opt(&w, URDOS_COAP_OPTION_ECHO, c->echo, c->echo_len);
    }
    if (c->blockwise) {
        /* RFC 9175 clause 3.4: the same value on every message of the operation, the Block2 phase's too. */
        tag[0] = (uint8_t)(c->tag >> 8);
        tag[1] = (uint8_t)c->tag;
        put_opt(&w, URDOS_COAP_OPTION_REQUEST_TAG, tag, sizeof(tag));
    }
    if (c->scp82) {
        /* Amendment M v1.0 clause 3.4, SCP82-Params "shall occur once in each SCP82 CoAP request ... (even if empty)". */
        put_opt(&w, URDOS_COAP_OPTION_SCP82_PARAMS, c->params, c->params_len);
    } else {
        put_opt(&w, URDOS_COAP_OPTION_X_ADMIN_PROTOCOL, admin_protocol, sizeof(admin_protocol));
    }
    request_payload(c, &payload, &payload_len);
    if (payload_len != 0u) {
        uint8_t marker = MARKER;

        put_raw(&w, &marker, 1u);
        put_raw(&w, payload, payload_len);
    }
    return w.ok ? w.at : 0u;
}

/* A new request message: a Message ID and a token of its own (clause 4.4, clause 5.3.1), the timer from the start. */
static void new_message(urdos_coap *c)
{
    c->mid = c->next_mid++;
    c->token = c->next_token++;
    c->retransmits = 0u;
    c->acked = false;
    c->timeout_ms = 0u;
    c->state = URDOS_COAP_SEND;
}

static urdos_coap_state failed(urdos_coap *c, urdos_coap_why why)
{
    c->state = URDOS_COAP_FAILED;
    c->why = (uint8_t)why;
    c->timeout_ms = 0u;
    return URDOS_COAP_FAILED;
}

static bool begin_exchange(urdos_coap *c, const char *host, size_t host_len, bool host_is_address, uint16_t port, const uint8_t *body,
                           size_t body_len);

bool urdos_coap_begin(urdos_coap *c, const char *host, size_t host_len, bool host_is_address, uint16_t port, const uint8_t *body,
                      size_t body_len)
{
    if (c == NULL || body == NULL || body_len == 0u || host_len > 255u || (host_len != 0u && host == NULL) ||
        (c->state != URDOS_COAP_IDLE)) {
        return false;
    }
    c->scp82 = false;
    c->uri = NULL;
    c->uri_len = 0u;
    c->params = NULL;
    c->params_len = 0u;
    return begin_exchange(c, host, host_len, host_is_address, port, body, body_len);
}

bool urdos_coap_begin_scp82(urdos_coap *c, const char *host, size_t host_len, const uint8_t *uri, size_t uri_len, const uint8_t *params,
                            size_t params_len, const uint8_t *body, size_t body_len)
{
    if (c == NULL || host_len > 255u || (host_len != 0u && host == NULL) || uri_len > 0xFFFFu || (uri_len != 0u && uri == NULL) ||
        params_len > URDOS_COAP_SCP82_PARAMS_MAX || (params_len != 0u && params == NULL) || (body_len != 0u && body == NULL) ||
        c->state != URDOS_COAP_IDLE || !uri_walk(uri, uri_len, NULL)) {
        return false;
    }
    c->scp82 = true;
    c->uri = uri;
    c->uri_len = (uint16_t)uri_len;
    c->params = params;
    c->params_len = (uint16_t)params_len;
    return begin_exchange(c, host, host_len, false, URDOS_COAP_PORT, body, body_len);
}

static bool begin_exchange(urdos_coap *c, const char *host, size_t host_len, bool host_is_address, uint16_t port, const uint8_t *body,
                           size_t body_len)
{
    c->host = host;
    c->host_len = host_is_address ? 0u : (uint8_t)host_len;
    c->port = port;
    c->body = body;
    c->body_len = body_len;
    c->why = URDOS_COAP_WHY_NONE;
    c->code = 0u;
    c->szx1 = URDOS_COAP_SZX_REQUEST;
    c->szx2 = c->szx_response;
    c->blockwise = false;
    c->block2_phase = false;
    c->echo_rounds = 0u;
    c->block1 = 0u;
    c->block2 = 0u;
    c->received = 0u;
    c->sent = 0u;
    /* An ACK or Reset still due (to the last exchange's separate response) stays due: urdos_coap_next writes it first. */
    new_message(c);
    /* SGP.32 v1.3 clause 6.2: block-wise "If the payload is too large to be sent in a single CoAP UDP packet". */
    if (request(c, NULL, 0u) > c->message_max) {
        c->blockwise = true;
        c->tag = c->next_tag++;
        /*
         * The largest block whose message fits; the 3 octets are the Block2 option the last block's message has besides
         * (an option of up to 2 octets after Uri-Path).
         */
        while (c->szx1 > 0u && request(c, NULL, 0u) + 3u > c->message_max) {
            c->szx1--;
        }
    }
    return true;
}

size_t urdos_coap_next(urdos_coap *c, uint8_t *out, size_t cap, uint16_t random)
{
    size_t n;

    if (c == NULL || out == NULL) {
        return 0u;
    }
    if (c->ack_due || c->reset_due) {
        /* Clause 4.2: the ACK or Reset "MUST echo the Message ID" and be Empty. */
        if (cap < HEADER) {
            return 0u;
        }
        out[0] = (uint8_t)((VERSION << 6) | ((c->reset_due ? URDOS_COAP_RST : URDOS_COAP_ACK) << 4));
        out[1] = URDOS_COAP_EMPTY;
        out[2] = (uint8_t)(c->answer_mid >> 8);
        out[3] = (uint8_t)c->answer_mid;
        c->ack_due = false;
        c->reset_due = false;
        return HEADER;
    }
    if (c->state != URDOS_COAP_SEND) {
        return 0u;
    }
    n = request(c, out, cap < c->message_max ? cap : c->message_max);
    while (n == 0u && c->blockwise && !c->block2_phase && c->szx1 > 0u && cap >= c->message_max) {
        /*
         * A block no longer fits (an Echo came, RFC 9175 clause 2.3): the operation again from its first block in smaller
         * ones, a new operation with a new Request-Tag (RFC 9175 clause 3.4).
         */
        c->szx1--;
        c->block1 = 0u;
        c->tag = c->next_tag++;
        new_message(c);
        n = request(c, out, c->message_max);
    }
    if (n == 0u) {
        (void)failed(c, URDOS_COAP_WHY_CALLER);
        return 0u;
    }
    if (c->retransmits == 0u) {
        /* Clause 4.2: "a random duration ... between ACK_TIMEOUT and (ACK_TIMEOUT * ACK_RANDOM_FACTOR)". */
        c->timeout_ms = URDOS_COAP_ACK_TIMEOUT_MS + (uint32_t)random % (URDOS_COAP_ACK_TIMEOUT_MS / 2u);
    }
    c->state = URDOS_COAP_WAIT;
    c->sent++;
    return n;
}

uint32_t urdos_coap_timer(const urdos_coap *c)
{
    return (c != NULL && c->state == URDOS_COAP_WAIT && !c->acked) ? c->timeout_ms : 0u;
}

urdos_coap_state urdos_coap_expire(urdos_coap *c)
{
    if (c == NULL) {
        return URDOS_COAP_FAILED;
    }
    if (c->state != URDOS_COAP_WAIT || c->acked || c->timeout_ms == 0u) {
        return (urdos_coap_state)c->state;
    }
    /*
     * Clause 4.2: "When the timeout is triggered and the retransmission counter is less than MAX_RETRANSMIT, the message
     * is retransmitted, the retransmission counter is incremented, and the timeout is doubled."
     */
    if (c->retransmits >= URDOS_COAP_MAX_RETRANSMIT) {
        return failed(c, URDOS_COAP_WHY_TIMEOUT);
    }
    c->retransmits++;
    c->timeout_ms *= 2u;
    c->state = URDOS_COAP_SEND;
    return URDOS_COAP_SEND;
}

/* A response to the request out (piggybacked, or separate), its token checked by the caller. */
static urdos_coap_state response(urdos_coap *c, const urdos_coap_message *m, const uint8_t **payload, size_t *payload_len)
{
    uint8_t cls = (uint8_t)(m->code >> 5);

    c->timeout_ms = 0u;
    if (m->has_echo) {
        /* RFC 9175 clause 2.3: an Echo in a response is sent back in the next request ("SHOULD"). */
        c->echo_len = m->echo_len;
        memcpy(c->echo, m->echo, m->echo_len);
    }
    if (m->code == URDOS_COAP_UNAUTHORIZED && m->has_echo) {
        /* Clause 2.3: "the client SHOULD resend the original request with the addition of an Echo option". */
        if (++c->echo_rounds > URDOS_COAP_ECHO_ROUNDS) {
            return failed(c, URDOS_COAP_WHY_ECHO);
        }
        new_message(c);
        return URDOS_COAP_SEND;
    }
    if (m->code == URDOS_COAP_CONTINUE) {
        uint8_t szx;
        uint32_t next;

        /* RFC 7959 clause 2.3: Block1 in control usage, the block acknowledged, M set: more blocks are collected. */
        if (!c->blockwise || c->block2_phase || !m->has_block1 || (m->block1 >> 4) != c->block1 || last_block(c)) {
            return failed(c, URDOS_COAP_WHY_PROTOCOL);
        }
        szx = (uint8_t)(m->block1 & 7u);
        next = c->block1 + 1u;
        if (szx < c->szx1) {
            /* Clause 2.5: "the client SHOULD heed the preference indicated and, for all further blocks, use the block size
             * preferred by the server", the block number scaled. */
            next = (uint32_t)(((size_t)next * block_size(c->szx1)) / block_size(szx));
            c->szx1 = szx;
        }
        c->block1 = next;
        new_message(c);
        return URDOS_COAP_SEND;
    }
    if (m->code == URDOS_COAP_TOO_LARGE && !c->block2_phase) {
        /* Clause 2.9.3: a hint to send in blocks, or in smaller ones; a new operation, a new Request-Tag (RFC 9175 3.4). */
        uint8_t szx = m->has_block1 ? (uint8_t)(m->block1 & 7u) : c->szx1;

        if ((!c->blockwise && c->body_len > block_size(szx)) || (c->blockwise && szx < c->szx1)) {
            c->blockwise = true;
            c->szx1 = szx;
            c->block1 = 0u;
            c->tag = c->next_tag++;
            new_message(c);
            return URDOS_COAP_SEND;
        }
    }
    c->code = m->code;
    if (cls == 2u && c->blockwise && !c->block2_phase && !last_block(c)) {
        /* A final success before the last block: the request would be enacted in part (clause 2.3), not ESipa's. */
        return failed(c, URDOS_COAP_WHY_PROTOCOL);
    }
    if (m->has_block2) {
        uint32_t num = m->block2 >> 4;
        bool more = (m->block2 & 8u) != 0u;
        uint8_t szx = (uint8_t)(m->block2 & 7u);

        if (num != c->block2 || szx == 7u || (!c->block2_phase && szx > c->szx2) || (c->block2_phase && szx != c->szx2) ||
            (more && m->payload_len != block_size(szx)) || (num != 0u && (size_t)num * block_size(szx) != c->received)) {
            /* Clause 2.2: SZX 7 is reserved; clause 2.3: the size "MUST match the size of the payload" when M is set; a
             * server "MUST use the block size indicated or a smaller size", the same for every block of the body. */
            return failed(c, URDOS_COAP_WHY_PROTOCOL);
        }
        c->szx2 = szx;
        *payload = m->payload;
        *payload_len = m->payload_len;
        c->received += (uint32_t)m->payload_len;
        if (more && cls == 2u) {
            c->block2 = num + 1u;
            c->block2_phase = true;
            new_message(c);
            return URDOS_COAP_SEND;
        }
        c->state = URDOS_COAP_DONE;
        return URDOS_COAP_DONE;
    }
    if (c->block2_phase) {
        return failed(c, URDOS_COAP_WHY_PROTOCOL);
    }
    *payload = m->payload;
    *payload_len = m->payload_len;
    c->received += (uint32_t)m->payload_len;
    c->state = URDOS_COAP_DONE;
    return URDOS_COAP_DONE;
}

static bool our_token(const urdos_coap *c, const urdos_coap_message *m)
{
    return m->token_len == TOKEN_LEN && m->token[0] == (uint8_t)(c->token >> 8) && m->token[1] == (uint8_t)c->token;
}

urdos_coap_state urdos_coap_take(urdos_coap *c, const uint8_t *in, size_t len, const uint8_t **payload, size_t *payload_len)
{
    urdos_coap_message m;

    return urdos_coap_take_message(c, in, len, payload, payload_len, &m);
}

urdos_coap_state urdos_coap_take_message(urdos_coap *c, const uint8_t *in, size_t len, const uint8_t **payload, size_t *payload_len,
                                         urdos_coap_message *taken)
{
    urdos_coap_message m;
    urdos_coap_parse_result r;
    uint8_t cls;

    if (taken != NULL) {
        memset(taken, 0, sizeof(*taken));
    }
    if (payload != NULL) {
        *payload = NULL;
    }
    if (payload_len != NULL) {
        *payload_len = 0u;
    }
    if (c == NULL || payload == NULL || payload_len == NULL) {
        return URDOS_COAP_FAILED;
    }
    r = urdos_coap_parse(in, len, &m);
    if (r == URDOS_COAP_NOT_COAP) {
        return (urdos_coap_state)c->state;
    }
    if (!c->scp82 && m.scp82_only) {
        /* Uri-Query and SCP82-Params are SCP82's; to ESipa they are what they were, critical and unknown. */
        m.unknown_critical = true;
    }
    if (r == URDOS_COAP_FORMAT_ERROR) {
        /* Clause 4.2: a Confirmable message with a format error is rejected with a Reset; any other is ignored. */
        if (m.type == URDOS_COAP_CON) {
            c->reset_due = true;
            c->answer_mid = m.mid;
        }
        return (urdos_coap_state)c->state;
    }
    cls = (uint8_t)(m.code >> 5);
    if (m.type == URDOS_COAP_ACK || m.type == URDOS_COAP_RST) {
        /* Clause 4.2: matched by Message ID; one that is rejected is "silently ignored", never answered. */
        if (c->state != URDOS_COAP_WAIT || m.mid != c->mid) {
            return (urdos_coap_state)c->state;
        }
        if (m.type == URDOS_COAP_RST) {
            return m.code == URDOS_COAP_EMPTY ? failed(c, URDOS_COAP_WHY_RESET) : (urdos_coap_state)c->state;
        }
        if (m.code == URDOS_COAP_EMPTY) {
            /* Clause 5.2.2: an empty ACK, the response follows separately; no retransmission from here on. */
            c->acked = true;
            c->timeout_ms = 0u;
            return (urdos_coap_state)c->state;
        }
        if (cls == 0u || cls == 1u || cls >= 6u || m.unknown_critical || !our_token(c, &m)) {
            return (urdos_coap_state)c->state;
        }
        if (taken != NULL) {
            *taken = m;
        }
        return response(c, &m, payload, payload_len);
    }
    /* A Confirmable or Non-confirmable message of the server. */
    if (m.code == URDOS_COAP_EMPTY || cls == 0u || cls == 1u || cls >= 6u) {
        /* Clause 4.2: an Empty Confirmable (or a request, or a reserved class) has no context here: Reset. */
        if (m.type == URDOS_COAP_CON) {
            c->reset_due = true;
            c->answer_mid = m.mid;
        }
        return (urdos_coap_state)c->state;
    }
    if (m.type == URDOS_COAP_CON && c->any_con_acked && m.mid == c->acked_con_mid) {
        /* Clause 4.5: a duplicate Confirmable is acknowledged again and not processed again. */
        c->ack_due = true;
        c->answer_mid = m.mid;
        return (urdos_coap_state)c->state;
    }
    if (c->state != URDOS_COAP_WAIT || !our_token(c, &m) || m.unknown_critical) {
        /* Clause 5.3.2: a response matching no request is rejected (a Reset for a Confirmable one). */
        if (m.type == URDOS_COAP_CON) {
            c->reset_due = true;
            c->answer_mid = m.mid;
        }
        return (urdos_coap_state)c->state;
    }
    if (m.type == URDOS_COAP_CON) {
        c->ack_due = true;
        c->answer_mid = m.mid;
        c->acked_con_mid = m.mid;
        c->any_con_acked = true;
    }
    if (taken != NULL) {
        *taken = m;
    }
    return response(c, &m, payload, payload_len);
}

urdos_coap_state urdos_coap_state_of(const urdos_coap *c)
{
    return c == NULL ? URDOS_COAP_FAILED : (urdos_coap_state)c->state;
}

uint8_t urdos_coap_code(const urdos_coap *c)
{
    return c == NULL ? 0u : c->code;
}

urdos_coap_why urdos_coap_why_of(const urdos_coap *c)
{
    return c == NULL ? URDOS_COAP_WHY_CALLER : (urdos_coap_why)c->why;
}

void urdos_coap_limit(urdos_coap *c, uint16_t message_max, uint8_t szx_response)
{
    if (c == NULL) {
        return;
    }
    c->message_max = message_max < URDOS_COAP_MESSAGE_MAX ? message_max : (uint16_t)URDOS_COAP_MESSAGE_MAX;
    c->szx_response = szx_response < URDOS_COAP_SZX_RESPONSE ? szx_response : URDOS_COAP_SZX_RESPONSE;
}

void urdos_coap_finish(urdos_coap *c)
{
    if (c == NULL) {
        return;
    }
    c->state = URDOS_COAP_IDLE;
    c->body = NULL;
    c->body_len = 0u;
    c->host = NULL;
    c->timeout_ms = 0u;
}
