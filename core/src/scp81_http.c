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
 * UrdOS: the HTTP of Remote Application Management over HTTP (urdos/scp81.h): the POST request of GP Amendment B v1.2
 * clause 3.4.1, the reading of the POST response of clause 3.4.2 (HTTP/1.1, RFC 2616), and the AID of the
 * "X-Admin-Targeted-Application" header.
 *
 * The card is the client. It writes only what clause 3.4.1 lists, in its order, and reads every response as RFC 2616
 * has it: header names in any case (clause 4.2), values with the linear white space around them dropped, a body by
 * Content-Length or by the chunked transfer coding (clauses 3.6.1 and 4.4), every header it does not use passed over
 * ("the implementation shall not reject an HTTP POST response for the only reason that it contains an HTTP header field
 * not described in this document", clause 3.4.2).
 */
#include <string.h>

#include "urdos/scp81.h"

#define CRLF "\r\n"

/* ---- writing ---- */

typedef struct {
    uint8_t *out;
    size_t cap;
    size_t at;
    bool full;
} writer;

static void put(writer *w, const void *data, size_t len)
{
    if (w->full || len > w->cap - w->at) {
        w->full = true;
        return;
    }
    memcpy(&w->out[w->at], data, len);
    w->at += len;
}

static void put_text(writer *w, const char *text)
{
    put(w, text, strlen(text));
}

/* A value goes into a header line only without a CR, an LF or another control octet (RFC 2616 clause 2.2: TEXT). */
static bool line_safe(const char *value, size_t len)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        uint8_t c = (uint8_t)value[i];

        if (c < 0x20u || c == 0x7Fu) {
            return false;
        }
    }
    return true;
}

static void put_decimal(writer *w, size_t value)
{
    char digits[20];
    size_t n = 0u;

    do {
        digits[n++] = (char)('0' + (value % 10u));
        value /= 10u;
    } while (value != 0u && n < sizeof(digits));
    while (n > 0u) {
        n--;
        put(w, &digits[n], 1u);
    }
}

size_t urdos_scp81_http_request(const urdos_scp81_request *rq, uint8_t *out, size_t cap)
{
    static const char *const statuses[URDOS_SCP81_STATUS_COUNT] = {
#define URDOS_SCP81_STATUS_TEXT(name, text, response) text,
        URDOS_SCP81_SCRIPT_STATUS_TABLE(URDOS_SCP81_STATUS_TEXT)
#undef URDOS_SCP81_STATUS_TEXT
    };
    writer w = { out, cap, 0u, false };
    bool body = rq->has_status && rq->status == URDOS_SCP81_STATUS_OK && !rq->resume;

    /* The URI is a request line's token (RFC 2616 clause 5.1.2): no space in it either. */
    if (rq->uri_len == 0u || !line_safe(rq->uri, rq->uri_len) || memchr(rq->uri, ' ', rq->uri_len) != NULL
        || !line_safe(rq->host, rq->host_len) || !line_safe(rq->agent, rq->agent_len)
        || (rq->has_status && rq->status >= URDOS_SCP81_STATUS_COUNT)) {
        return 0u;
    }
    put_text(&w, "POST ");
    put(&w, rq->uri, rq->uri_len);
    put_text(&w, " HTTP/1.1" CRLF "Host: ");
    put(&w, rq->host, rq->host_len);
    put_text(&w, CRLF "X-Admin-Protocol: ");
    put_text(&w, rq->scws ? URDOS_SCP81_SCWS_PROTOCOL : URDOS_SCP81_PROTOCOL);
    put_text(&w, CRLF "X-Admin-From: ");
    put(&w, rq->agent, rq->agent_len);
    put_text(&w, CRLF);
    /*
     * "The first POST request of a new Administration Session shall not contain any optional header field and no body";
     * one that resumes carries "X-Admin-Resume: true" and no response of the string before it (clause 3.5).
     */
    if (rq->scws && rq->has_status && !rq->resume) {
        /* OMA SCWS 14.3.2.6.1: the SCWS's response with its content type and exact length, no script status. */
        put_text(&w, "Content-Type: " URDOS_SCP81_TYPE_SCWS_RESPONSE CRLF "Content-Length: ");
        put_decimal(&w, rq->body_len);
        put_text(&w, CRLF);
    } else if (rq->has_status && !rq->resume) {
        if (body) {
            put_text(&w, "Content-Type: ");
            put_text(&w, rq->etsi ? URDOS_SCP81_TYPE_ETSI_RESPONSE : URDOS_SCP81_TYPE_RAM_RESPONSE);
            put_text(&w, CRLF "Content-Length: ");
            put_decimal(&w, rq->body_len);
            put_text(&w, CRLF);
        }
        put_text(&w, "X-Admin-Script-Status: ");
        put_text(&w, statuses[rq->status]);
        put_text(&w, CRLF);
    }
    if (rq->resume) {
        put_text(&w, "X-Admin-Resume: true" CRLF);
    }
    put_text(&w, CRLF);
    if (body && rq->body_len > 0u) {
        put(&w, rq->body, rq->body_len);
    }
    return w.full ? 0u : w.at;
}

/* ---- reading ---- */

static uint8_t lower(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + ('a' - 'A')) : c;
}

static bool same_text(const uint8_t *a, size_t len, const char *b)
{
    size_t i;

    if (len != strlen(b)) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        if (lower(a[i]) != lower((uint8_t)b[i])) {
            return false;
        }
    }
    return true;
}

static bool same_prefix(const uint8_t *a, const char *b, size_t len)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        if (lower(a[i]) != lower((uint8_t)b[i])) {
            return false;
        }
    }
    return true;
}

static bool lws(uint8_t c)
{
    return c == ' ' || c == '\t';
}

/* The end of the line that starts at `at` (the CR of its CRLF), or `len` when no CRLF ends it. */
static size_t line_end(const uint8_t *in, size_t len, size_t at)
{
    size_t i;

    for (i = at; i + 1u < len; i++) {
        if (in[i] == '\r' && in[i + 1u] == '\n') {
            return i;
        }
    }
    return len;
}

/*
 * A media type as clause 3.4.2 names it: type/subtype in any case, then ";version=1.0" with linear white space allowed
 * around the ';' and the '=' (RFC 2616 clause 3.7), the parameter's name in any case. One of the four of urdos/scp81.h.
 */
static bool media_is(const uint8_t *v, size_t len, const char *want)
{
    const char *semi = strchr(want, ';');
    size_t type_len = (size_t)(semi - want);
    size_t at = 0u;

    while (at < len && v[at] != ';' && !lws(v[at])) {
        at++;
    }
    if (at != type_len || !same_prefix(v, want, type_len)) {
        return false;
    }
    while (at < len && lws(v[at])) {
        at++;
    }
    if (at >= len || v[at] != ';') {
        return false;
    }
    at++;
    while (at < len && lws(v[at])) {
        at++;
    }
    if (len - at < 7u || !same_text(&v[at], 7u, "version")) {
        return false;
    }
    at += 7u;
    while (at < len && lws(v[at])) {
        at++;
    }
    if (at >= len || v[at] != '=') {
        return false;
    }
    at++;
    while (at < len && lws(v[at])) {
        at++;
    }
    return len - at == 3u && v[at] == '1' && v[at + 1u] == '.' && v[at + 2u] == '0';
}

static uint8_t content_of(const uint8_t *v, size_t len)
{
    if (media_is(v, len, URDOS_SCP81_TYPE_RAM_COMMAND)) {
        return URDOS_SCP81_CONTENT_RAM;
    }
    if (media_is(v, len, URDOS_SCP81_TYPE_ETSI_COMMAND)) {
        return URDOS_SCP81_CONTENT_ETSI;
    }
    /* OMA SCWS 14.3.2.7.1; its example 3's "/application/..." is a misprint and is not taken. */
    if (same_text(v, len, URDOS_SCP81_TYPE_SCWS_REQUEST)
        || (len > sizeof(URDOS_SCP81_TYPE_SCWS_REQUEST) - 1u && v[sizeof(URDOS_SCP81_TYPE_SCWS_REQUEST) - 1u] == ';'
            && same_text(v, sizeof(URDOS_SCP81_TYPE_SCWS_REQUEST) - 1u, URDOS_SCP81_TYPE_SCWS_REQUEST))) {
        return URDOS_SCP81_CONTENT_SCWS;
    }
    return URDOS_SCP81_CONTENT_OTHER;
}

static bool decimal(const uint8_t *v, size_t len, size_t *value)
{
    size_t i;
    size_t n = 0u;

    if (len == 0u || len > 9u) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        if (v[i] < '0' || v[i] > '9') {
            return false;
        }
        n = n * 10u + (size_t)(v[i] - '0');
    }
    *value = n;
    return true;
}

static int hex_digit(uint8_t c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    c = lower(c);
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

/*
 * The chunked body from `at` on (RFC 2616 clause 3.6.1): chunk-size in hex, extensions after ';' passed over, the data and
 * its CRLF; the last chunk "0", trailers passed over to the empty line. Decoded into body.
 */
static urdos_scp81_http_result chunked(const uint8_t *in, size_t len, size_t at, uint8_t *body, size_t cap, size_t *body_len,
                                       size_t *consumed)
{
    size_t total = 0u;

    for (;;) {
        size_t end = line_end(in, len, at);
        size_t size = 0u;
        size_t i = at;
        unsigned digits = 0u;

        if (end == len) {
            return URDOS_SCP81_HTTP_MORE;
        }
        while (i < end && hex_digit(in[i]) >= 0) {
            if (digits == 7u) {
                return URDOS_SCP81_HTTP_TOO_LARGE;
            }
            size = size * 16u + (size_t)hex_digit(in[i]);
            digits++;
            i++;
        }
        while (i < end && lws(in[i])) {
            i++;
        }
        if (digits == 0u || (i < end && in[i] != ';')) {
            return URDOS_SCP81_HTTP_MALFORMED;
        }
        at = end + 2u;
        if (size == 0u) {
            /* Trailers to the empty line. */
            for (;;) {
                end = line_end(in, len, at);
                if (end == len) {
                    return URDOS_SCP81_HTTP_MORE;
                }
                if (end == at) {
                    *body_len = total;
                    *consumed = end + 2u;
                    return URDOS_SCP81_HTTP_WHOLE;
                }
                at = end + 2u;
            }
        }
        if (size > cap - total) {
            return URDOS_SCP81_HTTP_TOO_LARGE;
        }
        if (len - at < size + 2u) {
            return URDOS_SCP81_HTTP_MORE;
        }
        if (in[at + size] != '\r' || in[at + size + 1u] != '\n') {
            return URDOS_SCP81_HTTP_MALFORMED;
        }
        memcpy(&body[total], &in[at], size);
        total += size;
        at += size + 2u;
    }
}

urdos_scp81_http_result urdos_scp81_http_response(const uint8_t *in, size_t len, uint8_t *body, size_t cap, urdos_scp81_response *out)
{
    size_t at;
    size_t end;
    size_t head_end = 0u;
    size_t length = 0u;
    bool has_length = false;
    bool is_chunked = false;
    bool known = false;
    unsigned i;

    memset(out, 0, sizeof(*out));
    /* The head: up to the empty line. */
    for (at = 0u; at + 3u < len; at++) {
        if (in[at] == '\r' && in[at + 1u] == '\n' && in[at + 2u] == '\r' && in[at + 3u] == '\n') {
            head_end = at + 2u;
            break;
        }
    }
    if (head_end == 0u) {
        return (len > URDOS_SCP81_HEAD_MAX) ? URDOS_SCP81_HTTP_TOO_LARGE : URDOS_SCP81_HTTP_MORE;
    }
    if (head_end > URDOS_SCP81_HEAD_MAX) {
        return URDOS_SCP81_HTTP_TOO_LARGE;
    }
    /* Status-Line = HTTP-Version SP Status-Code SP Reason-Phrase CRLF (RFC 2616 clause 6.1). */
    end = line_end(in, len, 0u);
    if (end < 12u || !same_text(in, 9u, "HTTP/1.1 ") || (end > 12u && in[12] != ' ')) {
        return URDOS_SCP81_HTTP_MALFORMED;
    }
    for (i = 9u; i < 12u; i++) {
        if (in[i] < '0' || in[i] > '9') {
            return URDOS_SCP81_HTTP_MALFORMED;
        }
        out->status = (uint16_t)(out->status * 10u + (uint16_t)(in[i] - '0'));
    }
    at = end + 2u;
    while (at < head_end) {
        size_t colon;
        size_t v;
        size_t v_end;

        end = line_end(in, len, at);
        if (lws(in[at])) {
            /* A continued line (RFC 2616 clause 2.2): of a header the card reads it is not taken, of another passed over. */
            if (known) {
                return URDOS_SCP81_HTTP_MALFORMED;
            }
            at = end + 2u;
            continue;
        }
        for (colon = at; colon < end && in[colon] != ':'; colon++) {
        }
        if (colon == end || colon == at) {
            return URDOS_SCP81_HTTP_MALFORMED;
        }
        v = colon + 1u;
        while (v < end && lws(in[v])) {
            v++;
        }
        v_end = end;
        while (v_end > v && lws(in[v_end - 1u])) {
            v_end--;
        }
        known = true;
        if (same_text(&in[at], colon - at, "X-Admin-Protocol")) {
            out->protocol_present = true;
            out->protocol = same_text(&in[v], v_end - v, URDOS_SCP81_PROTOCOL);
            /* OMA SCWS 14.3.2.6.1: "MUST accept message from remote-admin-server with a lower version number": any version. */
            out->scws = v_end - v > sizeof(URDOS_SCP81_SCWS_REMOTE) - 1u
                        && same_text(&in[v], sizeof(URDOS_SCP81_SCWS_REMOTE) - 1u, URDOS_SCP81_SCWS_REMOTE);
        } else if (same_text(&in[at], colon - at, "Content-Type")) {
            out->content = content_of(&in[v], v_end - v);
        } else if (same_text(&in[at], colon - at, "X-Admin-Next-URI") || same_text(&in[at], colon - at, "SCWS-Next-URI")) {
            out->has_next = true;
            out->next = (const char *)&in[v];
            out->next_len = v_end - v;
        } else if (same_text(&in[at], colon - at, "X-Admin-Targeted-Application")) {
            out->has_target = true;
            out->target = (const char *)&in[v];
            out->target_len = v_end - v;
        } else if (same_text(&in[at], colon - at, "Content-Length")) {
            if (has_length || !decimal(&in[v], v_end - v, &length)) {
                return URDOS_SCP81_HTTP_MALFORMED;
            }
            has_length = true;
        } else if (same_text(&in[at], colon - at, "Transfer-Encoding")) {
            /* Clause 3.4.2 names "chunked" alone; any other coding is one the card cannot undo. */
            if (!same_text(&in[v], v_end - v, "chunked")) {
                return URDOS_SCP81_HTTP_MALFORMED;
            }
            is_chunked = true;
        } else {
            known = false;
        }
        at = end + 2u;
    }
    at = head_end + 2u;
    /* A 204 has no body (RFC 2616 clause 4.3), whatever its headers say. */
    if (out->status == 204u) {
        out->consumed = at;
        return URDOS_SCP81_HTTP_WHOLE;
    }
    if (is_chunked) {
        /* RFC 2616 clause 4.4: a Transfer-Encoding other than identity rules over Content-Length. */
        return chunked(in, len, at, body, cap, &out->body_len, &out->consumed);
    }
    if (!has_length) {
        /*
         * Without either, the body would end when the server closes the connection (clause 4.4, item 5): the session
         * cannot tell a final response from a broken one that way, and clause 3.4.2 asks for one of the two.
         */
        if (out->status == 200u) {
            return URDOS_SCP81_HTTP_MALFORMED;
        }
        out->consumed = at;
        return URDOS_SCP81_HTTP_WHOLE;
    }
    if (length > cap) {
        return URDOS_SCP81_HTTP_TOO_LARGE;
    }
    if (len - at < length) {
        return URDOS_SCP81_HTTP_MORE;
    }
    memcpy(body, &in[at], length);
    out->body_len = length;
    out->consumed = at + length;
    return URDOS_SCP81_HTTP_WHOLE;
}

/* ---- the AID of the targeted application ---- */

bool urdos_scp81_aid_of(const char *text, size_t len, uint8_t *aid, uint8_t *aid_len)
{
    size_t digits;
    size_t i;

    /* "//aid/<RID>/<PIX>": the RID exactly 10 characters, the PIX 2 * N, N 0 to 11. */
    if (len < 17u || memcmp(text, "//aid/", 6u) != 0 || text[16] != '/') {
        return false;
    }
    digits = 10u + (len - 17u);
    if (len - 17u > 22u || (len - 17u) % 2u != 0u) {
        return false;
    }
    for (i = 0u; i < digits; i++) {
        size_t at = (i < 10u) ? 6u + i : 17u + (i - 10u);
        int d = hex_digit((uint8_t)text[at]);

        if (d < 0) {
            return false;
        }
        if (i % 2u == 0u) {
            aid[i / 2u] = (uint8_t)(d << 4);
        } else {
            aid[i / 2u] = (uint8_t)(aid[i / 2u] | d);
        }
    }
    *aid_len = (uint8_t)(digits / 2u);
    return true;
}

size_t urdos_scp81_aid_text(const uint8_t *aid, uint8_t aid_len, char *out, size_t cap)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t n = 0u;
    uint8_t i;

    if (aid_len < 5u || aid_len > 16u || cap < 7u + 2u * (size_t)aid_len) {
        return 0u;
    }
    memcpy(out, "//aid/", 6u);
    n = 6u;
    for (i = 0u; i < aid_len; i++) {
        if (i == 5u) {
            out[n++] = '/';
        }
        out[n++] = hex[aid[i] >> 4];
        out[n++] = hex[aid[i] & 0x0Fu];
    }
    if (aid_len == 5u) {
        out[n++] = '/';
    }
    return n;
}
