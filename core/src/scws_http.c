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
 * UrdOS: the Smartcard Web Server's HTTP/1.1 request reader (OMA SCWS V1.2.1 clauses 5 and 9: "a conditionally compliant
 * implementation of an HTTP server as specified in [HTTP/1.1]", RFC 2616), the chunked transfer coding (RFC 2616 clause
 * 3.6.1), the form decoding of the admin-body (clause 14.1.6; HTML 4.01 clause 17.13.4, RFC 3986 clause 2.1) and base64
 * (RFC 4648 clause 4) for Basic credentials (RFC 2617 clause 2).
 */
#include "urdos/scws.h"

#include <string.h>

static const char *const HEADER_NAMES[URDOS_SCWS_H_COUNT] = {
#define URDOS_SCWS_HEADER_TEXT(name, text) text,
    URDOS_SCWS_HEADER_TABLE(URDOS_SCWS_HEADER_TEXT)
#undef URDOS_SCWS_HEADER_TEXT
};

static char lower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c; }

static bool same_name(const char *a, size_t al, const char *b)
{
    size_t bl = strlen(b);
    if (al != bl) {
        return false;
    }
    for (size_t i = 0; i < al; i++) {
        if (lower(a[i]) != lower(b[i])) {
            return false;
        }
    }
    return true;
}

/* RFC 2616 clause 2.2: token = 1*<any CHAR except CTLs or separators>. */
static bool token_char(uint8_t c)
{
    if (c <= 32u || c >= 127u) {
        return false;
    }
    return strchr("()<>@,;:\\\"/[]?={}", (int)c) == NULL;
}

/* The end of the line that starts at `at` (the CR of its CRLF), or len when there is none yet. */
static size_t line_end(const uint8_t *in, size_t len, size_t at)
{
    for (size_t i = at; i + 1u < len; i++) {
        if (in[i] == '\r' && in[i + 1u] == '\n') {
            return i;
        }
    }
    return len;
}

/* RFC 2616 clause 5.1.1 (with clause 9.2's table). */
static urdos_scws_method method_of(const uint8_t *m, size_t len)
{
#define URDOS_SCWS_METHOD_MATCH(name, text, support, body)                \
    if (len == sizeof(text) - 1u && memcmp(m, text, sizeof(text) - 1u) == 0) { \
        return URDOS_SCWS_M_##name;                                         \
    }
    URDOS_SCWS_METHOD_TABLE(URDOS_SCWS_METHOD_MATCH)
#undef URDOS_SCWS_METHOD_MATCH
    return URDOS_SCWS_M_OTHER;
}

/* RFC 2616 clause 5.1.2: abs_path, or an absoluteURI "http://" host [":" port] abs_path, the query split off. */
static bool target_path(urdos_scws_request *rq)
{
    const char *t = rq->target;
    size_t l = rq->target_len;
    size_t at = 0;
    if (l >= 7u && same_name(t, 7u, "http://")) {
        at = 7u;
        while (at < l && t[at] != '/') {
            at++;
        }
        if (at == l) {
            /* "http://host" with an empty abs_path: "/" (RFC 2616 clause 3.2.3). */
            rq->path = "/";
            rq->path_len = 1u;
            rq->query = NULL;
            rq->query_len = 0;
            return at > 7u;
        }
    } else if (l == 0u || t[0] != '/') {
        return false;
    }
    rq->path = &t[at];
    const char *q = memchr(&t[at], '?', l - at);
    if (q == NULL) {
        rq->path_len = l - at;
        rq->query = NULL;
        rq->query_len = 0;
    } else {
        rq->path_len = (size_t)(q - &t[at]);
        rq->query = q + 1;
        rq->query_len = l - at - rq->path_len - 1u;
    }
    return rq->path_len >= 1u;
}

static bool decimal(const char *v, size_t len, uint32_t *out)
{
    uint32_t n = 0;
    if (len == 0u || len > 9u) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        if (v[i] < '0' || v[i] > '9') {
            return false;
        }
        n = n * 10u + (uint32_t)(v[i] - '0');
    }
    *out = n;
    return true;
}

urdos_scws_read urdos_scws_read_request(const uint8_t *in, size_t len, urdos_scws_request *rq)
{
    memset(rq, 0, sizeof *rq);
    rq->head = in;
    size_t at = 0;
    /* RFC 2616 clause 4.1: "servers SHOULD ignore any empty line(s) received where a Request-Line is expected"; at most two. */
    for (int i = 0; i < 2 && at + 1u < len && in[at] == '\r' && in[at + 1u] == '\n'; i++) {
        at += 2u;
    }
    size_t eol = line_end(in, len, at);
    if (eol == len) {
        return (len - at > URDOS_SCWS_URL_MAX + 32u) ? URDOS_SCWS_READ_LONG_URI : URDOS_SCWS_READ_MORE;
    }
    /* Request-Line = Method SP Request-URI SP HTTP-Version CRLF (clause 5.1). */
    size_t sp1 = at;
    while (sp1 < eol && in[sp1] != ' ') {
        if (!token_char(in[sp1])) {
            return URDOS_SCWS_READ_BAD;
        }
        sp1++;
    }
    if (sp1 == at || sp1 == eol) {
        return URDOS_SCWS_READ_BAD;
    }
    rq->method = method_of(&in[at], sp1 - at);
    size_t sp2 = sp1 + 1u;
    while (sp2 < eol && in[sp2] != ' ') {
        if (in[sp2] <= 32u || in[sp2] >= 127u) {
            return URDOS_SCWS_READ_BAD;
        }
        sp2++;
    }
    if (sp2 == eol || sp2 == sp1 + 1u) {
        return URDOS_SCWS_READ_BAD;
    }
    rq->target = (const char *)&in[sp1 + 1u];
    rq->target_len = sp2 - sp1 - 1u;
    if (rq->target_len > URDOS_SCWS_URL_MAX) {
        return URDOS_SCWS_READ_LONG_URI;
    }
    /* HTTP-Version = "HTTP" "/" 1*DIGIT "." 1*DIGIT (clause 3.1); leading zeros ignored. */
    const uint8_t *v = &in[sp2 + 1u];
    size_t vl = eol - sp2 - 1u;
    if (vl < 8u || memcmp(v, "HTTP/", 5u) != 0) {
        return URDOS_SCWS_READ_BAD;
    }
    size_t dot = 5u;
    uint32_t major = 0, minor = 0;
    while (dot < vl && v[dot] != '.') {
        dot++;
    }
    if (dot == vl || !decimal((const char *)&v[5], dot - 5u, &major) || !decimal((const char *)&v[dot + 1u], vl - dot - 1u, &minor)) {
        return URDOS_SCWS_READ_BAD;
    }
    if (major != 1u) {
        return URDOS_SCWS_READ_VERSION;
    }
    rq->major = 1u;
    rq->minor = (uint8_t)((minor > 9u) ? 9u : minor);
    if (rq->method == URDOS_SCWS_M_OPTIONS && rq->target_len == 1u && rq->target[0] == '*') {
        rq->path = rq->target;
        rq->path_len = 1u;
    } else if (!target_path(rq)) {
        return URDOS_SCWS_READ_BAD;
    }
    /* message-header fields, clause 4.2, to the empty line. Bounded by len: each pass moves past a CRLF. */
    int last = -1;
    at = eol + 2u;
    for (;;) {
        eol = line_end(in, len, at);
        if (eol == len) {
            return URDOS_SCWS_READ_MORE;
        }
        if (eol == at) {
            at += 2u;
            break;
        }
        if (in[at] == ' ' || in[at] == '\t') {
            /* A continuation line (LWS) extends the field above it. */
            if (last < 0) {
                return URDOS_SCWS_READ_BAD;
            }
            if (rq->value[last] != NULL) {
                rq->value_len[last] = (size_t)((const char *)&in[eol] - rq->value[last]);
            }
            at = eol + 2u;
            continue;
        }
        size_t colon = at;
        while (colon < eol && in[colon] != ':') {
            if (!token_char(in[colon])) {
                return URDOS_SCWS_READ_BAD;
            }
            colon++;
        }
        if (colon == eol || colon == at) {
            return URDOS_SCWS_READ_BAD;
        }
        last = -1;
        for (int h = 0; h < (int)URDOS_SCWS_H_COUNT; h++) {
            if (same_name((const char *)&in[at], colon - at, HEADER_NAMES[h])) {
                if (rq->value[h] != NULL && (h == URDOS_SCWS_H_CONTENT_LENGTH || h == URDOS_SCWS_H_HOST)) {
                    /* Two Content-Length or Host fields: no reading of the message is safe (RFC 7230 clause 3.3.3, item 4, says so later). */
                    return URDOS_SCWS_READ_BAD;
                }
                last = h;
                rq->value[h] = (const char *)&in[colon + 1u];
                rq->value_len[h] = eol - colon - 1u;
            }
        }
        at = eol + 2u;
    }
    rq->head_len = at;
    size_t l;
    const char *te = urdos_scws_header_value(rq, URDOS_SCWS_H_TRANSFER_ENCODING, &l);
    if (te != NULL && !same_name(te, l, "identity")) {
        /* RFC 2616 clause 3.6: a server that does not understand a transfer-coding returns 501; chunked it must. */
        if (!same_name(te, l, "chunked")) {
            return URDOS_SCWS_READ_BAD;
        }
        rq->chunked = true;
    } else {
        const char *cl = urdos_scws_header_value(rq, URDOS_SCWS_H_CONTENT_LENGTH, &l);
        if (cl != NULL) {
            if (!decimal(cl, l, &rq->content_length)) {
                return URDOS_SCWS_READ_BAD;
            }
            rq->has_length = true;
        }
    }
    /* RFC 2616 clause 14.23: "All Internet-based HTTP/1.1 servers MUST respond with a 400 ... to any HTTP/1.1 request message which lacks a Host header field". */
    if (rq->minor >= 1u && rq->value[URDOS_SCWS_H_HOST] == NULL) {
        return URDOS_SCWS_READ_BAD;
    }
    if ((rq->method == URDOS_SCWS_M_PUT || rq->method == URDOS_SCWS_M_POST) && !rq->has_length && !rq->chunked) {
        return URDOS_SCWS_READ_LENGTH;
    }
    return URDOS_SCWS_READ_OK;
}

const char *urdos_scws_header_value(const urdos_scws_request *rq, urdos_scws_header h, size_t *len)
{
    if ((unsigned)h >= URDOS_SCWS_H_COUNT || rq->value[h] == NULL) {
        return NULL;
    }
    const char *v = rq->value[h];
    size_t l = rq->value_len[h];
    while (l > 0u && (v[0] == ' ' || v[0] == '\t')) {
        v++;
        l--;
    }
    while (l > 0u && (v[l - 1u] == ' ' || v[l - 1u] == '\t')) {
        l--;
    }
    *len = l;
    return v;
}

static int hex_digit(uint8_t c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

urdos_scws_read urdos_scws_chunked(const uint8_t *in, size_t len, uint8_t *out, size_t cap, size_t *consumed, size_t *out_len)
{
    size_t at = 0;
    *out_len = 0;
    /* chunk = chunk-size [ chunk-extension ] CRLF chunk-data CRLF; last-chunk = 1*("0") ...; then trailer CRLF (clause 3.6.1). */
    for (size_t chunks = 0; chunks <= len; chunks++) {
        size_t eol = line_end(in, len, at);
        if (eol == len) {
            return URDOS_SCWS_READ_MORE;
        }
        uint32_t size = 0;
        size_t i = at;
        for (; i < eol && hex_digit(in[i]) >= 0; i++) {
            if (size > 0x0FFFFFFFu) {
                return URDOS_SCWS_READ_BAD;
            }
            size = (size << 4) | (uint32_t)hex_digit(in[i]);
        }
        if (i == at || (i < eol && in[i] != ';' && in[i] != ' ' && in[i] != '\t')) {
            return URDOS_SCWS_READ_BAD;
        }
        at = eol + 2u;
        if (size == 0u) {
            /* The trailer's fields are read past and dropped, to its empty line. */
            for (size_t t = 0; t <= len; t++) {
                eol = line_end(in, len, at);
                if (eol == len) {
                    return URDOS_SCWS_READ_MORE;
                }
                bool empty = eol == at;
                at = eol + 2u;
                if (empty) {
                    *consumed = at;
                    return URDOS_SCWS_READ_OK;
                }
            }
            return URDOS_SCWS_READ_BAD;
        }
        if (size > len - at || len - at - size < 2u) {
            return URDOS_SCWS_READ_MORE;
        }
        if (out != NULL) {
            if (size > cap - *out_len) {
                return URDOS_SCWS_READ_LARGE;
            }
            /* memmove: the caller may decode in place (out at or before in). */
            memmove(&out[*out_len], &in[at], size);
        }
        *out_len += size;
        at += size;
        if (in[at] != '\r' || in[at + 1u] != '\n') {
            return URDOS_SCWS_READ_BAD;
        }
        at += 2u;
    }
    return URDOS_SCWS_READ_BAD;
}

bool urdos_scws_form_decode(const char *in, size_t len, char *out, size_t cap, size_t *out_len)
{
    size_t n = 0;
    for (size_t i = 0; i < len; i++) {
        char c = in[i];
        if (c == '+') {
            c = ' ';
        } else if (c == '%') {
            int h = (i + 2u < len) ? hex_digit((uint8_t)in[i + 1u]) : -1;
            int l = (i + 2u < len) ? hex_digit((uint8_t)in[i + 2u]) : -1;
            if (h < 0 || l < 0) {
                return false;
            }
            c = (char)((h << 4) | l);
            i += 2u;
        }
        if (n >= cap) {
            return false;
        }
        out[n++] = c;
    }
    *out_len = n;
    return true;
}

static int b64(uint8_t c)
{
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
        return c - '0' + 52;
    }
    if (c == '+') {
        return 62;
    }
    if (c == '/') {
        return 63;
    }
    return -1;
}

bool urdos_scws_base64_decode(const char *in, size_t len, uint8_t *out, size_t cap, size_t *out_len)
{
    size_t n = 0;
    if (len % 4u != 0u) {
        return false;
    }
    for (size_t i = 0; i < len; i += 4u) {
        int v[4];
        int pad = 0;
        for (int k = 0; k < 4; k++) {
            uint8_t c = (uint8_t)in[i + (size_t)k];
            if (c == '=' && i + 4u == len && k >= 2) {
                pad++;
                v[k] = 0;
            } else if (pad != 0 || (v[k] = b64(c)) < 0) {
                return false;
            }
        }
        uint32_t w = ((uint32_t)v[0] << 18) | ((uint32_t)v[1] << 12) | ((uint32_t)v[2] << 6) | (uint32_t)v[3];
        /* RFC 4648 clause 3.5: the pad bits are zero in a canonical encoding; any other is refused. */
        if ((pad == 2 && (w & 0xFFFFu) != 0u) || (pad == 1 && (w & 0xFFu) != 0u)) {
            return false;
        }
        size_t take = 3u - (size_t)pad;
        if (n + take > cap) {
            return false;
        }
        out[n++] = (uint8_t)(w >> 16);
        if (take > 1u) {
            out[n++] = (uint8_t)(w >> 8);
        }
        if (take > 2u) {
            out[n++] = (uint8_t)w;
        }
    }
    *out_len = n;
    return true;
}

bool urdos_scws_path_normal(const char *in, size_t len, char *out, size_t cap, size_t *out_len)
{
    static const char HEX[] = "0123456789ABCDEF";
    size_t n = 0;
    if (len == 0u || in[0] != '/') {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        char c = in[i];
        if (c == '%') {
            int h = (i + 2u < len) ? hex_digit((uint8_t)in[i + 1u]) : -1;
            int l = (i + 2u < len) ? hex_digit((uint8_t)in[i + 2u]) : -1;
            if (h < 0 || l < 0) {
                return false;
            }
            char v = (char)((h << 4) | l);
            i += 2u;
            if ((v >= 'a' && v <= 'z') || (v >= 'A' && v <= 'Z') || (v >= '0' && v <= '9') || v == '-' || v == '.' || v == '_' || v == '~') {
                c = v;
            } else {
                if (n + 3u > cap) {
                    return false;
                }
                out[n++] = '%';
                out[n++] = HEX[h];
                out[n++] = HEX[l];
                continue;
            }
        }
        if (n >= cap) {
            return false;
        }
        out[n++] = c;
    }
    /* No "." or ".." segment, written plainly or decoded from an escape. */
    for (size_t i = 0; i < n; i++) {
        if (out[i] != '/') {
            continue;
        }
        size_t e = i + 1u;
        while (e < n && out[e] != '/') {
            e++;
        }
        size_t seg = e - i - 1u;
        if ((seg == 1u && out[i + 1u] == '.') || (seg == 2u && out[i + 1u] == '.' && out[i + 2u] == '.')) {
            return false;
        }
    }
    *out_len = n;
    return true;
}
