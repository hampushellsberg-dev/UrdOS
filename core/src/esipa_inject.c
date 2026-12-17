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
 * UrdOS: the HTTP side of eIM Package Injection (GSMA SGP.32 v1.3 clauses 3.1.1.2 and 5.14.4, IPA Capability
 * ipaInjectHttps). On an injected connection the eIM is the HTTP client: it calls ESipa.TransferEimPackage on the IPA, so
 * the IPAe reads one request and writes one response, the reverse of the retrieval (clause 6.1.1, whose messages are
 * "POST /gsma/rsp2/asn1 HTTP/1.1" with the ASN.1 binding's fields, and "HTTP/1.1 <HTTP Status Code>" with X-Admin-Protocol,
 * Content-Type and Content-Length).
 *
 * The request line is matched here, the one request this server serves; the header section and the body are then read
 * by the response reader of core/src/esipa_http.c as for a 200 response (urdos_esipa_http_begin_fields), whose rules are
 * those a request's are: Content-Length required (RFC 9112 clause 6.3 item 7 gives a request without it no body, which
 * a TransferEimPackage needs), no transfer coding, the body within the buffer, the ASN.1 binding's Content-Type. What
 * the reading refuses is answered with the status of URDOS_ESIPA_REQUEST_REFUSALS.
 *
 * Rows A75 (ipaInjectHttps) and C23 (the listening IPAe).
 */
#include <string.h>

#include "urdos/esipa.h"

#define SP 0x20u
#define CR 0x0Du
#define LF 0x0Au

/* "POST" SP "/gsma/rsp2/asn1" SP "HTTP/1.1" (RFC 9112 clause 3: method SP request-target SP HTTP-version). */
static const char request_line[] = "POST " URDOS_ESIPA_PATH " HTTP/1.1";
#define TARGET_AT 5u                                  /* the request-target's first octet */
#define VERSION_AT (TARGET_AT + sizeof(URDOS_ESIPA_PATH)) /* the HTTP-version's first octet (the SP before it counted) */
#define LINE_LEN (sizeof(request_line) - 1u)
#define AT_CR (LINE_LEN + 1u) /* the line matched, its CR read: LF has to follow */

void urdos_esipa_request_begin(urdos_esipa_request *r)
{
    memset(r, 0, sizeof(*r));
    urdos_esipa_http_begin(&r->h);
}

static urdos_esipa_http_state refused(urdos_esipa_request *r, uint8_t refusal)
{
    r->refusal = refusal;
    return URDOS_ESIPA_HTTP_FAILED;
}

/* What the field reader's refusal is answered with (RFC 9110 clause 15, RFC 9112 clauses 6.1 and 6.3, RFC 6585 clause 5). */
static uint8_t refusal_of(uint8_t error)
{
    switch (error) {
    case URDOS_ESIPA_HTTP_ERROR_FIELD:
    case URDOS_ESIPA_HTTP_ERROR_LINE_END:
    case URDOS_ESIPA_HTTP_ERROR_LEADING_SPACE:
        return URDOS_ESIPA_REFUSAL_FIELDS;
    case URDOS_ESIPA_HTTP_ERROR_FIELDS_TOO_LONG:
        return URDOS_ESIPA_REFUSAL_FIELDS_TOO_LONG;
    case URDOS_ESIPA_HTTP_ERROR_LENGTH:
        return URDOS_ESIPA_REFUSAL_LENGTH;
    case URDOS_ESIPA_HTTP_ERROR_NO_LENGTH:
        return URDOS_ESIPA_REFUSAL_NO_LENGTH;
    case URDOS_ESIPA_HTTP_ERROR_TRANSFER_CODING:
        return URDOS_ESIPA_REFUSAL_TRANSFER_CODING;
    case URDOS_ESIPA_HTTP_ERROR_BODY_TOO_LONG:
        return URDOS_ESIPA_REFUSAL_BODY_TOO_LONG;
    case URDOS_ESIPA_HTTP_ERROR_CONTENT_TYPE:
        return URDOS_ESIPA_REFUSAL_CONTENT_TYPE;
    default:
        /* The status line's rows: not reached once the reader starts at the fields. */
        return URDOS_ESIPA_REFUSAL_LINE;
    }
}

urdos_esipa_http_state urdos_esipa_request_feed(urdos_esipa_request *r, const uint8_t *in, size_t len, uint8_t *body, size_t cap,
                                                size_t *used)
{
    size_t i = 0u;
    size_t more = 0u;
    urdos_esipa_http_state st;

    *used = 0u;
    if (r->refusal != URDOS_ESIPA_REFUSAL_NONE) {
        return URDOS_ESIPA_HTTP_FAILED;
    }
    while (!r->line_done && i < len) {
        uint8_t c = in[i++];

        *used = i;
        if (r->leading_cr && !r->leading_seen) {
            if (c != LF) {
                return refused(r, URDOS_ESIPA_REFUSAL_LINE);
            }
            r->leading_seen = true;
            continue;
        }
        if (r->line_at == 0u && !r->leading_seen && (c == CR || c == LF)) {
            /* RFC 9112 clause 2.2: "SHOULD ignore at least one empty line (CRLF) received prior to the request-line" (one here). */
            if (c == LF) {
                r->leading_seen = true;
            } else {
                r->leading_cr = true;
            }
            continue;
        }
        r->leading_seen = true;
        if (r->line_at < LINE_LEN) {
            if (c != (uint8_t)request_line[r->line_at]) {
                return refused(r, r->line_at < TARGET_AT    ? URDOS_ESIPA_REFUSAL_METHOD
                                  : r->line_at < VERSION_AT ? URDOS_ESIPA_REFUSAL_TARGET
                                                            : URDOS_ESIPA_REFUSAL_VERSION);
            }
            r->line_at++;
            continue;
        }
        if (r->line_at == LINE_LEN && c == CR) {
            r->line_at = (uint8_t)AT_CR;
            continue;
        }
        if (c == LF) {
            /* The line's end: CRLF, or a LF alone (RFC 9112 clause 2.2, as the response reader takes it). */
            r->line_done = true;
            urdos_esipa_http_begin_fields(&r->h);
            break;
        }
        /* A longer version ("HTTP/1.10"), a bare CR, anything after the version but the line's end. */
        return refused(r, r->line_at == LINE_LEN ? URDOS_ESIPA_REFUSAL_VERSION : URDOS_ESIPA_REFUSAL_LINE);
    }
    if (!r->line_done) {
        return URDOS_ESIPA_HTTP_MORE;
    }
    st = urdos_esipa_http_feed(&r->h, &in[i], len - i, body, cap, &more);
    *used = i + more;
    if (st == URDOS_ESIPA_HTTP_FAILED) {
        return refused(r, refusal_of(r->h.error));
    }
    return st;
}

uint16_t urdos_esipa_request_status(const urdos_esipa_request *r)
{
    switch (r->refusal) {
#define URDOS_ESIPA_REFUSAL_CASE(name, status, text) \
    case URDOS_ESIPA_REFUSAL_##name:                 \
        return (uint16_t)(status);
        URDOS_ESIPA_REQUEST_REFUSALS(URDOS_ESIPA_REFUSAL_CASE)
#undef URDOS_ESIPA_REFUSAL_CASE
    default:
        return 0u;
    }
}

const char *urdos_esipa_request_refusal_name(uint8_t refusal)
{
    switch (refusal) {
#define URDOS_ESIPA_REFUSAL_TEXT(name, status, text) \
    case URDOS_ESIPA_REFUSAL_##name:                 \
        return text;
        URDOS_ESIPA_REQUEST_REFUSALS(URDOS_ESIPA_REFUSAL_TEXT)
#undef URDOS_ESIPA_REFUSAL_TEXT
    default:
        return "unknown";
    }
}

/* ---- the response ---- */

static bool put(uint8_t *out, size_t cap, size_t *at, const char *text, size_t len)
{
    if (len > cap - *at) {
        return false;
    }
    memcpy(&out[*at], text, len);
    *at += len;
    return true;
}

static bool put_text(uint8_t *out, size_t cap, size_t *at, const char *text)
{
    return put(out, cap, at, text, strlen(text));
}

static bool put_number(uint8_t *out, size_t cap, size_t *at, uint32_t value)
{
    char digits[10];
    size_t n = sizeof(digits);

    do {
        digits[--n] = (char)('0' + (value % 10u));
        value /= 10u;
    } while (value > 0u);
    return put(out, cap, at, &digits[n], sizeof(digits) - n);
}

/* The reason phrases of the statuses this server sends (RFC 9110 clause 15; RFC 6585 clause 5 for 431). */
static const char *reason_of(uint16_t status)
{
    switch (status) {
    case 200u:
        return "OK";
    case 204u:
        return "No Content";
    case 400u:
        return "Bad Request";
    case 404u:
        return "Not Found";
    case 405u:
        return "Method Not Allowed";
    case 411u:
        return "Length Required";
    case 413u:
        return "Content Too Large";
    case 415u:
        return "Unsupported Media Type";
    case 431u:
        return "Request Header Fields Too Large";
    case 501u:
        return "Not Implemented";
    case 505u:
        return "HTTP Version Not Supported";
    default:
        return NULL;
    }
}

size_t urdos_esipa_http_response_head(uint16_t status, size_t body_len, uint8_t *out, size_t cap)
{
    const char *reason = reason_of(status);
    size_t at = 0u;
    bool ok;

    /* Only 200 carries a body; 204 and the refusals none (RFC 9110 clause 15.3.5: a 204 has no content). */
    if (reason == NULL || out == NULL || (status != 200u && body_len != 0u) || body_len > 0xFFFFFFFFu) {
        return 0u;
    }
    ok = put_text(out, cap, &at, "HTTP/1.1 ") && put_number(out, cap, &at, status) && put_text(out, cap, &at, " ") &&
         put_text(out, cap, &at, reason) && put_text(out, cap, &at, "\r\nX-Admin-Protocol: " URDOS_ESIPA_ADMIN_PROTOCOL);
    if (status == 405u) {
        /* RFC 9110 clause 15.5.6: "The origin server MUST generate an Allow header field in a 405 response". */
        ok = ok && put_text(out, cap, &at, "\r\nAllow: POST");
    }
    if (status == 200u) {
        ok = ok && put_text(out, cap, &at, "\r\nContent-Type: " URDOS_ESIPA_CONTENT_TYPE);
    }
    if (status != 204u) {
        /*
         * RFC 9110 clause 8.6: "A server MUST NOT send a Content-Length header field in any response with a status code of
         * 1xx (Informational) or 204 (No Content)."
         */
        ok = ok && put_text(out, cap, &at, "\r\nContent-Length: ") && put_number(out, cap, &at, (uint32_t)body_len);
    }
    if (status != 200u && status != 204u) {
        /* A refused request leaves the connection's framing unknown: it is not reused (RFC 9112 clause 9.6). */
        ok = ok && put_text(out, cap, &at, "\r\nConnection: close");
    }
    ok = ok && put_text(out, cap, &at, "\r\n\r\n");
    return ok ? at : 0u;
}
