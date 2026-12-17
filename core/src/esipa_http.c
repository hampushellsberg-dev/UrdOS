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
 * UrdOS: the HTTP binding of ESipa (urdos/esipa.h): the head of a request as GSMA SGP.32 v1.3 clause 6.1.1 prints it, and
 * the reading of a response after RFC 9112, octet by octet, so that a response can come in pieces of any size and nothing
 * of it is held but its body and the values of the four fields read (Content-Length, Content-Type, Transfer-Encoding,
 * Connection).
 */
#include <string.h>

#include "urdos/esipa.h"

#define CR 0x0Du
#define LF 0x0Au
#define SP 0x20u
#define HTAB 0x09u

/* ---- the request ---- */

/* Text into out[*at ..), false when it does not fit. */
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

/* A number in decimal, no leading zero. */
static bool put_number(uint8_t *out, size_t cap, size_t *at, uint32_t value)
{
    char digits[10];
    size_t n = 0u;
    char reversed[10];
    size_t i;

    do {
        reversed[n++] = (char)('0' + (value % 10u));
        value /= 10u;
    } while (value > 0u);
    for (i = 0u; i < n; i++) {
        digits[i] = reversed[n - 1u - i];
    }
    return put(out, cap, at, digits, n);
}

static size_t head_with(const char *host, size_t host_len, uint16_t port, size_t body_len, uint8_t *out, size_t cap, const char *agent,
                        const char *admin)
{
    size_t at = 0u;
    bool ok;

    if (host == NULL || host_len == 0u || out == NULL || body_len > 0xFFFFFFFFu) {
        return 0u;
    }
    /*
     * SGP.32 v1.3 clause 6.1.1: "POST /gsma/rsp2/asn1 HTTP/1.1", Host, User-Agent, X-Admin-Protocol, Content-Type,
     * Content-Length, in that order; each line ended by CRLF and the head by an empty line (RFC 9112 clause 2.1).
     */
    ok = put_text(out, cap, &at, "POST " URDOS_ESIPA_PATH " HTTP/1.1\r\nHost: ") && put(out, cap, &at, host, host_len);
    if (ok && port != URDOS_ESIPA_PORT) {
        ok = put_text(out, cap, &at, ":") && put_number(out, cap, &at, port);
    }
    ok = ok && put_text(out, cap, &at, "\r\nUser-Agent: ") && put_text(out, cap, &at, agent) && put_text(out, cap, &at, "\r\nX-Admin-Protocol: ") &&
         put_text(out, cap, &at, admin) && put_text(out, cap, &at, "\r\nContent-Type: " URDOS_ESIPA_CONTENT_TYPE "\r\nContent-Length: ");
    ok = ok && put_number(out, cap, &at, (uint32_t)body_len) && put_text(out, cap, &at, "\r\n\r\n");
    return ok ? at : 0u;
}

size_t urdos_esipa_http_head(const char *host, size_t host_len, uint16_t port, size_t body_len, uint8_t *out, size_t cap)
{
    return head_with(host, host_len, port, body_len, out, cap, URDOS_ESIPA_USER_AGENT, URDOS_ESIPA_ADMIN_PROTOCOL);
}

/* C23: toward the SM-DP+, SGP.22 v2.7 clause 6.6.1's head with clause 6.2's fields (urdos/esipa.h). */
size_t urdos_esipa_http_head_rsp(const char *host, size_t host_len, uint16_t port, size_t body_len, uint8_t *out, size_t cap)
{
    return head_with(host, host_len, port, body_len, out, cap, URDOS_ESIPA_RSP_USER_AGENT, URDOS_ESIPA_RSP_ADMIN_PROTOCOL);
}

/* ---- the response ---- */

enum {
    H_VERSION = 0, /* "HTTP/1." and the minor digit */
    H_CODE_SP,     /* the SP before the status code */
    H_CODE,        /* three digits */
    H_REASON_SP,   /* the SP before the reason phrase (or the line's end: a phrase-less line some servers send) */
    H_REASON,
    H_LINE_LF,     /* a CR was read: LF has to follow */
    H_LINE_START,  /* the first octet of a line of the header section */
    H_NAME,
    H_VALUE,
    H_END_LF,      /* the CR of the empty line was read */
    H_BODY,
    H_DONE,
    H_FAILED
};

/* The fields read; any other is passed over. */
enum { F_NONE = 0, F_CONTENT_LENGTH, F_CONTENT_TYPE, F_TRANSFER_ENCODING, F_CONNECTION };

static const char *const error_names[] = {
#define URDOS_ESIPA_HTTP_ERROR_TEXT(name, text) text,
    URDOS_ESIPA_HTTP_ERRORS(URDOS_ESIPA_HTTP_ERROR_TEXT)
#undef URDOS_ESIPA_HTTP_ERROR_TEXT
};

const char *urdos_esipa_http_error_name(uint8_t error)
{
    return (error < URDOS_ESIPA_HTTP_ERROR_COUNT) ? error_names[error] : "unknown";
}

void urdos_esipa_http_begin(urdos_esipa_http *h)
{
    memset(h, 0, sizeof(*h));
    h->state = H_VERSION;
}

/* A request's fields (core/src/esipa_inject.c read its request line): the status line's place taken by 200. */
void urdos_esipa_http_begin_fields(urdos_esipa_http *h)
{
    urdos_esipa_http_begin(h);
    h->status = 200u;
    h->after_status = true;
    h->state = H_LINE_START;
}

static urdos_esipa_http_state failed(urdos_esipa_http *h, uint8_t error)
{
    h->state = H_FAILED;
    h->error = error;
    return URDOS_ESIPA_HTTP_FAILED;
}

static char lower(uint8_t c)
{
    return (char)((c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c);
}

/* RFC 9110 clause 5.6.2: tchar, the octets of a token (a field name). */
static bool tchar(uint8_t c)
{
    if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
        return true;
    }
    return c != 0u && strchr("!#$%&'*+-.^_`|~", (int)c) != NULL;
}

/* RFC 9112 clause 4 (reason-phrase) and RFC 9110 clause 5.5 (field-value): HTAB, SP, VCHAR, obs-text. */
static bool text_octet(uint8_t c)
{
    return c == HTAB || c == SP || (c >= 0x21u && c <= 0x7Eu) || c >= 0x80u;
}

static bool ows(char c)
{
    return c == (char)SP || c == (char)HTAB;
}

/* The value read, without the OWS behind it (RFC 9112 clause 5: the field value excludes leading and trailing OWS). */
static size_t trimmed(const urdos_esipa_http *h)
{
    size_t n = h->value_len;

    while (n > 0u && ows(h->value[n - 1u])) {
        n--;
    }
    return n;
}

/*
 * Content-Length: one decimal number, or a list of them that are all the same (RFC 9112 clause 6.3 item 5; RFC 9110
 * clause 8.6: 1*DIGIT), the same as any Content-Length before it.
 */
static bool take_length(urdos_esipa_http *h)
{
    size_t n = trimmed(h);
    size_t i = 0u;
    bool any = false;

    if (h->value_long) {
        return false;
    }
    while (i <= n) {
        uint64_t value = 0u;
        size_t digits = 0u;

        while (i < n && ows(h->value[i])) {
            i++;
        }
        while (i < n && h->value[i] >= '0' && h->value[i] <= '9') {
            value = value * 10u + (uint64_t)(h->value[i] - '0');
            if (value > 0xFFFFFFFFu) {
                return false;
            }
            digits++;
            i++;
        }
        while (i < n && ows(h->value[i])) {
            i++;
        }
        if (digits == 0u || (i < n && h->value[i] != ',')) {
            return false;
        }
        if ((any || h->has_length) && (uint32_t)value != h->length) {
            return false;
        }
        h->length = (uint32_t)value;
        h->has_length = true;
        any = true;
        i++;
    }
    return true;
}

/* Content-Type: the media type before any parameter, compared without regard to case (RFC 9110 clause 8.3.1). */
static void take_type(urdos_esipa_http *h)
{
    static const char expected[] = URDOS_ESIPA_CONTENT_TYPE;
    size_t n = trimmed(h);
    size_t end = 0u;

    while (end < n && h->value[end] != ';') {
        end++;
    }
    h->has_type = true;
    if (end == n && h->value_long) {
        h->type_ok = false;
        return;
    }
    while (end > 0u && ows(h->value[end - 1u])) {
        end--;
    }
    h->type_ok = end == sizeof(expected) - 1u && memcmp(h->value, expected, end) == 0;
}

/* Connection: a list of options; "close" says the connection does not persist (RFC 9112 clause 9.3). */
static void take_connection(urdos_esipa_http *h)
{
    size_t n = trimmed(h);
    size_t i = 0u;

    while (i < n) {
        size_t start;
        size_t end;

        while (i < n && (ows(h->value[i]) || h->value[i] == ',')) {
            i++;
        }
        start = i;
        while (i < n && h->value[i] != ',') {
            i++;
        }
        end = i;
        while (end > start && ows(h->value[end - 1u])) {
            end--;
        }
        if (end - start == 5u && memcmp(&h->value[start], "close", 5u) == 0) {
            h->close = true;
        }
    }
}

/* The field that ended (at the next line that is not an obs-fold, or at the end of the section). */
static bool field_ended(urdos_esipa_http *h)
{
    uint8_t field = h->field;

    h->field = F_NONE;
    switch (field) {
    case F_CONTENT_LENGTH:
        return take_length(h);
    case F_CONTENT_TYPE:
        take_type(h);
        return true;
    case F_TRANSFER_ENCODING:
        h->chunked = true;
        return true;
    case F_CONNECTION:
        take_connection(h);
        return true;
    default:
        return true;
    }
}

static uint8_t field_of(const urdos_esipa_http *h)
{
    static const struct {
        const char *name;
        uint8_t field;
    } known[] = {
        { "content-length", F_CONTENT_LENGTH },
        { "content-type", F_CONTENT_TYPE },
        { "transfer-encoding", F_TRANSFER_ENCODING },
        { "connection", F_CONNECTION },
    };
    size_t i;

    if (h->name_long) {
        return F_NONE;
    }
    for (i = 0u; i < sizeof(known) / sizeof(known[0]); i++) {
        if (strlen(known[i].name) == h->name_len && memcmp(known[i].name, h->name, h->name_len) == 0) {
            return known[i].field;
        }
    }
    return F_NONE;
}

/* The header section of one response read: what follows by its status (RFC 9112 clause 6.3, RFC 9110 clause 15). */
static urdos_esipa_http_state section_ended(urdos_esipa_http *h, size_t cap)
{
    uint32_t fields = h->fields;

    if (!field_ended(h)) {
        return failed(h, URDOS_ESIPA_HTTP_ERROR_LENGTH);
    }
    if (h->status < 100u || h->status > 599u) {
        return failed(h, URDOS_ESIPA_HTTP_ERROR_STATUS_LINE);
    }
    if (h->status < 200u) {
        if (h->status == 101u) {
            return failed(h, URDOS_ESIPA_HTTP_ERROR_SWITCHING);
        }
        /* An interim response: no body; the final one follows. */
        urdos_esipa_http_begin(h);
        h->fields = fields;
        return URDOS_ESIPA_HTTP_MORE;
    }
    if (h->minor_zero) {
        h->close = true;
    }
    if (h->status != 200u) {
        /* 204 has no body; any other status ends the exchange as it is, and the session with it. */
        h->state = H_DONE;
        return URDOS_ESIPA_HTTP_DONE;
    }
    if (h->chunked) {
        return failed(h, URDOS_ESIPA_HTTP_ERROR_TRANSFER_CODING);
    }
    if (!h->has_length) {
        return failed(h, URDOS_ESIPA_HTTP_ERROR_NO_LENGTH);
    }
    if (h->length > cap) {
        return failed(h, URDOS_ESIPA_HTTP_ERROR_BODY_TOO_LONG);
    }
    if (h->length > 0u && (!h->has_type || !h->type_ok)) {
        return failed(h, URDOS_ESIPA_HTTP_ERROR_CONTENT_TYPE);
    }
    h->state = (h->length == 0u) ? H_DONE : H_BODY;
    return (h->state == H_DONE) ? URDOS_ESIPA_HTTP_DONE : URDOS_ESIPA_HTTP_MORE;
}

/* A line of the header section ended (its CRLF, or a LF alone: RFC 9112 clause 2.2). */
static void line_ended(urdos_esipa_http *h)
{
    h->state = H_LINE_START;
}

/* The reading of both forms: the body copied into body[0 .. cap), or (body NULL) handed out where it stands in `in`. */
static urdos_esipa_http_state feed(urdos_esipa_http *h, const uint8_t *in, size_t len, uint8_t *body, size_t cap, const uint8_t **piece,
                                   size_t *piece_len, size_t *used)
{
    size_t i = 0u;
    urdos_esipa_http_state result = URDOS_ESIPA_HTTP_MORE;

    *used = 0u;
    if (piece != NULL) {
        *piece = NULL;
        *piece_len = 0u;
    }
    if (h->state == H_DONE) {
        return URDOS_ESIPA_HTTP_DONE;
    }
    if (h->state == H_FAILED) {
        return URDOS_ESIPA_HTTP_FAILED;
    }
    if (in == NULL && len > 0u) {
        return failed(h, URDOS_ESIPA_HTTP_ERROR_STATUS_LINE);
    }
    while (i < len && result == URDOS_ESIPA_HTTP_MORE) {
        uint8_t c = in[i];

        if (h->state == H_BODY) {
            size_t n = (size_t)(h->length - h->body);

            if (n > len - i) {
                n = len - i;
            }
            if (piece == NULL) {
                memcpy(&body[h->body], &in[i], n);
            } else {
                /* The body is one run of octets behind the header section: in one call it is one piece at the most. */
                *piece = &in[i];
                *piece_len = n;
            }
            h->body += (uint32_t)n;
            i += n;
            if (h->body == h->length) {
                h->state = H_DONE;
                result = URDOS_ESIPA_HTTP_DONE;
            }
            continue;
        }
        i++;
        if (++h->fields > URDOS_ESIPA_FIELDS_MAX) {
            result = failed(h, URDOS_ESIPA_HTTP_ERROR_FIELDS_TOO_LONG);
            break;
        }
        switch (h->state) {
        case H_VERSION: {
            static const char version[] = "HTTP/1.";

            if (h->version_at < sizeof(version) - 1u) {
                if (c != (uint8_t)version[h->version_at]) {
                    result = failed(h, URDOS_ESIPA_HTTP_ERROR_VERSION);
                }
                h->version_at++;
            } else if (c == '0' || c == '1') {
                h->minor_zero = c == '0';
                h->state = H_CODE_SP;
            } else {
                result = failed(h, URDOS_ESIPA_HTTP_ERROR_VERSION);
            }
            break;
        }
        case H_CODE_SP:
            if (c == SP) {
                h->state = H_CODE;
            } else {
                result = failed(h, URDOS_ESIPA_HTTP_ERROR_STATUS_LINE);
            }
            break;
        case H_CODE:
            if (c < '0' || c > '9') {
                result = failed(h, URDOS_ESIPA_HTTP_ERROR_STATUS_LINE);
                break;
            }
            h->status = (uint16_t)(h->status * 10u + (uint16_t)(c - '0'));
            if (++h->digits == 3u) {
                h->state = H_REASON_SP;
            }
            break;
        case H_REASON_SP:
            if (c == SP) {
                h->state = H_REASON;
            } else if (c == CR) {
                h->after_status = true;
                h->state = H_LINE_LF;
            } else if (c == LF) {
                h->after_status = true;
                line_ended(h);
            } else {
                result = failed(h, URDOS_ESIPA_HTTP_ERROR_STATUS_LINE);
            }
            break;
        case H_REASON:
            if (c == CR) {
                h->after_status = true;
                h->state = H_LINE_LF;
            } else if (c == LF) {
                h->after_status = true;
                line_ended(h);
            } else if (!text_octet(c)) {
                result = failed(h, URDOS_ESIPA_HTTP_ERROR_LINE_END);
            }
            break;
        case H_LINE_LF:
            if (c == LF) {
                line_ended(h);
            } else {
                result = failed(h, URDOS_ESIPA_HTTP_ERROR_LINE_END);
            }
            break;
        case H_LINE_START:
            if (c == CR) {
                h->state = H_END_LF;
            } else if (c == LF) {
                result = section_ended(h, cap);
            } else if (c == SP || c == HTAB) {
                if (h->after_status) {
                    result = failed(h, URDOS_ESIPA_HTTP_ERROR_LEADING_SPACE);
                    break;
                }
                /* obs-fold: "A user agent ... MUST replace each received obs-fold with one or more SP octets" (RFC 9112 clause 5.2). */
                if (h->value_len > 0u && h->value_len < URDOS_ESIPA_HTTP_VALUE_MAX) {
                    h->value[h->value_len++] = (char)SP;
                } else if (h->value_len > 0u) {
                    h->value_long = true;
                }
                h->state = H_VALUE;
            } else if (tchar(c)) {
                if (!field_ended(h)) {
                    result = failed(h, URDOS_ESIPA_HTTP_ERROR_LENGTH);
                    break;
                }
                h->after_status = false;
                h->name_len = 0u;
                h->name_long = false;
                h->name[h->name_len++] = lower(c);
                h->state = H_NAME;
            } else {
                result = failed(h, URDOS_ESIPA_HTTP_ERROR_FIELD);
            }
            break;
        case H_NAME:
            if (c == ':') {
                h->field = field_of(h);
                h->value_len = 0u;
                h->value_long = false;
                h->state = H_VALUE;
            } else if (tchar(c)) {
                if (h->name_len < URDOS_ESIPA_HTTP_NAME_MAX) {
                    h->name[h->name_len++] = lower(c);
                } else {
                    h->name_long = true;
                }
            } else {
                /* "No whitespace is allowed between the field name and colon" (RFC 9112 clause 5.1), nor any other non-token octet. */
                result = failed(h, URDOS_ESIPA_HTTP_ERROR_FIELD);
            }
            break;
        case H_VALUE:
            if (c == CR) {
                h->state = H_LINE_LF;
            } else if (c == LF) {
                line_ended(h);
            } else if (!text_octet(c)) {
                result = failed(h, URDOS_ESIPA_HTTP_ERROR_LINE_END);
            } else if (h->value_len == 0u && (c == SP || c == HTAB)) {
                /* OWS before the value */
            } else if (h->value_len < URDOS_ESIPA_HTTP_VALUE_MAX) {
                h->value[h->value_len++] = lower(c);
            } else {
                h->value_long = true;
            }
            break;
        case H_END_LF:
            if (c == LF) {
                result = section_ended(h, cap);
            } else {
                result = failed(h, URDOS_ESIPA_HTTP_ERROR_LINE_END);
            }
            break;
        default:
            result = failed(h, URDOS_ESIPA_HTTP_ERROR_STATUS_LINE);
            break;
        }
    }
    *used = i;
    return result;
}

urdos_esipa_http_state urdos_esipa_http_feed(urdos_esipa_http *h, const uint8_t *in, size_t len, uint8_t *body, size_t cap, size_t *used)
{
    /* A body is copied only into a buffer: with none (and so a cap of 0, which takes no body), nothing is handed out. */
    return feed(h, in, len, body, (body != NULL) ? cap : 0u, NULL, NULL, used);
}

urdos_esipa_http_state urdos_esipa_http_feed_piece(urdos_esipa_http *h, const uint8_t *in, size_t len, size_t cap, const uint8_t **piece,
                                                   size_t *piece_len, size_t *used)
{
    return feed(h, in, len, NULL, cap, piece, piece_len, used);
}
