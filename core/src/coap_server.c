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
 * UrdOS: the CoAP server of eIM Package Injection over CoAP with DTLS (GSMA SGP.32 v1.3 clauses
 * 3.1.1.2, 3.1.2.2, 5.14.4, 6.2; urdos/coap_server.h says what it holds a request to). Row A404.
 */
#include <string.h>

#include "urdos/coap_server.h"

#define HEADER 4u
#define VERSION 1u
#define MARKER 0xFFu
/* RFC 7959 clause 2.2: SZX 7 is reserved ("MUST lead to a 4.00 Bad Request response code"); 6 is 1024 octets. */
#define SZX_RESERVED 7u
#define SZX_MAX 6u
/* SGP.32 v1.3 clause 6.2: Content-Format 42, application/octet-stream. */
#define FORMAT_OCTET_STREAM 42u
/*
 * What a reply of this server holds beside the payload: the header, a token of 8, Block2 and Block1 (1 + 3 each), Size2
 * (1 + 4), X-Admin-Protocol (1 + 2 of extended delta + 3) and the payload marker.
 */
#define REPLY_OVERHEAD (HEADER + 8u + 4u + 4u + 5u + 6u + 1u)
/*
 * What a request of the eIM holds beside its payload, for the Block1 size the reader takes whole: the header, a token of
 * 8, the three Uri-Path options (15), Block1 and Block2 (4 each), a Request-Tag of 8 (9), the server's Echo (10),
 * X-Admin-Protocol (6), Content-Format (2), the marker, and a Uri-Host of up to 63 octets (65). A message of a longer name
 * does not fit the reader whole and gets 4.13 with this size (RFC 7959 clause 2.9.3).
 */
#define REQUEST_OVERHEAD (HEADER + 8u + 15u + 4u + 4u + 9u + 10u + 6u + 2u + 1u + 65u)

static const uint8_t admin_protocol[3] = { 0x01u, 0x03u, 0x00u };
static const char *const path[3] = { "gsma", "rsp2", "asn1" };

static const uint8_t refusal_codes[] = {
#define URDOS_COAP_SERVER_REFUSAL_CODE(name, cls, detail, clause) URDOS_COAP_CODE(cls, detail),
    URDOS_COAP_SERVER_REFUSALS(URDOS_COAP_SERVER_REFUSAL_CODE)
#undef URDOS_COAP_SERVER_REFUSAL_CODE
};

uint8_t urdos_coap_server_refusal_code(unsigned refusal)
{
    return refusal < sizeof(refusal_codes) ? refusal_codes[refusal] : 0u;
}

/* The largest block size (RFC 7959 clause 2.2) whose message, with `overhead` octets beside it, stays within `max`. */
static int szx_within(uint16_t max, unsigned overhead)
{
    int szx;

    for (szx = (int)SZX_MAX; szx >= 0; szx--) {
        if ((1u << ((unsigned)szx + 4u)) + overhead <= max) {
            return szx;
        }
    }
    return -1;
}

bool urdos_coap_server_init(urdos_coap_server *s, uint16_t mid, const uint8_t echo[URDOS_COAP_SERVER_ECHO_LEN], uint16_t message_max,
                            uint16_t read_max, uint16_t room)
{
    int out;
    int in;

    memset(s, 0, sizeof(*s));
    if (echo == NULL || message_max > URDOS_COAP_SERVER_REPLY_MAX) {
        return false;
    }
    out = szx_within(message_max, REPLY_OVERHEAD);
    in = szx_within(read_max, REQUEST_OVERHEAD);
    if (out < 0 || in < 0 || room == 0u) {
        return false;
    }
    s->message_max = message_max;
    s->room = room;
    s->szx_out = (uint8_t)out;
    s->szx_in = (uint8_t)in;
    s->next_mid = mid;
    memcpy(s->echo, echo, URDOS_COAP_SERVER_ECHO_LEN);
    return true;
}

/* A reply as it is to be written into s->reply. */
typedef struct {
    uint8_t type;
    uint8_t code;
    uint16_t mid;
    bool token;
    bool has_block2;
    uint32_t block2;
    bool has_block1;
    uint32_t block1;
    bool has_size2;
    uint32_t size2;
    bool has_size1;
    uint32_t size1;
    bool echo;
    const uint8_t *payload;
    size_t payload_len;
} reply_spec;

static size_t put_uint_option(uint8_t *out, size_t cap, uint16_t previous, uint16_t number, uint32_t value)
{
    uint8_t v[4];
    size_t n = urdos_coap_uint(value, v);

    return urdos_coap_put_option(out, cap, previous, number, v, n);
}

/* The reply into s->reply (RFC 7252 clause 3: header, token, options in order, marker and payload). False: it does not fit. */
static bool build(urdos_coap_server *s, const reply_spec *r)
{
    uint8_t *out = s->reply;
    size_t cap = s->message_max;
    size_t at = HEADER;
    uint16_t previous = 0u;
    size_t n;
    uint8_t tkl = r->token ? s->token_len : 0u;

    s->reply_len = 0u;
    if (cap < HEADER + tkl) {
        return false;
    }
    out[0] = (uint8_t)((VERSION << 6) | ((unsigned)r->type << 4) | tkl);
    out[1] = r->code;
    out[2] = (uint8_t)(r->mid >> 8);
    out[3] = (uint8_t)r->mid;
    memcpy(&out[at], s->token, tkl);
    at += tkl;
    if (r->code != URDOS_COAP_EMPTY) {
        /* Options in ascending order (clause 3.1): Block2 23, Block1 27, Size2 28, Size1 60, Echo 252, X-Admin-Protocol 2056. */
        if (r->has_block2) {
            n = put_uint_option(&out[at], cap - at, previous, URDOS_COAP_OPTION_BLOCK2, r->block2);
            if (n == 0u) {
                return false;
            }
            at += n;
            previous = URDOS_COAP_OPTION_BLOCK2;
        }
        if (r->has_block1) {
            n = put_uint_option(&out[at], cap - at, previous, URDOS_COAP_OPTION_BLOCK1, r->block1);
            if (n == 0u) {
                return false;
            }
            at += n;
            previous = URDOS_COAP_OPTION_BLOCK1;
        }
        if (r->has_size2) {
            n = put_uint_option(&out[at], cap - at, previous, URDOS_COAP_OPTION_SIZE2, r->size2);
            if (n == 0u) {
                return false;
            }
            at += n;
            previous = URDOS_COAP_OPTION_SIZE2;
        }
        if (r->has_size1) {
            n = put_uint_option(&out[at], cap - at, previous, URDOS_COAP_OPTION_SIZE1, r->size1);
            if (n == 0u) {
                return false;
            }
            at += n;
            previous = URDOS_COAP_OPTION_SIZE1;
        }
        if (r->echo) {
            n = urdos_coap_put_option(&out[at], cap - at, previous, URDOS_COAP_OPTION_ECHO, s->echo, sizeof(s->echo));
            if (n == 0u) {
                return false;
            }
            at += n;
            previous = URDOS_COAP_OPTION_ECHO;
        }
        n = urdos_coap_put_option(&out[at], cap - at, previous, URDOS_COAP_OPTION_X_ADMIN_PROTOCOL, admin_protocol, sizeof(admin_protocol));
        if (n == 0u) {
            return false;
        }
        at += n;
        if (r->payload_len > 0u) {
            if (r->payload == NULL || cap - at < 1u + r->payload_len) {
                return false;
            }
            out[at++] = MARKER;
            memcpy(&out[at], r->payload, r->payload_len);
            at += r->payload_len;
        }
    }
    s->reply_len = (uint16_t)at;
    return true;
}

/* The type and Message ID of a reply to the request under way: its ACK (Confirmable), a new Non-confirmable (clause 5.2.3). */
static void reply_to(urdos_coap_server *s, reply_spec *r, uint8_t code)
{
    memset(r, 0, sizeof(*r));
    r->code = code;
    r->token = true;
    if (s->type == URDOS_COAP_CON) {
        r->type = URDOS_COAP_ACK;
        r->mid = s->mid;
    } else {
        r->type = URDOS_COAP_NON;
        r->mid = s->next_mid++;
    }
}

/* A reply built is owed now and kept for a duplicate of its request; one that does not fit leaves nothing owed. */
static void owe(urdos_coap_server *s, const reply_spec *r)
{
    s->reply_due = build(s, r);
    s->empty_ack_due = false;
}

/* A refusal of the request under way: the operation ends, the association stays (RFC 7959 clause 2.9, RFC 7252 clause 5.9). */
static void refuse(urdos_coap_server *s, urdos_coap_server_refusal refusal)
{
    reply_spec r;

    reply_to(s, &r, urdos_coap_server_refusal_code((unsigned)refusal));
    if (refusal == URDOS_COAP_SERVER_REFUSE_UNAUTHORIZED) {
        r.echo = true;
    } else if (refusal == URDOS_COAP_SERVER_REFUSE_TOO_LARGE) {
        /* RFC 7252 clause 5.10.9: Size1 "in a 4.13 response ... the maximum size of request entity"; RFC 7959 clause 2.9.3. */
        r.has_size1 = true;
        r.size1 = s->room;
        r.has_block1 = true;
        r.block1 = URDOS_COAP_BLOCK(0u, false, s->szx_in);
    }
    owe(s, &r);
    s->refusals++;
    s->state = (uint8_t)URDOS_COAP_SERVER_IDLE;
    s->body = NULL;
    s->body_len = 0u;
    s->received = 0u;
    s->blockwise_in = false;
}

void urdos_coap_server_refuse(urdos_coap_server *s, urdos_coap_server_refusal refusal)
{
    if (s->state == (uint8_t)URDOS_COAP_SERVER_COLLECT || s->state == (uint8_t)URDOS_COAP_SERVER_ANSWER) {
        refuse(s, refusal);
    }
}

/* Uri-Path gsma / rsp2 / asn1 and no Uri-Query (SGP.32 v1.3 clauses 6.1.1, 6.2); the Content-Format, when present. */
static bool path_is_ours(const urdos_coap_message *m, bool *query, bool *format_ok)
{
    size_t at = 0u;
    uint16_t number;
    const uint8_t *value;
    size_t len;
    unsigned segments = 0u;
    bool ok = true;

    *query = false;
    *format_ok = true;
    while (urdos_coap_option_next(m, &at, &number, &value, &len)) {
        if (number == URDOS_COAP_OPTION_URI_PATH) {
            if (segments >= 3u || len != strlen(path[segments]) || memcmp(value, path[segments], len) != 0) {
                ok = false;
            }
            segments++;
        } else if (number == URDOS_COAP_OPTION_URI_QUERY) {
            *query = true;
        } else if (number == URDOS_COAP_OPTION_CONTENT_FORMAT) {
            uint32_t v = 0u;
            size_t i;

            for (i = 0u; i < len; i++) {
                v = (v << 8) | value[i];
            }
            *format_ok = len <= 2u && v == FORMAT_OCTET_STREAM;
        }
    }
    return ok && segments == 3u;
}

/* The Request-Tag of a request (RFC 9175 clause 3.2: 0 to 8 octets, repeatable; the first one is the operation's). */
static bool request_tag(const urdos_coap_message *m, uint8_t tag[8], uint8_t *tag_len)
{
    size_t at = 0u;
    uint16_t number;
    const uint8_t *value;
    size_t len;

    while (urdos_coap_option_next(m, &at, &number, &value, &len)) {
        if (number == URDOS_COAP_OPTION_REQUEST_TAG && len <= 8u) {
            memcpy(tag, value, len);
            *tag_len = (uint8_t)len;
            return true;
        }
    }
    *tag_len = 0u;
    return false;
}

/* A block of the kept answer, `num` of size 2^(szx+4), in the reply (RFC 7959 clause 2.4); the first carries Size2. */
static bool block_reply(urdos_coap_server *s, uint32_t num, uint8_t szx, bool control)
{
    reply_spec r;
    size_t size = (size_t)1u << (szx + 4u);
    size_t from = (size_t)num * size;
    size_t take;
    bool more;

    if (from != 0u && from >= s->body_len) {
        return false;
    }
    take = (s->body_len - from < size) ? s->body_len - from : size;
    more = from + take < s->body_len;
    reply_to(s, &r, s->code);
    r.payload = (take > 0u) ? &s->body[from] : NULL;
    r.payload_len = take;
    if (num != 0u || more) {
        r.has_block2 = true;
        r.block2 = URDOS_COAP_BLOCK(num, more, szx);
        if (num == 0u) {
            r.has_size2 = true;
            r.size2 = (uint32_t)s->body_len;
        }
    }
    if (control && s->blockwise_in) {
        /* RFC 7959 clause 2.3: the final response to a Block1 transfer carries Block1 with M clear (control usage). */
        r.has_block1 = true;
        r.block1 = URDOS_COAP_BLOCK(s->block1_num, false, s->block1_szx);
    }
    owe(s, &r);
    return s->reply_due;
}

/* The header and token of a message read only in part (`cut`), for its 4.13. False: not a message to answer. */
static bool head_only(urdos_coap_server *s, const uint8_t *in, size_t len)
{
    uint8_t tkl;

    if (in == NULL || len < HEADER || (in[0] >> 6) != VERSION) {
        return false;
    }
    tkl = (uint8_t)(in[0] & 0x0Fu);
    if (tkl > 8u || len < HEADER + (size_t)tkl || (in[1] >> 5) != 0u || in[1] == URDOS_COAP_EMPTY) {
        return false;
    }
    s->type = (uint8_t)((in[0] >> 4) & 3u);
    s->mid = (uint16_t)((in[2] << 8) | in[3]);
    s->token_len = tkl;
    memcpy(s->token, &in[HEADER], tkl);
    return s->type == URDOS_COAP_CON || s->type == URDOS_COAP_NON;
}

/* An Empty message, or a response: what this server does with it (it sends no request: clause 4.2's rejection). */
static void take_other(urdos_coap_server *s, const urdos_coap_message *m)
{
    if (m->code == URDOS_COAP_EMPTY && s->state == (uint8_t)URDOS_COAP_SERVER_CONFIRM && m->mid == s->confirm_mid &&
        (m->type == URDOS_COAP_ACK || m->type == URDOS_COAP_RST)) {
        /* Clause 4.2: the separate response acknowledged; a Reset rejects it, and the answer is not asked for again. */
        s->timer_runs = false;
        s->confirm_due = false;
        s->state = (uint8_t)URDOS_COAP_SERVER_SERVED;
        if (m->type == URDOS_COAP_RST) {
            s->state = (uint8_t)URDOS_COAP_SERVER_IDLE;
            s->body = NULL;
            s->body_len = 0u;
        }
        return;
    }
    /* Clause 4.3: an Empty Confirmable message (a "CoAP ping") and a Confirmable message it cannot take get a Reset. */
    if (m->type == URDOS_COAP_CON) {
        s->reset_due = true;
        s->reset_mid = m->mid;
    }
}

/* The request is whole: its answer is owed (urdos_coap_server_respond), and what came last goes to the caller. */
static void whole(urdos_coap_server *s, urdos_coap_server_got *got, const urdos_coap_message *m)
{
    s->state = (uint8_t)URDOS_COAP_SERVER_ANSWER;
    s->requests++;
    s->separate = false;
    got->body = true;
    got->whole = true;
    got->piece = m->payload;
    got->piece_len = m->payload_len;
}

void urdos_coap_server_take(urdos_coap_server *s, const uint8_t *in, size_t len, bool cut, urdos_coap_server_got *got)
{
    urdos_coap_message m;
    urdos_coap_parse_result parsed;
    bool query;
    bool format_ok;
    uint8_t tag[8];
    uint8_t tag_len = 0u;
    bool has_tag;

    memset(got, 0, sizeof(*got));
    if (cut) {
        /*
         * RFC 7959 clause 2.9.3: a request the reader cannot take whole; its size hint is the Block1 SZX of the 4.13. While
         * an answer is owed it is not taken (as any new request then).
         */
        if (s->state == (uint8_t)URDOS_COAP_SERVER_ANSWER || s->state == (uint8_t)URDOS_COAP_SERVER_CONFIRM) {
            return;
        }
        if (!head_only(s, in, len)) {
            return;
        }
        if (s->has_last && s->mid == s->last_mid) {
            s->duplicates++;
            s->reply_due = s->reply_len != 0u;
            return;
        }
        s->has_last = true;
        s->last_mid = s->mid;
        refuse(s, URDOS_COAP_SERVER_REFUSE_TOO_LARGE);
        return;
    }
    parsed = urdos_coap_parse(in, len, &m);
    if (parsed == URDOS_COAP_NOT_COAP) {
        /* RFC 7252 clause 3: "silently ignored". */
        return;
    }
    if (parsed == URDOS_COAP_FORMAT_ERROR) {
        /* Clause 4.2: a Confirmable message with a format error is rejected (a Reset); any other is dropped silently (4.3). */
        if (len >= HEADER && ((in[0] >> 4) & 3u) == URDOS_COAP_CON) {
            s->reset_due = true;
            s->reset_mid = (uint16_t)((in[2] << 8) | in[3]);
        }
        return;
    }
    if (m.code == URDOS_COAP_EMPTY || (m.code >> 5) != 0u || m.type == URDOS_COAP_ACK || m.type == URDOS_COAP_RST) {
        take_other(s, &m);
        return;
    }
    /* Clause 4.5: a duplicate of the last request: its reply again, its function never run twice. */
    if (s->has_last && m.mid == s->last_mid) {
        s->duplicates++;
        if (m.type != URDOS_COAP_CON) {
            return;
        }
        if (s->state == (uint8_t)URDOS_COAP_SERVER_ANSWER || (s->state == (uint8_t)URDOS_COAP_SERVER_CONFIRM && s->separate)) {
            /* The answer is not ready, or it goes separately: the empty ACK again (clause 5.2.2). */
            s->empty_ack_due = s->separate || s->state == (uint8_t)URDOS_COAP_SERVER_ANSWER;
            s->empty_ack_mid = m.mid;
        } else if (s->reply_len != 0u) {
            s->reply_due = true;
        }
        return;
    }
    if (s->state == (uint8_t)URDOS_COAP_SERVER_ANSWER) {
        /*
         * A new request while the last one's answer is owed: not taken and not answered, so that the eIM's retransmission
         * (clause 4.2) finds the answer ready; the kept reply stays the one of the request under way.
         */
        return;
    }
    if (s->state == (uint8_t)URDOS_COAP_SERVER_CONFIRM) {
        /* The eIM asks anew: the separate response reached it or it gave up on it; its retransmission stops. */
        s->timer_runs = false;
        s->confirm_due = false;
        s->state = (uint8_t)URDOS_COAP_SERVER_SERVED;
    }
    s->type = m.type;
    s->mid = m.mid;
    s->token_len = m.token_len;
    memcpy(s->token, m.token, m.token_len);
    s->has_last = true;
    s->last_mid = m.mid;
    s->reply_len = 0u;
    s->reply_due = false;
    if (m.code != URDOS_COAP_POST) {
        refuse(s, URDOS_COAP_SERVER_REFUSE_METHOD_NOT_ALLOWED);
        return;
    }
    if (m.unknown_critical || m.has_scp82) {
        refuse(s, URDOS_COAP_SERVER_REFUSE_BAD_OPTION);
        return;
    }
    if (!path_is_ours(&m, &query, &format_ok) || query) {
        refuse(s, URDOS_COAP_SERVER_REFUSE_NOT_FOUND);
        return;
    }
    if (!format_ok) {
        refuse(s, URDOS_COAP_SERVER_REFUSE_UNSUPPORTED_FORMAT);
        return;
    }
    if ((m.has_block1 && (m.block1 & 7u) == SZX_RESERVED) || (m.has_block2 && (m.block2 & 7u) == SZX_RESERVED)) {
        refuse(s, URDOS_COAP_SERVER_REFUSE_BAD_REQUEST);
        return;
    }
    /* RFC 9175 clause 2.3: freshness by the Echo the server sent; once returned, the association is fresh. */
    if (!s->fresh) {
        if (!m.has_echo || m.echo_len != URDOS_COAP_SERVER_ECHO_LEN || memcmp(m.echo, s->echo, URDOS_COAP_SERVER_ECHO_LEN) != 0) {
            refuse(s, URDOS_COAP_SERVER_REFUSE_UNAUTHORIZED);
            return;
        }
        s->fresh = true;
    }
    if (m.has_block2 && (m.block2 >> 4) != 0u) {
        /* RFC 7959 clause 2.4: a later block of the answer, served from the body kept; the client's size or the one used. */
        uint8_t szx = (uint8_t)(m.block2 & 7u);

        if (s->state != (uint8_t)URDOS_COAP_SERVER_SERVED || s->body == NULL || m.payload_len != 0u || szx > s->szx2 ||
            !block_reply(s, m.block2 >> 4, szx, false)) {
            refuse(s, URDOS_COAP_SERVER_REFUSE_BAD_REQUEST);
        }
        return;
    }
    s->szx2 = s->szx_out;
    if (m.has_block2 && (uint8_t)(m.block2 & 7u) < s->szx2) {
        /* "A server MUST use the block size indicated or a smaller size" (RFC 7959 clause 2.4). */
        s->szx2 = (uint8_t)(m.block2 & 7u);
    }
    has_tag = request_tag(&m, tag, &tag_len);
    if (m.has_block1) {
        uint32_t num = m.block1 >> 4;
        bool more = (m.block1 & 8u) != 0u;
        uint8_t szx = (uint8_t)(m.block1 & 7u);
        size_t size = (size_t)1u << (szx + 4u);

        if (num == 0u) {
            /* A new operation (RFC 7959 clause 2.5: "simply overwrites the context"); its Request-Tag is the operation's. */
            s->body = NULL;
            s->body_len = 0u;
            s->received = 0u;
            s->has_tag = has_tag;
            s->tag_len = tag_len;
            memcpy(s->tag, tag, tag_len);
            s->blockwise_in = true;
            got->begin = true;
        } else if (s->state != (uint8_t)URDOS_COAP_SERVER_COLLECT || has_tag != s->has_tag || tag_len != s->tag_len ||
                   memcmp(tag, s->tag, tag_len) != 0 || (uint64_t)num * size != s->received) {
            /* RFC 7959 clause 2.5: "A server MAY also return a 4.08 error code for any ... Block1 transfer that is not in sequence". */
            refuse(s, URDOS_COAP_SERVER_REFUSE_INCOMPLETE);
            return;
        }
        if (more && m.payload_len != size) {
            /* RFC 7959 clause 2.2: with M set the payload is exactly the block's size. */
            refuse(s, URDOS_COAP_SERVER_REFUSE_BAD_REQUEST);
            return;
        }
        if (m.payload_len > (size_t)s->room - s->received) {
            refuse(s, URDOS_COAP_SERVER_REFUSE_TOO_LARGE);
            return;
        }
        s->received += (uint32_t)m.payload_len;
        s->block1_num = num;
        s->block1_szx = szx;
        if (more) {
            reply_spec r;
            uint8_t want = (szx < s->szx_in) ? szx : s->szx_in;

            /* 2.31 Continue with the server's size preference (clause 2.5: "the client SHOULD heed the preference"). */
            s->state = (uint8_t)URDOS_COAP_SERVER_COLLECT;
            reply_to(s, &r, URDOS_COAP_CONTINUE);
            r.has_block1 = true;
            r.block1 = URDOS_COAP_BLOCK(num, true, want);
            owe(s, &r);
            got->body = true;
            got->piece = m.payload;
            got->piece_len = m.payload_len;
            return;
        }
        whole(s, got, &m);
        return;
    }
    /* No Block1: the payload is the whole body. */
    if (m.payload_len > s->room) {
        refuse(s, URDOS_COAP_SERVER_REFUSE_TOO_LARGE);
        return;
    }
    s->blockwise_in = false;
    s->body = NULL;
    s->body_len = 0u;
    s->received = (uint32_t)m.payload_len;
    got->begin = true;
    whole(s, got, &m);
}

bool urdos_coap_server_respond(urdos_coap_server *s, uint8_t code, const uint8_t *body, size_t body_len)
{
    if (s->state != (uint8_t)URDOS_COAP_SERVER_ANSWER || (body_len != 0u && body == NULL)) {
        return false;
    }
    s->code = code;
    s->body = body;
    s->body_len = body_len;
    if (s->separate) {
        reply_spec r;
        size_t size = (size_t)1u << (s->szx2 + 4u);
        bool more = body_len > size;

        /* Clause 5.2.2: the separate response, Confirmable, a new Message ID, the request's token. */
        memset(&r, 0, sizeof(r));
        r.type = URDOS_COAP_CON;
        r.code = code;
        r.mid = s->next_mid++;
        r.token = true;
        r.payload = body;
        r.payload_len = more ? size : body_len;
        if (more) {
            r.has_block2 = true;
            r.block2 = URDOS_COAP_BLOCK(0u, true, s->szx2);
            r.has_size2 = true;
            r.size2 = (uint32_t)body_len;
        }
        if (s->blockwise_in) {
            r.has_block1 = true;
            r.block1 = URDOS_COAP_BLOCK(s->block1_num, false, s->block1_szx);
        }
        if (!build(s, &r)) {
            return false;
        }
        s->confirm_mid = r.mid;
        s->confirm_due = true;
        s->retransmits = 0u;
        s->timeout_ms = 0u;
        s->state = (uint8_t)URDOS_COAP_SERVER_CONFIRM;
        return true;
    }
    s->state = (uint8_t)URDOS_COAP_SERVER_SERVED;
    return block_reply(s, 0u, s->szx2, true);
}

static size_t write_empty(uint8_t *out, size_t cap, uint8_t type, uint16_t mid)
{
    if (cap < HEADER) {
        return 0u;
    }
    out[0] = (uint8_t)((VERSION << 6) | ((unsigned)type << 4));
    out[1] = URDOS_COAP_EMPTY;
    out[2] = (uint8_t)(mid >> 8);
    out[3] = (uint8_t)mid;
    return HEADER;
}

size_t urdos_coap_server_next(urdos_coap_server *s, uint8_t *out, size_t cap, uint16_t random)
{
    size_t n;

    if (out == NULL) {
        return 0u;
    }
    if (s->reset_due) {
        n = write_empty(out, cap, URDOS_COAP_RST, s->reset_mid);
        s->reset_due = n == 0u;
        return n;
    }
    if (s->reply_due) {
        if (cap < s->reply_len) {
            return 0u;
        }
        s->reply_due = false;
        memcpy(out, s->reply, s->reply_len);
        return s->reply_len;
    }
    if (s->state == (uint8_t)URDOS_COAP_SERVER_ANSWER && s->type == URDOS_COAP_CON && !s->separate) {
        /* Clause 5.2.2: the answer is not ready at this write: the request is acknowledged now, the answer follows. */
        s->separate = true;
        s->empty_ack_due = false;
        return write_empty(out, cap, URDOS_COAP_ACK, s->mid);
    }
    if (s->empty_ack_due) {
        s->empty_ack_due = false;
        return write_empty(out, cap, URDOS_COAP_ACK, s->empty_ack_mid);
    }
    if (s->state == (uint8_t)URDOS_COAP_SERVER_CONFIRM && s->confirm_due && s->reply_len != 0u && cap >= s->reply_len) {
        memcpy(out, s->reply, s->reply_len);
        s->confirm_due = false;
        if (!s->timer_runs) {
            /* Clause 4.2: "a random duration ... between ACK_TIMEOUT and (ACK_TIMEOUT * ACK_RANDOM_FACTOR)". */
            s->timeout_ms = URDOS_COAP_ACK_TIMEOUT_MS + (uint32_t)random % (URDOS_COAP_ACK_TIMEOUT_MS / 2u);
            s->timer_runs = true;
        }
        return s->reply_len;
    }
    return 0u;
}

uint32_t urdos_coap_server_timer(const urdos_coap_server *s)
{
    return s->timer_runs ? s->timeout_ms : 0u;
}

void urdos_coap_server_expire(urdos_coap_server *s)
{
    if (!s->timer_runs) {
        return;
    }
    if (s->retransmits >= URDOS_COAP_MAX_RETRANSMIT) {
        /* Clause 4.2: after MAX_RETRANSMIT the attempt is given up. */
        s->timer_runs = false;
        s->confirm_due = false;
        s->gave_up = true;
        s->state = (uint8_t)URDOS_COAP_SERVER_IDLE;
        s->body = NULL;
        s->body_len = 0u;
        return;
    }
    s->retransmits++;
    s->timeout_ms *= 2u;
    s->confirm_due = true;
}

bool urdos_coap_server_idle(const urdos_coap_server *s)
{
    return (s->state == (uint8_t)URDOS_COAP_SERVER_IDLE || s->state == (uint8_t)URDOS_COAP_SERVER_SERVED) && !s->reply_due && !s->reset_due &&
           !s->empty_ack_due;
}
