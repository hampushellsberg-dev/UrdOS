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
 * UrdOS tests (row A404): the CoAP server of eIM Package Injection over CoAP (core/src/coap_server.c; SGP.32 v1.3
 * clauses 3.1.1.2, 5.14.4, 6.2). Messages are written here by hand from RFC 7252 clause 3 and read back by a
 * reader of this file, none of it the card's codec: the refusal table row by row against a second copy; the Echo
 * challenge (RFC 9175 clause 2.3); one request piggybacked; a duplicate; Block2 out and its range; Block1 in with
 * 2.31, a lowered size, a Request-Tag that changes, a block out of order, a body past the room; Non-confirmable;
 * the separate response, its retransmission to MAX_RETRANSMIT, its ACK and its Reset; a cut message; the messages
 * it rejects with a Reset or drops; nothing, one octet, a cut header and an over-claiming length.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "urdos/coap_server.h"

void test_coap_server(void);

static const uint8_t ECHO[8] = { 0xE1u, 0xE2u, 0xE3u, 0xE4u, 0xE5u, 0xE6u, 0xE7u, 0xE8u };
#define MESSAGE_MAX 195u
#define READ_MAX 384u
#define ROOM 600u

/* The table again (RFC 7252 clause 12.1.2, RFC 7959 clause 2.9, RFC 9175 clause 2.3): class and detail. */
static const struct {
    unsigned cls, detail;
} refusal_rows[] = {
    { 4u, 0u }, { 4u, 1u }, { 4u, 2u }, { 4u, 4u }, { 4u, 5u }, { 4u, 8u }, { 4u, 13u }, { 4u, 15u }, { 5u, 3u },
};

/* ---- a message writer of this file (RFC 7252 clause 3, 3.1) ---- */

typedef struct {
    uint8_t b[700];
    size_t n;
    unsigned last;
} msg;

static void msg_begin(msg *m, unsigned type, unsigned code, unsigned mid, const char *token)
{
    size_t tkl = strlen(token);

    m->b[0] = (uint8_t)(0x40u | (type << 4) | tkl);
    m->b[1] = (uint8_t)code;
    m->b[2] = (uint8_t)(mid >> 8);
    m->b[3] = (uint8_t)mid;
    memcpy(&m->b[4], token, tkl);
    m->n = 4u + tkl;
    m->last = 0u;
}

static void msg_opt(msg *m, unsigned number, const uint8_t *v, size_t len)
{
    unsigned d = number - m->last;
    uint8_t ext[4];
    size_t e = 0u;
    unsigned dn = d;
    unsigned ln = (unsigned)len;

    if (d >= 269u) {
        dn = 14u;
        ext[e++] = (uint8_t)((d - 269u) >> 8);
        ext[e++] = (uint8_t)(d - 269u);
    } else if (d >= 13u) {
        dn = 13u;
        ext[e++] = (uint8_t)(d - 13u);
    }
    if (len >= 13u) {
        ln = 13u;
        ext[e++] = (uint8_t)(len - 13u);
    }
    m->b[m->n++] = (uint8_t)((dn << 4) | ln);
    memcpy(&m->b[m->n], ext, e);
    m->n += e;
    memcpy(&m->b[m->n], v, len);
    m->n += len;
    m->last = number;
}

static void msg_str(msg *m, unsigned number, const char *s)
{
    msg_opt(m, number, (const uint8_t *)s, strlen(s));
}

static void msg_uint(msg *m, unsigned number, unsigned v)
{
    uint8_t b[3];

    if (v == 0u) {
        msg_opt(m, number, b, 0u);
    } else if (v < 0x100u) {
        b[0] = (uint8_t)v;
        msg_opt(m, number, b, 1u);
    } else if (v < 0x10000u) {
        b[0] = (uint8_t)(v >> 8);
        b[1] = (uint8_t)v;
        msg_opt(m, number, b, 2u);
    } else {
        b[0] = (uint8_t)(v >> 16);
        b[1] = (uint8_t)(v >> 8);
        b[2] = (uint8_t)v;
        msg_opt(m, number, b, 3u);
    }
}

static void msg_payload(msg *m, const uint8_t *p, size_t len)
{
    if (len > 0u) {
        m->b[m->n++] = 0xFFu;
        memcpy(&m->b[m->n], p, len);
        m->n += len;
    }
}

/* A POST to /gsma/rsp2/asn1 (SGP.32 v1.3 clause 6.2) up to its Uri-Path; the caller adds options above 11 in order. */
static void post(msg *m, unsigned type, unsigned mid, const char *token)
{
    msg_begin(m, type, 0x02u, mid, token);
    msg_str(m, 11u, "gsma");
    msg_str(m, 11u, "rsp2");
    msg_str(m, 11u, "asn1");
}

#define BLOCK(num, more, szx) (((num) << 4) | ((more) ? 8u : 0u) | (szx))

/* ---- a reader of this file for the server's replies ---- */

typedef struct {
    unsigned type, code, mid, tkl;
    uint8_t token[8];
    bool has_block1, has_block2, has_size1, has_size2, has_echo, has_admin;
    unsigned block1, block2, size1, size2, admin_count;
    uint8_t echo[40];
    size_t echo_len;
    uint8_t admin[3];
    const uint8_t *payload;
    size_t payload_len;
    bool ok;
} reply;

static unsigned uint_of(const uint8_t *v, size_t len)
{
    unsigned x = 0u;
    size_t i;

    for (i = 0u; i < len; i++) {
        x = (x << 8) | v[i];
    }
    return x;
}

static reply read_reply(const uint8_t *b, size_t n)
{
    reply r;
    size_t at;
    unsigned number = 0u;

    memset(&r, 0, sizeof(r));
    if (n < 4u || (b[0] >> 6) != 1u) {
        return r;
    }
    r.type = (b[0] >> 4) & 3u;
    r.tkl = b[0] & 15u;
    r.code = b[1];
    r.mid = ((unsigned)b[2] << 8) | b[3];
    if (r.tkl > 8u || n < 4u + r.tkl) {
        return r;
    }
    memcpy(r.token, &b[4], r.tkl);
    at = 4u + r.tkl;
    while (at < n) {
        unsigned d;
        size_t len;

        if (b[at] == 0xFFu) {
            r.payload = &b[at + 1u];
            r.payload_len = n - at - 1u;
            break;
        }
        d = b[at] >> 4;
        len = b[at] & 15u;
        at++;
        if (d == 13u) {
            d = 13u + b[at++];
        } else if (d == 14u) {
            d = 269u + (((unsigned)b[at] << 8) | b[at + 1u]);
            at += 2u;
        }
        if (len == 13u) {
            len = 13u + b[at++];
        }
        number += d;
        if (at + len > n) {
            return r;
        }
        switch (number) {
        case 27u:
            r.has_block1 = true;
            r.block1 = uint_of(&b[at], len);
            break;
        case 23u:
            r.has_block2 = true;
            r.block2 = uint_of(&b[at], len);
            break;
        case 60u:
            r.has_size1 = true;
            r.size1 = uint_of(&b[at], len);
            break;
        case 28u:
            r.has_size2 = true;
            r.size2 = uint_of(&b[at], len);
            break;
        case 252u:
            r.has_echo = true;
            r.echo_len = len;
            memcpy(r.echo, &b[at], len);
            break;
        case 2056u:
            r.has_admin = len == 3u;
            r.admin_count++;
            memcpy(r.admin, &b[at], len < 3u ? len : 3u);
            break;
        default:
            break;
        }
        at += len;
    }
    r.ok = true;
    return r;
}

static urdos_coap_server srv;
static urdos_coap_server_got got;
static uint8_t out[400];
static size_t out_len;
static reply last;

static void give(const msg *m)
{
    urdos_coap_server_take(&srv, m->b, m->n, false, &got);
}

/* The next message of the server, read. */
static bool next(void)
{
    out_len = urdos_coap_server_next(&srv, out, sizeof(out), 0u);
    last = read_reply(out, out_len);
    return out_len != 0u && last.ok;
}

static bool is_code(unsigned cls, unsigned detail)
{
    return last.code == ((cls << 5) | detail);
}

/* A server made fresh by one request with the Echo: its answer given, its reply read. */
static void fresh_server(void)
{
    msg m;

    CHECK(urdos_coap_server_init(&srv, 0x7000u, ECHO, MESSAGE_MAX, READ_MAX, ROOM));
    post(&m, 0u, 0x100u, "T0");
    give(&m);
    CHECK(!got.body && next() && is_code(4u, 1u) && last.type == 2u && last.mid == 0x100u && last.has_echo && last.echo_len == 8u &&
          memcmp(last.echo, ECHO, 8u) == 0 && last.has_admin && last.payload_len == 0u);
    post(&m, 0u, 0x101u, "T0");
    msg_opt(&m, 252u, ECHO, 8u);
    msg_payload(&m, (const uint8_t *)"\xBF\x4E\x00", 3u);
    give(&m);
    CHECK(got.body && got.begin && got.whole && got.piece_len == 3u && srv.fresh);
    CHECK(urdos_coap_server_respond(&srv, 0x44u, (const uint8_t *)"\xBF\x4E\x01\x00", 4u));
    CHECK(next() && is_code(2u, 4u) && last.type == 2u && last.mid == 0x101u && last.tkl == 2u && memcmp(last.token, "T0", 2u) == 0 &&
          last.payload_len == 4u && !last.has_block2 && last.admin_count == 1u && memcmp(last.admin, "\x01\x03\x00", 3u) == 0);
    CHECK(urdos_coap_server_idle(&srv));
}

static void test_table(void)
{
    unsigned i;

    CHECK_EQ_U(URDOS_COAP_SERVER_REFUSALS_COUNT, sizeof(refusal_rows) / sizeof(refusal_rows[0]));
    for (i = 0u; i < sizeof(refusal_rows) / sizeof(refusal_rows[0]); i++) {
        CHECK_EQ_U(urdos_coap_server_refusal_code(i), (refusal_rows[i].cls << 5) | refusal_rows[i].detail);
    }
    CHECK_EQ_U(urdos_coap_server_refusal_code(i), 0u);
}

static void test_init(void)
{
    CHECK(urdos_coap_server_init(&srv, 1u, ECHO, MESSAGE_MAX, READ_MAX, ROOM));
    /* 128-octet blocks out within 195 octets; 256 in within 384 (RFC 7959 clause 2.2). */
    CHECK(srv.szx_out == 3u && srv.szx_in == 4u);
    CHECK(!urdos_coap_server_init(&srv, 1u, ECHO, 40u, READ_MAX, ROOM));
    CHECK(!urdos_coap_server_init(&srv, 1u, ECHO, MESSAGE_MAX, 100u, ROOM));
    CHECK(!urdos_coap_server_init(&srv, 1u, ECHO, URDOS_COAP_SERVER_REPLY_MAX + 1u, READ_MAX, ROOM));
    CHECK(!urdos_coap_server_init(&srv, 1u, NULL, MESSAGE_MAX, READ_MAX, ROOM));
    CHECK(!urdos_coap_server_init(&srv, 1u, ECHO, MESSAGE_MAX, READ_MAX, 0u));
}

static void test_echo_and_duplicate(void)
{
    msg m;
    uint8_t first[200];
    size_t first_len;
    uint8_t wrong[8];

    fresh_server();
    first_len = out_len;
    memcpy(first, out, out_len);
    /* The same Message ID again (RFC 7252 clause 4.5): the same reply, nothing for the caller. */
    post(&m, 0u, 0x101u, "T0");
    msg_opt(&m, 252u, ECHO, 8u);
    msg_payload(&m, (const uint8_t *)"\xBF\x4E\x00", 3u);
    give(&m);
    CHECK(!got.body && next() && out_len == first_len && memcmp(out, first, first_len) == 0 && srv.duplicates == 1u);
    /* A wrong Echo: 4.01 again. */
    CHECK(urdos_coap_server_init(&srv, 0x7000u, ECHO, MESSAGE_MAX, READ_MAX, ROOM));
    memcpy(wrong, ECHO, 8u);
    wrong[7] ^= 1u;
    post(&m, 0u, 0x200u, "");
    msg_opt(&m, 252u, wrong, 8u);
    msg_payload(&m, (const uint8_t *)"\x01", 1u);
    give(&m);
    CHECK(!got.body && next() && is_code(4u, 1u) && last.has_echo && !srv.fresh);
    /* An Echo of another length (RFC 9175 clause 2.2.1 allows 1 to 40): not the server's. */
    post(&m, 0u, 0x201u, "");
    msg_opt(&m, 252u, ECHO, 7u);
    give(&m);
    CHECK(!got.body && next() && is_code(4u, 1u));
}

static void test_block2(void)
{
    static uint8_t body[300];
    msg m;
    unsigned i;

    for (i = 0u; i < sizeof(body); i++) {
        body[i] = (uint8_t)i;
    }
    fresh_server();
    post(&m, 0u, 0x300u, "AB");
    msg_payload(&m, (const uint8_t *)"\x02", 1u);
    give(&m);
    CHECK(got.whole && urdos_coap_server_respond(&srv, 0x44u, body, sizeof(body)));
    /* 300 octets in blocks of 128 (SZX 3): block 0 with M and Size2 (RFC 7959 clause 4). */
    CHECK(next() && is_code(2u, 4u) && last.has_block2 && last.block2 == BLOCK(0u, true, 3u) && last.has_size2 && last.size2 == 300u &&
          last.payload_len == 128u && memcmp(last.payload, body, 128u) == 0);
    post(&m, 0u, 0x301u, "AC");
    msg_uint(&m, 23u, BLOCK(1u, false, 3u));
    give(&m);
    CHECK(!got.body && next() && is_code(2u, 4u) && last.block2 == BLOCK(1u, true, 3u) && !last.has_size2 && last.payload_len == 128u &&
          memcmp(last.payload, &body[128], 128u) == 0 && last.mid == 0x301u);
    post(&m, 0u, 0x302u, "AC");
    msg_uint(&m, 23u, BLOCK(2u, false, 3u));
    give(&m);
    CHECK(next() && last.block2 == BLOCK(2u, false, 3u) && last.payload_len == 44u && memcmp(last.payload, &body[256], 44u) == 0);
    /* Past the end: 4.00, and the body is no longer served. */
    post(&m, 0u, 0x303u, "AC");
    msg_uint(&m, 23u, BLOCK(3u, false, 3u));
    give(&m);
    CHECK(next() && is_code(4u, 0u));
    post(&m, 0u, 0x304u, "AC");
    msg_uint(&m, 23u, BLOCK(1u, false, 3u));
    give(&m);
    CHECK(next() && is_code(4u, 0u));
    /* The client asks for 64-octet blocks in its request (RFC 7959 clause 2.4: "A server MUST use the block size indicated
     * or a smaller size"); a later block of a larger size than used is refused; one with payload too. */
    post(&m, 0u, 0x310u, "AD");
    msg_uint(&m, 23u, BLOCK(0u, false, 2u));
    msg_payload(&m, (const uint8_t *)"\x03", 1u);
    give(&m);
    CHECK(got.whole && urdos_coap_server_respond(&srv, 0x44u, body, 100u));
    CHECK(next() && last.block2 == BLOCK(0u, true, 2u) && last.payload_len == 64u && last.size2 == 100u);
    post(&m, 0u, 0x311u, "AD");
    msg_uint(&m, 23u, BLOCK(1u, false, 3u));
    give(&m);
    CHECK(next() && is_code(4u, 0u));
    CHECK(urdos_coap_server_init(&srv, 0x7000u, ECHO, MESSAGE_MAX, READ_MAX, ROOM));
    srv.fresh = true;
    post(&m, 0u, 0x320u, "AE");
    msg_payload(&m, (const uint8_t *)"\x03", 1u);
    give(&m);
    CHECK(urdos_coap_server_respond(&srv, 0x44u, body, 200u) && next());
    post(&m, 0u, 0x321u, "AE");
    msg_uint(&m, 23u, BLOCK(1u, false, 3u));
    msg_payload(&m, (const uint8_t *)"\x03", 1u);
    give(&m);
    CHECK(next() && is_code(4u, 0u));
    /* SZX 7 is reserved (RFC 7959 clause 2.2): 4.00. */
    post(&m, 0u, 0x322u, "AE");
    msg_uint(&m, 23u, BLOCK(0u, false, 7u));
    give(&m);
    CHECK(next() && is_code(4u, 0u));
    /* A body of two whole blocks (256 in 128s): block 2 starts at its end and is refused too. */
    post(&m, 0u, 0x324u, "AG");
    msg_payload(&m, (const uint8_t *)"\x04", 1u);
    give(&m);
    CHECK(got.whole && urdos_coap_server_respond(&srv, 0x44u, body, 256u) && next() && last.block2 == BLOCK(0u, true, 3u));
    post(&m, 0u, 0x325u, "AG");
    msg_uint(&m, 23u, BLOCK(1u, false, 3u));
    give(&m);
    CHECK(next() && is_code(2u, 4u) && last.block2 == BLOCK(1u, false, 3u) && last.payload_len == 128u);
    post(&m, 0u, 0x326u, "AG");
    msg_uint(&m, 23u, BLOCK(2u, false, 3u));
    give(&m);
    CHECK(next() && is_code(4u, 0u));
    /* An empty answer: 2.04 with no payload. */
    post(&m, 0u, 0x323u, "AF");
    give(&m);
    CHECK(got.whole && got.piece_len == 0u && urdos_coap_server_respond(&srv, 0x44u, NULL, 0u) && next() && is_code(2u, 4u) &&
          last.payload_len == 0u && !last.has_block2);
}

static void test_block1(void)
{
    static uint8_t body[700];
    msg m;
    unsigned i;
    size_t total = 0u;

    for (i = 0u; i < sizeof(body); i++) {
        body[i] = (uint8_t)(i * 7u);
    }
    fresh_server();
    /* Blocks of 256 with a Request-Tag (RFC 9175 clause 3.3): 2.31 Continue with Block1 (num, M, 4) each. */
    for (i = 0u; i < 2u; i++) {
        post(&m, 0u, 0x400u + i, "B1");
        msg_uint(&m, 27u, BLOCK(i, true, 4u));
        msg_opt(&m, 292u, (const uint8_t *)"\x05", 1u);
        msg_payload(&m, &body[i * 256u], 256u);
        give(&m);
        CHECK(got.body && got.begin == (i == 0u) && !got.whole && got.piece_len == 256u && got.piece != NULL &&
              memcmp(got.piece, &body[i * 256u], 256u) == 0);
        total += got.piece_len;
        CHECK(next() && is_code(2u, 31u) && last.has_block1 && last.block1 == BLOCK(i, true, 4u) && last.payload_len == 0u);
    }
    post(&m, 0u, 0x402u, "B1");
    msg_uint(&m, 27u, BLOCK(2u, false, 4u));
    msg_opt(&m, 292u, (const uint8_t *)"\x05", 1u);
    msg_payload(&m, &body[512], 50u);
    give(&m);
    CHECK(got.body && got.whole && got.piece_len == 50u);
    total += got.piece_len;
    CHECK_EQ_U(total, 562u);
    CHECK(urdos_coap_server_respond(&srv, 0x44u, body, 10u));
    /* The final response carries Block1 with M clear (RFC 7959 clause 2.3). */
    CHECK(next() && is_code(2u, 4u) && last.has_block1 && last.block1 == BLOCK(2u, false, 4u) && last.payload_len == 10u);

    /* A first block of 512 (SZX 5): the 2.31 asks for 256; the client goes on at NUM 2 of 256 (clause 2.5). */
    post(&m, 0u, 0x410u, "B2");
    msg_uint(&m, 27u, BLOCK(0u, true, 5u));
    msg_payload(&m, body, 0u);
    give(&m);
    CHECK(next() && is_code(4u, 0u)); /* M set with a payload shorter than the block: refused */
    CHECK_EQ_U(srv.state, URDOS_COAP_SERVER_IDLE);
    {
        msg big;

        post(&big, 0u, 0x411u, "B2");
        msg_uint(&big, 27u, BLOCK(0u, true, 5u));
        msg_payload(&big, body, 512u);
        urdos_coap_server_take(&srv, big.b, big.n, false, &got);
        CHECK(got.begin && got.piece_len == 512u && next() && is_code(2u, 31u) && last.block1 == BLOCK(0u, true, 4u));
    }
    post(&m, 0u, 0x412u, "B2");
    msg_uint(&m, 27u, BLOCK(2u, false, 4u));
    msg_payload(&m, body, 20u);
    give(&m);
    CHECK(got.whole && got.piece_len == 20u && srv.received == 532u);
    CHECK(urdos_coap_server_respond(&srv, 0x44u, body, 1u) && next() && last.block1 == BLOCK(2u, false, 4u));

    /* A Request-Tag that changes within the operation, a missing one, a block out of order: 4.08 (RFC 7959 clause 2.9.2). */
    post(&m, 0u, 0x420u, "B3");
    msg_uint(&m, 27u, BLOCK(0u, true, 4u));
    msg_opt(&m, 292u, (const uint8_t *)"\x01", 1u);
    msg_payload(&m, body, 256u);
    give(&m);
    CHECK(got.begin && next() && is_code(2u, 31u));
    post(&m, 0u, 0x421u, "B3");
    msg_uint(&m, 27u, BLOCK(1u, true, 4u));
    msg_opt(&m, 292u, (const uint8_t *)"\x02", 1u);
    msg_payload(&m, body, 256u);
    give(&m);
    CHECK(!got.body && next() && is_code(4u, 8u) && srv.state == URDOS_COAP_SERVER_IDLE);
    post(&m, 0u, 0x422u, "B4");
    msg_uint(&m, 27u, BLOCK(0u, true, 4u));
    msg_opt(&m, 292u, (const uint8_t *)"\x01", 1u);
    msg_payload(&m, body, 256u);
    give(&m);
    CHECK(next() && is_code(2u, 31u));
    post(&m, 0u, 0x423u, "B4");
    msg_uint(&m, 27u, BLOCK(1u, true, 4u));
    msg_payload(&m, body, 256u);
    give(&m);
    CHECK(!got.body && next() && is_code(4u, 8u));
    post(&m, 0u, 0x424u, "B5");
    msg_uint(&m, 27u, BLOCK(3u, false, 4u));
    msg_payload(&m, body, 10u);
    give(&m);
    CHECK(!got.body && next() && is_code(4u, 8u));
    /* A body past the room (600): 4.13 with Size1 600 and Block1 of SZX 4 (RFC 7252 clause 5.10.9, RFC 7959 clause 2.9.3). */
    for (i = 0u; i < 2u; i++) {
        post(&m, 0u, 0x430u + i, "B6");
        msg_uint(&m, 27u, BLOCK(i, true, 4u));
        msg_payload(&m, body, 256u);
        give(&m);
        CHECK(next() && is_code(2u, 31u));
    }
    post(&m, 0u, 0x432u, "B6");
    msg_uint(&m, 27u, BLOCK(2u, true, 4u));
    msg_payload(&m, body, 256u);
    give(&m);
    CHECK(!got.body && next() && is_code(4u, 13u) && last.has_size1 && last.size1 == ROOM && last.has_block1 && last.block1 == BLOCK(0u, false, 4u));
    /* Without Block1 past the room: 4.13 too. */
    {
        msg big;

        post(&big, 0u, 0x440u, "B7");
        msg_payload(&big, body, 601u);
        urdos_coap_server_take(&srv, big.b, big.n, false, &got);
        CHECK(!got.body && next() && is_code(4u, 13u) && last.size1 == ROOM);
    }
}

static void test_refusals(void)
{
    msg m;

    fresh_server();
    /* GET: 4.05 (SGP.32 v1.3 clause 6.1.1: POST). */
    msg_begin(&m, 0u, 0x01u, 0x500u, "R");
    msg_str(&m, 11u, "gsma");
    msg_str(&m, 11u, "rsp2");
    msg_str(&m, 11u, "asn1");
    give(&m);
    CHECK(!got.body && next() && is_code(4u, 5u) && last.has_admin);
    /* Another path, a short one, a long one, a query: 4.04. */
    msg_begin(&m, 0u, 0x02u, 0x501u, "R");
    msg_str(&m, 11u, "gsma");
    msg_str(&m, 11u, "rsp2");
    msg_str(&m, 11u, "json");
    give(&m);
    CHECK(next() && is_code(4u, 4u));
    msg_begin(&m, 0u, 0x02u, 0x502u, "R");
    msg_str(&m, 11u, "gsma");
    give(&m);
    CHECK(next() && is_code(4u, 4u));
    post(&m, 0u, 0x503u, "R");
    msg_str(&m, 11u, "more");
    give(&m);
    CHECK(next() && is_code(4u, 4u));
    post(&m, 0u, 0x504u, "R");
    msg_str(&m, 15u, "q=1");
    give(&m);
    CHECK(next() && is_code(4u, 4u));
    /* Content-Format 0 (text/plain): 4.15; 42 is taken. */
    post(&m, 0u, 0x505u, "R");
    msg_uint(&m, 12u, 0u);
    give(&m);
    CHECK(next() && is_code(4u, 15u));
    post(&m, 0u, 0x506u, "R");
    msg_uint(&m, 12u, 42u);
    give(&m);
    CHECK(got.whole && urdos_coap_server_respond(&srv, 0x44u, NULL, 0u) && next() && is_code(2u, 4u));
    /* An unrecognized critical option (If-Match, 1, before Uri-Path): 4.02; SCP82-Params (2055): 4.02. */
    msg_begin(&m, 0u, 0x02u, 0x507u, "R");
    msg_opt(&m, 1u, (const uint8_t *)"\x01", 1u);
    msg_str(&m, 11u, "gsma");
    msg_str(&m, 11u, "rsp2");
    msg_str(&m, 11u, "asn1");
    give(&m);
    CHECK(next() && is_code(4u, 2u));
    post(&m, 0u, 0x508u, "R");
    msg_opt(&m, 2055u, (const uint8_t *)"\x80\x00", 2u);
    give(&m);
    CHECK(next() && is_code(4u, 2u));
    /* An unknown elective option (2058) is passed over, Uri-Host and Uri-Port taken as they come. */
    msg_begin(&m, 0u, 0x02u, 0x509u, "R");
    msg_str(&m, 3u, "ipa.example.test");
    msg_uint(&m, 7u, 5684u);
    msg_str(&m, 11u, "gsma");
    msg_str(&m, 11u, "rsp2");
    msg_str(&m, 11u, "asn1");
    msg_opt(&m, 2056u, (const uint8_t *)"\x01\x03\x00", 3u);
    msg_opt(&m, 2058u, (const uint8_t *)"\x00", 1u);
    give(&m);
    CHECK(got.whole && urdos_coap_server_respond(&srv, 0x44u, NULL, 0u) && next() && is_code(2u, 4u));
    /* A refusal from the caller (its session ends): 5.03; out of turn nothing. */
    post(&m, 0u, 0x50Au, "R");
    give(&m);
    CHECK(got.whole);
    urdos_coap_server_refuse(&srv, URDOS_COAP_SERVER_REFUSE_UNAVAILABLE);
    CHECK(next() && is_code(5u, 3u) && srv.state == URDOS_COAP_SERVER_IDLE);
    urdos_coap_server_refuse(&srv, URDOS_COAP_SERVER_REFUSE_UNAVAILABLE);
    CHECK(urdos_coap_server_next(&srv, out, sizeof(out), 0u) == 0u);
    CHECK(!urdos_coap_server_respond(&srv, 0x44u, NULL, 0u));
}

static void test_non_and_other(void)
{
    msg m;
    unsigned mid;

    fresh_server();
    /* Non-confirmable (RFC 7252 clause 5.2.3): the response Non-confirmable, a Message ID of the server's. */
    mid = srv.next_mid;
    post(&m, 1u, 0x600u, "N");
    msg_payload(&m, (const uint8_t *)"\x01\x02", 2u);
    give(&m);
    CHECK(got.whole && urdos_coap_server_respond(&srv, 0x44u, (const uint8_t *)"\x09", 1u));
    CHECK(next() && last.type == 1u && last.mid == mid && last.tkl == 1u && last.token[0] == 'N' && last.payload_len == 1u);
    /* Nothing owed before the answer of a Non-confirmable request (no empty ACK). */
    post(&m, 1u, 0x601u, "N");
    give(&m);
    CHECK(got.whole && urdos_coap_server_next(&srv, out, sizeof(out), 0u) == 0u);
    CHECK(urdos_coap_server_respond(&srv, 0x44u, NULL, 0u) && next() && last.type == 1u);
    /* A duplicate Non-confirmable is dropped (clause 4.5). */
    give(&m);
    CHECK(!got.body && urdos_coap_server_next(&srv, out, sizeof(out), 0u) == 0u);
    /* An Empty Confirmable ("CoAP ping", clause 4.3): a Reset of its Message ID. */
    msg_begin(&m, 0u, 0u, 0x602u, "");
    give(&m);
    CHECK(next() && last.type == 3u && last.code == 0u && last.mid == 0x602u && out_len == 4u);
    /* A response-class message, Confirmable: a Reset; an ACK or a Non-confirmable one: nothing. */
    msg_begin(&m, 0u, 0x44u, 0x603u, "");
    give(&m);
    CHECK(next() && last.type == 3u && last.mid == 0x603u);
    msg_begin(&m, 2u, 0x44u, 0x604u, "");
    give(&m);
    msg_begin(&m, 1u, 0x44u, 0x605u, "");
    give(&m);
    msg_begin(&m, 2u, 0u, 0x606u, "");
    give(&m);
    CHECK(!got.body && urdos_coap_server_next(&srv, out, sizeof(out), 0u) == 0u);
    /* Message format errors (clause 3): TKL 9 Confirmable gets a Reset; the same Non-confirmable nothing. */
    {
        uint8_t bad[] = { 0x49u, 0x02u, 0x06u, 0x07u, 1, 2, 3, 4, 5, 6, 7, 8, 9 };

        urdos_coap_server_take(&srv, bad, sizeof(bad), false, &got);
        CHECK(!got.body && next() && last.type == 3u && last.mid == 0x0607u);
        bad[0] = 0x59u;
        urdos_coap_server_take(&srv, bad, sizeof(bad), false, &got);
        CHECK(!got.body && urdos_coap_server_next(&srv, out, sizeof(out), 0u) == 0u);
    }
    /* Nothing, one octet, a cut header, another version, an option that claims past the end, a marker with no payload. */
    {
        const uint8_t one[] = { 0x40u };
        const uint8_t v2[] = { 0x80u, 0x02u, 0x00u, 0x01u };
        const uint8_t claims[] = { 0x40u, 0x02u, 0x07u, 0x00u, 0xB4u, 'g' };
        const uint8_t marker[] = { 0x40u, 0x02u, 0x07u, 0x01u, 0xFFu };

        urdos_coap_server_take(&srv, NULL, 0u, false, &got);
        CHECK(!got.body);
        urdos_coap_server_take(&srv, one, sizeof(one), false, &got);
        CHECK(!got.body);
        urdos_coap_server_take(&srv, one, 3u - 2u, true, &got);
        CHECK(!got.body);
        urdos_coap_server_take(&srv, v2, sizeof(v2), false, &got);
        CHECK(!got.body && urdos_coap_server_next(&srv, out, sizeof(out), 0u) == 0u);
        urdos_coap_server_take(&srv, claims, sizeof(claims), false, &got);
        CHECK(!got.body && next() && last.type == 3u && last.mid == 0x0700u);
        urdos_coap_server_take(&srv, marker, sizeof(marker), false, &got);
        CHECK(!got.body && next() && last.type == 3u && last.mid == 0x0701u);
    }
    /* No room to write: nothing written, the reply still owed. */
    post(&m, 0u, 0x610u, "Z");
    give(&m);
    CHECK(got.whole && urdos_coap_server_respond(&srv, 0x44u, NULL, 0u));
    CHECK(urdos_coap_server_next(&srv, out, 3u, 0u) == 0u && urdos_coap_server_next(&srv, NULL, 10u, 0u) == 0u && next() && is_code(2u, 4u));
}

static void test_separate(void)
{
    msg m;
    unsigned i;
    unsigned con_mid;
    uint8_t con[200];
    size_t con_len;

    fresh_server();
    post(&m, 0u, 0x700u, "SP");
    msg_payload(&m, (const uint8_t *)"\x01", 1u);
    give(&m);
    CHECK(got.whole && !urdos_coap_server_idle(&srv));
    /* A write before the answer: the empty ACK (RFC 7252 clause 5.2.2). */
    CHECK(next() && last.type == 2u && last.code == 0u && last.mid == 0x700u && out_len == 4u);
    /* The request again meanwhile: the empty ACK again; another request: not taken, not answered. */
    give(&m);
    CHECK(next() && last.type == 2u && last.code == 0u && last.mid == 0x700u);
    post(&m, 0u, 0x701u, "XX");
    give(&m);
    CHECK(!got.body && urdos_coap_server_next(&srv, out, sizeof(out), 0u) == 0u);
    CHECK(urdos_coap_server_respond(&srv, 0x44u, (const uint8_t *)"\x0A\x0B", 2u));
    con_mid = srv.next_mid - 1u;
    CHECK(next() && last.type == 0u && is_code(2u, 4u) && last.mid == con_mid && last.tkl == 2u && memcmp(last.token, "SP", 2u) == 0 &&
          last.payload_len == 2u);
    con_len = out_len;
    memcpy(con, out, out_len);
    /* Its timer (clause 4.2: ACK_TIMEOUT, here without the random part), doubled at each retransmission, then given up. */
    CHECK_EQ_U(urdos_coap_server_timer(&srv), URDOS_COAP_ACK_TIMEOUT_MS);
    for (i = 0u; i < URDOS_COAP_MAX_RETRANSMIT; i++) {
        urdos_coap_server_expire(&srv);
        CHECK(next() && out_len == con_len && memcmp(out, con, con_len) == 0);
        CHECK_EQ_U(urdos_coap_server_timer(&srv), URDOS_COAP_ACK_TIMEOUT_MS << (i + 1u));
    }
    urdos_coap_server_expire(&srv);
    CHECK(srv.gave_up && urdos_coap_server_timer(&srv) == 0u && urdos_coap_server_idle(&srv) && srv.state == URDOS_COAP_SERVER_IDLE);
    urdos_coap_server_expire(&srv);
    /* Acknowledged: served, the timer stops; an ACK of another Message ID changes nothing. */
    post(&m, 0u, 0x710u, "SQ");
    give(&m);
    CHECK(got.whole && next() && last.code == 0u);
    CHECK(urdos_coap_server_respond(&srv, 0x44u, NULL, 0u) && next() && last.type == 0u);
    con_mid = last.mid;
    msg_begin(&m, 2u, 0u, con_mid + 1u, "");
    give(&m);
    CHECK(srv.state == URDOS_COAP_SERVER_CONFIRM && urdos_coap_server_timer(&srv) != 0u);
    msg_begin(&m, 2u, 0u, con_mid, "");
    give(&m);
    CHECK(srv.state == URDOS_COAP_SERVER_SERVED && urdos_coap_server_timer(&srv) == 0u && urdos_coap_server_idle(&srv));
    /* A Reset of the separate response: the answer dropped. */
    post(&m, 0u, 0x720u, "SR");
    give(&m);
    CHECK(got.whole && next() && last.code == 0u);
    CHECK(urdos_coap_server_respond(&srv, 0x44u, (const uint8_t *)"\x01", 1u) && next());
    msg_begin(&m, 3u, 0u, last.mid, "");
    give(&m);
    CHECK(srv.state == URDOS_COAP_SERVER_IDLE && srv.body == NULL);
    /* A new request while the separate response waits for its ACK: the eIM has it; the new one is taken. */
    post(&m, 0u, 0x730u, "ST");
    give(&m);
    CHECK(got.whole && next() && urdos_coap_server_respond(&srv, 0x44u, NULL, 0u) && next());
    post(&m, 0u, 0x731u, "SU");
    give(&m);
    CHECK(got.whole && urdos_coap_server_timer(&srv) == 0u);
    /* A separate response in Block2 with the request's Block1 control. */
    {
        static uint8_t body[200];

        CHECK(urdos_coap_server_respond(&srv, 0x44u, NULL, 0u) && next());
        post(&m, 0u, 0x740u, "SV");
        msg_uint(&m, 27u, BLOCK(0u, false, 4u));
        msg_payload(&m, body, 3u);
        give(&m);
        CHECK(got.whole && next() && last.code == 0u);
        CHECK(urdos_coap_server_respond(&srv, 0x44u, body, sizeof(body)) && next() && last.type == 0u && last.has_block2 &&
              last.block2 == BLOCK(0u, true, 3u) && last.size2 == 200u && last.has_block1 && last.block1 == BLOCK(0u, false, 4u));
    }
}

static void test_cut(void)
{
    msg m;

    fresh_server();
    /* A message longer than the reader's buffer, given by its head (`cut`): 4.13 with Block1 SZX 4 (RFC 7959 clause 2.9.3). */
    post(&m, 0u, 0x800u, "CU");
    urdos_coap_server_take(&srv, m.b, 6u, true, &got);
    CHECK(!got.body && next() && is_code(4u, 13u) && last.mid == 0x800u && last.has_block1 && last.block1 == BLOCK(0u, false, 4u) &&
          last.tkl == 2u);
    /* Again with the same Message ID: the same reply. */
    urdos_coap_server_take(&srv, m.b, 6u, true, &got);
    CHECK(next() && is_code(4u, 13u) && srv.duplicates == 1u);
    /* A cut head that is no request, or of no CoAP: nothing. */
    msg_begin(&m, 2u, 0x44u, 0x801u, "");
    urdos_coap_server_take(&srv, m.b, m.n, true, &got);
    CHECK(urdos_coap_server_next(&srv, out, sizeof(out), 0u) == 0u);
    msg_begin(&m, 0u, 0x02u, 0x802u, "12345678");
    urdos_coap_server_take(&srv, m.b, 7u, true, &got);
    CHECK(urdos_coap_server_next(&srv, out, sizeof(out), 0u) == 0u);
    /* While an answer is owed a cut message is not taken. */
    post(&m, 0u, 0x810u, "CV");
    give(&m);
    CHECK(got.whole);
    post(&m, 0u, 0x811u, "CW");
    urdos_coap_server_take(&srv, m.b, 6u, true, &got);
    CHECK(srv.state == URDOS_COAP_SERVER_ANSWER && urdos_coap_server_respond(&srv, 0x44u, NULL, 0u) && next() && last.mid == 0x810u);
}

void test_coap_server(void)
{
    test_table();
    test_init();
    test_echo_and_duplicate();
    test_block2();
    test_block1();
    test_refusals();
    test_non_and_other();
    test_separate();
    test_cut();
}
