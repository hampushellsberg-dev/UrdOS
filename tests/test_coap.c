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
 * UrdOS tests: the CoAP client of ESipa over CoAP (core/src/coap.c). The option table against a hand copy of
 * the RFCs' tables; the option encoding in each of its forms and every message format error of RFC 7252
 * clauses 3 and 3.1; the request as SGP.32 v1.3 clause 6.2 has it; the exchanges: piggybacked, an empty ACK
 * and a separate response (acknowledged, and again when it comes twice), a Reset, the retransmission timer to
 * its end, Block1 with 2.31 Continue and a smaller block size from the server, Block2, Echo after 4.01 and
 * too many of them, and the responses the client refuses. Against servers over DTLS: tests/test_coap_live.py.
 */
#include <string.h>

#include "check.h"
#include "urdos/coap.h"

void test_coap(void);

/* RFC 7252 Table 4, RFC 7959 Tables 1 and 3, RFC 9175 Tables 1 and 2, SGP.32 v1.3 clause 6.2: number, C, R, min, max. */
static const struct {
    uint16_t number;
    bool critical;
    bool repeatable;
    uint16_t min, max;
} expected_rows[] = {
    { 3u, true, false, 1u, 255u },   /* Uri-Host */
    { 7u, true, false, 0u, 2u },     /* Uri-Port */
    { 8u, false, true, 0u, 255u },   /* Location-Path (GP Amendment M v1.0 Table 3-3, RFC 7252 Table 4) */
    { 11u, true, true, 0u, 255u },   /* Uri-Path */
    { 12u, false, false, 0u, 2u },   /* Content-Format */
    { 14u, false, false, 0u, 4u },   /* Max-Age */
    { 15u, true, true, 0u, 255u },   /* Uri-Query */
    { 20u, false, true, 0u, 255u },  /* Location-Query */
    { 23u, true, false, 0u, 3u },    /* Block2 */
    { 27u, true, false, 0u, 3u },    /* Block1 */
    { 28u, false, false, 0u, 4u },   /* Size2 */
    { 60u, false, false, 0u, 4u },   /* Size1 */
    { 252u, false, false, 1u, 40u }, /* Echo */
    { 292u, false, true, 0u, 8u },   /* Request-Tag */
    { 2055u, true, false, 0u, 540u }, /* SCP82-Params (Amendment M v1.0 Table 3-4) */
    { 2056u, false, false, 3u, 3u }, /* X-Admin-Protocol */
};

static void test_table(void)
{
    unsigned rows = 0u;

#define ROW(n_, name_, c_, r_, lo_, hi_)                                                \
    CHECK_EQ_U(expected_rows[rows].number, (n_));                                             \
    CHECK_EQ_U(expected_rows[rows].critical, (c_));                                           \
    CHECK_EQ_U(expected_rows[rows].repeatable, (r_));                                         \
    CHECK_EQ_U(expected_rows[rows].min, (lo_));                                               \
    CHECK_EQ_U(expected_rows[rows].max, (hi_));                                               \
    /* RFC 7252 clause 5.4.6: odd numbers are critical. */                                    \
    CHECK_EQ_U(((n_) & 1u) != 0u, (c_));                                                      \
    rows++;
    URDOS_COAP_OPTION_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(rows, sizeof(expected_rows) / sizeof(expected_rows[0]));
    /* SGP.32 v1.3 clause 6.2: X-Admin-Protocol "Elective", "Safe-to-Forward", "Cache-key" (RFC 7252 clause 5.4.6). */
    CHECK_EQ_U(URDOS_COAP_OPTION_X_ADMIN_PROTOCOL & 1u, 0u);
    CHECK_EQ_U(URDOS_COAP_OPTION_X_ADMIN_PROTOCOL & 2u, 0u);
    CHECK((URDOS_COAP_OPTION_X_ADMIN_PROTOCOL & 0x1Eu) != 0x1Cu);
    /* Amendment M v1.0 Table 3-4, SCP82-Params "Critical and Unsafe-to-Forward" (RFC 7252 clause 5.4.6). */
    CHECK_EQ_U(URDOS_COAP_OPTION_SCP82_PARAMS, 2055u);
    CHECK_EQ_U(URDOS_COAP_OPTION_SCP82_PARAMS & 1u, 1u);
    CHECK_EQ_U(URDOS_COAP_OPTION_SCP82_PARAMS & 2u, 2u);
}

static void test_options(void)
{
    static const struct {
        uint16_t previous, number;
        size_t len;
        uint8_t first;
        size_t total;
    } forms[] = {
        { 0u, 0u, 0u, 0x00u, 1u }, { 0u, 12u, 12u, 0xCCu, 13u }, { 0u, 13u, 13u, 0xDDu, 16u },
        { 3u, 11u, 4u, 0x84u, 5u }, { 11u, 268u + 11u, 268u, 0xDDu, 271u }, { 0u, 269u, 269u, 0xEEu, 274u },
        { 252u, 2056u, 3u, 0xE3u, 6u }, { 0u, 65535u, 0u, 0xE0u, 3u },
    };
    static uint8_t out[600];
    static uint8_t value[400];
    uint8_t v[4];
    size_t i;

    memset(value, 0x5A, sizeof(value));
    for (i = 0u; i < sizeof(forms) / sizeof(forms[0]); i++) {
        size_t n = urdos_coap_put_option(out, sizeof(out), forms[i].previous, forms[i].number, value, forms[i].len);

        CHECK_EQ_U(n, forms[i].total);
        CHECK_EQ_U(out[0], forms[i].first);
        CHECK_EQ_U(urdos_coap_put_option(NULL, 0u, forms[i].previous, forms[i].number, value, forms[i].len), forms[i].total);
        CHECK_EQ_U(urdos_coap_put_option(out, forms[i].total - 1u, forms[i].previous, forms[i].number, value, forms[i].len), 0u);
    }
    /* 2056 after 252: delta 1804 = 269 + 1535, two octets 05 FF. */
    (void)urdos_coap_put_option(out, sizeof(out), 252u, 2056u, value, 3u);
    CHECK_EQ_U(out[1], 0x05u);
    CHECK_EQ_U(out[2], 0xFFu);
    CHECK_EQ_U(urdos_coap_put_option(out, sizeof(out), 12u, 11u, value, 1u), 0u); /* out of order */
    CHECK_EQ_U(urdos_coap_uint(0u, v), 0u);
    CHECK_EQ_U(urdos_coap_uint(0xFFu, v), 1u);
    CHECK_EQ_U(urdos_coap_uint(0x100u, v), 2u);
    CHECK_EQ_U(urdos_coap_uint(0x123456u, v), 3u);
    CHECK_EQ_U(v[0], 0x12u);
    CHECK_EQ_U(URDOS_COAP_BLOCK(1u, true, 6u), 0x1Eu); /* RFC 7959 clause 2.2 */
}

static void test_format_errors(void)
{
    static const struct {
        uint8_t m[12];
        size_t len;
        urdos_coap_parse_result r;
    } cases[] = {
        { { 0 }, 0u, URDOS_COAP_NOT_COAP },                                   /* nothing */
        { { 0x40 }, 1u, URDOS_COAP_NOT_COAP },                                /* one octet */
        { { 0x40, 0x00, 0x12 }, 3u, URDOS_COAP_NOT_COAP },                    /* a cut header */
        { { 0x80, 0x44, 0, 1 }, 4u, URDOS_COAP_NOT_COAP },                    /* version 2 */
        { { 0x69, 0x44, 0, 1 }, 4u, URDOS_COAP_FORMAT_ERROR },                /* TKL 9 */
        { { 0x62, 0x44, 0, 1, 7 }, 5u, URDOS_COAP_FORMAT_ERROR },             /* a token longer than the message */
        { { 0x60, 0x00, 0, 1, 0xFF }, 5u, URDOS_COAP_FORMAT_ERROR },          /* an Empty message with a byte */
        { { 0x60, 0x44, 0, 1, 0xFF }, 5u, URDOS_COAP_FORMAT_ERROR },          /* a marker and no payload */
        { { 0x60, 0x44, 0, 1, 0xF1, 0 }, 6u, URDOS_COAP_FORMAT_ERROR },       /* delta nibble 15 */
        { { 0x60, 0x44, 0, 1, 0x1F, 0 }, 6u, URDOS_COAP_FORMAT_ERROR },       /* length nibble 15 */
        { { 0x60, 0x44, 0, 1, 0xD1 }, 5u, URDOS_COAP_FORMAT_ERROR },          /* delta 13 cut */
        { { 0x60, 0x44, 0, 1, 0xE1, 0 }, 6u, URDOS_COAP_FORMAT_ERROR },       /* delta 14 cut */
        { { 0x60, 0x44, 0, 1, 0x1D }, 5u, URDOS_COAP_FORMAT_ERROR },          /* length 13 cut */
        { { 0x60, 0x44, 0, 1, 0x13, 1 }, 6u, URDOS_COAP_FORMAT_ERROR },       /* an over-claiming length */
        { { 0x60, 0x44, 0, 1, 0xE0, 0xFF, 0xFF }, 7u, URDOS_COAP_FORMAT_ERROR }, /* a number beyond 65535 */
        { { 0x60, 0x44, 0, 1, 0xFF, 0x41 }, 6u, URDOS_COAP_PARSED },          /* a payload */
    };
    urdos_coap_message m;
    size_t i;

    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        CHECK_EQ_U(urdos_coap_parse(cases[i].len != 0u ? cases[i].m : NULL, cases[i].len, &m), cases[i].r);
    }
    /* Options misfit: a Block2 of 4 octets (critical: rejects), an Echo of 41 (elective: ignored), two Block1. */
    {
        uint8_t big[64];

        memset(big, 0, sizeof(big));
        big[0] = 0x60;
        big[1] = 0x44;
        big[4] = 0xD4; /* delta 13+10 = 23, length 4 */
        big[5] = 10u;
        CHECK_EQ_U(urdos_coap_parse(big, 10u, &m), URDOS_COAP_PARSED);
        CHECK(m.unknown_critical && m.bad_option && !m.has_block2);
        big[4] = 0xDD; /* delta 13+239 = 252, length 13+28 = 41 */
        big[5] = 239u;
        big[6] = 28u;
        CHECK_EQ_U(urdos_coap_parse(big, 7u + 41u, &m), URDOS_COAP_PARSED);
        CHECK(!m.unknown_critical && m.bad_option && !m.has_echo);
        big[4] = 0xD1; /* Block1 (27) twice */
        big[5] = 14u;
        big[6] = 0x05;
        big[7] = 0x01;
        big[8] = 0x06;
        CHECK_EQ_U(urdos_coap_parse(big, 9u, &m), URDOS_COAP_PARSED);
        CHECK(m.has_block1 && m.block1 == 5u && m.unknown_critical);
        big[4] = 0xD0; /* an unknown elective option (26) is passed over, an unknown critical one (25) rejects */
        big[5] = 13u;
        CHECK_EQ_U(urdos_coap_parse(big, 6u, &m), URDOS_COAP_PARSED);
        CHECK(!m.unknown_critical);
        big[5] = 12u;
        CHECK_EQ_U(urdos_coap_parse(big, 6u, &m), URDOS_COAP_PARSED);
        CHECK(m.unknown_critical);
    }
}

/* A response the server sends: type, code, mid, the client's token, options already encoded, payload. */
static size_t answer(uint8_t *out, uint8_t type, uint8_t code, uint16_t mid, uint16_t token, const uint8_t *opts, size_t opts_len,
                     const uint8_t *payload, size_t payload_len)
{
    size_t at = 6u;

    out[0] = (uint8_t)(0x40u | ((unsigned)type << 4) | 2u);
    out[1] = code;
    out[2] = (uint8_t)(mid >> 8);
    out[3] = (uint8_t)mid;
    out[4] = (uint8_t)(token >> 8);
    out[5] = (uint8_t)token;
    if (opts_len != 0u) {
        memcpy(&out[at], opts, opts_len);
    }
    at += opts_len;
    if (payload_len != 0u) {
        out[at++] = 0xFFu;
        memcpy(&out[at], payload, payload_len);
        at += payload_len;
    }
    return at;
}

/* The option Block1 or Block2 (after none) encoded. */
static size_t block_opt(uint8_t *out, uint16_t number, uint32_t value)
{
    uint8_t v[4];

    return urdos_coap_put_option(out, 8u, 0u, number, v, urdos_coap_uint(value, v));
}

static void test_request_and_simple(void)
{
    static urdos_coap c;
    static uint8_t out[1100];
    static uint8_t in[1100];
    static const uint8_t body[] = { 0xBF, 0x4F, 0x03, 0x5A, 0x01, 0x02 };
    static const uint8_t expected[] = {
        0x42, 0x02, 0x12, 0x34, 0x00, 0x07,                                       /* CON POST, mid, token */
        0x3D, 0x03, 'e', 'i', 'm', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't', /* Uri-Host */
        0x84, 'g', 's', 'm', 'a', 0x04, 'r', 's', 'p', '2', 0x04, 'a', 's', 'n', '1', /* Uri-Path x3 */
        0xC1, 0x06,                                                               /* Block2 0/0/1024 */
        0xE3, 0x06, 0xE4, 0x01, 0x03, 0x00,                                       /* X-Admin-Protocol 2056: delta 2033 = 269 + 0x06E4 */
        0xFF, 0xBF, 0x4F, 0x03, 0x5A, 0x01, 0x02,
    };
    const uint8_t *p;
    size_t pl;
    size_t n;
    unsigned i;

    urdos_coap_init(&c, 0x1234u, 7u);
    CHECK(!urdos_coap_begin(&c, "eim.example.test", 16u, false, URDOS_COAP_PORT, NULL, 0u));
    CHECK(urdos_coap_begin(&c, "eim.example.test", 16u, false, URDOS_COAP_PORT, body, sizeof(body)));
    CHECK(!urdos_coap_begin(&c, "eim.example.test", 16u, false, URDOS_COAP_PORT, body, sizeof(body))); /* one at a time */
    CHECK_EQ_U(urdos_coap_next(&c, out, 10u, 0u), 0u); /* too small: the caller's fault */
    CHECK_EQ_U(urdos_coap_why_of(&c), URDOS_COAP_WHY_CALLER);
    urdos_coap_finish(&c);
    urdos_coap_init(&c, 0x1234u, 7u);
    CHECK(urdos_coap_begin(&c, "eim.example.test", 16u, false, URDOS_COAP_PORT, body, sizeof(body)));
    n = urdos_coap_next(&c, out, sizeof(out), 0u);
    CHECK_EQ_U(n, sizeof(expected));
    CHECK(memcmp(out, expected, sizeof(expected)) == 0);
    CHECK_EQ_U(urdos_coap_next(&c, out, sizeof(out), 0u), 0u); /* out once */
    CHECK_EQ_U(urdos_coap_state_of(&c), URDOS_COAP_WAIT);
    CHECK_EQ_U(urdos_coap_timer(&c), URDOS_COAP_ACK_TIMEOUT_MS);
    /* Clause 4.2 and 4.8: doubled four times, then the end. */
    for (i = 1u; i <= URDOS_COAP_MAX_RETRANSMIT; i++) {
        CHECK_EQ_U(urdos_coap_expire(&c), URDOS_COAP_SEND);
        CHECK_EQ_U(urdos_coap_next(&c, in, sizeof(in), 0u), n);
        CHECK(memcmp(in, out, n) == 0); /* the same message, its Message ID too */
        CHECK_EQ_U(urdos_coap_timer(&c), URDOS_COAP_ACK_TIMEOUT_MS << i);
    }
    CHECK_EQ_U(urdos_coap_expire(&c), URDOS_COAP_FAILED);
    CHECK_EQ_U(urdos_coap_why_of(&c), URDOS_COAP_WHY_TIMEOUT);
    urdos_coap_finish(&c);

    /* An address and another port: no Uri-Host, Uri-Port 5683; a random part of the timer below ACK_TIMEOUT / 2. */
    CHECK(urdos_coap_begin(&c, "192.0.2.4", 9u, true, 5683u, body, sizeof(body)));
    n = urdos_coap_next(&c, out, sizeof(out), 1999u);
    CHECK_EQ_U(out[6], 0x72u); /* delta 7, 2 octets: 16 33 */
    CHECK_EQ_U(out[7], 0x16u);
    CHECK_EQ_U(urdos_coap_timer(&c), URDOS_COAP_ACK_TIMEOUT_MS + 999u);
    /* A piggybacked 2.04 with the answer. */
    n = answer(in, URDOS_COAP_ACK, URDOS_COAP_CODE(2u, 4u), c.mid, (uint16_t)(c.token + 1u), NULL, 0u, body, 2u);
    CHECK_EQ_U(urdos_coap_take(&c, in, n, &p, &pl), URDOS_COAP_WAIT); /* another token: ignored */
    n = answer(in, URDOS_COAP_ACK, URDOS_COAP_CODE(2u, 4u), (uint16_t)(c.mid + 1u), c.token, NULL, 0u, body, 2u);
    CHECK_EQ_U(urdos_coap_take(&c, in, n, &p, &pl), URDOS_COAP_WAIT); /* another Message ID: ignored */
    n = answer(in, URDOS_COAP_ACK, URDOS_COAP_CODE(2u, 4u), c.mid, c.token, NULL, 0u, body, 2u);
    CHECK_EQ_U(urdos_coap_take(&c, in, n, &p, &pl), URDOS_COAP_DONE);
    CHECK_EQ_U(pl, 2u);
    CHECK(p == &in[7]);
    CHECK_EQ_U(urdos_coap_code(&c), URDOS_COAP_CODE(2u, 4u));
    urdos_coap_finish(&c);

    /* An empty ACK, then the separate response (CON): acknowledged, and again when it comes twice. A Reset ends one. */
    CHECK(urdos_coap_begin(&c, "eim.example.test", 16u, false, URDOS_COAP_PORT, body, sizeof(body)));
    (void)urdos_coap_next(&c, out, sizeof(out), 0u);
    in[0] = 0x60u; /* an Empty ACK: TKL 0, nothing after the Message ID */
    in[1] = URDOS_COAP_EMPTY;
    in[2] = (uint8_t)(c.mid >> 8);
    in[3] = (uint8_t)c.mid;
    CHECK_EQ_U(urdos_coap_take(&c, in, 4u, &p, &pl), URDOS_COAP_WAIT);
    CHECK_EQ_U(urdos_coap_timer(&c), 0u);
    n = answer(in, URDOS_COAP_CON, URDOS_COAP_CODE(2u, 4u), 0x7777u, c.token, NULL, 0u, NULL, 0u);
    CHECK_EQ_U(urdos_coap_take(&c, in, n, &p, &pl), URDOS_COAP_DONE);
    CHECK_EQ_U(pl, 0u); /* no payload: the 204 of HTTP */
    CHECK_EQ_U(urdos_coap_next(&c, out, sizeof(out), 0u), 4u);
    CHECK_EQ_U(out[0], 0x60u);
    CHECK_EQ_U(out[2], 0x77u);
    CHECK_EQ_U(urdos_coap_take(&c, in, n, &p, &pl), URDOS_COAP_DONE);
    CHECK_EQ_U(urdos_coap_next(&c, out, sizeof(out), 0u), 4u); /* acknowledged again, not reset */
    CHECK_EQ_U(out[0], 0x60u);
    urdos_coap_finish(&c);
    CHECK(urdos_coap_begin(&c, "eim.example.test", 16u, false, URDOS_COAP_PORT, body, sizeof(body)));
    (void)urdos_coap_next(&c, out, sizeof(out), 0u);
    n = answer(in, URDOS_COAP_CON, URDOS_COAP_CODE(2u, 4u), 0x8888u, (uint16_t)(c.token ^ 1u), NULL, 0u, NULL, 0u);
    CHECK_EQ_U(urdos_coap_take(&c, in, n, &p, &pl), URDOS_COAP_WAIT); /* not ours: a Reset */
    CHECK_EQ_U(urdos_coap_next(&c, out, sizeof(out), 0u), 4u);
    CHECK_EQ_U(out[0], 0x70u);
    in[0] = 0x70u; /* RST */
    in[1] = 0u;
    in[2] = (uint8_t)(c.mid >> 8);
    in[3] = (uint8_t)c.mid;
    CHECK_EQ_U(urdos_coap_take(&c, in, 4u, &p, &pl), URDOS_COAP_FAILED);
    CHECK_EQ_U(urdos_coap_why_of(&c), URDOS_COAP_WHY_RESET);
    urdos_coap_finish(&c);
}

static void test_blocks(void)
{
    static urdos_coap c;
    static uint8_t body[1300];
    static uint8_t out[1100];
    static uint8_t in[1200];
    static uint8_t response[2500];
    static uint8_t got[2500];
    uint8_t opt[8];
    const uint8_t *p;
    size_t pl;
    size_t n;
    size_t k;
    size_t have = 0u;
    urdos_coap_message m;
    uint16_t tag = 0u;
    unsigned i;

    for (i = 0u; i < sizeof(body); i++) {
        body[i] = (uint8_t)(i * 7u);
    }
    for (i = 0u; i < sizeof(response); i++) {
        response[i] = (uint8_t)(i * 13u + 1u);
    }
    urdos_coap_init(&c, 100u, 200u);
    CHECK(urdos_coap_begin(&c, "eim.example.test", 16u, false, URDOS_COAP_PORT, body, sizeof(body)));
    CHECK(c.blockwise);
    /* Block1: 512, then the server asks for 256: blocks 2 to 5 of 256 (RFC 7959 clause 2.5's scaling), the last of 20. */
    for (i = 0u; i < 6u; i++) {
        uint32_t num;
        uint8_t szx;

        n = urdos_coap_next(&c, out, sizeof(out), 0u);
        CHECK(n != 0u && n <= URDOS_COAP_MESSAGE_MAX);
        CHECK_EQ_U(urdos_coap_parse(out, n, &m), URDOS_COAP_PARSED);
        CHECK(m.has_block1);
        num = m.block1 >> 4;
        szx = (uint8_t)(m.block1 & 7u);
        /* Request-Tag on every block: read it from the message (292 after Block1/27: the 2 octets before 2056). */
        {
            const uint8_t *t = m.payload - 1u - 6u - 2u;

            if (i == 0u) {
                tag = (uint16_t)((t[0] << 8) | t[1]);
            } else {
                CHECK_EQ_U((uint16_t)((t[0] << 8) | t[1]), tag);
            }
        }
        CHECK(memcmp(m.payload, body + ((size_t)num << (szx + 4u)), m.payload_len) == 0);
        if ((m.block1 & 8u) == 0u) {
            CHECK(m.has_block2);
            CHECK_EQ_U((size_t)num * 256u + m.payload_len, sizeof(body));
            /* The final response, Block2 0 of 1024 with M. */
            k = block_opt(opt, URDOS_COAP_OPTION_BLOCK2, URDOS_COAP_BLOCK(0u, true, 6u));
            n = answer(in, URDOS_COAP_ACK, URDOS_COAP_CODE(2u, 4u), m.mid, (uint16_t)((m.token[0] << 8) | m.token[1]), opt, k, response,
                       1024u);
            CHECK_EQ_U(urdos_coap_take(&c, in, n, &p, &pl), URDOS_COAP_SEND);
            memcpy(got, p, pl);
            have = pl;
            break;
        }
        k = block_opt(opt, URDOS_COAP_OPTION_BLOCK1, URDOS_COAP_BLOCK(num, true, i == 0u ? 4u : szx));
        n = answer(in, URDOS_COAP_ACK, URDOS_COAP_CONTINUE, m.mid, (uint16_t)((m.token[0] << 8) | m.token[1]), opt, k, NULL, 0u);
        CHECK_EQ_U(urdos_coap_take(&c, in, n, &p, &pl), URDOS_COAP_SEND);
        if (i == 0u) {
            CHECK_EQ_U(c.block1, 2u);
            CHECK_EQ_U(c.szx1, 4u);
        }
    }
    CHECK_EQ_U(i, 4u); /* 512, 256, 256, 256, 20 */
    /* Block2: blocks 1 and 2, no payload in the requests, the Request-Tag kept; a block out of order is refused. */
    for (i = 1u; i <= 2u; i++) {
        size_t len = i == 2u ? sizeof(response) - 2048u : 1024u;

        n = urdos_coap_next(&c, out, sizeof(out), 0u);
        CHECK_EQ_U(urdos_coap_parse(out, n, &m), URDOS_COAP_PARSED);
        CHECK(m.has_block2 && !m.has_block1 && m.payload_len == 0u);
        CHECK_EQ_U(m.block2, URDOS_COAP_BLOCK(i, false, 6u));
        k = block_opt(opt, URDOS_COAP_OPTION_BLOCK2, URDOS_COAP_BLOCK(i, i < 2u, 6u));
        n = answer(in, URDOS_COAP_ACK, URDOS_COAP_CODE(2u, 4u), m.mid, (uint16_t)((m.token[0] << 8) | m.token[1]), opt, k,
                   response + 1024u * i, len);
        CHECK_EQ_U(urdos_coap_take(&c, in, n, &p, &pl), i < 2u ? URDOS_COAP_SEND : URDOS_COAP_DONE);
        memcpy(got + have, p, pl);
        have += pl;
    }
    CHECK_EQ_U(have, sizeof(response));
    CHECK(memcmp(got, response, sizeof(response)) == 0);
    urdos_coap_finish(&c);

    /* Refused: Block2 out of order; a short block with M set; a 2.31 for a block not sent. */
    CHECK(urdos_coap_begin(&c, "eim.example.test", 16u, false, URDOS_COAP_PORT, body, 10u));
    (void)urdos_coap_next(&c, out, sizeof(out), 0u);
    k = block_opt(opt, URDOS_COAP_OPTION_BLOCK2, URDOS_COAP_BLOCK(1u, true, 6u));
    n = answer(in, URDOS_COAP_ACK, URDOS_COAP_CODE(2u, 4u), c.mid, c.token, opt, k, response, 1024u);
    CHECK_EQ_U(urdos_coap_take(&c, in, n, &p, &pl), URDOS_COAP_FAILED);
    CHECK_EQ_U(urdos_coap_why_of(&c), URDOS_COAP_WHY_PROTOCOL);
    urdos_coap_finish(&c);
    CHECK(urdos_coap_begin(&c, "eim.example.test", 16u, false, URDOS_COAP_PORT, body, 10u));
    (void)urdos_coap_next(&c, out, sizeof(out), 0u);
    k = block_opt(opt, URDOS_COAP_OPTION_BLOCK2, URDOS_COAP_BLOCK(0u, true, 6u));
    n = answer(in, URDOS_COAP_ACK, URDOS_COAP_CODE(2u, 4u), c.mid, c.token, opt, k, response, 1000u);
    CHECK_EQ_U(urdos_coap_take(&c, in, n, &p, &pl), URDOS_COAP_FAILED);
    urdos_coap_finish(&c);
    CHECK(urdos_coap_begin(&c, "eim.example.test", 16u, false, URDOS_COAP_PORT, body, 10u));
    (void)urdos_coap_next(&c, out, sizeof(out), 0u);
    k = block_opt(opt, URDOS_COAP_OPTION_BLOCK1, URDOS_COAP_BLOCK(0u, true, 5u));
    n = answer(in, URDOS_COAP_ACK, URDOS_COAP_CONTINUE, c.mid, c.token, opt, k, NULL, 0u);
    CHECK_EQ_U(urdos_coap_take(&c, in, n, &p, &pl), URDOS_COAP_FAILED);
    urdos_coap_finish(&c);
}

static void test_echo(void)
{
    static urdos_coap c;
    static uint8_t out[1100];
    static uint8_t in[200];
    static const uint8_t body[] = { 1, 2, 3 };
    static const uint8_t echo[] = { 0xEC, 0x40, 0x00, 0x09 };
    uint8_t opt[16];
    const uint8_t *p;
    size_t pl;
    size_t n;
    size_t k;
    urdos_coap_message m;
    unsigned round;

    urdos_coap_init(&c, 1u, 1u);
    CHECK(urdos_coap_begin(&c, "eim.example.test", 16u, false, URDOS_COAP_PORT, body, sizeof(body)));
    k = urdos_coap_put_option(opt, sizeof(opt), 0u, URDOS_COAP_OPTION_ECHO, echo, sizeof(echo));
    for (round = 0u; round <= URDOS_COAP_ECHO_ROUNDS; round++) {
        n = urdos_coap_next(&c, out, sizeof(out), 0u);
        CHECK_EQ_U(urdos_coap_parse(out, n, &m), URDOS_COAP_PARSED);
        CHECK_EQ_U(m.has_echo, round != 0u);
        if (round != 0u) {
            CHECK(m.echo_len == sizeof(echo) && memcmp(m.echo, echo, sizeof(echo)) == 0);
        }
        n = answer(in, URDOS_COAP_ACK, URDOS_COAP_UNAUTHORIZED, m.mid, (uint16_t)((m.token[0] << 8) | m.token[1]), opt, k, NULL, 0u);
        (void)urdos_coap_take(&c, in, n, &p, &pl);
    }
    CHECK_EQ_U(urdos_coap_state_of(&c), URDOS_COAP_FAILED);
    CHECK_EQ_U(urdos_coap_why_of(&c), URDOS_COAP_WHY_ECHO);
    urdos_coap_finish(&c);
    /* The Echo kept goes with the next exchange's first request (RFC 9175 clause 2.3); a 4.04 ends with its code. */
    CHECK(urdos_coap_begin(&c, "eim.example.test", 16u, false, URDOS_COAP_PORT, body, sizeof(body)));
    n = urdos_coap_next(&c, out, sizeof(out), 0u);
    CHECK_EQ_U(urdos_coap_parse(out, n, &m), URDOS_COAP_PARSED);
    CHECK(m.has_echo);
    n = answer(in, URDOS_COAP_ACK, URDOS_COAP_CODE(4u, 4u), m.mid, (uint16_t)((m.token[0] << 8) | m.token[1]), NULL, 0u, NULL, 0u);
    CHECK_EQ_U(urdos_coap_take(&c, in, n, &p, &pl), URDOS_COAP_DONE);
    CHECK_EQ_U(urdos_coap_code(&c), URDOS_COAP_CODE(4u, 4u));
    urdos_coap_finish(&c);
    /* A response with an unknown critical option in an ACK: silently ignored, the request still waits. */
    CHECK(urdos_coap_begin(&c, "eim.example.test", 16u, false, URDOS_COAP_PORT, body, sizeof(body)));
    (void)urdos_coap_next(&c, out, sizeof(out), 0u);
    opt[0] = 0x90u; /* option 9, critical, unknown */
    n = answer(in, URDOS_COAP_ACK, URDOS_COAP_CODE(2u, 4u), c.mid, c.token, opt, 1u, NULL, 0u);
    CHECK_EQ_U(urdos_coap_take(&c, in, n, &p, &pl), URDOS_COAP_WAIT);
    CHECK_EQ_U(urdos_coap_take(&c, NULL, 0u, &p, &pl), URDOS_COAP_WAIT);
    CHECK_EQ_U(urdos_coap_take(&c, in, 3u, &p, &pl), URDOS_COAP_WAIT);
    CHECK_EQ_U(urdos_coap_take(&c, in, n, NULL, &pl), URDOS_COAP_FAILED);
    urdos_coap_finish(&c);
}

void test_coap(void)
{
    test_table();
    test_options();
    test_format_errors();
    test_request_and_simple();
    test_blocks();
    test_echo();
}
