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
 * UrdOS tests: SCP81, Remote Application Management over HTTP (GP Amendment B v1.2; core/src/scp81*.c).
 *
 * - The tables of urdos/scp81.h against their transcriptions here (Tables 3-1, 3-2, 3-3, 3-4, 3-16, 3-22, 3-23 and the
 *   Script-Status values of clause 3.4.1).
 * - The codecs against outside references (tests/vectors/scp81_vectors.inc, tools/vectors/scp81_vectors.py): DNS against
 *   dnspython, the HTTP responses against Python's http.client, the Key Check Values against hashlib and cryptography; the
 *   requests against Annex A's texts; every codec with nothing, one octet, a cut and an over-claiming length.
 * - The parameters of clause 3.7 on the Administration Session Parameters of PE-SecurityDomain-MNO-SD-5 (TCA test
 *   specification v3.4 clause 6.14.10.5, page 272): the completion from the trigger, the domain and the ISD, the refusals.
 * - The session on the scripted terminal (tests/scp81_terminal.c) with a TLS stand-in that passes octets through (the PSK
 *   handshake itself is proven against Python's ssl and OpenSSL by tests/scp81_probe.c and tests/scp81_ras.py): Annex A.1,
 *   a targeted application and an RFM string, the retry policies of clauses 3.3.1, 3.5 and 3.8.7, the inactivity timeout,
 *   a TLS failure, an HTTP error, the DNS resolution of clause 3.10, a trigger held behind a session.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "ram_long.h"
#include "internal.h"
#include "scp81_terminal.h"
#include "support.h"
#include "urdos/crypto.h"
#include "urdos/rfm.h"
#include "urdos/scp81.h"
#include "urdos/scws.h"
#include "urdos/sd.h"
#include "urdos/sd_isdr.h"
#include "urdos/toolkit.h"
#include "vectors/scp81_vectors.inc"

void test_scp81(void);

/* PE-SecurityDomain-MNO-SD-5's sdPersoData: DGI '0070' with the '85' of Table 3-4 (172 octets). */
#define MNO_SD_5_PERSO                                                                                                        \
    "0070AF8581AC842535070200000300000239020578470A0947534D4165554943433C03021F413E05217F000001850A0650534B49443102400189778A096C" \
    "6F63616C686F73748B582F2F73652D69642F6569642F30303633363835363030303030303030303030303030303030303030303737373B2F2F61612D69" \
    "642F6169642F413030303030303031382F34333444303830393041304230433030303030308C102F67736D612F61646D696E6167656E74"
#define MNO_SD_5_PSK "F0C0FAAC0EF1364A3E5EB4229CF797A3752CD0C8277844576B3E05D505A03F21"
#define MNO_SD_5_DEK "11223344556677889910111213141516"
#define MNO_SD_5_AGENT "//se-id/eid/00636856000000000000000000000777;//aa-id/aid/A000000018/434D08090A0B0C000000"

/* ---- the store the tests give the session ---- */

typedef struct {
    /* Domains 0 to 4: domain 4 at the SCWS's TAR (test_scws_by_sms); 5, a domain of the platform's
     * file system (b8 of the octet, urdos/scp81.h), and the octet the last key was asked for. */
    uint16_t len[6][2];
    uint8_t value[6][2][URDOS_SCP81_STORED_MAX];
    uint8_t key_domain;
    bool keys;
    bool no_scp81;
} test_store_t;

static test_store_t st;

static bool st_parameters(const urdos_card *c, uint8_t domain, uint8_t tag, uint8_t *buf, uint16_t cap, uint16_t *len)
{
    unsigned k = (tag == 0x85u) ? 0u : 1u;

    (void)c;
    domain = URDOS_SCP81_DOMAIN_ON_PLATFORM(domain) ? 5u : domain;
    if (domain >= 6u || st.len[domain][k] == 0u || st.len[domain][k] > cap) {
        return false;
    }
    memcpy(buf, st.value[domain][k], st.len[domain][k]);
    *len = st.len[domain][k];
    return true;
}

static bool st_key(const urdos_card *c, uint8_t domain, uint8_t kvn, uint8_t kid, uint8_t *type, uint8_t *buf, uint8_t cap, uint8_t *len)
{
    (void)c;
    st.key_domain = domain;
    if (!st.keys || kvn != 0x40u || cap < 32u) {
        return false;
    }
    if (kid == 0x01u) {
        *type = 0x85u;
        *len = (uint8_t)hex_bytes(MNO_SD_5_PSK, buf, cap);
        return true;
    }
    if (kid == 0x02u) {
        *type = 0x88u;
        *len = (uint8_t)hex_bytes(MNO_SD_5_DEK, buf, cap);
        return true;
    }
    return false;
}

static bool st_options(const urdos_card *c, uint8_t domain, uint8_t *i)
{
    (void)c;
    (void)domain;
    *i = 0x04u;
    return !st.no_scp81;
}

static const urdos_scp81_store scp81_test_store = { st_parameters, st_key, st_options };

/* A domain's '85' (k 0) or 'F4' (k 1) value, from hex. */
static void store_value(uint8_t domain, unsigned k, const char *hex)
{
    st.len[domain][k] = (uint16_t)hex_bytes(hex, st.value[domain][k], sizeof(st.value[domain][k]));
}

/* The '85' value of MNO-SD-5 without its DGI and '85' heads, with `extra` TLVs after it. */
static void store_mno_sd_5(uint8_t domain, const char *extra)
{
    uint8_t perso[256];
    size_t n = hex_bytes(MNO_SD_5_PERSO, perso, sizeof(perso));
    uint8_t more[128];
    size_t m = hex_bytes(extra, more, sizeof(more));

    CHECK_EQ_U(n, 178u);
    memcpy(st.value[domain][0], &perso[6], n - 6u);
    memcpy(&st.value[domain][0][n - 6u], more, m);
    st.len[domain][0] = (uint16_t)(n - 6u + m);
}

/* ---- the TLS stand-in of these tests: the octets pass through (a test double, not TLS) ---- */

typedef struct {
    bool refuse;
    bool fail;
    bool open;
    bool closing;
    bool closed;
    unsigned begun;
    unsigned ends;
    uint8_t buf[4096];
    size_t buf_len;
    uint8_t in[4096];
    size_t in_len;
    uint8_t identity[64];
    size_t identity_len;
    uint8_t key[64];
    size_t key_len;
} plain_t;

static plain_t plain;

static bool plain_begin(urdos_tls *tls, const urdos_scp81_psk *psk, const urdos_tls_hooks *hooks)
{
    (void)tls;
    (void)hooks;
    plain.begun++;
    plain.buf_len = 0u;
    plain.in_len = 0u;
    plain.closing = false;
    plain.closed = false;
    plain.open = !plain.fail;
    plain.identity_len = psk->identity_len;
    memcpy(plain.identity, psk->identity, psk->identity_len);
    plain.key_len = psk->key_len;
    memcpy(plain.key, psk->key, psk->key_len);
    return !plain.refuse;
}

static urdos_tls_state plain_step(urdos_tls *tls)
{
    (void)tls;
    if (!plain.open && !plain.closed) {
        return URDOS_TLS_FAILED;
    }
    if (plain.buf_len != 0u) {
        return URDOS_TLS_WANT_OUTPUT;
    }
    if (plain.closing) {
        plain.closed = true;
        plain.open = false;
    }
    return plain.closed ? URDOS_TLS_CLOSED : URDOS_TLS_OPEN;
}

static size_t plain_put_input(urdos_tls *tls, const uint8_t *in, size_t len)
{
    (void)tls;
    if (len > sizeof(plain.in) - plain.in_len) {
        len = sizeof(plain.in) - plain.in_len;
    }
    memcpy(&plain.in[plain.in_len], in, len);
    plain.in_len += len;
    return len;
}

static size_t plain_take_output(urdos_tls *tls, uint8_t *buf, size_t cap)
{
    size_t n = (plain.buf_len < cap) ? plain.buf_len : cap;

    (void)tls;
    memcpy(buf, plain.buf, n);
    memmove(plain.buf, &plain.buf[n], plain.buf_len - n);
    plain.buf_len -= n;
    return n;
}

static size_t plain_write(urdos_tls *tls, const uint8_t *data, size_t len)
{
    (void)tls;
    if (!plain.open || plain.buf_len != 0u) {
        return 0u;
    }
    /* One record of at most 1024 octets, as the client's maximum fragment length. */
    if (len > 1024u) {
        len = 1024u;
    }
    memcpy(plain.buf, data, len);
    plain.buf_len = len;
    return len;
}

static size_t plain_read(urdos_tls *tls, uint8_t *data, size_t cap)
{
    size_t n = (plain.in_len < cap) ? plain.in_len : cap;

    (void)tls;
    memcpy(data, plain.in, n);
    memmove(plain.in, &plain.in[n], plain.in_len - n);
    plain.in_len -= n;
    return n;
}

static void plain_close(urdos_tls *tls)
{
    (void)tls;
    plain.closing = true;
}

static urdos_tls_reason plain_why(const urdos_tls *tls, uint8_t *alert, uint16_t *rule)
{
    (void)tls;
    (void)alert;
    (void)rule;
    return URDOS_TLS_REASON_PROTOCOL;
}

static uint16_t plain_suite(const urdos_tls *tls)
{
    (void)tls;
    return 0x00AEu;
}

static void plain_end(urdos_tls *tls)
{
    (void)tls;
    plain.ends++;
    plain.open = false;
}

/* The SCWS agent's operations are the plain ones too, counted, with the layer's session the card hands over. */
static unsigned scws_begins;
static bool scws_layer_given;

static bool scws_plain_begin(urdos_tls *tls, const urdos_scp81_psk *psk, const urdos_tls_hooks *hooks)
{
    scws_begins++;
    scws_layer_given = psk != NULL && psk->layer == &card.scp81.layer;
    return plain_begin(tls, psk, hooks);
}

static const urdos_scp81_tls_ops scws_plain_ops = {
    scws_plain_begin, plain_step, plain_put_input, plain_take_output, plain_write, plain_read, plain_close, plain_why, plain_suite, plain_end,
};

static const urdos_scp81_tls_ops plain_ops = {
    plain_begin, plain_step, plain_put_input, plain_take_output, plain_write, plain_read, plain_close, plain_why, plain_suite, plain_end,
};

/* ---- the RAS and the DNS server behind the terminal's channels ---- */

#define RAS_REQUESTS 8u
typedef struct {
    uint8_t req[4096];
    size_t req_len;
    char requests[RAS_REQUESTS][1800];
    size_t request_lens[RAS_REQUESTS];
    unsigned count;
    char responses[RAS_REQUESTS][1200];
    size_t response_lens[RAS_REQUESTS];
    unsigned planned;
    unsigned queries;
    uint8_t last_qtype;
    bool refuse_ipv6;
    uint8_t opened_address[17];
    uint8_t opened_len;
    bool opened_udp;
    uint16_t opened_port;
} ras_t;

static ras_t ras;

/* A response of the program: the status line and headers (each ending CRLF), then the body. */
static void plan(const char *head, const char *body_hex)
{
    uint8_t body[600];
    size_t n = (body_hex != NULL) ? hex_bytes(body_hex, body, sizeof(body)) : 0u;
    char *buf = ras.responses[ras.planned];
    int len;

    if (n != 0u) {
        len = snprintf(buf, sizeof(ras.responses[0]), "%sContent-Length: %u\r\n\r\n", head, (unsigned)n);
    } else {
        len = snprintf(buf, sizeof(ras.responses[0]), "%s\r\n", head);
    }
    memcpy(&buf[len], body, n);
    ras.response_lens[ras.planned] = (size_t)len + n;
    ras.planned++;
}

/* A whole request in what came: its head and the body its Content-Length says. Its length, 0 when not whole. */
static size_t whole_request(const uint8_t *data, size_t len)
{
    size_t i;

    for (i = 0u; i + 3u < len; i++) {
        if (memcmp(&data[i], "\r\n\r\n", 4u) == 0) {
            const char *cl = NULL;
            size_t j;
            unsigned body = 0u;

            for (j = 0u; j + 16u < i; j++) {
                if (memcmp(&data[j], "Content-Length: ", 16u) == 0) {
                    cl = (const char *)&data[j + 16u];
                    break;
                }
            }
            if (cl != NULL) {
                while (*cl >= '0' && *cl <= '9') {
                    body = body * 10u + (unsigned)(*cl - '0');
                    cl++;
                }
            }
            return (i + 4u + body <= len) ? i + 4u + body : 0u;
        }
    }
    return 0u;
}

static size_t dns_reply(const uint8_t *sent, size_t len, uint8_t *reply, size_t cap)
{
    uint8_t answer[256];
    size_t n = 0u;
    uint16_t qtype;

    if (len < 12u + 4u) {
        return 0u;
    }
    qtype = (uint16_t)((sent[len - 4u] << 8) | sent[len - 3u]);
    ras.queries++;
    ras.last_qtype = (uint8_t)qtype;
    /* dnspython's answers of the vectors, their ID made the query's. */
    if (qtype == URDOS_SCP81_QTYPE_AAAA) {
#define ROW(name, id, type, wire, result, addresses) \
        if (strcmp(#name, "one_aaaa") == 0) {        \
            n = hex_bytes(wire, answer, sizeof(answer)); \
        }
        SCP81_DNS_ANSWER_ROWS(ROW)
#undef ROW
    } else {
#define ROW(name, id, type, wire, result, addresses) \
        if (strcmp(#name, "two_a") == 0) {           \
            n = hex_bytes(wire, answer, sizeof(answer)); \
        }
        SCP81_DNS_ANSWER_ROWS(ROW)
#undef ROW
    }
    if (n == 0u || n > cap) {
        return 0u;
    }
    answer[0] = sent[0];
    answer[1] = sent[1];
    memcpy(reply, answer, n);
    return n;
}

static size_t ras_exchange(void *ctx, bool udp, const uint8_t *sent, size_t len, uint8_t *reply, size_t cap)
{
    size_t whole;

    (void)ctx;
    if (udp) {
        return dns_reply(sent, len, reply, cap);
    }
    if (len > sizeof(ras.req) - ras.req_len) {
        return 0u;
    }
    memcpy(&ras.req[ras.req_len], sent, len);
    ras.req_len += len;
    whole = whole_request(ras.req, ras.req_len);
    if (whole == 0u) {
        return 0u;
    }
    if (ras.count < RAS_REQUESTS) {
        size_t keep = (whole < sizeof(ras.requests[0]) - 1u) ? whole : sizeof(ras.requests[0]) - 1u;

        memcpy(ras.requests[ras.count], ras.req, keep);
        ras.requests[ras.count][keep] = '\0';
        ras.request_lens[ras.count] = whole;
    }
    memmove(ras.req, &ras.req[whole], ras.req_len - whole);
    ras.req_len -= whole;
    ras.count++;
    if (ras.count - 1u >= ras.planned || ras.response_lens[ras.count - 1u] > cap) {
        return 0u;
    }
    memcpy(reply, ras.responses[ras.count - 1u], ras.response_lens[ras.count - 1u]);
    return ras.response_lens[ras.count - 1u];
}

static bool ras_opened(void *ctx, bool udp, const uint8_t *address, uint8_t address_len, uint16_t port)
{
    (void)ctx;
    if (!udp && ras.refuse_ipv6 && address_len == 17u && address[0] == 0x57u) {
        return false;
    }
    ras.opened_udp = udp;
    ras.opened_len = address_len;
    memcpy(ras.opened_address, address, address_len);
    ras.opened_port = port;
    if (!udp) {
        ras.req_len = 0u;
    }
    return true;
}

/* ---- the session's setting ---- */

static const urdos_toolkit_application *const with_scp81[] = { &urdos_scp81_application, NULL };

/* `slice`: on a slice backing, a platform with the image's profile enabled (the SCWS's store is the platform's, scws_card.c). */
static void session_fresh_with(unsigned options, bool slice)
{
    if (slice) {
        fresh_on(TEST_ON_SLICE_PAGE, options);
    } else {
        fresh_with(options);
    }
    memset(&st, 0, sizeof(st));
    st.keys = true;
    memset(&plain, 0, sizeof(plain));
    memset(&ras, 0, sizeof(ras));
    urdos_scp81_stored = &scp81_test_store;
    urdos_scp81_tls = &plain_ops;
    urdos_scp81_tls_scws = &scws_plain_ops;
    scws_begins = 0u;
    scws_layer_given = false;
    urdos_toolkit_applications = with_scp81;
    memset(&srig, 0, sizeof(srig));
    srig.exchange = ras_exchange;
    srig.opened = ras_opened;
    scp81_rig_reset();
}

static void session_fresh(void)
{
    session_fresh_with(TEST_IMAGE_RFM, false);
}

static bool idle(void)
{
    return card.scp81.step == URDOS_SCP81_IDLE && card.proactive.state == URDOS_PROACTIVE_IDLE && !card.scp81.queued;
}

static unsigned trigger_hex(uint8_t domain, const char *hex)
{
    uint8_t message[256];
    size_t n = hex_bytes(hex, message, sizeof(message));

    return (unsigned)urdos_scp81_trigger(&card, domain, message, (uint16_t)n);
}

static bool request_has(unsigned i, const char *text)
{
    bool has = i < ras.count && i < RAS_REQUESTS && strstr(ras.requests[i], text) != NULL;

    if (!has) {
        printf("  request %u has no \"%s\": %s\n", i, text, (i < RAS_REQUESTS) ? ras.requests[i] : "");
    }
    return has;
}

#define FIRST_POST "POST /gsma/adminagent HTTP/1.1\r\nHost: localhost\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\nX-Admin-From: " MNO_SD_5_AGENT "\r\n\r\n"
#define RAS_HEAD_200 "HTTP/1.1 200 OK\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n"
#define RAS_END "HTTP/1.1 204 No Content\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n"
#define RAM_TYPE "Content-Type: application/vnd.globalplatform.card-content-mgt;version=1.0\r\n"
#define ETSI_TYPE "Content-Type: application/vnd.etsi.scp.command-data;version=1.0\r\n"

/* ---- the tables ---- */

static void scp81_tables(void)
{
    /* Table 3-1, by bit: b1 TLS 1.0 and b2 TLS 1.1 DEPRECATED, b3 TLS 1.2, b4 TLS 1.3, b5 to b7 RFU, b8 reserved. */
    /* b4: TLS 1.3 built. */
    static const uint8_t i_use[8] = { URDOS_SCP81_I_DEPRECATED, URDOS_SCP81_I_DEPRECATED, URDOS_SCP81_I_BUILT, URDOS_SCP81_I_BUILT,
                                      URDOS_SCP81_I_RFU,        URDOS_SCP81_I_RFU,        URDOS_SCP81_I_RFU,   URDOS_SCP81_I_RESERVED };
    /* Table 3-2 with the codes of RFC 4279, RFC 4785, RFC 5487 and RFC 8446. */
    static const struct {
        uint16_t code;
        uint8_t tls;
        bool enciphers;
    } suites[7] = { { 0x008Bu, 0x0Au, true }, { 0x008Cu, 0x0Au, true }, { 0x002Cu, 0x0Au, false }, { 0x00AEu, 0x12u, true },
                    { 0x00B0u, 0x12u, false }, { 0x1304u, 0x13u, true }, { 0x1301u, 0x13u, true } };
    /* Tables 3-3, 3-4 and 3-16 by (parent, tag, fixed size). */
    static const uint8_t params[31][3] = {
        { 0x00u, 0x81u, 0u }, { 0x81u, 0x83u, 0u }, { 0x83u, 0x84u, 0u }, { 0x83u, 0x85u, 0u }, { 0x83u, 0xA5u, 0u }, { 0x83u, 0x86u, 0u },
        { 0x83u, 0x89u, 0u }, { 0x89u, 0x8Au, 0u }, { 0x89u, 0x8Bu, 0u }, { 0x89u, 0x8Cu, 0u }, { 0x81u, 0xB3u, 0u }, { 0xB3u, 0xD6u, 0u },
        { 0xB3u, 0xFAu, 0u }, { 0x00u, 0x85u, 0u }, { 0x00u, 0xA5u, 0u }, { 0x85u, 0x84u, 0u }, { 0x85u, 0x85u, 0u }, { 0x85u, 0xA5u, 0u },
        { 0x85u, 0x86u, 0u }, { 0x85u, 0x89u, 0u }, { 0x85u, 0x8Au, 7u }, { 0x85u, 0x8Bu, 5u }, { 0xF4u, 0xD0u, 1u }, { 0xF4u, 0xD1u, 7u },
        { 0xF4u, 0xD2u, 7u }, { 0xF4u, 0xD6u, 0u }, { 0xF4u, 0xF7u, 0u }, { 0xF4u, 0xF9u, 0u }, { 0xF4u, 0xFAu, 0u }, { 0xF4u, 0xFBu, 0u },
        { 0xF4u, 0xFCu, 0u },
    };
    /* Tables 3-22 and 3-23. */
    static const uint8_t defaults[18][2] = {
        { 0x84u, URDOS_SCP81_DEFAULT_NONE },       { 0x85u, URDOS_SCP81_DEFAULT_NONE },     { 0xA5u, URDOS_SCP81_DEFAULT_NONE },
        { 0x86u, URDOS_SCP81_DEFAULT_NO_RETRY },   { 0x89u, URDOS_SCP81_DEFAULT_NONE },     { 0x8Au, URDOS_SCP81_DEFAULT_NONE },
        { 0x8Bu, URDOS_SCP81_DEFAULT_NONE },       { 0x8Cu, URDOS_SCP81_DEFAULT_NONE },     { 0x8Au, URDOS_SCP81_DEFAULT_NO_RETRY },
        { 0x8Bu, URDOS_SCP81_DEFAULT_NO_TIMEOUT }, { 0xD0u, URDOS_SCP81_DEFAULT_FALSE },    { 0xD1u, URDOS_SCP81_DEFAULT_NO_RETRY },
        { 0xD2u, URDOS_SCP81_DEFAULT_NO_RETRY },   { 0xD6u, URDOS_SCP81_DEFAULT_NONE },     { 0xF7u, URDOS_SCP81_DEFAULT_EMPTY_LIST },
        { 0xF9u, URDOS_SCP81_DEFAULT_EMPTY_LIST }, { 0xFAu, URDOS_SCP81_DEFAULT_NONE },     { 0xFBu, URDOS_SCP81_DEFAULT_EMPTY_LIST },
    };
    static const char *const statuses[4] = { "ok", "unknown-application", "not-a-security-domain", "security-error" };
    unsigned i = 0u;
    unsigned s;

#define ROW(bit_, name, use_)                                    \
    CHECK(i < 8u && (bit_) == i + 1u && i_use[i] == (use_));     \
    i++;
    URDOS_SCP81_I_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(i, 8u);
    i = 0u;
#define ROW(code_, name, tls_, use_, enc_)                                                                                   \
    CHECK(i < 7u && suites[i].code == (code_) && suites[i].tls == (tls_) && suites[i].enciphers == (enc_));                 \
    CHECK(((use_) == URDOS_SCP81_SUITE_BUILT) == ((tls_) == 0x12u || (tls_) == 0x13u));                                       \
    i++;
    URDOS_SCP81_SUITE_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(i, 7u);
    /* Clause 3.3.3.1: the levels. */
    for (s = 0u; s < 7u; s++) {
        CHECK_EQ_U(urdos_scp81_suite_level(suites[s].code), suites[s].enciphers ? 0xB3u : 0x91u);
    }
    CHECK_EQ_U(urdos_scp81_suite_level(0x0000u), 0u);
    CHECK_EQ_U(urdos_scp81_suite_level(0xC02Bu), 0u);
    CHECK(urdos_scp81_suite_built(0x00AEu) && urdos_scp81_suite_built(0x00B0u) && !urdos_scp81_suite_built(0x008Cu) && urdos_scp81_suite_built(0x1301u) &&
          urdos_scp81_suite_built(0x1304u) && !urdos_scp81_suite_built(0x1302u));
    i = 0u;
#define ROW(tag_, parent_, name, size_)                                                                            \
    CHECK(i < 31u && params[i][0] == (parent_) && params[i][1] == (tag_) && params[i][2] == (size_));               \
    i++;
    URDOS_SCP81_PARAMETER_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(i, 31u);
    i = 0u;
#define ROW(tag_, name, default_)                                                     \
    CHECK(i < 18u && defaults[i][0] == (tag_) && defaults[i][1] == (default_));       \
    i++;
    URDOS_SCP81_DEFAULT_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(i, 18u);
    i = 0u;
#define ROW(name, text_, response_)                                                   \
    CHECK(i < 4u && strcmp(statuses[i], (text_)) == 0 && (response_) == (i == 0u));  \
    i++;
    URDOS_SCP81_SCRIPT_STATUS_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(i, 4u);
}

/* ---- the codecs ---- */

static void test_http(void)
{
    char buf[1600];
    uint8_t body[1100];
    urdos_scp81_request rq;
    urdos_scp81_response r;
    size_t n;
    unsigned rows = 0u;

    /* Annex A.1, the first request, with Annex A.1's own values. */
    memset(&rq, 0, sizeof(rq));
    rq.uri = "/server/adminagent?cmd=1";
    rq.uri_len = strlen(rq.uri);
    rq.host = "172.96.0.1";
    rq.host_len = strlen(rq.host);
    rq.agent = "0123456789";
    rq.agent_len = 10u;
    n = urdos_scp81_http_request(&rq, (uint8_t *)buf, sizeof(buf));
    CHECK(n != 0u && n < sizeof(buf));
    buf[n] = '\0';
    CHECK(strcmp(buf, "POST /server/adminagent?cmd=1 HTTP/1.1\r\nHost: 172.96.0.1\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n"
                      "X-Admin-From: 0123456789\r\n\r\n") == 0);
    /* Annex A.1, the return of a response: Content-Type, Content-Length, X-Admin-Script-Status, the body. */
    rq.uri = "/server/adminagent?cmd=2";
    rq.uri_len = strlen(rq.uri);
    rq.has_status = true;
    rq.status = URDOS_SCP81_STATUS_OK;
    rq.body = (const uint8_t *)"\xAB\x07\x80\x01\x01\x23\x02\x90\x00";
    rq.body_len = 9u;
    n = urdos_scp81_http_request(&rq, (uint8_t *)buf, sizeof(buf));
    CHECK(n > 9u);
    CHECK(n > 9u && memcmp(buf, "POST /server/adminagent?cmd=2 HTTP/1.1\r\nHost: 172.96.0.1\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n"
                                "X-Admin-From: 0123456789\r\nContent-Type: application/vnd.globalplatform.card-content-mgt-response;version=1.0\r\n"
                                "Content-Length: 9\r\nX-Admin-Script-Status: ok\r\n\r\n", n - 9u) == 0);
    CHECK(n > 9u && memcmp(&buf[n - 9u], rq.body, 9u) == 0);
    /* Annex A.3: security-error, no response string. */
    rq.status = URDOS_SCP81_STATUS_SECURITY_ERROR;
    n = urdos_scp81_http_request(&rq, (uint8_t *)buf, sizeof(buf));
    buf[n] = '\0';
    CHECK(strstr(buf, "X-Admin-Script-Status: security-error\r\n") != NULL && strstr(buf, "Content-") == NULL);
    /* Annex A.4: the resumed session, no status, no body. */
    rq.resume = true;
    n = urdos_scp81_http_request(&rq, (uint8_t *)buf, sizeof(buf));
    buf[n] = '\0';
    CHECK(strstr(buf, "X-Admin-Resume: true\r\n\r\n") != NULL && strstr(buf, "Script-Status") == NULL && strstr(buf, "Content-") == NULL);
    /* The TS 102 225 v19 clause 8 response type. */
    rq.resume = false;
    rq.status = URDOS_SCP81_STATUS_OK;
    rq.etsi = true;
    n = urdos_scp81_http_request(&rq, (uint8_t *)buf, sizeof(buf));
    buf[n] = '\0';
    CHECK(strstr(buf, "Content-Type: application/vnd.etsi.scp.response-data;version=1.0\r\n") != NULL);
    /* Refusals: a value with a CR, a URI with a space, no URI, no room, a status of no row. */
    rq.agent = "01234\r\nX: y";
    rq.agent_len = strlen(rq.agent);
    CHECK_EQ_U(urdos_scp81_http_request(&rq, (uint8_t *)buf, sizeof(buf)), 0u);
    rq.agent = "0123456789";
    rq.agent_len = 10u;
    rq.uri = "/a b";
    rq.uri_len = 4u;
    CHECK_EQ_U(urdos_scp81_http_request(&rq, (uint8_t *)buf, sizeof(buf)), 0u);
    rq.uri_len = 0u;
    CHECK_EQ_U(urdos_scp81_http_request(&rq, (uint8_t *)buf, sizeof(buf)), 0u);
    rq.uri = "/a";
    rq.uri_len = 2u;
    CHECK_EQ_U(urdos_scp81_http_request(&rq, (uint8_t *)buf, 40u), 0u);
    rq.status = URDOS_SCP81_STATUS_COUNT;
    CHECK_EQ_U(urdos_scp81_http_request(&rq, (uint8_t *)buf, sizeof(buf)), 0u);

    /* The responses, held to what http.client reads of them; then every cut of each. */
#define ROW(name, octets, status_, body_, next_, target_, content_, protocol_)                                               \
    {                                                                                                                       \
        uint8_t raw[1200];                                                                                                  \
        uint8_t want[600];                                                                                                  \
        size_t raw_len = hex_bytes(octets, raw, sizeof(raw));                                                               \
        size_t want_len = hex_bytes(body_, want, sizeof(want));                                                             \
        const char *next = next_;                                                                                           \
        const char *target = target_;                                                                                       \
        size_t cut;                                                                                                         \
        urdos_scp81_http_result whole = urdos_scp81_http_response(raw, raw_len, body, sizeof(body), &r);                     \
                                                                                                                            \
        rows++;                                                                                                             \
        CHECK_EQ_U(whole, URDOS_SCP81_HTTP_WHOLE);                                                                          \
        CHECK_EQ_U(r.status, (status_));                                                                                    \
        CHECK_EQ_U(r.body_len, want_len);                                                                                   \
        CHECK(memcmp(body, want, want_len) == 0);                                                                           \
        CHECK_EQ_U(r.consumed, raw_len);                                                                                    \
        CHECK(r.has_next == (next != NULL) && (next == NULL || (r.next_len == strlen(next) && memcmp(r.next, next, r.next_len) == 0))); \
        CHECK(r.has_target == (target != NULL)                                                                              \
              && (target == NULL || (r.target_len == strlen(target) && memcmp(r.target, target, r.target_len) == 0)));      \
        CHECK_EQ_U(r.content, (content_));                                                                                  \
        CHECK(r.protocol == (protocol_));                                                                                   \
        for (cut = 0u; cut < raw_len; cut++) {                                                                              \
            urdos_scp81_http_result part = urdos_scp81_http_response(raw, cut, body, sizeof(body), &r);                     \
            if (part != URDOS_SCP81_HTTP_MORE && !(part == URDOS_SCP81_HTTP_WHOLE && (status_) == 204u)) {                  \
                CHECK(false);                                                                                               \
                printf("  %s cut at %u: %d\n", #name, (unsigned)cut, (int)part);                                           \
                break;                                                                                                      \
            }                                                                                                               \
        }                                                                                                                   \
    }
    SCP81_HTTP_ROWS(ROW)
#undef ROW
    CHECK_EQ_U(rows, 9u);
    /* Nothing, one octet, a malformed status line, a body longer than the card takes, a broken chunk, two lengths. */
    CHECK_EQ_U(urdos_scp81_http_response((const uint8_t *)"", 0u, body, sizeof(body), &r), URDOS_SCP81_HTTP_MORE);
    CHECK_EQ_U(urdos_scp81_http_response((const uint8_t *)"H", 1u, body, sizeof(body), &r), URDOS_SCP81_HTTP_MORE);
    CHECK_EQ_U(urdos_scp81_http_response((const uint8_t *)"HTTP/1.0 200 OK\r\n\r\n", 19u, body, sizeof(body), &r), URDOS_SCP81_HTTP_MALFORMED);
    CHECK_EQ_U(urdos_scp81_http_response((const uint8_t *)"HTTP/1.1 2x0 OK\r\n\r\n", 19u, body, sizeof(body), &r), URDOS_SCP81_HTTP_MALFORMED);
    {
        const char *big = "HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n";
        const char *chunk = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcdX\r\n0\r\n\r\n";
        const char *chunk_big = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFF\r\n";
        const char *two = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na";
        const char *nolen = "HTTP/1.1 200 OK\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n\r\n";
        const char *gzip = "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n";
        const char *fold = "HTTP/1.1 204 No Content\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n continued\r\n\r\n";
        const char *fold_other = "HTTP/1.1 204 No Content\r\nX-Other: a\r\n continued\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n\r\n";
        char head[800];

        CHECK_EQ_U(urdos_scp81_http_response((const uint8_t *)big, strlen(big), body, sizeof(body), &r), URDOS_SCP81_HTTP_TOO_LARGE);
        CHECK_EQ_U(urdos_scp81_http_response((const uint8_t *)chunk, strlen(chunk), body, sizeof(body), &r), URDOS_SCP81_HTTP_MALFORMED);
        CHECK_EQ_U(urdos_scp81_http_response((const uint8_t *)chunk_big, strlen(chunk_big), body, sizeof(body), &r), URDOS_SCP81_HTTP_TOO_LARGE);
        CHECK_EQ_U(urdos_scp81_http_response((const uint8_t *)two, strlen(two), body, sizeof(body), &r), URDOS_SCP81_HTTP_MALFORMED);
        CHECK_EQ_U(urdos_scp81_http_response((const uint8_t *)nolen, strlen(nolen), body, sizeof(body), &r), URDOS_SCP81_HTTP_MALFORMED);
        CHECK_EQ_U(urdos_scp81_http_response((const uint8_t *)gzip, strlen(gzip), body, sizeof(body), &r), URDOS_SCP81_HTTP_MALFORMED);
        CHECK_EQ_U(urdos_scp81_http_response((const uint8_t *)fold, strlen(fold), body, sizeof(body), &r), URDOS_SCP81_HTTP_MALFORMED);
        CHECK_EQ_U(urdos_scp81_http_response((const uint8_t *)fold_other, strlen(fold_other), body, sizeof(body), &r), URDOS_SCP81_HTTP_WHOLE);
        CHECK(r.protocol);
        /* A head longer than the card reads. */
        memset(head, 'a', sizeof(head));
        memcpy(head, "HTTP/1.1 200 OK\r\nX: ", 20u);
        CHECK_EQ_U(urdos_scp81_http_response((const uint8_t *)head, sizeof(head), body, sizeof(body), &r), URDOS_SCP81_HTTP_TOO_LARGE);
    }
    /* The AID of the targeted application (clause 3.4.2). */
    {
        uint8_t aid[16];
        uint8_t aid_len = 0u;
        char text[64];

        CHECK(urdos_scp81_aid_of("//aid/A000000018/0001", 21u, aid, &aid_len) && aid_len == 7u && memcmp(aid, "\xA0\x00\x00\x00\x18\x00\x01", 7u) == 0);
        CHECK(urdos_scp81_aid_of("//aid/a000000018/", 17u, aid, &aid_len) && aid_len == 5u);
        CHECK(!urdos_scp81_aid_of("//aid/A00000001/0001", 20u, aid, &aid_len));
        CHECK(!urdos_scp81_aid_of("//aid/A000000018/001", 20u, aid, &aid_len));
        CHECK(!urdos_scp81_aid_of("//aid/A000000018/000102030405060708090A0B", 41u, aid, &aid_len));
        CHECK(!urdos_scp81_aid_of("//aid/A0000000G8/0001", 21u, aid, &aid_len));
        CHECK(!urdos_scp81_aid_of("/aid/A000000018/0001", 20u, aid, &aid_len));
        CHECK(!urdos_scp81_aid_of("", 0u, aid, &aid_len));
        n = urdos_scp81_aid_text((const uint8_t *)"\xA0\x00\x00\x00\x18\x00\x01", 7u, text, sizeof(text));
        CHECK(n == 21u && memcmp(text, "//aid/A000000018/0001", 21u) == 0);
        CHECK_EQ_U(urdos_scp81_aid_text((const uint8_t *)"\xA0\x00\x00\x00", 4u, text, sizeof(text)), 0u);
        CHECK_EQ_U(urdos_scp81_aid_text((const uint8_t *)"\xA0\x00\x00\x00\x18\x00\x01", 7u, text, 20u), 0u);
    }
}

static void test_dns(void)
{
    uint8_t qname[64];
    size_t qname_len = hex_bytes(SCP81_RAS_FQDN_QNAME, qname, sizeof(qname));
    uint8_t buf[300];
    unsigned rows = 0u;

#define ROW(name, id, qtype, wire)                                                                  \
    {                                                                                               \
        uint8_t want[300];                                                                          \
        size_t want_len = hex_bytes(wire, want, sizeof(want));                                      \
        size_t n = urdos_scp81_dns_query((id), (uint16_t)(qtype), qname, qname_len, buf, sizeof(buf)); \
        rows++;                                                                                     \
        CHECK(n == want_len && memcmp(buf, want, n) == 0);                                          \
        CHECK_EQ_U(urdos_scp81_dns_query((id), (uint16_t)(qtype), qname, qname_len, buf, n - 1u), 0u); \
    }
    SCP81_DNS_QUERY_ROWS(ROW)
#undef ROW
    CHECK_EQ_U(rows, 2u);
    CHECK_EQ_U(URDOS_SCP81_QTYPE_AAAA, 28u);
    /* A QNAME that does not end with the root, one with a label over 63 octets, nothing. */
    CHECK_EQ_U(urdos_scp81_dns_query(1u, 1u, qname, qname_len - 1u, buf, sizeof(buf)), 0u);
    CHECK_EQ_U(urdos_scp81_dns_query(1u, 1u, (const uint8_t *)"\x40", 1u, buf, sizeof(buf)), 0u);
    CHECK_EQ_U(urdos_scp81_dns_query(1u, 1u, qname, 0u, buf, sizeof(buf)), 0u);
    rows = 0u;
#define ROW(name, id, qtype, wire, result, addresses)                                                               \
    {                                                                                                               \
        uint8_t m[300];                                                                                             \
        uint8_t want[80];                                                                                           \
        size_t m_len = hex_bytes(wire, m, sizeof(m));                                                               \
        size_t want_len = hex_bytes(addresses, want, sizeof(want));                                                 \
        urdos_scp81_ip_list list;                                                                                   \
        size_t cut;                                                                                                 \
        size_t at = 0u;                                                                                             \
        uint8_t k;                                                                                                  \
        rows++;                                                                                                     \
        memset(&list, 0, sizeof(list));                                                                             \
        CHECK_EQ_U(urdos_scp81_dns_answer(m, m_len, (id), (uint16_t)(qtype), qname, qname_len, &list), (result));   \
        for (k = 0u; k < list.count; k++) {                                                                         \
            size_t l = (list.ip[k].type == 0x21u) ? 4u : 16u;                                                       \
            CHECK(at + 1u + l <= want_len && want[at] == list.ip[k].type && memcmp(&want[at + 1u], list.ip[k].octets, l) == 0); \
            at += 1u + l;                                                                                           \
        }                                                                                                           \
        CHECK_EQ_U(at, want_len);                                                                                   \
        /* Every cut of an answer that reads is no answer that reads. */                                            \
        for (cut = 0u; (result) == URDOS_SCP81_DNS_ANSWERED && want_len != 0u && cut < m_len; cut++) {              \
            urdos_scp81_dns_result part;                                                                            \
            memset(&list, 0, sizeof(list));                                                                         \
            part = urdos_scp81_dns_answer(m, cut, (id), (uint16_t)(qtype), qname, qname_len, &list);                \
            if (part == URDOS_SCP81_DNS_ANSWERED && list.count != 0u && cut < m_len) {                              \
                /* A cut after a whole record may read as an answer with fewer records: never with more. */         \
                CHECK(at >= list.count * 5u);                                                                       \
            }                                                                                                       \
        }                                                                                                           \
    }
    SCP81_DNS_ANSWER_ROWS(ROW)
#undef ROW
    CHECK_EQ_U(rows, 10u);
    /* A pointer that points to itself, and one forward: malformed, never a loop. */
    {
        uint8_t m[64];
        size_t m_len = hex_bytes("1235 8100 0001 0001 0000 0000 03726173076578616D706C6504746573740000010001 C02E 0001 0001 0000012C 0004 C000020A",
                                 m, sizeof(m));
        urdos_scp81_ip_list list;

        memset(&list, 0, sizeof(list));
        CHECK_EQ_U(urdos_scp81_dns_answer(m, m_len, 0x1235u, 1u, qname, qname_len, &list), URDOS_SCP81_DNS_MALFORMED);
        m[34] = 0xC0u;
        m[35] = 0x22u;
        CHECK_EQ_U(urdos_scp81_dns_answer(m, m_len, 0x1235u, 1u, qname, qname_len, &list), URDOS_SCP81_DNS_MALFORMED);
        CHECK_EQ_U(urdos_scp81_dns_answer(m, 0u, 0x1235u, 1u, qname, qname_len, &list), URDOS_SCP81_DNS_MALFORMED);
        CHECK_EQ_U(urdos_scp81_dns_answer(m, 1u, 0x1235u, 1u, qname, qname_len, &list), URDOS_SCP81_DNS_MALFORMED);
        /* An A record of three octets: malformed. */
        m_len = hex_bytes("1235 8100 0001 0001 0000 0000 03726173076578616D706C6504746573740000010001 C00C 0001 0001 0000012C 0003 C00002", m, sizeof(m));
        CHECK_EQ_U(urdos_scp81_dns_answer(m, m_len, 0x1235u, 1u, qname, qname_len, &list), URDOS_SCP81_DNS_MALFORMED);
        /* An over-claiming RDLENGTH. */
        m_len = hex_bytes("1235 8100 0001 0001 0000 0000 03726173076578616D706C6504746573740000010001 C00C 0001 0001 0000012C 0040 C000020A", m, sizeof(m));
        CHECK_EQ_U(urdos_scp81_dns_answer(m, m_len, 0x1235u, 1u, qname, qname_len, &list), URDOS_SCP81_DNS_MALFORMED);
    }
}

static void test_values(void)
{
    uint32_t seconds = 0u;
    urdos_scp81_ip_list list;
    uint8_t kcv[3];
    unsigned rows = 0u;

    /* Clause 8.38: '25 03' hours, minutes, seconds in semi-octets, the first digit in the low half. */
    CHECK(urdos_scp81_timer_seconds((const uint8_t *)"\x25\x03\x00\x00\x50", &seconds) && seconds == 5u);
    CHECK(urdos_scp81_timer_seconds((const uint8_t *)"\xA5\x03\x10\x03\x01", &seconds) && seconds == 3600u + 30u * 60u + 10u);
    CHECK(urdos_scp81_timer_seconds((const uint8_t *)"\x25\x03\x42\x95\x95", &seconds) && seconds == 24u * 3600u + 59u * 60u + 59u);
    CHECK(!urdos_scp81_timer_seconds((const uint8_t *)"\x24\x03\x00\x00\x50", &seconds));
    CHECK(!urdos_scp81_timer_seconds((const uint8_t *)"\x25\x02\x00\x00\x50", &seconds));
    CHECK(!urdos_scp81_timer_seconds((const uint8_t *)"\x25\x03\x00\x06\x00", &seconds));
    CHECK(!urdos_scp81_timer_seconds((const uint8_t *)"\x25\x03\x0A\x00\x00", &seconds));
    /* Table 3-20: IPv4 and IPv6, '3E' or 'BE'; nothing; a cut; another type; a fifth address. */
    CHECK(urdos_scp81_ip_list_read((const uint8_t *)"\x3E\x05\x21\xC0\x00\x02\x0A\xBE\x05\x21\xC0\x00\x02\x0B", 14u, &list) && list.count == 2u
          && list.ip[1].octets[3] == 0x0Bu);
    {
        uint8_t v6[19] = { 0x3Eu, 0x11u, 0x57u, 0x20u, 0x01u, 0x0Du, 0xB8u };

        CHECK(urdos_scp81_ip_list_read(v6, sizeof(v6), &list) && list.count == 1u && list.ip[0].type == 0x57u);
        CHECK(!urdos_scp81_ip_list_read(v6, sizeof(v6) - 1u, &list));
    }
    CHECK(urdos_scp81_ip_list_read(NULL, 0u, &list) && list.count == 0u);
    CHECK(!urdos_scp81_ip_list_read((const uint8_t *)"\x3E", 1u, &list));
    CHECK(!urdos_scp81_ip_list_read((const uint8_t *)"\x3E\x05\x22\xC0\x00\x02\x0A", 7u, &list));
    CHECK(!urdos_scp81_ip_list_read((const uint8_t *)"\x3E\x06\x21\xC0\x00\x02\x0A\x00", 8u, &list));
    CHECK(!urdos_scp81_ip_list_read((const uint8_t *)"\x3E\x05\x21\xC0\x00\x02\x01\x3E\x05\x21\xC0\x00\x02\x02\x3E\x05\x21\xC0\x00\x02\x03"
                                                     "\x3E\x05\x21\xC0\x00\x02\x04\x3E\x05\x21\xC0\x00\x02\x05", 35u, &list));
    /* The Key Check Values against hashlib and cryptography. */
#define ROW(name, algorithm, key_hex, kcv_hex)                                         \
    {                                                                                  \
        uint8_t key[64];                                                               \
        uint8_t want[3];                                                               \
        size_t n = hex_bytes(key_hex, key, sizeof(key));                               \
        (void)hex_bytes(kcv_hex, want, sizeof(want));                                  \
        rows++;                                                                        \
        CHECK(urdos_scp81_kcv((algorithm), key, n, kcv) && memcmp(kcv, want, 3u) == 0); \
    }
    SCP81_KCV_ROWS(ROW)
#undef ROW
    CHECK_EQ_U(rows, 4u);
    CHECK(!urdos_scp81_kcv(0x12u, (const uint8_t *)"a", 1u, kcv));
    CHECK(!urdos_scp81_kcv(0x00u, (const uint8_t *)"a", 1u, kcv));
    /* Clause 3.2.2: a value the card supports, neither its lowest nor its highest version lower than before. */
    CHECK(urdos_scp81_options_update_allowed(0x00u, 0x04u));
    CHECK(urdos_scp81_options_update_allowed(0x04u, 0x04u));
    CHECK(urdos_scp81_options_update_allowed(0x02u, 0x04u));
    CHECK(urdos_scp81_options_update_allowed(0x06u, 0x04u));
    CHECK(!urdos_scp81_options_update_allowed(0x04u, 0x06u));
    /* TLS 1.3 supported, so '0C' and '08' are values the card takes, each no lower than '04'. */
    CHECK(urdos_scp81_options_update_allowed(0x04u, 0x0Cu));
    CHECK(urdos_scp81_options_update_allowed(0x04u, 0x08u));
    CHECK(urdos_scp81_options_update_allowed(0x0Cu, 0x08u));
    CHECK(!urdos_scp81_options_update_allowed(0x08u, 0x0Cu));
    CHECK(!urdos_scp81_options_update_allowed(0x0Cu, 0x04u));
    CHECK(!urdos_scp81_options_update_allowed(0x04u, 0x00u));
    CHECK(!urdos_scp81_options_update_allowed(0x08u, 0x04u));
    CHECK(!urdos_scp81_options_update_allowed(0x04u, 0x84u));
    CHECK(!urdos_scp81_options_update_allowed(0x04u, 0x14u));
}

/* ---- the parameters of clause 3.7 ---- */

static void test_parameters(void)
{
    urdos_scp81_params p;
    uint8_t perso[256];
    size_t n = hex_bytes(MNO_SD_5_PERSO, perso, sizeof(perso));
    uint8_t buf[600];
    uint16_t buf_len = 0u;

    session_fresh();
    /* The stored value of MNO-SD-5 reads as Table 3-4 has it. */
    CHECK_EQ_U(urdos_scp81_check_stored(0x85u, &perso[6], (uint16_t)(n - 6u)), URDOS_SCP81_TAKEN);
    store_mno_sd_5(0u, "");
    /* A trigger with nothing: everything from the domain. */
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_TAKEN);
    CHECK(p.has_ras_ip && p.ras_len == 37u && p.identity_len == 6u && memcmp(p.identity, "PSKID1", 6u) == 0 && p.kvn == 0x40u && p.kid == 0x01u);
    CHECK(p.host_len == 9u && memcmp(p.host, "localhost", 9u) == 0 && p.agent_len == 88u && memcmp(p.agent, MNO_SD_5_AGENT, 88u) == 0);
    CHECK(p.uri_len == 16u && memcmp(p.uri, "/gsma/adminagent", 16u) == 0);
    /* Table 3-22's defaults: no retry, no timeout. */
    CHECK(!p.session_retry.set && !p.ras_ip_retry.set && !p.has_timeout);
    /* The trigger's own: the URI of '89' alone, the rest completed; its '84' objects first, the domain's after. */
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x0C\x83\x0A\x89\x08\x8C\x06/other", 14u, &p), URDOS_SCP81_TAKEN);
    CHECK(p.uri_len == 6u && memcmp(p.uri, "/other", 6u) == 0 && p.host_len == 9u && p.agent_len == 88u);
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x0B\x83\x09\x84\x07\x3E\x05\x21\xC0\x00\x02\x0A", 13u, &p), URDOS_SCP81_TAKEN);
    CHECK(p.ras_len == 37u && memcmp(p.ras, "\x3E\x05\x21\xC0\x00\x02\x0A", 7u) == 0);
    /* A supplementary domain with nothing of its own takes the ISD's (domain 0). */
    CHECK_EQ_U(urdos_scp81_params_of(&card, 1u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_TAKEN);
    CHECK(p.domain == 1u && p.uri_len == 16u);
    /* ... and its own over the ISD's. */
    store_value(1u, 0u, "89 08 8C 06 2F6F776E2F31");
    CHECK_EQ_U(urdos_scp81_params_of(&card, 1u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_TAKEN);
    CHECK(p.uri_len == 6u && memcmp(p.uri, "/own/1", 6u) == 0 && p.host_len == 9u);
    /* The retry policies, the inactivity timeout of the domain's level. */
    store_mno_sd_5(0u, "86 07 0003 250300 0050 8A 07 0002 25030000 01 8B 05 25030000 03");
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_TAKEN);
    CHECK(p.session_retry.set && p.session_retry.counter == 3u && p.session_retry.seconds == 5u);
    CHECK(p.ras_ip_retry.set && p.ras_ip_retry.counter == 2u && p.ras_ip_retry.seconds == 10u);
    CHECK(p.has_timeout && p.timeout_seconds == 30u);
    /* Refusals: '85' and 'A5' together in the trigger; a malformed trigger; one not '81'; something after it. */
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x16\x83\x14\x85\x08\x03PSK\x02\x40\x01\x00\xA5\x08\x85\x06\x01P\x02\x40\x01\x00", 24u, &p),
               URDOS_SCP81_BOTH_SECURITY);
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x05\x83\x03\x84", 7u, &p), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x82\x00", 2u, &p), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x00\x00", 3u, &p), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81", 1u, &p), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"", 0u, &p), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x7F", 2u, &p), URDOS_SCP81_MALFORMED);
    /* A tag of no row of Table 3-3 ('8A' at the session level of a trigger, which Table 3-4 has for a domain only). */
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x0B\x83\x09\x8A\x07\x00\x01\x25\x03\x00\x00\x50", 13u, &p), URDOS_SCP81_MALFORMED);
    /* Missing: no security anywhere; no URI; no RAS IP and no FQDN. */
    store_value(0u, 0u, "84 07 3E05 21C000020A 89 09 8A 01 68 8B 01 61 8C 01 2F");
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_MISSING);
    store_value(0u, 0u, "84 07 3E05 21C000020A 85 05 01 50 02 4001 89 06 8A 01 68 8B 01 61");
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_MISSING);
    store_value(0u, 0u, "84 04 3902 0578 85 05 01 50 02 4001 89 09 8A 01 68 8B 01 61 8C 01 2F");
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_MISSING);
    /* The same with a RAS FQDN in the trigger's 'B3': taken, and the DNS resolution is the way. */
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x16\xB3\x14\xD6\x12\x03ras\x07" "example\x04test\x00", 24u, &p), URDOS_SCP81_TAKEN);
    CHECK(!p.has_ras_ip && p.fqdn_len == 18u);
    /* No PSK TLS key of the KVN and KID, no SCP81 at the domain. */
    store_mno_sd_5(0u, "");
    st.keys = false;
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_NO_SCP81);
    st.keys = true;
    st.no_scp81 = true;
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_NO_SCP81);
    st.no_scp81 = false;
    /* A stored value that does not read is none (Table 3-22 then): the trigger alone has no security. */
    store_value(0u, 0u, "85 05 01 50 02 4001 85 05 01 50 02 4001");
    CHECK_EQ_U(urdos_scp81_check_stored(0x85u, st.value[0][0], st.len[0][0]), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_params_of(&card, 0u, (const uint8_t *)"\x81\x00", 2u, &p), URDOS_SCP81_MISSING);

    /* check_stored: each sub-TLV's own rule. */
    CHECK_EQ_U(urdos_scp81_check_stored(0x85u, (const uint8_t *)"\x85\x05\x01P\x02\x40\x01\xA5\x07\x85\x05\x01P\x02\x40\x01", 16u), URDOS_SCP81_BOTH_SECURITY);
    CHECK_EQ_U(urdos_scp81_check_stored(0x85u, (const uint8_t *)"\x8A\x06\x00\x01\x25\x03\x00\x00", 8u), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_check_stored(0x85u, (const uint8_t *)"\x8B\x05\x25\x03\x00\x00\x0A", 7u), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_check_stored(0x85u, (const uint8_t *)"\x85\x05\x01P\x01\x40\x01", 7u), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_check_stored(0x85u, (const uint8_t *)"\x85\x06\x00P\x02\x40\x01\x00", 8u), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_check_stored(0x85u, (const uint8_t *)"\x85\x06\x01P\x02\x40\x01\x01", 8u), URDOS_SCP81_TAKEN);
    CHECK_EQ_U(urdos_scp81_check_stored(0x85u, (const uint8_t *)"\x84\x02\x39\x03", 4u), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_check_stored(0x85u, (const uint8_t *)"\x99\x00", 2u), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_check_stored(0x85u, (const uint8_t *)"\x89\x02\x8D\x00", 4u), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_check_stored(0xF4u, (const uint8_t *)"\xF7\x07\x3E\x05\x21\xC0\x00\x02\x0A", 9u), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_check_stored(0xF5u, (const uint8_t *)"\xF7\x07\x3E\x05\x21\xC0\x00\x02\x0A", 9u), URDOS_SCP81_TAKEN);
    CHECK_EQ_U(urdos_scp81_check_stored(0xF4u, (const uint8_t *)"\xD0\x01\x02", 3u), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_check_stored(0xF4u, (const uint8_t *)"\xD0\x02\x01\x00", 4u), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_check_stored(0xF4u, (const uint8_t *)"\xD6\x02\x01" "a", 4u), URDOS_SCP81_TAKEN);
    CHECK_EQ_U(urdos_scp81_check_stored(0x86u, (const uint8_t *)"", 0u), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_check_stored(0x85u, NULL, 0u), URDOS_SCP81_TAKEN);
    /* 'A5' over a stored '85' (clause 3.8): replaced, removed (length 0), kept; and GET DATA '00 A5' of one tag. */
    CHECK(urdos_scp81_update_stored((const uint8_t *)"\x86\x07\x00\x01\x25\x03\x00\x00\x50\x8B\x05\x25\x03\x00\x00\x03", 16u,
                                    (const uint8_t *)"\x86\x00\x8A\x07\x00\x02\x25\x03\x00\x00\x01", 11u, buf, sizeof(buf), &buf_len));
    CHECK(buf_len == 16u && memcmp(buf, "\x8B\x05\x25\x03\x00\x00\x03\x8A\x07\x00\x02\x25\x03\x00\x00\x01", 16u) == 0);
    CHECK(!urdos_scp81_update_stored((const uint8_t *)"\x86", 1u, (const uint8_t *)"", 0u, buf, sizeof(buf), &buf_len));
    CHECK(!urdos_scp81_update_stored((const uint8_t *)"\x8B\x05\x25\x03\x00\x00\x03", 7u, (const uint8_t *)"\x86\x07", 2u, buf, sizeof(buf), &buf_len));
    CHECK(!urdos_scp81_update_stored((const uint8_t *)"\x8B\x05\x25\x03\x00\x00\x03", 7u, (const uint8_t *)"", 0u, buf, 3u, &buf_len));
    CHECK(urdos_scp81_get_one(0xA5u, &perso[6], (uint16_t)(n - 6u), 0x85u, buf, sizeof(buf), &buf_len));
    CHECK(buf_len == 14u && memcmp(buf, "\xA5\x0C\x85\x0A\x06PSKID1\x02\x40\x01", 14u) == 0);
    CHECK(urdos_scp81_get_one(0xA5u, &perso[6], (uint16_t)(n - 6u), 0x89u, buf, sizeof(buf), &buf_len) && buf_len == 2u + 2u + 0x77u
          && buf[1] == 0x79u && buf[2] == 0x89u);
    CHECK(!urdos_scp81_get_one(0xA5u, &perso[6], (uint16_t)(n - 6u), 0x86u, buf, sizeof(buf), &buf_len));
    CHECK(!urdos_scp81_get_one(0xA5u, &perso[6], (uint16_t)(n - 6u), 0x85u, buf, 10u, &buf_len));
}

/* ---- the session on the scripted terminal ---- */

/* Annex A.1: the first request, a string of the RAS for the MNO-SD, its response, the final response. */
static void test_nominal(void)
{
    char second[96];
    uint8_t aid[16];
    char aid_text[48];
    urdos_rfm instance;

    session_fresh();
    store_mno_sd_5(0u, "");
    plan(RAS_HEAD_200 "X-Admin-Next-URI: /gsma/adminagent?cmd=2\r\n" RAM_TYPE, "AA07 2205 80CA006600");
    plan(RAS_END, NULL);
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    CHECK(urdos_scp81_active(&card));
    (void)scp81_rig_run(400u, idle);
    CHECK(idle());
    CHECK_EQ_U(card.scp81.ended, URDOS_SCP81_END_DONE);
    CHECK_EQ_U(ras.count, 2u);
    /* The objects of '84' as the OPEN CHANNEL's, the PSK TLS session with the domain's identity and key. */
    CHECK(srig.opens == 1u && srig.open_len == 37u && srig.port == 8001u && srig.address_len == 5u && srig.address[0] == 0x21u);
    CHECK(plain.begun == 1u && plain.identity_len == 6u && memcmp(plain.identity, "PSKID1", 6u) == 0 && plain.key_len == 32u);
    CHECK(ras.count >= 1u && ras.request_lens[0] == strlen(FIRST_POST) && strcmp(ras.requests[0], FIRST_POST) == 0);
    CHECK(request_has(1u, "POST /gsma/adminagent?cmd=2 HTTP/1.1\r\nHost: localhost\r\n"));
    CHECK(request_has(1u, "Content-Type: application/vnd.globalplatform.card-content-mgt-response;version=1.0\r\n"));
    CHECK(request_has(1u, "X-Admin-Script-Status: ok\r\n"));
    /* The response string: 'AB' L '80 01 01' and the R-APDU of GET DATA '66' with its status '90 00'. */
    if (ras.count >= 2u) {
        size_t len = ras.request_lens[1];
        const uint8_t *r = (const uint8_t *)ras.requests[1];
        const char *end = strstr(ras.requests[1], "\r\n\r\n");
        size_t at = (end != NULL) ? (size_t)(end - ras.requests[1]) + 4u : 0u;

        CHECK(at != 0u && len > at + 7u && r[at] == 0xABu && r[at + 2u] == 0x80u && r[at + 4u] == 0x01u && r[at + 5u] == 0x23u
              && r[len - 2u] == 0x90u && r[len - 1u] == 0x00u);
    }
    CHECK(srig.closes == 1u && srig.channel == 0u && plain.ends >= 1u);
    CHECK(card.scp81.sessions == 1u && card.scp81.strings == 1u && card.scp81.requests == 2u);
    /* The trigger as the secured data of a packet to the MNO-SD's TAR (core/src/rfm.c): taken, nothing in the response. */
    {
        urdos_rfm_receiver r;
        uint8_t answer[64];
        uint16_t answer_len = 0xFFFFu;

        memset(&ras, 0, sizeof(ras));
        plan(RAS_END, NULL);
        CHECK(urdos_rfm_domain_receiver_find(card.fs, (const uint8_t *)"\xB2\x01\x00", &r));
        test_work_begins();
        r.base.process(&r.base, &card, (const uint8_t *)"\x81\x00", 2u, answer, sizeof(answer), &answer_len);
        test_work_ends();
        CHECK_EQ_U(answer_len, 0u);
        CHECK(urdos_scp81_active(&card));
        (void)scp81_rig_run(400u, idle);
        CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && ras.count == 1u);
        /* A trigger the card refuses: '6A 80' in the response. */
        answer_len = 0xFFFFu;
        test_work_begins();
        r.base.process(&r.base, &card, (const uint8_t *)"\x81\x01\x00", 3u, answer, sizeof(answer), &answer_len);
        test_work_ends();
        CHECK(answer_len == 2u && answer[0] == 0x6Au && answer[1] == 0x80u);
        CHECK(!urdos_scp81_active(&card));
    }
    /* A targeted application: unknown, an RFM instance with the ETSI content type, the MNO-SD by its own AID. */
    session_fresh();
    store_mno_sd_5(0u, "");
    CHECK(urdos_rfm_read(card.fs, 0u, &instance));
    memcpy(aid, instance.aid, instance.aid_len);
    aid_text[urdos_scp81_aid_text(aid, instance.aid_len, aid_text, sizeof(aid_text) - 1u)] = '\0';
    plan(RAS_HEAD_200 "X-Admin-Next-URI: /2\r\n" RAM_TYPE "X-Admin-Targeted-Application: //aid/A000000099/0001\r\n", "AA07 2205 80CA006600");
    (void)snprintf(second, sizeof(second), "X-Admin-Targeted-Application: %s\r\n", aid_text);
    {
        char head[400];

        (void)snprintf(head, sizeof(head), RAS_HEAD_200 "X-Admin-Next-URI: /3\r\n" ETSI_TYPE "%s", second);
        plan(head, "AA09 2207 00A4000C023F00");
        (void)snprintf(head, sizeof(head), RAS_HEAD_200 "X-Admin-Next-URI: /4\r\n" RAM_TYPE "%s", second);
        plan(head, "AA07 2205 80CA006600");
    }
    plan(RAS_END, NULL);
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(600u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && ras.count == 4u);
    CHECK(request_has(1u, "X-Admin-Script-Status: unknown-application\r\n\r\n"));
    CHECK(ras.count < 2u || strstr(ras.requests[1], "Content-") == NULL);
    CHECK(request_has(2u, "Content-Type: application/vnd.etsi.scp.response-data;version=1.0\r\nContent-Length: 9\r\nX-Admin-Script-Status: ok\r\n\r\n"
                          "\xAB\x07\x80\x01\x01\x23\x02\x90"));
    CHECK(request_has(3u, "X-Admin-Script-Status: not-a-security-domain\r\n\r\n"));
    /* A string with no next URI: processed, nothing returned, the session closed (clause 3.4.2). */
    session_fresh();
    store_mno_sd_5(0u, "");
    plan(RAS_HEAD_200 RAM_TYPE, "AA07 2205 80CA006600");
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && ras.count == 1u && card.scp81.strings == 1u && srig.closes == 1u);
    /*
     * A151: a terminal whose Channel status and Channel data length objects are one octet longer than clauses
     * 8.56 and 8.54 define (TS 102 223 v18.3 clause 6.10.8: the extra information ignored): the same session.
     */
    session_fresh();
    store_mno_sd_5(0u, "");
    srig.longer = true;
    plan(RAS_HEAD_200 "X-Admin-Next-URI: /gsma/adminagent?cmd=2\r\n" RAM_TYPE, "AA07 2205 80CA006600");
    plan(RAS_END, NULL);
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && ras.count == 2u && card.scp81.requests == 2u);
    CHECK(request_has(1u, "X-Admin-Script-Status: ok\r\n"));
    /* Its Data available's Channel data length read to its one octet: the card asks what it was told. */
    CHECK(srig.asked_checked != 0u);
    CHECK_EQ_U(srig.asked_off, 0u);
    srig.longer = false;
}

/*
 * SCP81 opened for the ISD-R's record on the platform's file system: the domain octet
 * with b8 (urdos/scp81.h), the PSK asked under it, the string's commands run as the
 * ISD-R's (GET DATA 'CF' answers the ISD-R's diversification data, its AID's last two
 * octets and the EID's last eight), and a RFM string refused (the ISD-R has no files).
 */
/*
 * A script whose answers pass the response string's room (URDOS_SCP81_RESPONSE_MAX) over HTTP: the body of the
 * POST is the complete response string (GP Amendment B v1.2 clause 3.4.1, "A body with the complete response
 * string ... Expanded Remote response structure format as defined in [102 226]"), cut as TS 102 226 v19 clause
 * 5.2.1.1 says: the R-APDU that did not fit with '62 F1', the processing terminated (read by tests/ram_long.h).
 */
static void test_long_response(void)
{
    char script[600];
    size_t at;
    unsigned i;

    session_fresh();
    store_mno_sd_5(0u, "");
    at = (size_t)snprintf(script, sizeof(script), "AA81D2");
    for (i = 0u; i < 30u; i++) {
        at += (size_t)snprintf(&script[at], sizeof(script) - at, "2205 80CA006600");
    }
    plan(RAS_HEAD_200 "X-Admin-Next-URI: /2\r\n" RAM_TYPE, script);
    plan(RAS_END, NULL);
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(1500u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && ras.count == 2u);
    if (ras.count >= 2u) {
        const char *end = strstr(ras.requests[1], "\r\n\r\n");
        size_t head = (end != NULL) ? (size_t)(end - ras.requests[1]) + 4u : 0u;
        size_t len = ras.request_lens[1] - head;
        ram_long r = ram_long_read((const uint8_t *)&ras.requests[1][head], len);
        char length[40];

        (void)snprintf(length, sizeof(length), "Content-Length: %u\r\n", (unsigned)len);
        CHECK(head != 0u && request_has(1u, "X-Admin-Script-Status: ok\r\n") && request_has(1u, length));
        CHECK(len <= URDOS_SCP81_RESPONSE_MAX && len + 9u >= URDOS_SCP81_RESPONSE_MAX);
        CHECK(r.reads && r.executed == TEST_MNO_SD_GD66_WHOLE + 1u && r.r_apdus == TEST_MNO_SD_GD66_WHOLE + 1u &&
              r.ok == TEST_MNO_SD_GD66_WHOLE && r.last_sw == 0x62F1u && r.last_data > 0u && r.last_data < TEST_MNO_SD_GD66_LEN);
    }
}

static void test_scp81_isdr(void)
{
    /* 'CF' '0A', then '01 00' (A0000005591010FFFFFFFF89000001 00) and the last eight octets of TEST_EID. */
    static const uint8_t kdd[] = { 0xCFu, 0x0Au, 0x01u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x47u };
    uint8_t index = 0u;
    bool seen = false;
    size_t i;

    session_fresh_with(TEST_IMAGE_RFM, true);
    CHECK(card.platform != NULL);
    if (card.platform == NULL) {
        return;
    }
    test_work_begins();
    if (&card.platform->tx != urdos_card_tx(&card)) {
        CHECK(urdos_tx_begin(&card.platform->tx));
    }
    CHECK_EQ_U(urdos_sd_isdr_make(&card.platform->fs, &index), URDOS_FS_OK);
    if (&card.platform->tx != urdos_card_tx(&card)) {
        CHECK(urdos_tx_commit(&card.platform->tx));
    }
    test_work_ends();
    store_mno_sd_5(5u, "");
    plan(RAS_HEAD_200 "X-Admin-Next-URI: /gsma/adminagent?cmd=2\r\n" RAM_TYPE, "AA07 2205 80CA00CF00");
    plan(RAS_END, NULL);
    CHECK_EQ_U(urdos_scp81_trigger_on(&card, true, index, (const uint8_t *)"\x81\x00", 2u), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && ras.count == 2u);
    CHECK_EQ_U(st.key_domain, (unsigned)(URDOS_SCP81_DOMAIN_PLATFORM | index));
    CHECK(request_has(1u, "X-Admin-Script-Status: ok\r\n"));
    for (i = 0u; ras.count >= 2u && i + sizeof(kdd) <= ras.request_lens[1] && !seen; i++) {
        seen = memcmp(&ras.requests[1][i], kdd, sizeof(kdd)) == 0;
    }
    CHECK(seen);
    /* The trigger as the secured data of a packet to the ISD-R's TAR '00 00 01' (core/src/sd_isdr.c): the session the ISD-R's. */
    {
        urdos_rfm_receiver r;
        uint8_t answer[16];
        uint16_t answer_len = 0xFFFFu;

        memset(&ras, 0, sizeof(ras));
        plan(RAS_END, NULL);
        st.key_domain = 0u;
        CHECK(urdos_sd_isdr_receiver_find(&card, (const uint8_t *)"\x00\x00\x01", &r));
        test_work_begins();
        r.base.process(&r.base, &card, (const uint8_t *)"\x81\x00", 2u, answer, sizeof(answer), &answer_len);
        test_work_ends();
        CHECK_EQ_U(answer_len, 0u);
        CHECK(urdos_scp81_active(&card));
        (void)scp81_rig_run(400u, idle);
        CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && ras.count == 1u);
        CHECK_EQ_U(st.key_domain, (unsigned)(URDOS_SCP81_DOMAIN_PLATFORM | index));
    }
    /* A second session, an RFM string: the platform's domain has no files, 'unknown-application'. */
    session_fresh_with(TEST_IMAGE_RFM, true);
    store_mno_sd_5(0u, "");
    plan(RAS_HEAD_200 "X-Admin-Next-URI: /2\r\n" ETSI_TYPE, "AA09 2207 00A4000C023F00");
    plan(RAS_END, NULL);
    test_work_begins();
    if (&card.platform->tx != urdos_card_tx(&card)) {
        CHECK(urdos_tx_begin(&card.platform->tx));
    }
    CHECK_EQ_U(urdos_sd_isdr_make(&card.platform->fs, &index), URDOS_FS_OK);
    if (&card.platform->tx != urdos_card_tx(&card)) {
        CHECK(urdos_tx_commit(&card.platform->tx));
    }
    test_work_ends();
    store_mno_sd_5(5u, "");
    CHECK_EQ_U(urdos_scp81_trigger_on(&card, true, index, (const uint8_t *)"\x81\x00", 2u), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, idle);
    CHECK(idle() && ras.count == 2u);
    CHECK(request_has(1u, "X-Admin-Script-Status: unknown-application\r\n"));
    /*
     * The profile's MNO-SD (domain 0) completes no parameter of the ISD-R's: with its own empty and domain 0's whole, the
     * ISD-R's trigger has no '85' ('MISSING'), where a profile's domain would have taken domain 0's.
     */
    session_fresh_with(TEST_IMAGE_RFM, true);
    test_work_begins();
    if (&card.platform->tx != urdos_card_tx(&card)) {
        CHECK(urdos_tx_begin(&card.platform->tx));
    }
    CHECK_EQ_U(urdos_sd_isdr_make(&card.platform->fs, &index), URDOS_FS_OK);
    if (&card.platform->tx != urdos_card_tx(&card)) {
        CHECK(urdos_tx_commit(&card.platform->tx));
    }
    test_work_ends();
    store_mno_sd_5(0u, "");
    CHECK_EQ_U(urdos_scp81_trigger_on(&card, true, index, (const uint8_t *)"\x81\x00", 2u), URDOS_SCP81_MISSING);
    CHECK(!urdos_scp81_active(&card));
    /* b8 cannot carry an index of 128 or more: refused, nothing started. */
    CHECK_EQ_U(urdos_scp81_trigger_on(&card, true, 0x80u, (const uint8_t *)"\x81\x00", 2u), URDOS_SCP81_NO_SCP81);
}

/* The retry policies: the RAS IP Retry Policy before the first request, the Session Retry Policy after it. */
static void test_retries(void)
{
    /* Session retry 1 after 5 s, RAS IP retry 2 after 10 s; every OPEN CHANNEL refused. */
    session_fresh();
    store_mno_sd_5(0u, "86 07 0001 25030000 50 8A 07 0002 25030000 01");
    srig.refuse_opens = 100u;
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(800u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_RETRIES);
    /* 1 + 2 tries of the address, twice (the session's first attempt and its one retry). */
    CHECK_EQ_U(srig.opens, 6u);
    CHECK_EQ_U(srig.timer_starts[7], 5u);
    CHECK(srig.timer_value[7] == 5u || srig.timer_value[7] == 10u);
    CHECK_EQ_U(ras.count, 0u);
    /* No retry parameters (Table 3-22: "No Retry"): one OPEN CHANNEL, then the end. */
    session_fresh();
    store_mno_sd_5(0u, "");
    srig.refuse_opens = 100u;
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_RETRIES && srig.opens == 1u && srig.timer_starts[7] == 0u);
    /* A breakdown after the first request: the session resumes with "X-Admin-Resume: true" and no responses. */
    session_fresh();
    store_mno_sd_5(0u, "86 07 0001 25030000 50");
    plan(RAS_HEAD_200 "X-Admin-Next-URI: /2\r\n" RAM_TYPE, "AA07 2205 80CA006600");
    plan(RAS_END, NULL);
    /* The first request takes two SEND DATA (206 octets): the link drops once it is whole at the RAS. */
    srig.drop_after = 2u;
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(800u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE);
    CHECK_EQ_U(srig.opens, 2u);
    CHECK_EQ_U(ras.count, 2u);
    CHECK(request_has(1u, "POST /gsma/adminagent HTTP/1.1\r\n"));
    CHECK(request_has(1u, "X-Admin-Resume: true\r\n\r\n"));
    CHECK(ras.count < 2u || strstr(ras.requests[1], "Script-Status") == NULL);
    /* A breakdown after a complete string with a next URI: the resumption goes to that URI. */
    session_fresh();
    store_mno_sd_5(0u, "86 07 0001 25030000 50");
    plan(RAS_HEAD_200 "X-Admin-Next-URI: /second\r\n" RAM_TYPE, "AA07 2205 80CA006600");
    plan(RAS_END, NULL);
    /* The link drops in the middle of the second request (its third SEND DATA). */
    srig.drop_after = 3u;
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(800u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE);
    CHECK(request_has(1u, "POST /second HTTP/1.1\r\n") && request_has(1u, "X-Admin-Resume: true\r\n"));
    /* The RAS unresponsive: the Inactivity Timeout (30 s) ends the dialog, the Session Retry Policy tries once more. */
    session_fresh();
    store_mno_sd_5(0u, "86 07 0001 25030000 50 8B 05 25030000 03");
    srig.silent = true;
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(800u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_RETRIES);
    CHECK_EQ_U(srig.opens, 2u);
    CHECK(srig.timer_starts[8] == 2u && srig.timer_value[8] == 30u);
}

/* A test SCWS for the seam of clauses 3.2 and 3.4.3 (A117): what it was handed. */
static struct {
    unsigned takes;
    size_t body_len;
    uint8_t body0;
} scws;

static bool scws_take(struct urdos_card *c, const urdos_scp81_response *response, const uint8_t *body, size_t body_len)
{
    (void)c;
    (void)response;
    scws.takes++;
    scws.body_len = body_len;
    scws.body0 = (body_len != 0u) ? body[0] : 0u;
    return true;
}

static const urdos_scp81_scws_ops test_scws = { scws_take };

/*
 * The SCWS seam: with the stand-in a response of another protocol closes the session and no
 * report goes out; with an SCWS the response is its, the dialog goes on to the next URI, and
 * the Retry report failure of '86' is handed over when the Session Retry Policy is exhausted.
 */
static void test_scws_seam(void)
{
    CHECK(urdos_scp81_scws == &urdos_scp81_scws_none);
    memset(&scws, 0, sizeof(scws));
    /* The stand-in: a retry policy with a report of 3 octets, every OPEN CHANNEL refused: the end, no report. */
    session_fresh();
    store_mno_sd_5(0u, "86 0A 0000 25030000 05 010203");
    srig.refuse_opens = 100u;
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_RETRIES && srig.of_type[0x13] == 0u);
    urdos_scp81_scws = &test_scws;
    /*
     * An SCWS: the same. The session makes the report itself (finish()), and '01 02 03' is no
     * Retry failure report SMS-MO TLV of OMA SCWS V1.2.1 clause 14.3.2.9.7: no SEND SHORT MESSAGE.
     */
    session_fresh();
    store_mno_sd_5(0u, "86 0A 0000 25030000 05 010203");
    srig.refuse_opens = 100u;
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_RETRIES && srig.of_type[0x13] == 0u);
    CHECK(!card.scp81.report_pending && card.scp81.reports == 0u);
    /* A response of the SCWS administration protocol: the SCWS's, the dialog on to /2, its end there. */
    session_fresh();
    store_mno_sd_5(0u, "");
    plan("HTTP/1.1 200 OK\r\nX-Admin-Protocol: oma-scws-admin/1.0\r\nX-Admin-Next-URI: /2\r\nContent-Type: text/plain\r\n", "616263");
    plan(RAS_END, NULL);
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(800u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && scws.takes == 1u && scws.body_len == 3u && scws.body0 == 0x61u);
    CHECK(card.scp81.strings == 0u && ras.count == 2u && request_has(1u, "POST /2 HTTP/1.1\r\n"));
    urdos_scp81_scws = &urdos_scp81_scws_none;
}

/* A failure of the TLS session: the end, with no retry (clause 3.3.1.1); an HTTP error and inconsistent headers. */
/* A response of the program whose body is text (an HTTP command for the SCWS). */
static void plan_text(const char *head, const char *body)
{
    char *buf = ras.responses[ras.planned];
    int len = snprintf(buf, sizeof(ras.responses[0]), "%sContent-Length: %u\r\n\r\n%s", head, (unsigned)strlen(body), body);

    ras.response_lens[ras.planned] = (size_t)len;
    ras.planned++;
}

#define SCWS_HEAD_200 "HTTP/1.1 200 OK\r\nX-Admin-Protocol: oma-scws-remote-admin/1.1.1\r\n"
#define SCWS_END "HTTP/1.1 204 No Content\r\nX-Admin-Protocol: oma-scws-remote-admin/1.1.1\r\n"
#define SCWS_REQUEST_TYPE "Content-Type: application/vnd.oma-scws-http-request\r\n"

/*
 * A117: an SCWS administration session over the domain's SCP81 session (OMA SCWS V1.2.1 clause 14.3.2.1): the agent's
 * first POST, clause 14.3.2.7.2's EXAMPLE 1 (a PUT) forwarded to the SCWS of the enabled profile, its response posted
 * back with the SCWS content type, a GET and an admin-body without a next URI to the same URI, the end.
 */
static void test_scws_session(void)
{
    urdos_scws s;
    urdos_scws_store store;
    uint8_t page[64];
    size_t n = 0u;
    bool type_ok = false;

    session_fresh();
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
    scp81_rig_reset();
    store_mno_sd_5(0u, "");
    plan_text(SCWS_HEAD_200 "X-Admin-Next-URI: /gsma/adminagent?cmd=2\r\n" SCWS_REQUEST_TYPE,
              "PUT /index.xhtml HTTP/1.1\r\nHost: anything\r\nContent-Type: text/html\r\nContent-Length: 18\r\n\r\n<html>Hello</html>");
    plan_text(SCWS_HEAD_200 SCWS_REQUEST_TYPE, "GET /index.xhtml HTTP/1.1\r\nHost: anything\r\n\r\n");
    plan_text(SCWS_HEAD_200 SCWS_REQUEST_TYPE,
              "POST /SCWS/admin HTTP/1.1\r\nHost: anything\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 8\r\n\r\ncmd=sett");
    plan(SCWS_END, NULL);
    {
        uint8_t m[2] = { 0x81u, 0x00u };
        CHECK_EQ_U(urdos_scp81_trigger_scws(&card, 0u, m, 2u), URDOS_SCP81_TAKEN);
    }
    (void)scp81_rig_run(600u, idle);
    CHECK(idle());
    CHECK_EQ_U(card.scp81.ended, URDOS_SCP81_END_DONE);
    CHECK_EQ_U(ras.count, 4u);
    /* The SCWS trigger's session ran on the agent's TLS operations, given the session's layer. */
    CHECK_EQ_U(scws_begins, 1u);
    CHECK(scws_layer_given);
    CHECK(request_has(0u, "X-Admin-Protocol: oma-scws-admin-agent/1.1.1\r\n"));
    CHECK(ras.count >= 1u && strstr(ras.requests[0], "Content-Type") == NULL && strstr(ras.requests[0], "X-Admin-Script-Status") == NULL);
    CHECK(request_has(1u, "POST /gsma/adminagent?cmd=2 HTTP/1.1\r\n"));
    CHECK(request_has(1u, "Content-Type: application/vnd.oma-scws-http-response\r\n"));
    CHECK(request_has(1u, "\r\n\r\nHTTP/1.1 201 Created\r\n"));
    /* No next URI with the GET: the last URI again (clause 14.3.2.6.1); the page in the body. */
    CHECK(request_has(2u, "POST /gsma/adminagent?cmd=2 HTTP/1.1\r\n"));
    CHECK(request_has(2u, "HTTP/1.1 200 OK\r\n"));
    CHECK(request_has(2u, "\r\n\r\n<html>Hello</html>"));
    CHECK(request_has(3u, "HTTP/1.1 403 Forbidden\r\n"));
    CHECK(request_has(3u, "Pragma: cmd=0\r\n"));
    CHECK(request_has(3u, "0001 command not supported: sett"));
    /* The page is in the enabled profile's SCWS, owned by the session's domain. */
    test_work_begins();
    CHECK(urdos_scws_card(&card, &s, &store));
    CHECK(urdos_scws_resource_body(&s, "/index.xhtml", 12u, "text/html", page, sizeof(page), &n, &type_ok) && type_ok && n == 18u &&
          memcmp(page, "<html>Hello</html>", 18u) == 0);
    test_work_ends();
    /* A body of another content type in an SCWS session ends it (clause 14.3.2.7.1). */
    memset(&ras, 0, sizeof(ras));
    plan(SCWS_HEAD_200 RAM_TYPE, "AA07 2205 80CA006600");
    {
        uint8_t m[2] = { 0x81u, 0x00u };
        CHECK_EQ_U(urdos_scp81_trigger_scws(&card, 0u, m, 2u), URDOS_SCP81_TAKEN);
    }
    (void)scp81_rig_run(600u, idle);
    CHECK_EQ_U(card.scp81.ended, URDOS_SCP81_END_HTTP);
    CHECK_EQ_U(ras.count, 1u);
    /* The next session that Amendment B's trigger starts is Amendment B's, its protocol and its TLS. */
    CHECK(card.scp81.scws_agent);
    memset(&ras, 0, sizeof(ras));
    plan(RAS_END, NULL);
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    CHECK(!card.scp81.scws && !card.scp81.scws_agent);
    (void)scp81_rig_run(600u, idle);
    CHECK_EQ_U(card.scp81.ended, URDOS_SCP81_END_DONE);
    CHECK_EQ_U(scws_begins, 2u);
    CHECK(request_has(0u, "X-Admin-Protocol: globalplatform-remote-admin/1.0\r\n"));
}

/* ---- the failure report SMS-MO (OMA SCWS V1.2.1 clauses 14.3.2.8, 14.3.2.9.7, 14.3.2.9.8, 14.3.2.9.14) ---- */

static bool settled(void)
{
    return idle() && !card.scp81.report_pending && !card.scp81.report_sending;
}

/* The report in the last SEND SHORT MESSAGE (the '88' TLV after the Command Packet's header) and the SMS-SUBMIT's TP-DA. */
static const uint8_t *sms_report(size_t *len, const uint8_t **tpdu)
{
    size_t at = 0u;

    while (at + 2u <= srig.sms_len) {
        uint8_t tag = srig.sms[at];
        size_t l = srig.sms[at + 1u];
        size_t h = 2u;

        if (l == 0x81u && at + 3u <= srig.sms_len) {
            l = srig.sms[at + 2u];
            h = 3u;
        }
        if (at + h + l > srig.sms_len) {
            return NULL;
        }
        if (tag == 0x8Bu && l >= 4u) {
            const uint8_t *t = &srig.sms[at + h];
            size_t off = 24u + 2u + ((size_t)t[2] + 1u) / 2u;

            if (off > l) {
                return NULL;
            }
            *tpdu = t;
            *len = l - off;
            return &t[off];
        }
        at += h + l;
    }
    return NULL;
}

/* '86': no retry (counter 0), no delay, and '87' with TP-DA 1234 (international); or a bare '87'; or no '87'. */
#define RETRY_REPORT_DA "86 0F 0000 2503000000 87 06 8D 04 04 91 21 43"
#define RETRY_REPORT_BARE "86 09 0000 2503000000 87 00"
#define RETRY_ONE_REPORT "86 09 0001 2503000000 87 00"
#define RETRY_ONE_NO_REPORT "86 07 0001 2503000000"
#define SCWS_404 "HTTP/1.1 404 Not Found\r\nX-Admin-Protocol: oma-scws-remote-admin/1.1.1\r\n"
#define SCWS_503 "HTTP/1.1 503 Service Unavailable\r\nX-Admin-Protocol: oma-scws-remote-admin/1.1.1\r\n"

static urdos_scp81_origin test_origin(void)
{
    urdos_scp81_origin o;

    memset(&o, 0, sizeof o);
    o.known = true;
    o.oa_len = 4u;
    memcpy(o.oa, "\x04\x81\x89\x67", 4u);
    o.pid = 0x7Fu;
    o.dcs = 0xF6u;
    o.sc_len = 3u;
    memcpy(o.sc, "\x81\x99\xF9", 3u);
    memcpy(o.tar, "\xB0\x00\x10", 3u);
    return o;
}

static unsigned trigger_scws_from(const urdos_scp81_origin *o)
{
    uint8_t m[2] = { 0x81u, 0x00u };

    return (unsigned)urdos_scp81_trigger_scws_from(&card, 0u, m, 2u, o);
}

static void test_failure_report(void)
{
    const uint8_t *r;
    const uint8_t *t = NULL;
    size_t n = 0u;
    urdos_scp81_origin o = test_origin();

    /* Amendment B's session, every OPEN CHANNEL refused '3A 00': the retries exhausted, error '01' with the Result. */
    session_fresh();
    store_mno_sd_5(0u, RETRY_REPORT_DA);
    srig.refuse_opens = 100u;
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, settled);
    CHECK(settled() && card.scp81.ended == URDOS_SCP81_END_RETRIES);
    CHECK_EQ_U(srig.of_type[0x13], 1u);
    CHECK_EQ_U(card.scp81.reports, 1u);
    CHECK_EQ_U(srig.sms_destination, 0x83u);
    CHECK(srig.sms_len >= 2u && srig.sms[0] == 0x85u && srig.sms[1] == 0x00u);
    r = sms_report(&n, &t);
    CHECK(r != NULL && n == 9u + 2u + 16u);
    if (r != NULL && n >= 11u) {
        CHECK(memcmp(r, "\x88\x19\x01\x8E\x04\x83\x02\x3A\x00\x8C\x10", 11u) == 0);
        CHECK(memcmp(&r[11], "/gsma/adminagent", 16u) == 0);
        /* SMS-SUBMIT to the '8D' address, PID '00' and DCS '04' (nothing known of the trigger), TAR '000000'. */
        CHECK(t[0] == 0x41u && memcmp(&t[2], "\x04\x91\x21\x43", 4u) == 0 && t[6] == 0x00u && t[7] == 0x04u);
        CHECK(t[8] == 19u + n && memcmp(&t[9], "\x02\x70\x00", 3u) == 0 && t[14] == 0x0Du && memcmp(&t[19], "\x00\x00\x00", 3u) == 0);
    }
    /* The link drops once the first request is whole at the RAS, no retry left: error '03' with the event's Channel status. */
    session_fresh();
    store_mno_sd_5(0u, RETRY_REPORT_DA);
    plan(RAS_HEAD_200 "X-Admin-Next-URI: /2\r\n" RAM_TYPE, "AA07 2205 80CA006600");
    srig.drop_after = 2u;
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(800u, settled);
    CHECK(settled() && card.scp81.ended == URDOS_SCP81_END_RETRIES && srig.opens == 1u && srig.of_type[0x13] == 1u);
    r = sms_report(&n, &t);
    CHECK(r != NULL && n >= 9u && memcmp(r, "\x88\x19\x03\x8E\x04\xB8\x02\x01\x05", 9u) == 0);
    /* The SCWS's session with its trigger's origin, TLS fails: error '02', no context; TP-DA, PID, DCS, SC and TAR the trigger's. */
    session_fresh();
    store_mno_sd_5(0u, RETRY_REPORT_BARE);
    plain.fail = true;
    CHECK_EQ_U(trigger_scws_from(&o), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, settled);
    CHECK(settled() && card.scp81.ended == URDOS_SCP81_END_SECURITY && srig.of_type[0x13] == 1u);
    CHECK(srig.sms_len >= 7u && memcmp(srig.sms, "\x85\x00\x86\x03\x81\x99\xF9", 7u) == 0);
    r = sms_report(&n, &t);
    CHECK(r != NULL && n == 3u + 2u + 16u);
    if (r != NULL && n >= 4u) {
        CHECK(memcmp(r, "\x88\x13\x02\x8C\x10", 5u) == 0);
        CHECK(memcmp(&t[2], "\x04\x81\x89\x67", 4u) == 0 && t[6] == 0x7Fu && t[7] == 0xF6u && memcmp(&t[19], "\xB0\x00\x10", 3u) == 0);
    }
    /* A 404 in the SCWS's session: fatal (Figure 4), error '04' with "404", one request. */
    session_fresh();
    store_mno_sd_5(0u, RETRY_ONE_REPORT);
    plan(SCWS_404, NULL);
    CHECK_EQ_U(trigger_scws_from(&o), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, settled);
    CHECK(settled() && card.scp81.ended == URDOS_SCP81_END_HTTP && ras.count == 1u && srig.of_type[0x13] == 1u);
    r = sms_report(&n, &t);
    CHECK(r != NULL && n >= 8u && memcmp(r, "\x88\x18\x04\x8E\x03" "404", 8u) == 0);
    /* A 503 in the SCWS's session: closed and retried, resumed (clause 14.3.2.8); a second 503 exhausts the policy: '04' "503". */
    session_fresh();
    store_mno_sd_5(0u, RETRY_ONE_REPORT);
    plan(SCWS_503, NULL);
    plan(SCWS_503, NULL);
    CHECK_EQ_U(trigger_scws_from(&o), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(800u, settled);
    CHECK(settled() && card.scp81.ended == URDOS_SCP81_END_RETRIES && ras.count == 2u && srig.opens == 2u);
    CHECK(request_has(1u, "X-Admin-Resume: true\r\n"));
    r = sms_report(&n, &t);
    CHECK(r != NULL && n >= 8u && memcmp(r, "\x88\x18\x04\x8E\x03" "503", 8u) == 0);
    /* A 503 then the end: the session done, no report. */
    session_fresh();
    store_mno_sd_5(0u, RETRY_ONE_REPORT);
    plan(SCWS_503, NULL);
    plan(SCWS_END, NULL);
    CHECK_EQ_U(trigger_scws_from(&o), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(800u, settled);
    CHECK(settled() && card.scp81.ended == URDOS_SCP81_END_DONE && ras.count == 2u && srig.of_type[0x13] == 0u);
    /* Amendment B's session keeps clause 3.4.2 for a 503 (D27): closed at once, no retry; its report says "503". */
    session_fresh();
    store_mno_sd_5(0u, RETRY_ONE_REPORT);
    plan("HTTP/1.1 503 Service Unavailable\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n", NULL);
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, settled);
    CHECK(settled() && card.scp81.ended == URDOS_SCP81_END_HTTP && ras.count == 1u && srig.opens == 1u);
    CHECK_EQ_U(srig.of_type[0x13], 0u); /* a bare '87' and nothing known of an Amendment B trigger: no destination */
    /* No '87' in '86': no report. */
    session_fresh();
    store_mno_sd_5(0u, RETRY_ONE_NO_REPORT);
    plan(SCWS_404, NULL);
    CHECK_EQ_U(trigger_scws_from(&o), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, settled);
    CHECK(settled() && card.scp81.ended == URDOS_SCP81_END_HTTP && srig.of_type[0x13] == 0u && card.scp81.reports == 0u);
    /* A terminal without SEND SHORT MESSAGE (TERMINAL PROFILE byte 4 b2): the report dropped. */
    session_fresh();
    card.terminal.profile[3] = (uint8_t)(card.terminal.profile[3] & ~0x02u);
    store_mno_sd_5(0u, RETRY_ONE_REPORT);
    plan(SCWS_404, NULL);
    CHECK_EQ_U(trigger_scws_from(&o), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, settled);
    CHECK(settled() && card.scp81.ended == URDOS_SCP81_END_HTTP && srig.of_type[0x13] == 0u && card.scp81.reports == 0u);
    /* An end with no error noted (the TLS client cannot begin, before any request): '01' with no context. */
    session_fresh();
    store_mno_sd_5(0u, RETRY_REPORT_DA);
    plain.refuse = true;
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, settled);
    CHECK(settled() && card.scp81.ended == URDOS_SCP81_END_RESOURCES && srig.of_type[0x13] == 1u);
    r = sms_report(&n, &t);
    CHECK(r != NULL && n >= 5u && memcmp(r, "\x88\x13\x01\x8C\x10", 5u) == 0);
    /* The origin is the session's: an SCWS session with one reports to it, the next (Amendment B's, a bare '87') has none. */
    session_fresh();
    store_mno_sd_5(0u, RETRY_REPORT_BARE);
    plan(SCWS_404, NULL);
    CHECK_EQ_U(trigger_scws_from(&o), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, settled);
    CHECK(settled() && srig.of_type[0x13] == 1u);
    memset(&ras, 0, sizeof(ras));
    plan("HTTP/1.1 404 Not Found\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n", NULL);
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, settled);
    CHECK(settled() && card.scp81.ended == URDOS_SCP81_END_HTTP && ras.count == 1u && srig.of_type[0x13] == 1u);
    /* A trigger held behind the failing session: the report goes out first, then the held session runs to its end. */
    session_fresh();
    store_mno_sd_5(0u, RETRY_ONE_REPORT);
    plan(SCWS_404, NULL);
    plan(RAS_END, NULL);
    CHECK_EQ_U(trigger_scws_from(&o), URDOS_SCP81_TAKEN);
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(800u, settled);
    CHECK(settled() && card.scp81.sessions == 2u && card.scp81.ended == URDOS_SCP81_END_DONE && ras.count == 2u);
    CHECK(srig.of_type[0x13] == 1u && card.scp81.reports == 1u);
    r = sms_report(&n, &t);
    CHECK(r != NULL && n >= 8u && memcmp(r, "\x88\x18\x04\x8E\x03" "404", 8u) == 0);
}

static void test_failures(void)
{
    session_fresh();
    store_mno_sd_5(0u, "86 07 0003 25030000 50 8A 07 0003 25030000 01");
    plain.fail = true;
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_SECURITY && srig.opens == 1u && srig.closes == 1u && srig.timer_starts[7] == 0u);
    /* "If the Remote Administration Server was not able to process the last HTTP POST request ... shall close". */
    session_fresh();
    store_mno_sd_5(0u, "86 07 0003 25030000 50");
    plan("HTTP/1.1 400 Bad Request\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n", NULL);
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_HTTP && ras.count == 1u && srig.opens == 1u);
    /* No X-Admin-Protocol; a body of another type. */
    session_fresh();
    store_mno_sd_5(0u, "");
    plan("HTTP/1.1 204 No Content\r\n", NULL);
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_HTTP);
    session_fresh();
    store_mno_sd_5(0u, "");
    plan(RAS_HEAD_200 "X-Admin-Next-URI: /2\r\nContent-Type: text/html\r\n", "616263");
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_HTTP && card.scp81.strings == 0u);
    /* A TLS client that cannot begin (the arena): the end, resources. */
    session_fresh();
    store_mno_sd_5(0u, "");
    plain.refuse = true;
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(400u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_RESOURCES);
    /* A trigger while a session runs is held (clause 3.3.1), a third is refused; the held one runs after. */
    session_fresh();
    store_mno_sd_5(0u, "");
    plan(RAS_END, NULL);
    plan(RAS_END, NULL);
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_BUSY);
    (void)scp81_rig_run(800u, idle);
    CHECK(idle() && card.scp81.sessions == 2u && ras.count == 2u && srig.opens == 2u);
    /* A card reset ends the session (clause 3.6). */
    session_fresh();
    store_mno_sd_5(0u, "");
    plan(RAS_END, NULL);
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(3u, NULL);
    CHECK(power_cycle());
    CHECK(!urdos_scp81_active(&card));
}

/* The DNS Resolution of clause 3.10: the servers from the terminal, AAAA then A, the addresses in turn. */
static void test_resolution(void)
{
    session_fresh();
    /* '84' without the Data Destination Address; the domain's DNS Resolution Parameters with the RAS FQDN. */
    store_value(0u, 0u, "84 1E 3507020000030000 02 39020578 470A0947534D4165554943 43 3C03021F41 "
                        "85 0A 06 50534B494431 02 4001 89 09 8A 01 68 8B 01 61 8C 01 2F");
    /* Table 3-19's QNAME: the name of the vectors. */
    st.len[0][1] = (uint16_t)hex_bytes("D6 12 03726173076578616D706C65047465737400", st.value[0][1], sizeof(st.value[0][1]));
    plan(RAS_END, NULL);
    ras.refuse_ipv6 = true;
    srig.dns_servers = 1u;
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(800u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE);
    /* The request for the DNS servers, one UDP channel to 192.0.2.53 port 53, the AAAA and the A queries. */
    CHECK_EQ_U(ras.queries, 2u);
    CHECK_EQ_U(ras.last_qtype, 1u);
    /* The IPv6 address of the AAAA record first (refused by this terminal), then the first IPv4 of the A records. */
    CHECK(ras.opened_len == 5u && memcmp(ras.opened_address, "\x21\xC0\x00\x02\x0A", 5u) == 0 && ras.opened_port == 8001u);
    CHECK(srig.opens == 4u && ras.count == 1u);
    /* The fresh list is the cache of the session's FQDN (RAM). */
    CHECK_EQ_U(card.scp81.p.ras_cache.count, 3u);
    /* A Fallback RAS IP List when the resolution gives nothing: no DNS server from the terminal, none cached. */
    session_fresh();
    store_value(0u, 0u, "84 05 3C03021F41 85 0A 06 50534B494431 02 4001 89 09 8A 01 68 8B 01 61 8C 01 2F");
    st.len[0][1] = (uint16_t)hex_bytes("D6 12 03726173076578616D706C65047465737400 FB 07 3E0521C0000263", st.value[0][1], sizeof(st.value[0][1]));
    plan(RAS_END, NULL);
    srig.dns_servers = 0u;
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(800u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE);
    CHECK(ras.opened_len == 5u && memcmp(ras.opened_address, "\x21\xC0\x00\x02\x63", 5u) == 0);
    /* The RAS IP List Cache first ("Force DNS Resolution" not set): no query. */
    session_fresh();
    store_value(0u, 0u, "84 05 3C03021F41 85 0A 06 50534B494431 02 4001 89 09 8A 01 68 8B 01 61 8C 01 2F");
    st.len[0][1] = (uint16_t)hex_bytes("D6 12 03726173076578616D706C65047465737400 F7 07 3E0521C0000264", st.value[0][1], sizeof(st.value[0][1]));
    plan(RAS_END, NULL);
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(800u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && ras.queries == 0u);
    CHECK(ras.opened_len == 5u && memcmp(ras.opened_address, "\x21\xC0\x00\x02\x64", 5u) == 0);
    /* Forced: the resolution first, though a cache is there. */
    session_fresh();
    store_value(0u, 0u, "84 05 3C03021F41 85 0A 06 50534B494431 02 4001 89 09 8A 01 68 8B 01 61 8C 01 2F");
    st.len[0][1] = (uint16_t)hex_bytes("D0 01 01 D6 12 03726173076578616D706C65047465737400 F7 07 3E0521C0000264", st.value[0][1], sizeof(st.value[0][1]));
    plan(RAS_END, NULL);
    ras.refuse_ipv6 = true;
    CHECK_EQ_U(trigger_hex(0u, "8100"), URDOS_SCP81_TAKEN);
    (void)scp81_rig_run(800u, idle);
    CHECK(idle() && card.scp81.ended == URDOS_SCP81_END_DONE && ras.queries == 2u);
    CHECK(ras.opened_len == 5u && memcmp(ras.opened_address, "\x21\xC0\x00\x02\x0A", 5u) == 0);
}

/*
 * An SMS-PP to the SCWS's TAR 'B2 01 01' (TS 101 220 v19 Annex D) reaches the SCWS through core/src/ota.c,
 * opened with the keys of the domain at that TAR, with what the SMS-MT carried. Domain 4 at 'B2 01 01'
 * with an SCP80 key set 1 (AES, KIc key 1, KID key 2 with an 8-octet CC); the SMS-DELIVER from TP-OA '05
 * 81 21 05 3F' (5 digits), TP-PID '7F', TP-DCS 'F6', through the Service Centre '81 99 F9'.
 */
#define SCWS_SMS_DOMAIN 4u
#define SCWS_SMS_KIC "4B4943204B4943204B4943204B494320"
#define SCWS_SMS_KID "4B494420344B494420344B494420344B"

static void scws_sms_key(uint8_t id, const char *hex)
{
    urdos_sd_key key;

    memset(&key, 0, sizeof(key));
    key.type = URDOS_SD_AES_TYPE;
    key.mac_len = (id == 2u) ? 8u : 0u;
    key.len = (uint8_t)hex_bytes(hex, key.data, sizeof(key.data));
    CHECK_EQ_U(key.len, 16u);
    CHECK_EQ_U(urdos_sd_key_put(card.fs, SCWS_SMS_DOMAIN, 1u, id, &key, NULL), URDOS_FS_OK);
}

static void scws_sms_fresh(void)
{
    urdos_sd sd;

    session_fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS, true);
    test_work_begins();
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = 8u;
    (void)hex_bytes("A000000151000057", sd.aid, sizeof(sd.aid));
    sd.privileges[0] = 0x80u;
    sd.life_cycle = 0x0Fu;
    sd.tar_count = 1u;
    sd.tars[0][0] = 0xB2u;
    sd.tars[0][1] = 0x01u;
    sd.tars[0][2] = 0x01u;
    CHECK_EQ_U(urdos_sd_create(card.fs, SCWS_SMS_DOMAIN, &sd), URDOS_FS_OK);
    scws_sms_key(1u, SCWS_SMS_KIC);
    scws_sms_key(2u, SCWS_SMS_KID);
    test_work_ends();
    CHECK_EQ_U(run_profile(TEST_MAXIMAL_PROFILE) & 0xFF00u, 0x9000u);
}

/*
 * The ENVELOPE (SMS-PP DOWNLOAD) of a Command Packet to 'B2 01 01' with `data` (TS 31.115 v19 clause 4.2): SPI1 '12' (CC,
 * counter higher), SPI2 `spi2`, KIc '00', KID '12', the counter's last octet `counter`; its CC by the domain's KID.
 */
static unsigned scws_sms(uint8_t spi2, uint8_t counter, const uint8_t *data, size_t n, bool with_address)
{
    uint8_t ud[200];
    uint8_t input[200];
    uint8_t key[16];
    uint8_t apdu[260];
    size_t at = 0u;
    size_t i;
    size_t t;
    size_t body;
    uint16_t cpl = (uint16_t)(1u + 21u + n);

    CHECK(n <= 100u);
    ud[at++] = 0x02u;
    ud[at++] = 0x70u;
    ud[at++] = 0x00u;
    ud[at++] = (uint8_t)(cpl >> 8);
    ud[at++] = (uint8_t)cpl;
    ud[at++] = 21u;
    ud[at++] = 0x12u;
    ud[at++] = spi2;
    ud[at++] = 0x00u;
    ud[at++] = 0x12u;
    memcpy(&ud[at], "\xB2\x01\x01", 3u);
    at += 3u;
    memset(&ud[at], 0, 4u);
    at += 4u;
    ud[at++] = counter;
    ud[at++] = 0x00u;
    memcpy(input, &ud[3], 16u);
    memcpy(&input[16], data, n);
    (void)hex_bytes(SCWS_SMS_KID, key, sizeof(key));
    CHECK(urdos_aes_cmac(key, 16u, input, 16u + n, &ud[at], 8u));
    at += 8u;
    memcpy(&ud[at], data, n);
    at += n;
    /* The objects: device identities network to UICC, the Address, the SMS TPDU (an SMS-DELIVER). */
    body = 0u;
    memcpy(&apdu[8], "\x82\x02\x83\x81", 4u);
    body += 4u;
    if (with_address) {
        memcpy(&apdu[8 + body], "\x86\x03\x81\x99\xF9", 5u);
        body += 5u;
    }
    t = 8u + 7u + 1u + at;
    apdu[8 + body++] = 0x8Bu;
    if (t >= 0x80u) {
        apdu[8 + body++] = 0x81u;
    }
    apdu[8 + body++] = (uint8_t)t;
    memcpy(&apdu[8 + body], "\x40\x05\x81\x12\x50\xF3\x7F\xF6", 8u);
    body += 8u;
    memset(&apdu[8 + body], 0x22, 7u);
    body += 7u;
    apdu[8 + body++] = (uint8_t)at;
    memcpy(&apdu[8 + body], ud, at);
    body += at;
    CHECK(body <= 0xFFu && body + 3u <= 0xFFu);
    memcpy(apdu, "\x80\xC2\x00\x00", 4u);
    apdu[5] = 0xD1u;
    if (body >= 0x80u) {
        apdu[6] = 0x81u;
        apdu[7] = (uint8_t)body;
        i = 8u + body;
    } else {
        apdu[6] = (uint8_t)body;
        memmove(&apdu[7], &apdu[8], body);
        i = 7u + body;
    }
    apdu[4] = (uint8_t)(i - 5u);
    return run(apdu, i);
}

static void test_scws_by_sms(void)
{
    static const char request[] = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    const uint8_t trigger[2] = { 0x81u, 0x00u };
    urdos_scp81_origin o;
    const uint8_t *r;
    const uint8_t *t = NULL;
    size_t n = 0u;
    unsigned sw;

    /* The lightweight protocol (clause 14.3.1): the PoR's additional data is the SCWS's HTTP response. */
    scws_sms_fresh();
    sw = scws_sms(0x01u, 1u, (const uint8_t *)request, sizeof(request) - 1u, true);
    CHECK((sw & 0xFF00u) == 0x9F00u || (sw & 0xFF00u) == 0x6100u);
    if ((sw & 0xFF00u) == 0x9F00u || (sw & 0xFF00u) == 0x6100u) {
        char text[32];

        snprintf(text, sizeof(text), "00 C0 00 00 %02X", sw & 0xFFu);
        CHECK_EQ_U(run_hex(text), 0x9000u);
        /* '02 71 00', RPL, RHL '0A', TAR 'B2 01 01', CNTR, PCNTR, status '00', then the HTTP response. */
        CHECK(out_len > 26u && memcmp(out, "\x02\x71\x00", 3u) == 0 && memcmp(&out[6], "\xB2\x01\x01", 3u) == 0 && out[15] == 0x00u);
        CHECK(out_len > 28u && memcmp(&out[16], "HTTP/1.1 ", 9u) == 0);
        /*
         * The SCWS of the enabled profile answered (503 would say it has no store, core/src/scws_agent.c urdos_scws_ota_from):
         * '403' for this request by domain 4, as measured; why it refuses is not looked into here.
         */
        CHECK(out_len > 28u && memcmp(&out[25], "403", 3u) == 0);
    }
    /* What ota.c knew of that SMS-PP: TP-OA, PID, DCS, the Service Centre, the TAR. */
    urdos_ota_scws_origin(&card, &o);
    CHECK(o.known && o.oa_len == 5u && memcmp(o.oa, "\x05\x81\x12\x50\xF3", 5u) == 0 && o.pid == 0x7Fu && o.dcs == 0xF6u);
    CHECK(o.sc_len == 3u && memcmp(o.sc, "\x81\x99\xF9", 3u) == 0 && memcmp(o.tar, "\xB2\x01\x01", 3u) == 0);

    /*
     * The full protocol's trigger by SMS (clause 14.3.2.4.1) for domain 4, its retry policy with a report and no '8D': the
     * TLS fails, error '02', and the report goes to the trigger's TP-OA with its PID, DCS, Service Centre and TAR (clause
     * 14.3.2.9.7), which only the SMS-PP knew.
     */
    scws_sms_fresh();
    store_mno_sd_5(SCWS_SMS_DOMAIN, RETRY_REPORT_BARE);
    plain.fail = true;
    sw = scws_sms(0x00u, 1u, trigger, sizeof(trigger), true);
    CHECK(sw == 0x9000u || (sw & 0xFF00u) == 0x9100u);
    CHECK(card.scp81.step != URDOS_SCP81_IDLE || card.scp81.queued);
    (void)scp81_rig_run(400u, settled);
    CHECK(settled() && card.scp81.ended == URDOS_SCP81_END_SECURITY && srig.of_type[0x13] == 1u);
    CHECK(srig.sms_len >= 7u && memcmp(srig.sms, "\x85\x00\x86\x03\x81\x99\xF9", 7u) == 0);
    r = sms_report(&n, &t);
    CHECK(r != NULL && n >= 3u && r[0] == 0x88u && r[2] == 0x02u);
    if (r != NULL) {
        CHECK(memcmp(&t[2], "\x05\x81\x12\x50\xF3", 5u) == 0 && t[7] == 0x7Fu && t[8] == 0xF6u && memcmp(&t[20], "\xB2\x01\x01", 3u) == 0);
    }
    /* Without the Address object no Service Centre is known. */
    scws_sms_fresh();
    store_mno_sd_5(SCWS_SMS_DOMAIN, RETRY_REPORT_BARE);
    sw = scws_sms(0x00u, 1u, trigger, sizeof(trigger), false);
    CHECK(sw == 0x9000u || (sw & 0xFF00u) == 0x9100u);
    urdos_ota_scws_origin(&card, &o);
    CHECK(o.known && o.sc_len == 0u);
    /* A packet that did not come by SMS-PP: nothing known. */
    card.ota.packet_sms = false;
    urdos_ota_scws_origin(&card, &o);
    CHECK(!o.known && o.oa_len == 0u);
}

void test_scp81(void)
{
    const urdos_scp81_store *store = urdos_scp81_stored;
    const urdos_scp81_tls_ops *tls = urdos_scp81_tls;
    const urdos_scp81_tls_ops *tls_scws = urdos_scp81_tls_scws;
    const urdos_toolkit_application *const *apps = urdos_toolkit_applications;

    scp81_tables();
    test_http();
    test_dns();
    test_values();
    test_parameters();
    test_nominal();
    test_long_response();
    test_retries();
    test_failures();
    test_scws_seam();
    test_scws_session();
    test_failure_report();
    test_scws_by_sms();
    test_resolution();
    test_scp81_isdr();
    urdos_scp81_stored = store;
    urdos_scp81_tls = tls;
    urdos_scp81_tls_scws = tls_scws;
    urdos_toolkit_applications = apps;
    fresh();
}
