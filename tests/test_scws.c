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
 * UrdOS tests: the Smartcard Web Server's core (OMA SCWS V1.2.1; urdos/scws.h): the tables of clauses 9.2 and 14.2.2
 * against the test's own transcription, the HTTP reader with nothing, one octet, a cut header and an over-claiming
 * length, the admin commands of clause 14.1.6 with the document's own examples, the responses of clause 14.2, the
 * protection examples of clause 14.1.6.3, Basic authentication with RFC 2617's example and base64 with RFC 4648 clause 10.
 */
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "urdos/scp81.h"
#include "urdos/scws.h"

void test_scws(void);

/* ---- a store in RAM ---- */

typedef struct ram {
    uint8_t data[URDOS_SCWS_STORE_MOST];
    uint32_t size;
    uint32_t limit; /* the store refuses to grow past this */
} ram;

static bool ram_read(void *c, uint32_t at, uint8_t *out, size_t len)
{
    ram *r = c;
    if (at > r->size || len > r->size - at) {
        return false;
    }
    memcpy(out, &r->data[at], len);
    return true;
}

static bool ram_write(void *c, uint32_t at, const uint8_t *data, size_t len)
{
    ram *r = c;
    if (at > r->size || len > r->size - at) {
        return false;
    }
    memcpy(&r->data[at], data, len);
    return true;
}

static uint32_t ram_size(void *c) { return ((ram *)c)->size; }

static bool ram_resize(void *c, uint32_t size)
{
    ram *r = c;
    if (size > r->limit) {
        return false;
    }
    if (size > r->size) {
        memset(&r->data[r->size], 0xFF, size - r->size);
    }
    r->size = size;
    return true;
}

static ram *g_ram;
static urdos_scws_store g_store;
static urdos_scws g_s;

static void fresh(uint32_t share)
{
    if (g_ram == NULL) {
        g_ram = malloc(sizeof *g_ram);
    }
    memset(g_ram, 0, sizeof *g_ram);
    g_ram->limit = URDOS_SCWS_STORE_MOST;
    g_store.context = g_ram;
    g_store.read = ram_read;
    g_store.write = ram_write;
    g_store.size = ram_size;
    g_store.resize = ram_resize;
    g_s.store = &g_store;
    g_s.slot = 1;
    g_s.share = share;
    CHECK(urdos_scws_init(&g_store));
}

/* ---- one request through the server ---- */

static uint8_t g_out[8192];
static urdos_scws_response g_rsp;

static urdos_scws_result call_n(urdos_scws_via via, uint8_t owner, bool full, const char *text, size_t len)
{
    urdos_scws_request rq;
    urdos_scws_result bad = { 0, 0, URDOS_SCWS_OK };
    if (urdos_scws_read_request((const uint8_t *)text, len, &rq) != URDOS_SCWS_READ_OK) {
        return bad;
    }
    urdos_scws_call c = { via, owner, full, &rq, (const uint8_t *)text + rq.head_len, len - rq.head_len };
    g_rsp.out = g_out;
    g_rsp.cap = sizeof g_out;
    g_rsp.len = 0;
    g_rsp.overflow = false;
    urdos_scws_result res = urdos_scws_serve(&g_s, &c, &g_rsp);
    if (g_rsp.len < sizeof g_out) {
        g_out[g_rsp.len] = 0;
    }
    return res;
}

static urdos_scws_result call(urdos_scws_via via, uint8_t owner, bool full, const char *text)
{
    return call_n(via, owner, full, text, strlen(text));
}

static bool says(const char *t) { return strstr((const char *)g_out, t) != NULL; }

/* An admin-body POSTed by the issuer's agent over the lightweight protocol. */
static urdos_scws_result admin(const char *body)
{
    static char text[2048];
    snprintf(text, sizeof text,
             "POST /SCWS/admin HTTP/1.1\r\nHost: anything\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %u\r\n\r\n%s",
             (unsigned)strlen(body), body);
    return call(URDOS_SCWS_VIA_ADMIN, URDOS_SCWS_ISSUER, false, text);
}

static urdos_scws_result admin_as(uint8_t owner, const char *body)
{
    static char text[2048];
    snprintf(text, sizeof text,
             "POST /SCWS/admin HTTP/1.1\r\nHost: anything\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %u\r\n\r\n%s",
             (unsigned)strlen(body), body);
    return call(URDOS_SCWS_VIA_ADMIN, owner, true, text);
}

static urdos_scws_result put_page(uint8_t owner, bool full, const char *path, const char *body)
{
    static char text[4096];
    snprintf(text, sizeof text, "PUT %s HTTP/1.1\r\nHost: anything\r\nContent-Type: text/html\r\nContent-Length: %u\r\n\r\n%s", path,
             (unsigned)strlen(body), body);
    return call(URDOS_SCWS_VIA_ADMIN, owner, full, text);
}

static urdos_scws_result get(urdos_scws_via via, const char *path, const char *extra)
{
    static char text[1024];
    snprintf(text, sizeof text, "GET %s HTTP/1.1\r\nHost: 127.0.0.1:3516\r\n%s\r\n", path, extra);
    return call(via, URDOS_SCWS_ISSUER, false, text);
}

/* ---- the tables ---- */

/* Clause 9.2's table as the test reads it from page 24: method, Mandatory or Optional. */
static const struct {
    const char *method;
    bool mandatory;
} SPEC_METHODS[] = { { "OPTIONS", false }, { "GET", true },  { "HEAD", true },   { "POST", true },
                     { "PUT", true },      { "DELETE", true }, { "TRACE", false }, { "CONNECT", false } };

/* Clause 14.2.2's error table, pages 48 and 49. */
static const struct {
    unsigned code;
    const char *text;
} SPEC_ERRORS[] = { { 1, "command not supported" }, { 2, "wrong parameter" },           { 3, "wrong value" },
                    { 4, "referenced data not found" }, { 5, "missing parameter or value" }, { 6, "no resource" },
                    { 0xFF, "unknown error" } };

static void tables(void)
{
    unsigned rows = 0;
#define COUNT_METHOD(name, text, support, body) rows++;
    URDOS_SCWS_METHOD_TABLE(COUNT_METHOD)
#undef COUNT_METHOD
    CHECK_EQ_U(rows, sizeof SPEC_METHODS / sizeof SPEC_METHODS[0]);
    for (unsigned i = 0; i < sizeof SPEC_METHODS / sizeof SPEC_METHODS[0]; i++) {
        urdos_scws_method m = (urdos_scws_method)(URDOS_SCWS_M_OPTIONS + i);
        CHECK(strcmp(urdos_scws_method_text(m), SPEC_METHODS[i].method) == 0);
        if (SPEC_METHODS[i].mandatory) {
            CHECK(urdos_scws_method_supported(m));
        }
    }
    CHECK(!urdos_scws_method_supported(URDOS_SCWS_M_CONNECT));
    CHECK(!urdos_scws_method_supported(URDOS_SCWS_M_OTHER));
    rows = 0;
#define COUNT_ERROR(code, name, text, context) rows++;
    URDOS_SCWS_ERROR_TABLE(COUNT_ERROR)
#undef COUNT_ERROR
    CHECK_EQ_U(rows, sizeof SPEC_ERRORS / sizeof SPEC_ERRORS[0]);
    for (unsigned i = 0; i < sizeof SPEC_ERRORS / sizeof SPEC_ERRORS[0]; i++) {
        CHECK(strcmp(urdos_scws_error_text((urdos_scws_error)SPEC_ERRORS[i].code), SPEC_ERRORS[i].text) == 0);
    }
    CHECK(strcmp(urdos_scws_reason(590u), "Memory Full") == 0);
    /* RFC 2616 clause 6.1.1's phrases (page 39), the two most easily misremembered. */
    CHECK(strcmp(urdos_scws_reason(414u), "Request-URI Too Large") == 0);
    CHECK(strcmp(urdos_scws_reason(505u), "HTTP Version not supported") == 0);
    /*
     * Clauses 14.1.6.1 to 14.1.6.10 as the test reads them from pages 39 to 47: each command's name and its parameters
     * with M or O (dps's "auth" is Conditional, unmap's "path" Optional).
     */
    static const struct {
        const char *name;
        const char *params;
    } SPEC_COMMANDS[] = { { "set", "http:O https:O uri:O" },           { "dps", "psid:M protocol:M realm:O auth:O" },
                          { "pr", "uri:M psid:O" },                     { "delps", "psid:M" },
                          { "dusr", "user:M pwd:M user-admin:O" },     { "delusr", "user:M" },
                          { "addusr", "user:M psid:M" },                { "rmvusr", "user:M psid:M" },
                          { "map", "appid:M path:M intercept:O" },      { "unmap", "appid:M path:O" } };
    unsigned k = 0;
#define CHECK_COMMAND(cmd, a, b, c, d, m)                                                              \
    {                                                                                                   \
        const char *const ps[4] = { a, b, c, d };                                                      \
        char text[96] = "";                                                                             \
        for (unsigned j = 0; j < 4u && ps[j] != NULL; j++) {                                            \
            size_t at = strlen(text);                                                                   \
            snprintf(&text[at], sizeof text - at, "%s%s:%c", j ? " " : "", ps[j], ((m) >> j) & 1u ? 'M' : 'O'); \
        }                                                                                               \
        CHECK(k < 10u && strcmp(#cmd, SPEC_COMMANDS[k].name) == 0 && strcmp(text, SPEC_COMMANDS[k].params) == 0); \
        k++;                                                                                            \
    }
    URDOS_SCWS_COMMAND_TABLE(CHECK_COMMAND)
#undef CHECK_COMMAND
    CHECK_EQ_U(k, 10u);
    CHECK(urdos_scws_reason(299u) == NULL);
}

/* ---- the reader ---- */

static void reader(void)
{
    urdos_scws_request rq;
    static const char good[] = "GET /a/b.html?x=1&y=2 HTTP/1.1\r\nHost: 127.0.0.1\r\nIf-None-Match:  0001 \r\n\r\n";
    CHECK_EQ_U(urdos_scws_read_request((const uint8_t *)good, strlen(good), &rq), URDOS_SCWS_READ_OK);
    CHECK_EQ_U(rq.method, URDOS_SCWS_M_GET);
    CHECK(rq.path_len == 9u && memcmp(rq.path, "/a/b.html", 9u) == 0);
    size_t l;
    const char *v = urdos_scws_header_value(&rq, URDOS_SCWS_H_IF_NONE_MATCH, &l);
    CHECK(v != NULL && l == 4u && memcmp(v, "0001", 4u) == 0);
    CHECK(rq.query_len == 7u && memcmp(rq.query, "x=1&y=2", 7u) == 0);
    CHECK_EQ_U(rq.head_len, strlen(good));
    /* Every cut of the request is "more", never a reading. */
    for (size_t cut = 0; cut < strlen(good); cut++) {
        CHECK_EQ_U(urdos_scws_read_request((const uint8_t *)good, cut, &rq), URDOS_SCWS_READ_MORE);
    }
    /* Clause 5: the same resource by abs_path and by absoluteURI (RFC 2616 clause 5.1.2). */
    static const char absolute[] = "GET http://127.0.0.1:3516/index.html HTTP/1.1\r\nHost: x\r\n\r\n";
    CHECK_EQ_U(urdos_scws_read_request((const uint8_t *)absolute, strlen(absolute), &rq), URDOS_SCWS_READ_OK);
    CHECK(rq.path_len == 11u && memcmp(rq.path, "/index.html", 11u) == 0);
    static const char *const bad[] = { "GET index.html HTTP/1.1\r\nHost: x\r\n\r\n", "GET / HTTP/1.1\r\n\r\n",
                                       "GET  / HTTP/1.1\r\nHost: x\r\n\r\n", "GET / HTTP/1\r\nHost: x\r\n\r\n",
                                       "G(T / HTTP/1.1\r\nHost: x\r\n\r\n", "GET / HTTP/1.1\r\nHost x\r\n\r\n",
                                       "GET / HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n",
                                       "PUT /a HTTP/1.1\r\nHost: x\r\nContent-Length: 1x\r\n\r\n",
                                       "PUT /a HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
                                       "GET / HTTP/1.1\r\n x\r\nHost: y\r\n\r\n" };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        CHECK_EQ_U(urdos_scws_read_request((const uint8_t *)bad[i], strlen(bad[i]), &rq), URDOS_SCWS_READ_BAD);
    }
    static const char v2[] = "GET / HTTP/2.0\r\nHost: x\r\n\r\n";
    CHECK_EQ_U(urdos_scws_read_request((const uint8_t *)v2, strlen(v2), &rq), URDOS_SCWS_READ_VERSION);
    static const char v10[] = "GET / HTTP/1.0\r\n\r\n";
    CHECK_EQ_U(urdos_scws_read_request((const uint8_t *)v10, strlen(v10), &rq), URDOS_SCWS_READ_OK);
    static const char nolen[] = "PUT /a HTTP/1.1\r\nHost: x\r\n\r\n";
    CHECK_EQ_U(urdos_scws_read_request((const uint8_t *)nolen, strlen(nolen), &rq), URDOS_SCWS_READ_LENGTH);
    /* Clause 5: a URL of 1024 characters is read, one of 1025 is 414. */
    static char lng[1200];
    for (size_t n = 1024; n <= 1025; n++) {
        memset(lng, 0, sizeof lng);
        memcpy(lng, "GET /", 5u);
        memset(&lng[5], 'a', n - 1u);
        strcat(lng, " HTTP/1.1\r\nHost: x\r\n\r\n");
        CHECK_EQ_U(urdos_scws_read_request((const uint8_t *)lng, strlen(lng), &rq), n == 1024u ? URDOS_SCWS_READ_OK : URDOS_SCWS_READ_LONG_URI);
    }
    /* A folded field (RFC 2616 clause 4.2) and an unknown method. */
    static const char folded[] = "GET / HTTP/1.1\r\nHost: a\r\nCache-Control: no-cache,\r\n  no-store\r\n\r\n";
    CHECK_EQ_U(urdos_scws_read_request((const uint8_t *)folded, strlen(folded), &rq), URDOS_SCWS_READ_OK);
    v = urdos_scws_header_value(&rq, URDOS_SCWS_H_CACHE_CONTROL, &l);
    CHECK(v != NULL && l > 9u && memcmp(&v[l - 8u], "no-store", 8u) == 0);
    static const char brew[] = "BREW / HTTP/1.1\r\nHost: x\r\n\r\n";
    CHECK_EQ_U(urdos_scws_read_request((const uint8_t *)brew, strlen(brew), &rq), URDOS_SCWS_READ_OK);
    CHECK_EQ_U(rq.method, URDOS_SCWS_M_OTHER);
    /* Nothing and one octet. */
    CHECK_EQ_U(urdos_scws_read_request((const uint8_t *)"", 0, &rq), URDOS_SCWS_READ_MORE);
    CHECK_EQ_U(urdos_scws_read_request((const uint8_t *)"G", 1, &rq), URDOS_SCWS_READ_MORE);

    /* Chunked (RFC 2616 clause 3.6.1): whole, every cut, an over-claiming size, a size past the caller's room. */
    static const char ch[] = "4\r\nWiki\r\n5;x=y\r\npedia\r\n0\r\nTrailer: z\r\n\r\n";
    uint8_t out[32];
    size_t used, n;
    CHECK_EQ_U(urdos_scws_chunked((const uint8_t *)ch, strlen(ch), out, sizeof out, &used, &n), URDOS_SCWS_READ_OK);
    CHECK(n == 9u && memcmp(out, "Wikipedia", 9u) == 0 && used == strlen(ch));
    for (size_t cut = 0; cut < strlen(ch); cut++) {
        CHECK_EQ_U(urdos_scws_chunked((const uint8_t *)ch, cut, out, sizeof out, &used, &n), URDOS_SCWS_READ_MORE);
    }
    CHECK_EQ_U(urdos_scws_chunked((const uint8_t *)"FFFFFFFFF\r\n", 11u, out, sizeof out, &used, &n), URDOS_SCWS_READ_BAD);
    CHECK_EQ_U(urdos_scws_chunked((const uint8_t *)"4\r\nWikiXX", 9u, out, sizeof out, &used, &n), URDOS_SCWS_READ_BAD);
    CHECK_EQ_U(urdos_scws_chunked((const uint8_t *)"4\r\nWiki\r\n", 9u, out, 3u, &used, &n), URDOS_SCWS_READ_LARGE);
    CHECK_EQ_U(urdos_scws_chunked((const uint8_t *)"z\r\n", 3u, out, sizeof out, &used, &n), URDOS_SCWS_READ_BAD);

    /* Form decoding (clause 14.1.6) and base64 (RFC 4648 clause 10, all seven vectors). */
    char d[64];
    CHECK(urdos_scws_form_decode("Your%20pages+x%2B", 17u, d, sizeof d, &n) && n == 13u && memcmp(d, "Your pages x+", 13u) == 0);
    CHECK(urdos_scws_form_decode("a%2", 3u, d, sizeof d, &n) == false);
    CHECK(urdos_scws_form_decode("a%zz", 4u, d, sizeof d, &n) == false);
    CHECK(urdos_scws_form_decode("abcd", 4u, d, 3u, &n) == false);
    static const char *const plain[] = { "", "f", "fo", "foo", "foob", "fooba", "foobar" };
    static const char *const coded[] = { "", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy" };
    for (size_t i = 0; i < 7u; i++) {
        uint8_t b[16];
        CHECK(urdos_scws_base64_decode(coded[i], strlen(coded[i]), b, sizeof b, &n) && n == strlen(plain[i]) &&
              memcmp(b, plain[i], n) == 0);
    }
    uint8_t b[32];
    CHECK(urdos_scws_base64_decode("QWxhZGRpbjpvcGVuIHNlc2FtZQ==", 28u, b, sizeof b, &n) && n == 19u &&
          memcmp(b, "Aladdin:open sesame", 19u) == 0);
    CHECK(!urdos_scws_base64_decode("Zg=", 3u, b, sizeof b, &n));
    CHECK(!urdos_scws_base64_decode("Z===", 4u, b, sizeof b, &n));
    CHECK(!urdos_scws_base64_decode("Zh==", 4u, b, sizeof b, &n)); /* pad bits not zero */
    CHECK(!urdos_scws_base64_decode("Zg==Zg==", 8u, b, sizeof b, &n));
    CHECK(!urdos_scws_base64_decode("Zm9vYmFy", 8u, b, 5u, &n));

    /* Clause 6.2.1: an unreserved octet equals its "%" HEX HEX form; a reserved one does not; case-sensitive. */
    CHECK(urdos_scws_path_equal("/a%62c", 6u, "/abc", 4u));
    CHECK(urdos_scws_path_equal("/a%7Ec", 6u, "/a~c", 4u));
    CHECK(!urdos_scws_path_equal("/a%2Fc", 6u, "/a/c", 4u));
    CHECK(!urdos_scws_path_equal("/ABC", 4u, "/abc", 4u));
    CHECK(urdos_scws_path_equal("/a%2fc", 6u, "/a%2Fc", 6u));
    /* The one form of a path (RFC 3986 clauses 2.3, 3.3, 6.2.2.1, 6.2.2.2): nothing, one octet, cut escapes. */
    char nf[32];
    size_t nn = 0;
    CHECK(urdos_scws_path_normal("/a%62c/%2fx", 11u, nf, sizeof nf, &nn) && nn == 9u && memcmp(nf, "/abc/%2Fx", 9u) == 0);
    CHECK(!urdos_scws_path_normal("", 0u, nf, sizeof nf, &nn));
    CHECK(!urdos_scws_path_normal("a", 1u, nf, sizeof nf, &nn));
    CHECK(urdos_scws_path_normal("/", 1u, nf, sizeof nf, &nn) && nn == 1u);
    CHECK(!urdos_scws_path_normal("/%6", 3u, nf, sizeof nf, &nn));
    CHECK(!urdos_scws_path_normal("/%", 2u, nf, sizeof nf, &nn));
    CHECK(!urdos_scws_path_normal("/a/../b", 7u, nf, sizeof nf, &nn));
    CHECK(!urdos_scws_path_normal("/a/./b", 6u, nf, sizeof nf, &nn));
    CHECK(!urdos_scws_path_normal("/%2E%2E/b", 9u, nf, sizeof nf, &nn));
    CHECK(!urdos_scws_path_normal("/a/..", 5u, nf, sizeof nf, &nn));
    CHECK(urdos_scws_path_normal("/a/...", 6u, nf, sizeof nf, &nn));
    CHECK(!urdos_scws_path_normal("/abcdef", 7u, nf, 4u, &nn));
    size_t depth;
    CHECK(urdos_scws_pattern_matches("/bank/*", 7u, "/bank/x.html", 12u, &depth) && depth == 6u);
    CHECK(!urdos_scws_pattern_matches("/bank/*", 7u, "/bank", 5u, &depth));
    CHECK(urdos_scws_pattern_matches("/bank", 5u, "/bank", 5u, &depth));
    CHECK(!urdos_scws_pattern_matches("/bank", 5u, "/bank/x", 7u, &depth));
}

/* ---- the server ---- */

static void pages(void)
{
    fresh(8192u);
    /* Clause 14.1.1 EXAMPLE 1: what PUT stores comes back in the response to GET. */
    static const char ex1[] = "PUT /example.html HTTP/1.1\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 16\r\n"
                              "Content-Language: en-gb\r\nContent-Encoding: gzip\r\nHost: anything\r\n\r\n<html>xxx</html>";
    CHECK_EQ_U(call(URDOS_SCWS_VIA_ADMIN, 0, false, ex1).status, 201u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/example.html", "").status, 200u);
    CHECK(says("Content-Type: text/html; charset=utf-8\r\n") && says("Content-Language: en-gb\r\n") && says("Content-Encoding: gzip\r\n") &&
          says("Content-Length: 16\r\n") && says("\r\n\r\n<html>xxx</html>"));
    /* HEAD: the same header, no body (clause 14.1.5). */
    CHECK_EQ_U(call(URDOS_SCWS_VIA_HTTP, 0, false, "HEAD /example.html HTTP/1.1\r\nHost: x\r\n\r\n").status, 200u);
    CHECK(says("Content-Length: 16\r\n") && !says("<html>"));
    /* Clause 9.5.1: the ETag, 304 on If-None-Match (the example's unquoted form and the quoted one), 412 on a wrong If-Match. */
    CHECK(says("ETag: \"0001\"\r\n"));
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/example.html", "If-None-Match: 0001\r\n").status, 304u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/example.html", "If-None-Match: \"0001\"\r\n").status, 304u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/example.html", "If-None-Match: \"0002\"\r\n").status, 200u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/example.html", "If-Match: \"0002\"\r\n").status, 412u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/example.html", "If-Match: *\r\n").status, 200u);
    /* A second PUT replaces the page and raises the tag. */
    CHECK_EQ_U(put_page(0, false, "/example.html", "new").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/example.html", "If-None-Match: 0001\r\n").status, 200u);
    CHECK(says("ETag: \"0002\"") && says("\r\n\r\nnew"));
    /* Clause 14.1.1 EXAMPLE 2: Cache-Control is kept. */
    static const char ex2[] = "PUT /c.html HTTP/1.1\r\nContent-Type: text/html\r\nContent-Length: 5\r\nCache-Control: no-cache\r\nHost: anything\r\n\r\n<html";
    CHECK_EQ_U(call(URDOS_SCWS_VIA_ADMIN, 0, false, ex2).status, 201u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/c.html", "").status, 200u);
    CHECK(says("Cache-Control: no-cache\r\n"));
    /* Clause 9.2: "/" is the default page, "/index.html" until set sets one. */
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/", "").status, 404u);
    CHECK_EQ_U(put_page(0, false, "/index.html", "home").status, 201u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/", "").status, 200u);
    CHECK(says("\r\n\r\nhome"));
    CHECK_EQ_U(admin("cmd=set&https=off&http=on&uri=/c.html").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/", "").status, 200u);
    CHECK(says("\r\n\r\n<html"));
    /* Clause 14.1.2: a page, then a directory with everything under it. */
    CHECK_EQ_U(put_page(0, false, "/pub/files/a", "1").status, 201u);
    CHECK_EQ_U(put_page(0, false, "/pub/files/b", "2").status, 201u);
    CHECK_EQ_U(put_page(0, false, "/pub/other", "3").status, 201u);
    CHECK_EQ_U(call(URDOS_SCWS_VIA_ADMIN, 0, false, "DELETE /faq/abc HTTP/1.1\r\nHost: anything\r\n\r\n").status, 404u);
    CHECK_EQ_U(call(URDOS_SCWS_VIA_ADMIN, 0, false, "DELETE /pub/files/ HTTP/1.1\r\nHost: anything\r\n\r\n").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/pub/files/a", "").status, 404u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/pub/files/b", "").status, 404u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/pub/other", "").status, 200u);
    /* The terminal may neither PUT nor DELETE nor reach /SCWS/admin (clause 14). */
    CHECK_EQ_U(call(URDOS_SCWS_VIA_HTTP, 0, false, "DELETE /pub/other HTTP/1.1\r\nHost: x\r\n\r\n").status, 403u);
    CHECK_EQ_U(call(URDOS_SCWS_VIA_HTTP, 0, false, "PUT /x HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n").status, 403u);
    CHECK_EQ_U(call(URDOS_SCWS_VIA_HTTP, 0, false,
                    "POST /SCWS/admin HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n\r\ncmd=set&http=off")
                   .status,
               403u);
    /* Clause 9.2: 405 for a method not supported, with Allow (RFC 2616 clause 10.4.6); OPTIONS lists the methods. */
    CHECK_EQ_U(call(URDOS_SCWS_VIA_HTTP, 0, false, "CONNECT x:1 HTTP/1.1\r\nHost: x\r\n\r\n").status, 0u); /* not a path: 400 by the reader */
    CHECK_EQ_U(call(URDOS_SCWS_VIA_HTTP, 0, false, "BREW /x HTTP/1.1\r\nHost: x\r\n\r\n").status, 405u);
    CHECK(says("Allow: "));
    CHECK_EQ_U(call(URDOS_SCWS_VIA_HTTP, 0, false, "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n").status, 200u);
    CHECK(says("Allow: OPTIONS, GET, HEAD, POST, PUT, DELETE, TRACE"));
    CHECK_EQ_U(call(URDOS_SCWS_VIA_HTTP, 0, false, "TRACE /x HTTP/1.1\r\nHost: x\r\n\r\n").status, 200u);
    CHECK(says("message/http") && says("\r\n\r\nTRACE /x HTTP/1.1\r\nHost: x\r\n\r\n"));
    /* Clause 14.1.6.1: http off, the terminal gets nothing; https off by default. */
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTPS, "/c.html", "").status, 503u);
    CHECK_EQ_U(admin("cmd=set&http=off").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/c.html", "").status, 503u);
    CHECK_EQ_U(admin("cmd=set&http=on&https=on").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTPS, "/c.html", "").status, 200u);
    /* Every response says Connection: close (clause 9.5.2). */
    CHECK(says("Connection: close\r\n"));
}

static void admin_commands(void)
{
    fresh(8192u);
    /* Clause 14.2.2 EXAMPLE 2: the refused command's string, Pragma with the count before it. */
    urdos_scws_result r = admin("cmd=set&http=on&cmd=sett");
    CHECK_EQ_U(r.status, 403u);
    CHECK_EQ_U(r.done, 1u);
    CHECK(says("Pragma: cmd=1\r\n") && says("Content-Type: text/plain\r\n") && says("\r\n\r\n0001 command not supported: sett"));
    CHECK(says("Content-Length: 32\r\n"));
    r = admin("cmd=set&http=on&cmd=pr&psid=ps1&protocol=http");
    CHECK_EQ_U(r.status, 403u);
    CHECK(says("0002 wrong parameter: protocol"));
    r = admin("cmd=set&http=xyz");
    CHECK(r.status == 403u && r.done == 0u && says("Pragma: cmd=0") && says("0003 wrong value: http=xyz"));
    r = admin("cmd=pr&uri=/a/*&psid=xyz");
    CHECK(says("0004 referenced data not found: psid=xyz"));
    r = admin("cmd=dps&protocol=http");
    CHECK(says("0005 missing parameter or value: psid"));
    r = admin("cmd=set&http=on&cmd=set&https=off");
    CHECK(r.status == 204u && r.done == 2u && says("Pragma: cmd=2"));
    r = admin("http=on");
    CHECK(r.status == 403u && says("00FF unknown error"));
    /* Clause 14.1.6.2's four examples; digest is not built: "wrong value: auth=digest". */
    CHECK_EQ_U(admin("cmd=dps&psid=ps1&protocol=http&realm=Your%20pages&auth=basic").status, 204u);
    CHECK_EQ_U(admin("cmd=dps&psid=ps2&protocol=https").status, 204u);
    r = admin("cmd=dps&psid=ps3&protocol=https&realm=Your%20secured%20pages&auth=digest");
    CHECK(r.status == 403u && says("0003 wrong value: auth=digest"));
    CHECK_EQ_U(admin("cmd=dps&psid=ps3&protocol=https&realm=Your%20secured%20pages&auth=basic").status, 204u);
    CHECK_EQ_U(admin("cmd=dps&psid=ps4&protocol=admin").status, 204u);
    r = admin("cmd=dps&psid=ps5&protocol=ftp");
    CHECK(says("0003 wrong value: protocol=ftp"));
    r = admin("cmd=dps&psid=ps5&protocol=http&realm=r");
    CHECK(says("0005 missing parameter or value: auth"));

    /* Clause 14.1.6.3's examples 1 to 4 on the three resources. */
    CHECK_EQ_U(put_page(0, false, "/index.html", "i").status, 201u);
    CHECK_EQ_U(put_page(0, false, "/bank/bank.html", "b").status, 201u);
    CHECK_EQ_U(put_page(0, false, "/bank/secret/private.html", "p").status, 201u);
    CHECK_EQ_U(admin("cmd=set&https=on").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/bank/bank.html", "").status, 200u);
    CHECK_EQ_U(admin("cmd=pr&uri=/bank/*&psid=ps2").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/index.html", "").status, 200u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/bank/bank.html", "").status, 301u);
    CHECK(says("Location: https://127.0.0.1:4116/bank/bank.html"));
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTPS, "/bank/bank.html", "").status, 200u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTPS, "/bank/secret/private.html", "").status, 200u);
    CHECK_EQ_U(admin("cmd=pr&uri=/bank/secret/*&psid=ps3").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTPS, "/bank/bank.html", "").status, 200u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTPS, "/bank/secret/private.html", "").status, 401u);
    CHECK(says("WWW-Authenticate: Basic realm=\"Your secured pages\""));
    CHECK_EQ_U(admin("cmd=pr&uri=/bank/*&psid=ps1").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/bank/bank.html", "").status, 401u);
    CHECK(says("realm=\"Your pages\""));
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/bank/secret/private.html", "").status, 301u);
    CHECK_EQ_U(admin("cmd=pr&uri=/bank/secret/*").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/bank/secret/private.html", "").status, 401u);
    CHECK(says("realm=\"Your pages\""));

    /* Users (clauses 14.1.6.5 to 14.1.6.8): RFC 2617's example credentials. */
    CHECK_EQ_U(admin("Cmd=dusr&user=James&pwd=XYZ675").status, 403u); /* names are case sensitive: "Cmd" is no command */
    CHECK_EQ_U(admin("cmd=dusr&user=Aladdin&pwd=open+sesame").status, 204u);
    static const char cred[] = "Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n";
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/bank/bank.html", cred).status, 401u); /* not a member yet */
    r = admin("cmd=addusr&user=Aladdin&psid=ps2");
    CHECK(r.status == 403u && says("0003 wrong value: psid=ps2")); /* ps2 has no realm */
    CHECK_EQ_U(admin("cmd=addusr&user=Aladdin&psid=ps1").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/bank/bank.html", cred).status, 200u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/bank/bank.html", "Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZR==\r\n").status, 401u);
    /* dusr again: a new password, the membership kept. */
    CHECK_EQ_U(admin("cmd=dusr&user=Aladdin&pwd=other").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/bank/bank.html", cred).status, 401u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/bank/bank.html", "Authorization: Basic QWxhZGRpbjpvdGhlcg==\r\n").status, 200u);
    /* rmvusr and its example's spelling rmusr; the second finds nothing to remove. */
    CHECK_EQ_U(admin("cmd=rmusr&user=Aladdin&psid=ps1").status, 204u);
    r = admin("cmd=rmvusr&user=Aladdin&psid=ps1");
    CHECK(says("0004 referenced data not found: user=Aladdin"));
    r = admin("cmd=rmvusr&user=Aladdin&psid=nope");
    CHECK(says("0004 referenced data not found: psid=nope"));
    CHECK_EQ_U(admin("cmd=addusr&user=Aladdin&psid=ps1").status, 204u);
    /* dps without a realm removes its members (clause 14.1.6.2); they are not deleted. */
    CHECK_EQ_U(admin("cmd=dps&psid=ps1&protocol=http").status, 204u);
    CHECK_EQ_U(admin("cmd=dps&psid=ps1&protocol=http&realm=Your%20pages&auth=basic").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/bank/bank.html", "Authorization: Basic QWxhZGRpbjpvdGhlcg==\r\n").status, 401u);
    CHECK_EQ_U(admin("cmd=addusr&user=Aladdin&psid=ps1").status, 204u);
    /* delusr: gone from every set. */
    CHECK_EQ_U(admin("cmd=delusr&user=Aladdin").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/bank/bank.html", "Authorization: Basic QWxhZGRpbjpvdGhlcg==\r\n").status, 401u);
    r = admin("cmd=delusr&user=Aladdin");
    CHECK(says("0004 referenced data not found: user=Aladdin"));
    /* delps: the sub-tree falls back to free access (clause 14.1.6.4). */
    CHECK_EQ_U(admin("cmd=delps&psid=ps1").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/bank/bank.html", "").status, 200u);
    r = admin("cmd=delps&psid=ps1");
    CHECK(says("0004 referenced data not found: psid=ps1"));
    /* An "admin" set hides its pages from the terminal and not from the agent. */
    CHECK_EQ_U(admin("cmd=pr&uri=/index.html&psid=ps4").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/index.html", "").status, 403u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_ADMIN, "/index.html", "").status, 200u);
    /* https asked over http while https is off: 403. */
    CHECK_EQ_U(admin("cmd=set&https=off").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/bank/secret/private.html", "").status, 200u);
    CHECK_EQ_U(admin("cmd=pr&uri=/bank/*&psid=ps2").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/bank/bank.html", "").status, 403u);
    /* Over-long values and an unknown parameter. */
    r = admin("cmd=dps&psid=123456789012345678901234567890123&protocol=http");
    CHECK(says("0003 wrong value: psid="));
    r = admin("cmd=delps&psid=a&psid=b");
    CHECK(says("0002 wrong parameter: psid"));
}

/* A runtime of the test: "locked" is not selectable, "thrower" throws, the others answer with their name. */
static unsigned g_intercepted, g_provided;
static bool app_selectable(const urdos_scws *s, const char *appid, size_t len)
{
    (void)s;
    return !(len == 6u && memcmp(appid, "locked", 6u) == 0);
}
static void app_intercept(const urdos_scws *s, const char *appid, size_t len, const urdos_scws_request *rq)
{
    (void)s;
    (void)appid;
    (void)len;
    (void)rq;
    g_intercepted++;
}
static bool app_provide(const urdos_scws *s, const char *appid, size_t len, const urdos_scws_request *rq, const uint8_t *body,
                        size_t body_len, urdos_scws_response *rsp)
{
    (void)s;
    (void)rq;
    g_provided++;
    if (len == 7u && memcmp(appid, "thrower", 7u) == 0) {
        memcpy(rsp->out, "partial", 7u);
        rsp->len = 7u;
        return false;
    }
    int n = snprintf((char *)rsp->out, rsp->cap, "HTTP/1.1 200 OK\r\nContent-Length: %u\r\n\r\n", (unsigned)(len + body_len));
    memcpy(&rsp->out[n], appid, len);
    if (body_len != 0u) {
        memcpy(&rsp->out[(size_t)n + len], body, body_len);
    }
    rsp->len = (size_t)n + len + body_len;
    return true;
}
static const urdos_scws_apps test_apps = { app_selectable, app_intercept, app_provide };

static void mappings(void)
{
    fresh(8192u);
    /* No application is registered: map refuses its appid (clause 14.1.6.9 "0004 ... appid is not registered"). */
    urdos_scws_result r = admin("cmd=map&appid=application1&path=/app/application1");
    CHECK(r.status == 403u && says("0004 referenced data not found: appid=application1"));
    r = admin("cmd=unmap&appid=application1");
    CHECK(says("0004 referenced data not found: appid=application1"));
    r = admin("cmd=map&appid=a");
    CHECK(says("0005 missing parameter or value: path"));

    /* TS 102 588 v17 clause 4.2: one name one applet; an applet under several names. */
    CHECK(urdos_scws_register(&g_s, 0, "application1", 12u));
    CHECK(!urdos_scws_register(&g_s, 0, "application1", 12u));
    CHECK(urdos_scws_register(&g_s, 0, "application2", 12u));
    CHECK(urdos_scws_register(&g_s, 0, "logger", 6u));
    CHECK(urdos_scws_register(&g_s, 0, "locked", 6u));
    CHECK(urdos_scws_register(&g_s, 0, "thrower", 7u));
    CHECK(urdos_scws_register(&g_s, 7, "other", 5u));
    CHECK(!urdos_scws_register(&g_s, 0, "", 0u));
    /* Clause 14.1.6.9's three examples. */
    CHECK_EQ_U(admin("cmd=map&appid=application1&path=/app/application1").status, 204u);
    CHECK_EQ_U(admin("cmd=map&appid=application2&path=/app/application2/*").status, 204u);
    CHECK_EQ_U(admin("cmd=map&appid=logger&path=/*&intercept=true").status, 204u);
    r = admin("cmd=map&appid=application2&path=/app/application1");
    CHECK(says("0003 wrong value: path=/app/application1"));
    CHECK_EQ_U(admin("cmd=map&appid=logger&path=/app/application1&intercept=true").status, 204u);
    r = admin("cmd=map&appid=application1&path=/SCWS/admin");
    CHECK(says("0003 wrong value: path=/SCWS/admin"));
    r = admin("cmd=map&appid=application1&path=/x&intercept=maybe");
    CHECK(says("0003 wrong value: intercept=maybe"));
    r = admin_as(3, "cmd=map&appid=other&path=/three/x");
    CHECK(says("0003 wrong value: appid=other"));
    CHECK_EQ_U(admin("cmd=map&appid=locked&path=/locked").status, 204u);
    CHECK_EQ_U(admin("cmd=map&appid=thrower&path=/thrower").status, 204u);
    urdos_scws_applications = NULL;
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/app/application1", "").status, 503u);
    urdos_scws_applications = &test_apps;
    g_intercepted = 0;
    g_provided = 0;
    /* Clause 6.3.1: the exact path; the interception applications first (6.2.1), twice here (the root sub-tree and the exact path). */
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/app/application1", "").status, 200u);
    CHECK(says("application1") && g_intercepted == 2u && g_provided == 1u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/app/application2/deep/x", "").status, 200u);
    CHECK(says("application2"));
    /* A POST's body reaches the application (6.3.2). */
    CHECK_EQ_U(call(URDOS_SCWS_VIA_HTTP, 0, false,
                    "POST /app/application1 HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 19\r\n\r\ndata1=abc&data2=xyz")
                   .status,
               200u);
    CHECK(says("application1data1=abc&data2=xyz"));
    /* Not selectable: 503 (A183 (b)); a thrown exception: 500 and nothing of what it wrote (4.4). */
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/locked", "").status, 503u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/thrower", "").status, 500u);
    CHECK(!says("partial"));
    /* Nothing mapped: the static resource (404 here); the interception application still saw it. */
    unsigned seen = g_intercepted;
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/static.html", "").status, 404u);
    CHECK_EQ_U(g_intercepted, seen + 1u);
    /* The full protocol reaches the application too (clause 14.1). */
    CHECK_EQ_U(get(URDOS_SCWS_VIA_ADMIN, "/app/application1", "").status, 200u);
    /* unmap of one path, then deregistering removes every mapping (4.2). */
    r = admin("cmd=unmap&appid=application1&path=/nowhere");
    CHECK(says("0004 referenced data not found: path=/nowhere"));
    CHECK_EQ_U(admin("cmd=unmap&appid=logger&path=/app/application1").status, 204u);
    CHECK(urdos_scws_deregister(&g_s, "application2", 12u));
    CHECK(!urdos_scws_deregister(&g_s, "application2", 12u));
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/app/application2/deep/x", "").status, 404u);
    CHECK_EQ_U(admin("cmd=unmap&appid=application1").status, 204u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/app/application1", "").status, 404u);
    urdos_scws_applications = NULL;
}

/* Granted Memory (clause 3.2, R5): what PUT, dps and dusr take, 590 and "0006 no resource" past it, DELETE gives it back. */
static void granted_memory(void)
{
    fresh(256u);
    CHECK_EQ_U(urdos_scws_free(&g_s, 0), 256u);
    static char big[512];
    memset(big, 'x', 200u);
    big[200] = 0;
    CHECK_EQ_U(put_page(0, false, "/a", big).status, 201u);
    uint32_t used = urdos_scws_used(&g_s, 0);
    CHECK(used > 200u && used < 256u);
    CHECK_EQ_U(put_page(0, false, "/b", "0123456789012345678901234567890123456789012345678901234567890").status, 590u);
    CHECK_EQ_U(urdos_scws_used(&g_s, 0), used);
    urdos_scws_result r = admin("cmd=dps&psid=ps1234567890123456789012345678&protocol=http&realm=12345678901234567890&auth=basic");
    CHECK(r.status == 403u && says("0006 no resource"));
    CHECK_EQ_U(call(URDOS_SCWS_VIA_ADMIN, 0, false, "DELETE /a HTTP/1.1\r\nHost: x\r\n\r\n").status, 204u);
    CHECK_EQ_U(urdos_scws_used(&g_s, 0), 0u);
    CHECK_EQ_U(put_page(0, false, "/b", "0123456789012345678901234567890123456789012345678901234567890").status, 201u);
    /* A quota set for the agent (its domain's 'C8') replaces the share. */
    CHECK(urdos_scws_grant(&g_s, 2, 100u));
    CHECK_EQ_U(urdos_scws_free(&g_s, 2), 100u);
    /* The store itself refusing room is 590 as well; a replacing PUT then leaves the old page as it was. */
    g_ram->limit = g_ram->size + 10u;
    CHECK_EQ_U(put_page(0, false, "/c", "0123456789").status, 590u);
    CHECK_EQ_U(put_page(0, false, "/b", "x").status, 590u);
    CHECK_EQ_U(get(URDOS_SCWS_VIA_HTTP, "/b", "").status, 200u);
    CHECK(says("\r\n\r\n0123456789012345678901234567890123456789012345678901234567890"));
    g_ram->limit = URDOS_SCWS_STORE_MOST;
    /* The profile's slot dropped: nothing of it is left. */
    CHECK(urdos_scws_drop_slot(&g_store, 1));
    CHECK_EQ_U(g_ram->size, 5u);
}

/* Ownership: two agents, each refused in the other's directory. */
static void ownership(void)
{
    fresh(4096u);
    CHECK_EQ_U(put_page(3, true, "/three/a", "a").status, 201u);
    CHECK_EQ_U(put_page(4, true, "/four/a", "a").status, 201u);
    CHECK_EQ_U(put_page(4, true, "/three/b", "b").status, 403u);
    CHECK_EQ_U(put_page(3, true, "/three/b", "b").status, 201u);
    CHECK_EQ_U(put_page(3, true, "/top.html", "t").status, 403u); /* "/" and its files are the issuer's */
    /* An escape of an unreserved octet names the same directory: no way into another agent's by it. */
    CHECK_EQ_U(put_page(4, true, "/t%68ree/a", "x").status, 403u);
    CHECK_EQ_U(call(URDOS_SCWS_VIA_ADMIN, 4, true, "DELETE /t%68ree/ HTTP/1.1\r\nHost: x\r\n\r\n").status, 403u);
    CHECK_EQ_U(put_page(3, true, "/c%6Fnfig/x", "x").status, 403u);
    CHECK_EQ_U(put_page(3, true, "/three/../top.html", "x").status, 400u);
    CHECK_EQ_U(admin_as(4, "cmd=pr&uri=/t%2568ree/*").status, 403u);
    CHECK(says("0003 wrong value: uri=/three/*"));
    CHECK_EQ_U(put_page(URDOS_SCWS_ISSUER, true, "/top.html", "t").status, 201u);
    CHECK_EQ_U(call(URDOS_SCWS_VIA_ADMIN, 4, true, "DELETE /three/ HTTP/1.1\r\nHost: x\r\n\r\n").status, 403u);
    CHECK_EQ_U(call(URDOS_SCWS_VIA_ADMIN, 4, true, "GET /three/a HTTP/1.1\r\nHost: x\r\n\r\n").status, 403u);
    CHECK_EQ_U(call(URDOS_SCWS_VIA_ADMIN, 3, true, "GET /three/a HTTP/1.1\r\nHost: x\r\n\r\n").status, 200u);
    /* Protection sets and users are their definer's. */
    CHECK_EQ_U(admin_as(3, "cmd=dps&psid=p&protocol=http&realm=r&auth=basic").status, 204u);
    urdos_scws_result r = admin_as(4, "cmd=dps&psid=p&protocol=https");
    CHECK(r.status == 403u && says("0003 wrong value: psid=p"));
    r = admin_as(4, "cmd=pr&uri=/three/*&psid=p");
    CHECK(r.status == 403u && says("0003 wrong value: uri=/three/*"));
    CHECK_EQ_U(admin_as(3, "cmd=pr&uri=/three/*&psid=p").status, 204u);
    CHECK_EQ_U(admin_as(3, "cmd=dusr&user=u&pwd=p").status, 204u);
    r = admin_as(4, "cmd=dusr&user=u&pwd=q");
    CHECK(says("0003 wrong value: user=u"));
    r = admin_as(4, "cmd=set&http=off");
    CHECK(r.status == 403u);
    /* Each agent's Granted Memory counts its own. */
    CHECK(urdos_scws_used(&g_s, 3) > urdos_scws_used(&g_s, 4));
}

/* A PUT of octets (a configuration resource has zeros in it). */
static urdos_scws_result put_octets(const char *path, const char *type, const uint8_t *data, size_t n)
{
    static char text[1024];
    int h = snprintf(text, sizeof text, "PUT %s HTTP/1.1\r\nHost: anything\r\nContent-Type: %s\r\nContent-Length: %u\r\n\r\n", path, type,
                     (unsigned)n);
    memcpy(&text[h], data, n);
    return call_n(URDOS_SCWS_VIA_ADMIN, URDOS_SCWS_ISSUER, false, text, (size_t)h + n);
}

/* Clause 14.3.2.10's table as the test reads it from page 67, tag by tag. */
static const uint8_t SPEC_TAGS[14] = { 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E };

/* Clause 14.3.2.4: the trigger's TLVs first, then the named resource's, then the default's; tags as the table writes them. */
static void merging(void)
{
    unsigned rows = 0;
    const uint8_t mine[] = {
#define TAG_VALUE(tag, name) (uint8_t)(tag),
        URDOS_SCWS_TAG_TABLE(TAG_VALUE)
#undef TAG_VALUE
    };
#define COUNT_TAG(tag, name) rows++;
    URDOS_SCWS_TAG_TABLE(COUNT_TAG)
#undef COUNT_TAG
    CHECK_EQ_U(rows, sizeof SPEC_TAGS);
    CHECK(memcmp(mine, SPEC_TAGS, sizeof SPEC_TAGS) == 0);

    fresh(8192u);
    /* The default resource: '84' (a Data destination address), '85' (identity "ID0", key '01 02'), '89' with '8A' '8B' '8C'. */
    static const uint8_t dflt[] = { 0x83, 0x1F, 0x84, 0x02, 0x3E, 0x00, 0x85, 0x07, 0x03, 'I', 'D', '0', 0x02, 0x01, 0x02, 0x89, 0x10,
                                    0x8A, 0x04, 'h', 'o', 's', 't', 0x8B, 0x02, 'a', 'g', 0x8C, 0x04, '/', 'd', 'f', 't' };
    CHECK_EQ_U(put_octets(URDOS_SCWS_DEFAULT_RESOURCE, URDOS_SCWS_CONFIG_TYPE, dflt, sizeof dflt).status, 201u);
    /* A named one with another URI, and one of another type. */
    static const uint8_t named[] = { 0x83, 0x08, 0x89, 0x06, 0x8C, 0x04, '/', 'n', 'a', 'm' };
    CHECK_EQ_U(put_octets("/scws-admin-agent/one", URDOS_SCWS_CONFIG_TYPE, named, sizeof named).status, 201u);
    CHECK_EQ_U(put_octets("/scws-admin-agent/two", "text/plain", named, sizeof named).status, 201u);
    uint8_t out[255];
    size_t n = 0;
    /* EXAMPLE 1 of clause 14.3.2.4: "81 00", the default resource alone. */
    static const uint8_t ex1[] = { 0x81, 0x00 };
    CHECK_EQ_U(urdos_scws_merge(&g_s, ex1, sizeof ex1, out, sizeof out, &n), URDOS_SCWS_TRIGGER_OK);
    CHECK(n == 2u + sizeof dflt && out[0] == 0x81 && out[1] == sizeof dflt && memcmp(&out[2], dflt, sizeof dflt) == 0);
    /* The trigger names the second resource and brings its own '85' (tags of the old coding, '01'..'0E', R8 (b)). */
    static const uint8_t trig[] = { 0x01, 0x1A, 0x02, 0x15, '/', 's', 'c', 'w', 's', '-', 'a', 'd', 'm', 'i', 'n', '-', 'a', 'g', 'e', 'n', 't',
                                    '/', 'o', 'n', 'e', 0x03, 0x01, 0x00 };
    (void)trig;
    static const uint8_t trig2[] = { 0x81, 0x22, 0x82, 0x15, '/', 's', 'c', 'w', 's', '-', 'a', 'd', 'm', 'i', 'n', '-', 'a', 'g', 'e', 'n',
                                     't', '/', 'o', 'n', 'e', 0x03, 0x09, 0x05, 0x07, 0x03, 'T', 'R', 'G', 0x02, 0x09, 0x09 };
    static const uint8_t want[] = { 0x81, 0x21, 0x83, 0x1F, 0x84, 0x02, 0x3E, 0x00, 0x85, 0x07, 0x03, 'T', 'R', 'G', 0x02, 0x09, 0x09,
                                    0x89, 0x10, 0x8A, 0x04, 'h', 'o', 's', 't', 0x8B, 0x02, 'a', 'g', 0x8C, 0x04, '/', 'n', 'a', 'm' };
    CHECK_EQ_U(urdos_scws_merge(&g_s, trig2, sizeof trig2, out, sizeof out, &n), URDOS_SCWS_TRIGGER_OK);
    CHECK(n == sizeof want && memcmp(out, want, sizeof want) == 0);
    /* The named resource of another type, or none: refused. */
    static const uint8_t two[] = { 0x81, 0x17, 0x82, 0x15, '/', 's', 'c', 'w', 's', '-', 'a', 'd', 'm', 'i', 'n', '-', 'a', 'g', 'e', 'n', 't',
                                   '/', 't', 'w', 'o' };
    CHECK_EQ_U(urdos_scws_merge(&g_s, two, sizeof two, out, sizeof out, &n), URDOS_SCWS_TRIGGER_NO_RESOURCE);
    static const uint8_t none[] = { 0x81, 0x04, 0x82, 0x02, '/', 'x' };
    CHECK_EQ_U(urdos_scws_merge(&g_s, none, sizeof none, out, sizeof out, &n), URDOS_SCWS_TRIGGER_NO_RESOURCE);
    /* Nothing, one octet, a cut header, an over-claiming length, a broken child, another tag, a long form length. */
    CHECK_EQ_U(urdos_scws_merge(&g_s, ex1, 0u, out, sizeof out, &n), URDOS_SCWS_TRIGGER_MALFORMED);
    CHECK_EQ_U(urdos_scws_merge(&g_s, ex1, 1u, out, sizeof out, &n), URDOS_SCWS_TRIGGER_MALFORMED);
    static const uint8_t cut[] = { 0x81, 0x81 };
    CHECK_EQ_U(urdos_scws_merge(&g_s, cut, sizeof cut, out, sizeof out, &n), URDOS_SCWS_TRIGGER_MALFORMED);
    static const uint8_t over[] = { 0x81, 0x05, 0x83, 0x00 };
    CHECK_EQ_U(urdos_scws_merge(&g_s, over, sizeof over, out, sizeof out, &n), URDOS_SCWS_TRIGGER_MALFORMED);
    static const uint8_t broken[] = { 0x81, 0x04, 0x83, 0x02, 0x84, 0x05 };
    CHECK_EQ_U(urdos_scws_merge(&g_s, broken, sizeof broken, out, sizeof out, &n), URDOS_SCWS_TRIGGER_MALFORMED);
    static const uint8_t other[] = { 0x84, 0x00 };
    CHECK_EQ_U(urdos_scws_merge(&g_s, other, sizeof other, out, sizeof out, &n), URDOS_SCWS_TRIGGER_MALFORMED);
    static const uint8_t longform[] = { 0x81, 0x81, 0x00 };
    CHECK_EQ_U(urdos_scws_merge(&g_s, longform, sizeof longform, out, sizeof out, &n), URDOS_SCWS_TRIGGER_OK);
    /* No room for the merged parameters. */
    CHECK_EQ_U(urdos_scws_merge(&g_s, ex1, sizeof ex1, out, 10u, &n), URDOS_SCWS_TRIGGER_TOO_LONG);
}

/*
 * The failure report of OMA SCWS V1.2.1 clauses 14.3.2.8, 14.3.2.9.7, 14.3.2.9.8 and 14.3.2.9.14
 * (urdos/scp81.h, core/src/scws_report.c). Clause 14.3.2.9.8's error codes with clause 14.3.2.9.14's
 * contextual message of each, transcribed again from page 66, row by row against the card's table.
 */
static const struct {
    uint8_t code;
    uint8_t context;
} SPEC_FAILURES[4] = {
    { 0x01, URDOS_SCWS_CONTEXT_OPEN_RESPONSE }, /* "the Terminal Response of the Open Channel Command" */
    { 0x02, URDOS_SCWS_CONTEXT_NONE },          /* "None" */
    { 0x03, URDOS_SCWS_CONTEXT_CHANNEL_STATUS }, /* "Channel Status" */
    { 0x04, URDOS_SCWS_CONTEXT_HTTP_CODE },     /* "HTTP Error code returned by the remote administration server" */
};

/* The example of clause 14.3.2.9.8 (page 65) as the page lists it: 126 octets, though its lengths say 125 ('7D') and 117 ('75'). */
static const char EXAMPLE_REPORT[] =
    "087D040E033430340C75"
    "2F61646D696E697374726174696F6E2F72656D6F74652F7365727665722F766572796C6F6E677572693F706172616D3D"
    "7878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878";

/* Hex digits to octets (spaces between them allowed); the count. */
static size_t unhex(const char *hex, uint8_t *bytes, size_t cap)
{
    size_t n = 0u;
    int hi = -1;

    for (; *hex != '\0' && n < cap; hex++) {
        int v = (*hex >= '0' && *hex <= '9') ? *hex - '0' : (*hex >= 'A' && *hex <= 'F') ? *hex - 'A' + 10 : -1;
        if (v < 0) {
            continue;
        }
        if (hi < 0) {
            hi = v;
        } else {
            bytes[n++] = (uint8_t)((hi << 4) | v);
            hi = -1;
        }
    }
    return n;
}

static void failure_reports(void)
{
    unsigned rows = 0;
    uint8_t out[160];
    uint8_t ex[140];
    uint8_t objects[URDOS_SCWS_REPORT_OBJECTS_MAX];
    char uri[48 + 130 + 5];
    size_t n;
    size_t i;
    size_t len = 99u;
    static const uint8_t digits[3] = { '4', '0', '4' };

#define FAILURE_ROW(value, name, ctx)                                                                  \
    CHECK(rows < 4u && SPEC_FAILURES[rows].code == (value) && SPEC_FAILURES[rows].context == (ctx)); \
    rows++;
    URDOS_SCWS_FAILURE_TABLE(FAILURE_ROW)
#undef FAILURE_ROW
    CHECK_EQ_U(rows, 4u);
    /* The room of one SM: 140 octets of TP-UD less the UDH (3), CPL (2), CHL (1) and the 13 octets of the header. */
    CHECK_EQ_U(URDOS_SCWS_REPORT_ROOM, 121u);

    /* The example: "/administration/remote/server/verylonguri?param=" (48), 130 'x', "yyyyy"; a 404. */
    memcpy(uri, "/administration/remote/server/verylonguri?param=", 48u);
    memset(&uri[48], 'x', 130u);
    memcpy(&uri[178], "yyyyy", 5u);
    CHECK_EQ_U(unhex(EXAMPLE_REPORT, ex, sizeof ex), 126u);
    n = urdos_scws_failure_report(0x04u, digits, 3u, uri, sizeof uri, 127u, out, sizeof out);
    /* With the example's 127 octets of room: its lengths, and its octets (tags of the lower version: b8 masked) as listed. */
    CHECK_EQ_U(n, 127u);
    CHECK(out[1] == 0x7Du && out[9] == 0x75u);
    for (i = 0u; i < 126u && i < n; i++) {
        uint8_t mine = (i == 0u || i == 3u || i == 8u) ? (uint8_t)(out[i] & 0x7Fu) : out[i];
        CHECK_EQ_U(mine, ex[i]);
    }
    CHECK(out[0] == 0x88u && out[3] == 0x8Eu && out[8] == 0x8Cu && out[126] == 'x');
    /* One SM's room: the URI cut to 111 octets, 121 in all. */
    n = urdos_scws_failure_report(0x04u, digits, 3u, uri, sizeof uri, URDOS_SCWS_REPORT_ROOM, out, sizeof out);
    CHECK_EQ_U(n, 121u);
    CHECK(out[1] == 119u && out[9] == 111u && memcmp(&out[10], uri, 111u) == 0);
    /* No contextual message (a TLS error): '88' 02+n 02 '8C' n URI. */
    n = urdos_scws_failure_report(0x02u, NULL, 0u, "/a", 2u, URDOS_SCWS_REPORT_ROOM, out, sizeof out);
    CHECK_EQ_U(n, 7u);
    CHECK(memcmp(out, "\x88\x05\x02\x8C\x02/a", 7u) == 0);
    /* Room for the code and its context only, then for one octet of the URI, then none at all. */
    n = urdos_scws_failure_report(0x04u, digits, 3u, uri, sizeof uri, 8u, out, sizeof out);
    CHECK_EQ_U(n, 8u);
    CHECK(memcmp(out, "\x88\x06\x04\x8E\x03" "404", 8u) == 0);
    n = urdos_scws_failure_report(0x04u, digits, 3u, uri, sizeof uri, 11u, out, sizeof out);
    CHECK_EQ_U(n, 11u);
    CHECK(out[1] == 9u && out[8] == 0x8Cu && out[9] == 1u && out[10] == '/');
    CHECK_EQ_U(urdos_scws_failure_report(0x04u, digits, 3u, uri, sizeof uri, 7u, out, sizeof out), 0u);
    CHECK_EQ_U(urdos_scws_failure_report(0x01u, NULL, 0u, NULL, 0u, 2u, out, sizeof out), 0u);
    /* The room also bounds by the output's capacity, and the value by 127 octets (a length of one octet). */
    n = urdos_scws_failure_report(0x04u, digits, 3u, uri, sizeof uri, 400u, out, 20u);
    CHECK_EQ_U(n, 20u);
    n = urdos_scws_failure_report(0x04u, digits, 3u, uri, sizeof uri, 400u, out, sizeof out);
    CHECK(n == 129u && out[1] == 0x7Fu);

    /* The SEND SHORT MESSAGE's objects: '87' with TP-DA 1234 (international), a Service Center Address, an alpha "Err". */
    {
        static const uint8_t t87[] = { 0x87, 0x12, 0x8D, 0x04, 0x04, 0x91, 0x21, 0x43, 0x86, 0x05, 0x91, 0x10, 0x32, 0x54, 0xF6,
                                       0x85, 0x03, 'E', 'r', 'r' };
        static const uint8_t report[] = { 0x88, 0x01, 0x02 };
        urdos_scp81_origin o;
        static const uint8_t tpdu[] = { 0x41, 0x00, 0x04, 0x91, 0x21, 0x43, 0x7F, 0xF6, 19u + 3u, 0x02, 0x70, 0x00, 0x00, 0x11, 0x0D,
                                        0x00, 0x00, 0x00, 0x00, 0xB0, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x88, 0x01, 0x02 };

        memset(&o, 0, sizeof o);
        o.known = true;
        o.oa_len = 4u;
        memcpy(o.oa, "\x04\x81\x21\x43", 4u);
        o.pid = 0x7Fu;
        o.dcs = 0xF6u;
        o.sc_len = 3u;
        memcpy(o.sc, "\x81\x99\xF9", 3u);
        memcpy(o.tar, "\xB0\x00\x10", 3u);
        CHECK_EQ_U(urdos_scws_failure_sms(t87, sizeof t87, &o, report, sizeof report, objects, sizeof objects, &len), URDOS_SCWS_SMS_OK);
        CHECK_EQ_U(len, 5u + 7u + 2u + sizeof tpdu);
        CHECK(memcmp(objects, "\x85\x03" "Err" "\x86\x05\x91\x10\x32\x54\xF6\x8B", 13u) == 0);
        CHECK(objects[13] == sizeof tpdu && memcmp(&objects[14], tpdu, sizeof tpdu) == 0);
        /* Lower-version tags ('07', '0D', '06', '05') read the same; the card writes the 8xh ones. */
        {
            uint8_t low[sizeof t87];
            uint8_t again[URDOS_SCWS_REPORT_OBJECTS_MAX];
            size_t len2 = 0u;

            memcpy(low, t87, sizeof t87);
            low[0] = 0x07;
            low[2] = 0x0D;
            low[8] = 0x06;
            low[15] = 0x05;
            CHECK_EQ_U(urdos_scws_failure_sms(low, sizeof low, &o, report, sizeof report, again, sizeof again, &len2), URDOS_SCWS_SMS_OK);
            CHECK(len2 == len && memcmp(again, objects, len) == 0);
        }
        /* No '8D': the TP-OA of the triggering message; no Service Center Address in '87': the envelope's; no alpha: a null one. */
        {
            static const uint8_t bare[] = { 0x87, 0x00 };

            CHECK_EQ_U(urdos_scws_failure_sms(bare, sizeof bare, &o, report, sizeof report, objects, sizeof objects, &len), URDOS_SCWS_SMS_OK);
            CHECK(memcmp(objects, "\x85\x00\x86\x03\x81\x99\xF9\x8B", 8u) == 0);
            CHECK(objects[9] == 0x41u && memcmp(&objects[11], "\x04\x81\x21\x43", 4u) == 0 && objects[15] == 0x7Fu && objects[16] == 0xF6u);
            /* Nothing known of the trigger: no destination. */
            CHECK_EQ_U(urdos_scws_failure_sms(bare, sizeof bare, NULL, report, sizeof report, objects, sizeof objects, &len),
                       URDOS_SCWS_SMS_NO_DESTINATION);
            CHECK_EQ_U(len, 0u);
            o.known = false;
            CHECK_EQ_U(urdos_scws_failure_sms(bare, sizeof bare, &o, report, sizeof report, objects, sizeof objects, &len),
                       URDOS_SCWS_SMS_NO_DESTINATION);
            /* A TP-DA in '87' and nothing known: PID '00', DCS '04' (8-bit data), TAR '000000', no Address object. */
            CHECK_EQ_U(urdos_scws_failure_sms(t87, 10u, NULL, report, sizeof report, objects, sizeof objects, &len), URDOS_SCWS_SMS_MALFORMED);
            {
                static const uint8_t da_only[] = { 0x87, 0x06, 0x8D, 0x04, 0x04, 0x91, 0x21, 0x43 };

                CHECK_EQ_U(urdos_scws_failure_sms(da_only, sizeof da_only, NULL, report, sizeof report, objects, sizeof objects, &len),
                           URDOS_SCWS_SMS_OK);
                CHECK(memcmp(objects, "\x85\x00\x8B", 3u) == 0 && objects[10] == 0x00u && objects[11] == 0x04u);
                CHECK(objects[23] == 0x00u && objects[24] == 0x00u && objects[25] == 0x00u);
            }
            o.known = true;
        }
        /* Refused: another tag, a trailing octet, an unknown child, the order turned, a TP-DA whose length is not its digits'. */
        {
            static const uint8_t other[] = { 0x88, 0x00 };
            static const uint8_t trail[] = { 0x87, 0x00, 0x00 };
            static const uint8_t child[] = { 0x87, 0x02, 0x8E, 0x00 };
            static const uint8_t order[] = { 0x87, 0x08, 0x85, 0x00, 0x8D, 0x04, 0x04, 0x91, 0x21, 0x43 };
            static const uint8_t da_bad[] = { 0x87, 0x06, 0x8D, 0x04, 0x06, 0x91, 0x21, 0x43 };
            static const uint8_t over[] = { 0x87, 0x05, 0x85, 0x00 };

            CHECK_EQ_U(urdos_scws_failure_sms(other, sizeof other, &o, report, sizeof report, objects, sizeof objects, &len), URDOS_SCWS_SMS_MALFORMED);
            CHECK_EQ_U(urdos_scws_failure_sms(trail, sizeof trail, &o, report, sizeof report, objects, sizeof objects, &len), URDOS_SCWS_SMS_MALFORMED);
            CHECK_EQ_U(urdos_scws_failure_sms(child, sizeof child, &o, report, sizeof report, objects, sizeof objects, &len), URDOS_SCWS_SMS_MALFORMED);
            CHECK_EQ_U(urdos_scws_failure_sms(order, sizeof order, &o, report, sizeof report, objects, sizeof objects, &len), URDOS_SCWS_SMS_MALFORMED);
            CHECK_EQ_U(urdos_scws_failure_sms(da_bad, sizeof da_bad, &o, report, sizeof report, objects, sizeof objects, &len), URDOS_SCWS_SMS_MALFORMED);
            CHECK_EQ_U(urdos_scws_failure_sms(over, sizeof over, &o, report, sizeof report, objects, sizeof objects, &len), URDOS_SCWS_SMS_MALFORMED);
            CHECK_EQ_U(urdos_scws_failure_sms(NULL, 0u, &o, report, sizeof report, objects, sizeof objects, &len), URDOS_SCWS_SMS_MALFORMED);
        }
        /* A report of 121 octets fits one SM (TP-UDL 140), 122 do not; nor objects past the capacity. */
        {
            uint8_t big[122];

            memset(big, 0x5A, sizeof big);
            CHECK_EQ_U(urdos_scws_failure_sms(t87, sizeof t87, &o, big, 121u, objects, sizeof objects, &len), URDOS_SCWS_SMS_OK);
            CHECK(objects[12] == 0x8Bu && objects[13] == 0x81u && objects[14] == 149u && objects[15 + 8] == 140u);
            CHECK_EQ_U(urdos_scws_failure_sms(t87, sizeof t87, &o, big, 122u, objects, sizeof objects, &len), URDOS_SCWS_SMS_TOO_LONG);
            CHECK_EQ_U(urdos_scws_failure_sms(t87, sizeof t87, &o, big, 121u, objects, 100u, &len), URDOS_SCWS_SMS_TOO_LONG);
            CHECK_EQ_U(len, 0u);
        }
    }
}

void test_scws(void)
{
    tables();
    reader();
    pages();
    admin_commands();
    mappings();
    granted_memory();
    ownership();
    merging();
    failure_reports();
    free(g_ram);
    g_ram = NULL;
}
