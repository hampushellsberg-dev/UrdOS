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
 * UrdOS tests: eIM Package Injection, the IPA's side of ESipa.TransferEimPackage (GSMA SGP.32 v1.3 clauses 3.1.1.2,
 * 5.14.4 and 6.1.1; ipaInjectHttps): the request read (core/src/esipa.c urdos_esipa_read_transfer), the responses
 * written, against tests/vectors/esipa_inject.inc (asn1tools on the SGP.32 v1.3 module, tools/vectors/esipa_inject.py),
 * and the HTTP server side (core/src/esipa_inject.c): the request line and fields read in every cut, each refusal of
 * URDOS_ESIPA_REQUEST_REFUSALS provoked, the response heads. Rows A75 and C23 (the listening IPAe).
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "urdos/der_out.h"
#include "urdos/esipa.h"

#include "vectors/esipa_inject.inc"

void test_esipa_inject(void);

static uint8_t buffer[1024];

static void same(const urdos_der_out *out, const uint8_t *expected, size_t expected_len)
{
    size_t len = 0u;
    const uint8_t *data = urdos_der_out_data(out, &len);

    CHECK(data != NULL);
    CHECK_EQ_U(len, expected_len);
    CHECK(data != NULL && len == expected_len && memcmp(data, expected, len) == 0);
}

static bool octets_are(const urdos_esipa_octets *o, const uint8_t *expected, size_t len)
{
    return o->data != NULL && o->len == len && memcmp(o->data, expected, len) == 0;
}

/* Every alternative of TransferEimPackageRequest (Table 18, 4 of 4), and what is none. */
static void test_read(void)
{
    static const uint8_t tags[] = { 0x80, 0xBF, 0x20 };
    urdos_esipa_package_answer a;
    size_t at = 0u;
    uint32_t seq = 0u;
    bool in_range = false;
    size_t cut;

    urdos_esipa_read_transfer(I_REQ_PACKAGE, I_REQ_PACKAGE_LEN, &a);
    CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_PACKAGE);
    CHECK(octets_are(&a.item, I_PACKAGE, I_PACKAGE_LEN));

    urdos_esipa_read_transfer(I_REQ_DATA, I_REQ_DATA_LEN, &a);
    CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_DATA_REQUEST);
    CHECK(octets_are(&a.tags, tags, sizeof(tags)));
    CHECK(octets_are(&a.transaction_id, I_TID, I_TID_LEN));

    urdos_esipa_read_transfer(I_REQ_ACKS, I_REQ_ACKS_LEN, &a);
    CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_ACKS);
    CHECK(octets_are(&a.item, I_ACKS, I_ACKS_LEN));
    /* The acknowledgements in the reader the retrieval uses (urdos_esipa_next_ack): 1, 2, 300, then the end. */
    CHECK(a.acks.data != NULL);
    CHECK_EQ_U(urdos_esipa_next_ack(&a.acks, &at, &seq, &in_range), 1u);
    CHECK_EQ_U(seq, 1u);
    CHECK_EQ_U(urdos_esipa_next_ack(&a.acks, &at, &seq, &in_range), 1u);
    CHECK_EQ_U(seq, 2u);
    CHECK_EQ_U(urdos_esipa_next_ack(&a.acks, &at, &seq, &in_range), 1u);
    CHECK_EQ_U(seq, 300u);
    CHECK_EQ_U(urdos_esipa_next_ack(&a.acks, &at, &seq, &in_range), 0u);

    urdos_esipa_read_transfer(I_REQ_ACKS_EMPTY, I_REQ_ACKS_EMPTY_LEN, &a);
    CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_ACKS);
    CHECK_EQ_U(a.acks.len, 0u);

    urdos_esipa_read_transfer(I_REQ_TRIGGER, I_REQ_TRIGGER_LEN, &a);
    CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_TRIGGER);
    CHECK(a.download.data != NULL);
    CHECK(octets_are(&a.transaction_id, I_TID, I_TID_LEN));
    urdos_esipa_read_transfer(I_REQ_TRIGGER_EMPTY, I_REQ_TRIGGER_EMPTY_LEN, &a);
    CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_TRIGGER);
    CHECK(a.download.data == NULL && a.transaction_id.data == NULL);

    /* Not a request: the GetEimPackageResponse of the same package, nothing, one octet. */
    urdos_esipa_read_transfer(I_REQ_GET, I_REQ_GET_LEN, &a);
    CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_BAD);
    urdos_esipa_read_transfer(NULL, 0u, &a);
    CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_BAD);
    urdos_esipa_read_transfer(I_REQ_DATA, 1u, &a);
    CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_BAD);
    /* An alternative of a later version (EXTENSIBILITY IMPLIED, clause 6.3): unknownPackage, clause 5.14.4's last item. */
    urdos_esipa_read_transfer(I_REQ_LATER, I_REQ_LATER_LEN, &a);
    CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_UNKNOWN);
    /* Every cut of each request is none (the outer length over-claims), an octet more as well. */
    for (cut = 0u; cut < I_REQ_ACKS_LEN; cut++) {
        urdos_esipa_read_transfer(I_REQ_ACKS, cut, &a);
        CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_BAD);
    }
    for (cut = 0u; cut < I_REQ_TRIGGER_LEN; cut++) {
        urdos_esipa_read_transfer(I_REQ_TRIGGER, cut, &a);
        CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_BAD);
    }
    {
        uint8_t longer[I_REQ_DATA_LEN + 1u];

        memcpy(longer, I_REQ_DATA, I_REQ_DATA_LEN);
        longer[I_REQ_DATA_LEN] = 0x00u;
        urdos_esipa_read_transfer(longer, sizeof(longer), &a);
        CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_BAD);
    }
    /* A known alternative that does not read: an acknowledgement that is no [0] INTEGER, a tagList missing. */
    {
        static const uint8_t bad_ack[] = { 0xBF, 0x4E, 0x05, 0xBF, 0x53, 0x02, 0x81, 0x00 };
        static const uint8_t no_tags[] = { 0xBF, 0x4E, 0x05, 0xBF, 0x52, 0x02, 0x83, 0x00 };

        urdos_esipa_read_transfer(bad_ack, sizeof(bad_ack), &a);
        CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_DAMAGED);
        urdos_esipa_read_transfer(no_tags, sizeof(no_tags), &a);
        CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_DAMAGED);
    }
}

/* The responses (Table 19): the results wrapped, eimPackageReceivedWithCid, eimPackageErrorWithCid (3 of 3 codes). */
static void test_write(void)
{
    static const struct {
        uint8_t code;
        const uint8_t *tid_form;
        size_t tid_len;
        const uint8_t *eid_form;
        size_t eid_len;
    } errors[] = {
        { I_ERROR_INVALID_PACKAGE_FORMAT, I_RSP_ERROR_INVALID_PACKAGE_FORMAT_TID, I_RSP_ERROR_INVALID_PACKAGE_FORMAT_TID_LEN,
          I_RSP_ERROR_INVALID_PACKAGE_FORMAT_EID, I_RSP_ERROR_INVALID_PACKAGE_FORMAT_EID_LEN },
        { I_ERROR_UNKNOWN_PACKAGE, I_RSP_ERROR_UNKNOWN_PACKAGE_TID, I_RSP_ERROR_UNKNOWN_PACKAGE_TID_LEN, I_RSP_ERROR_UNKNOWN_PACKAGE_EID,
          I_RSP_ERROR_UNKNOWN_PACKAGE_EID_LEN },
        { I_ERROR_UNDEFINED_ERROR, I_RSP_ERROR_UNDEFINED_ERROR_TID, I_RSP_ERROR_UNDEFINED_ERROR_TID_LEN, I_RSP_ERROR_UNDEFINED_ERROR_EID,
          I_RSP_ERROR_UNDEFINED_ERROR_EID_LEN },
    };
    static const uint8_t codes[] = {
#define CODE_OF(name, value) (uint8_t)(value),
        URDOS_ESIPA_TRANSFER_ERRORS(CODE_OF)
#undef CODE_OF
    };
    urdos_esipa_octets tid = { I_TID, I_TID_LEN };
    urdos_esipa_octets none = { NULL, 0u };
    urdos_der_out w;
    size_t mark;
    size_t i;

    /* The table is the module's EimPackageResultErrorCode whole, in its order. */
    CHECK_EQ_U(sizeof(codes), I_ERRORS);
    CHECK_EQ_U(sizeof(errors) / sizeof(errors[0]), I_ERRORS);
    for (i = 0u; i < sizeof(codes) && i < sizeof(errors) / sizeof(errors[0]); i++) {
        CHECK_EQ_U(codes[i], errors[i].code);
        urdos_der_out_begin(&w, buffer, sizeof(buffer));
        urdos_esipa_write_transfer_error(&w, &tid, I_EID, codes[i]);
        same(&w, errors[i].tid_form, errors[i].tid_len);
        urdos_der_out_begin(&w, buffer, sizeof(buffer));
        urdos_esipa_write_transfer_error(&w, &none, I_EID, codes[i]);
        same(&w, errors[i].eid_form, errors[i].eid_len);
    }
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_esipa_write_transfer_received(&w, &tid, I_EID);
    same(&w, I_RSP_RECEIVED_TID, I_RSP_RECEIVED_TID_LEN);
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_esipa_write_transfer_received(&w, &none, I_EID);
    same(&w, I_RSP_RECEIVED_EID, I_RSP_RECEIVED_EID_LEN);
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_esipa_write_transfer_received(&w, NULL, I_EID);
    same(&w, I_RSP_RECEIVED_EID, I_RSP_RECEIVED_EID_LEN);

    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    mark = urdos_der_out_mark(&w);
    urdos_der_out_raw(&w, I_RESULT, I_RESULT_LEN);
    urdos_esipa_write_transfer_result(&w, mark);
    same(&w, I_RSP_RESULT, I_RSP_RESULT_LEN);
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    mark = urdos_der_out_mark(&w);
    urdos_der_out_raw(&w, I_DATA, I_DATA_LEN);
    urdos_esipa_write_transfer_result(&w, mark);
    same(&w, I_RSP_DATA, I_RSP_DATA_LEN);
}

/* ---- the HTTP server side ---- */

static char request[2600];
static uint8_t body[600];

static size_t make_request(const char *line, const char *fields, const uint8_t *payload, size_t payload_len)
{
    int n = snprintf(request, sizeof(request), "%s\r\n%s\r\n", line, fields);

    CHECK(n > 0 && (size_t)n + payload_len <= sizeof(request));
    if (n <= 0 || (size_t)n + payload_len > sizeof(request)) {
        return 0u;
    }
    memcpy(&request[n], payload, payload_len);
    return (size_t)n + payload_len;
}

/* The request fed in pieces of `piece`: the state at the end, the body's octets taken, the octets of the input used. */
static urdos_esipa_http_state feed(urdos_esipa_request *r, size_t len, size_t piece, size_t cap, size_t *used_all)
{
    urdos_esipa_http_state st = URDOS_ESIPA_HTTP_MORE;
    size_t at = 0u;

    urdos_esipa_request_begin(r);
    while (at < len && st == URDOS_ESIPA_HTTP_MORE) {
        size_t n = (len - at < piece) ? len - at : piece;
        size_t used = 0u;

        st = urdos_esipa_request_feed(r, (const uint8_t *)&request[at], n, body, cap, &used);
        CHECK(used <= n);
        at += used;
        if (st == URDOS_ESIPA_HTTP_MORE) {
            CHECK_EQ_U(used, n);
        }
    }
    *used_all = at;
    return st;
}

#define FIELDS_OK(len) "Host: ipae.example\r\nUser-Agent: gsma-rsp-eim\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\n" \
                       "Content-Type: application/x-gsma-rsp-asn1\r\nContent-Length: " len "\r\n"

static void test_request(void)
{
    static const struct {
        const char *name;
        const char *line;
        const char *fields;
        size_t cap;
        uint8_t refusal;
        uint16_t status;
    } refused[] = {
        { "GET", "GET /gsma/rsp2/asn1 HTTP/1.1", FIELDS_OK("8"), sizeof(body), URDOS_ESIPA_REFUSAL_METHOD, 405u },
        { "post", "post /gsma/rsp2/asn1 HTTP/1.1", FIELDS_OK("8"), sizeof(body), URDOS_ESIPA_REFUSAL_METHOD, 405u },
        { "another path", "POST /gsma/rsp2/es9plus/x HTTP/1.1", FIELDS_OK("8"), sizeof(body), URDOS_ESIPA_REFUSAL_TARGET, 404u },
        { "absolute form", "POST https://ipae/gsma/rsp2/asn1 HTTP/1.1", FIELDS_OK("8"), sizeof(body), URDOS_ESIPA_REFUSAL_TARGET, 404u },
        { "HTTP/1.0", "POST /gsma/rsp2/asn1 HTTP/1.0", FIELDS_OK("8"), sizeof(body), URDOS_ESIPA_REFUSAL_VERSION, 505u },
        { "HTTP/1.10", "POST /gsma/rsp2/asn1 HTTP/1.10", FIELDS_OK("8"), sizeof(body), URDOS_ESIPA_REFUSAL_VERSION, 505u },
        { "trailing space", "POST /gsma/rsp2/asn1 HTTP/1.1 ", FIELDS_OK("8"), sizeof(body), URDOS_ESIPA_REFUSAL_VERSION, 505u },
        { "bare CR", "POST /gsma/rsp2/asn1 HTTP/1.1\rX", FIELDS_OK("8"), sizeof(body), URDOS_ESIPA_REFUSAL_LINE, 400u },
        { "two empty lines first", "\r\n\r\nPOST /gsma/rsp2/asn1 HTTP/1.1", FIELDS_OK("8"), sizeof(body), URDOS_ESIPA_REFUSAL_METHOD, 405u },
        { "field without colon", "POST /gsma/rsp2/asn1 HTTP/1.1", "Host ipae\r\nContent-Length: 8\r\n", sizeof(body),
          URDOS_ESIPA_REFUSAL_FIELDS, 400u },
        { "two lengths", "POST /gsma/rsp2/asn1 HTTP/1.1", "Content-Type: application/x-gsma-rsp-asn1\r\nContent-Length: 8\r\nContent-Length: 9\r\n",
          sizeof(body), URDOS_ESIPA_REFUSAL_LENGTH, 400u },
        { "no length", "POST /gsma/rsp2/asn1 HTTP/1.1", "Content-Type: application/x-gsma-rsp-asn1\r\n", sizeof(body),
          URDOS_ESIPA_REFUSAL_NO_LENGTH, 411u },
        { "chunked", "POST /gsma/rsp2/asn1 HTTP/1.1", "Content-Type: application/x-gsma-rsp-asn1\r\nTransfer-Encoding: chunked\r\n",
          sizeof(body), URDOS_ESIPA_REFUSAL_TRANSFER_CODING, 501u },
        { "too long", "POST /gsma/rsp2/asn1 HTTP/1.1", FIELDS_OK("8"), 7u, URDOS_ESIPA_REFUSAL_BODY_TOO_LONG, 413u },
        { "JSON", "POST /gsma/rsp2/asn1 HTTP/1.1", "Content-Type: application/json;charset=UTF-8\r\nContent-Length: 8\r\n", sizeof(body),
          URDOS_ESIPA_REFUSAL_CONTENT_TYPE, 415u },
    };
    unsigned provoked[URDOS_ESIPA_REFUSAL_COUNT];
    urdos_esipa_request r;
    size_t len;
    size_t piece;
    size_t used;
    size_t i;

    memset(provoked, 0, sizeof(provoked));
    /* The injected request whole, in every piece size: the body is the TransferEimPackageRequest, nothing behind it taken. */
    {
        char fields[300];

        (void)snprintf(fields, sizeof(fields), FIELDS_OK("%u"), (unsigned)I_REQ_DATA_LEN);
        len = make_request("POST /gsma/rsp2/asn1 HTTP/1.1", fields, I_REQ_DATA, I_REQ_DATA_LEN);
        memcpy(&request[len], "GET", 3u); /* octets after the request: not the request's */
        for (piece = 1u; piece <= len + 3u; piece++) {
            urdos_esipa_http_state st = feed(&r, len + 3u, piece, sizeof(body), &used);

            CHECK_EQ_U(st, URDOS_ESIPA_HTTP_DONE);
            CHECK_EQ_U(used, len);
            CHECK_EQ_U(r.h.length, I_REQ_DATA_LEN);
            CHECK(memcmp(body, I_REQ_DATA, I_REQ_DATA_LEN) == 0);
            CHECK_EQ_U(urdos_esipa_request_status(&r), 0u);
        }
        /* One empty line before the request line is passed over (RFC 9112 clause 2.2), CRLF or LF; LF alone ends a line. */
        len = make_request("\r\nPOST /gsma/rsp2/asn1 HTTP/1.1", fields, I_REQ_DATA, I_REQ_DATA_LEN);
        CHECK_EQ_U(feed(&r, len, 1u, sizeof(body), &used), URDOS_ESIPA_HTTP_DONE);
        len = make_request("\nPOST /gsma/rsp2/asn1 HTTP/1.1", fields, I_REQ_DATA, I_REQ_DATA_LEN);
        CHECK_EQ_U(feed(&r, len, 3u, sizeof(body), &used), URDOS_ESIPA_HTTP_DONE);
        {
            static const char lf_only[] = "POST /gsma/rsp2/asn1 HTTP/1.1\nContent-Type: application/x-gsma-rsp-asn1\nContent-Length: 2\n\n"
                                          "\x30\x00";

            memcpy(request, lf_only, sizeof(lf_only) - 1u);
            CHECK_EQ_U(feed(&r, sizeof(lf_only) - 1u, 5u, sizeof(body), &used), URDOS_ESIPA_HTTP_DONE);
        }
        CHECK_EQ_U(r.h.length, 2u);
    }
    for (i = 0u; i < sizeof(refused) / sizeof(refused[0]); i++) {
        bool all = true;

        len = make_request(refused[i].line, refused[i].fields, (const uint8_t *)"\x30\x06\x80\x01\x01\x81\x01\x02", 8u);
        for (piece = 1u; piece <= len; piece++) {
            urdos_esipa_http_state st = feed(&r, len, piece, refused[i].cap, &used);
            bool ok = st == URDOS_ESIPA_HTTP_FAILED && r.refusal == refused[i].refusal && urdos_esipa_request_status(&r) == refused[i].status;

            if (!ok && all) {
                printf("request case %s, pieces of %zu: state %d refusal %s\n", refused[i].name, piece, (int)st,
                       urdos_esipa_request_refusal_name(r.refusal));
            }
            all = all && ok;
        }
        CHECK(all);
        /* A refused request stays refused: nothing more is read. */
        CHECK_EQ_U(urdos_esipa_request_feed(&r, (const uint8_t *)"x", 1u, body, sizeof(body), &used), URDOS_ESIPA_HTTP_FAILED);
        CHECK_EQ_U(used, 0u);
        if (refused[i].refusal < URDOS_ESIPA_REFUSAL_COUNT) {
            provoked[refused[i].refusal]++;
        }
    }
    /* Every refusal of URDOS_ESIPA_REQUEST_REFUSALS is provoked by a row but FIELDS_TOO_LONG (below), NONE apart. */
    {
        static char big[URDOS_ESIPA_FIELDS_MAX + 200u];
        size_t n = 0u;

        n += (size_t)snprintf(big, sizeof(big), "POST /gsma/rsp2/asn1 HTTP/1.1\r\n");
        while (n + 40u < sizeof(big)) {
            n += (size_t)snprintf(&big[n], sizeof(big) - n, "X-Filler: 0123456789012345678901\r\n");
        }
        CHECK(n <= sizeof(request));
        memcpy(request, big, n);
        CHECK_EQ_U(feed(&r, n, 64u, sizeof(body), &used), URDOS_ESIPA_HTTP_FAILED);
        CHECK_EQ_U(r.refusal, URDOS_ESIPA_REFUSAL_FIELDS_TOO_LONG);
        CHECK_EQ_U(urdos_esipa_request_status(&r), 431u);
        provoked[URDOS_ESIPA_REFUSAL_FIELDS_TOO_LONG]++;
    }
    for (i = 1u; i < URDOS_ESIPA_REFUSAL_COUNT; i++) {
        if (provoked[i] == 0u) {
            printf("request refusal %s is provoked by no row\n", urdos_esipa_request_refusal_name((uint8_t)i));
        }
        CHECK(provoked[i] > 0u);
    }
    CHECK(strcmp(urdos_esipa_request_refusal_name(URDOS_ESIPA_REFUSAL_COUNT), "unknown") == 0);
}

static void test_response_head(void)
{
    static const char ok[] = "HTTP/1.1 200 OK\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\nContent-Type: application/x-gsma-rsp-asn1\r\n"
                             "Content-Length: 21\r\n\r\n";
    static const char none[] = "HTTP/1.1 204 No Content\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\n\r\n";
    static const char method[] = "HTTP/1.1 405 Method Not Allowed\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\nAllow: POST\r\n"
                                 "Content-Length: 0\r\nConnection: close\r\n\r\n";
    static const char large[] = "HTTP/1.1 413 Content Too Large\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\nContent-Length: 0\r\n"
                                "Connection: close\r\n\r\n";
    uint8_t out[200];
    size_t i;

    CHECK_EQ_U(urdos_esipa_http_response_head(200u, 21u, out, sizeof(out)), strlen(ok));
    CHECK(memcmp(out, ok, strlen(ok)) == 0);
    CHECK_EQ_U(urdos_esipa_http_response_head(204u, 0u, out, sizeof(out)), strlen(none));
    CHECK(memcmp(out, none, strlen(none)) == 0);
    CHECK_EQ_U(urdos_esipa_http_response_head(405u, 0u, out, sizeof(out)), strlen(method));
    CHECK(memcmp(out, method, strlen(method)) == 0);
    CHECK_EQ_U(urdos_esipa_http_response_head(413u, 0u, out, sizeof(out)), strlen(large));
    CHECK(memcmp(out, large, strlen(large)) == 0);
    /* No head: a body with a status that has none, a status of no row, too small a buffer (each length short of it). */
    CHECK_EQ_U(urdos_esipa_http_response_head(204u, 1u, out, sizeof(out)), 0u);
    CHECK_EQ_U(urdos_esipa_http_response_head(400u, 1u, out, sizeof(out)), 0u);
    CHECK_EQ_U(urdos_esipa_http_response_head(302u, 0u, out, sizeof(out)), 0u);
    CHECK_EQ_U(urdos_esipa_http_response_head(200u, 21u, NULL, 0u), 0u);
    for (i = 0u; i < strlen(ok); i++) {
        CHECK_EQ_U(urdos_esipa_http_response_head(200u, 21u, out, i), 0u);
    }
    /* Each refusal's status has a head of its own. */
    for (i = 1u; i < URDOS_ESIPA_REFUSAL_COUNT; i++) {
        urdos_esipa_request r;

        urdos_esipa_request_begin(&r);
        r.refusal = (uint8_t)i;
        CHECK(urdos_esipa_http_response_head(urdos_esipa_request_status(&r), 0u, out, sizeof(out)) > 0u);
    }
}

void test_esipa_inject(void)
{
    test_read();
    test_write();
    test_request();
    test_response_head();
}
