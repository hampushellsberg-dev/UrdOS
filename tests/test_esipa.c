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
 * UrdOS tests: ESipa in the IPAe (core/src/esipa.c, core/src/esipa_http.c; urdos/esipa.h).
 *
 * The outside references are tests/vectors/esipa.inc, written by tools/vectors/esipa.py: every message by asn1tools on the
 * SGP.32 v1.3 module, every package signed there by the eIM and every result by the card's key (deterministic ECDSA), every
 * HTTP response read by Python's http.client. The binding and the codec are held to them octet for octet, each response
 * fed in pieces of every size; the client runs on the scripted terminal of tests/ipae_terminal.c with the TLS stand-in
 * (octets pass through), behind which an eIM of this file answers from the vectors.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "eim_package.h"
#include "ipae_terminal.h"
#include "psmo.h"
#include "support.h"
#include "urdos/eim.h"
#include "urdos/esipa.h"
#include "urdos/ipae.h"
#include "urdos/notify.h"
#include "urdos/platform.h"
#include "urdos/toolkit.h"

#include "vectors/esipa.inc"

#define ISD_R "A0000005591010FFFFFFFF8900000100"
#define CAPABILITY_IPAD "80AA000005A903840101"

static bool same(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len)
{
    if (a_len != b_len || memcmp(a, b, a_len) != 0) {
        size_t i;

        printf("  got      ");
        for (i = 0u; i < a_len && i < 64u; i++) {
            printf("%02X", a[i]);
        }
        printf(" (%zu)\n  expected ", a_len);
        for (i = 0u; i < b_len && i < 64u; i++) {
            printf("%02X", b[i]);
        }
        printf(" (%zu)\n", b_len);
        return false;
    }
    return true;
}

/* What a writer holds. */
static bool written(const urdos_der_out *w, const uint8_t *expected, size_t len)
{
    size_t n = 0u;
    const uint8_t *data = urdos_der_out_data(w, &n);

    return data != NULL && same(data, n, expected, len);
}

/* ---- the binding ---- */

enum { TAKE = 0xFFu };
#define VERDICT_take TAKE
#define VERDICT_VERSION URDOS_ESIPA_HTTP_ERROR_VERSION
#define VERDICT_STATUS_LINE URDOS_ESIPA_HTTP_ERROR_STATUS_LINE
#define VERDICT_LINE_END URDOS_ESIPA_HTTP_ERROR_LINE_END
#define VERDICT_FIELD URDOS_ESIPA_HTTP_ERROR_FIELD
#define VERDICT_LEADING_SPACE URDOS_ESIPA_HTTP_ERROR_LEADING_SPACE
#define VERDICT_FIELDS_TOO_LONG URDOS_ESIPA_HTTP_ERROR_FIELDS_TOO_LONG
#define VERDICT_SWITCHING URDOS_ESIPA_HTTP_ERROR_SWITCHING
#define VERDICT_LENGTH URDOS_ESIPA_HTTP_ERROR_LENGTH
#define VERDICT_NO_LENGTH URDOS_ESIPA_HTTP_ERROR_NO_LENGTH
#define VERDICT_TRANSFER_CODING URDOS_ESIPA_HTTP_ERROR_TRANSFER_CODING
#define VERDICT_BODY_TOO_LONG URDOS_ESIPA_HTTP_ERROR_BODY_TOO_LONG
#define VERDICT_CONTENT_TYPE URDOS_ESIPA_HTTP_ERROR_CONTENT_TYPE

typedef struct {
    const char *name;
    const uint8_t *raw;
    size_t len;
    uint8_t verdict;
    unsigned status;
    unsigned python_status;
    const uint8_t *python;
    size_t python_len;
} http_case;

static const http_case http_cases[] = {
#define ESIPA_HTTP_ROW(name, raw, verdict, status, python_status, python) \
    { #name, raw, raw##_LEN, VERDICT_##verdict, status, python_status, python, python##_LEN },
    ESIPA_HTTP_CASES(ESIPA_HTTP_ROW)
#undef ESIPA_HTTP_ROW
};

static uint8_t body[URDOS_ESIPA_BODY_MAX];

/* The response fed in pieces of `piece` octets: its state at the end, the octets taken. */
static urdos_esipa_http_state feed_in_pieces(urdos_esipa_http *h, const uint8_t *data, size_t len, size_t piece, size_t *taken)
{
    urdos_esipa_http_state st = URDOS_ESIPA_HTTP_MORE;
    size_t at = 0u;

    urdos_esipa_http_begin(h);
    *taken = 0u;
    while (at < len && st == URDOS_ESIPA_HTTP_MORE) {
        size_t n = (len - at < piece) ? len - at : piece;
        size_t used = 0u;

        st = urdos_esipa_http_feed(h, &data[at], n, body, sizeof(body), &used);
        at += used;
        *taken += used;
        if (st == URDOS_ESIPA_HTTP_MORE && used != n) {
            return URDOS_ESIPA_HTTP_FAILED;
        }
    }
    return st;
}

static void test_http_cases(void)
{
    unsigned provoked[URDOS_ESIPA_HTTP_ERROR_COUNT];
    size_t i;

    memset(provoked, 0, sizeof(provoked));
    for (i = 0u; i < sizeof(http_cases) / sizeof(http_cases[0]); i++) {
        const http_case *c = &http_cases[i];
        const uint8_t *raw = c->raw;
        size_t len = c->len;
        const uint8_t *python_body = c->python;
        size_t python_len = (c->python_status != 0u) ? c->python_len : 0u;
        size_t piece;
        bool all = true;

        /* Every piece size from one octet to the whole: the reading does not depend on how the octets come. */
        for (piece = 1u; piece <= len; piece += (len > 600u && piece > 64u) ? 37u : 1u) {
            urdos_esipa_http h;
            size_t taken = 0u;
            urdos_esipa_http_state st = feed_in_pieces(&h, raw, len, piece, &taken);
            bool ok;

            if (c->verdict == TAKE) {
                ok = st == URDOS_ESIPA_HTTP_DONE && h.status == c->status;
                if (ok && c->status == 200u && c->python_status == 200u) {
                    /* The body the card read is the one http.client read. */
                    ok = h.length == python_len && memcmp(body, python_body, python_len) == 0 && taken == len;
                } else if (ok && c->status == 200u) {
                    /* Where the two read another status (the table's reason), the body is the final response's, as in "ok". */
                    ok = h.length == V_HTTP_OK_PY_LEN && memcmp(body, V_HTTP_OK_PY, V_HTTP_OK_PY_LEN) == 0 && taken == len;
                }
                if (ok && c->status == c->python_status && c->status != 200u && c->status != 204u) {
                    ok = true;
                }
            } else {
                ok = st == URDOS_ESIPA_HTTP_FAILED && h.error == c->verdict;
            }
            if (!ok && all) {
                printf("http case %s, pieces of %zu: state %d status %u error %s\n", c->name, piece, (int)st, h.status,
                       urdos_esipa_http_error_name(h.error));
            }
            all = all && ok;
        }
        CHECK(all);
        if (c->verdict != TAKE && c->verdict < URDOS_ESIPA_HTTP_ERROR_COUNT) {
            provoked[c->verdict]++;
        }
        /* Where the card takes a response, its status is http.client's unless the table says why not. */
        if (c->verdict == TAKE && c->status != c->python_status) {
            CHECK(strcmp(c->name, "two_interim") == 0);
        }
    }
    /* Every refusal of URDOS_ESIPA_HTTP_ERRORS is provoked by a row, NONE apart. */
    for (i = 1u; i < URDOS_ESIPA_HTTP_ERROR_COUNT; i++) {
        if (provoked[i] == 0u) {
            printf("http refusal %s is provoked by no row\n", urdos_esipa_http_error_name((uint8_t)i));
        }
        CHECK(provoked[i] > 0u);
    }
    CHECK_EQ_U(sizeof(http_cases) / sizeof(http_cases[0]), 45u);
}

static void test_http_edges(void)
{
    urdos_esipa_http h;
    uint8_t head[URDOS_ESIPA_HEAD_MAX];
    size_t used = 7u;
    size_t n;
    size_t cut;
    char long_host[223];

    /* The heads of clause 6.1.1, held to the script's. */
    n = urdos_esipa_http_head(IPAE_HOST, strlen(IPAE_HOST), 443u, 100u, head, sizeof(head));
    CHECK(same(head, n, V_HEAD_100, V_HEAD_100_LEN));
    n = urdos_esipa_http_head(IPAE_HOST, strlen(IPAE_HOST), 443u, 0u, head, sizeof(head));
    CHECK(same(head, n, V_HEAD_0, V_HEAD_0_LEN));
    n = urdos_esipa_http_head(IPAE_HOST, strlen(IPAE_HOST), 8443u, 1234567u, head, sizeof(head));
    CHECK(same(head, n, V_HEAD_PORT, V_HEAD_PORT_LEN));
    /* Every room short of the head refuses it; no host, a NULL output too. */
    for (cut = 0u; cut < V_HEAD_100_LEN; cut++) {
        CHECK_EQ_U(urdos_esipa_http_head(IPAE_HOST, strlen(IPAE_HOST), 443u, 100u, head, cut), 0u);
    }
    CHECK_EQ_U(urdos_esipa_http_head(IPAE_HOST, 0u, 443u, 1u, head, sizeof(head)), 0u);
    CHECK_EQ_U(urdos_esipa_http_head(NULL, 3u, 443u, 1u, head, sizeof(head)), 0u);
    CHECK_EQ_U(urdos_esipa_http_head(IPAE_HOST, strlen(IPAE_HOST), 443u, 1u, NULL, sizeof(head)), 0u);
    /* The longest host the IPAe takes, with a port of five digits and a length of ten, fits URDOS_ESIPA_HEAD_MAX. */
    memset(long_host, 'a', sizeof(long_host) - 1u);
    long_host[sizeof(long_host) - 1u] = '\0';
    CHECK(urdos_esipa_http_head(long_host, URDOS_IPAE_HOST_MAX, 65535u, 0xFFFFFFFFu, head, sizeof(head)) > 0u);

    /* Nothing, one octet, a cut status line: more is needed; NULL with a length: refused. */
    urdos_esipa_http_begin(&h);
    CHECK_EQ_U(urdos_esipa_http_feed(&h, NULL, 0u, body, sizeof(body), &used), URDOS_ESIPA_HTTP_MORE);
    CHECK_EQ_U(used, 0u);
    CHECK_EQ_U(urdos_esipa_http_feed(&h, (const uint8_t *)"H", 1u, body, sizeof(body), &used), URDOS_ESIPA_HTTP_MORE);
    CHECK_EQ_U(urdos_esipa_http_feed(&h, (const uint8_t *)"TTP/1.1 20", 10u, body, sizeof(body), &used), URDOS_ESIPA_HTTP_MORE);
    urdos_esipa_http_begin(&h);
    CHECK_EQ_U(urdos_esipa_http_feed(&h, NULL, 3u, body, sizeof(body), &used), URDOS_ESIPA_HTTP_FAILED);
    /* A Content-Length that claims more than comes: still more is needed (the watchdog ends the wait). */
    {
        static const char claim[] = "HTTP/1.1 200 OK\r\nContent-Type: application/x-gsma-rsp-asn1\r\nContent-Length: 9\r\n\r\nBF4F";

        urdos_esipa_http_begin(&h);
        CHECK_EQ_U(urdos_esipa_http_feed(&h, (const uint8_t *)claim, strlen(claim), body, sizeof(body), &used), URDOS_ESIPA_HTTP_MORE);
        CHECK_EQ_U(used, strlen(claim));
        /* A body longer than the caller's room is refused before a byte of it is taken. */
        urdos_esipa_http_begin(&h);
        CHECK_EQ_U(urdos_esipa_http_feed(&h, (const uint8_t *)claim, strlen(claim), body, 8u, &used), URDOS_ESIPA_HTTP_FAILED);
        CHECK_EQ_U(h.error, URDOS_ESIPA_HTTP_ERROR_BODY_TOO_LONG);
    }
    /* Octets behind a whole response are not taken; a done or failed reader takes nothing more. */
    {
        static const char two[] = "HTTP/1.1 204 No Content\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n";
        size_t half = strlen(two) / 2u;

        urdos_esipa_http_begin(&h);
        CHECK_EQ_U(urdos_esipa_http_feed(&h, (const uint8_t *)two, strlen(two), body, sizeof(body), &used), URDOS_ESIPA_HTTP_DONE);
        CHECK_EQ_U(used, half);
        CHECK_EQ_U(urdos_esipa_http_feed(&h, (const uint8_t *)two, strlen(two), body, sizeof(body), &used), URDOS_ESIPA_HTTP_DONE);
        CHECK_EQ_U(used, 0u);
        h.state = 12u;
        CHECK_EQ_U(urdos_esipa_http_feed(&h, (const uint8_t *)two, 1u, body, sizeof(body), &used), URDOS_ESIPA_HTTP_FAILED);
        CHECK_EQ_U(used, 0u);
    }
    /* Connection: close and HTTP/1.0 say the connection does not persist; keep-alive alone does not. */
    {
        static const char closing[] = "HTTP/1.1 204 No Content\r\nConnection: Keep-Alive ,close\r\n\r\n";
        static const char kept[] = "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n";
        static const char older[] = "HTTP/1.0 204 No Content\r\n\r\n";

        urdos_esipa_http_begin(&h);
        CHECK_EQ_U(urdos_esipa_http_feed(&h, (const uint8_t *)closing, strlen(closing), body, sizeof(body), &used), URDOS_ESIPA_HTTP_DONE);
        CHECK(h.close);
        urdos_esipa_http_begin(&h);
        CHECK_EQ_U(urdos_esipa_http_feed(&h, (const uint8_t *)kept, strlen(kept), body, sizeof(body), &used), URDOS_ESIPA_HTTP_DONE);
        CHECK(!h.close);
        urdos_esipa_http_begin(&h);
        CHECK_EQ_U(urdos_esipa_http_feed(&h, (const uint8_t *)older, strlen(older), body, sizeof(body), &used), URDOS_ESIPA_HTTP_DONE);
        CHECK(h.close);
    }
    CHECK(strcmp(urdos_esipa_http_error_name(URDOS_ESIPA_HTTP_ERROR_COUNT), "unknown") == 0);
}

/* ---- the codec ---- */

/* The EimPackageResult of a ProvideEimPackageResult, behind its EID. */
static bool provided_result(const uint8_t *v, size_t len, const uint8_t **result, size_t *result_len)
{
    urdos_der_item whole;
    urdos_der_item item;
    urdos_der_walk walk;

    if (urdos_der_in_whole(v, len, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 80u), &whole) != URDOS_DER_FITS) {
        return false;
    }
    urdos_der_walk_begin(&walk, whole.value, whole.length);
    if (!urdos_der_walk_take(&walk, URDOS_DER_TAG(0x40u, 26u), &item) || walk.state != URDOS_DER_IN_ITEM) {
        return false;
    }
    *result = walk.item.whole;
    *result_len = walk.item.whole_length;
    return true;
}

static void cut_is_bad(const uint8_t *v, size_t len)
{
    urdos_esipa_package_answer a;
    uint8_t longer[64];
    size_t n;

    /* Nothing, one octet, a cut head, every cut, an over-claiming length, an octet behind: no GetEimPackageResponse. */
    urdos_esipa_read_package_answer(NULL, 0u, &a);
    CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_BAD);
    for (n = 0u; n < len; n++) {
        urdos_esipa_read_package_answer(v, n, &a);
        CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_BAD);
    }
    if (len + 1u <= sizeof(longer)) {
        memcpy(longer, v, len);
        longer[len] = 0x00u;
        urdos_esipa_read_package_answer(longer, len + 1u, &a);
        CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_BAD);
        longer[2] = (uint8_t)(longer[2] + 1u);
        urdos_esipa_read_package_answer(longer, len, &a);
        CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_BAD);
    }
}

static void test_codec(void)
{
    static const struct {
        const uint8_t *v;
        size_t len;
        int64_t value;
        bool named;
    } errors[] = {
        { V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN, 1, true }, { V_GOT_EID_NOT_FOUND, V_GOT_EID_NOT_FOUND_LEN, 2, true },
        { V_GOT_INVALID_EID, V_GOT_INVALID_EID_LEN, 3, true }, { V_GOT_MISSING_EID, V_GOT_MISSING_EID_LEN, 4, true },
        { V_GOT_UNDEFINED, V_GOT_UNDEFINED_LEN, 127, true },   { V_GOT_UNNAMED, V_GOT_UNNAMED_LEN, 9, false },
    };
    static const int64_t named[] = {
#define ROW(name, value) (value),
        URDOS_ESIPA_PACKAGE_ERRORS(ROW)
#undef ROW
    };
    urdos_esipa_package_answer a;
    urdos_esipa_provide_answer p;
    uint8_t buf[600];
    urdos_der_out w;
    size_t mark;
    size_t i;
    static const uint8_t eid[16] = { 0x89u, 0x04u, 0x90u, 0x32u, 0x85u, 0x82u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x47u };

    /* GetEimPackageResponse.eimPackageError, every named number of clause 6.3.2.6 and one it does not name. */
    CHECK_EQ_U(sizeof(named) / sizeof(named[0]), 5u);
    for (i = 0u; i < sizeof(errors) / sizeof(errors[0]); i++) {
        urdos_esipa_read_package_answer(errors[i].v, errors[i].len, &a);
        CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_ERROR);
        CHECK(a.error == errors[i].value && a.error_named == errors[i].named);
        if (i < 5u) {
            CHECK(named[i] == errors[i].value);
        }
        cut_is_bad(errors[i].v, errors[i].len);
    }
    urdos_esipa_read_package_answer(V_GOT_DP, V_GOT_DP_LEN, &a);
    CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_PACKAGE);
    CHECK(a.item.data == &V_GOT_DP[4] && a.item.len == V_GOT_DP_LEN - 4u);
    urdos_esipa_read_package_answer(V_GOT_DATA, V_GOT_DATA_LEN, &a);
    CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_DATA_REQUEST);
    CHECK(a.tags.len == 5u && a.tags.data[0] == 0x84u && a.transaction_id.len == 1u && a.transaction_id.data[0] == 0x77u);
    cut_is_bad(V_GOT_DATA, V_GOT_DATA_LEN);
    urdos_esipa_read_package_answer(V_GOT_TRIGGER, V_GOT_TRIGGER_LEN, &a);
    CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_TRIGGER);
    CHECK(a.transaction_id.len == 1u && a.transaction_id.data[0] == 0x77u);
    urdos_esipa_read_package_answer(V_GOT_LATER, V_GOT_LATER_LEN, &a);
    CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_UNKNOWN);
    urdos_esipa_read_package_answer(V_GOT_DAMAGED, V_GOT_DAMAGED_LEN, &a);
    CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_DAMAGED);
    urdos_esipa_read_package_answer(V_GOT_NOT_PACKAGE, V_GOT_NOT_PACKAGE_LEN, &a);
    CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_PACKAGE);
    /* Two alternatives in one, and none: no GetEimPackageResponse. */
    {
        static const uint8_t two[] = { 0xBFu, 0x4Fu, 0x06u, 0x02u, 0x01u, 0x01u, 0x02u, 0x01u, 0x01u };
        static const uint8_t none[] = { 0xBFu, 0x4Fu, 0x00u };
        static const uint8_t bad_integer[] = { 0xBFu, 0x4Fu, 0x04u, 0x02u, 0x02u, 0x00u, 0x01u };

        urdos_esipa_read_package_answer(two, sizeof(two), &a);
        CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_BAD);
        urdos_esipa_read_package_answer(none, sizeof(none), &a);
        CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_BAD);
        urdos_esipa_read_package_answer(bad_integer, sizeof(bad_integer), &a);
        CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_BAD);
    }

    /* ProvideEimPackageResultResponse, every alternative, and the acknowledgements one by one. */
    urdos_esipa_read_provide_answer(V_ACK_1_2_9, V_ACK_1_2_9_LEN, &p);
    CHECK_EQ_U(p.provided, URDOS_ESIPA_ACKED);
    {
        static const uint32_t expected[] = { 1u, 2u, 9u };
        size_t at = 0u;
        uint32_t seq = 0u;
        bool in_range = false;

        for (i = 0u; i < 3u; i++) {
            CHECK_EQ_U(urdos_esipa_next_ack(&p.acks, &at, &seq, &in_range), 1u);
            CHECK(in_range && seq == expected[i]);
        }
        CHECK_EQ_U(urdos_esipa_next_ack(&p.acks, &at, &seq, &in_range), 0u);
    }
    urdos_esipa_read_provide_answer(V_ACK_OUT, V_ACK_OUT_LEN, &p);
    {
        static const bool in[] = { false, false, false, true };
        size_t at = 0u;
        uint32_t seq = 0u;
        bool in_range = true;

        for (i = 0u; i < 4u; i++) {
            CHECK_EQ_U(urdos_esipa_next_ack(&p.acks, &at, &seq, &in_range), 1u);
            CHECK(in_range == in[i]);
        }
        CHECK_EQ_U(seq, 2u);
    }
    {
        static const uint8_t wrong_tag[] = { 0x81u, 0x01u, 0x01u };
        static const uint8_t cut[] = { 0x80u, 0x02u, 0x01u };
        urdos_esipa_octets o;
        size_t at = 0u;
        uint32_t seq;
        bool in_range;

        o.data = wrong_tag;
        o.len = sizeof(wrong_tag);
        CHECK(urdos_esipa_next_ack(&o, &at, &seq, &in_range) == -1);
        o.data = cut;
        o.len = sizeof(cut);
        at = 0u;
        CHECK(urdos_esipa_next_ack(&o, &at, &seq, &in_range) == -1);
        o.len = 0u;
        at = 0u;
        CHECK_EQ_U(urdos_esipa_next_ack(&o, &at, &seq, &in_range), 0u);
    }
    urdos_esipa_read_provide_answer(V_ACK_NONE, V_ACK_NONE_LEN, &p);
    CHECK(p.provided == URDOS_ESIPA_ACKED && p.acks.len == 0u);
    urdos_esipa_read_provide_answer(V_EMPTY, V_EMPTY_LEN, &p);
    CHECK_EQ_U(p.provided, URDOS_ESIPA_EMPTY);
    urdos_esipa_read_provide_answer(V_PROVIDE_EID_NOT_FOUND, V_PROVIDE_EID_NOT_FOUND_LEN, &p);
    CHECK(p.provided == URDOS_ESIPA_REFUSED && p.error == 2 && p.error_named);
    urdos_esipa_read_provide_answer(V_PROVIDE_REFUSED_UNDEFINED, V_PROVIDE_REFUSED_UNDEFINED_LEN, &p);
    CHECK(p.provided == URDOS_ESIPA_REFUSED && p.error == 127 && p.error_named);
    urdos_esipa_read_provide_answer(V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN, &p);
    CHECK_EQ_U(p.provided, URDOS_ESIPA_NOT_ONE);
    urdos_esipa_read_provide_answer(NULL, 0u, &p);
    CHECK_EQ_U(p.provided, URDOS_ESIPA_NOT_ONE);
    for (i = 0u; i < V_ACK_1_LEN; i++) {
        urdos_esipa_read_provide_answer(V_ACK_1, i, &p);
        CHECK_EQ_U(p.provided, URDOS_ESIPA_NOT_ONE);
    }

    /* The writers against the module's octets. */
    urdos_der_out_begin(&w, buf, sizeof(buf));
    urdos_esipa_write_get_package(&w, eid);
    CHECK(written(&w, V_GET, V_GET_LEN));
    {
        urdos_esipa_octets tx = { (const uint8_t *)"\x77", 1u };

        urdos_der_out_begin(&w, buf, sizeof(buf));
        mark = urdos_der_out_mark(&w);
        urdos_esipa_write_result_error(&w, &tx, URDOS_ESIPA_RESULT_ERROR_UNKNOWN_PACKAGE);
        urdos_esipa_write_provide(&w, mark, eid);
        CHECK(written(&w, V_PROVIDE_UNKNOWN_TX, V_PROVIDE_UNKNOWN_TX_LEN));
    }
    {
        static const struct {
            uint8_t code;
            const uint8_t *v;
            size_t len;
        } results[] = {
            { URDOS_ESIPA_RESULT_ERROR_INVALID_PACKAGE_FORMAT, V_PROVIDE_INVALID, V_PROVIDE_INVALID_LEN },
            { URDOS_ESIPA_RESULT_ERROR_UNKNOWN_PACKAGE, V_PROVIDE_UNKNOWN, V_PROVIDE_UNKNOWN_LEN },
            { URDOS_ESIPA_RESULT_ERROR_UNDEFINED_ERROR, V_PROVIDE_UNDEFINED, V_PROVIDE_UNDEFINED_LEN },
        };
        static const uint8_t codes[] = {
#define ROW(name, value) (value),
            URDOS_ESIPA_RESULT_ERRORS(ROW)
#undef ROW
        };

        /* EimPackageResultErrorCode whole: 3 of 3 written, each held to the module's. */
        CHECK_EQ_U(sizeof(codes), 3u);
        for (i = 0u; i < 3u; i++) {
            CHECK_EQ_U(results[i].code, codes[i]);
            urdos_der_out_begin(&w, buf, sizeof(buf));
            mark = urdos_der_out_mark(&w);
            urdos_esipa_write_result_error(&w, NULL, results[i].code);
            urdos_esipa_write_provide(&w, mark, eid);
            CHECK(written(&w, results[i].v, results[i].len));
        }
    }
    urdos_der_out_begin(&w, buf, sizeof(buf));
    mark = urdos_der_out_mark(&w);
    urdos_der_out_raw(&w, V_PIR, V_PIR_LEN);
    urdos_esipa_write_notification(&w, mark);
    CHECK(written(&w, V_NOTIFY_PIR, V_NOTIFY_PIR_LEN));
    urdos_der_out_begin(&w, buf, sizeof(buf));
    urdos_esipa_write_capabilities(&w);
    CHECK(written(&w, V_CAPABILITIES, V_CAPABILITIES_LEN));
    {
        urdos_esipa_package_answer got;
        uint32_t token = 1u;

        urdos_esipa_octets info1 = { V_INFO1, V_INFO1_LEN };

        urdos_esipa_read_package_answer(V_GOT_DATA, V_GOT_DATA_LEN, &got);
        urdos_der_out_begin(&w, buf, sizeof(buf));
        mark = urdos_der_out_mark(&w);
        /* euiccInfo1 is one of the asked items the IPAe gives (the e2e test has the card's own answer in it). */
        urdos_esipa_write_data_items(&w, &got.tags, &got.transaction_id, &token, NULL, &info1, NULL);
        urdos_esipa_write_provide(&w, mark, eid);
        CHECK(written(&w, V_PROVIDE_DATA, V_PROVIDE_DATA_LEN));
        urdos_esipa_read_package_answer(V_GOT_DATA_BAD_TAGS, V_GOT_DATA_BAD_TAGS_LEN, &got);
        CHECK_EQ_U(got.got, URDOS_ESIPA_GOT_DATA_REQUEST);
        urdos_der_out_begin(&w, buf, sizeof(buf));
        mark = urdos_der_out_mark(&w);
        urdos_esipa_write_data_response(&w, &got.tags, &got.transaction_id, &token);
        urdos_esipa_write_provide(&w, mark, eid);
        CHECK(written(&w, V_PROVIDE_DATA_BAD_TAGS, V_PROVIDE_DATA_BAD_TAGS_LEN));
    }
    /* What a kept result says of itself: the result of V_PROVIDE_DP (behind its EID) names eim1 and seq 1. */
    {
        urdos_esipa_octets eim_id;
        bool has_seq = false;
        uint32_t seq = 0u;
        const uint8_t *result = NULL;
        size_t len = 0u;

        CHECK(provided_result(V_PROVIDE_DP, V_PROVIDE_DP_LEN, &result, &len));
        CHECK(urdos_esipa_result_about(result, len, &eim_id, &has_seq, &seq));
        CHECK(has_seq && seq == 1u && eim_id.len == 17u && memcmp(eim_id.data, "eim1.example.test", 17u) == 0);
        CHECK(provided_result(V_PROVIDE_WRONG_EID, V_PROVIDE_WRONG_EID_LEN, &result, &len));
        CHECK(urdos_esipa_result_about(result, len, &eim_id, &has_seq, &seq) && !has_seq && eim_id.len == 17u);
        for (i = 0u; i < len; i++) {
            CHECK(!urdos_esipa_result_about(result, i, &eim_id, &has_seq, &seq));
        }
    }
    /* The data items of clause 2.11.1.2: 11 rows, every one built (tests/test_ipae_w20.py holds each item to asn1tools). */
    {
        static const struct {
            unsigned tag;
            bool built;
        } items[] = {
#define ROW(tag, name, built) { (tag), (built) },
            URDOS_ESIPA_DATA_ITEMS(ROW)
#undef ROW
        };
        unsigned built = 0u;

        CHECK_EQ_U(sizeof(items) / sizeof(items[0]), 11u);
        for (i = 0u; i < sizeof(items) / sizeof(items[0]); i++) {
            built += items[i].built ? 1u : 0u;
        }
        CHECK_EQ_U(built, 11u);
    }
}

/* ---- the reasons that count towards a rollback: the whole table classified ---- */

static void test_unreachable_rows(void)
{
    static const struct {
        uint8_t reason;
        bool unreachable;
    } rows[] = {
        { URDOS_IPAE_REASON_NONE, false },          { URDOS_IPAE_REASON_DONE, false },
        { URDOS_IPAE_REASON_MISSING_MECHANISM, false }, { URDOS_IPAE_REASON_EVENT_LIST, false },
        { URDOS_IPAE_REASON_NO_EIM, false },        { URDOS_IPAE_REASON_HOST_TOO_LONG, false },
        { URDOS_IPAE_REASON_HOST_INVALID, false },  { URDOS_IPAE_REASON_NO_DNS_SOURCE, false },
        { URDOS_IPAE_REASON_NO_DNS_SERVER, true },  { URDOS_IPAE_REASON_DNS_ANSWER, true },
        { URDOS_IPAE_REASON_REFUSED_RETRY, true },  { URDOS_IPAE_REASON_REFUSED_PERMANENT, false },
        { URDOS_IPAE_REASON_NO_SERVICE, true },     { URDOS_IPAE_REASON_NOT_UNDERSTOOD, false },
        { URDOS_IPAE_REASON_UNANSWERED, true },     { URDOS_IPAE_REASON_MISSING_DATA, false },
        { URDOS_IPAE_REASON_LINK_DROPPED, true },   { URDOS_IPAE_REASON_NO_DATA, true },
        { URDOS_IPAE_REASON_TLS, true },            { URDOS_IPAE_REASON_ESIPA, false },
        { URDOS_IPAE_REASON_REFRESH, false },
    };
    size_t i;

    CHECK_EQ_U(sizeof(rows) / sizeof(rows[0]), URDOS_IPAE_REASON_COUNT);
    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        CHECK_EQ_U(rows[i].reason, i);
        CHECK_EQ_U(urdos_esipa_unreachable(rows[i].reason), rows[i].unreachable);
    }
    CHECK(!urdos_esipa_unreachable(URDOS_IPAE_REASON_COUNT));
}

void test_esipa_e2e(void);

void test_esipa_g84(void)
{
    test_http_cases();
    test_http_edges();
    test_codec();
    test_unreachable_rows();
    SGP26_SUITE(test_esipa_e2e);
}
