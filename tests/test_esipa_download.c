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
 * UrdOS tests: the IPAe's side of the indirect profile download (urdos/esipa.h, core/src/esipa_download.c) against the
 * vectors of tools/vectors/esipa_download.py (asn1tools on the SGP.32 v1.3 module): the code tables whole, the triggers and
 * the Activation Codes of SGP.22 v2.7 clause 4.1, the cutter of the bound profile package (SGP.22 v2.7 clause 2.5.5) in
 * every piece size with the faults it refuses, and the body of a response read in pieces. The download end to end runs in
 * tests/test_ipae_download.py (urdos-host with the IPAe) and, for what needs no SM-DP+, in tests/test_esipa_e2e.c.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "urdos/der_out.h"
#include "urdos/es10_rsp.h"
#include "urdos/esipa.h"

#include "vectors/esipa_download.inc"

/* ---- the tables, against the module's own lists ---- */

typedef struct {
    const char *name;
    long value;
} named_row;

static void same_rows(const named_row *mine, size_t mine_count, const named_row *module, size_t module_count)
{
    size_t i;

    CHECK_EQ_U(mine_count, module_count);
    for (i = 0u; i < mine_count && i < module_count; i++) {
        CHECK(strcmp(mine[i].name, module[i].name) == 0);
        CHECK_EQ_U(mine[i].value, module[i].value);
    }
}

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define ROW2(name, value) { #name, (value) },
#define ROW3(name, value, built) { #name, (value) },
#define BITROW2(bit, name) { #name, (long)(bit) },
#define BITROW3(bit, name, built) { #name, (long)(bit) },

static void test_download_tables(void)
{
    {
        static const named_row mine[] = { URDOS_ESIPA_INITIATE_ERRORS(ROW2) };
        static const named_row module[] = { ESIPA_DL_INITIATE_ROWS(ROW2) };

        same_rows(mine, COUNT(mine), module, COUNT(module));
    }
    {
        static const named_row mine[] = { URDOS_ESIPA_AUTHENTICATE_ERRORS(ROW2) };
        static const named_row module[] = { ESIPA_DL_AUTHENTICATE_ROWS(ROW2) };

        same_rows(mine, COUNT(mine), module, COUNT(module));
    }
    {
        static const named_row mine[] = { URDOS_ESIPA_BPP_ERRORS(ROW2) };
        static const named_row module[] = { ESIPA_DL_BPP_ROWS(ROW2) };

        same_rows(mine, COUNT(mine), module, COUNT(module));
    }
    {
        static const named_row mine[] = { URDOS_ESIPA_CANCEL_ERRORS(ROW2) };
        static const named_row module[] = { ESIPA_DL_CANCEL_ROWS(ROW2) };

        same_rows(mine, COUNT(mine), module, COUNT(module));
    }
    {
        static const named_row mine[] = { URDOS_ESIPA_DOWNLOAD_ERRORS(ROW3) };
        static const named_row module[] = { ESIPA_DL_DOWNLOAD_ROWS(ROW2) };

        same_rows(mine, COUNT(mine), module, COUNT(module));
    }
    {
        static const named_row mine[] = { URDOS_ESIPA_FEATURES(BITROW3) };
        static const named_row module[] = { ESIPA_DL_FEATURE_ROWS(BITROW2) };

        same_rows(mine, COUNT(mine), module, COUNT(module));
    }
    {
        static const named_row mine[] = { URDOS_ESIPA_PROTOCOLS(BITROW3) };
        static const named_row module[] = { ESIPA_DL_PROTOCOL_ROWS(BITROW2) };

        same_rows(mine, COUNT(mine), module, COUNT(module));
    }
    /* The triggers: the module's three alternatives, and the empty trigger of clause 3.2.3.2 step 3 ahead of them. */
    {
        static const named_row mine[] = { URDOS_ESIPA_TRIGGERS(BITROW3) };
        static const named_row module[] = { ESIPA_DL_TRIGGER_ROWS(BITROW2) };

        CHECK(strcmp(mine[0].name, "EMPTY") == 0);
        same_rows(&mine[1], COUNT(mine) - 1u, module, COUNT(module));
    }
}

/*
 * The reactions, by clause 3.2.3.3's Start Conditions read here: every code of InitiateAuthentication stops; of
 * AuthenticateClient pprNotAllowed cancels with pprNotAllowed and any other with undefinedReason; of
 * GetBoundProfilePackage metadataMismatch with metadataMismatch and any other with undefinedReason.
 */
static void test_reactions(void)
{
    static const long initiate[] = {
#define VALUE(name, value) (value),
        URDOS_ESIPA_INITIATE_ERRORS(VALUE)
    };
    static const long authenticate[] = { URDOS_ESIPA_AUTHENTICATE_ERRORS(VALUE) };
    static const long bpp[] = { URDOS_ESIPA_BPP_ERRORS(VALUE)
#undef VALUE
    };
    static const long unnamed[] = { 0, -1, 12, 17, 99, 128, 0x7FFFFFFF };
    size_t i;
    unsigned cancels = 0u;

    for (i = 0u; i < COUNT(initiate); i++) {
        CHECK_EQ_U(urdos_esipa_reaction_of(1u, initiate[i]), URDOS_ESIPA_STOP);
    }
    for (i = 0u; i < COUNT(authenticate); i++) {
        uint8_t r = urdos_esipa_reaction_of(2u, authenticate[i]);

        CHECK_EQ_U(r, (authenticate[i] == 50) ? URDOS_ESIPA_CANCEL_PPR : URDOS_ESIPA_CANCEL_UNDEFINED);
        cancels += (r == URDOS_ESIPA_CANCEL_PPR) ? 1u : 0u;
    }
    for (i = 0u; i < COUNT(bpp); i++) {
        uint8_t r = urdos_esipa_reaction_of(3u, bpp[i]);

        CHECK_EQ_U(r, (bpp[i] == 50) ? URDOS_ESIPA_CANCEL_METADATA : URDOS_ESIPA_CANCEL_UNDEFINED);
        cancels += (r == URDOS_ESIPA_CANCEL_METADATA) ? 1u : 0u;
    }
    CHECK_EQ_U(cancels, 2u);
    for (i = 0u; i < COUNT(unnamed); i++) {
        CHECK_EQ_U(urdos_esipa_reaction_of(1u, unnamed[i]), URDOS_ESIPA_STOP);
        CHECK_EQ_U(urdos_esipa_reaction_of(2u, unnamed[i]), URDOS_ESIPA_CANCEL_UNDEFINED);
        CHECK_EQ_U(urdos_esipa_reaction_of(3u, unnamed[i]), URDOS_ESIPA_CANCEL_UNDEFINED);
        CHECK_EQ_U(urdos_esipa_reaction_of(0u, unnamed[i]), URDOS_ESIPA_STOP);
    }
    /* The CancelSessionReason of each (SGP.22 v2.7 clause 5.7.14, urdos/es10_rsp.h); the IPA uses none of the first three. */
    CHECK_EQ_U(urdos_esipa_cancel_reason(URDOS_ESIPA_STOP), 0xFFu);
    CHECK_EQ_U(urdos_esipa_cancel_reason(URDOS_ESIPA_CANCEL_UNDEFINED), URDOS_ES10_CANCEL_UNDEFINED_REASON);
    CHECK_EQ_U(urdos_esipa_cancel_reason(URDOS_ESIPA_CANCEL_PPR), URDOS_ES10_CANCEL_PPR_NOT_ALLOWED);
    CHECK_EQ_U(urdos_esipa_cancel_reason(URDOS_ESIPA_CANCEL_METADATA), URDOS_ES10_CANCEL_METADATA_MISMATCH);
    CHECK_EQ_U(urdos_esipa_cancel_reason(URDOS_ESIPA_CANCEL_LOAD), URDOS_ES10_CANCEL_LOAD_BPP_EXECUTION_ERROR);
    CHECK_EQ_U(urdos_esipa_cancel_reason(0u), 0xFFu);
    CHECK_EQ_U(URDOS_ES10_CANCEL_UNDEFINED_REASON, 127u);
    CHECK_EQ_U(URDOS_ES10_CANCEL_PPR_NOT_ALLOWED, 3u);
    CHECK_EQ_U(URDOS_ES10_CANCEL_METADATA_MISMATCH, 4u);
    CHECK_EQ_U(URDOS_ES10_CANCEL_LOAD_BPP_EXECUTION_ERROR, 5u);
}

static void test_capabilities(void)
{
    uint8_t buf[32];
    urdos_der_out w;
    const uint8_t *data;
    size_t len = 0u;
    unsigned features = 0u;
    unsigned protocols = 0u;

    urdos_der_out_begin(&w, buf, sizeof(buf));
    urdos_esipa_write_capabilities(&w);
    data = urdos_der_out_data(&w, &len);
    CHECK(data != NULL && len == D_CAPABILITIES_LEN && memcmp(data, D_CAPABILITIES, len) == 0);
#define BUILT(bit, name, built) features += (built) ? 1u : 0u;
    URDOS_ESIPA_FEATURES(BUILT)
#undef BUILT
#define BUILT(bit, name, built) protocols += (built) ? 1u : 0u;
    URDOS_ESIPA_PROTOCOLS(BUILT)
#undef BUILT
    CHECK_EQ_U(features, 4u);
    /* ipaInjectCoaps (A404) beside ipaRetrieveHttps and ipaInjectHttps: ipaRetrieveCoaps (A75). */
    CHECK_EQ_U(protocols, 4u);
    /* The items of IpaEuiccData the indirect download adds: defaultSmdpAddress '81' and euiccInfo1 'BF20' (clause 2.11.2.2), each when given. */
    {
        urdos_esipa_octets tags = { D_DATA_TAGS, D_DATA_TAGS_LEN };
        urdos_esipa_octets dp = { (const uint8_t *)"dp.example.test", 15u };
        urdos_esipa_octets info1 = { D_DATA_INFO1, D_DATA_INFO1_LEN };
        urdos_esipa_octets none = { NULL, 0u };
        uint8_t out[200];

        urdos_der_out_begin(&w, out, sizeof(out));
        urdos_esipa_write_data_items(&w, &tags, NULL, NULL, &dp, &info1, NULL);
        data = urdos_der_out_data(&w, &len);
        CHECK(data != NULL && len == D_DATA_ITEMS_LEN && memcmp(data, D_DATA_ITEMS, len) == 0);
        urdos_der_out_begin(&w, out, sizeof(out));
        urdos_esipa_write_data_items(&w, &tags, NULL, NULL, &none, &info1, NULL);
        data = urdos_der_out_data(&w, &len);
        CHECK(data != NULL && len == D_DATA_NO_DP_LEN && memcmp(data, D_DATA_NO_DP, len) == 0);
        urdos_der_out_begin(&w, out, sizeof(out));
        urdos_esipa_write_data_items(&w, &tags, NULL, NULL, NULL, &info1, NULL);
        data = urdos_der_out_data(&w, &len);
        CHECK(data != NULL && len == D_DATA_NO_DP_LEN && memcmp(data, D_DATA_NO_DP, len) == 0);
    }
    /* deviceInfo 'A9', the last member of IpaEuiccData: the TAC and no capabilities; none without a TAC. */
    {
        urdos_esipa_octets tags = { D_DATA_A9_TAGS, D_DATA_A9_TAGS_LEN };
        uint8_t out[64];

        urdos_der_out_begin(&w, out, sizeof(out));
        urdos_esipa_write_data_items(&w, &tags, NULL, NULL, NULL, NULL, D_TAC);
        data = urdos_der_out_data(&w, &len);
        CHECK(data != NULL && len == D_DATA_A9_LEN && memcmp(data, D_DATA_A9, len) == 0);
        urdos_der_out_begin(&w, out, sizeof(out));
        urdos_esipa_write_data_items(&w, &tags, NULL, NULL, NULL, NULL, NULL);
        data = urdos_der_out_data(&w, &len);
        CHECK(data != NULL && len == D_DATA_NO_A9_LEN && memcmp(data, D_DATA_NO_A9, len) == 0);
        /* Not asked for: not given, a TAC or not. */
        tags.data = D_DATA_TAGS;
        tags.len = D_DATA_TAGS_LEN;
        urdos_der_out_begin(&w, out, sizeof(out));
        urdos_esipa_write_data_items(&w, &tags, NULL, NULL, NULL, NULL, D_TAC);
        data = urdos_der_out_data(&w, &len);
        CHECK(data != NULL && len == D_DATA_NO_A9_LEN && memcmp(data, D_DATA_NO_A9, len) == 0);
    }
}

/* ---- the triggers ---- */

static void test_triggers(void)
{
    static const struct {
        const uint8_t *data;
        size_t len;
        uint8_t kind;
        const char *address;
    } cases[] = {
#define CASE(symbol, kind, address) { symbol, symbol##_LEN, (kind), (address) },
        ESIPA_DL_TRIGGER_CASES(CASE)
#undef CASE
    };
    size_t i;
    unsigned kinds[URDOS_ESIPA_TRIGGER_DAMAGED + 1u];

    memset(kinds, 0, sizeof(kinds));
    for (i = 0u; i < COUNT(cases); i++) {
        urdos_esipa_package_answer a;
        urdos_esipa_octets address;
        uint8_t kind;

        urdos_esipa_read_package_answer(cases[i].data, cases[i].len, &a);
        CHECK_EQ_U(a.got, URDOS_ESIPA_GOT_TRIGGER);
        kind = urdos_esipa_trigger_of(&a.download, &address);
        CHECK_EQ_U(kind, cases[i].kind);
        if (kind <= URDOS_ESIPA_TRIGGER_DAMAGED) {
            kinds[kind]++;
        }
        if (cases[i].address != NULL) {
            CHECK(address.data != NULL && address.len == strlen(cases[i].address) && memcmp(address.data, cases[i].address, address.len) == 0);
        } else {
            CHECK(address.data == NULL && address.len == 0u);
        }
    }
    /* Every kind has a case. */
    for (i = 0u; i <= URDOS_ESIPA_TRIGGER_DAMAGED; i++) {
        CHECK(kinds[i] > 0u);
    }
    /* The boundaries: no trigger data, none at all, one octet, a cut head, a length beyond what is there. */
    {
        static const uint8_t one[] = { 0x80u };
        static const uint8_t cut[] = { 0x80u, 0x82u, 0x01u };
        static const uint8_t over[] = { 0x80u, 0x05u, '1', '$', 'A' };
        static const uint8_t ac_short[] = { 0x80u, 0x03u, '1', '$', 'A' };
        urdos_esipa_octets d;
        urdos_esipa_octets address;

        CHECK_EQ_U(urdos_esipa_trigger_of(NULL, &address), URDOS_ESIPA_TRIGGER_EMPTY);
        d.data = NULL;
        d.len = 0u;
        CHECK_EQ_U(urdos_esipa_trigger_of(&d, &address), URDOS_ESIPA_TRIGGER_EMPTY);
        d.data = one;
        d.len = 0u;
        CHECK_EQ_U(urdos_esipa_trigger_of(&d, &address), URDOS_ESIPA_TRIGGER_DAMAGED);
        d.len = sizeof(one);
        CHECK_EQ_U(urdos_esipa_trigger_of(&d, &address), URDOS_ESIPA_TRIGGER_DAMAGED);
        d.data = cut;
        d.len = sizeof(cut);
        CHECK_EQ_U(urdos_esipa_trigger_of(&d, &address), URDOS_ESIPA_TRIGGER_DAMAGED);
        d.data = over;
        d.len = sizeof(over);
        CHECK_EQ_U(urdos_esipa_trigger_of(&d, &address), URDOS_ESIPA_TRIGGER_DAMAGED);
        d.data = ac_short;
        d.len = sizeof(ac_short);
        CHECK_EQ_U(urdos_esipa_trigger_of(&d, &address), URDOS_ESIPA_TRIGGER_DAMAGED);
        CHECK(address.data == NULL);
    }
}

/* ---- the cutter ---- */

typedef struct {
    unsigned segments;
    size_t at;     /* octets of the expected segments matched */
    bool wrong;    /* a segment that is not the expected one */
    bool done;
    bool bad;
    bool error;
    int64_t code;
    bool tid;
    bool tid_wrong;
} cut_run;

/*
 * The client's way with the stream (core/src/esipa_download.c): pieces of `piece` octets appended while the held octets
 * leave room for them, the cutter run on what is held, each segment taken off the front.
 */
static void run_cutter(const uint8_t *answer, size_t len, size_t piece, const uint8_t *expected, const uint16_t *lengths, size_t count,
                       cut_run *r)
{
    static uint8_t held[URDOS_ESIPA_HELD_MAX];
    urdos_esipa_cut cut;
    size_t n = 0u;
    size_t fed = 0u;
    unsigned rounds = 0u;

    memset(r, 0, sizeof(*r));
    urdos_esipa_cut_begin(&cut);
    while (!r->done && !r->bad && rounds++ < 100000u) {
        size_t take = 0u;
        int64_t code = 0;
        urdos_esipa_octets tid = { NULL, 0u };
        urdos_esipa_cut_result res = urdos_esipa_cut_next(&cut, held, n, &take, &code, &tid);

        if (tid.data != NULL) {
            r->tid = true;
            r->tid_wrong = tid.len != D_BPP_TID_LEN || memcmp(tid.data, D_BPP_TID, D_BPP_TID_LEN) != 0;
        }
        switch (res) {
        case URDOS_ESIPA_CUT_NEED:
            if (take == 0u) {
                size_t k = len - fed;

                if (k == 0u) {
                    return;
                }
                k = (k > piece) ? piece : k;
                if (k > sizeof(held) - n) {
                    k = sizeof(held) - n;
                }
                if (k == 0u) {
                    r->wrong = true;
                    return;
                }
                memcpy(&held[n], &answer[fed], k);
                n += k;
                fed += k;
                continue;
            }
            break;
        case URDOS_ESIPA_CUT_SEGMENT:
            if (r->segments >= count || lengths[r->segments] != take || memcmp(held, &expected[r->at], take) != 0) {
                r->wrong = true;
            } else {
                r->at += take;
            }
            r->segments++;
            break;
        case URDOS_ESIPA_CUT_ERROR:
            r->error = true;
            r->code = code;
            break;
        case URDOS_ESIPA_CUT_DONE:
            /* Whole with nothing held: an octet that comes after it is refused at the next call (CUT_END with octets held). */
            if (fed == len) {
                r->done = true;
            } else {
                size_t k = len - fed;

                k = (k > piece) ? piece : k;
                memcpy(&held[n], &answer[fed], k);
                n += k;
                fed += k;
            }
            break;
        case URDOS_ESIPA_CUT_BAD:
            r->bad = true;
            break;
        default:
            break;
        }
        if (take > n) {
            r->wrong = true;
            return;
        }
        memmove(held, &held[take], n - take);
        n -= take;
    }
}

static const size_t pieces[] = { 1u, 2u, 3u, 5u, 7u, 13u, 64u, 100u, 237u, 240u, 255u, 1000u, 0x100000u };

static void test_cutter(void)
{
    static const struct {
        const uint8_t *answer;
        size_t len;
        const uint8_t *segments;
        size_t segments_len;
        const uint16_t *lengths;
        size_t count;
        bool tid;
    } packages[] = {
#define PACKAGE(symbol, segs, lens) { symbol, symbol##_LEN, segs, segs##_LEN, lens, sizeof(lens) / sizeof(lens[0]), true },
        ESIPA_DL_PACKAGES(PACKAGE)
#undef PACKAGE
        { D_BPP_LATER, D_BPP_LATER_LEN, D_BPP_LATER_SEGMENTS, D_BPP_LATER_SEGMENTS_LEN, D_BPP_LATER_LENGTHS, COUNT(D_BPP_LATER_LENGTHS), true },
    };
    size_t i;
    size_t k;
    cut_run r;

    for (i = 0u; i < COUNT(packages); i++) {
        for (k = 0u; k < COUNT(pieces); k++) {
            run_cutter(packages[i].answer, packages[i].len, pieces[k], packages[i].segments, packages[i].lengths, packages[i].count, &r);
            CHECK(r.done && !r.bad && !r.wrong && !r.error);
            CHECK_EQ_U(r.segments, packages[i].count);
            CHECK_EQ_U(r.at, packages[i].segments_len);
            CHECK(!r.tid_wrong);
        }
    }
    /* D_BPP_C's answer names no transactionId; the others do. */
    run_cutter(D_BPP_C, D_BPP_C_LEN, 7u, D_BPP_C_SEGMENTS, D_BPP_C_LENGTHS, COUNT(D_BPP_C_LENGTHS), &r);
    CHECK(r.done && !r.tid);
    run_cutter(D_BPP_A, D_BPP_A_LEN, 7u, D_BPP_A_SEGMENTS, D_BPP_A_LENGTHS, COUNT(D_BPP_A_LENGTHS), &r);
    CHECK(r.done && r.tid && !r.tid_wrong);
    /* A package cut short: never whole (more is needed until the stream ends). */
    for (k = 0u; k < 40u; k++) {
        run_cutter(D_BPP_B, D_BPP_B_LEN - 1u - k * 37u, 64u, D_BPP_B_SEGMENTS, D_BPP_B_LENGTHS, COUNT(D_BPP_B_LENGTHS), &r);
        CHECK(!r.done && !r.wrong);
    }
    /* The error alternative with each code of getBoundProfilePackageErrorEsipa. */
    {
        static const struct {
            const uint8_t *answer;
            size_t len;
            long code;
        } errors[] = {
#define ERROR_CASE(symbol, value) { symbol, symbol##_LEN, (value) },
            ESIPA_DL_BPP_ERROR_CASES(ERROR_CASE)
#undef ERROR_CASE
        };

        CHECK_EQ_U(COUNT(errors), 9u);
        for (i = 0u; i < COUNT(errors); i++) {
            for (k = 0u; k < 3u; k++) {
                run_cutter(errors[i].answer, errors[i].len, pieces[k], NULL, NULL, 0u, &r);
                CHECK(r.done && r.error && !r.bad && r.segments == 0u);
                CHECK_EQ_U(r.code, errors[i].code);
            }
        }
    }
    /* The faults, in every piece size: refused, never whole. */
    {
        static const struct {
            const uint8_t *answer;
            size_t len;
        } faults[] = {
#define FAULT(symbol) { symbol, symbol##_LEN },
            ESIPA_DL_CUT_FAULTS(FAULT)
#undef FAULT
        };

        for (i = 0u; i < COUNT(faults); i++) {
            for (k = 0u; k < COUNT(pieces); k++) {
                run_cutter(faults[i].answer, faults[i].len, pieces[k], NULL, NULL, 0u, &r);
                CHECK(r.bad && !r.done);
            }
        }
    }
    /* The boundaries: nothing, data NULL with octets, one octet, a cut head. */
    {
        static const uint8_t one[] = { 0xBFu };
        static const uint8_t cut[] = { 0xBFu, 0x3Au, 0x82u, 0x01u };
        urdos_esipa_cut c;
        size_t take = 1u;
        int64_t code = 0;
        urdos_esipa_octets tid = { NULL, 0u };

        urdos_esipa_cut_begin(&c);
        CHECK_EQ_U(urdos_esipa_cut_next(&c, NULL, 0u, &take, &code, &tid), URDOS_ESIPA_CUT_NEED);
        CHECK_EQ_U(take, 0u);
        CHECK_EQ_U(urdos_esipa_cut_next(&c, one, sizeof(one), &take, &code, &tid), URDOS_ESIPA_CUT_NEED);
        CHECK_EQ_U(urdos_esipa_cut_next(&c, cut, sizeof(cut), &take, &code, &tid), URDOS_ESIPA_CUT_NEED);
        CHECK_EQ_U(take, 0u);
        CHECK_EQ_U(urdos_esipa_cut_next(&c, NULL, 3u, &take, &code, &tid), URDOS_ESIPA_CUT_BAD);
        /* Once refused, refused. */
        CHECK_EQ_U(urdos_esipa_cut_next(&c, cut, sizeof(cut), &take, &code, &tid), URDOS_ESIPA_CUT_BAD);
    }
}

/* ---- a response's body in pieces (urdos_esipa_http_feed_piece) ---- */

static void test_http_pieces(void)
{
    static uint8_t response[3200];
    static const char head[] = "HTTP/1.1 200 OK\r\nContent-Type: application/x-gsma-rsp-asn1\r\nContent-Length: 3000\r\n\r\n";
    size_t head_len = strlen(head);
    size_t total = head_len + 3000u;
    size_t k;
    size_t i;

    memcpy(response, head, head_len);
    for (i = 0u; i < 3000u; i++) {
        response[head_len + i] = (uint8_t)(i * 7u + 3u);
    }
    for (k = 0u; k < COUNT(pieces); k++) {
        urdos_esipa_http h;
        size_t at = 0u;
        size_t body = 0u;
        bool same = true;
        urdos_esipa_http_state s = URDOS_ESIPA_HTTP_MORE;

        urdos_esipa_http_begin(&h);
        while (at < total && s == URDOS_ESIPA_HTTP_MORE) {
            size_t n = (total - at > pieces[k]) ? pieces[k] : total - at;
            const uint8_t *piece = NULL;
            size_t piece_len = 0u;
            size_t used = 0u;

            s = urdos_esipa_http_feed_piece(&h, &response[at], n, URDOS_ESIPA_PACKAGE_BODY_MAX, &piece, &piece_len, &used);
            CHECK(used == n);
            if (piece_len > 0u) {
                same = same && piece >= &response[at] && piece + piece_len <= &response[at + n] &&
                       memcmp(piece, &response[head_len + body], piece_len) == 0;
                body += piece_len;
            }
            at += n;
        }
        CHECK_EQ_U(s, URDOS_ESIPA_HTTP_DONE);
        CHECK_EQ_U(body, 3000u);
        CHECK(same);
        CHECK_EQ_U(h.status, 200u);
        /* Once whole, a reading with nothing more says so. */
        {
            const uint8_t *piece = NULL;
            size_t piece_len = 9u;
            size_t used = 9u;

            CHECK_EQ_U(urdos_esipa_http_feed_piece(&h, NULL, 0u, URDOS_ESIPA_PACKAGE_BODY_MAX, &piece, &piece_len, &used), URDOS_ESIPA_HTTP_DONE);
            CHECK(piece_len == 0u && used == 0u);
        }
    }
    /* A body beyond the cap, one with no length, one of another type: the same refusals as the copying reader. */
    {
        static const char *bad[] = {
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-gsma-rsp-asn1\r\nContent-Length: 2000000\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-gsma-rsp-asn1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nabcd",
        };
        static const uint8_t errors[] = { URDOS_ESIPA_HTTP_ERROR_BODY_TOO_LONG, URDOS_ESIPA_HTTP_ERROR_NO_LENGTH, URDOS_ESIPA_HTTP_ERROR_CONTENT_TYPE };

        for (i = 0u; i < COUNT(bad); i++) {
            urdos_esipa_http h;
            const uint8_t *piece = NULL;
            size_t piece_len = 0u;
            size_t used = 0u;

            urdos_esipa_http_begin(&h);
            CHECK_EQ_U(urdos_esipa_http_feed_piece(&h, (const uint8_t *)bad[i], strlen(bad[i]), URDOS_ESIPA_PACKAGE_BODY_MAX, &piece, &piece_len, &used),
                       URDOS_ESIPA_HTTP_FAILED);
            CHECK_EQ_U(h.error, errors[i]);
            CHECK_EQ_U(piece_len, 0u);
        }
    }
    /* A 204: whole at its header section, no piece; nothing at all: more is needed. */
    {
        static const char no_content[] = "HTTP/1.1 204 No Content\r\n\r\n";
        urdos_esipa_http h;
        const uint8_t *piece = NULL;
        size_t piece_len = 0u;
        size_t used = 0u;

        urdos_esipa_http_begin(&h);
        CHECK_EQ_U(urdos_esipa_http_feed_piece(&h, NULL, 0u, 10u, &piece, &piece_len, &used), URDOS_ESIPA_HTTP_MORE);
        CHECK_EQ_U(urdos_esipa_http_feed_piece(&h, (const uint8_t *)no_content, strlen(no_content), 10u, &piece, &piece_len, &used),
                   URDOS_ESIPA_HTTP_DONE);
        CHECK(piece_len == 0u && h.status == 204u);
    }
}

void test_esipa_g85(void)
{
    test_download_tables();
    test_reactions();
    test_capabilities();
    test_triggers();
    test_cutter();
    test_http_pieces();
}
