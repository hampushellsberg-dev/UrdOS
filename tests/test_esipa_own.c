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
 * UrdOS tests: what the IPAe does itself when it does not leave it to the eIM (GSMA SGP.32 v1.3 clause 3.2.3.2
 * steps 11 and 15): the AC_Token of an Activation Code (SGP.22 v2.7 clause 4.1, Table 8), ctxParams1 (SGP.22
 * v2.7 clause 5.7.13), ctxParams1 in compactEuiccSigned1, and the capability bits. core/src/esipa_own.c; the
 * metadata check is run end to end by tests/test_ipae_download.py's "own" cases (the card's RAT and profiles).
 */

#include <stdint.h>
#include <string.h>

#include "check.h"
#include "urdos/der_out.h"
#include "urdos/esipa.h"

#include "vectors/esipa_compact.inc"

static bool token_of(const char *text, const char *want)
{
    urdos_esipa_octets token = { NULL, 0u };
    bool ok = urdos_esipa_ac_token((const uint8_t *)text, strlen(text), &token);

    if (want == NULL) {
        return !ok && token.data == NULL && token.len == 0u;
    }
    return ok && token.data != NULL && token.len == strlen(want) && memcmp(token.data, want, token.len) == 0;
}

static void test_token(void)
{
    /* Table 8: AC_Format "1", the address, AC_Token (M, may be empty: clause 4.1.1), then the optional parameters. */
    CHECK(token_of("1$smdp.example.com$04386-AGYFT-A74Y8-3F815", "04386-AGYFT-A74Y8-3F815"));
    CHECK(token_of("1$smdp.example.com$", ""));
    CHECK(token_of("1$smdp.example.com$TOKEN$1.3.6.1.4.1.31746", "TOKEN"));
    CHECK(token_of("1$smdp.example.com$TOKEN$1.3.6.1.4.1.31746$1", "TOKEN"));
    CHECK(token_of("1$smdp.example.com$$1.2.3", ""));
    CHECK(token_of("1$a$b", "b"));
    /* Not an Activation Code: another format, no address, no delimiter after the address, too short, nothing. */
    CHECK(token_of("2$smdp.example.com$TOKEN", NULL));
    CHECK(token_of("1$$TOKEN", NULL));
    CHECK(token_of("1$smdp.example.com", NULL));
    CHECK(token_of("1$a", NULL));
    CHECK(token_of("1$", NULL));
    CHECK(token_of("", NULL));
    CHECK(token_of("1smdp$a$b", NULL));
    {
        urdos_esipa_octets token;

        CHECK(!urdos_esipa_ac_token(NULL, 5u, &token));
    }
}

static void written_is(const urdos_esipa_octets *matching, const uint8_t *want, size_t want_len)
{
    static const uint8_t tac[4] = { 0x35u, 0x29u, 0x06u, 0x11u };
    uint8_t buffer[64];
    urdos_der_out w;
    const uint8_t *data;
    size_t len = 0u;

    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_esipa_write_ctx_params1(&w, matching, tac);
    data = urdos_der_out_data(&w, &len);
    CHECK(data != NULL && len == want_len && memcmp(data, want, want_len) == 0);
    /* Too small a buffer: nothing. */
    urdos_der_out_begin(&w, buffer, want_len - 1u);
    urdos_esipa_write_ctx_params1(&w, matching, tac);
    CHECK(urdos_der_out_data(&w, &len) == NULL);
}

static void test_ctx_params1(void)
{
    /* ctxParamsForCommonAuthentication [0] { matchingId [0], deviceInfo [1] { tac [0], deviceCapabilities [1] {} } }. */
    static const uint8_t with[] = { 0xA0u, 0x0Eu, 0x80u, 0x02u, 0x41u, 0x42u, 0xA1u, 0x08u, 0x80u, 0x04u,
                                    0x35u, 0x29u, 0x06u, 0x11u, 0xA1u, 0x00u };
    static const uint8_t empty[] = { 0xA0u, 0x0Cu, 0x80u, 0x00u, 0xA1u, 0x08u, 0x80u, 0x04u, 0x35u, 0x29u, 0x06u, 0x11u, 0xA1u, 0x00u };
    static const uint8_t without[] = { 0xA0u, 0x0Au, 0xA1u, 0x08u, 0x80u, 0x04u, 0x35u, 0x29u, 0x06u, 0x11u, 0xA1u, 0x00u };
    urdos_esipa_octets ab = { (const uint8_t *)"AB", 2u };
    urdos_esipa_octets none = { NULL, 0u };
    urdos_esipa_octets nothing_in = { (const uint8_t *)"", 0u };

    written_is(&ab, with, sizeof(with));
    written_is(&nothing_in, empty, sizeof(empty));
    written_is(&none, without, sizeof(without));
    written_is(NULL, without, sizeof(without));
}

/* compactEuiccSigned1 with ctxParams1 [2]: the euiccSigned1's 'A0' whole inside it, before extCardResource's place. */
static void test_compact_ctx(void)
{
    static uint8_t buffer[2048];
    static uint8_t plain_copy[2048];
    urdos_der_out w;
    urdos_der_item whole;
    urdos_der_item ok;
    urdos_der_item signed_data;
    urdos_der_walk walk;
    urdos_der_item ext;
    urdos_der_item ctx;
    const uint8_t *data;
    size_t len = 0u;
    size_t plain_len = 0u;

    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    CHECK(urdos_esipa_compact_authenticate_ctx(C_AUTH_OK, C_AUTH_OK_LEN, false, &w));
    data = urdos_der_out_data(&w, &plain_len);
    CHECK(data != NULL && plain_len == C_AUTH_COMPACT_LEN && memcmp(data, C_AUTH_COMPACT, plain_len) == 0);
    if (data != NULL) {
        memcpy(plain_copy, data, plain_len);
    }
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    CHECK(urdos_esipa_compact_authenticate_ctx(C_AUTH_OK, C_AUTH_OK_LEN, true, &w));
    data = urdos_der_out_data(&w, &len);
    CHECK(data != NULL && len > plain_len);
    if (data == NULL) {
        return;
    }
    /* 'BF38' { [2] { [0] { extCardResource [4], ctxParams1 [2] { 'A0' ... } }, '5F37' } }. */
    CHECK(urdos_der_in_whole(data, len, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 56u), &whole) == URDOS_DER_FITS);
    CHECK(urdos_der_in_single(whole.value, whole.length, &ok) == URDOS_DER_FITS && ok.tag == URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 2u));
    urdos_der_walk_begin(&walk, ok.value, ok.length);
    CHECK(urdos_der_walk_take(&walk, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0u), &signed_data));
    urdos_der_walk_begin(&walk, signed_data.value, signed_data.length);
    CHECK(urdos_der_walk_take(&walk, URDOS_DER_TAG(URDOS_DER_CONTEXT, 4u), &ext));
    CHECK(urdos_der_walk_take(&walk, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 2u), &ctx));
    CHECK(ctx.length > 2u && ctx.value[0] == 0xA0u);
    /* The ctxParams1 is the eUICC's own, octet for octet: it occurs in the AuthenticateServerResponse it came from. */
    {
        size_t at;
        bool found = false;

        for (at = 0u; ctx.length <= C_AUTH_OK_LEN && at + ctx.length <= C_AUTH_OK_LEN; at++) {
            if (memcmp(&C_AUTH_OK[at], ctx.value, ctx.length) == 0) {
                found = true;
                break;
            }
        }
        CHECK(found);
    }
    CHECK_EQ_U(len, plain_len + ctx.whole_length);
    /* No compact form of an error, with ctxParams1 asked or not. */
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    CHECK(!urdos_esipa_compact_authenticate_ctx(C_AUTH_ERROR, C_AUTH_ERROR_LEN, true, &w));
}

/* eimCtxParams1Generation (bit 3) and eimProfileMetadataVerification (bit 4) are the eIM's unless URDOS_ESIPA_IPA_CHECKS. */
static void test_declared(void)
{
    unsigned rows = 0u;

#define ROW(bit, name, built)                                         \
    if ((bit) == 3u || (bit) == 4u) {                                 \
        CHECK_EQ_U((built) ? 1u : 0u, URDOS_ESIPA_IPA_CHECKS ? 0u : 1u); \
        rows++;                                                       \
    }
    URDOS_ESIPA_FEATURES(ROW)
#undef ROW
    CHECK_EQ_U(rows, 2u);
}

void test_esipa_own(void);
void test_esipa_own(void)
{
    test_token();
    test_ctx_params1();
    test_compact_ctx();
    test_declared();
}
