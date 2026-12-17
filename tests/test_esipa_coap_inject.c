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
 * UrdOS tests (row A404 ipaInjectCoaps): the ESipa side of eIM Package Injection over CoAP (SGP.32 v1.3 clauses 3.1.1.2,
 * 4.1, 4.2, 5.14.4, 6.2), at the seam the IPAe's CoAP server feeds (urdos_ipae_esipa.inject_coap): eim1 of
 * tools/vectors/esipa.py with eimSupportedProtocol eimInjectCoaps alone becomes an injecting CoAP target; its signed
 * package (V_GOT_DP's euiccPackageRequest as a TransferEimPackageRequest) delivered in pieces answers the signed result
 * of V_PROVIDE_DP with no HTTP head; the calls out of turn and a body past the buffer are refused; a direct download
 * owed ends the association; and the power cut at each flash operation of the package, in the three styles: after it the
 * package is there whole or not at all, and the eIM's repeat is answered as the vector (none) or as a replay (whole).
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "esipa_internal.h"
#include "support.h"
#include "urdos/esipa.h"
#include "urdos/ipae.h"
#include "urdos/platform.h"

#include "vectors/esipa.inc"

void test_esipa_coap_inject(void);

#define ISD_R "A0000005591010FFFFFFFF8900000100"
#define CAPABILITY_IPAD "80AA000005A903840101"

static uint8_t add[sizeof(V_ADD)];
static size_t protocols_at; /* where '87 02 04 10' is in add */
static uint8_t request[sizeof(V_GOT_DP)];
static uint8_t expected[300];
static size_t expected_len;
static uint8_t answer[600];
static size_t answer_len;

/* A DER length at `at`: the content's length and where the content starts; false when it over-claims. */
static bool der_length(const uint8_t *b, size_t len, size_t at, size_t *content, size_t *start)
{
    size_t n;
    size_t k;

    if (at >= len) {
        return false;
    }
    if (b[at] < 0x80u) {
        *content = b[at];
        *start = at + 1u;
    } else {
        n = b[at] & 0x7Fu;
        if (n == 0u || n > 2u || at + n >= len) {
            return false;
        }
        *content = 0u;
        for (k = 1u; k <= n; k++) {
            *content = (*content << 8) | b[at + k];
        }
        *start = at + 1u + n;
    }
    return *start + *content <= len;
}

/*
 * The inputs: V_ADD with eimSupportedProtocol eimInjectCoaps(3) alone ('87 02 04 10' in place of eimRetrieveHttps's
 * '87 02 07 80', the same length; clause 2.11.1.1.1); V_GOT_DP's 'BF4F' made 'BF4E' (GetEimPackageResponse and
 * TransferEimPackageRequest share the alternative euiccPackageRequest [81], clauses 5.14.4 and 6.3.2.6); the answer
 * expected: 'BF4E' around V_PROVIDE_DP's EuiccPackageResult ('BF51'), TransferEimPackageResponse's euiccPackageResult.
 */
static bool inputs(void)
{
    static const uint8_t retrieve[4] = { 0x87u, 0x02u, 0x07u, 0x80u };
    size_t i;
    size_t found = SIZE_MAX;
    size_t content;
    size_t start;

    memcpy(add, V_ADD, sizeof(add));
    for (i = 0u; i + 4u <= sizeof(add); i++) {
        if (memcmp(&add[i], retrieve, 4u) == 0) {
            if (found != SIZE_MAX) {
                return false;
            }
            found = i;
        }
    }
    if (found == SIZE_MAX) {
        return false;
    }
    add[found + 2u] = 0x04u;
    add[found + 3u] = 0x10u;
    protocols_at = found;
    memcpy(request, V_GOT_DP, sizeof(request));
    if (request[0] != 0xBFu || request[1] != 0x4Fu) {
        return false;
    }
    request[1] = 0x4Eu;
    found = SIZE_MAX;
    for (i = 0u; i + 1u < V_PROVIDE_DP_LEN; i++) {
        if (V_PROVIDE_DP[i] == 0xBFu && V_PROVIDE_DP[i + 1u] == 0x51u) {
            found = i;
            break;
        }
    }
    if (found == SIZE_MAX || !der_length(V_PROVIDE_DP, V_PROVIDE_DP_LEN, found + 2u, &content, &start)) {
        return false;
    }
    content += start - found;
    if (content + 4u > sizeof(expected)) {
        return false;
    }
    expected[0] = 0xBFu;
    expected[1] = 0x4Eu;
    if (content < 0x80u) {
        expected[2] = (uint8_t)content;
        memcpy(&expected[3], &V_PROVIDE_DP[found], content);
        expected_len = 3u + content;
    } else {
        expected[2] = 0x81u;
        expected[3] = (uint8_t)content;
        memcpy(&expected[4], &V_PROVIDE_DP[found], content);
        expected_len = 4u + content;
    }
    return true;
}

/* STORE DATA to the ISD-R in blocks (SGP.22 v2.7 Tables 47 and 48), then GET RESPONSE: the last status. */
static unsigned store(const uint8_t *data, size_t len)
{
    uint8_t apdu[300];
    size_t at = 0u;
    uint8_t block = 0u;
    unsigned sw = 0u;

    while (at < len) {
        size_t piece = (len - at > 255u) ? 255u : len - at;

        apdu[0] = 0x80u;
        apdu[1] = 0xE2u;
        apdu[2] = (at + piece == len) ? 0x91u : 0x11u;
        apdu[3] = block++;
        apdu[4] = (uint8_t)piece;
        memcpy(&apdu[5], &data[at], piece);
        sw = run(apdu, 5u + piece);
        at += piece;
    }
    while ((sw & 0xFF00u) == 0x6100u) {
        uint8_t get[5] = { 0x00u, 0xC0u, 0x00u, 0x00u, (uint8_t)(sw & 0xFFu) };

        sw = run(get, sizeof(get));
    }
    return sw;
}

static bool card_ready(void)
{
    return run_hex(CAPABILITY_IPAD) == 0x9000u && (run_profile(TEST_MAXIMAL_PROFILE) & 0xFF00u) != 0x6F00u &&
           (run_hex("00A4040010" ISD_R) & 0xFF00u) == 0x6100u;
}

static bool dp_is(const uint8_t *want, size_t want_len)
{
    uint8_t dp[255];
    size_t len = 0u;
    bool got = urdos_platform_get(test_card_platform(), URDOS_PLATFORM_DEFAULT_DP_ADDRESS, dp, sizeof(dp), &len);

    return want == NULL ? !got : (got && len == want_len && memcmp(dp, want, len) == 0);
}

/*
 * One association as the IPAe's CoAP server drives the seam (core/src/ipae.c inject_piece): the target, a new request,
 * the body in pieces of `piece` octets, whole; the answer's body by request_body. The package runs in the card's own
 * transaction (urdos_esipa_in_process), as from the IPAe's toolkit turn. The answer of the last call.
 */
static urdos_ipae_answer deliver(const uint8_t *body, size_t len, size_t piece)
{
    const urdos_ipae_esipa *e = &urdos_esipa_client;
    urdos_ipae_target t;
    urdos_ipae_answer a;
    size_t at = 0u;
    const uint8_t *got;
    size_t got_len = 0u;

    answer_len = 0u;
    memset(&t, 0, sizeof(t));
    if (!e->target(&card, &t) || !t.coaps || !t.coap_inject) {
        return URDOS_IPAE_ANSWER_FAILED;
    }
    a = e->inject_coap(&card, NULL, 0u, true, false);
    while (a == URDOS_IPAE_ANSWER_MORE && at < len) {
        size_t n = (len - at > piece) ? piece : len - at;

        a = e->inject_coap(&card, &body[at], n, false, at + n == len);
        at += n;
    }
    if (a == URDOS_IPAE_ANSWER_NEXT || a == URDOS_IPAE_ANSWER_NEXT_YIELD) {
        got = e->request_body(&card, &got_len);
        if (got != NULL && got_len <= sizeof(answer)) {
            memcpy(answer, got, got_len);
            answer_len = got_len;
        }
    }
    e->ended(&card, a != URDOS_IPAE_ANSWER_FAILED);
    return a;
}

static bool answered_as_vector(void)
{
    return answer_len == expected_len && memcmp(answer, expected, expected_len) == 0;
}

/* Whether `pattern` occurs in the answer. */
static bool answer_holds(const uint8_t *pattern, size_t len)
{
    size_t i;

    for (i = 0u; i + len <= answer_len; i++) {
        if (memcmp(&answer[i], pattern, len) == 0) {
            return true;
        }
    }
    return false;
}

/*
 * A replay (clause 2.11.2.1): TransferEimPackageResponse's euiccPackageResult ('BF4E' 'BF51') with the signed error whose
 * euiccPackageErrorCode is replayError (4), right before the eUICC's signature '5F37' (as tests/test_eim_package.c reads it).
 */
static bool answered_replay(void)
{
    static const uint8_t replay[5] = { 0x02u, 0x01u, 0x04u, 0x5Fu, 0x37u };

    return answer_len > 6u && answer[0] == 0xBFu && answer[1] == 0x4Eu && !answered_as_vector() && answer_holds(replay, sizeof(replay));
}

/*
 * The result kept for the eIM (clause 2.11.2.1): an injected IpaEuiccDataRequest for the eUICC Package Results ('A2', the
 * tagList '5C' as tools/vectors/esipa_inject.py writes it) answers V_PROVIDE_DP's signed result among them.
 */
static urdos_ipae_answer deliver(const uint8_t *body, size_t len, size_t piece);

static bool result_kept(void)
{
    static const uint8_t results[9] = { 0xBFu, 0x4Eu, 0x06u, 0xBFu, 0x52u, 0x03u, 0x5Cu, 0x01u, 0xA2u };
    urdos_ipae_answer a = deliver(results, sizeof(results), 9u);
    size_t skip = (expected[2] == 0x81u) ? 4u : 3u;

    return (a == URDOS_IPAE_ANSWER_NEXT || a == URDOS_IPAE_ANSWER_NEXT_YIELD) && answer_holds(&expected[skip], expected_len - skip);
}

static void test_seam(void)
{
    const urdos_ipae_esipa *e = &urdos_esipa_client;
    urdos_ipae_target t;
    static uint8_t big[URDOS_ESIPA_BODY_MAX + 1u];
    urdos_ipae_answer a;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK(card_ready());
    /* Without the entry no target; with eim1 of V_ADD as it is (retrieval over HTTPS) no injecting one. */
    CHECK_EQ_U(store(V_ADD, V_ADD_LEN), 0x9000u);
    memset(&t, 0, sizeof(t));
    CHECK(e->target(&card, &t) && !t.coaps && !t.coap_inject);
    /* The seam out of turn: an attempt that is no CoAP injection refuses it. */
    CHECK_EQ_U(e->inject_coap(&card, NULL, 0u, true, false), URDOS_IPAE_ANSWER_FAILED);
    e->ended(&card, false);

    /*
     * eim1 with eimInjectHttps beside eimInjectCoaps ('87 02 04 30'): the listening IPAe's over HTTPS, no attempt of its own
     * over CoAP (UX-43), so no eIM is a target at all.
     */
    {
        static uint8_t both[sizeof(V_ADD)];

        memcpy(both, add, sizeof(both));
        CHECK(both[protocols_at] == 0x87u && both[protocols_at + 3u] == 0x10u);
        fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
        CHECK(card_ready());
        both[protocols_at + 3u] = 0x30u;
        CHECK_EQ_U(store(both, sizeof(both)), 0x9000u);
        memset(&t, 0, sizeof(t));
        CHECK(!e->target(&card, &t) || (!t.coap_inject && !t.coaps));
    }

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK(card_ready());
    CHECK_EQ_U(store(add, sizeof(add)), 0x9000u);
    /* The package in pieces of 50: the signed result of V_PROVIDE_DP, the body alone (no HTTP head, clause 6.2). */
    a = deliver(request, sizeof(request), 50u);
    CHECK(a == URDOS_IPAE_ANSWER_NEXT || a == URDOS_IPAE_ANSWER_NEXT_YIELD);
    CHECK(answered_as_vector());
    if (!answered_as_vector()) {
        size_t k;

        printf("  CoAP injection: %lu octets answered, %lu expected:", (unsigned long)answer_len, (unsigned long)expected_len);
        for (k = 0u; k < answer_len; k++) {
            printf("%02X", answer[k]);
        }
        printf("\n");
    }
    /* The same again: a replay (counterValue 1 again, clause 2.11.2.1): a signed error, not the result. */
    a = deliver(request, sizeof(request), 1u);
    CHECK(a == URDOS_IPAE_ANSWER_NEXT || a == URDOS_IPAE_ANSWER_NEXT_YIELD);
    CHECK(answered_replay());
    CHECK(result_kept());

    /* Out of turn within an association: pieces before a request began, a piece with no octets given, past the buffer. */
    memset(&t, 0, sizeof(t));
    CHECK(e->target(&card, &t) && t.coaps && t.coap_inject);
    CHECK_EQ_U(e->inject_coap(&card, NULL, 1u, false, false), URDOS_IPAE_ANSWER_FAILED);
    CHECK_EQ_U(e->inject_coap(&card, NULL, 0u, false, false), URDOS_IPAE_ANSWER_MORE);
    CHECK_EQ_U(e->inject_coap(&card, NULL, 0u, true, false), URDOS_IPAE_ANSWER_MORE);
    CHECK_EQ_U(e->inject_coap(&card, big, sizeof(big), false, false), URDOS_IPAE_ANSWER_FAILED);
    /* An empty body, whole: no TransferEimPackageRequest (Table 18): eimPackageErrorWithCid unknownPackage, a body. */
    CHECK_EQ_U(e->inject_coap(&card, NULL, 0u, true, false), URDOS_IPAE_ANSWER_MORE);
    a = e->inject_coap(&card, NULL, 0u, false, true);
    CHECK(a == URDOS_IPAE_ANSWER_NEXT);
    {
        size_t len = 0u;
        const uint8_t *body = e->request_body(&card, &len);

        CHECK(body != NULL && len > 2u && body[0] == 0xBFu && body[1] == 0x4Eu && memcmp(body, "HTTP", 4u) != 0);
    }
    /* After the answer, pieces without a new request: refused. */
    CHECK_EQ_U(e->inject_coap(&card, request, 3u, false, false), URDOS_IPAE_ANSWER_FAILED);
    /* A direct download owed (the SM-DP+'s session comes next, clause 3.2.3.1): no further request taken. */
    card.ipae.esipa.direct.hop = (uint8_t)URDOS_ESIPA_HOP_SMDP;
    CHECK_EQ_U(e->inject_coap(&card, NULL, 0u, false, false), URDOS_IPAE_ANSWER_END);
    CHECK_EQ_U(e->inject_coap(&card, NULL, 0u, true, false), URDOS_IPAE_ANSWER_END);
    card.ipae.esipa.direct.hop = (uint8_t)URDOS_ESIPA_HOP_NONE;
    e->ended(&card, false);

    /*
     * The rotation over the entries: eim1 injecting over CoAP and eim2 retrieving over HTTPS (V_ADD_TWO with eim1's
     * protocols as above): one attempt each in turn, the injecting one counted as the retrieval it stands for.
     */
    {
        static uint8_t two[sizeof(V_ADD_TWO)];
        unsigned k;
        unsigned injecting = 0u;
        unsigned retrieving = 0u;

        memcpy(two, V_ADD_TWO, sizeof(two));
        CHECK(two[245] == 0x87u && two[246] == 0x02u && two[247] == 0x07u && two[248] == 0x80u);
        two[247] = 0x04u;
        two[248] = 0x10u;
        fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
        CHECK(card_ready());
        CHECK_EQ_U(store(two, sizeof(two)), 0x9000u);
        for (k = 0u; k < 4u; k++) {
            memset(&t, 0, sizeof(t));
            CHECK(e->target(&card, &t));
            injecting += t.coap_inject ? 1u : 0u;
            retrieving += (!t.coaps && !t.coap_inject) ? 1u : 0u;
            e->ended(&card, false);
        }
        CHECK(injecting == 2u && retrieving == 2u);
    }
}

/*
 * An eUICC Package that enables a profile (V_GOT_ENABLE as a TransferEimPackageRequest): its REFRESH comes
 * before any answer, so the seam answers END and the IPAe ends the association with nothing answered.
 */
static void test_switch(void)
{
    static uint8_t enable[sizeof(V_GOT_ENABLE)];
    urdos_ipae_answer a;

    memcpy(enable, V_GOT_ENABLE, sizeof(enable));
    CHECK(enable[0] == 0xBFu && enable[1] == 0x4Fu);
    enable[1] = 0x4Eu;
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK(card_ready());
    CHECK_EQ_U(store(add, sizeof(add)), 0x9000u);
    a = deliver(enable, sizeof(enable), 40u);
    CHECK_EQ_U(a, URDOS_IPAE_ANSWER_END);
    CHECK_EQ_U(answer_len, 0u);
}


/*
 * The power cut at every flash operation of the package delivered over the seam, in the three ways an operation can be
 * cut (tests/flash_model.h): after the next start the default SM-DP+ address is the package's or the one before (SGP.32
 * v1.3 clause 5.9.1: whole or not at all); the eIM's repeat is the vector's result (none) or a replay (whole).
 */
static void test_power_cut(void)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    uint8_t dp_after[255];
    size_t dp_after_len = 0u;
    unsigned long total;
    unsigned long cut;
    unsigned before = 0u;
    unsigned after = 0u;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK(card_ready());
    CHECK_EQ_U(store(add, sizeof(add)), 0x9000u);
    CHECK(dp_is(NULL, 0u));
    memcpy(image, card_flash.bytes, card_flash.api.size);
    card_flash.ops = 0;
    (void)deliver(request, sizeof(request), 64u);
    CHECK(answered_as_vector());
    total = card_flash.ops;
    CHECK(total >= 1u && urdos_platform_get(test_card_platform(), URDOS_PLATFORM_DEFAULT_DP_ADDRESS, dp_after, sizeof(dp_after), &dp_after_len));
    for (cut = 1u; cut <= total * 3u; cut++) {
        bool whole;
        bool none;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle() || !card_ready()) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
        (void)deliver(request, sizeof(request), 64u);
        card_flash.cut_at = 0u;
        if (!power_cycle() || !card_ready()) {
            CHECK(false);
            return;
        }
        whole = dp_is(dp_after, dp_after_len);
        none = dp_is(NULL, 0u);
        if (whole == none) {
            CHECK(false);
            printf("  CoAP injection cut at operation %lu (style %lu): neither the package whole nor none of it\n", (cut - 1u) % total + 1u,
                   (cut - 1u) / total);
            return;
        }
        (void)deliver(request, sizeof(request), 64u);
        if (none) {
            before++;
            if (!answered_as_vector() || !dp_is(dp_after, dp_after_len)) {
                CHECK(false);
                printf("  CoAP injection cut at operation %lu: taken again, it did not answer as the vector\n", cut);
                return;
            }
        } else {
            after++;
            if (!answered_replay() || !result_kept()) {
                CHECK(false);
                printf("  CoAP injection cut at operation %lu: after it, the repeat was not a replay\n", cut);
                return;
            }
        }
        CHECK(!card_flash.violation);
    }
    CHECK(before > 0u && after > 0u);
    CHECK_EQ_U(before + after, total * 3u);
    printf("ESipa over CoAP injection (A404): the power cut at each of the package's %lu flash operations in 3 styles: %u times none of it, %u times all of it\n",
           total, before, after);
}

void test_esipa_coap_inject(void)
{
    CHECK(inputs());
    test_seam();
    test_switch();
    test_power_cut();
}
