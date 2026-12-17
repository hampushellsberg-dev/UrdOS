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
 * UrdOS tests: ESipa in the IPAe end to end: the card of tests/support.c on a slice, eim1 configured by
 * AddInitialEim and the IPAe activated by IpaeActivationRequest (SGP.32 v1.3 clause 3.8.4), the scripted terminal of
 * tests/ipae_terminal.c with the TLS stand-in, and an eIM of this file that answers each request from the vectors of
 * tools/vectors/esipa.py and holds each request to them.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "esipa_internal.h"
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
#include "vectors/urdos_ext_esipa.inc"
#include "urdos/ipae_settings.h"
#include "vectors/esipa_download.inc"
#include "vectors/ipae_w20.inc"

/*
 * The first attempt of a CAT session asks PROVIDE LOCAL INFORMATION (location), and the rig answers with
 * 001-01 (TR_PLI_LOCATION), so every GetEimPackageRequest carries rPLMN (SGP.32 v1.3 clause 5.14.5).
 */
#define GET_SENT W20_GET_PLMN
#define GET_SENT_LEN W20_GET_PLMN_LEN

#define ISD_R "A0000005591010FFFFFFFF8900000100"
#define CAPABILITY_IPAD "80AA000005A903840101"
#define ACTIVATE_HEX "BF420480020780"

/* One answer of the eIM: the request it expects (NULL: any) and what it answers. */
typedef struct {
    const uint8_t *expect;
    size_t expect_len;
    unsigned status;       /* 200 with `answer` as the body, 204, or another status with no body; 0: no answer at all */
    const uint8_t *answer; /* the body, or with status 1 the whole response as it is */
    size_t answer_len;
} eim_turn;

#define EIM_TURNS_MAX 16u

static struct {
    eim_turn turns[EIM_TURNS_MAX];
    unsigned count;
    unsigned at;
    unsigned requests;
    unsigned mismatches;
    unsigned bad_heads;
    uint8_t last[URDOS_ESIPA_BODY_MAX];
    size_t last_len;
    char host[64];
    /* The first requests' bodies, for the scenarios that look into a request with octets of the card's own (a challenge). */
    uint8_t seen[4][600];
    size_t seen_len[4];
} eim;

static void eim_reset(void)
{
    memset(&eim, 0, sizeof(eim));
    snprintf(eim.host, sizeof(eim.host), "%s", IPAE_HOST);
}

static void eim_add(const uint8_t *expect, size_t expect_len, unsigned status, const uint8_t *answer, size_t answer_len)
{
    eim_turn *t;

    if (eim.count >= EIM_TURNS_MAX) {
        return;
    }
    t = &eim.turns[eim.count++];
    t->expect = expect;
    t->expect_len = expect_len;
    t->status = status;
    t->answer = answer;
    t->answer_len = answer_len;
}

/* The head the clause prints (SGP.32 v1.3 clause 6.1.1), as the test writes it for this length. */
static size_t expected_head(size_t body_len, char *text, size_t cap)
{
    int n = snprintf(text, cap,
                     "POST /gsma/rsp2/asn1 HTTP/1.1\r\nHost: %s\r\nUser-Agent: gsma-rsp-ipae\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\n"
                     "Content-Type: application/x-gsma-rsp-asn1\r\nContent-Length: %zu\r\n\r\n",
                     eim.host, body_len);

    return (n > 0 && (size_t)n < cap) ? (size_t)n : 0u;
}

static size_t eim_serve(const uint8_t *sent, size_t sent_len, size_t *taken, uint8_t *answer, size_t cap)
{
    const char *marker = "Content-Length: ";
    size_t head_end = 0u;
    size_t i;
    size_t length = 0u;
    char head[600];
    size_t head_len;
    const eim_turn *t;
    int n;

    for (i = 0u; i + 4u <= sent_len; i++) {
        if (memcmp(&sent[i], "\r\n\r\n", 4u) == 0) {
            head_end = i + 4u;
            break;
        }
    }
    if (head_end == 0u) {
        return 0u;
    }
    for (i = 0u; i + strlen(marker) < head_end; i++) {
        if (memcmp(&sent[i], marker, strlen(marker)) == 0) {
            size_t k = i + strlen(marker);

            while (k < head_end && sent[k] >= '0' && sent[k] <= '9') {
                length = length * 10u + (size_t)(sent[k] - '0');
                k++;
            }
            break;
        }
    }
    if (sent_len < head_end + length) {
        return 0u;
    }
    *taken = head_end + length;
    eim.requests++;
    head_len = expected_head(length, head, sizeof(head));
    if (head_len != head_end || memcmp(head, sent, head_len) != 0) {
        eim.bad_heads++;
        printf("eIM: request %u has an unexpected head: %.*s\n", eim.requests, (int)head_end, (const char *)sent);
    }
    eim.last_len = (length <= sizeof(eim.last)) ? length : 0u;
    memcpy(eim.last, &sent[head_end], eim.last_len);
    if (eim.requests <= 4u && length <= sizeof(eim.seen[0])) {
        memcpy(eim.seen[eim.requests - 1u], &sent[head_end], length);
        eim.seen_len[eim.requests - 1u] = length;
    }
    if (eim.at >= eim.count) {
        return 0u;
    }
    t = &eim.turns[eim.at++];
    if (t->expect != NULL && (length != t->expect_len || memcmp(&sent[head_end], t->expect, length) != 0)) {
        size_t k;

        eim.mismatches++;
        printf("eIM: request %u is not the one expected:\n  got      ", eim.requests);
        for (k = 0u; k < length && k < 80u; k++) {
            printf("%02X", sent[head_end + k]);
        }
        printf("\n  expected ");
        for (k = 0u; k < t->expect_len && k < 80u; k++) {
            printf("%02X", t->expect[k]);
        }
        printf("\n");
    }
    switch (t->status) {
    case 0u:
        return 0u;
    case 1u:
        if (t->answer_len > cap) {
            return 0u;
        }
        memcpy(answer, t->answer, t->answer_len);
        return t->answer_len;
    case 200u:
        n = snprintf((char *)answer, cap, "HTTP/1.1 200 OK\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\nContent-Type: application/x-gsma-rsp-asn1\r\n"
                                          "Content-Length: %zu\r\n\r\n", t->answer_len);
        if (n <= 0 || (size_t)n + t->answer_len > cap) {
            return 0u;
        }
        memcpy(&answer[n], t->answer, t->answer_len);
        return (size_t)n + t->answer_len;
    default:
        n = snprintf((char *)answer, cap, "HTTP/1.1 %u X\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\n\r\n", t->status);
        return (n > 0) ? (size_t)n : 0u;
    }
}

/* The card's client with the stand-in for TLS (a test double: octets pass through, tests/ipae_tls_standin.c). */
static urdos_ipae_esipa client;
static const urdos_toolkit_application *const *saved_apps;
static const urdos_ipae_esipa *saved_ops;

static uint8_t from_hex_buf[2048];

static size_t from_hex(const char *hex)
{
    size_t n = 0u;

    while (hex[0] != '\0' && hex[1] != '\0' && n < sizeof(from_hex_buf)) {
        unsigned v = 0u;
        int k;

        for (k = 0; k < 2; k++) {
            char c = hex[k];

            v = (v << 4) | (unsigned)((c >= '0' && c <= '9') ? c - '0' : c - 'A' + 10);
        }
        from_hex_buf[n++] = (uint8_t)v;
        hex += 2;
    }
    return n;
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

/* The card up: the IPAd declared (so that AddInitialEim is taken), eim1 configured, the IPAe asked for. */
/*
 * The cases written for a build without C23's direct download (a trigger of an eIM without
 * indirectProfileDownload is unknownPackage) run with the seam urdos_esipa.direct_off; the
 * direct route is tests/test_ipae_direct.py's (URDOS_ESIPA_DIRECT on).
 */
static bool no_direct;
/* What the terminal declares in card_up; the IPAd alone unless a case says otherwise. */
static const char *up_capability = CAPABILITY_IPAD;

static bool card_up(const uint8_t *add, size_t add_len)
{
    unsigned sw;

    if (saved_apps == NULL) {
        saved_apps = urdos_toolkit_applications;
        saved_ops = urdos_ipae_esipa_ops;
    }
    client = urdos_esipa_client;
    client.tls = &ipae_tls_standin_ops;
    urdos_toolkit_applications = urdos_esipa_applications;
    urdos_ipae_esipa_ops = &client;
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    ipae_rig_reset();
    rig.eim_serve = eim_serve;
    eim_reset();
    if (run_hex(up_capability) != 0x9000u || run_profile(TEST_MAXIMAL_PROFILE) != 0x9000u || (run_hex("00A4040010" ISD_R) & 0xFF00u) != 0x6100u) {
        return false;
    }
    if (add != NULL && store(add, add_len) != 0x9000u) {
        return false;
    }
    sw = store(from_hex_buf, from_hex(ACTIVATE_HEX));
    rig.last_sw = sw;
    card.ipae.esipa.direct_off = no_direct;
    return (sw & 0xFF00u) == 0x9100u && urdos_ipae_active(&card);
}

static void card_down(void)
{
    urdos_toolkit_applications = saved_apps;
    urdos_ipae_esipa_ops = saved_ops;
}

static unsigned census_results(void)
{
    urdos_notify_census c;

    return urdos_notify_census_of(test_card_platform(), &c) ? c.results : 0xFFFFu;
}

static unsigned census_records(void)
{
    urdos_notify_census c;

    return urdos_notify_census_of(test_card_platform(), &c) ? c.records : 0xFFFFu;
}

static uint8_t slot_state(uint16_t slot)
{
    urdos_profile_about about;

    return urdos_platform_profile_about(test_card_platform(), slot, &about) ? about.state : 0u;
}

static bool settled(void)
{
    return (card.ipae.step == URDOS_IPAE_IDLE || card.ipae.step == URDOS_IPAE_CLOSED) && card.ipae.attempts >= 1u && rig.queued == 0u &&
           (rig.last_sw & 0xFF00u) != 0x9100u;
}

static unsigned refreshes_seen;

static bool refreshed(void)
{
    return rig.of_type[0x01] > refreshes_seen;
}

static bool rollback_granted(void)
{
    uint8_t st[URDOS_PSMO_STATE_OCTETS];

    return urdos_psmo_state(test_card_platform(), st) && (st[URDOS_PSMO_S_FLAGS] & URDOS_PSMO_F_ROLLBACK) != 0u;
}

/* The TERMINAL PROFILE after a REFRESH (eUICC Profile State Change), as the terminal sends it. */
static void profile_again(void)
{
    refreshes_seen = rig.of_type[0x01];
    rig.last_sw = run_hex(TEST_MAXIMAL_PROFILE);
}

/* ---- the scenarios ---- */

/* A package that changes no profile: its result in the same session, acknowledged and removed, then no package (clause 3.1.1.1). */
static void test_same_session(size_t take_at_most)
{
    uint8_t dp[64];
    size_t dp_len = 0u;

    CHECK(card_up(V_ADD, V_ADD_LEN));
    /* The answers reach ESipa in pieces of what the TLS session takes at a time (0: all there is). */
    ipae_tls_standin.take_at_most = take_at_most;
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_DP, V_GOT_DP_LEN);
    eim_add(V_PROVIDE_DP, V_PROVIDE_DP_LEN, 200u, V_ACK_1, V_ACK_1_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    ipae_rig_run(4000u, settled);
    CHECK_EQ_U(eim.requests, 3u);
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(eim.bad_heads, 0u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_DONE);
    CHECK_EQ_U(census_results(), 0u);
    CHECK(urdos_platform_get(test_card_platform(), URDOS_PLATFORM_DEFAULT_DP_ADDRESS, dp, sizeof(dp), &dp_len) && dp_len == 15u &&
          memcmp(dp, "dp.example.test", 15u) == 0);
    CHECK_EQ_U(rig.of_type[0x01], 0u);
    card_down();
}

/*
 * An enable: the REFRESH and the switch first, and nothing of the result in that session (clause 3.3.1 steps 8a and 8b
 * before step 10); the result at the next session, over the newly enabled profile, then the Notifications the switch made.
 */
static void test_enable_order(void)
{
    unsigned i;

    CHECK(card_up(V_ADD, V_ADD_LEN));
    refreshes_seen = 0u;
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_ENABLE, V_GOT_ENABLE_LEN);
    ipae_rig_run(4000u, refreshed);
    CHECK_EQ_U(rig.of_type[0x01], 1u);
    CHECK_EQ_U(eim.requests, 1u);
    CHECK_EQ_U(census_results(), 1u);
    /* The REFRESH was answered: the switch is made, the terminal sends its profile again. */
    CHECK_EQ_U(slot_state(TEST_SLOT_SECOND), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(slot_state(0u), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(card.ipae.last.reason == URDOS_IPAE_REASON_REFRESH || !card.terminal.profile_received, 1u);
    eim_add(V_PROVIDE_ENABLE, V_PROVIDE_ENABLE_LEN, 200u, V_ACK_1, V_ACK_1_LEN);
    /* Each Notification of the switch by HandleNotification, answered 204 (clause 3.7 step 2b), then no package. */
    for (i = 1u; i < census_records(); i++) {
        eim_add(NULL, 0u, 204u, NULL, 0u);
    }
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    profile_again();
    ipae_rig_run(6000u, settled);
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(eim.bad_heads, 0u);
    CHECK_EQ_U(eim.at, eim.count);
    CHECK_EQ_U(census_records(), 0u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    card_down();
}

/* An envelope of the terminal, from its object's hex. */
static void queue_envelope(const char *object)
{
    char text[600];

    snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(object) / 2u), object);
    ipae_rig_queue(text);
}

/*
 * Clause 3.3.2: the enable granted the rollback; on the newly enabled profile the terminal has no service, so the
 * timers alone bring the attempts, each a failed delivery; at URDOS_ESIPA_ROLLBACK_AFTER of them ProfileRollback
 * with refreshFlag, the REFRESH back, and the new result (the enable's and rollbackResult, the next sequence
 * number) delivered over the profile enabled before; the previous result is not sent (it is gone: clause 5.9.16).
 */
static void test_rollback(void)
{
    CHECK(card_up(V_ADD, V_ADD_LEN));
    refreshes_seen = 0u;
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_ENABLE_RB, V_GOT_ENABLE_RB_LEN);
    ipae_rig_run(4000u, refreshed);
    CHECK_EQ_U(slot_state(TEST_SLOT_SECOND), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(census_results(), 1u);
    CHECK(rollback_granted());
    /* The new profile has no service. */
    rig.location_after_list = false;
    profile_again();
    queue_envelope(ENV_LOCATION_NONE);
    ipae_rig_run(6000u, refreshed);
    /* The rollback was made (its count is RAM of the CAT session, which its REFRESH ended): the grant is used. */
    CHECK(!rollback_granted());
    CHECK_EQ_U(eim.requests, 1u);
    CHECK_EQ_U(rig.of_type[0x01], 2u);
    CHECK_EQ_U(slot_state(0u), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(slot_state(TEST_SLOT_SECOND), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(census_results(), 1u);
    /* Back on the first profile, with service: the new result, acknowledged, then no package. */
    rig.location_after_list = true;
    eim_add(V_PROVIDE_ROLLBACK_S2, V_PROVIDE_ROLLBACK_S2_LEN, 200u, V_ACK_S2, V_ACK_S2_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    profile_again();
    ipae_rig_run(6000u, settled);
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(eim.at, eim.count);
    CHECK_EQ_U(census_records(), 0u);
    CHECK_EQ_U(card.ipae.esipa.unreached, 0u);
    card_down();
}

/*
 * The same enable without service, no rollback granted. The lost polls reach lossAttempts and
 * the action is called; with the settings' lossRollback alone (lossFallback cleared) there is
 * nothing to do, so nothing is rolled back and the enabled profile stays. The Fallback
 * Mechanism after the lost polls is test_negative_ipae.c's test_no_fallback_from_one_event.
 */
static void test_no_rollback_without_grant(void)
{
    urdos_ipae_settings set;

    CHECK(card_up(V_ADD, V_ADD_LEN));
    refreshes_seen = 0u;
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_ENABLE, V_GOT_ENABLE_LEN);
    ipae_rig_run(4000u, refreshed);
    urdos_ipae_settings_default(&set);
    set.flags &= ~URDOS_IPAE_SET_LOSS_FALLBACK;
    CHECK(urdos_tx_begin(&test_card_platform()->tx));
    CHECK_EQ_U(urdos_ipae_settings_put(test_card_platform(), &set), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_commit(&test_card_platform()->tx));
    rig.location_after_list = false;
    profile_again();
    queue_envelope(ENV_LOCATION_NONE);
    ipae_rig_run(1200u, NULL);
    CHECK(card.ipae_loss.acted >= 1u);
    CHECK(!rollback_granted());
    CHECK_EQ_U(rig.of_type[0x01], 1u);
    CHECK_EQ_U(slot_state(TEST_SLOT_SECOND), URDOS_PROFILE_ENABLED);
    card_down();
}

/* One answer of the eIM to GetEimPackage, and what the IPAe sends back for it, then no package (eim1 configured by `add`). */
static void answered_with_on(const uint8_t *add, size_t add_len, const uint8_t *got, size_t got_len, const uint8_t *provide, size_t provide_len)
{
    CHECK(card_up(add, add_len));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, got, got_len);
    eim_add(provide, provide_len, 200u, V_EMPTY, V_EMPTY_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    ipae_rig_run(4000u, settled);
    CHECK_EQ_U(eim.requests, 3u);
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(census_results(), 0u);
    card_down();
}

static void answered_with(const uint8_t *got, size_t got_len, const uint8_t *provide, size_t provide_len)
{
    answered_with_on(V_ADD, V_ADD_LEN, got, got_len, provide, provide_len);
}

/*
 * The UrdOS alternatives come through ESipa as every eUICC Package does, the IPAe giving them to the ISD-R
 * in process; the signed result goes back in ProvideEimPackageResult (tools/vectors/ urdos_ext_esipa.py
 * signs the packages with eim1's key and the results with the card's). The set is kept on the platform.
 */
/*
 * The extension's operations through ESipa: GetEimPackage answered with a signed package of one, its result
 * sent and answered empty, then no package. A signed result that is no error is "kept by the eUICC ... until
 * explicitly deleted by the IPA" (SGP.32 v1.3 clause 2.11.2.1), as an enable's is (test_sent_is_no_rollback).
 */
static void urdos_answered(const uint8_t *got, size_t got_len, const uint8_t *provide, size_t provide_len)
{
    CHECK(card_up(V_ADD, V_ADD_LEN));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, got, got_len);
    eim_add(provide, provide_len, 200u, V_EMPTY, V_EMPTY_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    ipae_rig_run(4000u, settled);
    CHECK_EQ_U(eim.requests, 3u);
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(eim.at, eim.count);
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(census_results(), 1u);
}

static void test_urdos_ext(void)
{
    urdos_ipae_settings s;

    urdos_answered(U_GOT_READ, U_GOT_READ_LEN, U_PROVIDE_READ, U_PROVIDE_READ_LEN);
    card_down();
    urdos_answered(U_GOT_SET, U_GOT_SET_LEN, U_PROVIDE_SET, U_PROVIDE_SET_LEN);
    urdos_ipae_settings_read(test_card_platform(), &s);
    CHECK_EQ_U(s.poll_seconds, 7200u);
    card_down();
    urdos_answered(U_GOT_FALLBACK, U_GOT_FALLBACK_LEN, U_PROVIDE_FALLBACK, U_PROVIDE_FALLBACK_LEN);
    card_down();
    printf("ESipa: ipaeReadSettings, ipaeSetSettings and ipaeExecuteFallback in signed packages, each result "
           "sent and kept\n");
}

/* Each kind of eIM Package the eIM can answer with (clause 6.3.2.6), and what the IPAe gives back for each. */
static void test_each_answer(void)
{
    /* 'A0' of the request is built, the notificationsList empty on this card (tools/vectors/ipae_w20.py). */
    answered_with(V_GOT_DATA, V_GOT_DATA_LEN, W20_PROVIDE_DATA, W20_PROVIDE_DATA_LEN);
    answered_with(V_GOT_DATA_BAD_TAGS, V_GOT_DATA_BAD_TAGS_LEN, V_PROVIDE_DATA_BAD_TAGS, V_PROVIDE_DATA_BAD_TAGS_LEN);
    no_direct = true;
    answered_with(V_GOT_TRIGGER, V_GOT_TRIGGER_LEN, V_PROVIDE_UNKNOWN_TX, V_PROVIDE_UNKNOWN_TX_LEN);
    no_direct = false;
    answered_with(V_GOT_LATER, V_GOT_LATER_LEN, V_PROVIDE_UNKNOWN, V_PROVIDE_UNKNOWN_LEN);
    answered_with(V_GOT_DAMAGED, V_GOT_DAMAGED_LEN, V_PROVIDE_INVALID, V_PROVIDE_INVALID_LEN);
    answered_with(V_GOT_NOT_PACKAGE, V_GOT_NOT_PACKAGE_LEN, V_PROVIDE_INVALID, V_PROVIDE_INVALID_LEN);
    /* A signed error is not kept (clause 2.11.2.1) and goes at once. */
    answered_with(V_GOT_WRONG_EID, V_GOT_WRONG_EID_LEN, V_PROVIDE_WRONG_EID, V_PROVIDE_WRONG_EID_LEN);
}

/* The attempt fails with the ESipa reason, nothing removed: a list of answers ending the session as failed. */
static void fails_after(const char *what, unsigned status, const uint8_t *answer, size_t answer_len, bool package_first)
{
    CHECK(card_up(V_ADD, V_ADD_LEN));
    if (package_first) {
        eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_DP, V_GOT_DP_LEN);
        eim_add(V_PROVIDE_DP, V_PROVIDE_DP_LEN, status, answer, answer_len);
    } else {
        eim_add(GET_SENT, GET_SENT_LEN, status, answer, answer_len);
    }
    ipae_rig_run(4000u, settled);
    if (card.ipae.successes != 0u || card.ipae.last.reason != URDOS_IPAE_REASON_ESIPA) {
        printf("esipa: %s: successes %u, reason %s\n", what, card.ipae.successes, urdos_ipae_reason_name(card.ipae.last.reason));
    }
    CHECK_EQ_U(card.ipae.successes, 0u);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_ESIPA);
    CHECK_EQ_U(census_results(), package_first ? 1u : 0u);
    card_down();
}

static void test_failures(void)
{
    static const uint8_t garbage[] = { 0x30u, 0x00u };
    static const uint8_t chunked[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-gsma-rsp-asn1\r\n\r\n0\r\n\r\n";
    static const uint8_t extra[] = "HTTP/1.1 200 OK\r\nContent-Type: application/x-gsma-rsp-asn1\r\nContent-Length: 6\r\n\r\n\xBF\x4F\x03\x02\x01\x01X";

    /* The eIM's errors of clause 6.3.2.6 but noEimPackageAvailable, and one it does not name. */
    fails_after("eidNotFound", 200u, V_GOT_EID_NOT_FOUND, V_GOT_EID_NOT_FOUND_LEN, false);
    fails_after("invalidEid", 200u, V_GOT_INVALID_EID, V_GOT_INVALID_EID_LEN, false);
    fails_after("missingEid", 200u, V_GOT_MISSING_EID, V_GOT_MISSING_EID_LEN, false);
    fails_after("undefinedError", 200u, V_GOT_UNDEFINED, V_GOT_UNDEFINED_LEN, false);
    fails_after("an unnamed error", 200u, V_GOT_UNNAMED, V_GOT_UNNAMED_LEN, false);
    /* A malformed body, and HTTP that is no answer (D8, D9). */
    fails_after("a body that is no GetEimPackageResponse", 200u, garbage, sizeof(garbage), false);
    fails_after("404", 404u, NULL, 0u, false);
    fails_after("500", 500u, NULL, 0u, false);
    fails_after("302", 302u, NULL, 0u, false);
    fails_after("204 to GetEimPackage", 204u, NULL, 0u, false);
    fails_after("chunked", 1u, chunked, sizeof(chunked) - 1u, false);
    fails_after("an octet behind the response", 1u, extra, sizeof(extra) - 1u, false);
    /* ProvideEimPackageResult refused, or answered with no answer of its type: the result stays kept. */
    fails_after("provideEimPackageResultError", 200u, V_PROVIDE_EID_NOT_FOUND, V_PROVIDE_EID_NOT_FOUND_LEN, true);
    fails_after("a GetEimPackageResponse to ProvideEimPackageResult", 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN, true);
    fails_after("500 to ProvideEimPackageResult", 500u, NULL, 0u, true);
}

/*
 * The result kept when the connection is lost before the eIM answered (no answer: the watchdog's no-data), and
 * delivered first at the next attempt; and emptyResponse: nothing acknowledged, the result offered again at the next one.
 */
static void test_kept_over_a_lost_connection(void)
{
    CHECK(card_up(V_ADD, V_ADD_LEN));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_DP, V_GOT_DP_LEN);
    eim_add(V_PROVIDE_DP, V_PROVIDE_DP_LEN, 0u, NULL, 0u);
    ipae_rig_run(4000u, settled);
    CHECK_EQ_U(card.ipae.successes, 0u);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_NO_DATA);
    CHECK_EQ_U(census_results(), 1u);
    /* The retry: the kept result first, before anything is asked. */
    eim_add(V_PROVIDE_DP, V_PROVIDE_DP_LEN, 200u, V_EMPTY, V_EMPTY_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    ipae_rig_run(6000u, NULL);
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(census_results(), 1u);
    /* emptyResponse acknowledged nothing: at the next poll the result again, now acknowledged (with numbers it does not hold beside it). */
    eim_add(V_PROVIDE_DP, V_PROVIDE_DP_LEN, 200u, V_ACK_1_2_9, V_ACK_1_2_9_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    ipae_rig_run(6000u, NULL);
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(eim.at, eim.count);
    CHECK_EQ_U(card.ipae.successes, 2u);
    CHECK_EQ_U(census_results(), 0u);
    card_down();
}

/* While the ISD-R gathers a command chain of a device's IPAd, the session hands nothing either way: it yields (D5). */
static void test_isdr_busy(void)
{
    unsigned yields;

    CHECK(card_up(V_ADD, V_ADD_LEN));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    card.isdr.collecting = true;
    while (card.ipae.step != URDOS_IPAE_YIELD && ipae_rig_more(200u)) {
        ipae_rig_step();
    }
    yields = rig.of_type[0x27];
    ipae_rig_run(40u, NULL);
    CHECK_EQ_U(eim.requests, 0u);
    CHECK(rig.of_type[0x27] > yields);
    card.isdr.collecting = false;
    ipae_rig_run(4000u, settled);
    CHECK_EQ_U(eim.requests, 1u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    card_down();
}

/* Two eIMs: the attempts go to each in turn, the second by its IPv4 address and port (no DNS). */
static void test_two_eims(void)
{
    unsigned queries;

    CHECK(card_up(V_ADD_TWO, V_ADD_TWO_LEN));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    ipae_rig_run(4000u, settled);
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(rig.port, 443u);
    queries = rig.queries;
    snprintf(eim.host, sizeof(eim.host), "192.0.2.4:8443");
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    while (card.ipae.successes < 2u && ipae_rig_more(4000u)) {
        ipae_rig_step();
    }
    CHECK_EQ_U(card.ipae.successes, 2u);
    CHECK_EQ_U(eim.bad_heads, 0u);
    CHECK_EQ_U(rig.port, 8443u);
    CHECK(rig.address[0] == 192u && rig.address[1] == 0u && rig.address[2] == 2u && rig.address[3] == 4u);
    CHECK_EQ_U(rig.queries, queries);
    card_down();
}

/*
 * An enable ordered by eim1 is a change eim2 did not order. eim2's first GetEimPackage after it carries
 * notifyStateChange with stateChangeCause otherEim(0) (SGP.32 v1.3 clauses 5.14.5 and 6.3.2.6; the request octets
 * are asn1tools', tools/vectors/ipae_w20.py), its next one none (told); eim1, which ordered it, is told nothing.
 */
static void test_other_eim(void)
{
    unsigned i;

    CHECK(card_up(V_ADD_TWO, V_ADD_TWO_LEN));
    refreshes_seen = 0u;
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_ENABLE, V_GOT_ENABLE_LEN);
    ipae_rig_run(4000u, refreshed);
    CHECK_EQ_U(rig.of_type[0x01], 1u);
    CHECK_EQ_U(urdos_ipae_change_owed(test_card_platform(), 1u), URDOS_IPAE_CAUSE_OTHER_EIM);
    CHECK_EQ_U(urdos_ipae_change_owed(test_card_platform(), 0u), URDOS_IPAE_CAUSE_NONE);
    /*
     * The REFRESH begins the rotation again: eim1's session first, its result, the switch's Notifications
     * (204 each, clause 3.7) and a GetEimPackage with nothing to tell (eim1 ordered the change).
     */
    eim_add(V_PROVIDE_ENABLE, V_PROVIDE_ENABLE_LEN, 200u, V_ACK_1, V_ACK_1_LEN);
    for (i = 1u; i < census_records(); i++) {
        eim_add(NULL, 0u, 204u, NULL, 0u);
    }
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    profile_again();
    while (card.ipae.successes < 1u && ipae_rig_more(6000u)) {
        ipae_rig_step();
    }
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(eim.bad_heads, 0u);
    CHECK_EQ_U(eim.at, eim.count);
    /* eim2's session: the GetEimPackage that tells it, otherEim(0); then it is told. */
    snprintf(eim.host, sizeof(eim.host), "192.0.2.4:8443");
    eim_add(W20_GET_CAUSE_PLMN_0, W20_GET_CAUSE_PLMN_0_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    while (card.ipae.successes < 2u && ipae_rig_more(12000u)) {
        ipae_rig_step();
    }
    CHECK_EQ_U(card.ipae.successes, 2u);
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(eim.bad_heads, 0u);
    CHECK_EQ_U(eim.at, eim.count);
    CHECK_EQ_U(urdos_ipae_change_owed(test_card_platform(), 1u), URDOS_IPAE_CAUSE_NONE);
    /* The next of eim2 carries nothing. */
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    while (card.ipae.successes < 4u && ipae_rig_more(20000u)) {
        ipae_rig_step();
    }
    CHECK_EQ_U(card.ipae.successes, 4u);
    CHECK_EQ_U(eim.mismatches, 0u);
    card_down();
}

/* An eIM entry without eimFqdn, or whose protocols lack eimRetrieveHttps, is no target: NO_EIM before any command. */
static void test_no_target(void)
{
    CHECK(card_up(NULL, 0u));
    ipae_rig_run(400u, settled);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_NO_EIM);
    CHECK_EQ_U(eim.requests, 0u);
    card_down();
}

/* At most URDOS_ESIPA_PACKAGES_MAX packages in one session: an eIM that always has one is asked no more. */
static void test_packages_bound(void)
{
    unsigned i;

    CHECK(card_up(V_ADD, V_ADD_LEN));
    for (i = 0u; i < URDOS_ESIPA_PACKAGES_MAX; i++) {
        eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_WRONG_EID, V_GOT_WRONG_EID_LEN);
        eim_add(V_PROVIDE_WRONG_EID, V_PROVIDE_WRONG_EID_LEN, 200u, V_EMPTY, V_EMPTY_LEN);
    }
    ipae_rig_run(8000u, settled);
    CHECK_EQ_U(eim.requests, 2u * URDOS_ESIPA_PACKAGES_MAX);
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    card_down();
}

/* A ProfileInstallationResult kept as the store keeps one (urdos/notify.h: its NotificationMetadata, then the result whole). */
static bool keep_installation_result(void)
{
    uint8_t record[V_PIR_LEN + 64u];
    size_t at;
    size_t meta_len;
    uint32_t seq = 0u;
    bool ok;

    for (at = 0u; at + 2u < V_PIR_LEN; at++) {
        if (V_PIR[at] == 0xBFu && V_PIR[at + 1u] == 0x2Fu) {
            break;
        }
    }
    if (at + 3u >= V_PIR_LEN || V_PIR[at + 2u] >= 0x80u) {
        return false;
    }
    meta_len = 3u + V_PIR[at + 2u];
    memcpy(record, &V_PIR[at], meta_len);
    memcpy(&record[meta_len], V_PIR, V_PIR_LEN);
    test_work_begins();
    ok = urdos_notify_take_sequence(test_card_platform(), &seq) == URDOS_NOTIFY_OK &&
         urdos_notify_keep(test_card_platform(), URDOS_NOTIFY_INSTALLATION_RESULT, seq, 0u, record, meta_len + V_PIR_LEN) == URDOS_NOTIFY_OK;
    test_work_ends();
    return ok;
}

/*
 * A Notification the store keeps goes by ESipa.HandleNotification before anything is asked (clause 3.7 step 2b): the body
 * is HandleNotificationEsipa around what RetrieveNotificationsList gives for its number (V_NOTIFY_PIR, asn1tools'); a 204
 * removes it, any other answer leaves it kept.
 */
static void test_notification(void)
{
    CHECK(card_up(V_ADD, V_ADD_LEN));
    CHECK(keep_installation_result());
    CHECK_EQ_U(census_records(), 1u);
    eim_add(V_NOTIFY_PIR, V_NOTIFY_PIR_LEN, 500u, NULL, 0u);
    ipae_rig_run(4000u, settled);
    CHECK_EQ_U(eim.requests, 1u);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_ESIPA);
    CHECK_EQ_U(census_records(), 1u);
    eim_add(V_NOTIFY_PIR, V_NOTIFY_PIR_LEN, 200u, V_EMPTY, V_EMPTY_LEN);
    while (eim.requests < 2u && ipae_rig_more(6000u)) {
        ipae_rig_step();
    }
    ipae_rig_run(400u, settled);
    CHECK_EQ_U(census_records(), 1u);
    eim_add(V_NOTIFY_PIR, V_NOTIFY_PIR_LEN, 204u, NULL, 0u);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    while (card.ipae.successes < 1u && ipae_rig_more(9000u)) {
        ipae_rig_step();
    }
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(eim.requests, 4u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(census_records(), 0u);
    card_down();
}

/*
 * A74: with the compact forms on (minimizeEsipaBytes; the tests' seam) the kept ProfileInstallationResult
 * goes by HandleNotification as compactProfileInstallationResult (clause 5.14.7): the body is
 * HandleNotificationEsipa around the compact form of V_NOTIFY_PIR's result (the writer itself held to
 * asn1tools by tests/test_esipa_compact.c), shorter than the whole one; the 204 removes the record.
 */
static void test_compact_notification(void)
{
    static uint8_t body[600];
    urdos_der_out w;
    urdos_der_item whole;
    urdos_der_item pending;
    urdos_der_item pir;
    const uint8_t *data;
    size_t len = 0u;
    size_t mark;

    CHECK(urdos_der_in_whole(V_NOTIFY_PIR, V_NOTIFY_PIR_LEN, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 61u), &whole) == URDOS_DER_FITS);
    CHECK(urdos_der_in_single(whole.value, whole.length, &pending) == URDOS_DER_FITS);
    CHECK(urdos_der_in_single(pending.value, pending.length, &pir) == URDOS_DER_FITS);
    urdos_der_out_begin(&w, body, sizeof(body));
    mark = urdos_der_out_mark(&w);
    CHECK(urdos_esipa_compact_notification(pir.whole, pir.whole_length, NULL, &w));
    urdos_esipa_write_notification(&w, mark);
    data = urdos_der_out_data(&w, &len);
    CHECK(data != NULL && len < V_NOTIFY_PIR_LEN);
    CHECK(data != NULL && data[3] == 0xA0u && data[5] == 0xA0u); /* [61] { [0] { compactProfileInstallationResult [0] */
    CHECK(card_up(V_ADD, V_ADD_LEN));
    card.ipae.esipa.compact = true;
    CHECK(keep_installation_result());
    eim_add(data, len, 204u, NULL, 0u);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    while (card.ipae.successes < 1u && ipae_rig_more(9000u)) {
        ipae_rig_step();
    }
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(eim.requests, 2u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(census_records(), 0u);
    card.ipae.esipa.compact = false;
    card_down();
}

/* A response with Connection: close around a body (RFC 9112 clause 9.3). */
static uint8_t closing[2600];

static size_t closing_response(const uint8_t *b, size_t len)
{
    int n = snprintf((char *)closing, sizeof(closing),
                     "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/x-gsma-rsp-asn1\r\nContent-Length: %zu\r\n\r\n", len);

    memcpy(&closing[n], b, len);
    return (size_t)n + len;
}

/*
 * The eIM closes the connection after its package: nothing more is sent on it. A signed result is kept and goes
 * at the next session; a signed error is not kept (clause 2.11.2.1) and is lost; no attempt follows at once.
 */
static void test_connection_close(void)
{
    size_t n;

    CHECK(card_up(V_ADD, V_ADD_LEN));
    n = closing_response(V_GOT_WRONG_EID, V_GOT_WRONG_EID_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 1u, closing, n);
    ipae_rig_run(4000u, settled);
    CHECK_EQ_U(eim.requests, 1u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    /* No attempt is owed: the next one is the poll timer's (the terminal of the rig lets its hour pass at once). */
    CHECK(!card.ipae.owed);
    card_down();

    CHECK(card_up(V_ADD, V_ADD_LEN));
    n = closing_response(V_GOT_DP, V_GOT_DP_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 1u, closing, n);
    ipae_rig_run(4000u, settled);
    CHECK_EQ_U(eim.requests, 1u);
    CHECK_EQ_U(census_results(), 1u);
    eim_add(V_PROVIDE_DP, V_PROVIDE_DP_LEN, 200u, V_ACK_1, V_ACK_1_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    while (card.ipae.successes < 2u && ipae_rig_more(9000u)) {
        ipae_rig_step();
    }
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(eim.requests, 3u);
    CHECK_EQ_U(census_results(), 0u);
    card_down();
}

/*
 * A reset between the package and its result's delivery (the result is the platform's): the card
 * comes up again with no IPAd declared, the IPAe active by itself (clause 3.8.4), and the kept result goes first.
 */
static void test_reset_before_delivery(void)
{
    CHECK(card_up(V_ADD, V_ADD_LEN));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_DP, V_GOT_DP_LEN);
    eim_add(V_PROVIDE_DP, V_PROVIDE_DP_LEN, 0u, NULL, 0u);
    while (eim.requests < 2u && ipae_rig_more(4000u)) {
        ipae_rig_step();
    }
    CHECK_EQ_U(census_results(), 1u);
    urdos_card_reset(&card);
    ipae_rig_reset();
    rig.eim_serve = eim_serve;
    CHECK_EQ_U(run_hex("80AA000005A903840100"), 0x9000u);
    rig.last_sw = run_hex(TEST_MAXIMAL_PROFILE);
    CHECK(urdos_ipae_active(&card));
    eim_add(V_PROVIDE_DP, V_PROVIDE_DP_LEN, 200u, V_ACK_1, V_ACK_1_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    ipae_rig_run(6000u, settled);
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(eim.requests, 4u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(census_results(), 0u);
    card_down();
}

/*
 * The result of the enable answered emptyResponse (EimAcknowledgements is OPTIONAL, clause 5.14.6 Table 24): it stays
 * kept, and it was sent, so a later loss of service is no reason for a rollback (clause 3.3.2: "fails sending").
 */
static void test_sent_is_no_rollback(void)
{
    CHECK(card_up(V_ADD, V_ADD_LEN));
    refreshes_seen = 0u;
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_ENABLE_RB, V_GOT_ENABLE_RB_LEN);
    ipae_rig_run(4000u, refreshed);
    eim_add(V_PROVIDE_ENABLE, V_PROVIDE_ENABLE_LEN, 200u, V_EMPTY, V_EMPTY_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    profile_again();
    while (card.ipae.successes < 1u && ipae_rig_more(6000u)) {
        ipae_rig_step();
    }
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(census_results(), 1u);
    CHECK(rollback_granted());
    /*
     * The IPAe's own loss action (lossAttempts lost polls, then the granted rollback) is a different rule;
     * it is set to never here (lossAttempts 0) so that only clause 3.3.1 step 10's count is under test.
     */
    {
        urdos_ipae_settings set;

        urdos_ipae_settings_default(&set);
        set.loss_attempts = 0u;
        CHECK(urdos_tx_begin(&test_card_platform()->tx));
        CHECK_EQ_U(urdos_ipae_settings_put(test_card_platform(), &set), URDOS_PLATFORM_OK);
        CHECK(urdos_tx_commit(&test_card_platform()->tx));
    }
    queue_envelope(ENV_LOCATION_NONE);
    ipae_rig_run(600u, NULL);
    CHECK_EQ_U(card.ipae.esipa.unreached, 0u);
    CHECK_EQ_U(rig.of_type[0x01], 1u);
    CHECK_EQ_U(slot_state(TEST_SLOT_SECOND), URDOS_PROFILE_ENABLED);
    card_down();
}

/* ---- the indirect profile download where no SM-DP+ is needed (the whole download: tests/test_ipae_download.py) ---- */

/* The triggers the IPAe refuses (SGP.32 v1.3 clause 3.2.3.2 steps 3 and 4, Table 19a): no RSP session is begun for them. */
static void test_g85_triggers_refused(void)
{
    uint8_t dp[64];
    size_t dp_len = 0u;

    answered_with_on(D_ADD, D_ADD_LEN, D_TRIGGER_BAD_FORMAT, D_TRIGGER_BAD_FORMAT_LEN, D_PROVIDE_INVALID, D_PROVIDE_INVALID_LEN);
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_IDLE);
    answered_with_on(D_ADD, D_ADD_LEN, D_TRIGGER_BAD_NO_ADDRESS, D_TRIGGER_BAD_NO_ADDRESS_LEN, D_PROVIDE_INVALID, D_PROVIDE_INVALID_LEN);
    answered_with_on(D_ADD, D_ADD_LEN, D_TRIGGER_BAD_NO_TOKEN, D_TRIGGER_BAD_NO_TOKEN_LEN, D_PROVIDE_INVALID, D_PROVIDE_INVALID_LEN);
    answered_with_on(D_ADD, D_ADD_LEN, D_TRIGGER_SMDS, D_TRIGGER_SMDS_LEN, D_PROVIDE_UNKNOWN, D_PROVIDE_UNKNOWN_LEN);
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_IDLE);
    /* Option (c) on a card with no default SM-DP+ address: "data needed by IPA ... is missing" (step 3). */
    CHECK(card_up(D_ADD, D_ADD_LEN));
    CHECK(!urdos_platform_get(test_card_platform(), URDOS_PLATFORM_DEFAULT_DP_ADDRESS, dp, sizeof(dp), &dp_len) || dp_len == 0u);
    card_down();
    answered_with_on(D_ADD, D_ADD_LEN, D_TRIGGER_DEFAULT, D_TRIGGER_DEFAULT_LEN, D_PROVIDE_INVALID, D_PROVIDE_INVALID_LEN);
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_IDLE);
    /* An eIM whose configuration lacks indirectProfileDownload (clause 3.2.3.2's start condition): unknownPackage. */
    no_direct = true;
    answered_with_on(V_ADD, V_ADD_LEN, D_TRIGGER_AC1, D_TRIGGER_AC1_LEN, D_PROVIDE_UNKNOWN, D_PROVIDE_UNKNOWN_LEN);
    no_direct = false;
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_IDLE);
}

/*
 * The request of ESipa.InitiateAuthentication (clause 6.3.2.1) as the card made it: euiccChallenge [1] (the card's own,
 * taken from the request), smdpAddress [3] when the trigger named one, euiccInfo1 as GetEUICCInfo1 answers, eimTransactionId [2].
 */
static void check_initiate(const uint8_t *body, size_t len, const char *address)
{
    uint8_t expected[300];
    size_t n = 0u;
    size_t head;
    size_t content;
    size_t address_len = (address != NULL) ? strlen(address) : 0u;

    content = 18u + ((address != NULL) ? 2u + address_len : 0u) + V_INFO1_LEN + 4u;
    head = (content < 0x80u) ? 3u : 4u;
    CHECK(content < 0x100u && len == head + content);
    if (content >= 0x100u || len != head + content || len > sizeof(expected)) {
        return;
    }
    expected[n++] = 0xBFu;
    expected[n++] = 0x39u;
    if (content >= 0x80u) {
        expected[n++] = 0x81u;
    }
    expected[n++] = (uint8_t)content;
    expected[n++] = 0x81u;
    expected[n++] = 0x10u;
    memcpy(&expected[n], &body[n], 16u);
    n += 16u;
    if (address != NULL) {
        expected[n++] = 0x83u;
        expected[n++] = (uint8_t)address_len;
        memcpy(&expected[n], address, address_len);
        n += address_len;
    }
    memcpy(&expected[n], V_INFO1, V_INFO1_LEN);
    n += V_INFO1_LEN;
    expected[n++] = 0x82u;
    expected[n++] = 0x02u;
    expected[n++] = 0xA5u;
    expected[n++] = 0xA5u;
    CHECK(n == len && memcmp(expected, body, len) == 0);
}

/*
 * An error of InitiateAuthentication: no RSP session to cancel (clause 3.2.3.3 starts after AuthenticateClient); the
 * eUICC's challenge is given up and the ProfileDownloadTriggerResult goes by HandleNotification (clause 2.11.2.3), with
 * the error response and the trigger's eimTransactionId, answered 204; then the next package is asked for.
 */
static void test_g85_initiate_error(void)
{
    CHECK(card_up(D_ADD, D_ADD_LEN));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, D_TRIGGER_AC1, D_TRIGGER_AC1_LEN);
    eim_add(NULL, 0u, 200u, D_INITIATE_ERROR, D_INITIATE_ERROR_LEN);
    eim_add(D_REPORT_INITIATE, D_REPORT_INITIATE_LEN, 204u, NULL, 0u);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    ipae_rig_run(4000u, settled);
    CHECK_EQ_U(eim.requests, 4u);
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(eim.bad_heads, 0u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    check_initiate(eim.seen[1], eim.seen_len[1], "SMDP.EXAMPLE.TEST");
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_IDLE);
    CHECK_EQ_U(card.ipae.esipa.download.state, URDOS_ESIPA_DL_NONE);
    card_down();
}

/* The empty trigger (step 3): no smdpAddress; an answer without ctxParams1, which this IPAe does not make: no
 * errorResponse to carry, the result plain. */
static void test_g85_no_ctx_params(void)
{
    CHECK(card_up(D_ADD, D_ADD_LEN));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, D_TRIGGER_EMPTY, D_TRIGGER_EMPTY_LEN);
    eim_add(NULL, 0u, 200u, D_INITIATE_NO_CTX, D_INITIATE_NO_CTX_LEN);
    eim_add(D_REPORT_PLAIN, D_REPORT_PLAIN_LEN, 204u, NULL, 0u);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    ipae_rig_run(4000u, settled);
    CHECK_EQ_U(eim.requests, 4u);
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    check_initiate(eim.seen[1], eim.seen_len[1], NULL);
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_IDLE);
    card_down();
}

/* Answers to InitiateAuthentication that are none (proof item 2: nothing, one octet, a cut head, a length beyond the body): each
 * stops the download, the eUICC's session ends, and the result goes plain (no error response to carry). */
static void test_g85_initiate_not_one(void)
{
    static const uint8_t nothing[1] = { 0x00u };
    static const uint8_t one[] = { 0xBFu };
    static const uint8_t cut[] = { 0xBFu, 0x39u, 0x82u, 0x01u };
    static const uint8_t over[] = { 0xBFu, 0x39u, 0x05u, 0xA0u, 0x10u, 0x80u, 0x01u, 0x01u };
    static const uint8_t two[] = { 0xBFu, 0x39u, 0x06u, 0x81u, 0x01u, 0x01u, 0x81u, 0x01u, 0x01u };
    static const struct {
        const uint8_t *body;
        size_t len;
    } answers[] = { { nothing, 0u }, { one, sizeof(one) }, { cut, sizeof(cut) }, { over, sizeof(over) }, { two, sizeof(two) } };
    size_t i;

    for (i = 0u; i < sizeof(answers) / sizeof(answers[0]); i++) {
        CHECK(card_up(D_ADD, D_ADD_LEN));
        eim_add(GET_SENT, GET_SENT_LEN, 200u, D_TRIGGER_AC1, D_TRIGGER_AC1_LEN);
        eim_add(NULL, 0u, 200u, answers[i].body, answers[i].len);
        eim_add(D_REPORT_PLAIN, D_REPORT_PLAIN_LEN, 204u, NULL, 0u);
        eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
        ipae_rig_run(4000u, settled);
        CHECK_EQ_U(eim.requests, 4u);
        CHECK_EQ_U(eim.mismatches, 0u);
        CHECK_EQ_U(card.ipae.successes, 1u);
        CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_IDLE);
        card_down();
    }
}

/* The answer to InitiateAuthentication never comes: the attempt fails, and the eUICC's session of the download with it. */
static void test_g85_lost(void)
{
    CHECK(card_up(D_ADD, D_ADD_LEN));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, D_TRIGGER_AC1, D_TRIGGER_AC1_LEN);
    eim_add(NULL, 0u, 0u, NULL, 0u);
    while (card.isdr.session.state == URDOS_RSP_IDLE && ipae_rig_more(3000u)) {
        ipae_rig_step();
    }
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_CHALLENGED);
    CHECK(urdos_esipa_download_ours(&card));
    ipae_rig_run(4000u, settled);
    CHECK_EQ_U(eim.requests, 2u);
    CHECK_EQ_U(card.ipae.successes, 0u);
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_IDLE);
    CHECK(!urdos_esipa_download_ours(&card));
    card_down();
}

/*
 * The paths that clear the IPAe's state in the middle of a download: a REFRESH (the TERMINAL PROFILE after it: the ESipa side
 * hears `ended`) and a change of profiles without REFRESH (urdos_card_after_switch: the IPAe cleared, the ISD-R left alone).
 * Neither leaves the download's RSP session with nobody to end it, and the client is ready again after either.
 */
static void download_challenged(void)
{
    CHECK(card_up(D_ADD, D_ADD_LEN));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, D_TRIGGER_AC1, D_TRIGGER_AC1_LEN);
    eim_add(NULL, 0u, 0u, NULL, 0u);
    while (card.isdr.session.state == URDOS_RSP_IDLE && ipae_rig_more(3000u)) {
        ipae_rig_step();
    }
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_CHALLENGED);
    CHECK(urdos_esipa_download_ours(&card));
}

static void test_g85_cleared(void)
{
    download_challenged();
    profile_again();
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_IDLE);
    CHECK(urdos_esipa_client.ready(&card));
    card_down();
    download_challenged();
    urdos_card_after_switch(&card);
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_IDLE);
    CHECK(urdos_esipa_client.ready(&card));
    card_down();
}

/*
 * deviceInfo 'A9' from the IMEI the IPAe asked the terminal for (PROVIDE LOCAL INFORMATION, once per CAT session):
 * given when the terminal answered with one, left out when it refused, as an item the IPA cannot give (clause 2.11.1.2).
 */
static void test_g85b_device_info(void)
{
    answered_with(D_GOT_A9, D_GOT_A9_LEN, D_PROVIDE_A9, D_PROVIDE_A9_LEN);
    CHECK(card.ipae.imei_known);
    card_down();
    CHECK(card_up(V_ADD, V_ADD_LEN));
    rig.fault.type = 0x26u;
    rig.fault.occurrence = 1u;
    rig.fault.kind = IPAE_FAULT_RESULT;
    rig.fault.general = 0x30u;
    eim_add(GET_SENT, GET_SENT_LEN, 200u, D_GOT_A9, D_GOT_A9_LEN);
    eim_add(D_PROVIDE_NO_A9, D_PROVIDE_NO_A9_LEN, 200u, V_EMPTY, V_EMPTY_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    ipae_rig_run(4000u, settled);
    CHECK_EQ_U(eim.requests, 3u);
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK(card.ipae.imei_asked && !card.ipae.imei_known);
    card_down();
}

/*
 * ---- one RSP session at a time, the terminal's (an LPAd's or an IPAd's) against the IPAe's ----
 *
 * Whichever began first runs to its end; the other is held: the terminal's functions of URDOS_ISDR_HELD answer '69 85' and
 * leave the IPAe's session as it was, and the IPAe starts no session of its own while the terminal's is open.
 */
#define CAPABILITY_ALL "80AA000008A906830107840101" /* '83' LUId, LPDd, LDSd and '84' IPAd: every function past the gate */
#define CAPABILITY_LPAD "80AA000005A903830102"      /* '83' LPDd alone, no '84': an LPAd, the IPAe active (clause 3.8.4) */

static const uint8_t K36_CHALLENGE[] = { 0xBFu, 0x2Eu, 0x00u };
/* CancelSessionRequest of a transaction the card does not know: in a session that only drew its challenge, its end (SGP.22 v3.1 clause 5.7.14). */
static const uint8_t K36_CANCEL[] = { 0xBFu, 0x41u, 0x07u, 0x80u, 0x02u, 0x01u, 0x02u, 0x81u, 0x01u, 0x00u };
static const uint8_t K36_INFO1[] = { 0xBFu, 0x20u, 0x00u };

/* The list of URDOS_ISDR_HELD transcribed a second time (Method), row by row against the code's. */
static const uint8_t k36_held[] = { 0x21u, 0x2Eu, 0x30u, 0x31u, 0x32u, 0x33u, 0x34u, 0x36u, 0x38u, 0x41u, 0x44u, 0x45u,
                                    0x4Bu, 0x4Du, 0x51u, 0x58u, 0x5Au, 0x5Bu, 0x5Cu, 0x5Du, 0x5Eu, 0x60u, 0x62u, 0x64u };

static bool k36_in_list(unsigned tag)
{
    size_t i;

    for (i = 0u; i < sizeof(k36_held); i++) {
        if (k36_held[i] == tag) {
            return true;
        }
    }
    return false;
}

static void test_k36_held_table(void)
{
    static const uint8_t code[] = {
#define K36_ROW(number) (uint8_t)(number),
        URDOS_ISDR_HELD(K36_ROW)
#undef K36_ROW
    };
    unsigned tag;
    size_t i;

    CHECK_EQ_U(sizeof(code), sizeof(k36_held));
    for (i = 0u; i < sizeof(code) && i < sizeof(k36_held); i++) {
        CHECK_EQ_U(code[i], k36_held[i]);
        /* Each held function is one the gate knows (an unknown tag is '6A 88' before any hold). */
        CHECK(urdos_isdr_gate(k36_held[i]) != 0u);
    }
    for (tag = 0u; tag < 0x100u; tag++) {
        CHECK_EQ_U(urdos_isdr_held(tag), k36_in_list(tag));
    }
    CHECK(!urdos_isdr_held(0x12E));
}

/* Which steps of the IPAe are its own session (urdos_ipae_holds), each set by hand. */
static void test_k36_ipae_holds(void)
{
    unsigned step;

    CHECK(card_up(V_ADD, V_ADD_LEN));
    for (step = 0u; step <= (unsigned)URDOS_IPAE_PLACE; step++) {
        bool between = step == URDOS_IPAE_IDLE || step == URDOS_IPAE_REARM || step == URDOS_IPAE_ARM_FIRST || step == URDOS_IPAE_CLOSED ||
                       step == URDOS_IPAE_LISTEN_OPEN || step == URDOS_IPAE_LISTEN_CLOSE;

        card.ipae.step = (uint8_t)step;
        CHECK_EQ_U(urdos_ipae_holds(&card), !between);
    }
    card.ipae.step = URDOS_IPAE_IDLE;
    card.ipae.injecting = true;
    CHECK(urdos_ipae_holds(&card));
    card.ipae.injecting = false;
    /* The next part of a direct download owed at once is the session's; a trigger owed alone is no session yet. */
    card.ipae.owed = true;
    CHECK(!urdos_ipae_holds(&card));
    card.ipae.esipa.direct.hop = URDOS_ESIPA_HOP_SMDP;
    CHECK(urdos_ipae_holds(&card));
    card.ipae.owed = false;
    CHECK(!urdos_ipae_holds(&card));
    card.ipae.esipa.direct.hop = URDOS_ESIPA_HOP_NONE;
    /* An IPAe that is not active holds nothing, whatever its state says. */
    card.ipae.step = URDOS_IPAE_EIM_RUN;
    card.ipae.requested = false;
    CHECK(!urdos_ipae_active(&card));
    CHECK(!urdos_ipae_holds(&card));
    card.ipae.requested = true;
    CHECK(urdos_ipae_holds(&card));
    card.ipae.step = URDOS_IPAE_IDLE;
    /* The terminal's session: open and the terminal's. */
    CHECK(!urdos_isdr_terminal_holds(&card));
    card.isdr.session.terminal = true;
    CHECK(!urdos_isdr_terminal_holds(&card));
    card.isdr.session.state = URDOS_RSP_CHALLENGED;
    CHECK(urdos_isdr_terminal_holds(&card));
    card.isdr.session.terminal = false;
    CHECK(!urdos_isdr_terminal_holds(&card));
    card.isdr.session.state = URDOS_RSP_IDLE;
    card_down();
}

/* The IPAe's download stands in its wait for the eIM, its RSP session challenged, nothing of the card's pending. */
static bool k36_ipae_waits(void)
{
    return card.isdr.session.state == URDOS_RSP_CHALLENGED && card.ipae.step == URDOS_IPAE_EIM_WAIT && card.ipae.watching &&
           (rig.last_sw & 0xFF00u) != 0x9100u;
}

static void k36_ipae_session_up(void)
{
    eim_add(GET_SENT, GET_SENT_LEN, 200u, D_TRIGGER_AC1, D_TRIGGER_AC1_LEN);
    eim_add(NULL, 0u, 0u, NULL, 0u);
    while (!k36_ipae_waits() && ipae_rig_more(3000u)) {
        ipae_rig_step();
    }
    CHECK(k36_ipae_waits());
    CHECK(urdos_esipa_download_ours(&card));
    CHECK(urdos_ipae_holds(&card));
    /* The IPAe's GetEUICCChallenge ran in process: the session is not the terminal's. */
    CHECK(!card.isdr.session.terminal);
    CHECK(!urdos_isdr_terminal_holds(&card));
}

/*
 * The terminal held while the IPAe's session is open: every function of the list answered '69 85' with the IPAe's RSP session
 * as it was, octet for octet (a GetEUICCChallenge of the terminal does not discard it, a CancelSession does not end it, a
 * segment of a package goes into nothing); what reads goes on. After the IPAe's session the terminal's challenge is taken.
 */
static void test_k36_terminal_held(void)
{
    static urdos_rsp_session before;
    static const uint8_t segment[] = { 0xBFu, 0x36u, 0x00u };
    static const uint8_t continuation[] = { 0xA0u, 0x00u };
    size_t i;
    unsigned sw;

    up_capability = CAPABILITY_ALL;
    CHECK(card_up(D_ADD, D_ADD_LEN));
    up_capability = CAPABILITY_IPAD;
    k36_ipae_session_up();
    memcpy(&before, &card.isdr.session, sizeof(before));
    for (i = 0u; i < sizeof(k36_held); i++) {
        uint8_t request[3] = { 0xBFu, k36_held[i], 0x00u };

        if (k36_held[i] == 0x36u) {
            continue;
        }
        sw = store(request, sizeof(request));
        CHECK_EQ_U(sw, 0x6985u);
        CHECK(memcmp(&before, &card.isdr.session, sizeof(before)) == 0);
        CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_IDLE);
    }
    CHECK_EQ_U(store(segment, sizeof(segment)), 0x6985u);
    CHECK_EQ_U(store(continuation, sizeof(continuation)), 0x6985u);
    CHECK(memcmp(&before, &card.isdr.session, sizeof(before)) == 0);
    /*
     * The same in the state a session has once PrepareDownload ran, where the package's loader would take the segment (the
     * IPAe's download reaches it in tests/test_rsp_one_session.py; here the state is set by hand for the one command).
     */
    card.isdr.session.state = URDOS_RSP_PREPARED;
    memcpy(&before, &card.isdr.session, sizeof(before));
    CHECK_EQ_U(store(segment, sizeof(segment)), 0x6985u);
    CHECK(memcmp(&before, &card.isdr.session, sizeof(before)) == 0);
    card.isdr.session.state = URDOS_RSP_CHALLENGED;
    memcpy(&before, &card.isdr.session, sizeof(before));
    /* An answer of the ISD-R's being fetched keeps the IPAe's own download out of the buffers too. */
    CHECK(urdos_esipa_client.ready(&card));
    card.pending_more = &card.isdr.response[300];
    card.pending_more_len = 10u;
    CHECK(!urdos_esipa_client.ready(&card));
    card.pending_more = NULL;
    card.pending_more_len = 0u;
    /* Reads are not held. */
    sw = store(K36_INFO1, sizeof(K36_INFO1));
    CHECK(sw == 0x9000u || (sw & 0xFF00u) == 0x9100u);
    CHECK(memcmp(&before, &card.isdr.session, sizeof(before)) == 0);
    CHECK(urdos_esipa_download_ours(&card));
    /* The IPAe's session runs to its end (the eIM never answers: the watchdog), and the hold goes with it. */
    rig.last_sw = 0x9000u;
    ipae_rig_run(4000u, settled);
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_IDLE);
    CHECK(!urdos_ipae_holds(&card));
    sw = store(K36_CHALLENGE, sizeof(K36_CHALLENGE));
    CHECK(sw == 0x9000u || (sw & 0xFF00u) == 0x9100u);
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_CHALLENGED);
    CHECK(urdos_isdr_terminal_holds(&card));
    card_down();
}

/*
 * The event list taken (by the rig, or by run_profile's handling of the card's own list) and the first attempt's timer
 * running, nothing pending: the IPAe idle before its first trigger.
 */
static bool k36_quiet(void)
{
    return (rig.last_sw & 0xFF00u) != 0x9100u && !card.toolkit.list_owed && card.ipae.first_asked && card.ipae.armed && !card.ipae.issued;
}

/* An LPAd alone: eim1 configured in a card session with the IPAd, then a new one with '83' LPDd only. */
static bool lpad_up(void)
{
    unsigned sw;

    if (!card_up(V_ADD, V_ADD_LEN) || !power_cycle()) {
        return false;
    }
    ipae_rig_reset();
    rig.eim_serve = eim_serve;
    eim_reset();
    if (run_hex(CAPABILITY_LPAD) != 0x9000u || (run_hex("00A4040010" ISD_R) & 0xFF00u) != 0x6100u) {
        return false;
    }
    sw = run_profile(TEST_MAXIMAL_PROFILE);
    rig.last_sw = sw;
    card.ipae.esipa.direct_off = no_direct;
    return urdos_ipae_active(&card) && !card.ipae.requested && (urdos_isdr_declared(&card) & URDOS_DEVICE_IPAD) == 0u;
}

/*
 * The IPAe held while the terminal's session is open: the terminal's GetEUICCChallenge comes before the IPAe's first trigger;
 * the Location status and the expiry of the first attempt's timer start nothing (no eIM request, no attempt), and the turn
 * after the command that ends the terminal's session starts the attempt, with no new trigger. With an LPAd alone, and with an
 * IPAd that activated the IPAe (the terminal's session, whoever drives it).
 */
static void test_k36_ipae_held(bool lpad)
{
    unsigned sw;

    if (lpad) {
        CHECK(lpad_up());
    } else {
        CHECK(card_up(V_ADD, V_ADD_LEN));
    }
    rig.location_after_list = false;
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    ipae_rig_run(200u, k36_quiet);
    CHECK(k36_quiet());
    CHECK_EQ_U(card.ipae.attempts, 0u);
    sw = store(K36_CHALLENGE, sizeof(K36_CHALLENGE));
    CHECK_EQ_U(sw, 0x9000u);
    CHECK(urdos_isdr_terminal_holds(&card));
    CHECK(!urdos_ipae_holds(&card));
    rig.last_sw = sw;
    queue_envelope(ENV_LOCATION_NORMAL);
    ipae_rig_run(200u, NULL);
    CHECK_EQ_U(eim.requests, 0u);
    CHECK_EQ_U(card.ipae.attempts, 0u);
    CHECK(card.ipae.owed);
    CHECK(card.ipae.holds_seen >= 1u);
    CHECK_EQ_U(card.ipae.step, URDOS_IPAE_IDLE);
    CHECK(urdos_isdr_terminal_holds(&card));
    /* The terminal ends its session: the attempt follows at the turn after, its trigger the one that waited. */
    sw = store(K36_CANCEL, sizeof(K36_CANCEL));
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_IDLE);
    CHECK(!urdos_isdr_terminal_holds(&card));
    CHECK_EQ_U(sw & 0xFF00u, 0x9100u);
    CHECK_EQ_U(card.ipae.attempts, 1u);
    rig.last_sw = sw;
    ipae_rig_run(4000u, settled);
    CHECK_EQ_U(eim.requests, 1u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    card_down();
}

/*
 * A lost poll is held too: with no service, a trigger owed while the terminal's
 * session is open counts no failed attempt; the turn after its end counts it.
 */
static void test_k36_lost_held(void)
{
    unsigned sw;
    unsigned injections;

    CHECK(lpad_up());
    rig.location_after_list = false;
    ipae_rig_run(200u, k36_quiet);
    CHECK(k36_quiet());
    CHECK_EQ_U(store(K36_CHALLENGE, sizeof(K36_CHALLENGE)), 0x9000u);
    card.ipae.service = URDOS_IPAE_SERVICE_NONE;
    card.ipae.owed = true;
    card.ipae_loss.count = 0u;
    sw = store(K36_INFO1, sizeof(K36_INFO1));
    CHECK_EQ_U(sw, 0x9000u);
    CHECK_EQ_U(card.ipae_loss.count, 0u);
    CHECK(card.ipae.owed);
    CHECK(card.ipae.holds_seen >= 1u);
    /* An injected connection accepted meanwhile (SGP.32 v1.3 clause 3.1.1.2) waits as well. */
    card.ipae.listen_channel = 2u;
    card.ipae.inject_owed = true;
    injections = card.ipae.injections;
    CHECK_EQ_U(store(K36_INFO1, sizeof(K36_INFO1)), 0x9000u);
    CHECK(card.ipae.inject_owed);
    CHECK(!card.ipae.injecting);
    CHECK_EQ_U(card.ipae.injections, injections);
    card.ipae.listen_channel = 0u;
    card.ipae.inject_owed = false;
    (void)store(K36_CANCEL, sizeof(K36_CANCEL));
    CHECK(!urdos_isdr_terminal_holds(&card));
    CHECK_EQ_U(card.ipae_loss.count, 1u);
    CHECK(!card.ipae.owed);
    card_down();
}

/* A reset frees either hold: the terminal's session and the IPAe's are RAM of the card session. */
static void test_k36_reset(void)
{
    unsigned sw;

    CHECK(lpad_up());
    rig.location_after_list = false;
    ipae_rig_run(200u, k36_quiet);
    CHECK_EQ_U(store(K36_CHALLENGE, sizeof(K36_CHALLENGE)), 0x9000u);
    CHECK(urdos_isdr_terminal_holds(&card));
    CHECK(power_cycle());
    CHECK(!urdos_isdr_terminal_holds(&card));
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_IDLE);
    card_down();

    CHECK(card_up(D_ADD, D_ADD_LEN));
    k36_ipae_session_up();
    CHECK(power_cycle());
    CHECK(!urdos_ipae_holds(&card));
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_IDLE);
    ipae_rig_reset();
    CHECK_EQ_U(run_hex(CAPABILITY_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R) & 0xFF00u, 0x6100u);
    sw = store(K36_CHALLENGE, sizeof(K36_CHALLENGE));
    CHECK_EQ_U(sw, 0x9000u);
    CHECK(urdos_isdr_terminal_holds(&card));
    card_down();
}

static bool k36_again(urdos_card *c, uint32_t from, uint8_t *into, uint16_t len)
{
    (void)c;
    (void)from;
    (void)into;
    (void)len;
    return false;
}

/* An answer of the ISD-R's that the terminal is still fetching keeps the IPAe out of the ISD-R's buffers. */
static void test_k36_answer_pending(void)
{
    CHECK(card_up(V_ADD, V_ADD_LEN));
    CHECK(urdos_esipa_client.ready(&card));
    card.pending_more = &card.isdr.response[300];
    card.pending_more_len = 10u;
    CHECK(!urdos_esipa_isdr_free(&card));
    CHECK(!urdos_esipa_client.ready(&card));
    card.pending_more_len = 0u;
    CHECK(urdos_esipa_client.ready(&card));
    /* Before the ISD-R's state and right behind it: not the ISD-R's. */
    card.pending_more = card.pending;
    card.pending_more_len = 10u;
    CHECK(urdos_esipa_client.ready(&card));
    card.pending_more = (const uint8_t *)(&card.isdr + 1);
    CHECK(urdos_esipa_client.ready(&card));
    card.pending_more = NULL;
    card.pending_more_len = 0u;
    card.pending_again = k36_again;
    CHECK(!urdos_esipa_client.ready(&card));
    card.pending_again = NULL;
    CHECK(urdos_esipa_client.ready(&card));
    card_down();
}

void test_rsp_one_session(void);
void test_rsp_one_session(void)
{
    test_k36_held_table();
    test_k36_ipae_holds();
    test_k36_terminal_held();
    test_k36_ipae_held(true);
    test_k36_ipae_held(false);
    test_k36_lost_held();
    test_k36_reset();
    test_k36_answer_pending();
}

void test_esipa_e2e(void);
void test_esipa_e2e(void)
{
    test_g85b_device_info();
    test_g85_cleared();
    test_g85_initiate_not_one();
    test_g85_triggers_refused();
    test_g85_initiate_error();
    test_g85_no_ctx_params();
    test_g85_lost();
    test_sent_is_no_rollback();
    test_notification();
    test_compact_notification();
    test_connection_close();
    test_reset_before_delivery();
    test_packages_bound();
    test_same_session(0u);
    test_same_session(1u);
    test_same_session(7u);
    test_same_session(100u);
    test_enable_order();
    test_rollback();
    test_no_rollback_without_grant();
    test_each_answer();
    test_urdos_ext();
    test_failures();
    test_kept_over_a_lost_connection();
    test_isdr_busy();
    test_two_eims();
    test_other_eim();
    test_no_target();
    test_rsp_one_session();
}
