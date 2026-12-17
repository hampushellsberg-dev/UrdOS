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
 * UrdOS tests: the negative suite over the IPAe. eIM packages that are wrong, and behaviours measured on other
 * eUICCs' IPAs, each held to the clause that rules it out, on the card of tests/support.c with the IPAe and ESipa
 * (core/src/ipae.c, core/src/esipa.c), the scripted terminal of tests/ipae_terminal.c and the TLS stand-in, and
 * an eIM of this file that answers from the vectors of tools/vectors/esipa.py and tests/negative_reference.py
 * (asn1tools on the SGP.32 v1.3 module, the signatures Python's cryptography) and holds each request to them.
 *
 * The eIM of this file is the one of tests/test_esipa_e2e.c, copied (its helpers are static there), and counts besides
 * the requests with no body and the octets sent behind a whole request.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "ipae_terminal.h"
#include "support.h"
#include "urdos/es10_profile.h"
#include "urdos/esipa.h"
#include "urdos/ipae.h"
#include "urdos/metadata.h"
#include "urdos/notify.h"
#include "urdos/platform.h"
#include "urdos/toolkit.h"

#include "vectors/esipa.inc"
#include "vectors/negative.inc"
#include "vectors/ipae_w20.inc"

/*
 * The first attempt of a CAT session asks PROVIDE LOCAL INFORMATION (location), and the rig answers with
 * 001-01 (TR_PLI_LOCATION), so every GetEimPackageRequest carries rPLMN (SGP.32 v1.3 clause 5.14.5).
 */
#define GET_SENT W20_GET_PLMN
#define GET_SENT_LEN W20_GET_PLMN_LEN

#define ISD_R "A0000005591010FFFFFFFF8900000100"
/* TERMINAL CAPABILITY (TS 102 221 v18.4 clause 11.1.19): tag '84' with b1 set (IPAd) and clear, and '83' alone (an LPAd). */
#define CAPABILITY_IPAD "80AA000005A903840101"
#define CAPABILITY_NO_IPAD "80AA000005A903840100"
#define CAPABILITY_LPAD_ONLY "80AA000005A903830107"
#define ACTIVATE_HEX "BF420480020780"
/* TS 102 223 v18.3 clause 8.12.0: '3A' Bearer Independent Protocol permanent error; clause 8.12.11: '07' remote device not reachable. */
#define BIP_ERROR 0x3Au
#define REMOTE_NOT_REACHABLE 0x07u

typedef struct {
    const uint8_t *expect;
    size_t expect_len;
    unsigned status;
    const uint8_t *answer;
    size_t answer_len;
} eim_turn;

#define EIM_TURNS_MAX 20u

static struct {
    eim_turn turns[EIM_TURNS_MAX];
    unsigned count;
    unsigned at;
    unsigned requests;
    unsigned mismatches;
    unsigned bad_heads;
    unsigned empty_bodies; /* requests whose Content-Length is 0 */
    unsigned behind;       /* times octets came behind a whole request before its answer */
} eim;

static void eim_reset(void)
{
    memset(&eim, 0, sizeof(eim));
}

static void eim_add(const uint8_t *expect, size_t expect_len, unsigned status, const uint8_t *answer, size_t answer_len)
{
    eim_turn *t;

    if (eim.count >= EIM_TURNS_MAX) {
        CHECK(false);
        return;
    }
    t = &eim.turns[eim.count++];
    t->expect = expect;
    t->expect_len = expect_len;
    t->status = status;
    t->answer = answer;
    t->answer_len = answer_len;
}

/* The head of SGP.32 v1.3 clause 6.1.1 for a body of this length, as tests/test_esipa_e2e.c holds it. */
static size_t expected_head(size_t body_len, char *text, size_t cap)
{
    int n = snprintf(text, cap,
                     "POST /gsma/rsp2/asn1 HTTP/1.1\r\nHost: %s\r\nUser-Agent: gsma-rsp-ipae\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\n"
                     "Content-Type: application/x-gsma-rsp-asn1\r\nContent-Length: %zu\r\n\r\n",
                     IPAE_HOST, body_len);

    return (n > 0 && (size_t)n < cap) ? (size_t)n : 0u;
}

static size_t eim_serve(const uint8_t *sent, size_t sent_len, size_t *taken, uint8_t *answer, size_t cap)
{
    static const char marker[] = "Content-Length: ";
    size_t head_end = 0u;
    size_t length = 0u;
    size_t i;
    char head[600];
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
    for (i = 0u; i + sizeof(marker) - 1u < head_end; i++) {
        if (memcmp(&sent[i], marker, sizeof(marker) - 1u) == 0) {
            size_t k = i + sizeof(marker) - 1u;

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
    eim.empty_bodies += (length == 0u) ? 1u : 0u;
    eim.behind += (sent_len > head_end + length) ? 1u : 0u;
    if (expected_head(length, head, sizeof(head)) != head_end || memcmp(head, sent, head_end) != 0) {
        eim.bad_heads++;
    }
    if (eim.at >= eim.count) {
        return 0u;
    }
    t = &eim.turns[eim.at++];
    if (t->expect != NULL && (length != t->expect_len || memcmp(&sent[head_end], t->expect, length) != 0)) {
        eim.mismatches++;
        printf("negative eIM: request %u is not the one expected (%zu octets, %zu expected):\n  got      ", eim.requests, length, t->expect_len);
        for (i = 0u; i < length && i < 96u; i++) {
            printf("%02X", sent[head_end + i]);
        }
        printf("\n  expected ");
        for (i = 0u; i < t->expect_len && i < 96u; i++) {
            printf("%02X", t->expect[i]);
        }
        printf("\n");
    }
    if (t->status == 0u) {
        return 0u;
    }
    if (t->status == 200u) {
        n = snprintf((char *)answer, cap, "HTTP/1.1 200 OK\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\nContent-Type: application/x-gsma-rsp-asn1\r\n"
                                          "Content-Length: %zu\r\n\r\n", t->answer_len);
        if (n <= 0 || (size_t)n + t->answer_len > cap) {
            return 0u;
        }
        memcpy(&answer[n], t->answer, t->answer_len);
        return (size_t)n + t->answer_len;
    }
    n = snprintf((char *)answer, cap, "HTTP/1.1 %u X\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\n\r\n", t->status);
    return (n > 0) ? (size_t)n : 0u;
}

/* ---- the card ---- */

static urdos_ipae_esipa client;
static const urdos_toolkit_application *const *saved_apps;
static const urdos_ipae_esipa *saved_ops;
static unsigned refreshes_seen;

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

static unsigned store_hex(const char *hex)
{
    static uint8_t buffer[64];
    size_t n = hex_bytes(hex, buffer, sizeof(buffer));

    return store(buffer, n);
}

static void apps_on(void)
{
    if (saved_apps == NULL) {
        saved_apps = urdos_toolkit_applications;
        saved_ops = urdos_ipae_esipa_ops;
    }
    client = urdos_esipa_client;
    client.tls = &ipae_tls_standin_ops;
    urdos_toolkit_applications = urdos_esipa_applications;
    urdos_ipae_esipa_ops = &client;
}

static void apps_off(void)
{
    urdos_toolkit_applications = saved_apps;
    urdos_ipae_esipa_ops = saved_ops;
}

/* A fresh terminal behind the same eIM. */
static void terminal_again(void)
{
    ipae_rig_reset();
    rig.eim_serve = eim_serve;
}

/* The card up as tests/test_esipa_e2e.c brings it: the IPAd declared, the eIM configured by `add`, the IPAe asked for. */
static bool card_up(const uint8_t *add, size_t add_len)
{
    unsigned sw;

    apps_on();
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    terminal_again();
    eim_reset();
    refreshes_seen = 0u;
    if (run_hex(CAPABILITY_IPAD) != 0x9000u || run_profile(TEST_MAXIMAL_PROFILE) != 0x9000u || (run_hex("00A4040010" ISD_R) & 0xFF00u) != 0x6100u) {
        return false;
    }
    if (add != NULL && store(add, add_len) != 0x9000u) {
        return false;
    }
    sw = store_hex(ACTIVATE_HEX);
    rig.last_sw = sw;
    return (sw & 0xFF00u) == 0x9100u && urdos_ipae_active(&card);
}

/* The eIM configured under a declared IPAd, then a power cycle and the device's bring-up: `capability` (NULL: none), `profile`. */
static bool card_up_after_reset(const char *capability, const char *profile)
{
    apps_on();
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    terminal_again();
    eim_reset();
    if (run_hex(CAPABILITY_IPAD) != 0x9000u || run_profile(TEST_MAXIMAL_PROFILE) != 0x9000u || (run_hex("00A4040010" ISD_R) & 0xFF00u) != 0x6100u ||
        store(V_ADD, V_ADD_LEN) != 0x9000u || !power_cycle()) {
        return false;
    }
    terminal_again();
    if (capability != NULL && run_hex(capability) != 0x9000u) {
        return false;
    }
    rig.last_sw = run_hex(profile != NULL ? profile : TEST_MAXIMAL_PROFILE);
    return true;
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

static bool refreshed(void)
{
    return rig.of_type[0x01] > refreshes_seen;
}

static unsigned successes_wanted;

static bool succeeded(void)
{
    return card.ipae.successes >= successes_wanted && settled();
}

/* Steps until the IPAe has had `n` sessions that ended as ESipa said, at most `max`. */
static void run_to_success(unsigned n, unsigned max)
{
    successes_wanted = n;
    ipae_rig_run(max, succeeded);
}

/* The TERMINAL PROFILE after a REFRESH (eUICC Profile State Change), as the terminal sends it. */
static void profile_again(void)
{
    refreshes_seen = rig.of_type[0x01];
    rig.last_sw = run_hex(TEST_MAXIMAL_PROFILE);
}

static void queue_envelope(const char *object)
{
    char text[600];

    snprintf(text, sizeof(text), "80C20000%02X%s", (unsigned)(strlen(object) / 2u), object);
    ipae_rig_queue(text);
}

/* A profile's metadata of SGP.32 v1.3 clause 4.4 with the two booleans of the Fallback Mechanism (as tests/test_psmo.c). */
static void fallback_metadata(uint16_t slot, bool attribute, bool allowed)
{
    static const uint8_t provider[] = { 'P', 'r', 'o', 'v' };
    static const uint8_t name[] = { 'N', 'a', 'm', 'e' };
    urdos_es10_profile p;

    memset(&p, 0, sizeof(p));
    p.present = URDOS_ES10_HAS_PROVIDER | URDOS_ES10_HAS_NAME | URDOS_ES10_HAS_FALLBACK_ATTRIBUTE | URDOS_ES10_HAS_FALLBACK_ALLOWED;
    p.provider = provider;
    p.provider_len = sizeof(provider);
    p.name = name;
    p.name_len = sizeof(name);
    p.fallback_attribute = attribute;
    p.fallback_allowed = allowed;
    test_work_begins();
    CHECK_EQ_U(urdos_metadata_store(test_card_platform(), slot, &p, 1u), URDOS_PLATFORM_OK);
    test_work_ends();
}

/* The objects of a proactive command the rig logged: the one of this tag (b8 aside), NULL for none. */
static const uint8_t *object_in(const ipae_logged *c, uint8_t tag, uint8_t *len)
{
    size_t at = (c->bytes[1] == 0x81u) ? 3u : 2u;

    while (at + 2u <= c->len) {
        size_t l = c->bytes[at + 1u];
        size_t head = 2u;

        if (l == 0x81u) {
            l = c->bytes[at + 2u];
            head = 3u;
        }
        if (at + head + l > c->len) {
            return NULL;
        }
        if ((c->bytes[at] & 0x7Fu) == tag) {
            *len = (uint8_t)l;
            return &c->bytes[at + head];
        }
        at += head + l;
    }
    return NULL;
}

static uint8_t type_of(const ipae_logged *c)
{
    size_t at = (c->bytes[1] == 0x81u) ? 3u : 2u;

    return (c->len > at + 4u) ? c->bytes[at + 3u] : 0u;
}

static uint8_t qualifier_of(const ipae_logged *c)
{
    size_t at = (c->bytes[1] == 0x81u) ? 3u : 2u;

    return (c->len > at + 4u) ? c->bytes[at + 4u] : 0u;
}

/* What the OPEN CHANNELs of a run asked for, read off each command as it is fetched. */
static struct {
    unsigned dns_requests; /* qualifier '09': the DNS server request of TS 102 223 v18.3 clause 6.6.27.2 */
    unsigned udp;
    unsigned tcp;
    unsigned no_destination; /* an OPEN CHANNEL that is no DNS server request and names no address */
    unsigned udp_elsewhere;  /* a UDP channel to an address the terminal did not give as a DNS server */
} opens;

/*
 * Steps of the terminal, each new OPEN CHANNEL read, until `attempts` attempts were made (0: all `max` steps); `refuse`
 * answers every OPEN CHANNEL with '3A' '07' (the rig's fault counts in one octet, so no more than 250 of them).
 */
static void run_watching_opens(unsigned max, bool refuse, unsigned attempts)
{
    /* The DNS servers the rig's answer to the request gives (tests/data/ipae_vectors.inc, TR_OPEN_DNS_REQUEST). */
    static const uint8_t servers[2][4] = { { 192u, 0u, 2u, 53u }, { 198u, 51u, 100u, 53u } };
    unsigned i;
    unsigned seen = rig.commands;

    for (i = 0u; i < max && (attempts == 0u || card.ipae.attempts < attempts) && rig.of_type[0x40] < 250u &&
                 !(attempts == 0u && settled()); i++) {
        if (refuse) {
            rig.fault.type = 0x40u;
            rig.fault.occurrence = (uint8_t)(rig.of_type[0x40] + 1u);
            rig.fault.kind = (uint8_t)IPAE_FAULT_RESULT;
            rig.fault.general = BIP_ERROR;
            rig.fault.has_additional = true;
            rig.fault.additional = REMOTE_NOT_REACHABLE;
        }
        ipae_rig_step();
        while (seen < rig.commands) {
            const ipae_logged *c = &rig.log[seen % IPAE_LOG_MAX];
            uint8_t n = 0u;
            const uint8_t *transport;
            const uint8_t *address;

            seen++;
            if (type_of(c) != 0x40u) {
                continue;
            }
            if (qualifier_of(c) == 0x09u) {
                opens.dns_requests++;
                continue;
            }
            transport = object_in(c, 0x3Cu, &n);
            if (transport == NULL || n != 3u) {
                opens.no_destination++;
                continue;
            }
            address = object_in(c, 0x3Eu, &n);
            if (address == NULL || n != 5u) {
                opens.no_destination++;
                continue;
            }
            if (transport[0] == 0x01u) {
                opens.udp++;
                if (memcmp(&address[1], servers[0], 4u) != 0 && memcmp(&address[1], servers[1], 4u) != 0) {
                    opens.udp_elsewhere++;
                }
            } else {
                opens.tcp++;
            }
        }
    }
    rig.fault.kind = (uint8_t)IPAE_FAULT_NONE;
}

/* ---- wrong packages (SGP.32 v1.3 clause 5.9.1, pages 123 and 124; clause 2.11.2.1, pages 39 and 40) ---- */

/*
 * A bad eimSignature, then an unknown eimId: each answered at once by ProvideEimPackageResult with the unsigned error
 * (the token of eim1 "If and only if an association token is configured for the eIM"; none for eim9), not kept, the
 * setDefaultDpAddress they carry not run; then V_GOT_DP with counter 1, below their counter 5, taken with seq 1: the
 * counter did not move and no sequence number was used. At the next poll the same V_GOT_DP again: replayError, signed,
 * not kept, nothing run.
 */
static void test_wrong_packages(void)
{
    uint8_t dp[64];
    size_t dp_len = 0u;

    CHECK(card_up(V_ADD, V_ADD_LEN));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, N_GOT_BAD_SIGNATURE, sizeof(N_GOT_BAD_SIGNATURE));
    eim_add(N_PROVIDE_BAD_SIGNATURE, sizeof(N_PROVIDE_BAD_SIGNATURE), 200u, V_EMPTY, V_EMPTY_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, N_GOT_UNKNOWN_EIM, sizeof(N_GOT_UNKNOWN_EIM));
    eim_add(N_PROVIDE_UNKNOWN_EIM, sizeof(N_PROVIDE_UNKNOWN_EIM), 200u, V_EMPTY, V_EMPTY_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_DP, V_GOT_DP_LEN);
    eim_add(V_PROVIDE_DP, V_PROVIDE_DP_LEN, 200u, V_ACK_1, V_ACK_1_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    run_to_success(1u, 6000u);
    CHECK_EQ_U(eim.at, eim.count);
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(census_results(), 0u);
    CHECK(urdos_platform_get(test_card_platform(), URDOS_PLATFORM_DEFAULT_DP_ADDRESS, dp, sizeof(dp), &dp_len) && dp_len == 15u &&
          memcmp(dp, "dp.example.test", 15u) == 0);
    /* The next poll: the same package again. */
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_DP, V_GOT_DP_LEN);
    eim_add(N_PROVIDE_DP_REPLAY, sizeof(N_PROVIDE_DP_REPLAY), 200u, V_EMPTY, V_EMPTY_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    run_to_success(2u, 9000u);
    CHECK_EQ_U(eim.at, eim.count);
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(census_results(), 0u);
    CHECK_EQ_U(eim.bad_heads, 0u);
    apps_off();
}

/* A signed package with a damaged item behind listEim: the signed result (listEim's, processingTerminated), not an error of the IPA's. */
static void test_damaged_item(void)
{
    CHECK(card_up(V_ADD, V_ADD_LEN));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, N_GOT_DAMAGED_ITEM, sizeof(N_GOT_DAMAGED_ITEM));
    eim_add(N_PROVIDE_DAMAGED_ITEM, sizeof(N_PROVIDE_DAMAGED_ITEM), 200u, N_ACK_S1, sizeof(N_ACK_S1));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    run_to_success(1u, 6000u);
    CHECK_EQ_U(eim.at, eim.count);
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(census_results(), 0u);
    apps_off();
}

/* ---- behaviours of other eUICCs ---- */

/*
 * An enable answered ok and not carried out after a setFallbackAttribute; a delete refused with returnFallbackProfile
 * while the Fallback Profile is enabled by a plain enable. SGP.32 v1.3 clause 3.3.1 (the REFRESH and the switch after
 * the result, steps 8a and 8b) and clause 3.4.3 step 2c (page 80: returnFallbackProfile for "the Profile that was disabled
 * using the ES10b.ExecuteFallbackMechanism function", which no Fallback Mechanism did here): the attribute set (seq 1), the
 * enable carried out (one REFRESH, the second profile enabled, seq 2), the first profile deleted, ok.
 */
static void test_fallback_pair(void)
{
    static const uint8_t *const deletes[] = { N_PROVIDE_DELETE_FIRST_S3, N_PROVIDE_DELETE_FIRST_S4, N_PROVIDE_DELETE_FIRST_S5,
                                              N_PROVIDE_DELETE_FIRST_S6, N_PROVIDE_DELETE_FIRST_S7, N_PROVIDE_DELETE_FIRST_S8,
                                              N_PROVIDE_DELETE_FIRST_S9, N_PROVIDE_DELETE_FIRST_S10, N_PROVIDE_DELETE_FIRST_S11,
                                              N_PROVIDE_DELETE_FIRST_S12 };
    static const size_t delete_lens[] = { sizeof(N_PROVIDE_DELETE_FIRST_S3), sizeof(N_PROVIDE_DELETE_FIRST_S4), sizeof(N_PROVIDE_DELETE_FIRST_S5),
                                          sizeof(N_PROVIDE_DELETE_FIRST_S6), sizeof(N_PROVIDE_DELETE_FIRST_S7), sizeof(N_PROVIDE_DELETE_FIRST_S8),
                                          sizeof(N_PROVIDE_DELETE_FIRST_S9), sizeof(N_PROVIDE_DELETE_FIRST_S10), sizeof(N_PROVIDE_DELETE_FIRST_S11),
                                          sizeof(N_PROVIDE_DELETE_FIRST_S12) };
    static const uint8_t *const acks[] = { N_ACK_S3, N_ACK_S4, N_ACK_S5, N_ACK_S6, N_ACK_S7, N_ACK_S8, N_ACK_S9, N_ACK_S10, N_ACK_S11, N_ACK_S12 };
    static const size_t ack_lens[] = { sizeof(N_ACK_S3), sizeof(N_ACK_S4), sizeof(N_ACK_S5), sizeof(N_ACK_S6), sizeof(N_ACK_S7),
                                       sizeof(N_ACK_S8), sizeof(N_ACK_S9), sizeof(N_ACK_S10), sizeof(N_ACK_S11), sizeof(N_ACK_S12) };
    urdos_profile_about about;
    unsigned records;
    unsigned i;
    unsigned at;

    CHECK(card_up(V_ADD, V_ADD_LEN));
    fallback_metadata(TEST_SLOT_SECOND, false, true);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, N_GOT_SET_FALLBACK, sizeof(N_GOT_SET_FALLBACK));
    eim_add(N_PROVIDE_SET_FALLBACK, sizeof(N_PROVIDE_SET_FALLBACK), 200u, N_ACK_S1, sizeof(N_ACK_S1));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, N_GOT_ENABLE_FALLBACK, sizeof(N_GOT_ENABLE_FALLBACK));
    ipae_rig_run(6000u, refreshed);
    CHECK_EQ_U(rig.of_type[0x01], 1u);
    CHECK_EQ_U(slot_state(TEST_SLOT_SECOND), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(slot_state(0u), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(eim.mismatches, 0u);
    /* Over the new profile: the enable's result, the Notifications of the switch, then the delete. */
    profile_again();
    /*
     * The census less one are the Notifications the eIM answers '204' before the delete, whose vector
     * is then one of S3 to S12: a census of 1 to 10. Tested on the census itself: with no record
     * "census - 1" is UINT_MAX, UINT_MAX + 3 wraps to 2, which passed the earlier "notifications + 3
     * <= 12" and made `at` UINT_MAX: the loop below ran 2^32 times and deletes[at] read far out of
     * the table (SIGSEGV under three planted faults; carried into I's copy).
     */
    records = census_records();
    CHECK(records >= 1u && records <= 10u);
    at = (records >= 1u && records <= 10u) ? records - 1u : 0u;
    eim_add(N_PROVIDE_ENABLE_FALLBACK, sizeof(N_PROVIDE_ENABLE_FALLBACK), 200u, N_ACK_S2, sizeof(N_ACK_S2));
    /* Bounded by `at`, not by the census: with no record the count wraps to UINT_MAX, and a planted fault ran
     * this loop past 2^31 failures (the counter wrapped and printed again: 6 GB in the mutation runner). */
    for (i = 0u; i < at; i++) {
        eim_add(NULL, 0u, 204u, NULL, 0u);
    }
    eim_add(GET_SENT, GET_SENT_LEN, 200u, N_GOT_DELETE_FIRST, sizeof(N_GOT_DELETE_FIRST));
    eim_add(deletes[at], delete_lens[at], 200u, acks[at], ack_lens[at]);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    run_to_success(1u, 9000u);
    CHECK_EQ_U(eim.at, eim.count);
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK(!urdos_platform_profile_about(test_card_platform(), 0u, &about));
    CHECK_EQ_U(slot_state(TEST_SLOT_SECOND), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(rig.of_type[0x01], 1u);
    apps_off();
}

/*
 * The rule of this suite for SGP.32 v1.3 clause 2.11.1.1.3 (row A366): the IPAe switches a profile by
 * itself only after lossAttempts failed attempts with the network lost (no service or limited service,
 * Location status, TS 102 223 v18.3 clause 7.5.4), never from one event, and the count is RAM only: a
 * power cycle starts it again. One "no service" report and a Fallback Profile on the card: the lost
 * poll's timer runs, each expiry an attempt that fails for lack of service and nothing asked of the
 * eIM. After one, and after four, nothing is switched; a power cycle there and four more still switch
 * nothing; at the fifth of one card session, with no rollback granted, the Fallback Mechanism of
 * SGP.32 v1.3 clause 5.9.20 runs through the IPA's code: one REFRESH, the Fallback Profile enabled,
 * and every eIM owed StateChangeCause fallback(1) (clause 6.3.2.6). Clause 2.11.1.1.3, the NOTE on
 * page 36, leaves how the device detects a permanent loss of connectivity to the implementation.
 */
static unsigned lost_wanted;

static bool lost_reached(void)
{
    return card.ipae_loss.count >= lost_wanted;
}

static void nothing_switched(void)
{
    CHECK_EQ_U(card.ipae_loss.acted, 0u);
    CHECK_EQ_U(rig.of_type[0x01], 0u);
    CHECK_EQ_U(slot_state(0u), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(slot_state(TEST_SLOT_SECOND), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(eim.requests, 0u);
}

static void test_no_fallback_from_one_event(void)
{
    CHECK(card_up(V_ADD, V_ADD_LEN));
    fallback_metadata(TEST_SLOT_SECOND, true, true);
    rig.location_after_list = false;
    queue_envelope(ENV_LOCATION_NONE);
    /* The event and the first lost poll: nothing (the earlier rule's case, which still holds). */
    lost_wanted = 1u;
    ipae_rig_run(800u, lost_reached);
    CHECK_EQ_U(card.ipae_loss.count, 1u);
    nothing_switched();
    /* Fewer than lossAttempts (5, the default): nothing. */
    lost_wanted = 4u;
    ipae_rig_run(800u, lost_reached);
    CHECK_EQ_U(card.ipae_loss.count, 4u);
    nothing_switched();
    /* A power cycle: the count is gone; four more in the new card session still switch nothing. */
    CHECK(power_cycle());
    CHECK_EQ_U(card.ipae_loss.count, 0u);
    terminal_again();
    rig.location_after_list = false;
    CHECK_EQ_U(run_hex(CAPABILITY_NO_IPAD), 0x9000u);
    rig.last_sw = run_hex(TEST_MAXIMAL_PROFILE);
    queue_envelope(ENV_LOCATION_NONE);
    ipae_rig_run(800u, lost_reached);
    CHECK_EQ_U(card.ipae_loss.count, 4u);
    nothing_switched();
    CHECK_EQ_U(urdos_ipae_change_owed(test_card_platform(), 0u), URDOS_IPAE_CAUSE_NONE);
    /* The fifth of this card session: the Fallback Mechanism, its REFRESH, and the change owed to the eIM. */
    ipae_rig_run(800u, NULL);
    CHECK_EQ_U(card.ipae_loss.acted, 1u);
    CHECK_EQ_U(rig.of_type[0x01], 1u);
    CHECK_EQ_U(slot_state(0u), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(slot_state(TEST_SLOT_SECOND), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(urdos_ipae_change_owed(test_card_platform(), 0u), URDOS_IPAE_CAUSE_FALLBACK);
    CHECK_EQ_U(eim.requests, 0u);
    apps_off();
}

/*
 * The DNS servers come only from the terminal (TS 102 223 v18.3 clause 6.6.27.2, the OPEN CHANNEL that asks for them):
 * none given, no UDP channel at all and the attempt ends as NO_DNS_SERVER; given but silent, every UDP channel goes to one
 * of them, never to an address of the card's own; and no OPEN CHANNEL but the request names no destination.
 */
static void test_dns_from_the_terminal(void)
{
    CHECK(card_up(V_ADD, V_ADD_LEN));
    rig.dns_servers = 0u;
    memset(&opens, 0, sizeof(opens));
    run_watching_opens(6000u, false, 4u);
    /* Asked once in the card session; the later attempts end at once, opening nothing. */
    CHECK(card.ipae.attempts >= 4u);
    run_watching_opens(400u, false, 0u);
    CHECK_EQ_U(opens.dns_requests, 1u);
    CHECK_EQ_U(opens.udp + opens.tcp + opens.no_destination, 0u);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_NO_DNS_SERVER);
    CHECK(card.ipae.step != URDOS_IPAE_CLOSED);
    apps_off();

    CHECK(card_up(V_ADD, V_ADD_LEN));
    rig.dns_answer = NULL;
    memset(&opens, 0, sizeof(opens));
    run_watching_opens(6000u, false, 3u);
    CHECK(card.ipae.attempts >= 3u);
    CHECK(opens.udp >= 2u);
    CHECK_EQ_U(opens.udp_elsewhere + opens.tcp + opens.no_destination, 0u);
    CHECK_EQ_U(eim.requests, 0u);
    apps_off();
}

/*
 * A TERMINAL PROFILE without PROVIDE LOCAL INFORMATION (location) closes the IPAe with its reason (SGP.32 v1.3 Annex A.2,
 * page 194: a mechanism the IoT Device SHALL support for the IPAe);
 * that is the card session's, not the card's for good: after a reset and a profile that has it, the IPAe polls.
 */
static void test_closed_for_one_session_only(void)
{
    char text[200];

    test_profile_with(text, sizeof(text), 4u, 0x40u, 0u);
    CHECK(card_up_after_reset(CAPABILITY_NO_IPAD, text));
    ipae_rig_run(200u, NULL);
    CHECK_EQ_U(card.ipae.step, URDOS_IPAE_CLOSED);
    CHECK_EQ_U(card.ipae.closure.reason, URDOS_IPAE_REASON_MISSING_MECHANISM);
    CHECK_EQ_U(eim.requests, 0u);
    CHECK(power_cycle());
    terminal_again();
    CHECK_EQ_U(run_hex(CAPABILITY_NO_IPAD), 0x9000u);
    rig.last_sw = run_hex(TEST_MAXIMAL_PROFILE);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    run_to_success(1u, 4000u);
    CHECK(card.ipae.step != URDOS_IPAE_CLOSED);
    CHECK_EQ_U(card.ipae.successes, 1u);
    apps_off();
}

/*
 * An enable without rollbackFlag, then every OPEN CHANNEL on the new profile refused ('3A' '07'), the previous
 * profile the Fallback Profile: the IPAe keeps trying at its timers and never goes back to the previous profile by
 * itself (ProfileRollback only when the enable granted it, SGP.32 v1.3 clauses 3.3.2 and 5.9.16), and no REFRESH
 * of any kind comes. The IPAe's own Fallback Mechanism (clause 5.9.20) runs only with the network reported lost
 * (test_no_fallback_from_one_event); here the terminal reports normal service, so refused channels, however many,
 * are failed attempts towards rollbackAfter and never towards lossAttempts: the count of losses stays 0.
 */
static void test_refused_channels_switch_nothing(void)
{
    unsigned attempts;

    CHECK(card_up(V_ADD, V_ADD_LEN));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_ENABLE, V_GOT_ENABLE_LEN);
    ipae_rig_run(4000u, refreshed);
    CHECK_EQ_U(slot_state(TEST_SLOT_SECOND), URDOS_PROFILE_ENABLED);
    fallback_metadata(0u, true, true);
    profile_again();
    attempts = card.ipae.attempts;
    memset(&opens, 0, sizeof(opens));
    run_watching_opens(8000u, true, attempts + 12u);
    CHECK(card.ipae.attempts >= attempts + 12u);
    CHECK(card.ipae.step != URDOS_IPAE_CLOSED);
    CHECK_EQ_U(rig.of_type[0x01], 1u);
    CHECK_EQ_U(slot_state(TEST_SLOT_SECOND), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(eim.requests, 1u);
    CHECK_EQ_U(census_results(), 1u);
    CHECK_EQ_U(card.ipae_loss.count, 0u);
    CHECK_EQ_U(card.ipae_loss.acted, 0u);
    CHECK_EQ_U(card.ipae.service, URDOS_IPAE_SERVICE_NORMAL);
    apps_off();
}

/*
 * TERMINAL CAPABILITY without tag '84' (an LPAd only): the device does not indicate an IPAd, so the eUICC activates the
 * IPAe (SGP.32 v1.3 clause 3.8.4, page 100), and it polls.
 */
static void test_capability_without_84(void)
{
    CHECK(card_up_after_reset(CAPABILITY_LPAD_ONLY, NULL));
    CHECK(urdos_ipae_active(&card));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    run_to_success(1u, 4000u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    apps_off();
}

/*
 * Limited service: no attempt; normal service again: the attempt comes (clause 3.8.5, the Location status event). A card
 * that stops for good on a degraded answer never gets there.
 */
static void test_limited_then_normal(void)
{
    CHECK(card_up(V_ADD, V_ADD_LEN));
    rig.location_after_list = false;
    queue_envelope(ENV_LOCATION_LIMITED);
    ipae_rig_run(600u, NULL);
    CHECK_EQ_U(eim.requests, 0u);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    queue_envelope(ENV_LOCATION_NORMAL);
    run_to_success(1u, 4000u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(eim.requests, 1u);
    apps_off();
}

/* STATUS gives the IPAe no turn and counts nothing: 300 of them, no attempt; time passing, the attempt. */
static void test_status_moves_nothing(void)
{
    CHECK(card_up(V_ADD, V_ADD_LEN));
    rig.location_after_list = false;
    rig.statusless = false;
    ipae_rig_run(320u, NULL);
    CHECK(rig.statuses >= 250u);
    CHECK_EQ_U(card.ipae.attempts, 0u);
    CHECK_EQ_U(eim.requests, 0u);
    rig.statusless = true;
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    run_to_success(1u, 4000u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    apps_off();
}

/*
 * The polls go on after eCOs change the eIM Configuration Data: addEim of eim3, then deleteEim of it, each in a session of
 * its own, and a third session after them, each poll's timer started again (TS 102 223 v18.3 clause 6.4.21).
 */
static void test_polls_after_ecos(void)
{
    unsigned started;

    CHECK(card_up(V_ADD, V_ADD_LEN));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, N_GOT_ADD_EIM3, sizeof(N_GOT_ADD_EIM3));
    eim_add(N_PROVIDE_ADD_EIM3, sizeof(N_PROVIDE_ADD_EIM3), 200u, N_ACK_S1, sizeof(N_ACK_S1));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    run_to_success(1u, 6000u);
    started = rig.timer_starts[1];
    eim_add(GET_SENT, GET_SENT_LEN, 200u, N_GOT_DELETE_EIM3, sizeof(N_GOT_DELETE_EIM3));
    eim_add(N_PROVIDE_DELETE_EIM3, sizeof(N_PROVIDE_DELETE_EIM3), 200u, N_ACK_S2, sizeof(N_ACK_S2));
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    run_to_success(2u, 9000u);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    run_to_success(3u, 9000u);
    CHECK_EQ_U(card.ipae.successes, 3u);
    CHECK(rig.timer_starts[1] >= started + 1u);
    CHECK_EQ_U(eim.at, eim.count);
    CHECK_EQ_U(eim.mismatches, 0u);
    CHECK_EQ_U(census_results(), 0u);
    apps_off();
}

/*
 * Every ESipa request has a body (each is an EsipaMessageFromIpaToEim, a tagged CHOICE, SGP.32 v1.3 clause 6.3.1, page 180)
 * and nothing is sent behind a whole request; a 400 ends that attempt and the next poll comes all the same.
 */
static void test_requests_whole(void)
{
    CHECK(card_up(V_ADD, V_ADD_LEN));
    eim_add(GET_SENT, GET_SENT_LEN, 400u, NULL, 0u);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_DP, V_GOT_DP_LEN);
    eim_add(V_PROVIDE_DP, V_PROVIDE_DP_LEN, 200u, V_ACK_1, V_ACK_1_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    run_to_success(1u, 9000u);
    CHECK(card.ipae.attempts >= 2u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(eim.requests, 4u);
    CHECK_EQ_U(eim.at, eim.count);
    CHECK_EQ_U(eim.mismatches + eim.empty_bodies + eim.behind, 0u);
    CHECK_EQ_U(rig.sent_len, 0u);
    apps_off();
}

/*
 * Handshakes the card ends with a fatal alert (bad_certificate, 42: RFC 5246 clause 7.2.2), two attempts of them, then a
 * reset: the first attempt of the new card session comes as any first attempt does.
 */
static void test_poll_after_refused_tls_and_reset(void)
{
    CHECK(card_up(V_ADD, V_ADD_LEN));
    ipae_tls_standin.fail_at_step = 1u;
    ipae_tls_standin.alert = 42u;
    while (card.ipae.attempts < 2u && ipae_rig_more(6000u)) {
        ipae_rig_step();
    }
    ipae_rig_run(400u, settled);
    CHECK(card.ipae.attempts >= 2u);
    CHECK_EQ_U(card.ipae.successes, 0u);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_TLS);
    CHECK_EQ_U(eim.requests, 0u);
    CHECK(power_cycle());
    terminal_again();
    CHECK_EQ_U(run_hex(CAPABILITY_NO_IPAD), 0x9000u);
    rig.last_sw = run_hex(TEST_MAXIMAL_PROFILE);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    run_to_success(1u, 4000u);
    CHECK_EQ_U(card.ipae.successes, 1u);
    CHECK_EQ_U(eim.requests, 1u);
    apps_off();
}

/* A download trigger with neither member is answered with a code the module names (unknownPackage). */
static void test_empty_trigger(void)
{
    CHECK(card_up(V_ADD, V_ADD_LEN));
    /* A build without C23's direct download (the seam; URDOS_ESIPA_DIRECT is on in the default build). */
    card.ipae.esipa.direct_off = true;
    eim_add(GET_SENT, GET_SENT_LEN, 200u, N_GOT_TRIGGER_EMPTY, sizeof(N_GOT_TRIGGER_EMPTY));
    eim_add(V_PROVIDE_UNKNOWN, V_PROVIDE_UNKNOWN_LEN, 200u, V_EMPTY, V_EMPTY_LEN);
    eim_add(GET_SENT, GET_SENT_LEN, 200u, V_GOT_NO_PACKAGE, V_GOT_NO_PACKAGE_LEN);
    run_to_success(1u, 4000u);
    CHECK_EQ_U(eim.at, eim.count);
    CHECK_EQ_U(eim.mismatches, 0u);
    apps_off();
}

/* An eimId that is an OID and no eimFqdn: no target, and the eimId is never looked up as a host name (no DNS query). */
static void test_oid_is_no_host(void)
{
    CHECK(card_up(N_ADD_OID, sizeof(N_ADD_OID)));
    ipae_rig_run(400u, settled);
    CHECK_EQ_U(card.ipae.last.reason, URDOS_IPAE_REASON_NO_EIM);
    CHECK_EQ_U(rig.queries + rig.channels_opened + eim.requests, 0u);
    apps_off();
}

void test_negative_ipae(void);
void test_negative_ipae(void)
{
    test_wrong_packages();
    test_damaged_item();
    test_fallback_pair();
    test_no_fallback_from_one_event();
    test_dns_from_the_terminal();
    test_closed_for_one_session_only();
    test_refused_channels_switch_nothing();
    test_capability_without_84();
    test_limited_then_normal();
    test_status_moves_nothing();
    test_polls_after_ecos();
    test_requests_whole();
    test_poll_after_refused_tls_and_reset();
    test_empty_trigger();
    test_oid_is_no_host();
    printf("negative suite over the IPAe: 2 wrong-package scenarios and 13 behaviours of other eUICCs' IPAs ruled out\n");
}
