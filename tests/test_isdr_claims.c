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
 * UrdOS tests: what the ISD-R claims of itself and the defects: RspCapability bit by bit (SGP.22
 * v2.7 clause 5.7.8, page 207), the eUICCMemoryReset that ends the RSP session (SGP.32 v1.3 clause
 * 3.6, SGP.22 v2.7 clause 3.1.5), the Provisioning Profile over ppr1 (SGP.22 v2.7 clause 2.4.5.2),
 * catBusy with any profile enabled (clause 5.7.19), the memory reset's REFRESH in "UICC Reset" for
 * 'BF64' (SGP.32 v1.3 clause 5.9.5), ListNotification answered whole in pieces (clause 5.7.9).
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/es10_info.h"
#include "urdos/isdr.h"
#include "urdos/platform.h"
#include "urdos/rsp_pki.h"
#include "urdos/notify.h"
#include "notify_support.h"
#include "internal.h"

#define ISD_R "A0000005591010FFFFFFFF8900000100"
#define DECLARE_LPAD "80AA000005A903830107"
#define DECLARE_IPAD "80AA000005A903840101"
#define ICCID_2 "988802214365870931F1"

/* RspCapability whole: every position of the type, the named ones as the page has them, each claim with its reason. */
static void test_rsp_capability(void)
{
    static const struct {
        unsigned bit;
        bool claimed; /* on this build, with a free slot and an LPAd declared */
    } named[] = {
        { 0u, true },   /* additionalProfile: a free slot */
        { 1u, true },   /* crlSupport: LoadCRL built (core/src/rsp_session.c), to an LPAd alone */
        { 2u, false },  /* rpmSupport: "SHALL be set to '0'" in this type */
        { 3u, true },   /* testProfileSupport */
        { 4u, true },   /* deviceInfoExtensibilitySupport */
        { 5u, true },   /* serviceSpecificDataSupport */
        { 19u, false }, /* osUpdateSupport: a card with a firmware region alone (A92; tests/test_osupdate.c); this one has none */
        { 26u, false }, /* iotSpecificMetadataSupport: SGP.32 v1.3 clause 5.9.2 "SHALL be set to '0'" */
        { 27u, false }, /* mslCheckSupport: the check is the installer's, not wired */
        { 28u, false }, /* rspServerTestProfileAllowlistCheckSupport: the same */
    };
    static const unsigned table[] = {
#define T(name, bit) (bit),
        URDOS_ES10_RSP_CAPABILITIES(T)
#undef T
    };
    uint32_t claimed;
    uint32_t want = 0u;
    size_t i;

    CHECK_EQ_U(sizeof(table) / sizeof(table[0]), sizeof(named) / sizeof(named[0]));
    for (i = 0u; i < sizeof(named) / sizeof(named[0]); i++) {
        CHECK_EQ_U(table[i], named[i].bit);
        if (named[i].claimed) {
            want |= 1u << named[i].bit;
        }
    }
    CHECK_EQ_U(URDOS_ES10_RSP_CAPABILITY_BITS, 29u);
    /* The tests' platform has its slots taken: additionalProfile clear there; one slot freed, set. */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    claimed = urdos_isdr_rsp_capability(&card);
    CHECK_EQ_U(claimed, want & ~1u);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_drop(card.platform, TEST_SLOT_SECOND), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK_EQ_U(urdos_isdr_rsp_capability(&card), want);
    /* No reserved position is ever set. */
    for (i = 0u; i < URDOS_ES10_RSP_CAPABILITY_BITS; i++) {
        if ((i >= 6u && i <= 18u) || (i >= 20u && i <= 25u)) {
            CHECK((urdos_isdr_rsp_capability(&card) & (1u << i)) == 0u);
        }
    }
    /* An IPAd is never told crlSupport, LoadCRL or not (SGP.32 v1.3 clause 2.7.2). */
    CHECK_EQ_U(run_hex(DECLARE_IPAD), 0x9000u);
    CHECK((urdos_isdr_rsp_capability(&card) & 2u) == 0u);
}

/* A memory reset during an RSP session ends it: the next function of the session answers as with no session. */
static void test_reset_ends_session(void)
{
    static const char *const resets[] = { "80E2910007BF34048202" "0780", "80E2910007BF64048202" "0780" };
    size_t i;

    for (i = 0u; i < 2u; i++) {
        fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
        CHECK_EQ_U(run_hex(i == 0u ? DECLARE_LPAD : "80AA000008A906830107840101"), 0x9000u);
        CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
        CHECK_EQ_U(run_hex("80E2910003BF2E00"), 0x6115u);
        CHECK(card.isdr.session.state == URDOS_RSP_CHALLENGED);
        /* resetDefaultSmdpAddress alone ('82 02 05 20'): nothing to delete, yet successfully processed. */
        CHECK((run_hex(i == 0u ? "80E2910007BF340482020520" : "80E2910007BF640482020520") & 0xFF00u) == 0x6100u);
        CHECK(card.isdr.session.state == URDOS_RSP_IDLE);
    }
    /* A refused reset (catBusy) leaves the session. */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("80E2910003BF2E00"), 0x6115u);
    card.proactive.state = URDOS_PROACTIVE_PENDING;
    CHECK((run_hex(resets[0]) & 0xFF00u) == 0x6100u);
    card.proactive.state = URDOS_PROACTIVE_IDLE;
    CHECK(card.isdr.session.state == URDOS_RSP_CHALLENGED);
}

/* A Provisioning Profile is enabled over the enabled profile's ppr1, which disables it implicitly (clause 2.4.5.2). */
static void test_provisioning(void)
{
    uint8_t iccid[URDOS_PROFILE_ICCID_LEN];
    uint8_t first[URDOS_PROFILE_ICCID_LEN];
    urdos_profile_about about;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK(urdos_platform_profile_about(card.platform, 0u, &about));
    memcpy(first, about.iccid, sizeof(first));
    CHECK_EQ_U(hex_bytes(ICCID_2, iccid, sizeof(iccid)), sizeof(iccid));
    test_work_begins();
    /* The enabled one operational with ppr1 ('40' as the mask of PprIds bit 1); the other a Provisioning Profile (1). */
    CHECK_EQ_U(urdos_platform_profile_describe(card.platform, 0u, first, 2u, (uint8_t)(1u << 1)), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_profile_describe(card.platform, TEST_SLOT_SECOND, iccid, 1u, 0u), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("80E2910014BF3111A00C5A0A" ICCID_2 "810100"), 0x6106u);
    CHECK(run_hex("00C0000006") == 0x9000u && data_is("BF3103800100"));
    CHECK(urdos_platform_profile_about(card.platform, TEST_SLOT_SECOND, &about) && about.state == (uint8_t)URDOS_PROFILE_ENABLED);
    /* An operational target is still held to ppr1. */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_describe(card.platform, 0u, first, 2u, (uint8_t)(1u << 1)), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("80E2910014BF3111A00C5A0A" ICCID_2 "810100"), 0x6106u);
    CHECK(run_hex("00C0000006") == 0x9000u && data_is("BF3103800103"));
}

/* 'BF64' that deletes the enabled profile: REFRESH "UICC Reset" though the terminal offers "eUICC Profile State Change". */
static void test_reset_refresh_mode(void)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK_EQ_U(run_hex("80AA000008A906830107840101"), 0x9000u);
    CHECK_EQ_U(run_hex("8010000022" "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" "20"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("80E2910007BF6404820207 80"), 0x6106u);
    CHECK_EQ_U(run_hex("00C0000006"), 0x910Bu);
    CHECK(data_is("BF6403800100"));
    CHECK(run_hex("801200000B") == 0x9000u && out_len == 13u && out[5] == 0x01u && out[6] == 0x04u);
}

/*
 * ListNotification whole (clause 5.7.9): profile A's enable notifications made until the list is longer than a small
 * output; the output is then refused, never a shorter list, and the ISD-R hands it out in pieces (made_again); the same
 * list fits a large output whole, every record in it.
 */
static void test_list_whole(void)
{
    static const uint8_t request[] = { 0xBFu, 0x28u, 0x00u };
    uint8_t scratch[1024];
    uint8_t small[96];
    uint8_t large[2048];
    urdos_der_out w;
    size_t len = 0u;
    unsigned made = 0u;
    unsigned i;

    CHECK(ns_fresh_with_profiles(true, NS_ROOM) && ns_begin());
    for (i = 0u; i < 4u; i++) {
        CHECK_EQ_U(urdos_notify_generate(&ns_platform, 0u, URDOS_ES10_EVENT_ENABLE, scratch, sizeof(scratch), ns_blind, NULL, &made), URDOS_NOTIFY_OK);
    }
    CHECK(ns_commit());
    urdos_der_out_begin(&w, small, sizeof(small));
    CHECK_EQ_U(urdos_notify_list_function(&ns_platform, request, sizeof(request), &w), URDOS_SW_OK);
    CHECK(urdos_der_out_data(&w, &len) == NULL);
    urdos_der_out_begin(&w, large, sizeof(large));
    CHECK_EQ_U(urdos_notify_list_function(&ns_platform, request, sizeof(request), &w), URDOS_SW_OK);
    CHECK(urdos_der_out_data(&w, &len) != NULL && len > sizeof(small));
    {
        urdos_der_out count;

        urdos_der_out_count(&count);
        CHECK_EQ_U(urdos_notify_list_function(&ns_platform, request, sizeof(request), &count), URDOS_SW_OK);
        CHECK_EQ_U(urdos_der_out_length(&count), len);
    }
}

/*
 * urdos_isdr_v3_peer is urdos_rsp_peer_v3, a peer that has shown in this RSP session it is a version
 * 3 server; the v3.1 rules then wake. GetProfilesInfo with a tag list of v3.1's Profile Size ('9F25',
 * SGP.22 v3.1 clause 5.7.15) beside the ICCID: a v2 peer's is incorrectInputValues, a v3 peer's is
 * answered without the tag. Outside a session, or before AuthenticateServer, every peer is v2.
 */
/* GetProfilesInfo with the ICCID and v3.1's Profile Size in its tag list: the answer's length (after '61 xx' and GET RESPONSE). */
static size_t profiles_answer(void)
{
    char get_response[16];
    unsigned sw = run_hex("80E29100" "08" "BF2D055C035A9F25");

    CHECK_EQ_U(sw & 0xFF00u, 0x6100u);
    (void)snprintf(get_response, sizeof(get_response), "00C00000%02X", sw & 0xFFu);
    CHECK_EQ_U(run_hex(get_response), 0x9000u);
    CHECK(out_len >= 4u && out[0] == 0xBFu && out[1] == 0x2Du);
    return out_len;
}

static void test_v3_peer(void)
{
    size_t v2_len;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK(!urdos_isdr_v3_peer(&card));
    v2_len = profiles_answer();
    /* incorrectInputValues: 'BF2D' with its error alone. */
    CHECK(v2_len < 12u);
    /* A session whose server showed version 3 (core/src/rsp_session.c sets these at AuthenticateServer). */
    card.isdr.session.state = (uint8_t)URDOS_RSP_AUTHENTICATED;
    card.isdr.session.v3.on = true;
    CHECK(urdos_isdr_v3_peer(&card));
    /* The profiles listed with their ICCIDs ('5A' '0A' each), Profile Size left out. */
    CHECK(profiles_answer() > v2_len + 12u);
    /* Shown, but the session not authenticated yet, or no version 3: a v2 peer. */
    card.isdr.session.state = (uint8_t)URDOS_RSP_CHALLENGED;
    CHECK(!urdos_isdr_v3_peer(&card));
    card.isdr.session.state = (uint8_t)URDOS_RSP_AUTHENTICATED;
    card.isdr.session.v3.on = false;
    CHECK(!urdos_isdr_v3_peer(&card));
    CHECK_EQ_U(profiles_answer(), v2_len);
    card.isdr.session.state = (uint8_t)URDOS_RSP_IDLE;
}

void test_isdr_claims(void);
void test_isdr_claims(void)
{
    test_list_whole();
    test_rsp_capability();
    test_reset_ends_session();
    test_provisioning();
    test_reset_refresh_mode();
    test_v3_peer();
}
