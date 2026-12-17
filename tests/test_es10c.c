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
 * UrdOS tests: the ES10c state functions on the card. EnableProfile, DisableProfile and DeleteProfile (SGP.22 v2.7
 * clauses 5.7.16 to 5.7.18) through STORE DATA on the ISD-R, in both forms (Case 4 with a response, the alternative
 * Case 3 command with P1 '90'), on a logical channel and on the basic one; what a change of the enabled profile does to
 * the channels, the PINs and the file system (clauses 3.2.1, 5.7.16, 5.7.17); the test profile's rule; a commit that
 * does not hold; the power cut at every flash operation of a switch.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/es10_info.h"
#include "urdos/es10_profile.h"
#include "urdos/metadata.h"
#include "urdos/notify.h"
#include "notify_support.h"
#include "urdos/platform.h"

#define ISD_R "A0000005591010FFFFFFFF8900000100"
#define USIM "A0000000871002FF49FF0589"
/* TERMINAL CAPABILITY with an LPAd: tag '83', LUId, LPDd and LDSd (SGP.22 v2.7 clause 3.4.2). */
#define DECLARE_LPAD "80AA000005A903830107"
#define ICCID_1 TEST_ICCID
#define ICCID_2 TEST_ICCID_SECOND
#define ICCID_NONE "98880221436587099 1F9"
/* The ISD-P AIDs of slots 0 and 2: '00 00 10' and the slot's number added. */
#define AID_1 "A0000005591010FFFFFFFF8900001000"
#define AID_2 "A0000005591010FFFFFFFF8900001200"
#define AID_DEFAULT "A0000005591010FFFFFFFF8900001100"

/* The requests (clauses 5.7.16 to 5.7.18): profileIdentifier [0], refreshFlag [1]; DeleteProfileRequest is the CHOICE alone. */
#define ENABLE(iccid, refresh) "14" "BF3111" "A00C" "5A0A" iccid "8101" refresh
#define ENABLE_AID(aid) "1A" "BF3117" "A012" "4F10" aid "810100"
#define DISABLE(iccid, refresh) "14" "BF3211" "A00C" "5A0A" iccid "8101" refresh
#define DELETE(iccid) "0F" "BF330C" "5A0A" iccid
#define DELETE_AID(aid) "15" "BF3312" "4F10" aid
/* Each response is 'BF3x 03 80 01 <result>': six octets. */
#define ANSWER 0x6106u

/* GetProfilesInfo with no tag list: ICCID, AID, state and class of each profile (clause 5.7.15's default set). */
#define INFO(iccid, aid, state) "E325" "5A0A" iccid "4F10" aid "9F7001" state "950102"

static bool pins_clear(void)
{
    static const uint8_t zero[sizeof(card.pin_verified)];

    return memcmp(card.pin_verified, zero, sizeof(zero)) == 0;
}

static uint8_t state_of(uint16_t slot)
{
    urdos_profile_about about;

    return urdos_platform_profile_about(test_card_platform(), slot, &about) ? about.state : 0u;
}

static bool resume_on(uint16_t slot)
{
    urdos_profile_about about;

    return urdos_platform_profile_about(test_card_platform(), slot, &about) && about.resume;
}

/* A profile's class and rules written to the registry, as a profile's metadata would give them. */
static void describe(uint16_t slot, const char *iccid_hex, uint8_t profile_class, uint8_t ppr)
{
    uint8_t iccid[URDOS_PROFILE_ICCID_LEN];

    CHECK_EQ_U(hex_bytes(iccid_hex, iccid, sizeof(iccid)), sizeof(iccid));
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_describe(test_card_platform(), slot, iccid, profile_class, ppr), URDOS_PLATFORM_OK);
    test_work_ends();
}

/* The card with two profiles, an LPAd declared, the ISD-R on channel 1, the USIM on channel 2, the image's key reference '0B' verified. */
static void two_profiles(void)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK(card.platform != NULL);
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    /* A TERMINAL PROFILE (TS 102 221 v18.4 clause 11.2.1): what the switch has the terminal send again. */
    CHECK_EQ_U(run_hex("8010000004" "FFFFFFFF"), 0x9000u);
    CHECK(card.terminal.profile_received);
    CHECK_EQ_U(run_hex("0020000B08" "3636363636363636"), 0x9000u);
    CHECK(!pins_clear());
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK(data_is("01"));
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK(data_is("02"));
    CHECK_EQ_U(run_hex("01A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("02A4040C0C" USIM), 0x9000u);
}

static bool answered(const char *get_response, const char *data)
{
    return run_hex(get_response) == 0x9000u && data_is(data);
}

/* Both profiles listed on channel 1, with these states ("00" disabled, "01" enabled): two ProfileInfo of 39 octets, 'BF2D 50', 83 in all. */
#define listed(first_state, second_state)                     \
    (run_hex("81E2910003BF2D00") == 0x6153u &&                \
     answered("01C0000053", "BF2D50" "A04E" INFO(ICCID_1, AID_1, first_state) INFO(ICCID_2, AID_2, second_state)))

/* On channel 1, the switch: the USIM's channel closed, the PINs reset, the basic channel at the new profile's MF. */
static void test_switch_on_a_channel(void)
{
    two_profiles();
    CHECK(listed("01", "00"));
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800100"));
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(state_of(TEST_SLOT_SECOND), URDOS_PROFILE_ENABLED);
    CHECK(card.profile != NULL && card.profile->open && card.profile->slot == TEST_SLOT_SECOND);
    /* "Close all logical channels which still have an application of the currently enabled Profile selected." */
    CHECK_EQ_U(run_hex("02A4000C023F00"), 0x6881u);
    /* "the eUICC SHALL reset the PIN status". */
    CHECK(pins_clear());
    /* "implicitly select the MF on the basic logical channel": the second profile's, which has no USIM and has its EF.ICCID. */
    CHECK_EQ_U(run_hex("00A4040C0C" USIM), 0x6A82u);
    CHECK_EQ_U(run_hex("00A4000C022FE2"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C023F00"), 0x9000u);
    /* The ISD-R's channel stays, with the ISD-R; what the terminal declared stays: no new card session. */
    CHECK(listed("00", "01"));
    CHECK_EQ_U(run_hex("81E2910006BF3E035C015A"), 0x6115u);
    CHECK(card.terminal.has_sgp22 && !card.terminal.profile_received);
    /* No ISD-R on the basic channel: STORE DATA there is no command. */
    CHECK_EQ_U(run_hex("80E2910003BF2D00"), 0x6D00u);
    /* After a reset the second profile is the card's still. */
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex("00A4040C0C" USIM), 0x6A82u);
    CHECK_EQ_U(run_hex("00A4000C022FE2"), 0x9000u);
    /* And back, by its ISD-P AID: the first profile's USIM is there again. */
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("80E29100" ENABLE_AID(AID_1)), ANSWER);
    CHECK(answered("00C0000006", "BF3103800100"));
    CHECK_EQ_U(run_hex("00A4040C0C" USIM), 0x9000u);
}

/* On the basic channel: the response waits for GET RESPONSE there, and the ISD-R is no longer selected on it. */
static void test_switch_on_the_basic_channel(void)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("80E29100" ENABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("00C0000006", "BF3103800100"));
    CHECK_EQ_U(run_hex("80E2910003BF2D00"), 0x6D00u);
    CHECK_EQ_U(run_hex("00A4040C0C" USIM), 0x6A82u);
    /* Disabled with no profile to come back to: the card is on its default file system, an MF and nothing else. */
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("80E29100" DISABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("00C0000006", "BF3203800100"));
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(state_of(TEST_SLOT_SECOND), URDOS_PROFILE_DISABLED);
    CHECK(card.profile->slot == 1u);
    CHECK_EQ_U(run_hex("00A4000C023F00"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C022FE2"), 0x6A82u);
    /* Its MF is shareable: a channel opens from the basic one, as a terminal opens one for the ISD-R (TS 102 221 v18.4 clause 8.7). */
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK(data_is("01"));
    /* With no profile enabled the 'E1' of the File Control Information has one octet of bits, '00': 38 octets, not 39. */
    CHECK_EQ_U(run_hex("01A4040010" ISD_R), 0x6126u);
    CHECK_EQ_U(run_hex("00A4000C023F00"), 0x9000u);
    /* Random numbers still: the seed is the platform's. */
    CHECK_EQ_U(run_hex("0084000008"), 0x9000u);
}

/* Each refusal of each function, and with them nothing changed. */
static void test_refusals(void)
{
    two_profiles();
    /* Not found: an ICCID the card has not, the default file system's slot by its AID. */
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_NONE, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800101"));
    CHECK_EQ_U(run_hex("81E29100" ENABLE_AID(AID_DEFAULT)), ANSWER);
    CHECK(answered("01C0000006", "BF3103800101"));
    CHECK_EQ_U(run_hex("81E29100" DISABLE(ICCID_NONE, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3203800101"));
    CHECK_EQ_U(run_hex("81E29100" DELETE_AID(AID_DEFAULT)), ANSWER);
    CHECK(answered("01C0000006", "BF3303800101"));
    /* Not in the state the function needs. */
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_1, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800102"));
    CHECK_EQ_U(run_hex("81E29100" DISABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3203800102"));
    CHECK_EQ_U(run_hex("81E29100" DELETE(ICCID_1)), ANSWER);
    CHECK(answered("01C0000006", "BF3303800102"));
    /* A proactive session the device did not end: catBusy, which clause 5.7.16 allows. DeleteProfile has no such result. */
    card.proactive.state = URDOS_PROACTIVE_PENDING;
    /* With the session marked open and a TERMINAL PROFILE, GET RESPONSE ends in '91 xx' (TS 102 221 v18.4 clause 7.4.2.1): the data counts here. */
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), ANSWER);
    (void)run_hex("01C0000006");
    CHECK(data_is("BF3103800105"));
    CHECK_EQ_U(run_hex("81E29100" DISABLE(ICCID_1, "00")), ANSWER);
    (void)run_hex("01C0000006");
    CHECK(data_is("BF3203800105"));
    /* The same with refreshFlag set: SGP.33-1 v1.2 options O_E_CATBUSY_EN_DIS_REFRESH and _NOREFRESH both Y. */
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "FF")), ANSWER);
    (void)run_hex("01C0000006");
    CHECK(data_is("BF3103800105"));
    CHECK_EQ_U(run_hex("81E29100" DISABLE(ICCID_1, "FF")), ANSWER);
    (void)run_hex("01C0000006");
    CHECK(data_is("BF3203800105"));
    card.proactive.state = URDOS_PROACTIVE_IDLE;
    /* The rules: PPR1 forbids disabling the enabled profile, PPR2 deleting the other. */
    describe(0u, ICCID_1, 2u, URDOS_ES10_BIT(URDOS_ES10_PPR1));
    describe(TEST_SLOT_SECOND, ICCID_2, 2u, URDOS_ES10_BIT(URDOS_ES10_PPR2));
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800103"));
    CHECK_EQ_U(run_hex("81E29100" DISABLE(ICCID_1, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3203800103"));
    CHECK_EQ_U(run_hex("81E29100" DELETE(ICCID_2)), ANSWER);
    CHECK(answered("01C0000006", "BF3303800103"));
    /* A profile that is being installed is none yet: not found by any of the three. */
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_set_state(test_card_platform(), TEST_SLOT_SECOND, URDOS_PROFILE_INSTALLING), URDOS_PLATFORM_OK);
    test_work_ends();
    describe(TEST_SLOT_SECOND, ICCID_2, 2u, 0u);
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800101"));
    CHECK_EQ_U(run_hex("81E29100" DISABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3203800101"));
    CHECK_EQ_U(run_hex("81E29100" DELETE_AID(AID_2)), ANSWER);
    CHECK(answered("01C0000006", "BF3303800101"));
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_set_state(test_card_platform(), TEST_SLOT_SECOND, URDOS_PROFILE_DISABLED), URDOS_PLATFORM_OK);
    test_work_ends();
    /* What is not an EnableProfileRequest is '6A 80'. */
    CHECK_EQ_U(run_hex("81E2910008BF3105A0035A0100"), 0x6A80u);
    /* None of it changed a thing: the channels, the PINs, the states. */
    CHECK_EQ_U(run_hex("02A4000C026F07"), 0x9000u);
    CHECK(!pins_clear());
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(state_of(TEST_SLOT_SECOND), URDOS_PROFILE_DISABLED);
}

/* The test profile's rule (clauses 5.7.16, 5.7.17; clause 3.2.1 step 5). */
static void test_test_profiles(void)
{
    two_profiles();
    describe(TEST_SLOT_SECOND, ICCID_2, 0u, 0u);
    /* A test profile as the target: the enabled profile's rules are not asked. */
    describe(0u, ICCID_1, 2u, URDOS_ES10_BIT(URDOS_ES10_PPR1));
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800100"));
    /* The operational profile that gave way is the one to come back to. */
    CHECK(resume_on(0u) && !resume_on(TEST_SLOT_SECOND));
    /* A test profile enabled is disabled whatever its rules say; the operational one comes back with it. */
    describe(TEST_SLOT_SECOND, ICCID_2, 0u, URDOS_ES10_BIT(URDOS_ES10_PPR1));
    CHECK_EQ_U(run_hex("81E29100" DISABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3203800100"));
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(state_of(TEST_SLOT_SECOND), URDOS_PROFILE_DISABLED);
    CHECK(card.profile->slot == 0u && !resume_on(0u));
    CHECK_EQ_U(run_hex("00A4040C0C" USIM), 0x9000u);
    /*
     * Again, and the operational profile is enabled straight from the test profile: allowed, it is the one before. But
     * not while the test profile has PPR1: clause 3.2.1 step 4 asks the rules of the enabled profile, whatever its class,
     * for any target that is not a test profile.
     */
    describe(0u, ICCID_1, 2u, 0u);
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800100"));
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_1, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800103"));
    describe(TEST_SLOT_SECOND, ICCID_2, 0u, 0u);
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_1, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800100"));
    CHECK(!resume_on(0u) && card.profile->slot == 0u);
    /* With the test profile enabled from no profile at all, there is no operational profile before it: wrongProfileReenabling. */
    CHECK_EQ_U(run_hex("81E29100" DISABLE(ICCID_1, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3203800100"));
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800100"));
    CHECK(!resume_on(0u));
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_1, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800104"));
    CHECK_EQ_U(state_of(TEST_SLOT_SECOND), URDOS_PROFILE_ENABLED);
    /* The mark goes with a deleted profile: enabled from the operational one, which is then deleted, the test profile gives way to none. */
    CHECK_EQ_U(run_hex("81E29100" DISABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3203800100"));
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_1, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800100"));
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800100"));
    CHECK(resume_on(0u));
    CHECK_EQ_U(run_hex("81E29100" DELETE(ICCID_1)), ANSWER);
    CHECK(answered("01C0000006", "BF3303800100"));
    CHECK_EQ_U(run_hex("81E29100" DISABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3203800100"));
    CHECK(card.profile->slot == 1u);
}

/* The alternative Case 3 command (P1 '90'): a status and no response data, on every path. */
static void test_case3(void)
{
    two_profiles();
    CHECK_EQ_U(run_hex("81E29000" ENABLE(ICCID_NONE, "00")), 0x6A82u);
    CHECK_EQ_U(out_len, 2u);
    CHECK_EQ_U(run_hex("81E29000" ENABLE(ICCID_1, "00")), 0x6985u);
    CHECK_EQ_U(run_hex("81E29000" DELETE(ICCID_1)), 0x6985u);
    CHECK_EQ_U(run_hex("81E29000" DISABLE(ICCID_2, "00")), 0x6985u);
    card.proactive.state = URDOS_PROACTIVE_PENDING;
    CHECK_EQ_U(run_hex("81E29000" ENABLE(ICCID_2, "00")), 0x9300u);
    card.proactive.state = URDOS_PROACTIVE_IDLE;
    CHECK_EQ_U(run_hex("81E29000" ENABLE(ICCID_2, "00")), 0x9000u);
    CHECK_EQ_U(out_len, 2u);
    CHECK_EQ_U(state_of(TEST_SLOT_SECOND), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(run_hex("02A4000C023F00"), 0x6881u);
    CHECK_EQ_U(run_hex("81E29000" DELETE_AID(AID_1)), 0x9000u);
    CHECK_EQ_U(out_len, 2u);
    CHECK_EQ_U(state_of(0u), 0u);
    /* Another function in that form: P1 is wrong for it. */
    CHECK_EQ_U(run_hex("81E2900003BF2D00"), 0x6A86u);
    /* eUICCMemoryReset has no such form (clause 5.7.19), built or not. */
    CHECK_EQ_U(run_hex("81E2900006BF3403820100"), 0x6A86u);
}

/*
 * The switch on the channel where the ISD-R was selected, with no other channel between: the card's live selection of
 * that channel is the one that counts, and the ISD-R is still selected there after it.
 */
static void test_switch_where_the_isdr_was_just_selected(void)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800100"));
    CHECK(listed("00", "01"));
}

/* DeleteProfile: the profile's pages wiped and free, its record gone, the same after a reset. */
static void test_delete(void)
{
    uint16_t before;

    two_profiles();
    before = urdos_platform_free_pages(test_card_platform());
    CHECK_EQ_U(run_hex("81E29100" DELETE(ICCID_2)), ANSWER);
    CHECK(answered("01C0000006", "BF3303800100"));
    CHECK(urdos_platform_free_pages(test_card_platform()) > before);
    CHECK_EQ_U(run_hex("81E2910003BF2D00"), 0x612Cu);
    CHECK(answered("01C000002C", "BF2D29" "A027" INFO(ICCID_1, AID_1, "01")));
    CHECK(power_cycle());
    CHECK_EQ_U(state_of(TEST_SLOT_SECOND), 0u);
    CHECK_EQ_U(run_hex("00A4040C0C" USIM), 0x9000u);
    CHECK(urdos_platform_free_pages(test_card_platform()) > before);
}

/* A commit that does not hold: the switch did not happen, and the card stays where it was, its channels and PINs too. */
static void test_commit_that_does_not_hold(void)
{
    two_profiles();
    card_flash.ops = 0;
    card_flash.cut_at = 1u;
    card_flash.style = CUT_ALL;
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), 0x6400u);
    card_flash.cut_at = 0u;
    CHECK(!card.switch_due && card.profile->slot == 0u && card.profile->open);
    CHECK((card.channels_open & 0x06u) == 0x06u && !pins_clear());
    CHECK(card.channels[2].adf != URDOS_NODE_NONE);
    CHECK(power_cycle());
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(state_of(TEST_SLOT_SECOND), URDOS_PROFILE_DISABLED);
}

/* The power cut at every flash operation of an EnableProfile: after it one of the two is the card's, never both, never neither. */
static void test_power_cut(void)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned long total;
    unsigned long cut;
    unsigned before = 0u;
    unsigned after = 0u;
    unsigned style;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    card_flash.ops = 0;
    CHECK_EQ_U(run_hex("80E29100" ENABLE(ICCID_2, "00")), ANSWER);
    total = card_flash.ops;
    CHECK(total >= 1u);
    for (cut = 1u; cut <= total * 3u; cut++) {
        bool first;
        bool second;

        style = (unsigned)((cut - 1u) / total);

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle() || run_hex(DECLARE_LPAD) != 0x9000u || run_hex("00A4040010" ISD_R) != 0x6127u) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[style];
        card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
        (void)run_hex("80E29100" ENABLE(ICCID_2, "00"));
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        first = state_of(0u) == URDOS_PROFILE_ENABLED && state_of(TEST_SLOT_SECOND) == URDOS_PROFILE_DISABLED;
        second = state_of(TEST_SLOT_SECOND) == URDOS_PROFILE_ENABLED && state_of(0u) == URDOS_PROFILE_DISABLED;
        if (first == second || card.profile->slot != (first ? 0u : TEST_SLOT_SECOND) ||
            run_hex("00A4040C0C" USIM) != (first ? 0x9000u : 0x6A82u)) {
            CHECK(false);
            printf("  EnableProfile cut at operation %lu: neither the one profile nor the other is the card's\n", cut);
            return;
        }
        before += first ? 1u : 0u;
        after += second ? 1u : 0u;
        CHECK(!card_flash.violation);
    }
    CHECK(before > 0u && after > 0u);
    CHECK_EQ_U(before + after, total * 3u);
    printf("EnableProfile, the power cut at each of its %lu flash operations in 3 styles: %u times the profile before, %u times the target\n", total,
           before, after);
}

/* ---- the refresh flag (clauses 5.7.16, 5.7.17; TS 102 223 v18.3 clause 6.4.7) ---- */

static bool marked_as(uint16_t off, uint16_t on)
{
    uint16_t o = 0u;
    uint16_t n = 0u;
    bool any = urdos_platform_marked(test_card_platform(), &o, &n);

    return (off == URDOS_SLOT_NONE && on == URDOS_SLOT_NONE) ? !any : (any && o == off && n == on);
}

/* FETCH: the REFRESH the ISD-R issued, 'D0 09 81 03 <number> 01 <mode> 82 02 81 82'; its number, or 0. */
static uint8_t fetched_refresh(uint8_t mode)
{
    if (run_hex("801200000B") != 0x9000u || out_len != 13u || out[0] != 0xD0u || out[1] != 0x09u || out[2] != 0x81u || out[3] != 0x03u ||
        out[5] != 0x01u || out[6] != mode || out[7] != 0x82u || out[9] != 0x81u || out[10] != 0x82u) {
        return 0u;
    }
    return out[4];
}

/* TERMINAL RESPONSE to it with one general result (clause 6.8): command details, device identities, result. */
static unsigned terminal_response(uint8_t number, uint8_t mode, uint8_t general)
{
    char text[64];

    (void)snprintf(text, sizeof(text), "801400000C 8103%02X01%02X 82028281 8301%02X", number, mode, general);
    return run_hex(text);
}

/*
 * A TERMINAL PROFILE of 34 octets that offers REFRESH (byte 3 b8) and its "eUICC Profile State Change" mode (byte 34
 * b6); with `with_mode` false it stops at byte 33.
 */
static void profile_with_refresh(bool with_mode)
{
    CHECK_EQ_U(run_hex(with_mode ? "8010000022" "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" "20"
                                 : "8010000021" "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
               0x9000u);
}

/* "eUICC Profile State Change": marked, REFRESH '09', the TERMINAL RESPONSE OK; then the card is in the target, afresh. */
static void test_refresh_profile_state_change(void)
{
    uint8_t number;

    two_profiles();
    profile_with_refresh(true);
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "FF")), ANSWER);
    /* Clause 5.7.2: "'91 XX' if a proactive command (e.g., REFRESH) is pending". */
    CHECK_EQ_U(run_hex("01C0000006"), 0x910Bu);
    CHECK(data_is("BF3103800100"));
    CHECK(marked_as(0u, TEST_SLOT_SECOND));
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(state_of(TEST_SLOT_SECOND), URDOS_PROFILE_DISABLED);
    /*
     * While it waits: the state functions are refused '69 85' (clause 5.7.2 allows it); the list asking for the state
     * too (no tag list) is refused '69 85' (clause 5.7.15, page 216), one asking for the ICCID alone is answered.
     */
    CHECK_EQ_U(run_hex("81E29100" DISABLE(ICCID_1, "00")), 0x6985u);
    CHECK_EQ_U(run_hex("81E29100" DELETE(ICCID_2)), 0x6985u);
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), 0x6985u);
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "FF")), 0x6985u);
    CHECK_EQ_U(run_hex("81E2910003BF2D00"), 0x6985u);
    CHECK_EQ_U(run_hex("81E2910006BF2D035C015A"), 0x6121u);
    /* '91 0B': the REFRESH still waits for its FETCH. */
    CHECK_EQ_U(run_hex("01C0000021"), 0x910Bu);
    CHECK(data_is("BF2D1E" "A01C" "E30C" "5A0A" ICCID_1 "E30C" "5A0A" ICCID_2));
    number = fetched_refresh(URDOS_REFRESH_PROFILE_STATE_CHANGE);
    CHECK(number != 0u);
    CHECK_EQ_U(terminal_response(number, URDOS_REFRESH_PROFILE_STATE_CHANGE, 0x00u), 0x9000u);
    CHECK(marked_as(URDOS_SLOT_NONE, URDOS_SLOT_NONE));
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(state_of(TEST_SLOT_SECOND), URDOS_PROFILE_ENABLED);
    CHECK(card.profile->slot == TEST_SLOT_SECOND);
    /* "closes all logical channels except channel 0 ..., resets the UICC to the 'default state after UICC activation and ATR' ... resets the PIN status". */
    CHECK_EQ_U(card.channels_open, 1u);
    CHECK(pins_clear() && !card.terminal.profile_received && !card.terminal.has_sgp22);
    CHECK_EQ_U(run_hex("01A4000C023F00"), 0x6881u);
    CHECK_EQ_U(run_hex("00A4040C0C" USIM), 0x6A82u);
    /* The device's activation again, and the ISD-R lists the new state. */
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4040010" ISD_R), 0x6127u);
    CHECK(listed("00", "01"));
    /* And back with DisableProfile and the flag: the default file system, no profile enabled. */
    profile_with_refresh(true);
    CHECK_EQ_U(run_hex("81E29100" DISABLE(ICCID_2, "FF")), ANSWER);
    CHECK_EQ_U(run_hex("01C0000006"), 0x910Bu);
    CHECK(data_is("BF3203800100"));
    CHECK(marked_as(TEST_SLOT_SECOND, URDOS_SLOT_NONE));
    number = fetched_refresh(URDOS_REFRESH_PROFILE_STATE_CHANGE);
    CHECK_EQ_U(terminal_response(number, URDOS_REFRESH_PROFILE_STATE_CHANGE, 0x00u), 0x9000u);
    CHECK(card.profile->slot == 1u && marked_as(URDOS_SLOT_NONE, URDOS_SLOT_NONE));
}

/* A TERMINAL RESPONSE with a temporary or a permanent problem: no change, and the marks go so that the device can ask again. */
static void test_refresh_refused(void)
{
    static const uint8_t problems[] = { 0x20u, 0x30u };
    unsigned i;

    for (i = 0u; i < sizeof(problems); i++) {
        uint8_t number;

        two_profiles();
        profile_with_refresh(true);
        CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "FF")), ANSWER);
        CHECK_EQ_U(run_hex("01C0000006"), 0x910Bu);
        number = fetched_refresh(URDOS_REFRESH_PROFILE_STATE_CHANGE);
        CHECK(number != 0u);
        CHECK_EQ_U(terminal_response(number, URDOS_REFRESH_PROFILE_STATE_CHANGE, problems[i]), 0x9000u);
        CHECK(marked_as(URDOS_SLOT_NONE, URDOS_SLOT_NONE));
        CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
        CHECK_EQ_U(state_of(TEST_SLOT_SECOND), URDOS_PROFILE_DISABLED);
        CHECK(card.profile->slot == 0u && (card.channels_open & 0x06u) == 0x06u && !pins_clear() && card.terminal.profile_received);
        CHECK_EQ_U(run_hex("02A4000C026F07"), 0x9000u);
        /* Asked again, without the flag this time: carried out at once. */
        CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), ANSWER);
        CHECK(answered("01C0000006", "BF3103800100"));
        CHECK(card.profile->slot == TEST_SLOT_SECOND);
    }
}

/*
 * "UICC Reset" where the terminal offers no "eUICC Profile State Change", and no REFRESH at all without a TERMINAL
 * PROFILE: the reset carries the marks out ("or upon reset of the eUICC"), warm or by power.
 */
static void test_refresh_at_the_reset(void)
{
    two_profiles();
    profile_with_refresh(false);
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "FF")), ANSWER);
    CHECK_EQ_U(run_hex("01C0000006"), 0x910Bu);
    CHECK(fetched_refresh(URDOS_REFRESH_UICC_RESET) != 0u);
    /* The terminal sends no TERMINAL RESPONSE for this mode: it resets, which is the TERMINAL RESPONSE (clause 6.4.7). */
    urdos_card_reset(&card);
    CHECK(marked_as(URDOS_SLOT_NONE, URDOS_SLOT_NONE) && card.profile->slot == TEST_SLOT_SECOND);
    CHECK_EQ_U(run_hex("00A4040C0C" USIM), 0x6A82u);
    /* No TERMINAL PROFILE in this card session: no REFRESH, '90 00' and no '91 XX'; a power cycle carries it out. */
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("80E29100" ENABLE(ICCID_1, "FF")), ANSWER);
    CHECK(answered("00C0000006", "BF3103800100"));
    CHECK(marked_as(TEST_SLOT_SECOND, 0u) && card.proactive.state == URDOS_PROACTIVE_IDLE);
    CHECK(power_cycle());
    CHECK(marked_as(URDOS_SLOT_NONE, URDOS_SLOT_NONE) && card.profile->slot == 0u);
    CHECK_EQ_U(run_hex("00A4040C0C" USIM), 0x9000u);
    /* A TERMINAL PROFILE without REFRESH (byte 3 b8 clear): no REFRESH either, and the marks wait for the reset. */
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("8010000004" "FFFF7FFF"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("80E29100" ENABLE(ICCID_2, "FF")), ANSWER);
    CHECK(answered("00C0000006", "BF3103800100"));
    CHECK(marked_as(0u, TEST_SLOT_SECOND) && card.proactive.state == URDOS_PROACTIVE_IDLE);
    CHECK(power_cycle());
    CHECK(marked_as(URDOS_SLOT_NONE, URDOS_SLOT_NONE) && card.profile->slot == TEST_SLOT_SECOND);
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("80E29100" ENABLE(ICCID_1, "00")), ANSWER);
    CHECK(answered("00C0000006", "BF3103800100"));
    /* In the Case 3 form: '90 00', and the marks. */
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("80E29000" DISABLE(ICCID_1, "FF")), 0x9000u);
    CHECK_EQ_U(out_len, 2u);
    CHECK(marked_as(0u, URDOS_SLOT_NONE));
}

/*
 * The power cut at every flash operation of the card's start with a change marked: afterwards the change is made, or
 * it waits whole, and the next start makes it; never lost, never half.
 */
static void test_refresh_cut_at_the_start(void)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned long total;
    unsigned long cut;
    unsigned waited = 0u;
    unsigned made = 0u;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("80E29100" ENABLE(ICCID_2, "FF")), ANSWER);
    CHECK(marked_as(0u, TEST_SLOT_SECOND));
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    total = test_start_ops;
    CHECK(total >= 1u && card.profile->slot == TEST_SLOT_SECOND);
    for (cut = 1u; cut <= total * 3u; cut++) {
        bool first;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        test_start_cut = (cut - 1u) % total + 1u;
        test_start_style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        (void)power_cycle();
        /* What this start did, as the card is after it: the target's file system, or the one before. */
        first = card.profile != NULL && card.profile->open && card.profile->slot == TEST_SLOT_SECOND;
        if (!power_cycle() || !marked_as(URDOS_SLOT_NONE, URDOS_SLOT_NONE) || state_of(0u) != URDOS_PROFILE_DISABLED ||
            state_of(TEST_SLOT_SECOND) != URDOS_PROFILE_ENABLED || card.profile->slot != TEST_SLOT_SECOND) {
            CHECK(false);
            printf("  a start with a change marked, cut at operation %lu (style %u): the change is not whole after the next start\n",
                   (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total));
            return;
        }
        made += first ? 1u : 0u;
        waited += first ? 0u : 1u;
        CHECK(!card_flash.violation);
    }
    /* A cut anywhere in the start, its last operation too, stops that start's carry-out: the next start makes it, every time. */
    CHECK_EQ_U(waited + made, total * 3u);
    printf("a change marked with the refresh flag, the power cut at each of the %lu flash operations of the start in 3 styles: %u times "
           "made then, %u times at the next start\n",
           total, made, waited);
}

/* ---- the notifications of the three functions (clauses 5.7.16 to 5.7.18) ---- */

/* The metadata of tools/vectors/notify.py's profiles: A on the image's profile, B on the second. */
static void with_metadata(void)
{
    urdos_es10_profile a;
    urdos_es10_profile b;

    CHECK(ns_metadata_of('A', &a) && ns_metadata_of('B', &b));
    test_work_begins();
    CHECK_EQ_U(urdos_metadata_store(test_card_platform(), 0u, &a, 1u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_metadata_store(test_card_platform(), TEST_SLOT_SECOND, &b, 1u), URDOS_PLATFORM_OK);
    test_work_ends();
}

static bool census_is(uint32_t last, uint16_t others)
{
    urdos_notify_census census;

    return urdos_notify_census_of(test_card_platform(), &census) && census.last_seq == last && census.others == others;
}

static void test_notifications(void)
{
    uint8_t number;

    two_profiles();
    with_metadata();
    CHECK(census_is(0u, 0u));
    /* Enabling B disables A: A's two for its disabling ("both" and "a"), then B's one for its enabling. */
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800100"));
    CHECK(census_is(3u, 3u));
    /* B configures nothing for its disabling; a refused request makes none. */
    CHECK_EQ_U(run_hex("81E29100" DISABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3203800100"));
    CHECK(census_is(3u, 3u));
    CHECK_EQ_U(run_hex("81E29100" DISABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3203800102"));
    CHECK(census_is(3u, 3u));
    /* With the refresh flag: none while the change waits, A's three for its enabling once the TERMINAL RESPONSE carries it out. */
    profile_with_refresh(true);
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_1, "FF")), ANSWER);
    CHECK_EQ_U(run_hex("01C0000006"), 0x910Bu);
    CHECK(census_is(3u, 3u));
    number = fetched_refresh(URDOS_REFRESH_PROFILE_STATE_CHANGE);
    CHECK_EQ_U(terminal_response(number, URDOS_REFRESH_PROFILE_STATE_CHANGE, 0x00u), 0x9000u);
    CHECK(census_is(6u, 6u));
    /* The device asks for them on the ISD-R: ListNotification answers with data. */
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("80E2910003BF2800") & 0xFF00u, 0x6100u);
    /* DeleteProfile: A disabled and deleted makes its one for deletion, from the metadata the deletion then removes. */
    CHECK_EQ_U(run_hex("80E29100" DISABLE(ICCID_1, "00")), ANSWER);
    CHECK(answered("00C0000006", "BF3203800100"));
    CHECK(census_is(8u, 8u));
    /* The disable came on the basic channel, which is at the MF after it: the ISD-R is selected there again. */
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6126u);
    CHECK_EQ_U(run_hex("80E29100" DELETE(ICCID_1)), ANSWER);
    CHECK(answered("00C0000006", "BF3303800100"));
    CHECK(census_is(9u, 9u));
    {
        uint32_t size = 1u;

        CHECK(!urdos_platform_file_size(test_card_platform(), URDOS_PLATFORM_FILE_METADATA(0u), &size));
    }
}

/* ---- eUICCMemoryReset (SGP.22 v2.7 clause 5.7.19, 'BF34'; SGP.32 v1.3 clause 5.9.5, 'BF64') ---- */

/*
 * resetOptions [2] BIT STRING: deleteOperationalProfiles(0), deleteFieldLoadedTestProfiles(1), resetDefaultSmdpAddress(2),
 * and in SGP.32 deletePreLoadedTestProfiles(3), deleteProvisioningProfiles(4), resetEimConfigData(5),
 * resetImmediateEnableConfig(6). The request is 'BF3x 04 82 02 <unused bits> <bits>'.
 */
#define RESET22(bits) "07" "BF3404" "8202" bits
#define RESET32(bits) "07" "BF6404" "8202" bits
#define OPERATIONAL "0780"
#define FIELD_TEST "0640"
#define ADDRESS "0520"
#define PRELOADED_TEST "0410"

static bool still_there(uint16_t slot)
{
    return state_of(slot) == URDOS_PROFILE_ENABLED || state_of(slot) == URDOS_PROFILE_DISABLED;
}

static bool intent_there(void)
{
    uint8_t intent[8];
    size_t len = 0u;

    return urdos_platform_get(test_card_platform(), URDOS_PLATFORM_MEMORY_RESET_INTENT, intent, sizeof(intent), &len);
}

/* The platform's room taken by a file of the test's own (not one of the metadata's identifiers), all of it but `left` units' worth. */
static void platform_filled(void)
{
    uint32_t size = 0u;

    test_work_begins();
    while (urdos_platform_file_resize(test_card_platform(), 0x72F0u, size + 64u) == URDOS_PLATFORM_OK) {
        size += 64u;
    }
    test_work_ends();
    CHECK(size > 0u);
}

static void platform_emptied(void)
{
    test_work_begins();
    CHECK_EQ_U(urdos_platform_file_resize(test_card_platform(), 0x72F0u, 0u), URDOS_PLATFORM_OK);
    test_work_ends();
}

/* Each option alone and together, both forms; the enabled profile deleted with REFRESH; the default address put back. */
static void test_memory_reset(void)
{
    uint8_t number;

    /* deleteOperationalProfiles: both profiles of the image are operational. With them the enabled one, so REFRESH. */
    two_profiles();
    with_metadata();
    profile_with_refresh(true);
    CHECK_EQ_U(run_hex("81E29100" RESET22(OPERATIONAL)), ANSWER);
    CHECK_EQ_U(run_hex("01C0000006"), 0x910Bu);
    CHECK(data_is("BF3403800100"));
    CHECK(!still_there(0u) && !still_there(TEST_SLOT_SECOND) && !intent_there());
    CHECK(card.profile->slot == 1u);
    /* The deleted profiles' notifications, made before their metadata went: A's one for its deletion, B none. */
    CHECK(census_is(1u, 1u));
    CHECK(!urdos_platform_file_size(test_card_platform(), URDOS_PLATFORM_FILE_METADATA(0u), &(uint32_t){ 0u }));
    /*
     * The USIM's channel went with its profile; the ISD-R's stays. The REFRESH is "UICC Reset"
     * though the terminal offers "eUICC Profile State Change" (SGP.22 v3.1 clause 3.3.2 step
     * 4, SGP.32 v1.3 clause 5.9.5): the terminal resets the card after its TERMINAL RESPONSE.
     */
    CHECK_EQ_U(run_hex("02A4000C023F00"), 0x6881u);
    number = fetched_refresh(URDOS_REFRESH_UICC_RESET);
    CHECK(number != 0u);
    CHECK_EQ_U(terminal_response(number, URDOS_REFRESH_UICC_RESET, 0x00u), 0x9000u);
    /* Again: nothing left to delete. */
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6126u);
    CHECK_EQ_U(run_hex("80E29100" RESET22(OPERATIONAL)), ANSWER);
    CHECK(answered("00C0000006", "BF3403800101"));

    /* deleteFieldLoadedTestProfiles: the second profile as a test profile loaded in the field goes, the image's stays. */
    two_profiles();
    describe(TEST_SLOT_SECOND, ICCID_2, 0u, 0u);
    CHECK_EQ_U(run_hex("81E29100" RESET22(FIELD_TEST)), ANSWER);
    CHECK(answered("01C0000006", "BF3403800100"));
    CHECK(still_there(0u) && !still_there(TEST_SLOT_SECOND) && card.profile->slot == 0u);
    /* No REFRESH, the enabled profile stayed: the USIM's channel is there still. */
    CHECK(card.proactive.state == URDOS_PROACTIVE_IDLE);
    CHECK_EQ_U(run_hex("02A4000C026F07"), 0x9000u);
    /* A test profile made with the card is not field-loaded: SGP.22's options leave it; SGP.32's deletePreLoadedTestProfiles takes it. */
    describe(0u, ICCID_1, 0u, 0u);
    CHECK_EQ_U(run_hex("81E29100" RESET22(FIELD_TEST)), ANSWER);
    CHECK(answered("01C0000006", "BF3403800101"));
    CHECK(still_there(0u));
    CHECK_EQ_U(run_hex("80AA000008A906830107840101"), 0x9000u);
    CHECK_EQ_U(run_hex("81E29100" RESET32(PRELOADED_TEST)), ANSWER);
    /* It was the enabled one: REFRESH waits, '91 0B'. */
    CHECK_EQ_U(run_hex("01C0000006"), 0x910Bu);
    CHECK(data_is("BF6403800100"));
    CHECK(!still_there(0u) && card.profile->slot == 1u);

    /* resetDefaultSmdpAddress alone: nothingToDelete, which "indicates a successful execution", and no address after it. */
    two_profiles();
    CHECK_EQ_U(run_hex("81E29100" "15" "BF3F12" "8010" "736D64702E6578616D706C652E74657374"), 0x6106u);
    CHECK_EQ_U(run_hex("81E2910003BF3C00"), 0x6117u);
    CHECK_EQ_U(run_hex("81E29100" RESET22(ADDRESS)), ANSWER);
    CHECK(answered("01C0000006", "BF3403800101"));
    CHECK_EQ_U(run_hex("81E2910003BF3C00"), 0x6105u);
    CHECK(answered("01C0000005", "BF3C028100"));
    CHECK(still_there(0u) && still_there(TEST_SLOT_SECOND));

    /*
     * Gap item 244 (4) (c): a card made with a default SM-DP+ address gets that one back, not none ("reset the Default
     * SM-DP+ address to its initial value", SGP.22 v2.7 clause 5.7.19 and v3.1 clause 5.7.19). The image's identity
     * writes the address and its initial copy from one file (ports/host/slot.c host_slot_identity, default_dp_address);
     * here both are put as it puts them. SetDefaultDpAddress changes the address and leaves the initial one; the reset,
     * by either form, puts the initial one back.
     */
    two_profiles();
    test_work_begins();
    CHECK_EQ_U(urdos_platform_put(test_card_platform(), URDOS_PLATFORM_DEFAULT_DP_ADDRESS, (const uint8_t *)"dp1.example.test", 16u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_put(test_card_platform(), URDOS_PLATFORM_DEFAULT_DP_ADDRESS_INITIAL, (const uint8_t *)"dp1.example.test", 16u),
               URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK_EQ_U(run_hex("81E2910003BF3C00"), 0x6117u);
    CHECK(answered("01C0000017", "BF3C14" "8010" "6470312E6578616D706C652E74657374" "8100"));
    CHECK_EQ_U(run_hex("81E29100" "15" "BF3F12" "8010" "6470322E6578616D706C652E74657374" "00"), 0x6106u);
    CHECK(answered("01C0000006", "BF3F03800100"));
    CHECK_EQ_U(run_hex("81E2910003BF3C00"), 0x6117u);
    CHECK(answered("01C0000017", "BF3C14" "8010" "6470322E6578616D706C652E74657374" "8100"));
    CHECK_EQ_U(run_hex("81E29100" RESET22(ADDRESS)), ANSWER);
    CHECK(answered("01C0000006", "BF3403800101"));
    CHECK_EQ_U(run_hex("81E2910003BF3C00"), 0x6117u);
    CHECK(answered("01C0000017", "BF3C14" "8010" "6470312E6578616D706C652E74657374" "8100"));
    /* SGP.32's form ('BF64') the same, the profiles left. */
    CHECK_EQ_U(run_hex("81E29100" "15" "BF3F12" "8010" "6470322E6578616D706C652E74657374" "00"), 0x6106u);
    CHECK(answered("01C0000006", "BF3F03800100"));
    CHECK_EQ_U(run_hex("80AA000008A906830107840101"), 0x9000u);
    CHECK_EQ_U(run_hex("81E29100" RESET32(ADDRESS)), ANSWER);
    (void)run_hex("01C0000006");
    CHECK(data_is("BF6403800101"));
    CHECK_EQ_U(run_hex("81E2910003BF3C00"), 0x6117u);
    CHECK(answered("01C0000017", "BF3C14" "8010" "6470312E6578616D706C652E74657374" "8100"));
    CHECK(still_there(0u) && still_there(TEST_SLOT_SECOND));

    /*
     * A proactive session with a profile enabled: catBusy, nothing deleted, whichever profiles the options select (clause
     * 5.7.19: "In case there is an Enabled Profile with a proactive session ongoing", the reader's recommendation).
     */
    two_profiles();
    card.proactive.state = URDOS_PROACTIVE_PENDING;
    describe(TEST_SLOT_SECOND, ICCID_2, 0u, 0u);
    CHECK_EQ_U(run_hex("81E29100" RESET22(OPERATIONAL)), ANSWER);
    (void)run_hex("01C0000006");
    CHECK(data_is("BF3403800105"));
    CHECK(still_there(0u) && !intent_there());
    CHECK_EQ_U(run_hex("81E29100" RESET22(FIELD_TEST)), ANSWER);
    (void)run_hex("01C0000006");
    CHECK(data_is("BF3403800105"));
    CHECK(still_there(TEST_SLOT_SECOND) && !intent_there());
    card.proactive.state = URDOS_PROACTIVE_IDLE;
    CHECK_EQ_U(run_hex("81E29100" RESET22(FIELD_TEST)), ANSWER);
    (void)run_hex("01C0000006");
    CHECK(data_is("BF3403800100"));
    CHECK(!still_there(TEST_SLOT_SECOND));
    /* A bit SGP.22's form does not name: undefinedError, nothing done. */
    CHECK_EQ_U(run_hex("81E29100" RESET22(PRELOADED_TEST)), ANSWER);
    CHECK(answered("01C0000006", "BF340380017F"));
    CHECK(still_there(0u));

    /* While a change waits for its REFRESH, both forms are refused '69 85'. */
    two_profiles();
    profile_with_refresh(true);
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "FF")), ANSWER);
    CHECK_EQ_U(run_hex("01C0000006"), 0x910Bu);
    CHECK_EQ_U(run_hex("81E29100" RESET22(OPERATIONAL)), 0x6985u);
    CHECK_EQ_U(run_hex("81E29100" RESET32(OPERATIONAL)), 0x6985u);
    CHECK(still_there(0u) && still_there(TEST_SLOT_SECOND));
}

/*
 * A failure of another kind than a power cut: "the command SHALL stop and SHALL leave the eUICC and the involved
 * Profiles in their original states". The platform is full, so the deleted profile's notification cannot be kept.
 * The same full platform stops an EnableProfile whole ("In failure cases, the eUICC SHALL not generate any Notifications").
 */
static void test_reset_that_fails(void)
{
    two_profiles();
    with_metadata();
    platform_filled();
    CHECK_EQ_U(run_hex("81E29100" RESET22(OPERATIONAL)), ANSWER);
    CHECK(answered("01C0000006", "BF340380017F"));
    CHECK(still_there(0u) && still_there(TEST_SLOT_SECOND) && !intent_there() && census_is(0u, 0u));
    CHECK(card.profile->slot == 0u && card.profile->open);
    CHECK_EQ_U(run_hex("02A4000C026F07"), 0x9000u);
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), 0x6400u);
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(state_of(TEST_SLOT_SECOND), URDOS_PROFILE_DISABLED);
    CHECK(card.profile->slot == 0u && census_is(0u, 0u));
    /* Room again: both go through. */
    platform_emptied();
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800100"));
    CHECK(census_is(3u, 3u));
}

/*
 * A commit that does not hold, the flash refusing every write from the reset's last operation on (it does not lose
 * power): the intent is kept ('65 81'), the card is back on the profile it had, its USIM there, and the next start
 * carries the reset on.
 */
static void test_reset_commit_that_does_not_hold(void)
{
    unsigned long total;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    card_flash.ops = 0;
    CHECK_EQ_U(run_hex("80E29100" RESET22(OPERATIONAL)), ANSWER);
    total = card_flash.ops;
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    card_flash.ops = 0;
    card_flash.refuse_from = total;
    CHECK_EQ_U(run_hex("80E29100" RESET22(OPERATIONAL)), 0x6581u);
    card_flash.refuse_from = 0u;
    CHECK(card.profile != NULL && card.profile->open && card.profile->slot == 0u);
    CHECK_EQ_U(run_hex("00A4040C0C" USIM), 0x9000u);
    CHECK(intent_there() && still_there(0u));
    CHECK(power_cycle());
    CHECK(!intent_there() && !still_there(0u) && !still_there(TEST_SLOT_SECOND) && card.profile->slot == 1u);
}

/*
 * The power cut at every flash operation of a memory reset that deletes both profiles, the enabled one with them, in 3
 * styles: after the next start it is undone or done whole, never between, and the deletion's notification is there
 * once when it is done.
 */
static void test_reset_cut(void)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned long total;
    unsigned long cut;
    unsigned untouched = 0u;
    unsigned done = 0u;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    with_metadata();
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    card_flash.ops = 0;
    CHECK_EQ_U(run_hex("80E29100" RESET22(OPERATIONAL)), ANSWER);
    total = card_flash.ops;
    CHECK(total >= 2u && !still_there(0u));
    for (cut = 1u; cut <= total * 3u; cut++) {
        unsigned sw;
        bool gone;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle() || run_hex(DECLARE_LPAD) != 0x9000u || run_hex("00A4040010" ISD_R) != 0x6127u) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 6151u) | 1u;
        sw = run_hex("80E29100" RESET22(OPERATIONAL));
        card_flash.cut_at = 0u;
        /* The card answers for its own state: undone '64 00', or the intent kept '65 81', or the reset whole. */
        CHECK(sw == 0x6400u || sw == 0x6581u || sw == ANSWER);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        gone = !still_there(0u) && !still_there(TEST_SLOT_SECOND);
        if (intent_there() || (!gone && (!still_there(0u) || !still_there(TEST_SLOT_SECOND))) || !census_is(gone ? 1u : 0u, gone ? 1u : 0u) ||
            card.profile->slot != (gone ? 1u : 0u)) {
            CHECK(false);
            printf("  a memory reset cut at operation %lu (style %u): neither untouched nor done whole after the next start\n",
                   (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total));
            return;
        }
        untouched += gone ? 0u : 1u;
        done += gone ? 1u : 0u;
        CHECK(!card_flash.violation);
    }
    CHECK(untouched > 0u && done > 0u);
    printf("eUICCMemoryReset of two profiles, the power cut at each of its %lu flash operations in 3 styles: %u times untouched, %u "
           "times done whole after the next start\n",
           total, untouched, done);
}

/* A reset begun and not ended, and the power cut at every flash operation of the start that carries it on. */
static void test_reset_cut_at_the_start(void)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    static const uint8_t intent[5] = { 0u, 0u, 0u, 0u, 0x01u };
    unsigned long total;
    unsigned long cut;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    with_metadata();
    test_work_begins();
    CHECK_EQ_U(urdos_platform_put(test_card_platform(), URDOS_PLATFORM_MEMORY_RESET_INTENT, intent, sizeof(intent)), URDOS_PLATFORM_OK);
    test_work_ends();
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    total = test_start_ops;
    CHECK(total >= 1u && !still_there(0u) && !still_there(TEST_SLOT_SECOND) && !intent_there() && census_is(1u, 1u));
    for (cut = 1u; cut <= total * 3u; cut++) {
        memcpy(card_flash.bytes, image, card_flash.api.size);
        test_start_cut = (cut - 1u) % total + 1u;
        test_start_style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 3571u) | 1u;
        (void)power_cycle();
        if (!power_cycle() || intent_there() || still_there(0u) || still_there(TEST_SLOT_SECOND) || !census_is(1u, 1u) || card.profile->slot != 1u) {
            CHECK(false);
            printf("  a memory reset carried on at a start cut at operation %lu (style %u): not done whole at the next start\n",
                   (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total));
            return;
        }
        CHECK(!card_flash.violation);
    }
    printf("a memory reset carried on at a start, the power cut at each of the %lu flash operations of that start in 3 styles: done whole at "
           "the next start every time\n",
           total);
}

/*
 * MANAGE CHANNEL and the ISD-R (TS 102 221 v18.4 Table 8.3): a channel opened from the basic
 * one has no application, one opened from the ISD-R's channel has the ISD-R. Found by the fuzz
 * target under the sanitizers: the new channel's application was left as the stack had it.
 */
static void test_channel_from_the_isdr(void)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK(data_is("01"));
    CHECK_EQ_U(run_hex("81E2910003BF2D00"), 0x6D00u);
    CHECK_EQ_U(run_hex("01A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("0170000001"), 0x9000u);
    CHECK(data_is("02"));
    CHECK_EQ_U(run_hex("82E2910003BF2D00"), 0x6153u);
}

/* ---- SGP.22 v3.1's Test Mode rules for a version 3 peer (rows A338, A340, A355, A356) ---- */

/* The peer of the RSP session: a version 3 server once authenticated (urdos_isdr_v3_peer), else a v2 peer. */
static void peer_v3(bool v3)
{
    card.isdr.session.state = (uint8_t)(v3 ? URDOS_RSP_AUTHENTICATED : URDOS_RSP_IDLE);
    card.isdr.session.v3.on = v3;
    CHECK(urdos_isdr_v3_peer(&card) == v3);
}

/* GetProfilesInfo's ProfileInfo with a class: "00" test, "02" operational. */
#define INFO_CLASS(iccid, aid, state, cls) "E325" "5A0A" iccid "4F10" aid "9F7001" state "9501" cls
#define listed_v3(first_state, first_class, second_state, second_class)  \
    (run_hex("81E2910003BF2D00") == 0x6153u &&                           \
     answered("01C0000053", "BF2D50" "A04E" INFO_CLASS(ICCID_1, AID_1, first_state, first_class) INFO_CLASS(ICCID_2, AID_2, second_state, second_class)))

/* two_profiles with no TERMINAL PROFILE: CAT not initialised in this card session (SGP.22 v3.1 clause 3.2.2 step 7). */
static void two_profiles_without_cat(void)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK(card.platform != NULL);
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK(!card.terminal.profile_received);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK(data_is("01"));
    CHECK_EQ_U(run_hex("01A4040010" ISD_R), 0x6127u);
}

/*
 * A338: the v3 peer's word is a bit of the mark record, so the power cut between the mark and the start that carries
 * it out does not lose it. A v3 peer enables the Test Profile with the refresh flag, the power cut at every flash
 * operation of that command (3 styles), then a start: the change is not there, or it is made with no Notification
 * (SGP.22 v3.1 clause 2.4.5.3, page 36). Then the command whole and a cut at every flash operation of the start that
 * carries it out: that start or the next makes it, with none either. A v2 peer's marks make the metadata's (A's two).
 */
static void test_v3_marks_power(void)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned long total;
    unsigned long cut;
    unsigned none = 0u;
    unsigned made = 0u;
    unsigned wrong = 0u;

    two_profiles();
    with_metadata();
    describe(TEST_SLOT_SECOND, ICCID_2, 0u, 0u);
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    /* The command once whole: its flash operations counted. */
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    profile_with_refresh(true);
    peer_v3(true);
    card_flash.ops = 0u;
    CHECK_EQ_U(run_hex("80E29100" ENABLE(ICCID_2, "FF")), ANSWER);
    total = card_flash.ops;
    CHECK(total >= 1u && urdos_platform_marked_v3(test_card_platform()));
    for (cut = 1u; cut <= total * 3u; cut++) {
        bool switched;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle() || run_hex(DECLARE_LPAD) != 0x9000u || run_hex("00A4040010" ISD_R) != 0x6127u) {
            CHECK(false);
            return;
        }
        /* A TERMINAL PROFILE that offers REFRESH: a v3 peer's refreshFlag with CAT not initialised is commandError (A340). */
        profile_with_refresh(true);
        peer_v3(true);
        card_flash.ops = 0u;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        (void)run_hex("80E29100" ENABLE(ICCID_2, "FF"));
        /* The power back: the session and the peer's version are gone; the start carries out what the store kept. */
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        switched = state_of(TEST_SLOT_SECOND) == URDOS_PROFILE_ENABLED;
        if (!census_is(0u, 0u) || urdos_platform_marked(test_card_platform(), &(uint16_t){ 0u }, &(uint16_t){ 0u }) ||
            (switched ? state_of(0u) != URDOS_PROFILE_DISABLED : state_of(0u) != URDOS_PROFILE_ENABLED)) {
            wrong++;
            if (wrong <= 3u) {
                CHECK(false);
                printf("  A338: the enabling cut at operation %lu (style %u): %s, notifications or marks left\n", (cut - 1u) % total + 1u,
                       (unsigned)((cut - 1u) / total), switched ? "made" : "not made");
            }
            continue;
        }
        made += switched ? 1u : 0u;
        none += switched ? 0u : 1u;
        CHECK(!card_flash.violation);
    }
    CHECK_EQ_U(wrong, 0u);
    CHECK(made > 0u && none > 0u);
    /* The command whole, the power cut at every flash operation of the start that carries the marks out. */
    {
        unsigned long start_total;
        unsigned long c;
        unsigned first = 0u;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        CHECK(power_cycle());
        CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
        CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
        profile_with_refresh(true);
        peer_v3(true);
        CHECK_EQ_U(run_hex("80E29100" ENABLE(ICCID_2, "FF")), ANSWER);
        urdos_card_power_off(&card);
        memcpy(image, card_flash.bytes, card_flash.api.size);
        CHECK(power_cycle());
        start_total = test_start_ops;
        CHECK(start_total >= 1u && state_of(TEST_SLOT_SECOND) == URDOS_PROFILE_ENABLED && census_is(0u, 0u));
        for (c = 1u; c <= start_total * 3u; c++) {
            memcpy(card_flash.bytes, image, card_flash.api.size);
            test_start_cut = (c - 1u) % start_total + 1u;
            test_start_style = styles[(c - 1u) / start_total];
            card_flash.rng = (uint32_t)(c * 104729u) | 1u;
            (void)power_cycle();
            first += state_of(TEST_SLOT_SECOND) == URDOS_PROFILE_ENABLED;
            if (!power_cycle() || state_of(TEST_SLOT_SECOND) != URDOS_PROFILE_ENABLED || !census_is(0u, 0u) ||
                urdos_platform_marked(test_card_platform(), &(uint16_t){ 0u }, &(uint16_t){ 0u })) {
                wrong++;
                if (wrong <= 3u) {
                    CHECK(false);
                    printf("  A338: the start cut at operation %lu (style %u): not made whole without notifications\n",
                           (c - 1u) % start_total + 1u, (unsigned)((c - 1u) / start_total));
                }
            }
        }
        CHECK_EQ_U(wrong, 0u);
        printf("A338: a v3 peer's change marked for a REFRESH, the power cut at each of the %lu flash operations of its command (%u times "
               "made at the start, %u not made) and of the %lu of the start that carries it out (%u times made by it): never a "
               "Notification\n",
               total, made, none, start_total, first);
    }
    /* A v2 peer's marks, carried out by a start: the Notifications its metadata configures (A's three for its enabling, none for B's disabling). */
    memcpy(card_flash.bytes, image, card_flash.api.size);
    CHECK(power_cycle());
    CHECK_EQ_U(state_of(TEST_SLOT_SECOND), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    profile_with_refresh(true);
    peer_v3(false);
    CHECK_EQ_U(run_hex("80E29100" DISABLE(ICCID_2, "FF")), ANSWER);
    CHECK(urdos_platform_marked(test_card_platform(), &(uint16_t){ 0u }, &(uint16_t){ 0u }) && !urdos_platform_marked_v3(test_card_platform()));
    CHECK(power_cycle());
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK(census_is(3u, 3u));
}

/*
 * A338, SGP.22 v3.1 clause 2.4.5.3 (page 36): for a v3 peer no Notification for enabling or disabling a Test Profile, nor for
 * the Operational Profile that gives way to it or comes back from it, whatever the metadata configures; for a v2 peer what
 * the metadata configures (A's two for its disabling, three for its enabling). The marks of a REFRESH keep the peer's word.
 */
static void test_v3_notifications(void)
{
    uint16_t off = 0u;
    uint16_t on = 0u;
    uint8_t number;

    two_profiles();
    with_metadata();
    describe(TEST_SLOT_SECOND, ICCID_2, 0u, 0u);
    peer_v3(true);
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800100"));
    CHECK_EQ_U(state_of(TEST_SLOT_SECOND), URDOS_PROFILE_ENABLED);
    CHECK(census_is(0u, 0u));
    CHECK_EQ_U(run_hex("81E29100" DISABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3203800100"));
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK(census_is(0u, 0u));
    /* With the refresh flag: marked by a v3 peer, carried out by the TERMINAL RESPONSE with the session gone: none still. */
    profile_with_refresh(true);
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "FF")), ANSWER);
    CHECK_EQ_U(run_hex("01C0000006"), 0x910Bu);
    CHECK(urdos_platform_marked(test_card_platform(), &off, &on) && urdos_platform_marked_v3(test_card_platform()));
    peer_v3(false);
    number = fetched_refresh(URDOS_REFRESH_PROFILE_STATE_CHANGE);
    CHECK_EQ_U(terminal_response(number, URDOS_REFRESH_PROFILE_STATE_CHANGE, 0x00u), 0x9000u);
    CHECK_EQ_U(state_of(TEST_SLOT_SECOND), URDOS_PROFILE_ENABLED);
    CHECK(census_is(0u, 0u) && !urdos_platform_marked_v3(test_card_platform()));
    /* A v2 peer's disabling of the Test Profile: A comes back with its three for enabling (B configures none for its disabling). */
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("80E29100" DISABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("00C0000006", "BF3203800100"));
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK(census_is(3u, 3u));
    /* Between two Operational Profiles a v3 peer's switch makes what the metadata configures: A's two, B's one. */
    two_profiles();
    with_metadata();
    peer_v3(true);
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800100"));
    CHECK(census_is(3u, 3u));
    peer_v3(false);
    printf("A338: no Notification for a v3 peer's switch to or from a Test Profile (the REFRESH's marks too), the metadata's for a v2 peer\n");
}

/*
 * A340, SGP.22 v3.1 clause 3.2.2 step 7 (page 126), clause 5.7.17 (page 351) and 5.7.16 (page 347), CAT not initialised:
 * DisableProfile with refreshFlag disables at once for a v3 peer, is marked for the reset for a v2 peer; EnableProfile with
 * refreshFlag is commandError for a v3 peer, marked for a v2 peer. The states read back with GetProfilesInfo.
 */
static void test_v3_refresh_without_cat(void)
{
    uint16_t off = 0u;
    uint16_t on = 0u;

    two_profiles_without_cat();
    peer_v3(false);
    CHECK_EQ_U(run_hex("81E29100" DISABLE(ICCID_1, "FF")), ANSWER);
    CHECK(answered("01C0000006", "BF3203800100"));
    CHECK(urdos_platform_marked(test_card_platform(), &off, &on) && off == 0u && on == URDOS_SLOT_NONE);
    /* The change ongoing, GetProfilesInfo waits (clause 5.7.15): the registry's word, A enabled still. */
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    two_profiles_without_cat();
    peer_v3(true);
    CHECK_EQ_U(run_hex("81E29100" DISABLE(ICCID_1, "FF")), ANSWER);
    CHECK(answered("01C0000006", "BF3203800100"));
    CHECK(!urdos_platform_marked(test_card_platform(), &off, &on));
    CHECK(listed("00", "00"));
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "FF")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800107"));
    CHECK(!urdos_platform_marked(test_card_platform(), &off, &on));
    CHECK(listed("00", "00"));
    peer_v3(false);
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "FF")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800100"));
    CHECK(urdos_platform_marked(test_card_platform(), &off, &on) && off == URDOS_SLOT_NONE && on == TEST_SLOT_SECOND);
    CHECK_EQ_U(state_of(TEST_SLOT_SECOND), URDOS_PROFILE_DISABLED);
    printf("A340: refreshFlag without CAT: a v3 peer's DisableProfile at once and EnableProfile commandError, a v2 peer's both marked\n");
}

/*
 * A355, SGP.22 v3.1 clause 5.7.18 (pages 353 and 354): with a Test Profile enabled, the deletion of one that is no Test Profile
 * is disallowedInTestMode(4) for a v3 peer, '69 85' in the Case 3 command; another Test Profile is deleted.
 */
static void test_v3_delete_in_test_mode(void)
{
    two_profiles();
    describe(TEST_SLOT_SECOND, ICCID_2, 0u, 0u);
    peer_v3(true);
    CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("01C0000006", "BF3103800100"));
    CHECK_EQ_U(run_hex("81E29100" DELETE(ICCID_1)), ANSWER);
    CHECK(answered("01C0000006", "BF3303800104"));
    CHECK_EQ_U(run_hex("81E29000" DELETE(ICCID_1)), 0x6985u);
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_DISABLED);
    CHECK(listed_v3("00", "02", "01", "00"));
    /* The disabled profile a Test Profile too: deleted. */
    describe(0u, ICCID_1, 0u, 0u);
    CHECK_EQ_U(run_hex("81E29000" DELETE(ICCID_1)), 0x9000u);
    CHECK(!still_there(0u));
    peer_v3(false);
    printf("A355: disallowedInTestMode(4) and its Case 3 '69 85' for a v3 peer, a second Test Profile deleted\n");
}

/*
 * A356, SGP.22 v3.1 clause 5.7.19 (page 355): a v3 peer's reset that deletes the enabled Test Profile enables again the
 * Operational Profile enabled before it, when the reset leaves that one; no Notification for it (clause 2.4.5.3).
 * A v2 peer's leaves the card on no profile; a reset that deletes the Operational Profile too enables none.
 */
static void test_v3_reset_resumes(void)
{
    unsigned pass;

    for (pass = 0u; pass < 3u; pass++) {
        two_profiles();
        with_metadata();
        describe(TEST_SLOT_SECOND, ICCID_2, 0u, 0u);
        peer_v3(true);
        CHECK_EQ_U(run_hex("81E29100" ENABLE(ICCID_2, "00")), ANSWER);
        CHECK(answered("01C0000006", "BF3103800100"));
        CHECK(resume_on(0u) && census_is(0u, 0u));
        peer_v3(pass != 1u);
        /* The switch asked the terminal for its TERMINAL PROFILE again: the REFRESH of the reset is offered by the new one. */
        profile_with_refresh(true);
        CHECK_EQ_U(run_hex((pass == 2u) ? "81E29100" RESET22("06C0") : "81E29100" RESET22(FIELD_TEST)), ANSWER);
        CHECK_EQ_U(run_hex("01C0000006"), 0x910Bu);
        CHECK(data_is("BF3403800100"));
        CHECK(!still_there(TEST_SLOT_SECOND) && !intent_there() && !resume_on(0u));
        if (pass == 0u) {
            CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
            CHECK(card.profile->slot == 0u && census_is(0u, 0u));
        } else if (pass == 1u) {
            CHECK_EQ_U(state_of(0u), URDOS_PROFILE_DISABLED);
            CHECK(card.profile->slot == 1u);
        } else {
            /* A deleted with it: its one Notification for the deletion, and no profile enabled. */
            CHECK(!still_there(0u) && card.profile->slot == 1u && census_is(1u, 1u));
        }
        CHECK(fetched_refresh(URDOS_REFRESH_UICC_RESET) != 0u);
    }
    peer_v3(false);
    printf("A356: a v3 peer's eUICCMemoryReset of the enabled Test Profile enables the previous Operational Profile again, without Notification\n");
}

/* A356 under the power cut at every flash operation of the command, in 3 styles: untouched, or done whole with A enabled. */
static void test_v3_reset_resumes_cut(void)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned long total;
    unsigned long cut;
    unsigned untouched = 0u;
    unsigned done = 0u;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    with_metadata();
    describe(TEST_SLOT_SECOND, ICCID_2, 0u, 0u);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_switch(test_card_platform(), 0u, TEST_SLOT_SECOND), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_profile_resume(test_card_platform(), 0u), URDOS_PLATFORM_OK);
    test_work_ends();
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    CHECK(card.profile->slot == TEST_SLOT_SECOND && resume_on(0u));
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    peer_v3(true);
    card_flash.ops = 0;
    CHECK_EQ_U(run_hex("80E29100" RESET22(FIELD_TEST)), ANSWER);
    total = card_flash.ops;
    CHECK(total >= 2u && state_of(0u) == URDOS_PROFILE_ENABLED);
    for (cut = 1u; cut <= total * 3u; cut++) {
        unsigned sw;
        bool gone;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle() || run_hex(DECLARE_LPAD) != 0x9000u || run_hex("00A4040010" ISD_R) != 0x6127u) {
            CHECK(false);
            return;
        }
        peer_v3(true);
        card_flash.ops = 0;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        sw = run_hex("80E29100" RESET22(FIELD_TEST));
        card_flash.cut_at = 0u;
        CHECK(sw == 0x6400u || sw == 0x6581u || sw == ANSWER);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        gone = !still_there(TEST_SLOT_SECOND);
        if (intent_there() || !census_is(0u, 0u) ||
            (gone ? (state_of(0u) != URDOS_PROFILE_ENABLED || card.profile->slot != 0u || resume_on(0u))
                  : (state_of(TEST_SLOT_SECOND) != URDOS_PROFILE_ENABLED || state_of(0u) != URDOS_PROFILE_DISABLED || !resume_on(0u)))) {
            CHECK(false);
            printf("  a v3 reset cut at operation %lu (style %u): neither untouched nor done whole after the next start\n",
                   (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total));
            return;
        }
        untouched += gone ? 0u : 1u;
        done += gone ? 1u : 0u;
        CHECK(!card_flash.violation);
    }
    CHECK(untouched > 0u && done > 0u);
    /* Carried on by a start, with the intent's resume bit: A enabled there too. */
    {
        uint8_t intent[5] = { 0x80u, 0u, 0u, 0u, (uint8_t)URDOS_ES10_RESET_FIELD_LOADED_TEST_PROFILES };

        memcpy(card_flash.bytes, image, card_flash.api.size);
        CHECK(power_cycle());
        test_work_begins();
        CHECK_EQ_U(urdos_platform_put(test_card_platform(), URDOS_PLATFORM_MEMORY_RESET_INTENT, intent, sizeof(intent)), URDOS_PLATFORM_OK);
        test_work_ends();
        CHECK(power_cycle());
        CHECK(!intent_there() && !still_there(TEST_SLOT_SECOND) && state_of(0u) == URDOS_PROFILE_ENABLED && card.profile->slot == 0u);
        /* Without the bit (a v2 peer's reset): none enabled. */
        intent[0] = 0u;
        memcpy(card_flash.bytes, image, card_flash.api.size);
        CHECK(power_cycle());
        test_work_begins();
        CHECK_EQ_U(urdos_platform_put(test_card_platform(), URDOS_PLATFORM_MEMORY_RESET_INTENT, intent, sizeof(intent)), URDOS_PLATFORM_OK);
        test_work_ends();
        CHECK(power_cycle());
        CHECK(!intent_there() && !still_there(TEST_SLOT_SECOND) && state_of(0u) == URDOS_PROFILE_DISABLED && card.profile->slot == 1u);
    }
    peer_v3(false);
    printf("A356 under the power cut at each of its %lu flash operations in 3 styles: %u times untouched, %u times done whole with the "
           "Operational Profile enabled; carried on by a start the same\n",
           total, untouched, done);
}

/*
 * The flash refusing every write from each of a reset's operations on (it does not lose power): the status word says what
 * the storage holds. '64 00', "state of non-volatile memory unchanged", only where no intent is kept, and the next start
 * leaves both profiles; '65 81' where the intent is kept, also when the work itself was refused and the removal of the
 * intent with it, and the next start carries the reset on (SGP.22 v2.7 clause 5.7.19). Both profiles are there until then.
 */
static void reset_refused_on(test_backing backing, const char *declare, const char *reset, const char *what)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    unsigned long total;
    unsigned long from;
    unsigned unchanged = 0u;
    unsigned pending = 0u;

    fresh_on(backing, TEST_IMAGE_SECOND_PROFILE);
    with_metadata();
    CHECK(power_cycle());
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex(declare), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    card_flash.ops = 0;
    CHECK_EQ_U(run_hex(reset), ANSWER);
    total = card_flash.ops;
    CHECK(total >= 2u && !still_there(0u));
    for (from = 1u; from <= total; from++) {
        unsigned sw;
        bool intent;
        bool held;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle() || run_hex(declare) != 0x9000u || run_hex("00A4040010" ISD_R) != 0x6127u) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0;
        card_flash.refuse_from = from;
        sw = run_hex(reset);
        card_flash.refuse_from = 0u;
        intent = intent_there();
        held = sw == (intent ? 0x6581u : 0x6400u) && still_there(0u) && still_there(TEST_SLOT_SECOND) && card.profile->open && card.profile->slot == 0u;
        if (!held || !power_cycle() || intent_there() || still_there(0u) == intent || still_there(TEST_SLOT_SECOND) == intent ||
            !census_is(intent ? 1u : 0u, intent ? 1u : 0u)) {
            CHECK(false);
            printf("  a memory reset, the flash refusing from operation %lu of %lu (%s): answered %04X, its intent %s\n", from, total, what, sw,
                   intent ? "kept" : "not kept");
            return;
        }
        pending += intent ? 1u : 0u;
        unchanged += intent ? 0u : 1u;
    }
    CHECK(unchanged > 0u && pending > 0u);
    printf("eUICCMemoryReset with the flash refusing from each of its %lu operations on, %s: %u times '64 00' and nothing changed, %u times "
           "'65 81' and done whole at the next start\n",
           total, what, unchanged, pending);
}

static void test_reset_refused(void)
{
    reset_refused_on(TEST_ON_SLICE_PAGE, DECLARE_LPAD, "80E29100" RESET22(OPERATIONAL), "the page store");
    reset_refused_on(TEST_ON_SLICE_SECTOR, DECLARE_LPAD, "80E29100" RESET22(OPERATIONAL), "the sector store");
    /* SGP.32's form, for a device that has declared an IPA: the same (SGP.32 v1.3 clause 5.9.5). */
    reset_refused_on(TEST_ON_SLICE_PAGE, "80AA000008A906830107840101", "80E29100" RESET32(OPERATIONAL), "the page store, SGP.32's form");
}

/*
 * ---- a change after a reset the storage refused (MEP3-L6, register page UD-48) ----
 * A refused reset is on the storage ('65 81') and the next start carries it on, unless a command changes before it what
 * the reset covers: that change gives the reset up, in its own transaction, so a start never deletes what a command
 * answered as done after the refusal.
 */
static void reset_is_pending(void)
{
    static const uint8_t intent[5] = { 0u, 0u, 0u, 0u, 0x01u };

    test_work_begins();
    CHECK_EQ_U(urdos_platform_put(test_card_platform(), URDOS_PLATFORM_MEMORY_RESET_INTENT, intent, sizeof(intent)), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(intent_there());
}

/* The same by the command: refused from operation 100 of its 134 (reset_refused_on), the flash well again after it. */
static void reset_was_refused(void)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    with_metadata();
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    card_flash.ops = 0;
    card_flash.refuse_from = 100u;
    CHECK_EQ_U(run_hex("80E29100" RESET22(OPERATIONAL)), 0x6581u);
    card_flash.refuse_from = 0u;
    CHECK(intent_there() && still_there(0u) && still_there(TEST_SLOT_SECOND));
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
}

static void test_change_after_a_refused_reset(void)
{
    /* What only reads leaves the reset for the next start. */
    reset_was_refused();
    CHECK_EQ_U(run_hex("80E2910003BF2D00") & 0xFF00u, 0x6100u);
    CHECK(intent_there());
    CHECK(power_cycle());
    CHECK(!intent_there() && !still_there(0u) && !still_there(TEST_SLOT_SECOND));

    /* EnableProfile: done, and the reset is over: the next start deletes nothing. */
    reset_was_refused();
    CHECK_EQ_U(run_hex("80E29100" ENABLE(ICCID_2, "00")), ANSWER);
    CHECK(answered("00C0000006", "BF3103800100"));
    CHECK(!intent_there());
    CHECK(power_cycle());
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(state_of(TEST_SLOT_SECOND), URDOS_PROFILE_ENABLED);
    CHECK(card.profile->slot == TEST_SLOT_SECOND);

    /* With the refresh flag the change is marked alone, and the start makes it. */
    reset_was_refused();
    CHECK_EQ_U(run_hex("80E29100" ENABLE(ICCID_2, "FF")), ANSWER);
    CHECK(answered("00C0000006", "BF3103800100"));
    CHECK(marked_as(0u, TEST_SLOT_SECOND) && !intent_there());
    CHECK(power_cycle());
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(state_of(TEST_SLOT_SECOND), URDOS_PROFILE_ENABLED);

    /* DeleteProfile of one profile: that one goes, and no other with it. */
    reset_was_refused();
    CHECK_EQ_U(run_hex("80E29100" DELETE(ICCID_2)), ANSWER);
    CHECK(answered("00C0000006", "BF3303800100"));
    CHECK(power_cycle());
    CHECK(still_there(0u) && !still_there(TEST_SLOT_SECOND) && !intent_there());

    /* A change refused for what it asks changes nothing, the reset's record neither. */
    reset_was_refused();
    CHECK_EQ_U(run_hex("80E29100" DELETE(ICCID_1)), ANSWER);
    CHECK(answered("00C0000006", "BF3303800102"));
    CHECK(intent_there());

    /* The storage still refusing: the change is refused, '64 00', with nothing of it kept; the reset is the next start's. */
    reset_was_refused();
    card_flash.refuse_from = card_flash.ops + 1u;
    CHECK_EQ_U(run_hex("80E29100" ENABLE(ICCID_2, "00")), 0x6400u);
    card_flash.refuse_from = 0u;
    CHECK(intent_there() && state_of(0u) == URDOS_PROFILE_ENABLED && state_of(TEST_SLOT_SECOND) == URDOS_PROFILE_DISABLED);
    CHECK(power_cycle());
    CHECK(!intent_there() && !still_there(0u) && !still_there(TEST_SLOT_SECOND));
}

/*
 * The start's own recovery gives no reset up: an installation and a reset both cut short leave a profile "installing" and
 * the reset's record, and the next start drops the one and carries the other on.
 */
static void test_recovery_keeps_the_reset(void)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_set_state(test_card_platform(), TEST_SLOT_SECOND, URDOS_PROFILE_INSTALLING), URDOS_PLATFORM_OK);
    test_work_ends();
    reset_is_pending();
    CHECK(power_cycle());
    CHECK(!intent_there() && !still_there(0u) && !still_there(TEST_SLOT_SECOND) && card.profile->slot == 1u);
}

/*
 * The power cut at every flash operation of an EnableProfile after a refused reset, in 3 styles: after the next start
 * either the profile is enabled and both are there, or the change did not happen and the reset is done whole.
 */
static void test_change_cut_after_a_refused_reset(void)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned long before;
    unsigned long total;
    unsigned long cut;
    unsigned enabled = 0u;
    unsigned reset = 0u;

    reset_was_refused();
    memcpy(image, card_flash.bytes, card_flash.api.size);
    before = card_flash.ops;
    CHECK_EQ_U(run_hex("80E29100" ENABLE(ICCID_2, "00")), ANSWER);
    total = card_flash.ops - before;
    CHECK(total >= 2u);
    for (cut = 1u; cut <= total * 3u; cut++) {
        unsigned sw;
        bool made;

        reset_was_refused();
        CHECK(memcmp(image, card_flash.bytes, card_flash.api.size) == 0);
        card_flash.ops = 0;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 6151u) | 1u;
        sw = run_hex("80E29100" ENABLE(ICCID_2, "00"));
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        made = state_of(0u) == URDOS_PROFILE_DISABLED && state_of(TEST_SLOT_SECOND) == URDOS_PROFILE_ENABLED;
        if (intent_there() || (!made && (still_there(0u) || still_there(TEST_SLOT_SECOND))) || (sw == ANSWER && !made)) {
            CHECK(false);
            printf("  EnableProfile after a refused reset, cut at operation %lu (style %u), answered %04X: neither the change nor the reset whole\n",
                   (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total), sw);
            return;
        }
        enabled += made ? 1u : 0u;
        reset += made ? 0u : 1u;
        CHECK(!card_flash.violation);
    }
    CHECK(enabled > 0u && reset > 0u);
    printf("EnableProfile after a refused eUICCMemoryReset, the power cut at each of its %lu flash operations in 3 styles: %u times enabled and "
           "the reset given up, %u times not enabled and the reset done whole at the next start\n",
           total, enabled, reset);
}

void test_es10c(void)
{
    test_switch_on_a_channel();
    test_switch_on_the_basic_channel();
    test_refusals();
    test_test_profiles();
    test_case3();
    test_switch_where_the_isdr_was_just_selected();
    test_delete();
    test_commit_that_does_not_hold();
    test_power_cut();
    test_refresh_profile_state_change();
    test_refresh_refused();
    test_refresh_at_the_reset();
    test_refresh_cut_at_the_start();
    test_notifications();
    test_memory_reset();
    test_reset_that_fails();
    test_reset_commit_that_does_not_hold();
    test_reset_cut();
    test_reset_cut_at_the_start();
    test_reset_refused();
    test_change_after_a_refused_reset();
    test_recovery_keeps_the_reset();
    test_change_cut_after_a_refused_reset();
    test_channel_from_the_isdr();
    test_v3_notifications();
    test_v3_marks_power();
    test_v3_refresh_without_cat();
    test_v3_delete_in_test_mode();
    test_v3_reset_resumes();
    test_v3_reset_resumes_cut();
    fresh();
}
