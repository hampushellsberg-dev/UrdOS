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
 * UrdOS tests: the Emergency Mechanism (core/src/emergency.c; GSMA SGP.32 v1.3 clauses
 * 4.4, 5.5, 5.9.22, 5.9.23) and three rules in core/src/psmo.c: ProfileRollback with
 * no profile recorded (clause 5.9.16), the Provisioning Profile beside ppr1 (SGP.22
 * v2.7 clause 2.4.5.2), immediate enabling only without a MatchingID (clause 5.9.6).
 *
 * The octets are a second implementation's: tools/vectors/emergency.py has asn1tools write every request the tests send
 * and every response of the two functions with each of their codes (tests/vectors/emergency.inc). The card is the one of
 * tests/test_psmo.c: the image's profile enabled in slot 0, the second profile disabled in slot 2, the ISD-R on channel 1.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "eim_package.h"
#include "internal.h"
#include "notify_support.h"
#include "psmo.h"
#include "support.h"
#include "urdos/eim.h"
#include "urdos/eim_codec.h"
#include "urdos/emergency.h"
#include "urdos/es10_profile.h"
#include "urdos/metadata.h"
#include "urdos/notify.h"
#include "urdos/platform.h"
#include "urdos/toolkit.h"

#include "vectors/emergency.inc"

/* Called by tests/test_main.c. */
void test_emergency(void);

#define ISD_R "A0000005591010FFFFFFFF8900000100"
/* TERMINAL CAPABILITY: LUId, LPDd and LDSd ('83', SGP.22 v2.7 clause 3.4.2) and the IPAd ('84', SGP.32 v1.3 clause 3.8.2). */
#define DECLARE_BOTH "80AA000008A906830107840101"
#define SLOT_2 TEST_SLOT_SECOND

static const uint8_t ICCID_1[URDOS_PROFILE_ICCID_LEN] = { 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0xF3 };
static const uint8_t ICCID_2[URDOS_PROFILE_ICCID_LEN] = { 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x31, 0xF1 };

/* ---- the card ---- */

static uint8_t state_of(uint16_t slot)
{
    urdos_profile_about about;

    return urdos_platform_profile_about(test_card_platform(), slot, &about) ? about.state : 0u;
}

static bool nothing_enabled(void)
{
    uint16_t slot;

    for (slot = 0u; slot < test_card_platform()->shape.slots; slot++) {
        if (state_of(slot) == URDOS_PROFILE_ENABLED) {
            return false;
        }
    }
    return true;
}

static void stored(uint8_t state[URDOS_PSMO_STATE_OCTETS])
{
    CHECK(urdos_psmo_state(test_card_platform(), state));
}

static bool flag_is(uint8_t flag)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];

    stored(state);
    return (state[URDOS_PSMO_S_FLAGS] & flag) != 0u;
}

static bool recorded(const uint8_t *iccid)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    uint8_t none[URDOS_PROFILE_ICCID_LEN];

    memset(none, 0, sizeof(none));
    stored(state);
    return (state[URDOS_PSMO_S_FLAGS] & URDOS_PSMO_F_EMERGENCY) != 0u &&
           memcmp(&state[URDOS_PSMO_S_EMERGENCY], (iccid == NULL) ? none : iccid, URDOS_PROFILE_ICCID_LEN) == 0;
}

static void state_written(const uint8_t state[URDOS_PSMO_STATE_OCTETS])
{
    test_work_begins();
    CHECK_EQ_U(urdos_platform_put(test_card_platform(), URDOS_PLATFORM_DEVICE_STATE, state, URDOS_PSMO_STATE_OCTETS), URDOS_PLATFORM_OK);
    test_work_ends();
}

static void two_profiles(void)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK(card.platform != NULL);
    CHECK_EQ_U(run_hex(DECLARE_BOTH), 0x9000u);
    CHECK_EQ_U(run_hex("8010000022" "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" "20"), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK(data_is("01"));
    CHECK_EQ_U(run_hex("01A4040010" ISD_R) | 1u, 0x6127u);
}

static void session_again(void)
{
    CHECK_EQ_U(run_hex(DECLARE_BOTH), 0x9000u);
    CHECK_EQ_U(run_hex("8010000022" "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" "20"), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4040010" ISD_R) | 1u, 0x6127u);
}

static void describe(uint16_t slot, const uint8_t *iccid, uint8_t profile_class, uint8_t ppr)
{
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_describe(test_card_platform(), slot, iccid, profile_class, ppr), URDOS_PLATFORM_OK);
    test_work_ends();
}

/* A profile's metadata: the notify tests' metadata 'A' (a notification for every event), with ecallIndication as asked. */
static void metadata(uint16_t slot, bool ecall)
{
    urdos_es10_profile p;

    CHECK(ns_metadata_of('A', &p));
    p.present |= URDOS_ES10_HAS_ECALL;
    p.ecall = ecall;
    test_work_begins();
    CHECK_EQ_U(urdos_metadata_store(test_card_platform(), slot, &p, 1u), URDOS_PLATFORM_OK);
    test_work_ends();
}

static unsigned others_stored(void)
{
    urdos_notify_census census;

    return urdos_notify_census_of(test_card_platform(), &census) ? census.others : 0xFFFFu;
}

/* The card of the tests with the second profile the Emergency Profile, both with a notification for every event. */
static void with_emergency(void)
{
    two_profiles();
    metadata(0u, false);
    metadata(SLOT_2, true);
}

/* STORE DATA of a request in one block on channel 1, its response fetched: the last status word, the data in out. */
static unsigned es10(const char *request_hex)
{
    static uint8_t request[255];
    static char text[2 * 255 + 32];
    size_t n = hex_bytes(request_hex, request, sizeof(request));
    int w = snprintf(text, sizeof(text), "81E29100%02X", (unsigned)n);
    unsigned sw;
    size_t i;

    for (i = 0u; i < n && w > 0; i++) {
        w += snprintf(text + w, sizeof(text) - (size_t)w, "%02X", request[i]);
    }
    sw = run_hex(text);
    if ((sw & 0xFF00u) == 0x6100u) {
        (void)snprintf(text, sizeof(text), "01C00000%02X", sw & 0xFFu);
        sw = run_hex(text);
    }
    return sw;
}

static const char *request_of(const char *name)
{
    unsigned i;

    for (i = 0u; i < VEC_REQUESTS_COUNT; i++) {
        if (strcmp(VEC_REQUESTS[i].name, name) == 0) {
            return VEC_REQUESTS[i].hex;
        }
    }
    for (i = 0u; i < VEC_OTHER_REQUESTS_COUNT; i++) {
        if (strcmp(VEC_OTHER_REQUESTS[i].name, name) == 0) {
            return VEC_OTHER_REQUESTS[i].hex;
        }
    }
    CHECK(false);
    return "";
}

static const char *answer_of(const char *set, unsigned value)
{
    unsigned i;

    for (i = 0u; i < VEC_ANSWERS_COUNT; i++) {
        if (strcmp(VEC_ANSWERS[i].set, set) == 0 && VEC_ANSWERS[i].value == value) {
            return VEC_ANSWERS[i].hex;
        }
    }
    CHECK(false);
    return "";
}

static const char *other_answer(const char *set, const char *name)
{
    unsigned i;

    for (i = 0u; i < VEC_OTHER_ANSWERS_COUNT; i++) {
        if (strcmp(VEC_OTHER_ANSWERS[i].set, set) == 0 && strcmp(VEC_OTHER_ANSWERS[i].name, name) == 0) {
            return VEC_OTHER_ANSWERS[i].hex;
        }
    }
    CHECK(false);
    return "";
}

/* The rows each test provoked, by function and code: test_codes holds every row of both types to one provocation at least. */
static unsigned provoked[2][128];

static bool answered(const char *request_name, unsigned value, unsigned sw)
{
    const char *set = (request_name[0] == 'E') ? "ENABLE" : "DISABLE";
    unsigned got = es10(request_of(request_name));

    if (got != sw || !data_is(answer_of(set, value))) {
        printf("  %s: status %04X, expected %04X and code %u\n", request_name, got, sw, value);
        return false;
    }
    provoked[(set[0] == 'E') ? 0 : 1][value & 0x7Fu]++;
    return true;
}

static bool other_answered(const char *request_name, const char *set, const char *name)
{
    unsigned got = es10(request_of(request_name));

    if (got != 0x9000u || !data_is(other_answer(set, name))) {
        printf("  %s: status %04X, expected %s of %s\n", request_name, got, name, set);
        return false;
    }
    return true;
}

/* ---- the codec ---- */

/* Every row of both result types: the encoder's octets are the module's, a value that is no row is refused. */
static void test_encoder(void)
{
    uint8_t buffer[16];
    uint8_t expected[16];
    unsigned i;
    unsigned value;

    for (i = 0u; i < VEC_ANSWERS_COUNT; i++) {
        const vec_answer *a = &VEC_ANSWERS[i];
        uint8_t tag = (strcmp(a->set, "ENABLE") == 0) ? URDOS_EMERGENCY_ENABLE_TAG : URDOS_EMERGENCY_DISABLE_TAG;
        size_t n = hex_bytes(a->hex, expected, sizeof(expected));
        const uint8_t *data;
        size_t len = 0u;
        urdos_der_out w;

        CHECK(urdos_emergency_code_known(tag, (uint8_t)a->value));
        urdos_der_out_begin(&w, buffer, sizeof(buffer));
        urdos_emergency_encode(&w, tag, (uint8_t)a->value);
        data = urdos_der_out_data(&w, &len);
        CHECK(data != NULL && len == n && memcmp(data, expected, n) == 0);
    }
    /* The rows of the header are the module's, in its order and no more: five each. */
    {
        static const uint8_t enable_rows[] = {
#define ROW(name, value) (value),
            URDOS_EMERGENCY_ENABLE_RESULTS(ROW)
        };
        static const uint8_t disable_rows[] = { URDOS_EMERGENCY_DISABLE_RESULTS(ROW)
#undef ROW
        };
        unsigned e = 0u;
        unsigned d = 0u;

        for (i = 0u; i < VEC_ANSWERS_COUNT; i++) {
            if (strcmp(VEC_ANSWERS[i].set, "ENABLE") == 0) {
                CHECK(e < sizeof(enable_rows) && enable_rows[e] == VEC_ANSWERS[i].value);
                e++;
            } else {
                CHECK(d < sizeof(disable_rows) && disable_rows[d] == VEC_ANSWERS[i].value);
                d++;
            }
        }
        CHECK_EQ_U(e, sizeof(enable_rows));
        CHECK_EQ_U(d, sizeof(disable_rows));
    }
    for (value = 0u; value < 256u; value++) {
        bool row = false;
        urdos_der_out w;

        for (i = 0u; i < VEC_ANSWERS_COUNT; i++) {
            row = row || (strcmp(VEC_ANSWERS[i].set, "ENABLE") == 0 && VEC_ANSWERS[i].value == value);
        }
        CHECK(urdos_emergency_code_known(URDOS_EMERGENCY_ENABLE_TAG, (uint8_t)value) == row);
        if (!row) {
            urdos_der_out_begin(&w, buffer, sizeof(buffer));
            urdos_emergency_encode(&w, URDOS_EMERGENCY_ENABLE_TAG, (uint8_t)value);
            CHECK(!w.ok);
        }
    }
    CHECK(!urdos_emergency_code_known(0x5Au, 0u));
}

/* The request: both forms whole; nothing, one octet, a cut header, an over-claiming length, the wrong tag, a member not BOOLEAN. */
static void test_decoder(void)
{
    static const struct {
        const char *hex;
        uint8_t tag;
        bool fits;
        bool refresh;
    } cases[] = {
        { "BF5B03800100", 91u, true, false },
        { "BF5B038001FF", 91u, true, true },
        { "BF5C038001FF", 92u, true, true },
        /* A later member is passed over (the module's EXTENSIBILITY IMPLIED). */
        { "BF5B06800100810100", 91u, true, false },
        { "", 91u, false, false },
        { "BF", 91u, false, false },
        { "BF5B", 91u, false, false },
        { "BF5B04800100", 91u, false, false },
        { "BF5B03800100", 92u, false, false },
        { "BF5C03800100", 91u, false, false },
        { "BF5B03810100", 91u, false, false },
        { "BF5B00", 91u, false, false },
        { "BF5B0480020000", 91u, false, false },
        { "BF5B03800100", 90u, false, false },
        { "BF5B0380010000", 91u, false, false },
    };
    uint8_t request[16];
    unsigned i;

    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t n = hex_bytes(cases[i].hex, request, sizeof(request));
        bool refresh = true;
        bool fits = urdos_emergency_decode(request, n, cases[i].tag, &refresh);

        if (fits != cases[i].fits || (fits && refresh != cases[i].refresh) || (!fits && refresh)) {
            CHECK(false);
            printf("  the request %s as [%u]: %s\n", cases[i].hex, cases[i].tag, fits ? "read" : "refused");
        }
    }
    CHECK(!urdos_emergency_decode(NULL, 0u, 91u, &(bool){ false }));
    /* Through the card: '6A 80' for each request cut. */
    two_profiles();
    CHECK_EQ_U(es10("BF5B0380010"), 0x6A80u);
    CHECK_EQ_U(es10("BF5C0480010000"), 0x6A80u);
}

/* ---- the two functions ---- */

static void test_enable_disable(void)
{
    unsigned others;
    uint8_t state[URDOS_PSMO_STATE_OCTETS];

    /* No Emergency Profile on the card: ecallNotAvailable, both functions ("Emergency Profile does not exist"). */
    two_profiles();
    metadata(0u, false);
    CHECK(answered("ENABLE_NOW", URDOS_EMERGENCY_ENABLE_ECALL_NOT_AVAILABLE, 0x9000u));
    CHECK(answered("DISABLE_NOW", URDOS_EMERGENCY_DISABLE_ECALL_NOT_AVAILABLE, 0x9000u));
    CHECK(!urdos_emergency_active(&card));
    CHECK(urdos_emergency_supported(&card));

    /* The Emergency Profile disabled: DisableEmergencyProfile answers profileNotInEnabledState; a proactive session, catBusy. */
    with_emergency();
    CHECK(answered("DISABLE_NOW", URDOS_EMERGENCY_DISABLE_PROFILE_NOT_IN_ENABLED_STATE, 0x9000u));
    card.proactive.state = URDOS_PROACTIVE_FETCHED;
    CHECK(answered("ENABLE_NOW", URDOS_EMERGENCY_ENABLE_CAT_BUSY, 0x9000u));
    CHECK(answered("ENABLE_REFRESH", URDOS_EMERGENCY_ENABLE_CAT_BUSY, 0x9000u));
    card.proactive.state = URDOS_PROACTIVE_IDLE;
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);

    /* A rollback granted before it: "Reset any authorisation previously granted to use the Profile Rollback Mechanism". */
    stored(state);
    state[URDOS_PSMO_S_FLAGS] = (uint8_t)(state[URDOS_PSMO_S_FLAGS] | URDOS_PSMO_F_ROLLBACK);
    memcpy(&state[URDOS_PSMO_S_ROLLBACK], ICCID_2, URDOS_PROFILE_ICCID_LEN);
    state_written(state);

    /* At once: the Emergency Profile enabled, the image's profile disabled and recorded, no notification of either. */
    others = others_stored();
    CHECK(answered("ENABLE_NOW", URDOS_EMERGENCY_ENABLE_OK, 0x9000u));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_DISABLED);
    CHECK(card.profile->slot == SLOT_2);
    CHECK(recorded(ICCID_1));
    CHECK(!flag_is(URDOS_PSMO_F_ROLLBACK));
    CHECK_EQ_U(others_stored(), others);
    CHECK(urdos_emergency_active(&card));
    CHECK(answered("ENABLE_NOW", URDOS_EMERGENCY_ENABLE_PROFILE_NOT_IN_DISABLED_STATE, 0x9000u));

    /* "it remains enabled even after restart of the IoT Device". */
    CHECK(power_cycle());
    session_again();
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);

    /* While it is enabled: eUICCMemoryReset is ecallActive (clause 5.9.5), ES10c cannot switch away from it (stand-in E3-8). */
    CHECK_EQ_U(es10(VEC_RESET_REQUEST), 0x9000u);
    CHECK(data_is(VEC_RESET_ECALL_ACTIVE));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    CHECK(other_answered("ENABLE_ICCID_1", "ENABLE_PROFILE", "undefinedError"));
    CHECK(other_answered("DISABLE_ICCID_2", "DISABLE_PROFILE", "undefinedError"));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);

    /* DisableEmergencyProfile: catBusy first, then the recorded profile enabled again, no notification. */
    card.proactive.state = URDOS_PROACTIVE_FETCHED;
    CHECK(answered("DISABLE_NOW", URDOS_EMERGENCY_DISABLE_CAT_BUSY, 0x9000u));
    card.proactive.state = URDOS_PROACTIVE_IDLE;
    others = others_stored();
    CHECK(answered("DISABLE_NOW", URDOS_EMERGENCY_DISABLE_OK, 0x9000u));
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);
    CHECK(card.profile->slot == 0u);
    CHECK_EQ_U(others_stored(), others);
    CHECK(!urdos_emergency_active(&card));
    CHECK(answered("DISABLE_NOW", URDOS_EMERGENCY_DISABLE_PROFILE_NOT_IN_ENABLED_STATE, 0x9000u));

    /* With the refresh flag: marked and REFRESH ('91 0B'); carried out at the reset ("or upon reset of the eUICC"), quiet. */
    with_emergency();
    others = others_stored();
    CHECK(answered("ENABLE_REFRESH", URDOS_EMERGENCY_ENABLE_OK, 0x910Bu));
    {
        uint16_t off = 0u;
        uint16_t on = 0u;

        CHECK(urdos_platform_marked(test_card_platform(), &off, &on) && off == 0u && on == SLOT_2);
    }
    CHECK_EQ_U(run_hex("801200000B"), 0x9000u);
    CHECK(out_len == 13u && out[0] == 0xD0u && out[5] == 0x01u && out[6] == URDOS_REFRESH_PROFILE_STATE_CHANGE);
    CHECK(power_cycle());
    session_again();
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(others_stored(), others);
    CHECK(answered("DISABLE_REFRESH", URDOS_EMERGENCY_DISABLE_OK, 0x910Bu));
    CHECK(power_cycle());
    session_again();
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(others_stored(), others);

    /* A change that waits for its REFRESH: '69 85' (SGP.22 v2.7 clause 5.7.2), both functions. */
    with_emergency();
    CHECK(answered("ENABLE_REFRESH", URDOS_EMERGENCY_ENABLE_OK, 0x910Bu));
    CHECK_EQ_U(es10(request_of("ENABLE_NOW")), 0x6985u);
    CHECK_EQ_U(es10(request_of("DISABLE_NOW")), 0x6985u);

    /* No profile enabled before it: none recorded, and none enabled after it. */
    with_emergency();
    test_work_begins();
    CHECK_EQ_U(urdos_platform_switch(test_card_platform(), 0u, URDOS_SLOT_NONE), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(power_cycle());
    session_again();
    CHECK(answered("ENABLE_NOW", URDOS_EMERGENCY_ENABLE_OK, 0x9000u));
    CHECK(recorded(NULL));
    CHECK(answered("DISABLE_NOW", URDOS_EMERGENCY_DISABLE_OK, 0x9000u));
    CHECK(nothing_enabled());

    /* The recorded profile deleted meanwhile: the Emergency Profile is disabled and no profile enabled. */
    with_emergency();
    CHECK(answered("ENABLE_NOW", URDOS_EMERGENCY_ENABLE_OK, 0x9000u));
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_drop(test_card_platform(), 0u), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(answered("DISABLE_NOW", URDOS_EMERGENCY_DISABLE_OK, 0x9000u));
    CHECK(nothing_enabled());

    /* A state this code did not write: '6F 00', nothing changed. */
    with_emergency();
    stored(state);
    state[URDOS_PSMO_S_VERSION] = 0x7Fu;
    state_written(state);
    CHECK_EQ_U(es10(request_of("ENABLE_NOW")), 0x6F00u);
    CHECK_EQ_U(es10(request_of("DISABLE_NOW")), 0x6F00u);
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);

    /* undefinedError: a profile whose metadata does not read, so the card cannot tell whether it is the Emergency Profile. */
    with_emergency();
    {
        static const uint8_t bad = 0x99u;

        test_work_begins();
        CHECK_EQ_U(urdos_platform_file_write(test_card_platform(), URDOS_PLATFORM_FILE_METADATA(0u), 0u, &bad, 1u), URDOS_PLATFORM_OK);
        test_work_ends();
    }
    CHECK(answered("ENABLE_NOW", URDOS_EMERGENCY_ENABLE_UNDEFINED_ERROR, 0x9000u));
    CHECK(answered("DISABLE_NOW", URDOS_EMERGENCY_DISABLE_UNDEFINED_ERROR, 0x9000u));
    printf("the Emergency Mechanism: EnableEmergencyProfile and DisableEmergencyProfile, at once and with REFRESH, each code\n");
}

/* The rows of both result types: each answered by a test above. */
static void test_codes(void)
{
    unsigned i;

    for (i = 0u; i < VEC_ANSWERS_COUNT; i++) {
        unsigned f = (strcmp(VEC_ANSWERS[i].set, "ENABLE") == 0) ? 0u : 1u;

        if (provoked[f][VEC_ANSWERS[i].value & 0x7Fu] == 0u) {
            CHECK(false);
            printf("  %s %s: no test provoked it\n", VEC_ANSWERS[i].set, VEC_ANSWERS[i].name);
        }
    }
    printf("enableEmergencyProfileResult and disableEmergencyProfileResult: %u of %u rows answered by a test\n", VEC_ANSWERS_COUNT,
           VEC_ANSWERS_COUNT);
}

/* What the other pieces ask: StoreMetadata's step 1, ecallActive, the quiet switch, the PSMOs and ImmediateEnable beside it. */
static void test_beside(void)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    urdos_eim_run run;
    urdos_eim_result result;
    urdos_eim_operation op;
    static uint8_t scratch[256];

    /* StoreMetadata with ecallIndication TRUE: allowed while the card holds no Emergency Profile, the installing slot left out. */
    two_profiles();
    metadata(0u, false);
    metadata(SLOT_2, false);
    CHECK(urdos_emergency_may_store(&card, SLOT_2));
    metadata(SLOT_2, true);
    CHECK(!urdos_emergency_may_store(&card, 0u));
    CHECK(urdos_emergency_may_store(&card, SLOT_2));
    CHECK(!urdos_emergency_may_store(NULL, 0u));
    CHECK(urdos_emergency_is(&card, SLOT_2) && !urdos_emergency_is(&card, 0u) && !urdos_emergency_is(&card, URDOS_SLOT_NONE));
    CHECK(urdos_emergency_quiet(&card, 0u, SLOT_2) && urdos_emergency_quiet(&card, SLOT_2, URDOS_SLOT_NONE) && !urdos_emergency_quiet(&card, 0u, 1u));

    /* While it is enabled: a PSMO enable or a disable of it is undefinedError, ImmediateEnable is undefinedError. */
    CHECK(answered("ENABLE_NOW", URDOS_EMERGENCY_ENABLE_OK, 0x9000u));
    memset(&run, 0, sizeof(run));
    run.scratch = scratch;
    run.scratch_len = sizeof(scratch);
    memset(&op, 0, sizeof(op));
    op.kind = URDOS_EIM_PSMO_ENABLE;
    op.iccid = ICCID_1;
    test_work_begins();
    CHECK_EQ_U(urdos_psmo_execute(&card, &run, &op, &result), URDOS_EIM_STEP_STOP);
    test_work_ends();
    CHECK_EQ_U(result.code, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
    memset(&run, 0, sizeof(run));
    op.kind = URDOS_EIM_PSMO_DISABLE;
    op.iccid = ICCID_2;
    test_work_begins();
    CHECK_EQ_U(urdos_psmo_execute(&card, &run, &op, &result), URDOS_EIM_STEP_STOP);
    test_work_ends();
    CHECK_EQ_U(result.code, URDOS_EIM_DISABLE_UNDEFINED_ERROR);
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    /* A download's context granting the image's profile (now disabled) immediate enabling: refused while the Emergency Profile is. */
    stored(state);
    state[URDOS_PSMO_S_FLAGS] = (uint8_t)(state[URDOS_PSMO_S_FLAGS] | URDOS_PSMO_F_CONTEXT | URDOS_PSMO_F_GRANT);
    memcpy(&state[URDOS_PSMO_S_GRANT], ICCID_1, URDOS_PROFILE_ICCID_LEN);
    state_written(state);
    CHECK(other_answered("IMMEDIATE_NOW", "IMMEDIATE", "undefinedError"));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    /* A memory reset deleting profiles drops the record (urdos_psmo_reset_mechanisms). */
    CHECK(recorded(ICCID_1));
    test_work_begins();
    CHECK(urdos_psmo_reset_mechanisms(test_card_platform()));
    test_work_ends();
    CHECK(!flag_is(URDOS_PSMO_F_EMERGENCY));
    printf("beside the Emergency Mechanism: StoreMetadata's step 1, the quiet switch, the PSMOs and ImmediateEnable refused\n");
}

/* ---- the power cuts ---- */

typedef void ready_fn(void);
typedef void act_fn(void);
typedef bool judge_fn(void);

static void cut_everywhere(const char *what, ready_fn *ready, act_fn *act, judge_fn *before, judge_fn *after)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned long total;
    unsigned long cut;
    unsigned seen_before = 0u;
    unsigned seen_after = 0u;

    ready();
    memcpy(image, card_flash.bytes, card_flash.api.size);
    card_flash.ops = 0;
    act();
    total = card_flash.ops;
    if (!(total >= 1u && after())) {
        CHECK(false);
        printf("  %s: %lu flash operations, and not the state after it\n", what, total);
        return;
    }
    for (cut = 1u; cut <= total * 3u; cut++) {
        bool b;
        bool a;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
        act();
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        b = before();
        a = after();
        if (b == a) {
            CHECK(false);
            printf("  %s cut at operation %lu: neither before nor after\n", what, cut);
            return;
        }
        seen_before += b ? 1u : 0u;
        seen_after += a ? 1u : 0u;
        CHECK(!card_flash.violation);
    }
    CHECK(seen_before > 0u);
    CHECK_EQ_U(seen_before + seen_after, total * 3u);
    printf("%s, the power cut at each of its %lu flash operations in 3 styles: %u times before, %u times after\n", what, total, seen_before,
           seen_after);
}

static void ready_enable(void)
{
    with_emergency();
    CHECK(power_cycle());
}

static void act_enable(void)
{
    session_again();
    (void)es10(request_of("ENABLE_NOW"));
}

static void act_enable_refresh(void)
{
    session_again();
    (void)es10(request_of("ENABLE_REFRESH"));
}

/* With REFRESH the command leaves the marks and the record; the power cycle after it (the loop's) carries the marks out. */
static bool enable_refresh_after(void)
{
    uint16_t off = 0u;
    uint16_t on = 0u;
    bool marked = urdos_platform_marked(test_card_platform(), &off, &on) && off == 0u && on == SLOT_2;

    return (marked || (state_of(SLOT_2) == URDOS_PROFILE_ENABLED && state_of(0u) == URDOS_PROFILE_DISABLED)) && recorded(ICCID_1);
}

static bool enable_before(void)
{
    return state_of(0u) == URDOS_PROFILE_ENABLED && state_of(SLOT_2) == URDOS_PROFILE_DISABLED && !flag_is(URDOS_PSMO_F_EMERGENCY);
}

/* The power cycle after the act carries a mark out, so with REFRESH the state after is the switch made too. */
static bool enable_after(void)
{
    return state_of(SLOT_2) == URDOS_PROFILE_ENABLED && state_of(0u) == URDOS_PROFILE_DISABLED && recorded(ICCID_1);
}

static void ready_disable(void)
{
    with_emergency();
    CHECK(answered("ENABLE_NOW", URDOS_EMERGENCY_ENABLE_OK, 0x9000u));
    CHECK(power_cycle());
}

static void act_disable(void)
{
    session_again();
    (void)es10(request_of("DISABLE_NOW"));
}

static bool disable_before(void)
{
    return state_of(SLOT_2) == URDOS_PROFILE_ENABLED && state_of(0u) == URDOS_PROFILE_DISABLED;
}

static bool disable_after(void)
{
    return state_of(0u) == URDOS_PROFILE_ENABLED && state_of(SLOT_2) == URDOS_PROFILE_DISABLED;
}

static void test_power_cuts(void)
{
    cut_everywhere("EnableEmergencyProfile", ready_enable, act_enable, enable_before, enable_after);
    cut_everywhere("EnableEmergencyProfile with REFRESH, marked and carried out at the reset", ready_enable, act_enable_refresh, enable_before,
                   enable_refresh_after);
    cut_everywhere("DisableEmergencyProfile", ready_disable, act_disable, disable_before, disable_after);
}

/* ---- the rules in core/src/psmo.c ---- */

#define ADD_EIM1 "BF5715" "A013" "3011" "800465696D31" "830101" "A506A00400000000"

/* ProfileRollback (clause 5.9.16): a grant with no profile recorded disables the current one and enables none. */
static void test_rollback_none(void)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    urdos_eim_result results[1];
    urdos_eim_answer a;

    two_profiles();
    CHECK_EQ_U(es10(ADD_EIM1), 0x9000u);
    CHECK(data_is("BF5704A0020500"));
    /* The basis an enable's package leaves, as tests/test_psmo.c keeps it, and a grant that names no profile. */
    memset(results, 0, sizeof(results));
    results[0].kind = URDOS_EIM_RESULT_ENABLE;
    results[0].code = URDOS_EIM_ENABLE_OK;
    memset(&a, 0, sizeof(a));
    a.eim_id.data = (const uint8_t *)"eim1";
    a.eim_id.length = 4u;
    a.counter = 1u;
    a.seq_number = 0x7FFFFFFFu;
    a.results = results;
    a.count = 1u;
    CHECK(urdos_tx_begin(urdos_card_tx(&card)));
    CHECK_EQ_U(urdos_eim_rollback_basis_keep(&card, &a, 0u), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_commit(urdos_card_tx(&card)));
    stored(state);
    state[URDOS_PSMO_S_FLAGS] = (uint8_t)(state[URDOS_PSMO_S_FLAGS] | URDOS_PSMO_F_ROLLBACK);
    memset(&state[URDOS_PSMO_S_ROLLBACK], 0, URDOS_PROFILE_ICCID_LEN);
    state_written(state);
    CHECK_EQ_U(es10(request_of("ROLLBACK_NOW")), 0x9000u);
    /* 'BF58' len, cmdResult ok [0] and the package result made again behind it. */
    CHECK(out_len > 8u && out[0] == 0xBFu && out[1] == 0x58u && out[3] == 0x02u && out[4] == 0x01u && out[5] == 0x00u);
    CHECK(nothing_enabled());
    CHECK(!flag_is(URDOS_PSMO_F_ROLLBACK));
    printf("ProfileRollback with no profile recorded: the current one disabled, none enabled, ok\n");
}

/* SGP.22 v2.7 clause 2.4.5.2: a Provisioning Profile is enabled though the enabled Operational Profile has ppr1. */
static void test_provisioning(void)
{
    urdos_eim_run run;
    urdos_eim_result result;
    urdos_eim_operation op;
    static uint8_t scratch[256];
    unsigned c;

    for (c = 0u; c < 2u; c++) {
        uint8_t target_class = (c == 0u) ? (uint8_t)URDOS_ES10_CLASS_PROVISIONING : (uint8_t)URDOS_ES10_CLASS_OPERATIONAL;
        uint16_t off = 0u;
        uint16_t on = 0u;

        /* The eIM's enable (clause 3.4.1, clause 5.13.1). */
        two_profiles();
        describe(0u, ICCID_1, URDOS_ES10_CLASS_OPERATIONAL, (uint8_t)URDOS_ES10_BIT(URDOS_ES10_PPR1));
        describe(SLOT_2, ICCID_2, target_class, 0u);
        memset(&run, 0, sizeof(run));
        run.scratch = scratch;
        run.scratch_len = sizeof(scratch);
        memset(&op, 0, sizeof(op));
        op.kind = URDOS_EIM_PSMO_ENABLE;
        op.iccid = ICCID_2;
        test_work_begins();
        (void)urdos_psmo_execute(&card, &run, &op, &result);
        test_work_ends();
        CHECK_EQ_U(result.code, (c == 0u) ? URDOS_EIM_ENABLE_OK : URDOS_EIM_ENABLE_DISALLOWED_BY_POLICY);
        CHECK(urdos_platform_marked(test_card_platform(), &off, &on) == (c == 0u));
        /* ES10c.EnableProfile (stand-in E3-9): the same reading. */
        two_profiles();
        describe(0u, ICCID_1, URDOS_ES10_CLASS_OPERATIONAL, (uint8_t)URDOS_ES10_BIT(URDOS_ES10_PPR1));
        describe(SLOT_2, ICCID_2, target_class, 0u);
        CHECK(other_answered("ENABLE_ICCID_2", "ENABLE_PROFILE", (c == 0u) ? "ok" : "disallowedByPolicy"));
        CHECK_EQ_U(state_of(SLOT_2), (c == 0u) ? URDOS_PROFILE_ENABLED : URDOS_PROFILE_DISABLED);
    }
    printf("ppr1 of the enabled profile: a Provisioning Profile enabled, an Operational one disallowedByPolicy, both routes\n");
}

/* Clause 5.9.6: immediate enabling granted only without a MatchingID in ctxParams1. */
static void test_matching_id(void)
{
    unsigned m;

    for (m = 0u; m < 2u; m++) {
        uint8_t oid[16];
        size_t oid_len;

        two_profiles();
        CHECK(other_answered("CONFIGURE_ALL", "CONFIGURE", "ok"));
        oid_len = hex_bytes(VEC_OID_CONTENT, oid, sizeof(oid));
        memset(&card.isdr.session.dp_auth, 0, sizeof(card.isdr.session.dp_auth));
        memcpy(card.isdr.session.dp_auth.oid, oid, oid_len);
        card.isdr.session.dp_auth.oid_len = (uint8_t)oid_len;
        memcpy(card.isdr.session.address, VEC_ADDRESS, strlen(VEC_ADDRESS));
        card.isdr.session.address_len = (uint8_t)strlen(VEC_ADDRESS);
        urdos_psmo_matching_id(&card, m == 1u);
        test_work_begins();
        CHECK(urdos_psmo_installed(&card, SLOT_2));
        test_work_ends();
        CHECK(flag_is(URDOS_PSMO_F_CONTEXT));
        CHECK(flag_is(URDOS_PSMO_F_GRANT) == (m == 0u));
    }
    /* A new card session forgets it. */
    urdos_psmo_matching_id(&card, true);
    CHECK(power_cycle());
    CHECK(!card.matching_id);
    printf("immediate enabling: granted from the default SM-DP+ without a MatchingID, not with one\n");
}

void test_emergency(void)
{
    test_encoder();
    test_decoder();
    test_enable_disable();
    test_beside();
    test_codes();
    test_power_cuts();
    test_rollback_none();
    test_provisioning();
    test_matching_id();
    CHECK(power_cycle());
}
