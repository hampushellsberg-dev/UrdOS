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
 * UrdOS tests: the PSMOs and the IPA's own functions (core/src/psmo.c), GSMA SGP.32 v1.3
 * clauses 2.11.1.1.3, 2.11.2.1, 3.4.1 to 3.4.7, 5.9.15 to 5.9.17, 5.9.20, 5.9.21, 5.9.24, 5.13.
 *
 * The octets are a second implementation's: tools/vectors/psmo.py has asn1tools write every request the tests
 * send, every response of the six IPA functions with each of their codes, and the packages of the scenarios with
 * the EuiccPackageResultDataSigned each owes (tests/vectors/psmo.inc). A listProfileInfo and a getRAT are held
 * to what the card's own GetProfilesInfo and GetRAT answer, octet for octet. The PSMOs run as an eUICC Package
 * runs them: decoded by the codec from the package's octets in the ISD-R's request buffer, one transaction for
 * all of them, a unit harness of the executors (the whole package, signed, is tests/test_eim_package.c's). An
 * eIM is configured by AddInitialEim and ProfileRollback's result is made by urdos_eim_result_issue from the
 * basis the harness keeps as LoadEuiccPackage does (urdos_eim_rollback_basis_keep).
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
#include "urdos/es10_profile.h"
#include "urdos/metadata.h"
#include "urdos/notify.h"
#include "urdos/platform.h"
#include "urdos/toolkit.h"

#include "vectors/psmo.inc"

#define ISD_R "A0000005591010FFFFFFFF8900000100"
#define USIM "A0000000871002FF49FF0589"
#define DECLARE_IPAD "80AA000005A903840101"
#define SLOT_2 TEST_SLOT_SECOND

static const uint8_t ICCID_1[URDOS_PROFILE_ICCID_LEN] = { 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0xF3 };
static const uint8_t ICCID_2[URDOS_PROFILE_ICCID_LEN] = { 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x31, 0xF1 };

static uint8_t scratch[1536];

/* ---- the card ---- */

static uint8_t state_of(uint16_t slot)
{
    urdos_profile_about about;

    return urdos_platform_profile_about(test_card_platform(), slot, &about) ? about.state : 0u;
}

static bool marked_as(uint16_t off, uint16_t on)
{
    uint16_t o = 0u;
    uint16_t n = 0u;
    bool any = urdos_platform_marked(test_card_platform(), &o, &n);

    return (off == URDOS_SLOT_NONE && on == URDOS_SLOT_NONE) ? !any : (any && o == off && n == on);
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

static unsigned deletes_marked(void)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];

    stored(state);
    return state[URDOS_PSMO_S_DELETES];
}

/* The card with two profiles (the image's enabled in slot 0, the second disabled in slot 2), an IPAd declared, a TERMINAL
 * PROFILE that offers REFRESH and its "eUICC Profile State Change" mode, the ISD-R on channel 1. No eIM, no package kept. */
static void two_profiles(void)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK(card.platform != NULL);
    CHECK_EQ_U(run_hex(DECLARE_IPAD), 0x9000u);
    CHECK_EQ_U(run_hex("8010000022" "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" "20"), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK(data_is("01"));
    CHECK_EQ_U(run_hex("01A4040010" ISD_R), 0x6127u);
}

/* After a power cycle or a card started again: the device's activation, the ISD-R on channel 1 again. */
static void session_again(void)
{
    CHECK_EQ_U(run_hex(DECLARE_IPAD), 0x9000u);
    CHECK_EQ_U(run_hex("8010000022" "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" "20"), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    /* The ISD-R's File Control Information is one octet shorter with no profile enabled. */
    CHECK_EQ_U(run_hex("01A4040010" ISD_R) | 1u, 0x6127u);
}

/* A profile's class and rules written to the registry. */
static void describe(uint16_t slot, const uint8_t *iccid, uint8_t profile_class, uint8_t ppr)
{
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_describe(test_card_platform(), slot, iccid, profile_class, ppr), URDOS_PLATFORM_OK);
    test_work_ends();
}

/* A profile's metadata of SGP.32 v1.3 clause 4.4: the three booleans of these mechanisms, a provider and a name. */
static void metadata(uint16_t slot, bool ecall, bool attribute, bool allowed)
{
    static const uint8_t provider[] = { 'P', 'r', 'o', 'v' };
    static const uint8_t name[] = { 'N', 'a', 'm', 'e' };
    urdos_es10_profile p;

    memset(&p, 0, sizeof(p));
    p.present = URDOS_ES10_HAS_PROVIDER | URDOS_ES10_HAS_NAME | URDOS_ES10_HAS_ECALL | URDOS_ES10_HAS_FALLBACK_ATTRIBUTE | URDOS_ES10_HAS_FALLBACK_ALLOWED;
    p.provider = provider;
    p.provider_len = sizeof(provider);
    p.name = name;
    p.name_len = sizeof(name);
    p.ecall = ecall;
    p.fallback_attribute = attribute;
    p.fallback_allowed = allowed;
    test_work_begins();
    CHECK_EQ_U(urdos_metadata_store(test_card_platform(), slot, &p, 1u), URDOS_PLATFORM_OK);
    test_work_ends();
}

/* A notification configuration with one for the deletion, from the notify tests' metadata 'A'. */
static void notifying(uint16_t slot)
{
    urdos_es10_profile b;

    CHECK(ns_metadata_of('A', &b));
    test_work_begins();
    CHECK_EQ_U(urdos_metadata_store(test_card_platform(), slot, &b, 1u), URDOS_PLATFORM_OK);
    test_work_ends();
}

static unsigned others_stored(void)
{
    urdos_notify_census census;

    return urdos_notify_census_of(test_card_platform(), &census) ? census.others : 0xFFFFu;
}

/* ---- a package's operations, run as the loader runs them ---- */

typedef struct {
    urdos_eim_run run;
    urdos_eim_result results[8];
    size_t count;
    urdos_eim_step last;
    bool committed;
} package_run;

/* The PSMOs of a package's octets: decoded from the ISD-R's request buffer, executed until one stops, in one transaction. */
static void run_package(const uint8_t *request, size_t len, package_run *p, size_t scratch_len)
{
    urdos_eim_package package;
    urdos_eim_operation operation;
    size_t at = 0u;

    memset(p, 0, sizeof(*p));
    p->run.scratch = scratch;
    p->run.scratch_len = scratch_len;
    CHECK(len <= sizeof(card.isdr.request));
    memcpy(card.isdr.request, request, len);
    CHECK_EQ_U(urdos_eim_decode_package(card.isdr.request, len, &package), URDOS_EIM_FINE);
    CHECK(urdos_tx_begin(urdos_card_tx(&card)));
    CHECK(urdos_psmo_rollback_reset(&card));
    p->last = URDOS_EIM_STEP_DONE;
    while (p->count < 8u && urdos_eim_package_next(&package, &at, &operation) == URDOS_EIM_FINE) {
        p->last = urdos_psmo_execute(&card, &p->run, &operation, &p->results[p->count++]);
        if (p->last != URDOS_EIM_STEP_DONE) {
            break;
        }
    }
    if (p->last == URDOS_EIM_STEP_FAILED) {
        urdos_tx_abort(urdos_card_tx(&card));
    } else {
        p->committed = urdos_tx_commit(urdos_card_tx(&card));
        CHECK(p->committed);
    }
}

/*
 * eim1 by AddInitialEim over STORE DATA (SGP.32 v1.3 clause 5.9.4): eimId "eim1" [0], counterValue 1 [3], and
 * eimPublicKeyData [5] eimPublicKey [0] of four octets (the card keeps the key as it comes; no package of this file is
 * verified with it). No CI named: the card signs for it with its first CI's key.
 */
static unsigned es10(const char *request_hex);
static void run_scenario(const char *name, package_run *p);
static bool hook_answered(const char *name);

#define ADD_EIM1 "BF5715" "A013" "3011" "800465696D31" "830101" "A506A00400000000"

static void with_eim(void)
{
    /* addInitialEimOk [0] with addOk NULL for the one entry (the module, AUTOMATIC TAGS). */
    CHECK_EQ_U(es10(ADD_EIM1), 0x9000u);
    CHECK(data_is("BF5704A0020500"));
}

/*
 * After a run of ENABLE_ROLLBACK: the basis of ProfileRollback kept as LoadEuiccPackage keeps it (eim1, counter 1, the
 * run's results, a sequence number its result never took), in a transaction of its own.
 */
static void basis_of(const package_run *p)
{
    urdos_eim_answer a;

    memset(&a, 0, sizeof(a));
    a.eim_id.data = (const uint8_t *)"eim1";
    a.eim_id.length = 4u;
    a.counter = 1u;
    a.seq_number = 0x7FFFFFFFu;
    a.results = p->results;
    a.count = p->count;
    CHECK(urdos_tx_begin(urdos_card_tx(&card)));
    CHECK_EQ_U(urdos_eim_rollback_basis_keep(&card, &a, 0u), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_commit(urdos_card_tx(&card)));
}

/* ENABLE_ROLLBACK with an eIM configured and the basis kept: what LoadEuiccPackage leaves for ProfileRollback. */
static void granted(package_run *p)
{
    with_eim();
    run_scenario("ENABLE_ROLLBACK", p);
    basis_of(p);
}

static void run_package_hex(const char *hex, package_run *p)
{
    static uint8_t request[URDOS_ISDR_REQUEST_MAX];
    size_t n = hex_bytes(hex, request, sizeof(request));

    run_package(request, n, p, sizeof(scratch));
}

/* EuiccPackageResultDataSigned of the run under the vectors' head (eimId "eim1", counterValue 1, seqNumber 7), as hex. */
static bool result_is(const package_run *p, const char *expected_hex)
{
    static uint8_t buffer[2048];
    static uint8_t expected[2048];
    urdos_eim_answer answer;
    urdos_eim_signing signing;
    urdos_der_out w;
    size_t n = hex_bytes(expected_hex, expected, sizeof(expected));

    memset(&answer, 0, sizeof(answer));
    answer.eim_id.data = (const uint8_t *)"eim1";
    answer.eim_id.length = 4u;
    answer.counter = 1u;
    answer.seq_number = 7u;
    answer.results = p->results;
    answer.count = p->count;
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_eim_result_data(&w, &answer, 64u, &signing);
    if (!w.ok || signing.length != n || memcmp(signing.data, expected, n) != 0) {
        size_t i;

        printf("  result data:");
        for (i = 0u; w.ok && i < signing.length; i++) {
            printf("%02X", signing.data[i]);
        }
        printf("\n");
        return false;
    }
    return true;
}

static const vec_scenario *scenario(const char *name)
{
    unsigned i;

    for (i = 0u; i < VEC_SCENARIOS_COUNT; i++) {
        if (strcmp(VEC_SCENARIOS[i].name, name) == 0) {
            return &VEC_SCENARIOS[i];
        }
    }
    CHECK(false);
    return &VEC_SCENARIOS[0];
}

static void run_scenario(const char *name, package_run *p)
{
    const vec_scenario *s = scenario(name);

    run_package_hex(s->package, p);
    if (!result_is(p, s->result)) {
        CHECK(false);
        printf("  scenario %s\n", name);
    }
}

/* One PSMO built by hand, executed in a transaction of its own within a run the caller keeps. */
static urdos_eim_step one(urdos_eim_run *run, const urdos_eim_operation *operation, urdos_eim_result *result)
{
    urdos_eim_step step;

    CHECK(urdos_tx_begin(urdos_card_tx(&card)));
    step = urdos_psmo_execute(&card, run, operation, result);
    if (step == URDOS_EIM_STEP_FAILED) {
        urdos_tx_abort(urdos_card_tx(&card));
    } else {
        CHECK(urdos_tx_commit(urdos_card_tx(&card)));
    }
    return step;
}

static urdos_eim_operation op_iccid(uint16_t kind, const uint8_t *iccid, bool rollback)
{
    urdos_eim_operation op;

    memset(&op, 0, sizeof(op));
    op.kind = kind;
    op.iccid = iccid;
    op.rollback = rollback;
    return op;
}

static void fresh_run(urdos_eim_run *run)
{
    memset(run, 0, sizeof(*run));
    run->scratch = scratch;
    run->scratch_len = sizeof(scratch);
}

/* ---- the IPA's functions through STORE DATA on channel 1 ---- */

static const char *request_of(const char *name)
{
    unsigned i;

    for (i = 0u; i < VEC_REQUESTS_COUNT; i++) {
        if (strcmp(VEC_REQUESTS[i].name, name) == 0) {
            return VEC_REQUESTS[i].hex;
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

/* STORE DATA of a request in blocks of up to 255 octets, its response fetched: the last status word, the data in out. */
static unsigned es10(const char *request_hex)
{
    static uint8_t request[URDOS_ISDR_REQUEST_MAX];
    static char text[2 * 255 + 32];
    size_t n = hex_bytes(request_hex, request, sizeof(request));
    size_t at = 0u;
    unsigned block = 0u;
    unsigned sw = 0u;

    do {
        size_t take = (n - at > 255u) ? 255u : n - at;
        bool last = at + take == n;
        int w = snprintf(text, sizeof(text), "81E2%02X%02X%02X", last ? 0x91u : 0x11u, block, (unsigned)take);
        size_t i;

        for (i = 0u; i < take && w > 0; i++) {
            w += snprintf(text + w, sizeof(text) - (size_t)w, "%02X", request[at + i]);
        }
        sw = run_hex(text);
        at += take;
        block++;
    } while (at < n && sw == 0x9000u);
    if ((sw & 0xFF00u) == 0x6100u) {
        (void)snprintf(text, sizeof(text), "01C00000%02X", sw & 0xFFu);
        sw = run_hex(text);
    }
    return sw;
}

/* The function's answer is the vectors' for this code; `sw` what the GET RESPONSE ended with ('90 00', or '91 XX' with a REFRESH). */
static bool answered(const char *request_name, const char *set, unsigned value, unsigned sw)
{
    unsigned got = es10(request_of(request_name));

    if (got != sw || !data_is(answer_of(set, value))) {
        printf("  %s: status %04X, expected %04X and code %u of %s\n", request_name, got, sw, value, set);
        return false;
    }
    return true;
}

/* FETCH: the REFRESH the ISD-R issued, its mode, or 0. */
static uint8_t fetched_refresh(void)
{
    if (run_hex("801200000B") != 0x9000u || out_len != 13u || out[0] != 0xD0u || out[5] != 0x01u) {
        return 0u;
    }
    return out[6];
}

/* ---- the tests ---- */

/*
 * ---- the result codes, each row of each type of SGP.32 v1.3 clause 2.11.2.1 and clauses 5.9.15 to 5.9.17, 5.9.20, 5.9.21,
 * 5.9.24 that psmo.c answers: where a test provokes it, or why it is not answered ----
 */
typedef struct {
    urdos_eim_code_set set;
    unsigned value;
    const char *where; /* the test that provokes it, or "NOT: " and the reason */
} coverage_row;

static const coverage_row COVERAGE[] = {
    { URDOS_EIM_SET_TERMINATED, 1u, "test_list, test_get_rat (resultSizeOverflow)" },
    { URDOS_EIM_SET_TERMINATED, 2u, "test_unknown (unknownOrDamagedCommand)" },
    { URDOS_EIM_SET_TERMINATED, 3u, "NOT: interruption is the package's: a PSMO is never interrupted, its package is undone whole" },
    { URDOS_EIM_SET_TERMINATED, 127u, "test_get_rat, test_unknown" },
    { URDOS_EIM_SET_ENABLE, 0u, "test_scenarios ENABLE_ROLLBACK" },
    { URDOS_EIM_SET_ENABLE, 1u, "test_scenarios ENABLE_NOT_FOUND" },
    { URDOS_EIM_SET_ENABLE, 2u, "test_scenarios ENABLE_NOT_DISABLED" },
    { URDOS_EIM_SET_ENABLE, 3u, "test_enable (PPR1)" },
    { URDOS_EIM_SET_ENABLE, 5u, "test_enable (catBusy)" },
    { URDOS_EIM_SET_ENABLE, 20u, "test_enable (no enabled profile)" },
    { URDOS_EIM_SET_ENABLE, 127u, "test_scenarios ENABLE_TWICE, test_enable" },
    { URDOS_EIM_SET_DISABLE, 0u, "test_disable" },
    { URDOS_EIM_SET_DISABLE, 1u, "test_scenarios DISABLE_NOT_FOUND" },
    { URDOS_EIM_SET_DISABLE, 2u, "test_scenarios DISABLE_NOT_ENABLED" },
    { URDOS_EIM_SET_DISABLE, 3u, "test_disable (PPR1)" },
    { URDOS_EIM_SET_DISABLE, 5u, "test_disable (catBusy)" },
    { URDOS_EIM_SET_DISABLE, 127u, "test_scenarios ENABLE_DISABLE, test_disable" },
    { URDOS_EIM_SET_DELETE, 0u, "test_scenarios DELETE_DISABLED" },
    { URDOS_EIM_SET_DELETE, 1u, "test_scenarios DELETE_NOT_FOUND" },
    { URDOS_EIM_SET_DELETE, 2u, "test_scenarios DELETE_ENABLED, test_delete" },
    { URDOS_EIM_SET_DELETE, 3u, "test_delete (PPR2)" },
    { URDOS_EIM_SET_DELETE, 20u, "test_scenarios ROLLBACK_DELETE" },
    { URDOS_EIM_SET_DELETE, 21u, "test_fallback" },
    { URDOS_EIM_SET_DELETE, 127u, "test_delete (no room for a mark), test_state_item" },
    { URDOS_EIM_SET_PROFILE_LIST, 1u, "test_scenarios LIST_BAD_TAG" },
    { URDOS_EIM_SET_PROFILE_LIST, 11u, "test_scenarios ENABLE_LIST, test_list" },
    { URDOS_EIM_SET_PROFILE_LIST, 127u, "test_state_item" },
    { URDOS_EIM_SET_CONFIGURE_IMMEDIATE, 0u, "test_scenarios CONFIGURE" },
    { URDOS_EIM_SET_CONFIGURE_IMMEDIATE, 1u, "test_configure" },
    { URDOS_EIM_SET_CONFIGURE_IMMEDIATE, 7u, "NOT: clause 3.4.4 gives commandError no condition; a command that does not read is processingTerminated" },
    { URDOS_EIM_SET_CONFIGURE_IMMEDIATE, 127u, "test_state_item" },
    { URDOS_EIM_SET_ROLLBACK, 0u, "test_rollback (rollbackResult behind the package's results)" },
    { URDOS_EIM_SET_ROLLBACK, 127u, "NOT: clause 5.9.16 makes the result only when the rollback was made ('ok')" },
    { URDOS_EIM_SET_SET_FALLBACK, 0u, "test_fallback_attribute" },
    { URDOS_EIM_SET_SET_FALLBACK, 1u, "test_scenarios SET_FALLBACK_NOT_FOUND" },
    { URDOS_EIM_SET_SET_FALLBACK, 2u, "test_scenarios SET_FALLBACK_NOT_ALLOWED" },
    { URDOS_EIM_SET_SET_FALLBACK, 3u, "test_fallback_attribute" },
    { URDOS_EIM_SET_SET_FALLBACK, 127u, "test_fallback_attribute (the Emergency Profile), test_metadata_unreadable" },
    { URDOS_EIM_SET_UNSET_FALLBACK, 0u, "test_fallback_attribute" },
    { URDOS_EIM_SET_UNSET_FALLBACK, 2u, "test_scenarios UNSET_FALLBACK_NONE" },
    { URDOS_EIM_SET_UNSET_FALLBACK, 3u, "test_fallback_attribute" },
    { URDOS_EIM_SET_UNSET_FALLBACK, 7u, "NOT: clause 3.4.7 gives commandError no condition" },
    { URDOS_EIM_SET_UNSET_FALLBACK, 127u, "test_metadata_unreadable" },
    { URDOS_EIM_SET_SET_DP_ADDRESS, 0u, "test_scenarios SET_ADDRESS" },
    { URDOS_EIM_SET_SET_DP_ADDRESS, 127u, "test_scenarios CONFIGURE_THEN_ADDRESS, test_set_address" },
    { URDOS_EIM_SET_IMMEDIATE_ENABLE, 0u, "test_immediate_enable" },
    { URDOS_EIM_SET_IMMEDIATE_ENABLE, 1u, "test_immediate_enable" },
    { URDOS_EIM_SET_IMMEDIATE_ENABLE, 4u, "test_immediate_enable" },
    { URDOS_EIM_SET_IMMEDIATE_ENABLE, 5u, "test_immediate_enable" },
    { URDOS_EIM_SET_IMMEDIATE_ENABLE, 127u, "test_immediate_enable (the target enabled already)" },
    { URDOS_EIM_SET_PROFILE_ROLLBACK, 0u, "test_rollback" },
    { URDOS_EIM_SET_PROFILE_ROLLBACK, 1u, "test_rollback" },
    { URDOS_EIM_SET_PROFILE_ROLLBACK, 5u, "test_rollback" },
    { URDOS_EIM_SET_PROFILE_ROLLBACK, 7u, "test_rollback" },
    { URDOS_EIM_SET_PROFILE_ROLLBACK, 127u, "test_rollback (the profile to return to is gone)" },
    { URDOS_EIM_SET_IMMEDIATE_ENABLING, 0u, "test_configure" },
    { URDOS_EIM_SET_IMMEDIATE_ENABLING, 1u, "test_configure" },
    { URDOS_EIM_SET_IMMEDIATE_ENABLING, 2u, "test_configure" },
    { URDOS_EIM_SET_IMMEDIATE_ENABLING, 127u, "test_state_item" },
    { URDOS_EIM_SET_EXECUTE_FALLBACK, 0u, "test_fallback" },
    { URDOS_EIM_SET_EXECUTE_FALLBACK, 2u, "test_fallback" },
    { URDOS_EIM_SET_EXECUTE_FALLBACK, 5u, "test_fallback" },
    { URDOS_EIM_SET_EXECUTE_FALLBACK, 6u, "test_fallback" },
    { URDOS_EIM_SET_EXECUTE_FALLBACK, 7u, "test_fallback" },
    { URDOS_EIM_SET_EXECUTE_FALLBACK, 104u, "test_fallback (an enabled profile with ecallIndication)" },
    { URDOS_EIM_SET_EXECUTE_FALLBACK, 127u, "test_metadata_unreadable" },
    { URDOS_EIM_SET_RETURN_FROM_FALLBACK, 0u, "test_fallback" },
    { URDOS_EIM_SET_RETURN_FROM_FALLBACK, 5u, "test_fallback" },
    { URDOS_EIM_SET_RETURN_FROM_FALLBACK, 6u, "test_fallback" },
    { URDOS_EIM_SET_RETURN_FROM_FALLBACK, 7u, "NOT: clause 5.9.21 gives commandError no condition; no profile enabled is fallbackNotAvailable" },
    { URDOS_EIM_SET_RETURN_FROM_FALLBACK, 127u, "test_metadata_unreadable" },
    { URDOS_EIM_SET_CONNECTIVITY, 1u, "test_connectivity" },
    { URDOS_EIM_SET_CONNECTIVITY, 127u, "NOT: answering parametersNotAvailable cannot fail" },
};

/* The rows above are the codec's table of these sets, one for one, both ways (urdos/eim_codec.h, URDOS_EIM_CODE_TABLE). */
static void test_coverage(void)
{
    static const struct {
        urdos_eim_code_set set;
        unsigned value;
    } codec[] = {
#define X(SET, NAME, VALUE) { URDOS_EIM_SET_##SET, VALUE },
        URDOS_EIM_CODE_TABLE(X)
#undef X
    };
    static const urdos_eim_code_set mine[] = { URDOS_EIM_SET_TERMINATED, URDOS_EIM_SET_ENABLE, URDOS_EIM_SET_DISABLE, URDOS_EIM_SET_DELETE,
                                               URDOS_EIM_SET_PROFILE_LIST, URDOS_EIM_SET_CONFIGURE_IMMEDIATE, URDOS_EIM_SET_ROLLBACK,
                                               URDOS_EIM_SET_SET_FALLBACK, URDOS_EIM_SET_UNSET_FALLBACK, URDOS_EIM_SET_SET_DP_ADDRESS,
                                               URDOS_EIM_SET_IMMEDIATE_ENABLE, URDOS_EIM_SET_PROFILE_ROLLBACK, URDOS_EIM_SET_IMMEDIATE_ENABLING,
                                               URDOS_EIM_SET_EXECUTE_FALLBACK, URDOS_EIM_SET_RETURN_FROM_FALLBACK, URDOS_EIM_SET_CONNECTIVITY };
    unsigned rows = 0u;
    unsigned answered_rows = 0u;
    unsigned i;
    unsigned j;

    for (i = 0u; i < sizeof(codec) / sizeof(codec[0]); i++) {
        bool is_mine = false;
        unsigned found = 0u;

        for (j = 0u; j < sizeof(mine) / sizeof(mine[0]); j++) {
            is_mine = is_mine || codec[i].set == mine[j];
        }
        if (!is_mine) {
            continue;
        }
        rows++;
        for (j = 0u; j < sizeof(COVERAGE) / sizeof(COVERAGE[0]); j++) {
            found += (COVERAGE[j].set == codec[i].set && COVERAGE[j].value == codec[i].value) ? 1u : 0u;
        }
        CHECK_EQ_U(found, 1u);
    }
    for (j = 0u; j < sizeof(COVERAGE) / sizeof(COVERAGE[0]); j++) {
        CHECK(urdos_eim_code_known(COVERAGE[j].set, COVERAGE[j].value));
        answered_rows += (strncmp(COVERAGE[j].where, "NOT:", 4u) != 0) ? 1u : 0u;
    }
    CHECK_EQ_U(rows, sizeof(COVERAGE) / sizeof(COVERAGE[0]));
    CHECK_EQ_U(rows, 73u);
    CHECK_EQ_U(answered_rows, 67u);
}

/* The item: absent reads as all clear; its most is the length psmo.c writes; a stored one of another version does not read. */
static void test_state_item(void)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    uint8_t longer[URDOS_PSMO_STATE_OCTETS + 1u];

    two_profiles();
    stored(state);
    CHECK_EQ_U(state[URDOS_PSMO_S_VERSION], URDOS_PSMO_STATE_VERSION);
    CHECK_EQ_U(state[URDOS_PSMO_S_FLAGS], 0u);
    memset(longer, 0, sizeof(longer));
    test_work_begins();
    CHECK_EQ_U(urdos_platform_put(test_card_platform(), URDOS_PLATFORM_DEVICE_STATE, longer, sizeof(longer)), URDOS_PLATFORM_ERR_PARAMETER);
    state[URDOS_PSMO_S_VERSION] = 2u;
    CHECK_EQ_U(urdos_platform_put(test_card_platform(), URDOS_PLATFORM_DEVICE_STATE, state, sizeof(state)), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(!urdos_psmo_state(test_card_platform(), state));
    CHECK(urdos_psmo_immediate_configured(test_card_platform()));
    /* A short one, and one that names more deletions than it holds. */
    memset(state, 0, sizeof(state));
    state[URDOS_PSMO_S_VERSION] = URDOS_PSMO_STATE_VERSION;
    state[URDOS_PSMO_S_DELETES] = URDOS_PSMO_DELETES_MAX + 1u;
    test_work_begins();
    CHECK_EQ_U(urdos_platform_put(test_card_platform(), URDOS_PLATFORM_DEVICE_STATE, state, sizeof(state)), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(!urdos_psmo_state(test_card_platform(), state));
    test_work_begins();
    CHECK_EQ_U(urdos_platform_put(test_card_platform(), URDOS_PLATFORM_DEVICE_STATE, state, 10u), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(!urdos_psmo_state(test_card_platform(), state));
    /* Every PSMO that reads it answers its own undefinedError then, and every function '6F 00'. */
    {
        urdos_eim_run run;
        urdos_eim_result result;
        urdos_eim_operation op = op_iccid(URDOS_EIM_PSMO_ENABLE, ICCID_2, false);

        fresh_run(&run);
        CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
        CHECK_EQ_U(result.code, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
        CHECK_EQ_U(es10(request_of("ROLLBACK_NOW")), 0x6F00u);
        CHECK_EQ_U(es10(request_of("IMMEDIATE_NOW")), 0x6F00u);
        CHECK_EQ_U(es10(request_of("EXECUTE_NOW")), 0x6F00u);
        CHECK_EQ_U(es10(request_of("RETURN_NOW")), 0x6F00u);
        /* The configuration has a code of its own for it: undefinedError, both ways. */
        CHECK(answered("CONFIGURE_EMPTY", "IMMEDIATE_ENABLING", URDOS_EIM_IMMEDIATE_ENABLING_UNDEFINED_ERROR, 0x9000u));
        memset(&op, 0, sizeof(op));
        op.kind = URDOS_EIM_PSMO_CONFIGURE_IMMEDIATE_ENABLE;
        CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
        CHECK_EQ_U(result.code, URDOS_EIM_CONFIGURE_IMMEDIATE_UNDEFINED_ERROR);
        op.kind = URDOS_EIM_PSMO_LIST_PROFILE_INFO;
        op.list.members = urdos_es10_members_default_psmo;
        CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
        CHECK_EQ_U(result.kind, URDOS_EIM_RESULT_LIST_PROFILE_INFO);
        CHECK_EQ_U(result.code, URDOS_EIM_PROFILE_LIST_UNDEFINED_ERROR);
        op = op_iccid(URDOS_EIM_PSMO_DELETE, ICCID_2, false);
        CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
        CHECK_EQ_U(result.code, URDOS_EIM_DELETE_UNDEFINED_ERROR);
        /* A package's start cannot reset what does not read: the package is undone (urdos_psmo_rollback_reset false). */
        test_work_begins();
        CHECK(!urdos_psmo_rollback_reset(&card));
        test_work_ends();
        CHECK(!urdos_psmo_carry_out(&card));
        /*
         * eUICCMemoryReset is how such a card is recovered: resetImmediateEnableConfig
         * writes the cleared state over the item, answered ok, and the state reads again.
         */
        CHECK(hook_answered("RESET_IEC"));
        CHECK(urdos_psmo_state(test_card_platform(), state));
    }
}

/* A profile's metadata that does not read: the functions that look for the Fallback Profile answer undefinedError. */
static void test_metadata_unreadable(void)
{
    static const uint8_t bad = 0x99u;
    urdos_eim_run run;
    urdos_eim_result result;
    urdos_eim_operation op;

    two_profiles();
    metadata(SLOT_2, false, true, true);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_file_write(test_card_platform(), URDOS_PLATFORM_FILE_METADATA(SLOT_2), 0u, &bad, 1u), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(answered("EXECUTE_NOW", "EXECUTE_FALLBACK", URDOS_EIM_EXECUTE_FALLBACK_UNDEFINED_ERROR, 0x9000u));
    CHECK(answered("RETURN_NOW", "RETURN_FROM_FALLBACK", URDOS_EIM_RETURN_FROM_FALLBACK_UNDEFINED_ERROR, 0x9000u));
    fresh_run(&run);
    memset(&op, 0, sizeof(op));
    op.kind = URDOS_EIM_PSMO_UNSET_FALLBACK_ATTRIBUTE;
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_UNSET_FALLBACK_UNDEFINED_ERROR);
    op = op_iccid(URDOS_EIM_PSMO_SET_FALLBACK_ATTRIBUTE, ICCID_2, false);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_SET_FALLBACK_UNDEFINED_ERROR);
    op = op_iccid(URDOS_EIM_PSMO_SET_FALLBACK_ATTRIBUTE, ICCID_1, false);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_SET_FALLBACK_FALLBACK_NOT_ALLOWED);
    op = op_iccid(URDOS_EIM_PSMO_DELETE, ICCID_2, false);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_DELETE_UNDEFINED_ERROR);
    op = op_iccid(URDOS_EIM_PSMO_ENABLE, ICCID_2, false);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
}

/* Every scenario of the vectors: the results octet for octet asn1tools', each after a fresh card. */
static void test_scenarios(void)
{
    unsigned i;

    for (i = 0u; i < VEC_SCENARIOS_COUNT; i++) {
        package_run p;

        two_profiles();
        run_scenario(VEC_SCENARIOS[i].name, &p);
        CHECK_EQ_U(p.count, VEC_SCENARIOS[i].operations);
    }
}

/* enable: what it marks and records, and each refusal with nothing changed. */
static void test_enable(void)
{
    package_run p;
    urdos_eim_run run;
    urdos_eim_result result;
    urdos_eim_operation op;
    uint8_t state[URDOS_PSMO_STATE_OCTETS];

    /* "Mark the target Profile 'to be enabled' and the currently Enabled Profile (if any) 'to be disabled'", the rollback recorded. */
    two_profiles();
    run_scenario("ENABLE_ROLLBACK", &p);
    CHECK_EQ_U(p.last, URDOS_EIM_STEP_DONE);
    CHECK(p.run.enabled_one && p.run.changed_state);
    CHECK(marked_as(0u, SLOT_2));
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);
    stored(state);
    CHECK((state[URDOS_PSMO_S_FLAGS] & URDOS_PSMO_F_ROLLBACK) != 0u);
    CHECK(memcmp(&state[URDOS_PSMO_S_ROLLBACK], ICCID_1, URDOS_PROFILE_ICCID_LEN) == 0);
    /* The change follows the package: at the next start here, as card.c carries the marks out. */
    CHECK(power_cycle());
    CHECK(marked_as(URDOS_SLOT_NONE, URDOS_SLOT_NONE));
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    CHECK(flag_is(URDOS_PSMO_F_ROLLBACK));
    /* The next package resets the permission whatever it holds (clause 5.9.1). */
    run_scenario("GET_RAT", &p);
    CHECK(!flag_is(URDOS_PSMO_F_ROLLBACK));

    /* Without the flag: no permission recorded; with it and no enabled profile: rollbackNotAvailable. */
    two_profiles();
    run_scenario("DISABLE_ENABLE", &p);
    CHECK(marked_as(0u, SLOT_2) && !flag_is(URDOS_PSMO_F_ROLLBACK));
    two_profiles();
    CHECK(test_disable_profile());
    CHECK_EQ_U(run_hex(DECLARE_IPAD), 0x9000u);
    fresh_run(&run);
    op = op_iccid(URDOS_EIM_PSMO_ENABLE, ICCID_1, true);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.kind, URDOS_EIM_RESULT_ENABLE);
    CHECK_EQ_U(result.code, URDOS_EIM_ENABLE_ROLLBACK_NOT_AVAILABLE);
    CHECK(marked_as(URDOS_SLOT_NONE, URDOS_SLOT_NONE));
    /* And without the flag, from no profile: the target alone marked. */
    op.rollback = false;
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_DONE);
    CHECK(marked_as(URDOS_SLOT_NONE, 0u));

    /* catBusy: a proactive session the device did not end. */
    two_profiles();
    fresh_run(&run);
    op = op_iccid(URDOS_EIM_PSMO_ENABLE, ICCID_2, false);
    card.proactive.state = URDOS_PROACTIVE_FETCHED;
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_ENABLE_CAT_BUSY);
    card.proactive.state = URDOS_PROACTIVE_IDLE;
    CHECK(marked_as(URDOS_SLOT_NONE, URDOS_SLOT_NONE));

    /* disallowedByPolicy: PPR1 of the enabled profile; not for a test profile as the target (SGP.22 v2.7 clause 2.9.3.3.2). */
    describe(0u, ICCID_1, URDOS_ES10_CLASS_OPERATIONAL, (uint8_t)URDOS_ES10_BIT(URDOS_ES10_PPR1));
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_ENABLE_DISALLOWED_BY_POLICY);
    describe(SLOT_2, ICCID_2, URDOS_ES10_CLASS_TEST, 0u);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_DONE);
    CHECK(marked_as(0u, SLOT_2));

    /* The Emergency Profile as the target: undefinedError (clause 3.4.1 step 1). */
    two_profiles();
    metadata(SLOT_2, true, false, false);
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
    CHECK(marked_as(URDOS_SLOT_NONE, URDOS_SLOT_NONE));

    /* A test profile enabled: an operational target that is not the one to come back to (D8). */
    two_profiles();
    describe(0u, ICCID_1, URDOS_ES10_CLASS_TEST, 0u);
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_ENABLE_UNDEFINED_ERROR);

    /* A change of an earlier command waits for its REFRESH: undefinedError, and the marks stay as they were (D6). */
    two_profiles();
    test_work_begins();
    CHECK_EQ_U(urdos_platform_mark_switch(test_card_platform(), 0u, SLOT_2, false), URDOS_PLATFORM_OK);
    test_work_ends();
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
    CHECK(marked_as(0u, SLOT_2));
    /* The ES10b functions that change the enabled profile answer '69 85' then. */
    CHECK_EQ_U(es10(request_of("ROLLBACK_NOW")), 0x6985u);
    CHECK_EQ_U(es10(request_of("IMMEDIATE_NOW")), 0x6985u);
    CHECK_EQ_U(es10(request_of("EXECUTE_NOW")), 0x6985u);
    CHECK_EQ_U(es10(request_of("RETURN_NOW")), 0x6985u);
}

/* disable: one change per package, each refusal. */
static void test_disable(void)
{
    package_run p;
    urdos_eim_run run;
    urdos_eim_result result;
    urdos_eim_operation op = op_iccid(URDOS_EIM_PSMO_DISABLE, ICCID_1, false);

    two_profiles();
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_DONE);
    CHECK(marked_as(0u, URDOS_SLOT_NONE) && run.changed_state && !run.enabled_one);
    /* "If a Disable or an Enable command has already been processed in this eUICC Package". */
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_DISABLE_UNDEFINED_ERROR);
    CHECK(marked_as(0u, URDOS_SLOT_NONE));
    /* Carried out at the reset: no profile enabled, the card on its default file system. */
    CHECK(power_cycle());
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_DISABLED);
    CHECK(marked_as(URDOS_SLOT_NONE, URDOS_SLOT_NONE));

    two_profiles();
    fresh_run(&run);
    card.proactive.state = URDOS_PROACTIVE_PENDING;
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_DISABLE_CAT_BUSY);
    card.proactive.state = URDOS_PROACTIVE_IDLE;
    describe(0u, ICCID_1, URDOS_ES10_CLASS_OPERATIONAL, (uint8_t)URDOS_ES10_BIT(URDOS_ES10_PPR1));
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_DISABLE_DISALLOWED_BY_POLICY);
    CHECK(marked_as(URDOS_SLOT_NONE, URDOS_SLOT_NONE));
    two_profiles();
    run_scenario("DISABLE_NOT_FOUND", &p);
    two_profiles();
    run_scenario("DISABLE_NOT_ENABLED", &p);
    CHECK(marked_as(URDOS_SLOT_NONE, URDOS_SLOT_NONE));
    two_profiles();
    run_scenario("ENABLE_DISABLE", &p);
    CHECK(marked_as(0u, SLOT_2));

    /* A test profile gives way to the operational profile enabled before the first test profile (SGP.22 v2.7 clause 5.7.17). */
    two_profiles();
    describe(SLOT_2, ICCID_2, URDOS_ES10_CLASS_TEST, 0u);
    fresh_run(&run);
    op = op_iccid(URDOS_EIM_PSMO_ENABLE, ICCID_2, false);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_DONE);
    CHECK(power_cycle());
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    fresh_run(&run);
    op = op_iccid(URDOS_EIM_PSMO_DISABLE, ICCID_2, false);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_DONE);
    CHECK(marked_as(SLOT_2, 0u));
}

/* delete: "to be deleted" and "to be disabled and deleted", carried out after the package; each refusal. */
static void test_delete(void)
{
    package_run p;
    urdos_eim_run run;
    urdos_eim_result result;
    urdos_eim_operation op;
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    unsigned before;

    /* 2d: a disabled profile marked, deleted once the package holds, its notification made, its pages free. */
    two_profiles();
    notifying(SLOT_2);
    before = others_stored();
    run_scenario("DELETE_DISABLED", &p);
    CHECK_EQ_U(deletes_marked(), 1u);
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);
    CHECK(urdos_psmo_carry_out(&card));
    CHECK_EQ_U(state_of(SLOT_2), 0u);
    CHECK_EQ_U(deletes_marked(), 0u);
    CHECK_EQ_U(others_stored(), before + 1u);
    /* Nothing marked: nothing to do, and no transaction. */
    CHECK(urdos_psmo_carry_out(&card));

    /* 2e: the enabled profile marked "to be disabled", then "to be disabled and deleted": deleted after its REFRESH. */
    two_profiles();
    run_scenario("DISABLE_DELETE", &p);
    CHECK(marked_as(0u, URDOS_SLOT_NONE));
    CHECK_EQ_U(deletes_marked(), 1u);
    /* While the registry's marks wait, the deletion waits too. */
    CHECK(!urdos_psmo_carry_out(&card));
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    /* The reset carries the switch out and then the deletion (card.c start_platform, urdos_psmo_start). */
    CHECK(power_cycle());
    CHECK_EQ_U(state_of(0u), 0u);
    CHECK_EQ_U(deletes_marked(), 0u);
    CHECK(urdos_psmo_carry_out(&card));

    /* The REFRESH refused: the registry's marks removed (as EnableProfile does), so this mark goes and the profile stays. */
    two_profiles();
    run_scenario("DISABLE_DELETE", &p);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_unmark(test_card_platform()), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(urdos_psmo_carry_out(&card));
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(deletes_marked(), 0u);

    /*
     * "UICC Reset" mode: the TERMINAL RESPONSE carries the switch out and the card stays on the old profile's file system
     * until the terminal resets it (urdos_isdr_refresh_ended). That slot is open: its deletion waits for the start.
     */
    two_profiles();
    notifying(0u);
    run_scenario("DISABLE_DELETE", &p);
    urdos_isdr_refresh_ended(&card, true, URDOS_REFRESH_UICC_RESET);
    CHECK(marked_as(URDOS_SLOT_NONE, URDOS_SLOT_NONE));
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_DISABLED);
    CHECK(card.profile->open && card.profile->slot == 0u);
    before = others_stored();
    CHECK(!urdos_psmo_carry_out(&card));
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(deletes_marked(), 1u);
    CHECK_EQ_U(others_stored(), before);
    CHECK(power_cycle());
    urdos_psmo_start(&card);
    CHECK_EQ_U(state_of(0u), 0u);
    CHECK_EQ_U(deletes_marked(), 0u);
    CHECK_EQ_U(others_stored(), before + 1u);

    /* 2a both ways, 1, 2b, and a disabled profile marked "to be enabled". */
    two_profiles();
    run_scenario("DELETE_ENABLED", &p);
    two_profiles();
    run_scenario("DELETE_NOT_FOUND", &p);
    two_profiles();
    run_scenario("ROLLBACK_DELETE", &p);
    CHECK_EQ_U(deletes_marked(), 0u);
    two_profiles();
    fresh_run(&run);
    op = op_iccid(URDOS_EIM_PSMO_ENABLE, ICCID_2, false);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_DONE);
    op = op_iccid(URDOS_EIM_PSMO_DELETE, ICCID_2, false);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_DELETE_PROFILE_NOT_IN_DISABLED_STATE);
    /* disallowedByPolicy: PPR2 (SGP.22 v2.7 clause 5.7.18). */
    two_profiles();
    describe(SLOT_2, ICCID_2, URDOS_ES10_CLASS_OPERATIONAL, (uint8_t)URDOS_ES10_BIT(URDOS_ES10_PPR2));
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_DELETE_DISALLOWED_BY_POLICY);
    /* The same profile twice: one mark. */
    two_profiles();
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_DONE);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_DONE);
    CHECK_EQ_U(deletes_marked(), 1u);
    /* No room for one more mark: undefinedError, nothing changed. */
    two_profiles();
    stored(state);
    state[URDOS_PSMO_S_DELETES] = URDOS_PSMO_DELETES_MAX;
    memset(&state[URDOS_PSMO_S_DELETE], 0x11, 10u * URDOS_PSMO_DELETES_MAX);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_put(test_card_platform(), URDOS_PLATFORM_DEVICE_STATE, state, sizeof(state)), URDOS_PLATFORM_OK);
    test_work_ends();
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_DELETE_UNDEFINED_ERROR);
    CHECK_EQ_U(deletes_marked(), URDOS_PSMO_DELETES_MAX);
    /* Marks of ICCIDs no profile has: they go at the carry-out, nothing deleted. */
    CHECK(urdos_psmo_carry_out(&card));
    CHECK_EQ_U(deletes_marked(), 0u);
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);
    /* An enable of a profile this package marked "to be deleted" (D7). */
    two_profiles();
    run_scenario("ENABLE_TO_BE_DELETED", &p);
    CHECK(marked_as(URDOS_SLOT_NONE, URDOS_SLOT_NONE));
}

/* listProfileInfo: the tree's GetProfilesInfo with the PSMO's default tags, octet for octet; its errors. */
static void test_list(void)
{
    /* GetProfilesInfo with the tag list of clause 2.11.1.1.3's default set: '5A', '4F', '9F70', '91', '92', '95', '9F7B', '9F26', '9F67'. */
    static const char by_tags[] = "BF2D0F5C0D5A4F9F709192959F7B9F269F67";
    static const uint8_t list_default[] = { 0xBF, 0x2D, 0x00 };
    package_run p;
    urdos_eim_run run;
    urdos_eim_result result;
    urdos_eim_operation op;
    unsigned sw;

    two_profiles();
    metadata(SLOT_2, false, true, true);
    metadata(0u, true, false, false);
    sw = es10(by_tags);
    CHECK_EQ_U(sw, 0x9000u);
    /* 'BF2D' len 'A0' len, then the ProfileInfo values: the content of profileInfoListOk. */
    CHECK(out_len > 8u && out[0] == 0xBFu && out[1] == 0x2Du);
    memset(&op, 0, sizeof(op));
    op.kind = URDOS_EIM_PSMO_LIST_PROFILE_INFO;
    CHECK_EQ_U(urdos_es10_profiles_decode(list_default, sizeof(list_default), urdos_es10_members_default_psmo, &op.list), URDOS_ES10_FINE);
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_DONE);
    CHECK(result.with_data && result.kind == URDOS_EIM_RESULT_LIST_PROFILE_INFO);
    {
        size_t head = (out[2] & 0x80u) ? 3u + (out[2] & 0x7Fu) : 3u;
        size_t inner = (out[head + 1u] & 0x80u) ? head + 2u + (out[head + 1u] & 0x7Fu) : head + 2u;

        CHECK_EQ_U(out[head], 0xA0u);
        CHECK_EQ_U(result.content.length, out_len - 2u - inner);
        CHECK(memcmp(result.content.data, &out[inner], result.content.length) == 0);
        CHECK(result.content.data == scratch && run.scratch_used == result.content.length);
    }
    /* A second one in the same run goes behind it in the scratch. */
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_DONE);
    CHECK(result.content.data == scratch + result.content.length && run.scratch_used == 2u * result.content.length);

    /* No room: resultSizeOverflow, as processingTerminated (clause 5.9.1). */
    run.scratch_used = run.scratch_len - 10u;
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.kind, URDOS_EIM_RESULT_PROCESSING_TERMINATED);
    CHECK_EQ_U(result.code, URDOS_EIM_TERMINATED_RESULT_SIZE_OVERFLOW);
    run.scratch = NULL;
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_TERMINATED_RESULT_SIZE_OVERFLOW);

    /* The scenarios: default, by ICCID, a tag ProfileInfo does not have, after an enable. */
    two_profiles();
    run_scenario("LIST_DEFAULT", &p);
    two_profiles();
    run_scenario("LIST_BY_ICCID", &p);
    two_profiles();
    run_scenario("LIST_BAD_TAG", &p);
    two_profiles();
    run_scenario("ENABLE_LIST", &p);
    /* profileChangeOngoing also for a delete of this package, and for marks that wait from before it. */
    two_profiles();
    fresh_run(&run);
    {
        urdos_eim_operation del = op_iccid(URDOS_EIM_PSMO_DELETE, ICCID_2, false);

        CHECK_EQ_U(one(&run, &del, &result), URDOS_EIM_STEP_DONE);
    }
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_PROFILE_LIST_PROFILE_CHANGE_ONGOING);
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_PROFILE_LIST_PROFILE_CHANGE_ONGOING);
    two_profiles();
    test_work_begins();
    CHECK_EQ_U(urdos_platform_mark_switch(test_card_platform(), 0u, SLOT_2, false), URDOS_PLATFORM_OK);
    test_work_ends();
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_PROFILE_LIST_PROFILE_CHANGE_ONGOING);
}

/* getRAT: the tree's GetRAT answer's rules, octet for octet, on a card made with a rule. */
static void test_get_rat(void)
{
    package_run p;
    urdos_eim_run run;
    urdos_eim_result result;
    urdos_eim_operation op;
    uint8_t rat[64];
    size_t n = hex_bytes(VEC_RAT, rat, sizeof(rat));

    two_profiles();
    run_scenario("GET_RAT", &p);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_put(test_card_platform(), URDOS_PLATFORM_RAT, rat, n), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK_EQ_U(es10("BF4300"), 0x9000u);
    memset(&op, 0, sizeof(op));
    op.kind = URDOS_EIM_PSMO_GET_RAT;
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_DONE);
    CHECK(result.with_data && result.kind == URDOS_EIM_RESULT_GET_RAT);
    CHECK_EQ_U(result.content.length, n);
    /* GetRatResponse ::= [67] SEQUENCE { rat RulesAuthorisationTable }, AUTOMATIC TAGS: 'BF43' L 'A0' L, then the rules (SGP.22 v2.7 clause 5.7.22). */
    CHECK(out_len == n + 2u + 5u && out[3] == 0xA0u && memcmp(&out[5], result.content.data, n) == 0 && memcmp(result.content.data, rat, n) == 0);
    run.scratch_used = run.scratch_len - 1u;
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.kind, URDOS_EIM_RESULT_PROCESSING_TERMINATED);
    CHECK_EQ_U(result.code, URDOS_EIM_TERMINATED_RESULT_SIZE_OVERFLOW);
    /* A stored table that does not read: undefinedError. */
    rat[0] = 0x31u;
    test_work_begins();
    CHECK_EQ_U(urdos_platform_put(test_card_platform(), URDOS_PLATFORM_RAT, rat, n), URDOS_PLATFORM_OK);
    test_work_ends();
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_TERMINATED_UNDEFINED_ERROR);
}

/* The platform with no room left for a new file: grown by a file of the tests' until it says FULL. */
static void platform_filled(void)
{
    uint32_t size = 0u;

    test_work_begins();
    while (urdos_platform_file_resize(test_card_platform(), 0x72F0u, size + 16u) == URDOS_PLATFORM_OK) {
        size += 16u;
    }
    test_work_ends();
    CHECK(size > 0u);
}

/* configureImmediateEnable and ConfigureImmediateProfileEnabling: one configuration, both ways. */
static void test_configure(void)
{
    package_run p;
    urdos_eim_run run;
    urdos_eim_result result;
    urdos_eim_operation op;
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    uint8_t oid[16];
    size_t oid_len = hex_bytes(VEC_OID_CONTENT, oid, sizeof(oid));
    uint8_t address[64];
    size_t len = 0u;

    two_profiles();
    run_scenario("CONFIGURE", &p);
    stored(state);
    CHECK((state[URDOS_PSMO_S_FLAGS] & URDOS_PSMO_F_IMMEDIATE) != 0u);
    CHECK(state[URDOS_PSMO_S_OID_LEN] == oid_len && memcmp(&state[URDOS_PSMO_S_OID], oid, oid_len) == 0);
    /* The address is the card's default SM-DP+ address (clause 3.4.4, NOTE): GetEuiccConfiguredAddresses has it. */
    CHECK(urdos_platform_get(test_card_platform(), URDOS_PLATFORM_DEFAULT_DP_ADDRESS, address, sizeof(address), &len));
    CHECK(len == strlen(VEC_ADDRESS) && memcmp(address, VEC_ADDRESS, len) == 0);
    CHECK(urdos_psmo_immediate_configured(test_card_platform()));
    /* "If immediateEnableFlag is not present and immediate Profile enabling is activated, ... deactivate": the rest stays. */
    memset(&op, 0, sizeof(op));
    op.kind = URDOS_EIM_PSMO_CONFIGURE_IMMEDIATE_ENABLE;
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_DONE);
    CHECK_EQ_U(result.kind, URDOS_EIM_RESULT_CONFIGURE_IMMEDIATE_ENABLE);
    CHECK(!flag_is(URDOS_PSMO_F_IMMEDIATE));
    stored(state);
    CHECK_EQ_U(state[URDOS_PSMO_S_OID_LEN], oid_len);
    /* An OID beyond what the card keeps, an address beyond 255 octets: insufficientMemory, nothing changed. */
    op.immediate.enable = true;
    op.immediate.smdp_oid.data = scratch;
    op.immediate.smdp_oid.length = URDOS_PSMO_OID_MAX + 1u;
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_CONFIGURE_IMMEDIATE_INSUFFICIENT_MEMORY);
    CHECK(!flag_is(URDOS_PSMO_F_IMMEDIATE));
    op.immediate.smdp_oid.data = NULL;
    op.immediate.smdp_address.data = scratch;
    op.immediate.smdp_address.length = 256u;
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_CONFIGURE_IMMEDIATE_INSUFFICIENT_MEMORY);
    /* An empty address removes the default one (D11). */
    op.immediate.smdp_address.length = 0u;
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_DONE);
    CHECK(!urdos_platform_get(test_card_platform(), URDOS_PLATFORM_DEFAULT_DP_ADDRESS, address, sizeof(address), &len));
    CHECK(flag_is(URDOS_PSMO_F_IMMEDIATE));
    /* No room on the platform for the item: insufficientMemory, and the address untouched. */
    two_profiles();
    platform_filled();
    memset(&op, 0, sizeof(op));
    op.kind = URDOS_EIM_PSMO_CONFIGURE_IMMEDIATE_ENABLE;
    op.immediate.enable = true;
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_CONFIGURE_IMMEDIATE_INSUFFICIENT_MEMORY);
    CHECK(!urdos_psmo_immediate_configured(test_card_platform()));

    /* The IPA's function: ok, the same configuration; associatedEimAlreadyExists with an eIM; insufficientMemory. */
    two_profiles();
    CHECK(answered("CONFIGURE_ALL", "IMMEDIATE_ENABLING", URDOS_EIM_IMMEDIATE_ENABLING_OK, 0x9000u));
    CHECK(flag_is(URDOS_PSMO_F_IMMEDIATE));
    CHECK(urdos_platform_get(test_card_platform(), URDOS_PLATFORM_DEFAULT_DP_ADDRESS, address, sizeof(address), &len) && len == strlen(VEC_ADDRESS));
    CHECK(answered("CONFIGURE_EMPTY", "IMMEDIATE_ENABLING", URDOS_EIM_IMMEDIATE_ENABLING_OK, 0x9000u));
    CHECK(!flag_is(URDOS_PSMO_F_IMMEDIATE));
    CHECK(answered("CONFIGURE_FLAG", "IMMEDIATE_ENABLING", URDOS_EIM_IMMEDIATE_ENABLING_OK, 0x9000u));
    CHECK(flag_is(URDOS_PSMO_F_IMMEDIATE));
    /* The address alone: no immediateEnableFlag, so deactivated (clause 5.9.17), the address stored. */
    CHECK(answered("CONFIGURE_ADDRESS", "IMMEDIATE_ENABLING", URDOS_EIM_IMMEDIATE_ENABLING_OK, 0x9000u));
    CHECK(!flag_is(URDOS_PSMO_F_IMMEDIATE));
    CHECK(answered("CONFIGURE_FLAG", "IMMEDIATE_ENABLING", URDOS_EIM_IMMEDIATE_ENABLING_OK, 0x9000u));
    CHECK(answered("CONFIGURE_LONG_OID", "IMMEDIATE_ENABLING", URDOS_EIM_IMMEDIATE_ENABLING_INSUFFICIENT_MEMORY, 0x9000u));
    CHECK(answered("CONFIGURE_LONG_ADDRESS", "IMMEDIATE_ENABLING", URDOS_EIM_IMMEDIATE_ENABLING_INSUFFICIENT_MEMORY, 0x9000u));
    with_eim();
    CHECK(answered("CONFIGURE_EMPTY", "IMMEDIATE_ENABLING", URDOS_EIM_IMMEDIATE_ENABLING_ASSOCIATED_EIM_ALREADY_EXISTS, 0x9000u));
    CHECK(flag_is(URDOS_PSMO_F_IMMEDIATE));
    test_work_begins();
    CHECK(urdos_eim_config_reset(test_card_platform()));
    test_work_ends();
    /* resetImmediateEnableConfig (clause 5.9.5), the call. */
    test_work_begins();
    CHECK(urdos_psmo_reset_immediate(test_card_platform()));
    test_work_ends();
    CHECK(!urdos_psmo_immediate_configured(test_card_platform()));
    stored(state);
    CHECK_EQ_U(state[URDOS_PSMO_S_OID_LEN], 0u);
    two_profiles();
    platform_filled();
    CHECK(answered("CONFIGURE_FLAG", "IMMEDIATE_ENABLING", URDOS_EIM_IMMEDIATE_ENABLING_INSUFFICIENT_MEMORY, 0x9000u));
}

/* setFallbackAttribute and unsetFallbackAttribute (clauses 3.4.6, 3.4.7), each step of each. */
static void test_fallback_attribute(void)
{
    package_run p;
    urdos_eim_run run;
    urdos_eim_result result;
    urdos_eim_operation set = op_iccid(URDOS_EIM_PSMO_SET_FALLBACK_ATTRIBUTE, ICCID_2, false);
    urdos_eim_operation unset;
    urdos_es10_profile profile;
    uint8_t none[1];

    memset(&unset, 0, sizeof(unset));
    unset.kind = URDOS_EIM_PSMO_UNSET_FALLBACK_ATTRIBUTE;
    two_profiles();
    run_scenario("SET_FALLBACK_NOT_FOUND", &p);
    two_profiles();
    run_scenario("SET_FALLBACK_NOT_ALLOWED", &p);
    two_profiles();
    run_scenario("UNSET_FALLBACK_NONE", &p);
    /* The Emergency Profile: undefinedError (step 5). */
    two_profiles();
    metadata(SLOT_2, true, false, true);
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &set, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_SET_FALLBACK_UNDEFINED_ERROR);
    /* Allowed: set; set again: ok (step 3); listed by the metadata ('9F26'). */
    two_profiles();
    metadata(SLOT_2, false, false, true);
    metadata(0u, false, false, true);
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &set, &result), URDOS_EIM_STEP_DONE);
    CHECK_EQ_U(result.kind, URDOS_EIM_RESULT_SET_FALLBACK_ATTRIBUTE);
    CHECK_EQ_U(one(&run, &set, &result), URDOS_EIM_STEP_DONE);
    memset(&profile, 0, sizeof(profile));
    CHECK_EQ_U(urdos_metadata_read(test_card_platform(), SLOT_2, URDOS_ES10_HAS_FALLBACK_ATTRIBUTE, &profile, none, sizeof(none)), URDOS_PLATFORM_OK);
    CHECK(profile.fallback_attribute);
    /* Another profile while the Fallback Profile is disabled: the attribute moves (step 6b). */
    set.iccid = ICCID_1;
    CHECK_EQ_U(one(&run, &set, &result), URDOS_EIM_STEP_DONE);
    memset(&profile, 0, sizeof(profile));
    CHECK_EQ_U(urdos_metadata_read(test_card_platform(), SLOT_2, URDOS_ES10_HAS_FALLBACK_ATTRIBUTE, &profile, none, sizeof(none)), URDOS_PLATFORM_OK);
    CHECK(!profile.fallback_attribute);
    /* The enabled profile holds it now; set on it again: ok at step 3, before the state of the Fallback Profile is asked. */
    CHECK_EQ_U(one(&run, &set, &result), URDOS_EIM_STEP_DONE);
    /* Now the Fallback Profile is the enabled one: fallbackProfileEnabled both ways (step 6a, 3.4.7 1.b.ii). */
    set.iccid = ICCID_2;
    CHECK_EQ_U(one(&run, &set, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_SET_FALLBACK_FALLBACK_PROFILE_ENABLED);
    CHECK_EQ_U(one(&run, &unset, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_UNSET_FALLBACK_FALLBACK_PROFILE_ENABLED);
    /* A disabled Fallback Profile: unset. */
    two_profiles();
    metadata(SLOT_2, false, true, true);
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &unset, &result), URDOS_EIM_STEP_DONE);
    CHECK_EQ_U(result.kind, URDOS_EIM_RESULT_UNSET_FALLBACK_ATTRIBUTE);
    CHECK_EQ_U(one(&run, &unset, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_UNSET_FALLBACK_NO_FALLBACK_ATTRIBUTE);
}

/* setDefaultDpAddress (clause 5.13.11 as clause 5.9.25): ok, an empty one removes it, undefinedError while immediate enable is configured. */
static void test_set_address(void)
{
    package_run p;
    urdos_eim_run run;
    urdos_eim_result result;
    urdos_eim_operation op;
    uint8_t address[64];
    size_t len = 0u;

    two_profiles();
    run_scenario("SET_ADDRESS", &p);
    CHECK(urdos_platform_get(test_card_platform(), URDOS_PLATFORM_DEFAULT_DP_ADDRESS, address, sizeof(address), &len) && len == strlen(VEC_ADDRESS));
    memset(&op, 0, sizeof(op));
    op.kind = URDOS_EIM_PSMO_SET_DEFAULT_DP_ADDRESS;
    op.address.data = scratch;
    op.address.length = 0u;
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_DONE);
    CHECK(!urdos_platform_get(test_card_platform(), URDOS_PLATFORM_DEFAULT_DP_ADDRESS, address, sizeof(address), &len));
    op.address.length = 256u;
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_SET_DP_ADDRESS_UNDEFINED_ERROR);
    two_profiles();
    run_scenario("CONFIGURE_THEN_ADDRESS", &p);
    /* No room for an address: undefinedError. */
    two_profiles();
    platform_filled();
    op.address.length = 200u;
    memset(scratch, 'a', 200u);
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_SET_DP_ADDRESS_UNDEFINED_ERROR);
}

/* An operation psmo.c does not know (an eCO, or no kind): unknownOrDamagedCommand; and no card, run or operation. */
static void test_unknown(void)
{
    urdos_eim_run run;
    urdos_eim_result result;
    urdos_eim_operation op;

    two_profiles();
    memset(&op, 0, sizeof(op));
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.kind, URDOS_EIM_RESULT_PROCESSING_TERMINATED);
    CHECK_EQ_U(result.code, URDOS_EIM_TERMINATED_UNKNOWN_OR_DAMAGED_COMMAND);
    op.kind = URDOS_EIM_ECO_ADD_EIM;
    CHECK_EQ_U(one(&run, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_TERMINATED_UNKNOWN_OR_DAMAGED_COMMAND);
    CHECK_EQ_U(urdos_psmo_execute(&card, NULL, &op, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_TERMINATED_UNDEFINED_ERROR);
    CHECK_EQ_U(urdos_psmo_execute(&card, &run, NULL, &result), URDOS_EIM_STEP_STOP);
}

/* The session of a download as the RSP session leaves it before its end: the server's OID and address. */
static void downloaded_from(uint16_t slot, bool from_default, bool other_oid)
{
    uint8_t oid[16];
    size_t oid_len = hex_bytes(VEC_OID_CONTENT, oid, sizeof(oid));

    memset(&card.isdr.session.dp_auth, 0, sizeof(card.isdr.session.dp_auth));
    memcpy(card.isdr.session.dp_auth.oid, oid, oid_len);
    card.isdr.session.dp_auth.oid_len = (uint8_t)oid_len;
    memcpy(card.isdr.session.address, VEC_ADDRESS, strlen(VEC_ADDRESS));
    card.isdr.session.address_len = (uint8_t)strlen(VEC_ADDRESS);
    if (!from_default) {
        card.isdr.session.address[0] = 'x';
    }
    if (other_oid) {
        card.isdr.session.dp_auth.oid[oid_len - 1u] ^= 0x01u;
    }
    test_work_begins();
    CHECK(urdos_psmo_installed(&card, slot));
    test_work_ends();
}

static void downloaded(uint16_t slot, bool from_default)
{
    downloaded_from(slot, from_default, false);
}

/* ImmediateEnable (clause 5.9.15): each result code, the context and the grant, at once and with REFRESH. */
static void test_immediate_enable(void)
{
    /* No download before it: noSessionContext. */
    two_profiles();
    CHECK(answered("IMMEDIATE_NOW", "IMMEDIATE_ENABLE", URDOS_EIM_IMMEDIATE_ENABLE_NO_SESSION_CONTEXT, 0x9000u));
    /* A download, immediate enabling not activated: immediateEnableNotAvailable; the context is spent by it. */
    downloaded(SLOT_2, true);
    CHECK(flag_is(URDOS_PSMO_F_CONTEXT) && !flag_is(URDOS_PSMO_F_GRANT));
    CHECK(answered("IMMEDIATE_NOW", "IMMEDIATE_ENABLE", URDOS_EIM_IMMEDIATE_ENABLE_IMMEDIATE_ENABLE_NOT_AVAILABLE, 0x9000u));
    CHECK(!flag_is(URDOS_PSMO_F_CONTEXT));
    CHECK(answered("IMMEDIATE_NOW", "IMMEDIATE_ENABLE", URDOS_EIM_IMMEDIATE_ENABLE_NO_SESSION_CONTEXT, 0x9000u));
    /* Activated, from another SM-DP+ than the default one: not granted. */
    CHECK(answered("CONFIGURE_ALL", "IMMEDIATE_ENABLING", URDOS_EIM_IMMEDIATE_ENABLING_OK, 0x9000u));
    downloaded(SLOT_2, false);
    CHECK(flag_is(URDOS_PSMO_F_CONTEXT) && !flag_is(URDOS_PSMO_F_GRANT));
    CHECK(answered("IMMEDIATE_NOW", "IMMEDIATE_ENABLE", URDOS_EIM_IMMEDIATE_ENABLE_IMMEDIATE_ENABLE_NOT_AVAILABLE, 0x9000u));
    /* The default address and another OID: not granted either, both are compared (clause 2.9.2). */
    downloaded_from(SLOT_2, true, true);
    CHECK(flag_is(URDOS_PSMO_F_CONTEXT) && !flag_is(URDOS_PSMO_F_GRANT));
    CHECK(answered("IMMEDIATE_NOW", "IMMEDIATE_ENABLE", URDOS_EIM_IMMEDIATE_ENABLE_IMMEDIATE_ENABLE_NOT_AVAILABLE, 0x9000u));
    /* From the default one: granted. Another ES10 function between ends the context; a notification retrieval does not. */
    downloaded(SLOT_2, true);
    CHECK(flag_is(URDOS_PSMO_F_GRANT));
    test_work_begins();
    CHECK(urdos_psmo_es10_called(&card, 0x2Bu));
    test_work_ends();
    CHECK(flag_is(URDOS_PSMO_F_CONTEXT) && flag_is(URDOS_PSMO_F_GRANT));
    test_work_begins();
    CHECK(urdos_psmo_es10_called(&card, 0x2Du));
    test_work_ends();
    CHECK(!flag_is(URDOS_PSMO_F_CONTEXT) && !flag_is(URDOS_PSMO_F_GRANT));
    /* A new card session has none either. */
    downloaded(SLOT_2, true);
    urdos_psmo_start(&card);
    CHECK(!flag_is(URDOS_PSMO_F_CONTEXT));
    /* catBusy, and the Emergency Profile. */
    downloaded(SLOT_2, true);
    card.proactive.state = URDOS_PROACTIVE_FETCHED;
    {
        uint8_t request[8];
        size_t n = hex_bytes(request_of("IMMEDIATE_NOW"), request, sizeof(request));
        urdos_der_out w;
        size_t len = 0u;
        const uint8_t *data;
        uint8_t expected[8];

        memcpy(card.isdr.request, request, n);
        urdos_der_out_begin(&w, card.isdr.response, sizeof(card.isdr.response));
        test_work_begins();
        CHECK_EQ_U(urdos_eim_immediate_enable(&card, n, &w), URDOS_SW_OK);
        test_work_ends();
        data = urdos_der_out_data(&w, &len);
        CHECK(data != NULL && len == hex_bytes(answer_of("IMMEDIATE_ENABLE", URDOS_EIM_IMMEDIATE_ENABLE_CAT_BUSY), expected, sizeof(expected)) &&
              memcmp(data, expected, len) == 0);
    }
    card.proactive.state = URDOS_PROACTIVE_IDLE;
    metadata(SLOT_2, true, false, false);
    downloaded(SLOT_2, true);
    CHECK(answered("IMMEDIATE_NOW", "IMMEDIATE_ENABLE", URDOS_EIM_IMMEDIATE_ENABLE_IMMEDIATE_ENABLE_NOT_AVAILABLE, 0x9000u));
    /* ok at once: the profile enabled, the basic channel at its MF, the rollback permission gone. */
    two_profiles();
    CHECK(answered("CONFIGURE_ALL", "IMMEDIATE_ENABLING", URDOS_EIM_IMMEDIATE_ENABLING_OK, 0x9000u));
    downloaded(SLOT_2, true);
    CHECK(answered("IMMEDIATE_NOW", "IMMEDIATE_ENABLE", URDOS_EIM_IMMEDIATE_ENABLE_OK, 0x9000u));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_DISABLED);
    CHECK(card.profile->slot == SLOT_2);
    CHECK_EQ_U(run_hex("00A4040C0C" USIM), 0x6A82u);
    CHECK(!flag_is(URDOS_PSMO_F_CONTEXT));
    /* With the flag: marked, REFRESH '09' after the answer. */
    two_profiles();
    CHECK(answered("CONFIGURE_ALL", "IMMEDIATE_ENABLING", URDOS_EIM_IMMEDIATE_ENABLING_OK, 0x9000u));
    downloaded(SLOT_2, true);
    CHECK(answered("IMMEDIATE_REFRESH", "IMMEDIATE_ENABLE", URDOS_EIM_IMMEDIATE_ENABLE_OK, 0x910Bu));
    CHECK(marked_as(0u, SLOT_2));
    CHECK_EQ_U(fetched_refresh(), URDOS_REFRESH_PROFILE_STATE_CHANGE);
    /* A target the download left that is not there any more: undefinedError is not reachable, the context names none: noSessionContext. */
    two_profiles();
    CHECK(answered("CONFIGURE_ALL", "IMMEDIATE_ENABLING", URDOS_EIM_IMMEDIATE_ENABLING_OK, 0x9000u));
    downloaded(SLOT_2, true);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_drop(test_card_platform(), SLOT_2), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(answered("IMMEDIATE_NOW", "IMMEDIATE_ENABLE", URDOS_EIM_IMMEDIATE_ENABLE_NO_SESSION_CONTEXT, 0x9000u));
    /* A granted target that is enabled already (a second function after it would not have the context): undefinedError. */
    two_profiles();
    CHECK(answered("CONFIGURE_ALL", "IMMEDIATE_ENABLING", URDOS_EIM_IMMEDIATE_ENABLING_OK, 0x9000u));
    downloaded(0u, true);
    CHECK(answered("IMMEDIATE_NOW", "IMMEDIATE_ENABLE", URDOS_EIM_IMMEDIATE_ENABLE_UNDEFINED_ERROR, 0x9000u));
}

/* ProfileRollback (clause 5.9.16): each code; the result made again with rollbackResult behind the package's results. */
static void test_rollback(void)
{
    package_run p;
    unsigned i;
    uint8_t expected[256];
    size_t n;

    two_profiles();
    CHECK(answered("ROLLBACK_NOW", "PROFILE_ROLLBACK", URDOS_EIM_PROFILE_ROLLBACK_ROLLBACK_NOT_ALLOWED, 0x9000u));
    /* The package with the flag, carried out at the reset: then the rollback, at once. */
    granted(&p);
    CHECK(power_cycle());
    session_again();
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    card.proactive.state = URDOS_PROACTIVE_FETCHED;
    CHECK_EQ_U(es10(request_of("ROLLBACK_NOW")), 0x9000u);
    CHECK(data_is(answer_of("PROFILE_ROLLBACK", URDOS_EIM_PROFILE_ROLLBACK_CAT_BUSY)));
    card.proactive.state = URDOS_PROACTIVE_IDLE;
    CHECK_EQ_U(es10(request_of("ROLLBACK_NOW")), 0x9000u);
    /*
     * 'BF58' len, cmdResult ok, the EuiccPackageResult urdos_eim_result_issue made: enableResult 0 and rollbackResult 0
     * (its octets and its signature are held to asn1tools in tests/test_eim_package.c, test_rollback). The basis is spent.
     */
    CHECK(out_len > 8u && out[0] == 0xBFu && out[1] == 0x58u && out[3] == 0x02u && out[4] == 0x01u && out[5] == 0x00u);
    {
        urdos_eim_basis basis;

        CHECK(!urdos_eim_rollback_basis(&card, &basis));
    }
    {
        static const uint8_t results[] = { 0x30, 0x06, 0x83, 0x01, 0x00, 0x8C, 0x01, 0x00 };
        bool found = false;

        for (i = 0u; i + sizeof(results) <= out_len; i++) {
            found = found || memcmp(&out[i], results, sizeof(results)) == 0;
        }
        CHECK(found);
    }
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);
    CHECK(card.profile->slot == 0u);
    /* One rollback for one permission (D13). */
    CHECK(answered("ROLLBACK_NOW", "PROFILE_ROLLBACK", URDOS_EIM_PROFILE_ROLLBACK_ROLLBACK_NOT_ALLOWED, 0x9000u));
    /* With the flag: marked, REFRESH. */
    two_profiles();
    granted(&p);
    CHECK(power_cycle());
    session_again();
    CHECK_EQ_U(es10(request_of("ROLLBACK_REFRESH")), 0x910Bu);
    CHECK(marked_as(SLOT_2, 0u));
    CHECK_EQ_U(fetched_refresh(), URDOS_REFRESH_PROFILE_STATE_CHANGE);
    /* commandError: no profile enabled; undefinedError: the profile to return to is gone; and no package result kept. */
    two_profiles();
    granted(&p);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_unmark(test_card_platform()), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_switch(test_card_platform(), 0u, URDOS_SLOT_NONE), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(answered("ROLLBACK_NOW", "PROFILE_ROLLBACK", URDOS_EIM_PROFILE_ROLLBACK_COMMAND_ERROR, 0x9000u));
    two_profiles();
    granted(&p);
    CHECK(power_cycle());
    session_again();
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_drop(test_card_platform(), 0u), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(answered("ROLLBACK_NOW", "PROFILE_ROLLBACK", URDOS_EIM_PROFILE_ROLLBACK_UNDEFINED_ERROR, 0x9000u));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    /*
     * No basis to make the new result from (none was kept, or its eIM is gone): undefinedError,
     * and nothing written, the basis and the eIM being checked before the change.
     */
    two_profiles();
    run_scenario("ENABLE_ROLLBACK", &p);
    with_eim();
    CHECK(power_cycle());
    session_again();
    CHECK(answered("ROLLBACK_NOW", "PROFILE_ROLLBACK", URDOS_EIM_PROFILE_ROLLBACK_UNDEFINED_ERROR, 0x9000u));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    CHECK(flag_is(URDOS_PSMO_F_ROLLBACK));
    two_profiles();
    granted(&p);
    test_work_begins();
    CHECK(urdos_eim_config_reset(test_card_platform()));
    test_work_ends();
    CHECK(power_cycle());
    session_again();
    CHECK(answered("ROLLBACK_NOW", "PROFILE_ROLLBACK", URDOS_EIM_PROFILE_ROLLBACK_UNDEFINED_ERROR, 0x9000u));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    n = hex_bytes(answer_of("PROFILE_ROLLBACK", URDOS_EIM_PROFILE_ROLLBACK_UNDEFINED_ERROR), expected, sizeof(expected));
    CHECK(n == 6u);
}

/* ExecuteFallbackMechanism and ReturnFromFallback (clauses 5.9.20, 5.9.21): each code, both ways round, and the delete it guards. */
static void test_fallback(void)
{
    package_run p;
    urdos_eim_run run;
    urdos_eim_result result;
    urdos_eim_operation del = op_iccid(URDOS_EIM_PSMO_DELETE, ICCID_1, false);
    uint8_t state[URDOS_PSMO_STATE_OCTETS];

    /* No Fallback Profile: fallbackNotAvailable both. */
    two_profiles();
    CHECK(answered("EXECUTE_NOW", "EXECUTE_FALLBACK", URDOS_EIM_EXECUTE_FALLBACK_FALLBACK_NOT_AVAILABLE, 0x9000u));
    CHECK(answered("RETURN_NOW", "RETURN_FROM_FALLBACK", URDOS_EIM_RETURN_FROM_FALLBACK_FALLBACK_NOT_AVAILABLE, 0x9000u));
    /* The Fallback Profile is the enabled one: profileNotInDisabledState. */
    metadata(0u, false, true, true);
    CHECK(answered("EXECUTE_NOW", "EXECUTE_FALLBACK", URDOS_EIM_EXECUTE_FALLBACK_PROFILE_NOT_IN_DISABLED_STATE, 0x9000u));
    /* On it with nothing recorded: fallbackNotAvailable. */
    CHECK(answered("RETURN_NOW", "RETURN_FROM_FALLBACK", URDOS_EIM_RETURN_FROM_FALLBACK_FALLBACK_NOT_AVAILABLE, 0x9000u));
    /* The enabled profile is an Emergency Profile: ecallActive. */
    two_profiles();
    metadata(SLOT_2, false, true, true);
    metadata(0u, true, false, false);
    CHECK(answered("EXECUTE_NOW", "EXECUTE_FALLBACK", URDOS_EIM_EXECUTE_FALLBACK_ECALL_ACTIVE, 0x9000u));
    /* catBusy. */
    two_profiles();
    metadata(SLOT_2, false, true, true);
    notifying(0u);
    card.proactive.state = URDOS_PROACTIVE_FETCHED;
    CHECK_EQ_U(es10(request_of("EXECUTE_NOW")), 0x9000u);
    CHECK(data_is(answer_of("EXECUTE_FALLBACK", URDOS_EIM_EXECUTE_FALLBACK_CAT_BUSY)));
    card.proactive.state = URDOS_PROACTIVE_IDLE;
    /* ok at once: the Fallback Profile enabled, the profile before it recorded, the rollback permission gone. */
    CHECK(answered("EXECUTE_NOW", "EXECUTE_FALLBACK", URDOS_EIM_EXECUTE_FALLBACK_OK, 0x9000u));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    CHECK(card.profile->slot == SLOT_2);
    stored(state);
    CHECK((state[URDOS_PSMO_S_FLAGS] & URDOS_PSMO_F_FALLBACK) != 0u && memcmp(&state[URDOS_PSMO_S_FALLBACK], ICCID_1, URDOS_PROFILE_ICCID_LEN) == 0);
    /* The recorded profile is not deleted while the Fallback Profile is enabled: returnFallbackProfile (clause 3.4.3 step 2c). */
    fresh_run(&run);
    CHECK_EQ_U(one(&run, &del, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_DELETE_RETURN_FALLBACK_PROFILE);
    /* catBusy on the way back, then ok: the profile before it enabled again, the record gone (D16). */
    CHECK_EQ_U(run_hex("01A4040010" ISD_R), 0x6127u);
    card.proactive.state = URDOS_PROACTIVE_FETCHED;
    CHECK_EQ_U(es10(request_of("RETURN_NOW")), 0x9000u);
    CHECK(data_is(answer_of("RETURN_FROM_FALLBACK", URDOS_EIM_RETURN_FROM_FALLBACK_CAT_BUSY)));
    card.proactive.state = URDOS_PROACTIVE_IDLE;
    CHECK(answered("RETURN_NOW", "RETURN_FROM_FALLBACK", URDOS_EIM_RETURN_FROM_FALLBACK_OK, 0x9000u));
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK(card.profile->slot == 0u && !flag_is(URDOS_PSMO_F_FALLBACK));
    CHECK(answered("RETURN_NOW", "RETURN_FROM_FALLBACK", URDOS_EIM_RETURN_FROM_FALLBACK_FALLBACK_NOT_AVAILABLE, 0x9000u));
    /* With the flag: marked and REFRESH, both ways. */
    two_profiles();
    metadata(SLOT_2, false, true, true);
    CHECK(answered("EXECUTE_REFRESH", "EXECUTE_FALLBACK", URDOS_EIM_EXECUTE_FALLBACK_OK, 0x910Bu));
    CHECK(marked_as(0u, SLOT_2));
    CHECK_EQ_U(fetched_refresh(), URDOS_REFRESH_PROFILE_STATE_CHANGE);
    CHECK(power_cycle());
    session_again();
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    CHECK(answered("RETURN_REFRESH", "RETURN_FROM_FALLBACK", URDOS_EIM_RETURN_FROM_FALLBACK_OK, 0x910Bu));
    CHECK(marked_as(SLOT_2, 0u));
    /* Recorded, and the enabled profile is not the Fallback Profile (another change came between): fallbackNotAvailable. */
    two_profiles();
    metadata(SLOT_2, false, true, true);
    CHECK(answered("EXECUTE_NOW", "EXECUTE_FALLBACK", URDOS_EIM_EXECUTE_FALLBACK_OK, 0x9000u));
    test_work_begins();
    CHECK_EQ_U(urdos_platform_switch(test_card_platform(), SLOT_2, 0u), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(power_cycle());
    session_again();
    CHECK(flag_is(URDOS_PSMO_F_FALLBACK));
    CHECK(answered("RETURN_NOW", "RETURN_FROM_FALLBACK", URDOS_EIM_RETURN_FROM_FALLBACK_FALLBACK_NOT_AVAILABLE, 0x9000u));
    /* The recorded profile deleted meanwhile: fallbackNotAvailable (clause 5.9.21's third check). */
    two_profiles();
    metadata(SLOT_2, false, true, true);
    CHECK(answered("EXECUTE_NOW", "EXECUTE_FALLBACK", URDOS_EIM_EXECUTE_FALLBACK_OK, 0x9000u));
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_drop(test_card_platform(), 0u), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK_EQ_U(run_hex("01A4040010" ISD_R), 0x6127u);
    CHECK(answered("RETURN_NOW", "RETURN_FROM_FALLBACK", URDOS_EIM_RETURN_FROM_FALLBACK_FALLBACK_NOT_AVAILABLE, 0x9000u));
    /* No profile enabled: commandError. */
    two_profiles();
    metadata(SLOT_2, false, true, true);
    CHECK(test_disable_profile());
    session_again();
    CHECK(answered("EXECUTE_NOW", "EXECUTE_FALLBACK", URDOS_EIM_EXECUTE_FALLBACK_COMMAND_ERROR, 0x9000u));
    /* An enable PSMO forgets what the Fallback Mechanism recorded (clause 3.4.1 step 3). */
    two_profiles();
    metadata(SLOT_2, false, true, true);
    CHECK(answered("EXECUTE_NOW", "EXECUTE_FALLBACK", URDOS_EIM_EXECUTE_FALLBACK_OK, 0x9000u));
    {
        urdos_eim_operation en = op_iccid(URDOS_EIM_PSMO_ENABLE, ICCID_1, false);

        fresh_run(&run);
        CHECK_EQ_U(one(&run, &en, &result), URDOS_EIM_STEP_DONE);
    }
    CHECK(!flag_is(URDOS_PSMO_F_FALLBACK));
    (void)p;
}

/* GetConnectivityParameters (clause 5.9.24): parametersNotAvailable (D17). */
static void test_connectivity(void)
{
    two_profiles();
    CHECK(answered("CONNECTIVITY", "CONNECTIVITY", URDOS_EIM_CONNECTIVITY_PARAMETERS_NOT_AVAILABLE, 0x9000u));
}

/* Each function's decoder with nothing, one octet, a cut header and an over-claiming length: '6A 80', nothing written. */
static void test_requests_cut(void)
{
    typedef urdos_sw function(urdos_card *card, size_t request_len, urdos_der_out *out);
    static function *const functions[] = { urdos_eim_immediate_enable, urdos_eim_rollback, urdos_eim_configure_immediate,
                                           urdos_eim_execute_fallback, urdos_eim_return_from_fallback };
    /* Coverage row A511: GetConnectivityParameters ('BF5F') is core/src/connectivity.c's. */
    static const char *const whole[] = { "BF5A03800100", "BF5803800100", "BF5900", "BF5D03800100", "BF5E03800100" };
    unsigned f;

    two_profiles();
    for (f = 0u; f < sizeof(functions) / sizeof(functions[0]); f++) {
        uint8_t request[8];
        size_t n = hex_bytes(whole[f], request, sizeof(request));
        size_t cuts[4];
        unsigned c;

        cuts[0] = 0u;
        cuts[1] = 1u;
        cuts[2] = 2u;
        cuts[3] = n;
        for (c = 0u; c < 4u; c++) {
            urdos_der_out w;

            memcpy(card.isdr.request, request, n);
            if (c == 3u) {
                card.isdr.request[2] = (uint8_t)(card.isdr.request[2] + 1u); /* the length claims one octet more than there is */
            }
            urdos_der_out_begin(&w, card.isdr.response, sizeof(card.isdr.response));
            test_work_begins();
            CHECK_EQ_U(functions[f](&card, cuts[c], &w), URDOS_SW_INCORRECT_DATA);
            test_work_ends();
            CHECK_EQ_U(urdos_der_out_length(&w), 0u);
        }
    }
    CHECK(!flag_is(URDOS_PSMO_F_IMMEDIATE));
}

/* Every answer of the vectors is the codec's for its code, so a function that answers a code answers the module's octets. */
static void test_answers(void)
{
    unsigned i;

    for (i = 0u; i < VEC_ANSWERS_COUNT; i++) {
        const vec_answer *a = &VEC_ANSWERS[i];
        uint8_t buffer[16];
        uint8_t expected[16];
        size_t n = hex_bytes(a->hex, expected, sizeof(expected));
        size_t len = 0u;
        const uint8_t *data;
        urdos_der_out w;

        urdos_der_out_begin(&w, buffer, sizeof(buffer));
        if (strcmp(a->set, "IMMEDIATE_ENABLE") == 0) {
            urdos_eim_encode_immediate_enable(&w, (uint8_t)a->value);
        } else if (strcmp(a->set, "PROFILE_ROLLBACK") == 0) {
            urdos_eim_encode_rollback(&w, (uint8_t)a->value, NULL, 0u);
        } else if (strcmp(a->set, "IMMEDIATE_ENABLING") == 0) {
            urdos_eim_encode_configure_immediate(&w, (uint8_t)a->value);
        } else if (strcmp(a->set, "EXECUTE_FALLBACK") == 0) {
            urdos_eim_encode_execute_fallback(&w, (uint8_t)a->value);
        } else if (strcmp(a->set, "RETURN_FROM_FALLBACK") == 0) {
            urdos_eim_encode_return_from_fallback(&w, (uint8_t)a->value);
        } else {
            urdos_eim_encode_connectivity_error(&w, (uint8_t)a->value);
        }
        data = urdos_der_out_data(&w, &len);
        CHECK(data != NULL && len == n && memcmp(data, expected, n) == 0);
    }
    /* The rows of the six result types, whole: 5 + 5 + 4 + 7 + 5 + 2 named numbers, ok of ProfileRollback written with its result. */
    CHECK_EQ_U(VEC_ANSWERS_COUNT, 5u + 4u + 4u + 7u + 5u + 2u);
}

/* ---- the power cuts ---- */

/*
 * A command, or a package's operations, cut at each of its flash operations in the three styles: after the start the
 * card is as before it or as after it, and `before` / `after` say which. `act` runs it; `ready` sets the card up again.
 */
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
        ready();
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

/* The setup of each cut: the card made, then its flash image is what each try starts from. */
static void ready_two(void)
{
    two_profiles();
}

static void ready_fallback(void)
{
    two_profiles();
    metadata(SLOT_2, false, true, true);
}

/* A package with an enable that grants the rollback and a delete: marks, the permission and a delete mark, all or none. */
static void act_package(void)
{
    package_run p;
    urdos_eim_package package;
    urdos_eim_operation operation;
    size_t at = 0u;
    static uint8_t request[URDOS_ISDR_REQUEST_MAX];
    /* enable ICCID_2 with the rollback flag, then delete nothing that is referenced: the scenario DISABLE_DELETE's
     * shape is not the one here; this is ENABLE_ROLLBACK followed by a delete of the disabled profile, made below. */
    size_t n = hex_bytes(scenario("ENABLE_ROLLBACK")->package, request, sizeof(request));

    memset(&p, 0, sizeof(p));
    p.run.scratch = scratch;
    p.run.scratch_len = sizeof(scratch);
    memcpy(card.isdr.request, request, n);
    if (urdos_eim_decode_package(card.isdr.request, n, &package) != URDOS_EIM_FINE || !urdos_tx_begin(urdos_card_tx(&card))) {
        return;
    }
    (void)urdos_psmo_rollback_reset(&card);
    while (urdos_eim_package_next(&package, &at, &operation) == URDOS_EIM_FINE) {
        (void)urdos_psmo_execute(&card, &p.run, &operation, &p.results[0]);
    }
    (void)urdos_tx_commit(urdos_card_tx(&card));
}

static bool package_before(void)
{
    return marked_as(URDOS_SLOT_NONE, URDOS_SLOT_NONE) && !flag_is(URDOS_PSMO_F_ROLLBACK) && state_of(0u) == URDOS_PROFILE_ENABLED;
}

static bool package_after(void)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    uint16_t off;
    uint16_t on;

    /* After a power cycle the marks are carried out by the start: the switch made and the permission recorded. */
    if (urdos_platform_marked(test_card_platform(), &off, &on)) {
        return marked_as(0u, SLOT_2) && flag_is(URDOS_PSMO_F_ROLLBACK);
    }
    stored(state);
    return state_of(SLOT_2) == URDOS_PROFILE_ENABLED && state_of(0u) == URDOS_PROFILE_DISABLED &&
           (state[URDOS_PSMO_S_FLAGS] & URDOS_PSMO_F_ROLLBACK) != 0u && memcmp(&state[URDOS_PSMO_S_ROLLBACK], ICCID_1, URDOS_PROFILE_ICCID_LEN) == 0;
}

static void act_configure(void)
{
    session_again();
    (void)es10(request_of("CONFIGURE_ALL"));
}

static bool configure_before(void)
{
    uint8_t address[64];
    size_t len = 0u;

    return !urdos_psmo_immediate_configured(test_card_platform()) &&
           !urdos_platform_get(test_card_platform(), URDOS_PLATFORM_DEFAULT_DP_ADDRESS, address, sizeof(address), &len);
}

static bool configure_after(void)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    uint8_t address[64];
    size_t len = 0u;

    stored(state);
    return (state[URDOS_PSMO_S_FLAGS] & URDOS_PSMO_F_IMMEDIATE) != 0u && state[URDOS_PSMO_S_OID_LEN] > 0u &&
           urdos_platform_get(test_card_platform(), URDOS_PLATFORM_DEFAULT_DP_ADDRESS, address, sizeof(address), &len) && len == strlen(VEC_ADDRESS);
}

static void act_execute(void)
{
    session_again();
    (void)es10(request_of("EXECUTE_NOW"));
}

static bool execute_before(void)
{
    return state_of(0u) == URDOS_PROFILE_ENABLED && state_of(SLOT_2) == URDOS_PROFILE_DISABLED && !flag_is(URDOS_PSMO_F_FALLBACK);
}

static bool execute_after(void)
{
    return state_of(SLOT_2) == URDOS_PROFILE_ENABLED && state_of(0u) == URDOS_PROFILE_DISABLED && flag_is(URDOS_PSMO_F_FALLBACK);
}

/* The deletion after a package: the disabled profile marked, then urdos_psmo_carry_out. */
static void ready_marked(void)
{
    package_run p;

    two_profiles();
    notifying(SLOT_2);
    run_scenario("DELETE_DISABLED", &p);
}

static bool carry_after(void)
{
    return state_of(SLOT_2) == 0u && deletes_marked() == 0u && others_stored() == 1u;
}

/* A package with a delete: its mark, all or none; a start that carries deletions out may have made it already. */
static void act_delete_package(void)
{
    static uint8_t request[URDOS_ISDR_REQUEST_MAX];
    urdos_eim_run run;
    urdos_eim_result result;
    urdos_eim_package package;
    urdos_eim_operation operation;
    size_t at = 0u;
    size_t n = hex_bytes(scenario("DELETE_DISABLED")->package, request, sizeof(request));

    fresh_run(&run);
    memcpy(card.isdr.request, request, n);
    if (urdos_eim_decode_package(card.isdr.request, n, &package) != URDOS_EIM_FINE || !urdos_tx_begin(urdos_card_tx(&card))) {
        return;
    }
    (void)urdos_psmo_rollback_reset(&card);
    while (urdos_eim_package_next(&package, &at, &operation) == URDOS_EIM_FINE) {
        (void)urdos_psmo_execute(&card, &run, &operation, &result);
    }
    (void)urdos_tx_commit(urdos_card_tx(&card));
}

static bool delete_before(void)
{
    return state_of(SLOT_2) == URDOS_PROFILE_DISABLED && deletes_marked() == 0u;
}

static bool delete_after(void)
{
    return (state_of(SLOT_2) == URDOS_PROFILE_DISABLED && deletes_marked() == 1u) || (state_of(SLOT_2) == 0u && deletes_marked() == 0u);
}

/* ProfileRollback: the switch, the result made again and the permission spent, in one command. */
static void ready_rollback(void)
{
    package_run p;

    two_profiles();
    granted(&p);
    CHECK(power_cycle());
}

static void act_rollback(void)
{
    session_again();
    (void)es10(request_of("ROLLBACK_NOW"));
}

static bool rollback_before(void)
{
    return state_of(SLOT_2) == URDOS_PROFILE_ENABLED && state_of(0u) == URDOS_PROFILE_DISABLED && flag_is(URDOS_PSMO_F_ROLLBACK);
}

static bool rollback_after(void)
{
    return state_of(0u) == URDOS_PROFILE_ENABLED && state_of(SLOT_2) == URDOS_PROFILE_DISABLED && !flag_is(URDOS_PSMO_F_ROLLBACK);
}

/* ImmediateEnable: the switch and the spent context, in one command. */
static void ready_immediate(void)
{
    two_profiles();
    CHECK(answered("CONFIGURE_ALL", "IMMEDIATE_ENABLING", URDOS_EIM_IMMEDIATE_ENABLING_OK, 0x9000u));
    downloaded(SLOT_2, true);
}

static void act_immediate(void)
{
    session_again();
    (void)es10(request_of("IMMEDIATE_NOW"));
}

static bool immediate_before(void)
{
    return state_of(0u) == URDOS_PROFILE_ENABLED && state_of(SLOT_2) == URDOS_PROFILE_DISABLED;
}

static bool immediate_after(void)
{
    return state_of(SLOT_2) == URDOS_PROFILE_ENABLED && state_of(0u) == URDOS_PROFILE_DISABLED && !flag_is(URDOS_PSMO_F_CONTEXT);
}

/* ReturnFromFallback: the switch back and the record gone. */
static void ready_returning(void)
{
    two_profiles();
    metadata(SLOT_2, false, true, true);
    CHECK(answered("EXECUTE_NOW", "EXECUTE_FALLBACK", URDOS_EIM_EXECUTE_FALLBACK_OK, 0x9000u));
}

static void act_return(void)
{
    session_again();
    (void)es10(request_of("RETURN_NOW"));
}

static bool return_before(void)
{
    return state_of(SLOT_2) == URDOS_PROFILE_ENABLED && flag_is(URDOS_PSMO_F_FALLBACK);
}

static bool return_after(void)
{
    return state_of(0u) == URDOS_PROFILE_ENABLED && state_of(SLOT_2) == URDOS_PROFILE_DISABLED && !flag_is(URDOS_PSMO_F_FALLBACK);
}

/* urdos_psmo_installed, as the end of a download calls it: the context and the grant, all or none. */
static void ready_configured(void)
{
    two_profiles();
    CHECK(answered("CONFIGURE_ALL", "IMMEDIATE_ENABLING", URDOS_EIM_IMMEDIATE_ENABLING_OK, 0x9000u));
}

static void act_installed(void)
{
    uint8_t oid[16];
    size_t oid_len = hex_bytes(VEC_OID_CONTENT, oid, sizeof(oid));

    memcpy(card.isdr.session.dp_auth.oid, oid, oid_len);
    card.isdr.session.dp_auth.oid_len = (uint8_t)oid_len;
    memcpy(card.isdr.session.address, VEC_ADDRESS, strlen(VEC_ADDRESS));
    card.isdr.session.address_len = (uint8_t)strlen(VEC_ADDRESS);
    if (urdos_tx_begin(urdos_card_tx(&card))) {
        (void)urdos_psmo_installed(&card, SLOT_2);
        (void)urdos_tx_commit(urdos_card_tx(&card));
    }
}

static bool installed_before(void)
{
    return flag_is(URDOS_PSMO_F_IMMEDIATE) && !flag_is(URDOS_PSMO_F_CONTEXT) && !flag_is(URDOS_PSMO_F_GRANT);
}

static bool installed_after(void)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];

    stored(state);
    return flag_is(URDOS_PSMO_F_CONTEXT) && flag_is(URDOS_PSMO_F_GRANT) && memcmp(&state[URDOS_PSMO_S_GRANT], ICCID_2, URDOS_PROFILE_ICCID_LEN) == 0;
}

static void test_power_cuts(void)
{
    cut_everywhere("A package with a delete", ready_two, act_delete_package, delete_before, delete_after);
    cut_everywhere("ProfileRollback", ready_rollback, act_rollback, rollback_before, rollback_after);
    cut_everywhere("ImmediateEnable", ready_immediate, act_immediate, immediate_before, immediate_after);
    cut_everywhere("ReturnFromFallback", ready_returning, act_return, return_before, return_after);
    cut_everywhere("The end of a download (urdos_psmo_installed)", ready_configured, act_installed, installed_before, installed_after);
    cut_everywhere("A package with an enable that grants the rollback", ready_two, act_package, package_before, package_after);
    cut_everywhere("ConfigureImmediateProfileEnabling", ready_two, act_configure, configure_before, configure_after);
    cut_everywhere("ExecuteFallbackMechanism", ready_fallback, act_execute, execute_before, execute_after);
    /*
     * The deletion after a package, cut at each flash operation of the transaction it runs in (urdos_psmo_carry_out):
     * the next start makes it whole every time (card.c start_platform calls urdos_psmo_start), so after it the card
     * is the state after; and the start's own deletion, cut, is made whole by the start after it.
     */
    {
        static uint8_t image[FLASH_MODEL_BYTES];
        static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
        unsigned long total;
        unsigned long cut;
        unsigned whole = 0u;

        ready_marked();
        urdos_card_power_off(&card);
        memcpy(image, card_flash.bytes, card_flash.api.size);
        CHECK(power_cycle());
        total = test_start_ops;
        CHECK(total >= 1u && carry_after());
        for (cut = 1u; cut <= total * 3u; cut++) {
            memcpy(card_flash.bytes, image, card_flash.api.size);
            CHECK(power_cycle());
            CHECK(carry_after());
            memcpy(card_flash.bytes, image, card_flash.api.size);
            test_start_cut = (cut - 1u) % total + 1u;
            test_start_style = styles[(cut - 1u) / total];
            card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
            (void)power_cycle();
            if (!power_cycle() || !carry_after()) {
                CHECK(false);
                printf("  the deletion of a start cut at operation %lu: not whole after the next start\n", (cut - 1u) % total + 1u);
                break;
            }
            whole++;
            CHECK(!card_flash.violation);
        }
        CHECK_EQ_U(whole, total * 3u);
        printf("The deletion after a package, made by the start: the power cut at each of its %lu flash operations in 3 styles, whole after the "
               "next start each time\n", total);
    }
}

/* ---- the ISD-R's calls into psmo.c and eim_config.c (the wiring of isdr.c, card.c, rsp_session.c) ---- */

static const vec_hook *hook(const char *name)
{
    unsigned i;

    for (i = 0u; i < VEC_HOOKS_COUNT; i++) {
        if (strcmp(VEC_HOOKS[i].name, name) == 0) {
            return &VEC_HOOKS[i];
        }
    }
    CHECK(false);
    return &VEC_HOOKS[0];
}

static bool hook_answered(const char *name)
{
    unsigned sw = es10(hook(name)->request);

    if (sw != 0x9000u || !data_is(hook(name)->answer)) {
        printf("  %s: status %04X\n", name, sw);
        return false;
    }
    return true;
}

/*
 * SetDefaultDpAddress 'BF65' while immediate enable is configured (clause 5.9.25); eUICCMemoryReset's
 * resetImmediateEnableConfig, resetEimConfigData and a profile option (clause 5.9.5, pages 130 and 131); an ES10
 * function over APDUs ending the session context of ImmediateEnable and a notification retrieval keeping it (clause
 * 5.9.15); each answer held to asn1tools.
 */
static void test_isdr_hooks(void)
{
    package_run p;

    two_profiles();
    CHECK(hook_answered("SET_DP_SGP32_OK"));
    CHECK(answered("CONFIGURE_FLAG", "IMMEDIATE_ENABLING", URDOS_EIM_IMMEDIATE_ENABLING_OK, 0x9000u));
    CHECK(hook_answered("SET_DP_SGP32_REFUSED"));
    CHECK(hook_answered("RESET_IEC"));
    CHECK(!flag_is(URDOS_PSMO_F_IMMEDIATE));
    CHECK(hook_answered("SET_DP_SGP32_OK"));
    with_eim();
    CHECK(urdos_eim_config_any(test_card_platform()));
    CHECK(hook_answered("RESET_EIM"));
    CHECK(!urdos_eim_config_any(test_card_platform()));

    /* Deleting profiles resets the rollback's grant, whether or not a profile went (page 130). */
    two_profiles();
    run_scenario("ENABLE_ROLLBACK", &p);
    CHECK(power_cycle());
    session_again();
    CHECK(flag_is(URDOS_PSMO_F_ROLLBACK));
    CHECK(hook_answered("RESET_TEST_PROFILES"));
    CHECK(!flag_is(URDOS_PSMO_F_ROLLBACK));

    /* The context of a download: a RetrieveNotificationsList keeps it, a GetEID ends it, both by STORE DATA. */
    two_profiles();
    downloaded(SLOT_2, true);
    CHECK(flag_is(URDOS_PSMO_F_CONTEXT));
    CHECK_EQ_U(es10("BF2B04A0028200"), 0x9000u);
    CHECK(flag_is(URDOS_PSMO_F_CONTEXT));
    CHECK_EQ_U(es10("BF3E035C015A"), 0x9000u);
    CHECK(!flag_is(URDOS_PSMO_F_CONTEXT));
    printf("the ISD-R's eIM calls: SetDefaultDpAddress beside immediate enabling, three resets, the end of a download's context\n");
}

/* ---- an eUICCMemoryReset the storage refused, given up by a later change (MEP3-L6, register page UD-48; tests/test_es10c.c has the commands) ---- */

static void reset_is_pending(void)
{
    static const uint8_t intent[5] = { 0u, 0u, 0u, 0u, 0x01u };

    test_work_begins();
    CHECK_EQ_U(urdos_platform_put(test_card_platform(), URDOS_PLATFORM_MEMORY_RESET_INTENT, intent, sizeof(intent)), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(urdos_isdr_reset_pending(&card));
}

/* Each change of the platform that gives a pending reset up, kept and undone with it, and two writes that do not. */
typedef enum {
    CHANGE_CREATE, CHANGE_DESCRIBE, CHANGE_STATE, CHANGE_SWITCH, CHANGE_MARK, CHANGE_DROP, CHANGE_DELETE, CHANGE_ADDRESS, CHANGE_IMMEDIATE,
    CHANGES, CHANGE_TOKEN = CHANGES, CHANGE_RESUME, CHANGES_ALL
} change;

static bool changed(change c)
{
    static const uint8_t iccid[URDOS_PROFILE_ICCID_LEN] = { 0x98u, 0x88u, 0x02u, 0x21u, 0x43u, 0x65u, 0x87u, 0x09u, 0x31u, 0xF1u };
    static const uint8_t four[4] = { 0u, 0u, 0u, 1u };
    static urdos_profile profile;
    static uint16_t table[512];
    urdos_platform *platform = test_card_platform();
    urdos_eim_run run;
    urdos_eim_result result;
    urdos_eim_operation op;

    switch (c) {
    case CHANGE_CREATE:
        return urdos_platform_profile_create(platform, TEST_SLOT_SECOND, 4u) == URDOS_PLATFORM_OK;
    case CHANGE_DESCRIBE:
        return urdos_platform_profile_describe(platform, TEST_SLOT_SECOND, iccid, URDOS_ES10_CLASS_OPERATIONAL, 0u) == URDOS_PLATFORM_OK;
    case CHANGE_STATE:
        return urdos_platform_profile_set_state(platform, TEST_SLOT_SECOND, URDOS_PROFILE_DISABLED) == URDOS_PLATFORM_OK;
    case CHANGE_SWITCH:
        return urdos_platform_switch(platform, 0u, TEST_SLOT_SECOND) == URDOS_PLATFORM_OK;
    case CHANGE_MARK:
        return urdos_platform_mark_switch(platform, 0u, TEST_SLOT_SECOND, false) == URDOS_PLATFORM_OK;
    case CHANGE_DROP:
        return urdos_platform_profile_drop(platform, TEST_SLOT_SECOND) == URDOS_PLATFORM_OK;
    case CHANGE_DELETE:
        return urdos_platform_profile_open(platform, TEST_SLOT_SECOND, &profile, table, 512u) == URDOS_PLATFORM_OK &&
               urdos_platform_profile_delete(&profile) == URDOS_PLATFORM_OK;
    case CHANGE_ADDRESS:
    case CHANGE_IMMEDIATE:
        memset(&run, 0, sizeof(run));
        run.scratch = scratch;
        run.scratch_len = sizeof(scratch);
        memset(&op, 0, sizeof(op));
        op.kind = (uint8_t)((c == CHANGE_ADDRESS) ? URDOS_EIM_PSMO_SET_DEFAULT_DP_ADDRESS : URDOS_EIM_PSMO_CONFIGURE_IMMEDIATE_ENABLE);
        op.address.data = (const uint8_t *)"dp1.example.test";
        op.address.length = 16u;
        op.immediate.enable = true;
        memset(&result, 0, sizeof(result));
        return urdos_psmo_execute(&card, &run, &op, &result) == URDOS_EIM_STEP_DONE;
    case CHANGE_TOKEN:
        return urdos_platform_put(platform, URDOS_PLATFORM_EIM_TOKEN, four, sizeof(four)) == URDOS_PLATFORM_OK;
    case CHANGE_RESUME:
        return urdos_platform_profile_resume(platform, TEST_SLOT_SECOND) == URDOS_PLATFORM_OK;
    default:
        return false;
    }
}

static void test_changes_that_give_a_reset_up(void)
{
    unsigned c;

    for (c = 0u; c < (unsigned)CHANGES_ALL; c++) {
        fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
        if (c == (unsigned)CHANGE_CREATE) {
            test_work_begins();
            CHECK_EQ_U(urdos_platform_profile_drop(test_card_platform(), TEST_SLOT_SECOND), URDOS_PLATFORM_OK);
            test_work_ends();
        }
        reset_is_pending();
        /* In the change's transaction: undone with it. */
        test_work_begins();
        CHECK(changed((change)c));
        CHECK(urdos_isdr_reset_pending(&card) == (c >= (unsigned)CHANGES));
        urdos_tx_abort(&test_card_platform()->tx);
        CHECK(urdos_isdr_reset_pending(&card));
        test_work_begins();
        CHECK(changed((change)c));
        test_work_ends();
        if (urdos_isdr_reset_pending(&card) != (c >= (unsigned)CHANGES)) {
            CHECK(false);
            printf("  change %u: the reset's record %s\n", c, urdos_isdr_reset_pending(&card) ? "kept" : "gone");
        }
    }
    /* ES10a.SetDefaultDpAddress ('BF3F'): the address set ends it, and the next start leaves the address. */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK_EQ_U(run_hex("80AA00000AA9088100820101830107"), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4040010" ISD_R), 0x6127u);
    reset_is_pending();
    CHECK_EQ_U(es10("BF3F128010" "6470312E6578616D706C652E74657374"), 0x9000u);
    CHECK(!urdos_isdr_reset_pending(&card));
}

void test_psmo(void)
{
    test_state_item();
    test_isdr_hooks();
    test_metadata_unreadable();
    test_coverage();
    test_answers();
    test_scenarios();
    test_enable();
    test_disable();
    test_delete();
    test_list();
    test_get_rat();
    test_configure();
    test_fallback_attribute();
    test_set_address();
    test_unknown();
    test_immediate_enable();
    test_rollback();
    test_fallback();
    test_connectivity();
    test_requests_cut();
    test_power_cuts();
    test_changes_that_give_a_reset_up();
    /*
     * The card session ends here: its random generator lives in the crypto library's arena, which the next test file
     * (tests/test_bsp.c) makes again, and a generator left alive across that is freed into an arena that no longer has it.
     */
    CHECK(power_cycle());
}
