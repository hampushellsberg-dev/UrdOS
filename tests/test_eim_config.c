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
 * UrdOS tests: the eIM configuration and the eCOs (core/src/eim_config.c, urdos/eim.h).
 *
 * The steps of tests/vectors/eim_config.inc, written by tools/vectors/eim_config.py from asn1tools on the ASN.1
 * module of GSMA SGP.32 v1.3: AddInitialEim, GetEimConfigurationData and eUICCMemoryReset through STORE DATA on the
 * ISD-R of a card on a slice of the flash model, each answer held to asn1tools' octet for octet; the eCOs of a
 * package run through urdos_eco_execute as the package will run them (core/src/eim_package.c), their results written
 * by the codec's encoder and held to asn1tools' EuiccPackageResult. Then what the vectors cannot say: the layout on
 * the storage, the bounds of every function that takes a length or an index, and the power cut at every flash
 * operation of each write, after which the configuration is the one before or the one after, never one between.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "eim_config.h"
#include "support.h"
#include "urdos/eim.h"
#include "urdos/eim_codec.h"
#include "urdos/platform.h"

typedef struct {
    int kind;
    const char *name;
    const char *request[4];
    const char *response[4];
    unsigned sw;
    unsigned long value;
} vec_step;

enum { V_FRESH = 0, V_ES10, V_ECO, V_TOKEN_SET, V_TOKEN_IS, V_CORRUPT, V_POWER };

#include "vectors/eim_config.inc"

#define ISD_R "A0000005591010FFFFFFFF8900000100"
/* TERMINAL CAPABILITY with tag '84': the IPAd (SGP.32 v1.3 clause 3.8.2). */
#define DECLARE_IPAD "80AA000005A903840101"
#define SEQ 7u

static uint8_t request_buf[4u * 2048u];
static uint8_t expected_buf[4u * 2048u];
static uint8_t answer_buf[4u * 2048u];
static size_t answer_len;
static uint8_t scratch_room[2048];
static uint8_t entry_buf[URDOS_EIM_STORED_MAX];

/* The parts of a vector joined: its octets; NULL parts end it. */
static size_t joined(const char *const hex[4], uint8_t *buf, size_t cap)
{
    size_t len = 0u;
    unsigned i;

    for (i = 0u; i < 4u && hex[i] != NULL; i++) {
        len += hex_bytes(hex[i], &buf[len], cap - len);
    }
    return len;
}

static void sign_epr(uint8_t signature[64])
{
    unsigned i;

    for (i = 0u; i < 64u; i++) {
        signature[i] = (uint8_t)((3u * i + 1u) & 0xFFu);
    }
}

/* A card of the tests' identity with a platform of three slots, the IPAd declared, the ISD-R on the basic channel. */
static void ready(void)
{
    CHECK_EQ_U(run_hex(DECLARE_IPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
}

/* The flash geometry of the card: one page an erase unit, or sixteen as on the Pico 2. */
static test_backing backing = TEST_ON_SLICE_PAGE;

static void fresh_card(void)
{
    fresh_on(backing, TEST_IMAGE_SECOND_PROFILE);
    CHECK(card.platform != NULL);
    ready();
}

/*
 * An ES10 request in STORE DATA blocks of at most 255 octets (SGP.22 v2.7 clause 5.7.2), its response fetched whole
 * with GET RESPONSE into answer_buf: the last status word.
 */
static unsigned es10(const uint8_t *request, size_t len)
{
    uint8_t apdu[5u + 255u];
    size_t at = 0u;
    unsigned block = 0u;
    unsigned sw = 0u;

    answer_len = 0u;
    do {
        size_t n = (len - at > 255u) ? 255u : len - at;
        bool last = at + n == len;

        apdu[0] = 0x80u;
        apdu[1] = 0xE2u;
        apdu[2] = last ? 0x91u : 0x11u;
        apdu[3] = (uint8_t)block;
        apdu[4] = (uint8_t)n;
        memcpy(&apdu[5], &request[at], n);
        sw = run(apdu, 5u + n);
        at += n;
        block++;
        if (!last && sw != 0x9000u) {
            return sw;
        }
    } while (at < len);
    while ((sw & 0xFF00u) == 0x6100u) {
        uint8_t get[5] = { 0x00u, 0xC0u, 0x00u, 0x00u, (uint8_t)(sw & 0xFFu) };

        sw = run(get, sizeof(get));
        if (out_len < 2u || answer_len + out_len - 2u > sizeof(answer_buf)) {
            return 0u;
        }
        memcpy(&answer_buf[answer_len], out, out_len - 2u);
        answer_len += out_len - 2u;
    }
    return sw;
}

static bool same(const char *what, const uint8_t *got, size_t got_len, const uint8_t *want, size_t want_len)
{
    size_t i;

    if (got_len == want_len && memcmp(got, want, want_len) == 0) {
        return true;
    }
    for (i = 0u; i < got_len && i < want_len && got[i] == want[i]; i++) {
    }
    URDOS_TEST_FAIL("FAILED %s: %zu octets, %zu owed, the first difference at %zu\n", what, got_len, want_len, i);
    return false;
}

/* What the last package's operations answered, and whether one of them had the storage refuse it. */
static urdos_eim_result last_results[8];
static size_t last_count;
static bool last_failed;

/* The signed eUICC Package of a step run as the package runs its eCOs (urdos/eim.h): the result whole, or 0. */
static size_t run_package(const uint8_t *request, size_t len, size_t scratch_len, bool commit, uint8_t *result_out, size_t cap)
{
    urdos_eim_result results[8];
    urdos_eim_package package;
    urdos_eim_answer answer;
    urdos_eim_signing signing;
    urdos_eim_run run;
    urdos_der_out w;
    uint8_t signature[64];
    const uint8_t *data;
    size_t count = 0u;
    size_t at = 0u;
    size_t data_len = 0u;
    uint8_t index = 0u;
    bool failed = false;

    last_failed = false;
    last_count = 0u;
    if (urdos_eim_decode_package(request, len, &package) != URDOS_EIM_FINE || !package.eco ||
        !urdos_eim_config_find(card.platform, package.eim_id.data, package.eim_id.length, &index) || !urdos_tx_begin(urdos_card_tx(&card))) {
        return 0u;
    }
    memset(&run, 0, sizeof(run));
    run.eim_index = index;
    run.scratch = scratch_room;
    run.scratch_len = scratch_len;
    for (;;) {
        urdos_eim_operation operation;
        urdos_eim_status status = urdos_eim_package_next(&package, &at, &operation);
        urdos_eim_step step;

        if (status == URDOS_EIM_END || count == sizeof(results) / sizeof(results[0])) {
            break;
        }
        if (status != URDOS_EIM_FINE && status != URDOS_EIM_REFUSED) {
            failed = true;
            break;
        }
        step = urdos_eco_execute(&card, &run, &operation, &results[count++]);
        if (step == URDOS_EIM_STEP_FAILED) {
            failed = true;
            break;
        }
        if (step == URDOS_EIM_STEP_STOP) {
            break;
        }
    }
    /* "Update the counter value stored in the eUICC for the Associated eIM", last (clause 5.9.1). */
    last_failed = failed;
    memcpy(last_results, results, sizeof(results));
    last_count = count;
    failed = failed || !urdos_eim_counter_write(card.platform, index, package.counter);
    if (failed || !commit) {
        urdos_tx_abort(urdos_card_tx(&card));
        (void)urdos_tx_begin(urdos_card_tx(&card));
        (void)urdos_tx_commit(urdos_card_tx(&card));
        return 0u;
    }
    if (!urdos_tx_commit(urdos_card_tx(&card))) {
        return 0u;
    }
    memset(&answer, 0, sizeof(answer));
    answer.eim_id = package.eim_id;
    answer.counter = package.counter;
    answer.transaction_id = package.transaction_id;
    answer.seq_number = SEQ;
    answer.results = results;
    answer.count = count;
    sign_epr(signature);
    urdos_der_out_begin(&w, result_out, cap);
    urdos_eim_result_data(&w, &answer, sizeof(signature), &signing);
    urdos_eim_signed_finish(&w, &signing, signature);
    data = urdos_der_out_data(&w, &data_len);
    if (data == NULL) {
        return 0u;
    }
    memmove(result_out, data, data_len);
    return data_len;
}

static void token_put(uint32_t value)
{
    uint8_t raw[4] = { (uint8_t)(value >> 24), (uint8_t)(value >> 16), (uint8_t)(value >> 8), (uint8_t)value };

    test_work_begins();
    CHECK_EQ_U(urdos_platform_put(card.platform, URDOS_PLATFORM_EIM_TOKEN, raw, sizeof(raw)), URDOS_PLATFORM_OK);
    test_work_ends();
}

static void run_step(const vec_step *v)
{
    size_t request_len = joined(v->request, request_buf, sizeof(request_buf));
    size_t want_len = joined(v->response, expected_buf, sizeof(expected_buf));
    unsigned sw;

    switch (v->kind) {
    case V_FRESH:
        fresh_card();
        break;
    case V_POWER:
        CHECK(power_cycle());
        ready();
        break;
    case V_ES10:
        sw = es10(request_buf, request_len);
        if (sw != v->sw) {
            URDOS_TEST_FAIL("FAILED %s: status %04X, %04X owed\n", v->name, sw, v->sw);
        } else if (v->response[0] != NULL) {
            (void)same(v->name, answer_buf, answer_len, expected_buf, want_len);
        }
        urdos_test_checks++;
        break;
    case V_ECO: {
        size_t got = run_package(request_buf, request_len, (size_t)v->value, true, answer_buf, sizeof(answer_buf));

        if (got == 0u) {
            URDOS_TEST_FAIL("FAILED %s: the package did not run\n", v->name);
        } else {
            (void)same(v->name, answer_buf, got, expected_buf, want_len);
        }
        urdos_test_checks++;
        break;
    }
    case V_TOKEN_SET:
        token_put((uint32_t)v->value);
        break;
    case V_TOKEN_IS:
        CHECK_EQ_U(urdos_eim_token_counter(card.platform), v->value);
        break;
    case V_CORRUPT: {
        uint8_t raw[URDOS_EIM_DIRECTORY];

        memset(raw, 0, sizeof(raw));
        raw[0] = URDOS_EIM_DIRECTORY_VERSION + 1u;
        test_work_begins();
        CHECK_EQ_U(urdos_platform_put(card.platform, URDOS_PLATFORM_EIM_CONFIG, raw, sizeof(raw)), URDOS_PLATFORM_OK);
        test_work_ends();
        break;
    }
    default:
        CHECK(false);
    }
}

static const vec_step *step_named(const char *name)
{
    unsigned i;

    for (i = 0u; i < VEC_STEPS_COUNT; i++) {
        if (strcmp(VEC_STEPS[i].name, name) == 0) {
            return &VEC_STEPS[i];
        }
    }
    URDOS_TEST_FAIL("FAILED: no step \"%s\"\n", name);
    return NULL;
}

static void test_steps(void)
{
    unsigned i;
    int failures = urdos_test_failures;

    for (i = 0u; i < VEC_STEPS_COUNT; i++) {
        run_step(&VEC_STEPS[i]);
    }
    printf("eIM configuration: %u steps against asn1tools' octets, %s\n", VEC_STEPS_COUNT, (urdos_test_failures == failures) ? "every one held" : "FAILED");
}

/* ---- the layout on the storage (core/src/eim_config.h) ---- */

static bool file_there(uint16_t fid)
{
    uint32_t size = 0u;

    return urdos_platform_file_size(card.platform, fid, &size) && size > 0u;
}

static bool item_there(urdos_platform_item item)
{
    uint8_t raw[64];
    size_t len = 0u;

    return urdos_platform_get(card.platform, item, raw, sizeof(raw), &len);
}

static void test_layout(void)
{
    urdos_eim_stored stored;
    uint8_t index = 0xFFu;

    fresh_card();
    CHECK(!item_there(URDOS_PLATFORM_EIM_CONFIG) && !item_there(URDOS_PLATFORM_EIM_TOKEN) && !urdos_eim_config_any(card.platform));
    run_step(step_named("AddInitialEim of EIM_CONFIG_DATA1 (4.2.25.2 #01)"));
    CHECK(item_there(URDOS_PLATFORM_EIM_CONFIG) && !item_there(URDOS_PLATFORM_EIM_TOKEN) && urdos_eim_config_any(card.platform));
    CHECK(file_there(URDOS_PLATFORM_FILE_EIM(0u)) && !file_there(URDOS_PLATFORM_FILE_EIM_OTHER(0u)) && !file_there(URDOS_PLATFORM_FILE_EIM(1u)));
    CHECK(urdos_eim_config_find(card.platform, (const uint8_t *)"testeim1", 8u, &index) && index == 0u);
    CHECK(urdos_eim_config_read(card.platform, 0u, &stored, entry_buf, sizeof(entry_buf)));
    CHECK(stored.index == 0u && stored.config.counter_state == URDOS_EIM_INTEGER_VALUE && stored.config.counter == 5u &&
          stored.config.token_state == URDOS_EIM_INTEGER_ABSENT && stored.config.key_kind == URDOS_EIM_KEY_PUBLIC &&
          stored.config.tls_kind == URDOS_EIM_KEY_ABSENT && stored.config.has_id_type && stored.config.id_type == 3u && stored.config.has_protocols &&
          stored.config.protocols == URDOS_EIM_PROTOCOL_PROPRIETARY && stored.config.ci_pkid.length == 20u && stored.config.ci_pkid.data[0] == 0xC1u &&
          !stored.config.indirect_download && stored.config.proprietary.data == NULL && stored.config.eim_fqdn.length == 19u);
    /* The key is kept as the whole alternative it came as, which the TLS policy reads whole; the content is handed out as the codec's. */
    {
        static const uint8_t zeros[8];
        urdos_eim_octets whole;
        urdos_eim_octets loose = { &zeros[4], 4u };

        CHECK(urdos_eim_config_alternative(&stored.config.key, stored.config.key_kind, &whole));
        CHECK(stored.config.key.data != NULL && whole.data == stored.config.key.data - 2 && whole.length == stored.config.key.length + 2u && whole.data[0] == 0xA0u &&
              whole.data[1] == stored.config.key.length && stored.config.key.data[0] == 0x30u);
        CHECK(!urdos_eim_config_alternative(&stored.config.key, URDOS_EIM_KEY_CERTIFICATE, &whole) && whole.data == NULL);
        CHECK(!urdos_eim_config_alternative(&stored.config.key, URDOS_EIM_KEY_ABSENT, &whole));
        CHECK(!urdos_eim_config_alternative(&loose, URDOS_EIM_KEY_PUBLIC, &whole));
        loose.data = NULL;
        CHECK(!urdos_eim_config_alternative(&loose, URDOS_EIM_KEY_PUBLIC, &whole));
    }
    /* The counter set last by a package, and nothing else with it. */
    test_work_begins();
    CHECK(urdos_eim_counter_write(card.platform, 0u, 77u));
    test_work_ends();
    CHECK(urdos_eim_config_read(card.platform, 0u, &stored, entry_buf, sizeof(entry_buf)) && stored.config.counter == 77u);
    /* An eCO's update writes the slot's other file and drops the one it replaces. */
    run_step(step_named("addEim of EIM_CONFIG_DATA2 (ADD_EIM_RES_OK_1)"));
    CHECK(file_there(URDOS_PLATFORM_FILE_EIM(1u)));
    run_step(step_named("updateEim of the counter (EIM_CONFIG_DATA2_UPDATE_COUNTER, UPDATE_EIM_RES_OK_1)"));
    CHECK(!file_there(URDOS_PLATFORM_FILE_EIM(1u)) && file_there(URDOS_PLATFORM_FILE_EIM_OTHER(1u)));
    CHECK(urdos_eim_config_read(card.platform, 1u, &stored, entry_buf, sizeof(entry_buf)) && stored.config.counter == 50u);
    run_step(step_named("updateEim to a lower counter with a new key"));
    CHECK(file_there(URDOS_PLATFORM_FILE_EIM(1u)) && !file_there(URDOS_PLATFORM_FILE_EIM_OTHER(1u)));
    CHECK(urdos_eim_config_read(card.platform, 1u, &stored, entry_buf, sizeof(entry_buf)) && stored.config.counter == 2u &&
          stored.config.key_kind == URDOS_EIM_KEY_CERTIFICATE);
    {
        urdos_eim_octets whole;

        /* A certificate over 255 octets: 'A1 82' and two octets of length. */
        CHECK(urdos_eim_config_alternative(&stored.config.key, stored.config.key_kind, &whole) && whole.data[0] == 0xA1u &&
              whole.data[1] == 0x82u && whole.length == stored.config.key.length + 4u);
    }
    /* The reset takes the directory and every file, and leaves the token counter. */
    token_put(9u);
    run_step(step_named("resetEimConfigData with eIMs: ok"));
    CHECK(!item_there(URDOS_PLATFORM_EIM_CONFIG) && item_there(URDOS_PLATFORM_EIM_TOKEN) && urdos_eim_token_counter(card.platform) == 9u);
    CHECK(!file_there(URDOS_PLATFORM_FILE_EIM(0u)) && !file_there(URDOS_PLATFORM_FILE_EIM(1u)) && !file_there(URDOS_PLATFORM_FILE_EIM_OTHER(1u)));
    CHECK(!urdos_eim_config_any(card.platform) && !urdos_eim_config_find(card.platform, (const uint8_t *)"testeim1", 8u, &index));
}

/*
 * The signing eIM deletes itself and adds another in the same package (clause 3.5.1.2 step 2): the new eIM takes a slot
 * of its own, so the counter the package sets last is not the new one's.
 */
static void test_self_delete(void)
{
    urdos_eim_stored stored;
    uint8_t index = 0xFFu;

    fresh_card();
    run_step(step_named("AddInitialEim of EIM_CONFIG_DATA1 (4.2.25.2 #01)"));
    run_step(step_named("addEim of EIM_CONFIG_DATA2 (ADD_EIM_RES_OK_1)"));
    {
        /* The vector's result has the token of its own scenario: here the package runs and its result is not compared. */
        const vec_step *v = step_named("deleteEim of itself, then listEim: it is gone at once");
        size_t len = (v != NULL) ? joined(v->request, request_buf, sizeof(request_buf)) : 0u;

        CHECK(len > 0u && run_package(request_buf, len, sizeof(scratch_room), true, answer_buf, sizeof(answer_buf)) > 0u);
    }
    CHECK(urdos_eim_config_find(card.platform, (const uint8_t *)"eim4", 4u, &index) && index == 2u);
    CHECK(urdos_eim_config_read(card.platform, index, &stored, entry_buf, sizeof(entry_buf)) && stored.config.counter == 1u &&
          stored.config.token_state == URDOS_EIM_INTEGER_VALUE && stored.config.token == 1u);
    CHECK(!urdos_eim_config_read(card.platform, 1u, &stored, entry_buf, sizeof(entry_buf)));
    CHECK(!file_there(URDOS_PLATFORM_FILE_EIM(1u)) && !file_there(URDOS_PLATFORM_FILE_EIM_OTHER(1u)));
}

/* ---- every function that takes a length or an index: nothing, one octet, a cut header, an over-claiming length ---- */

static urdos_sw direct(urdos_sw (*function)(urdos_card *, size_t, urdos_der_out *), const char *hex)
{
    uint8_t response[64];
    urdos_der_out w;
    size_t len = hex_bytes(hex, card.isdr.request, sizeof(card.isdr.request));

    urdos_der_out_begin(&w, response, sizeof(response));
    return function(&card, len, &w);
}

static void test_bounds(void)
{
    static const char *const shapes[] = { "", "BF", "BF57", "BF5781", "BF5781FF", "BF55", "BF5502", "BF5502A0", "30", "BF5800" };
    urdos_eim_operation operation;
    urdos_eim_result result;
    urdos_eim_stored stored;
    urdos_eim_run run;
    uint8_t small[8];
    uint8_t index = 0xEEu;
    unsigned i;

    fresh_card();
    for (i = 0u; i < sizeof(shapes) / sizeof(shapes[0]); i++) {
        CHECK_EQ_U(direct(urdos_eim_add_initial, shapes[i]), URDOS_SW_INCORRECT_DATA);
        CHECK_EQ_U(direct(urdos_eim_get_configuration, shapes[i]), URDOS_SW_INCORRECT_DATA);
    }
    run_step(step_named("AddInitialEim of EIM_CONFIG_DATA1 (4.2.25.2 #01)"));
    /* The read: no buffer, too little of one, a slot that is free, one beyond the card's. */
    CHECK(!urdos_eim_config_read(card.platform, 0u, &stored, NULL, 0u));
    CHECK(!urdos_eim_config_read(card.platform, 0u, &stored, small, sizeof(small)));
    CHECK(!urdos_eim_config_read(card.platform, 1u, &stored, entry_buf, sizeof(entry_buf)));
    CHECK(!urdos_eim_config_read(card.platform, URDOS_EIM_CONFIGS_MAX, &stored, entry_buf, sizeof(entry_buf)));
    CHECK(!urdos_eim_config_read(card.platform, 0xFFu, &stored, entry_buf, sizeof(entry_buf)));
    /* The search: nothing, one octet that is no eIM's, the eimId cut by one, one longer by one, beyond 128 octets. */
    CHECK(!urdos_eim_config_find(card.platform, NULL, 0u, &index) && index == 0xEEu);
    CHECK(!urdos_eim_config_find(card.platform, (const uint8_t *)"testeim1", 0u, &index));
    CHECK(!urdos_eim_config_find(card.platform, (const uint8_t *)"t", 1u, &index));
    CHECK(!urdos_eim_config_find(card.platform, (const uint8_t *)"testeim1", 7u, &index));
    CHECK(!urdos_eim_config_find(card.platform, (const uint8_t *)"testeim12", 9u, &index));
    CHECK(!urdos_eim_config_find(card.platform, entry_buf, URDOS_EIM_STORED_ID_MAX + 1u, &index));
    CHECK(urdos_eim_config_find(card.platform, (const uint8_t *)"testeim1", 8u, &index) && index == 0u);
    /* The counter: a slot beyond the card's is refused; a free one is a slot whose eIM deleted itself, and nothing is written. */
    test_work_begins();
    CHECK(!urdos_eim_counter_write(card.platform, URDOS_EIM_CONFIGS_MAX, 1u));
    CHECK(urdos_eim_counter_write(card.platform, 2u, 1u));
    test_work_ends();
    CHECK(!urdos_eim_config_read(card.platform, 2u, &stored, entry_buf, sizeof(entry_buf)));
    /* What is no eCO: unknownOrDamagedCommand; no run: undefinedError. */
    memset(&operation, 0, sizeof(operation));
    memset(&run, 0, sizeof(run));
    operation.kind = URDOS_EIM_PSMO_ENABLE;
    CHECK_EQ_U(urdos_eco_execute(&card, &run, &operation, &result), URDOS_EIM_STEP_STOP);
    CHECK(result.kind == URDOS_EIM_RESULT_PROCESSING_TERMINATED && result.code == URDOS_EIM_TERMINATED_UNKNOWN_OR_DAMAGED_COMMAND);
    operation.kind = URDOS_EIM_OPERATION_NONE;
    CHECK_EQ_U(urdos_eco_execute(&card, &run, &operation, &result), URDOS_EIM_STEP_STOP);
    CHECK(result.code == URDOS_EIM_TERMINATED_UNKNOWN_OR_DAMAGED_COMMAND);
    operation.kind = 0x100u | 12u;
    CHECK_EQ_U(urdos_eco_execute(&card, &run, &operation, &result), URDOS_EIM_STEP_STOP);
    CHECK(result.code == URDOS_EIM_TERMINATED_UNKNOWN_OR_DAMAGED_COMMAND);
    operation.kind = URDOS_EIM_ECO_LIST_EIM;
    CHECK_EQ_U(urdos_eco_execute(&card, NULL, &operation, &result), URDOS_EIM_STEP_STOP);
    CHECK(result.kind == URDOS_EIM_RESULT_PROCESSING_TERMINATED && result.code == URDOS_EIM_TERMINATED_UNDEFINED_ERROR);
    /* listEim: no room at all, room behind what is used already that is too small, room that is just enough. */
    run.scratch = NULL;
    run.scratch_len = 100u;
    CHECK_EQ_U(urdos_eco_execute(&card, &run, &operation, &result), URDOS_EIM_STEP_STOP);
    CHECK(result.kind == URDOS_EIM_RESULT_LIST_EIM && !result.with_data && result.code == URDOS_EIM_LIST_EIM_UNDEFINED_ERROR);
    run.scratch = scratch_room;
    run.scratch_len = 100u;
    run.scratch_used = 101u;
    CHECK_EQ_U(urdos_eco_execute(&card, &run, &operation, &result), URDOS_EIM_STEP_STOP);
    for (i = 0u; i < 64u; i++) {
        run.scratch_len = i;
        run.scratch_used = 0u;
        if (urdos_eco_execute(&card, &run, &operation, &result) == URDOS_EIM_STEP_DONE) {
            break;
        }
    }
    CHECK(i < 64u && result.with_data && result.eim_count == 1u && result.eims[0].eim_id.length == 8u &&
          memcmp(result.eims[0].eim_id.data, "testeim1", 8u) == 0 && !result.eims[0].has_id_type && run.scratch_used == i);
    run.scratch_len = i - 1u;
    run.scratch_used = 0u;
    CHECK_EQ_U(urdos_eco_execute(&card, &run, &operation, &result), URDOS_EIM_STEP_STOP);
}

/*
 * A directory that does not read, under each eCO: undefinedError ("any other error during command execution"),
 * DeleteEimResult's and the others' row 127, which no request can provoke.
 */
static void test_unreadable(void)
{
    static const uint16_t kinds[4] = { URDOS_EIM_ECO_ADD_EIM, URDOS_EIM_ECO_DELETE_EIM, URDOS_EIM_ECO_UPDATE_EIM, URDOS_EIM_ECO_LIST_EIM };
    static const uint8_t results[4] = { URDOS_EIM_RESULT_ADD_EIM, URDOS_EIM_RESULT_DELETE_EIM, URDOS_EIM_RESULT_UPDATE_EIM, URDOS_EIM_RESULT_LIST_EIM };
    urdos_eim_operation operation;
    urdos_eim_result result;
    urdos_eim_run run;
    unsigned i;

    fresh_card();
    run_step(step_named("AddInitialEim of EIM_CONFIG_DATA1 (4.2.25.2 #01)"));
    run_step(step_named("the directory written with another version"));
    memset(&run, 0, sizeof(run));
    run.scratch = scratch_room;
    run.scratch_len = sizeof(scratch_room);
    test_work_begins();
    for (i = 0u; i < 4u; i++) {
        memset(&operation, 0, sizeof(operation));
        operation.kind = kinds[i];
        operation.eim_id.data = (const uint8_t *)"testeim1";
        operation.eim_id.length = 8u;
        operation.config.eim_id = operation.eim_id;
        operation.config.counter_state = URDOS_EIM_INTEGER_VALUE;
        operation.config.counter = 9u;
        CHECK_EQ_U(urdos_eco_execute(&card, &run, &operation, &result), URDOS_EIM_STEP_STOP);
        CHECK(result.kind == results[i] && !result.with_data && result.code == 127u);
    }
    /* The counter cannot be set in what does not read, and the find finds nothing in it. */
    CHECK(!urdos_eim_counter_write(card.platform, 0u, 10u));
    test_work_ends();
    {
        uint8_t index = 0xFFu;

        CHECK(!urdos_eim_config_find(card.platform, (const uint8_t *)"testeim1", 8u, &index) && urdos_eim_config_any(card.platform));
    }
}

/* ---- a card that is full, a storage that refuses, and the room given back ---- */

#define FILLER 0x75F0u

static size_t snapshot(uint8_t *snap, size_t cap);

/* The length of the GetEimConfigurationData answer at the head of a snapshot: 'BF55', its length in one to three octets. */
static size_t get_len_of(const uint8_t *snap)
{
    if (snap[2] < 0x80u) {
        return 3u + snap[2];
    }
    return (snap[2] == 0x81u) ? 4u + snap[3] : 5u + (((size_t)snap[3] << 8) | snap[4]);
}
static void write_once(const uint8_t *request, size_t len, bool es10_request);

/* The platform's room taken by one file of the test's, to `size` octets. False: it does not take that much. */
static bool filler(uint32_t size)
{
    bool ok;

    test_work_begins();
    ok = urdos_platform_file_resize(card.platform, FILLER, size) == URDOS_PLATFORM_OK;
    test_work_ends();
    return ok;
}

/* The largest filler the platform takes, in steps of 64 octets. */
static uint32_t filler_most(void)
{
    uint32_t size = 0u;

    test_work_begins();
    while (urdos_platform_file_resize(card.platform, FILLER, size + 64u) == URDOS_PLATFORM_OK) {
        size += 64u;
    }
    CHECK_EQ_U(urdos_platform_file_resize(card.platform, FILLER, 0u), URDOS_PLATFORM_OK);
    test_work_ends();
    return size;
}

/*
 * The room left shrunk 64 octets at a time below the write under test: every answer is the result of a card that took
 * the entry or insufficientMemory with the configuration as it was, never a refusal of the storage (the room is asked
 * before anything is written, urdos_platform_fits and the file system's nodes).
 */
static void full_card(const char *what, const char *const setup[], const char *operation, bool es10_request)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static uint8_t before[8192];
    static uint8_t now[8192];
    const vec_step *v = step_named(operation);
    size_t before_len;
    size_t request_len;
    uint32_t most;
    uint32_t size;
    unsigned refused = 0u;
    unsigned taken = 0u;
    unsigned i;

    if (v == NULL) {
        return;
    }
    fresh_card();
    for (i = 0u; setup[i] != NULL; i++) {
        run_step(step_named(setup[i]));
    }
    request_len = joined(v->request, request_buf, sizeof(request_buf));
    before_len = snapshot(before, sizeof(before));
    most = filler_most();
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(most > 4096u);
    for (size = most; size + 64u > 64u && taken == 0u; size -= 64u) {
        bool refusal;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        ready();
        CHECK(filler(size));
        if (es10_request) {
            static const uint8_t memory[] = { 0xBFu, 0x57u, 0x03u, 0x81u, 0x01u, 0x01u };

            CHECK_EQ_U(es10(request_buf, request_len), 0x9000u);
            refusal = answer_len == sizeof(memory) && memcmp(answer_buf, memory, sizeof(memory)) == 0;
            /* Else addInitialEimOk, '[0]' constructed behind the response's tag and length. */
            CHECK(refusal || (answer_len >= 4u && answer_buf[3] == 0xA0u));
        } else {
            (void)run_package(request_buf, request_len, sizeof(scratch_room), true, answer_buf, sizeof(answer_buf));
            CHECK(!last_failed && last_count >= 1u);
            refusal = last_count >= 1u && last_results[0].code == URDOS_EIM_ADD_EIM_INSUFFICIENT_MEMORY;
        }
        if (refusal) {
            /* The configuration as before; a package's counter is set all the same (clause 5.9.1), so its eIMs are compared. */
            size_t now_len = snapshot(now, sizeof(now));

            CHECK(es10_request ? (now_len == before_len && memcmp(now, before, before_len) == 0) : (get_len_of(now) == get_len_of(before) &&
                                                                                                  memcmp(now, before, get_len_of(before)) == 0));
            refused++;
        } else {
            taken++;
        }
    }
    CHECK(refused > 0u && taken == 1u);
    printf("%s on a card with less and less room: %u times insufficientMemory with nothing written, then taken\n", what, refused);
}

/* The file system's nodes: with one free the addEim is taken, with none it is insufficientMemory. */
static void test_nodes(void)
{
    static const char *const one[] = { "AddInitialEim of EIM_CONFIG_DATA1 (4.2.25.2 #01)", NULL };
    const vec_step *v = step_named("churn: addEim of EIM_CONFIG_DATA2");
    static uint8_t image[FLASH_MODEL_BYTES];
    size_t len;
    uint16_t fid = 0x7500u;
    unsigned round;

    if (v == NULL) {
        return;
    }
    fresh_card();
    run_step(step_named(one[0]));
    len = joined(v->request, request_buf, sizeof(request_buf));
    test_work_begins();
    while (card.platform->fs.node_count + 1u < card.platform->fs.node_capacity) {
        CHECK_EQ_U(urdos_platform_file_resize(card.platform, fid++, 1u), URDOS_PLATFORM_OK);
    }
    test_work_ends();
    memcpy(image, card_flash.bytes, card_flash.api.size);
    for (round = 0u; round < 2u; round++) {
        memcpy(card_flash.bytes, image, card_flash.api.size);
        CHECK(power_cycle());
        ready();
        if (round == 1u) {
            test_work_begins();
            CHECK_EQ_U(urdos_platform_file_resize(card.platform, fid, 1u), URDOS_PLATFORM_OK);
            test_work_ends();
        }
        (void)run_package(request_buf, len, sizeof(scratch_room), true, answer_buf, sizeof(answer_buf));
        CHECK(!last_failed && last_count == 1u);
        CHECK_EQ_U(last_results[0].code, (round == 0u) ? URDOS_EIM_ADD_EIM_OK : URDOS_EIM_ADD_EIM_INSUFFICIENT_MEMORY);
    }
}

/*
 * The storage refusing every write from one operation on, at each operation of the write: AddInitialEim undoes what it
 * wrote ("SHALL leave the eIM Configuration Data in their original state"), an eCO says so (URDOS_EIM_STEP_FAILED) and
 * the package is undone; after the next start the configuration is the one before.
 */
static void refused_everywhere(const char *what, const char *const setup[], const char *operation, bool es10_request)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static uint8_t before[8192];
    static uint8_t now[8192];
    const vec_step *v = step_named(operation);
    size_t before_len;
    size_t request_len;
    unsigned long total;
    unsigned long k;
    unsigned failed = 0u;
    unsigned i;

    if (v == NULL) {
        return;
    }
    fresh_card();
    for (i = 0u; setup[i] != NULL; i++) {
        run_step(step_named(setup[i]));
    }
    request_len = joined(v->request, request_buf, sizeof(request_buf));
    before_len = snapshot(before, sizeof(before));
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    ready();
    card_flash.ops = 0u;
    write_once(request_buf, request_len, es10_request);
    total = card_flash.ops;
    for (k = 1u; k <= total; k++) {
        size_t now_len;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        CHECK(power_cycle());
        ready();
        card_flash.ops = 0u;
        card_flash.refuse_from = k;
        if (es10_request) {
            unsigned sw = es10(request_buf, request_len);

            CHECK(sw == 0x9000u || sw == 0x6400u || sw == 0x6581u);
        } else {
            CHECK_EQ_U(run_package(request_buf, request_len, sizeof(scratch_room), true, answer_buf, sizeof(answer_buf)), 0u);
            failed += last_failed ? 1u : 0u;
        }
        card_flash.refuse_from = 0u;
        CHECK(power_cycle());
        ready();
        now_len = snapshot(now, sizeof(now));
        if (now_len != before_len || memcmp(now, before, before_len) != 0) {
            CHECK(false);
            printf("  %s: the storage refusing from operation %lu leaves the configuration changed\n", what, k);
            return;
        }
    }
    printf("%s, the storage refusing from each of its %lu operations: the configuration before every time%s\n", what, total,
           es10_request ? "" : (failed > 0u ? ", the eCO reporting the refusal" : ""));
}

/* The nodes the platform's file system can still give: never used ones and freed ones. */
static unsigned nodes_left(void)
{
    unsigned count = (unsigned)(card.platform->fs.node_capacity - card.platform->fs.node_count);
    urdos_node node;

    for (node = 1u; node < card.platform->fs.node_count; node++) {
        count += urdos_fs_slot_free(&card.platform->fs, node) ? 1u : 0u;
    }
    return count;
}

/* The free pages once what deletions left between the files is given back (urdos_fs_compact, urdos_platform_trim). */
static uint16_t pages_left(void)
{
    test_work_begins();
    CHECK(urdos_fs_compact(&card.platform->fs) == URDOS_FS_OK && urdos_platform_trim(card.platform));
    test_work_ends();
    return urdos_platform_free_pages(card.platform);
}

/* 100 rounds of addEim and deleteEim, 100 of two updates: the platform's nodes and pages are back where they were. */
static void test_churn(void)
{
    static const char *const updates[2] = { "updateEim of the counter (EIM_CONFIG_DATA2_UPDATE_COUNTER, UPDATE_EIM_RES_OK_1)",
                                            "updateEim to a lower counter with a new key" };
    const vec_step *add = step_named("churn: addEim of EIM_CONFIG_DATA2");
    const vec_step *del = step_named("churn: deleteEim of EIM_CONFIG_DATA2 by the other (DELETE_EIM_RES_OK_1)");
    uint16_t nodes;
    uint16_t pages;
    unsigned round;
    unsigned i;

    if (add == NULL || del == NULL) {
        return;
    }
    fresh_card();
    run_step(step_named("churn: EIM_CONFIG_DATA1"));
    run_step(add);
    run_step(del);
    nodes = (uint16_t)nodes_left();
    pages = pages_left();
    for (round = 0u; round < 100u; round++) {
        const vec_step *both[2] = { add, del };

        for (i = 0u; i < 2u; i++) {
            size_t len = joined(both[i]->request, request_buf, sizeof(request_buf));

            CHECK(run_package(request_buf, len, sizeof(scratch_room), true, answer_buf, sizeof(answer_buf)) > 0u && last_results[0].code == 0u);
        }
    }
    CHECK_EQ_U(nodes_left(), nodes);
    CHECK_EQ_U(pages_left(), pages);
    run_step(add);
    /* One round first, so that the entry has the size it has after every round. */
    for (i = 0u; i < 2u; i++) {
        const vec_step *v = step_named(updates[i]);
        size_t len = (v != NULL) ? joined(v->request, request_buf, sizeof(request_buf)) : 0u;

        CHECK(run_package(request_buf, len, sizeof(scratch_room), true, answer_buf, sizeof(answer_buf)) > 0u && last_results[0].code == 0u);
    }
    nodes = (uint16_t)nodes_left();
    pages = pages_left();
    for (round = 0u; round < 100u; round++) {
        for (i = 0u; i < 2u; i++) {
            const vec_step *v = step_named(updates[i]);
            size_t len = (v != NULL) ? joined(v->request, request_buf, sizeof(request_buf)) : 0u;

            CHECK(run_package(request_buf, len, sizeof(scratch_room), true, answer_buf, sizeof(answer_buf)) > 0u && last_results[0].code == 0u);
        }
    }
    CHECK_EQ_U(nodes_left(), nodes);
    CHECK_EQ_U(pages_left(), pages);
    printf("eIM configuration: 200 addEim and deleteEim, 200 updateEim: the platform's nodes and pages as they were\n");
}

static void test_room(void)
{
    static const char *const none[] = { NULL };
    static const char *const first[] = { "the first of them (a request holds one: URDOS_ISDR_REQUEST_MAX)", NULL };
    static const char *const two[] = { "AddInitialEim of EIM_CONFIG_DATA1 (4.2.25.2 #01)", "addEim of EIM_CONFIG_DATA2 (ADD_EIM_RES_OK_1)", NULL };

    full_card("AddInitialEim of three entries", none, "three entries, two tokens asked for", true);
    full_card("addEim of an entry with two certificates", first, "addEim of the second", false);
    test_nodes();
    refused_everywhere("AddInitialEim of three entries", none, "three entries, two tokens asked for", true);
    refused_everywhere("deleteEim of the sender with listEim and addEim", two, "deleteEim of itself, then listEim: it is gone at once", false);
    refused_everywhere("updateEim of every other member", two, "updateEim of every other member", false);
    test_churn();
}

/* ---- the power cut at every flash operation ---- */

/* What the configuration is: the whole GetEimConfigurationData answer, each slot's counter, the token counter. */
static size_t snapshot(uint8_t *snap, size_t cap)
{
    static const uint8_t get_all[] = { 0xBFu, 0x55u, 0x00u };
    size_t len;
    unsigned i;

    if (es10(get_all, sizeof(get_all)) != 0x9000u || answer_len + 5u * URDOS_EIM_CONFIGS_MAX + 4u > cap) {
        return 0u;
    }
    memcpy(snap, answer_buf, answer_len);
    len = answer_len;
    for (i = 0u; i < URDOS_EIM_CONFIGS_MAX; i++) {
        urdos_eim_stored stored;
        bool there = urdos_eim_config_read(card.platform, (uint8_t)i, &stored, entry_buf, sizeof(entry_buf));
        uint32_t counter = there ? stored.config.counter : 0u;

        snap[len++] = there ? 1u : 0u;
        snap[len++] = (uint8_t)(counter >> 24);
        snap[len++] = (uint8_t)(counter >> 16);
        snap[len++] = (uint8_t)(counter >> 8);
        snap[len++] = (uint8_t)counter;
    }
    {
        uint32_t token = urdos_eim_token_counter(card.platform);

        snap[len++] = (uint8_t)(token >> 24);
        snap[len++] = (uint8_t)(token >> 16);
        snap[len++] = (uint8_t)(token >> 8);
        snap[len++] = (uint8_t)token;
    }
    return len;
}

/* The write under test: an ES10 request (es10 true), or a package of eCOs. */
static void write_once(const uint8_t *request, size_t len, bool es10_request)
{
    if (es10_request) {
        (void)es10(request, len);
    } else {
        (void)run_package(request, len, sizeof(scratch_room), true, answer_buf, sizeof(answer_buf));
    }
}

static void cut_everywhere(const char *what, const char *const setup[], const char *operation, bool es10_request)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static uint8_t before[8192];
    static uint8_t after[8192];
    static uint8_t now[8192];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    const vec_step *v = step_named(operation);
    size_t before_len;
    size_t after_len;
    size_t request_len;
    unsigned long total;
    unsigned long cut;
    unsigned n_before = 0u;
    unsigned n_after = 0u;
    unsigned i;

    if (v == NULL) {
        return;
    }
    fresh_card();
    for (i = 0u; setup[i] != NULL; i++) {
        run_step(step_named(setup[i]));
    }
    request_len = joined(v->request, request_buf, sizeof(request_buf));
    before_len = snapshot(before, sizeof(before));
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    ready();
    card_flash.ops = 0u;
    write_once(request_buf, request_len, es10_request);
    total = card_flash.ops;
    after_len = snapshot(after, sizeof(after));
    CHECK(total > 0u && before_len > 0u && after_len > 0u && (before_len != after_len || memcmp(before, after, before_len) != 0));
    for (cut = 1u; cut <= total * 3u; cut++) {
        size_t now_len;
        bool is_before;
        bool is_after;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        ready();
        card_flash.ops = 0u;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
        write_once(request_buf, request_len, es10_request);
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            printf("  %s: after a cut at operation %lu the card does not start\n", what, cut);
            return;
        }
        ready();
        now_len = snapshot(now, sizeof(now));
        is_before = now_len == before_len && memcmp(now, before, before_len) == 0;
        is_after = now_len == after_len && memcmp(now, after, after_len) == 0;
        if (!is_before && !is_after) {
            CHECK(false);
            printf("  %s: after a cut at operation %lu (style %lu) the configuration is neither the one before nor the one after\n", what,
                   (cut - 1u) % total + 1u, (cut - 1u) / total);
            return;
        }
        n_before += is_before ? 1u : 0u;
        n_after += is_after ? 1u : 0u;
        CHECK(!card_flash.violation);
    }
    CHECK(n_before > 0u && n_after > 0u && n_before + n_after == total * 3u);
    printf("%s, the power cut at each of its %lu flash operations in 3 styles: %u times the configuration before, %u times the one after\n", what,
           total, n_before, n_after);
}

static void test_power_cuts(void)
{
    static const char *const none[] = { NULL };
    static const char *const one[] = { "AddInitialEim of EIM_CONFIG_DATA1 (4.2.25.2 #01)", NULL };
    static const char *const two[] = { "AddInitialEim of EIM_CONFIG_DATA1 (4.2.25.2 #01)", "addEim of EIM_CONFIG_DATA2 (ADD_EIM_RES_OK_1)", NULL };

    cut_everywhere("AddInitialEim of three entries with two tokens", none, "three entries, two tokens asked for", true);
    cut_everywhere("addEim with a token and listEim", one, "addEim with a token, then listEim", false);
    cut_everywhere("updateEim of the key and a lower counter", two, "updateEim to a lower counter with a new key", false);
    cut_everywhere("updateEim of every other member", two, "updateEim of every other member", false);
    cut_everywhere("deleteEim of the sender, listEim, addEim with a token", two, "deleteEim of itself, then listEim: it is gone at once", false);
    cut_everywhere("deleteEim of the last eIM, the sender", one, "deleteEim of the only eIM, the sender: lastEimDeleted (DELETE_EIM_RES_ERR_LAST_EIM_DELETED)", false);
    cut_everywhere("eUICCMemoryReset with resetEimConfigData", two, "resetEimConfigData with eIMs: ok", true);
}

/* ---- an eUICCMemoryReset the storage refused, given up by a change to the eIMs (MEP3-L6, register page UD-48) ---- */

static void reset_is_pending(void)
{
    static const uint8_t intent[5] = { 0u, 0u, 0u, 0u, 0x10u }; /* resetEimConfigData */

    test_work_begins();
    CHECK_EQ_U(urdos_platform_put(card.platform, URDOS_PLATFORM_MEMORY_RESET_INTENT, intent, sizeof(intent)), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(urdos_isdr_reset_pending(&card));
}

/* The step's request run with a reset pending, its result not compared (the vector's is of its own scenario). */
static void eco_with_reset_pending(const char *name)
{
    const vec_step *v = step_named(name);
    size_t len = (v != NULL) ? joined(v->request, request_buf, sizeof(request_buf)) : 0u;

    reset_is_pending();
    CHECK(len > 0u && run_package(request_buf, len, sizeof(scratch_room), true, answer_buf, sizeof(answer_buf)) > 0u);
    CHECK(last_count >= 1u);
}

static void test_reset_given_up(void)
{
    uint8_t index = 0xFFu;
    unsigned fifth;
    unsigned i;

    /* AddInitialEim, addEim, updateEim and deleteEim: each ends it, and the eIM is there after the next start. */
    fresh_card();
    reset_is_pending();
    run_step(step_named("AddInitialEim of EIM_CONFIG_DATA1 (4.2.25.2 #01)"));
    CHECK(!urdos_isdr_reset_pending(&card));
    CHECK(power_cycle());
    ready();
    CHECK(urdos_eim_config_find(card.platform, (const uint8_t *)"testeim1", 8u, &index));
    eco_with_reset_pending("addEim of EIM_CONFIG_DATA2 (ADD_EIM_RES_OK_1)");
    CHECK_EQ_U(last_results[0].code, URDOS_EIM_ADD_EIM_OK);
    CHECK(!urdos_isdr_reset_pending(&card));
    eco_with_reset_pending("updateEim of the counter (EIM_CONFIG_DATA2_UPDATE_COUNTER, UPDATE_EIM_RES_OK_1)");
    CHECK_EQ_U(last_results[0].code, URDOS_EIM_UPDATE_EIM_OK);
    CHECK(!urdos_isdr_reset_pending(&card));

    /* A package that only lists writes its counterValue and leaves the reset; so does an eCO refused for what it asks. */
    eco_with_reset_pending("listEim of one (LIST_EIM_RES_OK_1)");
    CHECK(urdos_isdr_reset_pending(&card));
    eco_with_reset_pending("deleteEim of one that is not there (DELETE_EIM_RES_ERR_EIM_NOT_FOUND)");
    CHECK_EQ_U(last_results[0].code, URDOS_EIM_DELETE_EIM_EIM_NOT_FOUND);
    CHECK(urdos_isdr_reset_pending(&card));

    eco_with_reset_pending("deleteEim of the only eIM, the sender: lastEimDeleted (DELETE_EIM_RES_ERR_LAST_EIM_DELETED)");
    CHECK(!urdos_isdr_reset_pending(&card));
    CHECK(power_cycle());
    ready();
    CHECK(!urdos_eim_config_find(card.platform, (const uint8_t *)"testeim1", 8u, &index));

    /* A fifth eIM, insufficientMemory: nothing is changed, and the reset stays. */
    for (fifth = 0u; fifth < VEC_STEPS_COUNT && strcmp(VEC_STEPS[fifth].name, "addEim of a fifth: insufficientMemory") != 0; fifth++) {
    }
    CHECK(fifth < VEC_STEPS_COUNT);
    for (i = fifth; i > 0u && VEC_STEPS[i].kind != V_FRESH; i--) {
    }
    for (; i < fifth; i++) {
        run_step(&VEC_STEPS[i]);
    }
    eco_with_reset_pending("addEim of a fifth: insufficientMemory");
    CHECK_EQ_U(last_results[0].code, URDOS_EIM_ADD_EIM_INSUFFICIENT_MEMORY);
    CHECK(urdos_isdr_reset_pending(&card));
}

void test_eim_config(void)
{
    test_steps();
    test_layout();
    test_self_delete();
    test_bounds();
    test_unreadable();
    test_reset_given_up();
    test_room();
    test_power_cuts();
    /* The same cuts on the flash of sixteen pages an erase unit, as on the Pico 2. */
    backing = TEST_ON_SLICE_SECTOR;
    test_power_cuts();
    backing = TEST_ON_SLICE_PAGE;
}
