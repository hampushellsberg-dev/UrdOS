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
 * UrdOS tests: the notifications and the sequence number (urdos/notify.h).
 *
 * The reference is outside the card: tests/vectors/notify.inc holds every NotificationMetadata, signature and
 * OtherSignedNotification as tools/vectors/notify.py makes them with pySim's module and cryptography's deterministic
 * ECDSA under the identity's keys, the requests the module encodes and the answers it encodes. The card's answers are
 * held to those octets whole, and every signature is verified with PK.EUICC.ECDSA besides.
 */
#include <string.h>

#include "check.h"
#include "notify_support.h"
#include "support.h"
#include "urdos/der_out.h"
#include "urdos/metadata.h"
#include "urdos/notify.h"
#include "urdos/rsp_pki.h"

#include "vectors/notify.inc"

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

static uint8_t scratch[URDOS_ISDR_REQUEST_MAX];
static uint8_t response[URDOS_ISDR_RESPONSE_MAX];

typedef enum { LIST, RETRIEVE, REMOVE } function;

/* A function on a request as the card's dispatch runs it: a writer on a response buffer of the card's size. */
static urdos_sw call(function f, const uint8_t *request, size_t len, const uint8_t **data, size_t *data_len)
{
    urdos_der_out writer;
    urdos_sw sw;

    urdos_der_out_begin(&writer, response, sizeof(response));
    /* The request is copied into the scratch as the card has it in its request buffer, which RetrieveNotificationsList reuses. */
    if (len > 0u) {
        memcpy(scratch, request, len);
    }
    switch (f) {
    case LIST:
        sw = urdos_notify_list_function(&ns_platform, (len > 0u) ? scratch : NULL, len, &writer);
        break;
    case RETRIEVE:
        sw = urdos_notify_retrieve_function(&ns_platform, (len > 0u) ? scratch : NULL, len, scratch, sizeof(scratch), &writer);
        break;
    default:
        sw = urdos_notify_remove_function(&ns_platform, (len > 0u) ? scratch : NULL, len, &writer);
        break;
    }
    *data = urdos_der_out_data(&writer, data_len);
    return sw;
}

static bool answers(function f, const uint8_t *request, size_t len, const uint8_t *want, size_t want_len)
{
    const uint8_t *data = NULL;
    size_t data_len = 0u;

    return call(f, request, len, &data, &data_len) == URDOS_SW_OK && data != NULL && data_len == want_len && memcmp(data, want, want_len) == 0;
}

/*
 * A RetrieveNotificationsList answer longer than the response buffer: the whole pass refuses (the list is never cut), and
 * a counted pass and windows of 256 octets, as the ISD-R hands it out for GET RESPONSE (core/src/isdr.c), make the list
 * whole, octet for octet the module's.
 */
static bool answers_long(const uint8_t *request, size_t len, const uint8_t *want, size_t want_len)
{
    static uint8_t assembled[16384];
    urdos_der_out writer;
    size_t total;
    size_t from;

    urdos_der_out_begin(&writer, response, sizeof(response));
    memcpy(scratch, request, len);
    if (urdos_notify_retrieve_function(&ns_platform, scratch, len, scratch, sizeof(scratch), &writer) != URDOS_SW_OK || writer.ok) {
        return false;
    }
    urdos_der_out_count(&writer);
    memcpy(scratch, request, len);
    if (urdos_notify_retrieve_function(&ns_platform, scratch, len, scratch, sizeof(scratch), &writer) != URDOS_SW_OK || !writer.ok) {
        return false;
    }
    total = urdos_der_out_length(&writer);
    if (total != want_len || total > sizeof(assembled)) {
        return false;
    }
    for (from = 0u; from < total; from += 256u) {
        size_t piece = (total - from < 256u) ? total - from : 256u;

        urdos_der_out_window(&writer, &assembled[from], piece, total, from);
        memcpy(scratch, request, len);
        if (urdos_notify_retrieve_function(&ns_platform, scratch, len, scratch, sizeof(scratch), &writer) != URDOS_SW_OK || !writer.ok) {
            return false;
        }
    }
    return memcmp(assembled, want, total) == 0;
}

typedef struct {
    const uint8_t *metadata;
    size_t metadata_len;
    const uint8_t *signature;
    const uint8_t *signed_octets;
    size_t signed_len;
    const uint8_t *request;
    size_t request_len;
    const uint8_t *answer;
    size_t answer_len;
    const uint8_t *key;
    uint8_t curve;
} made_row;

#define ROW(n, curve, key)                                                                                                   \
    { V_METADATA_##n, V_METADATA_##n##_LEN, V_SIGNATURE_##n, V_SIGNED_##n, V_SIGNED_##n##_LEN, V_RET_REQ_SEQ_##n, V_RET_REQ_SEQ_##n##_LEN, \
      V_RET_SEQ_##n, V_RET_SEQ_##n##_LEN, key, curve }

static const made_row MADE[V_NOTIFICATIONS] = {
    ROW(1, URDOS_RSP_CURVE_P256, V_PK_NIST), ROW(2, URDOS_RSP_CURVE_P256, V_PK_NIST), ROW(3, URDOS_RSP_CURVE_P256, V_PK_NIST),
    ROW(4, URDOS_RSP_CURVE_P256, V_PK_NIST), ROW(5, URDOS_RSP_CURVE_P256, V_PK_NIST), ROW(6, URDOS_RSP_CURVE_P256, V_PK_NIST),
    ROW(7, URDOS_RSP_CURVE_P256, V_PK_NIST), ROW(8, URDOS_RSP_CURVE_BRAINPOOL_P256R1, V_PK_BRP),
};

static unsigned generate(uint16_t slot, uint8_t event)
{
    unsigned made = 0u;

    CHECK_EQ_U(urdos_notify_generate(&ns_platform, slot, event, scratch, sizeof(scratch), ns_blind, NULL, &made), URDOS_NOTIFY_OK);
    return made;
}

/* The eight notifications of tools/vectors/notify.py: each event for A, the enable of B. */
static bool the_eight(void)
{
    bool ok = ns_begin();

    CHECK_EQ_U(generate(0u, URDOS_ES10_EVENT_INSTALL), 1u);
    CHECK_EQ_U(generate(0u, URDOS_ES10_EVENT_ENABLE), 3u);
    CHECK_EQ_U(generate(0u, URDOS_ES10_EVENT_DISABLE), 2u);
    CHECK_EQ_U(generate(0u, URDOS_ES10_EVENT_DELETE), 1u);
    CHECK_EQ_U(generate(1u, URDOS_ES10_EVENT_ENABLE), 1u);
    /* B names no other event: nothing, and no failure. */
    CHECK_EQ_U(generate(1u, URDOS_ES10_EVENT_DELETE), 0u);
    return ns_commit() && ok;
}

static void test_generate_and_retrieve(bool by_page)
{
    urdos_notify_census census;
    unsigned i;

    CHECK(ns_fresh_with_profiles(by_page, NS_ROOM));
    CHECK(urdos_notify_census_of(&ns_platform, &census) && census.size == 0u && census.last_seq == 0u);
    CHECK(the_eight());
    CHECK(urdos_notify_census_of(&ns_platform, &census));
    CHECK(census.last_seq == V_NOTIFICATIONS && census.records == V_NOTIFICATIONS && census.others == V_NOTIFICATIONS && census.results == 0u);
    /* Again from the storage alone. */
    CHECK(ns_mount());
    for (i = 0u; i < V_NOTIFICATIONS; i++) {
        const made_row *r = &MADE[i];
        urdos_rsp_public_key key;
        const uint8_t *data = NULL;
        size_t len = 0u;

        /* Each one whole, by its number: the module's OtherSignedNotification, the card's certificates of its curve with it. */
        CHECK(answers(RETRIEVE, r->request, r->request_len, r->answer, r->answer_len));
        CHECK(call(RETRIEVE, r->request, r->request_len, &data, &len) == URDOS_SW_OK && data != NULL && ns_holds(data, len, r->signed_octets, r->signed_len));
        CHECK(ns_holds(r->signed_octets, r->signed_len, r->metadata, r->metadata_len) && ns_holds(r->signed_octets, r->signed_len, r->signature, 64u));
        /* The signature verifies with PK.EUICC.ECDSA of the profile's curve over the metadata in DER (SGP.22 v2.7 clause 5.7.10). */
        key.curve = r->curve;
        memcpy(key.point, r->key, URDOS_RSP_PUBLIC_LEN);
        CHECK_EQ_U(urdos_rsp_signature_verify(&key, r->metadata, r->metadata_len, NULL, 0u, r->signature, 64u), URDOS_RSP_OK);
    }
    /* ListNotification: all, by the enable event, by none (SGP.22 v2.7 clause 5.7.9). */
    CHECK(answers(LIST, V_LIST_REQ_ALL, V_LIST_REQ_ALL_LEN, V_LIST_ALL, V_LIST_ALL_LEN));
    CHECK(answers(LIST, V_LIST_REQ_ENABLE, V_LIST_REQ_ENABLE_LEN, V_LIST_ENABLE, V_LIST_ENABLE_LEN));
    CHECK(answers(LIST, V_LIST_REQ_NONE, V_LIST_REQ_NONE_LEN, V_LIST_NONE, V_LIST_NONE_LEN));
    /* RetrieveNotificationsList: all (the lowest first, longer than the response buffer), by event, by a number no record has, the package results. */
    CHECK(answers_long(V_RET_REQ_ALL, V_RET_REQ_ALL_LEN, V_RET_ALL, V_RET_ALL_LEN));
    CHECK(answers(RETRIEVE, V_RET_REQ_DELETE, V_RET_REQ_DELETE_LEN, V_RET_DELETE, V_RET_DELETE_LEN));
    CHECK(answers(RETRIEVE, V_RET_REQ_SEQ99, V_RET_REQ_SEQ99_LEN, V_RET_EMPTY, V_RET_EMPTY_LEN));
    CHECK(answers(RETRIEVE, V_RET_REQ_SEQ_BIG, V_RET_REQ_SEQ_BIG_LEN, V_RET_EMPTY, V_RET_EMPTY_LEN));
    CHECK(answers(RETRIEVE, V_RET_REQ_PACKAGES, V_RET_REQ_PACKAGES_LEN, V_RET_PACKAGES, V_RET_PACKAGES_LEN));
    /* The result's place, then RemoveNotificationFromList (clause 5.7.11): one there, the same again, one never made, one beyond 32 bits. */
    {
        uint8_t body[V_PIR_METADATA_LEN + V_PIR_LEN];
        uint32_t seq = 0u;

        memcpy(body, V_PIR_METADATA, V_PIR_METADATA_LEN);
        memcpy(&body[V_PIR_METADATA_LEN], V_PIR, V_PIR_LEN);
        CHECK(ns_begin());
        CHECK_EQ_U(urdos_notify_take_sequence(&ns_platform, &seq), URDOS_NOTIFY_OK);
        CHECK_EQ_U(seq, V_PIR_SEQ);
        CHECK_EQ_U(urdos_notify_keep(&ns_platform, URDOS_NOTIFY_INSTALLATION_RESULT, seq, URDOS_ES10_EVENT_INSTALL, body, sizeof(body)), URDOS_NOTIFY_OK);
        CHECK(ns_commit());
        CHECK(answers(RETRIEVE, V_RET_REQ_SEQ_PIR, V_RET_REQ_SEQ_PIR_LEN, V_RET_PIR, V_RET_PIR_LEN));
        CHECK(answers(LIST, V_LIST_REQ_INSTALL, V_LIST_REQ_INSTALL_LEN, V_LIST_INSTALL_WITH_PIR, V_LIST_INSTALL_WITH_PIR_LEN));
    }
    CHECK(ns_begin());
    CHECK(answers(REMOVE, V_REM_REQ_1, V_REM_REQ_1_LEN, V_REM_OK, V_REM_OK_LEN));
    CHECK(answers(REMOVE, V_REM_REQ_1, V_REM_REQ_1_LEN, V_REM_NOTHING, V_REM_NOTHING_LEN));
    CHECK(answers(REMOVE, V_REM_REQ_99, V_REM_REQ_99_LEN, V_REM_NOTHING, V_REM_NOTHING_LEN));
    CHECK(answers(REMOVE, V_REM_REQ_BIG, V_REM_REQ_BIG_LEN, V_REM_NOTHING, V_REM_NOTHING_LEN));
    CHECK(answers(REMOVE, V_REM_REQ_3, V_REM_REQ_3_LEN, V_REM_OK, V_REM_OK_LEN));
    CHECK(ns_commit());
    CHECK(answers_long(V_RET_REQ_ALL, V_RET_REQ_ALL_LEN, V_RET_ALL_AFTER_1, V_RET_ALL_AFTER_1_LEN));
    CHECK(answers(RETRIEVE, MADE[0].request, MADE[0].request_len, V_RET_EMPTY, V_RET_EMPTY_LEN));
    CHECK(answers(RETRIEVE, MADE[3].request, MADE[3].request_len, MADE[3].answer, MADE[3].answer_len));
    CHECK(ns_mount());
    CHECK(urdos_notify_census_of(&ns_platform, &census) && census.records == V_NOTIFICATIONS - 1u && census.others == V_NOTIFICATIONS - 2u &&
          census.results == 1u && census.last_seq == V_PIR_SEQ);
    /* Outside a transaction a removal is refused by the platform: undefinedError, and the records stay. */
    CHECK(answers(REMOVE, V_REM_REQ_99, V_REM_REQ_99_LEN, V_REM_UNDEFINED, V_REM_UNDEFINED_LEN));
    CHECK(answers(RETRIEVE, MADE[1].request, MADE[1].request_len, MADE[1].answer, MADE[1].answer_len));
}

/* What is not a request of the three: nothing, one octet, a cut header, a length that claims too much; and one octet changed. */
static void test_not_requests(void)
{
    static const uint8_t one[] = { 0xBF };
    static const uint8_t cut[] = { 0xBF, 0x2B };
    static const uint8_t claims[] = { 0xBF, 0x2B, 0x05, 0xA0, 0x03 };
    static const uint8_t claims_list[] = { 0xBF, 0x28, 0x05 };
    static const uint8_t claims_remove[] = { 0xBF, 0x30, 0x05, 0x80, 0x01 };
    static const uint8_t other_tag[] = { 0xBF, 0x2D, 0x00 };
    const uint8_t *data = NULL;
    size_t len = 0u;
    function f;

    CHECK(ns_fresh_with_profiles(true, NS_ROOM));
    CHECK(ns_begin());
    for (f = LIST; f <= REMOVE; f = (function)(f + 1)) {
        CHECK_EQ_U(call(f, NULL, 0u, &data, &len), URDOS_SW_INCORRECT_DATA);
        CHECK_EQ_U(call(f, one, sizeof(one), &data, &len), URDOS_SW_INCORRECT_DATA);
        CHECK_EQ_U(call(f, cut, sizeof(cut), &data, &len), URDOS_SW_INCORRECT_DATA);
        CHECK_EQ_U(call(f, other_tag, sizeof(other_tag), &data, &len), URDOS_SW_INCORRECT_DATA);
    }
    CHECK_EQ_U(call(RETRIEVE, claims, sizeof(claims), &data, &len), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(call(LIST, claims_list, sizeof(claims_list), &data, &len), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(call(REMOVE, claims_remove, sizeof(claims_remove), &data, &len), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(call(RETRIEVE, V_RET_REQ_SEQ99, V_RET_REQ_SEQ99_LEN - 1u, &data, &len), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(call(REMOVE, V_REM_REQ_99, V_REM_REQ_99_LEN - 1u, &data, &len), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(call(LIST, V_LIST_REQ_ENABLE, V_LIST_REQ_ENABLE_LEN - 1u, &data, &len), URDOS_SW_INCORRECT_DATA);
    /* With no store yet, every list is empty and nothing is there to remove. */
    CHECK(answers(LIST, V_LIST_REQ_ALL, V_LIST_REQ_ALL_LEN, V_LIST_NONE, V_LIST_NONE_LEN));
    CHECK(answers(RETRIEVE, V_RET_REQ_ALL, V_RET_REQ_ALL_LEN, V_RET_EMPTY, V_RET_EMPTY_LEN));
    CHECK(answers(REMOVE, V_REM_REQ_1, V_REM_REQ_1_LEN, V_REM_NOTHING, V_REM_NOTHING_LEN));
    CHECK(ns_commit());
}

/* The refusals of generate, take_sequence and keep, each before anything is written. */
static void test_refusals(void)
{
    urdos_notify_census census;
    unsigned made = 9u;
    uint32_t seq = 7u;
    bool removed = true;
    uint8_t body[8] = { 0xBF, 0x2F, 0x00 };
    /* An EuiccPackageResult stand-in: tag 'BF51' (SGP.32 v1.3 clause 5.9.11) and no content; this module keeps what it is given. */
    static const uint8_t package[3] = { 0xBF, 0x51, 0x00 };
    static const uint8_t package_list[8] = { 0xBF, 0x2B, 0x05, 0xA2, 0x03, 0xBF, 0x51, 0x00 };

    CHECK(ns_fresh_with_profiles(true, NS_ROOM));
    CHECK_EQ_U(urdos_notify_generate(&ns_platform, 0u, URDOS_ES10_EVENT_ENABLE, scratch, sizeof(scratch), ns_blind, NULL, &made), URDOS_NOTIFY_PARAMETER);
    CHECK_EQ_U(made, 0u);
    CHECK_EQ_U(urdos_notify_take_sequence(&ns_platform, &seq), URDOS_NOTIFY_PARAMETER);
    CHECK_EQ_U(seq, 0u);
    CHECK_EQ_U(urdos_notify_remove(&ns_platform, 1u, &removed), URDOS_NOTIFY_PARAMETER);
    CHECK(!removed);
    CHECK(ns_begin());
    CHECK_EQ_U(urdos_notify_generate(&ns_platform, 0u, URDOS_ES10_EVENT_COUNT, scratch, sizeof(scratch), ns_blind, NULL, &made), URDOS_NOTIFY_PARAMETER);
    CHECK_EQ_U(urdos_notify_generate(&ns_platform, 2u, URDOS_ES10_EVENT_ENABLE, scratch, sizeof(scratch), ns_blind, NULL, &made), URDOS_NOTIFY_PARAMETER);
    CHECK_EQ_U(urdos_notify_generate(&ns_platform, NS_SLOTS, URDOS_ES10_EVENT_ENABLE, scratch, sizeof(scratch), ns_blind, NULL, &made),
               URDOS_NOTIFY_PARAMETER);
    CHECK_EQ_U(urdos_notify_generate(&ns_platform, 0u, URDOS_ES10_EVENT_ENABLE, NULL, sizeof(scratch), ns_blind, NULL, &made), URDOS_NOTIFY_PARAMETER);
    /* Scratch too small for the configuration. */
    CHECK_EQ_U(urdos_notify_generate(&ns_platform, 0u, URDOS_ES10_EVENT_ENABLE, scratch, 8u, ns_blind, NULL, &made), URDOS_NOTIFY_PARAMETER);
    /* A blinding source that gives nothing: no signature, nothing stored, no number spent. */
    CHECK_EQ_U(urdos_notify_generate(&ns_platform, 0u, URDOS_ES10_EVENT_ENABLE, scratch, sizeof(scratch), NULL, NULL, &made), URDOS_NOTIFY_IDENTITY);
    CHECK_EQ_U(made, 0u);
    CHECK(urdos_notify_census_of(&ns_platform, &census) && census.last_seq == 0u && census.records == 0u);
    /* keep: no result kind, no body, a number not spent, a number spent twice. */
    CHECK_EQ_U(urdos_notify_keep(&ns_platform, URDOS_NOTIFY_OTHER, 1u, URDOS_ES10_EVENT_INSTALL, body, sizeof(body)), URDOS_NOTIFY_PARAMETER);
    CHECK_EQ_U(urdos_notify_keep(&ns_platform, URDOS_NOTIFY_INSTALLATION_RESULT, 1u, URDOS_ES10_EVENT_INSTALL, NULL, 0u), URDOS_NOTIFY_PARAMETER);
    CHECK_EQ_U(urdos_notify_keep(&ns_platform, URDOS_NOTIFY_INSTALLATION_RESULT, 1u, URDOS_ES10_EVENT_INSTALL, body, sizeof(body)), URDOS_NOTIFY_PARAMETER);
    CHECK_EQ_U(urdos_notify_keep(&ns_platform, URDOS_NOTIFY_INSTALLATION_RESULT, 1u, URDOS_ES10_EVENT_COUNT, body, sizeof(body)), URDOS_NOTIFY_PARAMETER);
    CHECK_EQ_U(urdos_notify_take_sequence(&ns_platform, &seq), URDOS_NOTIFY_OK);
    CHECK_EQ_U(seq, 1u);
    CHECK_EQ_U(urdos_notify_keep(&ns_platform, URDOS_NOTIFY_INSTALLATION_RESULT, 2u, URDOS_ES10_EVENT_INSTALL, body, sizeof(body)), URDOS_NOTIFY_PARAMETER);
    CHECK_EQ_U(urdos_notify_keep(&ns_platform, URDOS_NOTIFY_INSTALLATION_RESULT, 0u, URDOS_ES10_EVENT_INSTALL, body, sizeof(body)), URDOS_NOTIFY_PARAMETER);
    CHECK_EQ_U(urdos_notify_keep(&ns_platform, URDOS_NOTIFY_PACKAGE_RESULT, 1u, URDOS_ES10_EVENT_INSTALL, package, sizeof(package)), URDOS_NOTIFY_OK);
    /* By its number, and with every package result: in euiccPackageResultList, tag 'A2' (SGP.32 v1.3 clause 5.9.11); never in the notifications. */
    CHECK(answers(RETRIEVE, MADE[0].request, MADE[0].request_len, package_list, sizeof(package_list)));
    CHECK(answers(RETRIEVE, V_RET_REQ_PACKAGES, V_RET_REQ_PACKAGES_LEN, package_list, sizeof(package_list)));
    CHECK(answers(RETRIEVE, V_RET_REQ_ALL, V_RET_REQ_ALL_LEN, V_RET_EMPTY, V_RET_EMPTY_LEN));
    CHECK(answers(LIST, V_LIST_REQ_ALL, V_LIST_REQ_ALL_LEN, V_LIST_NONE, V_LIST_NONE_LEN));
    CHECK_EQ_U(urdos_notify_keep(&ns_platform, URDOS_NOTIFY_INSTALLATION_RESULT, 1u, URDOS_ES10_EVENT_INSTALL, body, sizeof(body)), URDOS_NOTIFY_PARAMETER);
    /* The next notification takes the number after the one the result has. */
    CHECK_EQ_U(generate(0u, URDOS_ES10_EVENT_INSTALL), 1u);
    CHECK(urdos_notify_census_of(&ns_platform, &census) && census.last_seq == 2u && census.records == 2u && census.results == 1u);
    CHECK(ns_commit());
    /* A profile whose metadata names no configuration (an image's: a nickname alone) makes nothing. */
    CHECK(ns_begin());
    CHECK_EQ_U(urdos_platform_profile_create(&ns_platform, 2u, NS_PROFILE_ROOM), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_notify_generate(&ns_platform, 2u, URDOS_ES10_EVENT_ENABLE, scratch, sizeof(scratch), ns_blind, NULL, &made), URDOS_NOTIFY_OK);
    CHECK_EQ_U(made, 0u);
    CHECK_EQ_U(urdos_metadata_set_nickname(&ns_platform, 2u, (const uint8_t *)"n", 1u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_notify_generate(&ns_platform, 2u, URDOS_ES10_EVENT_ENABLE, scratch, sizeof(scratch), ns_blind, NULL, &made), URDOS_NOTIFY_OK);
    CHECK_EQ_U(made, 0u);
    CHECK(ns_commit());
}

/* An eUICC without what it signs or sends with: no key of the curve; no certificates ('6F 00'). */
static void test_identity_missing(void)
{
    urdos_es10_profile profile;
    unsigned made = 0u;
    const uint8_t *data = NULL;
    size_t len = 0u;

    CHECK(ns_fresh(true, NS_ROOM));
    CHECK(ns_begin());
    CHECK(ns_metadata_of('A', &profile));
    CHECK_EQ_U(urdos_platform_profile_create(&ns_platform, 0u, NS_PROFILE_ROOM), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 0u, &profile, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_notify_generate(&ns_platform, 0u, URDOS_ES10_EVENT_ENABLE, scratch, sizeof(scratch), ns_blind, NULL, &made), URDOS_NOTIFY_IDENTITY);
    CHECK_EQ_U(made, 0u);
    /* With the key and no certificates the notification is made, and cannot be sent. */
    CHECK(ns_key(URDOS_RSP_CURVE_P256));
    CHECK_EQ_U(urdos_notify_generate(&ns_platform, 0u, URDOS_ES10_EVENT_INSTALL, scratch, sizeof(scratch), ns_blind, NULL, &made), URDOS_NOTIFY_OK);
    CHECK_EQ_U(made, 1u);
    CHECK_EQ_U(call(RETRIEVE, V_RET_REQ_ALL, V_RET_REQ_ALL_LEN, &data, &len), URDOS_SW_TECHNICAL_PROBLEM);
    /* With neither a curve in the metadata nor a CI, there is nothing to say which key signs. */
    {
        static const uint8_t no_curve[1] = { 0u };

        CHECK_EQ_U(urdos_platform_file_write(&ns_platform, URDOS_PLATFORM_FILE_METADATA(0u), 1u, no_curve, 1u), URDOS_PLATFORM_OK);
        CHECK_EQ_U(urdos_notify_generate(&ns_platform, 0u, URDOS_ES10_EVENT_INSTALL, scratch, sizeof(scratch), ns_blind, NULL, &made),
                   URDOS_NOTIFY_IDENTITY);
    }
    CHECK(ns_commit());
}

/* A profile whose metadata names no curve (one from an image) signs with the card's first CI's: NIST here, the octets of number 1. */
static void test_first_ci(void)
{
    static const uint8_t no_curve[1] = { 0u };
    uint8_t curve = 9u;

    CHECK(ns_fresh_with_profiles(false, NS_ROOM));
    CHECK(ns_begin());
    CHECK_EQ_U(urdos_platform_file_write(&ns_platform, URDOS_PLATFORM_FILE_METADATA(0u), 1u, no_curve, 1u), URDOS_PLATFORM_OK);
    CHECK(!urdos_metadata_curve(&ns_platform, 0u, &curve) && curve == 0u);
    CHECK_EQ_U(generate(0u, URDOS_ES10_EVENT_INSTALL), 1u);
    CHECK(ns_commit());
    CHECK(answers(RETRIEVE, MADE[0].request, MADE[0].request_len, MADE[0].answer, MADE[0].answer_len));
}

/*
 * A new result makes room, the lowest numbers giving way whatever their kind
 * (SGP.32 v1.3 clause 2.11.2.1, page 40), where urdos_notify_keep alone answers FULL.
 */
static void test_result_makes_room(void)
{
    static const uint8_t body[8] = { 0xBF, 0x2F, 0x00, 0xBF, 0x37, 0x00 };
    urdos_notify_census census;
    uint32_t seq = 0u;
    unsigned i;
    bool removed = false;

    CHECK(ns_fresh_with_profiles(true, NS_ROOM));
    CHECK(ns_begin());
    for (i = 0u; i < URDOS_NOTIFY_RESULTS_MAX; i++) {
        CHECK_EQ_U(urdos_notify_take_sequence(&ns_platform, &seq), URDOS_NOTIFY_OK);
        CHECK_EQ_U(urdos_notify_keep(&ns_platform, URDOS_NOTIFY_INSTALLATION_RESULT, seq, URDOS_ES10_EVENT_INSTALL, body, 6u), URDOS_NOTIFY_OK);
    }
    CHECK_EQ_U(generate(0u, URDOS_ES10_EVENT_INSTALL), 1u);
    /* Results 1 to 4, the Other Notification 5. A package result under 6: number 1 goes, nothing else. */
    CHECK_EQ_U(urdos_notify_take_sequence(&ns_platform, &seq), URDOS_NOTIFY_OK);
    CHECK_EQ_U(seq, 6u);
    CHECK_EQ_U(urdos_notify_keep_result(&ns_platform, URDOS_NOTIFY_PACKAGE_RESULT, seq, URDOS_ES10_EVENT_INSTALL, body, 6u), URDOS_NOTIFY_OK);
    CHECK(urdos_notify_census_of(&ns_platform, &census) && census.others == 1u && census.results == URDOS_NOTIFY_RESULTS_MAX);
    CHECK_EQ_U(urdos_notify_remove(&ns_platform, 1u, &removed), URDOS_NOTIFY_OK);
    CHECK(!removed);
    CHECK_EQ_U(urdos_notify_remove(&ns_platform, 2u, &removed), URDOS_NOTIFY_OK);
    CHECK(removed);
    /* Results 3, 4, 6 and the Other 5: a package result under 7 fits a free place, nothing gives way. */
    CHECK_EQ_U(urdos_notify_take_sequence(&ns_platform, &seq), URDOS_NOTIFY_OK);
    CHECK_EQ_U(urdos_notify_keep_result(&ns_platform, URDOS_NOTIFY_PACKAGE_RESULT, seq, URDOS_ES10_EVENT_INSTALL, body, 6u), URDOS_NOTIFY_OK);
    CHECK(urdos_notify_census_of(&ns_platform, &census) && census.others == 1u && census.results == URDOS_NOTIFY_RESULTS_MAX);
    /* Full again: under 8, number 3 goes, the lowest; the Other 5 stays. */
    CHECK_EQ_U(urdos_notify_take_sequence(&ns_platform, &seq), URDOS_NOTIFY_OK);
    CHECK_EQ_U(urdos_notify_keep_result(&ns_platform, URDOS_NOTIFY_PACKAGE_RESULT, seq, URDOS_ES10_EVENT_INSTALL, body, 6u), URDOS_NOTIFY_OK);
    CHECK_EQ_U(urdos_notify_remove(&ns_platform, 3u, &removed), URDOS_NOTIFY_OK);
    CHECK(!removed);
    CHECK(urdos_notify_census_of(&ns_platform, &census) && census.others == 1u && census.results == URDOS_NOTIFY_RESULTS_MAX);
    CHECK(ns_commit());
}

/* The full store: sixteen places; the seventeenth takes the place of the lowest number (SGP.22 v2.7 clause 3.5); the results are apart. */
static void test_full_store(void)
{
    static const uint8_t body[8] = { 0xBF, 0x2F, 0x00, 0xBF, 0x37, 0x00 };
    urdos_notify_census census;
    uint32_t seq = 0u;
    unsigned round;
    unsigned i;
    bool removed = false;

    CHECK(ns_fresh_with_profiles(true, NS_ROOM));
    CHECK(ns_begin());
    /* Four results fill their places; a fifth is refused and no Other Notification is given up for it. */
    for (i = 0u; i < URDOS_NOTIFY_RESULTS_MAX; i++) {
        CHECK_EQ_U(urdos_notify_take_sequence(&ns_platform, &seq), URDOS_NOTIFY_OK);
        CHECK_EQ_U(urdos_notify_keep(&ns_platform, URDOS_NOTIFY_INSTALLATION_RESULT, seq, URDOS_ES10_EVENT_INSTALL, body, 6u), URDOS_NOTIFY_OK);
    }
    CHECK_EQ_U(generate(0u, URDOS_ES10_EVENT_INSTALL), 1u);
    CHECK_EQ_U(urdos_notify_take_sequence(&ns_platform, &seq), URDOS_NOTIFY_OK);
    CHECK_EQ_U(urdos_notify_keep(&ns_platform, URDOS_NOTIFY_PACKAGE_RESULT, seq, URDOS_ES10_EVENT_INSTALL, body, 6u), URDOS_NOTIFY_FULL);
    CHECK(urdos_notify_census_of(&ns_platform, &census) && census.others == 1u && census.results == URDOS_NOTIFY_RESULTS_MAX);
    /* Enable three at a time: after the sixteenth every new one takes the lowest number's place. */
    for (round = 0u; round < 7u; round++) {
        CHECK_EQ_U(generate(0u, URDOS_ES10_EVENT_ENABLE), 3u);
        CHECK(urdos_notify_census_of(&ns_platform, &census));
        CHECK(census.others == ((1u + 3u * (round + 1u) < URDOS_NOTIFY_OTHER_MAX) ? 1u + 3u * (round + 1u) : URDOS_NOTIFY_OTHER_MAX));
        CHECK_EQ_U(census.results, URDOS_NOTIFY_RESULTS_MAX);
    }
    /*
     * Six numbers were spent before the first enable (four results, the install, the result refused: its number is spent
     * all the same), 21 by the enables: 27. The Others are 5 and 7 to 27, and the sixteen kept are 12 to 27.
     */
    CHECK_EQ_U(census.last_seq, 27u);
    CHECK_EQ_U(urdos_notify_remove(&ns_platform, 11u, &removed), URDOS_NOTIFY_OK);
    CHECK(!removed);
    CHECK_EQ_U(urdos_notify_remove(&ns_platform, 12u, &removed), URDOS_NOTIFY_OK);
    CHECK(removed);
    /* The results kept all their places through it. */
    for (i = 1u; i <= URDOS_NOTIFY_RESULTS_MAX; i++) {
        CHECK_EQ_U(urdos_notify_remove(&ns_platform, i, &removed), URDOS_NOTIFY_OK);
        CHECK(removed);
    }
    CHECK(urdos_notify_census_of(&ns_platform, &census) && census.records == URDOS_NOTIFY_OTHER_MAX - 1u && census.size <= URDOS_NOTIFY_OTHERS_MOST);
    CHECK(ns_commit());
}

/* The platform's room runs out before the places do: the oldest Other Notification goes for the new one, and with none left, FULL. */
static void test_platform_full(bool by_page)
{
    urdos_notify_census census;
    urdos_notify_census before;
    uint32_t size = 0u;
    uint32_t step;
    uint16_t room;
    unsigned made = 0u;
    urdos_notify_result result;
    bool ready = false;

    /* The least room the identity and the two profiles take, and two units more: the platform's file system is what runs out. */
    for (room = 12u; room <= NS_ROOM && !ready; room++) {
        ready = ns_fresh_with_profiles(by_page, room);
    }
    CHECK(ready && ns_fresh_with_profiles(by_page, (uint16_t)(room + 1u)));
    CHECK(ns_begin());
    /* Everything the platform has left is taken by a file of its own. */
    for (step = 0x4000u; step > 0u; step /= 2u) {
        while (size + step <= 0xFFFFu && urdos_platform_file_resize(&ns_platform, 0x7400u, size + step) == URDOS_PLATFORM_OK) {
            size += step;
        }
    }
    CHECK(!ns_platform.tx.lost);
    /* No store can be made: FULL, nothing written, no number spent. */
    CHECK_EQ_U(urdos_notify_generate(&ns_platform, 0u, URDOS_ES10_EVENT_INSTALL, scratch, sizeof(scratch), ns_blind, NULL, &made), URDOS_NOTIFY_FULL);
    CHECK_EQ_U(made, 0u);
    CHECK(urdos_notify_census_of(&ns_platform, &census) && census.size == 0u && census.last_seq == 0u);
    CHECK(!ns_platform.tx.lost);
    /* Room for the store and one notification: the next ones take the oldest one's place. */
    CHECK_EQ_U(urdos_platform_file_resize(&ns_platform, 0x7400u, 0u), URDOS_PLATFORM_OK);
    size = 0u;
    CHECK_EQ_U(generate(0u, URDOS_ES10_EVENT_INSTALL), 1u);
    CHECK(urdos_notify_census_of(&ns_platform, &before));
    for (step = 0x400u; step > 0u; step /= 2u) {
        while (urdos_platform_file_resize(&ns_platform, 0x7400u, size + step) == URDOS_PLATFORM_OK) {
            size += step;
        }
    }
    result = urdos_notify_generate(&ns_platform, 0u, URDOS_ES10_EVENT_ENABLE, scratch, sizeof(scratch), ns_blind, NULL, &made);
    CHECK(result == URDOS_NOTIFY_OK || result == URDOS_NOTIFY_FULL);
    CHECK(urdos_notify_census_of(&ns_platform, &census));
    CHECK(made >= 1u && census.last_seq == before.last_seq + made && census.others >= 1u && census.others < 1u + made);
    CHECK(!ns_platform.tx.lost);
    CHECK(ns_commit());
    CHECK(ns_mount());
    CHECK(urdos_notify_census_of(&ns_platform, &before) && before.last_seq == census.last_seq && before.records == census.records);
}

/* The counter's end: 2^32 - 1 is the last number; after it nothing is made and nothing is used again. */
static void test_counter_end(void)
{
    static const uint8_t almost[4] = { 0xFFu, 0xFFu, 0xFFu, 0xFEu };
    urdos_notify_census census;
    uint32_t seq = 0u;
    unsigned made = 9u;

    CHECK(ns_fresh_with_profiles(true, NS_ROOM));
    CHECK(ns_begin());
    CHECK_EQ_U(urdos_notify_take_sequence(&ns_platform, &seq), URDOS_NOTIFY_OK);
    CHECK_EQ_U(seq, 1u);
    CHECK_EQ_U(urdos_platform_file_write(&ns_platform, URDOS_PLATFORM_FILE_NOTIFICATIONS, 2u, almost, sizeof(almost)), URDOS_PLATFORM_OK);
    CHECK_EQ_U(generate(0u, URDOS_ES10_EVENT_INSTALL), 1u);
    CHECK(urdos_notify_census_of(&ns_platform, &census) && census.last_seq == 0xFFFFFFFFu && census.records == 1u);
    CHECK_EQ_U(urdos_notify_generate(&ns_platform, 0u, URDOS_ES10_EVENT_INSTALL, scratch, sizeof(scratch), ns_blind, NULL, &made), URDOS_NOTIFY_SPENT);
    CHECK_EQ_U(made, 0u);
    CHECK_EQ_U(urdos_notify_take_sequence(&ns_platform, &seq), URDOS_NOTIFY_SPENT);
    CHECK_EQ_U(seq, 0u);
    CHECK(urdos_notify_census_of(&ns_platform, &census) && census.last_seq == 0xFFFFFFFFu && census.records == 1u);
    CHECK(ns_commit());
}

/* A store this code did not write is refused: the functions answer undefinedError, and nothing is made in it. */
static void test_not_ours(void)
{
    static const uint8_t version[1] = { 2u };
    static const uint8_t count[2] = { 0x00u, 0x05u };
    urdos_notify_census census;
    const uint8_t *data = NULL;
    size_t len = 0u;
    unsigned made = 0u;
    uint32_t seq = 0u;
    bool removed = false;

    CHECK(ns_fresh_with_profiles(true, NS_ROOM));
    CHECK(the_eight());
    CHECK(ns_begin());
    CHECK_EQ_U(urdos_platform_file_write(&ns_platform, URDOS_PLATFORM_FILE_NOTIFICATIONS, 6u, count, sizeof(count)), URDOS_PLATFORM_OK);
    CHECK(!urdos_notify_census_of(&ns_platform, &census));
    CHECK(answers(RETRIEVE, V_RET_REQ_ALL, V_RET_REQ_ALL_LEN, V_RET_ERROR, V_RET_ERROR_LEN));
    CHECK(call(LIST, V_LIST_REQ_ALL, V_LIST_REQ_ALL_LEN, &data, &len) == URDOS_SW_OK && data != NULL && len == 6u && data[1] == 0x28u && data[5] == 0x7Fu);
    CHECK(answers(REMOVE, V_REM_REQ_1, V_REM_REQ_1_LEN, V_REM_UNDEFINED, V_REM_UNDEFINED_LEN));
    CHECK_EQ_U(urdos_notify_generate(&ns_platform, 0u, URDOS_ES10_EVENT_INSTALL, scratch, sizeof(scratch), ns_blind, NULL, &made), URDOS_NOTIFY_STORAGE);
    CHECK_EQ_U(urdos_notify_take_sequence(&ns_platform, &seq), URDOS_NOTIFY_STORAGE);
    CHECK_EQ_U(urdos_notify_remove(&ns_platform, 1u, &removed), URDOS_NOTIFY_STORAGE);
    CHECK_EQ_U(urdos_platform_file_write(&ns_platform, URDOS_PLATFORM_FILE_NOTIFICATIONS, 0u, version, sizeof(version)), URDOS_PLATFORM_OK);
    CHECK(!urdos_notify_census_of(&ns_platform, &census));
    /* The count and the version as they were, and the first record's event one no type names. */
    {
        static const uint8_t header[8] = { 1u, 0xFFu, 0u, 0u, 0u, V_NOTIFICATIONS, 0u, V_NOTIFICATIONS };
        static const uint8_t event[1] = { URDOS_ES10_EVENT_COUNT };

        CHECK_EQ_U(urdos_platform_file_write(&ns_platform, URDOS_PLATFORM_FILE_NOTIFICATIONS, 0u, header, sizeof(header)), URDOS_PLATFORM_OK);
        CHECK(urdos_notify_census_of(&ns_platform, &census));
        CHECK_EQ_U(urdos_platform_file_write(&ns_platform, URDOS_PLATFORM_FILE_NOTIFICATIONS, URDOS_NOTIFY_HEADER + 5u, event, 1u), URDOS_PLATFORM_OK);
        CHECK(!urdos_notify_census_of(&ns_platform, &census));
    }
    /* A file shorter than its header. */
    CHECK_EQ_U(urdos_platform_file_resize(&ns_platform, URDOS_PLATFORM_FILE_NOTIFICATIONS, URDOS_NOTIFY_HEADER - 1u), URDOS_PLATFORM_OK);
    CHECK(!urdos_notify_census_of(&ns_platform, &census));
    urdos_tx_abort(&ns_platform.tx);
    CHECK(ns_mount());
    CHECK(urdos_notify_census_of(&ns_platform, &census) && census.records == V_NOTIFICATIONS);
}

/*
 * The power goes at every flash operation of a transaction that makes three notifications: afterwards the store is the
 * one before or the one after, never between, and the numbers the next one takes are the ones the vectors have.
 */
static void test_power_cut(bool by_page)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned long k;
    unsigned before = 0u;
    unsigned after = 0u;
    unsigned style;
    bool whole = false;

    CHECK(ns_fresh_with_profiles(by_page, NS_ROOM));
    CHECK(ns_begin());
    CHECK_EQ_U(generate(0u, URDOS_ES10_EVENT_INSTALL), 1u);
    CHECK(ns_commit());
    memcpy(image, ns_flash.bytes, ns_flash.api.size);
    for (k = 1u; k < 3000u && !whole; k++) {
        for (style = 0u; style < 3u; style++) {
            urdos_notify_census census;
            unsigned made = 0u;
            bool done;

            memcpy(ns_flash.bytes, image, ns_flash.api.size);
            if (!ns_mount()) {
                CHECK(false);
                return;
            }
            ns_flash.cut_at = ns_flash.ops + k;
            ns_flash.style = styles[style];
            done = ns_begin() &&
                   urdos_notify_generate(&ns_platform, 0u, URDOS_ES10_EVENT_ENABLE, scratch, sizeof(scratch), ns_blind, NULL, &made) == URDOS_NOTIFY_OK &&
                   ns_commit();
            whole = done && !ns_flash.dead;
            if (!ns_mount() || !urdos_notify_census_of(&ns_platform, &census)) {
                CHECK(false);
                printf("  notify, %s store: after a cut at operation %lu (style %u) nothing mounts\n", by_page ? "page" : "sector", k, style);
                return;
            }
            if (!((census.last_seq == 1u && census.records == 1u) || (census.last_seq == 4u && census.records == 4u)) || (done && census.last_seq != 4u)) {
                CHECK(false);
                printf("  notify, %s store: after a cut at operation %lu (style %u) %u records, the last number %lu\n", by_page ? "page" : "sector", k,
                       style, (unsigned)census.records, (unsigned long)census.last_seq);
                return;
            }
            if (census.last_seq == 1u) {
                before++;
                /* Made again: the same three numbers, the same octets, so none of them was spent twice. */
                if (!(ns_begin() &&
                      urdos_notify_generate(&ns_platform, 0u, URDOS_ES10_EVENT_ENABLE, scratch, sizeof(scratch), ns_blind, NULL, &made) == URDOS_NOTIFY_OK &&
                      ns_commit())) {
                    CHECK(false);
                    return;
                }
            } else {
                after++;
            }
            CHECK(answers(RETRIEVE, MADE[3].request, MADE[3].request_len, MADE[3].answer, MADE[3].answer_len));
            CHECK(answers(RETRIEVE, MADE[1].request, MADE[1].request_len, MADE[1].answer, MADE[1].answer_len));
            CHECK(!ns_flash.violation);
        }
    }
    CHECK(whole && before > 0u && after > 0u);
    printf("notify, %s store: three notifications in one transaction, the power cut at each of %lu flash operations in 3 styles: %u times the "
           "store before, %u times the one after\n", by_page ? "page" : "sector", k - 1u, before, after);
}

/* The three functions in the shape of isdr.c's, on the card of the tests: an eUICC with no notification yet, and a card that is no eUICC. */
static void test_card_functions(void)
{
    urdos_der_out writer;
    const uint8_t *data;
    size_t len = 0u;

    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    CHECK(card.platform != NULL);
    memcpy(card.isdr.request, V_LIST_REQ_ALL, V_LIST_REQ_ALL_LEN);
    urdos_der_out_begin(&writer, card.isdr.response, sizeof(card.isdr.response));
    CHECK_EQ_U(urdos_isdr_list_notification(&card, V_LIST_REQ_ALL_LEN, &writer), URDOS_SW_OK);
    data = urdos_der_out_data(&writer, &len);
    CHECK(data != NULL && len == V_LIST_NONE_LEN && memcmp(data, V_LIST_NONE, len) == 0);
    memcpy(card.isdr.request, V_RET_REQ_ALL, V_RET_REQ_ALL_LEN);
    urdos_der_out_begin(&writer, card.isdr.response, sizeof(card.isdr.response));
    CHECK_EQ_U(urdos_isdr_retrieve_notifications(&card, V_RET_REQ_ALL_LEN, &writer), URDOS_SW_OK);
    data = urdos_der_out_data(&writer, &len);
    CHECK(data != NULL && len == V_RET_EMPTY_LEN && memcmp(data, V_RET_EMPTY, len) == 0);
    test_work_begins();
    memcpy(card.isdr.request, V_REM_REQ_1, V_REM_REQ_1_LEN);
    urdos_der_out_begin(&writer, card.isdr.response, sizeof(card.isdr.response));
    CHECK_EQ_U(urdos_isdr_remove_notification(&card, V_REM_REQ_1_LEN, &writer), URDOS_SW_OK);
    data = urdos_der_out_data(&writer, &len);
    CHECK(data != NULL && len == V_REM_NOTHING_LEN && memcmp(data, V_REM_NOTHING, len) == 0);
    test_work_ends();
    fresh();
    CHECK(card.platform == NULL);
    urdos_der_out_begin(&writer, card.isdr.response, sizeof(card.isdr.response));
    CHECK_EQ_U(urdos_isdr_list_notification(&card, 0u, &writer), URDOS_SW_TECHNICAL_PROBLEM);
    CHECK_EQ_U(urdos_isdr_retrieve_notifications(&card, 0u, &writer), URDOS_SW_TECHNICAL_PROBLEM);
    CHECK_EQ_U(urdos_isdr_remove_notification(&card, 0u, &writer), URDOS_SW_TECHNICAL_PROBLEM);
}

void test_notify(void)
{
    test_generate_and_retrieve(true);
    test_generate_and_retrieve(false);
    test_not_requests();
    test_refusals();
    test_identity_missing();
    test_first_ci();
    test_full_store();
    test_result_makes_room();
    test_platform_full(true);
    test_platform_full(false);
    test_counter_end();
    test_not_ours();
    test_power_cut(true);
    test_power_cut(false);
    test_card_functions();
}
