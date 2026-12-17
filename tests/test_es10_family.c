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
 * The ES10 family as one: the four codecs' headers and the RSP certificate library's in one file (they could not be,
 * before urdos/es10.h), and what they have in common held to one value each: the verdict numbers the vectors pin, the
 * bounds, the error codes of AuthenticateServer and PrepareDownload, who builds which function, and the one decoder of
 * ProfileInfoListRequest behind both GetProfilesInfo and a listProfileInfo of an eUICC Package.
 */
#include "check.h"
#include "urdos/der_out.h"
#include "urdos/eim_codec.h"
#include "urdos/es10.h"
#include "urdos/es10_info.h"
#include "urdos/es10_profile.h"
#include "urdos/es10_rsp.h"
#include "urdos/rsp_pki.h"

#include <string.h>

#define CONTEXT(number) URDOS_DER_TAG(URDOS_DER_CONTEXT, (number))
#define CONTEXT_CONSTRUCTED(number) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (number))
#define APPLICATION(number) URDOS_DER_TAG(0x40u, (number))
#define SEQUENCE URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE)

/* Who builds each function: the request tags each codec has a decoder for, typed here from the codecs' own headers. */
static const uint8_t INFO[] = { 0x20u, 0x22u, 0x2Eu, 0x34u, 0x3Cu, 0x3Eu, 0x3Fu, 0x43u, 0x56u, 0x64u, 0x65u };
static const uint8_t PROFILES[] = { 0x28u, 0x29u, 0x2Bu, 0x2Du, 0x30u, 0x31u, 0x32u, 0x33u };
/* 0x35, LoadCRL: the session's (core/src/rsp_session.c urdos_rsp_load_crl). */
static const uint8_t SESSION[] = { 0x21u, 0x35u, 0x36u, 0x38u, 0x41u };
static const uint8_t EIM[] = { 0x51u, 0x55u, 0x57u, 0x58u, 0x59u, 0x5Au, 0x5Bu, 0x5Cu, 0x5Du, 0x5Eu, 0x5Fu }; /* 0x5B, 0x5C: stand-in */
static const uint8_t OPEN[] = { 0x42u };

static void builder_is(const uint8_t *numbers, size_t count, urdos_es10_builder builder, unsigned *rows)
{
    size_t i;

    for (i = 0u; i < count; i++) {
        const urdos_es10_function_row *row = urdos_es10_function_of(URDOS_ES10_TAG(numbers[i]));

        CHECK(row != NULL && row->builder == builder);
        (*rows)++;
    }
}

/* An eUICC Package of one listProfileInfo around `list` (the content of its ProfileInfoListRequest), and its one operation. */
static urdos_eim_status list_operation(const uint8_t *list, size_t list_len, urdos_eim_operation *operation, uint8_t *alternative,
                                       size_t *alternative_len)
{
    static const uint8_t eid[URDOS_EIM_EID] = { 0x89u, 0x04u, 0x90u, 0x32u, 0x12u, 0x34u, 0x51u, 0x23u,
                                                0x45u, 0x12u, 0x34u, 0x56u, 0x78u, 0x90u, 0x12u, 0x35u };
    static const uint8_t signature[64] = { 0x5Au };
    uint8_t buffer[256];
    urdos_der_out w;
    urdos_eim_package package;
    const uint8_t *request;
    size_t len = 0u;
    size_t at = 0u;
    size_t all;
    size_t data;
    size_t list_mark;
    size_t psmo;

    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    all = urdos_der_out_mark(&w);
    urdos_der_out_value(&w, APPLICATION(55u), signature, sizeof(signature));
    data = urdos_der_out_mark(&w);
    psmo = urdos_der_out_mark(&w);
    list_mark = urdos_der_out_mark(&w);
    urdos_der_out_raw(&w, list, list_len);
    urdos_der_out_head(&w, CONTEXT_CONSTRUCTED(45u), list_mark);
    *alternative_len = list_mark - urdos_der_out_mark(&w);
    urdos_der_out_head(&w, CONTEXT_CONSTRUCTED(0u), psmo);
    urdos_der_out_unsigned(&w, CONTEXT(1u), 1u);
    urdos_der_out_value(&w, APPLICATION(26u), eid, sizeof(eid));
    urdos_der_out_value(&w, CONTEXT(0u), (const uint8_t *)"eim1", 4u);
    urdos_der_out_head(&w, SEQUENCE, data);
    urdos_der_out_head(&w, CONTEXT_CONSTRUCTED(81u), all);
    request = urdos_der_out_data(&w, &len);
    if (request == NULL || urdos_eim_decode_package(request, len, &package) != URDOS_EIM_FINE || package.eco ||
        *alternative_len > 64u) {
        return URDOS_EIM_BAD;
    }
    /* The alternative as it stands in the package: what the decoder of GetProfilesInfo is handed as well. */
    memcpy(alternative, package.operations.data, *alternative_len);
    return urdos_eim_package_next(&package, &at, operation);
}

static void test_profile_list_once(void)
{
    static const struct {
        const char *what;
        const uint8_t *list;
        size_t len;
        urdos_eim_status eim;      /* what the eIM codec says of the operation */
        urdos_es10_status es10;    /* what the decoder says of the same request, alone */
        uint8_t by;
        uint8_t profile_class;
        bool class_held;
        uint32_t class_value;
        uint32_t members;
        uint32_t result;
    } cases[] = {
        { "no member: every profile, the tags of a PSMO", (const uint8_t *)"", 0u, URDOS_EIM_FINE, URDOS_ES10_FINE, URDOS_ES10_EVERY_PROFILE, 0u, false,
          0u, 0u, 0u },
        { "by class operational, the ICCID and the state", (const uint8_t *)"\xA0\x03\x95\x01\x02\x5C\x03\x5A\x9F\x70", 10u, URDOS_EIM_FINE,
          URDOS_ES10_FINE, URDOS_ES10_BY_CLASS, URDOS_ES10_CLASS_OPERATIONAL, true, 2u, URDOS_ES10_HAS_ICCID | URDOS_ES10_HAS_STATE, 0u },
        /* A class that is none of the three and up to 255: an operation for the eIM codec as it always was, and no profile has it. */
        { "class 3", (const uint8_t *)"\xA0\x03\x95\x01\x03\x5C\x01\x5A", 8u, URDOS_EIM_FINE, URDOS_ES10_FINE, URDOS_ES10_BY_CLASS,
          URDOS_ES10_CLASS_NO_PROFILE, true, 3u, URDOS_ES10_HAS_ICCID, 0u },
        { "class 255", (const uint8_t *)"\xA0\x04\x95\x02\x00\xFF\x5C\x01\x5A", 9u, URDOS_EIM_FINE, URDOS_ES10_FINE, URDOS_ES10_BY_CLASS,
          URDOS_ES10_CLASS_NO_PROFILE, true, 255u, URDOS_ES10_HAS_ICCID, 0u },
        /* Beyond 255 and below 0 the two differ, and each stays as its tests have it: damaged for a PSMO, no profile for ES10. */
        { "class 256", (const uint8_t *)"\xA0\x04\x95\x02\x01\x00\x5C\x01\x5A", 9u, URDOS_EIM_DAMAGED, URDOS_ES10_FINE, URDOS_ES10_BY_CLASS,
          URDOS_ES10_CLASS_NO_PROFILE, true, 256u, URDOS_ES10_HAS_ICCID, 0u },
        { "class -1", (const uint8_t *)"\xA0\x03\x95\x01\xFF\x5C\x01\x5A", 8u, URDOS_EIM_DAMAGED, URDOS_ES10_FINE, URDOS_ES10_BY_CLASS,
          URDOS_ES10_CLASS_NO_PROFILE, false, 0u, URDOS_ES10_HAS_ICCID, 0u },
        /* A tag list with a tag ProfileInfo does not have: the decoder's result code, handed out by the eIM codec in the operation. */
        { "a tag nobody names", (const uint8_t *)"\x5C\x02\x5A\x80", 4u, URDOS_EIM_FINE, URDOS_ES10_RESULT, URDOS_ES10_EVERY_PROFILE, 0u, false, 0u,
          0u, URDOS_ES10_PROFILES_INCORRECT_INPUT_VALUES },
        /* Not the type for one is damaged for the other. */
        { "two criteria", (const uint8_t *)"\xA0\x06\x95\x01\x02\x95\x01\x02", 8u, URDOS_EIM_DAMAGED, URDOS_ES10_NOT_TYPE, 0u, 0u, false, 0u, 0u, 0u },
        { "a class not in its shortest form", (const uint8_t *)"\xA0\x04\x95\x02\x00\x02", 6u, URDOS_EIM_DAMAGED, URDOS_ES10_NOT_DER, 0u, 0u, false,
          0u, 0u, 0u },
    };
    size_t i;

    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        urdos_eim_operation operation;
        urdos_es10_profiles_request alone;
        uint8_t alternative[64];
        size_t alternative_len = 0u;
        urdos_eim_status eim = list_operation(cases[i].list, cases[i].len, &operation, alternative, &alternative_len);
        urdos_es10_status es10 = urdos_es10_profiles_decode(alternative, alternative_len, urdos_es10_members_default_psmo, &alone);
        uint32_t members = (i == 0u) ? urdos_es10_members_default_psmo : cases[i].members;

        if (eim != cases[i].eim || es10 != cases[i].es10) {
            URDOS_TEST_FAIL("FAILED %s:%d: %s: the eIM codec says %u, the decoder alone %u\n", __FILE__, __LINE__, cases[i].what, (unsigned)eim,
                            (unsigned)es10);
        }
        urdos_test_checks++;
        if (es10 == URDOS_ES10_FINE || es10 == URDOS_ES10_RESULT) {
            CHECK(alone.by == cases[i].by && alone.profile_class == cases[i].profile_class && alone.class_held == cases[i].class_held &&
                  alone.class_value == cases[i].class_value && alone.members == members && alone.result == cases[i].result);
        }
        if (eim == URDOS_EIM_FINE) {
            /* The one decoder: what the operation holds is what it hands out alone, of the same octets at another place. */
            CHECK(operation.kind == URDOS_EIM_PSMO_LIST_PROFILE_INFO && operation.list.by == alone.by &&
                  operation.list.profile_class == alone.profile_class && operation.list.class_held == alone.class_held &&
                  operation.list.class_value == alone.class_value && operation.list.members == alone.members &&
                  operation.list.result == alone.result && operation.list.has_tag_list == alone.has_tag_list &&
                  operation.list.tag_list_len == alone.tag_list_len);
        } else {
            /* Nothing of an operation that is damaged is handed out. */
            CHECK(operation.kind == URDOS_EIM_OPERATION_NONE && operation.list.by == 0u && operation.list.members == 0u &&
                  operation.list.tag_list == NULL);
        }
    }
}

void test_es10_family(void)
{
    unsigned rows = 0u;
    unsigned number;
    unsigned total = 0u;

    /* The verdicts: the first three keep the numbers the vectors of the RSP session have them under; all are apart. */
    CHECK_EQ_U(URDOS_ES10_FINE, 0);
    CHECK_EQ_U(URDOS_ES10_BAD, 1);
    CHECK_EQ_U(URDOS_ES10_UNKNOWN, 2);
    {
        static const urdos_es10_status all[] = { URDOS_ES10_FINE,    URDOS_ES10_BAD,      URDOS_ES10_UNKNOWN, URDOS_ES10_TAG_LIST,
                                                 URDOS_ES10_NOT_DER, URDOS_ES10_NOT_TYPE, URDOS_ES10_RESULT };
        size_t i;
        size_t k;

        for (i = 0u; i < sizeof(all) / sizeof(all[0]); i++) {
            for (k = 0u; k < i; k++) {
                CHECK(all[i] != all[k]);
            }
        }
    }
    /* The bounds of the common types (SGP.22 v2.7 clause 2.4a.1.0), and the eIM codec's names for the same. */
    CHECK_EQ_U(URDOS_ES10_VERSION, 3);
    CHECK_EQ_U(URDOS_ES10_OCTET16, 16);
    CHECK_EQ_U(URDOS_ES10_TRANSACTION_ID_MAX, 16);
    CHECK_EQ_U(URDOS_ES10_ICCID, 10);
    CHECK_EQ_U(URDOS_ES10_AID_MAX, 16);
    CHECK_EQ_U(URDOS_ES10_MCC_MNC, 3);
    CHECK_EQ_U(URDOS_ES10_DP_PROPRIETARY_DATA_MAX, 128);
    CHECK_EQ_U(URDOS_ES10_CHALLENGE, URDOS_ES10_OCTET16);
    CHECK_EQ_U(URDOS_EIM_ICCID, URDOS_ES10_ICCID);
    CHECK_EQ_U(URDOS_EIM_EID, URDOS_ES10_OCTET16);
    CHECK_EQ_U(URDOS_EIM_TRANSACTION_ID, URDOS_ES10_TRANSACTION_ID_MAX);
    /* One octets type for the family. */
    {
        urdos_eim_octets eim = { (const uint8_t *)"x", 1u };
        urdos_es10_octets es10 = eim;

        CHECK(es10.data == eim.data && es10.length == 1u && sizeof(urdos_eim_octets) == sizeof(urdos_es10_octets));
    }
    /* ErrorReason is one enumeration: the three values the session's decoders hand out are rows of the table of 18. */
    CHECK_EQ_U(URDOS_ES10_REASON_NONE, 0);
    CHECK_EQ_U(URDOS_ES10_REASON_INCORRECT_INPUT_VALUES, 1);
    CHECK_EQ_U(URDOS_ES10_REASON_UNSUPPORTED_CRT_VALUES, 4);
    CHECK_EQ_U(URDOS_ES10_REASON_UNSUPPORTED_REMOTE_OPERATION_TYPE, 5);
    CHECK(urdos_es10_pir_authorised(URDOS_ES10_BPP_INITIALISE_SECURE_CHANNEL, URDOS_ES10_REASON_UNSUPPORTED_CRT_VALUES) &&
          urdos_es10_pir_authorised(URDOS_ES10_BPP_INITIALISE_SECURE_CHANNEL, URDOS_ES10_REASON_UNSUPPORTED_REMOTE_OPERATION_TYPE) &&
          urdos_es10_pir_authorised(URDOS_ES10_BPP_CONFIGURE_ISDP, URDOS_ES10_REASON_INCORRECT_INPUT_VALUES) &&
          !urdos_es10_pir_authorised(URDOS_ES10_BPP_CONFIGURE_ISDP, URDOS_ES10_REASON_NONE));
    /* The error codes of the certificate library are the codec's: each name one value in both, and every code a row. */
    {
        static const struct {
            unsigned library;
            unsigned codec;
        } authenticate[] = {
#define X(name, value, from) { URDOS_RSP_AUTHENTICATE_##name, URDOS_ES10_AUTHENTICATE_##name },
            URDOS_RSP_AUTHENTICATE_ERROR_ROWS(X)
#undef X
        }, download[] = {
#define X(name, value, from) { URDOS_RSP_DOWNLOAD_##name, URDOS_ES10_DOWNLOAD_##name },
            URDOS_RSP_DOWNLOAD_ERROR_ROWS(X)
#undef X
        };
        static const uint8_t authenticate_codes[] = {
#define X(NAME, VALUE) VALUE,
            URDOS_ES10_AUTHENTICATE_ERRORS(X)
        }, download_codes[] = { URDOS_ES10_DOWNLOAD_ERRORS(X) };
#undef X
        size_t i;
        uint8_t response[32];
        urdos_es10_octets id = { (const uint8_t *)"\x01", 1u };
        size_t len = 0u;

        CHECK_EQ_U(sizeof(authenticate) / sizeof(authenticate[0]), sizeof(authenticate_codes));
        CHECK_EQ_U(sizeof(download) / sizeof(download[0]), sizeof(download_codes));
        for (i = 0u; i < sizeof(authenticate) / sizeof(authenticate[0]); i++) {
            CHECK(authenticate[i].library == authenticate[i].codec && authenticate[i].codec == authenticate_codes[i]);
            /* A code the library hands out is one the codec writes. */
            CHECK(urdos_es10_authenticate_error_encode(response, sizeof(response), id, authenticate[i].library, &len) != NULL);
        }
        for (i = 0u; i < sizeof(download) / sizeof(download[0]); i++) {
            CHECK(download[i].library == download[i].codec && download[i].codec == download_codes[i]);
            CHECK(urdos_es10_prepare_error_encode(response, sizeof(response), id, download[i].library, &len) != NULL);
        }
        CHECK(urdos_es10_authenticate_error_encode(response, sizeof(response), id, URDOS_RSP_NO_ERROR, &len) == NULL);
        CHECK(urdos_es10_prepare_error_encode(response, sizeof(response), id, urdos_rsp_download_error(URDOS_RSP_ROLE, false), &len) != NULL);
        CHECK(urdos_es10_authenticate_error_encode(response, sizeof(response), id, urdos_rsp_authenticate_error(URDOS_RSP_ROLE, false), &len) !=
              NULL);
    }
    /* Who builds each function: every row of the table is some codec's, nobody's or open, and each as typed above. */
    builder_is(INFO, sizeof(INFO), URDOS_ES10_BUILDER_INFO, &rows);
    builder_is(PROFILES, sizeof(PROFILES), URDOS_ES10_BUILDER_PROFILES, &rows);
    builder_is(SESSION, sizeof(SESSION), URDOS_ES10_BUILDER_SESSION, &rows);
    builder_is(EIM, sizeof(EIM), URDOS_ES10_BUILDER_EIM, &rows);
    builder_is(OPEN, sizeof(OPEN), URDOS_ES10_BUILDER_OPEN, &rows);
    for (number = 0u; number < 0x400u; number++) {
        total += (urdos_es10_function_of(URDOS_ES10_TAG(number)) != NULL) ? 1u : 0u;
    }
    CHECK_EQ_U(rows, total);
    CHECK_EQ_U(total, 36u);
    /* A row with a builder has a decoder that knows its tag: the smallest request of each is told from another's. */
    {
        bool refresh = false;
        urdos_es10_list_request list;
        urdos_es10_cancel_request cancel;

        urdos_der_tag tag = 0u;

        CHECK(urdos_es10_request_tag((const uint8_t *)"\xBF\x43\x00", 3u, &tag) == URDOS_ES10_FINE && tag == URDOS_ES10_TAG(URDOS_ES10_GET_RAT));
        /* No place for the tag of a request that has one. */
        CHECK(urdos_es10_request_tag((const uint8_t *)"\xBF\x43\x00", 3u, NULL) == URDOS_ES10_BAD);
        CHECK(urdos_es10_rat_request((const uint8_t *)"\xBF\x43\x00", 3u) == URDOS_ES10_FINE);
        CHECK(urdos_es10_list_decode((const uint8_t *)"\xBF\x28\x00", 3u, &list) == URDOS_ES10_FINE);
        CHECK(urdos_es10_list_decode((const uint8_t *)"\xBF\x43\x00", 3u, &list) == URDOS_ES10_NOT_TYPE);
        CHECK(urdos_es10_cancel_request_decode((const uint8_t *)"\xBF\x41\x06\x80\x01\x01\x81\x01\x00", 9u, &cancel) == URDOS_ES10_FINE);
        CHECK(urdos_es10_cancel_request_decode((const uint8_t *)"\xBF\x43\x00", 3u, &cancel) == URDOS_ES10_BAD);
        CHECK(urdos_eim_decode_rollback((const uint8_t *)"\xBF\x58\x03\x80\x01\xFF", 6u, &refresh) == URDOS_EIM_FINE && refresh);
        CHECK(urdos_eim_decode_rollback((const uint8_t *)"\xBF\x43\x00", 3u, &refresh) == URDOS_EIM_BAD);
    }
    test_profile_list_once();
}
