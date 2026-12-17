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
 * UrdOS tests: the ES10 codec of profiles and notifications (core/src/es10_profile.c).
 *
 * The reference is outside the codec: tests/vectors/es10_profile.inc holds what asn1tools encodes from pySim's module,
 * from the types of SGP.22 v2.7 Annex H and from the module of SGP.32 v1.3 (tools/vectors/es10_profile.py), and the
 * tables that script read a second time from the pages. Every request vector is decoded and its fields held to the
 * values the script was given, written here by hand; every response is encoded from fields and held to the vector's
 * octets. Then what is not a request: nothing, one octet, every cut, a length that claims too much, every octet changed.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "urdos/es10_profile.h"

#include "vectors/es10_profile.inc"

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

/* The values of tools/vectors/es10_profile.py, typed a second time. */
static const uint8_t ICCID[10] = { 0x98, 0x88, 0x10, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54 };
static const uint8_t ICCID2[10] = { 0x98, 0x88, 0x10, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x64 };
static const uint8_t TRACED_ICCID[10] = { 0x98, 0x00, 0x10, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x14 };
static const uint8_t AID[16] = { 0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x10, 0x00 };
static const uint8_t AID2[16] = { 0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x10, 0x01 };
/* {2 999 10}: 2 * 40 + 999 = 1079 = '88 37', then 10 (ITU-T X.690 (02/2021) clause 8.19.4 and its example). */
static const uint8_t OID[3] = { 0x88, 0x37, 0x0A };
static const uint8_t MCC_MNC[3] = { 0x00, 0xF1, 0x10 };
static const uint8_t SIMA_OK[9] = { 0x30, 0x07, 0xA0, 0x05, 0x30, 0x03, 0x80, 0x01, 0x00 };
static const uint8_t SIMA_ERROR[9] = { 0x30, 0x07, 0xA1, 0x05, 0x30, 0x03, 0x80, 0x01, 0x03 };
static const uint8_t TRANSACTION[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
static const char ADDRESS[] = "smdp.example.test";
static const char ADDRESS2[] = "notify.example.test";

static uint8_t SIGNATURE[64];
static uint8_t ICON[1100];

/* The output of every encoder here: guarded on both sides. */
#define ROOM 4096u
static uint8_t room[ROOM + 2u];
static uint8_t scratch[ROOM];

static void begin(urdos_der_out *out)
{
    memset(room, 0xEE, sizeof(room));
    urdos_der_out_begin(out, &room[1], ROOM);
}

static bool is(const urdos_der_out *out, const uint8_t *want, size_t want_len)
{
    size_t len = 0u;
    const uint8_t *data = urdos_der_out_data(out, &len);

    return data != NULL && len == want_len && memcmp(data, want, want_len) == 0 && room[0] == 0xEEu && room[ROOM + 1u] == 0xEEu;
}

static bool refused(const urdos_der_out *out)
{
    size_t len = 1u;

    return urdos_der_out_data(out, &len) == NULL && len == 0u && room[0] == 0xEEu && room[ROOM + 1u] == 0xEEu;
}

#define IS(out, vector) is((out), (vector), sizeof(vector))

static uint8_t nibble(char c)
{
    return (uint8_t)((c <= '9') ? c - '0' : c - 'A' + 10);
}

static size_t unhex(uint8_t *to, size_t room_for, const char *hex)
{
    size_t n = 0u;

    /* Spaces set the members apart for the reader. */
    while (*hex != '\0' && n < room_for) {
        if (*hex == ' ') {
            hex++;
            continue;
        }
        to[n++] = (uint8_t)((nibble(hex[0]) << 4) | nibble(hex[1]));
        hex += 2;
    }
    return n;
}

/* A request put together for a test: 'BF' and the tag's second octet, the length of the content, the content. */
static size_t make(uint8_t *to, uint8_t tag, const char *content_hex)
{
    uint8_t content[600];
    size_t n = unhex(content, sizeof(content), content_hex);
    size_t at = 0u;

    to[at++] = 0xBFu;
    to[at++] = tag;
    if (n >= 0x100u) {
        to[at++] = 0x82u;
        to[at++] = (uint8_t)(n >> 8);
    } else if (n >= 0x80u) {
        to[at++] = 0x81u;
    }
    to[at++] = (uint8_t)(n & 0xFFu);
    memcpy(&to[at], content, n);
    return at + n;
}

/* ---- the decoders behind one shape, for what is asked of every one of them ---- */

typedef urdos_es10_status decoder(const uint8_t *data, size_t len);

static urdos_es10_status d_enable(const uint8_t *data, size_t len)
{
    urdos_es10_state_request r;

    return urdos_es10_enable_decode(data, len, &r);
}

static urdos_es10_status d_disable(const uint8_t *data, size_t len)
{
    urdos_es10_state_request r;

    return urdos_es10_disable_decode(data, len, &r);
}

static urdos_es10_status d_delete(const uint8_t *data, size_t len)
{
    urdos_es10_state_request r;

    return urdos_es10_delete_decode(data, len, &r);
}

static urdos_es10_status d_nickname(const uint8_t *data, size_t len)
{
    urdos_es10_nickname_request r;

    return urdos_es10_nickname_decode(data, len, &r);
}

static urdos_es10_status d_list(const uint8_t *data, size_t len)
{
    urdos_es10_list_request r;

    return urdos_es10_list_decode(data, len, &r);
}

static urdos_es10_status d_retrieve(const uint8_t *data, size_t len)
{
    urdos_es10_retrieve_request r;

    return urdos_es10_retrieve_decode(data, len, &r);
}

static urdos_es10_status d_remove(const uint8_t *data, size_t len)
{
    urdos_es10_remove_request r;

    return urdos_es10_remove_decode(data, len, &r);
}

static urdos_es10_status d_profiles(const uint8_t *data, size_t len)
{
    urdos_es10_profiles_request r;

    return urdos_es10_profiles_decode(data, len, urdos_es10_members_default, &r);
}

static urdos_es10_status d_metadata(const uint8_t *data, size_t len)
{
    urdos_es10_notification n;

    return urdos_es10_notification_metadata_decode(data, len, &n);
}

static urdos_es10_status d_store(const uint8_t *data, size_t len)
{
    urdos_es10_metadata m;

    return urdos_es10_metadata_decode(data, len, &m);
}

/*
 * A valid request, and around it everything that is not one. The octets stand at the very end of an array and at its
 * very beginning, so that a read outside them is a read outside the array, which the sanitizer build stops.
 */
static void torture(decoder *decode, const uint8_t *vector, size_t len, urdos_es10_status whole)
{
    static uint8_t arena[2200];
    uint8_t *end = &arena[sizeof(arena) - len];
    size_t cut;
    size_t at;
    bool cuts = true;
    bool sane = true;
    static const uint8_t flips[] = { 0x01u, 0x80u, 0xFFu };
    size_t f;

    if (len > sizeof(arena) || len < 3u) {
        CHECK(false);
        return;
    }
    memcpy(end, vector, len);
    CHECK_EQ_U(decode(end, len), whole);
    memcpy(arena, vector, len);
    CHECK_EQ_U(decode(arena, len), whole);
    /* Nothing, from nowhere and from somewhere; one octet; every cut: the tag alone, the header cut, the content cut. */
    CHECK_EQ_U(decode(NULL, 0u), URDOS_ES10_NOT_DER);
    CHECK_EQ_U(decode(end, 0u), URDOS_ES10_NOT_DER);
    CHECK_EQ_U(decode(&arena[sizeof(arena) - 1u], 1u), URDOS_ES10_NOT_DER);
    for (cut = 1u; cut < len; cut++) {
        memcpy(&arena[sizeof(arena) - cut], vector, cut);
        cuts = cuts && decode(&arena[sizeof(arena) - cut], cut) == URDOS_ES10_NOT_DER;
    }
    CHECK(cuts);
    /* An octet behind it; a length that claims one octet more than there is, and one less. */
    memcpy(arena, vector, len);
    arena[len] = 0x00u;
    CHECK_EQ_U(decode(arena, len + 1u), URDOS_ES10_NOT_DER);
    at = (vector[2] < 0x80u) ? 2u : 2u + (vector[2] & 0x7Fu);
    memcpy(end, vector, len);
    end[at]++;
    CHECK_EQ_U(decode(end, len), URDOS_ES10_NOT_DER);
    if (vector[at] != 0x00u && vector[at] != 0x80u) {
        memcpy(end, vector, len);
        end[at]--;
        CHECK_EQ_U(decode(end, len), URDOS_ES10_NOT_DER);
    }
    /* Every octet changed three ways: any verdict, and no read outside the request. */
    for (at = 0u; at < len; at++) {
        for (f = 0u; f < COUNT(flips); f++) {
            memcpy(end, vector, len);
            end[at] ^= flips[f];
            sane = sane && (unsigned)decode(end, len) <= (unsigned)URDOS_ES10_RESULT;
        }
    }
    CHECK(sane);
}

typedef struct {
    const char *content;
    urdos_es10_status status;
} crafted;

/* Each request stands at the very end of an array, as in torture(): a read behind it is a read outside the array. */
static void run_crafted(decoder *decode, uint8_t tag, const crafted *cases, size_t count)
{
    static uint8_t arena[700];
    static const uint8_t behind[] = { 0x80u, 0x70u, 0x00u, 0xFFu };
    uint8_t request[700];
    size_t i;
    size_t k;

    for (i = 0u; i < count; i++) {
        size_t len = make(request, tag, cases[i].content);
        urdos_es10_status got;
        bool alone = true;

        /* With an octet behind it that is not part of it (a continuation octet, a tag's second octet, zero, 'FF'): the same verdict. */
        for (k = 0u; k < COUNT(behind); k++) {
            memcpy(&arena[sizeof(arena) - len - 1u], request, len);
            arena[sizeof(arena) - 1u] = behind[k];
            alone = alone && decode(&arena[sizeof(arena) - len - 1u], len) == cases[i].status;
        }
        CHECK(alone);
        memcpy(&arena[sizeof(arena) - len], request, len);
        got = decode(&arena[sizeof(arena) - len], len);

        urdos_test_checks++;
        if (got != cases[i].status) {
            URDOS_TEST_FAIL("FAILED %s:%d: 'BF%02X' with %s: status %u, expected %u\n", __FILE__, __LINE__, (unsigned)tag, cases[i].content,
                            (unsigned)got, (unsigned)cases[i].status);
        }
    }
}

/* ---- the tables ---- */

static void test_member_table(void)
{
    static const struct {
        uint8_t form;
        uint32_t number;
        const char *text;
        int sgp22;
        int psmo;
    } rows[] = {
#define ROW(name, form, number, text, sgp22, psmo) { (form), (number), (text), (sgp22), (psmo) },
        URDOS_ES10_PROFILE_MEMBERS(ROW)
#undef ROW
    };
    unsigned i;

    /* The table against the members the script read from the two modules: their order, class, number and default sets. */
    CHECK_EQ_U(COUNT(rows), 18u);
    CHECK_EQ_U(COUNT(rows), COUNT(V_PROFILE_MEMBERS));
    CHECK_EQ_U(URDOS_ES10_MEMBER_COUNT, 18u);
    CHECK_EQ_U(URDOS_ES10_HAS_EVERY, 0x3FFFFu);
    for (i = 0u; i < COUNT(rows); i++) {
        urdos_der_out out;
        uint8_t want[4];
        size_t want_len = unhex(want, sizeof(want), rows[i].text);
        size_t len = 0u;
        const uint8_t *data;

        CHECK_EQ_U((rows[i].form & 0xC0u) == 0x40u ? 1u : 2u, V_PROFILE_MEMBERS[i][0]);
        CHECK((rows[i].form & 0xC0u) == 0x40u || (rows[i].form & 0xC0u) == 0x80u);
        CHECK_EQ_U(rows[i].number, V_PROFILE_MEMBERS[i][1]);
        CHECK_EQ_U((unsigned)rows[i].sgp22, V_PROFILE_MEMBERS[i][2]);
        CHECK_EQ_U((unsigned)rows[i].psmo, V_PROFILE_MEMBERS[i][3]);
        CHECK_EQ_U((urdos_es10_members_default >> i) & 1u, V_PROFILE_MEMBERS[i][2]);
        CHECK_EQ_U((urdos_es10_members_default_psmo >> i) & 1u, V_PROFILE_MEMBERS[i][3]);
        /* The tag as the documents print it is what the writer makes of the row's class, form and number. */
        begin(&out);
        urdos_der_out_value(&out, URDOS_DER_TAG(rows[i].form, rows[i].number), NULL, 0u);
        data = urdos_der_out_data(&out, &len);
        CHECK(data != NULL && len == want_len + 1u && memcmp(data, want, want_len) == 0);
    }
    /* SGP.22 v2.7 clause 5.7.15: the nine tags with (*); SGP.32 v1.3 clause 2.11.1.1.3: nine others. */
    CHECK_EQ_U(urdos_es10_members_default, 0x1FFu);
    CHECK_EQ_U(urdos_es10_members_default_psmo,
               URDOS_ES10_HAS_ICCID | URDOS_ES10_HAS_AID | URDOS_ES10_HAS_STATE | URDOS_ES10_HAS_PROVIDER | URDOS_ES10_HAS_NAME |
                   URDOS_ES10_HAS_CLASS | URDOS_ES10_HAS_ECALL | URDOS_ES10_HAS_FALLBACK_ATTRIBUTE | URDOS_ES10_HAS_FALLBACK_ALLOWED);
}

typedef void responder(urdos_der_out *out, uint32_t result);
typedef bool status_of(uint32_t result, urdos_sw *sw);

/* A result enumeration: every value the module names has a vector and is encoded to it; a value it does not name is refused. */
static void walk_results(responder *respond, status_of *status, const uint32_t (*named)[1], size_t named_count, const es10_vector_row *vectors,
                         size_t vector_count, const uint32_t *table, const urdos_sw *words, size_t table_count, const uint32_t *v3, size_t v3_count)
{
    urdos_der_out out;
    uint32_t value;
    size_t i;

    CHECK_EQ_U(table_count, named_count);
    CHECK_EQ_U(vector_count, named_count);
    for (i = 0u; i < table_count && i < named_count && i < vector_count; i++) {
        urdos_sw sw = 0u;

        CHECK_EQ_U(table[i], named[i][0]);
        CHECK_EQ_U(vectors[i].a, named[i][0]);
        begin(&out);
        respond(&out, table[i]);
        CHECK(is(&out, vectors[i].data, vectors[i].len));
        if (status != NULL) {
            CHECK(status(table[i], &sw));
            CHECK_EQ_U(sw, words[i]);
        }
    }
    for (value = 0u; value < 300u; value++) {
        bool is_named = false;
        urdos_sw sw = 0u;

        for (i = 0u; i < named_count; i++) {
            is_named = is_named || named[i][0] == value;
        }
        /* The values SGP.22 v3.1 adds, which the v2.7 module does not name. */
        for (i = 0u; i < v3_count; i++) {
            is_named = is_named || v3[i] == value;
        }
        begin(&out);
        respond(&out, value);
        CHECK(refused(&out) == !is_named);
        if (status != NULL) {
            CHECK(status(value, &sw) == is_named);
        }
    }
    begin(&out);
    respond(&out, 0xFFFFFFFFu);
    CHECK(refused(&out));
    begin(&out);
    respond(&out, 0x100u);
    CHECK(refused(&out));
}

static void test_result_tables(void)
{
#define VALUE(value, name, sw) (value),
#define WORD(value, name, sw) (urdos_sw)(sw),
#define VALUE2(value, name) (value),
    static const uint32_t enable[] = { URDOS_ES10_ENABLE_RESULTS(VALUE) };
    static const urdos_sw enable_words[] = { URDOS_ES10_ENABLE_RESULTS(WORD) };
    static const uint32_t disable[] = { URDOS_ES10_DISABLE_RESULTS(VALUE) };
    static const urdos_sw disable_words[] = { URDOS_ES10_DISABLE_RESULTS(WORD) };
    static const uint32_t delete[] = { URDOS_ES10_DELETE_RESULTS(VALUE) };
    static const urdos_sw delete_words[] = { URDOS_ES10_DELETE_RESULTS(WORD) };
    static const uint32_t nickname[] = { URDOS_ES10_NICKNAME_RESULTS(VALUE2) };
    static const uint32_t remove_results[] = { URDOS_ES10_REMOVE_RESULTS(VALUE2) };
    static const uint32_t undefined[] = { URDOS_ES10_NOTIFICATIONS_UNDEFINED_ERROR };
    /* SGP.22 v3.1 (pySim's v3 module): EnableProfileResponse 6, 7, 10; DisableProfileResponse 6, 7; DeleteProfileResponse 4, 7. */
    static const uint32_t v3_enable[] = { 6u, 7u, 10u };
    static const uint32_t v3_disable[] = { 6u, 7u };
    static const uint32_t v3_delete[] = { 4u, 7u };
    static const uint32_t v3_enable_table[] = { URDOS_ES10_V3_ENABLE_RESULTS(VALUE) };
    static const uint32_t v3_disable_table[] = { URDOS_ES10_V3_DISABLE_RESULTS(VALUE) };
    static const uint32_t v3_delete_table[] = { URDOS_ES10_V3_DELETE_RESULTS(VALUE) };
#undef VALUE
#undef WORD
#undef VALUE2
    /* The "additional status bytes" of the Case 3 command, typed from clauses 5.7.16 to 5.7.18; '6F 00' where they give none. */
    static const urdos_sw enable_text[] = { 0x9000u, 0x6A82u, 0x6985u, 0x6985u, 0x6985u, 0x9300u, 0x6F00u };
    static const urdos_sw disable_text[] = { 0x9000u, 0x6A82u, 0x6985u, 0x6985u, 0x9300u, 0x6F00u };
    static const urdos_sw delete_text[] = { 0x9000u, 0x6A82u, 0x6985u, 0x6985u, 0x6F00u };

    CHECK(sizeof(v3_enable_table) == sizeof(v3_enable) && memcmp(v3_enable_table, v3_enable, sizeof(v3_enable)) == 0);
    CHECK(sizeof(v3_disable_table) == sizeof(v3_disable) && memcmp(v3_disable_table, v3_disable, sizeof(v3_disable)) == 0);
    CHECK(sizeof(v3_delete_table) == sizeof(v3_delete) && memcmp(v3_delete_table, v3_delete, sizeof(v3_delete)) == 0);
    CHECK(sizeof(enable_words) == sizeof(enable_text) && memcmp(enable_words, enable_text, sizeof(enable_text)) == 0);
    CHECK(sizeof(disable_words) == sizeof(disable_text) && memcmp(disable_words, disable_text, sizeof(disable_text)) == 0);
    CHECK(sizeof(delete_words) == sizeof(delete_text) && memcmp(delete_words, delete_text, sizeof(delete_text)) == 0);
    walk_results(urdos_es10_enable_response, urdos_es10_enable_status, V_ENUM_ENABLE, COUNT(V_ENUM_ENABLE), V_ENABLE_RSP, COUNT(V_ENABLE_RSP),
                 enable, enable_words, COUNT(enable), v3_enable, COUNT(v3_enable));
    walk_results(urdos_es10_disable_response, urdos_es10_disable_status, V_ENUM_DISABLE, COUNT(V_ENUM_DISABLE), V_DISABLE_RSP,
                 COUNT(V_DISABLE_RSP), disable, disable_words, COUNT(disable), v3_disable, COUNT(v3_disable));
    walk_results(urdos_es10_delete_response, urdos_es10_delete_status, V_ENUM_DELETE, COUNT(V_ENUM_DELETE), V_DELETE_RSP, COUNT(V_DELETE_RSP),
                 delete, delete_words, COUNT(delete), v3_delete, COUNT(v3_delete));
    walk_results(urdos_es10_nickname_response, NULL, V_ENUM_NICKNAME, COUNT(V_ENUM_NICKNAME), V_NICKNAME_RSP, COUNT(V_NICKNAME_RSP), nickname,
                 NULL, COUNT(nickname), NULL, 0u);
    walk_results(urdos_es10_remove_response, NULL, V_ENUM_REMOVE, COUNT(V_ENUM_REMOVE), V_REMOVE_RSP, COUNT(V_REMOVE_RSP), remove_results, NULL,
                 COUNT(remove_results), NULL, 0u);
    walk_results(urdos_es10_list_error, NULL, V_ENUM_LIST_ERROR, COUNT(V_ENUM_LIST_ERROR), V_LIST_ERROR, COUNT(V_LIST_ERROR), undefined, NULL,
                 COUNT(undefined), NULL, 0u);
    walk_results(urdos_es10_retrieve_error, NULL, V_ENUM_RETRIEVE_ERROR, COUNT(V_ENUM_RETRIEVE_ERROR), V_RETRIEVE_ERROR,
                 COUNT(V_RETRIEVE_ERROR), undefined, NULL, COUNT(undefined), NULL, 0u);
    /* The names are the values of the documents. */
    CHECK(URDOS_ES10_ENABLE_OK == 0 && URDOS_ES10_ENABLE_CAT_BUSY == 5 && URDOS_ES10_ENABLE_WRONG_PROFILE_REENABLING == 4 &&
          URDOS_ES10_ENABLE_UNDEFINED_ERROR == 127 && URDOS_ES10_DISABLE_CAT_BUSY == 5 && URDOS_ES10_DELETE_DISALLOWED_BY_POLICY == 3 &&
          URDOS_ES10_NICKNAME_ICCID_NOT_FOUND == 1 && URDOS_ES10_REMOVE_NOTHING_TO_DELETE == 1);
}

static void test_profiles_errors(void)
{
#define VALUE(value, name) (value),
    static const uint32_t errors[] = { URDOS_ES10_PROFILES_ERRORS(VALUE) };
#undef VALUE
    urdos_der_out out;
    uint32_t value;
    size_t i;

    /* ProfileInfoListError: the two values of SGP.22 v2.7 and the one SGP.32 v1.3 adds, a vector from the module that names each. */
    CHECK_EQ_U(COUNT(errors), COUNT(V_PROFILES_ERROR));
    for (i = 0u; i < COUNT(errors) && i < COUNT(V_PROFILES_ERROR); i++) {
        CHECK_EQ_U(errors[i], V_PROFILES_ERROR[i].a);
        CHECK(V_PROFILES_ERROR[i].b == 1u || V_PROFILES_ERROR[i].c == 1u);
        begin(&out);
        urdos_es10_profiles_error(&out, errors[i]);
        CHECK(is(&out, V_PROFILES_ERROR[i].data, V_PROFILES_ERROR[i].len));
    }
    CHECK(URDOS_ES10_PROFILES_INCORRECT_INPUT_VALUES == 1 && URDOS_ES10_PROFILES_PROFILE_CHANGE_ONGOING == 11 &&
          URDOS_ES10_PROFILES_UNDEFINED_ERROR == 127);
    for (value = 0u; value < 300u; value++) {
        begin(&out);
        urdos_es10_profiles_error(&out, value);
        CHECK(refused(&out) == !(value == 1u || value == 11u || value == 127u));
    }
}

static void test_pir_tables(void)
{
    static const struct {
        uint32_t value;
        uint32_t column;
    } commands[] = {
#define ROW(value, name, column) { (value), (column) },
        URDOS_ES10_BPP_COMMANDS(ROW)
#undef ROW
    };
    static const struct {
        uint32_t value;
        uint32_t functions;
        bool temporary;
    } reasons[] = {
#define ROW(value, name, functions, temporary) { (value), (functions), (temporary) },
        URDOS_ES10_ERROR_REASONS(ROW)
#undef ROW
    };
    static const struct {
        uint32_t first;
        uint32_t last;
        uint32_t reason;
    } statuses[] = {
#define ROW(first, last, name, reason) { (first), (last), (reason) },
        URDOS_ES10_PE_STATUS_REASONS(ROW)
#undef ROW
    };
    /* The column of Table 4a each BppCommandId reports under, typed here: storeMetadata2 is Store Metadata's. */
    static const unsigned column_of[6] = { 0u, 1u, 2u, 2u, 3u, 4u };
    uint32_t command;
    uint32_t reason;
    uint32_t status;
    size_t i;
    size_t k;
    unsigned ticks = 0u;

    /* BppCommandId and ErrorReason against the module's enumerations, Table 4a against the ticks of the page. */
    CHECK_EQ_U(COUNT(commands), COUNT(V_ENUM_BPP_COMMAND));
    CHECK_EQ_U(COUNT(commands), 6u);
    for (i = 0u; i < COUNT(commands); i++) {
        CHECK_EQ_U(commands[i].value, V_ENUM_BPP_COMMAND[i][0]);
        CHECK_EQ_U(commands[i].column, 1u << column_of[i]);
    }
    CHECK_EQ_U(COUNT(reasons), COUNT(V_TABLE_4A));
    CHECK_EQ_U(COUNT(reasons), 18u);
    for (i = 0u; i < COUNT(reasons); i++) {
        CHECK_EQ_U(reasons[i].value, V_TABLE_4A[i][0]);
        for (k = 0u; k < 5u; k++) {
            CHECK_EQ_U((reasons[i].functions >> k) & 1u, V_TABLE_4A[i][1u + k]);
            ticks += V_TABLE_4A[i][1u + k];
        }
        /* Clause 2.5.6.1: 10 and 11 "MAY be treated by the SM-DP+ as temporary errors". */
        CHECK(reasons[i].temporary == (reasons[i].value == 10u || reasons[i].value == 11u));
        CHECK(urdos_es10_pir_temporary(reasons[i].value) == reasons[i].temporary);
    }
    /* The ticks on the page: 3 rows of five, 2 of four, 1 of three, 12 of one. */
    CHECK_EQ_U(ticks, 38u);
    for (command = 0u; command < 9u; command++) {
        for (reason = 0u; reason < 200u; reason++) {
            bool want = false;

            for (i = 0u; i < COUNT(V_TABLE_4A) && command < 6u; i++) {
                if (V_TABLE_4A[i][0] == reason) {
                    want = V_TABLE_4A[i][1u + column_of[command]] == 1u;
                }
            }
            /* SGP.22 v3.1 Table 4a: the six Enterprise reasons under Store Metadata (E3b), beside v2.7's rows. */
            want = want || (command < 6u && column_of[command] == 2u && reason >= 17u && reason <= 22u);
            /* A347: lprNotSupported(23) and unknownTlvInMetadata(26), Store Metadata alone (page 53). */
            want = want || (command < 6u && column_of[command] == 2u && (reason == 23u || reason == 26u));
            CHECK(urdos_es10_pir_authorised(command, reason) == want);
        }
    }
    CHECK(!urdos_es10_pir_authorised(0xFFFFFFFFu, 1u) && !urdos_es10_pir_authorised(0u, 0xFFFFFFFFu) && !urdos_es10_pir_authorised(0x100u, 0x101u));
    CHECK(!urdos_es10_pir_temporary(0u) && !urdos_es10_pir_temporary(16u) && !urdos_es10_pir_temporary(0x10Au));
    CHECK(URDOS_ES10_REASON_DATA_MISMATCH == 13 && URDOS_ES10_REASON_INSUFFICIENT_MINIMUM_SECURITY_LEVEL == 31 &&
          URDOS_ES10_REASON_SERVER_ADDRESS_ABSENT_IN_ALLOW_LIST == 32 && URDOS_ES10_REASON_UNKNOWN_ERROR == 127 &&
          URDOS_ES10_BPP_LOAD_PROFILE_ELEMENTS == 5 && URDOS_ES10_BPP_STORE_METADATA2 == 3);

    /* Table 4b: its eleven rows with a status and its last, "Other status codes except (0)". */
    CHECK_EQ_U(COUNT(V_TABLE_4B), 12u);
    for (i = 0u; i + 1u < COUNT(V_TABLE_4B); i++) {
        reason = 0u;
        CHECK(urdos_es10_pir_reason(V_TABLE_4B[i][0], &reason) && reason == V_TABLE_4B[i][1]);
        /* The row is in the table by its own status, not swept up by a range. */
        for (k = 0u; k < COUNT(statuses) && !(statuses[k].first == V_TABLE_4B[i][0] && statuses[k].last == V_TABLE_4B[i][0]); k++) {
        }
        CHECK(k < COUNT(statuses) && statuses[k].reason == V_TABLE_4B[i][1]);
    }
    CHECK_EQ_U(V_TABLE_4B[11][0], 0xFFFFFFFFu);
    CHECK_EQ_U(COUNT(statuses), 13u);
    for (status = 0u; status < 300u; status++) {
        bool row = false;
        uint32_t want = V_TABLE_4B[11][1];

        for (i = 0u; i + 1u < COUNT(V_TABLE_4B); i++) {
            if (V_TABLE_4B[i][0] == status) {
                row = true;
                want = V_TABLE_4B[i][1];
            }
        }
        reason = 0u;
        if (status == 0u) {
            CHECK(!urdos_es10_pir_reason(status, &reason) && !row);
        } else {
            CHECK(urdos_es10_pir_reason(status, &reason) && reason == want);
        }
    }
    reason = 0u;
    CHECK(urdos_es10_pir_reason(0xFFFFFFFFu, &reason) && reason == 12u);
    CHECK(urdos_es10_pir_reason(4u, &reason) && reason == 10u);
}

/* ---- EnableProfile, DisableProfile, DeleteProfile ---- */

static void test_state_requests(void)
{
    urdos_es10_state_request r;
    /* 'A0 0C 5A 0A' and the ICCID, as the first member of a request. */
#define BY_ICCID "A00C5A0A98881032547698103254"
    static const crafted cases[] = {
        { BY_ICCID "8101FF", URDOS_ES10_FINE },
        { BY_ICCID "810100", URDOS_ES10_FINE },
        /* A BOOLEAN of DER is '00' or 'FF', one octet. */
        { BY_ICCID "810101", URDOS_ES10_NOT_DER },
        { BY_ICCID "81017F", URDOS_ES10_NOT_DER },
        { BY_ICCID "8100", URDOS_ES10_NOT_DER },
        { BY_ICCID "8102FFFF", URDOS_ES10_NOT_DER },
        /* A member nobody names: passed over behind the last member, refused before one and in the first place. */
        { BY_ICCID "8101FF850100", URDOS_ES10_FINE },
        { BY_ICCID "8101FF85", URDOS_ES10_NOT_DER },
        { BY_ICCID "8101FF8502", URDOS_ES10_NOT_DER },
        { BY_ICCID "8101FFBF550330010085020000", URDOS_ES10_FINE },
        { BY_ICCID "8501008101FF", URDOS_ES10_NOT_TYPE },
        { "850100" BY_ICCID "8101FF", URDOS_ES10_NOT_TYPE },
        /* A member twice, the members in the other order, a member missing, no member. */
        { BY_ICCID "8101FF8101FF", URDOS_ES10_NOT_TYPE },
        { BY_ICCID "8101FF" BY_ICCID, URDOS_ES10_NOT_TYPE },
        { "8101FF" BY_ICCID, URDOS_ES10_NOT_TYPE },
        { BY_ICCID, URDOS_ES10_NOT_TYPE },
        { "8101FF", URDOS_ES10_NOT_TYPE },
        { "", URDOS_ES10_NOT_TYPE },
        /* The CHOICE: no alternative, two, one nobody names, the member's tag in its primitive form. */
        { "A0008101FF", URDOS_ES10_NOT_TYPE },
        { "A0185A0A988810325476981032545A0A988810325476981032548101FF", URDOS_ES10_NOT_TYPE },
        { "A0039501008101FF", URDOS_ES10_NOT_TYPE },
        { "800C5A0A988810325476981032548101FF", URDOS_ES10_NOT_TYPE },
        /* Iccid is SIZE(10), OctetTo16 is SIZE(1..16). */
        { "A00B5A099888103254769810328101FF", URDOS_ES10_NOT_TYPE },
        { "A00D5A0B98881032547698103254008101FF", URDOS_ES10_NOT_TYPE },
        { "A0024F008101FF", URDOS_ES10_NOT_TYPE },
        { "A0124F10A0000005591010FFFFFFFF89000010008101FF", URDOS_ES10_FINE },
        { "A0134F11A0000005591010FFFFFFFF8900001000008101FF", URDOS_ES10_NOT_TYPE },
        /* A length inside that claims more than its member holds; a length not in its shortest form; no definite length. */
        { "A00C5A0B988810325476981032548101FF", URDOS_ES10_NOT_DER },
        { "A00D5A0A988810325476981032548101FF", URDOS_ES10_NOT_DER },
        { BY_ICCID "8102FF", URDOS_ES10_NOT_DER },
        { "A0810C5A0A988810325476981032548101FF", URDOS_ES10_NOT_DER },
        { "A0805A0A9888103254769810325400008101FF", URDOS_ES10_NOT_DER },
    };
    static const crafted delete_cases[] = {
        { "5A0A98881032547698103254", URDOS_ES10_FINE },
        { "4F01A0", URDOS_ES10_FINE },
        { "", URDOS_ES10_NOT_TYPE },
        { "4F00", URDOS_ES10_NOT_TYPE },
        { "4F11A0000005591010FFFFFFFF890000100000", URDOS_ES10_NOT_TYPE },
        { "5A0998881032547698103254", URDOS_ES10_NOT_DER },
        { "5A09988810325476981032", URDOS_ES10_NOT_TYPE },
        /* Two alternatives; an alternative nobody names; a refreshFlag, which DeleteProfileRequest does not have. */
        { "5A0A988810325476981032545A0A98881032547698103254", URDOS_ES10_NOT_TYPE },
        { "950100", URDOS_ES10_NOT_TYPE },
        { "5A0A988810325476981032548101FF", URDOS_ES10_NOT_TYPE },
        { "A00C5A0A98881032547698103254", URDOS_ES10_NOT_TYPE },
    };

    CHECK_EQ_U(urdos_es10_enable_decode(V_ENABLE_REQ_ICCID_REFRESH, sizeof(V_ENABLE_REQ_ICCID_REFRESH), &r), URDOS_ES10_FINE);
    CHECK(r.by == URDOS_ES10_BY_ICCID && r.id_len == 10u && memcmp(r.id, ICCID, 10u) == 0 && r.refresh);
    CHECK(r.id == &V_ENABLE_REQ_ICCID_REFRESH[7]);
    CHECK_EQ_U(urdos_es10_enable_decode(V_ENABLE_REQ_AID, sizeof(V_ENABLE_REQ_AID), &r), URDOS_ES10_FINE);
    CHECK(r.by == URDOS_ES10_BY_AID && r.id_len == 16u && memcmp(r.id, AID, 16u) == 0 && !r.refresh);
    CHECK_EQ_U(urdos_es10_enable_decode(V_ENABLE_REQ_AID_1, sizeof(V_ENABLE_REQ_AID_1), &r), URDOS_ES10_FINE);
    CHECK(r.by == URDOS_ES10_BY_AID && r.id_len == 1u && r.id[0] == 0xA0u && r.refresh);
    CHECK_EQ_U(urdos_es10_disable_decode(V_DISABLE_REQ_ICCID, sizeof(V_DISABLE_REQ_ICCID), &r), URDOS_ES10_FINE);
    CHECK(r.by == URDOS_ES10_BY_ICCID && r.id_len == 10u && memcmp(r.id, ICCID, 10u) == 0 && !r.refresh);
    CHECK_EQ_U(urdos_es10_disable_decode(V_DISABLE_REQ_AID_REFRESH, sizeof(V_DISABLE_REQ_AID_REFRESH), &r), URDOS_ES10_FINE);
    CHECK(r.by == URDOS_ES10_BY_AID && r.id_len == 16u && memcmp(r.id, AID, 16u) == 0 && r.refresh);
    CHECK_EQ_U(urdos_es10_delete_decode(V_DELETE_REQ_ICCID, sizeof(V_DELETE_REQ_ICCID), &r), URDOS_ES10_FINE);
    CHECK(r.by == URDOS_ES10_BY_ICCID && r.id_len == 10u && memcmp(r.id, ICCID, 10u) == 0 && !r.refresh);
    CHECK_EQ_U(urdos_es10_delete_decode(V_DELETE_REQ_AID, sizeof(V_DELETE_REQ_AID), &r), URDOS_ES10_FINE);
    CHECK(r.by == URDOS_ES10_BY_AID && r.id_len == 16u && memcmp(r.id, AID, 16u) == 0);
    /* What the unmodified console sent. */
    CHECK_EQ_U(urdos_es10_enable_decode(V_TRACE_ENABLE, sizeof(V_TRACE_ENABLE), &r), URDOS_ES10_FINE);
    CHECK(r.by == URDOS_ES10_BY_ICCID && memcmp(r.id, TRACED_ICCID, 10u) == 0 && !r.refresh);
    CHECK_EQ_U(urdos_es10_disable_decode(V_TRACE_DISABLE, sizeof(V_TRACE_DISABLE), &r), URDOS_ES10_FINE);
    CHECK(r.by == URDOS_ES10_BY_ICCID && memcmp(r.id, TRACED_ICCID, 10u) == 0 && !r.refresh);
    CHECK_EQ_U(urdos_es10_delete_decode(V_TRACE_DELETE, sizeof(V_TRACE_DELETE), &r), URDOS_ES10_FINE);
    CHECK(r.by == URDOS_ES10_BY_ICCID && memcmp(r.id, TRACED_ICCID, 10u) == 0);
    /* Each request is its own type: the tag of another function is not it. */
    CHECK_EQ_U(urdos_es10_disable_decode(V_ENABLE_REQ_AID, sizeof(V_ENABLE_REQ_AID), &r), URDOS_ES10_NOT_TYPE);
    CHECK_EQ_U(urdos_es10_enable_decode(V_DISABLE_REQ_ICCID, sizeof(V_DISABLE_REQ_ICCID), &r), URDOS_ES10_NOT_TYPE);
    CHECK_EQ_U(urdos_es10_enable_decode(V_DELETE_REQ_ICCID, sizeof(V_DELETE_REQ_ICCID), &r), URDOS_ES10_NOT_TYPE);
    CHECK_EQ_U(urdos_es10_delete_decode(V_ENABLE_REQ_AID, sizeof(V_ENABLE_REQ_AID), &r), URDOS_ES10_NOT_TYPE);

    torture(d_enable, V_ENABLE_REQ_ICCID_REFRESH, sizeof(V_ENABLE_REQ_ICCID_REFRESH), URDOS_ES10_FINE);
    torture(d_enable, V_ENABLE_REQ_AID, sizeof(V_ENABLE_REQ_AID), URDOS_ES10_FINE);
    torture(d_enable, V_ENABLE_REQ_AID_1, sizeof(V_ENABLE_REQ_AID_1), URDOS_ES10_FINE);
    torture(d_disable, V_DISABLE_REQ_ICCID, sizeof(V_DISABLE_REQ_ICCID), URDOS_ES10_FINE);
    torture(d_disable, V_DISABLE_REQ_AID_REFRESH, sizeof(V_DISABLE_REQ_AID_REFRESH), URDOS_ES10_FINE);
    torture(d_delete, V_DELETE_REQ_ICCID, sizeof(V_DELETE_REQ_ICCID), URDOS_ES10_FINE);
    torture(d_delete, V_DELETE_REQ_AID, sizeof(V_DELETE_REQ_AID), URDOS_ES10_FINE);
    run_crafted(d_enable, 0x31u, cases, COUNT(cases));
    run_crafted(d_disable, 0x32u, cases, COUNT(cases));
    run_crafted(d_delete, 0x33u, delete_cases, COUNT(delete_cases));
#undef BY_ICCID
}

/* ---- SetNickname ---- */

static void test_nickname(void)
{
    urdos_es10_nickname_request r;
#define FOR "5A0A98881032547698103254"
    static const crafted cases[] = {
        { FOR "9000", URDOS_ES10_FINE },
        { FOR "900141", URDOS_ES10_FINE },
        /* RFC 3629 clause 4: the shortest and the longest of each length, and what is on the other side of each. */
        { FOR "9002C280", URDOS_ES10_FINE },
        { FOR "9002DFBF", URDOS_ES10_FINE },
        { FOR "9003E0A080", URDOS_ES10_FINE },
        { FOR "9003ED9FBF", URDOS_ES10_FINE },
        { FOR "9003EE8080", URDOS_ES10_FINE },
        { FOR "9003EFBFBF", URDOS_ES10_FINE },
        { FOR "9004F0908080", URDOS_ES10_FINE },
        { FOR "9004F48FBFBF", URDOS_ES10_FINE },
        { FOR "900180", URDOS_ES10_NOT_TYPE },
        { FOR "9001BF", URDOS_ES10_NOT_TYPE },
        { FOR "9002C080", URDOS_ES10_NOT_TYPE },
        { FOR "9002C1BF", URDOS_ES10_NOT_TYPE },
        { FOR "9002C27F", URDOS_ES10_NOT_TYPE },
        { FOR "9002C2C0", URDOS_ES10_NOT_TYPE },
        { FOR "9003E09F80", URDOS_ES10_NOT_TYPE },
        { FOR "9003EDA080", URDOS_ES10_NOT_TYPE },
        { FOR "9003E1807F", URDOS_ES10_NOT_TYPE },
        { FOR "9003E180C0", URDOS_ES10_NOT_TYPE },
        { FOR "9004F08F8080", URDOS_ES10_NOT_TYPE },
        { FOR "9004F4908080", URDOS_ES10_NOT_TYPE },
        { FOR "9004F5808080", URDOS_ES10_NOT_TYPE },
        { FOR "9001FF", URDOS_ES10_NOT_TYPE },
        /* A character cut at the end of the string. */
        { FOR "9001C2", URDOS_ES10_NOT_TYPE },
        { FOR "9002E282", URDOS_ES10_NOT_TYPE },
        { FOR "9003F09F98", URDOS_ES10_NOT_TYPE },
        /* The members: one missing, the other order, twice, one nobody names behind and between, the ICCID of nine octets. */
        { FOR, URDOS_ES10_NOT_TYPE },
        { "900141", URDOS_ES10_NOT_TYPE },
        { "900141" FOR, URDOS_ES10_NOT_TYPE },
        { FOR "900141900141", URDOS_ES10_NOT_TYPE },
        { FOR "900141850100", URDOS_ES10_FINE },
        { FOR "90014185", URDOS_ES10_NOT_DER },
        { FOR "850100900141", URDOS_ES10_NOT_TYPE },
        { "5A09988810325476981032900141", URDOS_ES10_NOT_TYPE },
        { "", URDOS_ES10_NOT_TYPE },
        { FOR "900241", URDOS_ES10_NOT_DER },
    };
    uint32_t i;

    CHECK_EQ_U(urdos_es10_nickname_decode(V_NICKNAME_REQ, sizeof(V_NICKNAME_REQ), &r), URDOS_ES10_FINE);
    CHECK(memcmp(r.iccid, ICCID, 10u) == 0 && r.nickname_len == 4u && memcmp(r.nickname, "Work", 4u) == 0);
    CHECK_EQ_U(urdos_es10_nickname_decode(V_NICKNAME_REQ_EMPTY, sizeof(V_NICKNAME_REQ_EMPTY), &r), URDOS_ES10_FINE);
    CHECK(memcmp(r.iccid, ICCID, 10u) == 0 && r.nickname_len == 0u);
    /* The largest value of the type: 64 characters of four octets (U+1F600 is 'F0 9F 98 80'). */
    CHECK_EQ_U(urdos_es10_nickname_decode(V_NICKNAME_REQ_64, sizeof(V_NICKNAME_REQ_64), &r), URDOS_ES10_FINE);
    CHECK_EQ_U(r.nickname_len, 256u);
    /* 'BF29 82 0110', the ICCID's 12 octets, '90 82 0100' and the 256: a request that takes two STORE DATA blocks. */
    CHECK_EQ_U(sizeof(V_NICKNAME_REQ_64), 277u);
    for (i = 0u; i < 256u; i += 4u) {
        CHECK(memcmp(&r.nickname[i], "\xF0\x9F\x98\x80", 4u) == 0);
    }
    CHECK_EQ_U(urdos_es10_nickname_decode(V_NICKNAME_REQ_MIXED, sizeof(V_NICKNAME_REQ_MIXED), &r), URDOS_ES10_FINE);
    CHECK(r.nickname_len == 10u && memcmp(r.nickname, "a\xC3\xA9\xE2\x82\xAC\xF0\x90\x8D\x88", 10u) == 0);
    torture(d_nickname, V_NICKNAME_REQ, sizeof(V_NICKNAME_REQ), URDOS_ES10_FINE);
    torture(d_nickname, V_NICKNAME_REQ_EMPTY, sizeof(V_NICKNAME_REQ_EMPTY), URDOS_ES10_FINE);
    torture(d_nickname, V_NICKNAME_REQ_64, sizeof(V_NICKNAME_REQ_64), URDOS_ES10_FINE);
    torture(d_nickname, V_NICKNAME_REQ_MIXED, sizeof(V_NICKNAME_REQ_MIXED), URDOS_ES10_FINE);
    run_crafted(d_nickname, 0x29u, cases, COUNT(cases));
    /* SIZE(0..64) counts characters: 64 of one octet and 64 of two are values of the type, 65 of either are not. */
    {
        uint8_t request[160];
        unsigned characters;

        for (characters = 63u; characters <= 66u; characters++) {
            memcpy(request, "\xBF\x29\x00\x5A\x0A", 5u);
            memcpy(&request[5], ICCID, 10u);
            request[15] = 0x90u;
            request[16] = (uint8_t)characters;
            memset(&request[17], 'a', characters);
            request[2] = (uint8_t)(14u + characters);
            CHECK_EQ_U(d_nickname(request, 17u + characters), (characters <= 64u) ? URDOS_ES10_FINE : URDOS_ES10_NOT_TYPE);
            if (characters < 64u) {
                continue;
            }
            request[2] = 0x81u;
            request[3] = (uint8_t)(15u + 2u * characters);
            request[4] = 0x5Au;
            request[5] = 0x0Au;
            memcpy(&request[6], ICCID, 10u);
            request[16] = 0x90u;
            request[17] = 0x81u;
            request[18] = (uint8_t)(2u * characters);
            for (i = 0u; i < characters; i++) {
                request[19u + 2u * i] = 0xC3u;
                request[20u + 2u * i] = 0xA9u;
            }
            CHECK_EQ_U(d_nickname(request, 19u + 2u * characters), (characters <= 64u) ? URDOS_ES10_FINE : URDOS_ES10_NOT_TYPE);
        }
    }
#undef FOR
}

/* ---- NotificationMetadata ---- */

static void test_notification_metadata(void)
{
    urdos_der_out out;
    urdos_es10_notification n;
    urdos_es10_notification back;
    size_t i;
    static const crafted cases[] = {
        { "80010581020780" "0C0161", URDOS_ES10_FINE },
        { "80010581020780" "0C00", URDOS_ES10_FINE },
        { "80010581020780" "0C0161" "5A0A98881032547698103254", URDOS_ES10_FINE },
        { "80010581020780" "0C0161" "5A0A98881032547698103254" "850100", URDOS_ES10_FINE },
        { "80010581020780" "0C0161" "5A0A98881032547698103254" "8501", URDOS_ES10_NOT_DER },
        { "80010581020780" "0C0161" "850100" "5A0A98881032547698103254", URDOS_ES10_NOT_TYPE },
        { "80010581020780" "0C0161" "5A09988810325476981032", URDOS_ES10_NOT_TYPE },
        { "80010581020780" "0C0180", URDOS_ES10_NOT_TYPE },
        { "80010581020780", URDOS_ES10_NOT_TYPE },
        { "800105" "0C0161", URDOS_ES10_NOT_TYPE },
        { "81020780" "0C0161", URDOS_ES10_NOT_TYPE },
        { "81020780" "800105" "0C0161", URDOS_ES10_NOT_TYPE },
        { "", URDOS_ES10_NOT_TYPE },
        /* INTEGER: none, with a zero octet too many, with 'FF' too many; the largest; one beyond. */
        { "8000" "81020780" "0C0161", URDOS_ES10_NOT_DER },
        { "80020005" "81020780" "0C0161", URDOS_ES10_NOT_DER },
        { "8002FF80" "81020780" "0C0161", URDOS_ES10_NOT_DER },
        { "800500FFFFFFFF" "81020780" "0C0161", URDOS_ES10_FINE },
        { "80050100000000" "81020780" "0C0161", URDOS_ES10_NOT_TYPE },
        { "800180" "81020780" "0C0161", URDOS_ES10_NOT_TYPE },
        /* BIT STRING: none; eight unused bits; an unused bit set; a trailing zero bit kept; the empty string with a count. */
        { "800105" "8100" "0C0161", URDOS_ES10_NOT_DER },
        { "800105" "81020880" "0C0161", URDOS_ES10_NOT_DER },
        { "800105" "810207C0" "0C0161", URDOS_ES10_NOT_DER },
        { "800105" "81020680" "0C0161", URDOS_ES10_NOT_DER },
        { "800105" "81020080" "0C0161", URDOS_ES10_NOT_DER },
        { "800105" "810107" "0C0161", URDOS_ES10_NOT_DER },
        { "800105" "8103070000" "0C0161", URDOS_ES10_NOT_DER },
        { "800105" "81020410" "0C0161", URDOS_ES10_FINE },
    };

    /* Encoded from fields to the module's octets, and read back. */
    for (i = 0u; i < COUNT(V_METADATA); i++) {
        memset(&n, 0, sizeof(n));
        n.seq = V_METADATA[i].a;
        n.event = (uint8_t)V_METADATA[i].b;
        n.iccid = (V_METADATA[i].c != 0u) ? ICCID : NULL;
        n.address = (const uint8_t *)ADDRESS;
        n.address_len = sizeof(ADDRESS) - 1u;
        begin(&out);
        urdos_es10_notification_metadata(&out, &n);
        CHECK(is(&out, V_METADATA[i].data, V_METADATA[i].len));
        CHECK_EQ_U(urdos_es10_notification_metadata_decode(V_METADATA[i].data, V_METADATA[i].len, &back), URDOS_ES10_FINE);
        CHECK(back.seq == n.seq && back.event == n.event && (back.iccid != NULL) == (n.iccid != NULL));
        CHECK(back.address_len == n.address_len && memcmp(back.address, ADDRESS, n.address_len) == 0);
        CHECK(back.iccid == NULL || memcmp(back.iccid, ICCID, 10u) == 0);
        torture(d_metadata, V_METADATA[i].data, V_METADATA[i].len, URDOS_ES10_FINE);
    }
    /* Every event has a vector: install, enable, disable, delete as '07 80', '06 40', '05 20', '04 10'. */
    CHECK(V_METADATA[0].b == URDOS_ES10_EVENT_INSTALL && V_METADATA[1].b == URDOS_ES10_EVENT_ENABLE &&
          V_METADATA[2].b == URDOS_ES10_EVENT_DISABLE && V_METADATA[3].b == URDOS_ES10_EVENT_DELETE && URDOS_ES10_EVENT_COUNT == 4);
    /* What the card never stored: two events, none, one nobody names, a sequence number outside 32 bits. */
    CHECK_EQ_U(d_metadata(V_METADATA_BAD_TWO_EVENTS, sizeof(V_METADATA_BAD_TWO_EVENTS)), URDOS_ES10_NOT_TYPE);
    CHECK_EQ_U(d_metadata(V_METADATA_BAD_NO_EVENT, sizeof(V_METADATA_BAD_NO_EVENT)), URDOS_ES10_NOT_TYPE);
    CHECK_EQ_U(d_metadata(V_METADATA_BAD_EVENT_4, sizeof(V_METADATA_BAD_EVENT_4)), URDOS_ES10_NOT_TYPE);
    CHECK_EQ_U(d_metadata(V_METADATA_BAD_SEQ_2_32, sizeof(V_METADATA_BAD_SEQ_2_32)), URDOS_ES10_NOT_TYPE);
    CHECK_EQ_U(d_metadata(V_METADATA_BAD_SEQ_NEGATIVE, sizeof(V_METADATA_BAD_SEQ_NEGATIVE)), URDOS_ES10_NOT_TYPE);
    run_crafted(d_metadata, 0x2Fu, cases, COUNT(cases));

    /* The encoder: an event nobody names, an address that is not UTF-8, an address from nowhere, no address. */
    memset(&n, 0, sizeof(n));
    n.seq = 5u;
    n.address = (const uint8_t *)ADDRESS;
    n.address_len = sizeof(ADDRESS) - 1u;
    n.event = URDOS_ES10_EVENT_COUNT;
    begin(&out);
    urdos_es10_notification_metadata(&out, &n);
    CHECK(refused(&out));
    n.event = 0xFFu;
    begin(&out);
    urdos_es10_notification_metadata(&out, &n);
    CHECK(refused(&out));
    n.event = URDOS_ES10_EVENT_INSTALL;
    n.address = (const uint8_t *)"\xC0\x80";
    n.address_len = 2u;
    begin(&out);
    urdos_es10_notification_metadata(&out, &n);
    CHECK(refused(&out));
    n.address = NULL;
    n.address_len = 1u;
    begin(&out);
    urdos_es10_notification_metadata(&out, &n);
    CHECK(refused(&out));
    n.address_len = 0u;
    begin(&out);
    urdos_es10_notification_metadata(&out, &n);
    CHECK(is(&out, (const uint8_t *)"\xBF\x2F\x09\x80\x01\x05\x81\x02\x07\x80\x0C\x00", 12u));
}

static void pir_base(urdos_es10_pir *pir, bool with_iccid);

/* ---- ListNotification, RetrieveNotificationsList, RemoveNotificationFromList ---- */

/*
 * What every "written through" call is given besides a stored value: nothing, one octet, a cut header, a cut value, a
 * length that claims too much, more than one value.
 */
typedef void adder(urdos_der_out *out, const uint8_t *data, size_t len);

static void torture_stored(adder *add, const uint8_t *vector, size_t len)
{
    urdos_der_out out;
    size_t cut;
    bool all = true;

    begin(&out);
    add(&out, vector, len);
    CHECK(!refused(&out));
    begin(&out);
    add(&out, NULL, 0u);
    CHECK(refused(&out));
    begin(&out);
    add(&out, vector, 0u);
    CHECK(refused(&out));
    begin(&out);
    add(&out, NULL, len);
    CHECK(refused(&out));
    for (cut = 1u; cut < len; cut++) {
        begin(&out);
        add(&out, vector, cut);
        all = all && refused(&out);
    }
    CHECK(all);
    memcpy(scratch, vector, len);
    scratch[len] = 0x00u;
    begin(&out);
    add(&out, scratch, len + 1u);
    CHECK(refused(&out));
    /* The tag of something else: an OCTET STRING with the same content. */
    memcpy(scratch, vector, len);
    scratch[0] = 0x04u;
    begin(&out);
    add(&out, scratch, len);
    CHECK(refused(&out));
    /* What lies in the output's own buffer cannot be copied into it. */
    begin(&out);
    memcpy(&room[1], vector, len);
    add(&out, &room[1], len);
    CHECK(refused(&out));
    begin(&out);
    memcpy(&room[1u + ROOM - len], vector, len);
    add(&out, &room[1u + ROOM - len], len);
    CHECK(refused(&out));
}

static void test_notification_lists(void)
{
    urdos_der_out out;
    urdos_es10_list_request list;
    urdos_es10_retrieve_request retrieve;
    urdos_es10_remove_request remove_request;
    size_t mark;
    static const crafted list_cases[] = {
        { "", URDOS_ES10_FINE },
        { "81020780", URDOS_ES10_FINE },
        { "810100", URDOS_ES10_FINE },
        { "81020780850100", URDOS_ES10_FINE },
        { "8102078085", URDOS_ES10_NOT_DER },
        { "85010081020780", URDOS_ES10_NOT_TYPE },
        { "8102078081020780", URDOS_ES10_NOT_TYPE },
        { "80020780", URDOS_ES10_FINE }, /* [0] is no member of the type: passed over behind its members */
        { "8100", URDOS_ES10_NOT_DER },
        { "810200FF", URDOS_ES10_FINE },
        { "810207FF", URDOS_ES10_NOT_DER },
        { "81020100", URDOS_ES10_NOT_DER },
        { "81050080000001", URDOS_ES10_FINE },
        { "810500FFFFFFFF", URDOS_ES10_FINE },
        { "810600FFFFFFFF01", URDOS_ES10_NOT_TYPE }, /* more than 32 bits */
        /* The member's tag in its constructed form: member [1] in a form the type does not have, refused and not read as no filter. */
        { "A1040302" "0780", URDOS_ES10_NOT_TYPE },
    };
    static const crafted retrieve_cases[] = {
        { "", URDOS_ES10_FINE },
        { "A003800104", URDOS_ES10_FINE },
        { "A00481020780", URDOS_ES10_FINE },
        { "A0028200", URDOS_ES10_FINE },
        { "A003820100", URDOS_ES10_NOT_DER }, /* a NULL has no content */
        { "A0028300", URDOS_ES10_NOT_TYPE },  /* an alternative nobody names */
        { "A000", URDOS_ES10_NOT_TYPE },
        { "A006800104800105", URDOS_ES10_NOT_TYPE },
        { "A003800104A003800104", URDOS_ES10_NOT_TYPE },
        { "A003800104850100", URDOS_ES10_FINE },
        { "A00380010485", URDOS_ES10_NOT_DER },
        { "850100A003800104", URDOS_ES10_NOT_TYPE },
        /* The alternative without its [0]: member [0] in a form the type does not have, refused. */
        { "800104", URDOS_ES10_NOT_TYPE },
        { "A0028000", URDOS_ES10_NOT_DER },
        { "A00480020004", URDOS_ES10_NOT_DER },
        { "A004800104", URDOS_ES10_NOT_DER },
        { "A0038102" "07", URDOS_ES10_NOT_DER },
    };
    static const crafted remove_cases[] = {
        { "800103", URDOS_ES10_FINE },
        { "800103850100", URDOS_ES10_FINE },
        { "8001038501", URDOS_ES10_NOT_DER },
        { "850100800103", URDOS_ES10_NOT_TYPE },
        { "800103800103", URDOS_ES10_NOT_TYPE },
        { "", URDOS_ES10_NOT_TYPE },
        { "810103", URDOS_ES10_NOT_TYPE },
        { "8000", URDOS_ES10_NOT_DER },
        { "80020003", URDOS_ES10_NOT_DER },
        { "8002FFFF", URDOS_ES10_NOT_DER },
        { "8001FF", URDOS_ES10_RESULT },
        { "80050100000000", URDOS_ES10_RESULT },
        { "800500FFFFFFFF", URDOS_ES10_FINE },
    };

    /* ListNotification: the filter absent, and as a mask of its named bits. */
    CHECK_EQ_U(urdos_es10_list_decode(V_LIST_REQ_ALL, sizeof(V_LIST_REQ_ALL), &list), URDOS_ES10_FINE);
    CHECK(!list.filtered && list.events == 0u);
    CHECK_EQ_U(urdos_es10_list_decode(V_LIST_REQ_INSTALL, sizeof(V_LIST_REQ_INSTALL), &list), URDOS_ES10_FINE);
    CHECK(list.filtered && list.events == URDOS_ES10_BIT(URDOS_ES10_EVENT_INSTALL));
    CHECK_EQ_U(urdos_es10_list_decode(V_LIST_REQ_ENABLE_DELETE, sizeof(V_LIST_REQ_ENABLE_DELETE), &list), URDOS_ES10_FINE);
    CHECK(list.filtered && list.events == (URDOS_ES10_BIT(URDOS_ES10_EVENT_ENABLE) | URDOS_ES10_BIT(URDOS_ES10_EVENT_DELETE)));
    CHECK_EQ_U(urdos_es10_list_decode(V_LIST_REQ_EVERY, sizeof(V_LIST_REQ_EVERY), &list), URDOS_ES10_FINE);
    CHECK(list.filtered && list.events == 0xFu);
    /* "indicates no event (all bits set to 0)": the filter is there and names nothing. */
    CHECK_EQ_U(urdos_es10_list_decode(V_LIST_REQ_NO_EVENT, sizeof(V_LIST_REQ_NO_EVENT), &list), URDOS_ES10_FINE);
    CHECK(list.filtered && list.events == 0u);
    CHECK_EQ_U(urdos_es10_list_decode(V_LIST_REQ_BIT_9, sizeof(V_LIST_REQ_BIT_9), &list), URDOS_ES10_FINE);
    CHECK(list.filtered && list.events == (URDOS_ES10_BIT(URDOS_ES10_EVENT_DISABLE) | URDOS_ES10_BIT(9u)));
    torture(d_list, V_LIST_REQ_ALL, sizeof(V_LIST_REQ_ALL), URDOS_ES10_FINE);
    torture(d_list, V_LIST_REQ_INSTALL, sizeof(V_LIST_REQ_INSTALL), URDOS_ES10_FINE);
    torture(d_list, V_LIST_REQ_ENABLE_DELETE, sizeof(V_LIST_REQ_ENABLE_DELETE), URDOS_ES10_FINE);
    torture(d_list, V_LIST_REQ_EVERY, sizeof(V_LIST_REQ_EVERY), URDOS_ES10_FINE);
    torture(d_list, V_LIST_REQ_NO_EVENT, sizeof(V_LIST_REQ_NO_EVENT), URDOS_ES10_FINE);
    torture(d_list, V_LIST_REQ_BIT_9, sizeof(V_LIST_REQ_BIT_9), URDOS_ES10_FINE);
    run_crafted(d_list, 0x28u, list_cases, COUNT(list_cases));
    CHECK_EQ_U(urdos_es10_list_decode(V_RETRIEVE_REQ_ALL, sizeof(V_RETRIEVE_REQ_ALL), &list), URDOS_ES10_NOT_TYPE);

    /* The list, one stored NotificationMetadata at a time; the last added comes first. */
    begin(&out);
    mark = urdos_der_out_mark(&out);
    urdos_es10_list_end(&out, mark);
    CHECK(IS(&out, V_LIST_RSP_EMPTY));
    begin(&out);
    mark = urdos_der_out_mark(&out);
    urdos_es10_list_add(&out, V_METADATA_300_3_0, sizeof(V_METADATA_300_3_0));
    urdos_es10_list_add(&out, V_METADATA_127_1_1, sizeof(V_METADATA_127_1_1));
    urdos_es10_list_end(&out, mark);
    CHECK(IS(&out, V_LIST_RSP_TWO));
    torture_stored(urdos_es10_list_add, V_METADATA_127_1_1, sizeof(V_METADATA_127_1_1));
    /*
     * A list behind which something was written already (a response inside another value): it is closed at the mark
     * taken before its first entry, and what was there stays behind it.
     */
    begin(&out);
    urdos_der_out_value(&out, URDOS_DER_TAG(URDOS_DER_CONTEXT, 5u), (const uint8_t *)"\x07", 1u);
    mark = urdos_der_out_mark(&out);
    urdos_es10_list_add(&out, V_METADATA_300_3_0, sizeof(V_METADATA_300_3_0));
    urdos_es10_list_add(&out, V_METADATA_127_1_1, sizeof(V_METADATA_127_1_1));
    urdos_es10_list_end(&out, mark);
    memcpy(scratch, V_LIST_RSP_TWO, sizeof(V_LIST_RSP_TWO));
    memcpy(&scratch[sizeof(V_LIST_RSP_TWO)], "\x85\x01\x07", 3u);
    CHECK(is(&out, scratch, sizeof(V_LIST_RSP_TWO) + 3u));
    begin(&out);
    urdos_der_out_value(&out, URDOS_DER_TAG(URDOS_DER_CONTEXT, 5u), (const uint8_t *)"\x07", 1u);
    mark = urdos_der_out_mark(&out);
    urdos_es10_retrieve_add(&out, V_OTHER_SIGNED, sizeof(V_OTHER_SIGNED));
    urdos_es10_retrieve_add(&out, V_PIR_SUCCESS, sizeof(V_PIR_SUCCESS));
    urdos_es10_retrieve_end(&out, mark);
    memcpy(scratch, V_RETRIEVE_RSP_TWO, sizeof(V_RETRIEVE_RSP_TWO));
    memcpy(&scratch[sizeof(V_RETRIEVE_RSP_TWO)], "\x85\x01\x07", 3u);
    CHECK(is(&out, scratch, sizeof(V_RETRIEVE_RSP_TWO) + 3u));
    begin(&out);
    urdos_der_out_value(&out, URDOS_DER_TAG(URDOS_DER_CONTEXT, 5u), (const uint8_t *)"\x07", 1u);
    mark = urdos_der_out_mark(&out);
    urdos_es10_retrieve_add_package_result(&out, V_PACKAGE_RESULT_2, sizeof(V_PACKAGE_RESULT_2));
    urdos_es10_retrieve_add_package_result(&out, V_PACKAGE_RESULT, sizeof(V_PACKAGE_RESULT));
    urdos_es10_retrieve_end_package_results(&out, mark);
    memcpy(scratch, V_RETRIEVE_RSP_PACKAGE_RESULTS, sizeof(V_RETRIEVE_RSP_PACKAGE_RESULTS));
    memcpy(&scratch[sizeof(V_RETRIEVE_RSP_PACKAGE_RESULTS)], "\x85\x01\x07", 3u);
    CHECK(is(&out, scratch, sizeof(V_RETRIEVE_RSP_PACKAGE_RESULTS) + 3u));
    /* An OtherSignedNotification, the signed octets of a result and its wrapper, each before what is there. */
    begin(&out);
    urdos_der_out_value(&out, URDOS_DER_TAG(URDOS_DER_CONTEXT, 5u), (const uint8_t *)"\x07", 1u);
    urdos_es10_retrieve_add_signed(&out, V_METADATA_127_1_1, sizeof(V_METADATA_127_1_1), SIGNATURE, sizeof(SIGNATURE), V_CERT_EUICC,
                                   sizeof(V_CERT_EUICC), V_CERT_EUM, sizeof(V_CERT_EUM));
    memcpy(scratch, V_OTHER_SIGNED, sizeof(V_OTHER_SIGNED));
    memcpy(&scratch[sizeof(V_OTHER_SIGNED)], "\x85\x01\x07", 3u);
    CHECK(is(&out, scratch, sizeof(V_OTHER_SIGNED) + 3u));
    begin(&out);
    urdos_der_out_value(&out, URDOS_DER_TAG(URDOS_DER_CONTEXT, 5u), (const uint8_t *)"\x07", 1u);
    urdos_es10_pir_signed(&out, V_PIR_DATA_SUCCESS, sizeof(V_PIR_DATA_SUCCESS), SIGNATURE, sizeof(SIGNATURE));
    memcpy(scratch, V_PIR_SUCCESS, sizeof(V_PIR_SUCCESS));
    memcpy(&scratch[sizeof(V_PIR_SUCCESS)], "\x85\x01\x07", 3u);
    CHECK(is(&out, scratch, sizeof(V_PIR_SUCCESS) + 3u));
    {
        urdos_es10_pir pir;

        pir_base(&pir, true);
        pir.success = true;
        pir.aid = AID;
        pir.aid_len = sizeof(AID);
        pir.sima_response = SIMA_OK;
        pir.sima_response_len = sizeof(SIMA_OK);
        begin(&out);
        urdos_der_out_value(&out, URDOS_DER_TAG(URDOS_DER_CONTEXT, 5u), (const uint8_t *)"\x07", 1u);
        urdos_es10_pir_data(&out, &pir);
        memcpy(scratch, V_PIR_DATA_SUCCESS, sizeof(V_PIR_DATA_SUCCESS));
        memcpy(&scratch[sizeof(V_PIR_DATA_SUCCESS)], "\x85\x01\x07", 3u);
        CHECK(is(&out, scratch, sizeof(V_PIR_DATA_SUCCESS) + 3u));
    }
    /* The same for the profiles, a result and an error: each is written before what is there, and leaves it. */
    begin(&out);
    urdos_der_out_value(&out, URDOS_DER_TAG(URDOS_DER_CONTEXT, 5u), (const uint8_t *)"\x07", 1u);
    mark = urdos_der_out_mark(&out);
    urdos_es10_profiles_end(&out, mark);
    urdos_es10_enable_response(&out, URDOS_ES10_ENABLE_OK);
    urdos_es10_retrieve_error(&out, URDOS_ES10_NOTIFICATIONS_UNDEFINED_ERROR);
    CHECK(is(&out, (const uint8_t *)"\xBF\x2B\x03\x81\x01\x7F" "\xBF\x31\x03\x80\x01\x00" "\xBF\x2D\x02\xA0\x00" "\x85\x01\x07", 20u));
    begin(&out);
    urdos_es10_list_add(&out, V_PIR_SUCCESS, sizeof(V_PIR_SUCCESS));
    CHECK(refused(&out));

    /* RetrieveNotificationsList of both documents. */
    CHECK_EQ_U(urdos_es10_retrieve_decode(V_RETRIEVE_REQ_ALL, sizeof(V_RETRIEVE_REQ_ALL), &retrieve), URDOS_ES10_FINE);
    CHECK(retrieve.by == URDOS_ES10_RETRIEVE_ALL);
    CHECK_EQ_U(urdos_es10_retrieve_decode(V_RETRIEVE_REQ_SEQ, sizeof(V_RETRIEVE_REQ_SEQ), &retrieve), URDOS_ES10_FINE);
    CHECK(retrieve.by == URDOS_ES10_RETRIEVE_SEQ && retrieve.seq_held && retrieve.seq == 4u);
    CHECK_EQ_U(urdos_es10_retrieve_decode(V_RETRIEVE_REQ_SEQ_MAX, sizeof(V_RETRIEVE_REQ_SEQ_MAX), &retrieve), URDOS_ES10_FINE);
    CHECK(retrieve.by == URDOS_ES10_RETRIEVE_SEQ && retrieve.seq_held && retrieve.seq == 0xFFFFFFFFu);
    /* An INTEGER the counter never reaches is a request all the same: for a record that is not there. */
    CHECK_EQ_U(urdos_es10_retrieve_decode(V_RETRIEVE_REQ_SEQ_2_32, sizeof(V_RETRIEVE_REQ_SEQ_2_32), &retrieve), URDOS_ES10_FINE);
    CHECK(retrieve.by == URDOS_ES10_RETRIEVE_SEQ && !retrieve.seq_held);
    CHECK_EQ_U(urdos_es10_retrieve_decode(V_RETRIEVE_REQ_SEQ_NEGATIVE, sizeof(V_RETRIEVE_REQ_SEQ_NEGATIVE), &retrieve), URDOS_ES10_FINE);
    CHECK(retrieve.by == URDOS_ES10_RETRIEVE_SEQ && !retrieve.seq_held);
    CHECK_EQ_U(urdos_es10_retrieve_decode(V_RETRIEVE_REQ_EVENTS, sizeof(V_RETRIEVE_REQ_EVENTS), &retrieve), URDOS_ES10_FINE);
    CHECK(retrieve.by == URDOS_ES10_RETRIEVE_EVENTS &&
          retrieve.events == (URDOS_ES10_BIT(URDOS_ES10_EVENT_INSTALL) | URDOS_ES10_BIT(URDOS_ES10_EVENT_DISABLE)));
    CHECK_EQ_U(urdos_es10_retrieve_decode(V_RETRIEVE_REQ_PACKAGE_RESULTS, sizeof(V_RETRIEVE_REQ_PACKAGE_RESULTS), &retrieve), URDOS_ES10_FINE);
    CHECK(retrieve.by == URDOS_ES10_RETRIEVE_PACKAGE_RESULTS);
    torture(d_retrieve, V_RETRIEVE_REQ_ALL, sizeof(V_RETRIEVE_REQ_ALL), URDOS_ES10_FINE);
    torture(d_retrieve, V_RETRIEVE_REQ_SEQ, sizeof(V_RETRIEVE_REQ_SEQ), URDOS_ES10_FINE);
    torture(d_retrieve, V_RETRIEVE_REQ_SEQ_MAX, sizeof(V_RETRIEVE_REQ_SEQ_MAX), URDOS_ES10_FINE);
    torture(d_retrieve, V_RETRIEVE_REQ_SEQ_2_32, sizeof(V_RETRIEVE_REQ_SEQ_2_32), URDOS_ES10_FINE);
    torture(d_retrieve, V_RETRIEVE_REQ_SEQ_NEGATIVE, sizeof(V_RETRIEVE_REQ_SEQ_NEGATIVE), URDOS_ES10_FINE);
    torture(d_retrieve, V_RETRIEVE_REQ_EVENTS, sizeof(V_RETRIEVE_REQ_EVENTS), URDOS_ES10_FINE);
    torture(d_retrieve, V_RETRIEVE_REQ_PACKAGE_RESULTS, sizeof(V_RETRIEVE_REQ_PACKAGE_RESULTS), URDOS_ES10_FINE);
    run_crafted(d_retrieve, 0x2Bu, retrieve_cases, COUNT(retrieve_cases));

    begin(&out);
    mark = urdos_der_out_mark(&out);
    urdos_es10_retrieve_end(&out, mark);
    CHECK(IS(&out, V_RETRIEVE_RSP_EMPTY));
    /* An OtherSignedNotification put together from the stored metadata, the signature and the two certificates. */
    begin(&out);
    urdos_es10_retrieve_add_signed(&out, V_METADATA_127_1_1, sizeof(V_METADATA_127_1_1), SIGNATURE, sizeof(SIGNATURE), V_CERT_EUICC,
                                   sizeof(V_CERT_EUICC), V_CERT_EUM, sizeof(V_CERT_EUM));
    CHECK(IS(&out, V_OTHER_SIGNED));
    CHECK(sizeof(V_SIGNATURE) == sizeof(SIGNATURE) && memcmp(V_SIGNATURE, SIGNATURE, sizeof(SIGNATURE)) == 0);
    begin(&out);
    mark = urdos_der_out_mark(&out);
    urdos_es10_retrieve_add_signed(&out, V_METADATA_127_1_1, sizeof(V_METADATA_127_1_1), SIGNATURE, sizeof(SIGNATURE), V_CERT_EUICC,
                                   sizeof(V_CERT_EUICC), V_CERT_EUM, sizeof(V_CERT_EUM));
    urdos_es10_retrieve_add(&out, V_PIR_SUCCESS, sizeof(V_PIR_SUCCESS));
    urdos_es10_retrieve_end(&out, mark);
    CHECK(IS(&out, V_RETRIEVE_RSP_TWO));
    /* The same list from two stored values, whole. */
    begin(&out);
    mark = urdos_der_out_mark(&out);
    urdos_es10_retrieve_add(&out, V_OTHER_SIGNED, sizeof(V_OTHER_SIGNED));
    urdos_es10_retrieve_add(&out, V_PIR_SUCCESS, sizeof(V_PIR_SUCCESS));
    urdos_es10_retrieve_end(&out, mark);
    CHECK(IS(&out, V_RETRIEVE_RSP_TWO));
    torture_stored(urdos_es10_retrieve_add, V_PIR_SUCCESS, sizeof(V_PIR_SUCCESS));
    torture_stored(urdos_es10_retrieve_add, V_OTHER_SIGNED, sizeof(V_OTHER_SIGNED));
    begin(&out);
    urdos_es10_retrieve_add(&out, V_METADATA_127_1_1, sizeof(V_METADATA_127_1_1));
    CHECK(refused(&out));
    /* Each of the four parts: cut, from nowhere, of another kind, inside the output's buffer. */
    {
        const uint8_t *parts[4] = { V_METADATA_127_1_1, SIGNATURE, V_CERT_EUICC, V_CERT_EUM };
        size_t sizes[4] = { sizeof(V_METADATA_127_1_1), sizeof(SIGNATURE), sizeof(V_CERT_EUICC), sizeof(V_CERT_EUM) };
        unsigned part;
        unsigned how;

        for (part = 0u; part < 4u; part++) {
            for (how = 0u; how < 5u; how++) {
                const uint8_t *p[4] = { parts[0], parts[1], parts[2], parts[3] };
                size_t s[4] = { sizes[0], sizes[1], sizes[2], sizes[3] };
                bool fine = false;

                begin(&out);
                if (how == 0u) {
                    s[part]--;
                    fine = part == 1u; /* a signature is any octets */
                } else if (how == 1u) {
                    p[part] = NULL;
                } else if (how == 2u) {
                    s[part] = 0u;
                    fine = part == 1u;
                } else if (how == 3u) {
                    p[part] = V_PIR_SUCCESS;
                    s[part] = sizeof(V_PIR_SUCCESS);
                    fine = part == 1u;
                } else {
                    memcpy(&room[9], parts[part], sizes[part]);
                    p[part] = &room[9];
                }
                urdos_es10_retrieve_add_signed(&out, p[0], s[0], p[1], s[1], p[2], s[2], p[3], s[3]);
                CHECK(refused(&out) == !fine);
            }
        }
    }
    /* The eUICC Package Results of SGP.32 v1.3 clause 5.9.11: the third alternative of the response. */
    begin(&out);
    mark = urdos_der_out_mark(&out);
    urdos_es10_retrieve_add_package_result(&out, V_PACKAGE_RESULT_2, sizeof(V_PACKAGE_RESULT_2));
    urdos_es10_retrieve_add_package_result(&out, V_PACKAGE_RESULT, sizeof(V_PACKAGE_RESULT));
    urdos_es10_retrieve_end_package_results(&out, mark);
    CHECK(IS(&out, V_RETRIEVE_RSP_PACKAGE_RESULTS));
    begin(&out);
    mark = urdos_der_out_mark(&out);
    urdos_es10_retrieve_end_package_results(&out, mark);
    CHECK(IS(&out, V_RETRIEVE_RSP_PACKAGE_RESULTS_EMPTY));
    torture_stored(urdos_es10_retrieve_add_package_result, V_PACKAGE_RESULT, sizeof(V_PACKAGE_RESULT));
    begin(&out);
    urdos_es10_retrieve_add_package_result(&out, V_PIR_SUCCESS, sizeof(V_PIR_SUCCESS));
    CHECK(refused(&out));

    /* RemoveNotificationFromList. */
    CHECK_EQ_U(urdos_es10_remove_decode(V_REMOVE_REQ, sizeof(V_REMOVE_REQ), &remove_request), URDOS_ES10_FINE);
    CHECK_EQ_U(remove_request.seq, 3u);
    CHECK_EQ_U(urdos_es10_remove_decode(V_REMOVE_REQ_0, sizeof(V_REMOVE_REQ_0), &remove_request), URDOS_ES10_FINE);
    CHECK_EQ_U(remove_request.seq, 0u);
    CHECK_EQ_U(urdos_es10_remove_decode(V_REMOVE_REQ_MAX, sizeof(V_REMOVE_REQ_MAX), &remove_request), URDOS_ES10_FINE);
    CHECK_EQ_U(remove_request.seq, 0xFFFFFFFFu);
    /* A sequence number no record can have: nothing to delete, by the function's own result. */
    CHECK_EQ_U(urdos_es10_remove_decode(V_REMOVE_REQ_NEGATIVE, sizeof(V_REMOVE_REQ_NEGATIVE), &remove_request), URDOS_ES10_RESULT);
    CHECK_EQ_U(remove_request.result, URDOS_ES10_REMOVE_NOTHING_TO_DELETE);
    CHECK_EQ_U(urdos_es10_remove_decode(V_REMOVE_REQ_2_32, sizeof(V_REMOVE_REQ_2_32), &remove_request), URDOS_ES10_RESULT);
    CHECK_EQ_U(remove_request.result, URDOS_ES10_REMOVE_NOTHING_TO_DELETE);
    torture(d_remove, V_REMOVE_REQ, sizeof(V_REMOVE_REQ), URDOS_ES10_FINE);
    torture(d_remove, V_REMOVE_REQ_0, sizeof(V_REMOVE_REQ_0), URDOS_ES10_FINE);
    torture(d_remove, V_REMOVE_REQ_MAX, sizeof(V_REMOVE_REQ_MAX), URDOS_ES10_FINE);
    torture(d_remove, V_REMOVE_REQ_NEGATIVE, sizeof(V_REMOVE_REQ_NEGATIVE), URDOS_ES10_RESULT);
    torture(d_remove, V_REMOVE_REQ_2_32, sizeof(V_REMOVE_REQ_2_32), URDOS_ES10_RESULT);
    run_crafted(d_remove, 0x30u, remove_cases, COUNT(remove_cases));
}

/* ---- ProfileInstallationResult ---- */

static void pir_base(urdos_es10_pir *pir, bool with_iccid)
{
    memset(pir, 0, sizeof(*pir));
    pir->transaction_id = TRANSACTION;
    pir->transaction_id_len = sizeof(TRANSACTION);
    pir->metadata.seq = with_iccid ? 9u : 10u;
    pir->metadata.event = URDOS_ES10_EVENT_INSTALL;
    pir->metadata.iccid = with_iccid ? ICCID : NULL;
    pir->metadata.address = (const uint8_t *)ADDRESS;
    pir->metadata.address_len = sizeof(ADDRESS) - 1u;
    pir->smdp_oid = OID;
    pir->smdp_oid_len = sizeof(OID);
}

static void pir_data_adder(urdos_der_out *out, const uint8_t *data, size_t len)
{
    urdos_es10_pir_signed(out, data, len, SIGNATURE, sizeof(SIGNATURE));
}

static void test_pir(void)
{
    urdos_der_out out;
    urdos_es10_pir pir;
    uint32_t command;
    uint32_t reason;
    size_t i;
    unsigned vectors_used = 0u;
    static const uint8_t oid_bad_tail[2] = { 0x88, 0x80 };
    static const uint8_t oid_bad_lead[3] = { 0x80, 0x37, 0x0A };
    static const uint8_t oid_bad_inner[3] = { 0x2A, 0x80, 0x01 };
    static const uint8_t oid_one[1] = { 0x2A };

    /* Success, with the fields at their sizes and at the smallest the type has. */
    pir_base(&pir, true);
    pir.success = true;
    pir.aid = AID;
    pir.aid_len = sizeof(AID);
    pir.sima_response = SIMA_OK;
    pir.sima_response_len = sizeof(SIMA_OK);
    begin(&out);
    urdos_es10_pir_data(&out, &pir);
    CHECK(IS(&out, V_PIR_DATA_SUCCESS));
    pir.transaction_id_len = 1u;
    pir.aid_len = 5u;
    pir.sima_response_len = 0u;
    begin(&out);
    urdos_es10_pir_data(&out, &pir);
    CHECK(IS(&out, V_PIR_DATA_SUCCESS_AID_5));
    /* The wrapper around the signed octets and the signature. */
    begin(&out);
    urdos_es10_pir_signed(&out, V_PIR_DATA_SUCCESS, sizeof(V_PIR_DATA_SUCCESS), SIGNATURE, sizeof(SIGNATURE));
    CHECK(IS(&out, V_PIR_SUCCESS));
    torture_stored(pir_data_adder, V_PIR_DATA_SUCCESS, sizeof(V_PIR_DATA_SUCCESS));
    begin(&out);
    urdos_es10_pir_signed(&out, V_PIR_SUCCESS, sizeof(V_PIR_SUCCESS), SIGNATURE, sizeof(SIGNATURE));
    CHECK(refused(&out));
    begin(&out);
    urdos_es10_pir_signed(&out, V_PIR_DATA_SUCCESS, sizeof(V_PIR_DATA_SUCCESS), NULL, sizeof(SIGNATURE));
    CHECK(refused(&out));
    begin(&out);
    memcpy(&room[40], SIGNATURE, sizeof(SIGNATURE));
    urdos_es10_pir_signed(&out, V_PIR_DATA_SUCCESS, sizeof(V_PIR_DATA_SUCCESS), &room[40], sizeof(SIGNATURE));
    CHECK(refused(&out));

    /* Every authorised cell of Table 4a has a vector, and every other pair of values is refused. */
    for (command = 0u; command < 8u; command++) {
        for (reason = 0u; reason < 130u; reason++) {
            const es10_vector_row *row = NULL;

            for (i = 0u; i < COUNT(V_PIR_DATA_ERROR); i++) {
                if (V_PIR_DATA_ERROR[i].a == command && V_PIR_DATA_ERROR[i].b == reason) {
                    row = &V_PIR_DATA_ERROR[i];
                }
            }
            pir_base(&pir, row != NULL && (row->c & 2u) != 0u);
            pir.bpp_command = command;
            pir.reason = reason;
            /* SGP.22 v3.1 Table 4a: the six Enterprise reasons under Store Metadata (E3b); the vectors are v2.7's. */
            if (row == NULL && (command == URDOS_ES10_BPP_STORE_METADATA || command == URDOS_ES10_BPP_STORE_METADATA2) &&
                ((reason >= 17u && reason <= 22u) || reason == 23u || reason == 26u)) {
                CHECK(urdos_es10_pir_authorised(command, reason));
                continue;
            }
            if (row != NULL && (row->c & 1u) != 0u) {
                pir.sima_response = SIMA_ERROR;
                pir.sima_response_len = sizeof(SIMA_ERROR);
            }
            begin(&out);
            urdos_es10_pir_data(&out, &pir);
            CHECK((row != NULL) == urdos_es10_pir_authorised(command, reason));
            if (row != NULL) {
                CHECK(is(&out, row->data, row->len));
                vectors_used++;
            } else {
                CHECK(refused(&out));
            }
        }
    }
    CHECK_EQ_U(vectors_used, COUNT(V_PIR_DATA_ERROR));
    /* 38 ticks, and Store Metadata's nine twice: once for storeMetadata and once for storeMetadata2. */
    CHECK_EQ_U(COUNT(V_PIR_DATA_ERROR), 47u);

    /* What a field cannot be. */
    pir_base(&pir, true);
    pir.bpp_command = URDOS_ES10_BPP_LOAD_PROFILE_ELEMENTS;
    pir.reason = URDOS_ES10_REASON_PE_PROCESSING_ERROR;
    begin(&out);
    urdos_es10_pir_data(&out, &pir);
    CHECK(!refused(&out));
    pir.transaction_id_len = 0u;
    begin(&out);
    urdos_es10_pir_data(&out, &pir);
    CHECK(refused(&out));
    pir.transaction_id_len = 17u;
    begin(&out);
    urdos_es10_pir_data(&out, &pir);
    CHECK(refused(&out));
    pir.transaction_id_len = 16u;
    pir.transaction_id = NULL;
    begin(&out);
    urdos_es10_pir_data(&out, &pir);
    CHECK(refused(&out));
    pir.transaction_id = TRANSACTION;
    pir.smdp_oid_len = 0u;
    begin(&out);
    urdos_es10_pir_data(&out, &pir);
    CHECK(refused(&out));
    pir.smdp_oid = NULL;
    pir.smdp_oid_len = 3u;
    begin(&out);
    urdos_es10_pir_data(&out, &pir);
    CHECK(refused(&out));
    pir.smdp_oid = oid_bad_tail;
    pir.smdp_oid_len = sizeof(oid_bad_tail);
    begin(&out);
    urdos_es10_pir_data(&out, &pir);
    CHECK(refused(&out));
    pir.smdp_oid = oid_bad_lead;
    pir.smdp_oid_len = sizeof(oid_bad_lead);
    begin(&out);
    urdos_es10_pir_data(&out, &pir);
    CHECK(refused(&out));
    pir.smdp_oid = oid_bad_inner;
    pir.smdp_oid_len = sizeof(oid_bad_inner);
    begin(&out);
    urdos_es10_pir_data(&out, &pir);
    CHECK(refused(&out));
    pir.smdp_oid = oid_one;
    pir.smdp_oid_len = sizeof(oid_one);
    begin(&out);
    urdos_es10_pir_data(&out, &pir);
    CHECK(!refused(&out));
    pir.metadata.event = URDOS_ES10_EVENT_COUNT;
    begin(&out);
    urdos_es10_pir_data(&out, &pir);
    CHECK(refused(&out));
    pir_base(&pir, true);
    pir.success = true;
    pir.sima_response = SIMA_OK;
    pir.sima_response_len = sizeof(SIMA_OK);
    pir.aid = AID;
    pir.aid_len = 4u;
    begin(&out);
    urdos_es10_pir_data(&out, &pir);
    CHECK(refused(&out));
    pir.aid_len = 17u;
    begin(&out);
    urdos_es10_pir_data(&out, &pir);
    CHECK(refused(&out));
    pir.aid_len = 16u;
    pir.aid = NULL;
    begin(&out);
    urdos_es10_pir_data(&out, &pir);
    CHECK(refused(&out));
    pir.aid = AID;
    pir.sima_response = NULL;
    begin(&out);
    urdos_es10_pir_data(&out, &pir);
    CHECK(refused(&out));
}

/* ---- GetProfilesInfo ---- */

static void test_profiles_request(void)
{
    urdos_es10_profiles_request r;
    static const crafted cases[] = {
        { "", URDOS_ES10_FINE },
        { "5C00", URDOS_ES10_FINE },
        { "5C015A", URDOS_ES10_FINE },
        { "5D00", URDOS_ES10_FINE },
        { "5C015A5D0180", URDOS_ES10_FINE },
        { "5D01805C015A", URDOS_ES10_NOT_TYPE },
        { "5C015A5C015A", URDOS_ES10_NOT_TYPE },
        { "5C015A850100", URDOS_ES10_FINE },
        { "5C015A85", URDOS_ES10_NOT_DER },
        { "8501005C015A", URDOS_ES10_NOT_TYPE },
        { "A0039501015C015A", URDOS_ES10_FINE },
        { "5C015AA003950101", URDOS_ES10_NOT_TYPE },
        /* The search criteria: none, two, one nobody names, an ICCID of nine octets, an AID of none and of seventeen. */
        { "A000", URDOS_ES10_NOT_TYPE },
        { "A006950101950102", URDOS_ES10_NOT_TYPE },
        { "A003960101", URDOS_ES10_NOT_TYPE },
        { "A00B5A09988810325476981032", URDOS_ES10_NOT_TYPE },
        { "A0024F00", URDOS_ES10_NOT_TYPE },
        { "A0134F11A0000005591010FFFFFFFF890000100000", URDOS_ES10_NOT_TYPE },
        { "A0029500", URDOS_ES10_NOT_DER },
        { "A00495020001", URDOS_ES10_NOT_DER },
        { "A004950101", URDOS_ES10_NOT_DER },
        /* A tag list that names what ProfileInfo does not have, or ends inside a tag: incorrectInputValues. */
        { "5C0180", URDOS_ES10_RESULT },
        { "5C019F", URDOS_ES10_RESULT },
        { "5C029F71", URDOS_ES10_RESULT },
        { "5C025A9F", URDOS_ES10_RESULT },
        { "5C01BF", URDOS_ES10_RESULT },
        { "5C02BF23", URDOS_ES10_RESULT },
        { "5C025A00", URDOS_ES10_RESULT },
        { "5C0130", URDOS_ES10_RESULT },
        { "5C01E3", URDOS_ES10_RESULT },
    };

    /* SGP.22 v2.7 clause 5.7.15, "Example of use": 'BF2D 00', and 'BF2D 05 5C 03 5A 9F70'. */
    CHECK_EQ_U(urdos_es10_profiles_decode(V_PROFILES_REQ_ALL, sizeof(V_PROFILES_REQ_ALL), urdos_es10_members_default, &r), URDOS_ES10_FINE);
    CHECK(r.by == URDOS_ES10_EVERY_PROFILE && !r.has_tag_list && !r.has_iot_tag_list && r.members == urdos_es10_members_default);
    CHECK_EQ_U(urdos_es10_profiles_decode(V_PROFILES_REQ_ALL, sizeof(V_PROFILES_REQ_ALL), urdos_es10_members_default_psmo, &r), URDOS_ES10_FINE);
    CHECK(r.members == urdos_es10_members_default_psmo);
    CHECK_EQ_U(urdos_es10_profiles_decode(V_PROFILES_REQ_ALL, sizeof(V_PROFILES_REQ_ALL), 0xFFFFFFFFu, &r), URDOS_ES10_FINE);
    CHECK_EQ_U(r.members, URDOS_ES10_HAS_EVERY);
    CHECK_EQ_U(urdos_es10_profiles_decode(V_PROFILES_REQ_TAGS, sizeof(V_PROFILES_REQ_TAGS), urdos_es10_members_default, &r), URDOS_ES10_FINE);
    CHECK(r.by == URDOS_ES10_EVERY_PROFILE && r.has_tag_list && r.tag_list_len == 3u && r.members == (URDOS_ES10_HAS_ICCID | URDOS_ES10_HAS_STATE));
    CHECK_EQ_U(urdos_es10_profiles_decode(V_PROFILES_REQ_AID, sizeof(V_PROFILES_REQ_AID), urdos_es10_members_default, &r), URDOS_ES10_FINE);
    CHECK(r.by == URDOS_ES10_BY_AID && r.id_len == 16u && memcmp(r.id, AID, 16u) == 0 &&
          r.members == (URDOS_ES10_HAS_ICCID | URDOS_ES10_HAS_AID | URDOS_ES10_HAS_STATE));
    CHECK_EQ_U(urdos_es10_profiles_decode(V_PROFILES_REQ_ICCID, sizeof(V_PROFILES_REQ_ICCID), urdos_es10_members_default, &r), URDOS_ES10_FINE);
    CHECK(r.by == URDOS_ES10_BY_ICCID && r.id_len == 10u && memcmp(r.id, ICCID, 10u) == 0 && r.members == urdos_es10_members_default);
    CHECK_EQ_U(urdos_es10_profiles_decode(V_PROFILES_REQ_CLASS_TEST, sizeof(V_PROFILES_REQ_CLASS_TEST), urdos_es10_members_default, &r),
               URDOS_ES10_FINE);
    CHECK(r.by == URDOS_ES10_BY_CLASS && r.profile_class == URDOS_ES10_CLASS_TEST && r.members == URDOS_ES10_HAS_ICCID);
    /* A class that is an INTEGER and none of the three: a request for the profiles of a class no profile has. */
    CHECK_EQ_U(urdos_es10_profiles_decode(V_PROFILES_REQ_CLASS_7, sizeof(V_PROFILES_REQ_CLASS_7), urdos_es10_members_default, &r), URDOS_ES10_FINE);
    CHECK(r.by == URDOS_ES10_BY_CLASS && r.profile_class == URDOS_ES10_CLASS_NO_PROFILE);
    CHECK_EQ_U(urdos_es10_profiles_decode(V_PROFILES_REQ_CLASS_NEGATIVE, sizeof(V_PROFILES_REQ_CLASS_NEGATIVE), urdos_es10_members_default, &r),
               URDOS_ES10_FINE);
    CHECK(r.by == URDOS_ES10_BY_CLASS && r.profile_class == URDOS_ES10_CLASS_NO_PROFILE);
    /* A tag list that is there and empty asks for no member; one with every tag for every member. */
    CHECK_EQ_U(urdos_es10_profiles_decode(V_PROFILES_REQ_NO_TAGS, sizeof(V_PROFILES_REQ_NO_TAGS), urdos_es10_members_default, &r), URDOS_ES10_FINE);
    CHECK(r.has_tag_list && r.tag_list_len == 0u && r.members == 0u);
    CHECK_EQ_U(urdos_es10_profiles_decode(V_PROFILES_REQ_EVERY_TAG, sizeof(V_PROFILES_REQ_EVERY_TAG), 0u, &r), URDOS_ES10_FINE);
    CHECK_EQ_U(r.members, URDOS_ES10_HAS_EVERY);
    CHECK_EQ_U(r.tag_list_len, 24u);
    CHECK_EQ_U(urdos_es10_profiles_decode(V_PROFILES_REQ_UNKNOWN_TAG, sizeof(V_PROFILES_REQ_UNKNOWN_TAG), urdos_es10_members_default, &r),
               URDOS_ES10_RESULT);
    CHECK(r.result == URDOS_ES10_PROFILES_INCORRECT_INPUT_VALUES && r.members == 0u);
    CHECK_EQ_U(urdos_es10_profiles_decode(V_PROFILES_REQ_CUT_TAG, sizeof(V_PROFILES_REQ_CUT_TAG), urdos_es10_members_default, &r), URDOS_ES10_RESULT);
    CHECK_EQ_U(r.result, URDOS_ES10_PROFILES_INCORRECT_INPUT_VALUES);
    /* The second tag list of v2.7: handed out as it came; alone it asks for nothing the card names, and it is not "neither". */
    CHECK_EQ_U(urdos_es10_profiles_decode(V_PROFILES_REQ_IOT_ONLY, sizeof(V_PROFILES_REQ_IOT_ONLY), urdos_es10_members_default, &r), URDOS_ES10_FINE);
    CHECK(!r.has_tag_list && r.has_iot_tag_list && r.iot_tag_list_len == 1u && r.iot_tag_list[0] == 0x80u && r.members == 0u);
    CHECK_EQ_U(urdos_es10_profiles_decode(V_PROFILES_REQ_BOTH_LISTS, sizeof(V_PROFILES_REQ_BOTH_LISTS), urdos_es10_members_default, &r),
               URDOS_ES10_FINE);
    CHECK(r.by == URDOS_ES10_BY_ICCID && r.has_tag_list && r.has_iot_tag_list && r.iot_tag_list_len == 2u && r.members == URDOS_ES10_HAS_ICCID);
    /* What the unmodified console sent: eleven tags. */
    CHECK_EQ_U(urdos_es10_profiles_decode(V_TRACE_PROFILES, sizeof(V_TRACE_PROFILES), urdos_es10_members_default, &r), URDOS_ES10_FINE);
    CHECK_EQ_U(r.members, URDOS_ES10_HAS_ICCID | URDOS_ES10_HAS_AID | URDOS_ES10_HAS_STATE | URDOS_ES10_HAS_NICKNAME | URDOS_ES10_HAS_PROVIDER |
                              URDOS_ES10_HAS_NAME | URDOS_ES10_HAS_CLASS | URDOS_ES10_HAS_PPR | URDOS_ES10_HAS_FALLBACK_ATTRIBUTE |
                              URDOS_ES10_HAS_FALLBACK_ALLOWED | URDOS_ES10_HAS_ECALL);

    torture(d_profiles, V_PROFILES_REQ_ALL, sizeof(V_PROFILES_REQ_ALL), URDOS_ES10_FINE);
    torture(d_profiles, V_PROFILES_REQ_TAGS, sizeof(V_PROFILES_REQ_TAGS), URDOS_ES10_FINE);
    torture(d_profiles, V_PROFILES_REQ_AID, sizeof(V_PROFILES_REQ_AID), URDOS_ES10_FINE);
    torture(d_profiles, V_PROFILES_REQ_ICCID, sizeof(V_PROFILES_REQ_ICCID), URDOS_ES10_FINE);
    torture(d_profiles, V_PROFILES_REQ_CLASS_TEST, sizeof(V_PROFILES_REQ_CLASS_TEST), URDOS_ES10_FINE);
    torture(d_profiles, V_PROFILES_REQ_EVERY_TAG, sizeof(V_PROFILES_REQ_EVERY_TAG), URDOS_ES10_FINE);
    torture(d_profiles, V_PROFILES_REQ_BOTH_LISTS, sizeof(V_PROFILES_REQ_BOTH_LISTS), URDOS_ES10_FINE);
    torture(d_profiles, V_PROFILES_REQ_UNKNOWN_TAG, sizeof(V_PROFILES_REQ_UNKNOWN_TAG), URDOS_ES10_RESULT);
    torture(d_profiles, V_TRACE_PROFILES, sizeof(V_TRACE_PROFILES), URDOS_ES10_FINE);
    run_crafted(d_profiles, 0x2Du, cases, COUNT(cases));
}

/* The profile of the script's PROFILE_FULL: the nested members are those the decoder hands out of V_STORE_FULL. */
static void full_profile(urdos_es10_profile *p, const urdos_es10_metadata *stored)
{
    static const uint8_t dp_data[5] = { 0x80, 0x03, 0x88, 0x37, 0x0A };

    memset(p, 0, sizeof(*p));
    p->present = URDOS_ES10_HAS_EVERY;
    p->iccid = ICCID;
    p->aid = AID;
    p->aid_len = sizeof(AID);
    p->state = URDOS_ES10_STATE_ENABLED;
    p->nickname = (const uint8_t *)"Work";
    p->nickname_len = 4u;
    p->provider = (const uint8_t *)"Provider";
    p->provider_len = 8u;
    p->name = (const uint8_t *)"Profile one";
    p->name_len = 11u;
    p->icon_type = URDOS_ES10_ICON_PNG;
    p->icon = ICON;
    p->icon_len = 300u;
    p->profile_class = URDOS_ES10_CLASS_OPERATIONAL;
    p->notifications = stored->profile.notifications;
    p->notifications_len = stored->profile.notifications_len;
    p->owner = stored->profile.owner;
    p->owner_len = stored->profile.owner_len;
    p->dp_data = dp_data;
    p->dp_data_len = sizeof(dp_data);
    p->ppr = URDOS_ES10_BIT(URDOS_ES10_PPR1) | URDOS_ES10_BIT(URDOS_ES10_PPR2);
    p->service_data = stored->profile.service_data;
    p->service_data_len = stored->profile.service_data_len;
    p->ecall = false;
    p->fallback_attribute = true;
    p->fallback_allowed = true;
}

static void one_profile(urdos_der_out *out, const urdos_es10_profile *p, uint32_t members)
{
    size_t mark;

    begin(out);
    mark = urdos_der_out_mark(out);
    urdos_es10_profiles_add(out, p, members);
    urdos_es10_profiles_end(out, mark);
}

static void test_profiles_response(void)
{
    urdos_der_out out;
    urdos_es10_metadata stored;
    urdos_es10_profile full;
    urdos_es10_profile second;
    urdos_es10_profile p;
    size_t mark;
    size_t needed = 0u;
    size_t cap;
    unsigned i;
    static uint8_t name_64[128];
    static const uint8_t vendor_bad[] = { 0x30, 0x05, 0x80, 0x01, 0x2A, 0xA1, 0x00 };
    static const uint8_t owner_bad[] = { 0x80, 0x02, 0x00, 0xF1 };
    static const uint8_t notifications_bad[] = { 0x30, 0x04, 0x80, 0x02, 0x07, 0x80 };
    static uint8_t dp_long[130] = { 0x80, 0x01, 0x2A, 0x04, 0x00 };

    CHECK_EQ_U(urdos_es10_metadata_decode(V_STORE_FULL, sizeof(V_STORE_FULL), &stored), URDOS_ES10_FINE);
    full_profile(&full, &stored);

    begin(&out);
    mark = urdos_der_out_mark(&out);
    urdos_es10_profiles_end(&out, mark);
    CHECK(IS(&out, V_PROFILES_RSP_EMPTY));
    /* Every member; then each member alone, by the bit of its place in the table. */
    one_profile(&out, &full, URDOS_ES10_HAS_EVERY);
    CHECK(IS(&out, V_PROFILES_RSP_FULL));
    one_profile(&out, &full, 0xFFFFFFFFu);
    CHECK(IS(&out, V_PROFILES_RSP_FULL));
    CHECK_EQ_U(COUNT(V_PROFILES_RSP_ONLY), URDOS_ES10_MEMBER_COUNT);
    for (i = 0u; i < COUNT(V_PROFILES_RSP_ONLY); i++) {
        CHECK_EQ_U(V_PROFILES_RSP_ONLY[i].a, i);
        one_profile(&out, &full, 1u << i);
        CHECK(is(&out, V_PROFILES_RSP_ONLY[i].data, V_PROFILES_RSP_ONLY[i].len));
        /* Asked for and not present: "the data object SHALL simply be omitted". */
        p = full;
        p.present &= ~(1u << i);
        one_profile(&out, &p, 1u << i);
        CHECK(IS(&out, V_PROFILES_RSP_NOTHING));
        /* Present and not asked for. */
        one_profile(&out, &full, URDOS_ES10_HAS_EVERY & ~(1u << i) & (1u << ((i + 1u) % URDOS_ES10_MEMBER_COUNT)));
        CHECK(is(&out, V_PROFILES_RSP_ONLY[(i + 1u) % URDOS_ES10_MEMBER_COUNT].data, V_PROFILES_RSP_ONLY[(i + 1u) % URDOS_ES10_MEMBER_COUNT].len));
    }
    /* The two default sets. */
    one_profile(&out, &full, urdos_es10_members_default);
    CHECK(IS(&out, V_PROFILES_RSP_DEFAULT));
    one_profile(&out, &full, urdos_es10_members_default_psmo);
    CHECK(IS(&out, V_PROFILES_RSP_DEFAULT_PSMO));
    one_profile(&out, &full, 0u);
    CHECK(IS(&out, V_PROFILES_RSP_NOTHING));
    /* fallbackAttribute DEFAULT FALSE: asked for, present and FALSE, it is not encoded. */
    p = full;
    p.fallback_attribute = false;
    one_profile(&out, &p, URDOS_ES10_HAS_FALLBACK_ATTRIBUTE);
    CHECK(IS(&out, V_PROFILES_RSP_NOTHING));
    /* The members pySim's older ProfileInfo has too. */
    one_profile(&out, &full,
                URDOS_ES10_HAS_ICCID | URDOS_ES10_HAS_AID | URDOS_ES10_HAS_STATE | URDOS_ES10_HAS_NICKNAME | URDOS_ES10_HAS_PROVIDER |
                    URDOS_ES10_HAS_NAME | URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ICON | URDOS_ES10_HAS_NOTIFICATIONS | URDOS_ES10_HAS_OWNER |
                    URDOS_ES10_HAS_DP_DATA | URDOS_ES10_HAS_PPR);
    CHECK(IS(&out, V_PROFILES_RSP_OLD));

    /* Two profiles, the second added first; empty strings, a name of 64 characters of two octets, no rule set, FALSE and TRUE. */
    for (i = 0u; i < sizeof(name_64); i += 2u) {
        name_64[i] = 0xC3u;
        name_64[i + 1u] = 0xA9u;
    }
    memset(&second, 0, sizeof(second));
    second.present = URDOS_ES10_HAS_ICCID | URDOS_ES10_HAS_AID | URDOS_ES10_HAS_STATE | URDOS_ES10_HAS_NICKNAME | URDOS_ES10_HAS_PROVIDER |
                     URDOS_ES10_HAS_NAME | URDOS_ES10_HAS_CLASS | URDOS_ES10_HAS_PPR | URDOS_ES10_HAS_ECALL | URDOS_ES10_HAS_FALLBACK_ALLOWED;
    second.iccid = ICCID2;
    second.aid = AID2;
    second.aid_len = sizeof(AID2);
    second.state = URDOS_ES10_STATE_DISABLED;
    second.name = name_64;
    second.name_len = sizeof(name_64);
    second.profile_class = URDOS_ES10_CLASS_TEST;
    second.ecall = true;
    begin(&out);
    mark = urdos_der_out_mark(&out);
    urdos_es10_profiles_add(&out, &second, URDOS_ES10_HAS_EVERY);
    urdos_es10_profiles_add(&out, &full, URDOS_ES10_HAS_EVERY);
    urdos_es10_profiles_end(&out, mark);
    CHECK(IS(&out, V_PROFILES_RSP_TWO));
    (void)urdos_der_out_data(&out, &needed);
    CHECK_EQ_U(needed, sizeof(V_PROFILES_RSP_TWO));

    /* Room: every capacity below what the response takes is refused, the exact one is not, nothing is written outside. */
    for (cap = 0u; cap <= needed; cap += (cap + 40u < needed) ? 37u : 1u) {
        size_t len = 0u;

        memset(room, 0xEE, sizeof(room));
        urdos_der_out_begin(&out, &room[1], cap);
        mark = urdos_der_out_mark(&out);
        urdos_es10_profiles_add(&out, &second, URDOS_ES10_HAS_EVERY);
        urdos_es10_profiles_add(&out, &full, URDOS_ES10_HAS_EVERY);
        urdos_es10_profiles_end(&out, mark);
        CHECK((urdos_der_out_data(&out, &len) != NULL) == (cap == needed));
        CHECK(room[0] == 0xEEu && room[cap + 1u] == 0xEEu);
    }

    /* What a member cannot be: each makes the output void. */
#define REFUSED_WITH(change)                                 \
    do {                                                     \
        p = full;                                            \
        change;                                              \
        one_profile(&out, &p, URDOS_ES10_HAS_EVERY);         \
        CHECK(refused(&out));                                \
    } while (0)
#define FINE_WITH(change)                                    \
    do {                                                     \
        p = full;                                            \
        change;                                              \
        one_profile(&out, &p, URDOS_ES10_HAS_EVERY);         \
        CHECK(!refused(&out));                               \
    } while (0)
    REFUSED_WITH(p.iccid = NULL);
    REFUSED_WITH(p.aid_len = 0u);
    REFUSED_WITH(p.aid_len = 17u);
    REFUSED_WITH(p.aid = NULL);
    FINE_WITH(p.aid_len = 1u);
    REFUSED_WITH(p.state = 2u);
    REFUSED_WITH(p.icon_type = 2u);
    REFUSED_WITH(p.profile_class = 3u);
    REFUSED_WITH(p.profile_class = URDOS_ES10_CLASS_NO_PROFILE);
    REFUSED_WITH(p.icon_len = 1025u);
    FINE_WITH(p.icon_len = 1024u);
    FINE_WITH(p.icon_len = 0u);
    REFUSED_WITH(p.icon = NULL);
    /* 65 characters, 33 characters, octets that are not UTF-8, a string from nowhere. */
    REFUSED_WITH((p.nickname = (const uint8_t *)"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", p.nickname_len = 65u));
    FINE_WITH((p.nickname = (const uint8_t *)"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", p.nickname_len = 64u));
    REFUSED_WITH((p.provider = (const uint8_t *)"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", p.provider_len = 33u));
    FINE_WITH((p.provider = (const uint8_t *)"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", p.provider_len = 32u));
    REFUSED_WITH((p.name = (const uint8_t *)"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", p.name_len = 65u));
    FINE_WITH((p.name = name_64, p.name_len = 128u));
    REFUSED_WITH((p.name = name_64, p.name_len = 127u));
    REFUSED_WITH((p.nickname = (const uint8_t *)"\xED\xA0\x80", p.nickname_len = 3u));
    REFUSED_WITH((p.nickname = NULL, p.nickname_len = 1u));
    /* A character cut at the end of the string, with what would complete it lying behind the string. */
    REFUSED_WITH((p.nickname = (const uint8_t *)"a\xC2\x80", p.nickname_len = 2u));
    REFUSED_WITH((p.name = (const uint8_t *)"\xE2\x82\xAC", p.name_len = 2u));
    REFUSED_WITH((p.provider = (const uint8_t *)"\xF0\x9F\x98\x80", p.provider_len = 3u));
    FINE_WITH((p.nickname = NULL, p.nickname_len = 0u));
    /* The nested members are written only while they are values of their types. */
    REFUSED_WITH((p.service_data = vendor_bad, p.service_data_len = sizeof(vendor_bad)));
    REFUSED_WITH((p.service_data_len -= 1u));
    REFUSED_WITH((p.owner = owner_bad, p.owner_len = sizeof(owner_bad)));
    REFUSED_WITH((p.owner_len = 0u));
    REFUSED_WITH((p.notifications = notifications_bad, p.notifications_len = sizeof(notifications_bad)));
    REFUSED_WITH((p.notifications_len -= 1u));
    FINE_WITH((p.notifications_len = 0u));
    FINE_WITH((p.service_data_len = 0u));
    REFUSED_WITH((p.dp_data_len = 0u));
    REFUSED_WITH((p.dp_data_len -= 1u));
    REFUSED_WITH((p.dp_data = owner_bad, p.dp_data_len = sizeof(owner_bad)));
    /* The OID, and behind it an object that is cut. */
    REFUSED_WITH((p.dp_data = dp_long, p.dp_data_len = 4u));
    FINE_WITH((p.dp_data = dp_long, p.dp_data_len = 5u));
    /* DpProprietaryData: 128 octets with its tag and length, so 126 of content; the OID and one more object fill them. */
    memset(dp_long, 0x00, sizeof(dp_long));
    dp_long[0] = 0x80u;
    dp_long[1] = 0x01u;
    dp_long[2] = 0x2Au;
    dp_long[3] = 0x04u;
    dp_long[4] = 121u;
    FINE_WITH((p.dp_data = dp_long, p.dp_data_len = 126u));
    dp_long[4] = 122u;
    REFUSED_WITH((p.dp_data = dp_long, p.dp_data_len = 127u));
    /* A rule beyond the 32 bits a mask holds cannot be; every bit of the mask can. */
    FINE_WITH(p.ppr = 0xFFFFFFFFu);
#undef REFUSED_WITH
#undef FINE_WITH
    p = full;
    p.ppr = 0x80000001u;
    one_profile(&out, &p, URDOS_ES10_HAS_PPR);
    CHECK(is(&out, (const uint8_t *)"\xBF\x2D\x0B\xA0\x09\xE3\x07\x99\x05\x00\x80\x00\x00\x01", 14u));
    p.ppr = 0x100u;
    one_profile(&out, &p, URDOS_ES10_HAS_PPR);
    CHECK(is(&out, (const uint8_t *)"\xBF\x2D\x09\xA0\x07\xE3\x05\x99\x03\x07\x00\x80", 12u));
}

/* ---- OperatorId and the notification configuration ---- */

static void test_nested(void)
{
    urdos_der_out out;
    urdos_es10_operator_id id;
    urdos_es10_metadata stored;
    size_t at = 0u;
    size_t mark;
    uint32_t events = 0u;
    const uint8_t *address = NULL;
    uint32_t address_len = 0u;
    static const uint8_t gid1[2] = { 0x0A, 0x0B };
    static const uint8_t gid2[1] = { 0x0C };
    size_t cut;

    /* The fields to the members of an OperatorId; under a SEQUENCE they are the module's octets. */
    memset(&id, 0, sizeof(id));
    id.mcc_mnc = MCC_MNC;
    id.gid1 = gid1;
    id.gid1_len = sizeof(gid1);
    id.gid2 = gid2;
    id.gid2_len = sizeof(gid2);
    begin(&out);
    mark = urdos_der_out_mark(&out);
    urdos_es10_operator_id_encode(&out, &id);
    urdos_der_out_head(&out, URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE), mark);
    CHECK(IS(&out, V_OWNER_FULL));
    id.gid1 = NULL;
    id.gid2 = NULL;
    begin(&out);
    mark = urdos_der_out_mark(&out);
    urdos_es10_operator_id_encode(&out, &id);
    urdos_der_out_head(&out, URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE), mark);
    CHECK(IS(&out, V_OWNER_MCC_MNC));
    id.gid2 = gid2;
    id.gid2_len = 0u;
    begin(&out);
    mark = urdos_der_out_mark(&out);
    urdos_es10_operator_id_encode(&out, &id);
    urdos_der_out_head(&out, URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE), mark);
    CHECK(IS(&out, V_OWNER_GID2));
    id.mcc_mnc = NULL;
    begin(&out);
    urdos_es10_operator_id_encode(&out, &id);
    CHECK(refused(&out));

    CHECK(urdos_es10_operator_id_decode(&V_OWNER_FULL[2], sizeof(V_OWNER_FULL) - 2u, &id));
    CHECK(memcmp(id.mcc_mnc, MCC_MNC, 3u) == 0 && id.gid1 != NULL && id.gid1_len == 2u && memcmp(id.gid1, gid1, 2u) == 0 && id.gid2 != NULL &&
          id.gid2_len == 1u && id.gid2[0] == 0x0Cu);
    CHECK(urdos_es10_operator_id_decode(&V_OWNER_MCC_MNC[2], sizeof(V_OWNER_MCC_MNC) - 2u, &id));
    CHECK(memcmp(id.mcc_mnc, MCC_MNC, 3u) == 0 && id.gid1 == NULL && id.gid2 == NULL);
    CHECK(urdos_es10_operator_id_decode(&V_OWNER_GID2[2], sizeof(V_OWNER_GID2) - 2u, &id));
    CHECK(id.gid1 == NULL && id.gid2 != NULL && id.gid2_len == 0u);
    /* Nothing, one octet, every cut; mccMnc of two and of four octets; gid2 before gid1; a member nobody names behind and before. */
    CHECK(!urdos_es10_operator_id_decode(NULL, 0u, &id));
    CHECK(!urdos_es10_operator_id_decode(&V_OWNER_FULL[2], 0u, &id));
    for (cut = 1u; cut < sizeof(V_OWNER_FULL) - 2u; cut++) {
        /* A cut between two members leaves a shorter OperatorId: behind mccMnc (5 octets) and behind gid1 (9). */
        CHECK(urdos_es10_operator_id_decode(&V_OWNER_FULL[2], cut, &id) == (cut == 5u || cut == 9u));
    }
    CHECK(!urdos_es10_operator_id_decode((const uint8_t *)"\x80\x02\x00\xF1", 4u, &id));
    CHECK(!urdos_es10_operator_id_decode((const uint8_t *)"\x80\x04\x00\xF1\x10\x00", 6u, &id));
    CHECK(!urdos_es10_operator_id_decode((const uint8_t *)"\x80\x03\x00\xF1\x10\x82\x00\x81\x00", 9u, &id));
    CHECK(!urdos_es10_operator_id_decode((const uint8_t *)"\x81\x00\x80\x03\x00\xF1\x10", 7u, &id));
    CHECK(urdos_es10_operator_id_decode((const uint8_t *)"\x80\x03\x00\xF1\x10\x85\x00", 7u, &id));
    CHECK(!urdos_es10_operator_id_decode((const uint8_t *)"\x80\x03\x00\xF1\x10\x85\x00\x81\x00", 9u, &id));
    CHECK(!urdos_es10_operator_id_decode((const uint8_t *)"\x80\x03\x00\xF1\x10\x81\x05\x00", 8u, &id));

    /* The notification configuration of the stored metadata, one entry at a time. */
    CHECK_EQ_U(urdos_es10_metadata_decode(V_STORE_FULL, sizeof(V_STORE_FULL), &stored), URDOS_ES10_FINE);
    CHECK_EQ_U(urdos_es10_notification_config_next(stored.profile.notifications, stored.profile.notifications_len, &at, &events, &address,
                                                   &address_len),
               URDOS_DER_IN_ITEM);
    CHECK(events == URDOS_ES10_BIT(URDOS_ES10_EVENT_INSTALL) && address_len == sizeof(ADDRESS) - 1u && memcmp(address, ADDRESS, address_len) == 0);
    CHECK_EQ_U(urdos_es10_notification_config_next(stored.profile.notifications, stored.profile.notifications_len, &at, &events, &address,
                                                   &address_len),
               URDOS_DER_IN_ITEM);
    CHECK(events == (URDOS_ES10_BIT(URDOS_ES10_EVENT_ENABLE) | URDOS_ES10_BIT(URDOS_ES10_EVENT_DISABLE) | URDOS_ES10_BIT(URDOS_ES10_EVENT_DELETE)) &&
          address_len == sizeof(ADDRESS2) - 1u && memcmp(address, ADDRESS2, address_len) == 0);
    CHECK_EQ_U(urdos_es10_notification_config_next(stored.profile.notifications, stored.profile.notifications_len, &at, &events, &address,
                                                   &address_len),
               URDOS_DER_IN_END);
    at = 0u;
    CHECK_EQ_U(urdos_es10_notification_config_next(NULL, 0u, &at, &events, &address, &address_len), URDOS_DER_IN_END);
    for (cut = 1u; cut < 25u; cut++) {
        at = 0u;
        CHECK_EQ_U(urdos_es10_notification_config_next(stored.profile.notifications, cut, &at, &events, &address, &address_len), URDOS_DER_IN_BAD);
    }
    {
        /* Not a SEQUENCE; the address before the events; no address; a BIT STRING that is not DER; an address that is not UTF-8. */
        static const char *const bad[] = { "3106800207808100", "30068100800207 80", "300480020780", "3006800208808100", "30078002078081 01FF",
                                           "3008800207808100 8000" };
        static const char *const fine[] = { "3006800207808100", "30088002078081008500", "30058001008100" };
        uint8_t entry[32];
        unsigned k;

        for (k = 0u; k < COUNT(bad); k++) {
            size_t n = unhex(entry, sizeof(entry), bad[k]);

            at = 0u;
            CHECK_EQ_U(urdos_es10_notification_config_next(entry, n, &at, &events, &address, &address_len), URDOS_DER_IN_BAD);
        }
        for (k = 0u; k < COUNT(fine); k++) {
            size_t n = unhex(entry, sizeof(entry), fine[k]);

            at = 0u;
            CHECK_EQ_U(urdos_es10_notification_config_next(entry, n, &at, &events, &address, &address_len), URDOS_DER_IN_ITEM);
            CHECK(at == n && address_len == 0u);
        }
    }
}

/* ---- StoreMetadataRequest ---- */

static void test_store_metadata(void)
{
    urdos_es10_metadata m;
    const urdos_es10_profile *p = &m.profile;
    urdos_es10_operator_id id;
    const uint32_t always = URDOS_ES10_HAS_ICCID | URDOS_ES10_HAS_PROVIDER | URDOS_ES10_HAS_NAME | URDOS_ES10_HAS_CLASS;
    size_t i;
#define MIN "5A0A98881032547698103254" "910141" "920142"
    static const crafted cases[] = {
        { MIN, URDOS_ES10_FINE },
        { "5A0A98881032547698103254" "9100" "9200", URDOS_ES10_FINE },
        /* The three mandatory members: each missing, two in the other order, the ICCID of nine octets. */
        { "910141" "920142", URDOS_ES10_NOT_TYPE },
        { "5A0A98881032547698103254" "920142", URDOS_ES10_NOT_TYPE },
        { "5A0A98881032547698103254" "910141", URDOS_ES10_NOT_TYPE },
        { "5A0A98881032547698103254" "920142" "910141", URDOS_ES10_NOT_TYPE },
        { "5A09988810325476981032" "910141" "920142", URDOS_ES10_NOT_TYPE },
        { "", URDOS_ES10_NOT_TYPE },
        /* The optional members in the order of the type, and two of them in the other order. */
        { MIN "930100" "9400" "950100" "B600" "B705800300F110" "990100" "BF2200" "BF2300" "9F7B0100" "9F6701FF" "BF6400", URDOS_ES10_FINE },
        { MIN "9F6701FF" "9F7B0100", URDOS_ES10_NOT_TYPE },
        { MIN "BF2300" "BF2200", URDOS_ES10_NOT_TYPE },
        { MIN "950100" "930100", URDOS_ES10_NOT_TYPE },
        { MIN "930100" "930100", URDOS_ES10_NOT_TYPE },
        /* A member nobody names: behind the last, and before one; a member of a later version of SGP.22 before one of SGP.32. */
        { MIN "930100" "850100", URDOS_ES10_FINE },
        { MIN "930100" "8501", URDOS_ES10_NOT_DER },
        { MIN "850100" "930100", URDOS_ES10_NOT_TYPE },
        { MIN "BF2200" "9B0161" "9F7B0100", URDOS_ES10_NOT_TYPE },
        { MIN "9F7B0100" "9B0161", URDOS_ES10_FINE },
        /* What the members hold: an INTEGER and a BOOLEAN and a BIT STRING that are not DER. */
        { MIN "9300", URDOS_ES10_NOT_DER },
        { MIN "93020000", URDOS_ES10_NOT_DER },
        { MIN "9500", URDOS_ES10_NOT_DER },
        { MIN "9F7B0101", URDOS_ES10_NOT_DER },
        { MIN "9F7B00", URDOS_ES10_NOT_DER },
        { MIN "9F670102", URDOS_ES10_NOT_DER },
        { MIN "B705800300F110" "9900", URDOS_ES10_NOT_DER },
        { MIN "B705800300F110" "99020060", URDOS_ES10_NOT_DER },
        /* A string that is not UTF-8. */
        { "5A0A98881032547698103254" "9101C0" "920142", URDOS_ES10_NOT_TYPE },
        { "5A0A98881032547698103254" "910141" "9201FF", URDOS_ES10_NOT_TYPE },
        /* The nested members: not what their types are. */
        { MIN "B606" "300480020780", URDOS_ES10_NOT_TYPE },
        { MIN "B608" "3106800207808100", URDOS_ES10_NOT_TYPE },
        { MIN "B608" "3006800207808100", URDOS_ES10_FINE },
        { MIN "B700", URDOS_ES10_NOT_TYPE },
        { MIN "B7048002" "00F1", URDOS_ES10_NOT_TYPE },
        { MIN "BF2207" "300580012AA100", URDOS_ES10_NOT_TYPE },
        { MIN "BF2209" "300780012AA1020500", URDOS_ES10_FINE },
        { MIN "BF220B" "300980012AA10405000500", URDOS_ES10_NOT_TYPE },
        { MIN "BF2209" "300780012A81020500", URDOS_ES10_NOT_TYPE },
        { MIN "BF2209" "3007800180 A1020500", URDOS_ES10_NOT_TYPE },
        { MIN "BF2309" "300780012AA1020500", URDOS_ES10_FINE },
        { MIN "BF2307" "300580012AA100", URDOS_ES10_NOT_TYPE },
        /* iotSpecificMetadata: SGP.32 v1.3 names nothing in it; what is there is passed over. */
        { MIN "BF6403" "800100", URDOS_ES10_FINE },
    };

    CHECK_EQ_U(urdos_es10_metadata_decode(V_STORE_MIN, sizeof(V_STORE_MIN), &m), URDOS_ES10_FINE);
    CHECK(p->present == always && memcmp(p->iccid, ICCID, 10u) == 0 && p->provider_len == 8u && memcmp(p->provider, "Provider", 8u) == 0 &&
          p->name_len == 11u && memcmp(p->name, "Profile one", 11u) == 0);
    /* profileClass DEFAULT operational: absent, it is operational. */
    CHECK(p->profile_class == URDOS_ES10_CLASS_OPERATIONAL && !m.has_not_stored && !m.has_iot && m.result == 0u);

    CHECK_EQ_U(urdos_es10_metadata_decode(V_STORE_FULL, sizeof(V_STORE_FULL), &m), URDOS_ES10_FINE);
    CHECK_EQ_U(p->present, always | URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ICON | URDOS_ES10_HAS_NOTIFICATIONS | URDOS_ES10_HAS_OWNER |
                               URDOS_ES10_HAS_PPR | URDOS_ES10_HAS_SERVICE_DATA | URDOS_ES10_HAS_ECALL | URDOS_ES10_HAS_FALLBACK_ALLOWED |
                               URDOS_ES10_HAS_IOT);
    CHECK(p->icon_type == URDOS_ES10_ICON_JPG && p->icon_len == 300u && memcmp(p->icon, ICON, 300u) == 0 && p->profile_class == URDOS_ES10_CLASS_TEST);
    CHECK(p->ppr == (URDOS_ES10_BIT(URDOS_ES10_PPR1) | URDOS_ES10_BIT(URDOS_ES10_PPR2)) && !p->ecall && p->fallback_allowed && !p->fallback_attribute);
    CHECK(urdos_es10_operator_id_decode(p->owner, p->owner_len, &id) && memcmp(id.mcc_mnc, MCC_MNC, 3u) == 0 && id.gid1_len == 2u && id.gid2_len == 1u);
    /* Two vendor entries of 15 octets each stored, one of 11 not to be stored. */
    CHECK(p->service_data_len == 30u && p->service_data[0] == 0x30u && m.has_not_stored && m.not_stored_len == 11u && m.not_stored[0] == 0x30u &&
          m.has_iot);
    /* Two entries: 25 octets with the address of 17 characters, 27 with that of 19. */
    CHECK(p->notifications_len == 52u);

    /* The three mandatory members with one optional member, for each of the eleven. */
    CHECK_EQ_U(COUNT(V_STORE_WITH), 11u);
    for (i = 0u; i < COUNT(V_STORE_WITH); i++) {
        static const uint32_t added[11] = { URDOS_ES10_HAS_ICON_TYPE,
                                            URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ICON,
                                            0u,
                                            URDOS_ES10_HAS_NOTIFICATIONS,
                                            URDOS_ES10_HAS_OWNER,
                                            URDOS_ES10_HAS_OWNER | URDOS_ES10_HAS_PPR,
                                            URDOS_ES10_HAS_SERVICE_DATA,
                                            0u,
                                            URDOS_ES10_HAS_ECALL,
                                            URDOS_ES10_HAS_FALLBACK_ALLOWED,
                                            URDOS_ES10_HAS_IOT };

        CHECK_EQ_U(urdos_es10_metadata_decode(V_STORE_WITH[i].data, V_STORE_WITH[i].len, &m), URDOS_ES10_FINE);
        CHECK_EQ_U(p->present, always | added[i]);
        CHECK(m.has_not_stored == (i == 7u) && m.has_iot == (i == 10u));
        CHECK(p->profile_class == ((i == 2u) ? URDOS_ES10_CLASS_PROVISIONING : URDOS_ES10_CLASS_OPERATIONAL));
        CHECK(p->icon_type == ((i == 0u) ? URDOS_ES10_ICON_PNG : URDOS_ES10_ICON_JPG) && p->icon_len == 0u);
        CHECK(p->ecall == (i == 8u) && !p->fallback_allowed && p->ppr == ((i == 5u) ? URDOS_ES10_BIT(URDOS_ES10_PPR_UPDATE_CONTROL) : 0u));
        CHECK(p->notifications_len == 0u && p->service_data_len == 0u && m.not_stored_len == ((i == 7u) ? 30u : 0u));
        torture(d_store, V_STORE_WITH[i].data, V_STORE_WITH[i].len, URDOS_ES10_FINE);
    }
    /* A profileClass equal to its DEFAULT and written all the same: taken (this card's choice). */
    CHECK_EQ_U(urdos_es10_metadata_decode(V_STORE_CLASS_WRITTEN_DEFAULT, sizeof(V_STORE_CLASS_WRITTEN_DEFAULT), &m), URDOS_ES10_FINE);
    CHECK(p->profile_class == URDOS_ES10_CLASS_OPERATIONAL && p->present == always);

    /*
     * What the Local SM-DP+ shell sent in the traced download: the test profile's two names, a profileClass
     * written although it is the DEFAULT, and a notification address for enable, disable and delete each.
     */
    CHECK_EQ_U(urdos_es10_metadata_decode(V_TRACE_STORE, sizeof(V_TRACE_STORE), &m), URDOS_ES10_FINE);
    CHECK(p->present == (always | URDOS_ES10_HAS_NOTIFICATIONS) && memcmp(p->iccid, TRACED_ICCID, 10u) == 0 && p->provider_len == 31u &&
          p->name_len == 31u && memcmp(p->name, "GSMA Generic eUICC Test Profile", 31u) == 0 && p->profile_class == URDOS_ES10_CLASS_OPERATIONAL);
    {
        size_t at = 0u;
        uint32_t events = 0u;
        const uint8_t *address = NULL;
        uint32_t address_len = 0u;
        uint8_t event;

        for (event = URDOS_ES10_EVENT_ENABLE; event <= URDOS_ES10_EVENT_DELETE; event++) {
            CHECK_EQ_U(urdos_es10_notification_config_next(p->notifications, p->notifications_len, &at, &events, &address, &address_len),
                       URDOS_DER_IN_ITEM);
            CHECK(events == URDOS_ES10_BIT(event) && address_len == 15u && memcmp(address, "rsp.example.com", 15u) == 0);
        }
        CHECK_EQ_U(urdos_es10_notification_config_next(p->notifications, p->notifications_len, &at, &events, &address, &address_len),
                   URDOS_DER_IN_END);
    }
    torture(d_store, V_TRACE_STORE, sizeof(V_TRACE_STORE), URDOS_ES10_FINE);

    /* The verifications of SGP.22 v2.7 clause 5.5.3 and SGP.32 v1.3 clause 5.5 that the request alone decides. */
    CHECK_EQ_U(urdos_es10_metadata_decode(V_STORE_CLASS_3, sizeof(V_STORE_CLASS_3), &m), URDOS_ES10_RESULT);
    CHECK_EQ_U(m.result, URDOS_ES10_REASON_UNSUPPORTED_PROFILE_CLASS);
    CHECK_EQ_U(urdos_es10_metadata_decode(V_STORE_PPR_NO_OWNER, sizeof(V_STORE_PPR_NO_OWNER), &m), URDOS_ES10_RESULT);
    CHECK_EQ_U(m.result, URDOS_ES10_REASON_PPR_NOT_ALLOWED);
    CHECK_EQ_U(urdos_es10_metadata_decode(V_STORE_PPR_UNNAMED, sizeof(V_STORE_PPR_UNNAMED), &m), URDOS_ES10_RESULT);
    CHECK_EQ_U(m.result, URDOS_ES10_REASON_PPR_NOT_ALLOWED);
    CHECK_EQ_U(urdos_es10_metadata_decode(V_STORE_ICON_NO_TYPE, sizeof(V_STORE_ICON_NO_TYPE), &m), URDOS_ES10_RESULT);
    CHECK_EQ_U(m.result, URDOS_ES10_REASON_INCORRECT_INPUT_VALUES);
    CHECK_EQ_U(urdos_es10_metadata_decode(V_STORE_ICON_TYPE_2, sizeof(V_STORE_ICON_TYPE_2), &m), URDOS_ES10_RESULT);
    CHECK_EQ_U(m.result, URDOS_ES10_REASON_INCORRECT_INPUT_VALUES);
    CHECK_EQ_U(urdos_es10_metadata_decode(V_STORE_ECALL_FALLBACK, sizeof(V_STORE_ECALL_FALLBACK), &m), URDOS_ES10_RESULT);
    CHECK_EQ_U(m.result, URDOS_ES10_REASON_INCORRECT_INPUT_VALUES);
    CHECK_EQ_U(urdos_es10_metadata_decode(V_STORE_ECALL_NO_FALLBACK, sizeof(V_STORE_ECALL_NO_FALLBACK), &m), URDOS_ES10_FINE);
    CHECK(p->ecall && !p->fallback_allowed);
    /* Every reason this decode gives is one Table 4a authorises for Store Metadata. */
    CHECK(urdos_es10_pir_authorised(URDOS_ES10_BPP_STORE_METADATA, URDOS_ES10_REASON_UNSUPPORTED_PROFILE_CLASS) &&
          urdos_es10_pir_authorised(URDOS_ES10_BPP_STORE_METADATA, URDOS_ES10_REASON_PPR_NOT_ALLOWED) &&
          urdos_es10_pir_authorised(URDOS_ES10_BPP_STORE_METADATA, URDOS_ES10_REASON_INCORRECT_INPUT_VALUES));

    /* The bounds of the strings (characters) and of the icon (octets): the largest values, and one past each. */
    CHECK_EQ_U(urdos_es10_metadata_decode(V_STORE_LARGEST, sizeof(V_STORE_LARGEST), &m), URDOS_ES10_FINE);
    CHECK(p->provider_len == 128u && p->name_len == 256u && p->icon_len == 1024u);
    CHECK_EQ_U(urdos_es10_metadata_decode(V_STORE_PROVIDER_33, sizeof(V_STORE_PROVIDER_33), &m), URDOS_ES10_NOT_TYPE);
    CHECK_EQ_U(urdos_es10_metadata_decode(V_STORE_NAME_65, sizeof(V_STORE_NAME_65), &m), URDOS_ES10_NOT_TYPE);
    CHECK_EQ_U(urdos_es10_metadata_decode(V_STORE_ICON_1025, sizeof(V_STORE_ICON_1025), &m), URDOS_ES10_NOT_TYPE);
    /* A member of a later version of SGP.22 behind the last the card names: passed over. */
    CHECK_EQ_U(urdos_es10_metadata_decode(V_STORE_LATER_MEMBER, sizeof(V_STORE_LATER_MEMBER), &m), URDOS_ES10_FINE);
    CHECK_EQ_U(p->present, always);

    torture(d_store, V_STORE_MIN, sizeof(V_STORE_MIN), URDOS_ES10_FINE);
    torture(d_store, V_STORE_FULL, sizeof(V_STORE_FULL), URDOS_ES10_FINE);
    torture(d_store, V_STORE_LARGEST, sizeof(V_STORE_LARGEST), URDOS_ES10_FINE);
    torture(d_store, V_STORE_PPR_NO_OWNER, sizeof(V_STORE_PPR_NO_OWNER), URDOS_ES10_RESULT);
    run_crafted(d_store, 0x25u, cases, COUNT(cases));
#undef MIN
}

/* ---- the sizes: each is the length of an encoding made here, or of a vector ---- */

static void test_sizes(void)
{
    urdos_der_out out;
    urdos_es10_profile p;
    urdos_es10_pir pir;
    uint8_t request[80];
    static uint8_t four[256];
    static uint8_t dp_most[126] = { 0x80, 0x01, 0x2A, 0x04, 121 };
    static uint8_t signed_octets[200];
    size_t len = 0u;
    size_t mark;
    const uint8_t *data;
    unsigned i;

    for (i = 0u; i < sizeof(four); i += 4u) {
        memcpy(&four[i], "\xF0\x9F\x98\x80", 4u);
    }
    /* The largest request of each type. */
    CHECK_EQ_U(sizeof(V_ENABLE_REQ_AID), 26u);
    CHECK_EQ_U(sizeof(V_DISABLE_REQ_AID_REFRESH), 26u);
    CHECK_EQ_U(sizeof(V_DELETE_REQ_AID), 21u);
    CHECK_EQ_U(sizeof(V_NICKNAME_REQ_64), 277u);
    len = make(request, 0x28u, "810500FFFFFFFF");
    CHECK(len == 10u && d_list(request, len) == URDOS_ES10_FINE);
    CHECK_EQ_U(sizeof(V_RETRIEVE_REQ_SEQ_MAX), 12u);
    CHECK_EQ_U(sizeof(V_REMOVE_REQ_MAX), 10u);
    len = make(request, 0x2Du, "A0124F10A0000005591010FFFFFFFF8900001000 5C18 5A4F9F70909192939495B6B7B899BF229F7B9F269F67BF64");
    CHECK(len == 49u && d_profiles(request, len) == URDOS_ES10_FINE);
    /* StoreMetadataRequest with its strings and its icon at their largest: 1,439; the other bounded members add 21. */
    CHECK_EQ_U(sizeof(V_STORE_LARGEST), 1439u);

    /* A result and an error. */
    CHECK(V_ENABLE_RSP[0].len == 6u && V_PROFILES_ERROR[0].len == 6u && V_LIST_ERROR[0].len == 6u && V_RETRIEVE_ERROR[0].len == 6u &&
          V_NICKNAME_RSP[0].len == 6u && V_REMOVE_RSP[0].len == 6u);
    /* NotificationMetadata: 28 octets around the address when the sequence number takes five and the ICCID is there. */
    CHECK_EQ_U(sizeof(V_METADATA_4294967295_3_1), 28u + sizeof(ADDRESS) - 1u);

    /* ProfileInfo with every bounded member at its largest and the three unbounded ones at their smallest. */
    memset(&p, 0, sizeof(p));
    p.present = URDOS_ES10_HAS_EVERY;
    p.iccid = ICCID;
    p.aid = AID;
    p.aid_len = sizeof(AID);
    p.state = URDOS_ES10_STATE_ENABLED;
    p.nickname = four;
    p.nickname_len = 256u;
    p.provider = four;
    p.provider_len = 128u;
    p.name = four;
    p.name_len = 256u;
    p.icon_type = URDOS_ES10_ICON_PNG;
    p.icon = ICON;
    p.icon_len = 1024u;
    p.profile_class = URDOS_ES10_CLASS_OPERATIONAL;
    p.owner = (const uint8_t *)"\x80\x03\x00\xF1\x10";
    p.owner_len = 5u;
    p.dp_data = dp_most;
    p.dp_data_len = sizeof(dp_most);
    p.ppr = 0xFFFFFFFFu;
    p.ecall = true;
    p.fallback_attribute = true;
    p.fallback_allowed = true;
    begin(&out);
    urdos_es10_profiles_add(&out, &p, urdos_es10_members_default);
    CHECK(urdos_der_out_data(&out, &len) != NULL && len == 1723u);
    begin(&out);
    mark = urdos_der_out_mark(&out);
    urdos_es10_profiles_add(&out, &p, urdos_es10_members_default);
    urdos_es10_profiles_end(&out, mark);
    CHECK(urdos_der_out_data(&out, &len) != NULL && len == 1723u + 9u);
    begin(&out);
    urdos_es10_profiles_add(&out, &p, URDOS_ES10_HAS_EVERY);
    /* 1,873 for the members with a bound; 'B6 00', the owner's seven and 'BF22 00' are the least the other three take. */
    CHECK(urdos_der_out_data(&out, &len) != NULL && len == 1873u + 2u + 7u + 3u);

    /* ProfileInstallationResultData of a success: 75 octets around the address, the OID and the SIMA response while the whole stays below 128. */
    pir_base(&pir, true);
    pir.metadata.seq = 0xFFFFFFFFu;
    pir.success = true;
    pir.aid = AID;
    pir.aid_len = sizeof(AID);
    pir.sima_response = SIMA_OK;
    pir.sima_response_len = sizeof(SIMA_OK);
    begin(&out);
    urdos_es10_pir_data(&out, &pir);
    data = urdos_der_out_data(&out, &len);
    CHECK(data != NULL && len == 75u + (sizeof(ADDRESS) - 1u) + sizeof(OID) + sizeof(SIMA_OK));
    CHECK(len == 104u && len <= sizeof(signed_octets));
    if (data != NULL && len <= sizeof(signed_octets)) {
        size_t signed_len = len;

        /* The wrapper: the signature's 67 octets and a header of 4 once the whole is 128 octets or more. */
        memcpy(signed_octets, data, len);
        begin(&out);
        urdos_es10_pir_signed(&out, signed_octets, signed_len, SIGNATURE, sizeof(SIGNATURE));
        CHECK(urdos_der_out_data(&out, &len) != NULL && len == signed_len + 67u + 4u);
    }
    /* An OtherSignedNotification: a header of 4, the metadata, the signature's 67, the two certificates. */
    CHECK_EQ_U(sizeof(V_OTHER_SIGNED), 4u + sizeof(V_METADATA_127_1_1) + 67u + sizeof(V_CERT_EUICC) + sizeof(V_CERT_EUM));
}

/* ---- no room ---- */

typedef void builder(urdos_der_out *out);

static void b_result(urdos_der_out *out)
{
    urdos_es10_enable_response(out, URDOS_ES10_ENABLE_CAT_BUSY);
}

static void b_error(urdos_der_out *out)
{
    urdos_es10_profiles_error(out, URDOS_ES10_PROFILES_PROFILE_CHANGE_ONGOING);
}

static void b_metadata(urdos_der_out *out)
{
    urdos_es10_notification n;

    memset(&n, 0, sizeof(n));
    n.seq = 128u;
    n.event = URDOS_ES10_EVENT_DISABLE;
    n.iccid = ICCID;
    n.address = (const uint8_t *)ADDRESS;
    n.address_len = sizeof(ADDRESS) - 1u;
    urdos_es10_notification_metadata(out, &n);
}

static void b_pir_success(urdos_der_out *out)
{
    urdos_es10_pir pir;

    pir_base(&pir, true);
    pir.success = true;
    pir.aid = AID;
    pir.aid_len = sizeof(AID);
    pir.sima_response = SIMA_OK;
    pir.sima_response_len = sizeof(SIMA_OK);
    urdos_es10_pir_data(out, &pir);
}

static void b_pir_error(urdos_der_out *out)
{
    urdos_es10_pir pir;

    pir_base(&pir, true);
    pir.bpp_command = URDOS_ES10_BPP_LOAD_PROFILE_ELEMENTS;
    pir.reason = URDOS_ES10_REASON_PE_PROCESSING_ERROR;
    pir.sima_response = SIMA_ERROR;
    pir.sima_response_len = sizeof(SIMA_ERROR);
    urdos_es10_pir_data(out, &pir);
}

static void b_pir_signed(urdos_der_out *out)
{
    urdos_es10_pir_signed(out, V_PIR_DATA_SUCCESS, sizeof(V_PIR_DATA_SUCCESS), SIGNATURE, sizeof(SIGNATURE));
}

static void b_retrieve(urdos_der_out *out)
{
    size_t mark = urdos_der_out_mark(out);

    urdos_es10_retrieve_add_signed(out, V_METADATA_127_1_1, sizeof(V_METADATA_127_1_1), SIGNATURE, sizeof(SIGNATURE), V_CERT_EUICC,
                                   sizeof(V_CERT_EUICC), V_CERT_EUM, sizeof(V_CERT_EUM));
    urdos_es10_retrieve_add(out, V_PIR_SUCCESS, sizeof(V_PIR_SUCCESS));
    urdos_es10_retrieve_end(out, mark);
}

static void b_list(urdos_der_out *out)
{
    size_t mark = urdos_der_out_mark(out);

    urdos_es10_list_add(out, V_METADATA_300_3_0, sizeof(V_METADATA_300_3_0));
    urdos_es10_list_add(out, V_METADATA_127_1_1, sizeof(V_METADATA_127_1_1));
    urdos_es10_list_end(out, mark);
}

static void b_package_results(urdos_der_out *out)
{
    size_t mark = urdos_der_out_mark(out);

    urdos_es10_retrieve_add_package_result(out, V_PACKAGE_RESULT, sizeof(V_PACKAGE_RESULT));
    urdos_es10_retrieve_end_package_results(out, mark);
}

static void b_owner(urdos_der_out *out)
{
    urdos_es10_operator_id id;

    memset(&id, 0, sizeof(id));
    id.mcc_mnc = MCC_MNC;
    id.gid1 = MCC_MNC;
    id.gid1_len = 2u;
    id.gid2 = MCC_MNC;
    id.gid2_len = 1u;
    urdos_es10_operator_id_encode(out, &id);
}

/* Every capacity below what a response takes makes it void, the exact one holds it, and nothing is written outside. */
static void test_no_room(void)
{
    static builder *const builders[] = { b_result, b_error, b_metadata, b_pir_success, b_pir_error, b_pir_signed,
                                         b_retrieve, b_list, b_package_results, b_owner };
    urdos_der_out out;
    size_t b;

    for (b = 0u; b < COUNT(builders); b++) {
        size_t needed = 0u;
        size_t cap;
        bool held = true;

        begin(&out);
        builders[b](&out);
        CHECK(urdos_der_out_data(&out, &needed) != NULL && needed > 0u);
        memcpy(scratch, urdos_der_out_data(&out, &needed), needed);
        for (cap = 0u; cap <= needed; cap++) {
            size_t len = 0u;
            const uint8_t *data;

            memset(room, 0xEE, needed + 2u);
            urdos_der_out_begin(&out, &room[1], cap);
            builders[b](&out);
            data = urdos_der_out_data(&out, &len);
            held = held && (data != NULL) == (cap == needed) && room[0] == 0xEEu && room[cap + 1u] == 0xEEu;
            held = held && (data == NULL || (len == needed && memcmp(data, scratch, needed) == 0));
        }
        CHECK(held);
    }
}

/*
 * SGP.22 v3.1's enterpriseConfiguration [29] in a StoreMetadataRequest is kept whole for core/src/enterprise.c,
 * behind the v3.1 members before it ([26] rpmConfiguration, [27] hriServerAddress, [28] lprConfiguration), which
 * are passed over; without it, none. The configuration is PLAIN_A of tests/vectors/enterprise.inc (asn1tools').
 */
static void test_store_metadata_enterprise(void)
{
    static const char BD[] = "BD1F80092B0601040181FD590181124578616D706C6520456E7465727072697365";
    static const char *const before[] = { "", "BA00", "9B00", "BE00", "BC00", "BA00 9B00 BE00 BC00", "9F7B0100 BA00" };
    uint8_t request[200];
    uint8_t want[40];
    char content[300];
    size_t want_len = unhex(want, sizeof(want), BD);
    unsigned i;

    for (i = 0u; i < sizeof(before) / sizeof(before[0]); i++) {
        urdos_es10_metadata m;
        size_t n;

        (void)snprintf(content, sizeof(content), "5A0A988802214365870921F3 9100 9200 %s %s", before[i], BD);
        n = make(request, 0x25u, content);
        if (urdos_es10_metadata_decode(request, n, &m) != URDOS_ES10_FINE || m.enterprise == NULL || m.enterprise_len != want_len ||
            memcmp(m.enterprise, want, want_len) != 0) {
            CHECK(false);
            printf("  StoreMetadataRequest with 'BD' behind '%s': not kept whole\n", before[i]);
        }
    }
    {
        urdos_es10_metadata m;
        size_t n = make(request, 0x25u, "5A0A988802214365870921F3 9100 9200");

        CHECK_EQ_U(urdos_es10_metadata_decode(request, n, &m), URDOS_ES10_FINE);
        CHECK(m.enterprise == NULL && m.enterprise_len == 0u);
    }
    {
        /* Out of the order of the types: a v3.1 member behind 'BD', an SGP.32 member behind a v3.1 one. */
        static const char *const late[] = { "BD00 BA00", "BD00 9B00", "BC00 BE00", "BA00 9F7B0100" };
        urdos_es10_metadata m;

        for (i = 0u; i < sizeof(late) / sizeof(late[0]); i++) {
            size_t n;

            (void)snprintf(content, sizeof(content), "5A0A988802214365870921F3 9100 9200 %s", late[i]);
            n = make(request, 0x25u, content);
            CHECK_EQ_U(urdos_es10_metadata_decode(request, n, &m), URDOS_ES10_NOT_TYPE);
        }
    }
    printf("StoreMetadataRequest: enterpriseConfiguration kept whole, behind [26], [27], [30], [28] passed over and behind SGP.32's "
           "members; 4 out of order refused\n");
}

void test_es10_profile(void)
{
    unsigned i;

    for (i = 0u; i < sizeof(SIGNATURE); i++) {
        SIGNATURE[i] = (uint8_t)(i * 7u + 1u);
    }
    for (i = 0u; i < sizeof(ICON); i++) {
        ICON[i] = (uint8_t)(i * 3u);
    }
    test_member_table();
    test_result_tables();
    test_profiles_errors();
    test_pir_tables();
    test_state_requests();
    test_nickname();
    test_notification_metadata();
    test_notification_lists();
    test_pir();
    test_profiles_request();
    test_profiles_response();
    test_nested();
    test_store_metadata();
    test_store_metadata_enterprise();
    test_sizes();
    test_no_room();
}
