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
 * UrdOS tests: the ES10 codec of the eUICC's own data (core/src/es10_info.c).
 *
 * The reference is tests/vectors/es10_info.inc, written by tools/vectors/es10_info.py: every request and every response
 * of the set as asn1tools encodes it from pySim's SGP.22 module with the types of SGP.22 v2.7 put in and from the module
 * of SGP.32 v1.3, with the input each was made from; the named numbers and bits of the types as their text has them;
 * the tags of the two modules; the "Function (ES10x)" headings of the two documents. What no module can make is built
 * here by hand from ITU-T X.690 (02/2021): values that are not DER, members out of their place, requests that are cut.
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/es10_info.h"

#include "vectors/es10_info.inc"

/* The largest vector is the GetCerts response; a response is written into the middle of this, between guard octets. */
#define ROOM 2048u
#define GUARD 8u
static uint8_t arena[GUARD + ROOM + GUARD];
static uint8_t want[ROOM];
static uint8_t request[ROOM];

static bool guards_hold(size_t capacity)
{
    size_t i;

    for (i = 0u; i < GUARD; i++) {
        if (arena[i] != 0xEEu || arena[GUARD + capacity + i] != 0xEEu) {
            return false;
        }
    }
    return true;
}

/*
 * `call` writes a response with the writer `w`. It has to give `expected` octets in a buffer of exactly their number, be
 * refused in every smaller one without a write outside it, and come out the same before what a writer already holds.
 */
#define ENCODES(call, expected, expected_len)                                                                                         \
    do {                                                                                                                              \
        const uint8_t *expected_ = (expected);                                                                                        \
        size_t n_ = (expected_len);                                                                                                   \
        size_t capacity_;                                                                                                             \
        CHECK(n_ > 0u && n_ < ROOM);                                                                                                  \
        for (capacity_ = 0u; capacity_ <= n_ + 1u && n_ < ROOM; capacity_++) {                                                        \
            urdos_der_out w;                                                                                                          \
            size_t len_ = 0u;                                                                                                         \
            const uint8_t *data_;                                                                                                     \
            bool said_;                                                                                                               \
            memset(arena, 0xEE, sizeof(arena));                                                                                       \
            urdos_der_out_begin(&w, &arena[GUARD], capacity_);                                                                        \
            if (capacity_ == n_ + 1u) {                                                                                               \
                urdos_der_out_raw(&w, (const uint8_t *)"\x5A", 1u);                                                                   \
            }                                                                                                                         \
            said_ = (call);                                                                                                           \
            data_ = urdos_der_out_data(&w, &len_);                                                                                    \
            if (said_ != (capacity_ >= n_) || (data_ != NULL) != said_ || !guards_hold(capacity_)) {                                  \
                URDOS_TEST_FAIL("FAILED %s:%d: %s with room for %lu of %lu\n", __FILE__, __LINE__, #call, (unsigned long)capacity_,   \
                                (unsigned long)n_);                                                                                   \
            }                                                                                                                         \
            urdos_test_checks++;                                                                                                      \
            if (data_ != NULL) {                                                                                                      \
                CHECK(len_ == capacity_ && memcmp(data_, expected_, n_) == 0 && (capacity_ == n_ || data_[n_] == 0x5Au));             \
            }                                                                                                                         \
        }                                                                                                                             \
    } while (0)

/* `call` is refused in a buffer that has room for anything, and writes nothing a caller could take. */
#define REFUSED(call)                                                                                                                 \
    do {                                                                                                                              \
        urdos_der_out w;                                                                                                              \
        size_t len_ = 1u;                                                                                                             \
        memset(arena, 0xEE, sizeof(arena));                                                                                           \
        urdos_der_out_begin(&w, &arena[GUARD], ROOM);                                                                                 \
        CHECK(!(call));                                                                                                               \
        CHECK(urdos_der_out_data(&w, &len_) == NULL && len_ == 0u && guards_hold(ROOM));                                              \
    } while (0)

static size_t from_hex(const char *hex, uint8_t *bytes)
{
    size_t n = hex_bytes(hex, bytes, ROOM);

    CHECK(strlen(hex) == 2u * n && n < ROOM);
    return n;
}

/* ---- the function table ---- */

typedef struct {
    const char *name;
    uint8_t number;
    const char *type;
    const char *interface22;
    const char *clause22;
    const char *interface32;
    const char *clause32;
    urdos_es10_builder builder;
} function_row;

static const function_row FUNCTIONS[] = {
#define ROW(name, number, type, if22, clause22, if32, clause32, builder)                                                              \
    { #name, (number), type, if22, clause22, if32, clause32, URDOS_ES10_BUILDER_##builder },
    URDOS_ES10_FUNCTIONS(ROW)
#undef ROW
};
#define FUNCTION_COUNT (sizeof(FUNCTIONS) / sizeof(FUNCTIONS[0]))

typedef struct {
    int document;
    const char *type;
    unsigned number;
} module_tag;

static const module_tag MODULE_TAGS[] = {
#define ROW(document, type, number) { (document), type, (number) },
    ES10_MODULE_TAGS(ROW)
#undef ROW
};

typedef struct {
    int document;
    const char *clause;
    const char *interface;
    const char *name;
} heading;

static const heading HEADINGS[] = {
#define ROW(document, clause, interface, name) { (document), clause, interface, name },
    ES10_DOCUMENT_FUNCTIONS(ROW)
#undef ROW
};

/* The tag a module gives a type; 0 when the module has no such type with a tag. */
static unsigned module_tag_of(int document, const char *type)
{
    size_t i;

    for (i = 0u; i < sizeof(MODULE_TAGS) / sizeof(MODULE_TAGS[0]); i++) {
        if (MODULE_TAGS[i].document == document && strcmp(MODULE_TAGS[i].type, type) == 0) {
            return MODULE_TAGS[i].number;
        }
    }
    return 0u;
}

static void test_function_table(void)
{
    size_t i;
    size_t j;
    unsigned tags22 = 0u;
    unsigned tags32 = 0u;
    unsigned headings22 = 0u;
    unsigned headings32 = 0u;
    unsigned number;

    for (i = 0u; i < FUNCTION_COUNT; i++) {
        const function_row *row = &FUNCTIONS[i];
        const urdos_es10_function_row *found = urdos_es10_function_of(URDOS_ES10_TAG(row->number));
        bool in22 = row->interface22[0] != '\0';
        bool in32 = row->interface32[0] != '\0';
        bool is_function = strncmp(in22 ? row->interface22 : row->interface32, "ES10", 4u) == 0;

        CHECK(found != NULL && found->number == row->number && found->builder == row->builder);
        CHECK(found != NULL && found->sgp22 == in22 && found->sgp32 == in32);
        CHECK(in22 || in32);
        CHECK(in22 == (row->clause22[0] != '\0') && in32 == (row->clause32[0] != '\0'));
        /* The rows are in the order of their tags, each tag once. */
        CHECK(i == 0u || FUNCTIONS[i - 1u].number < row->number);
        /* The tag is the one the module gives the request's type: the SGP.22 module for a function SGP.22 has, else SGP.32's. */
        if (in22) {
            CHECK_EQ_U(module_tag_of(22, row->type), row->number);
        } else {
            CHECK_EQ_U(module_tag_of(32, row->type), row->number);
        }
        /* A function of both documents whose type SGP.32 prints again has the same tag there. */
        if (in22 && in32 && module_tag_of(32, row->type) != 0u) {
            CHECK_EQ_U(module_tag_of(32, row->type), row->number);
        }
        /* The clause and the interface are a heading of the document, except for the activation that is no ES10 function. */
        if (is_function) {
            bool found22 = !in22;
            bool found32 = !in32;

            tags22 += in22 ? 1u : 0u;
            tags32 += in32 ? 1u : 0u;
            for (j = 0u; j < sizeof(HEADINGS) / sizeof(HEADINGS[0]); j++) {
                const heading *h = &HEADINGS[j];

                bool is22 = strcmp(h->clause, row->clause22) == 0 && strcmp(h->interface, row->interface22) == 0;
                bool is32 = strcmp(h->clause, row->clause32) == 0 && strcmp(h->interface, row->interface32) == 0;

                found22 = found22 || (h->document == 22 && is22);
                found32 = found32 || (h->document == 32 && is32);
            }
            CHECK(found22 && found32);
        } else {
            CHECK(row->number == 0x42u && row->builder == URDOS_ES10_BUILDER_OPEN);
            CHECK(strcmp(row->clause22, "5.7.1") == 0 && strcmp(row->clause32, "3.8.4") == 0);
            CHECK_EQ_U(module_tag_of(32, "IpaeActivationRequest"), 0x42u);
        }
    }
    /* Every heading of the two documents has its row: 20 functions in SGP.22 v2.7 and 26 in SGP.32 v1.3,
     * GetEUICCInfo with two tags in each. */
    for (j = 0u; j < sizeof(HEADINGS) / sizeof(HEADINGS[0]); j++) {
        const heading *h = &HEADINGS[j];
        unsigned rows = 0u;

        for (i = 0u; i < FUNCTION_COUNT; i++) {
            const function_row *row = &FUNCTIONS[i];

            if (strcmp(h->clause, h->document == 22 ? row->clause22 : row->clause32) == 0 &&
                strcmp(h->interface, h->document == 22 ? row->interface22 : row->interface32) == 0) {
                rows++;
            }
        }
        CHECK_EQ_U(rows, strcmp(h->name, "GetEUICCInfo") == 0 ? 2u : 1u);
        headings22 += h->document == 22 ? 1u : 0u;
        headings32 += h->document == 32 ? 1u : 0u;
    }
    CHECK_EQ_U(headings22, 20u);
    CHECK_EQ_U(headings32, 26u);
    CHECK_EQ_U(tags22, 21u);
    CHECK_EQ_U(tags32, 27u);
    CHECK_EQ_U(FUNCTION_COUNT, 36u);

    /* No other tag is a function: every number under 'BF', and a function's number in another class or form. */
    for (number = 0u; number < 0x400u; number++) {
        bool is_row = false;

        for (i = 0u; i < FUNCTION_COUNT; i++) {
            is_row = is_row || FUNCTIONS[i].number == number;
        }
        CHECK((urdos_es10_function_of(URDOS_ES10_TAG(number)) != NULL) == is_row);
        CHECK(urdos_es10_function_of(URDOS_DER_TAG(URDOS_DER_CONTEXT, number)) == NULL);
        CHECK(urdos_es10_function_of(URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, number)) == NULL);
        CHECK(urdos_es10_function_of(URDOS_DER_TAG(URDOS_DER_APPLICATION_CONSTRUCTED, number)) == NULL);
        CHECK(urdos_es10_function_of(URDOS_DER_TAG(0xE0u, number)) == NULL);
    }
    /* What this file builds is what it has a codec for (the tests below); LoadCRL is the session's. */
    {
        const urdos_es10_function_row *crl = urdos_es10_function_of(URDOS_ES10_TAG(URDOS_ES10_LOAD_CRL));

        CHECK(crl != NULL && crl->builder == URDOS_ES10_BUILDER_SESSION && crl->sgp22 && !crl->sgp32);
    }
    for (i = 0u; i < FUNCTION_COUNT; i++) {
        static const uint8_t mine[] = { 0x20u, 0x22u, 0x2Eu, 0x34u, 0x3Cu, 0x3Eu, 0x3Fu, 0x43u, 0x56u, 0x64u, 0x65u };

        CHECK((FUNCTIONS[i].builder == URDOS_ES10_BUILDER_INFO) == (memchr(mine, FUNCTIONS[i].number, sizeof(mine)) != NULL));
    }
}

static void test_request_tag(void)
{
    static const struct {
        const char *hex;
        bool fine;
        uint32_t tag;
    } cases[] = {
        { "BF3C00", true, URDOS_ES10_TAG(0x3Cu) },
        /* The first block of a Bound Profile Package: 'BF36' claims the whole package, the block holds 'BF23' (SGP.22 v2.7
         * clause 2.5.5). */
        { "BF3682012CBF2308", true, URDOS_ES10_TAG(0x36u) },
        /* A tag is read whatever follows it, and when nothing does. */
        { "BF36", true, URDOS_ES10_TAG(0x36u) },
        { "BF3680", true, URDOS_ES10_TAG(0x36u) },
        { "30", true, URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE) },
        { "00", true, URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 0u) },
        { "5C015A", true, URDOS_DER_TAG(0x40u, 28u) },
        { "9F7F00", true, URDOS_DER_TAG(URDOS_DER_CONTEXT, 127u) },
        { "BF810000", true, URDOS_ES10_TAG(0x80u) },
        { "BFFFFF7F00", true, URDOS_ES10_TAG(0x1FFFFFu) },
        { "1F1F00", true, URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 31u) },
        /* Nothing, a tag that is cut, one not in its shortest form, one beyond three groups. */
        { "", false, 0u },
        { "BF", false, 0u },
        { "BF81", false, 0u },
        { "BFFFFF", false, 0u },
        { "BF1E00", false, 0u },
        { "BF800100", false, 0u },
        { "BFFFFFFF7F00", false, 0u },
        { "1F00", false, 0u },
    };
    size_t i;
    urdos_der_tag tag;

    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t n = from_hex(cases[i].hex, request);

        tag = 0xFFFFFFFFu;
        CHECK_EQ_U(urdos_es10_request_tag(request, n, &tag), cases[i].fine ? URDOS_ES10_FINE : URDOS_ES10_BAD);
        CHECK_EQ_U(tag, cases[i].fine ? cases[i].tag : 0xFFFFFFFFu);
    }
    CHECK_EQ_U(urdos_es10_request_tag(NULL, 0u, &tag), URDOS_ES10_BAD);
    CHECK_EQ_U(urdos_es10_request_tag(NULL, 3u, &tag), URDOS_ES10_BAD);
    CHECK_EQ_U(urdos_es10_request_tag(request, 3u, NULL), URDOS_ES10_BAD);
    /* Only the octets of the tag are looked at: a tag at the end of a buffer is read with nothing behind it. */
    {
        uint8_t edge[2] = { 0xBFu, 0x22u };

        CHECK(urdos_es10_request_tag(edge, 2u, &tag) == URDOS_ES10_FINE && tag == URDOS_ES10_TAG(0x22u));
        CHECK(urdos_es10_request_tag(edge, 1u, &tag) == URDOS_ES10_BAD);
    }
}

/* ---- requests ---- */

typedef enum {
    R_CONFIGURED_ADDRESSES,
    R_INFO1,
    R_INFO2,
    R_CHALLENGE,
    R_RAT,
    R_SET_DP_22,
    R_SET_DP_32,
    R_EID,
    R_RESET_22,
    R_RESET_32,
    R_CERTS,
    R_COUNT
} request_kind;

static const uint8_t KIND_NUMBER[R_COUNT] = { 0x3Cu, 0x20u, 0x22u, 0x2Eu, 0x43u, 0x3Fu, 0x65u, 0x3Eu, 0x34u, 0x64u, 0x56u };

static urdos_es10_octets last_address;
static urdos_es10_memory_reset last_reset;
static urdos_es10_certs last_certs;

static urdos_es10_status decode(request_kind kind, const uint8_t *data, size_t len)
{
    switch (kind) {
    case R_CONFIGURED_ADDRESSES:
        return urdos_es10_configured_addresses_request(data, len);
    case R_INFO1:
        return urdos_es10_euicc_info1_request(data, len);
    case R_INFO2:
        return urdos_es10_euicc_info2_request(data, len);
    case R_CHALLENGE:
        return urdos_es10_euicc_challenge_request(data, len);
    case R_RAT:
        return urdos_es10_rat_request(data, len);
    case R_SET_DP_22:
        return urdos_es10_set_default_dp_address_request(data, len, URDOS_ES10_SGP22, &last_address);
    case R_SET_DP_32:
        return urdos_es10_set_default_dp_address_request(data, len, URDOS_ES10_SGP32, &last_address);
    case R_EID:
        return urdos_es10_eid_request(data, len);
    case R_RESET_22:
        return urdos_es10_memory_reset_request(data, len, URDOS_ES10_SGP22, &last_reset);
    case R_RESET_32:
        return urdos_es10_memory_reset_request(data, len, URDOS_ES10_SGP32, &last_reset);
    case R_CERTS:
        return urdos_es10_certs_request(data, len, &last_certs);
    default:
        return URDOS_ES10_BAD;
    }
}

static uint8_t edge[ROOM];

/* What a decoder handed out is `len` octets at `where`, and they are `expected`. Only `where` is read. */
static bool octets_are(urdos_es10_octets got, const uint8_t *where, const uint8_t *expected, size_t len)
{
    return got.length == len && got.data == where && memcmp(where, expected, len) == 0;
}

/* The request at the end of a buffer, so that a read behind it is one the sanitizer sees. */
static urdos_es10_status decode_at_edge(request_kind kind, const uint8_t *data, size_t n)
{
    /* What an earlier request handed out is gone: a refused request leaves nothing to look at. */
    memset(&last_address, 0, sizeof(last_address));
    memset(&last_reset, 0, sizeof(last_reset));
    memset(&last_certs, 0, sizeof(last_certs));
    memcpy(&edge[sizeof(edge) - n], data, n);
    return decode(kind, &edge[sizeof(edge) - n], n);
}

static unsigned valid_requests;

/*
 * A request that is fine, held to what every decoder owes: nothing, one octet, every cut of it, a length that claims
 * one octet more than there is, an octet behind it, a length in the long form where the short one does, the indefinite
 * form, another function's decoder, and its tag in the primitive form are all refused; the tag is read from its head;
 * and the same members with a later version's member behind them are fine.
 */
static void holds_as_request(request_kind kind, const uint8_t *data, size_t n, urdos_es10_status status)
{
    static uint8_t copy[ROOM + 8u];
    size_t cut;
    urdos_der_tag tag = 0u;
    unsigned other;

    valid_requests++;
    CHECK(n >= 3u && n < 128u + 3u);
    CHECK_EQ_U(decode(kind, data, n), status);
    CHECK_EQ_U(decode_at_edge(kind, data, n), status);
    CHECK(urdos_es10_request_tag(data, n, &tag) == URDOS_ES10_FINE && tag == URDOS_ES10_TAG(KIND_NUMBER[kind]));
    CHECK(urdos_es10_function_of(tag) != NULL && urdos_es10_function_of(tag)->builder == URDOS_ES10_BUILDER_INFO);
    CHECK_EQ_U(decode(kind, NULL, 0u), URDOS_ES10_BAD);
    CHECK_EQ_U(decode(kind, NULL, n), URDOS_ES10_BAD);
    for (cut = 0u; cut < n; cut++) {
        /* The cut copy ends where its buffer ends, so a read past it is one the sanitizer sees. */
        memcpy(&copy[sizeof(copy) - cut], data, cut);
        if (decode(kind, &copy[sizeof(copy) - cut], cut) != URDOS_ES10_BAD) {
            URDOS_TEST_FAIL("FAILED %s:%d: request of kind %d cut to %lu of %lu is not refused\n", __FILE__, __LINE__, (int)kind,
                            (unsigned long)cut, (unsigned long)n);
        }
        urdos_test_checks++;
    }
    for (other = 0u; other < R_COUNT; other++) {
        if (KIND_NUMBER[other] != KIND_NUMBER[kind]) {
            CHECK_EQ_U(decode((request_kind)other, data, n), URDOS_ES10_BAD);
        }
    }
    /* The vectors here are short: the length is the third octet, in one octet. */
    if (data[2] < 0x7Fu && data[2] == n - 3u) {
        memcpy(copy, data, n);
        copy[2]++;
        CHECK_EQ_U(decode(kind, copy, n), URDOS_ES10_BAD);
        copy[2] = data[2];
        copy[n] = 0x00u;
        CHECK_EQ_U(decode(kind, copy, n + 1u), URDOS_ES10_BAD);
        copy[0] = 0x9Fu;
        CHECK_EQ_U(decode(kind, copy, n), URDOS_ES10_BAD);
        copy[0] = 0xBFu;
        copy[1] ^= 0x01u;
        CHECK_EQ_U(decode(kind, copy, n), URDOS_ES10_BAD);
        /* 'BF xx 81 LL': not the shortest length (ITU-T X.690 (02/2021) clause 10.1). */
        copy[0] = data[0];
        copy[1] = data[1];
        copy[2] = 0x81u;
        copy[3] = data[2];
        memcpy(&copy[4], &data[3], n - 3u);
        CHECK_EQ_U(decode(kind, copy, n + 1u), URDOS_ES10_BAD);
        /* 'BF xx 80 ... 00 00': the indefinite form. */
        copy[2] = 0x80u;
        memcpy(&copy[3], &data[3], n - 3u);
        copy[n] = 0x00u;
        copy[n + 1u] = 0x00u;
        CHECK_EQ_U(decode(kind, copy, n + 2u), URDOS_ES10_BAD);
        /* A member of a later version behind the members ('9F7F', then a constructed 'BF7F'), and a second after it. */
        if (data[2] < 0x70u) {
            static const uint8_t later[] = { 0x9Fu, 0x7Fu, 0x02u, 0x01u, 0x02u, 0xBFu, 0x7Fu, 0x03u, 0x80u, 0x01u, 0x00u };

            memcpy(copy, data, n);
            memcpy(&copy[n], later, sizeof(later));
            copy[2] = (uint8_t)(data[2] + 5u);
            CHECK_EQ_U(decode(kind, copy, n + 5u), status);
            copy[2] = (uint8_t)(data[2] + sizeof(later));
            CHECK_EQ_U(decode(kind, copy, n + sizeof(later)), status);
            /* What is behind the members has to be DER too: a member that is cut is refused. */
            copy[2] = (uint8_t)(data[2] + 4u);
            CHECK_EQ_U(decode(kind, copy, n + 4u), URDOS_ES10_BAD);
        }
    } else {
        CHECK(data[2] == 0x81u && data[3] == n - 4u);
    }
}

static request_kind kind_of(const char *name)
{
    static const char *const names[] = { "configured_addresses", "euicc_info1", "euicc_info2", "euicc_challenge", "rat" };
    unsigned i;

    for (i = 0u; i < 5u; i++) {
        if (strcmp(name, names[i]) == 0) {
            return (request_kind)i;
        }
    }
    CHECK(false);
    return R_COUNT;
}

static void expect(request_kind kind, const uint8_t *data, size_t n, urdos_es10_status status, const char *what)
{
    urdos_es10_status got = decode_at_edge(kind, data, n);

    if (got != status) {
        URDOS_TEST_FAIL("FAILED %s:%d: %s gives %d, expected %d\n", __FILE__, __LINE__, what, (int)got, (int)status);
    }
    urdos_test_checks++;
}

/* A request of `kind` built by hand, expected to give `status`. */
static void hand(request_kind kind, const char *hex, urdos_es10_status status)
{
    size_t n = from_hex(hex, request);

    expect(kind, request, n, status, hex);
}

/* The members `hex` in the tag of `kind`'s request. */
static void inside(request_kind kind, const char *hex, urdos_es10_status status)
{
    size_t n = hex_bytes(hex, &request[3], 120u);

    CHECK(strlen(hex) == 2u * n);
    request[0] = 0xBFu;
    request[1] = KIND_NUMBER[kind];
    request[2] = (uint8_t)n;
    expect(kind, request, n + 3u, status, hex);
}

/* One member, of the tag octet `tag` and the content `before` and `content` (hex), in the tag of `kind`'s request. */
static void member(request_kind kind, uint8_t tag, const char *before, const char *content, urdos_es10_status status)
{
    size_t n = hex_bytes(before, &request[5], 8u);

    n += hex_bytes(content, &request[5u + n], 100u);
    CHECK(strlen(before) + strlen(content) == 2u * n);
    request[0] = 0xBFu;
    request[1] = KIND_NUMBER[kind];
    request[2] = (uint8_t)(n + 2u);
    request[3] = tag;
    request[4] = (uint8_t)n;
    expect(kind, request, n + 5u, status, content);
}

static void test_requests_without_members(void)
{
    size_t n;

#define ROW(function, hex)                                                                                                            \
    n = from_hex(hex, request);                                                                                                       \
    holds_as_request(kind_of(#function), request, n, URDOS_ES10_FINE);
    ES10_NO_MEMBER_REQUESTS(ROW)
    /* The reference decodes these to the same request: a member it does not know behind the (no) members. */
    ES10_NO_MEMBER_REQUESTS_LATER(ROW)
#undef ROW
    /* A member that is not DER inside: its length claims more than the request has, or is not in its shortest form. */
    hand(R_CHALLENGE, "BF2E03800200", URDOS_ES10_BAD);
    hand(R_CHALLENGE, "BF2E0480810100", URDOS_ES10_BAD);
    hand(R_CHALLENGE, "BF2E0180", URDOS_ES10_BAD);
    hand(R_RAT, "BF43029F1F", URDOS_ES10_BAD);
    /* The outermost value in another class or form with the same number is not the request. */
    hand(R_RAT, "9F4300", URDOS_ES10_BAD);
    hand(R_RAT, "7F4300", URDOS_ES10_BAD);
    hand(R_INFO1, "3000", URDOS_ES10_BAD);
    hand(R_INFO1, "A000", URDOS_ES10_BAD);
}

static void test_set_default_dp_address_request(void)
{
    /* RFC 3629 clause 4, the edges of each row of UTF8-char: the first and the last sequence that is well-formed. */
    static const char *const well_formed[] = { "00", "7F", "C280", "DFBF", "E0A080", "E0BFBF", "E18080", "ECBFBF", "ED8080", "ED9FBF",
                                               "EE8080", "EFBFBF", "F0908080", "F0BFBFBF", "F1808080", "F3BFBFBF", "F4808080", "F48FBFBF",
                                               "41C3A9E282ACF09F9880" };
    /* And what is just outside them: a tail with no lead, 'C0' and 'C1', a form longer than the shortest, a surrogate, beyond
     * U+10FFFF, a cut. */
    static const char *const ill_formed[] = { "80", "BF", "C0", "C080", "C1BF", "C2", "C27F", "C2C0", "DF", "DFC0", "E0", "E080", "E09FBF",
                                              "E0A0", "E0A07F", "E0A0C0", "E1", "E180", "E17F80", "E1C080", "E180C0", "EDA080", "EDBFBF",
                                              "EE80", "EF80C0", "F0", "F08F8080", "F09080", "F0908000", "F0C08080", "F1", "F180",
                                              "F18080", "F1807F80", "F18080C0", "F4908080", "F4BF8080", "F5808080", "F8", "FC", "FE",
                                              "FF", "41C3", "C341", "6180" };
    size_t n;
    size_t address_len;
    unsigned i;
    unsigned form;
    urdos_es10_form other;

#define ROW(form_, hex, address)                                                                                                      \
    n = from_hex(hex, request);                                                                                                       \
    if (n < 131u) {                                                                                                                   \
        holds_as_request((form_) == URDOS_ES10_SGP22 ? R_SET_DP_22 : R_SET_DP_32, request, n, URDOS_ES10_FINE);                       \
    }                                                                                                                                 \
    last_address.data = NULL;                                                                                                         \
    CHECK_EQ_U(urdos_es10_set_default_dp_address_request(request, n, (form_), &last_address), URDOS_ES10_FINE);                       \
    address_len = from_hex(address, want);                                                                                            \
    CHECK(octets_are(last_address, &request[n - address_len], want, address_len));                                                    \
    /* The other document's function has another tag. */                                                                              \
    other = (form_) == URDOS_ES10_SGP22 ? URDOS_ES10_SGP32 : URDOS_ES10_SGP22;                                                        \
    CHECK_EQ_U(urdos_es10_set_default_dp_address_request(request, n, other, &last_address), URDOS_ES10_BAD);
    ES10_SET_DEFAULT_DP_ADDRESS_REQUESTS(ROW)
#undef ROW
    CHECK_EQ_U(urdos_es10_set_default_dp_address_request(request, n, URDOS_ES10_SGP32, NULL), URDOS_ES10_BAD);

    for (form = 0u; form < 2u; form++) {
        request_kind kind = form == 0u ? R_SET_DP_22 : R_SET_DP_32;

        for (i = 0u; i < sizeof(well_formed) / sizeof(well_formed[0]); i++) {
            member(kind, 0x80u, "", well_formed[i], URDOS_ES10_FINE);
        }
        /* Octets that are not UTF-8 are no UTF8String (ITU-T X.690 (02/2021) clause 8.23.10), alone and behind a character that is fine. */
        for (i = 0u; i < sizeof(ill_formed) / sizeof(ill_formed[0]); i++) {
            member(kind, 0x80u, "", ill_formed[i], URDOS_ES10_BAD);
            member(kind, 0x80u, "61", ill_formed[i], URDOS_ES10_BAD);
        }
        /* The member is not there; is there twice; is in the constructed form; has the tag of its type or another number;
         * comes behind a later version's member, once and a second time. */
        inside(kind, "", URDOS_ES10_BAD);
        inside(kind, "800161800162", URDOS_ES10_BAD);
        inside(kind, "A00161", URDOS_ES10_BAD);
        inside(kind, "0C0161", URDOS_ES10_BAD);
        inside(kind, "810161", URDOS_ES10_BAD);
        inside(kind, "8500800161", URDOS_ES10_BAD);
        inside(kind, "8001618500800162", URDOS_ES10_BAD);
        inside(kind, "8001618500", URDOS_ES10_FINE);
        CHECK(last_address.length == 1u && last_address.data != NULL && last_address.data[0] == 0x61u);
        /* A character that is cut at the string's end, with an octet behind the string that would complete it. */
        inside(kind, "8001C38500", URDOS_ES10_BAD);
        inside(kind, "8002E1828500", URDOS_ES10_BAD);
        inside(kind, "8003F09080BF7F00", URDOS_ES10_BAD);
        inside(kind, "800261C38500", URDOS_ES10_BAD);
        /* A member of the type's own number that is constructed is not passed over as a later version's. */
        inside(kind, "800161A0028000", URDOS_ES10_BAD);
    }
}

static void test_eid_request(void)
{
    size_t n;

#define ROW(hex)                                                                                                                      \
    n = from_hex(hex, request);                                                                                                       \
    holds_as_request(R_EID, request, n, URDOS_ES10_FINE);
    ES10_EID_REQUESTS(ROW)
#undef ROW
    /* Another tag list of one octet is a value of the type, and not one the function has: an error status word (SGP.22 v2.7
     * clause 5.7.20). */
#define ROW(hex)                                                                                                                      \
    n = from_hex(hex, request);                                                                                                       \
    holds_as_request(R_EID, request, n, URDOS_ES10_TAG_LIST);
    ES10_EID_REQUESTS_OTHER_TAG(ROW)
#undef ROW
    /* No tag list (the type has it always), one of no octet or of two (Octet1), constructed, in another class, twice. */
    hand(R_EID, "BF3E00", URDOS_ES10_BAD);
    hand(R_EID, "BF3E025C00", URDOS_ES10_BAD);
    hand(R_EID, "BF3E045C025A5A", URDOS_ES10_BAD);
    hand(R_EID, "BF3E037C015A", URDOS_ES10_BAD);
    hand(R_EID, "BF3E039C015A", URDOS_ES10_BAD);
    hand(R_EID, "BF3E031C015A", URDOS_ES10_BAD);
    hand(R_EID, "BF3E03DC015A", URDOS_ES10_BAD);
    hand(R_EID, "BF3E03800100", URDOS_ES10_BAD);
    hand(R_EID, "BF3E065C015A5C015A", URDOS_ES10_BAD);
    hand(R_EID, "BF3E0685015A5C015A", URDOS_ES10_BAD);
    hand(R_EID, "BF3E065C015A85015A", URDOS_ES10_FINE);
    hand(R_EID, "BF3E065C016B85015A", URDOS_ES10_TAG_LIST);
}

static void test_memory_reset_request(void)
{
    size_t n;
    unsigned form;

#define ROW(form_, hex, options_)                                                                                                     \
    n = from_hex(hex, request);                                                                                                       \
    holds_as_request((form_) == URDOS_ES10_SGP22 ? R_RESET_22 : R_RESET_32, request, n, URDOS_ES10_FINE);                             \
    memset(&last_reset, 0xA5, sizeof(last_reset));                                                                                    \
    CHECK_EQ_U(urdos_es10_memory_reset_request(request, n, (form_), &last_reset), URDOS_ES10_FINE);                                   \
    CHECK(last_reset.options == (options_) && !last_reset.unnamed);
    ES10_MEMORY_RESET_REQUESTS(ROW)
#undef ROW
    CHECK_EQ_U(urdos_es10_memory_reset_request(request, n, URDOS_ES10_SGP32, NULL), URDOS_ES10_BAD);

    /* What YggdraSIM's console sends before AddInitialEim: resetEimConfigData and resetImmediateEnableConfig. */
    hand(R_RESET_32, "BF640482020106", URDOS_ES10_FINE);
    CHECK(last_reset.options == (uint32_t)(URDOS_ES10_RESET_EIM_CONFIG_DATA | URDOS_ES10_RESET_IMMEDIATE_ENABLE_CONFIG));
    CHECK(!last_reset.unnamed);
    /* The same bits under SGP.22's tag are bits its list does not name; they are handed out and said to be unnamed. */
    hand(R_RESET_22, "BF340482020106", URDOS_ES10_FINE);
    CHECK(last_reset.options == 0x60u && last_reset.unnamed);
    hand(R_RESET_22, "BF340482020410", URDOS_ES10_FINE);
    CHECK(last_reset.options == 0x08u && last_reset.unnamed);
    hand(R_RESET_22, "BF3404820204F0", URDOS_ES10_FINE);
    CHECK(last_reset.options == 0x0Fu && last_reset.unnamed);
    /* Bits beyond SGP.32's seven, to the last of the 32 that are handed out, and beyond those. */
    hand(R_RESET_32, "BF640482020001", URDOS_ES10_FINE);
    CHECK(last_reset.options == 0x80u && last_reset.unnamed);
    hand(R_RESET_32, "BF64058203070080", URDOS_ES10_FINE);
    CHECK(last_reset.options == 0x100u && last_reset.unnamed);
    hand(R_RESET_32, "BF640782050080000001", URDOS_ES10_FINE);
    CHECK(last_reset.options == 0x80000001u && last_reset.unnamed);
    hand(R_RESET_32, "BF64088206078000000080", URDOS_ES10_FINE);
    CHECK(last_reset.options == 0x00000001u && last_reset.unnamed);
    hand(R_RESET_32, "BF640B8209000000000000000001", URDOS_ES10_FINE);
    CHECK(last_reset.options == 0u && last_reset.unnamed);

    for (form = 0u; form < 2u; form++) {
        request_kind kind = form == 0u ? R_RESET_22 : R_RESET_32;
        /* The content of resetOptions that is not a DER BIT STRING with named bits (ITU-T X.690 (02/2021) clauses 8.6.2 and 11.2). */
        static const char *const not_der[] = {
            "",         /* no initial octet (8.6.2) */
            "01",       /* no bit, and unused bits (8.6.2.3) */
            "07",       /* the same */
            "08",       /* more than seven unused bits (8.6.2.2) */
            "0880",     /* the same with an octet */
            "FF80",     /* the same */
            "2780",     /* 39 unused bits: a shift that wraps at 32 would read it as 7 */
            "4780",     /* 71 */
            "2000",     /* 32 */
            "0000",     /* a trailing 0 bit, eight of them (11.2.2) */
            "0700",     /* one bit, and it is 0 */
            "0580",     /* bit 0 set, bits 1 and 2 are trailing 0 bits */
            "05C0",     /* bits 0 and 1, bit 2 trailing */
            "00E0",     /* three bits said to be eight */
            "04E0",     /* three bits said to be four */
            "008000",   /* a trailing octet of 0 bits */
            "078000",   /* the same, one bit of it */
            "05E1",     /* an unused bit that is 1 (11.2.1) */
            "05F0",     /* the same, the first unused bit */
            "06E0",     /* the same: the third bit is unused */
            "01FF",     /* the same */
        };
        /* And what is: the last bit there is 1, the unused bits are 0. */
        static const struct {
            const char *content;
            uint32_t options;
        } der[] = { { "00", 0u }, { "0780", 1u }, { "0640", 2u }, { "06C0", 3u }, { "0520", 4u }, { "05E0", 7u }, { "05A0", 5u } };
        unsigned i;

        for (i = 0u; i < sizeof(not_der) / sizeof(not_der[0]); i++) {
            member(kind, 0x82u, "", not_der[i], URDOS_ES10_BAD);
        }
        for (i = 0u; i < sizeof(der) / sizeof(der[0]); i++) {
            member(kind, 0x82u, "", der[i].content, URDOS_ES10_FINE);
            CHECK(last_reset.options == der[i].options && !last_reset.unnamed);
        }
        /* No options member; twice; constructed; under [0] (a later version's member is not it); a BIT STRING with the tag of its
         * type; behind a later version's member, and before one. */
        inside(kind, "", URDOS_ES10_BAD);
        inside(kind, "820205E0820205E0", URDOS_ES10_BAD);
        inside(kind, "A20205E0", URDOS_ES10_BAD);
        inside(kind, "800205E0", URDOS_ES10_BAD);
        inside(kind, "030205E0", URDOS_ES10_BAD);
        inside(kind, "8301FF820205E0", URDOS_ES10_BAD);
        inside(kind, "820205E08301FF", URDOS_ES10_FINE);
        CHECK(last_reset.options == 7u);
    }
}

static void test_certs_request(void)
{
    size_t n;
    size_t key_len;

#define ROW(hex, has, key)                                                                                                            \
    n = from_hex(hex, request);                                                                                                       \
    holds_as_request(R_CERTS, request, n, URDOS_ES10_FINE);                                                                           \
    memset(&last_certs, 0xA5, sizeof(last_certs));                                                                                    \
    CHECK_EQ_U(urdos_es10_certs_request(request, n, &last_certs), URDOS_ES10_FINE);                                                   \
    key_len = from_hex(key, want);                                                                                                    \
    CHECK(last_certs.has_ci_pkid == (has));                                                                                           \
    CHECK((has) ? octets_are(last_certs.ci_pkid, &request[n - key_len], want, key_len)                                                \
                : (last_certs.ci_pkid.data == NULL && last_certs.ci_pkid.length == 0u));
    ES10_CERTS_REQUESTS(ROW)
#undef ROW
    CHECK_EQ_U(urdos_es10_certs_request(request, n, NULL), URDOS_ES10_BAD);
    /* A later version's member alone leaves the key identifier absent; the identifier twice, constructed, or behind such a member
     * is refused. */
    hand(R_CERTS, "BF5603810100", URDOS_ES10_FINE);
    CHECK(!last_certs.has_ci_pkid && last_certs.ci_pkid.data == NULL && last_certs.ci_pkid.length == 0u);
    hand(R_CERTS, "BF56068001AA8001BB", URDOS_ES10_BAD);
    hand(R_CERTS, "BF5603A001AA", URDOS_ES10_BAD);
    hand(R_CERTS, "BF56068101008001AA", URDOS_ES10_BAD);
    hand(R_CERTS, "BF56068001AA810100", URDOS_ES10_FINE);
    CHECK(last_certs.has_ci_pkid && last_certs.ci_pkid.length == 1u && last_certs.ci_pkid.data != NULL && last_certs.ci_pkid.data[0] == 0xAAu);
    hand(R_CERTS, "BF56030401AA", URDOS_ES10_FINE);
    CHECK(!last_certs.has_ci_pkid);
}

/* ---- the tables of named numbers ---- */

typedef struct {
    const char *name;
    unsigned value;
    bool sgp22;
    bool sgp32;
} named_row;

typedef struct {
    urdos_es10_form form;
    const char *member;
    const char *name;
    unsigned number;
} module_named;

static const module_named MODULE_NAMED[] = {
#define ROW(form, member, name, number) { (form), member, name, (number) },
    ES10_MODULE_NAMED(ROW)
#undef ROW
};

/* A table of this codec against the names and numbers the documents' types have for `member`: the same sets, form by form. */
static void table_is(const named_row *rows, size_t count, const char *member)
{
    size_t i;
    size_t j;
    unsigned form;

    for (form = 0u; form < 2u; form++) {
        unsigned in_module = 0u;
        unsigned in_table = 0u;

        for (j = 0u; j < sizeof(MODULE_NAMED) / sizeof(MODULE_NAMED[0]); j++) {
            if ((unsigned)MODULE_NAMED[j].form == form && strcmp(MODULE_NAMED[j].member, member) == 0) {
                bool found = false;

                in_module++;
                for (i = 0u; i < count; i++) {
                    found = found || (rows[i].value == MODULE_NAMED[j].number && (form == 0u ? rows[i].sgp22 : rows[i].sgp32));
                }
                CHECK(found);
            }
        }
        for (i = 0u; i < count; i++) {
            in_table += (form == 0u ? rows[i].sgp22 : rows[i].sgp32) ? 1u : 0u;
            CHECK(i == 0u || rows[i - 1u].value < rows[i].value);
        }
        CHECK_EQ_U(in_table, in_module);
    }
}

#define NAMED(name, value, sgp22, sgp32) { #name, (value), (sgp22), (sgp32) },
static const named_row SET_DP_RESULTS[] = { URDOS_ES10_SET_DEFAULT_DP_ADDRESS_RESULTS(NAMED) };
static const named_row RESET_RESULTS[] = { URDOS_ES10_MEMORY_RESET_RESULTS(NAMED) };
static const named_row RESET_EIM_RESULTS[] = { URDOS_ES10_RESET_EIM_RESULTS(NAMED) };
static const named_row RESET_IEC_RESULTS[] = { URDOS_ES10_RESET_IEC_RESULTS(NAMED) };
static const named_row CERTS_ERRORS[] = { URDOS_ES10_CERTS_ERRORS(NAMED) };
static const named_row CATEGORIES[] = { URDOS_ES10_EUICC_CATEGORIES(NAMED) };
static const named_row IPA_MODES[] = { URDOS_ES10_IPA_MODES(NAMED) };
static const named_row RESET_OPTIONS[] = { URDOS_ES10_RESET_OPTIONS(NAMED) };
#undef NAMED
#define ROWS(table) (table), sizeof(table) / sizeof((table)[0])

static bool is_named(const named_row *rows, size_t count, unsigned form, unsigned value)
{
    size_t i;

    for (i = 0u; i < count; i++) {
        if (rows[i].value == value) {
            return form == 0u ? rows[i].sgp22 : rows[i].sgp32;
        }
    }
    return false;
}

static void test_named_numbers(void)
{
    table_is(ROWS(SET_DP_RESULTS), "setDefaultDpAddressResult");
    table_is(ROWS(RESET_RESULTS), "resetResult");
    table_is(ROWS(RESET_EIM_RESULTS), "resetEimResult");
    table_is(ROWS(RESET_IEC_RESULTS), "resetImmediateEnableConfigResult");
    table_is(ROWS(CERTS_ERRORS), "getCertsError");
    table_is(ROWS(CATEGORIES), "euiccCategory");
    table_is(ROWS(IPA_MODES), "IpaMode");
    table_is(ROWS(RESET_OPTIONS), "resetOptions");
    CHECK_EQ_U(sizeof(RESET_OPTIONS) / sizeof(RESET_OPTIONS[0]), 7u);
    CHECK(URDOS_ES10_RESET_OPERATIONAL_PROFILES == 1 && URDOS_ES10_RESET_IMMEDIATE_ENABLE_CONFIG == 64);
    CHECK(URDOS_ES10_MEMORY_RESET_ECALL_ACTIVE == 104 && URDOS_ES10_CERTS_UNDEFINED_ERROR == 127);
}

/* ---- responses ---- */

static void test_configured_addresses_response(void)
{
    static uint8_t first[ROOM];
    static uint8_t second[ROOM];
    urdos_es10_configured_addresses in;
    size_t n;
    static const uint8_t not_utf8[] = { 0x61u, 0xC0u, 0x80u };
    /* Two characters; the second is cut when the first two or the first three octets are handed in. */
    static const uint8_t cut[] = { 0x61u, 0xF0u, 0x9Fu, 0x98u, 0x80u };

#define ROW(has, default_hex, root_hex, response)                                                                                     \
    memset(&in, 0, sizeof(in));                                                                                                       \
    in.has_default_dp_address = (has);                                                                                                \
    in.default_dp_address.length = from_hex(default_hex, first);                                                                         \
    in.default_dp_address.data = first;                                                                                               \
    in.root_ds_address.length = from_hex(root_hex, second);                                                                              \
    in.root_ds_address.data = second;                                                                                                 \
    n = from_hex(response, want);                                                                                                     \
    ENCODES(urdos_es10_configured_addresses_response(&w, &in), want, n);
    ES10_CONFIGURED_ADDRESSES_RESPONSES(ROW)
#undef ROW
    /* An address that is there with no octets is not an address that is not there: '80 00' against nothing. */
    memset(&in, 0, sizeof(in));
    in.has_default_dp_address = true;
    n = from_hex("BF3C0480008100", want);
    ENCODES(urdos_es10_configured_addresses_response(&w, &in), want, n);
    in.has_default_dp_address = false;
    /* A default address that is not there is not looked at. */
    in.default_dp_address.data = not_utf8;
    in.default_dp_address.length = sizeof(not_utf8);
    n = from_hex("BF3C028100", want);
    ENCODES(urdos_es10_configured_addresses_response(&w, &in), want, n);
    /* Not UTF-8, in either address; octets from nowhere; no input. */
    in.has_default_dp_address = true;
    REFUSED(urdos_es10_configured_addresses_response(&w, &in));
    in.has_default_dp_address = false;
    in.root_ds_address.data = not_utf8;
    in.root_ds_address.length = sizeof(not_utf8);
    REFUSED(urdos_es10_configured_addresses_response(&w, &in));
    in.root_ds_address.data = cut;
    for (in.root_ds_address.length = 2u; in.root_ds_address.length < sizeof(cut); in.root_ds_address.length++) {
        REFUSED(urdos_es10_configured_addresses_response(&w, &in));
    }
    n = from_hex("BF3C07810561F09F9880", want);
    ENCODES(urdos_es10_configured_addresses_response(&w, &in), want, n);
    in.root_ds_address.data = NULL;
    in.root_ds_address.length = 4u;
    REFUSED(urdos_es10_configured_addresses_response(&w, &in));
    REFUSED(urdos_es10_configured_addresses_response(&w, NULL));
    CHECK(!urdos_es10_configured_addresses_response(NULL, &in));
}

static void test_result_responses(void)
{
    size_t n;
    unsigned form;
    unsigned value;
    unsigned vectors = 0u;
    urdos_es10_memory_reset_results results;

#define ROW(form_, result, response)                                                                                                  \
    n = from_hex(response, want);                                                                                                     \
    CHECK(is_named(ROWS(SET_DP_RESULTS), (unsigned)(form_), (result)));                                                               \
    vectors++;                                                                                                                        \
    ENCODES(urdos_es10_set_default_dp_address_response(&w, (form_), (urdos_es10_set_default_dp_address_result)(result)), want, n);
    ES10_SET_DEFAULT_DP_ADDRESS_RESPONSES(ROW)
#undef ROW
    CHECK_EQ_U(vectors, 4u);
    CHECK(!urdos_es10_set_default_dp_address_response(NULL, URDOS_ES10_SGP22, URDOS_ES10_SET_DEFAULT_DP_ADDRESS_OK));

    vectors = 0u;
#define ROW(error, response)                                                                                                          \
    n = from_hex(response, want);                                                                                                     \
    CHECK(is_named(ROWS(CERTS_ERRORS), 1u, (error)));                                                                                 \
    vectors++;                                                                                                                        \
    ENCODES(urdos_es10_certs_error_response(&w, (urdos_es10_certs_error)(error)), want, n);
    ES10_CERTS_ERROR_RESPONSES(ROW)
#undef ROW
    CHECK_EQ_U(vectors, 2u);
    CHECK(!urdos_es10_certs_error_response(NULL, URDOS_ES10_CERTS_UNDEFINED_ERROR));

    vectors = 0u;
#define ROW(form_, result_, has_eim, eim, has_iec, iec, response)                                                                     \
    memset(&results, 0, sizeof(results));                                                                                             \
    results.result = (urdos_es10_memory_reset_result)(result_);                                                                       \
    results.has_eim_result = (has_eim);                                                                                               \
    results.eim_result = (urdos_es10_reset_eim_result)(eim);                                                                          \
    results.has_iec_result = (has_iec);                                                                                               \
    results.iec_result = (urdos_es10_reset_iec_result)(iec);                                                                          \
    n = from_hex(response, want);                                                                                                     \
    CHECK(is_named(ROWS(RESET_RESULTS), (unsigned)(form_), (result_)));                                                               \
    vectors++;                                                                                                                        \
    ENCODES(urdos_es10_memory_reset_response(&w, (form_), &results), want, n);
    ES10_MEMORY_RESET_RESPONSES(ROW)
#undef ROW
    /* Four results in SGP.22 and five in SGP.32, each eIM result and each immediate-enable result alone, and each pair. */
    CHECK_EQ_U(vectors, 4u + 5u + 4u + 3u + 12u);

    /* Every value a result could be given: one the form's type has no name for is refused, in each member. */
    for (form = 0u; form < 2u; form++) {
        urdos_es10_form f = form == 0u ? URDOS_ES10_SGP22 : URDOS_ES10_SGP32;

        for (value = 0u; value < 300u; value++) {
            urdos_der_out w;
            uint8_t small[16];

            urdos_der_out_begin(&w, small, sizeof(small));
            CHECK(urdos_es10_set_default_dp_address_response(&w, f, (urdos_es10_set_default_dp_address_result)value) ==
                  is_named(ROWS(SET_DP_RESULTS), form, value));
            memset(&results, 0, sizeof(results));
            results.result = (urdos_es10_memory_reset_result)value;
            urdos_der_out_begin(&w, small, sizeof(small));
            CHECK(urdos_es10_memory_reset_response(&w, f, &results) == is_named(ROWS(RESET_RESULTS), form, value));
            results.result = URDOS_ES10_MEMORY_RESET_OK;
            results.has_eim_result = true;
            results.eim_result = (urdos_es10_reset_eim_result)value;
            urdos_der_out_begin(&w, small, sizeof(small));
            CHECK(urdos_es10_memory_reset_response(&w, f, &results) == is_named(ROWS(RESET_EIM_RESULTS), form, value));
            results.has_eim_result = false;
            /* A result that is not there is not looked at. */
            urdos_der_out_begin(&w, small, sizeof(small));
            CHECK(urdos_es10_memory_reset_response(&w, f, &results));
            results.has_iec_result = true;
            results.iec_result = (urdos_es10_reset_iec_result)value;
            urdos_der_out_begin(&w, small, sizeof(small));
            CHECK(urdos_es10_memory_reset_response(&w, f, &results) == is_named(ROWS(RESET_IEC_RESULTS), form, value));
            if (form == 1u) {
                urdos_der_out_begin(&w, small, sizeof(small));
                CHECK(urdos_es10_certs_error_response(&w, (urdos_es10_certs_error)value) == is_named(ROWS(CERTS_ERRORS), 1u, value));
            }
        }
    }
    /* SGP.22's response has the one result: the two of SGP.32 are refused under 'BF34' whatever they hold. */
    memset(&results, 0, sizeof(results));
    results.has_eim_result = true;
    REFUSED(urdos_es10_memory_reset_response(&w, URDOS_ES10_SGP22, &results));
    results.has_eim_result = false;
    results.has_iec_result = true;
    REFUSED(urdos_es10_memory_reset_response(&w, URDOS_ES10_SGP22, &results));
    REFUSED(urdos_es10_memory_reset_response(&w, URDOS_ES10_SGP32, NULL));
    REFUSED(urdos_es10_set_default_dp_address_response(&w, URDOS_ES10_SGP32, (urdos_es10_set_default_dp_address_result)1));
    REFUSED(urdos_es10_certs_error_response(&w, (urdos_es10_certs_error)0));
    CHECK(!urdos_es10_memory_reset_response(NULL, URDOS_ES10_SGP32, &results));
}

static void test_octet16_responses(void)
{
    uint8_t value[URDOS_ES10_OCTET16];
    size_t n;

#define ROW(challenge, response)                                                                                                      \
    CHECK_EQ_U(hex_bytes(challenge, value, sizeof(value)), URDOS_ES10_OCTET16);                                                       \
    n = from_hex(response, want);                                                                                                     \
    ENCODES(urdos_es10_euicc_challenge_response(&w, value), want, n);
    ES10_EUICC_CHALLENGE_RESPONSES(ROW)
#undef ROW
#define ROW(eid, response)                                                                                                            \
    CHECK_EQ_U(hex_bytes(eid, value, sizeof(value)), URDOS_ES10_OCTET16);                                                             \
    n = from_hex(response, want);                                                                                                     \
    ENCODES(urdos_es10_eid_response(&w, value), want, n);
    ES10_EID_RESPONSES(ROW)
#undef ROW
    REFUSED(urdos_es10_euicc_challenge_response(&w, NULL));
    REFUSED(urdos_es10_eid_response(&w, NULL));
    CHECK(!urdos_es10_euicc_challenge_response(NULL, value));
    CHECK(!urdos_es10_eid_response(NULL, value));
}

static void test_euicc_info1_response(void)
{
    size_t n;
    urdos_es10_euicc_info1 in;

#define ROW(input, response)                                                                                                          \
    n = from_hex(response, want);                                                                                                     \
    ENCODES(urdos_es10_euicc_info1_response(&w, (input)), want, n);
    ES10_EUICC_INFO1_RESPONSES(ROW)
#undef ROW
    /* A list that is said to hold something and is nowhere; a key identifier that is nowhere; no input. */
    in = es10_info1_0;
    in.ci_pkid_verification = NULL;
    REFUSED(urdos_es10_euicc_info1_response(&w, &in));
    in = es10_info1_0;
    in.ci_pkid_signing = NULL;
    REFUSED(urdos_es10_euicc_info1_response(&w, &in));
    {
        urdos_es10_octets nowhere = { NULL, 20u };

        in = es10_info1_0;
        in.ci_pkid_signing = &nowhere;
        REFUSED(urdos_es10_euicc_info1_response(&w, &in));
    }
    REFUSED(urdos_es10_euicc_info1_response(&w, NULL));
    CHECK(!urdos_es10_euicc_info1_response(NULL, &es10_info1_0));
}

static void test_euicc_info2_response(void)
{
    size_t n;
    unsigned vectors = 0u;
    unsigned value;
    urdos_es10_euicc_info2 in;
    static uint8_t text[400];
    static const uint8_t not_utf8[] = { 0x61u, 0xEDu, 0xA0u, 0x80u };
    static const uint8_t none[1] = { 0u };
    urdos_es10_octets nowhere = { NULL, 20u };
    unsigned i;

#define ROW(name, form, input, response)                                                                                              \
    n = from_hex(response, want);                                                                                                     \
    vectors++;                                                                                                                        \
    ENCODES(urdos_es10_euicc_info2_response(&w, (form), (input)), want, n);
    ES10_EUICC_INFO2_RESPONSES(ROW)
#undef ROW
    CHECK(vectors >= 2u * (2u + 14u));

    /* The two forms of the same input differ in [20] alone: SGP.22's has no member, whatever the input holds for SGP.32's. */
    {
        urdos_der_out w;
        size_t len22 = 0u;
        size_t len32 = 0u;
        static uint8_t buffer22[ROOM];
        static uint8_t buffer32[ROOM];
        const uint8_t *data22;
        const uint8_t *data32;

        urdos_der_out_begin(&w, buffer22, sizeof(buffer22));
        CHECK(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &es10_info2_only_iotSpecificInfo_32));
        data22 = urdos_der_out_data(&w, &len22);
        urdos_der_out_begin(&w, buffer32, sizeof(buffer32));
        CHECK(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP32, &es10_info2_only_iotSpecificInfo_32));
        data32 = urdos_der_out_data(&w, &len32);
        CHECK(data22 != NULL && data32 != NULL && len32 > len22 && data22[len22 - 2u] == 0xB4u && data22[len22 - 1u] == 0x00u);
    }

    /* sasAcreditationNumber is 0 to 64 characters: 64 of four octets each are fine (a vector has them), 65 of one octet are not. */
    memset(text, 'x', sizeof(text));
    in = es10_info2_minimal_22;
    in.sas_accreditation_number.data = text;
    in.sas_accreditation_number.length = 65u;
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP32, &in));
    in.sas_accreditation_number.length = 64u;
    {
        urdos_der_out w;

        urdos_der_out_begin(&w, arena, sizeof(arena));
        CHECK(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));
    }
    /* 65 characters in 130 octets, and 64 in 128. */
    for (i = 0u; i < 130u; i += 2u) {
        text[i] = 0xC3u;
        text[i + 1u] = 0xA9u;
    }
    in.sas_accreditation_number.length = 130u;
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));
    in.sas_accreditation_number.length = 128u;
    {
        urdos_der_out w;

        urdos_der_out_begin(&w, arena, sizeof(arena));
        CHECK(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));
    }
    /* Each string that is not UTF-8; one that is not there is not looked at. */
    in = es10_info2_minimal_22;
    in.sas_accreditation_number.data = not_utf8;
    in.sas_accreditation_number.length = sizeof(not_utf8);
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));
    in = es10_info2_full_32;
    in.platform_label.data = not_utf8;
    in.platform_label.length = sizeof(not_utf8);
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP32, &in));
    in = es10_info2_full_32;
    in.discovery_base_url.data = not_utf8;
    in.discovery_base_url.length = sizeof(not_utf8);
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP32, &in));
    in = es10_info2_full_32;
    in.tre_product_reference.data = not_utf8;
    in.tre_product_reference.length = sizeof(not_utf8);
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP32, &in));
    in = es10_info2_minimal_22;
    in.platform_label.data = not_utf8;
    in.platform_label.length = sizeof(not_utf8);
    in.discovery_base_url = in.platform_label;
    in.tre_product_reference = in.platform_label;
    /* What comes out is the minimal vector's response. */
#define ROW(name, form, input, response)                                                                                              \
    if ((input) == &es10_info2_minimal_22) {                                                                                          \
        n = from_hex(response, want);                                                                                                 \
    }
    ES10_EUICC_INFO2_RESPONSES(ROW)
#undef ROW
    ENCODES(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in), want, n);

    /* additionalEuiccInfo is 0 to 32 octets (a vector has 32). */
    in = es10_info2_minimal_22;
    in.has_additional_euicc_info = true;
    in.additional_euicc_info.data = text;
    in.additional_euicc_info.length = 33u;
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));

    /* euiccCategory: the four values the type names, in both forms. ipaMode: SGP.32's two; SGP.22's lpaMode has no names. */
    for (value = 0u; value < 300u; value++) {
        urdos_der_out w;

        in = es10_info2_minimal_22;
        in.has_category = true;
        in.category = (urdos_es10_euicc_category)value;
        urdos_der_out_begin(&w, arena, sizeof(arena));
        CHECK(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in) == is_named(ROWS(CATEGORIES), 0u, value));
        urdos_der_out_begin(&w, arena, sizeof(arena));
        CHECK(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP32, &in) == is_named(ROWS(CATEGORIES), 1u, value));
        in.has_category = false;
        in.has_ipa_mode = true;
        in.ipa_mode = value;
        urdos_der_out_begin(&w, arena, sizeof(arena));
        CHECK(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));
        urdos_der_out_begin(&w, arena, sizeof(arena));
        CHECK(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP32, &in) == is_named(ROWS(IPA_MODES), 1u, value));
        /* A member that is not there is not looked at. */
        in.has_ipa_mode = false;
        in.category = (urdos_es10_euicc_category)value;
        urdos_der_out_begin(&w, arena, sizeof(arena));
        CHECK(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP32, &in));
    }

    /* iotSpecificInfo of SGP.32 has one version at least; SGP.22's has no member and looks at none. */
    in = es10_info2_minimal_22;
    in.has_iot_specific_info = true;
    in.iot_versions = none;
    in.iot_versions_count = 0u;
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP32, &in));
    in.iot_versions = NULL;
    in.iot_versions_count = 1u;
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP32, &in));
    {
        urdos_der_out w;

        urdos_der_out_begin(&w, arena, sizeof(arena));
        CHECK(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));
    }

    /* Lists and bit strings that are said to hold something and are nowhere. */
    in = es10_info2_minimal_22;
    in.ci_pkid_verification = NULL;
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));
    in = es10_info2_minimal_22;
    in.ci_pkid_signing = NULL;
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));
    in = es10_info2_minimal_22;
    in.ci_pkid_signing = &nowhere;
    in.ci_pkid_signing_count = 1u;
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));
    in = es10_info2_minimal_22;
    in.has_ci_pkid_signing_v3 = true;
    in.ci_pkid_signing_v3_count = 1u;
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));
    in = es10_info2_minimal_22;
    in.has_additional_profile_versions = true;
    in.additional_profile_versions_count = 2u;
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));
    in = es10_info2_minimal_22;
    in.uicc_capability.octets = NULL;
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));
    in = es10_info2_minimal_22;
    in.rsp_capability.octets = NULL;
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));
    in = es10_info2_minimal_22;
    in.has_forbidden_pprs = true;
    in.forbidden_pprs.count = 3u;
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));
    in = es10_info2_minimal_22;
    in.has_tre_properties = true;
    in.tre_properties.count = 3u;
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));
    in = es10_info2_minimal_22;
    in.ext_card_resource.data = NULL;
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));
    REFUSED(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP32, NULL));
    CHECK(!urdos_es10_euicc_info2_response(NULL, URDOS_ES10_SGP32, &es10_info2_minimal_32));
}

/*
 * A BIT STRING with named bits as the writer makes it (ITU-T X.690 (02/2021) clause 11.2), through the member that is
 * nothing else: treProperties. `count` bits of `octets` are looked at; what the content has to be is worked by hand.
 */
static void test_bit_strings(void)
{
    static const struct {
        const char *octets;
        size_t count;
        const char *content; /* the initial octet and what follows */
    } cases[] = {
        { "00", 0u, "00" },         /* no bit: the initial octet alone (clause 11.2.2, NOTE 2) */
        { "FF", 0u, "00" },         /* no bit is looked at */
        { "00", 8u, "00" },         /* none set */
        { "000000", 24u, "00" },
        { "80", 1u, "0780" },
        { "80", 8u, "0780" },       /* seven trailing 0 bits removed */
        { "FF", 1u, "0780" },       /* what is behind the last bit looked at is not in the value */
        { "FF", 3u, "05E0" },
        { "FF", 7u, "01FE" },
        { "FF", 8u, "00FF" },
        { "01", 8u, "0001" },
        { "0100", 16u, "0001" },    /* a trailing octet of 0 bits removed */
        { "0080", 16u, "070080" },
        { "0080", 9u, "070080" },
        { "0080", 8u, "00" },
        { "FFFF", 9u, "07FF80" },
        { "A5A5A5", 24u, "00A5A5A5" },
        { "A5A5A5", 23u, "02A5A5A4" },
        { "A5A5A5", 22u, "02A5A5A4" },
        { "A5A5A5", 21u, "05A5A5A0" },
        { "00000010", 32u, "0400000010" },
    };
    unsigned i;

    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t octets[8];
        uint8_t content[8];
        size_t content_len = hex_bytes(cases[i].content, content, sizeof(content));
        urdos_es10_euicc_info2 in = es10_info2_minimal_22;
        urdos_der_out w;
        size_t len = 0u;
        const uint8_t *data;

        (void)hex_bytes(cases[i].octets, octets, sizeof(octets));
        in.has_tre_properties = true;
        in.tre_properties.octets = octets;
        in.tre_properties.count = cases[i].count;
        urdos_der_out_begin(&w, arena, sizeof(arena));
        CHECK(urdos_es10_euicc_info2_response(&w, URDOS_ES10_SGP22, &in));
        data = urdos_der_out_data(&w, &len);
        /* The last member of this input: '8D', its length, the content. */
        CHECK(data != NULL && len > content_len + 2u && data[len - content_len - 2u] == 0x8Du && data[len - content_len - 1u] == content_len);
        CHECK(data != NULL && len > content_len + 2u && memcmp(&data[len - content_len], content, content_len) == 0);
    }
}

static void test_rat_response(void)
{
    size_t n;
    urdos_es10_rat_rule rules[3];
    urdos_es10_operator operators[2];

#define ROW(name, rules_, count, response)                                                                                            \
    n = from_hex(response, want);                                                                                                     \
    ENCODES(urdos_es10_rat_response(&w, (rules_), (count)), want, n);
    ES10_RAT_RESPONSES(ROW)
#undef ROW
    /* Rules, operators, bits or a gid said to be there and nowhere. */
    REFUSED(urdos_es10_rat_response(&w, NULL, 1u));
    memcpy(rules, es10_rat_three, sizeof(rules));
    rules[1].allowed_operators = NULL;
    REFUSED(urdos_es10_rat_response(&w, rules, 3u));
    memcpy(rules, es10_rat_three, sizeof(rules));
    rules[2].ppr_ids.octets = NULL;
    REFUSED(urdos_es10_rat_response(&w, rules, 3u));
    memcpy(rules, es10_rat_three, sizeof(rules));
    rules[0].ppr_flags.octets = NULL;
    REFUSED(urdos_es10_rat_response(&w, rules, 3u));
    memcpy(rules, es10_rat_three, sizeof(rules));
    memcpy(operators, es10_rat_three_operators1, sizeof(operators));
    operators[0].gid2.data = NULL;
    rules[1].allowed_operators = operators;
    REFUSED(urdos_es10_rat_response(&w, rules, 3u));
    memcpy(operators, es10_rat_three_operators0, sizeof(operators));
    operators[1].gid1.data = NULL;
    rules[1].allowed_operators = es10_rat_three_operators1;
    rules[0].allowed_operators = operators;
    REFUSED(urdos_es10_rat_response(&w, rules, 3u));
    /* A gid that is not there is not looked at, and the first two rules alone are the table's first two. */
    operators[1].gid1.data = es10_rat_three_operators0[1].gid1.data;
    operators[0].gid2.length = 9u;
    {
        urdos_der_out w;
        size_t len = 0u;
        const uint8_t *data;

        urdos_der_out_begin(&w, arena, sizeof(arena));
        CHECK(urdos_es10_rat_response(&w, rules, 2u));
        data = urdos_der_out_data(&w, &len);
        /* The reference's table of three without its last rule, 11 octets, off the two lengths. */
        n = from_hex("BF4343A041301B80020640A1123005800300F1103009800300F11081020102820100"
                     "302280020520A118300A800399F9998203AABBCC300A800300F110810082010582020780",
                     want);
        CHECK(data != NULL && len == n && memcmp(data, want, n) == 0);
    }
    CHECK(!urdos_es10_rat_response(NULL, es10_rat_one, 1u));
}

static void test_certs_response(void)
{
    static uint8_t copy[ROOM];
    urdos_es10_octets bad;
    size_t cut;

    CHECK(es10_certs_response.length < ROOM && es10_certificate_eum.length < ROOM);
    ENCODES(urdos_es10_certs_response(&w, es10_certificate_eum, es10_certificate_euicc), es10_certs_response.data, es10_certs_response.length);
    /* The two certificates the other way round are another response. */
    {
        urdos_der_out w;
        size_t len = 0u;
        const uint8_t *data;

        urdos_der_out_begin(&w, arena, sizeof(arena));
        CHECK(urdos_es10_certs_response(&w, es10_certificate_euicc, es10_certificate_eum));
        data = urdos_der_out_data(&w, &len);
        CHECK(data != NULL && len == es10_certs_response.length && memcmp(data, es10_certs_response.data, len) != 0);
    }
    /* A certificate is one SEQUENCE and nothing else: none, every cut of it, an octet behind it, another tag, a length that claims more. */
    bad.data = NULL;
    bad.length = 0u;
    REFUSED(urdos_es10_certs_response(&w, bad, es10_certificate_euicc));
    REFUSED(urdos_es10_certs_response(&w, es10_certificate_eum, bad));
    bad.length = es10_certificate_eum.length;
    REFUSED(urdos_es10_certs_response(&w, bad, es10_certificate_euicc));
    for (cut = 1u; cut < es10_certificate_euicc.length; cut += (cut < 8u) ? 1u : 37u) {
        memcpy(&copy[sizeof(copy) - cut], es10_certificate_euicc.data, cut);
        bad.data = &copy[sizeof(copy) - cut];
        bad.length = cut;
        REFUSED(urdos_es10_certs_response(&w, es10_certificate_eum, bad));
        REFUSED(urdos_es10_certs_response(&w, bad, es10_certificate_eum));
    }
    memcpy(copy, es10_certificate_eum.data, es10_certificate_eum.length);
    copy[es10_certificate_eum.length] = 0x00u;
    bad.data = copy;
    bad.length = es10_certificate_eum.length + 1u;
    REFUSED(urdos_es10_certs_response(&w, bad, es10_certificate_euicc));
    bad.length = es10_certificate_eum.length;
    copy[0] = 0x31u;
    REFUSED(urdos_es10_certs_response(&w, bad, es10_certificate_euicc));
    copy[0] = 0x10u;
    REFUSED(urdos_es10_certs_response(&w, bad, es10_certificate_euicc));
    copy[0] = 0xA5u;
    REFUSED(urdos_es10_certs_response(&w, bad, es10_certificate_euicc));
    copy[0] = 0x30u;
    CHECK(copy[1] == 0x82u);
    copy[3]++;
    REFUSED(urdos_es10_certs_response(&w, bad, es10_certificate_euicc));
    copy[3]--;
    {
        urdos_der_out w;

        urdos_der_out_begin(&w, arena, sizeof(arena));
        CHECK(urdos_es10_certs_response(&w, bad, es10_certificate_euicc));
    }
    CHECK(!urdos_es10_certs_response(NULL, es10_certificate_eum, es10_certificate_euicc));
}

void test_es10_info(void)
{
    test_function_table();
    test_request_tag();
    test_requests_without_members();
    test_set_default_dp_address_request();
    test_eid_request();
    test_memory_reset_request();
    test_certs_request();
    /* Every request of the reference went through holds_as_request: ten with no member, the addresses below 128 octets, the tag
     * lists, the options, the key identifiers. */
    CHECK_EQ_U(valid_requests, 10u + 8u + 6u + 8u + 128u + 4u);
    test_named_numbers();
    test_configured_addresses_response();
    test_result_responses();
    test_octet16_responses();
    test_euicc_info1_response();
    test_euicc_info2_response();
    test_bit_strings();
    test_rat_response();
    test_certs_response();
}
