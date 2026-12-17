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
 * UrdOS tests: the codec of the eIM's packages and of the IPA's own functions (core/src/eim_codec.c).
 *
 * The octets are a second implementation's: tools/vectors/eim_codec.py has asn1tools encode every request and every
 * response from the ASN.1 module of GSMA SGP.32 v1.3, reads each back and writes tests/vectors/eim_codec.inc. Here the
 * codec reads what asn1tools wrote and has to write what asn1tools wrote, octet for octet; the tables of result codes
 * are held to the module's named numbers both ways. What asn1tools cannot write (a request that is not DER, a member
 * out of its order, a member the module has in every value left out) is in VEC_CASES with the outcome owed.
 *
 * A request is read at the very end of a buffer, so that one octet read behind it is seen by the address sanitizer.
 */
#include <string.h>

#include "check.h"
#include "urdos/eim_codec.h"

typedef struct {
    const char *prefix;
    const char *place;
} vec_set;
typedef struct {
    const char *set;
    const char *name;
    unsigned value;
} vec_number;
typedef struct {
    const char *set;
    unsigned code;
    const char *hex;
} vec_code;
typedef struct {
    const char *eim_id;
    const char *fqdn;
    int id_type; /* -1: absent */
    int counter_state;
    unsigned long counter;
    int token_state;
    unsigned long token;
    int key_kind;
    const char *key;
    int tls_kind;
    const char *tls;
    int protocols; /* -1: absent */
    const char *ci_pkid;
    int indirect;
    const char *proprietary;
    int initial_code; /* what AddInitialEim, addEim and updateEim answer for this entry; 0: nothing */
    int add_code;
    int update_code;
} vec_config;
typedef struct {
    unsigned kind;
    int status;
    int code;
    const char *iccid;
    int rollback;
    int search;
    const char *criterion;
    int profile_class;
    const char *tag_list;
    const char *iot_tag_list;
    int enable;
    const char *oid;
    const char *smdp_address;
    const char *address;
    const char *eim_id;
    int config; /* a row of VEC_CONFIGS, or -1 */
} vec_operation;
typedef struct {
    const char *name;
    const char *hex;
    const char *signed_hex;
    const char *eim_id;
    const char *eid;
    int counter_state;
    unsigned long counter;
    const char *tid;
    int eco;
    const char *signature;
    int first;
    int count;
} vec_package;
typedef struct {
    const char *name;
    int function;
    const char *hex;
    int status;
    int code;
} vec_case;
typedef struct {
    int function;
    const char *hex;
    int refresh;
} vec_refresh;
typedef struct {
    const char *hex;
    int enable;
    const char *oid;
    const char *address;
} vec_immediate;
typedef struct {
    const char *eim_id;
    int id_type; /* -1: absent */
} vec_id_info;
typedef struct {
    int kind;
    int with_data;
    unsigned code;
    unsigned long token;
    const char *content;
    int first_eim;
    int eim_count;
} vec_result;
typedef struct {
    const char *name;
    const char *hex;
    const char *tbs;
    const char *eim_id;
    unsigned long counter;
    const char *tid;
    unsigned long seq;
    int first;
    int count;
    const char *signature;
    int form; /* 0: the result, 1: the signed error */
    unsigned code;
} vec_answer;
typedef struct {
    const char *hex;
    const char *eim_id;
    const char *tid;
    int with_token;
    unsigned long token;
    unsigned code;
} vec_unsigned;
typedef struct {
    unsigned long token;
    const char *hex;
} vec_token;
typedef struct {
    int with_token;
    unsigned long token;
} vec_added;
typedef struct {
    const char *name;
    const char *hex;
    int first;
    int count;
} vec_added_list;
typedef struct {
    const char *hex;
    const char *package_result;
} vec_rollback;
typedef struct {
    const char *hex;
    const char *params;
} vec_connectivity;
typedef struct {
    const char *name;
    const char *hex;
    int status;
    int code;
    int first;
    int count;
} vec_add_initial;
typedef struct {
    const char *name;
    const char *hex;
    const char *eim_id;
} vec_get_config;
typedef struct {
    const char *name;
    const char *hex;
    int first;
    int count;
} vec_config_list;

enum {
    F_PACKAGE,
    F_PSMO,
    F_ECO,
    F_GET_CONFIG,
    F_ADD_INITIAL,
    F_IMMEDIATE_ENABLE,
    F_ROLLBACK,
    F_EXECUTE_FALLBACK,
    F_RETURN_FROM_FALLBACK,
    F_CONFIGURE_IMMEDIATE,
    F_CONNECTIVITY,
    F_COUNT
};

#include "vectors/eim_codec.inc"

/* ---- octets ---- */

/* What the vectors of one case are turned into: given back whole at the next case. */
static uint8_t arena[32768];
static size_t arena_used;
/* A request stands at the end of this, so that nothing of the buffer is behind it. */
static uint8_t edge[8192];
/* Where the codec writes. */
static uint8_t output[8192];

static uint8_t nibble(char c)
{
    return (uint8_t)((c <= '9') ? c - '0' : c - 'A' + 10);
}

/* The octets of a hex string in the arena; NULL for no string. An empty string is a place with nothing at it. */
static const uint8_t *octets(const char *hex, size_t *len)
{
    uint8_t *start = &arena[arena_used];
    size_t n;

    *len = 0u;
    if (hex == NULL) {
        return NULL;
    }
    n = strlen(hex) / 2u;
    if (n > sizeof(arena) - arena_used - 1u) {
        URDOS_TEST_FAIL("FAILED %s:%d: the arena is too small\n", __FILE__, __LINE__);
        return NULL;
    }
    for (size_t i = 0u; i < n; i++) {
        start[i] = (uint8_t)((nibble(hex[2u * i]) << 4) | nibble(hex[2u * i + 1u]));
    }
    arena_used += n + 1u;
    *len = n;
    return start;
}

static urdos_eim_octets given(const char *hex)
{
    urdos_eim_octets o;
    size_t len;

    o.data = octets(hex, &len);
    o.length = (uint32_t)len;
    return o;
}

/* A request, moved to the end of the edge buffer. */
static const uint8_t *at_edge(const uint8_t *data, size_t len)
{
    uint8_t *place = &edge[sizeof(edge) - len];

    if (len > 0u) {
        memmove(place, data, len);
    }
    return place;
}

static const uint8_t *request_of(const char *hex, size_t *len)
{
    const uint8_t *data = octets(hex, len);

    return at_edge(data, *len);
}

static bool is_hex(const uint8_t *data, size_t len, const char *hex)
{
    if (strlen(hex) != 2u * len) {
        return false;
    }
    for (size_t i = 0u; i < len; i++) {
        if (data[i] != (uint8_t)((nibble(hex[2u * i]) << 4) | nibble(hex[2u * i + 1u]))) {
            return false;
        }
    }
    return true;
}

/* A member as the vector has it: not there for no string, there and empty for an empty one. */
static bool same(urdos_eim_octets got, const char *hex)
{
    if (hex == NULL) {
        return got.data == NULL && got.length == 0u;
    }
    return got.data != NULL && is_hex(got.data, got.length, hex);
}

static bool wrote(const urdos_der_out *w, const char *hex)
{
    size_t len = 0u;
    const uint8_t *data = urdos_der_out_data(w, &len);

    return data != NULL && is_hex(data, len, hex);
}

static bool refused(const urdos_der_out *w)
{
    size_t len = 1u;

    return urdos_der_out_data(w, &len) == NULL && len == 0u;
}

static bool inside(const uint8_t *p, const uint8_t *data, size_t len)
{
    return p >= data && p <= data + len;
}

/* ---- the tables against the module's ---- */

static const vec_number CODE_ROWS[] = {
#define X(SET, NAME, VALUE) { #SET, #NAME, VALUE },
    URDOS_EIM_CODE_TABLE(X)
#undef X
};
static const vec_set SET_ROWS[] = {
#define X(SET, PLACE) { #SET, PLACE },
    URDOS_EIM_CODE_SETS(X)
#undef X
};
static const vec_number PROTOCOL_ROWS[] = {
#define X(NAME, BIT) { "PROTOCOL", #NAME, BIT },
    URDOS_EIM_PROTOCOL_TABLE(X)
#undef X
};
static const vec_number PSMO_ROWS[] = {
#define X(NAME, NUMBER) { "PSMO", #NAME, NUMBER },
    URDOS_EIM_PSMO_TABLE(X)
#undef X
};
static const vec_number ECO_ROWS[] = {
#define X(NAME, NUMBER) { "ECO", #NAME, NUMBER },
    URDOS_EIM_ECO_TABLE(X)
#undef X
};
static const vec_number RESULT_ROWS[] = {
#define X(NAME, NUMBER, SET) { "RESULT", #NAME, NUMBER },
    URDOS_EIM_RESULT_TABLE(X)
#undef X
};
#define ROWS(a) (sizeof(a) / sizeof((a)[0]))

/* Row for row: the card's table is the module's, none more and none less. */
static void same_rows(const vec_number *mine, size_t count, const vec_number *module, unsigned module_count)
{
    CHECK_EQ_U(count, module_count);
    for (size_t i = 0u; i < count && i < module_count; i++) {
        CHECK(strcmp(mine[i].set, module[i].set) == 0 && strcmp(mine[i].name, module[i].name) == 0 && mine[i].value == module[i].value);
    }
}

static int set_of(const char *prefix)
{
    for (size_t i = 0u; i < ROWS(SET_ROWS); i++) {
        if (strcmp(SET_ROWS[i].prefix, prefix) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static void test_tables_of_codes(void)
{
    same_rows(CODE_ROWS, ROWS(CODE_ROWS), VEC_NUMBERS, VEC_NUMBERS_COUNT);
    same_rows(PROTOCOL_ROWS, ROWS(PROTOCOL_ROWS), VEC_PROTOCOL_BITS, VEC_PROTOCOL_BITS_COUNT);
    same_rows(PSMO_ROWS, ROWS(PSMO_ROWS), VEC_PSMO, VEC_PSMO_COUNT);
    same_rows(ECO_ROWS, ROWS(ECO_ROWS), VEC_ECO, VEC_ECO_COUNT);
    same_rows(RESULT_ROWS, ROWS(RESULT_ROWS), VEC_RESULT_KINDS, VEC_RESULT_KINDS_COUNT);
    CHECK_EQ_U(ROWS(SET_ROWS), VEC_SETS_COUNT);
    CHECK_EQ_U(ROWS(SET_ROWS), URDOS_EIM_SETS);
    CHECK_EQ_U(ROWS(RESULT_ROWS), URDOS_EIM_RESULTS);
    for (size_t i = 0u; i < ROWS(SET_ROWS) && i < VEC_SETS_COUNT; i++) {
        CHECK(strcmp(SET_ROWS[i].prefix, VEC_SETS[i].prefix) == 0 && strcmp(SET_ROWS[i].place, VEC_SETS[i].place) == 0);
    }
    CHECK_EQ_U(URDOS_EIM_PROTOCOL_ALL, 0x1Fu);
    CHECK(URDOS_EIM_PROTOCOL_RETRIEVE_HTTPS == 1 && URDOS_EIM_PROTOCOL_PROPRIETARY == 16);
    CHECK(URDOS_EIM_ECO_ADD_EIM == 0x108 && URDOS_EIM_PSMO_SET_DEFAULT_DP_ADDRESS == 101);

    /* A value is known to a set exactly when the module names it there. */
    for (unsigned set = 0u; set < URDOS_EIM_SETS; set++) {
        unsigned wrong = 0u;

        for (unsigned value = 0u; value < 300u; value++) {
            bool named = false;

            for (unsigned i = 0u; i < VEC_NUMBERS_COUNT; i++) {
                named = named || (strcmp(VEC_NUMBERS[i].set, SET_ROWS[set].prefix) == 0 && VEC_NUMBERS[i].value == value);
            }
            wrong += (urdos_eim_code_known((urdos_eim_code_set)set, value) != named) ? 1u : 0u;
        }
        CHECK_EQ_U(wrong, 0u);
    }
    CHECK(!urdos_eim_code_known(URDOS_EIM_SET_NONE, 0u));
    CHECK(!urdos_eim_code_known(URDOS_EIM_SET_ENABLE, 0x100u) && !urdos_eim_code_known(URDOS_EIM_SET_ENABLE, 0xFFFFFF00u));
}

/* ---- one response for every named number ---- */

static const urdos_eim_octets EIM1 = { (const uint8_t *)"eim1", 4u };
static const uint8_t CI_PKID[20] = { 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9,
                                     0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF, 0xD0, 0xD1, 0xD2, 0xD3 };
static const uint8_t SIGNATURE_5A[4] = { 0x5A, 0x5A, 0x5A, 0x5A };

static int result_kind_of(unsigned set)
{
    static const struct {
        uint8_t kind;
        uint8_t set;
    } rows[] = {
#define X(NAME, NUMBER, SET) { URDOS_EIM_RESULT_##NAME, URDOS_EIM_SET_##SET },
        URDOS_EIM_RESULT_TABLE(X)
#undef X
    };

    for (size_t i = 0u; i < ROWS(rows); i++) {
        if (rows[i].set == set) {
            return rows[i].kind;
        }
    }
    return -1;
}

/* The response that carries a code of this set, as tools/vectors/eim_codec.py makes it for VEC_CODES. */
static void encode_code(urdos_der_out *w, unsigned set, uint8_t code)
{
    urdos_eim_answer answer;
    urdos_eim_signing signing;
    urdos_eim_result result;
    urdos_eim_config config;
    size_t mark;
    int kind = result_kind_of(set);

    memset(&answer, 0, sizeof(answer));
    memset(&result, 0, sizeof(result));
    answer.eim_id = EIM1;
    answer.counter = 1u;
    answer.seq_number = 7u;
    if (kind >= 0) {
        result.kind = (uint8_t)kind;
        result.code = code;
        answer.results = &result;
        answer.count = 1u;
        urdos_eim_result_data(w, &answer, sizeof(SIGNATURE_5A), &signing);
        urdos_eim_signed_finish(w, &signing, SIGNATURE_5A);
        return;
    }
    switch (set) {
    case URDOS_EIM_SET_PACKAGE_ERROR:
        urdos_eim_error_data(w, &answer, code, sizeof(SIGNATURE_5A), &signing);
        urdos_eim_signed_finish(w, &signing, SIGNATURE_5A);
        break;
    case URDOS_EIM_SET_PACKAGE_UNSIGNED_ERROR:
        urdos_eim_error_unsigned(w, &EIM1, NULL, false, 0u, code);
        break;
    case URDOS_EIM_SET_ADD_INITIAL:
        urdos_eim_encode_add_initial_error(w, code);
        break;
    case URDOS_EIM_SET_IMMEDIATE_ENABLE:
        urdos_eim_encode_immediate_enable(w, code);
        break;
    case URDOS_EIM_SET_PROFILE_ROLLBACK:
        urdos_eim_encode_rollback(w, code, NULL, 0u);
        break;
    case URDOS_EIM_SET_IMMEDIATE_ENABLING:
        urdos_eim_encode_configure_immediate(w, code);
        break;
    case URDOS_EIM_SET_EXECUTE_FALLBACK:
        urdos_eim_encode_execute_fallback(w, code);
        break;
    case URDOS_EIM_SET_RETURN_FROM_FALLBACK:
        urdos_eim_encode_return_from_fallback(w, code);
        break;
    case URDOS_EIM_SET_CONNECTIVITY:
        urdos_eim_encode_connectivity_error(w, code);
        break;
    case URDOS_EIM_SET_ID_TYPE:
        memset(&config, 0, sizeof(config));
        config.eim_id = EIM1;
        config.has_id_type = true;
        config.id_type = code;
        config.has_protocols = true;
        config.protocols = URDOS_EIM_PROTOCOL_PROPRIETARY;
        config.ci_pkid.data = CI_PKID;
        config.ci_pkid.length = sizeof(CI_PKID);
        mark = urdos_der_out_mark(w);
        urdos_eim_config_add(w, &config);
        urdos_eim_config_finish(w, mark);
        break;
    default:
        urdos_der_out_raw(w, NULL, 1u);
        break;
    }
}

static void test_codes(void)
{
    urdos_der_out w;
    unsigned written[URDOS_EIM_SETS] = { 0u };

    for (unsigned i = 0u; i < VEC_CODES_COUNT; i++) {
        int set = set_of(VEC_CODES[i].set);

        arena_used = 0u;
        CHECK(set >= 0);
        if (set < 0) {
            continue;
        }
        urdos_der_out_begin(&w, output, sizeof(output));
        encode_code(&w, (unsigned)set, (uint8_t)VEC_CODES[i].code);
        CHECK(wrote(&w, VEC_CODES[i].hex));
        written[set]++;
    }
    /* Every named number of every set had its vector (ok of ProfileRollback has it in VEC_ROLLBACKS), and no other value is written. */
    for (unsigned set = 0u; set < URDOS_EIM_SETS; set++) {
        unsigned named = 0u;
        unsigned leaked = 0u;

        for (unsigned value = 0u; value < 256u; value++) {
            if (urdos_eim_code_known((urdos_eim_code_set)set, value)) {
                named++;
                continue;
            }
            /* euiccPackageUnsignedErrorCode is OPTIONAL: 0 is how the caller says there is none (VEC_UNSIGNED). */
            if (set == URDOS_EIM_SET_PACKAGE_UNSIGNED_ERROR && value == 0u) {
                continue;
            }
            urdos_der_out_begin(&w, output, sizeof(output));
            encode_code(&w, set, (uint8_t)value);
            leaked += refused(&w) ? 0u : 1u;
        }
        CHECK_EQ_U(leaked, 0u);
        CHECK_EQ_U(written[set] + ((set == URDOS_EIM_SET_PROFILE_ROLLBACK) ? 1u : 0u), named);
    }
    /* The responses of one code are as long as the header says. */
    urdos_der_out_begin(&w, output, URDOS_EIM_CODE_RESPONSE);
    urdos_eim_encode_execute_fallback(&w, URDOS_EIM_EXECUTE_FALLBACK_ECALL_ACTIVE);
    CHECK(wrote(&w, "BF5D03800168"));
    urdos_der_out_begin(&w, output, URDOS_EIM_CODE_RESPONSE - 1u);
    urdos_eim_encode_execute_fallback(&w, URDOS_EIM_EXECUTE_FALLBACK_ECALL_ACTIVE);
    CHECK(refused(&w));
}

/* ---- EimConfigurationData ---- */

static bool config_is(const urdos_eim_config *c, const vec_config *v)
{
    bool fine = same(c->eim_id, v->eim_id) && same(c->eim_fqdn, v->fqdn);

    fine = fine && c->has_id_type == (v->id_type >= 0) && (v->id_type < 0 || c->id_type == (uint8_t)v->id_type);
    fine = fine && c->counter_state == v->counter_state && c->counter == v->counter;
    fine = fine && c->token_state == v->token_state && c->token == v->token;
    fine = fine && c->key_kind == v->key_kind && same(c->key, v->key);
    fine = fine && c->tls_kind == v->tls_kind && same(c->tls, v->tls);
    fine = fine && c->has_protocols == (v->protocols >= 0) && (v->protocols < 0 || c->protocols == (uint8_t)v->protocols);
    fine = fine && same(c->ci_pkid, v->ci_pkid) && c->indirect_download == (v->indirect != 0) && same(c->proprietary, v->proprietary);
    return fine;
}

static void config_from(urdos_eim_config *c, const vec_config *v)
{
    memset(c, 0, sizeof(*c));
    c->eim_id = given(v->eim_id);
    c->eim_fqdn = given(v->fqdn);
    c->has_id_type = v->id_type >= 0;
    c->id_type = (uint8_t)((v->id_type >= 0) ? v->id_type : 0);
    c->counter_state = (uint8_t)v->counter_state;
    c->counter = (uint32_t)v->counter;
    c->token_state = (uint8_t)v->token_state;
    c->token = (uint32_t)v->token;
    c->key_kind = (uint8_t)v->key_kind;
    c->key = given(v->key);
    c->tls_kind = (uint8_t)v->tls_kind;
    c->tls = given(v->tls);
    c->has_protocols = v->protocols >= 0;
    c->protocols = (uint8_t)((v->protocols >= 0) ? v->protocols : 0);
    c->ci_pkid = given(v->ci_pkid);
    c->indirect_download = v->indirect != 0;
    c->proprietary = given(v->proprietary);
}

static void test_add_initial(void)
{
    for (unsigned i = 0u; i < VEC_ADD_INITIAL_COUNT; i++) {
        const vec_add_initial *v = &VEC_ADD_INITIAL[i];
        urdos_eim_octets list;
        urdos_eim_config config;
        uint8_t code = 0xEEu;
        size_t len;
        size_t at = 0u;
        const uint8_t *request;

        arena_used = 0u;
        request = request_of(v->hex, &len);
        CHECK_EQ_U(urdos_eim_decode_add_initial(request, len, &list, &code), v->status);
        CHECK_EQ_U(code, v->code);
        CHECK(inside(list.data, request, len));
        /* Entry by entry: each as the module's encoder was given it, and each with the code its own fault has. */
        for (int k = 0; k < v->count; k++) {
            const vec_config *want = &VEC_CONFIGS[v->first + k];

            code = 0xEEu;
            CHECK_EQ_U(urdos_eim_add_initial_next(&list, &at, &config, &code),
                       (want->initial_code != 0) ? URDOS_EIM_REFUSED : URDOS_EIM_FINE);
            CHECK_EQ_U(code, want->initial_code);
            CHECK(config_is(&config, want));
            CHECK(config.eim_id.data == NULL || inside(config.eim_id.data, request, len));
            CHECK(config.key.data == NULL || inside(config.key.data, request, len));
        }
        CHECK_EQ_U(urdos_eim_add_initial_next(&list, &at, &config, &code), URDOS_EIM_END);
        CHECK_EQ_U(urdos_eim_add_initial_next(&list, &at, &config, &code), URDOS_EIM_END);
        CHECK(at == list.length && code == 0u);
    }
}

static void test_get_config(void)
{
    urdos_der_out w;

    for (unsigned i = 0u; i < VEC_GET_CONFIG_COUNT; i++) {
        urdos_eim_octets eim_id = { edge, 77u };
        size_t len;
        const uint8_t *request;

        arena_used = 0u;
        request = request_of(VEC_GET_CONFIG[i].hex, &len);
        CHECK_EQ_U(urdos_eim_decode_get_config(request, len, &eim_id), URDOS_EIM_FINE);
        CHECK(same(eim_id, VEC_GET_CONFIG[i].eim_id));
    }
    for (unsigned i = 0u; i < VEC_CONFIG_LISTS_COUNT; i++) {
        const vec_config_list *v = &VEC_CONFIG_LISTS[i];
        urdos_eim_config config;
        size_t mark;

        arena_used = 0u;
        urdos_der_out_begin(&w, output, sizeof(output));
        mark = urdos_der_out_mark(&w);
        /* The last entry first: the writer fills its buffer from the end. */
        for (int k = v->count; k > 0; k--) {
            config_from(&config, &VEC_CONFIGS[v->first + k - 1]);
            urdos_eim_config_add(&w, &config);
        }
        urdos_eim_config_finish(&w, mark);
        CHECK(wrote(&w, v->hex));
    }
}

/* ---- LoadEuiccPackage: the request ---- */

static bool operation_is(const urdos_eim_operation *o, const vec_operation *v)
{
    urdos_eim_octets iccid;
    urdos_eim_octets criterion;
    urdos_eim_octets tag_list;
    urdos_eim_octets iot_tag_list;
    bool fine = o->kind == v->kind && o->code == (uint8_t)v->code;

    iccid.data = o->iccid;
    iccid.length = (o->iccid != NULL) ? URDOS_EIM_ICCID : 0u;
    fine = fine && same(iccid, v->iccid) && o->rollback == (v->rollback != 0);
    criterion.data = o->list.id;
    criterion.length = o->list.id_len;
    tag_list.data = o->list.tag_list;
    tag_list.length = o->list.tag_list_len;
    iot_tag_list.data = o->list.iot_tag_list;
    iot_tag_list.length = o->list.iot_tag_list_len;
    fine = fine && o->list.by == v->search && same(criterion, v->criterion) && o->list.profile_class == v->profile_class;
    fine = fine && same(tag_list, v->tag_list) && same(iot_tag_list, v->iot_tag_list);
    fine = fine && o->immediate.enable == (v->enable != 0) && same(o->immediate.smdp_oid, v->oid);
    fine = fine && same(o->immediate.smdp_address, v->smdp_address);
    fine = fine && same(o->address, v->address) && same(o->eim_id, v->eim_id);
    if (v->config >= 0) {
        fine = fine && config_is(&o->config, &VEC_CONFIGS[v->config]);
    } else {
        /* An operation without an entry leaves the entry untouched: nothing of another operation shows through. */
        fine = fine && o->config.eim_id.data == NULL && o->config.counter_state == 0u && o->config.key_kind == 0u;
    }
    return fine;
}

static void test_packages(void)
{
    for (unsigned i = 0u; i < VEC_PACKAGES_COUNT; i++) {
        const vec_package *v = &VEC_PACKAGES[i];
        urdos_eim_package package;
        urdos_eim_operation operation;
        urdos_eim_octets eid;
        size_t len;
        size_t at = 0u;
        const uint8_t *request;

        arena_used = 0u;
        request = request_of(v->hex, &len);
        CHECK_EQ_U(urdos_eim_decode_package(request, len, &package), URDOS_EIM_FINE);
        /* The octets the eIM signed are the request's own, tag and length with them. */
        CHECK(same(package.signed_octets, v->signed_hex) && inside(package.signed_octets.data, request, len));
        CHECK(package.signed_octets.data != NULL && package.signed_octets.data[0] == 0x30u);
        CHECK(same(package.eim_id, v->eim_id));
        eid.data = package.eid;
        eid.length = URDOS_EIM_EID;
        CHECK(same(eid, v->eid));
        CHECK(package.counter_state == v->counter_state && package.counter == v->counter);
        CHECK(same(package.transaction_id, v->tid));
        CHECK(package.eco == (v->eco != 0));
        CHECK(same(package.signature, v->signature));
        for (int k = 0; k < v->count; k++) {
            const vec_operation *want = &VEC_OPERATIONS[v->first + k];

            CHECK_EQ_U(urdos_eim_package_next(&package, &at, &operation), want->status);
            CHECK(operation_is(&operation, want));
        }
        CHECK_EQ_U(urdos_eim_package_next(&package, &at, &operation), URDOS_EIM_END);
        CHECK_EQ_U(urdos_eim_package_next(&package, &at, &operation), URDOS_EIM_END);
        CHECK(at == package.operations.length && operation.kind == URDOS_EIM_OPERATION_NONE);
    }
}

/* ---- every decoder by its number, for the cases and the sweeps ---- */

static urdos_eim_status decode(int function, const uint8_t *request, size_t len, uint8_t *code)
{
    urdos_eim_package package;
    urdos_eim_operation operation;
    urdos_eim_immediate immediate;
    urdos_eim_octets octets_out;
    urdos_eim_config config;
    urdos_eim_status status;
    size_t at = 0u;
    bool refresh = false;
    unsigned guard = 0u;

    *code = 0u;
    switch (function) {
    case F_PACKAGE:
        return urdos_eim_decode_package(request, len, &package);
    case F_PSMO:
    case F_ECO:
        /* The envelope is fine and names the list the case is about; the answer is the first operation's that is not fine. */
        status = urdos_eim_decode_package(request, len, &package);
        if (status != URDOS_EIM_FINE || package.eco != (function == F_ECO)) {
            return URDOS_EIM_BAD;
        }
        do {
            status = urdos_eim_package_next(&package, &at, &operation);
            guard++;
        } while (status == URDOS_EIM_FINE && guard < 10000u);
        *code = operation.code;
        return status;
    case F_GET_CONFIG:
        return urdos_eim_decode_get_config(request, len, &octets_out);
    case F_ADD_INITIAL:
        status = urdos_eim_decode_add_initial(request, len, &octets_out, code);
        if (status == URDOS_EIM_FINE) {
            /* What was read through once is read again entry by entry with the same answer. */
            uint8_t entry_code;
            urdos_eim_status next;

            do {
                next = urdos_eim_add_initial_next(&octets_out, &at, &config, &entry_code);
                guard++;
            } while (next == URDOS_EIM_FINE && guard < 10000u);
            if (next != URDOS_EIM_END) {
                return URDOS_EIM_DAMAGED; /* no decoder of this function answers so: the case fails */
            }
        }
        return status;
    case F_IMMEDIATE_ENABLE:
        return urdos_eim_decode_immediate_enable(request, len, &refresh);
    case F_ROLLBACK:
        return urdos_eim_decode_rollback(request, len, &refresh);
    case F_EXECUTE_FALLBACK:
        return urdos_eim_decode_execute_fallback(request, len, &refresh);
    case F_RETURN_FROM_FALLBACK:
        return urdos_eim_decode_return_from_fallback(request, len, &refresh);
    case F_CONFIGURE_IMMEDIATE:
        return urdos_eim_decode_configure_immediate(request, len, &immediate);
    case F_CONNECTIVITY:
    default:
        return urdos_eim_decode_connectivity(request, len);
    }
}

static void test_cases(void)
{
    for (unsigned i = 0u; i < VEC_CASES_COUNT; i++) {
        const vec_case *v = &VEC_CASES[i];
        uint8_t code = 0xEEu;
        size_t len;
        const uint8_t *request;
        urdos_eim_status status;

        arena_used = 0u;
        request = request_of(v->hex, &len);
        status = decode(v->function, request, len, &code);
        if (status != (urdos_eim_status)v->status || code != (uint8_t)v->code) {
            URDOS_TEST_FAIL("FAILED %s:%d: case %u (%s): status %d code %u, expected %d and %d\n", __FILE__, __LINE__, i, v->name,
                            (int)status, (unsigned)code, v->status, v->code);
        }
        urdos_test_checks++;
    }
}

/* ---- the requests of the remaining functions ---- */

static void test_small_requests(void)
{
    urdos_eim_immediate immediate;
    size_t len;
    const uint8_t *request;
    uint8_t code;

    for (unsigned i = 0u; i < VEC_REFRESH_COUNT; i++) {
        bool refresh = VEC_REFRESH[i].refresh == 0;

        arena_used = 0u;
        request = request_of(VEC_REFRESH[i].hex, &len);
        /* Each function reads its own request and no other function's. */
        for (int function = F_IMMEDIATE_ENABLE; function <= F_RETURN_FROM_FALLBACK; function++) {
            CHECK_EQ_U(decode(function, request, len, &code), (function == VEC_REFRESH[i].function) ? URDOS_EIM_FINE : URDOS_EIM_BAD);
        }
        switch (VEC_REFRESH[i].function) {
        case F_IMMEDIATE_ENABLE:
            CHECK_EQ_U(urdos_eim_decode_immediate_enable(request, len, &refresh), URDOS_EIM_FINE);
            break;
        case F_ROLLBACK:
            CHECK_EQ_U(urdos_eim_decode_rollback(request, len, &refresh), URDOS_EIM_FINE);
            break;
        case F_EXECUTE_FALLBACK:
            CHECK_EQ_U(urdos_eim_decode_execute_fallback(request, len, &refresh), URDOS_EIM_FINE);
            break;
        default:
            CHECK_EQ_U(urdos_eim_decode_return_from_fallback(request, len, &refresh), URDOS_EIM_FINE);
            break;
        }
        CHECK(refresh == (VEC_REFRESH[i].refresh != 0));
    }
    for (unsigned i = 0u; i < VEC_IMMEDIATE_COUNT; i++) {
        arena_used = 0u;
        request = request_of(VEC_IMMEDIATE[i].hex, &len);
        memset(&immediate, 0xEE, sizeof(immediate));
        CHECK_EQ_U(urdos_eim_decode_configure_immediate(request, len, &immediate), URDOS_EIM_FINE);
        CHECK(immediate.enable == (VEC_IMMEDIATE[i].enable != 0));
        CHECK(same(immediate.smdp_oid, VEC_IMMEDIATE[i].oid) && same(immediate.smdp_address, VEC_IMMEDIATE[i].address));
    }
    arena_used = 0u;
    request = request_of(VEC_CONNECTIVITY_REQUEST, &len);
    CHECK_EQ_U(urdos_eim_decode_connectivity(request, len), URDOS_EIM_FINE);
}

/* ---- the eUICC Package Result ---- */

static urdos_eim_result results[32];
static urdos_eim_id_info id_infos[8];

static void answer_from(urdos_eim_answer *answer, const vec_answer *v)
{
    unsigned used = 0u;

    memset(answer, 0, sizeof(*answer));
    memset(results, 0, sizeof(results));
    answer->eim_id = given(v->eim_id);
    answer->counter = (uint32_t)v->counter;
    answer->transaction_id = given(v->tid);
    answer->seq_number = (uint32_t)v->seq;
    for (int k = 0; k < v->count; k++) {
        const vec_result *r = &VEC_RESULTS[v->first + k];

        results[k].kind = (uint8_t)r->kind;
        results[k].with_data = r->with_data != 0;
        results[k].code = (uint8_t)r->code;
        results[k].token = (uint32_t)r->token;
        results[k].content = given(r->content);
        if (r->eim_count > 0) {
            results[k].eims = &id_infos[used];
            results[k].eim_count = (size_t)r->eim_count;
            for (int e = 0; e < r->eim_count; e++) {
                const vec_id_info *info = &VEC_ID_INFOS[r->first_eim + e];

                id_infos[used].eim_id = given(info->eim_id);
                id_infos[used].has_id_type = info->id_type >= 0;
                id_infos[used].id_type = (uint8_t)((info->id_type >= 0) ? info->id_type : 0);
                used++;
            }
        }
    }
    answer->results = results;
    answer->count = (size_t)v->count;
}

static void step_one(urdos_der_out *w, const urdos_eim_answer *answer, const vec_answer *v, size_t signature_length,
                     urdos_eim_signing *signing)
{
    if (v->form == 0) {
        urdos_eim_result_data(w, answer, signature_length, signing);
    } else {
        urdos_eim_error_data(w, answer, (uint8_t)v->code, signature_length, signing);
    }
}

static void test_answers(void)
{
    urdos_der_out w;
    urdos_eim_answer answer;
    urdos_eim_signing signing;

    for (unsigned i = 0u; i < VEC_ANSWERS_COUNT; i++) {
        const vec_answer *v = &VEC_ANSWERS[i];
        size_t signature_len;
        size_t tbs_len;
        size_t whole_len;
        const uint8_t *signature;
        const uint8_t *tbs;
        unsigned nonzero = 0u;

        arena_used = 0u;
        answer_from(&answer, v);
        signature = octets(v->signature, &signature_len);
        tbs = octets(v->tbs, &tbs_len);
        (void)octets(v->hex, &whole_len);

        /* Step one: the data that is signed stands whole in the buffer, the signature's room behind it is zero. */
        urdos_der_out_begin(&w, output, sizeof(output));
        step_one(&w, &answer, v, signature_len, &signing);
        CHECK(signing.data != NULL && signing.length == tbs_len && memcmp(signing.data, tbs, tbs_len) == 0);
        CHECK(signing.signature != NULL && signing.signature_length == signature_len);
        CHECK(signing.signature + signature_len == output + sizeof(output));
        for (size_t k = 0u; k < signature_len; k++) {
            nonzero += (signing.signature[k] != 0u) ? 1u : 0u;
        }
        CHECK_EQ_U(nonzero, 0u);
        /* Step two with the signature handed in. */
        urdos_eim_signed_finish(&w, &signing, signature);
        CHECK(wrote(&w, v->hex));

        /* The same with the signature written into its room by the caller. */
        urdos_der_out_begin(&w, output, sizeof(output));
        step_one(&w, &answer, v, signature_len, &signing);
        memcpy(signing.signature, signature, signature_len);
        urdos_eim_signed_finish(&w, &signing, NULL);
        CHECK(wrote(&w, v->hex));

        /* A buffer of exactly the answer's size holds it; one octet less holds neither step. */
        urdos_der_out_begin(&w, &output[sizeof(output) - whole_len], whole_len);
        step_one(&w, &answer, v, signature_len, &signing);
        urdos_eim_signed_finish(&w, &signing, signature);
        CHECK(wrote(&w, v->hex));
        urdos_der_out_begin(&w, &output[sizeof(output) - whole_len + 1u], whole_len - 1u);
        step_one(&w, &answer, v, signature_len, &signing);
        urdos_eim_signed_finish(&w, &signing, signature);
        CHECK(refused(&w));
        /* Room for the first step and not for the heads of the second. */
        urdos_der_out_begin(&w, output, tbs_len + signature_len + 3u);
        step_one(&w, &answer, v, signature_len, &signing);
        CHECK(!refused(&w) && signing.data != NULL);
        urdos_eim_signed_finish(&w, &signing, signature);
        CHECK(refused(&w));
        /* No room at all: nothing is handed out to sign or to write into. */
        urdos_der_out_begin(&w, output, 3u);
        step_one(&w, &answer, v, signature_len, &signing);
        CHECK(refused(&w) && signing.data == NULL && signing.length == 0u && signing.signature == NULL);
        urdos_eim_signed_finish(&w, &signing, signature);
        CHECK(refused(&w));
    }

    for (unsigned i = 0u; i < VEC_UNSIGNED_COUNT; i++) {
        const vec_unsigned *v = &VEC_UNSIGNED[i];
        urdos_eim_octets eim_id;
        urdos_eim_octets tid;
        size_t whole_len;

        arena_used = 0u;
        eim_id = given(v->eim_id);
        tid = given(v->tid);
        (void)octets(v->hex, &whole_len);
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_error_unsigned(&w, &eim_id, &tid, v->with_token != 0, (uint32_t)v->token, (uint8_t)v->code);
        CHECK(wrote(&w, v->hex));
        if (v->tid == NULL) {
            urdos_der_out_begin(&w, output, sizeof(output));
            urdos_eim_error_unsigned(&w, &eim_id, NULL, v->with_token != 0, (uint32_t)v->token, (uint8_t)v->code);
            CHECK(wrote(&w, v->hex));
        }
        urdos_der_out_begin(&w, output, whole_len - 1u);
        urdos_eim_error_unsigned(&w, &eim_id, &tid, v->with_token != 0, (uint32_t)v->token, (uint8_t)v->code);
        CHECK(refused(&w));
    }

    /* The associationToken data object: '84 01 00' when the eIM has no token (clause 2.11.1.1). */
    for (unsigned i = 0u; i < VEC_TOKENS_COUNT; i++) {
        uint8_t object[URDOS_EIM_TOKEN_OBJECT_MAX];
        size_t len = 0u;

        arena_used = 0u;
        urdos_der_out_begin(&w, object, sizeof(object));
        urdos_eim_token_object(&w, true, (uint32_t)VEC_TOKENS[i].token);
        CHECK(wrote(&w, VEC_TOKENS[i].hex));
        (void)urdos_der_out_data(&w, &len);
        CHECK(len <= URDOS_EIM_TOKEN_OBJECT_MAX);
        urdos_der_out_begin(&w, object, sizeof(object));
        urdos_eim_token_object(&w, false, (uint32_t)VEC_TOKENS[i].token);
        CHECK(wrote(&w, "840100"));
    }
}

/* The sizes the header gives for the fixed part of an answer, with every bound at its largest. */
static void test_answer_sizes(void)
{
    static uint8_t long_id[URDOS_EIM_ID_OCTETS];
    static const uint8_t tid[URDOS_EIM_TRANSACTION_ID] = { 0u };
    static const uint8_t signature[64] = { 0u };
    static const uint8_t profile[4] = { 0xE3u, 0x02u, 0x5Au, 0x00u };
    urdos_der_out w;
    urdos_eim_answer answer;
    urdos_eim_signing signing;
    urdos_eim_result result;
    size_t len = 0u;

    /* 128 characters of four octets each: U+1F600, 'F0 9F 98 80'. */
    for (size_t i = 0u; i < sizeof(long_id); i += 4u) {
        long_id[i] = 0xF0u;
        long_id[i + 1u] = 0x9Fu;
        long_id[i + 2u] = 0x98u;
        long_id[i + 3u] = 0x80u;
    }
    memset(&answer, 0, sizeof(answer));
    memset(&result, 0, sizeof(result));
    answer.eim_id.data = long_id;
    answer.eim_id.length = sizeof(long_id);
    answer.counter = URDOS_EIM_COUNTER_MAX;
    answer.seq_number = 0xFFFFFFFFu;
    answer.transaction_id.data = tid;
    answer.transaction_id.length = sizeof(tid);
    /* A result list long enough for a length of three octets: 300 octets of ProfileInfo in one result. */
    result.kind = URDOS_EIM_RESULT_LIST_PROFILE_INFO;
    result.with_data = true;
    arena_used = 0u;
    for (unsigned i = 0u; i < 75u; i++) {
        memcpy(&arena[4u * i], profile, sizeof(profile));
    }
    result.content.data = arena;
    result.content.length = 300u;
    answer.results = &result;
    answer.count = 1u;
    urdos_der_out_begin(&w, output, sizeof(output));
    urdos_eim_result_data(&w, &answer, sizeof(signature), &signing);
    urdos_eim_signed_finish(&w, &signing, signature);
    CHECK(urdos_der_out_data(&w, &len) != NULL);
    /* The result itself: 'BF2D 82 01 30' around 'A0 82 01 2C' around the 300 octets. */
    CHECK_EQ_U(len, URDOS_EIM_RESULT_OVERHEAD_MAX + sizeof(signature) + 300u + 9u);
    urdos_der_out_begin(&w, output, sizeof(output));
    urdos_eim_error_data(&w, &answer, URDOS_EIM_PACKAGE_ERROR_ECALL_ACTIVE, sizeof(signature), &signing);
    urdos_eim_signed_finish(&w, &signing, signature);
    CHECK(urdos_der_out_data(&w, &len) != NULL);
    /* A counter of 32 bits takes four octets less than the largest echo (URDOS_EIM_COUNTER_ECHO_MAX)... */
    CHECK_EQ_U(len, URDOS_EIM_ERROR_OVERHEAD_MAX - 4u + sizeof(signature));
    /* ... which reaches the bound: nine content octets, '00' and eight of 'FF', as a package may send them. */
    {
        static const uint8_t echo[URDOS_EIM_COUNTER_ECHO_MAX] = { 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

        answer.counter_octets.data = echo;
        answer.counter_octets.length = sizeof(echo);
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_error_data(&w, &answer, URDOS_EIM_PACKAGE_ERROR_COUNTER_VALUE_OUT_OF_RANGE, sizeof(signature), &signing);
        urdos_eim_signed_finish(&w, &signing, signature);
        CHECK(urdos_der_out_data(&w, &len) != NULL);
        CHECK_EQ_U(len, URDOS_EIM_ERROR_OVERHEAD_MAX + sizeof(signature));
        answer.counter_octets.data = NULL;
        answer.counter_octets.length = 0u;
    }
    urdos_der_out_begin(&w, output, sizeof(output));
    urdos_eim_error_unsigned(&w, &answer.eim_id, &answer.transaction_id, true, 0xFFFFFFFFu, URDOS_EIM_PACKAGE_UNSIGNED_ERROR_SIZE_OVERFLOW);
    CHECK(urdos_der_out_data(&w, &len) != NULL);
    CHECK_EQ_U(len, URDOS_EIM_ERROR_UNSIGNED_MAX);
}

/* ---- the responses of the IPA's own functions ---- */

static void test_small_responses(void)
{
    urdos_der_out w;
    urdos_eim_added entries[16];

    for (unsigned i = 0u; i < VEC_ADDED_LISTS_COUNT; i++) {
        const vec_added_list *v = &VEC_ADDED_LISTS[i];
        size_t whole_len;

        arena_used = 0u;
        (void)octets(v->hex, &whole_len);
        for (int k = 0; k < v->count; k++) {
            entries[k].with_token = VEC_ADDED[v->first + k].with_token != 0;
            entries[k].token = (uint32_t)VEC_ADDED[v->first + k].token;
        }
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_encode_add_initial_ok(&w, entries, (size_t)v->count);
        CHECK(wrote(&w, v->hex));
        urdos_der_out_begin(&w, output, whole_len - 1u);
        urdos_eim_encode_add_initial_ok(&w, entries, (size_t)v->count);
        CHECK(refused(&w));
    }
    for (unsigned i = 0u; i < VEC_ROLLBACKS_COUNT; i++) {
        size_t len;
        size_t whole_len;
        const uint8_t *package_result;

        arena_used = 0u;
        package_result = octets(VEC_ROLLBACKS[i].package_result, &len);
        (void)octets(VEC_ROLLBACKS[i].hex, &whole_len);
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_encode_rollback(&w, URDOS_EIM_PROFILE_ROLLBACK_OK, package_result, len);
        CHECK(wrote(&w, VEC_ROLLBACKS[i].hex));
        urdos_der_out_begin(&w, output, whole_len - 1u);
        urdos_eim_encode_rollback(&w, URDOS_EIM_PROFILE_ROLLBACK_OK, package_result, len);
        CHECK(refused(&w));
        /* "The eUICCPackageResult SHALL be present if the cmdResult is 'ok'", and with no other (clause 5.9.16). */
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_encode_rollback(&w, URDOS_EIM_PROFILE_ROLLBACK_OK, NULL, 0u);
        CHECK(refused(&w));
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_encode_rollback(&w, URDOS_EIM_PROFILE_ROLLBACK_CAT_BUSY, package_result, len);
        CHECK(refused(&w));
        /* Only a whole EuiccPackageResult goes in: not one that is cut, not one with an octet behind, not another value. */
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_encode_rollback(&w, URDOS_EIM_PROFILE_ROLLBACK_OK, package_result, len - 1u);
        CHECK(refused(&w));
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_encode_rollback(&w, URDOS_EIM_PROFILE_ROLLBACK_OK, package_result, len + 1u);
        CHECK(refused(&w));
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_encode_rollback(&w, URDOS_EIM_PROFILE_ROLLBACK_OK, package_result + 3u, len - 3u);
        CHECK(refused(&w));
    }
    for (unsigned i = 0u; i < VEC_CONNECTIVITY_COUNT; i++) {
        size_t len;
        size_t whole_len;
        const uint8_t *params;

        arena_used = 0u;
        params = octets(VEC_CONNECTIVITY[i].params, &len);
        (void)octets(VEC_CONNECTIVITY[i].hex, &whole_len);
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_encode_connectivity(&w, params, len);
        CHECK(wrote(&w, VEC_CONNECTIVITY[i].hex));
        urdos_der_out_begin(&w, output, whole_len - 1u);
        urdos_eim_encode_connectivity(&w, params, len);
        CHECK(refused(&w));
    }
}

/* ---- what an encoder does not write ---- */

static void test_encoder_rules(void)
{
    static const uint8_t bad_utf8[2] = { 0xC3u, 0x28u };
    static const uint8_t profile[4] = { 0xE3u, 0x02u, 0x5Au, 0x00u };
    static const uint8_t rule[2] = { 0x30u, 0x00u };
    static const uint8_t signature[8] = { 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u };
    static uint8_t long_id[URDOS_EIM_ID_CHARS + 1u];
    urdos_der_out w;
    urdos_eim_answer answer;
    urdos_eim_signing signing;
    urdos_eim_signing other;
    urdos_eim_result result;
    urdos_eim_id_info info;
    urdos_eim_config config;
    urdos_eim_added added;
    urdos_eim_octets tid;
    size_t mark;
    unsigned variant;

    memset(long_id, 'x', sizeof(long_id));
    memset(&added, 0, sizeof(added));

    /* The eimId of an answer: 1 to 128 characters of UTF-8, as the request's. Variant 0 is the one that is written. */
    for (variant = 0u; variant < 6u; variant++) {
        memset(&answer, 0, sizeof(answer));
        answer.eim_id = EIM1;
        tid.data = long_id;
        tid.length = 16u;
        switch (variant) {
        case 1u:
            answer.eim_id.length = 0u;
            break;
        case 2u:
            answer.eim_id.data = NULL;
            break;
        case 3u:
            answer.eim_id.data = long_id;
            answer.eim_id.length = URDOS_EIM_ID_CHARS + 1u;
            break;
        case 4u:
            answer.eim_id.data = bad_utf8;
            answer.eim_id.length = sizeof(bad_utf8);
            break;
        case 5u:
            answer.eim_id.data = long_id;
            answer.eim_id.length = URDOS_EIM_ID_CHARS;
            break;
        default:
            break;
        }
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_result_data(&w, &answer, sizeof(signature), &signing);
        CHECK(refused(&w) == (variant >= 1u && variant <= 4u));
        CHECK((signing.data == NULL) == (variant >= 1u && variant <= 4u));
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_error_data(&w, &answer, URDOS_EIM_PACKAGE_ERROR_INVALID_EID, sizeof(signature), &signing);
        CHECK(refused(&w) == (variant >= 1u && variant <= 4u));
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_error_unsigned(&w, &answer.eim_id, &tid, false, 0u, 0u);
        CHECK(refused(&w) == (variant >= 1u && variant <= 4u));
        /* The same eimId in a list of eIMs and in an entry of GetEimConfigurationData. */
        memset(&result, 0, sizeof(result));
        memset(&info, 0, sizeof(info));
        info.eim_id = answer.eim_id;
        result.kind = URDOS_EIM_RESULT_LIST_EIM;
        result.with_data = true;
        result.eims = &info;
        result.eim_count = 1u;
        answer.eim_id = EIM1;
        answer.results = &result;
        answer.count = 1u;
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_result_data(&w, &answer, sizeof(signature), &signing);
        CHECK(refused(&w) == (variant >= 1u && variant <= 4u));
        memset(&config, 0, sizeof(config));
        config.eim_id = info.eim_id;
        config.has_id_type = true;
        config.id_type = URDOS_EIM_ID_TYPE_FQDN;
        config.has_protocols = true;
        config.ci_pkid.data = CI_PKID;
        config.ci_pkid.length = sizeof(CI_PKID);
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_config_add(&w, &config);
        CHECK(refused(&w) == (variant >= 1u && variant <= 4u));
    }

    /* The transaction identifier: 1 to 16 octets. */
    memset(&answer, 0, sizeof(answer));
    answer.eim_id = EIM1;
    answer.transaction_id.data = long_id;
    for (uint32_t length = 0u; length <= 18u; length++) {
        answer.transaction_id.length = length;
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_result_data(&w, &answer, sizeof(signature), &signing);
        CHECK(refused(&w) == (length == 0u || length > URDOS_EIM_TRANSACTION_ID));
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_error_unsigned(&w, &EIM1, &answer.transaction_id, false, 0u, 0u);
        CHECK(refused(&w) == (length == 0u || length > URDOS_EIM_TRANSACTION_ID));
    }
    answer.transaction_id.data = NULL;

    /* A signature of no octet has no room; results that are not handed in are not counted. */
    urdos_der_out_begin(&w, output, sizeof(output));
    urdos_eim_result_data(&w, &answer, 0u, &signing);
    CHECK(refused(&w) && signing.data == NULL);
    urdos_der_out_begin(&w, output, sizeof(output));
    urdos_eim_error_data(&w, &answer, URDOS_EIM_PACKAGE_ERROR_REPLAY_ERROR, 0u, &signing);
    CHECK(refused(&w) && signing.data == NULL);
    answer.count = 1u;
    urdos_der_out_begin(&w, output, sizeof(output));
    urdos_eim_result_data(&w, &answer, sizeof(signature), &signing);
    CHECK(refused(&w));
    answer.count = 0u;

    /* Step two only on what step one left: not on nothing, not with something written since, not on another writer's. */
    memset(&signing, 0, sizeof(signing));
    urdos_der_out_begin(&w, output, sizeof(output));
    urdos_eim_signed_finish(&w, &signing, signature);
    CHECK(refused(&w));
    urdos_der_out_begin(&w, output, sizeof(output));
    urdos_eim_result_data(&w, &answer, sizeof(signature), &signing);
    urdos_der_out_value(&w, 0x04u, signature, 1u);
    urdos_eim_signed_finish(&w, &signing, signature);
    CHECK(refused(&w));
    urdos_der_out_begin(&w, output, sizeof(output));
    urdos_eim_result_data(&w, &answer, sizeof(signature), &signing);
    other = signing;
    urdos_der_out_begin(&w, output, sizeof(output) - 16u);
    urdos_eim_result_data(&w, &answer, sizeof(signature), &signing);
    urdos_eim_signed_finish(&w, &other, signature);
    CHECK(refused(&w));
    /* Something before the answer in the same buffer stays outside it: the heads are over the answer alone. */
    urdos_der_out_begin(&w, output, sizeof(output));
    urdos_der_out_value(&w, 0x04u, signature, 2u);
    urdos_eim_result_data(&w, &answer, 2u, &signing);
    urdos_eim_signed_finish(&w, &signing, signature);
    arena_used = 0u;
    CHECK(wrote(&w, "BF5117A015300E800465696D31810100830100" "3000" "5F37020102" "04020102"));

    /* The results: a kind there is none of, the form with data where there is none, getRATResult without the table. */
    answer.results = &result;
    answer.count = 1u;
    for (unsigned kind = 0u; kind <= URDOS_EIM_RESULTS + 1u; kind++) {
        bool has_data = kind == URDOS_EIM_RESULT_LIST_PROFILE_INFO || kind == URDOS_EIM_RESULT_GET_RAT ||
                        kind == URDOS_EIM_RESULT_ADD_EIM || kind == URDOS_EIM_RESULT_LIST_EIM;

        memset(&result, 0, sizeof(result));
        result.kind = (uint8_t)kind;
        result.with_data = true;
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_result_data(&w, &answer, sizeof(signature), &signing);
        CHECK(refused(&w) == !has_data);
        result.with_data = false;
        result.code = 127u;
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_result_data(&w, &answer, sizeof(signature), &signing);
        CHECK(refused(&w) == (kind >= URDOS_EIM_RESULTS || kind == URDOS_EIM_RESULT_GET_RAT));
    }
    /* What is written as it is, is at least a run of whole values of the right kind. */
    {
        static const struct {
            uint8_t kind;
            const uint8_t *data;
            uint32_t length;
            bool written;
        } contents[] = {
            { URDOS_EIM_RESULT_LIST_PROFILE_INFO, profile, sizeof(profile), true },
            { URDOS_EIM_RESULT_LIST_PROFILE_INFO, profile, sizeof(profile) - 1u, false }, /* cut */
            { URDOS_EIM_RESULT_LIST_PROFILE_INFO, NULL, sizeof(profile), false },
            { URDOS_EIM_RESULT_LIST_PROFILE_INFO, rule, sizeof(rule), false }, /* no ProfileInfo */
            { URDOS_EIM_RESULT_GET_RAT, rule, sizeof(rule), true },
            { URDOS_EIM_RESULT_GET_RAT, rule, sizeof(rule) - 1u, false },
            { URDOS_EIM_RESULT_GET_RAT, NULL, sizeof(rule), false },
            { URDOS_EIM_RESULT_GET_RAT, profile, sizeof(profile), false }, /* no rule */
        };

        for (variant = 0u; variant < ROWS(contents); variant++) {
            memset(&result, 0, sizeof(result));
            result.with_data = true;
            result.kind = contents[variant].kind;
            result.content.data = contents[variant].data;
            result.content.length = contents[variant].length;
            urdos_der_out_begin(&w, output, sizeof(output));
            urdos_eim_result_data(&w, &answer, sizeof(signature), &signing);
            CHECK(refused(&w) != contents[variant].written);
        }
    }
    /* A list of eIMs that is counted and not handed in; an eimIdType the module does not name. */
    memset(&result, 0, sizeof(result));
    memset(&info, 0, sizeof(info));
    result.kind = URDOS_EIM_RESULT_LIST_EIM;
    result.with_data = true;
    result.eim_count = 1u;
    urdos_der_out_begin(&w, output, sizeof(output));
    urdos_eim_result_data(&w, &answer, sizeof(signature), &signing);
    CHECK(refused(&w));
    result.eims = &info;
    info.eim_id = EIM1;
    info.has_id_type = true;
    for (unsigned type = 0u; type < 6u; type++) {
        info.id_type = (uint8_t)type;
        urdos_der_out_begin(&w, output, sizeof(output));
        urdos_eim_result_data(&w, &answer, sizeof(signature), &signing);
        CHECK(refused(&w) == (type < 1u || type > 3u));
    }

    /* An entry of GetEimConfigurationData (clause 5.9.18). Variant 0 is written; each other one lacks or has what it may not. */
    for (variant = 0u; variant < 16u; variant++) {
        memset(&config, 0, sizeof(config));
        config.eim_id = EIM1;
        config.has_id_type = true;
        config.id_type = URDOS_EIM_ID_TYPE_OID;
        config.has_protocols = true;
        config.protocols = URDOS_EIM_PROTOCOL_ALL;
        config.ci_pkid.data = CI_PKID;
        config.ci_pkid.length = sizeof(CI_PKID);
        switch (variant) {
        case 1u:
            config.has_id_type = false;
            break;
        case 2u:
            config.has_protocols = false;
            break;
        case 3u:
            /* No octets at no place: the writer alone would write an empty euiccCiPKId. */
            config.ci_pkid.data = NULL;
            config.ci_pkid.length = 0u;
            break;
        case 4u:
            config.counter_state = URDOS_EIM_INTEGER_VALUE;
            break;
        case 5u:
            config.token_state = URDOS_EIM_INTEGER_MINUS_ONE;
            break;
        case 6u:
            config.token_state = URDOS_EIM_INTEGER_OUTSIDE;
            break;
        case 7u:
            config.id_type = 4u;
            break;
        case 8u:
            config.id_type = 0u;
            break;
        case 9u:
            config.protocols = 0x20u;
            break;
        case 10u:
            config.key_kind = 3u;
            config.key.data = rule;
            config.key.length = sizeof(rule);
            break;
        case 11u:
            config.tls_kind = 3u;
            config.tls.data = rule;
            config.tls.length = sizeof(rule);
            break;
        case 12u:
            config.eim_fqdn.data = bad_utf8;
            config.eim_fqdn.length = sizeof(bad_utf8);
            break;
        case 13u:
            config.counter_state = URDOS_EIM_INTEGER_OUTSIDE;
            break;
        case 14u:
            /* A key that is named and not handed in. */
            config.key_kind = URDOS_EIM_KEY_PUBLIC;
            break;
        case 15u:
            config.tls_kind = URDOS_EIM_KEY_CERTIFICATE;
            break;
        default:
            break;
        }
        urdos_der_out_begin(&w, output, sizeof(output));
        mark = urdos_der_out_mark(&w);
        urdos_eim_config_add(&w, &config);
        urdos_eim_config_finish(&w, mark);
        CHECK(refused(&w) == (variant != 0u));
    }

    /* An unsigned error names the eIM: without an eimId there is none. */
    urdos_der_out_begin(&w, output, sizeof(output));
    urdos_eim_error_unsigned(&w, NULL, NULL, false, 0u, 0u);
    CHECK(refused(&w));

    /* Entries that are counted and not handed in. */
    urdos_der_out_begin(&w, output, sizeof(output));
    urdos_eim_encode_add_initial_ok(&w, NULL, 1u);
    CHECK(refused(&w));
    urdos_der_out_begin(&w, output, sizeof(output));
    urdos_eim_encode_add_initial_ok(&w, NULL, 0u);
    arena_used = 0u;
    CHECK(wrote(&w, "BF5702A000"));
    urdos_der_out_begin(&w, output, sizeof(output));
    urdos_eim_encode_add_initial_ok(&w, &added, 1u);
    arena_used = 0u;
    CHECK(wrote(&w, "BF5704A0020500"));

    /* A writer that has refused stays so through every encoder, and no buffer is no output. */
    urdos_der_out_begin(&w, NULL, 64u);
    urdos_eim_encode_immediate_enable(&w, URDOS_EIM_IMMEDIATE_ENABLE_OK);
    CHECK(refused(&w));
    urdos_der_out_begin(&w, output, 0u);
    urdos_eim_encode_connectivity(&w, NULL, 0u);
    CHECK(refused(&w));
    urdos_der_out_begin(&w, NULL, 0u);
    urdos_eim_token_object(&w, false, 0u);
    CHECK(refused(&w));
    urdos_der_out_begin(&w, NULL, 64u);
    memset(&answer, 0, sizeof(answer));
    answer.eim_id = EIM1;
    urdos_eim_result_data(&w, &answer, sizeof(signature), &signing);
    CHECK(refused(&w) && signing.data == NULL && signing.signature == NULL);
    urdos_eim_signed_finish(&w, &signing, signature);
    CHECK(refused(&w));
}

/* ---- nothing, one octet, a cut header, a length that claims more: every decoder ---- */

/* Whether a decoder read at the edge answers at all: the value is of no interest, the sanitizer watches the read. */
static bool answers(int function, const uint8_t *data, size_t len)
{
    uint8_t code;
    urdos_eim_status status = decode(function, at_edge(data, len), len, &code);

    return status == URDOS_EIM_FINE || status == URDOS_EIM_END || status == URDOS_EIM_BAD || status == URDOS_EIM_DAMAGED ||
           status == URDOS_EIM_REFUSED;
}

static void sweep(int function, const char *hex)
{
    static uint8_t copy[4096];
    size_t len;
    const uint8_t *data;
    unsigned accepted = 0u;
    unsigned silent = 0u;
    uint8_t code;

    arena_used = 0u;
    data = octets(hex, &len);
    if (data == NULL || len > sizeof(copy) - 1u) {
        URDOS_TEST_FAIL("FAILED %s:%d: a vector the sweep has no room for\n", __FILE__, __LINE__);
        return;
    }
    /* Every beginning of the request, nothing and one octet among them, is refused whole. */
    for (size_t cut = 0u; cut < len; cut++) {
        urdos_eim_status status = decode(function, at_edge(data, cut), cut, &code);

        accepted += (status == URDOS_EIM_BAD) ? 0u : 1u;
    }
    CHECK_EQ_U(accepted, 0u);
    /* The request with one octet more behind it, and with a length that claims one octet more than there is. */
    memcpy(copy, data, len);
    copy[len] = 0x00u;
    CHECK_EQ_U(decode(function, at_edge(copy, len + 1u), len + 1u, &code), URDOS_EIM_BAD);
    {
        /* The tags of this codec's requests are two octets ('BF xx'); the length's last octet is the third or behind it. */
        size_t at = 2u + ((copy[2] < 0x80u) ? 0u : (size_t)(copy[2] & 0x7Fu));

        if (copy[at] != 0x7Fu && copy[at] != 0xFFu) {
            copy[at]++;
            CHECK_EQ_U(decode(function, at_edge(copy, len), len, &code), URDOS_EIM_BAD);
            copy[at]--;
        }
    }
    /* Every octet of it changed, a bit at a time: whatever the answer, nothing is read outside the request. */
    for (size_t i = 0u; i < len; i++) {
        for (unsigned bit = 0u; bit < 8u; bit++) {
            copy[i] ^= (uint8_t)(1u << bit);
            silent += answers(function, copy, len) ? 0u : 1u;
            copy[i] ^= (uint8_t)(1u << bit);
        }
    }
    CHECK_EQ_U(silent, 0u);
}

static void test_bounds(void)
{
    static const uint8_t one[1] = { 0xBFu };
    urdos_eim_package package;
    urdos_eim_operation operation;
    urdos_eim_config config;
    urdos_eim_octets list;
    uint8_t code;
    size_t len;
    size_t at;

    for (int function = 0; function < F_COUNT; function++) {
        CHECK_EQ_U(decode(function, NULL, 0u, &code), URDOS_EIM_BAD);
        CHECK_EQ_U(decode(function, at_edge(one, 0u), 0u, &code), URDOS_EIM_BAD);
        CHECK_EQ_U(decode(function, at_edge(one, 1u), 1u, &code), URDOS_EIM_BAD);
        CHECK_EQ_U(decode(function, NULL, 5u, &code), URDOS_EIM_BAD);
    }
    for (unsigned i = 0u; i < VEC_PACKAGES_COUNT; i++) {
        sweep(VEC_PACKAGES[i].eco ? F_ECO : F_PSMO, VEC_PACKAGES[i].hex);
    }
    for (unsigned i = 0u; i < VEC_ADD_INITIAL_COUNT; i++) {
        sweep(F_ADD_INITIAL, VEC_ADD_INITIAL[i].hex);
    }
    for (unsigned i = 0u; i < VEC_GET_CONFIG_COUNT; i++) {
        sweep(F_GET_CONFIG, VEC_GET_CONFIG[i].hex);
    }
    for (unsigned i = 0u; i < VEC_REFRESH_COUNT; i++) {
        sweep(VEC_REFRESH[i].function, VEC_REFRESH[i].hex);
    }
    for (unsigned i = 0u; i < VEC_IMMEDIATE_COUNT; i++) {
        sweep(F_CONFIGURE_IMMEDIATE, VEC_IMMEDIATE[i].hex);
    }
    sweep(F_CONNECTIVITY, VEC_CONNECTIVITY_REQUEST);

    /*
     * The two walks on a list that is cut anywhere: an operation that is cut is damaged, an entry that is cut is not
     * the type, and neither walk goes on behind it.
     */
    for (unsigned i = 0u; i < VEC_PACKAGES_COUNT; i++) {
        const uint8_t *request;
        urdos_eim_package cut;
        unsigned wrong = 0u;

        arena_used = 0u;
        request = octets(VEC_PACKAGES[i].hex, &len);
        if (urdos_eim_decode_package(request, len, &package) != URDOS_EIM_FINE) {
            URDOS_TEST_FAIL("FAILED %s:%d: package %u\n", __FILE__, __LINE__, i);
            continue;
        }
        for (uint32_t keep = 0u; keep < package.operations.length; keep++) {
            urdos_eim_status status;
            unsigned guard = 0u;

            cut = package;
            cut.operations.data = at_edge(package.operations.data, keep);
            cut.operations.length = keep;
            at = 0u;
            do {
                status = urdos_eim_package_next(&cut, &at, &operation);
                guard++;
            } while ((status == URDOS_EIM_FINE || status == URDOS_EIM_REFUSED) && guard < 1000u);
            /* It ends where an operation ends, or it is damaged: a list that is cut inside an operation never just ends. */
            if (status == URDOS_EIM_END) {
                size_t whole = 0u;
                urdos_der_item item;
                bool boundary = keep == 0u;

                while (!boundary &&
                       urdos_der_in_next(package.operations.data, package.operations.length, &whole, &item) == URDOS_DER_IN_ITEM) {
                    boundary = whole == keep;
                }
                wrong += boundary ? 0u : 1u;
            } else {
                wrong += (status == URDOS_EIM_DAMAGED) ? 0u : 1u;
            }
        }
        CHECK_EQ_U(wrong, 0u);
    }
    for (unsigned i = 0u; i < VEC_ADD_INITIAL_COUNT; i++) {
        const uint8_t *request;
        urdos_eim_octets cut;
        unsigned wrong = 0u;

        arena_used = 0u;
        request = octets(VEC_ADD_INITIAL[i].hex, &len);
        if (urdos_eim_decode_add_initial(request, len, &list, &code) == URDOS_EIM_BAD) {
            URDOS_TEST_FAIL("FAILED %s:%d: list %u\n", __FILE__, __LINE__, i);
            continue;
        }
        for (uint32_t keep = 1u; keep < list.length; keep++) {
            urdos_eim_status status;
            unsigned guard = 0u;

            cut.data = at_edge(list.data, keep);
            cut.length = keep;
            at = 0u;
            do {
                status = urdos_eim_add_initial_next(&cut, &at, &config, &code);
                guard++;
            } while ((status == URDOS_EIM_FINE || status == URDOS_EIM_REFUSED) && guard < 1000u);
            if (status == URDOS_EIM_END) {
                size_t whole = 0u;
                urdos_der_item item;
                bool boundary = false;

                while (!boundary && urdos_der_in_next(list.data, list.length, &whole, &item) == URDOS_DER_IN_ITEM) {
                    boundary = whole == keep;
                }
                wrong += boundary ? 0u : 1u;
            } else {
                wrong += (status == URDOS_EIM_BAD) ? 0u : 1u;
            }
        }
        CHECK_EQ_U(wrong, 0u);
    }
    /* A list of nothing, and one with no octets behind a pointer, end at once. */
    memset(&package, 0, sizeof(package));
    at = 0u;
    CHECK_EQ_U(urdos_eim_package_next(&package, &at, &operation), URDOS_EIM_END);
    list.data = NULL;
    list.length = 0u;
    at = 0u;
    CHECK_EQ_U(urdos_eim_add_initial_next(&list, &at, &config, &code), URDOS_EIM_END);
    /* A place behind the end is not the end. */
    package.operations.data = one;
    package.operations.length = 1u;
    at = 2u;
    CHECK_EQ_U(urdos_eim_package_next(&package, &at, &operation), URDOS_EIM_DAMAGED);
    list.data = one;
    list.length = 1u;
    at = 2u;
    CHECK_EQ_U(urdos_eim_add_initial_next(&list, &at, &config, &code), URDOS_EIM_BAD);
}

/* What a refused request leaves in the caller's struct: nothing of the request. */
static void test_refused_outputs(void)
{
    static const uint8_t cut_flag[] = { 0xBFu, 0x5Au, 0x03u, 0x80u, 0x01u, 0x7Fu };
    static const uint8_t bad_immediate[] = { 0xBFu, 0x59u, 0x06u, 0x80u, 0x00u, 0x82u, 0x02u, 0xC3u, 0x28u };
    static const uint8_t bad_search[] = { 0xBFu, 0x55u, 0x05u, 0xA0u, 0x03u, 0x80u, 0x01u, 0xFFu };
    static const uint8_t bad_list[] = { 0xBFu, 0x57u, 0x09u, 0xA0u, 0x07u, 0x30u, 0x05u, 0x80u, 0x01u, 0x65u, 0x83u, 0x00u };
    /* enable with an ICCID and a rollbackFlag that has content; addEim with an eimId and a counter of no octet. */
    static const uint8_t bad_enable[] = { 0xBFu, 0x51u, 0x34u, 0x30u, 0x2Eu, 0x80u, 0x04u, 0x65u, 0x69u, 0x6Du, 0x31u, 0x5Au, 0x10u, 0x89u,
                                          0x04u, 0x90u, 0x32u, 0x12u, 0x34u, 0x51u, 0x23u, 0x45u, 0x12u, 0x34u, 0x56u, 0x78u, 0x90u, 0x12u,
                                          0x35u, 0x81u, 0x01u, 0x01u, 0xA0u, 0x11u, 0xA3u, 0x0Fu, 0x5Au, 0x0Au, 0x98u, 0x88u, 0x20u, 0x02u,
                                          0x14u, 0x36u, 0x58u, 0x70u, 0x92u, 0x14u, 0x05u, 0x01u, 0x00u, 0x5Fu, 0x37u, 0x01u, 0x00u };
    static const uint8_t bad_add[] = { 0xBFu, 0x51u, 0x2Au, 0x30u, 0x24u, 0x80u, 0x04u, 0x65u, 0x69u, 0x6Du, 0x31u, 0x5Au, 0x10u, 0x89u,
                                       0x04u, 0x90u, 0x32u, 0x12u, 0x34u, 0x51u, 0x23u, 0x45u, 0x12u, 0x34u, 0x56u, 0x78u, 0x90u, 0x12u,
                                       0x35u, 0x81u, 0x01u, 0x01u, 0xA1u, 0x07u, 0xA8u, 0x05u, 0x80u, 0x01u, 0x65u, 0x83u, 0x00u, 0x5Fu,
                                       0x37u, 0x01u, 0x00u };
    urdos_eim_package package;
    urdos_eim_operation operation;
    urdos_eim_immediate immediate;
    urdos_eim_octets octets_out = { edge, 5u };
    uint8_t code = 0xEEu;
    size_t at = 0u;
    bool refresh = true;

    /* An operation that is damaged hands out nothing, not the members that were read before the fault. */
    CHECK_EQ_U(urdos_eim_decode_package(at_edge(bad_enable, sizeof(bad_enable)), sizeof(bad_enable), &package), URDOS_EIM_FINE);
    CHECK_EQ_U(urdos_eim_package_next(&package, &at, &operation), URDOS_EIM_DAMAGED);
    CHECK(operation.kind == URDOS_EIM_OPERATION_NONE && operation.iccid == NULL && !operation.rollback);
    at = 0u;
    CHECK_EQ_U(urdos_eim_decode_package(at_edge(bad_add, sizeof(bad_add)), sizeof(bad_add), &package), URDOS_EIM_FINE);
    CHECK_EQ_U(urdos_eim_package_next(&package, &at, &operation), URDOS_EIM_DAMAGED);
    CHECK(operation.kind == URDOS_EIM_OPERATION_NONE && operation.config.eim_id.data == NULL && operation.code == 0u);

    CHECK_EQ_U(urdos_eim_decode_immediate_enable(at_edge(cut_flag, sizeof(cut_flag)), sizeof(cut_flag), &refresh), URDOS_EIM_BAD);
    CHECK(!refresh);
    memset(&immediate, 0xEE, sizeof(immediate));
    CHECK_EQ_U(urdos_eim_decode_configure_immediate(at_edge(bad_immediate, sizeof(bad_immediate)), sizeof(bad_immediate), &immediate),
               URDOS_EIM_BAD);
    CHECK(!immediate.enable && immediate.smdp_oid.data == NULL && immediate.smdp_address.data == NULL);
    CHECK_EQ_U(urdos_eim_decode_get_config(at_edge(bad_search, sizeof(bad_search)), sizeof(bad_search), &octets_out), URDOS_EIM_BAD);
    CHECK(octets_out.data == NULL && octets_out.length == 0u);
    octets_out.data = edge;
    CHECK_EQ_U(urdos_eim_decode_add_initial(at_edge(bad_list, sizeof(bad_list)), sizeof(bad_list), &octets_out, &code), URDOS_EIM_BAD);
    CHECK(octets_out.data == NULL && octets_out.length == 0u && code == 0u);
}

/* What the cases above ask only a status of: the values that were read. */
static void test_particulars(void)
{
    /* eimIdType 255, and eimSupportedProtocol with only a bit the module does not name (bit 5): read, and the bit not kept. */
    static const uint8_t unnamed[] = { 0xBFu, 0x57u, 0x0Fu, 0xA0u, 0x0Du, 0x30u, 0x0Bu, 0x80u, 0x01u,
                                       0x65u, 0x82u, 0x02u, 0x00u, 0xFFu, 0x87u, 0x02u, 0x02u, 0x04u };
    /* eimIdType 0, and bits in a second octet: eimProprietary (bit 4) is kept, bit 8 is not. */
    static const uint8_t second[] = { 0xBFu, 0x57u, 0x0Fu, 0xA0u, 0x0Du, 0x30u, 0x0Bu, 0x80u, 0x01u,
                                      0x65u, 0x82u, 0x01u, 0x00u, 0x87u, 0x03u, 0x07u, 0x08u, 0x80u };
    urdos_eim_octets list;
    urdos_eim_config config;
    uint8_t code;
    size_t at = 0u;

    CHECK_EQ_U(urdos_eim_decode_add_initial(at_edge(unnamed, sizeof(unnamed)), sizeof(unnamed), &list, &code), URDOS_EIM_FINE);
    CHECK_EQ_U(urdos_eim_add_initial_next(&list, &at, &config, &code), URDOS_EIM_FINE);
    CHECK(config.has_id_type && config.id_type == 255u && config.has_protocols && config.protocols == 0u);
    CHECK(config.counter_state == URDOS_EIM_INTEGER_ABSENT && config.token_state == URDOS_EIM_INTEGER_ABSENT && !config.indirect_download);
    at = 0u;
    CHECK_EQ_U(urdos_eim_decode_add_initial(at_edge(second, sizeof(second)), sizeof(second), &list, &code), URDOS_EIM_FINE);
    CHECK_EQ_U(urdos_eim_add_initial_next(&list, &at, &config, &code), URDOS_EIM_FINE);
    CHECK(config.has_id_type && config.id_type == 0u && config.has_protocols && config.protocols == URDOS_EIM_PROTOCOL_PROPRIETARY);
}

void test_eim_codec(void)
{
    test_tables_of_codes();
    test_codes();
    test_add_initial();
    test_get_config();
    test_packages();
    test_cases();
    test_small_requests();
    test_answers();
    test_answer_sizes();
    test_small_responses();
    test_encoder_rules();
    test_bounds();
    test_refused_outputs();
    test_particulars();
}
