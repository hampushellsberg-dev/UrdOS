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

/* UrdOS: access rules of a file. TS 102 221 v18.4 clauses 9.2, 9.3 and 9.5, Annex E. */
#include "urdos/access.h"

urdos_node urdos_access_arr(const urdos_fs *fs, urdos_node file)
{
    urdos_file_info info;
    urdos_file_info where;
    urdos_file_info found;
    urdos_node directory;
    urdos_node arr;
    unsigned depth;

    if (!urdos_fs_info(fs, file, &info)) {
        return URDOS_NODE_NONE;
    }
    if (info.kind == URDOS_FILE_MF || info.kind == URDOS_FILE_ADF) {
        directory = urdos_fs_mf(fs);
    } else {
        directory = info.parent;
    }
    /* A tree is never deeper than its node count: the bound ends the walk on a damaged table. */
    for (depth = 0u; depth <= fs->node_count; depth++) {
        if (!urdos_fs_info(fs, directory, &where) || !urdos_fs_is_directory(where.kind)) {
            return URDOS_NODE_NONE;
        }
        arr = urdos_fs_child(fs, directory, info.arr_fid);
        if (arr != URDOS_NODE_NONE) {
            if (!urdos_fs_info(fs, arr, &found) || found.kind != URDOS_FILE_EF_LINEAR_FIXED) {
                return URDOS_NODE_NONE;
            }
            return arr;
        }
        if (where.kind == URDOS_FILE_MF || where.kind == URDOS_FILE_ADF) {
            return URDOS_NODE_NONE;
        }
        directory = where.parent;
    }
    return URDOS_NODE_NONE;
}

uint8_t urdos_access_key_level(uint8_t key_ref)
{
#define LEVEL_ROW(first, last, level, name) \
    if (key_ref >= (first) && key_ref <= (last)) {   \
        return (level) == 3u || (level) == 4u ? 0u : (uint8_t)(level); \
    }
    URDOS_ACCESS_TABLE_9_3(LEVEL_ROW)
#undef LEVEL_ROW
    return 0u;
}

uint8_t urdos_access_se_of(bool application_enabled, bool universal_used, bool universal_enabled, char *pin_to_verify)
{
#define SE_ROW(appl, used, universal, verify, se)                                                           \
    if (application_enabled == (appl) && universal_used == (used) && universal_enabled == (universal)) { \
        if (pin_to_verify != NULL) {                                                                     \
            *pin_to_verify = (verify);                                                                   \
        }                                                                                                \
        return (uint8_t)(se);                                                                            \
    }
    URDOS_ACCESS_TABLE_9_1(SE_ROW)
#undef SE_ROW
    /* Every combination of the three is a row; this is not reached. */
    return URDOS_SE_00;
}

uint8_t urdos_access_record_for(const urdos_file_info *info, uint8_t se)
{
    uint8_t i;

    if (info->arr_se_count == 0u) {
        return info->arr_record;
    }
    for (i = 0u; i < info->arr_se_count && i < URDOS_ARR_SE_PAIRS_MAX; i++) {
        if (info->arr_se_id[i] == se) {
            return info->arr_se_record[i];
        }
    }
    return 0u;
}

/* One TLV with a one-byte tag and a one-byte length inside `len` bytes; false when it does not fit. */
static bool tlv(const uint8_t *data, size_t len, size_t at, uint8_t *tag, uint8_t *value_len)
{
    if (at + 2u > len || data[at + 1u] > len - at - 2u) {
        return false;
    }
    *tag = data[at];
    *value_len = data[at + 1u];
    return true;
}

/* Table 7.10: the access mode data objects are '80' to '8F' and '9C'. */
static bool is_am_do(uint8_t tag)
{
    return (tag & 0xF0u) == 0x80u || tag == URDOS_ACCESS_TAG_AM_STATE_MACHINE;
}

typedef enum {
    SC_MALFORMED = 0,
    SC_NOT_SATISFIED,
    SC_SATISFIED
} sc_result;

/* What one evaluation of an access mode's conditions knows beside the asker. */
typedef struct {
    const urdos_access_context *in;
    bool replace; /* the condition names one global key reference only: a replaced application PIN is the universal PIN */
} evaluation;

/* A key reference of a CRT, as the asker holds it, with the replacement of clause 11.1.11.1. */
static bool key_holds(const evaluation *e, uint8_t key_ref)
{
    const urdos_access_asker *asker = &e->in->asker;

    if (e->replace && key_ref >= 0x01u && key_ref <= 0x08u && (e->in->replaced & (1u << (key_ref - 1u))) != 0u) {
        return asker->satisfied(asker->ctx, URDOS_KEY_REF_UNIVERSAL_PIN);
    }
    return asker->satisfied(asker->ctx, key_ref);
}

/*
 * The key reference of a CRT (clause 9.5.1: "a usage qualifier TLV DO (tag '95') and a Key reference TLV DO (tag
 * '83')", one octet each by Table 9.3). False when the CRT is malformed; *known false when it holds a data object
 * Table 7.11 does not name, which the card cannot evaluate.
 */
static bool crt_key(const uint8_t *value, uint8_t len, uint8_t *key_ref, bool *known)
{
    size_t at = 0u;
    uint8_t tag;
    uint8_t inner_len;
    bool has_key = false;
    bool has_usage = false;

    *known = true;
    while (at < len) {
        if (!tlv(value, len, at, &tag, &inner_len)) {
            return false;
        }
        if (tag == URDOS_CRT_KEY_REFERENCE) {
            if (inner_len != 1u || has_key) {
                return false;
            }
            *key_ref = value[at + 2u];
            has_key = true;
        } else if (tag == URDOS_CRT_USAGE_QUALIFIER) {
            if (inner_len != 1u || has_usage) {
                return false;
            }
            has_usage = true;
        } else {
            *known = false;
        }
        at += 2u + inner_len;
    }
    return has_key;
}

/*
 * A security condition byte (tag '9E', and the SC bytes of the compact format), Annex E.2.2 with pySim's reading of
 * ISO/IEC 7816-4: '00' no condition, 'FF' never; otherwise b8 and b7 to b5 name secure messaging, external and user
 * authentication by a security environment in b4 to b1, none of which the card can determine (clause 9.2.0).
 */
static sc_result condition_byte(uint8_t sc, bool always)
{
    if (sc == 0x00u) {
        return always ? SC_SATISFIED : SC_NOT_SATISFIED;
    }
    return SC_NOT_SATISFIED;
}

/* A security condition that is no template: ALWays, NEVer, a condition byte or a CRT. */
static sc_result simple_condition(const evaluation *e, uint8_t tag, const uint8_t *value, uint8_t len)
{
    uint8_t key_ref = 0u;
    bool known = true;

    switch (tag) {
    case URDOS_ACCESS_TAG_SC_ALWAYS:
        if (len != 0u) {
            return SC_MALFORMED;
        }
        return e->in->asker.always ? SC_SATISFIED : SC_NOT_SATISFIED;
    case URDOS_ACCESS_TAG_SC_NEVER:
        return (len == 0u) ? SC_NOT_SATISFIED : SC_MALFORMED;
    case URDOS_ACCESS_TAG_SC_BYTE:
        return (len == 1u) ? condition_byte(value[0], e->in->asker.always) : SC_MALFORMED;
    case URDOS_ACCESS_TAG_SC_CRT:
        if (!crt_key(value, len, &key_ref, &known)) {
            return SC_MALFORMED;
        }
        return (known && key_holds(e, key_ref)) ? SC_SATISFIED : SC_NOT_SATISFIED;
    default:
        /* A condition Table 7.10 does not name cannot be met. */
        return SC_NOT_SATISFIED;
    }
}

static bool is_template(uint8_t tag)
{
    return tag == URDOS_ACCESS_TAG_SC_OR || tag == URDOS_ACCESS_TAG_SC_AND || tag == URDOS_ACCESS_TAG_SC_NOT;
}

/*
 * A template of conditions. OR: one is enough; AND: all have to hold (Annex E.3.2); NOT: none may
 * hold. Clause 9.2.4: "SC_DOs OR and AND relations shall contain at least two access conditions";
 * a template inside a template is not read (pySim's templates hold only simple conditions).
 */
static sc_result template_condition(const evaluation *e, uint8_t tag, const uint8_t *value, uint8_t len)
{
    size_t at = 0u;
    unsigned count = 0u;
    unsigned held = 0u;
    uint8_t inner_tag;
    uint8_t inner_len;

    while (at < len) {
        sc_result one;

        if (!tlv(value, len, at, &inner_tag, &inner_len)) {
            return SC_MALFORMED;
        }
        if (is_template(inner_tag)) {
            return SC_MALFORMED;
        }
        one = simple_condition(e, inner_tag, &value[at + 2u], inner_len);
        if (one == SC_MALFORMED) {
            return SC_MALFORMED;
        }
        count++;
        held += (one == SC_SATISFIED) ? 1u : 0u;
        at += 2u + inner_len;
    }
    if (tag == URDOS_ACCESS_TAG_SC_NOT) {
        if (count == 0u) {
            return SC_MALFORMED;
        }
        return (held == 0u) ? SC_SATISFIED : SC_NOT_SATISFIED;
    }
    if (count < 2u) {
        return SC_MALFORMED;
    }
    if (tag == URDOS_ACCESS_TAG_SC_OR) {
        return (held != 0u) ? SC_SATISFIED : SC_NOT_SATISFIED;
    }
    return (held == count) ? SC_SATISFIED : SC_NOT_SATISFIED;
}

/* Adds the global key references of one condition (b8 '0', Table 11.15) to a set of 32 bits; '01' to '1E' fit. */
static uint32_t globals_of(uint8_t tag, const uint8_t *value, uint8_t len)
{
    uint8_t key_ref = 0u;
    bool known = true;

    if (tag == URDOS_ACCESS_TAG_SC_CRT && crt_key(value, len, &key_ref, &known) && (key_ref & URDOS_KEY_REF_LOCAL) == 0u &&
        key_ref != 0u && key_ref < 32u) {
        return (uint32_t)1u << key_ref;
    }
    return 0u;
}

/* The global key references the conditions of one access mode name, those inside templates included. */
static unsigned global_count(const uint8_t *rule, size_t len, size_t at)
{
    uint32_t set = 0u;
    unsigned count = 0u;
    uint8_t tag;
    uint8_t value_len;

    while (at < len && rule[at] != 0xFFu && !is_am_do(rule[at]) && tlv(rule, len, at, &tag, &value_len)) {
        if (is_template(tag)) {
            size_t inner = 0u;
            uint8_t inner_tag;
            uint8_t inner_len;

            while (inner < value_len && tlv(&rule[at + 2u], value_len, inner, &inner_tag, &inner_len)) {
                set |= globals_of(inner_tag, &rule[at + 2u + inner + 2u], inner_len);
                inner += 2u + inner_len;
            }
        } else {
            set |= globals_of(tag, &rule[at + 2u], value_len);
        }
        at += 2u + value_len;
    }
    for (; set != 0u; set &= set - 1u) {
        count++;
    }
    return count;
}

/*
 * Does an AM_DO name the operation? '80': the AM byte (clause 9.2.5 for b8). '81' to '8F': command descriptions, one
 * octet each for CLA (b4), INS (b3), P1 (b2), P2 (b1) of its tag (pySim's _AM_DO_CHDR after ISO/IEC 7816-4), in "the
 * definition list to follow in the value part" (clause 9.2.2): one description or several of that size. A command is
 * named by its instruction, so a description that also names CLA, P1 or P2 names nothing a caller can match.
 * '9C': a proprietary state machine, which no document gives the card (named in no operation). False when malformed.
 */
static bool am_applies(uint8_t tag, const uint8_t *value, uint8_t len, uint8_t mode, uint8_t ins, bool *applies)
{
    uint8_t bits;
    uint8_t expected = 0u;
    uint8_t i;

    *applies = false;
    if (tag == URDOS_ACCESS_TAG_AM_GENERIC) {
        if (len != 1u) {
            return false;
        }
        bits = value[0];
        if ((bits & URDOS_AM_PROPRIETARY) != 0u) {
            bits &= (uint8_t)~(URDOS_AM_PROPRIETARY | URDOS_AM_PROPRIETARY_BITS);
        }
        *applies = mode != 0u && (bits & mode) != 0u;
        return true;
    }
    if (tag == URDOS_ACCESS_TAG_AM_STATE_MACHINE) {
        return true;
    }
    for (bits = (uint8_t)(tag & 0x0Fu); bits != 0u; bits &= (uint8_t)(bits - 1u)) {
        expected++;
    }
    if (expected == 0u || len == 0u || len % expected != 0u) {
        return false;
    }
    /* With INS the only octet: tag '84'. */
    for (i = 0u; i < len && tag == 0x84u; i++) {
        if (mode == 0u && value[i] == ins) {
            *applies = true;
        }
    }
    return true;
}

bool urdos_access_rule_allows_in(const uint8_t *rule, size_t len, uint8_t mode, uint8_t ins, const urdos_access_context *in)
{
    size_t at = 0u;
    bool granted = false;

    /* Unused bytes of a record are 'FF'. */
    while (at < len && rule[at] != 0xFFu) {
        uint8_t tag;
        uint8_t value_len;
        bool applies = false;
        bool all = true;
        unsigned conditions = 0u;
        evaluation e;

        /* An AM_DO: which operations the security conditions after it are for. */
        if (!tlv(rule, len, at, &tag, &value_len) || !is_am_do(tag) || !am_applies(tag, &rule[at + 2u], value_len, mode, ins, &applies)) {
            return false;
        }
        at += 2u + value_len;
        e.in = in;
        e.replace = in->replaced != 0u && global_count(rule, len, at) == 1u;

        /* Its SC_DOs, up to the next AM_DO. Side by side they all have to hold (Annex E.3.2). */
        while (at < len && rule[at] != 0xFFu && !is_am_do(rule[at])) {
            sc_result result;

            if (!tlv(rule, len, at, &tag, &value_len)) {
                return false;
            }
            if (is_template(tag)) {
                result = template_condition(&e, tag, &rule[at + 2u], value_len);
            } else {
                result = simple_condition(&e, tag, &rule[at + 2u], value_len);
            }
            if (result == SC_MALFORMED) {
                return false;
            }
            if (result != SC_SATISFIED) {
                all = false;
            }
            conditions++;
            at += 2u + value_len;
        }
        if (conditions == 0u) {
            /* An access mode with no condition says nothing that can be evaluated. */
            return false;
        }
        /* Several sets that name the same operation are alternatives (Annex E.3.1). */
        if (applies && all) {
            granted = true;
        }
    }
    return granted;
}

bool urdos_access_rule_allows_for(const uint8_t *rule, size_t len, uint8_t mode, uint8_t ins, const urdos_access_asker *asker)
{
    urdos_access_context in;

    in.asker = *asker;
    in.se = URDOS_SE_ANY;
    in.replaced = 0u;
    return urdos_access_rule_allows_in(rule, len, mode, ins, &in);
}

bool urdos_access_rule_allows(const uint8_t *rule, size_t len, uint8_t mode, uint8_t ins, urdos_key_satisfied *satisfied,
                              void *ctx)
{
    urdos_access_asker terminal = { satisfied, ctx, true };

    return urdos_access_rule_allows_for(rule, len, mode, ins, &terminal);
}

/* The rule of one record of a file's EF.ARR. */
static bool record_allows(const urdos_fs *fs, urdos_node arr, uint8_t record, uint8_t mode, uint8_t ins,
                          const urdos_access_context *in)
{
    urdos_file_info arr_info;
    uint8_t rule[URDOS_RECORD_LENGTH_MAX];

    if (record == 0u || !urdos_fs_info(fs, arr, &arr_info) || !urdos_fs_read_record(fs, arr, record, rule)) {
        return false;
    }
    return urdos_access_rule_allows_in(rule, arr_info.record_length, mode, ins, in);
}

bool urdos_access_allowed_in(const urdos_fs *fs, urdos_node file, uint8_t mode, uint8_t ins, const urdos_access_context *in)
{
    urdos_file_info info;
    urdos_node arr;
    uint8_t own[URDOS_OWN_RULE_MAX];
    size_t own_len = 0u;
    uint8_t i;

    /*
     * C6: a file's own compact or expanded attributes (TS 102 221 v18.4 clauses 9.2.5, 9.2.6), in the expanded
     * form an EF.ARR record has (urdos_fs_own_rule), are its rule; only a file with '8B' looks for an EF.ARR.
     */
    if (urdos_fs_own_rule(fs, file, own, sizeof(own), &own_len)) {
        return urdos_access_rule_allows_in(own, own_len, mode, ins, in);
    }
    arr = urdos_access_arr(fs, file);
    /* Clause 9.2.0: if the access condition cannot be determined, access is not granted. */
    if (arr == URDOS_NODE_NONE || !urdos_fs_info(fs, file, &info)) {
        return false;
    }
    if (info.arr_se_count == 0u || in->se != URDOS_SE_ANY) {
        /* A SE the reference names no record for has no rule (clause 9.3.1: "evaluate the SEID"). */
        return record_allows(fs, arr, urdos_access_record_for(&info, in->se), mode, ins, in);
    }
    for (i = 0u; i < info.arr_se_count && i < URDOS_ARR_SE_PAIRS_MAX; i++) {
        if (!record_allows(fs, arr, info.arr_se_record[i], mode, ins, in)) {
            return false;
        }
    }
    return true;
}

bool urdos_access_allowed_for(const urdos_fs *fs, urdos_node file, uint8_t mode, uint8_t ins, const urdos_access_asker *asker)
{
    urdos_access_context in;

    in.asker = *asker;
    in.se = URDOS_SE_ANY;
    in.replaced = 0u;
    return urdos_access_allowed_in(fs, file, mode, ins, &in);
}

bool urdos_access_allowed(const urdos_fs *fs, urdos_node file, uint8_t mode, uint8_t ins, urdos_key_satisfied *satisfied,
                          void *ctx)
{
    urdos_access_asker terminal = { satisfied, ctx, true };

    return urdos_access_allowed_for(fs, file, mode, ins, &terminal);
}

bool urdos_access_compact_allows(const uint8_t *value, size_t len, uint8_t mode, const urdos_access_asker *asker)
{
    size_t at = 0u;
    bool granted = false;

    while (at < len) {
        uint8_t am = value[at];
        uint8_t bit;
        bool all = true;
        bool applies = false;

        at++;
        /* Annex E.2.1: one SC byte per bit of b7 to b1 that is set, in the order b7 to b1, b8 excluded. */
        for (bit = 0x40u; bit != 0u; bit >>= 1) {
            if ((am & bit) == 0u) {
                continue;
            }
            if (at >= len) {
                return false;
            }
            if ((bit & mode) != 0u && !((am & URDOS_AM_PROPRIETARY) != 0u && (bit & URDOS_AM_PROPRIETARY_BITS) != 0u)) {
                applies = true;
                all = condition_byte(value[at], asker->always) == SC_SATISFIED;
            }
            at++;
        }
        if (am == 0x00u) {
            /* An AM byte with no bit set is followed by no SC byte and names nothing; a run of them is no rule. */
            return false;
        }
        /* Clause 9.2.5: several sets are an OR. */
        if (applies && all) {
            granted = true;
        }
    }
    return granted;
}
