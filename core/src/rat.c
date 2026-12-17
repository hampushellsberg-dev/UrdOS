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
 * UrdOS: the Rules Authorisation Table, read from the platform where it lies, and the match of a profile owner against
 * its rules (urdos/rat.h; SGP.22 v2.7 clauses 2.9.2.1, 2.9.3.1 and 5.7.22).
 */
#include <string.h>

#include "urdos/der_out.h"
#include "urdos/rat.h"

#define SEQUENCE URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE)
#define CONTEXT(number) URDOS_DER_TAG(URDOS_DER_CONTEXT, (number))
#define CONTEXT_CONSTRUCTED(number) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (number))

/* The PPRs clause 2.9.1 defines: PprIds' ppr1(1) and ppr2(2) (clause 2.8.1.1). pprUpdateControl(0) is no rule. */
#define PPR_RULES ((1u << URDOS_ES10_PPR1) | (1u << URDOS_ES10_PPR2))
#define WILDCARD_DIGIT 0x0Eu

/* An OperatorId of a rule: mccMnc and the two gids, each gid there or not. */
typedef struct {
    const uint8_t *mcc_mnc;
    bool has_gid1;
    bool has_gid2;
    urdos_der_item gid1;
    urdos_der_item gid2;
} rule_operator;

/* Nothing stands behind the members a walk has taken: the table is the card's own, so nothing of a later version either. */
static bool walk_done(urdos_der_walk *w, const urdos_der_tag *members, size_t count)
{
    bool extended = false;

    return urdos_der_walk_end(w, members, count, URDOS_DER_AGAIN_BY_TAG, &extended) == URDOS_DER_FITS && !extended;
}

static bool operator_read(const urdos_der_item *item, rule_operator *op)
{
    static const urdos_der_tag members[] = { CONTEXT(0u), CONTEXT(1u), CONTEXT(2u) };
    urdos_der_walk w;
    urdos_der_item member;

    memset(op, 0, sizeof(*op));
    urdos_der_walk_begin(&w, item->value, item->length);
    if (!urdos_der_walk_take(&w, CONTEXT(0u), &member) || member.length != URDOS_ES10_MCC_MNC) {
        return false;
    }
    op->mcc_mnc = member.value;
    op->has_gid1 = urdos_der_walk_take(&w, CONTEXT(1u), &op->gid1);
    op->has_gid2 = urdos_der_walk_take(&w, CONTEXT(2u), &op->gid2);
    return walk_done(&w, members, sizeof(members) / sizeof(members[0]));
}

/* One rule: its pprIds as a mask and its allowedOperators, each operator read; false for one that is not the type. */
static bool rule_read(const urdos_der_item *item, uint32_t *mask, urdos_der_item *operators)
{
    static const urdos_der_tag members[] = { CONTEXT(0u), CONTEXT_CONSTRUCTED(1u), CONTEXT(2u) };
    urdos_der_walk w;
    urdos_der_walk ops;
    urdos_der_item member;
    urdos_der_item op;
    urdos_der_bits bits;
    rule_operator read;
    bool beyond = false;

    urdos_der_walk_begin(&w, item->value, item->length);
    /* "The pprIds data object SHALL identify at least one PPR" (clause 5.7.22). */
    if (!urdos_der_walk_take(&w, CONTEXT(0u), &member) || !urdos_der_in_bits(member.value, member.length, true, &bits)) {
        return false;
    }
    *mask = urdos_der_bits_mask(bits, &beyond);
    if (beyond || (*mask & PPR_RULES) == 0u || !urdos_der_walk_take(&w, CONTEXT_CONSTRUCTED(1u), operators)) {
        return false;
    }
    urdos_der_walk_begin(&ops, operators->value, operators->length);
    while (urdos_der_walk_take(&ops, SEQUENCE, &op)) {
        if (!operator_read(&op, &read)) {
            return false;
        }
    }
    if (ops.state != URDOS_DER_IN_END) {
        return false;
    }
    if (!urdos_der_walk_take(&w, CONTEXT(2u), &member) || !urdos_der_in_bits(member.value, member.length, true, &bits)) {
        return false;
    }
    return walk_done(&w, members, sizeof(members) / sizeof(members[0]));
}

bool urdos_rat_valid(const uint8_t *data, size_t len)
{
    urdos_der_walk w;
    urdos_der_item item;
    urdos_der_item operators;
    uint32_t mask;

    if (data == NULL && len > 0u) {
        return false;
    }
    urdos_der_walk_begin(&w, data, len);
    while (urdos_der_walk_take(&w, SEQUENCE, &item)) {
        if (!rule_read(&item, &mask, &operators)) {
            return false;
        }
    }
    return w.state == URDOS_DER_IN_END;
}

bool urdos_rat_load(const urdos_platform *platform, uint8_t *buffer, size_t cap, size_t *len)
{
    *len = 0u;
    if (cap < URDOS_RAT_OCTETS_MAX) {
        return false;
    }
    /* A buffer of the item's most holds any stored table: one that cannot be read is not there. */
    if (!urdos_platform_get(platform, URDOS_PLATFORM_RAT, buffer, cap, len)) {
        *len = 0u;
        return true;
    }
    if (!urdos_rat_valid(buffer, *len)) {
        *len = 0u;
        return false;
    }
    return true;
}

/* A digit of a three-octet MCC and MNC in the order of TS 24.008 v19.5 Figure 10.5.3: MCC 1, 2, 3, MNC 1, 2, 3. */
static uint8_t digit(const uint8_t *mcc_mnc, unsigned n)
{
    static const uint8_t octet[6] = { 0u, 0u, 1u, 2u, 2u, 1u };
    static const uint8_t high[6] = { 0u, 1u, 0u, 0u, 1u, 1u };

    return high[n] ? (uint8_t)(mcc_mnc[octet[n]] >> 4) : (uint8_t)(mcc_mnc[octet[n]] & 0x0Fu);
}

static bool gid_matches(bool has, const urdos_der_item *rule, const uint8_t *owner, uint32_t owner_len)
{
    if (!has) {
        /* "An omitted gid1 or gid2 value in the PPAR SHALL only match a profileOwner field where the corresponding gid1 or gid2 value is absent." */
        return owner == NULL;
    }
    if (rule->length == 0u) {
        /* "The gid1 or gid2 data objects can be wildcard-ed by setting an empty value (length zero)." */
        return true;
    }
    /* "a non-empty gid1 or gid2 value SHALL exactly match the corresponding value in the profileOwner field". */
    return owner != NULL && owner_len == rule->length && memcmp(owner, rule->value, owner_len) == 0;
}

static bool operator_matches(const rule_operator *op, const urdos_es10_operator_id *owner)
{
    unsigned n;

    for (n = 0u; n < 6u; n++) {
        uint8_t want = digit(op->mcc_mnc, n);

        /* "Any of the digits of the mccMnc data object can be wildcard-ed by setting the appropriate nibble to 'E'." */
        if (want != WILDCARD_DIGIT && want != digit(owner->mcc_mnc, n)) {
            return false;
        }
    }
    return gid_matches(op->has_gid1, &op->gid1, owner->gid1, owner->gid1_len) &&
           gid_matches(op->has_gid2, &op->gid2, owner->gid2, owner->gid2_len);
}

bool urdos_rat_allows(const uint8_t *data, size_t len, unsigned ppr, const urdos_es10_operator_id *owner)
{
    urdos_der_walk w;
    urdos_der_item item;
    urdos_der_item operators;
    uint32_t mask;

    if (owner == NULL || owner->mcc_mnc == NULL || ppr >= 32u || !urdos_rat_valid(data, len)) {
        return false;
    }
    urdos_der_walk_begin(&w, data, len);
    while (urdos_der_walk_take(&w, SEQUENCE, &item)) {
        urdos_der_walk ops;
        urdos_der_item op;
        rule_operator read;

        if (!rule_read(&item, &mask, &operators) || (mask & (1u << ppr)) == 0u) {
            continue;
        }
        urdos_der_walk_begin(&ops, operators.value, operators.length);
        while (urdos_der_walk_take(&ops, SEQUENCE, &op)) {
            if (operator_read(&op, &read) && operator_matches(&read, owner)) {
                return true;
            }
        }
    }
    return false;
}

uint32_t urdos_rat_without_rule(const uint8_t *data, size_t len)
{
    urdos_der_walk w;
    urdos_der_item item;
    urdos_der_item operators;
    uint32_t mask;
    uint32_t named = 0u;

    if (!urdos_rat_valid(data, len)) {
        return PPR_RULES;
    }
    urdos_der_walk_begin(&w, data, len);
    while (urdos_der_walk_take(&w, SEQUENCE, &item)) {
        if (rule_read(&item, &mask, &operators)) {
            named |= mask;
        }
    }
    return PPR_RULES & ~named;
}
