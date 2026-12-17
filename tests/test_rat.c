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
 * UrdOS tests: the Rules Authorisation Table (core/src/rat.c; SGP.22 v2.7 clauses 2.9.2.1, 2.9.3.1, 5.7.8, 5.7.22).
 *
 * The tables are SGP.23 v1.14 Annex D.3.2's PPARs (page 811) with this tree's test identifiers: #PPR1_WITH_OWNER_GID
 * (mccMnc 001/01, gid1 'AABB', gid2 'CCDD'), #PPR1_WITHOUT_GID (999/99), #PPR2_WITHOUT_CONSENT ('92EEEE', empty gids) and
 * #PPRS_ALLOWED ('EEEEEE', empty gids). Their octets were written by pySim's module (GetRatResponse), not by the card.
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/der_out.h"
#include "urdos/es10_info.h"
#include "urdos/rat.h"

/* GetRatResponse of the first three PPARs, of all four, and of #PPR1_WITHOUT_GID alone; each table is what follows 'A0' and its length. */
#define RESPONSE_A "BF4346A044"
#define TABLE_A                                                                                                                   \
    "301980020640A10F300D800300F1108102AABB8202CCDD82020780301180020640A1073005800399F99982020780301480020520A10B3009800392EEEE81" \
    "008200820100"
#define TABLE_B TABLE_A "301580020560A10B30098003EEEEEE8100820082020780"
#define TABLE_P1 "301180020640A1073005800399F99982020780"

static uint8_t table[600];
static uint8_t bad[600];
static uint8_t want[700];
static uint8_t arena[700];

static size_t from_hex(const char *hex, uint8_t *bytes)
{
    size_t n = hex_bytes(hex, bytes, sizeof(want));

    CHECK(strlen(hex) == 2u * n);
    return n;
}

static urdos_es10_operator_id owner(const uint8_t *mcc_mnc, const uint8_t *gid1, uint32_t gid1_len, const uint8_t *gid2, uint32_t gid2_len)
{
    urdos_es10_operator_id id;

    id.mcc_mnc = mcc_mnc;
    id.gid1 = gid1;
    id.gid1_len = gid1_len;
    id.gid2 = gid2;
    id.gid2_len = gid2_len;
    return id;
}

/* The table with one octet at `at` replaced: a table that is not the type. */
static bool valid_with(size_t len, size_t at, uint8_t value)
{
    memcpy(bad, table, len);
    bad[at] = value;
    return urdos_rat_valid(bad, len);
}

void test_rat(void)
{
    static const uint8_t op_00101[3] = { 0x00u, 0xF1u, 0x10u };
    static const uint8_t op_99999[3] = { 0x99u, 0xF9u, 0x99u };
    static const uint8_t op_29x[3] = { 0x92u, 0xF1u, 0x10u };
    static const uint8_t op_39x[3] = { 0x93u, 0xF1u, 0x10u };
    static const uint8_t gid1[2] = { 0xAAu, 0xBBu };
    static const uint8_t gid2[2] = { 0xCCu, 0xDDu };
    static const uint8_t other[1] = { 0x01u };
    urdos_es10_operator_id id;
    size_t a = from_hex(TABLE_A, table);
    size_t n;

    /* Table A: the three rules, each operator matched by the rules of clause 2.9.2.1. */
    CHECK(urdos_rat_valid(table, a));
    CHECK(urdos_rat_valid(NULL, 0u));
    CHECK_EQ_U(urdos_rat_without_rule(table, a), 0u);
    id = owner(op_00101, gid1, 2u, gid2, 2u);
    CHECK(urdos_rat_allows(table, a, URDOS_ES10_PPR1, &id));  /* gid1 and gid2 "exactly match" */
    CHECK(!urdos_rat_allows(table, a, URDOS_ES10_PPR2, &id)); /* no rule of ppr2 names 001/01 */
    id = owner(op_00101, gid1, 2u, NULL, 0u);
    CHECK(!urdos_rat_allows(table, a, URDOS_ES10_PPR1, &id)); /* gid2 there in the rule, not in the owner */
    id = owner(op_00101, gid1, 2u, other, 1u);
    CHECK(!urdos_rat_allows(table, a, URDOS_ES10_PPR1, &id)); /* another gid2 */
    id = owner(op_00101, gid1, 1u, gid2, 2u);
    CHECK(!urdos_rat_allows(table, a, URDOS_ES10_PPR1, &id)); /* a gid1 that is the rule's first octet only */
    id = owner(op_99999, NULL, 0u, NULL, 0u);
    CHECK(urdos_rat_allows(table, a, URDOS_ES10_PPR1, &id)); /* omitted gids match an owner without them */
    id = owner(op_99999, other, 1u, NULL, 0u);
    CHECK(!urdos_rat_allows(table, a, URDOS_ES10_PPR1, &id)); /* "SHALL only match a profileOwner field where ... absent" */
    id = owner(op_29x, other, 1u, gid2, 2u);
    CHECK(urdos_rat_allows(table, a, URDOS_ES10_PPR2, &id));  /* 'E' digits and empty gids are wildcards */
    CHECK(!urdos_rat_allows(table, a, URDOS_ES10_PPR1, &id)); /* the wildcard rule is ppr2's alone */
    id = owner(op_39x, NULL, 0u, NULL, 0u);
    CHECK(!urdos_rat_allows(table, a, URDOS_ES10_PPR2, &id)); /* MCC digit 1 is the rule's '2', not a wildcard */
    CHECK(!urdos_rat_allows(table, a, URDOS_ES10_PPR_UPDATE_CONTROL, &id));
    CHECK(!urdos_rat_allows(table, a, URDOS_ES10_PPR1, NULL));

    /* Table B: #PPRS_ALLOWED behind them allows both PPRs for any owner. */
    n = from_hex(TABLE_B, table);
    CHECK(urdos_rat_valid(table, n));
    id = owner(op_39x, other, 1u, NULL, 0u);
    CHECK(urdos_rat_allows(table, n, URDOS_ES10_PPR1, &id) && urdos_rat_allows(table, n, URDOS_ES10_PPR2, &id));
    CHECK_EQ_U(urdos_rat_without_rule(table, n), 0u);

    /* A table of ppr1's rule alone forbids ppr2; one with no rule forbids both, and allows nothing. */
    n = from_hex(TABLE_P1, table);
    CHECK_EQ_U(urdos_rat_without_rule(table, n), 1u << URDOS_ES10_PPR2);
    CHECK_EQ_U(urdos_rat_without_rule(table, 0u), (1u << URDOS_ES10_PPR1) | (1u << URDOS_ES10_PPR2));
    id = owner(op_99999, NULL, 0u, NULL, 0u);
    CHECK(!urdos_rat_allows(table, 0u, URDOS_ES10_PPR1, &id));

    /*
     * Tables that are not the type: a pprIds of pprUpdateControl alone (no PPR), an mccMnc of two octets, a member [3]
     * behind pprFlags, an octet behind the table, a rule that is no SEQUENCE, a length past the end. A table that is not
     * valid allows nothing and forbids both.
     */
    n = from_hex(TABLE_P1, table);
    /* '06 40' -> '07 80': pprUpdateControl only. */
    memcpy(bad, table, n);
    bad[4] = 0x07u;
    bad[5] = 0x80u;
    CHECK(!urdos_rat_valid(bad, n));
    CHECK(!valid_with(n, 11u, 0x02u)); /* mccMnc '80 03' -> '80 02' */
    CHECK(!valid_with(n, 0u, 0x31u));  /* a rule under SET OF's tag */
    CHECK(!valid_with(n, 1u, 0x12u));  /* the rule's length past the table */
    table[n] = 0x00u;
    CHECK(!urdos_rat_valid(table, n + 1u));
    n = from_hex("301480020640A1073005800399F9998202078083010030", table);
    CHECK(!urdos_rat_valid(table, n - 1u)); /* [3] behind pprFlags */
    CHECK_EQ_U(urdos_rat_without_rule(table, n - 1u), (1u << URDOS_ES10_PPR1) | (1u << URDOS_ES10_PPR2));
    id = owner(op_99999, NULL, 0u, NULL, 0u);
    CHECK(!urdos_rat_allows(table, n - 1u, URDOS_ES10_PPR1, &id));
    CHECK(!urdos_rat_valid(NULL, 1u));

    /* GetRatResponse from the stored table: pySim's octets of the same table, octet for octet; none is an empty rat. */
    {
        urdos_der_out w;
        size_t len = 0u;
        const uint8_t *data;

        a = from_hex(TABLE_A, table);
        n = from_hex(RESPONSE_A TABLE_A, want);
        urdos_der_out_begin(&w, arena, sizeof(arena));
        CHECK(urdos_es10_rat_response_stored(&w, table, a));
        data = urdos_der_out_data(&w, &len);
        CHECK(data != NULL && len == n && memcmp(data, want, n) == 0);
        n = from_hex("BF4302A000", want);
        urdos_der_out_begin(&w, arena, sizeof(arena));
        CHECK(urdos_es10_rat_response_stored(&w, NULL, 0u));
        data = urdos_der_out_data(&w, &len);
        CHECK(data != NULL && len == n && memcmp(data, want, n) == 0);
        urdos_der_out_begin(&w, arena, sizeof(arena));
        CHECK(!urdos_es10_rat_response_stored(&w, NULL, 3u));
    }
}
