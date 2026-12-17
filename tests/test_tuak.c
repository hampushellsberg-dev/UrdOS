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
 * UrdOS tests: the permutation Keccak-f[1600] and Tuak. The six permutation test sets and the six
 * Tuak test sets of 3GPP TS 35.233 v19 clauses 5 and 6, and fourteen cases of other lengths against a
 * second implementation (tests/tuak_reference.py).
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/tuak.h"

/* ---- 3GPP TS 35.233 v19 clause 5: 6 of 6 test sets of the permutation ---- */
static void test_permutation(void)
{
    static const struct {
        const char *in, *expected;
    } sets[] = {
#include "data/keccak_ts35233.inc"
    };
    uint8_t state[URDOS_KECCAK_STATE];
    uint8_t expected[URDOS_KECCAK_STATE];
    size_t i;

    CHECK_EQ_U(sizeof(sets) / sizeof(sets[0]), 6);
    for (i = 0; i < sizeof(sets) / sizeof(sets[0]); i++) {
        CHECK_EQ_U(hex_bytes(sets[i].in, state, sizeof(state)), sizeof(state));
        CHECK_EQ_U(hex_bytes(sets[i].expected, expected, sizeof(expected)), sizeof(expected));
        urdos_keccak_f1600(state);
        CHECK(memcmp(state, expected, sizeof(state)) == 0);
    }
}

typedef struct {
    const char *k, *rand, *sqn, *amf, *top, *topc, *f1, *f1s, *f2, *f3, *f4, *f5, *f5s;
    unsigned key_bits, mac_bits, ck_bits, ik_bits, res_bits, iterations;
} tuak_set;

static void run_set(const tuak_set *s, bool with_top)
{
    urdos_tuak_sizes sizes = { (uint8_t)(s->key_bits / 8u), (uint8_t)(s->mac_bits / 8u), (uint8_t)(s->res_bits / 8u),
                               (uint8_t)(s->ck_bits / 8u), (uint8_t)(s->ik_bits / 8u), (uint8_t)s->iterations };
    uint8_t k[32], rand[16], sqn[6], amf[2], top[32], topc[32], made[32];
    uint8_t want[32];
    uint8_t mac_a[32], mac_s[32], res[32], ck[32], ik[32], ak[6], ak_r[6];

    CHECK(urdos_tuak_sizes_valid(&sizes));
    CHECK_EQ_U(hex_bytes(s->k, k, sizeof(k)), sizes.key_len);
    CHECK_EQ_U(hex_bytes(s->rand, rand, 16), 16);
    CHECK_EQ_U(hex_bytes(s->sqn, sqn, 6), 6);
    CHECK_EQ_U(hex_bytes(s->amf, amf, 2), 2);
    CHECK_EQ_U(hex_bytes(s->topc, topc, 32), 32);
    if (with_top) {
        /* TOPc from TOP and K (clause 6.1 of TS 35.231). */
        CHECK_EQ_U(hex_bytes(s->top, top, 32), 32);
        CHECK(urdos_tuak_topc(&sizes, k, top, made));
        CHECK(memcmp(made, topc, 32) == 0);
    }
    memset(mac_a, 0xEE, sizeof(mac_a));
    memset(res, 0xEE, sizeof(res));
    CHECK(urdos_tuak_f1(&sizes, k, topc, rand, sqn, amf, mac_a, mac_s));
    CHECK_EQ_U(hex_bytes(s->f1, want, sizeof(want)), sizes.mac_len);
    CHECK(memcmp(mac_a, want, sizes.mac_len) == 0);
    CHECK(sizes.mac_len == 32u || mac_a[sizes.mac_len] == 0xEE);   /* no byte more than the length asked for */
    CHECK_EQ_U(hex_bytes(s->f1s, want, sizeof(want)), sizes.mac_len);
    CHECK(memcmp(mac_s, want, sizes.mac_len) == 0);
    CHECK(urdos_tuak_f2345(&sizes, k, topc, rand, res, ck, ik, ak, ak_r));
    CHECK_EQ_U(hex_bytes(s->f2, want, sizeof(want)), sizes.res_len);
    CHECK(memcmp(res, want, sizes.res_len) == 0);
    CHECK(sizes.res_len == 32u || res[sizes.res_len] == 0xEE);
    CHECK_EQ_U(hex_bytes(s->f3, want, sizeof(want)), sizes.ck_len);
    CHECK(memcmp(ck, want, sizes.ck_len) == 0);
    CHECK_EQ_U(hex_bytes(s->f4, want, sizeof(want)), sizes.ik_len);
    CHECK(memcmp(ik, want, sizes.ik_len) == 0);
    CHECK_EQ_U(hex_bytes(s->f5, want, sizeof(want)), 6);
    CHECK(memcmp(ak, want, 6) == 0);
    CHECK_EQ_U(hex_bytes(s->f5s, want, sizeof(want)), 6);
    CHECK(memcmp(ak_r, want, 6) == 0);
    /* Each output alone gives the same value. */
    memset(mac_s, 0, sizeof(mac_s));
    memset(ak_r, 0, sizeof(ak_r));
    memset(ck, 0, sizeof(ck));
    CHECK(urdos_tuak_f1(&sizes, k, topc, rand, sqn, amf, NULL, mac_s));
    CHECK_EQ_U(hex_bytes(s->f1s, want, sizeof(want)), sizes.mac_len);
    CHECK(memcmp(mac_s, want, sizes.mac_len) == 0);
    CHECK(urdos_tuak_f2345(&sizes, k, topc, rand, NULL, NULL, NULL, NULL, ak_r));
    CHECK_EQ_U(hex_bytes(s->f5s, want, sizeof(want)), 6);
    CHECK(memcmp(ak_r, want, 6) == 0);
    CHECK(urdos_tuak_f2345(&sizes, k, topc, rand, NULL, ck, NULL, NULL, NULL));
    CHECK_EQ_U(hex_bytes(s->f3, want, sizeof(want)), sizes.ck_len);
    CHECK(memcmp(ck, want, sizes.ck_len) == 0);
}

/* ---- 3GPP TS 35.233 v19 clause 6: 6 of 6 test sets, and the other lengths against the second implementation ---- */
static void test_sets(void)
{
    static const tuak_set conformance[] = {
#include "data/tuak_ts35233.inc"
    };
    static const tuak_set others[] = {
#include "data/tuak_custom.inc"
    };
    size_t i;

    CHECK_EQ_U(sizeof(conformance) / sizeof(conformance[0]), 6);
    for (i = 0; i < sizeof(conformance) / sizeof(conformance[0]); i++) {
        run_set(&conformance[i], true);
    }
    CHECK_EQ_U(sizeof(others) / sizeof(others[0]), 14);
    for (i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
        run_set(&others[i], false);
    }
}

/* ---- which lengths there are: clause 7.2 of TS 35.231 and clause 6 ---- */
static void test_sizes(void)
{
    static const urdos_tuak_sizes good = { 16u, 8u, 4u, 16u, 16u, 1u };
    static const struct {
        unsigned field;
        uint8_t value;
    } bad[] = { { 0, 0 }, { 0, 24 }, { 0, 17 }, { 1, 4 }, { 1, 12 }, { 1, 0 }, { 2, 0 }, { 2, 5 }, { 2, 24 }, { 3, 8 }, { 3, 24 }, { 4, 0 }, { 4, 33 }, { 5, 0 } };
    uint8_t k[32] = { 0 }, topc[32] = { 0 }, rand[16] = { 0 }, sqn[6] = { 0 }, amf[2] = { 0 };
    uint8_t got[32];
    size_t i;

    CHECK(urdos_tuak_sizes_valid(&good));
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        urdos_tuak_sizes sizes = good;
        uint8_t *field[] = { &sizes.key_len, &sizes.mac_len, &sizes.res_len, &sizes.ck_len, &sizes.ik_len, &sizes.iterations };

        *field[bad[i].field] = bad[i].value;
        CHECK(!urdos_tuak_sizes_valid(&sizes));
        memset(got, 0xEE, sizeof(got));
        CHECK(!urdos_tuak_topc(&sizes, k, topc, got));
        CHECK(!urdos_tuak_f1(&sizes, k, topc, rand, sqn, amf, got, NULL));
        CHECK(!urdos_tuak_f2345(&sizes, k, topc, rand, got, NULL, NULL, NULL, NULL));
        CHECK_EQ_U(got[0], 0xEE);
    }
}

void test_tuak(void)
{
    test_permutation();
    test_sets();
    test_sizes();
}
