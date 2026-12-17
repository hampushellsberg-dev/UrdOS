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
 * UrdOS tests: AES-128 from the pinned library, and Milenage. The twenty conformance test sets
 * of 3GPP TS 35.208 v19 clause 4.3, and twelve cases with constants of other values against a
 * second implementation (tests/milenage_reference.py).
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/crypto.h"
#include "urdos/milenage.h"

static void bytes_of(const char *hex, uint8_t *into, size_t len)
{
    CHECK_EQ_U(hex_bytes(hex, into, len), len);
}

/* ---- the block cipher ---- */
static void test_aes(void)
{
    urdos_aes128 aes;
    uint8_t key[16];
    uint8_t in[16];
    uint8_t expected[16];
    uint8_t got[16];
    urdos_aes128 blank;

    /* 3GPP TS 35.207 v19 clause 3.4, Test Set 2 of the cipher. */
    bytes_of("0396eb317b6d1c36f19c1c84cd6ffd16", key, 16);
    bytes_of("93cc3640c5d6a521d81235bd0882bf0a", in, 16);
    bytes_of("009a9e0996561525f611667bbf79e226", expected, 16);
    memset(&aes, 0, sizeof(aes));
    memset(got, 0xEE, sizeof(got));
    /* Without a key nothing is encrypted and the output is left alone. */
    CHECK(!urdos_aes128_encrypt(&aes, in, got));
    CHECK_EQ_U(got[0], 0xEE);
    CHECK(urdos_aes128_set_key(&aes, key));
    CHECK(urdos_aes128_encrypt(&aes, in, got));
    CHECK(memcmp(got, expected, 16) == 0);
    /* The schedule serves any number of blocks, and a block may be encrypted in place. */
    memcpy(got, in, 16);
    CHECK(urdos_aes128_encrypt(&aes, got, got));
    CHECK(memcmp(got, expected, 16) == 0);
    /* 3GPP TS 35.208 v19 clause 3.3.1, Set 1 of the cipher. */
    bytes_of("465b5ce8b199b49faa5f0a2ee238a6bc", key, 16);
    bytes_of("ee36f7cf037d37d3692f7f0399e7949a", in, 16);
    bytes_of("9e2980c59739da67b136355e3cede6a2", expected, 16);
    CHECK(urdos_aes128_set_key(&aes, key));
    CHECK(urdos_aes128_encrypt(&aes, in, got));
    CHECK(memcmp(got, expected, 16) == 0);
    /* Cleared, the schedule is zeros and encrypts nothing. */
    urdos_aes128_clear(&aes);
    memset(&blank, 0, sizeof(blank));
    CHECK(memcmp(&aes, &blank, sizeof(aes)) == 0);
    CHECK(!urdos_aes128_encrypt(&aes, in, got));
}

typedef struct {
    uint8_t k[16], opc[16], rand[16], sqn[6], amf[2];
    uint8_t f1[8], f1s[8], f2[8], f5[6], f3[16], f4[16], f5s[6];
} vector;

static void expect(const vector *v, const urdos_milenage_constants *constants)
{
    uint8_t mac_a[8], mac_s[8], res[8], ck[16], ik[16], ak[6], ak_r[6];

    CHECK(urdos_milenage_f1(v->k, v->opc, constants, v->rand, v->sqn, v->amf, mac_a, mac_s));
    CHECK(memcmp(mac_a, v->f1, 8) == 0);
    CHECK(memcmp(mac_s, v->f1s, 8) == 0);
    CHECK(urdos_milenage_f2345(v->k, v->opc, constants, v->rand, res, ck, ik, ak, ak_r));
    CHECK(memcmp(res, v->f2, 8) == 0);
    CHECK(memcmp(ak, v->f5, 6) == 0);
    CHECK(memcmp(ck, v->f3, 16) == 0);
    CHECK(memcmp(ik, v->f4, 16) == 0);
    CHECK(memcmp(ak_r, v->f5s, 6) == 0);
    /* Each output alone gives the same value: none depends on another being asked for. */
    memset(mac_a, 0, 8);
    memset(mac_s, 0, 8);
    CHECK(urdos_milenage_f1(v->k, v->opc, constants, v->rand, v->sqn, v->amf, mac_a, NULL));
    CHECK(urdos_milenage_f1(v->k, v->opc, constants, v->rand, v->sqn, v->amf, NULL, mac_s));
    CHECK(memcmp(mac_a, v->f1, 8) == 0 && memcmp(mac_s, v->f1s, 8) == 0);
    memset(res, 0, 8);
    memset(ak, 0, 6);
    memset(ck, 0, 16);
    memset(ik, 0, 16);
    memset(ak_r, 0, 6);
    CHECK(urdos_milenage_f2345(v->k, v->opc, constants, v->rand, res, NULL, NULL, NULL, NULL));
    CHECK(urdos_milenage_f2345(v->k, v->opc, constants, v->rand, NULL, ck, NULL, NULL, NULL));
    CHECK(urdos_milenage_f2345(v->k, v->opc, constants, v->rand, NULL, NULL, ik, NULL, NULL));
    CHECK(urdos_milenage_f2345(v->k, v->opc, constants, v->rand, NULL, NULL, NULL, ak, NULL));
    CHECK(urdos_milenage_f2345(v->k, v->opc, constants, v->rand, NULL, NULL, NULL, NULL, ak_r));
    CHECK(memcmp(res, v->f2, 8) == 0 && memcmp(ak, v->f5, 6) == 0 && memcmp(ck, v->f3, 16) == 0);
    CHECK(memcmp(ik, v->f4, 16) == 0 && memcmp(ak_r, v->f5s, 6) == 0);
}

/* ---- 3GPP TS 35.208 v19 clause 4.3: 20 of 20 test sets ---- */
static void test_conformance_sets(void)
{
    static const struct {
        const char *k, *rand, *sqn, *amf, *op, *opc, *f1, *f1s, *f2, *f5, *f3, *f4, *f5s;
    } sets[] = {
#include "data/milenage_ts35208.inc"
    };
    size_t i;

    CHECK_EQ_U(sizeof(sets) / sizeof(sets[0]), 20);
    for (i = 0; i < sizeof(sets) / sizeof(sets[0]); i++) {
        vector v;
        uint8_t op[16];
        uint8_t opc[16];

        bytes_of(sets[i].k, v.k, 16);
        bytes_of(sets[i].rand, v.rand, 16);
        bytes_of(sets[i].sqn, v.sqn, 6);
        bytes_of(sets[i].amf, v.amf, 2);
        bytes_of(sets[i].op, op, 16);
        bytes_of(sets[i].opc, v.opc, 16);
        bytes_of(sets[i].f1, v.f1, 8);
        bytes_of(sets[i].f1s, v.f1s, 8);
        bytes_of(sets[i].f2, v.f2, 8);
        bytes_of(sets[i].f5, v.f5, 6);
        bytes_of(sets[i].f3, v.f3, 16);
        bytes_of(sets[i].f4, v.f4, 16);
        bytes_of(sets[i].f5s, v.f5s, 6);
        /* OPc from OP and K, then the seven functions with the constants of clause 4.1 of TS 35.206. */
        CHECK(urdos_milenage_opc(v.k, op, opc));
        CHECK(memcmp(opc, v.opc, 16) == 0);
        expect(&v, &urdos_milenage_default);
    }
}

/* ---- constants a profile brings (TCA v3.4.1 clause 8.4.2), against the second implementation ---- */
static void test_other_constants(void)
{
    static const struct {
        const char *k, *opc, *rand, *sqn, *amf, *r, *c, *f1, *f1s, *f2, *f5, *f3, *f4, *f5s;
    } cases[] = {
#include "data/milenage_custom.inc"
    };
    urdos_milenage_constants constants;
    size_t i;

    CHECK_EQ_U(sizeof(cases) / sizeof(cases[0]), 12);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        vector v;
        uint8_t c[80];

        bytes_of(cases[i].k, v.k, 16);
        bytes_of(cases[i].opc, v.opc, 16);
        bytes_of(cases[i].rand, v.rand, 16);
        bytes_of(cases[i].sqn, v.sqn, 6);
        bytes_of(cases[i].amf, v.amf, 2);
        bytes_of(cases[i].r, constants.r, 5);
        bytes_of(cases[i].c, c, 80);
        memcpy(constants.c, c, 80);
        bytes_of(cases[i].f1, v.f1, 8);
        bytes_of(cases[i].f1s, v.f1s, 8);
        bytes_of(cases[i].f2, v.f2, 8);
        bytes_of(cases[i].f5, v.f5, 6);
        bytes_of(cases[i].f3, v.f3, 16);
        bytes_of(cases[i].f4, v.f4, 16);
        bytes_of(cases[i].f5s, v.f5s, 6);
        CHECK(urdos_milenage_constants_valid(&constants));
        expect(&v, &constants);
    }
}

/* ---- which constants are taken: 3GPP TS 35.206 v19 clause 5.3 ---- */
static void test_constants_valid(void)
{
    urdos_milenage_constants constants = urdos_milenage_default;
    uint8_t k[16] = { 0 }, opc[16] = { 0 }, rand[16] = { 0 }, sqn[6] = { 0 }, amf[2] = { 0 };
    uint8_t got[16];
    unsigned i;

    CHECK(urdos_milenage_constants_valid(&urdos_milenage_default));
    /* The values of clause 4.1 themselves. */
    CHECK_EQ_U(urdos_milenage_default.r[0], 64);
    CHECK_EQ_U(urdos_milenage_default.r[1], 0);
    CHECK_EQ_U(urdos_milenage_default.r[2], 32);
    CHECK_EQ_U(urdos_milenage_default.r[3], 64);
    CHECK_EQ_U(urdos_milenage_default.r[4], 96);
    for (i = 0; i < 5u; i++) {
        unsigned b;
        unsigned set = 0;

        for (b = 0; b < 16u; b++) {
            set += urdos_milenage_default.c[i][b] != 0u;
        }
        CHECK_EQ_U(set, i == 0u ? 0u : 1u);
        CHECK_EQ_U(urdos_milenage_default.c[i][15], i == 0u ? 0u : 1u << (i - 1u));
    }
    /* A rotation of 128 or more is none of the 128 there are. */
    constants.r[2] = 128u;
    CHECK(!urdos_milenage_constants_valid(&constants));
    CHECK(!urdos_milenage_f1(k, opc, &constants, rand, sqn, amf, got, NULL));
    CHECK(!urdos_milenage_f2345(k, opc, &constants, rand, got, NULL, NULL, NULL, NULL));
    constants.r[2] = 127u;
    CHECK(urdos_milenage_constants_valid(&constants));
    /* "The pairs (ci, ri) must all be different": r1 and r4 are both 64, so c4 must not be c1. */
    constants = urdos_milenage_default;
    memcpy(constants.c[3], constants.c[0], 16);
    CHECK(!urdos_milenage_constants_valid(&constants));
    CHECK(!urdos_milenage_f2345(k, opc, &constants, rand, got, NULL, NULL, NULL, NULL));
    constants.r[3] = 65u;
    CHECK(urdos_milenage_constants_valid(&constants));   /* the same c with another r is another pair */
    constants = urdos_milenage_default;
    memcpy(constants.c[4], constants.c[1], 16);
    constants.r[4] = constants.r[1];
    CHECK(!urdos_milenage_constants_valid(&constants));  /* the last pair against the second */
}

void test_milenage(void)
{
    test_aes();
    test_conformance_sets();
    test_other_constants();
    test_constants_valid();
}
