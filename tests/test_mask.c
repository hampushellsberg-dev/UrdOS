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
 * UrdOS: first-order masking of AES and Keccak (core/src/crypto_mask.c, crypto_keccak_masked.c; SGP.25 v2.1 clause
 * 6.1.6 FPT_EMS.1). The masked functions are held to the known answers of their specifications (FIPS 197 Appendices
 * A and B, TS 35.233's permutation and Tuak sets, TS 35.208's Milenage sets) under masks that change from run to
 * run, and to the library's AES on random keys. That alone cannot see a mask left out, so the inside is looked at
 * too: every masked round key and every state between rounds varies with the masks while its value under them does
 * not, the three shares of Keccak are each unlike the state after every round, and the source counts what was drawn.
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/aka.h"
#include "urdos/crypto.h"
#include "urdos/mask.h"
#include "urdos/milenage.h"
#include "urdos/sqn.h"
#include "urdos/tuak.h"

/* A source for the tests: xorshift64*, its seed changed by each test, counting what it gave; or one that fails. */
static uint64_t source_state = 0x9E3779B97F4A7C15u;
static unsigned source_calls;

static bool test_source(void *context, uint8_t *into, size_t len)
{
    size_t i;

    (void)context;
    source_calls++;
    for (i = 0; i < len; i++) {
        source_state ^= source_state >> 12;
        source_state ^= source_state << 25;
        source_state ^= source_state >> 27;
        into[i] = (uint8_t)((source_state * 0x2545F4914F6CDD1Du) >> 56);
    }
    return true;
}

static bool failing_source(void *context, uint8_t *into, size_t len)
{
    (void)context;
    memset(into, 0xA5, len);
    return false;
}

static void test_source_rules(void)
{
    uint8_t buffer[600];
    uint32_t before;
    size_t i;
    bool wiped = true;

    urdos_mask_disarm();
    CHECK(!urdos_mask_armed());
    CHECK(!urdos_mask_draw(buffer, 16u));
    urdos_mask_arm(test_source, NULL);
    CHECK(urdos_mask_armed());
    before = urdos_mask_drawn();
    source_calls = 0u;
    /* 600 octets in requests of at most 256: three. */
    CHECK(urdos_mask_draw(buffer, sizeof(buffer)));
    CHECK_EQ_U(urdos_mask_drawn() - before, 600);
    CHECK_EQ_U(source_calls, 3);
    urdos_mask_arm(failing_source, NULL);
    CHECK(!urdos_mask_draw(buffer, 40u));
    for (i = 0; i < 40u; i++) {
        wiped = wiped && buffer[i] == 0u;
    }
    CHECK(wiped);
    urdos_mask_disarm();
    CHECK(!urdos_mask_armed());
}

/* ---- AES ---- */

static uint8_t target_of(const urdos_aes_masked *aes, unsigned round, unsigned j)
{
    return (round < aes->rounds) ? (uint8_t)(aes->mcol_out[j % 4u] ^ aes->m) : aes->mo;
}

static void test_aes_fips197(void)
{
    static const struct {
        const char *key, *words;
    } expansions[] = {
#include "data/aes_fips197.inc"
    };
    uint8_t key[32];
    uint8_t words[240];
    uint8_t in[16], made[16], want[16], in_mask[16], out_mask[16];
    size_t e;

    CHECK_EQ_U(sizeof(expansions) / sizeof(expansions[0]), 3);
    urdos_mask_arm(test_source, NULL);
    for (e = 0; e < sizeof(expansions) / sizeof(expansions[0]); e++) {
        size_t len = hex_bytes(expansions[e].key, key, sizeof(key));
        size_t total = hex_bytes(expansions[e].words, words, sizeof(words));
        unsigned seen[15][16];
        uint8_t first[15][16];
        unsigned word_masked[URDOS_AES_MASKED_WORDS][4];
        unsigned masks_varied[6];
        uint8_t first_masks[6];
        unsigned draw;
        unsigned r;
        unsigned j;

        CHECK(len == 16u || len == 24u || len == 32u);
        CHECK_EQ_U(total, 16u * (len / 4u + 7u));
        memset(seen, 0, sizeof(seen));
        memset(word_masked, 0, sizeof(word_masked));
        memset(masks_varied, 0, sizeof(masks_varied));
        for (draw = 0; draw < 24u; draw++) {
            urdos_aes_masked aes;
            uint32_t before = urdos_mask_drawn();

            CHECK(urdos_aes_masked_set_key(&aes, key, len));
            CHECK_EQ_U(urdos_mask_drawn() - before, 6u + len);
            CHECK_EQ_U(aes.rounds, len / 4u + 6u);
            for (r = 0; r <= aes.rounds; r++) {
                for (j = 0; j < 16u; j++) {
                    /* Unmasked, round key r is w[4r] .. w[4r + 3] of Appendix A, octet j of the four words. */
                    CHECK_EQ_U((uint8_t)(aes.rk[r][j] ^ target_of(&aes, r, j)), words[16u * r + j]);
                    if (draw == 0u) {
                        first[r][j] = aes.rk[r][j];
                    } else if (aes.rk[r][j] != first[r][j]) {
                        seen[r][j]++;
                    }
                }
            }
            /* The expansion itself under another key mask: every word is its value xor its mask, and the word as held is not the value. */
            {
                uint8_t key_mask[32];
                uint8_t w[URDOS_AES_MASKED_WORDS][4];
                uint8_t wm[URDOS_AES_MASKED_WORDS][4];
                unsigned i;

                CHECK(test_source(NULL, key_mask, sizeof(key_mask)));
                urdos_aes_masked_expand(&aes, key, len, key_mask, w, wm);
                for (i = 0; i < total / 4u; i++) {
                    for (j = 0; j < 4u; j++) {
                        CHECK_EQ_U((uint8_t)(w[i][j] ^ wm[i][j]), words[4u * i + j]);
                        word_masked[i][j] += (w[i][j] != words[4u * i + j]) ? 1u : 0u;
                    }
                }
            }
            if (draw == 0u) {
                memcpy(first_masks, &aes.m, 2u);
                memcpy(&first_masks[2], aes.mrow, 4u);
            } else {
                masks_varied[0] += (aes.m != first_masks[0]) ? 1u : 0u;
                masks_varied[1] += (aes.mo != first_masks[1]) ? 1u : 0u;
                for (j = 0; j < 4u; j++) {
                    masks_varied[2u + j] += (aes.mrow[j] != first_masks[2u + j]) ? 1u : 0u;
                }
            }
            urdos_aes_masked_clear(&aes);
        }
        for (r = 0; r < total / 4u; r++) {
            for (j = 0; j < 4u; j++) {
                CHECK(word_masked[r][j] > 0u);
            }
        }
        /* m, mo and the four MixColumns masks are drawn anew for each key. */
        for (j = 0; j < 6u; j++) {
            CHECK(masks_varied[j] > 0u);
        }
        /* Every masked round key octet took another value in some of the 23 later draws (1 in 256^23 by chance). */
        for (r = 0; r <= len / 4u + 6u; r++) {
            for (j = 0; j < 16u; j++) {
                CHECK(seen[r][j] > 0u);
            }
        }
    }
    /* Appendix B, under masks of the caller on both sides. */
    {
        urdos_aes_masked aes;
        unsigned j;

        CHECK_EQ_U(hex_bytes(FIPS197_B_KEY, key, 16), 16);
        CHECK_EQ_U(hex_bytes(FIPS197_B_INPUT, in, 16), 16);
        CHECK_EQ_U(hex_bytes(FIPS197_B_OUTPUT, want, 16), 16);
        CHECK(urdos_aes_masked_set_key(&aes, key, 16u));
        CHECK(test_source(NULL, in_mask, 16u) && test_source(NULL, out_mask, 16u));
        for (j = 0; j < 16u; j++) {
            in[j] ^= in_mask[j];
        }
        CHECK(urdos_aes_masked_encrypt(&aes, in, in_mask, made, out_mask));
        for (j = 0; j < 16u; j++) {
            made[j] ^= out_mask[j];
        }
        CHECK(memcmp(made, want, 16) == 0);
        urdos_aes_masked_clear(&aes);
        CHECK(!urdos_aes_masked_encrypt(&aes, in, in_mask, made, out_mask));
        CHECK(!urdos_aes_masked_set_key(&aes, key, 20u));
    }
    urdos_mask_disarm();
    CHECK(!urdos_aes_masked_set_key(&(urdos_aes_masked){ 0 }, key, 16u));
}

/* The library's AES and the masked one agree on random keys of the three lengths and random blocks. */
static void test_aes_against_library(void)
{
    static const size_t lengths[3] = { 16u, 24u, 32u };
    unsigned n;

    urdos_mask_arm(test_source, NULL);
    for (n = 0; n < 150u; n++) {
        urdos_aes plain;
        urdos_aes_masked aes;
        uint8_t key[32], in[16], in_mask[16], out_mask[16], masked_in[16], made[16], want[16];
        size_t len = lengths[n % 3u];
        unsigned j;

        CHECK(test_source(NULL, key, sizeof(key)) && test_source(NULL, in, 16u) && test_source(NULL, in_mask, 16u) && test_source(NULL, out_mask, 16u));
        CHECK(urdos_aes_set_key(&plain, key, len, false) && urdos_aes_block(&plain, in, want));
        CHECK(urdos_aes_masked_set_key(&aes, key, len));
        for (j = 0; j < 16u; j++) {
            masked_in[j] = (uint8_t)(in[j] ^ in_mask[j]);
        }
        CHECK(urdos_aes_masked_encrypt(&aes, masked_in, in_mask, made, out_mask));
        for (j = 0; j < 16u; j++) {
            made[j] ^= out_mask[j];
        }
        CHECK(memcmp(made, want, 16) == 0);
        urdos_aes_clear(&plain);
        urdos_aes_masked_clear(&aes);
    }
    urdos_mask_disarm();
}

/* Between rounds: the state xor m is the same for every draw (the value), the state itself is not (the mask is in it). */
static void test_aes_inside(void)
{
    static const uint8_t key[16] = { 0x2Bu, 0x7Eu, 0x15u, 0x16u, 0x28u, 0xAEu, 0xD2u, 0xA6u, 0xABu, 0xF7u, 0x15u, 0x88u, 0x09u, 0xCFu, 0x4Fu, 0x3Cu };
    static const uint8_t zero[16];
    uint8_t value[10][16];
    uint8_t state0[10][16];
    unsigned varied[10][16];
    unsigned draw;
    unsigned r;
    unsigned j;

    memset(varied, 0, sizeof(varied));
    urdos_mask_arm(test_source, NULL);
    for (draw = 0; draw < 24u; draw++) {
        urdos_aes_masked aes;
        uint8_t in[16], in_mask[16], state[16];

        CHECK(urdos_aes_masked_set_key(&aes, key, 16u));
        CHECK(test_source(NULL, in_mask, 16u));
        for (j = 0; j < 16u; j++) {
            in[j] = (uint8_t)(0x32u ^ j ^ in_mask[j]);
        }
        for (r = 0; r < 10u; r++) {
            CHECK(urdos_aes_masked_state(&aes, in, in_mask, r, state));
            for (j = 0; j < 16u; j++) {
                uint8_t v = (uint8_t)(state[j] ^ aes.m);

                if (draw == 0u) {
                    value[r][j] = v;
                    state0[r][j] = state[j];
                } else {
                    CHECK_EQ_U(v, value[r][j]);
                    varied[r][j] += (state[j] != state0[r][j]) ? 1u : 0u;
                }
            }
        }
        CHECK(!urdos_aes_masked_state(&aes, in, in_mask, 10u, state));
        (void)zero;
        urdos_aes_masked_clear(&aes);
    }
    for (r = 0; r < 10u; r++) {
        for (j = 0; j < 16u; j++) {
            CHECK(varied[r][j] > 0u);
        }
    }
    urdos_mask_disarm();
}

/* ---- Keccak ---- */

static void test_keccak(void)
{
    static const struct {
        const char *in, *expected;
    } sets[] = {
#include "data/keccak_ts35233.inc"
    };
    uint8_t state[200];
    uint8_t expected[200];
    uint8_t unchanged[200];
    size_t i;

    CHECK_EQ_U(sizeof(sets) / sizeof(sets[0]), 6);
    urdos_mask_arm(test_source, NULL);
    for (i = 0; i < sizeof(sets) / sizeof(sets[0]); i++) {
        uint32_t before = urdos_mask_drawn();

        CHECK_EQ_U(hex_bytes(sets[i].in, state, sizeof(state)), 200);
        CHECK_EQ_U(hex_bytes(sets[i].expected, expected, sizeof(expected)), 200);
        CHECK(urdos_keccak_f1600_masked(state));
        CHECK_EQ_U(urdos_mask_drawn() - before, 9600);
        CHECK(memcmp(state, expected, sizeof(state)) == 0);
    }
    /* A draw that fails: false, and the state as it was. */
    urdos_mask_arm(failing_source, NULL);
    memcpy(unchanged, state, sizeof(state));
    CHECK(!urdos_keccak_f1600_masked(state));
    CHECK(memcmp(state, unchanged, sizeof(state)) == 0);
    urdos_mask_disarm();
    CHECK(!urdos_keccak_f1600_masked(state));
}

/* Two sharings of one state, round by round: the same value, shares 1 and 2 unlike between them and unlike the value. */
static void test_keccak_inside(void)
{
    static urdos_keccak_shares a;
    static urdos_keccak_shares b;
    uint8_t random[2u * 3u * 200u];
    uint8_t plain[200];
    unsigned round;
    unsigned i;
    unsigned j;

    CHECK(test_source(NULL, random, sizeof(random)));
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    for (i = 0; i < 25u; i++) {
        uint64_t v = 0u;

        for (j = 0; j < 8u; j++) {
            v |= (uint64_t)random[8u * i + j] << (8u * j);
            a.lane[1][i] |= (uint64_t)random[200u + 8u * i + j] << (8u * j);
            a.lane[2][i] |= (uint64_t)random[400u + 8u * i + j] << (8u * j);
            b.lane[1][i] |= (uint64_t)random[600u + 8u * i + j] << (8u * j);
            b.lane[2][i] |= (uint64_t)random[800u + 8u * i + j] << (8u * j);
        }
        a.lane[0][i] = v ^ a.lane[1][i] ^ a.lane[2][i];
        b.lane[0][i] = v ^ b.lane[1][i] ^ b.lane[2][i];
    }
    memcpy(plain, random, 200u);
    for (round = 0; round < 24u; round++) {
        unsigned differ1 = 0u;
        unsigned differ2 = 0u;
        unsigned unlike_value = 0u;

        urdos_keccak_round_shares(&a, round);
        urdos_keccak_round_shares(&b, round);
        for (i = 0; i < 25u; i++) {
            uint64_t va = a.lane[0][i] ^ a.lane[1][i] ^ a.lane[2][i];
            uint64_t vb = b.lane[0][i] ^ b.lane[1][i] ^ b.lane[2][i];

            CHECK(va == vb);
            differ1 += (a.lane[1][i] != b.lane[1][i]) ? 1u : 0u;
            differ2 += (a.lane[2][i] != b.lane[2][i]) ? 1u : 0u;
            unlike_value += (a.lane[0][i] != va && a.lane[1][i] != va && a.lane[2][i] != va && a.lane[1][i] != 0u && a.lane[2][i] != 0u) ? 1u : 0u;
        }
        CHECK_EQ_U(differ1, 25);
        CHECK_EQ_U(differ2, 25);
        CHECK_EQ_U(unlike_value, 25);
    }
    /* After 24 rounds the value is the plain permutation's. */
    urdos_keccak_f1600(plain);
    for (i = 0; i < 25u; i++) {
        uint64_t v = a.lane[0][i] ^ a.lane[1][i] ^ a.lane[2][i];

        for (j = 0; j < 8u; j++) {
            CHECK_EQ_U((uint8_t)(v >> (8u * j)), plain[8u * i + j]);
        }
    }
}

/* ---- Milenage and Tuak under masks ---- */

static void test_milenage_masked(void)
{
    static const struct {
        const char *k, *rand, *sqn, *amf, *op, *opc, *f1, *f1s, *f2, *f5, *f3, *f4, *f5s;
    } sets[] = {
#include "data/milenage_ts35208.inc"
    };
    size_t i;

    CHECK_EQ_U(sizeof(sets) / sizeof(sets[0]), 20);
    for (i = 0; i < sizeof(sets) / sizeof(sets[0]); i++) {
        uint8_t k[16], rand[16], sqn[6], amf[2], opc[16];
        uint8_t mac_a[8], mac_s[8], res[8], ck[16], ik[16], ak[6], ak_r[6], aks[6], aks_plain[6];
        uint8_t want[16];
        uint32_t before;

        CHECK_EQ_U(hex_bytes(sets[i].k, k, 16), 16);
        CHECK_EQ_U(hex_bytes(sets[i].rand, rand, 16), 16);
        CHECK_EQ_U(hex_bytes(sets[i].sqn, sqn, 6), 6);
        CHECK_EQ_U(hex_bytes(sets[i].amf, amf, 2), 2);
        CHECK_EQ_U(hex_bytes(sets[i].opc, opc, 16), 16);
        urdos_mask_disarm();
        CHECK(urdos_milenage_f5_star_star(k, opc, &urdos_milenage_default, rand, rand, aks_plain));
        urdos_mask_arm(test_source, NULL);
        before = urdos_mask_drawn();
        CHECK(urdos_milenage_f1(k, opc, &urdos_milenage_default, rand, sqn, amf, mac_a, mac_s));
        /* The key's masks (6 + 16), OPc's (16), TEMP's and OUT1's (16 each). */
        CHECK_EQ_U(urdos_mask_drawn() - before, 22 + 16 + 16 + 16);
        CHECK(urdos_milenage_f2345(k, opc, &urdos_milenage_default, rand, res, ck, ik, ak, ak_r));
        CHECK(urdos_milenage_f5_star_star(k, opc, &urdos_milenage_default, rand, rand, aks));
        CHECK(memcmp(aks, aks_plain, 6) == 0);
        CHECK_EQ_U(hex_bytes(sets[i].f1, want, 8), 8);
        CHECK(memcmp(mac_a, want, 8) == 0);
        CHECK_EQ_U(hex_bytes(sets[i].f1s, want, 8), 8);
        CHECK(memcmp(mac_s, want, 8) == 0);
        CHECK_EQ_U(hex_bytes(sets[i].f2, want, 8), 8);
        CHECK(memcmp(res, want, 8) == 0);
        CHECK_EQ_U(hex_bytes(sets[i].f3, want, 16), 16);
        CHECK(memcmp(ck, want, 16) == 0);
        CHECK_EQ_U(hex_bytes(sets[i].f4, want, 16), 16);
        CHECK(memcmp(ik, want, 16) == 0);
        CHECK_EQ_U(hex_bytes(sets[i].f5, want, 6), 6);
        CHECK(memcmp(ak, want, 6) == 0);
        CHECK_EQ_U(hex_bytes(sets[i].f5s, want, 6), 6);
        CHECK(memcmp(ak_r, want, 6) == 0);
        /* Armed with a source that fails: every function fails, none falls back to the unmasked AES. */
        urdos_mask_arm(failing_source, NULL);
        CHECK(!urdos_milenage_f1(k, opc, &urdos_milenage_default, rand, sqn, amf, mac_a, mac_s));
        CHECK(!urdos_milenage_f2345(k, opc, &urdos_milenage_default, rand, res, ck, ik, ak, ak_r));
        CHECK(!urdos_milenage_f5_star_star(k, opc, &urdos_milenage_default, rand, rand, aks));
    }
    urdos_mask_disarm();
}

typedef struct {
    const char *k, *rand, *sqn, *amf, *top, *topc, *f1, *f1s, *f2, *f3, *f4, *f5, *f5s;
    unsigned key_bits, mac_bits, ck_bits, ik_bits, res_bits, iterations;
} tuak_set;

static bool same_hex(const uint8_t *made, const char *hex, size_t len)
{
    uint8_t want[32];

    return hex_bytes(hex, want, sizeof(want)) == len && memcmp(made, want, len) == 0;
}

static void test_tuak_masked(void)
{
    static const tuak_set sets[] = {
#include "data/tuak_ts35233.inc"
    };
    size_t i;

    CHECK_EQ_U(sizeof(sets) / sizeof(sets[0]), 6);
    for (i = 0; i < sizeof(sets) / sizeof(sets[0]); i++) {
        const tuak_set *s = &sets[i];
        urdos_tuak_sizes sizes = { (uint8_t)(s->key_bits / 8u), (uint8_t)(s->mac_bits / 8u), (uint8_t)(s->res_bits / 8u),
                                   (uint8_t)(s->ck_bits / 8u), (uint8_t)(s->ik_bits / 8u), (uint8_t)s->iterations };
        uint8_t k[32], rand[16], sqn[6], amf[2], top[32], topc[32], made[32];
        uint8_t mac_a[32], mac_s[32], res[32], ck[32], ik[32], ak[6], ak_r[6];
        uint32_t before;

        CHECK_EQ_U(hex_bytes(s->k, k, sizeof(k)), sizes.key_len);
        CHECK_EQ_U(hex_bytes(s->rand, rand, 16), 16);
        CHECK_EQ_U(hex_bytes(s->sqn, sqn, 6), 6);
        CHECK_EQ_U(hex_bytes(s->amf, amf, 2), 2);
        CHECK_EQ_U(hex_bytes(s->top, top, 32), 32);
        CHECK_EQ_U(hex_bytes(s->topc, topc, 32), 32);
        urdos_mask_arm(test_source, NULL);
        before = urdos_mask_drawn();
        CHECK(urdos_tuak_topc(&sizes, k, top, made));
        CHECK_EQ_U(urdos_mask_drawn() - before, 9600u * s->iterations);
        CHECK(memcmp(made, topc, 32) == 0);
        CHECK(urdos_tuak_f1(&sizes, k, topc, rand, sqn, amf, mac_a, mac_s));
        CHECK(urdos_tuak_f2345(&sizes, k, topc, rand, res, ck, ik, ak, ak_r));
        CHECK(same_hex(mac_a, s->f1, sizes.mac_len) && same_hex(mac_s, s->f1s, sizes.mac_len));
        CHECK(same_hex(res, s->f2, sizes.res_len) && same_hex(ck, s->f3, sizes.ck_len) && same_hex(ik, s->f4, sizes.ik_len));
        CHECK(same_hex(ak, s->f5, 6) && same_hex(ak_r, s->f5s, 6));
        urdos_mask_arm(failing_source, NULL);
        CHECK(!urdos_tuak_topc(&sizes, k, top, made));
        CHECK(!urdos_tuak_f1(&sizes, k, topc, rand, sqn, amf, mac_a, mac_s));
        CHECK(!urdos_tuak_f2345(&sizes, k, topc, rand, res, ck, ik, ak, ak_r));
        CHECK(!urdos_tuak_f5_star_star(&sizes, k, topc, rand, mac_s, ak));
    }
    urdos_mask_disarm();
}

/* ---- AUTHENTICATE: the masks of a run drawn in the command, from the card's random numbers ---- */

#define USIM_AID "A0000000871002FF49FF0589"
#define RAND_SET_1 "23553cbe9637a89d218ae64dae47bf35"

static unsigned authenticate_once(uint64_t seq, uint8_t *answer, size_t *answer_len)
{
    uint8_t apdu[5 + 34] = { 0x00, 0x88, 0x00, 0x81, 0x22, 0x10 };
    uint8_t key[16], opc[16], rand[16], sqn[6], ak[6];
    uint8_t amf[2] = { 0x80u, 0x00u };
    unsigned sw;
    unsigned i;

    CHECK_EQ_U(hex_bytes(TEST_MILENAGE_K, key, 16), 16);
    CHECK_EQ_U(hex_bytes(TEST_MILENAGE_OPC, opc, 16), 16);
    CHECK_EQ_U(hex_bytes(RAND_SET_1, rand, 16), 16);
    urdos_seq_write(sqn, seq << URDOS_SQN_IND_BITS);
    CHECK(urdos_milenage_f2345(key, opc, &urdos_milenage_default, rand, NULL, NULL, NULL, ak, NULL));
    memcpy(&apdu[6], rand, 16);
    apdu[22] = 0x10;
    for (i = 0; i < 6u; i++) {
        apdu[23 + i] = (uint8_t)(sqn[i] ^ ak[i]);
    }
    memcpy(&apdu[29], amf, 2);
    CHECK(urdos_milenage_f1(key, opc, &urdos_milenage_default, rand, sqn, amf, &apdu[31], NULL));
    sw = run(apdu, sizeof(apdu));
    if ((sw & 0xFF00u) == 0x6100u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    }
    *answer_len = out_len;
    memcpy(answer, out, out_len);
    return sw;
}

static void test_authenticate(void)
{
    uint8_t masked[64];
    uint8_t plain[64];
    size_t masked_len = 0u;
    size_t plain_len = 0u;
    uint32_t before;
    uint32_t drawn;
    bool initial = urdos_mask_enabled();

    urdos_mask_disarm();
    urdos_mask_set_enabled(true);
    fresh_on(TEST_ON_BUFFER, TEST_IMAGE_MILENAGE);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM_AID), 0x9000);
    before = urdos_mask_drawn();
    CHECK_EQ_U(authenticate_once(1u, masked, &masked_len), 0x9000);
    drawn = urdos_mask_drawn() - before;
    /* f1 and f2345 of one run: two keys' masks, OPc's twice, TEMP twice, OUT1 to OUT5 at most. */
    CHECK(drawn >= 2u * (22u + 16u + 16u) + 16u);
    CHECK(!urdos_mask_armed());
    /* A second command draws again: masks are of the command, never kept. */
    before = urdos_mask_drawn();
    CHECK_EQ_U(authenticate_once(2u, masked, &masked_len), 0x9000);
    CHECK_EQ_U(urdos_mask_drawn() - before, drawn);
    /* The same run unmasked answers the same octets and draws nothing. */
    urdos_mask_set_enabled(false);
    fresh_on(TEST_ON_BUFFER, TEST_IMAGE_MILENAGE);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM_AID), 0x9000);
    CHECK_EQ_U(authenticate_once(1u, plain, &plain_len), 0x9000);
    before = urdos_mask_drawn();
    CHECK_EQ_U(authenticate_once(2u, plain, &plain_len), 0x9000);
    CHECK_EQ_U(urdos_mask_drawn() - before, 0);
    CHECK(plain_len == masked_len && plain_len > 16u && memcmp(plain, masked, plain_len) == 0);
    /*
     * A store that refuses the next seed (the session's first draw) gives the answer of a store that refuses, as the entry
     * of an accepted number does unmasked ('6581'), not '6F00'; with the store back, the run goes through.
     */
    urdos_mask_set_enabled(true);
    fresh_on(TEST_ON_BUFFER, TEST_IMAGE_MILENAGE);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM_AID), 0x9000);
    test_store.refuse_writes = true;
    before = urdos_mask_drawn();
    CHECK_EQ_U(authenticate_once(1u, masked, &masked_len), 0x6581);
    CHECK_EQ_U(urdos_mask_drawn() - before, 0);
    CHECK(!urdos_mask_armed());
    test_store.refuse_writes = false;
    CHECK_EQ_U(authenticate_once(1u, masked, &masked_len), 0x9000);
    CHECK(masked_len == plain_len);
    urdos_mask_set_enabled(initial);
}

void test_mask(void)
{
    test_source_rules();
    test_aes_fips197();
    test_aes_against_library();
    test_aes_inside();
    test_keccak();
    test_keccak_inside();
    test_milenage_masked();
    test_tuak_masked();
    test_authenticate();
}
