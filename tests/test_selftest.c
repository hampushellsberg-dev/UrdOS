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
 * UrdOS tests: the card's self-test (urdos/selftest.h, register page UX-92).
 *
 * Held here: every test passes on the vectors of the build; each vector with one octet changed, at its first and at its
 * last octet, fails the tests that read it and no other (the planted wrong vectors: every compare of every test reaches a
 * fault); the report's octets and their refusals; the link's request SELF_TEST and the bench's P2 '03' through the card;
 * and what a failure does on the card: a latched entropy source and a generator in its error state make GET CHALLENGE
 * answer '6F00', the self-test never clears either, and a reset whose tests pass ends both (register page UX-16). The
 * verifications' refusals of a changed input, and "not looked at", are held by tests/test_selftest_liars.c, whose
 * verifiers lie.
 */
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/bench_power.h"
#include "urdos/entropy.h"
#include "urdos/link.h"
#include "urdos/pq.h"
#include "urdos/random.h"
#include "urdos/selftest.h"
#include "urdos/sw.h"

#define BIT(id) (1u << URDOS_SELFTEST_##id)
#define SHA2 (BIT(SHA1) | BIT(SHA256) | BIT(SHA384) | BIT(SHA512))

/* Each array of the vectors, and the tests a change of it has to fail. */
#define FIELD(name, fails) { #name, offsetof(urdos_selftest_vectors, name), sizeof(((urdos_selftest_vectors *)0)->name), fails }
static const struct {
    const char *name;
    size_t at;
    size_t len;
    uint32_t fails;
} FIELDS[] = {
    FIELD(aes128_key, BIT(AES128)), FIELD(aes128_in, BIT(AES128)), FIELD(aes128_out, BIT(AES128)),
    FIELD(cbc_key, BIT(AES256_CBC)), FIELD(cbc_iv, BIT(AES256_CBC)), FIELD(cbc_plain, BIT(AES256_CBC)), FIELD(cbc_cipher, BIT(AES256_CBC)),
    FIELD(cmac_key, BIT(AES_CMAC)), FIELD(cmac_msg, BIT(AES_CMAC)), FIELD(cmac_tag, BIT(AES_CMAC)),
    FIELD(abc, SHA2), FIELD(sha1, BIT(SHA1)), FIELD(sha256, BIT(SHA256)), FIELD(sha384, BIT(SHA384)), FIELD(sha512, BIT(SHA512)),
    FIELD(sha3_256, BIT(SHA3_256)), FIELD(shake128, BIT(SHAKE128)), FIELD(shake256, BIT(SHAKE256)),
    FIELD(hmac_key, BIT(HMAC_SHA256)), FIELD(hmac_data, BIT(HMAC_SHA256)), FIELD(hmac_sha256, BIT(HMAC_SHA256)),
    FIELD(a_eph_private, BIT(X25519)), FIELD(a_hn_public, BIT(X25519)), FIELD(a_eph_public, BIT(X25519) | BIT(ECIES_KDF)),
    FIELD(a_shared, BIT(X25519) | BIT(ECIES_KDF)), FIELD(a_enc_key, BIT(ECIES_KDF)), FIELD(a_icb, BIT(ECIES_KDF)), FIELD(a_mac_key, BIT(ECIES_KDF)),
    FIELD(a_plain, BIT(ECIES_KDF)), FIELD(a_cipher, BIT(ECIES_KDF)), FIELD(a_tag, BIT(ECIES_KDF)),
    FIELD(b_eph_private, BIT(P256_ECDH)), FIELD(b_hn_public, BIT(P256_ECDH)), FIELD(b_eph_public, BIT(P256_ECDH)), FIELD(b_shared, BIT(P256_ECDH)),
    /* The round trip signs whatever hash it has: a changed Sig_structure fails the known signature only. */
    FIELD(cose_tbs, BIT(ECDSA_VERIFY)), FIELD(cose_q, BIT(ECDSA_VERIFY) | BIT(ECDSA_SIGN)), FIELD(cose_signature, BIT(ECDSA_VERIFY)),
    FIELD(cose_d, BIT(ECDSA_SIGN)),
    FIELD(ed_public, BIT(ED25519)), FIELD(ed_signature, BIT(ED25519)),
    FIELD(mldsa_pk, BIT(MLDSA)), FIELD(mldsa_sig, BIT(MLDSA)), FIELD(mldsa_msg, BIT(MLDSA)), FIELD(mldsa_ctx, BIT(MLDSA)),
    FIELD(mlkem_ek, BIT(MLKEM)), FIELD(mlkem_m, BIT(MLKEM)), FIELD(mlkem_ct_sha3, BIT(MLKEM)), FIELD(mlkem_k, BIT(MLKEM)),
    FIELD(mil_k, BIT(MILENAGE)), FIELD(mil_rand, BIT(MILENAGE)), FIELD(mil_sqn, BIT(MILENAGE)), FIELD(mil_amf, BIT(MILENAGE)),
    FIELD(mil_op, BIT(MILENAGE)), FIELD(mil_opc, BIT(MILENAGE)), FIELD(mil_f1, BIT(MILENAGE)), FIELD(mil_f1s, BIT(MILENAGE)),
    FIELD(mil_f2, BIT(MILENAGE)), FIELD(mil_f5, BIT(MILENAGE)), FIELD(mil_f3, BIT(MILENAGE)), FIELD(mil_f4, BIT(MILENAGE)),
    FIELD(mil_f5s, BIT(MILENAGE)),
    FIELD(tuak_k, BIT(TUAK)), FIELD(tuak_rand, BIT(TUAK)), FIELD(tuak_sqn, BIT(TUAK)), FIELD(tuak_amf, BIT(TUAK)), FIELD(tuak_top, BIT(TUAK)),
    FIELD(tuak_topc, BIT(TUAK)), FIELD(tuak_f1, BIT(TUAK)), FIELD(tuak_f1s, BIT(TUAK)), FIELD(tuak_f2, BIT(TUAK)), FIELD(tuak_f3, BIT(TUAK)),
    FIELD(tuak_f4, BIT(TUAK)), FIELD(tuak_f5, BIT(TUAK)), FIELD(tuak_f5s, BIT(TUAK)),
    FIELD(check_text, BIT(STORE_CHECKSUM)), FIELD(crc32, BIT(STORE_CHECKSUM)), FIELD(crc64, BIT(STORE_CHECKSUM)),
};
#undef FIELD

static urdos_selftest_vectors planted;

/* A run's results against the tests that have to fail; the rest pass, and the card's source is `source`. */
static bool only_failed(const urdos_selftest_report *r, uint32_t fails, uint8_t source)
{
    unsigned id;

    for (id = 0u; id < URDOS_SELFTEST_COUNT; id++) {
        uint8_t want = ((fails >> id) & 1u) ? URDOS_SELFTEST_FAIL : URDOS_SELFTEST_PASS;

        if (id == URDOS_SELFTEST_ENTROPY_SOURCE && ((fails >> id) & 1u) == 0u) {
            want = source;
        }
        if (r->result[id] != want) {
            printf("selftest: test %u (%s) gave %u, wanted %u\n", id, urdos_selftest_name(id), r->result[id], want);
            return false;
        }
    }
    return r->count == URDOS_SELFTEST_COUNT;
}

/* A clock that moves 5 microseconds at every look. */
static uint64_t ticks;
static uint64_t ticking(void)
{
    ticks += 5u;
    return ticks;
}

static void test_names(void)
{
    unsigned i;
    unsigned j;

    for (i = 0u; i < URDOS_SELFTEST_COUNT; i++) {
        CHECK(urdos_selftest_name(i) != NULL && urdos_selftest_name(i)[0] != '\0');
        for (j = 0u; j < i; j++) {
            CHECK(strcmp(urdos_selftest_name(i), urdos_selftest_name(j)) != 0);
        }
    }
    CHECK(urdos_selftest_name(URDOS_SELFTEST_COUNT) == NULL);
    CHECK_EQ_U(URDOS_SELFTEST_ENCODED_MAX, 6u + 5u * URDOS_SELFTEST_COUNT);
    /* The bench's Le is one octet. */
    CHECK(URDOS_SELFTEST_ENCODED_MAX <= 255u);
}

/* Every test passes on the build's vectors; without a card there is no source to test. */
static void test_builtin(void)
{
    urdos_selftest_report r;
    unsigned id;

    urdos_selftest_clock = ticking;
    ticks = 0u;
    CHECK(urdos_selftest_run(NULL, URDOS_SELFTEST_ALL, &urdos_selftest_builtin, &r));
    CHECK(only_failed(&r, 0u, URDOS_SELFTEST_NONE));
    /* Two looks of the clock a test (its start and end), the run's own two around them. */
    for (id = 0u; id < URDOS_SELFTEST_COUNT; id++) {
        CHECK_EQ_U(r.micros[id], 5u);
    }
    CHECK_EQ_U(r.total_micros, 5u * (2u * URDOS_SELFTEST_COUNT + 1u));
    CHECK(memcmp(urdos_selftest_last(), &r, sizeof(r)) == 0);
    /* One test asked for: the others are not run, and take no time. */
    CHECK(urdos_selftest_run(NULL, BIT(MILENAGE), &urdos_selftest_builtin, &r));
    for (id = 0u; id < URDOS_SELFTEST_COUNT; id++) {
        CHECK_EQ_U(r.result[id], (id == URDOS_SELFTEST_MILENAGE) ? URDOS_SELFTEST_PASS : URDOS_SELFTEST_NOT_RUN);
        CHECK_EQ_U(r.micros[id], (id == URDOS_SELFTEST_MILENAGE) ? 5u : 0u);
    }
    urdos_selftest_clock = NULL;
    CHECK(urdos_selftest_run(NULL, URDOS_SELFTEST_ALL, &urdos_selftest_builtin, &r));
    CHECK_EQ_U(r.total_micros, 0u);
}

/* Each vector changed at its first and at its last octet: the tests that read it fail, every other passes. */
static void test_planted(void)
{
    urdos_selftest_report r;
    size_t f;
    unsigned edge;
    unsigned cases = 0u;

    for (f = 0u; f < sizeof(FIELDS) / sizeof(FIELDS[0]); f++) {
        for (edge = 0u; edge < 2u; edge++) {
            uint8_t *octet = (uint8_t *)&planted + FIELDS[f].at + (edge == 0u ? 0u : FIELDS[f].len - 1u);
            bool ok;

            planted = urdos_selftest_builtin;
            /*
             * Bit 4 of the first octet, bit 2 of the last: bit 0 of a compressed point's first octet would make it the
             * point's negative, whose x, the shared secret, is the same; X25519 clears bits 0 to 2 of a private key's first
             * octet and sets bits 6 and 7 of its last (RFC 7748 clause 5).
             */
            *octet ^= (edge == 0u) ? 0x10u : 0x04u;
            ok = urdos_selftest_run(NULL, URDOS_SELFTEST_ALL, &planted, &r);
            CHECK(!ok);
            if (!only_failed(&r, FIELDS[f].fails, URDOS_SELFTEST_NONE)) {
                URDOS_TEST_FAIL("FAILED selftest: %s changed at its %s octet\n", FIELDS[f].name, edge == 0u ? "first" : "last");
            }
            cases++;
        }
    }
    /* The claim of SP 800-90B 4.4.1's example, each figure changed. */
    planted = urdos_selftest_builtin;
    planted.entropy_rct_cutoff = 12u;
    CHECK(!urdos_selftest_run(NULL, URDOS_SELFTEST_ALL, &planted, &r) && only_failed(&r, BIT(ENTROPY_HEALTH), URDOS_SELFTEST_NONE));
    planted = urdos_selftest_builtin;
    planted.entropy_alpha_log2 = 21u;
    CHECK(!urdos_selftest_run(NULL, URDOS_SELFTEST_ALL, &planted, &r) && only_failed(&r, BIT(ENTROPY_HEALTH), URDOS_SELFTEST_NONE));
    planted = urdos_selftest_builtin;
    planted.entropy_h_milli = 4000u;
    CHECK(!urdos_selftest_run(NULL, URDOS_SELFTEST_ALL, &planted, &r) && only_failed(&r, BIT(ENTROPY_HEALTH), URDOS_SELFTEST_NONE));
    /* The last report is the failed run's. */
    CHECK(memcmp(urdos_selftest_last(), &r, sizeof(r)) == 0);
    printf("selftest: %u planted wrong vectors, each reported failing by the tests that read it alone\n", cases + 3u);
}

static void test_codec(void)
{
    urdos_selftest_report r;
    urdos_selftest_report back;
    uint8_t octets[URDOS_SELFTEST_ENCODED_MAX + 64u]; /* room past a report, for a count above the tests' */
    unsigned id;

    memset(octets, 0, sizeof(octets)); /* past the report, results a report may have: a count above the tests' fails on the count */
    memset(&r, 0, sizeof(r));
    r.count = URDOS_SELFTEST_COUNT;
    r.total_micros = 0x01020304u;
    for (id = 0u; id < URDOS_SELFTEST_COUNT; id++) {
        r.result[id] = (uint8_t)(id % 5u);
        r.micros[id] = 0xA0000000u + id;
    }
    CHECK_EQ_U(urdos_selftest_encode(&r, octets, sizeof(octets)), URDOS_SELFTEST_ENCODED_MAX);
    CHECK(octets[0] == URDOS_SELFTEST_FORMAT && octets[1] == URDOS_SELFTEST_COUNT && octets[2] == 0x01u && octets[5] == 0x04u);
    CHECK(octets[6u + 5u * 3u] == 3u && octets[7u + 5u * 3u] == 0xA0u && octets[10u + 5u * 3u] == 3u);
    CHECK(urdos_selftest_decode(octets, URDOS_SELFTEST_ENCODED_MAX, &back) && memcmp(&back, &r, sizeof(r)) == 0);
    CHECK_EQ_U(urdos_selftest_encode(&r, octets, URDOS_SELFTEST_ENCODED_MAX - 1u), 0u);
    /* Refused: a length that is not the count's, another version, more tests than there are, a result past NOT_RUN. */
    CHECK(!urdos_selftest_decode(octets, URDOS_SELFTEST_ENCODED_MAX - 1u, &back) && back.count == 0u);
    CHECK(!urdos_selftest_decode(octets, URDOS_SELFTEST_ENCODED_MAX + 1u, &back));
    CHECK(!urdos_selftest_decode(octets, 5u, &back));
    octets[0] = 0x02u;
    CHECK(!urdos_selftest_decode(octets, URDOS_SELFTEST_ENCODED_MAX, &back));
    octets[0] = URDOS_SELFTEST_FORMAT;
    octets[1] = URDOS_SELFTEST_COUNT + 1u;
    CHECK(!urdos_selftest_decode(octets, URDOS_SELFTEST_ENCODED_MAX + 5u, &back));
    octets[1] = URDOS_SELFTEST_COUNT;
    octets[6u + 5u * 7u] = URDOS_SELFTEST_NOT_RUN + 1u;
    CHECK(!urdos_selftest_decode(octets, URDOS_SELFTEST_ENCODED_MAX, &back) && back.count == 0u);
    octets[6u + 5u * 7u] = URDOS_SELFTEST_NOT_RUN;
    CHECK(urdos_selftest_decode(octets, URDOS_SELFTEST_ENCODED_MAX, &back) && back.result[7] == URDOS_SELFTEST_NOT_RUN);
    /* No run yet: the number of tests 0 and nothing after the time. */
    memset(&r, 0, sizeof(r));
    CHECK_EQ_U(urdos_selftest_encode(&r, octets, sizeof(octets)), 6u);
    CHECK(urdos_selftest_decode(octets, 6u, &back) && back.count == 0u);
    r.count = URDOS_SELFTEST_COUNT + 1u;
    CHECK_EQ_U(urdos_selftest_encode(&r, octets, sizeof(octets)), 0u);
}

/* The link's request: a run, the last report, and the payloads it refuses. */
static void test_link_request(void)
{
    static urdos_link_frame request;
    static urdos_link_frame answer;
    urdos_selftest_report r;
    urdos_selftest_report first;

    fresh();
    urdos_card_set_entropy(&card, NULL);
    memset(&request, 0, sizeof(request));
    request.type = URDOS_LINK_SELF_TEST;
    request.sequence = 0x31u;
    urdos_link_answer(&card, "test", &request, &answer);
    CHECK(answer.type == (URDOS_LINK_SELF_TEST | URDOS_LINK_ANSWER) && answer.sequence == 0x31u && answer.length == URDOS_SELFTEST_ENCODED_MAX);
    CHECK(urdos_selftest_decode(answer.payload, answer.length, &r) && only_failed(&r, 0u, URDOS_SELFTEST_NONE));
    first = r;
    /* '01': the last report, no run (a clock that moves would give other times). */
    urdos_selftest_clock = ticking;
    request.length = 1u;
    request.payload[0] = URDOS_LINK_SELF_TEST_LAST;
    request.sequence = 0x32u;
    urdos_link_answer(&card, "test", &request, &answer);
    CHECK(answer.type == (URDOS_LINK_SELF_TEST | URDOS_LINK_ANSWER) && answer.sequence == 0x32u);
    CHECK(urdos_selftest_decode(answer.payload, answer.length, &r) && memcmp(&r, &first, sizeof(r)) == 0);
    urdos_selftest_clock = NULL;
    /* Any other payload is refused. */
    request.payload[0] = 0x02u;
    urdos_link_answer(&card, "test", &request, &answer);
    CHECK(answer.type == URDOS_LINK_ERROR && answer.length == 1u && answer.payload[0] == URDOS_LINK_REFUSED);
    request.length = 2u;
    request.payload[0] = URDOS_LINK_SELF_TEST_LAST;
    urdos_link_answer(&card, "test", &request, &answer);
    CHECK(answer.type == URDOS_LINK_ERROR && answer.payload[0] == URDOS_LINK_REFUSED);
    /* A card that is off runs it too: the self-test is no command of the card. */
    urdos_card_power_off(&card);
    request.length = 0u;
    urdos_link_answer(&card, "test", &request, &answer);
    CHECK(answer.type == (URDOS_LINK_SELF_TEST | URDOS_LINK_ANSWER) && answer.length == URDOS_SELFTEST_ENCODED_MAX);
}

/* The bench's P2 '03' (a bench build's command; its logic is in every test build). */
static void test_bench(void)
{
    static const uint8_t ask[5] = { URDOS_BENCH_CLA, URDOS_BENCH_INS, URDOS_BENCH_P1, URDOS_BENCH_P2_SELF_TEST, URDOS_SELFTEST_ENCODED_MAX };
    static const uint8_t short_le[5] = { URDOS_BENCH_CLA, URDOS_BENCH_INS, URDOS_BENCH_P1, URDOS_BENCH_P2_SELF_TEST, 0x10u };
    static const uint8_t with_data[6] = { URDOS_BENCH_CLA, URDOS_BENCH_INS, URDOS_BENCH_P1, URDOS_BENCH_P2_SELF_TEST, 0x01u, 0x00u };
    uint8_t answer[URDOS_SELFTEST_ENCODED_MAX + 2u];
    urdos_selftest_report r;
    size_t n;

    fresh();
    urdos_card_set_entropy(&card, NULL);
    n = urdos_bench_self_test(&card, ask, sizeof(ask), answer, sizeof(answer));
    CHECK_EQ_U(n, URDOS_SELFTEST_ENCODED_MAX + 2u);
    CHECK(answer[n - 2u] == 0x90u && answer[n - 1u] == 0x00u);
    CHECK(urdos_selftest_decode(answer, n - 2u, &r) && only_failed(&r, 0u, URDOS_SELFTEST_NONE));
    n = urdos_bench_self_test(&card, short_le, sizeof(short_le), answer, sizeof(answer));
    CHECK(n == 2u && answer[0] == 0x6Cu && answer[1] == URDOS_SELFTEST_ENCODED_MAX);
    n = urdos_bench_self_test(&card, ask, 4u, answer, sizeof(answer));
    CHECK(n == 2u && answer[0] == 0x6Cu && answer[1] == URDOS_SELFTEST_ENCODED_MAX);
    n = urdos_bench_self_test(&card, with_data, sizeof(with_data), answer, sizeof(answer));
    CHECK(n == 2u && answer[0] == 0x67u && answer[1] == 0x00u);
    CHECK_EQ_U(urdos_bench_self_test(&card, ask, sizeof(ask), answer, sizeof(answer) - 1u), 0u);
    CHECK(urdos_bench_p3_is_le(ask));
}

/* A source of samples for the card's entropy source: SHAKE128's octets, or a value stuck from a given sample on. */
typedef struct {
    urdos_shake shake;
    bool stuck;
} card_source;

static bool card_samples(void *context, uint8_t *out_samples, size_t count)
{
    card_source *s = context;

    if (s->stuck) {
        memset(out_samples, 0x5Au, count);
    } else {
        urdos_shake_squeeze(&s->shake, out_samples, count);
    }
    return true;
}

/*
 * The card's own source and generator: a failed test of either makes every draw answer '6F00'; a second self-test, now
 * on a good source, clears neither (UX-16: for the rest of the card session); a reset whose tests pass ends both.
 */
static void test_card_failures(void)
{
    static card_source s;
    static urdos_entropy e;
    static const uint8_t seed[48] = { 0x01u };
    static const uint8_t wrong[128] = { 0x02u };
    const urdos_entropy_claim claim = { card_samples, &s, 8u, 2000u, 20u };
    urdos_selftest_report r;

    fresh();
    memset(&s, 0, sizeof(s));
    urdos_shake_init(&s.shake, URDOS_SHAKE128_RATE);
    urdos_shake_absorb(&s.shake, (const uint8_t *)"card", 4u);
    urdos_shake_finish(&s.shake, URDOS_SHAKE_PAD);
    CHECK(urdos_entropy_init(&e, &claim));
    urdos_card_set_entropy(&card, &e);
    urdos_card_reset(&card);
    CHECK_EQ_U(e.state, URDOS_ENTROPY_OK);
    CHECK_EQ_U(run_hex("0084000008"), 0x9000);
    CHECK(urdos_selftest_run(&card, URDOS_SELFTEST_ALL, &urdos_selftest_builtin, &r) && only_failed(&r, 0u, URDOS_SELFTEST_PASS));
    /* The on-demand test passed: the session's generator goes on. */
    CHECK(card.random.seeded);
    CHECK_EQ_U(run_hex("0084000008"), 0x9000);
    /* The source stuck: its start-up test, run on demand, latches it and the generator goes. */
    s.stuck = true;
    CHECK(!urdos_selftest_run(&card, URDOS_SELFTEST_ALL, &urdos_selftest_builtin, &r) && only_failed(&r, BIT(ENTROPY_SOURCE), 0u));
    CHECK_EQ_U(e.state, URDOS_ENTROPY_FAIL_RCT);
    CHECK(!card.random.seeded);
    CHECK_EQ_U(run_hex("0084000008"), 0x6F00);
    /* Good again: the self-test does not run the latched source's test, and reports it failed. */
    s.stuck = false;
    CHECK(!urdos_selftest_run(&card, URDOS_SELFTEST_ALL, &urdos_selftest_builtin, &r) && only_failed(&r, BIT(ENTROPY_SOURCE), 0u));
    CHECK_EQ_U(e.state, URDOS_ENTROPY_FAIL_RCT);
    CHECK_EQ_U(run_hex("0084000008"), 0x6F00);
    /* A reset: the start-up test passes, and the card draws again. */
    urdos_card_reset(&card);
    CHECK_EQ_U(e.state, URDOS_ENTROPY_OK);
    CHECK_EQ_U(run_hex("0084000008"), 0x9000);
    /* The generator in its error state (SP 800-90A r1 clause 11.4), as a failed known answer leaves it. */
    CHECK(card.random.seeded);
    CHECK(!urdos_random_known_answer(seed, sizeof(seed), wrong, sizeof(wrong)));
    CHECK(urdos_random_in_error());
    CHECK(!urdos_selftest_run(&card, URDOS_SELFTEST_ALL, &urdos_selftest_builtin, &r) && only_failed(&r, BIT(DRBG), URDOS_SELFTEST_PASS));
    CHECK(urdos_random_in_error());
    CHECK(!card.random.seeded);
    CHECK_EQ_U(run_hex("0084000008"), 0x6F00);
    urdos_card_reset(&card);
    CHECK(!urdos_random_in_error());
    CHECK_EQ_U(run_hex("0084000008"), 0x9000);
    urdos_card_set_entropy(&card, NULL);
}

void test_selftest(void);
void test_selftest(void)
{
    test_names();
    test_builtin();
    test_planted();
    test_codec();
    test_link_request();
    test_bench();
    test_card_failures();
    urdos_selftest_clock = NULL;
}
