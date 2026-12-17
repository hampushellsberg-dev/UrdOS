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
 * UrdOS tests: the card's entropy source (NIST SP 800-90B, January 2018; core/src/entropy.c) and the generator's health
 * test (SP 800-90A r1 clause 11.3; core/src/crypto_random.c). The cutoffs against Table 2 and the examples of clause
 * 4.4.1 as the library prints them and against a grid computed by tools/vectors/entropy_cutoffs.py, which shares no
 * code with the core; planted sources (stuck, biased, periodic, a stuck bit, one that fails), each caught by the test
 * named and at its cutoff, not one sample before; the latch, the start-up and on-demand test, the conditioner; and the
 * card's answers.
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/crypto.h"
#include "urdos/entropy.h"
#include "urdos/random.h"

#include "data/entropy_cutoffs.inc"

/* ---- a planted noise source ---- */
enum { RANDOM, STUCK, PERIODIC, BIASED_BINARY, STUCK_BIT, BIASED_VALUE };

typedef struct {
    unsigned bits;
    uint64_t state;
    unsigned mode;
    uint32_t from;            /* the mode applies from this sample on (counted from 0); before it, uniform samples */
    const uint8_t *pattern;   /* PERIODIC */
    unsigned period;
    unsigned permille;        /* BIASED_*: how often the favoured value comes */
    const uint8_t *script;    /* served first, then the mode */
    uint32_t script_len;
    bool fails;
    bool wide;
    uint32_t given;
    uint8_t log[8192];        /* every sample given, while there is room */
} source;

static uint64_t splitmix(uint64_t *s)
{
    uint64_t z = (*s += 0x9E3779B97F4A7C15ull);

    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

static uint8_t uniform(source *s)
{
    return (uint8_t)(splitmix(&s->state) & ((1u << s->bits) - 1u));
}

static uint8_t next(source *s)
{
    uint32_t i = s->given;

    if (i < s->script_len) {
        return s->script[i];
    }
    if (i < s->from) {
        return uniform(s);
    }
    switch (s->mode) {
    case STUCK:
        return (uint8_t)((1u << s->bits) - 1u);
    case PERIODIC:
        return s->pattern[(i - s->from) % s->period];
    case BIASED_BINARY:
        return (uint8_t)((splitmix(&s->state) % 1000u) < s->permille ? 1u : 0u);
    case STUCK_BIT:
        return (uint8_t)(uniform(s) & 0xFEu);
    case BIASED_VALUE:
        return (splitmix(&s->state) % 1000u) < s->permille ? 0u : uniform(s);
    default:
        return uniform(s);
    }
}

static bool samples(void *context, uint8_t *out_samples, size_t count)
{
    source *s = (source *)context;
    size_t i;

    if (s->fails) {
        return false;
    }
    for (i = 0u; i < count; i++) {
        out_samples[i] = (uint8_t)(s->wide ? (1u << s->bits) : next(s));
        if (s->given < sizeof(s->log)) {
            s->log[s->given] = out_samples[i];
        }
        s->given++;
    }
    return true;
}

static void source_init(source *s, unsigned bits, uint64_t seed)
{
    memset(s, 0, sizeof(*s));
    s->bits = bits;
    s->state = seed;
    s->from = 0xFFFFFFFFu;
}

static bool claim(urdos_entropy *e, source *s, unsigned bits, unsigned h_milli, unsigned alpha_log2)
{
    urdos_entropy_claim c;

    c.samples = samples;
    c.context = s;
    c.symbol_bits = (uint8_t)bits;
    c.h_milli = (uint16_t)h_milli;
    c.alpha_log2 = (uint8_t)alpha_log2;
    return urdos_entropy_init(e, &c);
}

/* ---- the cutoffs ---- */
static void test_cutoffs(void)
{
    /* Table 2 and the examples of clause 4.4.1 as this test reads them off the printed pages (pages 25 to 27). */
    static const unsigned printed[][3] = {
        { 1024u, 200u, 941u }, { 1024u, 400u, 840u }, { 1024u, 600u, 748u }, { 1024u, 800u, 664u }, { 1024u, 1000u, 589u },
        { 512u, 500u, 410u },  { 512u, 1000u, 311u },  { 512u, 2000u, 177u },  { 512u, 4000u, 62u },   { 512u, 8000u, 13u },
    };
    static const unsigned printed_rct[][3] = { { 2000u, 20u, 11u }, { 8000u, 40u, 6u } };
    static const unsigned header[][3] = {
#define ROW(w, h, c) { w, h, c },
        URDOS_ENTROPY_TABLE_2(ROW)
#undef ROW
    };
    static const unsigned header_rct[][3] = {
#define ROW(h, a, c) { h, a, c },
        URDOS_ENTROPY_RCT_EXAMPLES(ROW)
#undef ROW
    };
    static const unsigned library[][3] = {
#define X(w, h, c) { w, h, c },
        ENTROPY_TABLE_2_READ
#undef X
    };
    static const unsigned library_rct[][3] = {
#define X(h, a, c) { h, a, c },
        ENTROPY_RCT_EXAMPLES_READ
#undef X
    };
    static const unsigned grid[][5] = {
#define X(w, h, a, apt, rct) { w, h, a, apt, rct },
        ENTROPY_GRID
#undef X
    };
    size_t i;

    CHECK_EQ_U(sizeof(header) / sizeof(header[0]), 10u);
    CHECK_EQ_U(sizeof(library) / sizeof(library[0]), 10u);
    for (i = 0u; i < 10u; i++) {
        CHECK(memcmp(header[i], printed[i], sizeof(printed[i])) == 0);
        CHECK(memcmp(library[i], printed[i], sizeof(printed[i])) == 0);
        CHECK_EQ_U(urdos_entropy_apt_cutoff(printed[i][0], printed[i][1], 20u), printed[i][2]);
    }
    CHECK_EQ_U(sizeof(header_rct) / sizeof(header_rct[0]), 2u);
    CHECK_EQ_U(sizeof(library_rct) / sizeof(library_rct[0]), 2u);
    for (i = 0u; i < 2u; i++) {
        CHECK(memcmp(header_rct[i], printed_rct[i], sizeof(printed_rct[i])) == 0);
        CHECK(memcmp(library_rct[i], printed_rct[i], sizeof(printed_rct[i])) == 0);
        CHECK_EQ_U(urdos_entropy_rct_cutoff(printed_rct[i][0], printed_rct[i][1]), printed_rct[i][2]);
    }
    /*
     * The third example of clause 4.4.1: at eight bits and the cutoff of six, a source that repeats its last sample one
     * time in sixteen "would still be expected to take about one million samples": a run of six is five repeats, 16^5.
     */
    {
        unsigned long expected_wait = 1u;
        unsigned r;

        for (r = 1u; r < urdos_entropy_rct_cutoff(8000u, 40u); r++) {
            expected_wait *= 16u;
        }
        CHECK_EQ_U(expected_wait, 1048576u);
    }
    CHECK_EQ_U(sizeof(grid) / sizeof(grid[0]), ENTROPY_GRID_ROWS);
    for (i = 0u; i < sizeof(grid) / sizeof(grid[0]); i++) {
        unsigned apt = urdos_entropy_apt_cutoff(grid[i][0], grid[i][1], grid[i][2]);
        unsigned rct = urdos_entropy_rct_cutoff(grid[i][1], grid[i][2]);

        if (apt != grid[i][3] || rct != grid[i][4]) {
            URDOS_TEST_FAIL("FAILED entropy grid W=%u H=%u alpha=2^-%u: APT %u (%u expected), RCT %u (%u expected)\n", grid[i][0],
                            grid[i][1], grid[i][2], apt, grid[i][3], rct, grid[i][4]);
        }
        urdos_test_checks++;
    }
    /* Outside the limits: no cutoff. */
    CHECK_EQ_U(urdos_entropy_rct_cutoff(49u, 20u), 0u);
    CHECK_EQ_U(urdos_entropy_rct_cutoff(1000u, 19u), 0u);
    CHECK_EQ_U(urdos_entropy_rct_cutoff(1000u, 45u), 0u);
    CHECK_EQ_U(urdos_entropy_apt_cutoff(1025u, 1000u, 20u), 0u);
    CHECK_EQ_U(urdos_entropy_apt_cutoff(512u, 8001u, 20u), 0u);
}

/* ---- what a claim may be ---- */
static void test_claims(void)
{
    urdos_entropy e;
    source s;

    source_init(&s, 1u, 1u);
    CHECK(claim(&e, &s, 1u, 500u, 40u));
    CHECK_EQ_U(e.state, URDOS_ENTROPY_NOT_STARTED);
    CHECK_EQ_U(e.cut.apt_window, URDOS_ENTROPY_WINDOW_BINARY);
    CHECK_EQ_U(e.cut.rct, 81u);                                 /* 1 + 40 / 0.5 */
    CHECK_EQ_U(e.cut.lag, 87u);                                 /* 1 + 43 / 0.5: the seven lags at alpha / 8 */
    CHECK_EQ_U(e.cut.apt, urdos_entropy_apt_cutoff(1024u, 500u, 41u));
    CHECK_EQ_U(e.cut.bit, 0u);                                  /* one bit: no test of its bits */
    CHECK_EQ_U(e.cut.per_output, 640u);                         /* 320 bits at 0.5 a sample */
    CHECK(claim(&e, &s, 8u, 7500u, 40u));
    CHECK_EQ_U(e.cut.apt_window, URDOS_ENTROPY_WINDOW_OTHER);
    CHECK_EQ_U(e.cut.apt, urdos_entropy_apt_cutoff(512u, 7500u, 40u));
    CHECK_EQ_U(e.cut.bit, urdos_entropy_apt_cutoff(1024u, 500u, 44u));
    CHECK_EQ_U(e.cut.per_output, 43u);
    CHECK(claim(&e, &s, 8u, 7000u, 40u));
    CHECK_EQ_U(e.cut.bit, 0u);                                  /* a bit of it has no entropy by the claim */
    /* Refused: a symbol size, an entropy or an alpha outside the limits, no source; then no output ever. */
    CHECK(!claim(&e, &s, 3u, 1000u, 40u));
    CHECK(!claim(&e, &s, 1u, 1001u, 40u));
    CHECK(!claim(&e, &s, 1u, 49u, 40u));
    CHECK(!claim(&e, &s, 1u, 500u, 19u));
    CHECK(!claim(&e, &s, 1u, 500u, 41u));
    CHECK(!claim(&e, &s, 2u, 50u, 40u));                        /* its proportion cutoff is beyond the window of 512 */
    CHECK_EQ_U(urdos_entropy_start(&e), URDOS_ENTROPY_FAIL_SOURCE);
    CHECK_EQ_U(s.given, 0u);
    {
        urdos_entropy_claim none = { NULL, NULL, 1u, 500u, 40u };
        uint8_t noise[32];
        size_t got = 0u;

        CHECK(!urdos_entropy_init(&e, &none));
        CHECK(!urdos_entropy_noise(&e, noise, sizeof(noise), &got));
        CHECK(!urdos_entropy_noise(NULL, noise, sizeof(noise), &got));
    }
}

/* A start-up test over a script: the state and the number of the sample it stopped at. */
static urdos_entropy_state start_on(urdos_entropy *e, source *s, unsigned bits, unsigned h, const uint8_t *script, uint32_t len)
{
    CHECK(claim(e, s, bits, h, 40u));
    s->script = script;
    s->script_len = len;
    return urdos_entropy_start(e);
}

/* ---- the Repetition Count Test, clause 4.4.1: C - 1 repeats pass, C fail at the C-th ---- */
static void test_rct(void)
{
    static uint8_t script[1024];
    urdos_entropy e;
    source s;
    unsigned c;
    unsigned i;

    for (c = 0u; c < 2u; c++) {
        source_init(&s, 8u, 7u);
        CHECK(claim(&e, &s, 8u, 7500u, 40u));
        CHECK_EQ_U(e.cut.rct, 7u);
        CHECK(e.cut.rct < e.cut.apt && e.cut.rct <= e.cut.lag);
        for (i = 0u; i < sizeof(script); i++) {
            script[i] = (uint8_t)(0x10u + (i * 37u) % 200u); /* 0x10 to 0xD7: no value twice within 8, never 0x05 */
        }
        /* At samples 101 to 100 + run: 0x05, between two others. */
        for (i = 0u; i < e.cut.rct - 1u + c; i++) {
            script[100u + i] = 0x05u;
        }
        if (c == 0u) {
            CHECK_EQ_U(start_on(&e, &s, 8u, 7500u, script, sizeof(script)), URDOS_ENTROPY_OK);
            CHECK_EQ_U(e.tested, URDOS_ENTROPY_STARTUP_SAMPLES);
        } else {
            CHECK_EQ_U(start_on(&e, &s, 8u, 7500u, script, sizeof(script)), URDOS_ENTROPY_FAIL_RCT);
            CHECK_EQ_U(e.tested, 100u + e.cut.rct);
            CHECK_EQ_U(e.failures, 1u);
        }
    }
    /* A source stuck from the start: at the C-th sample. */
    source_init(&s, 1u, 3u);
    s.mode = STUCK;
    s.from = 0u;
    CHECK_EQ_U(start_on(&e, &s, 1u, 500u, NULL, 0u), URDOS_ENTROPY_FAIL_RCT);
    CHECK_EQ_U(e.tested, 81u);
}

/* ---- the Adaptive Proportion Test, clause 4.4.2: B = C - 1 passes, B = C fails; the window begins again after W ---- */
static void test_apt(void)
{
    static uint8_t script[1024];
    urdos_entropy e;
    source s;
    unsigned extra;
    unsigned i;
    unsigned at;

    source_init(&s, 8u, 9u);
    CHECK(claim(&e, &s, 8u, 7500u, 40u));
    CHECK(e.cut.apt > 2u && e.cut.apt * 20u < 512u);
    for (extra = 0u; extra < 2u; extra++) {
        /* Others: 0x10 to 0xD7, never 0x07, no value twice within 8 samples. */
        for (i = 0u; i < sizeof(script); i++) {
            script[i] = (uint8_t)(0x10u + (i * 37u) % 200u);
        }
        /* The first window's A is 0x07, seen C - 1 (then C) times in all; the second window likewise C - 1 times. */
        script[0] = 0x07u;
        for (i = 1u, at = 20u; i < e.cut.apt - 1u + extra; i++, at += 20u) {
            script[at] = 0x07u;
        }
        if (extra == 0u) {
            script[512] = 0x07u;
            for (i = 1u, at = 532u; i < e.cut.apt - 1u; i++, at += 20u) {
                script[at] = 0x07u;
            }
            source_init(&s, 8u, 9u);
            CHECK_EQ_U(start_on(&e, &s, 8u, 7500u, script, sizeof(script)), URDOS_ENTROPY_OK);
        } else {
            source_init(&s, 8u, 9u);
            CHECK_EQ_U(start_on(&e, &s, 8u, 7500u, script, sizeof(script)), URDOS_ENTROPY_FAIL_APT);
            CHECK_EQ_U(e.tested, at - 20u + 1u);
        }
    }
    /* A biased source: value 0 one time in eight, a window that starts with it fails in that window. */
    source_init(&s, 8u, 11u);
    s.mode = BIASED_VALUE;
    s.permille = 125u;
    s.from = 1u;
    {
        static const uint8_t zero[1] = { 0u };

        CHECK_EQ_U(start_on(&e, &s, 8u, 7500u, zero, 1u), URDOS_ENTROPY_FAIL_APT);
        CHECK(e.tested <= URDOS_ENTROPY_WINDOW_OTHER);
    }
    /* The binary extension: a window whose first sample is the rarer value is caught on the other one, in that window. */
    {
        static const uint8_t zero[1] = { 0u };

        source_init(&s, 1u, 13u);
        s.mode = BIASED_BINARY;
        s.permille = 850u;
        s.from = 1u;
        CHECK_EQ_U(start_on(&e, &s, 1u, 500u, zero, 1u), URDOS_ENTROPY_FAIL_APT);
        CHECK(e.tested >= e.cut.apt && e.tested <= URDOS_ENTROPY_WINDOW_BINARY);
    }
}

/* ---- the developer-defined tests: periodic output, a stuck bit ---- */
static void test_developer_tests(void)
{
    static const uint8_t p2[2] = { 0u, 1u };
    static const uint8_t p3[3] = { 0u, 0u, 1u };
    static const uint8_t p8[8] = { 0u, 1u, 1u, 0u, 1u, 0u, 0u, 0u };
    static const struct {
        const uint8_t *pattern;
        unsigned period;
    } periods[] = { { p2, 2u }, { p3, 3u }, { p8, 8u } };
    urdos_entropy e;
    source s;
    size_t i;

    for (i = 0u; i < sizeof(periods) / sizeof(periods[0]); i++) {
        source_init(&s, 1u, 17u);
        s.mode = PERIODIC;
        s.from = 0u;
        s.pattern = periods[i].pattern;
        s.period = periods[i].period;
        CHECK_EQ_U(start_on(&e, &s, 1u, 500u, NULL, 0u), URDOS_ENTROPY_FAIL_LAG);
        /* The agreements at lag k begin at sample k + 1; a run of lag - 1 of them fails. */
        CHECK_EQ_U(e.tested, periods[i].period + e.cut.lag - 1u);
    }
    /* Bit 0 of an octet stuck at 0: seen with one value `bit` times in a window; the approved tests miss it. */
    source_init(&s, 8u, 19u);
    s.mode = STUCK_BIT;
    s.from = 0u;
    CHECK_EQ_U(start_on(&e, &s, 8u, 7500u, NULL, 0u), URDOS_ENTROPY_FAIL_BIT);
    CHECK_EQ_U(e.tested, e.cut.bit);
    /* The port that gives nothing, or a sample wider than its symbol. */
    source_init(&s, 1u, 23u);
    s.fails = true;
    CHECK_EQ_U(start_on(&e, &s, 1u, 500u, NULL, 0u), URDOS_ENTROPY_FAIL_SOURCE);
    source_init(&s, 1u, 23u);
    s.wide = true;
    CHECK_EQ_U(start_on(&e, &s, 1u, 500u, NULL, 0u), URDOS_ENTROPY_FAIL_SOURCE);
    CHECK_EQ_U(e.tested, 0u);
}

/* ---- good sources pass 2^20 samples; the conditioner; the latch ---- */
static void test_stream(void)
{
    static const unsigned claims[][2] = { { 1u, 500u }, { 1u, 100u }, { 8u, 7500u } };
    urdos_entropy e;
    source s;
    uint8_t noise[40];
    uint8_t expected[32];
    size_t got;
    size_t i;
    uint32_t total;

    for (i = 0u; i < sizeof(claims) / sizeof(claims[0]); i++) {
        unsigned calls = 0u;
        bool ok = true;

        source_init(&s, claims[i][0], 29u + i);
        CHECK(claim(&e, &s, claims[i][0], claims[i][1], 40u));
        CHECK_EQ_U(urdos_entropy_start(&e), URDOS_ENTROPY_OK);
        total = e.tested;
        while (ok && total < (1u << 20)) {
            got = 0u;
            ok = urdos_entropy_noise(&e, noise, sizeof(noise), &got) && got == 32u;
            total += e.cut.per_output;
            calls++;
        }
        CHECK(ok);
        CHECK_EQ_U(e.failures, 0u);
        CHECK(calls > 0u);
    }
    /* What is conditioned is the samples after the start-up test's, packed side by side, and nothing of those. */
    source_init(&s, 8u, 31u);
    CHECK(claim(&e, &s, 8u, 7500u, 40u));
    got = 0u;
    CHECK(urdos_entropy_noise(&e, noise, 16u, &got)); /* not started: the start-up test runs first */
    CHECK_EQ_U(got, 16u);
    CHECK_EQ_U(e.startups, 1u);
    CHECK_EQ_U(s.given, URDOS_ENTROPY_STARTUP_SAMPLES + e.cut.per_output);
    CHECK(urdos_sha256(&s.log[URDOS_ENTROPY_STARTUP_SAMPLES], e.cut.per_output, expected));
    CHECK(memcmp(noise, expected, 16u) == 0);
    CHECK(urdos_sha256(&s.log[URDOS_ENTROPY_STARTUP_SAMPLES - e.cut.per_output], e.cut.per_output, expected));
    CHECK(memcmp(noise, expected, 16u) != 0);
    /* One-bit samples: eight to an octet, the first in the high bit. */
    source_init(&s, 1u, 37u);
    CHECK(claim(&e, &s, 1u, 500u, 40u));
    CHECK_EQ_U(urdos_entropy_start(&e), URDOS_ENTROPY_OK);
    CHECK(urdos_entropy_noise(&e, noise, sizeof(noise), &got));
    {
        uint8_t packed[80];

        memset(packed, 0, sizeof(packed));
        for (i = 0u; i < 640u; i++) {
            packed[i / 8u] = (uint8_t)(packed[i / 8u] | (s.log[URDOS_ENTROPY_STARTUP_SAMPLES + i] << (7u - i % 8u)));
        }
        CHECK(urdos_sha256(packed, sizeof(packed), expected));
        CHECK(memcmp(noise, expected, 32u) == 0);
        /* One sample other: another output. */
        packed[3] ^= 0x10u;
        CHECK(urdos_sha256(packed, sizeof(packed), expected));
        CHECK(memcmp(noise, expected, 32u) != 0);
    }
    /* A failure in a draw latches: no output, though the source is good again, until a start-up test passes. */
    source_init(&s, 1u, 41u);
    CHECK(claim(&e, &s, 1u, 500u, 40u));
    CHECK_EQ_U(urdos_entropy_start(&e), URDOS_ENTROPY_OK);
    s.mode = STUCK;
    s.from = s.given;
    memset(noise, 0xEEu, sizeof(noise));
    got = 99u;
    CHECK(!urdos_entropy_noise(&e, noise, sizeof(noise), &got));
    CHECK_EQ_U(e.state, URDOS_ENTROPY_FAIL_RCT);
    CHECK_EQ_U(got, 99u);
    CHECK_EQ_U(noise[0], 0xEEu);
    s.mode = RANDOM;
    s.from = 0xFFFFFFFFu;
    total = s.given;
    CHECK(!urdos_entropy_noise(&e, noise, sizeof(noise), &got));
    CHECK_EQ_U(s.given, total); /* the source is not even asked */
    CHECK_EQ_U(urdos_entropy_start(&e), URDOS_ENTROPY_OK);
    CHECK_EQ_U(e.tested, URDOS_ENTROPY_STARTUP_SAMPLES); /* the tests began again with the start-up test */
    CHECK(urdos_entropy_noise(&e, noise, sizeof(noise), &got));
    CHECK_EQ_U(e.startups, 2u);
    CHECK_EQ_U(e.failures, 1u);
}

/* ---- the generator's known answer, SP 800-90A r1 clauses 11.3 and 11.4.2 ---- */
static void test_drbg_health(void)
{
    static const struct {
        const char *entropy, *nonce, *personalization, *returned;
    } sets[] = {
#include "data/hmac_drbg_cavp.inc"
    };
    uint8_t material[48];
    uint8_t answer[128];
    uint8_t bytes[8];
    urdos_random r;

    CHECK(urdos_random_self_test());
    CHECK(!urdos_random_in_error());
    /* The card's own vector is NIST's first set, which this test reads from the CAVP transcription. */
    CHECK_EQ_U(hex_bytes(sets[0].entropy, material, 32u) + hex_bytes(sets[0].nonce, &material[32], 16u), 48u);
    CHECK_EQ_U(hex_bytes(sets[0].returned, answer, sizeof(answer)), 128u);
    CHECK(urdos_random_known_answer(material, sizeof(material), answer, sizeof(answer)));
    /* A wrong answer: the error state, where nothing is instantiated or generated. */
    answer[127] ^= 0x01u;
    CHECK(!urdos_random_known_answer(material, sizeof(material), answer, sizeof(answer)));
    CHECK(urdos_random_in_error());
    memset(&r, 0, sizeof(r));
    CHECK(!urdos_random_seed(&r, material, sizeof(material)));
    CHECK(!r.seeded);
    fresh();
    CHECK(urdos_random_in_error() == false); /* a power-on ran the card's known answer again */
    answer[127] ^= 0x01u;
    answer[0] ^= 0x80u;
    CHECK(!urdos_random_known_answer(material, sizeof(material), answer, sizeof(answer)));
    CHECK_EQ_U(run_hex("0084000008"), 0x6F00);
    CHECK(urdos_random_seed(&r, material, sizeof(material)) == false);
    /* A generator instantiated before the error gives nothing either. */
    CHECK(urdos_random_self_test());
    CHECK(urdos_random_seed(&r, material, sizeof(material)));
    CHECK(!urdos_random_known_answer(material, sizeof(material), answer, sizeof(answer)));
    CHECK(!urdos_random_bytes(&r, bytes, sizeof(bytes)));
    urdos_card_reset(&card);
    CHECK(!urdos_random_in_error());
    CHECK_EQ_U(run_hex("0084000008"), 0x9000);
    /* The uninstantiate: the state zeroized. */
    CHECK(urdos_random_bytes(&r, bytes, sizeof(bytes)));
    urdos_random_clear(&r);
    {
        const uint8_t *p = (const uint8_t *)&r;
        size_t i;
        uint8_t any = 0u;

        for (i = 0u; i < sizeof(r); i++) {
            any |= p[i];
        }
        CHECK_EQ_U(any, 0u);
    }
}

/* ---- the card with an entropy source: 6F00 for the session after a failure, the stored seed untouched ---- */
static void test_entropy_card(void)
{
    static source s;
    static urdos_entropy e;
    uint8_t seed_before[32];
    uint8_t seed_after[32];

    fresh();
    source_init(&s, 1u, 43u);
    CHECK(claim(&e, &s, 1u, 500u, 40u));
    urdos_card_set_entropy(&card, &e);
    CHECK(card.noise == urdos_entropy_noise && card.noise_context == &e);
    CHECK_EQ_U(e.state, URDOS_ENTROPY_NOT_STARTED);
    urdos_card_reset(&card); /* the start-up test runs at once, whether or not a draw follows */
    CHECK_EQ_U(e.startups, 1u);
    CHECK_EQ_U(e.state, URDOS_ENTROPY_OK);
    CHECK_EQ_U(s.given, URDOS_ENTROPY_STARTUP_SAMPLES);
    CHECK_EQ_U(run_hex("0084000008"), 0x9000);
    CHECK_EQ_U(s.given, URDOS_ENTROPY_STARTUP_SAMPLES + e.cut.per_output);
    /* Stuck from the next reset: its start-up test fails, every draw of the session answers 6F00, the seed stays. */
    s.mode = STUCK;
    s.from = s.given;
    urdos_card_reset(&card);
    CHECK_EQ_U(e.state, URDOS_ENTROPY_FAIL_RCT);
    CHECK(test_stored_seed(seed_before));
    CHECK_EQ_U(run_hex("0084000008"), 0x6F00);
    CHECK_EQ_U(run_hex("0084000010"), 0x6F00);
    CHECK(!card.random.seeded);
    CHECK(test_stored_seed(seed_after));
    CHECK(memcmp(seed_before, seed_after, sizeof(seed_after)) == 0);
    /* Good again: only after a reset, whose start-up test passes. */
    s.mode = RANDOM;
    s.from = 0xFFFFFFFFu;
    CHECK_EQ_U(run_hex("0084000008"), 0x6F00);
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("0084000008"), 0x9000);
    CHECK(test_stored_seed(seed_after));
    CHECK(memcmp(seed_before, seed_after, sizeof(seed_after)) != 0);
    /* A source that fails in the session's draw, after a start-up test that passed. */
    urdos_card_reset(&card);
    s.mode = STUCK;
    s.from = s.given;
    CHECK_EQ_U(run_hex("0084000008"), 0x6F00);
    CHECK_EQ_U(e.state, URDOS_ENTROPY_FAIL_RCT);
    /* No entropy source: the stored seed alone, as before. */
    urdos_card_set_entropy(&card, NULL);
    CHECK(card.noise == NULL && card.entropy == NULL);
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("0084000008"), 0x9000);
    /* A plain source in place of one: the entropy source is not the card's any more. */
    urdos_card_set_entropy(&card, &e);
    urdos_card_set_noise_source(&card, NULL, NULL);
    CHECK(card.entropy == NULL);
}

/* The blinding of the private-key operations (tests/test_blinding.c). */
void test_blinding(void);
void test_entropy(void);
void test_entropy(void)
{
    test_cutoffs();
    test_claims();
    test_rct();
    test_apt();
    test_developer_tests();
    test_stream();
    test_drbg_health();
    test_entropy_card();
    test_blinding();
}
