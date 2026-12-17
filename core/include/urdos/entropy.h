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
 * UrdOS: the card's entropy source (NIST SP 800-90B, January 2018; docs/entropy-source.md answers its requirements one
 * by one). A port hands raw samples of its noise source; here they go through the health tests of clause 4 before any
 * conditioning (clause 4.3 item 6), and a vetted conditioning component of clause 3.1.5.1.1 (SHA-256, an approved hash
 * function of FIPS 180) turns a fixed number of them into the 32 octets of noise the card's seed material takes
 * (core/src/card.c, urdos_card_random).
 *
 * The tests (clause 4.4: "If these two health tests are included among the continuous health tests of the entropy
 * source, no other tests are required"): the Repetition Count Test (clause 4.4.1) and the Adaptive Proportion Test
 * (clause 4.4.2, with the binary extension where the sample is one bit); then the developer-defined tests of clause 4.3
 * item 8: a repetition count at the lags 2 to URDOS_ENTROPY_LAGS (periodic output such as 101...01, which neither
 * approved test sees) and, where a sample has more than one bit, a proportion test on each bit of it (a stuck bit).
 * The start-up test (clause 4.3 item 4) runs them over URDOS_ENTROPY_STARTUP_SAMPLES samples, which are discarded
 * (clause 4.2), and runs the conditioner's known answer; it runs at every power-on and reset of the card, which is
 * also the on-demand test (clause 4.2: "resetting, rebooting, or powering up are acceptable methods for initiating an
 * on-demand test if the procedure results in the immediate execution of the start-up tests"; clause 4.3 item 5).
 * A failure of any test is persistent (clause 4.3 item 2): no output at all until a later start-up test passes.
 */
#ifndef URDOS_ENTROPY_H
#define URDOS_ENTROPY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Clause 4.3 item 4: "The entropy source's startup tests shall run the continuous health tests over at least 1024 consecutive samples". */
#define URDOS_ENTROPY_STARTUP_SAMPLES 1024u
/* Clause 4.4.2: "W ... shall be assigned to 1024 if the noise source is binary ... and 512 if the noise source is not binary". */
#define URDOS_ENTROPY_WINDOW_BINARY 1024u
#define URDOS_ENTROPY_WINDOW_OTHER 512u
/* The developer-defined periodic test looks at the lags 2 to this one (lag 1 is the Repetition Count Test). */
#define URDOS_ENTROPY_LAGS 8u
/*
 * The conditioner's input: enough samples that it holds at least this many bits of min-entropy by the claim (clause
 * 3.1.5: h_in = w x h), 64 above its output of 256 bits, so that Output_Entropy (clause 3.1.5.1.2) is close to 256.
 */
#define URDOS_ENTROPY_H_IN_MILLI 320000u
#define URDOS_ENTROPY_OUTPUT 32u
/* The claim's limits: the false positive probability 2^-alpha (clause 4.3 item 3: "between 2^-20 and 2^-40"), H. */
#define URDOS_ENTROPY_ALPHA_MIN 20u
#define URDOS_ENTROPY_ALPHA_MAX 40u
#define URDOS_ENTROPY_H_MIN_MILLI 50u

/*
 * NIST SP 800-90B clause 4.4.2, Table 2 "Example cutoff values of the Adaptive Proportion Test" (printed page 27,
 * library page 35), alpha = 2^-20: the window W, the min-entropy H per sample in thousandths of a bit, the cutoff C.
 * The cutoff routine is held to these rows before a claim is taken (urdos_entropy_init).
 */
#define URDOS_ENTROPY_TABLE_2(X) \
    X(1024u, 200u, 941u)         \
    X(1024u, 400u, 840u)         \
    X(1024u, 600u, 748u)         \
    X(1024u, 800u, 664u)         \
    X(1024u, 1000u, 589u)        \
    X(512u, 500u, 410u)          \
    X(512u, 1000u, 311u)         \
    X(512u, 2000u, 177u)         \
    X(512u, 4000u, 62u)          \
    X(512u, 8000u, 13u)
/*
 * Clause 4.4.1's examples (printed pages 25 and 26, library pages 33 and 34): H in thousandths of a bit, alpha as
 * 2^-alpha_log2, C. "for alpha = 2^-20, an entropy source with H = 2.0 bits per sample would have a repetition count
 * test cutoff value of 1+20/2.0 = 11"; "a noise source evaluated at eight bits of min-entropy per sample has a cutoff
 * value of six repetitions to ensure a false-positive rate of approximately once per 10^12 samples" (2^-40).
 */
#define URDOS_ENTROPY_RCT_EXAMPLES(X) \
    X(2000u, 20u, 11u)                \
    X(8000u, 40u, 6u)

/*
 * A port's noise source: `count` raw samples into `out`, one sample in the low symbol_bits of each octet, nothing
 * conditioned (clause 4.3 item 6). False: the source gave none.
 */
typedef bool urdos_noise_samples(void *context, uint8_t *out, size_t count);

/* What the port claims of its noise source (clause 3.2.2; the board's figures are A420's measurement). */
typedef struct {
    urdos_noise_samples *samples;
    void *context;
    uint8_t symbol_bits; /* the fixed sample size (clause 3.2.2 item 6): 1, 2, 4 or 8 */
    uint16_t h_milli;    /* the min-entropy per sample, thousandths of a bit (clause 4.4: "the assessed min-entropy H") */
    uint8_t alpha_log2;  /* the false positive probability of each test per sample, 2^-alpha_log2 (clause 4.3 item 3) */
} urdos_entropy_claim;

/* Where the entropy source stands: OK only after a start-up test passed; every other value but NOT_STARTED is a latch. */
typedef enum {
    URDOS_ENTROPY_OK = 0,
    URDOS_ENTROPY_NOT_STARTED,
    URDOS_ENTROPY_FAIL_SOURCE,      /* the port gave no samples, or a sample wider than its symbol */
    URDOS_ENTROPY_FAIL_RCT,         /* clause 4.4.1 */
    URDOS_ENTROPY_FAIL_APT,         /* clause 4.4.2 */
    URDOS_ENTROPY_FAIL_LAG,         /* the developer-defined periodic test (clause 4.3 item 8) */
    URDOS_ENTROPY_FAIL_BIT,         /* the developer-defined test of each bit of a sample (clause 4.3 item 8) */
    URDOS_ENTROPY_FAIL_CONDITIONER, /* the conditioner's known answer (clause 3.2.3 item 2) */
} urdos_entropy_state;

/* The cutoffs a claim gives, and the samples one output conditions. */
typedef struct {
    uint16_t rct;        /* clause 4.4.1: a sample repeated this many times fails */
    uint16_t apt;        /* clause 4.4.2: the first sample of a window seen this many times in it fails */
    uint16_t apt_window; /* 1024 for a one-bit sample, else 512 */
    uint16_t lag;        /* a run of lag-k agreements of this many minus one fails, k = 2 to URDOS_ENTROPY_LAGS */
    uint16_t bit;        /* a bit of a sample seen with one value this many times in a window of 1024; 0: no such test */
    uint16_t per_output; /* samples conditioned into one output */
} urdos_entropy_cutoffs;

typedef struct urdos_entropy {
    urdos_entropy_claim claim;
    urdos_entropy_cutoffs cut;
    urdos_entropy_state state;
    /* The tests' state over the stream of samples since the last start-up test. */
    uint32_t tested;   /* samples through the tests since the start-up test began; at a failure, the failing one's number */
    uint8_t rct_a;
    uint16_t rct_b;
    uint8_t apt_a;
    uint16_t apt_b;
    uint16_t apt_i;    /* samples of the current window seen, the first one counted */
    uint8_t history[URDOS_ENTROPY_LAGS]; /* history[k - 1]: the sample k before the next one */
    uint16_t lag_run[URDOS_ENTROPY_LAGS + 1u];
    uint16_t bit_ones[8];
    uint16_t bit_i;
    uint32_t startups; /* start-up tests run, passed or not */
    uint32_t failures; /* failures latched */
} urdos_entropy;

/* Clause 4.4.1: C = 1 + ceil(alpha_log2 / H); 0 for a claim outside the limits above. */
unsigned urdos_entropy_rct_cutoff(unsigned h_milli, unsigned alpha_log2);
/*
 * Clause 4.4.2: the least C with Pr(B >= C) <= alpha for B binomial over `window` trials of probability 2^-H (the
 * document's footnote 10: "=1+CRITBINOM(W, power(2,(-H)),1-alpha)"); 0 outside the limits.
 */
unsigned urdos_entropy_apt_cutoff(unsigned window, unsigned h_milli, unsigned alpha_log2);
/*
 * Takes the claim: the cutoff routine is held to Table 2 and the examples of clause 4.4.1 first, then the cutoffs are
 * computed. False, and the source never gives output: a routine that disagrees, or a claim outside the limits (an
 * Adaptive Proportion cutoff beyond its window is one: that test could not fail). The state is NOT_STARTED.
 */
bool urdos_entropy_init(urdos_entropy *e, const urdos_entropy_claim *claim);
/*
 * The start-up test, which is also the on-demand test: the tests' state begins again, the conditioner's known answer,
 * then URDOS_ENTROPY_STARTUP_SAMPLES samples through every continuous test, discarded. OK clears a latch.
 */
urdos_entropy_state urdos_entropy_start(urdos_entropy *e);
/*
 * The card's noise source (urdos_noise_source of urdos/card.h, the entropy source as its context): per_output samples
 * through the continuous tests, then SHA-256 over them into min(cap, 32) octets. Not started: the start-up test runs
 * first. False, and nothing in `out`, in any state but OK, and at a failure, which latches.
 */
bool urdos_entropy_noise(void *context, uint8_t *out, size_t cap, size_t *got);

#endif
