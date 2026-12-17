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

/* UrdOS: the card's entropy source, NIST SP 800-90B (urdos/entropy.h says what is here; docs/entropy-source.md why). */
#include <string.h>

#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"

#include "urdos/entropy.h"

/* 2^(-2^i / 1000) for i = 0 to 9, to the nearest double (the grid of tests/data/entropy_cutoffs.inc holds the routines). */
static const double TWO_POW_MINUS_MILLI[10] = {
    0x1.ffa52de61c11fp-1, 0x1.ff4a6be86b754p-1, 0x1.fe951836366c3p-1, 0x1.fd2b31a6991e5p-1, 0x1.fa5a655d1a3dap-1,
    0x1.f4c4bc4fbcaa5p-1, 0x1.e9c88b642ecbbp-1, 0x1.d487e0cf699aap-1, 0x1.acc08b0a9d253p-1, 0x1.670a30de2c726p-1,
};

/* 2^(-milli / 1000): whole bits by halving, the thousandths by the table. */
static double two_pow_minus_milli(unsigned milli)
{
    double v = 1.0;
    unsigned i;

    while (milli >= 1000u) {
        v *= 0.5;
        milli -= 1000u;
    }
    for (i = 0u; i < 10u; i++) {
        if ((milli & (1u << i)) != 0u) {
            v *= TWO_POW_MINUS_MILLI[i];
        }
    }
    return v;
}

static bool limits_ok(unsigned h_milli, unsigned alpha_log2)
{
    return h_milli >= URDOS_ENTROPY_H_MIN_MILLI && h_milli <= 8000u && alpha_log2 >= URDOS_ENTROPY_ALPHA_MIN &&
           alpha_log2 <= URDOS_ENTROPY_ALPHA_MAX + 4u; /* the claim's alpha and the shares of it the tests take */
}

/* Clause 4.4.1: "C = 1 + ceil(-log2(alpha) / H)", "the smallest integer satisfying alpha >= 2^(-H(C-1))". */
unsigned urdos_entropy_rct_cutoff(unsigned h_milli, unsigned alpha_log2)
{
    if (!limits_ok(h_milli, alpha_log2)) {
        return 0u;
    }
    return 1u + (alpha_log2 * 1000u + h_milli - 1u) / h_milli;
}

/*
 * Clause 4.4.2: the least C with Pr(B >= C) <= alpha, B binomial over `window` trials of p = 2^-H. The weights of the
 * binomial are taken relative to its mode, so that neither (1 - p)^W nor p^W need be formed (both pass below the
 * smallest double for the windows and entropies of Table 2), walked up and down from the mode until a weight is below
 * 2^-80 of the sum so far (what is dropped is far below any alpha taken), and the upper tail summed from the top down
 * until it exceeds alpha times the sum: the cutoff is one above that point.
 */
unsigned urdos_entropy_apt_cutoff(unsigned window, unsigned h_milli, unsigned alpha_log2)
{
    double p;
    double r;
    double alpha = 1.0;
    double sum = 1.0;
    double w = 1.0;
    double tail = 0.0;
    unsigned mode;
    unsigned top;
    unsigned k;

    if (window < 2u || window > URDOS_ENTROPY_WINDOW_BINARY || !limits_ok(h_milli, alpha_log2)) {
        return 0u;
    }
    p = two_pow_minus_milli(h_milli);
    if (p >= 1.0) {
        return 0u;
    }
    r = p / (1.0 - p);
    for (k = 0u; k < alpha_log2; k++) {
        alpha *= 0.5;
    }
    mode = (unsigned)((double)(window + 1u) * p);
    if (mode > window) {
        mode = window;
    }
    /* Up from the mode: w(k + 1) = w(k) (W - k) / (k + 1) r. */
    top = mode;
    for (k = mode; k < window; k++) {
        double next = w * ((double)(window - k) / (double)(k + 1u)) * r;

        if (next < sum * 0x1p-80) {
            break;
        }
        w = next;
        sum += w;
        top = k + 1u;
    }
    {
        double down = 1.0;

        /* Down from the mode: w(k - 1) = w(k) k / (W - k + 1) / r. */
        for (k = mode; k > 0u; k--) {
            double next = down * ((double)k / (double)(window - k + 1u)) / r;

            if (next < sum * 0x1p-80) {
                break;
            }
            down = next;
            sum += down;
        }
    }
    /* The tail from the top down; w is the top's weight. */
    for (k = top;; k--) {
        tail += w;
        if (tail > alpha * sum) {
            return k + 1u;
        }
        if (k == 0u) {
            return 0u;
        }
        w = w * ((double)k / (double)(window - k + 1u)) / r;
    }
}

/* The cutoff routines held to the document's own numbers. */
static bool routines_agree(void)
{
    bool ok = true;

#define URDOS_ENTROPY_T2_CHECK(window, h, c) ok = ok && urdos_entropy_apt_cutoff(window, h, 20u) == (c);
    URDOS_ENTROPY_TABLE_2(URDOS_ENTROPY_T2_CHECK)
#undef URDOS_ENTROPY_T2_CHECK
#define URDOS_ENTROPY_RCT_CHECK(h, a, c) ok = ok && urdos_entropy_rct_cutoff(h, a) == (c);
    URDOS_ENTROPY_RCT_EXAMPLES(URDOS_ENTROPY_RCT_CHECK)
#undef URDOS_ENTROPY_RCT_CHECK
    return ok;
}

bool urdos_entropy_init(urdos_entropy *e, const urdos_entropy_claim *claim)
{
    unsigned bits;
    unsigned h;
    unsigned a;
    unsigned per_octet;
    unsigned per_output;

    memset(e, 0, sizeof(*e));
    e->state = URDOS_ENTROPY_FAIL_SOURCE;
    if (claim == NULL || claim->samples == NULL || !routines_agree()) {
        return false;
    }
    bits = claim->symbol_bits;
    h = claim->h_milli;
    a = claim->alpha_log2;
    if ((bits != 1u && bits != 2u && bits != 4u && bits != 8u) || h < URDOS_ENTROPY_H_MIN_MILLI || h > bits * 1000u ||
        a < URDOS_ENTROPY_ALPHA_MIN || a > URDOS_ENTROPY_ALPHA_MAX) {
        return false;
    }
    e->claim = *claim;
    e->cut.rct = (uint16_t)urdos_entropy_rct_cutoff(h, a);
    /* Seven lags share alpha: each at alpha / 8. */
    e->cut.lag = (uint16_t)urdos_entropy_rct_cutoff(h, a + 3u);
    if (bits == 1u) {
        /* The binary extension doubles what can fail: each value at alpha / 2. */
        e->cut.apt_window = URDOS_ENTROPY_WINDOW_BINARY;
        e->cut.apt = (uint16_t)urdos_entropy_apt_cutoff(URDOS_ENTROPY_WINDOW_BINARY, h, a + 1u);
    } else {
        e->cut.apt_window = URDOS_ENTROPY_WINDOW_OTHER;
        e->cut.apt = (uint16_t)urdos_entropy_apt_cutoff(URDOS_ENTROPY_WINDOW_OTHER, h, a);
    }
    /*
     * One bit of a sample of `bits` bits takes one value with probability at most 2^(bits - 1) 2^-H, so its own
     * min-entropy is at least H - (bits - 1): the test of each bit exists where that is above the claim's floor. Its
     * eight bits and two values share alpha: each at alpha / 16.
     */
    if (bits > 1u && h >= (bits - 1u) * 1000u + URDOS_ENTROPY_H_MIN_MILLI) {
        e->cut.bit = (uint16_t)urdos_entropy_apt_cutoff(URDOS_ENTROPY_WINDOW_BINARY, h - (bits - 1u) * 1000u, a + 4u);
    }
    per_octet = 8u / bits;
    per_output = (URDOS_ENTROPY_H_IN_MILLI + h - 1u) / h;
    per_output = (per_output + per_octet - 1u) / per_octet * per_octet;
    e->cut.per_output = (uint16_t)per_output;
    if (e->cut.rct == 0u || e->cut.lag == 0u || e->cut.apt == 0u || e->cut.apt > e->cut.apt_window ||
        (bits > 1u && e->cut.bit == 0u && h >= (bits - 1u) * 1000u + URDOS_ENTROPY_H_MIN_MILLI) ||
        e->cut.bit > URDOS_ENTROPY_WINDOW_BINARY) {
        /* A test that could never fail is no test: the claim is not taken, and without cutoffs nothing is drawn. */
        memset(&e->cut, 0, sizeof(e->cut));
        return false;
    }
    e->state = URDOS_ENTROPY_NOT_STARTED;
    return true;
}

static void restart_tests(urdos_entropy *e)
{
    e->tested = 0u;
    e->rct_b = 0u;
    e->apt_i = 0u;
    e->apt_b = 0u;
    memset(e->history, 0, sizeof(e->history));
    memset(e->lag_run, 0, sizeof(e->lag_run));
    memset(e->bit_ones, 0, sizeof(e->bit_ones));
    e->bit_i = 0u;
}

static void fail(urdos_entropy *e, urdos_entropy_state why)
{
    e->state = why;
    e->failures++;
}

/* One sample through every continuous test, in the order of the procedures of clauses 4.4.1 and 4.4.2. */
static urdos_entropy_state test_sample(urdos_entropy *e, uint8_t x)
{
    unsigned k;

    e->tested++;
    /* Clause 4.4.1: steps 1 and 2 at the first sample, then steps 3 and 4. */
    if (e->tested == 1u || x != e->rct_a) {
        e->rct_a = x;
        e->rct_b = 1u;
    } else if (++e->rct_b >= e->cut.rct) {
        return URDOS_ENTROPY_FAIL_RCT;
    }
    /* Clause 4.4.2: a window's first sample is A (steps 1 and 2), the next W - 1 are counted against it (step 3). */
    if (e->apt_i == 0u) {
        e->apt_a = x;
        e->apt_b = 1u;
    } else if (x == e->apt_a) {
        if (++e->apt_b >= e->cut.apt) {
            return URDOS_ENTROPY_FAIL_APT;
        }
    } else if (e->cut.apt_window == URDOS_ENTROPY_WINDOW_BINARY && (unsigned)(e->apt_i + 1u - e->apt_b) >= e->cut.apt) {
        /* The binary extension: "also checking that W-B >= C", here as soon as the other value has been seen C times. */
        return URDOS_ENTROPY_FAIL_APT;
    }
    if (++e->apt_i == e->cut.apt_window) {
        e->apt_i = 0u; /* step 4 */
    }
    /* The periodic test: a run of agreements with the sample k before, for each lag k from 2. */
    for (k = 2u; k <= URDOS_ENTROPY_LAGS; k++) {
        if (e->tested > k && x == e->history[k - 1u]) {
            if (++e->lag_run[k] >= e->cut.lag - 1u) {
                return URDOS_ENTROPY_FAIL_LAG;
            }
        } else {
            e->lag_run[k] = 0u;
        }
    }
    memmove(&e->history[1], &e->history[0], URDOS_ENTROPY_LAGS - 1u);
    e->history[0] = x;
    /* Each bit of a wider sample: either of its values seen `bit` times in a window of 1024. */
    if (e->cut.bit != 0u) {
        e->bit_i++;
        for (k = 0u; k < e->claim.symbol_bits; k++) {
            e->bit_ones[k] = (uint16_t)(e->bit_ones[k] + (((unsigned)x >> k) & 1u));
            if (e->bit_ones[k] >= e->cut.bit || (unsigned)(e->bit_i - e->bit_ones[k]) >= e->cut.bit) {
                return URDOS_ENTROPY_FAIL_BIT;
            }
        }
        if (e->bit_i == URDOS_ENTROPY_WINDOW_BINARY) {
            e->bit_i = 0u;
            memset(e->bit_ones, 0, sizeof(e->bit_ones));
        }
    }
    return URDOS_ENTROPY_OK;
}

/*
 * `count` samples from the port through the tests, in blocks; each block handed to `use` (the conditioner) only
 * after every sample of it passed. False at the first failure, which latches.
 */
static bool draw(urdos_entropy *e, size_t count, mbedtls_sha256_context *use)
{
    uint8_t block[64];
    uint8_t packed[sizeof(block)];
    unsigned bits = e->claim.symbol_bits;
    bool ok = true;

    while (ok && count > 0u) {
        size_t n = (count < sizeof(block)) ? count : sizeof(block);
        size_t i;
        size_t octets = 0u;
        unsigned acc = 0u;
        unsigned filled = 0u;

        if (!e->claim.samples(e->claim.context, block, n)) {
            fail(e, URDOS_ENTROPY_FAIL_SOURCE);
            ok = false;
            break;
        }
        for (i = 0u; i < n; i++) {
            urdos_entropy_state why;

            if ((block[i] >> bits) != 0u) {
                fail(e, URDOS_ENTROPY_FAIL_SOURCE);
                ok = false;
                break;
            }
            why = test_sample(e, block[i]);
            if (why != URDOS_ENTROPY_OK) {
                fail(e, why);
                ok = false;
                break;
            }
            /* The conditioner's input: the samples side by side, the first in the high bits of an octet. */
            acc = (acc << bits) | block[i];
            filled += bits;
            if (filled == 8u) {
                packed[octets++] = (uint8_t)acc;
                acc = 0u;
                filled = 0u;
            }
        }
        if (ok && use != NULL && mbedtls_sha256_update(use, packed, octets) != 0) {
            fail(e, URDOS_ENTROPY_FAIL_CONDITIONER);
            ok = false;
        }
        mbedtls_platform_zeroize(block, sizeof(block));
        mbedtls_platform_zeroize(packed, sizeof(packed));
        count -= n;
    }
    return ok;
}

/* Clause 3.2.3 item 2: the vetted conditioner tested for its correct answer, here FIPS 180-4's SHA-256 of "abc". */
static bool conditioner_known_answer(void)
{
    static const uint8_t abc[3] = { 0x61u, 0x62u, 0x63u };
    static const uint8_t answer[32] = {
        0xBAu, 0x78u, 0x16u, 0xBFu, 0x8Fu, 0x01u, 0xCFu, 0xEAu, 0x41u, 0x41u, 0x40u, 0xDEu, 0x5Du, 0xAEu, 0x22u, 0x23u,
        0xB0u, 0x03u, 0x61u, 0xA3u, 0x96u, 0x17u, 0x7Au, 0x9Cu, 0xB4u, 0x10u, 0xFFu, 0x61u, 0xF2u, 0x00u, 0x15u, 0xADu,
    };
    uint8_t out[32];
    bool ok = mbedtls_sha256(abc, sizeof(abc), out, 0) == 0 && memcmp(out, answer, sizeof(out)) == 0;

    mbedtls_platform_zeroize(out, sizeof(out));
    return ok;
}

urdos_entropy_state urdos_entropy_start(urdos_entropy *e)
{
    if (e->cut.per_output == 0u) {
        return e->state; /* a claim that was not taken never gives output */
    }
    e->startups++;
    restart_tests(e);
    e->state = URDOS_ENTROPY_NOT_STARTED;
    if (!conditioner_known_answer()) {
        fail(e, URDOS_ENTROPY_FAIL_CONDITIONER);
    } else if (draw(e, URDOS_ENTROPY_STARTUP_SAMPLES, NULL)) {
        e->state = URDOS_ENTROPY_OK;
    }
    return e->state;
}

bool urdos_entropy_noise(void *context, uint8_t *out, size_t cap, size_t *got)
{
    urdos_entropy *e = (urdos_entropy *)context;
    mbedtls_sha256_context sha;
    uint8_t digest[URDOS_ENTROPY_OUTPUT];
    size_t n = (cap < sizeof(digest)) ? cap : sizeof(digest);
    bool ok;

    if (e == NULL) {
        return false;
    }
    if (e->state == URDOS_ENTROPY_NOT_STARTED) {
        (void)urdos_entropy_start(e);
    }
    if (e->state != URDOS_ENTROPY_OK) {
        return false;
    }
    mbedtls_sha256_init(&sha);
    ok = mbedtls_sha256_starts(&sha, 0) == 0 && draw(e, e->cut.per_output, &sha);
    if (ok && mbedtls_sha256_finish(&sha, digest) != 0) {
        fail(e, URDOS_ENTROPY_FAIL_CONDITIONER);
        ok = false;
    }
    mbedtls_sha256_free(&sha);
    if (ok) {
        memcpy(out, digest, n);
        *got = n;
    }
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return ok;
}
