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
 * UrdOS tests: an ML-DSA signer for test keys (NIST FIPS 204: KeyGen_internal, Algorithm 6; Sign, Algorithm 2,
 * with Sign_internal, Algorithm 7, in its deterministic variant, rnd of 32 zeroes), so that the tests can sign
 * the OS images and orders they make. The card only verifies; this file is never part of a card build. It
 * shares nothing with core/src/mldsa.c but the card's SHAKE (urdos/pq.h, held to hashlib by tests/test_pq.c),
 * and is itself held to NIST's keyGen and sigGen vectors in tests/test_pq.c; tests/test_os_image.py verifies
 * what it signs with the Python reference. Plain arrays, no constant time: test keys only.
 */
#include <stdlib.h>
#include <string.h>

#include "mldsa_sign.h"
#include "urdos/pq.h"

#define Q 8380417
#define DBITS 13
#define KMAX 8
#define LMAX 7

typedef struct {
    int k, l, eta, tau, beta, gamma1, gamma2, omega, lambda;
} set_params;

static bool params(uint8_t set, set_params *p)
{
    switch (set) {
    case URDOS_MLDSA_44: *p = (set_params){ 4, 4, 2, 39, 78, 1 << 17, (Q - 1) / 88, 80, 128 }; return true;
    case URDOS_MLDSA_65: *p = (set_params){ 6, 5, 4, 49, 196, 1 << 19, (Q - 1) / 32, 55, 192 }; return true;
    case URDOS_MLDSA_87: *p = (set_params){ 8, 7, 2, 60, 120, 1 << 19, (Q - 1) / 32, 75, 256 }; return true;
    default: return false;
    }
}

typedef int32_t poly[256];

static int32_t md(int64_t a)
{
    int64_t r = a % Q;

    return (int32_t)(r < 0 ? r + Q : r);
}

static int32_t zeta_power(unsigned k)
{
    unsigned rev = 0u;
    unsigned b;
    int64_t z = 1;
    int64_t base = 1753;

    for (b = 0u; b < 8u; b++) {
        rev |= ((k >> b) & 1u) << (7u - b);
    }
    while (rev != 0u) {
        if ((rev & 1u) != 0u) {
            z = z * base % Q;
        }
        base = base * base % Q;
        rev >>= 1;
    }
    return (int32_t)z;
}

static void ntt(poly w)
{
    unsigned m = 0u;
    unsigned len;
    unsigned start;
    unsigned j;

    for (len = 128u; len >= 1u; len /= 2u) {
        for (start = 0u; start < 256u; start += 2u * len) {
            int64_t z = zeta_power(++m);

            for (j = start; j < start + len; j++) {
                int32_t t = md(z * w[j + len]);

                w[j + len] = md((int64_t)w[j] - t);
                w[j] = md((int64_t)w[j] + t);
            }
        }
    }
}

static void intt(poly w)
{
    unsigned m = 256u;
    unsigned len;
    unsigned start;
    unsigned j;

    for (len = 1u; len < 256u; len *= 2u) {
        for (start = 0u; start < 256u; start += 2u * len) {
            int64_t z = -(int64_t)zeta_power(--m);

            for (j = start; j < start + len; j++) {
                int32_t t = w[j];

                w[j] = md((int64_t)t + w[j + len]);
                w[j + len] = md(z * ((int64_t)t - w[j + len]));
            }
        }
    }
    for (j = 0u; j < 256u; j++) {
        w[j] = md((int64_t)w[j] * 8347681);
    }
}

static int32_t centred(int32_t a, int32_t alpha)
{
    int32_t r = ((a % alpha) + alpha) % alpha;

    return (r > alpha / 2) ? r - alpha : r;
}

static void put_bits(uint8_t *out, size_t at, uint32_t value, unsigned n)
{
    unsigned b;

    for (b = 0u; b < n; b++) {
        out[(at + b) / 8u] = (uint8_t)(out[(at + b) / 8u] | (((value >> b) & 1u) << ((at + b) % 8u)));
    }
}

static uint32_t get_bits(const uint8_t *in, size_t at, unsigned n)
{
    uint32_t v = 0u;
    unsigned b;

    for (b = 0u; b < n; b++) {
        v |= (((uint32_t)in[(at + b) / 8u] >> ((at + b) % 8u)) & 1u) << b;
    }
    return v;
}

static unsigned bitlen(uint32_t v)
{
    unsigned n = 0u;

    while (v != 0u) {
        n++;
        v >>= 1;
    }
    return n;
}

/* BitPack (Algorithm 17) and BitUnpack (Algorithm 19): b - w_i in bitlen(a + b) bits. */
static size_t pack(uint8_t *out, const poly w, int32_t a, int32_t b)
{
    unsigned n = bitlen((uint32_t)(a + b));
    unsigned i;

    memset(out, 0, 32u * n);
    for (i = 0u; i < 256u; i++) {
        put_bits(out, (size_t)i * n, (uint32_t)(b - w[i]), n);
    }
    return 32u * n;
}

static size_t unpack(const uint8_t *in, poly w, int32_t a, int32_t b)
{
    unsigned n = bitlen((uint32_t)(a + b));
    unsigned i;

    for (i = 0u; i < 256u; i++) {
        w[i] = b - (int32_t)get_bits(in, (size_t)i * n, n);
    }
    return 32u * n;
}

static void shake(uint8_t rate, const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t *out, size_t olen)
{
    urdos_shake s;

    urdos_shake_init(&s, rate);
    urdos_shake_absorb(&s, a, alen);
    urdos_shake_absorb(&s, b, blen);
    urdos_shake_finish(&s, (uint8_t)URDOS_SHAKE_PAD);
    urdos_shake_squeeze(&s, out, olen);
}

/* RejNTTPoly (Algorithm 30) of rho || s || r. */
static void rej_ntt(const uint8_t rho[32], unsigned s, unsigned r, poly a)
{
    urdos_shake x;
    uint8_t seed[2] = { (uint8_t)s, (uint8_t)r };
    unsigned n = 0u;

    urdos_shake_init(&x, (uint8_t)URDOS_SHAKE128_RATE);
    urdos_shake_absorb(&x, rho, 32u);
    urdos_shake_absorb(&x, seed, 2u);
    urdos_shake_finish(&x, (uint8_t)URDOS_SHAKE_PAD);
    while (n < 256u) {
        uint8_t b[3];
        int32_t z;

        urdos_shake_squeeze(&x, b, 3u);
        z = (int32_t)(((uint32_t)(b[2] & 0x7Fu) << 16) | ((uint32_t)b[1] << 8) | b[0]);
        if (z < Q) {
            a[n++] = z;
        }
    }
}

/* RejBoundedPoly (Algorithm 31) of rho' || r (two octets). */
static void rej_bounded(const uint8_t rho1[64], unsigned r, int eta, poly a)
{
    urdos_shake x;
    uint8_t seed[2] = { (uint8_t)r, (uint8_t)(r >> 8) };
    unsigned n = 0u;

    urdos_shake_init(&x, (uint8_t)URDOS_SHAKE256_RATE);
    urdos_shake_absorb(&x, rho1, 64u);
    urdos_shake_absorb(&x, seed, 2u);
    urdos_shake_finish(&x, (uint8_t)URDOS_SHAKE_PAD);
    while (n < 256u) {
        uint8_t z;
        unsigned half[2];
        unsigned h;

        urdos_shake_squeeze(&x, &z, 1u);
        half[0] = z & 15u;
        half[1] = z >> 4;
        for (h = 0u; h < 2u && n < 256u; h++) {
            if (eta == 2 && half[h] < 15u) {
                a[n++] = 2 - (int32_t)(half[h] % 5u);
            } else if (eta == 4 && half[h] < 9u) {
                a[n++] = 4 - (int32_t)half[h];
            }
        }
    }
}

static struct {
    poly a[KMAX][LMAX];
    poly s1[LMAX], s2[KMAX], t0[KMAX], t1[KMAX], y[LMAX], w[KMAX], z[LMAX], cs2[KMAX], ct0[KMAX], h[KMAX];
    poly c;
} g;

static void expand_a(const uint8_t rho[32], const set_params *p)
{
    int i;
    int j;

    for (i = 0; i < p->k; i++) {
        for (j = 0; j < p->l; j++) {
            rej_ntt(rho, (unsigned)j, (unsigned)i, g.a[i][j]);
        }
    }
}

/* A o NTT(v): into out, its NTT^-1. */
static void matrix_times(poly *v, poly *out, const set_params *p)
{
    poly vh[LMAX];
    int i;
    int j;
    unsigned m;

    for (j = 0; j < p->l; j++) {
        for (m = 0u; m < 256u; m++) {
            vh[j][m] = md(v[j][m]);
        }
        ntt(vh[j]);
    }
    for (i = 0; i < p->k; i++) {
        memset(out[i], 0, sizeof(poly));
        for (j = 0; j < p->l; j++) {
            for (m = 0u; m < 256u; m++) {
                out[i][m] = md((int64_t)out[i][m] + (int64_t)g.a[i][j][m] * vh[j][m]);
            }
        }
        intt(out[i]);
    }
}

bool test_mldsa_keygen(uint8_t set, const uint8_t xi[32], uint8_t *pk, uint8_t *sk)
{
    set_params p;
    uint8_t in[34];
    uint8_t seed[128];
    uint8_t *rho = seed;
    uint8_t *rho1 = &seed[32];
    uint8_t *key = &seed[96];
    size_t at;
    int i;
    unsigned m;

    if (!params(set, &p)) {
        return false;
    }
    memcpy(in, xi, 32u);
    in[32] = (uint8_t)p.k;
    in[33] = (uint8_t)p.l;
    urdos_shake256(in, sizeof(in), seed, sizeof(seed));
    expand_a(rho, &p);
    for (i = 0; i < p.l; i++) {
        rej_bounded(rho1, (unsigned)i, p.eta, g.s1[i]);
    }
    for (i = 0; i < p.k; i++) {
        rej_bounded(rho1, (unsigned)(i + p.l), p.eta, g.s2[i]);
    }
    matrix_times(g.s1, g.w, &p);
    memcpy(pk, rho, 32u);
    memset(&pk[32], 0, 320u * (size_t)p.k);
    for (i = 0; i < p.k; i++) {
        for (m = 0u; m < 256u; m++) {
            int32_t t = md((int64_t)g.w[i][m] + g.s2[i][m]);
            int32_t r0 = centred(t, 1 << DBITS);

            g.t1[i][m] = (t - r0) >> DBITS;
            g.t0[i][m] = r0;
            put_bits(&pk[32], (size_t)(i * 256 + (int)m) * 10u, (uint32_t)g.t1[i][m], 10u);
        }
    }
    memcpy(sk, rho, 32u);
    memcpy(&sk[32], key, 32u);
    urdos_shake256(pk, 32u + 320u * (size_t)p.k, &sk[64], 64u);
    at = 128u;
    for (i = 0; i < p.l; i++) {
        at += pack(&sk[at], g.s1[i], p.eta, p.eta);
    }
    for (i = 0; i < p.k; i++) {
        at += pack(&sk[at], g.s2[i], p.eta, p.eta);
    }
    for (i = 0; i < p.k; i++) {
        at += pack(&sk[at], g.t0[i], (1 << (DBITS - 1)) - 1, 1 << (DBITS - 1));
    }
    return true;
}

static void decompose(int32_t r, int32_t gamma2, int32_t *r1, int32_t *r0)
{
    int32_t rp = md(r);

    *r0 = centred(rp, 2 * gamma2);
    if (rp - *r0 == Q - 1) {
        *r1 = 0;
        *r0 -= 1;
    } else {
        *r1 = (rp - *r0) / (2 * gamma2);
    }
}

static int32_t inf_norm(const poly w)
{
    int32_t n = 0;
    unsigned m;

    for (m = 0u; m < 256u; m++) {
        int32_t v = centred(w[m], Q);

        if (v < 0) {
            v = -v;
        }
        if (v > n) {
            n = v;
        }
    }
    return n;
}

/* c o v for each polynomial of v (in the normal domain), into out. */
static void times_c(const poly ch, poly *v, poly *out, int count)
{
    int i;
    unsigned m;

    for (i = 0; i < count; i++) {
        for (m = 0u; m < 256u; m++) {
            out[i][m] = md(v[i][m]);
        }
        ntt(out[i]);
        for (m = 0u; m < 256u; m++) {
            out[i][m] = md((int64_t)out[i][m] * ch[m]);
        }
        intt(out[i]);
    }
}

bool test_mldsa_sign(uint8_t set, const uint8_t *sk, const uint8_t *ctx, size_t ctx_len, const uint8_t *msg, size_t msg_len,
                     uint8_t *sig)
{
    set_params p;
    uint8_t mu[64];
    uint8_t rhopp[64];
    uint8_t rnd[32];
    uint8_t buf[96];
    uint8_t head[2];
    uint8_t w1[8 * 32 * 6];
    uint8_t zbuf[32 * 20];
    urdos_shake s;
    size_t at;
    unsigned zbits;
    unsigned w1bits;
    int32_t gamma1;
    unsigned kappa = 0u;
    int i;
    unsigned m;
    unsigned tries;

    if (!params(set, &p) || ctx_len > 255u) {
        return false;
    }
    gamma1 = p.gamma1;
    zbits = 1u + bitlen((uint32_t)(gamma1 - 1));
    w1bits = bitlen((uint32_t)((Q - 1) / (2 * p.gamma2) - 1));
    expand_a(sk, &p);
    at = 128u;
    for (i = 0; i < p.l; i++) {
        at += unpack(&sk[at], g.s1[i], p.eta, p.eta);
    }
    for (i = 0; i < p.k; i++) {
        at += unpack(&sk[at], g.s2[i], p.eta, p.eta);
    }
    for (i = 0; i < p.k; i++) {
        at += unpack(&sk[at], g.t0[i], (1 << (DBITS - 1)) - 1, 1 << (DBITS - 1));
    }
    head[0] = 0u;
    head[1] = (uint8_t)ctx_len;
    urdos_shake_init(&s, (uint8_t)URDOS_SHAKE256_RATE);
    urdos_shake_absorb(&s, &sk[64], 64u);
    urdos_shake_absorb(&s, head, 2u);
    urdos_shake_absorb(&s, ctx, ctx_len);
    urdos_shake_absorb(&s, msg, msg_len);
    urdos_shake_finish(&s, (uint8_t)URDOS_SHAKE_PAD);
    urdos_shake_squeeze(&s, mu, 64u);
    memset(rnd, 0, sizeof(rnd));
    memcpy(buf, &sk[32], 32u);
    memcpy(&buf[32], rnd, 32u);
    shake((uint8_t)URDOS_SHAKE256_RATE, buf, 64u, mu, 64u, rhopp, 64u);
    for (tries = 0u; tries < 1000u; tries++, kappa += (unsigned)p.l) {
        uint8_t ct[64];
        uint8_t sb[8];
        uint64_t signs = 0u;
        poly ch;
        unsigned hints = 0u;
        bool reject = false;

        for (i = 0; i < p.l; i++) {
            uint8_t nonce[2] = { (uint8_t)(kappa + (unsigned)i), (uint8_t)((kappa + (unsigned)i) >> 8) };

            shake((uint8_t)URDOS_SHAKE256_RATE, rhopp, 64u, nonce, 2u, zbuf, 32u * zbits);
            unpack(zbuf, g.y[i], gamma1 - 1, gamma1);
        }
        matrix_times(g.y, g.w, &p);
        memset(w1, 0, sizeof(w1));
        for (i = 0; i < p.k; i++) {
            for (m = 0u; m < 256u; m++) {
                int32_t r1;
                int32_t r0;

                decompose(g.w[i][m], p.gamma2, &r1, &r0);
                put_bits(w1, (size_t)(i * 256 + (int)m) * w1bits, (uint32_t)r1, w1bits);
            }
        }
        shake((uint8_t)URDOS_SHAKE256_RATE, mu, 64u, w1, 32u * w1bits * (unsigned)p.k, ct, (size_t)p.lambda / 4u);
        /* SampleInBall (Algorithm 29). */
        memset(g.c, 0, sizeof(g.c));
        urdos_shake_init(&s, (uint8_t)URDOS_SHAKE256_RATE);
        urdos_shake_absorb(&s, ct, (size_t)p.lambda / 4u);
        urdos_shake_finish(&s, (uint8_t)URDOS_SHAKE_PAD);
        urdos_shake_squeeze(&s, sb, 8u);
        for (m = 0u; m < 8u; m++) {
            signs |= (uint64_t)sb[m] << (8u * m);
        }
        for (m = 256u - (unsigned)p.tau; m < 256u; m++) {
            uint8_t j;

            do {
                urdos_shake_squeeze(&s, &j, 1u);
            } while (j > m);
            g.c[m] = g.c[j];
            g.c[j] = (((signs >> (m + (unsigned)p.tau - 256u)) & 1u) != 0u) ? -1 : 1;
        }
        for (m = 0u; m < 256u; m++) {
            ch[m] = md(g.c[m]);
        }
        ntt(ch);
        times_c(ch, g.s1, g.z, p.l);
        for (i = 0; i < p.l; i++) {
            for (m = 0u; m < 256u; m++) {
                g.z[i][m] = md((int64_t)g.z[i][m] + g.y[i][m]);
            }
            if (inf_norm(g.z[i]) >= gamma1 - p.beta) {
                reject = true;
            }
        }
        times_c(ch, g.s2, g.cs2, p.k);
        times_c(ch, g.t0, g.ct0, p.k);
        for (i = 0; i < p.k && !reject; i++) {
            if (inf_norm(g.ct0[i]) >= p.gamma2) {
                reject = true;
            }
            for (m = 0u; m < 256u; m++) {
                int32_t r = md((int64_t)g.w[i][m] - g.cs2[i][m]);
                int32_t r1;
                int32_t r0;
                int32_t v1;
                int32_t v0;

                decompose(r, p.gamma2, &r1, &r0);
                if (r0 >= p.gamma2 - p.beta || -r0 >= p.gamma2 - p.beta) {
                    reject = true;
                }
                /* MakeHint(-ct0, w - cs2 + ct0) (Algorithm 39). */
                decompose(md((int64_t)r + g.ct0[i][m]), p.gamma2, &v1, &v0);
                g.h[i][m] = (v1 != r1) ? 1 : 0;
                hints += (unsigned)g.h[i][m];
            }
        }
        if (reject || hints > (unsigned)p.omega) {
            continue;
        }
        memcpy(sig, ct, (size_t)p.lambda / 4u);
        at = (size_t)p.lambda / 4u;
        for (i = 0; i < p.l; i++) {
            for (m = 0u; m < 256u; m++) {
                g.z[i][m] = centred(g.z[i][m], Q);
            }
            at += pack(&sig[at], g.z[i], gamma1 - 1, gamma1);
        }
        /* HintBitPack (Algorithm 20). */
        memset(&sig[at], 0, (size_t)p.omega + (size_t)p.k);
        hints = 0u;
        for (i = 0; i < p.k; i++) {
            for (m = 0u; m < 256u; m++) {
                if (g.h[i][m] != 0) {
                    sig[at + hints++] = (uint8_t)m;
                }
            }
            sig[at + (size_t)p.omega + (size_t)i] = (uint8_t)hints;
        }
        return true;
    }
    return false;
}
