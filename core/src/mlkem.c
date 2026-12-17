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
 * UrdOS: ML-KEM's encapsulation, NIST FIPS 203 (August 13, 2024): ML-KEM.Encaps_internal (Algorithm 17) over
 * K-PKE.Encrypt (Algorithm 14), for the three parameter sets of Table 2, with the encapsulation key's checks
 * of clause 7.2. Written from the document. The card's use is the hybrid SUCI scheme (core/src/suci_hybrid.c).
 *
 * Constant time on what is secret (m, r, K and every polynomial drawn from r): arithmetic modulo q by Barrett's
 * multiplication and masks, no branch and no table index on a secret value, no division instruction (the M33's is not
 * constant in time). The key and the matrix drawn from it are public, and the modulus check and SampleNTT's rejection
 * branch on them. The matrix is never held: each of its polynomials is drawn (SampleNTT, Algorithm 7) while it is
 * multiplied in. The work area (about 3.5 KB) comes from the crypto library's arena and is wiped before it is freed.
 */
#include <string.h>

#include "mbedtls/platform.h"
#include "mbedtls/platform_util.h"

#include "urdos/pq.h"

#define Q 3329u
/* floor(2^32 / q) and floor(2^32 / 2q): Barrett's constants. */
#define BARRETT_Q 1290167u
#define BARRETT_2Q 645083u
/* 128^-1 mod q, NTT^-1's last step (Algorithm 10 line 14: f times 3303). */
#define N_INVERSE 3303u
#define K_MAX 4u

typedef struct {
    uint8_t k;
    uint8_t eta1;
    uint8_t eta2;
    uint8_t du;
    uint8_t dv;
} params;

static bool params_of(uint8_t set, params *p)
{
#define X(name, value, k_, eta1_, eta2_, du_, dv_) \
    if (set == (value)) {                          \
        p->k = (k_);                               \
        p->eta1 = (eta1_);                         \
        p->eta2 = (eta2_);                         \
        p->du = (du_);                             \
        p->dv = (dv_);                             \
        return true;                               \
    }
    URDOS_MLKEM_SET_ROWS(X)
#undef X
    return false;
}

uint32_t urdos_mlkem_ek_len(uint8_t set)
{
    params p;

    return params_of(set, &p) ? 384u * p.k + 32u : 0u;
}

uint32_t urdos_mlkem_ct_len(uint8_t set)
{
    params p;

    return params_of(set, &p) ? 32u * ((uint32_t)p.du * p.k + p.dv) : 0u;
}

/* zetas[i] = 17^BitRev7(i) mod q (Algorithms 9 and 10) and gammas[i] = 17^(2 BitRev7(i) + 1) mod q (Algorithm 11). */
static const uint16_t ZETAS[128] = {
    1u, 1729u, 2580u, 3289u, 2642u, 630u, 1897u, 848u, 1062u, 1919u, 193u, 797u, 2786u, 3260u, 569u, 1746u, 296u, 
    2447u, 1339u, 1476u, 3046u, 56u, 2240u, 1333u, 1426u, 2094u, 535u, 2882u, 2393u, 2879u, 1974u, 821u, 289u, 331u, 
    3253u, 1756u, 1197u, 2304u, 2277u, 2055u, 650u, 1977u, 2513u, 632u, 2865u, 33u, 1320u, 1915u, 2319u, 1435u, 807u, 
    452u, 1438u, 2868u, 1534u, 2402u, 2647u, 2617u, 1481u, 648u, 2474u, 3110u, 1227u, 910u, 17u, 2761u, 583u, 2649u, 
    1637u, 723u, 2288u, 1100u, 1409u, 2662u, 3281u, 233u, 756u, 2156u, 3015u, 3050u, 1703u, 1651u, 2789u, 1789u, 1847u, 
    952u, 1461u, 2687u, 939u, 2308u, 2437u, 2388u, 733u, 2337u, 268u, 641u, 1584u, 2298u, 2037u, 3220u, 375u, 2549u, 
    2090u, 1645u, 1063u, 319u, 2773u, 757u, 2099u, 561u, 2466u, 2594u, 2804u, 1092u, 403u, 1026u, 1143u, 2150u, 2775u, 
    886u, 1722u, 1212u, 1874u, 1029u, 2110u, 2935u, 885u, 2154u
};
static const uint16_t GAMMAS[128] = {
    17u, 3312u, 2761u, 568u, 583u, 2746u, 2649u, 680u, 1637u, 1692u, 723u, 2606u, 2288u, 1041u, 1100u, 2229u, 1409u, 
    1920u, 2662u, 667u, 3281u, 48u, 233u, 3096u, 756u, 2573u, 2156u, 1173u, 3015u, 314u, 3050u, 279u, 1703u, 1626u, 
    1651u, 1678u, 2789u, 540u, 1789u, 1540u, 1847u, 1482u, 952u, 2377u, 1461u, 1868u, 2687u, 642u, 939u, 2390u, 2308u, 
    1021u, 2437u, 892u, 2388u, 941u, 733u, 2596u, 2337u, 992u, 268u, 3061u, 641u, 2688u, 1584u, 1745u, 2298u, 1031u, 
    2037u, 1292u, 3220u, 109u, 375u, 2954u, 2549u, 780u, 2090u, 1239u, 1645u, 1684u, 1063u, 2266u, 319u, 3010u, 2773u, 
    556u, 757u, 2572u, 2099u, 1230u, 561u, 2768u, 2466u, 863u, 2594u, 735u, 2804u, 525u, 1092u, 2237u, 403u, 2926u, 
    1026u, 2303u, 1143u, 2186u, 2150u, 1179u, 2775u, 554u, 886u, 2443u, 1722u, 1607u, 1212u, 2117u, 1874u, 1455u, 
    1029u, 2300u, 2110u, 1219u, 2935u, 394u, 885u, 2444u, 2154u, 1175u
};

/* x - q when x >= q, by a mask: x below 2q. */
static uint32_t csub(uint32_t x)
{
    uint32_t s = x - Q;

    return s + (Q & (0u - (s >> 31)));
}

/* x mod q for any x below 2^32: Barrett's quotient is floor(x / q) or one less. */
static uint32_t reduce(uint32_t x)
{
    uint32_t t = (uint32_t)(((uint64_t)x * BARRETT_Q) >> 32);

    return csub(x - t * Q);
}

static uint32_t mulq(uint32_t a, uint32_t b)
{
    return reduce(a * b);
}

/* floor(x / (2q)) for x below 2^24, without a division: Barrett's quotient, raised by one where it fell short. */
static uint32_t div_2q(uint32_t x)
{
    uint32_t t = (uint32_t)(((uint64_t)x * BARRETT_2Q) >> 32);
    uint32_t r = x - t * (2u * Q);

    return t + (((r - 2u * Q) >> 31) ^ 1u);
}

/* Compress_d (clause 4.2.1, equation 4.7): round((2^d / q) x) mod 2^d = floor((2^(d+1) x + q) / 2q) mod 2^d. */
static uint32_t compress(uint32_t x, unsigned d)
{
    return div_2q((x << (d + 1u)) + Q) & ((1u << d) - 1u);
}

/* NTT (Algorithm 9). */
static void ntt(uint16_t f[256])
{
    unsigned i = 1u;
    unsigned len;
    unsigned start;
    unsigned j;

    for (len = 128u; len >= 2u; len /= 2u) {
        for (start = 0u; start < 256u; start += 2u * len) {
            uint32_t zeta = ZETAS[i++];

            for (j = start; j < start + len; j++) {
                uint32_t t = mulq(zeta, f[j + len]);

                f[j + len] = (uint16_t)csub(f[j] + Q - t);
                f[j] = (uint16_t)csub(f[j] + t);
            }
        }
    }
}

/* NTT^-1 (Algorithm 10). */
static void intt(uint16_t f[256])
{
    unsigned i = 127u;
    unsigned len;
    unsigned start;
    unsigned j;

    for (len = 2u; len <= 128u; len *= 2u) {
        for (start = 0u; start < 256u; start += 2u * len) {
            uint32_t zeta = ZETAS[i--];

            for (j = start; j < start + len; j++) {
                uint32_t t = f[j];

                f[j] = (uint16_t)csub(t + f[j + len]);
                f[j + len] = (uint16_t)mulq(zeta, f[j + len] + Q - t);
            }
        }
    }
    for (j = 0u; j < 256u; j++) {
        f[j] = (uint16_t)mulq(f[j], N_INVERSE);
    }
}

/* acc += f o g in the NTT domain: MultiplyNTTs (Algorithm 11) with BaseCaseMultiply (Algorithm 12). */
static void mul_acc(uint16_t acc[256], const uint16_t f[256], const uint16_t g[256])
{
    unsigned i;

    for (i = 0u; i < 128u; i++) {
        uint32_t a0 = f[2u * i];
        uint32_t a1 = f[2u * i + 1u];
        uint32_t b0 = g[2u * i];
        uint32_t b1 = g[2u * i + 1u];
        uint32_t c0 = reduce(a0 * b0 + mulq(reduce(a1 * b1), GAMMAS[i]));
        uint32_t c1 = reduce(a0 * b1 + a1 * b0);

        acc[2u * i] = (uint16_t)csub(acc[2u * i] + c0);
        acc[2u * i + 1u] = (uint16_t)csub(acc[2u * i + 1u] + c1);
    }
}

typedef struct {
    uint16_t yhat[K_MAX][256]; /* NTT(y), secret */
    uint16_t acc[256];
    uint16_t poly[256];        /* a row of t, a polynomial of A, e1, e2 */
    uint8_t prf[192];          /* PRF_eta(r, N): 64 eta octets */
    uint8_t g[64];             /* G(m || H(ek)) = (K, r) */
    uint8_t h[32];
    urdos_shake xof;
} work;

/* SamplePolyCBD_eta (Algorithm 8) of PRF_eta(r, N) = SHAKE256(r || N, 64 eta) (clause 4.1, equation 4.3). */
static void cbd(work *w, uint8_t nonce, unsigned eta, uint16_t f[256])
{
    unsigned i;
    unsigned j;

    urdos_shake_init(&w->xof, (uint8_t)URDOS_SHAKE256_RATE);
    urdos_shake_absorb(&w->xof, &w->g[32], 32u);
    urdos_shake_absorb(&w->xof, &nonce, 1u);
    urdos_shake_finish(&w->xof, (uint8_t)URDOS_SHAKE_PAD);
    urdos_shake_squeeze(&w->xof, w->prf, 64u * eta);
    for (i = 0u; i < 256u; i++) {
        uint32_t x = 0u;
        uint32_t y = 0u;

        for (j = 0u; j < eta; j++) {
            unsigned bx = 2u * i * eta + j;
            unsigned by = bx + eta;

            x += (uint32_t)(w->prf[bx / 8u] >> (bx % 8u)) & 1u;
            y += (uint32_t)(w->prf[by / 8u] >> (by % 8u)) & 1u;
        }
        f[i] = (uint16_t)csub(x + Q - y);
    }
}

/* SampleNTT (Algorithm 7) of rho || a || b, multiplied into acc with `g` as it is drawn (MultiplyNTTs pairs). */
static void sample_mul_acc(work *w, const uint8_t rho[32], uint8_t a, uint8_t b, const uint16_t g[256])
{
    uint8_t seed[2];
    unsigned n = 0u;

    seed[0] = a;
    seed[1] = b;
    urdos_shake_init(&w->xof, (uint8_t)URDOS_SHAKE128_RATE);
    urdos_shake_absorb(&w->xof, rho, 32u);
    urdos_shake_absorb(&w->xof, seed, 2u);
    urdos_shake_finish(&w->xof, (uint8_t)URDOS_SHAKE_PAD);
    while (n < 256u) {
        uint8_t c[3];
        uint32_t d1;
        uint32_t d2;

        urdos_shake_squeeze(&w->xof, c, 3u);
        d1 = (uint32_t)c[0] + 256u * ((uint32_t)c[1] % 16u);
        d2 = (uint32_t)c[1] / 16u + 16u * (uint32_t)c[2];
        if (d1 < Q) {
            w->poly[n++] = (uint16_t)d1;
        }
        if (d2 < Q && n < 256u) {
            w->poly[n++] = (uint16_t)d2;
        }
    }
    mul_acc(w->acc, w->poly, g);
}

/* ByteDecode_12 (Algorithm 6) of the i-th polynomial of the key's t-hat. */
static void decode12(const uint8_t *ek, unsigned i, uint16_t f[256])
{
    const uint8_t *p = &ek[384u * i];
    unsigned j;

    for (j = 0u; j < 128u; j++) {
        f[2u * j] = (uint16_t)(p[3u * j] | ((uint16_t)(p[3u * j + 1u] & 0x0Fu) << 8));
        f[2u * j + 1u] = (uint16_t)((p[3u * j + 1u] >> 4) | ((uint16_t)p[3u * j + 2u] << 4));
    }
}

bool urdos_mlkem_ek_valid(uint8_t set, const uint8_t *ek, size_t ek_len)
{
    params p;
    uint16_t f[256];
    unsigned i;
    unsigned j;

    /* Clause 7.2: the type check (the key's length) and the modulus check: every 12-bit value of t-hat below q. */
    if (!params_of(set, &p) || ek == NULL || ek_len != 384u * p.k + 32u) {
        return false;
    }
    for (i = 0u; i < p.k; i++) {
        decode12(ek, i, f);
        for (j = 0u; j < 256u; j++) {
            if (f[j] >= Q) {
                return false;
            }
        }
    }
    return true;
}

/* ByteEncode_d (Algorithm 5) of Compress_d(f) at bit 0 of `out` (32 d octets). */
static void encode_compressed(const uint16_t f[256], unsigned d, uint8_t *out)
{
    unsigned i;
    unsigned b;

    memset(out, 0, 32u * d);
    for (i = 0u; i < 256u; i++) {
        uint32_t c = compress(f[i], d);

        for (b = 0u; b < d; b++) {
            out[(i * d + b) / 8u] |= (uint8_t)(((c >> b) & 1u) << ((i * d + b) % 8u));
        }
    }
}

urdos_pq_verdict urdos_mlkem_encaps(uint8_t set, const uint8_t *ek, size_t ek_len, const uint8_t m[32],
                                    uint8_t shared[URDOS_MLKEM_SHARED_LEN], uint8_t *ct, size_t ct_cap)
{
    params p;
    work *w;
    const uint8_t *rho;
    unsigned i;
    unsigned j;

    if (!urdos_mlkem_ek_valid(set, ek, ek_len) || !params_of(set, &p) || ct_cap < urdos_mlkem_ct_len(set)) {
        return URDOS_PQ_BAD;
    }
    w = (work *)mbedtls_calloc(1u, sizeof(work));
    if (w == NULL) {
        return URDOS_PQ_NO_MEMORY;
    }
    rho = &ek[384u * p.k];
    /* Algorithm 17 line 1: (K, r) = G(m || H(ek)), G = SHA3-512 and H = SHA3-256 (clause 4.1). */
    urdos_sha3_256(ek, ek_len, w->h);
    urdos_shake_init(&w->xof, (uint8_t)URDOS_SHA3_512_RATE);
    urdos_shake_absorb(&w->xof, m, 32u);
    urdos_shake_absorb(&w->xof, w->h, 32u);
    urdos_shake_finish(&w->xof, (uint8_t)URDOS_SHA3_PAD);
    urdos_shake_squeeze(&w->xof, w->g, 64u);
    /* Algorithm 14 lines 9 to 13 and 18: y with N = 0 to k - 1, then its NTT. */
    for (i = 0u; i < p.k; i++) {
        cbd(w, (uint8_t)i, p.eta1, w->yhat[i]);
        ntt(w->yhat[i]);
    }
    /* Lines 19 and 22: u_i = NTT^-1(sum_j A[j][i] o y-hat_j) + e1_i, A[j][i] = SampleNTT(rho || i || j); e1 with N = k + i. */
    for (i = 0u; i < p.k; i++) {
        memset(w->acc, 0, sizeof(w->acc));
        for (j = 0u; j < p.k; j++) {
            sample_mul_acc(w, rho, (uint8_t)i, (uint8_t)j, w->yhat[j]);
        }
        intt(w->acc);
        cbd(w, (uint8_t)(p.k + i), p.eta2, w->poly);
        for (j = 0u; j < 256u; j++) {
            w->acc[j] = (uint16_t)csub(w->acc[j] + w->poly[j]);
        }
        encode_compressed(w->acc, p.du, &ct[32u * p.du * i]);
    }
    /* Lines 20 to 21 and 23: v = NTT^-1(t-hat^T o y-hat) + e2 + Decompress_1(ByteDecode_1(m)), e2 with N = 2k. */
    memset(w->acc, 0, sizeof(w->acc));
    for (j = 0u; j < p.k; j++) {
        decode12(ek, j, w->poly);
        mul_acc(w->acc, w->poly, w->yhat[j]);
    }
    intt(w->acc);
    cbd(w, (uint8_t)(2u * p.k), p.eta2, w->poly);
    for (j = 0u; j < 256u; j++) {
        /* Decompress_1(b) = round(q / 2) b = 1665 b, by a mask. */
        uint32_t bit = ((uint32_t)m[j / 8u] >> (j % 8u)) & 1u;

        w->acc[j] = (uint16_t)csub(csub(w->acc[j] + w->poly[j]) + (1665u & (0u - bit)));
    }
    encode_compressed(w->acc, p.dv, &ct[32u * p.du * p.k]);
    memcpy(shared, w->g, URDOS_MLKEM_SHARED_LEN);
    mbedtls_platform_zeroize(w, sizeof(*w));
    mbedtls_free(w);
    return URDOS_PQ_OK;
}
