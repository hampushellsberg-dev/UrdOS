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
 * UrdOS: ML-DSA's verification, NIST FIPS 204 (August 13, 2024): ML-DSA.Verify (Algorithm 3) and
 * ML-DSA.Verify_internal (Algorithm 8), for the three parameter sets of Table 1. Written from the document.
 *
 * The matrix A is never held: each of its polynomials is drawn (RejNTTPoly, Algorithm 30) while it is multiplied into the
 * row it belongs to, each row of w'_Approx is finished, hinted (UseHint, Algorithm 40) and encoded (w1Encode, Algorithm
 * 28) into the hash that gives c~' before the next row begins, and z and t1 are read from their media again for each
 * row. The work area (about 4.9 KB) comes from the crypto library's arena. Nothing here is secret: a public key, a
 * signature and a message; the time is not constant and need not be.
 */
#include <string.h>

#include "mbedtls/platform.h"

#include "urdos/pq.h"

#define Q 8380417u
#define D 13u
/* 256^-1 mod q, the last step of NTT^-1 (Algorithm 42 line 21). */
#define N_INVERSE 8347681u

typedef struct {
    uint8_t k;
    uint8_t l;
    uint8_t tau;
    uint16_t beta;
    uint8_t gamma1_bits;
    uint8_t gamma2_divisor;
    uint8_t omega;
    uint16_t lambda;
    uint32_t pk_len;
    uint32_t sig_len;
} params;

static bool params_of(uint8_t set, params *p)
{
#define X(name, value, k_, l_, eta_, tau_, beta_, g1_, g2_, omega_, lambda_, pk_, sig_) \
    if (set == (value)) {                                                               \
        p->k = (k_);                                                                    \
        p->l = (l_);                                                                    \
        p->tau = (tau_);                                                                \
        p->beta = (beta_);                                                              \
        p->gamma1_bits = (g1_);                                                         \
        p->gamma2_divisor = (g2_);                                                      \
        p->omega = (omega_);                                                            \
        p->lambda = (lambda_);                                                          \
        p->pk_len = (pk_);                                                              \
        p->sig_len = (sig_);                                                            \
        return true;                                                                    \
    }
    URDOS_MLDSA_SET_ROWS(X)
#undef X
    return false;
}

uint32_t urdos_mldsa_public_len(uint8_t set)
{
    params p;

    return params_of(set, &p) ? p.pk_len : 0u;
}

uint32_t urdos_mldsa_signature_len(uint8_t set)
{
    params p;

    return params_of(set, &p) ? p.sig_len : 0u;
}

/* zetas[k] = 1753^BitRev8(k) mod q (FIPS 204 Appendix B); tests/test_pq.c computes them again. */
static const uint32_t ZETAS[256] = {
    1u, 4808194u, 3765607u, 3761513u, 5178923u, 5496691u, 5234739u, 5178987u, 7778734u, 3542485u, 2682288u, 2129892u, 
    3764867u, 7375178u, 557458u, 7159240u, 5010068u, 4317364u, 2663378u, 6705802u, 4855975u, 7946292u, 676590u, 
    7044481u, 5152541u, 1714295u, 2453983u, 1460718u, 7737789u, 4795319u, 2815639u, 2283733u, 3602218u, 3182878u, 
    2740543u, 4793971u, 5269599u, 2101410u, 3704823u, 1159875u, 394148u, 928749u, 1095468u, 4874037u, 2071829u, 
    4361428u, 3241972u, 2156050u, 3415069u, 1759347u, 7562881u, 4805951u, 3756790u, 6444618u, 6663429u, 4430364u, 
    5483103u, 3192354u, 556856u, 3870317u, 2917338u, 1853806u, 3345963u, 1858416u, 3073009u, 1277625u, 5744944u, 
    3852015u, 4183372u, 5157610u, 5258977u, 8106357u, 2508980u, 2028118u, 1937570u, 4564692u, 2811291u, 5396636u, 
    7270901u, 4158088u, 1528066u, 482649u, 1148858u, 5418153u, 7814814u, 169688u, 2462444u, 5046034u, 4213992u, 
    4892034u, 1987814u, 5183169u, 1736313u, 235407u, 5130263u, 3258457u, 5801164u, 1787943u, 5989328u, 6125690u, 
    3482206u, 4197502u, 7080401u, 6018354u, 7062739u, 2461387u, 3035980u, 621164u, 3901472u, 7153756u, 2925816u, 
    3374250u, 1356448u, 5604662u, 2683270u, 5601629u, 4912752u, 2312838u, 7727142u, 7921254u, 348812u, 8052569u, 
    1011223u, 6026202u, 4561790u, 6458164u, 6143691u, 1744507u, 1753u, 6444997u, 5720892u, 6924527u, 2660408u, 
    6600190u, 8321269u, 2772600u, 1182243u, 87208u, 636927u, 4415111u, 4423672u, 6084020u, 5095502u, 4663471u, 
    8352605u, 822541u, 1009365u, 5926272u, 6400920u, 1596822u, 4423473u, 4620952u, 6695264u, 4969849u, 2678278u, 
    4611469u, 4829411u, 635956u, 8129971u, 5925040u, 4234153u, 6607829u, 2192938u, 6653329u, 2387513u, 4768667u, 
    8111961u, 5199961u, 3747250u, 2296099u, 1239911u, 4541938u, 3195676u, 2642980u, 1254190u, 8368000u, 2998219u, 
    141835u, 8291116u, 2513018u, 7025525u, 613238u, 7070156u, 6161950u, 7921677u, 6458423u, 4040196u, 4908348u, 
    2039144u, 6500539u, 7561656u, 6201452u, 6757063u, 2105286u, 6006015u, 6346610u, 586241u, 7200804u, 527981u, 
    5637006u, 6903432u, 1994046u, 2491325u, 6987258u, 507927u, 7192532u, 7655613u, 6545891u, 5346675u, 8041997u, 
    2647994u, 3009748u, 5767564u, 4148469u, 749577u, 4357667u, 3980599u, 2569011u, 6764887u, 1723229u, 1665318u, 
    2028038u, 1163598u, 5011144u, 3994671u, 8368538u, 7009900u, 3020393u, 3363542u, 214880u, 545376u, 7609976u, 
    3105558u, 7277073u, 508145u, 7826699u, 860144u, 3430436u, 140244u, 6866265u, 6195333u, 3123762u, 2358373u, 
    6187330u, 5365997u, 6663603u, 2926054u, 7987710u, 8077412u, 3531229u, 4405932u, 4606686u, 1900052u, 7598542u, 
    1054478u, 7648983u
};

static uint32_t mulq(uint32_t a, uint32_t b)
{
    return (uint32_t)(((uint64_t)a * b) % Q);
}

static uint32_t addq(uint32_t a, uint32_t b)
{
    uint32_t s = a + b;

    return (s >= Q) ? s - Q : s;
}

static uint32_t subq(uint32_t a, uint32_t b)
{
    return (a >= b) ? a - b : a + Q - b;
}

/* NTT (Algorithm 41). */
static void ntt(uint32_t w[256])
{
    unsigned m = 0u;
    unsigned len;
    unsigned start;
    unsigned j;

    for (len = 128u; len >= 1u; len /= 2u) {
        for (start = 0u; start < 256u; start += 2u * len) {
            uint32_t z = ZETAS[++m];

            for (j = start; j < start + len; j++) {
                uint32_t t = mulq(z, w[j + len]);

                w[j + len] = subq(w[j], t);
                w[j] = addq(w[j], t);
            }
        }
    }
}

/* NTT^-1 (Algorithm 42). */
static void intt(uint32_t w[256])
{
    unsigned m = 256u;
    unsigned len;
    unsigned start;
    unsigned j;

    for (len = 1u; len < 256u; len *= 2u) {
        for (start = 0u; start < 256u; start += 2u * len) {
            uint32_t z = Q - ZETAS[--m];

            for (j = start; j < start + len; j++) {
                uint32_t t = w[j];

                w[j] = addq(t, w[j + len]);
                w[j + len] = mulq(z, subq(t, w[j + len]));
            }
        }
    }
    for (j = 0u; j < 256u; j++) {
        w[j] = mulq(w[j], N_INVERSE);
    }
}

/* `n` bits (at most 24) from bit `at` of a little-endian bit string (BytesToBits, Algorithm 12). */
static uint32_t bits_at(const uint8_t *p, uint32_t at, unsigned n)
{
    uint32_t value = 0u;
    unsigned got = 0u;

    while (got < n) {
        unsigned bit = (at + got) % 8u;
        unsigned take = 8u - bit;

        if (take > n - got) {
            take = n - got;
        }
        value |= ((uint32_t)(p[(at + got) / 8u] >> bit) & ((1u << take) - 1u)) << got;
        got += take;
    }
    return value;
}

typedef struct {
    uint32_t acc[256];
    uint32_t poly[256];
    uint32_t chat[256];
    uint8_t packed[640]; /* a packed z_j (32 (1 + bitlen(gamma1 - 1)) octets), a row of t1 (320) or w1 */
    uint8_t hint[84];    /* omega + k octets, at most 80 + 4 */
    uint8_t rho[32];
    uint8_t mu[64];
    uint8_t ct[64];      /* c~, lambda / 4 octets */
    urdos_shake xof;
    urdos_shake w1;
} work;

/* HintBitUnpack's checks (Algorithm 21): false where it returns "bottom". */
static bool hint_valid(const uint8_t *y, unsigned omega, unsigned k)
{
    unsigned index = 0u;
    unsigned i;

    for (i = 0u; i < k; i++) {
        unsigned first = index;

        if (y[omega + i] < index || y[omega + i] > omega) {
            return false;
        }
        while (index < y[omega + i]) {
            if (index > first && y[index - 1u] >= y[index]) {
                return false;
            }
            index++;
        }
    }
    for (i = index; i < omega; i++) {
        if (y[i] != 0u) {
            return false;
        }
    }
    return true;
}

/* SampleInBall (Algorithm 29) into the NTT domain's input: 1 as 1, -1 as q - 1. */
static void sample_in_ball(work *w, const params *p)
{
    uint8_t s[8];
    uint64_t signs = 0u;
    unsigned i;

    memset(w->chat, 0, sizeof(w->chat));
    urdos_shake_init(&w->xof, (uint8_t)URDOS_SHAKE256_RATE);
    urdos_shake_absorb(&w->xof, w->ct, p->lambda / 4u);
    urdos_shake_finish(&w->xof, (uint8_t)URDOS_SHAKE_PAD);
    urdos_shake_squeeze(&w->xof, s, sizeof(s));
    for (i = 0u; i < 8u; i++) {
        signs |= (uint64_t)s[i] << (8u * i);
    }
    for (i = 256u - p->tau; i < 256u; i++) {
        uint8_t j;

        do {
            urdos_shake_squeeze(&w->xof, &j, 1u);
        } while (j > i);
        w->chat[i] = w->chat[j];
        w->chat[j] = (((signs >> (i + p->tau - 256u)) & 1u) != 0u) ? Q - 1u : 1u;
    }
}

/* UseHint (Algorithm 40) with Decompose (Algorithm 36): r1 of r, moved by one where the hint says so. */
static uint32_t use_hint(bool hint, uint32_t r, uint32_t gamma2)
{
    uint32_t m = (Q - 1u) / (2u * gamma2);
    int32_t r0 = (int32_t)(r % (2u * gamma2));
    uint32_t r1;

    if (r0 > (int32_t)gamma2) {
        r0 -= (int32_t)(2u * gamma2);
    }
    if ((int32_t)r - r0 == (int32_t)(Q - 1u)) {
        r1 = 0u;
        r0 -= 1;
    } else {
        r1 = (uint32_t)((int32_t)r - r0) / (2u * gamma2);
    }
    if (!hint) {
        return r1;
    }
    return (r0 > 0) ? (r1 + 1u) % m : (r1 + m - 1u) % m;
}

static urdos_pq_verdict verify(uint8_t set, urdos_pq_read *pk, void *pk_ctx, uint32_t pk_at, urdos_pq_read *sig, void *sig_ctx,
                               uint32_t sig_at, const uint8_t *head, size_t head_len, const uint8_t *msg, size_t msg_len)
{
    params p;
    work *w;
    urdos_pq_verdict verdict = URDOS_PQ_BAD;
    uint32_t gamma1;
    uint32_t gamma2;
    unsigned z_bits;
    unsigned z_octets;
    unsigned w1_bits;
    uint32_t hint_at;
    unsigned i;
    unsigned j;
    unsigned m;
    unsigned at;

    if (!params_of(set, &p)) {
        return URDOS_PQ_BAD;
    }
    w = (work *)mbedtls_calloc(1u, sizeof(work));
    if (w == NULL) {
        return URDOS_PQ_NO_MEMORY;
    }
    gamma1 = 1u << p.gamma1_bits;
    gamma2 = (Q - 1u) / p.gamma2_divisor;
    z_bits = p.gamma1_bits + 1u;
    z_octets = 32u * z_bits;
    w1_bits = (p.gamma2_divisor == 88u) ? 6u : 4u;
    hint_at = sig_at + p.lambda / 4u + (uint32_t)p.l * z_octets;
    /* sigDecode (Algorithm 27): c~ and the hint first; z is read again for each row. Line 2 and 3 of Algorithm 8. */
    if (!sig(sig_ctx, sig_at, w->ct, p.lambda / 4u) || !sig(sig_ctx, hint_at, w->hint, (size_t)p.omega + p.k)) {
        verdict = URDOS_PQ_READ;
        goto done;
    }
    if (!hint_valid(w->hint, p.omega, p.k)) {
        goto done;
    }
    /* Line 6: tr = H(pk, 64), the key read in pieces; line 7: mu = H(BytesToBits(tr) || M', 64). */
    urdos_shake_init(&w->xof, (uint8_t)URDOS_SHAKE256_RATE);
    for (at = 0u; at < p.pk_len; at += 64u) {
        unsigned n = (p.pk_len - at < 64u) ? p.pk_len - at : 64u;

        if (!pk(pk_ctx, pk_at + at, w->packed, n)) {
            verdict = URDOS_PQ_READ;
            goto done;
        }
        if (at == 0u) {
            memcpy(w->rho, w->packed, sizeof(w->rho));
        }
        urdos_shake_absorb(&w->xof, w->packed, n);
    }
    urdos_shake_finish(&w->xof, (uint8_t)URDOS_SHAKE_PAD);
    urdos_shake_squeeze(&w->xof, w->mu, 64u);
    urdos_shake_init(&w->xof, (uint8_t)URDOS_SHAKE256_RATE);
    urdos_shake_absorb(&w->xof, w->mu, 64u);
    urdos_shake_absorb(&w->xof, head, head_len);
    urdos_shake_absorb(&w->xof, msg, msg_len);
    urdos_shake_finish(&w->xof, (uint8_t)URDOS_SHAKE_PAD);
    urdos_shake_squeeze(&w->xof, w->mu, 64u);
    /* Line 8: c = SampleInBall(c~), and its NTT for line 9. */
    sample_in_ball(w, &p);
    ntt(w->chat);
    /* Line 10's c~' = H(mu || w1Encode(w'_1), lambda / 4), absorbed a row at a time. */
    urdos_shake_init(&w->w1, (uint8_t)URDOS_SHAKE256_RATE);
    urdos_shake_absorb(&w->w1, w->mu, 64u);
    for (i = 0u; i < p.k; i++) {
        unsigned hint_from = (i == 0u) ? 0u : w->hint[p.omega + i - 1u];
        unsigned hint_to = w->hint[p.omega + i];

        memset(w->acc, 0, sizeof(w->acc));
        for (j = 0u; j < p.l; j++) {
            uint8_t seed[2];

            if (!sig(sig_ctx, sig_at + p.lambda / 4u + j * z_octets, w->packed, z_octets)) {
                verdict = URDOS_PQ_READ;
                goto done;
            }
            /* BitUnpack(z_j, gamma1 - 1, gamma1) (Algorithm 19), and line 13's ||z||_inf < gamma1 - beta. */
            for (m = 0u; m < 256u; m++) {
                uint32_t v = bits_at(w->packed, m * z_bits, z_bits);
                int32_t c = (int32_t)gamma1 - (int32_t)v;

                if (c >= (int32_t)(gamma1 - p.beta) || -c >= (int32_t)(gamma1 - p.beta)) {
                    goto done;
                }
                w->poly[m] = (c < 0) ? (uint32_t)((int32_t)Q + c) : (uint32_t)c;
            }
            ntt(w->poly);
            /* A[i][j] = RejNTTPoly(rho || j || i) (ExpandA, Algorithm 32), multiplied in as it is drawn. */
            seed[0] = (uint8_t)j;
            seed[1] = (uint8_t)i;
            urdos_shake_init(&w->xof, (uint8_t)URDOS_SHAKE128_RATE);
            urdos_shake_absorb(&w->xof, w->rho, sizeof(w->rho));
            urdos_shake_absorb(&w->xof, seed, sizeof(seed));
            urdos_shake_finish(&w->xof, (uint8_t)URDOS_SHAKE_PAD);
            for (m = 0u; m < 256u;) {
                uint8_t b[3];
                uint32_t a;

                urdos_shake_squeeze(&w->xof, b, 3u);
                /* CoeffFromThreeBytes (Algorithm 14): the top bit of the third octet cleared. */
                a = ((uint32_t)(b[2] & 0x7Fu) << 16) | ((uint32_t)b[1] << 8) | b[0];
                if (a < Q) {
                    w->acc[m] = addq(w->acc[m], mulq(a, w->poly[m]));
                    m++;
                }
            }
        }
        /* Line 9: less NTT(c) o NTT(t1 * 2^d), t1's row i by SimpleBitUnpack (pkDecode, Algorithm 23). */
        if (!pk(pk_ctx, pk_at + 32u + 320u * i, w->packed, 320u)) {
            verdict = URDOS_PQ_READ;
            goto done;
        }
        for (m = 0u; m < 256u; m++) {
            w->poly[m] = bits_at(w->packed, m * 10u, 10u) << D;
        }
        ntt(w->poly);
        for (m = 0u; m < 256u; m++) {
            w->acc[m] = subq(w->acc[m], mulq(w->chat[m], w->poly[m]));
        }
        intt(w->acc);
        /* Line 10: w'_1 = UseHint(h, w'_Approx), the row's hint positions in increasing order (Algorithm 21). */
        memset(w->packed, 0, 32u * w1_bits);
        for (m = 0u; m < 256u; m++) {
            bool hinted = hint_from < hint_to && w->hint[hint_from] == m;
            uint32_t r1 = use_hint(hinted, w->acc[m], gamma2);
            unsigned b;

            if (hinted) {
                hint_from++;
            }
            /* w1Encode (Algorithm 28): SimpleBitPack(w1, (q - 1) / (2 gamma2) - 1). */
            for (b = 0u; b < w1_bits; b++) {
                w->packed[(m * w1_bits + b) / 8u] |= (uint8_t)(((r1 >> b) & 1u) << ((m * w1_bits + b) % 8u));
            }
        }
        urdos_shake_absorb(&w->w1, w->packed, 32u * w1_bits);
    }
    urdos_shake_finish(&w->w1, (uint8_t)URDOS_SHAKE_PAD);
    urdos_shake_squeeze(&w->w1, w->packed, p.lambda / 4u);
    /* Line 13: c~ = c~' (the norm of z was held on the first row). */
    verdict = (memcmp(w->packed, w->ct, p.lambda / 4u) == 0) ? URDOS_PQ_OK : URDOS_PQ_BAD;
done:
    mbedtls_free(w);
    return verdict;
}

urdos_pq_verdict urdos_mldsa_verify(uint8_t set, urdos_pq_read *pk, void *pk_ctx, uint32_t pk_at, urdos_pq_read *sig,
                                    void *sig_ctx, uint32_t sig_at, const uint8_t *ctx, size_t ctx_len, const uint8_t *msg,
                                    size_t msg_len)
{
    uint8_t head[2u + 255u];

    /* Algorithm 3 line 1: a context string of 255 octets at most; line 5: M' = IntegerToBytes(0, 1) || |ctx| || ctx || M. */
    if (ctx_len > 255u) {
        return URDOS_PQ_BAD;
    }
    head[0] = 0u;
    head[1] = (uint8_t)ctx_len;
    if (ctx_len != 0u) {
        memcpy(&head[2], ctx, ctx_len);
    }
    return verify(set, pk, pk_ctx, pk_at, sig, sig_ctx, sig_at, head, 2u + ctx_len, msg, msg_len);
}

urdos_pq_verdict urdos_mldsa_verify_internal(uint8_t set, urdos_pq_read *pk, void *pk_ctx, uint32_t pk_at, urdos_pq_read *sig,
                                             void *sig_ctx, uint32_t sig_at, const uint8_t *mp, size_t mp_len)
{
    return verify(set, pk, pk_ctx, pk_at, sig, sig_ctx, sig_at, NULL, 0u, mp, mp_len);
}
