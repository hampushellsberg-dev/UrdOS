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
 * UrdOS: Ed25519 verification, RFC 8032 clause 5.1 (Ed25519, dom2 empty, PH the identity), and RFC 8410's certificate
 * encodings. The field GF(2^255 - 19) is held in sixteen limbs of 16 bits, each in an int32_t, multiplied into int64_t
 * sums: the Cortex-M33 has a one-cycle 32 x 32 -> 64 multiply-accumulate. Everything here is public (a key, a message, a
 * signature), so the code branches on its data and needs neither blinding nor the arena.
 */
#include <string.h>

#include "mbedtls/asn1.h"
#include "mbedtls/sha512.h"

#include "urdos/ed25519.h"
#include "urdos/wipe.h"

typedef int32_t fe[16];

/* Clause 5.1, Table 1: d = -121665/121666, 2d, and sqrt(-1) = 2^((p - 1)/4) of clause 5.1.3 step 3; little-endian 16-bit limbs. */
static const fe D = { 0x78A3, 0x1359, 0x4DCA, 0x75EB, 0xD8AB, 0x4141, 0x0A4D, 0x0070,
                      0xE898, 0x7779, 0x4079, 0x8CC7, 0xFE73, 0x2B6F, 0x6CEE, 0x5203 };
static const fe D2 = { 0xF159, 0x26B2, 0x9B94, 0xEBD6, 0xB156, 0x8283, 0x149A, 0x00E0,
                       0xD130, 0xEEF3, 0x80F2, 0x198E, 0xFCE7, 0x56DF, 0xD9DC, 0x2406 };
static const fe SQRT_M1 = { 0xA0B0, 0x4A0E, 0x1B27, 0xC4EE, 0xE478, 0xAD2F, 0x1806, 0x2F43,
                            0xD7A7, 0x3DFB, 0x0099, 0x2B4D, 0xDF0B, 0x4FC1, 0x2480, 0x2B83 };
/* Table 1: B = (15112221...7762202, 46316835...1855960), y = 4/5. */
static const fe BX = { 0xD51A, 0x8F25, 0x2D60, 0xC956, 0xA7B2, 0x9525, 0xC760, 0x692C,
                       0xDC5C, 0xFDD6, 0xE231, 0xC0A4, 0x53FE, 0xCD6E, 0x36D3, 0x2169 };
static const fe BY = { 0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
                       0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666 };
/* Table 1: L = 2^252 + 27742317777372353535851937790883648493, little-endian. */
static const uint8_t L[32] = { 0xEDu, 0xD3u, 0xF5u, 0x5Cu, 0x1Au, 0x63u, 0x12u, 0x58u, 0xD6u, 0x9Cu, 0xF7u, 0xA2u, 0xDEu, 0xF9u, 0xDEu, 0x14u,
                               0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x10u };
/* The exponent (p - 5)/8 of clause 5.1.3 step 2, little-endian. */
static const uint8_t P_MINUS_5_OVER_8[32] = { 0xFDu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
                                              0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
                                              0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x0Fu };

/* The floor of v / 2^16, for v of either sign, without relying on how the compiler shifts a negative number. */
static int64_t high_of(int64_t v)
{
    return (v >= 0) ? (v / 65536) : -((-v + 65535) / 65536);
}

/* Limbs 0 to 15 brought to [0, 2^16), the carry out of the top limb folded back in as 38 (2^256 = 38 modulo p). */
static void carry(int64_t t[16])
{
    unsigned i;

    for (i = 0u; i < 16u; i++) {
        int64_t c = high_of(t[i]);

        t[i] -= c * 65536;
        if (i < 15u) {
            t[i + 1u] += c;
        } else {
            t[0] += 38 * c;
        }
    }
}

static void fe_set(fe out, const fe a)
{
    memcpy(out, a, sizeof(fe));
}

static void fe_zero(fe out, int32_t low)
{
    memset(out, 0, sizeof(fe));
    out[0] = low;
}

static void fe_add(fe out, const fe a, const fe b)
{
    unsigned i;

    for (i = 0u; i < 16u; i++) {
        out[i] = a[i] + b[i];
    }
}

static void fe_sub(fe out, const fe a, const fe b)
{
    unsigned i;

    for (i = 0u; i < 16u; i++) {
        out[i] = a[i] - b[i];
    }
}

/*
 * The product modulo p. Inputs are sums or differences of at most two carried elements (limbs below 2^18 in size), so
 * a product limb is below 2^36, a column of sixteen below 2^40, and the folded high half (times 38) below 2^46.
 */
static void fe_mul(fe out, const fe a, const fe b)
{
    int64_t t[31];
    unsigned i;
    unsigned j;

    memset(t, 0, sizeof(t));
    for (i = 0u; i < 16u; i++) {
        for (j = 0u; j < 16u; j++) {
            t[i + j] += (int64_t)a[i] * (int64_t)b[j];
        }
    }
    for (i = 0u; i < 15u; i++) {
        t[i] += 38 * t[i + 16u];
    }
    carry(t);
    carry(t);
    for (i = 0u; i < 16u; i++) {
        out[i] = (int32_t)t[i];
    }
}

static void fe_sq(fe out, const fe a)
{
    fe_mul(out, a, a);
}

/* a^e for an exponent of 255 bits or fewer, little-endian, by squaring and multiplying from bit 254 down. */
static void fe_pow(fe out, const fe a, const uint8_t e[32])
{
    fe r;
    int bit;

    fe_zero(r, 1);
    for (bit = 254; bit >= 0; bit--) {
        fe_sq(r, r);
        if ((((unsigned)e[bit / 8] >> (bit % 8)) & 1u) != 0u) {
            fe_mul(r, r, a);
        }
    }
    fe_set(out, r);
}

/* The canonical 32 octets of an element, in [0, p) (clause 5.1.2's encoding of GF(p)). */
static void fe_pack(uint8_t out[32], const fe a)
{
    int64_t t[16];
    int64_t m[16];
    unsigned i;
    unsigned pass;

    for (i = 0u; i < 16u; i++) {
        t[i] = a[i];
    }
    carry(t);
    carry(t);
    carry(t);
    /* Now 0 <= t < 2^256 < 3p: p subtracted where it fits, twice. */
    for (pass = 0u; pass < 2u; pass++) {
        int64_t borrow = 0;

        for (i = 0u; i < 16u; i++) {
            int64_t limb_of_p = (i == 0u) ? 0xFFED : (i == 15u) ? 0x7FFF : 0xFFFF;

            m[i] = t[i] - limb_of_p - borrow;
            borrow = (m[i] < 0) ? 1 : 0;
            m[i] += borrow * 65536;
        }
        if (borrow == 0) {
            memcpy(t, m, sizeof(t));
        }
    }
    for (i = 0u; i < 16u; i++) {
        out[2u * i] = (uint8_t)(t[i] & 0xFF);
        out[2u * i + 1u] = (uint8_t)((t[i] >> 8) & 0xFF);
    }
}

/* 255 bits of `in` as an element, bit 255 left out (the caller reads it as the sign of x). Not reduced: may be >= p. */
static void fe_unpack(fe out, const uint8_t in[32])
{
    unsigned i;

    for (i = 0u; i < 16u; i++) {
        out[i] = (int32_t)in[2u * i] | ((int32_t)in[2u * i + 1u] << 8);
    }
    out[15] &= 0x7FFF;
}

static bool fe_equal(const fe a, const fe b)
{
    uint8_t x[32];
    uint8_t y[32];

    fe_pack(x, a);
    fe_pack(y, b);
    return memcmp(x, y, sizeof(x)) == 0;
}

static bool fe_is_zero(const fe a)
{
    static const uint8_t zero[32];
    uint8_t x[32];

    fe_pack(x, a);
    return memcmp(x, zero, sizeof(x)) == 0;
}

/* A point in extended homogeneous coordinates (clause 5.1.4): x = X/Z, y = Y/Z, x y = T/Z. */
typedef struct {
    fe x;
    fe y;
    fe z;
    fe t;
} point;

/* Clause 5.1.4, the addition: complete, so it also doubles and takes the neutral point. */
static void point_add(point *out, const point *p, const point *q)
{
    fe a, b, c, d, e, f, g, h, s;

    fe_sub(s, p->y, p->x);
    fe_sub(h, q->y, q->x);
    fe_mul(a, s, h);
    fe_add(s, p->y, p->x);
    fe_add(h, q->y, q->x);
    fe_mul(b, s, h);
    fe_mul(s, p->t, q->t);
    fe_mul(c, s, D2);
    fe_mul(s, p->z, q->z);
    fe_add(d, s, s);
    fe_sub(e, b, a);
    fe_sub(f, d, c);
    fe_add(g, d, c);
    fe_add(h, b, a);
    fe_mul(out->x, e, f);
    fe_mul(out->y, g, h);
    fe_mul(out->t, e, h);
    fe_mul(out->z, f, g);
}

/* Clause 5.1.4, the doubling. */
static void point_double(point *out, const point *p)
{
    fe a, b, c, e, f, g, h, s;

    fe_sq(a, p->x);
    fe_sq(b, p->y);
    fe_sq(s, p->z);
    fe_add(c, s, s);
    fe_add(h, a, b);
    fe_add(s, p->x, p->y);
    fe_sq(e, s);
    fe_sub(e, h, e);
    fe_sub(g, a, b);
    fe_add(f, c, g);
    fe_mul(out->x, e, f);
    fe_mul(out->y, g, h);
    fe_mul(out->t, e, h);
    fe_mul(out->z, f, g);
}

static void point_neutral(point *out)
{
    fe_zero(out->x, 0);
    fe_zero(out->y, 1);
    fe_zero(out->z, 1);
    fe_zero(out->t, 0);
}

static void point_negate(point *p)
{
    fe zero;

    fe_zero(zero, 0);
    fe_sub(p->x, zero, p->x);
    fe_sub(p->t, zero, p->t);
}

/* Clause 5.1.3: the point of an encoding, or false. */
static bool point_decode(point *out, const uint8_t in[32])
{
    uint8_t canonical[32];
    unsigned sign = (unsigned)(in[31] >> 7);
    fe u, v, v3, x, check, one, neg_u;

    /* Step 1: y with bit 255 cleared; y >= p fails (its packing is not the octets it came from). */
    fe_unpack(out->y, in);
    fe_pack(canonical, out->y);
    if (memcmp(canonical, in, 31u) != 0 || canonical[31] != (uint8_t)(in[31] & 0x7Fu)) {
        return false;
    }
    /* Step 2: u = y^2 - 1, v = d y^2 + 1, x = u v^3 (u v^7)^((p - 5)/8). */
    fe_zero(one, 1);
    fe_sq(u, out->y);
    fe_mul(v, u, D);
    fe_sub(u, u, one);
    fe_add(v, v, one);
    fe_sq(v3, v);
    fe_mul(v3, v3, v);
    fe_sq(x, v3);
    fe_mul(x, x, v);
    fe_mul(x, x, u);
    fe_pow(x, x, P_MINUS_5_OVER_8);
    fe_mul(x, x, v3);
    fe_mul(x, x, u);
    /* Step 3: v x^2 = u, or = -u (x times sqrt(-1)), or no root. */
    fe_sq(check, x);
    fe_mul(check, check, v);
    fe_zero(neg_u, 0);
    fe_sub(neg_u, neg_u, u);
    if (!fe_equal(check, u)) {
        if (!fe_equal(check, neg_u)) {
            return false;
        }
        fe_mul(x, x, SQRT_M1);
    }
    /* Step 4: x = 0 with x_0 = 1 fails; otherwise the root of the sign x_0. */
    fe_pack(canonical, x);
    if (fe_is_zero(x) && sign == 1u) {
        return false;
    }
    if ((unsigned)(canonical[0] & 1u) != sign) {
        fe zero;

        fe_zero(zero, 0);
        fe_sub(x, zero, x);
    }
    fe_set(out->x, x);
    fe_zero(out->z, 1);
    fe_mul(out->t, out->x, out->y);
    return true;
}

/* Clause 5.1.7 step 1: S in 0 <= S < L, compared from the most significant octet. */
static bool below_l(const uint8_t s[32])
{
    int i;

    for (i = 31; i >= 0; i--) {
        if (s[i] != L[i]) {
            return s[i] < L[i];
        }
    }
    return false;
}

/*
 * k modulo L for a 64-octet little-endian k (clause 5.1.6 step 5 allows reducing k first; [8][k]A' = [8][k mod L]A'
 * since 8A' lies in the subgroup of order L). One bit at a time, r = 2r + bit and L subtracted where it fits: r < L <
 * 2^253 throughout, held in nine 32-bit words.
 */
static void reduce_l(const uint8_t k[64], uint8_t out[32])
{
    uint32_t r[9];
    uint32_t l[9];
    int bit;
    unsigned i;

    memset(r, 0, sizeof(r));
    memset(l, 0, sizeof(l));
    for (i = 0u; i < 32u; i++) {
        l[i / 4u] |= (uint32_t)L[i] << (8u * (i % 4u));
    }
    for (bit = 511; bit >= 0; bit--) {
        uint32_t in = ((uint32_t)k[bit / 8] >> (bit % 8)) & 1u;
        uint32_t m[9];
        uint64_t borrow = 0u;

        for (i = 9u; i > 0u; i--) {
            r[i - 1u] = (r[i - 1u] << 1) | ((i - 1u > 0u) ? (r[i - 2u] >> 31) : 0u);
        }
        r[0] |= in;
        for (i = 0u; i < 9u; i++) {
            uint64_t diff = (uint64_t)r[i] - (uint64_t)l[i] - borrow;

            m[i] = (uint32_t)diff;
            borrow = (diff >> 63) & 1u;
        }
        if (borrow == 0u) {
            memcpy(r, m, sizeof(r));
        }
    }
    for (i = 0u; i < 32u; i++) {
        out[i] = (uint8_t)(r[i / 4u] >> (8u * (i % 4u)));
    }
}

static unsigned bit_of(const uint8_t s[32], int bit)
{
    return ((unsigned)s[bit / 8] >> (bit % 8)) & 1u;
}

bool urdos_ed25519_verify(const uint8_t public_key[URDOS_ED25519_KEY_LEN], const uint8_t *message, size_t len,
                          const uint8_t signature[URDOS_ED25519_SIGNATURE_LEN])
{
    mbedtls_sha512_context sha;
    uint8_t digest[64];
    uint8_t k[32];
    point a;
    point r;
    point b;
    point b_minus_a;
    point acc;
    int bit;
    bool hashed;

    if (public_key == NULL || signature == NULL || (message == NULL && len != 0u)) {
        return false;
    }
    /* Step 1: R, S in [0, L), A'. */
    if (!point_decode(&r, signature) || !below_l(&signature[32]) || !point_decode(&a, public_key)) {
        return false;
    }
    /* Step 2: k = SHA512(R || A || M), dom2 empty and PH the identity for Ed25519 (clause 5.1). */
    mbedtls_sha512_init(&sha);
    hashed = mbedtls_sha512_starts(&sha, 0) == 0 && mbedtls_sha512_update(&sha, signature, 32u) == 0 &&
             mbedtls_sha512_update(&sha, public_key, URDOS_ED25519_KEY_LEN) == 0 &&
             (len == 0u || mbedtls_sha512_update(&sha, message, len) == 0) && mbedtls_sha512_finish(&sha, digest) == 0;
    mbedtls_sha512_free(&sha);
    if (!hashed) {
        return false;
    }
    reduce_l(digest, k);
    /*
     * Step 3, the cofactored form: [8]([S]B - [k]A' - R) is the neutral point. [S]B + [k](-A') by one ladder of
     * doublings over the 253 bits of the two scalars (both below L < 2^253), adding B, -A' or B - A' at each bit.
     */
    fe_set(b.x, BX);
    fe_set(b.y, BY);
    fe_zero(b.z, 1);
    fe_mul(b.t, BX, BY);
    point_negate(&a);
    point_add(&b_minus_a, &b, &a);
    point_neutral(&acc);
    for (bit = 252; bit >= 0; bit--) {
        unsigned s_bit = bit_of(&signature[32], bit);
        unsigned k_bit = bit_of(k, bit);

        point_double(&acc, &acc);
        if (s_bit != 0u && k_bit != 0u) {
            point_add(&acc, &acc, &b_minus_a);
        } else if (s_bit != 0u) {
            point_add(&acc, &acc, &b);
        } else if (k_bit != 0u) {
            point_add(&acc, &acc, &a);
        }
    }
    point_negate(&r);
    point_add(&acc, &acc, &r);
    point_double(&acc, &acc);
    point_double(&acc, &acc);
    point_double(&acc, &acc);
    /* The neutral point is (0, Z, Z, 0): X = 0 and Y = Z. */
    return fe_is_zero(acc.x) && fe_equal(acc.y, acc.z);
}

/* ---- RFC 8410: the certificate ---- */

/* RFC 8410 clause 3: id-Ed25519 { 1 3 101 112 }. */
static const uint8_t ID_ED25519[3] = { 0x2Bu, 0x65u, 0x70u };
/* RFC 5280 clause 4.2.1.3 id-ce-keyUsage { 2 5 29 15 }, clause 4.2.1.9 id-ce-basicConstraints { 2 5 29 19 }. */
static const uint8_t ID_KEY_USAGE[3] = { 0x55u, 0x1Du, 0x0Fu };
static const uint8_t ID_BASIC_CONSTRAINTS[3] = { 0x55u, 0x1Du, 0x13u };

#define SEQUENCE (MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)

/*
 * An AlgorithmIdentifier: 1 when it is id-Ed25519 without parameters, 0 for another algorithm, -1 for id-Ed25519 with
 * parameters (clause 3: "For all of the OIDs, the parameters MUST be absent"), -2 when it is not an AlgorithmIdentifier.
 */
static int algorithm(unsigned char **p, const unsigned char *end)
{
    size_t len;
    size_t oid_len;
    const unsigned char *next;
    bool ed25519;

    if (mbedtls_asn1_get_tag(p, end, &len, SEQUENCE) != 0) {
        return -2;
    }
    next = *p + len;
    if (mbedtls_asn1_get_tag(p, next, &oid_len, MBEDTLS_ASN1_OID) != 0) {
        return -2;
    }
    ed25519 = oid_len == sizeof(ID_ED25519) && memcmp(*p, ID_ED25519, sizeof(ID_ED25519)) == 0;
    *p += oid_len;
    if (*p != next) {
        /* Parameters follow: refused for id-Ed25519, the business of another algorithm's reader otherwise. */
        *p = (unsigned char *)(uintptr_t)next;
        return ed25519 ? -1 : 0;
    }
    return ed25519 ? 1 : 0;
}

/* Skips one element of any tag. */
static bool skip(unsigned char **p, const unsigned char *end)
{
    size_t len;

    if (end - *p < 2) {
        return false;
    }
    (*p)++;
    if (mbedtls_asn1_get_len(p, end, &len) != 0) {
        return false;
    }
    *p += len;
    return true;
}

/* The keyUsage and basicConstraints of the extensions [3], the rest skipped. */
static bool extensions(unsigned char *p, const unsigned char *end, urdos_ed25519_certificate *out)
{
    size_t len;

    if (mbedtls_asn1_get_tag(&p, end, &len, SEQUENCE) != 0 || p + len != end) {
        return false;
    }
    while (p < end) {
        const unsigned char *next;
        size_t oid_len;
        const unsigned char *oid;
        size_t value_len;
        int critical = 0;

        if (mbedtls_asn1_get_tag(&p, end, &len, SEQUENCE) != 0) {
            return false;
        }
        next = p + len;
        if (mbedtls_asn1_get_tag(&p, next, &oid_len, MBEDTLS_ASN1_OID) != 0) {
            return false;
        }
        oid = p;
        p += oid_len;
        (void)mbedtls_asn1_get_bool(&p, next, &critical);
        if (mbedtls_asn1_get_tag(&p, next, &value_len, MBEDTLS_ASN1_OCTET_STRING) != 0 || p + value_len != next) {
            return false;
        }
        if (oid_len == 3u && memcmp(oid, ID_KEY_USAGE, 3u) == 0) {
            mbedtls_asn1_bitstring bits;
            size_t i;

            if (mbedtls_asn1_get_bitstring(&p, next, &bits) != 0 || bits.len > 2u) {
                return false;
            }
            out->key_usage_present = true;
            out->key_usage = 0u;
            for (i = 0u; i < bits.len * 8u; i++) {
                if ((((unsigned)bits.p[i / 8u] >> (7u - i % 8u)) & 1u) != 0u) {
                    out->key_usage = (uint16_t)(out->key_usage | (1u << i));
                }
            }
        } else if (oid_len == 3u && memcmp(oid, ID_BASIC_CONSTRAINTS, 3u) == 0) {
            size_t seq_len;
            int ca = 0;

            if (mbedtls_asn1_get_tag(&p, next, &seq_len, SEQUENCE) != 0) {
                return false;
            }
            if (seq_len > 0u && mbedtls_asn1_get_bool(&p, next, &ca) == 0) {
                out->ca = ca != 0;
            }
        }
        p = (unsigned char *)(uintptr_t)next;
    }
    return true;
}

urdos_ed25519_cert_result urdos_ed25519_certificate_read(const uint8_t *der, size_t len, urdos_ed25519_certificate *out)
{
    unsigned char *p = (unsigned char *)(uintptr_t)der;
    const unsigned char *end;
    const unsigned char *tbs_end;
    size_t item;
    int tbs_alg;
    int key_alg;
    int sig_alg;
    mbedtls_asn1_bitstring bits;

    memset(out, 0, sizeof(*out));
    if (der == NULL || len == 0u) {
        return URDOS_ED25519_CERT_MALFORMED;
    }
    end = der + len;
    /* RFC 5280 clause 4.1: Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }, nothing after it. */
    if (mbedtls_asn1_get_tag(&p, end, &item, SEQUENCE) != 0 || p + item != end) {
        return URDOS_ED25519_CERT_MALFORMED;
    }
    out->tbs = p;
    if (mbedtls_asn1_get_tag(&p, end, &item, SEQUENCE) != 0) {
        return URDOS_ED25519_CERT_MALFORMED;
    }
    tbs_end = p + item;
    out->tbs_len = (size_t)(tbs_end - out->tbs);
    /* version [0] EXPLICIT (optional), serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo. */
    if (p < tbs_end && *p == (MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED | 0u) && !skip(&p, tbs_end)) {
        return URDOS_ED25519_CERT_MALFORMED;
    }
    if (!skip(&p, tbs_end)) {
        return URDOS_ED25519_CERT_MALFORMED;
    }
    tbs_alg = algorithm(&p, tbs_end);
    if (tbs_alg == -2 || !skip(&p, tbs_end) || !skip(&p, tbs_end) || !skip(&p, tbs_end)) {
        return URDOS_ED25519_CERT_MALFORMED;
    }
    /* RFC 8410 clause 4: SubjectPublicKeyInfo ::= SEQUENCE { algorithm, subjectPublicKey BIT STRING }. */
    if (mbedtls_asn1_get_tag(&p, tbs_end, &item, SEQUENCE) != 0) {
        return URDOS_ED25519_CERT_MALFORMED;
    }
    {
        const unsigned char *spki_end = p + item;

        key_alg = algorithm(&p, spki_end);
        if (key_alg == -2 || mbedtls_asn1_get_bitstring(&p, spki_end, &bits) != 0 || p != spki_end) {
            return URDOS_ED25519_CERT_MALFORMED;
        }
        if (key_alg == -1) {
            return URDOS_ED25519_CERT_PARAMETERS;
        }
        if (key_alg == 1) {
            /* "always encode the public key as an exact multiple of 8 bits": 32 octets for Ed25519 (RFC 8032 clause 5.1.5). */
            if (bits.unused_bits != 0u || bits.len != URDOS_ED25519_KEY_LEN) {
                return URDOS_ED25519_CERT_KEY_LENGTH;
            }
            out->key_ed25519 = true;
            memcpy(out->key, bits.p, URDOS_ED25519_KEY_LEN);
        }
    }
    /* issuerUniqueID [1], subjectUniqueID [2], extensions [3]. */
    while (p < tbs_end) {
        unsigned char tag = *p;

        if (tag == (MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED | 3u)) {
            size_t ext_len;

            p++;
            if (mbedtls_asn1_get_len(&p, tbs_end, &ext_len) != 0 || !extensions(p, p + ext_len, out)) {
                return URDOS_ED25519_CERT_MALFORMED;
            }
            p += ext_len;
        } else if (!skip(&p, tbs_end)) {
            return URDOS_ED25519_CERT_MALFORMED;
        }
    }
    if (p != tbs_end) {
        return URDOS_ED25519_CERT_MALFORMED;
    }
    /* RFC 8410 clause 6: signatureAlgorithm, and signatureValue holding ENC(R) || ENC(S) "without adding any additional ASN.1 wrapping". */
    sig_alg = algorithm(&p, end);
    if (sig_alg == -2 || mbedtls_asn1_get_bitstring(&p, end, &bits) != 0 || p != end) {
        return URDOS_ED25519_CERT_MALFORMED;
    }
    if (sig_alg == -1 || tbs_alg == -1) {
        return URDOS_ED25519_CERT_PARAMETERS;
    }
    /* RFC 5280 clause 4.1.1.2: signatureAlgorithm "MUST contain the same algorithm identifier as the signature field". */
    if ((sig_alg == 1) != (tbs_alg == 1)) {
        return URDOS_ED25519_CERT_SIGNATURE_FORM;
    }
    if (sig_alg == 1) {
        if (bits.unused_bits != 0u || bits.len != URDOS_ED25519_SIGNATURE_LEN) {
            return URDOS_ED25519_CERT_SIGNATURE_FORM;
        }
        out->signed_ed25519 = true;
        memcpy(out->signature, bits.p, URDOS_ED25519_SIGNATURE_LEN);
    }
    /*
     * RFC 8410 clause 5: an Ed25519 key with keyUsage present has, in an end-entity certificate, nonRepudiation or
     * digitalSignature; in a CA's, one or more of those two, keyCertSign and cRLSign.
     */
    if (out->key_ed25519 && out->key_usage_present) {
        uint16_t asked = (uint16_t)(URDOS_KU_DIGITAL_SIGNATURE | URDOS_KU_NON_REPUDIATION |
                                    (out->ca ? (URDOS_KU_KEY_CERT_SIGN | URDOS_KU_CRL_SIGN) : 0u));

        if ((out->key_usage & asked) == 0u) {
            return URDOS_ED25519_CERT_KEY_USAGE;
        }
    }
    return URDOS_ED25519_CERT_OK;
}

bool urdos_ed25519_certificate_signed_by(const urdos_ed25519_certificate *certificate, const uint8_t issuer_key[URDOS_ED25519_KEY_LEN])
{
    return certificate->signed_ed25519 && urdos_ed25519_verify(issuer_key, certificate->tbs, certificate->tbs_len, certificate->signature);
}
