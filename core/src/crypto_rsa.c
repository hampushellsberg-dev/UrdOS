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
 * UrdOS: the asymmetric keys of the security domains (urdos/crypto.h): RSA keys checked and RSA
 * signatures verified (GPCS v2.4 B.3), ECC keys checked on the curves of Table B-2 the pinned crypto
 * library has (vendor/README.md). Every number is read big-endian as the commands bring it; nothing here
 * keeps a key, and what it held of a private key is freed by the library, which zeroes what it frees.
 */
#include <string.h>

#include "mbedtls/bignum.h"
#include "mbedtls/ecp.h"
#include "mbedtls/md.h"
#include "mbedtls/oid.h"
#include "mbedtls/rsa.h"

#include "urdos/crypto.h"

/* The library returns this when its arena has no room: the check was not made. */
static urdos_key_check out_of_memory(int ret)
{
    return (ret == MBEDTLS_ERR_MPI_ALLOC_FAILED || ret == MBEDTLS_ERR_ECP_ALLOC_FAILED) ? URDOS_KEY_NOT_CHECKED : URDOS_KEY_NOT_ONE;
}

/*
 * A modulus the card takes: whole octets of 1024 to 2048 bits (CIC v2.1 Table 4-2), its first octet not zero
 * ("Fixed length related to the length of the modulus", GPCS v2.4 clause 11.11.4.2.1, makes the length the key's).
 */
static bool modulus_length(const uint8_t *n, size_t n_len)
{
    return n != NULL && n_len >= URDOS_RSA_MODULUS_MIN && n_len <= URDOS_RSA_MODULUS_MAX && n[0] != 0u;
}

urdos_key_check urdos_rsa_public_check(const uint8_t *n, size_t n_len, const uint8_t *e, size_t e_len)
{
    mbedtls_rsa_context rsa;
    int ret;

    /* The exponent "using the shortest byte representation" (clause 11.11.4.2.1): no leading zero octet. */
    if (!modulus_length(n, n_len) || e == NULL || e_len == 0u || e_len > URDOS_RSA_EXPONENT_MAX || e[0] == 0u) {
        return URDOS_KEY_NOT_ONE;
    }
    mbedtls_rsa_init(&rsa);
    ret = mbedtls_rsa_import_raw(&rsa, n, n_len, NULL, 0u, NULL, 0u, NULL, 0u, e, e_len);
    if (ret == 0) {
        ret = mbedtls_rsa_complete(&rsa);
    }
    /* An odd exponent of two bits or more, below the modulus. */
    if (ret == 0) {
        ret = mbedtls_rsa_check_pubkey(&rsa);
    }
    mbedtls_rsa_free(&rsa);
    return (ret == 0) ? URDOS_KEY_USABLE : out_of_memory(ret);
}

urdos_key_check urdos_rsa_private_check(const uint8_t *n, size_t n_len, const uint8_t *d, size_t d_len)
{
    mbedtls_mpi mn;
    mbedtls_mpi md;
    int ret;
    bool ok = false;

    if (!modulus_length(n, n_len) || (n[n_len - 1u] & 1u) == 0u || d == NULL || d_len != n_len) {
        return URDOS_KEY_NOT_ONE;
    }
    mbedtls_mpi_init(&mn);
    mbedtls_mpi_init(&md);
    ret = mbedtls_mpi_read_binary(&mn, n, n_len);
    if (ret == 0) {
        ret = mbedtls_mpi_read_binary(&md, d, d_len);
    }
    if (ret == 0) {
        ok = mbedtls_mpi_cmp_int(&md, 1) > 0 && mbedtls_mpi_cmp_mpi(&md, &mn) < 0;
    }
    mbedtls_mpi_free(&md);
    mbedtls_mpi_free(&mn);
    if (ret != 0) {
        return out_of_memory(ret);
    }
    return ok ? URDOS_KEY_USABLE : URDOS_KEY_NOT_ONE;
}

static int crt_exponent(const mbedtls_mpi *p, const mbedtls_mpi *q, const mbedtls_mpi *dp, const mbedtls_mpi *dq, mbedtls_mpi *e);

/*
 * The CRT key's checks with the public exponent its components determine left in `e` (initialised by the caller), so that
 * crt_context makes the library's context of it without finding it again.
 */
static urdos_key_check crt_whole(const uint8_t *p, const uint8_t *q, const uint8_t *pq, const uint8_t *dp, const uint8_t *dq, size_t half,
                                 mbedtls_mpi *e)
{
    mbedtls_mpi v[5];
    mbedtls_mpi t;
    const uint8_t *in[5] = { p, q, pq, dp, dq };
    size_t i;
    int ret = 0;
    bool ok = false;

    if (p == NULL || q == NULL || pq == NULL || dp == NULL || dq == NULL || half < URDOS_RSA_MODULUS_MIN / 2u ||
        half > URDOS_RSA_MODULUS_MAX / 2u || (p[half - 1u] & 1u) == 0u || (q[half - 1u] & 1u) == 0u) {
        return URDOS_KEY_NOT_ONE;
    }
    for (i = 0u; i < 5u; i++) {
        mbedtls_mpi_init(&v[i]);
    }
    mbedtls_mpi_init(&t);
    for (i = 0u; ret == 0 && i < 5u; i++) {
        ret = mbedtls_mpi_read_binary(&v[i], in[i], half);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_mul_mpi(&t, &v[0], &v[1]);
    }
    /* p q of the modulus' length: twice the components' octets, its first octet not zero. */
    if (ret == 0 && mbedtls_mpi_size(&t) == 2u * half) {
        ok = true;
        /* q^-1 mod p: 0 < pq < p and pq q = 1 mod p. */
        ok = ok && mbedtls_mpi_cmp_int(&v[2], 0) > 0 && mbedtls_mpi_cmp_mpi(&v[2], &v[0]) < 0;
        if (ok) {
            ret = mbedtls_mpi_mul_mpi(&t, &v[2], &v[1]);
            if (ret == 0) {
                ret = mbedtls_mpi_mod_mpi(&t, &t, &v[0]);
            }
            ok = ret == 0 && mbedtls_mpi_cmp_int(&t, 1) == 0;
        }
        /* 0 < d mod (p - 1) < p - 1, 0 < d mod (q - 1) < q - 1. */
        if (ok) {
            ret = mbedtls_mpi_sub_int(&t, &v[0], 1);
            ok = ret == 0 && mbedtls_mpi_cmp_int(&v[3], 0) > 0 && mbedtls_mpi_cmp_mpi(&v[3], &t) < 0;
        }
        if (ok) {
            ret = mbedtls_mpi_sub_int(&t, &v[1], 1);
            ok = ret == 0 && mbedtls_mpi_cmp_int(&v[4], 0) > 0 && mbedtls_mpi_cmp_mpi(&v[4], &t) < 0;
        }
        /*
         * The components held to each other. d mod (p - 1) and d mod (q - 1) each invertible and
         * their inverses one exponent e (crt_exponent: no inverse, or two that disagree modulo gcd(p - 1, q - 1), is no
         * key); e odd of two bits or more, as the library's own check of a public key has it, and below 2^256 (FIPS 186-5
         * Appendix A.1.1, criterion 1(b): "216 < e < 2256", read 2^16 < e < 2^256; its lower bound is not held, the
         * card's public keys take e = 3 too, urdos_rsa_public_check). A component changed inside its range (one bit of
         * d mod (q - 1) flipped) mostly still makes a whole key, of another exponent about as long as the modulus: a
         * signature under it is right modulo p and wrong modulo q for the real exponent, and gcd(s^e - m, n) gives p away.
         * The exponent's length is what refuses it, here, for every key store and every private operation alike.
         */
        if (ok) {
            ret = crt_exponent(&v[0], &v[1], &v[3], &v[4], e);
            ok = ret == 0 && mbedtls_mpi_bitlen(e) >= 2u && mbedtls_mpi_size(e) <= URDOS_RSA_EXPONENT_MAX;
        }
    }
    for (i = 0u; i < 5u; i++) {
        mbedtls_mpi_free(&v[i]);
    }
    mbedtls_mpi_free(&t);
    if (ret != 0) {
        return out_of_memory(ret);
    }
    return ok ? URDOS_KEY_USABLE : URDOS_KEY_NOT_ONE;
}

urdos_key_check urdos_rsa_crt_check(const uint8_t *p, const uint8_t *q, const uint8_t *pq, const uint8_t *dp, const uint8_t *dq,
                                    size_t half)
{
    mbedtls_mpi e;
    urdos_key_check check;

    mbedtls_mpi_init(&e);
    check = crt_whole(p, q, pq, dp, dq, half, &e);
    mbedtls_mpi_free(&e);
    return check;
}

/*
 * RSASSA-PKCS1-v1_5's DigestInfo of SHA-1: SEQUENCE { SEQUENCE { the library's OID of SHA-1, NULL }, OCTET STRING the
 * hash }, given whole as the "hash" of no algorithm, since the library's message digests are built without SHA-1 outside
 * this one (core/crypto/urdos_mbedtls_config.h).
 */
static const uint8_t SHA1_OID[] = MBEDTLS_OID_DIGEST_ALG_SHA1;
#define DIGEST_INFO_SHA1_LEN (2u + 2u + 2u + sizeof(SHA1_OID) - 1u + 2u + 2u + URDOS_SHA1_LEN)

static void digest_info_sha1(const uint8_t hash[URDOS_SHA1_LEN], uint8_t info[DIGEST_INFO_SHA1_LEN])
{
    size_t at = 0u;

    info[at++] = 0x30u;
    info[at++] = (uint8_t)(DIGEST_INFO_SHA1_LEN - 2u);
    info[at++] = 0x30u;
    info[at++] = (uint8_t)(2u + sizeof(SHA1_OID) - 1u + 2u);
    info[at++] = 0x06u;
    info[at++] = (uint8_t)(sizeof(SHA1_OID) - 1u);
    memcpy(&info[at], SHA1_OID, sizeof(SHA1_OID) - 1u);
    at += sizeof(SHA1_OID) - 1u;
    info[at++] = 0x05u;
    info[at++] = 0x00u;
    info[at++] = 0x04u;
    info[at++] = (uint8_t)URDOS_SHA1_LEN;
    memcpy(&info[at], hash, URDOS_SHA1_LEN);
}

bool urdos_rsa_verify(const uint8_t *n, size_t n_len, const uint8_t *e, size_t e_len, urdos_rsa_scheme scheme, const uint8_t *hash,
                      size_t hash_len, const uint8_t *signature, size_t signature_len)
{
    mbedtls_rsa_context rsa;
    int ret;

    if (urdos_rsa_public_check(n, n_len, e, e_len) != URDOS_KEY_USABLE || hash == NULL || signature == NULL || signature_len != n_len) {
        return false;
    }
    /* B.3.1: "The schemes defined in this section shall be used with RSA keys of 1024 bits"; B.3.2 for longer ones. */
    if (scheme == URDOS_RSA_SCHEME_1 ? (n_len != 128u || hash_len != URDOS_SHA1_LEN)
                                     : (scheme != URDOS_RSA_SCHEME_2 || n_len <= 128u || hash_len != URDOS_SHA256_LEN)) {
        return false;
    }
    mbedtls_rsa_init(&rsa);
    ret = mbedtls_rsa_import_raw(&rsa, n, n_len, NULL, 0u, NULL, 0u, NULL, 0u, e, e_len);
    if (ret == 0) {
        ret = mbedtls_rsa_complete(&rsa);
    }
    if (ret == 0 && scheme == URDOS_RSA_SCHEME_1) {
        /* B.3.1.1: the DigestInfo of SHA-1 (digest_info_sha1). */
        uint8_t info[DIGEST_INFO_SHA1_LEN];

        digest_info_sha1(hash, info);
        ret = mbedtls_rsa_rsassa_pkcs1_v15_verify(&rsa, MBEDTLS_MD_NONE, (unsigned int)sizeof(info), info, signature);
    } else if (ret == 0) {
        /* B.3.2.1: MGF1 with the same hash, "PKCS#1 default salt length shall be the octet length of the hash value". */
        ret = mbedtls_rsa_rsassa_pss_verify_ext(&rsa, MBEDTLS_MD_SHA256, (unsigned int)hash_len, hash, MBEDTLS_MD_SHA256,
                                                (int)URDOS_SHA256_LEN, signature);
    }
    mbedtls_rsa_free(&rsa);
    return ret == 0;
}

/* ---- the private-key operations (N7) ---- */

typedef struct {
    urdos_bytes_source *source;
    void *context;
} random_bytes;

static int random_of(void *context, unsigned char *out, size_t len)
{
    const random_bytes *r = (const random_bytes *)context;

    return (r->source != NULL && r->source(r->context, out, len)) ? 0 : MBEDTLS_ERR_RSA_RNG_FAILED;
}

/*
 * The public exponent of a CRT key: e = dp^-1 mod (p - 1) and e = dq^-1 mod (q - 1), joined modulo lcm(p - 1, q - 1)
 * (with g = gcd(p - 1, q - 1): e = ep + (p - 1) k, k = ((eq - ep) / g) ((p - 1) / g)^-1 mod ((q - 1) / g)).
 */
static int crt_exponent(const mbedtls_mpi *p, const mbedtls_mpi *q, const mbedtls_mpi *dp, const mbedtls_mpi *dq, mbedtls_mpi *e)
{
    mbedtls_mpi m1, m2, ep, eq, g, t, m1g, m2g, inv, k;
    int ret;

    mbedtls_mpi_init(&m1);
    mbedtls_mpi_init(&m2);
    mbedtls_mpi_init(&ep);
    mbedtls_mpi_init(&eq);
    mbedtls_mpi_init(&g);
    mbedtls_mpi_init(&t);
    mbedtls_mpi_init(&m1g);
    mbedtls_mpi_init(&m2g);
    mbedtls_mpi_init(&inv);
    mbedtls_mpi_init(&k);
    ret = mbedtls_mpi_sub_int(&m1, p, 1);
    if (ret == 0) {
        ret = mbedtls_mpi_sub_int(&m2, q, 1);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_inv_mod(&ep, dp, &m1);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_inv_mod(&eq, dq, &m2);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_gcd(&g, &m1, &m2);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_sub_mpi(&t, &eq, &ep);
    }
    /* The two congruences agree modulo g, or the components are no key's. */
    if (ret == 0) {
        ret = mbedtls_mpi_mod_mpi(&k, &t, &g);
    }
    if (ret == 0 && mbedtls_mpi_cmp_int(&k, 0) != 0) {
        ret = MBEDTLS_ERR_RSA_KEY_CHECK_FAILED;
    }
    if (ret == 0) {
        ret = mbedtls_mpi_div_mpi(&t, NULL, &t, &g);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_div_mpi(&m1g, NULL, &m1, &g);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_div_mpi(&m2g, NULL, &m2, &g);
    }
    if (ret == 0 && mbedtls_mpi_cmp_int(&m2g, 1) == 0) {
        ret = mbedtls_mpi_lset(&k, 0);
    } else if (ret == 0) {
        ret = mbedtls_mpi_inv_mod(&inv, &m1g, &m2g);
        if (ret == 0) {
            ret = mbedtls_mpi_mul_mpi(&k, &t, &inv);
        }
        if (ret == 0) {
            ret = mbedtls_mpi_mod_mpi(&k, &k, &m2g);
        }
    }
    if (ret == 0) {
        ret = mbedtls_mpi_mul_mpi(e, &m1, &k);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_add_mpi(e, e, &ep);
    }
    mbedtls_mpi_free(&m1);
    mbedtls_mpi_free(&m2);
    mbedtls_mpi_free(&ep);
    mbedtls_mpi_free(&eq);
    mbedtls_mpi_free(&g);
    mbedtls_mpi_free(&t);
    mbedtls_mpi_free(&m1g);
    mbedtls_mpi_free(&m2g);
    mbedtls_mpi_free(&inv);
    mbedtls_mpi_free(&k);
    return ret;
}

/*
 * A context of the library made of a CRT key: n, d and the CRT values completed from p, q and e, then held to the given ones.
 * The key whole first (crt_whole, the exponent's length among it), so that no private operation runs with a key a
 * key store would refuse.
 */
static int crt_context(mbedtls_rsa_context *rsa, const urdos_rsa_crt_key *key)
{
    mbedtls_mpi v[5];
    mbedtls_mpi e;
    mbedtls_mpi dp;
    mbedtls_mpi dq;
    mbedtls_mpi qp;
    const uint8_t *in[5];
    size_t i;
    int ret = 0;

    if (key == NULL) {
        return MBEDTLS_ERR_RSA_KEY_CHECK_FAILED;
    }
    in[0] = key->p;
    in[1] = key->q;
    in[2] = key->pq;
    in[3] = key->dp;
    in[4] = key->dq;
    for (i = 0u; i < 5u; i++) {
        mbedtls_mpi_init(&v[i]);
    }
    mbedtls_mpi_init(&e);
    mbedtls_mpi_init(&dp);
    mbedtls_mpi_init(&dq);
    mbedtls_mpi_init(&qp);
    if (crt_whole(key->p, key->q, key->pq, key->dp, key->dq, key->half, &e) != URDOS_KEY_USABLE) {
        ret = MBEDTLS_ERR_RSA_KEY_CHECK_FAILED;
    }
    for (i = 0u; ret == 0 && i < 5u; i++) {
        ret = mbedtls_mpi_read_binary(&v[i], in[i], key->half);
    }
    if (ret == 0) {
        ret = mbedtls_rsa_import(rsa, NULL, &v[0], &v[1], NULL, &e);
    }
    if (ret == 0) {
        ret = mbedtls_rsa_complete(rsa);
    }
    if (ret == 0) {
        ret = mbedtls_rsa_check_privkey(rsa);
    }
    if (ret == 0) {
        ret = mbedtls_rsa_export_crt(rsa, &dp, &dq, &qp);
    }
    if (ret == 0 && (mbedtls_mpi_cmp_mpi(&dp, &v[3]) != 0 || mbedtls_mpi_cmp_mpi(&dq, &v[4]) != 0 || mbedtls_mpi_cmp_mpi(&qp, &v[2]) != 0)) {
        ret = MBEDTLS_ERR_RSA_KEY_CHECK_FAILED;
    }
    for (i = 0u; i < 5u; i++) {
        mbedtls_mpi_free(&v[i]);
    }
    mbedtls_mpi_free(&e);
    mbedtls_mpi_free(&dp);
    mbedtls_mpi_free(&dq);
    mbedtls_mpi_free(&qp);
    return ret;
}

/* B.3.1 for keys of 1024 bits, B.3.2 for longer ones: the padding the scheme asks, or false. */
static bool scheme_padding(mbedtls_rsa_context *rsa, urdos_rsa_scheme scheme, size_t n_len)
{
    if (scheme == URDOS_RSA_SCHEME_1 && n_len == 128u) {
        return mbedtls_rsa_set_padding(rsa, MBEDTLS_RSA_PKCS_V15, MBEDTLS_MD_NONE) == 0;
    }
    if (scheme == URDOS_RSA_SCHEME_2 && n_len > 128u) {
        return mbedtls_rsa_set_padding(rsa, MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA256) == 0;
    }
    return false;
}

bool urdos_rsa_decrypt(urdos_rsa_scheme scheme, const urdos_rsa_crt_key *key, urdos_bytes_source *random, void *random_context,
                       const uint8_t *in, size_t in_len, uint8_t *out, size_t out_max, size_t *out_len)
{
    random_bytes r = { random, random_context };
    mbedtls_rsa_context rsa;
    size_t n = 0u;
    bool ok;

    mbedtls_rsa_init(&rsa);
    ok = key != NULL && in != NULL && out != NULL && out_len != NULL && in_len == 2u * key->half && crt_context(&rsa, key) == 0 &&
         scheme_padding(&rsa, scheme, 2u * key->half) &&
         mbedtls_rsa_pkcs1_decrypt(&rsa, random_of, &r, &n, in, out, out_max) == 0;
    if (ok) {
        *out_len = n;
    }
    mbedtls_rsa_free(&rsa);
    return ok;
}

bool urdos_rsa_sign(urdos_rsa_scheme scheme, const urdos_rsa_crt_key *key, urdos_bytes_source *random, void *random_context,
                    const uint8_t *hash, size_t hash_len, uint8_t *signature, size_t signature_len)
{
    random_bytes r = { random, random_context };
    mbedtls_rsa_context rsa;
    bool ok;

    mbedtls_rsa_init(&rsa);
    ok = key != NULL && hash != NULL && signature != NULL && signature_len == 2u * key->half && crt_context(&rsa, key) == 0 &&
         scheme_padding(&rsa, scheme, 2u * key->half);
    if (ok && scheme == URDOS_RSA_SCHEME_1) {
        uint8_t info[DIGEST_INFO_SHA1_LEN];

        ok = hash_len == URDOS_SHA1_LEN;
        if (ok) {
            digest_info_sha1(hash, info);
            ok = mbedtls_rsa_rsassa_pkcs1_v15_sign(&rsa, random_of, &r, MBEDTLS_MD_NONE, (unsigned int)sizeof(info), info, signature) == 0;
        }
    } else if (ok) {
        ok = hash_len == URDOS_SHA256_LEN && mbedtls_rsa_rsassa_pss_sign_ext(&rsa, random_of, &r, MBEDTLS_MD_SHA256, (unsigned int)hash_len,
                                                                             hash, (int)URDOS_SHA256_LEN, signature) == 0;
    }
    mbedtls_rsa_free(&rsa);
    return ok;
}

/* ---- ECC keys on the curves of Table B-2 the library has ---- */

#define ECC_256_PRIVATE 32u
#define ECC_256_PUBLIC 65u
#define UNCOMPRESSED 0x04u

static bool curve_of(uint8_t reference, mbedtls_ecp_group_id *id)
{
    /* GPCS v2.4 Table B-2: '00' P-256, '03' brainpoolP256r1. */
    if (reference == 0x00u) {
        *id = MBEDTLS_ECP_DP_SECP256R1;
        return true;
    }
    if (reference == 0x03u) {
        *id = MBEDTLS_ECP_DP_BP256R1;
        return true;
    }
    return false;
}

urdos_key_check urdos_ecc_public_check(uint8_t reference, const uint8_t *q, size_t len)
{
    mbedtls_ecp_group_id id = MBEDTLS_ECP_DP_NONE;
    mbedtls_ecp_group grp;
    mbedtls_ecp_point point;
    int ret;

    if (!curve_of(reference, &id) || q == NULL || len != ECC_256_PUBLIC || q[0] != UNCOMPRESSED) {
        return URDOS_KEY_NOT_ONE;
    }
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&point);
    ret = mbedtls_ecp_group_load(&grp, id);
    if (ret == 0) {
        ret = mbedtls_ecp_point_read_binary(&grp, &point, q, len);
    }
    if (ret == 0) {
        ret = mbedtls_ecp_check_pubkey(&grp, &point);
    }
    mbedtls_ecp_point_free(&point);
    mbedtls_ecp_group_free(&grp);
    return (ret == 0) ? URDOS_KEY_USABLE : out_of_memory(ret);
}

urdos_key_check urdos_ecc_private_check(uint8_t reference, const uint8_t *d, size_t len)
{
    mbedtls_ecp_group_id id = MBEDTLS_ECP_DP_NONE;
    mbedtls_ecp_group grp;
    mbedtls_mpi scalar;
    int ret;

    if (!curve_of(reference, &id) || d == NULL || len != ECC_256_PRIVATE) {
        return URDOS_KEY_NOT_ONE;
    }
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&scalar);
    ret = mbedtls_ecp_group_load(&grp, id);
    if (ret == 0) {
        ret = mbedtls_mpi_read_binary(&scalar, d, len);
    }
    if (ret == 0) {
        ret = mbedtls_ecp_check_privkey(&grp, &scalar);
    }
    mbedtls_mpi_free(&scalar);
    mbedtls_ecp_group_free(&grp);
    return (ret == 0) ? URDOS_KEY_USABLE : out_of_memory(ret);
}

/*
 * RSAES-PKCS1-V1_5-DECRYPT of RFC 8017 clause 7.2.2 for any modulus the card takes, the TLS premaster
 * of RFC 4346 clause 7.4.7.1 ("encoded with PKCS #1 block type 2", clause 4.7) under the card's TLS
 * key (core/src/sc484_tls.c), which is no GPCS B.3.1 key of 1024 bits only. The library's decoding
 * takes the same time whatever it finds and copies out_max octets either way; *out_len is set on every
 * path, so that the caller can take the answer without a branch (RFC 5246 clause 7.4.7.1: "MUST NOT
 * generate an alert ... it MUST continue the handshake with a randomly generated premaster secret").
 */
bool urdos_rsa_decrypt_pkcs1_v15(const urdos_rsa_crt_key *key, urdos_bytes_source *random, void *random_context, const uint8_t *in,
                                 size_t in_len, uint8_t *out, size_t out_max, size_t *out_len)
{
    random_bytes r = { random, random_context };
    mbedtls_rsa_context rsa;
    size_t n = 0u;
    int ret;
    bool usable;

    if (out_len != NULL) {
        *out_len = 0u;
    }
    if (key == NULL || in == NULL || out == NULL || out_len == NULL || out_max == 0u) {
        return false;
    }
    mbedtls_rsa_init(&rsa);
    /* Step 1, "If the length of the ciphertext C is not k octets": a public fact, the key's and the peer's. */
    usable = in_len == 2u * key->half && crt_context(&rsa, key) == 0 &&
             mbedtls_rsa_set_padding(&rsa, MBEDTLS_RSA_PKCS_V15, MBEDTLS_MD_NONE) == 0;
    ret = usable ? mbedtls_rsa_pkcs1_decrypt(&rsa, random_of, &r, &n, in, out, out_max) : MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    *out_len = n;
    mbedtls_rsa_free(&rsa);
    return ret == 0;
}

/* ---- The USAT Interpreter's PKI plug-ins (TS 31.113 v8.0.0 Annex D): the wiring ---- */

bool urdos_rsa_sign_v15(const urdos_rsa_crt_key *key, urdos_bytes_source *random, void *random_context, bool sha1_digest_info,
                        const uint8_t *in, size_t in_len, uint8_t *signature, size_t signature_len)
{
    random_bytes r = { random, random_context };
    mbedtls_rsa_context rsa;
    uint8_t info[DIGEST_INFO_SHA1_LEN];
    const uint8_t *t = in;
    size_t t_len = in_len;
    bool ok;

    if (key == NULL || in == NULL || signature == NULL || signature_len != 2u * key->half || (sha1_digest_info && in_len != URDOS_SHA1_LEN)) {
        return false;
    }
    if (sha1_digest_info) {
        /* RFC 8017 clause 9.2 step 2: T, the DigestInfo of the SHA-1 value. */
        digest_info_sha1(in, info);
        t = info;
        t_len = sizeof(info);
    }
    mbedtls_rsa_init(&rsa);
    /* Steps 3 to 5 with T as given (the library's MBEDTLS_MD_NONE): emLen < tLen + 11 is refused there. */
    ok = crt_context(&rsa, key) == 0 && mbedtls_rsa_set_padding(&rsa, MBEDTLS_RSA_PKCS_V15, MBEDTLS_MD_NONE) == 0 &&
         mbedtls_rsa_rsassa_pkcs1_v15_sign(&rsa, random_of, &r, MBEDTLS_MD_NONE, (unsigned int)t_len, t, signature) == 0;
    mbedtls_rsa_free(&rsa);
    return ok;
}

bool urdos_rsa_private_raw(const urdos_rsa_crt_key *key, urdos_bytes_source *random, void *random_context, const uint8_t *in, size_t in_len,
                           uint8_t *out)
{
    random_bytes r = { random, random_context };
    mbedtls_rsa_context rsa;
    bool ok;

    if (key == NULL || in == NULL || out == NULL || in_len != 2u * key->half) {
        return false;
    }
    mbedtls_rsa_init(&rsa);
    /* RFC 8017 clause 5.1.2 step 1 ("c is not between 0 and n - 1") is the library's own check of the input against n. */
    ok = crt_context(&rsa, key) == 0 && mbedtls_rsa_private(&rsa, random_of, &r, in, out) == 0;
    mbedtls_rsa_free(&rsa);
    return ok;
}
