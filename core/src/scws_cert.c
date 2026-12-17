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
 * UrdOS: the device certificate of the SCWS's local HTTPS server held to the WAP profile X.509 server certificate (OMA SCWS
 * V1.2.1 clause 12.1.2.2: the SCWS "SHALL use the WAP profile X.509 server certificate [WAPCert]"; [WAPCert]'s successor in
 * the library, OMA-Security-CertProf-V1_1-20040615-C clause 5.4, "X.509-Compliant Server Certificates", pages 11-13), every
 * rule of the clause that a certificate can break, one table (urdos/scws.h URDOS_SCWS_CERT_RULE_TABLE), and the key of
 * the certificate held to the card's private key. A DER reader of its own (the X.509 reading of the crypto library is built
 * without SHA-1, so it cannot read a sha1WithRSAEncryption certificate, the profile's own algorithm): RFC 5280 clause 4.1's
 * Certificate, TBSCertificate and Extension, the lengths read by urdos/bertlv.h, every tag of one octet (X.690 clause
 * 8.1.2: the universal and the [0] to [3] context tags of the structure are).
 */
#include <string.h>

#include "mbedtls/bignum.h"
#include "urdos/bertlv.h"
#include "urdos/scws.h"

/*
 * The object identifiers' content octets (X.690 clause 8.19): RFC 8017 Appendix A.1 and A.2.4, RFC 5480 clause 2.1.1 and
 * its ASN.1 module (ecdsa-with-SHA1), RFC 5280 clauses 4.2.1.3 and 4.2.1.12.
 */
static const uint8_t OID_RSA[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };       /* rsaEncryption, pkcs-1 1 */
static const uint8_t OID_SHA1_RSA[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05 };  /* sha1WithRSAEncryption */
static const uint8_t OID_SHA256_RSA[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B }; /* sha256WithRSAEncryption */
static const uint8_t OID_EC[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };                   /* id-ecPublicKey */
static const uint8_t OID_ECDSA_SHA1[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01 };           /* ecdsa-with-SHA1 */
static const uint8_t OID_KEY_USAGE[] = { 0x55, 0x1D, 0x0F };                                     /* id-ce 15 */
static const uint8_t OID_EXT_KEY_USAGE[] = { 0x55, 0x1D, 0x25 };                                 /* id-ce 37 */
static const uint8_t OID_SERVER_AUTH[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 };     /* id-kp 1 */

/* One TLV of a single-octet tag at *p, not past end: its tag, where its value is, how long. False when there is none. */
static bool tlv(const uint8_t **p, const uint8_t *end, uint8_t *tag, const uint8_t **value, size_t *len)
{
    uint32_t l = 0u;
    size_t ln;

    if (*p >= end || end - *p < 2) {
        return false;
    }
    *tag = (*p)[0];
    /* X.690 clause 8.1.2.4: a tag number over 30 takes more octets; no field of this structure has one. */
    if ((*tag & 0x1Fu) == 0x1Fu) {
        return false;
    }
    ln = urdos_bertlv_length_parse(&(*p)[1], (size_t)(end - *p) - 1u, &l);
    if (ln == 0u || (size_t)(end - *p) < 1u + ln + l) {
        return false;
    }
    *value = &(*p)[1u + ln];
    *len = l;
    *p = &(*p)[1u + ln + l];
    return true;
}

/* The next TLV must have this tag. */
static bool expect(const uint8_t **p, const uint8_t *end, uint8_t want, const uint8_t **value, size_t *len)
{
    uint8_t tag = 0u;

    return tlv(p, end, &tag, value, len) && tag == want;
}

static bool same(const uint8_t *a, size_t al, const uint8_t *b, size_t bl)
{
    return al == bl && memcmp(a, b, al) == 0;
}

/* An AlgorithmIdentifier's algorithm (RFC 5280 clause 4.1.1.2). */
static bool algorithm(const uint8_t *v, size_t l, const uint8_t **oid, size_t *oid_len, const uint8_t **rest, size_t *rest_len)
{
    const uint8_t *p = v;

    if (!expect(&p, &v[l], 0x06u, oid, oid_len)) {
        return false;
    }
    *rest = p;
    *rest_len = (size_t)(&v[l] - p);
    return true;
}

/* A Name (RFC 5280 clause 4.1.2.4) with at least one RelativeDistinguishedName: "This field must not be left empty". */
static bool name_present(const uint8_t *v, size_t l)
{
    const uint8_t *p = v;
    const uint8_t *rdn = NULL;
    size_t rl = 0u;

    return l != 0u && expect(&p, &v[l], 0x31u, &rdn, &rl) && rl != 0u;
}

/* The key's modulus and exponent of an RSAPublicKey (RFC 8017 Appendix A.1.1) in the BIT STRING of the key's info. */
static bool rsa_key(const uint8_t *bits, size_t len, urdos_scws_cert_view *view)
{
    const uint8_t *p;
    const uint8_t *seq = NULL;
    size_t sl = 0u;

    if (len < 1u || bits[0] != 0u) {
        return false;
    }
    p = &bits[1];
    if (!expect(&p, &bits[len], 0x30u, &seq, &sl)) {
        return false;
    }
    p = seq;
    return expect(&p, &seq[sl], 0x02u, &view->modulus, &view->modulus_len) &&
           expect(&p, &seq[sl], 0x02u, &view->exponent, &view->exponent_len) && p == &seq[sl];
}

/* The extensions ([3] of TBSCertificate, RFC 5280 clause 4.1.2.9): keyUsage and extKeyUsage looked at. */
static urdos_scws_cert_verdict extensions(const uint8_t *v, size_t l, urdos_scws_cert_view *view)
{
    const uint8_t *p = v;
    const uint8_t *list = NULL;
    size_t ll = 0u;

    if (!expect(&p, &v[l], 0x30u, &list, &ll) || p != &v[l]) {
        return URDOS_SCWS_CERT_DER;
    }
    p = list;
    while (p < &list[ll]) {
        const uint8_t *ext = NULL;
        size_t el = 0u;
        const uint8_t *q;
        const uint8_t *oid = NULL;
        size_t ol = 0u;
        const uint8_t *value = NULL;
        size_t vl = 0u;
        uint8_t tag = 0u;

        if (!expect(&p, &list[ll], 0x30u, &ext, &el)) {
            return URDOS_SCWS_CERT_DER;
        }
        q = ext;
        if (!expect(&q, &ext[el], 0x06u, &oid, &ol) || !tlv(&q, &ext[el], &tag, &value, &vl)) {
            return URDOS_SCWS_CERT_DER;
        }
        /* critical BOOLEAN DEFAULT FALSE, then the extnValue OCTET STRING. */
        if (tag == 0x01u && !tlv(&q, &ext[el], &tag, &value, &vl)) {
            return URDOS_SCWS_CERT_DER;
        }
        if (tag != 0x04u || q != &ext[el]) {
            return URDOS_SCWS_CERT_DER;
        }
        if (same(oid, ol, OID_KEY_USAGE, sizeof(OID_KEY_USAGE))) {
            /* KeyUsage ::= BIT STRING; keyEncipherment (2), the third bit of its first octet (RFC 5280 clause 4.2.1.3). */
            const uint8_t *r = value;
            const uint8_t *bits = NULL;
            size_t bl = 0u;

            if (!expect(&r, &value[vl], 0x03u, &bits, &bl) || bl < 1u) {
                return URDOS_SCWS_CERT_DER;
            }
            view->key_usage = true;
            view->key_encipherment = bl >= 2u && (bits[1] & 0x20u) != 0u;
        } else if (same(oid, ol, OID_EXT_KEY_USAGE, sizeof(OID_EXT_KEY_USAGE))) {
            /* ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId (RFC 5280 clause 4.2.1.12). */
            const uint8_t *r = value;
            const uint8_t *purposes = NULL;
            size_t pl = 0u;
            const uint8_t *s;

            if (!expect(&r, &value[vl], 0x30u, &purposes, &pl) || pl == 0u) {
                return URDOS_SCWS_CERT_DER;
            }
            view->ext_key_usage = true;
            s = purposes;
            while (s < &purposes[pl]) {
                const uint8_t *id = NULL;
                size_t il = 0u;

                if (!expect(&s, &purposes[pl], 0x06u, &id, &il)) {
                    return URDOS_SCWS_CERT_DER;
                }
                view->server_auth = view->server_auth || same(id, il, OID_SERVER_AUTH, sizeof(OID_SERVER_AUTH));
            }
        }
    }
    return URDOS_SCWS_CERT_OK;
}

urdos_scws_cert_verdict urdos_scws_cert_check(const uint8_t *der, size_t len, urdos_scws_cert_view *view)
{
    const uint8_t *p = der;
    const uint8_t *cert = NULL;
    size_t cl = 0u;
    const uint8_t *tbs = NULL;
    size_t tl = 0u;
    const uint8_t *v = NULL;
    size_t vl = 0u;
    const uint8_t *oid = NULL;
    size_t ol = 0u;
    const uint8_t *rest = NULL;
    size_t rl = 0u;
    const uint8_t *sig_oid = NULL;
    size_t sig_len = 0u;
    uint8_t tag = 0u;
    urdos_scws_cert_verdict ext = URDOS_SCWS_CERT_OK;

    memset(view, 0, sizeof(*view));
    /* RFC 5280 clause 4.1: Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }, DER, alone. */
    if (der == NULL || len > URDOS_SCWS_CERT_MAX || !expect(&p, &der[len], 0x30u, &cert, &cl) || p != &der[len]) {
        return URDOS_SCWS_CERT_DER;
    }
    p = cert;
    if (!expect(&p, &cert[cl], 0x30u, &tbs, &tl) || !expect(&p, &cert[cl], 0x30u, &v, &vl) ||
        !algorithm(v, vl, &sig_oid, &sig_len, &rest, &rl) || !expect(&p, &cert[cl], 0x03u, &v, &vl) || p != &cert[cl]) {
        return URDOS_SCWS_CERT_DER;
    }
    p = tbs;
    /* version [0] EXPLICIT Version DEFAULT v1. */
    if (p < &tbs[tl] && p[0] == 0xA0u && !tlv(&p, &tbs[tl], &tag, &v, &vl)) {
        return URDOS_SCWS_CERT_DER;
    }
    /* CertProf clause 5.4.2: "CAs must avoid using serial numbers longer than 20 bytes". */
    if (!expect(&p, &tbs[tl], 0x02u, &v, &vl) || vl == 0u) {
        return URDOS_SCWS_CERT_DER;
    }
    if (vl > 20u) {
        return URDOS_SCWS_CERT_SERIAL;
    }
    /* signature AlgorithmIdentifier, the same as signatureAlgorithm (RFC 5280 clause 4.1.2.3). */
    if (!expect(&p, &tbs[tl], 0x30u, &v, &vl) || !algorithm(v, vl, &oid, &ol, &rest, &rl) || !same(oid, ol, sig_oid, sig_len)) {
        return URDOS_SCWS_CERT_DER;
    }
    /*
     * CertProf clause 5.4.3: "The only signature algorithms defined for use with this profile are
     * sha1WithRSAEncryption and ecdsa-with-SHA1". sha256WithRSAEncryption is taken and noted (view->outside_profile).
     */
    if (same(oid, ol, OID_SHA256_RSA, sizeof(OID_SHA256_RSA))) {
        view->outside_profile = true;
    } else if (!same(oid, ol, OID_SHA1_RSA, sizeof(OID_SHA1_RSA)) && !same(oid, ol, OID_ECDSA_SHA1, sizeof(OID_ECDSA_SHA1))) {
        return URDOS_SCWS_CERT_SIGNATURE;
    }
    /* CertProf clause 5.4.4: issuer "This field must not be left empty". */
    if (!expect(&p, &tbs[tl], 0x30u, &v, &vl)) {
        return URDOS_SCWS_CERT_DER;
    }
    if (!name_present(v, vl)) {
        return URDOS_SCWS_CERT_ISSUER;
    }
    /* validity, then the subject (clause 5.4.5: "This field must not be left empty"). */
    if (!expect(&p, &tbs[tl], 0x30u, &v, &vl) || !expect(&p, &tbs[tl], 0x30u, &v, &vl)) {
        return URDOS_SCWS_CERT_DER;
    }
    if (!name_present(v, vl)) {
        return URDOS_SCWS_CERT_SUBJECT;
    }
    /* subjectPublicKeyInfo: clause 5.4.6, "The only public key types defined ... are rsaEncryption and id-ecPublicKey". */
    if (!expect(&p, &tbs[tl], 0x30u, &v, &vl)) {
        return URDOS_SCWS_CERT_DER;
    }
    {
        const uint8_t *q = v;
        const uint8_t *alg = NULL;
        size_t al = 0u;
        const uint8_t *bits = NULL;
        size_t bl = 0u;

        if (!expect(&q, &v[vl], 0x30u, &alg, &al) || !algorithm(alg, al, &oid, &ol, &rest, &rl) ||
            !expect(&q, &v[vl], 0x03u, &bits, &bl) || q != &v[vl]) {
            return URDOS_SCWS_CERT_DER;
        }
        if (same(oid, ol, OID_RSA, sizeof(OID_RSA))) {
            view->rsa = true;
            if (!rsa_key(bits, bl, view)) {
                return URDOS_SCWS_CERT_DER;
            }
        } else if (!same(oid, ol, OID_EC, sizeof(OID_EC))) {
            return URDOS_SCWS_CERT_KEY;
        }
    }
    /* issuerUniqueID [1], subjectUniqueID [2], extensions [3] (RFC 5280 clause 4.1). */
    while (p < &tbs[tl]) {
        if (!tlv(&p, &tbs[tl], &tag, &v, &vl)) {
            return URDOS_SCWS_CERT_DER;
        }
        if (tag == 0xA3u) {
            ext = extensions(v, vl, view);
            if (ext != URDOS_SCWS_CERT_OK) {
                return ext;
            }
        } else if (tag != 0x81u && tag != 0x82u) {
            return URDOS_SCWS_CERT_DER;
        }
    }
    /*
     * Clause 5.4.7: keyUsage "must have key usage bits set in accordance with [4], Section 7.4.2" (RFC 2246 clause 7.4.2:
     * for the RSA key exchange "the keyEncipherment bit must be present to allow encryption"); "server certificates must
     * include the id-kp-serverAuth object identifier in the extKeyUsage extension, when present".
     */
    if (view->rsa && view->key_usage && !view->key_encipherment) {
        return URDOS_SCWS_CERT_KEY_USAGE;
    }
    if (view->ext_key_usage && !view->server_auth) {
        return URDOS_SCWS_CERT_EXT_KEY_USAGE;
    }
    return URDOS_SCWS_CERT_OK;
}

urdos_scws_key_match urdos_scws_cert_matches(const urdos_scws_cert_view *view, const uint8_t *p, const uint8_t *q, size_t half)
{
    mbedtls_mpi a;
    mbedtls_mpi b;
    mbedtls_mpi n;
    mbedtls_mpi m;
    bool ok;
    bool equal = false;

    if (!view->rsa || view->modulus == NULL) {
        return URDOS_SCWS_KEY_NO_MATCH;
    }
    mbedtls_mpi_init(&a);
    mbedtls_mpi_init(&b);
    mbedtls_mpi_init(&n);
    mbedtls_mpi_init(&m);
    /* The library's numbers allocate (the crypto arena): a failure there is no answer about the key (method). */
    ok = mbedtls_mpi_read_binary(&a, p, half) == 0 && mbedtls_mpi_read_binary(&b, q, half) == 0 && mbedtls_mpi_mul_mpi(&n, &a, &b) == 0 &&
         mbedtls_mpi_read_binary(&m, view->modulus, view->modulus_len) == 0;
    if (ok) {
        equal = mbedtls_mpi_cmp_mpi(&n, &m) == 0;
    }
    mbedtls_mpi_free(&a);
    mbedtls_mpi_free(&b);
    mbedtls_mpi_free(&n);
    mbedtls_mpi_free(&m);
    return !ok ? URDOS_SCWS_KEY_NOT_LOOKED : equal ? URDOS_SCWS_KEY_MATCH : URDOS_SCWS_KEY_NO_MATCH;
}
