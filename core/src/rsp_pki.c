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
 * UrdOS: the eUICC's side of the RSP public key infrastructure (core/include/urdos/rsp_pki.h).
 *
 * A certificate of an RSP server is issued by a CI (SGP.22 v2.7 clause 4.5.2, Figure 30: CERT.DPauth.ECDSA,
 * CERT.DPpb.ECDSA and CERT.DSauth.ECDSA are "signed by CI"), and the card holds the CI as a public key under the
 * subject key identifier of its certificate. So the path of clause 4.5.2.2 is one certificate long: found by its
 * authority key identifier, as the clause has it ("using the Subject Key Identifier and Authority Key Identifier
 * fields"), held to the profile of its role, and verified under that one key.
 *
 * The crypto library reads the certificate (X.509, with a callback for the certificate policies it does not know) and
 * so vouches that the octets are one, whole and well formed; it computes on the curves. Every decision of the clause
 * is made here, on the certificate's own octets walked with the tree's DER reader: which extensions are there, which
 * are critical, what they hold. The library's reading is given back before a signature is verified, so the arena never
 * holds a certificate and a point multiplication together.
 *
 * Name constraints (clause 4.5.2.2 has them for CERT.EUICC.ECDSA under CERT.EUM.ECDSA, in a form of its own) are no
 * part of this: that check is made by who verifies the card's certificate, the SM-DP+ and the SM-DS. Neither a CI key
 * nor a server certificate of clause 4.5.2.1 carries the extension; one that does, marked critical, is refused as any
 * critical extension that is not processed.
 */
#include <string.h>

#include "mbedtls/asn1.h"
#include "mbedtls/bignum.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/hmac_drbg.h"
#include "mbedtls/md.h"
#include "mbedtls/pk.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
#include "mbedtls/x509.h"
#include "mbedtls/x509_crt.h"

#include "urdos/der_out.h"
#include "urdos/rsp_pki.h"
#include "urdos/wipe.h"

#define COORDINATE 32u

_Static_assert(URDOS_RSP_PUBLIC_LEN == 1u + 2u * COORDINATE, "a public key is '04', X and Y");
_Static_assert(URDOS_RSP_SIGNATURE_LEN == 2u * COORDINATE, "a signature is R and S");
_Static_assert(URDOS_RSP_PRIVATE_LEN == COORDINATE && URDOS_SHA256_LEN == COORDINATE, "the hash is as long as the order");

/* ITU-T X.690 (02/2021) clause 8.1.2: the universal types read here, by number. */
#define TAG_BOOLEAN URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 1u)
#define TAG_INTEGER URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 2u)
#define TAG_BIT_STRING URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 3u)
#define TAG_OCTET_STRING URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 4u)
#define TAG_OID URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 6u)
#define TAG_SEQUENCE URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, 16u)
/* RFC 5280 clause 4.1: extensions [3] of TBSCertificate. */
#define TAG_EXTENSIONS URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 3u)
/* RFC 5280 clause 4.2.1.1: keyIdentifier [0] of AuthorityKeyIdentifier; clause 4.2.1.6: registeredID [8] of GeneralName. */
#define TAG_KEY_IDENTIFIER URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u)
#define TAG_REGISTERED_ID URDOS_DER_TAG(URDOS_DER_CONTEXT, 8u)

/* RFC 5280 clause 4.2.1: id-ce is { joint-iso-ccitt(2) ds(5) 29 }, and an extension of it one arc more (X.690 clause 8.19). */
static const uint8_t ID_CE[] = { 0x55, 0x1D };
/*
 * SGP.22 v2.7 Annex H: id-rspRole is { joint-iso-itu-t(2) international-organizations(23) gsma(146) rsp(1)
 * cert-objects(2) 1 }, and a role one arc more.
 */
static const uint8_t ID_RSP_ROLE[] = { 0x67, 0x81, 0x12, 0x01, 0x02, 0x01 };
/*
 * SGP.22 v2.7 clause 4.5.2.1.1, for 'signature' and 'signatureAlgorithm': "iso(1) member-body(2) us(840) ansi-X9-62(10045)
 * signatures(4) ecdsa-with-SHA2(3) ecdsa-with-SHA256(2)", and the parameters "SHALL be omitted": the AlgorithmIdentifier
 * is this object identifier and nothing else.
 */
static const uint8_t ECDSA_WITH_SHA256[] = { 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };

/*
 * X(name, arc, required, critical): the extensions of an RSP server's certificate that are processed, by their arc
 * under id-ce. SGP.22 v2.7 Table 13 (CERT.DPauth.ECDSA and CERT.DPpb.ECDSA) and Table 15 (CERT.DSauth.ECDSA) have the
 * same six, and five of them are these: authority key identifier (RFC 5280 clause 4.2.1.1) and subject key identifier
 * (4.2.1.2), "critical = false", which clause 4.5.2.2 has set in every certificate; key usage (4.2.1.3) and certificate
 * policies (4.2.1.4), "critical = true", which clause 4.5.2.2 asks for by "Have all the 'critical' extension defined for
 * its profile"; subject alternative name (4.2.1.6), "critical = false", which holds the OID.
 *
 * The sixth is CRL distribution points (4.2.1.13, id-ce 31, "critical = false"): not processed, because the card holds
 * no revocation list (clause 4.5.2.2 lets an eUICC do without). It is passed over where the profile has it, not
 * critical, and refused when critical, as every extension is that is not in this list (RFC 5280 clause 4.2).
 *
 * Basic constraints (4.2.1.9) are in no table of an RSP server but are processed, critical or not: a certificate they
 * make a CA's is none of the three.
 */
#define CRITICAL_NO 0u
#define CRITICAL_YES 1u
#define CRITICAL_EITHER 2u
#define EXTENSION_ROWS(X)                              \
    X(AUTHORITY_KEY_ID, 35u, true, CRITICAL_NO)        \
    X(SUBJECT_KEY_ID, 14u, true, CRITICAL_NO)          \
    X(KEY_USAGE, 15u, true, CRITICAL_YES)              \
    X(POLICIES, 32u, true, CRITICAL_YES)               \
    X(SUBJECT_ALT_NAME, 17u, true, CRITICAL_NO)        \
    X(BASIC_CONSTRAINTS, 19u, false, CRITICAL_EITHER)

enum {
#define X(name, arc, required, critical) EXTENSION_##name,
    EXTENSION_ROWS(X)
#undef X
    EXTENSIONS
};

static const struct {
    uint8_t arc;
    bool required;
    uint8_t critical;
} EXTENSION[EXTENSIONS] = {
#define X(name, arc, required, critical) { (arc), (required), (critical) },
    EXTENSION_ROWS(X)
#undef X
};

static const mbedtls_ecp_group_id GROUP[URDOS_RSP_CURVE_END] = {
    [URDOS_RSP_CURVE_NONE] = MBEDTLS_ECP_DP_NONE,
    [URDOS_RSP_CURVE_P256] = MBEDTLS_ECP_DP_SECP256R1,
    [URDOS_RSP_CURVE_BRAINPOOL_P256R1] = MBEDTLS_ECP_DP_BP256R1,
    /* Not in the library's table: load_group makes the group (urdos/rsp_pki.h). */
    [URDOS_RSP_CURVE_FRP256V1] = MBEDTLS_ECP_DP_NONE,
};

/*
 * FRP256V1, the curve SGP.22 v2.7 clause 2.6.7.1 and v3.1 clause 4.5.2.1.1 take from ANSSI ECC ("Avis relatif aux
 * parametres de courbes elliptiques definis par l'Etat francais", JORF n 0241 du 16 octobre 2011, SGP.23-2 v3.1
 * [9]): y^2 = x^3 + a x + b over the prime field of p, a = p - 3, base point G of prime order n, cofactor 1. The
 * publication is not in the library: these values were transcribed for this card and are held by tests/frp256v1.py,
 * which shares no code with this file, to what makes them one curve (p and n prime, a = p - 3, G on the curve, n G
 * the point at infinity, n inside the Hasse interval), and to the publication when the library has it.
 */
#define OID_FRP256V1_LEN 10u
static const uint8_t OID_FRP256V1[OID_FRP256V1_LEN] = { 0x2A, 0x81, 0x7A, 0x01, 0x81, 0x5F, 0x65, 0x82, 0x00, 0x01 };
static const uint8_t FRP_P[COORDINATE] = { 0xF1, 0xFD, 0x17, 0x8C, 0x0B, 0x3A, 0xD5, 0x8F, 0x10, 0x12, 0x6D, 0xE8, 0xCE, 0x42, 0x43, 0x5B,
                                           0x39, 0x61, 0xAD, 0xBC, 0xAB, 0xC8, 0xCA, 0x6D, 0xE8, 0xFC, 0xF3, 0x53, 0xD8, 0x6E, 0x9C, 0x03 };
static const uint8_t FRP_B[COORDINATE] = { 0xEE, 0x35, 0x3F, 0xCA, 0x54, 0x28, 0xA9, 0x30, 0x0D, 0x4A, 0xBA, 0x75, 0x4A, 0x44, 0xC0, 0x0F,
                                           0xDF, 0xEC, 0x0C, 0x9A, 0xE4, 0xB1, 0xA1, 0x80, 0x30, 0x75, 0xED, 0x96, 0x7B, 0x7B, 0xB7, 0x3F };
static const uint8_t FRP_GX[COORDINATE] = { 0xB6, 0xB3, 0xD4, 0xC3, 0x56, 0xC1, 0x39, 0xEB, 0x31, 0x18, 0x3D, 0x47, 0x49, 0xD4, 0x23, 0x95,
                                            0x8C, 0x27, 0xD2, 0xDC, 0xAF, 0x98, 0xB7, 0x01, 0x64, 0xC9, 0x7A, 0x2D, 0xD9, 0x8F, 0x5C, 0xFF };
static const uint8_t FRP_GY[COORDINATE] = { 0x61, 0x42, 0xE0, 0xF7, 0xC8, 0xB2, 0x04, 0x91, 0x1F, 0x92, 0x71, 0xF0, 0xF3, 0xEC, 0xEF, 0x8C,
                                            0x27, 0x01, 0xC3, 0x07, 0xE8, 0xE4, 0xC9, 0xE1, 0x83, 0x11, 0x5A, 0x15, 0x54, 0x06, 0x2C, 0xFB };
static const uint8_t FRP_N[COORDINATE] = { 0xF1, 0xFD, 0x17, 0x8C, 0x0B, 0x3A, 0xD5, 0x8F, 0x10, 0x12, 0x6D, 0xE8, 0xCE, 0x42, 0x43, 0x5B,
                                           0x53, 0xDC, 0x67, 0xE1, 0x40, 0xD2, 0xBF, 0x94, 0x1F, 0xFD, 0xD4, 0x59, 0xC6, 0xD6, 0x55, 0xE1 };

/*
 * The group of a curve the card computes on. FRP256V1's is made here in the arena: A is left without limbs, which the
 * library reads as a = -3 (include/mbedtls/ecp.h, mbedtls_ecp_group_a_is_minus_3) and serves with its generic
 * short-Weierstrass code; h stays 0, so mbedtls_ecp_group_free gives the numbers back.
 */
static int load_group(mbedtls_ecp_group *group, uint8_t curve)
{
    int ret;

    if (curve != (uint8_t)URDOS_RSP_CURVE_FRP256V1) {
        return mbedtls_ecp_group_load(group, GROUP[curve < URDOS_RSP_CURVE_END ? curve : 0u]);
    }
    ret = mbedtls_mpi_read_binary(&group->P, FRP_P, sizeof(FRP_P));
    if (ret == 0) {
        ret = mbedtls_mpi_read_binary(&group->B, FRP_B, sizeof(FRP_B));
    }
    if (ret == 0) {
        ret = mbedtls_mpi_read_binary(&group->G.MBEDTLS_PRIVATE(X), FRP_GX, sizeof(FRP_GX));
    }
    if (ret == 0) {
        ret = mbedtls_mpi_read_binary(&group->G.MBEDTLS_PRIVATE(Y), FRP_GY, sizeof(FRP_GY));
    }
    if (ret == 0) {
        ret = mbedtls_mpi_lset(&group->G.MBEDTLS_PRIVATE(Z), 1);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_read_binary(&group->N, FRP_N, sizeof(FRP_N));
    }
    if (ret == 0) {
        group->pbits = mbedtls_mpi_bitlen(&group->P);
        group->nbits = mbedtls_mpi_bitlen(&group->N);
    }
    return ret;
}

static const bool CURVE_BUILT[URDOS_RSP_CURVE_END] = {
    [URDOS_RSP_CURVE_NONE] = false,
#define X(name, built) [URDOS_RSP_CURVE_##name] = (built),
    URDOS_RSP_CURVE_ROWS(X)
#undef X
};

static const bool ROLE_VERIFIED[URDOS_RSP_ROLES] = {
#define X(name, arc, verified, why) [URDOS_RSP_ROLE_##name] = (verified),
    URDOS_RSP_ROLE_ROWS(X)
#undef X
};

typedef struct {
    const uint8_t *data;
    size_t len;
} span;

/* What the extensions of a certificate hold, as far as the three roles ask. */
typedef struct {
    uint8_t seen;     /* a bit for each row of EXTENSION that is there */
    uint8_t critical; /* and one for each that is marked critical */
    bool other_critical;
    bool digital_signature_only;
    bool ca;
    bool role_only;
    uint8_t registered_ids;
    span authority_key_id;
    span subject_key_id;
    span oid;
    /* For the chains of SGP.22 v3.1 and the CRLs (urdos_rsp_chain_verify, urdos_rsp_certificate_fields). */
    span policy;        /* the first policy's OBJECT IDENTIFIER, contents octets */
    uint8_t policy_count;
    bool policy_plain;  /* the policies have no qualifiers */
    uint16_t key_usage; /* the named bits 0 to 8 of RFC 5280 clause 4.2.1.3, bit n as 1 << n */
    bool ca_true;       /* cA TRUE */
    int16_t path_length; /* pathLenConstraint, -1 when there is none */
    span crl_points;    /* the extnValue of cRLDistributionPoints (RFC 5280 clause 4.2.1.13), id-ce 31 */
} extensions;

bool urdos_rsp_curve_built(urdos_rsp_curve curve)
{
    return (unsigned)curve < URDOS_RSP_CURVE_END && CURVE_BUILT[curve];
}

bool urdos_rsp_role_verified(urdos_rsp_role role)
{
    return (unsigned)role < URDOS_RSP_ROLES && ROLE_VERIFIED[role];
}

static bool same(span a, const uint8_t *b, size_t b_len)
{
    return a.data != NULL && b != NULL && a.len == b_len && a.len != 0u && urdos_same_octets(a.data, b, b_len);
}

/*
 * The library's error codes are a low part of seven bits and a high part in steps of '80', added
 * (include/mbedtls/error.h). An allocation that failed is told by either part: it is the one refusal that says
 * nothing about what was asked. The digest layer's own code for it is not in the list: it allocates only for the
 * generator of a signature, where every refusal behind the check of the key is "nothing was made" already.
 */
static bool no_memory(int ret)
{
    unsigned code = (unsigned)(-ret);
    unsigned low = code & 0x007Fu;
    unsigned high = code & 0xFF80u;

    return low == (unsigned)(-MBEDTLS_ERR_MPI_ALLOC_FAILED) || low == (unsigned)(-MBEDTLS_ERR_ASN1_ALLOC_FAILED) ||
           high == (unsigned)(-MBEDTLS_ERR_X509_ALLOC_FAILED) || high == (unsigned)(-MBEDTLS_ERR_PK_ALLOC_FAILED) ||
           high == (unsigned)(-MBEDTLS_ERR_ECP_ALLOC_FAILED);
}

/* SHA-256 of two runs of octets, one after the other. The library's context for it is on the stack: nothing is allocated. */
static bool digest_of(const uint8_t *first, size_t first_len, const uint8_t *more, size_t more_len, uint8_t digest[URDOS_SHA256_LEN])
{
    mbedtls_sha256_context sha;
    bool ok;

    mbedtls_sha256_init(&sha);
    ok = mbedtls_sha256_starts(&sha, 0) == 0 && (first_len == 0u || mbedtls_sha256_update(&sha, first, first_len) == 0) &&
         (more_len == 0u || mbedtls_sha256_update(&sha, more, more_len) == 0) && mbedtls_sha256_finish(&sha, digest) == 0;
    mbedtls_sha256_free(&sha);
    return ok;
}

/*
 * FIPS 186-5 clause 6.4.2 on a hash that was made before, with R and S as octet strings of the order's length. The key
 * is looked at first: a point that is not on its curve gives no verdict on a signature.
 */
static urdos_rsp_verdict verify_digest(const urdos_rsp_public_key *key, const uint8_t digest[URDOS_SHA256_LEN], const uint8_t *r_octets,
                                       const uint8_t *s_octets)
{
    mbedtls_ecp_group curve;
    mbedtls_ecp_point point;
    mbedtls_mpi r;
    mbedtls_mpi s;
    urdos_rsp_verdict refusal = URDOS_RSP_BAD_KEY;
    int ret;

    if (!urdos_rsp_curve_built((urdos_rsp_curve)key->curve)) {
        return URDOS_RSP_BAD_REQUEST;
    }
    /* The card's own form of a key: uncompressed (GlobalPlatform Card Specification v2.4 section B.4.4 has the keys of the key agreement so). */
    if (key->point[0] != 0x04u) {
        return URDOS_RSP_BAD_KEY;
    }
    mbedtls_ecp_group_init(&curve);
    mbedtls_ecp_point_init(&point);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    ret = load_group(&curve, key->curve);
    if (ret == 0) {
        ret = mbedtls_ecp_point_read_binary(&curve, &point, key->point, URDOS_RSP_PUBLIC_LEN);
    }
    if (ret == 0) {
        ret = mbedtls_ecp_check_pubkey(&curve, &point);
    }
    if (ret == 0) {
        refusal = URDOS_RSP_SIGNATURE;
        ret = mbedtls_mpi_read_binary(&r, r_octets, COORDINATE);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_read_binary(&s, s_octets, COORDINATE);
    }
    if (ret == 0) {
        /* Clause 6.4.2 step 1, r and s in 1 to n - 1, is the library's first step too. */
        ret = mbedtls_ecdsa_verify(&curve, digest, URDOS_SHA256_LEN, &point, &r, &s);
    }
    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_ecp_point_free(&point);
    mbedtls_ecp_group_free(&curve);
    if (ret == 0) {
        return URDOS_RSP_OK;
    }
    return no_memory(ret) ? URDOS_RSP_NOT_CHECKED : refusal;
}

urdos_rsp_verdict urdos_rsp_signature_verify(const urdos_rsp_public_key *key, const uint8_t *signed_octets, size_t signed_len,
                                             const uint8_t *more, size_t more_len, const uint8_t *signature, size_t signature_len)
{
    uint8_t digest[URDOS_SHA256_LEN];

    if (key == NULL || (signed_octets == NULL && signed_len != 0u) || (more == NULL && more_len != 0u)) {
        return URDOS_RSP_BAD_REQUEST;
    }
    /* BSI TR-03111 v2.1 clause 5.2.1: "the signature has a fixed length of 2l octets". */
    if (signature == NULL || signature_len != URDOS_RSP_SIGNATURE_LEN) {
        return URDOS_RSP_SIGNATURE;
    }
    if (!digest_of(signed_octets, signed_len, more, more_len, digest)) {
        return URDOS_RSP_NOT_CHECKED;
    }
    return verify_digest(key, digest, signature, signature + COORDINATE);
}

typedef struct {
    urdos_bytes_source *source;
    void *context;
} blinding;

/* The library asks for bytes to blind a point multiplication with; without them it does not multiply. */
static int blind_bytes(void *context, unsigned char *out, size_t len)
{
    const blinding *b = (const blinding *)context;

    return (b->source != NULL && b->source(b->context, out, len)) ? 0 : MBEDTLS_ERR_ECP_RANDOM_FAILED;
}

bool urdos_rsp_ecka(urdos_rsp_curve curve, const uint8_t private_key[URDOS_RSP_PRIVATE_LEN], const uint8_t *their_public, size_t their_public_len,
                    urdos_bytes_source *blind, void *blind_context, uint8_t my_public[URDOS_RSP_PUBLIC_LEN], uint8_t shared[URDOS_RSP_PRIVATE_LEN])
{
    blinding b = { blind, blind_context };
    mbedtls_ecp_group group;
    mbedtls_ecp_point mine;
    mbedtls_ecp_point theirs;
    mbedtls_mpi d;
    mbedtls_mpi z;
    uint8_t public_out[URDOS_RSP_PUBLIC_LEN];
    uint8_t shared_out[URDOS_RSP_PRIVATE_LEN];
    size_t written = 0u;
    bool ok;

    if (!urdos_rsp_curve_built(curve) || private_key == NULL || my_public == NULL || (their_public != NULL && shared == NULL)) {
        return false;
    }
    mbedtls_ecp_group_init(&group);
    mbedtls_ecp_point_init(&mine);
    mbedtls_ecp_point_init(&theirs);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);
    ok = load_group(&group, (uint8_t)curve) == 0 && mbedtls_mpi_read_binary(&d, private_key, URDOS_RSP_PRIVATE_LEN) == 0 &&
         /* SEC 1 v2 section 3.2.1: a private key is an integer in 1 to n - 1. */
         mbedtls_ecp_check_privkey(&group, &d) == 0 && mbedtls_ecp_mul(&group, &mine, &d, &group.G, blind_bytes, &b) == 0 &&
         mbedtls_ecp_point_write_binary(&group, &mine, MBEDTLS_ECP_PF_UNCOMPRESSED, &written, public_out, sizeof(public_out)) == 0 &&
         written == sizeof(public_out);
    if (ok && their_public != NULL) {
        /* The SM-DP+'s one-time key is a point of the same curve (clause 2.6.6), else no secret. */
        ok = their_public_len == URDOS_RSP_PUBLIC_LEN && mbedtls_ecp_point_read_binary(&group, &theirs, their_public, their_public_len) == 0 &&
             mbedtls_ecp_check_pubkey(&group, &theirs) == 0 && mbedtls_ecdh_compute_shared(&group, &z, &theirs, &d, blind_bytes, &b) == 0 &&
             mbedtls_mpi_write_binary(&z, shared_out, sizeof(shared_out)) == 0;
    }
    if (ok) {
        memcpy(my_public, public_out, sizeof(public_out));
        if (their_public != NULL) {
            memcpy(shared, shared_out, sizeof(shared_out));
        }
    }
    mbedtls_platform_zeroize(shared_out, sizeof(shared_out));
    mbedtls_mpi_free(&z);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&theirs);
    mbedtls_ecp_point_free(&mine);
    mbedtls_ecp_group_free(&group);
    return ok;
}

urdos_rsp_verdict urdos_rsp_sign(urdos_rsp_curve curve, const uint8_t private_key[URDOS_RSP_PRIVATE_LEN], const uint8_t *signed_octets,
                                 size_t signed_len, const uint8_t *more, size_t more_len, urdos_bytes_source *blind,
                                 void *blind_context, uint8_t signature[URDOS_RSP_SIGNATURE_LEN])
{
    const mbedtls_md_info_t *sha256 = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    blinding b = { blind, blind_context };
    mbedtls_hmac_drbg_context secret_numbers;
    mbedtls_ecp_group group;
    mbedtls_mpi d;
    mbedtls_mpi h;
    mbedtls_mpi r;
    mbedtls_mpi s;
    uint8_t digest[URDOS_SHA256_LEN];
    uint8_t seed[2u * COORDINATE];
    uint8_t out[URDOS_RSP_SIGNATURE_LEN];
    urdos_rsp_verdict refusal = URDOS_RSP_BAD_KEY;
    int ret;

    if (private_key == NULL || signature == NULL || blind == NULL || sha256 == NULL || !urdos_rsp_curve_built(curve) ||
        (signed_octets == NULL && signed_len != 0u) || (more == NULL && more_len != 0u)) {
        return URDOS_RSP_BAD_REQUEST;
    }
    /* FIPS 186-5 clause 6.4.1 step 1; step 2 changes nothing, the hash being as long as the order of either curve. */
    if (!digest_of(signed_octets, signed_len, more, more_len, digest)) {
        return URDOS_RSP_NOT_CHECKED;
    }
    mbedtls_hmac_drbg_init(&secret_numbers);
    mbedtls_ecp_group_init(&group);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&h);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    ret = load_group(&group, (uint8_t)curve);
    if (ret == 0) {
        ret = mbedtls_mpi_read_binary(&d, private_key, URDOS_RSP_PRIVATE_LEN);
    }
    if (ret == 0) {
        /* Clause 6.4.1, input 2: "Private key d in the interval [1, n-1]". */
        ret = mbedtls_ecp_check_privkey(&group, &d);
    }
    if (ret == 0) {
        /* From here on a refusal is no word about the key: the library had no memory, or the source of blinding bytes gave none. */
        refusal = URDOS_RSP_NOT_CHECKED;
        /*
         * Appendix A.3.3 step 1: the seed material is the private key as an octet string and after it the hash "with
         * modulus n", the hash as a number less the order when it is not below it (it is below twice the order, both
         * being of 256 bits). Steps 1.4 to 1.9 are the instantiation of the HMAC_DRBG the card has (core/src/crypto_random.c).
         */
        ret = mbedtls_mpi_read_binary(&h, digest, sizeof(digest));
    }
    if (ret == 0 && mbedtls_mpi_cmp_mpi(&h, &group.N) >= 0) {
        ret = mbedtls_mpi_sub_mpi(&h, &h, &group.N);
    }
    if (ret == 0) {
        memcpy(seed, private_key, COORDINATE);
        ret = mbedtls_mpi_write_binary(&h, seed + COORDINATE, COORDINATE);
    }
    if (ret == 0) {
        ret = mbedtls_hmac_drbg_seed_buf(&secret_numbers, sha256, seed, sizeof(seed));
    }
    if (ret == 0) {
        /*
         * Steps 2 to 5 and clause 6.4.1 steps 3 to 9: the library asks the generator for as many bits as the order has
         * until the number is in 1 to n - 1, each request ending with the update of steps 4.5 and 4.6, and signs with
         * it. For r or s of zero clause 6.4.1 step 11 has a deterministic signature fail; the library takes the
         * generator's next number instead. No message is known for which either happens.
         *
         * The numbers of the blinding come from the card's own generator, never from this one: they have to differ
         * between two signatures of the same octets, and they do not reach the signature.
         */
        ret = mbedtls_ecdsa_sign_restartable(&group, &r, &s, &d, digest, sizeof(digest), mbedtls_hmac_drbg_random, &secret_numbers, blind_bytes,
                                             &b, NULL);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_write_binary(&r, out, COORDINATE);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_write_binary(&s, out + COORDINATE, COORDINATE);
    }
    if (ret == 0) {
        memcpy(signature, out, sizeof(out));
    }
    /* The seed holds the private key, and the generator made from it gives the secret number of this signature again. */
    urdos_wipe(seed, sizeof(seed));
    mbedtls_hmac_drbg_free(&secret_numbers);
    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&h);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&group);
    if (ret == 0) {
        return URDOS_RSP_OK;
    }
    return no_memory(ret) ? URDOS_RSP_NOT_CHECKED : refusal;
}

/* The one value `in` is, whole: its tag as asked and nothing after it. */
static bool only(span in, urdos_der_tag tag, urdos_der_item *item)
{
    size_t at = 0u;

    return urdos_der_in_next(in.data, in.len, &at, item) == URDOS_DER_IN_ITEM && item->tag == tag && at == in.len;
}

/*
 * An INTEGER of a signature as an octet string of the order's length (BSI TR-03111 v2.1 clause 5.2.1: I2OS). A negative
 * one and one that needs more than 32 octets are no part of a signature on a 256-bit curve.
 */
static bool coordinate(const urdos_der_item *item, uint8_t out[COORDINATE])
{
    const uint8_t *value = item->value;
    size_t len = item->length;

    if (item->tag != TAG_INTEGER || len == 0u || (value[0] & 0x80u) != 0u) {
        return false;
    }
    while (len > 0u && value[0] == 0x00u) {
        value++;
        len--;
    }
    if (len > COORDINATE) {
        return false;
    }
    memset(out, 0, COORDINATE - len);
    if (len > 0u) {
        memcpy(out + (COORDINATE - len), value, len);
    }
    return true;
}

/*
 * The signatureValue of a certificate: a BIT STRING without unused bits (X.690 clause 8.6.2) that holds
 * ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } (RFC 5480 Appendix A, by RFC 5758 clause 3.2).
 */
static bool certificate_signature(const urdos_der_item *bits, uint8_t r[COORDINATE], uint8_t s[COORDINATE])
{
    urdos_der_item sequence;
    urdos_der_item number;
    span inner;
    size_t at = 0u;

    if (bits->tag != TAG_BIT_STRING || bits->length < 1u || bits->value[0] != 0x00u) {
        return false;
    }
    inner.data = bits->value + 1;
    inner.len = bits->length - 1u;
    if (!only(inner, TAG_SEQUENCE, &sequence)) {
        return false;
    }
    return urdos_der_in_next(sequence.value, sequence.length, &at, &number) == URDOS_DER_IN_ITEM && coordinate(&number, r) &&
           urdos_der_in_next(sequence.value, sequence.length, &at, &number) == URDOS_DER_IN_ITEM && coordinate(&number, s) &&
           at == sequence.length;
}

/*
 * RFC 5280 clause 4.2.1.3: KeyUsage is a BIT STRING of named bits, digitalSignature (0) the first, which X.690 clause
 * 8.6.2 puts in bit 8 of the first octet after the count of unused bits. SGP.22 v2.7 clause 4.5.2.2 for the three
 * roles: "The extension 'Key usage' SHALL be set with the value 'digitalSignature'", and their tables have "extnValue =
 * digitalSignature (0)": that bit, and no other.
 */
static bool digital_signature_only(span value)
{
    urdos_der_item bits;
    uint32_t i;

    if (!only(value, TAG_BIT_STRING, &bits) || bits.length < 2u || bits.value[0] > 7u || bits.value[1] != 0x80u) {
        return false;
    }
    for (i = 2u; i < bits.length; i++) {
        if (bits.value[i] != 0x00u) {
            return false;
        }
    }
    return true;
}

/*
 * RFC 5280 clause 4.2.1.4: certificatePolicies is a SEQUENCE OF PolicyInformation, each a policyIdentifier and optional
 * qualifiers. SGP.22 v2.7 Table 13: "'extnValue' SHALL be one of the above OIDs to indicate the role of this SM-DP+
 * Certificate". So the role asked for has to be the one policy there is. A second policy is refused whatever it is, and
 * so are qualifiers: the extension is critical, and RFC 5280 has such a one interpreted "including the optional
 * qualifier" or the certificate rejected.
 *
 * False for an extension that does not read; *role_only says whether it is the role's and nothing else.
 */
static bool policies(span value, const uint8_t *expected, size_t expected_len, extensions *x)
{
    urdos_der_item list;
    urdos_der_item policy;
    urdos_der_item identifier;
    urdos_der_in_status status;
    size_t at = 0u;
    size_t in = 0u;
    unsigned count = 0u;
    bool matches = false;

    if (!only(value, TAG_SEQUENCE, &list)) {
        return false;
    }
    while ((status = urdos_der_in_next(list.value, list.length, &at, &policy)) == URDOS_DER_IN_ITEM) {
        in = 0u;
        if (policy.tag != TAG_SEQUENCE || urdos_der_in_next(policy.value, policy.length, &in, &identifier) != URDOS_DER_IN_ITEM ||
            identifier.tag != TAG_OID) {
            return false;
        }
        count++;
        matches = in == policy.length && expected != NULL && identifier.length == expected_len &&
                  memcmp(identifier.value, expected, expected_len) == 0;
        if (count == 1u) {
            x->policy.data = identifier.value;
            x->policy.len = identifier.length;
            x->policy_plain = in == policy.length;
        } else {
            x->policy_plain = false;
        }
    }
    x->role_only = count == 1u && matches;
    x->policy_count = (uint8_t)(count > 255u ? 255u : count);
    return status == URDOS_DER_IN_END && count > 0u;
}

/*
 * RFC 5280 clause 4.2.1.6: SubjectAltName is a SEQUENCE OF GeneralName, registeredID [8] an OBJECT IDENTIFIER with an
 * implicit tag. SGP.22 v2.7 Table 13: "registeredID (8) = SM-DP+ OID" (Table 15: the SM-DS OID). Names of other forms
 * beside it are passed over: no clause forbids them, and the OID is what the session compares (clause 5.7.5).
 */
static bool alternative_names(span value, extensions *x)
{
    urdos_der_item list;
    urdos_der_item name;
    urdos_der_in_status status;
    size_t at = 0u;

    if (!only(value, TAG_SEQUENCE, &list)) {
        return false;
    }
    while ((status = urdos_der_in_next(list.value, list.length, &at, &name)) == URDOS_DER_IN_ITEM) {
        if (name.tag == TAG_REGISTERED_ID) {
            x->oid.data = name.value;
            x->oid.len = name.length;
            if (x->registered_ids < 2u) {
                x->registered_ids++;
            }
        }
    }
    return status == URDOS_DER_IN_END;
}

/*
 * RFC 5280 clause 4.2.1.1: AuthorityKeyIdentifier is a SEQUENCE whose keyIdentifier [0] is optional; the other two
 * members name an issuer by its name and serial number, which the card does not hold.
 */
static bool authority_key_id(span value, extensions *x)
{
    urdos_der_item list;
    urdos_der_item member;
    urdos_der_in_status status;
    size_t at = 0u;

    if (!only(value, TAG_SEQUENCE, &list)) {
        return false;
    }
    while ((status = urdos_der_in_next(list.value, list.length, &at, &member)) == URDOS_DER_IN_ITEM) {
        if (member.tag == TAG_KEY_IDENTIFIER) {
            x->authority_key_id.data = member.value;
            x->authority_key_id.len = member.length;
        }
    }
    return status == URDOS_DER_IN_END;
}

/*
 * RFC 5280 clause 4.2.1.9: BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }.
 * cA TRUE makes the key one that verifies certificates, which no key of an RSP server is (its key usage is
 * digitalSignature); a path length without it is what the clause forbids a CA to issue.
 */
static bool basic_constraints(span value, extensions *x)
{
    urdos_der_item list;
    urdos_der_item member;
    urdos_der_in_status status;
    size_t at = 0u;

    if (!only(value, TAG_SEQUENCE, &list)) {
        return false;
    }
    while ((status = urdos_der_in_next(list.value, list.length, &at, &member)) == URDOS_DER_IN_ITEM) {
        if (member.tag == TAG_BOOLEAN && member.length == 1u) {
            x->ca = x->ca || member.value[0] != 0x00u;
            x->ca_true = member.value[0] != 0x00u;
        } else if (member.tag == TAG_INTEGER) {
            x->ca = true;
            /* RFC 5280 clause 4.2.1.9: INTEGER (0..MAX); one of more than one octet is longer than any chain here. */
            x->path_length = (member.length == 1u && member.value[0] < 0x80u) ? (int16_t)member.value[0] : (int16_t)0x7FFF;
        } else {
            return false;
        }
    }
    return status == URDOS_DER_IN_END;
}

/* RFC 5280 clause 4.2.1.13: id-ce-cRLDistributionPoints, id-ce 31. */
#define ID_CE_CRL_POINTS 31u

/* Whether an Extension (its SEQUENCE) is the one of id-ce `arc`. */
static bool extension_is(const urdos_der_item *extension, uint8_t arc)
{
    urdos_der_item id;
    size_t at = 0u;

    return urdos_der_in_next(extension->value, extension->length, &at, &id) == URDOS_DER_IN_ITEM && id.tag == TAG_OID &&
           id.length == sizeof(ID_CE) + 1u && memcmp(id.value, ID_CE, sizeof(ID_CE)) == 0 && id.value[sizeof(ID_CE)] == arc;
}

/* The named bits 0 to 8 of a KeyUsage (X.690 clause 8.6.2: bit n of the string is bit 8 - n % 8 of octet 1 + n / 8). */
static uint16_t usage_bits(const urdos_der_item *bits)
{
    uint16_t mask = 0u;
    unsigned n;

    for (n = 0u; n < 9u; n++) {
        size_t octet = 1u + n / 8u;

        if (octet < bits->length && (bits->value[octet] & (0x80u >> (n % 8u))) != 0u) {
            mask = (uint16_t)(mask | (1u << n));
        }
    }
    return mask;
}

/*
 * Every extension of the certificate, once (RFC 5280 clause 4.2: Extension ::= SEQUENCE { extnID OBJECT IDENTIFIER,
 * critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }). False for a list that does not read, or that has one of
 * the processed extensions twice ("MUST NOT include more than one instance of a particular extension").
 */
static bool read_extensions(span list_value, const uint8_t *expected, size_t expected_len, extensions *x)
{
    urdos_der_item list;
    urdos_der_item extension;
    urdos_der_item member;
    urdos_der_in_status status;
    size_t at = 0u;

    memset(x, 0, sizeof(*x));
    x->path_length = -1;
    if (!only(list_value, TAG_SEQUENCE, &list)) {
        return false;
    }
    while ((status = urdos_der_in_next(list.value, list.length, &at, &extension)) == URDOS_DER_IN_ITEM) {
        span value;
        size_t in = 0u;
        unsigned which = EXTENSIONS;
        unsigned i;
        bool critical = false;
        bool reads = true;

        if (extension.tag != TAG_SEQUENCE || urdos_der_in_next(extension.value, extension.length, &in, &member) != URDOS_DER_IN_ITEM ||
            member.tag != TAG_OID) {
            return false;
        }
        for (i = 0u; i < EXTENSIONS; i++) {
            if (member.length == sizeof(ID_CE) + 1u && memcmp(member.value, ID_CE, sizeof(ID_CE)) == 0 &&
                member.value[sizeof(ID_CE)] == EXTENSION[i].arc) {
                which = i;
            }
        }
        if (urdos_der_in_next(extension.value, extension.length, &in, &member) != URDOS_DER_IN_ITEM) {
            return false;
        }
        if (member.tag == TAG_BOOLEAN) {
            /*
             * X.690 clause 11.1 has TRUE as 'FF' and clause 11.5 a FALSE left out; the library that read the certificate
             * takes any octet but '00' as TRUE, and so does this.
             */
            if (member.length != 1u) {
                return false;
            }
            critical = member.value[0] != 0x00u;
            if (urdos_der_in_next(extension.value, extension.length, &in, &member) != URDOS_DER_IN_ITEM) {
                return false;
            }
        }
        if (member.tag != TAG_OCTET_STRING || in != extension.length) {
            return false;
        }
        if (which == EXTENSIONS) {
            x->other_critical = x->other_critical || critical;
            if (member.length > 0u && extension_is(&extension, ID_CE_CRL_POINTS)) {
                x->crl_points.data = member.value;
                x->crl_points.len = member.length;
            }
            continue;
        }
        if ((x->seen & (1u << which)) != 0u) {
            return false;
        }
        x->seen = (uint8_t)(x->seen | (1u << which));
        if (critical) {
            x->critical = (uint8_t)(x->critical | (1u << which));
        }
        value.data = member.value;
        value.len = member.length;
        switch (which) {
        case EXTENSION_AUTHORITY_KEY_ID:
            reads = authority_key_id(value, x);
            break;
        case EXTENSION_SUBJECT_KEY_ID:
            /* RFC 5280 clause 4.2.1.2: SubjectKeyIdentifier ::= KeyIdentifier, an OCTET STRING. */
            reads = only(value, TAG_OCTET_STRING, &member);
            if (reads) {
                x->subject_key_id.data = member.value;
                x->subject_key_id.len = member.length;
            }
            break;
        case EXTENSION_KEY_USAGE:
            reads = only(value, TAG_BIT_STRING, &member);
            x->digital_signature_only = digital_signature_only(value);
            x->key_usage = reads ? usage_bits(&member) : 0u;
            break;
        case EXTENSION_POLICIES:
            reads = policies(value, expected, expected_len, x);
            break;
        case EXTENSION_SUBJECT_ALT_NAME:
            reads = alternative_names(value, x);
            break;
        default:
            reads = basic_constraints(value, x);
            break;
        }
        if (!reads) {
            return false;
        }
    }
    return status == URDOS_DER_IN_END;
}

/*
 * The library does not read a certificate with policies other than anyPolicy, or with a critical extension its own
 * table does not have, unless a callback takes the extension; and it does not say which of the extensions it reads
 * were critical. So the callback lets it read on, and every decision on the extensions is made on the octets
 * (read_extensions): what is critical and not processed is refused there.
 */
static int extension_passed_over(void *context, mbedtls_x509_crt const *crt, mbedtls_x509_buf const *oid, int critical,
                                 const unsigned char *p, const unsigned char *end)
{
    (void)context;
    (void)crt;
    (void)oid;
    (void)critical;
    (void)p;
    (void)end;
    return 0;
}

/* Why the library did not read a certificate. */
static urdos_rsp_verdict unread(int ret)
{
    unsigned high = (unsigned)(-ret) & 0xFF80u;

    if (no_memory(ret)) {
        return URDOS_RSP_NOT_CHECKED;
    }
    if (high == (unsigned)(-MBEDTLS_ERR_X509_UNKNOWN_VERSION)) {
        return URDOS_RSP_VERSION;
    }
    if (high == (unsigned)(-MBEDTLS_ERR_X509_UNKNOWN_SIG_ALG) || high == (unsigned)(-MBEDTLS_ERR_PK_UNKNOWN_PK_ALG)) {
        return URDOS_RSP_ALGORITHM;
    }
    if (high == (unsigned)(-MBEDTLS_ERR_PK_UNKNOWN_NAMED_CURVE)) {
        return URDOS_RSP_UNSUPPORTED_CURVE;
    }
    return URDOS_RSP_MALFORMED;
}

static bool certificate_parts(const uint8_t *certificate, size_t len, urdos_der_item *tbs, urdos_der_item *algorithm,
                              urdos_der_item *signature, span *extension_list);

/* RFC 5280 clause 4.1: version [0] EXPLICIT; clause 4.1.2.5: Time is a UTCTime or a GeneralizedTime (X.680 clauses 46, 47). */
#define TAG_VERSION URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0u)
#define TAG_UTC_TIME URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 23u)
#define TAG_GENERALIZED_TIME URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 24u)
/* RFC 5480 clause 2.1.1: id-ecPublicKey { iso(1) member-body(2) us(840) ansi-X9-62(10045) keyType(2) 1 }. */
static const uint8_t ID_EC_PUBLIC_KEY[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };

/* The members of a TBSCertificate (RFC 5280 clause 4.1), in their order; the optional unique identifiers passed over. */
typedef struct {
    urdos_der_item serial;
    urdos_der_item issuer;
    urdos_der_item subject;
    urdos_der_item not_before;
    urdos_der_item not_after;
    urdos_der_item spki;
    bool version3;
} tbs_members;

static bool is_time(const urdos_der_item *item)
{
    return item->tag == TAG_UTC_TIME || item->tag == TAG_GENERALIZED_TIME;
}

static bool tbs_walk(const urdos_der_item *tbs, tbs_members *m)
{
    urdos_der_item item;
    urdos_der_item validity;
    urdos_der_item version;
    size_t at = 0u;
    size_t in = 0u;

    memset(m, 0, sizeof(*m));
    if (urdos_der_in_next(tbs->value, tbs->length, &at, &item) != URDOS_DER_IN_ITEM) {
        return false;
    }
    if (item.tag == TAG_VERSION) {
        /* Version ::= INTEGER { v1(0), v2(1), v3(2) }: "Version SHALL be 3 (value is 2)" (SGP.22 v3.1 Table 9a). */
        m->version3 = urdos_der_in_next(item.value, item.length, &in, &version) == URDOS_DER_IN_ITEM && version.tag == TAG_INTEGER &&
                      version.length == 1u && version.value[0] == 0x02u && in == item.length;
        if (urdos_der_in_next(tbs->value, tbs->length, &at, &item) != URDOS_DER_IN_ITEM) {
            return false;
        }
    }
    m->serial = item;
    in = 0u;
    return m->serial.tag == TAG_INTEGER && m->serial.length > 0u && urdos_der_in_next(tbs->value, tbs->length, &at, &item) == URDOS_DER_IN_ITEM &&
           item.tag == TAG_SEQUENCE && urdos_der_in_next(tbs->value, tbs->length, &at, &m->issuer) == URDOS_DER_IN_ITEM &&
           m->issuer.tag == TAG_SEQUENCE && urdos_der_in_next(tbs->value, tbs->length, &at, &validity) == URDOS_DER_IN_ITEM &&
           validity.tag == TAG_SEQUENCE && urdos_der_in_next(validity.value, validity.length, &in, &m->not_before) == URDOS_DER_IN_ITEM &&
           is_time(&m->not_before) && urdos_der_in_next(validity.value, validity.length, &in, &m->not_after) == URDOS_DER_IN_ITEM &&
           is_time(&m->not_after) && in == validity.length && urdos_der_in_next(tbs->value, tbs->length, &at, &m->subject) == URDOS_DER_IN_ITEM &&
           m->subject.tag == TAG_SEQUENCE && urdos_der_in_next(tbs->value, tbs->length, &at, &m->spki) == URDOS_DER_IN_ITEM &&
           m->spki.tag == TAG_SEQUENCE;
}

/*
 * A certificate whose key the library cannot read because it does not know the curve's name: the card reads it when
 * the name is FRP256V1's, with the walk of RFC 5280 clause 4.1 the library would have made, and the key as RFC 5480
 * clause 2.2 has it (uncompressed or compressed, on the curve). Any other name stays a curve the card has not.
 */
static urdos_rsp_verdict frp_certificate(const uint8_t *certificate, size_t len, urdos_rsp_public_key *key)
{
    urdos_der_item tbs;
    urdos_der_item algorithm;
    urdos_der_item signature;
    urdos_der_item identifier;
    urdos_der_item member;
    urdos_der_item bits;
    tbs_members m;
    span extension_list;
    mbedtls_ecp_group group;
    mbedtls_ecp_point point;
    size_t at = 0u;
    size_t in = 0u;
    size_t written = 0u;
    int ret;

    if (!certificate_parts(certificate, len, &tbs, &algorithm, &signature, &extension_list) || !tbs_walk(&tbs, &m) ||
        urdos_der_in_next(m.spki.value, m.spki.length, &at, &identifier) != URDOS_DER_IN_ITEM || identifier.tag != TAG_SEQUENCE ||
        urdos_der_in_next(identifier.value, identifier.length, &in, &member) != URDOS_DER_IN_ITEM || member.tag != TAG_OID) {
        return URDOS_RSP_MALFORMED;
    }
    if (member.length != sizeof(ID_EC_PUBLIC_KEY) || memcmp(member.value, ID_EC_PUBLIC_KEY, sizeof(ID_EC_PUBLIC_KEY)) != 0) {
        return URDOS_RSP_ALGORITHM;
    }
    if (urdos_der_in_next(identifier.value, identifier.length, &in, &member) != URDOS_DER_IN_ITEM || member.tag != TAG_OID ||
        in != identifier.length || member.length != OID_FRP256V1_LEN || memcmp(member.value, OID_FRP256V1, OID_FRP256V1_LEN) != 0) {
        return URDOS_RSP_UNSUPPORTED_CURVE;
    }
    if (!m.version3) {
        return URDOS_RSP_VERSION;
    }
    if (urdos_der_in_next(m.spki.value, m.spki.length, &at, &bits) != URDOS_DER_IN_ITEM || bits.tag != TAG_BIT_STRING || at != m.spki.length ||
        bits.length < 2u || bits.value[0] != 0x00u) {
        return URDOS_RSP_MALFORMED;
    }
    mbedtls_ecp_group_init(&group);
    mbedtls_ecp_point_init(&point);
    ret = load_group(&group, (uint8_t)URDOS_RSP_CURVE_FRP256V1);
    if (ret == 0) {
        ret = mbedtls_ecp_point_read_binary(&group, &point, bits.value + 1, bits.length - 1u);
    }
    if (ret == 0) {
        ret = mbedtls_ecp_check_pubkey(&group, &point);
    }
    if (ret == 0) {
        ret = mbedtls_ecp_point_write_binary(&group, &point, MBEDTLS_ECP_PF_UNCOMPRESSED, &written, key->point, sizeof(key->point));
    }
    mbedtls_ecp_point_free(&point);
    mbedtls_ecp_group_free(&group);
    if (ret != 0 || written != sizeof(key->point)) {
        return no_memory(ret) ? URDOS_RSP_NOT_CHECKED : URDOS_RSP_MALFORMED;
    }
    key->curve = (uint8_t)URDOS_RSP_CURVE_FRP256V1;
    return URDOS_RSP_OK;
}

/*
 * What the library's reading is asked for, and then given back: that the octets are one certificate and nothing else,
 * its version, and its public key, which comes out uncompressed whichever of the two forms of RFC 5480 clause 2.2 the
 * certificate has it in.
 */
static urdos_rsp_verdict read_certificate(const uint8_t *certificate, size_t len, urdos_rsp_public_key *key)
{
    mbedtls_x509_crt crt;
    urdos_rsp_verdict verdict = URDOS_RSP_OK;
    mbedtls_ecp_group_id group;
    size_t written = 0u;
    unsigned curve;
    int ret;

    mbedtls_x509_crt_init(&crt);
    ret = mbedtls_x509_crt_parse_der_with_ext_cb(&crt, certificate, len, 0, extension_passed_over, NULL);
    if (ret != 0) {
        verdict = unread(ret);
        if (verdict == URDOS_RSP_UNSUPPORTED_CURVE) {
            mbedtls_x509_crt_free(&crt);
            return frp_certificate(certificate, len, key);
        }
    } else if (crt.raw.len != len) {
        verdict = URDOS_RSP_MALFORMED;
    } else if (crt.version != 3) {
        verdict = URDOS_RSP_VERSION;
    } else if (mbedtls_pk_get_type(&crt.pk) != MBEDTLS_PK_ECKEY) {
        /* SGP.22 v2.7 clause 4.5.2.1.1: the algorithm of the key is ecPublicKey, none of its relatives. */
        verdict = URDOS_RSP_ALGORITHM;
    } else {
        group = mbedtls_ecp_keypair_get_group_id(mbedtls_pk_ec(crt.pk));
        key->curve = URDOS_RSP_CURVE_NONE;
        for (curve = 0u; curve < URDOS_RSP_CURVE_END; curve++) {
            if (CURVE_BUILT[curve] && GROUP[curve] == group) {
                key->curve = (uint8_t)curve;
            }
        }
        if (key->curve == URDOS_RSP_CURVE_NONE) {
            verdict = URDOS_RSP_UNSUPPORTED_CURVE;
        } else {
            ret = mbedtls_ecp_write_public_key(mbedtls_pk_ec(crt.pk), MBEDTLS_ECP_PF_UNCOMPRESSED, &written, key->point, sizeof(key->point));
            if (ret != 0 || written != sizeof(key->point)) {
                verdict = no_memory(ret) ? URDOS_RSP_NOT_CHECKED : URDOS_RSP_MALFORMED;
            }
        }
    }
    mbedtls_x509_crt_free(&crt);
    return verdict;
}

/*
 * The parts of a certificate the decisions are made on (RFC 5280 clause 4.1: Certificate ::= SEQUENCE { tbsCertificate,
 * signatureAlgorithm, signatureValue }, the extensions the member [3] of the first). The library has read the same
 * octets before, so a certificate that does not walk here is one whose encoding is not DER where the library did not
 * mind.
 */
static bool certificate_parts(const uint8_t *certificate, size_t len, urdos_der_item *tbs, urdos_der_item *algorithm,
                              urdos_der_item *signature, span *extension_list)
{
    urdos_der_item whole;
    urdos_der_item member;
    urdos_der_in_status status;
    span all;
    size_t at = 0u;

    all.data = certificate;
    all.len = len;
    if (!only(all, TAG_SEQUENCE, &whole) || urdos_der_in_next(whole.value, whole.length, &at, tbs) != URDOS_DER_IN_ITEM ||
        tbs->tag != TAG_SEQUENCE || urdos_der_in_next(whole.value, whole.length, &at, algorithm) != URDOS_DER_IN_ITEM ||
        algorithm->tag != TAG_SEQUENCE || urdos_der_in_next(whole.value, whole.length, &at, signature) != URDOS_DER_IN_ITEM ||
        at != whole.length) {
        return false;
    }
    extension_list->data = NULL;
    extension_list->len = 0u;
    at = 0u;
    while ((status = urdos_der_in_next(tbs->value, tbs->length, &at, &member)) == URDOS_DER_IN_ITEM) {
        if (member.tag == TAG_EXTENSIONS) {
            extension_list->data = member.value;
            extension_list->len = member.length;
        }
    }
    return status == URDOS_DER_IN_END;
}

/* Clause 4.5.2.2 for the extensions, in the order of the verdicts. */
static urdos_rsp_verdict judge(const extensions *x)
{
    unsigned i;

    for (i = 0u; i < EXTENSIONS; i++) {
        if (EXTENSION[i].required && (x->seen & (1u << i)) == 0u) {
            return URDOS_RSP_EXTENSION_MISSING;
        }
    }
    /* A key identifier of no octets identifies nothing: the extension is as good as not set. */
    if (x->subject_key_id.len == 0u) {
        return URDOS_RSP_EXTENSION_MISSING;
    }
    for (i = 0u; i < EXTENSIONS; i++) {
        bool critical = (x->critical & (1u << i)) != 0u;

        if ((x->seen & (1u << i)) != 0u && EXTENSION[i].critical != CRITICAL_EITHER && critical != (EXTENSION[i].critical == CRITICAL_YES)) {
            return URDOS_RSP_CRITICALITY;
        }
    }
    if (x->other_critical) {
        return URDOS_RSP_CRITICAL_UNKNOWN;
    }
    if (!x->digital_signature_only) {
        return URDOS_RSP_KEY_USAGE;
    }
    if (x->ca) {
        return URDOS_RSP_CA;
    }
    if (!x->role_only) {
        return URDOS_RSP_ROLE;
    }
    if (x->registered_ids != 1u || x->oid.len == 0u || x->oid.len > URDOS_RSP_OID_MAX) {
        return URDOS_RSP_ENTITY_OID;
    }
    return URDOS_RSP_OK;
}

/*
 * What a certificate is held to. A leaf of Variant O (the v2 profiles, Tables 13 and 15 of SGP.22 v2.7) and a leaf of
 * a v3 chain (SGP.22 v3.1 Tables 13 and 15) differ only in the policy; a SubCA (v3.1 Tables 10a, 12b, 14a) is a CA.
 */
#define KIND_LEAF 0u
#define KIND_CI_SUBCA 1u
#define KIND_SERVER_SUBCA 2u

/*
 * SGP.22 v3.1 Tables 10a (CERT.CISubCA.SIG), 12b (CERT.DPSubCA.SIG) and 14a (CERT.DSSubCA.SIG), in the order of the
 * verdicts: the six extensions there (the CRL distribution points are passed over, not critical, as for a leaf); key
 * usage "critical = true" with keyCertSign (5), and cRLSign (6) which Table 10a has always and Tables 12b and 14a "if
 * the ... SubCA manages certificate revocation", and no other bit; basic constraints "critical = true", cA TRUE, with
 * pathLenConstraint 0 for the SM-DP+ and SM-DS SubCAs and none for the CI SubCA ("no limit"); the certificate policies
 * "critical = true" in Table 10a and "critical = false" in Tables 12b and 14a, the one OID of the role; the subject
 * alternative name one registeredID.
 */
#define USAGE_KEY_CERT_SIGN (1u << 5)
#define USAGE_CRL_SIGN (1u << 6)

static urdos_rsp_verdict judge_subca(const extensions *x, unsigned kind)
{
    unsigned i;

    for (i = 0u; i < EXTENSIONS; i++) {
        if ((x->seen & (1u << i)) == 0u) {
            return URDOS_RSP_EXTENSION_MISSING;
        }
    }
    if (x->subject_key_id.len == 0u) {
        return URDOS_RSP_EXTENSION_MISSING;
    }
    for (i = 0u; i < EXTENSIONS; i++) {
        bool critical = (x->critical & (1u << i)) != 0u;
        bool wanted = EXTENSION[i].critical == CRITICAL_YES;

        if (i == EXTENSION_POLICIES) {
            wanted = kind == KIND_CI_SUBCA;
        } else if (i == EXTENSION_BASIC_CONSTRAINTS) {
            wanted = true;
        }
        if (critical != wanted) {
            return URDOS_RSP_CRITICALITY;
        }
    }
    if (x->other_critical) {
        return URDOS_RSP_CRITICAL_UNKNOWN;
    }
    if ((x->key_usage & USAGE_KEY_CERT_SIGN) == 0u || (x->key_usage & (uint16_t)~(USAGE_KEY_CERT_SIGN | USAGE_CRL_SIGN)) != 0u ||
        (kind == KIND_CI_SUBCA && (x->key_usage & USAGE_CRL_SIGN) == 0u)) {
        return URDOS_RSP_KEY_USAGE;
    }
    if (!x->ca_true || (kind == KIND_CI_SUBCA ? x->path_length != -1 : x->path_length != 0)) {
        return URDOS_RSP_CA;
    }
    if (!x->role_only) {
        return URDOS_RSP_ROLE;
    }
    if (x->registered_ids != 1u || x->oid.len == 0u || x->oid.len > URDOS_RSP_OID_MAX) {
        return URDOS_RSP_ENTITY_OID;
    }
    return URDOS_RSP_OK;
}

/*
 * A certificate issued under one of `trusted` (a CI key, or the key of the SubCA above it), held to its kind and to
 * the one policy `expected` (contents octets of the OID). The steps and their order are those of clause 4.5.2.2 as
 * urdos_rsp_certificate_verify had them for the leaves of Variant O.
 */
/*
 * A343: SGP.22 v3.1 Table 13 (CERT.DPauth.SIG, CERT.DPpb.SIG, page 242) and Table 15 (CERT.DSauth.SIG, page 246): the
 * subject "SHALL include at least 'organization' and 'commonName' attributes", which clause 4.5.2.2 (page 250) has
 * verified ("Restrictions to Certificate Profiles defined in section 4.5.2.1.0 for other Certificate chains SHALL be
 * verified"). Name ::= SEQUENCE OF RelativeDistinguishedName, each a SET OF AttributeTypeAndValue ::= SEQUENCE { type
 * OBJECT IDENTIFIER, value } (RFC 5280 clause 4.1.2.4); id-at-organizationName 2.5.4.10, id-at-commonName 2.5.4.3
 * (ITU-T X.520). The leaves of v3.1's chains alone: Variant O keeps v2.7's verifier list (A95).
 */
#define TAG_SET URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, 17u)
static const uint8_t AT_ORGANIZATION[3] = { 0x55u, 0x04u, 0x0Au };
static const uint8_t AT_COMMON_NAME[3] = { 0x55u, 0x04u, 0x03u };

static bool subject_names_o_and_cn(urdos_rsp_span subject)
{
    urdos_der_item name;
    urdos_der_item rdn;
    urdos_der_item atv;
    urdos_der_item type;
    size_t at = 0u;
    size_t rdn_at = 0u;
    bool organization = false;
    bool common_name = false;

    if (subject.data == NULL || urdos_der_in_next(subject.data, subject.len, &at, &name) != URDOS_DER_IN_ITEM || name.tag != TAG_SEQUENCE) {
        return false;
    }
    while (urdos_der_in_next(name.value, name.length, &rdn_at, &rdn) == URDOS_DER_IN_ITEM) {
        size_t atv_at = 0u;

        if (rdn.tag != TAG_SET) {
            return false;
        }
        while (urdos_der_in_next(rdn.value, rdn.length, &atv_at, &atv) == URDOS_DER_IN_ITEM) {
            size_t type_at = 0u;

            if (atv.tag != TAG_SEQUENCE || urdos_der_in_next(atv.value, atv.length, &type_at, &type) != URDOS_DER_IN_ITEM || type.tag != TAG_OID) {
                return false;
            }
            organization = organization || (type.length == sizeof(AT_ORGANIZATION) && memcmp(type.value, AT_ORGANIZATION, sizeof(AT_ORGANIZATION)) == 0);
            common_name = common_name || (type.length == sizeof(AT_COMMON_NAME) && memcmp(type.value, AT_COMMON_NAME, sizeof(AT_COMMON_NAME)) == 0);
        }
    }
    return organization && common_name;
}

static urdos_rsp_verdict verify_issued(const uint8_t *certificate, size_t len, unsigned kind, const uint8_t *expected, size_t expected_len,
                                       const urdos_rsp_ci_key *trusted, size_t trusted_count, urdos_rsp_certificate *out)
{
    urdos_rsp_public_key key;
    urdos_der_item tbs;
    urdos_der_item algorithm;
    urdos_der_item signature;
    span extension_list;
    extensions x;
    uint8_t digest[URDOS_SHA256_LEN];
    uint8_t r[COORDINATE];
    uint8_t s[COORDINATE];
    urdos_rsp_verdict verdict;
    size_t ci;

    verdict = read_certificate(certificate, len, &key);
    if (verdict != URDOS_RSP_OK) {
        return verdict;
    }
    if (!certificate_parts(certificate, len, &tbs, &algorithm, &signature, &extension_list)) {
        return URDOS_RSP_MALFORMED;
    }
    /* The library has held the 'signature' of the tbsCertificate to this one (RFC 5280 clause 4.1.1.2: the same identifier in both). */
    if (algorithm.length != sizeof(ECDSA_WITH_SHA256) || memcmp(algorithm.value, ECDSA_WITH_SHA256, sizeof(ECDSA_WITH_SHA256)) != 0) {
        return URDOS_RSP_ALGORITHM;
    }
    if (extension_list.data == NULL) {
        return URDOS_RSP_EXTENSION_MISSING;
    }
    if (!read_extensions(extension_list, expected, expected_len, &x)) {
        return URDOS_RSP_MALFORMED;
    }
    verdict = (kind == KIND_LEAF) ? judge(&x) : judge_subca(&x, kind);
    if (verdict != URDOS_RSP_OK) {
        return verdict;
    }
    /* A key identifier longer than the card keeps one: the octets may well be a certificate, but not one this card can hold on to. */
    if (x.subject_key_id.len > URDOS_RSP_KEY_ID_MAX) {
        return URDOS_RSP_MALFORMED;
    }
    /* SGP.22 v2.7 clause 5.7.13: "using the PK.CI.ECDSA identified by the Authority Key Identifier contained in the RSP Server Certificate". */
    for (ci = 0u; ci < trusted_count; ci++) {
        if (x.authority_key_id.len <= URDOS_RSP_KEY_ID_MAX && same(x.authority_key_id, trusted[ci].key_id, trusted[ci].key_id_len)) {
            break;
        }
    }
    if (ci == trusted_count) {
        return URDOS_RSP_CI_UNKNOWN;
    }
    /* Clause 4.5.2: "The Algorithm Identifiers of all certificates of a certificate chain SHALL point to the same curve." */
    if (trusted[ci].key.curve != key.curve) {
        return urdos_rsp_curve_built((urdos_rsp_curve)trusted[ci].key.curve) ? URDOS_RSP_CURVE_MISMATCH : URDOS_RSP_BAD_KEY;
    }
    if (!certificate_signature(&signature, r, s)) {
        return URDOS_RSP_SIGNATURE;
    }
    if (!digest_of(tbs.whole, tbs.whole_length, NULL, 0u, digest)) {
        return URDOS_RSP_NOT_CHECKED;
    }
    verdict = verify_digest(&trusted[ci].key, digest, r, s);
    if (verdict != URDOS_RSP_OK) {
        return verdict;
    }
    memset(out, 0, sizeof(*out));
    out->key = key;
    out->ci = (uint8_t)ci;
    out->oid_len = (uint8_t)x.oid.len;
    memcpy(out->oid, x.oid.data, x.oid.len);
    out->subject_key_id_len = (uint8_t)x.subject_key_id.len;
    memcpy(out->subject_key_id, x.subject_key_id.data, x.subject_key_id.len);
    out->authority_key_id_len = (uint8_t)x.authority_key_id.len;
    memcpy(out->authority_key_id, x.authority_key_id.data, x.authority_key_id.len);
    return URDOS_RSP_OK;
}

urdos_rsp_verdict urdos_rsp_certificate_verify(const uint8_t *certificate, size_t len, urdos_rsp_role role,
                                               const urdos_rsp_ci_key *trusted, size_t trusted_count, urdos_rsp_certificate *out)
{
    uint8_t role_oid[sizeof(ID_RSP_ROLE) + 1u];
    urdos_rsp_verdict verdict;

    if (certificate == NULL || len == 0u || out == NULL || !urdos_rsp_role_verified(role) || (trusted == NULL && trusted_count != 0u) ||
        trusted_count > 256u) {
        return URDOS_RSP_BAD_REQUEST;
    }
    /* SGP.22 v2.7 Annex H: { id-rspRole arc }, which v3.1 clause 2.4a.1.0 keeps as the -v2 OIDs of Variant O. */
    memcpy(role_oid, ID_RSP_ROLE, sizeof(ID_RSP_ROLE));
    role_oid[sizeof(ID_RSP_ROLE)] = (uint8_t)role;
    verdict = verify_issued(certificate, len, KIND_LEAF, role_oid, sizeof(role_oid), trusted, trusted_count, out);
    if (verdict == URDOS_RSP_OK) {
        out->role = (uint8_t)role;
    }
    return verdict;
}

bool urdos_rsp_same_entity(const urdos_rsp_certificate *auth, const urdos_rsp_certificate *binding)
{
    if (auth == NULL || binding == NULL || auth->oid_len == 0u || auth->oid_len > URDOS_RSP_OID_MAX || auth->authority_key_id_len == 0u ||
        auth->authority_key_id_len > URDOS_RSP_KEY_ID_MAX) {
        return false;
    }
    /* The same CI is the same key: its identifier, and with it the curve of everything under it (SGP.22 v2.7 clause 4.5.2). */
    return auth->oid_len == binding->oid_len && memcmp(auth->oid, binding->oid, auth->oid_len) == 0 &&
           auth->authority_key_id_len == binding->authority_key_id_len &&
           memcmp(auth->authority_key_id, binding->authority_key_id, auth->authority_key_id_len) == 0 && auth->key.curve == binding->key.curve;
}

/*
 * The error code of a verdict. For AuthenticateServer SGP.23 v1.16 clause 4.2.18 is the reading of which code goes
 * with what: a server certificate whose signature does not verify is invalidCertificate, one on a curve the card has
 * not is unsupportedCurve, one of another role is invalidOid (its sequence "Invalid Certificate Role OID" takes
 * invalidCertificate as well), and invalidSignature is for serverSignature1. For PrepareDownload its clause 4.2.10 has
 * invalidCertificate for all of these but the curve; DownloadErrorCode has neither invalidOid nor ciPKUnknown.
 */
static uint8_t error_of(urdos_rsp_verdict verdict, bool signature, bool authenticate)
{
    switch (verdict) {
    case URDOS_RSP_OK:
        return URDOS_RSP_NO_ERROR;
    case URDOS_RSP_UNSUPPORTED_CURVE:
        return URDOS_RSP_AUTHENTICATE_UNSUPPORTED_CURVE;
    case URDOS_RSP_ROLE:
        return authenticate ? URDOS_RSP_AUTHENTICATE_INVALID_OID : URDOS_RSP_DOWNLOAD_INVALID_CERTIFICATE;
    case URDOS_RSP_CI_UNKNOWN:
        return authenticate ? URDOS_RSP_AUTHENTICATE_CI_PK_UNKNOWN : URDOS_RSP_DOWNLOAD_INVALID_CERTIFICATE;
    case URDOS_RSP_SIGNATURE:
        return signature ? URDOS_RSP_AUTHENTICATE_INVALID_SIGNATURE : URDOS_RSP_AUTHENTICATE_INVALID_CERTIFICATE;
    case URDOS_RSP_MALFORMED:
    case URDOS_RSP_VERSION:
    case URDOS_RSP_ALGORITHM:
    case URDOS_RSP_EXTENSION_MISSING:
    case URDOS_RSP_CRITICALITY:
    case URDOS_RSP_CRITICAL_UNKNOWN:
    case URDOS_RSP_KEY_USAGE:
    case URDOS_RSP_CA:
    case URDOS_RSP_ENTITY_OID:
    case URDOS_RSP_CURVE_MISMATCH:
        return URDOS_RSP_AUTHENTICATE_INVALID_CERTIFICATE;
    default:
        /* What was asked wrongly, a key of the card's own that is none, and a library without memory: nothing the server did. */
        return URDOS_RSP_AUTHENTICATE_UNDEFINED_ERROR;
    }
}

_Static_assert((int)URDOS_RSP_AUTHENTICATE_INVALID_CERTIFICATE == (int)URDOS_RSP_DOWNLOAD_INVALID_CERTIFICATE &&
               (int)URDOS_RSP_AUTHENTICATE_INVALID_SIGNATURE == (int)URDOS_RSP_DOWNLOAD_INVALID_SIGNATURE &&
               (int)URDOS_RSP_AUTHENTICATE_UNSUPPORTED_CURVE == (int)URDOS_RSP_DOWNLOAD_UNSUPPORTED_CURVE &&
               (int)URDOS_RSP_AUTHENTICATE_UNDEFINED_ERROR == (int)URDOS_RSP_DOWNLOAD_UNDEFINED_ERROR,
               "the codes the two enumerations share have one value each");

/* A row of this library for every code the codec's two enumerations have (urdos/es10_rsp.h), and no other. */
#define ROW(name, value, from) +1
#define CODE(NAME, VALUE) +1
_Static_assert((0 URDOS_RSP_AUTHENTICATE_ERROR_ROWS(ROW)) == (0 URDOS_ES10_AUTHENTICATE_ERRORS(CODE)) &&
               (0 URDOS_RSP_DOWNLOAD_ERROR_ROWS(ROW)) == (0 URDOS_ES10_DOWNLOAD_ERRORS(CODE)),
               "the rows of the error codes are those of the codec's enumerations");
#undef ROW
#undef CODE

uint8_t urdos_rsp_authenticate_error(urdos_rsp_verdict verdict, bool signature)
{
    return error_of(verdict, signature, true);
}

uint8_t urdos_rsp_download_error(urdos_rsp_verdict verdict, bool signature)
{
    return error_of(verdict, signature, false);
}

/* ---- SGP.22 v3.1: the policies of clause 2.4a.1.0 and the chains of clause 4.5.2.0b ---- */

static const struct {
    uint8_t arcs;
    uint8_t arc[5];
    uint8_t use;
} POLICY[URDOS_RSP_POLICIES] = {
#define X(name, arcs, a1, a2, a3, a4, a5, use) { (arcs), { (a1), (a2), (a3), (a4), (a5) }, (use) },
    URDOS_RSP_POLICY_ROWS(X)
#undef X
};

size_t urdos_rsp_policy_oid(urdos_rsp_policy policy, uint8_t out[11])
{
    size_t i;

    if ((unsigned)policy >= URDOS_RSP_POLICIES || out == NULL) {
        return 0u;
    }
    /* Each arc below id-rspRole is under 128: one octet each (X.690 clause 8.19.2). */
    memcpy(out, ID_RSP_ROLE, sizeof(ID_RSP_ROLE));
    for (i = 0u; i < POLICY[policy].arcs; i++) {
        out[sizeof(ID_RSP_ROLE) + i] = POLICY[policy].arc[i];
    }
    return sizeof(ID_RSP_ROLE) + POLICY[policy].arcs;
}

unsigned urdos_rsp_policy_use(urdos_rsp_policy policy)
{
    return (unsigned)policy < URDOS_RSP_POLICIES ? POLICY[policy].use : URDOS_RSP_USE_NONE;
}

static bool policy_is(span oid, urdos_rsp_policy policy)
{
    uint8_t expected[11];
    size_t len = urdos_rsp_policy_oid(policy, expected);

    return oid.data != NULL && oid.len == len && memcmp(oid.data, expected, len) == 0;
}

urdos_rsp_verdict urdos_rsp_der_signature_verify(const urdos_rsp_public_key *key, const uint8_t *signed_octets, size_t signed_len,
                                                 const uint8_t *bit_string, size_t bit_string_len)
{
    urdos_der_item bits;
    uint8_t digest[URDOS_SHA256_LEN];
    uint8_t r[COORDINATE];
    uint8_t s[COORDINATE];
    span all;

    if (key == NULL || signed_octets == NULL || bit_string == NULL) {
        return URDOS_RSP_BAD_REQUEST;
    }
    all.data = bit_string;
    all.len = bit_string_len;
    if (!only(all, TAG_BIT_STRING, &bits) || !certificate_signature(&bits, r, s)) {
        return URDOS_RSP_SIGNATURE;
    }
    if (!digest_of(signed_octets, signed_len, NULL, 0u, digest)) {
        return URDOS_RSP_NOT_CHECKED;
    }
    return verify_digest(key, digest, r, s);
}

bool urdos_rsp_certificate_fields(urdos_rsp_span certificate, urdos_rsp_fields *out)
{
    urdos_der_item tbs;
    urdos_der_item algorithm;
    urdos_der_item signature;
    tbs_members m;
    span extension_list;
    extensions x;

    if (out == NULL || certificate.data == NULL ||
        !certificate_parts(certificate.data, certificate.len, &tbs, &algorithm, &signature, &extension_list) || !tbs_walk(&tbs, &m) ||
        extension_list.data == NULL || !read_extensions(extension_list, NULL, 0u, &x)) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->tbs.data = tbs.whole;
    out->tbs.len = tbs.whole_length;
    out->serial.data = m.serial.value;
    out->serial.len = m.serial.length;
    out->issuer.data = m.issuer.whole;
    out->issuer.len = m.issuer.whole_length;
    out->subject.data = m.subject.whole;
    out->subject.len = m.subject.whole_length;
    out->not_before.data = m.not_before.whole;
    out->not_before.len = m.not_before.whole_length;
    out->not_after.data = m.not_after.whole;
    out->not_after.len = m.not_after.whole_length;
    out->subject_key_id.data = x.subject_key_id.data;
    out->subject_key_id.len = x.subject_key_id.len;
    out->authority_key_id.data = x.authority_key_id.data;
    out->authority_key_id.len = x.authority_key_id.len;
    out->crl_points.data = x.crl_points.data;
    out->crl_points.len = x.crl_points.len;
    out->ca = x.ca_true;
    out->crl_sign = (x.key_usage & USAGE_CRL_SIGN) != 0u;
    out->ci_subca = x.policy_count == 1u && policy_is(x.policy, URDOS_RSP_POLICY_CI_SUBCA);
    if (x.registered_ids == 1u) {
        out->oid.data = x.oid.data;
        out->oid.len = x.oid.len;
    }
    out->signature.data = signature.whole;
    out->signature.len = signature.whole_length;
    return true;
}

urdos_rsp_verdict urdos_rsp_certificate_key(urdos_rsp_span certificate, urdos_rsp_public_key *key)
{
    if (certificate.data == NULL || certificate.len == 0u || key == NULL) {
        return URDOS_RSP_BAD_REQUEST;
    }
    return read_certificate(certificate.data, certificate.len, key);
}

/* The v3 policy of a leaf's role (Tables 13 and 15 of SGP.22 v3.1). */
static urdos_rsp_policy leaf_policy(urdos_rsp_role role)
{
    switch (role) {
    case URDOS_RSP_ROLE_DP_AUTH:
        return URDOS_RSP_POLICY_DP_AUTH;
    case URDOS_RSP_ROLE_DP_PB:
        return URDOS_RSP_POLICY_DP_PB;
    default:
        return URDOS_RSP_POLICY_DS_AUTH;
    }
}

urdos_rsp_verdict urdos_rsp_leaf_verify(urdos_rsp_span leaf, urdos_rsp_role role, urdos_rsp_variant variant, const urdos_rsp_ci_key *issuer,
                                        urdos_rsp_certificate *out)
{
    uint8_t oid[11];
    size_t oid_len;
    urdos_rsp_verdict verdict;

    if (leaf.data == NULL || leaf.len == 0u || issuer == NULL || out == NULL || !urdos_rsp_role_verified(role) ||
        (unsigned)variant >= URDOS_RSP_VARIANTS) {
        return URDOS_RSP_BAD_REQUEST;
    }
    if (variant == URDOS_RSP_VARIANT_O) {
        return urdos_rsp_certificate_verify(leaf.data, leaf.len, role, issuer, 1u, out);
    }
    /* A343: Tables 13 and 15 of v3.1, the subject's 'organization' and 'commonName'; `out` untouched. */
    {
        urdos_rsp_fields fields;

        if (urdos_rsp_certificate_fields(leaf, &fields) && !subject_names_o_and_cn(fields.subject)) {
            return URDOS_RSP_MALFORMED;
        }
    }
    oid_len = urdos_rsp_policy_oid(leaf_policy(role), oid);
    verdict = verify_issued(leaf.data, leaf.len, KIND_LEAF, oid, oid_len, issuer, 1u, out);
    if (verdict == URDOS_RSP_OK) {
        out->role = (uint8_t)role;
    }
    return verdict;
}

/* Whether a certificate's authority key identifier names a key: of a certificate handed in, or of a CI the card holds. */
static bool names(const urdos_rsp_fields *child, const uint8_t *key_id, size_t key_id_len)
{
    return child->authority_key_id.data != NULL && key_id != NULL && child->authority_key_id.len == key_id_len && key_id_len != 0u &&
           memcmp(child->authority_key_id.data, key_id, key_id_len) == 0;
}

static bool same_name(urdos_rsp_span issuer, urdos_rsp_span subject)
{
    return issuer.len == subject.len && issuer.len != 0u && memcmp(issuer.data, subject.data, issuer.len) == 0;
}

/* The SubCA kind a certificate's policy names: a CI SubCA, a SubCA of the leaf's own server kind, or neither. */
static unsigned subca_kind(urdos_rsp_span certificate, urdos_rsp_role role)
{
    urdos_der_item tbs;
    urdos_der_item algorithm;
    urdos_der_item signature;
    span extension_list;
    extensions x;

    if (!certificate_parts(certificate.data, certificate.len, &tbs, &algorithm, &signature, &extension_list) || extension_list.data == NULL ||
        !read_extensions(extension_list, NULL, 0u, &x) || x.policy_count != 1u) {
        return KIND_LEAF;
    }
    if (policy_is(x.policy, URDOS_RSP_POLICY_CI_SUBCA)) {
        return KIND_CI_SUBCA;
    }
    if (policy_is(x.policy, role == URDOS_RSP_ROLE_DS_AUTH ? URDOS_RSP_POLICY_DS_SUBCA : URDOS_RSP_POLICY_DP_SUBCA)) {
        return KIND_SERVER_SUBCA;
    }
    return KIND_LEAF;
}

urdos_rsp_verdict urdos_rsp_chain_verify(urdos_rsp_span leaf, const urdos_rsp_span *others, size_t others_count, urdos_rsp_role role,
                                         const urdos_rsp_ci_key *trusted, size_t trusted_count, urdos_rsp_chain *out, uint8_t *link)
{
    urdos_rsp_fields fields[1u + URDOS_RSP_CHAIN_OTHERS_MAX];
    urdos_rsp_certificate verified[URDOS_RSP_CHAIN_OTHERS_MAX];
    urdos_rsp_ci_key above;
    urdos_rsp_chain chain;
    /* path[0] the leaf, then each issuer upward: indexes into `others` plus one. */
    size_t path[1u + URDOS_RSP_CHAIN_OTHERS_MAX];
    unsigned kinds[1u + URDOS_RSP_CHAIN_OTHERS_MAX];
    size_t levels = 1u;
    size_t top_ci = 0u;
    size_t i;
    size_t j;
    urdos_rsp_verdict verdict;
    uint8_t why = URDOS_RSP_LINK_NONE;

    if (link != NULL) {
        *link = URDOS_RSP_LINK_NONE;
    }
    if (leaf.data == NULL || leaf.len == 0u || out == NULL || !urdos_rsp_role_verified(role) || (others == NULL && others_count != 0u) ||
        (trusted == NULL && trusted_count != 0u) || trusted_count > 256u) {
        return URDOS_RSP_BAD_REQUEST;
    }
    memset(&chain, 0, sizeof(chain));
    if (others_count == 0u) {
        /* Variant O: clause 4.5.2.2 of v2.7, unchanged. */
        verdict = urdos_rsp_certificate_verify(leaf.data, leaf.len, role, trusted, trusted_count, &chain.leaf);
        if (verdict == URDOS_RSP_OK) {
            chain.ci = chain.leaf.ci;
            chain.variant = URDOS_RSP_VARIANT_O;
            chain.issuer.key = trusted[chain.leaf.ci].key;
            memcpy(out, &chain, sizeof(chain));
            out->issuer.key_id = out->leaf.authority_key_id;
            out->issuer.key_id_len = out->leaf.authority_key_id_len;
        }
        return verdict;
    }
    if (others_count > URDOS_RSP_CHAIN_OTHERS_MAX) {
        why = URDOS_RSP_LINK_OTHERS;
    }
    /* Each certificate read as RFC 5280 has it; what each is as a certificate of its kind is judged when it is verified. */
    if (why == URDOS_RSP_LINK_NONE && !urdos_rsp_certificate_fields(leaf, &fields[0])) {
        return URDOS_RSP_MALFORMED;
    }
    for (i = 0u; why == URDOS_RSP_LINK_NONE && i < others_count; i++) {
        if (others[i].data == NULL || !urdos_rsp_certificate_fields(others[i], &fields[1u + i])) {
            return URDOS_RSP_MALFORMED;
        }
    }
    /* Upward from the leaf by the key identifiers, until a certificate is named by none handed in. */
    path[0] = 0u;
    kinds[0] = KIND_LEAF;
    while (why == URDOS_RSP_LINK_NONE && levels <= others_count) {
        const urdos_rsp_fields *child = &fields[path[levels - 1u]];
        size_t found = 0u;

        for (i = 0u; i < others_count; i++) {
            if (names(child, fields[1u + i].subject_key_id.data, fields[1u + i].subject_key_id.len)) {
                found = 1u + i;
            }
        }
        if (found == 0u) {
            break;
        }
        for (j = 0u; j < levels; j++) {
            if (path[j] == found) {
                why = URDOS_RSP_LINK_ORDER;
            }
        }
        path[levels] = found;
        kinds[levels] = subca_kind(others[found - 1u], role);
        levels++;
    }
    /* Every certificate handed in is one of the path: none beside it, none twice. */
    if (why == URDOS_RSP_LINK_NONE && levels != 1u + others_count) {
        why = URDOS_RSP_LINK_OTHERS;
    }
    /*
     * Figure 30a: A is a server SubCA, B a CI SubCA, C a CI SubCA above a server SubCA. A certificate with neither
     * policy is judged as the SubCA it stands for, so that its verdict says what is wrong with it.
     */
    if (why == URDOS_RSP_LINK_NONE) {
        if (levels == 2u) {
            chain.variant = (kinds[1] == KIND_CI_SUBCA) ? URDOS_RSP_VARIANT_B : URDOS_RSP_VARIANT_A;
            if (kinds[1] == KIND_LEAF) {
                kinds[1] = KIND_SERVER_SUBCA;
            }
        } else {
            chain.variant = URDOS_RSP_VARIANT_C;
            if (kinds[1] == KIND_CI_SUBCA || kinds[2] == KIND_SERVER_SUBCA) {
                why = URDOS_RSP_LINK_ORDER;
            }
            kinds[1] = KIND_SERVER_SUBCA;
            kinds[2] = KIND_CI_SUBCA;
        }
    }
    /* RFC 5280 clause 6.1.3 (a)(4): each issuer name is the subject of the certificate above. */
    for (i = 1u; why == URDOS_RSP_LINK_NONE && i < levels; i++) {
        if (!same_name(fields[path[i - 1u]].issuer, fields[path[i]].subject)) {
            why = URDOS_RSP_LINK_NAME;
        }
    }
    if (why != URDOS_RSP_LINK_NONE) {
        if (link != NULL) {
            *link = why;
        }
        return URDOS_RSP_MALFORMED;
    }
    /* From the CI down: the top SubCA under a CI key, each lower one under the one above, the leaf last. */
    for (i = levels - 1u; i >= 1u; i--) {
        uint8_t oid[11];
        size_t oid_len;
        urdos_rsp_policy policy = (kinds[i] == KIND_CI_SUBCA) ? URDOS_RSP_POLICY_CI_SUBCA
                                  : (role == URDOS_RSP_ROLE_DS_AUTH) ? URDOS_RSP_POLICY_DS_SUBCA
                                                                     : URDOS_RSP_POLICY_DP_SUBCA;
        const urdos_rsp_span *certificate = &others[path[i] - 1u];

        oid_len = urdos_rsp_policy_oid(policy, oid);
        if (i == levels - 1u) {
            verdict = verify_issued(certificate->data, certificate->len, kinds[i], oid, oid_len, trusted, trusted_count, &verified[i - 1u]);
            top_ci = verified[i - 1u].ci;
        } else {
            above.key_id = verified[i].subject_key_id;
            above.key_id_len = verified[i].subject_key_id_len;
            above.key = verified[i].key;
            verdict = verify_issued(certificate->data, certificate->len, kinds[i], oid, oid_len, &above, 1u, &verified[i - 1u]);
            /* RFC 5280 clause 6.1.4 (m): a CI SubCA with a path length would have to let the SubCA below it be; Table 10a has none. */
        }
        if (verdict != URDOS_RSP_OK) {
            if (link != NULL) {
                *link = URDOS_RSP_LINK_SUBCA;
            }
            return verdict;
        }
    }
    above.key_id = verified[0].subject_key_id;
    above.key_id_len = verified[0].subject_key_id_len;
    above.key = verified[0].key;
    verdict = urdos_rsp_leaf_verify(leaf, role, (urdos_rsp_variant)chain.variant, &above, &chain.leaf);
    if (verdict != URDOS_RSP_OK) {
        return verdict;
    }
    chain.leaf.ci = (uint8_t)top_ci;
    chain.ci = (uint8_t)top_ci;
    chain.issuer.key = verified[0].key;
    memcpy(out, &chain, sizeof(chain));
    out->issuer.key_id = out->leaf.authority_key_id;
    out->issuer.key_id_len = out->leaf.authority_key_id_len;
    return URDOS_RSP_OK;
}

uint8_t urdos_rsp_chain_error(urdos_rsp_verdict verdict, bool leaf)
{
    switch (verdict) {
    case URDOS_RSP_OK:
        return URDOS_RSP_NO_ERROR;
    case URDOS_RSP_CI_UNKNOWN:
        /* v3.1 clause 5.7.13: "using the PK.CI.SIG identified by the Authority Key Identifier contained in the last Certificate of the chain. If the PK.CI.SIG is unknown ... ciPKUnknown". */
        return URDOS_RSP_AUTHENTICATE_CI_PK_UNKNOWN;
    case URDOS_RSP_ROLE:
        /* "Verify that the RSP Server Certificate is either a CERT.DPauth.SIG or a CERT.DSauth.SIG ... Otherwise ... invalidOid": the leaf's; a SubCA of another role is a chain that is invalid. */
        return leaf ? URDOS_RSP_AUTHENTICATE_INVALID_OID : URDOS_RSP_AUTHENTICATE_INVALID_CERTIFICATE;
    case URDOS_RSP_UNSUPPORTED_CURVE:
        return URDOS_RSP_AUTHENTICATE_UNSUPPORTED_CURVE;
    case URDOS_RSP_BAD_REQUEST:
    case URDOS_RSP_BAD_KEY:
    case URDOS_RSP_NOT_CHECKED:
        return URDOS_RSP_AUTHENTICATE_UNDEFINED_ERROR;
    default:
        return URDOS_RSP_AUTHENTICATE_INVALID_CERTIFICATE;
    }
}
