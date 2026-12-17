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
 * UrdOS: the certificate policy of the IPAe's TLS client (core/include/urdos/tls_policy.h).
 *
 * The server's Certificate message is judged against what the eIM's entry holds (SGP.32 v1.3 clauses
 * 2.6.3.2 and 2.11.1.1.1): a pinned key, a pinned certificate, or a CA certificate that a path has to lead
 * to (RFC 5280 clause 6.1); or, for an RSP server's TLS (C23's direct download; SGP.32 v1.3 clause 2.6.3.1:
 * "all the TLS requirements defined in section 2.6.6 and 6.1 (and its subsections) of SGP.22 [4] SHALL
 * apply, where the IPA plays the role of the LPA"), the GSMA CI keys the card holds (path_ci). Reading a
 * certificate is the crypto library's, verifying an ECDSA signature urdos/rsp_pki.h's (the card's one way
 * to do it); every decision is made here, on what the library read, and each has one verdict.
 *
 * One certificate is read at a time and none is copied: the library's reading of it points into the caller's octets, and
 * what the walk keeps of a certificate once its reading is gone are such places and the issuer's key as a point. A
 * signature is verified with nothing read but that point. That keeps the arena's peak at one certificate or one
 * signature verification, whichever is more, whatever the length of the chain.
 *
 * The order of the questions: the entry first, on its own (an entry that can never accept is "no trust", whatever a
 * server sends, and costs no connection), then the leaf, then the path. Within the path a signature is verified only
 * when the leaf and the whole path have passed every check that needs none, and then from the anchor down, so a server
 * cannot make the card do point multiplications for a chain it would refuse anyway, and for a chain the anchor did not
 * sign it gets one.
 *
 * Of RFC 5280 clause 6.1 the path processing is built without its optional parts, as the clause allows
 * ("Clients that do not support these extensions MAY omit the corresponding steps"), and clause 4.2 decides
 * what "not supported" may mean: an extension that clause has an application recognize "MUST be processed if
 * it is recognized", so a CA certificate that carries one the policy does not process is refused, critical
 *   or not. 6.1.3 (a)(1) signature, (a)(2) validity, (a)(4) issuer name: built. (a)(3) revocation: by the
 *     CRLs the entry's policy holds (SGP.32 v1.3 clause 2.7.3), with clause 6.3.3 as revocation() says.
 *   6.1.3 (b), (c) and 6.1.4 (g) name constraints: not built; a CA certificate that has the extension is refused.
 *   6.1.3 (d) to (f), 6.1.4 (a), (b), (h) to (j), 6.1.5 (a), (b), (g) certificate policies: nothing to build, since
 *     no policy is asked for (6.1.1 (c): any-policy, (f): no explicit policy) and nothing can then fail the path
 *     except a policy constraints or inhibit anyPolicy extension, and a CA certificate that has one is refused.
 *   6.1.4 (c) to (f) and 6.1.5 (c) to (e), the working issuer name, key and algorithm: built, walking from the leaf
 *   up. 6.1.4 (k) cA, (l) and (m) path length, (n) keyCertSign, (o) and 6.1.5 (f) other critical extensions: built.
 */
#include <string.h>

#include "mbedtls/asn1.h"
#include "mbedtls/bignum.h"
#include "mbedtls/ecp.h"
#include "mbedtls/oid.h"
#include "mbedtls/pk.h"
#include "mbedtls/x509.h"
#include "mbedtls/x509_crl.h"
#include "mbedtls/x509_crt.h"

#include "urdos/der_out.h"
#include "urdos/rsp_pki.h"
#include "urdos/tls_policy.h"

/* A function kept out of its caller, so that two large frames are never on the stack together (leaf_holds). */
#if defined(__GNUC__)
#define NOT_INLINED __attribute__((noinline))
#else
#define NOT_INLINED
#endif

/*
 * RFC 5280 clause 4.2.1.6: the GeneralName alternatives that are primitive types under an implicit tag: rfc822Name [1],
 * dNSName [2] and uniformResourceIdentifier [6] (IA5String), iPAddress [7] (OCTET STRING), registeredID [8] (OBJECT
 * IDENTIFIER). DER has no constructed form of these (X.690 (02/2021) clause 10.2 for the strings, clause 8.19.1 for an
 * identifier), so an entry of one in the constructed form is no DER; the library reads it all the same (it compares the
 * tag number only), which for a dNSName would let the Common Name stand in for a dNSName that is there.
 */
#define SAN_CONTEXT_CLASS 0x80u
#define SAN_CONSTRUCTED 0x20u
#define SAN_NUMBER(tag) ((tag) & 0x1Fu)
#define SAN_DNS_NAME 2u
static const uint8_t SAN_PRIMITIVE_ONLY[] = { 1u, 2u, 6u, 7u, 8u };
/*
 * The extensions by their last arc under id-ce, { 2 5 29 } (RFC 5280 clause 4.2.1). Processed: key usage 15 (clause
 * 4.2.1.3), subject alternative name 17 (4.2.1.6), basic constraints 19 (4.2.1.9), certificate policies 32 (4.2.1.4),
 * extended key usage 37 (4.2.1.12). Recognized and not processed, so refused in a CA certificate whatever their
 * criticality: name constraints 30 (4.2.1.10), policy constraints 36 (4.2.1.11), inhibit anyPolicy 54 (4.2.1.14).
 */
static const uint8_t PROCESSED_EXTENSIONS[] = { 15u, 17u, 19u, 32u, 37u };
static const uint8_t CONSTRAINT_EXTENSIONS[] = { 30u, 36u, 54u };
static const uint8_t ID_CE[] = { 0x55, 0x1D };
/* RFC 5280 clause 4.2.1.12: id-kp-serverAuth, { id-kp 1 } (Appendix A.1 for id-kp). */
static const uint8_t OID_SERVER_AUTH[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 };
/* RFC 5280 clause 4.2.1.12: id-kp-clientAuth, { id-kp 2 }. */
static const uint8_t OID_CLIENT_AUTH[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };
/*
 * SGP.22 v2.7 Annex H (page 271): id-rsp { 2 23 146 1 }, id-rsp-cert-objects { id-rsp 2 }, id-rspRole
 * { id-rsp-cert-objects 1 }, id-rspRole-dp-tls { id-rspRole 3 }, id-rspRole-ds-tls { id-rspRole 6 }: 2.23.146.1.2.1.3
 * and 2.23.146.1.2.1.6, the content octets of each (X.690 (02/2021) clause 8.19: 2 * 40 + 23 = 103, 146 in two octets).
 */
static const uint8_t OID_ROLE_DP_TLS[] = { 0x67, 0x81, 0x12, 0x01, 0x02, 0x01, 0x03 };
static const uint8_t OID_ROLE_DS_TLS[] = { 0x67, 0x81, 0x12, 0x01, 0x02, 0x01, 0x06 };
/* RFC 5280 Appendix A.1: id-at-commonName, { id-at 3 }, with id-at { 2 5 4 }. */
static const uint8_t OID_COMMON_NAME[] = { 0x55, 0x04, 0x03 };

#define TAG_SEQUENCE URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE)
#define TAG_INTEGER URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_INTEGER)
/* trustedPublicKeyDataTls: trustedEimPkTls [0], trustedCertificateTls [1], both constructed (SGP.32 v1.3 clause 2.11.1.1.1). */
#define TAG_TRUSTED_KEY URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0u)
#define TAG_TRUSTED_CERTIFICATE URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 1u)
/* The identifier octet of a SEQUENCE: constructed (X.690 (02/2021) clause 8.9.1), universal 16 (X.680 (02/2021) Table 1). */
#define SEQUENCE_OCTET 0x30u
#define COORDINATE (URDOS_RSP_SIGNATURE_LEN / 2u)

/*
 * RFC 5246 clause 7.2.2 for each verdict. bad_certificate is "corrupt, contained signatures that did not verify", and
 * what RFC 2818 clause 3.1 ends a connection with when the name does not match (as R1 does). unsupported_certificate is
 * "of an unsupported type": an algorithm we do not take, an extension we cannot process, a usage that does not allow
 * this place. internal_error is "unrelated to the peer", which an entry without usable trust and an arena without room
 * both are; with no trust no connection is made and the alert is never sent. The same choices as the crypto library's
 * own TLS client makes from its verify flags, which is what reaches the wire if the IPAe's TLS client uses it.
 */
static const uint8_t ALERT[URDOS_TLS_VERDICTS] = {
    [URDOS_TLS_ACCEPTED] = 0u,
    [URDOS_TLS_NO_TRUST] = URDOS_TLS_ALERT_INTERNAL_ERROR,
    [URDOS_TLS_BAD_CERTIFICATE] = URDOS_TLS_ALERT_BAD_CERTIFICATE,
    [URDOS_TLS_UNSUPPORTED_CERTIFICATE] = URDOS_TLS_ALERT_UNSUPPORTED_CERTIFICATE,
    [URDOS_TLS_UNKNOWN_CA] = URDOS_TLS_ALERT_UNKNOWN_CA,
    [URDOS_TLS_CERTIFICATE_EXPIRED] = URDOS_TLS_ALERT_CERTIFICATE_EXPIRED,
    [URDOS_TLS_UNPROCESSED_EXTENSION] = URDOS_TLS_ALERT_UNSUPPORTED_CERTIFICATE,
    [URDOS_TLS_USAGE] = URDOS_TLS_ALERT_UNSUPPORTED_CERTIFICATE,
    [URDOS_TLS_NAME_MISMATCH] = URDOS_TLS_ALERT_BAD_CERTIFICATE,
    [URDOS_TLS_NOT_CHECKED] = URDOS_TLS_ALERT_INTERNAL_ERROR,
    /* RFC 5246 clause 7.2.2: certificate_revoked, "A certificate was revoked by its signer". */
    [URDOS_TLS_REVOKED] = URDOS_TLS_ALERT_CERTIFICATE_REVOKED,
};

/* What a certificate has to be good for where it stands. */
typedef enum {
    PLACE_LEAF,   /* the server's own: the key signs the handshake */
    PLACE_CA,     /* a certificate of the path above the leaf: the key verifies the signature of the one below */
    PLACE_ANCHOR  /* the entry's CA certificate: name and key are taken from it (RFC 5280 clause 6.1.1 (d)) */
} place;

/*
 * What the walk keeps of a certificate once the library's reading of it is gone: places in the caller's octets for what
 * it asks of its issuer, and its own key as a point, with which it may be the issuer of the one below.
 */
typedef struct {
    const uint8_t *tbs;
    size_t tbs_len;
    const uint8_t *signature;   /* ECDSA-Sig-Value, DER, the content of the BIT STRING */
    size_t signature_len;
    const uint8_t *issuer;
    size_t issuer_len;
    const uint8_t *serial;      /* the INTEGER's content, as a CRL entry names it (RFC 5280 clause 5.1.2.6) */
    size_t serial_len;
    urdos_rsp_public_key key;
    bool self_issued;
    bool crl_sign;              /* no key usage, or cRLSign in it (RFC 5280 clause 6.3.3 (f)) */
    /*
     * The keyIdentifier of the authority key identifier and the subject key identifier (RFC 5280 clauses 4.2.1.1 and
     * 4.2.1.2), NULL when the certificate has none: read on the path to a CI key alone (URDOS_TLS_TRUST_CI_KEYS).
     */
    const uint8_t *authority_key_id;
    size_t authority_key_id_len;
    const uint8_t *subject_key_id;
    size_t subject_key_id_len;
} kept;

uint8_t urdos_tls_policy_alert(urdos_tls_verdict verdict)
{
    return ((unsigned)verdict < URDOS_TLS_VERDICTS) ? ALERT[verdict] : URDOS_TLS_ALERT_INTERNAL_ERROR;
}

static bool same_octets(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len)
{
    return a != NULL && b != NULL && a_len == b_len && a_len != 0u && memcmp(a, b, a_len) == 0;
}

/*
 * The library's error codes are a low part of seven bits and a high part in steps of '80', added
 * (include/mbedtls/error.h). An allocation that failed is told by either part: it is the one refusal that says
 * nothing about the certificate.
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

/*
 * The library does not read a certificate with a critical extension its own table does not have, unless a callback
 * takes the extension; and it does not say which of the extensions it does read were critical. So the callback lets it
 * read on, and the one decision on extensions is made on the whole certificate, below.
 */
static int extension(void *context, mbedtls_x509_crt const *crt, mbedtls_x509_buf const *oid, int critical,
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

static bool arc_in(const unsigned char *oid, size_t oid_len, const uint8_t *arcs, size_t count)
{
    size_t i;

    if (oid_len != sizeof(ID_CE) + 1u || memcmp(oid, ID_CE, sizeof(ID_CE)) != 0) {
        return false;
    }
    for (i = 0u; i < count; i++) {
        if (oid[sizeof(ID_CE)] == arcs[i]) {
            return true;
        }
    }
    return false;
}

/*
 * RFC 5280 clause 4.2: "MUST reject the certificate if it encounters a critical extension it does not recognize or a
 * critical extension that contains information that it cannot process", and a recognized extension "MUST be
 * processed". Every extension is looked at once more for that. False: a critical one that is not one of the five the
 * policy processes. `constrained`: the certificate has one of the three constraint extensions, critical or not; that
 * refuses a CA certificate (judge) and says nothing in a leaf, where they constrain nothing (clause 4.2.1.10: name
 * constraints "MUST be used only in a CA certificate"; clauses 4.2.1.11 and 4.2.1.14: policy constraints and inhibit
 * anyPolicy "can be used in certificates issued to CAs").
 *
 * Certificate policies count as processed, critical or not: no policy is asked for (clause 6.1.1 (c) and (f)), so their
 * content cannot change the answer. The key identifiers (clauses 4.2.1.1 and 4.2.1.2: "MUST mark this extension as
 * non-critical") and everything else the library reads for itself or nobody knows are refused when critical, and passed
 * over when not, since the policy does not recognize them (policy mappings among them, which clause 4.2 asks an
 * application only to SHOULD recognize).
 *
 * The walk reads the octets the library has just read, with the library's own two functions for a tag and a BOOLEAN,
 * the ones its own reading of extensions uses: it has to see each extension exactly as the library did, which a second
 * reader of DER could get wrong in the other direction.
 */
static bool extensions_processed(const mbedtls_x509_crt *crt, bool *constrained)
{
    unsigned char *p = crt->v3_ext.p;
    const unsigned char *end;
    size_t len = 0u;

    *constrained = false;
    if (p == NULL) {
        return true;                       /* no extensions */
    }
    end = p + crt->v3_ext.len;
    if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) {
        return false;
    }
    while (p < end) {
        /* Extension ::= SEQUENCE { extnID OBJECT IDENTIFIER, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING } */
        const unsigned char *next;
        const unsigned char *oid;
        size_t oid_len = 0u;
        int critical = 0;

        if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) {
            return false;
        }
        next = p + len;
        if (mbedtls_asn1_get_tag(&p, next, &oid_len, MBEDTLS_ASN1_OID) != 0) {
            return false;
        }
        oid = p;
        p += oid_len;
        if (arc_in(oid, oid_len, CONSTRAINT_EXTENSIONS, sizeof(CONSTRAINT_EXTENSIONS))) {
            *constrained = true;
        }
        if (mbedtls_asn1_get_bool(&p, next, &critical) == 0 && critical != 0 &&
            !arc_in(oid, oid_len, PROCESSED_EXTENSIONS, sizeof(PROCESSED_EXTENSIONS))) {
            return false;
        }
        p += (size_t)(next - p);
    }
    return true;
}

/* Why the library did not read a certificate. */
static urdos_tls_verdict unread(int ret)
{
    unsigned high = (unsigned)(-ret) & 0xFF80u;

    if (no_memory(ret)) {
        return URDOS_TLS_NOT_CHECKED;
    }
    /* A version, a signature algorithm, a kind of key or a curve the build does not have: not ours, but not corrupt. */
    if (high == (unsigned)(-MBEDTLS_ERR_X509_UNKNOWN_VERSION) || high == (unsigned)(-MBEDTLS_ERR_X509_UNKNOWN_SIG_ALG) ||
        high == (unsigned)(-MBEDTLS_ERR_PK_UNKNOWN_PK_ALG) || high == (unsigned)(-MBEDTLS_ERR_PK_UNKNOWN_NAMED_CURVE)) {
        return URDOS_TLS_UNSUPPORTED_CERTIFICATE;
    }
    return URDOS_TLS_BAD_CERTIFICATE;
}

/* A subject alternative name with an entry of a primitive-only alternative in the constructed form. */
static bool alternative_name_constructed(const mbedtls_x509_crt *crt)
{
    const mbedtls_x509_sequence *alternative;
    size_t i;

    for (alternative = &crt->subject_alt_names; alternative != NULL; alternative = alternative->next) {
        unsigned tag = (unsigned)alternative->buf.tag;

        if (alternative->buf.p == NULL || (tag & SAN_CONSTRUCTED) == 0u) {
            continue;
        }
        for (i = 0u; i < sizeof(SAN_PRIMITIVE_ONLY); i++) {
            if (SAN_NUMBER(tag) == SAN_PRIMITIVE_ONLY[i]) {
                return true;
            }
        }
    }
    return false;
}

/*
 * One certificate read in place. The library takes the outer SEQUENCE and does not mind octets after it; a certificate
 * of a Certificate message is exactly its octets (RFC 5246 clause 7.4.2: opaque ASN.1Cert), and "the leaf equals it"
 * is said of whole certificates, so what is left over refuses.
 */
static urdos_tls_verdict read_certificate(mbedtls_x509_crt *crt, const uint8_t *der, size_t len)
{
    bool constrained = false;
    int ret;

    mbedtls_x509_crt_init(crt);
    if (der == NULL || len == 0u) {
        return URDOS_TLS_BAD_CERTIFICATE;
    }
    ret = mbedtls_x509_crt_parse_der_with_ext_cb(crt, der, len, 0, extension, NULL);
    if (ret != 0) {
        return unread(ret);
    }
    if (crt->raw.len != len || alternative_name_constructed(crt)) {
        return URDOS_TLS_BAD_CERTIFICATE;
    }
    if (!extensions_processed(crt, &constrained)) {
        return URDOS_TLS_UNPROCESSED_EXTENSION;
    }
    return URDOS_TLS_ACCEPTED;
}

/*
 * "Signature algorithm": ECDSA on secp256r1, brainpoolP256r1 allowed (SGP.32 v1.3 clause 2.6.3.2; the
 * identifiers are those of clause 2.6.4.2: id-ecPublicKey with one of the two named curves). Asked of every key
 * the policy relies on, by name: the build has other curves for other uses, and what the library can read is not
 * the list. The curve is given as urdos/rsp_pki.h names it, the form its signature verification takes a key in.
 */
static urdos_rsp_curve key_curve(const mbedtls_x509_crt *crt)
{
    mbedtls_ecp_group_id curve;

    if (mbedtls_pk_get_type(&crt->pk) != MBEDTLS_PK_ECKEY) {
        return URDOS_RSP_CURVE_NONE;
    }
    curve = mbedtls_ecp_keypair_get_group_id(mbedtls_pk_ec(crt->pk));
    if (curve == MBEDTLS_ECP_DP_SECP256R1) {
        return URDOS_RSP_CURVE_P256;
    }
    return (curve == MBEDTLS_ECP_DP_BP256R1) ? URDOS_RSP_CURVE_BRAINPOOL_P256R1 : URDOS_RSP_CURVE_NONE;
}

/*
 * The signature on a certificate: ECDSA with SHA-256, the one pair the client offers (SGP.22 v2.7
 * clause 2.6.6, "the client SHALL offer sha256/ecdsa in the 'supported_signature_algorithms' of
 * TLS 1.2", which SGP.32 v1.3 clause 2.6.1 carries over), and RFC 5246 clause 7.4.2 has every
 * certificate of the server signed with a pair that was offered.
 */
static bool signature_allowed(const mbedtls_x509_crt *crt)
{
    return crt->MBEDTLS_PRIVATE(sig_pk) == MBEDTLS_PK_ECDSA && crt->MBEDTLS_PRIVATE(sig_md) == MBEDTLS_MD_SHA256;
}

/*
 * Days from 1970-01-01 to a date of the Gregorian calendar, by counting: 365 days a year, one more in a year that
 * divides by 4 and not by 100, or by 400. The year counts from March so that the leap day is its last.
 */
static int64_t days_from_date(int year, int month, int day)
{
    int64_t y = (int64_t)year - ((month <= 2) ? 1 : 0);
    int64_t era = ((y >= 0) ? y : (y - 399)) / 400;
    int64_t year_of_era = y - era * 400;
    int64_t day_of_year = (153 * (int64_t)(month + ((month > 2) ? -3 : 9)) + 2) / 5 + (int64_t)day - 1;
    int64_t day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;

    return era * 146097 + day_of_era - 719468;
}

static int64_t seconds_of(const mbedtls_x509_time *t)
{
    return days_from_date(t->year, t->mon, t->day) * 86400 + (int64_t)t->hour * 3600 + (int64_t)t->min * 60 + (int64_t)t->sec;
}

/* RFC 5280 clause 4.1.2.5: the validity period is from notBefore through notAfter, inclusive. */
static bool within_validity(const mbedtls_x509_crt *crt, int64_t now)
{
    return seconds_of(&crt->valid_from) <= now && now <= seconds_of(&crt->valid_to);
}

static bool key_usage_lacks(const mbedtls_x509_crt *crt, unsigned bit)
{
    return mbedtls_x509_crt_has_ext_type(crt, MBEDTLS_X509_EXT_KEY_USAGE) && (crt->MBEDTLS_PRIVATE(key_usage) & bit) == 0u;
}

/*
 * What every certificate is asked, wherever it stands, without a signature being verified. The order is the order of
 * the verdicts when more than one thing is wrong with a certificate. `time` NULL: the dates are not asked (an entry
 * judged on its own, before any connection has a time).
 */
static urdos_tls_verdict judge(const mbedtls_x509_crt *crt, place where, const int64_t *time)
{
    const mbedtls_x509_sequence *purpose;
    bool server = false;
    bool constrained = false;

    if (key_curve(crt) == URDOS_RSP_CURVE_NONE) {
        return URDOS_TLS_UNSUPPORTED_CERTIFICATE;
    }
    /* The anchor's own signature is not part of the path (RFC 5280 clause 6.1: it "is not included"); nobody verifies it. */
    if (where != PLACE_ANCHOR && !signature_allowed(crt)) {
        return URDOS_TLS_UNSUPPORTED_CERTIFICATE;
    }
    if (where == PLACE_LEAF) {
        /* RFC 5246 clause 7.4.2: "The certificate type MUST be X.509v3" (and SGP.32 v1.3 clause 2.6.4.4: version 3). */
        if (crt->version != 3) {
            return URDOS_TLS_UNSUPPORTED_CERTIFICATE;
        }
        /*
         * RFC 5280 clause 4.2.1.3, when the extension is there: the suites are ECDHE_ECDSA, in which the key signs the
         * server's key exchange (RFC 5246 clause 7.4.2: "MUST allow the key to be used for signing"): digitalSignature.
         */
        if (key_usage_lacks(crt, MBEDTLS_X509_KU_DIGITAL_SIGNATURE)) {
            return URDOS_TLS_USAGE;
        }
        /*
         * RFC 5280 clause 4.2.1.12, when the extension is there: "MUST only be used for one of the purposes indicated",
         * and serverAuth has to be one of them. anyExtendedKeyUsage is not taken for it: "Applications that require the
         * presence of a particular purpose MAY reject certificates that include the anyExtendedKeyUsage OID but not the
         * particular OID expected", and SGP.32 v1.3 Table 5 has the eIM's TLS certificate name serverAuth and clientAuth
         * and "not contain any other extended key usage".
         */
        if (mbedtls_x509_crt_has_ext_type(crt, MBEDTLS_X509_EXT_EXTENDED_KEY_USAGE)) {
            for (purpose = &crt->ext_key_usage; purpose != NULL; purpose = purpose->next) {
                if (same_octets(purpose->buf.p, purpose->buf.len, OID_SERVER_AUTH, sizeof(OID_SERVER_AUTH))) {
                    server = true;
                }
            }
            if (!server) {
                return URDOS_TLS_USAGE;
            }
        }
    } else {
        /* RFC 5280 clause 4.2: the constraints are recognized, so a CA certificate that has one is processed or refused. */
        if (!extensions_processed(crt, &constrained) || constrained) {
            return URDOS_TLS_UNPROCESSED_EXTENSION;
        }
        /*
         * RFC 5280 clause 6.1.4 (k): basicConstraints with cA TRUE, which the library notes only when it read the
         * extension saying so (a version 1 or 2 certificate has none and is refused, as the step allows), and (n):
         * keyCertSign when there is a key usage extension. Asked of the anchor as well: SGP.32 v1.3 clause 2.11.1.1.1
         * has a CA certificate carry cA TRUE, and clause 4.2.1.9 of RFC 5280 forbids verifying a certificate's
         * signature with a key that has not got it.
         */
        if (crt->MBEDTLS_PRIVATE(ca_istrue) == 0) {
            return URDOS_TLS_USAGE;
        }
        if (key_usage_lacks(crt, MBEDTLS_X509_KU_KEY_CERT_SIGN)) {
            return URDOS_TLS_USAGE;
        }
    }
    /*
     * RFC 5280 clause 6.1.3 (a)(2), for the certificates of the path; the anchor is none of them, and its dates are
     * not held against an entry the card was given to trust (clause 6.2 leaves that to the implementation).
     */
    if (where != PLACE_ANCHOR && time != NULL && !within_validity(crt, *time)) {
        return URDOS_TLS_CERTIFICATE_EXPIRED;
    }
    return URDOS_TLS_ACCEPTED;
}

/*
 * Whether an entry of this kind can ever accept a chain, judged on the entry alone: a SubjectPublicKeyInfo the policy
 * can use, a certificate that would pass as the leaf on its pin apart from its dates and its name, or a CA certificate
 * that can be the anchor of a path. Anything else is "no trust" before a server is asked anything.
 */
static urdos_tls_verdict entry_usable(urdos_tls_trust kind, const uint8_t *anchor, size_t len)
{
    urdos_tls_verdict verdict = URDOS_TLS_NO_TRUST;
    mbedtls_x509_crt crt;

    if (anchor == NULL || len == 0u) {
        return URDOS_TLS_NO_TRUST;
    }
    if (kind == URDOS_TLS_TRUST_PUBLIC_KEY) {
        mbedtls_pk_context pk;
        unsigned char *p = (unsigned char *)(uintptr_t)anchor;
        mbedtls_ecp_group_id curve = MBEDTLS_ECP_DP_NONE;
        int ret;

        mbedtls_pk_init(&pk);
        ret = mbedtls_pk_parse_subpubkey(&p, p + len, &pk);
        if (ret == 0 && p == anchor + len && mbedtls_pk_get_type(&pk) == MBEDTLS_PK_ECKEY) {
            curve = mbedtls_ecp_keypair_get_group_id(mbedtls_pk_ec(pk));
        }
        mbedtls_pk_free(&pk);
        if (no_memory(ret)) {
            return URDOS_TLS_NOT_CHECKED;
        }
        return (curve == MBEDTLS_ECP_DP_SECP256R1 || curve == MBEDTLS_ECP_DP_BP256R1) ? URDOS_TLS_ACCEPTED : URDOS_TLS_NO_TRUST;
    }
    if (kind == URDOS_TLS_TRUST_CERTIFICATE || kind == URDOS_TLS_TRUST_CA) {
        verdict = read_certificate(&crt, anchor, len);
        if (verdict == URDOS_TLS_ACCEPTED) {
            verdict = judge(&crt, (kind == URDOS_TLS_TRUST_CA) ? PLACE_ANCHOR : PLACE_LEAF, NULL);
        }
        mbedtls_x509_crt_free(&crt);
    }
    if (verdict == URDOS_TLS_NOT_CHECKED || verdict == URDOS_TLS_ACCEPTED) {
        return verdict;
    }
    return URDOS_TLS_NO_TRUST;
}

static uint8_t lower(uint8_t c)
{
    return (c >= (uint8_t)'A' && c <= (uint8_t)'Z') ? (uint8_t)(c + ((uint8_t)'a' - (uint8_t)'A')) : c;
}

/* RFC 5280 clause 7.2: DNS names are compared without regard to case; these are ASCII (an IDN is in its ACE form). */
static bool same_letters(const uint8_t *a, const uint8_t *b, size_t len)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        if (lower(a[i]) != lower(b[i])) {
            return false;
        }
    }
    return true;
}

static bool letter_or_digit(uint8_t c)
{
    return (c >= (uint8_t)'a' && c <= (uint8_t)'z') || (c >= (uint8_t)'A' && c <= (uint8_t)'Z') || (c >= (uint8_t)'0' && c <= (uint8_t)'9');
}

/*
 * The wildcard of a presented name, if it has one that counts. RFC 2818 clause 3.1: the asterisk "is considered to
 * match any single domain name component or component fragment", and SGP.32 v1.3 Table 5 allows it "as allowed by RFC
 * 2818". What the clause leaves open is decided as the outside reference of the tests, OpenSSL 3.5's verify_hostname,
 * answers it, case by case (tools/vectors/tls_policy.py asks it every row): one asterisk, in the first label only, at
 * that label's start or end; not in a label that begins "xn--" (an A-label); at least two dots after it, so that no
 * wildcard stands for a whole name under a single label; and the name otherwise made of letters, digits, hyphens and
 * dots, no label beginning or ending with a hyphen, none empty. Without one that counts, an asterisk is a character
 * like any other, which no host the policy matches has. Returns the asterisk's place, or `len` for none.
 */
static size_t wildcard_of(const uint8_t *name, size_t len)
{
    size_t star = len;
    size_t dots = 0u;
    bool label_start = true;
    bool hyphen = false;
    bool a_label = false;
    size_t i;

    for (i = 0u; i < len; i++) {
        uint8_t c = name[i];

        if (c == (uint8_t)'*') {
            bool at_end = i + 1u == len || name[i + 1u] == (uint8_t)'.';

            if (star != len || a_label || dots != 0u || (!label_start && !at_end)) {
                return len;
            }
            star = i;
            label_start = false;
        } else if (letter_or_digit(c)) {
            if (label_start && len - i >= 4u && same_letters(&name[i], (const uint8_t *)"xn--", 4u)) {
                a_label = true;
            }
            label_start = false;
            hyphen = false;
        } else if (c == (uint8_t)'.') {
            if (label_start || hyphen) {
                return len;
            }
            label_start = true;
            dots++;
        } else if (c == (uint8_t)'-') {
            if (label_start) {
                return len;
            }
            hyphen = true;
        } else {
            return len;
        }
    }
    return (label_start || hyphen || dots < 2u) ? len : star;
}

/*
 * A name with its wildcard at `star` against the host: what is before and after the asterisk is the host's own first
 * and last octets, and what the asterisk stands for is letters, digits and hyphens of the first label. A whole-label
 * asterisk stands for at least one octet, a partial one for any number. A partial asterisk does not match a host whose
 * first label is an A-label ("xn--"), whose letters it would cut apart.
 */
static bool wildcard_matches(const uint8_t *name, size_t len, size_t star, const uint8_t *host, size_t host_len)
{
    size_t prefix = star;
    size_t suffix = len - star - 1u;
    size_t i;

    if (host_len < prefix + suffix || !same_letters(name, host, prefix) ||
        !same_letters(name + star + 1u, host + host_len - suffix, suffix)) {
        return false;
    }
    if (prefix == 0u && suffix > 0u && name[star + 1u] == (uint8_t)'.') {
        if (host_len == prefix + suffix) {
            return false;
        }
    } else if (host_len >= 4u && same_letters(host, (const uint8_t *)"xn--", 4u)) {
        return false;
    }
    for (i = prefix; i < host_len - suffix; i++) {
        if (!letter_or_digit(host[i]) && host[i] != (uint8_t)'-') {
            return false;
        }
    }
    return true;
}

/*
 * A name of the certificate, as many octets as it has, against the host. An address is no host name: RFC 2818 clause
 * 3.1 has an IP address matched by an iPAddress entry, which is not built, because the entry's eimFqdn is a name (SGP.32
 * v1.3 clause 2.11.1.1.1); so a host of digits and dots, or with a colon, matches nothing. A host with an asterisk or a
 * NUL is no name to connect to and matches nothing either. Without a wildcard that counts, the names are compared octet
 * for octet without regard to case.
 */
static bool name_matches(const uint8_t *presented, size_t presented_len, const uint8_t *host, size_t host_len)
{
    bool address = true;
    size_t star;
    size_t i;

    /* The caller has seen to the host: it is there and no longer than a host may be. */
    if (presented == NULL || presented_len == 0u) {
        return false;
    }
    for (i = 0u; i < host_len; i++) {
        if (host[i] == (uint8_t)'*' || host[i] == (uint8_t)':' || host[i] == 0u) {
            return false;
        }
        if (host[i] != (uint8_t)'.' && (host[i] < (uint8_t)'0' || host[i] > (uint8_t)'9')) {
            address = false;
        }
    }
    if (address) {
        return false;
    }
    star = wildcard_of(presented, presented_len);
    if (star != presented_len) {
        return wildcard_matches(presented, presented_len, star, host, host_len);
    }
    return presented_len == host_len && same_letters(presented, host, host_len);
}

/*
 * The Common Name RFC 2818 clause 3.1 means by "the (most specific) Common Name": the last one of the subject as it is
 * encoded, a name being written from the least specific attribute to the most. Read when it is a PrintableString, a
 * UTF8String (the two RFC 5280 clause 7.1 makes mandatory) or an IA5String; another string type gives no name.
 */
static bool common_name(const mbedtls_x509_crt *crt, const uint8_t **value, size_t *len)
{
    const mbedtls_x509_name *attribute;
    bool found = false;

    for (attribute = &crt->subject; attribute != NULL; attribute = attribute->next) {
        if (same_octets(attribute->oid.p, attribute->oid.len, OID_COMMON_NAME, sizeof(OID_COMMON_NAME))) {
            found = attribute->val.tag == MBEDTLS_ASN1_PRINTABLE_STRING || attribute->val.tag == MBEDTLS_ASN1_UTF8_STRING ||
                    attribute->val.tag == MBEDTLS_ASN1_IA5_STRING;
            *value = attribute->val.p;
            *len = attribute->val.len;
        }
    }
    return found;
}

/* The three ways the leaf is held to the entry's names. */
static bool identity_holds(const mbedtls_x509_crt *crt, const urdos_tls_policy *policy)
{
    const mbedtls_x509_sequence *alternative;
    const uint8_t *cn = NULL;
    size_t cn_len = 0u;
    bool has_cn = common_name(crt, &cn, &cn_len);
    bool id_usable = policy->eim_id != NULL && policy->eim_id_len != 0u && policy->eim_id_len <= URDOS_TLS_EIM_ID_MAX &&
                     memchr(policy->eim_id, 0, policy->eim_id_len) == NULL;
    /* SGP.32 v1.3 clause 2.6.4.4: "CN=<eIMiD>". An identifier is compared octet for octet. */
    bool cn_is_id = has_cn && id_usable && same_octets(cn, cn_len, policy->eim_id, policy->eim_id_len);
    bool cn_is_host;
    bool dns_names = false;
    bool dns_is_host = false;
    bool rfc2818;

    /* The name the connection was opened to is there in every mode: without one nothing was connected to. */
    if (policy->host == NULL || policy->host_len == 0u || policy->host_len > URDOS_TLS_HOST_MAX) {
        return false;
    }
    cn_is_host = has_cn && name_matches(cn, cn_len, policy->host, policy->host_len);
    if (policy->identity == URDOS_TLS_IDENTITY_CN) {
        /* R1, measured: the CN is the stored eimId or matches the host; the SAN changed no result. */
        return cn_is_id || cn_is_host;
    }
    /*
     * RFC 2818 clause 3.1: "If a subjectAltName extension of type dNSName is present, that MUST be used as the
     * identity. Otherwise, the (most specific) Common Name field"; "a match in any one of the set is considered
     * acceptable". A dNSName in the constructed form never gets here (read_certificate).
     */
    for (alternative = &crt->subject_alt_names; alternative != NULL; alternative = alternative->next) {
        unsigned tag = (unsigned)alternative->buf.tag;

        if (alternative->buf.p != NULL && (tag & 0xC0u) == SAN_CONTEXT_CLASS && SAN_NUMBER(tag) == SAN_DNS_NAME) {
            dns_names = true;
            if (name_matches(alternative->buf.p, alternative->buf.len, policy->host, policy->host_len)) {
                dns_is_host = true;
            }
        }
    }
    rfc2818 = dns_names ? dns_is_host : cn_is_host;
    if (policy->identity == URDOS_TLS_IDENTITY_STRICT) {
        return rfc2818 && cn_is_id;
    }
    return rfc2818;
}

/*
 * An INTEGER of ECDSA-Sig-Value as an octet string of the order's length (BSI TR-03111 v2.1 clause 5.2.1, the form
 * urdos_rsp_signature_verify takes). In DER: not negative, and the shortest form (X.690 (02/2021) clause 8.3.2), so
 * that one signature has one encoding.
 */
static bool coordinate(const urdos_der_item *item, uint8_t out[COORDINATE])
{
    const uint8_t *value = item->value;
    size_t len = item->length;

    if (item->tag != TAG_INTEGER || len == 0u || (value[0] & 0x80u) != 0u) {
        return false;
    }
    if (len > 1u && value[0] == 0x00u) {
        if ((value[1] & 0x80u) == 0u) {
            return false;
        }
        value++;
        len--;
    }
    if (len > COORDINATE) {
        return false;
    }
    memset(out, 0, COORDINATE - len);
    memcpy(out + (COORDINATE - len), value, len);
    return true;
}

/* ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } (RFC 5480 Appendix A, by RFC 5758 clause 3.2) as R || S. */
static bool signature_octets(const uint8_t *der, size_t len, uint8_t rs[URDOS_RSP_SIGNATURE_LEN])
{
    urdos_der_item sequence;
    urdos_der_item number;
    size_t at = 0u;

    if (der == NULL || urdos_der_in_whole(der, len, TAG_SEQUENCE, &sequence) != URDOS_DER_FITS) {
        return false;
    }
    return urdos_der_in_next(sequence.value, sequence.length, &at, &number) == URDOS_DER_IN_ITEM && coordinate(&number, rs) &&
           urdos_der_in_next(sequence.value, sequence.length, &at, &number) == URDOS_DER_IN_ITEM && coordinate(&number, rs + COORDINATE) &&
           at == sequence.length;
}

/*
 * RFC 5280 clause 6.1.3 (a)(1): the signature of a certificate under its issuer's key, verified by urdos/rsp_pki.h on
 * the TBSCertificate's octets (SHA-256, signature_allowed). A signature value that is no ECDSA-Sig-Value in DER is a
 * corrupt certificate.
 */
static urdos_tls_verdict signed_with(const kept *below, const urdos_rsp_public_key *key)
{
    uint8_t rs[URDOS_RSP_SIGNATURE_LEN];
    urdos_rsp_verdict verdict;

    if (!signature_octets(below->signature, below->signature_len, rs)) {
        return URDOS_TLS_BAD_CERTIFICATE;
    }
    verdict = urdos_rsp_signature_verify(key, below->tbs, below->tbs_len, NULL, 0u, rs, sizeof(rs));
    if (verdict == URDOS_RSP_OK) {
        return URDOS_TLS_ACCEPTED;
    }
    return (verdict == URDOS_RSP_NOT_CHECKED) ? URDOS_TLS_NOT_CHECKED : URDOS_TLS_BAD_CERTIFICATE;
}

/* The key of a certificate that key_curve took, as the uncompressed point urdos_rsp_signature_verify takes. */
static bool point_of(const mbedtls_x509_crt *crt, urdos_rsp_public_key *key)
{
    size_t len = 0u;

    memset(key, 0, sizeof(*key));
    key->curve = (uint8_t)key_curve(crt);
    return key->curve != (uint8_t)URDOS_RSP_CURVE_NONE &&
           mbedtls_ecp_write_public_key(mbedtls_pk_ec(crt->pk), MBEDTLS_ECP_PF_UNCOMPRESSED, &len, key->point, sizeof(key->point)) == 0 &&
           len == sizeof(key->point);
}

static bool keep(kept *level, const mbedtls_x509_crt *crt)
{
    level->tbs = crt->tbs.p;
    level->tbs_len = crt->tbs.len;
    level->signature = crt->MBEDTLS_PRIVATE(sig).p;
    level->signature_len = crt->MBEDTLS_PRIVATE(sig).len;
    level->issuer = crt->issuer_raw.p;
    level->issuer_len = crt->issuer_raw.len;
    level->serial = crt->serial.p;
    level->serial_len = crt->serial.len;
    level->crl_sign = !key_usage_lacks(crt, MBEDTLS_X509_KU_CRL_SIGN);
    /* RFC 5280 clause 6.1: self-issued, "the same DN appears in the subject and issuer fields". */
    level->self_issued = same_octets(crt->issuer_raw.p, crt->issuer_raw.len, crt->subject_raw.p, crt->subject_raw.len);
    level->authority_key_id = (crt->authority_key_id.keyIdentifier.len != 0u) ? crt->authority_key_id.keyIdentifier.p : NULL;
    level->authority_key_id_len = (level->authority_key_id != NULL) ? crt->authority_key_id.keyIdentifier.len : 0u;
    level->subject_key_id = (crt->subject_key_id.len != 0u) ? crt->subject_key_id.p : NULL;
    level->subject_key_id_len = (level->subject_key_id != NULL) ? crt->subject_key_id.len : 0u;
    return point_of(crt, &level->key);
}

/*
 * RFC 5280 clause 6.1.4 (l) and (m), read from below: a pathLenConstraint is "the maximum number of non-self-issued
 * intermediate certificates that may follow this certificate" (clause 4.2.1.9), the last certificate of the path not
 * counted. The library keeps the constraint one higher, and zero for none.
 */
static bool path_length_holds(int constraint, unsigned followers)
{
    return constraint <= 0 || followers <= (unsigned)(constraint - 1);
}

/*
 * The issuer of the certificate at `at` of the path, as a CRL is held to it: the next certificate of the path, or the
 * anchor above the last one.
 */
static const kept *issuer_of(const kept *level, size_t top, const kept *anchor, size_t at)
{
    return (at == top) ? anchor : &level[at + 1u];
}

/* Whether a CRL entry names the certificate: by its serial number, the issuer being the CRL's (RFC 5280 clause 5.3.3). */
static bool listed(const mbedtls_x509_crl *crl, const kept *certificate)
{
    const mbedtls_x509_crl_entry *entry;

    for (entry = &crl->entry; entry != NULL && entry->serial.len != 0u; entry = entry->next) {
        if (same_octets(entry->serial.p, entry->serial.len, certificate->serial, certificate->serial_len)) {
            return true;
        }
    }
    return false;
}

/*
 * RFC 5280 clause 6.3.3 for each certificate of the path, with the CRLs the policy holds, one read at a time. Of the
 * clause: no distribution points are read and no deltas used, so every CRL is taken as "not specified in a distribution
 * point but issued by the certificate issuer" (the clause's last paragraph), with all reasons; (b)(1) the CRL's issuer
 * is the certificate's issuer, by its encoding as the path chains names; (b)(2), (c) and the delta, indirect and
 * scoped CRLs, which "Conforming applications are not required to support" (clause 5): the library reads no CRL with a
 * critical extension (an issuing distribution point and a delta CRL indicator are critical, clauses 5.2.4 and 5.2.5),
 * and a CRL it does not read is no CRL of any issuer; (f) the issuer's key is the one the path verified, with cRLSign
 * when it has a key usage; (g) the CRL's signature as a certificate's (ECDSA with SHA-256 under that key); (j) an entry
 * of the certificate's serial number: revoked, whatever its reason code ("the 'Hold' state is not considered", SGP.32
 * v1.3 clause 2.7.3; removeFromCRL is a delta CRL's only, clause 5.3.1).
 *
 * (a) asks for a current CRL when the time is past nextUpdate. The card has no way to fetch one; a
 * CRL out of date, or one with no time to hold it to, still revokes what it lists (a listed
 * certificate "SHALL be considered as definitively revoked", SGP.32 v1.3 clause 2.7.3), and leaves
 * an unlisted certificate's status undetermined: accepted, and the report says revocation was not
 * checked. A CRL that does not verify under the issuer's key is not that issuer's and says nothing.
 */
static urdos_tls_verdict revocation(const urdos_tls_policy *policy, const kept *level, size_t top, const kept *anchor, uint8_t *depth,
                                    bool *checked)
{
    bool current[URDOS_TLS_PATH_MAX] = { false };
    urdos_der_item item;
    size_t from = 0u;
    size_t start = 0u;
    size_t revoked = URDOS_TLS_PATH_MAX;
    size_t at;

    *checked = false;
    if (policy->crls == NULL || policy->crls_len == 0u) {
        return URDOS_TLS_ACCEPTED;
    }
    /* What is not a DER SEQUENCE ends what the item holds: the CRLs before it are still used. */
    while (urdos_der_in_next(policy->crls, policy->crls_len, &from, &item) == URDOS_DER_IN_ITEM && item.tag == TAG_SEQUENCE) {
        mbedtls_x509_crl crl;
        urdos_tls_verdict verdict = URDOS_TLS_ACCEPTED;
        int ret;

        mbedtls_x509_crl_init(&crl);
        ret = mbedtls_x509_crl_parse_der(&crl, policy->crls + start, from - start);
        start = from;
        if (ret != 0) {
            mbedtls_x509_crl_free(&crl);
            if (no_memory(ret)) {
                return URDOS_TLS_NOT_CHECKED;
            }
            continue;
        }
        for (at = 0u; at <= top && verdict == URDOS_TLS_ACCEPTED; at++) {
            const kept *issuer = issuer_of(level, top, anchor, at);
            kept signed_crl;

            if (!same_octets(level[at].issuer, level[at].issuer_len, crl.issuer_raw.p, crl.issuer_raw.len) || !issuer->crl_sign ||
                crl.MBEDTLS_PRIVATE(sig_pk) != MBEDTLS_PK_ECDSA || crl.MBEDTLS_PRIVATE(sig_md) != MBEDTLS_MD_SHA256) {
                continue;
            }
            memset(&signed_crl, 0, sizeof(signed_crl));
            signed_crl.tbs = crl.tbs.p;
            signed_crl.tbs_len = crl.tbs.len;
            signed_crl.signature = crl.MBEDTLS_PRIVATE(sig).p;
            signed_crl.signature_len = crl.MBEDTLS_PRIVATE(sig).len;
            verdict = signed_with(&signed_crl, &issuer->key);
            if (verdict == URDOS_TLS_BAD_CERTIFICATE) {
                verdict = URDOS_TLS_ACCEPTED;   /* not the issuer's CRL */
                continue;
            }
            if (verdict != URDOS_TLS_ACCEPTED) {
                break;                          /* not checked: no memory to verify */
            }
            /* Every CRL is read: the certificate named is the one nearest the leaf, whatever the order they are held in. */
            if (listed(&crl, &level[at])) {
                revoked = (at < revoked) ? at : revoked;
                continue;
            }
            /* RFC 5280 clauses 5.1.2.4 and 5.1.2.5: issued at thisUpdate, the next one due by nextUpdate. */
            if (policy->has_time && crl.next_update.year != 0 && seconds_of(&crl.this_update) <= policy->now &&
                policy->now <= seconds_of(&crl.next_update)) {
                current[at] = true;
            }
        }
        mbedtls_x509_crl_free(&crl);
        if (verdict != URDOS_TLS_ACCEPTED) {
            return verdict;
        }
    }
    if (revoked < URDOS_TLS_PATH_MAX) {
        *depth = (uint8_t)revoked;
        return URDOS_TLS_REVOKED;
    }
    for (at = 0u; at <= top; at++) {
        if (!current[at]) {
            return URDOS_TLS_ACCEPTED;
        }
    }
    *checked = true;
    return URDOS_TLS_ACCEPTED;
}

/*
 * The path from the leaf to the entry's CA certificate (RFC 5280 clause 6.1). The certificates come
 * in the order of the Certificate message, each certifying the one before it (RFC 5246 clause 7.4.2),
 * and the path ends at the first of them that the anchor issued; what the message holds beyond that
 * is not looked at, the anchor's own certificate included, which a server may send or leave out.
 *
 * Two passes. The first goes up from the leaf and asks everything that needs no signature: that each next certificate
 * is the issuer by name and a CA where it stands, until one names the anchor as its issuer. Only a path that got there
 * has its signatures verified, in the second pass and from the anchor down: a chain the anchor's key did not sign costs
 * one verification, however many certificates a server made up below it.
 *
 * Names are chained by their encoding. RFC 5280 clause 7.1 compares them after a string preparation that is not built;
 * clause 4.1.2.6 has a CA's subject "encoded in the same way as it is encoded in the issuer field" of what it issues,
 * so names that differ in encoding only are refused here where the clause would take them, and nothing else changes.
 * The key identifiers are not read either: a CA of the right name and another key fails on the signature.
 */
static urdos_tls_verdict path(const urdos_tls_policy *policy, const urdos_tls_certificate *chain, size_t chain_len, const kept *leaf,
                              uint8_t *depth, bool *revocation_checked)
{
    kept level[URDOS_TLS_PATH_MAX];
    mbedtls_x509_crt crt;
    urdos_tls_verdict verdict;
    urdos_rsp_public_key anchor_key;
    kept anchor;
    const uint8_t *anchor_subject;
    size_t anchor_subject_len;
    int anchor_path_length;
    unsigned followers = 0u;
    size_t top = 0u;
    size_t at;

    /* The anchor, judged already (entry_usable); read once more for its name, its key and its path length. */
    verdict = read_certificate(&crt, policy->anchor, policy->anchor_len);
    if (verdict == URDOS_TLS_ACCEPTED && !point_of(&crt, &anchor_key)) {
        verdict = URDOS_TLS_NO_TRUST;
    }
    anchor_subject = crt.subject_raw.p;
    anchor_subject_len = crt.subject_raw.len;
    anchor_path_length = crt.MBEDTLS_PRIVATE(max_pathlen);
    memset(&anchor, 0, sizeof(anchor));
    anchor.crl_sign = verdict == URDOS_TLS_ACCEPTED && !key_usage_lacks(&crt, MBEDTLS_X509_KU_CRL_SIGN);
    mbedtls_x509_crt_free(&crt);
    if (verdict != URDOS_TLS_ACCEPTED) {
        return (verdict == URDOS_TLS_NOT_CHECKED) ? URDOS_TLS_NOT_CHECKED : URDOS_TLS_NO_TRUST;
    }

    level[0] = *leaf;
    while (!same_octets(level[top].issuer, level[top].issuer_len, anchor_subject, anchor_subject_len)) {
        /* The next certificate of the message has to be the issuer (clause 6.1.3 (a)(4)), and a CA where it stands. */
        *depth = (uint8_t)top;
        if (top + 1u >= chain_len || top + 1u >= URDOS_TLS_PATH_MAX) {
            return URDOS_TLS_UNKNOWN_CA;
        }
        verdict = read_certificate(&crt, chain[top + 1u].der, chain[top + 1u].len);
        if (verdict != URDOS_TLS_ACCEPTED) {
            *depth = (uint8_t)(top + 1u);
        } else if (!same_octets(level[top].issuer, level[top].issuer_len, crt.subject_raw.p, crt.subject_raw.len)) {
            verdict = URDOS_TLS_UNKNOWN_CA;
        } else {
            *depth = (uint8_t)(top + 1u);
            verdict = judge(&crt, PLACE_CA, policy->has_time ? &policy->now : NULL);
            if (verdict == URDOS_TLS_ACCEPTED && !path_length_holds(crt.MBEDTLS_PRIVATE(max_pathlen), followers)) {
                verdict = URDOS_TLS_USAGE;
            }
        }
        if (verdict == URDOS_TLS_ACCEPTED && !keep(&level[top + 1u], &crt)) {
            verdict = URDOS_TLS_UNSUPPORTED_CERTIFICATE;
        }
        if (verdict == URDOS_TLS_ACCEPTED && !level[top + 1u].self_issued) {
            followers++;
        }
        mbedtls_x509_crt_free(&crt);
        if (verdict != URDOS_TLS_ACCEPTED) {
            return verdict;
        }
        top++;
    }
    /*
     * A path length constraint of the anchor's is applied as one of a CA of the path is, which clause 6.2 leaves to the
     * implementation: an intermediate CA that may have none below it does not get one by being the entry.
     */
    if (!path_length_holds(anchor_path_length, followers)) {
        *depth = (uint8_t)(top + 1u);
        return URDOS_TLS_USAGE;
    }

    /*
     * Clause 6.1.3 (a)(1), the anchor's key first (clause 6.1.2 (h)). A signature that does not verify under a key of
     * the right name ends it: no other certificate of the message is tried in that place.
     */
    for (at = top + 1u; at-- > 0u;) {
        *depth = (uint8_t)at;
        verdict = signed_with(&level[at], (at == top) ? &anchor_key : &level[at + 1u].key);
        if (verdict != URDOS_TLS_ACCEPTED) {
            return verdict;
        }
    }
    /* Clause 6.1.3 (a)(3), once the whole path is known good: a CRL is verified only for a path that is otherwise accepted. */
    anchor.key = anchor_key;
    verdict = revocation(policy, level, top, &anchor, depth, revocation_checked);
    if (verdict != URDOS_TLS_ACCEPTED) {
        return verdict;
    }
    /* For an acceptance: the last certificate of the message that the path went through. */
    *depth = (uint8_t)top;
    return URDOS_TLS_ACCEPTED;
}

/* ---- the path to a CI key (URDOS_TLS_TRUST_CI_KEYS) ---- */

/*
 * A CI key the policy can verify with: an identifier of 1 to URDOS_RSP_KEY_ID_MAX octets (the record holds at most 20,
 * the SHA-1 form of RFC 5280 clause 4.2.1.2 (1)) and a curve of the two the card computes on (SGP.22 v2.7 clause
 * 2.6.7.1; FRP256V1 is not built, urdos/rsp_pki.h).
 */
static bool ci_key_usable(const urdos_rsp_ci_key *key)
{
    return key->key_id != NULL && key->key_id_len != 0u && key->key_id_len <= URDOS_RSP_KEY_ID_MAX &&
           (key->key.curve == (uint8_t)URDOS_RSP_CURVE_P256 || key->key.curve == (uint8_t)URDOS_RSP_CURVE_BRAINPOOL_P256R1);
}

static size_t ci_count_of(const urdos_tls_policy *policy)
{
    if (policy->ci_keys == NULL) {
        return 0u;
    }
    return (policy->ci_count > URDOS_TLS_CI_KEYS_MAX) ? URDOS_TLS_CI_KEYS_MAX : policy->ci_count;
}

/* The entry under URDOS_TLS_TRUST_CI_KEYS: a role the policy knows and one CI key at least that it can use. */
static urdos_tls_verdict ci_entry_usable(const urdos_tls_policy *policy)
{
    size_t i;

    if (policy->rsp_role > (uint8_t)URDOS_TLS_ROLE_DS_TLS) {
        return URDOS_TLS_NO_TRUST;
    }
    for (i = 0u; i < ci_count_of(policy); i++) {
        if (ci_key_usable(&policy->ci_keys[i])) {
            return URDOS_TLS_ACCEPTED;
        }
    }
    return URDOS_TLS_NO_TRUST;
}

/* The CI key whose identifier the certificate's authorityKeyIdentifier names, or NULL. */
static const urdos_rsp_ci_key *ci_named(const urdos_tls_policy *policy, const kept *certificate)
{
    size_t i;

    for (i = 0u; i < ci_count_of(policy); i++) {
        const urdos_rsp_ci_key *key = &policy->ci_keys[i];

        if (ci_key_usable(key) && same_octets(certificate->authority_key_id, certificate->authority_key_id_len, key->key_id, key->key_id_len)) {
            return key;
        }
    }
    return NULL;
}

/*
 * SGP.22 v2.7 clause 4.5.2.2 (page 150), the rows of CERT.DP.TLS and CERT.DS.TLS, asked of the leaf: "The extension 'Key
 * usage' SHALL be set to 'digitalSignature (0)'", "The extension 'extended key usage' SHALL be set to 'id-kp-serverAuth'
 * and 'id-kp-clientAuth', and no other extended key usage", "The extension 'Certificate Policies', if present, SHALL be
 * set with the OID 'id-rspRole-dp-tls'" (or 'id-rspRole-ds-tls'). A row that fails is a usage the certificate does not
 * allow here.
 */
static bool rsp_rows_hold(const mbedtls_x509_crt *crt, uint8_t role)
{
    const mbedtls_x509_sequence *item;
    const uint8_t *role_oid = (role == (uint8_t)URDOS_TLS_ROLE_DS_TLS) ? OID_ROLE_DS_TLS : OID_ROLE_DP_TLS;
    bool server = false;
    bool client = false;
    bool other = false;
    bool named = false;

    if (!mbedtls_x509_crt_has_ext_type(crt, MBEDTLS_X509_EXT_KEY_USAGE) ||
        (crt->MBEDTLS_PRIVATE(key_usage) & MBEDTLS_X509_KU_DIGITAL_SIGNATURE) == 0u) {
        return false;
    }
    if (!mbedtls_x509_crt_has_ext_type(crt, MBEDTLS_X509_EXT_EXTENDED_KEY_USAGE)) {
        return false;
    }
    for (item = &crt->ext_key_usage; item != NULL; item = item->next) {
        if (same_octets(item->buf.p, item->buf.len, OID_SERVER_AUTH, sizeof(OID_SERVER_AUTH))) {
            server = true;
        } else if (same_octets(item->buf.p, item->buf.len, OID_CLIENT_AUTH, sizeof(OID_CLIENT_AUTH))) {
            client = true;
        } else {
            other = true;
        }
    }
    if (!server || !client || other) {
        return false;
    }
    if (!mbedtls_x509_crt_has_ext_type(crt, MBEDTLS_X509_EXT_CERTIFICATE_POLICIES)) {
        return true;
    }
    for (item = &crt->certificate_policies; item != NULL; item = item->next) {
        if (same_octets(item->buf.p, item->buf.len, role_oid, sizeof(OID_ROLE_DP_TLS))) {
            named = true;
        }
    }
    return named;
}

/*
 * The path from the leaf to a CI key (URDOS_TLS_TRUST_CI_KEYS; RFC 5280 clause 6.1 with the anchor of urdos/tls_policy.h).
 * SGP.22 v2.7 clause 4.5.2.2 (page 149): "Certificate path validation SHALL follow the process defined in RFC 5280 [17],
 * using the Subject Key Identifier and Authority Key Identifier fields. As a consequence Certificates SHALL have the
 * 'Subject Key Identifier' and 'Authority Key Identifier' extensions set, except the GSMA CI certificate". So each
 * certificate of the path carries an authorityKeyIdentifier; the first whose identifier is a CI key's ends the path at
 * that key (in this version the TLS certificates "always chain to the GSMA CI", the NOTE of the same page: the leaf
 * itself, as the SGP.26 ones do); below it, the next certificate of the message is the issuer by name, as path() has
 * it, and by key identifier: its subjectKeyIdentifier is the authorityKeyIdentifier of the one below.
 *
 * As in path(), every check that needs no signature first, then the signatures from the CI key down: a chain that names
 * no CI key the card holds costs no point multiplication. No CRL is read: the card holds none of a CI (platform item
 * EIM_TLS_CRL is the eIM's TLS CA's), and clause 4.5.2.2 allows that ("might not have been provided with the latest
 * CRL"); the report says revocation was not checked.
 */
static urdos_tls_verdict path_ci(const urdos_tls_policy *policy, const urdos_tls_certificate *chain, size_t chain_len, const kept *leaf,
                                 uint8_t *depth)
{
    kept level[URDOS_TLS_PATH_MAX];
    mbedtls_x509_crt crt;
    urdos_tls_verdict verdict;
    const urdos_rsp_ci_key *ci;
    unsigned followers = 0u;
    size_t top = 0u;
    size_t at;

    level[0] = *leaf;
    for (;;) {
        *depth = (uint8_t)top;
        if (level[top].authority_key_id == NULL) {
            return URDOS_TLS_UNKNOWN_CA;
        }
        ci = ci_named(policy, &level[top]);
        if (ci != NULL) {
            break;
        }
        if (top + 1u >= chain_len || top + 1u >= URDOS_TLS_PATH_MAX) {
            return URDOS_TLS_UNKNOWN_CA;
        }
        verdict = read_certificate(&crt, chain[top + 1u].der, chain[top + 1u].len);
        if (verdict != URDOS_TLS_ACCEPTED) {
            *depth = (uint8_t)(top + 1u);
        } else if (!same_octets(level[top].issuer, level[top].issuer_len, crt.subject_raw.p, crt.subject_raw.len) ||
                   !same_octets(level[top].authority_key_id, level[top].authority_key_id_len, crt.subject_key_id.p, crt.subject_key_id.len)) {
            verdict = URDOS_TLS_UNKNOWN_CA;
        } else {
            *depth = (uint8_t)(top + 1u);
            verdict = judge(&crt, PLACE_CA, policy->has_time ? &policy->now : NULL);
            if (verdict == URDOS_TLS_ACCEPTED && !path_length_holds(crt.MBEDTLS_PRIVATE(max_pathlen), followers)) {
                verdict = URDOS_TLS_USAGE;
            }
        }
        if (verdict == URDOS_TLS_ACCEPTED && !keep(&level[top + 1u], &crt)) {
            verdict = URDOS_TLS_UNSUPPORTED_CERTIFICATE;
        }
        if (verdict == URDOS_TLS_ACCEPTED && !level[top + 1u].self_issued) {
            followers++;
        }
        mbedtls_x509_crt_free(&crt);
        if (verdict != URDOS_TLS_ACCEPTED) {
            return verdict;
        }
        top++;
    }
    /* Clause 6.1.3 (a)(1), from the CI key down. */
    for (at = top + 1u; at-- > 0u;) {
        *depth = (uint8_t)at;
        verdict = signed_with(&level[at], (at == top) ? &ci->key : &level[at + 1u].key);
        if (verdict != URDOS_TLS_ACCEPTED) {
            return verdict;
        }
    }
    *depth = (uint8_t)top;
    return URDOS_TLS_ACCEPTED;
}

/*
 * The leaf: what the pins ask of it, what every leaf is asked (7.3), and the name (7.2). Not inlined, so that
 * its reading of the leaf and the walk's reading of the certificates above are never on the stack together.
 */
static NOT_INLINED urdos_tls_verdict leaf_holds(const urdos_tls_policy *policy, const urdos_tls_certificate *presented, kept *below)
{
    mbedtls_x509_crt leaf;
    urdos_tls_verdict verdict = read_certificate(&leaf, presented->der, presented->len);
    bool named;

    /* The two pins: "leaf key equals it" and "leaf equals it", octet for octet. */
    if (verdict == URDOS_TLS_ACCEPTED && policy->trust == URDOS_TLS_TRUST_PUBLIC_KEY &&
        !same_octets(leaf.pk_raw.p, leaf.pk_raw.len, policy->anchor, policy->anchor_len)) {
        verdict = URDOS_TLS_BAD_CERTIFICATE;
    }
    if (verdict == URDOS_TLS_ACCEPTED && policy->trust == URDOS_TLS_TRUST_CERTIFICATE &&
        !same_octets(presented->der, presented->len, policy->anchor, policy->anchor_len)) {
        verdict = URDOS_TLS_BAD_CERTIFICATE;
    }
    /* The policy's rows for the leaf hold under every kind of trust: they are not said of a CA anchor only. */
    if (verdict == URDOS_TLS_ACCEPTED) {
        verdict = judge(&leaf, PLACE_LEAF, policy->has_time ? &policy->now : NULL);
    }
    /* An RSP server's TLS certificate: the rows of its role (SGP.22 v2.7 clause 4.5.2.2). */
    if (verdict == URDOS_TLS_ACCEPTED && policy->trust == URDOS_TLS_TRUST_CI_KEYS && !rsp_rows_hold(&leaf, policy->rsp_role)) {
        verdict = URDOS_TLS_USAGE;
    }
    /*
     * Under a CA anchor the leaf is held to the name; "with a pinned key or certificate the leaf is identified
     * by the pin, which RFC 2818 clause 3.1 allows; the name check is then optional and off by default".
     */
    /*
     * Under a CI key the leaf is an RSP server's, named by its FQDN (SGP.22 v2.7 Table 14: subjectAltName dNSName '<SM-DP+
     * hostname (FQDN) value>', which "MAY contain the wildcard character * as allowed by RFC 2818"): held to the host the
     * connection was opened to, the SM-DP+ or SM-DS address, as under a CA anchor.
     */
    named = policy->trust == URDOS_TLS_TRUST_CA || policy->trust == URDOS_TLS_TRUST_CI_KEYS || policy->name_with_pin;
    if (verdict == URDOS_TLS_ACCEPTED && named && !identity_holds(&leaf, policy)) {
        verdict = URDOS_TLS_NAME_MISMATCH;
    }
    if (verdict == URDOS_TLS_ACCEPTED && !keep(below, &leaf)) {
        verdict = URDOS_TLS_UNSUPPORTED_CERTIFICATE;
    }
    mbedtls_x509_crt_free(&leaf);
    return verdict;
}

static urdos_tls_verdict check(const urdos_tls_policy *policy, const urdos_tls_certificate *chain, size_t chain_len, uint8_t *depth,
                               bool *revocation_checked)
{
    urdos_tls_verdict verdict;
    kept below;

    *depth = 0u;
    *revocation_checked = false;
    if (policy == NULL) {
        return URDOS_TLS_NO_TRUST;
    }
    /* "nothing": SGP.32 v1.3 clause 2.6.3.2, "TLS with server authentication SHALL be used". */
    if (policy->trust != URDOS_TLS_TRUST_PUBLIC_KEY && policy->trust != URDOS_TLS_TRUST_CERTIFICATE &&
        policy->trust != URDOS_TLS_TRUST_CA && policy->trust != URDOS_TLS_TRUST_CI_KEYS) {
        return URDOS_TLS_NO_TRUST;
    }
    if (policy->identity > URDOS_TLS_IDENTITY_CN) {
        return URDOS_TLS_NO_TRUST;
    }
    if (policy->trust == URDOS_TLS_TRUST_CI_KEYS) {
        verdict = ci_entry_usable(policy);
    } else {
        verdict = entry_usable((urdos_tls_trust)policy->trust, policy->anchor, policy->anchor_len);
    }
    if (verdict != URDOS_TLS_ACCEPTED) {
        return verdict;
    }
    if (chain == NULL || chain_len == 0u) {
        return URDOS_TLS_BAD_CERTIFICATE;
    }
    verdict = leaf_holds(policy, &chain[0], &below);
    if (verdict == URDOS_TLS_ACCEPTED && policy->trust == URDOS_TLS_TRUST_CA) {
        verdict = path(policy, chain, chain_len, &below, depth, revocation_checked);
    }
    if (verdict == URDOS_TLS_ACCEPTED && policy->trust == URDOS_TLS_TRUST_CI_KEYS) {
        verdict = path_ci(policy, chain, chain_len, &below, depth);
    }
    return verdict;
}

urdos_tls_verdict urdos_tls_policy_check(const urdos_tls_policy *policy, const urdos_tls_certificate *chain, size_t chain_len,
                                         urdos_tls_report *report)
{
    uint8_t depth = 0u;
    bool revocation_checked = false;
    urdos_tls_verdict verdict = check(policy, chain, chain_len, &depth, &revocation_checked);

    if (report != NULL) {
        report->verdict = (uint8_t)verdict;
        report->alert = urdos_tls_policy_alert(verdict);
        report->depth = depth;
        report->validity_checked = verdict == URDOS_TLS_ACCEPTED && policy->has_time;
        report->revocation_checked = verdict == URDOS_TLS_ACCEPTED && revocation_checked;
    }
    return verdict;
}

bool urdos_tls_policy_certificate_trust(const uint8_t *certificate, size_t len, urdos_tls_trust *trust)
{
    mbedtls_x509_crt crt;
    urdos_tls_verdict verdict;
    urdos_tls_trust kind = URDOS_TLS_TRUST_NOTHING;

    if (trust == NULL) {
        return false;
    }
    verdict = read_certificate(&crt, certificate, len);
    if (verdict == URDOS_TLS_ACCEPTED) {
        /*
         * SGP.32 v1.3 clause 2.11.1.1.1: a root or intermediate CA certificate "SHALL include the BasicConstraints
         * extension with the value of cA set to TRUE". Then it is a CA's or nothing; without, the eIM's own or nothing.
         */
        kind = (crt.MBEDTLS_PRIVATE(ca_istrue) != 0) ? URDOS_TLS_TRUST_CA : URDOS_TLS_TRUST_CERTIFICATE;
        if (judge(&crt, (kind == URDOS_TLS_TRUST_CA) ? PLACE_ANCHOR : PLACE_LEAF, NULL) != URDOS_TLS_ACCEPTED) {
            kind = URDOS_TLS_TRUST_NOTHING;
        }
    }
    mbedtls_x509_crt_free(&crt);
    if (verdict == URDOS_TLS_NOT_CHECKED) {
        return false;
    }
    *trust = kind;
    return true;
}

bool urdos_tls_policy_trust_data(urdos_tls_policy *policy, uint8_t *alternative, size_t len)
{
    urdos_der_item item;
    urdos_tls_trust kind = URDOS_TLS_TRUST_NOTHING;
    uint8_t tag_octet;
    bool looked = true;

    if (policy == NULL) {
        return false;
    }
    policy->trust = (uint8_t)URDOS_TLS_TRUST_NOTHING;
    policy->anchor = NULL;
    policy->anchor_len = 0u;
    if (alternative == NULL || len == 0u || urdos_der_in_single(alternative, len, &item) != URDOS_DER_FITS ||
        (item.tag != TAG_TRUSTED_KEY && item.tag != TAG_TRUSTED_CERTIFICATE)) {
        return true;
    }
    tag_octet = alternative[0];
    alternative[0] = SEQUENCE_OCTET;
    if (item.tag == TAG_TRUSTED_KEY) {
        urdos_tls_verdict verdict = entry_usable(URDOS_TLS_TRUST_PUBLIC_KEY, alternative, len);

        looked = verdict != URDOS_TLS_NOT_CHECKED;
        kind = (verdict == URDOS_TLS_ACCEPTED) ? URDOS_TLS_TRUST_PUBLIC_KEY : URDOS_TLS_TRUST_NOTHING;
    } else {
        looked = urdos_tls_policy_certificate_trust(alternative, len, &kind);
    }
    if (!looked || kind == URDOS_TLS_TRUST_NOTHING) {
        alternative[0] = tag_octet;
        return looked;
    }
    policy->trust = (uint8_t)kind;
    policy->anchor = alternative;
    policy->anchor_len = len;
    return true;
}
