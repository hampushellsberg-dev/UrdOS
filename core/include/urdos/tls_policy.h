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
 * UrdOS: the certificate policy of the IPAe's TLS client: whether the chain an eIM's server presented is the
 * eIM the card was told to trust. This is its interface; core/src/tls_policy.c holds the policy, row by row.
 *
 * Fixed seams:
 *  - a library with no dependency on the card OS: no card, no file system, no toolkit, no TLS state. It is
 *    given DER certificates and the trust entry and answers; the TLS client.3 calls it from its verify step;
 *  - X.509 parsing is the crypto library's (Mbed TLS 3.6.8, vendored), an ECDSA
 *    signature is verified through urdos/rsp_pki.h, DER is read with urdos/der_out.h;
 *    the policy decisions are ours, in one place, each with its clause or its row;
 *  - nothing is allocated outside the crypto library's arena, and the arena's peak is measured and reported.
 */
#ifndef URDOS_TLS_POLICY_H
#define URDOS_TLS_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/rsp_pki.h"

/* What the eIM's entry on the card holds for TLS (SGP.32 v1.3 clauses 2.6.3.2 and 2.11.1.1.1). */
typedef enum {
    URDOS_TLS_TRUST_NOTHING = 0,  /* no connection: server authentication SHALL be used */
    URDOS_TLS_TRUST_PUBLIC_KEY,   /* trustedEimPkTls: a SubjectPublicKeyInfo; the leaf's key equals it */
    URDOS_TLS_TRUST_CERTIFICATE,  /* trustedCertificateTls that is the eIM's own certificate: the leaf equals it */
    URDOS_TLS_TRUST_CA,           /* trustedCertificateTls that is a CA's, root or intermediate: path validation to it */
    /*
     * C23's direct download: an RSP server's TLS certificate, CERT.DP.TLS or CERT.DS.TLS (SGP.22 v2.7 clause
     * 4.5.2.1.0.5 Table 14, 4.5.2.1.0.7), whose path ends at a GSMA CI the card holds as a public key with the subject
     * key identifier of its certificate (urdos_rsp_ci_key: platform item CI_KEYS) and no certificate. RFC 5280 clause
     * 6.1.1 (d) takes trust anchor information as "the trusted issuer name, ... algorithm, ... public key"; the card
     * holds no name of the CI, so the anchor is chosen as SGP.22 v2.7 clause 4.5.2.2 has a path validated, "using the
     * Subject Key Identifier and Authority Key Identifier fields": the certificate whose authorityKeyIdentifier is a
     * CI key's identifier is the last of the path, and that key verifies it. `anchor` is not read.
     */
    URDOS_TLS_TRUST_CI_KEYS
} urdos_tls_trust;

/*
 * The role an RSP server's TLS certificate is held to under URDOS_TLS_TRUST_CI_KEYS (SGP.22 v2.7 clause
 * 4.5.2.2, the rows "CERT.DP.TLS" and "CERT.DS.TLS", page 150): 'Key usage' digitalSignature, 'extended key
 * usage' id-kp-serverAuth and id-kp-clientAuth and no other, and 'Certificate Policies', if present, the
 * role's OID of Annex H (id-rspRole-dp-tls or id-rspRole-ds-tls). The clause makes these rows optional for an
 * LPA ("it is optional to verify the restrictions given in the rest of this section"); the IPAe holds them.
 */
typedef enum {
    URDOS_TLS_ROLE_DP_TLS = 0,  /* the SM-DP+ (ES9+) */
    URDOS_TLS_ROLE_DS_TLS       /* the SM-DS (ES11) */
} urdos_tls_rsp_role;

/* How the leaf is held to the name under a CA anchor. */
typedef enum {
    URDOS_TLS_IDENTITY_RFC2818 = 0, /* SAN dNSName matches the host; CN only without one (the default) */
    URDOS_TLS_IDENTITY_STRICT,      /* as rfc2818, and CN equals the eimId */
    URDOS_TLS_IDENTITY_CN           /* CN equals the eimId or matches the host; SAN not read */
} urdos_tls_identity;

/*
 * The longest names the policy compares: a host name (RFC 1035 clause 2.3.4: 255 octets), and an eimId (SGP.32 v1.3
 * clause 4.3: at most 128 octets).
 */
#define URDOS_TLS_HOST_MAX 255u
#define URDOS_TLS_EIM_ID_MAX 128u
/*
 * The most certificates of a Certificate message the path may go through, the leaf among them: a server cannot make the
 * card verify more signatures than this (a decision; RFC 5280 clause 6.1 sets no bound of its own).
 */
#define URDOS_TLS_PATH_MAX 4u

/*
 * The names are octets with their lengths, as the entry holds them (eimId and eimFqdn are UTF8Strings, SGP.32 v1.3
 * clause 2.11.1.1.1). `host` is the name the connection was opened to: the entry's eimFqdn, or its eimId when eimIdType
 * is eimIdTypeFqdn, since eimFqdn "SHALL NOT be provided" then (same clause). A name with a NUL octet in it matches
 * nothing.
 */
typedef struct urdos_tls_policy {
    uint8_t trust;            /* urdos_tls_trust */
    const uint8_t *anchor;    /* the SubjectPublicKeyInfo or the certificate, DER, from its SEQUENCE tag on */
    size_t anchor_len;
    uint8_t identity;         /* urdos_tls_identity */
    bool name_with_pin;       /* the name check also with a pinned key or certificate (off by default) */
    const uint8_t *host;
    size_t host_len;
    const uint8_t *eim_id;
    size_t eim_id_len;
    bool has_time;            /* the terminal gave date and time */
    int64_t now;              /* seconds since 1970-01-01T00:00:00Z, when has_time */
    /*
     * The CRLs the card holds for the eIM's TLS CA (platform item EIM_TLS_CRL; SGP.32 v1.3 clause 2.7.3, "there SHALL be
     * means ... to check the revocation status of this Certificate either through CRL or OCSP"): CertificateLists of RFC
     * 5280 clause 5.1 in DER, one after another; NULL or no octets for none. Read under a CA anchor only (a pin has no
     * issuer whose key could verify a CRL), and never for DTLS: "In case of DTLS, revocation status SHALL NOT be
     * checked" (same clause), so the DTLS client passes none.
     */
    const uint8_t *crls;
    size_t crls_len;
    /*
     * URDOS_TLS_TRUST_CI_KEYS: the CI keys the card holds, `ci_count` of them (the first URDOS_TLS_CI_KEYS_MAX
     * are read), and the role of the server (urdos_tls_rsp_role). Not read under the other kinds.
     */
    const urdos_rsp_ci_key *ci_keys;
    size_t ci_count;
    uint8_t rsp_role;
} urdos_tls_policy;

/* The CI keys the policy reads at the most: as many as platform item CI_KEYS holds records (urdos/platform.h). */
#define URDOS_TLS_CI_KEYS_MAX 4u

/* One certificate of the server's Certificate message, in its order (the leaf first). */
typedef struct urdos_tls_certificate {
    const uint8_t *der;
    size_t len;
} urdos_tls_certificate;

/* The answer, and the alert the TLS client sends for it (RFC 5246 clause 7.2.2). */
typedef enum {
    URDOS_TLS_ACCEPTED = 0,
    /*
     * URDOS_TLS_TRUST_NOTHING, or an entry that can never accept a chain (urdos_tls_policy_certificate_trust calls it
     * NOTHING): no connection is made. Said of the entry before anything the server sent is looked at.
     */
    URDOS_TLS_NO_TRUST,
    URDOS_TLS_BAD_CERTIFICATE,       /* does not parse or is not DER, a signature does not verify, key or leaf is not the pinned one */
    URDOS_TLS_UNSUPPORTED_CERTIFICATE, /* a version, key, curve or signature algorithm outside the policy */
    URDOS_TLS_UNKNOWN_CA,            /* no path to the anchor */
    URDOS_TLS_CERTIFICATE_EXPIRED,   /* outside its validity period, when the time is known */
    /*
     * An extension the policy has to process and does not (RFC 5280 clause 4.2): a critical one that is not among the
     * five it processes, or in a CA certificate (of the path, or the entry) a name constraints, policy constraints or
     * inhibit anyPolicy extension, critical or not, which clause 4.2 has an application recognize and so process.
     */
    URDOS_TLS_UNPROCESSED_EXTENSION,
    URDOS_TLS_USAGE,                 /* key usage, extended key usage or basic constraints not allowing a TLS server / a CA */
    URDOS_TLS_NAME_MISMATCH,         /* the identity mode's rule fails */
    /*
     * The crypto library had no memory to look. A technical problem of the card and no statement about the certificate:
     * a chain that fits may be accepted once the arena has room. A server can bring this verdict about with a certificate
     * that needs more than the arena ever has, so it is no reason to try again at once.
     */
    URDOS_TLS_NOT_CHECKED,
    /*
     * A certificate of the path is listed in a CRL of its issuer that the issuer's key signed (RFC 5280 clause 6.3.3 (j));
     * listed is "definitively revoked (i.e., the 'Hold' state is not considered)" (SGP.32 v1.3 clause 2.7.3).
     */
    URDOS_TLS_REVOKED
} urdos_tls_verdict;
#define URDOS_TLS_VERDICTS 11u

/* The alert descriptions of RFC 5246 clause 7.2 that a verdict is answered with. */
#define URDOS_TLS_ALERT_BAD_CERTIFICATE 42u
#define URDOS_TLS_ALERT_UNSUPPORTED_CERTIFICATE 43u
#define URDOS_TLS_ALERT_CERTIFICATE_REVOKED 44u
#define URDOS_TLS_ALERT_CERTIFICATE_EXPIRED 45u
#define URDOS_TLS_ALERT_UNKNOWN_CA 48u
#define URDOS_TLS_ALERT_INTERNAL_ERROR 80u

typedef struct urdos_tls_report {
    uint8_t verdict;        /* urdos_tls_verdict */
    uint8_t alert;          /* the TLS alert description for it, 0 when accepted */
    /*
     * Which certificate the verdict is about: 0 the leaf, k the k-th certificate after it in the Certificate message.
     * NO_TRUST and NOT_CHECKED from the entry are about no certificate of the message and carry 0; a path length the
     * entry's own constraint does not allow carries the place the anchor has in the path, one past the last certificate
     * used. For an acceptance: the last certificate of the message that the path went through.
     */
    uint8_t depth;
    /*
     * True for an acceptance that held the validity period of every certificate of the path to the time;
     * false for an acceptance without a time (recorded as not checked), and for every refusal. The terminal's
     * time is the only one the card has: this flag is the one trace of whether dates were held at all.
     */
    bool validity_checked;
    /*
     * True for an acceptance under a CA anchor where every certificate of the path was held to a CRL of its issuer that
     * verified under the issuer's key and was current at the time (thisUpdate to nextUpdate, RFC 5280 clauses 5.1.2.4
     * and 5.1.2.5); false otherwise: no CRL held for an issuer, one that is out of date or not the issuer's, no time, a
     * pin, and every refusal. A CRL out of date still revokes what it lists (core/src/tls_policy.c says why).
     */
    bool revocation_checked;
} urdos_tls_report;

/*
 * The whole policy. The entry is judged first (an entry that can never accept is NO_TRUST, whatever the server sent),
 * then the leaf, then the path. `chain_len` at least 1; certificates beyond what a path needs are ignored. `report` may
 * be NULL. The octets of the chain and of the anchor are read in place and have to stay as they are during the call.
 */
urdos_tls_verdict urdos_tls_policy_check(const urdos_tls_policy *policy, const urdos_tls_certificate *chain, size_t chain_len,
                                         urdos_tls_report *report);

/* The alert of a verdict: the table urdos_tls_policy_check fills `alert` from. A value that is no verdict is answered internal_error. */
uint8_t urdos_tls_policy_alert(urdos_tls_verdict verdict);

/*
 * Which kind of trust a trustedCertificateTls is, and whether it can be used at all. SGP.32 v1.3 clause 2.11.1.1.1 has
 * it be the eIM's own certificate or a CA's, and a CA's SHALL carry BasicConstraints with cA TRUE. URDOS_TLS_TRUST_CA:
 * cA TRUE, and usable as the anchor of a path; URDOS_TLS_TRUST_CERTIFICATE: no cA, and a leaf the policy would take on
 * the pin when its dates and name hold; URDOS_TLS_TRUST_NOTHING: anything else, which urdos_tls_policy_check answers
 * NO_TRUST for whatever the server sends. False, and `trust` untouched, when the crypto library had no memory to look
 * or `trust` is NULL.
 */
bool urdos_tls_policy_certificate_trust(const uint8_t *certificate, size_t len, urdos_tls_trust *trust);

/*
 * The trust of an eIM entry from trustedPublicKeyDataTls ([6] of EimConfigurationData, SGP.32 v1.3 clause
 * 2.11.1.1.1) as the entry holds it: `alternative` is the one alternative of the CHOICE with its own tag and length,
 * trustedEimPkTls [0] or trustedCertificateTls [1]. That module has AUTOMATIC TAGS, which tag the alternatives
 * implicitly (X.680 (02/2021) clause 31.2.7): the tag takes the place of the SEQUENCE tag of the PKIX type and the
 * contents are unchanged (X.690 (02/2021) clause 8.14.4), so the stored octets begin 'A0' or 'A1' where a
 * SubjectPublicKeyInfo or a Certificate begins '30'. The crypto library reads the PKIX types under their own tag: the
 * first octet is rewritten to '30' IN PLACE (the length octets are the same), and policy->anchor points at
 * `alternative`. The caller hands a copy it may change.
 *
 * policy->trust is set: URDOS_TLS_TRUST_PUBLIC_KEY for [0] whose key the policy can use, URDOS_TLS_TRUST_CA or
 * URDOS_TLS_TRUST_CERTIFICATE for [1] as urdos_tls_policy_certificate_trust says, URDOS_TLS_TRUST_NOTHING for anything
 * else (another tag, octets that are not one DER value, an entry that cannot be used); then nothing is rewritten. False
 * when the crypto library had no memory to look: policy->trust is NOTHING then as well.
 */
bool urdos_tls_policy_trust_data(urdos_tls_policy *policy, uint8_t *alternative, size_t len);

#endif
