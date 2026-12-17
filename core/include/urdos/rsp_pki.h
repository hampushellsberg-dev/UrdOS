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
 * UrdOS: the eUICC's side of the RSP public key infrastructure (SGP.22 v2.7 clauses 2.6.7, 4.5.2, 5.7.5 and 5.7.13).
 *
 * Three things, each on octets the caller hands in: a certificate of an RSP server verified under a CI public key the
 * card holds (clause 4.5.2.2); a signature of that server verified with the key of such a certificate; and the card's
 * own signature with SK.EUICC.ECDSA. All of them on either set of curve parameters the card declares, NIST P-256 and
 * brainpoolP256r1, through the same functions.
 *
 * A signature is 64 octets, R || S (clause 2.6.7.2 has it computed "as defined in GlobalPlatform Card Specification
 * Amendment E"; Amendment E v1.1 clause 3.1.3 moved that to the Card Specification, whose v2.4 section B.4.3 says
 * "coded in plain format as specified in [TR 03111]": BSI TR-03111 v2.1 clause 5.2.1, the two integers as octet
 * strings of the order's length, concatenated). The hash is SHA-256 (SGP.22 v2.7 clause 2.6.5).
 *
 * The session (who is authenticated, which transaction, which challenge) is not here: the caller keeps what
 * urdos_rsp_certificate holds of a verified certificate, which is everything clauses 5.7.5, 5.7.13 and 5.7.14 take
 * from one.
 */
#ifndef URDOS_RSP_PKI_H
#define URDOS_RSP_PKI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/crypto.h"
#include "urdos/es10_rsp.h"

/* A private key of a 256-bit curve, a public key as '04' || X || Y, and a signature as R || S. */
#define URDOS_RSP_PRIVATE_LEN 32u
#define URDOS_RSP_PUBLIC_LEN 65u
#define URDOS_RSP_SIGNATURE_LEN 64u
/*
 * The most of a key identifier and of an SM-DP+ or SM-DS OID (its contents octets) that is kept of a certificate.
 * RFC 5280 clause 4.2.1.2 names identifiers of 20 and of 8 octets and allows others; neither it nor SGP.22 bounds an
 * object identifier. These are the card's bounds: a certificate beyond them is refused, never cut.
 */
#define URDOS_RSP_KEY_ID_MAX 32u
#define URDOS_RSP_OID_MAX 32u

/*
 * X(name, built): SGP.22 v2.7 clause 2.6.7.1 whole, its three curves (SGP.22 v3.1 clause 2.6.5 and clause
 * 4.5.2.1.1 name the same three beside SM2, which UrdOS leaves out). All three are built. FRP256V1
 * ("iso(1) member-body(2) fr(250) type-org(1) 223 101 256 1", ANSSI ECC) is a curve of the crypto
 * library's generic short-Weierstrass code with a = -3: the library has no table for it, so
 * core/src/rsp_pki.c loads its domain parameters into a group itself and reads a certificate on it without
 * the library's X.509 reader, which does not know its name (vendor/ is not edited, vendor/README.md).
 */
#define URDOS_RSP_CURVE_ROWS(X)   \
    X(P256, true)                 \
    X(BRAINPOOL_P256R1, true)     \
    X(FRP256V1, true)

typedef enum {
    URDOS_RSP_CURVE_NONE = 0,
#define X(name, built) URDOS_RSP_CURVE_##name,
    URDOS_RSP_CURVE_ROWS(X)
#undef X
    URDOS_RSP_CURVE_END
} urdos_rsp_curve;

/* Whether the card computes on this curve. */
bool urdos_rsp_curve_built(urdos_rsp_curve curve);

/*
 * X(name, arc, verified, why): SGP.22 v2.7 Annex H whole, the eight OIDs { id-rspRole arc } a certificate's policies
 * extension names its role with. `verified` says whether urdos_rsp_certificate_verify takes the role: the three
 * certificates an eUICC is handed for verification (clauses 5.7.13 and 5.7.5). The others are never verified by an
 * eUICC, each for the reason beside it.
 */
#define URDOS_RSP_ROLE_ROWS(X)                                                                                  \
    X(CI, 0u, false, "held as a public key and its identifier, never presented as a certificate")              \
    X(EUICC, 1u, false, "the card's own; its verifiers are the SM-DP+ and the SM-DS (clause 4.5.2.2)")         \
    X(EUM, 2u, false, "sent beside the card's own; its verifiers are the SM-DP+ and the SM-DS")                \
    X(DP_TLS, 3u, false, "verified by who opens the TLS connection, with the policy of that connection")       \
    X(DP_AUTH, 4u, true, "AuthenticateServer (clause 5.7.13)")                                                  \
    X(DP_PB, 5u, true, "PrepareDownload (clause 5.7.5)")                                                        \
    X(DS_TLS, 6u, false, "verified by who opens the TLS connection, with the policy of that connection")       \
    X(DS_AUTH, 7u, true, "AuthenticateServer (clause 5.7.13: either CERT.DPauth.ECDSA or CERT.DSauth.ECDSA)")

typedef enum {
#define X(name, arc, verified, why) URDOS_RSP_ROLE_##name = (arc),
    URDOS_RSP_ROLE_ROWS(X)
#undef X
    URDOS_RSP_ROLES
} urdos_rsp_role;

/* Whether a certificate of this role is one urdos_rsp_certificate_verify verifies. */
bool urdos_rsp_role_verified(urdos_rsp_role role);

/*
 * Why something was refused. Every refusal has one reason. A certificate that is wrong in more than one way gets the
 * first that is met: what the crypto library cannot read, as it meets it; then the extensions, in the order of this
 * list; then the CI; and the signature last, so that it is verified only when nothing else is wrong.
 */
typedef enum {
    URDOS_RSP_OK = 0,
    /* What is not done was asked for: no octets where some are needed, a role that is not verified, an unknown curve, no source of blinding bytes. */
    URDOS_RSP_BAD_REQUEST,
    /*
     * Not one X.509 certificate in DER and nothing else: cut, with octets after it, an extension twice, a field that
     * does not read; or one whose subject key identifier is longer than URDOS_RSP_KEY_ID_MAX.
     */
    URDOS_RSP_MALFORMED,
    /* Not version 3 (clause 4.5.2.1.0.4: "Version SHALL be 3"). */
    URDOS_RSP_VERSION,
    /* The signature is not ecdsa-with-SHA256 with its parameters omitted, or the key is no id-ecPublicKey (clause 4.5.2.1.1). */
    URDOS_RSP_ALGORITHM,
    /* An elliptic curve key on parameters the card does not compute on. */
    URDOS_RSP_UNSUPPORTED_CURVE,
    /* An extension of the certificate's profile is not there (clause 4.5.2.1.0.4; clause 4.5.2.2 for the two key identifiers). */
    URDOS_RSP_EXTENSION_MISSING,
    /* An extension of the profile is critical where the profile has it not, or the other way round. */
    URDOS_RSP_CRITICALITY,
    /* A critical extension that is not processed here (RFC 5280 clause 4.2). */
    URDOS_RSP_CRITICAL_UNKNOWN,
    /* The key usage is not digitalSignature and nothing else. */
    URDOS_RSP_KEY_USAGE,
    /* Basic constraints that make it a CA certificate, or that carry a path length. */
    URDOS_RSP_CA,
    /* The certificate policies are not the one OID of the role asked for. */
    URDOS_RSP_ROLE,
    /* The subject alternative name has not exactly one registeredID, or one beyond URDOS_RSP_OID_MAX. */
    URDOS_RSP_ENTITY_OID,
    /* The authority key identifier names no CI public key the card holds. */
    URDOS_RSP_CI_UNKNOWN,
    /* The certificate's key is on other parameters than the CI key it was signed with (clause 4.5.2: "the same curve"). */
    URDOS_RSP_CURVE_MISMATCH,
    /* A public key handed in is no point of its curve, or a private key is outside 1 to n - 1. */
    URDOS_RSP_BAD_KEY,
    /* The signature does not verify, or is not 64 octets of two integers in 1 to n - 1. */
    URDOS_RSP_SIGNATURE,
    /* The crypto library had no memory, or the source of blinding bytes gave none: nothing is said, and nothing was made. */
    URDOS_RSP_NOT_CHECKED,
    URDOS_RSP_VERDICTS
} urdos_rsp_verdict;

typedef struct {
    uint8_t curve; /* urdos_rsp_curve */
    uint8_t point[URDOS_RSP_PUBLIC_LEN];
} urdos_rsp_public_key;

/*
 * A CI public key the card holds, with the subject key identifier of its certificate (clause 5.7.13: "the PK.CI.ECDSA
 * identified by the Authority Key Identifier").
 */
typedef struct {
    const uint8_t *key_id;
    size_t key_id_len;
    urdos_rsp_public_key key;
} urdos_rsp_ci_key;

/*
 * What a session keeps of a verified certificate: nothing here points into the certificate's octets.
 * The OID is the registeredID of the subject alternative name, where clause 4.5.2.1.0.4 puts the SM-DP+ OID (and
 * 4.5.2.1.0.6 the SM-DS OID), as its contents octets: what EuiccCancelSessionSigned (clause 5.7.14) and the
 * notifications carry as an OBJECT IDENTIFIER.
 */
typedef struct {
    urdos_rsp_public_key key;
    uint8_t role;        /* urdos_rsp_role: the one that was asked for */
    uint8_t ci;          /* which of the keys handed in verified it */
    uint8_t oid_len;
    uint8_t subject_key_id_len;
    uint8_t authority_key_id_len;
    uint8_t oid[URDOS_RSP_OID_MAX];
    uint8_t subject_key_id[URDOS_RSP_KEY_ID_MAX];
    uint8_t authority_key_id[URDOS_RSP_KEY_ID_MAX];
} urdos_rsp_certificate;

/*
 * Clause 4.5.2.2 for one certificate of an RSP server, issued by a CI (clause 4.5.2: "signed and issued by a GSMA CI"):
 * the certificate has to be the one of `role` and verify under the one of `trusted` its authority key identifier names.
 * `out` is written only for URDOS_RSP_OK.
 *
 * Not checked, as the clause allows an eUICC: the validity period (it "might not have reliable access to the current
 * time") and revocation (it "might not support certificate revocation"). The card has no clock and holds no CRL.
 */
urdos_rsp_verdict urdos_rsp_certificate_verify(const uint8_t *certificate, size_t len, urdos_rsp_role role,
                                               const urdos_rsp_ci_key *trusted, size_t trusted_count, urdos_rsp_certificate *out);

/*
 * Clause 5.7.5, of CERT.DPauth.ECDSA and CERT.DPpb.ECDSA: they "belong to the same entity (i.e. same OID in
 * subjectAltName)", and their "trust chain lead to the same GSMA CI certificate".
 */
bool urdos_rsp_same_entity(const urdos_rsp_certificate *auth, const urdos_rsp_certificate *binding);

/*
 * A signature over `signed_octets` followed by `more` (clause 5.7.5: smdpSignature2 applies "on the concatenated data
 * object smdpSigned2 and euiccSignature1"; `more` may be NULL with a length of zero), verified with a public key.
 */
urdos_rsp_verdict urdos_rsp_signature_verify(const urdos_rsp_public_key *key, const uint8_t *signed_octets, size_t signed_len,
                                             const uint8_t *more, size_t more_len, const uint8_t *signature, size_t signature_len);

/*
 * The card's signature over `signed_octets` followed by `more`, with a private key of `curve`. Deterministic ECDSA
 * (FIPS 186-5 clauses 6.3.2 and 6.4.1): the per-message secret number is made from the key and the hash by Appendix
 * A.3.3, so the same octets under the same key give the same signature, and no random number decides whether the key
 * leaks. The point multiplication is blinded with bytes of `blind`, as urdos_p256 is; they do not change the result.
 * `signature` is written only for URDOS_RSP_OK.
 */
/*
 * The key agreement of the BSP (SGP.22 v2.7 clauses 2.6.6 and 5.7.5): the one-time public key otPK.EUICC.ECKA ('04' X Y)
 * of a private key on `curve`, and the shared secret with the SM-DP+'s otPK.DP.ECKA, the x coordinate of the shared
 * point (BSI TR-03111 v2.1 clause 4.3.1, as urdos/bsp.h takes it). `their_public` NULL: the public key alone. False
 * for a private key outside 1 to n - 1, a public key that is no point of the curve, or a library that fails; nothing
 * written then.
 */
bool urdos_rsp_ecka(urdos_rsp_curve curve, const uint8_t private_key[URDOS_RSP_PRIVATE_LEN], const uint8_t *their_public, size_t their_public_len,
                    urdos_bytes_source *blind, void *blind_context, uint8_t my_public[URDOS_RSP_PUBLIC_LEN], uint8_t shared[URDOS_RSP_PRIVATE_LEN]);

urdos_rsp_verdict urdos_rsp_sign(urdos_rsp_curve curve, const uint8_t private_key[URDOS_RSP_PRIVATE_LEN], const uint8_t *signed_octets,
                                 size_t signed_len, const uint8_t *more, size_t more_len, urdos_bytes_source *blind,
                                 void *blind_context, uint8_t signature[URDOS_RSP_SIGNATURE_LEN]);

/*
 * The error codes of ES10b for a verdict. AuthenticateErrorCode (clause 5.7.13) and DownloadErrorCode (clause 5.7.5)
 * whole: X(name, value, from). The values are those of the codec that writes them into the two error responses
 * (urdos/es10_rsp.h: URDOS_ES10_AUTHENTICATE_ERRORS and URDOS_ES10_DOWNLOAD_ERRORS, the one list of the numbers); a row
 * here for each of them says, with `from`, whether a verdict of this library gives the code; the others are the
 * session's (no context, a challenge or a transaction identifier that does not match).
 */
#define URDOS_RSP_AUTHENTICATE_ERROR_ROWS(X)                                              \
    X(INVALID_CERTIFICATE, URDOS_ES10_AUTHENTICATE_INVALID_CERTIFICATE, true)             \
    X(INVALID_SIGNATURE, URDOS_ES10_AUTHENTICATE_INVALID_SIGNATURE, true)                 \
    X(UNSUPPORTED_CURVE, URDOS_ES10_AUTHENTICATE_UNSUPPORTED_CURVE, true)                 \
    X(NO_SESSION_CONTEXT, URDOS_ES10_AUTHENTICATE_NO_SESSION_CONTEXT, false)              \
    X(INVALID_OID, URDOS_ES10_AUTHENTICATE_INVALID_OID, true)                             \
    X(EUICC_CHALLENGE_MISMATCH, URDOS_ES10_AUTHENTICATE_EUICC_CHALLENGE_MISMATCH, false)  \
    X(CI_PK_UNKNOWN, URDOS_ES10_AUTHENTICATE_CI_PK_UNKNOWN, true)                         \
    X(UNDEFINED_ERROR, URDOS_ES10_AUTHENTICATE_UNDEFINED_ERROR, true)

#define URDOS_RSP_DOWNLOAD_ERROR_ROWS(X)                                         \
    X(INVALID_CERTIFICATE, URDOS_ES10_DOWNLOAD_INVALID_CERTIFICATE, true)        \
    X(INVALID_SIGNATURE, URDOS_ES10_DOWNLOAD_INVALID_SIGNATURE, true)            \
    X(UNSUPPORTED_CURVE, URDOS_ES10_DOWNLOAD_UNSUPPORTED_CURVE, true)            \
    X(NO_SESSION_CONTEXT, URDOS_ES10_DOWNLOAD_NO_SESSION_CONTEXT, false)         \
    X(INVALID_TRANSACTION_ID, URDOS_ES10_DOWNLOAD_INVALID_TRANSACTION_ID, false) \
    X(UNDEFINED_ERROR, URDOS_ES10_DOWNLOAD_UNDEFINED_ERROR, true)

enum {
#define X(name, value, from) URDOS_RSP_AUTHENTICATE_##name = (value),
    URDOS_RSP_AUTHENTICATE_ERROR_ROWS(X)
#undef X
#define X(name, value, from) URDOS_RSP_DOWNLOAD_##name = (value),
    URDOS_RSP_DOWNLOAD_ERROR_ROWS(X)
#undef X
    URDOS_RSP_NO_ERROR = 0
};

/*
 * `signature` tells the two uses of a verdict apart: false for the verdict on the server's certificate, true for the
 * verdict on serverSignature1 or smdpSignature2. URDOS_RSP_NO_ERROR for URDOS_RSP_OK.
 */
uint8_t urdos_rsp_authenticate_error(urdos_rsp_verdict verdict, bool signature);
uint8_t urdos_rsp_download_error(urdos_rsp_verdict verdict, bool signature);

/*
 * ---- SGP.22 v3.1: the chains of RSP Server certificates (clause 4.5.2.0b, Figure 30a) ----
 *
 * A version 3 server proves its CERT.DPauth.SIG or CERT.DSauth.SIG through otherCertsInChain (clause 5.7.13): one or
 * two SubCA certificates between it and a CI RootCA key the card holds ("this list SHALL contain one or two
 * Certificate(s) according to the Certificate chain variant used by the server", clause 5.6.1, Table 36 NOTE 2):
 *   Variant O: the leaf signed by the CI (no SubCA; the certificate policies of v2, id-rspRole 4, 5, 7);
 *   Variant A: CI <- CERT.DPSubCA.SIG or CERT.DSSubCA.SIG <- leaf;
 *   Variant B: CI <- CERT.CISubCA.SIG <- leaf;
 *   Variant C: CI <- CERT.CISubCA.SIG <- CERT.DPSubCA.SIG or CERT.DSSubCA.SIG <- leaf;
 * each certificate of A, B and C with the certificate policies of v3 (clause 2.4a.1.0). Which certificate issued
 * which is found by the key identifiers, not by the order of the list, which the clauses do not give.
 */

/* Octets the caller holds. */
typedef struct {
    const uint8_t *data;
    size_t len;
} urdos_rsp_span;

/*
 * X(name, arcs, a1, a2, a3, a4, a5, use): SGP.22 v3.1 clause 2.4a.1.0 whole, the nineteen OIDs under id-rspRole
 * { 2 23 146 1 2 1 } a certificate's policies name its role with, by their arcs below id-rspRole. `use` says what the
 * card does with a certificate of it: URDOS_RSP_USE_SUBCA a SubCA of a server chain it verifies, URDOS_RSP_USE_LEAF the
 * leaf of one (v3 chains), URDOS_RSP_USE_LEAF_V2 the leaf of Variant O (urdos_rsp_certificate_verify's, the eight
 * roles above); URDOS_RSP_USE_NONE: no eUICC verifies it (the CI is held as a key; the eUICC chain is verified by the
 * SM-DP+ and the SM-DS, clause 4.5.2.2; a TLS certificate by who opens the connection). id-rsp-extension-permitted-eins
 * { id-rsp-cert-objects 2 0 } is an extension of the eUICC chain, not a policy: its verifiers are the servers too.
 */
#define URDOS_RSP_USE_NONE 0u
#define URDOS_RSP_USE_SUBCA 1u
#define URDOS_RSP_USE_LEAF 2u
#define URDOS_RSP_USE_LEAF_V2 3u
#define URDOS_RSP_POLICY_ROWS(X)                                         \
    X(CI, 1u, 0u, 0u, 0u, 0u, 0u, URDOS_RSP_USE_NONE)                     \
    X(CI_SUBCA, 2u, 0u, 0u, 0u, 0u, 0u, URDOS_RSP_USE_SUBCA)              \
    X(EUM, 3u, 0u, 0u, 0u, 0u, 0u, URDOS_RSP_USE_NONE)                    \
    X(EUM_SUBCA, 4u, 0u, 0u, 0u, 0u, 0u, URDOS_RSP_USE_NONE)              \
    X(EUICC, 5u, 0u, 0u, 0u, 0u, 0u, URDOS_RSP_USE_NONE)                  \
    X(DP_SUBCA, 3u, 0u, 0u, 1u, 0u, 0u, URDOS_RSP_USE_SUBCA)              \
    X(DP_TLS, 4u, 0u, 0u, 1u, 0u, 0u, URDOS_RSP_USE_NONE)                 \
    X(DP_AUTH, 4u, 0u, 0u, 1u, 1u, 0u, URDOS_RSP_USE_LEAF)                \
    X(DP_PB, 4u, 0u, 0u, 1u, 2u, 0u, URDOS_RSP_USE_LEAF)                  \
    X(DS_SUBCA, 3u, 0u, 0u, 2u, 0u, 0u, URDOS_RSP_USE_SUBCA)              \
    X(DS_TLS, 4u, 0u, 0u, 2u, 0u, 0u, URDOS_RSP_USE_NONE)                 \
    X(DS_AUTH, 4u, 0u, 0u, 2u, 1u, 0u, URDOS_RSP_USE_LEAF)                \
    X(EUICC_V2, 1u, 1u, 0u, 0u, 0u, 0u, URDOS_RSP_USE_NONE)               \
    X(EUM_V2, 1u, 2u, 0u, 0u, 0u, 0u, URDOS_RSP_USE_NONE)                 \
    X(DP_TLS_V2, 1u, 3u, 0u, 0u, 0u, 0u, URDOS_RSP_USE_NONE)              \
    X(DP_AUTH_V2, 1u, 4u, 0u, 0u, 0u, 0u, URDOS_RSP_USE_LEAF_V2)          \
    X(DP_PB_V2, 1u, 5u, 0u, 0u, 0u, 0u, URDOS_RSP_USE_LEAF_V2)            \
    X(DS_TLS_V2, 1u, 6u, 0u, 0u, 0u, 0u, URDOS_RSP_USE_NONE)              \
    X(DS_AUTH_V2, 1u, 7u, 0u, 0u, 0u, 0u, URDOS_RSP_USE_LEAF_V2)

typedef enum {
#define X(name, arcs, a1, a2, a3, a4, a5, use) URDOS_RSP_POLICY_##name,
    URDOS_RSP_POLICY_ROWS(X)
#undef X
    URDOS_RSP_POLICIES
} urdos_rsp_policy;

/* The contents octets of a policy's OBJECT IDENTIFIER (X.690 clause 8.19) into `out`, at most 11; 0 for no policy. */
size_t urdos_rsp_policy_oid(urdos_rsp_policy policy, uint8_t out[11]);
/* What the card does with a certificate of the policy (URDOS_RSP_USE_*). */
unsigned urdos_rsp_policy_use(urdos_rsp_policy policy);

typedef enum {
    URDOS_RSP_VARIANT_O = 0,
    URDOS_RSP_VARIANT_A,
    URDOS_RSP_VARIANT_B,
    URDOS_RSP_VARIANT_C,
    URDOS_RSP_VARIANTS
} urdos_rsp_variant;

/* otherCertsInChain holds one or two (Table 36 NOTE 2). */
#define URDOS_RSP_CHAIN_OTHERS_MAX 2u

/*
 * Why a chain is none, when each certificate of it is right by itself (urdos_rsp_chain_verify's `link`): the
 * verdict is then URDOS_RSP_MALFORMED.
 */
typedef enum {
    URDOS_RSP_LINK_NONE = 0,     /* the verdict is a certificate's own */
    URDOS_RSP_LINK_OTHERS,       /* otherCertsInChain beside a leaf a CI signed ("If ... Variant O, otherCertsInChain SHALL be omitted"), more than two, or one that issued nothing of the chain */
    URDOS_RSP_LINK_NAME,         /* a certificate's issuer is not the subject of the one that issued it (RFC 5280 clause 6.1.3 (a)(4)) */
    URDOS_RSP_LINK_ORDER,        /* SubCAs not as Figure 30a has them: a CI SubCA under a DP or DS SubCA, two of a kind, an SM-DS SubCA above an SM-DP+ certificate */
    URDOS_RSP_LINK_PATH_LENGTH,  /* a CA certificate below one whose pathLenConstraint does not let it be (RFC 5280 clause 6.1.4 (m)) */
    URDOS_RSP_LINK_SUBCA,        /* the verdict is a SubCA's, not the leaf's */
    URDOS_RSP_LINKS
} urdos_rsp_link;

/* What a session keeps of a verified chain. */
typedef struct {
    urdos_rsp_certificate leaf;  /* the server's certificate, as urdos_rsp_certificate_verify keeps it */
    urdos_rsp_ci_key issuer;     /* the key that verified the leaf, with its identifier (the leaf's authority key identifier): key_id points into `leaf` */
    uint8_t variant;             /* urdos_rsp_variant */
    uint8_t ci;                  /* which of the CI keys handed in is at the top */
} urdos_rsp_chain;

/*
 * Clause 4.5.2.2 for the chain of a server certificate of `role` (URDOS_RSP_ROLE_DP_AUTH, _DP_PB or _DS_AUTH): the
 * leaf with no others is Variant O and verified as urdos_rsp_certificate_verify verifies it; with one or two others
 * the chain has to be one of variants A, B and C, each SubCA held to its table (10a, 12b, 14a) and the leaf to its
 * table (13, 15) with the policies of v3, every signature verified from the CI key down. `out` is written only for
 * URDOS_RSP_OK; `link` (may be NULL) says why for a chain that is none (URDOS_RSP_MALFORMED). `out->issuer.key_id`
 * points into `out` itself: copy the structure whole, never one member.
 */
urdos_rsp_verdict urdos_rsp_chain_verify(urdos_rsp_span leaf, const urdos_rsp_span *others, size_t others_count, urdos_rsp_role role,
                                         const urdos_rsp_ci_key *trusted, size_t trusted_count, urdos_rsp_chain *out, uint8_t *link);

/*
 * One leaf of a variant under one issuer key: CERT.DPpb.SIG under the issuer of the session's CERT.DPauth.SIG (SGP.22
 * v3.1 clause 5.7.5: "certified by the same certificate (i.e., both certificates contain the same keyIdentifier in
 * authorityKeyIdentifier)"). Variant O is urdos_rsp_certificate_verify with that one key.
 */
urdos_rsp_verdict urdos_rsp_leaf_verify(urdos_rsp_span leaf, urdos_rsp_role role, urdos_rsp_variant variant, const urdos_rsp_ci_key *issuer,
                                        urdos_rsp_certificate *out);

/*
 * What the revocation checks of SGP.22 v3.1 clause 5.7.13 take of a certificate (core/src/crl.c), each pointing into
 * the certificate's octets. False for octets that are not a certificate as RFC 5280 clause 4.1 has it.
 */
typedef struct {
    urdos_rsp_span tbs;              /* tbsCertificate with tag and length: what its signature is made over */
    urdos_rsp_span serial;           /* the contents of serialNumber */
    urdos_rsp_span issuer;           /* Name with tag and length */
    urdos_rsp_span subject;
    urdos_rsp_span not_before;       /* Time with tag and length */
    urdos_rsp_span not_after;
    urdos_rsp_span subject_key_id;   /* the contents of the KeyIdentifier */
    urdos_rsp_span authority_key_id;
    urdos_rsp_span crl_points;       /* the extnValue of cRLDistributionPoints (its OCTET STRING's contents), or nothing */
    bool ca;                         /* basicConstraints cA TRUE */
    bool crl_sign;                   /* keyUsage cRLSign (6) */
    bool ci_subca;                   /* its one policy is id-rspRole-ciSubCa */
    /* A321, A322: the contents of the one registeredID of subjectAltName (nothing when it has none or more than
     * one), and signatureValue, the BIT STRING with tag and length, as urdos_rsp_der_signature_verify takes it. */
    urdos_rsp_span oid;
    urdos_rsp_span signature;
} urdos_rsp_fields;

bool urdos_rsp_certificate_fields(urdos_rsp_span certificate, urdos_rsp_fields *out);
/* The public key of a certificate, uncompressed, on a curve the card computes on (no other verdict is given than its reading's). */
urdos_rsp_verdict urdos_rsp_certificate_key(urdos_rsp_span certificate, urdos_rsp_public_key *key);

/* A signature (BIT STRING of ECDSA-Sig-Value, as a certificate or a CRL carries it) over `signed_octets`, verified with `key`. */
urdos_rsp_verdict urdos_rsp_der_signature_verify(const urdos_rsp_public_key *key, const uint8_t *signed_octets, size_t signed_len,
                                                 const uint8_t *bit_string, size_t bit_string_len);

/*
 * The error code of AuthenticateServer for a verdict on a chain (SGP.22 v3.1 clause 5.7.13): ciPKUnknown when no CI
 * key the card holds is at the top, invalidOid when the leaf is of another role, invalidCertificate for everything
 * else that is wrong with the leaf or the chain, undefinedError for what the server did not do.
 */
uint8_t urdos_rsp_chain_error(urdos_rsp_verdict verdict, bool leaf);

#endif
