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
 * UrdOS (row A498): what the pinned crypto library (Mbed TLS 3.6.8) does with Ed25519 in a TLS handshake,
 * held at each of its refusals, and what the certificate policy (core/src/tls_policy.c) answers for an
 * entry or a certificate of Ed25519. The library has the names and no code: MBEDTLS_OID_ED25519
 * (include/mbedtls/oid.h:466) and MBEDTLS_TLS1_3_SIG_ED25519, 0x0807 (include/mbedtls/ssl.h:535), but
 *  - its public-key reader has no id-Ed25519 (library/pkparse.c:497 pk_get_pk_alg: MBEDTLS_ERR_PK_UNKNOWN_PK_ALG), so a
 *    certificate with an Ed25519 key ends a handshake with bad_certificate (library/ssl_tls13_generic.c:586, "default");
 *  - its certificate reader stops at the signature algorithm (library/x509.c:728, before the key at
 *    x509_crt.c:1244): MBEDTLS_ERR_X509_UNKNOWN_SIG_ALG + MBEDTLS_ERR_OID_NOT_FOUND, which the TLS 1.3
 *    reader ignores ("maybe a prior certificate was already trusted", library/ssl_tls13_generic.c:570):
 *    a certificate signed with Ed25519 is left out of the chain the client is given, never judged;
 *  - TLS 1.3's CertificateVerify has no case for 0x0807 (library/ssl_misc.h mbedtls_ssl_tls13_sig_alg_is_supported
 *    and _for_cert_verify_is_supported), and the writer of signature_algorithms leaves out what is not supported
 *    (library/ssl_tls.c:9601), so 0x0807 can be neither offered nor verified.
 * The card's own reader (core/src/crypto_ed25519.c) reads and verifies the same
 * certificates. The tests reach the library through the policy's verdicts.
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/ed25519.h"
#include "urdos/random.h"
#include "urdos/tls_policy.h"

#include "data/ed25519_rfc8410.inc"

static const struct {
    const char *label;
    const char *der;
    const char *issuer;
    urdos_ed25519_cert_result result;
    bool signed_by;
} made[] = {
#include "data/ed25519_certificates.inc"
};

/*
 * RFC 8410 clause 10.2's certificate (an X25519 key signed with Ed25519) and this test's CA and leaves, each the server's leaf
 * under an entry that can accept (a pinned P-256 key, the curve's base point, FIPS 186-4 D.1.2.3): the library stops at
 * the Ed25519 signature algorithm, and the policy answers unsupported_certificate (RFC 8446 alert 43), never
 * bad_certificate. The tests reach the library through the policy only (no test includes the library's headers).
 */
static void test_library_refusals(void)
{
    uint8_t p256[91];
    uint8_t der[400];
    size_t len;
    size_t i;
    urdos_tls_policy policy;
    urdos_tls_certificate chain[1];
    urdos_tls_report report;

    CHECK_EQ_U(hex_bytes("3059301306072a8648ce3d020106082a8648ce3d03010703420004"
                         "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
                         "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", p256, sizeof(p256)), 91);
    memset(&policy, 0, sizeof(policy));
    policy.trust = (uint8_t)URDOS_TLS_TRUST_PUBLIC_KEY;
    policy.anchor = p256;
    policy.anchor_len = sizeof(p256);
    policy.host = (const uint8_t *)"eim.example.test";
    policy.host_len = 16u;
    len = hex_bytes(rfc8410_certificate, der, sizeof(der));
    CHECK(len > 100u);
    chain[0].der = der;
    chain[0].len = len;
    CHECK_EQ_U(urdos_tls_policy_check(&policy, chain, 1u, &report), URDOS_TLS_UNSUPPORTED_CERTIFICATE);
    CHECK_EQ_U(report.alert, URDOS_TLS_ALERT_UNSUPPORTED_CERTIFICATE);
    for (i = 0; i < sizeof(made) / sizeof(made[0]); i++) {
        len = hex_bytes(made[i].der, der, sizeof(der));
        chain[0].len = len;
        CHECK_EQ_U(urdos_tls_policy_check(&policy, chain, 1u, NULL), URDOS_TLS_UNSUPPORTED_CERTIFICATE);
    }
    CHECK_EQ_U(sizeof(made) / sizeof(made[0]), 5);
}

static urdos_tls_policy entry(urdos_tls_trust trust, const uint8_t *anchor, size_t len)
{
    urdos_tls_policy policy;

    memset(&policy, 0, sizeof(policy));
    policy.trust = (uint8_t)trust;
    policy.anchor = anchor;
    policy.anchor_len = len;
    policy.host = (const uint8_t *)"eim.example.test";
    policy.host_len = 16u;
    return policy;
}

/*
 * The policy: an entry of Ed25519 (a pinned key, a pinned certificate, a CA) can never accept, so it is "no trust" before
 * any server is asked (tls_policy.c entry_usable), and a certificate of the eIM's entry that is Ed25519 gives no kind of
 * trust; the card's own reader takes the same octets and verifies the leaf under the CA.
 */
static void test_policy_answers(void)
{
    uint8_t spki[44];
    uint8_t ca[400];
    uint8_t leaf[400];
    size_t ca_len = hex_bytes(made[0].der, ca, sizeof(ca));
    size_t leaf_len = hex_bytes(made[1].der, leaf, sizeof(leaf));
    urdos_tls_certificate chain[1];
    urdos_tls_policy policy;
    urdos_tls_report report;
    urdos_tls_trust kind = URDOS_TLS_TRUST_CA;
    urdos_ed25519_certificate read_ca;
    urdos_ed25519_certificate read_leaf;

    CHECK_EQ_U(hex_bytes(rfc8410_spki, spki, sizeof(spki)), 44);
    CHECK(strcmp(made[0].label, "ca") == 0 && strcmp(made[1].label, "leaf, digitalSignature") == 0);
    chain[0].der = leaf;
    chain[0].len = leaf_len;
    policy = entry(URDOS_TLS_TRUST_CA, ca, ca_len);
    CHECK_EQ_U(urdos_tls_policy_check(&policy, chain, 1u, &report), URDOS_TLS_NO_TRUST);
    CHECK_EQ_U(report.depth, 0);
    policy = entry(URDOS_TLS_TRUST_PUBLIC_KEY, spki, sizeof(spki));
    CHECK_EQ_U(urdos_tls_policy_check(&policy, chain, 1u, NULL), URDOS_TLS_NO_TRUST);
    policy = entry(URDOS_TLS_TRUST_CERTIFICATE, leaf, leaf_len);
    CHECK_EQ_U(urdos_tls_policy_check(&policy, chain, 1u, NULL), URDOS_TLS_NO_TRUST);
    CHECK(urdos_tls_policy_certificate_trust(ca, ca_len, &kind));
    CHECK_EQ_U(kind, URDOS_TLS_TRUST_NOTHING);
    kind = URDOS_TLS_TRUST_CA;
    CHECK(urdos_tls_policy_certificate_trust(leaf, leaf_len, &kind));
    CHECK_EQ_U(kind, URDOS_TLS_TRUST_NOTHING);
    /* The card itself reads both and verifies the leaf under the CA's key. */
    CHECK_EQ_U(urdos_ed25519_certificate_read(ca, ca_len, &read_ca), URDOS_ED25519_CERT_OK);
    CHECK_EQ_U(urdos_ed25519_certificate_read(leaf, leaf_len, &read_leaf), URDOS_ED25519_CERT_OK);
    CHECK(read_ca.key_ed25519 && read_ca.ca && read_leaf.signed_ed25519);
    CHECK(urdos_ed25519_certificate_signed_by(&read_leaf, read_ca.key));
}

void test_tls_ed25519(void)
{
    test_library_refusals();
    test_policy_answers();
}
