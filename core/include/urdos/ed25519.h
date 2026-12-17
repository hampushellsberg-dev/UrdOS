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
 * UrdOS: Ed25519 signature verification (RFC 8032 clause 5.1, PureEdDSA with the empty context)
 * and the reading of RFC 8410's encodings of its keys and signatures in an X.509 certificate.
 * Verification only: no clause the card meets asks it to produce an Ed25519 signature. Nothing
 * here is secret, so nothing here is blinded or masked, and nothing allocates: the field
 * arithmetic is the card's own, on the stack, outside the arena of core/src/crypto_random.c.
 */
#ifndef URDOS_ED25519_H
#define URDOS_ED25519_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define URDOS_ED25519_KEY_LEN 32u
#define URDOS_ED25519_SIGNATURE_LEN 64u

/*
 * RFC 8032 clause 5.1.7: true when `signature` (ENC(R) || ENC(S)) is a signature of the `len` octets of `message` under
 * `public_key` (ENC(A)). False when R or A does not decode (clause 5.1.3: y >= p, no square root, x = 0 with the sign
 * bit set), when S is not below L, or when the cofactored group equation [8][S]B = [8]R + [8][k]A' does not hold.
 * `message` may be NULL when `len` is 0.
 */
bool urdos_ed25519_verify(const uint8_t public_key[URDOS_ED25519_KEY_LEN], const uint8_t *message, size_t len,
                          const uint8_t signature[URDOS_ED25519_SIGNATURE_LEN]);

/* RFC 8410 clause 5: the keyUsage bits (RFC 5280 clause 4.2.1.3), bit n of the BIT STRING at 1 << n. */
#define URDOS_KU_DIGITAL_SIGNATURE 0x0001u
#define URDOS_KU_NON_REPUDIATION 0x0002u
#define URDOS_KU_KEY_CERT_SIGN 0x0020u
#define URDOS_KU_CRL_SIGN 0x0040u

/*
 * What a certificate says of Ed25519, read in place (RFC 5280 clause 4.1 for the frame, RFC 8410 clauses 3, 4 and 6 for
 * the algorithm). The pointers point into the certificate.
 */
typedef struct {
    const uint8_t *tbs;                             /* the signed octets: the TBSCertificate whole, tag and length */
    size_t tbs_len;
    bool key_ed25519;                               /* the subjectPublicKeyInfo is id-Ed25519 */
    uint8_t key[URDOS_ED25519_KEY_LEN];             /* its subjectPublicKey, when it is */
    bool signed_ed25519;                            /* signatureAlgorithm and the TBS's signature are id-Ed25519 */
    uint8_t signature[URDOS_ED25519_SIGNATURE_LEN]; /* the signatureValue, when it is */
    bool key_usage_present;
    uint16_t key_usage;                             /* URDOS_KU_* bits, when present */
    bool ca;                                        /* basicConstraints with cA TRUE */
} urdos_ed25519_certificate;

typedef enum {
    URDOS_ED25519_CERT_OK = 0,
    URDOS_ED25519_CERT_MALFORMED,      /* not a certificate of RFC 5280's frame, or octets after it */
    URDOS_ED25519_CERT_PARAMETERS,     /* id-Ed25519 with parameters (RFC 8410 clause 3: "MUST be absent") */
    URDOS_ED25519_CERT_KEY_LENGTH,     /* an id-Ed25519 key not of 32 octets, or a BIT STRING with unused bits */
    URDOS_ED25519_CERT_SIGNATURE_FORM, /* an Ed25519 signatureValue not of 64 octets, or the two algorithms differ */
    URDOS_ED25519_CERT_KEY_USAGE       /* clause 5: an Ed25519 key whose keyUsage lacks every bit the clause asks for */
} urdos_ed25519_cert_result;

/* Reads `der` (one certificate, exactly `len` octets) into `out`. */
urdos_ed25519_cert_result urdos_ed25519_certificate_read(const uint8_t *der, size_t len, urdos_ed25519_certificate *out);

/* Whether a certificate read above is signed with Ed25519 by the holder of `issuer_key`: its signature over its TBS. */
bool urdos_ed25519_certificate_signed_by(const urdos_ed25519_certificate *certificate, const uint8_t issuer_key[URDOS_ED25519_KEY_LEN]);

#endif
