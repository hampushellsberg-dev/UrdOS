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
 * UrdOS: Ed25519 verification (RFC 8032 clause 5.1.7) and RFC 8410's certificate encodings
 * (core/src/crypto_ed25519.c), held to RFC 8032 clause 7.1's five vectors and RFC 8410 clause 10's examples, read
 * from the library by tests/ed25519_reference.py, and to that second implementation's verdicts on signatures it
 * made and mutated (tests/data/ed25519_custom.inc) and on certificates the cryptography package made.
 */
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/ed25519.h"

static void test_rfc8032(void)
{
    static const struct {
        const char *name, *secret, *public_key, *message, *signature;
    } vectors[] = {
#include "data/ed25519_rfc8032.inc"
    };
    static uint8_t message[1100];
    uint8_t key[32];
    uint8_t signature[64];
    size_t i;

    CHECK_EQ_U(sizeof(vectors) / sizeof(vectors[0]), 5);
    for (i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        size_t len = strlen(vectors[i].message) / 2u;

        CHECK_EQ_U(hex_bytes(vectors[i].public_key, key, sizeof(key)), 32);
        CHECK_EQ_U(hex_bytes(vectors[i].signature, signature, sizeof(signature)), 64);
        CHECK(len <= sizeof(message));
        CHECK_EQ_U(hex_bytes(vectors[i].message, message, sizeof(message)), len);
        CHECK(urdos_ed25519_verify(key, (len == 0u) ? NULL : message, len, signature));
        /* Every octet of the signature and of the key counts: one bit changed in each refuses. */
        signature[(i * 13u) % 64u] ^= 0x04u;
        CHECK(!urdos_ed25519_verify(key, message, len, signature));
        signature[(i * 13u) % 64u] ^= 0x04u;
        key[(i * 7u) % 32u] ^= 0x20u;
        CHECK(!urdos_ed25519_verify(key, message, len, signature));
    }
}

static void test_custom(void)
{
    static const struct {
        const char *label, *public_key, *message, *signature;
        bool verdict;
    } cases[] = {
#include "data/ed25519_custom.inc"
    };
    static uint8_t message[300];
    uint8_t key[32];
    uint8_t signature[64];
    size_t i;
    unsigned accepted = 0u;

    CHECK(sizeof(cases) / sizeof(cases[0]) >= 50u);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t len = strlen(cases[i].message) / 2u;
        bool mine;

        CHECK_EQ_U(hex_bytes(cases[i].public_key, key, sizeof(key)), 32);
        CHECK_EQ_U(hex_bytes(cases[i].signature, signature, sizeof(signature)), 64);
        CHECK(len <= sizeof(message));
        CHECK_EQ_U(hex_bytes(cases[i].message, message, sizeof(message)), len);
        mine = urdos_ed25519_verify(key, message, len, signature);
        if (mine != cases[i].verdict) {
            printf("ed25519: %s: the card says %d, the reference %d\n", cases[i].label, (int)mine, (int)cases[i].verdict);
        }
        CHECK(mine == cases[i].verdict);
        accepted += mine ? 1u : 0u;
    }
    /* Eight signatures made, the neutral key, and the key with a component of order 2. */
    CHECK_EQ_U(accepted, 10);
    CHECK(!urdos_ed25519_verify(NULL, message, 0u, signature));
    CHECK(!urdos_ed25519_verify(key, NULL, 1u, signature));
}

static void test_rfc8410(void)
{
#include "data/ed25519_rfc8410.inc"
    static const struct {
        const char *label, *der, *issuer;
        urdos_ed25519_cert_result result;
        bool signed_by;
    } made[] = {
#include "data/ed25519_certificates.inc"
    };
    uint8_t spki[44];
    uint8_t der[400];
    uint8_t issuer[32];
    urdos_ed25519_certificate certificate;
    size_t len;
    size_t i;

    /* Clause 10.1's key; clause 10.2's certificate holds an X25519 key and is signed with Ed25519 by the key of 10.1. */
    CHECK_EQ_U(hex_bytes(rfc8410_spki, spki, sizeof(spki)), 44);
    len = hex_bytes(rfc8410_certificate, der, sizeof(der));
    CHECK_EQ_U(len, 304);
    CHECK_EQ_U(urdos_ed25519_certificate_read(der, len, &certificate), URDOS_ED25519_CERT_OK);
    CHECK(!certificate.key_ed25519 && certificate.signed_ed25519 && certificate.tbs == &der[4] && certificate.tbs_len == 226u);
    CHECK(certificate.key_usage_present && certificate.key_usage == 0x0010u && !certificate.ca);
    CHECK(urdos_ed25519_certificate_signed_by(&certificate, &spki[12]));
    spki[20] ^= 0x01u;
    CHECK(!urdos_ed25519_certificate_signed_by(&certificate, &spki[12]));
    spki[20] ^= 0x01u;
    /* One octet more after the certificate, and one less. */
    CHECK_EQ_U(urdos_ed25519_certificate_read(der, len + 1u, &certificate), URDOS_ED25519_CERT_MALFORMED);
    CHECK_EQ_U(urdos_ed25519_certificate_read(der, len - 1u, &certificate), URDOS_ED25519_CERT_MALFORMED);
    /* The signatureValue of 64 octets: its BIT STRING with an unused bit is no Ed25519 signature (clause 6). */
    CHECK_EQ_U(der[239], 0x00u);
    der[239] = 0x01u;
    CHECK_EQ_U(urdos_ed25519_certificate_read(der, len, &certificate), URDOS_ED25519_CERT_SIGNATURE_FORM);
    der[239] = 0x00u;
    /* The outer signatureAlgorithm another algorithm than the TBS's (RFC 5280 clause 4.1.1.2): id-X25519 at offset 236. */
    CHECK_EQ_U(der[236], 0x70u);
    der[236] = 0x6Eu;
    CHECK_EQ_U(urdos_ed25519_certificate_read(der, len, &certificate), URDOS_ED25519_CERT_SIGNATURE_FORM);
    der[236] = 0x70u;
    /* The outer signatureAlgorithm with parameters (a NULL inside its SEQUENCE): clause 3, "MUST be absent". */
    {
        static uint8_t with_null[310];

        memcpy(with_null, der, 230u);
        with_null[230] = 0x30u;
        with_null[231] = 0x07u;
        memcpy(&with_null[232], &der[232], 5u);
        with_null[237] = 0x05u;
        with_null[238] = 0x00u;
        memcpy(&with_null[239], &der[237], len - 237u);
        with_null[1] = 0x82u;
        with_null[2] = 0x01u;
        with_null[3] = 0x2Eu; /* 300 + 2 */
        CHECK_EQ_U(urdos_ed25519_certificate_read(with_null, len + 2u, &certificate), URDOS_ED25519_CERT_PARAMETERS);
    }
    /* An Ed25519 CA and its leaves (clause 5's keyUsage rule). */
    CHECK_EQ_U(sizeof(made) / sizeof(made[0]), 5);
    for (i = 0; i < sizeof(made) / sizeof(made[0]); i++) {
        len = hex_bytes(made[i].der, der, sizeof(der));
        CHECK(len > 100u && len < sizeof(der));
        CHECK_EQ_U(hex_bytes(made[i].issuer, issuer, sizeof(issuer)), 32);
        CHECK_EQ_U(urdos_ed25519_certificate_read(der, len, &certificate), made[i].result);
        CHECK(certificate.key_ed25519 && certificate.signed_ed25519);
        CHECK(urdos_ed25519_certificate_signed_by(&certificate, issuer) == made[i].signed_by);
        /* The key's BIT STRING with an unused bit (06 03 2B 65 70 03 21 00 -> .. 01): no Ed25519 key (clause 4). */
        {
            static const uint8_t spki_head[8] = { 0x06u, 0x03u, 0x2Bu, 0x65u, 0x70u, 0x03u, 0x21u, 0x00u };
            size_t at;
            size_t found = 0u;

            for (at = 0u; at + sizeof(spki_head) <= len; at++) {
                if (memcmp(&der[at], spki_head, sizeof(spki_head)) == 0) {
                    found = at + 7u;
                    break;
                }
            }
            CHECK(found != 0u);
            der[found] = 0x01u;
            CHECK_EQ_U(urdos_ed25519_certificate_read(der, len, &certificate), URDOS_ED25519_CERT_KEY_LENGTH);
            der[found] = 0x00u;
            CHECK_EQ_U(urdos_ed25519_certificate_read(der, len, &certificate), made[i].result);
        }
        issuer[0] ^= 0x80u;
        CHECK(!urdos_ed25519_certificate_signed_by(&certificate, issuer));
    }
}

void test_ed25519(void)
{
    test_rfc8032();
    test_custom();
    test_rfc8410();
}
