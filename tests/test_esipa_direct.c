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
 * UrdOS tests: the pieces of C23's direct download that read no state (core/src/esipa_direct.c): the Activation
 * Code of SGP.22 v2.7 clause 4.1 (Table 8 and the six examples of page 124/125, each row of the table), the SM-DP+
 * OID's dotted form as DER content octets (X.690 (02/2021) clause 8.19), and the registeredID of a certificate's
 * subjectAltName, on the SGP.26 Variant O CERT.DP.TLS and the test PKI of tests/vectors/tls_policy_ci.inc.
 */
#include <string.h>

#include "check.h"
#include "urdos/esipa.h"

#include "vectors/tls_policy_ci.inc"

static bool text_is(const urdos_esipa_octets *o, const char *text)
{
    size_t n = strlen(text);

    return o->len == n && (n == 0u || (o->data != NULL && memcmp(o->data, text, n) == 0));
}

static bool ac(const char *text, urdos_esipa_ac *out)
{
    return urdos_esipa_ac_read((const uint8_t *)text, strlen(text), out);
}

static void test_activation_code(void)
{
    static const struct {
        const char *text;
        bool ok;
        const char *address;
        const char *token;
        const char *oid;
        bool cc;
    } rows[] = {
        /* The examples of clause 4.1, each with what the table makes of it. */
        { "1$SMDP.GSMA.COM$04386-AGYFT-A74Y8-3F815", true, "SMDP.GSMA.COM", "04386-AGYFT-A74Y8-3F815", "", false },
        { "1$SMDP.GSMA.COM$04386-AGYFT-A74Y8-3F815$$1", true, "SMDP.GSMA.COM", "04386-AGYFT-A74Y8-3F815", "", true },
        { "1$SMDP.GSMA.COM$04386-AGYFT-A74Y8-3F815$1.3.6.1.4.1.31746$1", true, "SMDP.GSMA.COM", "04386-AGYFT-A74Y8-3F815", "1.3.6.1.4.1.31746", true },
        { "1$SMDP.GSMA.COM$04386-AGYFT-A74Y8-3F815$1.3.6.1.4.1.31746", true, "SMDP.GSMA.COM", "04386-AGYFT-A74Y8-3F815", "1.3.6.1.4.1.31746", false },
        { "1$SMDP.GSMA.COM$$1.3.6.1.4.1.31746", true, "SMDP.GSMA.COM", "", "1.3.6.1.4.1.31746", false },
        /* "the Device SHALL ignore a delimiter and any further parameters following those defined in Table 8". */
        { "1$A$B$2.999$1$more$and more", true, "A", "B", "2.999", true },
        { "1$A$B$$$", true, "A", "B", "", false },
        { "1$A$", true, "A", "", "", false },                  /* AC_Token "MAY be zero-length" (clause 4.1.1) */
        /* "SHALL treat an AC_Format other than "1" as invalid"; the address and the delimiter before AC_Token are M. */
        { "2$A$B", false, "", "", "", false },
        { "$A$B", false, "", "", "", false },
        { "11$A$B", false, "", "", "", false },
        { "1$$B", false, "", "", "", false },
        { "1$A", false, "", "", "", false },
        { "1", false, "", "", "", false },
        { "", false, "", "", "", false },
        /* The flag "SHALL be present and set to "1" if Confirmation Code is required; otherwise it SHALL be absent". */
        { "1$A$B$$0", false, "", "", "", false },
        { "1$A$B$$11", false, "", "", "", false },
    };
    char longest[257];
    urdos_esipa_ac got;
    size_t i;

    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        bool ok = ac(rows[i].text, &got);

        CHECK_EQ_U(ok, rows[i].ok);
        if (ok && rows[i].ok) {
            CHECK(text_is(&got.address, rows[i].address));
            CHECK(text_is(&got.token, rows[i].token));
            CHECK(text_is(&got.oid, rows[i].oid));
            CHECK_EQ_U(got.oid.data == NULL, rows[i].oid[0] == '\0');
            CHECK_EQ_U(got.cc_required, rows[i].cc);
        }
    }
    /* "The maximum length of the Activation Code SHALL be 255 characters". */
    memset(longest, 'A', sizeof(longest));
    memcpy(longest, "1$A$", 4u);
    longest[255] = '\0';
    CHECK(ac(longest, &got));
    longest[255] = 'A';
    longest[256] = '\0';
    CHECK(!ac(longest, &got));
    CHECK(!urdos_esipa_ac_read(NULL, 0u, &got));
}

static void test_oid(void)
{
    static const struct {
        const char *text;
        bool ok;
        uint8_t octets[12];
        size_t len;
    } rows[] = {
        { "2.999.10", true, { 0x88, 0x37, 0x0A }, 3u },                                 /* 2 * 40 + 999 = 1079 */
        { "1.3.6.1.4.1.31746", true, { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xF8, 0x02 }, 8u },
        { "2.23.146.1.2.1.3", true, { 0x67, 0x81, 0x12, 0x01, 0x02, 0x01, 0x03 }, 7u },  /* id-rspRole-dp-tls */
        { "0.39", true, { 0x27 }, 1u },
        { "2.4294967295", true, { 0x90, 0x80, 0x80, 0x80, 0x4F }, 5u },                 /* 80 + 2^32 - 1 = 2^32 + 79 */
        { "1.40", false, { 0 }, 0u },        /* Y below 40 under 0 and 1 (X.660) */
        { "3.1", false, { 0 }, 0u },
        { "2", false, { 0 }, 0u },           /* two arcs at least */
        { "2..1", false, { 0 }, 0u },
        { "2.1.", false, { 0 }, 0u },
        { ".2.1", false, { 0 }, 0u },
        { "02.1", false, { 0 }, 0u },        /* no leading zero */
        { "2.4294967296", false, { 0 }, 0u },
        { "2.a", false, { 0 }, 0u },
        { "", false, { 0 }, 0u },
    };
    uint8_t out[16];
    size_t len = 0u;
    size_t i;

    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        bool ok = urdos_esipa_oid_encode((const uint8_t *)rows[i].text, strlen(rows[i].text), out, sizeof(out), &len);

        CHECK_EQ_U(ok, rows[i].ok);
        if (ok && rows[i].ok) {
            CHECK_EQ_U(len, rows[i].len);
            CHECK(memcmp(out, rows[i].octets, rows[i].len) == 0);
        }
    }
    /* No room: refused, never cut. */
    CHECK(!urdos_esipa_oid_encode((const uint8_t *)"1.3.6.1.4.1.31746", 17u, out, 7u, &len));
    CHECK(urdos_esipa_oid_encode((const uint8_t *)"1.3.6.1.4.1.31746", 17u, out, 8u, &len));
}

static void test_certificate_oid(void)
{
    static const uint8_t dp_oid[] = { 0x88, 0x37, 0x0A };  /* 2.999.10 */
    urdos_esipa_octets oid;
    uint8_t cut[sizeof(CIFX_SGP26_DP_NIST)];

    /* The SGP.26 CERT.DP.TLS: "Registered ID:2.999.10" beside its dNSName; the test PKI's leaves the same. */
    CHECK(urdos_esipa_certificate_oid(CIFX_SGP26_DP_NIST, sizeof(CIFX_SGP26_DP_NIST), &oid));
    CHECK(oid.len == sizeof(dp_oid) && memcmp(oid.data, dp_oid, sizeof(dp_oid)) == 0);
    CHECK(urdos_esipa_certificate_oid(CIFX_DP, sizeof(CIFX_DP), &oid));
    CHECK(oid.len == sizeof(dp_oid) && memcmp(oid.data, dp_oid, sizeof(dp_oid)) == 0);
    CHECK(urdos_esipa_certificate_oid(CIFX_SGP26_DS_NIST, sizeof(CIFX_SGP26_DS_NIST), &oid));
    CHECK(oid.len == 3u);   /* 2.999.15, the Root SM-DS's (testrootsmds.example.com) */
    /* No subjectAltName (the CI's certificate); a certificate cut short; octets that are no certificate. */
    CHECK(!urdos_esipa_certificate_oid(CIFX_CI_CERT, sizeof(CIFX_CI_CERT), &oid));
    CHECK(oid.data == NULL && oid.len == 0u);
    memcpy(cut, CIFX_SGP26_DP_NIST, sizeof(cut));
    CHECK(!urdos_esipa_certificate_oid(cut, sizeof(cut) - 1u, &oid));
    CHECK(!urdos_esipa_certificate_oid(CIFX_CI_ID, sizeof(CIFX_CI_ID), &oid));
    CHECK(!urdos_esipa_certificate_oid(NULL, 0u, &oid));
}

void test_esipa_direct(void);
void test_esipa_direct(void)
{
    test_activation_code();
    test_oid();
    test_certificate_oid();
}
