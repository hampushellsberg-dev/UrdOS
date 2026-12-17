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
 * UrdOS tests: the RSP certificates and signatures (core/src/rsp_pki.c) against what is outside the tree:
 *
 * - the SGP.26 test certificates and keys as they ship, both curves: the server certificates of SGP.22 version 2
 *   (Variant O) accepted and what the card keeps of them held to Python's cryptography, the certificates of the five
 *   other roles and of the version 3 chains (Variants A, B and C) refused, and the two invalid kinds of SGP.26 v1.5
 *   clause 4.2 (a changed signature, a 192-bit curve), made as that clause makes them;
 * - certificates under a test CI, each wrong in one way, with the one verdict it has to have;
 * - signatures made by cryptography that the card verifies, and the card's own, deterministic by FIPS 186-5 clause
 *   6.3.2, which have to be the octets cryptography's deterministic mode makes (the generator of the vectors computed
 *   each r a second time from Appendix A.3.3).
 *
 * The vectors are tests/vectors/rsp_pki.inc, written by tools/vectors/rsp_pki.py.
 */
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/random.h"
#include "urdos/rsp_pki.h"

typedef struct {
    const char *name;
    const uint8_t *der;
    size_t len;
    urdos_rsp_role role;       /* the role asked for */
    urdos_rsp_verdict verdict;
    int ci;                    /* for an accepted one: which key of V_TRUSTED verified it */
    urdos_rsp_curve curve;
    const uint8_t *key;
    const uint8_t *oid;
    size_t oid_len;
    const uint8_t *subject_key_id;
    size_t subject_key_id_len;
    const uint8_t *authority_key_id;
    size_t authority_key_id_len;
} rsp_vector_certificate;

typedef struct {
    const char *name;
    urdos_rsp_curve curve;
    const uint8_t *key;
    const uint8_t *message;
    size_t message_len;
    const uint8_t *more;
    size_t more_len;
    const uint8_t *signature;
    size_t signature_len;
    urdos_rsp_verdict verdict;
} rsp_vector_signature;

typedef struct {
    const char *name;
    urdos_rsp_curve curve;
    const uint8_t *private_key;
    const uint8_t *public_key;
    const uint8_t *message;
    size_t message_len;
    const uint8_t *more;
    size_t more_len;
    const uint8_t *signature;
} rsp_vector_sign;

#include "vectors/rsp_pki.inc"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define TRUSTED COUNT(V_TRUSTED)

/* Bytes for the library's blinding: a generator of the card's kind with a fixed seed, or a source that fails. */
static urdos_random blind_generator;
static unsigned blind_calls;

static bool blind(void *context, uint8_t *into, size_t len)
{
    (void)context;
    blind_calls++;
    return urdos_random_bytes(&blind_generator, into, len);
}

static bool no_bytes(void *context, uint8_t *into, size_t len)
{
    (void)context;
    (void)into;
    (void)len;
    return false;
}

/* A source that fills the buffer and then says it failed: what it wrote is not to be used. */
static bool spoiled_bytes(void *context, uint8_t *into, size_t len)
{
    (void)context;
    memset(into, 0x5A, len);
    return false;
}

static void say(const char *what, const char *name)
{
    URDOS_TEST_FAIL("FAILED %s: %s\n", what, name);
    urdos_test_checks++;
}

static bool untouched(const urdos_rsp_certificate *kept)
{
    const uint8_t *octets = (const uint8_t *)kept;
    size_t i;

    for (i = 0; i < sizeof(*kept); i++) {
        if (octets[i] != 0xEEu) {
            return false;
        }
    }
    return true;
}

/* One certificate asked once: the verdict, and for anything but an acceptance nothing written. */
static urdos_rsp_verdict ask(const uint8_t *der, size_t len, urdos_rsp_role role, const urdos_rsp_ci_key *trusted, size_t count,
                             urdos_rsp_certificate *kept)
{
    size_t used = urdos_crypto_arena_used();
    urdos_rsp_verdict verdict;

    memset(kept, 0xEE, sizeof(*kept));
    verdict = urdos_rsp_certificate_verify(der, len, role, trusted, count, kept);
    CHECK(verdict == URDOS_RSP_OK || untouched(kept));
    CHECK_EQ_U(urdos_crypto_arena_used(), used);
    return verdict;
}

/* ---- the tables of the header: every row of each ---- */
static void test_header_tables(void)
{
    /* SGP.22 v2.7 clause 2.6.7.1: three curves. */
    static const struct {
        urdos_rsp_curve curve;
        bool built;
    } curves[] = {
#define X(name, built) { URDOS_RSP_CURVE_##name, built },
        URDOS_RSP_CURVE_ROWS(X)
#undef X
    };
    /* SGP.22 v2.7 Annex H: eight roles, by the last arc of the OID. */
    static const struct {
        urdos_rsp_role role;
        unsigned arc;
        bool verified;
    } roles[] = {
#define X(name, arc, verified, why) { URDOS_RSP_ROLE_##name, arc, verified },
        URDOS_RSP_ROLE_ROWS(X)
#undef X
    };
    static const struct {
        unsigned value;
        bool from;
    } authenticate[] = {
#define X(name, value, from) { value, from },
        URDOS_RSP_AUTHENTICATE_ERROR_ROWS(X)
#undef X
    }, download[] = {
#define X(name, value, from) { value, from },
        URDOS_RSP_DOWNLOAD_ERROR_ROWS(X)
#undef X
    };
    /*
     * The same four tables written a second time, from the pages: SGP.22 v2.7 clause 2.6.7.1 (the two curves the card
     * declares are built), Annex H (the role by the last arc; clauses 5.7.13 and 5.7.5 for the three an eUICC is
     * handed), and the two enumerations of clauses 5.7.13 and 5.7.5.
     */
    static const struct {
        urdos_rsp_curve curve;
        bool built;
    } curves_of_the_page[] = {
        { URDOS_RSP_CURVE_P256, true },             /* NIST P-256 */
        { URDOS_RSP_CURVE_BRAINPOOL_P256R1, true }, /* brainpoolP256r1 */
        { URDOS_RSP_CURVE_FRP256V1, true },         /* FRP256V1, built (A94) */
    };
    static const struct {
        urdos_rsp_role role;
        unsigned arc;
        bool verified;
    } roles_of_the_page[] = {
        { URDOS_RSP_ROLE_CI, 0, false },     /* id-rspRole-ci */
        { URDOS_RSP_ROLE_EUICC, 1, false },  /* id-rspRole-euicc */
        { URDOS_RSP_ROLE_EUM, 2, false },    /* id-rspRole-eum */
        { URDOS_RSP_ROLE_DP_TLS, 3, false }, /* id-rspRole-dp-tls */
        { URDOS_RSP_ROLE_DP_AUTH, 4, true }, /* id-rspRole-dp-auth */
        { URDOS_RSP_ROLE_DP_PB, 5, true },   /* id-rspRole-dp-pb */
        { URDOS_RSP_ROLE_DS_TLS, 6, false }, /* id-rspRole-ds-tls */
        { URDOS_RSP_ROLE_DS_AUTH, 7, true }, /* id-rspRole-ds-auth */
    };
    static const struct {
        unsigned value;
        bool from;
    } authenticate_of_the_page[] = {
        { 1, true },    /* invalidCertificate */
        { 2, true },    /* invalidSignature */
        { 3, true },    /* unsupportedCurve */
        { 4, false },   /* noSessionContext: the session's */
        { 5, true },    /* invalidOid */
        { 6, false },   /* euiccChallengeMismatch: the session's */
        { 7, true },    /* ciPKUnknown */
        { 127, true },  /* undefinedError */
    }, download_of_the_page[] = {
        { 1, true },    /* invalidCertificate */
        { 2, true },    /* invalidSignature */
        { 3, true },    /* unsupportedCurve */
        { 4, false },   /* noSessionContext: the session's */
        { 5, false },   /* invalidTransactionId: the session's */
        { 127, true },  /* undefinedError */
    };
    unsigned i;
    unsigned v;
    unsigned built = 0;
    unsigned verified = 0;

    CHECK_EQ_U(COUNT(curves), COUNT(curves_of_the_page));
    CHECK_EQ_U(COUNT(roles), COUNT(roles_of_the_page));
    CHECK_EQ_U(COUNT(authenticate), COUNT(authenticate_of_the_page));
    CHECK_EQ_U(COUNT(download), COUNT(download_of_the_page));
    for (i = 0; i < COUNT(curves) && i < COUNT(curves_of_the_page); i++) {
        CHECK(curves[i].curve == curves_of_the_page[i].curve && curves[i].built == curves_of_the_page[i].built);
    }
    for (i = 0; i < COUNT(roles) && i < COUNT(roles_of_the_page); i++) {
        CHECK(roles[i].role == roles_of_the_page[i].role && roles[i].arc == roles_of_the_page[i].arc &&
              roles[i].verified == roles_of_the_page[i].verified);
    }
    for (i = 0; i < COUNT(authenticate) && i < COUNT(authenticate_of_the_page); i++) {
        CHECK(authenticate[i].value == authenticate_of_the_page[i].value && authenticate[i].from == authenticate_of_the_page[i].from);
    }
    for (i = 0; i < COUNT(download) && i < COUNT(download_of_the_page); i++) {
        CHECK(download[i].value == download_of_the_page[i].value && download[i].from == download_of_the_page[i].from);
    }
    CHECK_EQ_U(COUNT(curves), 3);
    for (i = 0; i < COUNT(curves); i++) {
        CHECK(urdos_rsp_curve_built(curves[i].curve) == curves[i].built);
        built += curves[i].built ? 1u : 0u;
    }
    CHECK_EQ_U(built, 3);
    CHECK(urdos_rsp_curve_built(URDOS_RSP_CURVE_P256) && urdos_rsp_curve_built(URDOS_RSP_CURVE_BRAINPOOL_P256R1));
    /* FRP256V1 (A94): tests/test_rsp_v3.c holds it to tests/frp256v1.py. */
    CHECK(urdos_rsp_curve_built(URDOS_RSP_CURVE_FRP256V1) && !urdos_rsp_curve_built(URDOS_RSP_CURVE_NONE));
    CHECK(!urdos_rsp_curve_built(URDOS_RSP_CURVE_END) && !urdos_rsp_curve_built((urdos_rsp_curve)255));

    CHECK_EQ_U(COUNT(roles), 8);
    CHECK_EQ_U(URDOS_RSP_ROLES, 8);
    for (i = 0; i < COUNT(roles); i++) {
        CHECK_EQ_U(roles[i].role, roles[i].arc);
        CHECK_EQ_U(roles[i].arc, i);
        CHECK(urdos_rsp_role_verified(roles[i].role) == roles[i].verified);
        verified += roles[i].verified ? 1u : 0u;
        /* The OID of the role, as the generator of the vectors encodes it: id-rspRole and the arc. */
        CHECK_EQ_U(V_ROLE_OID[i][6], i);
        CHECK(memcmp(V_ROLE_OID[i], V_ROLE_OID[0], 6) == 0);
    }
    CHECK_EQ_U(verified, 3);
    CHECK(urdos_rsp_role_verified(URDOS_RSP_ROLE_DP_AUTH) && urdos_rsp_role_verified(URDOS_RSP_ROLE_DP_PB) &&
          urdos_rsp_role_verified(URDOS_RSP_ROLE_DS_AUTH));
    CHECK(!urdos_rsp_role_verified(URDOS_RSP_ROLES) && !urdos_rsp_role_verified((urdos_rsp_role)255));
    CHECK_EQ_U(URDOS_RSP_ROLE_DP_AUTH, 4);
    CHECK_EQ_U(URDOS_RSP_ROLE_DP_PB, 5);
    CHECK_EQ_U(URDOS_RSP_ROLE_DS_AUTH, 7);

    /*
     * AuthenticateErrorCode (clause 5.7.13), eight values, and DownloadErrorCode (clause 5.7.5), six: a code is given
     * by some verdict exactly when its row says so, and no verdict gives a value that is no row.
     */
    CHECK_EQ_U(COUNT(authenticate), 8);
    CHECK_EQ_U(COUNT(download), 6);
    for (i = 0; i < COUNT(authenticate); i++) {
        bool given = false;

        for (v = 1; v < URDOS_RSP_VERDICTS; v++) {
            given = given || urdos_rsp_authenticate_error((urdos_rsp_verdict)v, false) == authenticate[i].value ||
                    urdos_rsp_authenticate_error((urdos_rsp_verdict)v, true) == authenticate[i].value;
        }
        CHECK(given == authenticate[i].from);
    }
    for (i = 0; i < COUNT(download); i++) {
        bool given = false;

        for (v = 1; v < URDOS_RSP_VERDICTS; v++) {
            given = given || urdos_rsp_download_error((urdos_rsp_verdict)v, false) == download[i].value ||
                    urdos_rsp_download_error((urdos_rsp_verdict)v, true) == download[i].value;
        }
        CHECK(given == download[i].from);
    }
    for (v = 0; v <= URDOS_RSP_VERDICTS; v++) {
        unsigned both;

        for (both = 0; both < 2u; both++) {
            unsigned a = urdos_rsp_authenticate_error((urdos_rsp_verdict)v, both != 0u);
            unsigned d = urdos_rsp_download_error((urdos_rsp_verdict)v, both != 0u);
            bool a_row = false;
            bool d_row = false;

            for (i = 0; i < COUNT(authenticate); i++) {
                a_row = a_row || a == authenticate[i].value;
            }
            for (i = 0; i < COUNT(download); i++) {
                d_row = d_row || d == download[i].value;
            }
            CHECK((v == URDOS_RSP_OK) ? (a == URDOS_RSP_NO_ERROR && d == URDOS_RSP_NO_ERROR) : (a_row && d_row && a != 0u && d != 0u));
        }
    }
    /* The values of the two clauses, and which verdict gives which (SGP.23 v1.16 clauses 4.2.18 and 4.2.10 for the reading). */
    CHECK_EQ_U(URDOS_RSP_AUTHENTICATE_INVALID_CERTIFICATE, 1);
    CHECK_EQ_U(URDOS_RSP_AUTHENTICATE_INVALID_SIGNATURE, 2);
    CHECK_EQ_U(URDOS_RSP_AUTHENTICATE_UNSUPPORTED_CURVE, 3);
    CHECK_EQ_U(URDOS_RSP_AUTHENTICATE_NO_SESSION_CONTEXT, 4);
    CHECK_EQ_U(URDOS_RSP_AUTHENTICATE_INVALID_OID, 5);
    CHECK_EQ_U(URDOS_RSP_AUTHENTICATE_EUICC_CHALLENGE_MISMATCH, 6);
    CHECK_EQ_U(URDOS_RSP_AUTHENTICATE_CI_PK_UNKNOWN, 7);
    CHECK_EQ_U(URDOS_RSP_AUTHENTICATE_UNDEFINED_ERROR, 127);
    CHECK_EQ_U(URDOS_RSP_DOWNLOAD_INVALID_CERTIFICATE, 1);
    CHECK_EQ_U(URDOS_RSP_DOWNLOAD_INVALID_SIGNATURE, 2);
    CHECK_EQ_U(URDOS_RSP_DOWNLOAD_UNSUPPORTED_CURVE, 3);
    CHECK_EQ_U(URDOS_RSP_DOWNLOAD_NO_SESSION_CONTEXT, 4);
    CHECK_EQ_U(URDOS_RSP_DOWNLOAD_INVALID_TRANSACTION_ID, 5);
    CHECK_EQ_U(URDOS_RSP_DOWNLOAD_UNDEFINED_ERROR, 127);
    {
        static const struct {
            urdos_rsp_verdict verdict;
            unsigned authenticate, authenticate_signature, download, download_signature;
        } codes[] = {
            { URDOS_RSP_OK, 0, 0, 0, 0 },
            { URDOS_RSP_BAD_REQUEST, 127, 127, 127, 127 },
            { URDOS_RSP_MALFORMED, 1, 1, 1, 1 },
            { URDOS_RSP_VERSION, 1, 1, 1, 1 },
            { URDOS_RSP_ALGORITHM, 1, 1, 1, 1 },
            { URDOS_RSP_UNSUPPORTED_CURVE, 3, 3, 3, 3 },
            { URDOS_RSP_EXTENSION_MISSING, 1, 1, 1, 1 },
            { URDOS_RSP_CRITICALITY, 1, 1, 1, 1 },
            { URDOS_RSP_CRITICAL_UNKNOWN, 1, 1, 1, 1 },
            { URDOS_RSP_KEY_USAGE, 1, 1, 1, 1 },
            { URDOS_RSP_CA, 1, 1, 1, 1 },
            { URDOS_RSP_ROLE, 5, 5, 1, 1 },
            { URDOS_RSP_ENTITY_OID, 1, 1, 1, 1 },
            { URDOS_RSP_CI_UNKNOWN, 7, 7, 1, 1 },
            { URDOS_RSP_CURVE_MISMATCH, 1, 1, 1, 1 },
            { URDOS_RSP_BAD_KEY, 127, 127, 127, 127 },
            { URDOS_RSP_SIGNATURE, 1, 2, 1, 2 },
            { URDOS_RSP_NOT_CHECKED, 127, 127, 127, 127 },
            { URDOS_RSP_VERDICTS, 127, 127, 127, 127 },
        };

        CHECK_EQ_U(COUNT(codes), URDOS_RSP_VERDICTS + 1u);
        for (i = 0; i < COUNT(codes); i++) {
            CHECK_EQ_U(codes[i].verdict, i);
            CHECK_EQ_U(urdos_rsp_authenticate_error(codes[i].verdict, false), codes[i].authenticate);
            CHECK_EQ_U(urdos_rsp_authenticate_error(codes[i].verdict, true), codes[i].authenticate_signature);
            CHECK_EQ_U(urdos_rsp_download_error(codes[i].verdict, false), codes[i].download);
            CHECK_EQ_U(urdos_rsp_download_error(codes[i].verdict, true), codes[i].download_signature);
        }
    }
}

/* ---- every certificate of the vectors: its verdict, and what is kept of an accepted one ---- */
static void test_certificates(void)
{
    unsigned seen[URDOS_RSP_VERDICTS];
    unsigned accepted[URDOS_RSP_ROLES][URDOS_RSP_CURVE_END];
    urdos_rsp_certificate kept;
    urdos_rsp_certificate again;
    unsigned i;

    memset(seen, 0, sizeof(seen));
    memset(accepted, 0, sizeof(accepted));
    for (i = 0; i < COUNT(V_CERTIFICATES); i++) {
        const rsp_vector_certificate *c = &V_CERTIFICATES[i];
        urdos_rsp_verdict verdict = ask(c->der, c->len, c->role, V_TRUSTED, TRUSTED, &kept);

        urdos_test_checks++;
        if (verdict != c->verdict) {
            URDOS_TEST_FAIL("FAILED certificate \"%s\": verdict %u, expected %u\n", c->name, (unsigned)verdict, (unsigned)c->verdict);
            continue;
        }
        seen[verdict]++;
        /* Asked again, the same answer: nothing is kept between two questions. */
        CHECK_EQ_U(ask(c->der, c->len, c->role, V_TRUSTED, TRUSTED, &again), verdict);
        if (verdict != URDOS_RSP_OK) {
            continue;
        }
        CHECK(memcmp(&kept, &again, sizeof(kept)) == 0);
        if (kept.role != c->role || (int)kept.ci != c->ci || kept.key.curve != c->curve ||
            memcmp(kept.key.point, c->key, URDOS_RSP_PUBLIC_LEN) != 0 || kept.oid_len != c->oid_len ||
            memcmp(kept.oid, c->oid, c->oid_len) != 0 || kept.subject_key_id_len != c->subject_key_id_len ||
            memcmp(kept.subject_key_id, c->subject_key_id, c->subject_key_id_len) != 0 ||
            kept.authority_key_id_len != c->authority_key_id_len ||
            memcmp(kept.authority_key_id, c->authority_key_id, c->authority_key_id_len) != 0) {
            say("what is kept of certificate", c->name);
        }
        /* Behind what is kept there are zeros: the structure can be compared and stored whole. */
        {
            size_t at;
            bool zeros = true;

            for (at = kept.oid_len; at < sizeof(kept.oid); at++) {
                zeros = zeros && kept.oid[at] == 0u;
            }
            for (at = kept.subject_key_id_len; at < sizeof(kept.subject_key_id); at++) {
                zeros = zeros && kept.subject_key_id[at] == 0u;
            }
            for (at = kept.authority_key_id_len; at < sizeof(kept.authority_key_id); at++) {
                zeros = zeros && kept.authority_key_id[at] == 0u;
            }
            CHECK(zeros);
        }
        accepted[c->role][c->curve]++;
        /* The key of an accepted certificate is the CI's curve, and the CI the one its identifier names. */
        CHECK_EQ_U(kept.key.curve, V_TRUSTED[kept.ci].key.curve);
        CHECK(kept.authority_key_id_len == V_TRUSTED[kept.ci].key_id_len &&
              memcmp(kept.authority_key_id, V_TRUSTED[kept.ci].key_id, kept.authority_key_id_len) == 0);
    }
    /* Every refusal the library has for a certificate was provoked by one, and each role was accepted on each curve. */
    for (i = URDOS_RSP_MALFORMED; i < URDOS_RSP_VERDICTS; i++) {
        if (i == URDOS_RSP_BAD_KEY || i == URDOS_RSP_NOT_CHECKED) {
            continue;                      /* a key of the card's own that is none, and a full arena: below */
        }
        urdos_test_checks++;
        if (seen[i] == 0u) {
            URDOS_TEST_FAIL("FAILED no certificate of the vectors is refused with verdict %u\n", i);
        }
    }
    CHECK(seen[URDOS_RSP_OK] >= 30u);
    CHECK(accepted[URDOS_RSP_ROLE_DP_AUTH][URDOS_RSP_CURVE_P256] >= 2u && accepted[URDOS_RSP_ROLE_DP_AUTH][URDOS_RSP_CURVE_BRAINPOOL_P256R1] >= 2u);
    CHECK(accepted[URDOS_RSP_ROLE_DP_PB][URDOS_RSP_CURVE_P256] >= 2u && accepted[URDOS_RSP_ROLE_DP_PB][URDOS_RSP_CURVE_BRAINPOOL_P256R1] >= 2u);
    CHECK(accepted[URDOS_RSP_ROLE_DS_AUTH][URDOS_RSP_CURVE_P256] >= 1u && accepted[URDOS_RSP_ROLE_DS_AUTH][URDOS_RSP_CURVE_BRAINPOOL_P256R1] >= 1u);
}

/* ---- what is asked wrongly, and the CI keys the card holds ---- */
static void test_requests(void)
{
    const rsp_vector_certificate *nist = &V_CERTIFICATES[V_DPAUTH_NIST];
    const rsp_vector_certificate *brp = &V_CERTIFICATES[V_DPAUTH_BRP];
    urdos_rsp_ci_key keys[4];
    urdos_rsp_certificate kept;
    uint8_t long_id[URDOS_RSP_KEY_ID_MAX + 1u];
    unsigned role;

    CHECK_EQ_U(TRUSTED, 4);
    CHECK_EQ_U(nist->verdict, URDOS_RSP_OK);
    CHECK_EQ_U(brp->verdict, URDOS_RSP_OK);
    /* Only the three roles an eUICC verifies are asked for; any other is the caller's mistake, whatever the certificate. */
    for (role = 0; role <= 256u; role++) {
        urdos_rsp_verdict verdict = ask(nist->der, nist->len, (urdos_rsp_role)role, V_TRUSTED, TRUSTED, &kept);

        if (role == URDOS_RSP_ROLE_DP_AUTH) {
            CHECK_EQ_U(verdict, URDOS_RSP_OK);
        } else if (role == URDOS_RSP_ROLE_DP_PB || role == URDOS_RSP_ROLE_DS_AUTH) {
            CHECK_EQ_U(verdict, URDOS_RSP_ROLE);
        } else {
            CHECK_EQ_U(verdict, URDOS_RSP_BAD_REQUEST);
        }
    }
    /* The card's own certificate asked as each of its roles is no question this library answers, and as a server's it is none. */
    CHECK_EQ_U(ask(V_CERT_EUICC_NIST, sizeof(V_CERT_EUICC_NIST), URDOS_RSP_ROLE_EUICC, V_TRUSTED, TRUSTED, &kept), URDOS_RSP_BAD_REQUEST);
    CHECK_EQ_U(ask(V_CERT_EUICC_NIST, sizeof(V_CERT_EUICC_NIST), URDOS_RSP_ROLE_DP_AUTH, V_TRUSTED, TRUSTED, &kept), URDOS_RSP_EXTENSION_MISSING);
    CHECK_EQ_U(ask(V_CERT_EUICC_BRP, sizeof(V_CERT_EUICC_BRP), URDOS_RSP_ROLE_DP_PB, V_TRUSTED, TRUSTED, &kept), URDOS_RSP_EXTENSION_MISSING);
    /*
     * A certificate that is right in everything and has 600 host names beside its registeredID. The library keeps a
     * block of the arena for each, its header alone eight words: in an arena smaller than 600 headers it is not checked,
     * which is not the same as malformed; in a larger one, or where the library allocates from the C library (the build
     * for the sanitizers), it is read, walked and accepted, or not checked where the room ends among its names (sized
     * from the arena).
     */
    {
        urdos_rsp_verdict many = ask(V_C_T_MANY_ALTERNATIVE_NAMES, sizeof(V_C_T_MANY_ALTERNATIVE_NAMES), URDOS_RSP_ROLE_DP_AUTH, V_TRUSTED,
                                     TRUSTED, &kept);

        if (!urdos_crypto_arena_bounded()) {
            CHECK_EQ_U(many, URDOS_RSP_OK);
        } else if (URDOS_CRYPTO_ARENA_BYTES < 600u * 8u * sizeof(size_t)) {
            CHECK_EQ_U(many, URDOS_RSP_NOT_CHECKED);
        } else {
            CHECK(many == URDOS_RSP_OK || many == URDOS_RSP_NOT_CHECKED);
        }
    }
    /* Nothing to put the answer in, and a list that is said to have keys and has none. */
    CHECK_EQ_U(urdos_rsp_certificate_verify(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, V_TRUSTED, TRUSTED, NULL), URDOS_RSP_BAD_REQUEST);
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, NULL, 1u, &kept), URDOS_RSP_BAD_REQUEST);
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, V_TRUSTED, 257u, &kept), URDOS_RSP_BAD_REQUEST);
    /* A card that holds no CI key, or not this one, knows no CI. */
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, NULL, 0u, &kept), URDOS_RSP_CI_UNKNOWN);
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, V_TRUSTED, 0u, &kept), URDOS_RSP_CI_UNKNOWN);
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, &V_TRUSTED[1], TRUSTED - 1u, &kept), URDOS_RSP_CI_UNKNOWN);
    CHECK_EQ_U(ask(brp->der, brp->len, URDOS_RSP_ROLE_DP_AUTH, &V_TRUSTED[1], TRUSTED - 1u, &kept), URDOS_RSP_OK);
    CHECK_EQ_U(kept.ci, 0);
    CHECK_EQ_U(ask(brp->der, brp->len, URDOS_RSP_ROLE_DP_AUTH, V_TRUSTED, 1u, &kept), URDOS_RSP_CI_UNKNOWN);
    /* The key is found wherever it is in the list, and `ci` says where. */
    keys[0] = V_TRUSTED[3];
    keys[1] = V_TRUSTED[2];
    keys[2] = V_TRUSTED[1];
    keys[3] = V_TRUSTED[0];
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, keys, 4u, &kept), URDOS_RSP_OK);
    CHECK_EQ_U(kept.ci, 3);
    CHECK_EQ_U(ask(brp->der, brp->len, URDOS_RSP_ROLE_DP_AUTH, keys, 4u, &kept), URDOS_RSP_OK);
    CHECK_EQ_U(kept.ci, 2);
    /* The same identifier twice: the first is the key, and its signature decides. */
    keys[0] = V_TRUSTED[0];
    keys[1] = V_TRUSTED[0];
    keys[1].key = V_TRUSTED[2].key;
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, keys, 2u, &kept), URDOS_RSP_OK);
    CHECK_EQ_U(kept.ci, 0);
    keys[2] = keys[0];
    keys[0] = keys[1];
    keys[1] = keys[2];
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, keys, 2u, &kept), URDOS_RSP_SIGNATURE);
    /* An identifier held that is a part of the certificate's, or that it is a part of, is another identifier. */
    keys[0] = V_TRUSTED[0];
    keys[0].key_id_len = V_TRUSTED[0].key_id_len - 1u;
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, keys, 1u, &kept), URDOS_RSP_CI_UNKNOWN);
    memset(long_id, 0, sizeof(long_id));
    memcpy(long_id, V_TRUSTED[0].key_id, V_TRUSTED[0].key_id_len);
    keys[0].key_id = long_id;
    keys[0].key_id_len = V_TRUSTED[0].key_id_len + 1u;
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, keys, 1u, &kept), URDOS_RSP_CI_UNKNOWN);
    keys[0].key_id_len = V_TRUSTED[0].key_id_len;
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, keys, 1u, &kept), URDOS_RSP_OK);
    long_id[5] ^= 0x01u;
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, keys, 1u, &kept), URDOS_RSP_CI_UNKNOWN);
    keys[0].key_id = NULL;
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, keys, 1u, &kept), URDOS_RSP_CI_UNKNOWN);
    keys[0].key_id = V_TRUSTED[0].key_id;
    keys[0].key_id_len = 0u;
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, keys, 1u, &kept), URDOS_RSP_CI_UNKNOWN);
    /* A certificate whose authority key identifier is longer than the card keeps one names no key, whatever the list says it holds. */
    {
        unsigned i;
        unsigned found = 0;

        memset(long_id, 0x5A, sizeof(long_id));
        keys[0] = V_TRUSTED[2];
        keys[0].key_id = long_id;
        keys[0].key_id_len = sizeof(long_id);
        for (i = 0; i < COUNT(V_CERTIFICATES); i++) {
            if (strncmp(V_CERTIFICATES[i].name, "T_AUTHORITY_KEY_ID_OF_33_OCTETS", 31) == 0) {
                found++;
                CHECK_EQ_U(ask(V_CERTIFICATES[i].der, V_CERTIFICATES[i].len, V_CERTIFICATES[i].role, keys, 1u, &kept), URDOS_RSP_CI_UNKNOWN);
            }
        }
        CHECK_EQ_U(found, 1);
    }
    /* A certificate whose authority key identifier has no octets names no key, and a key held under no identifier is found by none. */
    {
        unsigned i;
        unsigned found = 0;

        keys[0] = V_TRUSTED[2];
        keys[0].key_id_len = 0u;
        keys[1] = V_TRUSTED[2];
        keys[1].key_id = NULL;
        keys[1].key_id_len = 0u;
        for (i = 0; i < COUNT(V_CERTIFICATES); i++) {
            if (strncmp(V_CERTIFICATES[i].name, "T_AUTHORITY_KEY_ID_EMPTY", 24) == 0) {
                found++;
                CHECK_EQ_U(ask(V_CERTIFICATES[i].der, V_CERTIFICATES[i].len, V_CERTIFICATES[i].role, keys, 2u, &kept), URDOS_RSP_CI_UNKNOWN);
            }
        }
        CHECK_EQ_U(found, 1);
    }
    /* A CI key of the card's own that is none: on the other curve, on no curve the card has, no point, not uncompressed. */
    keys[0] = V_TRUSTED[0];
    keys[0].key = V_TRUSTED[1].key;
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, keys, 1u, &kept), URDOS_RSP_CURVE_MISMATCH);
    keys[0].key = V_TRUSTED[0].key;
    keys[0].key.curve = URDOS_RSP_CURVE_BRAINPOOL_P256R1;
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, keys, 1u, &kept), URDOS_RSP_CURVE_MISMATCH);
    keys[0].key.curve = URDOS_RSP_CURVE_FRP256V1;
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, keys, 1u, &kept), URDOS_RSP_CURVE_MISMATCH);
    keys[0].key.curve = URDOS_RSP_CURVE_NONE;
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, keys, 1u, &kept), URDOS_RSP_BAD_KEY);
    keys[0].key.curve = 200u;
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, keys, 1u, &kept), URDOS_RSP_BAD_KEY);
    keys[0].key = V_TRUSTED[0].key;
    keys[0].key.point[64] ^= 0x01u;
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, keys, 1u, &kept), URDOS_RSP_BAD_KEY);
    keys[0].key = V_TRUSTED[0].key;
    keys[0].key.point[0] = (uint8_t)(0x02u | (keys[0].key.point[64] & 1u));
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, keys, 1u, &kept), URDOS_RSP_BAD_KEY);
    /* Said to be of the certificate's curve and a point of the other: no key of that curve. */
    keys[0] = V_TRUSTED[1];
    keys[0].key = V_TRUSTED[0].key;
    keys[0].key.curve = URDOS_RSP_CURVE_BRAINPOOL_P256R1;
    CHECK_EQ_U(ask(brp->der, brp->len, URDOS_RSP_ROLE_DP_AUTH, keys, 1u, &kept), URDOS_RSP_BAD_KEY);
    /* Another CI's key under this CI's identifier: a key, but not the one that signed. */
    keys[0] = V_TRUSTED[0];
    keys[0].key = V_TRUSTED[2].key;
    CHECK_EQ_U(ask(nist->der, nist->len, URDOS_RSP_ROLE_DP_AUTH, keys, 1u, &kept), URDOS_RSP_SIGNATURE);
}

/* ---- clause 5.7.5: the same entity, the same CI ---- */
static void test_same_entity(void)
{
    urdos_rsp_certificate auth;
    urdos_rsp_certificate binding;
    urdos_rsp_certificate other;
    const rsp_vector_certificate *c;

    c = &V_CERTIFICATES[V_DPAUTH_NIST];
    CHECK_EQ_U(ask(c->der, c->len, URDOS_RSP_ROLE_DP_AUTH, V_TRUSTED, TRUSTED, &auth), URDOS_RSP_OK);
    c = &V_CERTIFICATES[V_DPPB_NIST];
    CHECK_EQ_U(ask(c->der, c->len, URDOS_RSP_ROLE_DP_PB, V_TRUSTED, TRUSTED, &binding), URDOS_RSP_OK);
    CHECK(urdos_rsp_same_entity(&auth, &binding));
    CHECK(urdos_rsp_same_entity(&binding, &auth));
    CHECK(urdos_rsp_same_entity(&auth, &auth));
    /* The second SM-DP+ of SGP.26 has another OID under the same CI. */
    c = &V_CERTIFICATES[V_DP2PB_NIST];
    CHECK_EQ_U(ask(c->der, c->len, URDOS_RSP_ROLE_DP_PB, V_TRUSTED, TRUSTED, &other), URDOS_RSP_OK);
    CHECK(other.oid_len != auth.oid_len || memcmp(other.oid, auth.oid, auth.oid_len) != 0);
    CHECK(!urdos_rsp_same_entity(&auth, &other));
    /* The same SM-DP+ on the other curve is under the other CI key. */
    c = &V_CERTIFICATES[V_DPPB_BRP];
    CHECK_EQ_U(ask(c->der, c->len, URDOS_RSP_ROLE_DP_PB, V_TRUSTED, TRUSTED, &other), URDOS_RSP_OK);
    CHECK(other.oid_len == auth.oid_len && memcmp(other.oid, auth.oid, auth.oid_len) == 0);
    CHECK(!urdos_rsp_same_entity(&auth, &other));
    /* Each of the things that have to be the same, changed alone. */
    other = binding;
    other.oid[other.oid_len - 1u] ^= 0x01u;
    CHECK(!urdos_rsp_same_entity(&auth, &other));
    other = binding;
    other.oid_len--;
    CHECK(!urdos_rsp_same_entity(&auth, &other));
    CHECK(!urdos_rsp_same_entity(&other, &auth));
    other = binding;
    other.authority_key_id[0] ^= 0x80u;
    CHECK(!urdos_rsp_same_entity(&auth, &other));
    other = binding;
    other.authority_key_id_len--;
    CHECK(!urdos_rsp_same_entity(&auth, &other));
    other = binding;
    other.key.curve = URDOS_RSP_CURVE_BRAINPOOL_P256R1;
    CHECK(!urdos_rsp_same_entity(&auth, &other));
    /* The key and the subject key identifier differ between the two certificates of one SM-DP+ (Table 13), and may. */
    CHECK(memcmp(auth.key.point, binding.key.point, URDOS_RSP_PUBLIC_LEN) != 0);
    CHECK(memcmp(auth.subject_key_id, binding.subject_key_id, auth.subject_key_id_len) != 0);
    /* Nothing kept is nothing to compare: two empty contexts are not one entity. */
    CHECK(!urdos_rsp_same_entity(NULL, &binding) && !urdos_rsp_same_entity(&auth, NULL) && !urdos_rsp_same_entity(NULL, NULL));
    memset(&other, 0, sizeof(other));
    CHECK(!urdos_rsp_same_entity(&other, &other));
    other = auth;
    other.oid_len = 0u;
    CHECK(!urdos_rsp_same_entity(&other, &other));
    other = auth;
    other.authority_key_id_len = 0u;
    CHECK(!urdos_rsp_same_entity(&other, &other));
    other = auth;
    other.oid_len = (uint8_t)(URDOS_RSP_OID_MAX + 1u);
    CHECK(!urdos_rsp_same_entity(&other, &other));
    other = auth;
    other.authority_key_id_len = (uint8_t)(URDOS_RSP_KEY_ID_MAX + 1u);
    CHECK(!urdos_rsp_same_entity(&other, &other));
}

/*
 * ---- octets that are no certificate ----
 * Each run of octets is put at the end of an array, so that a read behind it is one the sanitizers see.
 */
static uint8_t box[2048];

static urdos_rsp_verdict ask_boxed(const uint8_t *der, size_t len, urdos_rsp_role role)
{
    urdos_rsp_certificate kept;
    uint8_t *at = box + sizeof(box) - len;

    if (len > 0u) {
        memcpy(at, der, len);
    }
    return ask(at, len, role, V_TRUSTED, TRUSTED, &kept);
}

static void test_malformed(void)
{
    static const unsigned which[] = { V_DPAUTH_NIST, V_DPAUTH_BRP, V_DPPB_NIST, V_DSAUTH_NIST };
    static uint8_t changed[1024];
    urdos_rsp_certificate kept;
    unsigned w;
    size_t len;
    size_t i;

    /* Nothing, and nothing with a length. */
    CHECK_EQ_U(ask(NULL, 0u, URDOS_RSP_ROLE_DP_AUTH, V_TRUSTED, TRUSTED, &kept), URDOS_RSP_BAD_REQUEST);
    CHECK_EQ_U(ask(NULL, 500u, URDOS_RSP_ROLE_DP_AUTH, V_TRUSTED, TRUSTED, &kept), URDOS_RSP_BAD_REQUEST);
    CHECK_EQ_U(ask(V_CERTIFICATES[V_DPAUTH_NIST].der, 0u, URDOS_RSP_ROLE_DP_AUTH, V_TRUSTED, TRUSTED, &kept), URDOS_RSP_BAD_REQUEST);
    for (w = 0; w < COUNT(which); w++) {
        const rsp_vector_certificate *c = &V_CERTIFICATES[which[w]];

        CHECK(c->len < sizeof(changed) && c->verdict == URDOS_RSP_OK);
        CHECK_EQ_U(ask_boxed(c->der, c->len, c->role), URDOS_RSP_OK);
        /* One octet, a cut header, and every other beginning of the certificate: all cut, none read past its end. */
        for (len = 1; len < c->len; len++) {
            urdos_rsp_verdict verdict = ask_boxed(c->der, len, c->role);

            urdos_test_checks++;
            if (verdict != URDOS_RSP_MALFORMED) {
                URDOS_TEST_FAIL("FAILED the first %lu octets of \"%s\": verdict %u\n", (unsigned long)len, c->name, (unsigned)verdict);
            }
        }
        /* An octet behind it, and its outer length claiming that octet, with it there and without. */
        memcpy(changed, c->der, c->len);
        changed[c->len] = 0x00u;
        CHECK_EQ_U(ask_boxed(changed, c->len + 1u, c->role), URDOS_RSP_MALFORMED);
        CHECK(changed[0] == 0x30u && changed[1] == 0x82u);
        changed[3]++;
        CHECK_EQ_U(ask_boxed(changed, c->len, c->role), URDOS_RSP_MALFORMED);
        CHECK_EQ_U(ask_boxed(changed, c->len + 1u, c->role), URDOS_RSP_MALFORMED);
        /* A length that claims more than any buffer holds. */
        changed[1] = 0x84u;
        changed[2] = 0xFFu;
        changed[3] = 0xFFu;
        CHECK_EQ_U(ask_boxed(changed, c->len, c->role), URDOS_RSP_MALFORMED);
    }
    /* Every octet of a certificate changed once, on each curve: whatever it is then, it is not accepted. */
    for (w = 0; w < 2u; w++) {
        const rsp_vector_certificate *c = &V_CERTIFICATES[which[w]];
        unsigned reasons[URDOS_RSP_VERDICTS];

        memset(reasons, 0, sizeof(reasons));
        for (i = 0; i < c->len; i++) {
            urdos_rsp_verdict verdict;

            memcpy(changed, c->der, c->len);
            changed[i] = (uint8_t)(changed[i] + 1u);
            verdict = ask_boxed(changed, c->len, c->role);
            urdos_test_checks++;
            if (verdict == URDOS_RSP_OK || verdict >= URDOS_RSP_VERDICTS || verdict == URDOS_RSP_BAD_REQUEST || verdict == URDOS_RSP_NOT_CHECKED ||
                verdict == URDOS_RSP_BAD_KEY) {
                URDOS_TEST_FAIL("FAILED octet %lu of \"%s\" changed: verdict %u\n", (unsigned long)i, c->name, (unsigned)verdict);
            } else {
                reasons[verdict]++;
            }
        }
        /*
         * A third and more are octets the signature alone notices; a third and more make something that does not read
         * (a date, a point of the curve, a length); the rest are what the decisions are made on, and each has its reason.
         */
        CHECK(reasons[URDOS_RSP_SIGNATURE] > c->len / 3u);
        CHECK(reasons[URDOS_RSP_MALFORMED] > c->len / 3u);
        CHECK(reasons[URDOS_RSP_SIGNATURE] + reasons[URDOS_RSP_MALFORMED] < c->len);
    }
}

/* ---- signatures of an RSP server ---- */
static void test_signatures(void)
{
    const rsp_vector_signature *first = &V_SIGNATURES[0];
    urdos_rsp_public_key key;
    urdos_rsp_certificate kept;
    unsigned verified = 0;
    unsigned i;
    size_t len;

    for (i = 0; i < COUNT(V_SIGNATURES); i++) {
        const rsp_vector_signature *s = &V_SIGNATURES[i];
        size_t used = urdos_crypto_arena_used();
        urdos_rsp_verdict verdict;

        memset(&key, 0, sizeof(key));
        key.curve = (uint8_t)s->curve;
        memcpy(key.point, s->key, sizeof(key.point));
        verdict = urdos_rsp_signature_verify(&key, s->message, s->message_len, s->more, s->more_len, s->signature, s->signature_len);
        urdos_test_checks++;
        if (verdict != s->verdict) {
            URDOS_TEST_FAIL("FAILED signature \"%s\": verdict %u, expected %u\n", s->name, (unsigned)verdict, (unsigned)s->verdict);
        }
        verified += (verdict == URDOS_RSP_OK) ? 1u : 0u;
        CHECK_EQ_U(urdos_crypto_arena_used(), used);
        /* The pieces as NULL where they have no octets: the same answer. */
        if (s->message_len == 0u || s->more_len == 0u) {
            CHECK_EQ_U(urdos_rsp_signature_verify(&key, (s->message_len == 0u) ? NULL : s->message, s->message_len,
                                                  (s->more_len == 0u) ? NULL : s->more, s->more_len, s->signature, s->signature_len), s->verdict);
        }
    }
    CHECK(verified >= 16u);

    /* From the certificate to the signature: the key the card keeps of SGP.26's CERT.DPauth.ECDSA verifies serverSignature1. */
    CHECK_EQ_U(ask(V_CERTIFICATES[V_DPAUTH_NIST].der, V_CERTIFICATES[V_DPAUTH_NIST].len, URDOS_RSP_ROLE_DP_AUTH, V_TRUSTED, TRUSTED, &kept),
               URDOS_RSP_OK);
    CHECK_EQ_U(first->verdict, URDOS_RSP_OK);
    CHECK_EQ_U(urdos_rsp_signature_verify(&kept.key, first->message, first->message_len, NULL, 0u, first->signature, first->signature_len),
               URDOS_RSP_OK);
    /* And the key of CERT.DPpb.ECDSA does not. */
    CHECK_EQ_U(ask(V_CERTIFICATES[V_DPPB_NIST].der, V_CERTIFICATES[V_DPPB_NIST].len, URDOS_RSP_ROLE_DP_PB, V_TRUSTED, TRUSTED, &kept), URDOS_RSP_OK);
    CHECK_EQ_U(urdos_rsp_signature_verify(&kept.key, first->message, first->message_len, NULL, 0u, first->signature, first->signature_len),
               URDOS_RSP_SIGNATURE);

    /* What is asked wrongly. */
    memset(&key, 0, sizeof(key));
    key.curve = (uint8_t)first->curve;
    memcpy(key.point, first->key, sizeof(key.point));
    CHECK_EQ_U(urdos_rsp_signature_verify(NULL, first->message, first->message_len, NULL, 0u, first->signature, 64u), URDOS_RSP_BAD_REQUEST);
    CHECK_EQ_U(urdos_rsp_signature_verify(&key, NULL, first->message_len, NULL, 0u, first->signature, 64u), URDOS_RSP_BAD_REQUEST);
    CHECK_EQ_U(urdos_rsp_signature_verify(&key, first->message, first->message_len, NULL, 1u, first->signature, 64u), URDOS_RSP_BAD_REQUEST);
    CHECK_EQ_U(urdos_rsp_signature_verify(&key, first->message, first->message_len, NULL, 0u, NULL, 64u), URDOS_RSP_SIGNATURE);
    CHECK_EQ_U(urdos_rsp_signature_verify(&key, first->message, first->message_len, NULL, 0u, NULL, 0u), URDOS_RSP_SIGNATURE);
    /* Every length a signature is not, with the octets at the end of an array. */
    for (len = 0; len <= 130u; len++) {
        uint8_t *at = box + sizeof(box) - len;

        memset(at, 0x11, len);
        if (len >= 64u) {
            memcpy(at, first->signature, 64u);
        } else if (len > 0u) {
            memcpy(at, first->signature, len);
        }
        CHECK_EQ_U(urdos_rsp_signature_verify(&key, first->message, first->message_len, NULL, 0u, at, len),
                   (len == 64u) ? URDOS_RSP_OK : URDOS_RSP_SIGNATURE);
    }
    /* Every octet of the signature changed once, and every octet of the message. */
    for (len = 0; len < 64u; len++) {
        uint8_t *at = box + sizeof(box) - 64u;

        memcpy(at, first->signature, 64u);
        at[len] ^= 0x10u;
        CHECK_EQ_U(urdos_rsp_signature_verify(&key, first->message, first->message_len, NULL, 0u, at, 64u), URDOS_RSP_SIGNATURE);
    }
    for (len = 0; len < first->message_len; len++) {
        uint8_t *at = box + sizeof(box) - first->message_len;

        memcpy(at, first->message, first->message_len);
        at[len] ^= 0x01u;
        CHECK_EQ_U(urdos_rsp_signature_verify(&key, at, first->message_len, NULL, 0u, first->signature, 64u), URDOS_RSP_SIGNATURE);
        /* Where the octets are cut into two runs changes nothing. */
        at[len] ^= 0x01u;
        CHECK_EQ_U(urdos_rsp_signature_verify(&key, at, len, at + len, first->message_len - len, first->signature, 64u), URDOS_RSP_OK);
    }
    /* A point of another curve under FRP256V1's name (built, A94), and no curve. */
    key.curve = URDOS_RSP_CURVE_FRP256V1;
    CHECK_EQ_U(urdos_rsp_signature_verify(&key, first->message, first->message_len, NULL, 0u, first->signature, 64u), URDOS_RSP_BAD_KEY);
    key.curve = URDOS_RSP_CURVE_NONE;
    CHECK_EQ_U(urdos_rsp_signature_verify(&key, first->message, first->message_len, NULL, 0u, first->signature, 64u), URDOS_RSP_BAD_REQUEST);
    key.curve = URDOS_RSP_CURVE_END;
    CHECK_EQ_U(urdos_rsp_signature_verify(&key, first->message, first->message_len, NULL, 0u, first->signature, 64u), URDOS_RSP_BAD_REQUEST);
    key.curve = 255u;
    CHECK_EQ_U(urdos_rsp_signature_verify(&key, first->message, first->message_len, NULL, 0u, first->signature, 64u), URDOS_RSP_BAD_REQUEST);
}

/* ---- the card's own signatures ---- */
static void test_signing(void)
{
    static const uint8_t reseed[URDOS_RANDOM_SEED_LEN] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 9, 8, 7, 6, 5, 4,
                                                           3, 2, 1, 0, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 9, 8 };
    const rsp_vector_sign *first = &V_SIGNS[0];
    urdos_rsp_public_key key;
    uint8_t signature[URDOS_RSP_SIGNATURE_LEN];
    uint8_t second[URDOS_RSP_SIGNATURE_LEN];
    uint8_t untouched_signature[URDOS_RSP_SIGNATURE_LEN];
    uint8_t private_key[URDOS_RSP_PRIVATE_LEN];
    unsigned i;
    unsigned curves[URDOS_RSP_CURVE_END];
    unsigned c;

    memset(untouched_signature, 0xEE, sizeof(untouched_signature));
    memset(curves, 0, sizeof(curves));
    for (i = 0; i < COUNT(V_SIGNS); i++) {
        const rsp_vector_sign *g = &V_SIGNS[i];
        size_t used = urdos_crypto_arena_used();
        unsigned calls = blind_calls;
        urdos_rsp_verdict verdict;

        memset(signature, 0xEE, sizeof(signature));
        verdict = urdos_rsp_sign(g->curve, g->private_key, g->message, g->message_len, g->more, g->more_len, blind, NULL, signature);
        CHECK_EQ_U(urdos_crypto_arena_used(), used);
        urdos_test_checks++;
        if (verdict != URDOS_RSP_OK || memcmp(signature, g->signature, sizeof(signature)) != 0) {
            URDOS_TEST_FAIL("FAILED signing \"%s\": verdict %u, or not the octets of the reference\n", g->name, (unsigned)verdict);
            continue;
        }
        curves[g->curve]++;
        /* The library did ask for bytes to blind with, and other bytes give the same signature: they do not reach it. */
        CHECK(blind_calls > calls);
        memset(second, 0xEE, sizeof(second));
        CHECK_EQ_U(urdos_rsp_sign(g->curve, g->private_key, g->message, g->message_len, g->more, g->more_len, blind, NULL, second), URDOS_RSP_OK);
        CHECK(memcmp(second, signature, sizeof(signature)) == 0);
        /* The pieces as NULL where they have no octets. */
        if (g->message_len == 0u || g->more_len == 0u) {
            memset(second, 0xEE, sizeof(second));
            CHECK_EQ_U(urdos_rsp_sign(g->curve, g->private_key, (g->message_len == 0u) ? NULL : g->message, g->message_len,
                                      (g->more_len == 0u) ? NULL : g->more, g->more_len, blind, NULL, second), URDOS_RSP_OK);
            CHECK(memcmp(second, signature, sizeof(signature)) == 0);
        }
        /* What the card signs, the card verifies under the public key of the same pair, and under no other. */
        memset(&key, 0, sizeof(key));
        key.curve = (uint8_t)g->curve;
        memcpy(key.point, g->public_key, sizeof(key.point));
        CHECK_EQ_U(urdos_rsp_signature_verify(&key, g->message, g->message_len, g->more, g->more_len, signature, sizeof(signature)), URDOS_RSP_OK);
        memcpy(key.point, V_SIGNS[(i + 1u) % COUNT(V_SIGNS)].public_key, sizeof(key.point));
        if (memcmp(key.point, g->public_key, sizeof(key.point)) != 0) {
            urdos_rsp_verdict other = urdos_rsp_signature_verify(&key, g->message, g->message_len, g->more, g->more_len, signature,
                                                                 sizeof(signature));

            CHECK(other == URDOS_RSP_SIGNATURE || other == URDOS_RSP_BAD_KEY);
        }
    }
    CHECK(curves[URDOS_RSP_CURVE_P256] >= 10u && curves[URDOS_RSP_CURVE_BRAINPOOL_P256R1] >= 10u);

    /* The blinding bytes come from the source handed in: a generator seeded otherwise gives the same signature. */
    CHECK_EQ_U(urdos_rsp_sign(first->curve, first->private_key, first->message, first->message_len, NULL, 0u, blind, NULL, signature), URDOS_RSP_OK);
    CHECK(urdos_random_seed(&blind_generator, reseed, sizeof(reseed)));
    CHECK_EQ_U(urdos_rsp_sign(first->curve, first->private_key, first->message, first->message_len, NULL, 0u, blind, NULL, second), URDOS_RSP_OK);
    CHECK(memcmp(signature, second, sizeof(signature)) == 0 && memcmp(signature, first->signature, sizeof(signature)) == 0);
    /* Without bytes to blind with nothing is signed, and nothing written. */
    memcpy(signature, untouched_signature, sizeof(signature));
    CHECK_EQ_U(urdos_rsp_sign(first->curve, first->private_key, first->message, first->message_len, NULL, 0u, no_bytes, NULL, signature),
               URDOS_RSP_NOT_CHECKED);
    CHECK_EQ_U(urdos_rsp_sign(first->curve, first->private_key, first->message, first->message_len, NULL, 0u, spoiled_bytes, NULL, signature),
               URDOS_RSP_NOT_CHECKED);
    CHECK_EQ_U(urdos_rsp_sign(first->curve, first->private_key, first->message, first->message_len, NULL, 0u, NULL, NULL, signature),
               URDOS_RSP_BAD_REQUEST);
    /* What is asked wrongly. */
    CHECK_EQ_U(urdos_rsp_sign(first->curve, NULL, first->message, first->message_len, NULL, 0u, blind, NULL, signature), URDOS_RSP_BAD_REQUEST);
    CHECK_EQ_U(urdos_rsp_sign(first->curve, first->private_key, NULL, 1u, NULL, 0u, blind, NULL, signature), URDOS_RSP_BAD_REQUEST);
    CHECK_EQ_U(urdos_rsp_sign(first->curve, first->private_key, first->message, first->message_len, NULL, 1u, blind, NULL, signature),
               URDOS_RSP_BAD_REQUEST);
    CHECK_EQ_U(urdos_rsp_sign(first->curve, first->private_key, first->message, first->message_len, NULL, 0u, blind, NULL, NULL),
               URDOS_RSP_BAD_REQUEST);
    for (c = 0; c <= 256u; c++) {
        if (c != URDOS_RSP_CURVE_P256 && c != URDOS_RSP_CURVE_BRAINPOOL_P256R1 && c != URDOS_RSP_CURVE_FRP256V1) {
            CHECK_EQ_U(urdos_rsp_sign((urdos_rsp_curve)c, first->private_key, first->message, first->message_len, NULL, 0u, blind, NULL, signature),
                       URDOS_RSP_BAD_REQUEST);
        }
    }
    CHECK(memcmp(signature, untouched_signature, sizeof(signature)) == 0);
    /* FIPS 186-5 clause 6.4.1: a private key is in 1 to n - 1. Zero, the order, the order and one, and all ones are none. */
    for (c = 0; c < 2u; c++) {
        urdos_rsp_curve curve = (c == 0u) ? URDOS_RSP_CURVE_P256 : URDOS_RSP_CURVE_BRAINPOOL_P256R1;
        const uint8_t *order = (c == 0u) ? V_ORDER_P256 : V_ORDER_BRAINPOOL_P256R1;

        memset(private_key, 0, sizeof(private_key));
        CHECK_EQ_U(urdos_rsp_sign(curve, private_key, first->message, first->message_len, NULL, 0u, blind, NULL, signature), URDOS_RSP_BAD_KEY);
        memcpy(private_key, order, sizeof(private_key));
        CHECK_EQ_U(urdos_rsp_sign(curve, private_key, first->message, first->message_len, NULL, 0u, blind, NULL, signature), URDOS_RSP_BAD_KEY);
        private_key[31]++;
        CHECK_EQ_U(urdos_rsp_sign(curve, private_key, first->message, first->message_len, NULL, 0u, blind, NULL, signature), URDOS_RSP_BAD_KEY);
        memset(private_key, 0xFF, sizeof(private_key));
        CHECK_EQ_U(urdos_rsp_sign(curve, private_key, first->message, first->message_len, NULL, 0u, blind, NULL, signature), URDOS_RSP_BAD_KEY);
        CHECK(memcmp(signature, untouched_signature, sizeof(signature)) == 0);
        /* One below the order is a key (the vectors have its signature); it signs. */
        memcpy(private_key, order, sizeof(private_key));
        private_key[31]--;
        CHECK_EQ_U(urdos_rsp_sign(curve, private_key, first->message, first->message_len, NULL, 0u, blind, NULL, second), URDOS_RSP_OK);
    }
    /* The octets signed and the signature may be the same memory: the card signs a response in the buffer it sends. */
    memcpy(box, first->message, first->message_len);
    CHECK_EQ_U(urdos_rsp_sign(first->curve, first->private_key, box, first->message_len, NULL, 0u, blind, NULL, box), URDOS_RSP_OK);
    CHECK(memcmp(box, first->signature, URDOS_RSP_SIGNATURE_LEN) == 0);
}

/* ---- the arena: what a verification and a signature take, and what happens when it is not there ---- */
static const uint8_t arena_seed[URDOS_RANDOM_SEED_LEN] = { 0x5A, 0x17, 0xC3, 0xE9, 0x0B, 0x44, 0xD2, 0xF1, 0x8E, 0x60, 0x37, 0xAC,
                                                           0x91, 0xF5, 0xB2, 0x0D, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
                                                           0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10 };

/* The peak of one operation beside the card's one generator, in an arena set up for it alone. */
static size_t peak_of(unsigned operation, urdos_rsp_curve curve, size_t *blocks)
{
    const rsp_vector_certificate *c = &V_CERTIFICATES[(curve == URDOS_RSP_CURVE_P256) ? V_DPAUTH_NIST : V_DPAUTH_BRP];
    const rsp_vector_signature *s = &V_SIGNATURES[0];
    const rsp_vector_sign *g = &V_SIGNS[0];
    urdos_rsp_certificate kept;
    urdos_rsp_public_key key;
    uint8_t signature[URDOS_RSP_SIGNATURE_LEN];
    unsigned i;

    for (i = 0; i < COUNT(V_SIGNATURES) && (V_SIGNATURES[i].curve != curve || V_SIGNATURES[i].verdict != URDOS_RSP_OK); i++) {
    }
    s = &V_SIGNATURES[i];
    for (i = 0; i < COUNT(V_SIGNS) && V_SIGNS[i].curve != curve; i++) {
    }
    g = &V_SIGNS[i];
    urdos_random_clear(&blind_generator);
    urdos_crypto_arena_init();
    CHECK(urdos_random_seed(&blind_generator, arena_seed, sizeof(arena_seed)));
    memset(&key, 0, sizeof(key));
    key.curve = (uint8_t)s->curve;
    memcpy(key.point, s->key, sizeof(key.point));
    switch (operation) {
    case 0:
        CHECK_EQ_U(urdos_rsp_certificate_verify(c->der, c->len, c->role, V_TRUSTED, TRUSTED, &kept), URDOS_RSP_OK);
        break;
    case 1:
        CHECK_EQ_U(urdos_rsp_signature_verify(&key, s->message, s->message_len, s->more, s->more_len, s->signature, s->signature_len), URDOS_RSP_OK);
        break;
    default:
        CHECK_EQ_U(urdos_rsp_sign(g->curve, g->private_key, g->message, g->message_len, g->more, g->more_len, blind, NULL, signature), URDOS_RSP_OK);
        break;
    }
    return urdos_crypto_arena_peak(blocks);
}

/* What a round in a filled arena asks, and what it counts. */
typedef struct {
    const rsp_vector_certificate *c;
    const rsp_vector_signature *s;
    const rsp_vector_sign *g;
    urdos_rsp_public_key key;
    unsigned refused[3];
    unsigned done[3];
} arena_round;

/*
 * The three operations with what is left of the arena: each either does what it does with room, or says that nothing
 * was checked or made. An arena without room never makes a certificate wrong, a signature bad, or anything written.
 */
static void arena_asked(arena_round *a, unsigned held)
{
    urdos_rsp_certificate kept;
    uint8_t signature[URDOS_RSP_SIGNATURE_LEN];
    uint8_t untouched_signature[URDOS_RSP_SIGNATURE_LEN];
    size_t used = urdos_crypto_arena_used();
    urdos_rsp_verdict verdict;
    unsigned i;

    memset(untouched_signature, 0xEE, sizeof(untouched_signature));
    verdict = ask(a->c->der, a->c->len, a->c->role, V_TRUSTED, TRUSTED, &kept);
    CHECK(verdict == URDOS_RSP_OK || verdict == URDOS_RSP_NOT_CHECKED);
    a->refused[0] += (verdict == URDOS_RSP_NOT_CHECKED) ? 1u : 0u;
    a->done[0] += (verdict == URDOS_RSP_OK) ? 1u : 0u;
    verdict = urdos_rsp_signature_verify(&a->key, a->s->message, a->s->message_len, a->s->more, a->s->more_len, a->s->signature,
                                         a->s->signature_len);
    CHECK(verdict == URDOS_RSP_OK || verdict == URDOS_RSP_NOT_CHECKED);
    a->refused[1] += (verdict == URDOS_RSP_NOT_CHECKED) ? 1u : 0u;
    a->done[1] += (verdict == URDOS_RSP_OK) ? 1u : 0u;
    /*
     * Every certificate of the vectors that is refused before its signature is looked at: its own verdict, or not
     * checked. They differ in what the library allocates for them (names, alternative names, policies), so that with
     * one arena or another each kind of allocation is the first that finds no room.
     */
    for (i = 0; i < COUNT(V_CERTIFICATES); i++) {
        const rsp_vector_certificate *v = &V_CERTIFICATES[i];

        if (v->verdict == URDOS_RSP_OK || v->verdict == URDOS_RSP_SIGNATURE) {
            continue;
        }
        verdict = ask(v->der, v->len, v->role, V_TRUSTED, TRUSTED, &kept);
        urdos_test_checks++;
        if (verdict != v->verdict && verdict != URDOS_RSP_NOT_CHECKED) {
            URDOS_TEST_FAIL("FAILED certificate \"%s\" with %u generators in the arena: verdict %u, expected %u or not checked\n", v->name, held,
                            (unsigned)verdict, (unsigned)v->verdict);
        }
    }
    memcpy(signature, untouched_signature, sizeof(signature));
    verdict = urdos_rsp_sign(a->g->curve, a->g->private_key, a->g->message, a->g->message_len, a->g->more, a->g->more_len, blind, NULL, signature);
    CHECK(verdict == URDOS_RSP_OK || verdict == URDOS_RSP_NOT_CHECKED);
    CHECK(memcmp(signature, (verdict == URDOS_RSP_OK) ? a->g->signature : untouched_signature, sizeof(signature)) == 0);
    a->refused[2] += (verdict == URDOS_RSP_NOT_CHECKED) ? 1u : 0u;
    a->done[2] += (verdict == URDOS_RSP_OK) ? 1u : 0u;
    CHECK_EQ_U(urdos_crypto_arena_used(), used);
}

static void arena_case(arena_round *a, urdos_rsp_curve curve)
{
    unsigned i;

    memset(a, 0, sizeof(*a));
    a->c = &V_CERTIFICATES[(curve == URDOS_RSP_CURVE_P256) ? V_DPAUTH_NIST : V_DPAUTH_BRP];
    for (i = 0; i < COUNT(V_SIGNATURES); i++) {
        if (V_SIGNATURES[i].curve == curve && V_SIGNATURES[i].verdict == URDOS_RSP_OK) {
            break;
        }
    }
    a->s = &V_SIGNATURES[i];
    for (i = 0; i < COUNT(V_SIGNS) && V_SIGNS[i].curve != curve; i++) {
    }
    a->g = &V_SIGNS[i];
    a->key.curve = (uint8_t)a->s->curve;
    memcpy(a->key.point, a->s->key, sizeof(a->key.point));
}

static void test_arena(void)
{
    static const char *const operations[] = { "a certificate verified", "a signature verified", "a signature made" };
    static urdos_random hogs[URDOS_CRYPTO_ARENA_BYTES / 232u + 1u];
    static arena_round brainpool;
    static arena_round nist;
    urdos_rsp_certificate kept;
    uint8_t signature[URDOS_RSP_SIGNATURE_LEN];
    unsigned held = 0;
    unsigned holes = 0;
    unsigned operation;
    unsigned trial;
    unsigned i;
    uint32_t sequence = 2026u;
    size_t worst = 0;
    bool filling = true;

    if (!urdos_crypto_arena_bounded()) {
        return;                            /* a build for the sanitizers: the C library's heap, no figures */
    }
    for (operation = 0; operation < 3u; operation++) {
        unsigned curve;

        for (curve = URDOS_RSP_CURVE_P256; curve <= URDOS_RSP_CURVE_BRAINPOOL_P256R1; curve++) {
            size_t blocks = 0;
            size_t peak = peak_of(operation, (urdos_rsp_curve)curve, &blocks);
            size_t with_headers = peak + blocks * 8u * sizeof(size_t);

            printf("crypto arena on this machine: %s on %s takes %zu bytes at the most in %zu blocks, the generator among them, %zu with the "
                   "allocator's headers\n", operations[operation], (curve == URDOS_RSP_CURVE_P256) ? "P-256" : "brainpoolP256r1", peak, blocks,
                   with_headers);
            worst = (with_headers > worst) ? with_headers : worst;
        }
    }
    /* The arena has room for the most that was measured on this machine and a quarter more. */
    CHECK(worst * 5u / 4u <= URDOS_CRYPTO_ARENA_BYTES);

    arena_case(&brainpool, URDOS_RSP_CURVE_BRAINPOOL_P256R1);
    arena_case(&nist, URDOS_RSP_CURVE_P256);
    memset(hogs, 0, sizeof(hogs));
    /*
     * An arena that fills up: generators that are kept alive take it, one more before every round, each round on both
     * curves, so that each is refused near the end whatever the arena's size (the rounds with holes below free a share
     * of the generators, which in a larger arena is room enough for every operation).
     */
    for (;;) {
        arena_asked(&brainpool, held);
        arena_asked(&nist, held);
        if (filling) {
            if (held < COUNT(hogs) && urdos_random_seed(&hogs[held], arena_seed, sizeof(arena_seed))) {
                held++;
                continue;
            }
            filling = false;               /* not even a generator fits any more */
        }
        /*
         * Then an arena with holes: every other generator is given back, one more before every round. What is free is
         * then in pieces of a generator's size, and it is another allocation that finds no room first.
         */
        if (2u * holes >= held) {
            break;
        }
        urdos_random_clear(&hogs[2u * holes]);
        holes++;
    }
    CHECK(held >= 4u && held < COUNT(hogs));
    CHECK(holes >= 2u);
    /*
     * And arenas with the free room in other pieces: the generators back that fit, then some given up, which ones by a
     * fixed sequence of numbers (few of them in the first rounds, most in the last), on either curve in turn. A test
     * can take room only a generator at a time; many layouts stand in for an allocator that could be told to fail at
     * the n-th request.
     */
    for (trial = 0; trial < 96u; trial++) {
        for (i = 0; i < held; i++) {
            if (!hogs[i].seeded) {
                /* It may not fit where it was: the pieces left by the round before are not those of a full arena. */
                (void)urdos_random_seed(&hogs[i], arena_seed, sizeof(arena_seed));
            }
        }
        for (i = 0; i < held; i++) {
            sequence = sequence * 1664525u + 1013904223u;
            if (((sequence >> 24) & 15u) <= (trial & 15u) / 2u) {
                urdos_random_clear(&hogs[i]);
            }
        }
        arena_asked((trial % 2u == 0u) ? &nist : &brainpool, held);
    }
    for (operation = 0; operation < 3u; operation++) {
        CHECK(brainpool.done[operation] >= 2u && nist.done[operation] >= 2u);       /* a few generators beside it are no trouble */
        CHECK(brainpool.refused[operation] >= 2u && nist.refused[operation] >= 2u); /* an arena without room is, for each of the three */
    }
    /* With the generators gone everything works again. */
    for (i = 0; i < held; i++) {
        urdos_random_clear(&hogs[i]);
    }
    CHECK_EQ_U(ask(nist.c->der, nist.c->len, nist.c->role, V_TRUSTED, TRUSTED, &kept), URDOS_RSP_OK);
    CHECK_EQ_U(urdos_rsp_signature_verify(&nist.key, nist.s->message, nist.s->message_len, nist.s->more, nist.s->more_len, nist.s->signature,
                                          nist.s->signature_len), URDOS_RSP_OK);
    CHECK_EQ_U(urdos_rsp_sign(nist.g->curve, nist.g->private_key, nist.g->message, nist.g->message_len, nist.g->more, nist.g->more_len, blind, NULL,
                              signature), URDOS_RSP_OK);
}

static bool ecka_blind(void *context, uint8_t *bytes, size_t len)
{
    (void)context;
    memset(bytes, 0x5A, len);
    return true;
}

/*
 * The BSP's key agreement (urdos_rsp_ecka) on both curves, against Python's cryptography
 * package: the public key of private key A, and the shared secret of A with B's public key.
 */
static void test_ecka(void)
{
    static const struct {
        urdos_rsp_curve curve;
        const char *a_public;
        const char *b_public;
        const char *shared;
    } rows[] = {
        { URDOS_RSP_CURVE_P256,
          "04945BAFBFE49BBFFE5C33D49CD083DA75CE805AAF1F2A82CFB010E0968163582A40F7F692A325069E22CC0FE04C0E68322F4459E45106D54325EE23B8C66BD184",
          "04C9224BE45D027539FBD13DA815CFEC145391DD3EBF37E611CE22F88CDF2800C6262D95AAAC88839B2E301F572512714FE63CF8BB059E9A46DED20D6ED82E0000",
          "567EF5A386DD0EC9F7AC42CFAB08052CFA324CC744F6B298DE0BE2E6E5D80AE8" },
        { URDOS_RSP_CURVE_BRAINPOOL_P256R1,
          "040F37C289FF701625F3E55918C86D6E59B56D5BFC00D3B7F86C0EBDB40CC859DA524ED5F409BBE9D8EE395B91DA76B4DB69621F32536E71A15D639C36EB220BC2",
          "0457E9B3A5D55A04A7A4E23334E6B6BA50D36688B01B54B692ADBF52CE09A11AAC7920AC2B9C752430F7BA89EAB911DAB6E11E790885314486BC9F0FE0714B2669",
          "8CB230851BFAAA54CBADB3A5C214ECCD4B6AC489AAEC0ECAC76D86A31881F4F5" },
    };
    uint8_t a[URDOS_RSP_PRIVATE_LEN];
    uint8_t bad[URDOS_RSP_PRIVATE_LEN];
    uint8_t b_public[URDOS_RSP_PUBLIC_LEN];
    uint8_t want[URDOS_RSP_PUBLIC_LEN];
    uint8_t mine[URDOS_RSP_PUBLIC_LEN];
    uint8_t z[URDOS_RSP_PRIVATE_LEN];
    uint8_t z_want[URDOS_RSP_PRIVATE_LEN];
    size_t i;

    CHECK_EQ_U(hex_bytes("1F2E3D4C5B6A79880102030405060708090A0B0C0D0E0F101112131415161718", a, sizeof(a)), sizeof(a));
    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        CHECK_EQ_U(hex_bytes(rows[i].a_public, want, sizeof(want)), sizeof(want));
        CHECK_EQ_U(hex_bytes(rows[i].b_public, b_public, sizeof(b_public)), sizeof(b_public));
        CHECK_EQ_U(hex_bytes(rows[i].shared, z_want, sizeof(z_want)), sizeof(z_want));
        memset(mine, 0, sizeof(mine));
        CHECK(urdos_rsp_ecka(rows[i].curve, a, NULL, 0u, ecka_blind, NULL, mine, NULL) && memcmp(mine, want, sizeof(want)) == 0);
        memset(z, 0, sizeof(z));
        CHECK(urdos_rsp_ecka(rows[i].curve, a, b_public, sizeof(b_public), ecka_blind, NULL, mine, z) && memcmp(z, z_want, sizeof(z)) == 0);
        /* A public key that is not of the curve, one of the wrong length, a private key of zero or of n and above: nothing. */
        b_public[64] ^= 0x01u;
        memset(z, 0, sizeof(z));
        CHECK(!urdos_rsp_ecka(rows[i].curve, a, b_public, sizeof(b_public), ecka_blind, NULL, mine, z) && z[0] == 0u);
        b_public[64] ^= 0x01u;
        CHECK(!urdos_rsp_ecka(rows[i].curve, a, b_public, sizeof(b_public) - 1u, ecka_blind, NULL, mine, z));
        memset(bad, 0, sizeof(bad));
        CHECK(!urdos_rsp_ecka(rows[i].curve, bad, NULL, 0u, ecka_blind, NULL, mine, NULL));
        memset(bad, 0xFF, sizeof(bad));
        CHECK(!urdos_rsp_ecka(rows[i].curve, bad, NULL, 0u, ecka_blind, NULL, mine, NULL));
        /* No bytes to blind with: no multiplication. */
        CHECK(!urdos_rsp_ecka(rows[i].curve, a, NULL, 0u, NULL, NULL, mine, NULL));
    }
    /* FRP256V1 computes (A94); its values are held in tests/test_rsp_v3.c. */
    CHECK(urdos_rsp_ecka(URDOS_RSP_CURVE_FRP256V1, a, NULL, 0u, ecka_blind, NULL, mine, NULL));
}

/*
 * The one-time key of PrepareDownload (urdos_rsp_one_time_key; BSI TR-03111 v2.1 clause 4.1.1, Algorithm 1, page 20): a
 * source whose first `misses` draws are 'FF' x 32, above n on both curves, and '11' octets after. A key draw comes before
 * any draw that blinds (the range is checked first), so the first draws are the key's. 63 misses and a good draw make a
 * key; 64 misses do not, after exactly 64 draws, and leave the private key wiped.
 */
typedef struct {
    unsigned misses;
    unsigned calls;
} miss_source;

static bool missing_draws(void *context, uint8_t *drawn, size_t len)
{
    miss_source *m = (miss_source *)context;

    memset(drawn, (m->calls < m->misses) ? 0xFF : 0x11, len);
    m->calls++;
    return true;
}

static void test_one_time_key(void)
{
    static const urdos_rsp_curve curves[] = { URDOS_RSP_CURVE_P256, URDOS_RSP_CURVE_BRAINPOOL_P256R1 };
    uint8_t private_key[URDOS_RSP_PRIVATE_LEN];
    uint8_t public_key[URDOS_RSP_PUBLIC_LEN];
    size_t c;

    for (c = 0u; c < sizeof(curves) / sizeof(curves[0]); c++) {
        miss_source m = { 0u, 0u };

        CHECK(urdos_rsp_one_time_key(curves[c], missing_draws, &m, private_key, public_key) && public_key[0] == 0x04u);
        m.misses = 63u;
        m.calls = 0u;
        CHECK(urdos_rsp_one_time_key(curves[c], missing_draws, &m, private_key, public_key) && public_key[0] == 0x04u);
        CHECK(private_key[0] == 0x11u && m.calls > 64u);
        m.misses = 64u;
        m.calls = 0u;
        CHECK(!urdos_rsp_one_time_key(curves[c], missing_draws, &m, private_key, public_key));
        CHECK_EQ_U(m.calls, 64u);
        CHECK(private_key[0] == 0u && memcmp(private_key, &private_key[1], sizeof(private_key) - 1u) == 0);
    }
}

void test_rsp_pki(void)
{
    size_t before;

    /* The arena is the card's: its card session ends before the arena is set up anew for this test's own generator. */
    urdos_card_power_off(&card);
    urdos_crypto_arena_init();
    test_ecka();
    memset(&blind_generator, 0, sizeof(blind_generator));
    CHECK(urdos_random_seed(&blind_generator, arena_seed, sizeof(arena_seed)));
    before = urdos_crypto_arena_used();
    blind_calls = 0;
    test_header_tables();
    test_certificates();
    test_requests();
    test_same_entity();
    test_malformed();
    test_signatures();
    test_signing();
    test_one_time_key();
    CHECK(blind_calls > 0u);
    CHECK_EQ_U(urdos_crypto_arena_used(), before);
    test_arena();
    urdos_random_clear(&blind_generator);
}
