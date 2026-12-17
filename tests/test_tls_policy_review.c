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
 * UrdOS tests: what a review of the TLS certificate policy asks of it.
 *
 * Two parts. test_tls_policy_review_holds closes four faults the library's own
 * suite does not notice. test_tls_policy_review_findings has one check for each defect and gap the review found,
 * written as what the clause asks for.
 *
 * The certificates are made by tools/vectors/tls_policy_review.py with `cryptography` (a PKI of its own under names of
 * example.test); what `openssl verify` said of each chain is a constant of the header. Where a check of the second part
 * has OpenSSL's answer behind it, the constant is checked beside it; where it rests on a reading of a
 * clause, or on a sentence of tls_policy.h alone, the comment says so.
 */
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "urdos/random.h"
#include "urdos/tls_policy.h"

#include "vectors/tls_policy.inc"
#include "vectors/tls_policy_review.inc"

/*
 * The crypto library's own switch for where it allocates (include/mbedtls/platform.h, with MBEDTLS_PLATFORM_MEMORY,
 * which core/crypto/urdos_mbedtls_config.h has). Declared here because the tests are built without the library's
 * headers; a hook in core/src/crypto_random.c is the alternative.
 */
int mbedtls_platform_set_calloc_free(void *(*calloc_func)(size_t, size_t), void (*free_func)(void *));

static urdos_tls_policy entry(urdos_tls_trust trust, const uint8_t *anchor, size_t anchor_len, const char *host)
{
    urdos_tls_policy policy;

    memset(&policy, 0, sizeof(policy));
    policy.trust = (uint8_t)trust;
    policy.anchor = anchor;
    policy.anchor_len = anchor_len;
    policy.host = (const uint8_t *)host;
    policy.host_len = strlen(host);
    policy.eim_id = (const uint8_t *)"2.999.10";
    policy.eim_id_len = strlen("2.999.10");
    policy.has_time = true;
    policy.now = PRB_NOW;
    return policy;
}

static urdos_tls_verdict ask(const urdos_tls_policy *policy, const uint8_t *leaf, size_t leaf_len, const uint8_t *above, size_t above_len)
{
    urdos_tls_certificate chain[2];

    chain[0].der = leaf;
    chain[0].len = leaf_len;
    chain[1].der = above;
    chain[1].len = above_len;
    return urdos_tls_policy_check(policy, chain, above != NULL ? 2u : 1u, NULL);
}

/* ---- every allocation of the crypto library failed once ---- */
static long fail_at;      /* the allocation with this number fails; negative: none */
static long allocations;
static long outstanding;

static void *counting_calloc(size_t n, size_t size)
{
    void *p;

    if (allocations++ == fail_at) {
        return NULL;
    }
    p = calloc(n, size);
    outstanding += p != NULL;
    return p;
}

static void counting_free(void *p)
{
    outstanding -= p != NULL;
    free(p);
}

/*
 * A chain whose verdict is known, asked once for every allocation the library makes on the way, that allocation
 * failing: the answer is "not checked" each time, never an acceptance and never a refusal that blames the certificate
 * (tls_policy.h, URDOS_TLS_NOT_CHECKED), and nothing stays allocated. The arena test of tests/test_tls_policy.c fills
 * the arena in steps of a generator and never fails the two allocations of the curve arithmetic (MBEDTLS_ERR_ECP_ALLOC_FAILED).
 */
static void sweep(urdos_tls_trust trust, const uint8_t *anchor, size_t anchor_len, const uint8_t *leaf, size_t leaf_len, const uint8_t *above,
                  size_t above_len, urdos_tls_verdict expected)
{
    urdos_tls_policy policy = entry(trust, anchor, anchor_len, TLSFX_HOST);
    long total, n;

    policy.now = TLSFX_NOW;
    fail_at = -1;
    allocations = 0;
    CHECK_EQ_U(ask(&policy, leaf, leaf_len, above, above_len), expected);
    total = allocations;
    CHECK(total > 0);
    for (n = 0; n < total; n++) {
        urdos_tls_verdict verdict;

        fail_at = n;
        allocations = 0;
        outstanding = 0;
        verdict = ask(&policy, leaf, leaf_len, above, above_len);
        if (verdict != URDOS_TLS_NOT_CHECKED) {
            URDOS_TEST_FAIL("FAILED %s:%d: allocation %ld of %ld failed: verdict %u\n", __FILE__, __LINE__, n, total, (unsigned)verdict);
        }
        urdos_test_checks++;
        CHECK_EQ_U(outstanding, 0);
    }
    fail_at = -1;
}

void test_tls_policy_review_holds(void);
void test_tls_policy_review_findings(void);

void test_tls_policy_review_holds(void)
{
    urdos_tls_policy policy;

    /* The arena is the card's; the tests of the policy run after the card's session has ended (tests/test_tls_policy.c). */
    (void)mbedtls_platform_set_calloc_free(counting_calloc, counting_free);
    sweep(URDOS_TLS_TRUST_CA, TLSFX_ROOT, sizeof(TLSFX_ROOT), TLSFX_LEAF, sizeof(TLSFX_LEAF), NULL, 0u, URDOS_TLS_ACCEPTED);
    sweep(URDOS_TLS_TRUST_CA, TLSFX_ROOT, sizeof(TLSFX_ROOT), TLSFX_LEAF_BAD_SIGNATURE, sizeof(TLSFX_LEAF_BAD_SIGNATURE), NULL, 0u,
          URDOS_TLS_BAD_CERTIFICATE);
    sweep(URDOS_TLS_TRUST_CERTIFICATE, TLSFX_LEAF, sizeof(TLSFX_LEAF), TLSFX_LEAF, sizeof(TLSFX_LEAF), NULL, 0u, URDOS_TLS_ACCEPTED);
    sweep(URDOS_TLS_TRUST_PUBLIC_KEY, TLSFX_LEAF_SPKI, sizeof(TLSFX_LEAF_SPKI), TLSFX_LEAF, sizeof(TLSFX_LEAF), NULL, 0u, URDOS_TLS_ACCEPTED);
    sweep(URDOS_TLS_TRUST_CA, TLSFX_ROOT, sizeof(TLSFX_ROOT), TLSFX_LEAF_OTHER, sizeof(TLSFX_LEAF_OTHER), NULL, 0u, URDOS_TLS_UNKNOWN_CA);
    urdos_crypto_arena_init();

    /*
     * RFC 2818 clause 3.1: the wildcard "is considered to match any single domain name component or component
     * fragment": what follows it is the END of the label. "*o" is no name of "fox", whose second letter is an o.
     */
    policy = entry(URDOS_TLS_TRUST_CA, PRB_ROOT, sizeof(PRB_ROOT), "fox.example.test");
    CHECK_EQ_U(ask(&policy, PRB_WILD_TAIL, sizeof(PRB_WILD_TAIL), NULL, 0u), URDOS_TLS_NAME_MISMATCH);
    CHECK_EQ_U(PRB_OPENSSL_WILD_TAIL, 0);
    policy = entry(URDOS_TLS_TRUST_CA, PRB_ROOT, sizeof(PRB_ROOT), "foo.example.test");
    CHECK_EQ_U(ask(&policy, PRB_WILD_TAIL, sizeof(PRB_WILD_TAIL), NULL, 0u), URDOS_TLS_ACCEPTED);
    /* RFC 5246 clause 7.4.2, ECDHE_ECDSA: "MUST allow the key to be used for signing": nonRepudiation alone does not. */
    policy = entry(URDOS_TLS_TRUST_CA, PRB_ROOT, sizeof(PRB_ROOT), PRB_HOST);
    CHECK_EQ_U(ask(&policy, PRB_LEAF_KU_NONREPUDIATION, sizeof(PRB_LEAF_KU_NONREPUDIATION), NULL, 0u), URDOS_TLS_USAGE);
    /*
     * RFC 2818 clause 3.1, "the (most specific) Common Name": the last one. When that one is of a string type the
     * policy does not read (a BMPString, here one whose octets are the letters of the host), the certificate has no
     * name: neither do its octets count, nor does the readable CN before it make it readable.
     */
    CHECK_EQ_U(ask(&policy, PRB_LEAF_TWO_CN_BMP_LAST, sizeof(PRB_LEAF_TWO_CN_BMP_LAST), NULL, 0u), URDOS_TLS_NAME_MISMATCH);
    policy.identity = URDOS_TLS_IDENTITY_CN;
    CHECK_EQ_U(ask(&policy, PRB_LEAF_TWO_CN_BMP_LAST, sizeof(PRB_LEAF_TWO_CN_BMP_LAST), NULL, 0u), URDOS_TLS_NAME_MISMATCH);
}

void test_tls_policy_review_findings(void)
{
    urdos_tls_policy policy = entry(URDOS_TLS_TRUST_CA, PRB_ROOT, sizeof(PRB_ROOT), PRB_HOST);
    urdos_tls_trust kind;

    urdos_crypto_arena_init();
    /*
     * D1. RFC 5280 clause 4.2: "A non-critical extension MAY be ignored if it is not recognized, but MUST be processed
     * if it is recognized", and name constraints are among the eight an application MUST recognize; clause 6.1.4 (g)
     * and 6.1.3 (b), (c). A CA whose name constraints, critical FALSE, do not permit the leaf's name: no path.
     */
    CHECK_EQ_U(PRB_OPENSSL_NC_PLAIN, 0);
    CHECK(ask(&policy, PRB_LEAF_UNDER_NC, sizeof(PRB_LEAF_UNDER_NC), PRB_INTER_NC_PLAIN, sizeof(PRB_INTER_NC_PLAIN)) != URDOS_TLS_ACCEPTED);
    CHECK_EQ_U(PRB_OPENSSL_NC_EXCLUDED, 0);
    CHECK(ask(&policy, PRB_LEAF_UNDER_NC, sizeof(PRB_LEAF_UNDER_NC), PRB_INTER_NC_EXCLUDED, sizeof(PRB_INTER_NC_EXCLUDED)) != URDOS_TLS_ACCEPTED);
    /*
     * The same for policy constraints: requireExplicitPolicy 0 and no policy in the path (clause 6.1.3 (f)). OpenSSL
     * processes policies only when asked (`-policy_check`): then it refuses the path ("no explicit policy").
     */
    CHECK_EQ_U(PRB_OPENSSL_PC_PLAIN_POLICY_CHECK, 0);
    CHECK(ask(&policy, PRB_LEAF_UNDER_PC, sizeof(PRB_LEAF_UNDER_PC), PRB_INTER_PC_PLAIN, sizeof(PRB_INTER_PC_PLAIN)) != URDOS_TLS_ACCEPTED);

    /*
     * D2. RFC 2818 clause 3.1: "If a subjectAltName extension of type dNSName is present, that MUST be used as the
     * identity." A dNSName written in the constructed form ('A2') naming another host is one; the CN does not stand in.
     */
    CHECK_EQ_U(PRB_OPENSSL_LEAF_SAN_CONSTRUCTED, 0);
    CHECK(ask(&policy, PRB_LEAF_SAN_CONSTRUCTED, sizeof(PRB_LEAF_SAN_CONSTRUCTED), NULL, 0u) != URDOS_TLS_ACCEPTED);

    /*
     * D3, first half. What urdos_tls_policy_certificate_trust calls a kind of trust, urdos_tls_policy_check accepts
     * for the leaf that fits it: an entry is classified usable if and only if it can accept. Which way the two are
     * brought together is not decided here (the classification may refuse these entries, or the check may take them):
     * the property holds either way. Here: cA TRUE without keyCertSign, with a leaf its key signed; the eIM's own
     * certificate in version 1, with a key usage that cannot sign, with an extended key usage that is not a server's.
     */
    {
        static const struct {
            const uint8_t *der;
            size_t len;
            const uint8_t *leaf;
            size_t leaf_len;
        } entries[] = {
            { PRB_ROOT_NO_CERTSIGN, sizeof(PRB_ROOT_NO_CERTSIGN), PRB_LEAF_UNDER_NO_CERTSIGN, sizeof(PRB_LEAF_UNDER_NO_CERTSIGN) },
            { TLSFX_LEAF_V1, sizeof(TLSFX_LEAF_V1), TLSFX_LEAF_V1, sizeof(TLSFX_LEAF_V1) },
            { TLSFX_LEAF_KU_AGREEMENT, sizeof(TLSFX_LEAF_KU_AGREEMENT), TLSFX_LEAF_KU_AGREEMENT, sizeof(TLSFX_LEAF_KU_AGREEMENT) },
            { TLSFX_LEAF_EKU_CLIENT, sizeof(TLSFX_LEAF_EKU_CLIENT), TLSFX_LEAF_EKU_CLIENT, sizeof(TLSFX_LEAF_EKU_CLIENT) },
        };
        unsigned i;

        for (i = 0; i < sizeof(entries) / sizeof(entries[0]); i++) {
            kind = URDOS_TLS_TRUST_NOTHING;
            CHECK(urdos_tls_policy_certificate_trust(entries[i].der, entries[i].len, &kind));
            if (kind != URDOS_TLS_TRUST_NOTHING) {
                policy = entry(kind, entries[i].der, entries[i].len, PRB_HOST);
                policy.has_time = false;
                CHECK_EQ_U(ask(&policy, entries[i].leaf, entries[i].leaf_len, NULL, 0u), URDOS_TLS_ACCEPTED);
            }
        }
    }
    /*
     * The second half. An entry that cannot be used is "no trust" whatever the server sends. This takes tls_policy.h
     * at its word (URDOS_TLS_NO_TRUST: "an entry the policy cannot use: no connection is made") and the author's
     * report ("Otherwise NO_TRUST whatever the server sends"); the order of the verdicts is the author's choice and
     * an open point of the review. If the order stays, these two checks go and the header's sentence changes.
     */
    policy = entry(URDOS_TLS_TRUST_CA, TLSFX_LEAF, sizeof(TLSFX_LEAF), "other.example.test");
    policy.now = TLSFX_NOW;
    CHECK_EQ_U(ask(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF), NULL, 0u), URDOS_TLS_NO_TRUST);
    CHECK_EQ_U(ask(&policy, TLSFX_LEAF_EXPIRED, sizeof(TLSFX_LEAF_EXPIRED), NULL, 0u), URDOS_TLS_NO_TRUST);

    /*
     * G1. SGP.32 v1.3 clause 2.6.3.2: the client "trusts an intermediate CA along the path"; RFC 5280 clause 6.1: the
     * trust anchor is an input and nobody verifies its own signature. An issuing CA on P-256 that a P-384 root signed
     * with SHA-384, as the entry; the path below it is P-256 and SHA-256. The reading is this file's own; OpenSSL takes
     * the path. The repair is not a line of the policy: the entry has to be read without the library needing the hash
     * of its own signature (a build switch, or a reading of the anchor's name and key alone).
     *
     * Decided by the card's suites: SHA-384 came in with the suite
     * TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 (SGP.32 v1.3 clause 2.6.3.2 makes it a SHALL for TLS 1.2), so the library
     * reads the entry; it is a CA, and the path below it is accepted, as OpenSSL accepts it. These checks failed on that
     * day as they were written to and now say what holds.
     */
    CHECK_EQ_U(PRB_OPENSSL_ANCHOR_UNDER_P384, 1);
    policy = entry(URDOS_TLS_TRUST_CA, PRB_INTER_UNDER_P384, sizeof(PRB_INTER_UNDER_P384), PRB_HOST);
    CHECK_EQ_U(ask(&policy, PRB_LEAF_UNDER_ISSUING, sizeof(PRB_LEAF_UNDER_ISSUING), NULL, 0u), URDOS_TLS_ACCEPTED);
    kind = URDOS_TLS_TRUST_NOTHING;
    CHECK(urdos_tls_policy_certificate_trust(PRB_INTER_UNDER_P384, sizeof(PRB_INTER_UNDER_P384), &kind));
    CHECK_EQ_U(kind, URDOS_TLS_TRUST_CA);
}
