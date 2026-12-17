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
 * UrdOS tests: the TLS certificate policy (core/src/tls_policy.c) against the Local eIM's leaf matrix:
 * the setups and leaf variants the workstation's eIM serves, rebuilt by tools/vectors/tls_policy_matrix.py with
 * `cryptography` (tests/vectors/tls_policy_matrix.inc), each with what OpenSSL says of it as the entry trusts it.
 *
 * Every row without a rule of the policy's own is held to OpenSSL (accepted where OpenSSL says valid, refused where
 * it does not). A row with such a rule is held to the verdict this file writes for the rule, and has to differ from
 * OpenSSL: a rule that OpenSSL agrees with is no rule of the policy's own.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "urdos/random.h"
#include "urdos/tls_policy.h"

enum {
    TLSMX_RULE_NONE = 0,
    TLSMX_RULE_NO_TRUST,            /* SGP.32 v1.3 clause 2.6.3.2: "TLS with server authentication SHALL be used"; OpenSSL has no row */
    TLSMX_RULE_CURVE_ENTRY,         /* secp256r1 and brainpoolP256r1; P-384 and Ed25519 are MAY (clause 2.6.3.2), not built */
    TLSMX_RULE_CURVE_LEAF,          /* the same of a leaf's key under an entry on an allowed curve */
    TLSMX_RULE_CA_ENTRY_WITHOUT_CA, /* SGP.32 v1.3 clause 2.11.1.1.1: a CA certificate SHALL have cA TRUE; OpenSSL -x509_strict agrees */
    TLSMX_RULE_CN_TYPE,             /* A CN of PrintableString, UTF8String or IA5String; OpenSSL reads every string type */
    TLSMX_RULE_UNPROCESSED,         /* RFC 5280 clause 4.2: name constraints are not processed, so a critical one is refused */
    TLSMX_RULE_KU_SIGN,             /* RFC 5246 clause 7.4.2, ECDHE_ECDSA: the key MUST be allowed to sign; OpenSSL takes keyAgreement */
    TLSMX_RULES
};

static const urdos_tls_verdict RULE_VERDICT[TLSMX_RULES] = {
    [TLSMX_RULE_NONE] = URDOS_TLS_ACCEPTED,
    [TLSMX_RULE_NO_TRUST] = URDOS_TLS_NO_TRUST,
    [TLSMX_RULE_CURVE_ENTRY] = URDOS_TLS_NO_TRUST,
    [TLSMX_RULE_CURVE_LEAF] = URDOS_TLS_UNSUPPORTED_CERTIFICATE,
    [TLSMX_RULE_CA_ENTRY_WITHOUT_CA] = URDOS_TLS_NO_TRUST,
    [TLSMX_RULE_CN_TYPE] = URDOS_TLS_NAME_MISMATCH,
    [TLSMX_RULE_UNPROCESSED] = URDOS_TLS_UNPROCESSED_EXTENSION,
    [TLSMX_RULE_KU_SIGN] = URDOS_TLS_USAGE,
};

/* How many rows each rule has, as the matrix is made (tools/vectors/tls_policy_matrix.py, rule_of). */
static const unsigned RULE_ROWS[TLSMX_RULES] = {
    [TLSMX_RULE_NONE] = 98u,
    [TLSMX_RULE_NO_TRUST] = 7u,
    [TLSMX_RULE_CURVE_ENTRY] = 10u,
    [TLSMX_RULE_CURVE_LEAF] = 2u,
    [TLSMX_RULE_CA_ENTRY_WITHOUT_CA] = 2u,
    [TLSMX_RULE_CN_TYPE] = 2u,
    [TLSMX_RULE_UNPROCESSED] = 1u,
    [TLSMX_RULE_KU_SIGN] = 1u,
};

#include "vectors/tls_policy_matrix.inc"

void test_tls_policy_matrix(void);

void test_tls_policy_matrix(void)
{
    unsigned rows[TLSMX_RULES] = { 0 };
    unsigned accepted = 0;
    unsigned held = 0;
    unsigned strict_differs = 0;
    size_t i;

    urdos_crypto_arena_init();
    for (i = 0; i < sizeof(TLSMX_ROWS) / sizeof(TLSMX_ROWS[0]); i++) {
        const tlsmx_row *row = &TLSMX_ROWS[i];
        urdos_tls_certificate chain[3];
        urdos_tls_policy policy;
        urdos_tls_verdict verdict;
        bool ok;
        unsigned k;

        CHECK(row->rule < TLSMX_RULES);
        if (row->rule >= TLSMX_RULES) {
            continue;
        }
        rows[row->rule]++;
        memset(&policy, 0, sizeof(policy));
        policy.trust = row->trust;
        policy.anchor = row->anchor;
        policy.anchor_len = row->anchor_len;
        policy.identity = URDOS_TLS_IDENTITY_RFC2818;
        policy.host = (const uint8_t *)TLSMX_HOST;
        policy.host_len = strlen(TLSMX_HOST);
        /* The entry's eimId: an OID, or the FQDN when eimIdType is eimIdTypeFqdn (SGP.32 v1.3 clause 2.11.1.1.1). */
        policy.eim_id = (const uint8_t *)(row->eim_id_type == 1 ? TLSMX_EIM_ID : TLSMX_HOST);
        policy.eim_id_len = strlen((const char *)policy.eim_id);
        policy.has_time = row->has_time != 0;
        policy.now = TLSMX_NOW;
        for (k = 0; k < row->sent_len; k++) {
            chain[k].der = row->sent[k].der;
            chain[k].len = row->sent[k].len;
        }
        verdict = urdos_tls_policy_check(&policy, chain, row->sent_len, NULL);
        ok = verdict == URDOS_TLS_ACCEPTED;
        accepted += ok ? 1u : 0u;
        urdos_test_checks++;
        if (row->rule == TLSMX_RULE_NONE) {
            if (row->openssl < 0 || ok != (row->openssl == 1)) {
                URDOS_TEST_FAIL("FAILED %s:%d: matrix row %zu (%s): verdict %u, OpenSSL %d\n", __FILE__, __LINE__, i, row->setup, (unsigned)verdict,
                                row->openssl);
            }
            held++;
            strict_differs += (ok != (row->openssl_strict == 1)) ? 1u : 0u;
        } else if (verdict != RULE_VERDICT[row->rule] || (row->openssl >= 0 && ok == (row->openssl == 1))) {
            URDOS_TEST_FAIL("FAILED %s:%d: matrix row %zu (%s): verdict %u, its rule %u says %u, OpenSSL %d\n", __FILE__, __LINE__, i, row->setup,
                            (unsigned)verdict, row->rule, (unsigned)RULE_VERDICT[row->rule], row->openssl);
        }
        CHECK_EQ_U(urdos_crypto_arena_used(), 0u);
    }
    for (i = 0; i < TLSMX_RULES; i++) {
        CHECK_EQ_U(rows[i], RULE_ROWS[i]);
    }
    /*
     * With -x509_strict OpenSSL refuses three rows more among those held to it: the setups with ski off and the leaf
     * written without key identifiers. Strict OpenSSL holds the CA to RFC 5280 clauses 4.2.1.1 and 4.2.1.2 (the
     * authority key identifier in what a CA issues, the subject key identifier in a CA certificate); the policy reads
     * neither identifier (review G4, a stated limit), and chains by name and signature alone.
     */
    CHECK_EQ_U(strict_differs, 3u);
    printf("tls policy matrix: %zu rows of the Local eIM's setups and leaves, %u accepted; %u held to OpenSSL, %u decided by a rule of the policy's own\n",
           sizeof(TLSMX_ROWS) / sizeof(TLSMX_ROWS[0]), accepted, held, (unsigned)(sizeof(TLSMX_ROWS) / sizeof(TLSMX_ROWS[0])) - held);
}
