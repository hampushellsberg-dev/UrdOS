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
 * UrdOS tests: the TLS policy's CI-key anchor (URDOS_TLS_TRUST_CI_KEYS, core/src/tls_policy.c path_ci): an RSP
 * server's TLS certificate (CERT.DP.TLS, CERT.DS.TLS) under the GSMA CI keys the card holds, for C23's direct
 * download (SGP.32 v1.3 clause 2.6.3.1: SGP.22's clauses 2.6.6 and 6.1 "where the IPA plays the role of the LPA").
 *
 * Two outside references (tests/vectors/tls_policy_ci.inc, tools/vectors/tls_policy_ci.py):
 *  - the SGP.26 Variant O certificates of an SM-DP+'s and an SM-DS's TLS server and the CI keys of their CI, on both
 *    curves, as the workspace has them;
 *  - a test PKI made with `cryptography`, each case asked of OpenSSL as well; the card's "valid or not" is held to OpenSSL
 *    wherever the case holds no rule of the policy's own.
 * What the policy is expected to answer is written here, case by case, and only compared with the generator's word.
 */
#include <string.h>

#include "check.h"
#include "urdos/random.h"
#include "urdos/tls_policy.h"

#include "vectors/tls_policy_ci.inc"

#define OK URDOS_TLS_ACCEPTED
#define NO_TRUST URDOS_TLS_NO_TRUST
#define BAD URDOS_TLS_BAD_CERTIFICATE
#define UNKNOWN_CA URDOS_TLS_UNKNOWN_CA
#define EXPIRED URDOS_TLS_CERTIFICATE_EXPIRED
#define USAGE URDOS_TLS_USAGE
#define NAME URDOS_TLS_NAME_MISMATCH

/* A CI key as a record of platform item CI_KEYS gives it (core/src/rsp_session.c trusted_keys). */
static urdos_rsp_ci_key ci_key(urdos_rsp_curve curve, const uint8_t *id, size_t id_len, const uint8_t *point)
{
    urdos_rsp_ci_key key;

    memset(&key, 0, sizeof(key));
    key.key_id = id;
    key.key_id_len = id_len;
    key.key.curve = (uint8_t)curve;
    memcpy(key.key.point, point, URDOS_RSP_PUBLIC_LEN);
    return key;
}

static urdos_tls_policy under_keys(const urdos_rsp_ci_key *keys, size_t count, urdos_tls_rsp_role role, const char *host)
{
    urdos_tls_policy policy;

    memset(&policy, 0, sizeof(policy));
    policy.trust = URDOS_TLS_TRUST_CI_KEYS;
    policy.identity = URDOS_TLS_IDENTITY_RFC2818;
    policy.ci_keys = keys;
    policy.ci_count = count;
    policy.rsp_role = (uint8_t)role;
    policy.host = (const uint8_t *)host;
    policy.host_len = strlen(host);
    policy.has_time = true;
    policy.now = CIFX_NOW;
    return policy;
}

/* One question, with what holds for every answer: the report, the alert, no revocation under a CI key, the arena given back. */
static urdos_tls_verdict ask(const urdos_tls_policy *policy, const urdos_tls_certificate *chain, size_t chain_len, uint8_t *depth)
{
    size_t before = urdos_crypto_arena_used();
    urdos_tls_report report;
    urdos_tls_verdict verdict;

    memset(&report, 0xEE, sizeof(report));
    verdict = urdos_tls_policy_check(policy, chain, chain_len, &report);
    CHECK_EQ_U(report.verdict, verdict);
    CHECK_EQ_U(report.alert, urdos_tls_policy_alert(verdict));
    CHECK_EQ_U(report.validity_checked, verdict == OK && policy->has_time);
    CHECK(!report.revocation_checked);
    CHECK_EQ_U(urdos_crypto_arena_used(), before);
    CHECK_EQ_U(urdos_tls_policy_check(policy, chain, chain_len, NULL), verdict);
    if (depth != NULL) {
        *depth = report.depth;
    }
    return verdict;
}

static urdos_tls_verdict ask_one(const urdos_tls_policy *policy, const uint8_t *der, size_t len)
{
    urdos_tls_certificate chain[1];

    chain[0].der = der;
    chain[0].len = len;
    return ask(policy, chain, 1u, NULL);
}

/* ---- the test PKI's cases: the verdict written here, OpenSSL's word where no rule of the policy's own decides ---- */

static const struct {
    const char *name;
    urdos_tls_verdict expect;
    uint8_t depth;  /* the report's depth: the last certificate of the path for an acceptance, else the certificate refused */
} EXPECTED[] = {
    { "dp", OK, 0u },
    { "dp_with_ci_sent", OK, 0u },           /* the CI's certificate sent after the leaf is not looked at */
    { "dp_no_policies", OK, 0u },            /* 'Certificate Policies', "if present" */
    { "dp_wildcard", OK, 0u },               /* Table 14: "A dNSName entry MAY contain the wildcard character *" */
    { "dp_other_host", NAME, 0u },
    { "dp_as_ds", USAGE, 0u },               /* id-rspRole-dp-tls where the SM-DS's id-rspRole-ds-tls is asked for */
    { "ds", OK, 0u },
    { "ds_as_dp", USAGE, 0u },
    { "dp_auth_policy", USAGE, 0u },         /* id-rspRole-dp-auth: a CERT.DPauth.ECDSA's role, not TLS */
    { "dp_two_policies", OK, 0u },           /* the role's OID among others */
    { "dp_no_aki", UNKNOWN_CA, 0u },         /* clause 4.5.2.2: "Certificates SHALL have ... 'Authority Key Identifier'" */
    { "dp_aki_other", UNKNOWN_CA, 0u },      /* an identifier of no CI the card holds: no signature verified */
    { "dp_forged", BAD, 0u },                /* the CI's identifier, another key's signature */
    { "dp_no_ku", USAGE, 0u },               /* "'Key usage' SHALL be set to 'digitalSignature (0)'" */
    { "dp_ku_agreement", USAGE, 0u },
    { "dp_no_eku", USAGE, 0u },              /* "'extended key usage' SHALL be set to 'id-kp-serverAuth' and 'id-kp-clientAuth'" */
    { "dp_eku_server", USAGE, 0u },
    { "dp_eku_extra", USAGE, 0u },           /* "and no other extended key usage" */
    { "dp_expired", EXPIRED, 0u },
    { "dp_bp", OK, 0u },                     /* brainpoolP256r1, its CI on the same curve */
    { "dp_bp_under_nist", UNKNOWN_CA, 0u },
    { "dp_under_both", OK, 0u },
    { "sub_leaf", OK, 1u },                  /* leaf, SubCA, the CI key */
    { "sub_leaf_alone", UNKNOWN_CA, 0u },
    { "sub_wrong_ski", UNKNOWN_CA, 0u },     /* the SubCA's subjectKeyIdentifier is not the leaf's authorityKeyIdentifier */
    { "sub_not_ca", USAGE, 1u },
};

static const char *verdict_word(urdos_tls_verdict verdict)
{
    switch (verdict) {
    case OK: return "OK";
    case BAD: return "BAD";
    case UNKNOWN_CA: return "UNKNOWN_CA";
    case EXPIRED: return "EXPIRED";
    case USAGE: return "USAGE";
    case NAME: return "NAME";
    default: return "?";
    }
}

static void test_cases(void)
{
    urdos_rsp_ci_key keys[2];
    size_t i;
    size_t j;
    unsigned held = 0u;

    CHECK_EQ_U(sizeof(EXPECTED) / sizeof(EXPECTED[0]), sizeof(CIFX_CASES) / sizeof(CIFX_CASES[0]));
    for (i = 0u; i < sizeof(CIFX_CASES) / sizeof(CIFX_CASES[0]); i++) {
        const cifx_case *c = &CIFX_CASES[i];
        urdos_tls_certificate chain[CIFX_CHAIN_MAX];
        urdos_tls_policy policy;
        size_t count = 1u;
        uint8_t depth = 0xFFu;
        urdos_tls_verdict verdict;

        CHECK(strcmp(c->name, EXPECTED[i].name) == 0);
        if (strcmp(c->ci, "bp") == 0) {
            keys[0] = ci_key(URDOS_RSP_CURVE_BRAINPOOL_P256R1, CIFX_CI_BP_ID, sizeof(CIFX_CI_BP_ID), CIFX_CI_BP_POINT);
        } else {
            keys[0] = ci_key(URDOS_RSP_CURVE_P256, CIFX_CI_ID, sizeof(CIFX_CI_ID), CIFX_CI_POINT);
        }
        if (strcmp(c->ci, "both") == 0) {
            keys[0] = ci_key(URDOS_RSP_CURVE_BRAINPOOL_P256R1, CIFX_CI_BP_ID, sizeof(CIFX_CI_BP_ID), CIFX_CI_BP_POINT);
            keys[1] = ci_key(URDOS_RSP_CURVE_P256, CIFX_CI_ID, sizeof(CIFX_CI_ID), CIFX_CI_POINT);
            count = 2u;
        }
        policy = under_keys(keys, count, strcmp(c->role, "DS") == 0 ? URDOS_TLS_ROLE_DS_TLS : URDOS_TLS_ROLE_DP_TLS, c->host);
        for (j = 0u; j < c->chain_len; j++) {
            chain[j].der = c->chain[j].der;
            chain[j].len = c->chain[j].len;
        }
        verdict = ask(&policy, chain, c->chain_len, &depth);
        CHECK_EQ_U(verdict, EXPECTED[i].expect);
        CHECK_EQ_U(depth, EXPECTED[i].depth);
        CHECK(strcmp(c->expect, verdict_word(EXPECTED[i].expect)) == 0);
        if (!c->own) {
            CHECK_EQ_U(verdict == OK, c->openssl == 1);
            held++;
        }
        /* Without a time the dates are not held: an expired leaf passes, and the report says the validity went unchecked. */
        policy.has_time = false;
        verdict = ask(&policy, chain, c->chain_len, NULL);
        CHECK_EQ_U(verdict, EXPECTED[i].expect == EXPIRED ? OK : EXPECTED[i].expect);
    }
    /* 26 cases, 11 of them on a rule of the policy's own (the role's rows, the key identifiers). */
    CHECK_EQ_U(held, 15u);
}

/* ---- the SGP.26 Variant O certificates under their CI's keys ---- */

static void test_sgp26(void)
{
    urdos_rsp_ci_key keys[2];
    urdos_tls_policy policy;

    keys[0] = ci_key(URDOS_RSP_CURVE_P256, CIFX_SGP26_CI_NIST_ID, sizeof(CIFX_SGP26_CI_NIST_ID), CIFX_SGP26_CI_NIST_POINT);
    keys[1] = ci_key(URDOS_RSP_CURVE_BRAINPOOL_P256R1, CIFX_SGP26_CI_BRP_ID, sizeof(CIFX_SGP26_CI_BRP_ID), CIFX_SGP26_CI_BRP_POINT);
    /* Inside the leaves' validity, as the image's CI_KEYS holds both keys (tests/sgp33_lib.py: --ci NIST, --ci BRP). */
    policy = under_keys(keys, 2u, URDOS_TLS_ROLE_DP_TLS, CIFX_SGP26_DP_NIST_HOST);
    policy.now = CIFX_SGP26_FROM + 86400;
    CHECK_EQ_U(ask_one(&policy, CIFX_SGP26_DP_NIST, sizeof(CIFX_SGP26_DP_NIST)), OK);
    policy.host = (const uint8_t *)CIFX_SGP26_DP_BRP_HOST;
    policy.host_len = strlen(CIFX_SGP26_DP_BRP_HOST);
    CHECK_EQ_U(ask_one(&policy, CIFX_SGP26_DP_BRP, sizeof(CIFX_SGP26_DP_BRP)), OK);
    /* The brainpool leaf under the NIST key alone: its authorityKeyIdentifier names no key the card holds. */
    policy.ci_count = 1u;
    CHECK_EQ_U(ask_one(&policy, CIFX_SGP26_DP_BRP, sizeof(CIFX_SGP26_DP_BRP)), UNKNOWN_CA);
    policy.ci_count = 2u;
    /* The SM-DS's (CERT.DS.TLS, id-rspRole-ds-tls) as an SM-DS's and as an SM-DP+'s. */
    policy = under_keys(keys, 2u, URDOS_TLS_ROLE_DS_TLS, CIFX_SGP26_DS_NIST_HOST);
    policy.now = CIFX_SGP26_FROM + 86400;
    CHECK_EQ_U(ask_one(&policy, CIFX_SGP26_DS_NIST, sizeof(CIFX_SGP26_DS_NIST)), OK);
    policy.rsp_role = (uint8_t)URDOS_TLS_ROLE_DP_TLS;
    CHECK_EQ_U(ask_one(&policy, CIFX_SGP26_DS_NIST, sizeof(CIFX_SGP26_DS_NIST)), USAGE);
    /* The SM-DP+'s leaf for another host; after its notAfter (the SGP.26 TLS leaves ran out on 2026-08-02); at its last second. */
    policy = under_keys(keys, 2u, URDOS_TLS_ROLE_DP_TLS, CIFX_SGP26_DS_NIST_HOST);
    policy.now = CIFX_SGP26_FROM + 86400;
    CHECK_EQ_U(ask_one(&policy, CIFX_SGP26_DP_NIST, sizeof(CIFX_SGP26_DP_NIST)), NAME);
    policy = under_keys(keys, 2u, URDOS_TLS_ROLE_DP_TLS, CIFX_SGP26_DP_NIST_HOST);
    policy.now = CIFX_SGP26_UNTIL;
    CHECK_EQ_U(ask_one(&policy, CIFX_SGP26_DP_NIST, sizeof(CIFX_SGP26_DP_NIST)), OK);
    policy.now = CIFX_SGP26_UNTIL + 1;
    CHECK_EQ_U(ask_one(&policy, CIFX_SGP26_DP_NIST, sizeof(CIFX_SGP26_DP_NIST)), EXPIRED);
    policy.now = CIFX_SGP26_FROM - 1;
    CHECK_EQ_U(ask_one(&policy, CIFX_SGP26_DP_NIST, sizeof(CIFX_SGP26_DP_NIST)), EXPIRED);
}

/* ---- the entry: no CI key it can use, a role it does not know, the keys beyond URDOS_TLS_CI_KEYS_MAX ---- */

static void test_entry(void)
{
    static const uint8_t long_id[URDOS_RSP_KEY_ID_MAX + 1u] = { 0 };
    urdos_rsp_ci_key keys[URDOS_TLS_CI_KEYS_MAX + 1u];
    urdos_tls_policy policy;
    urdos_tls_report report;
    unsigned value;
    size_t i;

    for (i = 0u; i < URDOS_TLS_CI_KEYS_MAX + 1u; i++) {
        keys[i] = ci_key(URDOS_RSP_CURVE_P256, CIFX_CI_BP_ID, sizeof(CIFX_CI_BP_ID), CIFX_CI_BP_POINT);
    }
    keys[0] = ci_key(URDOS_RSP_CURVE_P256, CIFX_CI_ID, sizeof(CIFX_CI_ID), CIFX_CI_POINT);
    policy = under_keys(keys, 1u, URDOS_TLS_ROLE_DP_TLS, CIFX_HOST);
    CHECK_EQ_U(ask_one(&policy, CIFX_DP, sizeof(CIFX_DP)), OK);
    /* No keys at all; none counted. */
    policy.ci_keys = NULL;
    CHECK_EQ_U(ask_one(&policy, CIFX_DP, sizeof(CIFX_DP)), NO_TRUST);
    policy.ci_keys = keys;
    policy.ci_count = 0u;
    CHECK_EQ_U(ask_one(&policy, CIFX_DP, sizeof(CIFX_DP)), NO_TRUST);
    policy.ci_count = 1u;
    /* A key on a curve the card does not compute on (FRP256V1 and anything else), an identifier empty, absent, or too long. */
    for (value = 0u; value < 256u; value++) {
        if (value == (unsigned)URDOS_RSP_CURVE_BRAINPOOL_P256R1) {
            continue;   /* a curve the card has: the key is used, and the signature (on another curve) decides */
        }
        keys[0].key.curve = (uint8_t)value;
        CHECK_EQ_U(urdos_tls_policy_check(&policy, &(urdos_tls_certificate){ CIFX_DP, sizeof(CIFX_DP) }, 1u, &report),
                   (value == (unsigned)URDOS_RSP_CURVE_P256) ? OK : NO_TRUST);
    }
    keys[0].key.curve = (uint8_t)URDOS_RSP_CURVE_P256;
    keys[0].key_id_len = 0u;
    CHECK_EQ_U(ask_one(&policy, CIFX_DP, sizeof(CIFX_DP)), NO_TRUST);
    keys[0].key_id = NULL;
    keys[0].key_id_len = sizeof(CIFX_CI_ID);
    CHECK_EQ_U(ask_one(&policy, CIFX_DP, sizeof(CIFX_DP)), NO_TRUST);
    keys[0].key_id = long_id;
    keys[0].key_id_len = sizeof(long_id);
    CHECK_EQ_U(ask_one(&policy, CIFX_DP, sizeof(CIFX_DP)), NO_TRUST);
    keys[0] = ci_key(URDOS_RSP_CURVE_P256, CIFX_CI_ID, sizeof(CIFX_CI_ID), CIFX_CI_POINT);
    /* A role that is none of the two. */
    for (value = 2u; value < 256u; value++) {
        policy.rsp_role = (uint8_t)value;
        CHECK_EQ_U(urdos_tls_policy_check(&policy, &(urdos_tls_certificate){ CIFX_DP, sizeof(CIFX_DP) }, 1u, &report), NO_TRUST);
    }
    policy.rsp_role = (uint8_t)URDOS_TLS_ROLE_DP_TLS;
    /* A kind of trust beyond the five is no trust. */
    for (value = (unsigned)URDOS_TLS_TRUST_CI_KEYS + 1u; value < 256u; value++) {
        policy.trust = (uint8_t)value;
        CHECK_EQ_U(urdos_tls_policy_check(&policy, &(urdos_tls_certificate){ CIFX_DP, sizeof(CIFX_DP) }, 1u, &report), NO_TRUST);
    }
    policy.trust = URDOS_TLS_TRUST_CI_KEYS;
    /* The CI's key among the first four is found; the fifth is never read. */
    keys[0] = keys[1];
    keys[URDOS_TLS_CI_KEYS_MAX - 1u] = ci_key(URDOS_RSP_CURVE_P256, CIFX_CI_ID, sizeof(CIFX_CI_ID), CIFX_CI_POINT);
    policy.ci_count = URDOS_TLS_CI_KEYS_MAX + 1u;
    CHECK_EQ_U(ask_one(&policy, CIFX_DP, sizeof(CIFX_DP)), OK);
    keys[URDOS_TLS_CI_KEYS_MAX - 1u] = keys[1];
    keys[URDOS_TLS_CI_KEYS_MAX] = ci_key(URDOS_RSP_CURVE_P256, CIFX_CI_ID, sizeof(CIFX_CI_ID), CIFX_CI_POINT);
    CHECK_EQ_U(ask_one(&policy, CIFX_DP, sizeof(CIFX_DP)), UNKNOWN_CA);
    /* The right identifier with another key: the signature refuses (no other key of the same identifier is tried). */
    keys[0] = ci_key(URDOS_RSP_CURVE_P256, CIFX_CI_ID, sizeof(CIFX_CI_ID), CIFX_SGP26_CI_NIST_POINT);
    policy.ci_count = 1u;
    CHECK_EQ_U(ask_one(&policy, CIFX_DP, sizeof(CIFX_DP)), BAD);
    /* No chain. */
    keys[0] = ci_key(URDOS_RSP_CURVE_P256, CIFX_CI_ID, sizeof(CIFX_CI_ID), CIFX_CI_POINT);
    CHECK_EQ_U(urdos_tls_policy_check(&policy, NULL, 0u, &report), BAD);
    /* CRLs given are not read under a CI key: octets that are no CRL change nothing, and revocation stays unchecked. */
    policy.crls = CIFX_DP;
    policy.crls_len = sizeof(CIFX_DP);
    CHECK_EQ_U(ask_one(&policy, CIFX_DP, sizeof(CIFX_DP)), OK);
    /* The anchor is not read under a CI key. */
    policy.anchor = CIFX_CI_CERT;
    policy.anchor_len = 1u;
    CHECK_EQ_U(ask_one(&policy, CIFX_DP, sizeof(CIFX_DP)), OK);
    /* The certificate trust classification is unchanged: a CI certificate is a CA anchor of the eIM kinds, never CI_KEYS. */
    {
        urdos_tls_trust kind = URDOS_TLS_TRUST_NOTHING;

        CHECK(urdos_tls_policy_certificate_trust(CIFX_CI_CERT, sizeof(CIFX_CI_CERT), &kind));
        CHECK_EQ_U(kind, URDOS_TLS_TRUST_CA);
    }
}

void test_tls_policy_ci(void);
void test_tls_policy_ci(void)
{
    test_cases();
    test_sgp26();
    test_entry();
}
