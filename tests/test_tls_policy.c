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
 * UrdOS tests: the certificate policy of the IPAe's TLS client (core/src/tls_policy.c), row by row.
 *
 * Three outside references:
 *  - the SGP.26 test certificates of an eIM's TLS server and their CI, Variant O on both curves, as the workspace has
 *    them, and what each identity mode answers for that leaf;
 *  - a test PKI made by tests/tls_policy_fixtures.py with `cryptography` (tests/data/tls_policy_fixtures.inc), whose
 *    dates are constants: no test here reads a clock;
 *  - OpenSSL: what `openssl verify` said of each path case is a column of that file, and the card's "path valid or
 *    not" is held to it wherever the case holds no rule of the policy's own; what `-verify_hostname` said of each
 *    leaf shape is the second opinion on the rfc2818 column.
 *
 * What the policy is expected to answer is written here, case by case, and never taken from the generator.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "urdos/random.h"
#include "urdos/tls_policy.h"
#include "support.h"

#include "urdos/eim_codec.h"

#include "vectors/tls_policy.inc"
#include "vectors/tls_policy_entry.inc"

#define OK URDOS_TLS_ACCEPTED
#define NO_TRUST URDOS_TLS_NO_TRUST
#define BAD URDOS_TLS_BAD_CERTIFICATE
#define UNSUPPORTED URDOS_TLS_UNSUPPORTED_CERTIFICATE
#define UNKNOWN_CA URDOS_TLS_UNKNOWN_CA
#define EXPIRED URDOS_TLS_CERTIFICATE_EXPIRED
#define CRITICAL URDOS_TLS_UNPROCESSED_EXTENSION
#define USAGE URDOS_TLS_USAGE
#define NAME URDOS_TLS_NAME_MISMATCH
#define NOT_CHECKED URDOS_TLS_NOT_CHECKED

/* The SGP.26 leaf: its host name, and the OID its SAN holds beside it (tests/tls_policy_fixtures.py reads the files). */
#define SGP26_HOST "eim.example.com"
#define SGP26_EIM_OID "2.999.20"
/* 2026-11-26T12:00:00Z, a day on which the SGP.26 leaves had run out: a constant like every other time here. */
#define AFTER_SGP26 INT64_C(1795694400)

#define CERT(name) { TLSFX_##name, sizeof(TLSFX_##name) }
/* How many path cases hold a rule of the policy's own, and in how many of them OpenSSL says otherwise (test_paths). */
#define TLSFX_OWN_EXPECTED 39u
/* 37 since SHA-384 is in the build: anchor_under_p384 is answered as OpenSSL answers it. */
#define TLSFX_DIFFERS_EXPECTED 37u


/* The entry's names as the policy takes them: octets with their lengths; NULL for a name that is not there. */
static void set_host(urdos_tls_policy *policy, const char *host)
{
    policy->host = (const uint8_t *)host;
    policy->host_len = (host != NULL) ? strlen(host) : 0u;
}

static void set_eim_id(urdos_tls_policy *policy, const char *eim_id)
{
    policy->eim_id = (const uint8_t *)eim_id;
    policy->eim_id_len = (eim_id != NULL) ? strlen(eim_id) : 0u;
}

/*
 * Whether a SubjectPublicKeyInfo is one the policy can pin: asked through the classification of trustedEimPkTls, on a
 * copy that carries the alternative's tag [0] where the SubjectPublicKeyInfo has '30'.
 */
static bool key_usable(const uint8_t *spki, size_t len)
{
    static uint8_t stored[512];
    urdos_tls_policy policy;

    if (len == 0u || len > sizeof(stored) || spki[0] != 0x30u) {
        return false;
    }
    memcpy(stored, spki, len);
    stored[0] = 0xA0u;
    memset(&policy, 0, sizeof(policy));
    CHECK(urdos_tls_policy_trust_data(&policy, stored, len));
    return policy.trust == URDOS_TLS_TRUST_PUBLIC_KEY;
}

static unsigned long asked;
static unsigned long held_to_openssl;
/*
 * Set while the arena is nearly full (test_arena's rounds): the second asking of a question may then find room where the
 * first did not, or the reverse, because the first left the allocator's free list in other pieces (at
 * an arena of 16384). Only "not checked" may differ then; any other verdict is still the same twice.
 */
static bool near_full;

/*
 * One question to the policy, with what holds for every answer: the report says what the function returned, the alert
 * is the table's, the validity is "checked" only for an acceptance with a time, and the crypto library has given back
 * all it took.
 */
static urdos_tls_verdict ask(const urdos_tls_policy *policy, const urdos_tls_certificate *chain, size_t chain_len, uint8_t *depth)
{
    size_t before = urdos_crypto_arena_used();
    urdos_tls_report report;
    urdos_tls_verdict verdict;

    memset(&report, 0xEE, sizeof(report));
    verdict = urdos_tls_policy_check(policy, chain, chain_len, &report);
    asked++;
    CHECK_EQ_U(report.verdict, verdict);
    CHECK_EQ_U(report.alert, urdos_tls_policy_alert(verdict));
    CHECK_EQ_U(report.validity_checked, verdict == OK && policy != NULL && policy->has_time);
    CHECK_EQ_U(urdos_crypto_arena_used(), before);
    {
        urdos_tls_verdict again = urdos_tls_policy_check(policy, chain, chain_len, NULL);

        if (near_full && (again == URDOS_TLS_NOT_CHECKED || verdict == URDOS_TLS_NOT_CHECKED)) {
            urdos_test_checks++;
        } else {
            CHECK_EQ_U(again, verdict);
        }
    }
    CHECK_EQ_U(urdos_crypto_arena_used(), before);
    if (depth != NULL) {
        *depth = report.depth;
    }
    return verdict;
}

/* An entry with a CA certificate, the default identity mode, the fixtures' names and their time. */
static urdos_tls_policy under_ca(const uint8_t *anchor, size_t anchor_len)
{
    urdos_tls_policy policy;

    memset(&policy, 0, sizeof(policy));
    policy.trust = URDOS_TLS_TRUST_CA;
    policy.anchor = anchor;
    policy.anchor_len = anchor_len;
    set_host(&policy, TLSFX_HOST);
    set_eim_id(&policy, TLSFX_EIM_ID);
    policy.has_time = true;
    policy.now = TLSFX_NOW;
    return policy;
}

static urdos_tls_policy pinned(urdos_tls_trust trust, const uint8_t *anchor, size_t anchor_len)
{
    urdos_tls_policy policy = under_ca(anchor, anchor_len);

    policy.trust = (uint8_t)trust;
    return policy;
}

static urdos_tls_verdict ask_one(const urdos_tls_policy *policy, const uint8_t *der, size_t len)
{
    urdos_tls_certificate chain[1];

    chain[0].der = der;
    chain[0].len = len;
    return ask(policy, chain, 1u, NULL);
}

static urdos_tls_verdict ask_case(unsigned id, const urdos_tls_policy *policy, uint8_t *depth)
{
    const tlsfx_case *c = &TLSFX_CASE[id];
    urdos_tls_certificate chain[TLSFX_CHAIN_MAX];
    unsigned i;

    for (i = 0; i < c->chain_len; i++) {
        chain[i].der = c->chain[i].der;
        chain[i].len = c->chain[i].len;
    }
    return ask(policy, chain, c->chain_len, depth);
}

static urdos_tls_policy policy_of_case(unsigned id)
{
    urdos_tls_policy policy = under_ca(TLSFX_CASE[id].anchor, TLSFX_CASE[id].anchor_len);

    policy.has_time = TLSFX_CASE[id].time != 0;
    return policy;
}

/* ---- RFC 5246 clause 7.2: the alert of each verdict, the table whole ---- */
static void test_alerts(void)
{
    /* The numbers as clause 7.2 of RFC 5246 gives them in AlertDescription. */
    enum { bad_certificate = 42, unsupported_certificate = 43, certificate_revoked = 44, certificate_expired = 45, unknown_ca = 48,
           internal_error = 80 };
    static const struct {
        urdos_tls_verdict verdict;
        unsigned alert;
    } rows[] = {
        { OK, 0 },
        { NO_TRUST, internal_error },
        { BAD, bad_certificate },
        { UNSUPPORTED, unsupported_certificate },
        { UNKNOWN_CA, unknown_ca },
        { EXPIRED, certificate_expired },
        { CRITICAL, unsupported_certificate },
        { USAGE, unsupported_certificate },
        { NAME, bad_certificate },   /* RFC 2818 clause 3.1: "terminate the connection with a bad certificate error"; R1 does */
        { NOT_CHECKED, internal_error },
        { URDOS_TLS_REVOKED, certificate_revoked }, /* A107: tests/test_tls_crl.c */
    };
    unsigned seen = 0;
    unsigned i;

    CHECK_EQ_U(sizeof(rows) / sizeof(rows[0]), URDOS_TLS_VERDICTS);
    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        CHECK_EQ_U(urdos_tls_policy_alert(rows[i].verdict), rows[i].alert);
        CHECK((unsigned)rows[i].verdict < URDOS_TLS_VERDICTS);
        seen |= 1u << (unsigned)rows[i].verdict;
        /* Only an acceptance has no alert. */
        CHECK_EQ_U(rows[i].alert == 0u, rows[i].verdict == OK);
    }
    CHECK_EQ_U(seen, (1u << URDOS_TLS_VERDICTS) - 1u);
    CHECK_EQ_U(URDOS_TLS_ALERT_BAD_CERTIFICATE, bad_certificate);
    CHECK_EQ_U(URDOS_TLS_ALERT_UNSUPPORTED_CERTIFICATE, unsupported_certificate);
    CHECK_EQ_U(URDOS_TLS_ALERT_CERTIFICATE_EXPIRED, certificate_expired);
    CHECK_EQ_U(URDOS_TLS_ALERT_UNKNOWN_CA, unknown_ca);
    CHECK_EQ_U(URDOS_TLS_ALERT_INTERNAL_ERROR, internal_error);
    /* A number that is no verdict is never answered as if all were well. */
    CHECK_EQ_U(urdos_tls_policy_alert((urdos_tls_verdict)URDOS_TLS_VERDICTS), internal_error);
    CHECK_EQ_U(urdos_tls_policy_alert((urdos_tls_verdict)255), internal_error);
}

/* ---- "eIM public key": leaf key equals it ---- */
static void test_trust_public_key(void)
{
    urdos_tls_policy policy = pinned(URDOS_TLS_TRUST_PUBLIC_KEY, TLSFX_LEAF_SPKI, sizeof(TLSFX_LEAF_SPKI));
    urdos_tls_certificate chain[3] = { CERT(LEAF), CERT(OTHER_ROOT), CERT(INTER) };
    uint8_t key[sizeof(TLSFX_LEAF_SPKI) + 1u];
    size_t i;

    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), OK);
    /* The same key in another certificate is the same eIM; what else the message holds is not looked at. */
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_AGAIN, sizeof(TLSFX_LEAF_AGAIN)), OK);
    CHECK_EQ_U(ask(&policy, chain, 3u, NULL), OK);
    /* Nobody's signature on the leaf is asked for: the pin is the trust (a leaf signed by itself, a body changed after signing). */
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_BAD_SIGNATURE, sizeof(TLSFX_LEAF_BAD_SIGNATURE)), OK);
    policy.anchor = TLSFX_LEAF_SELF_SPKI;
    policy.anchor_len = sizeof(TLSFX_LEAF_SELF_SPKI);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_SELF, sizeof(TLSFX_LEAF_SELF)), OK);
    /* Another key, on either side. */
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), BAD);
    policy.anchor = TLSFX_LEAF_SPKI;
    policy.anchor_len = sizeof(TLSFX_LEAF_SPKI);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_I, sizeof(TLSFX_LEAF_I)), BAD);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_SELF, sizeof(TLSFX_LEAF_SELF)), BAD);
    /* brainpoolP256r1 */
    policy.anchor = TLSFX_BP_LEAF_SPKI;
    policy.anchor_len = sizeof(TLSFX_BP_LEAF_SPKI);
    CHECK_EQ_U(ask_one(&policy, TLSFX_BP_LEAF, sizeof(TLSFX_BP_LEAF)), OK);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), BAD);
    /* The entry's key with any one octet changed, one octet short, one octet long: none is the leaf's key. */
    memcpy(key, TLSFX_LEAF_SPKI, sizeof(TLSFX_LEAF_SPKI));
    key[sizeof(TLSFX_LEAF_SPKI)] = 0x00;
    policy.anchor = key;
    policy.anchor_len = sizeof(TLSFX_LEAF_SPKI);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), OK);
    /*
     * The entry is judged on its own first: a key that is no longer a SubjectPublicKeyInfo of an allowed curve (most
     * changed octets make the point leave its curve) is no trust whatever the server sends; one that still is, is not
     * the leaf's. Which of the two, the classification of trustedEimPkTls says (urdos_tls_policy_trust_data).
     */
    for (i = 0; i < sizeof(TLSFX_LEAF_SPKI); i++) {
        key[i] ^= 0x01u;
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), key_usable(key, sizeof(TLSFX_LEAF_SPKI)) ? BAD : NO_TRUST);
        key[i] ^= 0x01u;
    }
    for (i = 1; i < sizeof(TLSFX_LEAF_SPKI); i++) {
        policy.anchor_len = i;
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NO_TRUST);
    }
    policy.anchor_len = sizeof(TLSFX_LEAF_SPKI) + 1u;
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NO_TRUST);
    /* A certificate is no key: the leaf's own certificate as the entry's key is no trust. */
    policy.anchor = TLSFX_LEAF;
    policy.anchor_len = sizeof(TLSFX_LEAF);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NO_TRUST);
}

/* ---- "eIM's own certificate": leaf equals it ---- */
static void test_trust_certificate(void)
{
    urdos_tls_policy policy = pinned(URDOS_TLS_TRUST_CERTIFICATE, TLSFX_LEAF, sizeof(TLSFX_LEAF));
    urdos_tls_certificate chain[2] = { CERT(LEAF), CERT(OTHER_ROOT) };
    uint8_t copy[sizeof(TLSFX_LEAF) + 1u];
    size_t i;

    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), OK);
    CHECK_EQ_U(ask(&policy, chain, 2u, NULL), OK);
    /* The same key and the same names in another certificate are not the certificate. */
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_AGAIN, sizeof(TLSFX_LEAF_AGAIN)), BAD);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_I, sizeof(TLSFX_LEAF_I)), BAD);
    /* A leaf nobody but itself signed, and one the root of another PKI signed: the pin is the trust. */
    policy.anchor = TLSFX_LEAF_SELF;
    policy.anchor_len = sizeof(TLSFX_LEAF_SELF);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_SELF, sizeof(TLSFX_LEAF_SELF)), OK);
    policy.anchor = TLSFX_LEAF_OTHER;
    policy.anchor_len = sizeof(TLSFX_LEAF_OTHER);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_OTHER, sizeof(TLSFX_LEAF_OTHER)), OK);
    policy.anchor = TLSFX_BP_LEAF;
    policy.anchor_len = sizeof(TLSFX_BP_LEAF);
    CHECK_EQ_U(ask_one(&policy, TLSFX_BP_LEAF, sizeof(TLSFX_BP_LEAF)), OK);
    /* Whole certificates: the entry one octet short or long, the leaf one octet long, any one octet of the entry changed. */
    memcpy(copy, TLSFX_LEAF, sizeof(TLSFX_LEAF));
    copy[sizeof(TLSFX_LEAF)] = 0x00;
    policy.anchor = copy;
    policy.anchor_len = sizeof(TLSFX_LEAF);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), OK);
    /* An entry one octet short or long is no certificate: no trust, whatever the server sends. */
    policy.anchor_len = sizeof(TLSFX_LEAF) - 1u;
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NO_TRUST);
    policy.anchor_len = sizeof(TLSFX_LEAF) + 1u;
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NO_TRUST);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_TRAILING, sizeof(TLSFX_LEAF_TRAILING)), NO_TRUST);
    /* With the entry whole, a leaf that is one octet long is no certificate. */
    policy.anchor_len = sizeof(TLSFX_LEAF);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_TRAILING, sizeof(TLSFX_LEAF_TRAILING)), BAD);
    /* Any one octet of the entry changed: no trust when it is no usable certificate any more, else not the pinned one. */
    for (i = 0; i < sizeof(TLSFX_LEAF); i++) {
        urdos_tls_trust kind = URDOS_TLS_TRUST_NOTHING;

        copy[i] ^= 0x80u;
        CHECK(urdos_tls_policy_certificate_trust(copy, sizeof(TLSFX_LEAF), &kind));
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), (kind == URDOS_TLS_TRUST_NOTHING) ? NO_TRUST : BAD);
        copy[i] ^= 0x80u;
    }
}

/* ---- "nothing": no connection ---- */
static void test_trust_nothing(void)
{
    urdos_tls_policy policy = under_ca(TLSFX_ROOT, sizeof(TLSFX_ROOT));
    urdos_tls_certificate chain[1] = { CERT(LEAF) };
    urdos_tls_report report;
    unsigned value;

    CHECK_EQ_U(ask(&policy, chain, 1u, NULL), OK);
    policy.trust = URDOS_TLS_TRUST_NOTHING;
    CHECK_EQ_U(ask(&policy, chain, 1u, NULL), NO_TRUST);
    /* A kind of trust that is none of the four is no trust (4, URDOS_TLS_TRUST_CI_KEYS, without CI keys is none either:
     * tests/test_tls_policy_ci.c holds it with keys). */
    for (value = 4u; value < 256u; value++) {
        policy.trust = (uint8_t)value;
        CHECK_EQ_U(urdos_tls_policy_check(&policy, chain, 1u, &report), NO_TRUST);
        CHECK_EQ_U(report.alert, URDOS_TLS_ALERT_INTERNAL_ERROR);
    }
    /* An entry that says it holds something and holds nothing, for each kind. */
    for (value = URDOS_TLS_TRUST_PUBLIC_KEY; value <= URDOS_TLS_TRUST_CA; value++) {
        policy = under_ca(NULL, sizeof(TLSFX_ROOT));
        policy.trust = (uint8_t)value;
        CHECK_EQ_U(ask(&policy, chain, 1u, NULL), NO_TRUST);
        policy = under_ca(TLSFX_ROOT, 0u);
        policy.trust = (uint8_t)value;
        CHECK_EQ_U(ask(&policy, chain, 1u, NULL), NO_TRUST);
    }
    /* An identity mode that is none of the three: the entry cannot be applied. */
    policy = under_ca(TLSFX_ROOT, sizeof(TLSFX_ROOT));
    for (value = 3u; value < 256u; value++) {
        policy.identity = (uint8_t)value;
        CHECK_EQ_U(urdos_tls_policy_check(&policy, chain, 1u, NULL), NO_TRUST);
    }
    CHECK_EQ_U(ask(NULL, chain, 1u, NULL), NO_TRUST);
}

/* ---- "CA certificate, root or intermediate", and RFC 5280 clause 6.1: the path cases ---- */
typedef struct {
    uint8_t set;
    uint8_t verdict;
    uint8_t depth;
} expectation;

#define EXPECT(name, verdict, depth) [TLSFX_CASE_##name] = { 1u, verdict, depth }

static const expectation EXPECTED[TLSFX_CASES] = {
    /* The anchor a root: the leaf alone, with the root sent (R1 takes both), through an intermediate CA. */
    EXPECT(LEAF_ROOT, OK, 0),
    EXPECT(LEAF_ROOT_SENT, OK, 0),
    EXPECT(LEAF_INTER, OK, 1),
    EXPECT(LEAF_INTER_ROOT_SENT, OK, 1),
    EXPECT(LEAF_INTER_MISSING, UNKNOWN_CA, 0),
    /* The anchor an intermediate CA (SGP.32 v1.3 clause 2.6.3.2: "or trusts an intermediate CA along the path"). */
    EXPECT(ANCHOR_INTER, OK, 0),
    EXPECT(ANCHOR_INTER_ALONE, OK, 0),
    EXPECT(ANCHOR_INTER_ROOT_SENT, OK, 0),
    /* "certificates beyond what a path needs are ignored" */
    EXPECT(EXTRA_AFTER_PATH, OK, 0),
    EXPECT(EXTRA_AFTER_INTER, OK, 1),
    /* RFC 5246 clause 7.4.2: "Each following certificate MUST directly certify the one preceding it." */
    EXPECT(ORDER_BROKEN, UNKNOWN_CA, 0),
    EXPECT(ORDER_ROOT_FIRST, UNKNOWN_CA, 0),
    /* Clause 6.1.3 (a)(4): no issuer of that name; and (a)(1): the name, and another key under it. */
    EXPECT(OTHER_ROOT, UNKNOWN_CA, 0),
    EXPECT(OTHER_ROOT_SENT, UNKNOWN_CA, 1),
    EXPECT(TWIN_ROOT, BAD, 0),
    EXPECT(TWIN_ROOT_SENT, BAD, 0),
    EXPECT(BAD_SIGNATURE, BAD, 0),
    EXPECT(TAMPERED, BAD, 0),
    EXPECT(INTER_BAD_SIGNATURE, BAD, 1),
    /* Every signature of the path is verified, not the anchor's alone: a leaf nobody signed below a good CA. */
    EXPECT(BAD_SIGNATURE_UNDER_INTER, BAD, 0),
    EXPECT(FORGED_UNDER_INTER, BAD, 0),
    EXPECT(FORGED_UNDER_INTER_ANCHOR, BAD, 0),
    /* The policy's row "Signature algorithm": brainpoolP256r1 allowed, alone and mixed with secp256r1. */
    EXPECT(BP_CHAIN, OK, 1),
    EXPECT(BP_CHAIN_ROOT_SENT, OK, 1),
    EXPECT(P256_UNDER_BP, OK, 0),
    EXPECT(BP_UNDER_P256, OK, 0),
    /* The leaf is the entry's own certificate: a path of one when its own key signed it, none otherwise. */
    EXPECT(LEAF_IS_ANCHOR, OK, 0),
    EXPECT(LEAF_IS_INTER_ANCHOR, UNKNOWN_CA, 0),
    /* The policy's row "Unknown critical extension" (RFC 5280 clause 4.2), at the leaf, above it, in the entry. */
    EXPECT(UNKNOWN_CRITICAL, CRITICAL, 0),
    EXPECT(UNKNOWN_PLAIN, OK, 0),
    EXPECT(POLICIES_CRITICAL, OK, 0),
    EXPECT(ANY_POLICY_CRITICAL, OK, 0),
    EXPECT(NAME_CONSTRAINTS_CRITICAL, CRITICAL, 0),
    EXPECT(NAME_CONSTRAINTS_PLAIN, OK, 0),
    EXPECT(POLICY_CONSTRAINTS_CRITICAL, CRITICAL, 0),
    EXPECT(INHIBIT_ANY_CRITICAL, CRITICAL, 0),
    /* What the library reads for itself and the policy has no use for: refused when critical like anything else. */
    EXPECT(SKI_CRITICAL, CRITICAL, 0),
    EXPECT(AKI_CRITICAL, CRITICAL, 0),
    EXPECT(NETSCAPE_CRITICAL, CRITICAL, 0),
    EXPECT(NETSCAPE_PLAIN, OK, 0),
    /* An identifier that only looks like one the policy processes; and "critical FALSE" written out. */
    EXPECT(LOOKALIKE_ARC, CRITICAL, 0),
    EXPECT(LOOKALIKE_LONGER, CRITICAL, 0),
    EXPECT(UNKNOWN_FALSE, OK, 0),
    EXPECT(SAN_CRITICAL, OK, 0),
    EXPECT(BC_CRITICAL, OK, 0),
    EXPECT(INTER_NAME_CONSTRAINTS, CRITICAL, 1),
    EXPECT(INTER_POLICIES, OK, 1),
    EXPECT(ANCHOR_UNKNOWN_CRITICAL, NO_TRUST, 0),
    /* The policy's row "Signature algorithm": another hash, another kind of key, another curve; at the leaf, above it, in the entry. */
    EXPECT(SHA384, UNSUPPORTED, 0),
    EXPECT(RSA_KEY, UNSUPPORTED, 0),
    EXPECT(P384_KEY, UNSUPPORTED, 0),
    EXPECT(X25519_KEY, UNSUPPORTED, 0),
    EXPECT(ED25519_KEY, UNSUPPORTED, 0),
    EXPECT(ECDH_KEY, UNSUPPORTED, 0),
    /* The same key written as a compressed point is the same key (RFC 5480 clause 2.2 lets an implementation read it). */
    EXPECT(COMPRESSED_KEY, OK, 0),
    EXPECT(LEAF_V4, UNSUPPORTED, 0),
    EXPECT(RSA_SIGNED, UNSUPPORTED, 0),
    EXPECT(P384_SIGNED, UNKNOWN_CA, 0),
    /* An entry the build cannot read (RSA) is no trust, judged before the leaf (review D3). */
    EXPECT(RSA_ANCHOR, NO_TRUST, 0),
    EXPECT(P384_ANCHOR, NO_TRUST, 0),
    EXPECT(RSA_ANCHOR_OTHER_LEAF, NO_TRUST, 0),
    EXPECT(INTER_P384, UNSUPPORTED, 1),
    EXPECT(INTER_SHA384, UNSUPPORTED, 1),
    /* RFC 5246 clause 7.4.2: "The certificate type MUST be X.509v3". */
    EXPECT(LEAF_V1, UNSUPPORTED, 0),
    /* The policy's row "Validity period" (RFC 5280 clause 6.1.3 (a)(2)): with the time, and without it. */
    EXPECT(EXPIRED, EXPIRED, 0),
    EXPECT(FUTURE, EXPIRED, 0),
    EXPECT(INTER_EXPIRED, EXPIRED, 1),
    EXPECT(ROOT_EXPIRED, OK, 0),
    EXPECT(NO_TIME_EXPIRED, OK, 0),
    EXPECT(NO_TIME_INTER_EXPIRED, OK, 1),
    /* RFC 5280 clause 6.1.4 (k) and (n): what stands above a leaf is a CA, and may sign certificates. */
    EXPECT(INTER_NO_BC, USAGE, 1),
    EXPECT(INTER_NOT_CA, USAGE, 1),
    EXPECT(INTER_NO_CERTSIGN, USAGE, 1),
    EXPECT(INTER_NO_KU, OK, 1),
    EXPECT(INTER_V1, USAGE, 1),
    /* The entry under URDOS_TLS_TRUST_CA is a CA's certificate (SGP.32 v1.3 clause 2.11.1.1.1). */
    EXPECT(ANCHOR_NOT_CA, NO_TRUST, 0),
    EXPECT(ANCHOR_NO_CERTSIGN, NO_TRUST, 0),
    EXPECT(ANCHOR_IS_LEAF, NO_TRUST, 0),
    /* RFC 5280 clause 6.1.4 (l) and (m): path lengths, kept and exceeded by one, the anchor's own among them. */
    EXPECT(PATH_THREE, OK, 3),
    EXPECT(PATH_THREE_ANCHOR_M1, OK, 2),
    EXPECT(PATH_LENGTH_EXCEEDED, USAGE, 2),
    EXPECT(PATH_LENGTH_ANCHOR, USAGE, 2),
    EXPECT(PATH_LENGTH_ONE_USED, OK, 2),
    EXPECT(PATH_LENGTH_ONE_EXCEEDED, USAGE, 3),
    EXPECT(PATH_LENGTH_ONE_ANCHOR, USAGE, 3),
    EXPECT(PATH_SELF_ISSUED, OK, 2),
    /* URDOS_TLS_PATH_MAX certificates of the message at the most. */
    EXPECT(PATH_TOO_LONG, UNKNOWN_CA, 3),
    EXPECT(MALFORMED_TRAILING, BAD, 0),
    EXPECT(MALFORMED_OVERCLAIM, BAD, 0),
    /*
     * Review D1. RFC 5280 clause 4.2: a recognized extension "MUST be processed if it is recognized", and clause 4.2 has
     * an application recognize name constraints, policy constraints and inhibit anyPolicy. The policy processes none of
     * the three: a CA certificate of the path that has one is refused, not critical as well, whether the constraint
     * would have let the leaf through or not; an entry that has one is no trust.
     */
    EXPECT(NC_PLAIN_OTHER, CRITICAL, 1),
    EXPECT(NC_PLAIN_PERMITS, CRITICAL, 1),
    EXPECT(NC_PLAIN_EXCLUDES, CRITICAL, 1),
    EXPECT(PC_PLAIN, CRITICAL, 1),
    EXPECT(INHIBIT_PLAIN, CRITICAL, 1),
    EXPECT(ANCHOR_NC_PLAIN, NO_TRUST, 0),
    EXPECT(ANCHOR_NC_CRITICAL, NO_TRUST, 0),
    EXPECT(ANCHOR_PC_PLAIN, NO_TRUST, 0),
    /*
     * Review D2. X.690 (02/2021) clause 10.2: DER has no constructed form of a restricted character string or an
     * OCTET STRING (clause 8.19.1: an OBJECT IDENTIFIER is primitive): a GeneralName of those five alternatives
     * written constructed is no DER, refused before the name is read; otherName and directoryName are constructed by
     * their type and pass.
     */
    EXPECT(SAN_CONSTRUCTED, BAD, 0),
    EXPECT(SAN_CONSTRUCTED_1, BAD, 0),
    EXPECT(SAN_CONSTRUCTED_2, BAD, 0),
    EXPECT(SAN_CONSTRUCTED_6, BAD, 0),
    EXPECT(SAN_CONSTRUCTED_7, BAD, 0),
    EXPECT(SAN_CONSTRUCTED_8, BAD, 0),
    EXPECT(SAN_CONSTRUCTED_TYPES, OK, 0),
    /*
     * SHA-384 is in the build for the suite TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 (SGP.32 v1.3
     * clause 2.6.3.2), so the library reads the entry, whose own signature is ecdsa-with-SHA384,
     * and the anchor's signature is not judged (RFC 5280 clause 6.1): the path is taken, as
     * OpenSSL takes it. A P-384 root sent along is still no trust: the policy's two curves only.
     */
    EXPECT(ANCHOR_UNDER_P384, OK, 0),
    EXPECT(ANCHOR_UNDER_P384_SENT, NO_TRUST, 0),
    /*
     * Key usage and extended key usage "enforced when present", against OpenSSL's sslserver purpose: the key has
     * to be allowed to sign (RFC 5246 clause 7.4.2, ECDHE_ECDSA), serverAuth named (anyExtendedKeyUsage is not).
     */
    EXPECT(KU_ABSENT, OK, 0),
    EXPECT(KU_BOTH, OK, 0),
    EXPECT(KU_AGREEMENT, USAGE, 0),
    EXPECT(KU_CERTSIGN, USAGE, 0),
    EXPECT(KU_NONREPUDIATION, USAGE, 0),
    EXPECT(EKU_ABSENT, OK, 0),
    EXPECT(EKU_SERVER, OK, 0),
    EXPECT(EKU_LAST, OK, 0),
    EXPECT(EKU_ANY, USAGE, 0),
    EXPECT(EKU_CLIENT, USAGE, 0),
    /*
     * The signature's encoding: ECDSA-Sig-Value (RFC 5480 Appendix A), its INTEGERs in DER (X.690 (02/2021) clause
     * 8.3.2: the fewest octets, so one signature has one encoding), as R || S for the verification (BSI TR-03111 v2.1
     * clause 5.2.1: octet strings of the order's length). An r that needs the pad of a zero octet, and one shorter than
     * the order, verify; a pad r does not need, r negative, a third INTEGER, none at all, r of 33 octets do not.
     */
    EXPECT(SIG_R_HIGH, OK, 0),
    EXPECT(SIG_R_SHORT, OK, 0),
    EXPECT(SIG_LEADING_ZERO, BAD, 0),
    EXPECT(SIG_NEGATIVE, BAD, 0),
    EXPECT(SIG_THIRD_INTEGER, BAD, 0),
    EXPECT(SIG_EMPTY, BAD, 0),
    EXPECT(SIG_LONG_R, BAD, 0),
    /* An entry that is a CA whose key usage lacks keyCertSign (RFC 5280 clause 6.1.4 (n)) can never accept: no trust. */
    EXPECT(ANCHOR_ROOT_NO_CERTSIGN, NO_TRUST, 0),
};

static void test_paths(void)
{
    unsigned id;
    unsigned own = 0;
    unsigned differs = 0;

    for (id = 0; id < TLSFX_CASES; id++) {
        const tlsfx_case *c = &TLSFX_CASE[id];
        urdos_tls_policy policy = policy_of_case(id);
        uint8_t depth = 0xEE;
        urdos_tls_verdict verdict;

        CHECK(EXPECTED[id].set == 1u);         /* every case of the generator has its expectation here */
        verdict = ask_case(id, &policy, &depth);
        if ((unsigned)verdict != EXPECTED[id].verdict || depth != EXPECTED[id].depth) {
            URDOS_TEST_FAIL("FAILED %s:%d: path case %s: verdict %u at depth %u, expected %u at %u\n", __FILE__, __LINE__, c->name,
                            (unsigned)verdict, depth, EXPECTED[id].verdict, EXPECTED[id].depth);
        }
        urdos_test_checks++;
        if (c->own == 0) {
            /* OpenSSL's second opinion on the path, where no rule of the policy's own is in the case. */
            CHECK(c->openssl == 0 || c->openssl == 1);
            if ((verdict == OK) != (c->openssl == 1)) {
                URDOS_TEST_FAIL("FAILED %s:%d: path case %s: verdict %u, OpenSSL says %d\n", __FILE__, __LINE__, c->name, (unsigned)verdict, c->openssl);
            }
            urdos_test_checks++;
            held_to_openssl++;
        } else {
            own++;
            if (c->openssl >= 0 && (verdict == OK) != (c->openssl == 1)) {
                differs++;
            }
        }
        /* The identity mode changes no path: the leaves of these cases pass all three with an entry whose eimId is the host. */
        if (verdict != NAME) {
            set_eim_id(&policy, TLSFX_HOST);
            policy.identity = URDOS_TLS_IDENTITY_STRICT;
            CHECK_EQ_U(ask_case(id, &policy, NULL), verdict);
            policy.identity = URDOS_TLS_IDENTITY_CN;
            CHECK_EQ_U(ask_case(id, &policy, NULL), verdict);
        }
    }
    printf("tls policy: %u path cases, %u held to OpenSSL's verdict on the path, %u with a rule of the policy's own (%u of them answered otherwise than by OpenSSL)\n",
           (unsigned)TLSFX_CASES, (unsigned)TLSFX_CASES - own, own, differs);
    /*
     * The counts are part of what is tested: a case that the generator moves to "own" leaves OpenSSL's
     * column, and this says so. With -x509_strict, OpenSSL differs from itself in two cases, one of them held
     * to it: a CA of the path without a key usage extension, which the policy enforces "when present" only.
     */
    CHECK_EQ_U(own, TLSFX_OWN_EXPECTED);
    CHECK_EQ_U(differs, TLSFX_DIFFERS_EXPECTED);
    for (id = 0; id < TLSFX_CASES; id++) {
        const tlsfx_case *c = &TLSFX_CASE[id];

        if (c->openssl_strict != c->openssl) {
            CHECK(id == TLSFX_CASE_INTER_NO_KU || id == TLSFX_CASE_ANCHOR_NOT_CA);
            CHECK(c->openssl == 1 && c->openssl_strict == 0);
        }
    }
}

/*
 * ---- RFC 5280 clauses 6.1.3 to 6.1.5: every step has a case that reaches it, or is in the list of what is not built ----
 * A step that is not built has the case that shows what stands in its place, where there is one.
 */
static void test_path_steps(void)
{
    enum { BUILT, LEFT_OUT };
    static const struct {
        const char *step;
        int state;
        int id;      /* a path case, or -1 */
        uint8_t verdict;
    } steps[] = {
        { "6.1.3 (a)(1) signature", BUILT, TLSFX_CASE_INTER_BAD_SIGNATURE, BAD },
        { "6.1.3 (a)(2) validity", BUILT, TLSFX_CASE_INTER_EXPIRED, EXPIRED },
        { "6.1.3 (a)(3) revocation: not checked", LEFT_OUT, -1, 0 },
        { "6.1.3 (a)(4) issuer name", BUILT, TLSFX_CASE_OTHER_ROOT, UNKNOWN_CA },
        { "6.1.3 (b) permitted subtrees: a critical name constraints extension is refused", LEFT_OUT, TLSFX_CASE_INTER_NAME_CONSTRAINTS, CRITICAL },
        { "6.1.3 (c) excluded subtrees: as (b)", LEFT_OUT, TLSFX_CASE_NAME_CONSTRAINTS_CRITICAL, CRITICAL },
        { "6.1.3 (d) certificate policies: no policy is asked for, any is taken", LEFT_OUT, TLSFX_CASE_INTER_POLICIES, OK },
        { "6.1.3 (e) no certificate policies: as (d)", LEFT_OUT, TLSFX_CASE_LEAF_INTER, OK },
        { "6.1.3 (f) explicit policy: none is required", LEFT_OUT, TLSFX_CASE_POLICIES_CRITICAL, OK },
        { "6.1.4 (a) policy mappings: not processed, refused when critical as any unknown extension", LEFT_OUT, -1, 0 },
        { "6.1.4 (b) policy mappings: as (a)", LEFT_OUT, -1, 0 },
        { "6.1.4 (c) working issuer name", BUILT, TLSFX_CASE_LEAF_INTER_MISSING, UNKNOWN_CA },
        { "6.1.4 (d) working public key", BUILT, TLSFX_CASE_LEAF_INTER, OK },
        { "6.1.4 (e) working public key parameters: a named curve in every key", BUILT, TLSFX_CASE_P256_UNDER_BP, OK },
        { "6.1.4 (f) working public key algorithm", BUILT, TLSFX_CASE_INTER_P384, UNSUPPORTED },
        { "6.1.4 (g) name constraints: as 6.1.3 (b)", LEFT_OUT, TLSFX_CASE_INTER_NAME_CONSTRAINTS, CRITICAL },
        { "6.1.4 (h) policy counters: nothing to count without a policy asked for", LEFT_OUT, -1, 0 },
        { "6.1.4 (i) policy constraints: a critical one is refused", LEFT_OUT, TLSFX_CASE_POLICY_CONSTRAINTS_CRITICAL, CRITICAL },
        { "6.1.4 (j) inhibit anyPolicy: a critical one is refused", LEFT_OUT, TLSFX_CASE_INHIBIT_ANY_CRITICAL, CRITICAL },
        { "6.1.4 (k) cA", BUILT, TLSFX_CASE_INTER_NOT_CA, USAGE },
        { "6.1.4 (l) max_path_length", BUILT, TLSFX_CASE_PATH_LENGTH_ONE_EXCEEDED, USAGE },
        { "6.1.4 (m) pathLenConstraint", BUILT, TLSFX_CASE_PATH_LENGTH_EXCEEDED, USAGE },
        { "6.1.4 (n) keyCertSign", BUILT, TLSFX_CASE_INTER_NO_CERTSIGN, USAGE },
        { "6.1.4 (o) other critical extensions", BUILT, TLSFX_CASE_INTER_NAME_CONSTRAINTS, CRITICAL },
        { "6.1.5 (a) explicit_policy: as 6.1.4 (h)", LEFT_OUT, -1, 0 },
        { "6.1.5 (b) policy constraints: as 6.1.4 (i)", LEFT_OUT, TLSFX_CASE_POLICY_CONSTRAINTS_CRITICAL, CRITICAL },
        { "6.1.5 (c) working public key: the leaf's, which the handshake uses", BUILT, TLSFX_CASE_LEAF_ROOT, OK },
        { "6.1.5 (d) working public key parameters", BUILT, TLSFX_CASE_BP_UNDER_P256, OK },
        { "6.1.5 (e) working public key algorithm", BUILT, TLSFX_CASE_ECDH_KEY, UNSUPPORTED },
        { "6.1.5 (f) other critical extensions", BUILT, TLSFX_CASE_UNKNOWN_CRITICAL, CRITICAL },
        { "6.1.5 (g) valid policy tree: as 6.1.3 (d)", LEFT_OUT, TLSFX_CASE_ANY_POLICY_CRITICAL, OK },
    };
    unsigned i;
    unsigned built = 0;

    /* 6.1.3 has (a) with four parts and (b) to (f): nine; 6.1.4 (a) to (o): fifteen; 6.1.5 (a) to (g): seven. */
    CHECK_EQ_U(sizeof(steps) / sizeof(steps[0]), 9u + 15u + 7u);
    for (i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        built += steps[i].state == BUILT;
        CHECK(steps[i].state == LEFT_OUT || steps[i].id >= 0);    /* a step that is built has a case */
        if (steps[i].id >= 0) {
            CHECK_EQ_U(EXPECTED[steps[i].id].verdict, steps[i].verdict);
        }
    }
    CHECK_EQ_U(built, 16);
}

/* ---- the three identity modes, a table of leaf shape by mode ---- */
#define Y 1
#define N 0
typedef struct {
    int row;
    /* rfc2818, strict, r1 with an entry whose eimId is an OID; then with one whose eimId is the host (an FQDN) */
    uint8_t oid[3];
    uint8_t fqdn[3];
} identity_row;

static const identity_row IDENTITY[TLSFX_SHAPES] = {
    /* CN the eimId: the leaf SGP.32 v1.3 clause 2.6.4.4 describes. The FQDN-typed entry sees an OID in the CN: R1 refuses it. */
    { TLSFX_SHAPE_ID_SAN_HOST_ROW,       { Y, Y, Y }, { Y, N, N } },
    { TLSFX_SHAPE_ID_NO_SAN_ROW,         { N, N, Y }, { N, N, N } },
    { TLSFX_SHAPE_ID_SAN_OTHER_ROW,      { N, N, Y }, { N, N, N } },
    /* CN the host: the SGP.26 shape. strict refuses it on an OID-typed entry, which R1 accepts. */
    { TLSFX_SHAPE_HOST_SAN_HOST_ROW,     { Y, N, Y }, { Y, Y, Y } },
    { TLSFX_SHAPE_HOST_NO_SAN_ROW,       { Y, N, Y }, { Y, Y, Y } },
    /* r1 takes the CN while a dNSName that says otherwise is present; RFC 2818 does not. */
    { TLSFX_SHAPE_HOST_SAN_OTHER_ROW,    { N, N, Y }, { N, N, Y } },
    /* A SAN without a dNSName is no dNSName: the CN is the identity. */
    { TLSFX_SHAPE_HOST_SAN_OID_ROW,      { Y, N, Y }, { Y, Y, Y } },
    /* CN a product name: rfc2818 takes it as long as the SAN names the host; R1 and strict refuse it. */
    { TLSFX_SHAPE_PRODUCT_SAN_HOST_ROW,  { Y, N, N }, { Y, N, N } },
    { TLSFX_SHAPE_PRODUCT_NO_SAN_ROW,    { N, N, N }, { N, N, N } },
    { TLSFX_SHAPE_PRODUCT_SAN_TWO_ROW,   { Y, N, N }, { Y, N, N } },
    { TLSFX_SHAPE_OTHER_NO_SAN_ROW,      { N, N, N }, { N, N, N } },
    { TLSFX_SHAPE_NONE_SAN_HOST_ROW,     { Y, N, N }, { Y, N, N } },
    /* A wildcard that matches the host: in the CN (R1 accepts it), in the SAN. A wildcard is never "the eimId". */
    { TLSFX_SHAPE_WILD_NO_SAN_ROW,       { Y, N, Y }, { Y, N, Y } },
    { TLSFX_SHAPE_PRODUCT_SAN_WILD_ROW,  { Y, N, N }, { Y, N, N } },
    /* A host name matches without regard to case; an identifier is its octets. */
    { TLSFX_SHAPE_UPPER_ROW,             { Y, N, Y }, { Y, N, Y } },
    /* "the (most specific) Common Name": the last one. */
    { TLSFX_SHAPE_TWO_CN_HOST_LAST_ROW,  { Y, N, Y }, { Y, Y, Y } },
    { TLSFX_SHAPE_TWO_CN_HOST_FIRST_ROW, { N, N, N }, { N, N, N } },
    /* A name with a NUL in it is no name of a host. */
    { TLSFX_SHAPE_CN_NUL_ROW,            { N, N, N }, { N, N, N } },
    { TLSFX_SHAPE_SAN_NUL_ROW,           { N, N, N }, { N, N, N } },
    /*
     * The string types of a CN: PrintableString, IA5String (UTF8String is every other row). Another type is not read:
     * a BMPString, whose octets are not the host's anyway, and a TeletexString, whose octets are.
     */
    { TLSFX_SHAPE_CN_PRINTABLE_ROW,      { Y, N, Y }, { Y, Y, Y } },
    { TLSFX_SHAPE_CN_IA5_ROW,            { Y, N, Y }, { Y, Y, Y } },
    { TLSFX_SHAPE_CN_BMP_ROW,            { N, N, N }, { N, N, N } },
    { TLSFX_SHAPE_CN_TELETEX_ROW,        { N, N, N }, { N, N, N } },
    /* The last CN is of a type that is not read: the certificate has no CN, the readable one before it does not stand in. */
    { TLSFX_SHAPE_TWO_CN_BMP_LAST_ROW,   { N, N, N }, { N, N, N } },
};

static void test_identity_table(void)
{
    static const uint8_t modes[3] = { URDOS_TLS_IDENTITY_RFC2818, URDOS_TLS_IDENTITY_STRICT, URDOS_TLS_IDENTITY_CN };
    unsigned seen = 0;
    unsigned second = 0;
    unsigned i, m;

    for (i = 0; i < TLSFX_SHAPES; i++) {
        const tlsfx_shape *shape = &TLSFX_SHAPE[IDENTITY[i].row];
        urdos_tls_policy policy = under_ca(TLSFX_ROOT, sizeof(TLSFX_ROOT));

        CHECK_EQ_U(IDENTITY[i].row, i);        /* every shape of the generator has its row here, in its order */
        seen++;
        for (m = 0; m < 3u; m++) {
            urdos_tls_verdict verdict;

            policy.identity = modes[m];
            set_eim_id(&policy, TLSFX_EIM_ID);
            verdict = ask_one(&policy, shape->der, shape->len);
            if (verdict != (IDENTITY[i].oid[m] ? OK : NAME)) {
                URDOS_TEST_FAIL("FAILED %s:%d: %s, mode %u, OID entry: verdict %u\n", __FILE__, __LINE__, shape->name, m, (unsigned)verdict);
            }
            urdos_test_checks++;
            set_eim_id(&policy, TLSFX_HOST);
            verdict = ask_one(&policy, shape->der, shape->len);
            if (verdict != (IDENTITY[i].fqdn[m] ? OK : NAME)) {
                URDOS_TEST_FAIL("FAILED %s:%d: %s, mode %u, FQDN entry: verdict %u\n", __FILE__, __LINE__, shape->name, m, (unsigned)verdict);
            }
            urdos_test_checks++;
        }
        /* rfc2818 does not read the eimId. */
        CHECK_EQ_U(IDENTITY[i].oid[0], IDENTITY[i].fqdn[0]);
        /* strict is rfc2818 and more: it never accepts what rfc2818 refuses. */
        CHECK(IDENTITY[i].oid[1] <= IDENTITY[i].oid[0] && IDENTITY[i].fqdn[1] <= IDENTITY[i].fqdn[0]);
        /* OpenSSL's reading of the same leaf against the same host, where its rules are those of RFC 2818 clause 3.1. */
        if (shape->ask != 0) {
            CHECK_EQ_U(IDENTITY[i].oid[0], shape->openssl);
            second++;
        }
    }
    CHECK_EQ_U(seen, TLSFX_SHAPES);
    /*
     * Held to OpenSSL: every shape but the five whose CN rule is the policy's own
     * (the last CN, of three string types; OpenSSL reads every CN of every type).
     */
    CHECK_EQ_U(second, TLSFX_SHAPES - 5u);
    printf("tls policy: %u leaf shapes by 3 identity modes by 2 kinds of eimId, the rfc2818 column of %u held to OpenSSL's -verify_hostname\n",
           (unsigned)TLSFX_SHAPES, second);
}

static const tlsfx_shape *shape(int row)
{
    return &TLSFX_SHAPE[row];
}

static urdos_tls_verdict ask_shape(int row, urdos_tls_identity mode, const char *eim_id)
{
    urdos_tls_policy policy = under_ca(TLSFX_ROOT, sizeof(TLSFX_ROOT));

    policy.identity = (uint8_t)mode;
    set_eim_id(&policy, eim_id);
    return ask_one(&policy, shape(row)->der, shape(row)->len);
}

/* First bullet: "rfc2818" is the default, and the SGP.26 test eIM TLS certificate passes it. */
static void test_identity_bullet_rfc2818_is_the_default(void)
{
    urdos_tls_policy policy;
    unsigned curve;

    memset(&policy, 0, sizeof(policy));
    CHECK_EQ_U(policy.identity, URDOS_TLS_IDENTITY_RFC2818);
    CHECK_EQ_U(URDOS_TLS_IDENTITY_RFC2818, 0);
    for (curve = 0; curve < 2u; curve++) {
        policy = under_ca(curve ? TLSFX_SGP26_CI_BRP : TLSFX_SGP26_CI_NIST, curve ? sizeof(TLSFX_SGP26_CI_BRP) : sizeof(TLSFX_SGP26_CI_NIST));
        set_host(&policy, SGP26_HOST);
        set_eim_id(&policy, SGP26_EIM_OID);
        CHECK_EQ_U(ask_one(&policy, curve ? TLSFX_SGP26_LEAF_BRP : TLSFX_SGP26_LEAF_NIST,
                           curve ? sizeof(TLSFX_SGP26_LEAF_BRP) : sizeof(TLSFX_SGP26_LEAF_NIST)), OK);
    }
}

/*
 * Second bullet: "strict" refuses a product-name CN as R1 does, and refuses what R1 accepts:
 * a CN that is the host name on an OID-typed entry, the shape of the SGP.26 test certificate.
 */
static void test_identity_bullet_strict(void)
{
    urdos_tls_policy policy = under_ca(TLSFX_SGP26_CI_NIST, sizeof(TLSFX_SGP26_CI_NIST));

    CHECK_EQ_U(ask_shape(TLSFX_SHAPE_PRODUCT_SAN_HOST_ROW, URDOS_TLS_IDENTITY_STRICT, TLSFX_EIM_ID), NAME);
    CHECK_EQ_U(ask_shape(TLSFX_SHAPE_PRODUCT_SAN_HOST_ROW, URDOS_TLS_IDENTITY_CN, TLSFX_EIM_ID), NAME);
    CHECK_EQ_U(ask_shape(TLSFX_SHAPE_HOST_SAN_HOST_ROW, URDOS_TLS_IDENTITY_STRICT, TLSFX_EIM_ID), NAME);
    CHECK_EQ_U(ask_shape(TLSFX_SHAPE_HOST_SAN_HOST_ROW, URDOS_TLS_IDENTITY_CN, TLSFX_EIM_ID), OK);
    /* What strict asks for: SGP.32 v1.3 clause 2.6.4.4, "CN=<eIMiD>", beside the dNSName. */
    CHECK_EQ_U(ask_shape(TLSFX_SHAPE_ID_SAN_HOST_ROW, URDOS_TLS_IDENTITY_STRICT, TLSFX_EIM_ID), OK);
    /* The SGP.26 leaf itself: its CN is the host, the entry's eimId the OID of its SAN. */
    set_host(&policy, SGP26_HOST);
    set_eim_id(&policy, SGP26_EIM_OID);
    policy.identity = URDOS_TLS_IDENTITY_STRICT;
    CHECK_EQ_U(ask_one(&policy, TLSFX_SGP26_LEAF_NIST, sizeof(TLSFX_SGP26_LEAF_NIST)), NAME);
    policy.identity = URDOS_TLS_IDENTITY_CN;
    CHECK_EQ_U(ask_one(&policy, TLSFX_SGP26_LEAF_NIST, sizeof(TLSFX_SGP26_LEAF_NIST)), OK);
    /* With an FQDN-typed entry the same leaf is what strict asks for. */
    set_eim_id(&policy, SGP26_HOST);
    policy.identity = URDOS_TLS_IDENTITY_STRICT;
    CHECK_EQ_U(ask_one(&policy, TLSFX_SGP26_LEAF_NIST, sizeof(TLSFX_SGP26_LEAF_NIST)), OK);
}

/* Third bullet: "rfc2818" in turn accepts the product-name leaf R1 refuses, as long as its SAN names the host. */
static void test_identity_bullet_rfc2818_takes_a_product_name(void)
{
    CHECK_EQ_U(ask_shape(TLSFX_SHAPE_PRODUCT_SAN_HOST_ROW, URDOS_TLS_IDENTITY_RFC2818, TLSFX_EIM_ID), OK);
    CHECK_EQ_U(ask_shape(TLSFX_SHAPE_PRODUCT_SAN_HOST_ROW, URDOS_TLS_IDENTITY_CN, TLSFX_EIM_ID), NAME);
    CHECK_EQ_U(ask_shape(TLSFX_SHAPE_PRODUCT_NO_SAN_ROW, URDOS_TLS_IDENTITY_RFC2818, TLSFX_EIM_ID), NAME);
    CHECK_EQ_U(ask_shape(TLSFX_SHAPE_PRODUCT_SAN_TWO_ROW, URDOS_TLS_IDENTITY_RFC2818, TLSFX_EIM_ID), OK);
}

/* Fourth bullet: "cn" departs from RFC 2818 where it takes a CN while a dNSName is present. */
static void test_identity_bullet_r1_takes_the_cn(void)
{
    CHECK_EQ_U(ask_shape(TLSFX_SHAPE_HOST_SAN_OTHER_ROW, URDOS_TLS_IDENTITY_CN, TLSFX_EIM_ID), OK);
    CHECK_EQ_U(ask_shape(TLSFX_SHAPE_HOST_SAN_OTHER_ROW, URDOS_TLS_IDENTITY_RFC2818, TLSFX_EIM_ID), NAME);
    CHECK_EQ_U(ask_shape(TLSFX_SHAPE_ID_SAN_OTHER_ROW, URDOS_TLS_IDENTITY_CN, TLSFX_EIM_ID), OK);
    CHECK_EQ_U(ask_shape(TLSFX_SHAPE_ID_SAN_OTHER_ROW, URDOS_TLS_IDENTITY_RFC2818, TLSFX_EIM_ID), NAME);
}

/*
 * Fifth bullet: with a pinned key or certificate the leaf is identified
 * by the pin; the name check is then optional and off by default.
 */
static void test_identity_bullet_pin(void)
{
    static const struct {
        urdos_tls_trust trust;
        const uint8_t *anchor;
        size_t anchor_len;
    } pins[2] = { { URDOS_TLS_TRUST_PUBLIC_KEY, TLSFX_LEAF_SPKI, sizeof(TLSFX_LEAF_SPKI) },
                  { URDOS_TLS_TRUST_CERTIFICATE, TLSFX_LEAF, sizeof(TLSFX_LEAF) } };
    unsigned i, mode;

    for (i = 0; i < 2u; i++) {
        urdos_tls_policy policy = pinned(pins[i].trust, pins[i].anchor, pins[i].anchor_len);

        CHECK(!policy.name_with_pin);          /* off by default: an entry that says nothing has it off */
        /* Off: no name is compared, whatever the mode and whatever names the entry has, or has not. */
        for (mode = 0; mode < 3u; mode++) {
            policy.identity = (uint8_t)mode;
            set_host(&policy, TLSFX_OTHER_HOST);
            set_eim_id(&policy, "2.999.99");
            CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), OK);
            set_host(&policy, NULL);
            set_eim_id(&policy, NULL);
            CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), OK);
        }
        /* On: the mode's rule, as under a CA. The plain leaf has the host in CN and SAN. */
        policy.name_with_pin = true;
        set_host(&policy, TLSFX_HOST);
        set_eim_id(&policy, TLSFX_EIM_ID);
        policy.identity = URDOS_TLS_IDENTITY_RFC2818;
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), OK);
        policy.identity = URDOS_TLS_IDENTITY_STRICT;
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NAME);
        policy.identity = URDOS_TLS_IDENTITY_CN;
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), OK);
        set_host(&policy, TLSFX_OTHER_HOST);
        policy.identity = URDOS_TLS_IDENTITY_RFC2818;
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NAME);
        policy.identity = URDOS_TLS_IDENTITY_CN;
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NAME);
    }
}

/* What R1 was measured to do, row by row, in the mode that reproduces it. */
static void test_identity_annex_b(void)
{
    static const struct {
        const char *entry;   /* the eimId: an OID, or the host for an FQDN-typed entry */
        int row;
        uint8_t accepted;
    } rows[] = {
        { TLSFX_EIM_ID, TLSFX_SHAPE_ID_SAN_HOST_ROW, Y },      /* OID | the stored eimId | accepted */
        { TLSFX_EIM_ID, TLSFX_SHAPE_HOST_SAN_HOST_ROW, Y },    /* OID | the host name | accepted */
        { TLSFX_EIM_ID, TLSFX_SHAPE_WILD_NO_SAN_ROW, Y },      /* OID | a wildcard that matches the host | accepted */
        { TLSFX_EIM_ID, TLSFX_SHAPE_PRODUCT_SAN_HOST_ROW, N }, /* OID | a product name; SAN holds the host | fatal bad_certificate */
        { TLSFX_HOST, TLSFX_SHAPE_HOST_SAN_HOST_ROW, Y },      /* FQDN | the host name | accepted */
        { TLSFX_HOST, TLSFX_SHAPE_ID_SAN_HOST_ROW, N },        /* FQDN | an OID | fatal bad_certificate */
    };
    urdos_tls_policy policy = under_ca(TLSFX_ROOT, sizeof(TLSFX_ROOT));
    uint8_t depth;
    unsigned i;

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        urdos_tls_verdict verdict = ask_shape(rows[i].row, URDOS_TLS_IDENTITY_CN, rows[i].entry);

        CHECK_EQ_U(verdict, rows[i].accepted ? OK : NAME);
        CHECK_EQ_U(urdos_tls_policy_alert(verdict), rows[i].accepted ? 0u : URDOS_TLS_ALERT_BAD_CERTIFICATE);
        /* "SAN contents did not change any result": the same CN without a SAN, or with another host in it. */
        if (rows[i].row == TLSFX_SHAPE_ID_SAN_HOST_ROW) {
            CHECK_EQ_U(ask_shape(TLSFX_SHAPE_ID_NO_SAN_ROW, URDOS_TLS_IDENTITY_CN, rows[i].entry), verdict);
            CHECK_EQ_U(ask_shape(TLSFX_SHAPE_ID_SAN_OTHER_ROW, URDOS_TLS_IDENTITY_CN, rows[i].entry), verdict);
        }
        if (rows[i].row == TLSFX_SHAPE_HOST_SAN_HOST_ROW) {
            CHECK_EQ_U(ask_shape(TLSFX_SHAPE_HOST_NO_SAN_ROW, URDOS_TLS_IDENTITY_CN, rows[i].entry), verdict);
            CHECK_EQ_U(ask_shape(TLSFX_SHAPE_HOST_SAN_OTHER_ROW, URDOS_TLS_IDENTITY_CN, rows[i].entry), verdict);
        }
    }
    /* "Leaf alone or leaf with the root: both accepted." */
    policy.identity = URDOS_TLS_IDENTITY_CN;
    CHECK_EQ_U(ask_case(TLSFX_CASE_LEAF_ROOT, &policy, &depth), OK);
    CHECK_EQ_U(ask_case(TLSFX_CASE_LEAF_ROOT_SENT, &policy, &depth), OK);
}

/* The names of the entry itself: none, empty, one character, too long. */
static void test_identity_entry_names(void)
{
    static char long_name[URDOS_TLS_HOST_MAX + 46u];
    urdos_tls_policy policy = under_ca(TLSFX_ROOT, sizeof(TLSFX_ROOT));
    unsigned mode;

    memset(long_name, 'a', sizeof(long_name) - 1u);
    long_name[sizeof(long_name) - 1u] = '\0';
    for (mode = 0; mode < 3u; mode++) {
        policy.identity = (uint8_t)mode;
        set_eim_id(&policy, TLSFX_HOST);
        /* No host, in every mode: nothing was connected to, and r1's "CN equals the eimId" does not stand in for it. */
        set_host(&policy, NULL);
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NAME);
        set_host(&policy, "");
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NAME);
        /* Another host: r1 has the CN equal the eimId and asks no more; with another eimId it has nothing left. */
        set_host(&policy, "e");
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), mode == URDOS_TLS_IDENTITY_CN ? OK : NAME);
        set_eim_id(&policy, TLSFX_EIM_ID);
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NAME);
        set_eim_id(&policy, TLSFX_HOST);
        set_host(&policy, long_name);
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NAME);
        set_host(&policy, TLSFX_HOST);
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), OK);
    }
    /* No eimId: strict has nothing the CN could equal; rfc2818 does not read it; r1 is left with the host. */
    set_eim_id(&policy, NULL);
    policy.identity = URDOS_TLS_IDENTITY_STRICT;
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NAME);
    policy.identity = URDOS_TLS_IDENTITY_RFC2818;
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), OK);
    policy.identity = URDOS_TLS_IDENTITY_CN;
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), OK);
    CHECK_EQ_U(ask_one(&policy, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->der, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->len), NAME);
    /* An empty eimId equals no CN, one that is one character short or long does not, one longer than an eimId may be is none. */
    policy.identity = URDOS_TLS_IDENTITY_CN;
    set_eim_id(&policy, TLSFX_EIM_ID);
    CHECK_EQ_U(ask_one(&policy, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->der, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->len), OK);
    set_eim_id(&policy, "");
    CHECK_EQ_U(ask_one(&policy, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->der, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->len), NAME);
    set_eim_id(&policy, "2.999.1");
    CHECK_EQ_U(ask_one(&policy, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->der, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->len), NAME);
    set_eim_id(&policy, "2.999.100");
    CHECK_EQ_U(ask_one(&policy, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->der, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->len), NAME);
    set_eim_id(&policy, "2.999.11");
    CHECK_EQ_U(ask_one(&policy, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->der, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->len), NAME);
    set_eim_id(&policy, long_name);
    CHECK_EQ_U(ask_one(&policy, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->der, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->len), NAME);
    /*
     * The longest eimId, 128 octets (SGP.32 v1.3 clause 4.3), is one; a longer one is none, also not for a CN that
     * is as long as it or has its first 128 octets.
     */
    memset(long_name, 'a', sizeof(long_name) - 1u);
    long_name[URDOS_TLS_EIM_ID_MAX] = '\0';
    set_eim_id(&policy, long_name);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_CN_128, sizeof(TLSFX_LEAF_CN_128)), OK);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_CN_129, sizeof(TLSFX_LEAF_CN_129)), NAME);
    long_name[URDOS_TLS_EIM_ID_MAX] = 'a';
    set_eim_id(&policy, long_name);
    long_name[URDOS_TLS_EIM_ID_MAX + 1u] = '\0';
    set_eim_id(&policy, long_name);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_CN_128, sizeof(TLSFX_LEAF_CN_128)), NAME);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_CN_129, sizeof(TLSFX_LEAF_CN_129)), NAME);
    long_name[URDOS_TLS_EIM_ID_MAX + 1u] = 'a';
    set_eim_id(&policy, long_name);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_CN_128, sizeof(TLSFX_LEAF_CN_128)), NAME);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_CN_129, sizeof(TLSFX_LEAF_CN_129)), NAME);
    /* The longest host, 255 characters, against a dNSName of that length; one character more is no host. */
    {
        static char host[URDOS_TLS_HOST_MAX + 2u];
        unsigned i;

        for (i = 0; i < URDOS_TLS_HOST_MAX + 1u; i++) {
            host[i] = (i % 64u == 63u) ? '.' : 'a';
        }
        host[URDOS_TLS_HOST_MAX] = '\0';
        policy.identity = URDOS_TLS_IDENTITY_RFC2818;
        set_eim_id(&policy, TLSFX_EIM_ID);
        set_host(&policy, host);
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_SAN_255, sizeof(TLSFX_LEAF_SAN_255)), OK);
        host[URDOS_TLS_HOST_MAX - 1u] = 'b';
        set_host(&policy, host);
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_SAN_255, sizeof(TLSFX_LEAF_SAN_255)), NAME);
        host[URDOS_TLS_HOST_MAX - 1u] = 'a';
        set_host(&policy, host);
        host[URDOS_TLS_HOST_MAX] = 'a';
        set_host(&policy, host);
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_SAN_255, sizeof(TLSFX_LEAF_SAN_255)), NAME);
    }
    /*
     * The names are octets with lengths (eimId and eimFqdn are UTF8Strings of the entry): a NUL inside one ends nothing
     * and matches nothing, a length that stops short of the name compares the part it covers.
     */
    {
        static const uint8_t host_with_nul[] = { 'e', 'i', 'm', 0x00, '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't' };
        static const uint8_t id_with_nul[] = { '2', '.', '9', '9', '9', '.', '1', '0', 0x00 };

        policy.identity = URDOS_TLS_IDENTITY_RFC2818;
        set_eim_id(&policy, TLSFX_EIM_ID);
        set_host(&policy, TLSFX_HOST);
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), OK);
        policy.host = host_with_nul;
        policy.host_len = sizeof(host_with_nul);
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NAME);
        policy.host_len = 3u;
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NAME);
        /* A host that is the octets of a dNSName with a NUL in it, NUL and all: no name of a host, so no match. */
        {
            static const char with_nul[] = TLSFX_HOST "\0.example.test";

            policy.host = (const uint8_t *)with_nul;
            policy.host_len = sizeof(with_nul) - 1u;
            CHECK_EQ_U(ask_one(&policy, shape(TLSFX_SHAPE_SAN_NUL_ROW)->der, shape(TLSFX_SHAPE_SAN_NUL_ROW)->len), NAME);
        }
        set_host(&policy, TLSFX_HOST);
        policy.host_len = strlen(TLSFX_HOST) - 1u;
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NAME);
        set_host(&policy, TLSFX_HOST);
        policy.identity = URDOS_TLS_IDENTITY_CN;
        CHECK_EQ_U(ask_one(&policy, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->der, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->len), OK);
        policy.eim_id = id_with_nul;
        policy.eim_id_len = sizeof(id_with_nul);
        CHECK_EQ_U(ask_one(&policy, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->der, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->len), NAME);
        policy.eim_id_len = sizeof(id_with_nul) - 1u;
        CHECK_EQ_U(ask_one(&policy, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->der, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->len), OK);
        policy.eim_id = NULL;
        CHECK_EQ_U(ask_one(&policy, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->der, shape(TLSFX_SHAPE_ID_NO_SAN_ROW)->len), NAME);
        /* An eimId with a NUL in it that is the CN's octets, NUL and all: r1 does not take it for the CN. */
        {
            static const char cn_with_nul[] = TLSFX_HOST "\0.example.test";

            policy.eim_id = (const uint8_t *)cn_with_nul;
            policy.eim_id_len = sizeof(cn_with_nul) - 1u;
            CHECK_EQ_U(ask_one(&policy, shape(TLSFX_SHAPE_CN_NUL_ROW)->der, shape(TLSFX_SHAPE_CN_NUL_ROW)->len), NAME);
        }
    }
}

/* RFC 2818 clause 3.1 on wildcards: its four examples, and each thing it leaves open with the decision taken. */
static void test_identity_wildcards(void)
{
    unsigned i;
    unsigned second = 0;
    unsigned examples = 0;

    for (i = 0; i < sizeof(TLSFX_WILDCARD) / sizeof(TLSFX_WILDCARD[0]); i++) {
        const tlsfx_wildcard *row = &TLSFX_WILDCARD[i];
        urdos_tls_policy policy = under_ca(TLSFX_ROOT, sizeof(TLSFX_ROOT));
        urdos_tls_verdict verdict;

        set_host(&policy, row->host);
        verdict = ask_one(&policy, row->der, row->len);
        if (verdict != (row->matches ? OK : NAME)) {
            URDOS_TEST_FAIL("FAILED %s:%d: %s against %s (%s): verdict %u\n", __FILE__, __LINE__, row->pattern, row->host, row->why, (unsigned)verdict);
        }
        urdos_test_checks++;
        if (row->ask != 0) {
            CHECK_EQ_U(row->matches, row->openssl);
            second++;
        }
        examples += strncmp(row->why, "RFC 2818: ", 10u) == 0 && row->ask != 0;
    }
    CHECK_EQ_U(examples, 4);                   /* "*.a.com matches foo.a.com but not bar.foo.a.com. f*.com matches foo.com but not bar.com." */
    /*
     * A whole-label wildcard stands for one character at least: a "host" that is the rest of the name with its dot is
     * not matched (OpenSSL is not asked: no host begins with a dot).
     */
    {
        urdos_tls_policy policy = under_ca(TLSFX_ROOT, sizeof(TLSFX_ROOT));

        set_host(&policy, ".a.example.test");
        CHECK_EQ_U(ask_one(&policy, TLSFX_WILDCARD[0].der, TLSFX_WILDCARD[0].len), NAME);
        set_host(&policy, "foo.a.example.test");
        CHECK_EQ_U(ask_one(&policy, TLSFX_WILDCARD[0].der, TLSFX_WILDCARD[0].len), OK);
    }
    /* Every row OpenSSL can be asked about is asked (review G6, N10): all but the four that hold a rule of the policy's own. */
    CHECK_EQ_U(second, (unsigned)(sizeof(TLSFX_WILDCARD) / sizeof(TLSFX_WILDCARD[0])) - 4u);
    printf("tls policy: %u rows of names with and without a wildcard, %u held to OpenSSL's -verify_hostname\n",
           (unsigned)(sizeof(TLSFX_WILDCARD) / sizeof(TLSFX_WILDCARD[0])), second);
}

/* ---- "Key usage, extended key usage": enforced when present ---- */
static void test_other_usage(void)
{
    static const struct {
        const uint8_t *der;
        size_t len;
        uint8_t verdict;
    } leaves[] = {
        { TLSFX_LEAF, sizeof(TLSFX_LEAF), OK },                           /* both present, critical, as SGP.32 v1.3 Table 5 has them */
        { TLSFX_LEAF_KU_ABSENT, sizeof(TLSFX_LEAF_KU_ABSENT), OK },       /* "when present" */
        { TLSFX_LEAF_KU_BOTH, sizeof(TLSFX_LEAF_KU_BOTH), OK },           /* digitalSignature among others, not critical */
        { TLSFX_LEAF_KU_AGREEMENT, sizeof(TLSFX_LEAF_KU_AGREEMENT), USAGE }, /* keyAgreement alone: the key may not sign the key exchange */
        { TLSFX_LEAF_KU_CERTSIGN, sizeof(TLSFX_LEAF_KU_CERTSIGN), USAGE },   /* a CA's usage is not a server's */
        { TLSFX_LEAF_EKU_ABSENT, sizeof(TLSFX_LEAF_EKU_ABSENT), OK },     /* "when present" */
        { TLSFX_LEAF_EKU_SERVER, sizeof(TLSFX_LEAF_EKU_SERVER), OK },     /* serverAuth alone, not critical */
        { TLSFX_LEAF_EKU_LAST, sizeof(TLSFX_LEAF_EKU_LAST), OK },         /* serverAuth the last of three */
        { TLSFX_LEAF_EKU_ANY, sizeof(TLSFX_LEAF_EKU_ANY), USAGE },        /* anyExtendedKeyUsage is not serverAuth (RFC 5280 clause 4.2.1.12: MAY reject) */
        { TLSFX_LEAF_EKU_CLIENT, sizeof(TLSFX_LEAF_EKU_CLIENT), USAGE },  /* clientAuth alone */
    };
    unsigned i;

    for (i = 0; i < sizeof(leaves) / sizeof(leaves[0]); i++) {
        urdos_tls_policy policy = under_ca(TLSFX_ROOT, sizeof(TLSFX_ROOT));
        urdos_tls_certificate chain[1];
        uint8_t depth = 0xEE;

        chain[0].der = leaves[i].der;
        chain[0].len = leaves[i].len;
        CHECK_EQ_U(ask(&policy, chain, 1u, &depth), leaves[i].verdict);
        CHECK_EQ_U(depth, 0);
        /*
         * The row is not said of a CA anchor only. Under a pinned certificate the leaf is the entry: one the row
         * refuses is an entry that can never accept, no trust before anything is asked of the server (review D3).
         */
        policy = pinned(URDOS_TLS_TRUST_CERTIFICATE, leaves[i].der, leaves[i].len);
        CHECK_EQ_U(ask(&policy, chain, 1u, NULL), (leaves[i].verdict == OK) ? OK : NO_TRUST);
    }
    /* Above the leaf the usage asked for is a CA's (RFC 5280 clause 6.1.4 (n)); a server's does not do. */
    CHECK_EQ_U(EXPECTED[TLSFX_CASE_INTER_NO_CERTSIGN].verdict, USAGE);
    CHECK_EQ_U(EXPECTED[TLSFX_CASE_INTER_NO_KU].verdict, OK);
}

/*
 * ---- "Unknown critical extension": refuse ---- RFC 5280 clause 4.2: "applications conforming to
 * this profile MUST recognize the following extensions: key usage, certificate policies, subject
 * alternative name, basic constraints, name constraints, policy constraints, extended key usage,
 * and inhibit anyPolicy." Each of the eight, critical, with what the policy does with it.
 */
static void test_other_critical_extensions(void)
{
    static const struct {
        const char *extension;
        uint8_t processed;
        int id;
    } recognized[] = {
        { "key usage (4.2.1.3)", Y, TLSFX_CASE_LEAF_ROOT },                 /* the plain leaf has it critical */
        { "certificate policies (4.2.1.4)", Y, TLSFX_CASE_POLICIES_CRITICAL },
        { "subject alternative name (4.2.1.6)", Y, TLSFX_CASE_SAN_CRITICAL },
        { "basic constraints (4.2.1.9)", Y, TLSFX_CASE_BC_CRITICAL },
        { "name constraints (4.2.1.10): not processed", N, TLSFX_CASE_NAME_CONSTRAINTS_CRITICAL },
        { "policy constraints (4.2.1.11): not processed", N, TLSFX_CASE_POLICY_CONSTRAINTS_CRITICAL },
        { "extended key usage (4.2.1.12)", Y, TLSFX_CASE_LEAF_ROOT },       /* the plain leaf has it critical */
        { "inhibit anyPolicy (4.2.1.14): not processed", N, TLSFX_CASE_INHIBIT_ANY_CRITICAL },
    };
    urdos_tls_policy policy;
    unsigned i;

    CHECK_EQ_U(sizeof(recognized) / sizeof(recognized[0]), 8);
    for (i = 0; i < sizeof(recognized) / sizeof(recognized[0]); i++) {
        policy = policy_of_case((unsigned)recognized[i].id);
        CHECK_EQ_U(ask_case((unsigned)recognized[i].id, &policy, NULL), recognized[i].processed ? OK : CRITICAL);
    }
    /*
     * Beside the eight: the two key identifiers, which clauses 4.2.1.1 and 4.2.1.2 have marked non-critical, and the
     * Netscape certificate type. The library reads all three for itself and does not say whether they were critical;
     * the policy has no use for them, so critical they are refused, and the plain leaf has both identifiers not critical.
     */
    {
        static const int unused[] = { TLSFX_CASE_SKI_CRITICAL, TLSFX_CASE_AKI_CRITICAL, TLSFX_CASE_NETSCAPE_CRITICAL };

        for (i = 0; i < sizeof(unused) / sizeof(unused[0]); i++) {
            policy = policy_of_case((unsigned)unused[i]);
            CHECK_EQ_U(ask_case((unsigned)unused[i], &policy, NULL), CRITICAL);
            /* Pinned, the same certificate is an entry that can never accept: no trust. */
            policy = pinned(URDOS_TLS_TRUST_CERTIFICATE, TLSFX_CASE[unused[i]].chain[0].der, TLSFX_CASE[unused[i]].chain[0].len);
            CHECK_EQ_U(ask_case((unsigned)unused[i], &policy, NULL), NO_TRUST);
        }
        policy = policy_of_case(TLSFX_CASE_NETSCAPE_PLAIN);
        CHECK_EQ_U(ask_case(TLSFX_CASE_NETSCAPE_PLAIN, &policy, NULL), OK);
    }
    /* An extension nobody knows: refused when critical, passed over when not. Not critical, the three above are passed over too. */
    policy = under_ca(TLSFX_ROOT, sizeof(TLSFX_ROOT));
    CHECK_EQ_U(ask_case(TLSFX_CASE_UNKNOWN_CRITICAL, &policy, NULL), CRITICAL);
    CHECK_EQ_U(ask_case(TLSFX_CASE_UNKNOWN_PLAIN, &policy, NULL), OK);
    CHECK_EQ_U(ask_case(TLSFX_CASE_NAME_CONSTRAINTS_PLAIN, &policy, NULL), OK);
    /* An extension that was passed over is not what a certificate with something else wrong after it is refused for. */
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_UNKNOWN_PLAIN_OUTER, sizeof(TLSFX_LEAF_UNKNOWN_PLAIN_OUTER)), BAD);
    /* Pinned, such a leaf is an entry that can never accept: no trust, whatever the server sends. */
    policy = pinned(URDOS_TLS_TRUST_CERTIFICATE, TLSFX_LEAF_UNKNOWN_CRITICAL, sizeof(TLSFX_LEAF_UNKNOWN_CRITICAL));
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_UNKNOWN_CRITICAL, sizeof(TLSFX_LEAF_UNKNOWN_CRITICAL)), NO_TRUST);
    policy = pinned(URDOS_TLS_TRUST_CERTIFICATE, TLSFX_LEAF_UNKNOWN_PLAIN, sizeof(TLSFX_LEAF_UNKNOWN_PLAIN));
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_UNKNOWN_PLAIN, sizeof(TLSFX_LEAF_UNKNOWN_PLAIN)), OK);
    /* The SGP.26 certificates: the CI has a critical certificate policies extension with a policy of its own, the leaf CRL distribution points. */
    policy = under_ca(TLSFX_SGP26_CI_NIST, sizeof(TLSFX_SGP26_CI_NIST));
    set_host(&policy, SGP26_HOST);
    CHECK_EQ_U(ask_one(&policy, TLSFX_SGP26_LEAF_NIST, sizeof(TLSFX_SGP26_LEAF_NIST)), OK);
}

/* ---- "Signature algorithm": ECDSA on secp256r1; brainpoolP256r1 allowed ---- */
static void test_other_algorithms(void)
{
    static const int allowed[] = { TLSFX_CASE_LEAF_ROOT, TLSFX_CASE_LEAF_INTER, TLSFX_CASE_BP_CHAIN, TLSFX_CASE_P256_UNDER_BP, TLSFX_CASE_BP_UNDER_P256,
                                   TLSFX_CASE_COMPRESSED_KEY };
    static const int refused[] = { TLSFX_CASE_SHA384, TLSFX_CASE_RSA_KEY, TLSFX_CASE_P384_KEY, TLSFX_CASE_X25519_KEY, TLSFX_CASE_ED25519_KEY,
                                   TLSFX_CASE_ECDH_KEY, TLSFX_CASE_LEAF_V4, TLSFX_CASE_RSA_SIGNED, TLSFX_CASE_INTER_P384, TLSFX_CASE_INTER_SHA384 };
    urdos_tls_policy policy;
    unsigned i;

    for (i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {
        CHECK_EQ_U(EXPECTED[allowed[i]].verdict, OK);
    }
    for (i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        CHECK_EQ_U(EXPECTED[refused[i]].verdict, UNSUPPORTED);
        CHECK_EQ_U(urdos_tls_policy_alert(UNSUPPORTED), URDOS_TLS_ALERT_UNSUPPORTED_CERTIFICATE);
    }
    /*
     * Pinned, a leaf whose key or signature is not of the kind is an entry that can never accept: no trust, judged on
     * the entry before the server is asked anything (review D3).
     */
    policy = pinned(URDOS_TLS_TRUST_CERTIFICATE, TLSFX_LEAF_X25519_KEY, sizeof(TLSFX_LEAF_X25519_KEY));
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_X25519_KEY, sizeof(TLSFX_LEAF_X25519_KEY)), NO_TRUST);
    policy = pinned(URDOS_TLS_TRUST_CERTIFICATE, TLSFX_LEAF_ECDH_KEY, sizeof(TLSFX_LEAF_ECDH_KEY));
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_ECDH_KEY, sizeof(TLSFX_LEAF_ECDH_KEY)), NO_TRUST);
    policy = pinned(URDOS_TLS_TRUST_CERTIFICATE, TLSFX_LEAF_RSA_KEY, sizeof(TLSFX_LEAF_RSA_KEY));
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_RSA_KEY, sizeof(TLSFX_LEAF_RSA_KEY)), NO_TRUST);
    policy = pinned(URDOS_TLS_TRUST_CERTIFICATE, TLSFX_LEAF_SHA384, sizeof(TLSFX_LEAF_SHA384));
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_SHA384, sizeof(TLSFX_LEAF_SHA384)), NO_TRUST);
    policy = pinned(URDOS_TLS_TRUST_CERTIFICATE, TLSFX_LEAF_V1, sizeof(TLSFX_LEAF_V1));
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_V1, sizeof(TLSFX_LEAF_V1)), NO_TRUST);
    /* A leaf under a key of another curve is not unsupported itself: nobody here can say who signed it. */
    CHECK_EQ_U(EXPECTED[TLSFX_CASE_P384_SIGNED].verdict, UNKNOWN_CA);
    /*
     * The anchor's exemption, reachable with SHA-384 in the build. The library reads a certificate signed
     * with ecdsa-with-SHA384: the issuing CA of inter_sha384 classifies as a CA. So the refusal of that
     * same certificate inside a path is the policy's own rule, ECDSA with SHA-256 only (signature_allowed),
     * at its depth; and as the entry the same octets are the anchor, whose own signature is no part of the
     * path (RFC 5280 clause 6.1), and the leaf it signed with SHA-256 is accepted.
     */
    {
        urdos_tls_trust kind = URDOS_TLS_TRUST_NOTHING;
        urdos_tls_certificate chain[2];
        uint8_t depth = 0xEEu;

        CHECK(urdos_tls_policy_certificate_trust(TLSFX_INTER_SHA384, sizeof(TLSFX_INTER_SHA384), &kind));
        CHECK_EQ_U(kind, URDOS_TLS_TRUST_CA);
        chain[0].der = TLSFX_LEAF_UNDER_SHA384;
        chain[0].len = sizeof(TLSFX_LEAF_UNDER_SHA384);
        chain[1].der = TLSFX_INTER_SHA384;
        chain[1].len = sizeof(TLSFX_INTER_SHA384);
        policy = under_ca(TLSFX_ROOT, sizeof(TLSFX_ROOT));
        CHECK_EQ_U(ask(&policy, chain, 2u, &depth), UNSUPPORTED);
        CHECK_EQ_U(depth, 1u);
        policy = under_ca(TLSFX_INTER_SHA384, sizeof(TLSFX_INTER_SHA384));
        CHECK_EQ_U(ask(&policy, chain, 1u, NULL), OK);
        CHECK_EQ_U(ask(&policy, chain, 2u, NULL), OK);
        /* The leaf signed with SHA-384 by the root: read by the library, refused by the rule at the leaf. */
        policy = under_ca(TLSFX_ROOT, sizeof(TLSFX_ROOT));
        depth = 0xEEu;
        chain[0].der = TLSFX_LEAF_SHA384;
        chain[0].len = sizeof(TLSFX_LEAF_SHA384);
        CHECK_EQ_U(ask(&policy, chain, 1u, &depth), UNSUPPORTED);
        CHECK_EQ_U(depth, 0u);
    }
}

/* ---- "Validity period": enforced when the terminal gave date and time; otherwise recorded as not checked ---- */
static void test_other_validity(void)
{
    /* From notBefore through notAfter, inclusive (RFC 5280 clause 4.1.2.5): the second before, the first, the last, the one after. */
    static const struct {
        const uint8_t *der;
        size_t len;
        int64_t from;
        int64_t until;
    } periods[] = {
        { TLSFX_LEAF, sizeof(TLSFX_LEAF), TLSFX_NOT_BEFORE, TLSFX_NOT_AFTER },
        { TLSFX_LEAF_EXPIRED, sizeof(TLSFX_LEAF_EXPIRED), TLSFX_EXPIRED_FROM, TLSFX_EXPIRED_AT },
        { TLSFX_LEAF_FUTURE, sizeof(TLSFX_LEAF_FUTURE), TLSFX_FUTURE_FROM, TLSFX_NOT_AFTER },
        { TLSFX_LEAF_LEAP, sizeof(TLSFX_LEAF_LEAP), TLSFX_NOT_BEFORE, TLSFX_LEAP_END },        /* ends on 29 February 2028 */
        { TLSFX_LEAF_UTC, sizeof(TLSFX_LEAF_UTC), TLSFX_UTC_FIRST, TLSFX_UTC_LAST },           /* UTCTime from year 50, 1950, to year 49, 2049 */
        { TLSFX_LEAF_FOREVER, sizeof(TLSFX_LEAF_FOREVER), TLSFX_GENERALIZED_FIRST, TLSFX_FOREVER }, /* GeneralizedTime, to 99991231235959Z */
        { TLSFX_LEAF_CENTURY, sizeof(TLSFX_LEAF_CENTURY), TLSFX_CENTURY_FROM, TLSFX_CENTURY_UNTIL }, /* from the day after 28 February 2100 to 29 February 2400 */
    };
    urdos_tls_policy policy;
    urdos_tls_certificate chain[2];
    urdos_tls_report report;
    unsigned i, curve;

    for (i = 0; i < sizeof(periods) / sizeof(periods[0]); i++) {
        policy = under_ca(TLSFX_ROOT, sizeof(TLSFX_ROOT));
        policy.now = periods[i].from - 1;
        CHECK_EQ_U(ask_one(&policy, periods[i].der, periods[i].len), EXPIRED);
        policy.now = periods[i].from;
        CHECK_EQ_U(ask_one(&policy, periods[i].der, periods[i].len), OK);
        policy.now = periods[i].from + (periods[i].until - periods[i].from) / 2;
        CHECK_EQ_U(ask_one(&policy, periods[i].der, periods[i].len), OK);
        policy.now = periods[i].until;
        CHECK_EQ_U(ask_one(&policy, periods[i].der, periods[i].len), OK);
        policy.now = periods[i].until + 1;
        CHECK_EQ_U(ask_one(&policy, periods[i].der, periods[i].len), EXPIRED);
        /* The ends of what a time can be. */
        policy.now = INT64_MIN;
        CHECK_EQ_U(ask_one(&policy, periods[i].der, periods[i].len), EXPIRED);
        policy.now = INT64_MAX;
        CHECK_EQ_U(ask_one(&policy, periods[i].der, periods[i].len), EXPIRED);
        /* Without the time: accepted, and recorded as not checked; the time field is then not read. */
        policy.has_time = false;
        policy.now = periods[i].until + 1;
        chain[0].der = periods[i].der;
        chain[0].len = periods[i].len;
        CHECK_EQ_U(urdos_tls_policy_check(&policy, chain, 1u, &report), OK);
        CHECK(!report.validity_checked);
        policy.has_time = true;
        policy.now = periods[i].until;
        CHECK_EQ_U(urdos_tls_policy_check(&policy, chain, 1u, &report), OK);
        CHECK(report.validity_checked);
        /* The same under a pinned certificate. */
        policy = pinned(URDOS_TLS_TRUST_CERTIFICATE, periods[i].der, periods[i].len);
        policy.now = periods[i].until;
        CHECK_EQ_U(ask_one(&policy, periods[i].der, periods[i].len), OK);
        policy.now = periods[i].until + 1;
        CHECK_EQ_U(ask_one(&policy, periods[i].der, periods[i].len), EXPIRED);
        policy.has_time = false;
        CHECK_EQ_U(ask_one(&policy, periods[i].der, periods[i].len), OK);
    }
    /* The pinned key of a leaf that has run out. */
    policy = pinned(URDOS_TLS_TRUST_PUBLIC_KEY, TLSFX_LEAF_SPKI, sizeof(TLSFX_LEAF_SPKI));
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_EXPIRED, sizeof(TLSFX_LEAF_EXPIRED)), EXPIRED);
    policy.has_time = false;
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_EXPIRED, sizeof(TLSFX_LEAF_EXPIRED)), OK);

    /* Above the leaf: a CA that has run out refuses the path at its own place; the entry's own dates do not. */
    policy = under_ca(TLSFX_ROOT, sizeof(TLSFX_ROOT));
    chain[0].der = TLSFX_LEAF_UNDER_EXPIRED;
    chain[0].len = sizeof(TLSFX_LEAF_UNDER_EXPIRED);
    chain[1].der = TLSFX_INTER_EXPIRED;
    chain[1].len = sizeof(TLSFX_INTER_EXPIRED);
    policy.now = TLSFX_EXPIRED_AT;
    CHECK_EQ_U(urdos_tls_policy_check(&policy, chain, 2u, &report), OK);
    CHECK(report.validity_checked);
    policy.now = TLSFX_EXPIRED_AT + 1;
    CHECK_EQ_U(urdos_tls_policy_check(&policy, chain, 2u, &report), EXPIRED);
    CHECK_EQ_U(report.depth, 1);
    CHECK(!report.validity_checked);
    policy = under_ca(TLSFX_ROOT_EXPIRED, sizeof(TLSFX_ROOT_EXPIRED));
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_EXPIRED_ROOT, sizeof(TLSFX_LEAF_EXPIRED_ROOT)), OK);
    policy = under_ca(TLSFX_INTER_EXPIRED, sizeof(TLSFX_INTER_EXPIRED));
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF_UNDER_EXPIRED, sizeof(TLSFX_LEAF_UNDER_EXPIRED)), OK);

    /* The SGP.26 leaves, which ran out in August 2026: their own first and last second, a day after, and no time at all. */
    for (curve = 0; curve < 2u; curve++) {
        const uint8_t *leaf = curve ? TLSFX_SGP26_LEAF_BRP : TLSFX_SGP26_LEAF_NIST;
        size_t leaf_len = curve ? sizeof(TLSFX_SGP26_LEAF_BRP) : sizeof(TLSFX_SGP26_LEAF_NIST);
        int64_t from = curve ? TLSFX_SGP26_BRP_FROM : TLSFX_SGP26_NIST_FROM;
        int64_t until = curve ? TLSFX_SGP26_BRP_UNTIL : TLSFX_SGP26_NIST_UNTIL;

        policy = under_ca(curve ? TLSFX_SGP26_CI_BRP : TLSFX_SGP26_CI_NIST, curve ? sizeof(TLSFX_SGP26_CI_BRP) : sizeof(TLSFX_SGP26_CI_NIST));
        set_host(&policy, SGP26_HOST);
        policy.now = from - 1;
        CHECK_EQ_U(ask_one(&policy, leaf, leaf_len), EXPIRED);
        policy.now = from;
        CHECK_EQ_U(ask_one(&policy, leaf, leaf_len), OK);
        policy.now = until;
        CHECK_EQ_U(ask_one(&policy, leaf, leaf_len), OK);
        policy.now = until + 1;
        CHECK_EQ_U(ask_one(&policy, leaf, leaf_len), EXPIRED);
        policy.now = AFTER_SGP26;
        CHECK_EQ_U(ask_one(&policy, leaf, leaf_len), EXPIRED);
        policy.has_time = false;
        CHECK_EQ_U(ask_one(&policy, leaf, leaf_len), OK);
    }
}

/* ---- the SGP.26 test certificates under each kind of trust ---- */
static void test_sgp26(void)
{
    unsigned curve;

    for (curve = 0; curve < 2u; curve++) {
        const uint8_t *leaf = curve ? TLSFX_SGP26_LEAF_BRP : TLSFX_SGP26_LEAF_NIST;
        size_t leaf_len = curve ? sizeof(TLSFX_SGP26_LEAF_BRP) : sizeof(TLSFX_SGP26_LEAF_NIST);
        const uint8_t *ci = curve ? TLSFX_SGP26_CI_BRP : TLSFX_SGP26_CI_NIST;
        size_t ci_len = curve ? sizeof(TLSFX_SGP26_CI_BRP) : sizeof(TLSFX_SGP26_CI_NIST);
        const uint8_t *other_ci = curve ? TLSFX_SGP26_CI_NIST : TLSFX_SGP26_CI_BRP;
        size_t other_ci_len = curve ? sizeof(TLSFX_SGP26_CI_NIST) : sizeof(TLSFX_SGP26_CI_BRP);
        const uint8_t *key = curve ? TLSFX_SGP26_LEAF_BRP_SPKI : TLSFX_SGP26_LEAF_NIST_SPKI;
        size_t key_len = curve ? sizeof(TLSFX_SGP26_LEAF_BRP_SPKI) : sizeof(TLSFX_SGP26_LEAF_NIST_SPKI);
        urdos_tls_certificate chain[2];
        urdos_tls_policy policy;
        urdos_tls_trust kind = URDOS_TLS_TRUST_NOTHING;
        uint8_t depth = 0xEE;

        chain[0].der = leaf;
        chain[0].len = leaf_len;
        chain[1].der = ci;
        chain[1].len = ci_len;
        /* The CI as the entry's CA certificate: the leaf alone and with the CI sent; rfc2818 and r1 take it, strict does not. */
        policy = under_ca(ci, ci_len);
        set_host(&policy, SGP26_HOST);
        set_eim_id(&policy, SGP26_EIM_OID);
        CHECK_EQ_U(ask(&policy, chain, 1u, &depth), OK);
        CHECK_EQ_U(depth, 0);
        CHECK_EQ_U(ask(&policy, chain, 2u, &depth), OK);
        policy.identity = URDOS_TLS_IDENTITY_CN;
        CHECK_EQ_U(ask(&policy, chain, 1u, NULL), OK);
        policy.identity = URDOS_TLS_IDENTITY_STRICT;
        CHECK_EQ_U(ask(&policy, chain, 1u, NULL), NAME);
        /* Another host: no mode takes it. */
        set_host(&policy, "eim.example.test");
        policy.identity = URDOS_TLS_IDENTITY_RFC2818;
        CHECK_EQ_U(ask(&policy, chain, 1u, NULL), NAME);
        policy.identity = URDOS_TLS_IDENTITY_CN;
        CHECK_EQ_U(ask(&policy, chain, 1u, NULL), NAME);
        /* The CI of the other curve has the same name and another key: the signature is what fails. */
        policy = under_ca(other_ci, other_ci_len);
        set_host(&policy, SGP26_HOST);
        CHECK_EQ_U(ask(&policy, chain, 1u, NULL), BAD);
        /* The pins: its key, its certificate; and each against the leaf of the other curve. */
        policy = pinned(URDOS_TLS_TRUST_PUBLIC_KEY, key, key_len);
        CHECK_EQ_U(ask(&policy, chain, 1u, NULL), OK);
        CHECK_EQ_U(ask_one(&policy, curve ? TLSFX_SGP26_LEAF_NIST : TLSFX_SGP26_LEAF_BRP,
                           curve ? sizeof(TLSFX_SGP26_LEAF_NIST) : sizeof(TLSFX_SGP26_LEAF_BRP)), BAD);
        policy = pinned(URDOS_TLS_TRUST_CERTIFICATE, leaf, leaf_len);
        CHECK_EQ_U(ask(&policy, chain, 1u, NULL), OK);
        CHECK_EQ_U(ask_one(&policy, curve ? TLSFX_SGP26_LEAF_NIST : TLSFX_SGP26_LEAF_BRP,
                           curve ? sizeof(TLSFX_SGP26_LEAF_NIST) : sizeof(TLSFX_SGP26_LEAF_BRP)), BAD);
        /* Which kind of trust each is as a trustedCertificateTls (SGP.32 v1.3 clause 2.11.1.1.1). */
        CHECK(urdos_tls_policy_certificate_trust(ci, ci_len, &kind));
        CHECK_EQ_U(kind, URDOS_TLS_TRUST_CA);
        CHECK(urdos_tls_policy_certificate_trust(leaf, leaf_len, &kind));
        CHECK_EQ_U(kind, URDOS_TLS_TRUST_CERTIFICATE);
    }
}

/* ---- which kind of trust a trustedCertificateTls is ---- */
static void test_certificate_trust(void)
{
    static const struct {
        const uint8_t *der;
        size_t len;
        urdos_tls_trust kind;
    } rows[] = {
        { TLSFX_ROOT, sizeof(TLSFX_ROOT), URDOS_TLS_TRUST_CA },
        { TLSFX_INTER, sizeof(TLSFX_INTER), URDOS_TLS_TRUST_CA },
        { TLSFX_BP_ROOT, sizeof(TLSFX_BP_ROOT), URDOS_TLS_TRUST_CA },
        { TLSFX_ROOT_PLAIN, sizeof(TLSFX_ROOT_PLAIN), URDOS_TLS_TRUST_CA },          /* a server's certificate that says cA TRUE */
        { TLSFX_LEAF, sizeof(TLSFX_LEAF), URDOS_TLS_TRUST_CERTIFICATE },
        { TLSFX_LEAF_SELF, sizeof(TLSFX_LEAF_SELF), URDOS_TLS_TRUST_CERTIFICATE },
        { TLSFX_LEAF_BC_CRITICAL, sizeof(TLSFX_LEAF_BC_CRITICAL), URDOS_TLS_TRUST_CERTIFICATE }, /* basicConstraints with cA FALSE */
        /* keyCertSign without cA is no CA, and without digitalSignature no server's: nothing (review D3) */
        { TLSFX_INTER_NO_BC, sizeof(TLSFX_INTER_NO_BC), URDOS_TLS_TRUST_NOTHING },
        { TLSFX_INTER_V1, sizeof(TLSFX_INTER_V1), URDOS_TLS_TRUST_NOTHING },              /* version 1: no CA, and no server's (version 3) */
        { TLSFX_ROOT_STRANGE, sizeof(TLSFX_ROOT_STRANGE), URDOS_TLS_TRUST_NOTHING },     /* an unknown critical extension */
        { TLSFX_RSA_ROOT, sizeof(TLSFX_RSA_ROOT), URDOS_TLS_TRUST_NOTHING },
        { TLSFX_P384_ROOT, sizeof(TLSFX_P384_ROOT), URDOS_TLS_TRUST_NOTHING },
        { TLSFX_LEAF_X25519_KEY, sizeof(TLSFX_LEAF_X25519_KEY), URDOS_TLS_TRUST_NOTHING },
        { TLSFX_LEAF_TRAILING, sizeof(TLSFX_LEAF_TRAILING), URDOS_TLS_TRUST_NOTHING },
        { TLSFX_LEAF_OVERCLAIM, sizeof(TLSFX_LEAF_OVERCLAIM), URDOS_TLS_TRUST_NOTHING },
        { TLSFX_LEAF_SPKI, sizeof(TLSFX_LEAF_SPKI), URDOS_TLS_TRUST_NOTHING },           /* a key is no certificate */
        { TLSFX_LEAF, 0u, URDOS_TLS_TRUST_NOTHING },
        { TLSFX_LEAF, 1u, URDOS_TLS_TRUST_NOTHING },
        { TLSFX_LEAF, 3u, URDOS_TLS_TRUST_NOTHING },
        { TLSFX_LEAF, sizeof(TLSFX_LEAF) - 1u, URDOS_TLS_TRUST_NOTHING },
        { NULL, 16u, URDOS_TLS_TRUST_NOTHING },
    };
    unsigned i;

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        urdos_tls_trust kind = (urdos_tls_trust)77;
        size_t before = urdos_crypto_arena_used();

        CHECK(urdos_tls_policy_certificate_trust(rows[i].der, rows[i].len, &kind));
        CHECK_EQ_U(kind, rows[i].kind);
        CHECK_EQ_U(urdos_crypto_arena_used(), before);
        /* What it says is a CA's is taken as the entry's CA certificate, and nothing else is. */
        if (rows[i].der != NULL && rows[i].len != 0u) {
            urdos_tls_policy policy = under_ca(rows[i].der, rows[i].len);
            urdos_tls_verdict verdict = ask_one(&policy, TLSFX_LEAF_OTHER, sizeof(TLSFX_LEAF_OTHER));

            CHECK_EQ_U(verdict == NO_TRUST, rows[i].kind != URDOS_TLS_TRUST_CA);
        }
    }
}


/*
 * ---- the trust as the entry holds it (review F3): SGP.32 v1.3 clause 2.11.1.1.1, from the module to the policy ----
 *
 * Requests that asn1tools wrote from the SGP.32 v1.3 module (tools/vectors/tls_policy_entry.py), read by the tree's
 * eim_codec, whose `tls` is the alternative's content. The alternative with its tag and length stands just before that
 * content in the request: its tag is 'A0' or 'A1' (X.680 (02/2021) clause 31.2.7: implicit under AUTOMATIC TAGS), and
 * urdos_tls_policy_trust_data makes it the PKIX type again in place (X.690 (02/2021) clause 8.14.4).
 */
static void test_trust_data(void)
{
    static uint8_t request[1024];
    static uint8_t room[1024];
    static const struct {
        const char *name;
        urdos_tls_trust trust;
        urdos_tls_certificate leaf;
        urdos_tls_certificate above;
    } kinds[] = {
        { "ca", URDOS_TLS_TRUST_CA, CERT(LEAF), { NULL, 0u } },
        { "certificate", URDOS_TLS_TRUST_CERTIFICATE, CERT(LEAF), { NULL, 0u } },
        { "key", URDOS_TLS_TRUST_PUBLIC_KEY, CERT(LEAF), { NULL, 0u } },
        { "intermediate", URDOS_TLS_TRUST_CA, CERT(LEAF_I), { NULL, 0u } },
        { "unusable", URDOS_TLS_TRUST_NOTHING, CERT(LEAF_V1), { NULL, 0u } },
    };
    urdos_tls_policy policy;
    size_t i, len;

    CHECK_EQ_U(sizeof(TLSEN_ROWS) / sizeof(TLSEN_ROWS[0]), sizeof(kinds) / sizeof(kinds[0]));
    for (i = 0; i < sizeof(TLSEN_ROWS) / sizeof(TLSEN_ROWS[0]); i++) {
        const tlsen_row *row = &TLSEN_ROWS[i];
        urdos_eim_octets list;
        urdos_eim_config config;
        uint8_t code = 0xEE;
        size_t at = 0;
        size_t head;
        uint8_t *alternative;

        CHECK(strcmp(row->name, kinds[i].name) == 0);
        CHECK(row->len <= sizeof(request));
        memcpy(request, row->request, row->len);
        CHECK_EQ_U(urdos_eim_decode_add_initial(request, row->len, &list, &code), URDOS_EIM_FINE);
        CHECK_EQ_U(urdos_eim_add_initial_next(&list, &at, &config, &code), URDOS_EIM_FINE);
        CHECK_EQ_U(config.tls_kind, row->alternative == 0u ? URDOS_EIM_KEY_PUBLIC : URDOS_EIM_KEY_CERTIFICATE);
        /* The content is the PKIX value's content; its head is as long as the PKIX value's. */
        CHECK(config.tls.length < row->fixture_len);
        head = row->fixture_len - config.tls.length;
        CHECK(memcmp(config.tls.data, row->fixture + head, config.tls.length) == 0);
        alternative = request + (size_t)(config.tls.data - request) - head;
        CHECK_EQ_U(alternative[0], 0xA0u + row->alternative);
        CHECK(memcmp(alternative + 1, row->fixture + 1, row->fixture_len - 1u) == 0);
        memset(&policy, 0xEE, sizeof(policy));
        CHECK(urdos_tls_policy_trust_data(&policy, alternative, row->fixture_len));
        CHECK_EQ_U(policy.trust, kinds[i].trust);
        if (kinds[i].trust == URDOS_TLS_TRUST_NOTHING) {
            /* An entry that cannot be used: nothing pointed at, nothing rewritten. */
            CHECK(policy.anchor == NULL && policy.anchor_len == 0u);
            CHECK_EQ_U(alternative[0], 0xA0u + row->alternative);
            continue;
        }
        /* Rewritten in place: the octets are the PKIX value's now, and the policy takes them. */
        CHECK(policy.anchor == alternative && policy.anchor_len == row->fixture_len);
        CHECK(memcmp(alternative, row->fixture, row->fixture_len) == 0);
        policy.identity = URDOS_TLS_IDENTITY_RFC2818;
        policy.name_with_pin = false;
        set_host(&policy, TLSFX_HOST);
        set_eim_id(&policy, TLSFX_EIM_ID);
        policy.has_time = true;
        policy.now = TLSFX_NOW;
        policy.crls = NULL;          /* A107: no CRLs held (tests/test_tls_crl.c) */
        policy.crls_len = 0u;
        CHECK_EQ_U(ask(&policy, &kinds[i].leaf, 1u, NULL), OK);
    }
    /* What is no alternative of the CHOICE: nothing, one octet, a cut head, a length that claims more, another tag, octets after it. */
    memset(&policy, 0xEE, sizeof(policy));
    CHECK(!urdos_tls_policy_trust_data(NULL, room, 1u));
    CHECK(urdos_tls_policy_trust_data(&policy, NULL, 16u) && policy.trust == URDOS_TLS_TRUST_NOTHING && policy.anchor == NULL);
    CHECK(urdos_tls_policy_trust_data(&policy, room, 0u) && policy.trust == URDOS_TLS_TRUST_NOTHING);
    for (len = 1; len <= sizeof(TLSFX_ROOT); len++) {
        uint8_t *at = room + sizeof(room) - len;

        memcpy(at, TLSFX_ROOT, len);
        at[0] = 0xA1u;
        CHECK(urdos_tls_policy_trust_data(&policy, at, len));
        CHECK_EQ_U(policy.trust, len == sizeof(TLSFX_ROOT) ? URDOS_TLS_TRUST_CA : URDOS_TLS_TRUST_NOTHING);
        CHECK_EQ_U(at[0], len == sizeof(TLSFX_ROOT) ? 0x30u : 0xA1u);
    }
    {
        static const uint8_t tags[] = { 0x30u, 0x80u, 0x81u, 0xA2u, 0xA6u, 0x20u, 0xE1u, 0x61u };
        uint8_t *at = room + sizeof(room) - sizeof(TLSFX_ROOT);

        for (i = 0; i < sizeof(tags); i++) {
            memcpy(at, TLSFX_ROOT, sizeof(TLSFX_ROOT));
            at[0] = tags[i];
            CHECK(urdos_tls_policy_trust_data(&policy, at, sizeof(TLSFX_ROOT)));
            CHECK_EQ_U(policy.trust, URDOS_TLS_TRUST_NOTHING);
            CHECK_EQ_U(at[0], tags[i]);
        }
        /* The key as trustedCertificateTls, the certificate as trustedEimPkTls: each the wrong type for its tag. */
        memcpy(at, TLSFX_ROOT, sizeof(TLSFX_ROOT));
        at[0] = 0xA0u;
        CHECK(urdos_tls_policy_trust_data(&policy, at, sizeof(TLSFX_ROOT)) && policy.trust == URDOS_TLS_TRUST_NOTHING);
        at = room + sizeof(room) - sizeof(TLSFX_LEAF_SPKI);
        memcpy(at, TLSFX_LEAF_SPKI, sizeof(TLSFX_LEAF_SPKI));
        at[0] = 0xA1u;
        CHECK(urdos_tls_policy_trust_data(&policy, at, sizeof(TLSFX_LEAF_SPKI)) && policy.trust == URDOS_TLS_TRUST_NOTHING);
        at[0] = 0xA0u;
        CHECK(urdos_tls_policy_trust_data(&policy, at, sizeof(TLSFX_LEAF_SPKI)) && policy.trust == URDOS_TLS_TRUST_PUBLIC_KEY);
        /* A length that claims one octet more than there is, and an octet after the value. */
        at = room + sizeof(room) - sizeof(TLSFX_ROOT);
        memcpy(at, TLSFX_ROOT, sizeof(TLSFX_ROOT));
        at[0] = 0xA1u;
        at[3] = (uint8_t)(at[3] + 1u);
        CHECK(urdos_tls_policy_trust_data(&policy, at, sizeof(TLSFX_ROOT)) && policy.trust == URDOS_TLS_TRUST_NOTHING);
        at = room + sizeof(room) - sizeof(TLSFX_ROOT) - 1u;
        memcpy(at, TLSFX_ROOT, sizeof(TLSFX_ROOT));
        at[0] = 0xA1u;
        at[sizeof(TLSFX_ROOT)] = 0x00u;
        CHECK(urdos_tls_policy_trust_data(&policy, at, sizeof(TLSFX_ROOT) + 1u) && policy.trust == URDOS_TLS_TRUST_NOTHING);
        CHECK_EQ_U(at[0], 0xA1u);
    }
}

/* ---- octets that are no certificate: nothing, one octet, a cut header, a length that claims too much ---- */
static void test_malformed(void)
{
    /* At the end of the array, so that a read past what was given runs off it where the sanitizers see it. */
    static uint8_t room[1024];
    urdos_tls_policy policy = under_ca(TLSFX_ROOT, sizeof(TLSFX_ROOT));
    urdos_tls_certificate chain[2] = { CERT(LEAF_I), CERT(INTER) };
    urdos_tls_report report;
    size_t len, i;
    unsigned accepted = 0;
    unsigned refused[URDOS_TLS_VERDICTS];

    /* No Certificate message, an empty one, a certificate that is not there. */
    CHECK_EQ_U(ask(&policy, NULL, 1u, NULL), BAD);
    CHECK_EQ_U(ask(&policy, chain, 0u, NULL), BAD);
    CHECK_EQ_U(ask_one(&policy, NULL, 0u), BAD);
    CHECK_EQ_U(ask_one(&policy, NULL, sizeof(TLSFX_LEAF)), BAD);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, 0u), BAD);
    /* Every beginning of the leaf: one octet, a cut header, a cut body. The whole of it is accepted. */
    CHECK(sizeof(TLSFX_LEAF) <= sizeof(room));
    for (len = 1; len <= sizeof(TLSFX_LEAF); len++) {
        uint8_t *at = room + sizeof(room) - len;

        memcpy(at, TLSFX_LEAF, len);
        CHECK_EQ_U(ask_one(&policy, at, len), len == sizeof(TLSFX_LEAF) ? OK : BAD);
    }
    /* The same above the leaf, where the verdict is about the second certificate. */
    CHECK_EQ_U(urdos_tls_policy_check(&policy, chain, 2u, &report), OK);
    chain[1].der = NULL;
    CHECK_EQ_U(urdos_tls_policy_check(&policy, chain, 2u, &report), BAD);
    CHECK_EQ_U(report.depth, 1);
    for (len = 0; len < sizeof(TLSFX_INTER); len += 7u) {
        uint8_t *at = room + sizeof(room) - len;

        memcpy(at, TLSFX_INTER, len);
        chain[1].der = at;
        chain[1].len = len;
        CHECK_EQ_U(urdos_tls_policy_check(&policy, chain, 2u, &report), BAD);
        CHECK_EQ_U(report.depth, 1);
    }
    /* And of the entry: an entry cut short is no trust, whatever the server sends. */
    for (len = 1; len < sizeof(TLSFX_ROOT); len += 5u) {
        uint8_t *at = room + sizeof(room) - len;

        memcpy(at, TLSFX_ROOT, len);
        policy = under_ca(at, len);
        CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NO_TRUST);
    }
    memcpy(room, TLSFX_ROOT, sizeof(TLSFX_ROOT));
    room[sizeof(TLSFX_ROOT)] = 0x00;
    policy = under_ca(room, sizeof(TLSFX_ROOT) + 1u);
    CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NO_TRUST);

    /*
     * Every octet of the leaf one higher, one at a time: every length in it claims one octet too many once, every tag
     * is another tag once. No such leaf is accepted under the root (the signature is over the rest), and none is
     * refused for a reason that is not about a certificate.
     */
    policy = under_ca(TLSFX_ROOT, sizeof(TLSFX_ROOT));
    memset(refused, 0, sizeof(refused));
    for (i = 0; i < sizeof(TLSFX_LEAF); i++) {
        uint8_t *at = room + sizeof(room) - sizeof(TLSFX_LEAF);
        urdos_tls_verdict verdict;

        memcpy(at, TLSFX_LEAF, sizeof(TLSFX_LEAF));
        at[i] = (uint8_t)(at[i] + 1u);
        chain[0].der = at;
        chain[0].len = sizeof(TLSFX_LEAF);
        verdict = urdos_tls_policy_check(&policy, chain, 1u, &report);
        accepted += verdict == OK;
        if ((unsigned)verdict < URDOS_TLS_VERDICTS) {
            refused[verdict]++;
        }
        CHECK_EQ_U(urdos_crypto_arena_used(), 0);
    }
    CHECK_EQ_U(accepted, 0);
    CHECK_EQ_U(refused[NO_TRUST] + refused[NOT_CHECKED], 0);
    CHECK(refused[BAD] > sizeof(TLSFX_LEAF) / 2u);
    /* The same for the entry, where a changed octet may leave it the same CA (a serial number) or not: it is asked, and returns. */
    for (i = 0; i < sizeof(TLSFX_ROOT); i++) {
        uint8_t *at = room + sizeof(room) - sizeof(TLSFX_ROOT);
        urdos_tls_verdict verdict;

        memcpy(at, TLSFX_ROOT, sizeof(TLSFX_ROOT));
        at[i] = (uint8_t)(at[i] + 1u);
        policy = under_ca(at, sizeof(TLSFX_ROOT));
        chain[0].der = TLSFX_LEAF;
        chain[0].len = sizeof(TLSFX_LEAF);
        verdict = urdos_tls_policy_check(&policy, chain, 1u, &report);
        CHECK((unsigned)verdict < URDOS_TLS_VERDICTS && verdict != NOT_CHECKED);
        CHECK_EQ_U(urdos_crypto_arena_used(), 0);
    }
}

/*
 * ---- the arena: what a chain takes at the most, and an arena without room ----
 * The policy's own figures; the generator a card session holds is counted in, as tests/test_ecies.c counts it.
 */
static size_t arena_peak_of(unsigned id, size_t *blocks)
{
    urdos_tls_policy policy = policy_of_case(id);
    urdos_tls_certificate chain[TLSFX_CHAIN_MAX];
    unsigned i;

    for (i = 0; i < TLSFX_CASE[id].chain_len; i++) {
        chain[i].der = TLSFX_CASE[id].chain[i].der;
        chain[i].len = TLSFX_CASE[id].chain[i].len;
    }
    urdos_crypto_arena_init();
    CHECK_EQ_U(urdos_tls_policy_check(&policy, chain, TLSFX_CASE[id].chain_len, NULL), OK);
    return urdos_crypto_arena_peak(blocks);
}

/*
 * One round of questions in an arena that may have no room: a chain that is good is accepted or not checked, one that
 * is refused for a reason of its own is refused for that reason or not checked, and what was taken is given back.
 * Returns how many were not checked.
 */
static unsigned arena_round(const int *good, unsigned good_count, const int *bad, unsigned bad_count, const urdos_tls_certificate *leaves,
                            unsigned leaf_count)
{
    size_t used = urdos_crypto_arena_used();
    urdos_tls_trust kind = URDOS_TLS_TRUST_NOTHING;
    unsigned unchecked = 0;
    unsigned i;

    near_full = true;

    for (i = 0; i < good_count; i++) {
        urdos_tls_policy policy = policy_of_case((unsigned)good[i]);
        urdos_tls_verdict verdict = ask_case((unsigned)good[i], &policy, NULL);

        CHECK(verdict == OK || verdict == NOT_CHECKED);
        unchecked += verdict == NOT_CHECKED;
    }
    for (i = 0; i < bad_count; i++) {
        urdos_tls_policy policy = policy_of_case((unsigned)bad[i]);
        urdos_tls_verdict verdict = ask_case((unsigned)bad[i], &policy, NULL);

        CHECK((unsigned)verdict == EXPECTED[bad[i]].verdict || verdict == NOT_CHECKED);
        unchecked += verdict == NOT_CHECKED;
    }
    /* The pins read one certificate and verify nothing: they need less, and say the same when it is not there. */
    for (i = 0; i < leaf_count; i++) {
        urdos_tls_policy policy = pinned(URDOS_TLS_TRUST_CERTIFICATE, leaves[i].der, leaves[i].len);
        urdos_tls_verdict verdict;

        policy.has_time = false;
        verdict = ask(&policy, &leaves[i], 1u, NULL);
        CHECK(verdict == OK || verdict == NOT_CHECKED);
        unchecked += verdict == NOT_CHECKED;
        policy = pinned(URDOS_TLS_TRUST_PUBLIC_KEY, TLSFX_LEAF_SELF_SPKI, sizeof(TLSFX_LEAF_SELF_SPKI));
        policy.has_time = false;
        verdict = ask(&policy, &leaves[i], 1u, NULL);
        CHECK(verdict == BAD || verdict == NOT_CHECKED);
    }
    /* What kind of trust a certificate is: said, or not looked at; never "nothing" for want of memory. */
    if (urdos_tls_policy_certificate_trust(TLSFX_ROOT, sizeof(TLSFX_ROOT), &kind)) {
        CHECK_EQ_U(kind, URDOS_TLS_TRUST_CA);
    } else {
        unchecked++;
    }
    CHECK_EQ_U(urdos_crypto_arena_used(), used);
    near_full = false;
    return unchecked;
}

static void test_arena(void)
{
    static const uint8_t seed[URDOS_RANDOM_SEED_LEN] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                                         17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 };
    /* A generator holds 232 bytes at the least (core/src/crypto_random.c): more of them than this never fit. */
    enum { HOGS = URDOS_CRYPTO_ARENA_BYTES / 232u + 1u };
    static urdos_random hogs[HOGS];
    static const int good[] = { TLSFX_CASE_LEAF_ROOT, TLSFX_CASE_LEAF_INTER_ROOT_SENT, TLSFX_CASE_BP_CHAIN_ROOT_SENT, TLSFX_CASE_PATH_THREE,
                                TLSFX_CASE_P256_UNDER_BP, TLSFX_CASE_COMPRESSED_KEY };
    static const int bad[] = { TLSFX_CASE_EXPIRED, TLSFX_CASE_UNKNOWN_CRITICAL, TLSFX_CASE_INTER_NOT_CA, TLSFX_CASE_BAD_SIGNATURE,
                               TLSFX_CASE_OTHER_ROOT, TLSFX_CASE_X25519_KEY, TLSFX_CASE_ANCHOR_NOT_CA };
    /* Leaves for a pin that make the library allocate differently before the key: longer names, more list entries. */
    static const urdos_tls_certificate pinned_leaves[] = {
        CERT(LEAF), CERT(LEAF_RDN_2), CERT(LEAF_RDN_3), CERT(LEAF_RDN_4), CERT(LEAF_RDN_5), CERT(LEAF_RDN_6), CERT(LEAF_SAN_MANY),
        CERT(LEAF_EKU_MANY), CERT(BP_LEAF), CERT(LEAF_COMPRESSED_KEY), CERT(SGP26_LEAF_BRP),
    };
    urdos_tls_trust kind = URDOS_TLS_TRUST_NOTHING;
    unsigned held = 0;
    unsigned unchecked = 0;
    unsigned pieces = 0;
    unsigned gaps = 0;
    unsigned i, k;

    if (!urdos_crypto_arena_bounded()) {
        return;                            /* a build for the sanitizers: the C library's heap, no figures and no end to reach */
    }
    /*
     * Every path case that is accepted, each in an arena set up for it with the card's one generator alive beside it
     * (what the card keeps in the arena between commands: the RSP session keeps nothing there), by the number of
     * certificates the path goes through: the most a check takes, with the allocator's headers of eight words a block,
     * on this machine and as the same blocks would be on a 32-bit one. The arena holds the most and a quarter more, the
     * rule core/src/crypto_random.c states for it.
     */
    {
        size_t worst[URDOS_TLS_PATH_MAX + 1u] = { 0 };
        size_t worst_32[URDOS_TLS_PATH_MAX + 1u] = { 0 };
        unsigned worst_case[URDOS_TLS_PATH_MAX + 1u] = { 0 };
        size_t most = 0;
        unsigned id, at;

        for (id = 0; id < TLSFX_CASES; id++) {
            urdos_tls_policy policy = policy_of_case(id);
            urdos_tls_certificate chain[TLSFX_CHAIN_MAX];
            uint8_t depth = 0;
            size_t blocks = 0, peak, with_headers;

            if (EXPECTED[id].verdict != OK) {
                continue;
            }
            for (at = 0; at < TLSFX_CASE[id].chain_len; at++) {
                chain[at].der = TLSFX_CASE[id].chain[at].der;
                chain[at].len = TLSFX_CASE[id].chain[at].len;
            }
            urdos_crypto_arena_init();
            memset(hogs, 0, sizeof(hogs));
            CHECK(urdos_random_seed(&hogs[0], seed, sizeof(seed)));
            CHECK_EQ_U(ask(&policy, chain, TLSFX_CASE[id].chain_len, &depth), OK);
            urdos_random_clear(&hogs[0]);
            peak = urdos_crypto_arena_peak(&blocks);
            with_headers = peak + blocks * 8u * sizeof(size_t);
            /* depth is the last certificate of the message the path went through: depth + 1 certificates. */
            if (with_headers > worst[depth + 1u]) {
                worst[depth + 1u] = with_headers;
                worst_32[depth + 1u] = peak + blocks * 8u * 4u;
                worst_case[depth + 1u] = id;
            }
            most = (with_headers > most) ? with_headers : most;
        }
        for (at = 1; at <= URDOS_TLS_PATH_MAX; at++) {
            CHECK(worst[at] != 0u);            /* every length of path up to the most is among the accepted cases */
            printf("crypto arena, the TLS certificate policy with the card's generator alive: a path of %u certificate%s takes at most %zu bytes "
                   "with the allocator's headers (%zu on a 32-bit machine), in case %s\n", at, at == 1u ? "" : "s", worst[at], worst_32[at],
                   TLSFX_CASE[worst_case[at]].name);
        }
        printf("crypto arena, the TLS certificate policy: %zu of %u at the most, %zu with a quarter more\n", most, (unsigned)URDOS_CRYPTO_ARENA_BYTES,
               most * 5u / 4u);
        CHECK(most * 5u / 4u <= URDOS_CRYPTO_ARENA_BYTES);
        urdos_crypto_arena_init();
    }
    {
        size_t blocks_p256 = 0, blocks_bp = 0, blocks_sgp26 = 0, blocks_generator = 0;
        size_t p256 = arena_peak_of(TLSFX_CASE_LEAF_INTER_ROOT_SENT, &blocks_p256);
        size_t bp = arena_peak_of(TLSFX_CASE_BP_CHAIN_ROOT_SENT, &blocks_bp);
        urdos_tls_policy policy = under_ca(TLSFX_SGP26_CI_BRP, sizeof(TLSFX_SGP26_CI_BRP));
        urdos_tls_certificate chain[2] = { CERT(SGP26_LEAF_BRP), CERT(SGP26_CI_BRP) };
        size_t sgp26, generator, most, most_blocks, with_headers;

        set_host(&policy, SGP26_HOST);
        urdos_crypto_arena_init();
        CHECK_EQ_U(urdos_tls_policy_check(&policy, chain, 2u, NULL), OK);
        sgp26 = urdos_crypto_arena_peak(&blocks_sgp26);
        urdos_crypto_arena_init();
        memset(hogs, 0, sizeof(hogs));
        CHECK(urdos_random_seed(&hogs[0], seed, sizeof(seed)));
        generator = urdos_crypto_arena_peak(&blocks_generator);
        urdos_random_clear(&hogs[0]);
        most = bp > p256 ? bp : p256;
        most_blocks = bp > p256 ? blocks_bp : blocks_p256;
        if (sgp26 > most) {
            most = sgp26;
            most_blocks = blocks_sgp26;
        }
        with_headers = most + generator + (most_blocks + blocks_generator) * 8u * sizeof(size_t);
        printf("crypto arena, the TLS certificate policy on this machine: a chain of three certificates takes %zu bytes in %zu blocks at the most on "
               "secp256r1 and %zu in %zu on brainpoolP256r1, the SGP.26 leaf under its CI %zu in %zu; the most with a generator beside it (%zu in %zu) "
               "and the allocator's headers: %zu of %u (%zu with a quarter more)\n",
               p256, blocks_p256, bp, blocks_bp, sgp26, blocks_sgp26, generator, blocks_generator, with_headers, (unsigned)URDOS_CRYPTO_ARENA_BYTES,
               with_headers * 5u / 4u);
        /* The length of the chain does not add to it: one certificate is read at a time. */
        CHECK(arena_peak_of(TLSFX_CASE_PATH_THREE, &blocks_p256) <= p256 + 64u);
        CHECK(arena_peak_of(TLSFX_CASE_LEAF_ROOT, &blocks_p256) + 64u >= p256);
        /*
         * What a certificate holds beside its key does not add to a verification: the SGP.26 CI has longer names than
         * the test PKI's, and the two differ by no more than the numbers of two keys do.
         */
        CHECK(sgp26 <= bp + 64u && bp <= sgp26 + 64u);
        /*
         * The arena has room for what was measured on a 64-bit machine. The quarter more that tests/test_ecies.c asks
         * for a concealment is not this check's: it needs an arena in which the sixteen
         * generators of that test no longer fill it.
         */
        CHECK(with_headers <= URDOS_CRYPTO_ARENA_BYTES);
    }
    /*
     * An arena that fills up: generators that are kept alive take it, one more before every round. A chain that finds
     * no room is "not checked", a technical problem with the alert internal_error: never accepted, and never refused
     * as if something were wrong with it. A chain that is refused for a reason of its own is refused for that reason
     * or not checked. Everything taken is given back, and with the generators gone the answers are the first ones.
     */
    urdos_crypto_arena_init();
    memset(hogs, 0, sizeof(hogs));
    for (k = 0; k < HOGS; k++) {
        unchecked += arena_round(good, sizeof(good) / sizeof(good[0]), bad, sizeof(bad) / sizeof(bad[0]), pinned_leaves,
                                 sizeof(pinned_leaves) / sizeof(pinned_leaves[0]));
        if (!urdos_random_seed(&hogs[k], seed, sizeof(seed))) {
            /* Not even a generator fits: nothing that reads a certificate does either. */
            urdos_tls_policy policy = policy_of_case(TLSFX_CASE_LEAF_ROOT);

            CHECK_EQ_U(ask_case(TLSFX_CASE_LEAF_ROOT, &policy, NULL), NOT_CHECKED);
            CHECK_EQ_U(urdos_tls_policy_alert(NOT_CHECKED), URDOS_TLS_ALERT_INTERNAL_ERROR);
            policy = policy_of_case(TLSFX_CASE_EXPIRED);
            CHECK_EQ_U(ask_case(TLSFX_CASE_EXPIRED, &policy, NULL), NOT_CHECKED);
            policy = pinned(URDOS_TLS_TRUST_CERTIFICATE, TLSFX_LEAF, sizeof(TLSFX_LEAF));
            CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NOT_CHECKED);
            kind = URDOS_TLS_TRUST_PUBLIC_KEY;
            CHECK(!urdos_tls_policy_certificate_trust(TLSFX_ROOT, sizeof(TLSFX_ROOT), &kind));
            CHECK_EQ_U(kind, URDOS_TLS_TRUST_PUBLIC_KEY);
            /*
             * What needs no look is still said: no trust. The entry is looked at before the message, so a CA entry
             * with an empty message is not checked either.
             */
            policy.trust = URDOS_TLS_TRUST_NOTHING;
            CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, sizeof(TLSFX_LEAF)), NO_TRUST);
            policy = under_ca(TLSFX_ROOT, sizeof(TLSFX_ROOT));
            CHECK_EQ_U(ask_one(&policy, TLSFX_LEAF, 0u), NOT_CHECKED);
            break;
        }
        held++;
    }
    CHECK(held >= 2u && held < HOGS);          /* the arena did fill up */
    CHECK(unchecked >= 8u);                    /* and chains were refused for it on the way, at more than one fill */
    /*
     * The same with the room in pieces: every second generator given back, one more before every round, so that what
     * the library asks for finds a gap that fits or none, at other points of its work than with the room in one piece.
     */
    for (k = 0; k + 1u < held; k += 2u) {
        urdos_random_clear(&hogs[k]);
        pieces += arena_round(good, sizeof(good) / sizeof(good[0]), bad, sizeof(bad) / sizeof(bad[0]), pinned_leaves,
                              sizeof(pinned_leaves) / sizeof(pinned_leaves[0]));
    }
    CHECK(pieces >= 8u);
    for (i = 0; i < held; i++) {
        urdos_random_clear(&hogs[i]);
    }
    /*
     * And with room at the end and gaps before it: the arena filled anew, some generators near its start given back
     * (never two neighbours), then one more from its end before every question. The small numbers of a verification go
     * into the gaps and the rest to the end, so the point at which the room ends moves through the verification in
     * other steps than a generator's size, on both curves.
     */
    for (k = 0; k < 5u; k++) {
        unsigned last = held;

        urdos_crypto_arena_init();
        memset(hogs, 0, sizeof(hogs));
        for (i = 0; i < held; i++) {
            CHECK(urdos_random_seed(&hogs[i], seed, sizeof(seed)));
        }
        for (i = 0; i < k; i++) {
            urdos_random_clear(&hogs[2u * i]);
        }
        while (last > 2u * k + 1u) {
            static const int curves[] = { TLSFX_CASE_LEAF_ROOT, TLSFX_CASE_P256_UNDER_BP };
            size_t used;

            urdos_random_clear(&hogs[--last]);
            used = urdos_crypto_arena_used();
            for (i = 0; i < sizeof(curves) / sizeof(curves[0]); i++) {
                urdos_tls_policy policy = policy_of_case((unsigned)curves[i]);
                urdos_tls_certificate chain[1];
                urdos_tls_verdict verdict;

                chain[0].der = TLSFX_CASE[curves[i]].chain[0].der;
                chain[0].len = TLSFX_CASE[curves[i]].chain[0].len;
                verdict = urdos_tls_policy_check(&policy, chain, 1u, NULL);
                CHECK(verdict == OK || verdict == NOT_CHECKED);
                gaps += verdict == NOT_CHECKED;
                CHECK_EQ_U(urdos_crypto_arena_used(), used);
            }
        }
        for (i = 0; i < held; i++) {
            urdos_random_clear(&hogs[i]);
        }
    }
    CHECK(gaps >= 8u);
    CHECK_EQ_U(urdos_crypto_arena_used(), 0);
    for (i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        urdos_tls_policy policy = policy_of_case((unsigned)good[i]);

        CHECK_EQ_U(ask_case((unsigned)good[i], &policy, NULL), OK);
    }
}

void test_tls_policy(void);
void test_tls_policy(void)
{
    /* The arena is the card's: its card session ends before the arena is set up anew, empty, for these tests. */
    urdos_card_power_off(&card);
    urdos_crypto_arena_init();
    test_alerts();
    test_trust_public_key();
    test_trust_certificate();
    test_trust_nothing();
    test_paths();
    test_path_steps();
    test_identity_table();
    test_identity_bullet_rfc2818_is_the_default();
    test_identity_bullet_strict();
    test_identity_bullet_rfc2818_takes_a_product_name();
    test_identity_bullet_r1_takes_the_cn();
    test_identity_bullet_pin();
    test_identity_annex_b();
    test_identity_entry_names();
    test_identity_wildcards();
    test_other_usage();
    test_other_critical_extensions();
    test_other_algorithms();
    test_other_validity();
    test_sgp26();
    test_certificate_trust();
    test_trust_data();
    test_malformed();
    test_arena();
    urdos_crypto_arena_init();
    printf("tls policy: %lu questions asked, each twice, the arena given back after each; %lu path verdicts held to OpenSSL\n", asked, held_to_openssl);
}
