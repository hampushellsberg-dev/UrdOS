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
 * UrdOS tests: the revocation check of the TLS certificate policy (core/src/tls_policy.c revocation(); SGP.32 v1.3
 * clause 2.7.3, A107), on the PKI and CRLs tools/vectors/tls_crl.py made with `cryptography`
 * (tests/vectors/tls_crl.inc). The outside reference is OpenSSL: what `openssl verify -crl_check_all` said of each
 * case is a column of that file, and where a case holds no rule of the policy's own the card's verdict is held to it.
 *
 * What the policy is expected to answer is written here, case by case, and never taken from the generator.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/ipae.h"
#include "urdos/platform.h"
#include "urdos/random.h"
#include "urdos/tls_alert.h"
#include "urdos/tls_hooks.h"
#include "urdos/tls_policy.h"

#include "vectors/tls_crl.inc"

#define OK URDOS_TLS_ACCEPTED
#define REVOKED URDOS_TLS_REVOKED
#define NOT_CHECKED URDOS_TLS_NOT_CHECKED

static unsigned long asked;
static unsigned long held_to_openssl;

static urdos_tls_policy policy_of(unsigned id)
{
    const tlscrl_case *c = &TLSCRL_CASE[id];
    urdos_tls_policy policy;

    memset(&policy, 0, sizeof(policy));
    policy.trust = URDOS_TLS_TRUST_CA;
    policy.anchor = c->anchor;
    policy.anchor_len = c->anchor_len;
    policy.identity = URDOS_TLS_IDENTITY_RFC2818;
    policy.host = (const uint8_t *)TLSCRL_HOST;
    policy.host_len = strlen(TLSCRL_HOST);
    policy.has_time = c->time != 0;
    policy.now = TLSCRL_NOW;
    policy.crls = c->crls;
    policy.crls_len = c->crls_len;
    return policy;
}

static size_t chain_of(unsigned id, urdos_tls_certificate chain[TLSCRL_CHAIN_MAX])
{
    unsigned i;

    for (i = 0u; i < TLSCRL_CASE[id].chain_len; i++) {
        chain[i].der = TLSCRL_CASE[id].chain[i].der;
        chain[i].len = TLSCRL_CASE[id].chain[i].len;
    }
    return TLSCRL_CASE[id].chain_len;
}

/*
 * One question, with what holds for every answer: the report says what was returned, the alert is the table's,
 * revocation is "checked" only for an acceptance, and the crypto library has given back all it took.
 */
static urdos_tls_verdict ask(const urdos_tls_policy *policy, const urdos_tls_certificate *chain, size_t len, urdos_tls_report *told)
{
    size_t before = urdos_crypto_arena_used();
    urdos_tls_report report;
    urdos_tls_verdict verdict;

    memset(&report, 0xEE, sizeof(report));
    verdict = urdos_tls_policy_check(policy, chain, len, &report);
    asked++;
    CHECK_EQ_U(report.verdict, verdict);
    CHECK_EQ_U(report.alert, urdos_tls_policy_alert(verdict));
    CHECK(!report.revocation_checked || verdict == OK);
    CHECK(!report.revocation_checked || policy->has_time);
    CHECK_EQ_U(urdos_crypto_arena_used(), before);
    if (told != NULL) {
        *told = report;
    }
    return verdict;
}

/* ---- every case of the file, with the verdict, the certificate it names, and whether revocation was checked ---- */
static void test_cases(void)
{
    static const struct {
        unsigned id;
        urdos_tls_verdict verdict;
        unsigned depth;
        bool checked;
    } expected[] = {
        { TLSCRL_CASE_GOOD, OK, 1u, true },
        { TLSCRL_CASE_LEAF_REVOKED, REVOKED, 0u, false },
        { TLSCRL_CASE_LEAF_NOT_LISTED, OK, 1u, true },
        { TLSCRL_CASE_INTER_REVOKED, REVOKED, 1u, false },
        /* Both listed: the one nearest the leaf is named, whatever order the item holds the CRLs in (as OpenSSL names it). */
        { TLSCRL_CASE_BOTH_REVOKED, REVOKED, 0u, false },
        { TLSCRL_CASE_BOTH_REVOKED_OTHER_ORDER, REVOKED, 0u, false },
        { TLSCRL_CASE_ORDER, REVOKED, 0u, false },
        /* SGP.32 v1.3 clause 2.7.3: "the 'Hold' state is not considered". */
        { TLSCRL_CASE_HOLD, REVOKED, 0u, false },
        { TLSCRL_CASE_MANY, REVOKED, 0u, false },
        { TLSCRL_CASE_LEAF_ROOT_REVOKED, REVOKED, 0u, false },
        /* RFC 5280 clause 5.3.3: an entry names the issuer's certificate; the root's CRL does not revoke the intermediate's. */
        { TLSCRL_CASE_OTHER_ISSUERS_SERIAL, OK, 1u, true },
        { TLSCRL_CASE_INTER_CRL_MISSING, OK, 1u, false },
        { TLSCRL_CASE_ROOT_CRL_MISSING, OK, 1u, false },
        { TLSCRL_CASE_NO_CRLS, OK, 1u, false },
        { TLSCRL_CASE_OTHER_KEY, OK, 1u, false },
        { TLSCRL_CASE_STALE_LISTED, REVOKED, 0u, false },
        { TLSCRL_CASE_STALE_NOT_LISTED, OK, 1u, false },
        { TLSCRL_CASE_FUTURE, OK, 1u, false },
        { TLSCRL_CASE_NO_TIME_LISTED, REVOKED, 0u, false },
        { TLSCRL_CASE_NO_TIME_NOT_LISTED, OK, 1u, false },
        { TLSCRL_CASE_CRITICAL, OK, 1u, false },
        { TLSCRL_CASE_SHA384, OK, 1u, false },
        { TLSCRL_CASE_NO_CRL_SIGN, OK, 1u, false },
        { TLSCRL_CASE_NO_CRL_SIGN_GOOD, OK, 1u, false },
        { TLSCRL_CASE_ANCHOR_INTER_REVOKED, REVOKED, 0u, false },
        { TLSCRL_CASE_ANCHOR_INTER_GOOD, OK, 0u, true },
    };
    unsigned seen[TLSCRL_CASES] = { 0u };
    unsigned revoked = 0u;
    size_t i;

    CHECK_EQ_U(sizeof(expected) / sizeof(expected[0]), TLSCRL_CASES);
    for (i = 0u; i < sizeof(expected) / sizeof(expected[0]); i++) {
        unsigned id = expected[i].id;
        urdos_tls_policy policy = policy_of(id);
        urdos_tls_certificate chain[TLSCRL_CHAIN_MAX];
        size_t len = chain_of(id, chain);
        urdos_tls_report report;
        urdos_tls_verdict verdict = ask(&policy, chain, len, &report);

        CHECK(id < TLSCRL_CASES);
        seen[id]++;
        if (verdict != expected[i].verdict || report.depth != expected[i].depth || report.revocation_checked != expected[i].checked) {
            URDOS_TEST_FAIL("FAILED %s:%d: case %s: verdict %u depth %u checked %d, expected %u %u %d\n", __FILE__, __LINE__,
                            TLSCRL_CASE[id].name, (unsigned)verdict, report.depth, report.revocation_checked,
                            (unsigned)expected[i].verdict, expected[i].depth, expected[i].checked);
        }
        urdos_test_checks++;
        revoked += verdict == REVOKED;
        /* The same question without the CRLs: what the path is without revocation, which every case here accepts. */
        policy.crls = NULL;
        policy.crls_len = 0u;
        CHECK_EQ_U(ask(&policy, chain, len, &report), OK);
        CHECK(!report.revocation_checked);
        if (TLSCRL_CASE[id].own) {
            continue;
        }
        /* OpenSSL: valid when it said so, revoked when it said that. */
        CHECK_EQ_U(expected[i].verdict == OK, TLSCRL_CASE[id].openssl == 1);
        CHECK_EQ_U(expected[i].verdict == REVOKED, TLSCRL_CASE[id].revoked == 1);
        held_to_openssl++;
    }
    for (i = 0u; i < TLSCRL_CASES; i++) {
        CHECK_EQ_U(seen[i], 1u);
    }
    CHECK_EQ_U(revoked, 11u);
}

/* ---- the verdict's alert, and the alert table's row ---- */
static void test_alert(void)
{
    enum { certificate_revoked = 44 };

    CHECK_EQ_U(URDOS_TLS_ALERT_CERTIFICATE_REVOKED, certificate_revoked);
    CHECK_EQ_U(urdos_tls_policy_alert(REVOKED), certificate_revoked);
    CHECK_EQ_U(URDOS_TLS_AD_CERTIFICATE_REVOKED, certificate_revoked);
    CHECK_EQ_U(urdos_tls_alert_sender(certificate_revoked), URDOS_TLS_SENT_POLICY);
    CHECK_EQ_U(REVOKED, URDOS_TLS_VERDICTS - 1u);
}

/* ---- the hook the TLS client calls: a revoked leaf is refused with certificate_revoked, the verdict as the rule ---- */
static void test_hook(void)
{
    urdos_tls_policy policy = policy_of(TLSCRL_CASE_LEAF_REVOKED);
    urdos_tls_der chain[2] = { { TLSCRL_LEAF_REVOKED, sizeof(TLSCRL_LEAF_REVOKED) }, { TLSCRL_INTER, sizeof(TLSCRL_INTER) } };
    urdos_tls_peer peer;
    uint8_t alert = 0u;
    uint16_t rule = 0u;

    memset(&peer, 0, sizeof(peer));
    peer.host = TLSCRL_HOST;
    peer.host_len = strlen(TLSCRL_HOST);
    CHECK_EQ_U(urdos_tls_policy_hook(&policy, &peer, chain, 2u, &alert, &rule), URDOS_TLS_CHECK_REFUSED);
    CHECK_EQ_U(alert, 44u);
    CHECK_EQ_U(rule, REVOKED);
    /* The time the peer brings is the one the CRL is held to when the entry has none. */
    policy = policy_of(TLSCRL_CASE_GOOD);
    policy.has_time = false;
    peer.now = (uint64_t)TLSCRL_NOW;
    chain[0].der = TLSCRL_LEAF;
    chain[0].len = sizeof(TLSCRL_LEAF);
    CHECK_EQ_U(urdos_tls_policy_hook(&policy, &peer, chain, 2u, &alert, &rule), URDOS_TLS_CHECK_ACCEPTED);
}

/* ---- a pin has no issuer whose key could verify a CRL: the CRLs are not read ---- */
static void test_pins(void)
{
    static const uint8_t no_crl_here[] = { 0x30, 0x03, 0x02, 0x01, 0x05 };
    urdos_tls_policy policy = policy_of(TLSCRL_CASE_LEAF_REVOKED);
    urdos_tls_certificate leaf = { TLSCRL_LEAF_REVOKED, sizeof(TLSCRL_LEAF_REVOKED) };
    urdos_tls_report report;

    policy.trust = URDOS_TLS_TRUST_CERTIFICATE;
    policy.anchor = TLSCRL_LEAF_REVOKED;
    policy.anchor_len = sizeof(TLSCRL_LEAF_REVOKED);
    CHECK_EQ_U(ask(&policy, &leaf, 1u, &report), OK);
    CHECK(!report.revocation_checked);
    policy.crls = no_crl_here;
    policy.crls_len = sizeof(no_crl_here);
    CHECK_EQ_U(ask(&policy, &leaf, 1u, &report), OK);
}

/*
 * ---- what the item holds when it is not CRLs one after another: nothing, one octet, a cut header, a length that
 * claims more than there is, every beginning of a CRL, octets that are no SEQUENCE before or after, a CRL changed ----
 */
static void test_damaged(void)
{
    /* At the end of the array, so that a read past what was given runs off it where the sanitizers see it. */
    static uint8_t room[sizeof(TLSCRL_CRL_ROOT) + sizeof(TLSCRL_CRL_INTER_LEAF) + 8u];
    urdos_tls_policy policy = policy_of(TLSCRL_CASE_LEAF_REVOKED);
    urdos_tls_certificate chain[TLSCRL_CHAIN_MAX];
    size_t chain_len = chain_of(TLSCRL_CASE_LEAF_REVOKED, chain);
    const size_t root_len = sizeof(TLSCRL_CRL_ROOT);
    const size_t whole = root_len + sizeof(TLSCRL_CRL_INTER_LEAF);
    urdos_tls_report report;
    size_t len;

    /* Nothing: no pointer, or no octets. */
    policy.crls = NULL;
    policy.crls_len = 5u;
    CHECK_EQ_U(ask(&policy, chain, chain_len, &report), OK);
    policy.crls = TLSCRL_CRL_INTER_LEAF;
    policy.crls_len = 0u;
    CHECK_EQ_U(ask(&policy, chain, chain_len, &report), OK);
    /* One octet, a cut header, a length that claims more. */
    {
        static const uint8_t one[] = { 0x30 };
        static const uint8_t cut[] = { 0x30, 0x82, 0x01 };
        static const uint8_t claims[] = { 0x30, 0x82, 0x7F, 0xFF, 0x30, 0x00 };

        policy.crls = one;
        policy.crls_len = sizeof(one);
        CHECK_EQ_U(ask(&policy, chain, chain_len, &report), OK);
        policy.crls = cut;
        policy.crls_len = sizeof(cut);
        CHECK_EQ_U(ask(&policy, chain, chain_len, &report), OK);
        policy.crls = claims;
        policy.crls_len = sizeof(claims);
        CHECK_EQ_U(ask(&policy, chain, chain_len, &report), OK);
        CHECK(!report.revocation_checked);
    }
    /* Every beginning of the item: the intermediate's CRL revokes once it is whole, never before. */
    memcpy(room + sizeof(room) - whole, TLSCRL_CRL_ROOT, root_len);
    memcpy(room + sizeof(room) - whole + root_len, TLSCRL_CRL_INTER_LEAF, sizeof(TLSCRL_CRL_INTER_LEAF));
    for (len = 0u; len <= whole; len++) {
        uint8_t *at = room + sizeof(room) - len;

        memmove(at, room + sizeof(room) - whole, len);
        policy.crls = at;
        policy.crls_len = len;
        CHECK_EQ_U(ask(&policy, chain, chain_len, &report), (len == whole) ? REVOKED : OK);
        memcpy(room + sizeof(room) - whole, TLSCRL_CRL_ROOT, root_len);
        memcpy(room + sizeof(room) - whole + root_len, TLSCRL_CRL_INTER_LEAF, sizeof(TLSCRL_CRL_INTER_LEAF));
    }
    /* Octets that are no SEQUENCE after the CRLs: what came before is used. Before them: nothing after is read. */
    {
        static uint8_t after[sizeof(TLSCRL_CRL_ROOT) + sizeof(TLSCRL_CRL_INTER_LEAF) + 2u];
        static uint8_t before[2u + sizeof(TLSCRL_CRL_INTER_LEAF)];

        memcpy(after, TLSCRL_CRL_ROOT, root_len);
        memcpy(after + root_len, TLSCRL_CRL_INTER_LEAF, sizeof(TLSCRL_CRL_INTER_LEAF));
        after[whole] = 0x04u;
        after[whole + 1u] = 0x00u;
        policy.crls = after;
        policy.crls_len = sizeof(after);
        CHECK_EQ_U(ask(&policy, chain, chain_len, &report), REVOKED);
        before[0] = 0x04u;
        before[1] = 0x00u;
        memcpy(before + 2u, TLSCRL_CRL_INTER_LEAF, sizeof(TLSCRL_CRL_INTER_LEAF));
        policy.crls = before;
        policy.crls_len = sizeof(before);
        CHECK_EQ_U(ask(&policy, chain, chain_len, &report), OK);
    }
    /* One octet changed anywhere in the CRL: never revoked by it (it does not read, or its signature fails). */
    {
        static uint8_t changed[sizeof(TLSCRL_CRL_INTER_LEAF)];
        unsigned not_revoked = 0u;

        for (len = 0u; len < sizeof(changed); len++) {
            urdos_tls_verdict verdict;

            memcpy(changed, TLSCRL_CRL_INTER_LEAF, sizeof(changed));
            changed[len] ^= 0x01u;
            policy.crls = changed;
            policy.crls_len = sizeof(changed);
            verdict = ask(&policy, chain, chain_len, &report);
            /*
             * The one change that keeps the CRL whole and signed: none. A change in the serial number of the entry gives
             * an entry of another serial under a signature that no longer verifies; a change of a length octet another
             * reading. Each is refused by the signature or the reading.
             */
            CHECK(verdict == OK || verdict == REVOKED);
            not_revoked += verdict == OK;
            CHECK(!report.revocation_checked);
        }
        /* Only the BIT STRING's unused-bits octet and the like may leave it readable and signed: almost every change takes it out. */
        CHECK(not_revoked + 4u >= sizeof(changed));
    }
}

/* ---- the arena: what a CRL of many entries takes, and an arena without room for it ---- */
static void test_arena(void)
{
    static const uint8_t seed[URDOS_RANDOM_SEED_LEN] = { 9 };
    enum { HOGS = URDOS_CRYPTO_ARENA_BYTES / 232u + 1u };
    static urdos_random hogs[HOGS];
    urdos_tls_policy policy = policy_of(TLSCRL_CASE_MANY);
    urdos_tls_certificate chain[TLSCRL_CHAIN_MAX];
    size_t chain_len = chain_of(TLSCRL_CASE_MANY, chain);
    size_t blocks = 0u, peak, without;
    unsigned unchecked = 0u;
    unsigned k;

    if (!urdos_crypto_arena_bounded()) {
        return;                            /* a build for the sanitizers: the C library's heap, no figures */
    }
    urdos_crypto_arena_init();
    policy.crls = NULL;
    policy.crls_len = 0u;
    CHECK_EQ_U(urdos_tls_policy_check(&policy, chain, chain_len, NULL), OK);
    without = urdos_crypto_arena_peak(&blocks);
    urdos_crypto_arena_init();
    policy = policy_of(TLSCRL_CASE_MANY);
    CHECK_EQ_U(urdos_tls_policy_check(&policy, chain, chain_len, NULL), REVOKED);
    peak = urdos_crypto_arena_peak(&blocks);
    printf("crypto arena, the TLS certificate policy: a path of 2 certificates takes at most %zu bytes, with a CRL of %u entries "
           "(%zu octets) %zu bytes in %zu blocks\n", without, TLSCRL_MANY, sizeof(TLSCRL_CRL_INTER_MANY), peak, blocks);
    CHECK(peak + blocks * 8u * sizeof(size_t) < URDOS_CRYPTO_ARENA_BYTES);
    /* Generators that take the arena piece by piece: the answer is the case's, or not checked, and all is given back. */
    for (k = 0u; k < HOGS; k++) {
        size_t used;
        urdos_tls_verdict verdict;
        unsigned j;

        urdos_crypto_arena_init();
        memset(hogs, 0, sizeof(hogs));
        for (j = 0u; j < k; j++) {
            if (!urdos_random_seed(&hogs[j], seed, sizeof(seed))) {
                break;
            }
        }
        used = urdos_crypto_arena_used();
        verdict = urdos_tls_policy_check(&policy, chain, chain_len, NULL);
        CHECK(verdict == REVOKED || verdict == NOT_CHECKED);
        unchecked += verdict == NOT_CHECKED;
        CHECK_EQ_U(urdos_crypto_arena_used(), used);
        while (j-- > 0u) {
            urdos_random_clear(&hogs[j]);
        }
    }
    CHECK(unchecked > 0u);
    urdos_crypto_arena_init();
}

/*
 * ---- the IPAe's check: the CRLs of platform item EIM_TLS_CRL read at the check (core/src/ipae.c urdos_ipae_tls_check) ----
 */
static void test_ipae_item(void)
{
    static uint8_t item[sizeof(TLSCRL_CRL_ROOT) + sizeof(TLSCRL_CRL_INTER_LEAF)];
    urdos_tls_der chain[2] = { { TLSCRL_LEAF_REVOKED, sizeof(TLSCRL_LEAF_REVOKED) }, { TLSCRL_INTER, sizeof(TLSCRL_INTER) } };
    urdos_platform *pf;
    urdos_tls_peer peer;
    uint8_t alert = 0u;
    uint16_t rule = 0u;

    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    pf = test_card_platform();
    CHECK(pf != NULL);
    if (pf == NULL) {
        return;
    }
    card.ipae.policy = policy_of(TLSCRL_CASE_LEAF_REVOKED);
    card.ipae.policy.crls = NULL;   /* what take_trust leaves: the item is the source */
    card.ipae.policy.crls_len = 0u;
    memset(&peer, 0, sizeof(peer));
    peer.host = TLSCRL_HOST;
    peer.host_len = strlen(TLSCRL_HOST);
    /* No item: revocation is not checked, the chain is accepted. */
    CHECK_EQ_U(urdos_ipae_tls_check(&card, &peer, chain, 2u, &alert, &rule), URDOS_TLS_CHECK_ACCEPTED);
    memcpy(item, TLSCRL_CRL_ROOT, sizeof(TLSCRL_CRL_ROOT));
    memcpy(item + sizeof(TLSCRL_CRL_ROOT), TLSCRL_CRL_INTER_LEAF, sizeof(TLSCRL_CRL_INTER_LEAF));
    CHECK(sizeof(item) <= URDOS_IPAE_CRL_MAX);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_put(pf, URDOS_PLATFORM_EIM_TLS_CRL, item, sizeof(item)), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK_EQ_U(urdos_ipae_tls_check(&card, &peer, chain, 2u, &alert, &rule), URDOS_TLS_CHECK_REFUSED);
    CHECK_EQ_U(alert, URDOS_TLS_AD_CERTIFICATE_REVOKED);
    CHECK_EQ_U(rule, REVOKED);
    /* The item is read at each check, not kept: the policy of the session is as it was. */
    CHECK(card.ipae.policy.crls == NULL && card.ipae.policy.crls_len == 0u);
    /* The good leaf under the same CRLs. */
    chain[0].der = TLSCRL_LEAF;
    chain[0].len = sizeof(TLSCRL_LEAF);
    CHECK_EQ_U(urdos_ipae_tls_check(&card, &peer, chain, 2u, &alert, &rule), URDOS_TLS_CHECK_ACCEPTED);
    /* The item cut short: the intermediate's CRL is not whole, and nothing revokes the revoked leaf. */
    chain[0].der = TLSCRL_LEAF_REVOKED;
    chain[0].len = sizeof(TLSCRL_LEAF_REVOKED);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_put(pf, URDOS_PLATFORM_EIM_TLS_CRL, item, sizeof(item) - 1u), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK_EQ_U(urdos_ipae_tls_check(&card, &peer, chain, 2u, &alert, &rule), URDOS_TLS_CHECK_ACCEPTED);
    memset(&card.ipae.policy, 0, sizeof(card.ipae.policy));
    urdos_card_power_off(&card);
}

void test_tls_crl(void);
void test_tls_crl(void)
{
    urdos_card_power_off(&card);
    urdos_crypto_arena_init();
    test_cases();
    test_alert();
    test_hook();
    test_pins();
    test_damaged();
    test_arena();
    urdos_crypto_arena_init();
    test_ipae_item();
    urdos_crypto_arena_init();
    printf("tls crl: %u cases, %lu questions, %lu verdicts held to OpenSSL (openssl verify -crl_check_all)\n", (unsigned)TLSCRL_CASES,
           asked, held_to_openssl);
}
