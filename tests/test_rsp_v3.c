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
 * UrdOS tests: SGP.22 v3.1 beside v2.7: FRP256V1 (A94), the chains of Variants A, B and C (A95), the CRLs and
 * the lower time reference (C18), the ES10 messages and functions of v3.1 (A97), an unused one-time key pair
 * kept for a retry (sweep SGP.32-v1.3-1 r13), the v3.1 CancelSession reasons, and the version the card
 * declares; LoadCRL of SGP.22 v2.7 (C18). Against what is outside the tree: tests/frp256v1.py for FRP256V1,
 * the SGP.26 v3.0.2 test certificates and chains made with Python's cryptography, CRLs made with cryptography,
 * the messages of pySim's SGP.22 v3.1 module (tests/vectors/rsp_v3.inc, written by tools/vectors/rsp_v3.py).
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/ci_info.h"
#include "urdos/crl.h"
#include "urdos/crypto.h"
#include "urdos/es10_profile.h"
#include "urdos/es10_v3.h"
#include "urdos/metadata.h"
#include "urdos/platform.h"
#include "urdos/rsp_pki.h"

#include "vectors/rsp_v3.inc"

/* The encrypted Device Change data of SGP.22 v3.1 clause 5.7.27 (tools/vectors/dc_encrypted.py: pySim and the text model; no SGP.26 material). */
typedef struct {
    urdos_rsp_curve curve;
    const uint8_t *private_key; /* otSK.EUICC.KAeac */
    const uint8_t *public_key;  /* otPK.EUICC.KAeac */
} dc_vector_key;
typedef struct {
    const char *name;
    urdos_rsp_curve curve;
    const uint8_t *request; /* VerifyDeviceChangeRequest, smdpSignature5 64 zero octets */
    size_t request_len;
    unsigned code;   /* urdos_rsp_dc_unprotect's: 0, 6, 7; 0x6A80 the request is not the type */
    unsigned answer; /* VerifyDeviceChange's */
    const uint8_t *plain;
    size_t plain_len;
    bool session;
} dc_vector;
#include "vectors/dc_encrypted.inc"

#define COUNT(table) (sizeof(table) / sizeof((table)[0]))
#define ISD_R "A0000005591010FFFFFFFF8900000100"
#define DECLARE_BOTH "80AA000008A906830107840101"

static bool fixed_blind(void *context, uint8_t *bytes, size_t len)
{
    (void)context;
    memset(bytes, 0x5A, len);
    return true;
}

static urdos_rsp_span span(const uint8_t *data, size_t len)
{
    urdos_rsp_span s = { data, len };

    return s;
}

/* ---- FRP256V1 (A94), held to tests/frp256v1.py ---- */

static void test_frp256v1(void)
{
    urdos_rsp_public_key key;
    urdos_rsp_certificate kept;
    uint8_t signature[URDOS_RSP_SIGNATURE_LEN];
    uint8_t mine[URDOS_RSP_PUBLIC_LEN];
    uint8_t shared[URDOS_RSP_PRIVATE_LEN];
    uint8_t bad[URDOS_RSP_PRIVATE_LEN];
    urdos_rsp_ci_key ci = { V3_FRP_CI_ID, sizeof(V3_FRP_CI_ID), { URDOS_RSP_CURVE_FRP256V1, { 0 } } };
    size_t i;

    CHECK(urdos_rsp_curve_built(URDOS_RSP_CURVE_FRP256V1));
    for (i = 0u; i < COUNT(V3_FRP_VERIFY); i++) {
        key.curve = URDOS_RSP_CURVE_FRP256V1;
        memcpy(key.point, V3_FRP_VERIFY[i].key, sizeof(key.point));
        if (urdos_rsp_signature_verify(&key, V3_FRP_VERIFY[i].message, V3_FRP_VERIFY[i].message_len, NULL, 0u, V3_FRP_VERIFY[i].signature,
                                       URDOS_RSP_SIGNATURE_LEN) != V3_FRP_VERIFY[i].verdict) {
            URDOS_TEST_FAIL("FRP256V1 signature \"%s\": not the verdict of tests/frp256v1.py", V3_FRP_VERIFY[i].name);
        }
    }
    /* The card's deterministic signature is the one FIPS 186-5 Appendix A.3.3 gives, computed again outside. */
    CHECK_EQ_U(urdos_rsp_sign(URDOS_RSP_CURVE_FRP256V1, V3_FRP_PRIVATE, V3_FRP_SIGN_MESSAGE, sizeof(V3_FRP_SIGN_MESSAGE), NULL, 0u, fixed_blind, NULL,
                              signature),
               URDOS_RSP_OK);
    CHECK(memcmp(signature, V3_FRP_SIGN_EXPECTED, sizeof(signature)) == 0);
    /* The key agreement of the BSP on FRP256V1: the public key, and the x coordinate of the shared point. */
    CHECK(urdos_rsp_ecka(URDOS_RSP_CURVE_FRP256V1, V3_FRP_PRIVATE, V3_FRP_PEER_PUBLIC, sizeof(V3_FRP_PEER_PUBLIC), fixed_blind, NULL, mine, shared));
    CHECK(memcmp(mine, V3_FRP_PUBLIC, sizeof(mine)) == 0 && memcmp(shared, V3_FRP_SHARED, sizeof(shared)) == 0);
    /* A private key outside 1 to n - 1: zero and n. */
    memset(bad, 0, sizeof(bad));
    CHECK(!urdos_rsp_ecka(URDOS_RSP_CURVE_FRP256V1, bad, NULL, 0u, fixed_blind, NULL, mine, NULL));
    CHECK(!urdos_rsp_ecka(URDOS_RSP_CURVE_FRP256V1, V3_FRP_N, NULL, 0u, fixed_blind, NULL, mine, NULL));
    CHECK_EQ_U(urdos_rsp_sign(URDOS_RSP_CURVE_FRP256V1, V3_FRP_N, V3_FRP_SIGN_MESSAGE, 1u, NULL, 0u, fixed_blind, NULL, signature), URDOS_RSP_BAD_KEY);
    /* A server certificate on FRP256V1 under a CI on FRP256V1, read without the library's X.509 reader, in both forms of the point. */
    memcpy(ci.key.point, V3_FRP_CI_PUBLIC, sizeof(ci.key.point));
    CHECK_EQ_U(urdos_rsp_certificate_verify(V3_FRP_DPAUTH, sizeof(V3_FRP_DPAUTH), URDOS_RSP_ROLE_DP_AUTH, &ci, 1u, &kept), URDOS_RSP_OK);
    CHECK(kept.key.curve == URDOS_RSP_CURVE_FRP256V1 && memcmp(kept.key.point, V3_FRP_DPAUTH_KEY, sizeof(kept.key.point)) == 0);
    CHECK(kept.oid_len == sizeof(V3_FRP_DPAUTH_OID) && memcmp(kept.oid, V3_FRP_DPAUTH_OID, kept.oid_len) == 0);
    memset(&kept, 0, sizeof(kept));
    CHECK_EQ_U(urdos_rsp_certificate_verify(V3_FRP_DPAUTH_COMPRESSED, sizeof(V3_FRP_DPAUTH_COMPRESSED), URDOS_RSP_ROLE_DP_AUTH, &ci, 1u, &kept),
               URDOS_RSP_OK);
    CHECK(memcmp(kept.key.point, V3_FRP_DPAUTH_KEY, sizeof(kept.key.point)) == 0);
    CHECK_EQ_U(urdos_rsp_certificate_verify(V3_FRP_DPAUTH, sizeof(V3_FRP_DPAUTH), URDOS_RSP_ROLE_DP_PB, &ci, 1u, &kept), URDOS_RSP_ROLE);
    /* Cut, one octet short, and its signature changed. */
    CHECK_EQ_U(urdos_rsp_certificate_verify(V3_FRP_DPAUTH, sizeof(V3_FRP_DPAUTH) - 1u, URDOS_RSP_ROLE_DP_AUTH, &ci, 1u, &kept), URDOS_RSP_MALFORMED);
    {
        uint8_t changed[sizeof(V3_FRP_DPAUTH)];

        memcpy(changed, V3_FRP_DPAUTH, sizeof(changed));
        changed[sizeof(changed) - 1u] ^= 0x01u;
        CHECK_EQ_U(urdos_rsp_certificate_verify(changed, sizeof(changed), URDOS_RSP_ROLE_DP_AUTH, &ci, 1u, &kept), URDOS_RSP_SIGNATURE);
    }
}

/* ---- the policies of SGP.22 v3.1 clause 2.4a.1.0 (A95) ---- */

static void test_policies(void)
{
    /* The page's nineteen OIDs (v3.1 pages 41 and 42), a second writing: arcs below id-rspRole, and what the card does with each. */
    static const struct {
        urdos_rsp_policy policy;
        const char *arcs;
        unsigned use;
    } page[] = {
        { URDOS_RSP_POLICY_CI, "\x00", URDOS_RSP_USE_NONE },                       { URDOS_RSP_POLICY_CI_SUBCA, "\x00\x00", URDOS_RSP_USE_SUBCA },
        { URDOS_RSP_POLICY_EUM, "\x00\x00\x00", URDOS_RSP_USE_NONE },              { URDOS_RSP_POLICY_EUM_SUBCA, "\x00\x00\x00\x00", URDOS_RSP_USE_NONE },
        { URDOS_RSP_POLICY_EUICC, "\x00\x00\x00\x00\x00", URDOS_RSP_USE_NONE },    { URDOS_RSP_POLICY_DP_SUBCA, "\x00\x00\x01", URDOS_RSP_USE_SUBCA },
        { URDOS_RSP_POLICY_DP_TLS, "\x00\x00\x01\x00", URDOS_RSP_USE_NONE },       { URDOS_RSP_POLICY_DP_AUTH, "\x00\x00\x01\x01", URDOS_RSP_USE_LEAF },
        { URDOS_RSP_POLICY_DP_PB, "\x00\x00\x01\x02", URDOS_RSP_USE_LEAF },        { URDOS_RSP_POLICY_DS_SUBCA, "\x00\x00\x02", URDOS_RSP_USE_SUBCA },
        { URDOS_RSP_POLICY_DS_TLS, "\x00\x00\x02\x00", URDOS_RSP_USE_NONE },       { URDOS_RSP_POLICY_DS_AUTH, "\x00\x00\x02\x01", URDOS_RSP_USE_LEAF },
        { URDOS_RSP_POLICY_EUICC_V2, "\x01", URDOS_RSP_USE_NONE },                 { URDOS_RSP_POLICY_EUM_V2, "\x02", URDOS_RSP_USE_NONE },
        { URDOS_RSP_POLICY_DP_TLS_V2, "\x03", URDOS_RSP_USE_NONE },                { URDOS_RSP_POLICY_DP_AUTH_V2, "\x04", URDOS_RSP_USE_LEAF_V2 },
        { URDOS_RSP_POLICY_DP_PB_V2, "\x05", URDOS_RSP_USE_LEAF_V2 },              { URDOS_RSP_POLICY_DS_TLS_V2, "\x06", URDOS_RSP_USE_NONE },
        { URDOS_RSP_POLICY_DS_AUTH_V2, "\x07", URDOS_RSP_USE_LEAF_V2 },
    };
    static const uint8_t ROLE[] = { 0x67, 0x81, 0x12, 0x01, 0x02, 0x01 };
    static const size_t lengths[] = { 1, 2, 3, 4, 5, 3, 4, 4, 4, 3, 4, 4, 1, 1, 1, 1, 1, 1, 1 };
    uint8_t oid[11];
    size_t i;

    CHECK_EQ_U(COUNT(page), URDOS_RSP_POLICIES);
    CHECK_EQ_U(COUNT(page), 19u);
    for (i = 0u; i < COUNT(page); i++) {
        size_t len = urdos_rsp_policy_oid(page[i].policy, oid);

        CHECK(page[i].policy == (urdos_rsp_policy)i);
        CHECK_EQ_U(len, sizeof(ROLE) + lengths[i]);
        CHECK(memcmp(oid, ROLE, sizeof(ROLE)) == 0 && memcmp(&oid[sizeof(ROLE)], page[i].arcs, lengths[i]) == 0);
        CHECK_EQ_U(urdos_rsp_policy_use(page[i].policy), page[i].use);
    }
    CHECK_EQ_U(urdos_rsp_policy_oid(URDOS_RSP_POLICIES, oid), 0u);
    CHECK_EQ_U(urdos_rsp_policy_use(URDOS_RSP_POLICIES), URDOS_RSP_USE_NONE);
}

/* ---- the chains (A95) ---- */

static void test_chains(void)
{
    urdos_rsp_span others[3];
    urdos_rsp_chain chain;
    urdos_rsp_certificate pb;
    uint8_t link;
    size_t i;
    size_t j;
    unsigned accepted = 0u;

    for (i = 0u; i < COUNT(V3_CHAINS); i++) {
        const v3_chain *v = &V3_CHAINS[i];
        urdos_rsp_verdict verdict;

        for (j = 0u; j < 3u; j++) {
            others[j] = span(v->other[j], v->other_len[j]);
        }
        memset(&chain, 0, sizeof(chain));
        link = 0xFFu;
        verdict = urdos_rsp_chain_verify(span(v->leaf, v->leaf_len), others, v->others, v->role, V3_TRUSTED, COUNT(V3_TRUSTED), &chain, &link);
        if (verdict != v->verdict || link != v->link) {
            URDOS_TEST_FAIL("chain \"%s\": verdict %u link %u, expected %u and %u", v->name, (unsigned)verdict, (unsigned)link, (unsigned)v->verdict,
                            (unsigned)v->link);
            continue;
        }
        if (verdict != URDOS_RSP_OK) {
            continue;
        }
        accepted++;
        if (chain.variant != v->variant || (int)chain.ci != v->ci || memcmp(chain.leaf.key.point, v->key, URDOS_RSP_PUBLIC_LEN) != 0 ||
            chain.leaf.oid_len != v->oid_len || memcmp(chain.leaf.oid, v->oid, v->oid_len) != 0 || chain.leaf.role != (uint8_t)v->role ||
            chain.issuer.key_id != chain.leaf.authority_key_id || chain.issuer.key_id_len != chain.leaf.authority_key_id_len) {
            URDOS_TEST_FAIL("chain \"%s\": what is kept is not what cryptography reads", v->name);
        }
    }
    CHECK(accepted >= 20u);
    /* CERT.DPpb.SIG under the key that verified CERT.DPauth.SIG of the same Variant A chain; not under another variant's. */
    others[0] = span(V3_S_DPSUB, sizeof(V3_S_DPSUB));
    CHECK_EQ_U(urdos_rsp_chain_verify(span(V3_S_DPAUTH, sizeof(V3_S_DPAUTH)), others, 1u, URDOS_RSP_ROLE_DP_AUTH, V3_TRUSTED, COUNT(V3_TRUSTED), &chain, NULL),
               URDOS_RSP_OK);
    CHECK_EQ_U(urdos_rsp_leaf_verify(span(V3_S_DPPB, sizeof(V3_S_DPPB)), URDOS_RSP_ROLE_DP_PB, URDOS_RSP_VARIANT_A, &chain.issuer, &pb), URDOS_RSP_OK);
    CHECK(urdos_rsp_same_entity(&chain.leaf, &pb));
    /* SGP.26 makes its DP SubCAs of Variants A and C with one key: Variant C's CERT.DPpb is certified by the same key. */
    CHECK_EQ_U(urdos_rsp_leaf_verify(span(V3_S_DPPB_C, sizeof(V3_S_DPPB_C)), URDOS_RSP_ROLE_DP_PB, URDOS_RSP_VARIANT_A, &chain.issuer, &pb), URDOS_RSP_OK);
    others[0] = span(V3_S_DSSUB, sizeof(V3_S_DSSUB));
    CHECK_EQ_U(urdos_rsp_chain_verify(span(V3_S_DSAUTH, sizeof(V3_S_DSAUTH)), others, 1u, URDOS_RSP_ROLE_DS_AUTH, V3_TRUSTED, COUNT(V3_TRUSTED), &chain, NULL),
               URDOS_RSP_OK);
    CHECK_EQ_U(urdos_rsp_leaf_verify(span(V3_S_DPPB, sizeof(V3_S_DPPB)), URDOS_RSP_ROLE_DP_PB, URDOS_RSP_VARIANT_A, &chain.issuer, &pb), URDOS_RSP_CI_UNKNOWN);
    CHECK_EQ_U(urdos_rsp_leaf_verify(span(V3_S_DPPB, sizeof(V3_S_DPPB)), URDOS_RSP_ROLE_DP_PB, URDOS_RSP_VARIANT_O, &chain.issuer, &pb), URDOS_RSP_ROLE);
    CHECK_EQ_U(urdos_rsp_leaf_verify(span(V3_S_DPPB, sizeof(V3_S_DPPB)), URDOS_RSP_ROLE_DP_PB, URDOS_RSP_VARIANTS, &chain.issuer, &pb), URDOS_RSP_BAD_REQUEST);
    /* Nothing, one octet, a cut header, a length that claims more than there is. */
    CHECK_EQ_U(urdos_rsp_chain_verify(span(NULL, 0u), others, 1u, URDOS_RSP_ROLE_DP_AUTH, V3_TRUSTED, COUNT(V3_TRUSTED), &chain, NULL), URDOS_RSP_BAD_REQUEST);
    CHECK_EQ_U(urdos_rsp_chain_verify(span(V3_S_DPAUTH, 1u), others, 1u, URDOS_RSP_ROLE_DP_AUTH, V3_TRUSTED, COUNT(V3_TRUSTED), &chain, NULL), URDOS_RSP_MALFORMED);
    CHECK_EQ_U(urdos_rsp_chain_verify(span(V3_S_DPAUTH, 3u), others, 1u, URDOS_RSP_ROLE_DP_AUTH, V3_TRUSTED, COUNT(V3_TRUSTED), &chain, NULL), URDOS_RSP_MALFORMED);
    others[0] = span(V3_S_DPSUB, sizeof(V3_S_DPSUB) - 1u);
    CHECK_EQ_U(urdos_rsp_chain_verify(span(V3_S_DPAUTH, sizeof(V3_S_DPAUTH)), others, 1u, URDOS_RSP_ROLE_DP_AUTH, V3_TRUSTED, COUNT(V3_TRUSTED), &chain, NULL),
               URDOS_RSP_MALFORMED);
    CHECK_EQ_U(urdos_rsp_chain_verify(span(V3_S_DPAUTH, sizeof(V3_S_DPAUTH)), NULL, 1u, URDOS_RSP_ROLE_DP_AUTH, V3_TRUSTED, COUNT(V3_TRUSTED), &chain, NULL),
               URDOS_RSP_BAD_REQUEST);
    CHECK_EQ_U(urdos_rsp_chain_verify(span(V3_S_DPAUTH, sizeof(V3_S_DPAUTH)), others, 1u, URDOS_RSP_ROLE_EUM, V3_TRUSTED, COUNT(V3_TRUSTED), &chain, NULL),
               URDOS_RSP_BAD_REQUEST);
    /* The error codes of AuthenticateServer for a chain's verdicts (v3.1 clause 5.7.13). */
    CHECK_EQ_U(urdos_rsp_chain_error(URDOS_RSP_OK, true), 0u);
    CHECK_EQ_U(urdos_rsp_chain_error(URDOS_RSP_CI_UNKNOWN, true), 7u);
    CHECK_EQ_U(urdos_rsp_chain_error(URDOS_RSP_ROLE, true), 5u);
    CHECK_EQ_U(urdos_rsp_chain_error(URDOS_RSP_ROLE, false), 1u);
    CHECK_EQ_U(urdos_rsp_chain_error(URDOS_RSP_MALFORMED, false), 1u);
    CHECK_EQ_U(urdos_rsp_chain_error(URDOS_RSP_SIGNATURE, true), 1u);
    CHECK_EQ_U(urdos_rsp_chain_error(URDOS_RSP_UNSUPPORTED_CURVE, true), 3u);
    CHECK_EQ_U(urdos_rsp_chain_error(URDOS_RSP_NOT_CHECKED, true), 127u);
}

/* ---- the CRLs and the times (C18) ---- */

static void test_fields(void)
{
    urdos_rsp_fields f;

    CHECK(urdos_rsp_certificate_fields(span(V3_CRL_CHAIN_2, sizeof(V3_CRL_CHAIN_2)), &f));
    CHECK(f.ca && f.crl_sign && f.ci_subca && f.crl_points.data != NULL && f.serial.len == 2u && f.serial.data[0] == 0x02u && f.serial.data[1] == 0x01u);
    CHECK(urdos_rsp_certificate_fields(span(V3_CRL_CHAIN_1, sizeof(V3_CRL_CHAIN_1)), &f));
    CHECK(f.ca && f.crl_sign && !f.ci_subca);
    CHECK(urdos_rsp_certificate_fields(span(V3_CRL_CHAIN_0, sizeof(V3_CRL_CHAIN_0)), &f));
    CHECK(!f.ca && !f.crl_sign && !f.ci_subca && f.subject_key_id.len == 20u && f.authority_key_id.len == 20u);
    CHECK(!urdos_rsp_certificate_fields(span(NULL, 0u), &f));
    CHECK(!urdos_rsp_certificate_fields(span(V3_CRL_CHAIN_0, 1u), &f));
    CHECK(!urdos_rsp_certificate_fields(span(V3_CRL_CHAIN_0, 4u), &f));
    CHECK(!urdos_rsp_certificate_fields(span(V3_CRL_CHAIN_0, sizeof(V3_CRL_CHAIN_0) - 1u), &f));
}

static void test_times(void)
{
    uint64_t value;
    size_t i;

    for (i = 0u; i < COUNT(V3_TIMES); i++) {
        value = 0u;
        if (urdos_crl_time(span(V3_TIMES[i].der, V3_TIMES[i].len), &value) != V3_TIMES[i].ok || (V3_TIMES[i].ok && value != V3_TIMES[i].value)) {
            URDOS_TEST_FAIL("time %u: not read as RFC 5280 clause 4.1.2.5 has it", (unsigned)i);
        }
    }
    CHECK(!urdos_crl_time(span(V3_TIMES[0].der, V3_TIMES[0].len), NULL));
}

static void test_crls(void)
{
    /* SGP.22 v3.1 clause 5.7.13's results whole: every code the check gives, a second writing. */
    static const unsigned results[] = { 0, 9, 10, 11, 12, 13, 127 };
    static const unsigned page[] = {
#define X(NAME, VALUE) VALUE,
        URDOS_CRL_RESULTS(X)
#undef X
    };
    urdos_rsp_span chain[3] = { span(V3_CRL_CHAIN_0, sizeof(V3_CRL_CHAIN_0)), span(V3_CRL_CHAIN_1, sizeof(V3_CRL_CHAIN_1)),
                                span(V3_CRL_CHAIN_2, sizeof(V3_CRL_CHAIN_2)) };
    urdos_rsp_span lists[3];
    urdos_crl_times times;
    size_t i;
    size_t j;

    CHECK_EQ_U(COUNT(results), COUNT(page));
    for (i = 0u; i < COUNT(results) && i < COUNT(page); i++) {
        CHECK_EQ_U(page[i], results[i]);
    }
    for (i = 0u; i < COUNT(V3_CRLS); i++) {
        const v3_crl_case *v = &V3_CRLS[i];
        urdos_crl_result result;

        for (j = 0u; j < 3u; j++) {
            lists[j] = span(v->crl[j], v->crl_len[j]);
        }
        memset(&times, 0, sizeof(times));
        times.ltr = v->ltr;
        result = urdos_crl_staple_check(chain, 3u, lists, v->crls, V3_TRUSTED, COUNT(V3_TRUSTED), &times);
        if (result != v->result || times.ltr != v->ltr_after || times.ltr_raised != v->raised) {
            URDOS_TEST_FAIL("CRLs \"%s\": %u with LTR %llu, expected %u with %llu", v->name, (unsigned)result, (unsigned long long)times.ltr,
                            (unsigned)v->result, (unsigned long long)v->ltr_after);
        }
        if (i == 0u) {
            CHECK(times.window_low == V3_CRL_WINDOW_LOW && times.window_high == V3_CRL_WINDOW_HIGH);
        }
    }
    /* The window held against one more certificate of the transaction, and without CRLs. */
    CHECK(urdos_crl_window_holds(chain[0], V3_CRL_WINDOW_LOW, V3_CRL_WINDOW_HIGH));
    CHECK(!urdos_crl_window_holds(chain[0], 20300101000000u, 20310101000000u));
    CHECK(!urdos_crl_window_holds(span(V3_CRL_CHAIN_0, 2u), 0u, UINT64_MAX));
    memset(&times, 0, sizeof(times));
    CHECK_EQ_U(urdos_crl_time_check(chain, 3u, &times), URDOS_CRL_OK);
    times.ltr = 20300101000000u;
    CHECK_EQ_U(urdos_crl_time_check(chain, 3u, &times), URDOS_CRL_INVALID_CERT_OR_CRL_TIME);
    CHECK_EQ_U(urdos_crl_time_check(NULL, 3u, &times), URDOS_CRL_UNDEFINED_ERROR);
    /* Nothing, one octet, a cut header, a length that claims more: no CRL that is one. */
    lists[0] = span(NULL, 0u);
    memset(&times, 0, sizeof(times));
    CHECK_EQ_U(urdos_crl_staple_check(chain, 3u, lists, 1u, V3_TRUSTED, COUNT(V3_TRUSTED), &times), URDOS_CRL_INVALID_CRL_SIGNATURE);
    lists[0] = span(V3_CRLS[0].crl[0], 1u);
    CHECK_EQ_U(urdos_crl_staple_check(chain, 3u, lists, 1u, V3_TRUSTED, COUNT(V3_TRUSTED), &times), URDOS_CRL_INVALID_CRL_SIGNATURE);
    lists[0] = span(V3_CRLS[0].crl[0], 3u);
    CHECK_EQ_U(urdos_crl_staple_check(chain, 3u, lists, 1u, V3_TRUSTED, COUNT(V3_TRUSTED), &times), URDOS_CRL_INVALID_CRL_SIGNATURE);
    lists[0] = span(V3_CRLS[0].crl[0], V3_CRLS[0].crl_len[0] - 1u);
    CHECK_EQ_U(urdos_crl_staple_check(chain, 3u, lists, 1u, V3_TRUSTED, COUNT(V3_TRUSTED), &times), URDOS_CRL_INVALID_CRL_SIGNATURE);
    CHECK_EQ_U(urdos_crl_staple_check(chain, 3u, lists, URDOS_CRL_MAX + 1u, V3_TRUSTED, COUNT(V3_TRUSTED), &times), URDOS_CRL_UNDEFINED_ERROR);
    CHECK_EQ_U(urdos_crl_staple_check(NULL, 3u, lists, 1u, V3_TRUSTED, COUNT(V3_TRUSTED), &times), URDOS_CRL_UNDEFINED_ERROR);
}

/* ---- the ES10 messages of v3.1 (A97), against pySim's v3.1 module ---- */

static bool written_is(urdos_der_out *writer_out, const uint8_t *expected, size_t expected_len)
{
    size_t len = 0u;
    const uint8_t *data = urdos_der_out_data(writer_out, &len);

    return data != NULL && len == expected_len && memcmp(data, expected, len) == 0;
}

/*
 * A347: StoreMetadataRequest's v3.1 members (SGP.22 v3.1 clause 5.5.3, pages 292 to 295):
 * serviceDescription [31], deviceChangeConfiguration [32] and estimatedProfileSize [33]
 * read; lprConfiguration [28] lprNotSupported(23) and a member no version names unknownTlvInMetadata(26)
 * for a v3 peer, both passed over for a v2 peer; Table 4a authorises both under Store Metadata alone.
 */
static void test_store_metadata_v3(void)
{
    static const struct {
        const char *hex;
        bool lpr;
        bool extended;
        uint32_t v3;
    } rows[] = {
        { "BF2510" "5A0A988802214365870921F3" "9100" "9200", false, false, 0u },
        { "BF2512" "5A0A988802214365870921F3" "9100" "9200" "BC00", true, false, URDOS_ES10_REASON_LPR_NOT_SUPPORTED },
        { "BF251D" "5A0A988802214365870921F3" "9100" "9200" "9F1F020780" "BF2000" "9F210200FF", false, false, 0u },
        { "BF2514" "5A0A988802214365870921F3" "9100" "9200" "9F280100", false, true, URDOS_ES10_REASON_UNKNOWN_TLV_IN_METADATA },
        { "BF2516" "5A0A988802214365870921F3" "9100" "9200" "BC00" "9F280100", true, true, URDOS_ES10_REASON_LPR_NOT_SUPPORTED },
    };
    uint8_t data[64];
    urdos_es10_metadata m;
    size_t i;

    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        size_t n = hex_bytes(rows[i].hex, data, sizeof(data));

        CHECK_EQ_U(urdos_es10_metadata_decode(data, n, &m), URDOS_ES10_FINE);
        CHECK(m.has_lpr == rows[i].lpr && m.extended == rows[i].extended);
        CHECK_EQ_U(urdos_rsp_v3_metadata_reason(true, &m), rows[i].v3);
        CHECK_EQ_U(urdos_rsp_v3_metadata_reason(false, &m), URDOS_ES10_REASON_NONE);
    }
    /* A v3.1 member out of its order is a member again (ITU-T X.690 clause 8.9.2): no type, incorrectInputValues as ever. */
    {
        size_t n = hex_bytes("BF2517" "5A0A988802214365870921F3" "9100" "9200" "9F210200FF" "BC00", data, sizeof(data));

        CHECK_EQ_U(urdos_es10_metadata_decode(data, n, &m), URDOS_ES10_NOT_TYPE);
    }
    CHECK(urdos_es10_pir_authorised(URDOS_ES10_BPP_STORE_METADATA, URDOS_ES10_REASON_LPR_NOT_SUPPORTED) &&
          urdos_es10_pir_authorised(URDOS_ES10_BPP_STORE_METADATA, URDOS_ES10_REASON_UNKNOWN_TLV_IN_METADATA) &&
          !urdos_es10_pir_authorised(URDOS_ES10_BPP_LOAD_PROFILE_ELEMENTS, URDOS_ES10_REASON_UNKNOWN_TLV_IN_METADATA));
    printf("A347: StoreMetadata's v3.1 members read, lprNotSupported(23) and unknownTlvInMetadata(26) for a v3 peer, passed over for a v2 peer\n");
}

static void test_es10_v3(void)
{
    static const struct {
        uint8_t number;
        unsigned kind;
    } annex_j[] = { { 0x45, URDOS_ES10_V3_FUNCTION }, { 0x46, URDOS_ES10_V3_ELSEWHERE }, { 0x4A, URDOS_ES10_V3_WRITTEN }, { 0x4B, URDOS_ES10_V3_FUNCTION },
                    { 0x4C, URDOS_ES10_V3_ELSEWHERE }, { 0x4D, URDOS_ES10_V3_FUNCTION }, { 0x60, URDOS_ES10_V3_FUNCTION }, { 0x61, URDOS_ES10_V3_ELSEWHERE },
                    { 0x62, URDOS_ES10_V3_FUNCTION }, { 0x63, URDOS_ES10_V3_WRITTEN } };
    static const uint8_t cancel_v3[] = { 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 27, 28, 29, 30 };
    static const uint8_t cancel_v3_page[] = {
#define X(NAME, VALUE) VALUE,
        URDOS_ES10_V3_CANCEL_REASONS(X)
#undef X
    };
    urdos_es10_v3_authenticate a;
    urdos_es10_v3_signed_request r;
    urdos_es10_cancel_request c;
    urdos_es10_signed response;
    urdos_der_out o;
    uint8_t buffer[512];
    uint8_t request[32];
    uint8_t lowest[3];
    uint8_t highest[3] = { 9, 9, 9 };
    const uint8_t *data;
    size_t len = 0u;
    unsigned tag;
    unsigned known = 0u;
    size_t i;
    urdos_es10_octets txid = { V3_TXID, sizeof(V3_TXID) };
    urdos_es10_octets none = { V3_TXID, 0u };

    /* Annex J (Table 66) from 'BF45' on, whole. */
    for (tag = 0u; tag < 0x100u; tag++) {
        unsigned want = 0u;

        for (i = 0u; i < COUNT(annex_j); i++) {
            want = (annex_j[i].number == tag) ? annex_j[i].kind : want;
        }
        CHECK_EQ_U(urdos_es10_v3_tag_kind(tag), want);
        known += (want != 0u) ? 1u : 0u;
    }
    CHECK_EQ_U(known, 10u);
    for (i = 0u; i < COUNT(V3_AUTHENTICATE); i++) {
        const v3_authenticate *v = &V3_AUTHENTICATE[i];
        urdos_es10_status status = urdos_es10_v3_authenticate_decode(v->der, v->len, &a);

        if (status != v->status) {
            URDOS_TEST_FAIL("AuthenticateServerRequest \"%s\": status %u", v->name, (unsigned)status);
            continue;
        }
        if (status == URDOS_ES10_FINE &&
            ((int)a.v3 != v->v3 || (int)a.crl_stapling_used != v->stapling || a.server_capability != v->capability || (int)a.others_count != v->others ||
             (int)a.crl_count != v->crls || (int)a.ctx_kind != v->ctx || (int)a.transaction_id.length != v->txid ||
             (v->txid == 0) != (a.transaction_id.data == NULL) || (v->ci < 0) != (a.ci_pkid.data == NULL) ||
             (v->ci >= 0 && (int)a.ci_pkid.length != v->ci) || (int)a.ci_pkid_v3.length != v->ci3 ||
             (v->ctx == 1 && a.iccid == NULL))) {
            URDOS_TEST_FAIL("AuthenticateServerRequest \"%s\": not what pySim's v3.1 module wrote into it", v->name);
        }
    }
    /* E3-6: whether CtxParamsForCommonAuthentication had a matchingId (row 0 has one; rows 1 and 2 are other alternatives). */
    CHECK(urdos_es10_v3_authenticate_decode(V3_AUTHENTICATE[0].der, V3_AUTHENTICATE[0].len, &a) == URDOS_ES10_FINE && a.has_matching_id);
    CHECK(urdos_es10_v3_authenticate_decode(V3_AUTHENTICATE[1].der, V3_AUTHENTICATE[1].len, &a) == URDOS_ES10_FINE && !a.has_matching_id);
    CHECK(urdos_es10_v3_authenticate_decode(V3_AUTHENTICATE[2].der, V3_AUTHENTICATE[2].len, &a) == URDOS_ES10_FINE && !a.has_matching_id);
    for (i = 0u; i < COUNT(V3_SIGNED); i++) {
        const v3_signed *v = &V3_SIGNED[i];

        if (urdos_es10_v3_signed_decode(v->tag, v->der, v->len, &r) != URDOS_ES10_FINE || r.transaction_id.length != sizeof(V3_TXID) ||
            memcmp(r.transaction_id.data, V3_TXID, sizeof(V3_TXID)) != 0 || r.signature.length != 64u || (int)r.cc_required != v->cc ||
            (int)(r.hash_cc != NULL) != v->hash || (int)r.encrypted != v->encrypted || (int)r.delete_old_profile != v->delete_old ||
            (int)r.delete_notification_support != v->dn || (int)r.notification_address.length != v->address) {
            URDOS_TEST_FAIL("request \"%s\": not what pySim's v3.1 module wrote into it", v->name);
        }
        /* Under another function's tag, cut, one octet, nothing: not the type. */
        CHECK_EQ_U(urdos_es10_v3_signed_decode(v->tag == 0x45u ? 0x60u : 0x45u, v->der, v->len, &r), URDOS_ES10_BAD);
        CHECK_EQ_U(urdos_es10_v3_signed_decode(v->tag, v->der, v->len - 1u, &r), URDOS_ES10_BAD);
        CHECK_EQ_U(urdos_es10_v3_signed_decode(v->tag, v->der, 1u, &r), URDOS_ES10_BAD);
        CHECK_EQ_U(urdos_es10_v3_signed_decode(v->tag, v->der, 0u, &r), URDOS_ES10_BAD);
        CHECK_EQ_U(urdos_es10_v3_signed_decode(0x46u, v->der, v->len, &r), URDOS_ES10_BAD);
    }
    /* The answers, octet for octet as pySim writes them. */
#define ANSWER(call, expected)                                \
    do {                                                      \
        urdos_der_out_begin(&o, buffer, sizeof(buffer));    \
        CHECK(call);                                          \
        CHECK(written_is(&o, expected, sizeof(expected)));  \
    } while (0)
    ANSWER(urdos_es10_v3_verify_answer(&o, 0x45u, 0u), V3_ANSWER_SMDS_OK);
    ANSWER(urdos_es10_v3_verify_answer(&o, 0x45u, 5u), V3_ANSWER_SMDS_5);
    ANSWER(urdos_es10_v3_verify_answer(&o, 0x60u, 0u), V3_ANSWER_SMDP_OK);
    ANSWER(urdos_es10_v3_verify_answer(&o, 0x60u, 2u), V3_ANSWER_SMDP_2);
    ANSWER(urdos_es10_v3_verify_answer(&o, 0x62u, 0u), V3_ANSWER_RECOVERY_OK);
    ANSWER(urdos_es10_v3_verify_answer(&o, 0x62u, 4u), V3_ANSWER_RECOVERY_4);
    ANSWER(urdos_es10_v3_device_change_answer(&o, NULL, 8u), V3_ANSWER_DC_8);
    ANSWER(urdos_es10_v3_prepare_dc_error(&o, txid, 5u), V3_ANSWER_PDC_5);
    ANSWER(urdos_es10_v3_alert_metadata(&o, (const uint8_t *)"\x98\x00\x10\x32\x54\x76\x98\x10\x32\x14", (const uint8_t *)"\x91\x92", 2u),
           V3_ANSWER_ALERT_METADATA);
    ANSWER(urdos_es10_v3_alert_metadata(&o, NULL, (const uint8_t *)"\x99", 1u), V3_ANSWER_ALERT_METADATA_NO_ICCID);
    ANSWER(urdos_es10_v3_alert_pending(&o, 0u, NULL, 0u), V3_ANSWER_ALERT_POLLING);
    ANSWER(urdos_es10_v3_alert_pending(&o, 1u, NULL, 0u), V3_ANSWER_ALERT_ROOT);
    ANSWER(urdos_es10_v3_alert_pending(&o, 2u, NULL, 0u), V3_ANSWER_ALERT_DEFAULT);
    ANSWER(urdos_es10_v3_alert_pending(&o, 3u, (const uint8_t *)"smds.example.test", 17u), V3_ANSWER_ALERT_EXPLICIT);
    ANSWER(urdos_es10_v3_delete_notification_for_dc(&o, V3_DN_METADATA, sizeof(V3_DN_METADATA), V3_DN_SIGNATURE, sizeof(V3_DN_SIGNATURE)), V3_DN_WHOLE);
#undef ANSWER
    urdos_der_out_begin(&o, buffer, sizeof(buffer));
    CHECK(!urdos_es10_v3_verify_answer(&o, 0x4Bu, 0u) && !urdos_es10_v3_verify_answer(&o, 0x45u, 128u) && !urdos_es10_v3_alert_pending(&o, 4u, NULL, 0u));
    /* verifyDeviceChangeOk is the DeviceChangeData the request had. */
    CHECK_EQ_U(urdos_es10_v3_signed_decode(0x4Bu, V3_SIGNED[2].der, V3_SIGNED[2].len, &r), URDOS_ES10_FINE);
    urdos_der_out_begin(&o, buffer, sizeof(buffer));
    CHECK(urdos_es10_v3_device_change_answer(&o, &r.device_change_data, 0u) && written_is(&o, V3_ANSWER_DC_OK, sizeof(V3_ANSWER_DC_OK)));
    /* authenticateResponseError of v3.1: as pySim writes it; and transactionIdError with an empty transactionId. */
    data = urdos_es10_v3_authenticate_error_encode(buffer, sizeof(buffer), txid, 14u, &len);
    CHECK(data != NULL && len == sizeof(V3_ANSWER_AUTH_ERROR_14) && memcmp(data, V3_ANSWER_AUTH_ERROR_14, len) == 0);
    data = urdos_es10_v3_authenticate_error_encode(buffer, sizeof(buffer), none, 8u, &len);
    CHECK(data != NULL && len == 10u && memcmp(data, "\xBF\x38\x07\xA1\x05\x80\x00\x02\x01\x08", 10u) == 0);
    CHECK(urdos_es10_v3_authenticate_error_encode(buffer, sizeof(buffer), none, 7u, &len) == NULL);
    /* PrepareDeviceChangeResponseOk: the first step with a signature of zeros is pySim's, and euiccSigned3 is what is signed. */
    CHECK(urdos_es10_v3_prepare_dc_ok_begin(&response, buffer, sizeof(buffer), txid, NULL, 0u, (const uint8_t *)"wwwwwwwwwwwwwwwwwwwwwwwwwwwwwwww", 64u));
    CHECK(response.signed_length == sizeof(V3_EUICC_SIGNED3) && memcmp(response.signed_octets, V3_EUICC_SIGNED3, sizeof(V3_EUICC_SIGNED3)) == 0);
    CHECK(response.signature_object_length == 67u);
    {
        uint8_t zeros[64];

        memset(zeros, 0, sizeof(zeros));
        data = urdos_es10_signed_finish(&response, zeros, sizeof(zeros), &len);
        CHECK(data != NULL && len == sizeof(V3_ANSWER_PDC_OK_ZEROS) && memcmp(data, V3_ANSWER_PDC_OK_ZEROS, len) == 0);
    }
    /* CancelSessionReason of v3.1 whole (page 340), each taken as one the type names. */
    CHECK_EQ_U(COUNT(cancel_v3), COUNT(cancel_v3_page));
    for (i = 0u; i < COUNT(cancel_v3) && i < COUNT(cancel_v3_page); i++) {
        CHECK_EQ_U(cancel_v3_page[i], cancel_v3[i]);
        memcpy(request, "\xBF\x41\x06\x80\x01\x01\x81\x01\x00", 9u);
        request[8] = cancel_v3[i];
        CHECK(urdos_es10_cancel_request_decode(request, 9u, &c) == URDOS_ES10_FINE && c.reason_defined && c.reason == cancel_v3[i]);
    }
    request[8] = 26u;
    CHECK(urdos_es10_cancel_request_decode(request, 9u, &c) == URDOS_ES10_FINE && !c.reason_defined);
    /* V2.7 declared to every peer. */
    CHECK(!urdos_rsp_declared_svn(false, lowest, highest) && !urdos_rsp_declared_svn(true, lowest, highest));
    CHECK(lowest[0] == 2u && lowest[1] == 7u && lowest[2] == 0u && highest[0] == 9u);
}

/* ---- sessions on the card: v3.1's AuthenticateServer, its functions, the kept one-time key ---- */

static uint8_t answer[4096];
static size_t answer_len;

/* One ES10 function in STORE DATA blocks on the basic channel, the answer fetched whole (SGP.22 v2.7 clause 5.7.2); the last status word. */
static unsigned es10(const uint8_t *request, size_t len)
{
    uint8_t apdu[5u + 255u];
    size_t at = 0u;
    unsigned block = 0u;
    unsigned sw = 0u;

    answer_len = 0u;
    do {
        size_t n = (len - at > 255u) ? 255u : len - at;

        apdu[0] = 0x80u;
        apdu[1] = 0xE2u;
        apdu[2] = (at + n == len) ? 0x91u : 0x11u;
        apdu[3] = (uint8_t)block++;
        apdu[4] = (uint8_t)n;
        memcpy(&apdu[5], &request[at], n);
        sw = run(apdu, 5u + n);
        at += n;
    } while (at < len && sw == 0x9000u);
    while ((sw & 0xFF00u) == 0x6100u && answer_len + 256u <= sizeof(answer)) {
        uint8_t get[5] = { 0x00u, 0xC0u, 0x00u, 0x00u, (uint8_t)(sw & 0xFFu) };

        sw = run(get, sizeof(get));
        if (out_len >= 2u) {
            memcpy(&answer[answer_len], out, out_len - 2u);
            answer_len += out_len - 2u;
        }
    }
    return sw;
}

/* A DER writer for the requests, from their end. */
static uint8_t req[2048];

typedef struct {
    size_t at; /* where the value written so far begins */
} writer;

static void w_begin(writer *w)
{
    w->at = sizeof(req);
}

static size_t w_mark(const writer *w)
{
    return w->at;
}

static void w_raw(writer *w, const uint8_t *data, size_t len)
{
    w->at -= len;
    if (len > 0u) {
        memmove(&req[w->at], data, len);
    }
}

static void w_head(writer *w, unsigned tag, size_t mark)
{
    size_t len = mark - w->at;
    uint8_t head[6];
    size_t n = 0u;

    if (tag > 0xFFu) {
        head[n++] = (uint8_t)(tag >> 8);
    }
    head[n++] = (uint8_t)tag;
    if (len < 0x80u) {
        head[n++] = (uint8_t)len;
    } else if (len < 0x100u) {
        head[n++] = 0x81u;
        head[n++] = (uint8_t)len;
    } else {
        head[n++] = 0x82u;
        head[n++] = (uint8_t)(len >> 8);
        head[n++] = (uint8_t)len;
    }
    w_raw(w, head, n);
}

static void w_value(writer *w, unsigned tag, const uint8_t *data, size_t len)
{
    size_t mark = w_mark(w);

    w_raw(w, data, len);
    w_head(w, tag, mark);
}

static const uint8_t TXID[16] = { 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0 };
static uint8_t challenge[16];
static uint8_t signature1[64];

static bool server_sign(const uint8_t *key, const uint8_t *data, size_t len, const uint8_t *more, size_t more_len, uint8_t signature[64])
{
    return urdos_rsp_sign(URDOS_RSP_CURVE_P256, key, data, len, more, more_len, fixed_blind, NULL, signature) == URDOS_RSP_OK;
}

static bool get_challenge(void)
{
    static const uint8_t request[] = { 0xBF, 0x2E, 0x00 };

    if (es10(request, sizeof(request)) != 0x9000u || answer_len != 21u || answer[0] != 0xBFu || answer[1] != 0x2Eu) {
        return false;
    }
    memcpy(challenge, &answer[5], sizeof(challenge));
    return true;
}

/* What the v3.1 options of AuthenticateServerRequest are in a test. */
#define AS_STAPLING 0x01u   /* sessionContext with crlStaplingV3Used TRUE, no crlList */
#define AS_CONTEXT 0x02u    /* sessionContext with crlStaplingV3Used FALSE */
#define AS_DC 0x04u         /* ctxParamsForDeviceChange of `iccid` */
#define AS_LONG_TXID 0x08u  /* a transactionId of 17 octets */
#define AS_NO_CI 0x10u      /* no euiccCiPKIdToBeUsed */

/* crlList for the next authenticate(), when not NULL. */
static const uint8_t *staple;
static size_t staple_len;

static unsigned authenticate(const uint8_t *cert, size_t cert_len, const uint8_t *sub, size_t sub_len, const uint8_t *key, const uint8_t *ci_id, unsigned options,
                             const uint8_t *iccid)
{
    static const uint8_t TAC[4] = { 0x35, 0x29, 0x06, 0x11 };
    static const uint8_t SERVER_CHALLENGE[16] = { 0x22 };
    static const char ADDRESS[] = "smdp.example.test";
    writer w;
    size_t all;
    size_t mark;
    size_t signed_at;
    size_t signed_end;
    uint8_t signature[64];
    uint8_t long_txid[17];

    w_begin(&w);
    all = w_mark(&w);
    if (staple != NULL) {
        mark = w_mark(&w);
        w_raw(&w, staple, staple_len);
        w_head(&w, 0xA2u, mark);
    }
    if (sub != NULL) {
        mark = w_mark(&w);
        w_raw(&w, sub, sub_len);
        w_head(&w, 0xA1u, mark);
    }
    mark = w_mark(&w);
    {
        size_t info = w_mark(&w);

        w_value(&w, 0xA1u, NULL, 0u);
        w_value(&w, 0x80u, TAC, sizeof(TAC));
        w_head(&w, 0xA1u, info);
    }
    if ((options & AS_DC) != 0u) {
        w_value(&w, 0x5Au, iccid, 10u);
    }
    w_head(&w, (options & AS_DC) != 0u ? 0xA1u : 0xA0u, mark);
    w_raw(&w, cert, cert_len);
    if ((options & AS_NO_CI) == 0u) {
        w_value(&w, 0x04u, ci_id, 20u);
    }
    /* The signature's place: filled in once serverSigned1 is written below it. */
    memset(signature, 0, sizeof(signature));
    w_value(&w, 0x5F37u, signature, sizeof(signature));
    signed_end = w_mark(&w);
    if ((options & (AS_STAPLING | AS_CONTEXT)) != 0u) {
        size_t context = w_mark(&w);

        w_value(&w, 0x81u, (const uint8_t *)((options & AS_STAPLING) != 0u ? "\xFF" : "\x00"), 1u);
        w_value(&w, 0x80u, (const uint8_t *)"\x03\x01\x00", 3u);
        w_head(&w, 0xA5u, context);
    }
    w_value(&w, 0x84u, SERVER_CHALLENGE, sizeof(SERVER_CHALLENGE));
    w_value(&w, 0x83u, (const uint8_t *)ADDRESS, sizeof(ADDRESS) - 1u);
    w_value(&w, 0x81u, challenge, sizeof(challenge));
    memcpy(long_txid, TXID, sizeof(TXID));
    long_txid[16] = 0x17u;
    w_value(&w, 0x80u, (options & AS_LONG_TXID) != 0u ? long_txid : TXID, (options & AS_LONG_TXID) != 0u ? 17u : 16u);
    w_head(&w, 0x30u, signed_end);
    signed_at = w_mark(&w);
    w_head(&w, 0xBF38u, all);
    if (!server_sign(key, &req[signed_at], signed_end - signed_at, NULL, 0u, signature)) {
        return 0u;
    }
    /* '5F37' and its length are three octets behind serverSigned1. */
    memcpy(&req[signed_end + 3u], signature, sizeof(signature));
    return es10(&req[w.at], sizeof(req) - w.at);
}

/* The error code of an authenticateResponseError, or 0 for authenticateResponseOk (whose euiccSignature1 is kept). */
static unsigned authenticate_code(void)
{
    size_t at;
    size_t len;

    if (answer_len < 8u || answer[0] != 0xBFu || answer[1] != 0x38u) {
        return 0xFFFFu;
    }
    at = (answer[2] == 0x82u) ? 5u : (answer[2] == 0x81u) ? 4u : 3u;
    if (answer[at] == 0xA1u) {
        return answer[answer_len - 1u];
    }
    /* A0, then euiccSigned1, then '5F37 40' and the signature. */
    at += (answer[at + 1u] == 0x82u) ? 4u : (answer[at + 1u] == 0x81u) ? 3u : 2u;
    if (answer[at + 1u] == 0x82u) {
        len = ((size_t)answer[at + 2u] << 8) | answer[at + 3u];
        at += 4u + len;
    } else if (answer[at + 1u] == 0x81u) {
        at += 3u + answer[at + 2u];
    } else {
        at += 2u + answer[at + 1u];
    }
    if (at + 67u > answer_len) {
        return 0xFFFDu;
    }
    if (answer[at] != 0x5Fu || answer[at + 1u] != 0x37u || answer[at + 2u] != 0x40u) {
        return 65534u;
    }
    memcpy(signature1, &answer[at + 3u], sizeof(signature1));
    return 0u;
}

/* A request of VerifySmdpResponse, VerifySmdsResponse, VerifyProfileRecovery or PrepareDeviceChange, signed over its part and the object of `card_signature`. */
static unsigned signed_function(unsigned tag, const uint8_t *key, const uint8_t *txid, const uint8_t *card_signature, bool spoil)
{
    writer w;
    size_t all;
    size_t signed_end;
    size_t signed_at;
    uint8_t signature[64];
    uint8_t object[67];

    w_begin(&w);
    all = w_mark(&w);
    memset(signature, 0, sizeof(signature));
    w_value(&w, 0x5F37u, signature, sizeof(signature));
    signed_end = w_mark(&w);
    if (tag == 0xBF60u) {
        size_t retry = w_mark(&w);

        w_value(&w, 0x81u, (const uint8_t *)"\x09", 1u);
        w_value(&w, 0x80u, (const uint8_t *)"\x05", 1u);
        w_head(&w, 0xA0u, retry);
    } else if (tag == 0xBF45u) {
        size_t list = w_mark(&w);

        w_value(&w, 0xA1u, NULL, 0u);
        w_head(&w, 0xA0u, list);
    } else {
        w_value(&w, 0x01u, (const uint8_t *)"\x00", 1u);
    }
    w_value(&w, 0x80u, txid, 16u);
    w_head(&w, 0x30u, signed_end);
    signed_at = w_mark(&w);
    w_head(&w, tag, all);
    object[0] = 0x5Fu;
    object[1] = 0x37u;
    object[2] = 0x40u;
    memcpy(&object[3], card_signature, 64u);
    if (!server_sign(key, &req[signed_at], signed_end - signed_at, object, sizeof(object), signature)) {
        return 0u;
    }
    if (spoil) {
        signature[10] ^= 0x01u;
    }
    memcpy(&req[signed_end + 3u], signature, sizeof(signature));
    return es10(&req[w.at], sizeof(req) - w.at);
}

static bool answer_is(const char *hex)
{
    uint8_t expected[64];
    size_t n = hex_bytes(hex, expected, sizeof(expected));

    return n == answer_len && memcmp(answer, expected, n) == 0;
}

/* PrepareDownload with the SM-DP+'s binding certificate; bppEuiccOtpk when `otpk` is not NULL. The one-time key the card answers goes to `euicc_otpk`. */
static const uint8_t *prepare_txid = TXID;

static bool prepare_download(const uint8_t *cert, size_t cert_len, const uint8_t *key, const uint8_t *otpk, uint8_t euicc_otpk[65])
{
    writer w;
    size_t all;
    size_t signed_end;
    size_t signed_at;
    uint8_t signature[64];
    uint8_t object[67];
    size_t i;

    w_begin(&w);
    all = w_mark(&w);
    w_raw(&w, cert, cert_len);
    memset(signature, 0, sizeof(signature));
    w_value(&w, 0x5F37u, signature, sizeof(signature));
    signed_end = w_mark(&w);
    if (otpk != NULL) {
        w_value(&w, 0x5F49u, otpk, 65u);
    }
    w_value(&w, 0x01u, (const uint8_t *)"\x00", 1u);
    w_value(&w, 0x80u, prepare_txid, sizeof(TXID));
    w_head(&w, 0x30u, signed_end);
    signed_at = w_mark(&w);
    w_head(&w, 0xBF21u, all);
    object[0] = 0x5Fu;
    object[1] = 0x37u;
    object[2] = 0x40u;
    memcpy(&object[3], signature1, 64u);
    if (!server_sign(key, &req[signed_at], signed_end - signed_at, object, sizeof(object), signature)) {
        return false;
    }
    memcpy(&req[signed_end + 3u], signature, sizeof(signature));
    /* downloadResponseOk: 'BF21', a length of two octets (the answer is over 127), then [0]. */
    if (es10(&req[w.at], sizeof(req) - w.at) != 0x9000u || answer_len < 90u || answer[2] != 0x81u || answer[4] != 0xA0u) {
        return false;
    }
    for (i = 0u; i + 68u <= answer_len; i++) {
        if (answer[i] == 0x5Fu && answer[i + 1u] == 0x49u && answer[i + 2u] == 0x41u) {
            memcpy(euicc_otpk, &answer[i + 3u], 65u);
            return true;
        }
    }
    return false;
}

static unsigned cancel(uint8_t reason)
{
    uint8_t request[24] = { 0xBF, 0x41, 0x15, 0x80, 0x10 };

    memcpy(&request[5], TXID, sizeof(TXID));
    request[21] = 0x81u;
    request[22] = 0x01u;
    request[23] = reason;
    return es10(request, sizeof(request));
}

static void card_with_the_test_cis(void)
{
    uint8_t records[2u * URDOS_PLATFORM_CI_RECORD];

    fresh_on(test_stored_backing(2u), TEST_IMAGE_SECOND_PROFILE);
    memset(records, 0, sizeof(records));
    memcpy(records, V3_S_CI_RECORDS, sizeof(V3_S_CI_RECORDS) < sizeof(records) ? sizeof(V3_S_CI_RECORDS) : sizeof(records));
    test_work_begins();
    CHECK_EQ_U(urdos_platform_put(card.platform, URDOS_PLATFORM_CI_KEYS, records, sizeof(records)), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK_EQ_U(run_hex(DECLARE_BOTH), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R) & 0xFF00u, 0x6100u);
}

static void put_ltr(uint64_t ltr)
{
    uint8_t octets[8];
    size_t i;

    for (i = 0u; i < 8u; i++) {
        octets[i] = (uint8_t)(ltr >> (56u - 8u * i));
    }
    test_work_begins();
    CHECK_EQ_U(urdos_platform_put(card.platform, URDOS_PLATFORM_RSP_LTR, octets, sizeof(octets)), URDOS_PLATFORM_OK);
    test_work_ends();
}

static void test_sessions(void)
{
    uint8_t otpk1[65];
    uint8_t otpk2[65];
    uint8_t kept[200];
    uint8_t wrong[16];
    uint8_t signature3[64];
    urdos_profile_about about;
    size_t len = 0u;
    size_t i;

    card_with_the_test_cis();
    /* Variant A through otherCertsInChain: authenticated, the session a version 3 server's. */
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_DPAUTH_SK, V3_S_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 0u);
    CHECK(card.isdr.session.v3.on && card.isdr.session.v3.variant == URDOS_RSP_VARIANT_A);
    CHECK(urdos_rsp_peer_v3(&card.isdr.session) && !urdos_rsp_peer_v3(NULL));
    /* VerifySmdpResponse: a wrong transaction, then the session is gone ("End the RSP Session in both cases"). */
    memcpy(wrong, TXID, sizeof(wrong));
    wrong[0] ^= 0x01u;
    CHECK_EQ_U(signed_function(0xBF60u, V3_S_DPAUTH_SK, wrong, signature1, false), 0x9000u);
    CHECK(answer_is("BF6003810105"));
    CHECK_EQ_U(signed_function(0xBF60u, V3_S_DPAUTH_SK, TXID, signature1, false), 0x9000u);
    CHECK(answer_is("BF6003810104"));
    /* And when everything holds; a spoilt signature. */
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_DPAUTH_SK, V3_S_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 0u);
    CHECK_EQ_U(signed_function(0xBF60u, V3_S_DPAUTH_SK, TXID, signature1, false), 0x9000u);
    CHECK(answer_is("BF60028000"));
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_DPAUTH_SK, V3_S_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 0u);
    CHECK_EQ_U(signed_function(0xBF62u, V3_S_DPAUTH_SK, TXID, signature1, true), 0x9000u);
    CHECK(answer_is("BF6203810102"));
    /* VerifySmdsResponse after an SM-DP+'s authentication: no SM-DS session. After an SM-DS's: verified. */
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_DPAUTH_SK, V3_S_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(signed_function(0xBF45u, V3_S_DPAUTH_SK, TXID, signature1, false), 0x9000u);
    CHECK(answer_is("BF4503810104"));
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DSAUTH, sizeof(V3_S_DSAUTH), V3_S_DSSUB, sizeof(V3_S_DSSUB), V3_S_DSAUTH_SK, V3_S_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 0u);
    CHECK_EQ_U(signed_function(0xBF45u, V3_S_DSAUTH_SK, TXID, signature1, false), 0x9000u);
    CHECK(answer_is("BF45028000"));
    /* PrepareDeviceChange, then VerifyDeviceChange deleting the second profile, which is disabled. */
    CHECK(urdos_platform_profile_about(card.platform, TEST_SLOT_SECOND, &about) && about.described);
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_DPAUTH_SK, V3_S_CI_ID, AS_DC, about.iccid), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 0u);
    CHECK_EQ_U(signed_function(0xBF4Du, V3_S_DPAUTH_SK, TXID, signature1, false), 0x9000u);
    /* With eacEuiccOtpk the answer is longer than 127 octets: 'BF4D 81 L A0 81 L'. */
    CHECK(answer_len > 150u && answer[0] == 0xBFu && answer[1] == 0x4Du && answer[2] == 0x81u && answer[4] == 0xA0u);
    memcpy(signature3, &answer[answer_len - 64u], sizeof(signature3));
    CHECK(card.isdr.session.v3.dc_prepared && memcmp(card.isdr.session.v3.signature3, signature3, 64u) == 0);
    {
        writer w;
        size_t all;
        size_t signed_end;
        size_t signed_at;
        size_t data;
        uint8_t signature[64];
        uint8_t object[67] = { 0x5F, 0x37, 0x40 };

        w_begin(&w);
        all = w_mark(&w);
        memset(signature, 0, sizeof(signature));
        w_value(&w, 0x5F37u, signature, sizeof(signature));
        signed_end = w_mark(&w);
        {
            size_t choice = w_mark(&w);

            data = w_mark(&w);
            w_value(&w, 0x81u, NULL, 0u);
            w_value(&w, 0x80u, (const uint8_t *)"1$smdp.example.test$DC", 22u);
            w_value(&w, 0x5Au, about.iccid, 10u);
            w_head(&w, 0xA0u, data);
            w_head(&w, 0xA1u, choice);
        }
        w_value(&w, 0x80u, TXID, sizeof(TXID));
        w_head(&w, 0x30u, signed_end);
        signed_at = w_mark(&w);
        w_head(&w, 0xBF4Bu, all);
        memcpy(&object[3], signature3, 64u);
        CHECK(server_sign(V3_S_DPAUTH_SK, &req[signed_at], signed_end - signed_at, object, sizeof(object), signature));
        memcpy(&req[signed_end + 3u], signature, sizeof(signature));
        CHECK_EQ_U(es10(&req[w.at], sizeof(req) - w.at), 0x9000u);
        CHECK(answer_len > 10u && answer[0] == 0xBFu && answer[1] == 0x4Bu && answer[3] == 0xA0u);
    }
    CHECK(!urdos_platform_profile_about(card.platform, TEST_SLOT_SECOND, &about) || !about.described);
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_IDLE);

    /* v3.1's AuthenticateServer refusals. */
    card_with_the_test_cis();
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_DPAUTH_SK, V3_S_CI_ID, AS_LONG_TXID, NULL), 0x9000u);
    CHECK(answer_is("BF3807A10580000201" "08"));
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_DPAUTH_SK, V3_S_CI_ID, AS_STAPLING, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 9u);
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_DPAUTH_SK, V3_S_CI_ID, AS_DC,
                            (const uint8_t *)"\x98\x99\x99\x99\x99\x99\x99\x99\x99\x99"),
               0x9000u);
    CHECK_EQ_U(authenticate_code(), 14u);
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_DPAUTH_SK, V3_S_CI_ID, AS_NO_CI, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 7u);
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_O_DPAUTH, sizeof(V3_S_O_DPAUTH), V3_S_CISUB, sizeof(V3_S_CISUB), V3_S_O_DPAUTH_SK, V3_S_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 1u);
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_O_DPAUTH_SK, V3_S_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 2u);
    /* A lower time reference beyond the certificates: a version 3 server is refused (clause 4.6.3.2), a version 2 server is not (D1). */
    put_ltr(20300101000000u);
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_DPAUTH_SK, V3_S_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 12u);
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_O_DPAUTH, sizeof(V3_S_O_DPAUTH), NULL, 0u, V3_S_O_DPAUTH_SK, V3_S_O_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 0u);
    CHECK(!card.isdr.session.v3.on && !urdos_rsp_peer_v3(&card.isdr.session));

    /* r13: an unused one-time key pair kept at CancelSession postponed, taken again by bppEuiccOtpk for the same SM-DP+. */
    card_with_the_test_cis();
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_DPAUTH_SK, V3_S_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 0u);
    CHECK(prepare_download(V3_S_DPPB, sizeof(V3_S_DPPB), V3_S_DPPB_SK, NULL, otpk1));
    CHECK_EQ_U(cancel(URDOS_ES10_CANCEL_POSTPONED), 0x9000u);
    CHECK(urdos_platform_get(card.platform, URDOS_PLATFORM_RSP_OT_KEY, kept, sizeof(kept), &len) && len == 131u && memcmp(&kept[66], otpk1, 65u) == 0);
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_DPAUTH_SK, V3_S_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 0u);
    CHECK(prepare_download(V3_S_DPPB, sizeof(V3_S_DPPB), V3_S_DPPB_SK, otpk1, otpk2));
    CHECK(memcmp(otpk1, otpk2, 65u) == 0);
    CHECK(memcmp(card.isdr.session.ot_private, &kept[34], 32u) == 0);
    CHECK(!urdos_platform_get(card.platform, URDOS_PLATFORM_RSP_OT_KEY, kept, sizeof(kept), &len) || len == 0u);
    /* Kept again by a new challenge in the middle of the session; another SM-DP+ (Variant O, another OID) does not get it. */
    CHECK(get_challenge());
    CHECK(urdos_platform_get(card.platform, URDOS_PLATFORM_RSP_OT_KEY, kept, sizeof(kept), &len) && len == 131u);
    CHECK_EQ_U(authenticate(V3_S_O_DPAUTH, sizeof(V3_S_O_DPAUTH), NULL, 0u, V3_S_O_DPAUTH_SK, V3_S_O_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 0u);
    CHECK(prepare_download(V3_S_O_DPPB, sizeof(V3_S_O_DPPB), V3_S_O_DPPB_SK, otpk1, otpk2));
    CHECK(memcmp(otpk1, otpk2, 65u) != 0);
    CHECK(urdos_platform_get(card.platform, URDOS_PLATFORM_RSP_OT_KEY, kept, sizeof(kept), &len) && len == 131u && memcmp(&kept[66], otpk1, 65u) == 0);
    /* endUserRejection keeps nothing new; CancelSession with a reason of v3.1 is signed as it came. */
    CHECK_EQ_U(cancel(16u), 0x9000u);
    CHECK(answer_len > 30u && answer[3] == 0xA0u);
    /* EuiccCancelSessionSigned's reason is its third member, [2] by automatic tags. */
    for (i = 0u; i + 3u <= answer_len && !(answer[i] == 0x82u && answer[i + 1u] == 0x01u && answer[i + 2u] == 16u); i++) {
    }
    CHECK(i + 3u <= answer_len);
    CHECK(urdos_platform_get(card.platform, URDOS_PLATFORM_RSP_OT_KEY, kept, sizeof(kept), &len) && memcmp(&kept[66], otpk1, 65u) == 0);
    /* PrepareDownload's invalidTransactionId carries the session's transactionId (v3.1 clause 5.7.5). */
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_DPAUTH_SK, V3_S_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 0u);
    prepare_txid = wrong;
    CHECK(!prepare_download(V3_S_DPPB, sizeof(V3_S_DPPB), V3_S_DPPB_SK, NULL, otpk2));
    prepare_txid = TXID;
    CHECK(answer_len == 26u && answer[0] == 0xBFu && answer[1] == 0x21u && answer[3] == 0xA1u && answer[5] == 0x80u && answer[6] == 0x10u &&
          memcmp(&answer[7], TXID, sizeof(TXID)) == 0 && answer[25] == 0x05u);
    /* CRLs stapled by a version 3 server of Variant O: the lower time reference raised to the CI's CRL's thisUpdate, in the store. */
    CHECK(get_challenge());
    staple = V3_S_O_CRL;
    staple_len = sizeof(V3_S_O_CRL);
    CHECK_EQ_U(authenticate(V3_S_O_DPAUTH, sizeof(V3_S_O_DPAUTH), NULL, 0u, V3_S_O_DPAUTH_SK, V3_S_O_CI_ID, AS_STAPLING, NULL), 0x9000u);
    staple = NULL;
    CHECK_EQ_U(authenticate_code(), 0u);
    CHECK(card.isdr.session.v3.on && card.isdr.session.v3.crl_stapling);
    CHECK(urdos_platform_get(card.platform, URDOS_PLATFORM_RSP_LTR, kept, sizeof(kept), &len) && len == 8u);
    {
        uint64_t ltr = 0u;

        for (i = 0u; i < 8u; i++) {
            ltr = (ltr << 8) | kept[i];
        }
        CHECK(ltr == V3_S_O_CRL_THIS_UPDATE);
    }
    /* A CancelSession in a session that has only been challenged discards it (v3.1 clause 5.7.14). */
    CHECK(get_challenge());
    CHECK_EQ_U(cancel(0u), 0x9000u);
    CHECK(answer_is("BF4103810105"));
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_IDLE);
}

/*
 * A344: the CI_INFO record of each CI key (urdos/ci_info.h), its subject's hash taken from the issuer of the
 * certificate that CI signed among the tests' (CERT.DPSubCA of Variant A, CERT.DPauth of Variant O). `how`: 0 right,
 * 1 the hash spoilt, 2 the hash spoilt and the serial length 0 (a key held before the item: nothing held to it).
 */
static void put_ci_info(unsigned how)
{
    static const struct {
        const uint8_t *octets;
        size_t len;
    } TOPS[] = { { V3_S_DPSUB, sizeof(V3_S_DPSUB) }, { V3_S_O_DPAUTH, sizeof(V3_S_O_DPAUTH) } };
    uint8_t item[1u + 2u * URDOS_CI_INFO_RECORD];
    urdos_rsp_fields f;
    size_t r;
    size_t t;
    unsigned found = 0u;

    memset(item, 0, sizeof(item));
    item[0] = URDOS_CI_INFO_FORMAT;
    for (r = 0u; r < 2u; r++) {
        const uint8_t *key = &V3_S_CI_RECORDS[r * URDOS_PLATFORM_CI_RECORD];
        uint8_t *mine = &item[1u + r * URDOS_CI_INFO_RECORD];

        mine[0] = (uint8_t)((how == 2u) ? 0u : 1u);
        mine[1] = (uint8_t)((how == 2u) ? 0u : 1u);
        mine[URDOS_CI_INFO_OID_AT] = 1u;
        mine[URDOS_CI_INFO_OID_AT + 1u] = 0x01u;
        for (t = 0u; t < sizeof(TOPS) / sizeof(TOPS[0]); t++) {
            if (urdos_rsp_certificate_fields((urdos_rsp_span){ TOPS[t].octets, TOPS[t].len }, &f) && f.authority_key_id.len == key[1] &&
                memcmp(f.authority_key_id.data, &key[2], key[1]) == 0) {
                CHECK(urdos_sha256(f.issuer.data, f.issuer.len, &mine[URDOS_CI_INFO_NAME_AT]));
                found++;
            }
        }
        mine[URDOS_CI_INFO_NAME_AT] = (uint8_t)(mine[URDOS_CI_INFO_NAME_AT] ^ ((how != 0u) ? 1u : 0u));
    }
    CHECK_EQ_U(found, 2u);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_put(card.platform, URDOS_PLATFORM_CI_INFO, item, sizeof(item)), URDOS_PLATFORM_OK);
    test_work_ends();
}

/* A344: the top of each chain held to CI_INFO's subject: a v3 chain, a v2 AuthenticateServer, a v2 PrepareDownload. */
static void test_ci_names(void)
{
    uint8_t otpk[65];

    /* The right names: each passes as without the item. */
    card_with_the_test_cis();
    put_ci_info(0u);
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_DPAUTH_SK, V3_S_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 0u);
    CHECK_EQ_U(cancel(URDOS_ES10_CANCEL_END_USER_REJECTION), 0x9000u);
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_O_DPAUTH, sizeof(V3_S_O_DPAUTH), NULL, 0u, V3_S_O_DPAUTH_SK, V3_S_O_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 0u);
    CHECK(prepare_download(V3_S_O_DPPB, sizeof(V3_S_O_DPPB), V3_S_O_DPPB_SK, NULL, otpk));
    CHECK_EQ_U(cancel(URDOS_ES10_CANCEL_END_USER_REJECTION), 0x9000u);
    /* A v2 session authenticated under the right name; the name spoilt before PrepareDownload: CERT.DPpb refused. */
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_O_DPAUTH, sizeof(V3_S_O_DPAUTH), NULL, 0u, V3_S_O_DPAUTH_SK, V3_S_O_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 0u);
    put_ci_info(1u);
    CHECK(!prepare_download(V3_S_O_DPPB, sizeof(V3_S_O_DPPB), V3_S_O_DPPB_SK, NULL, otpk));
    CHECK(answer_len > 8u && answer[0] == 0xBFu && answer[1] == 0x21u && answer[answer_len - 1u] == 0x01u);
    /* A wrong name: the v3 chain and the v2 server are refused at AuthenticateServer. */
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_DPAUTH_SK, V3_S_CI_ID, 0u, NULL), 0x9000u);
    CHECK(authenticate_code() != 0u && authenticate_code() != 0xFFFFu);
    CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_IDLE);
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_O_DPAUTH, sizeof(V3_S_O_DPAUTH), NULL, 0u, V3_S_O_DPAUTH_SK, V3_S_O_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 1u);
    /* The same wrong hash in records of serial length 0: keys held before the item, nothing held to them. */
    put_ci_info(2u);
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_DPAUTH_SK, V3_S_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 0u);
    CHECK_EQ_U(cancel(URDOS_ES10_CANCEL_END_USER_REJECTION), 0x9000u);
    printf("A344: the issuer at the top of a v3 chain, of a v2 CERT.DPauth and of a v2 CERT.DPpb held to CI_INFO's subject; "
           "a key of serial length 0 not held\n");
}

/* ---- LoadCRL of SGP.22 v2.7 (clause 5.7.12; E1b) on the card, and what a v2 server meets after it ---- */

static bool kept_revoked(const uint8_t *serial, size_t serial_len)
{
    uint8_t kept[URDOS_CRL_KEPT_LEN];

    size_t len = 0u;

    return urdos_platform_get(card.platform, URDOS_PLATFORM_CRL_KEPT, kept, sizeof(kept), &len) && len == sizeof(kept) &&
           urdos_crl_kept_revoked(kept, span(V3_S_O_CI_ID, sizeof(V3_S_O_CI_ID)), span(serial, serial_len));
}

static uint64_t kept_time(void)
{
    uint8_t kept[URDOS_CRL_KEPT_LEN];

    size_t len = 0u;

    return (urdos_platform_get(card.platform, URDOS_PLATFORM_CRL_KEPT, kept, sizeof(kept), &len) && len == sizeof(kept)) ? urdos_crl_kept_time(kept) : 0u;
}

static void test_load_crl(void)
{
    /* LoadCRLResponseError of v2.7 clause 5.7.12 whole, a second writing of the page; and the result type beside it. */
    static const unsigned page[] = { 1, 2, 3, 4, 5, 6, 127 };
    static const unsigned errors[] = {
#define X(NAME, VALUE) VALUE,
        URDOS_ES10_LOAD_CRL_ERRORS(X)
#undef X
    };
    static const unsigned results[] = {
#define X(NAME, VALUE) VALUE,
        URDOS_CRL_LOAD_RESULTS(X)
#undef X
    };
    uint8_t buffer[64];
    uint8_t kept[URDOS_CRL_KEPT_LEN];
    uint8_t parts[URDOS_CRL_PARTS_MAX];
    urdos_crl_loaded loaded;
    urdos_es10_octets crl;
    const uint8_t *encoded;
    size_t len = 0u;
    size_t i;
    unsigned code;

    CHECK_EQ_U(COUNT(errors), COUNT(page));
    CHECK_EQ_U(COUNT(results), COUNT(page) + 1u);
    for (i = 0u; i < COUNT(errors) && i < COUNT(page); i++) {
        CHECK_EQ_U(errors[i], page[i]);
        CHECK_EQ_U(results[i + 1u], page[i]);
        CHECK(urdos_es10_load_crl_error_encode(buffer, sizeof(buffer), page[i], &len) != NULL && len == 6u && buffer[sizeof(buffer) - 6u] == 0xBFu);
    }
    CHECK_EQ_U(results[0], 0u);
    /* No other value is an error the type names. */
    for (code = 0u; code < 256u; code++) {
        bool named = false;

        for (i = 0u; i < COUNT(page); i++) {
            named = named || page[i] == code;
        }
        CHECK((urdos_es10_load_crl_error_encode(buffer, sizeof(buffer), code, &len) != NULL) == named);
    }
    /* missingParts up to the most parts, and an answer without it. */
    for (i = 0u; i < URDOS_CRL_PARTS_MAX; i++) {
        parts[i] = (uint8_t)(i + 1u);
    }
    encoded = urdos_es10_load_crl_ok_encode(buffer, sizeof(buffer), NULL, 0u, &len);
    CHECK(encoded != NULL && len == 5u && memcmp(encoded, "\xBF\x35\x02\xA0\x00", 5u) == 0);
    CHECK(urdos_es10_load_crl_ok_encode(buffer, sizeof(buffer), parts, URDOS_CRL_PARTS_MAX, &len) == NULL);
    {
        uint8_t big[160];

        encoded = urdos_es10_load_crl_ok_encode(big, sizeof(big), parts, URDOS_CRL_PARTS_MAX, &len);
        CHECK(encoded != NULL && len == 3u + 2u + 2u + 3u * URDOS_CRL_PARTS_MAX);
    }
    /* The request: one value, [0] in it; nothing, a cut header, a length that claims more, another tag. */
    CHECK(urdos_es10_load_crl_request_decode(V27_LOAD_CRLS[0].request, V27_LOAD_CRLS[0].request_len, &crl) == URDOS_ES10_FINE && crl.length > 100u);
    CHECK(urdos_es10_load_crl_request_decode(NULL, 0u, &crl) == URDOS_ES10_BAD);
    CHECK(urdos_es10_load_crl_request_decode(V27_LOAD_CRLS[0].request, 1u, &crl) == URDOS_ES10_BAD);
    CHECK(urdos_es10_load_crl_request_decode(V27_LOAD_CRLS[0].request, 3u, &crl) == URDOS_ES10_BAD);
    CHECK(urdos_es10_load_crl_request_decode(V27_LOAD_CRLS[0].request, V27_LOAD_CRLS[0].request_len - 1u, &crl) == URDOS_ES10_BAD);
    CHECK(urdos_es10_load_crl_request_decode((const uint8_t *)"\xBF\x35\x02\x30\x00", 5u, &crl) == URDOS_ES10_BAD);
    CHECK(urdos_es10_load_crl_request_decode((const uint8_t *)"\xBF\x35\x00", 3u, &crl) == URDOS_ES10_BAD);
    /* The CRL reader on what is no CRL: answered invalidCRLFormat, the record untouched. */
    memset(kept, 0x5A, sizeof(kept));
    CHECK_EQ_U(urdos_crl_load(span(NULL, 0u), V3_TRUSTED, COUNT(V3_TRUSTED), kept, &loaded), URDOS_CRL_LOAD_INVALID_CRL_FORMAT);
    CHECK_EQ_U(urdos_crl_load(span((const uint8_t *)"\x30", 1u), V3_TRUSTED, COUNT(V3_TRUSTED), kept, &loaded), URDOS_CRL_LOAD_INVALID_CRL_FORMAT);
    CHECK_EQ_U(urdos_crl_load(span((const uint8_t *)"\x30\x82\x01", 3u), V3_TRUSTED, COUNT(V3_TRUSTED), kept, &loaded), URDOS_CRL_LOAD_INVALID_CRL_FORMAT);
    CHECK_EQ_U(urdos_crl_load(span((const uint8_t *)"\x30\x05\x02\x01", 4u), V3_TRUSTED, COUNT(V3_TRUSTED), kept, &loaded), URDOS_CRL_LOAD_INVALID_CRL_FORMAT);
    CHECK_EQ_U(urdos_crl_load(span(V3_S_O_CRL, sizeof(V3_S_O_CRL)), V3_TRUSTED, COUNT(V3_TRUSTED), NULL, &loaded), URDOS_CRL_LOAD_UNDEFINED_ERROR);
    for (i = 0u; i < sizeof(kept); i++) {
        CHECK(kept[i] == 0x5Au);
    }

    /* On the card: the rows in order, each answer as the clause has it (asn1tools on the library's page), the record after it. */
    card_with_the_test_cis();
    for (i = 0u; i < COUNT(V27_LOAD_CRLS); i++) {
        const v27_load_crl *v = &V27_LOAD_CRLS[i];
        unsigned sw = es10(v->request, v->request_len);

        if (sw != 0x9000u || answer_len != v->answer_len || memcmp(answer, v->answer, answer_len) != 0) {
            URDOS_TEST_FAIL("LoadCRL \"%s\": status %04X, answer of %u octets not the clause's", v->name, sw, (unsigned)answer_len);
        }
        if ((int)kept_revoked(V27_O_AUTH_SERIAL, sizeof(V27_O_AUTH_SERIAL)) != v->auth_revoked ||
            (int)kept_revoked(V27_O_PB_SERIAL, sizeof(V27_O_PB_SERIAL)) != v->pb_revoked || kept_time() != v->ltr) {
            URDOS_TEST_FAIL("LoadCRL \"%s\": the record after it is not what the clause leaves", v->name);
        }
        /* A v2 server whose CERT.DPauth the CI revoked is refused invalidCertificate (clause 4.5.2.2), and accepted again once a delta CRL took it out. */
        if (i + 1u < COUNT(V27_LOAD_CRLS) && v->auth_revoked != V27_LOAD_CRLS[i + 1u].auth_revoked) {
            CHECK(get_challenge());
            CHECK_EQ_U(authenticate(V3_S_O_DPAUTH, sizeof(V3_S_O_DPAUTH), NULL, 0u, V3_S_O_DPAUTH_SK, V3_S_O_CI_ID, 0u, NULL), 0x9000u);
            CHECK_EQ_U(authenticate_code(), v->auth_revoked ? 1u : 0u);
            CHECK(!card.isdr.session.v3.on);
        }
    }
    /* After the rows the CERT.DPpb is revoked: a v2 server's PrepareDownload is refused invalidCertificate (DownloadErrorCode 1). */
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_O_DPAUTH, sizeof(V3_S_O_DPAUTH), NULL, 0u, V3_S_O_DPAUTH_SK, V3_S_O_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 0u);
    CHECK(!prepare_download(V3_S_O_DPPB, sizeof(V3_S_O_DPPB), V3_S_O_DPPB_SK, NULL, kept));
    CHECK(answer_len > 5u && answer[0] == 0xBFu && answer[1] == 0x21u && answer[answer_len - 1u] == 0x01u);
    /* A request that is not LoadCRLRequest: '6A 80' as any ES10 function's (clause 5.7.2). */
    CHECK_EQ_U(es10((const uint8_t *)"\xBF\x35\x02\x30\x00", 5u), 0x6A80u);

    /* A fifth CI key when four have their state (URDOS_CRL_KEPT_CIS): notEnoughMemorySpace before step 1, the record as it was. */
    CHECK(urdos_es10_load_crl_request_decode(V27_OTHER_CRL_REQUEST, sizeof(V27_OTHER_CRL_REQUEST), &crl) == URDOS_ES10_FINE);
    memset(kept, 0, sizeof(kept));
    for (i = 0u; i < URDOS_CRL_KEPT_CIS; i++) {
        uint8_t *state = &kept[URDOS_CRL_KEPT_TIME + i * URDOS_CRL_STATE_LEN];

        state[0] = 1u;
        state[1] = 20u;
        memset(&state[2], 0x30 + (int)i, 20u);
    }
    {
        uint8_t before[URDOS_CRL_KEPT_LEN];

        memcpy(before, kept, sizeof(kept));
        CHECK_EQ_U(urdos_crl_load(span(crl.data, crl.length), V3_TRUSTED, COUNT(V3_TRUSTED), kept, &loaded), URDOS_CRL_LOAD_NOT_ENOUGH_MEMORY_SPACE);
        CHECK(!loaded.time_raised && !loaded.kept_changed && memcmp(kept, before, sizeof(kept)) == 0);
    }

    /* A fresh card: no record, a v2 server accepted; a CRL that revokes neither certificate: a download goes through. */
    card_with_the_test_cis();
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_O_DPAUTH, sizeof(V3_S_O_DPAUTH), NULL, 0u, V3_S_O_DPAUTH_SK, V3_S_O_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 0u);
    CHECK_EQ_U(cancel(URDOS_ES10_CANCEL_END_USER_REJECTION), 0x9000u);
    CHECK_EQ_U(es10(V27_OTHER_CRL_REQUEST, sizeof(V27_OTHER_CRL_REQUEST)), 0x9000u);
    CHECK(answer_len == sizeof(V27_OK_ANSWER) && memcmp(answer, V27_OK_ANSWER, answer_len) == 0);
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_O_DPAUTH, sizeof(V3_S_O_DPAUTH), NULL, 0u, V3_S_O_DPAUTH_SK, V3_S_O_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 0u);
    CHECK(prepare_download(V3_S_O_DPPB, sizeof(V3_S_O_DPPB), V3_S_O_DPPB_SK, NULL, kept));
    CHECK_EQ_U(cancel(URDOS_ES10_CANCEL_END_USER_REJECTION), 0x9000u);
    /* A CRL whose thisUpdate is past the CERT.DPauth's notAfter: that certificate has expired (clause 4.6.3; E1b D10). */
    CHECK_EQ_U(es10(V27_EXPIRY_CRL_REQUEST, sizeof(V27_EXPIRY_CRL_REQUEST)), 0x9000u);
    CHECK(answer_len == sizeof(V27_OK_ANSWER) && memcmp(answer, V27_OK_ANSWER, answer_len) == 0);
    CHECK(kept_time() == V27_EXPIRY_TIME && !kept_revoked(V27_O_AUTH_SERIAL, sizeof(V27_O_AUTH_SERIAL)));
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_O_DPAUTH, sizeof(V3_S_O_DPAUTH), NULL, 0u, V3_S_O_DPAUTH_SK, V3_S_O_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(authenticate_code(), 1u);
}

static const dc_vector_key *dc_key(urdos_rsp_curve curve)
{
    size_t i;

    for (i = 0u; i < COUNT(dc_vector_keys); i++) {
        if (dc_vector_keys[i].curve == curve) {
            return &dc_vector_keys[i];
        }
    }
    return NULL;
}

/* Where `needle` stands in the answer from `from` on; answer_len when it does not. */
static size_t answer_find(const uint8_t *needle, size_t len, size_t from)
{
    size_t at;

    for (at = from; len > 0u && at + len <= answer_len; at++) {
        if (memcmp(&answer[at], needle, len) == 0) {
            return at;
        }
    }
    return answer_len;
}

/*
 * The members VerifyDeviceChange owes back for a plaintext: the content of an 'A0' or a '30' that spans it, or the
 * plaintext itself (core/src/rsp_session.c dc_members, the three readings of clause 5.7.27); written as the clause's
 * answer 'BF4B' { verifyDeviceChangeOk [0] DeviceChangeData }.
 */
static size_t dc_expected(const dc_vector *v, uint8_t *written_to, size_t cap)
{
    const uint8_t *m = v->plain;
    size_t m_len = v->plain_len;
    size_t inner;
    size_t at = 0u;

    if (m_len > 2u && (m[0] == 0xA0u || m[0] == 0x30u)) {
        size_t head = (m[1] == 0x81u) ? 3u : 2u;

        m += head;
        m_len -= head;
    }
    inner = 2u + ((m_len > 127u) ? 1u : 0u) + m_len;
    if (cap < inner + 5u || m_len > 255u) {
        return 0u;
    }
    written_to[at++] = 0xBFu;
    written_to[at++] = 0x4Bu;
    if (inner > 127u) {
        written_to[at++] = 0x81u;
    }
    written_to[at++] = (uint8_t)inner;
    written_to[at++] = 0xA0u;
    if (m_len > 127u) {
        written_to[at++] = 0x81u;
    }
    written_to[at++] = (uint8_t)m_len;
    memcpy(&written_to[at], m, m_len);
    return at + m_len;
}

static void test_dc_encrypted(void)
{
    static const uint8_t ADDRESS[] = "smdp.example.test";
    static const uint8_t OTHER[] = "other.example.test";
    /* NotificationConfigurationInfo's content (SGP.22 v2.7 clause 5.5.3): notificationDelete(3) to ADDRESS, then to OTHER. */
    static const uint8_t CONFIG[] = { 0x30, 0x17, 0x80, 0x02, 0x04, 0x10, 0x81, 0x11, 's', 'm', 'd', 'p', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't',
                                      0x30, 0x18, 0x80, 0x02, 0x04, 0x10, 0x81, 0x12, 'o', 't', 'h', 'e', 'r', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't' };
    static uint8_t plain[URDOS_ISDR_WORK_MAX - URDOS_RSP_DC_WORK];
    /* The work room with 32 octets behind it that the function never writes. */
    static uint8_t work[URDOS_RSP_DC_WORK + 32u];
    const dc_vector *good = &dc_vectors[0];
    urdos_es10_v3_signed_request r;
    urdos_es10_v3_signed_request g;
    uint8_t eid[16];
    uint8_t expected[300];
    size_t len = 0u;
    size_t i;
    unsigned code;
    unsigned wiped_checked = 0u;

    CHECK(hex_bytes(TEST_EID, eid, sizeof(eid)) == sizeof(eid));
    CHECK_EQ_U(urdos_es10_v3_signed_decode(0x4Bu, good->request, good->request_len, &g), URDOS_ES10_FINE);
    CHECK(g.encrypted && g.key_type == 0x88u && g.key_length == 0x10u && g.host_id.length == 8u && g.smdp_otpk.length == 65u && g.segments.length > 16u);

    /* Each vector through the codec and urdos_rsp_dc_unprotect with the vector's otSK.EUICC.KAeac. */
    for (i = 0u; i < COUNT(dc_vectors); i++) {
        const dc_vector *v = &dc_vectors[i];
        const dc_vector_key *k = dc_key(v->curve);
        urdos_es10_status status = urdos_es10_v3_signed_decode(0x4Bu, v->request, v->request_len, &r);

        if (k == NULL) {
            URDOS_TEST_FAIL("dc \"%s\": no key of its curve", v->name);
            continue;
        }
        if (v->code == 0x6A80u) {
            /* Not the type: refused by the codec. Its segments, handed to the function as the first vector's place has them, are invalidData by the function's own tag check. */
            CHECK_EQ_U(status, URDOS_ES10_BAD);
            r = g;
            r.segments.data = v->request + (g.segments.data - good->request);
            r.segments.length = v->request_len - 67u - (size_t)(g.segments.data - good->request);
            code = urdos_rsp_dc_unprotect((uint8_t)v->curve, k->private_key, &r, eid, sizeof(eid), fixed_blind, NULL, work, URDOS_RSP_DC_WORK, plain, sizeof(plain),
                                          &len);
            if (code != 7u || len != 0u) {
                URDOS_TEST_FAIL("dc \"%s\": %u, not invalidData", v->name, code);
            }
            continue;
        }
        if (status != URDOS_ES10_FINE || !r.encrypted) {
            URDOS_TEST_FAIL("dc \"%s\": the request does not decode", v->name);
            continue;
        }
        memset(plain, 0xEE, sizeof(plain));
        memset(work, 0xCC, sizeof(work));
        code = urdos_rsp_dc_unprotect((uint8_t)v->curve, k->private_key, &r, eid, sizeof(eid), fixed_blind, NULL, work, URDOS_RSP_DC_WORK, plain, sizeof(plain),
                                      &len);
        if (code != v->code || (code == 0u && (len != v->plain_len || memcmp(plain, v->plain, len) != 0)) || (code != 0u && len != 0u)) {
            URDOS_TEST_FAIL("dc \"%s\": %u and %u octets, not %u and the vector's plaintext", v->name, code, (unsigned)len, v->code);
        }
        /* Nothing written past the work room; no plaintext left in it; after a failure none left where the plaintext goes. */
        {
            size_t j;
            bool past = true;
            bool clean = true;

            for (j = URDOS_RSP_DC_WORK; j < sizeof(work); j++) {
                past = past && work[j] == 0xCCu;
            }
            for (j = 0u; j < 16u && code != 0u; j++) {
                clean = clean && (plain[j] == 0x00u || plain[j] == 0xEEu);
            }
            for (j = URDOS_BSP_HEAD; code == 0u && j + 16u <= URDOS_RSP_DC_WORK && v->plain_len >= 16u; j++) {
                clean = clean && memcmp(&work[j], v->plain, 16u) != 0;
            }
            if (!past || !clean) {
                URDOS_TEST_FAIL("dc \"%s\": written past the work room, or plaintext left behind", v->name);
            }
        }
    }
    /* The work room it is given and the room for the plaintext: too little of either is invalidData, never a write past them. */
    CHECK_EQ_U(urdos_es10_v3_signed_decode(0x4Bu, good->request, good->request_len, &r), URDOS_ES10_FINE);
    CHECK_EQ_U(urdos_rsp_dc_unprotect(URDOS_RSP_CURVE_P256, dc_key(URDOS_RSP_CURVE_P256)->private_key, &r, eid, sizeof(eid), fixed_blind, NULL, work,
                                      URDOS_RSP_DC_WORK - 1u, plain, sizeof(plain), &len),
               7u);
    CHECK_EQ_U(urdos_rsp_dc_unprotect(URDOS_RSP_CURVE_P256, dc_key(URDOS_RSP_CURVE_P256)->private_key, &r, eid, sizeof(eid), fixed_blind, NULL, work,
                                      URDOS_RSP_DC_WORK, plain, good->plain_len - 1u, &len),
               7u);
    CHECK_EQ_U(urdos_rsp_dc_unprotect(URDOS_RSP_CURVE_P256, dc_key(URDOS_RSP_CURVE_P256)->private_key, &r, eid, sizeof(eid), fixed_blind, NULL, work,
                                      URDOS_RSP_DC_WORK, plain, good->plain_len, &len),
               0u);
    /* The key of the other curve: no agreement, invalidData. */
    CHECK_EQ_U(urdos_rsp_dc_unprotect(URDOS_RSP_CURVE_BRAINPOOL_P256R1, dc_key(URDOS_RSP_CURVE_BRAINPOOL_P256R1)->private_key, &r, eid, sizeof(eid),
                                      fixed_blind, NULL, work, URDOS_RSP_DC_WORK, plain, sizeof(plain), &len),
               7u);
    /* euiccSigned3 with eacEuiccOtpk (clause 5.7.26): { transactionId [0], '5F49' otPK.EUICC.KAeac, hashCc } in that order. */
    {
        urdos_es10_signed response;
        urdos_es10_octets txid = { TXID, sizeof(TXID) };
        uint8_t buffer[400];
        uint8_t point[65];

        memset(point, 0x04, sizeof(point));
        CHECK(urdos_es10_v3_prepare_dc_ok_begin(&response, buffer, sizeof(buffer), txid, point, sizeof(point), NULL, 64u));
        CHECK(response.signed_length == 2u + 18u + 3u + 65u && response.signed_octets[0] == 0x30u && memcmp(&response.signed_octets[20], "\x5F\x49\x41", 3u) == 0 &&
              memcmp(&response.signed_octets[23], point, sizeof(point)) == 0);
        CHECK(urdos_es10_v3_prepare_dc_ok_begin(&response, buffer, sizeof(buffer), txid, point, sizeof(point), (const uint8_t *)"hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh", 64u));
        CHECK(response.signed_length == 2u + 18u + 3u + 65u + 34u && memcmp(&response.signed_octets[20], "\x5F\x49\x41", 3u) == 0 &&
              memcmp(&response.signed_octets[88], "\x04\x20hh", 4u) == 0);
        CHECK(!urdos_es10_v3_prepare_dc_ok_begin(&response, buffer, sizeof(buffer), txid, point, 0u, NULL, 64u));
    }
    /* The codec: the hostId's tag changed, keyLen's tag changed: not the type. */
    {
        uint8_t copy[300];
        size_t crt = (size_t)(g.host_id.data - good->request) - 2u; /* '84' of the hostId */

        memcpy(copy, good->request, good->request_len);
        copy[crt] = 0x85u;
        CHECK_EQ_U(urdos_es10_v3_signed_decode(0x4Bu, copy, good->request_len, &r), URDOS_ES10_BAD);
        memcpy(copy, good->request, good->request_len);
        copy[crt - 3u] = 0x82u; /* keyLen [1] ('81 01 10' in front of the hostId) made [2] */
        CHECK_EQ_U(urdos_es10_v3_signed_decode(0x4Bu, copy, good->request_len, &r), URDOS_ES10_BAD);
    }

    /* In a session: PrepareDeviceChange makes otPK.EUICC.KAeac on CERT.DPauth.SIG's curve, VerifyDeviceChange takes the data. */
    for (i = 0u; i < COUNT(dc_vectors); i++) {
        const dc_vector *v = &dc_vectors[i];
        urdos_profile_about about;
        uint8_t object[67] = { 0x5F, 0x37, 0x40 };
        uint8_t signature[64];
        uint8_t otpk_object[3u + 65u] = { 0x5F, 0x49, 0x41 };
        urdos_es10_profile profile;
        size_t signed_at;
        size_t at;
        bool deletes;
        bool last;
        bool configured;
        const uint8_t *mark;

        if (!v->session) {
            continue;
        }
        card_with_the_test_cis();
        /* The profile's notificationConfigurationInfo, but for one vector: the one to notificationAddress is made without it too. */
        configured = strcmp(v->name, "the members alone") != 0;
        memset(&profile, 0, sizeof(profile));
        profile.present = URDOS_ES10_HAS_NOTIFICATIONS;
        profile.notifications = CONFIG;
        profile.notifications_len = sizeof(CONFIG);
        if (configured) {
            test_work_begins();
            CHECK_EQ_U(urdos_metadata_store(test_card_platform(), TEST_SLOT_SECOND, &profile, (uint8_t)URDOS_RSP_CURVE_P256), URDOS_PLATFORM_OK);
            test_work_ends();
        }
        CHECK(urdos_platform_profile_about(card.platform, TEST_SLOT_SECOND, &about) && about.described);
        CHECK(get_challenge());
        CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_DPAUTH_SK, V3_S_CI_ID, AS_DC, about.iccid), 0x9000u);
        CHECK_EQ_U(authenticate_code(), 0u);
        CHECK_EQ_U(signed_function(0xBF4Du, V3_S_DPAUTH_SK, TXID, signature1, false), 0x9000u);
        /* euiccSigned3 { transactionId [0], eacEuiccOtpk '5F49' the session's otPK.EUICC.KAeac, ... }: a point of the server's curve. */
        memcpy(&otpk_object[3], card.isdr.session.ot_public, 65u);
        CHECK(card.isdr.session.ot_public[0] == 0x04u && answer_find(otpk_object, sizeof(otpk_object), 0u) < answer_len);
        {
            uint8_t again[65];

            CHECK(urdos_rsp_ecka(URDOS_RSP_CURVE_P256, card.isdr.session.ot_private, NULL, 0u, fixed_blind, NULL, again, NULL) &&
                  memcmp(again, card.isdr.session.ot_public, 65u) == 0);
        }
        memcpy(&object[3], &answer[answer_len - 64u], 64u);
        /* The test's seam: the session's otSK.EUICC.KAeac is the vector's, so that the vector's sequenceOf87 is for this card. */
        memcpy(card.isdr.session.ot_private, dc_key(URDOS_RSP_CURVE_P256)->private_key, 32u);
        memcpy(req, v->request, v->request_len);
        CHECK_EQ_U(urdos_es10_v3_signed_decode(0x4Bu, req, v->request_len, &r), URDOS_ES10_FINE);
        signed_at = (size_t)(r.signed_part.data - req);
        CHECK(server_sign(V3_S_DPAUTH_SK, &req[signed_at], r.signed_part.length, object, sizeof(object), signature));
        memcpy(&req[v->request_len - 64u], signature, sizeof(signature));
        CHECK_EQ_U(es10(req, v->request_len), 0x9000u);
        deletes = v->answer == 0u && v->plain_len > 0u && answer_find((const uint8_t *)"\x81\x00", 2u, 0u) < answer_len;
        if (v->answer != 0u) {
            uint8_t refused[6] = { 0xBF, 0x4B, 0x03, 0x81, 0x01, 0x00 };

            refused[5] = (uint8_t)v->answer;
            if (answer_len != sizeof(refused) || memcmp(answer, refused, sizeof(refused)) != 0) {
                URDOS_TEST_FAIL("dc session \"%s\": not verifyDeviceChangeError %u", v->name, v->answer);
            }
            CHECK(urdos_platform_profile_about(card.platform, TEST_SLOT_SECOND, &about) && about.described);
        } else {
            len = dc_expected(v, expected, sizeof(expected));
            if (len == 0u || answer_len != len || memcmp(answer, expected, len) != 0) {
                URDOS_TEST_FAIL("dc session \"%s\": the answer is not verifyDeviceChangeOk with the plaintext's members", v->name);
            }
            deletes = answer_find((const uint8_t *)"\x81\x00", 2u, 0u) < answer_len;
            CHECK(deletes == !(urdos_platform_profile_about(card.platform, TEST_SLOT_SECOND, &about) && about.described));
        }
        CHECK_EQ_U(card.isdr.session.state, URDOS_RSP_IDLE);
        /*
         * No plaintext left in the ISD-R's work buffer: the 16 octets of activationCodeForDc that end "$DC-ENC", which no
         * Notification carries (the iccid and the address are in the Delete Notification made there).
         */
        mark = NULL;
        for (at = 0u; at + 7u <= v->plain_len; at++) {
            if (at >= 9u && memcmp(v->plain + at, "$DC-ENC", 7u) == 0) {
                mark = v->plain + at + 7u - 16u;
                break;
            }
        }
        wiped_checked += mark != NULL ? 1u : 0u;
        for (at = 0u; mark != NULL && at + 16u <= sizeof(card.isdr.work); at++) {
            if (memcmp(&card.isdr.work[at], mark, 16u) == 0) {
                URDOS_TEST_FAIL("dc session \"%s\": plaintext left in the work buffer at %u", v->name, (unsigned)at);
                break;
            }
        }
        /*
         * The Delete Notifications (ListNotification): with deleteNotificationForDcSupport and notificationAddress, OTHER as
         * configured and the one to ADDRESS last and once; without the support, both in the configuration's order.
         */
        last = deletes && answer_find((const uint8_t *)"\x82\x00", 2u, 0u) < answer_len && answer_find(ADDRESS, sizeof(ADDRESS) - 1u, 0u) < answer_len;
        CHECK_EQ_U(es10((const uint8_t *)"\xBF\x28\x00", 3u), 0x9000u);
        at = answer_find(OTHER, sizeof(OTHER) - 1u, 0u);
        {
            size_t mine = answer_find(ADDRESS, sizeof(ADDRESS) - 1u, 0u);
            bool once = answer_find(ADDRESS, sizeof(ADDRESS) - 1u, mine + 1u) == answer_len && answer_find(OTHER, sizeof(OTHER) - 1u, at + 1u) == answer_len;

            if (!deletes) {
                CHECK(at == answer_len && mine == answer_len);
            } else if (!configured) {
                CHECK(at == answer_len && (last ? (mine < answer_len && once) : mine == answer_len));
            } else if (last) {
                CHECK(at < mine && mine < answer_len && once && answer_find((const uint8_t *)"\xBF\x2F", 2u, mine) == answer_len);
            } else {
                CHECK(mine < at && at < answer_len && once);
            }
        }
    }

    /* noSession: VerifyDeviceChange with encrypted data and no PrepareDeviceChange in the session. */
    card_with_the_test_cis();
    CHECK(get_challenge());
    CHECK_EQ_U(authenticate(V3_S_DPAUTH, sizeof(V3_S_DPAUTH), V3_S_DPSUB, sizeof(V3_S_DPSUB), V3_S_DPAUTH_SK, V3_S_CI_ID, 0u, NULL), 0x9000u);
    CHECK_EQ_U(es10(good->request, good->request_len), 0x9000u);
    CHECK(answer_is("BF4B03810104"));
    /* The work buffer was looked at after most of the session vectors. */
    CHECK(wiped_checked >= 6u);
    printf("SGP.22 v3.1 clause 5.7.27: %u requests with encryptedDeviceChangeData (pySim and the text model of tools/vectors/dc_encrypted.py), "
           "each through the codec and the unprotection, the session ones through PrepareDeviceChange and VerifyDeviceChange, the Delete "
           "Notification to notificationAddress last\n",
           (unsigned)COUNT(dc_vectors));
}

void test_rsp_v3(void)
{
    test_frp256v1();
    test_policies();
    test_chains();
    test_fields();
    test_times();
    test_crls();
    test_es10_v3();
    test_store_metadata_v3();
    test_sessions();
    test_ci_names();
    test_load_crl();
    test_dc_encrypted();
}
