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
 * UrdOS tests: Remote Profile Management (urdos/rpm.h; SGP.22 v3.1 clauses 2.10, 3.7.3, 5.7.25).
 *
 * The vectors are pySim's SGP.22 v3.1 module's encodings (tools/vectors/rpm.py): smdpSigned3 of each package, the
 * RpmConfigurations, the RpmCommandResults the card is to make. The RSP session is forged as AuthenticateServer leaves
 * it (state, transaction, SM-DP+ OID and key, euiccSignature1), the SM-DP+'s key a test key of its own; the result's
 * signature is verified with the card's own public key.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/isdr.h"
#include "urdos/notify.h"
#include "urdos/platform.h"
#include "urdos/rpm.h"
#include "urdos/rsp_pki.h"

/* tools/vectors/rpm.py, as it printed them. */
#define V_CONFIG_ALL "3027A00F300D800388370A810203F85C029192810F64702E6578616D706C652E74657374830388370B"
#define V_CONFIG_ENABLE_ONLY "3012A00B3009800388370A81020780830388370B"
#define V_CONFIG_OTHER_DP "3012A00B3009800388370C810203F8830388370B"
#define V_CONFIG_OTHER_CI "3028A00B3009800388370A810203F88214C9C9C9C9C9C9C9C9C9C9C9C9C9C9C9C9C9C9C9C9830388370B"
#define V_S3_ENABLE_2 "301C8008A1A2A3A4A5A6A7A8A110300EA10C5A0A988802214365870931F1"
#define V_S3_DISABLE_1_ENABLE_2 "302C8008A1A2A3A4A5A6A7A8A120300EA20C5A0A988802214365870921F3300EA10C5A0A988802214365870931F1"
#define V_S3_ENABLE_ENABLE "302E8008A1A2A3A4A5A6A7A8A12230108000A10C5A0A988802214365870931F1300EA10C5A0A988802214365870931F1"
#define V_S3_DELETE_2 "301C8008A1A2A3A4A5A6A7A8A110300EA30C5A0A988802214365870931F1"
#define V_S3_LIST_1 "30218008A1A2A3A4A5A6A7A8A1153013A411A00C5A0A988802214365870921F35C015A"
#define V_S3_LIST_OWNER "301A8008A1A2A3A4A5A6A7A8A10E300CA40AA005800388370B5C015A"
#define V_S3_UPDATE_1 "30228008A1A2A3A4A5A6A7A8A1163014A5125A0A988802214365870921F3BF2A03910178"
#define V_S3_UPDATE_1_ICON "30258008A1A2A3A4A5A6A7A8A1193017A5155A0A988802214365870921F3BF2A06930100940101"
#define V_S3_PCMP_THEN_LIST "30308008A1A2A3A4A5A6A7A8A12430108000A60C5A0A988802214365870921F33010A40EA00C5A0A988802214365870921F3"
#define V_S3_UNKNOWN_FIRST "301C8008A1A2A3A4A5A6A7A8A110300EA70C5A0A988802214365870931F1"
#define V_S3_OTHER_TXID "301680020102A110300EA10C5A0A988802214365870931F1"
#define V_TXID "A1A2A3A4A5A6A7A8"
#define V_R_ENABLE_OK_2 "30125A0A988802214365870931F1BF3103800100"
#define V_R_ENABLE_NOT_FOUND_2 "30125A0A988802214365870931F1BF3103800101"
#define V_R_DISABLE_OK_1 "30125A0A988802214365870921F3BF3203800100"
#define V_R_DELETE_OK_2 "30125A0A988802214365870931F1BF3303800100"
#define V_R_REFRESH_EXCEEDED "3003020104"
#define V_R_UNKNOWN "3003020102"
#define V_R_AFTER_PCMP "3003020105"
#define V_R_UPDATE_OK_1 "30105A0A988802214365870921F39F2A0100"
#define V_R_UPDATE_ERROR_1 "30105A0A988802214365870921F39F2A0107"
#define V_R_LIST_1 "3013BF2D10A00EE30C5A0A988802214365870921F3"
#define V_R_LIST_EMPTY "3005BF2D02A000"
#define V_NOT_SIGNED "BF440FA10D8008A1A2A3A4A5A6A7A8020104"

#define ISD_R "A0000005591010FFFFFFFF8900000100"
#define DECLARE_LPAD "80AA000005A903830107"
#define DECLARE_IPAD "80AA000005A903840101"
#define ICCID_1 "988802214365870921F3"
#define ICCID_2 "988802214365870931F1"
/* 2.999.10, the SM-DP+'s OID of the vectors, as its contents octets. */
static const uint8_t DP_OID[3] = { 0x88u, 0x37u, 0x0Au };
static const uint8_t DP_KEY[32] = { 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u, 0x99u, 0xAAu, 0xBBu, 0xCCu, 0xDDu, 0xEEu, 0xF1u, 0x02u,
                                    0x13u, 0x24u, 0x35u, 0x46u, 0x57u, 0x68u, 0x79u, 0x8Au, 0x9Bu, 0xACu, 0xBDu, 0xCEu, 0xDFu, 0xE0u, 0xF1u, 0x03u };

/* Blinding bytes for the test's own key work: they change no result (urdos/rsp_pki.h). */
static bool test_blind(void *context, uint8_t *into, size_t len)
{
    size_t i;

    (void)context;
    for (i = 0u; i < len; i++) {
        into[i] = (uint8_t)(0x5Bu + 7u * i);
    }
    return true;
}

static uint8_t response[2048];
static size_t response_len;
/* smdpSignature3's object of the last package sent: what the card's signature covers after the data it signs. */
static uint8_t sent_signature[3u + URDOS_RSP_SIGNATURE_LEN];

/* The session AuthenticateServer leaves (urdos/isdr.h), on NIST P-256, euiccSignature1 of 64 octets of '5A'. */
static void forge_session(void)
{
    urdos_rsp_session *s = &card.isdr.session;
    uint8_t shared[URDOS_RSP_PRIVATE_LEN];
    uint8_t txid[8];

    memset(s, 0, sizeof(*s));
    CHECK_EQ_U(hex_bytes(V_TXID, txid, sizeof(txid)), 8u);
    s->state = URDOS_RSP_AUTHENTICATED;
    s->curve = (uint8_t)URDOS_RSP_CURVE_P256;
    memcpy(s->transaction_id, txid, sizeof(txid));
    s->transaction_id_len = 8u;
    memcpy(s->address, "dp.example.test", 15u);
    s->address_len = 15u;
    memset(s->signature1, 0x5A, sizeof(s->signature1));
    s->slot = 0xFFFFu;
    s->dp_auth.key.curve = (uint8_t)URDOS_RSP_CURVE_P256;
    CHECK(urdos_rsp_ecka(URDOS_RSP_CURVE_P256, DP_KEY, NULL, 0u, test_blind, NULL, s->dp_auth.key.point, shared));
    memcpy(s->dp_auth.oid, DP_OID, sizeof(DP_OID));
    s->dp_auth.oid_len = (uint8_t)sizeof(DP_OID);
    s->dp_auth.ci = 0u;
}

static void configure(uint16_t slot, const char *hex)
{
    uint8_t der[URDOS_RPM_CONFIGURATION_MAX];
    size_t n = hex_bytes(hex, der, sizeof(der));

    test_work_begins();
    CHECK_EQ_U(urdos_rpm_configuration_store(card.platform, slot, der, n), URDOS_PLATFORM_OK);
    test_work_ends();
}

/* '5F37' and the signature over smdpSigned3 and euiccSignature1's object; `spoil` flips one octet of the signature. */
static unsigned load(const char *signed3_hex, bool spoil)
{
    uint8_t s3[400];
    uint8_t object[3u + URDOS_RSP_SIGNATURE_LEN];
    uint8_t signature[URDOS_RSP_SIGNATURE_LEN];
    uint8_t apdu[512];
    size_t n = hex_bytes(signed3_hex, s3, sizeof(s3));
    size_t body = n + 3u + URDOS_RSP_SIGNATURE_LEN;
    size_t at = 0u;
    unsigned sw;

    object[0] = 0x5Fu;
    object[1] = 0x37u;
    object[2] = 0x40u;
    memcpy(&object[3], card.isdr.session.signature1, URDOS_RSP_SIGNATURE_LEN);
    CHECK(urdos_rsp_sign(URDOS_RSP_CURVE_P256, DP_KEY, s3, n, object, sizeof(object), test_blind, NULL, signature) == URDOS_RSP_OK);
    if (spoil) {
        signature[7] ^= 0x01u;
    }
    apdu[at++] = 0x80u;
    apdu[at++] = 0xE2u;
    apdu[at++] = 0x91u;
    apdu[at++] = 0x00u;
    apdu[at++] = (uint8_t)(body + ((body < 0x80u) ? 2u : 3u) + 2u);
    apdu[at++] = 0xBFu;
    apdu[at++] = 0x44u;
    if (body >= 0x80u) {
        apdu[at++] = 0x81u;
    }
    apdu[at++] = (uint8_t)body;
    memcpy(&apdu[at], s3, n);
    at += n;
    apdu[at++] = 0x5Fu;
    apdu[at++] = 0x37u;
    apdu[at++] = 0x40u;
    memcpy(&apdu[at], signature, sizeof(signature));
    memcpy(sent_signature, &apdu[at - 3u], sizeof(sent_signature));
    at += sizeof(signature);
    apdu[4] = (uint8_t)(at - 5u);
    response_len = 0u;
    sw = run(apdu, at);
    /* The response whole, fetched with GET RESPONSE. */
    while ((sw & 0xFF00u) == 0x6100u && response_len < sizeof(response) - 256u) {
        char get[16];
        unsigned le = sw & 0xFFu;

        (void)snprintf(get, sizeof(get), "00C00000%02X", le);
        sw = run_hex(get);
        /* `out` holds the status word behind the data. */
        if (out_len >= 2u) {
            memcpy(&response[response_len], out, out_len - 2u);
            response_len += out_len - 2u;
        }
    }
    return sw;
}

static bool holds(const char *hex)
{
    uint8_t want[600];
    size_t n = hex_bytes(hex, want, sizeof(want));
    size_t i;

    for (i = 0u; n > 0u && i + n <= response_len; i++) {
        if (memcmp(&response[i], want, n) == 0) {
            return true;
        }
    }
    return false;
}

/* The result signed and its signature good: over loadRpmPackageResultDataSigned ('A0' as it stands) and smdpSignature3. */
static bool signed_by_the_card(void)
{
    uint8_t key[URDOS_PLATFORM_KEY_LEN];
    uint8_t shared[URDOS_RSP_PRIVATE_LEN];
    urdos_rsp_public_key pub;
    size_t at;
    size_t data_at;
    size_t data_len;
    bool ok;

    /* 'BF44' L 'A0' L 'A0' L ... '81 40' signature: the lengths are one or two octets. */
    if (response_len < 80u || response[0] != 0xBFu || response[1] != 0x44u) {
        return false;
    }
    at = (response[2] == 0x81u) ? 4u : (response[2] == 0x82u ? 5u : 3u);
    if (response[at] != 0xA0u) {
        return false;
    }
    at += (response[at + 1u] == 0x81u) ? 3u : (response[at + 1u] == 0x82u ? 4u : 2u);
    data_at = at;
    data_len = response_len - data_at - 2u - URDOS_RSP_SIGNATURE_LEN;
    if (response[data_at] != 0xA0u || response[response_len - 66u] != 0x81u || response[response_len - 65u] != 0x40u) {
        return false;
    }
    pub.curve = (uint8_t)URDOS_RSP_CURVE_P256;
    ok = urdos_platform_key_get(card.platform, (uint8_t)URDOS_RSP_CURVE_P256, key) &&
         urdos_rsp_ecka(URDOS_RSP_CURVE_P256, key, NULL, 0u, test_blind, NULL, pub.point, shared);
    return ok && urdos_rsp_signature_verify(&pub, &response[data_at], data_len, sent_signature, sizeof(sent_signature),
                                            &response[response_len - URDOS_RSP_SIGNATURE_LEN], URDOS_RSP_SIGNATURE_LEN) == URDOS_RSP_OK;
}

static uint8_t state_of(uint16_t slot)
{
    urdos_profile_about about;

    return urdos_platform_profile_about(card.platform, slot, &about) ? about.state : 0u;
}

static void start(void)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    configure(0u, V_CONFIG_ALL);
    configure(TEST_SLOT_SECOND, V_CONFIG_ALL);
}

static uint16_t results_kept(void)
{
    urdos_notify_census census;

    return urdos_notify_census_of(card.platform, &census) ? census.results : 0xFFFFu;
}

static void test_configuration(void)
{
    static const char *const bad[] = {
        "", "30", "3000", "3003A00100", "3005A000830100",
        /* no profileOwnerOid; an empty managingDpList; an entry with no OID; an RpmType of 8 unused bits; over-claiming */
        "300DA00B3009800388370A81020780", "3007A000830388370B", "300BA0043002810080830388370B",
        "3012A00B3009800388370A81020880830388370B", "3013A00B3009800388370A81020780830388370B",
    };
    uint8_t der[128];
    size_t i;

    for (i = 0u; i < sizeof(bad) / sizeof(bad[0]); i++) {
        size_t n = hex_bytes(bad[i], der, sizeof(der));

        CHECK(!urdos_rpm_configuration_valid(der, n));
    }
    CHECK(urdos_rpm_configuration_valid(der, hex_bytes(V_CONFIG_ALL, der, sizeof(der))));
    CHECK(urdos_rpm_configuration_valid(der, hex_bytes(V_CONFIG_ENABLE_ONLY, der, sizeof(der))));
    CHECK(urdos_rpm_configuration_valid(der, hex_bytes(V_CONFIG_OTHER_CI, der, sizeof(der))));
    /* The tables whole, against the clauses: six commands, five RpmType bits, six terminations, the error codes. */
    {
        static const unsigned tags[] = {
#define T(name, tag, bit, result) (tag),
            URDOS_RPM_COMMANDS(T)
#undef T
        };
        static const unsigned results[] = {
#define T(name, tag, bit, result) (result),
            URDOS_RPM_COMMANDS(T)
#undef T
        };

        CHECK(sizeof(tags) / sizeof(tags[0]) == 6u);
        for (i = 0u; i < 6u; i++) {
            CHECK_EQ_U(tags[i], i + 1u);
        }
        CHECK(results[0] == 49u && results[1] == 50u && results[2] == 51u && results[3] == 45u && results[4] == 42u && results[5] == 0u);
        CHECK(URDOS_RPM_TYPE_END == 5u && URDOS_RPM_TYPE_CONTACT_PCMP == 4u);
        CHECK(URDOS_RPM_RESULT_SIZE_OVERFLOW == 1u && URDOS_RPM_COMMAND_PACKAGE_TOO_LARGE == 6u && URDOS_RPM_TERMINATION_END == 7u);
        CHECK(URDOS_RPM_SIGNED_INVALID_SIGNATURE == 2u && URDOS_RPM_SIGNED_INVALID_TRANSACTION_ID == 5u && URDOS_RPM_UNSIGNED_NO_SESSION == 4u);
        CHECK(URDOS_RPM_PCMP_NO_LPR_CONFIGURATION == 13u && URDOS_RPM_UPDATE_DELETE_NOT_ALLOWED == 15u);
    }
}

static void test_load(void)
{
    uint16_t kept;

    /* No session: unsigned noSession, the request's transaction. */
    start();
    CHECK_EQ_U(load(V_S3_ENABLE_2, false), 0x9000u);
    CHECK(holds(V_NOT_SIGNED) && response_len == 18u);

    /* Disable the enabled profile, enable the other: both marked, the session ended, the result kept and signed. */
    start();
    kept = results_kept();
    forge_session();
    CHECK_EQ_U(load(V_S3_DISABLE_1_ENABLE_2, false), 0x9000u);
    CHECK(holds(V_R_DISABLE_OK_1 V_R_ENABLE_OK_2) && holds("8008" V_TXID) && holds("060388370A") && holds("BF2F") && signed_by_the_card());
    {
        uint16_t off = 0u;
        uint16_t on = 0u;

        CHECK(urdos_platform_marked(card.platform, &off, &on) && off == 0u && on == TEST_SLOT_SECOND);
    }
    CHECK(card.isdr.session.state == URDOS_RSP_IDLE);
    CHECK_EQ_U(results_kept(), (unsigned)(kept + 1u));
    /* A second package while the marks wait for their REFRESH: '69 85' (clause 5.7.2, as for the state functions). */
    CHECK_EQ_U(load(V_S3_ENABLE_2, false), 0x6985u);

    /* A profile with no RpmConfiguration: as if it were not there. Enable with the other enabled and not marked: undefinedError. */
    start();
    test_work_begins();
    CHECK_EQ_U(urdos_rpm_configuration_store(card.platform, TEST_SLOT_SECOND, NULL, 0u), URDOS_PLATFORM_OK);
    test_work_ends();
    forge_session();
    CHECK_EQ_U(load(V_S3_ENABLE_2, false), 0x9000u);
    CHECK(holds(V_R_ENABLE_NOT_FOUND_2));
    start();
    forge_session();
    CHECK_EQ_U(load(V_S3_ENABLE_2, false), 0x9000u);
    CHECK(holds("30125A0A" ICCID_2 "BF310380017F"));
    /* Two Enables: the first fails and goes on, the second is commandsWithRefreshExceeded. */
    start();
    forge_session();
    CHECK_EQ_U(load(V_S3_ENABLE_ENABLE, false), 0x9000u);
    CHECK(holds("30125A0A" ICCID_2 "BF310380017F" V_R_REFRESH_EXCEEDED));

    /* Delete of the disabled profile: gone now. */
    start();
    forge_session();
    CHECK_EQ_U(load(V_S3_DELETE_2, false), 0x9000u);
    CHECK(holds(V_R_DELETE_OK_2) && state_of(TEST_SLOT_SECOND) == 0u);

    /* List Profile Info by ICCID and by the Profile Owner OID of the RpmConfiguration. */
    start();
    forge_session();
    CHECK_EQ_U(load(V_S3_LIST_1, false), 0x9000u);
    CHECK(holds(V_R_LIST_1));
    start();
    forge_session();
    CHECK_EQ_U(load(V_S3_LIST_OWNER, false), 0x9000u);
    CHECK(holds("E30C5A0A" ICCID_1) && holds("E30C5A0A" ICCID_2));
    /* Not authorised for listing: the empty list. */
    start();
    configure(0u, V_CONFIG_ENABLE_ONLY);
    forge_session();
    CHECK_EQ_U(load(V_S3_LIST_1, false), 0x9000u);
    CHECK(holds(V_R_LIST_EMPTY));

    /* Update Metadata: serviceProviderName '91' is in the tag list, the icon '93' '94' is not. */
    start();
    forge_session();
    CHECK_EQ_U(load(V_S3_UPDATE_1, false), 0x9000u);
    CHECK(holds(V_R_UPDATE_OK_1));
    start();
    forge_session();
    CHECK_EQ_U(load(V_S3_UPDATE_1_ICON, false), 0x9000u);
    CHECK(holds(V_R_UPDATE_ERROR_1));

    /* Contact PCMP is not supported (clause 3.7.3.6 step 0): unknownOrDamagedCommand, and nothing after it runs. */
    start();
    forge_session();
    CHECK_EQ_U(load(V_S3_PCMP_THEN_LIST, false), 0x9000u);
    CHECK(holds("A2073005" V_R_UNKNOWN));
    /* A command tag the type has not ([7]). */
    start();
    forge_session();
    CHECK_EQ_U(load(V_S3_UNKNOWN_FIRST, false), 0x9000u);
    CHECK(holds("A2073005" V_R_UNKNOWN));

    /* Another SM-DP+ OID, another CI than allowedCiPKId, a type without the command: not found. */
    start();
    configure(TEST_SLOT_SECOND, V_CONFIG_OTHER_DP);
    configure(0u, V_CONFIG_ALL);
    forge_session();
    CHECK_EQ_U(load(V_S3_DISABLE_1_ENABLE_2, false), 0x9000u);
    CHECK(holds(V_R_DISABLE_OK_1 "30125A0A" ICCID_2 "BF3103800101"));
    start();
    configure(0u, V_CONFIG_OTHER_CI);
    forge_session();
    CHECK_EQ_U(load(V_S3_DISABLE_1_ENABLE_2, false), 0x9000u);
    CHECK(holds("30125A0A" ICCID_1 "BF3203800101"));
    start();
    configure(0u, V_CONFIG_ENABLE_ONLY);
    forge_session();
    CHECK_EQ_U(load(V_S3_DISABLE_1_ENABLE_2, false), 0x9000u);
    CHECK(holds("30125A0A" ICCID_1 "BF3203800101"));

    /* The signature spoilt: invalidSignature, signed; another transaction: invalidTransactionId with the session's. */
    start();
    forge_session();
    CHECK_EQ_U(load(V_S3_DISABLE_1_ENABLE_2, true), 0x9000u);
    CHECK(holds("A203020102") && !holds(V_R_DISABLE_OK_1));
    start();
    forge_session();
    CHECK_EQ_U(load(V_S3_OTHER_TXID, false), 0x9000u);
    CHECK(holds("A203020105") && holds("8008" V_TXID));

    /* The gate: an IPAd alone is not given LoadRpmPackage (urdos/rpm.h). */
    start();
    CHECK_EQ_U(run_hex(DECLARE_IPAD), 0x9000u);
    forge_session();
    CHECK_EQ_U(load(V_S3_ENABLE_2, false), 0x6985u);
    /* Nothing, one octet, a cut header, an over-claiming length. */
    start();
    CHECK_EQ_U(run_hex("80E2910002BF44"), 0x6A80u);
    CHECK_EQ_U(run_hex("80E2910003BF4400"), 0x6A80u);
    CHECK_EQ_U(run_hex("80E2910004BF440230"), 0x6A80u);
    CHECK_EQ_U(run_hex("80E2910005BF44033000"), 0x6A80u);
}

void test_rpm(void);
void test_rpm(void)
{
    test_configuration();
    test_load();
}
