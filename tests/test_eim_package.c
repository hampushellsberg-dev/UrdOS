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
 * UrdOS tests: LoadEuiccPackage (GSMA SGP.32 v1.3 clause 5.9.1; core/src/eim_package.c).
 *
 * The vectors are tools/vectors/eim_package.py's: every package and every answer encoded by asn1tools on
 * the SGP.32 v1.3 module, the eIM's signatures made with Python's cryptography, the card's in
 * deterministic ECDSA there and verified there under its key, so each answer here is held to those octets
 * whole. Two cards: the platform of tests/notify_support.c with the identity of tests/data/euicc_identity
 * (both curves), driven by a function call in a transaction as a command makes it; and the tests' card on
 * a slice (tests/support.c), driven by APDUs, for the power cut at every flash operation and for the
 * delivery of a long result. The operations are the real ones, the eCOs and the PSMOs, and the eIMs are
 * configured by AddInitialEim, the request written here and held to the one asn1tools writes (V_ADD_NS).
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "eim_package.h"
#include "notify_support.h"
#include "psmo.h"
#include "support.h"
#include "urdos/eim.h"
#include "urdos/metadata.h"
#include "urdos/notify.h"
#include "urdos/platform.h"
#include "urdos/rsp_pki.h"

#include "vectors/eim_package.inc"

#define ISD_R "A0000005591010FFFFFFFF8900000100"
#define DECLARE_IPAD "80AA000005A903840101"
#define DECLARE_LPAD "80AA000005A903830107"
/* RetrieveNotificationsList with searchCriteria euiccPackageResults [2] NULL (SGP.32 v1.3 clause 5.9.11). */
static const uint8_t RETRIEVE_RESULTS[] = { 0xBF, 0x2B, 0x04, 0xA0, 0x02, 0x82, 0x00 };

static const uint8_t EIM1[] = "eim1.example.test";
static const uint8_t EIM2[] = "eim2.example.test";
static const uint8_t EIM3[] = "eim3.example.test";
static const uint8_t CI_NIST[20] = { 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1,
                                     0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1 };
static const uint8_t CI_BRP[20] = { 0xC2, 0xC2, 0xC2, 0xC2, 0xC2, 0xC2, 0xC2, 0xC2, 0xC2, 0xC2,
                                    0xC2, 0xC2, 0xC2, 0xC2, 0xC2, 0xC2, 0xC2, 0xC2, 0xC2, 0xC2 };

/* ---- the platform of the notification tests, with a card on it ---- */

static urdos_card ns_card;
static uint8_t scratch[URDOS_ISDR_REQUEST_MAX];
static uint8_t answer[URDOS_ISDR_RESPONSE_MAX];
static size_t answer_len;

/* One eIM of an AddInitialEim request (SGP.32 v1.3 clause 5.9.4), as the tests write it: eimIdType eimIdTypeFqdn (2). */
typedef struct {
    const uint8_t *id;
    size_t id_len;
    uint8_t kind; /* URDOS_EIM_KEY_PUBLIC or URDOS_EIM_KEY_CERTIFICATE */
    const uint8_t *key; /* the content of a SubjectPublicKeyInfo or a Certificate (urdos/eim_codec.h) */
    size_t key_len;
    const uint8_t *ci; /* euiccCiPKId, or NULL */
    bool with_token;
    uint32_t counter;
} eim_entry;

static eim_entry eim_of(const uint8_t *id, size_t id_len, uint8_t kind, const uint8_t *key, size_t key_len, const uint8_t *ci, bool with_token,
                        uint32_t counter)
{
    eim_entry e;

    memset(&e, 0, sizeof(e));
    e.id = id;
    e.id_len = id_len;
    e.kind = kind;
    e.key = key;
    e.key_len = key_len;
    e.ci = ci;
    e.with_token = with_token;
    e.counter = counter;
    return e;
}

/*
 * AddInitialEimRequest ::= [87] SEQUENCE { eimConfigurationDataList [0] SEQUENCE OF EimConfigurationData } (the module,
 * AUTOMATIC TAGS): each entry eimId [0], eimIdType [2], counterValue [3], associationToken [4] -1 when one is asked for,
 * eimPublicKeyData [5] with the alternative's own tag, euiccCiPKId [8]. Into `buffer`; its length, 0 when it does not fit.
 */
static size_t add_initial_request(const eim_entry *entries, size_t count, uint8_t *buffer, size_t cap)
{
    static const uint8_t minus_one[1] = { 0xFFu };
    urdos_der_out w;
    const uint8_t *data;
    size_t outer;
    size_t list;
    size_t len = 0u;
    size_t i;

    urdos_der_out_begin(&w, buffer, cap);
    outer = urdos_der_out_mark(&w);
    list = urdos_der_out_mark(&w);
    for (i = count; i > 0u; i--) {
        const eim_entry *e = &entries[i - 1u];
        size_t entry = urdos_der_out_mark(&w);
        size_t member;
        size_t alternative;

        if (e->ci != NULL) {
            urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 8u), e->ci, 20u);
        }
        member = urdos_der_out_mark(&w);
        alternative = urdos_der_out_mark(&w);
        urdos_der_out_raw(&w, e->key, e->key_len);
        urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (e->kind == (uint8_t)URDOS_EIM_KEY_PUBLIC) ? 0u : 1u), alternative);
        urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 5u), member);
        if (e->with_token) {
            urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 4u), minus_one, sizeof(minus_one));
        }
        urdos_der_out_unsigned(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 3u), e->counter);
        urdos_der_out_unsigned(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 2u), 2u);
        urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u), e->id, e->id_len);
        urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE), entry);
    }
    urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0u), list);
    urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 87u), outer);
    data = urdos_der_out_data(&w, &len);
    if (data == NULL) {
        return 0u;
    }
    memmove(buffer, data, len);
    return len;
}

/* addInitialEimOk: 'BF57', its length, then the alternative [0] ('A0', AUTOMATIC TAGS), not addInitialEimError [1] ('81'). */
static bool add_initial_ok(const uint8_t *answer_data, size_t len)
{
    urdos_der_item item;

    return urdos_der_in_single(answer_data, len, &item) == URDOS_DER_FITS && item.tag == URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 87u) &&
           item.length > 0u && item.value[0] == 0xA0u;
}

/* AddInitialEim on the platform NS, by the eIM configuration's function in a transaction of its own. */
static bool ns_add_initial(const eim_entry *entries, size_t count)
{
    static uint8_t request[URDOS_ISDR_REQUEST_MAX];
    urdos_der_out w;
    const uint8_t *data;
    size_t len = add_initial_request(entries, count, request, sizeof(request));
    size_t got = 0u;
    bool ok;

    if (len == 0u) {
        return false;
    }
    memcpy(ns_card.isdr.request, request, len);
    urdos_der_out_begin(&w, ns_card.isdr.response, sizeof(ns_card.isdr.response));
    ok = ns_begin() && urdos_eim_add_initial(&ns_card, len, &w) == URDOS_SW_OK;
    ok = ns_commit() && ok;
    data = urdos_der_out_data(&w, &got);
    return ok && data != NULL && add_initial_ok(data, got);
}

/* The eIMs the platform holds (the slots, read by urdos_eim_config_read). */
static unsigned eims_on(const urdos_platform *platform)
{
    static uint8_t buffer[URDOS_EIM_STORED_MAX];
    urdos_eim_stored stored;
    unsigned count = 0u;
    uint8_t index;

    for (index = 0u; index < URDOS_EIM_CONFIGS_MAX; index++) {
        count += urdos_eim_config_read(platform, index, &stored, buffer, sizeof(buffer)) ? 1u : 0u;
    }
    return count;
}

static uint32_t counter_on(const urdos_platform *platform, uint8_t index)
{
    static uint8_t buffer[URDOS_EIM_STORED_MAX];
    urdos_eim_stored stored;

    return (urdos_eim_config_read(platform, index, &stored, buffer, sizeof(buffer)) && stored.config.counter_state == (uint8_t)URDOS_EIM_INTEGER_VALUE)
               ? stored.config.counter
               : 0xDEADBEEFu;
}

/* Whether core/src/psmo.c has written its state (DEVICE_STATE): a package that grants nothing writes none. */
static bool device_state_made(const urdos_platform *platform)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    size_t len = 0u;

    return urdos_platform_get(platform, URDOS_PLATFORM_DEVICE_STATE, state, sizeof(state), &len);
}

static bool rollback_granted(const urdos_platform *platform)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];

    return urdos_psmo_state(platform, state) && (state[URDOS_PSMO_S_FLAGS] & URDOS_PSMO_F_ROLLBACK) != 0u;
}

/*
 * Profiles A (enabled) and B (disabled), the tests' EID, a seed, and three eIMs by AddInitialEim (V_ADD_NS): eim1 with a
 * NIST P-256 key, counter 4, the NIST CI named; eim2 with a brainpoolP256r1 key, a token asked for (the card's first,
 * 1), counter 0, the brainpool CI named; eim3 by its certificate, counter 0, no CI named. `key1` replaces eim1's key
 * when given, `token1` has eim1 ask for a token too (then 1, and eim2's 2).
 */
static uint8_t key1_kind = URDOS_EIM_KEY_PUBLIC;

static bool ns_card_with(const uint8_t *key1, size_t key1_len, bool token1)
{
    static uint8_t request[URDOS_ISDR_REQUEST_MAX];
    uint8_t eid[16];
    uint8_t seed[32];
    eim_entry entries[3];
    bool ok;

    entries[0] = eim_of(EIM1, sizeof(EIM1) - 1u, key1_kind, (key1 != NULL) ? key1 : V_EIM1_KEY, (key1 != NULL) ? key1_len : V_EIM1_KEY_LEN, CI_NIST,
                        token1, 4u);
    entries[1] = eim_of(EIM2, sizeof(EIM2) - 1u, URDOS_EIM_KEY_PUBLIC, V_EIM2_KEY, V_EIM2_KEY_LEN, CI_BRP, true, 0u);
    entries[2] = eim_of(EIM3, sizeof(EIM3) - 1u, URDOS_EIM_KEY_CERTIFICATE, V_EIM3_CERT, V_EIM3_CERT_LEN, NULL, false, 0u);
    memset(seed, 0x5A, sizeof(seed));
    ok = ns_fresh_with_profiles(true, NS_ROOM) && hex_bytes(TEST_EID, eid, sizeof(eid)) == sizeof(eid) && ns_begin() &&
         urdos_platform_put(&ns_platform, URDOS_PLATFORM_EID, eid, sizeof(eid)) == URDOS_PLATFORM_OK &&
         urdos_platform_seed_put(&ns_platform, seed) == URDOS_PLATFORM_OK && ns_commit();
    memset(&ns_card, 0, sizeof(ns_card));
    ns_card.platform = &ns_platform;
    /* The memory a profile's table takes on this card: every profile of the platform fits it (core/src/psmo.c, fits). */
    ns_card.profile_entries = NS_ROOM;
    /* The request the tests write is the one asn1tools writes, for the configuration of V_ADD_NS. */
    if (ok && key1 == NULL && !token1 && key1_kind == (uint8_t)URDOS_EIM_KEY_PUBLIC) {
        ok = add_initial_request(entries, 3u, request, sizeof(request)) == V_ADD_NS_LEN && memcmp(request, V_ADD_NS, V_ADD_NS_LEN) == 0;
    }
    ok = ok && ns_add_initial(entries, 3u) && eims_on(&ns_platform) == 3u;
    /* Profile A of the notify tests has rules (SGP.22 v2.7 clause 2.9.1) the enable enforces: its class kept, its rules cleared. */
    {
        urdos_es10_profile a;

        ok = ok && ns_metadata_of('A', &a) && ns_begin() &&
             urdos_platform_profile_describe(&ns_platform, 0u, ns_iccid('A'), a.profile_class, 0u) == URDOS_PLATFORM_OK && ns_commit();
    }
    urdos_random_clear(&ns_card.random);
    return ok;
}

static bool ns_card_fresh(void)
{
    return ns_card_with(NULL, 0u, false);
}

/* The card's NIST CI taken away after the eIMs were added: eim1's entry names a CI the card no longer holds. */
static bool ns_card_without_nist_ci(void)
{
    uint8_t records[2u * URDOS_PLATFORM_CI_RECORD];
    size_t len = 0u;

    return ns_card_fresh() && urdos_platform_get(&ns_platform, URDOS_PLATFORM_CI_KEYS, records, sizeof(records), &len) &&
           len == sizeof(records) && records[0] == (uint8_t)URDOS_RSP_CURVE_P256 && ns_begin() &&
           urdos_platform_put(&ns_platform, URDOS_PLATFORM_CI_KEYS, &records[URDOS_PLATFORM_CI_RECORD], URDOS_PLATFORM_CI_RECORD) == URDOS_PLATFORM_OK &&
           ns_commit();
}

/* Icons of these octets (0: none) in the metadata of profiles A and B, the rest of each as the notify tests made it. */
static bool ns_icons(size_t icon_a, size_t icon_b)
{
    static uint8_t icon[URDOS_ES10_ICON_MAX];
    unsigned which;
    bool ok = ns_begin();

    memset(icon, 'N', sizeof(icon));
    for (which = 0u; which < 2u && ok; which++) {
        urdos_es10_profile profile;
        size_t len = (which == 0u) ? icon_a : icon_b;

        ok = ns_metadata_of((which == 0u) ? 'A' : 'B', &profile) && len <= sizeof(icon);
        if (ok) {
            profile.present &= ~(uint32_t)(URDOS_ES10_HAS_ICON | URDOS_ES10_HAS_ICON_TYPE);
            if (len > 0u) {
                profile.present |= URDOS_ES10_HAS_ICON | URDOS_ES10_HAS_ICON_TYPE;
                profile.icon = icon;
                profile.icon_len = (uint16_t)len;
                profile.icon_type = 0u;
            }
            ok = urdos_metadata_store(&ns_platform, (uint16_t)which, &profile,
                                      (which == 0u) ? (uint8_t)URDOS_RSP_CURVE_P256 : (uint8_t)URDOS_RSP_CURVE_BRAINPOOL_P256R1) == URDOS_PLATFORM_OK;
        }
    }
    return ns_commit() && ok;
}

/* The package as one command would run it: in a transaction of its own. `held`: the transaction was kept. */
static unsigned load(const uint8_t *request, size_t len, bool *held)
{
    urdos_der_out w;
    const uint8_t *data;
    unsigned sw;
    bool began;

    if (len > sizeof(ns_card.isdr.request)) {
        return 0u;
    }
    memcpy(ns_card.isdr.request, request, len);
    urdos_der_out_begin(&w, ns_card.isdr.response, sizeof(ns_card.isdr.response));
    began = ns_begin();
    sw = (unsigned)urdos_eim_load_package(&ns_card, len, &w);
    *held = began && ns_commit();
    /*
     * Each call a card session of its own: its generator gives the crypto library's memory back, as a session's end does,
     * before another card's start makes the library's arena empty again (urdos_card_init).
     */
    urdos_random_clear(&ns_card.random);
    answer_len = 0u;
    data = urdos_der_out_data(&w, &answer_len);
    if (data != NULL && answer_len <= sizeof(answer)) {
        memcpy(answer, data, answer_len);
    } else {
        answer_len = 0u;
    }
    return sw;
}

static bool answered(const uint8_t *expected, size_t len)
{
    size_t i;

    if (answer_len == len && memcmp(answer, expected, len) == 0) {
        return true;
    }
    printf("  answer %lu octets:", (unsigned long)answer_len);
    for (i = 0u; i < answer_len && i < 48u; i++) {
        printf("%02X", answer[i]);
    }
    printf("\n  wanted %lu octets:", (unsigned long)len);
    for (i = 0u; i < len && i < 48u; i++) {
        printf("%02X", expected[i]);
    }
    printf("\n");
    return false;
}

static uint32_t counter_of(uint8_t index)
{
    return counter_on(&ns_platform, index);
}

static bool census_is(uint32_t last_seq, uint16_t results)
{
    urdos_notify_census census;

    return urdos_notify_census_of(&ns_platform, &census) && census.last_seq == last_seq && census.results == results;
}

/* What RetrieveNotificationsList with euiccPackageResults answers holds `kept` (whole, as the card made it). */
static bool kept(const uint8_t *result, size_t len)
{
    urdos_der_out w;
    const uint8_t *data;
    size_t got = 0u;

    urdos_der_out_begin(&w, answer, sizeof(answer));
    if (urdos_notify_retrieve_function(&ns_platform, RETRIEVE_RESULTS, sizeof(RETRIEVE_RESULTS), scratch, sizeof(scratch), &w) != URDOS_SW_OK) {
        return false;
    }
    data = urdos_der_out_data(&w, &got);
    return data != NULL && ns_holds(data, got, result, len);
}

/* No operation's change: no mark, no state of core/src/psmo.c, no default SM-DP+ address, the three eIMs. */
static bool no_operation_ran(void)
{
    uint8_t address[255];
    size_t len = 0u;
    uint16_t off;
    uint16_t on;

    return !urdos_platform_marked(&ns_platform, &off, &on) && !device_state_made(&ns_platform) && eims_on(&ns_platform) == 3u &&
           !urdos_platform_get(&ns_platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, address, sizeof(address), &len);
}

/* An answer that is not a result: nothing ran, nothing was kept, no number was taken, the counter is where it was. */
static bool nothing_changed(uint8_t index, uint32_t counter)
{
    return no_operation_ran() && census_is(0u, 0u) && counter_of(index) == counter;
}

/* ---- the nominal packages: each form of the eIM's key, each curve of the card's signature ---- */

static void test_nominal(void)
{
    uint16_t off = 0u;
    uint16_t on = 0u;
    bool held = false;

    /* eim1, a NIST P-256 SubjectPublicKeyInfo; the card signs on NIST P-256, the CI the configuration names. */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_ENABLE, V_P_ENABLE_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_ENABLE, V_R_ENABLE_LEN));
    CHECK_EQ_U(counter_of(0u), 5u);
    CHECK(census_is(1u, 1u) && kept(V_R_ENABLE, V_R_ENABLE_LEN));
    /* The enable is marked, not made (clause 3.3.1 steps 5 to 8b): the switch follows the REFRESH or the reset. */
    CHECK(urdos_platform_marked(&ns_platform, &off, &on) && off == 0u && on == 1u);
    /*
     * SGP.32 v1.3 clause 3.3.1 step 8b, "in case the REFRESH command is not sent": a
     * TERMINAL PROFILE that offers no REFRESH (byte 3 b8 clear), and the same package's
     * marks are carried out at once: the same answer, no mark left, the target enabled.
     */
    {
        bool held_now = false;
        urdos_profile_about target;

        CHECK(ns_card_fresh());
        ns_card.terminal.profile_received = true;
        ns_card.terminal.profile_len = 3u;
        ns_card.terminal.profile[2] = 0x7Fu;
        CHECK_EQ_U(load(V_P_ENABLE, V_P_ENABLE_LEN, &held_now), URDOS_SW_OK);
        CHECK(held_now && answered(V_R_ENABLE, V_R_ENABLE_LEN));
        CHECK(!urdos_platform_marked(&ns_platform, &off, &on) && urdos_platform_profile_about(&ns_platform, 1u, &target) &&
              target.state == (uint8_t)URDOS_PROFILE_ENABLED && ns_card.switch_due);
        CHECK(ns_card_fresh());
        CHECK_EQ_U(load(V_P_ENABLE, V_P_ENABLE_LEN, &held), URDOS_SW_OK);
        CHECK(held && answered(V_R_ENABLE, V_R_ENABLE_LEN));
    }
    /* No rollback was granted before it, so the reset of the grant writes nothing (core/src/psmo.c state_write). */
    CHECK(!rollback_granted(&ns_platform));
    /* The same package again is a replay now: signed, and nothing more kept. */
    CHECK_EQ_U(load(V_P_ENABLE, V_P_ENABLE_LEN, &held), URDOS_SW_OK);
    CHECK(held && answer_len > 4u && answer[0] == 0xBFu && answer[1] == 0x51u);
    CHECK(census_is(1u, 1u));

    /* eim2, brainpoolP256r1, with the association token the card gave it: the card signs on brainpoolP256r1, '84 01 01'. */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_LIST_EIM, V_P_LIST_EIM_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_LIST_EIM, V_R_LIST_EIM_LEN));
    CHECK_EQ_U(counter_of(1u), 1u);

    /* eim3, by its certificate; no CI named: "the first entry of euiccCiPKIdListForSigning", NIST P-256 here. */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_DP, V_P_DP_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_DP, V_R_DP_LEN));
    CHECK_EQ_U(counter_of(2u), 1u);

    /* A token asked for by eim1 as well (the first entry: token 1): the eIM signs with '84 01 01', and so does the card. */
    CHECK(ns_card_with(NULL, 0u, true));
    CHECK_EQ_U(load(V_P_ENABLE_TOKEN1, V_P_ENABLE_TOKEN1_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_ENABLE_TOKEN1, V_R_ENABLE_TOKEN1_LEN));

    /* An empty list is a package: an empty euiccResult, a number taken, the counter set. */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_EMPTY, V_P_EMPTY_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_EMPTY, V_R_EMPTY_LEN) && counter_of(0u) == 5u && census_is(1u, 1u));

    /* The largest counter the card holds (URDOS_EIM_COUNTER_MAX, clause 2.11.1.1 asks for 8388607 at least). */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_COUNTER_LAST, V_P_COUNTER_LAST_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_COUNTER_LAST, V_R_COUNTER_LAST_LEN) && counter_of(0u) == 0xFFFFFFFFu);

    /* Sixteen operations, the most a package carries. */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_SIXTEEN, V_P_SIXTEEN_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_SIXTEEN, V_R_SIXTEEN_LEN));
    {
        uint8_t address[255];
        size_t len = 0u;

        CHECK(urdos_platform_get(&ns_platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, address, sizeof(address), &len) && len == 15u &&
              memcmp(address, "dp.example.test", 15u) == 0);
    }
    printf("LoadEuiccPackage: the result signed on both curves, the eIM's key as a key on both curves and as a certificate, held to the second implementation\n");
}

/* ---- the checks of clause 5.9.1, in their order ---- */

static void test_checks(void)
{
    uint8_t changed[URDOS_ISDR_REQUEST_MAX];
    bool held = false;

    /* "If the eimId is unknown ... unsigned ... containing the eimId": no token, no code (SGP.33-1 v1.2 page 166). */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_UNKNOWN_EIM, V_P_UNKNOWN_EIM_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_E_UNKNOWN_EIM, V_E_UNKNOWN_EIM_LEN) && nothing_changed(0u, 4u));

    /* Seventeen operations exceed the card's capacity: unsigned sizeOverflow, with the token eim2 has. */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_SEVENTEEN, V_P_SEVENTEEN_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_E_SEVENTEEN, V_E_SEVENTEEN_LEN) && nothing_changed(1u, 0u));
    /* Before the signature: the same with the signature spoilt. */
    memcpy(changed, V_P_SEVENTEEN, V_P_SEVENTEEN_LEN);
    changed[V_P_SEVENTEEN_LEN - 1u] ^= 0x01u;
    CHECK_EQ_U(load(changed, V_P_SEVENTEEN_LEN, &held), URDOS_SW_OK);
    CHECK(answered(V_E_SEVENTEEN, V_E_SEVENTEEN_LEN));

    /* A signature by another key: unsigned, with no token where none is configured (SGP.33-1 v1.2 4.2.24 #02) ... */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_BAD_SIGNATURE, V_P_BAD_SIGNATURE_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_E_BAD_SIGNATURE, V_E_BAD_SIGNATURE_LEN) && nothing_changed(0u, 4u));
    /* ... and with it where one is: "If and only if an association token is configured for the eIM". */
    CHECK_EQ_U(load(V_P_BAD_SIGNATURE_TOKEN, V_P_BAD_SIGNATURE_TOKEN_LEN, &held), URDOS_SW_OK);
    CHECK(answered(V_E_BAD_SIGNATURE_TOKEN, V_E_BAD_SIGNATURE_TOKEN_LEN) && nothing_changed(1u, 0u));
    /* Signed by the right key over '84 01 00' while the eIM's token is 1: not what the card verifies. */
    CHECK_EQ_U(load(V_P_TOKEN_LEFT_OUT, V_P_TOKEN_LEFT_OUT_LEN, &held), URDOS_SW_OK);
    CHECK(answered(V_E_TOKEN_LEFT_OUT, V_E_TOKEN_LEFT_OUT_LEN) && nothing_changed(1u, 0u));
    /* Every octet of what is signed counts, the EID among them: a changed EID is a bad signature before it is a wrong EID. */
    memcpy(changed, V_P_REPLAY, V_P_REPLAY_LEN);
    changed[30] ^= 0x80u;
    CHECK_EQ_U(load(changed, V_P_REPLAY_LEN, &held), URDOS_SW_OK);
    CHECK(answered(V_E_BAD_SIGNATURE, V_E_BAD_SIGNATURE_LEN) && nothing_changed(0u, 4u));

    /*
     * eim1's key compressed (RFC 5480 clause 2.2 "MAY", row r10 of SGP.32 v1.3 clause 2.6.4.3): the card takes
     * its Y from X and the parity, and the package verifies as with the uncompressed key, the same answer. X
     * changed in one octet is no point of the curve or another key: unverified. Then a key that is none.
     */
    CHECK(ns_card_with(V_EIM1_KEY_COMPRESSED, V_EIM1_KEY_COMPRESSED_LEN, false));
    CHECK_EQ_U(load(V_P_ENABLE, V_P_ENABLE_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_ENABLE, V_R_ENABLE_LEN));
    {
        uint8_t spoilt[V_EIM1_KEY_COMPRESSED_LEN];

        memcpy(spoilt, V_EIM1_KEY_COMPRESSED, sizeof(spoilt));
        spoilt[sizeof(spoilt) - 1u] ^= 0x01u;
        CHECK(ns_card_with(spoilt, sizeof(spoilt), false));
        CHECK_EQ_U(load(V_P_ENABLE, V_P_ENABLE_LEN, &held), URDOS_SW_OK);
        CHECK(answered(V_E_ENABLE_UNVERIFIED, V_E_ENABLE_UNVERIFIED_LEN) && nothing_changed(0u, 4u));
        /* The parity octet neither '02' nor '03'. */
        memcpy(spoilt, V_EIM1_KEY_COMPRESSED, sizeof(spoilt));
        spoilt[sizeof(spoilt) - 33u] = 0x05u;
        CHECK(ns_card_with(spoilt, sizeof(spoilt), false));
        CHECK_EQ_U(load(V_P_ENABLE, V_P_ENABLE_LEN, &held), URDOS_SW_OK);
        CHECK(answered(V_E_ENABLE_UNVERIFIED, V_E_ENABLE_UNVERIFIED_LEN) && nothing_changed(0u, 4u));
    }
    CHECK(ns_card_with(V_EIM1_KEY, 3u, false));
    CHECK_EQ_U(load(V_P_ENABLE, V_P_ENABLE_LEN, &held), URDOS_SW_OK);
    CHECK(answered(V_E_ENABLE_UNVERIFIED, V_E_ENABLE_UNVERIFIED_LEN) && nothing_changed(0u, 4u));
    /*
     * The two readers of a key at their bounds: every cut of eim1's SubjectPublicKeyInfo, nothing and one octet among them,
     * every cut of a certificate and the certificate whole (eim3's key: not eim1's), and each with an inner length one more
     * than there is: never a key the signature verifies under, never an answer but the unsigned one, nothing written.
     */
    {
        static uint8_t key[V_EIM3_CERT_LEN];
        unsigned kind;
        size_t cut;
        unsigned tried = 0u;
        unsigned held_right = 0u;

        for (kind = 0u; kind < 2u; kind++) {
            const uint8_t *whole = (kind == 0u) ? V_EIM1_KEY : V_EIM3_CERT;
            size_t whole_len = (kind == 0u) ? V_EIM1_KEY_LEN : V_EIM3_CERT_LEN;

            key1_kind = (kind == 0u) ? (uint8_t)URDOS_EIM_KEY_PUBLIC : (uint8_t)URDOS_EIM_KEY_CERTIFICATE;
            for (cut = 0u; cut <= whole_len + 1u; cut++) {
                size_t len = (cut <= whole_len) ? cut : whole_len;

                memcpy(key, whole, whole_len);
                if (cut == whole_len + 1u) {
                    /* The first member's length one more than there is: its content ends behind the value. */
                    key[1] = (uint8_t)(key[1] + 1u);
                }
                if (kind == 0u && cut == whole_len) {
                    continue; /* eim1's key whole verifies: the nominal case */
                }
                tried++;
                if (ns_card_with(key, len, false) && load(V_P_ENABLE, V_P_ENABLE_LEN, &held) == URDOS_SW_OK && held &&
                    answer_len == V_E_ENABLE_UNVERIFIED_LEN && memcmp(answer, V_E_ENABLE_UNVERIFIED, answer_len) == 0 && nothing_changed(0u, 4u)) {
                    held_right++;
                }
            }
        }
        key1_kind = URDOS_EIM_KEY_PUBLIC;
        CHECK_EQ_U(held_right, tried);
        printf("LoadEuiccPackage: the key readers at their bounds, %u keys and certificates cut or overclaiming, each the unsigned error\n", tried);
    }
    /*
     * A CI the card does not hold names the signing key: no signed answer can be made. AddInitialEim
     * takes no such entry (ciPKUnknown, clause 5.9.4), so the card's CI goes after the entry was added.
     */
    CHECK(ns_card_without_nist_ci());
    CHECK_EQ_U(load(V_P_ENABLE, V_P_ENABLE_LEN, &held), URDOS_SW_OK);
    CHECK(answered(V_E_NO_SIGNING_KEY, V_E_NO_SIGNING_KEY_LEN) && nothing_changed(0u, 4u));

    /* "the invalidEid error code", signed (SGP.33-1 v1.2 4.2.24 #03). */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_WRONG_EID, V_P_WRONG_EID_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_E_WRONG_EID, V_E_WRONG_EID_LEN) && nothing_changed(0u, 4u));
    /* "replayError": below the stored counter (4.2.24 #04, the package's counter returned) and equal to it. */
    CHECK_EQ_U(load(V_P_REPLAY, V_P_REPLAY_LEN, &held), URDOS_SW_OK);
    CHECK(answered(V_E_REPLAY, V_E_REPLAY_LEN) && nothing_changed(0u, 4u));
    CHECK_EQ_U(load(V_P_SAME_COUNTER, V_P_SAME_COUNTER_LEN, &held), URDOS_SW_OK);
    CHECK(answered(V_E_SAME_COUNTER, V_E_SAME_COUNTER_LEN) && nothing_changed(0u, 4u));
    /* counterValueOutOfRange: 2^32 and a negative counter, the stored counter returned. */
    CHECK_EQ_U(load(V_P_COUNTER_HIGH, V_P_COUNTER_HIGH_LEN, &held), URDOS_SW_OK);
    CHECK(answered(V_E_COUNTER_HIGH, V_E_COUNTER_HIGH_LEN) && nothing_changed(0u, 4u));
    CHECK_EQ_U(load(V_P_COUNTER_NEGATIVE, V_P_COUNTER_NEGATIVE_LEN, &held), URDOS_SW_OK);
    CHECK(answered(V_E_COUNTER_NEGATIVE, V_E_COUNTER_NEGATIVE_LEN) && nothing_changed(0u, 4u));

    /* Every number spent: signed undefinedError, the package not run. */
    {
        static const uint8_t spent[4] = { 0xFFu, 0xFFu, 0xFFu, 0xFFu };
        uint32_t seq = 0u;

        CHECK(ns_card_fresh());
        CHECK(ns_begin());
        CHECK_EQ_U(urdos_notify_take_sequence(&ns_platform, &seq), URDOS_NOTIFY_OK);
        CHECK_EQ_U(urdos_platform_file_write(&ns_platform, URDOS_PLATFORM_FILE_NOTIFICATIONS, 2u, spent, sizeof(spent)), URDOS_PLATFORM_OK);
        CHECK(ns_commit());
        CHECK_EQ_U(load(V_P_ENABLE, V_P_ENABLE_LEN, &held), URDOS_SW_OK);
        CHECK(held && answered(V_E_SEQ_SPENT, V_E_SEQ_SPENT_LEN));
        CHECK(no_operation_ran() && counter_of(0u) == 4u && census_is(0xFFFFFFFFu, 0u));
    }

    /* The EID before the counter: invalidEid for a package whose counter is a replay as well. */
    {
        CHECK(ns_card_fresh());
        CHECK(ns_begin() && urdos_eim_counter_write(&ns_platform, 0u, 10u) && ns_commit());
        CHECK_EQ_U(load(V_P_WRONG_EID, V_P_WRONG_EID_LEN, &held), URDOS_SW_OK);
        CHECK(answered(V_E_WRONG_EID, V_E_WRONG_EID_LEN) && counter_of(0u) == 10u);
    }
    printf("LoadEuiccPackage: the checks of clause 5.9.1 in their order, each answer held to the second implementation, none of them kept or counted\n");
}

/* ---- the operations, their stops, and the result's bound ---- */

static void test_operations(void)
{
    uint16_t off = 0u;
    uint16_t on = 0u;
    bool held = false;

    /* An operation the module does not have: processingTerminated unknownOrDamagedCommand in its place (4.2.24 #07). */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_UNKNOWN_PSMO, V_P_UNKNOWN_PSMO_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_UNKNOWN_PSMO, V_R_UNKNOWN_PSMO_LEN) && counter_of(0u) == 5u && census_is(1u, 1u));
    CHECK(no_operation_ran());
    /* Behind an enable that is done: the enable's result, then the termination; the enable stands. */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_ENABLE_THEN_UNKNOWN, V_P_ENABLE_THEN_UNKNOWN_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_ENABLE_THEN_UNKNOWN, V_R_ENABLE_THEN_UNKNOWN_LEN) && urdos_platform_marked(&ns_platform, &off, &on));

    /* An error with an operation behind it: its own result, then processingTerminated, the rest not run. */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_STOP, V_P_STOP_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_STOP, V_R_STOP_LEN) && no_operation_ran());
    /* The error of the last operation: its own result alone, as SGP.33-1 v1.2 page 177 has it. */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_STOP_LAST, V_P_STOP_LAST_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_STOP_LAST, V_R_STOP_LAST_LEN) && counter_of(0u) == 5u);
    /* A second enable in one package fails; the first stands. */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_TWO_ENABLES, V_P_TWO_ENABLES_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_TWO_ENABLES, V_R_TWO_ENABLES_LEN) && urdos_platform_marked(&ns_platform, &off, &on));
    /* An eCO the codec refused: its executor gives the code, the rest is terminated. */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_REFUSED_ECO, V_P_REFUSED_ECO_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_REFUSED_ECO, V_R_REFUSED_ECO_LEN) && eims_on(&ns_platform) == 3u && counter_of(1u) == 1u);

    /* listProfileInfo: a list that fits the bound is the result; one that does not, resultSizeOverflow in its place. */
    CHECK(ns_card_fresh() && ns_icons(V_LIST_FITS_ICON, 0u));
    CHECK_EQ_U(load(V_P_LIST, V_P_LIST_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_LIST, V_R_LIST_LEN) && kept(V_R_LIST, V_R_LIST_LEN));
    CHECK(V_R_LIST_LEN > 1024u && V_R_LIST_LEN <= URDOS_EIM_PACKAGE_RESULT_MAX);
    CHECK(ns_card_fresh() && ns_icons(V_LIST_FITS_ICON, V_LIST_FITS_ICON));
    CHECK_EQ_U(load(V_P_LIST_ALL, V_P_LIST_ALL_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_LIST_OVERFLOW, V_R_LIST_OVERFLOW_LEN) && counter_of(0u) == 5u && census_is(1u, 1u));
    /* Past the bound and within the response buffer (two icons of 750 octets, some 1,640 octets): the bound is 1,536. */
    CHECK(ns_card_fresh() && ns_icons(750u, 750u));
    CHECK_EQ_U(load(V_P_LIST_ALL, V_P_LIST_ALL_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_LIST_OVERFLOW, V_R_LIST_OVERFLOW_LEN));
    /* With an operation behind it, that one is not run: the list took its place to the end. */
    CHECK(ns_card_fresh() && ns_icons(V_LIST_FITS_ICON, V_LIST_FITS_ICON));
    CHECK_EQ_U(load(V_P_LIST_THEN_ENABLE, V_P_LIST_THEN_ENABLE_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_LIST_THEN_ENABLE, V_R_LIST_THEN_ENABLE_LEN) && !urdos_platform_marked(&ns_platform, &off, &on));

    /*
     * The room kept for the operations still to come: a list of 1,516 to 1,524 octets is the result alone, and with an
     * enable behind it is resultSizeOverflow, the enable not run (core/src/eim_package.c, fits()).
     */
    CHECK(ns_card_fresh() && ns_icons(V_RESERVE_ICON, V_RESERVE_ICON));
    CHECK_EQ_U(load(V_P_LIST_ALL, V_P_LIST_ALL_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_LIST_RESERVE, V_R_LIST_RESERVE_LEN) && V_R_LIST_RESERVE_LEN >= 1516u && V_R_LIST_RESERVE_LEN <= 1524u);
    CHECK(ns_card_fresh() && ns_icons(V_RESERVE_ICON, V_RESERVE_ICON));
    CHECK_EQ_U(load(V_P_LIST_THEN_ENABLE, V_P_LIST_THEN_ENABLE_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_LIST_THEN_ENABLE, V_R_LIST_THEN_ENABLE_LEN) && !urdos_platform_marked(&ns_platform, &off, &on));

    /* No room for one more result: "return the signed eUICC Package Result to the IPA without storing it". */
    {
        static const uint8_t body[3] = { 0xBFu, 0x51u, 0x00u };
        uint32_t seq = 0u;
        unsigned i;

        CHECK(ns_card_fresh());
        CHECK(ns_begin());
        for (i = 0u; i < URDOS_NOTIFY_RESULTS_MAX; i++) {
            CHECK_EQ_U(urdos_notify_take_sequence(&ns_platform, &seq), URDOS_NOTIFY_OK);
            CHECK_EQ_U(urdos_notify_keep(&ns_platform, URDOS_NOTIFY_PACKAGE_RESULT, seq, 0u, body, sizeof(body)), URDOS_NOTIFY_OK);
        }
        CHECK(ns_commit());
        CHECK_EQ_U(load(V_P_ENABLE, V_P_ENABLE_LEN, &held), URDOS_SW_OK);
        CHECK(held && answered(V_R_ENABLE_SEQ5, V_R_ENABLE_SEQ5_LEN));
        CHECK(census_is(5u, URDOS_NOTIFY_RESULTS_MAX) && counter_of(0u) == 5u);
    }
    printf("LoadEuiccPackage: the operations in order, their stops and terminations, a refused storage undoing the package, the result's bound\n");
}

/* ---- what is not a package, and a card that is no eUICC ---- */

static void test_not_packages(void)
{
    static const uint8_t cut_head[] = { 0xBF, 0x51 };
    static const uint8_t over[] = { 0xBF, 0x51, 0x82, 0x01, 0x00, 0x30 };
    uint8_t changed[URDOS_ISDR_REQUEST_MAX];
    size_t len;
    bool held = false;

    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_ENABLE, 0u, &held), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(load(V_P_ENABLE, 1u, &held), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(load(cut_head, sizeof(cut_head), &held), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(load(over, sizeof(over), &held), URDOS_SW_INCORRECT_DATA);
    /* Every cut of a package is no package: '6A 80', nothing done. */
    for (len = 2u; len < V_P_ENABLE_LEN; len++) {
        if (load(V_P_ENABLE, len, &held) != URDOS_SW_INCORRECT_DATA) {
            CHECK(false);
            printf("  a package cut to %lu octets was taken\n", (unsigned long)len);
            break;
        }
    }
    /* Its length claiming one octet more than there is. */
    memcpy(changed, V_P_ENABLE, V_P_ENABLE_LEN);
    changed[3] = (uint8_t)(changed[3] + 1u);
    CHECK_EQ_U(load(changed, V_P_ENABLE_LEN, &held), URDOS_SW_INCORRECT_DATA);
    CHECK(nothing_changed(0u, 4u));

    /* A card with no platform has no eUICC. */
    memset(&ns_card, 0, sizeof(ns_card));
    {
        urdos_der_out w;

        urdos_der_out_begin(&w, ns_card.isdr.response, sizeof(ns_card.isdr.response));
        CHECK_EQ_U(urdos_eim_load_package(&ns_card, 0u, &w), URDOS_SW_TECHNICAL_PROBLEM);
    }
}

/* ---- the tests' card through APDUs: the power cut, the delivery ---- */

static uint8_t response[4096];
static size_t response_len;

/*
 * STORE DATA with the package in blocks of up to 255 octets (SGP.22 v2.7 Tables 47 and 48: P1 '11', '91' for the last,
 * P2 the block's number), then GET RESPONSE until the end. The last status.
 */
static unsigned send_package(const uint8_t *package, size_t len)
{
    uint8_t apdu[URDOS_COMMAND_MAX];
    size_t at = 0u;
    uint8_t block = 0u;
    unsigned sw = 0u;

    response_len = 0u;
    while (at < len) {
        size_t piece = (len - at > 255u) ? 255u : len - at;

        apdu[0] = 0x80u;
        apdu[1] = 0xE2u;
        apdu[2] = (at + piece == len) ? 0x91u : 0x11u;
        apdu[3] = block++;
        apdu[4] = (uint8_t)piece;
        memcpy(&apdu[5], &package[at], piece);
        sw = run(apdu, 5u + piece);
        at += piece;
        if (at < len && sw != 0x9000u) {
            return sw;
        }
    }
    while ((sw & 0xFF00u) == 0x6100u) {
        uint8_t get[5] = { 0x00u, 0xC0u, 0x00u, 0x00u, (uint8_t)(sw & 0xFFu) };

        sw = run(get, sizeof(get));
        if (out_len < 2u || response_len + out_len - 2u > sizeof(response)) {
            return 0u;
        }
        memcpy(&response[response_len], out, out_len - 2u);
        response_len += out_len - 2u;
    }
    return sw;
}

static bool card_ready(void)
{
    return run_hex(DECLARE_IPAD) == 0x9000u && run_hex("00A4040010" ISD_R) == 0x6127u;
}

static uint8_t slot_state(uint16_t slot)
{
    urdos_profile_about about;

    return urdos_platform_profile_about(test_card_platform(), slot, &about) ? about.state : 0u;
}

static uint32_t card_counter(void)
{
    return counter_on(test_card_platform(), 0u);
}

/* The tests' card with the second profile and eim1 configured (counter 0), the IPAd declared, the ISD-R selected. */
static test_backing card_backing = TEST_ON_SLICE_PAGE;


/* eim1 added by AddInitialEim over APDUs (STORE DATA to the ISD-R, the IPAd declared). */
static bool card_with_eim(void)
{
    static uint8_t request[URDOS_ISDR_REQUEST_MAX];
    eim_entry e1 = eim_of(EIM1, sizeof(EIM1) - 1u, URDOS_EIM_KEY_PUBLIC, V_EIM1_KEY, V_EIM1_KEY_LEN, CI_NIST, false, 0u);
    size_t len = add_initial_request(&e1, 1u, request, sizeof(request));

    fresh_on(card_backing, TEST_IMAGE_SECOND_PROFILE);
    return test_card_platform() != NULL && card_ready() && len > 0u && send_package(request, len) == 0x9000u && add_initial_ok(response, response_len) &&
           eims_on(test_card_platform()) == 1u;
}

/* An icon of `len` octets in the metadata of the card's second profile (its ICCID, TEST_ICCID_SECOND, is in the registry). */
static bool card_icon(size_t len)
{
    static uint8_t icon[1024];
    urdos_es10_profile profile;

    memset(icon, 'N', sizeof(icon));
    memset(&profile, 0, sizeof(profile));
    profile.present = URDOS_ES10_HAS_ICON | URDOS_ES10_HAS_ICON_TYPE;
    profile.icon = icon;
    profile.icon_len = (uint16_t)len;
    test_work_begins();
    CHECK_EQ_U(urdos_metadata_store(test_card_platform(), TEST_SLOT_SECOND, &profile, (uint8_t)URDOS_RSP_CURVE_P256), URDOS_PLATFORM_OK);
    test_work_ends();
    return len <= sizeof(icon);
}

/* The kept result, by RetrieveNotificationsList over APDUs: the answer holds `result` whole. */
static bool card_kept(const uint8_t *result, size_t len)
{
    return send_package(RETRIEVE_RESULTS, sizeof(RETRIEVE_RESULTS)) == 0x9000u && ns_holds(response, response_len, result, len);
}

/* What a package of the power cut changes, and how the card is read after it. */
typedef enum { CUT_PSMO, CUT_ECO, CUT_DELETE, CUT_ROLLBACK } cut_package;

/* The package's change whole (`whole`) or not at all, read on the card after a power cycle. */
static bool card_as(cut_package kind, bool whole, bool dp_was, const uint8_t *dp_before, size_t dp_before_len)
{
    uint8_t dp_now[255];
    size_t dp_now_len = 0u;
    bool dp_has = urdos_platform_get(test_card_platform(), URDOS_PLATFORM_DEFAULT_DP_ADDRESS, dp_now, sizeof(dp_now), &dp_now_len);
    bool dp_set = dp_has && dp_now_len == 15u && memcmp(dp_now, "dp.example.test", 15u) == 0;
    bool dp_kept = dp_was ? (dp_has && dp_now_len == dp_before_len && memcmp(dp_now, dp_before, dp_now_len) == 0) : !dp_has;
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    urdos_notify_census census;
    urdos_eim_basis basis;
    uint16_t off;
    uint16_t on;

    if (!urdos_notify_census_of(test_card_platform(), &census) || !urdos_psmo_state(test_card_platform(), state) ||
        urdos_platform_marked(test_card_platform(), &off, &on) || state[URDOS_PSMO_S_DELETES] != 0u) {
        return false;
    }
    if (!whole) {
        return card_counter() == 0u && census.results == 0u && eims_on(test_card_platform()) == 1u && slot_state(0u) == URDOS_PROFILE_ENABLED &&
               slot_state(TEST_SLOT_SECOND) == URDOS_PROFILE_DISABLED && dp_kept && !rollback_granted(test_card_platform()) &&
               !urdos_eim_rollback_basis(&card, &basis);
    }
    if (card_counter() != 1u || census.results != 1u) {
        return false;
    }
    switch (kind) {
    case CUT_PSMO:
        /* The marked enable carried out by the start (urdos_card_power_on), the address set. */
        return slot_state(TEST_SLOT_SECOND) == URDOS_PROFILE_ENABLED && slot_state(0u) == URDOS_PROFILE_DISABLED && dp_set && eims_on(test_card_platform()) == 1u;
    case CUT_ROLLBACK:
        /* The enable carried out by the start, the grant and its basis kept with the package. */
        return slot_state(TEST_SLOT_SECOND) == URDOS_PROFILE_ENABLED && slot_state(0u) == URDOS_PROFILE_DISABLED && dp_kept &&
               rollback_granted(test_card_platform()) && urdos_eim_rollback_basis(&card, &basis) && basis.answer.count == 1u;
    case CUT_ECO:
        /* eim9 and eim8 in the module files, eim1's counter with them. */
        return eims_on(test_card_platform()) == 3u && slot_state(TEST_SLOT_SECOND) == URDOS_PROFILE_DISABLED && dp_kept;
    default:
        /* The profile deleted after the command (or by the start, its deletion cut in its middle: urdos_psmo_start). */
        return slot_state(TEST_SLOT_SECOND) != URDOS_PROFILE_DISABLED && slot_state(TEST_SLOT_SECOND) != URDOS_PROFILE_ENABLED &&
               slot_state(0u) == URDOS_PROFILE_ENABLED && eims_on(test_card_platform()) == 1u && dp_kept;
    }
}

/*
 * The power cut at every flash operation of a package, in the three ways an operation can be cut: afterwards the
 * package is there whole (the change, the result kept with its number, the counter) or not at all (clause 5.9.1, page
 * 125). Before: the same package again is taken and answers as the vector. After: it is a replay, and the kept result
 * is the vector's. The operations counted are the command's and, for a deletion, those of its own transaction after it
 * (clause 3.3.1 step 8b), so a cut there is met too.
 */
static void power_cut(const char *what, const uint8_t *package, size_t len, const uint8_t *result, size_t result_len, cut_package kind)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    uint8_t dp_before[255];
    size_t dp_before_len = 0u;
    bool dp_was;
    unsigned long total;
    unsigned long cut;
    unsigned before = 0u;
    unsigned after = 0u;

    CHECK(card_with_eim());
    dp_was = urdos_platform_get(test_card_platform(), URDOS_PLATFORM_DEFAULT_DP_ADDRESS, dp_before, sizeof(dp_before), &dp_before_len);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    card_flash.ops = 0;
    CHECK_EQ_U(send_package(package, len), 0x9000u);
    CHECK(response_len == result_len && memcmp(response, result, result_len) == 0);
    total = card_flash.ops;
    CHECK(total >= 1u);
    for (cut = 1u; cut <= total * 3u; cut++) {
        bool whole;
        bool none;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle() || !card_ready()) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
        (void)send_package(package, len);
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        whole = card_as(kind, true, dp_was, dp_before, dp_before_len);
        none = card_as(kind, false, dp_was, dp_before, dp_before_len);
        if (whole == none) {
            CHECK(false);
            printf("  %s cut at operation %lu (style %lu): neither the package whole nor none of it\n", what, (cut - 1u) % total + 1u,
                   (cut - 1u) / total);
            return;
        }
        if (!card_ready()) {
            CHECK(false);
            return;
        }
        if (none) {
            before++;
            if (send_package(package, len) != 0x9000u || response_len != result_len || memcmp(response, result, result_len) != 0) {
                CHECK(false);
                printf("  %s cut at operation %lu: taken again, it did not answer as the vector\n", what, cut);
                return;
            }
        } else {
            after++;
            /* A replay: euiccPackageErrorSigned ('BF51' with its alternative [1]) and replayError. */
            if (send_package(package, len) != 0x9000u || response_len < 8u || response[0] != 0xBFu || response[1] != 0x51u ||
                !ns_holds(response, response_len, (const uint8_t[]){ 0x02u, 0x01u, 0x04u, 0x5Fu, 0x37u }, 5u) || !card_kept(result, result_len)) {
                CHECK(false);
                printf("  %s cut at operation %lu: after it, the package was not a replay or its result not kept\n", what, cut);
                return;
            }
        }
        CHECK(!card_flash.violation);
    }
    CHECK(before > 0u && after > 0u);
    CHECK_EQ_U(before + after, total * 3u);
    printf("LoadEuiccPackage, %s, %s store: the power cut at each of its %lu flash operations in 3 styles: %u times none of it, %u times all of it\n",
           what, (card_backing == TEST_ON_SLICE_PAGE) ? "page" : "sector", total, before, after);
}

/*
 * The storage refusing from each flash operation of a package on: the command is '64 00', or its transaction is not
 * kept, and after the next start the card is as before it (clause 5.9.1: "SHALL ... leave the eUICC ... in its original
 * state"). The operations of the deletion's own transaction after the command are among those refused: the package
 * then holds and the deletion is carried out by the next start.
 */
static void refused(const char *what, const uint8_t *package, size_t len, cut_package kind)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    uint8_t dp_before[255];
    size_t dp_before_len = 0u;
    bool dp_was;
    unsigned long total;
    unsigned long k;
    unsigned undone = 0u;
    unsigned held = 0u;

    CHECK(card_with_eim());
    dp_was = urdos_platform_get(test_card_platform(), URDOS_PLATFORM_DEFAULT_DP_ADDRESS, dp_before, sizeof(dp_before), &dp_before_len);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    card_flash.ops = 0;
    CHECK_EQ_U(send_package(package, len), 0x9000u);
    total = card_flash.ops;
    for (k = 1u; k <= total; k++) {
        unsigned sw;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle() || !card_ready()) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0;
        card_flash.refuse_from = k;
        sw = send_package(package, len);
        card_flash.refuse_from = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        if (card_as(kind, false, dp_was, dp_before, dp_before_len)) {
            undone++;
            if (sw == 0x9000u) {
                CHECK(false);
                printf("  %s refused from operation %lu: nothing kept, and yet '90 00'\n", what, k);
                return;
            }
        } else if (card_as(kind, true, dp_was, dp_before, dp_before_len)) {
            held++;
        } else {
            CHECK(false);
            printf("  %s refused from operation %lu: neither the package whole nor none of it\n", what, k);
            return;
        }
        CHECK(!card_flash.violation);
    }
    CHECK(undone > 0u);
    printf("LoadEuiccPackage, %s: the storage refusing from each of its %lu flash operations on: %u times undone ('64 00'), %u times kept\n", what,
           total, undone, held);
}

/*
 * No package both enables a profile and adds an eIM (EuiccPackage is a CHOICE), so the packages are
 * two, and a third: the deletion of a disabled profile, its mark carried out after the command. Both
 * erase units; the module files of addEim and DEVICE_STATE (the deletion) are among what a cut meets.
 */
static void test_power_cut(void)
{
    static const test_backing backings[2] = { TEST_ON_SLICE_PAGE, TEST_ON_SLICE_SECTOR };
    unsigned b;

    for (b = 0u; b < 2u; b++) {
        card_backing = backings[b];
        power_cut("enable and setDefaultDpAddress", V_C_PSMO, V_C_PSMO_LEN, V_C_PSMO_RESULT, V_C_PSMO_RESULT_LEN, CUT_PSMO);
        power_cut("addEim twice", V_C_ECO, V_C_ECO_LEN, V_C_ECO_RESULT, V_C_ECO_RESULT_LEN, CUT_ECO);
        power_cut("delete of a disabled profile", V_C_DELETE, V_C_DELETE_LEN, V_C_DELETE_RESULT, V_C_DELETE_RESULT_LEN, CUT_DELETE);
        power_cut("enable with rollbackFlag and its basis", V_C_ROLLBACK, V_C_ROLLBACK_LEN, V_C_ROLLBACK_RESULT, V_C_ROLLBACK_RESULT_LEN, CUT_ROLLBACK);
    }
    card_backing = TEST_ON_SLICE_PAGE;
    refused("enable and setDefaultDpAddress", V_C_PSMO, V_C_PSMO_LEN, CUT_PSMO);
    refused("addEim twice", V_C_ECO, V_C_ECO_LEN, CUT_ECO);
    refused("delete of a disabled profile", V_C_DELETE, V_C_DELETE_LEN, CUT_DELETE);
    refused("enable with rollbackFlag and its basis", V_C_ROLLBACK, V_C_ROLLBACK_LEN, CUT_ROLLBACK);
}

static void test_through_apdus(void)
{
    uint8_t first[URDOS_RESPONSE_MAX];
    unsigned sw;

    /* The gate: the IPAd's alone (SGP.32 v1.3 clause 3.8.2). */
    CHECK(card_with_eim());
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(send_package(V_C_PSMO, V_C_PSMO_LEN), 0x6985u);
    CHECK(card_counter() == 0u);

    /* A result longer than a response APDU, in pieces from the ISD-R's buffer, whole as the vector. */
    CHECK(card_with_eim() && card_icon(V_LIST_FITS_ICON));
    CHECK_EQ_U(send_package(V_C_LIST, V_C_LIST_LEN), 0x9000u);
    CHECK(response_len == V_C_LIST_RESULT_LEN && memcmp(response, V_C_LIST_RESULT, V_C_LIST_RESULT_LEN) == 0);
    CHECK(V_C_LIST_RESULT_LEN > 4u * URDOS_RESPONSE_MAX);
    /* Interrupted after its first piece: the rest is dropped (TS 102 221 v18.4 clause 12.1.1.1), the result stays kept. */
    CHECK(card_with_eim() && card_icon(V_LIST_FITS_ICON));
    {
        uint8_t apdu[URDOS_COMMAND_MAX];

        apdu[0] = 0x80u;
        apdu[1] = 0xE2u;
        apdu[2] = 0x91u;
        apdu[3] = 0x00u;
        apdu[4] = (uint8_t)V_C_LIST_LEN;
        memcpy(&apdu[5], V_C_LIST, V_C_LIST_LEN);
        CHECK_EQ_U(run(apdu, 5u + V_C_LIST_LEN), 0x6100u);
        CHECK_EQ_U(run_hex("00C0000000"), 0x6100u);
        memcpy(first, out, URDOS_RESPONSE_MAX);
        CHECK(memcmp(first, V_C_LIST_RESULT, URDOS_RESPONSE_MAX) == 0);
        /* STATUS with no data returned (TS 102 221 v18.4 clause 11.1.2.2, P2 '0C'). */
        CHECK_EQ_U(run_hex("80F2000C00"), 0x9000u);
    }
    /* "If the sequence is not respected ... technical problem, no precise diagnosis" (TS 102 221 v18.4 clause 12.1.1.1). */
    CHECK_EQ_U(run_hex("00C0000000"), 0x6F00u);
    CHECK(card_kept(V_C_LIST_RESULT, V_C_LIST_RESULT_LEN));

    /* An enable with a terminal that offers REFRESH: the result first, then '91 XX' for the REFRESH (clause 3.3.1 step 8a). */
    CHECK(card_with_eim());
    CHECK_EQ_U(run_hex("8010000004" "FFFFFFFF"), 0x9000u);
    sw = send_package(V_C_PSMO, V_C_PSMO_LEN);
    CHECK_EQ_U(sw & 0xFF00u, 0x9100u);
    CHECK(response_len == V_C_PSMO_RESULT_LEN && memcmp(response, V_C_PSMO_RESULT, V_C_PSMO_RESULT_LEN) == 0);
}

/* ---- the codes, whole ---- */

static void test_code_rows(void)
{
#define CODEC_ROW(SET, NAME, VALUE) { URDOS_EIM_SET_##SET, (VALUE) },
    static const struct {
        urdos_eim_code_set set;
        uint32_t value;
    } codec[] = { URDOS_EIM_CODE_TABLE(CODEC_ROW) };
#undef CODEC_ROW
#define MINE_ROW(SET, NAME, PROVOKED, WHY) { URDOS_EIM_SET_##SET, URDOS_EIM_##SET##_##NAME, (PROVOKED), (WHY) },
    static const struct {
        urdos_eim_code_set set;
        uint32_t value;
        bool provoked;
        const char *why;
    } mine[] = { URDOS_EIM_PACKAGE_CODES(MINE_ROW) };
#undef MINE_ROW
    /* Where each answered code is: the vector a test above held the card's answer to, with the code as it stands there. */
    static const struct {
        urdos_eim_code_set set;
        uint32_t value;
        const uint8_t *vector;
        size_t len;
        uint8_t octets[5];
        size_t octets_len;
    } where[] = {
        { URDOS_EIM_SET_PACKAGE_ERROR, URDOS_EIM_PACKAGE_ERROR_INVALID_EID, V_E_WRONG_EID, V_E_WRONG_EID_LEN, { 0x02, 0x01, 0x03, 0x5F, 0x37 }, 5u },
        { URDOS_EIM_SET_PACKAGE_ERROR, URDOS_EIM_PACKAGE_ERROR_REPLAY_ERROR, V_E_REPLAY, V_E_REPLAY_LEN, { 0x02, 0x01, 0x04, 0x5F, 0x37 }, 5u },
        { URDOS_EIM_SET_PACKAGE_ERROR, URDOS_EIM_PACKAGE_ERROR_COUNTER_VALUE_OUT_OF_RANGE, V_E_COUNTER_HIGH, V_E_COUNTER_HIGH_LEN,
          { 0x02, 0x01, 0x06, 0x5F, 0x37 }, 5u },
        { URDOS_EIM_SET_PACKAGE_ERROR, URDOS_EIM_PACKAGE_ERROR_UNDEFINED_ERROR, V_E_SEQ_SPENT, V_E_SEQ_SPENT_LEN, { 0x02, 0x01, 0x7F, 0x5F, 0x37 }, 5u },
        { URDOS_EIM_SET_PACKAGE_UNSIGNED_ERROR, URDOS_EIM_PACKAGE_UNSIGNED_ERROR_SIZE_OVERFLOW, V_E_SEVENTEEN, V_E_SEVENTEEN_LEN, { 0x8F, 0x01, 0x0F }, 3u },
        { URDOS_EIM_SET_PACKAGE_UNSIGNED_ERROR, URDOS_EIM_PACKAGE_UNSIGNED_ERROR_UNDEFINED_ERROR, V_E_NO_SIGNING_KEY, V_E_NO_SIGNING_KEY_LEN,
          { 0x8F, 0x01, 0x7F }, 3u },
        { URDOS_EIM_SET_TERMINATED, URDOS_EIM_TERMINATED_RESULT_SIZE_OVERFLOW, V_R_LIST_OVERFLOW, V_R_LIST_OVERFLOW_LEN, { 0x30, 0x03, 0x02, 0x01, 0x01 }, 5u },
        { URDOS_EIM_SET_TERMINATED, URDOS_EIM_TERMINATED_UNKNOWN_OR_DAMAGED_COMMAND, V_R_UNKNOWN_PSMO, V_R_UNKNOWN_PSMO_LEN,
          { 0x30, 0x03, 0x02, 0x01, 0x02 }, 5u },
        { URDOS_EIM_SET_TERMINATED, URDOS_EIM_TERMINATED_UNDEFINED_ERROR, V_R_STOP, V_R_STOP_LEN, { 0x83, 0x01, 0x01, 0x02, 0x01 }, 5u },
    };
    unsigned rows = 0u;
    unsigned provoked = 0u;
    size_t i;
    size_t j;

    for (i = 0u; i < sizeof(codec) / sizeof(codec[0]); i++) {
        unsigned found = 0u;

        if (codec[i].set != URDOS_EIM_SET_PACKAGE_ERROR && codec[i].set != URDOS_EIM_SET_PACKAGE_UNSIGNED_ERROR && codec[i].set != URDOS_EIM_SET_TERMINATED) {
            continue;
        }
        rows++;
        for (j = 0u; j < sizeof(mine) / sizeof(mine[0]); j++) {
            found += (mine[j].set == codec[i].set && mine[j].value == codec[i].value) ? 1u : 0u;
        }
        CHECK_EQ_U(found, 1u);
    }
    CHECK_EQ_U(rows, sizeof(mine) / sizeof(mine[0]));
    for (j = 0u; j < sizeof(mine) / sizeof(mine[0]); j++) {
        unsigned found = 0u;

        CHECK(mine[j].why != NULL && mine[j].why[0] != '\0');
        for (i = 0u; i < sizeof(where) / sizeof(where[0]); i++) {
            if (where[i].set == mine[j].set && where[i].value == mine[j].value) {
                found++;
                CHECK(ns_holds(where[i].vector, where[i].len, where[i].octets, where[i].octets_len));
            }
        }
        CHECK_EQ_U(found, mine[j].provoked ? 1u : 0u);
        provoked += mine[j].provoked ? 1u : 0u;
    }
    printf("LoadEuiccPackage: EuiccPackageErrorCode, EuiccPackageUnsignedErrorCode and processingTerminated, %u rows: %u answered by a test, %u "
           "named not supported\n", rows, provoked, rows - provoked);
}

/* A result made alone, as ProfileRollback's new one: the next number, eim2's curve and token, kept. */
static void test_issue(void)
{
    static const urdos_eim_result rollback = { URDOS_EIM_RESULT_ROLLBACK, false, URDOS_EIM_ROLLBACK_OK, 0u, { NULL, 0u }, NULL, 0u };
    urdos_eim_answer a;
    urdos_der_out w;
    const uint8_t *data;
    size_t len = 0u;

    CHECK(ns_card_fresh());
    memset(&a, 0, sizeof(a));
    a.eim_id.data = EIM2;
    a.eim_id.length = sizeof(EIM2) - 1u;
    a.counter = 3u;
    a.results = &rollback;
    a.count = 1u;
    urdos_der_out_begin(&w, ns_card.isdr.response, sizeof(ns_card.isdr.response));
    CHECK(ns_begin());
    CHECK_EQ_U(urdos_eim_result_issue(&ns_card, 1u, &a, &w), URDOS_SW_OK);
    CHECK(ns_commit());
    data = urdos_der_out_data(&w, &len);
    CHECK(data != NULL && len == V_R_ISSUE_LEN && memcmp(data, V_R_ISSUE, len) == 0);
    CHECK(census_is(1u, 1u) && kept(V_R_ISSUE, V_R_ISSUE_LEN));
    /* An entry that is not there. */
    urdos_der_out_begin(&w, ns_card.isdr.response, sizeof(ns_card.isdr.response));
    CHECK(ns_begin());
    CHECK_EQ_U(urdos_eim_result_issue(&ns_card, 9u, &a, &w), URDOS_SW_TECHNICAL_PROBLEM);
    CHECK(ns_commit());
    urdos_random_clear(&ns_card.random);
}


/* ---- the Rollback Mechanism, the buffers of a package, one REFRESH ---- */

/* ProfileRollback on the platform NS, by the package's function in a transaction of its own; the answer as load() keeps it. */
static unsigned rollback(void)
{
    urdos_der_out w;
    const uint8_t *data;
    unsigned sw;
    bool began;

    memcpy(ns_card.isdr.request, V_ROLLBACK_REQUEST, V_ROLLBACK_REQUEST_LEN);
    urdos_der_out_begin(&w, ns_card.isdr.response, sizeof(ns_card.isdr.response));
    began = ns_begin();
    sw = (unsigned)urdos_eim_rollback(&ns_card, V_ROLLBACK_REQUEST_LEN, &w);
    if (!began || !ns_commit()) {
        sw = 0u;
    }
    urdos_random_clear(&ns_card.random);
    answer_len = 0u;
    data = urdos_der_out_data(&w, &answer_len);
    if (data != NULL && answer_len <= sizeof(answer)) {
        memcpy(answer, data, answer_len);
    } else {
        answer_len = 0u;
    }
    return sw;
}

/* The marks of the package carried out as a start carries them out (card.c start_platform), so that a function may follow. */
static bool marks_carried_out(void)
{
    uint16_t off;
    uint16_t on;

    return urdos_platform_marked(&ns_platform, &off, &on) && ns_begin() && urdos_platform_carry_out(&ns_platform) == URDOS_PLATFORM_OK &&
           ns_commit() && !urdos_platform_marked(&ns_platform, &off, &on);
}

static bool retrieved_holds(const uint8_t *result, size_t len)
{
    uint8_t held[URDOS_ISDR_RESPONSE_MAX];
    size_t held_len = answer_len;
    bool found;

    memcpy(held, answer, answer_len);
    found = kept(result, len);
    memcpy(answer, held, held_len);
    answer_len = held_len;
    return found;
}

/*
 * The grant of the Rollback Mechanism (clause 3.4.1 step 3) and ProfileRollback (clause 5.9.16) through
 * the real package: the new result is the package's with rollbackResult behind its results, made by
 * urdos_eim_result_issue from the basis LoadEuiccPackage kept, under the next number, the old one removed;
 * any package after the grant resets it (clause 5.9.1); a result the IPA removed already is no obstacle.
 */
static void test_rollback(void)
{
    urdos_eim_basis basis;
    uint16_t off = 0u;
    uint16_t on = 0u;
    bool held = false;

    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_ENABLE_ROLLBACK, V_P_ENABLE_ROLLBACK_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_ENABLE_ROLLBACK, V_R_ENABLE_ROLLBACK_LEN) && rollback_granted(&ns_platform));
    CHECK(urdos_eim_rollback_basis(&ns_card, &basis) && basis.answer.count == 2u && basis.previous_seq == 1u && basis.eim_index == 0u);
    /* While the enable waits for its REFRESH the card refuses the function ('69 85'). */
    CHECK_EQ_U(rollback(), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK(marks_carried_out());
    CHECK_EQ_U(rollback(), URDOS_SW_OK);
    CHECK(answered(V_ROLLBACK_OK, V_ROLLBACK_OK_LEN));
    CHECK(census_is(2u, 1u) && retrieved_holds(V_R_ROLLBACK_AGAIN, V_R_ROLLBACK_AGAIN_LEN) && !retrieved_holds(V_R_ENABLE_ROLLBACK, V_R_ENABLE_ROLLBACK_LEN));
    /* With the refresh flag: marked, profile A to be enabled again; the grant and its basis spent. */
    CHECK(urdos_platform_marked(&ns_platform, &off, &on) && off == 1u && on == 0u);
    CHECK(!rollback_granted(&ns_platform) && !urdos_eim_rollback_basis(&ns_card, &basis));
    CHECK(marks_carried_out());
    CHECK_EQ_U(rollback(), URDOS_SW_OK);
    CHECK(answered(V_ROLLBACK_NOT_ALLOWED, V_ROLLBACK_NOT_ALLOWED_LEN) && census_is(2u, 1u));

    /* Any package after the grant resets it, an eCO package of another eIM too ("Reset any authorisation ..."). */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_ENABLE_ROLLBACK, V_P_ENABLE_ROLLBACK_LEN, &held), URDOS_SW_OK);
    CHECK(held && rollback_granted(&ns_platform) && marks_carried_out());
    CHECK_EQ_U(load(V_P_LIST_EIM, V_P_LIST_EIM_LEN, &held), URDOS_SW_OK);
    /* (its result takes number 2: V_R_LIST_EIM's octets but the sequence number) */
    CHECK(held && answer_len == V_R_LIST_EIM_LEN && answer[0] == 0xBFu && answer[1] == 0x51u && !rollback_granted(&ns_platform));
    CHECK_EQ_U(rollback(), URDOS_SW_OK);
    CHECK(answered(V_ROLLBACK_NOT_ALLOWED, V_ROLLBACK_NOT_ALLOWED_LEN));

    /* The previous result removed by the IPA before the rollback: the new one is made from the basis all the same. */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_ENABLE_ROLLBACK, V_P_ENABLE_ROLLBACK_LEN, &held), URDOS_SW_OK);
    {
        bool removed = false;

        CHECK(held && ns_begin() && urdos_notify_remove(&ns_platform, 1u, &removed) == URDOS_NOTIFY_OK && removed && ns_commit());
    }
    CHECK(marks_carried_out());
    CHECK_EQ_U(rollback(), URDOS_SW_OK);
    CHECK(answered(V_ROLLBACK_OK, V_ROLLBACK_OK_LEN) && census_is(2u, 1u));

    /* A basis that does not read (not one this code wrote): ProfileRollback answers undefinedError and changes nothing. */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_ENABLE_ROLLBACK, V_P_ENABLE_ROLLBACK_LEN, &held), URDOS_SW_OK);
    {
        static const uint8_t spoilt[1] = { 0x09u };

        CHECK(held && marks_carried_out() && ns_begin() &&
              urdos_platform_file_write(&ns_platform, URDOS_PLATFORM_FILE_EIM_ROLLBACK, 0u, spoilt, sizeof(spoilt)) == URDOS_PLATFORM_OK && ns_commit());
    }
    CHECK_EQ_U(rollback(), URDOS_SW_OK);
    CHECK(answer_len == 6u && answer[0] == 0xBFu && answer[1] == 0x58u && answer[5] == 0x7Fu);
    CHECK(rollback_granted(&ns_platform) && !urdos_platform_marked(&ns_platform, &off, &on) && census_is(1u, 1u));
    printf("ProfileRollback through the package: the grant, the basis kept with it, the new result made by urdos_eim_result_issue, the old one "
           "removed, the grant reset by the next package\n");
}

/* updateEim of the sender's own counterValue: that value stays, the package's last write is not made. */
static void test_counter_set(void)
{
    bool held = false;

    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_UPDATE_OWN, V_P_UPDATE_OWN_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_UPDATE_OWN, V_R_UPDATE_OWN_LEN) && counter_of(0u) == 100u);
    /* The next package of eim1 has to be above 100 now: its counter 5 is a replay. */
    CHECK_EQ_U(load(V_P_ENABLE, V_P_ENABLE_LEN, &held), URDOS_SW_OK);
    CHECK(held && answer_len > 8u && ns_holds(answer, answer_len, (const uint8_t[]){ 0x02u, 0x01u, 0x04u, 0x5Fu, 0x37u }, 5u));
    /* Another eIM's counter: set as asked, and the sender's is the package's. */
    CHECK(ns_card_fresh());
    CHECK_EQ_U(load(V_P_UPDATE_OTHER, V_P_UPDATE_OTHER_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_UPDATE_OTHER, V_R_UPDATE_OTHER_LEN) && counter_of(0u) == 5u && counter_of(1u) == 100u);
    printf("LoadEuiccPackage: an updateEim of the sender's own counter keeps its value; another eIM's leaves the package's counter\n");
}

/*
 * The map of a package's buffers: each result's content stays in card->isdr.results while later operations read into
 * card->isdr.work and write the flash. A list of both profiles, the RAT, a list of one in one package; an ecoList of
 * addEim, listEim, addEim, listEim, deleteEim, listEim; each whole result held to asn1tools.
 */
static void test_buffers(void)
{
    bool held = false;

    CHECK(ns_card_fresh() && ns_icons(V_MAP_ICON, V_MAP_ICON));
    CHECK(ns_begin() && urdos_platform_put(&ns_platform, URDOS_PLATFORM_RAT, V_RAT_RULES, V_RAT_RULES_LEN) == URDOS_PLATFORM_OK && ns_commit());
    CHECK_EQ_U(load(V_P_MAP, V_P_MAP_LEN, &held), URDOS_SW_OK);
    CHECK(held && answered(V_R_MAP, V_R_MAP_LEN));
    CHECK(card_with_eim());
    CHECK_EQ_U(send_package(V_C_ECO_MAP, V_C_ECO_MAP_LEN), 0x9000u);
    CHECK(response_len == V_C_ECO_MAP_RESULT_LEN && memcmp(response, V_C_ECO_MAP_RESULT, V_C_ECO_MAP_RESULT_LEN) == 0);
    CHECK_EQ_U(eims_on(test_card_platform()), 2u);
    /*
     * A psmoList with listProfileInfo between an enable and a delete: the list is
     * refused behind the enable (profileChangeOngoing, clause 2.11.1.1.3 via 5.13.4),
     * the delete not run, processingTerminated undefinedError behind the error.
     */
    CHECK(card_with_eim());
    CHECK_EQ_U(send_package(V_C_ENABLE_LIST_DELETE, V_C_ENABLE_LIST_DELETE_LEN), 0x9000u);
    CHECK(response_len == V_C_ENABLE_LIST_DELETE_RESULT_LEN && memcmp(response, V_C_ENABLE_LIST_DELETE_RESULT, V_C_ENABLE_LIST_DELETE_RESULT_LEN) == 0);
    CHECK(slot_state(0u) == URDOS_PROFILE_ENABLED);
    printf("LoadEuiccPackage: the buffers of a package, each list's content whole in the signed result behind later operations\n");
}

/* A TERMINAL PROFILE that offers REFRESH and its "eUICC Profile State Change" mode (TS 102 223 v18.3 byte 3 b8, byte 34 b6). */
#define TP_REFRESH "8010000022" "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" "20"

/* FETCH: the REFRESH the ISD-R issued, and its TERMINAL RESPONSE "command performed successfully": the last status. */
static unsigned refresh_performed(unsigned *refreshes)
{
    char hex[64];

    if (run_hex("801200000B") != 0x9000u || out_len != 13u || out[0] != 0xD0u || out[5] != 0x01u) {
        return 0u;
    }
    (*refreshes)++;
    (void)snprintf(hex, sizeof(hex), "801400000C 8103%02X%02X%02X 82028281 830100", out[4], out[5], out[6]);
    return run_hex(hex);
}

/*
 * One REFRESH for a package that changes the enabled profile and none for one that does not (the card's own decision
 * 3, clause 3.3.1 step 8a); the deletions of step 8b after the command, or after the REFRESH that a "to be disabled and
 * deleted" waits for.
 */
static void test_one_refresh(void)
{
    unsigned refreshes = 0u;
    unsigned sw;

    CHECK(card_with_eim());
    CHECK_EQ_U(run_hex(TP_REFRESH), 0x9000u);
    sw = send_package(V_C_PSMO, V_C_PSMO_LEN);
    CHECK_EQ_U(sw, 0x910Bu);
    CHECK(response_len == V_C_PSMO_RESULT_LEN && memcmp(response, V_C_PSMO_RESULT, V_C_PSMO_RESULT_LEN) == 0);
    CHECK_EQ_U(refresh_performed(&refreshes), 0x9000u);
    CHECK(slot_state(TEST_SLOT_SECOND) == URDOS_PROFILE_ENABLED && slot_state(0u) == URDOS_PROFILE_DISABLED);

    CHECK(card_with_eim());
    CHECK_EQ_U(run_hex(TP_REFRESH), 0x9000u);
    sw = send_package(V_C_SWITCH_DELETE, V_C_SWITCH_DELETE_LEN);
    CHECK_EQ_U(sw, 0x910Bu);
    CHECK(response_len == V_C_SWITCH_DELETE_RESULT_LEN && memcmp(response, V_C_SWITCH_DELETE_RESULT, V_C_SWITCH_DELETE_RESULT_LEN) == 0);
    /* "To be disabled and deleted": still there while the REFRESH waits. */
    CHECK_EQ_U(slot_state(0u), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(refresh_performed(&refreshes), 0x9000u);
    CHECK(slot_state(TEST_SLOT_SECOND) == URDOS_PROFILE_ENABLED && slot_state(0u) != URDOS_PROFILE_ENABLED && slot_state(0u) != URDOS_PROFILE_DISABLED);

    /* No change of the enabled profile: no REFRESH, the deletion made once the command holds. */
    CHECK(card_with_eim());
    CHECK_EQ_U(run_hex(TP_REFRESH), 0x9000u);
    CHECK_EQ_U(send_package(V_C_DELETE, V_C_DELETE_LEN), 0x9000u);
    CHECK(response_len == V_C_DELETE_RESULT_LEN && memcmp(response, V_C_DELETE_RESULT, V_C_DELETE_RESULT_LEN) == 0);
    CHECK(slot_state(TEST_SLOT_SECOND) != URDOS_PROFILE_DISABLED && slot_state(0u) == URDOS_PROFILE_ENABLED);
    /* A list behind a delete in the package sees the mark (profileChangeOngoing), and asks for no REFRESH either. */
    CHECK(card_with_eim());
    CHECK_EQ_U(run_hex(TP_REFRESH), 0x9000u);
    CHECK_EQ_U(send_package(V_C_DELETE_LIST, V_C_DELETE_LIST_LEN), 0x9000u);
    CHECK(response_len == V_C_DELETE_LIST_RESULT_LEN && memcmp(response, V_C_DELETE_LIST_RESULT, V_C_DELETE_LIST_RESULT_LEN) == 0);
    CHECK(slot_state(TEST_SLOT_SECOND) != URDOS_PROFILE_DISABLED);
    CHECK(card_with_eim());
    CHECK_EQ_U(run_hex(TP_REFRESH), 0x9000u);
    CHECK_EQ_U(send_package(V_C_ECO, V_C_ECO_LEN), 0x9000u);
    CHECK_EQ_U(refreshes, 2u);
    printf("LoadEuiccPackage: one REFRESH for each of the 2 packages that change the enabled profile, none for the 3 that do not\n");
}

void test_eim_package(void)
{
    test_code_rows();
    test_issue();
    test_power_cut();
    test_nominal();
    test_checks();
    test_operations();
    test_not_packages();
    test_through_apdus();
    test_rollback();
    test_counter_set();
    test_buffers();
    test_one_refresh();
}
