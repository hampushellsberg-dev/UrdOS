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
 * UrdOS tests: Enterprise Profiles on the eUICC (core/src/enterprise.c; GSMA SGP.22 v3.1 clauses 2.4a.1.7, 3.4.2, 5.5.3,
 * 5.7.15, 5.7.16). The configurations are written here by hand from the type of page 44; tools/vectors/enterprise.py has
 * asn1tools read each of them with pySim's v3 module and holds the reading to the one below (tests/vectors/enterprise.inc).
 * The card is tests/test_psmo.c's: the image's profile enabled in slot 0, the second profile disabled in slot 2.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/enterprise.h"
#include "urdos/es10_profile.h"
#include "urdos/isdr.h"
#include "urdos/platform.h"

#include "vectors/enterprise.inc"

/* Called by tests/test_main.c. */
void test_enterprise(void);

#define ISD_R "A0000005591010FFFFFFFF8900000100"
/* TERMINAL CAPABILITY '83' 07 (LUId, LPDd, LDSd), and with b6 an Enterprise Capable Device ('83' 27). */
#define DECLARE_LPAD "80AA000005A903830107"
#define DECLARE_ENTERPRISE "80AA000005A903830127"
#define SLOT_2 TEST_SLOT_SECOND

static const uint8_t ICCID_1[URDOS_PROFILE_ICCID_LEN] = { 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0xF3 };
static const uint8_t ICCID_2[URDOS_PROFILE_ICCID_LEN] = { 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x31, 0xF1 };

static const urdos_enterprise *config(const char *name, urdos_enterprise *e, uint8_t *buffer, size_t cap)
{
    unsigned i;

    for (i = 0u; i < VEC_ENTERPRISE_COUNT; i++) {
        if (strcmp(VEC_ENTERPRISE[i].name, name) == 0) {
            size_t n = hex_bytes(VEC_ENTERPRISE[i].hex, buffer, cap);

            CHECK(urdos_enterprise_decode(buffer, n, e));
            return e;
        }
    }
    CHECK(false);
    printf("  no configuration %s\n", name);
    return NULL;
}

static void card_with(const char *declare)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK(card.platform != NULL);
    CHECK_EQ_U(run_hex(declare), 0x9000u);
    CHECK_EQ_U(run_hex("8010000022" "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" "20"), 0x9000u);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_describe(test_card_platform(), 0u, ICCID_1, URDOS_ES10_CLASS_OPERATIONAL, 0u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_profile_describe(test_card_platform(), SLOT_2, ICCID_2, URDOS_ES10_CLASS_OPERATIONAL, 0u), URDOS_PLATFORM_OK);
    test_work_ends();
}

static void keep(uint16_t slot, const char *name)
{
    uint8_t buffer[URDOS_ENTERPRISE_DER_MAX];
    urdos_enterprise e;

    test_work_begins();
    CHECK_EQ_U(urdos_enterprise_keep(test_card_platform(), slot, (name == NULL) ? NULL : config(name, &e, buffer, sizeof(buffer))), URDOS_PLATFORM_OK);
    test_work_ends();
}

static void describe(uint16_t slot, const uint8_t *iccid, uint8_t profile_class, uint8_t ppr)
{
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_describe(test_card_platform(), slot, iccid, profile_class, ppr), URDOS_PLATFORM_OK);
    test_work_ends();
}

/* The codec: every configuration of the vectors read as the second reading has it; the refused ones refused. */
static void test_codec(void)
{
    uint8_t buffer[URDOS_ENTERPRISE_DER_MAX + 8u];
    unsigned i;

    for (i = 0u; i < VEC_ENTERPRISE_COUNT; i++) {
        urdos_enterprise e;
        size_t n = hex_bytes(VEC_ENTERPRISE[i].hex, buffer, sizeof(buffer));

        CHECK(urdos_enterprise_decode(buffer, n, &e));
        CHECK_EQ_U(e.has_rules, VEC_ENTERPRISE[i].has_rules);
        CHECK_EQ_U(e.bits, VEC_ENTERPRISE[i].bits);
        CHECK_EQ_U(e.non_enterprise_max, VEC_ENTERPRISE[i].count);
        CHECK_EQ_U(e.oid_len, VEC_ENTERPRISE[i].oid_len);
        CHECK_EQ_U(e.der_len, n);
    }
    for (i = 0u; i < VEC_ENTERPRISE_REFUSED_COUNT; i++) {
        urdos_enterprise e;
        size_t n = hex_bytes(VEC_ENTERPRISE_REFUSED[i].hex, buffer, sizeof(buffer));

        if (urdos_enterprise_decode(buffer, n, &e)) {
            CHECK(false);
            printf("  EnterpriseConfiguration %s (%s) read\n", VEC_ENTERPRISE_REFUSED[i].hex, VEC_ENTERPRISE_REFUSED[i].why);
        }
    }
    /* The three named bits, whole, against the type's (page 44). */
    CHECK_EQ_U(URDOS_ENTERPRISE_REFERENCE, 1u << 0);
    CHECK_EQ_U(URDOS_ENTERPRISE_PRIORITY, 1u << 1);
    CHECK_EQ_U(URDOS_ENTERPRISE_ONLY_ENTERPRISE, 1u << 2);
    printf("EnterpriseConfiguration: %u read as asn1tools reads them, %u refused\n", (unsigned)VEC_ENTERPRISE_COUNT,
           (unsigned)VEC_ENTERPRISE_REFUSED_COUNT);
}

/* StoreMetadata's verifications (clause 5.5.3, page 292): each reason of URDOS_ENTERPRISE_REASONS but the first provoked. */
static void test_store_check(void)
{
    static const uint32_t reasons[] = {
#define ROW(name, value) (value),
        URDOS_ENTERPRISE_REASONS(ROW)
#undef ROW
    };
    static const uint32_t page_52[] = { 17u, 18u, 19u, 20u, 21u, 22u };
    uint8_t buffer[URDOS_ENTERPRISE_DER_MAX];
    urdos_enterprise e;
    unsigned i;

    /* The table against ErrorReason of page 52, row by row. */
    CHECK_EQ_U(sizeof(reasons), sizeof(page_52));
    for (i = 0u; i < sizeof(page_52) / sizeof(page_52[0]); i++) {
        CHECK_EQ_U(reasons[i], page_52[i]);
    }
    /* An Enterprise Profile without rules on a card with none: fine; with rules from a Device that is not Enterprise Capable: 18. */
    card_with(DECLARE_LPAD);
    CHECK(!urdos_enterprise_capable_device(&card));
    CHECK_EQ_U(urdos_enterprise_store_check(&card, 3u, config("PLAIN_A", &e, buffer, sizeof(buffer))), 0u);
    CHECK_EQ_U(urdos_enterprise_store_check(&card, 3u, config("RULES_A_NONE", &e, buffer, sizeof(buffer))), URDOS_ENTERPRISE_REASON_RULES_NOT_ALLOWED);
    card_with(DECLARE_ENTERPRISE);
    CHECK(urdos_enterprise_capable_device(&card));
    CHECK_EQ_U(urdos_enterprise_store_check(&card, 3u, config("RULES_A_NONE", &e, buffer, sizeof(buffer))), 0u);
    /* 21: rules with referenceEnterpriseRule set at installation. */
    CHECK_EQ_U(urdos_enterprise_store_check(&card, 3u, config("RULES_A_REFERENCE_ONLY", &e, buffer, sizeof(buffer))),
               URDOS_ENTERPRISE_REASON_RULES_ERROR);
    /* 19: an installed profile with PPR1. */
    describe(SLOT_2, ICCID_2, URDOS_ES10_CLASS_OPERATIONAL, (uint8_t)URDOS_ES10_BIT(URDOS_ES10_PPR1));
    CHECK_EQ_U(urdos_enterprise_store_check(&card, 3u, config("PLAIN_A", &e, buffer, sizeof(buffer))), URDOS_ENTERPRISE_REASON_PROFILE_NOT_ALLOWED);
    describe(SLOT_2, ICCID_2, URDOS_ES10_CLASS_OPERATIONAL, 0u);
    /* 20: an Enterprise Profile of another OID installed; the same OID is fine. */
    keep(0u, "PLAIN_A");
    CHECK_EQ_U(urdos_enterprise_store_check(&card, 3u, config("PLAIN_B", &e, buffer, sizeof(buffer))), URDOS_ENTERPRISE_REASON_OID_MISMATCH);
    CHECK_EQ_U(urdos_enterprise_store_check(&card, 3u, config("PLAIN_A", &e, buffer, sizeof(buffer))), 0u);
    /* The profile being installed is not one of the installed ones: its own slot's file does not count. */
    CHECK_EQ_U(urdos_enterprise_store_check(&card, 0u, config("PLAIN_B", &e, buffer, sizeof(buffer))), 0u);
    /* 22: a Reference Enterprise Rule with onlyEnterpriseProfilesCanBeInstalled refuses a profile that is no Enterprise Profile. */
    keep(0u, "RULES_A_REFERENCE_ONLY");
    CHECK_EQ_U(urdos_enterprise_store_check(&card, 3u, NULL), URDOS_ENTERPRISE_REASON_PROFILES_ONLY);
    CHECK_EQ_U(urdos_enterprise_store_check(&card, 3u, config("PLAIN_A", &e, buffer, sizeof(buffer))), 0u);
    /* A Reference Enterprise Rule without that bit: a profile that is no Enterprise Profile is fine. */
    keep(0u, "RULES_A_REFERENCE");
    CHECK_EQ_U(urdos_enterprise_store_check(&card, 3u, NULL), 0u);
    /* No Enterprise Profile at all: nothing to verify. */
    keep(0u, NULL);
    CHECK_EQ_U(urdos_enterprise_store_check(&card, 3u, NULL), 0u);
    printf("StoreMetadata's Enterprise verifications: reasons 18 to 22 each provoked, 17 not (the card supports them)\n");
}

/* Kept with the slot, read back, removed; refused outside a transaction and for a slot without a profile. */
static void test_keep(void)
{
    uint8_t buffer[URDOS_ENTERPRISE_DER_MAX];
    uint8_t back[URDOS_ENTERPRISE_DER_MAX];
    urdos_enterprise e;
    urdos_enterprise r;

    card_with(DECLARE_LPAD);
    CHECK(!urdos_enterprise_load(test_card_platform(), SLOT_2, back, sizeof(back), &r));
    CHECK_EQ_U(urdos_enterprise_keep(test_card_platform(), SLOT_2, config("RULES_A_PRIORITY", &e, buffer, sizeof(buffer))), URDOS_PLATFORM_ERR_STATE);
    keep(SLOT_2, "RULES_A_PRIORITY");
    CHECK(urdos_enterprise_load(test_card_platform(), SLOT_2, back, sizeof(back), &r));
    CHECK(r.der_len == e.der_len && memcmp(back, buffer, e.der_len) == 0);
    CHECK(!urdos_enterprise_load(test_card_platform(), SLOT_2, back, e.der_len - 1u, &r));
    test_work_begins();
    CHECK_EQ_U(urdos_enterprise_keep(test_card_platform(), 1u, &e), URDOS_PLATFORM_ERR_STATE);
    test_work_ends();
    keep(SLOT_2, NULL);
    CHECK(!urdos_enterprise_load(test_card_platform(), SLOT_2, back, sizeof(back), &r));
    /* The file goes with the profile, whoever drops it (core/src/platform.c). */
    keep(SLOT_2, "PLAIN_A");
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_drop(test_card_platform(), SLOT_2), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(!urdos_enterprise_load(test_card_platform(), SLOT_2, back, sizeof(back), &r));
    printf("EnterpriseConfiguration kept with its slot, read back whole, removed, and dropped with the profile\n");
}

/* EnableProfile's verifications by the Reference Enterprise Rule (clause 5.7.16, page 346), the card's SEP. */
static void test_enable_rule(void)
{
    card_with(DECLARE_LPAD);
    /* No Reference Enterprise Rule: nothing is refused. */
    keep(0u, "RULES_A_NONE");
    CHECK(!urdos_enterprise_enable_refused(test_card_platform(), SLOT_2));
    /* numberOfNonEnterpriseProfiles 0: a non-Enterprise operational target refused; a Test Profile or an Enterprise Profile not. */
    keep(0u, "RULES_A_REFERENCE");
    CHECK(urdos_enterprise_enable_refused(test_card_platform(), SLOT_2));
    describe(SLOT_2, ICCID_2, URDOS_ES10_CLASS_TEST, 0u);
    CHECK(!urdos_enterprise_enable_refused(test_card_platform(), SLOT_2));
    describe(SLOT_2, ICCID_2, URDOS_ES10_CLASS_OPERATIONAL, 0u);
    keep(SLOT_2, "PLAIN_A");
    CHECK(!urdos_enterprise_enable_refused(test_card_platform(), SLOT_2));
    keep(SLOT_2, NULL);
    /* A maximum of 1 lets the one non-Enterprise Profile be enabled. */
    keep(0u, "RULES_A_REFERENCE_ONE");
    CHECK(!urdos_enterprise_enable_refused(test_card_platform(), SLOT_2));
    /* priorityEnterpriseProfile: while its profile is enabled nothing more; once it is disabled only it or a Test Profile. */
    keep(0u, "RULES_A_REFERENCE_PRIORITY");
    CHECK(!urdos_enterprise_enable_refused(test_card_platform(), SLOT_2));
    test_work_begins();
    CHECK_EQ_U(urdos_platform_switch(test_card_platform(), 0u, SLOT_2), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(urdos_enterprise_enable_refused(test_card_platform(), SLOT_2));
    CHECK(!urdos_enterprise_enable_refused(test_card_platform(), 0u));
    describe(SLOT_2, ICCID_2, URDOS_ES10_CLASS_TEST, 0u);
    CHECK(!urdos_enterprise_enable_refused(test_card_platform(), SLOT_2));
    printf("EnableProfile by the Reference Enterprise Rule: the maximum of 0 and priorityEnterpriseProfile refuse, the rest not\n");
}

/* STORE DATA of a request in one block on channel 1, its response fetched: the last status word, the data in out. */
static unsigned es10(const char *request_hex)
{
    static uint8_t request[255];
    static char text[2 * 255 + 32];
    size_t n = hex_bytes(request_hex, request, sizeof(request));
    int w = snprintf(text, sizeof(text), "81E29100%02X", (unsigned)n);
    unsigned sw;
    size_t i;

    for (i = 0u; i < n && w > 0; i++) {
        w += snprintf(text + w, sizeof(text) - (size_t)w, "%02X", request[i]);
    }
    sw = run_hex(text);
    if ((sw & 0xFF00u) == 0x6100u) {
        (void)snprintf(text, sizeof(text), "01C00000%02X", sw & 0xFFu);
        sw = run_hex(text);
    }
    return sw;
}

/*
 * Through the ISD-R: ES10c.EnableProfile of a target the Reference Enterprise Rule refuses is disallowedByEnterpriseRule(6)
 * for a v3 peer and disallowedByPolicy(3) for a v2 peer, whose type has no 6; GetProfilesInfo gives a
 * v3 peer the 'BD' of an Enterprise Profile when its tag list asks for it, and a v2 peer's tag list naming it is refused.
 */
static void test_through_isdr(void)
{
    char expected[2u * URDOS_ENTERPRISE_DER_MAX + 1u];
    unsigned i;
    size_t at = 0u;

    card_with(DECLARE_LPAD);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4040010" ISD_R) | 1u, 0x6127u);
    keep(0u, "RULES_A_REFERENCE");
    /* EnableProfile { iccid of slot 2, refreshFlag FALSE }. */
    CHECK_EQ_U(es10("BF3111" "A00C5A0A988802214365870931F1" "810100"), 0x9000u);
    CHECK(data_is("BF3103800103"));
    card.isdr.session.state = (uint8_t)URDOS_RSP_AUTHENTICATED;
    card.isdr.session.v3.on = true;
    CHECK(urdos_isdr_v3_peer(&card));
    CHECK_EQ_U(es10("BF3111" "A00C5A0A988802214365870931F1" "810100"), 0x9000u);
    CHECK(data_is("BF3103800106"));
    /* GetProfilesInfo { searchCriterion iccid of slot 0, tagList '5A' 'BD' }: the 'BD' kept, whole, behind the ICCID. */
    CHECK_EQ_U(es10("BF2D12" "A00C5A0A988802214365870921F3" "5C025ABD"), 0x9000u);
    for (i = 0u; i < VEC_ENTERPRISE_COUNT; i++) {
        if (strcmp(VEC_ENTERPRISE[i].name, "RULES_A_REFERENCE") == 0) {
            at = (size_t)snprintf(expected, sizeof(expected), "%s", VEC_ENTERPRISE[i].hex);
        }
    }
    CHECK(at > 0u);
    {
        uint8_t want[URDOS_ENTERPRISE_DER_MAX];
        size_t n = hex_bytes(expected, want, sizeof(want));
        size_t k;
        bool found = false;

        for (k = 0u; k + n <= out_len; k++) {
            found = found || memcmp(&out[k], want, n) == 0;
        }
        CHECK(found);
    }
    card.isdr.session.state = (uint8_t)URDOS_RSP_IDLE;
    card.isdr.session.v3.on = false;
    CHECK_EQ_U(es10("BF2D12" "A00C5A0A988802214365870921F3" "5C025ABD"), 0x9000u);
    CHECK(data_is("BF2D03810101"));
    printf("through the ISD-R: disallowedByEnterpriseRule for a v3 peer, disallowedByPolicy for a v2 peer, 'BD' listed for a v3 peer\n");
}

/* ---- the power cuts: the configuration kept and removed (core/src/enterprise.c beside the platform's transaction) ---- */

static uint8_t cut_config[URDOS_ENTERPRISE_DER_MAX];
static urdos_enterprise cut_e;

static bool kept(void)
{
    uint8_t back[URDOS_ENTERPRISE_DER_MAX];
    urdos_enterprise r;

    return urdos_enterprise_load(test_card_platform(), SLOT_2, back, sizeof(back), &r) && r.der_len == cut_e.der_len &&
           memcmp(back, cut_config, cut_e.der_len) == 0;
}

static bool none_kept(void)
{
    uint32_t size = 0u;

    return !urdos_platform_file_size(test_card_platform(), URDOS_ENTERPRISE_FILE(SLOT_2), &size);
}

static void act_keep(bool on)
{
    if (urdos_tx_begin(urdos_card_tx(&card))) {
        (void)urdos_enterprise_keep(test_card_platform(), SLOT_2, on ? &cut_e : NULL);
        (void)urdos_tx_commit(urdos_card_tx(&card));
    }
}

/* Each flash operation of the act cut in three styles: the card after the power cycle is as before or as after, never between. */
static void cut_everywhere(const char *what, bool on, bool (*before)(void), bool (*after)(void))
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned long total;
    unsigned long cut;
    unsigned seen_before = 0u;
    unsigned seen_after = 0u;

    CHECK(power_cycle());
    memcpy(image, card_flash.bytes, card_flash.api.size);
    card_flash.ops = 0;
    act_keep(on);
    total = card_flash.ops;
    if (!(total >= 1u && after())) {
        CHECK(false);
        printf("  %s: %lu flash operations, and not the state after it\n", what, total);
        return;
    }
    for (cut = 1u; cut <= total * 3u; cut++) {
        bool b;
        bool a;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
        act_keep(on);
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        b = before();
        a = after();
        if (b == a) {
            CHECK(false);
            printf("  %s cut at operation %lu: neither before nor after\n", what, cut);
            return;
        }
        seen_before += b ? 1u : 0u;
        seen_after += a ? 1u : 0u;
        CHECK(!card_flash.violation);
    }
    CHECK(seen_before > 0u);
    CHECK_EQ_U(seen_before + seen_after, total * 3u);
    printf("%s, the power cut at each of its %lu flash operations in 3 styles: %u times before, %u times after\n", what, total, seen_before,
           seen_after);
}

static void test_power_cuts(void)
{
    card_with(DECLARE_LPAD);
    CHECK(config("RULES_A_PRIORITY", &cut_e, cut_config, sizeof(cut_config)) != NULL);
    cut_e.der = cut_config;
    cut_everywhere("EnterpriseConfiguration kept", true, none_kept, kept);
    /* Kept once more, whole, then removed. */
    act_keep(true);
    CHECK(kept());
    cut_everywhere("EnterpriseConfiguration removed", false, kept, none_kept);
}

void test_enterprise(void)
{
    test_codec();
    test_store_check();
    test_keep();
    test_enable_rule();
    test_through_isdr();
    test_power_cuts();
}
