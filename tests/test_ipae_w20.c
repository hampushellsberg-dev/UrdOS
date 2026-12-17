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
 * UrdOS tests: these IPAe rows in the unit suite: the state changes it keeps over a power cut (urdos/ipae.h,
 * core/src/ipae_state.c), StateChangeCause whole against the SGP.32 v1.3 module, and GetEimPackageRequest with
 * notifyStateChange, stateChangeCause and rPLMN octet for octet against asn1tools (tools/vectors/ipae_w20.py).
 * The peers end to end (Python's ssl, asn1tools, dnspython) are tests/test_ipae_w20.py's.
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/der_out.h"
#include "urdos/eim.h"
#include "urdos/esipa.h"
#include "urdos/ipae.h"
#include "urdos/platform.h"

#include "vectors/ipae_w20.inc"

/* StateChangeCause, a second time by hand from the module (SGP.32 v1.3 clause 6.3.2.6) with what the card makes of each. */
static const struct {
    const char *name;
    unsigned value;
    bool made;
} causes[] = { { "otherEim", 0u, true },     { "fallback", 1u, true },
               { "emergencyProfile", 2u, true }, { "local", 3u, false },
               { "reset", 4u, true },        { "immediateEnableProfile", 5u, true },
               { "deviceChange", 6u, true }, { "undefined", 127u, false } };

static void test_cause_rows(void)
{
    unsigned rows = 0u;
    unsigned i;

    /* The module's named numbers (the vector file) and the hand's, row by row; then the code's X-macro against both. */
    CHECK_EQ_U(W20_CAUSES, sizeof(causes) / sizeof(causes[0]));
    for (i = 0u; i < W20_CAUSES && i < sizeof(causes) / sizeof(causes[0]); i++) {
        CHECK(strcmp(W20_CAUSE_ROWS[i].name, causes[i].name) == 0);
        CHECK_EQ_U(W20_CAUSE_ROWS[i].value, causes[i].value);
    }
#define W20_ROW(n, v, m)                                                                                \
    CHECK(rows < sizeof(causes) / sizeof(causes[0]) && causes[rows].value == (v) && causes[rows].made == (m)); \
    rows++;
    URDOS_IPAE_CAUSES(W20_ROW)
#undef W20_ROW
    CHECK_EQ_U(rows, sizeof(causes) / sizeof(causes[0]));
}

static size_t written(urdos_der_out *w, uint8_t *buffer, size_t cap, const uint8_t **data)
{
    size_t len = 0u;

    (void)buffer;
    (void)cap;
    *data = urdos_der_out_data(w, &len);
    return (*data == NULL) ? 0u : len;
}

static bool get_is(uint8_t cause, const uint8_t *rplmn, const uint8_t *want, size_t want_len)
{
    uint8_t buffer[96];
    urdos_der_out w;
    const uint8_t *data;
    size_t len;

    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_esipa_write_get_package_with(&w, &W20_GET_PLAIN[5], cause, rplmn);
    len = written(&w, buffer, sizeof(buffer), &data);
    return len == want_len && memcmp(data, want, len) == 0;
}

static void test_get_package(void)
{
    uint8_t buffer[64];
    urdos_der_out w;
    const uint8_t *data;
    size_t len;

    CHECK(get_is(URDOS_IPAE_CAUSE_NONE, NULL, W20_GET_PLAIN, W20_GET_PLAIN_LEN));
    CHECK(get_is(URDOS_IPAE_CAUSE_NONE, W20_PLMN, W20_GET_PLMN, W20_GET_PLMN_LEN));
    /* Every named number of the module, as the writer is given it, with and without rPLMN. */
#define W20_GET(value, plain, plmn)                                             \
    CHECK(get_is((uint8_t)(value), NULL, plain, plain##_LEN));                  \
    CHECK(get_is((uint8_t)(value), W20_PLMN, plmn, plmn##_LEN));
    W20_GET(0u, W20_GET_CAUSE_0, W20_GET_CAUSE_PLMN_0)
    W20_GET(1u, W20_GET_CAUSE_1, W20_GET_CAUSE_PLMN_1)
    W20_GET(2u, W20_GET_CAUSE_2, W20_GET_CAUSE_PLMN_2)
    W20_GET(3u, W20_GET_CAUSE_3, W20_GET_CAUSE_PLMN_3)
    W20_GET(4u, W20_GET_CAUSE_4, W20_GET_CAUSE_PLMN_4)
    W20_GET(5u, W20_GET_CAUSE_5, W20_GET_CAUSE_PLMN_5)
    W20_GET(6u, W20_GET_CAUSE_6, W20_GET_CAUSE_PLMN_6)
    W20_GET(127u, W20_GET_CAUSE_127, W20_GET_CAUSE_PLMN_127)
#undef W20_GET
    /* The old writer is the EID alone. */
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_esipa_write_get_package(&w, &W20_GET_PLAIN[5]);
    len = written(&w, buffer, sizeof(buffer), &data);
    CHECK(len == W20_GET_PLAIN_LEN && memcmp(data, W20_GET_PLAIN, len) == 0);
    /* A writer with no room refuses as every writer does: nothing half-written. */
    urdos_der_out_begin(&w, buffer, 20u);
    urdos_esipa_write_get_package_with(&w, &W20_GET_PLAIN[5], 6u, W20_PLMN);
    CHECK(urdos_der_out_data(&w, &len) == NULL);
}

static uint8_t owed(unsigned index)
{
    return urdos_ipae_change_owed(test_card_platform(), (uint8_t)index);
}

static void test_state(void)
{
    urdos_platform *pf;
    uint8_t state[URDOS_IPAE_STATE_OCTETS];
    uint8_t imei[8] = { 0x0Au, 0x10u, 0x10u, 0x32u, 0x54u, 0x76u, 0x98u, 0xF0u };
    uint8_t other[8] = { 0x0Au, 0x10u, 0x10u, 0x32u, 0x54u, 0x76u, 0x08u, 0xF8u };
    bool changed = true;
    unsigned k;

    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    pf = test_card_platform();
    CHECK(pf != NULL);
    if (pf == NULL) {
        return;
    }
    /* Nothing stored: nothing owed, no device seen. */
    urdos_ipae_state_read(pf, state);
    CHECK_EQ_U(state[0], URDOS_IPAE_STATE_VERSION);
    for (k = 0u; k < URDOS_EIM_CONFIGS_MAX; k++) {
        CHECK_EQ_U(owed(k), URDOS_IPAE_CAUSE_NONE);
    }
    CHECK_EQ_U(owed(URDOS_EIM_CONFIGS_MAX), URDOS_IPAE_CAUSE_NONE);
    test_work_begins();
    /* Every cause the card does not make is refused: local (RFU), undefined, and a number the module does not name. */
    CHECK_EQ_U(urdos_ipae_change_owe(pf, URDOS_IPAE_CAUSE_LOCAL, URDOS_IPAE_EIM_NONE), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_ipae_change_owe(pf, URDOS_IPAE_CAUSE_UNDEFINED, URDOS_IPAE_EIM_NONE), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_ipae_change_owe(pf, 7u, URDOS_IPAE_EIM_NONE), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_ipae_change_owe(NULL, URDOS_IPAE_CAUSE_RESET, URDOS_IPAE_EIM_NONE), URDOS_PLATFORM_ERR_PARAMETER);
    /* otherEim to all but the eIM that ordered it; a later change replaces the cause owed. */
    CHECK_EQ_U(urdos_ipae_change_owe(pf, URDOS_IPAE_CAUSE_OTHER_EIM, 1u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(owed(0u), URDOS_IPAE_CAUSE_OTHER_EIM);
    CHECK_EQ_U(owed(1u), URDOS_IPAE_CAUSE_NONE);
    CHECK_EQ_U(owed(3u), URDOS_IPAE_CAUSE_OTHER_EIM);
    CHECK_EQ_U(urdos_ipae_change_owe(pf, URDOS_IPAE_CAUSE_FALLBACK, URDOS_IPAE_EIM_NONE), URDOS_PLATFORM_OK);
    CHECK_EQ_U(owed(1u), URDOS_IPAE_CAUSE_FALLBACK);
    CHECK_EQ_U(owed(2u), URDOS_IPAE_CAUSE_FALLBACK);
    /* Told: that eIM alone. */
    CHECK_EQ_U(urdos_ipae_change_told(pf, 2u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(owed(2u), URDOS_IPAE_CAUSE_NONE);
    CHECK_EQ_U(owed(0u), URDOS_IPAE_CAUSE_FALLBACK);
    CHECK_EQ_U(urdos_ipae_change_told(pf, 2u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_ipae_change_told(pf, URDOS_EIM_CONFIGS_MAX), URDOS_PLATFORM_ERR_PARAMETER);
    /* The first device owes nothing; the same again nothing; another deviceChange to every eIM. */
    for (k = 0u; k < URDOS_EIM_CONFIGS_MAX; k++) {
        CHECK_EQ_U(urdos_ipae_change_told(pf, (uint8_t)k), URDOS_PLATFORM_OK);
    }
    CHECK_EQ_U(urdos_ipae_device_seen(pf, imei, &changed), URDOS_PLATFORM_OK);
    CHECK(!changed);
    CHECK_EQ_U(owed(0u), URDOS_IPAE_CAUSE_NONE);
    CHECK_EQ_U(urdos_ipae_device_seen(pf, imei, &changed), URDOS_PLATFORM_OK);
    CHECK(!changed);
    CHECK_EQ_U(urdos_ipae_device_seen(pf, other, &changed), URDOS_PLATFORM_OK);
    CHECK(changed);
    for (k = 0u; k < URDOS_EIM_CONFIGS_MAX; k++) {
        CHECK_EQ_U(owed(k), URDOS_IPAE_CAUSE_DEVICE_CHANGE);
    }
    CHECK_EQ_U(urdos_ipae_device_seen(pf, NULL, &changed), URDOS_PLATFORM_ERR_PARAMETER);
    test_work_ends();
    /* Kept over a power cut. */
    CHECK(power_cycle());
    pf = test_card_platform();
    CHECK(pf != NULL && urdos_ipae_change_owed(pf, 3u) == URDOS_IPAE_CAUSE_DEVICE_CHANGE);
    /* A damaged item reads as nothing owed: another version, a cause the card never writes, a seen flag that is no flag, the wrong length. */
    if (pf != NULL) {
        static const struct {
            uint8_t at;
            uint8_t value;
        } damage[] = { { 0u, 2u }, { 1u, 3u }, { 1u, 127u }, { 1u, 9u }, { 5u, 2u } };
        uint8_t good[URDOS_IPAE_STATE_OCTETS];

        urdos_ipae_state_read(pf, good);
        for (k = 0u; k < sizeof(damage) / sizeof(damage[0]); k++) {
            uint8_t bad[URDOS_IPAE_STATE_OCTETS];

            memcpy(bad, good, sizeof(bad));
            bad[damage[k].at] = damage[k].value;
            test_work_begins();
            CHECK_EQ_U(urdos_platform_put(pf, URDOS_PLATFORM_IPAE_STATE, bad, sizeof(bad)), URDOS_PLATFORM_OK);
            test_work_ends();
            CHECK_EQ_U(urdos_ipae_change_owed(pf, 0u), URDOS_IPAE_CAUSE_NONE);
        }
        test_work_begins();
        CHECK_EQ_U(urdos_platform_put(pf, URDOS_PLATFORM_IPAE_STATE, good, sizeof(good) - 1u), URDOS_PLATFORM_OK);
        test_work_ends();
        CHECK_EQ_U(urdos_ipae_change_owed(pf, 3u), URDOS_IPAE_CAUSE_NONE);
        /* Read with nothing (one octet, a cut item) above; a NULL platform: nothing owed. */
        urdos_ipae_state_read(NULL, state);
        CHECK_EQ_U(state[1], URDOS_IPAE_CAUSE_NONE);
    }
}

void test_ipae_w20(void);
void test_ipae_w20(void)
{
    test_cause_rows();
    test_get_package();
    test_state();
}
