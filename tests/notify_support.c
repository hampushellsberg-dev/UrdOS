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
 * UrdOS tests: the platform of the metadata and notification tests (tests/notify_support.h).
 */
#include <string.h>

#include "notify_support.h"
#include "urdos/metadata.h"
#include "urdos/rsp_pki.h"
#include "urdos/store.h"

#include "vectors/notify_profiles.inc"

flash_model ns_flash;
urdos_platform ns_platform;
static urdos_store store;
static uint16_t map[2u * NS_LOGICAL];
static uint16_t table[NS_ROOM + 30u];
static uint8_t bits[(NS_LOGICAL + 7u) / 8u];
static uint32_t unit;

static const uint8_t ICCID_A[10] = { 0x98, 0x88, 0x10, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54 };
static const uint8_t ICCID_B[10] = { 0x98, 0x88, 0x10, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x64 };

static urdos_platform_memory memory(void)
{
    urdos_platform_memory m = { table, (uint16_t)(sizeof(table) / sizeof(table[0])), bits, (uint16_t)sizeof(bits) };

    return m;
}

bool ns_fresh(bool by_page, uint16_t room)
{
    urdos_platform_memory m = memory();
    urdos_platform_shape shape = { room, 4u, 24u, 4u, NS_SLOTS, 0u };

    flash_model_init(&ns_flash, by_page ? 240u * 256u : 18u * 4096u, 256u, by_page ? 256u : 4096u);
    if (urdos_store_format(&store, &ns_flash.api, map, NS_LOGICAL) != URDOS_STORE_OK) {
        return false;
    }
    unit = urdos_store_storage(&store)->size / NS_LOGICAL;
    return urdos_platform_format(&ns_platform, urdos_store_storage(&store), unit, &shape, &m) == URDOS_PLATFORM_OK;
}

bool ns_mount(void)
{
    urdos_platform_memory m = memory();

    flash_model_power_on(&ns_flash);
    return urdos_store_mount(&store, &ns_flash.api, map, NS_LOGICAL) == URDOS_STORE_OK &&
           urdos_platform_mount(&ns_platform, urdos_store_storage(&store), unit, &m) == URDOS_PLATFORM_OK;
}

bool ns_begin(void)
{
    return urdos_tx_begin(&ns_platform.tx);
}

bool ns_commit(void)
{
    return urdos_tx_commit(&ns_platform.tx);
}

bool ns_identity(void)
{
    uint8_t ci[2u * URDOS_PLATFORM_CI_RECORD];
    unsigned curve;

    /* Two CI records, the NIST one first, as the tests' card has them (tests/support.c): curve, key identifier, a point. */
    memset(ci, 0, sizeof(ci));
    for (curve = 1u; curve <= 2u; curve++) {
        uint8_t *record = &ci[(curve - 1u) * URDOS_PLATFORM_CI_RECORD];

        record[0] = (uint8_t)curve;
        record[1] = 20u;
        memset(&record[2], 0xC0 + (int)curve, 20u);
        record[22] = 0x04u;
        memset(&record[23], 0x50 + (int)curve, 64u);
    }
    return urdos_platform_key_put(&ns_platform, URDOS_RSP_CURVE_P256, V_SK_NIST) == URDOS_PLATFORM_OK &&
           urdos_platform_key_put(&ns_platform, URDOS_RSP_CURVE_BRAINPOOL_P256R1, V_SK_BRP) == URDOS_PLATFORM_OK &&
           urdos_platform_put(&ns_platform, URDOS_PLATFORM_CERT_EUICC_NIST, V_CERT_EUICC_NIST, V_CERT_EUICC_NIST_LEN) == URDOS_PLATFORM_OK &&
           urdos_platform_put(&ns_platform, URDOS_PLATFORM_CERT_EUM_NIST, V_CERT_EUM_NIST, V_CERT_EUM_NIST_LEN) == URDOS_PLATFORM_OK &&
           urdos_platform_put(&ns_platform, URDOS_PLATFORM_CERT_EUICC_BRP, V_CERT_EUICC_BRP, V_CERT_EUICC_BRP_LEN) == URDOS_PLATFORM_OK &&
           urdos_platform_put(&ns_platform, URDOS_PLATFORM_CERT_EUM_BRP, V_CERT_EUM_BRP, V_CERT_EUM_BRP_LEN) == URDOS_PLATFORM_OK &&
           urdos_platform_put(&ns_platform, URDOS_PLATFORM_CI_KEYS, ci, sizeof(ci)) == URDOS_PLATFORM_OK;
}

bool ns_key(uint8_t curve)
{
    return urdos_platform_key_put(&ns_platform, curve, (curve == (uint8_t)URDOS_RSP_CURVE_P256) ? V_SK_NIST : V_SK_BRP) == URDOS_PLATFORM_OK;
}

bool ns_metadata_of(char which, urdos_es10_profile *profile)
{
    urdos_es10_metadata m;

    if (urdos_es10_metadata_decode((which == 'A') ? V_STORE_A : V_STORE_B, (which == 'A') ? V_STORE_A_LEN : V_STORE_B_LEN, &m) != URDOS_ES10_FINE) {
        return false;
    }
    *profile = m.profile;
    if (which == 'A') {
        /* dpProprietaryData comes with ConfigureISDP (SGP.22 v2.7 clause 5.5.2), not with the metadata. */
        profile->dp_data = V_DP_DATA;
        profile->dp_data_len = V_DP_DATA_LEN;
        profile->present |= URDOS_ES10_HAS_DP_DATA;
    }
    return true;
}

bool ns_profile(char which)
{
    urdos_es10_profile profile;
    uint16_t slot = (uint16_t)((which == 'A') ? 0u : 1u);

    return ns_metadata_of(which, &profile) && urdos_platform_profile_create(&ns_platform, slot, NS_PROFILE_ROOM) == URDOS_PLATFORM_OK &&
           urdos_platform_profile_set_state(&ns_platform, slot, (which == 'A') ? URDOS_PROFILE_ENABLED : URDOS_PROFILE_DISABLED) == URDOS_PLATFORM_OK &&
           urdos_platform_profile_describe(&ns_platform, slot, profile.iccid, profile.profile_class, (uint8_t)profile.ppr) == URDOS_PLATFORM_OK &&
           urdos_metadata_store(&ns_platform, slot, &profile,
                                (which == 'A') ? (uint8_t)URDOS_RSP_CURVE_P256 : (uint8_t)URDOS_RSP_CURVE_BRAINPOOL_P256R1) == URDOS_PLATFORM_OK;
}

bool ns_fresh_with_profiles(bool by_page, uint16_t room)
{
    return ns_fresh(by_page, room) && ns_begin() && ns_identity() && ns_profile('A') && ns_profile('B') && ns_commit();
}

const uint8_t *ns_iccid(char which)
{
    return (which == 'A') ? ICCID_A : ICCID_B;
}

bool ns_blind(void *context, uint8_t *out, size_t len)
{
    static uint8_t next = 1u;
    size_t i;

    (void)context;
    for (i = 0u; i < len; i++) {
        out[i] = next++;
    }
    return true;
}

bool ns_holds(const uint8_t *whole, size_t whole_len, const uint8_t *part, size_t part_len)
{
    size_t i;

    for (i = 0u; part_len <= whole_len && i <= whole_len - part_len; i++) {
        if (memcmp(&whole[i], part, part_len) == 0) {
            return true;
        }
    }
    return false;
}
