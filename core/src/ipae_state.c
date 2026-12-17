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
 * UrdOS: what the IPAe keeps over a power cut (urdos/ipae.h): the state changes owed to each Associated eIM
 * by GetEimPackage's notifyStateChange and stateChangeCause (GSMA SGP.32 v1.3 clause 5.14.5, page 169; clause
 * 6.3.2.6), and the IMEI of the device last seen, by which the IPAe tells a device change (StateChangeCause
 * deviceChange: "for change(s) detected by IPAe following a IoT Device change (removable eSIMs)").
 *
 * The item (platform item IPAE_STATE): octet 0 the version, octets 1 to URDOS_EIM_CONFIGS_MAX the cause owed to each
 * entry (URDOS_IPAE_CAUSE_NONE for none), then whether a device was seen ('01') and its IMEI as TS 102 223 v18.3 clause
 * 8.20 codes it. Every write is the caller's transaction's.
 */
#include <string.h>

#include "urdos/eim.h"
#include "urdos/ipae.h"
#include "urdos/platform.h"

#define AT_CAUSES 1u
#define AT_SEEN (AT_CAUSES + URDOS_EIM_CONFIGS_MAX)
#define AT_IMEI (AT_SEEN + 1u)

_Static_assert(AT_IMEI + 8u == URDOS_IPAE_STATE_OCTETS, "the item's layout is URDOS_IPAE_STATE_OCTETS");

static void blank(uint8_t state[URDOS_IPAE_STATE_OCTETS])
{
    memset(state, 0, URDOS_IPAE_STATE_OCTETS);
    state[0] = URDOS_IPAE_STATE_VERSION;
    memset(&state[AT_CAUSES], URDOS_IPAE_CAUSE_NONE, URDOS_EIM_CONFIGS_MAX);
}

static bool cause_made(uint8_t cause)
{
#define URDOS_IPAE_CAUSE_MADE(name, value, made) \
    if ((made) && cause == (value)) {            \
        return true;                             \
    }
    URDOS_IPAE_CAUSES(URDOS_IPAE_CAUSE_MADE)
#undef URDOS_IPAE_CAUSE_MADE
    return false;
}

void urdos_ipae_state_read(const urdos_platform *platform, uint8_t state[URDOS_IPAE_STATE_OCTETS])
{
    size_t len = 0u;
    unsigned k;

    if (platform == NULL || !urdos_platform_get(platform, URDOS_PLATFORM_IPAE_STATE, state, URDOS_IPAE_STATE_OCTETS, &len) ||
        len != URDOS_IPAE_STATE_OCTETS || state[0] != URDOS_IPAE_STATE_VERSION || state[AT_SEEN] > 1u) {
        blank(state);
        return;
    }
    /* A cause the card never writes is no cause: read as none, so that nothing the module does not name goes out. */
    for (k = 0u; k < URDOS_EIM_CONFIGS_MAX; k++) {
        if (state[AT_CAUSES + k] != URDOS_IPAE_CAUSE_NONE && !cause_made(state[AT_CAUSES + k])) {
            state[AT_CAUSES + k] = URDOS_IPAE_CAUSE_NONE;
        }
    }
}

urdos_platform_error urdos_ipae_change_owe(urdos_platform *platform, uint8_t cause, uint8_t except)
{
    uint8_t state[URDOS_IPAE_STATE_OCTETS];
    unsigned k;

    if (platform == NULL || !cause_made(cause)) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    urdos_ipae_state_read(platform, state);
    for (k = 0u; k < URDOS_EIM_CONFIGS_MAX; k++) {
        if (k != except) {
            state[AT_CAUSES + k] = cause;
        }
    }
    return urdos_platform_put(platform, URDOS_PLATFORM_IPAE_STATE, state, sizeof(state));
}

uint8_t urdos_ipae_change_owed(const urdos_platform *platform, uint8_t index)
{
    uint8_t state[URDOS_IPAE_STATE_OCTETS];

    if (index >= URDOS_EIM_CONFIGS_MAX) {
        return URDOS_IPAE_CAUSE_NONE;
    }
    urdos_ipae_state_read(platform, state);
    return state[AT_CAUSES + index];
}

urdos_platform_error urdos_ipae_change_told(urdos_platform *platform, uint8_t index)
{
    uint8_t state[URDOS_IPAE_STATE_OCTETS];

    if (platform == NULL || index >= URDOS_EIM_CONFIGS_MAX) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    urdos_ipae_state_read(platform, state);
    if (state[AT_CAUSES + index] == URDOS_IPAE_CAUSE_NONE) {
        return URDOS_PLATFORM_OK;
    }
    state[AT_CAUSES + index] = URDOS_IPAE_CAUSE_NONE;
    return urdos_platform_put(platform, URDOS_PLATFORM_IPAE_STATE, state, sizeof(state));
}

urdos_platform_error urdos_ipae_device_seen(urdos_platform *platform, const uint8_t imei[8], bool *changed)
{
    uint8_t state[URDOS_IPAE_STATE_OCTETS];
    unsigned k;

    *changed = false;
    if (platform == NULL || imei == NULL) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    urdos_ipae_state_read(platform, state);
    if (state[AT_SEEN] == 1u && memcmp(&state[AT_IMEI], imei, 8u) == 0) {
        return URDOS_PLATFORM_OK;
    }
    if (state[AT_SEEN] == 1u) {
        *changed = true;
        for (k = 0u; k < URDOS_EIM_CONFIGS_MAX; k++) {
            state[AT_CAUSES + k] = URDOS_IPAE_CAUSE_DEVICE_CHANGE;
        }
    }
    state[AT_SEEN] = 1u;
    memcpy(&state[AT_IMEI], imei, 8u);
    return urdos_platform_put(platform, URDOS_PLATFORM_IPAE_STATE, state, sizeof(state));
}
