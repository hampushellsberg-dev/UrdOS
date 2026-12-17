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
 * UrdOS: the decisions of Multiple Enabled Profiles (GSMA SGP.22 v3.1 clauses 2.12, 3.4.1.1,
 * 5.7.16, 5.7.17; coverage row C21). urdos/mep.h says what each call is and what is not built yet.
 */
#include <string.h>

#include "urdos/mep.h"

static bool mode_known(uint8_t mode)
{
#define URDOS_MEP_KNOWN(name, code) \
    if (mode == (code)) {           \
        return true;                \
    }
    URDOS_MEP_MODES(URDOS_MEP_KNOWN)
#undef URDOS_MEP_KNOWN
    return false;
}

/* One TLV of one-octet tag and one-octet length at `*at`, whole within `len`: its value. */
static bool tlv(const uint8_t *data, size_t len, size_t *at, uint8_t tag, const uint8_t **value, uint8_t *value_len)
{
    if (len - *at < 2u || data[*at] != tag || data[*at + 1u] > len - *at - 2u) {
        return false;
    }
    *value_len = data[*at + 1u];
    *value = &data[*at + 2u];
    *at += 2u + (size_t)*value_len;
    return true;
}

urdos_mep_status urdos_mep_configure(const uint8_t *tlvs, size_t len, const uint8_t *card_modes, size_t card_mode_count, uint8_t card_max,
                                     uint8_t *joint_mode, uint8_t *joint_max, uint8_t *out, size_t cap, size_t *out_len)
{
    const uint8_t *modes = NULL;
    const uint8_t *max = NULL;
    uint8_t modes_len = 0u;
    uint8_t max_len = 0u;
    size_t at = 0u;
    size_t i;
    size_t j;

    *joint_mode = URDOS_MEP_SEP;
    *joint_max = 0u;
    *out_len = 0u;
    /* Table 6d: '90' with N = 1 to 3 modes, then '91' with one octet; nothing after them. */
    if (tlvs == NULL || !tlv(tlvs, len, &at, URDOS_MEP_TAG_MODES, &modes, &modes_len) || modes_len < 1u || modes_len > 3u ||
        !tlv(tlvs, len, &at, URDOS_MEP_TAG_ENABLED, &max, &max_len) || max_len != 1u || at != len || max[0] == 0u) {
        return URDOS_MEP_BAD;
    }
    for (i = 0u; i < modes_len; i++) {
        if (!mode_known(modes[i])) {
            return URDOS_MEP_BAD;
        }
        for (j = 0u; j < i; j++) {
            if (modes[j] == modes[i]) {
                return URDOS_MEP_BAD;
            }
        }
    }
    if (card_modes == NULL || card_mode_count == 0u || card_mode_count > 3u || card_max == 0u || out == NULL || cap < 6u + card_mode_count) {
        return URDOS_MEP_BAD;
    }
    /* "Jointly supported MEP mode": the first of the Device's, "in the order of priority", that the card supports. */
    for (i = 0u; i < modes_len && *joint_mode == URDOS_MEP_SEP; i++) {
        for (j = 0u; j < card_mode_count; j++) {
            if (card_modes[j] == modes[i]) {
                *joint_mode = modes[i];
            }
        }
    }
    *joint_max = (max[0] < card_max) ? max[0] : card_max;
    out[0] = URDOS_MEP_TAG_MODES;
    out[1] = (uint8_t)(1u + card_mode_count);
    out[2] = *joint_mode;
    memcpy(&out[3], card_modes, card_mode_count);
    at = 3u + card_mode_count;
    out[at] = URDOS_MEP_TAG_ENABLED;
    out[at + 1u] = 1u;
    out[at + 2u] = *joint_max;
    *out_len = at + 3u;
    return URDOS_MEP_FINE;
}

urdos_mep_port_answer urdos_mep_enable_port(uint8_t mode, uint8_t ports, uint32_t in_use, uint8_t command_port, uint8_t target_esim_port,
                                            uint8_t *target)
{
    uint8_t port;

    *target = URDOS_MEP_PORT_NONE;
    if (ports == 0u || ports > URDOS_MEP_PORTS_MAX) {
        return URDOS_MEP_PORT_COMMAND_ERROR;
    }
    if (target_esim_port != URDOS_MEP_PORT_NONE && mode != (uint8_t)URDOS_MEP_A1) {
        return URDOS_MEP_PORT_COMMAND_ERROR;
    }
    switch (mode) {
    case URDOS_MEP_SEP:
        *target = 0u;
        return URDOS_MEP_PORT_OK;
    case URDOS_MEP_A1:
        /* "the ISD-R is selected on eSIM Port 0 only and Profiles are selected on eSIM Ports 1 and higher". */
        if (target_esim_port == URDOS_MEP_PORT_NONE || target_esim_port < 1u || target_esim_port > ports) {
            return URDOS_MEP_PORT_COMMAND_ERROR;
        }
        *target = target_esim_port;
        return URDOS_MEP_PORT_OK;
    case URDOS_MEP_A2:
        for (port = 1u; port <= ports; port++) {
            if ((in_use & (1u << port)) == 0u) {
                *target = port;
                return URDOS_MEP_PORT_OK;
            }
        }
        return URDOS_MEP_PORT_NO_ESIM_PORT_AVAILABLE;
    case URDOS_MEP_B:
        if (command_port >= ports) {
            return URDOS_MEP_PORT_COMMAND_ERROR;
        }
        *target = command_port;
        return URDOS_MEP_PORT_OK;
    default:
        return URDOS_MEP_PORT_COMMAND_ERROR;
    }
}

bool urdos_mep_answer_carries_port(uint8_t mode)
{
    return mode == (uint8_t)URDOS_MEP_A2;
}

urdos_mep_refresh urdos_mep_refresh_rule(bool v3_peer, bool disable, bool cat)
{
    if (cat) {
        return URDOS_MEP_REFRESH_ISSUE;
    }
    if (!v3_peer) {
        return URDOS_MEP_REFRESH_WAIT;
    }
    return disable ? URDOS_MEP_REFRESH_AT_ONCE : URDOS_MEP_REFRESH_COMMAND_ERROR;
}
