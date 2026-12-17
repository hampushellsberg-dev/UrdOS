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
 * UrdOS: secured packets over CAT_TP and over a PUSH's TCP connection, the framing of the BIP side (TS 102 225
 * v19 clauses 6 and 7, Table 6); the OTA side's entry is core/src/ota.c (urdos_ota_ip_packet, urdos_ota_tcp).
 */
#include <string.h>

#include "internal.h"
#include "urdos/bip.h"
#include "urdos/cat.h"

/* TS 102 225 v19 clause 6: the Command Packet Identifier; Table 6, the Identification Packet Identifier. */
#define CPI_COMMAND 0x01u
#define IPI_IDENTIFICATION 0x03u

/* A BER length of TS 101 220 v19 clause 7.1.2 (one octet, or '81' and one, or '82' and two): the value and its size. */
static bool ber_length(const uint8_t *octets, uint16_t len, uint16_t *value, uint16_t *size)
{
    if (len < 1u) {
        return false;
    }
    if (octets[0] < 0x80u) {
        *value = octets[0];
        *size = 1u;
        return true;
    }
    if (octets[0] == 0x81u && len >= 2u && octets[1] >= 0x80u) {
        *value = octets[1];
        *size = 2u;
        return true;
    }
    if (octets[0] == 0x82u && len >= 3u && ((unsigned)octets[1] << 8 | octets[2]) >= 0x100u) {
        *value = (uint16_t)(((unsigned)octets[1] << 8) | octets[2]);
        *size = 3u;
        return true;
    }
    return false;
}

bool urdos_bip_command_packet(const uint8_t *octets, uint16_t len)
{
    uint16_t cpl;
    uint16_t size;

    if (octets == NULL || len < 2u || octets[0] != CPI_COMMAND || !ber_length(&octets[1], (uint16_t)(len - 1u), &cpl, &size)) {
        return false;
    }
    return (uint32_t)1u + size + cpl == len;
}

uint16_t urdos_bip_identification_packet(const uint8_t *data, uint8_t len, uint8_t *out, uint16_t cap)
{
    uint16_t body = (uint16_t)(2u + len);
    uint16_t at = 0u;

    /* Table 6: '03', the length of what follows (BER), the identification data as a Channel data object (tag '36'). */
    if ((len > 0u && data == NULL) || len > 0x7Fu || cap < (uint16_t)(2u + body + 1u)) {
        return 0u;
    }
    out[at++] = IPI_IDENTIFICATION;
    if (body >= 0x80u) {
        out[at++] = 0x81u;
    }
    out[at++] = (uint8_t)body;
    out[at++] = URDOS_CAT_TAG_CHANNEL_DATA;
    out[at++] = len;
    if (len > 0u) {
        memcpy(&out[at], data, len);
    }
    return (uint16_t)(at + len);
}


