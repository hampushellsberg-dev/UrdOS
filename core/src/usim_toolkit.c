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
 * UrdOS: the (U)SAT Framework's reading of a download (urdos/usim_toolkit.h), 3GPP TS 31.130 v19.2.0 clause 6.2:
 * whether an SMS-PP, Cell Broadcast or USSD message is "formatted according to TS 31.115" (and so the OTA's,
 * core/src/ota.c) or unformatted (TS 31.130's EVENT_UNFORMATTED_* for every applet registered, core/src/toolkit.c).
 */
#include "urdos/usim_toolkit.h"

#include <stddef.h>

#include "urdos/ctlv.h"

/* TS 101 220 v19 Table 7.23: the COMPREHENSION-TLV tags read here (bits 1 to 7). */
#define TAG_USSD_STRING 0x0Au
#define TAG_SMS_TPDU 0x0Bu
#define TAG_CB_PAGE 0x0Cu
/* TS 23.040 v19 clauses 9.2.3.1, 9.2.3.23 and 9.2.3.9: TP-MTI (SMS-DELIVER '00'), TP-UDHI, TP-PID of a (U)SIM data download. */
#define TP_MTI_MASK 0x03u
#define TP_UDHI 0x40u
#define PID_DATA_DOWNLOAD 0x7Fu
/* TS 23.040 v19 clause 9.2.3.24: the CPI of TS 31.115 v19 clause 4.2 ('70') and the concatenation elements ('00', '08'). */
#define IEI_COMMAND 0x70u
#define IEI_CONCATENATED_8 0x00u
#define IEI_CONCATENATED_16 0x08u
/* TS 31.115 v19 clause 5.2: the Message Identifiers that are a CPI; TS 23.041 v19.4 clause 9.4.1.2: the page's header. */
#define CB_MID_FIRST 0x1080u
#define CB_MID_LAST 0x109Fu
#define CB_HEADER 6u
#define CB_PAGE 88u
/* TS 31.115 v19 Annex A: the USSD DCS '96' and the PFI's b2b1 '01' (formatted). */
#define DCS_USSD 0x96u
#define PFI_FORMAT_MASK 0x03u
#define PFI_FORMATTED 0x01u

/* The first object of `tag` of the list; false for none. */
static bool first(const uint8_t *value, uint16_t len, uint8_t tag, const uint8_t **v, uint16_t *n)
{
    uint16_t at = 0u;
    urdos_ctlv obj;
    unsigned guard;

    for (guard = 0u; guard <= len; guard++) {
        if (urdos_ctlv_next(value, len, &at, &obj) != URDOS_CTLV_OK) {
            return false;
        }
        if (!obj.three_byte && obj.tag == tag) {
            *v = obj.value;
            *n = obj.len;
            return true;
        }
    }
    return false;
}

/*
 * An SMS-DELIVER (TS 23.040 v19 clause 9.2.2.1): TP-MTI and flags, TP-OA (its length in semi-octets, the type, the digits),
 * TP-PID, TP-DCS, TP-SCTS (7), TP-UDL, TP-UD. Formatted: TP-PID '7F', a header, and in it the CPI or a concatenation.
 */
static bool sms_formatted(const uint8_t *t, uint16_t n)
{
    uint16_t at;
    uint16_t udhl;
    uint16_t i;
    bool cpi = false;

    if (n < 2u || (t[0] & TP_MTI_MASK) != 0u || (t[0] & TP_UDHI) == 0u || t[1] > 20u) {
        return false;
    }
    at = (uint16_t)(2u + 1u + (t[1] + 1u) / 2u); /* TP-PID */
    if ((uint32_t)at + 1u + 1u + 7u + 1u + 1u > n || t[at] != PID_DATA_DOWNLOAD) {
        return false;
    }
    at = (uint16_t)(at + 1u + 1u + 7u + 1u); /* the UDHL */
    udhl = t[at];
    if ((uint32_t)at + 1u + udhl > n) {
        return false;
    }
    for (i = (uint16_t)(at + 1u); i + 1u < at + 1u + udhl; i = (uint16_t)(i + 2u + t[i + 1u])) {
        cpi = cpi || (t[i] == IEI_COMMAND && t[i + 1u] == 0u) || t[i] == IEI_CONCATENATED_8 || t[i] == IEI_CONCATENATED_16;
    }
    return cpi;
}

bool urdos_usat_formatted(uint8_t tag, const uint8_t *value, uint16_t len)
{
    const uint8_t *v = NULL;
    uint16_t n = 0u;

    switch (tag) {
    case 0xD1u:
        return first(value, len, TAG_SMS_TPDU, &v, &n) && sms_formatted(v, n);
    case 0xD2u:
        /* A page of several (TS 23.041 v19.4 clause 9.4.1.2.4: total in bits 0-3, number in 4-7, both from 1) too. */
        return first(value, len, TAG_CB_PAGE, &v, &n) && n >= CB_HEADER &&
               ((((uint16_t)((uint16_t)(v[2] << 8) | v[3])) >= CB_MID_FIRST && ((uint16_t)((uint16_t)(v[2] << 8) | v[3])) <= CB_MID_LAST) ||
                (n == CB_PAGE && (v[5] & 0x0Fu) > 1u && (v[5] >> 4) >= 1u && (v[5] >> 4) <= (v[5] & 0x0Fu)));
    case 0xD9u:
        return first(value, len, TAG_USSD_STRING, &v, &n) && n >= 2u && v[0] == DCS_USSD && (v[1] & PFI_FORMAT_MASK) == PFI_FORMATTED;
    default:
        return false;
    }
}
