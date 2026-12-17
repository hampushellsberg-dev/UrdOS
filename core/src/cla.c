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

/* UrdOS: class byte decoding. TS 102 221 v18.4 clause 10.1.1. */
#include "urdos/cla.h"

urdos_cla urdos_cla_decode(uint8_t cla)
{
    urdos_cla out = { URDOS_CLA_GROUP_NONE, 0u, false };

    /* Clause 10.1.1: command chaining with b5 is not supported, b5 = 0 in every table. */
    if ((cla & 0x10u) != 0u) {
        return out;
    }
    if ((cla & 0x40u) == 0u) {
        /* Table 10.3: standard logical channels. b8 b7 b6 = 000, 101 or 100. */
        switch (cla & 0xE0u) {
        case 0x00u:
            out.group = URDOS_CLA_GROUP_INTERINDUSTRY;
            break;
        case 0xA0u:
            out.group = URDOS_CLA_GROUP_AX;
            break;
        case 0x80u:
            out.group = URDOS_CLA_GROUP_PROPRIETARY;
            break;
        default:
            return out;
        }
        /* Table 10.4: b4 b3 other than 00 indicate secure messaging. */
        out.secure_messaging = (cla & 0x0Cu) != 0u;
        out.channel = (uint8_t)(cla & 0x03u);
        return out;
    }
    /* Table 10.4a: extended logical channels, '01x0 xxxx' and '11x0 xxxx'. */
    out.group = ((cla & 0x80u) == 0u) ? URDOS_CLA_GROUP_INTERINDUSTRY : URDOS_CLA_GROUP_PROPRIETARY;
    /* Table 10.4b: b6 indicates secure messaging. */
    out.secure_messaging = (cla & 0x20u) != 0u;
    out.channel = (uint8_t)(4u + (cla & 0x0Fu));
    return out;
}
