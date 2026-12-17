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

/* UrdOS: the class byte. TS 102 221 v18.4 clause 10.1.1, Tables 10.3, 10.4, 10.4a and 10.4b. */
#ifndef URDOS_CLA_H
#define URDOS_CLA_H

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    /* Not a class byte of Table 10.3 or 10.4a (bit b5 set, or an RFU pattern). */
    URDOS_CLA_GROUP_NONE = 0,
    /* '0X', and '4X' / '6X' of the extended logical channels: "0X or 4X or 6X" of Table 10.5. */
    URDOS_CLA_GROUP_INTERINDUSTRY,
    /* '8X', and 'CX' / 'EX' of the extended logical channels: "8X or CX or EX" of Table 10.5. */
    URDOS_CLA_GROUP_PROPRIETARY,
    /* 'AX': coded as '0X' (Table 10.3); Table 10.5 gives it no command. */
    URDOS_CLA_GROUP_AX
} urdos_cla_group;

typedef struct {
    urdos_cla_group group;
    /* 0 to 3 from bits b2 b1 (Table 10.3), 4 to 19 from bits b4 to b1 plus four (Table 10.4a). */
    uint8_t channel;
    /* Any secure messaging indication of Table 10.4 or 10.4b. */
    bool secure_messaging;
} urdos_cla;

urdos_cla urdos_cla_decode(uint8_t cla);

#endif
