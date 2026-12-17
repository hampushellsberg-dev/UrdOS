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

/* UrdOS: the features of this build. A feature is set here only when its code is whole. */
#include "admin.h"
#include "urdos/features.h"

#include "urdos/fs.h"

const urdos_features urdos_build_features = {
    /* (F, D) = (512, 16): what clause 6.3.2 asks every UICC for at least. */
    .ta1 = 0x95u,
    /*
     * Clock stop and voltage classes describe the electrical interface in front of the card.
     * For the workstation card that is the card emulation board of the rig; the values are
     * those the cards on that rig declare today. A board port sets what its hardware measured.
     */
    .clock_stop = URDOS_CLOCK_STOP_NO_PREFERENCE,
    .voltage_classes = URDOS_VOLTAGE_CLASS_B | URDOS_VOLTAGE_CLASS_C,
    .select_by_file_id = true,
    .select_by_path = true,
    .select_by_aid = true,
    .select_by_partial_aid = true,
    .select_returns_fcp = true,
    /* EF.DIR is a file of the profile; the card reads it like any other record file. */
    .ef_dir = true,
    .sfi = true,
    .record_number = true,
    /* The basic channel and all 19 of Tables 10.3 and 10.4a; 4 to 19 are opened only for a terminal that declared them. */
    .logical_channels = 20u,
    /*
     * The eUICC's functions are whole: "The eUICC SHALL indicate its support of eUICC functionality in ATR
     * Global Interface byte" (SGP.22 v2.7 clause 3.4.1, page 111): TB3 '82' (TS 102 221 v18.4 Table 6.7, page 36).
     */
    .euicc_functions = true,
    .terminal_capability = true,
    .uicc_suspension = true,
    /*
     * '0A', the lowest value the coding has: the 10 mA every terminal supplies
     * after the ATR (TS 102 221 v18.4 clause 6.2.3, Table 6.4). This is the build's
     * default, the workstation card's behind the rig's card emulation, which powers
     * itself. A board that draws its power from the terminal's supply contact
     * declares what it draws in its own description: the Pico 2 runs from C1 and
     * sets its figure in pico2_features (ports/pico2/board.h PICO2_SUPPLY_MA).
     */
    .max_power_ma = 0x0Au,
    .increased_idle_current = false,
    .functions = URDOS_FUNCTIONS_BUILT,
};

void urdos_features_umpc(const urdos_features *features, uint8_t t_op, uint8_t out[URDOS_UMPC_SIZE])
{
    /* Table 13.8: byte 1 bit 8 RFU; byte 3 bit 1 the idle current, bit 2 the suspension procedure, bits 3 to 8 RFU; bytes 4 and 5 RFU. */
    out[0] = (uint8_t)(features->max_power_ma & 0x7Fu);
    out[1] = t_op;
    out[2] = (uint8_t)((features->increased_idle_current ? 0x01u : 0x00u) | (features->uicc_suspension ? 0x02u : 0x00u));
    out[3] = 0x00u;
    out[4] = 0x00u;
}

bool urdos_umpc_settle(urdos_fs *fs, const urdos_features *features)
{
    urdos_node node = urdos_fs_child(fs, urdos_fs_mf(fs), URDOS_FID_UMPC);
    urdos_file_info info;
    uint8_t content[URDOS_UMPC_SIZE];
    uint8_t t_op = 0xFFu;

    if (node == URDOS_NODE_NONE || !urdos_fs_info(fs, node, &info) || info.kind != URDOS_FILE_EF_TRANSPARENT || (info.flags & URDOS_FILE_LINK) != 0u) {
        return true;
    }
    if (info.size >= 2u && !urdos_fs_read(fs, node, 1u, &t_op, 1u)) {
        return false;
    }
    /* SGP.22 v3.1 clause 3.4.3: "it SHALL be set to the higher of both values", the default file's and the profile's. */
    t_op = urdos_umpc_t_op(t_op);
    urdos_features_umpc(features, t_op, content);
    return urdos_fs_write(fs, node, 0u, content, (info.size < URDOS_UMPC_SIZE) ? info.size : URDOS_UMPC_SIZE);
}

bool urdos_umpc_declares(urdos_fs *fs, const urdos_features *features)
{
    urdos_node node = urdos_fs_child(fs, urdos_fs_mf(fs), URDOS_FID_UMPC);
    urdos_file_info info;
    uint8_t first = 0u;

    if (node == URDOS_NODE_NONE || !urdos_fs_info(fs, node, &info) || info.kind != URDOS_FILE_EF_TRANSPARENT || (info.flags & URDOS_FILE_LINK) != 0u ||
        info.size == 0u) {
        return true;
    }
    return urdos_fs_read(fs, node, 0u, &first, 1u) && first == features->max_power_ma;
}

uint8_t urdos_features_uicc_characteristics(const urdos_features *features)
{
    uint8_t value = 0u;

    /*
     * Table 11.6, b1 with b3 and b4. The ATR says in which state the clock may be stopped; the
     * same fact here is "not allowed unless at that level", or "allowed" when either state will do.
     */
    switch ((urdos_clock_stop)features->clock_stop) {
    case URDOS_CLOCK_STOP_NO_PREFERENCE:
        value = 0x01u;
        break;
    case URDOS_CLOCK_STOP_HIGH:
        value = 0x04u;
        break;
    case URDOS_CLOCK_STOP_LOW:
        value = 0x08u;
        break;
    case URDOS_CLOCK_STOP_NOT_SUPPORTED:
    default:
        value = 0x00u;
        break;
    }
    /* b5, b6, b7: supply voltage classes A, B, C. */
    if ((features->voltage_classes & URDOS_VOLTAGE_CLASS_A) != 0u) {
        value |= 0x10u;
    }
    if ((features->voltage_classes & URDOS_VOLTAGE_CLASS_B) != 0u) {
        value |= 0x20u;
    }
    if ((features->voltage_classes & URDOS_VOLTAGE_CLASS_C) != 0u) {
        value |= 0x40u;
    }
    return value;
}
