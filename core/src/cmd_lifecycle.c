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
 * UrdOS: DEACTIVATE FILE and ACTIVATE FILE. TS 102 221 v18.4 clauses 11.1.14 and 11.1.15,
 * and for ACTIVATE FILE the initialization state TS 102 222 v17.1 clause 6.6 adds.
 */
#include "internal.h"

/* Table 11.17. */
#define P1_BY_FILE_ID 0x00u
#define P1_PATH_FROM_MF 0x08u
#define P1_PATH_FROM_CURRENT_DF 0x09u

/* The EF the command names: by identifier in the current directory, by path, or the current EF. */
static urdos_sw target(const urdos_card *card, const urdos_command *cmd, urdos_node *ef, urdos_file_info *info)
{
    urdos_node node;

    if (cmd->p2 != 0u || (cmd->p1 != P1_BY_FILE_ID && cmd->p1 != P1_PATH_FROM_MF && cmd->p1 != P1_PATH_FROM_CURRENT_DF)) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->p1 == P1_BY_FILE_ID && cmd->data_len == 0u) {
        /* "If P1 = P2 = '00' and the data field is empty, then the command applies on the current EF." */
        node = urdos_card_has_files(card) ? card->sel.ef : URDOS_NODE_NONE;
        if (node == URDOS_NODE_NONE) {
            return URDOS_SW_NO_EF_SELECTED;
        }
    } else {
        if (cmd->data_len == 0u || (cmd->data_len & 1u) != 0u || (cmd->p1 == P1_BY_FILE_ID && cmd->data_len != 2u)) {
            return URDOS_SW_LC_INCONSISTENT;
        }
        if (!urdos_card_has_files(card)) {
            return URDOS_SW_FILE_NOT_FOUND;
        }
        if (cmd->p1 == P1_BY_FILE_ID) {
            /* "Select EF by file id": an EF of the current directory. */
            node = urdos_fs_child(card->fs, card->sel.df, (uint16_t)(((uint16_t)cmd->data[0] << 8) | cmd->data[1]));
        } else {
            node = urdos_file_by_path(card, (cmd->p1 == P1_PATH_FROM_MF) ? urdos_fs_mf(card->fs) : card->sel.df, cmd->data,
                                      cmd->data_len, cmd->p1 == P1_PATH_FROM_MF);
        }
    }
    /* Both functions are for an EF: a directory of that name is no file they find. */
    if (node == URDOS_NODE_NONE || !urdos_fs_info(card->fs, node, info) || !urdos_fs_is_ef(info->kind)) {
        return URDOS_SW_FILE_NOT_FOUND;
    }
    /* Clause 8.8: the file becomes current, and its directory with it; neither while another channel holds it alone. */
    if (urdos_exclusive_elsewhere(card, node) || urdos_exclusive_elsewhere(card, info->parent)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    *ef = node;
    return URDOS_SW_OK;
}

static urdos_sw change(urdos_card *card, const urdos_command *cmd, bool activate)
{
    urdos_file_info info;
    urdos_node ef;
    urdos_sw sw = target(card, cmd, &ef, &info);
    bool active;
    bool initialization;

    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* "shall only be performed if the DEACTIVATE FILE access condition for the EF is satisfied", and the same for ACTIVATE. */
    sw = urdos_access_check(card, ef, activate ? URDOS_ACCESS_ACTIVATE : URDOS_ACCESS_DEACTIVATE);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /*
     * Table 11.7b: '05' and '07' are activated, '04' and '06' deactivated, '03' the initialization
     * state, which ACTIVATE FILE leaves for the operational state, activated (TS 102 222 v17.1 clause
     * 6.6); any other state is not one these functions leave, the creation state '01' among them.
     */
    initialization = info.lcs == 0x03u;
    if ((info.lcs & 0xFCu) != 0x04u && !(activate && initialization)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    active = !initialization && (info.lcs & 0x01u) != 0u;
    sw = URDOS_SW_OK;
    if (active != activate) {
        uint8_t next = initialization ? URDOS_LCS_ACTIVATED : (uint8_t)((info.lcs & 0xFEu) | (activate ? 0x01u : 0x00u));

        if (!urdos_fs_set_lcs(card->fs, ef, next)) {
            /* The one byte was not written: the file is as it was. */
            return URDOS_SW_EXEC_MEMORY_UNCHANGED;
        }
    } else if (!activate) {
        /* Already deactivated: nothing is written, and the warning says what the file is. */
        sw = URDOS_SW_WARN_FILE_INVALIDATED;
    }
    /* "In case of successful execution of the command, the EF on which the command was applied becomes the current EF." */
    if (ef != card->sel.ef) {
        /* Clause 11.3.0: the current EF changes, and with it any transfer on the one before. */
        urdos_tag_pointer_clear(&card->sel);
    }
    card->sel.df = info.parent;
    card->sel.ef = ef;
    card->sel.record = 0u;
    return sw;
}

urdos_sw urdos_cmd_deactivate_file(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    (void)resp;
    return change(card, cmd, false);
}

urdos_sw urdos_cmd_activate_file(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    (void)resp;
    return change(card, cmd, true);
}
