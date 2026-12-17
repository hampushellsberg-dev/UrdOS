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

/* UrdOS: STATUS. TS 102 221 v18.4 clause 11.1.2. */
#include "internal.h"

#define P1_NO_INDICATION 0x00u
#define P1_INITIALIZED 0x01u
#define P1_WILL_TERMINATE 0x02u
#define P2_AS_SELECT 0x00u
#define P2_DF_NAME 0x01u
#define P2_NO_DATA 0x0Cu

urdos_sw urdos_cmd_status(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    uint8_t name[URDOS_DF_NAME_MAX];
    size_t name_len;
    size_t i;

    /* Tables 11.8 and 11.9 define three values each; any other value is RFU. */
    if (cmd->p1 != P1_NO_INDICATION && cmd->p1 != P1_INITIALIZED && cmd->p1 != P1_WILL_TERMINATE) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->p2 != P2_AS_SELECT && cmd->p2 != P2_DF_NAME && cmd->p2 != P2_NO_DATA) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /*
     * Clause 11.1.2.2: Le is "empty, '00', or maximum length of data expected in response".
     * With P2 = '0C' no data comes back and the command is a header alone (case 1 of Table
     * 10.2); a form that returns data has no Le to return it under.
     */
    if (!cmd->has_p3 && cmd->p2 != P2_NO_DATA) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (!urdos_card_has_files(card)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }

    switch (cmd->p2) {
    case P2_AS_SELECT:
        resp->len = urdos_fcp_build(card, card->sel.df, resp->buf);
        if (resp->len == 0u) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        break;
    case P2_DF_NAME:
        if (card->sel.adf == URDOS_NODE_NONE) {
            /* No application is selected, so there is no name to return. */
            return URDOS_SW_NOT_ALLOWED_NO_INFO;
        }
        name_len = urdos_fs_df_name(card->fs, card->sel.adf, name);
        if (name_len == 0u) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        resp->buf[0] = 0x84u;
        resp->buf[1] = (uint8_t)name_len;
        for (i = 0u; i < name_len; i++) {
            resp->buf[2u + i] = name[i];
        }
        resp->len = (uint16_t)(name_len + 2u);
        break;
    default:
        break;
    }

    /* Clauses 8.5.2 and 8.5.3: the terminal tells where the application's procedures stand. */
    if (card->sel.adf != URDOS_NODE_NONE) {
        if (cmd->p1 == P1_INITIALIZED) {
            card->sel.application_initialized = true;
        } else if (cmd->p1 == P1_WILL_TERMINATE) {
            card->sel.application_initialized = false;
        }
    }
    return URDOS_SW_OK;
}
