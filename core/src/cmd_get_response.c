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

/* UrdOS: GET RESPONSE. TS 102 221 v18.4 clause 12.1.1. */
#include "internal.h"

urdos_sw urdos_cmd_get_response(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    (void)resp;
    /* Table 12.1: P1 = P2 = '00'. */
    if (cmd->p1 != 0x00u || cmd->p2 != 0x00u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /*
     * Clause 12.1.1.1: when GET RESPONSE does not follow the command it belongs to,
     * the answer is "technical problem, no precise diagnosis".
     */
    if (card->pending_len == 0u) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* The dispatcher delivers the pending data under the case 2 rules. */
    return URDOS_SW_OK;
}
