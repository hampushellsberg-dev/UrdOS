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

/* UrdOS: GET CHALLENGE. TS 102 221 v18.4 clause 11.1.18. */
#include "internal.h"

urdos_sw urdos_cmd_get_challenge(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    uint16_t wanted = (cmd->p3 == 0u) ? 256u : cmd->p3;
    urdos_sw sw;

    /* Clause 11.1.18.2: P1 and P2 are '00'. */
    if (cmd->p1 != 0u || cmd->p2 != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /*
     * "The maximum length of the random number returned by the UICC is specified by the Le
     * parameter": the card returns as many bytes as Le allows, 256 for '00'. No command of
     * this build refers to a challenge afterwards, so none is kept for the channel.
     */
    sw = urdos_card_random(card, resp->buf, wanted);
    if (sw == URDOS_SW_OK) {
        resp->len = wanted;
    }
    return sw;
}
