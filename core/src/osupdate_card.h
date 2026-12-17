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

/* UrdOS: the OS update application's three entries, for the card's selection and dispatch (core/src/osupdate_load.c). */
#ifndef URDOS_OSUPDATE_CARD_H
#define URDOS_OSUPDATE_CARD_H

#include "internal.h"
#include "urdos/osupdate.h"

/*
 * SELECT by DF name, P2 '00': `mine` set when the name is the application's and the card has a region; then the answer
 * is the selection's, with its File Control Information. Any other name is not the application's and leaves `mine` false.
 */
urdos_sw urdos_osu_select(urdos_card *card, const urdos_command *cmd, urdos_response *resp, bool *mine);
/*
 * Whether the selection is the application's: every command of the GlobalPlatform class (GPCS v2.4 Table 11-11) but the
 * card's runtime's then goes to urdos_osu_command; an interindustry one (GET RESPONSE among them) stays the card's.
 */
bool urdos_osu_routes(const urdos_selection *selection);
/* Whether the fifth byte of a command to the application is Le: GET DATA's. */
bool urdos_osu_p3_is_le(uint8_t ins);
/* A command to the selected application: STORE DATA and GET DATA (GlobalPlatform Card Specification v2.4 clauses 11.11 and 11.3). */
urdos_sw urdos_osu_command(urdos_card *card, const urdos_command *cmd, urdos_response *resp);

#endif
