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
 * UrdOS: the access rule applications on the card's interfaces (core/src/ara.c; GPD_SPE_013 v1.1.0.10 chapters 4 and 5),
 * what card.c, cmd_select.c, sd_install.c and sd_metadata.c call.
 */
#ifndef URDOS_ARA_CARD_H
#define URDOS_ARA_CARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "internal.h"
#include "urdos/ara.h"

/* What the OS ARA-M reads on this card: the enabled profile's file system, the platform's, the card's random and tag. */
urdos_ara_env urdos_ara_card_env(urdos_card *card);
/* Everything a card session knows of them, gone (a reset, a power-up, a transaction that did not hold, a change of profile). */
void urdos_ara_clear(urdos_card *card);
/* What rests on a command's writes the store did not keep: every retrieval, the STORE DATA session. */
void urdos_ara_undo(urdos_card *card);
/* Whether a channel's selection is an ARA (the ARA-M or an ARA-C, its index the selection's `domain`). */
bool urdos_ara_selected(const urdos_selection *sel);
/* SELECT by its AID: *mine when the name is an ARA's that can be selected. */
urdos_sw urdos_ara_select(urdos_card *card, const urdos_command *cmd, urdos_response *resp, bool *mine);
/* The commands of the GlobalPlatform class to a selected ARA, the card's runtime commands (`runtime`) aside. */
bool urdos_ara_route(urdos_card *card, const urdos_command *cmd, bool runtime, int *index, urdos_cmd_impl *impl);
/* Over T = 0, whether the fifth byte of such a command is Le (GET DATA [All], [Refresh tag], [Next]). */
bool urdos_ara_p3_is_le(uint8_t ins, uint8_t p1, uint8_t p2);
/*
 * INSTALL [for personalization] naming an ARA of the domain's file system (the profile's, or the platform's for the ISD-A,
 * `platform`): its index (urdos/ara.h, URDOS_ARA_ON_PLATFORM for the ISD-A's); *refusal '69 85' when `domain` is not the
 * domain it is associated with. False when the AID is no ARA's there.
 */
bool urdos_ara_perso_target(urdos_card *card, const uint8_t *aid, size_t aid_len, uint8_t domain, bool platform, uint8_t *index, urdos_sw *refusal);
/* A personalization session of the ARA at `index` begins. */
void urdos_ara_perso_begin(urdos_card *card, uint8_t index);
/* A STORE DATA of that session (SEAC clause 5.1), its protection taken off by the domain's transport. */
urdos_sw urdos_ara_store_data(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp);

#endif
