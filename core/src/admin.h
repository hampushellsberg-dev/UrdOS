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
 * UrdOS: what the administrative commands share inside the core: TERMINATE DF, TERMINATE EF
 * and TERMINATE CARD USAGE (TS 102 222 v17.1 clauses 6.7 to 6.9, core/src/cmd_terminate.c),
 * SUSPEND UICC (TS 102 221 v18.4 clause 11.1.22, core/src/cmd_suspend.c) and the test
 * configuration state (TS 102 221 v18.4 Annex N, core/src/test_config.c).
 */
#ifndef URDOS_ADMIN_H
#define URDOS_ADMIN_H

#include "internal.h"

urdos_handler urdos_cmd_terminate_df;
urdos_handler urdos_cmd_terminate_ef;
urdos_handler urdos_cmd_terminate_card_usage;
urdos_handler urdos_cmd_suspend_uicc;

/*
 * Asked by card.c before a command's handler, inside its transaction, with its row of Table 10.5 (URDOS_CMD_COUNT for
 * a security domain's command): URDOS_SW_OK lets the handler run; any other status is the command's answer. It
 * deletes a suspended status that this command ends (clause 14.5.6), refuses what a terminated card usage or a
 * terminated file no longer takes (TS 102 222 v17.1 clauses 6.7.1 to 6.9.1), and settles the test configuration state
 * (Annex N.2.1).
 */
urdos_sw urdos_admin_gate(urdos_card *card, int index, const urdos_command *cmd);

/* TERMINATE CARD USAGE was carried out on the enabled profile: its MF is in the termination state (urdos/fs.h). */
bool urdos_card_usage_terminated(const urdos_card *card);

/* card->suspended (RAM of the card session): what this card session knows of a stored suspended status. */
#define URDOS_SUSPENDED_UNKNOWN 0u /* not looked at since the card was activated */
#define URDOS_SUSPENDED_NONE 1u    /* none is stored */
#define URDOS_SUSPENDED_STORED 2u  /* one is stored and may be resumed */
/* cmd_suspend.c's part of urdos_admin_gate. */
urdos_sw urdos_suspend_before(urdos_card *card, int index, const urdos_command *cmd);

/*
 * The test configuration state of the enabled profile (Table 11.7a1): 1 active, 0 inactive; the MF's FCP carries it
 * as '8A' (clause 11.1.1.4.6.11, Annex N.2.2).
 */
uint8_t urdos_test_config_state(const urdos_card *card);
/*
 * The explicit request to activate it (Annex N.2.1, "implementation specific"): '90 00' and active when the criterion
 * holds for every network access application of the enabled profile, '69 85' and unchanged when it does not.
 */
urdos_sw urdos_test_config_request(urdos_card *card);
/* Whether the enabled profile fulfils the test configuration criterion (core/src/test_config.c says which it is). */
bool urdos_test_config_criterion(const urdos_card *card);
/* Annex N.2.1: an active state whose criterion no longer holds becomes inactive; false when that could not be written. */
bool urdos_test_config_settle(urdos_card *card);

/* SGP.22 v2.7 clause 3.4.3: is `file` the MF's EF UMPC, under any of its names, which ES6 of a profile may not modify? */
bool urdos_umpc_protected(const urdos_card *card, urdos_node file);
/*
 * The operator defined time-out T_OP of the default file system's EF UMPC (TS 102 221
 * v18.4 Table 13.8, byte 2, '01' to 'FF' seconds): the card's own figure, which an enabled
 * profile's raises and never lowers (SGP.22 v3.1 clause 3.4.3: "it SHALL be set to the
 * higher of both values"). Ten seconds until the board's longest command is measured.
 */
#define URDOS_UMPC_DEFAULT_T_OP 0x0Au
/* T_OP as the enabled profile's EF UMPC carries it: the higher of the profile's and the default file's. */
uint8_t urdos_umpc_t_op(uint8_t profile_t_op);
/* EF UMPC's octets from `offset` as the card presents them: byte 3 b2 clear on a card with LSIs. */
void urdos_umpc_presented(const urdos_card *card, urdos_node file, uint32_t offset, uint8_t *data, size_t len);
/*
 * The default file system's EF UMPC (SGP.22 v2.7 clause 3.4.3: "MAY contain the MF-level EFs ... EFUMPC"), under `mf`:
 * the card's values (urdos_features_umpc) with URDOS_UMPC_DEFAULT_T_OP, readable always and changed by nothing, its rule
 * its own expanded attributes since that file system has no EF ARR. URDOS_FS_OK or the file system's error.
 */
urdos_fs_error urdos_umpc_make_default(urdos_fs *fs, urdos_node mf, const urdos_features *features);

#endif
