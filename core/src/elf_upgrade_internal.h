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
 * UrdOS: what core/src/elf_upgrade.c (the command, the record) and core/src/elf_upgrade_run.c (the phases on the
 * applet runtime) share, and the handler the domain's dispatch calls (core/src/domain.c). GP Amendment H v1.1.
 */
#ifndef URDOS_ELF_UPGRADE_INTERNAL_H
#define URDOS_ELF_UPGRADE_INTERNAL_H

#include "internal.h"
#include "urdos/elf_upgrade.h"
#include "urdos/applet_rt.h"

/* MANAGE ELF UPGRADE (Amd H clause 4.1, pages 22 to 29), an urdos_sd_handler. */
urdos_sw urdos_sd_manage_elf_upgrade(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp);

/* The package area and the registry entry of a load file of `owner` by AID; false for none. */
bool urdos_elf_load_file(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len, urdos_load_file_record *out);

/*
 * The phases (core/src/elf_upgrade_run.c), each step committed with its marker in the record (urdos_tx_checkpoint), so a
 * power cut leaves the record at an INTERRUPTED status of Table 4-8 with the instance it reached. Each returns the word
 * the phase ends with: '9000', or a word of Table 4-10; the record is written as the phase leaves it.
 */
urdos_sw urdos_elf_run_saving(urdos_card *card, urdos_elf_record *rec);
urdos_sw urdos_elf_run_restore(urdos_card *card, urdos_elf_record *rec);
/* [recovery] (clause 3.2.4.2): the new ELF versions and new instances deleted, WAITING_RESTORE_FAILED. */
urdos_sw urdos_elf_run_recovery(urdos_card *card, urdos_elf_record *rec);
/* [abort] in any phase (pages 14, 15, 18): what the phase says is deleted, then the record. */
urdos_sw urdos_elf_run_abort(urdos_card *card, urdos_elf_record *rec);
/* The Loading Phase's look at the registry (clause 3.2.3): which expected ELFs are there; true when all are. */
bool urdos_elf_expected_present(urdos_card *card, urdos_elf_record *rec);
/* The status the Loading Phase is in, from what is there (WAITING_EXECUTABLE_LOAD_FILE, WAITING_RESTORE). */
void urdos_elf_loading_status(urdos_card *card, urdos_elf_record *rec);
/* The transaction the command writes in: the card's, or the platform's for the ISD-A without a profile (core/src/card.c). */
urdos_tx *urdos_elf_tx(urdos_card *card);
/* A checkpoint of the command's transaction with the record written (the step's marker): false when the store refused. */
bool urdos_elf_commit_step(urdos_card *card, const urdos_elf_record *rec);

#endif
