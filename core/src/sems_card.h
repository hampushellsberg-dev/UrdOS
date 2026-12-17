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
 * UrdOS: the SEMS Application on the card's interfaces (core/src/sems.c,
 * GP Amendment I v1.2 chapter 6), what card.c and cmd_select.c call.
 */
#ifndef URDOS_SEMS_CARD_H
#define URDOS_SEMS_CARD_H

#include <stdbool.h>
#include <stdint.h>

#include "internal.h"
#include "urdos/applet_rt.h"
#include "urdos/sems.h"

/* Whether a channel's selection is the SEMS Application. */
bool urdos_sems_selected(const urdos_selection *sel);
/* SELECT by its AID (Amd I clause 6.3): *mine when the name is the SEMS Application's. */
urdos_sw urdos_sems_select(urdos_card *card, const urdos_command *cmd, urdos_response *resp, bool *mine);
/* The commands of the GlobalPlatform class to the selected SEMS Application (GET DATA, PROCESS SCRIPT COMMAND, STORE DATA). */
bool urdos_sems_route(urdos_card *card, const urdos_command *cmd, bool runtime, int *index, urdos_cmd_impl *impl);
/* Over T = 0, whether the fifth byte of such a command is Le (GET DATA, Table 6-1). */
bool urdos_sems_p3_is_le(uint8_t ins);

/* core/src/sems_script.c: PROCESS SCRIPT COMMAND (clause 6.2). */
urdos_sw urdos_sems_process_script(urdos_card *card, const urdos_command *cmd, urdos_response *resp);
/*
 * core/src/sems_cmd.c: one decrypted SEMS command (`tlv`, its TLV whole) executed; its response data into `out`. Agent
 * *target_sw is the status word a Target gave on the virtual I/O, which Table 6-7's '44' carries (clause 6.2.6.2),
 * 0 when the SEMS Application answered alone; the answer is then '9000', or '6310' for a chained RAPDU.
 */
urdos_sw urdos_sems_execute(urdos_card *card, const uint8_t *tlv, size_t len, uint8_t *out, size_t room, size_t *out_len, urdos_sw *target_sw);

/* ---- the virtual I/O (core/src/sems_vio.c) and the commands over it (core/src/sems_ccm.c) ---- */

/* A domain of the SE by its AID: the platform's first, then the enabled profile's. */
bool urdos_sems_domain_find(urdos_card *card, const uint8_t *aid, uint8_t aid_len, bool *platform, uint8_t *index);
/* An applet instance of the SE (the ISD-A's, then the profile's), its entry in *out. */
bool urdos_sems_applet_find(urdos_card *card, const uint8_t *aid, uint8_t aid_len, urdos_applet_record *out);
/* A load file of the SE, its registry entry in *out. */
bool urdos_sems_load_file_find(urdos_card *card, const uint8_t *aid, uint8_t aid_len, urdos_load_file_record *out);
/* The instances made from the load file `elf` (of the holder alone when `holder` is not NULL). */
uint8_t urdos_sems_instances_of(urdos_card *card, const uint8_t *elf, uint8_t elf_len, const uint8_t *holder);
/* The Target deselected (clause 4.7.1.2): at script end, at a new SEMS_SELECT, when the session ends. */
void urdos_sems_target_drop(urdos_card *card);
/*
 * A CAPDU forwarded to the Target (clause 4.7.1.2's checks, then the domain's handler), the Secure Messaging bit set in
 * its class; `about` the Application the CAPDU names (clause 7.4.2's holder comparison), NULL for none. The answer is
 * the check's ('6999', '6985') or '9000' with the Target's own in *target_sw and its data in `out`.
 */
urdos_sw urdos_sems_vio_forward(urdos_card *card, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len, const uint8_t *about,
                            uint8_t about_len, uint8_t *out, size_t room, size_t *out_len, urdos_sw *target_sw);
/* The SEMS commands of chapter 7 built: the value of the command's TLV, the response as urdos_sems_execute's. */
typedef urdos_sw urdos_sems_command_fn(urdos_card *card, const uint8_t *v, size_t len, uint8_t *out, size_t room, size_t *out_len, urdos_sw *target_sw);
urdos_sems_command_fn urdos_sems_cmd_select;
urdos_sems_command_fn urdos_sems_cmd_apdu;
urdos_sems_command_fn urdos_sems_cmd_begin_perso;
urdos_sems_command_fn urdos_sems_cmd_end_perso;
urdos_sems_command_fn urdos_sems_cmd_install_for_load;
urdos_sems_command_fn urdos_sems_cmd_load;
urdos_sems_command_fn urdos_sems_cmd_install_for_install;
urdos_sems_command_fn urdos_sems_cmd_delete;
/*
 * A578: whether the command is a PROCESS SCRIPT COMMAND to the SEMS Application selected on the channel.
 * It is no command of the sequence of the SEMS Target, whose STORE DATA blocks it carries in SEMS_APDUs
 * (GP Amendment I v1.2 clause 7.4.2; GPCS v2.4 clause 11.1.5.1, "All the commands of the sequence shall
 * directly follow each other" at the Target): card.c leaves the sequence to the forwarded commands
 * (core/src/sems_vio.c urdos_sems_vio_forward) and to the end of the script (urdos_sems_target_drop).
 */
bool urdos_sems_keeps_sequence(const urdos_card *card, uint8_t cla, uint8_t ins);
/* core/src/sems_keys.c (clauses 7.12 to 7.14, 7.17, 7.18) and core/src/sems_elf.c (clauses 7.19, 7.20). */
urdos_sems_command_fn urdos_sems_cmd_binding_se;
urdos_sems_command_fn urdos_sems_cmd_key_rotation;
urdos_sems_command_fn urdos_sems_cmd_store_key;
urdos_sems_command_fn urdos_sems_cmd_pull_key_gp;
urdos_sems_command_fn urdos_sems_cmd_begin_elf_upgrade;
urdos_sems_command_fn urdos_sems_cmd_end_elf_upgrade;
/*
 * A SEMS_APDU of MANAGE ELF UPGRADE (GP Amendment H v1.1 clause 4.1) in a SEMS_BEGIN_MANAGE_ELF_UPGRADE
 * block (clauses 7.4.2, 7.19.1): ignored or forwarded to the Target as Table 7-43 decides, '6985'
 * outside a block or for a [start] that does not follow SEMS_BEGIN_MANAGE_ELF_UPGRADE.
 */
urdos_sw urdos_sems_elf_apdu(urdos_card *card, uint8_t cla, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len, uint8_t *out, size_t room,
                             size_t *out_len, urdos_sw *target_sw);
/*
 * Annex A.1 (pages 111-112): SEMS_INSTALL_FOR_LOAD of an ELF of the running script's holder at a higher version than the
 * one on the card. Steps 1 to 3 (the instances' privileges and states, onSave() and onCleanup(), the instances and the
 * ELF deleted) by GP Amendment H's ELF Upgrade Session, started at the Target with the Restore Phase automatic (Table
 * 4-4 b3), so that steps 5 and 6 run at the last SEMS_LOAD (Amd H clause 3.2.3). '9000' with the session started (or
 * there already for this ELF, after a cut), the Target's refusal in *target_sw, '6985' with the process switched off.
 */
urdos_sw urdos_sems_elf_update(urdos_card *card, const uint8_t *elf, uint8_t elf_len, uint8_t *out, size_t room, size_t *out_len,
                               urdos_sw *target_sw);
/*
 * Annex A.1 step 4: whether an ELF Upgrade Session waits for the new version of `elf`
 * (WAITING_EXECUTABLE_LOAD_FILE or WAITING_RESTORE_FAILED): the ELF is then absent, its instances' data kept
 * "until ... A further attempt to load the ELF succeeds [or] A SEMS_DELETE successfully deletes the ELF".
 */
bool urdos_sems_elf_waiting(urdos_card *card, const uint8_t *elf, uint8_t elf_len);
/* Whether an ELF Upgrade session that is neither absent nor completed names `elf` (Amd H Table 4-8). */
bool urdos_sems_elf_in_session(urdos_card *card, const uint8_t *elf, uint8_t elf_len);
/*
 * SEMS_INSTALL_FOR_LOAD at the version on the card while an ELF Upgrade session names the ELF: the script
 * replayed after a cut in the Restore Phase (GP Amendment I v1.2 Annex A.1): a session of the ELF a cut
 * interrupted is resumed by MANAGE ELF UPGRADE [resume]; '9000' with nothing sent when there is none.
 */
urdos_sw urdos_sems_elf_replay(urdos_card *card, const uint8_t *elf, uint8_t elf_len, uint8_t *out, size_t room, size_t *out_len,
                               urdos_sw *target_sw);
/* That session given up by MANAGE ELF UPGRADE [abort] at the Target (the saved data deleted, Amd H clause 3.2.3). */
urdos_sw urdos_sems_elf_abort(urdos_card *card, uint8_t *out, size_t room, size_t *out_len, urdos_sw *target_sw);
/*
 * Clause 4.10 and 7.5.1: at an Authentication Frame whose signature verified, the Application of an interrupted PERSO
 * block deleted and the AID cleared, in the command's transaction; false when the store refused.
 */
bool urdos_sems_perso_recover(urdos_card *card);

/* The platform's file system the SEMS Application lives on, or NULL. */
urdos_fs *urdos_sems_fs(urdos_card *card);
/* The record of the application read: state, associated domain, credentials; false without one. */
bool urdos_sems_credentials_read(const urdos_fs *fs, uint8_t *state, uint8_t *associated, urdos_sems_credentials *c);
/* The script execution status of clause 4.14 written ('00' complete, '01' interrupted): false when the store refused. */
bool urdos_sems_status_put(urdos_card *card, uint8_t status);

#endif
