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
 * UrdOS: GlobalPlatform command chaining of DELETE, INSTALL and PUT KEY (core/src/sd_chain.c).
 *
 * GPCS v2.4 clause 11.1.5.1 (pages 163 and 164): P1 b8 'more commands'; the commands "shall directly follow each other
 * and have the same command header, except for Lc and the chaining information in P1. If this is not the case, a
 * '6985' error status shall be returned and the chaining session shall be aborted"; "If chaining is not supported or if
 * the chaining limit has been reached, then a '6A86'"; "The data fields of the sequence of commands shall be
 * concatenated on the card"; '9000' with no data (and no R-MAC) for each command but the last; "Security shall be
 * applied to the command data before segmenting it". CIC v2.1 clause 5.1 (page 39) makes it mandatory with 2048-bit RSA
 * verification, "the chaining of at least two consecutive commands": the card keeps one chain in the buffer of
 * urdos/sd_perso.h (URDOS_SD_PERSO_BUF octets, URDOS_SCP03_WHOLE_HEAD fewer for a chain under SCP03 at C-MAC).
 *
 * Two places put a chain together:
 * - the handlers (urdos_sd_chain_take), for parts that come plain: no SCP03 session at C-MAC, or a Remote Application
 *   Management script, whose secured packet protects every command of it (core/src/rfm.c calls the handlers);
 * - the card's APDU path (urdos_sd_chain_wire), for parts under an SCP03 session at C-MAC: they come as the host cut
 *   the protected non-segmented command, so the parts are kept as received and the last one makes the command that
 *   urdos_scp03_unwrap_whole checks and deciphers; the handler then takes that command's data whole.
 */
#ifndef URDOS_SD_CHAIN_H
#define URDOS_SD_CHAIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "internal.h"
#include "urdos/scp03.h"

/* P1 b8 of DELETE (Table 11-21), INSTALL (Table 11-41) and PUT KEY (Table 11-65). */
#define URDOS_SD_CHAIN_MORE 0x80u

/* Whether an instruction is one of the three that chain ('E4', 'E6', 'D8'). */
bool urdos_sd_chain_ins(uint8_t ins);

/*
 * At the top of the handler of DELETE, INSTALL or PUT KEY, after the checks of the header alone. True: `*sw` is the
 * answer and the handler returns it (a part kept: '9000' and no data; '6985' for a command that is no continuation of
 * the chain there is; '6A86' at the limit). False: `*whole` is the command to process, the command itself or the
 * non-segmented one with P1 and P2 of its last part; the handler calls urdos_sd_chain_done after it.
 */
bool urdos_sd_chain_take(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_command *whole, urdos_sw *sw);

/* After the non-segmented command was processed, or when a handler refuses a part before urdos_sd_chain_take: the chain ends, its data wiped. */
void urdos_sd_chain_done(urdos_card *card);

typedef enum {
    URDOS_SD_CHAIN_PASS = 0, /* no chain under SCP03 at C-MAC: the command goes its way */
    URDOS_SD_CHAIN_ANSWERED, /* `*sw` alone is the answer: a part kept, or a refusal that ended the chain */
    URDOS_SD_CHAIN_WHOLE     /* the last part made the non-segmented command: dispatch `header` (its class plain) without
                                data; the handler takes the data from the chain (urdos_sd_chain_take) */
} urdos_sd_chain_step;

/*
 * A command as it reaches a domain selected on `channel` before its SCP03 session sees it (core/src/card.c), `scp` that
 * session (or one of zeroes). A part with P1 b8 of DELETE, INSTALL or PUT KEY in the GlobalPlatform class, the session
 * open at C-MAC, is kept as received; so is every part after it, and the last makes the non-segmented command. Any
 * other command ends such a chain: DELETE, INSTALL or PUT KEY with '6985', another goes its way.
 */
urdos_sd_chain_step urdos_sd_chain_wire(urdos_card *card, urdos_scp03 *scp, uint8_t channel, const uint8_t *apdu, size_t len,
                                        uint8_t header[4], urdos_sw *sw);

#endif
