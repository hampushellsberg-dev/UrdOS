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
 * UrdOS: what an SCP11c session lets through (A102; core/src/scp11c.c). GP Amendment F v1.2 clause 4.6 and
 * Annex B: "The usage of PUT KEY and SET STATUS shall not be allowed" in SCP11c (clause 4.6); at
 * AUTHENTICATED (the certificate's '5F20' the domain's owner) the rest is GPCS v2.4 Table 11-2's (Annex
 * B.2); at ANY_AUTHENTICATED each command by Table B-3 under the authorizations of 'BF20' in CERT.OCE.ECKA (Table
 * B-2); "If a command which is not allowed is received, the SCP11c session shall be closed" (Annex B.2).
 */
#ifndef URDOS_SCP11C_H
#define URDOS_SCP11C_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The value of 'BF20' a session keeps (Table B-2): a longer one is refused by PERFORM SECURITY OPERATION ('6A80'). */
#define URDOS_SCP11C_AUTHORIZATIONS_MAX 128u

/* Whether the value of 'BF20' is BER-TLV whole: 'E3' and 'EF' read, every other tag of the template ignored (Annex B.2). */
bool urdos_scp11c_authorizations_valid(const uint8_t *bf20, size_t len);

/*
 * The decision for one command (CLA, INS, P1, P2 and its data as the handler gets them, deciphered) in an SCP11c session:
 * `authenticated` the session's AUTHENTICATED; `bf20` the value of 'BF20' of the session's certificate (len 0: none).
 * True: the command goes to its handler as AUTHENTICATED; false: it is refused and the session closed.
 */
bool urdos_scp11c_allows(bool authenticated, const uint8_t *bf20, size_t bf20_len, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                         const uint8_t *data, size_t len);

/* ---- Annex B.3 and B.4: the transaction of an SCP11c session and the objects "pending completion" ---- */

struct urdos_card;
struct urdos_command_s;

/*
 * The objects an INSTALL of an SCP11c session made while its transaction was open, kept in a key record of the domain at
 * version and identifier 'FF' (no key: GET DATA 'E0' skips an identifier from '80' on), one component an AID each, its
 * type URDOS_SCP11C_PENDING_ELF or URDOS_SCP11C_PENDING_INSTANCE. At most URDOS_SD_COMPONENTS_MAX of them.
 */
#define URDOS_SCP11C_PENDING_VERSION 0xFFu
#define URDOS_SCP11C_PENDING_ID 0xFFu
#define URDOS_SCP11C_PENDING_ELF 0x01u
#define URDOS_SCP11C_PENDING_INSTANCE 0x02u

#endif
