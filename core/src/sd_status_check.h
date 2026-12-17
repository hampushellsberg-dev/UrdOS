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
 * UrdOS: the life cycle transitions SET STATUS and STORE DATA's DGI '9F70' share (core/src/sd_status.c). CIC v2.1
 * clause 5.14.3 (page 77) gives DGI '9F70' the rules of GPCS v2.4 Figure 5-1 for the ISD and Figure 5-3 for a
 * supplementary domain, which are the rules SET STATUS has for a domain setting its own state (clause 11.10.2.2).
 */
#ifndef URDOS_SD_STATUS_CHECK_H
#define URDOS_SD_STATUS_CHECK_H

#include "internal.h"
#include "urdos/sd.h"

/*
 * The card's Life Cycle State of Table 11-6 asked of the ISD (SET STATUS P1 '80', DGI '9F70' of the MNO-SD): '6A86' for
 * a value the table does not have, '69 85' for a transition Figure 5-1 does not allow this domain. `card` may be NULL.
 */
urdos_sw urdos_sd_card_state_check(const urdos_card *card, const urdos_sd *sd, uint8_t state);
/*
 * A domain's own state of Table 11-5 (Figure 5-3, "5. The Security Domain itself"): to PERSONALIZED from SELECTABLE when
 * clause 3.3.2 of CIC v2.1 holds, or to LOCKED; '6A86' for a value the table does not have, '69 85' otherwise. The new
 * state in *out.
 */
urdos_sw urdos_sd_own_state_check(const urdos_fs *fs, uint8_t index, const urdos_sd *sd, uint8_t state, uint8_t *out);

/*
 * A menu entry of an instance as GET STATUS's Menu Parameters give it (TS 102
 * 226 v19 clause 8.2.1.6.1, Table 8.3): position, identifier, state ('00'
 * disabled, '01' enabled). The registered entries of an instance by its AID,
 * and Table 8.3's octets of a list: 0 when they do not fit or there are none.
 */
#define URDOS_SD_MENU_DISABLED 0x00u
#define URDOS_SD_MENU_ENABLED 0x01u
#define URDOS_SD_MENU_ENTRIES_MAX 32u
typedef struct {
    uint8_t position;
    uint8_t identifier;
    uint8_t state;
} urdos_sd_menu_entry;
size_t urdos_sd_menu_entries(urdos_card *card, const uint8_t *aid, uint8_t aid_len, urdos_sd_menu_entry *out, size_t max);
size_t urdos_sd_menu_parameters(const urdos_sd_menu_entry *entries, size_t count, uint8_t *out, size_t cap);
/* Row A161: the free memory of GET DATA 'FF20' in its two octets (ETSI TS 123 048 v5.9.0 clause A.1.1.2.2), 'FF FF' past them (UX-70). */
uint16_t urdos_sd_free_two_octets(uint32_t free_octets);

#endif
