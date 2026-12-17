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
 * UrdOS: the security domains of the enabled profile as applications the terminal selects and talks to. The
 * profile's MNO-SD and its supplementary domains (SGP.22 v2.7 clause 2.4.5) are the objects of urdos/sd.h on the
 * profile's MF; a disabled profile's are on no mounted file system and so cannot be selected (same clause: "The
 * applications (including applets and Security Domains) within the Profile cannot be selected"). The ISD-P is not one
 * of them: no component outside it sees it (clause 2.4.4).
 *
 * The card's registry, in the order SELECT [by name] searches it (GlobalPlatform Card Specification v2.4 clause
 * 6.4.2.1.2): the ISD-R, the ECASD (core/src/isdr.c), then the profile's domains by their index.
 */
#ifndef URDOS_DOMAIN_H
#define URDOS_DOMAIN_H

#include <stdbool.h>
#include <stdint.h>

/*
 * Whether a life cycle state of GPCS v2.4 Table 11-5 lets the domain be selected: SELECTABLE ('07') and PERSONALIZED
 * ('0F'). INSTALLED ('03') and LOCKED (b8 set) are passed over by the search (clause 6.4.2.1.2), and so is a value the
 * table does not have.
 */
bool urdos_domain_selectable(uint8_t life_cycle);

/*
 * Whether an AID is one SGP.02 v4.2 clause 2.2.3 and Annex H (pages 26, 445 and 446) give the eUICC's own domains: 16
 * octets, 'A0 00 00 05 59' '10 10' 'FF FF' 'FF FF 89', then the code that is the TAR, then '00'; the codes '00 00 01'
 * (the ISD-R), '00 00 02' (the ECASD), '00 00 0D' and '00 00 0E' (the ISD-P's load file and module), '00 00 0F' (the
 * reserved ISD-P) and '00 00 10' to '00 FF FF' (an ISD-P). No domain of a profile carries one (SGP.22 v2.7 Table 61:
 * the ECASD, ISD-R and ISD-P AIDs are unique "within the eUICC").
 */
bool urdos_domain_aid_reserved(const uint8_t *aid, uint8_t aid_len);

struct urdos_fs;

/*
 * The domain a security domain of a profile is associated with (GPCS v2.4 clause 7.1; urdos/sd.h's
 * record): false for a domain at the top of the hierarchy (the MNO-SD, associated with itself),
 * one the file system has no record of, or a record that names no domain. The hierarchy walk of GP
 * UICC Configuration v2.0 clause 3.1.2.1.3 (core/src/rfm.c) goes up through it.
 */
bool urdos_domain_associated(const struct urdos_fs *fs, uint8_t domain, uint8_t *associated);

#endif
