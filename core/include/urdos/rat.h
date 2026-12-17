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
 * UrdOS: the Rules Authorisation Table and the Profile Policy Enabler's check at installation (SGP.22 v2.7 clauses 2.9.2
 * and 2.9.3.1).
 *
 * "The RAT is defined at eUICC platform level ... The RAT is initialised at eUICC manufacturing time or during the
 * initial Device setup provided that there is no installed Operational Profile. The OEM or EUM is responsible for
 * setting the content of the RAT. The RAT SHALL not be affected by the ES10b.eUICCMemoryReset function" (clause 2.9.2).
 * On this card it is the platform item URDOS_PLATFORM_RAT, which the image tool writes from the identity folder and no
 * function of the card changes: the content of RulesAuthorisationTable (clause 5.7.22), its ProfilePolicyAuthorisationRules
 * one after the other in the order they are stored. An identity without a table gets SGP.33-1 v1.2 Annex G.1.4's from
 * the image tool (ports/host/slot.c); an empty one is a table with no rule, where every PPR is forbidden ("A PPR MAY be
 * 'forbidden' for all Profile Owners by not defining any related PPAR", clause 2.9.2.1).
 */
#ifndef URDOS_RAT_H
#define URDOS_RAT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/es10_profile.h"
#include "urdos/platform.h"

/* URDOS_PLATFORM_RAT's most (urdos/platform.h): a buffer of it holds any stored table. */
#define URDOS_RAT_OCTETS_MAX 512u

/*
 * Whether octets are a table: each rule a ProfilePolicyAuthorisationRule in DER (pprIds [0] naming ppr1 or ppr2 at least,
 * allowedOperators [1], pprFlags [2]), each operator an OperatorId (mccMnc [0] of three octets, gid1 [1] and gid2 [2]
 * OPTIONAL), nothing else and nothing behind; no octet is a table with no rule. The table is walked where it lies, never
 * copied into a structure.
 */
bool urdos_rat_valid(const uint8_t *data, size_t len);
/* The card's table into `buffer` (cap URDOS_RAT_OCTETS_MAX at least), `*len` its octets; one that is not there has no rule
 * (length 0). False for a stored table that is not valid, which the caller takes as none that allows anything. */
bool urdos_rat_load(const urdos_platform *platform, uint8_t *buffer, size_t cap, size_t *len);
/*
 * Whether a rule of a valid table allows `ppr` (URDOS_ES10_PPR1 or _PPR2) for the profile owner (clause 2.9.2.1, Figure
 * 8): one whose pprIds has it and whose allowedOperators has an operator that matches. An operator matches when each of
 * the six digits of its mccMnc is the owner's or 'E' (a wildcard), and its gid1 and gid2 each: there with octets, equal to
 * the owner's; there with none, a wildcard; not there, matching only an owner without it.
 */
bool urdos_rat_allows(const uint8_t *data, size_t len, unsigned ppr, const urdos_es10_operator_id *owner);
/* The PPRs no rule of a valid table names, bit n as 1 << n (ppr1 and ppr2 only): those "'forbidden' when there is no PPAR
 * related to this PPR" (clause 5.7.8, forbiddenProfilePolicyRules of EUICCInfo2, page 206). */
uint32_t urdos_rat_without_rule(const uint8_t *data, size_t len);

#endif
