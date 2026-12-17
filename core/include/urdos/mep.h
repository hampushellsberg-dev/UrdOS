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
 * UrdOS: Multiple Enabled Profiles (MEP), the decisions of GSMA SGP.22 v3.1 that do not need a second
 * enabled profile on the platform (coverage row C21; clause 3.2.2 steps 6 and 7).
 *
 * SGP.22 v3.1 clause 2.12 (pages 77 and 78): "MEP, where several Profiles can be in Enabled state"; eSIM Ports are TS 102
 * 221's logical SE interfaces (LSIs), numbered from 0; "Each eSIM Port SHALL be assigned to at most one Enabled Profile at
 * any point in time"; three modes: MEP-A1 (ISD-R on eSIM Port 0 only, profiles on 1 and higher, the port assigned by the
 * LPA), MEP-A2 (the same, assigned by the eUICC), MEP-B (profiles on 0 and higher, EnableProfile sent on the Target Port).
 * "MEP is only defined for non-removable eUICCs". Clause 3.4.1.1 (pages 140 to 142) adds TLVs '90' and '91' to MANAGE LSI
 * (configure LSIs), Tables 6d and 6e. Clauses 5.7.16 and 5.7.17 (pages 345 to 352) choose the Target Port per mode.
 *
 * What is here: the negotiation of Tables 6d and 6e (urdos_mep_configure), the Target Port of an
 * EnableProfile per mode (urdos_mep_enable_port) and when a change made with refreshFlag is made at
 * once, waits, or is commandError (urdos_mep_refresh_rule). A second Enabled Profile on a second eSIM
 * Port (register page UX-95): the platform keeps the port of each Enabled Profile (core/src/platform.c),
 * each port is an LSE with a card of its own (core/src/cmd_lsi.c, card.c), and the ES10c functions take
 * the Target Port (core/src/isdr.c), in a build with the option mep (URDOS_MEP_ENABLED_MAX 2); without
 * it the card offers one LSI for enabled profiles, so a negotiation jointly agrees no more than one.
 */
#ifndef URDOS_MEP_H
#define URDOS_MEP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* X(name, code): the MEP modes of Table 6d (page 141), whole: '01' MEP-A1, '02' MEP-A2, '03' MEP-B. */
#define URDOS_MEP_MODES(X) \
    X(A1, 0x01u)           \
    X(A2, 0x02u)           \
    X(B, 0x03u)

typedef enum {
    URDOS_MEP_SEP = 0x00u, /* "Set to '00' in case of no jointly supported MEP mode" (Table 6e): the card stays single */
#define URDOS_MEP_MODE_ENUM(name, code) URDOS_MEP_##name = (code),
    URDOS_MEP_MODES(URDOS_MEP_MODE_ENUM)
#undef URDOS_MEP_MODE_ENUM
} urdos_mep_mode;

/* The tags of Tables 6d and 6e. */
#define URDOS_MEP_TAG_MODES 0x90u
#define URDOS_MEP_TAG_ENABLED 0x91u
/*
 * The modes the card supports, in the order its response lists them ("in arbitrary order", Table 6e): MEP-B
 * alone. With one eSIM Port for Enabled Profiles MEP-B is the single enabled profile on port 0 that the
 * card has; MEP-A1 and MEP-A2 put profiles on ports 1 and higher only, which needs a second LSI for Enabled Profiles.
 */
#define URDOS_MEP_SUPPORTED { URDOS_MEP_B }
/*
 * The LSIs for Enabled Profiles the card has (register page UX-95): the build's, 2 with the meson option mep
 * (the workstation's builds by default) and 1 without it (the cross builds by default): the platform then keeps one
 * Enabled Profile per eSIM Port (urdos/platform.h urdos_platform_switch_on), each port an LSE of its own (urdos/lsi.h).
 */
#ifndef URDOS_MEP_ENABLED_MAX
#define URDOS_MEP_ENABLED_MAX 1u
#endif
typedef char urdos_mep_enabled_max_fits[(URDOS_MEP_ENABLED_MAX >= 1u && URDOS_MEP_ENABLED_MAX <= 2u) ? 1 : -1];
/* The eSIM Ports the decisions here count up to: a bound of this card's (the in-use set is one word). */
#define URDOS_MEP_PORTS_MAX 8u
#define URDOS_MEP_PORT_NONE 0xFFu

typedef enum {
    URDOS_MEP_FINE = 0,
    URDOS_MEP_BAD /* the additional TLVs are not Table 6d's: MANAGE LSI answers '6A 80' (UrdOS's choice of the word) */
} urdos_mep_status;

/*
 * Configure LSIs, the additional TLVs (clause 3.4.1.1): `tlvs` is what follows TS 102 221's own TLVs of the command data,
 * '90' (1 to 3 modes of Table 6d in the Device's order of priority) and '91' (one octet, at least 1); `card_modes` the
 * card's modes in its order, `card_max` its LSIs for Enabled Profiles. The jointly supported mode is the first of the
 * Device's the card has ('00' when none), the joint maximum the smaller of the two maxima; the response's TLVs are
 * written into `out` as Table 6e has them: '90' 1+M, the joint mode and every mode of the card; '91' 01, the joint maximum.
 */
urdos_mep_status urdos_mep_configure(const uint8_t *tlvs, size_t len, const uint8_t *card_modes, size_t card_mode_count, uint8_t card_max,
                                     uint8_t *joint_mode, uint8_t *joint_max, uint8_t *out, size_t cap, size_t *out_len);

/* What clause 5.7.16 answers for the Target Port of an EnableProfile by LPM. */
typedef enum {
    URDOS_MEP_PORT_OK = 0,
    URDOS_MEP_PORT_NO_ESIM_PORT_AVAILABLE, /* noEsimPortAvailable(10) */
    URDOS_MEP_PORT_COMMAND_ERROR           /* commandError(7): a targetEsimPort the mode does not take, or none where it needs one */
} urdos_mep_port_answer;

/*
 * The Target Port of EnableProfile (clause 5.7.16, pages 345 to 348) for `mode` with `ports` eSIM Ports for enabled profiles
 * (the joint maximum), `in_use` a bit per port that has an Enabled Profile, the Command Port the request came on and the
 * request's targetEsimPort (URDOS_MEP_PORT_NONE when absent; "The LPA SHALL only provide targetEsimPort for MEP-A1"):
 *   SEP: port 0, the profile on it implicitly disabled;
 *   MEP-A1: the targetEsimPort, 1 to `ports`, the profile on it implicitly disabled; none given: commandError (the
 *     clause's NOTE leaves it to the card);
 *   MEP-A2: the first port from 1 that has no Enabled Profile, else noEsimPortAvailable; the response then carries it
 *     ("targetEsimPort SHALL only be present in the response of a successful enabling of a Profile with LPM for MEP-A2");
 *   MEP-B: the Command Port, 0 to `ports` - 1 ("Command Port and Target Port are identical").
 * A targetEsimPort for any mode but MEP-A1 is commandError.
 */
urdos_mep_port_answer urdos_mep_enable_port(uint8_t mode, uint8_t ports, uint32_t in_use, uint8_t command_port, uint8_t target_esim_port,
                                            uint8_t *target);
/* Whether the response of a successful enable carries targetEsimPort (MEP-A2 only). */
bool urdos_mep_answer_carries_port(uint8_t mode);

/* What a state function with refreshFlag set does to the change (clauses 5.7.16 and 5.7.17, and SGP.22 v2.7 for a v2 peer). */
typedef enum {
    URDOS_MEP_REFRESH_ISSUE = 0,  /* mark, answer ok, REFRESH on the Target Port */
    URDOS_MEP_REFRESH_WAIT,       /* mark, answer ok, no REFRESH: the reset carries the mark out (SGP.22 v2.7) */
    URDOS_MEP_REFRESH_AT_ONCE,    /* the change made in the command, without REFRESH (v3.1 DisableProfile, CAT not initialised) */
    URDOS_MEP_REFRESH_COMMAND_ERROR /* commandError(7) (v3.1 EnableProfile, CAT not initialised) */
} urdos_mep_refresh;

/*
 * `cat` is whether CAT is initialised on the Target Port: a TERMINAL PROFILE in this card session that offers REFRESH (the test
 * core/src/isdr.c makes before it issues one, urdos_terminal_offers(card, 3u, 8u)). Under v3.1: EnableProfile "If CAT is not initialised,
 * the eUICC SHALL return an error code commandError" (page 347); DisableProfile disables "immediately if CAT has not been initialised on
 * the Target Port" (page 351; clause 3.2.2 steps 6 and 7, page 126). Under v2.7 (a v2 peer, or SGP.32 v1.3's IPA) neither rule exists and
 * the mark waits for the reset as core/src/isdr.c has it. Which version the peer speaks is urdos_rsp_peer_v3's (urdos/es10_v3.h).
 */
urdos_mep_refresh urdos_mep_refresh_rule(bool v3_peer, bool disable, bool cat);

#endif
