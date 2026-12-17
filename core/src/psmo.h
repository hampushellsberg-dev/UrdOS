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
 * UrdOS: what core/src/psmo.c keeps on the platform and the calls it offers the
 * rest of the card beside urdos/eim.h. A private header: the calls below are
 * asked for; they may move into urdos/eim.h.
 *
 * The state is one platform item, DEVICE_STATE (urdos/platform.h, 0x700E): what SGP.32 v1.3 has the eUICC record about
 * its profiles beside the registry and the metadata, each a profile named by its ICCID, never by its slot, since a slot
 * is given again to the next download and a memory reset can delete the profile named (clause 5.9.21's third check):
 *
 *   - the permission to use the Rollback Mechanism with the profile it returns to (clause 3.4.1 step 3, clause 5.9.16);
 *   - the immediate enabling: whether it is activated and the defaultSmdpOid (clauses 3.4.4, 3.4.5, 5.9.17); the
 *     defaultSmdpAddress is the card's one default SM-DP+ address, item DEFAULT_DP_ADDRESS (clause 3.4.4, NOTE);
 *   - the grant of immediate enabling for a downloaded profile, and whether the ES10 function before was the
 *     LoadBoundProfilePackage that installed it (clause 5.9.15);
 *   - the profile the Fallback Mechanism disabled (clause 5.9.20: "Record information for identification of the
 *     currently Enabled Profile"); the fallback attribute itself is the profile's metadata (urdos/metadata.h,
 *     fallbackAttribute of SGP.32 v1.3 clause 4.4), which listProfileInfo shows;
 *   - the profiles a package marked "to be deleted" (clause 3.4.3 steps 2d and 2e), carried out after the package (clause 3.3.1
 *     step 8b). "To be disabled" and "to be enabled" are the registry's marks (urdos_platform_mark_switch);
 *   - the profile that was enabled before the Emergency Profile (clause 5.9.23: "enables
 *     the Profile that was previously enabled prior to enabling the Emergency Profile";
 *     core/src/emergency.c). Its ten octets are the last of the item: the item's most
 *     (urdos/platform.h, 146) holds them, and a package marks seven at most. An item that
 *     names eight reads as one this code did not write, which eUICCMemoryReset recovers.
 *
 * The item has one length always, so that a write never needs more room than the item has once it is made.
 */
#ifndef URDOS_PSMO_H
#define URDOS_PSMO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/card.h"
#include "urdos/eim.h"
#include "urdos/platform.h"

#define URDOS_PSMO_STATE_VERSION 1u
/* An OBJECT IDENTIFIER's content the card keeps for defaultSmdpOid; a longer one is insufficientMemory. */
#define URDOS_PSMO_OID_MAX 32u
/* The profiles one package can mark "to be deleted"; one more is undefinedError. */
#define URDOS_PSMO_DELETES_MAX 7u

/* The octets of DEVICE_STATE. */
enum {
    URDOS_PSMO_S_VERSION = 0,
    URDOS_PSMO_S_FLAGS = 1,
    URDOS_PSMO_S_ROLLBACK = 2,                                   /* the ICCID of the profile a rollback returns to */
    URDOS_PSMO_S_FALLBACK = URDOS_PSMO_S_ROLLBACK + 10,          /* the ICCID of the profile the Fallback Mechanism disabled */
    URDOS_PSMO_S_GRANT = URDOS_PSMO_S_FALLBACK + 10,             /* the ICCID of the profile the last download installed */
    URDOS_PSMO_S_OID_LEN = URDOS_PSMO_S_GRANT + 10,
    URDOS_PSMO_S_OID = URDOS_PSMO_S_OID_LEN + 1,
    URDOS_PSMO_S_DELETES = URDOS_PSMO_S_OID + URDOS_PSMO_OID_MAX, /* how many of the ICCIDs behind it are marked */
    URDOS_PSMO_S_DELETE = URDOS_PSMO_S_DELETES + 1,
    URDOS_PSMO_S_EMERGENCY = URDOS_PSMO_S_DELETE + 10 * URDOS_PSMO_DELETES_MAX, /* the ICCID enabled before the Emergency Profile */
    URDOS_PSMO_STATE_OCTETS = URDOS_PSMO_S_EMERGENCY + 10
};

/* The bits of URDOS_PSMO_S_FLAGS. */
#define URDOS_PSMO_F_IMMEDIATE 0x01u /* immediate Profile enabling is activated */
#define URDOS_PSMO_F_ROLLBACK 0x02u  /* the usage of the Rollback Mechanism is granted */
#define URDOS_PSMO_F_FALLBACK 0x04u  /* the profile the Fallback Mechanism disabled is recorded */
#define URDOS_PSMO_F_CONTEXT 0x08u   /* the ES10 function before was the LoadBoundProfilePackage that installed S_GRANT */
#define URDOS_PSMO_F_GRANT 0x10u     /* immediate enabling is granted for that profile */
/* S_EMERGENCY holds the profile enabled before the Emergency Profile; all zero there: none was enabled (clause 5.9.23). */
#define URDOS_PSMO_F_EMERGENCY 0x20u


/* The state as stored, or as a card that never wrote it has it (all clear); false: an item this code did not write. */
bool urdos_psmo_state(const urdos_platform *platform, uint8_t state[URDOS_PSMO_STATE_OCTETS]);

/*
 * ---- the calls the other pieces make ----
 */

/* urdos_psmo_rollback_reset is declared in urdos/eim.h. */

/*
 * N2 (isdr.c, card.c): clause 3.3.1 step 8b for the marks of this file: each profile marked "to be deleted" that is
 * disabled now is deleted (its notifications first, as DeleteProfile makes them), one still enabled loses its mark (its
 * REFRESH was refused: "Subsequent actions are implementation specific"), and the marks go. Nothing while the registry's
 * marks wait for their REFRESH, and nothing when no profile is marked. In a transaction of the card's own, outside a
 * command's ("a deleted profile's tables and pages go at 8b, in a transaction of their own"); called after
 * the package's command holds, after a REFRESH's outcome, and at every start. False: what was marked is not all done.
 */
bool urdos_psmo_carry_out(urdos_card *card);
/*
 * Called by rsp_session.c's AuthenticateServer: whether
 * ctxParams1 of the session's AuthenticateServerRequest carried
 * a matchingId, kept in card->matching_id (core/src/psmo.c).
 */
void urdos_psmo_matching_id(urdos_card *card, bool present);

/*
 * N4 (rsp_session.c): the end of a download that installed the profile of `slot`, inside its transaction: the ES10
 * function was LoadBoundProfilePackage, and immediate enabling is granted when it is activated and the SM-DP+ of the
 * session is the default one, its OID and its address both those stored (clause 3.2.3.1 step 12, clause 2.9.2: "verify
 * that the OID and FQDN of the SM-DP+ from where the Profile is downloaded match to the default SM-DP+ data"). Reads
 * the session's CERT.DPauth.ECDSA and serverAddress, so before the session is ended. False: the storage refused.
 */
bool urdos_psmo_installed(urdos_card *card, uint16_t slot);

/*
 * N5 (isdr.c `function()`): an ES10 function is about to run. Any but the notification retrieval ('BF2B', 'BF28') and
 * ImmediateEnable itself ends the session context of clause 5.9.15 ("except for Notification retrieval commands, the
 * previous ES10 function was an ES10b.LoadBoundProfilePackage"). Writes only while a context is there. Inside the
 * command's transaction; false: the storage refused.
 */
bool urdos_psmo_es10_called(urdos_card *card, uint32_t tag_number);

/* N6 (isdr.c memory_reset_sgp32): resetImmediateEnableConfig (clause 5.9.5): deactivated, its OID and grant gone. */
bool urdos_psmo_reset_immediate(urdos_platform *platform);

/* isdr.c reset_work, any option that deletes profiles (clause 5.9.5): the rollback's grant and the fallback's record go. */
bool urdos_psmo_reset_mechanisms(urdos_platform *platform);

/* N7 (isdr.c set_default_dp_address_sgp32): clause 5.9.25, "only ... if immediate enable is not configured". */
bool urdos_psmo_immediate_configured(const urdos_platform *platform);

/* N8 (card.c start_platform, after the registry's marks are carried out): a new card session has no session context. */
void urdos_psmo_start(urdos_card *card);

/* ProfileRollback's new result is made by urdos_eim_result_issue (urdos/eim.h). */

/*
 * Set by AuthenticateServer (rsp_session.c): whether ctxParams1 of the session's AuthenticateServerRequest carried a
 * matchingId (SGP.22 v2.7 clause 5.7.13: CtxParamsForCommonAuthentication's matchingId [0] OPTIONAL). SGP.32 v1.3
 * clause 5.9.6 (page 132) grants immediate enabling only "in case the MatchingID is missing in CtxParams1";
 * urdos_psmo_installed reads what this kept. RAM, as the RSP session is (card->matching_id): every AuthenticateServer
 * sets it before a download of its session can end, and a new card session clears it (urdos_psmo_start).
 */
void urdos_psmo_matching_id(urdos_card *card, bool present);

/*
 * ---- what core/src/emergency.c takes from this file: the lookups and the switch of the IPA's functions ----
 */

/* The installed profile (enabled or disabled) of an ICCID, or URDOS_SLOT_NONE. */
uint16_t urdos_psmo_by_iccid(const urdos_card *card, const uint8_t iccid[URDOS_PROFILE_ICCID_LEN], urdos_profile_about *about);
/* The enabled profile, or URDOS_SLOT_NONE. */
uint16_t urdos_psmo_enabled(const urdos_card *card, urdos_profile_about *about);
/*
 * MEP (register page UX-95): whether a change sent on this card's eSIM Port would change another port's profile, which
 * the eIM's package and an RPM package refuse with undefinedError: on a card beside others, `slot` Enabled on another
 * port than the card's, or an enable (`enabling`) sent on a port above 0. Always false on a card alone.
 */
bool urdos_psmo_other_port(const urdos_card *card, uint16_t slot, bool enabling);
/* Whether the card can open the profile of `slot` (URDOS_SLOT_NONE: yes). */
bool urdos_psmo_fits(const urdos_card *card, uint16_t slot);
/* The ecallIndication of a profile's metadata; false: the metadata does not read. */
bool urdos_psmo_ecall(const urdos_card *card, uint16_t slot, bool *ecall);
/* A proactive session the device did not end. */
bool urdos_psmo_cat_busy(const urdos_card *card);
/* The registry's marks wait for their REFRESH, or this file's for their deletion (SGP.22 v2.7 clause 5.7.2, '69 85'). */
bool urdos_psmo_change_waits(const urdos_card *card, const uint8_t *state);
/*
 * The change of the enabled profile, now or marked with REFRESH, as the IPA's functions make it. `notify`: with the
 * notifications of both profiles (urdos_isdr_notify_switch); without, for the Emergency Mechanism's own switch.
 */
bool urdos_psmo_switch(urdos_card *card, uint16_t off, uint16_t on, bool refresh, bool notify);
/* The state after a change, in the same transaction; a write that is not kept dooms it. */
bool urdos_psmo_state_after(urdos_card *card, const uint8_t *state);
/* "Reset any authorisation previously granted to use the Profile Rollback Mechanism (and any related data)." */
void urdos_psmo_rollback_cleared(uint8_t *state);

#endif
