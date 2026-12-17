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
 * UrdOS: the PSMOs of an eUICC Package and the IPA's own functions of the Rollback,
 * Fallback and immediate enabling mechanisms (GSMA SGP.32 v1.3): its part of urdos/eim.h.
 *
 *   urdos_psmo_execute                  the nine PSMOs of clause 2.11.1.1.3 (clauses 3.4.1 to 3.4.7, 5.13.1 to 5.13.6, 5.13.11)
 *   urdos_eim_immediate_enable          'BF5A', clause 5.9.15
 *   urdos_eim_rollback                  'BF58', clause 5.9.16
 *   urdos_eim_configure_immediate       'BF59', clause 5.9.17
 *   urdos_eim_execute_fallback          'BF5D', clause 5.9.20
 *   urdos_eim_return_from_fallback      'BF5E', clause 5.9.21
 *
 * A PSMO changes no profile's state: enable, disable and delete mark (clauses 3.4.1 to 3.4.3, 3.3.1 step 8b), the
 * result goes out first, and REFRESH and the change follow it. "To be disabled" and "to be enabled" are the
 * registry's marks (urdos_platform_mark_switch), carried out by the card where the ISD-R's own state functions carry
 * them out (core/src/isdr.c); "to be deleted" is this file's (core/src/psmo.h), carried out by urdos_psmo_carry_out.
 * This file issues no REFRESH for a package: the package does, once its result is made. The IPA's own functions
 * change at once, or mark and issue REFRESH, as the ISD-R's EnableProfile does with the refresh flag.
 *
 * Nothing here reads or writes DER of these types: the requests are the codec's (urdos/eim_codec.h), and a
 * ProfileInfo is written by the one encoder of it (urdos_es10_profiles_add). During a package
 * card->isdr.request holds the package, and every operation points into it: the scratch of a PSMO is the run's
 * (card->isdr.results), and the metadata a list reads and the RAT getRAT loads go to card->isdr.work, which
 * holds nothing from one operation to the next (the map of a package's buffers in core/src/eim_package.c).
 */
#include <string.h>

#include "internal.h"
#include "psmo.h"
#include "sd_metadata.h"
#include "urdos/eim.h"
#include "urdos/emergency.h"
#include "urdos/ipae_ext.h"
#include "urdos/eim_codec.h"
#include "urdos/es10_profile.h"
#include "urdos/metadata.h"
#include "urdos/notify.h"
#include "urdos/platform.h"
#include "urdos/rat.h"
#include "urdos/toolkit.h"
#include "urdos/tx.h"

#define ICCID_LEN URDOS_PROFILE_ICCID_LEN
#define SLOT_NONE URDOS_SLOT_NONE

/* ---- the state (DEVICE_STATE) ---- */

bool urdos_psmo_state(const urdos_platform *platform, uint8_t state[URDOS_PSMO_STATE_OCTETS])
{
    size_t len = 0u;

    /* The item's most is this length (urdos/platform.h), so a read that finds nothing found no item: the state of a card that never wrote it. */
    if (!urdos_platform_get(platform, URDOS_PLATFORM_DEVICE_STATE, state, URDOS_PSMO_STATE_OCTETS, &len)) {
        memset(state, 0, URDOS_PSMO_STATE_OCTETS);
        state[URDOS_PSMO_S_VERSION] = URDOS_PSMO_STATE_VERSION;
        return true;
    }
    return len == URDOS_PSMO_STATE_OCTETS && state[URDOS_PSMO_S_VERSION] == URDOS_PSMO_STATE_VERSION &&
           state[URDOS_PSMO_S_OID_LEN] <= URDOS_PSMO_OID_MAX && state[URDOS_PSMO_S_DELETES] <= URDOS_PSMO_DELETES_MAX;
}

/* Whether the item is there. */
static bool state_made(const urdos_platform *platform)
{
    uint8_t probe[URDOS_PSMO_STATE_OCTETS];
    size_t len = 0u;

    return urdos_platform_get(platform, URDOS_PLATFORM_DEVICE_STATE, probe, sizeof(probe), &len);
}

/*
 * The state written, when it differs from what is stored: a package that grants nothing writes nothing. FULL only when
 * the item is not made yet and the platform has no room: nothing changed then.
 */
static urdos_platform_error state_write(urdos_platform *platform, const uint8_t state[URDOS_PSMO_STATE_OCTETS])
{
    uint8_t stored[URDOS_PSMO_STATE_OCTETS];

    if (!urdos_psmo_state(platform, stored)) {
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    if (memcmp(stored, state, URDOS_PSMO_STATE_OCTETS) == 0) {
        return URDOS_PLATFORM_OK;
    }
    return urdos_platform_put(platform, URDOS_PLATFORM_DEVICE_STATE, state, URDOS_PSMO_STATE_OCTETS);
}

/* The item made with what it says now, so that a later write needs no room: an answer of no room comes before any change. */
static urdos_platform_error state_ensure(urdos_platform *platform)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];

    if (!urdos_psmo_state(platform, state)) {
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    return state_made(platform) ? URDOS_PLATFORM_OK : urdos_platform_put(platform, URDOS_PLATFORM_DEVICE_STATE, state, sizeof(state));
}

/* The transaction can no longer be kept: a write was refused below the file system (urdos/tx.h). */
static bool doomed(const urdos_card *card)
{
    return card->platform->tx.lost;
}

static bool flagged(const uint8_t *state, uint8_t flag)
{
    return (state[URDOS_PSMO_S_FLAGS] & flag) != 0u;
}

static void flag_set(uint8_t *state, uint8_t flag, bool on)
{
    state[URDOS_PSMO_S_FLAGS] = (uint8_t)(on ? (state[URDOS_PSMO_S_FLAGS] | flag) : (state[URDOS_PSMO_S_FLAGS] & (uint8_t)~flag));
}

/* The place of `iccid` among the ICCIDs marked "to be deleted", or URDOS_PSMO_DELETES_MAX. */
static unsigned delete_mark(const uint8_t *state, const uint8_t iccid[ICCID_LEN])
{
    unsigned i;

    for (i = 0u; i < state[URDOS_PSMO_S_DELETES]; i++) {
        if (memcmp(&state[URDOS_PSMO_S_DELETE + ICCID_LEN * i], iccid, ICCID_LEN) == 0) {
            return i;
        }
    }
    return URDOS_PSMO_DELETES_MAX;
}

/* ---- the profiles ----
 *
 * The lookups of core/src/isdr.c (named_profile by ICCID, enabled_profile,
 * resume_profile, fits_the_card), which are static there.
 */

/* The installed profile (enabled or disabled) of an ICCID the registry has, or SLOT_NONE. */
static uint16_t by_iccid(const urdos_card *card, const uint8_t iccid[ICCID_LEN], urdos_profile_about *about)
{
    uint16_t slot;

    for (slot = 0u; slot < card->platform->shape.slots; slot++) {
        if (urdos_platform_profile_about(card->platform, slot, about) &&
            (about->state == (uint8_t)URDOS_PROFILE_ENABLED || about->state == (uint8_t)URDOS_PROFILE_DISABLED) && about->described &&
            memcmp(about->iccid, iccid, ICCID_LEN) == 0) {
            return slot;
        }
    }
    memset(about, 0, sizeof(*about));
    return SLOT_NONE;
}

static uint16_t enabled_slot(const urdos_card *card, urdos_profile_about *about)
{
    uint16_t slot = SLOT_NONE;
    bool enabled = false;

    if (!urdos_platform_current(card->platform, &slot, &enabled) || !enabled || !urdos_platform_profile_about(card->platform, slot, about)) {
        memset(about, 0, sizeof(*about));
        return SLOT_NONE;
    }
    return slot;
}

static uint16_t resume_slot(const urdos_card *card)
{
    urdos_profile_about about;
    uint16_t slot;

    for (slot = 0u; slot < card->platform->shape.slots; slot++) {
        if (urdos_platform_profile_about(card->platform, slot, &about) && about.resume && about.state == (uint8_t)URDOS_PROFILE_DISABLED) {
            return slot;
        }
    }
    return SLOT_NONE;
}

static bool fits(const urdos_card *card, uint16_t slot)
{
    uint8_t state = 0u;
    uint16_t room = 0u;

    return slot == SLOT_NONE || (urdos_platform_profile_info(card->platform, slot, &state, &room) && room <= card->profile_entries);
}

/*
 * MEP (register page UX-95). SGP.32 v1.3 defines no eSIM Port: the PSMOs, like the IPA's own functions here, read the
 * profile Enabled on eSIM Port 0 (enabled_slot) and mark a change for the port of the profile it disables, port 0 with
 * none (urdos_platform_mark_switch). On a card beside others a change of another port's profile is refused before
 * anything is marked or written: a target Enabled on another port than the command's (SGP.22 v3.1 clause 2.12: "Each
 * eSIM Port SHALL be assigned to at most one Enabled Profile"), and an enable sent on a port above 0, whose change would
 * be port 0's. ES10c, which takes the Target Port (core/src/isdr.c), is the way to change a profile on a port above 0.
 */
bool urdos_psmo_other_port(const urdos_card *card, uint16_t slot, bool enabling)
{
    urdos_profile_about about;
    uint8_t port = 0u;

    if (!urdos_card_beside(card)) {
        return false;
    }
    if (enabling && card->mep_port != 0u) {
        return true;
    }
    return slot != SLOT_NONE && urdos_platform_profile_about(card->platform, slot, &about) && about.state == (uint8_t)URDOS_PROFILE_ENABLED &&
           urdos_platform_profile_port(card->platform, slot, &port) && port != card->mep_port;
}

/* The three members of SGP.32 v1.3 clause 4.4 a profile's metadata holds for these mechanisms. */
typedef struct {
    bool ecall;     /* ecallIndication: the Emergency Profile */
    bool attribute; /* fallbackAttribute: the Fallback Profile */
    bool allowed;   /* fallbackAllowed */
} flags_of;

/* False: the metadata does not read. A profile with none has all three clear (DEFAULT FALSE, or absent). */
static bool profile_flags(const urdos_card *card, uint16_t slot, flags_of *flags)
{
    urdos_es10_profile profile;
    uint8_t none[1];

    memset(flags, 0, sizeof(*flags));
    memset(&profile, 0, sizeof(profile));
    if (urdos_metadata_read(card->platform, slot, URDOS_ES10_HAS_ECALL | URDOS_ES10_HAS_FALLBACK_ATTRIBUTE | URDOS_ES10_HAS_FALLBACK_ALLOWED,
                            &profile, none, sizeof(none)) != URDOS_PLATFORM_OK) {
        return false;
    }
    flags->ecall = (profile.present & URDOS_ES10_HAS_ECALL) != 0u && profile.ecall;
    flags->attribute = (profile.present & URDOS_ES10_HAS_FALLBACK_ATTRIBUTE) != 0u && profile.fallback_attribute;
    flags->allowed = (profile.present & URDOS_ES10_HAS_FALLBACK_ALLOWED) != 0u && profile.fallback_allowed;
    return true;
}

/*
 * The Fallback Profile, the one profile with the fallback attribute (setFallbackAttribute keeps it to one, clause 3.4.6
 * step 6), or SLOT_NONE. False: a metadata file does not read.
 */
static bool fallback_profile(const urdos_card *card, uint16_t *found, urdos_profile_about *about)
{
    uint16_t slot;

    *found = SLOT_NONE;
    for (slot = 0u; slot < card->platform->shape.slots; slot++) {
        flags_of flags;

        if (!urdos_platform_profile_about(card->platform, slot, about) ||
            (about->state != (uint8_t)URDOS_PROFILE_ENABLED && about->state != (uint8_t)URDOS_PROFILE_DISABLED)) {
            continue;
        }
        if (!profile_flags(card, slot, &flags)) {
            return false;
        }
        if (flags.attribute) {
            *found = slot;
            return true;
        }
    }
    memset(about, 0, sizeof(*about));
    return true;
}

/*
 * A change of the enabled profile as core/src/isdr.c switch_to makes it (static there): written
 * now and carried out by the card once the command holds, or with `refresh` marked and REFRESH
 * issued (TS 102 223 v18.3 clause 6.4.7 modes '09' and '04', SGP.22 v2.7 clauses 5.7.16, 5.7.17).
 */
static bool switch_made(urdos_card *card, uint16_t off, uint16_t on, bool refresh, bool notify)
{
    if (!refresh) {
        if (urdos_platform_switch(card->platform, off, on) != URDOS_PLATFORM_OK) {
            return false;
        }
        if (notify) {
            if (!urdos_isdr_notify_switch(card, off, on)) {
                return false;
            }
        } else {
            /* The Emergency Mechanism's own switch makes no notification (clause 5.9.22); the MNO-SD's personalisation of the profile that goes ends all the same. */
            urdos_sd_personalisation_end(card);
        }
        card->switch_due = true;
        return true;
    }
    /* An eIM's package: no RSP peer, whose version (A338) is SGP.22's (false). */
    if (urdos_platform_mark_switch(card->platform, off, on, false) != URDOS_PLATFORM_OK) {
        return false;
    }
    /* A slot an application holds: owed, and issued first at the next free turn (core/src/toolkit.c). */
    card->toolkit.refresh_owed = !urdos_isdr_issue_refresh(card);
    return true;
}

static bool switch_now(urdos_card *card, uint16_t off, uint16_t on, bool refresh)
{
    return switch_made(card, off, on, refresh, true);
}

/* A proactive session the device did not end: the card answers catBusy, which every clause here allows. */
static bool cat_busy(const urdos_card *card)
{
    return card->proactive.state != URDOS_PROACTIVE_IDLE;
}

/* ---- the PSMOs ---- */

/* An operation's own result: ok goes on with the next, any other code ends the package there (clause 5.9.1). */
static urdos_eim_step answer(urdos_eim_result *result, uint8_t kind, uint8_t code)
{
    result->kind = kind;
    result->code = code;
    return (code == 0u) ? URDOS_EIM_STEP_DONE : URDOS_EIM_STEP_STOP;
}

/* processingTerminated with one of the codes clause 5.9.1 names. */
static urdos_eim_step terminated(urdos_eim_result *result, uint8_t code)
{
    result->kind = URDOS_EIM_RESULT_PROCESSING_TERMINATED;
    result->code = code;
    return URDOS_EIM_STEP_STOP;
}

/* The answer to a platform call that wrote: FAILED when the transaction is doomed (the package is undone), else the code. */
static urdos_eim_step after_write(const urdos_card *card, urdos_eim_result *result, uint8_t kind, uint8_t code)
{
    return doomed(card) ? URDOS_EIM_STEP_FAILED : answer(result, kind, code);
}

/*
 * Whether the enabled profile's "Disabling not allowed" (ppr1) refuses enabling `target` (SGP.22 v2.7 clause 5.7.16,
 * which clause 5.13.1 applies): not for a Test Profile (clause 5.7.16, clause 3.2.1 step 4), and not for a
 * Provisioning Profile: clause 2.4.5.2 (page 29), "Provisioning Profiles SHALL still be usable, even if the
 * currently enabled Operational Profile is subject to Profile Policy Rule 'ppr1' ... the eUICC SHALL allow this
 * operation and implicitly disable the currently enabled Operational Profile regardless of the Profile Policy Rule".
 * Clauses 3.2.1 and 5.7.16 name the Test Profile alone; clause 2.4.5.2 is the rule for the one class it names, and
 * SGP.32 v1.3 clause 2.4.5.2 (page 19) takes it as SGP.22 has it. ES10c.EnableProfile follows the same reading.
 */
static bool policy_refuses(const urdos_profile_about *target, uint16_t current_slot, const urdos_profile_about *current)
{
    return target->profile_class != URDOS_ES10_CLASS_TEST && target->profile_class != URDOS_ES10_CLASS_PROVISIONING && current_slot != SLOT_NONE &&
           (current->ppr & URDOS_ES10_BIT(URDOS_ES10_PPR1)) != 0u;
}

/* The test profile's rule of SGP.22 v2.7 clause 5.7.16, the resume mark as EnableProfile keeps it. */
static urdos_platform_error resume_for(urdos_card *card, const urdos_profile_about *target, uint16_t current_slot, const urdos_profile_about *current)
{
    if (target->profile_class == URDOS_ES10_CLASS_TEST) {
        return (current_slot != SLOT_NONE && current->profile_class == URDOS_ES10_CLASS_OPERATIONAL)
                   ? urdos_platform_profile_resume(card->platform, current_slot)
                   : URDOS_PLATFORM_OK;
    }
    return urdos_platform_profile_resume(card->platform, SLOT_NONE);
}

/*
 * enable (clause 3.4.1; with clause 5.13.1, SGP.22 v2.7 clause 5.7.16). The target is marked "to be enabled" and the
 * enabled profile "to be disabled", the rollback permission recorded with the profile it returns to, and the profile
 * the Fallback Mechanism recorded forgotten.
 */
static urdos_eim_step psmo_enable(urdos_card *card, urdos_eim_run *run, const urdos_eim_operation *operation, urdos_eim_result *result)
{
    const uint8_t kind = URDOS_EIM_RESULT_ENABLE;
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    urdos_profile_about target;
    urdos_profile_about current;
    uint16_t target_slot;
    uint16_t current_slot;
    uint16_t off;
    uint16_t on;
    bool marked;
    flags_of flags;
    urdos_platform_error error;

    /* "If an Enable command has already been processed in this eUICC Package, then the ISD-R SHALL indicate a failure." */
    if (run->enabled_one) {
        return answer(result, kind, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
    }
    if (cat_busy(card)) {
        return answer(result, kind, URDOS_EIM_ENABLE_CAT_BUSY);
    }
    marked = urdos_platform_marked(card->platform, &off, &on);
    /*
     * Marks no operation of this package made: a change of an earlier command waits for its REFRESH.
     * Only a disable of this package leaves a mark an enable may join (run->disabled_one).
     */
    if (marked && !run->disabled_one) {
        return answer(result, kind, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
    }
    if (!urdos_psmo_state(card->platform, state)) {
        return answer(result, kind, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
    }
    target_slot = by_iccid(card, operation->iccid, &target);
    if (target_slot == SLOT_NONE) {
        return answer(result, kind, URDOS_EIM_ENABLE_ICCID_OR_AID_NOT_FOUND);
    }
    /* MEP: another port's profile, or an enable sent on a port above 0 (urdos_psmo_other_port). */
    if (urdos_psmo_other_port(card, target_slot, true)) {
        return answer(result, kind, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
    }
    /* "If the target Profile is the Emergency Profile with ecallIndication set to TRUE ... undefinedError(127)." */
    if (!profile_flags(card, target_slot, &flags) || flags.ecall) {
        return answer(result, kind, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
    }
    if (target.state != (uint8_t)URDOS_PROFILE_DISABLED) {
        return answer(result, kind, URDOS_EIM_ENABLE_PROFILE_NOT_IN_DISABLED_STATE);
    }
    /* A profile this package marked "to be deleted" is enabled by none of its later operations. */
    if (delete_mark(state, target.iccid) != URDOS_PSMO_DELETES_MAX) {
        return answer(result, kind, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
    }
    /* "the currently Enabled Profile (or marked as 'to be disabled')": a disable before this one leaves it enabled until 8b. */
    current_slot = enabled_slot(card, &current);
    if (operation->rollback && current_slot == SLOT_NONE) {
        return answer(result, kind, URDOS_EIM_ENABLE_ROLLBACK_NOT_AVAILABLE);
    }
    /* The Emergency Profile enabled stays so until DisableEmergencyProfile (SGP.32 v1.3 clause 5.9.22; see psmo_disable). */
    if (current_slot != SLOT_NONE && urdos_emergency_is(card, current_slot)) {
        return answer(result, kind, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
    }
    /* SGP.22 v2.7 clause 5.7.16 (clause 5.13.1): the rules of the enabled profile, unless the target is a test or a provisioning profile. */
    if (policy_refuses(&target, current_slot, &current)) {
        return answer(result, kind, URDOS_EIM_ENABLE_DISALLOWED_BY_POLICY);
    }
    /* wrongProfileReenabling of clause 5.7.16, which EnableProfileResult does not have. */
    if (current_slot != SLOT_NONE && current.profile_class == URDOS_ES10_CLASS_TEST && target.profile_class != URDOS_ES10_CLASS_TEST &&
        target_slot != resume_slot(card)) {
        return answer(result, kind, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
    }
    if (!fits(card, target_slot)) {
        return answer(result, kind, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
    }
    /* Step 3: the permission and its reference, and what the Fallback Mechanism recorded cleared. */
    flag_set(state, URDOS_PSMO_F_ROLLBACK, operation->rollback);
    memset(&state[URDOS_PSMO_S_ROLLBACK], 0, ICCID_LEN);
    if (operation->rollback) {
        memcpy(&state[URDOS_PSMO_S_ROLLBACK], current.iccid, ICCID_LEN);
    }
    flag_set(state, URDOS_PSMO_F_FALLBACK, false);
    memset(&state[URDOS_PSMO_S_FALLBACK], 0, ICCID_LEN);
    /* The state first: an answer of no room there comes before any mark. */
    error = state_write(card->platform, state);
    if (error == URDOS_PLATFORM_ERR_FULL) {
        return answer(result, kind, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
    }
    if (error != URDOS_PLATFORM_OK || resume_for(card, &target, current_slot, &current) != URDOS_PLATFORM_OK) {
        return after_write(card, result, kind, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
    }
    /* A disable of this package marked the enabled profile alone: marked again with the target beside it. */
    if ((marked && urdos_platform_unmark(card->platform) != URDOS_PLATFORM_OK) ||
        urdos_platform_mark_switch(card->platform, current_slot, target_slot, false) != URDOS_PLATFORM_OK) {
        urdos_tx_doom(&card->platform->tx);
        return URDOS_EIM_STEP_FAILED;
    }
    run->enabled_one = true;
    run->changed_state = true;
    return answer(result, kind, URDOS_EIM_ENABLE_OK);
}

/* disable (clause 3.4.2; with clause 5.13.2, SGP.22 v2.7 clause 5.7.17). */
static urdos_eim_step psmo_disable(urdos_card *card, urdos_eim_run *run, const urdos_eim_operation *operation, urdos_eim_result *result)
{
    const uint8_t kind = URDOS_EIM_RESULT_DISABLE;
    urdos_profile_about target;
    uint16_t target_slot;
    uint16_t next = SLOT_NONE;
    uint16_t off;
    uint16_t on;
    flags_of flags;

    /*
     * "If a Disable or an Enable command has already been processed in this eUICC Package": either left the registry's
     * marks, which nothing else of a package makes; marks of an earlier command wait for their REFRESH.
     */
    if (run->enabled_one || urdos_platform_marked(card->platform, &off, &on)) {
        return answer(result, kind, URDOS_EIM_DISABLE_UNDEFINED_ERROR);
    }
    if (cat_busy(card)) {
        return answer(result, kind, URDOS_EIM_DISABLE_CAT_BUSY);
    }
    target_slot = by_iccid(card, operation->iccid, &target);
    if (target_slot == SLOT_NONE) {
        return answer(result, kind, URDOS_EIM_DISABLE_ICCID_OR_AID_NOT_FOUND);
    }
    /* MEP: a profile Enabled on another port than the command's (urdos_psmo_other_port). */
    if (urdos_psmo_other_port(card, target_slot, false)) {
        return answer(result, kind, URDOS_EIM_DISABLE_UNDEFINED_ERROR);
    }
    if (target.state != (uint8_t)URDOS_PROFILE_ENABLED) {
        return answer(result, kind, URDOS_EIM_DISABLE_PROFILE_NOT_IN_ENABLED_STATE);
    }
    /*
     * SGP.32 v1.3 clause 5.9.22: "The Emergency Profile SHALL remain enabled until the IoT Device disables it again using the
     * ES10b.DisableEmergencyProfile function". A package is refused whole while it is enabled (clause 2.11.2.1, ecallActive,
     * core/src/eim_package.c); a disable that reaches it all the same is undefinedError, as clause 3.4.1 answers an enable of it.
     */
    if (!profile_flags(card, target_slot, &flags) || flags.ecall) {
        return answer(result, kind, URDOS_EIM_DISABLE_UNDEFINED_ERROR);
    }
    if (target.profile_class != URDOS_ES10_CLASS_TEST && (target.ppr & URDOS_ES10_BIT(URDOS_ES10_PPR1)) != 0u) {
        return answer(result, kind, URDOS_EIM_DISABLE_DISALLOWED_BY_POLICY);
    }
    /* SGP.22 v2.7 clause 5.7.17: a test profile gives way to the operational profile enabled before the first test profile. */
    if (target.profile_class == URDOS_ES10_CLASS_TEST) {
        next = resume_slot(card);
    }
    if (!fits(card, next)) {
        return answer(result, kind, URDOS_EIM_DISABLE_UNDEFINED_ERROR);
    }
    if (urdos_platform_profile_resume(card->platform, SLOT_NONE) != URDOS_PLATFORM_OK ||
        urdos_platform_mark_switch(card->platform, target_slot, next, false) != URDOS_PLATFORM_OK) {
        urdos_tx_doom(&card->platform->tx);
        return URDOS_EIM_STEP_FAILED;
    }
    run->disabled_one = true;
    run->changed_state = true;
    return answer(result, kind, URDOS_EIM_DISABLE_OK);
}

/* delete (clause 3.4.3 in the order of its figure and procedure; with clause 5.13.3, SGP.22 v2.7 clause 5.7.18). */
static urdos_eim_step psmo_delete(urdos_card *card, urdos_eim_run *run, const urdos_eim_operation *operation, urdos_eim_result *result)
{
    const uint8_t kind = URDOS_EIM_RESULT_DELETE;
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    urdos_profile_about target;
    urdos_profile_about fallback;
    uint16_t target_slot;
    uint16_t fallback_slot;
    uint16_t off;
    uint16_t on;
    unsigned at;
    urdos_platform_error error;

    target_slot = by_iccid(card, operation->iccid, &target);
    if (target_slot == SLOT_NONE) {
        return answer(result, kind, URDOS_EIM_DELETE_ICCID_OR_AID_NOT_FOUND);
    }
    /* MEP: a profile Enabled on another port than the command's, marked "to be disabled" there or not (urdos_psmo_other_port). */
    if (urdos_psmo_other_port(card, target_slot, false)) {
        return answer(result, kind, URDOS_EIM_DELETE_UNDEFINED_ERROR);
    }
    (void)urdos_platform_marked(card->platform, &off, &on);
    /* 2a: enabled and not marked "to be disabled", or disabled and marked "to be enabled". */
    if ((target.state == (uint8_t)URDOS_PROFILE_ENABLED && off != target_slot) || (target.state == (uint8_t)URDOS_PROFILE_DISABLED && on == target_slot)) {
        return answer(result, kind, URDOS_EIM_DELETE_PROFILE_NOT_IN_DISABLED_STATE);
    }
    if (!urdos_psmo_state(card->platform, state)) {
        return answer(result, kind, URDOS_EIM_DELETE_UNDEFINED_ERROR);
    }
    /* 2b: disabled, or marked "to be disabled", and the profile a rollback would return to. */
    if (flagged(state, URDOS_PSMO_F_ROLLBACK) && memcmp(&state[URDOS_PSMO_S_ROLLBACK], target.iccid, ICCID_LEN) == 0) {
        return answer(result, kind, URDOS_EIM_DELETE_ROLLBACK_NOT_AVAILABLE);
    }
    /* 2c: "the Profile that was disabled using the ES10b.ExecuteFallbackMechanism function", while the Fallback Profile is enabled. */
    if (!fallback_profile(card, &fallback_slot, &fallback)) {
        return answer(result, kind, URDOS_EIM_DELETE_UNDEFINED_ERROR);
    }
    if (fallback_slot != SLOT_NONE && fallback.state == (uint8_t)URDOS_PROFILE_ENABLED && flagged(state, URDOS_PSMO_F_FALLBACK) &&
        memcmp(&state[URDOS_PSMO_S_FALLBACK], target.iccid, ICCID_LEN) == 0) {
        return answer(result, kind, URDOS_EIM_DELETE_RETURN_FALLBACK_PROFILE);
    }
    /* SGP.22 v2.7 clause 5.7.18, which clause 5.13.3 applies: PPR2, "Deletion of this Profile is not allowed". */
    if ((target.ppr & URDOS_ES10_BIT(URDOS_ES10_PPR2)) != 0u) {
        return answer(result, kind, URDOS_EIM_DELETE_DISALLOWED_BY_POLICY);
    }
    /* 2d "to be deleted", 2e "to be disabled and deleted": the registry's mark "to be disabled" with this file's beside it. */
    at = delete_mark(state, target.iccid);
    if (at == URDOS_PSMO_DELETES_MAX) {
        if (state[URDOS_PSMO_S_DELETES] >= URDOS_PSMO_DELETES_MAX) {
            return answer(result, kind, URDOS_EIM_DELETE_UNDEFINED_ERROR);
        }
        memcpy(&state[URDOS_PSMO_S_DELETE + ICCID_LEN * state[URDOS_PSMO_S_DELETES]], target.iccid, ICCID_LEN);
        state[URDOS_PSMO_S_DELETES]++;
    }
    error = state_write(card->platform, state);
    if (error == URDOS_PLATFORM_ERR_FULL) {
        return answer(result, kind, URDOS_EIM_DELETE_UNDEFINED_ERROR);
    }
    if (error != URDOS_PLATFORM_OK) {
        return after_write(card, result, kind, URDOS_EIM_DELETE_UNDEFINED_ERROR);
    }
    /*
     * "To be deleted" needs no REFRESH (clause 3.3.1 step 8b), so run->changed_state stays as it is; a later
     * listProfileInfo still sees the mark in the state (S_DELETES), and the package's command asks for
     * urdos_psmo_carry_out once it holds. "To be disabled and deleted" has its REFRESH from the disable's mark.
     */
    (void)run;
    return answer(result, kind, URDOS_EIM_DELETE_OK);
}

/*
 * The ProfileInfo of every profile the search criterion names, with the members the request asks for:
 * core/src/isdr.c get_profiles_info's loop, the metadata read into `buffer`. URDOS_PLATFORM_ERR_PARAMETER
 * when a profile's members do not fit `buffer`; the output's own room is the writer's.
 */
static urdos_platform_error profile_infos(const urdos_card *card, const urdos_es10_profiles_request *request, urdos_der_out *out,
                                          uint8_t *buffer, size_t cap)
{
    uint16_t slot;

    for (slot = card->platform->shape.slots; slot > 0u; slot--) {
        urdos_profile_about about;
        urdos_es10_profile profile;
        urdos_platform_error error;

        if (!urdos_platform_profile_about(card->platform, (uint16_t)(slot - 1u), &about) ||
            (about.state != (uint8_t)URDOS_PROFILE_ENABLED && about.state != (uint8_t)URDOS_PROFILE_DISABLED)) {
            continue;
        }
        if ((request->by == URDOS_ES10_BY_AID && (request->id_len != URDOS_PROFILE_AID_LEN || memcmp(request->id, about.aid, URDOS_PROFILE_AID_LEN) != 0)) ||
            (request->by == URDOS_ES10_BY_ICCID &&
             (!about.described || request->id_len != URDOS_PROFILE_ICCID_LEN || memcmp(request->id, about.iccid, URDOS_PROFILE_ICCID_LEN) != 0)) ||
            (request->by == URDOS_ES10_BY_CLASS && (!about.described || request->profile_class != about.profile_class))) {
            continue;
        }
        memset(&profile, 0, sizeof(profile));
        profile.present = URDOS_ES10_HAS_AID | URDOS_ES10_HAS_STATE;
        profile.aid = about.aid;
        profile.aid_len = URDOS_PROFILE_AID_LEN;
        profile.state = (about.state == (uint8_t)URDOS_PROFILE_ENABLED) ? URDOS_ES10_STATE_ENABLED : URDOS_ES10_STATE_DISABLED;
        if (about.described) {
            profile.present |= URDOS_ES10_HAS_ICCID | URDOS_ES10_HAS_CLASS | URDOS_ES10_HAS_PPR;
            profile.iccid = about.iccid;
            profile.profile_class = about.profile_class;
            profile.ppr = about.ppr;
        }
        error = urdos_metadata_read(card->platform, (uint16_t)(slot - 1u), request->members, &profile, buffer, cap);
        if (error != URDOS_PLATFORM_OK) {
            return error;
        }
        urdos_es10_profiles_add(out, &profile, request->members);
    }
    return URDOS_PLATFORM_OK;
}

/* The scratch the run has left: a writer over it, whose output ends at the end of the room. */
static void scratch_writer(const urdos_eim_run *run, urdos_der_out *w)
{
    size_t used = (run->scratch_used <= run->scratch_len) ? run->scratch_used : run->scratch_len;

    urdos_der_out_begin(w, (run->scratch == NULL) ? NULL : run->scratch + used, run->scratch_len - used);
}

/* What the writer made, moved to the start of the room and taken: the rest of the room stays one piece. */
static bool scratch_take(urdos_eim_run *run, const urdos_der_out *w, urdos_eim_octets *content)
{
    size_t len = 0u;
    const uint8_t *data = urdos_der_out_data(w, &len);
    uint8_t *place;

    if (data == NULL) {
        return false;
    }
    place = run->scratch + run->scratch_used;
    memmove(place, data, len);
    content->data = place;
    content->length = len;
    run->scratch_used += len;
    return true;
}

/* listProfileInfo (clause 2.11.1.1.3, coded and processed as clause 5.9.14; clause 5.13.4). */
static urdos_eim_step psmo_list(urdos_card *card, urdos_eim_run *run, const urdos_eim_operation *operation, urdos_eim_result *result)
{
    const uint8_t kind = URDOS_EIM_RESULT_LIST_PROFILE_INFO;
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    urdos_der_out w;
    urdos_platform_error error;
    uint16_t off;
    uint16_t on;

    /* A tag list that names a tag ProfileInfo does not have: the decoder's code (incorrectInputValues). */
    if (operation->list.result != 0u) {
        return answer(result, kind, (uint8_t)operation->list.result);
    }
    /*
     * "A listProfileInfo command SHALL NOT occur after an enable, disable or delete command in an eUICC Package. If
     * listProfileInfo command is encountered while a Profile stage change is ongoing, the response SHALL indicate the
     * error profileChangeOngoing": a mark of this package's, or one that waits from before it.
     */
    if (!urdos_psmo_state(card->platform, state)) {
        return answer(result, kind, URDOS_EIM_PROFILE_LIST_UNDEFINED_ERROR);
    }
    if (run->changed_state || urdos_platform_marked(card->platform, &off, &on) || state[URDOS_PSMO_S_DELETES] > 0u) {
        return answer(result, kind, URDOS_EIM_PROFILE_LIST_PROFILE_CHANGE_ONGOING);
    }
    if (run->scratch == NULL || run->scratch_used > run->scratch_len) {
        return terminated(result, URDOS_EIM_TERMINATED_RESULT_SIZE_OVERFLOW);
    }
    scratch_writer(run, &w);
    error = profile_infos(card, &operation->list, &w, card->isdr.work, sizeof(card->isdr.work));
    if (error == URDOS_PLATFORM_ERR_STORAGE) {
        return terminated(result, URDOS_EIM_TERMINATED_UNDEFINED_ERROR);
    }
    /*
     * Clause 5.9.1: "if the eUICC cannot generate the euiccResultData due to the size limit of the response data, the error
     * code SHALL be resultSizeOverflow": the run's room, or a profile whose members the card cannot hold at once.
     */
    if (error != URDOS_PLATFORM_OK || !scratch_take(run, &w, &result->content)) {
        return terminated(result, URDOS_EIM_TERMINATED_RESULT_SIZE_OVERFLOW);
    }
    result->kind = kind;
    result->with_data = true;
    return URDOS_EIM_STEP_DONE;
}

/* getRAT (clause 5.13.5): the table as GetRAT answers it (SGP.22 v2.7 clause 5.7.22), its rules whole. */
static urdos_eim_step psmo_rat(urdos_card *card, urdos_eim_run *run, urdos_eim_result *result)
{
    size_t len = 0u;
    size_t room;

    if (!urdos_rat_load(card->platform, card->isdr.work, sizeof(card->isdr.work), &len)) {
        return terminated(result, URDOS_EIM_TERMINATED_UNDEFINED_ERROR);
    }
    room = (run->scratch == NULL || run->scratch_used > run->scratch_len) ? 0u : run->scratch_len - run->scratch_used;
    if (len > room) {
        return terminated(result, URDOS_EIM_TERMINATED_RESULT_SIZE_OVERFLOW);
    }
    if (len > 0u) {
        memcpy(run->scratch + run->scratch_used, card->isdr.work, len);
    }
    /* The content is the run's, never the work buffer's: the next operation reads into that. */
    result->content.data = (len > 0u) ? run->scratch + run->scratch_used : NULL;
    result->content.length = len;
    run->scratch_used += len;
    result->kind = URDOS_EIM_RESULT_GET_RAT;
    result->with_data = true;
    return URDOS_EIM_STEP_DONE;
}

/* What a configuration of immediate enabling comes to: one of the three codes both result types share. */
typedef enum { CONFIGURED_OK, CONFIGURED_NO_MEMORY, CONFIGURED_UNDEFINED, CONFIGURED_FAILED } configured;

/*
 * Clauses 3.4.4 and 3.4.5 steps 1 and 2, and clause 5.9.17: activated when immediateEnableFlag is there and deactivated
 * when it is not; defaultSmdpOid and defaultSmdpAddress stored when they are there, "If there is not enough memory ...
 * insufficientMemory", atomic: every answer of no room comes before the first change. The address is the default SM-DP+
 * address (clause 3.4.4, NOTE); an empty one removes it, as SetDefaultDpAddress's does.
 */
static configured configure(urdos_card *card, const urdos_eim_immediate *immediate)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    urdos_platform_error error;

    if (!urdos_psmo_state(card->platform, state)) {
        return CONFIGURED_UNDEFINED;
    }
    if ((immediate->smdp_oid.data != NULL && immediate->smdp_oid.length > URDOS_PSMO_OID_MAX) ||
        (immediate->smdp_address.data != NULL && immediate->smdp_address.length > 255u)) {
        return CONFIGURED_NO_MEMORY;
    }
    error = state_ensure(card->platform);
    if (error == URDOS_PLATFORM_OK && immediate->smdp_address.data != NULL) {
        error = urdos_platform_put(card->platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, immediate->smdp_address.data, immediate->smdp_address.length);
    }
    if (error == URDOS_PLATFORM_ERR_FULL) {
        return CONFIGURED_NO_MEMORY;
    }
    if (error != URDOS_PLATFORM_OK) {
        return doomed(card) ? CONFIGURED_FAILED : CONFIGURED_UNDEFINED;
    }
    flag_set(state, URDOS_PSMO_F_IMMEDIATE, immediate->enable);
    if (immediate->smdp_oid.data != NULL) {
        memset(&state[URDOS_PSMO_S_OID], 0, URDOS_PSMO_OID_MAX);
        memcpy(&state[URDOS_PSMO_S_OID], immediate->smdp_oid.data, immediate->smdp_oid.length);
        state[URDOS_PSMO_S_OID_LEN] = (uint8_t)immediate->smdp_oid.length;
    }
    if (state_write(card->platform, state) != URDOS_PLATFORM_OK || !urdos_platform_reset_given_up(card->platform)) {
        urdos_tx_doom(&card->platform->tx);
        return CONFIGURED_FAILED;
    }
    return CONFIGURED_OK;
}

/* configureImmediateEnable (clause 3.4.4, clause 5.13.6). */
static urdos_eim_step psmo_configure(urdos_card *card, const urdos_eim_operation *operation, urdos_eim_result *result)
{
    static const uint8_t codes[] = { URDOS_EIM_CONFIGURE_IMMEDIATE_OK, URDOS_EIM_CONFIGURE_IMMEDIATE_INSUFFICIENT_MEMORY,
                                     URDOS_EIM_CONFIGURE_IMMEDIATE_UNDEFINED_ERROR };
    configured c = configure(card, &operation->immediate);

    if (c == CONFIGURED_FAILED) {
        return URDOS_EIM_STEP_FAILED;
    }
    return answer(result, URDOS_EIM_RESULT_CONFIGURE_IMMEDIATE_ENABLE, codes[c]);
}

/* setFallbackAttribute (clause 3.4.6, its procedure in order). The fallback is built, so step 1 passes. */
static urdos_eim_step psmo_set_fallback(urdos_card *card, const urdos_eim_operation *operation, urdos_eim_result *result)
{
    const uint8_t kind = URDOS_EIM_RESULT_SET_FALLBACK_ATTRIBUTE;
    urdos_profile_about target;
    urdos_profile_about fallback;
    uint16_t target_slot;
    uint16_t fallback_slot;
    flags_of flags;

    target_slot = by_iccid(card, operation->iccid, &target);
    if (target_slot == SLOT_NONE) {
        return answer(result, kind, URDOS_EIM_SET_FALLBACK_ICCID_OR_AID_NOT_FOUND);
    }
    if (!profile_flags(card, target_slot, &flags)) {
        return answer(result, kind, URDOS_EIM_SET_FALLBACK_UNDEFINED_ERROR);
    }
    if (flags.attribute) {
        return answer(result, kind, URDOS_EIM_SET_FALLBACK_OK);
    }
    if (!flags.allowed) {
        return answer(result, kind, URDOS_EIM_SET_FALLBACK_FALLBACK_NOT_ALLOWED);
    }
    if (flags.ecall) {
        return answer(result, kind, URDOS_EIM_SET_FALLBACK_UNDEFINED_ERROR);
    }
    if (!fallback_profile(card, &fallback_slot, &fallback)) {
        return answer(result, kind, URDOS_EIM_SET_FALLBACK_UNDEFINED_ERROR);
    }
    if (fallback_slot != SLOT_NONE && fallback.state == (uint8_t)URDOS_PROFILE_ENABLED) {
        return answer(result, kind, URDOS_EIM_SET_FALLBACK_FALLBACK_PROFILE_ENABLED);
    }
    if ((fallback_slot != SLOT_NONE && urdos_metadata_set_fallback(card->platform, fallback_slot, false) != URDOS_PLATFORM_OK) ||
        urdos_metadata_set_fallback(card->platform, target_slot, true) != URDOS_PLATFORM_OK) {
        urdos_tx_doom(&card->platform->tx);
        return URDOS_EIM_STEP_FAILED;
    }
    return answer(result, kind, URDOS_EIM_SET_FALLBACK_OK);
}

/* unsetFallbackAttribute (clause 3.4.7). */
static urdos_eim_step psmo_unset_fallback(urdos_card *card, urdos_eim_result *result)
{
    const uint8_t kind = URDOS_EIM_RESULT_UNSET_FALLBACK_ATTRIBUTE;
    urdos_profile_about fallback;
    uint16_t fallback_slot;

    if (!fallback_profile(card, &fallback_slot, &fallback)) {
        return answer(result, kind, URDOS_EIM_UNSET_FALLBACK_UNDEFINED_ERROR);
    }
    if (fallback_slot == SLOT_NONE) {
        return answer(result, kind, URDOS_EIM_UNSET_FALLBACK_NO_FALLBACK_ATTRIBUTE);
    }
    if (fallback.state == (uint8_t)URDOS_PROFILE_ENABLED) {
        return answer(result, kind, URDOS_EIM_UNSET_FALLBACK_FALLBACK_PROFILE_ENABLED);
    }
    if (urdos_metadata_set_fallback(card->platform, fallback_slot, false) != URDOS_PLATFORM_OK) {
        urdos_tx_doom(&card->platform->tx);
        return URDOS_EIM_STEP_FAILED;
    }
    return answer(result, kind, URDOS_EIM_UNSET_FALLBACK_OK);
}

/*
 * setDefaultDpAddress (clause 5.13.11, "coded and processed as defined in section 5.9.25"): undefinedError while immediate
 * enable is configured, and for an address the card does not keep (more than 255 octets, or no room).
 */
static urdos_eim_step psmo_set_address(urdos_card *card, const urdos_eim_operation *operation, urdos_eim_result *result)
{
    const uint8_t kind = URDOS_EIM_RESULT_SET_DEFAULT_DP_ADDRESS;
    urdos_platform_error error;

    if (urdos_psmo_immediate_configured(card->platform) || operation->address.length > 255u) {
        return answer(result, kind, URDOS_EIM_SET_DP_ADDRESS_UNDEFINED_ERROR);
    }
    error = urdos_platform_put(card->platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, operation->address.data, operation->address.length);
    if (error == URDOS_PLATFORM_OK && urdos_platform_reset_given_up(card->platform)) {
        return answer(result, kind, URDOS_EIM_SET_DP_ADDRESS_OK);
    }
    return after_write(card, result, kind, URDOS_EIM_SET_DP_ADDRESS_UNDEFINED_ERROR);
}

urdos_eim_step urdos_psmo_execute(urdos_card *card, urdos_eim_run *run, const urdos_eim_operation *operation, urdos_eim_result *result)
{
    memset(result, 0, sizeof(*result));
    if (card == NULL || card->platform == NULL || run == NULL || operation == NULL) {
        return terminated(result, URDOS_EIM_TERMINATED_UNDEFINED_ERROR);
    }
    switch (operation->kind) {
    case URDOS_EIM_PSMO_ENABLE:
        return psmo_enable(card, run, operation, result);
    case URDOS_EIM_PSMO_DISABLE:
        return psmo_disable(card, run, operation, result);
    case URDOS_EIM_PSMO_DELETE:
        return psmo_delete(card, run, operation, result);
    case URDOS_EIM_PSMO_LIST_PROFILE_INFO:
        return psmo_list(card, run, operation, result);
    case URDOS_EIM_PSMO_GET_RAT:
        return psmo_rat(card, run, result);
    case URDOS_EIM_PSMO_CONFIGURE_IMMEDIATE_ENABLE:
        return psmo_configure(card, operation, result);
    case URDOS_EIM_PSMO_SET_FALLBACK_ATTRIBUTE:
        return psmo_set_fallback(card, operation, result);
    case URDOS_EIM_PSMO_UNSET_FALLBACK_ATTRIBUTE:
        return psmo_unset_fallback(card, result);
    case URDOS_EIM_PSMO_SET_DEFAULT_DP_ADDRESS:
        return psmo_set_address(card, operation, result);
    default:
        /* "If a PSMO or an eCO in the eUICC Package is unknown or unsupported ... unknownOrDamagedCommand." */
        return terminated(result, URDOS_EIM_TERMINATED_UNKNOWN_OR_DAMAGED_COMMAND);
    }
}

/*
 * ---- the UrdOS PSMOs (urdos/ipae_ext.h) ----
 *
 * ipaeExecuteFallback and ipaeProfileRollback do in a package what ExecuteFallbackMechanism (clause 5.9.20) and
 * ProfileRollback (clause 5.9.16) do for an IPA: under their conditions and with their result codes, the switch marked
 * as an enable of the package marks it (clause 3.3.1 step 8a: REFRESH after the result, run->changed_state), so that the
 * package's other rules hold for it (one enable in a package, marks of an earlier command refused).
 */
static bool no_iccid(const uint8_t *iccid);
static void rollback_reset(uint8_t *state);

urdos_eim_step urdos_psmo_ipae_fallback(urdos_card *card, urdos_eim_run *run, urdos_eim_result *result)
{
    const uint8_t kind = URDOS_EXT_RESULT_EXECUTE_FALLBACK;
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    urdos_profile_about current;
    urdos_profile_about fallback;
    uint16_t current_slot;
    uint16_t fallback_slot;
    uint16_t off;
    uint16_t on;
    flags_of flags;
    urdos_platform_error error;

    memset(result, 0, sizeof(*result));
    if (run->enabled_one || urdos_platform_marked(card->platform, &off, &on) || !urdos_psmo_state(card->platform, state)) {
        return answer(result, kind, URDOS_EIM_EXECUTE_FALLBACK_UNDEFINED_ERROR);
    }
    current_slot = enabled_slot(card, &current);
    if (current_slot == SLOT_NONE) {
        return answer(result, kind, URDOS_EIM_EXECUTE_FALLBACK_COMMAND_ERROR);
    }
    if (!fallback_profile(card, &fallback_slot, &fallback) || !profile_flags(card, current_slot, &flags)) {
        return answer(result, kind, URDOS_EIM_EXECUTE_FALLBACK_UNDEFINED_ERROR);
    }
    if (fallback_slot == SLOT_NONE) {
        return answer(result, kind, URDOS_EIM_EXECUTE_FALLBACK_FALLBACK_NOT_AVAILABLE);
    }
    /* "verify that the Emergency Profile is disabled" (clause 5.9.20). */
    if (flags.ecall) {
        return answer(result, kind, URDOS_EIM_EXECUTE_FALLBACK_ECALL_ACTIVE);
    }
    if (fallback_slot == current_slot) {
        return answer(result, kind, URDOS_EIM_EXECUTE_FALLBACK_PROFILE_NOT_IN_DISABLED_STATE);
    }
    if (cat_busy(card)) {
        return answer(result, kind, URDOS_EIM_EXECUTE_FALLBACK_CAT_BUSY);
    }
    if (!fits(card, fallback_slot)) {
        return answer(result, kind, URDOS_EIM_EXECUTE_FALLBACK_UNDEFINED_ERROR);
    }
    /* "Record information for identification of the currently Enabled Profile", the rollback grant gone (as clause 5.9.20). */
    flag_set(state, URDOS_PSMO_F_FALLBACK, true);
    memcpy(&state[URDOS_PSMO_S_FALLBACK], current.iccid, ICCID_LEN);
    rollback_reset(state);
    error = state_write(card->platform, state);
    if (error == URDOS_PLATFORM_ERR_FULL) {
        return answer(result, kind, URDOS_EIM_EXECUTE_FALLBACK_UNDEFINED_ERROR);
    }
    if (error != URDOS_PLATFORM_OK || resume_for(card, &fallback, current_slot, &current) != URDOS_PLATFORM_OK) {
        return after_write(card, result, kind, URDOS_EIM_EXECUTE_FALLBACK_UNDEFINED_ERROR);
    }
    if (urdos_platform_mark_switch(card->platform, current_slot, fallback_slot, false) != URDOS_PLATFORM_OK) {
        urdos_tx_doom(&card->platform->tx);
        return URDOS_EIM_STEP_FAILED;
    }
    run->enabled_one = true;
    run->changed_state = true;
    return answer(result, kind, URDOS_EIM_EXECUTE_FALLBACK_OK);
}

urdos_eim_step urdos_psmo_ipae_rollback(urdos_card *card, urdos_eim_run *run, urdos_eim_result *result)
{
    const uint8_t kind = URDOS_EXT_RESULT_PROFILE_ROLLBACK;
    urdos_profile_about target;
    urdos_profile_about current;
    uint16_t target_slot;
    uint16_t current_slot;
    uint16_t off;
    uint16_t on;

    memset(result, 0, sizeof(*result));
    /* The grant as the package found it: clause 5.9.1 resets it before the first operation (urdos_eim_run). */
    if (!run->rollback_granted) {
        return answer(result, kind, URDOS_EIM_PROFILE_ROLLBACK_ROLLBACK_NOT_ALLOWED);
    }
    current_slot = enabled_slot(card, &current);
    if (current_slot == SLOT_NONE) {
        return answer(result, kind, URDOS_EIM_PROFILE_ROLLBACK_COMMAND_ERROR);
    }
    if (cat_busy(card)) {
        return answer(result, kind, URDOS_EIM_PROFILE_ROLLBACK_CAT_BUSY);
    }
    /*
     * The profile enabled before the granting package, there and disabled. A grant that recorded none
     * (all zero) has no profile to mark "to be enabled": undefinedError here, where 'BF58' disables the current one alone.
     */
    target_slot = no_iccid(run->rollback_iccid) ? SLOT_NONE : by_iccid(card, run->rollback_iccid, &target);
    if (run->enabled_one || urdos_platform_marked(card->platform, &off, &on) || target_slot == SLOT_NONE || target_slot == current_slot ||
        target.state != (uint8_t)URDOS_PROFILE_DISABLED || !fits(card, target_slot)) {
        return answer(result, kind, URDOS_EIM_PROFILE_ROLLBACK_UNDEFINED_ERROR);
    }
    if (resume_for(card, &target, current_slot, &current) != URDOS_PLATFORM_OK) {
        return after_write(card, result, kind, URDOS_EIM_PROFILE_ROLLBACK_UNDEFINED_ERROR);
    }
    /* The basis of the granting package's result is used up with the grant (clause 5.9.16); its result stays to be sent. */
    if (urdos_platform_mark_switch(card->platform, current_slot, target_slot, false) != URDOS_PLATFORM_OK ||
        !urdos_eim_rollback_basis_drop(card->platform)) {
        urdos_tx_doom(&card->platform->tx);
        return URDOS_EIM_STEP_FAILED;
    }
    run->enabled_one = true;
    run->changed_state = true;
    return answer(result, kind, URDOS_EIM_PROFILE_ROLLBACK_OK);
}

/* ---- the IPA's own functions (ES10b) ---- */

/* Whether a recorded ICCID is the "none" of the state: all zero, which no ICCID of a profile is (its first digits are '89'). */
static bool no_iccid(const uint8_t *iccid)
{
    unsigned i;
    uint8_t any = 0u;

    for (i = 0u; i < ICCID_LEN; i++) {
        any = (uint8_t)(any | iccid[i]);
    }
    return any == 0u;
}

/* The rollback permission and its reference cleared ("Reset any authorisation previously granted ..."). */
static void rollback_reset(uint8_t *state)
{
    flag_set(state, URDOS_PSMO_F_ROLLBACK, false);
    memset(&state[URDOS_PSMO_S_ROLLBACK], 0, ICCID_LEN);
}

/* The session context of clause 5.9.15 and its grant cleared. */
static void context_reset(uint8_t *state)
{
    flag_set(state, URDOS_PSMO_F_CONTEXT, false);
    flag_set(state, URDOS_PSMO_F_GRANT, false);
    memset(&state[URDOS_PSMO_S_GRANT], 0, ICCID_LEN);
}

/*
 * A change that waits: the registry's marks for their REFRESH, or this file's for their deletion. SGP.22 v2.7 clause
 * 5.7.2: "the eUICC MAY reject any other ES10 command with the status word '69 85'", as the ISD-R refuses its four
 * state functions then (core/src/isdr.c): the four functions here that change the enabled profile do the same.
 */
static bool change_waits(const urdos_card *card, const uint8_t *state)
{
    uint16_t off;
    uint16_t on;

    return urdos_platform_marked(card->platform, &off, &on) || state[URDOS_PSMO_S_DELETES] > 0u;
}

/* The state after a function's change, in the same transaction: a write that is not kept takes the change with it. */
static bool state_after(urdos_card *card, const uint8_t *state)
{
    if (state_write(card->platform, state) == URDOS_PLATFORM_OK) {
        return true;
    }
    urdos_tx_doom(&card->platform->tx);
    return false;
}

/*
 * ImmediateEnable (clause 5.9.15): the profile the download just installed enabled, at once or with REFRESH. The context
 * goes with this function whatever it answers: the function before the next one is this one.
 */
urdos_sw urdos_eim_immediate_enable(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    urdos_profile_about target;
    urdos_profile_about current;
    uint16_t target_slot = SLOT_NONE;
    uint16_t current_slot;
    uint8_t code = URDOS_EIM_IMMEDIATE_ENABLE_OK;
    bool refresh = false;
    flags_of flags;

    if (urdos_eim_decode_immediate_enable(card->isdr.request, request_len, &refresh) != URDOS_EIM_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!urdos_psmo_state(card->platform, state)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (change_waits(card, state)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    memset(&target, 0, sizeof(target));
    if (flagged(state, URDOS_PSMO_F_CONTEXT)) {
        target_slot = by_iccid(card, &state[URDOS_PSMO_S_GRANT], &target);
    }
    /* MEP: sent on a port above 0 its change would be port 0's (urdos_psmo_other_port), before anything is written. */
    if (urdos_psmo_other_port(card, SLOT_NONE, true)) {
        code = URDOS_EIM_IMMEDIATE_ENABLE_UNDEFINED_ERROR;
    } else if (target_slot == SLOT_NONE) {
        /* "Verify that, except for Notification retrieval commands, the previous ES10 function was an ES10b.LoadBoundProfilePackage." */
        code = URDOS_EIM_IMMEDIATE_ENABLE_NO_SESSION_CONTEXT;
    } else if (!flagged(state, URDOS_PSMO_F_GRANT) || !profile_flags(card, target_slot, &flags) || flags.ecall) {
        /* Not granted, or "an Emergency Profile with ecallIndication set to TRUE". */
        code = URDOS_EIM_IMMEDIATE_ENABLE_IMMEDIATE_ENABLE_NOT_AVAILABLE;
    } else if (urdos_emergency_active(card)) {
        /*
         * Clause 5.9.22: the Emergency Profile "SHALL remain enabled until the IoT Device disables it again using the
         * ES10b.DisableEmergencyProfile function"; clause 5.9.15 has no code for it, so undefinedError.
         */
        code = URDOS_EIM_IMMEDIATE_ENABLE_UNDEFINED_ERROR;
    } else if (cat_busy(card)) {
        code = URDOS_EIM_IMMEDIATE_ENABLE_CAT_BUSY;
    } else {
        current_slot = enabled_slot(card, &current);
        if (target.state != (uint8_t)URDOS_PROFILE_DISABLED || !fits(card, target_slot) ||
            resume_for(card, &target, current_slot, &current) != URDOS_PLATFORM_OK || !switch_now(card, current_slot, target_slot, refresh)) {
            code = URDOS_EIM_IMMEDIATE_ENABLE_UNDEFINED_ERROR;
        } else {
            rollback_reset(state);
        }
    }
    context_reset(state);
    if (!state_after(card, state)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    urdos_eim_encode_immediate_enable(out, code);
    return URDOS_SW_OK;
}

/*
 * ProfileRollback (clause 5.9.16): the enabled profile disabled and the one enabled before the
 * last package enabled, and that package's result made again with rollbackResult behind its
 * results by urdos_eim_result_issue, from the basis LoadEuiccPackage kept when it granted the
 * rollback. One rollback for one permission: it is spent here. The buffers: the basis in
 * card->isdr.results, the eIM's entry that urdos_eim_result_issue reads in card->isdr.work, the
 * new result in card->isdr.request (its request is read before), the response around it in `out`.
 */
urdos_sw urdos_eim_rollback(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    urdos_profile_about target;
    urdos_profile_about current;
    urdos_eim_basis basis;
    urdos_eim_stored stored;
    urdos_der_out w;
    const uint8_t *made;
    uint16_t target_slot;
    uint16_t current_slot;
    size_t len = 0u;
    bool removed = false;
    bool refresh = false;
    bool none;

    if (urdos_eim_decode_rollback(card->isdr.request, request_len, &refresh) != URDOS_EIM_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!urdos_psmo_state(card->platform, state)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (change_waits(card, state)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* MEP: sent on a port above 0 its change would be port 0's (urdos_psmo_other_port), before anything is written. */
    if (urdos_psmo_other_port(card, SLOT_NONE, true)) {
        urdos_eim_encode_rollback(out, URDOS_EIM_PROFILE_ROLLBACK_UNDEFINED_ERROR, NULL, 0u);
        return URDOS_SW_OK;
    }
    if (!flagged(state, URDOS_PSMO_F_ROLLBACK)) {
        urdos_eim_encode_rollback(out, URDOS_EIM_PROFILE_ROLLBACK_ROLLBACK_NOT_ALLOWED, NULL, 0u);
        return URDOS_SW_OK;
    }
    current_slot = enabled_slot(card, &current);
    if (current_slot == SLOT_NONE) {
        urdos_eim_encode_rollback(out, URDOS_EIM_PROFILE_ROLLBACK_COMMAND_ERROR, NULL, 0u);
        return URDOS_SW_OK;
    }
    if (cat_busy(card)) {
        urdos_eim_encode_rollback(out, URDOS_EIM_PROFILE_ROLLBACK_CAT_BUSY, NULL, 0u);
        return URDOS_SW_OK;
    }
    /*
     * The profile enabled before the package, still there and disabled; the basis of the package's
     * result, and its eIM still configured, so that the new result can be made: each before
     * anything is written. "Enable the target Profile (if any)" (page 138): a grant that recorded
     * no profile (all zero, clause 3.4.1 step 3's "a reference to the Profile (if any) which is to
     * be disabled") disables the current one and enables none; a profile that was recorded and is
     * gone, or is not disabled, is still undefinedError (the text has no case for it).
     */
    none = no_iccid(&state[URDOS_PSMO_S_ROLLBACK]);
    memset(&target, 0, sizeof(target));
    target_slot = none ? SLOT_NONE : by_iccid(card, &state[URDOS_PSMO_S_ROLLBACK], &target);
    /* With no profile to enable, the current one is disabled as a disable leaves it (SGP.22 v2.7 clause 5.7.17): no profile marked to resume. */
    if ((!none && (target_slot == SLOT_NONE || target_slot == current_slot || target.state != (uint8_t)URDOS_PROFILE_DISABLED)) ||
        !fits(card, target_slot) || !urdos_eim_rollback_basis(card, &basis) || basis.answer.count >= URDOS_EIM_PACKAGE_OPERATIONS_MAX + 1u ||
        !urdos_eim_config_read(card->platform, basis.eim_index, &stored, card->isdr.work, sizeof(card->isdr.work)) ||
        (none ? urdos_platform_profile_resume(card->platform, SLOT_NONE) : resume_for(card, &target, current_slot, &current)) != URDOS_PLATFORM_OK ||
        !switch_now(card, current_slot, target_slot, refresh)) {
        if (doomed(card)) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        urdos_eim_encode_rollback(out, URDOS_EIM_PROFILE_ROLLBACK_UNDEFINED_ERROR, NULL, 0u);
        return URDOS_SW_OK;
    }
    /*
     * The change is written: from here a refusal takes the command back whole ('64 00'), the change with it. "Generate a
     * new eUICC Package Result including an additional ProfileRollbackResult ... and remove the previous eUICC Package
     * Result (which is now obsolete)": the previous one may be gone already (the IPA removed it), which is no error.
     */
    memset(&basis.results[basis.answer.count], 0, sizeof(basis.results[0]));
    basis.results[basis.answer.count].kind = URDOS_EIM_RESULT_ROLLBACK;
    basis.results[basis.answer.count].code = URDOS_EIM_ROLLBACK_OK;
    basis.answer.count++;
    rollback_reset(state);
    urdos_der_out_begin(&w, card->isdr.request, sizeof(card->isdr.request));
    if (urdos_eim_result_issue(card, basis.eim_index, &basis.answer, &w) != URDOS_SW_OK || (made = urdos_der_out_data(&w, &len)) == NULL ||
        urdos_notify_remove(card->platform, basis.previous_seq, &removed) != URDOS_NOTIFY_OK ||
        !urdos_eim_rollback_basis_drop(card->platform) || !state_after(card, state)) {
        urdos_tx_doom(&card->platform->tx);
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    urdos_eim_encode_rollback(out, URDOS_EIM_PROFILE_ROLLBACK_OK, made, len);
    return URDOS_SW_OK;
}

/* ConfigureImmediateProfileEnabling (clause 5.9.17; the procedure of clause 3.4.5). */
urdos_sw urdos_eim_configure_immediate(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    static const uint8_t codes[] = { URDOS_EIM_IMMEDIATE_ENABLING_OK, URDOS_EIM_IMMEDIATE_ENABLING_INSUFFICIENT_MEMORY,
                                     URDOS_EIM_IMMEDIATE_ENABLING_UNDEFINED_ERROR };
    urdos_eim_immediate immediate;
    configured c;

    if (urdos_eim_decode_configure_immediate(card->isdr.request, request_len, &immediate) != URDOS_EIM_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* "If any eIM Configuration Data is already present in the eUICC, the eUICC SHALL return an error code associatedEimAlreadyExists." */
    if (urdos_eim_config_any(card->platform)) {
        urdos_eim_encode_configure_immediate(out, URDOS_EIM_IMMEDIATE_ENABLING_ASSOCIATED_EIM_ALREADY_EXISTS);
        return URDOS_SW_OK;
    }
    c = configure(card, &immediate);
    if (c == CONFIGURED_FAILED) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    urdos_eim_encode_configure_immediate(out, codes[c]);
    return URDOS_SW_OK;
}

/* ExecuteFallbackMechanism (clause 5.9.20): the Fallback Profile enabled in place of the enabled profile, which is recorded. */
urdos_sw urdos_eim_execute_fallback(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    urdos_profile_about current;
    urdos_profile_about fallback;
    uint16_t current_slot;
    uint16_t fallback_slot;
    uint8_t code = URDOS_EIM_EXECUTE_FALLBACK_OK;
    bool refresh = false;
    flags_of flags;

    if (urdos_eim_decode_execute_fallback(card->isdr.request, request_len, &refresh) != URDOS_EIM_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!urdos_psmo_state(card->platform, state)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (change_waits(card, state)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    current_slot = enabled_slot(card, &current);
    /* MEP: sent on a port above 0 its change would be port 0's (urdos_psmo_other_port), before anything is written. */
    if (urdos_psmo_other_port(card, SLOT_NONE, true)) {
        code = URDOS_EIM_EXECUTE_FALLBACK_UNDEFINED_ERROR;
    } else if (current_slot == SLOT_NONE) {
        code = URDOS_EIM_EXECUTE_FALLBACK_COMMAND_ERROR;
    } else if (!fallback_profile(card, &fallback_slot, &fallback) || !profile_flags(card, current_slot, &flags)) {
        code = URDOS_EIM_EXECUTE_FALLBACK_UNDEFINED_ERROR;
    } else if (fallback_slot == SLOT_NONE) {
        code = URDOS_EIM_EXECUTE_FALLBACK_FALLBACK_NOT_AVAILABLE;
    } else if (flags.ecall) {
        /* "verify that the Emergency Profile is disabled": the enabled profile is one with ecallIndication set. */
        code = URDOS_EIM_EXECUTE_FALLBACK_ECALL_ACTIVE;
    } else if (fallback_slot == current_slot) {
        code = URDOS_EIM_EXECUTE_FALLBACK_PROFILE_NOT_IN_DISABLED_STATE;
    } else if (cat_busy(card)) {
        code = URDOS_EIM_EXECUTE_FALLBACK_CAT_BUSY;
    } else if (!fits(card, fallback_slot) || resume_for(card, &fallback, current_slot, &current) != URDOS_PLATFORM_OK ||
               !switch_now(card, current_slot, fallback_slot, refresh)) {
        if (doomed(card)) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        code = URDOS_EIM_EXECUTE_FALLBACK_UNDEFINED_ERROR;
    } else {
        /* "Record information for identification of the currently Enabled Profile" (at the marking too). */
        flag_set(state, URDOS_PSMO_F_FALLBACK, true);
        memcpy(&state[URDOS_PSMO_S_FALLBACK], current.iccid, ICCID_LEN);
        rollback_reset(state);
        if (!state_after(card, state)) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
    }
    urdos_eim_encode_execute_fallback(out, code);
    return URDOS_SW_OK;
}

/* ReturnFromFallback (clause 5.9.21): the recorded profile enabled again in place of the Fallback Profile. */
urdos_sw urdos_eim_return_from_fallback(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    urdos_profile_about current;
    urdos_profile_about fallback;
    urdos_profile_about previous;
    uint16_t current_slot;
    uint16_t fallback_slot = SLOT_NONE;
    uint16_t previous_slot = SLOT_NONE;
    uint8_t code = URDOS_EIM_RETURN_FROM_FALLBACK_OK;
    bool refresh = false;

    if (urdos_eim_decode_return_from_fallback(card->isdr.request, request_len, &refresh) != URDOS_EIM_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!urdos_psmo_state(card->platform, state)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (change_waits(card, state)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    current_slot = enabled_slot(card, &current);
    /* MEP: sent on a port above 0 its change would be port 0's (urdos_psmo_other_port), before anything is written. */
    if (urdos_psmo_other_port(card, SLOT_NONE, true)) {
        code = URDOS_EIM_RETURN_FROM_FALLBACK_UNDEFINED_ERROR;
    } else if (!fallback_profile(card, &fallback_slot, &fallback)) {
        code = URDOS_EIM_RETURN_FROM_FALLBACK_UNDEFINED_ERROR;
    } else if (current_slot == SLOT_NONE || current_slot != fallback_slot || !flagged(state, URDOS_PSMO_F_FALLBACK) ||
               (previous_slot = by_iccid(card, &state[URDOS_PSMO_S_FALLBACK], &previous)) == SLOT_NONE) {
        /* Not on the Fallback Profile, nothing recorded, or the recorded profile is not installed: fallbackNotAvailable each. */
        code = URDOS_EIM_RETURN_FROM_FALLBACK_FALLBACK_NOT_AVAILABLE;
    } else if (cat_busy(card)) {
        code = URDOS_EIM_RETURN_FROM_FALLBACK_CAT_BUSY;
    } else if (previous.state != (uint8_t)URDOS_PROFILE_DISABLED || !fits(card, previous_slot) ||
               resume_for(card, &previous, current_slot, &current) != URDOS_PLATFORM_OK || !switch_now(card, current_slot, previous_slot, refresh)) {
        if (doomed(card)) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        code = URDOS_EIM_RETURN_FROM_FALLBACK_UNDEFINED_ERROR;
    } else {
        /* The record has served; the rollback permission goes as the clause has it. */
        flag_set(state, URDOS_PSMO_F_FALLBACK, false);
        memset(&state[URDOS_PSMO_S_FALLBACK], 0, ICCID_LEN);
        rollback_reset(state);
        if (!state_after(card, state)) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
    }
    urdos_eim_encode_return_from_fallback(out, code);
    return URDOS_SW_OK;
}

/* ---- the calls of the other pieces ---- */

bool urdos_psmo_rollback_reset(urdos_card *card)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];

    if (!urdos_psmo_state(card->platform, state)) {
        return false;
    }
    rollback_reset(state);
    return state_after(card, state);
}

bool urdos_psmo_installed(urdos_card *card, uint16_t slot)
{
    const urdos_rsp_session *s = &card->isdr.session;
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    uint8_t address[255];
    size_t address_len = 0u;
    urdos_profile_about about;
    urdos_platform_error error;
    bool granted;

    if (!urdos_psmo_state(card->platform, state) || !urdos_platform_profile_about(card->platform, slot, &about) || !about.described) {
        return false;
    }
    /*
     * Clause 2.9.2: "verify that the OID and FQDN of the SM-DP+ ... match to the default SM-DP+ data (OID and FQDN)": both
     * stored, both equal; and clause 5.9.6 (page 132): "in case the MatchingID is missing in CtxParams1", so a download that
     * named a MatchingID (an Activation Code, an SM-DS event) is not granted, from the default SM-DP+ or not.
     */
    granted = !card->matching_id && flagged(state, URDOS_PSMO_F_IMMEDIATE) && state[URDOS_PSMO_S_OID_LEN] > 0u && s->dp_auth.oid_len == state[URDOS_PSMO_S_OID_LEN] &&
              memcmp(s->dp_auth.oid, &state[URDOS_PSMO_S_OID], state[URDOS_PSMO_S_OID_LEN]) == 0 &&
              urdos_platform_get(card->platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, address, sizeof(address), &address_len) && address_len > 0u &&
              address_len == s->address_len && memcmp(address, s->address, address_len) == 0;
    flag_set(state, URDOS_PSMO_F_CONTEXT, true);
    flag_set(state, URDOS_PSMO_F_GRANT, granted);
    memcpy(&state[URDOS_PSMO_S_GRANT], about.iccid, ICCID_LEN);
    error = state_write(card->platform, state);
    if (error == URDOS_PLATFORM_ERR_FULL) {
        /* No room for the state: no context, so ImmediateEnable answers noSessionContext; the download is not refused for it. */
        return true;
    }
    if (error != URDOS_PLATFORM_OK) {
        urdos_tx_doom(&card->platform->tx);
        return false;
    }
    return true;
}

bool urdos_psmo_es10_called(urdos_card *card, uint32_t tag_number)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];

    /* RetrieveNotificationsList, ListNotification, and ImmediateEnable, which ends the context itself. */
    if (tag_number == 0x2Bu || tag_number == 0x28u || tag_number == 0x5Au || card->platform == NULL) {
        return true;
    }
    /*
     * A state that does not read holds no context to end, and an ES10 function is not refused for it: every one would
     * be '6F 00' then, eUICCMemoryReset among them (each function of this file answers such a state its own way).
     */
    if (!urdos_psmo_state(card->platform, state)) {
        return true;
    }
    if (!flagged(state, URDOS_PSMO_F_CONTEXT) && !flagged(state, URDOS_PSMO_F_GRANT)) {
        return true;
    }
    context_reset(state);
    return state_after(card, state);
}

/*
 * The state for a reset of eUICCMemoryReset: as stored, or, for an item this code did
 * not write, the state of a card that never wrote it, which the reset writes over the
 * item: a reset is how such a card is recovered, so it is not refused for it.
 */
static bool state_for_reset(const urdos_platform *platform, uint8_t state[URDOS_PSMO_STATE_OCTETS])
{
    if (urdos_psmo_state(platform, state)) {
        return true;
    }
    memset(state, 0, URDOS_PSMO_STATE_OCTETS);
    state[URDOS_PSMO_S_VERSION] = URDOS_PSMO_STATE_VERSION;
    return false;
}

static bool reset_written(urdos_platform *platform, const uint8_t state[URDOS_PSMO_STATE_OCTETS], bool readable)
{
    return (readable ? state_write(platform, state) : urdos_platform_put(platform, URDOS_PLATFORM_DEVICE_STATE, state, URDOS_PSMO_STATE_OCTETS)) ==
           URDOS_PLATFORM_OK;
}

bool urdos_psmo_reset_immediate(urdos_platform *platform)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    bool readable = state_for_reset(platform, state);

    /* "deactivating immediate Profile enabling and removing any immediate enabling data for use with immediate Profile enabling". */
    flag_set(state, URDOS_PSMO_F_IMMEDIATE, false);
    state[URDOS_PSMO_S_OID_LEN] = 0u;
    memset(&state[URDOS_PSMO_S_OID], 0, URDOS_PSMO_OID_MAX);
    context_reset(state);
    return reset_written(platform, state, readable);
}

bool urdos_psmo_reset_mechanisms(urdos_platform *platform)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    bool readable = state_for_reset(platform, state);

    /*
     * eUICCMemoryReset deleting profiles (clause 5.9.5, page 130): "Reset any authorisation previously granted to use the
     * Profile Rollback Mechanism (and any related data)" and "If there is any information recorded of the previously
     * enabled Profile that was enabled prior to enabling the Fallback Profile, the eUICC SHALL remove this recorded
     * information".
     */
    rollback_reset(state);
    flag_set(state, URDOS_PSMO_F_FALLBACK, false);
    memset(&state[URDOS_PSMO_S_FALLBACK], 0, ICCID_LEN);
    /* The record of the Emergency Mechanism names a profile the reset may have deleted; a reset is refused while it is enabled (clause 5.9.5). */
    flag_set(state, URDOS_PSMO_F_EMERGENCY, false);
    memset(&state[URDOS_PSMO_S_EMERGENCY], 0, ICCID_LEN);
    return reset_written(platform, state, readable);
}

bool urdos_psmo_immediate_configured(const urdos_platform *platform)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];

    /* A state that does not read counts as configured: the address is then refused rather than set beside an unknown state. */
    return !urdos_psmo_state(platform, state) || flagged(state, URDOS_PSMO_F_IMMEDIATE);
}

/*
 * The work of urdos_psmo_carry_out inside its transaction: the marked profiles that are disabled deleted, the marks of
 * profiles still enabled or gone removed. A disabled profile whose slot the card still has open keeps its mark for the
 * next start: after a REFRESH in "UICC Reset" mode the card stays on the old file system until the terminal resets it
 * (urdos_isdr_refresh_ended), and the platform drops no slot that is open (urdos_platform_profile_drop).
 */
static bool carry_out_work(urdos_card *card, uint8_t *state)
{
    uint8_t kept[ICCID_LEN * URDOS_PSMO_DELETES_MAX];
    unsigned count = 0u;
    unsigned i;

    for (i = 0u; i < state[URDOS_PSMO_S_DELETES]; i++) {
        const uint8_t *iccid = &state[URDOS_PSMO_S_DELETE + ICCID_LEN * i];
        urdos_profile_about about;
        uint16_t slot = by_iccid(card, iccid, &about);
        unsigned made = 0u;

        if (slot == SLOT_NONE || about.state != (uint8_t)URDOS_PROFILE_DISABLED) {
            continue;
        }
        if (card->profile != NULL && card->profile->open && card->profile->slot == slot) {
            memcpy(&kept[ICCID_LEN * count], iccid, ICCID_LEN);
            count++;
            continue;
        }
        /* DeleteProfile's order (core/src/isdr.c): the notifications first, their configuration is in the metadata the drop removes. */
        if (urdos_notify_generate(card->platform, slot, URDOS_ES10_EVENT_DELETE, card->isdr.request, sizeof(card->isdr.request), urdos_isdr_blind, card,
                                  &made) != URDOS_NOTIFY_OK ||
            urdos_platform_profile_drop(card->platform, slot) != URDOS_PLATFORM_OK) {
            return false;
        }
    }
    memset(&state[URDOS_PSMO_S_DELETE], 0, ICCID_LEN * URDOS_PSMO_DELETES_MAX);
    memcpy(&state[URDOS_PSMO_S_DELETE], kept, ICCID_LEN * count);
    state[URDOS_PSMO_S_DELETES] = (uint8_t)count;
    return state_write(card->platform, state) == URDOS_PLATFORM_OK;
}

bool urdos_psmo_carry_out(urdos_card *card)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    uint16_t off;
    uint16_t on;
    bool seeded;

    if (card->platform == NULL || !urdos_psmo_state(card->platform, state)) {
        return false;
    }
    if (state[URDOS_PSMO_S_DELETES] == 0u) {
        return true;
    }
    /* Step 8b follows the REFRESH: while the registry's marks wait, so does the deletion. */
    if (urdos_platform_marked(card->platform, &off, &on)) {
        return false;
    }
    if (!urdos_card_own_begin(card, &seeded)) {
        return false;
    }
    if (urdos_card_own_commit(card, seeded, carry_out_work(card, state))) {
        return state[URDOS_PSMO_S_DELETES] == 0u;
    }
    /*
     * Work that fails for another reason than a cut is given up in a transaction after it, as card.c's start does with a
     * change it cannot make, so that no start fails on it for ever; after a power cut the storage takes no write until the
     * next start, which tries the work again whole.
     */
    if (urdos_psmo_state(card->platform, state) && urdos_card_own_begin(card, &seeded)) {
        state[URDOS_PSMO_S_DELETES] = 0u;
        memset(&state[URDOS_PSMO_S_DELETE], 0, ICCID_LEN * URDOS_PSMO_DELETES_MAX);
        (void)urdos_card_own_commit(card, seeded, state_write(card->platform, state) == URDOS_PLATFORM_OK);
    }
    return false;
}

void urdos_psmo_start(urdos_card *card)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    bool seeded;

    card->matching_id = false;
    if (card->platform == NULL || !urdos_psmo_state(card->platform, state)) {
        return;
    }
    if ((flagged(state, URDOS_PSMO_F_CONTEXT) || flagged(state, URDOS_PSMO_F_GRANT)) && urdos_card_own_begin(card, &seeded)) {
        context_reset(state);
        (void)urdos_card_own_commit(card, seeded, state_write(card->platform, state) == URDOS_PLATFORM_OK);
    }
    (void)urdos_psmo_carry_out(card);
}

void urdos_psmo_matching_id(urdos_card *card, bool present)
{
    card->matching_id = present;
}

/* ---- for core/src/emergency.c ---- */

uint16_t urdos_psmo_by_iccid(const urdos_card *card, const uint8_t iccid[URDOS_PROFILE_ICCID_LEN], urdos_profile_about *about)
{
    return by_iccid(card, iccid, about);
}

uint16_t urdos_psmo_enabled(const urdos_card *card, urdos_profile_about *about)
{
    return enabled_slot(card, about);
}

bool urdos_psmo_fits(const urdos_card *card, uint16_t slot)
{
    return fits(card, slot);
}

bool urdos_psmo_ecall(const urdos_card *card, uint16_t slot, bool *ecall)
{
    flags_of flags;
    bool read = profile_flags(card, slot, &flags);

    *ecall = read && flags.ecall;
    return read;
}

bool urdos_psmo_cat_busy(const urdos_card *card)
{
    return cat_busy(card);
}

bool urdos_psmo_change_waits(const urdos_card *card, const uint8_t *state)
{
    return change_waits(card, state);
}

bool urdos_psmo_switch(urdos_card *card, uint16_t off, uint16_t on, bool refresh, bool notify)
{
    return switch_made(card, off, on, refresh, notify);
}

bool urdos_psmo_state_after(urdos_card *card, const uint8_t *state)
{
    return state_after(card, state);
}

void urdos_psmo_rollback_cleared(uint8_t *state)
{
    rollback_reset(state);
}
