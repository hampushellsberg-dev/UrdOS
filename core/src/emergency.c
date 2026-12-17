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
 * UrdOS: the Emergency Mechanism (GSMA SGP.32 v1.3 clauses 4.4, 5.5, 5.9.22, 5.9.23; SGP.31 v1.3 EUICCF18 to EUICCF21;
 * coverage rows C22 and A68). urdos/emergency.h says what each call is.
 *
 *   urdos_eim_enable_emergency    'BF5B', clause 5.9.22 (pages 146 to 148)
 *   urdos_eim_disable_emergency   'BF5C', clause 5.9.23 (pages 148 to 150)
 *
 * The two functions change the enabled profile as the IPA's other functions of core/src/psmo.c do: at once, the card
 * carrying the change out once the command's transaction holds (channels closed, the PIN status reset, the MF selected,
 * card.c urdos_card_after_switch), or marked with REFRESH, carried out on the TERMINAL RESPONSE or at the next reset
 * (core/src/isdr.c urdos_isdr_refresh_ended, card.c). Everything they check is checked before the first write, and the
 * switch and the record of the profile to return to are written in the command's one transaction: "in case of any error
 * during the function execution, the command SHALL stop and SHALL leave the involved Profiles in their original states".
 *
 * Which profile is the Emergency Profile is its metadata's ecallIndication (urdos/metadata.h), which no function of the card
 * changes after StoreMetadata ("Currently it is not possible to update the eCallIndication data element using ES6",
 * SGP.32 v1.3 clause 5.4.2, core/src/sd_metadata.c), and which urdos_emergency_may_store keeps to one profile.
 */
#include <string.h>

#include "internal.h"
#include "psmo.h"
#include "urdos/emergency.h"
#include "urdos/platform.h"
#include "urdos/tx.h"

#define SLOT_NONE URDOS_SLOT_NONE
#define ICCID_LEN URDOS_PROFILE_ICCID_LEN

/* ---- the codec ---- */

static const uint8_t ENABLE_CODES[] = {
#define URDOS_EMERGENCY_ROW(name, value) (value),
    URDOS_EMERGENCY_ENABLE_RESULTS(URDOS_EMERGENCY_ROW)
#undef URDOS_EMERGENCY_ROW
};
static const uint8_t DISABLE_CODES[] = {
#define URDOS_EMERGENCY_ROW(name, value) (value),
    URDOS_EMERGENCY_DISABLE_RESULTS(URDOS_EMERGENCY_ROW)
#undef URDOS_EMERGENCY_ROW
};

bool urdos_emergency_code_known(uint8_t tag_number, uint8_t code)
{
    const uint8_t *codes = (tag_number == URDOS_EMERGENCY_ENABLE_TAG) ? ENABLE_CODES : DISABLE_CODES;
    size_t count = (tag_number == URDOS_EMERGENCY_ENABLE_TAG) ? sizeof(ENABLE_CODES) : sizeof(DISABLE_CODES);
    size_t i;

    if (tag_number != URDOS_EMERGENCY_ENABLE_TAG && tag_number != URDOS_EMERGENCY_DISABLE_TAG) {
        return false;
    }
    for (i = 0u; i < count; i++) {
        if (codes[i] == code) {
            return true;
        }
    }
    return false;
}

bool urdos_emergency_decode(const uint8_t *request, size_t len, uint8_t tag_number, bool *refresh)
{
    static const urdos_der_tag members[] = { URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u) };
    urdos_der_item top;
    urdos_der_item flag;
    urdos_der_walk walk;

    *refresh = false;
    if ((tag_number != URDOS_EMERGENCY_ENABLE_TAG && tag_number != URDOS_EMERGENCY_DISABLE_TAG) || request == NULL ||
        urdos_der_in_whole(request, len, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, tag_number), &top) != URDOS_DER_FITS) {
        return false;
    }
    urdos_der_walk_begin(&walk, top.value, top.length);
    if (!urdos_der_walk_take(&walk, members[0], &flag) || !urdos_der_in_boolean(flag.value, flag.length, refresh) ||
        urdos_der_walk_end(&walk, members, 1u, URDOS_DER_AGAIN_BY_TAG, NULL) != URDOS_DER_FITS) {
        *refresh = false;
        return false;
    }
    return true;
}

void urdos_emergency_encode(urdos_der_out *out, uint8_t tag_number, uint8_t code)
{
    size_t mark;

    if (!urdos_emergency_code_known(tag_number, code)) {
        urdos_der_out_refuse(out);
        return;
    }
    mark = urdos_der_out_mark(out);
    urdos_der_out_unsigned(out, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u), code);
    urdos_der_out_head(out, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, tag_number), mark);
}

/* ---- the profiles ---- */

bool urdos_emergency_supported(const urdos_card *card)
{
    /* Built for every card that has an ISD-R: a card that is a file system alone has no eUICC. */
    return card != NULL && card->platform != NULL;
}

bool urdos_emergency_is(const urdos_card *card, uint16_t slot)
{
    urdos_profile_about about;
    bool ecall = false;

    return card->platform != NULL && slot != SLOT_NONE && urdos_platform_profile_about(card->platform, slot, &about) &&
           (about.state == (uint8_t)URDOS_PROFILE_ENABLED || about.state == (uint8_t)URDOS_PROFILE_DISABLED) && urdos_psmo_ecall(card, slot, &ecall) &&
           ecall;
}

/*
 * The Emergency Profile (installed, enabled or disabled), or SLOT_NONE. False: a profile's metadata does not read, so
 * whether one of them is the Emergency Profile is not known (the functions answer undefinedError then).
 */
static bool emergency_profile(const urdos_card *card, uint16_t *found, urdos_profile_about *about)
{
    uint16_t slot;

    *found = SLOT_NONE;
    for (slot = 0u; slot < card->platform->shape.slots; slot++) {
        bool ecall = false;

        if (!urdos_platform_profile_about(card->platform, slot, about) ||
            (about->state != (uint8_t)URDOS_PROFILE_ENABLED && about->state != (uint8_t)URDOS_PROFILE_DISABLED)) {
            continue;
        }
        if (!urdos_psmo_ecall(card, slot, &ecall)) {
            return false;
        }
        if (ecall) {
            *found = slot;
            return true;
        }
    }
    memset(about, 0, sizeof(*about));
    return true;
}

bool urdos_emergency_active(const urdos_card *card)
{
    urdos_profile_about about;

    return card != NULL && card->platform != NULL && urdos_emergency_is(card, urdos_psmo_enabled(card, &about));
}

bool urdos_emergency_may_store(const urdos_card *card, uint16_t slot)
{
    uint16_t other;

    if (!urdos_emergency_supported(card)) {
        return false;
    }
    /* "the eUICC does not contain an Emergency Profile": any other installed profile with ecallIndication TRUE, or one whose metadata does not read. */
    for (other = 0u; other < card->platform->shape.slots; other++) {
        urdos_profile_about about;
        bool ecall = false;

        if (other == slot || !urdos_platform_profile_about(card->platform, other, &about) ||
            (about.state != (uint8_t)URDOS_PROFILE_ENABLED && about.state != (uint8_t)URDOS_PROFILE_DISABLED)) {
            continue;
        }
        if (!urdos_psmo_ecall(card, other, &ecall) || ecall) {
            return false;
        }
    }
    return true;
}

bool urdos_emergency_quiet(const urdos_card *card, uint16_t off, uint16_t on)
{
    return urdos_emergency_is(card, off) || urdos_emergency_is(card, on);
}

/* ---- the two functions ---- */

static urdos_sw answered(urdos_der_out *out, uint8_t tag_number, uint8_t code)
{
    urdos_emergency_encode(out, tag_number, code);
    return out->ok ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

/*
 * The common start of both: the request, the state, a change that waits. An answer other than URDOS_SW_OK means the
 * function answers that status word with no data (an undecodable request, a state that does not read, '69 85').
 */
static urdos_sw begin(urdos_card *card, size_t request_len, uint8_t tag_number, bool *refresh, uint8_t state[URDOS_PSMO_STATE_OCTETS])
{
    if (!urdos_emergency_decode(card->isdr.request, request_len, tag_number, refresh)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (card->platform == NULL || !urdos_psmo_state(card->platform, state)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* SGP.22 v2.7 clause 5.7.2, as the IPA's other functions that change the enabled profile. */
    if (urdos_psmo_change_waits(card, state)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    return URDOS_SW_OK;
}

urdos_sw urdos_eim_enable_emergency(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    const uint8_t tag = URDOS_EMERGENCY_ENABLE_TAG;
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    urdos_profile_about emergency;
    urdos_profile_about current;
    uint16_t emergency_slot = SLOT_NONE;
    uint16_t current_slot;
    bool refresh = false;
    urdos_sw sw = begin(card, request_len, tag, &refresh, state);

    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* MEP: sent on a port above 0 its change would be port 0's (core/src/psmo.c urdos_psmo_other_port). */
    if (urdos_psmo_other_port(card, SLOT_NONE, true)) {
        return answered(out, tag, URDOS_EMERGENCY_ENABLE_UNDEFINED_ERROR);
    }
    /* "check if the Emergency feature is supported", then "verify that the Emergency Profile ... is available". */
    if (!urdos_emergency_supported(card)) {
        return answered(out, tag, URDOS_EMERGENCY_ENABLE_ECALL_NOT_AVAILABLE);
    }
    if (!emergency_profile(card, &emergency_slot, &emergency)) {
        return answered(out, tag, URDOS_EMERGENCY_ENABLE_UNDEFINED_ERROR);
    }
    if (emergency_slot == SLOT_NONE) {
        return answered(out, tag, URDOS_EMERGENCY_ENABLE_ECALL_NOT_AVAILABLE);
    }
    /* "verify that the selected Emergency Profile is disabled". */
    if (emergency.state != (uint8_t)URDOS_PROFILE_DISABLED) {
        return answered(out, tag, URDOS_EMERGENCY_ENABLE_PROFILE_NOT_IN_DISABLED_STATE);
    }
    /* A proactive session the device did not end: "MAY terminate ... with error 'catBusy'", with or without the refresh flag. */
    if (urdos_psmo_cat_busy(card)) {
        return answered(out, tag, URDOS_EMERGENCY_ENABLE_CAT_BUSY);
    }
    if (!urdos_psmo_fits(card, emergency_slot)) {
        return answered(out, tag, URDOS_EMERGENCY_ENABLE_UNDEFINED_ERROR);
    }
    /*
     * The record of the profile to return to (clause 5.9.23, "the Profile that was previously enabled prior to enabling the
     * Emergency Profile"), zero for none; "Reset any authorisation previously granted to use the Profile Rollback
     * Mechanism (and any related data)". The clause names no Profile Policy Rule and no Test Profile rule: neither is asked.
     * The switch makes no notification: "Upon enabling the Emergency Profile, the eUICC SHALL NOT generate any
     * Notifications" (the ISD-R's carrying out of a mark asks urdos_emergency_quiet for the same).
     */
    current_slot = urdos_psmo_enabled(card, &current);
    state[URDOS_PSMO_S_FLAGS] = (uint8_t)(state[URDOS_PSMO_S_FLAGS] | URDOS_PSMO_F_EMERGENCY);
    memset(&state[URDOS_PSMO_S_EMERGENCY], 0, ICCID_LEN);
    if (current_slot != SLOT_NONE && current.described) {
        memcpy(&state[URDOS_PSMO_S_EMERGENCY], current.iccid, ICCID_LEN);
    }
    urdos_psmo_rollback_cleared(state);
    if (!urdos_psmo_switch(card, current_slot, emergency_slot, refresh, false)) {
        urdos_tx_doom(&card->platform->tx);
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (!urdos_psmo_state_after(card, state)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    return answered(out, tag, URDOS_EMERGENCY_ENABLE_OK);
}

urdos_sw urdos_eim_disable_emergency(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    const uint8_t tag = URDOS_EMERGENCY_DISABLE_TAG;
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    urdos_profile_about emergency;
    urdos_profile_about previous;
    uint16_t emergency_slot = SLOT_NONE;
    uint16_t previous_slot = SLOT_NONE;
    bool refresh = false;
    urdos_sw sw = begin(card, request_len, tag, &refresh, state);

    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* MEP: sent on a port above 0 its change would be port 0's (core/src/psmo.c urdos_psmo_other_port). */
    if (urdos_psmo_other_port(card, SLOT_NONE, true)) {
        return answered(out, tag, URDOS_EMERGENCY_DISABLE_UNDEFINED_ERROR);
    }
    if (!urdos_emergency_supported(card)) {
        return answered(out, tag, URDOS_EMERGENCY_DISABLE_ECALL_NOT_AVAILABLE);
    }
    if (!emergency_profile(card, &emergency_slot, &emergency)) {
        return answered(out, tag, URDOS_EMERGENCY_DISABLE_UNDEFINED_ERROR);
    }
    if (emergency_slot == SLOT_NONE) {
        return answered(out, tag, URDOS_EMERGENCY_DISABLE_ECALL_NOT_AVAILABLE);
    }
    /* "verify that the selected Emergency Profile is enabled". */
    if (emergency.state != (uint8_t)URDOS_PROFILE_ENABLED) {
        return answered(out, tag, URDOS_EMERGENCY_DISABLE_PROFILE_NOT_IN_ENABLED_STATE);
    }
    if (urdos_psmo_cat_busy(card)) {
        return answered(out, tag, URDOS_EMERGENCY_DISABLE_CAT_BUSY);
    }
    /*
     * "Enable the previously Enabled Profile" (SGP.31 v1.3 EUICCF21): the one recorded at the enabling. None was recorded
     * (the Emergency Profile enabled by other means, or none enabled before it), or the recorded one is no longer installed
     * (deleted meanwhile over ES10c): the Emergency Profile is disabled and no profile is enabled, so that the device can
     * always leave it. A recorded profile that is there and does not fit the card is undefinedError.
     */
    if ((state[URDOS_PSMO_S_FLAGS] & URDOS_PSMO_F_EMERGENCY) != 0u) {
        uint8_t none[ICCID_LEN];

        memset(none, 0, sizeof(none));
        if (memcmp(&state[URDOS_PSMO_S_EMERGENCY], none, ICCID_LEN) != 0) {
            previous_slot = urdos_psmo_by_iccid(card, &state[URDOS_PSMO_S_EMERGENCY], &previous);
        }
    }
    if (previous_slot == emergency_slot || (previous_slot != SLOT_NONE && previous.state != (uint8_t)URDOS_PROFILE_DISABLED)) {
        previous_slot = SLOT_NONE;
    }
    if (!urdos_psmo_fits(card, previous_slot)) {
        return answered(out, tag, URDOS_EMERGENCY_DISABLE_UNDEFINED_ERROR);
    }
    /*
     * The record stays until the next enabling writes over it: with the refresh flag the change waits for the TERMINAL
     * RESPONSE, and one that reports a problem leaves the Emergency Profile enabled, to be disabled again with its record.
     * Notifications: "MAY", and the card makes none, as it made none when the Emergency Profile came.
     */
    urdos_psmo_rollback_cleared(state);
    if (!urdos_psmo_switch(card, emergency_slot, previous_slot, refresh, false)) {
        urdos_tx_doom(&card->platform->tx);
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (!urdos_psmo_state_after(card, state)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    return answered(out, tag, URDOS_EMERGENCY_DISABLE_OK);
}
