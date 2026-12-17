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
 * UrdOS: the Emergency Mechanism of GSMA SGP.32 v1.3 (coverage rows C22 and A68).
 *
 * SGP.31 v1.3 EUICCF18 to EUICCF21 (page 18): the eUICC MAY support it; when it does it gives the IPA an interface to
 * enable and disable the Emergency Profile, "the eUICC SHALL enable the previously enabled Profile when the Emergency
 * Profile is disabled by the IPA". SGP.32 v1.3 clause 4.4 (page 108): the Emergency Profile is the profile whose metadata
 * has ecallIndication TRUE, and "It SHALL NOT be possible to have multiple Profiles on an eUICC with the ecallIndication
 * data item set to TRUE". The two functions are clauses 5.9.22 ('BF5B', pages 146 to 148) and 5.9.23 ('BF5C', pages 148
 * to 150); the support is declared by ecallSupported in IoTSpecificInfo (clause 5.9.2, page 126).
 *
 * What the card records for it is core/src/psmo.h's DEVICE_STATE: the profile enabled before the Emergency Profile.
 */
#ifndef URDOS_EMERGENCY_H
#define URDOS_EMERGENCY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/card.h"
#include "urdos/der_out.h"
#include "urdos/sw.h"

/*
 * X(name, value): enableEmergencyProfileResult (clause 5.9.22, page 148), whole, in the module's order. Every row is
 * answered (tests/test_emergency.c test_codes enumerates them).
 */
#define URDOS_EMERGENCY_ENABLE_RESULTS(X)   \
    X(OK, 0u)                               \
    X(PROFILE_NOT_IN_DISABLED_STATE, 2u)    \
    X(CAT_BUSY, 5u)                         \
    X(ECALL_NOT_AVAILABLE, 8u)              \
    X(UNDEFINED_ERROR, 127u)

/* X(name, value): disableEmergencyProfileResult (clause 5.9.23, page 150), whole, in the module's order. */
#define URDOS_EMERGENCY_DISABLE_RESULTS(X)  \
    X(OK, 0u)                               \
    X(PROFILE_NOT_IN_ENABLED_STATE, 2u)     \
    X(CAT_BUSY, 5u)                         \
    X(ECALL_NOT_AVAILABLE, 8u)              \
    X(UNDEFINED_ERROR, 127u)

typedef enum {
#define URDOS_EMERGENCY_ENABLE_ENUM(name, value) URDOS_EMERGENCY_ENABLE_##name = (value),
    URDOS_EMERGENCY_ENABLE_RESULTS(URDOS_EMERGENCY_ENABLE_ENUM)
#undef URDOS_EMERGENCY_ENABLE_ENUM
} urdos_emergency_enable_result;

typedef enum {
#define URDOS_EMERGENCY_DISABLE_ENUM(name, value) URDOS_EMERGENCY_DISABLE_##name = (value),
    URDOS_EMERGENCY_DISABLE_RESULTS(URDOS_EMERGENCY_DISABLE_ENUM)
#undef URDOS_EMERGENCY_DISABLE_ENUM
} urdos_emergency_disable_result;

/* The tag numbers of the two functions: 'BF5B' EnableEmergencyProfileRequest [91], 'BF5C' DisableEmergencyProfileRequest [92]. */
#define URDOS_EMERGENCY_ENABLE_TAG 91u
#define URDOS_EMERGENCY_DISABLE_TAG 92u

/* Whether the value is a row of the result type of `tag_number` (91 or 92). */
bool urdos_emergency_code_known(uint8_t tag_number, uint8_t code);

/*
 * The request, [91] or [92] SEQUENCE { refreshFlag BOOLEAN } (the module has AUTOMATIC TAGS, so the member is [0]; a
 * later member is passed over, EXTENSIBILITY IMPLIED). False: not the type whole.
 */
bool urdos_emergency_decode(const uint8_t *request, size_t len, uint8_t tag_number, bool *refresh);
/* The response, [91] or [92] SEQUENCE { result [0] INTEGER }; a code that is no row of its type is refused (out->ok false). */
void urdos_emergency_encode(urdos_der_out *out, uint8_t tag_number, uint8_t code);

/*
 * The card supports the Emergency Mechanism (built). ecallSupported is declared from this, and the checks
 * "check if the Emergency feature is supported" of clauses 5.9.22 and 5.9.23 and step 1 of clause 5.5 ask it.
 */
bool urdos_emergency_supported(const urdos_card *card);
/* Whether the profile of `slot` is installed with ecallIndication TRUE in its metadata. A metadata that does not read is not. */
bool urdos_emergency_is(const urdos_card *card, uint16_t slot);
/*
 * "When the Emergency Profile is enabled" (clauses 2.11.2.1, 5.9.5, 5.9.20, 5.9.22): the
 * enabled profile is the Emergency Profile. The ISD-R's EuiccPackageRequest, eUICCMemoryReset
 * and the IPAe's IpaEuiccData and ProfileDownloadTrigger answer ecallActive then.
 */
bool urdos_emergency_active(const urdos_card *card);
/*
 * StoreMetadata with ecallIndication TRUE (clause 5.5, steps 1 and 3, page 120): "Verify that the eUICC supports the
 * Emergency Mechanism and that the eUICC does not contain an Emergency Profile (i.e. a Profile with ecallIndication set to
 * TRUE)"; `slot` is the profile being installed, whose own metadata is not stored yet. False: incorrectInputValues.
 */
bool urdos_emergency_may_store(const urdos_card *card, uint16_t slot);
/*
 * A change of the enabled profile that the Emergency Mechanism makes: one of the two is the Emergency Profile. "Upon enabling
 * the Emergency Profile, the eUICC SHALL NOT generate any Notifications" (clause 5.9.22), and the disabling "MAY" (clause
 * 5.9.23), which the card does not: the ISD-R's notifications of a carried-out mark are not made for it.
 */
bool urdos_emergency_quiet(const urdos_card *card, uint16_t off, uint16_t on);

/* EnableEmergencyProfile, 'BF5B' (clause 5.9.22): the request in card->isdr.request, the response into `out`. */
urdos_sw urdos_eim_enable_emergency(urdos_card *card, size_t request_len, urdos_der_out *out);
/* DisableEmergencyProfile, 'BF5C' (clause 5.9.23). */
urdos_sw urdos_eim_disable_emergency(urdos_card *card, size_t request_len, urdos_der_out *out);

#endif
