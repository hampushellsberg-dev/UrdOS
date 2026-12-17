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
 * UrdOS: a profile's metadata in the platform, what the registry's record does not hold of it.
 *
 * SGP.22 v2.7 clause 5.5.3 (StoreMetadataRequest) brings it at installation, clause 5.5.2 (ConfigureISDP) the SM-DP+
 * proprietary data, clause 5.7.15 (ProfileInfo) lists it, clause 5.7.21 (SetNickname) changes the nickname; SGP.32 v1.3
 * clause 4.4 adds ecallIndication, fallbackAttribute, fallbackAllowed and iotSpecificProfileInfo, which "is empty in
 * this version of the specification" (NOTE 2). The registry keeps the ICCID, the class and the rules
 * (urdos_platform_profile_describe); the ISD-P AID and the state are the slot's. Everything else is here: one file of
 * the platform's file system a slot (URDOS_PLATFORM_FILE_METADATA), as long as what it holds, made at installation,
 * replaced whole, gone with the profile.
 *
 * The file is the card's own layout, not DER (the codec has no ProfileInfo decoder, and the members are handed out one
 * by one): a header of URDOS_METADATA_HEADER octets (the version, the curve the profile's notifications are signed
 * on, the icon type, the three booleans, the members that are there, the length of each string member), then the
 * string members one after the other, the nickname last, so that SetNickname is a resize and a write of the tail.
 */
#ifndef URDOS_METADATA_H
#define URDOS_METADATA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/card.h"
#include "urdos/der_out.h"
#include "urdos/es10_profile.h"
#include "urdos/platform.h"
#include "urdos/sw.h"

#define URDOS_METADATA_VERSION 1u
#define URDOS_METADATA_HEADER 24u

/* The members a profile's metadata file holds (URDOS_ES10_HAS_*); every other member of ProfileInfo is the registry's or the slot's. */
#define URDOS_METADATA_MEMBERS                                                                                                    \
    ((uint32_t)(URDOS_ES10_HAS_NICKNAME | URDOS_ES10_HAS_PROVIDER | URDOS_ES10_HAS_NAME | URDOS_ES10_HAS_ICON_TYPE |              \
                URDOS_ES10_HAS_ICON | URDOS_ES10_HAS_NOTIFICATIONS | URDOS_ES10_HAS_OWNER | URDOS_ES10_HAS_DP_DATA |               \
                URDOS_ES10_HAS_SERVICE_DATA | URDOS_ES10_HAS_ECALL | URDOS_ES10_HAS_FALLBACK_ATTRIBUTE |                         \
                URDOS_ES10_HAS_FALLBACK_ALLOWED | URDOS_ES10_HAS_IOT))

/*
 * The bounds of what is kept, in octets. The strings are UTF8String (SIZE) in characters, four octets each at most
 * (urdos/es10_profile.h); the icon is SIZE(0..1024); DpProprietaryData has "maximum size including tag and length
 * field: 128 bytes" (SGP.22 v2.7 clause 5.5.2), so its content is 126 octets at most. The rest has no bound in the
 * types, and these are the card's: a notification address is an FQDN (clause 5.7.9, "FQDN to forward the
 * notification"), 255 octets at most (RFC 1035 clause 2.3.4, "names 255 octets or less"); at most eight entries of
 * notificationConfigurationInfo (four events, two recipients each) in 512 octets; gid1 and gid2 of the profile owner
 * 16 octets each; serviceSpecificDataStoredInEuicc 128 octets, a value the card never receives while it does not
 * declare serviceSpecificDataSupport (clause 5.5.3: "the SM-DP+ SHALL not include any of these two data objects unless
 * the eUICC indicated serviceSpecificDataSupport"). A member beyond its bound is refused, never cut.
 */
#define URDOS_METADATA_NICKNAME_MAX (4u * URDOS_ES10_NICKNAME_CHARACTERS)
#define URDOS_METADATA_PROVIDER_MAX (4u * URDOS_ES10_PROVIDER_CHARACTERS)
#define URDOS_METADATA_NAME_MAX (4u * URDOS_ES10_NAME_CHARACTERS)
#define URDOS_METADATA_ICON_MAX URDOS_ES10_ICON_MAX
#define URDOS_METADATA_ADDRESS_MAX 255u
#define URDOS_METADATA_CONFIGURATIONS_MAX 8u
#define URDOS_METADATA_NOTIFICATIONS_MAX 512u
#define URDOS_METADATA_GID_MAX 16u
/* OperatorId's content at most: '80 03' and three octets, '81' and '82' each with a length octet and URDOS_METADATA_GID_MAX. */
#define URDOS_METADATA_OWNER_MAX (5u + 2u * (2u + URDOS_METADATA_GID_MAX))
#define URDOS_METADATA_DP_DATA_MAX (URDOS_ES10_DP_PROPRIETARY_DATA_MAX - 2u)
#define URDOS_METADATA_SERVICE_DATA_MAX 128u
/* A file at its largest: the header and every string member at its bound. */
#define URDOS_METADATA_MOST                                                                                                       \
    (URDOS_METADATA_HEADER + URDOS_METADATA_NICKNAME_MAX + URDOS_METADATA_PROVIDER_MAX + URDOS_METADATA_NAME_MAX +                 \
     URDOS_METADATA_ICON_MAX + URDOS_METADATA_NOTIFICATIONS_MAX + URDOS_METADATA_OWNER_MAX + URDOS_METADATA_DP_DATA_MAX +          \
     URDOS_METADATA_SERVICE_DATA_MAX)

/*
 * The metadata of a profile written whole: the members of URDOS_METADATA_MEMBERS that `profile` says are there, each
 * within its bound, every other member of the struct passed over; and the curve the profile was downloaded on (the
 * one of euiccCiPKIdToBeUsed: SGP.22 v2.7 clause 5.7.10, "the eUICC SHALL use credentials related to the
 * euiccCiPKIdToBeUsed parameter received from the SM-DP+"), a urdos_rsp_curve the card computes on. What the slot had
 * before is replaced. Inside the transaction; the slot holds a profile (being installed, disabled or enabled).
 * URDOS_PLATFORM_ERR_PARAMETER for a member beyond its bound or no value of its type; ERR_STATE for a slot with no
 * profile; ERR_FULL when the platform has no room: nothing changed.
 */
urdos_platform_error urdos_metadata_store(urdos_platform *platform, uint16_t slot, const urdos_es10_profile *profile, uint8_t curve);

/*
 * The members of `members` the slot's metadata has, into `profile`: added to its `present`, the strings and the
 * nested members read into `buffer` one after the other and pointed at there, the scalars set. Nothing else of
 * `profile` is touched, so the caller fills the registry's members before or after. A slot with no metadata file (a
 * profile from an image) adds nothing and is no failure. ERR_PARAMETER when `cap` does not hold what was asked for;
 * ERR_STORAGE for a file that is not one this code wrote, or a read the storage refused.
 */
urdos_platform_error urdos_metadata_read(const urdos_platform *platform, uint16_t slot, uint32_t members, urdos_es10_profile *profile,
                                         uint8_t *buffer, size_t cap);

/* The curve the slot's notifications are signed on; false when the slot has no metadata or none was named. */
bool urdos_metadata_curve(const urdos_platform *platform, uint16_t slot, uint8_t *curve);

/*
 * The nickname replaced (SGP.22 v2.7 clause 5.7.21): UTF-8 of at most URDOS_ES10_NICKNAME_CHARACTERS characters, and
 * none removes it ("Removing a non-existing Profile Nickname SHALL not be considered an error"). A profile with no
 * metadata file gets one that holds the nickname alone. Inside the transaction; ERR_FULL: nothing changed.
 */
urdos_platform_error urdos_metadata_set_nickname(urdos_platform *platform, uint16_t slot, const uint8_t *nickname, size_t len);

/*
 * fallbackAttribute set or cleared (SGP.32 v1.3 clause 4.4: "If set to TRUE, the Profile can be enabled using the
 * ES10b.ExecuteFallbackMechanism function"), for the PSMOs setFallbackAttribute and unsetFallbackAttribute of clause
 * 2.11.1.1.3. Who may have it, and that one profile at most has it, is the caller's. Inside the transaction.
 */
urdos_platform_error urdos_metadata_set_fallback(urdos_platform *platform, uint16_t slot, bool fallback);

/* The slot's metadata gone, its octets wiped by the file system; a slot with none is no failure. Inside the transaction. */
urdos_platform_error urdos_metadata_delete(urdos_platform *platform, uint16_t slot);

/*
 * SetNickname (SGP.22 v2.7 clause 5.7.21) on the request's octets: the profile of the ICCID among those that are
 * installed (enabled or disabled), its nickname replaced, the response into `out`. '90 00' with a response, or '6A 80'
 * for a request that is not DER or not the type. iccidNotFound for an ICCID no installed profile has; undefinedError
 * when the platform did not take the nickname.
 */
urdos_sw urdos_metadata_nickname_function(urdos_platform *platform, const uint8_t *request, size_t request_len, urdos_der_out *out);
/* The same in the shape of isdr.c's functions (`card->isdr.request`, `card->platform`), for its dispatch by tag 'BF29'. */
urdos_sw urdos_isdr_set_nickname(urdos_card *card, size_t request_len, urdos_der_out *out);

/*
 * ---- ES6 UpdateMetadata (SGP.22 v2.7 clause 5.4.1, SGP.32 v1.3 clause 5.4.2) ----
 *
 * Members of the slot's metadata replaced and deleted, every other member kept as it is, the curve too: the members of
 * `set` take their values from `profile` (each within its bound and a value of its type, as urdos_metadata_store
 * checks them), the members of `remove` go; both within URDOS_METADATA_MEMBERS, none in both. A profile with no
 * metadata file gets one of the members set alone. Inside the transaction. ERR_PARAMETER, ERR_STATE and ERR_FULL:
 * nothing changed; any other failure comes after a write, and the transaction is doomed then (urdos/tx.h).
 */
urdos_platform_error urdos_metadata_update(urdos_platform *platform, uint16_t slot, const urdos_es10_profile *profile, uint32_t set, uint32_t remove);

#endif
