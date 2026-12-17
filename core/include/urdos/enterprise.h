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
 * UrdOS: Enterprise Profiles, the eUICC's side (GSMA SGP.22 v3.1; coverage row A96).
 *
 * SGP.22 v3.1 clause 2.4a.1.7 (pages 44 and 45) defines EnterpriseConfiguration, tag 'BD': the Enterprise's OID, its
 * name, and the Enterprise Rules (enterpriseRuleBits referenceEnterpriseRule(0), priorityEnterpriseProfile(1),
 * onlyEnterpriseProfilesCanBeInstalled(2); numberOfNonEnterpriseProfiles "that can be Enabled"). A profile whose metadata
 * carries one is an Enterprise Profile. The eUICC:
 *   - verifies it at StoreMetadata (clause 5.5.3, page 292; clause 3.1.3 step 4b, page 111) and reports ErrorReason
 *     enterpriseProfilesNotSupported(17) to enterpriseProfilesOnly(22) (clause 2.5.6, page 52): urdos_enterprise_store_check;
 *   - keeps it with the profile, for ProfileInfo's enterpriseConfiguration [29] (clause 5.7.15, page 344) and for the rules
 *     (urdos_enterprise_keep, urdos_enterprise_load: one file of the platform's file system a slot, gone with the profile);
 *   - refuses EnableProfile by the Reference Enterprise Rule (clause 5.7.16, page 346; clause 3.2.1 step 4b, page 120):
 *     disallowedByEnterpriseRule(6), urdos_enterprise_enable_refused.
 * The Device says it is an Enterprise Capable Device by b6 of the first octet under '83' of TERMINAL CAPABILITY (clause
 * 3.4.2 Table 7, page 143): urdos_enterprise_capable_device. "For subsequent operation (e.g., enabling or Metadata
 * update), this bit in the Device Capabilities is not (again) evaluated" (page 144): only StoreMetadata reads it.
 *
 * The card supports Enterprise Profiles (urdos_enterprise_supported) and does not declare it:
 * enterpriseProfilesSupport is a bit of SGP.22 v3.1's EUICCInfo2, and the card declares SGP.22 v2.7 to
 * every peer. "The SM-DP+ SHALL include the data object enterpriseConfiguration if and
 * only if the Profile is an Enterprise Profile and the eUICC indicated enterpriseProfilesSupport" (page
 * 294): a conforming SM-DP+ sends none until the card declares it, and the checks hold for one that does.
 */
#ifndef URDOS_ENTERPRISE_H
#define URDOS_ENTERPRISE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/card.h"
#include "urdos/platform.h"

/*
 * The slot's file, beside its metadata ('7200' + slot), its connectivity
 * parameters ('7500' + slot) and its RPM configuration ('7600' + slot):
 * '7700' + slot, dropped with the profile by core/src/platform.c.
 */
#define URDOS_ENTERPRISE_FILE(slot) ((uint16_t)(0x7700u + (slot)))

/* The card's bounds: an OID of 64 content octets (no clause bounds it); enterpriseName "UTF8String (SIZE(0..64))", four octets a character at most. */
#define URDOS_ENTERPRISE_OID_MAX 64u
#define URDOS_ENTERPRISE_NAME_CHARACTERS 64u
/*
 * 'BD' whole, at most: its tag and a three-octet length (4), the OID ('80' 40, 2 + 64), the name ('81' 81 xx, 3 + 256),
 * the rules ('A2' 0B: the bits '80' 02 00 xx, 4; the INTEGER '81' and up to 5 octets, 7; 2 + 11).
 */
#define URDOS_ENTERPRISE_DER_MAX 342u

/* X(name, bit): enterpriseRuleBits (clause 2.4a.1.7), whole; bit n of the BIT STRING is 1 << n. */
#define URDOS_ENTERPRISE_RULE_BITS(X) \
    X(REFERENCE, 0u)                  \
    X(PRIORITY, 1u)                   \
    X(ONLY_ENTERPRISE, 2u)

enum {
#define URDOS_ENTERPRISE_BIT_ENUM(name, bit) URDOS_ENTERPRISE_##name = (1u << (bit)),
    URDOS_ENTERPRISE_RULE_BITS(URDOS_ENTERPRISE_BIT_ENUM)
#undef URDOS_ENTERPRISE_BIT_ENUM
};

/* The ErrorReason values of StoreMetadata for Enterprise Profiles (clause 2.5.6, page 52; clause 5.5.3, page 292), whole. */
#define URDOS_ENTERPRISE_REASONS(X)          \
    X(PROFILES_NOT_SUPPORTED, 17u)           \
    X(RULES_NOT_ALLOWED, 18u)                \
    X(PROFILE_NOT_ALLOWED, 19u)              \
    X(OID_MISMATCH, 20u)                     \
    X(RULES_ERROR, 21u)                      \
    X(PROFILES_ONLY, 22u)

enum {
#define URDOS_ENTERPRISE_REASON_ENUM(name, value) URDOS_ENTERPRISE_REASON_##name = (value),
    URDOS_ENTERPRISE_REASONS(URDOS_ENTERPRISE_REASON_ENUM)
#undef URDOS_ENTERPRISE_REASON_ENUM
};

/* enableResult disallowedByEnterpriseRule(6) (clause 5.7.16, page 348). */
#define URDOS_ENTERPRISE_ENABLE_DISALLOWED 6u

typedef struct urdos_enterprise {
    const uint8_t *der;      /* 'BD' whole, as it came (ProfileInfo gives it back so) */
    uint32_t der_len;
    const uint8_t *oid;      /* enterpriseOid's content */
    uint8_t oid_len;
    bool has_rules;          /* enterpriseRules is there */
    uint8_t bits;            /* URDOS_ENTERPRISE_* of enterpriseRuleBits */
    uint32_t non_enterprise_max; /* numberOfNonEnterpriseProfiles */
} urdos_enterprise;

/*
 * EnterpriseConfiguration, `der` the value with its tag 'BD' whole: enterpriseOid [0] (an OID within
 * URDOS_ENTERPRISE_OID_MAX), enterpriseName [1] (UTF-8 of 64 characters at most), enterpriseRules [2] OPTIONAL with
 * enterpriseRuleBits [0] (a BIT STRING of named bits, none beyond the three) and numberOfNonEnterpriseProfiles [1] (an
 * INTEGER of 0 to 2^32 - 1), in that order; a later member is passed over (the module has EXTENSIBILITY IMPLIED). False
 * for anything else (StoreMetadata: incorrectInputValues).
 */
bool urdos_enterprise_decode(const uint8_t *der, size_t len, urdos_enterprise *e);

/* Whether the card supports Enterprise Profiles: yes (it does not declare it). */
bool urdos_enterprise_supported(void);
/* Whether the Device declared itself an Enterprise Capable Device: '83' byte 1 b6 (clause 3.4.2 Table 7). */
bool urdos_enterprise_capable_device(const urdos_card *card);

/*
 * The verifications of StoreMetadata for the profile being installed in `slot` (clause 5.5.3, page 292, in the clause's
 * order), `e` its EnterpriseConfiguration or NULL for none: an ErrorReason of URDOS_ENTERPRISE_REASONS, or 0 for none.
 *   enterpriseProfilesNotSupported: the card does not support them;
 *   enterpriseRulesNotAllowed: rules, from a Device that is no Enterprise Capable Device;
 *   enterpriseProfileNotAllowed: an installed profile has PPR1 set;
 *   enterpriseOidMismatch: an Enterprise Profile is installed and none has this OID;
 *   enterpriseRulesError: rules with referenceEnterpriseRule set;
 *   enterpriseProfilesOnly (with `e` NULL too): an installed profile's Reference Enterprise Rule has
 *     onlyEnterpriseProfilesCanBeInstalled and this is no Enterprise Profile.
 */
uint32_t urdos_enterprise_store_check(const urdos_card *card, uint16_t slot, const urdos_enterprise *e);

/* The slot's EnterpriseConfiguration kept ('BD' whole), or removed for `e` NULL. Inside the transaction; the slot holds a profile. */
urdos_platform_error urdos_enterprise_keep(urdos_platform *platform, uint16_t slot, const urdos_enterprise *e);
/*
 * The slot's EnterpriseConfiguration into `buffer` (URDOS_ENTERPRISE_DER_MAX at least) and read into `e`, whose pointers
 * are into `buffer`. False: the slot's profile is no Enterprise Profile (or what is kept does not read).
 */
bool urdos_enterprise_load(const urdos_platform *platform, uint16_t slot, uint8_t *buffer, size_t cap, urdos_enterprise *e);

/*
 * The Reference Enterprise Rule: the installed Enterprise Profile whose rules have referenceEnterpriseRule ("The eUICC ...
 * SHALL ensure that at most one Enterprise Profile has this bit set"), its slot; URDOS_SLOT_NONE for none. `e` and
 * `buffer` as urdos_enterprise_load's.
 */
uint16_t urdos_enterprise_reference(const urdos_platform *platform, uint8_t *buffer, size_t cap, urdos_enterprise *e);

/*
 * ES10c.EnableProfile of `target_slot` (clause 5.7.16, page 346), the card having one Enabled Profile at most (SEP), so
 * that the profiles enabled after it are the target alone: refused when a Reference Enterprise Rule is installed and
 *   - the target is neither an Enterprise Profile nor a Test Profile, and numberOfNonEnterpriseProfiles is 0 ("verify that
 *     the maximum number of non-Enterprise Profiles that can be Enabled according to the Reference Enterprise Rule is not
 *     exceeded"), or
 *   - the rule has priorityEnterpriseProfile, its profile is disabled, and the target is neither it nor a Test Profile.
 */
bool urdos_enterprise_enable_refused(const urdos_platform *platform, uint16_t target_slot);
/*
 * MEP: the same on eSIM Port `port`, where the profiles enabled after it are the target and those enabled
 * on the other ports: the first rule counts them, the target and every Enabled Profile of another port that is neither an
 * Enterprise Profile nor a Test Profile, against numberOfNonEnterpriseProfiles (SGP.22 v3.1 clause 2.4a.1.7, page 45: "the
 * maximum number of non-Enterprise Profiles that can be Enabled on an eUICC"). urdos_enterprise_enable_refused is this on
 * port 0.
 */
bool urdos_enterprise_enable_refused_on(const urdos_platform *platform, uint8_t port, uint16_t target_slot);
/*
 * Whether `slot` holds the Reference Enterprise Rule and the rule indicates priorityEnterpriseProfile (SGP.22 v3.1 clause
 * 5.7.17, page 350, DisableProfile "For an MEP eUICC with more than one currently Enabled Profile").
 */
bool urdos_enterprise_priority_holder(const urdos_platform *platform, uint16_t slot);

#endif
