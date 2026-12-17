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
 * UrdOS: Enterprise Profiles, the eUICC's side (GSMA SGP.22 v3.1 clauses 2.4a.1.7, 3.4.2, 5.5.3,
 * 5.7.15, 5.7.16; coverage row A96). urdos/enterprise.h says what each call is.
 */
#include <string.h>

#include "urdos/der_out.h"
#include "urdos/enterprise.h"
#include "urdos/es10_profile.h"

#define CONTEXT(n) URDOS_DER_TAG(URDOS_DER_CONTEXT, (n))
#define CONSTRUCTED(n) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (n))
/* EnterpriseConfiguration ::= SEQUENCE, [29] in StoreMetadataRequest and ProfileInfo: 'BD'. */
#define TAG_ENTERPRISE CONSTRUCTED(29u)
/* SGP.22 v3.1 clause 3.4.2 Table 7 (page 143): b6 of byte 1 under '83', "Enterprise Capable Device". */
#define DEVICE_ENTERPRISE_CAPABLE 0x20u

static bool rules_decode(const uint8_t *value, size_t len, urdos_enterprise *e)
{
    static const urdos_der_tag members[] = { CONTEXT(0u), CONTEXT(1u) };
    urdos_der_walk w;
    urdos_der_item member;
    urdos_der_bits bits;
    bool beyond = false;
    uint32_t mask;
    int64_t number = 0;

    urdos_der_walk_begin(&w, value, len);
    /* enterpriseRuleBits [0] BIT STRING with named bits: DER without trailing 0 bits, none beyond the three the type names. */
    if (!urdos_der_walk_take(&w, members[0], &member) || !urdos_der_in_bits(member.value, member.length, true, &bits)) {
        return false;
    }
    mask = urdos_der_bits_mask(bits, &beyond);
    if (beyond || (mask & ~(uint32_t)(URDOS_ENTERPRISE_REFERENCE | URDOS_ENTERPRISE_PRIORITY | URDOS_ENTERPRISE_ONLY_ENTERPRISE)) != 0u) {
        return false;
    }
    /* numberOfNonEnterpriseProfiles [1] INTEGER: a count, 0 or more; the card holds 32 bits of it. */
    if (!urdos_der_walk_take(&w, members[1], &member) ||
        urdos_der_in_integer(member.value, member.length, &number) != URDOS_DER_INTEGER_VALUE || number < 0 || number > (int64_t)UINT32_MAX) {
        return false;
    }
    e->has_rules = true;
    e->bits = (uint8_t)mask;
    e->non_enterprise_max = (uint32_t)number;
    return urdos_der_walk_end(&w, members, 2u, URDOS_DER_AGAIN_BY_TAG, NULL) == URDOS_DER_FITS;
}

bool urdos_enterprise_decode(const uint8_t *der, size_t len, urdos_enterprise *e)
{
    static const urdos_der_tag members[] = { CONTEXT(0u), CONTEXT(1u), CONSTRUCTED(2u) };
    urdos_der_item top;
    urdos_der_item member;
    urdos_der_walk w;
    size_t characters = 0u;

    memset(e, 0, sizeof(*e));
    if (der == NULL || len > URDOS_ENTERPRISE_DER_MAX || urdos_der_in_whole(der, len, TAG_ENTERPRISE, &top) != URDOS_DER_FITS) {
        return false;
    }
    urdos_der_walk_begin(&w, top.value, top.length);
    /* enterpriseOid [0] OBJECT IDENTIFIER. */
    if (!urdos_der_walk_take(&w, members[0], &member) || !urdos_der_in_oid(member.value, member.length) ||
        member.length > URDOS_ENTERPRISE_OID_MAX) {
        return false;
    }
    e->oid = member.value;
    e->oid_len = (uint8_t)member.length;
    /* enterpriseName [1] UTF8String (SIZE(0..64)). */
    if (!urdos_der_walk_take(&w, members[1], &member) || !urdos_utf8(member.value, member.length, &characters) ||
        characters > URDOS_ENTERPRISE_NAME_CHARACTERS) {
        return false;
    }
    /* enterpriseRules [2] SEQUENCE {...} OPTIONAL. */
    if (urdos_der_walk_take(&w, members[2], &member) && !rules_decode(member.value, member.length, e)) {
        return false;
    }
    if (urdos_der_walk_end(&w, members, 3u, URDOS_DER_AGAIN_BY_TAG, NULL) != URDOS_DER_FITS) {
        return false;
    }
    e->der = der;
    e->der_len = (uint32_t)len;
    return true;
}

bool urdos_enterprise_supported(void)
{
    return true;
}

bool urdos_enterprise_capable_device(const urdos_card *card)
{
    /* The first octet under '83'; the octets after it are RFU (clause 3.4.2: "Subsequent bytes are RFU"). */
    return card != NULL && card->terminal.has_sgp22 && card->terminal.sgp22_len > 0u && (card->terminal.sgp22[0] & DEVICE_ENTERPRISE_CAPABLE) != 0u;
}

urdos_platform_error urdos_enterprise_keep(urdos_platform *platform, uint16_t slot, const urdos_enterprise *e)
{
    urdos_profile_about about;
    urdos_platform_error error;
    uint32_t len = (e != NULL) ? e->der_len : 0u;

    if (platform == NULL || slot >= platform->shape.slots || (e != NULL && (e->der == NULL || len == 0u || len > URDOS_ENTERPRISE_DER_MAX))) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!platform->tx.open || !urdos_platform_profile_about(platform, slot, &about)) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    /* Made the size it takes, then written; a size of nothing removes it. */
    error = urdos_platform_file_resize(platform, URDOS_ENTERPRISE_FILE(slot), len);
    if (error == URDOS_PLATFORM_OK && len > 0u) {
        error = urdos_platform_file_write(platform, URDOS_ENTERPRISE_FILE(slot), 0u, e->der, len);
    }
    return error;
}

bool urdos_enterprise_load(const urdos_platform *platform, uint16_t slot, uint8_t *buffer, size_t cap, urdos_enterprise *e)
{
    uint32_t size = 0u;

    memset(e, 0, sizeof(*e));
    if (platform == NULL || slot >= platform->shape.slots || !urdos_platform_file_size(platform, URDOS_ENTERPRISE_FILE(slot), &size) ||
        size == 0u || size > cap || size > URDOS_ENTERPRISE_DER_MAX || !urdos_platform_file_read(platform, URDOS_ENTERPRISE_FILE(slot), 0u, buffer, size)) {
        return false;
    }
    return urdos_enterprise_decode(buffer, size, e);
}

uint16_t urdos_enterprise_reference(const urdos_platform *platform, uint8_t *buffer, size_t cap, urdos_enterprise *e)
{
    uint16_t slot;

    for (slot = 0u; platform != NULL && slot < platform->shape.slots; slot++) {
        urdos_profile_about about;

        if (urdos_platform_profile_about(platform, slot, &about) && about.described && urdos_enterprise_load(platform, slot, buffer, cap, e) &&
            e->has_rules && (e->bits & URDOS_ENTERPRISE_REFERENCE) != 0u) {
            return slot;
        }
    }
    memset(e, 0, sizeof(*e));
    return URDOS_SLOT_NONE;
}

uint32_t urdos_enterprise_store_check(const urdos_card *card, uint16_t slot, const urdos_enterprise *e)
{
    uint8_t buffer[URDOS_ENTERPRISE_DER_MAX];
    urdos_enterprise other;
    const urdos_platform *platform = card->platform;
    uint16_t s;
    bool any_enterprise = false;
    bool same_oid = false;
    bool ppr1 = false;

    for (s = 0u; s < platform->shape.slots; s++) {
        urdos_profile_about about;

        /* The installed profiles: every described record but the one being installed. */
        if (s == slot || !urdos_platform_profile_about(platform, s, &about) || !about.described) {
            continue;
        }
        ppr1 = ppr1 || (about.ppr & URDOS_ES10_BIT(URDOS_ES10_PPR1)) != 0u;
        if (urdos_enterprise_load(platform, s, buffer, sizeof(buffer), &other)) {
            any_enterprise = true;
            same_oid = same_oid || (e != NULL && other.oid_len == e->oid_len && memcmp(other.oid, e->oid, e->oid_len) == 0);
        }
    }
    /* SGP.22 v3.1 clause 5.5.3 (page 292), in the clause's order. */
    if (e != NULL) {
        if (!urdos_enterprise_supported()) {
            return URDOS_ENTERPRISE_REASON_PROFILES_NOT_SUPPORTED;
        }
        if (e->has_rules && !urdos_enterprise_capable_device(card)) {
            return URDOS_ENTERPRISE_REASON_RULES_NOT_ALLOWED;
        }
        if (ppr1) {
            return URDOS_ENTERPRISE_REASON_PROFILE_NOT_ALLOWED;
        }
        if (any_enterprise && !same_oid) {
            return URDOS_ENTERPRISE_REASON_OID_MISMATCH;
        }
        if (e->has_rules && (e->bits & URDOS_ENTERPRISE_REFERENCE) != 0u) {
            return URDOS_ENTERPRISE_REASON_RULES_ERROR;
        }
    }
    /* "If there is a Profile with a Reference Enterprise Rule installed on the eUICC and this rule prohibits the installation of non-Enterprise Profiles". */
    if (e == NULL && urdos_enterprise_reference(platform, buffer, sizeof(buffer), &other) != URDOS_SLOT_NONE &&
        (other.bits & URDOS_ENTERPRISE_ONLY_ENTERPRISE) != 0u) {
        return URDOS_ENTERPRISE_REASON_PROFILES_ONLY;
    }
    return 0u;
}

bool urdos_enterprise_enable_refused(const urdos_platform *platform, uint16_t target_slot)
{
    return urdos_enterprise_enable_refused_on(platform, 0u, target_slot);
}

/* MEP: the Enabled Profiles of the ports but `port` that are neither Enterprise nor Test Profiles. */
static uint32_t enabled_elsewhere(const urdos_platform *platform, uint8_t port)
{
    uint32_t count = 0u;
    uint16_t slot;

    for (slot = 0u; slot < platform->shape.slots; slot++) {
        urdos_profile_about about;
        uint32_t size = 0u;
        uint8_t its = 0u;

        if (!urdos_platform_profile_about(platform, slot, &about) || about.state != (uint8_t)URDOS_PROFILE_ENABLED ||
            !urdos_platform_profile_port(platform, slot, &its) || its == port || (about.described && about.profile_class == URDOS_ES10_CLASS_TEST) ||
            (urdos_platform_file_size(platform, URDOS_ENTERPRISE_FILE(slot), &size) && size > 0u)) {
            continue;
        }
        count++;
    }
    return count;
}

bool urdos_enterprise_priority_holder(const urdos_platform *platform, uint16_t slot)
{
    uint8_t buffer[URDOS_ENTERPRISE_DER_MAX];
    urdos_enterprise reference;

    return urdos_enterprise_reference(platform, buffer, sizeof(buffer), &reference) == slot && slot != URDOS_SLOT_NONE &&
           (reference.bits & URDOS_ENTERPRISE_PRIORITY) != 0u;
}

bool urdos_enterprise_enable_refused_on(const urdos_platform *platform, uint8_t port, uint16_t target_slot)
{
    uint8_t buffer[URDOS_ENTERPRISE_DER_MAX];
    urdos_enterprise reference;
    urdos_profile_about target;
    urdos_profile_about holder;
    uint16_t reference_slot = urdos_enterprise_reference(platform, buffer, sizeof(buffer), &reference);
    uint32_t size = 0u;
    bool target_enterprise;
    bool target_test;

    if (reference_slot == URDOS_SLOT_NONE || !urdos_platform_profile_about(platform, target_slot, &target) ||
        !urdos_platform_profile_about(platform, reference_slot, &holder)) {
        return false;
    }
    /* An Enterprise Profile is one whose metadata had an EnterpriseConfiguration: its file is there (urdos_enterprise_keep). */
    target_enterprise = urdos_platform_file_size(platform, URDOS_ENTERPRISE_FILE(target_slot), &size) && size > 0u;
    target_test = target.described && target.profile_class == URDOS_ES10_CLASS_TEST;
    /*
     * "If the Target Profile is not an Enterprise Profile or a Test Profile: verify that the maximum number of non-Enterprise
     * Profiles that can be Enabled according to the Reference Enterprise Rule is not exceeded." After the enabling the
     * non-Enterprise Profiles enabled are the target and those of the other eSIM Ports (MEP; on a card of one port the
     * target alone, so a maximum of 0 refuses it).
     */
    if (!target_enterprise && !target_test && reference.non_enterprise_max < 1u + enabled_elsewhere(platform, port)) {
        return true;
    }
    /*
     * "If the Reference Enterprise Rule indicates priorityEnterpriseProfile and the Profile with the Reference Enterprise Rule
     * is currently disabled: verify that the Target Profile is the correct Enterprise Profile or a Test Profile."
     */
    if ((reference.bits & URDOS_ENTERPRISE_PRIORITY) != 0u && holder.state == (uint8_t)URDOS_PROFILE_DISABLED && target_slot != reference_slot &&
        !target_test) {
        return true;
    }
    return false;
}
