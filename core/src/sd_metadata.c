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
 * UrdOS: ES6 UpdateMetadata through the MNO-SD of the enabled profile (core/src/sd_metadata.h).
 *
 * Nothing here is secret: what the request carries is what GetProfilesInfo hands any terminal the gate lets in, so
 * nothing is wiped.
 */
#include <string.h>

#include "sd_metadata.h"
#include "sd_key.h"
#include "ara_card.h"
#include "urdos/connectivity.h"
#include "urdos/applet_rt.h"
#include "urdos/sd_install.h"
#include "urdos/domain.h"
#include "urdos/enterprise.h"
#include "urdos/rfm.h"
#include "urdos/der_out.h"
#include "urdos/metadata.h"
#include "urdos/platform.h"
#include "urdos/privilege.h"
#include "urdos/rpm.h"
#include "urdos/scp03.h"

/* The profile's MNO-SD is its domain of index 0 (core/src/domain.c). */
#define MNO_SD 0u

/* GPCS v2.4 Table 11-89 b8: the last block. SGP.22 v2.7 Table 34: b7 b6 = 00, b5 b4 = 10, b3 b2 RFU, b1 = 0 (case 3). */
#define P1_LAST_BLOCK 0x80u
/* GPCS v2.4 Table 11-89 b1: "ISO case 4 command (response data may be returned)". */
#define P1_CASE_4 0x01u
#define P1_UPDATE_METADATA 0x10u
/*
 * A100: SGP.32 v1.3 clause 5.4.1 Tables 10 and 11 (page 116), ConnectivityParametersUpdateByOperator:
 * P1 '88', b8 the last block, b5 b4 = 01 the DGI format, b1 = 0 case 3; P2 '00', the one block.
 */
#define P1_CONNECTIVITY_UPDATE 0x88u
/* GPCS v2.4 Table 11-41: b6 alone, the last (or only) command, "For personalization"; P2 '00' (SGP.02 v4.2 Table 65). */
#define P1_FOR_PERSONALIZATION 0x20u
#define P2_NO_INFORMATION 0x00u
/* GPCS v2.4 Table 11-47: three octets of '00' around the AID's length and the AID, of 5 to 16 octets. */
#define AID_MIN 5u
#define AID_MAX 16u

#define CONTEXT(number) URDOS_DER_TAG(URDOS_DER_CONTEXT, number)
#define CONSTRUCTED(number) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, number)
#define APPLICATION(number) URDOS_DER_TAG(0x40u, number)

/* SGP.22 v2.7 clause 5.4.1 (page 175) and SGP.32 v1.3 clause 5.4.2 (page 117): 'BF2A' and its seven members in order. */
#define TAG_UPDATE_METADATA CONSTRUCTED(42u)
#define TAG_PROVIDER CONTEXT(17u)
#define TAG_NAME CONTEXT(18u)
#define TAG_ICON_TYPE CONTEXT(19u)
#define TAG_ICON CONTEXT(20u)
#define TAG_PPR CONTEXT(25u)
#define TAG_SERVICE_DATA CONSTRUCTED(34u)
#define TAG_FALLBACK_ALLOWED CONTEXT(103u)

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))
/* SGP.22 v3.1 clause 5.4.1's further members: tagsForDeletion [APPLICATION 28], hriServerAddress [27], enterpriseConfiguration [29]. */
#define TAG_TAGS_FOR_DELETION APPLICATION(28u)
#define TAG_HRI_SERVER_ADDRESS CONTEXT(27u)
#define TAG_ENTERPRISE_CONFIGURATION CONSTRUCTED(29u)
#define TAG_NOTIFICATIONS CONSTRUCTED(22u)
#define TAG_RPM_CONFIGURATION CONSTRUCTED(26u)
#define URDOS_SW_ENTERPRISE_NOT_ALLOWED URDOS_SW_CONDITIONS_NOT_SATISFIED

static const uint8_t RESERVED_ISD_P[AID_MAX] = URDOS_ISD_P_RESERVED_AID;

/*
 * The members of UpdateMetadataRequest, and behind them the tags of the profile's metadata that the operator may not
 * change, which the type does not have: the ICCID '5A', the ISD-P AID '4F', the state '9F70', the nickname '90', the class
 * '95', notificationConfigurationInfo 'B6', profileOwner 'B7', dpProprietaryData 'B8', serviceSpecificDataNotStoredInEuicc
 * 'BF23', ecallIndication '9F7B' ("Currently it is not possible to update the eCallIndication data element using ES6",
 * SGP.32 v1.3 clause 5.4.2), fallbackAttribute '9F26' and iotSpecificProfileInfo 'BF64' (SGP.22 v2.7 clauses 5.5.3 and
 * 5.7.15, SGP.32 v1.3 clause 4.4). One of them anywhere in the request is refused as a member out of its place, where a
 * tag nobody names behind the last member is passed over (EXTENSIBILITY IMPLIED, SGP.22 v2.7 clause 2.4a).
 */
static const urdos_der_tag MEMBERS_AND_REFUSED[] = {
    TAG_PROVIDER,       TAG_NAME,          TAG_ICON_TYPE, TAG_ICON,     TAG_PPR,          TAG_SERVICE_DATA,  TAG_FALLBACK_ALLOWED,
    APPLICATION(26u),   APPLICATION(15u),  CONTEXT(112u), CONTEXT(16u), CONTEXT(21u),     CONSTRUCTED(23u),
    CONSTRUCTED(24u),   CONSTRUCTED(35u),  CONTEXT(123u), CONTEXT(38u), CONSTRUCTED(100u),
    /* A346: notificationConfigurationInfo 'B6', a member of v3.1's type (updateNotifConfigInfoSupport). */
    TAG_NOTIFICATIONS,
    /*
     * SGP.22 v3.1 reader item 5: the members SGP.22 v3.1 clause 5.4.1 adds and this card does not do, refused
     * instead of passed over with '90 00': tagsForDeletion '5C' and hriServerAddress '9B' ("deleteNotAllowed"
     * is v3.1's '6A 80'); enterpriseConfiguration 'BD' is '69 85' below ("enterpriseConfigurationNotAllowed":
     * no Enterprise Profile here, A96). v3.1's mode of the function is C29's with the version decision.
     */
    TAG_TAGS_FOR_DELETION, TAG_HRI_SERVER_ADDRESS, TAG_ENTERPRISE_CONFIGURATION,
};

/*
 * A346: one tag of tagsForDeletion (SGP.22 v3.1 clause 5.4.1, pages 285 and 286) into what it deletes. "If Service
 * Provider name or Profile Name or any non-updateable objects are listed, the eUICC SHALL return an error code
 * deleteNotAllowed" ('6A 80', page 288); the objects the function updates (page 283) are deleted, an absent one
 * silently (the metadata's update passes a member that is not there): the icon type and the icon, the rules ("If the
 * profilePolicyRules data object is not present, all PPR bits of the Profile SHALL be considered zero", page 294),
 * the notification configuration, the service specific data, the RPM and Enterprise Configurations; the address of
 * the HRI Server, the LPA Proxy and Device Change Configurations, which this card never holds, are ignored as absent.
 */
static bool deletes(urdos_es6_update *u, urdos_der_tag tag)
{
    switch (tag) {
    case TAG_ICON_TYPE:
        u->remove |= URDOS_ES10_HAS_ICON_TYPE;
        return true;
    case TAG_ICON:
        u->remove |= URDOS_ES10_HAS_ICON;
        return true;
    case TAG_PPR:
        u->has_ppr = true;
        u->ppr = 0u;
        return true;
    case TAG_NOTIFICATIONS:
        u->remove |= URDOS_ES10_HAS_NOTIFICATIONS;
        return true;
    case TAG_SERVICE_DATA:
        u->remove |= URDOS_ES10_HAS_SERVICE_DATA;
        return true;
    case TAG_RPM_CONFIGURATION:
        u->drop_rpm = true;
        return true;
    case TAG_ENTERPRISE_CONFIGURATION:
        u->drop_enterprise = true;
        return true;
    case TAG_HRI_SERVER_ADDRESS:
    case CONSTRUCTED(28u): /* lprConfiguration */
    case CONSTRUCTED(32u): /* deviceChangeConfiguration */
        return true;
    default:
        return false;
    }
}

/*
 * The concatenated tags of '5C' (ITU-T X.690 (02/2021) clause 8.1.2: one octet, or a first octet with b5 to b1 set and
 * octets with b8 set before the last), each deleted; '6A 80' for a tag cut, one no object of the function has, and one
 * of an object the request also sets ("An object that is to be created or updated by the function SHALL NOT also appear
 * in the list for deletion", page 285; the ICCID of the clause's own words is no member).
 */
static urdos_sw deletion_list(urdos_es6_update *u, const uint8_t *list, uint32_t len, uint32_t set, bool sets_ppr)
{
    uint32_t at = 0u;

    while (at < len) {
        uint8_t first = list[at++];
        uint32_t number = first & 0x1Fu;
        urdos_der_tag tag;

        /* The number in octets of seven bits after a first octet with b5 to b1 set (clause 8.1.2.4); two at most here. */
        if (number == 0x1Fu) {
            unsigned more = 0u;

            number = 0u;
            do {
                if (at == len || ++more > 2u) {
                    return URDOS_SW_INCORRECT_DATA;
                }
                number = (number << 7) | (list[at] & 0x7Fu);
            } while ((list[at++] & 0x80u) != 0u);
        }
        tag = URDOS_DER_TAG(first & 0xE0u, number);
        if ((tag == TAG_PPR && sets_ppr) || !deletes(u, tag)) {
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    return ((u->remove & set) != 0u) ? URDOS_SW_INCORRECT_DATA : URDOS_SW_OK;
}

/* A UTF8String of at most `characters` characters (ITU-T X.680 (02/2021) clause 51.5.4: a SIZE counts characters). */
static bool utf8_within(const uint8_t *s, uint32_t len, size_t characters)
{
    size_t count = 0u;

    return urdos_utf8(s, len, &count) && count <= characters;
}

/* A string member: present with octets, a value to set; present with none, one to delete. */
static void string_member(urdos_es6_update *u, uint32_t bit, const urdos_der_item *item, const uint8_t **value, uint16_t *len)
{
    if (item->length == 0u) {
        u->remove |= bit;
        return;
    }
    u->set |= bit;
    *value = item->value;
    *len = (uint16_t)item->length;
}

urdos_sw urdos_es6_update_decode(const uint8_t *data, size_t len, urdos_es6_update *u)
{
    urdos_es10_profile *v = &u->values;
    urdos_der_item whole;
    urdos_der_item member;
    urdos_der_item icon_type;
    urdos_der_item icon;
    urdos_der_walk w;
    urdos_der_fit fit;
    bool has_icon_type;
    bool has_icon;
    bool has_deletion;
    urdos_der_item deletion;

    memset(u, 0, sizeof(*u));
    memset(&deletion, 0, sizeof(deletion));
    memset(&icon_type, 0, sizeof(icon_type));
    memset(&icon, 0, sizeof(icon));
    fit = urdos_der_in_whole(data, len, TAG_UPDATE_METADATA, &whole);
    if (fit == URDOS_DER_NOT_TYPE) {
        /* One DER value under another tag: no request the ISD-P has (GPCS v2.4 Table 11-90, "Referenced data not found"). */
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (fit != URDOS_DER_FITS) {
        return URDOS_SW_INCORRECT_DATA;
    }
    urdos_der_walk_begin(&w, whole.value, whole.length);
    if (urdos_der_walk_take(&w, TAG_PROVIDER, &member)) {
        if (!utf8_within(member.value, member.length, URDOS_ES10_PROVIDER_CHARACTERS)) {
            return URDOS_SW_INCORRECT_DATA;
        }
        string_member(u, URDOS_ES10_HAS_PROVIDER, &member, &v->provider, &v->provider_len);
    }
    if (urdos_der_walk_take(&w, TAG_NAME, &member)) {
        if (!utf8_within(member.value, member.length, URDOS_ES10_NAME_CHARACTERS)) {
            return URDOS_SW_INCORRECT_DATA;
        }
        string_member(u, URDOS_ES10_HAS_NAME, &member, &v->name, &v->name_len);
    }
    has_icon_type = urdos_der_walk_take(&w, TAG_ICON_TYPE, &icon_type);
    has_icon = urdos_der_walk_take(&w, TAG_ICON, &icon);
    if (urdos_der_walk_take(&w, TAG_PPR, &member)) {
        urdos_der_bits bits;

        /* PprIds is a BIT STRING with named bits: DER has no trailing 0 bit (ITU-T X.690 (02/2021) clause 11.2.2). */
        if (!urdos_der_in_bits(member.value, member.length, true, &bits)) {
            return URDOS_SW_INCORRECT_DATA;
        }
        /* A bit behind the first 32 names a rule no document has; ANDed with the profile's, it changes nothing. */
        u->ppr = urdos_der_bits_mask(bits, NULL);
        u->has_ppr = true;
    }
    if (urdos_der_walk_take(&w, TAG_SERVICE_DATA, &member)) {
        if (member.length == 0u) {
            u->remove |= URDOS_ES10_HAS_SERVICE_DATA;
        } else {
            /* Its type is checked where it is kept (urdos_metadata_update); its length here, against what the card keeps. */
            u->set |= URDOS_ES10_HAS_SERVICE_DATA;
            v->service_data = member.value;
            v->service_data_len = member.length;
        }
    }
    if (urdos_der_walk_take(&w, TAG_FALLBACK_ALLOWED, &member)) {
        /* "As per DER encoding, the field 'fallbackAllowed' cannot be present with an empty value" (SGP.32 v1.3 page 118). */
        if (!urdos_der_in_boolean(member.value, member.length, &v->fallback_allowed)) {
            return URDOS_SW_INCORRECT_DATA;
        }
        u->set |= URDOS_ES10_HAS_FALLBACK_ALLOWED;
    }
    /*
     * A346: SGP.22 v3.1's notificationConfigurationInfo [22] 'B6', replaced whole ("An update always applies
     * to the whole object"; checked where it is kept, urdos_metadata_update), none configured when empty; then
     * tagsForDeletion '5C', applied once the walk is over (deletion_list). In v3.1's type these stand where
     * SGP.32 v1.3's fallbackAllowed does; no type has both (read for every sender, ES6 has no peer version).
     */
    if (urdos_der_walk_take(&w, TAG_NOTIFICATIONS, &member)) {
        if (member.length == 0u) {
            u->remove |= URDOS_ES10_HAS_NOTIFICATIONS;
        } else {
            u->set |= URDOS_ES10_HAS_NOTIFICATIONS;
            v->notifications = member.value;
            v->notifications_len = member.length;
        }
    }
    has_deletion = urdos_der_walk_take(&w, TAG_TAGS_FOR_DELETION, &deletion);
    /* SGP.22 v3.1 clause 5.4.1: an enterpriseConfiguration for a profile that is no Enterprise Profile, '69 85' (none is here). */
    if (urdos_der_walk_take(&w, TAG_ENTERPRISE_CONFIGURATION, &member)) {
        return URDOS_SW_ENTERPRISE_NOT_ALLOWED;
    }
    if (urdos_der_walk_end(&w, MEMBERS_AND_REFUSED, COUNT(MEMBERS_AND_REFUSED), URDOS_DER_AGAIN_BY_TAG, NULL) != URDOS_DER_FITS) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /*
     * "'iconType' and 'icon' SHALL be both present and contain non-empty values, be both present and contain empty values
     * (i.e. TLV objects with length zero), or both be absent." The empty iconType is no INTEGER of DER (the NOTE of the
     * clause): it is taken here as the clause gives it, beside an empty icon only.
     */
    if (has_icon_type != has_icon || (has_icon && ((icon_type.length == 0u) != (icon.length == 0u)))) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (has_icon && icon.length == 0u) {
        u->remove |= URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ICON;
    } else if (has_icon) {
        int64_t type = 0;

        /* IconType ::= INTEGER {jpg(0), png(1)} (SGP.22 v2.7 clause 5.7.15); icon OCTET STRING (SIZE(0..1024)). */
        if (urdos_der_in_integer(icon_type.value, icon_type.length, &type) != URDOS_DER_INTEGER_VALUE || type < URDOS_ES10_ICON_JPG ||
            type > URDOS_ES10_ICON_PNG || icon.length > URDOS_ES10_ICON_MAX) {
            return URDOS_SW_INCORRECT_DATA;
        }
        u->set |= URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ICON;
        v->icon_type = (uint8_t)type;
        v->icon = icon.value;
        v->icon_len = (uint16_t)icon.length;
    }
    if (has_deletion) {
        urdos_sw sw = deletion_list(u, deletion.value, deletion.length, u->set, u->has_ppr);

        if (sw != URDOS_SW_OK) {
            return sw;
        }
    }
    /* "optional but at least one field SHALL be present". */
    if (u->set == 0u && u->remove == 0u && !u->has_ppr && !has_deletion) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* A value of the type that the card cannot keep (urdos/metadata.h: 128 octets, "refused, never cut"). */
    if (v->service_data_len > URDOS_METADATA_SERVICE_DATA_MAX) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    /* "This version of the specification only defines unsetting PPRs ... the pprUpdateControl bit SHALL be set to zero." */
    if (u->has_ppr && (u->ppr & URDOS_ES10_BIT(URDOS_ES10_PPR_UPDATE_CONTROL)) != 0u) {
        return URDOS_SW_FUNCTION_NOT_SUPPORTED;
    }
    v->present = u->set;
    return URDOS_SW_OK;
}

/* ---- the personalization session ---- */

bool urdos_sd_personalising(const urdos_card *card)
{
    return card->isdr.collecting && card->isdr.channel == URDOS_SD_PERSONALISATION_CHANNEL;
}

void urdos_sd_personalisation_end(urdos_card *card)
{
    if (urdos_sd_personalising(card)) {
        urdos_isdr_clear(card);
    }
}

/*
 * Both commands are ES6's, which SGP.22 v2.7 clause 5.4 puts on TS 102 225's secure channel: a secured packet whose
 * cryptographic checksum (or signature) verified. No SCP03 session to the MNO-SD is that channel, whatever its level.
 */
static bool es6_secured(const urdos_sd_call *call)
{
    return call->transport == URDOS_SD_BY_SCP80 && (call->level & URDOS_SCP03_C_MAC) != 0u;
}

/* The slot of the enabled profile; false with none (the default file system, or a card that is a file system alone). */
static bool enabled_slot(const urdos_card *card, uint16_t *slot)
{
    bool enabled = false;

    return card->platform != NULL && urdos_platform_current(card->platform, slot, &enabled) && enabled;
}

urdos_sw urdos_sd_install_personalisation(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp)
{
    uint16_t slot = 0u;
    uint8_t aid_len;

    resp->len = 0u;
    /* GPCS v2.4 clause 11.11.1: an INSTALL [for personalization] ends the session that was there, a new one or none follows. */
    urdos_sd_personalisation_end(card);
    if (cmd->p1 != P1_FOR_PERSONALIZATION) {
        /* Another role of Table 11-41, or one in more than one command: not this function's. */
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (!es6_secured(call)) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    if (cmd->p2 != P2_NO_INFORMATION) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* Table 11-47: '00', '00', the AID's length and the AID, '00', '00', '00'; anything else is "Incorrect parameters in data field". */
    if (cmd->data == NULL || cmd->data_len < 3u + AID_MIN + 3u || cmd->data[0] != 0u || cmd->data[1] != 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    aid_len = cmd->data[2];
    if (aid_len < AID_MIN || aid_len > AID_MAX || cmd->data_len != 3u + aid_len + 3u || cmd->data[3u + aid_len] != 0u ||
        cmd->data[4u + aid_len] != 0u || cmd->data[5u + aid_len] != 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /*
     * CIC v2.1 clause 5.8.8 (page 62), after the format of the data field and before its AID: "If the Security Domain
     * processing this command does not have the Trusted Path privilege, a response of '6985' shall be returned". The
     * MNO-SD a profile package makes has it (urdos/privilege.h: every domain), so SGP.22 v2.7 clause 5.4.1's "the eUICC
     * SHALL allow the MNO-SD to receive this command sequence" meets this rule on every profile the card installs. A
     * domain whose record does not read (no profile enabled: the default file system has none) has no ISD-P to
     * personalise: "Referenced data not found", as below; the transports reach only a domain that has one.
     */
    {
        urdos_fs *fs = urdos_domain_fs(card, call->platform);
        urdos_sd me;

        if (fs == NULL || !urdos_sd_read(fs, call->domain, &me)) {
            return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
        if (!urdos_privilege_held(me.privileges, (uint32_t)URDOS_PRIV_TRUSTED_PATH)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    /*
     * The one Application this card personalises: the ISD-P of the enabled profile under its reserved AID, through its
     * MNO-SD (SGP.22 v2.7 clause 5.4.1: "the eUICC SHALL allow the MNO-SD to receive this command sequence"). A
     * supplementary domain, another AID, a card with no enabled profile: "Referenced data not found" (Table 11-55).
     */
    if (call->domain != MNO_SD || aid_len != AID_MAX || memcmp(&cmd->data[3], RESERVED_ISD_P, AID_MAX) != 0 || !enabled_slot(card, &slot)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* Clause 11.5.3.1: "a single byte of '00' shall be returned indicating that no additional data is present". */
    if (call->response_room < 1u) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    urdos_isdr_clear(card);
    card->isdr.collecting = true;
    card->isdr.channel = URDOS_SD_PERSONALISATION_CHANNEL;
    card->isdr.case3 = true;
    card->isdr.next_block = 0u;
    resp->buf[0] = 0x00u;
    resp->len = 1u;
    return URDOS_SW_OK;
}

/*
 * The request whole: decoded, checked against the profile as it stands, then the metadata's members replaced and the
 * registry's rules ANDed (clause 5.4.1: "Each PPR bit of a Profile SHALL be logically ANDed with the corresponding bit
 * of the UpdateMetadataRequest"). Every refusal comes before the first write; a write that fails after another dooms
 * the transaction, so that the metadata "SHALL remain unchanged".
 */
static urdos_sw update(urdos_card *card)
{
    urdos_platform *platform = card->platform;
    urdos_es6_update u;
    urdos_profile_about about;
    urdos_es10_profile stored;
    urdos_platform_error error;
    uint16_t slot = 0u;
    uint8_t ppr;
    urdos_sw sw = urdos_es6_update_decode(card->isdr.request, card->isdr.request_len, &u);

    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (!enabled_slot(card, &slot) || !urdos_platform_profile_about(platform, slot, &about)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    memset(&stored, 0, sizeof(stored));
    if (urdos_metadata_read(platform, slot, URDOS_ES10_HAS_ECALL | URDOS_ES10_HAS_FALLBACK_ATTRIBUTE | URDOS_ES10_HAS_FALLBACK_ALLOWED, &stored,
                            NULL, 0u) != URDOS_PLATFORM_OK) {
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    if ((u.set & URDOS_ES10_HAS_FALLBACK_ALLOWED) != 0u) {
        /* SGP.32 v1.3 clause 5.4.2: TRUE for a profile whose ecallIndication is TRUE, '6A 80' ... */
        if (u.values.fallback_allowed && stored.ecall) {
            return URDOS_SW_INCORRECT_DATA;
        }
        /* ... FALSE for one whose fallbackAllowed and fallbackAttribute are TRUE, '6A 89'. */
        if (!u.values.fallback_allowed && stored.fallback_allowed && stored.fallback_attribute) {
            return URDOS_SW_FALLBACK_ATTRIBUTE_SET;
        }
    }
    /* A profile the registry has no rules for (one never described) has none to unset. */
    ppr = (u.has_ppr && about.described) ? (uint8_t)(about.ppr & u.ppr) : about.ppr;
    if ((u.set | u.remove) != 0u) {
        error = urdos_metadata_update(platform, slot, &u.values, u.set, u.remove);
        if (error == URDOS_PLATFORM_ERR_FULL) {
            return URDOS_SW_NOT_ENOUGH_MEMORY;
        }
        if (error == URDOS_PLATFORM_ERR_PARAMETER) {
            /* A member that is no value of its type: the service data's VendorSpecificExtension is checked there. */
            return URDOS_SW_INCORRECT_DATA;
        }
        if (error != URDOS_PLATFORM_OK) {
            return URDOS_SW_EXEC_MEMORY_UNCHANGED;
        }
    }
    /* A346: the objects tagsForDeletion names that are kept beside the metadata; none there is no failure. */
    if ((u.drop_rpm && urdos_rpm_configuration_store(platform, slot, NULL, 0u) != URDOS_PLATFORM_OK) ||
        (u.drop_enterprise && urdos_enterprise_keep(platform, slot, NULL) != URDOS_PLATFORM_OK)) {
        urdos_tx_doom(&platform->tx);
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    if (ppr != about.ppr && urdos_platform_profile_describe(platform, slot, about.iccid, about.profile_class, ppr) != URDOS_PLATFORM_OK) {
        /* The metadata may be written already: the change goes whole. */
        urdos_tx_doom(&platform->tx);
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    /* No notification is owed: NotificationEvent names install, enable, disable and delete alone (SGP.22 v2.7 clause 5.5.3, page 181). */
    return URDOS_SW_OK;
}

/* ---- STORE DATA processed by the domain itself, and PUT KEY's chain beside it ---- */

/* GPCS v2.4 Table 11-11: b8 set is a GlobalPlatform command. */
#define CLA_PROPRIETARY 0x80u
#define BLOCK_LAST_NUMBER 0xFFu

urdos_sd_perso *urdos_sd_perso_of(urdos_card *card)
{
    urdos_sd_perso *ctx = &card->perso.ctx;

    if (ctx->buf != card->perso.buf) {
        urdos_sd_perso_init(ctx, card->perso.buf, (uint16_t)sizeof(card->perso.buf));
    }
    return ctx;
}

void urdos_sd_perso_clear(urdos_card *card)
{
    urdos_sd_perso_end(urdos_sd_perso_of(card));
}

void urdos_sd_perso_channel_end(urdos_card *card, uint8_t channel)
{
    urdos_sd_perso *ctx = urdos_sd_perso_of(card);

    if (ctx->kind != URDOS_SD_PERSO_NONE && ctx->channel == channel) {
        urdos_sd_perso_end(ctx);
    }
}

#define INS_GET_RESPONSE 0xC0u
#define INS_INITIALIZE_SECURITY 0x2Eu

void urdos_sd_perso_apdu(urdos_card *card, uint8_t channel, uint8_t ins, int row)
{
    urdos_sd_perso *ctx = urdos_sd_perso_of(card);

    if ((ins == INS_GET_RESPONSE && ctx->kind != URDOS_SD_PERSO_NONE && ctx->channel == channel) || urdos_sd_chain_pso(ctx, ins)) {
        return;
    }
    /* INITIALIZE SECURITY goes on with the next INITIALIZE SECURITY on the channel (its handler checks the rest). */
    if (ins == INS_INITIALIZE_SECURITY && ctx->kind == URDOS_SD_PERSO_INIT_SECURITY && ctx->channel == channel) {
        return;
    }
    urdos_sd_perso_command(card, channel, row);
}

void urdos_sd_perso_command(urdos_card *card, uint8_t channel, int row)
{
    urdos_sd_perso *ctx = urdos_sd_perso_of(card);
    /*
     * A chain is DELETE's, INSTALL's or PUT KEY's; any of the three reaches its handler, which
     * answers '6985' for one that is no continuation, from any channel ("the same command header", GPCS v2.4
     * clause 11.1.5.1); a non-segmented command is the one command being dispatched (core/src/sd_chain.c).
     */
    /* MANAGE ELF UPGRADE's chain (GP Amendment H v1.1 Table 4-2) as DELETE's (row of urdos/elf_upgrade.h). */
    bool chain_row = row == (int)URDOS_RAM_DELETE || row == (int)URDOS_RAM_INSTALL || row == (int)URDOS_RAM_PUT_KEY ||
                     row == (int)URDOS_RAM_COUNT + 1;
    bool goes_on = (ctx->kind == URDOS_SD_PERSO_STORE_DATA && row == (int)URDOS_RAM_STORE_DATA && ctx->channel == channel) ||
                   ((ctx->kind == URDOS_SD_PERSO_CHAIN || ctx->kind == URDOS_SD_PERSO_WHOLE) && chain_row);

    if (ctx->kind != URDOS_SD_PERSO_NONE && !goes_on) {
        urdos_sd_perso_end(ctx);
    }
}

/*
 * The domain's own STORE DATA (GPCS v2.4 clause 11.11, CIC v2.1 clause 5.14). "The STORE DATA command may only be issued
 * within a Secure Channel Session" (CIC v2.1 clause 5.14.1): a C-MAC, as PUT KEY asks. The block numbers "coded
 * sequentially from '00' to 'FF'. If a block number is received out of sequence, a response of '6A86'"; the sequence,
 * and the number with it, ends at the last block, at a refusal ("the selected Security Domain ... rejects a STORE DATA
 * command"), and at the end of the selection or the secure channel (urdos_sd_perso_channel_end).
 */
static urdos_sw store_data_own(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp)
{
    urdos_sd_perso *ctx = urdos_sd_perso_of(card);
    urdos_sd_perso_target t;
    bool last = (cmd->p1 & P1_LAST_BLOCK) != 0u;
    bool ours = ctx->kind == URDOS_SD_PERSO_STORE_DATA && ctx->domain == call->domain && ctx->platform == call->platform &&
                ctx->channel == card->channel;
    uint8_t expected = ours ? ctx->next_block : 0u;
    size_t out_len = 0u;
    urdos_sw sw;

    if (!ours && ctx->kind != URDOS_SD_PERSO_NONE) {
        urdos_sd_perso_end(ctx);
    }
    memset(&t, 0, sizeof(t));
    t.card = card;
    t.fs = urdos_domain_fs(card, call->platform);
    t.domain = call->domain;
    t.platform = call->platform;
    t.issuer = !call->platform && call->domain == MNO_SD;
    t.other_fs = call->platform ? (urdos_card_has_files(card) ? card->fs : NULL) : urdos_domain_fs(card, true);
    t.call = call;
    /* A101: response data (GP Amendment A v1.2 Table 3-33) of a case 4 STORE DATA (GPCS v2.4 Table 11-89 b1). */
    t.out = resp->buf;
    t.out_room = (call->response_room < URDOS_RESPONSE_MAX) ? call->response_room : URDOS_RESPONSE_MAX;
    t.out_len = &out_len;
    t.case4 = (cmd->p1 & P1_CASE_4) != 0u;
    if ((cmd->cla & CLA_PROPRIETARY) == 0u) {
        sw = URDOS_SW_CLA_NOT_SUPPORTED;
    } else if ((call->level & URDOS_SCP03_C_MAC) == 0u || (call->level & URDOS_SCP03_AUTHENTICATED) == 0u) {
        /* A102: GPCS v2.4 Table 11-2, AUTHENTICATED, which an SCP11b session is not (GP Amendment F v1.2 4.7). */
        sw = URDOS_SW_SECURITY_NOT_SATISFIED;
    } else if (t.fs == NULL) {
        sw = URDOS_SW_TECHNICAL_PROBLEM;
    } else if (cmd->p2 != expected || (!last && cmd->p2 == BLOCK_LAST_NUMBER)) {
        sw = URDOS_SW_INCORRECT_P1P2;
    } else if (cmd->data == NULL || cmd->data_len == 0u) {
        sw = URDOS_SW_INCORRECT_DATA;
    } else {
        sw = urdos_sd_perso_data(ctx, &t, cmd->p1, cmd->data, cmd->data_len);
    }
    resp->len = (sw == URDOS_SW_OK) ? (uint16_t)out_len : 0u;
    if (sw != URDOS_SW_OK || last) {
        urdos_sd_perso_end(ctx);
        return sw;
    }
    ctx->kind = URDOS_SD_PERSO_STORE_DATA;
    ctx->domain = call->domain;
    ctx->platform = call->platform;
    ctx->channel = card->channel;
    ctx->next_block = (uint8_t)(cmd->p2 + 1u);
    return URDOS_SW_OK;
}

/*
 * ConnectivityParametersUpdateByOperator (SGP.32 v1.3 clause 5.4.1, pages 115 and 116), the ISD-P's after INSTALL [for
 * personalisation] as UpdateMetadata: "The data field is defined in Table 2 of section 2.4.4, including tag '3A07'", the
 * enabled profile's parameters replaced whole (core/src/connectivity.c, which GetConnectivityParameters reads). Table 11
 * has the last block alone and P2 '00': a '88' behind UpdateMetadata's blocks, or with another block number, is refused
 * as a block out of sequence (GPCS v2.4 clause 11.11.2.2).
 */
static urdos_sw connectivity_update(urdos_card *card, const urdos_command *cmd)
{
    uint16_t slot = 0u;

    if (cmd->p2 != 0u || card->isdr.request_len != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->data == NULL || cmd->data_len == 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (!enabled_slot(card, &slot)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    return urdos_connectivity_update(card->platform, slot, cmd->data, cmd->data_len);
}

/*
 * A252: a STORE DATA of a personalization session whose Target Application is an applet (GPCS v2.4 clause 11.11.1;
 * Annex A.1.11, page 242): "The Security Domain shall unwrap the STORE DATA command according to the Current Security
 * Level" (the transport has: `cmd` is the command its secure channel gave, data in clear, MAC gone) and forwards it
 * whole, header and data, to the applet's processData (Personalization's where implemented, else Application's,
 * urdos_applet_rt_process_data); "For an ISO case 3 command ... an error shall be returned if the Target Application
 * indicates that response data is available", '6A86' (clause 11.11.3.1). The session ends with the last block, a
 * refusal of the domain's, or the applet's ("by throwing an exception other than 9000 and 61xx"). The applet's writes
 * are the command's, in the store's transaction of the command (a power cut takes them all or none).
 */
static urdos_sw store_data_applet(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp)
{
    uint8_t command[5u + 255u];
    uint16_t room = (call->response_room < URDOS_RESPONSE_MAX) ? call->response_room : (uint16_t)URDOS_RESPONSE_MAX;
    uint16_t out_len = 0u;
    uint16_t sw = 0u;
    uint8_t done;
    bool last = (cmd->p1 & P1_LAST_BLOCK) != 0u;

    if ((cmd->cla & CLA_PROPRIETARY) == 0u) {
        sw = URDOS_SW_CLA_NOT_SUPPORTED;
    } else if ((call->level & URDOS_SCP03_C_MAC) == 0u || (call->level & URDOS_SCP03_AUTHENTICATED) == 0u) {
        /* GPCS v2.4 Table 11-2: STORE DATA in a Secure Channel session at AUTHENTICATED, as the domain's own. */
        sw = URDOS_SW_SECURITY_NOT_SATISFIED;
    } else if (cmd->data_len > 255u || (cmd->data_len != 0u && cmd->data == NULL)) {
        sw = URDOS_SW_WRONG_LENGTH;
    } else if (urdos_applet_rt_selection_restricted(card, card->load.perso.owner, card->load.perso.instance)) {
        /*
         * GPCS v2.4 clause 6.7 (page 82), the Trusted Framework's check before it forwards: "The
         * Target Application has no multi-selection restrictions if it is already selected on another
         * logical channel"; clause 7.3.2 (page 88): "in which case personalization would fail". The
         * clause names no status word: '6985' as for the other conditions of the forwarding.
         */
        sw = URDOS_SW_CONDITIONS_NOT_SATISFIED;
    } else {
        /* The unwrapped command message: its CLA without the secure messaging indication (GPCS v2.4 clause 11.1.4). */
        command[0] = (uint8_t)(cmd->cla & (uint8_t)~0x04u);
        command[1] = cmd->ins;
        command[2] = cmd->p1;
        command[3] = cmd->p2;
        command[4] = (uint8_t)cmd->data_len;
        if (cmd->data_len != 0u) {
            memcpy(&command[5], cmd->data, cmd->data_len);
        }
        done = urdos_applet_rt_process_data(card, card->load.perso.owner, card->load.perso.instance, command, (uint16_t)(5u + cmd->data_len), resp->buf,
                                            room, &out_len, &sw);
        if (done == URDOS_APPLET_PROCESS_NONE) {
            /* CIC v2.1 clause 5.8.8.1's refusal, should the instance no longer implement either interface. */
            sw = URDOS_SW_CONDITIONS_NOT_SATISFIED;
        } else if (done != URDOS_APPLET_PROCESS_DONE) {
            sw = 0x6F00u;
        } else if (sw == URDOS_SW_OK && out_len != 0u && (cmd->p1 & P1_CASE_4) == 0u) {
            sw = URDOS_SW_INCORRECT_P1P2;
        }
    }
    resp->len = (sw == URDOS_SW_OK) ? out_len : 0u;
    memset(command, 0, sizeof(command));
    if (last || (sw != URDOS_SW_OK && (sw & 0xFF00u) != 0x6100u)) {
        urdos_sd_personalization_end(card);
    }
    return (urdos_sw)sw;
}

urdos_sw urdos_sd_store_data(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp)
{
    urdos_isdr *isdr = &card->isdr;
    bool last = (cmd->p1 & P1_LAST_BLOCK) != 0u;
    uint8_t target = 0u;
    urdos_sw sw;

    resp->len = 0u;
    /* The session an INSTALL [for personalization] of an access rule application began (core/src/ara.c). */
    if (card->load.perso.ara && urdos_sd_personalization_target(card, (uint8_t)call->transport, card->channel, call->domain, call->platform, &target)) {
        return urdos_ara_store_data(card, call, cmd, resp);
    }
    /* A252: the session an INSTALL [for personalization] of an applet began (GPCS v2.4 clause 11.11.1). */
    if (card->load.perso.applet && urdos_sd_personalization_target(card, (uint8_t)call->transport, card->channel, call->domain, call->platform, &target)) {
        return store_data_applet(card, call, cmd, resp);
    }
    /*
     * GPCS v2.4 clause 11.11.1: "Any STORE DATA command received out of such a
     * personalization session shall be processed by the Security Domain itself";
     * a supplementary domain's command leaves the MNO-SD's session alone.
     */
    if (call->platform || call->domain != MNO_SD || !urdos_sd_personalising(card)) {
        return store_data_own(card, call, cmd, resp);
    }
    /* From here every refusal ends the session: "the selected Security Domain ... rejects a STORE DATA command". */
    if (!es6_secured(call)) {
        sw = URDOS_SW_SECURITY_NOT_SATISFIED;
    } else if (cmd->p1 == P1_CONNECTIVITY_UPDATE) {
        sw = connectivity_update(card, cmd);
    } else if ((cmd->p1 & (uint8_t)~P1_LAST_BLOCK) != P1_UPDATE_METADATA) {
        /* Table 34 whole: case 4, encryption, DGI (ConnectivityParametersUpdateByOperator's '88' alone, above), an RFU bit. */
        sw = URDOS_SW_INCORRECT_P1P2;
    } else if (cmd->data_len == 0u || cmd->data == NULL) {
        sw = URDOS_SW_WRONG_LENGTH;
    } else if (cmd->p2 != isdr->next_block) {
        /* GPCS v2.4 clause 11.11.2.2: the block numbers "coded sequentially from '00' to 'FF'". */
        sw = URDOS_SW_INCORRECT_P1P2;
    } else if (cmd->data_len > URDOS_ISDR_REQUEST_MAX - isdr->request_len) {
        sw = URDOS_SW_NOT_ENOUGH_MEMORY;
    } else if (!last && cmd->p2 == 0xFFu) {
        /* The block number is one octet: a 257th block is none. */
        sw = URDOS_SW_INCORRECT_P1P2;
    } else {
        memcpy(&isdr->request[isdr->request_len], cmd->data, cmd->data_len);
        isdr->request_len = (uint16_t)(isdr->request_len + cmd->data_len);
        if (!last) {
            isdr->next_block = (uint8_t)(cmd->p2 + 1u);
            return URDOS_SW_OK;
        }
        /* "the STORE DATA command indicating P1.b8=1 (last block) has been processed" ends the session, whatever it gave. */
        sw = update(card);
    }
    urdos_isdr_clear(card);
    return sw;
}
