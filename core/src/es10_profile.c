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
 * UrdOS: the ES10 codec of profiles and notifications (core/include/urdos/es10_profile.h).
 *
 * The tags are those of RSPDefinitions under AUTOMATIC TAGS: a member list in which no member is written with a tag gets
 * [0], [1], ... in its order, and a list with one written tag gets none (ITU-T X.680 (02/2021) clauses 25.3 and 25.10,
 * 29.2 for a CHOICE); a tag on an untagged CHOICE or on an open type is explicit, every other is implicit (clause 31.2.7).
 * Each tag below was held against what asn1tools encodes from the modules (tools/vectors/es10_profile.py).
 *
 * Nothing here is secret: a transaction identifier, a signature and a certificate are all sent in the clear, so
 * nothing is wiped.
 */
#include <string.h>

#include "urdos/enterprise.h"
#include "urdos/es10_profile.h"

/*
 * A member behind the last one a SEQUENCE names: passed over (1) or refused (0). SGP.22 v2.7 clause 2.4a declares
 * EXTENSIBILITY IMPLIED and says in the same clause that "the requirement on extensibility SHALL not apply to the
 * eUICC", so both are allowed; the one place that decides is walk_close().
 */
#define PASS_UNKNOWN_MEMBERS 1

/* Universal tag numbers (ITU-T X.680 (02/2021) clause 8.4, Table 1) beside those urdos/package.h has. */
#define UNIVERSAL_OCTET_STRING 4u
#define UNIVERSAL_UTF8_STRING 12u

#define APPLICATION(number) URDOS_DER_TAG(0x40u, number)
#define CONTEXT(number) URDOS_DER_TAG(URDOS_DER_CONTEXT, number)
#define CONSTRUCTED(number) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, number)

#define TAG_SEQUENCE URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE)
#define TAG_OCTET_STRING URDOS_DER_TAG(URDOS_DER_UNIVERSAL, UNIVERSAL_OCTET_STRING)
#define TAG_UTF8_STRING URDOS_DER_TAG(URDOS_DER_UNIVERSAL, UNIVERSAL_UTF8_STRING)
#define TAG_OBJECT_IDENTIFIER URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_OBJECT_IDENTIFIER)
/* SGP.22 v2.7 Annex J and the types: '4F', '5A', '5C', '5D', '5F37', 'E3'. */
#define TAG_AID APPLICATION(15u)
#define TAG_ICCID APPLICATION(26u)
#define TAG_TAG_LIST APPLICATION(28u)
#define TAG_IOT_TAG_LIST APPLICATION(29u)
#define TAG_SIGNATURE APPLICATION(55u)
#define TAG_PROFILE_INFO URDOS_DER_TAG(URDOS_DER_PRIVATE | 0x20u, 3u)
/* 'BF25', 'BF27', 'BF28', 'BF29', 'BF2B', 'BF2D', 'BF2F', 'BF30' to 'BF33', 'BF37'; 'BF51' of SGP.32 v1.3 clause 2.11.2.1. */
#define TAG_STORE_METADATA CONSTRUCTED(37u)
#define TAG_PIR_DATA CONSTRUCTED(39u)
#define TAG_LIST_NOTIFICATION CONSTRUCTED(40u)
#define TAG_SET_NICKNAME CONSTRUCTED(41u)
#define TAG_RETRIEVE_NOTIFICATIONS CONSTRUCTED(43u)
#define TAG_PROFILE_INFO_LIST CONSTRUCTED(45u)
#define TAG_NOTIFICATION_METADATA CONSTRUCTED(47u)
#define TAG_NOTIFICATION_SENT CONSTRUCTED(48u)
#define TAG_ENABLE_PROFILE CONSTRUCTED(49u)
#define TAG_DISABLE_PROFILE CONSTRUCTED(50u)
#define TAG_DELETE_PROFILE CONSTRUCTED(51u)
#define TAG_PIR CONSTRUCTED(55u)
#define TAG_PACKAGE_RESULT CONSTRUCTED(81u)

/* DpProprietaryData with its tag and length is at most 128 octets (SGP.22 v2.7 clause 5.5.2): 'B8' and one length octet before the content. */
#define DP_DATA_CONTENT_MAX (URDOS_ES10_DP_PROPRIETARY_DATA_MAX - 2u)

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

static const urdos_der_tag member_tags[URDOS_ES10_MEMBER_COUNT] = {
#define MEMBER_TAG(name, form, number, text, sgp22, psmo) URDOS_DER_TAG(form, number),
    URDOS_ES10_PROFILE_MEMBERS(MEMBER_TAG)
#undef MEMBER_TAG
};

#define MEMBER_SGP22(name, form, number, text, sgp22, psmo) | ((sgp22) ? (uint32_t)URDOS_ES10_HAS_##name : 0u)
#define MEMBER_PSMO(name, form, number, text, sgp22, psmo) | ((psmo) ? (uint32_t)URDOS_ES10_HAS_##name : 0u)
const uint32_t urdos_es10_members_default = 0u URDOS_ES10_PROFILE_MEMBERS(MEMBER_SGP22);
const uint32_t urdos_es10_members_default_psmo = 0u URDOS_ES10_PROFILE_MEMBERS(MEMBER_PSMO);
#undef MEMBER_SGP22
#undef MEMBER_PSMO

/* ---- the values of single types ---- */

static urdos_es10_status status_of(urdos_der_fit fit)
{
    switch (fit) {
    case URDOS_DER_FITS:
        return URDOS_ES10_FINE;
    case URDOS_DER_NOT_DER:
        return URDOS_ES10_NOT_DER;
    case URDOS_DER_NOT_TYPE:
    default:
        return URDOS_ES10_NOT_TYPE;
    }
}

/*
 * An INTEGER of DER (urdos_der_in_integer). `held` says whether it is one of 0 to 2^32 - 1, the only ones a counter or
 * an enumeration of the card has.
 */
static urdos_es10_status integer(const urdos_der_item *item, uint32_t *value, bool *held)
{
    int64_t number = 0;
    urdos_der_integer verdict = urdos_der_in_integer(item->value, item->length, &number);

    *value = 0u;
    if (verdict == URDOS_DER_INTEGER_NOT_DER) {
        return URDOS_ES10_NOT_DER;
    }
    *held = verdict == URDOS_DER_INTEGER_VALUE && number >= 0 && number <= (int64_t)0xFFFFFFFFu;
    if (*held) {
        *value = (uint32_t)number;
    }
    return URDOS_ES10_FINE;
}

/* A BOOLEAN of DER (urdos_der_in_boolean). */
static urdos_es10_status boolean(const urdos_der_item *item, bool *value)
{
    return urdos_der_in_boolean(item->value, item->length, value) ? URDOS_ES10_FINE : URDOS_ES10_NOT_DER;
}

/*
 * A BIT STRING with named bits, in DER (urdos_der_in_bits). Named bit n becomes 1 << n; a string of more than 32 bits
 * is one no type of this file has.
 */
static urdos_es10_status bit_string(const urdos_der_item *item, uint32_t *mask)
{
    urdos_der_bits bits;
    bool beyond = false;
    uint32_t read;

    *mask = 0u;
    if (!urdos_der_in_bits(item->value, item->length, true, &bits)) {
        return URDOS_ES10_NOT_DER;
    }
    read = urdos_der_bits_mask(bits, &beyond);
    if (beyond) {
        return URDOS_ES10_NOT_TYPE;
    }
    *mask = read;
    return URDOS_ES10_FINE;
}

/*
 * A UTF8String of at most `characters` characters (urdos_utf8): a SIZE constraint counts characters (ITU-T X.680
 * (02/2021) clause 51.5.4).
 */
static bool utf8(const uint8_t *s, uint32_t len, uint32_t characters)
{
    size_t count = 0u;

    return urdos_utf8(s, len, &count) && count <= characters;
}

/* A string with no bound of its own: as many characters as it has octets at most. */
#define UTF8_ANY 0xFFFFFFFFu

/* ---- the members of a constructed value, one after the other ---- */

/*
 * Behind the last member the type names: nothing, or members nobody names, where the extension marker of the SEQUENCE
 * is (urdos_der_walk_end). A member the type does name is out of its place or there twice, and is refused, in the
 * form the type has it or in the other one (ITU-T X.690 (02/2021) clause 8.1.2: the tag is its class and number): a
 * filter under the wrong form is not read as no filter.
 */
static urdos_es10_status walk_close(urdos_der_walk *w, const urdos_der_tag *named, size_t count)
{
    bool extended = false;
    urdos_es10_status status = status_of(urdos_der_walk_end(w, named, count, URDOS_DER_AGAIN_BY_TAG, &extended));

    if (status == URDOS_ES10_FINE && extended && PASS_UNKNOWN_MEMBERS == 0) {
        return URDOS_ES10_NOT_TYPE;
    }
    return status;
}

/* The request: one value of this tag and nothing behind it. */
static urdos_es10_status outer(const uint8_t *data, size_t len, urdos_der_tag tag, urdos_der_item *item)
{
    return status_of(urdos_der_in_whole(data, len, tag, item));
}

/* The one value inside an explicit tag (a CHOICE under a tag, an open type): no value and two values are not the type. */
static urdos_es10_status single(const uint8_t *content, size_t len, urdos_der_item *inner)
{
    return status_of(urdos_der_in_single(content, len, inner));
}

/* The profileIdentifier CHOICE of clauses 5.7.16 to 5.7.18: isdpAid '4F' (OctetTo16) or iccid '5A'. */
static urdos_es10_status identifier(const urdos_der_item *item, uint8_t *by, const uint8_t **id, uint8_t *id_len)
{
    if (item->tag == TAG_AID && item->length >= 1u && item->length <= URDOS_ES10_AID_MAX) {
        *by = URDOS_ES10_BY_AID;
    } else if (item->tag == TAG_ICCID && item->length == URDOS_ES10_ICCID) {
        *by = URDOS_ES10_BY_ICCID;
    } else {
        return URDOS_ES10_NOT_TYPE;
    }
    *id = item->value;
    *id_len = (uint8_t)item->length;
    return URDOS_ES10_FINE;
}

/* ---- the nested members of a profile ---- */

urdos_der_in_status urdos_es10_notification_config_next(const uint8_t *content, size_t len, size_t *at, uint32_t *events,
                                                        const uint8_t **address, uint32_t *address_len)
{
    static const urdos_der_tag named[] = { CONTEXT(0u), CONTEXT(1u) };
    urdos_der_item entry;
    urdos_der_item member;
    urdos_der_walk w;
    urdos_der_in_status status = urdos_der_in_next(content, len, at, &entry);

    if (status != URDOS_DER_IN_ITEM) {
        return status;
    }
    if (entry.tag != TAG_SEQUENCE) {
        return URDOS_DER_IN_BAD;
    }
    urdos_der_walk_begin(&w, entry.value, entry.length);
    if (!urdos_der_walk_take(&w, CONTEXT(0u), &member) || bit_string(&member, events) != URDOS_ES10_FINE) {
        return URDOS_DER_IN_BAD;
    }
    if (!urdos_der_walk_take(&w, CONTEXT(1u), &member) || !utf8(member.value, member.length, UTF8_ANY)) {
        return URDOS_DER_IN_BAD;
    }
    *address = member.value;
    *address_len = member.length;
    return (walk_close(&w, named, COUNT(named)) == URDOS_ES10_FINE) ? URDOS_DER_IN_ITEM : URDOS_DER_IN_BAD;
}

static bool notifications_fine(const uint8_t *content, size_t len)
{
    size_t at = 0u;
    uint32_t events;
    const uint8_t *address;
    uint32_t address_len;
    urdos_der_in_status status;

    do {
        status = urdos_es10_notification_config_next(content, len, &at, &events, &address, &address_len);
    } while (status == URDOS_DER_IN_ITEM);
    return status == URDOS_DER_IN_END;
}

bool urdos_es10_operator_id_decode(const uint8_t *content, size_t len, urdos_es10_operator_id *id)
{
    static const urdos_der_tag named[] = { CONTEXT(0u), CONTEXT(1u), CONTEXT(2u) };
    urdos_der_item member;
    urdos_der_walk w;

    memset(id, 0, sizeof(*id));
    urdos_der_walk_begin(&w, content, len);
    if (!urdos_der_walk_take(&w, CONTEXT(0u), &member) || member.length != URDOS_ES10_MCC_MNC) {
        return false;
    }
    id->mcc_mnc = member.value;
    if (urdos_der_walk_take(&w, CONTEXT(1u), &member)) {
        id->gid1 = member.value;
        id->gid1_len = member.length;
    }
    if (urdos_der_walk_take(&w, CONTEXT(2u), &member)) {
        id->gid2 = member.value;
        id->gid2_len = member.length;
    }
    return walk_close(&w, named, COUNT(named)) == URDOS_ES10_FINE;
}

void urdos_es10_operator_id_encode(urdos_der_out *out, const urdos_es10_operator_id *id)
{
    if (id->mcc_mnc == NULL) {
        urdos_der_out_refuse(out);
        return;
    }
    if (id->gid2 != NULL) {
        urdos_der_out_value(out, CONTEXT(2u), id->gid2, id->gid2_len);
    }
    if (id->gid1 != NULL) {
        urdos_der_out_value(out, CONTEXT(1u), id->gid1, id->gid1_len);
    }
    urdos_der_out_value(out, CONTEXT(0u), id->mcc_mnc, URDOS_ES10_MCC_MNC);
}

static bool owner_fine(const uint8_t *content, size_t len)
{
    urdos_es10_operator_id id;

    return urdos_es10_operator_id_decode(content, len, &id);
}

/* DpProprietaryData: dpOid, and "additional data objects defined by the SM-DP+ MAY follow" (SGP.22 v2.7 clause 5.5.2). */
static bool dp_data_fine(const uint8_t *content, size_t len)
{
    urdos_der_item member;
    urdos_der_walk w;

    if (len > DP_DATA_CONTENT_MAX) {
        return false;
    }
    urdos_der_walk_begin(&w, content, len);
    if (!urdos_der_walk_take(&w, CONTEXT(0u), &member) || !urdos_der_in_oid(member.value, member.length)) {
        return false;
    }
    return urdos_der_walk_end(&w, NULL, 0u, URDOS_DER_AGAIN_BY_TAG, NULL) == URDOS_DER_FITS;
}

/*
 * VendorSpecificExtension (SGP.22 v2.7 clause 5.5.3): SEQUENCE OF SEQUENCE { vendorOid [0], vendorSpecificData [1] },
 * the data an open type, so one value of any kind under an explicit tag.
 */
static bool vendor_fine(const uint8_t *content, size_t len)
{
    static const urdos_der_tag named[] = { CONTEXT(0u), CONSTRUCTED(1u) };
    size_t at = 0u;
    urdos_der_item entry;
    urdos_der_item member;
    urdos_der_item inner;
    urdos_der_in_status status;
    urdos_der_walk w;

    for (;;) {
        status = urdos_der_in_next(content, len, &at, &entry);
        if (status != URDOS_DER_IN_ITEM) {
            return status == URDOS_DER_IN_END;
        }
        if (entry.tag != TAG_SEQUENCE) {
            return false;
        }
        urdos_der_walk_begin(&w, entry.value, entry.length);
        if (!urdos_der_walk_take(&w, CONTEXT(0u), &member) || !urdos_der_in_oid(member.value, member.length)) {
            return false;
        }
        if (!urdos_der_walk_take(&w, CONSTRUCTED(1u), &member) || single(member.value, member.length, &inner) != URDOS_ES10_FINE) {
            return false;
        }
        if (walk_close(&w, named, COUNT(named)) != URDOS_ES10_FINE) {
            return false;
        }
    }
}

/* ---- GetProfilesInfo ---- */

/*
 * The members a tag list names. Its value is tags one after the other "without delimitation" (SGP.22 v2.7 clause
 * 5.7.15): each is held against the identifier octets the writer makes of a member's tag, so no tag is read here. An
 * identifier says its own length, so two members never both fit. A tag of no member, or a cut one: false.
 */
/* The identifier octets of the rows of URDOS_ES10_V3_PROFILE_TAGS: one or two, as SGP.22 v3.1 clause 5.7.15 writes them. */
static const uint8_t V3_TAGS[URDOS_ES10_V3_TAG_COUNT][3] = {
#define URDOS_ES10_V3_TAG_ROW(name, first, second, length, text) { (length), (first), (second) },
    URDOS_ES10_V3_PROFILE_TAGS(URDOS_ES10_V3_TAG_ROW)
#undef URDOS_ES10_V3_TAG_ROW
};

/* A tag of SGP.22 v3.1 at the start of what is left of the list: its row and its length, or false. */
static bool v3_tag(const uint8_t *at, uint32_t left, unsigned *row, uint32_t *length)
{
    unsigned i;

    for (i = 0u; i < URDOS_ES10_V3_TAG_COUNT; i++) {
        uint32_t n = V3_TAGS[i][0];

        if (n <= left && at[0] == V3_TAGS[i][1] && (n == 1u || at[1] == V3_TAGS[i][2])) {
            *row = i;
            *length = n;
            return true;
        }
    }
    return false;
}

static bool tag_list_members(const uint8_t *list, uint32_t len, bool v3, uint32_t *members, uint32_t *v3_members)
{
    uint32_t at = 0u;

    *members = 0u;
    *v3_members = 0u;
    while (at < len) {
        unsigned i;
        bool found = false;
        unsigned row = 0u;
        uint32_t n3 = 0u;

        /* A v3 peer's tag of SGP.22 v3.1 clause 5.7.15; a v2 peer's is no member, as before. */
        if (v3 && v3_tag(&list[at], len - at, &row, &n3)) {
            *v3_members |= 1u << row;
            at += n3;
            continue;
        }

        for (i = 0u; i < URDOS_ES10_MEMBER_COUNT && !found; i++) {
            uint8_t head[8];
            urdos_der_out o;
            size_t n = 0u;
            const uint8_t *octets;

            urdos_der_out_begin(&o, head, sizeof(head));
            urdos_der_out_head(&o, member_tags[i], urdos_der_out_mark(&o));
            octets = urdos_der_out_data(&o, &n);
            /* The identifier, and after it the one length octet of a value of nothing. */
            if (octets != NULL && n >= 2u && n - 1u <= len - at && memcmp(&list[at], octets, n - 1u) == 0) {
                *members |= 1u << i;
                at += (uint32_t)(n - 1u);
                found = true;
            }
        }
        if (!found) {
            return false;
        }
    }
    return true;
}

urdos_es10_status urdos_es10_profiles_decode(const uint8_t *data, size_t len, uint32_t default_members,
                                             urdos_es10_profiles_request *request)
{
    return urdos_es10_profiles_decode_peer(data, len, default_members, false, request);
}

urdos_es10_status urdos_es10_profiles_decode_peer(const uint8_t *data, size_t len, uint32_t default_members, bool v3,
                                                  urdos_es10_profiles_request *request)
{
    static const urdos_der_tag named[] = { CONSTRUCTED(0u), TAG_TAG_LIST, TAG_IOT_TAG_LIST };
    urdos_der_item whole;
    urdos_der_item member;
    urdos_der_item choice;
    urdos_der_walk w;
    urdos_es10_status status;

    memset(request, 0, sizeof(*request));
    status = outer(data, len, TAG_PROFILE_INFO_LIST, &whole);
    if (status != URDOS_ES10_FINE) {
        return status;
    }
    urdos_der_walk_begin(&w, whole.value, whole.length);
    if (urdos_der_walk_take(&w, CONSTRUCTED(0u), &member)) {
        /* searchCriteria [0] CHOICE { isdpAid '4F', iccid '5A', profileClass '95' }. */
        status = single(member.value, member.length, &choice);
        if (status != URDOS_ES10_FINE) {
            return status;
        }
        if (choice.tag == CONTEXT(21u)) {
            uint32_t value;
            bool held = false;

            status = integer(&choice, &value, &held);
            if (status != URDOS_ES10_FINE) {
                return status;
            }
            request->by = URDOS_ES10_BY_CLASS;
            request->class_held = held;
            request->class_value = value;
            request->profile_class = (held && value <= URDOS_ES10_CLASS_OPERATIONAL) ? (uint8_t)value : URDOS_ES10_CLASS_NO_PROFILE;
        } else {
            status = identifier(&choice, &request->by, &request->id, &request->id_len);
            if (status != URDOS_ES10_FINE) {
                return status;
            }
        }
    }
    if (urdos_der_walk_take(&w, TAG_TAG_LIST, &member)) {
        request->has_tag_list = true;
        request->tag_list = member.value;
        request->tag_list_len = member.length;
    }
    if (urdos_der_walk_take(&w, TAG_IOT_TAG_LIST, &member)) {
        request->has_iot_tag_list = true;
        request->iot_tag_list = member.value;
        request->iot_tag_list_len = member.length;
    }
    status = walk_close(&w, named, COUNT(named));
    if (status != URDOS_ES10_FINE) {
        return status;
    }
    /*
     * "If neither of the tag lists is present": the default set. A second tag list alone asks for nothing the card
     * names (SGP.32 v1.3 clause 5.9.14: iotSpecificMetadataSupport is '0', the list "need not" be supported).
     */
    if (!request->has_tag_list && !request->has_iot_tag_list) {
        request->members = default_members & (uint32_t)URDOS_ES10_HAS_EVERY;
    } else if (request->has_tag_list && !tag_list_members(request->tag_list, request->tag_list_len, v3, &request->members, &request->v3_members)) {
        request->members = 0u;
        request->v3_members = 0u;
        request->result = URDOS_ES10_PROFILES_INCORRECT_INPUT_VALUES;
        return URDOS_ES10_RESULT;
    }
    return URDOS_ES10_FINE;
}

/* A string member: its octets under `tag` when they are a UTF8String of the size the type allows. */
static void utf8_out(urdos_der_out *out, urdos_der_tag tag, const uint8_t *s, uint32_t len, uint32_t characters)
{
    if (!utf8(s, len, characters)) {
        urdos_der_out_refuse(out);
        return;
    }
    urdos_der_out_value(out, tag, s, len);
}

/* A member whose content is kept as it came: written when it is still a value of its type. */
static void content_out(urdos_der_out *out, urdos_der_tag tag, const uint8_t *content, uint32_t len, bool fine)
{
    if (!fine) {
        urdos_der_out_refuse(out);
        return;
    }
    urdos_der_out_value(out, tag, content, len);
}

void urdos_es10_profiles_add(urdos_der_out *out, const urdos_es10_profile *p, uint32_t members)
{
    uint32_t write = p->present & members & (uint32_t)URDOS_ES10_HAS_EVERY;
    size_t mark = urdos_der_out_mark(out);

    /* The members last to first; each under the tag of its place in the table. */
    if ((write & URDOS_ES10_HAS_IOT) != 0u) {
        /* "is empty in this version of the specification" (SGP.32 v1.3 clause 4.4, NOTE 2). */
        urdos_der_out_value(out, member_tags[URDOS_ES10_MEMBER_IOT], NULL, 0u);
    }
    if ((write & URDOS_ES10_HAS_FALLBACK_ALLOWED) != 0u) {
        urdos_der_out_boolean(out, member_tags[URDOS_ES10_MEMBER_FALLBACK_ALLOWED], p->fallback_allowed);
    }
    /* DEFAULT FALSE: a value equal to the default is not encoded (ITU-T X.690 (02/2021) clause 11.5). */
    if ((write & URDOS_ES10_HAS_FALLBACK_ATTRIBUTE) != 0u && p->fallback_attribute) {
        urdos_der_out_boolean(out, member_tags[URDOS_ES10_MEMBER_FALLBACK_ATTRIBUTE], true);
    }
    if ((write & URDOS_ES10_HAS_ECALL) != 0u) {
        urdos_der_out_boolean(out, member_tags[URDOS_ES10_MEMBER_ECALL], p->ecall);
    }
    /* MEP: enabledOnEsimPort [36] '9F24', behind enterpriseConfiguration [29] (SGP.22 v3.1 ProfileInfo, page 344). */
    if (p->esim_port_set) {
        urdos_der_out_unsigned(out, URDOS_DER_TAG(URDOS_DER_CONTEXT, 36u), p->esim_port);
    }
    /* enterpriseConfiguration [29] behind serviceSpecificDataStoredInEuicc, as kept (SGP.22 v3.1 ProfileInfo). */
    if (p->enterprise != NULL && p->enterprise_len > 0u) {
        urdos_der_out_raw(out, p->enterprise, p->enterprise_len);
    }
    if ((write & URDOS_ES10_HAS_SERVICE_DATA) != 0u) {
        content_out(out, member_tags[URDOS_ES10_MEMBER_SERVICE_DATA], p->service_data, p->service_data_len,
                    vendor_fine(p->service_data, p->service_data_len));
    }
    /*
     * No rule set: no member (SGP.22 v2.7 clause 5.5.3, page 181: it "SHALL not be present for a Profile that has no PPR
     * set", and "If the profilePolicyRules data object is not present, all PPR bits of the Profile SHALL be considered
     * zero"; GetProfilesInfo's "all Profile Policy Rules" of clause 5.7.15 are then none; SGP.23 v1.16 expects it absent).
     */
    if ((write & URDOS_ES10_HAS_PPR) != 0u && p->ppr != 0u) {
        urdos_der_out_bits_mask(out, member_tags[URDOS_ES10_MEMBER_PPR], p->ppr);
    }
    if ((write & URDOS_ES10_HAS_DP_DATA) != 0u) {
        content_out(out, member_tags[URDOS_ES10_MEMBER_DP_DATA], p->dp_data, p->dp_data_len, dp_data_fine(p->dp_data, p->dp_data_len));
    }
    if ((write & URDOS_ES10_HAS_OWNER) != 0u) {
        content_out(out, member_tags[URDOS_ES10_MEMBER_OWNER], p->owner, p->owner_len, owner_fine(p->owner, p->owner_len));
    }
    if ((write & URDOS_ES10_HAS_NOTIFICATIONS) != 0u) {
        content_out(out, member_tags[URDOS_ES10_MEMBER_NOTIFICATIONS], p->notifications, p->notifications_len,
                    notifications_fine(p->notifications, p->notifications_len));
    }
    if ((write & URDOS_ES10_HAS_CLASS) != 0u) {
        if (p->profile_class > URDOS_ES10_CLASS_OPERATIONAL) {
            urdos_der_out_refuse(out);
        }
        urdos_der_out_unsigned(out, member_tags[URDOS_ES10_MEMBER_CLASS], p->profile_class);
    }
    if ((write & URDOS_ES10_HAS_ICON) != 0u) {
        if (p->icon_len > URDOS_ES10_ICON_MAX) {
            urdos_der_out_refuse(out);
        }
        urdos_der_out_value(out, member_tags[URDOS_ES10_MEMBER_ICON], p->icon, p->icon_len);
    }
    if ((write & URDOS_ES10_HAS_ICON_TYPE) != 0u) {
        if (p->icon_type > URDOS_ES10_ICON_PNG) {
            urdos_der_out_refuse(out);
        }
        urdos_der_out_unsigned(out, member_tags[URDOS_ES10_MEMBER_ICON_TYPE], p->icon_type);
    }
    if ((write & URDOS_ES10_HAS_NAME) != 0u) {
        utf8_out(out, member_tags[URDOS_ES10_MEMBER_NAME], p->name, p->name_len, URDOS_ES10_NAME_CHARACTERS);
    }
    if ((write & URDOS_ES10_HAS_PROVIDER) != 0u) {
        utf8_out(out, member_tags[URDOS_ES10_MEMBER_PROVIDER], p->provider, p->provider_len, URDOS_ES10_PROVIDER_CHARACTERS);
    }
    if ((write & URDOS_ES10_HAS_NICKNAME) != 0u) {
        utf8_out(out, member_tags[URDOS_ES10_MEMBER_NICKNAME], p->nickname, p->nickname_len, URDOS_ES10_NICKNAME_CHARACTERS);
    }
    if ((write & URDOS_ES10_HAS_STATE) != 0u) {
        if (p->state > URDOS_ES10_STATE_ENABLED) {
            urdos_der_out_refuse(out);
        }
        urdos_der_out_unsigned(out, member_tags[URDOS_ES10_MEMBER_STATE], p->state);
    }
    if ((write & URDOS_ES10_HAS_AID) != 0u) {
        if (p->aid_len < 1u || p->aid_len > URDOS_ES10_AID_MAX) {
            urdos_der_out_refuse(out);
        }
        urdos_der_out_value(out, member_tags[URDOS_ES10_MEMBER_AID], p->aid, p->aid_len);
    }
    if ((write & URDOS_ES10_HAS_ICCID) != 0u) {
        urdos_der_out_value(out, member_tags[URDOS_ES10_MEMBER_ICCID], p->iccid, URDOS_ES10_ICCID);
    }
    urdos_der_out_head(out, TAG_PROFILE_INFO, mark);
}

/* A CHOICE of a list [0] and an error [1] under the function's tag (ProfileInfoListResponse and the two of the notifications). */
static void list_end(urdos_der_out *out, urdos_der_tag function, uint32_t alternative, size_t mark)
{
    urdos_der_out_head(out, CONSTRUCTED(alternative), mark);
    urdos_der_out_head(out, function, mark);
}

static void list_error(urdos_der_out *out, urdos_der_tag function, uint32_t error)
{
    size_t mark = urdos_der_out_mark(out);

    urdos_der_out_unsigned(out, CONTEXT(1u), error);
    urdos_der_out_head(out, function, mark);
}

void urdos_es10_profiles_end(urdos_der_out *out, size_t mark)
{
    list_end(out, TAG_PROFILE_INFO_LIST, 0u, mark);
}

void urdos_es10_profiles_error(urdos_der_out *out, uint32_t error)
{
    static const uint8_t errors[] = {
#define ERROR_VALUE(value, name) (uint8_t)(value),
        URDOS_ES10_PROFILES_ERRORS(ERROR_VALUE)
#undef ERROR_VALUE
    };
    size_t i;
    bool named = false;

    for (i = 0u; i < COUNT(errors); i++) {
        named = named || errors[i] == error;
    }
    if (!named) {
        urdos_der_out_refuse(out);
    }
    list_error(out, TAG_PROFILE_INFO_LIST, error);
}

/* ---- EnableProfile, DisableProfile, DeleteProfile ---- */

typedef struct {
    uint8_t value;
    urdos_sw sw;
} result_row;

static const result_row enable_results[] = {
#define RESULT_ROW(value, name, sw) { (uint8_t)(value), (urdos_sw)(sw) },
    URDOS_ES10_ENABLE_RESULTS(RESULT_ROW)
};
static const result_row disable_results[] = { URDOS_ES10_DISABLE_RESULTS(RESULT_ROW) };
static const result_row delete_results[] = { URDOS_ES10_DELETE_RESULTS(RESULT_ROW) };
/* SGP.22 v3.1's values beside them (urdos/es10_profile.h). */
static const result_row v3_enable_results[] = { URDOS_ES10_V3_ENABLE_RESULTS(RESULT_ROW) };
static const result_row v3_disable_results[] = { URDOS_ES10_V3_DISABLE_RESULTS(RESULT_ROW) };
static const result_row v3_delete_results[] = { URDOS_ES10_V3_DELETE_RESULTS(RESULT_ROW) };
#undef RESULT_ROW

static bool result_status(const result_row *rows, size_t count, uint32_t result, urdos_sw *sw)
{
    size_t i;

    for (i = 0u; i < count; i++) {
        if (rows[i].value == result) {
            *sw = rows[i].sw;
            return true;
        }
    }
    return false;
}

/* A response that is SEQUENCE { result INTEGER }: the one member gets [0]. */
static void result_out(urdos_der_out *out, urdos_der_tag function, uint32_t result, bool named)
{
    size_t mark = urdos_der_out_mark(out);

    if (!named) {
        urdos_der_out_refuse(out);
    }
    urdos_der_out_unsigned(out, CONTEXT(0u), result);
    urdos_der_out_head(out, function, mark);
}

/*
 * EnableProfileRequest and DisableProfileRequest: profileIdentifier [0] CHOICE, refreshFlag [1] BOOLEAN; for EnableProfile
 * (`port`) SGP.22 v3.1's targetEsimPort [2] INTEGER OPTIONAL as well.
 */
static urdos_es10_status state_decode(const uint8_t *data, size_t len, urdos_der_tag function, bool port, urdos_es10_state_request *request)
{
    static const urdos_der_tag named[] = { CONSTRUCTED(0u), CONTEXT(1u), CONTEXT(2u) };
    urdos_der_item whole;
    urdos_der_item member;
    urdos_der_item choice;
    urdos_der_walk w;
    urdos_es10_status status;

    memset(request, 0, sizeof(*request));
    status = outer(data, len, function, &whole);
    if (status != URDOS_ES10_FINE) {
        return status;
    }
    urdos_der_walk_begin(&w, whole.value, whole.length);
    if (!urdos_der_walk_take(&w, CONSTRUCTED(0u), &member)) {
        return (w.state == URDOS_DER_IN_BAD) ? URDOS_ES10_NOT_DER : URDOS_ES10_NOT_TYPE;
    }
    status = single(member.value, member.length, &choice);
    if (status == URDOS_ES10_FINE) {
        status = identifier(&choice, &request->by, &request->id, &request->id_len);
    }
    if (status != URDOS_ES10_FINE) {
        return status;
    }
    if (!urdos_der_walk_take(&w, CONTEXT(1u), &member)) {
        return (w.state == URDOS_DER_IN_BAD) ? URDOS_ES10_NOT_DER : URDOS_ES10_NOT_TYPE;
    }
    status = boolean(&member, &request->refresh);
    if (status != URDOS_ES10_FINE) {
        return status;
    }
    request->target_port = 0xFFu;
    if (port && urdos_der_walk_take(&w, CONTEXT(2u), &member)) {
        uint32_t value = 0u;
        bool held = false;

        status = integer(&member, &value, &held);
        if (status != URDOS_ES10_FINE) {
            return status;
        }
        /* A port beyond 254 is none the card can have (URDOS_MEP_PORTS_MAX is far below; 0xFF is the "absent" of the request). */
        if (!held || value > 0xFEu) {
            return URDOS_ES10_NOT_TYPE;
        }
        request->target_port = (uint8_t)value;
    }
    return walk_close(&w, named, port ? COUNT(named) : COUNT(named) - 1u);
}

urdos_es10_status urdos_es10_enable_decode(const uint8_t *data, size_t len, urdos_es10_state_request *request)
{
    return state_decode(data, len, TAG_ENABLE_PROFILE, true, request);
}

urdos_es10_status urdos_es10_disable_decode(const uint8_t *data, size_t len, urdos_es10_state_request *request)
{
    return state_decode(data, len, TAG_DISABLE_PROFILE, false, request);
}

urdos_es10_status urdos_es10_delete_decode(const uint8_t *data, size_t len, urdos_es10_state_request *request)
{
    urdos_der_item whole;
    urdos_der_item choice;
    urdos_es10_status status;

    memset(request, 0, sizeof(*request));
    /* DeleteProfileRequest ::= [51] CHOICE: the tag is explicit and holds the one alternative. */
    status = outer(data, len, TAG_DELETE_PROFILE, &whole);
    if (status == URDOS_ES10_FINE) {
        status = single(whole.value, whole.length, &choice);
    }
    if (status == URDOS_ES10_FINE) {
        status = identifier(&choice, &request->by, &request->id, &request->id_len);
    }
    return status;
}

void urdos_es10_enable_response(urdos_der_out *out, uint32_t result)
{
    urdos_sw sw;

    result_out(out, TAG_ENABLE_PROFILE, result, urdos_es10_enable_status(result, &sw));
}

void urdos_es10_disable_response(urdos_der_out *out, uint32_t result)
{
    urdos_sw sw;

    result_out(out, TAG_DISABLE_PROFILE, result, urdos_es10_disable_status(result, &sw));
}

void urdos_es10_delete_response(urdos_der_out *out, uint32_t result)
{
    urdos_sw sw;

    result_out(out, TAG_DELETE_PROFILE, result, urdos_es10_delete_status(result, &sw));
}

bool urdos_es10_enable_status(uint32_t result, urdos_sw *sw)
{
    return result_status(enable_results, COUNT(enable_results), result, sw) || result_status(v3_enable_results, COUNT(v3_enable_results), result, sw);
}

bool urdos_es10_disable_status(uint32_t result, urdos_sw *sw)
{
    return result_status(disable_results, COUNT(disable_results), result, sw) || result_status(v3_disable_results, COUNT(v3_disable_results), result, sw);
}

bool urdos_es10_delete_status(uint32_t result, urdos_sw *sw)
{
    return result_status(delete_results, COUNT(delete_results), result, sw) || result_status(v3_delete_results, COUNT(v3_delete_results), result, sw);
}

/* ---- SetNickname ---- */

urdos_es10_status urdos_es10_nickname_decode(const uint8_t *data, size_t len, urdos_es10_nickname_request *request)
{
    static const urdos_der_tag named[] = { TAG_ICCID, CONTEXT(16u) };
    urdos_der_item whole;
    urdos_der_item member;
    urdos_der_walk w;
    urdos_es10_status status;

    memset(request, 0, sizeof(*request));
    status = outer(data, len, TAG_SET_NICKNAME, &whole);
    if (status != URDOS_ES10_FINE) {
        return status;
    }
    urdos_der_walk_begin(&w, whole.value, whole.length);
    if (!urdos_der_walk_take(&w, TAG_ICCID, &member) || member.length != URDOS_ES10_ICCID) {
        return (w.state == URDOS_DER_IN_BAD) ? URDOS_ES10_NOT_DER : URDOS_ES10_NOT_TYPE;
    }
    request->iccid = member.value;
    if (!urdos_der_walk_take(&w, CONTEXT(16u), &member) || !utf8(member.value, member.length, URDOS_ES10_NICKNAME_CHARACTERS)) {
        return (w.state == URDOS_DER_IN_BAD) ? URDOS_ES10_NOT_DER : URDOS_ES10_NOT_TYPE;
    }
    request->nickname = member.value;
    request->nickname_len = (uint16_t)member.length;
    return walk_close(&w, named, COUNT(named));
}

void urdos_es10_nickname_response(urdos_der_out *out, uint32_t result)
{
    result_out(out, TAG_SET_NICKNAME, result,
               result == URDOS_ES10_NICKNAME_OK || result == URDOS_ES10_NICKNAME_ICCID_NOT_FOUND || result == URDOS_ES10_NICKNAME_UNDEFINED_ERROR);
}

/* ---- NotificationMetadata ---- */

void urdos_es10_notification_metadata(urdos_der_out *out, const urdos_es10_notification *n)
{
    size_t mark = urdos_der_out_mark(out);

    if (n->event >= URDOS_ES10_EVENT_COUNT) {
        urdos_der_out_refuse(out);
        return;
    }
    /* seqNumber [0], profileManagementOperation [1], then two members with no tag in the type: UTF8String, and Iccid '5A'. */
    if (n->iccid != NULL) {
        urdos_der_out_value(out, TAG_ICCID, n->iccid, URDOS_ES10_ICCID);
    }
    utf8_out(out, TAG_UTF8_STRING, n->address, n->address_len, UTF8_ANY);
    urdos_der_out_bits_mask(out, CONTEXT(1u), URDOS_ES10_BIT(n->event));
    urdos_der_out_unsigned(out, CONTEXT(0u), n->seq);
    urdos_der_out_head(out, TAG_NOTIFICATION_METADATA, mark);
}

urdos_es10_status urdos_es10_notification_metadata_decode(const uint8_t *data, size_t len, urdos_es10_notification *n)
{
    static const urdos_der_tag named[] = { CONTEXT(0u), CONTEXT(1u), TAG_UTF8_STRING, TAG_ICCID };
    urdos_der_item whole;
    urdos_der_item member;
    urdos_der_walk w;
    urdos_es10_status status;
    uint32_t events = 0u;
    uint8_t event;
    bool held = false;

    memset(n, 0, sizeof(*n));
    status = outer(data, len, TAG_NOTIFICATION_METADATA, &whole);
    if (status != URDOS_ES10_FINE) {
        return status;
    }
    urdos_der_walk_begin(&w, whole.value, whole.length);
    if (!urdos_der_walk_take(&w, CONTEXT(0u), &member)) {
        return (w.state == URDOS_DER_IN_BAD) ? URDOS_ES10_NOT_DER : URDOS_ES10_NOT_TYPE;
    }
    status = integer(&member, &n->seq, &held);
    if (status != URDOS_ES10_FINE) {
        return status;
    }
    if (!held || !urdos_der_walk_take(&w, CONTEXT(1u), &member)) {
        return (w.state == URDOS_DER_IN_BAD) ? URDOS_ES10_NOT_DER : URDOS_ES10_NOT_TYPE;
    }
    status = bit_string(&member, &events);
    if (status != URDOS_ES10_FINE) {
        return status;
    }
    /* "Only one bit SHALL be set to 1" (SGP.22 v2.7 clause 5.7.9), and one of the four the type names. */
    for (event = 0u; event < URDOS_ES10_EVENT_COUNT && events != URDOS_ES10_BIT(event); event++) {
    }
    if (event == URDOS_ES10_EVENT_COUNT) {
        return URDOS_ES10_NOT_TYPE;
    }
    n->event = event;
    if (!urdos_der_walk_take(&w, TAG_UTF8_STRING, &member) || !utf8(member.value, member.length, UTF8_ANY)) {
        return (w.state == URDOS_DER_IN_BAD) ? URDOS_ES10_NOT_DER : URDOS_ES10_NOT_TYPE;
    }
    n->address = member.value;
    n->address_len = member.length;
    if (urdos_der_walk_take(&w, TAG_ICCID, &member)) {
        if (member.length != URDOS_ES10_ICCID) {
            return URDOS_ES10_NOT_TYPE;
        }
        n->iccid = member.value;
    }
    return walk_close(&w, named, COUNT(named));
}

/* ---- the lists of notifications ---- */

/* Does [data, data + len) touch the output's buffer? What is written through is copied, and a copy onto itself is not one. */
static bool in_buffer(const urdos_der_out *out, const uint8_t *data, size_t len)
{
    uintptr_t first = (uintptr_t)(const void *)data;
    uintptr_t buffer = (uintptr_t)(const void *)out->buffer;
    /* A counted or windowed pass holds only `kept` octets of its virtual capacity (urdos/der_out.h). */
    size_t extent = out->partial ? out->kept : out->capacity;

    return out->buffer != NULL && data != NULL && len > 0u && first < buffer + extent && buffer < first + len;
}

/* Octets kept as they were stored, written through: one whole value of one of two tags, and nothing else. */
static void stored_out(urdos_der_out *out, const uint8_t *data, size_t len, urdos_der_tag tag, urdos_der_tag other)
{
    urdos_der_item item;
    urdos_der_fit fit = urdos_der_in_whole(data, len, tag, &item);

    if (in_buffer(out, data, len) || (fit != URDOS_DER_FITS && (fit != URDOS_DER_NOT_TYPE || item.tag != other))) {
        urdos_der_out_refuse(out);
        return;
    }
    urdos_der_out_raw(out, data, len);
}

urdos_es10_status urdos_es10_list_decode(const uint8_t *data, size_t len, urdos_es10_list_request *request)
{
    static const urdos_der_tag named[] = { CONTEXT(1u) };
    urdos_der_item whole;
    urdos_der_item member;
    urdos_der_walk w;
    urdos_es10_status status;

    memset(request, 0, sizeof(*request));
    status = outer(data, len, TAG_LIST_NOTIFICATION, &whole);
    if (status != URDOS_ES10_FINE) {
        return status;
    }
    urdos_der_walk_begin(&w, whole.value, whole.length);
    if (urdos_der_walk_take(&w, CONTEXT(1u), &member)) {
        request->filtered = true;
        status = bit_string(&member, &request->events);
        if (status != URDOS_ES10_FINE) {
            return status;
        }
    }
    return walk_close(&w, named, COUNT(named));
}

void urdos_es10_list_add(urdos_der_out *out, const uint8_t *metadata, size_t len)
{
    stored_out(out, metadata, len, TAG_NOTIFICATION_METADATA, TAG_NOTIFICATION_METADATA);
}

void urdos_es10_list_end(urdos_der_out *out, size_t mark)
{
    list_end(out, TAG_LIST_NOTIFICATION, 0u, mark);
}

void urdos_es10_list_error(urdos_der_out *out, uint32_t error)
{
    if (error != URDOS_ES10_NOTIFICATIONS_UNDEFINED_ERROR) {
        urdos_der_out_refuse(out);
    }
    list_error(out, TAG_LIST_NOTIFICATION, error);
}

urdos_es10_status urdos_es10_retrieve_decode(const uint8_t *data, size_t len, urdos_es10_retrieve_request *request)
{
    static const urdos_der_tag named[] = { CONSTRUCTED(0u) };
    urdos_der_item whole;
    urdos_der_item member;
    urdos_der_item choice;
    urdos_der_walk w;
    urdos_es10_status status;

    memset(request, 0, sizeof(*request));
    status = outer(data, len, TAG_RETRIEVE_NOTIFICATIONS, &whole);
    if (status != URDOS_ES10_FINE) {
        return status;
    }
    urdos_der_walk_begin(&w, whole.value, whole.length);
    /* searchCriteria: no member of the type is written with a tag, so it is [0], explicit around its CHOICE. */
    if (urdos_der_walk_take(&w, CONSTRUCTED(0u), &member)) {
        status = single(member.value, member.length, &choice);
        if (status != URDOS_ES10_FINE) {
            return status;
        }
        if (choice.tag == CONTEXT(0u)) {
            request->by = URDOS_ES10_RETRIEVE_SEQ;
            status = integer(&choice, &request->seq, &request->seq_held);
        } else if (choice.tag == CONTEXT(1u)) {
            request->by = URDOS_ES10_RETRIEVE_EVENTS;
            status = bit_string(&choice, &request->events);
        } else if (choice.tag == CONTEXT(2u)) {
            /* euiccPackageResults [2] NULL (SGP.32 v1.3 clause 5.9.11): no contents octets (ITU-T X.690 (02/2021) clause 8.8.2). */
            request->by = URDOS_ES10_RETRIEVE_PACKAGE_RESULTS;
            status = urdos_der_in_null(choice.value, choice.length) ? URDOS_ES10_FINE : URDOS_ES10_NOT_DER;
        } else {
            status = URDOS_ES10_NOT_TYPE;
        }
        if (status != URDOS_ES10_FINE) {
            return status;
        }
    }
    return walk_close(&w, named, COUNT(named));
}

void urdos_es10_retrieve_add(urdos_der_out *out, const uint8_t *pending, size_t len)
{
    stored_out(out, pending, len, TAG_PIR, TAG_SEQUENCE);
}

void urdos_es10_retrieve_add_signed(urdos_der_out *out, const uint8_t *metadata, size_t metadata_len, const uint8_t *signature,
                                    size_t signature_len, const uint8_t *euicc_certificate, size_t euicc_certificate_len,
                                    const uint8_t *eum_certificate, size_t eum_certificate_len)
{
    size_t mark = urdos_der_out_mark(out);

    /* OtherSignedNotification: one member has a tag in the type, so none gets one (SGP.22 v2.7 clause 5.7.10). */
    stored_out(out, eum_certificate, eum_certificate_len, TAG_SEQUENCE, TAG_SEQUENCE);
    stored_out(out, euicc_certificate, euicc_certificate_len, TAG_SEQUENCE, TAG_SEQUENCE);
    if (in_buffer(out, signature, signature_len)) {
        urdos_der_out_refuse(out);
    }
    urdos_der_out_value(out, TAG_SIGNATURE, signature, signature_len);
    stored_out(out, metadata, metadata_len, TAG_NOTIFICATION_METADATA, TAG_NOTIFICATION_METADATA);
    urdos_der_out_head(out, TAG_SEQUENCE, mark);
}

void urdos_es10_retrieve_end(urdos_der_out *out, size_t mark)
{
    list_end(out, TAG_RETRIEVE_NOTIFICATIONS, 0u, mark);
}

void urdos_es10_retrieve_add_package_result(urdos_der_out *out, const uint8_t *result, size_t len)
{
    stored_out(out, result, len, TAG_PACKAGE_RESULT, TAG_PACKAGE_RESULT);
}

void urdos_es10_retrieve_end_package_results(urdos_der_out *out, size_t mark)
{
    /* euiccPackageResultList is the third alternative: [2] (SGP.32 v1.3 clause 5.9.11, "Tag 'A2'"). */
    list_end(out, TAG_RETRIEVE_NOTIFICATIONS, 2u, mark);
}

void urdos_es10_retrieve_error(urdos_der_out *out, uint32_t error)
{
    if (error != URDOS_ES10_NOTIFICATIONS_UNDEFINED_ERROR) {
        urdos_der_out_refuse(out);
    }
    list_error(out, TAG_RETRIEVE_NOTIFICATIONS, error);
}

/* ---- RemoveNotificationFromList ---- */

urdos_es10_status urdos_es10_remove_decode(const uint8_t *data, size_t len, urdos_es10_remove_request *request)
{
    static const urdos_der_tag named[] = { CONTEXT(0u) };
    urdos_der_item whole;
    urdos_der_item member;
    urdos_der_walk w;
    urdos_es10_status status;
    bool held = false;

    memset(request, 0, sizeof(*request));
    status = outer(data, len, TAG_NOTIFICATION_SENT, &whole);
    if (status != URDOS_ES10_FINE) {
        return status;
    }
    urdos_der_walk_begin(&w, whole.value, whole.length);
    if (!urdos_der_walk_take(&w, CONTEXT(0u), &member)) {
        return (w.state == URDOS_DER_IN_BAD) ? URDOS_ES10_NOT_DER : URDOS_ES10_NOT_TYPE;
    }
    status = integer(&member, &request->seq, &held);
    if (status == URDOS_ES10_FINE) {
        status = walk_close(&w, named, COUNT(named));
    }
    if (status == URDOS_ES10_FINE && !held) {
        /* A sequence number no record has: there is "nothingToDelete" (SGP.22 v2.7 clause 5.7.11). */
        request->result = URDOS_ES10_REMOVE_NOTHING_TO_DELETE;
        status = URDOS_ES10_RESULT;
    }
    return status;
}

void urdos_es10_remove_response(urdos_der_out *out, uint32_t result)
{
    result_out(out, TAG_NOTIFICATION_SENT, result,
               result == URDOS_ES10_REMOVE_OK || result == URDOS_ES10_REMOVE_NOTHING_TO_DELETE || result == URDOS_ES10_REMOVE_UNDEFINED_ERROR);
}

/* ---- ProfileInstallationResult ---- */

static const struct {
    uint8_t value;
    uint8_t column;
} bpp_commands[] = {
#define BPP_ROW(value, name, column) { (uint8_t)(value), (uint8_t)(column) },
    URDOS_ES10_BPP_COMMANDS(BPP_ROW)
#undef BPP_ROW
};

/* SGP.22 v2.7 clause 2.5.6.1, Table 4a, a row for each ErrorReason. */
static const struct {
    uint8_t value;
    uint8_t functions;
    bool temporary;
} error_reasons[] = {
#define REASON_ROW(value, name, functions, temporary) { (uint8_t)(value), (uint8_t)(functions), (temporary) },
    URDOS_ES10_ERROR_REASONS(REASON_ROW)
#undef REASON_ROW
};

/* SGP.22 v2.7 clause 2.5.6.1, Table 4b. */
static const struct {
    uint32_t first;
    uint32_t last;
    uint8_t reason;
} pe_status_reasons[] = {
#define PE_STATUS_ROW(first, last, name, reason) { (first), (last), (uint8_t)(reason) },
    URDOS_ES10_PE_STATUS_REASONS(PE_STATUS_ROW)
#undef PE_STATUS_ROW
};

bool urdos_es10_pir_authorised(uint32_t bpp_command, uint32_t reason)
{
    size_t i;
    size_t k;

    /*
     * SGP.22 v3.1 Table 4a (page 53) adds enterpriseProfilesNotSupported(17) to enterpriseProfilesOnly(22) under
     * Store Metadata (clause 5.5.3, page 292; urdos/enterprise.h); URDOS_ES10_ERROR_REASONS stays v2.7's table.
     */
    /* A347: Table 4a's lprNotSupported(23) and unknownTlvInMetadata(26), Store Metadata alone (page 53). */
    for (i = 0u; i < COUNT(bpp_commands); i++) {
        if (bpp_commands[i].value == bpp_command && bpp_commands[i].column == URDOS_ES10_4A_METADATA &&
            ((reason >= URDOS_ENTERPRISE_REASON_PROFILES_NOT_SUPPORTED && reason <= URDOS_ENTERPRISE_REASON_PROFILES_ONLY) ||
             reason == URDOS_ES10_REASON_LPR_NOT_SUPPORTED || reason == URDOS_ES10_REASON_UNKNOWN_TLV_IN_METADATA)) {
            return true;
        }
    }
    for (i = 0u; i < COUNT(bpp_commands); i++) {
        for (k = 0u; k < COUNT(error_reasons) && bpp_commands[i].value == bpp_command; k++) {
            if (error_reasons[k].value == reason) {
                return (error_reasons[k].functions & bpp_commands[i].column) != 0u;
            }
        }
    }
    return false;
}

bool urdos_es10_pir_temporary(uint32_t reason)
{
    size_t k;

    for (k = 0u; k < COUNT(error_reasons); k++) {
        if (error_reasons[k].value == reason) {
            return error_reasons[k].temporary;
        }
    }
    return false;
}

bool urdos_es10_pir_reason(uint32_t pe_status, uint32_t *reason)
{
    size_t i;

    for (i = 0u; i < COUNT(pe_status_reasons); i++) {
        if (pe_status >= pe_status_reasons[i].first && pe_status <= pe_status_reasons[i].last) {
            *reason = pe_status_reasons[i].reason;
            return true;
        }
    }
    return false;
}

void urdos_es10_pir_data(urdos_der_out *out, const urdos_es10_pir *pir)
{
    size_t mark = urdos_der_out_mark(out);

    if (pir->transaction_id_len < 1u || pir->transaction_id_len > URDOS_ES10_TRANSACTION_ID_MAX ||
        !urdos_der_in_oid(pir->smdp_oid, pir->smdp_oid_len)) {
        urdos_der_out_refuse(out);
        return;
    }
    /* finalResult [2] CHOICE: explicit, around successResult [0] or errorResult [1]. */
    if (pir->success) {
        if (pir->aid_len < URDOS_ES10_PIR_AID_MIN || pir->aid_len > URDOS_ES10_AID_MAX) {
            urdos_der_out_refuse(out);
        }
        /* SuccessResult: aid has a tag in the type, so simaResponse stays an OCTET STRING. */
        urdos_der_out_value(out, TAG_OCTET_STRING, pir->sima_response, pir->sima_response_len);
        urdos_der_out_value(out, TAG_AID, pir->aid, pir->aid_len);
        urdos_der_out_head(out, CONSTRUCTED(0u), mark);
    } else {
        if (!urdos_es10_pir_authorised(pir->bpp_command, pir->reason)) {
            urdos_der_out_refuse(out);
        }
        /* ErrorResult: bppCommandId [0], errorReason [1], simaResponse [2] OPTIONAL. */
        if (pir->sima_response != NULL) {
            urdos_der_out_value(out, CONTEXT(2u), pir->sima_response, pir->sima_response_len);
        }
        urdos_der_out_unsigned(out, CONTEXT(1u), pir->reason);
        urdos_der_out_unsigned(out, CONTEXT(0u), pir->bpp_command);
        urdos_der_out_head(out, CONSTRUCTED(1u), mark);
    }
    urdos_der_out_head(out, CONSTRUCTED(2u), mark);
    urdos_der_out_value(out, TAG_OBJECT_IDENTIFIER, pir->smdp_oid, pir->smdp_oid_len);
    urdos_es10_notification_metadata(out, &pir->metadata);
    urdos_der_out_value(out, CONTEXT(0u), pir->transaction_id, pir->transaction_id_len);
    urdos_der_out_head(out, TAG_PIR_DATA, mark);
}

void urdos_es10_pir_signed(urdos_der_out *out, const uint8_t *data, size_t data_len, const uint8_t *signature, size_t signature_len)
{
    size_t mark = urdos_der_out_mark(out);

    if (in_buffer(out, signature, signature_len)) {
        urdos_der_out_refuse(out);
    }
    urdos_der_out_value(out, TAG_SIGNATURE, signature, signature_len);
    stored_out(out, data, data_len, TAG_PIR_DATA, TAG_PIR_DATA);
    urdos_der_out_head(out, TAG_PIR, mark);
}

/* ---- StoreMetadataRequest ---- */

urdos_es10_status urdos_es10_metadata_decode(const uint8_t *data, size_t len, urdos_es10_metadata *m)
{
    static const urdos_der_tag named[] = { TAG_ICCID,        CONTEXT(17u),     CONTEXT(18u),     CONTEXT(19u),     CONTEXT(20u),
                                           CONTEXT(21u),     CONSTRUCTED(22u), CONSTRUCTED(23u), CONTEXT(25u),     CONSTRUCTED(34u),
                                           CONSTRUCTED(35u), CONTEXT(123u),    CONTEXT(103u),    CONSTRUCTED(100u), CONSTRUCTED(26u),
                                           CONTEXT(27u),     CONSTRUCTED(30u), CONSTRUCTED(28u), CONSTRUCTED(29u), CONTEXT(31u),
                                           CONSTRUCTED(32u), CONTEXT(33u) };
    urdos_es10_profile *p = &m->profile;
    urdos_der_item whole;
    urdos_der_item member;
    urdos_der_walk w;
    urdos_es10_status status;
    uint32_t value;
    bool held = false;
    bool class_named = true;
    bool icon_type_named = true;

    memset(m, 0, sizeof(*m));
    status = outer(data, len, TAG_STORE_METADATA, &whole);
    if (status != URDOS_ES10_FINE) {
        return status;
    }
    urdos_der_walk_begin(&w, whole.value, whole.length);
    /* iccid, serviceProviderName and profileName are the three members that are always there. */
    if (!urdos_der_walk_take(&w, TAG_ICCID, &member) || member.length != URDOS_ES10_ICCID) {
        return (w.state == URDOS_DER_IN_BAD) ? URDOS_ES10_NOT_DER : URDOS_ES10_NOT_TYPE;
    }
    p->iccid = member.value;
    if (!urdos_der_walk_take(&w, CONTEXT(17u), &member) || !utf8(member.value, member.length, URDOS_ES10_PROVIDER_CHARACTERS)) {
        return (w.state == URDOS_DER_IN_BAD) ? URDOS_ES10_NOT_DER : URDOS_ES10_NOT_TYPE;
    }
    p->provider = member.value;
    p->provider_len = (uint16_t)member.length;
    if (!urdos_der_walk_take(&w, CONTEXT(18u), &member) || !utf8(member.value, member.length, URDOS_ES10_NAME_CHARACTERS)) {
        return (w.state == URDOS_DER_IN_BAD) ? URDOS_ES10_NOT_DER : URDOS_ES10_NOT_TYPE;
    }
    p->name = member.value;
    p->name_len = (uint16_t)member.length;
    p->present = URDOS_ES10_HAS_ICCID | URDOS_ES10_HAS_PROVIDER | URDOS_ES10_HAS_NAME | URDOS_ES10_HAS_CLASS;
    if (urdos_der_walk_take(&w, CONTEXT(19u), &member)) {
        status = integer(&member, &value, &held);
        if (status != URDOS_ES10_FINE) {
            return status;
        }
        icon_type_named = held && value <= URDOS_ES10_ICON_PNG;
        p->icon_type = icon_type_named ? (uint8_t)value : 0u;
        p->present |= URDOS_ES10_HAS_ICON_TYPE;
    }
    if (urdos_der_walk_take(&w, CONTEXT(20u), &member)) {
        if (member.length > URDOS_ES10_ICON_MAX) {
            return URDOS_ES10_NOT_TYPE;
        }
        p->icon = member.value;
        p->icon_len = (uint16_t)member.length;
        p->present |= URDOS_ES10_HAS_ICON;
    }
    /*
     * profileClass DEFAULT operational. DER leaves a value equal to the default out (ITU-T X.690 (02/2021) clause
     * 11.5); one that is written all the same is taken, because the sender is an SM-DP+ and not a card.
     */
    p->profile_class = URDOS_ES10_CLASS_OPERATIONAL;
    if (urdos_der_walk_take(&w, CONTEXT(21u), &member)) {
        status = integer(&member, &value, &held);
        if (status != URDOS_ES10_FINE) {
            return status;
        }
        class_named = held && value <= URDOS_ES10_CLASS_OPERATIONAL;
        p->profile_class = class_named ? (uint8_t)value : URDOS_ES10_CLASS_NO_PROFILE;
    }
    if (urdos_der_walk_take(&w, CONSTRUCTED(22u), &member)) {
        if (!notifications_fine(member.value, member.length)) {
            return URDOS_ES10_NOT_TYPE;
        }
        p->notifications = member.value;
        p->notifications_len = member.length;
        p->present |= URDOS_ES10_HAS_NOTIFICATIONS;
    }
    if (urdos_der_walk_take(&w, CONSTRUCTED(23u), &member)) {
        if (!owner_fine(member.value, member.length)) {
            return URDOS_ES10_NOT_TYPE;
        }
        p->owner = member.value;
        p->owner_len = member.length;
        p->present |= URDOS_ES10_HAS_OWNER;
    }
    if (urdos_der_walk_take(&w, CONTEXT(25u), &member)) {
        status = bit_string(&member, &p->ppr);
        if (status != URDOS_ES10_FINE) {
            return status;
        }
        p->present |= URDOS_ES10_HAS_PPR;
    }
    if (urdos_der_walk_take(&w, CONSTRUCTED(34u), &member)) {
        if (!vendor_fine(member.value, member.length)) {
            return URDOS_ES10_NOT_TYPE;
        }
        p->service_data = member.value;
        p->service_data_len = member.length;
        p->present |= URDOS_ES10_HAS_SERVICE_DATA;
    }
    if (urdos_der_walk_take(&w, CONSTRUCTED(35u), &member)) {
        if (!vendor_fine(member.value, member.length)) {
            return URDOS_ES10_NOT_TYPE;
        }
        m->not_stored = member.value;
        m->not_stored_len = member.length;
        m->has_not_stored = true;
    }
    if (urdos_der_walk_take(&w, CONTEXT(123u), &member)) {
        status = boolean(&member, &p->ecall);
        if (status != URDOS_ES10_FINE) {
            return status;
        }
        p->present |= URDOS_ES10_HAS_ECALL;
    }
    if (urdos_der_walk_take(&w, CONTEXT(103u), &member)) {
        status = boolean(&member, &p->fallback_allowed);
        if (status != URDOS_ES10_FINE) {
            return status;
        }
        p->present |= URDOS_ES10_HAS_FALLBACK_ALLOWED;
    }
    if (urdos_der_walk_take(&w, CONSTRUCTED(100u), &member)) {
        /* iotSpecificMetadata: no member in SGP.32 v1.3 (clause 5.5, NOTE); what it holds is passed over. */
        m->has_iot = true;
        p->present |= URDOS_ES10_HAS_IOT;
    }
    /*
     * SGP.22 v3.1's members behind serviceSpecificDataNotStoredInEuicc, in the order of its type (clause 5.5.3,
     * page 289 of the library copy): rpmConfiguration [26], hriServerAddress [27], serviceProviderMessage [30]
     * and lprConfiguration [28] are passed over (their features are not built: C20, LPR), so that the walk
     * reaches enterpriseConfiguration [29]. SGP.32 v1.3's type (clause 5.5) has [123], [103] and [100] in that
     * place instead and none of these; no type holds both, and the v3.1 members are read behind the SGP.32 ones,
     * where the walk took a member of a later version of SGP.22 before. [31] to [33] are read below.
     */
    (void)urdos_der_walk_take(&w, CONSTRUCTED(26u), &member);
    (void)urdos_der_walk_take(&w, CONTEXT(27u), &member);
    (void)urdos_der_walk_take(&w, CONSTRUCTED(30u), &member);
    m->has_lpr = urdos_der_walk_take(&w, CONSTRUCTED(28u), &member);
    /* enterpriseConfiguration [29], read whole by core/src/enterprise.c. */
    if (urdos_der_walk_take(&w, CONSTRUCTED(29u), &member)) {
        m->enterprise = member.whole;
        m->enterprise_len = member.whole_length;
    }
    /*
     * A347: serviceDescription [31] '9F1F', deviceChangeConfiguration [32] 'BF20' and estimatedProfileSize
     * [33] '9F21', the last members of v3.1's type (page 293), read and not kept (none has a member of
     * urdos_es10_profile: "If present, it SHALL NOT be stored" for [33]; [31] and [32] wait for their
     * capabilities); what stands behind them is a member no version names, m->extended.
     */
    (void)urdos_der_walk_take(&w, CONTEXT(31u), &member);
    (void)urdos_der_walk_take(&w, CONSTRUCTED(32u), &member);
    (void)urdos_der_walk_take(&w, CONTEXT(33u), &member);
    status = status_of(urdos_der_walk_end(&w, named, COUNT(named), URDOS_DER_AGAIN_BY_TAG, &m->extended));
    if (status == URDOS_ES10_FINE && m->extended && PASS_UNKNOWN_MEMBERS == 0) {
        status = URDOS_ES10_NOT_TYPE;
    }
    if (status != URDOS_ES10_FINE) {
        return status;
    }
    /* The verifications of SGP.22 v2.7 clause 5.5.3 that the request alone decides, in the order of the text. */
    if (!class_named) {
        m->result = URDOS_ES10_REASON_UNSUPPORTED_PROFILE_CLASS;
    } else if ((p->present & URDOS_ES10_HAS_PPR) != 0u &&
               ((p->present & URDOS_ES10_HAS_OWNER) == 0u || (p->ppr >> URDOS_ES10_PPR_COUNT) != 0u)) {
        /* "the Profile Owner data object is present and the PPRs are allowed": no owner, or a rule no document names. */
        m->result = URDOS_ES10_REASON_PPR_NOT_ALLOWED;
    } else if (!icon_type_named || ((p->present & URDOS_ES10_HAS_ICON) != 0u && (p->present & URDOS_ES10_HAS_ICON_TYPE) == 0u)) {
        /* An icon type that is neither JPG nor PNG; an icon, which "SHALL only be present if iconType is present". */
        m->result = URDOS_ES10_REASON_INCORRECT_INPUT_VALUES;
    } else if (p->ecall && p->fallback_allowed) {
        /* SGP.32 v1.3 clause 5.5, steps 2 and 3: an Emergency Profile whose fallbackAllowed is TRUE. */
        m->result = URDOS_ES10_REASON_INCORRECT_INPUT_VALUES;
    } else {
        return URDOS_ES10_FINE;
    }
    return URDOS_ES10_RESULT;
}
