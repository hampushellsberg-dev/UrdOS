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
 * UrdOS: the codec of the eIM's packages and of the IPA's own functions (core/include/urdos/eim_codec.h).
 *
 * GSMA SGP.32 v1.3: the structures of clause 2.11 and the functions of clause 5.9 that carry them. The tags are those
 * the module's AUTOMATIC TAGS give, each held to the octets of a second implementation by tests/test_eim_codec.c:
 * tags are given only where no member of a type bears one in the text (ITU-T X.680 (02/2021) clauses 25.3 and 29.2), so
 * a member without a tag beside one that has one keeps its universal tag; a CHOICE under a tag is wrapped (clause
 * 31.2.7 c); any other tag takes the place of the type's own (ITU-T X.690 (02/2021) clause 8.14.4).
 *
 * Every tag and every length is read by urdos_der_in_next and written by urdos_der_out_*; what is here is the order of
 * the members, the contents of the primitive types and the rules the clauses give a code for.
 */
#include <string.h>

#include "urdos/ipae_ext.h"
#include "urdos/eim_codec.h"

#define CONTEXT(n) URDOS_DER_TAG(URDOS_DER_CONTEXT, (n))
#define CONTEXT_C(n) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (n))
#define APPLICATION(n) URDOS_DER_TAG(0x40u, (n))
#define UNIVERSAL(n) URDOS_DER_TAG(URDOS_DER_UNIVERSAL, (n))
#define TAG_SEQUENCE URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE)
#define TAG_INTEGER UNIVERSAL(URDOS_DER_INTEGER)
/* X.680 clause 8.4, Table 1: the null type is universal 5. */
#define TAG_NULL UNIVERSAL(5u)
/* The tags the module writes out: '5A' Iccid and eidValue, '5F37' the signatures. */
#define TAG_5A APPLICATION(26u)
#define TAG_SIGNATURE APPLICATION(55u)
/* ProfileInfo ::= [PRIVATE 3] SEQUENCE (GSMA SGP.32 v1.3 clause 4.4): 'E3'. */
#define TAG_PROFILE_INFO URDOS_DER_TAG(URDOS_DER_PRIVATE | 0x20u, 3u)

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

/* ---- the codes ---- */

static const struct {
    uint8_t set;
    uint8_t value;
} codes[] = {
#define X(SET, NAME, VALUE) { URDOS_EIM_SET_##SET, VALUE },
    URDOS_EIM_CODE_TABLE(X)
#undef X
};

bool urdos_eim_code_known(urdos_eim_code_set set, uint32_t value)
{
    size_t i;

    for (i = 0u; i < COUNT(codes); i++) {
        if (codes[i].set == (uint8_t)set && codes[i].value == value) {
            return true;
        }
    }
    return false;
}

/* ---- reading ---- */

static urdos_eim_octets octets_of(const urdos_der_item *item)
{
    urdos_eim_octets o;

    o.data = item->value;
    o.length = item->length;
    return o;
}

/* The members of one constructed value, in their order: the tree's walk (urdos/der_out.h). */
typedef urdos_der_walk walk;

static void walk_begin(walk *w, const uint8_t *data, size_t len)
{
    urdos_der_walk_begin(w, data, len);
}

/* The next member, when it bears this tag; else it stays where it is, for the member after an OPTIONAL one. */
static bool take(walk *w, urdos_der_tag tag, urdos_der_item *item)
{
    return urdos_der_walk_take(w, tag, item);
}

/*
 * What is left behind the last member read. The module is EXTENSIBILITY IMPLIED, so values the type does not have
 * here may follow (X.680 clause 13.4) and are passed over. One that bears a tag of the type's own members is a member
 * out of its order or there twice (X.690 clause 8.9.2), and so is everything behind an absent member that had to be
 * there: the caller has returned before it comes here.
 */
static bool walk_end(walk *w, const urdos_der_tag *own, size_t count)
{
    return urdos_der_walk_end(w, own, count, URDOS_DER_AGAIN_BY_TAG, NULL) == URDOS_DER_FITS;
}

/* A request: one value of this tag and nothing behind it. */
static bool whole(const uint8_t *request, size_t len, urdos_der_tag tag, urdos_der_item *item)
{
    return urdos_der_in_whole(request, len, tag, item) == URDOS_DER_FITS;
}

/* A UTF8String (urdos_utf8). */
static bool utf8_item(const urdos_der_item *item)
{
    return urdos_utf8(item->value, item->length, NULL);
}

/* eimId ::= UTF8String (SIZE(1..128)): the SIZE counts characters. */
static bool eim_id_fits(const urdos_eim_octets *id)
{
    size_t chars = 0u;

    return id != NULL && id->data != NULL && urdos_utf8(id->data, id->length, &chars) && chars >= 1u && chars <= URDOS_EIM_ID_CHARS;
}

/*
 * An INTEGER (urdos_der_in_integer). False when it is not DER; else where the value lies: the module bounds none of
 * these, and what the card cannot hold has a code of its own in the text, so it is told apart from what is not DER.
 */
static bool integer(const urdos_der_item *item, uint8_t *state, uint32_t *value)
{
    int64_t number = 0;
    urdos_der_integer verdict = urdos_der_in_integer(item->value, item->length, &number);

    *value = 0u;
    if (verdict == URDOS_DER_INTEGER_NOT_DER) {
        return false;
    }
    /* 32 bits: the bound of a counter (URDOS_EIM_COUNTER_MAX) is the bound of a token too. */
    if (verdict == URDOS_DER_INTEGER_VALUE && number == -1) {
        *state = URDOS_EIM_INTEGER_MINUS_ONE;
    } else if (verdict == URDOS_DER_INTEGER_VALUE && number >= 0 && number <= (int64_t)URDOS_EIM_COUNTER_MAX) {
        *state = URDOS_EIM_INTEGER_VALUE;
        *value = (uint32_t)number;
    } else {
        *state = URDOS_EIM_INTEGER_OUTSIDE;
    }
    return true;
}

/* An INTEGER of named numbers, none of them beyond one octet: anything from 0 to 255 is read. */
static bool small(const urdos_der_item *item, uint8_t *value)
{
    uint8_t state;
    uint32_t number;

    if (!integer(item, &state, &number) || state != URDOS_EIM_INTEGER_VALUE || number > 0xFFu) {
        return false;
    }
    *value = (uint8_t)number;
    return true;
}

/* A BOOLEAN in DER (urdos_der_in_boolean). */
static bool boolean(const urdos_der_item *item, bool *value)
{
    return urdos_der_in_boolean(item->value, item->length, value);
}

/* NULL has no content (urdos_der_in_null). */
static bool null(const urdos_der_item *item)
{
    return urdos_der_in_null(item->value, item->length);
}

/*
 * A BIT STRING of named bits in DER (urdos_der_in_bits). The first eight bits are handed out, the leading bit as bit 0
 * of the mask.
 */
static bool named_bits(const urdos_der_item *item, uint8_t *mask)
{
    urdos_der_bits bits;

    *mask = 0u;
    if (!urdos_der_in_bits(item->value, item->length, true, &bits)) {
        return false;
    }
    *mask = (uint8_t)(urdos_der_bits_mask(bits, NULL) & 0xFFu);
    return true;
}

/* An OBJECT IDENTIFIER (urdos_der_in_oid). */
static bool object_identifier(const urdos_der_item *item)
{
    return urdos_der_in_oid(item->value, item->length);
}

/* A run of whole values, each of this tag (0: of any). */
static bool run_of(const uint8_t *data, size_t len, urdos_der_tag tag)
{
    urdos_der_item item;
    walk w;

    walk_begin(&w, data, len);
    if (tag == 0u) {
        return walk_end(&w, NULL, 0u);
    }
    while (take(&w, tag, &item)) {
    }
    return w.state == URDOS_DER_IN_END;
}

/* ---- EimConfigurationData ---- */

static const urdos_der_tag config_tags[] = { CONTEXT(0u), CONTEXT(1u),   CONTEXT(2u), CONTEXT(3u), CONTEXT(4u),   CONTEXT_C(5u),
                                             CONTEXT_C(6u), CONTEXT(7u), CONTEXT(8u), CONTEXT(9u), CONTEXT_C(10u) };

/* eimPublicKeyData and trustedPublicKeyDataTls: one alternative, [0] or [1], inside the member's own tag. */
static bool key_read(const urdos_der_item *member, uint8_t *kind, urdos_eim_octets *key)
{
    urdos_der_item item;

    if (urdos_der_in_single(member->value, member->length, &item) != URDOS_DER_FITS) {
        return false;
    }
    if (item.tag == CONTEXT_C(0u)) {
        *kind = URDOS_EIM_KEY_PUBLIC;
    } else if (item.tag == CONTEXT_C(1u)) {
        *kind = URDOS_EIM_KEY_CERTIFICATE;
    } else {
        return false;
    }
    *key = octets_of(&item);
    return true;
}

/*
 * The members, from the content of the SEQUENCE. False: not the type. An eimId that is not there, though the module
 * has it in every value, is left to config_rule: the text names a code for it.
 */
static bool config_read(const uint8_t *content, size_t len, urdos_eim_config *c)
{
    walk w;
    urdos_der_item item;

    memset(c, 0, sizeof(*c));
    walk_begin(&w, content, len);
    if (take(&w, CONTEXT(0u), &item)) {
        if (!utf8_item(&item)) {
            return false;
        }
        c->eim_id = octets_of(&item);
    }
    if (take(&w, CONTEXT(1u), &item)) {
        if (!utf8_item(&item)) {
            return false;
        }
        c->eim_fqdn = octets_of(&item);
    }
    if (take(&w, CONTEXT(2u), &item)) {
        if (!small(&item, &c->id_type)) {
            return false;
        }
        c->has_id_type = true;
    }
    if (take(&w, CONTEXT(3u), &item)) {
        if (!integer(&item, &c->counter_state, &c->counter)) {
            return false;
        }
        c->counter_negative = item.length >= 1u && (item.value[0] & 0x80u) != 0u;
        if (c->counter_state == URDOS_EIM_INTEGER_MINUS_ONE) {
            c->counter_state = URDOS_EIM_INTEGER_OUTSIDE;
        }
    }
    if (take(&w, CONTEXT(4u), &item) && !integer(&item, &c->token_state, &c->token)) {
        return false;
    }
    if (take(&w, CONTEXT_C(5u), &item) && !key_read(&item, &c->key_kind, &c->key)) {
        return false;
    }
    if (take(&w, CONTEXT_C(6u), &item) && !key_read(&item, &c->tls_kind, &c->tls)) {
        return false;
    }
    if (take(&w, CONTEXT(7u), &item)) {
        if (!named_bits(&item, &c->protocols)) {
            return false;
        }
        c->protocols &= URDOS_EIM_PROTOCOL_ALL;
        c->has_protocols = true;
    }
    if (take(&w, CONTEXT(8u), &item)) {
        c->ci_pkid = octets_of(&item);
    }
    if (take(&w, CONTEXT(9u), &item)) {
        if (!null(&item)) {
            return false;
        }
        c->indirect_download = true;
    }
    if (take(&w, CONTEXT_C(10u), &item)) {
        if (!run_of(item.value, item.length, 0u)) {
            return false;
        }
        c->proprietary = octets_of(&item);
    }
    return walk_end(&w, config_tags, COUNT(config_tags));
}

typedef enum { FOR_ADD_INITIAL, FOR_ADD, FOR_UPDATE } config_use;

/*
 * The faults of an entry that the text names a code for, in the text's order among them. AddInitialEim: clause 5.9.4,
 * its list of checks. addEim: clause 3.5.1.1, 1 b, d and e. updateEim: clause 3.5.1.3, 1 a to c, and the counter of
 * clause 2.11.1.1.1; "at least one of" is the list of clause 2.11.1.1.2, which has indirectProfileDownload where
 * clause 3.5.1.3 c leaves it out.
 */
static bool config_rule(const urdos_eim_config *c, config_use use, uint8_t *code)
{
    bool id = eim_id_fits(&c->eim_id);
    bool counter = c->counter_state != URDOS_EIM_INTEGER_OUTSIDE;
    bool token = c->token_state == URDOS_EIM_INTEGER_ABSENT || c->token_state == URDOS_EIM_INTEGER_MINUS_ONE;

    switch (use) {
    case FOR_ADD_INITIAL:
        if (!counter) {
            *code = URDOS_EIM_ADD_INITIAL_COUNTER_VALUE_OUT_OF_RANGE;
        } else if (!id) {
            *code = URDOS_EIM_ADD_INITIAL_COMMAND_ERROR;
        } else if (!token) {
            *code = URDOS_EIM_ADD_INITIAL_INVALID_ASSOCIATION_TOKEN;
        } else {
            return true;
        }
        return false;
    case FOR_ADD:
        if (!id) {
            *code = URDOS_EIM_ADD_EIM_COMMAND_ERROR;
        } else if (!counter) {
            *code = URDOS_EIM_ADD_EIM_COUNTER_VALUE_OUT_OF_RANGE;
        } else if (!token) {
            *code = URDOS_EIM_ADD_EIM_INVALID_ASSOCIATION_TOKEN;
        } else {
            return true;
        }
        return false;
    case FOR_UPDATE:
    default:
        if (!id) {
            *code = URDOS_EIM_UPDATE_EIM_EIM_NOT_FOUND;
        } else if (c->token_state != URDOS_EIM_INTEGER_ABSENT) {
            *code = URDOS_EIM_UPDATE_EIM_COMMAND_ERROR;
        } else if (c->counter_state == URDOS_EIM_INTEGER_ABSENT && c->key_kind == URDOS_EIM_KEY_ABSENT && !c->has_id_type &&
                   c->eim_fqdn.data == NULL && !c->has_protocols && c->tls_kind == URDOS_EIM_KEY_ABSENT && c->ci_pkid.data == NULL &&
                   !c->indirect_download) {
            *code = URDOS_EIM_UPDATE_EIM_COMMAND_ERROR;
        } else if (!counter && c->counter_negative && c->key_kind == URDOS_EIM_KEY_ABSENT) {
            /*
             * A negative counter is lower than any the card stores: "the counterValue is updated to a value lower
             * than the currently stored value while the eimPublicKeyData are not updated ("commandError")" (SGP.32
             * v1.3 clause 3.5.2's item d, page 91). With a new key no item names a code: counterValueOutOfRange.
             */
            *code = URDOS_EIM_UPDATE_EIM_COMMAND_ERROR;
        } else if (!counter) {
            *code = URDOS_EIM_UPDATE_EIM_COUNTER_VALUE_OUT_OF_RANGE;
        } else {
            return true;
        }
        return false;
    }
}

/* ---- LoadEuiccPackage ---- */

urdos_eim_status urdos_eim_decode_package(const uint8_t *request, size_t len, urdos_eim_package *package)
{
    static const urdos_der_tag request_tags[] = { TAG_SEQUENCE, TAG_SIGNATURE };
    static const urdos_der_tag signed_tags[] = { CONTEXT(0u), TAG_5A, CONTEXT(1u), CONTEXT(2u), CONTEXT_C(0u), CONTEXT_C(1u) };
    urdos_der_item top;
    urdos_der_item part;
    urdos_der_item item;
    walk outer;
    walk inner;

    memset(package, 0, sizeof(*package));
    if (!whole(request, len, CONTEXT_C(81u), &top)) {
        return URDOS_EIM_BAD;
    }
    walk_begin(&outer, top.value, top.length);
    if (!take(&outer, TAG_SEQUENCE, &part)) {
        return URDOS_EIM_BAD;
    }
    package->signed_octets.data = part.whole;
    package->signed_octets.length = part.whole_length;

    walk_begin(&inner, part.value, part.length);
    if (!take(&inner, CONTEXT(0u), &item)) {
        return URDOS_EIM_BAD;
    }
    package->eim_id = octets_of(&item);
    if (!eim_id_fits(&package->eim_id)) {
        return URDOS_EIM_BAD;
    }
    if (!take(&inner, TAG_5A, &item) || item.length != URDOS_EIM_EID) {
        return URDOS_EIM_BAD;
    }
    package->eid = item.value;
    if (!take(&inner, CONTEXT(1u), &item) || !integer(&item, &package->counter_state, &package->counter)) {
        return URDOS_EIM_BAD;
    }
    package->counter_octets.data = item.value;
    package->counter_octets.length = item.length;
    if (package->counter_state == URDOS_EIM_INTEGER_MINUS_ONE) {
        package->counter_state = URDOS_EIM_INTEGER_OUTSIDE;
    }
    if (take(&inner, CONTEXT(2u), &item)) {
        if (item.length < 1u || item.length > URDOS_EIM_TRANSACTION_ID) {
            return URDOS_EIM_BAD;
        }
        package->transaction_id = octets_of(&item);
    }
    /* EuiccPackage: psmoList [0] or ecoList [1], the tags automatic. */
    if (take(&inner, CONTEXT_C(1u), &item)) {
        package->eco = true;
    } else if (!take(&inner, CONTEXT_C(0u), &item)) {
        return URDOS_EIM_BAD;
    }
    /*
     * The list's items are read one at a time by urdos_eim_package_next, never here: one that does not read is the
     * package's unknownOrDamagedCommand, after the signature, EID and counter checks and after the items before it
     * (SGP.32 v1.3 clause 5.9.1, page 124: "the command data cannot be interpreted"), not a package that is refused.
     */
    package->operations = octets_of(&item);
    if (!walk_end(&inner, signed_tags, COUNT(signed_tags))) {
        return URDOS_EIM_BAD;
    }
    if (!take(&outer, TAG_SIGNATURE, &item)) {
        return URDOS_EIM_BAD;
    }
    package->signature = octets_of(&item);
    if (!walk_end(&outer, request_tags, COUNT(request_tags))) {
        return URDOS_EIM_BAD;
    }
    return URDOS_EIM_FINE;
}

/* SEQUENCE { iccid [APPLICATION 26] Iccid }, and enable's rollbackFlag behind it. */
static bool iccid_read(const urdos_der_item *alternative, urdos_eim_operation *operation, bool with_rollback)
{
    static const urdos_der_tag tags[] = { TAG_5A, TAG_NULL };
    walk w;
    urdos_der_item item;

    walk_begin(&w, alternative->value, alternative->length);
    if (!take(&w, TAG_5A, &item) || item.length != URDOS_EIM_ICCID) {
        return false;
    }
    operation->iccid = item.value;
    if (with_rollback && take(&w, TAG_NULL, &item)) {
        if (!null(&item)) {
            return false;
        }
        operation->rollback = true;
    }
    return walk_end(&w, tags, with_rollback ? 2u : 1u);
}

/* A SEQUENCE with no member of its own. */
static bool empty_read(const urdos_der_item *alternative)
{
    walk w;

    walk_begin(&w, alternative->value, alternative->length);
    return walk_end(&w, NULL, 0u);
}

/*
 * listProfileInfo: a ProfileInfoListRequest under its own tag (GSMA SGP.22 v2.7 clause 5.7.15), read by the one decoder
 * of it. What a PSMO lists with no tag list is the set of clause 2.11.1.1.3. A profileClass is read from 0 to 255, as an
 * INTEGER of named numbers is everywhere here; a tag list the decoder answers with a result code is the caller's to
 * answer (operation->list.result).
 */
static bool profile_list_read(const urdos_der_item *alternative, urdos_es10_profiles_request *list)
{
    urdos_es10_status status = urdos_es10_profiles_decode(alternative->whole, alternative->whole_length, urdos_es10_members_default_psmo, list);

    if (status != URDOS_ES10_FINE && status != URDOS_ES10_RESULT) {
        return false;
    }
    return list->by != URDOS_ES10_BY_CLASS || (list->class_held && list->class_value <= 0xFFu);
}

/* immediateEnableFlag [0] NULL, defaultSmdpOid [1] OBJECT IDENTIFIER, defaultSmdpAddress [2] UTF8String, each OPTIONAL. */
static bool immediate_read(const uint8_t *content, size_t len, urdos_eim_immediate *immediate)
{
    static const urdos_der_tag tags[] = { CONTEXT(0u), CONTEXT(1u), CONTEXT(2u) };
    walk w;
    urdos_der_item item;

    memset(immediate, 0, sizeof(*immediate));
    walk_begin(&w, content, len);
    if (take(&w, CONTEXT(0u), &item)) {
        if (!null(&item)) {
            return false;
        }
        immediate->enable = true;
    }
    if (take(&w, CONTEXT(1u), &item)) {
        if (!object_identifier(&item)) {
            return false;
        }
        immediate->smdp_oid = octets_of(&item);
    }
    if (take(&w, CONTEXT(2u), &item)) {
        if (!utf8_item(&item)) {
            return false;
        }
        immediate->smdp_address = octets_of(&item);
    }
    return walk_end(&w, tags, COUNT(tags));
}

/* SEQUENCE { a UTF8String under [0] }: SetDefaultDpAddressRequest and deleteEim. *there says whether the member is. */
static bool string_read(const urdos_der_item *alternative, urdos_eim_octets *string, bool *there)
{
    static const urdos_der_tag tags[] = { CONTEXT(0u) };
    walk w;
    urdos_der_item item;

    *there = false;
    walk_begin(&w, alternative->value, alternative->length);
    if (take(&w, CONTEXT(0u), &item)) {
        if (!utf8_item(&item)) {
            return false;
        }
        *string = octets_of(&item);
        *there = true;
    }
    return walk_end(&w, tags, COUNT(tags));
}

static urdos_eim_status psmo_read(const urdos_der_item *item, urdos_eim_operation *operation)
{
    bool fine;
    bool there = false;

    if (URDOS_DER_FORM(item->tag) != URDOS_DER_CONTEXT_CONSTRUCTED) {
        return URDOS_EIM_DAMAGED;
    }
    switch (URDOS_DER_NUMBER(item->tag)) {
    case URDOS_EIM_PSMO_ENABLE:
        fine = iccid_read(item, operation, true);
        break;
    case URDOS_EIM_PSMO_DISABLE:
    case URDOS_EIM_PSMO_DELETE:
    case URDOS_EIM_PSMO_SET_FALLBACK_ATTRIBUTE:
        fine = iccid_read(item, operation, false);
        break;
    case URDOS_EIM_PSMO_LIST_PROFILE_INFO:
        fine = profile_list_read(item, &operation->list);
        break;
    case URDOS_EIM_PSMO_GET_RAT:
    case URDOS_EIM_PSMO_UNSET_FALLBACK_ATTRIBUTE:
        fine = empty_read(item);
        break;
    case URDOS_EIM_PSMO_CONFIGURE_IMMEDIATE_ENABLE:
        fine = immediate_read(item->value, item->length, &operation->immediate);
        break;
    case URDOS_EIM_PSMO_SET_DEFAULT_DP_ADDRESS:
        /* defaultDpAddress is in every value; an empty one removes the address (clause 5.9.25). */
        fine = string_read(item, &operation->address, &there) && there;
        break;
    default:
        return URDOS_EIM_DAMAGED;
    }
    if (!fine) {
        return URDOS_EIM_DAMAGED;
    }
    operation->kind = (uint16_t)URDOS_DER_NUMBER(item->tag);
    return URDOS_EIM_FINE;
}

static urdos_eim_status eco_read(const urdos_der_item *item, urdos_eim_operation *operation)
{
    bool there = false;
    bool allowed = true;

    /* The kinds keep the tag number in one octet beside the list's: a larger number is no eCO, and may not look like one. */
    if (URDOS_DER_FORM(item->tag) != URDOS_DER_CONTEXT_CONSTRUCTED || URDOS_DER_NUMBER(item->tag) > 0xFFu) {
        return URDOS_EIM_DAMAGED;
    }
    switch (0x100u | URDOS_DER_NUMBER(item->tag)) {
    case URDOS_EIM_ECO_ADD_EIM:
        if (!config_read(item->value, item->length, &operation->config)) {
            return URDOS_EIM_DAMAGED;
        }
        allowed = config_rule(&operation->config, FOR_ADD, &operation->code);
        break;
    case URDOS_EIM_ECO_UPDATE_EIM:
        if (!config_read(item->value, item->length, &operation->config)) {
            return URDOS_EIM_DAMAGED;
        }
        allowed = config_rule(&operation->config, FOR_UPDATE, &operation->code);
        break;
    case URDOS_EIM_ECO_DELETE_EIM:
        if (!string_read(item, &operation->eim_id, &there)) {
            return URDOS_EIM_DAMAGED;
        }
        if (!there) {
            /* Clause 3.5.1.2, 1 b. */
            operation->code = URDOS_EIM_DELETE_EIM_COMMAND_ERROR;
            allowed = false;
        }
        break;
    case URDOS_EIM_ECO_LIST_EIM:
        if (!empty_read(item)) {
            return URDOS_EIM_DAMAGED;
        }
        break;
    default:
        return URDOS_EIM_DAMAGED;
    }
    operation->kind = (uint16_t)(0x100u | URDOS_DER_NUMBER(item->tag));
    return allowed ? URDOS_EIM_FINE : URDOS_EIM_REFUSED;
}

urdos_eim_status urdos_eim_package_next(const urdos_eim_package *package, size_t *at, urdos_eim_operation *operation)
{
    urdos_der_item item;
    urdos_eim_status status;

    memset(operation, 0, sizeof(*operation));
    switch (urdos_der_in_next(package->operations.data, package->operations.length, at, &item)) {
    case URDOS_DER_IN_END:
        return URDOS_EIM_END;
    case URDOS_DER_IN_ITEM:
        break;
    case URDOS_DER_IN_BAD:
    default:
        return URDOS_EIM_DAMAGED;
    }
    /* The UrdOS alternatives, on a card that has them; elsewhere a PRIVATE tag is an alternative not known. */
    if (!package->urdos_ext || !urdos_ext_read(&item, package->eco, operation, &status)) {
        status = package->eco ? eco_read(&item, operation) : psmo_read(&item, operation);
    }
    if (status == URDOS_EIM_DAMAGED) {
        /* Nothing of an operation that could not be read is handed out, not the part that could. */
        memset(operation, 0, sizeof(*operation));
    }
    return status;
}

/* ---- the requests of the IPA's own functions ---- */

urdos_eim_status urdos_eim_decode_get_config(const uint8_t *request, size_t len, urdos_eim_octets *eim_id)
{
    static const urdos_der_tag tags[] = { CONTEXT_C(0u) };
    urdos_der_item top;
    urdos_der_item item;
    walk w;

    eim_id->data = NULL;
    eim_id->length = 0u;
    if (!whole(request, len, CONTEXT_C(85u), &top)) {
        return URDOS_EIM_BAD;
    }
    walk_begin(&w, top.value, top.length);
    /* searchCriteria: a CHOICE of one alternative today, so [0] (automatic) around eimId [0]. */
    if (take(&w, CONTEXT_C(0u), &item)) {
        urdos_der_item id;
        urdos_eim_octets octets;

        if (urdos_der_in_single(item.value, item.length, &id) != URDOS_DER_FITS || id.tag != CONTEXT(0u)) {
            return URDOS_EIM_BAD;
        }
        octets = octets_of(&id);
        if (!eim_id_fits(&octets)) {
            return URDOS_EIM_BAD;
        }
        *eim_id = octets;
    }
    return walk_end(&w, tags, COUNT(tags)) ? URDOS_EIM_FINE : URDOS_EIM_BAD;
}

urdos_eim_status urdos_eim_add_initial_next(const urdos_eim_octets *list, size_t *at, urdos_eim_config *config, uint8_t *code)
{
    urdos_der_item item;

    *code = 0u;
    memset(config, 0, sizeof(*config));
    switch (urdos_der_in_next(list->data, list->length, at, &item)) {
    case URDOS_DER_IN_END:
        return URDOS_EIM_END;
    case URDOS_DER_IN_ITEM:
        break;
    case URDOS_DER_IN_BAD:
    default:
        return URDOS_EIM_BAD;
    }
    if (item.tag != TAG_SEQUENCE || !config_read(item.value, item.length, config)) {
        return URDOS_EIM_BAD;
    }
    return config_rule(config, FOR_ADD_INITIAL, code) ? URDOS_EIM_FINE : URDOS_EIM_REFUSED;
}

/*
 * Where a code stands in the order of clause 5.9.4. Its checks are made over the whole list one after the other: the
 * counter of every entry, then the eimId of every entry, then the token.
 */
static uint8_t initial_rank(uint8_t code)
{
    switch (code) {
    case URDOS_EIM_ADD_INITIAL_COUNTER_VALUE_OUT_OF_RANGE:
        return 1u;
    case URDOS_EIM_ADD_INITIAL_COMMAND_ERROR:
        return 2u;
    default:
        return 3u;
    }
}

urdos_eim_status urdos_eim_decode_add_initial(const uint8_t *request, size_t len, urdos_eim_octets *list, uint8_t *code)
{
    static const urdos_der_tag tags[] = { CONTEXT_C(0u) };
    urdos_der_item top;
    urdos_der_item item;
    urdos_eim_config config;
    urdos_eim_status found = URDOS_EIM_FINE;
    walk w;
    size_t at = 0u;

    *code = 0u;
    list->data = NULL;
    list->length = 0u;
    if (!whole(request, len, CONTEXT_C(87u), &top)) {
        return URDOS_EIM_BAD;
    }
    walk_begin(&w, top.value, top.length);
    if (!take(&w, CONTEXT_C(0u), &item) || !walk_end(&w, tags, COUNT(tags))) {
        return URDOS_EIM_BAD;
    }
    *list = octets_of(&item);
    for (;;) {
        uint8_t entry_code;
        urdos_eim_status status = urdos_eim_add_initial_next(list, &at, &config, &entry_code);

        if (status == URDOS_EIM_END) {
            return found;
        }
        if (status == URDOS_EIM_BAD) {
            *code = 0u;
            list->data = NULL;
            list->length = 0u;
            return URDOS_EIM_BAD;
        }
        if (status == URDOS_EIM_REFUSED && (found == URDOS_EIM_FINE || initial_rank(entry_code) < initial_rank(*code))) {
            found = URDOS_EIM_REFUSED;
            *code = entry_code;
        }
    }
}

/* SEQUENCE { refreshFlag BOOLEAN }: the member is [0], the tag automatic. */
static urdos_eim_status refresh_read(const uint8_t *request, size_t len, urdos_der_tag tag, bool *refresh)
{
    static const urdos_der_tag tags[] = { CONTEXT(0u) };
    urdos_der_item top;
    urdos_der_item item;
    walk w;

    *refresh = false;
    if (!whole(request, len, tag, &top)) {
        return URDOS_EIM_BAD;
    }
    walk_begin(&w, top.value, top.length);
    if (!take(&w, CONTEXT(0u), &item) || !boolean(&item, refresh) || !walk_end(&w, tags, COUNT(tags))) {
        *refresh = false;
        return URDOS_EIM_BAD;
    }
    return URDOS_EIM_FINE;
}

urdos_eim_status urdos_eim_decode_immediate_enable(const uint8_t *request, size_t len, bool *refresh)
{
    return refresh_read(request, len, CONTEXT_C(90u), refresh);
}

urdos_eim_status urdos_eim_decode_rollback(const uint8_t *request, size_t len, bool *refresh)
{
    return refresh_read(request, len, CONTEXT_C(88u), refresh);
}

urdos_eim_status urdos_eim_decode_execute_fallback(const uint8_t *request, size_t len, bool *refresh)
{
    return refresh_read(request, len, CONTEXT_C(93u), refresh);
}

urdos_eim_status urdos_eim_decode_return_from_fallback(const uint8_t *request, size_t len, bool *refresh)
{
    return refresh_read(request, len, CONTEXT_C(94u), refresh);
}

urdos_eim_status urdos_eim_decode_configure_immediate(const uint8_t *request, size_t len, urdos_eim_immediate *immediate)
{
    urdos_der_item top;

    memset(immediate, 0, sizeof(*immediate));
    if (!whole(request, len, CONTEXT_C(89u), &top) || !immediate_read(top.value, top.length, immediate)) {
        memset(immediate, 0, sizeof(*immediate));
        return URDOS_EIM_BAD;
    }
    return URDOS_EIM_FINE;
}

urdos_eim_status urdos_eim_decode_connectivity(const uint8_t *request, size_t len)
{
    urdos_der_item top;

    return (whole(request, len, CONTEXT_C(95u), &top) && empty_read(&top)) ? URDOS_EIM_FINE : URDOS_EIM_BAD;
}

/* ---- writing ---- */

/* A code of a set, and nothing that is not one. */
static void put_code(urdos_der_out *out, urdos_der_tag tag, urdos_eim_code_set set, uint8_t code)
{
    if (!urdos_eim_code_known(set, code)) {
        urdos_der_out_refuse(out);
        return;
    }
    urdos_der_out_unsigned(out, tag, code);
}

static void put_eim_id(urdos_der_out *out, const urdos_eim_octets *id)
{
    if (!eim_id_fits(id)) {
        urdos_der_out_refuse(out);
        return;
    }
    urdos_der_out_value(out, CONTEXT(0u), id->data, id->length);
}

/* eimTransactionId [2], when there is one. */
static void put_transaction_id(urdos_der_out *out, const urdos_eim_octets *id)
{
    if (id == NULL || id->data == NULL) {
        return;
    }
    if (id->length < 1u || id->length > URDOS_EIM_TRANSACTION_ID) {
        urdos_der_out_refuse(out);
        return;
    }
    urdos_der_out_value(out, CONTEXT(2u), id->data, id->length);
}

/* The response of one code under [0]. */
static void code_response(urdos_der_out *out, urdos_der_tag tag, urdos_eim_code_set set, uint8_t code)
{
    size_t mark = urdos_der_out_mark(out);

    put_code(out, CONTEXT(0u), set, code);
    urdos_der_out_head(out, tag, mark);
}

/* ---- the eUICC Package Result ---- */

static const struct {
    uint8_t number;
    uint8_t set; /* urdos_eim_code_set */
} result_rows[URDOS_EIM_RESULTS] = {
#define X(NAME, NUMBER, SET) { NUMBER, URDOS_EIM_SET_##SET },
    URDOS_EIM_RESULT_TABLE(X)
#undef X
};

static void put_id_info(urdos_der_out *out, const urdos_eim_id_info *info)
{
    size_t mark = urdos_der_out_mark(out);

    if (info->has_id_type) {
        put_code(out, CONTEXT(2u), URDOS_EIM_SET_ID_TYPE, info->id_type);
    }
    put_eim_id(out, &info->eim_id);
    urdos_der_out_head(out, TAG_SEQUENCE, mark);
}

static void put_result(urdos_der_out *out, const urdos_eim_result *result)
{
    size_t mark = urdos_der_out_mark(out);
    urdos_eim_code_set set;
    uint8_t number;
    size_t i;

    /* A UrdOS alternative of EuiccResultData (urdos/ipae_ext.h). */
    if (result->kind >= URDOS_EXT_RESULT) {
        urdos_ext_put_result(out, result);
        return;
    }
    if (result->kind >= URDOS_EIM_RESULTS) {
        urdos_der_out_refuse(out);
        return;
    }
    number = result_rows[result->kind].number;
    set = (urdos_eim_code_set)result_rows[result->kind].set;
    switch (result->kind) {
    case URDOS_EIM_RESULT_LIST_PROFILE_INFO:
        /* [45] over ProfileInfoListResponse, itself [45] CHOICE: one 'BF2D' around profileInfoListOk [0] or profileInfoListError [1]. */
        if (result->with_data) {
            if (!run_of(result->content.data, result->content.length, TAG_PROFILE_INFO)) {
                urdos_der_out_refuse(out);
            }
            urdos_der_out_raw(out, result->content.data, result->content.length);
            urdos_der_out_head(out, CONTEXT_C(0u), mark);
        } else {
            put_code(out, CONTEXT(1u), set, result->code);
        }
        break;
    case URDOS_EIM_RESULT_GET_RAT:
        /* RulesAuthorisationTable ::= SEQUENCE OF: [6] takes the place of its tag. */
        if (!result->with_data || !run_of(result->content.data, result->content.length, TAG_SEQUENCE)) {
            urdos_der_out_refuse(out);
        }
        urdos_der_out_raw(out, result->content.data, result->content.length);
        break;
    case URDOS_EIM_RESULT_ADD_EIM:
        /* AddEimResult: associationToken [4], or the code with no tag of its own. */
        if (result->with_data) {
            urdos_der_out_unsigned(out, CONTEXT(4u), result->token);
        } else {
            put_code(out, TAG_INTEGER, set, result->code);
        }
        break;
    case URDOS_EIM_RESULT_LIST_EIM:
        /* ListEimResult: eimIdList [0] or listEimError [1]. */
        if (result->with_data) {
            if (result->eims == NULL && result->eim_count > 0u) {
                urdos_der_out_refuse(out);
                return;
            }
            for (i = result->eim_count; i > 0u; i--) {
                put_id_info(out, &result->eims[i - 1u]);
            }
            urdos_der_out_head(out, CONTEXT_C(0u), mark);
        } else {
            put_code(out, CONTEXT(1u), set, result->code);
        }
        break;
    case URDOS_EIM_RESULT_SET_DEFAULT_DP_ADDRESS:
        /* SetDefaultDpAddressResponse ::= [101] SEQUENCE { setDefaultDpAddressResult INTEGER }: the member is [0]. */
        if (result->with_data) {
            urdos_der_out_refuse(out);
        }
        put_code(out, CONTEXT(0u), set, result->code);
        break;
    case URDOS_EIM_RESULT_PROCESSING_TERMINATED:
        if (result->with_data) {
            urdos_der_out_refuse(out);
        }
        put_code(out, TAG_INTEGER, set, result->code);
        return;
    default:
        /* An INTEGER under the alternative's tag. */
        if (result->with_data) {
            urdos_der_out_refuse(out);
        }
        put_code(out, CONTEXT(number), set, result->code);
        return;
    }
    urdos_der_out_head(out, CONTEXT_C(number), mark);
}

/* The room of a signature: its octets zero, under '5F37'. Where it is, is handed out. */
static void put_signature_room(urdos_der_out *out, size_t signature_length, urdos_eim_signing *signing)
{
    size_t mark = urdos_der_out_mark(out);
    uint8_t *room;

    if (signature_length == 0u) {
        urdos_der_out_refuse(out);
    }
    room = urdos_der_out_room(out, signature_length);
    if (room != NULL) {
        signing->signature = room;
        signing->signature_length = signature_length;
    }
    urdos_der_out_head(out, TAG_SIGNATURE, mark);
}

/* eimId [0], counterValue [1], eimTransactionId [2]: what the data of both signed answers begins with. */
static void put_answer_head(urdos_der_out *out, const urdos_eim_answer *answer)
{
    put_transaction_id(out, &answer->transaction_id);
    if (answer->counter_octets.data != NULL && answer->counter_octets.length >= 1u &&
        answer->counter_octets.length <= URDOS_EIM_COUNTER_ECHO_MAX) {
        /* Already DER: the decoder took only a DER INTEGER (urdos_der_in_integer). */
        urdos_der_out_value(out, CONTEXT(1u), answer->counter_octets.data, answer->counter_octets.length);
    } else {
        urdos_der_out_unsigned(out, CONTEXT(1u), answer->counter);
    }
    put_eim_id(out, &answer->eim_id);
}

static void signing_data(urdos_der_out *out, size_t mark, urdos_eim_signing *signing)
{
    urdos_der_out_head(out, TAG_SEQUENCE, mark);
    if (out->ok) {
        signing->data = &out->buffer[out->at];
        signing->length = mark - out->at;
    } else {
        memset(signing, 0, sizeof(*signing));
    }
}

void urdos_eim_result_data(urdos_der_out *out, const urdos_eim_answer *answer, size_t signature_length, urdos_eim_signing *signing)
{
    size_t mark;
    size_t list;
    size_t i;

    memset(signing, 0, sizeof(*signing));
    signing->mark = urdos_der_out_mark(out);
    signing->form = 0u; /* euiccPackageResultSigned [0] */
    put_signature_room(out, signature_length, signing);
    mark = urdos_der_out_mark(out);
    if (answer->results == NULL && answer->count > 0u) {
        urdos_der_out_refuse(out);
    } else {
        for (i = answer->count; i > 0u; i--) {
            put_result(out, &answer->results[i - 1u]);
        }
    }
    list = mark;
    urdos_der_out_head(out, TAG_SEQUENCE, list);
    urdos_der_out_unsigned(out, CONTEXT(3u), answer->seq_number);
    put_answer_head(out, answer);
    signing_data(out, mark, signing);
}

void urdos_eim_error_data(urdos_der_out *out, const urdos_eim_answer *answer, uint8_t code, size_t signature_length,
                          urdos_eim_signing *signing)
{
    size_t mark;

    memset(signing, 0, sizeof(*signing));
    signing->mark = urdos_der_out_mark(out);
    signing->form = 1u; /* euiccPackageErrorSigned [1] */
    put_signature_room(out, signature_length, signing);
    mark = urdos_der_out_mark(out);
    put_code(out, TAG_INTEGER, URDOS_EIM_SET_PACKAGE_ERROR, code);
    put_answer_head(out, answer);
    signing_data(out, mark, signing);
}

void urdos_eim_signed_finish(urdos_der_out *out, const urdos_eim_signing *signing, const uint8_t *signature)
{
    /* Only on what step one left, with nothing written since. */
    if (!out->ok || signing->data == NULL || signing->signature == NULL || signing->data != &out->buffer[out->at]) {
        urdos_der_out_refuse(out);
        return;
    }
    if (signature != NULL) {
        memcpy(signing->signature, signature, signing->signature_length);
    }
    urdos_der_out_head(out, CONTEXT_C(signing->form), signing->mark);
    urdos_der_out_head(out, CONTEXT_C(81u), signing->mark);
}

void urdos_eim_error_unsigned(urdos_der_out *out, const urdos_eim_octets *eim_id, const urdos_eim_octets *transaction_id, bool with_token,
                              uint32_t token, uint8_t code)
{
    size_t mark = urdos_der_out_mark(out);

    if (code != 0u) {
        put_code(out, CONTEXT(15u), URDOS_EIM_SET_PACKAGE_UNSIGNED_ERROR, code);
    }
    if (with_token) {
        urdos_der_out_unsigned(out, CONTEXT(4u), token);
    }
    put_transaction_id(out, transaction_id);
    put_eim_id(out, eim_id);
    urdos_der_out_head(out, CONTEXT_C(2u), mark); /* euiccPackageErrorUnsigned [2] */
    urdos_der_out_head(out, CONTEXT_C(81u), mark);
}

void urdos_eim_token_object(urdos_der_out *out, bool configured, uint32_t token)
{
    urdos_der_out_unsigned(out, CONTEXT(4u), configured ? token : 0u);
}

/* ---- GetEimConfigurationData ---- */

static void put_key(urdos_der_out *out, urdos_der_tag tag, uint8_t kind, const urdos_eim_octets *key)
{
    size_t mark = urdos_der_out_mark(out);

    if (kind == URDOS_EIM_KEY_ABSENT) {
        return;
    }
    /* A kind there is none of, or a key that is named and not handed in. */
    if ((kind != URDOS_EIM_KEY_PUBLIC && kind != URDOS_EIM_KEY_CERTIFICATE) || key->data == NULL) {
        urdos_der_out_refuse(out);
        return;
    }
    urdos_der_out_raw(out, key->data, key->length);
    urdos_der_out_head(out, CONTEXT_C((kind == URDOS_EIM_KEY_PUBLIC) ? 0u : 1u), mark);
    urdos_der_out_head(out, tag, mark);
}

void urdos_eim_config_add(urdos_der_out *out, const urdos_eim_config *config)
{
    size_t mark = urdos_der_out_mark(out);
    /*
     * Clause 5.9.18: each entry has eimId, eimIdType, eimSupportedProtocol and euiccCiPKId, and no counterValue; the
     * token is the one the card made, never the -1 of a request.
     */
    if (!config->has_id_type || !config->has_protocols || config->ci_pkid.data == NULL ||
        config->counter_state != URDOS_EIM_INTEGER_ABSENT ||
        (config->token_state != URDOS_EIM_INTEGER_ABSENT && config->token_state != URDOS_EIM_INTEGER_VALUE) ||
        (config->protocols & (uint8_t)~URDOS_EIM_PROTOCOL_ALL) != 0u) {
        urdos_der_out_refuse(out);
        return;
    }
    if (config->proprietary.data != NULL) {
        urdos_der_out_value(out, CONTEXT_C(10u), config->proprietary.data, config->proprietary.length);
    }
    if (config->indirect_download) {
        urdos_der_out_value(out, CONTEXT(9u), NULL, 0u);
    }
    urdos_der_out_value(out, CONTEXT(8u), config->ci_pkid.data, config->ci_pkid.length);
    urdos_der_out_bits_mask(out, CONTEXT(7u), config->protocols);
    put_key(out, CONTEXT_C(6u), config->tls_kind, &config->tls);
    put_key(out, CONTEXT_C(5u), config->key_kind, &config->key);
    if (config->token_state == URDOS_EIM_INTEGER_VALUE) {
        urdos_der_out_unsigned(out, CONTEXT(4u), config->token);
    }
    put_code(out, CONTEXT(2u), URDOS_EIM_SET_ID_TYPE, config->id_type);
    if (config->eim_fqdn.data != NULL) {
        if (!urdos_utf8(config->eim_fqdn.data, config->eim_fqdn.length, NULL)) {
            urdos_der_out_refuse(out);
        }
        urdos_der_out_value(out, CONTEXT(1u), config->eim_fqdn.data, config->eim_fqdn.length);
    }
    put_eim_id(out, &config->eim_id);
    urdos_der_out_head(out, TAG_SEQUENCE, mark);
}

void urdos_eim_config_finish(urdos_der_out *out, size_t mark)
{
    urdos_der_out_head(out, CONTEXT_C(0u), mark);
    urdos_der_out_head(out, CONTEXT_C(85u), mark);
}

/* ---- AddInitialEim ---- */

void urdos_eim_encode_add_initial_ok(urdos_der_out *out, const urdos_eim_added *entries, size_t count)
{
    size_t mark = urdos_der_out_mark(out);
    size_t i;

    if (entries == NULL && count > 0u) {
        urdos_der_out_refuse(out);
        return;
    }
    /* SEQUENCE OF CHOICE { associationToken [4] INTEGER, addOk NULL }: addOk keeps the universal tag. */
    for (i = count; i > 0u; i--) {
        if (entries[i - 1u].with_token) {
            urdos_der_out_unsigned(out, CONTEXT(4u), entries[i - 1u].token);
        } else {
            urdos_der_out_value(out, TAG_NULL, NULL, 0u);
        }
    }
    urdos_der_out_head(out, CONTEXT_C(0u), mark);
    urdos_der_out_head(out, CONTEXT_C(87u), mark);
}

void urdos_eim_encode_add_initial_error(urdos_der_out *out, uint8_t code)
{
    size_t mark = urdos_der_out_mark(out);

    put_code(out, CONTEXT(1u), URDOS_EIM_SET_ADD_INITIAL, code);
    urdos_der_out_head(out, CONTEXT_C(87u), mark);
}

/* ---- the responses of the IPA's own functions ---- */

void urdos_eim_encode_immediate_enable(urdos_der_out *out, uint8_t code)
{
    code_response(out, CONTEXT_C(90u), URDOS_EIM_SET_IMMEDIATE_ENABLE, code);
}

void urdos_eim_encode_execute_fallback(urdos_der_out *out, uint8_t code)
{
    code_response(out, CONTEXT_C(93u), URDOS_EIM_SET_EXECUTE_FALLBACK, code);
}

void urdos_eim_encode_return_from_fallback(urdos_der_out *out, uint8_t code)
{
    code_response(out, CONTEXT_C(94u), URDOS_EIM_SET_RETURN_FROM_FALLBACK, code);
}

void urdos_eim_encode_configure_immediate(urdos_der_out *out, uint8_t code)
{
    code_response(out, CONTEXT_C(89u), URDOS_EIM_SET_IMMEDIATE_ENABLING, code);
}

void urdos_eim_encode_rollback(urdos_der_out *out, uint8_t code, const uint8_t *package_result, size_t len)
{
    size_t mark = urdos_der_out_mark(out);
    urdos_der_item item;

    /* "The eUICCPackageResult SHALL be present if the cmdResult is 'ok'" (clause 5.9.16); no rollback, no result. */
    if ((code == URDOS_EIM_PROFILE_ROLLBACK_OK) != (package_result != NULL)) {
        urdos_der_out_refuse(out);
        return;
    }
    if (package_result != NULL) {
        /* [81] over EuiccPackageResult, itself [81] CHOICE: the value as it is. */
        if (!whole(package_result, len, CONTEXT_C(81u), &item)) {
            urdos_der_out_refuse(out);
            return;
        }
        urdos_der_out_raw(out, package_result, len);
    }
    /* cmdResult has no tag of its own: the other member bears one in the text, so none is given (X.680 clause 25.3). */
    put_code(out, TAG_INTEGER, URDOS_EIM_SET_PROFILE_ROLLBACK, code);
    urdos_der_out_head(out, CONTEXT_C(88u), mark);
}

void urdos_eim_encode_connectivity(urdos_der_out *out, const uint8_t *http_params, size_t len)
{
    size_t mark = urdos_der_out_mark(out);

    if (http_params != NULL) {
        urdos_der_out_value(out, CONTEXT(1u), http_params, len);
    }
    urdos_der_out_head(out, CONTEXT_C(0u), mark); /* connectivityParameters [0] */
    urdos_der_out_head(out, CONTEXT_C(95u), mark);
}

void urdos_eim_encode_connectivity_error(urdos_der_out *out, uint8_t code)
{
    size_t mark = urdos_der_out_mark(out);

    put_code(out, CONTEXT(1u), URDOS_EIM_SET_CONNECTIVITY, code); /* connectivityParametersError [1] */
    urdos_der_out_head(out, CONTEXT_C(95u), mark);
}
