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
 * UrdOS: the ES10 codec of the RSP session (core/include/urdos/es10_rsp.h).
 *
 * The tags are those of RSPDefinitions, SGP.22 v2.7 clause 2.4a: the module has AUTOMATIC TAGS, so a SEQUENCE or CHOICE
 * none of whose members is written with a tag numbers them [0], [1], ... in context class (ITU-T X.680 (02/2021) clause
 * 25.3), and one with a tagged member keeps the others under their universal tags. Each type below says which of the
 * two it is; tests/vectors/es10_rsp.inc has what asn1tools made of the same module.
 *
 * Nothing here writes or reads a tag or a length by itself: requests are walked with urdos_der_walk_*, responses
 * written with urdos_der_out_* from their end, and the values DER narrows (BOOLEAN, INTEGER, BIT STRING, OBJECT
 * IDENTIFIER) are held to it by the readers of urdos/der_out.h.
 */
#include "urdos/es10_rsp.h"
#include "urdos/es10_v3.h"

#include <string.h>

#define CONTEXT(number) URDOS_DER_TAG(URDOS_DER_CONTEXT, number)
#define CONTEXT_CONSTRUCTED(number) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, number)
/* Universal tag numbers: ITU-T X.680 (02/2021) clause 8.4, Table 1. */
#define TAG_BOOLEAN URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 1u)
#define TAG_INTEGER URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_INTEGER)
#define TAG_OCTET_STRING URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 4u)
#define TAG_SEQUENCE URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE)
/* [APPLICATION 55] and [APPLICATION 73] OCTET STRING: '5F37' a signature, '5F49' a one-time public key (clause 5.7.5). */
#define TAG_SIGNATURE URDOS_DER_TAG(0x40u, 55u)
#define TAG_OTPK URDOS_DER_TAG(0x40u, 73u)
/* The requests, each under the tag its clause gives it. */
#define TAG_PREPARE_DOWNLOAD CONTEXT_CONSTRUCTED(33u)     /* 'BF21', clause 5.7.5 */
#define TAG_EUICC_INFO2 CONTEXT_CONSTRUCTED(34u)          /* 'BF22', clause 5.7.8 */
#define TAG_INITIALISE CONTEXT_CONSTRUCTED(35u)           /* 'BF23', clause 5.5.1 */
#define TAG_CONFIGURE_ISDP CONTEXT_CONSTRUCTED(36u)       /* 'BF24', clause 5.5.2 */
#define TAG_REPLACE_SESSION_KEYS CONTEXT_CONSTRUCTED(38u) /* 'BF26', clause 5.5.4 */
#define TAG_BOUND_PROFILE_PACKAGE CONTEXT_CONSTRUCTED(54u) /* 'BF36', clause 2.5.4 */
#define TAG_AUTHENTICATE_SERVER CONTEXT_CONSTRUCTED(56u)  /* 'BF38', clause 5.7.13 */
#define TAG_CANCEL_SESSION CONTEXT_CONSTRUCTED(65u)       /* 'BF41', clause 5.7.14 */
#define TAG_LOAD_CRL CONTEXT_CONSTRUCTED(53u)             /* 'BF35', clause 5.7.12 */

/* ---- reading the members of a SEQUENCE in the order the type has them ---- */

/* The most members a SEQUENCE of this file has: the fifteen of DeviceCapabilities (clause 4.2). */
#define MEMBERS_MAX 15u

/* The tree's walk over the members (urdos/der_out.h), and beside it what this file's decoders are written around. */
typedef struct cursor {
    urdos_der_walk walk;
    bool bad; /* not DER, or not the type */
    /* The members that were looked for: what must not stand behind the last one. */
    urdos_der_tag asked[MEMBERS_MAX];
    uint8_t asked_count;
} cursor;

/* What stands at hand is not DER: the value it is in is not DER either. */
static void look(cursor *c)
{
    if (c->walk.state == URDOS_DER_IN_BAD) {
        c->bad = true;
    }
}

static bool more(const cursor *c)
{
    return c->walk.state == URDOS_DER_IN_ITEM;
}

static void advance(cursor *c)
{
    urdos_der_walk_pass(&c->walk);
    look(c);
}

static void enter(cursor *c, const uint8_t *data, size_t len)
{
    c->bad = false;
    c->asked_count = 0u;
    urdos_der_walk_begin(&c->walk, data, len);
    look(c);
}

/* The content of a member that was taken; nothing when it was not. */
static void enter_item(cursor *c, const urdos_der_item *item)
{
    enter(c, item->value, item->length);
}

/* A member that is OPTIONAL: taken when it is the next. */
static bool optional(cursor *c, urdos_der_tag tag, urdos_der_item *item)
{
    if (c->asked_count == MEMBERS_MAX) {
        c->bad = true;
    } else {
        c->asked[c->asked_count] = tag;
        c->asked_count++;
    }
    if (c->bad || !urdos_der_walk_take(&c->walk, tag, item)) {
        memset(item, 0, sizeof(*item));
        return false;
    }
    look(c);
    return true;
}

/* A member the type cannot be without. */
static bool required(cursor *c, urdos_der_tag tag, urdos_der_item *item)
{
    if (!optional(c, tag, item)) {
        c->bad = true;
        return false;
    }
    return true;
}

/*
 * The end of a SEQUENCE. What is left behind its last member is of a later version of the type (EXTENSIBILITY IMPLIED,
 * SGP.22 v2.7 clause 2.4a) and passed over, unless it bears the class and number of a member that was looked for: that
 * is a member twice, out of its order, or in the other form (urdos_der_walk_end, URDOS_DER_AGAIN_BY_TAG).
 */
static void leave(cursor *c, bool *extended)
{
    if (!c->bad && urdos_der_walk_end(&c->walk, c->asked, c->asked_count, URDOS_DER_AGAIN_BY_TAG, extended) != URDOS_DER_FITS) {
        c->bad = true;
    }
}

/* A request: one value under its tag and nothing behind it; its content is entered. */
static bool request(cursor *c, const uint8_t *data, size_t len, urdos_der_tag tag)
{
    urdos_der_item item;

    if (urdos_der_in_whole(data, len, tag, &item) != URDOS_DER_FITS) {
        return false;
    }
    enter_item(c, &item);
    return true;
}

static urdos_es10_octets content(const urdos_der_item *item)
{
    urdos_es10_octets octets = { item->value, item->length };

    return octets;
}

static urdos_es10_octets with_header(const urdos_der_item *item)
{
    urdos_es10_octets octets = { item->whole, item->whole_length };

    return octets;
}

/* The content of a member when it has the size the type bounds it to. */
static urdos_es10_octets sized(cursor *c, const urdos_der_item *item, uint32_t least, uint32_t most)
{
    if (item->value == NULL || item->length < least || item->length > most) {
        c->bad = true;
    }
    return content(item);
}

static const uint8_t *fixed(cursor *c, const urdos_der_item *item, uint32_t size)
{
    return sized(c, item, size, size).data;
}

/* An INTEGER that is DER, whatever its value (urdos_der_in_integer). */
static bool integer_shaped(const urdos_der_item *item)
{
    int64_t value;

    return urdos_der_in_integer(item->value, item->length, &value) != URDOS_DER_INTEGER_NOT_DER;
}

/* The shape of an OBJECT IDENTIFIER's content (urdos_der_in_oid). */
static bool oid_shaped(const urdos_es10_octets *oid)
{
    return urdos_der_in_oid(oid->data, oid->length);
}

static bool one_of(const uint8_t *codes, size_t count, unsigned code)
{
    size_t i;

    for (i = 0u; i < count; i++) {
        if (codes[i] == code) {
            return true;
        }
    }
    return false;
}

static const uint8_t authenticate_errors[] = {
#define X(NAME, VALUE) VALUE,
    URDOS_ES10_AUTHENTICATE_ERRORS(X)
#undef X
};
static const uint8_t download_errors[] = {
#define X(NAME, VALUE) VALUE,
    URDOS_ES10_DOWNLOAD_ERRORS(X)
#undef X
};
static const uint8_t cancel_reasons[] = {
#define X(NAME, VALUE) VALUE,
    URDOS_ES10_CANCEL_REASONS(X)
#undef X
};
/* And those of SGP.22 v3.1 (urdos/es10_v3.h). */
static const uint8_t cancel_reasons_v3[] = {
#define X(NAME, VALUE) VALUE,
    URDOS_ES10_V3_CANCEL_REASONS(X)
#undef X
};

static bool cancel_reason(unsigned value)
{
    return one_of(cancel_reasons, sizeof(cancel_reasons), value) || one_of(cancel_reasons_v3, sizeof(cancel_reasons_v3), value);
}
static const uint8_t cancel_errors[] = {
#define X(NAME, VALUE) VALUE,
    URDOS_ES10_CANCEL_ERRORS(X)
#undef X
};

/* ---- AuthenticateServerRequest (SGP.22 v2.7 clause 5.7.13) ---- */

/*
 * DeviceInfo (clause 4.2). DeviceInfo, DeviceCapabilities and DeviceAdditionalFeatureSupport have no tagged member:
 * automatic tags, [0] onwards.
 */
static void device_info(cursor *c, const urdos_der_item *sequence, urdos_es10_device_info *info)
{
    cursor in;
    cursor capabilities;
    urdos_der_item item;
    urdos_der_item list;
    unsigned n;

    enter_item(&in, sequence);
    required(&in, CONTEXT(0u), &item);
    info->tac = fixed(&in, &item, URDOS_ES10_TAC);
    required(&in, CONTEXT_CONSTRUCTED(1u), &list);
    if (optional(&in, CONTEXT(2u), &item)) {
        info->imei = fixed(&in, &item, URDOS_ES10_IMEI);
    }
    leave(&in, &info->extended);

    enter_item(&capabilities, &list);
    for (n = 0u; n < URDOS_ES10_RELEASE_COUNT; n++) {
        if (optional(&capabilities, CONTEXT(n), &item)) {
            info->release[n] = fixed(&capabilities, &item, URDOS_ES10_VERSION);
        }
    }
    /* catSupportedClasses [12] CatSupportedClasses ::= BIT STRING: no named bits, so trailing zero bits may stand. */
    if (optional(&capabilities, CONTEXT(12u), &item)) {
        urdos_der_bits bits;

        /* X.690 clauses 8.6.2.2, 8.6.2.3 and 11.2.1: the count of unused bits, none without a bit, each of them zero. */
        if (!urdos_der_in_bits(item.value, item.length, false, &bits)) {
            capabilities.bad = true;
        } else {
            info->cat_supported_classes.data = bits.octets;
            info->cat_supported_classes.length = (bits.count + 7u) / 8u;
            info->cat_unused_bits = (uint8_t)(info->cat_supported_classes.length * 8u - bits.count);
        }
    }
    /* euiccFormFactorType [13] EuiccFormFactorType ::= INTEGER. */
    if (optional(&capabilities, CONTEXT(13u), &item)) {
        if (!integer_shaped(&item)) {
            capabilities.bad = true;
        }
        info->form_factor = content(&item);
    }
    if (optional(&capabilities, CONTEXT_CONSTRUCTED(14u), &list)) {
        cursor additional;

        info->has_additional = true;
        enter_item(&additional, &list);
        if (optional(&additional, CONTEXT(0u), &item)) {
            info->nai_support = fixed(&additional, &item, URDOS_ES10_VERSION);
        }
        if (optional(&additional, CONTEXT(1u), &item)) {
            info->manufacturer_oid = content(&item);
            if (!oid_shaped(&info->manufacturer_oid)) {
                additional.bad = true;
            }
        }
        leave(&additional, &info->extended);
        capabilities.bad = capabilities.bad || additional.bad;
    }
    leave(&capabilities, &info->extended);
    c->bad = c->bad || in.bad || capabilities.bad;
}

urdos_es10_status urdos_es10_authenticate_request_decode(const uint8_t *data, size_t len, urdos_es10_authenticate_request *r)
{
    /*
     * serverSignature1 is written with a tag, so the request's other members keep theirs: SEQUENCE, OCTET STRING,
     * SEQUENCE, the CHOICE. ServerSigned1 has [0], [1], [3], [4] as the type writes them, and
     * CtxParamsForCommonAuthentication no tagged member: automatic tags.
     */
    cursor in;
    cursor part;
    urdos_der_item item;
    urdos_der_item signed1;
    urdos_der_item ctx;
    bool unknown = false;

    memset(r, 0, sizeof(*r));
    if (!request(&in, data, len, TAG_AUTHENTICATE_SERVER)) {
        return URDOS_ES10_BAD;
    }
    required(&in, TAG_SEQUENCE, &signed1);
    r->server_signed1 = with_header(&signed1);
    required(&in, TAG_SIGNATURE, &item);
    r->server_signature1 = content(&item);
    /* euiccCiPKIdToBeUsed SubjectKeyIdentifier: imported from PKIX1Implicit88 (clause 2.4a), where it is a KeyIdentifier,
     * an OCTET STRING bound to no size. */
    required(&in, TAG_OCTET_STRING, &item);
    r->ci_pkid = content(&item);
    required(&in, TAG_SEQUENCE, &item);
    r->server_certificate = with_header(&item);
    /*
     * ctxParams1 CtxParams1: a CHOICE takes the tag of its alternative, and its one alternative is [0] by automatic
     * tags. Another alternative in its place, [1] onwards and constructed as [0] is, is one of a later version.
     */
    if (!optional(&in, CONTEXT_CONSTRUCTED(0u), &ctx)) {
        if (!in.bad && more(&in) && URDOS_DER_FORM(in.walk.item.tag) == URDOS_DER_CONTEXT_CONSTRUCTED) {
            unknown = true;
            advance(&in);
        } else {
            in.bad = true;
        }
    }
    r->ctx_params1 = with_header(&ctx);
    leave(&in, &r->extended);

    enter_item(&part, &signed1);
    required(&part, CONTEXT(0u), &item);
    r->transaction_id = sized(&part, &item, 1u, URDOS_ES10_TRANSACTION_ID_MAX);
    required(&part, CONTEXT(1u), &item);
    r->euicc_challenge = fixed(&part, &item, URDOS_ES10_CHALLENGE);
    required(&part, CONTEXT(3u), &item);
    r->server_address = content(&item);
    required(&part, CONTEXT(4u), &item);
    r->server_challenge = fixed(&part, &item, URDOS_ES10_CHALLENGE);
    leave(&part, &r->extended);
    in.bad = in.bad || part.bad;

    if (!unknown) {
        enter_item(&part, &ctx);
        if (optional(&part, CONTEXT(0u), &item)) {
            r->matching_id = content(&item);
        }
        required(&part, CONTEXT_CONSTRUCTED(1u), &item);
        device_info(&part, &item, &r->device_info);
        leave(&part, &r->extended);
        in.bad = in.bad || part.bad;
    }
    if (in.bad) {
        return URDOS_ES10_BAD;
    }
    return unknown ? URDOS_ES10_UNKNOWN : URDOS_ES10_FINE;
}

/* ---- PrepareDownloadRequest (clause 5.7.5) ---- */

urdos_es10_status urdos_es10_prepare_request_decode(const uint8_t *data, size_t len, urdos_es10_prepare_request *r)
{
    /* Both have a tagged member: SEQUENCE, '5F37', OCTET STRING (hashCc Octet32), SEQUENCE; [0], BOOLEAN, '5F49'. */
    cursor in;
    cursor part;
    urdos_der_item item;
    urdos_der_item signed2;

    memset(r, 0, sizeof(*r));
    if (!request(&in, data, len, TAG_PREPARE_DOWNLOAD)) {
        return URDOS_ES10_BAD;
    }
    required(&in, TAG_SEQUENCE, &signed2);
    r->smdp_signed2 = with_header(&signed2);
    required(&in, TAG_SIGNATURE, &item);
    r->smdp_signature2 = content(&item);
    r->smdp_signature2_object = with_header(&item);
    if (optional(&in, TAG_OCTET_STRING, &item)) {
        r->hash_cc = fixed(&in, &item, URDOS_ES10_HASH);
    }
    required(&in, TAG_SEQUENCE, &item);
    r->smdp_certificate = with_header(&item);
    leave(&in, &r->extended);

    enter_item(&part, &signed2);
    required(&part, CONTEXT(0u), &item);
    r->transaction_id = sized(&part, &item, 1u, URDOS_ES10_TRANSACTION_ID_MAX);
    /* ccRequiredFlag: one octet, '00' or 'FF' (X.690 clauses 8.2.1 and 11.1). */
    required(&part, TAG_BOOLEAN, &item);
    if (!urdos_der_in_boolean(item.value, item.length, &r->cc_required)) {
        part.bad = true;
    }
    if (optional(&part, TAG_OTPK, &item)) {
        r->bpp_euicc_otpk = content(&item);
    }
    leave(&part, &r->extended);
    return (in.bad || part.bad) ? URDOS_ES10_BAD : URDOS_ES10_FINE;
}

/* ---- CancelSessionRequest (clause 5.7.14) ---- */

urdos_es10_status urdos_es10_cancel_request_decode(const uint8_t *data, size_t len, urdos_es10_cancel_request *r)
{
    /* No tagged member: transactionId [0], reason [1]. */
    cursor in;
    urdos_der_item item;

    memset(r, 0, sizeof(*r));
    if (!request(&in, data, len, TAG_CANCEL_SESSION)) {
        return URDOS_ES10_BAD;
    }
    required(&in, CONTEXT(0u), &item);
    r->transaction_id = sized(&in, &item, 1u, URDOS_ES10_TRANSACTION_ID_MAX);
    required(&in, CONTEXT(1u), &item);
    if (!integer_shaped(&item)) {
        in.bad = true;
    } else if (item.length == 1u && cancel_reason(item.value[0])) {
        /* Every value the type names is below 128: one octet. */
        r->reason_defined = true;
        r->reason = item.value[0];
    }
    leave(&in, &r->extended);
    return in.bad ? URDOS_ES10_BAD : URDOS_ES10_FINE;
}

/* ---- ES8+ (clause 5.5) ---- */

urdos_es10_status urdos_es10_initialise_request_decode(const uint8_t *data, size_t len, urdos_es10_initialise_request *r)
{
    /* Every member is written with a tag or is one: RemoteOpId ::= [2] INTEGER, [0], [6] IMPLICIT, '5F49', '5F37';
     * ControlRefTemplate: keyType [0], keyLen [1], hostId [4]. */
    cursor in;
    cursor part;
    urdos_der_item item;
    urdos_der_item first;
    urdos_der_item crt;
    const uint8_t *octet;
    bool install = false;

    memset(r, 0, sizeof(*r));
    if (!request(&in, data, len, TAG_INITIALISE)) {
        return URDOS_ES10_BAD;
    }
    required(&in, CONTEXT(2u), &first);
    if (!in.bad && !integer_shaped(&first)) {
        in.bad = true;
    } else if (!in.bad) {
        /* installBoundProfilePackage(1), the one value RemoteOpId names. */
        install = first.length == 1u && first.value[0] == 1u;
    }
    required(&in, CONTEXT(0u), &item);
    r->transaction_id = sized(&in, &item, 1u, URDOS_ES10_TRANSACTION_ID_MAX);
    required(&in, CONTEXT_CONSTRUCTED(6u), &crt);
    required(&in, TAG_OTPK, &item);
    r->smdp_otpk = content(&item);
    if (!in.bad) {
        /* Clause 5.5.1: smdpSign is made over these four "concatenated data objects" and euiccOtpk's; DER leaves each
         * one encoding, so the four are the octets of the request from the first to the end of the fourth. */
        r->signed_part.data = first.whole;
        r->signed_part.length = (uint32_t)(item.whole - first.whole) + item.whole_length;
    }
    required(&in, TAG_SIGNATURE, &item);
    r->smdp_sign = content(&item);
    leave(&in, &r->extended);

    enter_item(&part, &crt);
    required(&part, CONTEXT(0u), &item);
    octet = fixed(&part, &item, 1u);
    r->key_type = part.bad ? 0u : octet[0];
    required(&part, CONTEXT(1u), &item);
    octet = fixed(&part, &item, 1u);
    r->key_length = part.bad ? 0u : octet[0];
    required(&part, CONTEXT(4u), &item);
    r->host_id = sized(&part, &item, 1u, URDOS_ES10_HOST_ID_MAX);
    leave(&part, &r->extended);
    if (in.bad || part.bad) {
        return URDOS_ES10_BAD;
    }
    /* Clause 5.5.1 lists the type before the template; "AES= '88'" and "key length SHALL by 0x10 bytes". */
    if (!install) {
        r->reason = URDOS_ES10_REASON_UNSUPPORTED_REMOTE_OPERATION_TYPE;
    } else if (r->key_type != 0x88u || r->key_length != 0x10u) {
        r->reason = URDOS_ES10_REASON_UNSUPPORTED_CRT_VALUES;
    }
    return URDOS_ES10_FINE;
}

urdos_es10_status urdos_es10_configure_request_decode(const uint8_t *data, size_t len, urdos_es10_configure_request *r)
{
    cursor in;
    urdos_der_item data_item;
    urdos_der_item item;

    memset(r, 0, sizeof(*r));
    if (!request(&in, data, len, TAG_CONFIGURE_ISDP)) {
        return URDOS_ES10_BAD;
    }
    /* dpProprietaryData [24] DpProprietaryData OPTIONAL: 'B8'. */
    if (optional(&in, CONTEXT_CONSTRUCTED(24u), &data_item)) {
        cursor part;

        r->dp_proprietary_data = with_header(&data_item);
        enter_item(&part, &data_item);
        /* DpProprietaryData has no tagged member: dpOid is [0]. */
        required(&part, CONTEXT(0u), &item);
        r->dp_oid = content(&item);
        if (!part.bad && !oid_shaped(&r->dp_oid)) {
            part.bad = true;
        }
        /* "additional data objects defined by the SM-DP+ MAY follow": theirs, whatever their tags, as long as they are
         * data objects. */
        while (!part.bad && more(&part)) {
            advance(&part);
        }
        in.bad = in.bad || part.bad;
        /* "maximum size including tag and length field: 128 bytes"; beyond it 'incorrectInputValues' (clause 5.5.2). */
        if (data_item.whole_length > URDOS_ES10_DP_PROPRIETARY_DATA_MAX) {
            r->reason = URDOS_ES10_REASON_INCORRECT_INPUT_VALUES;
        }
    }
    leave(&in, &r->extended);
    return in.bad ? URDOS_ES10_BAD : URDOS_ES10_FINE;
}

urdos_es10_status urdos_es10_replace_request_decode(const uint8_t *data, size_t len, urdos_es10_replace_request *r)
{
    /* No tagged member: initialMacChainingValue [0], ppkEnc [1], ppkCmac [2]. */
    cursor in;
    urdos_der_item item;

    memset(r, 0, sizeof(*r));
    if (!request(&in, data, len, TAG_REPLACE_SESSION_KEYS)) {
        return URDOS_ES10_BAD;
    }
    required(&in, CONTEXT(0u), &item);
    r->initial_mac_chaining_value = content(&item);
    required(&in, CONTEXT(1u), &item);
    r->ppk_enc = content(&item);
    required(&in, CONTEXT(2u), &item);
    r->ppk_cmac = content(&item);
    leave(&in, &r->extended);
    return in.bad ? URDOS_ES10_BAD : URDOS_ES10_FINE;
}

/* ---- the responses ---- */

static bool transaction_id_fits(const urdos_es10_octets *id)
{
    return id->data != NULL && id->length >= 1u && id->length <= URDOS_ES10_TRANSACTION_ID_MAX;
}

/* Octets that go into a response as they are: one value under `tag`, DER, and nothing else. */
static bool one_value(const urdos_es10_octets *octets, urdos_der_tag tag)
{
    urdos_der_item item;

    return octets->data != NULL && urdos_der_in_whole(octets->data, octets->length, tag, &item) == URDOS_DER_FITS;
}

static void put(urdos_der_out *out, urdos_der_tag tag, const urdos_es10_octets *octets)
{
    urdos_der_out_value(out, tag, octets->data, octets->length);
}

/* The signature's place, zeros for now: '5F37' around as many octets as the caller will bring. */
static uint8_t *signature_slot(urdos_der_out *out, size_t length, size_t *object_at, size_t *object_end)
{
    uint8_t *place;

    *object_end = urdos_der_out_mark(out);
    place = urdos_der_out_room(out, length);
    urdos_der_out_head(out, TAG_SIGNATURE, *object_end);
    *object_at = urdos_der_out_mark(out);
    return place;
}

/* The Ok alternative [0] and the response's own tag around what is written since `all`; then where everything lies. */
static bool signed_done(urdos_es10_signed *s, urdos_der_out *out, urdos_der_tag response, size_t all, size_t signature_length,
                        uint8_t *signature, size_t object_at, size_t object_end, size_t signed_at, size_t signed_end)
{
    const uint8_t *data;
    size_t len;

    /* A CHOICE under a tag keeps its alternative's tag inside: explicit (X.680 clause 31.2.7 c). */
    urdos_der_out_head(out, CONTEXT_CONSTRUCTED(0u), all);
    urdos_der_out_head(out, response, all);
    data = urdos_der_out_data(out, &len);
    if (data == NULL) {
        return false;
    }
    s->signed_octets = &out->buffer[signed_at];
    s->signed_length = signed_end - signed_at;
    s->signature_object = &out->buffer[object_at];
    s->signature_object_length = object_end - object_at;
    s->signature = signature;
    s->signature_length = signature_length;
    s->response = data;
    s->response_length = len;
    return true;
}

/*
 * ctxParams1 as it is copied into euiccSigned1: CtxParamsForCommonAuthentication [0] of v2.7, or one of the
 * alternatives v3.1 adds, [1] to [3] (clause 5.7.13; urdos/es10_v3.h), which only a version 3 server sends.
 */
static bool ctx_params1_shaped(const urdos_es10_octets *ctx)
{
    unsigned n;

    for (n = 0u; n <= 3u; n++) {
        if (one_value(ctx, CONTEXT_CONSTRUCTED(n))) {
            return true;
        }
    }
    return false;
}

static bool signature_length_fits(size_t length)
{
    return length >= 1u && length <= URDOS_ES10_SIGNATURE_MAX;
}

bool urdos_es10_authenticate_ok_begin(urdos_es10_signed *s, uint8_t *buffer, size_t capacity, const urdos_es10_authenticate_ok *f)
{
    urdos_der_out out;
    size_t all;
    uint8_t *signature;
    size_t object_at;
    size_t object_end;
    size_t signed_end;
    urdos_es10_octets challenge = { f->server_challenge, URDOS_ES10_CHALLENGE };

    memset(s, 0, sizeof(*s));
    /* A member that is not there at all (a NULL) is refused by the writer. */
    if (!transaction_id_fits(&f->transaction_id) || !signature_length_fits(f->signature_length) ||
        !one_value(&f->euicc_info2, TAG_EUICC_INFO2) || !ctx_params1_shaped(&f->ctx_params1) ||
        !one_value(&f->euicc_certificate, TAG_SEQUENCE) || !one_value(&f->eum_certificate, TAG_SEQUENCE)) {
        return false;
    }
    urdos_der_out_begin(&out, buffer, capacity);
    all = urdos_der_out_mark(&out);
    /* AuthenticateResponseOk: euiccSigned1, '5F37', the eUICC's certificate, the EUM's; written last to first. */
    urdos_der_out_raw(&out, f->eum_certificate.data, f->eum_certificate.length);
    urdos_der_out_raw(&out, f->euicc_certificate.data, f->euicc_certificate.length);
    signature = signature_slot(&out, f->signature_length, &object_at, &object_end);
    /* EuiccSigned1: [0], [3], [4], euiccInfo2 under its own 'BF22', the CHOICE under its alternative's tag. */
    signed_end = urdos_der_out_mark(&out);
    urdos_der_out_raw(&out, f->ctx_params1.data, f->ctx_params1.length);
    urdos_der_out_raw(&out, f->euicc_info2.data, f->euicc_info2.length);
    put(&out, CONTEXT(4u), &challenge);
    put(&out, CONTEXT(3u), &f->server_address);
    put(&out, CONTEXT(0u), &f->transaction_id);
    urdos_der_out_head(&out, TAG_SEQUENCE, signed_end);
    return signed_done(s, &out, TAG_AUTHENTICATE_SERVER, all, f->signature_length, signature, object_at, object_end,
                       urdos_der_out_mark(&out), signed_end);
}

bool urdos_es10_prepare_ok_begin(urdos_es10_signed *s, uint8_t *buffer, size_t capacity, const urdos_es10_prepare_ok *f)
{
    urdos_der_out out;
    size_t all;
    uint8_t *signature;
    size_t object_at;
    size_t object_end;
    size_t signed_end;
    size_t otpk_end;
    size_t otpk_at;

    memset(s, 0, sizeof(*s));
    if (!transaction_id_fits(&f->transaction_id) || f->euicc_otpk.data == NULL || !signature_length_fits(f->signature_length)) {
        return false;
    }
    urdos_der_out_begin(&out, buffer, capacity);
    all = urdos_der_out_mark(&out);
    signature = signature_slot(&out, f->signature_length, &object_at, &object_end);
    /* EUICCSigned2: [0], '5F49', hashCc as the OCTET STRING it is. */
    signed_end = urdos_der_out_mark(&out);
    if (f->hash_cc != NULL) {
        urdos_der_out_value(&out, TAG_OCTET_STRING, f->hash_cc, URDOS_ES10_HASH);
    }
    otpk_end = urdos_der_out_mark(&out);
    put(&out, TAG_OTPK, &f->euicc_otpk);
    otpk_at = urdos_der_out_mark(&out);
    put(&out, CONTEXT(0u), &f->transaction_id);
    urdos_der_out_head(&out, TAG_SEQUENCE, signed_end);
    if (!signed_done(s, &out, TAG_PREPARE_DOWNLOAD, all, f->signature_length, signature, object_at, object_end, urdos_der_out_mark(&out),
                     signed_end)) {
        return false;
    }
    s->otpk_object = &out.buffer[otpk_at];
    s->otpk_object_length = otpk_end - otpk_at;
    return true;
}

/*
 * PrepareDeviceChangeResponseOk of SGP.22 v3.1 clause 5.7.26 (urdos/es10_v3.h), made as PrepareDownload's: EUICCSigned3
 * { transactionId [0], eacEuiccOtpk '5F49' (otPK.EUICC.KAeac, when the card made one), hashCc }.
 */
bool urdos_es10_v3_prepare_dc_ok_begin(urdos_es10_signed *s, uint8_t *buffer, size_t capacity, urdos_es10_octets transaction_id,
                                       const uint8_t *otpk, size_t otpk_len, const uint8_t *hash_cc, size_t signature_length)
{
    urdos_der_out out;
    size_t all;
    uint8_t *signature;
    size_t object_at;
    size_t object_end;
    size_t signed_end;

    memset(s, 0, sizeof(*s));
    if (!transaction_id_fits(&transaction_id) || !signature_length_fits(signature_length) || (otpk != NULL && otpk_len == 0u)) {
        return false;
    }
    urdos_der_out_begin(&out, buffer, capacity);
    all = urdos_der_out_mark(&out);
    signature = signature_slot(&out, signature_length, &object_at, &object_end);
    signed_end = urdos_der_out_mark(&out);
    if (hash_cc != NULL) {
        urdos_der_out_value(&out, TAG_OCTET_STRING, hash_cc, URDOS_ES10_HASH);
    }
    if (otpk != NULL) {
        urdos_der_out_value(&out, TAG_OTPK, otpk, otpk_len);
    }
    put(&out, CONTEXT(0u), &transaction_id);
    urdos_der_out_head(&out, TAG_SEQUENCE, signed_end);
    return signed_done(s, &out, CONTEXT_CONSTRUCTED(77u), all, signature_length, signature, object_at, object_end, urdos_der_out_mark(&out),
                       signed_end);
}

bool urdos_es10_cancel_ok_begin(urdos_es10_signed *s, uint8_t *buffer, size_t capacity, const urdos_es10_cancel_ok *f)
{
    urdos_der_out out;
    size_t all;
    uint8_t *signature;
    size_t object_at;
    size_t object_end;
    size_t signed_end;

    memset(s, 0, sizeof(*s));
    if (!transaction_id_fits(&f->transaction_id) || !oid_shaped(&f->smdp_oid) || !cancel_reason(f->reason) ||
        !signature_length_fits(f->signature_length)) {
        return false;
    }
    urdos_der_out_begin(&out, buffer, capacity);
    all = urdos_der_out_mark(&out);
    signature = signature_slot(&out, f->signature_length, &object_at, &object_end);
    /* EuiccCancelSessionSigned has no tagged member: transactionId [0], smdpOid [1], reason [2]. */
    signed_end = urdos_der_out_mark(&out);
    urdos_der_out_unsigned(&out, CONTEXT(2u), f->reason);
    put(&out, CONTEXT(1u), &f->smdp_oid);
    put(&out, CONTEXT(0u), &f->transaction_id);
    urdos_der_out_head(&out, TAG_SEQUENCE, signed_end);
    return signed_done(s, &out, TAG_CANCEL_SESSION, all, f->signature_length, signature, object_at, object_end, urdos_der_out_mark(&out),
                       signed_end);
}

const uint8_t *urdos_es10_signed_finish(urdos_es10_signed *s, const uint8_t *signature, size_t signature_length, size_t *len)
{
    *len = 0u;
    if (s->signature == NULL || signature == NULL || signature_length != s->signature_length) {
        return NULL;
    }
    memcpy(s->signature, signature, signature_length);
    *len = s->response_length;
    return s->response;
}

/* AuthenticateResponseError and PrepareDownloadResponseError: the second alternative, [1], of a transactionId [0] and
 * the code as the INTEGER it is. */
static const uint8_t *error_response(uint8_t *buffer, size_t capacity, urdos_der_tag response, const urdos_es10_octets *transaction_id,
                                     unsigned code, size_t *len)
{
    urdos_der_out out;
    size_t all;

    *len = 0u;
    if (!transaction_id_fits(transaction_id)) {
        return NULL;
    }
    urdos_der_out_begin(&out, buffer, capacity);
    all = urdos_der_out_mark(&out);
    urdos_der_out_unsigned(&out, TAG_INTEGER, code);
    put(&out, CONTEXT(0u), transaction_id);
    urdos_der_out_head(&out, CONTEXT_CONSTRUCTED(1u), all);
    urdos_der_out_head(&out, response, all);
    return urdos_der_out_data(&out, len);
}

const uint8_t *urdos_es10_authenticate_error_encode(uint8_t *buffer, size_t capacity, urdos_es10_octets transaction_id, unsigned code,
                                                    size_t *len)
{
    if (!one_of(authenticate_errors, sizeof(authenticate_errors), code)) {
        *len = 0u;
        return NULL;
    }
    return error_response(buffer, capacity, TAG_AUTHENTICATE_SERVER, &transaction_id, code, len);
}

const uint8_t *urdos_es10_prepare_error_encode(uint8_t *buffer, size_t capacity, urdos_es10_octets transaction_id, unsigned code, size_t *len)
{
    if (!one_of(download_errors, sizeof(download_errors), code)) {
        *len = 0u;
        return NULL;
    }
    return error_response(buffer, capacity, TAG_PREPARE_DOWNLOAD, &transaction_id, code, len);
}

const uint8_t *urdos_es10_cancel_error_encode(uint8_t *buffer, size_t capacity, unsigned code, size_t *len)
{
    urdos_der_out out;
    size_t all;

    *len = 0u;
    if (!one_of(cancel_errors, sizeof(cancel_errors), code)) {
        return NULL;
    }
    urdos_der_out_begin(&out, buffer, capacity);
    all = urdos_der_out_mark(&out);
    /* cancelSessionResponseError: the second alternative, an INTEGER under [1]. */
    urdos_der_out_unsigned(&out, CONTEXT(1u), code);
    urdos_der_out_head(&out, TAG_CANCEL_SESSION, all);
    return urdos_der_out_data(&out, len);
}

/* ---- LoadCRL (SGP.22 v2.7 clause 5.7.12) ---- */

urdos_es10_status urdos_es10_load_crl_request_decode(const uint8_t *data, size_t len, urdos_es10_octets *crl)
{
    /* No tagged member: crl [0], CertificateList's members under it (AUTOMATIC TAGS, ITU-T X.680 (02/2021) clause 25.3). */
    cursor in;
    urdos_der_item item;
    bool extended = false;

    memset(crl, 0, sizeof(*crl));
    if (!request(&in, data, len, TAG_LOAD_CRL)) {
        return URDOS_ES10_BAD;
    }
    if (required(&in, CONTEXT_CONSTRUCTED(0u), &item)) {
        *crl = content(&item);
    }
    leave(&in, &extended);
    return in.bad ? URDOS_ES10_BAD : URDOS_ES10_FINE;
}

static const uint8_t load_crl_errors[] = {
#define X(NAME, VALUE) VALUE,
    URDOS_ES10_LOAD_CRL_ERRORS(X)
#undef X
};

const uint8_t *urdos_es10_load_crl_ok_encode(uint8_t *buffer, size_t capacity, const uint8_t *missing, size_t count, size_t *len)
{
    urdos_der_out out;
    size_t all;
    size_t ok;
    size_t parts;
    size_t i;

    *len = 0u;
    if (missing == NULL && count != 0u) {
        return NULL;
    }
    urdos_der_out_begin(&out, buffer, capacity);
    all = urdos_der_out_mark(&out);
    ok = urdos_der_out_mark(&out);
    /* LoadCRLResponseOk ::= SEQUENCE { missingParts SEQUENCE OF INTEGER OPTIONAL }: missingParts [0], "present when ... not all the segments have been processed". */
    if (count != 0u) {
        parts = urdos_der_out_mark(&out);
        for (i = count; i > 0u; i--) {
            urdos_der_out_unsigned(&out, TAG_INTEGER, missing[i - 1u]);
        }
        urdos_der_out_head(&out, CONTEXT_CONSTRUCTED(0u), parts);
    }
    /* loadCRLResponseOk: the first alternative, [0] (the CHOICE has no tagged member). */
    urdos_der_out_head(&out, CONTEXT_CONSTRUCTED(0u), ok);
    urdos_der_out_head(&out, TAG_LOAD_CRL, all);
    return urdos_der_out_data(&out, len);
}

const uint8_t *urdos_es10_load_crl_error_encode(uint8_t *buffer, size_t capacity, unsigned code, size_t *len)
{
    urdos_der_out out;
    size_t all;

    *len = 0u;
    if (!one_of(load_crl_errors, sizeof(load_crl_errors), code)) {
        return NULL;
    }
    urdos_der_out_begin(&out, buffer, capacity);
    all = urdos_der_out_mark(&out);
    /* loadCRLResponseError: the second alternative, an INTEGER under [1]. */
    urdos_der_out_unsigned(&out, CONTEXT(1u), code);
    urdos_der_out_head(&out, TAG_LOAD_CRL, all);
    return urdos_der_out_data(&out, len);
}

static const uint8_t *object(uint8_t *buffer, size_t capacity, urdos_der_tag tag, const uint8_t *value, size_t value_length, size_t *len)
{
    urdos_der_out out;

    *len = 0u;
    if (value == NULL) {
        return NULL;
    }
    urdos_der_out_begin(&out, buffer, capacity);
    urdos_der_out_value(&out, tag, value, value_length);
    return urdos_der_out_data(&out, len);
}

const uint8_t *urdos_es10_signature_object(uint8_t *buffer, size_t capacity, const uint8_t *signature, size_t signature_length, size_t *len)
{
    return object(buffer, capacity, TAG_SIGNATURE, signature, signature_length, len);
}

const uint8_t *urdos_es10_otpk_object(uint8_t *buffer, size_t capacity, const uint8_t *otpk, size_t otpk_length, size_t *len)
{
    return object(buffer, capacity, TAG_OTPK, otpk, otpk_length, len);
}

/* ---- the bound profile package, command by command ---- */

/* What the next segment begins with, in the order of clause 2.5.5; a state IN_ is followed by the state after its sequence. */
enum {
    AT_PACKAGE = 0,     /* the header of 'BF36' and 'BF23' */
    AT_FIRST_87,        /* the header of 'A0' and a '87' */
    IN_FIRST_87,        /* a further '87' */
    AT_88,              /* the header of 'A1' */
    IN_88,              /* a '88' */
    AT_SECOND_87_OR_86, /* the header of 'A2' and a '87', or the header of 'A3' */
    IN_SECOND_87,       /* a further '87' */
    AT_86,              /* the header of 'A3' */
    IN_86,              /* a '86' */
    AT_END
};

void urdos_es10_bpp_begin(urdos_es10_bpp *bpp, uint32_t segment_max)
{
    memset(bpp, 0, sizeof(*bpp));
    bpp->where = AT_PACKAGE;
    bpp->segment_max = segment_max;
}

bool urdos_es10_bpp_done(const urdos_es10_bpp *bpp)
{
    return bpp->where == AT_END;
}

urdos_es10_bpp_status urdos_es10_bpp_feed(urdos_es10_bpp *bpp, const uint8_t *data, size_t len, uint8_t block, bool last_block,
                                          urdos_es10_bpp_command *command)
{
    /* Worked on a copy: a refused command leaves the recogniser where it was (clause 3.1.5). */
    urdos_es10_bpp s = *bpp;
    urdos_es10_bpp_command c;
    size_t at = 0u;
    size_t part;

    memset(command, 0, sizeof(*command));
    memset(&c, 0, sizeof(c));
    if (data == NULL || len == 0u) {
        return URDOS_ES10_BPP_BAD;
    }
    if (s.tlv_left == 0u) {
        /* A segment begins: what is due, by where the package stands. */
        urdos_der_tag sequence_tag = 0u;
        urdos_der_tag member_tag = 0u;
        urdos_der_tag tag;
        uint32_t length;
        uint32_t *holder = &s.sequence_left;
        size_t size;
        uint8_t header = URDOS_ES10_BPP_NO_HEADER;
        uint8_t segment = URDOS_ES10_BPP_NO_SEGMENT;

        /* Clause 2.5.5: "At the beginning of each segment the block number of the STORE DATA commands SHALL be reset." */
        if (block != 0u) {
            return URDOS_ES10_BPP_BAD;
        }
        /* The header alone: a command holds the beginning of a TLV, and what the length promises comes in the commands after. */
        size = urdos_der_in_head(data, len, &tag, &length);
        if (size == 0u) {
            return URDOS_ES10_BPP_BAD;
        }
        if (s.where == AT_SECOND_87_OR_86 && tag == CONTEXT_CONSTRUCTED(3u)) {
            /* secondSequenceOf87 is OPTIONAL, "absent if no content" (Table 4). */
            s.where = AT_86;
        }
        switch (s.where) {
        case AT_PACKAGE:
            sequence_tag = TAG_BOUND_PROFILE_PACKAGE;
            header = URDOS_ES10_BPP_PACKAGE;
            member_tag = TAG_INITIALISE;
            segment = URDOS_ES10_BPP_INITIALISE;
            holder = &s.package_left;
            break;
        case AT_FIRST_87:
        case IN_FIRST_87:
            /* The sequence's first '87' comes with its header. */
            if (s.where == AT_FIRST_87) {
                sequence_tag = CONTEXT_CONSTRUCTED(0u);
                header = URDOS_ES10_BPP_FIRST_87;
            }
            member_tag = CONTEXT(7u);
            segment = URDOS_ES10_BPP_CONFIGURE;
            break;
        case AT_88:
            sequence_tag = CONTEXT_CONSTRUCTED(1u);
            header = URDOS_ES10_BPP_SEQUENCE_88;
            break;
        case IN_88:
            member_tag = CONTEXT(8u);
            segment = URDOS_ES10_BPP_METADATA;
            break;
        case AT_SECOND_87_OR_86:
        case IN_SECOND_87:
            if (s.where == AT_SECOND_87_OR_86) {
                sequence_tag = CONTEXT_CONSTRUCTED(2u);
                header = URDOS_ES10_BPP_SECOND_87;
            }
            member_tag = CONTEXT(7u);
            segment = URDOS_ES10_BPP_KEYS;
            break;
        case AT_86:
            sequence_tag = CONTEXT_CONSTRUCTED(3u);
            header = URDOS_ES10_BPP_SEQUENCE_86;
            break;
        case IN_86:
            member_tag = CONTEXT(6u);
            segment = URDOS_ES10_BPP_PROFILE;
            break;
        default:
            return URDOS_ES10_BPP_UNEXPECTED;
        }
        if (header != URDOS_ES10_BPP_NO_HEADER) {
            if (tag != sequence_tag) {
                return URDOS_ES10_BPP_UNEXPECTED;
            }
            if (header == URDOS_ES10_BPP_PACKAGE) {
                s.package_left = length;
            } else {
                /* A sequence lies in the package whole, has a TLV at least (Table 4: each '8x' is M where its sequence
                 * is there), and the sequence of '86' is the last thing in it. */
                if (size > s.package_left || length > s.package_left - size || length == 0u) {
                    return URDOS_ES10_BPP_BAD;
                }
                s.package_left -= (uint32_t)size + length;
                if (header == URDOS_ES10_BPP_SEQUENCE_86 && s.package_left != 0u) {
                    return URDOS_ES10_BPP_BAD;
                }
                s.sequence_left = length;
                s.where++;
            }
            c.header = header;
            c.promised = length;
            at = size;
            if (segment == URDOS_ES10_BPP_NO_SEGMENT) {
                /* The headers of 'A1' and 'A3' are a segment by themselves. */
                if (at != len || !last_block) {
                    return URDOS_ES10_BPP_BAD;
                }
                *bpp = s;
                *command = c;
                return URDOS_ES10_BPP_FINE;
            }
            size = urdos_der_in_head(&data[at], len - at, &tag, &length);
            if (size == 0u) {
                return URDOS_ES10_BPP_BAD;
            }
        }
        if (tag != member_tag) {
            return URDOS_ES10_BPP_UNEXPECTED;
        }
        /* The TLV is one the caller takes, and lies whole in what holds it. */
        if (length > s.segment_max || size > s.segment_max - length || (uint32_t)size + length > *holder) {
            return URDOS_ES10_BPP_BAD;
        }
        *holder -= (uint32_t)size + length;
        s.tlv_tag = tag;
        s.tlv_length = (uint32_t)size + length;
        s.tlv_left = s.tlv_length;
        s.tlv_value_at = (uint32_t)size;
        s.segment = segment;
    } else if (block != s.next_block) {
        /* The blocks of a chain are numbered on from 0. */
        return URDOS_ES10_BPP_BAD;
    }
    /* The command's part of the open TLV; a segment is a chain by itself, so nothing stands behind the TLV's end, and
     * the chain's last block is the one that ends it. */
    part = len - at;
    if (part > s.tlv_left) {
        return URDOS_ES10_BPP_BAD;
    }
    c.segment = s.segment;
    c.tag = s.tlv_tag;
    c.data = &data[at];
    c.length = (uint32_t)part;
    c.at = s.tlv_length - s.tlv_left;
    c.whole_length = s.tlv_length;
    c.value_at = s.tlv_value_at;
    s.tlv_left -= (uint32_t)part;
    c.ends = s.tlv_left == 0u;
    if (c.ends != last_block) {
        return URDOS_ES10_BPP_BAD;
    }
    s.next_block = (uint8_t)(block + 1u);
    if (c.ends) {
        if (s.where == AT_PACKAGE) {
            s.where = AT_FIRST_87;
        } else if (s.sequence_left == 0u) {
            s.where++;
        }
        c.package_ends = s.where == AT_END;
        c.sequence_ends = s.sequence_left == 0u;
    }
    *bpp = s;
    *command = c;
    return URDOS_ES10_BPP_FINE;
}
