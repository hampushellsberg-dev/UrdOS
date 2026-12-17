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
 * UrdOS: the ES10 messages of SGP.22 v3.1 beside those of v2.7 (core/include/urdos/es10_v3.h). The module is
 * RSPDefinitions of SGP.22 v3.1 Annex H (AUTOMATIC TAGS, EXTENSIBILITY IMPLIED), read through the tree's DER walk and
 * written by its DER writer, as core/src/es10_rsp.c does for v2.7.
 */
#include <string.h>

#include "urdos/es10_v3.h"

#define UNIVERSAL(n) URDOS_DER_TAG(URDOS_DER_UNIVERSAL, (n))
#define CONTEXT(n) URDOS_DER_TAG(URDOS_DER_CONTEXT, (n))
#define CONTEXT_CONSTRUCTED(n) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (n))
#define TAG_BOOLEAN UNIVERSAL(1u)
#define TAG_INTEGER UNIVERSAL(2u)
#define TAG_BIT_STRING UNIVERSAL(3u)
#define TAG_OCTET_STRING UNIVERSAL(4u)
#define TAG_SEQUENCE URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, 16u)
/* [APPLICATION 55] a signature, [APPLICATION 73] a one-time key, [APPLICATION 26] an ICCID ('5A'), [APPLICATION 28] a tag list ('5C'). */
#define TAG_SIGNATURE URDOS_DER_TAG(0x40u, 55u)
#define TAG_OTPK URDOS_DER_TAG(0x40u, 73u)
#define TAG_ICCID URDOS_DER_TAG(0x40u, 26u)
#define TAG_TAG_LIST URDOS_DER_TAG(0x40u, 28u)
#define ICCID_LEN 10u
#define HASH_CC_LEN 32u

static const struct {
    uint8_t number;
    uint8_t kind;
} TAGS[] = {
#define X(number, name, kind) { (number), (kind) },
    URDOS_ES10_V3_TAGS(X)
#undef X
};

unsigned urdos_es10_v3_tag_kind(uint32_t tag_number)
{
    size_t i;

    for (i = 0u; i < sizeof(TAGS) / sizeof(TAGS[0]); i++) {
        if (TAGS[i].number == tag_number) {
            return TAGS[i].kind;
        }
    }
    return 0u;
}

static bool written(const urdos_der_out *out)
{
    size_t len = 0u;

    return urdos_der_out_data(out, &len) != NULL;
}

static urdos_es10_octets content(const urdos_der_item *item)
{
    urdos_es10_octets o = { item->value, item->length };

    return o;
}

static urdos_es10_octets whole(const urdos_der_item *item)
{
    urdos_es10_octets o = { item->whole, item->whole_length };

    return o;
}

/* The members of a SEQUENCE, taken in their order; what stands behind the last is the extension rule's (urdos_der_walk_end). */
typedef struct {
    urdos_der_walk walk;
    urdos_der_tag asked[12];
    size_t count;
    bool bad;
} members;

static void begin(members *m, const uint8_t *data, size_t len)
{
    memset(m, 0, sizeof(*m));
    urdos_der_walk_begin(&m->walk, data, len);
    m->bad = m->walk.state == URDOS_DER_IN_BAD;
}

static bool take(members *m, urdos_der_tag tag, urdos_der_item *item)
{
    if (m->count < sizeof(m->asked) / sizeof(m->asked[0])) {
        m->asked[m->count++] = tag;
    } else {
        m->bad = true;
    }
    if (m->bad || !urdos_der_walk_take(&m->walk, tag, item)) {
        memset(item, 0, sizeof(*item));
        m->bad = m->bad || m->walk.state == URDOS_DER_IN_BAD;
        return false;
    }
    m->bad = m->walk.state == URDOS_DER_IN_BAD;
    return true;
}

static void need(members *m, urdos_der_tag tag, urdos_der_item *item)
{
    if (!take(m, tag, item)) {
        m->bad = true;
    }
}

static void end(members *m)
{
    bool extended = false;

    if (!m->bad && urdos_der_walk_end(&m->walk, m->asked, m->count, URDOS_DER_AGAIN_BY_TAG, &extended) != URDOS_DER_FITS) {
        m->bad = true;
    }
}

/* A SEQUENCE OF Certificate or of CertificateList: each a SEQUENCE, at most `most`. */
static bool list_of(const urdos_der_item *list, urdos_rsp_span *out, size_t most, uint8_t *count)
{
    urdos_der_item item;
    size_t at = 0u;
    urdos_der_in_status status;

    *count = 0u;
    while ((status = urdos_der_in_next(list->value, list->length, &at, &item)) == URDOS_DER_IN_ITEM) {
        if (item.tag != TAG_SEQUENCE || *count == most) {
            return false;
        }
        out[*count].data = item.whole;
        out[*count].len = item.whole_length;
        (*count)++;
    }
    return status == URDOS_DER_IN_END && *count > 0u;
}

/* serverSigned1 (v3.1 clause 5.7.13): [0] [1] [3] [4], then sessionContext [5] and serverRspCapability [6]. */
static bool server_signed1(const urdos_der_item *signed1, urdos_es10_v3_authenticate *r)
{
    members m;
    members c;
    urdos_der_item item;
    urdos_der_item context;
    bool flag = false;

    begin(&m, signed1->value, signed1->length);
    /* "In case of a missing or damaged Transaction ID in the command data, transactionIdError SHALL be reported". */
    if (take(&m, CONTEXT(0u), &item) && item.length >= 1u && item.length <= URDOS_ES10_TRANSACTION_ID_MAX) {
        r->transaction_id = content(&item);
    }
    need(&m, CONTEXT(1u), &item);
    r->euicc_challenge = (item.length == 16u) ? item.value : NULL;
    need(&m, CONTEXT(3u), &item);
    r->server_address = content(&item);
    need(&m, CONTEXT(4u), &item);
    r->server_challenge = (item.length == 16u) ? item.value : NULL;
    if (take(&m, CONTEXT_CONSTRUCTED(5u), &context)) {
        r->has_session_context = true;
        begin(&c, context.value, context.length);
        need(&c, CONTEXT(0u), &item);
        m.bad = m.bad || item.length != 3u;
        need(&c, CONTEXT(1u), &item);
        m.bad = m.bad || !urdos_der_in_boolean(item.value, item.length, &flag);
        r->crl_stapling_used = flag;
        if (take(&c, CONTEXT(2u), &item)) {
            r->ci_pkid_v3 = content(&item);
        }
        (void)take(&c, CONTEXT_CONSTRUCTED(3u), &item);
        end(&c);
        m.bad = m.bad || c.bad;
    }
    if (take(&m, CONTEXT(6u), &item)) {
        uint32_t bit;

        r->has_server_capability = true;
        if (item.length < 1u || item.value[0] > 7u) {
            m.bad = true;
        }
        for (bit = 0u; !m.bad && bit < 32u && 1u + bit / 8u < item.length; bit++) {
            if ((item.value[1u + bit / 8u] & (0x80u >> (bit % 8u))) != 0u) {
                r->server_capability |= 1u << bit;
            }
        }
    }
    end(&m);
    return !m.bad && r->euicc_challenge != NULL && r->server_challenge != NULL;
}

urdos_es10_status urdos_es10_v3_authenticate_decode(const uint8_t *data, size_t len, urdos_es10_v3_authenticate *r)
{
    urdos_der_item request;
    urdos_der_item item;
    urdos_der_item signed1;
    urdos_der_item ctx;
    members m;
    members inner;

    if (r == NULL) {
        return URDOS_ES10_BAD;
    }
    memset(r, 0, sizeof(*r));
    if (data == NULL || urdos_der_in_whole(data, len, CONTEXT_CONSTRUCTED(56u), &request) != URDOS_DER_FITS) {
        return URDOS_ES10_BAD;
    }
    begin(&m, request.value, request.length);
    need(&m, TAG_SEQUENCE, &signed1);
    r->server_signed1 = whole(&signed1);
    need(&m, TAG_SIGNATURE, &item);
    r->server_signature1 = content(&item);
    if (take(&m, TAG_OCTET_STRING, &item)) {
        r->ci_pkid = content(&item);
        /* A zero-length value: the octets of the request as a place, not NULL (clause 5.7.13: "MAY also have zero length"). */
        if (r->ci_pkid.data == NULL) {
            r->ci_pkid.data = item.whole;
        }
    } else {
        r->v3 = true;
    }
    need(&m, TAG_SEQUENCE, &item);
    r->server_certificate = whole(&item);
    /* ctxParams1: one of the four alternatives, each a constructed [n]. */
    if (!m.bad && m.walk.state == URDOS_DER_IN_ITEM && URDOS_DER_FORM(m.walk.item.tag) == URDOS_DER_CONTEXT_CONSTRUCTED &&
        (m.walk.item.tag & 0x00FFFFFFu) <= 3u) {
        r->ctx_kind = (uint8_t)(m.walk.item.tag & 0x00FFFFFFu);
        need(&m, m.walk.item.tag, &ctx);
        r->ctx_params1 = whole(&ctx);
    } else {
        m.bad = true;
    }
    if (take(&m, CONTEXT_CONSTRUCTED(1u), &item)) {
        r->has_others = true;
        m.bad = m.bad || !list_of(&item, r->others, URDOS_RSP_CHAIN_OTHERS_MAX, &r->others_count);
    }
    if (take(&m, CONTEXT_CONSTRUCTED(2u), &item)) {
        r->has_crl_list = true;
        m.bad = m.bad || !list_of(&item, r->crls, URDOS_CRL_MAX, &r->crl_count);
    }
    end(&m);
    if (m.bad || !server_signed1(&signed1, r)) {
        return URDOS_ES10_BAD;
    }
    if (r->ctx_kind == URDOS_ES10_V3_CTX_COMMON) {
        /* CtxParamsForCommonAuthentication { matchingId [0] UTF8String OPTIONAL, deviceInfo [1], ... }: only whether the first is there. */
        begin(&inner, ctx.value, ctx.length);
        r->has_matching_id = take(&inner, CONTEXT(0u), &item);
    }
    if (r->ctx_kind == URDOS_ES10_V3_CTX_DEVICE_CHANGE || r->ctx_kind == URDOS_ES10_V3_CTX_PROFILE_RECOVERY) {
        /* CtxParamsForDeviceChange and CtxParamsForProfileRecovery begin with the iccid. */
        begin(&inner, ctx.value, ctx.length);
        need(&inner, TAG_ICCID, &item);
        r->iccid = (item.length == ICCID_LEN) ? item.value : NULL;
        if (inner.bad || r->iccid == NULL) {
            return URDOS_ES10_BAD;
        }
    }
    r->v3 = r->v3 || r->has_session_context || r->has_server_capability || r->ctx_kind != URDOS_ES10_V3_CTX_COMMON || r->has_others ||
            r->has_crl_list;
    return URDOS_ES10_FINE;
}

const uint8_t *urdos_es10_v3_authenticate_error_encode(uint8_t *buffer, size_t capacity, urdos_es10_octets transaction_id, unsigned code, size_t *len)
{
    urdos_der_out out;
    size_t outer;
    size_t inner;

    if (transaction_id.length > URDOS_ES10_TRANSACTION_ID_MAX || (transaction_id.length == 0u && code != URDOS_ES10_V3_AUTHENTICATE_TRANSACTION_ID_ERROR) ||
        code > 127u) {
        return NULL;
    }
    urdos_der_out_begin(&out, buffer, capacity);
    outer = urdos_der_out_mark(&out);
    inner = urdos_der_out_mark(&out);
    urdos_der_out_unsigned(&out, TAG_INTEGER, code);
    urdos_der_out_value(&out, CONTEXT(0u), transaction_id.data, transaction_id.length);
    urdos_der_out_head(&out, CONTEXT_CONSTRUCTED(1u), inner);
    urdos_der_out_head(&out, CONTEXT_CONSTRUCTED(56u), outer);
    return urdos_der_out_data(&out, len);
}

urdos_es10_status urdos_es10_v3_signed_decode(uint32_t tag_number, const uint8_t *data, size_t len, urdos_es10_v3_signed_request *r)
{
    urdos_der_item request;
    urdos_der_item signed_part;
    urdos_der_item item;
    members m;
    members s;
    bool flag = false;

    if (r == NULL) {
        return URDOS_ES10_BAD;
    }
    memset(r, 0, sizeof(*r));
    if (urdos_es10_v3_tag_kind(tag_number) != URDOS_ES10_V3_FUNCTION || data == NULL ||
        urdos_der_in_whole(data, len, CONTEXT_CONSTRUCTED(tag_number), &request) != URDOS_DER_FITS) {
        return URDOS_ES10_BAD;
    }
    begin(&m, request.value, request.length);
    need(&m, TAG_SEQUENCE, &signed_part);
    r->signed_part = whole(&signed_part);
    need(&m, TAG_SIGNATURE, &item);
    r->signature = content(&item);
    r->signature_object = whole(&item);
    if (tag_number == 0x4Du && take(&m, TAG_OCTET_STRING, &item)) {
        r->hash_cc = (item.length == HASH_CC_LEN) ? item.value : NULL;
        m.bad = m.bad || r->hash_cc == NULL;
    }
    end(&m);
    if (m.bad) {
        return URDOS_ES10_BAD;
    }
    /* Each signed part has the transactionId [0] first; smdsSigned2's other content "is not required to" be verified (clause 5.7.24). */
    begin(&s, signed_part.value, signed_part.length);
    need(&s, CONTEXT(0u), &item);
    if (s.bad || item.length < 1u || item.length > URDOS_ES10_TRANSACTION_ID_MAX) {
        return URDOS_ES10_BAD;
    }
    r->transaction_id = content(&item);
    if (tag_number == 0x4Du || tag_number == 0x62u) {
        /* SmdpSigned4 { transactionId [0], ccRequiredFlag BOOLEAN, activationCodeForProfileRecovery [1] UTF8String (SIZE(0..255)) OPTIONAL }. */
        need(&s, TAG_BOOLEAN, &item);
        s.bad = s.bad || !urdos_der_in_boolean(item.value, item.length, &flag);
        r->cc_required = flag;
        if (take(&s, CONTEXT(1u), &item) && item.length > 255u) {
            s.bad = true;
        }
        end(&s);
    } else if (tag_number == 0x4Bu) {
        /* SmdpSigned5 { transactionId [0], deviceChangeResponse [1] DeviceChangeResponse }: a CHOICE, so [1] is explicit. */
        urdos_der_item choice;
        urdos_der_item alternative;
        members d;

        need(&s, CONTEXT_CONSTRUCTED(1u), &choice);
        end(&s);
        if (s.bad || urdos_der_in_single(choice.value, choice.length, &alternative) != URDOS_DER_FITS) {
            return URDOS_ES10_BAD;
        }
        if (alternative.tag == CONTEXT_CONSTRUCTED(1u)) {
            urdos_der_item crt;
            urdos_der_item sequence;
            members c;

            /*
             * EncryptedDeviceChangeData { controlRefTemplate [6] IMPLICIT ControlRefTemplate, eacSmdpOtpk [APPLICATION
             * 73], sequenceOf87 [1] SEQUENCE OF [7] OCTET STRING }; ControlRefTemplate { keyType [0] Octet1, keyLen [1]
             * Octet1, hostId [4] OctetTo16 } (clause 5.5.1). The values of the template are the session's to judge
             * (unsupportedCrtValues); what is not the type is '6A 80' as for any other member.
             */
            r->encrypted = true;
            begin(&d, alternative.value, alternative.length);
            need(&d, CONTEXT_CONSTRUCTED(6u), &crt);
            need(&d, TAG_OTPK, &item);
            r->smdp_otpk = content(&item);
            need(&d, CONTEXT_CONSTRUCTED(1u), &sequence);
            r->segments = content(&sequence);
            end(&d);
            if (d.bad) {
                return URDOS_ES10_BAD;
            }
            begin(&c, crt.value, crt.length);
            need(&c, CONTEXT(0u), &item);
            c.bad = c.bad || item.length != 1u;
            r->key_type = c.bad ? 0u : item.value[0];
            need(&c, CONTEXT(1u), &item);
            c.bad = c.bad || item.length != 1u;
            r->key_length = c.bad ? 0u : item.value[0];
            need(&c, CONTEXT(4u), &item);
            c.bad = c.bad || item.length < 1u || item.length > 16u;
            r->host_id = content(&item);
            end(&c);
            if (c.bad) {
                return URDOS_ES10_BAD;
            }
            /* Every member of sequenceOf87 is a [7] OCTET STRING, '87', each whole. */
            {
                size_t at = 0u;
                urdos_der_in_status status;

                while ((status = urdos_der_in_next(sequence.value, sequence.length, &at, &item)) == URDOS_DER_IN_ITEM) {
                    if (item.tag != CONTEXT(7u)) {
                        return URDOS_ES10_BAD;
                    }
                }
                if (status != URDOS_DER_IN_END) {
                    return URDOS_ES10_BAD;
                }
            }
        } else if (alternative.tag == CONTEXT_CONSTRUCTED(0u)) {
            if (urdos_es10_v3_device_change_data_decode(alternative.value, alternative.length, r) != URDOS_ES10_FINE) {
                return URDOS_ES10_BAD;
            }
        } else {
            return URDOS_ES10_BAD;
        }
    } else {
        /* smdsSigned2 and smdpSigned6: the requestSpecificData CHOICE behind the transactionId is passed over. */
        s.walk.state = URDOS_DER_IN_END;
    }
    return s.bad ? URDOS_ES10_BAD : URDOS_ES10_FINE;
}

urdos_es10_status urdos_es10_v3_device_change_data_decode(const uint8_t *members_octets, size_t len, urdos_es10_v3_signed_request *r)
{
    urdos_der_item item;
    members d;

    if (r == NULL || members_octets == NULL) {
        return URDOS_ES10_BAD;
    }
    r->device_change_data.data = members_octets;
    r->device_change_data.length = len;
    r->iccid = NULL;
    r->delete_old_profile = false;
    r->delete_notification_support = false;
    r->notification_address.data = NULL;
    r->notification_address.length = 0u;
    /* DeviceChangeData { iccid, activationCodeForDc [0], deleteOldProfile [1] NULL, deleteNotificationForDcSupport [2] NULL, notificationAddress [3], profileRecoverySupport [4] NULL, profileRecoveryValidityPeriod [5] }. */
    begin(&d, members_octets, len);
    need(&d, TAG_ICCID, &item);
    r->iccid = (!d.bad && item.length == ICCID_LEN) ? item.value : NULL;
    need(&d, CONTEXT(0u), &item);
    d.bad = d.bad || item.length > 255u;
    if (take(&d, CONTEXT(1u), &item)) {
        d.bad = d.bad || !urdos_der_in_null(item.value, item.length);
        r->delete_old_profile = true;
    }
    if (take(&d, CONTEXT(2u), &item)) {
        d.bad = d.bad || !urdos_der_in_null(item.value, item.length);
        r->delete_notification_support = true;
    }
    if (take(&d, CONTEXT(3u), &item)) {
        r->notification_address = content(&item);
    }
    if (take(&d, CONTEXT(4u), &item)) {
        d.bad = d.bad || !urdos_der_in_null(item.value, item.length);
    }
    (void)take(&d, CONTEXT(5u), &item);
    end(&d);
    return (d.bad || r->iccid == NULL) ? URDOS_ES10_BAD : URDOS_ES10_FINE;
}

bool urdos_es10_v3_verify_answer(urdos_der_out *out, uint32_t tag_number, unsigned code)
{
    size_t outer;

    if (out == NULL || code > 127u || (tag_number != 0x45u && tag_number != 0x60u && tag_number != 0x62u)) {
        return false;
    }
    outer = urdos_der_out_mark(out);
    if (code == 0u) {
        urdos_der_out_value(out, CONTEXT(0u), NULL, 0u);
    } else {
        urdos_der_out_unsigned(out, CONTEXT(1u), code);
    }
    urdos_der_out_head(out, CONTEXT_CONSTRUCTED(tag_number), outer);
    return written(out);
}

bool urdos_es10_v3_device_change_answer(urdos_der_out *out, const urdos_es10_octets *device_change_data, unsigned code)
{
    size_t outer;

    if (out == NULL || code > 127u || (code == 0u && device_change_data == NULL)) {
        return false;
    }
    outer = urdos_der_out_mark(out);
    if (code == 0u) {
        urdos_der_out_value(out, CONTEXT_CONSTRUCTED(0u), device_change_data->data, device_change_data->length);
    } else {
        urdos_der_out_unsigned(out, CONTEXT(1u), code);
    }
    urdos_der_out_head(out, CONTEXT_CONSTRUCTED(0x4Bu), outer);
    return written(out);
}

bool urdos_es10_v3_prepare_dc_error(urdos_der_out *out, urdos_es10_octets transaction_id, unsigned code)
{
    size_t outer;
    size_t inner;

    if (out == NULL || code > 127u || transaction_id.length < 1u || transaction_id.length > URDOS_ES10_TRANSACTION_ID_MAX) {
        return false;
    }
    outer = urdos_der_out_mark(out);
    inner = urdos_der_out_mark(out);
    urdos_der_out_unsigned(out, TAG_INTEGER, code);
    urdos_der_out_value(out, CONTEXT(0u), transaction_id.data, transaction_id.length);
    urdos_der_out_head(out, CONTEXT_CONSTRUCTED(1u), inner);
    urdos_der_out_head(out, CONTEXT_CONSTRUCTED(0x4Du), outer);
    return written(out);
}

bool urdos_es10_v3_alert_metadata(urdos_der_out *out, const uint8_t *iccid, const uint8_t *tags, size_t tags_len)
{
    size_t outer;
    size_t inner;

    if (out == NULL || tags == NULL) {
        return false;
    }
    outer = urdos_der_out_mark(out);
    inner = urdos_der_out_mark(out);
    urdos_der_out_value(out, TAG_TAG_LIST, tags, tags_len);
    if (iccid != NULL) {
        urdos_der_out_value(out, TAG_ICCID, iccid, ICCID_LEN);
    }
    urdos_der_out_head(out, CONTEXT_CONSTRUCTED(0u), inner);
    urdos_der_out_head(out, CONTEXT_CONSTRUCTED(74u), outer);
    return written(out);
}

bool urdos_es10_v3_alert_pending(urdos_der_out *out, unsigned which, const uint8_t *address, size_t address_len)
{
    size_t outer;
    size_t inner;

    if (out == NULL || which > 3u || (which == 3u && address == NULL && address_len != 0u)) {
        return false;
    }
    outer = urdos_der_out_mark(out);
    inner = urdos_der_out_mark(out);
    if (which == 3u) {
        urdos_der_out_value(out, CONTEXT(3u), address, address_len);
    } else {
        urdos_der_out_value(out, CONTEXT(which), NULL, 0u);
    }
    /* pendingOperationAlert [1] ServerWithPendingOperation: a CHOICE, so its tag is explicit (ITU-T X.680 clause 31.2.7 c). */
    urdos_der_out_head(out, CONTEXT_CONSTRUCTED(1u), inner);
    urdos_der_out_head(out, CONTEXT_CONSTRUCTED(74u), outer);
    return written(out);
}

bool urdos_es10_v3_delete_notification_for_dc(urdos_der_out *out, const uint8_t *metadata, size_t metadata_len, const uint8_t *signature,
                                              size_t signature_len)
{
    urdos_der_item meta;
    urdos_der_item sig;
    size_t outer;

    if (out == NULL || metadata == NULL || signature == NULL) {
        return false;
    }
    /*
     * The type's two members carry no tag of their own in the module (AUTOMATIC TAGS, ITU-T X.680 clause 25.3): they are
     * [0] and [1], implicit, around the values of the profile's NotificationMetadata ('BF2F') and EuiccSign ('5F37').
     */
    if (urdos_der_in_whole(metadata, metadata_len, CONTEXT_CONSTRUCTED(47u), &meta) != URDOS_DER_FITS ||
        urdos_der_in_whole(signature, signature_len, TAG_SIGNATURE, &sig) != URDOS_DER_FITS) {
        return false;
    }
    outer = urdos_der_out_mark(out);
    urdos_der_out_value(out, CONTEXT(1u), sig.value, sig.length);
    urdos_der_out_value(out, CONTEXT_CONSTRUCTED(0u), meta.value, meta.length);
    urdos_der_out_head(out, CONTEXT_CONSTRUCTED(99u), outer);
    return written(out);
}

bool urdos_rsp_declared_svn(bool peer_v3, uint8_t lowest[3], uint8_t highest[3])
{
    /* The declaration does not depend on the peer (D1): the parameter is there so that the rule has one place. */
    (void)peer_v3;
    if (lowest != NULL) {
        lowest[0] = 2u;
        lowest[1] = 7u;
        lowest[2] = 0u;
    }
    if (URDOS_RSP_DECLARE_V3 == 0 || highest == NULL) {
        return false;
    }
    highest[0] = 3u;
    highest[1] = 1u;
    highest[2] = 0u;
    return true;
}
