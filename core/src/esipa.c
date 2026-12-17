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
 * UrdOS: ESipa in the IPAe (urdos/esipa.h): the ASN.1 of the messages (GSMA SGP.32 v1.3 clauses 2.11, 6.3.2.4,
 * 6.3.2.6, 6.3.2.7) and the client behind the IPAe's urdos_ipae_esipa contract (urdos/ipae.h).
 *
 * Every value is read with the one DER reader and written with the one writer (urdos/der_out.h); the eUICC's
 * side is called in process through its own ES10 functions: LoadEuiccPackage (core/src/eim_package.c),
 * RetrieveNotificationsList (core/src/notify.c), ProfileRollback (core/src/psmo.c), each in a transaction of
 * the card's own, since the IPAe's turns come after their command's commit ("Such call flows with an IPAe
 * would be identical except that all ES10 calls become internal to the eUICC", SGP.32 v1.3 clause 3). They
 * read and write the ISD-R's buffers, so the client asks for nothing while the ISD-R is in the middle of a
 * command chain or an RSP session of a device's IPAd (urdos_esipa_client's `ready`).
 */
#include <string.h>

#include "eim_package.h"
#include "esipa_internal.h"
#include "internal.h"
#include "psmo.h"
#include "urdos/cat.h"
#include "urdos/coap.h"
#include "urdos/eim.h"
#include "urdos/eim_codec.h"
#include "urdos/esipa.h"
#include "urdos/ipae_settings.h"
#include "urdos/ipae.h"
#include "urdos/notify.h"
#include "urdos/platform.h"
#include "urdos/toolkit.h"

/* The tags (ITU-T X.690 (02/2021) clause 8.1.2): APPLICATION primitive, CONTEXT primitive and constructed. */
#define APPLICATION 0x40u
#define TAG_EID URDOS_DER_TAG(APPLICATION, 26u)          /* eidValue [APPLICATION 26], '5A' */
#define TAG_TAG_LIST URDOS_DER_TAG(APPLICATION, 28u)     /* tagList [APPLICATION 28], '5C' */
#define TAG_GET URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 79u)       /* 'BF4F' */
#define TAG_PROVIDE URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 80u)   /* 'BF50' */
#define TAG_PACKAGE URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 81u)   /* 'BF51' */
#define TAG_DATA URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 82u)      /* 'BF52' */
#define TAG_ACKS URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 83u)      /* 'BF53' */
#define TAG_TRIGGER URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 84u)   /* 'BF54' */
#define TAG_NOTIFICATION URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 61u) /* 'BF3D' */
#define TAG_RETRIEVE URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 43u)  /* 'BF2B' */
#define TAG_ROLLBACK URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 88u)  /* 'BF58' */
#define TAG_METADATA URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 47u)  /* NotificationMetadata 'BF2F' */
#define TAG_UTF8_STRING URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 12u)        /* UTF8String '0C': X.680 (02/2021) Table 1, UNIVERSAL 12 */
#define TAG_INTEGER URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_INTEGER)
#define TAG_OCTETS URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_OCTET_STRING)
#define TAG_SEQUENCE URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE)
#define CTX(n) URDOS_DER_TAG(URDOS_DER_CONTEXT, (n))
#define CTX_C(n) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (n))
/* TransactionId ::= OCTET STRING (SIZE(1..16)), GSMA SGP.22 v2.7 Annex H as SGP.32 imports it. */
#define TRANSACTION_ID_MAX 16u

/* ---- reading ---- */

static bool transaction_id_of(const urdos_der_item *item, urdos_esipa_octets *id)
{
    if (item->length < 1u || item->length > TRANSACTION_ID_MAX) {
        return false;
    }
    id->data = item->value;
    id->len = item->length;
    return true;
}

/*
 * IpaEuiccDataRequest (clause 2.11.1.2): tagList, then euiccCiPKIdentifierToBeUsed, searchCriteriaNotification [1],
 * searchCriteriaEuiccPackageResult [2], eimTransactionId [3], each but the first OPTIONAL. The two criteria are CHOICEs
 * under a tag of their own (constructed, explicit): their content is kept whole, as ES10b.RetrieveNotificationsList's
 * searchCriteria takes the same alternatives (clause 5.9.11).
 */
static bool read_data_request(const urdos_der_item *whole, urdos_esipa_package_answer *answer)
{
    static const urdos_der_tag members[] = { TAG_TAG_LIST, TAG_OCTETS, CTX_C(1u), CTX_C(2u), CTX(3u) };
    urdos_der_walk walk;
    urdos_der_item item;

    urdos_der_walk_begin(&walk, whole->value, whole->length);
    if (!urdos_der_walk_take(&walk, TAG_TAG_LIST, &item)) {
        return false;
    }
    answer->tags.data = item.value;
    answer->tags.len = item.length;
    if (urdos_der_walk_take(&walk, TAG_OCTETS, &item)) {
        answer->ci_pkid.data = item.value;
        answer->ci_pkid.len = item.length;
    }
    if (urdos_der_walk_take(&walk, CTX_C(1u), &item)) {
        answer->criteria_notification.data = item.value;
        answer->criteria_notification.len = item.length;
    }
    if (urdos_der_walk_take(&walk, CTX_C(2u), &item)) {
        answer->criteria_result.data = item.value;
        answer->criteria_result.len = item.length;
    }
    if (urdos_der_walk_take(&walk, CTX(3u), &item) && !transaction_id_of(&item, &answer->transaction_id)) {
        return false;
    }
    return urdos_der_walk_end(&walk, members, sizeof(members) / sizeof(members[0]), URDOS_DER_AGAIN_BY_TAG, NULL) == URDOS_DER_FITS;
}

/* ProfileDownloadTriggerRequest (clause 2.11.1.3): profileDownloadData [0] (a CHOICE: constructed), eimTransactionId [2]. */
static bool read_trigger(const urdos_der_item *whole, urdos_esipa_package_answer *answer)
{
    static const urdos_der_tag members[] = { CTX_C(0u), CTX(2u) };
    urdos_der_walk walk;
    urdos_der_item item;

    urdos_der_walk_begin(&walk, whole->value, whole->length);
    /* profileDownloadData [0] around the CHOICE (explicit): its content is the alternative, which the indirect download reads (urdos_esipa_trigger_of). */
    if (urdos_der_walk_take(&walk, CTX_C(0u), &item)) {
        answer->download.data = item.value;
        answer->download.len = item.length;
    }
    if (urdos_der_walk_take(&walk, CTX(2u), &item) && !transaction_id_of(&item, &answer->transaction_id)) {
        return false;
    }
    return urdos_der_walk_end(&walk, members, sizeof(members) / sizeof(members[0]), URDOS_DER_AGAIN_BY_TAG, NULL) == URDOS_DER_FITS;
}

static bool package_error_named(int64_t value)
{
    switch (value) {
#define URDOS_ESIPA_CASE(name, number) case (number):
        URDOS_ESIPA_PACKAGE_ERRORS(URDOS_ESIPA_CASE)
#undef URDOS_ESIPA_CASE
        return true;
    default:
        return false;
    }
}

static bool provide_error_named(int64_t value)
{
    switch (value) {
#define URDOS_ESIPA_CASE(name, number) case (number):
        URDOS_ESIPA_PROVIDE_ERRORS(URDOS_ESIPA_CASE)
#undef URDOS_ESIPA_CASE
        return true;
    default:
        return false;
    }
}

void urdos_esipa_read_package_answer(const uint8_t *body, size_t len, urdos_esipa_package_answer *answer)
{
    urdos_der_item whole;
    urdos_der_item inner;

    memset(answer, 0, sizeof(*answer));
    answer->got = URDOS_ESIPA_GOT_BAD;
    /* GetEimPackageResponse ::= [79] CHOICE: the tag around exactly one alternative (X.680 (02/2021) clause 31.2.7 c). */
    if (body == NULL || urdos_der_in_whole(body, len, TAG_GET, &whole) != URDOS_DER_FITS ||
        urdos_der_in_single(whole.value, whole.length, &inner) != URDOS_DER_FITS) {
        return;
    }
    answer->item.data = inner.whole;
    answer->item.len = inner.whole_length;
    switch (inner.tag) {
    case TAG_PACKAGE:
        /* The eUICC reads it (clause 5.9.1): what it cannot read it answers itself. */
        answer->got = URDOS_ESIPA_GOT_PACKAGE;
        return;
    case TAG_DATA:
        answer->got = read_data_request(&inner, answer) ? URDOS_ESIPA_GOT_DATA_REQUEST : URDOS_ESIPA_GOT_DAMAGED;
        return;
    case TAG_TRIGGER:
        answer->got = read_trigger(&inner, answer) ? URDOS_ESIPA_GOT_TRIGGER : URDOS_ESIPA_GOT_DAMAGED;
        return;
    case TAG_INTEGER:
        /* eimPackageError: the one alternative without a tag of its own, an INTEGER (universal 2). */
        if (urdos_der_in_integer(inner.value, inner.length, &answer->error) != URDOS_DER_INTEGER_VALUE) {
            return;
        }
        answer->got = URDOS_ESIPA_GOT_ERROR;
        answer->error_named = package_error_named(answer->error);
        return;
    default:
        /* "EXTENSIBILITY IMPLIED" (clause 6.3): an alternative of a later version, which this IPA does not know. */
        answer->got = URDOS_ESIPA_GOT_UNKNOWN;
        return;
    }
}

/* ---- ESipa.TransferEimPackage (A75 ipaInjectHttps, SGP.32 v1.3 clause 5.14.4) ---- */

#define TAG_TRANSFER URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 78u) /* 'BF4E' */

void urdos_esipa_read_transfer(const uint8_t *body, size_t len, urdos_esipa_package_answer *answer)
{
    urdos_der_item whole;
    urdos_der_item inner;
    size_t at = 0u;
    uint32_t seq;
    bool in_range;
    int read;

    memset(answer, 0, sizeof(*answer));
    answer->got = URDOS_ESIPA_GOT_BAD;
    /* TransferEimPackageRequest ::= [78] CHOICE: the tag around exactly one alternative (X.680 (02/2021) clause 31.2.7 c). */
    if (body == NULL || urdos_der_in_whole(body, len, TAG_TRANSFER, &whole) != URDOS_DER_FITS ||
        urdos_der_in_single(whole.value, whole.length, &inner) != URDOS_DER_FITS) {
        return;
    }
    answer->item.data = inner.whole;
    answer->item.len = inner.whole_length;
    switch (inner.tag) {
    case TAG_PACKAGE:
        answer->got = URDOS_ESIPA_GOT_PACKAGE;
        return;
    case TAG_DATA:
        answer->got = read_data_request(&inner, answer) ? URDOS_ESIPA_GOT_DATA_REQUEST : URDOS_ESIPA_GOT_DAMAGED;
        return;
    case TAG_TRIGGER:
        answer->got = read_trigger(&inner, answer) ? URDOS_ESIPA_GOT_TRIGGER : URDOS_ESIPA_GOT_DAMAGED;
        return;
    case TAG_ACKS:
        /* EimAcknowledgements ::= [83] SEQUENCE OF SequenceNumber: each a [0] INTEGER, read through to the end. */
        answer->acks.data = inner.value;
        answer->acks.len = inner.length;
        do {
            read = urdos_esipa_next_ack(&answer->acks, &at, &seq, &in_range);
        } while (read > 0);
        answer->got = (read == 0) ? URDOS_ESIPA_GOT_ACKS : URDOS_ESIPA_GOT_DAMAGED;
        return;
    default:
        answer->got = URDOS_ESIPA_GOT_UNKNOWN;
        return;
    }
}

void urdos_esipa_write_transfer_result(urdos_der_out *out, size_t mark)
{
    /* TransferEimPackageResponse ::= [78] CHOICE: explicit around the alternative written. */
    urdos_der_out_head(out, TAG_TRANSFER, mark);
}

/*
 * correlationId CHOICE { eimTransactionId [0], eidValue [APPLICATION 26] } OPTIONAL: the identifier, else the EID. The
 * module has AUTOMATIC TAGS and neither component of EimPackageReceivedWithCid / EimPackageErrorWithCid is tagged, so
 * correlationId is [0] and eimPackageError [1] (X.680 (02/2021) clause 25.3), and the tag around the CHOICE is explicit
 * (clause 31.2.7 c): [0] { [0] TransactionId | '5A' EID }.
 */
static void correlation(urdos_der_out *out, const urdos_esipa_octets *transaction_id, const uint8_t *eid)
{
    size_t mark = urdos_der_out_mark(out);

    if (transaction_id != NULL && transaction_id->data != NULL) {
        urdos_der_out_value(out, CTX(0u), transaction_id->data, transaction_id->len);
    } else if (eid != NULL) {
        urdos_der_out_value(out, TAG_EID, eid, 16u);
    } else {
        return;
    }
    urdos_der_out_head(out, CTX_C(0u), mark);
}

void urdos_esipa_write_transfer_received(urdos_der_out *out, const urdos_esipa_octets *transaction_id, const uint8_t *eid)
{
    size_t mark = urdos_der_out_mark(out);

    correlation(out, transaction_id, eid);
    urdos_der_out_head(out, CTX_C(96u), mark);
    urdos_der_out_head(out, TAG_TRANSFER, mark);
}

void urdos_esipa_write_transfer_error(urdos_der_out *out, const urdos_esipa_octets *transaction_id, const uint8_t *eid, uint8_t code)
{
    size_t mark = urdos_der_out_mark(out);

    /* EimPackageErrorWithCid ::= SEQUENCE { correlationId [0] OPTIONAL, eimPackageError [1] }: written last to first. */
    urdos_der_out_unsigned(out, CTX(1u), code);
    correlation(out, transaction_id, eid);
    urdos_der_out_head(out, CTX_C(97u), mark);
    urdos_der_out_head(out, TAG_TRANSFER, mark);
}

void urdos_esipa_read_provide_answer(const uint8_t *body, size_t len, urdos_esipa_provide_answer *answer)
{
    urdos_der_item whole;
    urdos_der_item inner;

    memset(answer, 0, sizeof(*answer));
    answer->provided = URDOS_ESIPA_NOT_ONE;
    if (body == NULL || urdos_der_in_whole(body, len, TAG_PROVIDE, &whole) != URDOS_DER_FITS ||
        urdos_der_in_single(whole.value, whole.length, &inner) != URDOS_DER_FITS) {
        return;
    }
    switch (inner.tag) {
    case TAG_ACKS:
        answer->provided = URDOS_ESIPA_ACKED;
        answer->acks.data = inner.value;
        answer->acks.len = inner.length;
        return;
    case TAG_SEQUENCE:
        /* emptyResponse SEQUENCE {}: what a later version puts in it is passed over (clause 6.3, EXTENSIBILITY IMPLIED). */
        answer->provided = URDOS_ESIPA_EMPTY;
        return;
    case TAG_INTEGER:
        if (urdos_der_in_integer(inner.value, inner.length, &answer->error) == URDOS_DER_INTEGER_VALUE) {
            answer->provided = URDOS_ESIPA_REFUSED;
            answer->error_named = provide_error_named(answer->error);
        }
        return;
    default:
        return;
    }
}

int urdos_esipa_next_ack(const urdos_esipa_octets *acks, size_t *at, uint32_t *seq, bool *in_range)
{
    urdos_der_item item;
    int64_t value = 0;
    urdos_der_integer read;

    switch (urdos_der_in_next(acks->data, acks->len, at, &item)) {
    case URDOS_DER_IN_END:
        return 0;
    case URDOS_DER_IN_ITEM:
        break;
    default:
        return -1;
    }
    /* SequenceNumber ::= [0] INTEGER (clause 2.11.1.4). */
    if (item.tag != CTX(0u)) {
        return -1;
    }
    read = urdos_der_in_integer(item.value, item.length, &value);
    if (read == URDOS_DER_INTEGER_NOT_DER) {
        return -1;
    }
    /* A number no record of this card can have (the card's numbers are 1 to 2^32 - 1, urdos/notify.h) names none. */
    *in_range = read == URDOS_DER_INTEGER_VALUE && value >= 1 && value <= (int64_t)0xFFFFFFFF;
    *seq = *in_range ? (uint32_t)value : 0u;
    return 1;
}

bool urdos_esipa_result_about(const uint8_t *result, size_t len, urdos_esipa_octets *eim_id, bool *has_seq, uint32_t *seq)
{
    urdos_der_item whole;
    urdos_der_item alternative;
    urdos_der_item data;
    urdos_der_item item;
    urdos_der_walk walk;
    int64_t value = 0;

    *has_seq = false;
    *seq = 0u;
    eim_id->data = NULL;
    eim_id->len = 0u;
    /*
     * EuiccPackageResult ::= [81] CHOICE { euiccPackageResultSigned, euiccPackageErrorSigned, euiccPackageErrorUnsigned }
     * (clause 2.11.2.1), automatically tagged [0], [1], [2]. The first two hold their signed data as a SEQUENCE ahead of
     * the signature, the third its members itself; eimId [0] comes first in each.
     */
    if (urdos_der_in_whole(result, len, TAG_PACKAGE, &whole) != URDOS_DER_FITS ||
        urdos_der_in_single(whole.value, whole.length, &alternative) != URDOS_DER_FITS) {
        return false;
    }
    if (alternative.tag == CTX_C(0u) || alternative.tag == CTX_C(1u)) {
        urdos_der_walk_begin(&walk, alternative.value, alternative.length);
        if (!urdos_der_walk_take(&walk, TAG_SEQUENCE, &data)) {
            return false;
        }
        urdos_der_walk_begin(&walk, data.value, data.length);
    } else if (alternative.tag == CTX_C(2u)) {
        urdos_der_walk_begin(&walk, alternative.value, alternative.length);
    } else {
        return false;
    }
    if (!urdos_der_walk_take(&walk, CTX(0u), &item)) {
        return false;
    }
    eim_id->data = item.value;
    eim_id->len = item.length;
    if (alternative.tag != CTX_C(0u)) {
        return true;
    }
    /* EuiccPackageResultDataSigned: eimId [0], counterValue [1], eimTransactionId [2] OPTIONAL, seqNumber [3]. */
    if (!urdos_der_walk_take(&walk, CTX(1u), &item)) {
        return false;
    }
    (void)urdos_der_walk_take(&walk, CTX(2u), &item);
    if (!urdos_der_walk_take(&walk, CTX(3u), &item) || urdos_der_in_integer(item.value, item.length, &value) != URDOS_DER_INTEGER_VALUE ||
        value < 1 || value > (int64_t)0xFFFFFFFF) {
        return false;
    }
    *has_seq = true;
    *seq = (uint32_t)value;
    return true;
}

/* ---- writing ---- */

void urdos_esipa_write_get_package(urdos_der_out *out, const uint8_t eid[16])
{
    urdos_esipa_write_get_package_with(out, eid, URDOS_IPAE_CAUSE_NONE, NULL);
}

void urdos_esipa_write_get_package_with(urdos_der_out *out, const uint8_t eid[16], uint8_t cause, const uint8_t *rplmn)
{
    size_t mark = urdos_der_out_mark(out);

    /* The members last to first: rPLMN [2] OCTET STRING (SIZE(3)), stateChangeCause [1], notifyStateChange [0] NULL, eidValue. */
    if (rplmn != NULL) {
        urdos_der_out_value(out, CTX(2u), rplmn, 3u);
    }
    if (cause != URDOS_IPAE_CAUSE_NONE) {
        urdos_der_out_unsigned(out, CTX(1u), cause);
        urdos_der_out_value(out, CTX(0u), NULL, 0u);
    }
    urdos_der_out_value(out, TAG_EID, eid, 16u);
    urdos_der_out_head(out, TAG_GET, mark);
}

void urdos_esipa_write_provide(urdos_der_out *out, size_t mark, const uint8_t eid[16])
{
    urdos_der_out_value(out, TAG_EID, eid, 16u);
    urdos_der_out_head(out, TAG_PROVIDE, mark);
}

void urdos_esipa_write_result_error(urdos_der_out *out, const urdos_esipa_octets *transaction_id, uint8_t code)
{
    size_t mark = urdos_der_out_mark(out);

    /* EimPackageResultResponseError ::= SEQUENCE { eimTransactionId [0] OPTIONAL, eimPackageResultErrorCode INTEGER }. */
    urdos_der_out_unsigned(out, TAG_INTEGER, code);
    if (transaction_id != NULL && transaction_id->data != NULL) {
        urdos_der_out_value(out, CTX(0u), transaction_id->data, transaction_id->len);
    }
    urdos_der_out_head(out, CTX_C(0u), mark);
}

void urdos_esipa_write_notification(urdos_der_out *out, size_t mark)
{
    /* HandleNotificationEsipa ::= [61] CHOICE { pendingNotification [0] PendingNotification, ... }: [0] around a CHOICE is explicit. */
    urdos_der_out_head(out, CTX_C(0u), mark);
    urdos_der_out_head(out, TAG_NOTIFICATION, mark);
}

void urdos_esipa_write_capabilities(urdos_der_out *out)
{
    size_t mark = urdos_der_out_mark(out);
    uint32_t features = 0u;
    uint32_t protocols = 0u;

#define URDOS_ESIPA_BIT(bit, name, built) features |= (built) ? (1u << (bit)) : 0u;
    URDOS_ESIPA_FEATURES(URDOS_ESIPA_BIT)
#undef URDOS_ESIPA_BIT
#define URDOS_ESIPA_BIT(bit, name, built) protocols |= (built) ? (1u << (bit)) : 0u;
    URDOS_ESIPA_PROTOCOLS(URDOS_ESIPA_BIT)
#undef URDOS_ESIPA_BIT
    /* IpaCapabilities ::= SEQUENCE { ipaFeatures [0] BIT STRING, ipaSupportedProtocols [1] BIT STRING OPTIONAL, ... } (clause 4.1). */
    urdos_der_out_bits_mask(out, CTX(1u), protocols);
    urdos_der_out_bits_mask(out, CTX(0u), features);
    urdos_der_out_head(out, CTX_C(8u), mark);
}

/* What the list asks for, one flag per row of URDOS_ESIPA_DATA_ITEMS. */
typedef struct asked {
    bool token, capabilities, default_dp, info1, device_info, notifications, results, info2, root_ds, eum, euicc;
} asked;

/* Which items of URDOS_ESIPA_DATA_ITEMS the list asks for; false when it is no run of tags. */
static bool asked_items(const urdos_esipa_octets *tags, asked *a)
{
    size_t at = 0u;

    memset(a, 0, sizeof(*a));
    if (tags == NULL || tags->data == NULL) {
        return false;
    }
    while (at < tags->len) {
        urdos_der_tag tag;
        size_t n = urdos_der_in_head(&tags->data[at], tags->len - at, &tag, NULL);

        if (n == 0u) {
            return false;
        }
        /* Clause 2.11.1.2: "Any tag that is present in the tagList ... but is not in the list of tags above, is ignored". */
        if (tag == CTX(4u)) {
            a->token = true;
        } else if (tag == CTX_C(8u)) {
            a->capabilities = true;
        } else if (tag == CTX(1u)) {
            a->default_dp = true;
        } else if (tag == CTX_C(32u)) {
            a->info1 = true;
        } else if (tag == CTX_C(9u)) {
            a->device_info = true;
        } else if (tag == CTX_C(0u)) {
            a->notifications = true;
        } else if (tag == CTX_C(2u)) {
            a->results = true;
        } else if (tag == CTX_C(34u)) {
            a->info2 = true;
        } else if (tag == CTX(3u)) {
            a->root_ds = true;
        } else if (tag == CTX_C(5u)) {
            a->eum = true;
        } else if (tag == CTX_C(6u)) {
            a->euicc = true;
        }
        at += n;
    }
    return true;
}

void urdos_esipa_write_data_error(urdos_der_out *out, const urdos_esipa_octets *transaction_id, uint8_t code)
{
    size_t mark = urdos_der_out_mark(out);
    size_t inner = mark;

    /* ipaEuiccDataResponseError [1]: SEQUENCE { eimTransactionId [0] OPTIONAL, ipaEuiccDataErrorCode INTEGER }. */
    urdos_der_out_unsigned(out, TAG_INTEGER, code);
    if (transaction_id != NULL && transaction_id->data != NULL) {
        urdos_der_out_value(out, CTX(0u), transaction_id->data, transaction_id->len);
    }
    urdos_der_out_head(out, CTX_C(1u), inner);
    urdos_der_out_head(out, TAG_DATA, mark);
}

void urdos_esipa_write_data_response(urdos_der_out *out, const urdos_esipa_octets *tags, const urdos_esipa_octets *transaction_id,
                                     const uint32_t *token)
{
    urdos_esipa_write_data_items(out, tags, transaction_id, token, NULL, NULL, NULL);
}

void urdos_esipa_write_data_items(urdos_der_out *out, const urdos_esipa_octets *tags, const urdos_esipa_octets *transaction_id,
                                  const uint32_t *token, const urdos_esipa_octets *default_dp, const urdos_esipa_octets *info1,
                                  const uint8_t *tac)
{
    urdos_esipa_write_data_items_with(out, tags, transaction_id, token, default_dp, info1, tac, NULL);
}

static void more_item(const urdos_esipa_data_more *more, uint32_t tag, urdos_der_out *out)
{
    if (more != NULL && more->write != NULL) {
        more->write(more->context, tag, out);
    }
}

void urdos_esipa_write_data_items_with(urdos_der_out *out, const urdos_esipa_octets *tags, const urdos_esipa_octets *transaction_id,
                                       const uint32_t *token, const urdos_esipa_octets *default_dp, const urdos_esipa_octets *info1,
                                       const uint8_t *tac, const urdos_esipa_data_more *more)
{
    size_t mark = urdos_der_out_mark(out);
    asked a;

    if (!asked_items(tags, &a)) {
        urdos_esipa_write_data_error(out, transaction_id, URDOS_ESIPA_DATA_ERROR_INCORRECT_TAG_LIST);
        return;
    }
    /*
     * IpaEuiccData (clause 2.11.2.2), in the order of its members, written last to first: deviceInfo [9], ipaCapabilities
     * [8], eimTransactionId [7], euiccCertificate [6], eumCertificate [5], associationToken [4], rootSmdsAddress [3],
     * euiccInfo2 [34], euiccInfo1 [32], euiccPackageResultList [2], defaultSmdpAddress [1], notificationsList [0].
     */
    /*
     * deviceInfo [9] DeviceInfo, the last member: "An IPA having IPA Capability eimCtxParams1Generation SHALL
     * support providing deviceInfo to the eIM" (clause 2.11.1.2). DeviceInfo ::= SEQUENCE { tac Octet4,
     * deviceCapabilities DeviceCapabilities, imei Octet8 OPTIONAL } (SGP.22 v2.7 clause 4.2; AUTOMATIC TAGS: [0],
     * [1], [2]): the TAC of the terminal's IMEI, and the capabilities empty, each of them OPTIONAL; no imei. With
     * no IMEI from the terminal the item is left out, as one the IPA cannot give. Why empty: every member is a
     * release, "the highest 3GPP release N fully supported by the device, encoded as the octet string {N, 0, 0}"
     * (clause 4.2, page 127), and no CAT mechanism gives one: PROVIDE LOCAL INFORMATION's Access Technology and
     * Supported Radio Access Technologies (TS 102 223 v18.3 clauses 8.61 and 8.105) name technologies and their
     * states, not releases, so a member the IPAe wrote would state a release it does not know.
     */
    if (a.device_info && tac != NULL) {
        size_t device = urdos_der_out_mark(out);
        size_t capabilities = urdos_der_out_mark(out);

        urdos_der_out_head(out, CTX_C(1u), capabilities);
        urdos_der_out_value(out, CTX(0u), tac, 4u);
        urdos_der_out_head(out, CTX_C(9u), device);
    }
    if (a.capabilities) {
        urdos_esipa_write_capabilities(out);
    }
    if (transaction_id != NULL && transaction_id->data != NULL) {
        urdos_der_out_value(out, CTX(7u), transaction_id->data, transaction_id->len);
    }
    if (a.euicc) {
        more_item(more, 0xA6u, out);
    }
    if (a.eum) {
        more_item(more, 0xA5u, out);
    }
    /* "If the associationToken is requested, but no association token is configured for the eIM, ... absent" (clause 2.11.2.2). */
    if (a.token && token != NULL) {
        urdos_der_out_unsigned(out, CTX(4u), *token);
    }
    if (a.root_ds) {
        more_item(more, 0x83u, out);
    }
    if (a.info2) {
        more_item(more, 0xBF22u, out);
    }
    /* euiccInfo1 [32] EUICCInfo1: GetEUICCInfo1's answer is the value with that tag ('BF20') already. */
    if (a.info1 && info1 != NULL && info1->data != NULL) {
        urdos_der_out_raw(out, info1->data, info1->len);
    } else if (a.info1) {
        more_item(more, 0xBF20u, out);
    }
    if (a.results) {
        more_item(more, 0xA2u, out);
    }
    /* defaultSmdpAddress [1] UTF8String: absent when none is set, as an item the IPA cannot give is "simply ignored" (clause 2.11.1.2). */
    if (a.default_dp && default_dp != NULL && default_dp->data != NULL) {
        urdos_der_out_value(out, CTX(1u), default_dp->data, default_dp->len);
    }
    if (a.notifications) {
        more_item(more, 0xA0u, out);
    }
    urdos_der_out_head(out, CTX_C(0u), mark);
    urdos_der_out_head(out, TAG_DATA, mark);
}

/* ---- the client ---- */

static urdos_esipa *state_of(urdos_card *card)
{
    return &card->ipae.esipa;
}

/*
 * The reasons of urdos/ipae.h that say the eIM was not reached for lack of connectivity: the
 * terminal had no service or no bearer, the name gave no address, the channel did not open or
 * carry data, TLS did not stand. The rest are no answer to this question: the IPAe was refused for
 * good, the entry has nothing to reach, ESipa itself failed, or a REFRESH ended the CAT session.
 */
bool urdos_esipa_unreachable(uint8_t reason)
{
    switch (reason) {
    case URDOS_IPAE_REASON_NO_DNS_SERVER:
    case URDOS_IPAE_REASON_DNS_ANSWER:
    case URDOS_IPAE_REASON_REFUSED_RETRY:
    case URDOS_IPAE_REASON_NO_SERVICE:
    case URDOS_IPAE_REASON_UNANSWERED:
    case URDOS_IPAE_REASON_LINK_DROPPED:
    case URDOS_IPAE_REASON_NO_DATA:
    case URDOS_IPAE_REASON_TLS:
        return true;
    default:
        return false;
    }
}

/*
 * An answer of the ISD-R's to the terminal is still being fetched by GET RESPONSE: its rest lies in the
 * ISD-R's buffers (urdos_pending_more into card->isdr) or is made again from them (urdos_pending_again,
 * the ISD-R's alone), and a function run in process there would change what the terminal reads next.
 * The next other command of the terminal ends it (core/src/card.c clears what waited).
 */
static bool isdr_answer_pending(const urdos_card *card)
{
    uintptr_t at = (uintptr_t)card->pending_more;
    uintptr_t from = (uintptr_t)&card->isdr;

    return card->pending_again != NULL || (card->pending_more_len > 0u && at >= from && at < from + sizeof(card->isdr));
}

/*
 * The ISD-R's buffers are free: no command chain gathered, no RSP session of
 * the terminal's, no answer of the ISD-R's that the terminal is still fetching.
 */
bool urdos_esipa_isdr_free(const urdos_card *card)
{
    return !card->isdr.collecting && card->isdr.session.state == (uint8_t)URDOS_RSP_IDLE && !isdr_answer_pending(card);
}

/* A change of the enabled profile marked and not yet carried out (SGP.32 v1.3 clause 3.3.1 step 8a). */
bool urdos_esipa_switch_waits(const urdos_card *card)
{
    uint16_t off;
    uint16_t on;

    return card->platform != NULL && urdos_platform_marked(card->platform, &off, &on);
}

/*
 * The marks of a change stand: its REFRESH goes out. The ISD-R issues it from inside the function (core/src/isdr.c) and
 * with the slot taken the runtime owes it (urdos/toolkit.h refresh_owed), except where the function drops the answer of
 * the issue (core/src/eim_package.c, core/src/psmo.c): so the slot is looked at after it.
 */
void urdos_esipa_refresh_follows(urdos_card *card)
{
    uint8_t port = 0u;

    /* MEP (register page UX-95): a change marked for another eSIM Port is that port's REFRESH (core/src/isdr.c marked_here). */
    if (urdos_esipa_switch_waits(card) && !(card->proactive.state != (uint8_t)URDOS_PROACTIVE_IDLE && card->proactive.type == URDOS_CAT_REFRESH) &&
        (!urdos_card_beside(card) || (urdos_platform_marked_port(card->platform, &port) && port == card->mep_port))) {
        card->toolkit.refresh_owed = true;
    }
}

bool urdos_esipa_card_eid(const urdos_card *card, uint8_t eid[16])
{
    size_t len = 0u;

    return card->platform != NULL && urdos_platform_get(card->platform, URDOS_PLATFORM_EID, eid, 16u, &len) && len == 16u;
}

/*
 * A state change owed (cause) to every entry but `index`, or with URDOS_IPAE_CAUSE_NONE entry `index` told, in a
 * transaction of the card's own (the IPAe's turns come after their command's commit). False: the store did not keep it,
 * and the change is told or owed as before (GetEimPackage's notification is a MAY: nothing else depends on it).
 */
bool urdos_esipa_own_change(urdos_card *card, uint8_t cause, uint8_t index)
{
    bool seeded;
    bool ok;

    if (card->platform == NULL || !urdos_card_own_begin(card, &seeded)) {
        return false;
    }
    ok = ((cause == URDOS_IPAE_CAUSE_NONE) ? urdos_ipae_change_told(card->platform, index)
                                           : urdos_ipae_change_owe(card->platform, cause, index)) == URDOS_PLATFORM_OK;
    return urdos_card_own_commit(card, seeded, ok) && ok;
}

/*
 * One ES10 function of the ISD-R run in process, in a transaction of the card's own: the request in card->isdr.request,
 * the response into card->isdr.response. What the function changed of the proactive slot (a REFRESH) goes with a
 * transaction that does not hold, as card.c takes it back for a command. `*sw` is the function's status; a status other
 * than '90 00' undoes the transaction, as for a command. False: the transaction could not be begun, or the storage did
 * not keep what the function answered '90 00' for (then *sw is no answer to go by).
 */
bool urdos_esipa_in_process(urdos_card *card, urdos_sw (*function)(urdos_card *, size_t, urdos_der_out *), uint32_t tag_number, size_t len,
                       urdos_der_out *out, urdos_sw *sw)
{
    urdos_proactive_mark before;
    bool seeded;
    bool kept;

    urdos_proactive_save(card, &before);
    if (!urdos_card_own_begin(card, &seeded)) {
        return false;
    }
    urdos_der_out_begin(out, card->isdr.response, sizeof(card->isdr.response));
    /* "Except for Notification retrieval commands" an ES10 function ends the session context of clause 5.9.15 (core/src/psmo.h N5). */
    *sw = urdos_psmo_es10_called(card, tag_number) ? function(card, len, out) : URDOS_SW_TECHNICAL_PROBLEM;
    kept = urdos_card_own_commit(card, seeded, *sw == URDOS_SW_OK);
    if (!kept) {
        urdos_proactive_restore(card, &before);
        card->psmo_due = false;
        card->switch_due = false;
    }
    return kept || *sw != URDOS_SW_OK;
}

/* The request composed in the buffer: the head before a body that ends at the buffer's end. */
bool urdos_esipa_compose(urdos_card *card, const urdos_der_out *body, uint8_t phase)
{
    urdos_esipa *s = state_of(card);
    uint8_t head[URDOS_ESIPA_HEAD_MAX];
    const uint8_t *data;
    size_t len = 0u;
    size_t head_len;

    data = urdos_der_out_data(body, &len);
    if (data == NULL || len == 0u) {
        return false;
    }
    /*
     * C23: toward the SM-DP+ the body is one RemoteProfileProvisioningRequest, "[2] CHOICE -- Tag
     * 'A2'" around the function's request (SGP.22 v2.7 clause 6.6.1, page 251): its head goes
     * right before the body, and the HTTP head is clause 6.6.1's with the fields of clause 6.2.
     */
    if (s->direct.route) {
        uint8_t wrap[4];
        size_t wrap_len = 0u;

        wrap[wrap_len++] = 0xA2u;
        if (len < 0x80u) {
            wrap[wrap_len++] = (uint8_t)len;
        } else if (len < 0x100u) {
            wrap[wrap_len++] = 0x81u;
            wrap[wrap_len++] = (uint8_t)len;
        } else {
            wrap[wrap_len++] = 0x82u;
            wrap[wrap_len++] = (uint8_t)(len >> 8);
            wrap[wrap_len++] = (uint8_t)len;
        }
        if (len > URDOS_ESIPA_BODY_MAX || data != &s->buffer[URDOS_ESIPA_BUFFER - len]) {
            return false;
        }
        memcpy(&s->buffer[URDOS_ESIPA_BUFFER - len - wrap_len], wrap, wrap_len);
        len += wrap_len;
        head_len = urdos_esipa_http_head_rsp(card->ipae.host, card->ipae.host_len, card->ipae.port, len, head, sizeof(head));
        if (head_len == 0u || head_len > URDOS_ESIPA_HEAD_MAX - wrap_len) {
            return false;
        }
        s->at = (uint16_t)(URDOS_ESIPA_BUFFER - len - head_len);
        s->end = (uint16_t)URDOS_ESIPA_BUFFER;
        memcpy(&s->buffer[s->at], head, head_len);
        s->phase = phase;
        urdos_esipa_http_begin(&s->http);
        return true;
    }
    /* SGP.32 v1.3 clause 6.2: over CoAP the HTTP headers become CoAP options, which the IPAe's CoAP client writes. */
    head_len = s->coaps ? 0u : urdos_esipa_http_head(card->ipae.host, card->ipae.host_len, card->ipae.port, len, head, sizeof(head));
    if ((head_len == 0u && !s->coaps) || head_len > URDOS_ESIPA_HEAD_MAX) {
        return false;
    }
    /* The body was written into the end of the buffer (urdos/der_out.h): the head goes right before it. */
    s->at = (uint16_t)(URDOS_ESIPA_BUFFER - len - head_len);
    s->end = (uint16_t)URDOS_ESIPA_BUFFER;
    memcpy(&s->buffer[s->at], head, head_len);
    s->phase = phase;
    urdos_esipa_http_begin(&s->http);
    return true;
}

/* A writer over the body's part of the buffer. */
void urdos_esipa_body_begin(urdos_esipa *s, urdos_der_out *w)
{
    urdos_der_out_begin(w, &s->buffer[URDOS_ESIPA_HEAD_MAX], URDOS_ESIPA_BODY_MAX);
}

/*
 * The record of `seq` through RetrieveNotificationsList (SGP.32 v1.3 clause 5.9.11, page 134: seqNumber "either a
 * Notification or an eUICC Package Result") by its
 * sequence number, its list answered into the body's part of the buffer: the one PendingNotification or EuiccPackageResult
 * in it, whole, in *item. The certificates of an OtherSignedNotification are read into the ISD-R's work buffer.
 */
static bool retrieve(urdos_card *card, uint32_t seq, urdos_der_out *w, urdos_der_item *item)
{
    urdos_esipa *s = state_of(card);
    urdos_der_out request;
    urdos_der_item whole;
    urdos_der_item list;
    const uint8_t *data;
    size_t len = 0u;
    size_t mark;
    size_t inner;

    /* RetrieveNotificationsListRequest ::= [43] SEQUENCE { searchCriteria [0] CHOICE { seqNumber [0] INTEGER, ... } OPTIONAL }. */
    urdos_der_out_begin(&request, card->isdr.request, sizeof(card->isdr.request));
    mark = urdos_der_out_mark(&request);
    inner = mark;
    urdos_der_out_unsigned(&request, CTX(0u), seq);
    urdos_der_out_head(&request, CTX_C(0u), inner);
    urdos_der_out_head(&request, TAG_RETRIEVE, mark);
    data = urdos_der_out_data(&request, &len);
    if (data == NULL) {
        return false;
    }
    memmove(card->isdr.request, data, len);
    urdos_esipa_body_begin(s, w);
    if (urdos_notify_retrieve_function(card->platform, card->isdr.request, len, card->isdr.work, sizeof(card->isdr.work), w) != URDOS_SW_OK) {
        return false;
    }
    data = urdos_der_out_data(w, &len);
    /* RetrieveNotificationsListResponse ::= [43] CHOICE { notificationList [0], notificationsListResultError [1], euiccPackageResultList [2] }. */
    if (data == NULL || urdos_der_in_whole(data, len, TAG_RETRIEVE, &whole) != URDOS_DER_FITS ||
        urdos_der_in_single(whole.value, whole.length, &list) != URDOS_DER_FITS || (list.tag != CTX_C(0u) && list.tag != CTX_C(2u)) ||
        urdos_der_in_single(list.value, list.length, item) != URDOS_DER_FITS) {
        return false;
    }
    return true;
}

/* The entry of the session's eIM, read into the ISD-R's work buffer. */
bool urdos_esipa_session_entry(urdos_card *card, urdos_eim_stored *stored)
{
    return urdos_eim_config_read(card->platform, state_of(card)->eim_index, stored, card->isdr.work, sizeof(card->isdr.work));
}

static bool same_octets(const urdos_esipa_octets *a, const urdos_eim_octets *b)
{
    return a->data != NULL && b->data != NULL && a->len == b->length && memcmp(a->data, b->data, a->len) == 0;
}

static bool remove_record(urdos_card *card, uint32_t seq);

/*
 * C23: the SM-DP+'s session after ES9+.InitiateAuthentication and the download (core/src/ esipa_download.c): the
 * Profile Installation Result the download left, by ES9+.HandleNotification (SGP.22 v2.7 clause 6.6.2.4:
 * "HandleNotification ::= [61] SEQUENCE { pendingNotification PendingNotification }"; the module's AUTOMATIC
 * TAGS make the member [0], explicit around the untagged CHOICE: X.680 (02/2021) clauses 25.3 and 31.2.7 c), the
 * newest such record; SGP.32 v1.3 clause 3.2.3.1 step 14 has the SM-DP+ take it. The record stays: the eIM gets
 * it in the ProfileDownloadTriggerResult (step 13), and its 204 removes it. Then nothing more: the session ends.
 */
static bool direct_next(urdos_card *card)
{
    urdos_esipa *s = state_of(card);
    urdos_esipa_direct *d = &s->direct;
    urdos_der_out w;
    urdos_der_item item;
    uint32_t after = 0u;
    uint32_t seq;
    uint32_t newest = 0u;
    uint8_t kind;
    size_t mark;

    if (!d->started) {
        d->started = true;
        return urdos_esipa_direct_initiate(card);
    }
    if (d->done) {
        return false;
    }
    d->done = true;
    while (urdos_notify_next(card->platform, after, &seq, &kind)) {
        if (kind == URDOS_NOTIFY_INSTALLATION_RESULT) {
            newest = seq;
        }
        after = seq;
    }
    if (newest == 0u || !retrieve(card, newest, &w, &item)) {
        return false;
    }
    d->result_seq = newest;
    urdos_esipa_body_begin(s, &w);
    mark = urdos_der_out_mark(&w);
    urdos_der_out_raw(&w, item.whole, item.whole_length);
    urdos_der_out_head(&w, CTX_C(0u), mark);
    urdos_der_out_head(&w, TAG_NOTIFICATION, mark);
    return urdos_esipa_compose(card, &w, URDOS_ESIPA_DP_NOTIFY);
}

/*
 * The trigger's eIM after the SM-DP+'s session (SGP.32 v1.3 clause 3.2.3.1 step 13, "the IPA SHALL send the
 * ProfileDownloadTriggerResult to the eIM as defined in section 2.11.2.3 by using the function ESipa.HandleNotification"):
 * the Profile Installation Result when one was made (clause 2.11.2.3: "the IPA SHALL return the Profile Installation
 * Result in profileInstallationResult"), else profileDownloadError undefinedError with the errorResponse kept; the
 * trigger's eimTransactionId ("the IPA SHALL return the same transaction identifier"). The same envelope as the indirect
 * download's report (core/src/esipa_download.c).
 */
static bool direct_result(urdos_card *card)
{
    urdos_esipa *s = state_of(card);
    urdos_esipa_direct *d = &s->direct;
    urdos_der_out w;
    urdos_der_item item;
    uint8_t eid[16];
    size_t mark;

    if (!urdos_esipa_card_eid(card, eid)) {
        return false;
    }
    if (d->result_seq != 0u && retrieve(card, d->result_seq, &w, &item) && item.tag == URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 55u)) {
        urdos_esipa_body_begin(s, &w);
        mark = urdos_der_out_mark(&w);
        urdos_der_out_raw(&w, item.whole, item.whole_length);
    } else {
        d->result_seq = 0u;
        urdos_esipa_body_begin(s, &w);
        mark = urdos_der_out_mark(&w);
        if (d->error_len > 0u) {
            urdos_der_out_value(&w, TAG_OCTETS, d->error, d->error_len);
        }
        urdos_der_out_unsigned(&w, CTX(0u), URDOS_ESIPA_DOWNLOAD_ERROR_UNDEFINED_ERROR);
        urdos_der_out_head(&w, TAG_SEQUENCE, mark);
    }
    if (d->eim_tid_len > 0u) {
        urdos_der_out_value(&w, CTX(2u), d->eim_tid, d->eim_tid_len);
    }
    urdos_der_out_head(&w, TAG_TRIGGER, mark);
    urdos_der_out_value(&w, TAG_EID, eid, sizeof(eid));
    urdos_der_out_head(&w, TAG_PROVIDE, mark);
    urdos_der_out_head(&w, TAG_NOTIFICATION, mark);
    return urdos_esipa_compose(card, &w, URDOS_ESIPA_DIRECT_RESULT);
}

/*
 * ---- the Other Notifications to their SM-DP+ ----
 *
 * SGP.32 v1.3 clause 4.1: directRspServerCommunication "includes direct delivery of Notifications to the SM-DP+", and
 * indirectRspServerCommunication "includes delivery of Notifications via the eIM to SM-DP+"; clause 3.7 step 2: "a. If
 * a direct ES9+ interface to the SM-DP+ is used to deliver Notifications, the IPA SHALL send the Notifications by
 * using the ES9+.HandleNotification function as described in section 5.6.4 of SGP.22 [4]. b. If Notifications are
 * delivered via the eIM ... ESipa.HandleNotification". The IPAe takes the route of the eIM a session is with: an eIM
 * whose entry indicates indirectProfileDownload gets them (b); with one that does not, on a build with the direct
 * download, they are not offered to it, and once its session is over the next attempt is the SM-DP+'s of the oldest
 * (a): SGP.22 v2.7 clause 3.5, "The LPA SHALL sort the Notifications and group them by SM-DP+ ... one by one according
 * to the sequence number, lowest number (oldest Notification) first", TLS with CERT.DP.TLS (its figure's step 3a; the
 * CI-key policy), "After the LPA receives the acknowledgement from the SM-DP+ that the Notification was received, it
 * SHALL communicate to the eUICC to remove that Notification" (204, clause 6.6.2.4 "The function has no response").
 * One such session per eIM session: an SM-DP+ out of reach costs one attempt and never holds back the eIM's polls.
 */
static bool host_and_port(const urdos_eim_octets *fqdn, size_t *host_len, uint16_t *port, uint16_t default_port);

/*
 * The notificationAddress of an OtherSignedNotification (SGP.22 v2.7 clause 5.7.10, page 209: "OtherSignedNotification ::=
 * SEQUENCE { tbsOtherNotification NotificationMetadata, ..."), the third member of its NotificationMetadata.
 */
static bool note_address(const uint8_t *whole, size_t len, urdos_esipa_octets *address)
{
    urdos_der_item note;
    urdos_der_item meta;
    urdos_der_item member;
    urdos_der_walk walk;

    if (urdos_der_in_whole(whole, len, TAG_SEQUENCE, &note) != URDOS_DER_FITS) {
        return false;
    }
    urdos_der_walk_begin(&walk, note.value, note.length);
    if (!urdos_der_walk_take(&walk, TAG_METADATA, &meta)) {
        return false;
    }
    /* NotificationMetadata ::= [47] SEQUENCE { seqNumber [0], profileManagementOperation [1], notificationAddress UTF8String, iccid OPTIONAL }. */
    urdos_der_walk_begin(&walk, meta.value, meta.length);
    if (!urdos_der_walk_take(&walk, CTX(0u), &member) || !urdos_der_walk_take(&walk, CTX(1u), &member) ||
        !urdos_der_walk_take(&walk, TAG_UTF8_STRING, &member) || member.length == 0u || member.length > URDOS_ESIPA_ADDRESS_MAX) {
        return false;
    }
    address->data = member.value;
    address->len = member.length;
    return true;
}

/* Whether the session's eIM is one whose Other Notifications go to the SM-DP+ (no indirectProfileDownload, the direct build). */
static bool notes_direct(urdos_card *card)
{
    urdos_eim_stored stored;

    return urdos_esipa_direct_on(card) && urdos_esipa_session_entry(card, &stored) && !stored.config.indirect_download;
}

/*
 * The oldest Other Notification whose address the IPAe can reach, its address kept in the direct state's (no download
 * hop is under way when this is asked). False: none, or no CI key to hold the SM-DP+'s TLS to.
 */
static bool notify_address(urdos_card *card)
{
    urdos_esipa *s = state_of(card);
    urdos_esipa_direct *d = &s->direct;
    uint32_t after = 0u;
    uint32_t seq;
    uint8_t kind;
    size_t found = 0u;

    if (card->platform == NULL || !urdos_platform_get(card->platform, URDOS_PLATFORM_CI_KEYS, s->buffer, sizeof(s->buffer), &found) ||
        found == 0u) {
        return false;
    }
    while (urdos_notify_next(card->platform, after, &seq, &kind)) {
        urdos_der_out w;
        urdos_der_item item;
        urdos_esipa_octets address;

        after = seq;
        if (kind != URDOS_NOTIFY_OTHER || !retrieve(card, seq, &w, &item) || !note_address(item.whole, item.whole_length, &address)) {
            continue;
        }
        /* An address notify_target could not reach (a port of 0 or beyond 65535 after a colon) is passed over, never owed. */
        {
            urdos_eim_octets a;
            size_t host_len = 0u;
            uint16_t port = 0u;

            a.data = address.data;
            a.length = address.len;
            if (!host_and_port(&a, &host_len, &port, (uint16_t)URDOS_ESIPA_PORT)) {
                continue;
            }
        }
        memcpy(d->address, address.data, address.len);
        d->address_len = (uint8_t)address.len;
        return true;
    }
    return false;
}

/* The next Other Notification of the session's SM-DP+ (the same address), lowest sequence number first. False: none left. */
static bool notify_next(urdos_card *card)
{
    urdos_esipa *s = state_of(card);
    urdos_esipa_direct *d = &s->direct;
    uint32_t seq;
    uint8_t kind;

    while (urdos_notify_next(card->platform, s->cursor, &seq, &kind)) {
        urdos_der_out w;
        urdos_der_item item;
        urdos_esipa_octets address;
        size_t mark;

        s->cursor = seq;
        if (kind != URDOS_NOTIFY_OTHER || !retrieve(card, seq, &w, &item) || !note_address(item.whole, item.whole_length, &address) ||
            address.len != d->address_len || memcmp(address.data, d->address, address.len) != 0) {
            continue;
        }
        /* HandleNotification ::= [61] SEQUENCE { pendingNotification PendingNotification } (SGP.22 v2.7 clause 6.6.2.4: [0] around the CHOICE). */
        urdos_esipa_body_begin(s, &w);
        mark = urdos_der_out_mark(&w);
        urdos_der_out_raw(&w, item.whole, item.whole_length);
        urdos_der_out_head(&w, CTX_C(0u), mark);
        urdos_der_out_head(&w, TAG_NOTIFICATION, mark);
        s->record = seq;
        return urdos_esipa_compose(card, &w, URDOS_ESIPA_DP_OTHER);
    }
    return false;
}

/* After an eIM's session (or an injected one): the SM-DP+'s for the Other Notifications at once, when they go direct. */
static void notify_owed_after(urdos_card *card)
{
    urdos_esipa *s = state_of(card);
    urdos_esipa_direct *d = &s->direct;

    /* Its reads run in the ISD-R's buffers: none while a device's IPAd holds them (as rollback() asks). */
    if (d->hop == URDOS_ESIPA_HOP_NONE && urdos_esipa_isdr_free(card) && notes_direct(card) && notify_address(card)) {
        d->hop = URDOS_ESIPA_HOP_NOTIFY;
        d->owed_now = true;
    }
}

/* The SM-DP+ of the oldest Other Notification as the attempt's target (as direct_target, role CERT.DP.TLS). */
static bool notify_target(urdos_card *card, urdos_ipae_target *target)
{
    urdos_esipa *s = state_of(card);
    urdos_esipa_direct *d = &s->direct;
    urdos_eim_octets address;
    size_t host_len = 0u;
    size_t found = 0u;
    uint16_t port = 0u;

    d->hop = URDOS_ESIPA_HOP_NONE;
    if (!urdos_esipa_isdr_free(card) || !notify_address(card)) {
        return false;
    }
    address.data = d->address;
    address.length = d->address_len;
    if (!host_and_port(&address, &host_len, &port, (uint16_t)URDOS_ESIPA_PORT) ||
        !urdos_platform_get(card->platform, URDOS_PLATFORM_CI_KEYS, s->buffer, sizeof(s->buffer), &found) || found == 0u) {
        return false;
    }
    s->live = true;
    s->cursor = 0u;
    d->route = true;
    d->notify = true;
    d->started = true;
    d->to_ds = false;
    target->host = (const char *)d->address;
    target->host_len = host_len;
    target->port = port;
    target->trust = s->buffer;
    target->trust_len = found;
    target->trust_kind = (uint8_t)URDOS_IPAE_TRUST_CI_KEYS;
    target->rsp_role = (uint8_t)URDOS_TLS_ROLE_DP_TLS;
    target->coaps = false;
    target->side_trip = true;
    return true;
}

/*
 * The next request of the session (SGP.32 v1.3 clauses 3.1.1.1 and 3.3.1 steps 10 and 17): a record the store keeps,
 * lowest sequence number first, then GetEimPackage until the eIM has none. Nothing while a change is marked: its
 * REFRESH and the switch come first (step 8a and 8b before step 10). False: nothing is left to ask.
 */
static bool compose_next(urdos_card *card)
{
    urdos_esipa *s = state_of(card);
    urdos_der_out w;
    uint8_t eid[16];
    uint32_t seq;
    uint8_t kind;

    s->phase = URDOS_ESIPA_IDLE;
    s->at = 0u;
    s->end = 0u;
    s->record = 0u;
    s->remove_on_ack = false;
    if (card->platform == NULL || !urdos_esipa_card_eid(card, eid) || urdos_esipa_switch_waits(card)) {
        return false;
    }
    /* C23: the SM-DP+'s session; the trigger's result first in its eIM's next session. */
    if (s->direct.route) {
        /* Or the Other Notifications of the session's SM-DP+ (HOP_NOTIFY). */
        return s->direct.notify ? notify_next(card) : direct_next(card);
    }
    /* A cancellation this eIM has not answered goes before anything else (urdos_esipa_cancel). */
    if (urdos_esipa_cancel_again(card)) {
        return true;
    }
    if (s->direct.hop == URDOS_ESIPA_HOP_RESULT && s->eim_index == s->direct.eim_index) {
        return direct_result(card);
    }
    while (urdos_notify_next(card->platform, s->cursor, &seq, &kind)) {
        urdos_der_item item;
        size_t mark;

        s->cursor = seq;
        if (!retrieve(card, seq, &w, &item)) {
            continue;
        }
        if (kind == URDOS_NOTIFY_PACKAGE_RESULT) {
            urdos_esipa_octets eim_id;
            urdos_eim_stored stored;
            bool has_seq;
            uint32_t own;

            /* A result goes to the eIM it answers, the one whose eimId it carries (clause 2.11.2.1). */
            if (!urdos_esipa_result_about(item.whole, item.whole_length, &eim_id, &has_seq, &own) || !urdos_esipa_session_entry(card, &stored) ||
                !same_octets(&eim_id, &stored.config.eim_id)) {
                continue;
            }
            /* EimPackageResult's euiccPackageResult [81]: the kept result whole, then the EID and ProvideEimPackageResult's head. */
            urdos_esipa_body_begin(s, &w);
            mark = urdos_der_out_mark(&w);
            urdos_der_out_raw(&w, item.whole, item.whole_length);
            urdos_esipa_write_provide(&w, mark, eid);
            s->record = seq;
            s->remove_on_ack = true;
            return urdos_esipa_compose(card, &w, URDOS_ESIPA_PROVIDE);
        }
        /* An Other Notification goes to its SM-DP+ instead (clause 3.7 step 2a) with a direct-mode eIM. */
        if (kind == URDOS_NOTIFY_OTHER && notes_direct(card)) {
            continue;
        }
        /* An Other Notification or a ProfileInstallationResult, by ESipa.HandleNotification (clause 3.7 step 2b). */
        urdos_esipa_body_begin(s, &w);
        mark = urdos_der_out_mark(&w);
        /* "An IPA with IPA Capability minimizeEsipaBytes SHOULD re-encode" it in compact form (clause 5.14.7, A74). */
        if (!urdos_esipa_compact_on(card) || !urdos_esipa_compact_notification(item.whole, item.whole_length, eid, &w)) {
            urdos_der_out_raw(&w, item.whole, item.whole_length);
        }
        urdos_esipa_write_notification(&w, mark);
        s->record = seq;
        s->remove_on_ack = true;
        return urdos_esipa_compose(card, &w, URDOS_ESIPA_NOTIFY);
    }
    if (s->drained || s->packages >= URDOS_ESIPA_PACKAGES_MAX) {
        return false;
    }
    /*
     * A change owed to this eIM goes with the first GetEimPackage of the session (clause 5.14.5: "The IPA MAY notify the eIM
     * that one or several changes occurred in the eUICC"), and the registered PLMN with every one ("The IPA MAY include the
     * identity of the last PLMN the IoT Device registered to"), as the Location status event last gave it (core/src/ipae.c).
     */
    {
        uint8_t cause = s->told ? (uint8_t)URDOS_IPAE_CAUSE_NONE : urdos_ipae_change_owed(card->platform, s->eim_index);

        s->telling = cause != URDOS_IPAE_CAUSE_NONE;
        urdos_esipa_body_begin(s, &w);
        urdos_esipa_write_get_package_with(&w, eid, cause, card->ipae.rplmn_known ? card->ipae.rplmn : NULL);
    }
    return urdos_esipa_compose(card, &w, URDOS_ESIPA_GET);
}

/*
 * A75 ipaInjectHttps: the IPA's response to an injected ESipa.TransferEimPackage, its body written behind the end
 * of the buffer (urdos/der_out.h) by I6's writers: the head of SGP.32 v1.3 clause 6.1.1 ("HTTP/1.1 <HTTP Status
 * Code>", X-Admin-Protocol, Content-Type, Content-Length; urdos_esipa_http_response_head) right before it, the
 * whole handed out by `request` as a request is. `w` NULL: a refusal of the request, a head alone with `status`.
 */
static urdos_ipae_answer inject_compose(urdos_card *card, const urdos_der_out *w, uint16_t status)
{
    urdos_esipa *s = state_of(card);
    uint8_t head[URDOS_ESIPA_HEAD_MAX];
    const uint8_t *data = NULL;
    size_t len = 0u;
    size_t head_len;

    if (w != NULL) {
        data = urdos_der_out_data(w, &len);
        if (data == NULL || len == 0u || len > URDOS_ESIPA_BODY_MAX || data != &s->buffer[URDOS_ESIPA_BUFFER - len]) {
            return URDOS_IPAE_ANSWER_FAILED;
        }
    }
    /*
     * A404: over CoAP the body alone, its code the server's (SGP.32 v1.3 clause 6.2: the HTTP headers become CoAP
     * options, 200 the 2.04 of a POST); no HTTP reader refuses there, so a refusal without a body is no answer.
     */
    if (s->coaps) {
        if (w == NULL) {
            return URDOS_IPAE_ANSWER_FAILED;
        }
        s->at = (uint16_t)(URDOS_ESIPA_BUFFER - len);
        s->end = (uint16_t)URDOS_ESIPA_BUFFER;
        s->phase = URDOS_ESIPA_INJECT_RESPOND;
        return URDOS_IPAE_ANSWER_NEXT;
    }
    head_len = urdos_esipa_http_response_head(status, len, head, sizeof(head));
    if (head_len == 0u || head_len > URDOS_ESIPA_HEAD_MAX) {
        return URDOS_IPAE_ANSWER_FAILED;
    }
    s->at = (uint16_t)(URDOS_ESIPA_BUFFER - len - head_len);
    s->end = (uint16_t)URDOS_ESIPA_BUFFER;
    memcpy(&s->buffer[s->at], head, head_len);
    s->phase = URDOS_ESIPA_INJECT_RESPOND;
    return URDOS_IPAE_ANSWER_NEXT;
}

/*
 * eimPackageReceivedWithCid (clause 5.14.4: for EimAcknowledgements, "which SHOULD include correlationId representing EID";
 * for a ProfileDownloadTriggerRequest, eimTransactionId "if received in the eIM Package", else the EID), in 200's body.
 */
static urdos_ipae_answer inject_received(urdos_card *card, const urdos_esipa_octets *transaction_id)
{
    urdos_esipa *s = state_of(card);
    urdos_der_out w;
    uint8_t eid[16];

    if (!urdos_esipa_card_eid(card, eid)) {
        return URDOS_IPAE_ANSWER_FAILED;
    }
    urdos_esipa_body_begin(s, &w);
    urdos_esipa_write_transfer_received(&w, transaction_id, eid);
    return inject_compose(card, &w, 200u);
}

/* ProvideEimPackageResult around an EimPackageResult that is not a kept record (an error, a data response): NEXT, or FAILED. */
static urdos_ipae_answer provide_now(urdos_card *card, urdos_der_out *w, size_t mark)
{
    uint8_t eid[16];

    /*
     * Injected, the result is TransferEimPackageResponse's ("[78] CHOICE" 'BF4E' around the EuiccPackageResult,
     * the ePRAndNotifications SEQUENCE or the IpaEuiccDataResponse), in the response to the eIM's call.
     */
    if (state_of(card)->inject) {
        urdos_esipa_write_transfer_result(w, mark);
        return inject_compose(card, w, 200u);
    }
    if (!urdos_esipa_card_eid(card, eid)) {
        return URDOS_IPAE_ANSWER_FAILED;
    }
    urdos_esipa_write_provide(w, mark, eid);
    return urdos_esipa_compose(card, w, URDOS_ESIPA_PROVIDE) ? URDOS_IPAE_ANSWER_NEXT : URDOS_IPAE_ANSWER_FAILED;
}

urdos_ipae_answer urdos_esipa_provide_error(urdos_card *card, const urdos_esipa_octets *transaction_id, uint8_t code)
{
    urdos_esipa *s = state_of(card);
    urdos_der_out w;
    size_t mark;

    urdos_esipa_body_begin(s, &w);
    /*
     * Injected, "In ASN.1 binding, the IPA SHALL include the status code in eimPackageErrorWithCid data object,
     * which SHOULD include correlationId representing either eimTransactionId (if received in the eIM Package) or
     * EID (otherwise)" (clause 5.14.4, page 167); the codes of EimPackageResultErrorCode are the same numbers.
     */
    if (s->inject) {
        uint8_t eid[16];

        if (!urdos_esipa_card_eid(card, eid)) {
            return URDOS_IPAE_ANSWER_FAILED;
        }
        urdos_esipa_write_transfer_error(&w, transaction_id, eid, code);
        return inject_compose(card, &w, 200u);
    }
    mark = urdos_der_out_mark(&w);
    urdos_esipa_write_result_error(&w, transaction_id, code);
    return provide_now(card, &w, mark);
}

/* The eimTransactionId of an EuiccPackageRequest that the card could not take, when it reads (for the error's correlation). */
static void package_transaction_id(const urdos_esipa_octets *item, urdos_esipa_octets *id)
{
    urdos_eim_package package;

    id->data = NULL;
    id->len = 0u;
    if (urdos_eim_decode_package(item->data, item->len, &package) == URDOS_EIM_FINE && package.transaction_id.data != NULL) {
        id->data = package.transaction_id.data;
        id->len = package.transaction_id.length;
    }
}

static void fetch_list(urdos_card *card, urdos_der_tag list_tag, const uint8_t *criterion, size_t criterion_len, size_t reserve,
                       urdos_der_out *out);

/*
 * A404: an injected package with PSMOs answered with its Notifications. Injected, the IPAd has no call of its own to
 * the eIM (the eIM is the client of every ESipa.TransferEimPackage), and "Notifications (if any) needs to be sent
 * during this procedure by one of described means (either together with eUICC Package Results in step 10, or using
 * ES9+.HandleNotification or ESipa.HandleNotification in step 17)" (SGP.32 v1.3 clause 3.3.1 step 17 NOTE, page 74):
 * so together with the result. Step 9: "the IPAd SHALL retrieve pending Notifications by calling
 * ES10b.RetrieveNotificationsList function"; step 10 (page 73): "in case of a non-empty list of pending Notifications,
 * include the list of pending Notifications (PendingNotificationList as defined in section 2.11.2.2) together with the
 * signed eUICC Package Result", each in compact format with minimizeEsipaBytes (fetch_list); clause 5.14.4 (page 166)
 * the same for the response to TransferEimPackage. TransferEimPackageResponse's ePRAndNotifications SEQUENCE {
 * euiccPackageResult [81], notificationList [0] } (the writer writes backwards: the list first). The result is kept in
 * the head's part of the buffer while the list is read through the ISD-R's buffers, where it lies. A list longer than
 * the ISD-R's response goes in part, the oldest Notifications that fit beside the result (fetch_oldest, UD-21); the
 * rest go with the next answer once the eIM has acknowledged these. False: the result goes alone (no PSMO, a result
 * longer than the head's part); true with the result alone for an empty list or one that does not fit after all.
 */
static bool with_notifications(urdos_card *card, bool psmo, const uint8_t *data, size_t len, urdos_der_out *w)
{
    urdos_esipa *s = state_of(card);
    size_t mark = urdos_der_out_mark(w);
    size_t got = 0u;

    if (!psmo || len > URDOS_ESIPA_HEAD_MAX) {
        return false;
    }
    memmove(s->buffer, data, len);
    fetch_list(card, CTX_C(0u), NULL, 0u, len + 16u, w);
    /* More than 'A0 00': a Notification pending (nothing written: the list could not be read; or the body is full). */
    if (urdos_der_out_data(w, &got) != NULL && mark - urdos_der_out_mark(w) > 2u) {
        urdos_der_out_raw(w, s->buffer, len);
        urdos_der_out_head(w, TAG_SEQUENCE, mark);
        if (urdos_der_out_data(w, &got) != NULL) {
            urdos_wipe(s->buffer, len);
            return true;
        }
    }
    urdos_esipa_body_begin(s, w);
    urdos_der_out_raw(w, s->buffer, len);
    urdos_wipe(s->buffer, len);
    return true;
}

/*
 * The package run (SGP.32 v1.3 clause 3.3.1 steps 3 to 7): LoadEuiccPackage in process. A profile it
 * marked ends the session: the REFRESH and the switch first, the result at the next session (steps 8a,
 * 8b, then 10). Else its answer goes to the eIM at once: the signed result (kept, and removed when the
 * eIM acknowledges it) or an error (not kept, clause 2.11.2.1). A package the card refuses as no
 * package goes back as invalidPackageFormat, one it could not run (the storage) as undefinedError.
 */
static urdos_ipae_answer run_package(urdos_card *card, const urdos_esipa_octets *item)
{
    urdos_esipa *s = state_of(card);
    urdos_esipa_octets transaction_id;
    urdos_esipa_octets eim_id;
    urdos_der_out out;
    urdos_der_out w;
    const uint8_t *data;
    size_t len = 0u;
    size_t mark;
    urdos_sw sw = URDOS_SW_TECHNICAL_PROBLEM;
    bool has_seq;
    uint32_t seq;
    bool kept;
    bool psmo;

    s->packages++;
    package_transaction_id(item, &transaction_id);
    /* A package of PSMOs (clause 3.3.1 step 9), read before its octets are overwritten. */
    {
        urdos_eim_package package;

        psmo = urdos_eim_decode_package(item->data, item->len, &package) == URDOS_EIM_FINE && !package.eco;
    }
    if (item->len > sizeof(card->isdr.request)) {
        return urdos_esipa_provide_error(card, &transaction_id, URDOS_ESIPA_RESULT_ERROR_UNDEFINED_ERROR);
    }
    memcpy(card->isdr.request, item->data, item->len);
    /* The identifier's octets lie in the answer's buffer, which the composed request overwrites: a copy first. */
    {
        uint8_t id[TRANSACTION_ID_MAX];

        if (transaction_id.data != NULL) {
            memcpy(id, transaction_id.data, transaction_id.len);
            transaction_id.data = id;
        }
        kept = urdos_esipa_in_process(card, urdos_eim_load_package, 0x51u, item->len, &out, &sw);
        if (!kept || sw != URDOS_SW_OK) {
            return urdos_esipa_provide_error(card, &transaction_id,
                                 (kept && sw == URDOS_SW_INCORRECT_DATA) ? URDOS_ESIPA_RESULT_ERROR_INVALID_PACKAGE_FORMAT
                                                                         : URDOS_ESIPA_RESULT_ERROR_UNDEFINED_ERROR);
        }
    }
    /*
     * A profile enabled, disabled (their marks stand) or deleted by this eIM's package is a change the other Associated eIMs
     * did not order: StateChangeCause otherEim, "for change(s) requested by another registered eIM" (clause 6.3.2.6).
     */
    if (card->psmo_due || urdos_esipa_switch_waits(card)) {
        (void)urdos_esipa_own_change(card, URDOS_IPAE_CAUSE_OTHER_EIM, s->eim_index);
    }
    /* "To be deleted" carried out once the package holds (clause 3.3.1 step 8b; card.c does it after a command, core/src/psmo.h N2). */
    if (card->psmo_due) {
        card->psmo_due = false;
        (void)urdos_psmo_carry_out(card);
    }
    if (urdos_esipa_switch_waits(card)) {
        urdos_esipa_refresh_follows(card);
        return URDOS_IPAE_ANSWER_END;
    }
    data = urdos_der_out_data(&out, &len);
    if (data == NULL || len == 0u) {
        return URDOS_IPAE_ANSWER_FAILED;
    }
    /* A signed result is the store's too: it is not offered again in this session, and the eIM's acknowledgement removes it. */
    if (urdos_esipa_result_about(data, len, &eim_id, &has_seq, &seq) && has_seq) {
        if (seq > s->cursor) {
            s->cursor = seq;
        }
    }
    urdos_esipa_body_begin(s, &w);
    mark = urdos_der_out_mark(&w);
    if (!(s->inject && with_notifications(card, psmo, data, len, &w))) {
        urdos_der_out_raw(&w, data, len);
    }
    s->record = has_seq ? seq : 0u;
    s->remove_on_ack = has_seq;
    return provide_now(card, &w, mark);
}

/* What the items of the eUICC are fetched with while the response is written (urdos_esipa_data_more). */
typedef struct data_fetch {
    urdos_card *card;
    uint8_t ci_pkid[20];      /* the CI's whole key identifier, resolved before the writing (ci_len 0: the first CI) */
    uint8_t ci_len;
    uint8_t notification_criteria[16];
    uint8_t notification_len; /* 0: none */
    uint8_t result_criteria[16];
    uint8_t result_len;
} data_fetch;

/* One ES10 function in process on `request`; its response whole of `tag`, in card->isdr.response. */
static bool fetch_es10(urdos_card *card, uint32_t number, const uint8_t *request, size_t len, urdos_der_tag tag, urdos_der_item *whole)
{
    urdos_isdr_es10 *function = urdos_isdr_function(number);
    urdos_der_out out;
    urdos_sw sw = URDOS_SW_TECHNICAL_PROBLEM;
    const uint8_t *data;
    size_t got = 0u;

    if (function == NULL || len > sizeof(card->isdr.request)) {
        return false;
    }
    memmove(card->isdr.request, request, len);
    if (!urdos_esipa_in_process(card, function, number, len, &out, &sw) || sw != URDOS_SW_OK) {
        return false;
    }
    data = urdos_der_out_data(&out, &got);
    return data != NULL && urdos_der_in_whole(data, got, tag, whole) == URDOS_DER_FITS;
}

/*
 * The list of 'A0' (Notifications) or 'A2' (eUICC Package Results) by RetrieveNotificationsList (clause 5.9.11) with the
 * criterion the request gave, else the one that selects the whole list: none for the Notifications ("If searchCriteria
 * data object is omitted, the eUICC SHALL return all stored Notifications"), euiccPackageResults for the results. A
 * seqNumber of the other kind of record makes the list empty: the list the eIM asked for has none of that number.
 */
/*
 * notificationsList [0] with each pending Notification "in compact format as described in section 5.14.7" (clause 2.11.1.2,
 * A74): the entries last to first (the writer writes backwards), each compacted where it has a compact form.
 */
static void compact_list(urdos_card *card, const urdos_der_item *list, urdos_der_out *out)
{
    uint8_t eid[16];
    const uint8_t *with_eid = urdos_esipa_card_eid(card, eid) ? eid : NULL;
    size_t mark = urdos_der_out_mark(out);
    size_t count = 0u;
    size_t at = 0u;
    urdos_der_item entry;

    while (urdos_der_in_next(list->value, list->length, &at, &entry) == URDOS_DER_IN_ITEM) {
        count++;
    }
    while (count > 0u) {
        size_t k = 0u;

        at = 0u;
        while (urdos_der_in_next(list->value, list->length, &at, &entry) == URDOS_DER_IN_ITEM && ++k < count) {
        }
        if (!urdos_esipa_compact_notification(entry.whole, entry.whole_length, with_eid, out)) {
            urdos_der_out_raw(out, entry.whole, entry.whole_length);
        }
        count--;
    }
    urdos_der_out_head(out, list->tag, mark);
}

/*
 * RetrieveNotificationsList (clause 5.9.11) on the ISD-R's buffers with the search criterion given (none: every
 * Notification), its list in *list. False when the ISD-R answers no list: among others when the list is longer than its
 * response (URDOS_ISDR_RESPONSE_MAX; core/src/notify.c refuses a list it cannot hold whole).
 */
static bool retrieve_list(urdos_card *card, const uint8_t *criterion, size_t criterion_len, urdos_der_item *list)
{
    uint8_t request[32];
    urdos_der_out w;
    urdos_der_item whole;
    const uint8_t *data;
    size_t len = 0u;
    size_t mark;
    urdos_sw sw;

    urdos_der_out_begin(&w, request, sizeof(request));
    mark = urdos_der_out_mark(&w);
    if (criterion_len > 0u) {
        size_t inner = urdos_der_out_mark(&w);

        urdos_der_out_raw(&w, criterion, criterion_len);
        urdos_der_out_head(&w, CTX_C(0u), inner);
    }
    urdos_der_out_head(&w, TAG_RETRIEVE, mark);
    data = urdos_der_out_data(&w, &len);
    if (data == NULL) {
        return false;
    }
    memmove(card->isdr.request, data, len);
    urdos_der_out_begin(&w, card->isdr.response, sizeof(card->isdr.response));
    sw = urdos_notify_retrieve_function(card->platform, card->isdr.request, len, card->isdr.work, sizeof(card->isdr.work), &w);
    data = urdos_der_out_data(&w, &len);
    /* RetrieveNotificationsListResponse ::= [43] CHOICE { notificationList 'A0', notificationsListResultError '81', euiccPackageResultList 'A2' }. */
    return sw == URDOS_SW_OK && data != NULL && urdos_der_in_whole(data, len, TAG_RETRIEVE, &whole) == URDOS_DER_FITS &&
           urdos_der_in_single(whole.value, whole.length, list) == URDOS_DER_FITS;
}

/*
 * UD-21: what IpaEuiccData writes after its notificationsList [0], the member it writes last (the heads of
 * IpaEuiccData, of the response and of ProvideEimPackageResult with the EID): the room fetch_oldest leaves.
 */
#define FETCH_RESERVE 64u

/* UD-21: the Notification of one sequence number (searchCriteria seqNumber [0]), its PendingNotification. */
static bool retrieve_one(urdos_card *card, uint32_t seq, urdos_der_item *entry)
{
    uint8_t criterion[8];
    urdos_der_out c;
    urdos_der_item list;
    const uint8_t *data;
    size_t len = 0u;
    size_t at = 0u;

    urdos_der_out_begin(&c, criterion, sizeof(criterion));
    urdos_der_out_unsigned(&c, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u), seq);
    data = urdos_der_out_data(&c, &len);
    return data != NULL && retrieve_list(card, data, len, &list) && list.tag == CTX_C(0u) &&
           urdos_der_in_next(list.value, list.length, &at, entry) == URDOS_DER_IN_ITEM;
}

/*
 * UD-21: every Notification asked for and more than the ISD-R's response holds. The oldest go, one at a
 * time by their numbers, as many as `out` holds before the `reserve` octets its caller writes after the
 * list (a first pass counts them as the store gives them; the compact form is never longer); the rest stay
 * pending, and the eIM gets them once it has acknowledged these. Nothing is written when not one fits.
 */
static void fetch_oldest(urdos_card *card, urdos_der_out *out, size_t reserve)
{
    uint32_t seqs[URDOS_NOTIFY_OTHER_MAX];
    uint8_t eid[16];
    const uint8_t *with_eid = urdos_esipa_card_eid(card, eid) ? eid : NULL;
    urdos_der_item entry;
    uint32_t after = 0u;
    uint32_t seq;
    uint8_t kind;
    size_t n = 0u;
    size_t fit = 0u;
    size_t used = 4u; /* the list's own tag and length */
    size_t mark;

    if (!out->ok || out->partial || out->at <= reserve) {
        return;
    }
    while (n < URDOS_NOTIFY_OTHER_MAX && urdos_notify_next(card->platform, after, &seq, &kind)) {
        after = seq;
        if (kind == URDOS_NOTIFY_OTHER || kind == URDOS_NOTIFY_INSTALLATION_RESULT) {
            seqs[n++] = seq;
        }
    }
    while (fit < n && retrieve_one(card, seqs[fit], &entry) && used + entry.whole_length <= out->at - reserve) {
        used += entry.whole_length;
        fit++;
    }
    if (fit == 0u) {
        return;
    }
    /* The writer goes from the end: the newest of them first, so the list holds them oldest first. */
    mark = urdos_der_out_mark(out);
    while (fit > 0u) {
        fit--;
        if (!retrieve_one(card, seqs[fit], &entry)) {
            urdos_der_out_refuse(out);
            return;
        }
        if (!urdos_esipa_compact_on(card) || !urdos_esipa_compact_notification(entry.whole, entry.whole_length, with_eid, out)) {
            urdos_der_out_raw(out, entry.whole, entry.whole_length);
        }
    }
    urdos_der_out_head(out, CTX_C(0u), mark);
}

static void fetch_list(urdos_card *card, urdos_der_tag list_tag, const uint8_t *criterion, size_t criterion_len, size_t reserve,
                       urdos_der_out *out)
{
    static const uint8_t all_results[] = { 0x82u, 0x00u };
    urdos_der_item list;

    if (list_tag == CTX_C(2u) && criterion_len == 0u) {
        criterion = all_results;
        criterion_len = sizeof(all_results);
    }
    if (!retrieve_list(card, criterion, criterion_len, &list)) {
        /* UD-21: every Notification, more than the ISD-R's response holds: the oldest that fit. */
        if (list_tag == CTX_C(0u) && criterion_len == 0u) {
            fetch_oldest(card, out, reserve);
        }
        return;
    }
    if (list.tag == CTX_C(0u) && list.tag == list_tag && urdos_esipa_compact_on(card)) {
        compact_list(card, &list, out);
    } else if (list.tag == list_tag) {
        urdos_der_out_raw(out, list.whole, list.whole_length);
    } else if (list.tag == CTX_C(0u) || list.tag == CTX_C(2u)) {
        urdos_der_out_value(out, list_tag, NULL, 0u);
    }
}

static void fetch_item(void *context, uint32_t tag, urdos_der_out *out)
{
    data_fetch *f = context;
    urdos_card *card = f->card;
    urdos_der_item whole;

    switch (tag) {
    case 0xA0u:
        fetch_list(card, CTX_C(0u), f->notification_criteria, f->notification_len, FETCH_RESERVE, out);
        return;
    case 0xA2u:
        fetch_list(card, CTX_C(2u), f->result_criteria, f->result_len, FETCH_RESERVE, out);
        return;
    case 0xBF20u:
    case 0xBF22u: {
        /* GetEUICCInfo1 'BF20' and GetEUICCInfo2 'BF22' (clause 5.9.2): the answer is the member with its tag already. */
        uint8_t request[3] = { 0xBFu, (uint8_t)(tag & 0xFFu), 0x00u };

        if (fetch_es10(card, tag & 0xFFu, request, sizeof(request), CTX_C(tag & 0xFFu), &whole)) {
            urdos_der_out_raw(out, whole.whole, whole.whole_length);
        }
        return;
    }
    case 0x83u: {
        /* rootSmdsAddress [3] UTF8String: the Root SM-DS address the card is made with (ES10a.GetEuiccConfiguredAddresses). */
        uint8_t address[255];
        size_t len = 0u;

        if (card->platform != NULL && urdos_platform_get(card->platform, URDOS_PLATFORM_ROOT_DS_ADDRESS, address, sizeof(address), &len) && len > 0u) {
            urdos_der_out_value(out, CTX(3u), address, len);
        }
        return;
    }
    case 0xA5u:
    case 0xA6u: {
        /* GetCerts (clause 5.9.10) of the resolved CI: certs { eumCertificate [5] 'A5', euiccCertificate [6] 'A6' }. */
        uint8_t request[26];
        size_t len = 3u;
        urdos_der_item certs;
        urdos_der_walk walk;
        urdos_der_item item;

        request[0] = 0xBFu;
        request[1] = 0x56u;
        request[2] = 0x00u;
        if (f->ci_len > 0u) {
            request[2] = (uint8_t)(2u + f->ci_len);
            request[3] = 0x80u;
            request[4] = f->ci_len;
            memcpy(&request[5], f->ci_pkid, f->ci_len);
            len = 5u + f->ci_len;
        }
        if (!fetch_es10(card, 0x56u, request, len, CTX_C(0x56u), &whole) ||
            urdos_der_in_single(whole.value, whole.length, &certs) != URDOS_DER_FITS) {
            return;
        }
        urdos_der_walk_begin(&walk, certs.value, certs.length);
        if (urdos_der_walk_take(&walk, CTX_C(5u), &item) && (tag == 0xA5u || urdos_der_walk_take(&walk, CTX_C(6u), &item))) {
            urdos_der_out_raw(out, item.whole, item.whole_length);
        }
        return;
    }
    default:
        return;
    }
}

/*
 * euiccCiPKIdentifierToBeUsed against the CI keys the card holds (clause 2.11.1.2, page 37): the whole identifier, or
 * "only enough leading bytes ... to uniquely locate and extract the chosen CI Public Key Identifier"; absent: the first
 * entry, as GetCerts takes it. False: it names none of them, or more than one (euiccCiPKIdNotFound).
 */
static bool resolve_ci(urdos_card *card, const urdos_esipa_octets *wanted, data_fetch *f)
{
    uint8_t records[4u * URDOS_PLATFORM_CI_RECORD];
    size_t len = 0u;
    size_t k;
    unsigned found = 0u;

    f->ci_len = 0u;
    if (wanted->data == NULL) {
        return true;
    }
    if (wanted->len == 0u || wanted->len > sizeof(f->ci_pkid) || card->platform == NULL ||
        !urdos_platform_get(card->platform, URDOS_PLATFORM_CI_KEYS, records, sizeof(records), &len) || len % URDOS_PLATFORM_CI_RECORD != 0u) {
        return false;
    }
    for (k = 0u; k < len / URDOS_PLATFORM_CI_RECORD; k++) {
        const uint8_t *record = &records[k * URDOS_PLATFORM_CI_RECORD];
        size_t id_len = (record[1] <= 20u) ? record[1] : 20u;

        if (wanted->len <= id_len && memcmp(&record[2], wanted->data, wanted->len) == 0) {
            found++;
            memcpy(f->ci_pkid, &record[2], id_len);
            f->ci_len = (uint8_t)id_len;
        }
    }
    return found == 1u;
}

/* IpaEuiccDataRequest answered (clause 2.11.2.2), the association token that of the session's eIM. */
static urdos_ipae_answer data_response(urdos_card *card, const urdos_esipa_package_answer *got)
{
    urdos_esipa *s = state_of(card);
    urdos_eim_stored stored;
    uint8_t copy[URDOS_ESIPA_BODY_MAX / 4u];
    uint8_t id[TRANSACTION_ID_MAX];
    uint8_t dp[255];
    urdos_esipa_octets tags = got->tags;
    urdos_esipa_octets transaction_id = got->transaction_id;
    urdos_esipa_octets default_dp = { NULL, 0u };
    urdos_esipa_data_more more;
    data_fetch fetch;
    uint32_t token = 0u;
    bool has_token = false;
    urdos_der_out w;
    size_t mark;
    size_t len = 0u;
    uint8_t tac[4];
    bool has_tac;
    bool ci_found;

    /* The request's octets lie in the buffer the response is written into: what is read of them copied first. */
    if (tags.len > sizeof(copy) || got->criteria_notification.len > sizeof(fetch.notification_criteria) ||
        got->criteria_result.len > sizeof(fetch.result_criteria)) {
        return urdos_esipa_provide_error(card, &transaction_id, URDOS_ESIPA_RESULT_ERROR_UNDEFINED_ERROR);
    }
    memset(&fetch, 0, sizeof(fetch));
    fetch.card = card;
    ci_found = resolve_ci(card, &got->ci_pkid, &fetch);
    if (got->criteria_notification.data != NULL) {
        memcpy(fetch.notification_criteria, got->criteria_notification.data, got->criteria_notification.len);
        fetch.notification_len = (uint8_t)got->criteria_notification.len;
    }
    if (got->criteria_result.data != NULL) {
        memcpy(fetch.result_criteria, got->criteria_result.data, got->criteria_result.len);
        fetch.result_len = (uint8_t)got->criteria_result.len;
    }
    memcpy(copy, tags.data, tags.len);
    tags.data = copy;
    if (transaction_id.data != NULL) {
        memcpy(id, transaction_id.data, transaction_id.len);
        transaction_id.data = id;
    }
    if (urdos_esipa_session_entry(card, &stored) && stored.config.token_state == (uint8_t)URDOS_EIM_INTEGER_VALUE) {
        token = stored.config.token;
        has_token = true;
    }
    /* The default SM-DP+ address kept apart: the other items' functions work in the ISD-R's buffers. */
    if (urdos_platform_get(card->platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, dp, sizeof(dp), &len) && len > 0u) {
        default_dp.data = dp;
        default_dp.len = len;
    }
    /* deviceInfo from the IMEI the IPAe asked the terminal for in this CAT session (core/src/ipae.c, URDOS_IPAE_IMEI). */
    has_tac = card->ipae.imei_known && urdos_ipae_tac(card->ipae.imei, tac);
    more.context = &fetch;
    more.write = fetch_item;
    urdos_esipa_body_begin(s, &w);
    mark = urdos_der_out_mark(&w);
    {
        asked a;

        /* A certificate asked for of a CI the card does not have (or cannot tell): euiccCiPKIdNotFound, nothing else. */
        if (asked_items(&tags, &a) && (a.eum || a.euicc) && !ci_found) {
            urdos_esipa_write_data_error(&w, &transaction_id, URDOS_ESIPA_DATA_ERROR_EUICC_CI_PKID_NOT_FOUND);
            return provide_now(card, &w, mark);
        }
    }
    urdos_esipa_write_data_items_with(&w, &tags, &transaction_id, has_token ? &token : NULL, &default_dp, NULL, has_tac ? tac : NULL, &more);
    /* What was asked for does not fit the body: undefinedError (the data of a large list goes by its own functions). */
    if (urdos_der_out_data(&w, &len) == NULL) {
        urdos_esipa_body_begin(s, &w);
        mark = urdos_der_out_mark(&w);
        urdos_esipa_write_data_error(&w, &transaction_id, URDOS_ESIPA_DATA_ERROR_UNDEFINED_ERROR);
    }
    return provide_now(card, &w, mark);
}

/* The records the eIM acknowledged, removed (clause 3.3.1 steps 15 and 16), in one transaction. */
static bool remove_acknowledged(urdos_card *card, const urdos_esipa_octets *acks)
{
    size_t at = 0u;
    bool seeded;
    bool ok = true;
    int read;

    if (!urdos_card_own_begin(card, &seeded)) {
        return false;
    }
    for (;;) {
        uint32_t seq = 0u;
        bool in_range = false;
        bool removed = false;

        read = urdos_esipa_next_ack(acks, &at, &seq, &in_range);
        if (read <= 0) {
            break;
        }
        /* A number the card does not hold is nothing to delete (SGP.22 v2.7 clause 5.7.11 nothingToDelete). */
        if (in_range && urdos_notify_remove(card->platform, seq, &removed) != URDOS_NOTIFY_OK) {
            ok = false;
            break;
        }
    }
    ok = ok && read == 0;
    return urdos_card_own_commit(card, seeded, ok) && ok;
}

static bool remove_record(urdos_card *card, uint32_t seq)
{
    bool seeded;
    bool removed = false;
    bool ok;

    if (!urdos_card_own_begin(card, &seeded)) {
        return false;
    }
    ok = urdos_notify_remove(card->platform, seq, &removed) == URDOS_NOTIFY_OK;
    return urdos_card_own_commit(card, seeded, ok) && ok;
}

/* What follows a whole answer: the session ends where it has to, else the next request, else the end. */
urdos_ipae_answer urdos_esipa_then(urdos_card *card)
{
    urdos_esipa *s = state_of(card);

    /*
     * Injected, the function taken (a direct download's trigger whose SM-DP+ comes next: "the IPA SHALL return
     * the eimPackageReceivedWithCid structure", clause 5.14.4) is answered so, and nothing else is asked on it.
     */
    if (s->inject) {
        const urdos_esipa_direct *d = &s->direct;
        urdos_esipa_octets id;

        id.data = d->eim_tid_len > 0u ? d->eim_tid : NULL;
        id.len = d->eim_tid_len;
        return inject_received(card, &id);
    }
    if (s->close_after) {
        return URDOS_IPAE_ANSWER_END;
    }
    return compose_next(card) ? URDOS_IPAE_ANSWER_NEXT : URDOS_IPAE_ANSWER_END;
}

static urdos_ipae_answer answered(urdos_card *card);

/*
 * A whole answer, and what follows it. A connection the eIM closes after its response (Connection: close, or
 * HTTP/1.0: RFC 9112 clause 9.3) takes no further request: the session ends, and what the IPAe would have sent
 * next is sent at the next session when the store keeps it (a signed result), and is lost when it does not.
 */
static urdos_ipae_answer whole_answer(urdos_card *card)
{
    urdos_ipae_answer a = answered(card);

    return ((a == URDOS_IPAE_ANSWER_NEXT || a == URDOS_IPAE_ANSWER_NEXT_YIELD) && state_of(card)->close_after) ? URDOS_IPAE_ANSWER_END : a;
}

static urdos_ipae_answer answered(urdos_card *card)
{
    urdos_esipa *s = state_of(card);
    uint16_t status = s->http.status;
    size_t len = s->http.length;

    s->reached = true;
    s->close_after = s->http.close;
    /*
     * C23: the SM-DP+'s answer is one RemoteProfileProvisioningResponse, "[2] CHOICE --
     * Tag 'A2'" (SGP.22 v2.7 clause 6.6.1, page 252), around the function's response:
     * taken out, so that the readers of the download read it as they read the eIM's.
     */
    if (s->direct.route && status == 200u && len > 0u) {
        urdos_der_item wrapper;
        urdos_der_item inner;

        if (urdos_der_in_whole(s->buffer, len, CTX_C(2u), &wrapper) != URDOS_DER_FITS ||
            urdos_der_in_single(wrapper.value, wrapper.length, &inner) != URDOS_DER_FITS) {
            return URDOS_IPAE_ANSWER_FAILED;
        }
        memmove(s->buffer, wrapper.value, wrapper.length);
        s->http.length = wrapper.length;
        len = wrapper.length;
    }
    switch (s->phase) {
    case URDOS_ESIPA_DP_NOTIFY:
        /*
         * ES9+.HandleNotification: "The function has no response" (SGP.22 v2.7 clause 6.6.2.4); a notification's "HTTP POST
         * response body SHALL be empty" (clause 6.2, page 237), and its status is 204 as the ESipa notifications' (below).
         * The record stays for the eIM's result.
         */
        if (status != 204u) {
            return URDOS_IPAE_ANSWER_FAILED;
        }
        return urdos_esipa_then(card);
    case URDOS_ESIPA_DP_OTHER:
        /* The SM-DP+ acknowledged the Other Notification (204, as DP_NOTIFY): the eUICC removes it (clause 3.7 step 3). */
        if (status != 204u || !remove_record(card, s->record)) {
            return URDOS_IPAE_ANSWER_FAILED;
        }
        return urdos_esipa_then(card);
    case URDOS_ESIPA_DIRECT_RESULT:
        /* The eIM took the ProfileDownloadTriggerResult: the Profile Installation Result's record goes, and the download is over. */
        if (status != 204u || (s->direct.result_seq != 0u && !remove_record(card, s->direct.result_seq))) {
            return URDOS_IPAE_ANSWER_FAILED;
        }
        memset(&s->direct, 0, sizeof(s->direct));
        return urdos_esipa_then(card);
    case URDOS_ESIPA_NOTIFY:
        /* "the HTTP POST response body for a normal notification function execution SHALL be empty and the status code SHALL be '204'". */
        if (status != 204u || !remove_record(card, s->record)) {
            return URDOS_IPAE_ANSWER_FAILED;
        }
        return urdos_esipa_then(card);
    case URDOS_ESIPA_PROVIDE: {
        urdos_esipa_provide_answer got;

        if (status != 200u) {
            return URDOS_IPAE_ANSWER_FAILED;
        }
        urdos_esipa_read_provide_answer(s->buffer, len, &got);
        /*
         * The eIM answered the result with no error: it was sent. EimAcknowledgements is OPTIONAL
         * (clause 5.14.6 Table 24), so an eIM that never acknowledges is no lack of connectivity,
         * and its result, still kept, is no reason for a rollback (clause 3.3.2: "fails sending").
         */
        if ((got.provided == URDOS_ESIPA_ACKED || got.provided == URDOS_ESIPA_EMPTY) && s->record > s->delivered) {
            s->delivered = s->record;
        }
        switch (got.provided) {
        case URDOS_ESIPA_ACKED:
            if (!remove_acknowledged(card, &got.acks)) {
                return URDOS_IPAE_ANSWER_FAILED;
            }
            return urdos_esipa_then(card);
        case URDOS_ESIPA_EMPTY:
            /* Nothing acknowledged: the result stays kept and goes again at the next session. */
            return urdos_esipa_then(card);
        default:
            /* provideEimPackageResultError, or no answer of the type: the attempt fails and is tried again later (D10). */
            return URDOS_IPAE_ANSWER_FAILED;
        }
    }
    case URDOS_ESIPA_GET: {
        urdos_esipa_package_answer got;

        if (status != 200u) {
            return URDOS_IPAE_ANSWER_FAILED;
        }
        urdos_esipa_read_package_answer(s->buffer, len, &got);
        /* The eIM answered the request that carried the change (whatever the answer is): it was told. */
        if (s->telling && got.got != URDOS_ESIPA_GOT_BAD) {
            s->telling = false;
            s->told = true;
            (void)urdos_esipa_own_change(card, URDOS_IPAE_CAUSE_NONE, s->eim_index);
        }
        switch (got.got) {
        case URDOS_ESIPA_GOT_PACKAGE:
            return run_package(card, &got.item);
        case URDOS_ESIPA_GOT_DATA_REQUEST:
            return data_response(card, &got);
        case URDOS_ESIPA_GOT_TRIGGER:
            /* The indirect profile download (SGP.32 v1.3 clause 3.2.3.2, core/src/esipa_download.c). */
            return urdos_esipa_download_start(card, &got);
        case URDOS_ESIPA_GOT_UNKNOWN:
            return urdos_esipa_provide_error(card, NULL, URDOS_ESIPA_RESULT_ERROR_UNKNOWN_PACKAGE);
        case URDOS_ESIPA_GOT_DAMAGED:
            return urdos_esipa_provide_error(card, &got.transaction_id, URDOS_ESIPA_RESULT_ERROR_INVALID_PACKAGE_FORMAT);
        case URDOS_ESIPA_GOT_ERROR:
            if (got.error == URDOS_ESIPA_PACKAGE_ERROR_NO_EIM_PACKAGE_AVAILABLE) {
                /* "loop until ESipa.GetEimPackage response is noEimPackageAvailable" (clause 3.1.1.1): the session's end. */
                s->drained = true;
                return urdos_esipa_then(card);
            }
            /* The eIM does not know this eUICC, or failed: the attempt fails and is tried again later. */
            return URDOS_IPAE_ANSWER_FAILED;
        default:
            return URDOS_IPAE_ANSWER_FAILED;
        }
    }
    case URDOS_ESIPA_INITIATE:
    case URDOS_ESIPA_AUTHENTICATE:
    case URDOS_ESIPA_CANCEL:
    case URDOS_ESIPA_REPORT:
        return urdos_esipa_download_answered(card);
    default:
        return URDOS_IPAE_ANSWER_FAILED;
    }
}

/* ---- the contract ---- */

/* host[:port] of an eimFqdn (the clause has an FQDN and no port; a port behind a colon is read, else 443). */
static bool host_and_port(const urdos_eim_octets *fqdn, size_t *host_len, uint16_t *port, uint16_t default_port)
{
    size_t i = fqdn->length;
    uint32_t value = 0u;
    size_t digits = 0u;
    uint32_t scale = 1u;

    *host_len = fqdn->length;
    *port = default_port;
    while (i > 0u && fqdn->data[i - 1u] >= '0' && fqdn->data[i - 1u] <= '9' && digits < 5u) {
        value += (uint32_t)(fqdn->data[i - 1u] - '0') * scale;
        scale *= 10u;
        digits++;
        i--;
    }
    if (digits > 0u && i > 1u && fqdn->data[i - 1u] == ':') {
        if (value == 0u || value > 0xFFFFu) {
            return false;
        }
        *host_len = i - 1u;
        *port = (uint16_t)value;
    }
    return *host_len > 0u;
}

static void session_clear(urdos_esipa *s)
{
    uint8_t next_index = s->next_index;
    uint8_t unreached = s->unreached;
    uint8_t rollbacks = s->rollbacks;
    uint32_t delivered = s->delivered;
    bool compact = s->compact;
    bool own_checks = s->own_checks;
    bool direct_on = s->direct_on;
    bool direct_off = s->direct_off;

    /* Everything before the direct download's state (kept over the attempts) and the buffer. */
    memset(s, 0, offsetof(urdos_esipa, direct));
    s->direct_on = direct_on;
    s->direct_off = direct_off;
    s->compact = compact;
    s->own_checks = own_checks;
    s->next_index = next_index;
    s->unreached = unreached;
    s->rollbacks = rollbacks;
    s->delivered = delivered;
}

/*
 * The host of an entry (SGP.32 v1.3 clause 2.11.1.1.2, page 34): eimFqdn "SHALL be provided if eimIdType is not
 * eimIdTypeFqdn" and "SHALL NOT be provided if eimIdType is eimIdTypeFqdn ... to avoid redundancy with eimId", so the
 * eimId of an eimIdTypeFqdn entry is its FQDN, the name clause 2.6.5 resolves ("the eIM FQDN registered during the eIM
 * association"). An eimFqdn present wins, as it does for every other type. NULL: the entry names no host.
 */
static const urdos_eim_octets *host_of(const urdos_eim_config *c)
{
    if (c->eim_fqdn.data != NULL) {
        return &c->eim_fqdn;
    }
    if (c->has_id_type && c->id_type == (uint8_t)URDOS_EIM_ID_TYPE_FQDN && c->eim_id.data != NULL) {
        return &c->eim_id;
    }
    return NULL;
}

/*
 * The eIM of the attempt: the next entry, from the one after the last session's, that names a host (host_of), a trust for
 * its TLS (trustedPublicKeyDataTls: clause 2.6.3.2, no connection without server authentication) and retrieval over HTTPS
 * (eimRetrieveHttps of eimSupportedProtocol, clause 4.2). An entry stored without eimSupportedProtocol holds eimProprietary
 * alone (clause 2.11.1.1.2: "the eUICC SHALL assign the value where only the eimProprietary bit is set", core/src/eim_config.c
 * body_from), so it is passed over.
 */
/*
 * C23: the SM-DP+ of a direct download as the attempt's target: its address from the trigger (an FQDN, SGP.22 v2.7
 * Table 8; port 443 unless a port follows a colon, as an eIM's), its TLS under the GSMA CI keys the card holds
 * (platform item CI_KEYS, SGP.32 v1.3 clause 2.6.3.1; core/src/tls_policy.c path_ci), the role CERT.DP.TLS. No
 * address the IPAe can reach, or no CI key: the SM-DP+'s part is over at once, and the result is owed to the eIM.
 */
static bool direct_target(urdos_card *card, urdos_ipae_target *target)
{
    urdos_esipa *s = state_of(card);
    urdos_esipa_direct *d = &s->direct;
    urdos_eim_octets address;
    size_t host_len = 0u;
    size_t found = 0u;
    uint16_t port = 0u;

    address.data = d->address;
    address.length = d->address_len;
    if (d->address_len == 0u || !host_and_port(&address, &host_len, &port, (uint16_t)URDOS_ESIPA_PORT) ||
        !urdos_platform_get(card->platform, URDOS_PLATFORM_CI_KEYS, s->buffer, sizeof(s->buffer), &found) || found == 0u) {
        d->hop = URDOS_ESIPA_HOP_RESULT;
        d->owed_now = true;
        return false;
    }
    s->live = true;
    s->eim_index = d->eim_index;
    d->route = true;
    d->started = false;
    d->done = false;
    /* A106: the SM-DS's TLS certificate is a CERT.DS.TLS (SGP.22 v2.7 clause 4.5.2.1.0.7; the ES11 of SGP.32 v1.3 clause 5.10). */
    d->to_ds = d->hop == URDOS_ESIPA_HOP_SMDS;
    target->host = (const char *)d->address;
    target->host_len = host_len;
    target->port = port;
    target->trust = s->buffer;
    target->trust_len = found;
    target->trust_kind = (uint8_t)URDOS_IPAE_TRUST_CI_KEYS;
    target->rsp_role = (uint8_t)(d->to_ds ? URDOS_TLS_ROLE_DS_TLS : URDOS_TLS_ROLE_DP_TLS);
    target->coaps = false;
    return true;
}

static bool esipa_target(urdos_card *card, urdos_ipae_target *target)
{
    urdos_esipa *s = state_of(card);
    unsigned k;

    session_clear(s);
    if (card->platform == NULL) {
        return false;
    }
    if (s->direct.hop == URDOS_ESIPA_HOP_SMDP || s->direct.hop == URDOS_ESIPA_HOP_SMDS) {
        return direct_target(card, target);
    }
    /* The Other Notifications' SM-DP+; none to reach after all: the eIMs as ever. */
    if (s->direct.hop == URDOS_ESIPA_HOP_NOTIFY && notify_target(card, target)) {
        return true;
    }
    for (k = 0u; k < URDOS_EIM_CONFIGS_MAX; k++) {
        /* The trigger's eIM first while a direct download's result is owed to it. */
        uint8_t first = (uint8_t)((s->direct.hop == URDOS_ESIPA_HOP_RESULT) ? s->direct.eim_index : s->next_index);
        uint8_t index = (uint8_t)((first + k) % URDOS_EIM_CONFIGS_MAX);
        urdos_eim_stored stored;
        const urdos_eim_config *c = &stored.config;
        const urdos_eim_octets *host;
        size_t host_len;
        uint16_t port;
        bool https;
        bool coaps;
        bool inject_coaps;

        /* The entry's octets in the client's buffer: the IPAe copies the host and the trust before it asks for anything. */
        if (!urdos_eim_config_read(card->platform, index, &stored, s->buffer, sizeof(s->buffer))) {
            continue;
        }
        host = host_of(c);
        /*
         * Retrieval over HTTPS, or over CoAP with DTLS (eimRetrieveCoaps, clause 4.2)
         * when the eIM has that and not HTTPS and the ESipa side is built for it; HTTPS
         * when it has both. CoAP's default port is "coaps"'s 5684 (RFC 7252 clause 6.2).
         */
        https = !c->has_protocols || (c->protocols & URDOS_EIM_PROTOCOL_RETRIEVE_HTTPS) != 0u;
        coaps = !https && c->has_protocols && (c->protocols & URDOS_EIM_PROTOCOL_RETRIEVE_COAPS) != 0u;
        /*
         * Row A404 (ipaInjectCoaps): an eIM that takes eIM Package Injection over CoAP with DTLS and no retrieval
         * (eimInjectCoaps alone of the transfers over UDP, clause 4.2): the attempt opens the association to it,
         * the IPAe the DTLS client (clause 3.1.2.2: "only the eIM is authenticated by the IPA") and the CoAP
         * server of its ESipa.TransferEimPackage calls (clause 5.14.4, "Function Provider Entity: IPA"). An eIM
         * that also injects over HTTPS is the listening IPAe's: HTTPS wins, as for retrieval.
         */
        inject_coaps = !https && !coaps && c->has_protocols && (c->protocols & URDOS_EIM_PROTOCOL_INJECT_COAPS) != 0u &&
                       (c->protocols & URDOS_EIM_PROTOCOL_INJECT_HTTPS) == 0u;
        if (host == NULL || c->tls_kind == (uint8_t)URDOS_EIM_KEY_ABSENT || (!https && !coaps && !inject_coaps) ||
            !host_and_port(host, &host_len, &port, (coaps || inject_coaps) ? (uint16_t)URDOS_COAP_PORT : (uint16_t)URDOS_ESIPA_PORT)) {
            continue;
        }
        s->coaps = coaps || inject_coaps;
        target->coaps = s->coaps;
        target->coap_inject = inject_coaps;
        if (inject_coaps) {
            s->inject = true;
            s->phase = URDOS_ESIPA_INJECT_READ;
        }
        s->eim_index = index;
        s->next_index = (uint8_t)((index + 1u) % URDOS_EIM_CONFIGS_MAX);
        s->live = true;
        target->host = (const char *)host->data;
        target->host_len = host_len;
        target->port = port;
        target->trust = c->tls.data;
        target->trust_len = c->tls.length;
        target->trust_kind = c->tls_kind;
        return true;
    }
    return false;
}

/*
 * ---- eIM Package Injection (A75 ipaInjectHttps; SGP.32 v1.3 clauses 3.1.1.2, 5.14.4, 6.1.1) ----
 *
 * The eIM of an injected session: the connection on the listening port names no eIM, so the IPAe holds it to
 * the first entry, in index order, that names a host, a trust for its TLS (clause 2.6.3.2) and eimInjectHttps
 * in eimSupportedProtocol (clause 2.11.1.1.1, page 32, "see section 4.2"; an entry stored without the member
 * holds eimProprietary alone, core/src/eim_config.c body_from). The rotation of the retrievals is not touched.
 */
static bool esipa_inject_target(urdos_card *card, urdos_ipae_target *target)
{
    urdos_esipa *s = state_of(card);
    uint8_t index;

    if (card->platform == NULL) {
        return false;
    }
    for (index = 0u; index < URDOS_EIM_CONFIGS_MAX; index++) {
        urdos_eim_stored stored;
        const urdos_eim_config *c = &stored.config;
        const urdos_eim_octets *host;
        size_t host_len;
        uint16_t port;

        if (!urdos_eim_config_read(card->platform, index, &stored, s->buffer, sizeof(s->buffer))) {
            continue;
        }
        host = host_of(c);
        if (host == NULL || c->tls_kind == (uint8_t)URDOS_EIM_KEY_ABSENT || !c->has_protocols ||
            (c->protocols & URDOS_EIM_PROTOCOL_INJECT_HTTPS) == 0u || !host_and_port(host, &host_len, &port, (uint16_t)URDOS_ESIPA_PORT)) {
            continue;
        }
        if (target == NULL) {
            return true;
        }
        session_clear(s);
        s->live = true;
        s->inject = true;
        s->eim_index = index;
        s->phase = URDOS_ESIPA_INJECT_READ;
        urdos_esipa_request_begin(&s->inject_request);
        target->host = (const char *)host->data;
        target->host_len = host_len;
        target->port = port;
        target->trust = c->tls.data;
        target->trust_len = c->tls.length;
        target->trust_kind = c->tls_kind;
        target->coaps = false;
        return true;
    }
    return false;
}

/*
 * The eIM's request, as it comes (core/src/esipa_inject.c's reader): refused, answered with its status
 * and closed; whole, its body read as TransferEimPackageRequest (urdos_esipa_read_transfer) and run as
 * clause 5.14.4 has it, each alternative of Table 18 by the code the retrieval runs it with: the eUICC
 * Package by ES10b.LoadEuiccPackage (run_package), the IPA and eUICC data (data_response), the Profile
 * download trigger (urdos_esipa_download_start; the indirect one, whose ESipa.InitiateAuthentication
 * would need the retrieval's connection, see below), the acknowledgements by removing each record
 * (remove_acknowledged). Octets after the request are not read (one function per connection).
 */
static urdos_ipae_answer inject_run(urdos_card *card, size_t len);

static urdos_ipae_answer esipa_inject_request(urdos_card *card, const uint8_t *in, size_t len)
{
    urdos_esipa *s = state_of(card);
    size_t used = 0u;

    if (!s->live || !s->inject || s->phase != URDOS_ESIPA_INJECT_READ || (len != 0u && in == NULL)) {
        return URDOS_IPAE_ANSWER_FAILED;
    }
    if (len == 0u) {
        return URDOS_IPAE_ANSWER_MORE;
    }
    switch (urdos_esipa_request_feed(&s->inject_request, in, len, s->buffer, URDOS_ESIPA_BODY_MAX, &used)) {
    case URDOS_ESIPA_HTTP_MORE:
        return URDOS_IPAE_ANSWER_MORE;
    case URDOS_ESIPA_HTTP_DONE:
        break;
    default:
        return inject_compose(card, NULL, urdos_esipa_request_status(&s->inject_request));
    }
    return inject_run(card, s->inject_request.h.length);
}

/*
 * A whole TransferEimPackageRequest in the buffer's first `len` octets, run as clause 5.14.4 has it (esipa_inject_request's
 * comment says how each alternative of Table 18 runs): shared by the request over HTTP and over CoAP.
 */
static urdos_ipae_answer inject_run(urdos_card *card, size_t len)
{
    urdos_esipa *s = state_of(card);
    urdos_esipa_package_answer got;

    s->reached = true;
    urdos_esipa_read_transfer(s->buffer, len, &got);
    switch (got.got) {
    case URDOS_ESIPA_GOT_PACKAGE:
        return run_package(card, &got.item);
    case URDOS_ESIPA_GOT_DATA_REQUEST:
        return data_response(card, &got);
    case URDOS_ESIPA_GOT_TRIGGER: {
        urdos_eim_stored stored;

        /*
         * "If the ProfileDownloadTriggerRequest indicates indirect Profile download, the IPA MAY return the
         * eimPackageReceivedWithCid structure" and the eIM then "expects ... the ESipa.InitiateAuthentication
         * function call" (clause 5.14.4): that call goes over the retrieval's connection, which an injected
         * session is not. Not built: answered undefinedError, nothing begun. The direct one (C23, an entry without
         * indirectProfileDownload) is taken: its SM-DP+'s session follows this one (eimPackageReceivedWithCid).
         */
        /*
         * Over CoAP injection the eIM has no retrieval (eimInjectCoaps alone, clause 4.2), so the direct
         * download's result would have no session to go in (ESipa.ProvideEimPackageResult is the IPA's
         * call, clause 5.14.6): the trigger is answered as the indirect one, undefinedError, nothing begun.
         */
        if (!urdos_esipa_session_entry(card, &stored) || stored.config.indirect_download || !urdos_esipa_direct_on(card) || s->coaps) {
            return urdos_esipa_provide_error(card, &got.transaction_id, URDOS_ESIPA_RESULT_ERROR_UNDEFINED_ERROR);
        }
        return urdos_esipa_download_start(card, &got);
    }
    case URDOS_ESIPA_GOT_ACKS:
        /* "For each sequence number, call the ES10b.RemoveNotificationFromList function" and "Return the eimPackageReceivedWithCid structure". */
        if (!remove_acknowledged(card, &got.acks)) {
            return urdos_esipa_provide_error(card, NULL, URDOS_ESIPA_RESULT_ERROR_UNDEFINED_ERROR);
        }
        return inject_received(card, NULL);
    case URDOS_ESIPA_GOT_DAMAGED:
        /* Table 19a (page 167): "8.31.1 eIM Package - 2.1 Invalid" for a trigger; the same code for the others. */
        return urdos_esipa_provide_error(card, &got.transaction_id, URDOS_ESIPA_RESULT_ERROR_INVALID_PACKAGE_FORMAT);
    default:
        /* "a data object other than those defined in table 18": "8.31.1 eIM Package - 1.1 Unknown" (D22: no 'BF4E' too). */
        return urdos_esipa_provide_error(card, NULL, URDOS_ESIPA_RESULT_ERROR_UNKNOWN_PACKAGE);
    }
}

static size_t esipa_request(urdos_card *card, uint8_t *out, size_t cap)
{
    urdos_esipa *s = state_of(card);
    size_t n;

    if (!s->live) {
        return 0u;
    }
    if (s->phase == URDOS_ESIPA_IDLE && !compose_next(card)) {
        return 0u;
    }
    n = (size_t)(s->end - s->at);
    if (n > cap) {
        n = cap;
    }
    memcpy(out, &s->buffer[s->at], n);
    s->at = (uint16_t)(s->at + n);
    return n;
}

/* ESipa over CoAP: the request body whole and in place (urdos_ipae_esipa.request_body). */
static const uint8_t *esipa_request_body(urdos_card *card, size_t *len)
{
    urdos_esipa *s = state_of(card);
    const uint8_t *body;

    *len = 0u;
    if (!s->live || !s->coaps) {
        return NULL;
    }
    if (s->phase == URDOS_ESIPA_IDLE && !compose_next(card)) {
        return NULL;
    }
    s->coap_done = false;
    *len = (size_t)(s->end - s->at);
    body = &s->buffer[s->at];
    s->at = s->end;
    return body;
}

/*
 * A404, ipaInjectCoaps, SGP.32 v1.3 clauses 3.1.1.2, 5.14.4, 6.2: the eIM's TransferEimPackageRequest over CoAP, as
 * the IPAe's CoAP server collects it (core/src/coap_server.c). `begin`: a new request on the association, the earlier
 * answer gone; END when none is taken any more (a direct download its trigger owed comes next, clause 3.2.3.1, in the
 * IPAe's one connection at a time). Pieces in order into the buffer from its start; `done`: the request is whole and
 * runs as over HTTP (inject_run); NEXT then means the answer's body is composed and request_body gives it. Called
 * with nothing and neither flag: whether another request may follow on the association (MORE) or not (END).
 */
static urdos_ipae_answer esipa_inject_coap(urdos_card *card, const uint8_t *in, size_t len, bool begin, bool done)
{
    urdos_esipa *s = state_of(card);
    const urdos_esipa_direct *d = &s->direct;

    if (!s->live || !s->inject || !s->coaps || (len != 0u && in == NULL)) {
        return URDOS_IPAE_ANSWER_FAILED;
    }
    if (!begin && !done && len == 0u) {
        return (d->hop == URDOS_ESIPA_HOP_SMDP || d->hop == URDOS_ESIPA_HOP_SMDS) ? URDOS_IPAE_ANSWER_END : URDOS_IPAE_ANSWER_MORE;
    }
    if (begin) {
        if (d->hop == URDOS_ESIPA_HOP_SMDP || d->hop == URDOS_ESIPA_HOP_SMDS) {
            return URDOS_IPAE_ANSWER_END;
        }
        s->phase = URDOS_ESIPA_INJECT_READ;
        s->http.length = 0u;
        s->at = 0u;
        s->end = 0u;
    }
    if (s->phase != URDOS_ESIPA_INJECT_READ) {
        return URDOS_IPAE_ANSWER_FAILED;
    }
    if (len > 0u) {
        if (len > URDOS_ESIPA_BODY_MAX - s->http.length) {
            return URDOS_IPAE_ANSWER_FAILED;
        }
        memcpy(&s->buffer[s->http.length], in, len);
        s->http.length = (uint32_t)(s->http.length + len);
    }
    if (!done) {
        return URDOS_IPAE_ANSWER_MORE;
    }
    return inject_run(card, s->http.length);
}

/*
 * The response's payload over CoAP, a piece at a time, into the buffer from its start as the HTTP reader writes a body;
 * the request at the buffer's end is not needed once a piece of the final response came (the CoAP client sends no payload
 * after it). SGP.32 v1.3 clause 6.2: the binding "SHALL follow the ESipa interface binding over HTTP": a success (2.xx)
 * with a payload stands for HTTP's 200 and one without for its 204 (the empty answer of a notification, clause 6.1.1).
 */
static urdos_ipae_answer esipa_answer_coap(urdos_card *card, const uint8_t *in, size_t len, bool done, uint8_t code)
{
    urdos_esipa *s = state_of(card);
    uint8_t cls = (uint8_t)(code >> 5);

    if (!s->live || !s->coaps || s->phase == URDOS_ESIPA_IDLE || s->at != s->end || (len != 0u && in == NULL)) {
        return URDOS_IPAE_ANSWER_FAILED;
    }
    if (s->phase == URDOS_ESIPA_PACKAGE) {
        if (done) {
            s->http.status = cls == 2u ? 200u : 500u;
        }
        s->coap_done = done;
        s->close_after = false;
        return urdos_esipa_download_stream(card, in, len);
    }
    if (len > 0u) {
        if (len > URDOS_ESIPA_BODY_MAX - s->http.length) {
            return URDOS_IPAE_ANSWER_FAILED;
        }
        memcpy(&s->buffer[s->http.length], in, len);
        s->http.length = (uint32_t)(s->http.length + len);
    }
    if (!done) {
        return URDOS_IPAE_ANSWER_MORE;
    }
    s->http.status = cls != 2u ? (cls == 4u ? 400u : 500u) : (s->http.length != 0u ? 200u : 204u);
    s->http.close = false;
    s->coap_done = true;
    return whole_answer(card);
}

static urdos_ipae_answer esipa_answer(urdos_card *card, const uint8_t *in, size_t len)
{
    urdos_esipa *s = state_of(card);
    size_t used = 0u;

    if (!s->live || s->phase == URDOS_ESIPA_IDLE || s->at != s->end) {
        return URDOS_IPAE_ANSWER_FAILED;
    }
    if (s->phase == URDOS_ESIPA_PACKAGE) {
        /* The bound profile package: read as it comes, a segment a slice. */
        urdos_ipae_answer a;

        s->close_after = s->http.close;
        a = urdos_esipa_download_stream(card, in, len);
        s->close_after = s->http.close;
        return ((a == URDOS_IPAE_ANSWER_NEXT || a == URDOS_IPAE_ANSWER_NEXT_YIELD) && s->close_after) ? URDOS_IPAE_ANSWER_END : a;
    }
    if (len == 0u) {
        return URDOS_IPAE_ANSWER_MORE;
    }
    switch (urdos_esipa_http_feed(&s->http, in, len, s->buffer, URDOS_ESIPA_BODY_MAX, &used)) {
    case URDOS_ESIPA_HTTP_MORE:
        return URDOS_IPAE_ANSWER_MORE;
    case URDOS_ESIPA_HTTP_DONE:
        /* Octets behind the response are no response of their own (RFC 9112 clause 6.3): the connection is not used again. */
        if (used != len) {
            return URDOS_IPAE_ANSWER_FAILED;
        }
        return whole_answer(card);
    default:
        return URDOS_IPAE_ANSWER_FAILED;
    }
}

/* A rollback was granted by the last package that enabled a profile, and an eUICC Package Result waits to be sent to its eIM. */
static bool rollback_waits(const urdos_card *card)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];
    uint32_t after = 0u;
    uint32_t seq;
    uint8_t kind;

    if (card->platform == NULL || !urdos_psmo_state(card->platform, state) || (state[URDOS_PSMO_S_FLAGS] & URDOS_PSMO_F_ROLLBACK) == 0u) {
        return false;
    }
    while (urdos_notify_next(card->platform, after, &seq, &kind)) {
        if (kind == URDOS_NOTIFY_PACKAGE_RESULT && seq > card->ipae.esipa.delivered) {
            return true;
        }
        after = seq;
    }
    return false;
}

/*
 * ProfileRollback in process (SGP.32 v1.3 clauses 3.3.2 and 5.9.16) with refreshFlag set: the IPAe cannot see
 * to the Device's conditions that a rollback without REFRESH leaves to it (clause 5.9.16 NOTE), so the eUICC
 * sends the REFRESH. Its new result is kept and goes to the eIM at the next session, after the switch back.
 */
static bool rollback(urdos_card *card)
{
    static const uint8_t request[] = { 0xBFu, 0x58u, 0x03u, 0x80u, 0x01u, 0xFFu };
    urdos_der_out out;
    urdos_der_item whole;
    urdos_der_item code;
    urdos_der_walk walk;
    const uint8_t *data;
    size_t len = 0u;
    urdos_sw sw = URDOS_SW_TECHNICAL_PROBLEM;
    int64_t value = -1;

    if (!urdos_esipa_isdr_free(card)) {
        return false;
    }
    memcpy(card->isdr.request, request, sizeof(request));
    if (!urdos_esipa_in_process(card, urdos_eim_rollback, 0x58u, sizeof(request), &out, &sw) || sw != URDOS_SW_OK) {
        return false;
    }
    data = urdos_der_out_data(&out, &len);
    /* ProfileRollbackResponse ::= [88] SEQUENCE { cmdResult [0] INTEGER, eUICCPackageResult [1] OPTIONAL }. */
    if (data == NULL || urdos_der_in_whole(data, len, TAG_ROLLBACK, &whole) != URDOS_DER_FITS) {
        return false;
    }
    urdos_der_walk_begin(&walk, whole.value, whole.length);
    if (!urdos_der_walk_take(&walk, CTX(0u), &code) || urdos_der_in_integer(code.value, code.length, &value) != URDOS_DER_INTEGER_VALUE ||
        value != URDOS_EIM_PROFILE_ROLLBACK_OK) {
        return false;
    }
    state_of(card)->rollbacks++;
    urdos_esipa_refresh_follows(card);
    return true;
}

/*
 * ExecuteFallbackMechanism in process (SGP.32 v1.3 clauses 2.11.1.1.3 and 5.9.20) with refreshFlag set, as rollback() runs
 * ProfileRollback (D13): the eUICC sends the REFRESH. True when its result is ok.
 */
static bool fallback(urdos_card *card)
{
    static const uint8_t request[] = { 0xBFu, 0x5Du, 0x03u, 0x80u, 0x01u, 0xFFu };
    urdos_der_out out;
    urdos_der_item whole;
    urdos_der_item code;
    urdos_der_walk walk;
    const uint8_t *data;
    size_t len = 0u;
    urdos_sw sw = URDOS_SW_TECHNICAL_PROBLEM;
    int64_t value = -1;

    if (!urdos_esipa_isdr_free(card)) {
        return false;
    }
    memcpy(card->isdr.request, request, sizeof(request));
    if (!urdos_esipa_in_process(card, urdos_eim_execute_fallback, 0x5Du, sizeof(request), &out, &sw) || sw != URDOS_SW_OK) {
        return false;
    }
    data = urdos_der_out_data(&out, &len);
    /* ExecuteFallbackMechanismResponse ::= [93] SEQUENCE { executeFallbackMechanismResult [0] INTEGER }. */
    if (data == NULL || urdos_der_in_whole(data, len, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 93u), &whole) != URDOS_DER_FITS) {
        return false;
    }
    urdos_der_walk_begin(&walk, whole.value, whole.length);
    if (!urdos_der_walk_take(&walk, CTX(0u), &code) || urdos_der_in_integer(code.value, code.length, &value) != URDOS_DER_INTEGER_VALUE ||
        value != URDOS_EIM_EXECUTE_FALLBACK_OK) {
        return false;
    }
    /*
     * No eIM ordered this switch: every Associated eIM is owed StateChangeCause fallback, "for change(s) following fallback
     * requested by IPA" (clause 6.3.2.6), told in the first GetEimPackage over the Fallback Profile (clause 5.14.5).
     */
    (void)urdos_esipa_own_change(card, URDOS_IPAE_CAUSE_FALLBACK, URDOS_IPAE_EIM_NONE);
    urdos_esipa_refresh_follows(card);
    return true;
}

/* The network lost for the attempts the settings name. */
static bool esipa_lost(urdos_card *card, uint32_t flags)
{
    if ((flags & URDOS_IPAE_SET_LOSS_ROLLBACK) != 0u && rollback(card)) {
        return true;
    }
    return (flags & URDOS_IPAE_SET_LOSS_FALLBACK) != 0u && fallback(card);
}

static void esipa_ended(urdos_card *card, bool ok)
{
    urdos_esipa *s = state_of(card);
    urdos_esipa_direct *d = &s->direct;

    /*
     * An injected session is none of the retrievals: no count towards a rollback,
     * no rotation. A direct download it took starts its SM-DP+'s session at once.
     */
    /*
     * An association the IPAe opened to an eIM that injects over CoAP (A404) is the attempt's retrieval in all
     * but its direction: it counts as one (the eIM reached or not, clause 3.3.1 step 10) and goes on below.
     */
    if (s->inject && !s->coaps) {
        if ((d->hop == URDOS_ESIPA_HOP_SMDP || d->hop == URDOS_ESIPA_HOP_SMDS) && s->live) {
            d->owed_now = true;
        }
        urdos_esipa_download_ended(card);
        if (s->live && ok) {
            notify_owed_after(card);
        }
        session_clear(s);
        return;
    }

    /*
     * C23: the SM-DP+'s session over, however it ended (a failure without a
     * report leaves no errorResponse): the result is owed to the trigger's eIM at
     * once. The eIM's session that took the trigger over: the SM-DP+'s at once.
     */
    /* The Other Notifications' session over: what was not acknowledged waits for the next eIM session. */
    if (d->route && d->notify) {
        d->route = false;
        d->notify = false;
        d->started = false;
        d->hop = URDOS_ESIPA_HOP_NONE;
        session_clear(s);
        return;
    }
    if (d->route) {
        d->route = false;
        /* A106: an Event Record from the SM-DS: the SM-DP+'s session with its EventID; else the result. */
        d->hop = d->chain_smdp ? URDOS_ESIPA_HOP_SMDP : URDOS_ESIPA_HOP_RESULT;
        d->chain_smdp = false;
        d->to_ds = false;
        d->owed_now = true;
        urdos_esipa_download_ended(card);
        session_clear(s);
        return;
    }
    if ((d->hop == URDOS_ESIPA_HOP_SMDP || d->hop == URDOS_ESIPA_HOP_SMDS) && s->live) {
        d->owed_now = true;
    }
    if (s->live) {
        if (ok || s->reached) {
            s->unreached = 0u;
        } else if (urdos_esipa_unreachable(card->ipae.last.reason) && rollback_waits(card)) {
            /* "If the IPAd fails sending the eIM Package Result to the eIM due to a lack of connectivity, it SHOULD apply the Profile Rollback procedure" (clause 3.3.1 step 10). */
            if (s->unreached < 0xFFu) {
                s->unreached++;
            }
            urdos_ipae_settings set;

            /* The count is a setting (default URDOS_ESIPA_ROLLBACK_AFTER); 0 never. */
            urdos_ipae_settings_read(card->platform, &set);
            if (set.rollback_after != 0u && s->unreached >= set.rollback_after && rollback(card)) {
                s->unreached = 0u;
            }
        }
    }
    /* A download cut short (the link, a REFRESH, a failed exchange): its RSP session and a half-made ISD-P go. */
    if (card->ipae.last.reason != URDOS_IPAE_REASON_REFRESH && !card->isdr.collecting && !isdr_answer_pending(card)) {
        urdos_esipa_download_lost(card);
    }
    urdos_esipa_download_ended(card);
    /*
     * The Other Notifications to their SM-DP+ next, when this eIM's go direct (clause 3.7 step
     * 2a), and only after a session that ended as ESipa said: after a failed one (or a pressing
     * attempt without service) the eIM's retry and its count towards a rollback keep their timer.
     */
    if (s->live && ok && card->ipae.last.reason != URDOS_IPAE_REASON_REFRESH) {
        notify_owed_after(card);
    }
    session_clear(s);
}

static bool esipa_ready(urdos_card *card)
{
    /* The RSP session of the IPAe's own download leaves the ISD-R's buffers free between its turns (its segment is held here). */
    return urdos_esipa_isdr_free(card) || (!card->isdr.collecting && !isdr_answer_pending(card) && urdos_esipa_download_ours(card));
}

/* A trigger while the terminal has no service: an attempt that did not reach the eIM, when a rollback could follow (D13). */
static bool esipa_pressing(urdos_card *card)
{
    urdos_esipa *s = state_of(card);

    if (!rollback_waits(card)) {
        return false;
    }
    session_clear(s);
    s->live = true;
    return true;
}

/* C23: the next part of a direct download is owed now (asked once per ended attempt). */
static bool esipa_hop_owed(urdos_card *card)
{
    urdos_esipa_direct *d = &state_of(card)->direct;
    bool owed = d->owed_now;

    d->owed_now = false;
    return owed;
}

/* How much of the answer the next call takes: the package's cutter holds a segment at the most. */
static size_t esipa_want(urdos_card *card)
{
    const urdos_esipa *s = state_of(card);

    return (s->live && s->phase == URDOS_ESIPA_PACKAGE) ? urdos_esipa_download_want(card) : SIZE_MAX;
}

const urdos_ipae_esipa urdos_esipa_client = {
    esipa_target, esipa_request, esipa_answer, esipa_ended, NULL, esipa_ready, esipa_pressing, esipa_want, esipa_request_body,
    esipa_answer_coap, esipa_hop_owed, esipa_inject_target, esipa_inject_request, esipa_lost, esipa_inject_coap,
};

const urdos_toolkit_application *const urdos_esipa_applications[] = { &urdos_ipae_application, NULL };
