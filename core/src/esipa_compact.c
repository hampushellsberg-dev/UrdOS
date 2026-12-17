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
 * UrdOS: the compact forms of ESipa (GSMA SGP.32 v1.3 clauses 5.14.2, 5.14.3, 5.14.7,
 * 5.14.8; IPA Capability minimizeEsipaBytes, clause 4.1 page 106), and the CI Public
 * Key Identifier in truncated form (clause 5.14.1, clause 2.11.1.2). Row A74.
 *
 * "An IPA with IPA Capability minimizeEsipaBytes SHOULD re-encode" the eUICC's authenticateResponseOk, downloadResponseOk,
 * cancelSessionResponseOk, ProfileInstallationResult and OtherSignedNotification into their compact forms, "where the eUICC
 * signature is kept unchanged"; the eIM restores the whole forms from what it already holds before it calls the SM-DP+.
 * Each writer reads the eUICC's value whole first and writes nothing when it is not the shape it compacts (an error
 * alternative, an AID that is not 16 octets): the caller then sends the value as it is.
 *
 * The writers write backwards (urdos/der_out.h): the members last to first, each head around what follows its mark.
 */

#include <string.h>

#include "esipa_internal.h"
#include "urdos/der_out.h"

#define APPLICATION 0x40u
#define APPLICATION_TAG(n) URDOS_DER_TAG(APPLICATION, (n))
#define CTX(n) URDOS_DER_TAG(URDOS_DER_CONTEXT, (n))
#define CTX_C(n) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (n))
#define TAG_SIGNATURE APPLICATION_TAG(55u)    /* '5F37' */
#define TAG_OTPK APPLICATION_TAG(73u)         /* euiccOtpk, '5F49' */
#define TAG_AID APPLICATION_TAG(15u)          /* '4F' */
#define TAG_EID APPLICATION_TAG(26u)          /* '5A' */
#define TAG_INFO1 CTX_C(32u)                  /* EUICCInfo1, 'BF20' */
#define TAG_PREPARE CTX_C(33u)                /* PrepareDownloadResponse, 'BF21' */
#define TAG_INFO2 CTX_C(34u)                  /* EUICCInfo2, 'BF22' */
#define TAG_PIR_DATA CTX_C(39u)               /* ProfileInstallationResultData, 'BF27' */
#define TAG_METADATA CTX_C(47u)               /* NotificationMetadata, 'BF2F' */
#define TAG_PIR CTX_C(55u)                    /* ProfileInstallationResult, 'BF37' */
#define TAG_AUTHENTICATE CTX_C(56u)           /* AuthenticateServerResponse, 'BF38' */
#define TAG_CANCEL CTX_C(65u)                 /* CancelSessionResponse, 'BF41' */
#define TAG_BOOLEAN URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 1u)
#define TAG_INTEGER URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_INTEGER)
#define TAG_OCTETS URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_OCTET_STRING)
#define TAG_SEQUENCE URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE)

/* CompactSuccessResult's simaResponse "MUST be present if ... different from the 9-byte value ... representing success". */
static const uint8_t SIMA_SUCCESS[9] = { 0x30u, 0x07u, 0xA0u, 0x05u, 0x30u, 0x03u, 0x80u, 0x01u, 0x00u };

/* The first member of a content under `tag`; false when there is none or the content is not DER. */
static bool member(const uint8_t *data, size_t len, urdos_der_tag tag, urdos_der_item *item)
{
    size_t at = 0u;
    urdos_der_in_status status;

    while ((status = urdos_der_in_next(data, len, &at, item)) == URDOS_DER_IN_ITEM) {
        if (item->tag == tag) {
            return true;
        }
    }
    return false;
}

/* The alternative of a whole value under `tag` that is a CHOICE (or a tagged CHOICE): false when it is not that. */
static bool alternative_of(const uint8_t *data, size_t len, urdos_der_tag tag, urdos_der_item *alternative)
{
    urdos_der_item whole;

    return urdos_der_in_whole(data, len, tag, &whole) == URDOS_DER_FITS &&
           urdos_der_in_single(whole.value, whole.length, alternative) == URDOS_DER_FITS;
}

static bool written(const urdos_der_out *out)
{
    size_t len = 0u;

    return urdos_der_out_data(out, &len) != NULL;
}

bool urdos_esipa_compact_authenticate(const uint8_t *response, size_t len, urdos_der_out *out)
{
    return urdos_esipa_compact_authenticate_ctx(response, len, false, out);
}

bool urdos_esipa_compact_authenticate_ctx(const uint8_t *response, size_t len, bool with_ctx, urdos_der_out *out)
{
    urdos_der_item ctx;
    urdos_der_item ok;
    urdos_der_item signed1;
    urdos_der_item signature;
    urdos_der_item info2;
    urdos_der_item ext;
    urdos_der_walk walk;
    size_t whole;
    size_t inner;

    /* AuthenticateServerResponse ::= [56] CHOICE { authenticateResponseOk [0] (AUTOMATIC TAGS), ... }. */
    if (!alternative_of(response, len, TAG_AUTHENTICATE, &ok) || ok.tag != CTX_C(0u)) {
        return false;
    }
    /* AuthenticateResponseOk ::= SEQUENCE { euiccSigned1, euiccSignature1 '5F37', euiccCertificate, eumCertificate }. */
    urdos_der_walk_begin(&walk, ok.value, ok.length);
    if (!urdos_der_walk_take(&walk, TAG_SEQUENCE, &signed1) || !urdos_der_walk_take(&walk, TAG_SIGNATURE, &signature) ||
        !member(signed1.value, signed1.length, TAG_INFO2, &info2) || !member(info2.value, info2.length, CTX(4u), &ext)) {
        return false;
    }
    memset(&ctx, 0, sizeof(ctx));
    /* EuiccSigned1's ctxParams1, the CHOICE's alternative ctxParamsForCommonAuthentication [0]. */
    if (with_ctx && !member(signed1.value, signed1.length, CTX_C(0u), &ctx)) {
        return false;
    }
    /*
     * CompactAuthenticateResponseOk (clause 5.14.2), the alternative [2] of AuthenticateServerResponse: signedData the
     * compactEuiccSigned1 [0] { extCardResource [4] } ("sending only non-static parts of euiccInfo2"; ctxParams1 left out:
     * "may be left out by IPA if eIM ctxParams1 was received from the eIM", which this IPAe always takes from the eIM), the
     * signature unchanged, and neither certificate: the eIM has them (D16; an IPA with the capability "SHALL support
     * providing ... eumCertificate, and euiccCertificate to the eIM", clause 2.11.1.2, items 'A5' and 'A6').
     */
    whole = urdos_der_out_mark(out);
    urdos_der_out_raw(out, signature.whole, signature.whole_length);
    inner = urdos_der_out_mark(out);
    if (with_ctx) {
        /* ctxParams1 [2] CtxParams1: an IPA that built it sends it, the eIM having no copy (r7). */
        size_t ctx_mark = urdos_der_out_mark(out);

        urdos_der_out_raw(out, ctx.whole, ctx.whole_length);
        urdos_der_out_head(out, CTX_C(2u), ctx_mark);
    }
    urdos_der_out_raw(out, ext.whole, ext.whole_length);
    urdos_der_out_head(out, CTX_C(0u), inner);
    urdos_der_out_head(out, CTX_C(2u), whole);
    urdos_der_out_head(out, TAG_AUTHENTICATE, whole);
    return written(out);
}

bool urdos_esipa_compact_prepare(const uint8_t *response, size_t len, bool hash_cc_from_eim, urdos_der_out *out)
{
    urdos_der_item ok;
    urdos_der_item signed2;
    urdos_der_item signature;
    urdos_der_item item;
    urdos_der_item otpk;
    urdos_der_item hash_cc;
    urdos_der_walk walk;
    bool has_cc;
    size_t whole;
    size_t inner;

    /* PrepareDownloadResponse ::= [33] CHOICE { downloadResponseOk [0], ... }; PrepareDownloadResponseOk ::= SEQUENCE {
     * euiccSigned2 EUICCSigned2, euiccSignature2 '5F37' }; EUICCSigned2 ::= SEQUENCE { transactionId [0], euiccOtpk '5F49',
     * hashCc Octet32 OPTIONAL } (SGP.22 v2.7 clause 5.7.5). */
    if (!alternative_of(response, len, TAG_PREPARE, &ok) || ok.tag != CTX_C(0u)) {
        return false;
    }
    urdos_der_walk_begin(&walk, ok.value, ok.length);
    if (!urdos_der_walk_take(&walk, TAG_SEQUENCE, &signed2) || !urdos_der_walk_take(&walk, TAG_SIGNATURE, &signature)) {
        return false;
    }
    urdos_der_walk_begin(&walk, signed2.value, signed2.length);
    if (!urdos_der_walk_take(&walk, CTX(0u), &item) || !urdos_der_walk_take(&walk, TAG_OTPK, &otpk)) {
        return false;
    }
    has_cc = urdos_der_walk_take(&walk, TAG_OCTETS, &hash_cc);
    /*
     * CompactPrepareDownloadResponseOk (clause 5.14.2), the alternative [2]: CompactEuiccSigned2 { euiccOtpk, hashCc "if not
     * received from eIM" } and the signature unchanged; the transactionId the eIM restores from smdpSigned2.
     */
    whole = urdos_der_out_mark(out);
    urdos_der_out_raw(out, signature.whole, signature.whole_length);
    inner = urdos_der_out_mark(out);
    if (has_cc && !hash_cc_from_eim) {
        urdos_der_out_raw(out, hash_cc.whole, hash_cc.whole_length);
    }
    urdos_der_out_raw(out, otpk.whole, otpk.whole_length);
    urdos_der_out_head(out, TAG_SEQUENCE, inner);
    urdos_der_out_head(out, CTX_C(2u), whole);
    urdos_der_out_head(out, TAG_PREPARE, whole);
    return written(out);
}

bool urdos_esipa_compact_cancel(const uint8_t *response, size_t len, urdos_der_out *out)
{
    urdos_der_item ok;
    urdos_der_item signed_part;
    urdos_der_item signature;
    urdos_der_item reason;
    urdos_der_walk walk;
    size_t whole;
    size_t inner;

    /* CancelSessionResponse ::= [65] CHOICE { cancelSessionResponseOk [0] SEQUENCE { euiccCancelSessionSigned SEQUENCE {
     * transactionId [0], smdpOid [1], reason [2] } (AUTOMATIC TAGS), euiccCancelSessionSignature '5F37' }, ... }. */
    if (!alternative_of(response, len, TAG_CANCEL, &ok) || ok.tag != CTX_C(0u)) {
        return false;
    }
    urdos_der_walk_begin(&walk, ok.value, ok.length);
    if (!urdos_der_walk_take(&walk, TAG_SEQUENCE, &signed_part) || !urdos_der_walk_take(&walk, TAG_SIGNATURE, &signature) ||
        !member(signed_part.value, signed_part.length, CTX(2u), &reason)) {
        return false;
    }
    /*
     * CompactCancelSessionResponseOk (clause 5.14.8), the alternative [2]: CompactEuiccCancelSessionSigned { reason [0] }
     * (AUTOMATIC TAGS), kept: CancelSessionRequestEsipa carries no other reason for the eIM to restore it from.
     */
    whole = urdos_der_out_mark(out);
    urdos_der_out_raw(out, signature.whole, signature.whole_length);
    inner = urdos_der_out_mark(out);
    urdos_der_out_value(out, CTX(0u), reason.value, reason.length);
    urdos_der_out_head(out, TAG_SEQUENCE, inner);
    urdos_der_out_head(out, CTX_C(2u), whole);
    return written(out);
}

/* CompactProfileInstallationResult from a ProfileInstallationResult 'BF37' (clause 5.14.7). */
static bool compact_result(const uint8_t *data, size_t len, urdos_der_out *out)
{
    urdos_der_item pir;
    urdos_der_item result_data;
    urdos_der_item signature;
    urdos_der_item tid;
    urdos_der_item metadata;
    urdos_der_item seq;
    urdos_der_item iccid;
    urdos_der_item final_result;
    urdos_der_item outcome;
    urdos_der_item aid;
    urdos_der_item sima;
    urdos_der_walk walk;
    bool success;
    bool has_iccid;
    bool sima_default = false;
    size_t whole;
    size_t inner;
    size_t result;
    size_t choice;

    /* ProfileInstallationResult ::= [55] SEQUENCE { profileInstallationResultData [39] SEQUENCE { transactionId [0],
     * notificationMetadata [47], smdpOid, finalResult [2] CHOICE { successResult [0], errorResult [1] } }, euiccSignPIR }. */
    if (urdos_der_in_whole(data, len, TAG_PIR, &pir) != URDOS_DER_FITS) {
        return false;
    }
    urdos_der_walk_begin(&walk, pir.value, pir.length);
    if (!urdos_der_walk_take(&walk, TAG_PIR_DATA, &result_data) || !urdos_der_walk_take(&walk, TAG_SIGNATURE, &signature) ||
        !member(result_data.value, result_data.length, CTX(0u), &tid) ||
        !member(result_data.value, result_data.length, TAG_METADATA, &metadata) ||
        !member(result_data.value, result_data.length, CTX_C(2u), &final_result) ||
        urdos_der_in_single(final_result.value, final_result.length, &outcome) != URDOS_DER_FITS ||
        !member(metadata.value, metadata.length, CTX(0u), &seq) || seq.length == 0u) {
        return false;
    }
    has_iccid = member(metadata.value, metadata.length, APPLICATION_TAG(26u), &iccid);
    success = outcome.tag == CTX_C(0u);
    if (success) {
        /* compactAid: "Byte 14 and 15 of ISD-P AID", of an AID of 16 octets (SGP.02's ISD-P AIDs); another is sent whole. */
        if (!member(outcome.value, outcome.length, TAG_AID, &aid) || aid.length != 16u ||
            !member(outcome.value, outcome.length, TAG_OCTETS, &sima)) {
            return false;
        }
        sima_default = sima.length == sizeof(SIMA_SUCCESS) && memcmp(sima.value, SIMA_SUCCESS, sizeof(SIMA_SUCCESS)) == 0;
    } else if (outcome.tag != CTX_C(1u)) {
        return false;
    }
    /*
     * CompactProfileInstallationResult ::= SEQUENCE { compactProfileInstallationResultData [0] SEQUENCE { transactionId [0],
     * seqNumber INTEGER, iccidPresent BOOLEAN DEFAULT TRUE, compactFinalResult [2] CHOICE { compactSuccessResult [0]
     * { compactAid '4F', simaResponse OPTIONAL }, errorResult [1] } }, euiccSignPIR }, as the alternative [0] of
     * PendingNotification. The rest (notificationMetadata but its seqNumber, smdpOid, the AID's first 13 and last octets)
     * the eIM restores from what it holds ("StoreMetadataRequest ... serverSigned1, serverCertificate/smdpCertificate").
     */
    whole = urdos_der_out_mark(out);
    urdos_der_out_raw(out, signature.whole, signature.whole_length);
    inner = urdos_der_out_mark(out);
    result = inner;
    if (success) {
        choice = urdos_der_out_mark(out);
        if (!sima_default) {
            urdos_der_out_raw(out, sima.whole, sima.whole_length);
        }
        urdos_der_out_value(out, TAG_AID, &aid.value[13], 2u);
        urdos_der_out_head(out, CTX_C(0u), choice);
    } else {
        urdos_der_out_raw(out, outcome.whole, outcome.whole_length);
    }
    urdos_der_out_head(out, CTX_C(2u), result);
    if (!has_iccid) {
        urdos_der_out_boolean(out, TAG_BOOLEAN, false); /* DER leaves out a value that is the DEFAULT's (X.690 clause 11.5) */
    }
    urdos_der_out_value(out, TAG_INTEGER, seq.value, seq.length);
    urdos_der_out_raw(out, tid.whole, tid.whole_length);
    urdos_der_out_head(out, CTX_C(0u), inner);
    urdos_der_out_head(out, CTX_C(0u), whole);
    return written(out);
}

/* CompactOtherSignedNotification from an OtherSignedNotification (clause 5.14.7). */
static bool compact_other(const uint8_t *data, size_t len, const uint8_t *eid, urdos_der_out *out)
{
    urdos_der_item other;
    urdos_der_item tbs;
    urdos_der_item signature;
    urdos_der_walk walk;
    size_t whole;

    /* OtherSignedNotification ::= SEQUENCE { tbsOtherNotification [47], euiccNotificationSignature '5F37', euiccCertificate,
     * eumCertificate } (SGP.22 v2.7 clause 5.6.4). */
    if (urdos_der_in_whole(data, len, TAG_SEQUENCE, &other) != URDOS_DER_FITS) {
        return false;
    }
    urdos_der_walk_begin(&walk, other.value, other.length);
    if (!urdos_der_walk_take(&walk, TAG_METADATA, &tbs) || !urdos_der_walk_take(&walk, TAG_SIGNATURE, &signature)) {
        return false;
    }
    /*
     * CompactOtherSignedNotification ::= SEQUENCE { eidValue '5A' OPTIONAL, tbsOtherNotification, euiccNotificationSignature,
     * euiccCiPKIdentifierToBeUsed OPTIONAL }, the alternative [1]. The EID: "it is recommended that the IPA includes the
     * eidValue" where no underlying protocol names the eUICC (clause 5.14.7 NOTE; ESipa over HTTP or CoAP: none here). The
     * CI identifier left out: the eIM holds this eUICC's certificates (D17).
     */
    whole = urdos_der_out_mark(out);
    urdos_der_out_raw(out, signature.whole, signature.whole_length);
    urdos_der_out_raw(out, tbs.whole, tbs.whole_length);
    if (eid != NULL) {
        urdos_der_out_value(out, TAG_EID, eid, 16u);
    }
    urdos_der_out_head(out, CTX_C(1u), whole);
    return written(out);
}

bool urdos_esipa_compact_notification(const uint8_t *notification, size_t len, const uint8_t *eid, urdos_der_out *out)
{
    urdos_der_tag tag;

    if (urdos_der_in_head(notification, len, &tag, NULL) == 0u) {
        return false;
    }
    if (tag == TAG_PIR) {
        return compact_result(notification, len, out);
    }
    return tag == TAG_SEQUENCE && compact_other(notification, len, eid, out);
}

bool urdos_esipa_ci_restore(const uint8_t *info1, size_t len, const uint8_t *id, size_t id_len, const uint8_t **full, size_t *full_len)
{
    urdos_der_item whole;
    urdos_der_item list;
    urdos_der_item entry;
    size_t at = 0u;
    unsigned found = 0u;
    unsigned entries = 0u;

    /*
     * "Truncated form means only enough leading bytes of the CI Public Key Identifier are provided for IPA to be able to
     * uniquely locate and extract the chosen CI Public Key Identifier from the euiccCiPKIdListForSigning of eUICCInfo1"; "If
     * the euiccCiPKIdListForSigning only contains one CI Public Key Identifier, the ... truncated form indicates a zero
     * length CI Public Key Identifier" (clause 5.14.1). EUICCInfo1 ::= [32] SEQUENCE { svn [2], ...ForVerification [9],
     * euiccCiPKIdListForSigning [10] SEQUENCE OF SubjectKeyIdentifier, ... }. False: none, or more than one, begins so.
     */
    *full = NULL;
    *full_len = 0u;
    if (urdos_der_in_whole(info1, len, TAG_INFO1, &whole) != URDOS_DER_FITS || !member(whole.value, whole.length, CTX_C(10u), &list)) {
        return false;
    }
    while (urdos_der_in_next(list.value, list.length, &at, &entry) == URDOS_DER_IN_ITEM) {
        if (entry.tag != TAG_OCTETS) {
            return false;
        }
        entries++;
        if (id_len <= entry.length && (id_len == 0u || memcmp(entry.value, id, id_len) == 0)) {
            found++;
            *full = entry.value;
            *full_len = entry.length;
        }
    }
    if (id_len == 0u && entries != 1u) {
        found = 0u;
    }
    if (found != 1u) {
        /* Not located: nothing given back (the last match was left in *full, test_ci held it to NULL). */
        *full = NULL;
        *full_len = 0u;
    }
    return found == 1u;
}

bool urdos_esipa_compact_on(const urdos_card *card)
{
    /* ES9+ toward the SM-DP+ has no compact forms (C23's route is SGP.22's, clause 6.6). */
    return (URDOS_ESIPA_MINIMIZE || card->ipae.esipa.compact) && !card->ipae.esipa.direct.route;
}
