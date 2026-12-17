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
 * UrdOS: the IPAe's side of the indirect profile download (urdos/esipa.h): GSMA SGP.32 v1.3 clause 3.2.3.2 with the ESipa
 * functions of clauses 5.14.1, 5.14.2, 5.14.3, 5.14.7 and 5.14.8 in the ASN.1 of clauses 6.3.2.1 to 6.3.2.5, and the cancellation
 * of clause 3.2.3.3. The eUICC's side is the card's own RSP session (core/src/rsp_session.c) called in process: "Such call flows
 * with an IPAe would be identical except that all ES10 calls become internal to the eUICC" (clause 3).
 *
 * The steps, each one ES10 function and one exchange a slice:
 *   trigger          GetEUICCChallenge, GetEUICCInfo1           -> ESipa.InitiateAuthentication       (steps 5 to 8)
 *   its answer       AuthenticateServer                         -> ESipa.AuthenticateClient           (steps 11 to 13)
 *   its answer       PrepareDownload                            -> ESipa.GetBoundProfilePackage       (steps 15 to 17)
 *   its answer       LoadBoundProfilePackage, a segment a slice  (step 20)
 *   then             the Profile Installation Result by ESipa.HandleNotification, as every kept record (step 23)
 * and on a failure CancelSession and ESipa.CancelSession as clause 3.2.3.3 names them, then a ProfileDownloadTriggerResult by
 * ESipa.HandleNotification where no Profile Installation Result was made (clause 2.11.2.3).
 *
 * Every value is read with the one DER reader and written with the one writer (urdos/der_out.h). The package arrives as a
 * stream: the cutter below hands out each segment of SGP.22 v2.7 clause 2.5.5 whole, and the segment goes to the card in
 * STORE DATA blocks of 255 octets in one transaction of the card's own, as a device's would; nothing of the package is
 * kept beyond the segment at hand.
 */
#include <string.h>

#include "esipa_internal.h"
#include "urdos/crypto.h"
#include "urdos/eim.h"
#include "urdos/eim_codec.h"
#include "urdos/es10_rsp.h"
#include "urdos/esipa.h"
#include "urdos/ipae.h"
#include "urdos/platform.h"

/* The tags (ITU-T X.690 (02/2021) clause 8.1.2). */
#define APPLICATION 0x40u
#define APPLICATION_TAG(n) URDOS_DER_TAG(APPLICATION, (n))
#define CTX(n) URDOS_DER_TAG(URDOS_DER_CONTEXT, (n))
#define CTX_C(n) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (n))
#define TAG_EID APPLICATION_TAG(26u)        /* '5A' */
#define TAG_SIGNATURE APPLICATION_TAG(55u)  /* '5F37' */
#define TAG_INFO1 CTX_C(32u)                /* EUICCInfo1, 'BF20' */
#define TAG_PREPARE CTX_C(33u)              /* PrepareDownloadRequest / Response, 'BF21' */
#define TAG_INITIALISE CTX_C(35u)           /* 'BF23' */
#define TAG_METADATA CTX_C(37u)             /* StoreMetadataRequest, 'BF25' */
#define TAG_CHALLENGE CTX_C(46u)            /* GetEuiccChallengeRequest, 'BF2E' */
#define TAG_PACKAGE CTX_C(54u)              /* BoundProfilePackage, 'BF36' */
#define TAG_AUTHENTICATE_SERVER CTX_C(56u)  /* 'BF38' */
#define TAG_INITIATE CTX_C(57u)             /* 'BF39' */
#define TAG_GET_BPP CTX_C(58u)              /* 'BF3A' */
#define TAG_AUTHENTICATE_CLIENT CTX_C(59u)  /* 'BF3B' */
#define TAG_HANDLE CTX_C(61u)               /* 'BF3D' */
#define TAG_CANCEL CTX_C(65u)               /* 'BF41' */
#define TAG_PROVIDE CTX_C(80u)              /* 'BF50' */
#define TAG_TRIGGER CTX_C(84u)              /* 'BF54' */
#define TAG_INTEGER URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_INTEGER)
#define TAG_OCTETS URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_OCTET_STRING)
#define TAG_UTF8 URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 12u)
#define TAG_SEQUENCE URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE)
/* TransactionId ::= OCTET STRING (SIZE(1..16)), SGP.22 v2.7 Annex H as SGP.32 imports it. */
#define TRANSACTION_ID_MAX 16u
/* STORE DATA's P1 (SGP.22 v2.7 Table 48): '11' a block with more to come, '91' the last block. */
#define P1_MORE 0x11u
#define P1_LAST 0x91u
#define BLOCK 255u
/* A head at the most: a tag of three octets (X.690 (02/2021) clause 8.1.2.4) and a length of five (clause 8.1.3.5). */
#define HEAD_MAX 8u

static urdos_esipa *state_of(urdos_card *card)
{
    return &card->ipae.esipa;
}

static urdos_esipa_download *download_of(urdos_card *card)
{
    return &card->ipae.esipa.download;
}

/* ---- the trigger (clause 2.11.1.3) and the Activation Code (SGP.22 v2.7 clause 4.1) ---- */

/*
 * SGP.22 v2.7 clause 4.1, Table 8: AC_Format, "$", SM-DP+ Address, "$", AC_Token, then "$" SM-DP+ OID and "$" Confirmation
 * Code Required Flag, each optional; "the Device SHALL ignore a delimiter and any further parameters following those
 * defined in Table 8", and "SHALL treat an AC_Format other than "1" as invalid". The address is all the IPAe takes from
 * it: the matchingId is the eIM's to put in ctxParams1 (eimCtxParams1Generation), the OID is the eIM's to check
 * (clause 3.2.3.2 step 10), and a Confirmation Code is the eIM's to hash (clause 5.14.3: hashCc).
 */
static bool activation_code(const uint8_t *text, size_t len, urdos_esipa_octets *address)
{
    size_t at = 0u;
    size_t start;
    size_t characters = 0u;

    if (!urdos_utf8(text, len, &characters) || characters > 255u || len < 4u || text[0] != '1' || text[1] != '$') {
        return false;
    }
    at = 2u;
    start = at;
    while (at < len && text[at] != '$') {
        at++;
    }
    /* "SM-DP+ Address ... M", and the delimiter before AC_Token, which is M (it may be empty: clause 4.1.1). */
    if (at == start || at == len) {
        return false;
    }
    address->data = &text[start];
    address->len = at - start;
    return true;
}

uint8_t urdos_esipa_trigger_of(const urdos_esipa_octets *download, urdos_esipa_octets *address)
{
    urdos_der_item item;

    address->data = NULL;
    address->len = 0u;
    if (download == NULL || download->data == NULL) {
        /* "If ProfileDownloadTriggerRequest data object is empty ... the Procedure continues in step 5" (clause 3.2.3.2 step 3). */
        return URDOS_ESIPA_TRIGGER_EMPTY;
    }
    if (urdos_der_in_single(download->data, download->len, &item) != URDOS_DER_FITS) {
        return URDOS_ESIPA_TRIGGER_DAMAGED;
    }
    switch (item.tag) {
    case CTX(0u):
        /* activationCode [0] UTF8String (SIZE(0..255)). */
        return activation_code(item.value, item.length, address) ? URDOS_ESIPA_TRIGGER_ACTIVATION_CODE : URDOS_ESIPA_TRIGGER_DAMAGED;
    case CTX(1u):
        return urdos_der_in_null(item.value, item.length) ? URDOS_ESIPA_TRIGGER_CONTACT_DEFAULT_SMDP : URDOS_ESIPA_TRIGGER_DAMAGED;
    case CTX_C(2u):
        return URDOS_ESIPA_TRIGGER_CONTACT_SMDS;
    default:
        return URDOS_ESIPA_TRIGGER_DAMAGED;
    }
}

/* ---- the reactions (clause 3.2.3.3, Start Conditions) ---- */

uint8_t urdos_esipa_reaction_of(uint8_t answer, int64_t code)
{
    switch (answer) {
    case 2u:
        /* "pprNotAllowed ... the reason code for step (1) SHALL be pprNotAllowed"; "any other error ... undefinedReason". */
        return (code == URDOS_ESIPA_AUTHENTICATE_ERROR_PPR_NOT_ALLOWED) ? URDOS_ESIPA_CANCEL_PPR : URDOS_ESIPA_CANCEL_UNDEFINED;
    case 3u:
        /* "metadataMismatch error in the response to ESipa.GetBoundProfilePackage ... SHALL be metadataMismatch". */
        return (code == URDOS_ESIPA_BPP_ERROR_METADATA_MISMATCH) ? URDOS_ESIPA_CANCEL_METADATA : URDOS_ESIPA_CANCEL_UNDEFINED;
    default:
        /* InitiateAuthentication: no RSP session is authenticated, nothing can be cancelled (clause 3.2.3.3 starts after AuthenticateClient). */
        return URDOS_ESIPA_STOP;
    }
}

uint8_t urdos_esipa_cancel_reason(uint8_t reaction)
{
    switch (reaction) {
    case URDOS_ESIPA_CANCEL_UNDEFINED:
        return URDOS_ES10_CANCEL_UNDEFINED_REASON;
    case URDOS_ESIPA_CANCEL_PPR:
        return URDOS_ES10_CANCEL_PPR_NOT_ALLOWED;
    case URDOS_ESIPA_CANCEL_METADATA:
        return URDOS_ES10_CANCEL_METADATA_MISMATCH;
    case URDOS_ESIPA_CANCEL_LOAD:
        return URDOS_ES10_CANCEL_LOAD_BPP_EXECUTION_ERROR;
    default:
        return 0xFFu;
    }
}

/* ---- the cutter (SGP.22 v2.7 clause 2.5.5) ---- */

enum {
    CUT_RESPONSE = 0, /* 'BF3A' */
    CUT_CHOICE,       /* 'A0' getBoundProfilePackageOkEsipa, '81' getBoundProfilePackageErrorEsipa */
    CUT_ERROR,        /* the INTEGER's content */
    CUT_MEMBER,       /* a member of getBoundProfilePackageOkEsipa: transactionId [0], boundProfilePackage [54], later ones */
    CUT_FIRST,        /* the head of 'BF36' and its first TLV, initialiseSecureChannelRequest */
    CUT_PACKAGE,      /* the head of a sequence of the package */
    CUT_SEQUENCE,     /* a TLV of the open sequence */
    CUT_SKIP,         /* a member behind the package, passed over */
    CUT_END,
    CUT_BAD
};

void urdos_esipa_cut_begin(urdos_esipa_cut *cut)
{
    memset(cut, 0, sizeof(*cut));
    cut->where = CUT_RESPONSE;
}

/*
 * A head at `data`: its size, 0 when more octets are needed; *bad when what is there is no head the reader takes. The reader
 * says 0 for both: what is there is no head once HEAD_MAX octets are there, or once the first octet of its length is the
 * indefinite form '80', which DER does not have (X.690 (02/2021) clauses 8.1.3.6 and 10.1), or names more length octets than
 * the reader's 32 bits (urdos/der_out.h).
 */
static size_t head_of(const uint8_t *data, size_t held, urdos_der_tag *tag, uint32_t *length, bool *bad)
{
    size_t n = urdos_der_in_head(data, held, tag, length);
    size_t at = 1u;

    *bad = false;
    if (n != 0u || held == 0u) {
        return n;
    }
    if (held >= HEAD_MAX) {
        *bad = true;
        return 0u;
    }
    if ((data[0] & 0x1Fu) == 0x1Fu) {
        while (at < held && (data[at] & 0x80u) != 0u) {
            at++;
        }
        at++;
    }
    *bad = at < held && (data[at] == 0x80u || data[at] > 0x84u);
    return 0u;
}

/* A TLV the card takes: with its tag and length within URDOS_ES10_BPP_SEGMENT (SGP.22 v2.7 clause 2.5.3, 1,020 octets). */
static bool fits(size_t head, uint32_t length)
{
    return head <= URDOS_ES10_BPP_SEGMENT && length <= URDOS_ES10_BPP_SEGMENT - head;
}

static urdos_esipa_cut_result cut_bad(urdos_esipa_cut *cut)
{
    cut->where = CUT_BAD;
    return URDOS_ESIPA_CUT_BAD;
}

urdos_esipa_cut_result urdos_esipa_cut_next(urdos_esipa_cut *cut, const uint8_t *data, size_t held, size_t *take, int64_t *error,
                                            urdos_esipa_octets *transaction_id)
{
    urdos_der_tag tag = 0u;
    uint32_t length = 0u;
    bool bad = false;
    size_t n;

    *take = 0u;
    if (data == NULL && held > 0u) {
        return cut_bad(cut);
    }
    for (;;) {
        switch (cut->where) {
        case CUT_RESPONSE:
            n = head_of(data, held, &tag, &length, &bad);
            if (n == 0u) {
                return bad ? cut_bad(cut) : URDOS_ESIPA_CUT_NEED;
            }
            /* C23: RemoteProfileProvisioningResponse "[2] CHOICE -- Tag 'A2'" around one response. */
            if (cut->wrapped) {
                if (tag != CTX_C(2u)) {
                    return cut_bad(cut);
                }
                cut->wrapped = false;
                cut->in_wrapper = true;
                cut->wrapper_left = length;
                *take = n;
                return URDOS_ESIPA_CUT_HEAD;
            }
            if (cut->in_wrapper && (n > cut->wrapper_left || length != cut->wrapper_left - n)) {
                return cut_bad(cut);
            }
            if (tag != TAG_GET_BPP) {
                return cut_bad(cut);
            }
            cut->response_left = length;
            cut->where = CUT_CHOICE;
            *take = n;
            return URDOS_ESIPA_CUT_HEAD;
        case CUT_CHOICE:
            n = head_of(data, held, &tag, &length, &bad);
            if (n == 0u) {
                return bad ? cut_bad(cut) : URDOS_ESIPA_CUT_NEED;
            }
            /* GetBoundProfilePackageResponseEsipa ::= [58] CHOICE: the tag around exactly one alternative (X.680 clause 31.2.7 c). */
            if (n > cut->response_left || length != cut->response_left - n) {
                return cut_bad(cut);
            }
            if (tag == CTX(1u)) {
                if (length == 0u || length > 8u) {
                    return cut_bad(cut);
                }
                cut->error_len = (uint8_t)length;
                cut->where = CUT_ERROR;
            } else if (tag == CTX_C(0u)) {
                cut->ok_left = length;
                cut->where = CUT_MEMBER;
            } else {
                return cut_bad(cut);
            }
            *take = n;
            return URDOS_ESIPA_CUT_HEAD;
        case CUT_ERROR:
            if (held < cut->error_len) {
                return URDOS_ESIPA_CUT_NEED;
            }
            if (urdos_der_in_integer(data, cut->error_len, error) != URDOS_DER_INTEGER_VALUE) {
                return cut_bad(cut);
            }
            *take = cut->error_len;
            cut->where = CUT_END;
            return URDOS_ESIPA_CUT_ERROR;
        case CUT_MEMBER:
            if (cut->ok_left == 0u) {
                if (!cut->package_seen) {
                    return cut_bad(cut);
                }
                cut->where = CUT_END;
                continue;
            }
            n = head_of(data, held, &tag, &length, &bad);
            if (n == 0u) {
                return bad ? cut_bad(cut) : URDOS_ESIPA_CUT_NEED;
            }
            if (n > cut->ok_left || length > cut->ok_left - n) {
                return cut_bad(cut);
            }
            if (!cut->package_seen && tag == CTX(0u)) {
                /* transactionId [0] OPTIONAL, ahead of the package (clause 6.3.2.3), once. */
                if (length < 1u || length > TRANSACTION_ID_MAX || cut->tid_seen) {
                    return cut_bad(cut);
                }
                if (held < n + length) {
                    return URDOS_ESIPA_CUT_NEED;
                }
                transaction_id->data = &data[n];
                transaction_id->len = length;
                cut->tid_seen = true;
                cut->ok_left -= (uint32_t)n + length;
                *take = n + length;
                return URDOS_ESIPA_CUT_HEAD;
            }
            if (!cut->package_seen && tag == TAG_PACKAGE) {
                /* The head of 'BF36' stays at hand: it is the first segment's. */
                cut->package_seen = true;
                cut->package_left = length;
                cut->ok_left -= (uint32_t)n + length;
                cut->where = CUT_FIRST;
                continue;
            }
            if (!cut->package_seen) {
                return cut_bad(cut);
            }
            /* "EXTENSIBILITY IMPLIED" (clause 6.3): a member of a later version, behind the last, is passed over. */
            cut->skip_left = (uint32_t)n + length;
            cut->ok_left -= cut->skip_left;
            cut->where = CUT_SKIP;
            continue;
        case CUT_SKIP: {
            size_t k = (held < cut->skip_left) ? held : cut->skip_left;

            cut->skip_left -= (uint32_t)k;
            if (cut->skip_left == 0u) {
                cut->where = CUT_MEMBER;
            }
            *take = k;
            return (k == 0u) ? URDOS_ESIPA_CUT_NEED : URDOS_ESIPA_CUT_HEAD;
        }
        case CUT_FIRST: {
            size_t m;
            urdos_der_tag first_tag = 0u;
            uint32_t first_length = 0u;

            /* "Tag and length fields of the BoundProfilePackage TLV plus the initialiseSecureChannelRequest TLV". */
            n = head_of(data, held, &tag, &length, &bad);
            if (n == 0u) {
                return bad ? cut_bad(cut) : URDOS_ESIPA_CUT_NEED;
            }
            m = head_of(&data[n], held - n, &first_tag, &first_length, &bad);
            if (m == 0u) {
                return bad ? cut_bad(cut) : URDOS_ESIPA_CUT_NEED;
            }
            if (m > cut->package_left || first_length > cut->package_left - m || !fits(m, first_length) || n > HEAD_MAX) {
                return cut_bad(cut);
            }
            if (held < n + m + first_length) {
                return URDOS_ESIPA_CUT_NEED;
            }
            cut->package_left -= (uint32_t)m + first_length;
            cut->where = CUT_PACKAGE;
            cut->segments++;
            *take = n + m + first_length;
            return URDOS_ESIPA_CUT_SEGMENT;
        }
        case CUT_PACKAGE:
            if (cut->package_left == 0u) {
                cut->where = CUT_MEMBER;
                continue;
            }
            n = head_of(data, held, &tag, &length, &bad);
            if (n == 0u) {
                return bad ? cut_bad(cut) : URDOS_ESIPA_CUT_NEED;
            }
            if (n > cut->package_left || length > cut->package_left - n) {
                return cut_bad(cut);
            }
            if (tag == CTX_C(1u) || tag == CTX_C(3u)) {
                /* "Tag and length fields of the sequenceOf88 TLV", "... of the sequenceOf86 TLV": a segment by themselves. */
                if (held < n) {
                    return URDOS_ESIPA_CUT_NEED;
                }
                cut->package_left -= (uint32_t)n;
                cut->sequence = (uint8_t)(0xA0u | URDOS_DER_NUMBER(tag));
                cut->sequence_left = length;
                cut->first = false;
                cut->where = CUT_SEQUENCE;
                cut->segments++;
                *take = n;
                return URDOS_ESIPA_CUT_SEGMENT;
            }
            if (tag == CTX_C(0u) || tag == CTX_C(2u)) {
                size_t m;
                urdos_der_tag first_tag = 0u;
                uint32_t first_length = 0u;

                /* "Tag and length fields of the first sequenceOf87 TLV plus the first '87' TLV" (and of the second). */
                m = head_of(&data[n], held - n, &first_tag, &first_length, &bad);
                if (m == 0u) {
                    return bad ? cut_bad(cut) : URDOS_ESIPA_CUT_NEED;
                }
                if (m > length || first_length > length - m || !fits(m, first_length)) {
                    return cut_bad(cut);
                }
                if (held < n + m + first_length) {
                    return URDOS_ESIPA_CUT_NEED;
                }
                cut->package_left -= (uint32_t)n + (uint32_t)m + first_length;
                cut->sequence = (uint8_t)(0xA0u | URDOS_DER_NUMBER(tag));
                cut->sequence_left = length - (uint32_t)m - first_length;
                cut->where = CUT_SEQUENCE;
                cut->segments++;
                *take = n + m + first_length;
                return URDOS_ESIPA_CUT_SEGMENT;
            }
            /* A member of the package that is none of its sequences cannot be cut as clause 2.5.5 has it. */
            return cut_bad(cut);
        case CUT_SEQUENCE:
            if (cut->sequence_left == 0u) {
                cut->sequence = 0u;
                cut->where = CUT_PACKAGE;
                continue;
            }
            /* "Each of the '88' TLVs", "Each of the '86' TLVs", a further '87' by itself. */
            n = head_of(data, held, &tag, &length, &bad);
            if (n == 0u) {
                return bad ? cut_bad(cut) : URDOS_ESIPA_CUT_NEED;
            }
            if (n > cut->sequence_left || length > cut->sequence_left - n || !fits(n, length)) {
                return cut_bad(cut);
            }
            if (held < n + length) {
                return URDOS_ESIPA_CUT_NEED;
            }
            cut->sequence_left -= (uint32_t)n + length;
            cut->package_left -= (uint32_t)n + length;
            cut->segments++;
            *take = n + length;
            return URDOS_ESIPA_CUT_SEGMENT;
        case CUT_END:
            /* Octets behind the response's end are none of it. */
            return (held == 0u) ? URDOS_ESIPA_CUT_DONE : cut_bad(cut);
        default:
            return URDOS_ESIPA_CUT_BAD;
        }
    }
}

/* ---- the eUICC's session in process ---- */

bool urdos_esipa_download_ours(const urdos_card *card)
{
    const urdos_esipa_download *dl = &card->ipae.esipa.download;
    const urdos_rsp_session *session = &card->isdr.session;

    /* The challenge the eUICC drew for the download: a device's GetEUICCChallenge in between ends that session for another. */
    return dl->state == URDOS_ESIPA_DL_LIVE && session->state != (uint8_t)URDOS_RSP_IDLE &&
           memcmp(session->challenge, dl->challenge, sizeof(dl->challenge)) == 0;
}

/* The download's RSP session ended, the ISD-P being made given up with it (urdos_rsp_end drops it inside a transaction). */
static void end_ours(urdos_card *card)
{
    bool seeded;

    if (!urdos_esipa_download_ours(card)) {
        return;
    }
    if (urdos_card_own_begin(card, &seeded)) {
        urdos_rsp_end(card);
        (void)urdos_card_own_commit(card, seeded, true);
    } else {
        urdos_rsp_end(card);
    }
}

void urdos_esipa_download_ended(urdos_card *card)
{
    end_ours(card);
}

/* A request composed into card->isdr.request from its end, moved to the start: its length, 0 when it did not fit. */
/* Defined with the end of the download, below. */
static bool names_default(urdos_card *card, const urdos_esipa_octets *address);

static size_t request_made(urdos_card *card, const urdos_der_out *w)
{
    const uint8_t *data;
    size_t len = 0u;

    data = urdos_der_out_data(w, &len);
    if (data == NULL || len == 0u) {
        return 0u;
    }
    memmove(card->isdr.request, data, len);
    return len;
}

/* The response of an in-process function: the one value in out, under `tag`, and its alternative (a CHOICE under the tag). */
static bool response_of(const urdos_der_out *out, urdos_der_tag tag, urdos_der_item *whole, urdos_der_item *alternative)
{
    const uint8_t *data;
    size_t len = 0u;

    data = urdos_der_out_data(out, &len);
    return data != NULL && urdos_der_in_whole(data, len, tag, whole) == URDOS_DER_FITS &&
           urdos_der_in_single(whole->value, whole->length, alternative) == URDOS_DER_FITS;
}

/* The error response a ProfileDownloadTriggerResult carries (errorResponse), when none is kept yet and it fits. */
static void keep_error(urdos_card *card, const uint8_t *data, size_t len)
{
    urdos_esipa_download *dl = download_of(card);

    if (dl->error_len == 0u && data != NULL && len > 0u && len <= sizeof(dl->error)) {
        memcpy(dl->error, data, len);
        dl->error_len = (uint8_t)len;
    }
}

/* ---- the requests ---- */

/*
 * ESipa.HandleNotification with a ProfileDownloadTriggerResult (clause 2.11.2.3, through provideEimPackageResult of
 * HandleNotificationEsipa, clause 6.3.2.4): profileDownloadError undefinedError, the errorResponse kept, the trigger's
 * eimTransactionId ("the IPA SHALL return the same transaction identifier").
 */
static urdos_ipae_answer report(urdos_card *card, bool worked)
{
    urdos_esipa *s = state_of(card);
    urdos_esipa_download *dl = download_of(card);
    urdos_der_out w;
    uint8_t eid[16];
    size_t whole;
    size_t provide;
    size_t trigger;
    size_t error;

    end_ours(card);
    dl->state = URDOS_ESIPA_DL_FAILED;
    dl->installing = false;
    dl->backlog = false;
    /*
     * C23: on the SM-DP+'s route the ProfileDownloadTriggerResult is the eIM's (step 13, "whenever an error
     * is reported between steps 5 and 12"): the errorResponse is kept for it, and the SM-DP+'s session ends.
     */
    if (s->direct.route) {
        memcpy(s->direct.error, dl->error, dl->error_len);
        s->direct.error_len = dl->error_len;
        s->direct.done = true;
        return URDOS_IPAE_ANSWER_END;
    }
    if (!urdos_esipa_card_eid(card, eid)) {
        return URDOS_IPAE_ANSWER_FAILED;
    }
    urdos_esipa_body_begin(s, &w);
    whole = urdos_der_out_mark(&w);
    provide = whole;
    trigger = whole;
    error = whole;
    /* profileDownloadError SEQUENCE { profileDownloadErrorReason [0] INTEGER, errorResponse OCTET STRING OPTIONAL }. */
    if (dl->error_len > 0u) {
        urdos_der_out_value(&w, TAG_OCTETS, dl->error, dl->error_len);
    }
    urdos_der_out_unsigned(&w, CTX(0u), URDOS_ESIPA_DOWNLOAD_ERROR_UNDEFINED_ERROR);
    urdos_der_out_head(&w, TAG_SEQUENCE, error);
    if (dl->eim_tid_len > 0u) {
        urdos_der_out_value(&w, CTX(2u), dl->eim_tid, dl->eim_tid_len);
    }
    urdos_der_out_head(&w, TAG_TRIGGER, trigger);
    urdos_der_out_value(&w, TAG_EID, eid, sizeof(eid));
    urdos_der_out_head(&w, TAG_PROVIDE, provide);
    urdos_der_out_head(&w, TAG_HANDLE, whole);
    if (!urdos_esipa_compose(card, &w, URDOS_ESIPA_REPORT)) {
        return URDOS_IPAE_ANSWER_FAILED;
    }
    return worked ? URDOS_IPAE_ANSWER_NEXT_YIELD : URDOS_IPAE_ANSWER_NEXT;
}

/* The composed ESipa.CancelSession kept until its answer (urdos_esipa_cancel); the SM-DP+'s on the direct route is not. */
static void keep_cancel(urdos_card *card, const urdos_der_out *body)
{
    urdos_esipa *s = state_of(card);
    const urdos_esipa_download *dl = download_of(card);
    urdos_esipa_cancel *kept = &s->cancel;
    const uint8_t *data;
    size_t len = 0u;

    data = urdos_der_out_data(body, &len);
    if (s->direct.route || data == NULL || len > sizeof(kept->request)) {
        return;
    }
    memcpy(kept->request, data, len);
    kept->len = (uint8_t)len;
    kept->tries = 0u;
    kept->eim_index = s->eim_index;
    memcpy(kept->eim_tid, dl->eim_tid, sizeof(kept->eim_tid));
    kept->eim_tid_len = dl->eim_tid_len;
    memcpy(kept->error, dl->error, sizeof(kept->error));
    kept->error_len = dl->error_len;
}

/*
 * A failure after the RSP session was authenticated (clause 3.2.3.3): ES10b.CancelSession with the reason, then, but for
 * undefinedReason ("the IPAd SHALL ignore the response from the eUICC and stop the procedure", step 3), ESipa.CancelSession
 * with the eUICC's response; the result follows its answer. A STOP, or a session that is no longer the download's, goes
 * to the result at once.
 */
static urdos_ipae_answer fail(urdos_card *card, uint8_t reaction, bool worked)
{
    urdos_esipa *s = state_of(card);
    urdos_esipa_download *dl = download_of(card);
    urdos_der_out request;
    urdos_der_out out;
    urdos_der_out w;
    urdos_der_item whole;
    urdos_der_item alternative;
    urdos_sw sw = URDOS_SW_TECHNICAL_PROBLEM;
    uint8_t reason = urdos_esipa_cancel_reason(reaction);
    size_t mark;
    size_t len;
    size_t inner;

    dl->installing = false;
    dl->backlog = false;
    dl->reaction = reaction;
    if (reason == 0xFFu || !urdos_esipa_download_ours(card) || dl->tid_len == 0u) {
        return report(card, worked);
    }
    /* CancelSessionRequest ::= [65] SEQUENCE { transactionId [0] TransactionId, reason [1] CancelSessionReason } (SGP.22 v2.7 clause 5.7.14). */
    urdos_der_out_begin(&request, card->isdr.request, sizeof(card->isdr.request));
    mark = urdos_der_out_mark(&request);
    urdos_der_out_unsigned(&request, CTX(1u), reason);
    urdos_der_out_value(&request, CTX(0u), dl->tid, dl->tid_len);
    urdos_der_out_head(&request, TAG_CANCEL, mark);
    len = request_made(card, &request);
    /* The IPA's own cancellation: its CancelSessionRequest is what the result carries when nothing else stopped the download. */
    keep_error(card, card->isdr.request, len);
    if (len == 0u || !urdos_esipa_in_process(card, urdos_rsp_cancel_session, 0x41u, len, &out, &sw) || sw != URDOS_SW_OK) {
        return report(card, true);
    }
    if (reaction == URDOS_ESIPA_CANCEL_UNDEFINED || !response_of(&out, TAG_CANCEL, &whole, &alternative) || alternative.tag != CTX_C(0u)) {
        return report(card, true);
    }
    /*
     * CancelSessionRequestEsipa ::= [65] SEQUENCE { transactionId TransactionId, cancelSessionResponse CancelSessionResponse }:
     * the module's AUTOMATIC TAGS give the two [0] and [1], the second in place of the [65] of CancelSessionResponse (implicit:
     * it is a tagged type, ITU-T X.680 (02/2021) clause 25.3), so the eUICC's answer goes in with the tag [1] around its
     * alternative.
     */
    urdos_esipa_body_begin(s, &w);
    mark = urdos_der_out_mark(&w);
    inner = mark;
    /* compactCancelSessionResponseOk (clause 5.14.8, A74). */
    if (!urdos_esipa_compact_on(card) || !urdos_esipa_compact_cancel(whole.whole, whole.whole_length, &w)) {
        urdos_der_out_raw(&w, whole.value, whole.length);
    }
    urdos_der_out_head(&w, CTX_C(1u), inner);
    urdos_der_out_value(&w, CTX(0u), dl->tid, dl->tid_len);
    urdos_der_out_head(&w, TAG_CANCEL, mark);
    keep_cancel(card, &w);
    return urdos_esipa_compose(card, &w, URDOS_ESIPA_CANCEL) ? URDOS_IPAE_ANSWER_NEXT_YIELD : URDOS_IPAE_ANSWER_FAILED;
}

/* A failure before the eUICC's session was authenticated, or one of the eUICC's own: its session ended, then the result. */
static urdos_ipae_answer stop(urdos_card *card, bool worked)
{
    return fail(card, URDOS_ESIPA_STOP, worked);
}

/* ---- C23's direct download (SGP.32 v1.3 clause 3.2.3.1) ---- */

bool urdos_esipa_direct_on(const urdos_card *card)
{
    return !card->ipae.esipa.direct_off && (URDOS_ESIPA_DIRECT || card->ipae.esipa.direct_on);
}

/*
 * The trigger, in the eIM's session (steps 3 and 4): what the SM-DP+'s session needs is kept (urdos_esipa_direct),
 * the eIM's session goes on as it would, and its end starts the SM-DP+'s. Option (a): "the IPA parses the Activation
 * Code and finds the SM-DP+ Address, Activation Code Token, and optional SM-DP+ OID. If the format of the Activation
 * Code is invalid the IPA SHALL return invalidPackageFormat error" (step 4). Option (c): the default SM-DP+ Address
 * (ES10a.GetEuiccConfiguredAddresses' item), "the MatchingID SHALL be missing" (step 5). A Confirmation Code
 * required ("1" in the Activation Code) is data the IPAe cannot have, an IoT Device with no user to enter it: "data
 * needed by IPA to perform the profile download is missing" (step 3), invalidPackageFormat. An AC_Token beyond
 * URDOS_ESIPA_MATCHING_MAX, which the IPAe cannot keep, and a second trigger while one is under way: undefinedError.
 */
static urdos_ipae_answer direct_trigger(urdos_card *card, const urdos_esipa_package_answer *got, uint8_t kind,
                                        const urdos_esipa_octets *transaction_id)
{
    urdos_esipa *s = state_of(card);
    urdos_esipa_direct *d = &s->direct;
    urdos_esipa_octets address;
    urdos_esipa_ac ac;
    urdos_der_item item;
    size_t oid_len = 0u;
    size_t found = 0u;

    /* Other Notifications owed to their SM-DP+ (HOP_NOTIFY) give way; the next eIM session owes them again. */
    if (d->hop != URDOS_ESIPA_HOP_NONE && d->hop != URDOS_ESIPA_HOP_NOTIFY) {
        return urdos_esipa_provide_error(card, transaction_id, URDOS_ESIPA_RESULT_ERROR_UNDEFINED_ERROR);
    }
    memset(d, 0, sizeof(*d));
    if (kind == URDOS_ESIPA_TRIGGER_ACTIVATION_CODE) {
        if (urdos_der_in_single(got->download.data, got->download.len, &item) != URDOS_DER_FITS ||
            !urdos_esipa_ac_read(item.value, item.length, &ac) || ac.cc_required || ac.address.len > sizeof(d->address) ||
            (ac.oid.data != NULL && !urdos_esipa_oid_encode(ac.oid.data, ac.oid.len, d->oid, sizeof(d->oid), &oid_len))) {
            memset(d, 0, sizeof(*d));
            return urdos_esipa_provide_error(card, transaction_id, URDOS_ESIPA_RESULT_ERROR_INVALID_PACKAGE_FORMAT);
        }
        if (ac.token.len > sizeof(d->matching)) {
            memset(d, 0, sizeof(*d));
            return urdos_esipa_provide_error(card, transaction_id, URDOS_ESIPA_RESULT_ERROR_UNDEFINED_ERROR);
        }
        memcpy(d->address, ac.address.data, ac.address.len);
        d->address_len = (uint8_t)ac.address.len;
        if (ac.token.len > 0u) {
            memcpy(d->matching, ac.token.data, ac.token.len);
        }
        d->matching_len = (uint8_t)ac.token.len;
        d->has_matching = true;
        d->has_oid = ac.oid.data != NULL;
        d->oid_len = (uint8_t)oid_len;
        address.data = d->address;
        address.len = d->address_len;
        d->from_default = names_default(card, &address);
    } else if (kind == URDOS_ESIPA_TRIGGER_CONTACT_SMDS) {
        /*
         * A106: "contactSmds [2] SEQUENCE { smdsAddress UTF8String OPTIONAL }" (SGP.32 v1.3 clause 2.11.1.3, page 38; the
         * module's AUTOMATIC TAGS: [0]); without one the Root SM-DS of the eUICC's configured addresses (SGP.22 v2.7
         * clause 5.7.3, platform item ROOT_DS_ADDRESS). Case (a) of SGP.22 v2.7 clause 3.6.2: "the MatchingID SHALL be
         * missing".
         */
        urdos_der_item member;

        if (urdos_der_in_single(got->download.data, got->download.len, &item) != URDOS_DER_FITS) {
            memset(d, 0, sizeof(*d));
            return urdos_esipa_provide_error(card, transaction_id, URDOS_ESIPA_RESULT_ERROR_INVALID_PACKAGE_FORMAT);
        }
        if (item.length > 0u) {
            if (urdos_der_in_whole(item.value, item.length, CTX(0u), &member) != URDOS_DER_FITS || member.length == 0u ||
                member.length > sizeof(d->address) || !urdos_utf8(member.value, member.length, &found)) {
                memset(d, 0, sizeof(*d));
                return urdos_esipa_provide_error(card, transaction_id, URDOS_ESIPA_RESULT_ERROR_INVALID_PACKAGE_FORMAT);
            }
            memcpy(d->address, member.value, member.length);
            d->address_len = (uint8_t)member.length;
        } else if (card->platform == NULL ||
                   !urdos_platform_get(card->platform, URDOS_PLATFORM_ROOT_DS_ADDRESS, d->address, sizeof(d->address), &found) || found == 0u) {
            memset(d, 0, sizeof(*d));
            return urdos_esipa_provide_error(card, transaction_id, URDOS_ESIPA_RESULT_ERROR_INVALID_PACKAGE_FORMAT);
        } else {
            d->address_len = (uint8_t)found;
        }
        if (transaction_id->data != NULL) {
            memcpy(d->eim_tid, transaction_id->data, transaction_id->len);
            d->eim_tid_len = (uint8_t)transaction_id->len;
        }
        d->eim_index = s->eim_index;
        d->hop = URDOS_ESIPA_HOP_SMDS;
        return urdos_esipa_then(card);
    } else {
        if (card->platform == NULL || !urdos_platform_get(card->platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, d->address, sizeof(d->address), &found) ||
            found == 0u) {
            memset(d, 0, sizeof(*d));
            return urdos_esipa_provide_error(card, transaction_id, URDOS_ESIPA_RESULT_ERROR_INVALID_PACKAGE_FORMAT);
        }
        d->address_len = (uint8_t)found;
        d->from_default = true;
    }
    if (transaction_id->data != NULL) {
        memcpy(d->eim_tid, transaction_id->data, transaction_id->len);
        d->eim_tid_len = (uint8_t)transaction_id->len;
    }
    d->eim_index = s->eim_index;
    d->hop = URDOS_ESIPA_HOP_SMDP;
    return urdos_esipa_then(card);
}

/*
 * The SM-DP+'s session begins (step 5, SGP.22 v2.7 clause 3.1.2 steps 1 to 6): ES10b.GetEUICCChallenge and
 * GetEUICCInfo1 in process, then ES9+.InitiateAuthentication, "InitiateAuthenticationRequest ::= [57] SEQUENCE {
 * euiccChallenge [1] Octet16, smdpAddress [3] UTF8String, euiccInfo1 EUICCInfo1 }" (clause 6.6.2.1, page 252: every
 * member present, no eimTransactionId). The MatchingID the IPA's own ctxParams1 carries is the AC_Token (or none).
 * False: nothing composed (the failure is the result's).
 */
bool urdos_esipa_direct_initiate(urdos_card *card)
{
    static const uint8_t challenge_request[] = { 0xBFu, 0x2Eu, 0x00u };
    static const uint8_t info1_request[] = { 0xBFu, 0x20u, 0x00u };
    urdos_esipa *s = state_of(card);
    urdos_esipa_direct *d = &s->direct;
    urdos_esipa_download *dl = download_of(card);
    urdos_isdr_es10 *info1 = urdos_isdr_function(0x20u);
    urdos_der_out out;
    urdos_der_out w;
    urdos_sw sw = URDOS_SW_TECHNICAL_PROBLEM;
    const uint8_t *data;
    size_t len = 0u;
    size_t mark;

    memset(dl, 0, sizeof(*dl));
    dl->from_default = d->from_default;
    if (d->has_matching) {
        memcpy(dl->matching, d->matching, d->matching_len);
        dl->matching_len = d->matching_len;
        dl->has_matching = true;
    }
    memcpy(card->isdr.request, challenge_request, sizeof(challenge_request));
    if (!urdos_esipa_in_process(card, urdos_rsp_get_challenge, 0x2Eu, sizeof(challenge_request), &out, &sw) || sw != URDOS_SW_OK ||
        card->isdr.session.state != (uint8_t)URDOS_RSP_CHALLENGED) {
        d->done = true;
        return false;
    }
    memcpy(dl->challenge, card->isdr.session.challenge, sizeof(dl->challenge));
    dl->state = URDOS_ESIPA_DL_LIVE;
    dl->sent_address = urdos_sha256(d->address, d->address_len, dl->address_digest);
    urdos_esipa_body_begin(s, &w);
    mark = urdos_der_out_mark(&w);
    memcpy(card->isdr.request, info1_request, sizeof(info1_request));
    if (info1 == NULL || !urdos_esipa_in_process(card, info1, 0x20u, sizeof(info1_request), &out, &sw) || sw != URDOS_SW_OK ||
        (data = urdos_der_out_data(&out, &len)) == NULL || len == 0u) {
        end_ours(card);
        d->done = true;
        return false;
    }
    urdos_der_out_raw(&w, data, len);
    urdos_der_out_value(&w, CTX(3u), d->address, d->address_len);
    urdos_der_out_value(&w, CTX(1u), dl->challenge, sizeof(dl->challenge));
    urdos_der_out_head(&w, TAG_INITIATE, mark);
    if (!urdos_esipa_compose(card, &w, URDOS_ESIPA_INITIATE)) {
        end_ours(card);
        d->done = true;
        return false;
    }
    return true;
}

urdos_ipae_answer urdos_esipa_download_start(urdos_card *card, const urdos_esipa_package_answer *got)
{
    static const uint8_t challenge_request[] = { 0xBFu, 0x2Eu, 0x00u };
    static const uint8_t info1_request[] = { 0xBFu, 0x20u, 0x00u };
    urdos_esipa *s = state_of(card);
    urdos_esipa_download *dl = download_of(card);
    urdos_esipa_octets address;
    urdos_esipa_octets transaction_id = got->transaction_id;
    urdos_isdr_es10 *info1 = urdos_isdr_function(0x20u);
    urdos_der_out out;
    urdos_der_out w;
    urdos_sw sw = URDOS_SW_TECHNICAL_PROBLEM;
    const uint8_t *data;
    size_t len = 0u;
    size_t mark;
    uint8_t kind = urdos_esipa_trigger_of(&got->download, &address);

    s->packages++;
    memset(dl, 0, sizeof(*dl));
    /* contactSmds: Event Retrieval by the IPA (A106) on C23's direct route only; by the eIM (clause 3.9.2.2) it is the eIM's. */
    if (kind == URDOS_ESIPA_TRIGGER_CONTACT_SMDS && !urdos_esipa_direct_on(card)) {
        return urdos_esipa_provide_error(card, &transaction_id, URDOS_ESIPA_RESULT_ERROR_UNKNOWN_PACKAGE);
    }
    /* "If the format of the trigger ... is invalid, or data needed by IPA ... is missing the IPA SHALL return invalidPackageFormat" (step 3). */
    if (kind == URDOS_ESIPA_TRIGGER_DAMAGED || got->item.len > URDOS_ESIPA_HEAD_MAX) {
        return urdos_esipa_provide_error(card, &transaction_id, URDOS_ESIPA_RESULT_ERROR_INVALID_PACKAGE_FORMAT);
    }
    /*
     * A start condition of clause 3.2.3.2: "The eIM indicated the support of indirectProfileDownload" (its eIM
     * Configuration Data, clause 2.11.1.1.1: "if present it indicates the eIM support of Indirect Profile
     * download"). Without it the trigger is C23's direct download (clause 3.2.3.1) when the build has it
     * (URDOS_ESIPA_DIRECT); else this IPAe has no procedure for it: "The eIM Package is not supported by the IPA".
     */
    {
        urdos_eim_stored stored;

        if (!urdos_esipa_session_entry(card, &stored)) {
            return urdos_esipa_provide_error(card, &transaction_id, URDOS_ESIPA_RESULT_ERROR_UNKNOWN_PACKAGE);
        }
        if (!stored.config.indirect_download) {
            /* C23's direct download, when built in (clause 3.2.3.1); else "The eIM Package is not supported by the IPA". */
            if (!urdos_esipa_direct_on(card)) {
                return urdos_esipa_provide_error(card, &transaction_id, URDOS_ESIPA_RESULT_ERROR_UNKNOWN_PACKAGE);
            }
            return direct_trigger(card, got, kind, &transaction_id);
        }
        if (kind == URDOS_ESIPA_TRIGGER_CONTACT_SMDS) {
            return urdos_esipa_provide_error(card, &transaction_id, URDOS_ESIPA_RESULT_ERROR_UNKNOWN_PACKAGE);
        }
    }
    if (kind == URDOS_ESIPA_TRIGGER_CONTACT_DEFAULT_SMDP) {
        /* Option (c): "The triggered entity (IPA/eIM) knows the default SM-DP+ Address" (clause 3.2.3.2, Start Conditions). */
        size_t found = 0u;

        if (card->platform == NULL || !urdos_platform_get(card->platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, card->isdr.work, 255u, &found) ||
            found == 0u) {
            return urdos_esipa_provide_error(card, &transaction_id, URDOS_ESIPA_RESULT_ERROR_INVALID_PACKAGE_FORMAT);
        }
        address.data = card->isdr.work;
        address.len = found;
        dl->from_default = true;
    } else if (kind == URDOS_ESIPA_TRIGGER_ACTIVATION_CODE && address.data != NULL) {
        dl->from_default = names_default(card, &address);
    }
    if (transaction_id.data != NULL) {
        memcpy(dl->eim_tid, transaction_id.data, transaction_id.len);
        dl->eim_tid_len = (uint8_t)transaction_id.len;
    }
    /*
     * "If an Activation Code is used (option (a)), the MatchingID value SHALL be set to Activation Code Token"
     * (clause 3.2.3.1 step 5), kept for the IPAe's own ctxParams1 (the trigger's octets are gone by then).
     */
    if (urdos_esipa_own_checks_on(card) && kind == URDOS_ESIPA_TRIGGER_ACTIVATION_CODE) {
        urdos_der_item ac;
        urdos_esipa_octets token;

        if (urdos_der_in_single(got->download.data, got->download.len, &ac) == URDOS_DER_FITS &&
            urdos_esipa_ac_token(ac.value, ac.length, &token)) {
            if (token.len <= sizeof(dl->matching)) {
                memcpy(dl->matching, token.data, token.len);
                dl->matching_len = (uint8_t)token.len;
                dl->has_matching = true;
            } else {
                dl->matching_lost = true;
            }
        }
    }
    /* Step 6: ES10.GetEUICCChallenge, which discards any earlier session context of the eUICC (SGP.22 v2.7 clause 5.7.7). */
    memcpy(card->isdr.request, challenge_request, sizeof(challenge_request));
    if (!urdos_esipa_in_process(card, urdos_rsp_get_challenge, 0x2Eu, sizeof(challenge_request), &out, &sw) || sw != URDOS_SW_OK ||
        card->isdr.session.state != (uint8_t)URDOS_RSP_CHALLENGED) {
        return report(card, true);
    }
    memcpy(dl->challenge, card->isdr.session.challenge, sizeof(dl->challenge));
    dl->state = URDOS_ESIPA_DL_LIVE;
    if (address.data != NULL) {
        dl->sent_address = urdos_sha256(address.data, address.len, dl->address_digest);
    }
    /*
     * ESipa.InitiateAuthentication (clause 5.14.1, ASN.1 of 6.3.2.1): euiccChallenge [1], smdpAddress [3] when the IPA knows
     * it, euiccInfo1 (step 5: "the IPA MAY request euiccInfo1 ... by calling ES10b.GetEuiccInfo"), eimTransactionId [2]
     * when the trigger had one ("the IPA SHALL include the same eimTransactionId"). The members last to first.
     */
    urdos_esipa_body_begin(s, &w);
    mark = urdos_der_out_mark(&w);
    if (dl->eim_tid_len > 0u) {
        urdos_der_out_value(&w, CTX(2u), dl->eim_tid, dl->eim_tid_len);
    }
    memcpy(card->isdr.request, info1_request, sizeof(info1_request));
    /*
     * "An IPA with IPA Capability minimizeEsipaBytes SHOULD NOT send euiccInfo1 and smdpAddress" (clause 5.14.1, A74): the
     * eIM identifies them; the address the IPA knows is still the one step 10 holds the SM-DP+'s to.
     */
    if (urdos_esipa_compact_on(card)) {
        urdos_der_out_value(&w, CTX(1u), dl->challenge, sizeof(dl->challenge));
        urdos_der_out_head(&w, TAG_INITIATE, mark);
        return urdos_esipa_compose(card, &w, URDOS_ESIPA_INITIATE) ? URDOS_IPAE_ANSWER_NEXT_YIELD : report(card, true);
    }
    if (info1 != NULL && urdos_esipa_in_process(card, info1, 0x20u, sizeof(info1_request), &out, &sw) && sw == URDOS_SW_OK &&
        (data = urdos_der_out_data(&out, &len)) != NULL && len > 0u) {
        urdos_der_out_raw(&w, data, len);
    }
    if (address.data != NULL) {
        urdos_der_out_value(&w, CTX(3u), address.data, address.len);
    }
    urdos_der_out_value(&w, CTX(1u), dl->challenge, sizeof(dl->challenge));
    urdos_der_out_head(&w, TAG_INITIATE, mark);
    if (!urdos_esipa_compose(card, &w, URDOS_ESIPA_INITIATE)) {
        return report(card, true);
    }
    return URDOS_IPAE_ANSWER_NEXT_YIELD;
}

/*
 * The answer to ESipa.InitiateAuthentication (InitiateAuthenticationResponseEsipa, clause 6.3.2.1), and step 12: the
 * AuthenticateServerRequest of SGP.22 v2.7 clause 5.7.13 made of its members, AuthenticateServer in process, its answer to
 * ESipa.AuthenticateClient.
 */
static urdos_ipae_answer initiate_answered(urdos_card *card)
{
    static const urdos_der_tag members[] = { CTX(0u), TAG_SEQUENCE, TAG_SIGNATURE, TAG_OCTETS, TAG_SEQUENCE, TAG_UTF8, CTX_C(2u) };
    urdos_esipa *s = state_of(card);
    urdos_esipa_download *dl = download_of(card);
    urdos_es10_authenticate_request decoded;
    urdos_der_item whole;
    urdos_der_item ok;
    urdos_der_item signed1;
    urdos_der_item signature;
    urdos_der_item ci;
    urdos_der_item certificate;
    urdos_der_item item;
    urdos_der_item context;
    urdos_der_item context_choice;
    urdos_der_item mid;
    urdos_esipa_octets matching = { NULL, 0u };
    uint8_t tac[4];
    bool has_mid;
    bool has_context;
    urdos_der_walk walk;
    urdos_der_out request;
    urdos_der_out out;
    urdos_der_out w;
    urdos_sw sw = URDOS_SW_TECHNICAL_PROBLEM;
    uint8_t digest[URDOS_SHA256_LEN];
    urdos_isdr_es10 *info1 = urdos_isdr_function(0x20u);
    uint8_t ci_whole[32];
    size_t ci_len = 0u;
    size_t len;
    size_t mark;

    if (urdos_der_in_whole(s->buffer, s->http.length, TAG_INITIATE, &whole) != URDOS_DER_FITS ||
        urdos_der_in_single(whole.value, whole.length, &ok) != URDOS_DER_FITS) {
        return stop(card, false);
    }
    if (ok.tag != CTX_C(0u)) {
        /* initiateAuthenticationErrorEsipa [1] INTEGER (or what a later version has): the error response is kept for the result. */
        keep_error(card, s->buffer, s->http.length);
        return stop(card, false);
    }
    /* InitiateAuthenticationOkEsipa: transactionId [0] OPTIONAL, serverSigned1, serverSignature1, euiccCiPKIdentifierToBeUsed,
     * serverCertificate, matchingId OPTIONAL, ctxParams1 [2] OPTIONAL. */
    urdos_der_walk_begin(&walk, ok.value, ok.length);
    (void)urdos_der_walk_take(&walk, CTX(0u), &item);
    if (!urdos_der_walk_take(&walk, TAG_SEQUENCE, &signed1) || !urdos_der_walk_take(&walk, TAG_SIGNATURE, &signature) ||
        !urdos_der_walk_take(&walk, TAG_OCTETS, &ci) || !urdos_der_walk_take(&walk, TAG_SEQUENCE, &certificate)) {
        return stop(card, false);
    }
    /*
     * C23: "During the common mutual authentication procedure at step (10) in section 3.1.2 of SGP.22 [4], the IPA
     * SHALL verify that the SM-DP+ OID contained in the CERT.DPauth.ECDSA returned by the SM-DP+ is identical to
     * the SM-DP+ OID if the IPA has acquired it from the Activation Code at step (4). If the comparison fails, the
     * procedure SHALL stop." (SGP.32 v1.3 clause 3.2.3.1 step 5, page 55): before AuthenticateServer (step 11).
     */
    if (s->direct.route && s->direct.has_oid) {
        urdos_esipa_octets oid;

        if (!urdos_esipa_certificate_oid(certificate.whole, certificate.whole_length, &oid) || oid.len != s->direct.oid_len ||
            memcmp(oid.data, s->direct.oid, oid.len) != 0) {
            return stop(card, false);
        }
    }
    memset(&mid, 0, sizeof(mid));
    memset(&context_choice, 0, sizeof(context_choice));
    memset(tac, 0, sizeof(tac));
    has_mid = urdos_der_walk_take(&walk, TAG_UTF8, &mid);
    /*
     * ctxParams1 "SHALL be provided to IPA if IPA is not capable of generating it (IPA capability eimCtxParams1Generation)"
     * (clause 5.14.1): an IPAe that declares that capability cannot take an answer without one.
     */
    has_context = urdos_der_walk_take(&walk, CTX_C(2u), &context);
    if (urdos_der_walk_end(&walk, members, sizeof(members) / sizeof(members[0]), URDOS_DER_AGAIN_BY_TAG, NULL) != URDOS_DER_FITS ||
        (has_context && urdos_der_in_single(context.value, context.length, &context_choice) != URDOS_DER_FITS)) {
        return stop(card, false);
    }
    /*
     * "the IPA SHALL build the ctxParams1 data object to provide the MatchingID, Device Info to the eUICC for
     * signature" (clause 3.2.3.1 step 5; 3.2.3.2 step 11 for an IPA without eimCtxParams1Generation). The
     * MatchingID: the AC_Token the IPAe kept, else the eIM's matchingId ("SHALL be provided to the IPA if IPA
     * generates ctxParams1 and the matchingId is available to the eIM but not available to the IPA", clause 5.14.1
     * NOTE 3), else none (the default SM-DP+). The deviceInfo needs the TAC of the terminal's IMEI: without one (or
     * with an AC_Token too long to keep and no matchingId of the eIM) the eIM's ctxParams1 is taken if it sent one.
     */
    dl->own_ctx = urdos_esipa_own_checks_on(card) && card->ipae.imei_known && urdos_ipae_tac(card->ipae.imei, tac) &&
                  (dl->has_matching || has_mid || !dl->matching_lost);
    if (!dl->own_ctx && !has_context) {
        return stop(card, false);
    }
    if (dl->has_matching) {
        matching.data = dl->matching;
        matching.len = dl->matching_len;
    } else if (has_mid) {
        matching.data = mid.value;
        matching.len = mid.length;
    }
    /*
     * euiccCiPKIdentifierToBeUsed "SHALL be sent in truncated form ... to an IPA with IPA Capability minimizeEsipaBytes"
     * (clause 5.14.1, A74): the IPA locates the whole identifier in euiccCiPKIdListForSigning of its eUICCInfo1 before
     * AuthenticateServer, which takes it whole (SGP.22 v2.7 clause 5.7.13). One it cannot locate goes as it came: the
     * eUICC's own answer (ciPKIdNotSupported) ends the download.
     */
    if (urdos_esipa_compact_on(card) && info1 != NULL) {
        static const uint8_t info1_request[] = { 0xBFu, 0x20u, 0x00u };
        const uint8_t *data;
        const uint8_t *full;
        size_t full_len;

        memcpy(card->isdr.request, info1_request, sizeof(info1_request));
        if (urdos_esipa_in_process(card, info1, 0x20u, sizeof(info1_request), &out, &sw) && sw == URDOS_SW_OK &&
            (data = urdos_der_out_data(&out, &len)) != NULL &&
            urdos_esipa_ci_restore(data, len, ci.value, ci.length, &full, &full_len) && full_len <= sizeof(ci_whole)) {
            memcpy(ci_whole, full, full_len);
            ci_len = full_len;
        }
    }
    /* AuthenticateServerRequest ::= [56] SEQUENCE { serverSigned1, serverSignature1, euiccCiPKIdToBeUsed, serverCertificate, ctxParams1 }. */
    urdos_der_out_begin(&request, card->isdr.request, sizeof(card->isdr.request));
    mark = urdos_der_out_mark(&request);
    if (dl->own_ctx) {
        urdos_esipa_write_ctx_params1(&request, &matching, tac);
    } else {
        urdos_der_out_raw(&request, context_choice.whole, context_choice.whole_length);
    }
    urdos_der_out_raw(&request, certificate.whole, certificate.whole_length);
    if (ci_len > 0u) {
        urdos_der_out_value(&request, TAG_OCTETS, ci_whole, ci_len);
    } else {
        urdos_der_out_raw(&request, ci.whole, ci.whole_length);
    }
    urdos_der_out_raw(&request, signature.whole, signature.whole_length);
    urdos_der_out_raw(&request, signed1.whole, signed1.whole_length);
    urdos_der_out_head(&request, TAG_AUTHENTICATE_SERVER, mark);
    len = request_made(card, &request);
    if (len == 0u || urdos_es10_authenticate_request_decode(card->isdr.request, len, &decoded) != URDOS_ES10_FINE ||
        decoded.transaction_id.length < 1u || decoded.transaction_id.length > sizeof(dl->tid)) {
        return stop(card, false);
    }
    /*
     * SGP.22 v2.7 clause 3.1.2 step 10 (SGP.32 v1.3 clause 3.2.2: "identical"): "Verify that the SM-XX Address returned by the
     * SM-XX matches the SM-XX Address that the LPAd has provided in step (6). If not ... the procedure SHALL be stopped."
     */
    if (dl->sent_address && (!urdos_sha256(decoded.server_address.data, decoded.server_address.length, digest) ||
                             !urdos_same_octets(digest, dl->address_digest, sizeof(digest)))) {
        return stop(card, false);
    }
    memcpy(dl->tid, decoded.transaction_id.data, decoded.transaction_id.length);
    dl->tid_len = (uint8_t)decoded.transaction_id.length;
    if (!urdos_esipa_download_ours(card) || !urdos_esipa_in_process(card, urdos_rsp_authenticate_server, 0x38u, len, &out, &sw) ||
        sw != URDOS_SW_OK || !response_of(&out, TAG_AUTHENTICATE_SERVER, &whole, &ok)) {
        return stop(card, true);
    }
    if (ok.tag != CTX_C(0u)) {
        /* authenticateResponseError: "the eUICC SHALL return a relevant error status and the procedure SHALL be stopped" (step 12). */
        keep_error(card, whole.whole, whole.whole_length);
        return stop(card, true);
    }
    /* AuthenticateClientRequestEsipa ::= [59] SEQUENCE { transactionId [0], authenticateServerResponse [56] } (clause 6.3.2.2). */
    urdos_esipa_body_begin(s, &w);
    mark = urdos_der_out_mark(&w);
    /* compactAuthenticateResponseOk "SHOULD" be what an IPA with minimizeEsipaBytes sends (clause 5.14.3, A74). */
    if (!urdos_esipa_compact_on(card) || !urdos_esipa_compact_authenticate_ctx(whole.whole, whole.whole_length, dl->own_ctx, &w)) {
        urdos_der_out_raw(&w, whole.whole, whole.whole_length);
    }
    urdos_der_out_value(&w, CTX(0u), dl->tid, dl->tid_len);
    urdos_der_out_head(&w, TAG_AUTHENTICATE_CLIENT, mark);
    return urdos_esipa_compose(card, &w, URDOS_ESIPA_AUTHENTICATE) ? URDOS_IPAE_ANSWER_NEXT_YIELD : stop(card, true);
}

/*
 * The answer to ESipa.AuthenticateClient (AuthenticateClientResponseEsipa, clause 6.3.2.2), and step 16: the
 * PrepareDownloadRequest of SGP.22 v2.7 clause 5.7.5 made of its members, PrepareDownload in process, its answer to
 * ESipa.GetBoundProfilePackage.
 */
static urdos_ipae_answer authenticate_answered(urdos_card *card)
{
    static const urdos_der_tag members[] = { CTX(0u), TAG_METADATA, TAG_SEQUENCE, TAG_SIGNATURE, TAG_SEQUENCE, TAG_OCTETS };
    urdos_esipa *s = state_of(card);
    urdos_esipa_download *dl = download_of(card);
    urdos_der_item whole;
    urdos_der_item ok;
    urdos_der_item item;
    urdos_der_item signed2;
    urdos_der_item signature;
    urdos_der_item certificate;
    urdos_der_item hash_cc;
    urdos_der_item metadata;
    bool has_metadata;
    urdos_der_walk walk;
    urdos_der_out request;
    urdos_der_out out;
    urdos_der_out w;
    urdos_sw sw = URDOS_SW_TECHNICAL_PROBLEM;
    int64_t code = 0;
    bool has_cc;
    size_t len;
    size_t mark;

    if (urdos_der_in_whole(s->buffer, s->http.length, TAG_AUTHENTICATE_CLIENT, &whole) != URDOS_DER_FITS ||
        urdos_der_in_single(whole.value, whole.length, &ok) != URDOS_DER_FITS) {
        return fail(card, URDOS_ESIPA_CANCEL_UNDEFINED, false);
    }
    /*
     * C23: ES9+'s AuthenticateClientResponseEs9 has authenticateClientError
     * at [1] (SGP.22 v2.7 clause 6.6.2.2, page 253), with the same codes.
     */
    if (ok.tag == (s->direct.route ? CTX(1u) : CTX(2u))) {
        /* authenticateClientErrorEsipa [2] INTEGER: step 15 and clause 3.2.3.3's reasons. */
        keep_error(card, s->buffer, s->http.length);
        if (urdos_der_in_integer(ok.value, ok.length, &code) != URDOS_DER_INTEGER_VALUE) {
            code = URDOS_ESIPA_AUTHENTICATE_ERROR_UNDEFINED_ERROR;
        }
        return fail(card, urdos_esipa_reaction_of(2u, code), false);
    }
    if (ok.tag != CTX_C(0u)) {
        /*
         * authenticateClientOkDSEsipa answers an SM-DS's authentication, which this download did not ask for (Event Retrieval by
         * the eIM, clause 3.9.2.2, is not built; by the IPA, A106, it is ES11 on C23's route, events_answered); any other
         * alternative is of a later version. Neither leads to PrepareDownload (D8).
         */
        keep_error(card, s->buffer, s->http.length);
        return fail(card, URDOS_ESIPA_CANCEL_UNDEFINED, false);
    }
    /*
     * AuthenticateClientOkDPEsipa: transactionId [0] OPTIONAL, profileMetaData [37] OPTIONAL, smdpSigned2, smdpSignature2,
     * smdpCertificate, hashCc OPTIONAL. The eIM verifies the Profile Metadata (eimProfileMetadataVerification) and "SHALL
     * NOT provide the Profile Metadata to IPA" (clause 3.2.3.2 step 15): one that comes all the same is passed over.
     */
    urdos_der_walk_begin(&walk, ok.value, ok.length);
    (void)urdos_der_walk_take(&walk, CTX(0u), &item);
    memset(&metadata, 0, sizeof(metadata));
    has_metadata = urdos_der_walk_take(&walk, TAG_METADATA, &metadata);
    if (!urdos_der_walk_take(&walk, TAG_SEQUENCE, &signed2) || !urdos_der_walk_take(&walk, TAG_SIGNATURE, &signature) ||
        !urdos_der_walk_take(&walk, TAG_SEQUENCE, &certificate)) {
        return fail(card, URDOS_ESIPA_CANCEL_UNDEFINED, false);
    }
    has_cc = urdos_der_walk_take(&walk, TAG_OCTETS, &hash_cc);
    if (urdos_der_walk_end(&walk, members, sizeof(members) / sizeof(members[0]), URDOS_DER_AGAIN_BY_TAG, NULL) != URDOS_DER_FITS) {
        return fail(card, URDOS_ESIPA_CANCEL_UNDEFINED, false);
    }
    /*
     * "If the IPA is capable of verifying the Profile Metadata, the eIM SHALL provide the Profile Metadata
     * to IPA that SHALL verify the Profile Metadata ... If the verification fails, the IPA SHALL trigger
     * the cancellation of the on-going RSP session (see section 3.2.3.3)" (clause 3.2.3.2 step 15):
     * pprNotAllowed for a rule the card does not allow; none sent, or none that reads: undefinedReason.
     */
    if (urdos_esipa_own_checks_on(card)) {
        uint8_t verdict = has_metadata ? urdos_esipa_metadata_check(card, metadata.whole, metadata.whole_length) : (uint8_t)URDOS_ESIPA_CANCEL_UNDEFINED;

        if (verdict != 0u) {
            return fail(card, verdict, false);
        }
    }
    /* PrepareDownloadRequest ::= [33] SEQUENCE { smdpSigned2, smdpSignature2, hashCc OPTIONAL, smdpCertificate } (SGP.22 v2.7 clause 5.7.5). */
    urdos_der_out_begin(&request, card->isdr.request, sizeof(card->isdr.request));
    mark = urdos_der_out_mark(&request);
    urdos_der_out_raw(&request, certificate.whole, certificate.whole_length);
    if (has_cc) {
        urdos_der_out_raw(&request, hash_cc.whole, hash_cc.whole_length);
    }
    urdos_der_out_raw(&request, signature.whole, signature.whole_length);
    urdos_der_out_raw(&request, signed2.whole, signed2.whole_length);
    urdos_der_out_head(&request, TAG_PREPARE, mark);
    len = request_made(card, &request);
    if (len == 0u || !urdos_esipa_download_ours(card)) {
        return fail(card, URDOS_ESIPA_CANCEL_UNDEFINED, false);
    }
    /* "Upon any error returned in the verifications of ES10b.PrepareDownload, the procedure SHALL stop and the eUICC SHALL
     * terminate the RSP Session" (step 16): the card's own refusal ends its session (core/src/rsp_session.c prepare_refused). */
    if (!urdos_esipa_in_process(card, urdos_rsp_prepare_download, 0x21u, len, &out, &sw) || sw != URDOS_SW_OK ||
        !response_of(&out, TAG_PREPARE, &whole, &ok)) {
        return stop(card, true);
    }
    if (ok.tag != CTX_C(0u)) {
        /* downloadResponseError [1] (the module's AUTOMATIC TAGS: downloadResponseOk [0], downloadResponseError [1]): kept for the result. */
        keep_error(card, whole.whole, whole.whole_length);
        return stop(card, true);
    }
    /* GetBoundProfilePackageRequestEsipa ::= [58] SEQUENCE { transactionId [0], prepareDownloadResponse [33] } (clause 6.3.2.3). */
    urdos_esipa_body_begin(s, &w);
    mark = urdos_der_out_mark(&w);
    /* compactDownloadResponseOk (clause 5.14.2, A74); hashCc only when the eIM did not give it. */
    if (!urdos_esipa_compact_on(card) || !urdos_esipa_compact_prepare(whole.whole, whole.whole_length, has_cc, &w)) {
        urdos_der_out_raw(&w, whole.whole, whole.whole_length);
    }
    urdos_der_out_value(&w, CTX(0u), dl->tid, dl->tid_len);
    urdos_der_out_head(&w, TAG_GET_BPP, mark);
    if (!urdos_esipa_compose(card, &w, URDOS_ESIPA_PACKAGE)) {
        return stop(card, true);
    }
    urdos_esipa_cut_begin(&dl->cut);
    /* C23: the SM-DP+'s response comes in RemoteProfileProvisioningResponse 'A2' (clause 6.6.1). */
    dl->cut.wrapped = s->direct.route;
    dl->installing = true;
    dl->held = 0u;
    return URDOS_IPAE_ANSWER_NEXT_YIELD;
}

/* ---- the package ---- */

/* What a segment did to the download. */
typedef enum {
    LOAD_ON = 0,  /* taken, more to come */
    LOAD_ENDED,   /* the eUICC's session ended with a Profile Installation Result, kept among the notifications */
    LOAD_REFUSED, /* a status other than '90 00' and no result: step 20, "otherwise, the cancel session procedure ... loadBppExecutionError" */
    LOAD_LOST     /* not the download's session any more, or the storage did not keep the segment */
} load_outcome;

/*
 * One segment to LoadBoundProfilePackage as a device gives it: STORE DATA blocks of 255 octets, the block number from 0 at
 * the segment's start (SGP.22 v2.7 clause 2.5.5), each to the RSP session's own handler (core/src/rsp_session.c), all of them
 * in one transaction of the card's own. A response the handler leaves for GET RESPONSE (the Profile Installation Result is
 * longer than one) is not the terminal's: it is taken back, the result being the store's.
 */
static uint8_t load_segment(urdos_card *card, const uint8_t *segment, size_t len)
{
    urdos_esipa *s = state_of(card);
    urdos_proactive_mark before;
    const uint8_t *more = card->pending_more;
    uint16_t more_len = card->pending_more_len;
    urdos_response resp;
    urdos_command cmd;
    urdos_sw sw = URDOS_SW_OK;
    size_t at = 0u;
    uint8_t block = 0u;
    bool seeded;
    bool kept;

    if (!urdos_esipa_download_ours(card) || len == 0u) {
        return LOAD_LOST;
    }
    urdos_proactive_save(card, &before);
    if (!urdos_card_own_begin(card, &seeded)) {
        return LOAD_LOST;
    }
    /* The response's room: the client's buffer behind the octets held, free while the package streams. */
    resp.buf = &s->buffer[URDOS_ESIPA_HELD_MAX];
    /* A session that ended on a block (its result made and kept) takes no further block: that one would be refused '69 85' and
     * undo the transaction that keeps the result. */
    while (at < len && sw == URDOS_SW_OK && card->isdr.session.state != (uint8_t)URDOS_RSP_IDLE) {
        size_t piece = (len - at > BLOCK) ? BLOCK : len - at;

        memset(&cmd, 0, sizeof(cmd));
        cmd.cla = 0x80u;
        cmd.ins = 0xE2u;
        cmd.p1 = (at + piece == len) ? P1_LAST : P1_MORE;
        cmd.p2 = block;
        cmd.has_p3 = true;
        cmd.p3 = (uint8_t)piece;
        cmd.data = &segment[at];
        cmd.data_len = (uint16_t)piece;
        resp.len = 0u;
        sw = urdos_rsp_load_command(card, &cmd, &resp);
        at += piece;
        block++;
    }
    kept = urdos_card_own_commit(card, seeded, sw == URDOS_SW_OK);
    card->pending_more = more;
    card->pending_more_len = more_len;
    if (!kept) {
        urdos_proactive_restore(card, &before);
        card->psmo_due = false;
        card->switch_due = false;
    }
    if (sw != URDOS_SW_OK) {
        return LOAD_REFUSED;
    }
    if (!kept) {
        end_ours(card);
        return LOAD_LOST;
    }
    return (card->isdr.session.state == (uint8_t)URDOS_RSP_IDLE) ? LOAD_ENDED : LOAD_ON;
}

size_t urdos_esipa_download_want(const urdos_card *card)
{
    const urdos_esipa_download *dl = &card->ipae.esipa.download;

    if (dl->backlog) {
        return 0u;
    }
    if (!dl->installing) {
        return SIZE_MAX;
    }
    return (dl->held < URDOS_ESIPA_HELD_MAX) ? (size_t)(URDOS_ESIPA_HELD_MAX - dl->held) : 0u;
}

/* The whole answer read and every segment of it given: what follows (steps 20 and 23, clause 3.2.3.3). */
/* Whether an Activation Code's SM-DP+ Address is the default SM-DP+ address (an FQDN: its letters in either case, RFC 4343). */
static bool names_default(urdos_card *card, const urdos_esipa_octets *address)
{
    uint8_t dp[255];
    size_t len = 0u;
    size_t i;

    if (card->platform == NULL || !urdos_platform_get(card->platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, dp, sizeof(dp), &len) || len == 0u ||
        len != address->len) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        uint8_t a = dp[i];
        uint8_t b = address->data[i];

        a = (a >= 'A' && a <= 'Z') ? (uint8_t)(a + 32u) : a;
        b = (b >= 'A' && b <= 'Z') ? (uint8_t)(b + 32u) : b;
        if (a != b) {
            return false;
        }
    }
    return true;
}

/*
 * ES10b.ImmediateEnable in process (SGP.32 v1.3 clause 5.9.15) with refreshFlag set, as ProfileRollback is called
 * (core/src/esipa.c): the IPAe cannot see to the Device's conditions that a call without REFRESH leaves to it. True: ok(0);
 * immediateEnableNotAvailable and every other answer leave the profile as the download left it.
 */
static bool immediate_enable(urdos_card *card)
{
    /* ImmediateEnableRequest ::= [90] SEQUENCE { refreshFlag BOOLEAN } (the module's AUTOMATIC TAGS: [0]). */
    static const uint8_t request[] = { 0xBFu, 0x5Au, 0x03u, 0x80u, 0x01u, 0xFFu };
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
    if (!urdos_esipa_in_process(card, urdos_eim_immediate_enable, 0x5Au, sizeof(request), &out, &sw) || sw != URDOS_SW_OK) {
        return false;
    }
    data = urdos_der_out_data(&out, &len);
    /* ImmediateEnableResponse ::= [90] SEQUENCE { immediateEnableResult [0] INTEGER }. */
    if (data == NULL || urdos_der_in_whole(data, len, CTX_C(90u), &whole) != URDOS_DER_FITS) {
        return false;
    }
    urdos_der_walk_begin(&walk, whole.value, whole.length);
    return urdos_der_walk_take(&walk, CTX(0u), &code) && urdos_der_in_integer(code.value, code.length, &value) == URDOS_DER_INTEGER_VALUE &&
           value == 0 && urdos_esipa_switch_waits(card);
}

static urdos_ipae_answer package_answered(urdos_card *card, bool worked)
{
    urdos_esipa_download *dl = download_of(card);

    if (dl->answered_error) {
        return fail(card, urdos_esipa_reaction_of(3u, dl->error_code), worked);
    }
    if (dl->state == URDOS_ESIPA_DL_ENDED) {
        /* Step 20: "if a Profile Installation Result is available, the procedure SHALL continue in step (23)": it is a kept record. */
        urdos_ipae_answer a;

        /*
         * Step 21: "If default SM-DP+ was used, the IPA MAY request immediate Profile enabling by calling
         * ES10b.ImmediateEnable" (clause 3.2.3.2, page 64), straight after the installation, before any other ES10 function
         * ends the session context of clause 5.9.15. Granted, the switch waits for its REFRESH, the session ends there, and
         * the Profile Installation Result and the enable Notifications go at the next session (the NOTE of step 23 lets the
         * result follow step 21); step 24's notifyStateChange with immediateEnableProfile is owed to every eIM.
         */
        /*
         * On C23's route the immediate enabling (its step 15, a MAY) is not asked: the
         * IPAe's direct download ends with the result to the SM-DP+ and to the eIM.
         */
        if (dl->from_default && !state_of(card)->direct.route && immediate_enable(card)) {
            dl->from_default = false;
            (void)urdos_esipa_own_change(card, URDOS_IPAE_CAUSE_IMMEDIATE_ENABLE_PROFILE, URDOS_IPAE_EIM_NONE);
            urdos_esipa_refresh_follows(card);
            return URDOS_IPAE_ANSWER_END;
        }
        dl->from_default = false;
        a = urdos_esipa_then(card);

        return (worked && a == URDOS_IPAE_ANSWER_NEXT) ? URDOS_IPAE_ANSWER_NEXT_YIELD : a;
    }
    /* A package that did not install whole and left no result: "the cancel session procedure ... loadBppExecutionError". */
    return fail(card, (dl->cut.package_seen || dl->cut.segments > 0u) ? URDOS_ESIPA_CANCEL_LOAD : URDOS_ESIPA_CANCEL_UNDEFINED, worked);
}

urdos_ipae_answer urdos_esipa_download_stream(urdos_card *card, const uint8_t *in, size_t len)
{
    urdos_esipa *s = state_of(card);
    urdos_esipa_download *dl = download_of(card);
    urdos_esipa_octets transaction_id = { NULL, 0u };
    const uint8_t *piece = NULL;
    size_t piece_len = 0u;
    size_t used = 0u;
    bool worked = false;
    int64_t code = 0;

    if (s->coaps && s->coap_done && s->http.status != 200u) {
        /* Over CoAP: a response that is no success, whole. */
        return URDOS_IPAE_ANSWER_FAILED;
    }
    if (len > 0u && s->coaps) {
        /* The payload as it came, a block at a time: no HTTP to read (SGP.32 v1.3 clause 6.2). */
        piece = in;
        piece_len = len;
        s->reached = true;
        if (dl->installing) {
            if (piece_len > (size_t)(URDOS_ESIPA_HELD_MAX - dl->held)) {
                return URDOS_IPAE_ANSWER_FAILED;
            }
            memcpy(&s->buffer[dl->held], piece, piece_len);
            dl->held = (uint16_t)(dl->held + piece_len);
        }
    } else if (len > 0u) {
        switch (urdos_esipa_http_feed_piece(&s->http, in, len, URDOS_ESIPA_PACKAGE_BODY_MAX, &piece, &piece_len, &used)) {
        case URDOS_ESIPA_HTTP_FAILED:
            return URDOS_IPAE_ANSWER_FAILED;
        case URDOS_ESIPA_HTTP_DONE:
            /* Octets behind the response, or a status but 200: the attempt fails, the session ends with it. */
            if (used != len || s->http.status != 200u) {
                return URDOS_IPAE_ANSWER_FAILED;
            }
            break;
        default:
            break;
        }
        s->reached = true;
        if (piece_len > 0u && dl->installing) {
            if (piece_len > (size_t)(URDOS_ESIPA_HELD_MAX - dl->held)) {
                return URDOS_IPAE_ANSWER_FAILED;
            }
            memcpy(&s->buffer[dl->held], piece, piece_len);
            dl->held = (uint16_t)(dl->held + piece_len);
        }
    }
    dl->backlog = false;
    while (dl->installing) {
        size_t take = 0u;
        urdos_esipa_cut_result r;
        uint8_t outcome = LOAD_ON;

        /* A segment the last slice cut is given first: the cutter has gone past it already. */
        if (dl->pending > 0u) {
            take = dl->pending;
            dl->pending = 0u;
            r = URDOS_ESIPA_CUT_SEGMENT;
        } else {
            r = urdos_esipa_cut_next(&dl->cut, s->buffer, dl->held, &take, &code, &transaction_id);
        }


        if (r == URDOS_ESIPA_CUT_NEED && take == 0u) {
            break;
        }
        if (r == URDOS_ESIPA_CUT_SEGMENT) {
            if (worked) {
                /* One segment a slice: the next one at the next turn, before any new octet is read. */
                dl->pending = (uint16_t)take;
                dl->backlog = true;
                break;
            }
            outcome = load_segment(card, s->buffer, take);
            worked = true;
        }
        if (transaction_id.data != NULL) {
            /* The SM-DP+'s TransactionID of this RSP session, when the answer names it (clause 6.3.2.3: OPTIONAL). */
            if (transaction_id.len != dl->tid_len || memcmp(transaction_id.data, dl->tid, dl->tid_len) != 0) {
                r = URDOS_ESIPA_CUT_BAD;
            }
            transaction_id.data = NULL;
        }
        if (r == URDOS_ESIPA_CUT_ERROR) {
            /* getBoundProfilePackageErrorEsipa: kept as the answer had it, 'BF3A' around '81' (rebuilt: its octets went by). */
            uint8_t error[3u + 2u + 8u];
            urdos_der_out e;
            size_t mark;
            const uint8_t *data;
            size_t elen = 0u;

            urdos_der_out_begin(&e, error, sizeof(error));
            mark = urdos_der_out_mark(&e);
            urdos_der_out_raw(&e, s->buffer, take);
            urdos_der_out_head(&e, CTX(1u), mark);
            urdos_der_out_head(&e, TAG_GET_BPP, mark);
            data = urdos_der_out_data(&e, &elen);
            keep_error(card, data, elen);
            dl->answered_error = true;
            dl->error_code = (code < -0x7FFFFFFF || code > 0x7FFFFFFF) ? URDOS_ESIPA_BPP_ERROR_UNDEFINED_ERROR : (int32_t)code;
            dl->installing = false;
        }
        if (r == URDOS_ESIPA_CUT_BAD) {
            dl->installing = false;
            break;
        }
        if (take > dl->held) {
            take = dl->held;
        }
        memmove(s->buffer, &s->buffer[take], dl->held - take);
        dl->held = (uint16_t)(dl->held - take);
        if (r == URDOS_ESIPA_CUT_DONE) {
            break;
        }
        if (outcome == LOAD_ENDED) {
            dl->state = URDOS_ESIPA_DL_ENDED;
            dl->installing = false;
        } else if (outcome != LOAD_ON) {
            dl->installing = false;
        }
    }
    /*
     * The body whole (a reading with nothing more says DONE once it is) and nothing at hand waiting for a slice: what follows.
     * Once the segments stop going to the card (a result made, a refusal, an error answer), the rest of the body is read and
     * passed over (want: any), and the end comes with its last octet.
     */
    if (!dl->backlog && (s->coaps ? s->coap_done
                                  : urdos_esipa_http_feed_piece(&s->http, NULL, 0u, URDOS_ESIPA_PACKAGE_BODY_MAX, &piece, &piece_len,
                                                                &used) == URDOS_ESIPA_HTTP_DONE)) {
        dl->installing = false;
        return package_answered(card, worked);
    }
    return worked ? URDOS_IPAE_ANSWER_MORE_YIELD : URDOS_IPAE_ANSWER_MORE;
}

/* ---- the other answers ---- */

/*
 * A106: the SM-DS's answer to ES11.AuthenticateClient (SGP.22 v2.7 clause 6.6.2.7, page 255): "AuthenticateClientResponseEs11 ::=
 * [64] CHOICE { authenticateClientOk AuthenticateClientOkEs11, authenticateClientError INTEGER }" with "AuthenticateClientOkEs11
 * ::= SEQUENCE { transactionId TransactionId, eventEntries SEQUENCE OF EventEntries }" and "EventEntries ::= SEQUENCE { eventId
 * UTF8String, rspServerAddress UTF8String }", each under the module's AUTOMATIC TAGS ([0] and [1]). Clause 3.6.2 step 4: "The
 * LPAd SHALL process the received Event Records in the order received in step (3), by sequentially contacting each RSP Server
 * with the corresponding EventID": the first one is processed (its EventID the MatchingID of the SM-DP+'s session, SGP.32 v1.3
 * clause 3.2.3.1 step 5: "If an SM-DS is used (option (b)), the MatchingID value SHALL be set to EventID"); the later ones wait
 * for the next trigger. No Event Record, or an error: the result to the eIM, with the SM-DS's answer as errorResponse ("error
 * response ... of an ES9+ function", clause 2.11.2.3, by its kind). The eUICC's session with the SM-DS ends here.
 *
 */
static urdos_ipae_answer events_answered(urdos_card *card)
{
    urdos_esipa *s = state_of(card);
    urdos_esipa_direct *d = &s->direct;
    urdos_esipa_download *dl = download_of(card);
    urdos_der_item whole;
    urdos_der_item ok;
    urdos_der_item tid;
    urdos_der_item entries;
    urdos_der_item entry;
    urdos_der_item id;
    urdos_der_item address;
    urdos_der_walk walk;
    urdos_esipa_octets named;
    size_t at = 0u;
    size_t characters = 0u;

    end_ours(card);
    dl->state = URDOS_ESIPA_DL_NONE;
    d->done = true;
    if (urdos_der_in_whole(s->buffer, s->http.length, CTX_C(64u), &whole) != URDOS_DER_FITS ||
        urdos_der_in_single(whole.value, whole.length, &ok) != URDOS_DER_FITS) {
        return URDOS_IPAE_ANSWER_END;
    }
    if (ok.tag != CTX_C(0u)) {
        if (whole.whole_length <= sizeof(d->error)) {
            memcpy(d->error, whole.whole, whole.whole_length);
            d->error_len = (uint8_t)whole.whole_length;
        }
        return URDOS_IPAE_ANSWER_END;
    }
    urdos_der_walk_begin(&walk, ok.value, ok.length);
    if (!urdos_der_walk_take(&walk, CTX(0u), &tid) || tid.length != dl->tid_len || memcmp(tid.value, dl->tid, dl->tid_len) != 0 ||
        !urdos_der_walk_take(&walk, CTX_C(1u), &entries) ||
        urdos_der_in_next(entries.value, entries.length, &at, &entry) != URDOS_DER_IN_ITEM || entry.tag != TAG_SEQUENCE) {
        if (whole.whole_length <= sizeof(d->error)) {
            memcpy(d->error, whole.whole, whole.whole_length);
            d->error_len = (uint8_t)whole.whole_length;
        }
        return URDOS_IPAE_ANSWER_END;
    }
    urdos_der_walk_begin(&walk, entry.value, entry.length);
    if (!urdos_der_walk_take(&walk, CTX(0u), &id) || !urdos_der_walk_take(&walk, CTX(1u), &address) || address.length == 0u ||
        address.length > sizeof(d->address) || id.length > sizeof(d->matching) || !urdos_utf8(id.value, id.length, &characters) ||
        !urdos_utf8(address.value, address.length, &characters)) {
        return URDOS_IPAE_ANSWER_END;
    }
    memcpy(d->address, address.value, address.length);
    d->address_len = (uint8_t)address.length;
    memcpy(d->matching, id.value, id.length);
    d->matching_len = (uint8_t)id.length;
    d->has_matching = true;
    d->has_oid = false;
    d->error_len = 0u;
    named.data = d->address;
    named.len = d->address_len;
    d->from_default = names_default(card, &named);
    d->chain_smdp = true;
    return URDOS_IPAE_ANSWER_END;
}

urdos_ipae_answer urdos_esipa_download_answered(urdos_card *card)
{
    urdos_esipa *s = state_of(card);
    urdos_esipa_download *dl = download_of(card);
    uint16_t status = s->http.status;

    switch (s->phase) {
    case URDOS_ESIPA_INITIATE:
        if (status != 200u) {
            return URDOS_IPAE_ANSWER_FAILED;
        }
        return initiate_answered(card);
    case URDOS_ESIPA_AUTHENTICATE:
        if (status != 200u) {
            return URDOS_IPAE_ANSWER_FAILED;
        }
        /* A106: on the SM-DS's route the answer is ES11's, with the Event Records. */
        if (s->direct.route && s->direct.to_ds) {
            return events_answered(card);
        }
        return authenticate_answered(card);
    case URDOS_ESIPA_CANCEL:
        /* CancelSessionResponseEsipa, cancelSessionOk or cancelSessionError: "the procedure SHALL stop" either way, the result follows. */
        if (!s->direct.route) {
            s->cancel.len = 0u; /* answered, whatever the answer: not owed any more */
        }
        if (status != 200u) {
            return URDOS_IPAE_ANSWER_FAILED;
        }
        return report(card, false);
    case URDOS_ESIPA_REPORT:
        /* HandleNotification: "the status code SHALL be '204'" (SGP.22 v2.7 clause 6.3, as for every notification). */
        if (status != 204u) {
            return URDOS_IPAE_ANSWER_FAILED;
        }
        memset(dl, 0, sizeof(*dl));
        return urdos_esipa_then(card);
    default:
        return URDOS_IPAE_ANSWER_FAILED;
    }
}

/* ---- the link lost under a download ---- */

void urdos_esipa_download_lost(urdos_card *card)
{
    const urdos_esipa_download *dl = download_of(card);

    /*
     * Clause 3.2.3.2 step 20: errors "during the installation of the Profile" with no Profile Installation Result. Before
     * the package began there is nothing installed, and undefinedReason would tell the eIM nothing (clause 3.2.3.3 step 3).
     */
    if (!state_of(card)->direct.route && urdos_esipa_download_ours(card) && (dl->cut.package_seen || dl->cut.segments > 0u)) {
        (void)fail(card, URDOS_ESIPA_CANCEL_LOAD, false);
    }
}

bool urdos_esipa_cancel_again(urdos_card *card)
{
    urdos_esipa *s = state_of(card);
    urdos_esipa_download *dl = download_of(card);
    urdos_esipa_cancel *kept = &s->cancel;
    urdos_der_out w;

    if (kept->len == 0u || kept->eim_index != s->eim_index) {
        return false;
    }
    if (kept->tries >= URDOS_ESIPA_CANCEL_TRIES) {
        kept->len = 0u;
        return false;
    }
    kept->tries++;
    /* What the result after the answer needs (report). */
    memset(dl, 0, sizeof(*dl));
    dl->state = URDOS_ESIPA_DL_FAILED;
    memcpy(dl->eim_tid, kept->eim_tid, sizeof(dl->eim_tid));
    dl->eim_tid_len = kept->eim_tid_len;
    memcpy(dl->error, kept->error, sizeof(dl->error));
    dl->error_len = kept->error_len;
    urdos_esipa_body_begin(s, &w);
    urdos_der_out_raw(&w, kept->request, kept->len);
    return urdos_esipa_compose(card, &w, URDOS_ESIPA_CANCEL);
}
