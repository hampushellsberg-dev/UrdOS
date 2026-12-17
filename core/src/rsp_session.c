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
 * UrdOS: the RSP session of the ISD-R, a profile download as the eUICC carries it out. GetEUICCChallenge,
 * AuthenticateServer, PrepareDownload and CancelSession (SGP.22 v2.7 clauses 5.7.7, 5.7.13, 5.7.5, 5.7.14; SGP.32
 * v1.3 clauses 5.9.3, 5.9.6, 5.9.7, 5.9.9 have them unchanged), and the bound profile package (clause 5.7.6) with the
 * functions of ES8+ it carries (clauses 5.5.1 to 5.5.5) into a new ISD-P, ended by the Profile Installation Result
 * (clause 2.5.6). The codecs read and write the messages (urdos/es10_rsp.h, urdos/es10_profile.h), urdos/rsp_pki.h
 * verifies and signs, urdos/bsp.h opens the segments, urdos/package.h installs the profile elements, the platform
 * keeps the ISD-P and the result. The session itself is RAM and ends with any reset.
 */
#include <string.h>

#include "internal.h"
#include "psmo.h"
#include "sd_load.h"
#include "urdos/aka.h"
#include "urdos/bsp.h"
#include "urdos/ci_info.h"
#include "urdos/crl.h"
#include "urdos/emergency.h"
#include "urdos/enterprise.h"
#include "urdos/es10_info.h"
#include "urdos/es10_profile.h"
#include "urdos/es10_rsp.h"
#include "urdos/es10_v3.h"
#include "urdos/metadata.h"
#include "urdos/notify.h"
#include "urdos/package.h"
#include "urdos/platform.h"
#include "urdos/rat.h"
#include "urdos/rsp_pki.h"
#include "urdos/wipe.h"

/* The one-time key's draws before PrepareDownload gives up (BSI TR-03111 v2.1 clause 4.1.1, Algorithm 1). */
#define OT_DRAWS_MAX 64u

/* STORE DATA's P1 (SGP.22 v2.7 Table 48): b8 the last block. */
#define P1_LAST_BLOCK 0x80u
#define SLOT_NONE 0xFFFFu
/* The work buffer while a segment is opened: the BSP's head, then the segment (clause 2.5.3: 1,020 at most for every eUICC). */
#define SEGMENT_MAX (URDOS_ISDR_WORK_MAX - URDOS_BSP_HEAD)
/* AuthenticateServer's use of it: the certificates from its start, EUICCInfo2 behind them, the CI keys' scratch from WORK_SCRATCH on. */
#define WORK_CERTIFICATES URDOS_ISDR_CERTIFICATES_MAX
#define WORK_SCRATCH (URDOS_ISDR_WORK_MAX - 4u * URDOS_PLATFORM_CI_RECORD - URDOS_PLATFORM_SAS_OCTETS)

bool urdos_rsp_one_time_key(urdos_rsp_curve curve, urdos_bytes_source *draw, void *context, uint8_t private_key[URDOS_RSP_PRIVATE_LEN],
                            uint8_t public_key[URDOS_RSP_PUBLIC_LEN])
{
    unsigned tries;

    for (tries = 0u; tries < OT_DRAWS_MAX; tries++) {
        if (!draw(context, private_key, URDOS_RSP_PRIVATE_LEN)) {
            break;
        }
        /* urdos_rsp_ecka refuses a private key outside 1 to n - 1, which is Algorithm 1's test. */
        if (urdos_rsp_ecka(curve, private_key, NULL, 0u, draw, context, public_key, NULL)) {
            return public_key[0] == 0x04u;
        }
    }
    urdos_wipe(private_key, URDOS_RSP_PRIVATE_LEN);
    return false;
}

static urdos_rsp_session *session_of(urdos_card *card)
{
    return &card->isdr.session;
}

/* The CI keys the card holds (the platform's item, records of curve, identifier and point), for the certificates' check. */
static size_t trusted_keys(const urdos_card *card, uint8_t *records, size_t cap, urdos_rsp_ci_key *keys, size_t most)
{
    size_t len = 0u;
    size_t count;
    size_t i;

    if (!urdos_platform_get(card->platform, URDOS_PLATFORM_CI_KEYS, records, cap, &len) || len % URDOS_PLATFORM_CI_RECORD != 0u) {
        return 0u;
    }
    count = len / URDOS_PLATFORM_CI_RECORD;
    count = (count > most) ? most : count;
    for (i = 0u; i < count; i++) {
        const uint8_t *record = &records[i * URDOS_PLATFORM_CI_RECORD];

        keys[i].key_id = &record[2];
        keys[i].key_id_len = (record[1] <= 20u) ? record[1] : 20u;
        keys[i].key.curve = record[0];
        memcpy(keys[i].key.point, &record[22], URDOS_RSP_PUBLIC_LEN);
    }
    return count;
}

#define TRUSTED_MAX 4u

/*
 * A344: RFC 5280 clause 6.1.1 (d) and 6.1.3 (a)(4) at the top of a chain (SGP.22 v3.1 clause 4.5.2.2, page 250;
 * v2.7 clause 4.5.2.1.0.0 Table 9a, page 235: issuer "SHALL match the 'subject' field of the issuing entity
 * certificate"): the certificate among `certificates` that CI key `ci` signed (its authority key identifier is
 * that key's) names the CI's subject as its issuer, held to the CI_INFO record (urdos/ci_info.h). A card without
 * CI_INFO, made before it, holds the CI by its key and identifier alone and is not asked. The scratch is the
 * work buffer behind the CI records trusted_keys wrote and their key identifiers point into (WORK_CI_INFO).
 */
#define WORK_CI_INFO 512u
_Static_assert(URDOS_PLATFORM_CI_RECORD * TRUSTED_MAX <= WORK_CI_INFO && WORK_CI_INFO + URDOS_CI_INFO_MOST <= URDOS_ISDR_WORK_MAX,
               "the CI_INFO scratch lies behind the CI records");

static bool top_name_holds(urdos_card *card, const urdos_rsp_ci_key *keys, size_t count, size_t ci, const urdos_rsp_span *certificates,
                           size_t n)
{
    urdos_rsp_fields f;
    size_t i;

    if (ci >= count) {
        return true;
    }
    for (i = 0u; i < n; i++) {
        if (urdos_rsp_certificate_fields(certificates[i], &f) && f.authority_key_id.len == keys[ci].key_id_len &&
            memcmp(f.authority_key_id.data, keys[ci].key_id, keys[ci].key_id_len) == 0) {
            return urdos_ci_name_holds(card->platform, count, ci, f.issuer, &card->isdr.work[WORK_CI_INFO]);
        }
    }
    return true;
}

void urdos_rsp_end(urdos_card *card)
{
    urdos_rsp_session *s = session_of(card);
    uint16_t slot = s->slot;

    /* An ISD-P that was being installed is given up: dropped now when a transaction is open, else by the next start's recovery. */
    if (s->state == URDOS_RSP_LOADING && slot != SLOT_NONE && card->platform != NULL && card->place != NULL) {
        urdos_platform_profile_close(card->place->profile);
        if (card->platform->tx.open) {
            (void)urdos_platform_profile_drop(card->platform, slot);
        }
    }
    urdos_bsp_close(&s->bsp);
    urdos_wipe(s, sizeof(*s));
    s->slot = SLOT_NONE;
    s->state = URDOS_RSP_IDLE;
}

/*
 * ---- an unused one-time key pair kept for a retry ----
 *
 * SGP.22 v2.7 clause 5.7.7: when a previous session was not completed "The eUICC MAY store the unused otPK.eUICC.ECKA
 * and otSK.eUICC.ECKA, together with the SM-DP+ OID, for future retry"; clause 5.7.14: "If the CancelSessionReason is
 * 'postponed' or 'timeout', the eUICC MAY store" them; SGP.32 v1.3 clause 3.6 the same for the IPA. Clause 5.7.5
 * takes them back: "If bppEuiccOtpk is provided in smdpSigned2 and it corresponds to a stored one-time key pair ...
 * for this SM-DP+: use this key pair". The pair is unused until InitialiseSecureChannel agrees the session keys with
 * it, which wipes otSK (the shared secret is all the BSP needs): a session in PrepareDownload's state. One pair is
 * kept, the last; it goes when it is taken again, when another is kept, and with eUICCMemoryReset (isdr.c). The
 * store's pages are ciphered. The record: the curve, the OID's length and 32 octets of it, otSK, otPK.
 */
#define KEPT_OID 2u
#define KEPT_PRIVATE (KEPT_OID + URDOS_RSP_OID_MAX)
#define KEPT_PUBLIC (KEPT_PRIVATE + URDOS_RSP_PRIVATE_LEN)
#define URDOS_RSP_KEPT_OCTETS (KEPT_PUBLIC + URDOS_RSP_PUBLIC_LEN)
_Static_assert(URDOS_RSP_KEPT_OCTETS == 131u, "the platform item RSP_OT_KEY holds one record");

static void keep_unused_pair(urdos_card *card)
{
    const urdos_rsp_session *s = session_of(card);
    uint8_t record[URDOS_RSP_KEPT_OCTETS];

    if (s->state != URDOS_RSP_PREPARED || card->platform == NULL || s->dp_auth.oid_len == 0u ||
        s->dp_auth.oid_len > URDOS_RSP_OID_MAX) {
        return;
    }
    memset(record, 0, sizeof(record));
    record[0] = s->dp_pb.key.curve;
    record[1] = s->dp_auth.oid_len;
    memcpy(&record[KEPT_OID], s->dp_auth.oid, s->dp_auth.oid_len);
    memcpy(&record[KEPT_PRIVATE], s->ot_private, URDOS_RSP_PRIVATE_LEN);
    memcpy(&record[KEPT_PUBLIC], s->ot_public, URDOS_RSP_PUBLIC_LEN);
    /* A MAY: a store that refuses the write loses the retry, nothing else. */
    (void)urdos_platform_put(card->platform, URDOS_PLATFORM_RSP_OT_KEY, record, sizeof(record));
    urdos_wipe(record, sizeof(record));
}

/* The kept pair, when it is the one bppEuiccOtpk names for this SM-DP+ on this curve: into the session, and out of the store. */
static bool take_kept_pair(urdos_card *card, urdos_es10_octets bpp_otpk, uint8_t curve)
{
    urdos_rsp_session *s = session_of(card);
    uint8_t record[URDOS_RSP_KEPT_OCTETS];
    size_t len = 0u;
    bool match;

    if (bpp_otpk.data == NULL || bpp_otpk.length != URDOS_RSP_PUBLIC_LEN ||
        !urdos_platform_get(card->platform, URDOS_PLATFORM_RSP_OT_KEY, record, sizeof(record), &len) || len != sizeof(record)) {
        return false;
    }
    match = record[0] == curve && record[1] == s->dp_auth.oid_len && record[1] <= URDOS_RSP_OID_MAX &&
            memcmp(&record[KEPT_OID], s->dp_auth.oid, record[1]) == 0 && memcmp(&record[KEPT_PUBLIC], bpp_otpk.data, URDOS_RSP_PUBLIC_LEN) == 0;
    if (match) {
        memcpy(s->ot_private, &record[KEPT_PRIVATE], URDOS_RSP_PRIVATE_LEN);
        memcpy(s->ot_public, &record[KEPT_PUBLIC], URDOS_RSP_PUBLIC_LEN);
        /* Used: it is the session's now, and kept again only if this session does not complete either. */
        match = urdos_platform_put(card->platform, URDOS_PLATFORM_RSP_OT_KEY, NULL, 0u) == URDOS_PLATFORM_OK;
    }
    urdos_wipe(record, sizeof(record));
    return match;
}

/* ---- GetEUICCChallenge (clause 5.7.7) ---- */

urdos_sw urdos_rsp_get_challenge(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_rsp_session *s = session_of(card);
    urdos_sw sw;

    if (urdos_es10_euicc_challenge_request(card->isdr.request, request_len) != URDOS_ES10_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* "Determine if a previous session was not completed. If so, then: The eUICC MAY store the unused otPK.eUICC.ECKA and
     * otSK.eUICC.ECKA, together with the SM-DP+ OID, for future retry. The eUICC SHALL discard the previous session context." */
    keep_unused_pair(card);
    urdos_rsp_end(card);
    sw = urdos_card_random(card, s->challenge, sizeof(s->challenge));
    if (sw != URDOS_SW_OK) {
        urdos_rsp_end(card);
        return sw;
    }
    s->state = URDOS_RSP_CHALLENGED;
    return urdos_es10_euicc_challenge_response(out, s->challenge) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

/* ---- AuthenticateServer (clause 5.7.13) ---- */

static urdos_sw authenticate_refused(urdos_card *card, urdos_der_out *out, urdos_es10_octets transaction_id, unsigned code)
{
    const uint8_t *data;
    size_t len = 0u;

    data = urdos_es10_authenticate_error_encode(card->isdr.work, sizeof(card->isdr.work), transaction_id, code, &len);
    if (data == NULL) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    urdos_der_out_raw(out, data, len);
    return URDOS_SW_OK;
}

/* The curve of the CI a key identifier names, when the card holds that CI and its own key and certificates on its curve. */
static uint8_t signing_curve(const urdos_card *card, const urdos_rsp_ci_key *keys, size_t count, urdos_es10_octets id)
{
    uint8_t key[URDOS_PLATFORM_KEY_LEN];
    size_t i;

    for (i = 0u; i < count; i++) {
        if (keys[i].key_id_len == id.length && memcmp(keys[i].key_id, id.data, id.length) == 0) {
            bool held = urdos_rsp_curve_built((urdos_rsp_curve)keys[i].key.curve) && urdos_platform_key_get(card->platform, keys[i].key.curve, key);

            urdos_wipe(key, sizeof(key));
            return held ? keys[i].key.curve : 0u;
        }
    }
    return 0u;
}

/* The eUICC's certificate and the EUM's on a curve, into `buffer`, one behind the other. */
static bool certificates(const urdos_card *card, uint8_t curve, uint8_t *buffer, size_t cap, urdos_es10_octets *euicc, urdos_es10_octets *eum)
{
    size_t euicc_len = 0u;
    size_t eum_len = 0u;
    bool nist = curve == (uint8_t)URDOS_RSP_CURVE_P256;

    if (!urdos_platform_get(card->platform, nist ? URDOS_PLATFORM_CERT_EUICC_NIST : URDOS_PLATFORM_CERT_EUICC_BRP, buffer, cap, &euicc_len) ||
        !urdos_platform_get(card->platform, nist ? URDOS_PLATFORM_CERT_EUM_NIST : URDOS_PLATFORM_CERT_EUM_BRP, &buffer[euicc_len], cap - euicc_len, &eum_len)) {
        return false;
    }
    euicc->data = buffer;
    euicc->length = euicc_len;
    eum->data = &buffer[euicc_len];
    eum->length = eum_len;
    return true;
}

/* The card's signature over `signed_octets` followed by `more`, with its key on the session's curve. */
static bool card_sign(urdos_card *card, const uint8_t *signed_octets, size_t signed_len, const uint8_t *more, size_t more_len,
                      uint8_t signature[URDOS_RSP_SIGNATURE_LEN])
{
    uint8_t key[URDOS_PLATFORM_KEY_LEN];
    bool ok = urdos_platform_key_get(card->platform, session_of(card)->curve, key) &&
              urdos_rsp_sign((urdos_rsp_curve)session_of(card)->curve, key, signed_octets, signed_len, more, more_len, urdos_isdr_blind, card,
                             signature) == URDOS_RSP_OK;

    urdos_wipe(key, sizeof(key));
    return ok;
}

/*
 * What AuthenticateServer does once every verification passed, of either version: the session keeps the transaction,
 * the server's certificate, the address for the result and the curve, and the answer is made and signed.
 */
static urdos_sw authenticate_accept(urdos_card *card, urdos_der_out *out, urdos_es10_octets transaction_id, urdos_es10_octets server_address,
                                    const uint8_t *server_challenge, urdos_es10_octets ctx_params1, const urdos_rsp_certificate *server, uint8_t curve,
                                    bool matching_id)
{
    urdos_rsp_session *s = session_of(card);
    urdos_es10_authenticate_ok ok;
    urdos_es10_signed response;
    urdos_der_out info;
    uint32_t forbidden_pprs;
    uint8_t signature[URDOS_RSP_SIGNATURE_LEN];
    uint8_t *work = card->isdr.work;
    const uint8_t *answer;
    size_t answer_len = 0u;
    size_t used;

    /* What the session keeps: the transaction, the server's certificate, the address for the result, the curve. */
    if (transaction_id.length > sizeof(s->transaction_id) || server_address.length > sizeof(s->address)) {
        urdos_rsp_end(card);
        return authenticate_refused(card, out, transaction_id, URDOS_ES10_AUTHENTICATE_UNDEFINED_ERROR);
    }
    memcpy(s->transaction_id, transaction_id.data, transaction_id.length);
    s->transaction_id_len = (uint8_t)transaction_id.length;
    memcpy(s->address, server_address.data, server_address.length);
    s->address_len = (uint8_t)server_address.length;
    /* SGP.32 v1.3 clause 5.9.6 (page 132) enables immediately only "in case the MatchingID is missing in CtxParams1". */
    urdos_psmo_matching_id(card, matching_id);
    s->dp_auth = *server;
    s->curve = curve;
    /* The response: the certificates and EUICCInfo2 are read into the work buffer, the response is made in the response buffer. */
    memset(&ok, 0, sizeof(ok));
    /* The work buffer: the RAT while the forbidden PPRs are read from it; then the two certificates (two certificates of 1,024 octets each at most are the items' bound; real ones are some 600), then EUICCInfo2, then the CI keys' and the SAS number's scratch. */
    forbidden_pprs = urdos_isdr_forbidden_pprs(card, work, URDOS_ISDR_WORK_MAX);
    if (!certificates(card, curve, work, WORK_CERTIFICATES, &ok.euicc_certificate, &ok.eum_certificate)) {
        urdos_rsp_end(card);
        return authenticate_refused(card, out, transaction_id, URDOS_ES10_AUTHENTICATE_UNDEFINED_ERROR);
    }
    used = ok.euicc_certificate.length + ok.eum_certificate.length;
    urdos_der_out_begin(&info, &work[used], WORK_SCRATCH - used);
    if (!urdos_isdr_euicc_info2(card, &work[WORK_SCRATCH], URDOS_ISDR_WORK_MAX - WORK_SCRATCH, forbidden_pprs, false, &info) ||
        (ok.euicc_info2.data = urdos_der_out_data(&info, &ok.euicc_info2.length)) == NULL) {
        urdos_rsp_end(card);
        return authenticate_refused(card, out, transaction_id, URDOS_ES10_AUTHENTICATE_UNDEFINED_ERROR);
    }
    ok.transaction_id = transaction_id;
    ok.server_address = server_address;
    ok.server_challenge = server_challenge;
    ok.ctx_params1 = ctx_params1;
    ok.signature_length = URDOS_RSP_SIGNATURE_LEN;
    if (!urdos_es10_authenticate_ok_begin(&response, card->isdr.response, sizeof(card->isdr.response), &ok) ||
        !card_sign(card, response.signed_octets, response.signed_length, NULL, 0u, signature) ||
        (answer = urdos_es10_signed_finish(&response, signature, sizeof(signature), &answer_len)) == NULL) {
        urdos_rsp_end(card);
        return authenticate_refused(card, out, transaction_id, URDOS_ES10_AUTHENTICATE_UNDEFINED_ERROR);
    }
    memcpy(s->signature1, signature, sizeof(signature));
    s->state = URDOS_RSP_AUTHENTICATED;
    /* The answer is in the response buffer already: the writer hands it out from there. */
    urdos_der_out_raw(out, answer, answer_len);
    return URDOS_SW_OK;
}

static urdos_sw authenticate_v3(urdos_card *card, const urdos_es10_v3_authenticate *r, urdos_der_out *out);

/* Apart from the v2.7 function, so that its stack does not carry the v3.1 request's reading. */
static bool authenticate_if_v3(urdos_card *card, size_t request_len, urdos_der_out *out, urdos_sw *sw)
{
    urdos_es10_v3_authenticate request;

    if (urdos_es10_v3_authenticate_decode(card->isdr.request, request_len, &request) != URDOS_ES10_FINE || !request.v3) {
        return false;
    }
    *sw = authenticate_v3(card, &request, out);
    return true;
}

/*
 * ---- LoadCRL of SGP.22 v2.7 (clause 5.7.12; E1b) ----
 *
 * The CRL is held to the CI keys the card holds. What it leaves is one record (urdos/crl.h): written in this command's
 * transaction, steps 3 and 4 at once, and on an error in them the earlier record with step 1's time reference.
 */
#define WORK_KEPT 512u
#define WORK_ANSWER (WORK_KEPT + URDOS_CRL_KEPT_LEN)

_Static_assert(URDOS_CRL_KEPT_LEN == 772u, "the platform item CRL_KEPT is 772 octets (urdos/platform.h)");
_Static_assert(URDOS_PLATFORM_CI_RECORD * TRUSTED_MAX <= WORK_KEPT && WORK_ANSWER + 64u <= URDOS_ISDR_WORK_MAX, "the work buffer's parts");

/* The record as the store has it; false when there is none (a card that never had a CRL loaded) or it is not whole. */
static bool kept_get(const urdos_card *card, uint8_t *kept)
{
    size_t len = 0u;

    return urdos_platform_get(card->platform, URDOS_PLATFORM_CRL_KEPT, kept, URDOS_CRL_KEPT_LEN, &len) && len == URDOS_CRL_KEPT_LEN;
}

static bool kept_put(urdos_card *card, const uint8_t *kept)
{
    return urdos_platform_put(card->platform, URDOS_PLATFORM_CRL_KEPT, kept, URDOS_CRL_KEPT_LEN) == URDOS_PLATFORM_OK;
}

urdos_sw urdos_rsp_load_crl(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_rsp_ci_key keys[TRUSTED_MAX];
    urdos_es10_octets crl;
    urdos_crl_loaded loaded;
    urdos_crl_load_result result;
    uint8_t *work = card->isdr.work;
    uint8_t *kept = &work[WORK_KEPT];
    const uint8_t *answer;
    size_t answer_len = 0u;
    size_t count;
    uint64_t time;
    urdos_rsp_span octets;

    if (urdos_es10_load_crl_request_decode(card->isdr.request, request_len, &crl) != URDOS_ES10_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    count = trusted_keys(card, work, URDOS_PLATFORM_CI_RECORD * TRUSTED_MAX, keys, TRUSTED_MAX);
    if (!kept_get(card, kept)) {
        memset(kept, 0, URDOS_CRL_KEPT_LEN);
    }
    octets.data = crl.data;
    octets.len = crl.length;
    result = urdos_crl_load(octets, keys, count, kept, &loaded);
    if (result == URDOS_CRL_LOAD_OK) {
        if (loaded.kept_changed && !kept_put(card, kept)) {
            result = URDOS_CRL_LOAD_UNDEFINED_ERROR;
        }
    } else if (loaded.time_raised) {
        /* "the eUICC SHALL not add any new Certificate entry ..., leave the stored CRL number unchanged, leave the list of processed part numbers unchanged": step 1 stands. */
        time = urdos_crl_kept_time(kept);
        if (!kept_get(card, kept)) {
            memset(kept, 0, URDOS_CRL_KEPT_LEN);
        }
        urdos_crl_kept_set_time(kept, time);
        if (!kept_put(card, kept)) {
            result = URDOS_CRL_LOAD_UNDEFINED_ERROR;
        }
    }
    if (result == URDOS_CRL_LOAD_OK) {
        answer = urdos_es10_load_crl_ok_encode(&work[WORK_ANSWER], URDOS_ISDR_WORK_MAX - WORK_ANSWER, loaded.missing, loaded.missing_count, &answer_len);
    } else {
        answer = urdos_es10_load_crl_error_encode(&work[WORK_ANSWER], URDOS_ISDR_WORK_MAX - WORK_ANSWER, (unsigned)result, &answer_len);
    }
    if (answer == NULL) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    urdos_der_out_raw(out, answer, answer_len);
    return URDOS_SW_OK;
}

/*
 * What LoadCRL left, held against a server's certificate in a session of a version 2 server (v2.7 clause 4.5.2.2:
 * "Not have been revoked", "Not have expired"; clause 4.6.3: "Any certificate with an expiration date that is before
 * the time reference of the last received valid CRL ... SHALL be considered has expired"). The time reference is
 * LoadCRL's, not the lower time reference of version 3 sessions (E1 D5, E1b D10). True when the certificate stands;
 * with nothing loaded, as before LoadCRL was built.
 */
static bool v2_certificate_stands(urdos_card *card, urdos_es10_octets certificate)
{
    urdos_rsp_fields fields;
    urdos_rsp_span span = { certificate.data, certificate.length };
    uint8_t *kept = &card->isdr.work[WORK_KEPT];
    uint64_t time;
    uint64_t not_after;

    if (!kept_get(card, kept)) {
        return true;
    }
    if (!urdos_rsp_certificate_fields(span, &fields)) {
        return false;
    }
    time = urdos_crl_kept_time(kept);
    if (time != 0u && (!urdos_crl_time(fields.not_after, &not_after) || not_after < time)) {
        return false;
    }
    return !urdos_crl_kept_revoked(kept, fields.authority_key_id, fields.serial);
}

urdos_sw urdos_rsp_authenticate_server(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_rsp_session *s = session_of(card);
    urdos_es10_authenticate_request request;
    urdos_rsp_ci_key keys[TRUSTED_MAX];
    urdos_rsp_certificate server;
    urdos_rsp_verdict verdict;
    uint8_t *work = card->isdr.work;
    size_t count;
    uint8_t curve;
    urdos_es10_status status = urdos_es10_authenticate_request_decode(card->isdr.request, request_len, &request);

    /* A request of v2.7 whole goes the v2.7 way; one with a member of v3.1 is a version 3 server's (E1 D1). */
    if (status != URDOS_ES10_FINE || request.extended) {
        urdos_sw sw;

        if (authenticate_if_v3(card, request_len, out, &sw)) {
            return sw;
        }
    }
    if (status != URDOS_ES10_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* "Verify that a RSP session context exists (i.e. 'ES10b.GetUICCChallenge' function has been previously called)." */
    if (s->state != URDOS_RSP_CHALLENGED) {
        return authenticate_refused(card, out, request.transaction_id, URDOS_ES10_AUTHENTICATE_NO_SESSION_CONTEXT);
    }
    count = trusted_keys(card, work, URDOS_PLATFORM_CI_RECORD * TRUSTED_MAX, keys, TRUSTED_MAX);
    /* The server's certificate: CERT.DPauth.ECDSA or CERT.DSauth.ECDSA, issued by a CI the card holds (clause 4.5.2.2). */
    verdict = urdos_rsp_certificate_verify(request.server_certificate.data, request.server_certificate.length, URDOS_RSP_ROLE_DP_AUTH, keys, count, &server);
    if (verdict == URDOS_RSP_ROLE) {
        verdict = urdos_rsp_certificate_verify(request.server_certificate.data, request.server_certificate.length, URDOS_RSP_ROLE_DS_AUTH, keys, count,
                                               &server);
    }
    if (verdict != URDOS_RSP_OK) {
        urdos_rsp_end(card);
        return authenticate_refused(card, out, request.transaction_id, urdos_rsp_authenticate_error(verdict, false));
    }
    /* A344: the server certificate's issuer is the subject of the CI that signed it (Table 9a). */
    {
        urdos_rsp_span certificate = { request.server_certificate.data, request.server_certificate.length };

        if (!top_name_holds(card, keys, count, server.ci, &certificate, 1u)) {
            urdos_rsp_end(card);
            return authenticate_refused(card, out, request.transaction_id, URDOS_ES10_AUTHENTICATE_INVALID_CERTIFICATE);
        }
    }
    /* Clause 4.5.2.2 "Not have been revoked", "Not have expired", with what LoadCRL left (E1b). */
    if (!v2_certificate_stands(card, request.server_certificate)) {
        urdos_rsp_end(card);
        return authenticate_refused(card, out, request.transaction_id, URDOS_ES10_AUTHENTICATE_INVALID_CERTIFICATE);
    }
    verdict = urdos_rsp_signature_verify(&server.key, request.server_signed1.data, request.server_signed1.length, NULL, 0u,
                                         request.server_signature1.data, request.server_signature1.length);
    if (verdict != URDOS_RSP_OK) {
        urdos_rsp_end(card);
        return authenticate_refused(card, out, request.transaction_id, urdos_rsp_authenticate_error(verdict, true));
    }
    if (!urdos_same_octets(request.euicc_challenge, s->challenge, sizeof(s->challenge))) {
        urdos_rsp_end(card);
        return authenticate_refused(card, out, request.transaction_id, URDOS_ES10_AUTHENTICATE_EUICC_CHALLENGE_MISMATCH);
    }
    /* "Verify that euiccCiPKIdToBeUsed is supported and related credentials are available for signing." */
    curve = signing_curve(card, keys, count, request.ci_pkid);
    if (curve == 0u) {
        urdos_rsp_end(card);
        return authenticate_refused(card, out, request.transaction_id, URDOS_ES10_AUTHENTICATE_CI_PK_UNKNOWN);
    }
    return authenticate_accept(card, out, request.transaction_id, request.server_address, request.server_challenge, request.ctx_params1, &server,
                               curve, request.matching_id.data != NULL);
}


/*
 * ---- AuthenticateServer of a version 3 server (SGP.22 v3.1 clause 5.7.13; E1 D1) ----
 *
 * Taken when the request has a member of v3.1 (urdos_es10_v3_authenticate.v3); a request without one is the v2.7
 * function's, unchanged. The verifications in the clause's order; the answer is the v2.7 answer, the card's own
 * chain being Variant O (nextCertInChain is v2.7's eumCertificate, and otherCertsInChain is not sent).
 */
static urdos_sw v3_refused(urdos_card *card, urdos_der_out *out, urdos_es10_octets transaction_id, unsigned code)
{
    const uint8_t *data;
    size_t len = 0u;

    data = urdos_es10_v3_authenticate_error_encode(card->isdr.work, sizeof(card->isdr.work), transaction_id, code, &len);
    if (data == NULL) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    urdos_der_out_raw(out, data, len);
    return URDOS_SW_OK;
}

/* The lower time reference the card holds (urdos/crl.h): 0 before the first. */
static uint64_t ltr_get(const urdos_card *card)
{
    uint8_t octets[8];
    size_t len = 0u;
    uint64_t ltr = 0u;
    size_t i;

    if (urdos_platform_get(card->platform, URDOS_PLATFORM_RSP_LTR, octets, sizeof(octets), &len) && len == sizeof(octets)) {
        for (i = 0u; i < sizeof(octets); i++) {
            ltr = (ltr << 8) | octets[i];
        }
    }
    return ltr;
}

static bool ltr_put(urdos_card *card, uint64_t ltr)
{
    uint8_t octets[8];
    size_t i;

    for (i = 0u; i < sizeof(octets); i++) {
        octets[i] = (uint8_t)(ltr >> (8u * (sizeof(octets) - 1u - i)));
    }
    return urdos_platform_put(card->platform, URDOS_PLATFORM_RSP_LTR, octets, sizeof(octets)) == URDOS_PLATFORM_OK;
}

/* Whether a profile with this ICCID is installed (ctxParamsForDeviceChange: "verify that the Profile identified by the iccid is installed"). */
static bool installed(const urdos_card *card, const uint8_t iccid[URDOS_PROFILE_ICCID_LEN], uint16_t *slot_out)
{
    urdos_profile_about about;
    uint16_t slot;

    for (slot = 0u; slot < card->platform->shape.slots; slot++) {
        if (urdos_platform_profile_about(card->platform, slot, &about) && about.described && memcmp(about.iccid, iccid, URDOS_PROFILE_ICCID_LEN) == 0) {
            if (slot_out != NULL) {
                *slot_out = slot;
            }
            return true;
        }
    }
    return false;
}

static urdos_sw authenticate_v3(urdos_card *card, const urdos_es10_v3_authenticate *r, urdos_der_out *out)
{
    static const uint8_t NOTHING[1] = { 0u };
    urdos_rsp_session *s = session_of(card);
    urdos_rsp_ci_key keys[TRUSTED_MAX];
    urdos_rsp_span chain_octets[1u + URDOS_RSP_CHAIN_OTHERS_MAX];
    urdos_rsp_span leaf = { r->server_certificate.data, r->server_certificate.length };
    urdos_es10_octets empty = { NOTHING, 0u };
    urdos_rsp_chain chain;
    urdos_crl_times times;
    urdos_crl_result times_result;
    urdos_rsp_verdict verdict;
    uint8_t link = URDOS_RSP_LINK_NONE;
    uint8_t curve = 0u;
    size_t count;
    size_t i;
    urdos_sw sw;

    /* "In case of a missing or damaged Transaction ID in the command data, transactionIdError SHALL be reported ... with the transactionId value being empty". */
    if (r->transaction_id.data == NULL) {
        urdos_rsp_end(card);
        return v3_refused(card, out, empty, URDOS_ES10_V3_AUTHENTICATE_TRANSACTION_ID_ERROR);
    }
    if (s->state != URDOS_RSP_CHALLENGED) {
        return v3_refused(card, out, r->transaction_id, URDOS_ES10_AUTHENTICATE_NO_SESSION_CONTEXT);
    }
    count = trusted_keys(card, card->isdr.work, URDOS_PLATFORM_CI_RECORD * TRUSTED_MAX, keys, TRUSTED_MAX);
    /* "Verify the validity of the RSP Server Certificate chain ... Verify that the RSP Server Certificate is either a CERT.DPauth.SIG or a CERT.DSauth.SIG". */
    verdict = urdos_rsp_chain_verify(leaf, r->others, r->others_count, URDOS_RSP_ROLE_DP_AUTH, keys, count, &chain, &link);
    if (verdict == URDOS_RSP_ROLE) {
        verdict = urdos_rsp_chain_verify(leaf, r->others, r->others_count, URDOS_RSP_ROLE_DS_AUTH, keys, count, &chain, &link);
    }
    if (verdict != URDOS_RSP_OK) {
        urdos_rsp_end(card);
        return v3_refused(card, out, r->transaction_id, urdos_rsp_chain_error(verdict, link != URDOS_RSP_LINK_SUBCA));
    }
    /* A344: the top certificate's issuer is the CI's subject (RFC 5280 clause 6.1.3 (a)(4) at the anchor). */
    chain_octets[0] = leaf;
    for (i = 0u; i < r->others_count && i < URDOS_RSP_CHAIN_OTHERS_MAX; i++) {
        chain_octets[1u + i] = r->others[i];
    }
    if (!top_name_holds(card, keys, count, chain.ci, chain_octets, 1u + i)) {
        urdos_rsp_end(card);
        return v3_refused(card, out, r->transaction_id, urdos_rsp_chain_error(URDOS_RSP_MALFORMED, true));
    }
    verdict = urdos_rsp_signature_verify(&chain.leaf.key, r->server_signed1.data, r->server_signed1.length, NULL, 0u, r->server_signature1.data,
                                         r->server_signature1.length);
    if (verdict != URDOS_RSP_OK) {
        urdos_rsp_end(card);
        return v3_refused(card, out, r->transaction_id, urdos_rsp_authenticate_error(verdict, true));
    }
    if (!urdos_same_octets(r->euicc_challenge, s->challenge, sizeof(s->challenge))) {
        urdos_rsp_end(card);
        return v3_refused(card, out, r->transaction_id, URDOS_ES10_AUTHENTICATE_EUICC_CHALLENGE_MISMATCH);
    }
    /*
     * "Verify that the eSIM CA RootCA Public Key Identifier indicated in either euiccCiPKIdToBeUsed or
     * euiccCiPKIdToBeUsedV3 is supported and related credentials are available for signing ... If both values are
     * empty or omitted ... ciPKUnknown". The card's credentials are Variant O's (D1): euiccCiPKIdToBeUsedV3 names
     * none of them.
     */
    if (r->ci_pkid.data != NULL && r->ci_pkid.length > 0u) {
        curve = signing_curve(card, keys, count, r->ci_pkid);
    }
    if (curve == 0u) {
        urdos_rsp_end(card);
        return v3_refused(card, out, r->transaction_id, URDOS_ES10_AUTHENTICATE_CI_PK_UNKNOWN);
    }
    /*
     * The CRLs when the server staples them, and the time window of clause 4.6.3.2 in every session of a version 3
     * server (E1 D5): the lower time reference raised "independently of the result of the time checks".
     */
    chain_octets[0] = leaf;
    for (i = 0u; i < r->others_count; i++) {
        chain_octets[1u + i] = r->others[i];
    }
    memset(&times, 0, sizeof(times));
    times.ltr = ltr_get(card);
    if (r->has_session_context && r->crl_stapling_used) {
        times_result = urdos_crl_staple_check(chain_octets, 1u + r->others_count, r->crls, r->has_crl_list ? r->crl_count : 0u, keys, count, &times);
    } else {
        times_result = urdos_crl_time_check(chain_octets, 1u + r->others_count, &times);
    }
    if (times.ltr_raised && !ltr_put(card, times.ltr)) {
        times_result = URDOS_CRL_UNDEFINED_ERROR;
    }
    if (times_result != URDOS_CRL_OK) {
        urdos_rsp_end(card);
        return v3_refused(card, out, r->transaction_id, times_result);
    }
    /* "If ctxParams1 includes ctxParamsForDeviceChange, verify that the Profile identified by the iccid is installed". */
    if (r->ctx_kind == URDOS_ES10_V3_CTX_DEVICE_CHANGE && !installed(card, r->iccid, NULL)) {
        urdos_rsp_end(card);
        return v3_refused(card, out, r->transaction_id, URDOS_ES10_V3_AUTHENTICATE_INVALID_ICCID);
    }
    sw = authenticate_accept(card, out, r->transaction_id, r->server_address, r->server_challenge, r->ctx_params1, &chain.leaf, curve,
                             r->has_matching_id);
    if (s->state == URDOS_RSP_AUTHENTICATED) {
        s->v3.on = true;
        s->v3.variant = chain.variant;
        s->v3.crl_stapling = r->has_session_context && r->crl_stapling_used;
        s->v3.issuer_key = chain.issuer.key;
        s->v3.issuer_id_len = s->dp_auth.authority_key_id_len;
        memcpy(s->v3.issuer_id, s->dp_auth.authority_key_id, sizeof(s->v3.issuer_id));
        s->v3.window_low = times.window_low;
        s->v3.window_high = times.window_high;
    }
    return sw;
}

/* ---- PrepareDownload (clause 5.7.5) ---- */

static urdos_sw prepare_refused(urdos_card *card, urdos_der_out *out, urdos_es10_octets transaction_id, unsigned code)
{
    const uint8_t *data;
    size_t len = 0u;

    urdos_rsp_end(card);
    data = urdos_es10_prepare_error_encode(card->isdr.work, sizeof(card->isdr.work), transaction_id, code, &len);
    if (data == NULL) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    urdos_der_out_raw(out, data, len);
    return URDOS_SW_OK;
}

static bool same_transaction(const urdos_rsp_session *s, urdos_es10_octets id)
{
    return id.length == s->transaction_id_len && memcmp(id.data, s->transaction_id, id.length) == 0;
}

urdos_sw urdos_rsp_prepare_download(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_rsp_session *s = session_of(card);
    urdos_es10_prepare_request request;
    urdos_es10_prepare_ok ok;
    urdos_es10_signed response;
    urdos_rsp_ci_key keys[TRUSTED_MAX];
    urdos_rsp_certificate binding;
    urdos_rsp_verdict verdict;
    uint8_t object[3u + URDOS_RSP_SIGNATURE_LEN];
    uint8_t signature[URDOS_RSP_SIGNATURE_LEN];
    const uint8_t *signature1;
    size_t signature1_len = 0u;
    const uint8_t *answer;
    size_t answer_len = 0u;
    size_t count;

    if (urdos_es10_prepare_request_decode(card->isdr.request, request_len, &request) != URDOS_ES10_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* A session that has authenticated a server, and the same transaction. */
    if (s->state != URDOS_RSP_AUTHENTICATED) {
        return prepare_refused(card, out, request.transaction_id, URDOS_ES10_DOWNLOAD_NO_SESSION_CONTEXT);
    }
    if (!same_transaction(s, request.transaction_id)) {
        /*
         * SGP.22 v3.1 clause 5.7.5: "In case of the error invalidTransactionId, the transactionId in the
         * PrepareDownloadResponse SHALL be set to the value from the AuthenticateServerRequest" (v2.7 says nothing of
         * it; sweep SGP.22-v3.1-3). The session's copy, before the refusal wipes the session.
         */
        uint8_t kept[URDOS_ES10_TRANSACTION_ID_MAX];
        urdos_es10_octets session_id = { kept, s->transaction_id_len };

        memcpy(kept, s->transaction_id, sizeof(kept));
        return prepare_refused(card, out, session_id, URDOS_ES10_DOWNLOAD_INVALID_TRANSACTION_ID);
    }
    if (s->v3.on && s->v3.variant != (uint8_t)URDOS_RSP_VARIANT_O) {
        /*
         * SGP.22 v3.1 clause 5.7.5: CERT.DPauth.SIG and CERT.DPpb.SIG "are certified by the same certificate (i.e., both
         * certificates contain the same keyIdentifier in authorityKeyIdentifier)": the key that verified the first
         * verifies the second, held to Table 13 with the policies of v3.
         */
        urdos_rsp_ci_key issuer;
        urdos_rsp_span pb = { request.smdp_certificate.data, request.smdp_certificate.length };

        issuer.key_id = s->v3.issuer_id;
        issuer.key_id_len = s->v3.issuer_id_len;
        issuer.key = s->v3.issuer_key;
        verdict = urdos_rsp_leaf_verify(pb, URDOS_RSP_ROLE_DP_PB, (urdos_rsp_variant)s->v3.variant, &issuer, &binding);
        if (verdict == URDOS_RSP_OK) {
            binding.ci = s->dp_auth.ci;
        }
    } else {
        count = trusted_keys(card, card->isdr.work, URDOS_PLATFORM_CI_RECORD * TRUSTED_MAX, keys, TRUSTED_MAX);
        verdict = urdos_rsp_certificate_verify(request.smdp_certificate.data, request.smdp_certificate.length, URDOS_RSP_ROLE_DP_PB, keys, count, &binding);
        /* A344: its issuer is the subject of the CI that signed it. */
        if (verdict == URDOS_RSP_OK) {
            urdos_rsp_span pb = { request.smdp_certificate.data, request.smdp_certificate.length };

            if (!top_name_holds(card, keys, count, binding.ci, &pb, 1u)) {
                verdict = URDOS_RSP_MALFORMED;
            }
        }
    }
    /*
     * A350: clause 5.7.5 (page 327) verifies CERT.DPpb.SIG "as defined in section 4.5.2.2", whose eUICC
     * revocation duty is "as indicated in ES10b.AuthenticateServer, section 5.7.13" (page 250): the CRLs
     * of AuthenticateServer for "each Certificate in the chain" of CERT.DPauth.SIG.
     * PrepareDownloadRequest carries no CRL and the binding certificate is no member of that chain, so no
     * revocation is looked up here; its issuer's key is the one AuthenticateServer held to those CRLs.
     */
    /* Clause 4.6.3.2: CERT.DPpb.SIG is a certificate of the transaction too (E1 D5): inside the window of the session. */
    if (verdict == URDOS_RSP_OK && s->v3.on) {
        urdos_rsp_span pb = { request.smdp_certificate.data, request.smdp_certificate.length };

        if (!urdos_crl_window_holds(pb, s->v3.window_low, s->v3.window_high)) {
            verdict = URDOS_RSP_MALFORMED;
        }
    }
    if (verdict != URDOS_RSP_OK) {
        return prepare_refused(card, out, request.transaction_id, urdos_rsp_download_error(verdict, false));
    }
    /* CERT.DPpb.ECDSA of a version 2 server, with what LoadCRL left (v2.7 clause 4.5.2.2; E1b). */
    if (!s->v3.on && !v2_certificate_stands(card, request.smdp_certificate)) {
        return prepare_refused(card, out, request.transaction_id, URDOS_ES10_DOWNLOAD_INVALID_CERTIFICATE);
    }
    /* smdpSignature2 "SHALL apply on the concatenated data object smdpSigned2 and euiccSignature1". */
    signature1 = urdos_es10_signature_object(object, sizeof(object), s->signature1, sizeof(s->signature1), &signature1_len);
    verdict = (signature1 == NULL) ? URDOS_RSP_NOT_CHECKED
                                   : urdos_rsp_signature_verify(&binding.key, request.smdp_signed2.data, request.smdp_signed2.length, signature1,
                                                                signature1_len, request.smdp_signature2.data, request.smdp_signature2.length);
    if (verdict != URDOS_RSP_OK) {
        return prepare_refused(card, out, request.transaction_id, urdos_rsp_download_error(verdict, true));
    }
    /* "belong to the same entity (i.e. same OID in subjectAltName)" and "trust chain lead to the same GSMA CI certificate". */
    if (!urdos_rsp_same_entity(&s->dp_auth, &binding)) {
        return prepare_refused(card, out, request.transaction_id, URDOS_ES10_DOWNLOAD_INVALID_CERTIFICATE);
    }
    /* "If ccRequiredFlag is set to true in smdpSigned2, then verify that hashCc is present in the request." */
    if (request.cc_required && request.hash_cc == NULL) {
        return prepare_refused(card, out, request.transaction_id, URDOS_ES10_DOWNLOAD_UNDEFINED_ERROR);
    }
    s->dp_pb = binding;
    /*
     * The one-time key pair "using the curve indicated by the Key Parameter Reference Value of CERT.DPpb.ECDSA",
     * unless bppEuiccOtpk names the pair kept for this SM-DP+ (take_kept_pair). The private key is BSI TR-03111
     * v2.1 clause 4.1.1's Algorithm 1 (page 20): a draw of 256 bits, kept when it is in 1 to n - 1, else drawn
     * again. For brainpoolP256r1 n is about 0.664 times 2^256, so a draw misses one time in three: four draws
     * (this card's bound) all missed in 1.27 % of downloads, answered undefinedError. OT_DRAWS_MAX draws all
     * miss with a chance of 0.336^64, about 2^-100; a generator that fails ends it at once.
     */
    if (!take_kept_pair(card, request.bpp_euicc_otpk, binding.key.curve) &&
        !urdos_rsp_one_time_key((urdos_rsp_curve)binding.key.curve, urdos_isdr_blind, card, s->ot_private, s->ot_public)) {
        return prepare_refused(card, out, request.transaction_id, URDOS_ES10_DOWNLOAD_UNDEFINED_ERROR);
    }
    memset(&ok, 0, sizeof(ok));
    ok.transaction_id = request.transaction_id;
    ok.euicc_otpk.data = s->ot_public;
    ok.euicc_otpk.length = sizeof(s->ot_public);
    ok.hash_cc = request.hash_cc;
    ok.signature_length = URDOS_RSP_SIGNATURE_LEN;
    /* euiccSignature2 "SHALL apply on the concatenated data objects euiccSigned2 and smdpSignature2". */
    if (!urdos_es10_prepare_ok_begin(&response, card->isdr.response, sizeof(card->isdr.response), &ok) ||
        !card_sign(card, response.signed_octets, response.signed_length, request.smdp_signature2_object.data, request.smdp_signature2_object.length,
                   signature) ||
        (answer = urdos_es10_signed_finish(&response, signature, sizeof(signature), &answer_len)) == NULL) {
        return prepare_refused(card, out, request.transaction_id, URDOS_ES10_DOWNLOAD_UNDEFINED_ERROR);
    }
    s->state = URDOS_RSP_PREPARED;
    urdos_es10_bpp_begin(&s->bpp, URDOS_ES10_BPP_SEGMENT);
    s->slot = SLOT_NONE;
    urdos_der_out_raw(out, answer, answer_len);
    return URDOS_SW_OK;
}

/* ---- CancelSession (clause 5.7.14) ---- */

urdos_sw urdos_rsp_cancel_session(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_rsp_session *s = session_of(card);
    urdos_es10_cancel_request request;
    urdos_es10_cancel_ok ok;
    urdos_es10_signed response;
    uint8_t signature[URDOS_RSP_SIGNATURE_LEN];
    const uint8_t *answer;
    size_t answer_len = 0u;

    if (urdos_es10_cancel_request_decode(card->isdr.request, request_len, &request) != URDOS_ES10_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* A session that knows a transaction (after AuthenticateServer), the same one, and a reason the type names. */
    if (s->state < URDOS_RSP_AUTHENTICATED || !same_transaction(s, request.transaction_id) || !request.reason_defined) {
        /*
         * SGP.22 v3.1 clause 5.7.14: "If an RSP Session exists where the Transaction ID was not yet provided to the
         * eUICC (i.e., ES10b.GetEUICCChallenge was the only command in the RSP Session): The eUICC SHALL discard the
         * on-going RSP Session" (v2.7 is silent on it; sweep SGP.22-v3.1-4; E1 D7).
         */
        if (s->state == URDOS_RSP_CHALLENGED) {
            urdos_rsp_end(card);
        }
        answer = urdos_es10_cancel_error_encode(card->isdr.work, sizeof(card->isdr.work),
                                                (s->state < URDOS_RSP_AUTHENTICATED || !same_transaction(s, request.transaction_id))
                                                    ? URDOS_ES10_CANCEL_ERROR_INVALID_TRANSACTION_ID
                                                    : URDOS_ES10_CANCEL_ERROR_UNDEFINED_ERROR,
                                                &answer_len);
        if (answer == NULL) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        urdos_der_out_raw(out, answer, answer_len);
        return URDOS_SW_OK;
    }
    memset(&ok, 0, sizeof(ok));
    ok.transaction_id = request.transaction_id;
    ok.smdp_oid.data = s->dp_auth.oid;
    ok.smdp_oid.length = s->dp_auth.oid_len;
    ok.reason = request.reason;
    ok.signature_length = URDOS_RSP_SIGNATURE_LEN;
    if (!urdos_es10_cancel_ok_begin(&response, card->isdr.response, sizeof(card->isdr.response), &ok) ||
        !card_sign(card, response.signed_octets, response.signed_length, NULL, 0u, signature) ||
        (answer = urdos_es10_signed_finish(&response, signature, sizeof(signature), &answer_len)) == NULL) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* "If the CancelSessionReason is 'postponed' or 'timeout', the eUICC MAY store the unused otPK.eUICC.ECKA and otSK.eUICC.ECKA". */
    if (request.reason == (uint8_t)URDOS_ES10_CANCEL_POSTPONED || request.reason == (uint8_t)URDOS_ES10_CANCEL_TIMEOUT) {
        keep_unused_pair(card);
    }
    /* The session is over; an ISD-P that was being installed goes in this command's transaction. */
    urdos_rsp_end(card);
    urdos_der_out_raw(out, answer, answer_len);
    return URDOS_SW_OK;
}

/* ---- the bound profile package (clauses 5.7.6, 2.5.4, 2.5.5) ---- */

bool urdos_rsp_takes(const urdos_card *card, const urdos_command *cmd)
{
    const urdos_rsp_session *s = &card->isdr.session;

    if (cmd->data_len == 0u || card->platform == NULL) {
        return false;
    }
    /* A continuation of a chain the package began. */
    if (cmd->p2 != 0u) {
        return s->chain;
    }
    /*
     * A first block: by its leading tag, so that any other function (CancelSession, a new GetEUICCChallenge) reaches the
     * card in the middle of a download. 'BF36' begins the package; the headers and segments of clause 2.5.5 continue it.
     * They are the package's whether or not a session is there to take them: "If this function is called when there is
     * no RSP session ... the eUICC SHALL return the status words '6A 88' ... or '69 85'" (clause 5.7.6), which the
     * loader answers. No ES10 function's tag begins with one of these octets (each is 'BFxx').
     */
    if (cmd->data_len >= 2u && cmd->data[0] == 0xBFu && cmd->data[1] == 0x36u) {
        return true;
    }
    return cmd->data[0] == 0xA0u || cmd->data[0] == 0xA1u || cmd->data[0] == 0xA2u || cmd->data[0] == 0xA3u || cmd->data[0] == 0x86u ||
           cmd->data[0] == 0x87u || cmd->data[0] == 0x88u;
}

/*
 * The Profile Installation Result (clause 2.5.6), signed, kept among the notifications under the next sequence number,
 * and answered. Success with the ISD-P's AID and the installer's EUICCResponse, or an error of the command and reason
 * Table 4a authorises. "The notificationAddress in the profileInstallationResultData SHALL be set to the serverAddress
 * provided in 'ES10b.AuthenticateServer'."
 */
static urdos_sw result(urdos_card *card, urdos_response *resp, bool success, uint32_t bpp_command, uint32_t reason)
{
    urdos_rsp_session *s = session_of(card);
    urdos_es10_pir pir;
    urdos_profile_about about;
    urdos_der_out data;
    urdos_der_out whole;
    urdos_der_out meta;
    uint8_t signature[URDOS_RSP_SIGNATURE_LEN];
    uint8_t *work = card->isdr.work;
    uint8_t sima[URDOS_INSTALL_RESPONSE_MAX];
    size_t sima_len = 0u;
    const uint8_t *signed_data;
    const uint8_t *answer;
    const uint8_t *metadata;
    size_t signed_len = 0u;
    size_t answer_len = 0u;
    size_t metadata_len = 0u;
    uint32_t seq = 0u;

    memset(&pir, 0, sizeof(pir));
    pir.transaction_id = s->transaction_id;
    pir.transaction_id_len = s->transaction_id_len;
    pir.success = success;
    pir.smdp_oid = s->dp_pb.oid;
    pir.smdp_oid_len = s->dp_pb.oid_len;
    pir.metadata.event = URDOS_ES10_EVENT_INSTALL;
    pir.metadata.iccid = s->has_iccid ? s->iccid : NULL;
    pir.metadata.address = s->address;
    pir.metadata.address_len = s->address_len;
    if (success) {
        if (!urdos_platform_profile_about(card->platform, s->slot, &about)) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        sima_len = urdos_install_response(card->place->install, sima, sizeof(sima));
        pir.aid = about.aid;
        pir.aid_len = URDOS_PROFILE_AID_LEN;
        pir.sima_response = sima;
        pir.sima_response_len = (uint32_t)sima_len;
    } else {
        pir.bpp_command = bpp_command;
        pir.reason = reason;
        if (card->place != NULL && s->slot != SLOT_NONE) {
            sima_len = urdos_install_response(card->place->install, sima, sizeof(sima));
            pir.sima_response = (sima_len != 0u) ? sima : NULL;
            pir.sima_response_len = (uint32_t)sima_len;
        }
    }
    /* "When the eUICC needs to store a new Profile Installation Result, if there is not enough room the eUICC SHALL delete one or more of the previously stored". */
    if (urdos_notify_take_sequence(card->platform, &seq) != URDOS_NOTIFY_OK) {
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    pir.metadata.seq = seq;
    urdos_der_out_begin(&data, work, 768u);
    urdos_es10_pir_data(&data, &pir);
    signed_data = urdos_der_out_data(&data, &signed_len);
    if (signed_data == NULL || !card_sign(card, signed_data, signed_len, NULL, 0u, signature)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    urdos_der_out_begin(&whole, card->isdr.response, sizeof(card->isdr.response));
    urdos_es10_pir_signed(&whole, signed_data, signed_len, signature, sizeof(signature));
    answer = urdos_der_out_data(&whole, &answer_len);
    /* The record's body: the NotificationMetadata, then the result whole (urdos/notify.h). */
    urdos_der_out_begin(&meta, &work[768u], 512u);
    urdos_es10_notification_metadata(&meta, &pir.metadata);
    metadata = urdos_der_out_data(&meta, &metadata_len);
    if (answer == NULL || metadata == NULL || 1280u + metadata_len + answer_len > URDOS_ISDR_WORK_MAX) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    memmove(&work[1280u], metadata, metadata_len);
    memcpy(&work[1280u + metadata_len], answer, answer_len);
    /* The oldest records give way, "beginning with the lowest" (urdos_notify_keep_result). */
    if (urdos_notify_keep_result(card->platform, URDOS_NOTIFY_INSTALLATION_RESULT, seq, URDOS_ES10_EVENT_INSTALL, &work[1280u],
                                 metadata_len + answer_len) != URDOS_NOTIFY_OK) {
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    resp->len = (uint16_t)((answer_len > URDOS_RESPONSE_MAX) ? URDOS_RESPONSE_MAX : answer_len);
    memcpy(resp->buf, answer, resp->len);
    if (answer_len > URDOS_RESPONSE_MAX) {
        urdos_pending_more(card, &answer[URDOS_RESPONSE_MAX], (uint16_t)(answer_len - URDOS_RESPONSE_MAX));
    }
    return URDOS_SW_OK;
}

/* An error result for the segment of `bpp_command`, the session ended, the ISD-P given up in the same transaction. */
static urdos_sw failed(urdos_card *card, urdos_response *resp, uint32_t bpp_command, uint32_t reason)
{
    urdos_sw sw = result(card, resp, false, bpp_command, reason);

    urdos_rsp_end(card);
    return sw;
}

/* InitialiseSecureChannel (clause 5.5.1), in clear: the checks in the clause's order, then the BSP's keys (Annex G). */
static urdos_sw initialise(urdos_card *card, urdos_response *resp, const uint8_t *tlv, size_t len)
{
    urdos_rsp_session *s = session_of(card);
    urdos_es10_initialise_request request;
    uint8_t object[4u + URDOS_RSP_PUBLIC_LEN];
    uint8_t shared[URDOS_RSP_PRIVATE_LEN];
    uint8_t mine[URDOS_RSP_PUBLIC_LEN];
    uint8_t eid[16];
    const uint8_t *otpk;
    size_t otpk_len = 0u;
    size_t eid_len = 0u;
    bool opened;

    if (urdos_es10_initialise_request_decode(tlv, len, &request) != URDOS_ES10_FINE) {
        return failed(card, resp, URDOS_ES10_BPP_INITIALISE_SECURE_CHANNEL, URDOS_ES10_REASON_INCORRECT_INPUT_VALUES);
    }
    /* "The reception of the InitialiseSecureChannel function SHALL be rejected if a secure channel session is already ongoing." */
    if (s->state != URDOS_RSP_PREPARED) {
        return failed(card, resp, URDOS_ES10_BPP_INITIALISE_SECURE_CHANNEL, URDOS_ES10_REASON_UNKNOWN_ERROR);
    }
    /* smdpSign over remoteOpId, transactionId, controlRefTemplate, smdpOtpk and euiccOtpk "as provided earlier". */
    otpk = urdos_es10_otpk_object(object, sizeof(object), s->ot_public, sizeof(s->ot_public), &otpk_len);
    if (otpk == NULL || urdos_rsp_signature_verify(&s->dp_pb.key, request.signed_part.data, request.signed_part.length, otpk, otpk_len,
                                                   request.smdp_sign.data, request.smdp_sign.length) != URDOS_RSP_OK) {
        return failed(card, resp, URDOS_ES10_BPP_INITIALISE_SECURE_CHANNEL, URDOS_ES10_REASON_INVALID_SIGNATURE);
    }
    if (request.reason == URDOS_ES10_REASON_UNSUPPORTED_REMOTE_OPERATION_TYPE) {
        return failed(card, resp, URDOS_ES10_BPP_INITIALISE_SECURE_CHANNEL, request.reason);
    }
    if (!same_transaction(s, request.transaction_id)) {
        return failed(card, resp, URDOS_ES10_BPP_INITIALISE_SECURE_CHANNEL, URDOS_ES10_REASON_INVALID_TRANSACTION_ID);
    }
    if (request.reason != URDOS_ES10_REASON_NONE) {
        return failed(card, resp, URDOS_ES10_BPP_INITIALISE_SECURE_CHANNEL, request.reason);
    }
    opened = urdos_rsp_ecka((urdos_rsp_curve)s->dp_pb.key.curve, s->ot_private, request.smdp_otpk.data, request.smdp_otpk.length, urdos_isdr_blind, card,
                            mine, shared) &&
             urdos_platform_get(card->platform, URDOS_PLATFORM_EID, eid, sizeof(eid), &eid_len) &&
             urdos_bsp_open(&s->bsp, shared, sizeof(shared), request.key_type, request.key_length, request.host_id.data, request.host_id.length, eid,
                            eid_len) == URDOS_BSP_OK;
    urdos_wipe(shared, sizeof(shared));
    /* otSK.EUICC.ECKA has done its one use. */
    urdos_wipe(s->ot_private, sizeof(s->ot_private));
    if (!opened) {
        return failed(card, resp, URDOS_ES10_BPP_INITIALISE_SECURE_CHANNEL, URDOS_ES10_REASON_UNKNOWN_ERROR);
    }
    s->state = URDOS_RSP_LOADING;
    return URDOS_SW_OK;
}

/* The command and reason of a BSP refusal for the segment's function (Table 4a: urdos/bsp.h maps its results). */
static uint32_t bsp_reason(urdos_bsp_result r)
{
    switch (urdos_bsp_error_of(r)) {
    case URDOS_BSP_ERROR_STRUCTURE:
        return URDOS_ES10_REASON_SCP03T_STRUCTURE_ERROR;
    case URDOS_BSP_ERROR_SECURITY:
        return URDOS_ES10_REASON_SCP03T_SECURITY_ERROR;
    case URDOS_BSP_ERROR_INPUT:
        return URDOS_ES10_REASON_INCORRECT_INPUT_VALUES;
    default:
        return URDOS_ES10_REASON_UNKNOWN_ERROR;
    }
}

/*
 * The ErrorReason of a profile element the installer refused: SGP.22 v2.7 clause 2.5.6, Table 4b, "If an error
 * is generated during the processing of a ProfileElement of the eUICC Profile Package a corresponding
 * ErrorReason SHALL be set ... according to the following table" (urdos_es10_pir_reason): not-enough-memory(4)
 * is installFailedDueToInsufficientMemoryForProfile(10), the rest installFailedDueToPEProcessingError(12). The
 * store's fill (tests/test_store_fill.py) ended with '12' and PEStatus not-enough-memory before.
 */
static uint32_t pe_reason(const urdos_install *install)
{
    const urdos_install_report *report = urdos_install_result(install);
    uint32_t reason = URDOS_ES10_REASON_PE_PROCESSING_ERROR;

    if (report != NULL && report->count != 0u && urdos_es10_pir_reason(report->status[report->count - 1u].status, &reason)) {
        return reason;
    }
    return URDOS_ES10_REASON_PE_PROCESSING_ERROR;
}

static uint32_t bsp_reason_or_none(urdos_bsp_result r)
{
    return (r == URDOS_BSP_OK) ? URDOS_ES10_REASON_NONE : bsp_reason(r);
}

/*
 * ConfigureISDP (clause 5.5.2): "Create the ISD-P for the Profile and assign an AID value from the range
 * reserved for ISD-Ps": a free slot (its AID is the slot's), "installing", its file system made in the place
 * the port gave for it, and the installer begun into it. The SM-DP+'s proprietary data is the metadata's.
 */
static uint32_t configure(urdos_card *card, const uint8_t *data, size_t len, urdos_es10_configure_request *request)
{
    urdos_rsp_session *s = session_of(card);
    urdos_install_place *place = card->place;
    uint16_t room;
    uint16_t slot;
    uint8_t state = 0u;
    uint16_t held = 0u;

    if (urdos_es10_configure_request_decode(data, len, request) != URDOS_ES10_FINE) {
        return URDOS_ES10_REASON_INCORRECT_INPUT_VALUES;
    }
    if (request->reason != URDOS_ES10_REASON_NONE) {
        return request->reason;
    }
    if (place == NULL) {
        return URDOS_ES10_REASON_INSUFFICIENT_MEMORY;
    }
    /*
     * The room the new profile is made with is lasting, so what the other file systems' deletions left as
     * gaps (DELETE FILE, RESIZE FILE, SET DATA in the enabled profile; the platform's own) is given back first, as
     * urdos_platform_fits would give it when room ran short; otherwise the profile was made smaller by those pages.
     */
    if (!urdos_platform_reclaim(card->platform)) {
        return URDOS_ES10_REASON_INSUFFICIENT_MEMORY;
    }
    room = urdos_platform_room_pages(card->platform);
    for (slot = 0u; slot < card->platform->shape.slots; slot++) {
        if (!urdos_platform_profile_info(card->platform, slot, &state, &held)) {
            break;
        }
    }
    room = (room > place->entries) ? place->entries : room;
    if (slot == card->platform->shape.slots || room == 0u || urdos_platform_profile_create(card->platform, slot, room) != URDOS_PLATFORM_OK) {
        return URDOS_ES10_REASON_INSUFFICIENT_MEMORY;
    }
    if (urdos_platform_profile_open(card->platform, slot, place->profile, place->table, place->entries) != URDOS_PLATFORM_OK ||
        urdos_fs_format(place->fs, &place->profile->slice.storage, place->nodes, place->secrets, place->objects) != URDOS_FS_OK) {
        urdos_platform_profile_close(place->profile);
        return URDOS_ES10_REASON_INSUFFICIENT_MEMORY;
    }
    urdos_platform_profile_bind(place->profile, place->fs);
    urdos_install_begin_in_place(place->install, place->fs);
    /* The profile's EF UMPC and service tables settled to the card's own description. */
    place->install->features = card->features;
    place->install->platform_fs = &card->platform->fs;
    /* What a PE-Application of the package is loaded with (core/src/sd_load.c). */
    urdos_sd_load_install_apps(card, place->install, slot);
    /* An instance of the resident ARA stores its processData's rules through this. */
    place->install->ara_scratch = card->ara.scratch;
    s->slot = slot;
    return URDOS_ES10_REASON_NONE;
}

/*
 * The Profile Policy Enabler at installation (SGP.22 v2.7 clause 2.9.3.1, Figure 7; clause 5.5.3, "If PPRs are provided in
 * the Profile Metadata: the Profile Owner data object is present and the PPRs are allowed for the Profile Owner"). The
 * owner is one Profile Owner, so its mccMnc has no wildcard ("In this instance the mccMnc field SHALL not specify any
 * wildcard ('E') digits", page 181); each PPR is allowed by a rule of the RAT (urdos_rat_allows, Figure 8); and PPR1 is
 * not allowed while another Operational Profile is installed. The RAT is read into the request buffer, which a package's
 * commands do not use. pprNotAllowed for any of them.
 */
static uint32_t policy_enabler(urdos_card *card, const urdos_es10_profile *profile)
{
    urdos_es10_operator_id owner;
    size_t len = 0u;
    unsigned n;
    unsigned ppr;

    if (!urdos_es10_operator_id_decode(profile->owner, profile->owner_len, &owner)) {
        return URDOS_ES10_REASON_PPR_NOT_ALLOWED;
    }
    for (n = 0u; n < URDOS_ES10_MCC_MNC; n++) {
        if ((owner.mcc_mnc[n] & 0x0Fu) == 0x0Eu || (owner.mcc_mnc[n] >> 4) == 0x0Eu) {
            return URDOS_ES10_REASON_PPR_NOT_ALLOWED;
        }
    }
    if (!urdos_rat_load(card->platform, card->isdr.request, URDOS_ISDR_REQUEST_MAX, &len)) {
        return URDOS_ES10_REASON_PPR_NOT_ALLOWED;
    }
    for (ppr = URDOS_ES10_PPR1; ppr <= URDOS_ES10_PPR2; ppr++) {
        if ((profile->ppr & (1u << ppr)) != 0u && !urdos_rat_allows(card->isdr.request, len, ppr, &owner)) {
            return URDOS_ES10_REASON_PPR_NOT_ALLOWED;
        }
    }
    if ((profile->ppr & (1u << URDOS_ES10_PPR1)) != 0u && urdos_isdr_operational_installed(card, session_of(card)->slot)) {
        return URDOS_ES10_REASON_PPR_NOT_ALLOWED;
    }
    return URDOS_ES10_REASON_NONE;
}

/*
 * StoreMetadata (clause 5.5.3): the codec's checks (the class, the rules), then "The ICCID is different than that of all
 * other installed profiles"; the metadata kept with the ISD-P, the registry's record described.
 */
static uint32_t store_metadata(urdos_card *card, const uint8_t *data, size_t len, const urdos_es10_configure_request *configure_request)
{
    urdos_rsp_session *s = session_of(card);
    urdos_es10_metadata m;
    urdos_profile_about about;
    urdos_enterprise enterprise;
    uint16_t slot;

    urdos_es10_status status = urdos_es10_metadata_decode(data, len, &m);

    /*
     * The ICCID is known once a StoreMetadataRequest has been read, whether or not one of the verifications of clause
     * 5.5.3 then fails: the Profile Installation Result carries it ("Not provided if the Notification reports an error
     * that has happened before ICCID was known by the eUICC, otherwise it SHALL be present", SGP.22 v2.7 clause 2.5.6).
     * A request that does not read as the type gives no ICCID.
     */
    if (status == URDOS_ES10_FINE || status == URDOS_ES10_RESULT) {
        memcpy(s->iccid, m.profile.iccid, sizeof(s->iccid));
        s->has_iccid = true;
    }
    if (status != URDOS_ES10_FINE) {
        return (m.result != URDOS_ES10_REASON_NONE) ? m.result : URDOS_ES10_REASON_INCORRECT_INPUT_VALUES;
    }
    /*
     * SGP.32 v1.3 clause 5.5 (steps 1 and 3, page 120): an Emergency Profile is stored only by an
     * eUICC that supports the Emergency Mechanism and holds none yet; else incorrectInputValues.
     */
    if ((m.profile.present & URDOS_ES10_HAS_ECALL) != 0u && m.profile.ecall && !urdos_emergency_may_store(card, s->slot)) {
        return URDOS_ES10_REASON_INCORRECT_INPUT_VALUES;
    }
    for (slot = 0u; slot < card->platform->shape.slots; slot++) {
        if (slot != s->slot && urdos_platform_profile_about(card->platform, slot, &about) && about.described &&
            memcmp(about.iccid, m.profile.iccid, URDOS_PROFILE_ICCID_LEN) == 0) {
            return URDOS_ES10_REASON_ICCID_ALREADY_EXISTS;
        }
    }
    if ((m.profile.present & URDOS_ES10_HAS_PPR) != 0u && (m.profile.ppr & ((1u << URDOS_ES10_PPR1) | (1u << URDOS_ES10_PPR2))) != 0u) {
        uint32_t reason = policy_enabler(card, &m.profile);

        if (reason != URDOS_ES10_REASON_NONE) {
            return reason;
        }
    }
    /*
     * The Enterprise verifications of SGP.22 v3.1 clause 5.5.3 (page 292; core/src/enterprise.c),
     * for an Enterprise Profile and for one that is none (enterpriseProfilesOnly); an
     * EnterpriseConfiguration that does not read as its type is incorrectInputValues.
     */
    if (m.enterprise != NULL && !urdos_enterprise_decode(m.enterprise, m.enterprise_len, &enterprise)) {
        return URDOS_ES10_REASON_INCORRECT_INPUT_VALUES;
    }
    {
        uint32_t reason = urdos_enterprise_store_check(card, s->slot, (m.enterprise != NULL) ? &enterprise : NULL);

        if (reason != 0u) {
            return reason;
        }
    }
    /*
     * A347: a version 3 peer's StoreMetadata (SGP.22 v3.1 clause 5.5.3, page 292), in the order of the text: "If
     * lprConfiguration is provided in the Profile Metadata: that it and the Device both support the LPA Proxy.
     * Otherwise, the reported error SHALL be lprNotSupported" (no LPA Proxy here); "If an unknown TLV is encountered,
     * the eUICC SHALL report an error unknownTlvInMetadata". A v2 peer's request keeps v2.7's reading: both passed over.
     */
    {
        uint32_t reason = urdos_rsp_v3_metadata_reason(urdos_rsp_peer_v3(s), &m);

        if (reason != URDOS_ES10_REASON_NONE) {
            return reason;
        }
    }
    /*
     * dpProprietaryData of ConfigureISDP (SGP.22 v2.7 clause 5.5.2) is kept with its tag and length, as GetProfilesInfo
     * gives it back; the metadata takes the members of 'B8' (urdos_es10_profile.dp_data).
     */
    if (configure_request != NULL && configure_request->dp_proprietary_data.data != NULL) {
        urdos_der_walk w;
        urdos_der_item item;

        urdos_der_walk_begin(&w, configure_request->dp_proprietary_data.data, configure_request->dp_proprietary_data.length);
        if (!urdos_der_walk_take(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 24u), &item)) {
            return URDOS_ES10_REASON_INCORRECT_INPUT_VALUES;
        }
        m.profile.dp_data = item.value;
        m.profile.dp_data_len = (uint32_t)item.length;
        m.profile.present |= URDOS_ES10_HAS_DP_DATA;
    }
    if (urdos_metadata_store(card->platform, s->slot, &m.profile, s->curve) != URDOS_PLATFORM_OK ||
        urdos_platform_profile_describe(card->platform, s->slot, m.profile.iccid,
                                        ((m.profile.present & URDOS_ES10_HAS_CLASS) != 0u) ? m.profile.profile_class : URDOS_ES10_CLASS_OPERATIONAL,
                                        (uint8_t)m.profile.ppr) != URDOS_PLATFORM_OK ||
        urdos_enterprise_keep(card->platform, s->slot, (m.enterprise != NULL) ? &enterprise : NULL) != URDOS_PLATFORM_OK) {
        return URDOS_ES10_REASON_INSUFFICIENT_MEMORY;
    }
    return URDOS_ES10_REASON_NONE;
}

/* One segment, whole in the work buffer behind the BSP's head. */
/* The files clause 5.5.5 reads: EF ICCID under the MF (TS 102 221 v18.4 clause 13.2), EF IMSI, EF GID1, EF GID2 and EF UST of
 * the USIM (TS 31.102 v19.5 clauses 4.2.2, 4.2.10, 4.2.11, 4.2.8), and the UST services of the two group identifiers (17, 18). */
#define FID_ICCID 0x2FE2u
#define FID_IMSI 0x6F07u
#define FID_GID1 0x6F3Eu
#define FID_GID2 0x6F3Fu
#define SERVICE_GID1 17u
#define SERVICE_GID2 18u

/* A transparent EF's content, whole and no longer than cap; false for a file that is not there or not transparent. */
static bool ef_content(const urdos_fs *fs, urdos_node ef, uint8_t *out, size_t cap, size_t *len)
{
    urdos_file_info info;

    *len = 0u;
    if (ef == URDOS_NODE_NONE || !urdos_fs_info(fs, ef, &info) || info.kind != URDOS_FILE_EF_TRANSPARENT || info.size > cap ||
        !urdos_fs_read(fs, ef, 0u, out, info.size)) {
        return false;
    }
    *len = info.size;
    return true;
}

/* The first octets of EF UST, as many as `cap` (a table is read from its start; a longer one has its other services behind
 * them); none for a file that is not there or not transparent, which is a table where no service is available. */
static size_t ust_head(const urdos_fs *fs, urdos_node ust, uint8_t *out, size_t cap)
{
    urdos_file_info info;
    size_t used;

    if (ust == URDOS_NODE_NONE || !urdos_fs_info(fs, ust, &info) || info.kind != URDOS_FILE_EF_TRANSPARENT) {
        return 0u;
    }
    used = (info.size < cap) ? info.size : cap;
    return urdos_fs_read(fs, ust, 0u, out, used) ? used : 0u;
}

static bool service_available(const uint8_t *ust, size_t ust_len, unsigned service)
{
    size_t at = (service - 1u) / 8u;

    return at < ust_len && (ust[at] & (1u << ((service - 1u) % 8u))) != 0u;
}

/* A group identifier of the profile owner against its EF and its service (the two bullets of clause 5.5.5 on gid1 and gid2):
 * given, the file holds that value (padded with 'FF' after it, the unused octets of a transparent EF) and the service is
 * available; not given, the service is not available. */
static bool gid_reflected(const urdos_fs *fs, urdos_node usim, const uint8_t *gid, size_t gid_len, uint16_t fid, unsigned service,
                          const uint8_t *ust, size_t ust_len)
{
    uint8_t content[URDOS_METADATA_GID_MAX * 4u];
    size_t len;
    size_t i;

    if (gid == NULL) {
        return !service_available(ust, ust_len, service);
    }
    if (!service_available(ust, ust_len, service) || !ef_content(fs, urdos_fs_child(fs, usim, fid), content, sizeof(content), &len) ||
        len < gid_len || memcmp(content, gid, gid_len) != 0) {
        return false;
    }
    for (i = gid_len; i < len; i++) {
        if (content[i] != 0xFFu) {
            return false;
        }
    }
    return true;
}

/* The class StoreMetadata gave the profile ("profileClass ... DEFAULT operational", clause 5.5.3). */
static uint8_t profile_class(const urdos_card *card)
{
    const urdos_rsp_session *s = &card->isdr.session;
    urdos_es10_metadata m;

    return (urdos_es10_metadata_decode(s->metadata, s->metadata_len, &m) == URDOS_ES10_FINE) ? m.profile.profile_class
                                                                                            : URDOS_ES10_CLASS_OPERATIONAL;
}

/*
 * The verifications of LoadProfileElements once the profile is in (SGP.22 v2.7 clause 5.5.5): "the following values
 * provided in the Profile Metadata via "ES8+.StoreMetadata" are reflected in the content of EFs of the Profile". The
 * ICCID of the metadata is EF ICCID's value; with a profileOwner, the profile has EF IMSI, its MCC and MNC are those of
 * mccMnc ("coded as 3GPP TS 24.008": v19.5 Figure 10.5.3, MCC digit 2 and 1, MNC digit 3 and MCC digit 3, MNC digit 2 and 1; MNC digit 3 'F' for a
 * two-digit MNC), and gid1 and gid2 are reflected as gid_reflected says. Any failure is installFailedDueToDataMismatch.
 */
static bool profile_reflects_metadata(const urdos_card *card)
{
    const urdos_rsp_session *s = &card->isdr.session;
    const urdos_fs *fs = card->place->install->fs;
    urdos_es10_metadata m;
    urdos_es10_operator_id owner;
    uint8_t content[URDOS_ES10_ICCID + 2u];
    uint8_t ust[(SERVICE_GID2 + 7u) / 8u];
    size_t len;
    size_t ust_len;
    urdos_node usim = URDOS_NODE_NONE;
    urdos_node adf;
    uint8_t digits[6];

    if (!ef_content(fs, urdos_fs_child(fs, urdos_fs_mf(fs), FID_ICCID), content, sizeof(content), &len) || len != URDOS_ES10_ICCID ||
        memcmp(content, s->iccid, URDOS_ES10_ICCID) != 0) {
        return false;
    }
    if (urdos_es10_metadata_decode(s->metadata, s->metadata_len, &m) != URDOS_ES10_FINE) {
        return false;
    }
    if ((m.profile.present & URDOS_ES10_HAS_OWNER) == 0u) {
        return true;
    }
    if (!urdos_es10_operator_id_decode(m.profile.owner, m.profile.owner_len, &owner)) {
        return false;
    }
    for (adf = urdos_fs_next_adf(fs, URDOS_NODE_NONE); adf != URDOS_NODE_NONE && usim == URDOS_NODE_NONE; adf = urdos_fs_next_adf(fs, adf)) {
        if (urdos_naa_of(fs, adf) == URDOS_NAA_USIM) {
            usim = adf;
        }
    }
    /* "EFIMSI SHALL be present in the Profile": nine octets, the length of the IMSI and its digits, the first after the parity. */
    if (usim == URDOS_NODE_NONE || !ef_content(fs, urdos_fs_child(fs, usim, FID_IMSI), content, sizeof(content), &len) || len != 9u ||
        content[0] < 3u) {
        return false;
    }
    digits[0] = (uint8_t)(content[1] >> 4);
    digits[1] = (uint8_t)(content[2] & 0x0Fu);
    digits[2] = (uint8_t)(content[2] >> 4);
    digits[3] = (uint8_t)(content[3] & 0x0Fu);
    digits[4] = (uint8_t)(content[3] >> 4);
    digits[5] = (uint8_t)(content[4] & 0x0Fu);
    if ((owner.mcc_mnc[0] & 0x0Fu) != digits[0] || (owner.mcc_mnc[0] >> 4) != digits[1] || (owner.mcc_mnc[1] & 0x0Fu) != digits[2] ||
        (owner.mcc_mnc[2] & 0x0Fu) != digits[3] || (owner.mcc_mnc[2] >> 4) != digits[4] ||
        ((owner.mcc_mnc[1] >> 4) != 0x0Fu && (owner.mcc_mnc[1] >> 4) != digits[5])) {
        return false;
    }
    ust_len = ust_head(fs, urdos_fs_child(fs, usim, URDOS_FID_UST), ust, sizeof(ust));
    return gid_reflected(fs, usim, owner.gid1, owner.gid1_len, FID_GID1, SERVICE_GID1, ust, ust_len) &&
           gid_reflected(fs, usim, owner.gid2, owner.gid2_len, FID_GID2, SERVICE_GID2, ust, ust_len);
}

/*
 * The IMSI of a Test USIM (TS 34.108 v15.2 clause 8.3.2.2, page 1027): nine octets, the first 8; then '09 10 10' or '49 24
 * 10' and digits, "subject to the restriction that IMSI mod 1000 (i.e. bytes 7, 8 and 9) lies in one of the following
 * ranges: 063 to 125, 189 to 251, 315 to 377, 441 to 503, 567 to 629, 693 to 755, 819 to 881 or 945 to 999".
 */
static bool test_usim_imsi(const uint8_t imsi[9])
{
    static const uint16_t ranges[8][2] = { { 63u, 125u },  { 189u, 251u }, { 315u, 377u }, { 441u, 503u },
                                           { 567u, 629u }, { 693u, 755u }, { 819u, 881u }, { 945u, 999u } };
    unsigned i;
    unsigned tail;

    if (imsi[0] != 8u || !((imsi[1] == 0x09u && imsi[2] == 0x10u && imsi[3] == 0x10u) || (imsi[1] == 0x49u && imsi[2] == 0x24u && imsi[3] == 0x10u))) {
        return false;
    }
    for (i = 4u; i < 9u; i++) {
        if ((imsi[i] & 0x0Fu) > 9u || (imsi[i] >> 4) > 9u) {
            return false;
        }
    }
    /* Digits 13, 14 and 15: the high half of octet 8, then the low and the high half of octet 9 (TS 31.102 v19.5 clause 4.2.2). */
    tail = 100u * (imsi[7] >> 4) + 10u * (imsi[8] & 0x0Fu) + (imsi[8] >> 4);
    for (i = 0u; i < 8u; i++) {
        if (tail >= ranges[i][0] && tail <= ranges[i][1]) {
            return true;
        }
    }
    return false;
}

/*
 * The keys of a Test Profile (SGP.22 v2.7 clause 5.5.5: "If the Profile is a Test Profile, the eUICC SHALL: Check if the
 * key(s) for network authentication follow the requirements defined in section 2.4.5.3"; clause 2.4.5.3, page 29). Each
 * application's key, a mapped one's through its source (urdos_aka_resolve), is (1) zero in every bit but the lowest 32,
 * (2) '00 01 02 ... 0F', the default K of the Test USIM (TS 34.108 v15.2 clause 8.2), or (3) any value when the
 * algorithm is the Test Algorithm (TS 34.108 clause 8.1.2) or the profile's IMSI is a Test USIM's. "the eUICC SHALL
 * accept keys compliant with (1) and SHOULD accept keys compliant with (2) or (3)": the card accepts all three.
 */
static bool test_profile_keys(const urdos_fs *fs)
{
    static const uint8_t test_usim_k[URDOS_AKA_KEY_LEN] = { 0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
                                                            0x08u, 0x09u, 0x0Au, 0x0Bu, 0x0Cu, 0x0Du, 0x0Eu, 0x0Fu };
    uint8_t parameters[URDOS_AKA_MILENAGE_SIZE];
    uint8_t imsi[9];
    size_t len;
    bool imsi_is_test = false;
    bool ok = true;
    urdos_node adf;

    for (adf = urdos_fs_next_adf(fs, URDOS_NODE_NONE); adf != URDOS_NODE_NONE; adf = urdos_fs_next_adf(fs, adf)) {
        if (urdos_naa_of(fs, adf) == URDOS_NAA_USIM && ef_content(fs, urdos_fs_child(fs, adf, FID_IMSI), imsi, sizeof(imsi), &len) &&
            len == sizeof(imsi) && test_usim_imsi(imsi)) {
            imsi_is_test = true;
        }
    }
    for (adf = urdos_fs_next_adf(fs, URDOS_NODE_NONE); ok && adf != URDOS_NODE_NONE; adf = urdos_fs_next_adf(fs, adf)) {
        urdos_aka_binding binding;
        size_t key_len;
        size_t i;
        bool low_32 = true;

        if (!urdos_aka_resolve(fs, adf, &binding) || binding.info.variant == URDOS_AKA_USIM_TEST || imsi_is_test) {
            continue;
        }
        if (binding.info.size > sizeof(parameters) || !urdos_fs_object_read(fs, binding.key, parameters, binding.info.size)) {
            ok = false;
            break;
        }
        key_len = (binding.info.variant == URDOS_AKA_TUAK && binding.info.size == URDOS_AKA_TUAK_SIZE)
                      ? parameters[URDOS_AKA_TUAK_AT_KEY_LEN]
                      : URDOS_AKA_KEY_LEN;
        if (key_len > binding.info.size || (key_len != 16u && key_len != 32u)) {
            ok = false;
        } else {
            for (i = 0u; i + 4u < key_len; i++) {
                low_32 = low_32 && parameters[i] == 0u;
            }
            ok = low_32 || (key_len == URDOS_AKA_KEY_LEN && memcmp(parameters, test_usim_k, URDOS_AKA_KEY_LEN) == 0);
        }
        urdos_wipe(parameters, sizeof(parameters));
    }
    urdos_wipe(parameters, sizeof(parameters));
    return ok;
}

static urdos_sw segment(urdos_card *card, urdos_response *resp, uint8_t kind, bool sequence_ends, bool package_ends)
{
    urdos_rsp_session *s = session_of(card);
    urdos_bsp_segment plain;
    urdos_bsp_result r;
    uint8_t *buffer = card->isdr.work;
    size_t len = s->segment_len;
    uint32_t command;
    uint32_t reason;

    s->segment_len = 0u;
    if (kind == URDOS_ES10_BPP_INITIALISE) {
        return initialise(card, resp, &buffer[URDOS_BSP_HEAD], len);
    }
    command = (kind == URDOS_ES10_BPP_CONFIGURE)  ? URDOS_ES10_BPP_CONFIGURE_ISDP
              : (kind == URDOS_ES10_BPP_METADATA) ? URDOS_ES10_BPP_STORE_METADATA
              : (kind == URDOS_ES10_BPP_KEYS)     ? URDOS_ES10_BPP_REPLACE_SESSION_KEYS
                                                  : URDOS_ES10_BPP_LOAD_PROFILE_ELEMENTS;
    if (s->state != URDOS_RSP_LOADING) {
        return failed(card, resp, command, URDOS_ES10_REASON_UNKNOWN_ERROR);
    }
    r = urdos_bsp_unprotect(&s->bsp, buffer, URDOS_BSP_HEAD + len, &plain);
    if (r != URDOS_BSP_OK) {
        return failed(card, resp, command, bsp_reason(r));
    }
    switch (kind) {
    case URDOS_ES10_BPP_CONFIGURE:
        reason = configure(card, plain.data, plain.len, &s->configure);
        /* The proprietary data of ConfigureISDP stays with the session until StoreMetadata (they come in this order). */
        if (reason == URDOS_ES10_REASON_NONE && s->configure.dp_proprietary_data.data != NULL) {
            memcpy(s->dp_data, s->configure.dp_proprietary_data.data, s->configure.dp_proprietary_data.length);
            s->configure.dp_proprietary_data.data = s->dp_data;
        }
        break;
    case URDOS_ES10_BPP_METADATA:
        /*
         * The sequence of '88' carries StoreMetadataRequest in one TLV or over several, each "containing the remainder
         * of StoreMetadata if one '88' TLV is not able to contain the whole data structure" (SGP.22 v2.7 clause 2.5.4,
         * Table 4): the plaintexts are joined, and the request is read when the sequence ends.
         */
        if (s->slot == SLOT_NONE) {
            reason = URDOS_ES10_REASON_UNKNOWN_ERROR;
        } else if (plain.len > (size_t)URDOS_RSP_METADATA_MAX - s->metadata_len) {
            reason = URDOS_ES10_REASON_INSUFFICIENT_MEMORY;
        } else {
            memcpy(&s->metadata[s->metadata_len], plain.data, plain.len);
            s->metadata_len = (uint16_t)(s->metadata_len + plain.len);
            reason = sequence_ends ? store_metadata(card, s->metadata, s->metadata_len, &s->configure) : URDOS_ES10_REASON_NONE;
        }
        break;
    case URDOS_ES10_BPP_KEYS: {
        urdos_es10_replace_request keys;

        reason = (urdos_es10_replace_request_decode(plain.data, plain.len, &keys) != URDOS_ES10_FINE)
                     ? URDOS_ES10_REASON_INCORRECT_INPUT_VALUES
                     : bsp_reason_or_none(urdos_bsp_replace_keys(&s->bsp, keys.initial_mac_chaining_value.data, keys.initial_mac_chaining_value.length,
                                                                 keys.ppk_enc.data, keys.ppk_enc.length, keys.ppk_cmac.data, keys.ppk_cmac.length));
        urdos_wipe(plain.data, plain.len);
        break;
    }
    default:
        reason = (s->slot == SLOT_NONE || !s->has_iccid) ? URDOS_ES10_REASON_UNKNOWN_ERROR
                 : urdos_install_feed(card->place->install, plain.data, plain.len) ? URDOS_ES10_REASON_NONE
                                                                                  : pe_reason(card->place->install);
        break;
    }
    if (reason != URDOS_ES10_REASON_NONE) {
        return failed(card, resp, command, reason);
    }
    if (!package_ends) {
        return URDOS_SW_OK;
    }
    /* "The Profile Installation Result SHALL be created by the eUICC after the execution of the last TLVs of the BPP." */
    if (kind != URDOS_ES10_BPP_PROFILE) {
        return failed(card, resp, URDOS_ES10_BPP_LOAD_PROFILE_ELEMENTS, URDOS_ES10_REASON_PE_PROCESSING_ERROR);
    }
    if (!urdos_install_finish(card->place->install)) {
        return failed(card, resp, URDOS_ES10_BPP_LOAD_PROFILE_ELEMENTS, pe_reason(card->place->install));
    }
    if (!profile_reflects_metadata(card)) {
        return failed(card, resp, URDOS_ES10_BPP_LOAD_PROFILE_ELEMENTS, URDOS_ES10_REASON_DATA_MISMATCH);
    }
    if (profile_class(card) == URDOS_ES10_CLASS_TEST && !test_profile_keys(card->place->install->fs)) {
        return failed(card, resp, URDOS_ES10_BPP_LOAD_PROFILE_ELEMENTS, URDOS_ES10_REASON_INVALID_NAA_KEY);
    }
    if (urdos_platform_profile_set_state(card->platform, s->slot, URDOS_PROFILE_DISABLED) != URDOS_PLATFORM_OK) {
        return failed(card, resp, URDOS_ES10_BPP_LOAD_PROFILE_ELEMENTS, URDOS_ES10_REASON_UNKNOWN_ERROR);
    }
    /*
     * SGP.32 v1.3 clause 5.9.15: ImmediateEnable asks that "the previous ES10 function was an ES10b.LoadBoundProfilePackage"
     * and that "immediate enabling was granted for the newly installed Profile" (clause 2.9.2): recorded now, while the
     * session still has its SM-DP+'s OID and address (core/src/psmo.c). A storage that refuses dooms the transaction there.
     */
    (void)urdos_psmo_installed(card, s->slot);
    {
        urdos_sw sw = result(card, resp, true, 0u, URDOS_ES10_REASON_NONE);
        unsigned made = 0u;

        /*
         * The Other Notifications of the installation: "When the Profile Management Operation indicated in the
         * Notification Configuration Information is successfully performed, the eUICC SHALL generate and store a
         * Notification" (SGP.22 v2.7 clause 3.5, page 114); the Profile Installation Result is the other type,
         * made first (SGP.23 v1.14's #R_RETRIEVE_NOTIF_IN1_IN1_PIR lists it before the Install Notification).
         * One that cannot be stored dooms the command's transaction: the download did not happen ('64 00').
         */
        if (sw == URDOS_SW_OK && urdos_notify_generate(card->platform, s->slot, URDOS_ES10_EVENT_INSTALL, card->isdr.request,
                                                       sizeof(card->isdr.request), urdos_isdr_blind, card, &made) != URDOS_NOTIFY_OK) {
            urdos_tx_doom(&card->platform->tx);
        }
        urdos_platform_profile_close(card->place->profile);
        s->state = URDOS_RSP_IDLE;
        urdos_rsp_end(card);
        return sw;
    }
}

urdos_sw urdos_rsp_load_command(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_rsp_session *s = session_of(card);
    urdos_es10_bpp_command part;
    urdos_es10_bpp_status status;
    bool last = (cmd->p1 & P1_LAST_BLOCK) != 0u;

    /* "If this function is called when there is no RSP session ... the eUICC SHALL return the status words '6A 88' or '69 85'." */
    if (s->state != URDOS_RSP_PREPARED && s->state != URDOS_RSP_LOADING) {
        s->chain = false;
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    status = urdos_es10_bpp_feed(&s->bpp, cmd->data, cmd->data_len, cmd->p2, last, &part);
    if (status == URDOS_ES10_BPP_UNEXPECTED) {
        /* Clause 3.1.5: a segment whose leading tag is not the one due does not end the download. */
        s->chain = false;
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (status != URDOS_ES10_BPP_FINE) {
        s->chain = false;
        return URDOS_SW_INCORRECT_DATA;
    }
    s->chain = !last;
    if (part.segment == URDOS_ES10_BPP_NO_SEGMENT || part.length == 0u) {
        return URDOS_SW_OK;
    }
    if (part.at == 0u) {
        s->segment_len = 0u;
    }
    if (part.whole_length > SEGMENT_MAX || (size_t)s->segment_len + part.length > SEGMENT_MAX) {
        return failed(card, resp, URDOS_ES10_BPP_LOAD_PROFILE_ELEMENTS, URDOS_ES10_REASON_SCP03T_STRUCTURE_ERROR);
    }
    memcpy(&card->isdr.work[URDOS_BSP_HEAD + s->segment_len], part.data, part.length);
    s->segment_len = (uint16_t)(s->segment_len + part.length);
    if (!part.ends) {
        return URDOS_SW_OK;
    }
    return segment(card, resp, part.segment, part.sequence_ends, part.package_ends);
}

/*
 * ---- the ES10 functions of SGP.22 v3.1 (clauses 5.7.24, 5.7.26 to 5.7.29) ----
 *
 * Each verifies a server's signature with the key of the certificate AuthenticateServer verified, over the signed part
 * and the data object of the card's own signature behind it (euiccSignature1, or euiccSignature3 for
 * VerifyDeviceChange), then the transaction. The clauses' errors are a NULL or an INTEGER; a request that is not DER
 * or not the type is '6A 80' (clause 5.7.2).
 */
#define V3_INVALID_SIGNATURE 2u
#define V3_DISALLOWED_BY_POLICY 3u
#define V3_NO_SESSION 4u
#define V3_INVALID_TRANSACTION_ID 5u
#define V3_UNSUPPORTED_CRT_VALUES 6u
#define V3_INVALID_DATA 7u
#define V3_PROFILE_NOT_IN_DISABLED_STATE 8u
#define V3_UNDEFINED_ERROR 127u

/* The server's signature over the signed part and the card's signature object; then the transaction. 0 when both hold. */
static unsigned v3_verified(urdos_rsp_session *s, const urdos_es10_v3_signed_request *r, const uint8_t *card_signature)
{
    uint8_t object[3u + URDOS_RSP_SIGNATURE_LEN];
    const uint8_t *signature_object;
    size_t object_len = 0u;

    signature_object = urdos_es10_signature_object(object, sizeof(object), card_signature, URDOS_RSP_SIGNATURE_LEN, &object_len);
    if (signature_object == NULL) {
        return V3_UNDEFINED_ERROR;
    }
    if (urdos_rsp_signature_verify(&s->dp_auth.key, r->signed_part.data, r->signed_part.length, signature_object, object_len, r->signature.data,
                                   r->signature.length) != URDOS_RSP_OK) {
        return V3_INVALID_SIGNATURE;
    }
    return same_transaction(s, r->transaction_id) ? 0u : V3_INVALID_TRANSACTION_ID;
}

/* VerifySmdsResponse, VerifySmdpResponse, VerifyProfileRecovery: the same steps, by a server of its kind; the session ends "in both cases". */
static urdos_sw v3_verify(urdos_card *card, size_t request_len, urdos_der_out *out, uint32_t tag_number, uint8_t role)
{
    urdos_rsp_session *s = session_of(card);
    urdos_es10_v3_signed_request request;
    unsigned code;

    if (urdos_es10_v3_signed_decode(tag_number, card->isdr.request, request_len, &request) != URDOS_ES10_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* "Verify that the SM-DS [SM-DP+] has been previously authenticated. Otherwise ... noSession". */
    code = (s->state == URDOS_RSP_AUTHENTICATED && s->dp_auth.role == role) ? v3_verified(s, &request, s->signature1) : V3_NO_SESSION;
    urdos_rsp_end(card);
    return urdos_es10_v3_verify_answer(out, tag_number, code) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

urdos_sw urdos_rsp_verify_smds_response(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    return v3_verify(card, request_len, out, 0x45u, (uint8_t)URDOS_RSP_ROLE_DS_AUTH);
}

urdos_sw urdos_rsp_verify_smdp_response(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    return v3_verify(card, request_len, out, 0x60u, (uint8_t)URDOS_RSP_ROLE_DP_AUTH);
}

urdos_sw urdos_rsp_verify_profile_recovery(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    return v3_verify(card, request_len, out, 0x62u, (uint8_t)URDOS_RSP_ROLE_DP_AUTH);
}

/*
 * PrepareDeviceChange (clause 5.7.26). The card takes encrypted Device Change data (encryptedDeviceChangeDataSupport,
 * clause 5.7.8): "generate a new one-time KA key pair (otSK.EUICC.KAeac, otPK.EUICC.KAeac) using the parameters
 * indicated by the subjectPublicKeyInfo.algorithmIdentifier.parameters field of the CERT.DPauth.SIG, and attach
 * otSK.EUICC.KAeac to the RSP Session". The pair is the session's one-time pair (ot_private, ot_public, RAM only):
 * a session of Device Change downloads nothing, and the pair goes with the session (urdos_rsp_end) or with its one use
 * in VerifyDeviceChange.
 */
urdos_sw urdos_rsp_prepare_device_change(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_rsp_session *s = session_of(card);
    urdos_es10_v3_signed_request request;
    urdos_es10_signed response;
    uint8_t kept[URDOS_ES10_TRANSACTION_ID_MAX];
    urdos_es10_octets session_id = { kept, 0u };
    uint8_t signature[URDOS_RSP_SIGNATURE_LEN];
    const uint8_t *answer;
    size_t answer_len = 0u;
    unsigned code;

    if (urdos_es10_v3_signed_decode(0x4Du, card->isdr.request, request_len, &request) != URDOS_ES10_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    code = (s->state == URDOS_RSP_AUTHENTICATED && s->dp_auth.role == (uint8_t)URDOS_RSP_ROLE_DP_AUTH) ? v3_verified(s, &request, s->signature1)
                                                                                                       : V3_NO_SESSION;
    if (code != 0u) {
        /* "In case of the error invalidTransactionId, the transactionId ... SHALL be set to the value from the AuthenticateServerRequest". */
        memcpy(kept, s->transaction_id, sizeof(kept));
        session_id.length = s->transaction_id_len;
        urdos_rsp_end(card);
        return urdos_es10_v3_prepare_dc_error(out, (code == V3_INVALID_TRANSACTION_ID) ? session_id : request.transaction_id,
                                              (code == V3_NO_SESSION) ? URDOS_ES10_DOWNLOAD_NO_SESSION_CONTEXT : code)
                   ? URDOS_SW_OK
                   : URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* The draw is BSI TR-03111 v2.1 clause 4.1.1's Algorithm 1, as PrepareDownload's (urdos_rsp_one_time_key). */
    if (!urdos_rsp_one_time_key((urdos_rsp_curve)s->dp_auth.key.curve, urdos_isdr_blind, card, s->ot_private, s->ot_public)) {
        urdos_rsp_end(card);
        return urdos_es10_v3_prepare_dc_error(out, request.transaction_id, URDOS_ES10_DOWNLOAD_UNDEFINED_ERROR) ? URDOS_SW_OK
                                                                                                                : URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* "euiccSignature3 SHALL be created on the concatenated data objects euiccSigned3 and smdpSignature4". */
    if (!urdos_es10_v3_prepare_dc_ok_begin(&response, card->isdr.response, sizeof(card->isdr.response), request.transaction_id, s->ot_public,
                                           sizeof(s->ot_public), request.hash_cc, URDOS_RSP_SIGNATURE_LEN) ||
        !card_sign(card, response.signed_octets, response.signed_length, request.signature_object.data, request.signature_object.length, signature) ||
        (answer = urdos_es10_signed_finish(&response, signature, sizeof(signature), &answer_len)) == NULL) {
        urdos_rsp_end(card);
        return urdos_es10_v3_prepare_dc_error(out, request.transaction_id, URDOS_ES10_DOWNLOAD_UNDEFINED_ERROR) ? URDOS_SW_OK
                                                                                                                : URDOS_SW_TECHNICAL_PROBLEM;
    }
    memcpy(s->v3.signature3, signature, sizeof(signature));
    s->v3.dc_prepared = true;
    urdos_der_out_raw(out, answer, answer_len);
    return URDOS_SW_OK;
}

/*
 * The encrypted Device Change data of VerifyDeviceChange (clause 5.7.27), unprotected: the Control Reference Template
 * against the values of the clause ("When AES-128 is selected by the SM-DP+, keyType SHALL contain value '88' and keyLen
 * SHALL contain '10'"; SM4 has no place on this card), else unsupportedCrtValues; then the session keys of clause
 * 2.6.4.2 from otPK.DP.KAeac and otSK.EUICC.KAeac (SharedInfo the template's key type and length, the hostId and the
 * EID, each with its length: the BSP's, urdos/bsp.h), and each '87' of sequenceOf87 in its order as a segment of
 * clause 2.6.4.4 (the counter from 1, the MAC chained from the initial chaining value), its plaintext put behind the
 * one before. "On any failure during the processing of sequenceOf87, an invalidData error SHALL be returned": a key
 * that is no point, a segment that does not unprotect, a tag other than '87', no segment, more than `plain_cap`.
 * `work` holds one segment with the BSP's head in front (URDOS_RSP_DC_WORK). 0 when the plaintext is in `plain`.
 */
unsigned urdos_rsp_dc_unprotect(uint8_t curve, const uint8_t ot_private[URDOS_RSP_PRIVATE_LEN], const urdos_es10_v3_signed_request *r, const uint8_t *eid,
                                size_t eid_len, urdos_bytes_source *blind, void *blind_context, uint8_t *work, size_t work_len, uint8_t *plain,
                                size_t plain_cap, size_t *plain_len)
{
    uint8_t shared[URDOS_RSP_PRIVATE_LEN];
    uint8_t mine[URDOS_RSP_PUBLIC_LEN];
    urdos_bsp bsp;
    urdos_bsp_segment segment;
    urdos_der_item item;
    size_t at = 0u;
    size_t len = 0u;
    unsigned code = 0u;
    unsigned count = 0u;
    urdos_der_in_status status;

    *plain_len = 0u;
    if (r->key_type != URDOS_BSP_KEY_TYPE_AES || r->key_length != URDOS_BSP_KEY_LEN) {
        return V3_UNSUPPORTED_CRT_VALUES;
    }
    memset(&bsp, 0, sizeof(bsp));
    if (work == NULL || work_len < URDOS_RSP_DC_WORK || plain == NULL ||
        !urdos_rsp_ecka((urdos_rsp_curve)curve, ot_private, r->smdp_otpk.data, r->smdp_otpk.length, blind, blind_context, mine, shared)) {
        return V3_INVALID_DATA;
    }
    if (urdos_bsp_open(&bsp, shared, sizeof(shared), r->key_type, r->key_length, r->host_id.data, r->host_id.length, eid, eid_len) != URDOS_BSP_OK) {
        code = V3_INVALID_DATA;
    }
    urdos_wipe(shared, sizeof(shared));
    while (code == 0u && (status = urdos_der_in_next(r->segments.data, r->segments.length, &at, &item)) != URDOS_DER_IN_END) {
        if (status != URDOS_DER_IN_ITEM || item.whole_length > URDOS_BSP_SEGMENT_MAX) {
            code = V3_INVALID_DATA;
            break;
        }
        memcpy(&work[URDOS_BSP_HEAD], item.whole, item.whole_length);
        if (urdos_bsp_unprotect(&bsp, work, URDOS_BSP_HEAD + item.whole_length, &segment) != URDOS_BSP_OK || segment.tag != URDOS_BSP_TAG_CIPHERED ||
            segment.len > plain_cap - len) {
            code = V3_INVALID_DATA;
        } else {
            memcpy(&plain[len], segment.data, segment.len);
            len += segment.len;
            count++;
        }
        urdos_wipe(work, URDOS_BSP_HEAD + item.whole_length);
    }
    urdos_bsp_close(&bsp);
    if (code == 0u && count == 0u) {
        code = V3_INVALID_DATA;
    }
    if (code != 0u) {
        urdos_wipe(plain, len);
        return code;
    }
    *plain_len = len;
    return 0u;
}

/*
 * What the plaintext of sequenceOf87 is: "the deviceChangeData TLVs" (clause 3.11.1 step 3a), the "protected TLV of
 * DeviceChangeData" (clause 5.7.27). The pages name no tag; three readings are taken, which cannot be mistaken for
 * one another as each begins with its own tag: the TLV of the alternative deviceChangeData [0] ('A0'), the TLV of the
 * type DeviceChangeData ('30'), or its members alone (the first is the iccid, '5A'). The members are put at `members`.
 */
static bool dc_members(const uint8_t *plain, size_t len, urdos_es10_octets *members)
{
    urdos_der_item item;

    if (len > 0u && (plain[0] == 0xA0u || plain[0] == 0x30u)) {
        urdos_der_tag tag = (plain[0] == 0xA0u) ? URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0u) : URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, 16u);

        if (urdos_der_in_whole(plain, len, tag, &item) != URDOS_DER_FITS) {
            return false;
        }
        members->data = item.value;
        members->length = item.length;
        return true;
    }
    members->data = plain;
    members->length = len;
    return true;
}

/* VerifyDeviceChange's encrypted alternative: the plaintext's members moved to the request buffer and decoded there. */
static unsigned dc_decrypted(urdos_card *card, urdos_rsp_session *s, urdos_es10_v3_signed_request *r)
{
    uint8_t eid[URDOS_BSP_EID_LEN];
    uint8_t *plain = &card->isdr.work[URDOS_RSP_DC_WORK];
    urdos_es10_octets members;
    size_t eid_len = 0u;
    size_t len = 0u;
    unsigned code;

    if (!urdos_platform_get(card->platform, URDOS_PLATFORM_EID, eid, sizeof(eid), &eid_len)) {
        return V3_UNDEFINED_ERROR;
    }
    /*
     * otSK.EUICC.KAeac stays with the session until it is discarded (urdos_rsp_end wipes it): "Discard the RSP Session,
     * except if the eUICC returns profileNotInDisabledState", and the LPA "MAY disable the target Profile and retry".
     */
    code = urdos_rsp_dc_unprotect(s->dp_auth.key.curve, s->ot_private, r, eid, eid_len, urdos_isdr_blind, card, card->isdr.work, URDOS_RSP_DC_WORK,
                                  plain, URDOS_ISDR_WORK_MAX - URDOS_RSP_DC_WORK, &len);
    if (code != 0u) {
        return code;
    }
    /* The request is read and verified; its buffer takes the members, which the answer returns ("containing DeviceChangeData TLV"). */
    if (!dc_members(plain, len, &members) || members.length > sizeof(card->isdr.request)) {
        code = V3_INVALID_DATA;
    } else {
        memmove(card->isdr.request, members.data, members.length);
        code = (urdos_es10_v3_device_change_data_decode(card->isdr.request, members.length, r) == URDOS_ES10_FINE) ? 0u : V3_INVALID_DATA;
    }
    urdos_wipe(plain, len);
    return code;
}

/*
 * VerifyDeviceChange (clause 5.7.27). The Delete Notifications of the profile's metadata are made here as DeleteProfile
 * makes them; with deleteNotificationForDcSupport and notificationAddress, the one to notificationAddress is made last
 * (urdos_notify_generate_last).
 */
urdos_sw urdos_rsp_verify_device_change(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_rsp_session *s = session_of(card);
    urdos_es10_v3_signed_request request;
    urdos_profile_about about;
    uint16_t slot = 0u;
    unsigned made = 0u;
    unsigned code;

    if (urdos_es10_v3_signed_decode(0x4Bu, card->isdr.request, request_len, &request) != URDOS_ES10_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* "Verify that ES10b.PrepareDeviceChange was called before in this RSP Session. Otherwise ... noSession". */
    code = s->v3.dc_prepared ? v3_verified(s, &request, s->v3.signature3) : V3_NO_SESSION;
    if (code == 0u && request.encrypted) {
        /* "Generate the session keys ... Perform decryption and MAC verification of sequenceOf87 data object with the session key." */
        code = dc_decrypted(card, s, &request);
    }
    if (code == 0u && request.delete_old_profile) {
        if (!installed(card, request.iccid, &slot) || !urdos_platform_profile_about(card->platform, slot, &about)) {
            code = V3_UNDEFINED_ERROR;
        } else if (about.state != (uint8_t)URDOS_PROFILE_DISABLED) {
            /* "Discard the RSP Session, except if the eUICC returns profileNotInDisabledState". */
            return urdos_es10_v3_device_change_answer(out, NULL, V3_PROFILE_NOT_IN_DISABLED_STATE) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
        } else if ((about.ppr & URDOS_ES10_BIT(URDOS_ES10_PPR2)) != 0u) {
            code = V3_DISALLOWED_BY_POLICY;
        } else if ((request.delete_notification_support && request.notification_address.data != NULL && request.notification_address.length > 0u
                        ? urdos_notify_generate_last(card->platform, slot, URDOS_ES10_EVENT_DELETE, request.notification_address.data,
                                                     (uint32_t)request.notification_address.length, card->isdr.work, sizeof(card->isdr.work),
                                                     urdos_isdr_blind, card, &made)
                        : urdos_notify_generate(card->platform, slot, URDOS_ES10_EVENT_DELETE, card->isdr.work, sizeof(card->isdr.work),
                                                urdos_isdr_blind, card, &made)) != URDOS_NOTIFY_OK ||
                   urdos_platform_profile_drop(card->platform, slot) != URDOS_PLATFORM_OK) {
            /* "If the Profile could not be deleted for any other reason, undefinedError SHALL be returned." */
            code = V3_UNDEFINED_ERROR;
        }
    }
    urdos_rsp_end(card);
    /* "Return verifyDeviceChangeData containing DeviceChangeData TLV": the request's own, which the request buffer still holds. */
    return urdos_es10_v3_device_change_answer(out, &request.device_change_data, code) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

uint32_t urdos_rsp_v3_metadata_reason(bool v3_peer, const urdos_es10_metadata *m)
{
    if (!v3_peer) {
        return URDOS_ES10_REASON_NONE;
    }
    if (m->has_lpr) {
        return URDOS_ES10_REASON_LPR_NOT_SUPPORTED;
    }
    return m->extended ? URDOS_ES10_REASON_UNKNOWN_TLV_IN_METADATA : URDOS_ES10_REASON_NONE;
}

bool urdos_rsp_peer_v3(const struct urdos_rsp_session *session)
{
    return session != NULL && session->state >= (uint8_t)URDOS_RSP_AUTHENTICATED && session->v3.on;
}
