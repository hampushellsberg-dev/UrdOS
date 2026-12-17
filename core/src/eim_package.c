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
 * UrdOS: LoadEuiccPackage ('BF51', GSMA SGP.32 v1.3 clause 5.9.1, the structures of
 * clauses 2.11.1.1 and 2.11.2.1), the eUICC's part of the eIM's packages (urdos/eim.h).
 *
 * The checks in the order of clause 5.9.1: the eimId known, the size, the eIM's signature, the EID, the counter. The
 * first two failures and a signature that does not verify are answered euiccPackageErrorUnsigned, the EID and the
 * counter euiccPackageErrorSigned; none of them takes a sequence number, keeps anything or writes the counter
 * ("The unsigned and signed eUICC Package error results ... are not kept by the eUICC", clause 2.11.2.1). Then the
 * operations one after the other through their executors, the result signed with the card's key under the next
 * sequence number, kept among the notifications, and the counter set last, all of it in the one transaction of the
 * command: "after a power cut all of it is undone, the counter with it" (clause 5.9.1, page 125).
 *
 * The buffers of a package: card->isdr.request holds the package, and every operation, the eimId and the
 * eimTransactionId point into it; card->isdr.results is the run's scratch, where each result's content lies
 * until the result is signed; card->isdr.work takes the eIM's entry at the checks and an executor's reads during
 * an operation, never anything that outlives it; card->isdr.response is the output, with trial encodings at its
 * free front. ProfileRollback's basis is the one thing of a package that outlives it: kept on the platform.
 */
#include <string.h>

#include "eim_package.h"
#include "urdos/emergency.h"
#include "internal.h"
#include "psmo.h"
#include "urdos/ipae.h"
#include "urdos/ipae_ext.h"
#include "urdos/eim.h"
#include "urdos/emergency.h"
#include "urdos/notify.h"
#include "urdos/platform.h"
#include "urdos/rsp_pki.h"
#include "urdos/wipe.h"

#include "mbedtls/ecp.h"

#define TAG_SEQUENCE URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE)
#define TAG_INTEGER URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_INTEGER)
#define TAG_OID URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_OBJECT_IDENTIFIER)
/* ITU-T X.680 (02/2021) clause 8.4, Table 1: the bit string type is universal 3. */
#define TAG_BIT_STRING URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 3u)
/* RFC 5280 clause 4.1: version [0] EXPLICIT, ahead of the serial number. */
#define TAG_VERSION URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0u)

/* RFC 5480 clause 2.1.1: id-ecPublicKey { 1 2 840 10045 2 1 }, the contents of the OBJECT IDENTIFIER. */
static const uint8_t ID_EC_PUBLIC_KEY[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x02u, 0x01u };
/* RFC 5480 clause 2.1.1.1: secp256r1 { 1 2 840 10045 3 1 7 }. */
static const uint8_t SECP256R1[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x03u, 0x01u, 0x07u };
/* RFC 5639 clause 4.1: brainpoolP256r1 { 1 3 36 3 3 2 8 1 1 7 }. */
static const uint8_t BRAINPOOL_P256R1[] = { 0x2Bu, 0x24u, 0x03u, 0x03u, 0x02u, 0x08u, 0x01u, 0x01u, 0x07u };

/* The event octet of a kept result names nothing (urdos/notify.h); it is the first one. */
#define RESULT_EVENT URDOS_ES10_EVENT_INSTALL
/* The CI records the platform holds at the most (URDOS_PLATFORM_CI_KEYS). */
#define CI_RECORDS_MAX 4u

/*
 * ProfileRollback's basis (URDOS_PLATFORM_FILE_EIM_ROLLBACK): a version, the eIM's index, the counterValue and the
 * sequence number of the result (4 each, big-endian), whether an eimTransactionId was there and its length, the eimId's
 * length (2), the number of results; per result its kind, its code, with_data, the token (4) and its content's length
 * (2); then the eimId, the eimTransactionId and the contents in the results' order.
 */
#define BASIS_VERSION 1u
#define BASIS_HEAD 15u
#define BASIS_RESULT 9u

/* How the card signs for one eIM: the curve of its key, and the associationToken data object behind the data. */
typedef struct {
    uint8_t curve; /* 0 while none is found */
    uint8_t token_object[URDOS_EIM_TOKEN_OBJECT_MAX];
    size_t token_object_len;
} signer;

/* What the checks found that the answers need. */
typedef struct {
    urdos_eim_package package;
    uint8_t index;   /* the eIM's entry */
    bool with_token; /* an associationToken is configured for the eIM */
    uint32_t token;
    uint32_t stored_counter;
    signer sign;
} checked;

static bool same_oid(const urdos_der_item *item, const uint8_t *oid, size_t len)
{
    return item->tag == TAG_OID && item->length == len && memcmp(item->value, oid, len) == 0;
}

/*
 * A compressed ECPoint ('02' or '03' and X, SEC 1 v2 clause 2.3.4) as the uncompressed one the card computes on: Y the
 * square root of X^3 + aX + b of the parity the first octet gives, the result checked to be a point of the curve (a key
 * off the curve verifies nothing). RFC 5480 clause 2.2: "the uncompressed form MUST be supported ... the compressed
 * form MAY be supported"; SGP.32 v1.3 clause 2.6.4.3 codes the eIM's key "as defined in RFC 5480" (row r10).
 */
#define COMPRESSED_LEN (1u + URDOS_RSP_PRIVATE_LEN)

static bool decompress(uint8_t curve, const uint8_t compressed[COMPRESSED_LEN], uint8_t point[URDOS_RSP_PUBLIC_LEN])
{
    mbedtls_ecp_group group;
    mbedtls_ecp_point q;
    size_t len = 0u;
    bool ok;

    if (compressed[0] != 0x02u && compressed[0] != 0x03u) {
        return false;
    }
    mbedtls_ecp_group_init(&group);
    mbedtls_ecp_point_init(&q);
    ok = mbedtls_ecp_group_load(&group, (curve == (uint8_t)URDOS_RSP_CURVE_P256) ? MBEDTLS_ECP_DP_SECP256R1 : MBEDTLS_ECP_DP_BP256R1) == 0 &&
         mbedtls_ecp_point_read_binary(&group, &q, compressed, COMPRESSED_LEN) == 0 && mbedtls_ecp_check_pubkey(&group, &q) == 0 &&
         mbedtls_ecp_point_write_binary(&group, &q, MBEDTLS_ECP_PF_UNCOMPRESSED, &len, point, URDOS_RSP_PUBLIC_LEN) == 0 &&
         len == URDOS_RSP_PUBLIC_LEN;
    mbedtls_ecp_point_free(&q);
    mbedtls_ecp_group_free(&group);
    return ok;
}

/*
 * The key of a SubjectPublicKeyInfo's content (RFC 5480 clause 2): AlgorithmIdentifier { id-ecPublicKey, namedCurve }
 * and the subjectPublicKey, a BIT STRING of no unused bit around the ECPoint, uncompressed ('04', X, Y) or compressed
 * ('02' or '03', X; decompress above).
 */
static bool key_of_spki(const uint8_t *content, size_t len, urdos_rsp_public_key *key)
{
    urdos_der_walk walk;
    urdos_der_walk parameters;
    urdos_der_item algorithm;
    urdos_der_item bits;
    urdos_der_item item;

    urdos_der_walk_begin(&walk, content, len);
    if (!urdos_der_walk_take(&walk, TAG_SEQUENCE, &algorithm) || !urdos_der_walk_take(&walk, TAG_BIT_STRING, &bits) ||
        walk.state != URDOS_DER_IN_END) {
        return false;
    }
    urdos_der_walk_begin(&parameters, algorithm.value, algorithm.length);
    if (!urdos_der_walk_take(&parameters, TAG_OID, &item) || !same_oid(&item, ID_EC_PUBLIC_KEY, sizeof(ID_EC_PUBLIC_KEY)) ||
        !urdos_der_walk_take(&parameters, TAG_OID, &item) || parameters.state != URDOS_DER_IN_END) {
        return false;
    }
    if (same_oid(&item, SECP256R1, sizeof(SECP256R1))) {
        key->curve = (uint8_t)URDOS_RSP_CURVE_P256;
    } else if (same_oid(&item, BRAINPOOL_P256R1, sizeof(BRAINPOOL_P256R1))) {
        key->curve = (uint8_t)URDOS_RSP_CURVE_BRAINPOOL_P256R1;
    } else {
        return false;
    }
    /* "the uncompressed form is indicated by 0x04" (RFC 5480 clause 2.2), behind the BIT STRING's octet of unused bits. */
    if (bits.length == 1u + COMPRESSED_LEN && bits.value[0] == 0u) {
        return decompress(key->curve, &bits.value[1], key->point);
    }
    if (bits.length != 1u + URDOS_RSP_PUBLIC_LEN || bits.value[0] != 0u || bits.value[1] != 0x04u) {
        return false;
    }
    memcpy(key->point, &bits.value[1], URDOS_RSP_PUBLIC_LEN);
    return true;
}

/*
 * The key of a Certificate's content (RFC 5280 clause 4.1): tbsCertificate's subjectPublicKeyInfo, behind the version,
 * the serial number, the signature's algorithm, the issuer, the validity and the subject. The certificate is not
 * verified here: it was taken when the eIM was added (SGP.32 v1.3 clause 5.9.1 asks for "the public key of the
 * Associated eIM").
 */
static bool key_of_certificate(const uint8_t *content, size_t len, urdos_rsp_public_key *key)
{
    static const urdos_der_tag before_key[] = { TAG_INTEGER, TAG_SEQUENCE, TAG_SEQUENCE, TAG_SEQUENCE, TAG_SEQUENCE };
    urdos_der_walk walk;
    urdos_der_walk tbs;
    urdos_der_item item;
    size_t i;

    urdos_der_walk_begin(&walk, content, len);
    if (!urdos_der_walk_take(&walk, TAG_SEQUENCE, &item)) {
        return false;
    }
    urdos_der_walk_begin(&tbs, item.value, item.length);
    (void)urdos_der_walk_take(&tbs, TAG_VERSION, &item);
    for (i = 0u; i < sizeof(before_key) / sizeof(before_key[0]); i++) {
        if (!urdos_der_walk_take(&tbs, before_key[i], &item)) {
            return false;
        }
    }
    return urdos_der_walk_take(&tbs, TAG_SEQUENCE, &item) && key_of_spki(item.value, item.length, key);
}

/* eimPublicKeyData of the eIM's configuration (clause 2.11.1.1.1): eimPublicKey or eimCertificate. */
static bool eim_key(const urdos_eim_config *config, urdos_rsp_public_key *key)
{
    if (config->key.data == NULL) {
        return false;
    }
    if (config->key_kind == (uint8_t)URDOS_EIM_KEY_PUBLIC) {
        return key_of_spki(config->key.data, config->key.length, key);
    }
    return config->key_kind == (uint8_t)URDOS_EIM_KEY_CERTIFICATE && key_of_certificate(config->key.data, config->key.length, key);
}

/*
 * The curve of SK.EUICC.ECDSA the result is signed with: "the SK.EUICC.ECDSA chaining back to the CI public key
 * identified by the euiccCiPKId of the eIM Configuration Data", and without one "the first entry of
 * euiccCiPKIdListForSigning in eUICCInfo2" (clauses 5.9.1 and 2.11.1.1.1), which on this card is the CI records in
 * their order (core/src/isdr.c, ci_keys). 0 when the card holds no such CI or no key on its curve.
 */
static uint8_t signing_curve(const urdos_card *card, const urdos_eim_octets *ci_pkid)
{
    uint8_t records[CI_RECORDS_MAX * URDOS_PLATFORM_CI_RECORD];
    uint8_t key[URDOS_PLATFORM_KEY_LEN];
    size_t len = 0u;
    size_t i;
    uint8_t curve = 0u;

    if (!urdos_platform_get(card->platform, URDOS_PLATFORM_CI_KEYS, records, sizeof(records), &len) || len % URDOS_PLATFORM_CI_RECORD != 0u) {
        return 0u;
    }
    for (i = 0u; i < len / URDOS_PLATFORM_CI_RECORD && curve == 0u; i++) {
        const uint8_t *record = &records[i * URDOS_PLATFORM_CI_RECORD];
        size_t id_len = (record[1] <= 20u) ? record[1] : 20u;

        if (ci_pkid->data == NULL || (ci_pkid->length == id_len && memcmp(ci_pkid->data, &record[2], id_len) == 0)) {
            curve = record[0];
        }
    }
    if (curve == 0u || !urdos_rsp_curve_built((urdos_rsp_curve)curve) || !urdos_platform_key_get(card->platform, curve, key)) {
        curve = 0u;
    }
    urdos_wipe(key, sizeof(key));
    return curve;
}

/* The card's signature over `data` and the associationToken data object behind it (clause 2.11.2.1). */
static bool card_sign(urdos_card *card, const signer *s, const uint8_t *data, size_t len, uint8_t signature[URDOS_RSP_SIGNATURE_LEN])
{
    uint8_t key[URDOS_PLATFORM_KEY_LEN];
    bool ok = urdos_platform_key_get(card->platform, s->curve, key) &&
              urdos_rsp_sign((urdos_rsp_curve)s->curve, key, data, len, s->token_object, s->token_object_len, urdos_isdr_blind, card,
                             signature) == URDOS_RSP_OK;

    urdos_wipe(key, sizeof(key));
    return ok;
}

/* euiccPackageErrorUnsigned: "containing the eimId received in the euiccPackageSigned", and the eimTransactionId (clause 2.11.2.1). */
static urdos_sw unsigned_error(urdos_der_out *out, const checked *c, bool with_token, uint8_t code)
{
    urdos_eim_error_unsigned(out, &c->package.eim_id, &c->package.transaction_id, with_token, c->token, code);
    return URDOS_SW_OK;
}

/*
 * euiccPackageErrorSigned. The counterValue is the package's, as clause 2.11.1.1 has the eUICC return it ("the same
 * eimId, eimTransactionId and counterValue"): one the card cannot hold as a number goes back as its octets came, up to
 * URDOS_EIM_COUNTER_ECHO_MAX of them (any 64-bit value); a longer one, which no eIM sends, as the one stored.
 */
static urdos_sw signed_error(urdos_card *card, urdos_der_out *out, const checked *c, uint8_t code)
{
    urdos_eim_answer answer;
    urdos_eim_signing signing;
    uint8_t signature[URDOS_RSP_SIGNATURE_LEN];

    memset(&answer, 0, sizeof(answer));
    answer.eim_id = c->package.eim_id;
    answer.counter = (c->package.counter_state == (uint8_t)URDOS_EIM_INTEGER_VALUE) ? c->package.counter : c->stored_counter;
    if (c->package.counter_state != (uint8_t)URDOS_EIM_INTEGER_VALUE && c->package.counter_octets.length <= URDOS_EIM_COUNTER_ECHO_MAX) {
        answer.counter_octets = c->package.counter_octets;
    }
    answer.transaction_id = c->package.transaction_id;
    urdos_eim_error_data(out, &answer, code, URDOS_RSP_SIGNATURE_LEN, &signing);
    if (!out->ok || !card_sign(card, &c->sign, signing.data, signing.length, signature)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    urdos_eim_signed_finish(out, &signing, signature);
    return out->ok ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

/* The associationToken data object of an eIM: '84 01 00' when none is configured (clauses 2.11.1.1 and 2.11.2.1). */
static bool token_object_of(signer *s, bool with_token, uint32_t token)
{
    urdos_der_out w;
    const uint8_t *object;
    size_t len = 0u;

    urdos_der_out_begin(&w, s->token_object, sizeof(s->token_object));
    urdos_eim_token_object(&w, with_token, token);
    object = urdos_der_out_data(&w, &len);
    if (object == NULL) {
        return false;
    }
    memmove(s->token_object, object, len);
    s->token_object_len = len;
    return true;
}

/* The transaction cannot stand: what the package changed goes with it, the counter included (clause 5.9.1). */
static urdos_sw undone(urdos_card *card, urdos_sw sw)
{
    urdos_tx_doom(&card->platform->tx);
    return sw;
}

/*
 * The signed result: "the next (not used) value of the sequence number" taken ("Increment
 * the sequence number in eUICC storage by 1"), the data signed, and the whole "kept by the
 * eUICC ... until explicitly deleted by the IPA"; with no room "the eUICC SHALL return the
 * signed eUICC Package Result to the IPA without storing it" (clauses 5.9.1 and 2.11.2.1).
 */
static urdos_sw issue(urdos_card *card, const signer *s, urdos_eim_answer *answer, urdos_der_out *out)
{
    urdos_eim_signing signing;
    uint8_t signature[URDOS_RSP_SIGNATURE_LEN];
    urdos_notify_result kept;
    const uint8_t *data;
    size_t len = 0u;

    if (urdos_notify_take_sequence(card->platform, &answer->seq_number) != URDOS_NOTIFY_OK) {
        return undone(card, URDOS_SW_EXEC_MEMORY_UNCHANGED);
    }
    urdos_eim_result_data(out, answer, URDOS_RSP_SIGNATURE_LEN, &signing);
    if (!out->ok || !card_sign(card, s, signing.data, signing.length, signature)) {
        return undone(card, URDOS_SW_TECHNICAL_PROBLEM);
    }
    urdos_eim_signed_finish(out, &signing, signature);
    data = urdos_der_out_data(out, &len);
    if (data == NULL || len > URDOS_EIM_PACKAGE_RESULT_MAX) {
        return undone(card, URDOS_SW_TECHNICAL_PROBLEM);
    }
    /*
     * Room made first, the lowest numbers giving way (SGP.32 v1.3 clause 2.11.2.1, page 40); FULL once nothing is left to
     * give up: the result goes to the IPA "without storing it".
     */
    kept = urdos_notify_keep_result(card->platform, URDOS_NOTIFY_PACKAGE_RESULT, answer->seq_number, RESULT_EVENT, data, len);
    if (kept != URDOS_NOTIFY_OK && kept != URDOS_NOTIFY_FULL) {
        return undone(card, URDOS_SW_EXEC_MEMORY_UNCHANGED);
    }
    return URDOS_SW_OK;
}

/* The results the list makes: one for each item that reads, and one more for an item that does not (its processingTerminated). */
static size_t operations_in(const urdos_eim_package *package)
{
    urdos_der_item item;
    size_t at = 0u;
    size_t count = 0u;
    urdos_der_in_status next;

    while ((next = urdos_der_in_next(package->operations.data, package->operations.length, &at, &item)) == URDOS_DER_IN_ITEM) {
        count++;
    }
    return (next == URDOS_DER_IN_END) ? count : count + 1u;
}

/* The answer of the package with these results, under `seq` (the number of the result that is kept is taken by issue()). */
static void answer_of(urdos_eim_answer *answer, const checked *c, const urdos_eim_result *results, size_t count, uint32_t seq)
{
    memset(answer, 0, sizeof(*answer));
    answer->eim_id = c->package.eim_id;
    answer->counter = c->package.counter;
    answer->transaction_id = c->package.transaction_id;
    answer->seq_number = seq;
    answer->results = results;
    answer->count = count;
}

/*
 * Whether the result with these results, and the room for the operations still to come, stays within `bound`: written
 * whole into the free front of the output's buffer, its signature room left zero, then dropped. The sequence number is
 * taken at its largest.
 */
static bool fits(const urdos_der_out *out, size_t bound, const checked *c, const urdos_eim_result *results, size_t count, size_t still)
{
    /* `still` counts the RollbackProfileResult a granted rollback may put behind the results (clause 5.9.16). */
    urdos_der_out trial;
    urdos_eim_answer answer;
    urdos_eim_signing signing;
    size_t len = 0u;
    size_t room = (out->at < bound) ? out->at : bound;
    size_t reserve = still * URDOS_EIM_SMALL_RESULT_MAX + URDOS_EIM_RESULT_HEADS_GROWTH;

    if (room <= reserve) {
        return false;
    }
    answer_of(&answer, c, results, count, 0xFFFFFFFFu);
    urdos_der_out_begin(&trial, out->buffer, room - reserve);
    urdos_eim_result_data(&trial, &answer, URDOS_RSP_SIGNATURE_LEN, &signing);
    urdos_eim_signed_finish(&trial, &signing, NULL);
    return urdos_der_out_data(&trial, &len) != NULL;
}

static void terminated(urdos_eim_result *result, uint8_t code)
{
    memset(result, 0, sizeof(*result));
    result->kind = (uint8_t)URDOS_EIM_RESULT_PROCESSING_TERMINATED;
    result->code = code;
}

/* The executors that hand out a list in run.scratch: what only they can make too long (URDOS_EIM_SMALL_RESULT_MAX). */
static bool lists(uint16_t kind)
{
    return kind == (uint16_t)URDOS_EIM_PSMO_LIST_PROFILE_INFO || kind == (uint16_t)URDOS_EIM_PSMO_GET_RAT || kind == (uint16_t)URDOS_EIM_ECO_LIST_EIM;
}

/*
 * The checks of clause 5.9.1, pages 123 and 124, up to the counter. True, with nothing written: the package runs. False:
 * the answer is in `out` with `*sw`, or is `*sw` alone, and nothing was written to the storage.
 */
static bool checks(urdos_card *card, size_t request_len, urdos_der_out *out, checked *c, urdos_sw *sw)
{
    urdos_eim_stored stored;
    urdos_rsp_public_key key;
    uint8_t eid[URDOS_EIM_EID];
    size_t len = 0u;

    memset(c, 0, sizeof(*c));
    if (urdos_eim_decode_package(card->isdr.request, request_len, &c->package) != URDOS_EIM_FINE) {
        *sw = URDOS_SW_INCORRECT_DATA;
        return false;
    }
    /* "If the eimId is unknown, the eUICC SHALL return an unsigned eUICC Package error result ... containing the eimId." */
    if (!urdos_eim_config_find(card->platform, c->package.eim_id.data, c->package.eim_id.length, &c->index)) {
        *sw = unsigned_error(out, c, false, 0u);
        return false;
    }
    /* The entry's octets go into the work buffer; what the package needs of them is copied out before the operations run. */
    if (!urdos_eim_config_read(card->platform, c->index, &stored, card->isdr.work, sizeof(card->isdr.work))) {
        *sw = unsigned_error(out, c, false, URDOS_EIM_PACKAGE_UNSIGNED_ERROR_UNDEFINED_ERROR);
        return false;
    }
    c->with_token = stored.config.token_state == (uint8_t)URDOS_EIM_INTEGER_VALUE;
    c->token = c->with_token ? stored.config.token : 0u;
    c->stored_counter = (stored.config.counter_state == (uint8_t)URDOS_EIM_INTEGER_VALUE) ? stored.config.counter : 0u;
    /* "If the euiccPackageRequest size exceeds the eUICC capacity ... the sizeOverflow error code". */
    if (operations_in(&c->package) > URDOS_EIM_PACKAGE_OPERATIONS_MAX) {
        *sw = unsigned_error(out, c, c->with_token, URDOS_EIM_PACKAGE_UNSIGNED_ERROR_SIZE_OVERFLOW);
        return false;
    }
    /*
     * "Verify the eimSignature created upon euiccPackageSigned concatenated with associationToken ... If no association
     * token is configured for the eIM, the associationToken data object SHALL be used with the value set to zero"; an
     * invalid one is answered unsigned, "If and only if an association token is configured for the eIM" with it.
     */
    if (!token_object_of(&c->sign, c->with_token, c->token)) {
        *sw = URDOS_SW_TECHNICAL_PROBLEM;
        return false;
    }
    if (!eim_key(&stored.config, &key) ||
        urdos_rsp_signature_verify(&key, c->package.signed_octets.data, c->package.signed_octets.length, c->sign.token_object,
                                   c->sign.token_object_len, c->package.signature.data, c->package.signature.length) != URDOS_RSP_OK) {
        *sw = unsigned_error(out, c, c->with_token, 0u);
        return false;
    }
    /* Every answer from here on is signed: without the card's key for this eIM there is none. */
    c->sign.curve = signing_curve(card, &stored.config.ci_pkid);
    if (c->sign.curve == 0u) {
        *sw = unsigned_error(out, c, c->with_token, URDOS_EIM_PACKAGE_UNSIGNED_ERROR_UNDEFINED_ERROR);
        return false;
    }
    /* "Verify that the eidValue in euiccPackageSigned matches its own EID ... the invalidEid error code." */
    if (!urdos_platform_get(card->platform, URDOS_PLATFORM_EID, eid, sizeof(eid), &len) || len != sizeof(eid) ||
        memcmp(eid, c->package.eid, sizeof(eid)) != 0) {
        *sw = signed_error(card, out, c, URDOS_EIM_PACKAGE_ERROR_INVALID_EID);
        return false;
    }
    /*
     * "The eUICC SHALL return the error code counterValueOutOfRange in case the counterValue exceeds the maximum value
     * supported by the eUICC" (clause 2.11.1.1.1); then "Verify that the counterValue ... is greater than the counter
     * value stored ... the replayError error code".
     */
    /*
     * A negative counter does not exceed any maximum, and is never "greater than the counter value stored" (clause
     * 5.9.1): replayError. Only one above what the card holds is counterValueOutOfRange.
     */
    if (c->package.counter_state != (uint8_t)URDOS_EIM_INTEGER_VALUE) {
        bool negative = c->package.counter_octets.length >= 1u && (c->package.counter_octets.data[0] & 0x80u) != 0u;

        *sw = signed_error(card, out, c, negative ? URDOS_EIM_PACKAGE_ERROR_REPLAY_ERROR : URDOS_EIM_PACKAGE_ERROR_COUNTER_VALUE_OUT_OF_RANGE);
        return false;
    }
    if (c->package.counter <= c->stored_counter) {
        *sw = signed_error(card, out, c, URDOS_EIM_PACKAGE_ERROR_REPLAY_ERROR);
        return false;
    }
    /*
     * "When the Emergency Profile is enabled, the eUICC SHALL reject any EuiccPackageRequest ... with
     * the error codes ecallActive" (SGP.32 v1.3 clause 2.11.2.1, page 43), signed as its type is.
     */
    if (urdos_emergency_active(card)) {
        *sw = signed_error(card, out, c, URDOS_EIM_PACKAGE_ERROR_ECALL_ACTIVE);
        return false;
    }
    return true;
}

static void put32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* The basis in the format beside BASIS_VERSION. A list of eIMs (an eCO's) is never in a package that grants a rollback. */
urdos_platform_error urdos_eim_rollback_basis_keep(urdos_card *card, const urdos_eim_answer *answer, uint8_t index)
{
    uint8_t head[BASIS_HEAD + BASIS_RESULT * URDOS_EIM_PACKAGE_OPERATIONS_MAX];
    size_t total;
    size_t at;
    size_t i;
    urdos_platform_error error;

    if (answer->count > URDOS_EIM_PACKAGE_OPERATIONS_MAX || answer->eim_id.length > 0xFFFFu || answer->transaction_id.length > 0xFFu) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    head[0] = BASIS_VERSION;
    head[1] = index;
    put32(&head[2], answer->counter);
    put32(&head[6], answer->seq_number);
    head[10] = (answer->transaction_id.data != NULL) ? 1u : 0u;
    head[11] = (uint8_t)answer->transaction_id.length;
    head[12] = (uint8_t)(answer->eim_id.length >> 8);
    head[13] = (uint8_t)answer->eim_id.length;
    head[14] = (uint8_t)answer->count;
    total = BASIS_HEAD + BASIS_RESULT * answer->count + answer->eim_id.length + answer->transaction_id.length;
    for (i = 0u; i < answer->count; i++) {
        const urdos_eim_result *r = &answer->results[i];
        uint8_t *row = &head[BASIS_HEAD + BASIS_RESULT * i];

        if (r->eims != NULL || r->eim_count != 0u || r->content.length > 0xFFFFu) {
            return URDOS_PLATFORM_ERR_PARAMETER;
        }
        row[0] = r->kind;
        row[1] = r->code;
        row[2] = r->with_data ? 1u : 0u;
        put32(&row[3], r->token);
        row[7] = (uint8_t)(r->content.length >> 8);
        row[8] = (uint8_t)r->content.length;
        total += r->content.length;
    }
    if (total > URDOS_ISDR_RESULTS_MAX) {
        return URDOS_PLATFORM_ERR_FULL;
    }
    error = urdos_platform_file_resize(card->platform, URDOS_PLATFORM_FILE_EIM_ROLLBACK, (uint32_t)total);
    if (error != URDOS_PLATFORM_OK) {
        return error;
    }
    at = BASIS_HEAD + BASIS_RESULT * answer->count;
    if (urdos_platform_file_write(card->platform, URDOS_PLATFORM_FILE_EIM_ROLLBACK, 0u, head, at) != URDOS_PLATFORM_OK ||
        urdos_platform_file_write(card->platform, URDOS_PLATFORM_FILE_EIM_ROLLBACK, (uint32_t)at, answer->eim_id.data, answer->eim_id.length) !=
            URDOS_PLATFORM_OK) {
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    at += answer->eim_id.length;
    if (answer->transaction_id.length > 0u &&
        urdos_platform_file_write(card->platform, URDOS_PLATFORM_FILE_EIM_ROLLBACK, (uint32_t)at, answer->transaction_id.data,
                                  answer->transaction_id.length) != URDOS_PLATFORM_OK) {
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    at += answer->transaction_id.length;
    for (i = 0u; i < answer->count; i++) {
        const urdos_eim_octets *content = &answer->results[i].content;

        if (content->length > 0u &&
            urdos_platform_file_write(card->platform, URDOS_PLATFORM_FILE_EIM_ROLLBACK, (uint32_t)at, content->data, content->length) !=
                URDOS_PLATFORM_OK) {
            return URDOS_PLATFORM_ERR_STORAGE;
        }
        at += content->length;
    }
    return URDOS_PLATFORM_OK;
}

bool urdos_eim_rollback_basis(urdos_card *card, urdos_eim_basis *basis)
{
    uint8_t *raw = card->isdr.results;
    uint32_t size = 0u;
    size_t at;
    size_t count;
    size_t i;

    memset(basis, 0, sizeof(*basis));
    if (card->platform == NULL || !urdos_platform_file_size(card->platform, URDOS_PLATFORM_FILE_EIM_ROLLBACK, &size) || size < BASIS_HEAD ||
        size > sizeof(card->isdr.results) || !urdos_platform_file_read(card->platform, URDOS_PLATFORM_FILE_EIM_ROLLBACK, 0u, raw, size)) {
        return false;
    }
    count = raw[14];
    if (raw[0] != BASIS_VERSION || count > URDOS_EIM_PACKAGE_OPERATIONS_MAX || BASIS_HEAD + BASIS_RESULT * count > size) {
        return false;
    }
    basis->eim_index = raw[1];
    basis->answer.counter = get32(&raw[2]);
    basis->previous_seq = get32(&raw[6]);
    at = BASIS_HEAD + BASIS_RESULT * count;
    basis->answer.eim_id.length = ((size_t)raw[12] << 8) | raw[13];
    basis->answer.eim_id.data = &raw[at];
    at += basis->answer.eim_id.length;
    if (raw[10] != 0u) {
        basis->answer.transaction_id.data = &raw[at];
        basis->answer.transaction_id.length = raw[11];
        at += raw[11];
    }
    if (at > size) {
        return false;
    }
    for (i = 0u; i < count; i++) {
        const uint8_t *row = &raw[BASIS_HEAD + BASIS_RESULT * i];
        urdos_eim_result *r = &basis->results[i];
        size_t len = ((size_t)row[7] << 8) | row[8];

        if (row[0] >= (uint8_t)URDOS_EIM_RESULTS || len > size - at) {
            return false;
        }
        r->kind = row[0];
        r->code = row[1];
        r->with_data = row[2] != 0u;
        r->token = get32(&row[3]);
        r->content.data = (len > 0u) ? &raw[at] : NULL;
        r->content.length = len;
        at += len;
    }
    if (at != size) {
        return false;
    }
    basis->answer.results = basis->results;
    basis->answer.count = count;
    return true;
}

bool urdos_eim_rollback_basis_drop(urdos_platform *platform)
{
    return urdos_platform_file_resize(platform, URDOS_PLATFORM_FILE_EIM_ROLLBACK, 0u) == URDOS_PLATFORM_OK;
}

urdos_sw urdos_eim_load_package(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_eim_result results[URDOS_EIM_PACKAGE_OPERATIONS_MAX];
    urdos_eim_operation operation;
    urdos_notify_census census;
    urdos_eim_run run;
    urdos_eim_answer answer;
    checked c;
    bool granted = false;
    size_t total;
    size_t count = 0u;
    size_t at = 0u;
    urdos_sw sw = URDOS_SW_OK;

    if (card->platform == NULL) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (!checks(card, request_len, out, &c, &sw)) {
        return sw;
    }
    /*
     * A result takes "the next (not used) value of the sequence number": with every number spent
     * there is none, and the package is not run. The answer is a signed error, which takes no number.
     */
    if (!urdos_notify_census_of(card->platform, &census) || census.last_seq == 0xFFFFFFFFu) {
        return signed_error(card, out, &c, URDOS_EIM_PACKAGE_ERROR_UNDEFINED_ERROR);
    }
    /*
     * The grant as it stands before the reset below, for ipaeProfileRollback (urdos/ipae_ext.h); and the UrdOS
     * alternatives read only on a card that has the IPAe (elsewhere they are alternatives not known, clause 5.9.1).
     */
    memset(&run, 0, sizeof(run));
    {
        uint8_t state[URDOS_PSMO_STATE_OCTETS];

        if (urdos_psmo_state(card->platform, state) && (state[URDOS_PSMO_S_FLAGS] & URDOS_PSMO_F_ROLLBACK) != 0u) {
            run.rollback_granted = true;
            memcpy(run.rollback_iccid, &state[URDOS_PSMO_S_ROLLBACK], sizeof(run.rollback_iccid));
        }
    }
    c.package.urdos_ext = urdos_ipae_supported(card);
    /* "Reset any authorisation previously granted to use the Profile Rollback Mechanism (and any related data)." */
    if (!urdos_psmo_rollback_reset(card)) {
        return undone(card, URDOS_SW_EXEC_MEMORY_UNCHANGED);
    }

    /*
     * "Execute PSMO(s) or eCO(s) contained in the eUICC Package and generate the corresponding PSMO or eCO result(s)
     * (euiccResultData) sequentially." The operations' octets stay in the request buffer, so the executors' room is the
     * work buffer, from its start: the configuration read there is no longer needed.
     */
    run.eim_index = c.index;
    run.scratch = card->isdr.results;
    run.scratch_len = sizeof(card->isdr.results);
    total = operations_in(&c.package);
    while (count < URDOS_EIM_PACKAGE_OPERATIONS_MAX) {
        urdos_eim_result *result = &results[count];
        urdos_eim_status status = urdos_eim_package_next(&c.package, &at, &operation);
        urdos_eim_step step;

        if (status == URDOS_EIM_END) {
            break;
        }
        memset(result, 0, sizeof(*result));
        count++;
        if (status == URDOS_EIM_DAMAGED || status == URDOS_EIM_BAD) {
            /* "If a PSMO or an eCO in the eUICC Package is unknown or unsupported, or the command data cannot be interpreted." */
            terminated(result, URDOS_EIM_TERMINATED_UNKNOWN_OR_DAMAGED_COMMAND);
            break;
        }
        /* A REFUSED eCO carries its code in operation.code; its executor makes the checks the text puts before it. */
        if ((operation.kind & URDOS_EXT_KIND) != 0u) {
            step = urdos_ext_execute(card, &run, &operation, result);
        } else {
            step = c.package.eco ? urdos_eco_execute(card, &run, &operation, result) : urdos_psmo_execute(card, &run, &operation, result);
        }
        if (step == URDOS_EIM_STEP_FAILED) {
            return undone(card, URDOS_SW_EXEC_MEMORY_UNCHANGED);
        }
        /* "enable ... rollbackFlag": the usage of the Rollback Mechanism granted (clause 3.4.1 step 3), its basis kept below. */
        if (!c.package.eco && operation.kind == (uint16_t)URDOS_EIM_PSMO_ENABLE && operation.rollback &&
            result->kind == (uint8_t)URDOS_EIM_RESULT_ENABLE && result->code == URDOS_EIM_ENABLE_OK) {
            granted = true;
        }
        /*
         * "For a PSMO 'List Profile Info' request, if the eUICC cannot generate the euiccResultData due to the size limit of
         * the response data, the error code SHALL be resultSizeOverflow": in its place, room being kept for each operation
         * still to come, so that a list alone can meet the bound and nothing it did is lost with it.
         */
        if (!fits(out, URDOS_EIM_PACKAGE_RESULT_MAX, &c, results, count, total - count + (granted ? 1u : 0u))) {
            if (!lists(operation.kind) && result->kind != (uint8_t)URDOS_EIM_RESULT_PROCESSING_TERMINATED) {
                return undone(card, URDOS_SW_TECHNICAL_PROBLEM);
            }
            terminated(result, URDOS_EIM_TERMINATED_RESULT_SIZE_OVERFLOW);
            break;
        }
        if (step == URDOS_EIM_STEP_STOP) {
            /*
             * "the eUICC SHALL terminate processing of the remaining command sequence and generate euiccResultData
             * containing processingTerminated": behind the operation's own error, when an operation is left to
             * terminate, and not when the executor made processingTerminated its result itself.
             */
            if (count < total && count < URDOS_EIM_PACKAGE_OPERATIONS_MAX && result->kind != (uint8_t)URDOS_EIM_RESULT_PROCESSING_TERMINATED) {
                terminated(&results[count], URDOS_EIM_TERMINATED_UNDEFINED_ERROR);
                count++;
            }
            break;
        }
    }

    answer_of(&answer, &c, results, count, 0u);
    sw = issue(card, &c.sign, &answer, out);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /*
     * ProfileRollback makes this result again with its own behind it (clause 5.9.16): what it needs is kept
     * now, in the package's transaction. A platform with no room for it withdraws the grant
     * (ProfileRollback then answers rollbackNotAllowed) rather than leaving a grant the card cannot honour.
     */
    if (granted) {
        urdos_platform_error kept = urdos_eim_rollback_basis_keep(card, &answer, c.index);

        if (kept == URDOS_PLATFORM_ERR_FULL) {
            if (!urdos_psmo_rollback_reset(card)) {
                return undone(card, URDOS_SW_EXEC_MEMORY_UNCHANGED);
            }
        } else if (kept != URDOS_PLATFORM_OK) {
            return undone(card, URDOS_SW_EXEC_MEMORY_UNCHANGED);
        }
    }
    /*
     * "Update the counter value stored in the eUICC for the Associated eIM": last. An updateEim
     * that set the signing eIM's own counterValue keeps that value (run.counter_set).
     */
    if (!run.counter_set && !urdos_eim_counter_write(card->platform, c.index, c.package.counter)) {
        return undone(card, URDOS_SW_EXEC_MEMORY_UNCHANGED);
    }
    /*
     * A change marked: the result goes out first and REFRESH after it (clause 3.3.1 steps 7 and 8a), in the mode
     * the terminal offers; with none offered they are carried out at once (step 8b, below). Only the marks of
     * step 8a set run.changed_state, so a package that changes no enabled profile sends none. The deletions of
     * step 8b go after the command holds, in a transaction of their own (card.c, urdos_psmo_carry_out): every
     * PSMO package asks for that pass, which does nothing when nothing is marked or while REFRESH is awaited.
     */
    if (run.changed_state) {
        if (card->terminal.profile_received && !urdos_terminal_offers(card, 3u, 8u)) {
            uint16_t off = URDOS_SLOT_NONE;
            uint16_t on = URDOS_SLOT_NONE;

            /*
             * Clause 3.3.1 step 8b: "Upon reception of the Terminal Response or after the RESET, or in case the REFRESH
             * command is not sent, the ISD-R SHALL" disable and enable the marked profiles: a terminal whose TERMINAL
             * PROFILE offers no REFRESH (TS 102 223 v18.3 byte 3 b8) is sent none, so the marks are carried out now, in
             * the package's transaction, with their notifications; card.c makes the switch after the commit (switch_due)
             * and urdos_psmo_carry_out deletes what was marked "to be disabled and deleted". One that has sent no
             * TERMINAL PROFILE yet in this card session is owed the REFRESH (core/src/toolkit.c issues it once it can).
             */
            if (urdos_platform_marked(card->platform, &off, &on) &&
                !urdos_isdr_carry_out(card, off, on)) {
                return undone(card, URDOS_SW_EXEC_MEMORY_UNCHANGED);
            }
            card->switch_due = true;
        } else {
            /* A slot an application holds: owed, and issued first at the next free turn (core/src/toolkit.c). */
            card->toolkit.refresh_owed = !urdos_isdr_issue_refresh(card);
        }
    }
    if (!c.package.eco) {
        card->psmo_due = true;
    }
    return URDOS_SW_OK;
}

urdos_sw urdos_eim_result_issue(urdos_card *card, uint8_t eim_index, urdos_eim_answer *answer, urdos_der_out *out)
{
    urdos_eim_stored stored;
    signer s;

    if (card->platform == NULL || answer == NULL ||
        !urdos_eim_config_read(card->platform, eim_index, &stored, card->isdr.work, sizeof(card->isdr.work))) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    memset(&s, 0, sizeof(s));
    s.curve = signing_curve(card, &stored.config.ci_pkid);
    if (s.curve == 0u ||
        !token_object_of(&s, stored.config.token_state == (uint8_t)URDOS_EIM_INTEGER_VALUE, stored.config.token)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    return issue(card, &s, answer, out);
}
