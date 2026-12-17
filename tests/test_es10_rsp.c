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
 * UrdOS tests: the ES10 codec of the RSP session (core/src/es10_rsp.c).
 *
 * The reference is tests/vectors/es10_rsp.inc: every request and response encoded by asn1tools from the module of
 * SGP.22 v2.7, with where each member lies in it as a second TLV reader found it, and bound profile packages made by
 * pySim's SM-DP+ side, cut into the STORE DATA commands of clauses 2.5.5 and 5.7.6 (tools/vectors/es10_rsp.py). A
 * decode is held to the places, an encode to the octets. What no reference shows follows each: every cut of a
 * request, every octet of it changed, every buffer too small, and what a terminal may get wrong about a package.
 */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "check.h"
#include "urdos/es10_rsp.h"

#include "vectors/es10_rsp.inc"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define FACTS_MAX 48u
/* Requests and responses are put at the end of this, so that a read or a write behind them is one behind the array. */
#define ROOM 2048u

static uint8_t room[ROOM];

/* What a decode handed out, in the order and the form the script writes down what it put in. */
typedef struct {
    es10_fact fact[FACTS_MAX];
    uint32_t count;
    const uint8_t *base;
    uint32_t len;
    bool outside; /* a range that does not lie in the request */
} facts;

static void facts_begin(facts *f, const uint8_t *base, size_t len)
{
    memset(f, 0, sizeof(*f));
    f->base = base;
    f->len = (uint32_t)len;
}

static void add(facts *f, uint8_t field, uint32_t a, uint32_t b)
{
    if (f->count < FACTS_MAX) {
        f->fact[f->count].field = field;
        f->fact[f->count].a = a;
        f->fact[f->count].b = b;
    }
    f->count++;
}

static uint32_t place(facts *f, const uint8_t *data, uint32_t length)
{
    uintptr_t at = (uintptr_t)data - (uintptr_t)f->base;

    if ((uintptr_t)data < (uintptr_t)f->base || at > f->len || length > f->len - at) {
        f->outside = true;
    }
    return (uint32_t)at;
}

/* Octets, when they are there. */
static void octets(facts *f, uint8_t field, const uint8_t *data, uint32_t length)
{
    if (data != NULL) {
        add(f, field, place(f, data, length), length);
    }
}

static void range(facts *f, uint8_t field, urdos_es10_octets o)
{
    octets(f, field, o.data, (uint32_t)o.length);
}

static bool facts_are(const facts *f, const es10_vector *v)
{
    uint32_t i;

    if (f->outside || f->count != v->count || f->count > FACTS_MAX) {
        return false;
    }
    for (i = 0u; i < f->count; i++) {
        if (f->fact[i].field != v->facts[i].field || f->fact[i].a != v->facts[i].a || f->fact[i].b != v->facts[i].b) {
            return false;
        }
    }
    return true;
}

static const es10_fact *fact_of(const es10_vector *v, uint8_t field)
{
    uint32_t i;

    for (i = 0u; i < v->count; i++) {
        if (v->facts[i].field == field) {
            return &v->facts[i];
        }
    }
    return NULL;
}

/* A member of a vector by where the script says it lies; nothing when the vector has none. */
static urdos_es10_octets member(const es10_vector *v, uint8_t field)
{
    const es10_fact *fact = fact_of(v, field);
    urdos_es10_octets o = { NULL, 0u };

    if (fact != NULL) {
        o.data = &v->der[fact->a];
        o.length = fact->b;
    }
    return o;
}

/* ---- the requests ---- */

typedef urdos_es10_status decoder(const uint8_t *data, size_t len, facts *f);

static urdos_es10_status decode_authenticate(const uint8_t *data, size_t len, facts *f)
{
    urdos_es10_authenticate_request r;
    urdos_es10_status status = urdos_es10_authenticate_request_decode(data, len, &r);
    const urdos_es10_device_info *d = &r.device_info;
    unsigned n;

    if (status != URDOS_ES10_FINE) {
        return status;
    }
    range(f, ES10_F_AUTH_SIGNED1, r.server_signed1);
    range(f, ES10_F_AUTH_TRANSACTION_ID, r.transaction_id);
    octets(f, ES10_F_AUTH_EUICC_CHALLENGE, r.euicc_challenge, URDOS_ES10_CHALLENGE);
    range(f, ES10_F_AUTH_SERVER_ADDRESS, r.server_address);
    octets(f, ES10_F_AUTH_SERVER_CHALLENGE, r.server_challenge, URDOS_ES10_CHALLENGE);
    range(f, ES10_F_AUTH_SIGNATURE1, r.server_signature1);
    range(f, ES10_F_AUTH_CI_PKID, r.ci_pkid);
    range(f, ES10_F_AUTH_CERTIFICATE, r.server_certificate);
    range(f, ES10_F_AUTH_CTX_PARAMS1, r.ctx_params1);
    range(f, ES10_F_AUTH_MATCHING_ID, r.matching_id);
    octets(f, ES10_F_AUTH_TAC, d->tac, URDOS_ES10_TAC);
    for (n = 0u; n < URDOS_ES10_RELEASE_COUNT; n++) {
        if (d->release[n] != NULL) {
            add(f, ES10_F_AUTH_RELEASE, place(f, d->release[n], URDOS_ES10_VERSION), (n << 8) | URDOS_ES10_VERSION);
        }
    }
    if (d->cat_supported_classes.data != NULL) {
        range(f, ES10_F_AUTH_CAT_CLASSES, d->cat_supported_classes);
        add(f, ES10_F_AUTH_CAT_UNUSED_BITS, d->cat_unused_bits, 0u);
    }
    range(f, ES10_F_AUTH_FORM_FACTOR, d->form_factor);
    if (d->has_additional) {
        add(f, ES10_F_AUTH_ADDITIONAL, 1u, 0u);
        octets(f, ES10_F_AUTH_NAI_SUPPORT, d->nai_support, URDOS_ES10_VERSION);
        range(f, ES10_F_AUTH_MANUFACTURER_OID, d->manufacturer_oid);
    } else if (d->nai_support != NULL || d->manufacturer_oid.data != NULL) {
        f->outside = true;
    }
    octets(f, ES10_F_AUTH_IMEI, d->imei, URDOS_ES10_IMEI);
    add(f, ES10_F_AUTH_EXTENDED, r.extended, 0u);
    add(f, ES10_F_AUTH_DEVICE_EXTENDED, d->extended, 0u);
    return status;
}

static urdos_es10_status decode_prepare(const uint8_t *data, size_t len, facts *f)
{
    urdos_es10_prepare_request r;
    urdos_es10_status status = urdos_es10_prepare_request_decode(data, len, &r);

    if (status != URDOS_ES10_FINE) {
        return status;
    }
    range(f, ES10_F_PREPARE_SIGNED2, r.smdp_signed2);
    range(f, ES10_F_PREPARE_TRANSACTION_ID, r.transaction_id);
    add(f, ES10_F_PREPARE_CC_REQUIRED, r.cc_required, 0u);
    range(f, ES10_F_PREPARE_BPP_EUICC_OTPK, r.bpp_euicc_otpk);
    range(f, ES10_F_PREPARE_SIGNATURE2, r.smdp_signature2);
    range(f, ES10_F_PREPARE_SIGNATURE2_OBJECT, r.smdp_signature2_object);
    octets(f, ES10_F_PREPARE_HASH_CC, r.hash_cc, URDOS_ES10_HASH);
    range(f, ES10_F_PREPARE_CERTIFICATE, r.smdp_certificate);
    add(f, ES10_F_PREPARE_EXTENDED, r.extended, 0u);
    return status;
}

static urdos_es10_status decode_cancel(const uint8_t *data, size_t len, facts *f)
{
    urdos_es10_cancel_request r;
    urdos_es10_status status = urdos_es10_cancel_request_decode(data, len, &r);

    if (status != URDOS_ES10_FINE) {
        return status;
    }
    range(f, ES10_F_CANCEL_TRANSACTION_ID, r.transaction_id);
    add(f, ES10_F_CANCEL_REASON_DEFINED, r.reason_defined, 0u);
    if (r.reason_defined) {
        add(f, ES10_F_CANCEL_REASON, r.reason, 0u);
    } else if (r.reason != 0u) {
        f->outside = true;
    }
    add(f, ES10_F_CANCEL_EXTENDED, r.extended, 0u);
    return status;
}

static urdos_es10_status decode_initialise(const uint8_t *data, size_t len, facts *f)
{
    urdos_es10_initialise_request r;
    urdos_es10_status status = urdos_es10_initialise_request_decode(data, len, &r);

    if (status != URDOS_ES10_FINE) {
        return status;
    }
    range(f, ES10_F_INIT_TRANSACTION_ID, r.transaction_id);
    add(f, ES10_F_INIT_KEY_TYPE, r.key_type, 0u);
    add(f, ES10_F_INIT_KEY_LENGTH, r.key_length, 0u);
    range(f, ES10_F_INIT_HOST_ID, r.host_id);
    range(f, ES10_F_INIT_SMDP_OTPK, r.smdp_otpk);
    range(f, ES10_F_INIT_SMDP_SIGN, r.smdp_sign);
    range(f, ES10_F_INIT_SIGNED_PART, r.signed_part);
    add(f, ES10_F_INIT_REASON, r.reason, 0u);
    add(f, ES10_F_INIT_EXTENDED, r.extended, 0u);
    return status;
}

static urdos_es10_status decode_configure(const uint8_t *data, size_t len, facts *f)
{
    urdos_es10_configure_request r;
    urdos_es10_status status = urdos_es10_configure_request_decode(data, len, &r);

    if (status != URDOS_ES10_FINE) {
        return status;
    }
    range(f, ES10_F_CONFIGURE_DP_DATA, r.dp_proprietary_data);
    range(f, ES10_F_CONFIGURE_DP_OID, r.dp_oid);
    add(f, ES10_F_CONFIGURE_REASON, r.reason, 0u);
    add(f, ES10_F_CONFIGURE_EXTENDED, r.extended, 0u);
    return status;
}

static urdos_es10_status decode_replace(const uint8_t *data, size_t len, facts *f)
{
    urdos_es10_replace_request r;
    urdos_es10_status status = urdos_es10_replace_request_decode(data, len, &r);

    if (status != URDOS_ES10_FINE) {
        return status;
    }
    range(f, ES10_F_REPLACE_MAC_CHAINING_VALUE, r.initial_mac_chaining_value);
    range(f, ES10_F_REPLACE_PPK_ENC, r.ppk_enc);
    range(f, ES10_F_REPLACE_PPK_CMAC, r.ppk_cmac);
    add(f, ES10_F_REPLACE_EXTENDED, r.extended, 0u);
    return status;
}

/* A request of `len` octets at the very end of the room. */
static uint8_t *at_end(const uint8_t *data, size_t len)
{
    uint8_t *where = &room[ROOM - len];

    if (len > 0u) {
        memcpy(where, data, len);
    }
    return where;
}

static void requests(const es10_vector *vectors, size_t count, decoder *decode)
{
    static const uint8_t other[] = { 0x00u, 0xFFu, 0x80u, 0x7Fu };
    size_t i;

    for (i = 0u; i < count; i++) {
        const es10_vector *v = &vectors[i];
        const uint8_t *request = at_end(v->der, v->len);
        facts f;
        urdos_es10_status status;
        unsigned fine_cuts = 0u;
        unsigned outside = 0u;
        size_t n;

        facts_begin(&f, request, v->len);
        status = decode(request, v->len, &f);
        if (status != v->expect || (status == URDOS_ES10_FINE && !facts_are(&f, v))) {
            URDOS_TEST_FAIL("FAILED %s:%d: vector %u (%s): status %u, expected %u, %u facts for %u\n", __FILE__, __LINE__, (unsigned)i,
                            v->label, (unsigned)status, (unsigned)v->expect, (unsigned)f.count, (unsigned)v->count);
        }
        urdos_test_checks++;
        /* Every cut of a request is none: the outer length no longer holds. (A vector that is refused for what stands
         * behind it is cut all the same, for what the decode reads.) */
        for (n = 0u; n < v->len; n++) {
            request = at_end(v->der, n);
            facts_begin(&f, request, n);
            fine_cuts += (decode(request, n, &f) != URDOS_ES10_BAD && v->expect != URDOS_ES10_BAD) ? 1u : 0u;
        }
        CHECK_EQ_U(fine_cuts, 0u);
        /* Every octet of it changed, one at a time: whatever the verdict, nothing handed out lies outside the request. */
        for (n = 0u; n < v->len; n++) {
            unsigned k;

            for (k = 0u; k < COUNT(other) + 3u; k++) {
                uint8_t *changed = at_end(v->der, v->len);

                if (k < COUNT(other)) {
                    changed[n] = other[k];
                } else if (k == COUNT(other)) {
                    changed[n]++;
                } else if (k == COUNT(other) + 1u) {
                    changed[n]--;
                } else {
                    changed[n] ^= 0x20u;
                }
                facts_begin(&f, changed, v->len);
                (void)decode(changed, v->len, &f);
                outside += f.outside ? 1u : 0u;
            }
        }
        CHECK_EQ_U(outside, 0u);
    }
}

/* Nothing, one octet, a cut header, a length that claims more than there is. */
static void request_edges(const es10_vector *good, decoder *decode)
{
    facts f;
    uint8_t *request;
    size_t n;

    facts_begin(&f, NULL, 0u);
    CHECK_EQ_U(decode(NULL, 0u, &f), URDOS_ES10_BAD);
    for (n = 0u; n <= 4u; n++) {
        request = at_end(good->der, n);
        CHECK_EQ_U(decode(request, n, &f), URDOS_ES10_BAD);
    }
    /* The tag is two octets; the length behind it, in whatever form, says one octet more than follows. */
    request = at_end(good->der, good->len);
    if (request[2] < 0x80u) {
        request[2]++;
    } else {
        request[2u + (request[2] & 0x7Fu)]++;
    }
    CHECK_EQ_U(decode(request, good->len, &f), URDOS_ES10_BAD);
    /* And one octet less: something stands behind the request. */
    request = at_end(good->der, good->len);
    if (request[2] < 0x80u) {
        request[2]--;
    } else {
        request[2u + (request[2] & 0x7Fu)]--;
    }
    CHECK_EQ_U(decode(request, good->len, &f), URDOS_ES10_BAD);
}

static void test_requests(void)
{
    requests(es10_authenticate_requests, COUNT(es10_authenticate_requests), decode_authenticate);
    requests(es10_prepare_requests, COUNT(es10_prepare_requests), decode_prepare);
    requests(es10_cancel_requests, COUNT(es10_cancel_requests), decode_cancel);
    requests(es10_initialise_requests, COUNT(es10_initialise_requests), decode_initialise);
    requests(es10_configure_requests, COUNT(es10_configure_requests), decode_configure);
    requests(es10_replace_requests, COUNT(es10_replace_requests), decode_replace);
    request_edges(&es10_authenticate_requests[0], decode_authenticate);
    request_edges(&es10_prepare_requests[0], decode_prepare);
    request_edges(&es10_cancel_requests[0], decode_cancel);
    request_edges(&es10_initialise_requests[0], decode_initialise);
    request_edges(&es10_configure_requests[1], decode_configure);
    request_edges(&es10_replace_requests[0], decode_replace);
    /* A request under the tag of another is not that one. */
    {
        facts f;

        facts_begin(&f, es10_cancel_requests[0].der, es10_cancel_requests[0].len);
        CHECK_EQ_U(decode_prepare(es10_cancel_requests[0].der, es10_cancel_requests[0].len, &f), URDOS_ES10_BAD);
        CHECK_EQ_U(decode_replace(es10_configure_requests[0].der, es10_configure_requests[0].len, &f), URDOS_ES10_BAD);
        CHECK_EQ_U(decode_configure(es10_replace_requests[0].der, es10_replace_requests[0].len, &f), URDOS_ES10_BAD);
        CHECK_EQ_U(decode_initialise(es10_authenticate_requests[0].der, es10_authenticate_requests[0].len, &f), URDOS_ES10_BAD);
        CHECK_EQ_U(decode_authenticate(es10_initialise_requests[0].der, es10_initialise_requests[0].len, &f), URDOS_ES10_BAD);
        CHECK_EQ_U(decode_cancel(es10_prepare_requests[0].der, es10_prepare_requests[0].len, &f), URDOS_ES10_BAD);
    }
}

/* ---- what smdpSign is made over (clause 5.5.1), against what pySim's SM-DP+ signed ---- */

static void test_signed_part(void)
{
    size_t i;

    for (i = 0u; i < COUNT(es10_initialise_signed); i++) {
        const es10_vector *request = &es10_initialise_requests[i];
        const es10_vector *reference = &es10_initialise_signed[i];
        urdos_es10_initialise_request r;
        uint8_t object[80];
        const uint8_t *otpk;
        size_t otpk_len = 0u;

        CHECK_EQ_U(urdos_es10_initialise_request_decode(request->der, request->len, &r), URDOS_ES10_FINE);
        otpk = urdos_es10_otpk_object(object, sizeof(object), es10_euicc_otpk, sizeof(es10_euicc_otpk), &otpk_len);
        CHECK(otpk != NULL && r.signed_part.length + otpk_len == reference->len);
        CHECK(otpk != NULL && r.signed_part.length <= reference->len && memcmp(r.signed_part.data, reference->der, r.signed_part.length) == 0 &&
              memcmp(otpk, &reference->der[r.signed_part.length], otpk_len) == 0);
    }
}

/* ---- the responses with a signature ---- */

typedef bool beginner(urdos_es10_signed *s, uint8_t *buffer, size_t capacity, const void *fields);

static bool begin_authenticate(urdos_es10_signed *s, uint8_t *buffer, size_t capacity, const void *fields)
{
    return urdos_es10_authenticate_ok_begin(s, buffer, capacity, (const urdos_es10_authenticate_ok *)fields);
}

static bool begin_prepare(urdos_es10_signed *s, uint8_t *buffer, size_t capacity, const void *fields)
{
    return urdos_es10_prepare_ok_begin(s, buffer, capacity, (const urdos_es10_prepare_ok *)fields);
}

static bool begin_cancel(urdos_es10_signed *s, uint8_t *buffer, size_t capacity, const void *fields)
{
    return urdos_es10_cancel_ok_begin(s, buffer, capacity, (const urdos_es10_cancel_ok *)fields);
}

static bool all_zero(const uint8_t *data, size_t len)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        if (data[i] != 0u) {
            return false;
        }
    }
    return true;
}

static bool is_part(const uint8_t *data, size_t len, const uint8_t *response, const es10_vector *v, uint8_t field)
{
    const es10_fact *fact = fact_of(v, field);

    return fact != NULL && data == &response[fact->a] && len == fact->b;
}

/* One response made in its two steps, in a buffer of exactly its size, of more, and of every size too small. */
static void signed_response(const es10_vector *v, beginner *begin, const void *fields, uint8_t signed_field, uint8_t signature_field,
                            uint8_t object_field, uint8_t otpk_field)
{
    static const size_t spare[] = { 0u, 1u, 300u };
    urdos_es10_octets signature = member(v, signature_field);
    urdos_es10_signed s;
    size_t k;
    size_t capacity;
    unsigned fitted = 0u;

    for (k = 0u; k < COUNT(spare); k++) {
        uint8_t *buffer;
        const uint8_t *response;
        const uint8_t *done;
        size_t len = 99u;

        capacity = v->len + spare[k];
        buffer = &room[ROOM - capacity];
        memset(buffer, 0xA5, capacity);
        response = &buffer[capacity - v->len];
        CHECK(begin(&s, buffer, capacity, fields));
        /* What is to be signed is the reference's, where the reference has it; the signature's place is blank. */
        CHECK(is_part(s.signed_octets, s.signed_length, response, v, signed_field));
        CHECK(memcmp(s.signed_octets, &v->der[fact_of(v, signed_field)->a], s.signed_length) == 0);
        CHECK(is_part(s.signature_object, s.signature_object_length, response, v, object_field));
        CHECK(all_zero(&s.signature_object[s.signature_object_length - signature.length], signature.length));
        if (otpk_field != ES10_F_COUNT) {
            CHECK(is_part(s.otpk_object, s.otpk_object_length, response, v, otpk_field));
        } else {
            CHECK(s.otpk_object == NULL && s.otpk_object_length == 0u);
        }
        /* Before the signature is there, and with one of another length, there is no response. */
        CHECK(urdos_es10_signed_finish(&s, signature.data, signature.length - 1u, &len) == NULL && len == 0u);
        CHECK(urdos_es10_signed_finish(&s, signature.data, signature.length + 1u, &len) == NULL && len == 0u);
        CHECK(urdos_es10_signed_finish(&s, NULL, signature.length, &len) == NULL && len == 0u);
        done = urdos_es10_signed_finish(&s, signature.data, signature.length, &len);
        CHECK(done == response && len == v->len && memcmp(done, v->der, v->len) == 0);
        CHECK(spare[k] == 0u || buffer[0] == 0xA5u);
    }
    for (capacity = 0u; capacity < v->len; capacity++) {
        fitted += begin(&s, &room[ROOM - capacity], capacity, fields) ? 1u : 0u;
        fitted += (s.signature != NULL || s.response != NULL) ? 1u : 0u;
    }
    CHECK_EQ_U(fitted, 0u);
    {
        size_t len = 99u;

        /* A response that was not begun has nothing to finish. */
        CHECK(urdos_es10_signed_finish(&s, signature.data, signature.length, &len) == NULL && len == 0u);
        CHECK(!begin(&s, NULL, v->len, fields));
    }
}

static const uint8_t short_oid[] = { 0x2Au };
static const uint8_t bad_oids[][3] = { { 0x80u, 0x01u, 0x01u }, { 0x2Au, 0x80u, 0x01u }, { 0x2Au, 0x03u, 0x81u } };

static void test_signed_responses(void)
{
    size_t i;

    for (i = 0u; i < COUNT(es10_authenticate_oks); i++) {
        const es10_vector *v = &es10_authenticate_oks[i];
        urdos_es10_authenticate_ok good = {
            .transaction_id = member(v, ES10_F_AUTH_OK_TRANSACTION_ID),
            .server_address = member(v, ES10_F_AUTH_OK_SERVER_ADDRESS),
            .server_challenge = member(v, ES10_F_AUTH_OK_SERVER_CHALLENGE).data,
            .euicc_info2 = member(v, ES10_F_AUTH_OK_EUICC_INFO2),
            .ctx_params1 = member(v, ES10_F_AUTH_OK_CTX_PARAMS1),
            .euicc_certificate = member(v, ES10_F_AUTH_OK_EUICC_CERTIFICATE),
            .eum_certificate = member(v, ES10_F_AUTH_OK_EUM_CERTIFICATE),
            .signature_length = member(v, ES10_F_AUTH_OK_SIGNATURE).length,
        };
        urdos_es10_authenticate_ok f;
        urdos_es10_signed s;

        CHECK_EQ_U(member(v, ES10_F_AUTH_OK_SERVER_CHALLENGE).length, URDOS_ES10_CHALLENGE);
        signed_response(v, begin_authenticate, &good, ES10_F_AUTH_OK_SIGNED, ES10_F_AUTH_OK_SIGNATURE, ES10_F_AUTH_OK_SIGNATURE_OBJECT,
                        ES10_F_COUNT);
        /* What cannot be a response is not begun: each member out of its bounds, each copied part not what it is to be. */
        f = good;
        f.transaction_id.length = 0u;
        CHECK(!urdos_es10_authenticate_ok_begin(&s, room, ROOM, &f));
        f.transaction_id.length = URDOS_ES10_TRANSACTION_ID_MAX + 1u;
        CHECK(!urdos_es10_authenticate_ok_begin(&s, room, ROOM, &f));
        f = good;
        f.transaction_id.data = NULL;
        CHECK(!urdos_es10_authenticate_ok_begin(&s, room, ROOM, &f));
        f = good;
        f.server_challenge = NULL;
        CHECK(!urdos_es10_authenticate_ok_begin(&s, room, ROOM, &f));
        f = good;
        f.signature_length = 0u;
        CHECK(!urdos_es10_authenticate_ok_begin(&s, room, ROOM, &f));
        f.signature_length = URDOS_ES10_SIGNATURE_MAX + 1u;
        CHECK(!urdos_es10_authenticate_ok_begin(&s, room, ROOM, &f));
        f.signature_length = URDOS_ES10_SIGNATURE_MAX;
        CHECK(urdos_es10_authenticate_ok_begin(&s, room, ROOM, &f) && s.signature_length == URDOS_ES10_SIGNATURE_MAX);
        f = good;
        f.euicc_info2 = good.ctx_params1; /* not 'BF22' */
        CHECK(!urdos_es10_authenticate_ok_begin(&s, room, ROOM, &f));
        f = good;
        f.euicc_info2.length--; /* cut */
        CHECK(!urdos_es10_authenticate_ok_begin(&s, room, ROOM, &f));
        f = good;
        f.euicc_info2.data = NULL;
        CHECK(!urdos_es10_authenticate_ok_begin(&s, room, ROOM, &f));
        f = good;
        f.ctx_params1 = good.euicc_info2; /* not the alternative [0] */
        CHECK(!urdos_es10_authenticate_ok_begin(&s, room, ROOM, &f));
        f = good;
        f.ctx_params1.length += good.euicc_certificate.length; /* something behind it: the CHOICE and the next member */
        CHECK(!urdos_es10_authenticate_ok_begin(&s, room, ROOM, &f));
        f = good;
        f.euicc_certificate = good.euicc_info2;
        CHECK(!urdos_es10_authenticate_ok_begin(&s, room, ROOM, &f));
        f = good;
        f.euicc_certificate.length += good.eum_certificate.length; /* both certificates as one */
        CHECK(!urdos_es10_authenticate_ok_begin(&s, room, ROOM, &f));
        f = good;
        f.eum_certificate.length--;
        CHECK(!urdos_es10_authenticate_ok_begin(&s, room, ROOM, &f));
        f = good;
        f.eum_certificate = good.ctx_params1;
        CHECK(!urdos_es10_authenticate_ok_begin(&s, room, ROOM, &f));
        CHECK(s.signed_octets == NULL && s.signature == NULL && s.response == NULL);
    }
    for (i = 0u; i < COUNT(es10_prepare_oks); i++) {
        const es10_vector *v = &es10_prepare_oks[i];
        urdos_es10_prepare_ok good = {
            .transaction_id = member(v, ES10_F_PREPARE_OK_TRANSACTION_ID),
            .euicc_otpk = member(v, ES10_F_PREPARE_OK_EUICC_OTPK),
            .hash_cc = member(v, ES10_F_PREPARE_OK_HASH_CC).data,
            .signature_length = member(v, ES10_F_PREPARE_OK_SIGNATURE).length,
        };
        urdos_es10_prepare_ok f;
        urdos_es10_signed s;
        uint8_t object[160];
        const uint8_t *made;
        size_t len = 0u;

        signed_response(v, begin_prepare, &good, ES10_F_PREPARE_OK_SIGNED, ES10_F_PREPARE_OK_SIGNATURE, ES10_F_PREPARE_OK_SIGNATURE_OBJECT,
                        ES10_F_PREPARE_OK_EUICC_OTPK_OBJECT);
        f = good;
        f.transaction_id.length = 0u;
        CHECK(!urdos_es10_prepare_ok_begin(&s, room, ROOM, &f));
        f.transaction_id.length = URDOS_ES10_TRANSACTION_ID_MAX + 1u;
        CHECK(!urdos_es10_prepare_ok_begin(&s, room, ROOM, &f));
        f = good;
        f.euicc_otpk.data = NULL;
        CHECK(!urdos_es10_prepare_ok_begin(&s, room, ROOM, &f));
        f = good;
        f.signature_length = 0u;
        CHECK(!urdos_es10_prepare_ok_begin(&s, room, ROOM, &f));
        f.signature_length = URDOS_ES10_SIGNATURE_MAX + 1u;
        CHECK(!urdos_es10_prepare_ok_begin(&s, room, ROOM, &f));
        CHECK(s.signed_octets == NULL && s.otpk_object == NULL);
        /* The two data objects by themselves are the ones of the response. */
        made = urdos_es10_otpk_object(object, sizeof(object), good.euicc_otpk.data, good.euicc_otpk.length, &len);
        CHECK(made != NULL && len == member(v, ES10_F_PREPARE_OK_EUICC_OTPK_OBJECT).length &&
              memcmp(made, member(v, ES10_F_PREPARE_OK_EUICC_OTPK_OBJECT).data, len) == 0);
        made = urdos_es10_signature_object(object, sizeof(object), member(v, ES10_F_PREPARE_OK_SIGNATURE).data, good.signature_length, &len);
        CHECK(made != NULL && len == member(v, ES10_F_PREPARE_OK_SIGNATURE_OBJECT).length &&
              memcmp(made, member(v, ES10_F_PREPARE_OK_SIGNATURE_OBJECT).data, len) == 0);
        CHECK(urdos_es10_signature_object(object, len - 1u, member(v, ES10_F_PREPARE_OK_SIGNATURE).data, good.signature_length, &len) == NULL &&
              len == 0u);
        CHECK(urdos_es10_otpk_object(object, 3u, good.euicc_otpk.data, good.euicc_otpk.length, &len) == NULL && len == 0u);
        CHECK(urdos_es10_otpk_object(object, sizeof(object), NULL, good.euicc_otpk.length, &len) == NULL && len == 0u);
        CHECK(urdos_es10_signature_object(object, sizeof(object), NULL, 0u, &len) == NULL && len == 0u);
        CHECK(urdos_es10_signature_object(NULL, 0u, object, 1u, &len) == NULL && len == 0u);
    }
    for (i = 0u; i < COUNT(es10_cancel_oks); i++) {
        const es10_vector *v = &es10_cancel_oks[i];
        urdos_es10_cancel_ok good = {
            .transaction_id = member(v, ES10_F_CANCEL_OK_TRANSACTION_ID),
            .smdp_oid = member(v, ES10_F_CANCEL_OK_SMDP_OID),
            .reason = fact_of(v, ES10_F_CANCEL_OK_REASON)->a,
            .signature_length = member(v, ES10_F_CANCEL_OK_SIGNATURE).length,
        };
        urdos_es10_cancel_ok f;
        urdos_es10_signed s;
        unsigned reason;
        unsigned k;

        signed_response(v, begin_cancel, &good, ES10_F_CANCEL_OK_SIGNED, ES10_F_CANCEL_OK_SIGNATURE, ES10_F_CANCEL_OK_SIGNATURE_OBJECT,
                        ES10_F_COUNT);
        if (i != 0u) {
            continue;
        }
        f = good;
        f.transaction_id.length = 0u;
        CHECK(!urdos_es10_cancel_ok_begin(&s, room, ROOM, &f));
        f.transaction_id.length = URDOS_ES10_TRANSACTION_ID_MAX + 1u;
        CHECK(!urdos_es10_cancel_ok_begin(&s, room, ROOM, &f));
        f = good;
        f.signature_length = 0u;
        CHECK(!urdos_es10_cancel_ok_begin(&s, room, ROOM, &f));
        f.signature_length = URDOS_ES10_SIGNATURE_MAX + 1u;
        CHECK(!urdos_es10_cancel_ok_begin(&s, room, ROOM, &f));
        /* An OBJECT IDENTIFIER is one or it is not written (X.690 clause 8.19.2). */
        f = good;
        f.smdp_oid.length = 0u;
        CHECK(!urdos_es10_cancel_ok_begin(&s, room, ROOM, &f));
        f.smdp_oid.data = NULL;
        CHECK(!urdos_es10_cancel_ok_begin(&s, room, ROOM, &f));
        for (k = 0u; k < COUNT(bad_oids); k++) {
            f.smdp_oid.data = bad_oids[k];
            f.smdp_oid.length = 3u;
            CHECK(!urdos_es10_cancel_ok_begin(&s, room, ROOM, &f));
        }
        f.smdp_oid.data = short_oid;
        f.smdp_oid.length = 1u;
        CHECK(urdos_es10_cancel_ok_begin(&s, room, ROOM, &f));
        /* Only a reason the type names is repeated. */
        for (reason = 0u; reason < 300u; reason++) {
            bool named = false;

            for (k = 0u; k < COUNT(es10_cancel_reason_codes); k++) {
                named = named || es10_cancel_reason_codes[k].value == reason;
            }
            /* And the reasons SGP.22 v3.1 clause 5.7.14 adds (16 to 30 but 26), held in tests/test_rsp_v3.c. */
            named = named || (reason >= 16u && reason <= 30u && reason != 26u);
            f = good;
            f.reason = reason;
            CHECK(urdos_es10_cancel_ok_begin(&s, room, ROOM, &f) == named);
        }
    }
}

/* ---- the error responses, and the enumerations whole ---- */

static const es10_code authenticate_codes[] = {
#define X(NAME, VALUE) { #NAME, VALUE },
    URDOS_ES10_AUTHENTICATE_ERRORS(X)
#undef X
};
static const es10_code download_codes[] = {
#define X(NAME, VALUE) { #NAME, VALUE },
    URDOS_ES10_DOWNLOAD_ERRORS(X)
#undef X
};
static const es10_code cancel_reason_codes[] = {
#define X(NAME, VALUE) { #NAME, VALUE },
    URDOS_ES10_CANCEL_REASONS(X)
#undef X
};
static const es10_code cancel_error_codes[] = {
#define X(NAME, VALUE) { #NAME, VALUE },
    URDOS_ES10_CANCEL_ERRORS(X)
#undef X
};

/* The header's enumeration against the script's transcription of the page: as many, the same values, the same order. */
static void same_codes(const es10_code *mine, size_t mine_count, const es10_code *theirs, size_t theirs_count)
{
    size_t i;

    CHECK_EQ_U(mine_count, theirs_count);
    for (i = 0u; i < mine_count && i < theirs_count; i++) {
        CHECK_EQ_U(mine[i].value, theirs[i].value);
    }
}

typedef const uint8_t *error_encoder(uint8_t *buffer, size_t capacity, urdos_es10_octets transaction_id, unsigned code, size_t *len);

static void error_responses(const es10_vector *vectors, size_t count, const es10_code *codes, size_t code_count, error_encoder *encode)
{
    urdos_es10_octets id = member(&vectors[0], ES10_F_ERROR_TRANSACTION_ID);
    size_t len;
    size_t i;
    unsigned code;
    unsigned seen = 0u;

    /* Every value of the enumeration has its vector, with a long and a short transactionId. */
    for (i = 0u; i < count; i++) {
        const es10_vector *v = &vectors[i];
        uint8_t *buffer = &room[ROOM - v->len];
        const uint8_t *made;

        code = fact_of(v, ES10_F_ERROR_CODE)->a;
        made = encode(buffer, v->len, member(v, ES10_F_ERROR_TRANSACTION_ID), code, &len);
        CHECK(made == buffer && len == v->len && memcmp(made, v->der, len) == 0);
        len = 99u;
        CHECK(encode(&room[ROOM - (v->len - 1u)], v->len - 1u, member(v, ES10_F_ERROR_TRANSACTION_ID), code, &len) == NULL && len == 0u);
        CHECK(encode(NULL, v->len, member(v, ES10_F_ERROR_TRANSACTION_ID), code, &len) == NULL && len == 0u);
    }
    CHECK_EQ_U(count, 2u * code_count);
    /* And nothing else is a code. */
    for (code = 0u; code < 1000u; code++) {
        bool named = false;

        for (i = 0u; i < code_count; i++) {
            named = named || codes[i].value == code;
        }
        seen += named ? 1u : 0u;
        len = 99u;
        CHECK((encode(room, ROOM, id, code, &len) != NULL) == named && (len != 0u) == named);
    }
    CHECK_EQ_U(seen, code_count);
    code = codes[0].value;
    id.length = 0u;
    CHECK(encode(room, ROOM, id, code, &len) == NULL && len == 0u);
    id.length = URDOS_ES10_TRANSACTION_ID_MAX + 1u;
    CHECK(encode(room, ROOM, id, code, &len) == NULL && len == 0u);
    id.length = 1u;
    CHECK(encode(room, ROOM, id, code, &len) != NULL);
    id.data = NULL;
    CHECK(encode(room, ROOM, id, code, &len) == NULL && len == 0u);
}

static void test_error_responses(void)
{
    size_t len;
    size_t i;
    unsigned code;

    same_codes(authenticate_codes, COUNT(authenticate_codes), es10_authenticate_error_codes, COUNT(es10_authenticate_error_codes));
    same_codes(download_codes, COUNT(download_codes), es10_download_error_codes, COUNT(es10_download_error_codes));
    same_codes(cancel_reason_codes, COUNT(cancel_reason_codes), es10_cancel_reason_codes, COUNT(es10_cancel_reason_codes));
    same_codes(cancel_error_codes, COUNT(cancel_error_codes), es10_cancel_error_codes, COUNT(es10_cancel_error_codes));
    error_responses(es10_authenticate_errors, COUNT(es10_authenticate_errors), es10_authenticate_error_codes,
                    COUNT(es10_authenticate_error_codes), urdos_es10_authenticate_error_encode);
    error_responses(es10_prepare_errors, COUNT(es10_prepare_errors), es10_download_error_codes, COUNT(es10_download_error_codes),
                    urdos_es10_prepare_error_encode);

    CHECK_EQ_U(COUNT(es10_cancel_errors), COUNT(es10_cancel_error_codes));
    for (i = 0u; i < COUNT(es10_cancel_errors); i++) {
        const es10_vector *v = &es10_cancel_errors[i];
        uint8_t *buffer = &room[ROOM - v->len];
        const uint8_t *made = urdos_es10_cancel_error_encode(buffer, v->len, fact_of(v, ES10_F_ERROR_CODE)->a, &len);

        CHECK(made == buffer && len == v->len && memcmp(made, v->der, len) == 0);
        len = 99u;
        CHECK(urdos_es10_cancel_error_encode(&room[ROOM - (v->len - 1u)], v->len - 1u, fact_of(v, ES10_F_ERROR_CODE)->a, &len) == NULL &&
              len == 0u);
    }
    for (code = 0u; code < 1000u; code++) {
        bool named = false;

        for (i = 0u; i < COUNT(es10_cancel_error_codes); i++) {
            named = named || es10_cancel_error_codes[i].value == code;
        }
        len = 99u;
        CHECK((urdos_es10_cancel_error_encode(room, ROOM, code, &len) != NULL) == named && (len != 0u) == named);
    }
    /* Every reason of the type is one a request may bring (the vectors of the requests walk them); the names are the page's. */
    CHECK(URDOS_ES10_CANCEL_UNDEFINED_REASON == 127 && URDOS_ES10_CANCEL_LOAD_BPP_EXECUTION_ERROR == 5 &&
          URDOS_ES10_CANCEL_ERROR_INVALID_TRANSACTION_ID == 5 && URDOS_ES10_AUTHENTICATE_CI_PK_UNKNOWN == 7 &&
          URDOS_ES10_DOWNLOAD_INVALID_TRANSACTION_ID == 5 && URDOS_ES10_AUTHENTICATE_INVALID_OID == 5);
    CHECK(URDOS_ES10_RELEASE_COUNT == 12 && URDOS_ES10_RELEASE_LPA_SVN == 11 && URDOS_ES10_RELEASE_EUTRAN_EPC == 5);
}

/* ---- the bound profile package ---- */

typedef struct {
    const uint8_t *bpp;
    size_t len;
    const es10_bpp_step *steps;
    size_t count;
} package;

static const package packages[] = {
    { es10_bpp_plain, sizeof(es10_bpp_plain), es10_bpp_plain_steps, COUNT(es10_bpp_plain_steps) },
    { es10_bpp_keyed, sizeof(es10_bpp_keyed), es10_bpp_keyed_steps, COUNT(es10_bpp_keyed_steps) },
    { es10_bpp_synthetic, sizeof(es10_bpp_synthetic), es10_bpp_synthetic_steps, COUNT(es10_bpp_synthetic_steps) },
};

/* The largest of the packages, with room for a command that is made longer. */
static uint8_t work[16384];

static urdos_es10_bpp_status feed_step(urdos_es10_bpp *b, const uint8_t *bpp, const es10_bpp_step *s, urdos_es10_bpp_command *c)
{
    return urdos_es10_bpp_feed(b, &bpp[s->at], s->len, s->block, s->last, c);
}

static bool nothing(const urdos_es10_bpp_command *c)
{
    static const urdos_es10_bpp_command none;

    return c->header == none.header && c->promised == 0u && c->segment == none.segment && c->tag == 0u && c->data == NULL && c->length == 0u &&
           c->at == 0u && c->whole_length == 0u && c->value_at == 0u && !c->ends && !c->package_ends;
}

/* The reference writes a tag as its octets: 'BF23' is [35] constructed, '86' to '88' are [6] to [8]. */
static urdos_der_tag tag_of(uint32_t octets)
{
    return (octets == 0xBF23u) ? URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 35u) : URDOS_DER_TAG(octets & 0xE0u, octets & 0x1Fu);
}

static bool command_is(const urdos_es10_bpp_command *c, const uint8_t *bpp, const es10_bpp_step *s)
{
    if (c->header != s->header || c->promised != s->promised || c->segment != s->segment || c->ends != s->ends ||
        c->package_ends != s->package_ends) {
        return false;
    }
    if (s->segment == URDOS_ES10_BPP_NO_SEGMENT) {
        return c->data == NULL && c->length == 0u && c->tag == 0u && c->whole_length == 0u;
    }
    return c->tag == tag_of(s->tag) && c->data == &bpp[s->at + s->piece_at] && c->length == s->piece_len && c->at == s->tlv_at &&
           c->whole_length == s->whole && c->value_at == s->value_at;
}

/* The steps [from, to) fed; false at the first that is not taken as the reference has it. */
static bool replay(urdos_es10_bpp *b, const uint8_t *bpp, const es10_bpp_step *steps, size_t from, size_t to)
{
    size_t k;

    for (k = from; k < to; k++) {
        urdos_es10_bpp_command c;

        if (feed_step(b, bpp, &steps[k], &c) != URDOS_ES10_BPP_FINE || !command_is(&c, bpp, &steps[k])) {
            return false;
        }
    }
    return true;
}

/* A package gets through whole. */
static bool loads(const uint8_t *bpp, const es10_bpp_step *steps, size_t count, uint32_t segment_max)
{
    urdos_es10_bpp b;
    urdos_es10_bpp_command c;
    size_t k;

    urdos_es10_bpp_begin(&b, segment_max);
    for (k = 0u; k < count; k++) {
        if (urdos_es10_bpp_done(&b) || feed_step(&b, bpp, &steps[k], &c) != URDOS_ES10_BPP_FINE) {
            return false;
        }
    }
    return urdos_es10_bpp_done(&b);
}

static void test_bpp_vectors(void)
{
    size_t p;

    for (p = 0u; p < COUNT(packages); p++) {
        const package *pk = &packages[p];
        urdos_es10_bpp b;
        urdos_es10_bpp_command c;
        urdos_es10_initialise_request r;
        size_t k;
        size_t total = 0u;

        CHECK(pk->steps[0].tag == 0xBF23u && pk->steps[pk->count - 1u].tag == 0x86u);
        urdos_es10_bpp_begin(&b, URDOS_ES10_BPP_SEGMENT);
        for (k = 0u; k < pk->count; k++) {
            const es10_bpp_step *s = &pk->steps[k];

            CHECK(!urdos_es10_bpp_done(&b));
            CHECK_EQ_U(feed_step(&b, pk->bpp, s, &c), URDOS_ES10_BPP_FINE);
            if (!command_is(&c, pk->bpp, s)) {
                URDOS_TEST_FAIL("FAILED %s:%d: package %u, command %u is not what the reference has\n", __FILE__, __LINE__, (unsigned)p,
                                (unsigned)k);
            }
            urdos_test_checks++;
            total += s->len;
            if (k == 0u) {
                /* The request in clear, whole in the first command: its decode takes it as it was handed out. */
                CHECK(c.at == 0u && c.ends);
                CHECK_EQ_U(urdos_es10_initialise_request_decode(c.data, c.length, &r), URDOS_ES10_FINE);
                CHECK(r.reason == URDOS_ES10_REASON_NONE && r.key_type == 0x88u && r.key_length == 0x10u);
                if (p < 2u) {
                    /* What pySim's SM-DP+ signed for this very package. */
                    uint8_t object[80];
                    size_t len = 0u;
                    const uint8_t *otpk = urdos_es10_otpk_object(object, sizeof(object), es10_euicc_otpk, sizeof(es10_euicc_otpk), &len);

                    CHECK(otpk != NULL && r.signed_part.length + len == sizeof(es10_bpp_signed) &&
                          memcmp(r.signed_part.data, es10_bpp_signed, r.signed_part.length) == 0 &&
                          memcmp(otpk, &es10_bpp_signed[r.signed_part.length], len) == 0);
                }
            }
        }
        CHECK(urdos_es10_bpp_done(&b) && c.package_ends && total == pk->len);
        /* Nothing is taken after the package. */
        CHECK_EQ_U(feed_step(&b, pk->bpp, &pk->steps[0], &c), URDOS_ES10_BPP_UNEXPECTED);
        CHECK(feed_step(&b, pk->bpp, &pk->steps[pk->count - 1u], &c) != URDOS_ES10_BPP_FINE);
        CHECK(nothing(&c) && urdos_es10_bpp_done(&b));
        CHECK(loads(pk->bpp, pk->steps, pk->count, URDOS_ES10_BPP_SEGMENT));
        CHECK(loads(pk->bpp, pk->steps, pk->count, 0xFFFFFFFFu));
    }
    /* A TLV longer than the caller takes is refused: the packages have segments of the 1020 octets of clause 2.5.3. */
    CHECK(!loads(es10_bpp_plain, es10_bpp_plain_steps, COUNT(es10_bpp_plain_steps), URDOS_ES10_BPP_SEGMENT - 1u));
    CHECK(!loads(es10_bpp_synthetic, es10_bpp_synthetic_steps, COUNT(es10_bpp_synthetic_steps), URDOS_ES10_BPP_SEGMENT - 1u));
    CHECK(!loads(es10_bpp_plain, es10_bpp_plain_steps, COUNT(es10_bpp_plain_steps), 0u));
}

/* A command that must not be taken, at step k: refused with `want`, nothing handed out, the recogniser as it was. */
static void refused(const urdos_es10_bpp *before, const uint8_t *data, size_t len, uint8_t block, bool last, urdos_es10_bpp_status want,
                    unsigned p, unsigned k, int line)
{
    urdos_es10_bpp b = *before;
    urdos_es10_bpp_command c;
    urdos_es10_bpp_status got;

    memset(&c, 0xEE, sizeof(c));
    got = urdos_es10_bpp_feed(&b, data, len, block, last, &c);
    urdos_test_checks++;
    if (got != want || !nothing(&c) || memcmp(&b, before, sizeof(b)) != 0) {
        URDOS_TEST_FAIL("FAILED %s:%d: package %u, command %u: status %u, expected %u\n", __FILE__, line, p, k, (unsigned)got, (unsigned)want);
    }
}

/* What a terminal may get wrong about each command of each package; after each refusal the right command is still taken. */
static void test_bpp_refusals(void)
{
    size_t p;

    for (p = 0u; p < COUNT(packages); p++) {
        const package *pk = &packages[p];
        size_t k;

        for (k = 0u; k < pk->count; k++) {
            const es10_bpp_step *s = &pk->steps[k];
            const uint8_t *data = &pk->bpp[s->at];
            urdos_es10_bpp b;
            urdos_es10_bpp before;

            urdos_es10_bpp_begin(&b, URDOS_ES10_BPP_SEGMENT);
            CHECK(replay(&b, pk->bpp, pk->steps, 0u, k));
            before = b;
            /* Another block number: a segment begins at 0 and counts on. */
            refused(&before, data, s->len, (uint8_t)(s->block + 1u), s->last, URDOS_ES10_BPP_BAD, (unsigned)p, (unsigned)k, __LINE__);
            refused(&before, data, s->len, (uint8_t)(s->block + 255u), s->last, URDOS_ES10_BPP_BAD, (unsigned)p, (unsigned)k, __LINE__);
            /* The last block of a chain is the one that ends the TLV, and no other. */
            refused(&before, data, s->len, s->block, !s->last, URDOS_ES10_BPP_BAD, (unsigned)p, (unsigned)k, __LINE__);
            /* No data. */
            refused(&before, data, 0u, s->block, s->last, URDOS_ES10_BPP_BAD, (unsigned)p, (unsigned)k, __LINE__);
            refused(&before, NULL, s->len, s->block, s->last, URDOS_ES10_BPP_BAD, (unsigned)p, (unsigned)k, __LINE__);
            if (s->last) {
                /* An octet short of what the header promised, and an octet over it. */
                refused(&before, data, s->len - 1u, s->block, true, URDOS_ES10_BPP_BAD, (unsigned)p, (unsigned)k, __LINE__);
                memcpy(work, data, s->len);
                work[s->len] = 0x00u;
                refused(&before, work, s->len + 1u, s->block, true, URDOS_ES10_BPP_BAD, (unsigned)p, (unsigned)k, __LINE__);
                /* The same in a block that says more is to come: what is over is not counted into a next TLV. */
                refused(&before, work, s->len + 1u, s->block, false, URDOS_ES10_BPP_BAD, (unsigned)p, (unsigned)k, __LINE__);
            }
            if (s->block == 0u) {
                size_t n;

                /* A leading tag that is none of the package's: '6A 88' and the download goes on (clause 3.1.5). */
                memcpy(work, data, s->len);
                work[0] = 0x99u;
                refused(&before, work, s->len, 0u, s->last, URDOS_ES10_BPP_UNEXPECTED, (unsigned)p, (unsigned)k, __LINE__);
                /* The segment that is due after this one, in its place. */
                if (k + 1u < pk->count && pk->steps[k + 1u].block == 0u && pk->bpp[pk->steps[k + 1u].at] != data[0] &&
                    !(s->header == URDOS_ES10_BPP_SECOND_87 && pk->steps[k + 1u].header == URDOS_ES10_BPP_SEQUENCE_86)) {
                    refused(&before, &pk->bpp[pk->steps[k + 1u].at], pk->steps[k + 1u].len, 0u, pk->steps[k + 1u].last,
                            URDOS_ES10_BPP_UNEXPECTED, (unsigned)p, (unsigned)k, __LINE__);
                }
                /* A header that is cut: every length of the command short of its headers. */
                for (n = 1u; n < ((s->segment == URDOS_ES10_BPP_NO_SEGMENT) ? s->len : s->piece_at + s->value_at); n++) {
                    refused(&before, data, n, 0u, s->last, URDOS_ES10_BPP_BAD, (unsigned)p, (unsigned)k, __LINE__);
                    refused(&before, data, n, 0u, !s->last, URDOS_ES10_BPP_BAD, (unsigned)p, (unsigned)k, __LINE__);
                }
            }
            /* The recogniser is where it was. */
            CHECK(replay(&b, pk->bpp, pk->steps, k, k + 1u));
        }
    }
}

/* Every header of every package with a length one more and one less than it has: no such package gets through. */
static void test_bpp_lengths(void)
{
    size_t p;

    for (p = 0u; p < COUNT(packages); p++) {
        const package *pk = &packages[p];
        size_t k;
        unsigned through = 0u;
        unsigned headers = 0u;

        for (k = 0u; k < pk->count; k++) {
            const es10_bpp_step *s = &pk->steps[k];
            /* The last octet of each header the command begins with: the sequence's, and the TLV's. */
            size_t ends[2];
            size_t n = 0u;
            size_t i;

            if (s->block != 0u) {
                continue;
            }
            if (s->header != URDOS_ES10_BPP_NO_HEADER) {
                ends[n++] = s->at + ((s->segment == URDOS_ES10_BPP_NO_SEGMENT) ? s->len : s->piece_at) - 1u;
            }
            if (s->segment != URDOS_ES10_BPP_NO_SEGMENT) {
                ends[n++] = s->at + s->piece_at + s->value_at - 1u;
            }
            for (i = 0u; i < n; i++) {
                memcpy(work, pk->bpp, pk->len);
                work[ends[i]]++;
                through += loads(work, pk->steps, pk->count, 0xFFFFFFFFu) ? 1u : 0u;
                work[ends[i]] = (uint8_t)(work[ends[i]] - 2u);
                through += loads(work, pk->steps, pk->count, 0xFFFFFFFFu) ? 1u : 0u;
                headers++;
            }
        }
        CHECK_EQ_U(through, 0u);
        CHECK(headers >= 12u);
    }
}

static uint8_t nibble(char c)
{
    return (uint8_t)((c <= '9') ? c - '0' : c - 'A' + 10);
}

static urdos_es10_bpp_status feed_hex(urdos_es10_bpp *b, const char *hex, uint8_t block, bool last, urdos_es10_bpp_command *c)
{
    uint8_t data[64];
    size_t n = 0u;

    for (; hex[2u * n] != '\0' && n < sizeof(data); n++) {
        data[n] = (uint8_t)((nibble(hex[2u * n]) << 4) | nibble(hex[2u * n + 1u]));
    }
    return urdos_es10_bpp_feed(b, data, n, block, last, c);
}

/* A run of commands, each a segment by itself; the status of the last, with every one before it taken. */
static urdos_es10_bpp_status run(urdos_es10_bpp *b, const char *const *hex, size_t count)
{
    urdos_es10_bpp_command c;
    urdos_es10_bpp_status status = URDOS_ES10_BPP_BAD;
    size_t i;

    urdos_es10_bpp_begin(b, URDOS_ES10_BPP_SEGMENT);
    for (i = 0u; i < count; i++) {
        status = feed_hex(b, hex[i], 0u, true, &c);
        if (status != URDOS_ES10_BPP_FINE && i + 1u < count) {
            return (urdos_es10_bpp_status)99;
        }
    }
    return status;
}

/* Leaves the recogniser in `b`. */
#define RUN(want, ...)                                                          \
    do {                                                                        \
        static const char *const run_hex[] = { __VA_ARGS__ };                   \
        CHECK_EQ_U(run(&b, run_hex, COUNT(run_hex)), want);                     \
    } while (0)

/* The order of clause 2.5.4 and the cuts of clause 2.5.5 on packages small enough to read: 'BF23' here holds one octet. */
static void test_bpp_order(void)
{
    urdos_es10_bpp b;
    urdos_es10_bpp_command c;

    /* With the keys' sequence and without, and a second TLV in each sequence, each a segment by itself. */
    RUN(URDOS_ES10_BPP_FINE, "BF3618BF230100", "A0038701AA", "A103", "8801BB", "A2038701DD", "A303", "8601CC");
    CHECK(urdos_es10_bpp_done(&b));
    RUN(URDOS_ES10_BPP_FINE, "BF3618BF230100", "A0038701AA", "A103", "8801BB", "A2038701DD", "A303");
    CHECK(!urdos_es10_bpp_done(&b));
    RUN(URDOS_ES10_BPP_FINE, "BF3613BF230100", "A0038701AA", "A103", "8801BB", "A303", "8601CC");
    CHECK(urdos_es10_bpp_done(&b));
    RUN(URDOS_ES10_BPP_FINE, "BF3628BF230100", "A0078701AA", "8702AAAA", "A107", "8801BB", "8802BBBB", "A2078701DD", "8702DDDD", "A307",
        "8601CC", "8602CCCC");
    CHECK(urdos_es10_bpp_done(&b));
    /* A TLV of no octets is one to the recogniser; what it holds is for who opens it. */
    RUN(URDOS_ES10_BPP_FINE, "BF3614BF230100", "A0028700", "A102", "8800", "A2028700", "A302", "8600");
    CHECK(urdos_es10_bpp_done(&b));
    /* A second TLV in the command of the first: a segment is one TLV. */
    RUN(URDOS_ES10_BPP_BAD, "BF3628BF230100", "A0078701AA8702AAAA");
    RUN(URDOS_ES10_BPP_BAD, "BF3628BF230100", "A0078701AA", "8702AAAA", "A107", "8801BB8802BBBB");
    /* The header of 'A1' or of 'A3' with its first TLV, or the header of 'A0' or of 'A2' without. */
    RUN(URDOS_ES10_BPP_BAD, "BF3618BF230100", "A0038701AA", "A1038801BB");
    RUN(URDOS_ES10_BPP_BAD, "BF3618BF230100", "A0038701AA", "A103", "8801BB", "A2038701DD", "A3038601CC");
    RUN(URDOS_ES10_BPP_BAD, "BF3618BF230100", "A003");
    RUN(URDOS_ES10_BPP_BAD, "BF3618BF230100", "A0038701AA", "A103", "8801BB", "A203");
    /* The package's header by itself, or without the request behind it. */
    RUN(URDOS_ES10_BPP_BAD, "BF3618");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618A0038701AA");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF230100");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "A0038701AA");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "8601CC");
    /* Each sequence out of its place. */
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A103");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A2038701DD");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A303");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "BF3618BF230100");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A0038701AA", "A0038701AA");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A0038701AA", "A2038701DD");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A0038701AA", "A303");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A0038701AA", "A103", "8801BB", "A103");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A0038701AA", "A103", "8801BB", "A0038701AA");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A0038701AA", "A103", "8801BB", "A2038701DD", "A2038701DD");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A0038701AA", "A103", "8801BB", "A2038701DD", "A103");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A0038701AA", "A103", "8801BB", "A2038701DD", "A303", "8601CC", "8601CC");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A0038701AA", "A103", "8801BB", "A2038701DD", "A303", "8601CC", "A303");
    /* A TLV of another sequence where this one's is due, and the next sequence while this one has octets to come. */
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A0038801AA");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A0038601AA");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A0038701AA", "A103", "8701BB");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A0038701AA", "A103", "8601BB");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A0038701AA", "A103", "8801BB", "A2038801DD");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A0038701AA", "A103", "8801BB", "A2038701DD", "A303", "8701CC");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3618BF230100", "A0038701AA", "A103", "8801BB", "A2038701DD", "A303", "8801CC");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3619BF230100", "A0048701AA", "A103");
    RUN(URDOS_ES10_BPP_UNEXPECTED, "BF3619BF230100", "A0038701AA", "A104", "8801BB", "A2038701DD");
    /* A sequence with nothing in it (Table 4: '87', '88', '86' are M; the second sequence "absent if no content"). */
    RUN(URDOS_ES10_BPP_BAD, "BF3615BF230100", "A000");
    RUN(URDOS_ES10_BPP_BAD, "BF3615BF230100", "A0038701AA", "A100");
    RUN(URDOS_ES10_BPP_BAD, "BF3615BF230100", "A0038701AA", "A103", "8801BB", "A200");
    RUN(URDOS_ES10_BPP_BAD, "BF3610BF230100", "A0038701AA", "A103", "8801BB", "A300");
    /* What a header promises and what holds it: the request in the package, a sequence in the package, a TLV in its sequence. */
    RUN(URDOS_ES10_BPP_BAD, "BF3603BF230100");
    RUN(URDOS_ES10_BPP_BAD, "BF3608BF230100", "A0038701AA");
    RUN(URDOS_ES10_BPP_BAD, "BF3618BF230100", "A0028701AA");
    RUN(URDOS_ES10_BPP_BAD, "BF3618BF230100", "A0038701AA", "A103", "8802BBBB");
    RUN(URDOS_ES10_BPP_BAD, "BF3618BF230100", "A0038701AA", "A103", "8801BB", "A2038701DD", "A303", "8602CCCC");
    /* The sequence of '86' is the last thing of the package: neither short of its end nor beyond it. */
    RUN(URDOS_ES10_BPP_BAD, "BF3619BF230100", "A0038701AA", "A103", "8801BB", "A2038701DD", "A303");
    RUN(URDOS_ES10_BPP_BAD, "BF3617BF230100", "A0038701AA", "A103", "8801BB", "A2038701DD", "A303");
    RUN(URDOS_ES10_BPP_BAD, "BF3614BF230100", "A0038701AA", "A103", "8801BB", "A303");
    /* A header that is not DER: a length in the long form that the short one holds, the indefinite form, a tag in the
     * long form that the short one holds. */
    RUN(URDOS_ES10_BPP_BAD, "BF368118BF230100");
    RUN(URDOS_ES10_BPP_BAD, "BF3680BF230100");
    RUN(URDOS_ES10_BPP_BAD, "BF3618BF23810100");
    RUN(URDOS_ES10_BPP_BAD, "BF3618BF230100", "A081038701AA");
    RUN(URDOS_ES10_BPP_BAD, "BF3618BF230100", "A003878001AA");
    RUN(URDOS_ES10_BPP_BAD, "BF3618BF230100", "A0038701AA", "A18103");
    RUN(URDOS_ES10_BPP_BAD, "BF3618BF230100", "A0038701AA", "A103", "888101BB");
    RUN(URDOS_ES10_BPP_BAD, "BF3618BF230100", "A0038701AA", "A103", "9F0801BB");
    /* A package of more than four length octets' worth is no package the walker reads. */
    RUN(URDOS_ES10_BPP_BAD, "BF36850100000000BF230100");

    /* A TLV in blocks of one octet: the block number counts on from 0 and comes round after 255. */
    {
        static uint8_t big[4u + 4u + 600u];
        size_t n;
        unsigned fine = 0u;

        urdos_es10_bpp_begin(&b, URDOS_ES10_BPP_SEGMENT);
        CHECK_EQ_U(feed_hex(&b, "BF3682026DBF230100", 0u, true, &c), URDOS_ES10_BPP_FINE);
        CHECK(c.header == URDOS_ES10_BPP_PACKAGE && c.promised == 0x26Du && c.segment == URDOS_ES10_BPP_INITIALISE && c.length == 4u);
        memset(big, 0x5A, sizeof(big));
        memcpy(big, "\xA0\x82\x02\x5C\x87\x82\x02\x58", 8u);
        /* The headers have to come whole in the first block: one octet of them, then all of them. */
        CHECK_EQ_U(urdos_es10_bpp_feed(&b, big, 7u, 0u, false, &c), URDOS_ES10_BPP_BAD);
        CHECK_EQ_U(urdos_es10_bpp_feed(&b, big, 8u, 0u, false, &c), URDOS_ES10_BPP_FINE);
        CHECK(c.header == URDOS_ES10_BPP_FIRST_87 && c.promised == 604u && c.segment == URDOS_ES10_BPP_CONFIGURE && c.length == 4u &&
              c.whole_length == 604u && c.value_at == 4u && c.at == 0u && !c.ends);
        for (n = 8u; n < sizeof(big); n++) {
            bool last = n + 1u == sizeof(big);
            urdos_es10_bpp_status status = urdos_es10_bpp_feed(&b, &big[n], 1u, (uint8_t)(n - 7u), last, &c);

            fine += (status == URDOS_ES10_BPP_FINE && c.at == n - 4u && c.length == 1u && c.data == &big[n] && c.ends == last &&
                     c.header == URDOS_ES10_BPP_NO_HEADER)
                        ? 1u
                        : 0u;
        }
        CHECK_EQ_U(fine, sizeof(big) - 8u);
        CHECK_EQ_U(feed_hex(&b, "A103", 0u, true, &c), URDOS_ES10_BPP_FINE);
    }
}

void test_es10_rsp(void)
{
    test_requests();
    test_signed_part();
    test_signed_responses();
    test_error_responses();
    test_bpp_vectors();
    test_bpp_refusals();
    test_bpp_lengths();
    test_bpp_order();
}
