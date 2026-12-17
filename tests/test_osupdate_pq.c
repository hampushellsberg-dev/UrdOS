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
 * UrdOS tests: the hybrid OS image: ECDSA P-256 and ML-DSA (FIPS 204) both, on an image, an order and a rotation;
 * either failing refuses. The check's new verdicts and its order, the boot code's media rule, a first install, a
 * rotation whose kept evidence carries the root's ML-DSA signature, the power cut at each flash operation of that
 * rotation and a bad program at each, and the room a root of ML-DSA-87 would need. Keys are test keys: the P-256
 * scalars of tests/test_osupdate.c and ML-DSA keys from seeds of this file (tests/mldsa_sign.c).
 */
#include <string.h>

#include "check.h"
#include "flash_model.h"
#include "mldsa_sign.h"
#include "support.h"
#include "urdos/crypto.h"
#include "urdos/osupdate.h"
#include "urdos/pq.h"
#include "urdos/rsp_pki.h"

void test_osupdate_pq(void);

static const char *const TEST_PRIVATE[3] = {
    "00511A7E57000000000000000000000000000000000000000000000000000001",
    "00511A7E57000000000000000000000000000000000000000000000000000002",
    "00511A7E57000000000000000000000000000000000000000000000000000003",
};

/* The region with erase units of 4 KB, as the Pico 2's flash has them (ports/pico2/osboot.h): the evidence needs them. */
#define PROGRAM 256u
#define ERASE 4096u
#define REC0 0u
#define REC1 ERASE
#define CARRY_AT (2u * ERASE)
#define CARRY_SIZE 8192u
#define SLOT 16384u
#define SLOT0 (CARRY_AT + CARRY_SIZE)
#define SLOT1 (SLOT0 + SLOT)
#define PAYLOAD_AT ERASE
#define REGION (SLOT1 + SLOT)
#define CAPACITY (SLOT - PAYLOAD_AT)
#define SET URDOS_MLDSA_65
#define PK_MAX 2592u
#define SK_MAX 4896u
#define SIG_MAX 4627u
#define IMAGE_MAX (URDOS_OSU_HEADER_LEN + CAPACITY)

static flash_model region;
static urdos_osu_medium medium;
static uint8_t scratch[PROGRAM];
static uint8_t ec_private[3][URDOS_RSP_PRIVATE_LEN];
static urdos_rsp_public_key keys[3];
static urdos_osu_pq_key pq_keys[3];
static uint8_t ml_public[3][PK_MAX];
static uint8_t ml_private[3][SK_MAX];
static uint8_t eid[URDOS_OSU_EID_LEN] = { 0x89u, 0x04u, 0x90u, 0x32u, 0x00u, 0x00u, 0x00u, 0x00u,
                                          0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x10u, 0x04u };

static bool counter_bytes(void *context, uint8_t *into, size_t len)
{
    size_t i;

    (void)context;
    for (i = 0u; i < len; i++) {
        into[i] = (uint8_t)(i * 13u + 7u);
    }
    return true;
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* The keys: index 0 the operational key, 1 the root, 2 none in the boot code (the key a rotation brings). */
static void setup_keys(void)
{
    uint8_t shared[URDOS_RSP_PRIVATE_LEN];
    uint8_t xi[32];
    unsigned k;

    for (k = 0u; k < 3u; k++) {
        CHECK_EQ_U(hex_bytes(TEST_PRIVATE[k], ec_private[k], sizeof(ec_private[k])), URDOS_RSP_PRIVATE_LEN);
        keys[k].curve = (uint8_t)URDOS_RSP_CURVE_P256;
        CHECK(urdos_rsp_ecka(URDOS_RSP_CURVE_P256, ec_private[k], NULL, 0u, counter_bytes, NULL, keys[k].point, shared));
        memset(xi, 0, sizeof(xi));
        memcpy(xi, "URDOS test ML-DSA key", 21u);
        xi[31] = (uint8_t)k;
        CHECK(test_mldsa_keygen(SET, xi, ml_public[k], ml_private[k]));
        pq_keys[k].set = SET;
        CHECK(urdos_sha256(ml_public[k], urdos_mldsa_public_len(SET), pq_keys[k].hash));
    }
}

/* The boot code's trust of a hybrid build: keys 0 and 1, key 1 the root; the ML-DSA halves; the verification. */
static urdos_osu_trust hybrid_trust(void)
{
    urdos_osu_trust trust;

    memset(&trust, 0, sizeof(trust));
    trust.keys = keys;
    trust.key_count = 2u;
    trust.target = URDOS_OSU_TARGET_WORKSTATION;
    trust.roots = 0x02u;
    trust.pq = pq_keys;
    trust.verify = urdos_mldsa_verify;
    trust.root_public = ml_public[1];
    return trust;
}

typedef struct {
    uint8_t format;
    uint8_t key;       /* the index the header names */
    uint8_t flags;
    uint32_t rollback;
    uint32_t payload_len;
    const uint8_t *data; /* NULL: made from the length */
    uint8_t ec_signer;   /* the private keys that sign, whatever `key` says */
    uint8_t ml_signer;
    uint8_t pk_of;       /* the ML-DSA public key the trailer carries */
    const char *ctx;     /* the context string of the ML-DSA signature */
} fields;

static fields defaults(void)
{
    fields f;

    memset(&f, 0, sizeof(f));
    f.format = URDOS_OSU_FORMAT_HYBRID;
    f.rollback = 1u;
    f.payload_len = 1000u;
    f.ctx = URDOS_OSU_PQ_CONTEXT;
    return f;
}

/* The header, both signatures, the payload and the trailer (format 2); the image's length. */
static size_t make_image(uint8_t *image, const fields *f)
{
    uint8_t *h = image;
    uint32_t pk_len = urdos_mldsa_public_len(SET);
    uint8_t *t = &image[URDOS_OSU_HEADER_LEN + f->payload_len];
    uint32_t i;

    memset(h, 0, URDOS_OSU_HEADER_LEN);
    memcpy(h, "URDOS-OS", 8u);
    h[8] = f->format;
    h[9] = URDOS_OSU_TARGET_WORKSTATION;
    h[10] = f->key;
    h[11] = f->flags;
    h[13] = 1u;
    h[14] = 2u;
    h[15] = 7u;
    h[17] = 1u;
    h[20] = 0x89u;
    h[21] = 0x04u;
    h[22] = 0x90u;
    h[23] = 0x32u;
    put32(&h[24], f->rollback);
    put32(&h[28], f->payload_len);
    for (i = 0u; i < f->payload_len; i++) {
        image[URDOS_OSU_HEADER_LEN + i] = (f->data != NULL) ? f->data[i] : (uint8_t)(i * 31u + (i >> 8));
    }
    CHECK(urdos_sha256(&image[URDOS_OSU_HEADER_LEN], f->payload_len, &h[32]));
    CHECK_EQ_U(urdos_rsp_sign(URDOS_RSP_CURVE_P256, ec_private[f->ec_signer], h, URDOS_OSU_SIGNED_LEN, NULL, 0u, counter_bytes, NULL,
                              &h[URDOS_OSU_SIGNED_LEN]),
               URDOS_RSP_OK);
    if (f->format != URDOS_OSU_FORMAT_HYBRID) {
        return URDOS_OSU_HEADER_LEN + f->payload_len;
    }
    t[0] = SET;
    memcpy(&t[1], ml_public[f->pk_of], pk_len);
    CHECK(test_mldsa_sign(SET, ml_private[f->ml_signer], (const uint8_t *)f->ctx, strlen(f->ctx), h, URDOS_OSU_SIGNED_LEN, &t[1u + pk_len]));
    return URDOS_OSU_HEADER_LEN + f->payload_len + urdos_osu_trailer_len(SET);
}

typedef struct {
    const uint8_t *bytes;
    size_t len;
} ram_image;

static bool ram_read(void *ctx, uint32_t at, uint8_t *into, size_t len)
{
    ram_image *image = (ram_image *)ctx;

    if (at > image->len || len > image->len - at) {
        return false;
    }
    memcpy(into, &image->bytes[at], len);
    return true;
}

static urdos_osu_verdict check_room(const uint8_t *image, size_t len, uint32_t room, const urdos_osu_trust *trust, urdos_osu_info *info)
{
    ram_image ram = { image, len };
    urdos_osu_source source;

    source.read = ram_read;
    source.ctx = &ram;
    source.header_at = 0u;
    source.payload_at = URDOS_OSU_HEADER_LEN;
    source.room = room;
    source.capacity = CAPACITY;
    return urdos_osu_check(&source, trust, 0u, info);
}

static urdos_osu_verdict check(const uint8_t *image, size_t len, const urdos_osu_trust *trust, urdos_osu_info *info)
{
    return check_room(image, len, (uint32_t)(len - URDOS_OSU_HEADER_LEN), trust, info);
}

/* Verifications that answer what a test asks, after counting the call. */
static unsigned stub_calls;
static urdos_pq_verdict stub_answer;

static urdos_pq_verdict stub_verify(uint8_t set, urdos_pq_read *pk, void *pk_ctx, uint32_t pk_at, urdos_pq_read *sig, void *sig_ctx,
                                    uint32_t sig_at, const uint8_t *ctx, size_t ctx_len, const uint8_t *msg, size_t msg_len)
{
    (void)set;
    (void)pk;
    (void)pk_ctx;
    (void)pk_at;
    (void)sig;
    (void)sig_ctx;
    (void)sig_at;
    (void)ctx;
    (void)ctx_len;
    (void)msg;
    (void)msg_len;
    stub_calls++;
    return stub_answer;
}

/* The fingerprint of key k with its ML-DSA half, written out here: SHA-256 of point || set || SHA-256(pk). */
static void identity_of_key(unsigned k, uint8_t id[URDOS_SHA256_LEN])
{
    uint8_t whole[URDOS_RSP_PUBLIC_LEN + 1u + URDOS_SHA256_LEN];

    memcpy(whole, keys[k].point, URDOS_RSP_PUBLIC_LEN);
    whole[URDOS_RSP_PUBLIC_LEN] = SET;
    CHECK(urdos_sha256(ml_public[k], urdos_mldsa_public_len(SET), &whole[URDOS_RSP_PUBLIC_LEN + 1u]));
    CHECK(urdos_sha256(whole, sizeof(whole), id));
}

/* Every verdict of the hybrid check, each by the one change that brings it; both halves have to hold. */
static void test_check(void)
{
    static uint8_t image[IMAGE_MAX];
    urdos_osu_trust trust = hybrid_trust();
    urdos_osu_trust plain;
    urdos_osu_info info;
    uint8_t id[URDOS_SHA256_LEN];
    uint32_t pk_len = urdos_mldsa_public_len(SET);
    uint32_t trailer = urdos_osu_trailer_len(SET);
    size_t at;
    size_t len;
    fields f = defaults();
    unsigned i;

    CHECK_EQ_U(trailer, 1u + 1952u + 3309u);
    CHECK_EQ_U(urdos_osu_trailer_len(URDOS_MLDSA_44), 1u + 1312u + 2420u);
    CHECK_EQ_U(urdos_osu_trailer_len(URDOS_MLDSA_87), 1u + 2592u + 4627u);
    CHECK_EQ_U(urdos_osu_trailer_len(0u), 0u);
    CHECK_EQ_U(urdos_osu_trailer_len(4u), 0u);
    CHECK_EQ_U(urdos_osu_pq_public_len(URDOS_MLDSA_87), 2592u);
    CHECK_EQ_U(urdos_osu_pq_public_len(0u), 0u);
    len = make_image(image, &f);
    CHECK_EQ_U(len, URDOS_OSU_HEADER_LEN + 1000u + trailer);
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_OK);
    CHECK_EQ_U(info.format, URDOS_OSU_FORMAT_HYBRID);
    CHECK_EQ_U(info.pq_set, SET);
    CHECK_EQ_U(info.trailer_len, trailer);
    /* What an installation is bound to: one fingerprint over both halves, written out here apart from the card's. */
    identity_of_key(0u, id);
    CHECK(memcmp(info.key_id, id, sizeof(id)) == 0);
    CHECK(urdos_osu_key_identity(&keys[0], &pq_keys[0], id));
    CHECK(memcmp(info.key_id, id, sizeof(id)) == 0);
    CHECK(urdos_osu_key_identity(&keys[0], NULL, id));
    CHECK(memcmp(info.key_id, id, sizeof(id)) != 0);

    /* No downgrade either way: format 1 under a hybrid boot code, format 2 under one of ECDSA alone. */
    plain = trust;
    plain.pq = NULL;
    plain.verify = NULL;
    plain.root_public = NULL;
    CHECK_EQ_U(check(image, len, &plain, &info), URDOS_OSU_FORMAT);
    f.format = URDOS_OSU_FORMAT_VERSION;
    len = make_image(image, &f);
    CHECK_EQ_U(check(image, len, &plain, &info), URDOS_OSU_OK);
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_FORMAT);
    f = defaults();
    len = make_image(image, &f);

    /* KEY: a key of the hybrid boot code without its ML-DSA half. */
    pq_keys[0].set = 0u;
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_KEY);
    pq_keys[0].set = 4u;
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_KEY);
    pq_keys[0].set = SET;
    /* LENGTH: the payload fits the slot, the trailer after it does not; CUT: the octets end inside the trailer. */
    put32(&image[28], CAPACITY - trailer + 1u);
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_LENGTH);
    put32(&image[28], CAPACITY - trailer);
    CHECK_EQ_U(check_room(image, len, CAPACITY, &trust, &info), URDOS_OSU_SIGNATURE);
    put32(&image[28], 1000u);
    CHECK_EQ_U(check(image, len - 1u, &trust, &info), URDOS_OSU_CUT);
    CHECK_EQ_U(check(image, URDOS_OSU_HEADER_LEN + 1000u, &trust, &info), URDOS_OSU_CUT);
    /* READ: the room says the trailer is there and the medium cannot read it (its set octet, then its key). */
    CHECK_EQ_U(check_room(image, URDOS_OSU_HEADER_LEN + 1000u, 1000u + trailer, &trust, &info), URDOS_OSU_READ);
    CHECK_EQ_U(check_room(image, URDOS_OSU_HEADER_LEN + 1000u + 100u, 1000u + trailer, &trust, &info), URDOS_OSU_READ);
    CHECK_EQ_U(check_room(image, len - 1u, 1000u + trailer, &trust, &info), URDOS_OSU_READ);

    /* ECDSA first: a bad ECDSA signature is SIGNATURE whatever the ML-DSA half says, and the ML-DSA half is not asked. */
    trust.verify = stub_verify;
    stub_calls = 0u;
    stub_answer = URDOS_PQ_OK;
    image[URDOS_OSU_SIGNED_LEN + 5u] ^= 0x01u;
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_SIGNATURE);
    CHECK_EQ_U(stub_calls, 0u);
    image[URDOS_OSU_SIGNED_LEN + 5u] ^= 0x01u;
    /* The verification's every answer reaches its verdict: BAD is PQ, READ is READ, no memory is CHECK_FAILED. */
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_OK);
    CHECK_EQ_U(stub_calls, 1u);
    stub_answer = URDOS_PQ_BAD;
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_PQ);
    stub_answer = URDOS_PQ_READ;
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_READ);
    stub_answer = URDOS_PQ_NO_MEMORY;
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_CHECK_FAILED);
    trust.verify = NULL;
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_CHECK_FAILED);
    trust.verify = urdos_mldsa_verify;

    /* PQ: the trailer's set, its public key (one octet of it), its signature (the first, a middle and the last octet). */
    at = URDOS_OSU_HEADER_LEN + 1000u;
    image[at] = URDOS_MLDSA_44;
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_PQ);
    image[at] = SET;
    for (i = 0u; i < 3u; i++) {
        size_t octet = at + 1u + ((i == 0u) ? 0u : (i == 1u) ? pk_len / 2u : pk_len - 1u);

        image[octet] ^= 0x10u;
        CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_PQ);
        image[octet] ^= 0x10u;
    }
    for (i = 0u; i < 3u; i++) {
        size_t octet = at + 1u + pk_len + ((i == 0u) ? 0u : (i == 1u) ? 1500u : 3308u);

        image[octet] ^= 0x01u;
        CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_PQ);
        image[octet] ^= 0x01u;
    }
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_OK);
    /* The ML-DSA half of another key: its own key in the trailer (not the one the index names), or the right key with another's signature. */
    f.pk_of = 1u;
    f.ml_signer = 1u;
    len = make_image(image, &f);
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_PQ);
    f.pk_of = 0u;
    len = make_image(image, &f);
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_PQ);
    /* The right key, signed without the context string, or over the header with another context. */
    f = defaults();
    f.ctx = "";
    len = make_image(image, &f);
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_PQ);
    f.ctx = "URDOS-OT";
    len = make_image(image, &f);
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_PQ);
    /* An ECDSA signature of another key with the right ML-DSA half: SIGNATURE. */
    f = defaults();
    f.ec_signer = 1u;
    len = make_image(image, &f);
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_SIGNATURE);
    /* The rotation of format 2 has its own length: the hybrid one, never the first format's. */
    f = defaults();
    f.flags = URDOS_OSU_FLAG_ROTATE;
    f.key = 1u;
    f.ec_signer = 1u;
    f.ml_signer = 1u;
    f.pk_of = 1u;
    f.payload_len = URDOS_OSU_ROTATE_LEN;
    len = make_image(image, &f);
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_LENGTH);
    f.payload_len = URDOS_OSU_ROTATE_HYBRID_LEN;
    len = make_image(image, &f);
    CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_OK);
    CHECK_EQ_U(urdos_osu_order_length_in(URDOS_OSU_FORMAT_HYBRID, URDOS_OSU_FLAG_ROTATE), 154u);
    CHECK_EQ_U(urdos_osu_order_length_in(URDOS_OSU_FORMAT_VERSION, URDOS_OSU_FLAG_ROTATE), URDOS_OSU_ROTATE_LEN);
    CHECK_EQ_U(urdos_osu_order_length_in(URDOS_OSU_FORMAT_HYBRID, URDOS_OSU_FLAG_DELETE), URDOS_OSU_ORDER_LEN);
    /* The delete and terminate orders of format 2, under the operational key: both halves verify, either
     * failing refuses (another key's ECDSA half SIGNATURE, another key's ML-DSA signature PQ). */
    {
        static const uint8_t order_flags[2] = { URDOS_OSU_FLAG_DELETE, URDOS_OSU_FLAG_TERMINATE };
        unsigned k;

        for (k = 0u; k < 2u; k++) {
            f = defaults();
            f.flags = order_flags[k];
            f.payload_len = URDOS_OSU_ORDER_LEN;
            len = make_image(image, &f);
            CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_OK);
            CHECK_EQ_U(info.flags, order_flags[k]);
            f.ml_signer = 2u;
            len = make_image(image, &f);
            CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_PQ);
            f.ml_signer = 0u;
            f.ec_signer = 2u;
            len = make_image(image, &f);
            CHECK_EQ_U(check(image, len, &trust, &info), URDOS_OSU_SIGNATURE);
        }
    }
    CHECK(strcmp(urdos_osu_verdict_words(URDOS_OSU_PQ), "?") != 0);
}

static void region_fresh(void)
{
    uint32_t at;

    flash_model_init(&region, REGION, PROGRAM, ERASE);
    memset(&medium, 0, sizeof(medium));
    medium.flash = &region.api;
    medium.slot_at[0] = SLOT0;
    medium.slot_at[1] = SLOT1;
    medium.slot_size = SLOT;
    medium.payload_at = PAYLOAD_AT;
    medium.record_at[0] = REC0;
    medium.record_at[1] = REC1;
    medium.carry_at = CARRY_AT;
    medium.carry_size = CARRY_SIZE;
    medium.trust = hybrid_trust();
    for (at = 0u; at < REGION; at += ERASE) {
        CHECK(region.api.erase(region.api.ctx, at));
    }
}

static void slot_put(uint32_t slot, const uint8_t *image, size_t len)
{
    uint8_t unit[PROGRAM];
    uint32_t at;

    for (at = 0u; at < SLOT; at += ERASE) {
        CHECK(region.api.erase(region.api.ctx, slot + at));
    }
    memset(unit, 0xFF, sizeof(unit));
    memcpy(unit, image, URDOS_OSU_HEADER_LEN);
    CHECK(region.api.program(region.api.ctx, slot, unit, PROGRAM));
    for (at = 0u; at < len - URDOS_OSU_HEADER_LEN; at += PROGRAM) {
        size_t n = len - URDOS_OSU_HEADER_LEN - at;

        memset(unit, 0xFF, sizeof(unit));
        memcpy(unit, &image[URDOS_OSU_HEADER_LEN + at], n < PROGRAM ? n : PROGRAM);
        CHECK(region.api.program(region.api.ctx, slot + PAYLOAD_AT + at, unit, PROGRAM));
    }
}

static urdos_osu_record record_now(void)
{
    urdos_osu_record record;

    (void)urdos_osu_record_read(&medium, &record);
    return record;
}

static bool runs_in(const urdos_osu_boot_result *r, const uint8_t *image, uint8_t slot)
{
    return r->answer == URDOS_OSU_BOOT_RUN && r->slot == slot && memcmp(r->info.hash, &image[32], URDOS_SHA256_LEN) == 0;
}

static uint8_t image_a[IMAGE_MAX];
static size_t image_a_len;

/* The factory's state: A (key 0, both halves) installed in slot 0 and running, bound to key 0, the root key 1. */
static void factory(void)
{
    urdos_osu_boot_result r;
    uint8_t id[URDOS_SHA256_LEN];

    region_fresh();
    slot_put(SLOT0, image_a, image_a_len);
    r = urdos_osu_boot(&medium, scratch, sizeof(scratch));
    CHECK(runs_in(&r, image_a, 0u));
    CHECK_EQ_U(r.record.key, 0u);
    identity_of_key(1u, id);
    CHECK(memcmp(r.record.root, id, sizeof(id)) == 0);
    identity_of_key(0u, id);
    CHECK(memcmp(r.record.bound, id, sizeof(id)) == 0);
}

/* A rotation of format 2 to key `to` (point, set, hash of its ML-DSA key), number `rotation`, signed by the root. */
static size_t make_rotation_to(uint8_t *image, uint32_t rotation, uint8_t ml_signer, unsigned to)
{
    static uint8_t order[URDOS_OSU_ROTATE_HYBRID_LEN];
    urdos_osu_record record = record_now();
    fields f = defaults();

    memcpy(order, eid, URDOS_OSU_EID_LEN);
    memcpy(&order[URDOS_OSU_EID_LEN], record.hash, URDOS_SHA256_LEN);
    put32(&order[48], record.installs);
    put32(&order[52], rotation);
    memcpy(&order[56], keys[to].point, URDOS_RSP_PUBLIC_LEN);
    order[56u + URDOS_RSP_PUBLIC_LEN] = SET;
    memcpy(&order[57u + URDOS_RSP_PUBLIC_LEN], pq_keys[to].hash, URDOS_SHA256_LEN);
    f.flags = URDOS_OSU_FLAG_ROTATE;
    f.payload_len = URDOS_OSU_ROTATE_HYBRID_LEN;
    f.data = order;
    f.rollback = record.floor;
    f.key = 1u;
    f.ec_signer = 1u;
    f.ml_signer = ml_signer;
    f.pk_of = 1u;
    return make_image(image, &f);
}

static size_t make_rotation(uint8_t *image, uint32_t rotation, uint8_t ml_signer)
{
    return make_rotation_to(image, rotation, ml_signer, 2u);
}

/* The loader's steps with a rotation in slot 1: the check of now, the rule, the rotation taken. */
static urdos_osu_verdict take_rotation(const uint8_t *image, size_t len)
{
    urdos_osu_keys now;
    urdos_osu_info info;
    urdos_osu_source source;
    urdos_osu_verdict v;

    slot_put(SLOT1, image, len);
    CHECK(urdos_osu_keys_now(&medium, &now));
    source = urdos_osu_slot(&medium, 1u);
    v = urdos_osu_check(&source, &now.trust, now.record.floor, &info);
    if (v == URDOS_OSU_OK) {
        v = urdos_osu_admit(&now.record, &info, &image[URDOS_OSU_HEADER_LEN]);
    }
    if (v == URDOS_OSU_OK && !urdos_osu_rotate(&medium, 1u)) {
        v = URDOS_OSU_WRITE;
    }
    return v;
}

/* An update B under key `key` with the halves of `ec` and `ml`, armed with RETAIN in slot 1; the boot's answer. */
static urdos_osu_boot_result boot_update(uint8_t key, uint8_t ec, uint8_t ml, uint8_t *image)
{
    urdos_osu_record record;
    fields f = defaults();
    size_t len;

    f.flags = URDOS_OSU_FLAG_RETAIN;
    f.key = key;
    f.ec_signer = ec;
    f.ml_signer = ml;
    f.pk_of = ml;
    f.rollback = 2u;
    f.payload_len = 1200u;
    len = make_image(image, &f);
    slot_put(SLOT1, image, len);
    record = record_now();
    record.state = URDOS_OSU_STATE_PENDING;
    record.flags = URDOS_OSU_FLAG_RETAIN;
    CHECK(urdos_osu_record_write(&medium, &record));
    return urdos_osu_boot(&medium, scratch, sizeof(scratch));
}

/* The boot code's media rule, a first install, an update under each half, and the rotation in format 2. */

/* The record copy's sequence number (octets 4 to 7, big-endian), to find the copy written last. */
static uint32_t sequence_at(uint32_t at) {
    return ((uint32_t)region.bytes[at + 4u] << 24) | ((uint32_t)region.bytes[at + 5u] << 16) |
           ((uint32_t)region.bytes[at + 6u] << 8) | (uint32_t)region.bytes[at + 7u];
}
static void test_boot_and_rotation(void)
{
    static uint8_t image[IMAGE_MAX];
    static flash_model small;
    urdos_osu_medium m;
    urdos_osu_boot_result r;
    urdos_osu_keys now;
    urdos_osu_record record;
    uint8_t id[URDOS_SHA256_LEN];
    fields f = defaults();
    size_t len;
    uint32_t ev_at;

    image_a_len = make_image(image_a, &f);
    region_fresh();
    CHECK(urdos_osu_medium_valid(&medium));
    /* A hybrid boot code needs the verification, every key's ML-DSA half, the root's public key, and room for the evidence. */
    m = medium;
    m.trust.verify = NULL;
    CHECK(!urdos_osu_medium_valid(&m));
    m = medium;
    m.trust.root_public = NULL;
    CHECK(!urdos_osu_medium_valid(&m));
    m.trust.roots = 0u;
    CHECK(urdos_osu_medium_valid(&m));
    pq_keys[0].set = 0u;
    CHECK(!urdos_osu_medium_valid(&medium));
    pq_keys[0].set = SET;
    /* A root of ML-DSA-87 keeps 128 + 154 + 1 + 4,627 octets beside a record unit, more than a 4 KB sector leaves. */
    pq_keys[1].set = URDOS_MLDSA_87;
    CHECK(!urdos_osu_medium_valid(&medium));
    pq_keys[1].set = URDOS_MLDSA_44;
    CHECK(urdos_osu_medium_valid(&medium));
    pq_keys[1].set = SET;
    /* Erase units of 512 (tests/test_osupdate.c's geometry) leave no room for a hybrid root's evidence. */
    flash_model_init(&small, 65536u, PROGRAM, 512u);
    m = medium;
    m.flash = &small.api;
    m.record_at[0] = 0u;
    m.record_at[1] = 512u;
    m.carry_at = 1024u;
    m.carry_size = 8192u;
    m.slot_at[0] = 16384u;
    m.slot_at[1] = 32768u;
    m.payload_at = 512u;
    CHECK(!urdos_osu_medium_valid(&m));
    m.trust.roots = 0u;
    CHECK(urdos_osu_medium_valid(&m));

    /* A first install of format 2, bound to both halves of key 0 (factory checks the record). */
    factory();
    /* An update under key 0 with the ML-DSA half of key 1 (its own key in the trailer): refused PQ, A runs on. */
    r = boot_update(0u, 0u, 1u, image);
    CHECK(runs_in(&r, image_a, 0u));
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_PQ);
    /* Under both halves of key 0: started on trial in slot 1. */
    r = boot_update(0u, 0u, 0u, image);
    CHECK(runs_in(&r, image, 1u));
    CHECK(r.trial);

    /* The rotation to key 2: taken at once, bound to both halves of the new key, A runs by the identity the root signed. */
    factory();
    len = make_rotation(image, 1u, 1u);
    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_OK);
    record = record_now();
    CHECK_EQ_U(record.key, URDOS_OSU_KEY_ROTATED);
    CHECK_EQ_U(record.rotations, 1u);
    identity_of_key(2u, id);
    CHECK(memcmp(record.bound, id, sizeof(id)) == 0);
    CHECK(urdos_osu_keys_now(&medium, &now));
    CHECK_EQ_U(now.keys[URDOS_OSU_KEY_ROTATED].curve, URDOS_RSP_CURVE_P256);
    CHECK_EQ_U(now.pq[URDOS_OSU_KEY_ROTATED].set, SET);
    CHECK(memcmp(now.pq[URDOS_OSU_KEY_ROTATED].hash, pq_keys[2].hash, URDOS_SHA256_LEN) == 0);
    CHECK(now.has_named);
    r = urdos_osu_boot(&medium, scratch, sizeof(scratch));
    CHECK(runs_in(&r, image_a, 0u));
    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_REPLAY);
    /* The new key with another key's ML-DSA half: PQ; with its own: on trial. The retired key: BOUND. */
    {
        /* Key 2 is no constant of the boot code: its trust copy is now's; the trailer must carry key 2's ML-DSA key. */
        r = boot_update(URDOS_OSU_KEY_ROTATED, 2u, 0u, image);
        CHECK_EQ_U(r.record.verdict, URDOS_OSU_PQ);
        r = boot_update(0u, 0u, 0u, image);
        CHECK_EQ_U(r.record.verdict, URDOS_OSU_BOUND);
        r = boot_update(URDOS_OSU_KEY_ROTATED, 2u, 2u, image);
        CHECK(runs_in(&r, image, 1u));
        CHECK(r.trial);
    }

    /* The kept evidence: the root's ML-DSA signature is proved at every start; one bit of it changed and the key is gone. */
    factory();
    len = make_rotation(image, 1u, 1u);
    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_OK);
    ev_at = (sequence_at(REC0) > sequence_at(REC1)) ? REC0 : REC1;
    CHECK_EQ_U(region.bytes[ev_at + PROGRAM + 8u], URDOS_OSU_FORMAT_HYBRID);
    CHECK_EQ_U(region.bytes[ev_at + PROGRAM + URDOS_OSU_HEADER_LEN + URDOS_OSU_ROTATE_HYBRID_LEN], SET);
    /* The evidence ends after the signature: 3,592 octets, the rest of the sector erased. */
    CHECK_EQ_U(region.bytes[ev_at + PROGRAM + 3592u], 0xFFu);
    CHECK(memcmp(&region.bytes[ev_at + PROGRAM + 283u], &image[URDOS_OSU_HEADER_LEN + URDOS_OSU_ROTATE_HYBRID_LEN + 1u + 1952u], 3309u) == 0);
    region.bytes[ev_at + PROGRAM + 283u + 1000u] ^= 0x04u;
    CHECK(urdos_osu_keys_now(&medium, &now));
    CHECK_EQ_U(now.keys[URDOS_OSU_KEY_ROTATED].curve, 0u);
    CHECK_EQ_U(now.pq[URDOS_OSU_KEY_ROTATED].set, 0u);
    CHECK(!now.has_named);
    region.bytes[ev_at + PROGRAM + 283u + 1000u] ^= 0x04u;
    /* The kept set octet, and the root's public key the boot code holds (one octet of it): the key is gone too. */
    region.bytes[ev_at + PROGRAM + 282u] = URDOS_MLDSA_44;
    CHECK(urdos_osu_keys_now(&medium, &now));
    CHECK_EQ_U(now.keys[URDOS_OSU_KEY_ROTATED].curve, 0u);
    region.bytes[ev_at + PROGRAM + 282u] = SET;
    ml_public[1][7] ^= 0x01u;
    CHECK(urdos_osu_keys_now(&medium, &now));
    CHECK_EQ_U(now.keys[URDOS_OSU_KEY_ROTATED].curve, 0u);
    ml_public[1][7] ^= 0x01u;
    CHECK(urdos_osu_keys_now(&medium, &now));
    CHECK_EQ_U(now.keys[URDOS_OSU_KEY_ROTATED].curve, URDOS_RSP_CURVE_P256);
    /* The two key tiers in format 2: a rotation that makes the root (both halves) the operational key is ROOT. */
    factory();
    len = make_rotation_to(image, 1u, 1u, 1u);
    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_ROOT);
    /* A rotation the root signed with its ECDSA half alone (another key's ML-DSA signature): PQ, nothing written. */
    factory();
    len = make_rotation(image, 1u, 0u);
    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_PQ);
    CHECK_EQ_U(record_now().key, 0u);
}

/* The power cut at each flash operation of a hybrid rotation, with either copy in force; and a bad program at each. */
static void test_rotate_cuts(void)
{
    static const cut_style STYLES[] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    static uint8_t image[IMAGE_MAX];
    uint8_t old_id[URDOS_SHA256_LEN];
    uint8_t new_id[URDOS_SHA256_LEN];
    unsigned long total = 0u;
    unsigned long k;
    unsigned s;
    unsigned parity;
    unsigned cuts = 0u;
    size_t len;

    identity_of_key(0u, old_id);
    identity_of_key(2u, new_id);
    factory();
    len = make_rotation(image, 1u, 1u);
    for (parity = 0u; parity < 2u; parity++) {
        factory();
        if (parity == 1u) {
            urdos_osu_record again = record_now();

            CHECK(urdos_osu_record_write(&medium, &again));
        }
        slot_put(SLOT1, image, len);
        total = region.ops;
        CHECK(urdos_osu_rotate(&medium, 1u));
        total = region.ops - total;
        /* The erase of the copy not in force, 15 units of evidence (3,592 octets), the record's unit. */
        CHECK_EQ_U(total, 17u);
        for (s = 0u; s < sizeof(STYLES) / sizeof(STYLES[0]); s++) {
            for (k = 1u; k <= total; k++) {
                urdos_osu_boot_result r;
                urdos_osu_record record;
                urdos_osu_keys now;

                factory();
                if (parity == 1u) {
                    urdos_osu_record again = record_now();

                    CHECK(urdos_osu_record_write(&medium, &again));
                }
                slot_put(SLOT1, image, len);
                region.cut_at = region.ops + k;
                region.style = STYLES[s];
                (void)urdos_osu_rotate(&medium, 1u);
                CHECK(region.dead);
                flash_model_power_on(&region);
                cuts++;
                r = urdos_osu_boot(&medium, scratch, sizeof(scratch));
                CHECK(runs_in(&r, image_a, 0u));
                record = record_now();
                CHECK(urdos_osu_keys_now(&medium, &now));
                if (record.key == URDOS_OSU_KEY_ROTATED) {
                    CHECK(memcmp(record.bound, new_id, sizeof(new_id)) == 0 && record.rotations == 1u);
                    CHECK_EQ_U(now.keys[URDOS_OSU_KEY_ROTATED].curve, URDOS_RSP_CURVE_P256);
                    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_REPLAY);
                } else {
                    CHECK(record.key == 0u && memcmp(record.bound, old_id, sizeof(old_id)) == 0 && record.rotations == 0u);
                    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_OK);
                }
                r = urdos_osu_boot(&medium, scratch, sizeof(scratch));
                CHECK(runs_in(&r, image_a, 0u));
                CHECK_EQ_U(record_now().key, URDOS_OSU_KEY_ROTATED);
                CHECK(!region.violation);
            }
        }
        for (k = 1u; k <= 16u; k++) {
            urdos_osu_boot_result r;

            factory();
            if (parity == 1u) {
                urdos_osu_record again = record_now();

                CHECK(urdos_osu_record_write(&medium, &again));
            }
            slot_put(SLOT1, image, len);
            region.bad_program = region.programs + k;
            CHECK(!urdos_osu_rotate(&medium, 1u));
            region.bad_program = 0u;
            CHECK_EQ_U(record_now().key, 0u);
            r = urdos_osu_boot(&medium, scratch, sizeof(scratch));
            CHECK(runs_in(&r, image_a, 0u));
            CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_OK);
        }
    }
    CHECK(cuts >= 2u * 3u * 17u);
    printf("osupdate pq: a hybrid rotation (ML-DSA-65), the power cut at each of %lu flash operations in 3 styles with either copy "
           "in force, and a bad program at each: the old key or the new every time\n",
           total);
}

/* ---- Format 2 through the card's STORE DATA (core/src/osupdate_load.c) ---- */

static const uint8_t CARD_EID[URDOS_OSU_EID_LEN] = { 0x89u, 0x04u, 0x90u, 0x32u, 0x85u, 0x82u, 0x00u, 0x00u,
                                                     0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x47u }; /* TEST_EID */
static urdos_osu_place place;
static flash_model lc_model;
static unsigned verify_calls;

/* The boot code's ML-DSA verification, counted: a refusal before it (set, key hash) leaves the count where it was. */
static urdos_pq_verdict counting_verify(uint8_t set, urdos_pq_read *pk, void *pk_ctx, uint32_t pk_at, urdos_pq_read *sig, void *sig_ctx,
                                        uint32_t sig_at, const uint8_t *ctx, size_t ctx_len, const uint8_t *msg, size_t msg_len)
{
    verify_calls++;
    return urdos_mldsa_verify(set, pk, pk_ctx, pk_at, sig, sig_ctx, sig_at, ctx, ctx_len, msg, msg_len);
}

static unsigned osu_send(const uint8_t *apdu, size_t len)
{
    /* The application's commands are no commands of TS 102 221 Table 10.5: sent to the card directly (as tests/test_osupdate.c). */
    out_len = urdos_card_apdu(&card, apdu, len, out, sizeof(out));
    urdos_test_checks++;
    return (out_len >= 2u) ? (((unsigned)out[out_len - 2u] << 8) | out[out_len - 1u]) : 0u;
}

static unsigned select_application(void)
{
    static const uint8_t SELECT[] = { 0x00u, 0xA4u, 0x04u, 0x00u, URDOS_OSU_AID_LEN, 0xF0u, 0x55u, 0x52u, 0x44u, 0x4Fu,
                                      0x53u, 0x2Du, 0x4Fu, 0x53u, 0x55u };
    unsigned sw = run(SELECT, sizeof(SELECT));

    return (sw == 0x6114u) ? 0x9000u : sw;
}

/* An image in STORE DATA blocks of 255 octets, P2 counting from '00', the last with P1 b8; the last status word. */
static unsigned load(const uint8_t *image, size_t len)
{
    uint8_t apdu[5u + 255u];
    size_t at = 0u;
    unsigned b = 0u;
    unsigned sw = 0u;

    while (at < len && b < 256u) {
        size_t n = (len - at < 255u) ? len - at : 255u;

        apdu[0] = 0x80u;
        apdu[1] = 0xE2u;
        apdu[2] = (at + n == len) ? 0x80u : 0x00u;
        apdu[3] = (uint8_t)b;
        apdu[4] = (uint8_t)n;
        memcpy(&apdu[5], &image[at], n);
        sw = osu_send(apdu, 5u + n);
        if (sw != 0x9000u) {
            return sw;
        }
        at += n;
        b++;
    }
    return sw;
}

/* GET DATA of the status: the first octet of `tag`'s value, -1 when it is not there. */
static int status_octet(uint8_t tag)
{
    static const uint8_t GET[] = { 0x80u, 0xCAu, 0xFFu, 0x70u, 0x00u };
    unsigned sw = osu_send(GET, sizeof(GET));
    size_t i;

    if ((sw & 0xFF00u) == 0x6C00u) {
        uint8_t again[5] = { 0x80u, 0xCAu, 0xFFu, 0x70u, (uint8_t)sw };

        sw = osu_send(again, sizeof(again));
    }
    if (sw != 0x9000u || out_len < 6u || out[0] != 0xFFu || out[1] != 0x70u || out[2] != 0x81u || out[3] != out_len - 6u) {
        return -1;
    }
    for (i = 4u; i + 2u <= out_len - 2u; i += 2u + out[i + 1u]) {
        if (out[i] == tag) {
            return out[i + 2u];
        }
    }
    return -1;
}

/* A card of the tests (TEST_EID), the hybrid boot code's region with image A installed from slot 0, a life-cycle unit. */
static void card_with_region(void)
{
    urdos_osu_boot_result r;

    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    region_fresh();
    medium.trust.verify = counting_verify;
    flash_model_init(&lc_model, ERASE, PROGRAM, ERASE);
    CHECK(lc_model.api.erase(lc_model.api.ctx, 0u));
    medium.lifecycle = &lc_model.api;
    slot_put(SLOT0, image_a, image_a_len);
    r = urdos_osu_boot(&medium, scratch, sizeof(scratch));
    CHECK(runs_in(&r, image_a, 0u));
    memset(&place, 0, sizeof(place));
    place.medium = &medium;
    CHECK(urdos_osu_attach(&card, &place));
}

/* A deletion or terminate order of format 2 for this card and installation 1, signed by `ec` and `ml`, the trailer naming `pk`. */
static size_t make_order(uint8_t *image, uint8_t flags, uint8_t ec, uint8_t ml, uint8_t pk)
{
    static uint8_t order[URDOS_OSU_ORDER_LEN];
    urdos_osu_record record = record_now();
    fields f = defaults();

    memcpy(order, CARD_EID, URDOS_OSU_EID_LEN);
    memcpy(&order[URDOS_OSU_EID_LEN], record.hash, URDOS_SHA256_LEN);
    put32(&order[48], record.installs);
    f.flags = flags;
    f.payload_len = URDOS_OSU_ORDER_LEN;
    f.data = order;
    f.rollback = record.floor;
    f.ec_signer = ec;
    f.ml_signer = ml;
    f.pk_of = pk;
    return make_image(image, &f);
}

/* An update of format 2 with RETAIN under key 0. */
static size_t make_update(uint8_t *image, uint8_t ec, uint8_t ml, uint8_t pk)
{
    fields f = defaults();

    f.flags = URDOS_OSU_FLAG_RETAIN;
    f.ec_signer = ec;
    f.ml_signer = ml;
    f.pk_of = pk;
    f.rollback = 2u;
    f.payload_len = 1200u;
    return make_image(image, &f);
}

/* A load refused: '6A 80', the verdict in the status, nothing armed, and the ML-DSA verification called `calls` times. */
static void refused(const uint8_t *image, size_t len, urdos_osu_verdict verdict, unsigned calls, const char *what)
{
    unsigned before = verify_calls;
    unsigned sw;

    CHECK_EQ_U(select_application(), 0x9000u);
    sw = load(image, len);
    if (sw != 0x6A80u || status_octet(0x88u) != (int)verdict || verify_calls - before != calls ||
        status_octet(0x80u) != (int)URDOS_OSU_STATE_IDLE) {
        CHECK(false);
        printf("FAILED: format 2 through STORE DATA, %s: SW %04X, verdict %d (want %u), %u verifications (want %u)\n", what, sw,
               status_octet(0x88u), (unsigned)verdict, verify_calls - before, calls);
    }
}

/*
 * A load taken: '90 00', verdict OK, the state `state`; `calls` ML-DSA verifications: the image's, and after a rotation
 * two more, the kept rotation's evidence proven by urdos_osu_keys_now at the header and again at the end.
 */
static void accepted(const uint8_t *image, size_t len, urdos_osu_state state, unsigned calls, const char *what)
{
    unsigned before = verify_calls;
    unsigned sw;

    CHECK_EQ_U(select_application(), 0x9000u);
    sw = load(image, len);
    if (sw != 0x9000u || status_octet(0x88u) != (int)URDOS_OSU_OK || verify_calls - before != calls || status_octet(0x80u) != (int)state) {
        CHECK(false);
        printf("FAILED: format 2 through STORE DATA, %s accepted: SW %04X, verdict %d, %u verifications\n", what, sw,
               status_octet(0x88u), verify_calls - before);
    }
}

/*
 * A format-2 image and each format-2 order (update, delete, terminate, rotate) sent through STORE DATA: armed (or, for the
 * rotation, taken) when both halves verify; refused when either fails, each refusal at its own check: the ECDSA half
 * (SIGNATURE, the ML-DSA verification never called), the trailer's set and the public key's hash (PQ before the
 * verification), the ML-DSA signature (PQ from the verification), and an image of format 1 (FORMAT at the header).
 */
static void test_loader(void)
{
    static uint8_t image[IMAGE_MAX];
    static const uint8_t ORDER_FLAGS[2] = { URDOS_OSU_FLAG_DELETE, URDOS_OSU_FLAG_TERMINATE };
    static const char *const ORDER_NAMES[2] = { "a deletion order", "a terminate order" };
    urdos_osu_boot_result r;
    uint8_t kept[URDOS_OSU_EID_LEN];
    fields f;
    size_t len;
    unsigned i;

    /* The update. */
    card_with_region();
    f = defaults();
    f.format = URDOS_OSU_FORMAT_VERSION;
    f.flags = URDOS_OSU_FLAG_RETAIN;
    f.rollback = 2u;
    len = make_image(image, &f);
    refused(image, len, URDOS_OSU_FORMAT, 0u, "an update of format 1");
    len = make_update(image, 2u, 0u, 0u);
    refused(image, len, URDOS_OSU_SIGNATURE, 0u, "an update whose ECDSA half another key signed");
    len = make_update(image, 0u, 0u, 0u);
    image[URDOS_OSU_HEADER_LEN + 1200u] = URDOS_MLDSA_44;
    refused(image, len, URDOS_OSU_PQ, 0u, "an update whose trailer names another ML-DSA set");
    len = make_update(image, 0u, 2u, 2u);
    refused(image, len, URDOS_OSU_PQ, 0u, "an update whose trailer carries an untrusted ML-DSA key");
    len = make_update(image, 0u, 2u, 0u);
    refused(image, len, URDOS_OSU_PQ, 1u, "an update whose ML-DSA half another key signed");
    len = make_update(image, 0u, 0u, 0u);
    image[len - 1u] ^= 0x01u;
    refused(image, len, URDOS_OSU_PQ, 1u, "an update whose ML-DSA signature is changed");
    len = make_update(image, 0u, 0u, 0u);
    accepted(image, len, URDOS_OSU_STATE_PENDING, 1u, "an update with both halves");
    CHECK_EQ_U(record_now().flags, URDOS_OSU_FLAG_RETAIN);
    r = urdos_osu_boot(&medium, scratch, sizeof(scratch));
    CHECK(r.trial && runs_in(&r, image, 1u));

    /* The deletion and the terminate: signed by the operational key 0, both halves. */
    for (i = 0u; i < 2u; i++) {
        card_with_region();
        len = make_order(image, ORDER_FLAGS[i], 1u, 0u, 0u);
        refused(image, len, URDOS_OSU_SIGNATURE, 0u, ORDER_NAMES[i]);
        len = make_order(image, ORDER_FLAGS[i], 0u, 0u, 1u);
        refused(image, len, URDOS_OSU_PQ, 0u, ORDER_NAMES[i]);
        len = make_order(image, ORDER_FLAGS[i], 0u, 1u, 0u);
        refused(image, len, URDOS_OSU_PQ, 1u, ORDER_NAMES[i]);
        len = make_order(image, ORDER_FLAGS[i], 0u, 0u, 0u);
        accepted(image, len, URDOS_OSU_STATE_PENDING, 1u, ORDER_NAMES[i]);
        CHECK_EQ_U(record_now().flags, ORDER_FLAGS[i]);
    }

    /* The rotation: signed by the root (key 1) with both halves, the new key 2's point and ML-DSA hash; taken at once. */
    card_with_region();
    memcpy(kept, eid, sizeof(kept));
    memcpy(eid, CARD_EID, sizeof(eid));
    len = make_rotation(image, 1u, 0u);
    refused(image, len, URDOS_OSU_PQ, 1u, "a rotation whose ML-DSA half the operational key signed");
    len = make_rotation(image, 1u, 1u);
    image[URDOS_OSU_SIGNED_LEN + 5u] ^= 0x01u;
    refused(image, len, URDOS_OSU_SIGNATURE, 0u, "a rotation whose ECDSA signature is changed");
    len = make_rotation(image, 1u, 1u);
    accepted(image, len, URDOS_OSU_STATE_IDLE, 1u, "a rotation with both halves");
    CHECK_EQ_U(status_octet(0x91u), URDOS_OSU_KEY_ROTATED);
    CHECK_EQ_U(record_now().rotations, 1u);
    memcpy(eid, kept, sizeof(eid));
    /* An update under the rotated key's two halves is then armed. */
    f = defaults();
    f.flags = URDOS_OSU_FLAG_RETAIN;
    f.key = URDOS_OSU_KEY_ROTATED;
    f.ec_signer = 2u;
    f.ml_signer = 2u;
    f.pk_of = 2u;
    f.rollback = 2u;
    len = make_image(image, &f);
    accepted(image, len, URDOS_OSU_STATE_PENDING, 3u, "an update under the rotated key");
    medium.lifecycle = NULL;
    medium.trust.verify = urdos_mldsa_verify;
    printf("osupdate pq: format 2 through STORE DATA: an update, a deletion, a terminate and a rotation armed or taken with both "
           "halves, %u ML-DSA verifications counted\n", verify_calls);
}

void test_osupdate_pq(void)
{
    setup_keys();
    test_check();
    test_boot_and_rotation();
    test_rotate_cuts();
    test_loader();
}
