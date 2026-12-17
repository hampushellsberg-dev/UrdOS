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
 * UrdOS tests: the eUICC OS Update (urdos/osupdate.h). The check's every verdict, the boot code's every decision on a
 * hostile flash with a power cut at each of its operations, and the OS update application through the card's commands.
 * The images are signed here with the card's own ECDSA under test keys; tests/test_os_image.py holds the same check to
 * images signed by Python's cryptography.
 */
#include <string.h>

#include "check.h"
#include "flash_model.h"
#include "osupdate_card.h"
#include "support.h"
#include "urdos/ecasd.h"
#include "urdos/isdr.h"
#include "urdos/crypto.h"
#include "urdos/der_out.h"
#include "urdos/lifecycle.h"
#include "urdos/osupdate.h"
#include "urdos/privilege.h"
#include "urdos/rsp_pki.h"
#include "urdos/sd.h"
#include "urdos/sd_isdr.h"

void test_osupdate(void);

/*
 * Test keys, never a manufacturer's: the private scalars '0511A7E57' followed by 1 and 2, and their public points as
 * Python's cryptography computed them (derive_private_key on SECP256R1, X9.62 uncompressed), which the card's own
 * computation is held to below.
 */
static const char *const TEST_PRIVATE[3] = {
    "00511A7E57000000000000000000000000000000000000000000000000000001",
    "00511A7E57000000000000000000000000000000000000000000000000000002",
    /* The operational key a rotation brings, no constant of the boot code (its point the card's own). */
    "00511A7E57000000000000000000000000000000000000000000000000000003",
};
static const char *const TEST_PUBLIC[2] = {
    "04014D11532FB70D517CB2CBBA536EB70BA315B820291C477DD59087A81C0DB3E7DDEF1C7EE7FA29E02D71685F75097983D8BF2C4A8A15A4D27DB77331FE097122",
    "04DB11647BA5C7EF413BAC0620A69010A093057DDE21FDCE72E5CFDB156EA6F0E3A516AB48AECF88E73ECBFA0F7D0B4A86B157C05CEDCF5E38937B2A513AC33DD3",
};

/*
 * The region on a flash model: program unit 256, erase unit 512; two records, the carry of 8 KB,
 * two slots of 4096 with the payload from 512 (the board's layout in small: ports/pico2/osboot.h).
 */
#define PROGRAM 256u
#define ERASE 512u
#define REC0 0u
#define REC1 512u
#define CARRY_AT 1024u
#define CARRY_SIZE 8192u
#define SLOT0 (CARRY_AT + CARRY_SIZE)
#define SLOT1 (SLOT0 + SLOT)
#define SLOT 4096u
#define PAYLOAD_AT 512u
#define REGION (SLOT1 + SLOT)
#define CAPACITY (SLOT - PAYLOAD_AT)
#define IMAGE_MAX (URDOS_OSU_HEADER_LEN + CAPACITY + 64u)

static flash_model region;
static uint8_t private_keys[3][URDOS_RSP_PRIVATE_LEN];
static uint8_t rotated_point[URDOS_RSP_PUBLIC_LEN];
static urdos_rsp_public_key keys[3];
static urdos_osu_medium medium;
static uint8_t scratch[PROGRAM];
static uint8_t life_scratch[URDOS_OSU_SCRATCH];

typedef struct {
    uint8_t target;
    uint8_t key;
    uint8_t flags;
    uint8_t impact;
    uint8_t reboots;
    uint8_t sgp22[3];
    uint8_t version[3];
    uint8_t iin[4];
    uint32_t rollback;
    uint32_t payload_len;
    uint8_t seed;
    uint8_t signer;      /* the private key that signs, whatever `key` says */
    const uint8_t *data; /* the payload's octets; NULL: made from `seed` */
} fields;

static fields defaults(void)
{
    fields f;

    memset(&f, 0, sizeof(f));
    f.target = URDOS_OSU_TARGET_WORKSTATION;
    f.reboots = 1u;
    f.sgp22[0] = 2u;
    f.sgp22[1] = 7u;
    f.version[0] = 1u;
    f.iin[0] = 0x89u;
    f.iin[1] = 0x04u;
    f.iin[2] = 0x90u;
    f.iin[3] = 0x32u;
    f.rollback = 1u;
    f.payload_len = 1000u;
    f.seed = 1u;
    return f;
}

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

static void payload_octets(uint8_t *into, uint32_t len, uint8_t seed)
{
    uint32_t i;

    for (i = 0u; i < len; i++) {
        into[i] = (uint8_t)(i * 31u + seed * 101u + (i >> 8));
    }
}

/* The header signed after `f`, then its payload; the image's length. */
static size_t make_image(uint8_t *image, const fields *f)
{
    uint8_t *h = image;

    memset(h, 0, URDOS_OSU_HEADER_LEN);
    memcpy(h, "URDOS-OS", 8u);
    h[8] = URDOS_OSU_FORMAT_VERSION;
    h[9] = f->target;
    h[10] = f->key;
    h[11] = f->flags;
    h[12] = f->impact;
    h[13] = f->reboots;
    memcpy(&h[14], f->sgp22, 3u);
    memcpy(&h[17], f->version, 3u);
    memcpy(&h[20], f->iin, 4u);
    put32(&h[24], f->rollback);
    put32(&h[28], f->payload_len);
    if (f->data != NULL) {
        memcpy(&image[URDOS_OSU_HEADER_LEN], f->data, f->payload_len);
    } else {
        payload_octets(&image[URDOS_OSU_HEADER_LEN], f->payload_len, f->seed);
    }
    CHECK(urdos_sha256(&image[URDOS_OSU_HEADER_LEN], f->payload_len, &h[32]));
    CHECK_EQ_U(urdos_rsp_sign(URDOS_RSP_CURVE_P256, private_keys[f->signer], h, URDOS_OSU_SIGNED_LEN, NULL, 0u, counter_bytes, NULL,
                              &h[URDOS_OSU_SIGNED_LEN]),
               URDOS_RSP_OK);
    return URDOS_OSU_HEADER_LEN + f->payload_len;
}

/* An image in RAM as a source, with a read that can be made to fail. */
typedef struct {
    const uint8_t *bytes;
    size_t len;
    bool refuse;
} ram_image;

static bool ram_read(void *ctx, uint32_t at, uint8_t *into, size_t len)
{
    ram_image *image = (ram_image *)ctx;

    if (image->refuse || at > image->len || len > image->len - at) {
        return false;
    }
    memcpy(into, &image->bytes[at], len);
    return true;
}

static urdos_osu_source ram_source(ram_image *image)
{
    urdos_osu_source source;

    source.read = ram_read;
    source.ctx = image;
    source.header_at = 0u;
    source.payload_at = URDOS_OSU_HEADER_LEN;
    source.room = (image->len >= URDOS_OSU_HEADER_LEN) ? (uint32_t)(image->len - URDOS_OSU_HEADER_LEN) : 0u;
    source.capacity = CAPACITY;
    return source;
}

static urdos_osu_trust trust_of(uint8_t target)
{
    urdos_osu_trust trust;

    /* No ML-DSA keys (pq NULL): the first format. */
    memset(&trust, 0, sizeof(trust));
    trust.keys = keys;
    trust.key_count = 3u;
    trust.target = target;
    /* A boot code of one tier unless a test names its root. */
    trust.roots = 0u;
    return trust;
}

static void setup_keys(void)
{
    uint8_t point[URDOS_RSP_PUBLIC_LEN];
    uint8_t shared[URDOS_RSP_PRIVATE_LEN];
    unsigned k;

    memset(keys, 0, sizeof(keys));
    for (k = 0u; k < 2u; k++) {
        CHECK_EQ_U(hex_bytes(TEST_PRIVATE[k], private_keys[k], sizeof(private_keys[k])), URDOS_RSP_PRIVATE_LEN);
        CHECK_EQ_U(hex_bytes(TEST_PUBLIC[k], point, sizeof(point)), URDOS_RSP_PUBLIC_LEN);
        keys[k].curve = (uint8_t)URDOS_RSP_CURVE_P256;
        memcpy(keys[k].point, point, sizeof(point));
        /* The card's own computation of the public point agrees with the outside one. */
        memset(point, 0, sizeof(point));
        CHECK(urdos_rsp_ecka(URDOS_RSP_CURVE_P256, private_keys[k], NULL, 0u, counter_bytes, NULL, point, shared));
        CHECK(memcmp(point, keys[k].point, sizeof(point)) == 0);
    }
    /* Index 2 is a slot without a key: its curve is none. The third private key's point, for a rotation. */
    CHECK_EQ_U(hex_bytes(TEST_PRIVATE[2], private_keys[2], sizeof(private_keys[2])), URDOS_RSP_PRIVATE_LEN);
    CHECK(urdos_rsp_ecka(URDOS_RSP_CURVE_P256, private_keys[2], NULL, 0u, counter_bytes, NULL, rotated_point, shared));
    CHECK(rotated_point[0] == 0x04u && memcmp(rotated_point, keys[0].point, sizeof(rotated_point)) != 0);
}

static urdos_osu_verdict check_bytes(uint8_t *image, size_t len, uint8_t target, uint32_t floor, urdos_osu_info *info)
{
    ram_image ram = { image, len, false };
    urdos_osu_source source = ram_source(&ram);
    urdos_osu_trust trust = trust_of(target);

    return urdos_osu_check(&source, &trust, floor, info);
}

/* Every verdict of the check, each by the one change that brings it; the loader's three in the card's test below. */
static void test_verdicts(void)
{
    static uint8_t image[IMAGE_MAX];
    fields f = defaults();
    urdos_osu_info info;
    size_t len;
    unsigned seen = 0u;
    urdos_osu_verdict v;
    unsigned row;

#define SEEN(verdict) (seen |= 1u << (unsigned)(verdict))
    len = make_image(image, &f);
    v = check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 1u, &info);
    CHECK_EQ_U(v, URDOS_OSU_OK);
    SEEN(v);
    CHECK_EQ_U(info.payload_len, 1000u);
    CHECK_EQ_U(info.rollback, 1u);
    CHECK_EQ_U(info.reboots, 1u);
    CHECK(info.sgp22[0] == 2u && info.sgp22[1] == 7u && info.version[0] == 1u && info.iin[0] == 0x89u);
    /* A floor equal to the rollback version is no rollback; one above it is. */
    v = check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 2u, &info);
    CHECK_EQ_U(v, URDOS_OSU_ROLLBACK);
    SEEN(v);
    /* SHORT: the source leaves less than a header before the payload. */
    {
        ram_image ram = { image, len, false };
        urdos_osu_source source = ram_source(&ram);
        urdos_osu_trust trust = trust_of(URDOS_OSU_TARGET_WORKSTATION);

        source.payload_at = URDOS_OSU_HEADER_LEN - 1u;
        v = urdos_osu_check(&source, &trust, 0u, &info);
        CHECK_EQ_U(v, URDOS_OSU_SHORT);
        SEEN(v);
        source = ram_source(&ram);
        ram.refuse = true;
        v = urdos_osu_check(&source, &trust, 0u, &info);
        CHECK_EQ_U(v, URDOS_OSU_READ);
        SEEN(v);
        /* A read of the payload that fails is READ too, not a wrong hash. */
        ram.refuse = false;
        ram.len = URDOS_OSU_HEADER_LEN + 500u;
        source.room = 1000u;
        v = urdos_osu_check(&source, &trust, 0u, &info);
        CHECK_EQ_U(v, URDOS_OSU_READ);
    }
    image[0] ^= 0x01u;
    v = check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info);
    CHECK_EQ_U(v, URDOS_OSU_MAGIC);
    SEEN(v);
    image[0] ^= 0x01u;
    image[8] = 2u;
    v = check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info);
    CHECK_EQ_U(v, URDOS_OSU_FORMAT);
    SEEN(v);
    image[8] = 0u;
    CHECK_EQ_U(check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info), URDOS_OSU_FORMAT);
    image[8] = URDOS_OSU_FORMAT_VERSION;
    /* TARGET: the other board, and values the format does not name. */
    v = check_bytes(image, len, URDOS_OSU_TARGET_PICO2, 0u, &info);
    CHECK_EQ_U(v, URDOS_OSU_TARGET);
    SEEN(v);
    for (row = 0u; row < 256u; row++) {
        image[9] = (uint8_t)row;
        if (row == URDOS_OSU_TARGET_WORKSTATION) {
            continue;
        }
        CHECK_EQ_U(check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info), URDOS_OSU_TARGET);
    }
    image[9] = URDOS_OSU_TARGET_WORKSTATION;
    /*
     * Flags: the ciphered one by its name; RETAIN and DELETE are the format's:
     * RETAIN passes the header and fails the signature made without it, DELETE
     * asks an order's length; both together, and every other bit, are undefined.
     */
    image[11] = URDOS_OSU_FLAG_CIPHERED;
    v = check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info);
    CHECK_EQ_U(v, URDOS_OSU_CIPHERED);
    SEEN(v);
    for (row = 1u; row < 8u; row++) {
        image[11] = (uint8_t)(1u << row);
        v = check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info);
        /* TERMINATE asks an order's length too, ROTATE the root's signature (key 0 is no root: ROOT). */
        CHECK_EQ_U(v, ((1u << row) == URDOS_OSU_FLAG_RETAIN)                                                 ? URDOS_OSU_SIGNATURE
                      : ((1u << row) == URDOS_OSU_FLAG_DELETE || (1u << row) == URDOS_OSU_FLAG_TERMINATE) ? URDOS_OSU_LENGTH
                      : ((1u << row) == URDOS_OSU_FLAG_ROTATE)                                               ? URDOS_OSU_ROOT
                                                                                                             : URDOS_OSU_FLAGS);
        if (v == URDOS_OSU_FLAGS || v == URDOS_OSU_ROOT) {
            SEEN(v);
        }
    }
    image[11] = URDOS_OSU_FLAG_RETAIN | URDOS_OSU_FLAG_DELETE;
    CHECK_EQ_U(check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info), URDOS_OSU_FLAGS);
    image[11] = URDOS_OSU_FLAG_CIPHERED | URDOS_OSU_FLAG_RETAIN;
    CHECK_EQ_U(check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info), URDOS_OSU_CIPHERED);
    image[11] = 0u;
    for (row = 0u; row < 256u; row++) {
        image[12] = (uint8_t)row;
        v = check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info);
        /* The impacts of Annex K.3: three; with any of them the signature (made over impact 0) is what fails. */
        CHECK_EQ_U(v, (row == 0u) ? URDOS_OSU_OK : (row < 3u) ? URDOS_OSU_SIGNATURE : URDOS_OSU_IMPACT);
        if (row == 3u) {
            SEEN(v);
        }
    }
    image[12] = 0u;
    /* KEY: an index past the keys, and the slot whose curve is none. */
    image[10] = 3u;
    v = check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info);
    CHECK_EQ_U(v, URDOS_OSU_KEY);
    SEEN(v);
    image[10] = 2u;
    CHECK_EQ_U(check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info), URDOS_OSU_KEY);
    /* Signed with key 0 and naming key 1: the signature does not verify under key 1. */
    image[10] = 1u;
    v = check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info);
    CHECK_EQ_U(v, URDOS_OSU_SIGNATURE);
    SEEN(v);
    image[10] = 0u;
    /* LENGTH: nothing, and one octet past the slot. CUT: the octets end before the payload. */
    put32(&image[28], 0u);
    v = check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info);
    CHECK_EQ_U(v, URDOS_OSU_LENGTH);
    SEEN(v);
    put32(&image[28], CAPACITY + 1u);
    CHECK_EQ_U(check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info), URDOS_OSU_LENGTH);
    put32(&image[28], 1000u);
    v = check_bytes(image, len - 1u, URDOS_OSU_TARGET_WORKSTATION, 0u, &info);
    CHECK_EQ_U(v, URDOS_OSU_CUT);
    SEEN(v);
    CHECK_EQ_U(check_bytes(image, URDOS_OSU_HEADER_LEN, URDOS_OSU_TARGET_WORKSTATION, 0u, &info), URDOS_OSU_CUT);
    CHECK_EQ_U(check_bytes(image, URDOS_OSU_HEADER_LEN - 1u, URDOS_OSU_TARGET_WORKSTATION, 0u, &info), URDOS_OSU_READ);
    CHECK_EQ_U(check_bytes(image, 0u, URDOS_OSU_TARGET_WORKSTATION, 0u, &info), URDOS_OSU_READ);
    /* Every signed field is covered: one bit of each changes the verdict to SIGNATURE (or to its own check first). */
    for (row = 13u; row < URDOS_OSU_SIGNED_LEN; row++) {
        image[row] ^= 0x01u;
        v = check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info);
        /* The length's octets: 28 and 29 make it longer than a slot, 31 longer than the octets there, 30 shorter (744). */
        CHECK_EQ_U(v, (row == 28u || row == 29u) ? URDOS_OSU_LENGTH : (row == 31u) ? URDOS_OSU_CUT : URDOS_OSU_SIGNATURE);
        image[row] ^= 0x01u;
    }
    for (row = URDOS_OSU_SIGNED_LEN; row < URDOS_OSU_HEADER_LEN; row += 7u) {
        image[row] ^= 0x80u;
        CHECK_EQ_U(check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info), URDOS_OSU_SIGNATURE);
        image[row] ^= 0x80u;
    }
    /* HASH: one octet of the payload, the first, the last. */
    image[URDOS_OSU_HEADER_LEN] ^= 0x01u;
    v = check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info);
    CHECK_EQ_U(v, URDOS_OSU_HASH);
    SEEN(v);
    image[URDOS_OSU_HEADER_LEN] ^= 0x01u;
    image[len - 1u] ^= 0x80u;
    CHECK_EQ_U(check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info), URDOS_OSU_HASH);
    image[len - 1u] ^= 0x80u;
    CHECK_EQ_U(check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info), URDOS_OSU_OK);
    /* Signed with the second key, under its index. */
    f.key = 1u;
    f.signer = 1u;
    len = make_image(image, &f);
    CHECK_EQ_U(check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info), URDOS_OSU_OK);
    /* Made for the Pico 2 and checked as the Pico 2's boot code checks. */
    f = defaults();
    f.target = URDOS_OSU_TARGET_PICO2;
    len = make_image(image, &f);
    CHECK_EQ_U(check_bytes(image, len, URDOS_OSU_TARGET_PICO2, 0u, &info), URDOS_OSU_OK);
    CHECK_EQ_U(check_bytes(image, len, URDOS_OSU_TARGET_WORKSTATION, 0u, &info), URDOS_OSU_TARGET);
    /*
     * The rows reached here: every one of URDOS_OSU_VERDICT_ROWS but CHECK_FAILED (the crypto library out of
     * memory, which a sound arena does not give: not reached on the workstation), the loader's ISSUER, ORDER
     * and WRITE (test_application) and the life's BOUND, REPLAY, NO_OS and UNCONFIRMED (test_admit, test_boot).
     */
    {
        unsigned expected = 0u;

        for (row = 0u; row < (unsigned)URDOS_OSU_VERDICTS; row++) {
            if (row != (unsigned)URDOS_OSU_CHECK_FAILED && row != (unsigned)URDOS_OSU_ISSUER && row != (unsigned)URDOS_OSU_ORDER &&
                row != (unsigned)URDOS_OSU_WRITE && row != (unsigned)URDOS_OSU_BOUND && row != (unsigned)URDOS_OSU_REPLAY &&
                row != (unsigned)URDOS_OSU_NO_OS && row != (unsigned)URDOS_OSU_UNCONFIRMED &&
                /* The boot code's LIFECYCLE and TERMINATED (test_os_terminate). */
                row != (unsigned)URDOS_OSU_LIFECYCLE && row != (unsigned)URDOS_OSU_TERMINATED && row != (unsigned)URDOS_OSU_PQ) {
                expected |= 1u << row;
            }
            CHECK(strcmp(urdos_osu_verdict_words((urdos_osu_verdict)row), "?") != 0);
        }
        CHECK_EQ_U(seen, expected);
        /* PQ, the ML-DSA half, is tests/test_osupdate_pq.c's. */
        CHECK_EQ_U((unsigned)URDOS_OSU_VERDICTS, 27u);
        CHECK(strcmp(urdos_osu_verdict_words(URDOS_OSU_VERDICTS), "?") == 0);
    }
#undef SEEN
}

/* The header alone, on the octets of a header that is cut short of its signature. */
static void test_header(void)
{
    static uint8_t image[IMAGE_MAX];
    fields f = defaults();
    urdos_osu_trust trust = trust_of(URDOS_OSU_TARGET_WORKSTATION);
    urdos_osu_info info;

    (void)make_image(image, &f);
    CHECK_EQ_U(urdos_osu_header(image, &trust, CAPACITY, &info), URDOS_OSU_OK);
    CHECK_EQ_U(info.payload_len, 1000u);
    CHECK_EQ_U(urdos_osu_header(image, &trust, 999u, &info), URDOS_OSU_LENGTH);
    CHECK_EQ_U(urdos_osu_header(image, &trust, 1000u, &info), URDOS_OSU_OK);
    /* A trust with no keys at all refuses every index. */
    trust.key_count = 0u;
    CHECK_EQ_U(urdos_osu_header(image, &trust, CAPACITY, &info), URDOS_OSU_KEY);
}

/* ---- the region (its two slots) ---- */

/* A store the deletion wipes: its content is anything, all of it has to be erased after. */
#define WIPE_STORE (8u * ERASE)
static flash_model store_model;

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
    medium.store = NULL;
    medium.trust = trust_of(URDOS_OSU_TARGET_WORKSTATION);
    for (at = 0u; at < REGION; at += ERASE) {
        CHECK(region.api.erase(region.api.ctx, at));
    }
}

/* The store the deletion wipes, written full of something. */
static void store_fresh(void)
{
    uint8_t unit[PROGRAM];
    uint32_t at;

    flash_model_init(&store_model, WIPE_STORE, PROGRAM, ERASE);
    for (at = 0u; at < WIPE_STORE; at += ERASE) {
        CHECK(store_model.api.erase(store_model.api.ctx, at));
    }
    memset(unit, 0x5A, sizeof(unit));
    for (at = 0u; at < WIPE_STORE; at += 2u * PROGRAM) {
        CHECK(store_model.api.program(store_model.api.ctx, at, unit, PROGRAM));
    }
    medium.store = &store_model.api;
}

static bool all_erased(const uint8_t *bytes, uint32_t len)
{
    uint32_t i;

    for (i = 0u; i < len; i++) {
        if (bytes[i] != 0xFFu) {
            return false;
        }
    }
    return true;
}

/* An image written into a slot the way a factory or the loader leaves it: header unit, then the payload from PAYLOAD_AT. */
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

/* An image armed in the slot that does not run, as the loader leaves it (the carry is the test's to put there). */
static void arm(uint8_t flags)
{
    urdos_osu_record record;

    (void)urdos_osu_record_read(&medium, &record);
    record.state = URDOS_OSU_STATE_PENDING;
    record.flags = flags;
    CHECK(urdos_osu_record_write(&medium, &record));
}

static urdos_osu_boot_result boot(void)
{
    return urdos_osu_boot(&medium, scratch, sizeof(scratch));
}

static urdos_osu_record record_now(void)
{
    urdos_osu_record record;

    (void)urdos_osu_record_read(&medium, &record);
    return record;
}

static void put32_record(uint32_t at)
{
    uint8_t raw[URDOS_OSU_RECORD_LEN];

    memcpy(raw, &region.bytes[at], sizeof(raw));
    put32(&region.bytes[at + URDOS_OSU_RECORD_LEN - 4u], urdos_crc32(0u, raw, URDOS_OSU_RECORD_LEN - 4u));
}

static void test_medium(void)
{
    static flash_model small;
    urdos_osu_medium m;
    urdos_osu_record record;
    urdos_flash odd;

    region_fresh();
    CHECK(urdos_osu_medium_valid(&medium));
    m = medium;
    m.flash = NULL;
    CHECK(!urdos_osu_medium_valid(&m));
    m = medium;
    m.slot_at[1] = SLOT0 + ERASE;
    CHECK(!urdos_osu_medium_valid(&m));
    m = medium;
    m.record_at[1] = REC0;
    CHECK(!urdos_osu_medium_valid(&m));
    m = medium;
    m.record_at[0] = SLOT0;
    CHECK(!urdos_osu_medium_valid(&m));
    m = medium;
    m.record_at[1] = SLOT1 + SLOT - ERASE;
    CHECK(!urdos_osu_medium_valid(&m));
    m = medium;
    m.record_at[0] = CARRY_AT;
    CHECK(!urdos_osu_medium_valid(&m));
    m = medium;
    m.carry_at = SLOT0 - ERASE;
    CHECK(!urdos_osu_medium_valid(&m));
    m = medium;
    m.carry_size = 0u;
    CHECK(!urdos_osu_medium_valid(&m));
    m = medium;
    m.slot_at[0] = SLOT0 + PROGRAM;
    CHECK(!urdos_osu_medium_valid(&m));
    m = medium;
    m.slot_size = SLOT + 1u;
    CHECK(!urdos_osu_medium_valid(&m));
    m = medium;
    m.slot_at[1] = REGION;
    CHECK(!urdos_osu_medium_valid(&m));
    m = medium;
    m.payload_at = PROGRAM;
    CHECK(!urdos_osu_medium_valid(&m));
    m = medium;
    m.payload_at = SLOT;
    CHECK(!urdos_osu_medium_valid(&m));
    m = medium;
    m.trust.key_count = URDOS_OSU_KEYS_MAX + 1u;
    CHECK(!urdos_osu_medium_valid(&m));
    m = medium;
    m.trust.keys = NULL;
    CHECK(!urdos_osu_medium_valid(&m));
    /* A store that cannot be erased is no store a deletion can wipe. */
    odd = region.api;
    odd.erase = NULL;
    m = medium;
    m.store = &odd;
    CHECK(!urdos_osu_medium_valid(&m));
    /* A program unit that does not take the record. */
    flash_model_init(&small, REGION, 128u, ERASE);
    m = medium;
    m.flash = &small.api;
    CHECK(!urdos_osu_medium_valid(&m));
    /* A boot on a layout it cannot use runs nothing and writes nothing. */
    m = medium;
    m.payload_at = 0u;
    {
        unsigned long ops = region.ops;
        urdos_osu_boot_result r = urdos_osu_boot(&m, scratch, sizeof(scratch));

        CHECK_EQ_U(r.answer, URDOS_OSU_BOOT_NONE);
        CHECK_EQ_U(region.ops, ops);
        r = urdos_osu_boot(&medium, scratch, PROGRAM - 1u);
        CHECK_EQ_U(r.answer, URDOS_OSU_BOOT_NONE);
        CHECK_EQ_U(region.ops, ops);
    }
    /* The record: none on a blank region, then each write in the other copy with the next sequence. */
    CHECK(!urdos_osu_record_read(&medium, &record));
    CHECK_EQ_U(record.floor, 0u);
    CHECK_EQ_U(record.present, 0u);
    record.floor = 7u;
    record.installs = 3u;
    record.bound[5] = 0x55u;
    CHECK(urdos_osu_record_write(&medium, &record));
    CHECK_EQ_U(record.sequence, 1u);
    CHECK_EQ_U(region.bytes[REC1], 0xFFu);
    CHECK(urdos_osu_record_write(&medium, &record));
    CHECK_EQ_U(record.sequence, 2u);
    CHECK_EQ_U(region.bytes[REC1], (uint8_t)'U');
    memset(&record, 0, sizeof(record));
    CHECK(urdos_osu_record_read(&medium, &record));
    CHECK_EQ_U(record.sequence, 2u);
    CHECK_EQ_U(record.floor, 7u);
    CHECK_EQ_U(record.installs, 3u);
    CHECK_EQ_U(record.bound[5], 0x55u);
    /* A copy that does not read (its CRC, a field out of its range) leaves the other in force. */
    region.bytes[REC1 + 13u] ^= 0x01u;
    CHECK(urdos_osu_record_read(&medium, &record));
    CHECK_EQ_U(record.sequence, 1u);
    region.bytes[REC1 + 13u] ^= 0x01u;
    {
        /* state, outcome, verdict, present, active, tries, reset, flags, the key index, the zero octet, the zero tail, the magic. */
        static const unsigned FIELDS[] = { 8u, 9u, 10u, 11u, 16u, 17u, 18u, 19u, 26u, 27u, 180u, 0u, 3u };
        unsigned i;

        for (i = 0u; i < sizeof(FIELDS) / sizeof(FIELDS[0]); i++) {
            uint8_t saved = region.bytes[REC1 + FIELDS[i]];

            region.bytes[REC1 + FIELDS[i]] = 0xEEu;
            put32_record(REC1);
            CHECK(urdos_osu_record_read(&medium, &record));
            CHECK_EQ_U(record.sequence, 1u);
            region.bytes[REC1 + FIELDS[i]] = saved;
            put32_record(REC1);
        }
        /* The largest value of each field that has one is taken. */
        region.bytes[REC1 + 17u] = URDOS_OSU_TRIAL_STARTS;
        region.bytes[REC1 + 8u] = URDOS_OSU_STATE_DELETING;
        region.bytes[REC1 + 19u] = URDOS_OSU_FLAG_RETAIN | URDOS_OSU_FLAG_DELETE;
        put32_record(REC1);
        CHECK(urdos_osu_record_read(&medium, &record));
        CHECK_EQ_U(record.sequence, 2u);
        CHECK_EQ_U(record.tries, URDOS_OSU_TRIAL_STARTS);
    }
    /* A record program that leaves a bit is no record written. */
    region.bad_program = region.programs + 1u;
    CHECK(!urdos_osu_record_write(&medium, &record));
    region.bad_program = 0u;
    /* The wipe: only what is not erased is erased, and a refusal is said. */
    region_fresh();
    {
        unsigned long erases = region.erases;
        uint8_t unit[PROGRAM];

        CHECK(urdos_osu_wipe(&region.api, SLOT0, SLOT, scratch));
        CHECK_EQ_U(region.erases, erases);
        memset(unit, 0x00, sizeof(unit));
        CHECK(region.api.program(region.api.ctx, SLOT0 + ERASE + PROGRAM, unit, PROGRAM));
        CHECK(urdos_osu_wipe(&region.api, SLOT0, SLOT, scratch));
        CHECK_EQ_U(region.erases, erases + 1u);
        CHECK(all_erased(&region.bytes[SLOT0], SLOT));
        CHECK(region.api.program(region.api.ctx, SLOT0, unit, PROGRAM));
        region.refuse_from = region.ops + 1u;
        CHECK(!urdos_osu_wipe(&region.api, SLOT0, SLOT, scratch));
        region.refuse_from = 0u;
    }
}

static fields image_a(void)
{
    fields f = defaults();

    f.version[0] = 1u;
    f.rollback = 1u;
    f.seed = 0xA1u;
    f.payload_len = 3000u;
    return f;
}

/* The update the tests arm: B keeps the profiles unless a test says otherwise. */
static fields image_b(void)
{
    fields f = defaults();

    f.version[0] = 2u;
    f.version[1] = 1u;
    f.rollback = 2u;
    f.seed = 0xB2u;
    f.payload_len = 2600u;
    f.flags = URDOS_OSU_FLAG_RETAIN;
    return f;
}

static uint8_t image_a_bytes[IMAGE_MAX];
static uint8_t image_b_bytes[IMAGE_MAX];
static size_t image_a_len;
static size_t image_b_len;

static bool runs_in(const urdos_osu_boot_result *r, const uint8_t *image, uint8_t slot)
{
    return r->answer == URDOS_OSU_BOOT_RUN && r->slot == slot && memcmp(r->info.hash, &image[32], URDOS_SHA256_LEN) == 0;
}

static bool runs(const urdos_osu_boot_result *r, const uint8_t *image)
{
    return r->answer == URDOS_OSU_BOOT_RUN && memcmp(r->info.hash, &image[32], URDOS_SHA256_LEN) == 0;
}

/* The image's identity, SHA-256 of its signed octets. */
static void identity_of(const uint8_t *image, uint8_t id[URDOS_SHA256_LEN])
{
    CHECK(urdos_sha256(image, URDOS_OSU_SIGNED_LEN, id));
}

/* The factory's image in slot 0 of a region with no OS, started once: installed, bound to key 0, the floor its rollback version. */
static void factory(void)
{
    urdos_osu_boot_result r;
    uint8_t key_id[URDOS_SHA256_LEN];

    region_fresh();
    slot_put(SLOT0, image_a_bytes, image_a_len);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK(!r.trial);
    CHECK_EQ_U(r.record.floor, 1u);
    CHECK_EQ_U(r.record.state, URDOS_OSU_STATE_IDLE);
    CHECK_EQ_U(r.record.outcome, URDOS_OSU_OUTCOME_INSTALLED);
    CHECK_EQ_U(r.record.present, 1u);
    CHECK_EQ_U(r.record.installs, 1u);
    CHECK_EQ_U(r.record.version[0], 1u);
    CHECK(urdos_sha256(keys[0].point, URDOS_RSP_PUBLIC_LEN, key_id));
    CHECK(memcmp(r.record.bound, key_id, sizeof(key_id)) == 0);
}

/* B armed in slot 1 and started on trial, then confirmed: B runs from slot 1, A is the image before it. */
static void updated(void)
{
    urdos_osu_boot_result r;

    factory();
    slot_put(SLOT1, image_b_bytes, image_b_len);
    arm(URDOS_OSU_FLAG_RETAIN);
    r = boot();
    CHECK(runs_in(&r, image_b_bytes, 1u));
    CHECK(r.trial);
    CHECK(urdos_osu_confirm(&medium, 1u));
}

/* ---- the rule of what is taken ---- */

static void test_admit(void)
{
    urdos_osu_record record;
    urdos_osu_info info;
    uint8_t order[URDOS_OSU_ORDER_LEN];
    unsigned seen = 0u;
    urdos_osu_verdict v;

#define ADMIT_SEEN(verdict) (seen |= 1u << (unsigned)(verdict))
    memset(&record, 0, sizeof(record));
    memset(&info, 0, sizeof(info));
    memset(order, 0, sizeof(order));
    record.present = 1u;
    record.rollback = 4u;
    record.installs = 7u;
    memset(record.hash, 0x11, sizeof(record.hash));
    memset(record.bound, 0x22, sizeof(record.bound));
    memset(info.key_id, 0x22, sizeof(info.key_id));
    info.rollback = 5u;
    v = urdos_osu_admit(&record, &info, NULL);
    CHECK_EQ_U(v, URDOS_OSU_OK);
    ADMIT_SEEN(v);
    /* No OS installed: nothing is updated or deleted, whatever the image. */
    record.present = 0u;
    v = urdos_osu_admit(&record, &info, NULL);
    CHECK_EQ_U(v, URDOS_OSU_NO_OS);
    ADMIT_SEEN(v);
    record.present = 1u;
    /* A trial going on comes before the key: nothing new until it confirmed. */
    record.state = URDOS_OSU_STATE_TRIAL;
    info.key_id[0] ^= 0x01u;
    v = urdos_osu_admit(&record, &info, NULL);
    CHECK_EQ_U(v, URDOS_OSU_UNCONFIRMED);
    ADMIT_SEEN(v);
    record.state = URDOS_OSU_STATE_IDLE;
    /* Another trusted key than the bound one, in any octet of its identity. */
    v = urdos_osu_admit(&record, &info, NULL);
    CHECK_EQ_U(v, URDOS_OSU_BOUND);
    ADMIT_SEEN(v);
    info.key_id[0] ^= 0x01u;
    info.key_id[31] ^= 0x80u;
    CHECK_EQ_U(urdos_osu_admit(&record, &info, NULL), URDOS_OSU_BOUND);
    info.key_id[31] ^= 0x80u;
    /* A reset at the running rollback version or below: REPLAY; with RETAIN the same image may come again. */
    info.rollback = 4u;
    v = urdos_osu_admit(&record, &info, NULL);
    CHECK_EQ_U(v, URDOS_OSU_REPLAY);
    ADMIT_SEEN(v);
    info.rollback = 3u;
    CHECK_EQ_U(urdos_osu_admit(&record, &info, NULL), URDOS_OSU_REPLAY);
    info.rollback = 4u;
    info.flags = URDOS_OSU_FLAG_RETAIN;
    CHECK_EQ_U(urdos_osu_admit(&record, &info, NULL), URDOS_OSU_OK);
    /* An order: the running image and the installation, each octet of them. */
    info.flags = URDOS_OSU_FLAG_DELETE;
    memset(&order[URDOS_OSU_EID_LEN], 0x11, URDOS_SHA256_LEN);
    put32(&order[48], 7u);
    CHECK_EQ_U(urdos_osu_admit(&record, &info, order), URDOS_OSU_OK);
    CHECK_EQ_U(urdos_osu_admit(&record, &info, NULL), URDOS_OSU_REPLAY);
    order[URDOS_OSU_EID_LEN] ^= 0x01u;
    CHECK_EQ_U(urdos_osu_admit(&record, &info, order), URDOS_OSU_REPLAY);
    order[URDOS_OSU_EID_LEN] ^= 0x01u;
    order[47] ^= 0x01u;
    CHECK_EQ_U(urdos_osu_admit(&record, &info, order), URDOS_OSU_REPLAY);
    order[47] ^= 0x01u;
    put32(&order[48], 6u);
    CHECK_EQ_U(urdos_osu_admit(&record, &info, order), URDOS_OSU_REPLAY);
    put32(&order[48], 8u);
    CHECK_EQ_U(urdos_osu_admit(&record, &info, order), URDOS_OSU_REPLAY);
    put32(&order[48], 7u);
    /* An order is no reset: its rollback version is not held to the running one's. */
    info.rollback = 0u;
    CHECK_EQ_U(urdos_osu_admit(&record, &info, order), URDOS_OSU_OK);
    /* The order under another key. */
    info.key_id[9] ^= 0x04u;
    CHECK_EQ_U(urdos_osu_admit(&record, &info, order), URDOS_OSU_BOUND);
    CHECK_EQ_U(seen, (1u << URDOS_OSU_OK) | (1u << URDOS_OSU_NO_OS) | (1u << URDOS_OSU_UNCONFIRMED) | (1u << URDOS_OSU_BOUND) |
                         (1u << URDOS_OSU_REPLAY));
#undef ADMIT_SEEN
}

/* The region's flash with slot 0's reads refused: "could not tell" about the running image. */
static bool slot0_unreadable;

static bool guarded_read(void *ctx, uint32_t at, uint8_t *into, size_t len)
{
    if (slot0_unreadable && at < SLOT0 + SLOT && at + len > SLOT0) {
        return false;
    }
    return region.api.read(ctx, at, into, len);
}

static void test_boot(void)
{
    static uint8_t other[IMAGE_MAX];
    static uint8_t same_level[IMAGE_MAX];
    urdos_osu_boot_result r;
    urdos_osu_record record;
    uint8_t id_a[URDOS_SHA256_LEN];
    unsigned long ops;
    unsigned i;
    fields f;
    size_t len;

    identity_of(image_a_bytes, id_a);
    /* Nothing in the region: nothing runs, and no OS is installed. */
    region_fresh();
    r = boot();
    CHECK_EQ_U(r.answer, URDOS_OSU_BOOT_NONE);
    CHECK_EQ_U(r.exec, URDOS_OSU_MAGIC);
    CHECK_EQ_U(r.record.present, 0u);

    factory();
    /* A start with nothing to do writes nothing. */
    ops = region.ops;
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(region.ops, ops);
    /* A first OS in slot 1 when slot 0 holds none. */
    region_fresh();
    slot_put(SLOT1, image_a_bytes, image_a_len);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 1u));
    CHECK_EQ_U(r.record.active, 1u);
    CHECK_EQ_U(r.record.outcome, URDOS_OSU_OUTCOME_INSTALLED);
    /* A first OS under the second key binds the region to that key. */
    f = image_a();
    f.key = 1u;
    f.signer = 1u;
    len = make_image(other, &f);
    region_fresh();
    slot_put(SLOT0, other, len);
    r = boot();
    CHECK(runs_in(&r, other, 0u));
    CHECK_EQ_U(r.record.key, 1u);
    /* The first OS's record cannot be written: it runs all the same, unbound, and is bound at the next start. */
    region_fresh();
    slot_put(SLOT0, image_a_bytes, image_a_len);
    region.refuse_from = region.ops + 1u;
    r = boot();
    region.refuse_from = 0u;
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.present, 0u);
    r = boot();
    CHECK_EQ_U(r.record.present, 1u);
    /* An order written by hand into the slot of a region with no OS is no OS: never started. */
    {
        uint8_t order[URDOS_OSU_ORDER_LEN];

        memset(order, 0, sizeof(order));
        f = image_a();
        f.flags = URDOS_OSU_FLAG_DELETE;
        f.payload_len = URDOS_OSU_ORDER_LEN;
        f.data = order;
        len = make_image(other, &f);
        region_fresh();
        slot_put(SLOT0, other, len);
        r = boot();
        CHECK_EQ_U(r.answer, URDOS_OSU_BOOT_NONE);
        CHECK_EQ_U(r.exec, URDOS_OSU_FLAGS);
    }

    /* With an OS bound to key 0, an image of key 1 written by hand into its slot never runs. */
    factory();
    f = image_a();
    f.key = 1u;
    f.signer = 1u;
    f.rollback = 9u;
    len = make_image(other, &f);
    slot_put(SLOT0, other, len);
    r = boot();
    CHECK_EQ_U(r.answer, URDOS_OSU_BOOT_NONE);
    CHECK_EQ_U(r.exec, URDOS_OSU_BOUND);
    CHECK_EQ_U(r.record.floor, 1u);

    /* B armed, started on trial in slot 1, each start counted; A runs again once they are spent. */
    factory();
    slot_put(SLOT1, image_b_bytes, image_b_len);
    arm(URDOS_OSU_FLAG_RETAIN);
    for (i = 1u; i <= URDOS_OSU_TRIAL_STARTS; i++) {
        r = boot();
        CHECK(runs_in(&r, image_b_bytes, 1u));
        CHECK(r.trial);
        CHECK_EQ_U(r.record.state, URDOS_OSU_STATE_TRIAL);
        CHECK_EQ_U(r.record.tries, i);
        /* The floor waits for the confirmation: A stays runnable. */
        CHECK_EQ_U(r.record.floor, 1u);
        CHECK_EQ_U(r.record.reset, URDOS_OSU_RESET_NONE);
        CHECK_EQ_U(r.info.reboots, 1u);
    }
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK(!r.trial);
    CHECK_EQ_U(r.record.outcome, URDOS_OSU_OUTCOME_REVERTED);
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_OK);
    CHECK_EQ_U(r.record.state, URDOS_OSU_STATE_IDLE);
    CHECK_EQ_U(r.record.active, 0u);
    CHECK_EQ_U(r.record.floor, 1u);
    /* Nothing to confirm then. */
    CHECK(urdos_osu_confirm(&medium, 0u));
    CHECK_EQ_U(record_now().active, 0u);
    /* A trial whose image is damaged before its start: back to A at once, the reason kept. */
    factory();
    slot_put(SLOT1, image_b_bytes, image_b_len);
    arm(URDOS_OSU_FLAG_RETAIN);
    r = boot();
    CHECK(r.trial);
    region.bytes[SLOT1 + PAYLOAD_AT + 11u] ^= 0x08u;
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.outcome, URDOS_OSU_OUTCOME_REVERTED);
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_HASH);
    /* The confirmation of a trial whose image no longer passes is refused. */
    factory();
    slot_put(SLOT1, image_b_bytes, image_b_len);
    arm(URDOS_OSU_FLAG_RETAIN);
    r = boot();
    region.bytes[SLOT1 + PAYLOAD_AT + 11u] ^= 0x08u;
    CHECK(!urdos_osu_confirm(&medium, 1u));
    CHECK_EQ_U(record_now().state, URDOS_OSU_STATE_TRIAL);
    /* A trial start that cannot be counted is not made: A runs, the trial waits. */
    factory();
    slot_put(SLOT1, image_b_bytes, image_b_len);
    arm(URDOS_OSU_FLAG_RETAIN);
    r = boot();
    region.refuse_from = region.ops + 1u;
    r = boot();
    region.refuse_from = 0u;
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.state, URDOS_OSU_STATE_TRIAL);
    CHECK_EQ_U(r.record.tries, 1u);
    /* A, running while the trial waits, does not confirm B: only the image of the trial's slot does. */
    CHECK(!urdos_osu_confirm(&medium, r.slot));
    CHECK(!urdos_osu_confirm(&medium, 0xFFu));
    CHECK_EQ_U(record_now().state, URDOS_OSU_STATE_TRIAL);
    CHECK_EQ_U(record_now().floor, 1u);
    CHECK_EQ_U(record_now().active, 0u);
    r = boot();
    CHECK(runs_in(&r, image_b_bytes, 1u));
    CHECK_EQ_U(r.record.tries, 2u);

    /* Confirmed: B runs from slot 1, A is the image before it, the floor follows B. */
    updated();
    record = record_now();
    CHECK_EQ_U(record.state, URDOS_OSU_STATE_IDLE);
    CHECK_EQ_U(record.outcome, URDOS_OSU_OUTCOME_INSTALLED);
    CHECK_EQ_U(record.active, 1u);
    CHECK_EQ_U(record.floor, 2u);
    CHECK_EQ_U(record.rollback, 2u);
    CHECK(record.version[0] == 2u && record.version[1] == 1u);
    CHECK_EQ_U(record.previous[0], 1u);
    CHECK(memcmp(record.before, id_a, sizeof(id_a)) == 0);
    CHECK_EQ_U(record.installs, 1u);
    ops = region.ops;
    r = boot();
    CHECK(runs_in(&r, image_b_bytes, 1u));
    CHECK(!r.trial);
    CHECK_EQ_U(region.ops, ops);
    CHECK(urdos_osu_confirm(&medium, 1u));
    CHECK_EQ_U(region.ops, ops);
    /* B damaged: A, the image before it, is below the floor now: nothing runs (fail secure). */
    region.bytes[SLOT1 + PAYLOAD_AT + 77u] ^= 0x04u;
    r = boot();
    CHECK_EQ_U(r.answer, URDOS_OSU_BOOT_NONE);
    CHECK_EQ_U(r.exec, URDOS_OSU_HASH);
    CHECK_EQ_U(r.info.payload_len, 0u);
    /* An update at the same rollback version: the image before it passes the floor and runs in its place (FALLBACK). */
    f = image_b();
    f.rollback = 1u;
    f.seed = 0xD4u;
    len = make_image(same_level, &f);
    factory();
    slot_put(SLOT1, same_level, len);
    arm(URDOS_OSU_FLAG_RETAIN);
    r = boot();
    CHECK(urdos_osu_confirm(&medium, 1u));
    region.bytes[SLOT1 + PAYLOAD_AT + 5u] ^= 0x01u;
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.outcome, URDOS_OSU_OUTCOME_FALLBACK);
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_HASH);
    CHECK_EQ_U(r.record.active, 0u);
    /* An image under the bound key written by hand into the running slot runs, and the record and the floor follow it. */
    slot_put(SLOT0, image_b_bytes, image_b_len);
    r = boot();
    CHECK(runs_in(&r, image_b_bytes, 0u));
    CHECK_EQ_U(r.record.floor, 2u);
    CHECK_EQ_U(record_now().rollback, 2u);
    /* A running slot that cannot be read is not given up on that guess, and nothing is written. */
    factory();
    slot_put(SLOT1, same_level, len);
    arm(URDOS_OSU_FLAG_RETAIN);
    (void)boot();
    CHECK(urdos_osu_confirm(&medium, 1u));
    CHECK_EQ_U(record_now().active, 1u);
    {
        urdos_osu_medium plain = medium;
        urdos_flash guarded = region.api;

        /* Slot 0 unreadable: the image before it cannot be told about, and slot 1 runs as it is. */
        guarded.read = guarded_read;
        medium.flash = &guarded;
        slot0_unreadable = true;
        r = boot();
        CHECK(runs_in(&r, same_level, 1u));
        /* Slot 1 damaged and slot 0 unreadable: nothing runs, nothing is written. */
        region.bytes[SLOT1 + PAYLOAD_AT + 9u] ^= 0x02u;
        ops = region.ops;
        r = boot();
        CHECK_EQ_U(r.answer, URDOS_OSU_BOOT_NONE);
        CHECK_EQ_U(region.ops, ops);
        slot0_unreadable = false;
        medium = plain;
        r = boot();
        CHECK(runs_in(&r, image_a_bytes, 0u));
        CHECK_EQ_U(r.record.outcome, URDOS_OSU_OUTCOME_FALLBACK);
    }

    /* Armed images refused at the start, each by its name; A runs on and the refusal is the status. */
    factory();
    f = image_a();
    f.rollback = 0u;
    f.flags = URDOS_OSU_FLAG_RETAIN;
    len = make_image(other, &f);
    slot_put(SLOT1, other, len);
    arm(URDOS_OSU_FLAG_RETAIN);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.outcome, URDOS_OSU_OUTCOME_REFUSED);
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_ROLLBACK);
    CHECK_EQ_U(r.record.state, URDOS_OSU_STATE_IDLE);
    CHECK_EQ_U(r.record.flags, 0u);
    f = image_b();
    f.version[2] = 9u;
    len = make_image(other, &f);
    other[URDOS_OSU_SIGNED_LEN + 5u] ^= 0x10u;
    slot_put(SLOT1, other, len);
    arm(URDOS_OSU_FLAG_RETAIN);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_SIGNATURE);
    f.target = URDOS_OSU_TARGET_PICO2;
    len = make_image(other, &f);
    slot_put(SLOT1, other, len);
    arm(URDOS_OSU_FLAG_RETAIN);
    r = boot();
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_TARGET);
    f.target = URDOS_OSU_TARGET_WORKSTATION;
    len = make_image(other, &f);
    slot_put(SLOT1, other, len - 300u);
    arm(URDOS_OSU_FLAG_RETAIN);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_HASH);
    /* An update under key 1 for an OS bound to key 0. */
    f = image_b();
    f.key = 1u;
    f.signer = 1u;
    len = make_image(other, &f);
    slot_put(SLOT1, other, len);
    arm(URDOS_OSU_FLAG_RETAIN);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_BOUND);
    /* A reset at the running rollback version is a replay; the same with RETAIN is taken. */
    f = image_b();
    f.flags = 0u;
    f.rollback = 1u;
    len = make_image(other, &f);
    slot_put(SLOT1, other, len);
    arm(0u);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_REPLAY);
    /* A reset without its carry put aside: WRITE, nothing started. */
    f = image_b();
    f.flags = 0u;
    len = make_image(other, &f);
    slot_put(SLOT1, other, len);
    arm(0u);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_WRITE);
    CHECK_EQ_U(r.record.outcome, URDOS_OSU_OUTCOME_REFUSED);
    /* An armed image whose record cannot be written stays armed, A runs, and the next start decides. */
    slot_put(SLOT1, image_b_bytes, image_b_len);
    arm(URDOS_OSU_FLAG_RETAIN);
    region.refuse_from = region.ops + 1u;
    r = boot();
    region.refuse_from = 0u;
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(record_now().state, URDOS_OSU_STATE_PENDING);
    r = boot();
    CHECK(runs_in(&r, image_b_bytes, 1u));
    CHECK(r.trial);
    /*
     * What the floor in this flash cannot stop: both record copies erased with the
     * chip leave no OS and no floor, and the first image that passes is installed
     * under its key (until the board is sealed, the binding is as strong as the
     * flash is closed). Held here so that the day it changes, this test says so.
     */
    updated();
    CHECK(region.api.erase(region.api.ctx, REC0));
    CHECK(region.api.erase(region.api.ctx, REC1));
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.floor, 1u);
    CHECK_EQ_U(r.record.installs, 1u);
}

/* The trial cut at each flash operation of the boot code and of the confirmation: A or B runs after, never nothing. */
static void test_boot_cuts(void)
{
    static const cut_style STYLES[] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned long total;
    unsigned long k;
    unsigned s;
    unsigned cuts = 0u;

    factory();
    slot_put(SLOT1, image_b_bytes, image_b_len);
    arm(URDOS_OSU_FLAG_RETAIN);
    total = region.ops;
    (void)boot();
    CHECK(urdos_osu_confirm(&medium, 1u));
    total = region.ops - total;
    CHECK(total >= 4u);
    for (s = 0u; s < sizeof(STYLES) / sizeof(STYLES[0]); s++) {
        for (k = 1u; k <= total; k++) {
            urdos_osu_boot_result r;
            unsigned again;

            memset(&r, 0, sizeof(r));
            factory();
            slot_put(SLOT1, image_b_bytes, image_b_len);
            arm(URDOS_OSU_FLAG_RETAIN);
            region.cut_at = region.ops + k;
            region.style = STYLES[s];
            r = boot();
            if (!region.dead) {
                (void)urdos_osu_confirm(&medium, r.slot);
            }
            CHECK(region.dead);
            CHECK(!region.violation);
            flash_model_power_on(&region);
            cuts++;
            /* The next starts finish it: B on trial until confirmed, or A; bounded by the trial's starts. */
            for (again = 0u; again <= URDOS_OSU_TRIAL_STARTS; again++) {
                r = boot();
                CHECK(runs(&r, image_a_bytes) || runs(&r, image_b_bytes));
                if (r.trial) {
                    CHECK(urdos_osu_confirm(&medium, r.slot));
                    continue;
                }
                break;
            }
            r = boot();
            CHECK(runs_in(&r, image_b_bytes, 1u));
            CHECK_EQ_U(r.record.floor, 2u);
            CHECK_EQ_U(r.record.state, URDOS_OSU_STATE_IDLE);
            CHECK_EQ_U(r.record.outcome, URDOS_OSU_OUTCOME_INSTALLED);
            CHECK(!region.violation);
        }
    }
    CHECK_EQ_U(cuts, 3u * total);
    printf("osupdate: a trial start and its confirmation, the power cut at each of %lu flash operations in 3 styles and a bad "
           "program at each: B confirmed in slot 1 every time\n",
           total);
    /* A program that reports success and leaves a bit, at each program: B runs after, confirmed at a later start. */
    for (k = 1u; k <= total; k++) {
        urdos_osu_boot_result r;
        unsigned again;

        factory();
        slot_put(SLOT1, image_b_bytes, image_b_len);
        arm(URDOS_OSU_FLAG_RETAIN);
        region.bad_program = region.programs + k;
        r = boot();
        if (r.trial) {
            (void)urdos_osu_confirm(&medium, r.slot);
        }
        region.bad_program = 0u;
        for (again = 0u; again <= URDOS_OSU_TRIAL_STARTS; again++) {
            r = boot();
            if (!r.trial) {
                break;
            }
            CHECK(urdos_osu_confirm(&medium, r.slot));
        }
        CHECK(runs_in(&r, image_b_bytes, 1u) || runs_in(&r, image_a_bytes, 0u));
        CHECK(r.record.state == URDOS_OSU_STATE_IDLE);
    }
}

/* ---- the deletion, "completely wiped" ---- */

/* An order for the region's running image and installation, for the test card's EID. */
static size_t make_order(uint8_t *image, const uint8_t eid[URDOS_OSU_EID_LEN], uint32_t installs, uint8_t signer)
{
    static uint8_t order[URDOS_OSU_ORDER_LEN];
    urdos_osu_record record = record_now();
    fields f = defaults();

    memcpy(order, eid, URDOS_OSU_EID_LEN);
    memcpy(&order[URDOS_OSU_EID_LEN], record.hash, URDOS_SHA256_LEN);
    put32(&order[48], installs);
    f.flags = URDOS_OSU_FLAG_DELETE;
    f.payload_len = URDOS_OSU_ORDER_LEN;
    f.data = order;
    f.rollback = record.floor;
    f.key = signer;
    f.signer = signer;
    return make_image(image, &f);
}

static const uint8_t ORDER_EID[URDOS_OSU_EID_LEN] = { 0x89u, 0x04u, 0x90u, 0x32u, 0x85u, 0x82u, 0x00u, 0x00u,
                                                      0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x47u };

/* Everything of the OS gone: both slots, the carry, the store; the record says no OS, the count of installations kept. */
static bool deleted(const urdos_osu_boot_result *r, uint32_t installs)
{
    return r->answer == URDOS_OSU_BOOT_NONE && r->record.present == 0u && r->record.outcome == URDOS_OSU_OUTCOME_DELETED &&
           r->record.state == URDOS_OSU_STATE_IDLE && r->record.floor == 0u && r->record.installs == installs &&
           all_erased(&region.bytes[SLOT0], SLOT) && all_erased(&region.bytes[SLOT1], SLOT) &&
           all_erased(&region.bytes[CARRY_AT], CARRY_SIZE) && all_erased(store_model.bytes, WIPE_STORE);
}

static void deletion_armed(uint8_t *order_image)
{
    size_t len;

    updated();
    store_fresh();
    /* Something in the carry too, as a cut would leave it. */
    region.bytes[CARRY_AT + 700u] = 0x00u;
    len = make_order(order_image, ORDER_EID, 1u, 0u);
    slot_put(SLOT0, order_image, len);
    arm(URDOS_OSU_FLAG_DELETE);
}

static void test_delete(void)
{
    static const cut_style STYLES[] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    static uint8_t order_image[IMAGE_MAX];
    urdos_osu_boot_result r;
    unsigned long total;
    unsigned long k;
    unsigned s;
    size_t len;

    unsigned long totals[2];
    unsigned which;

    deletion_armed(order_image);
    totals[0] = region.ops;
    totals[1] = store_model.ops;
    r = boot();
    totals[0] = region.ops - totals[0];
    totals[1] = store_model.ops - totals[1];
    CHECK(deleted(&r, 1u));
    /* Then a new OS, under any key: the second, here, and the region is bound to it. */
    {
        static uint8_t other[IMAGE_MAX];
        fields f = image_a();

        f.key = 1u;
        f.signer = 1u;
        f.rollback = 0u;
        len = make_image(other, &f);
        slot_put(SLOT1, other, len);
        r = boot();
        CHECK(runs_in(&r, other, 1u));
        CHECK_EQ_U(r.record.present, 1u);
        CHECK_EQ_U(r.record.installs, 2u);
        CHECK_EQ_U(r.record.key, 1u);
        CHECK_EQ_U(r.record.outcome, URDOS_OSU_OUTCOME_INSTALLED);
        /* The old order, replayed for the new installation: refused (its image and installation are another's). */
        slot_put(SLOT0, order_image, URDOS_OSU_HEADER_LEN + URDOS_OSU_ORDER_LEN);
        arm(URDOS_OSU_FLAG_DELETE);
        r = boot();
        CHECK(runs_in(&r, other, 1u));
        CHECK_EQ_U(r.record.verdict, URDOS_OSU_BOUND);
    }
    /* Refusals: under another key, for another installation, for another image; the OS runs on. */
    updated();
    store_fresh();
    len = make_order(order_image, ORDER_EID, 1u, 1u);
    slot_put(SLOT0, order_image, len);
    arm(URDOS_OSU_FLAG_DELETE);
    r = boot();
    CHECK(runs_in(&r, image_b_bytes, 1u));
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_BOUND);
    len = make_order(order_image, ORDER_EID, 2u, 0u);
    slot_put(SLOT0, order_image, len);
    arm(URDOS_OSU_FLAG_DELETE);
    r = boot();
    CHECK(runs_in(&r, image_b_bytes, 1u));
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_REPLAY);
    CHECK(!all_erased(store_model.bytes, WIPE_STORE));
    /* A deletion the flash refuses half-way: nothing of the OS runs, and the next start carries it on. */
    deletion_armed(order_image);
    region.refuse_from = region.ops + 4u;
    r = boot();
    region.refuse_from = 0u;
    CHECK_EQ_U(r.answer, URDOS_OSU_BOOT_NONE);
    CHECK_EQ_U(record_now().state, URDOS_OSU_STATE_DELETING);
    r = boot();
    CHECK(deleted(&r, 1u));
    /* The store refusing: the same. */
    deletion_armed(order_image);
    store_model.refuse_from = store_model.ops + 2u;
    r = boot();
    store_model.refuse_from = 0u;
    CHECK_EQ_U(r.answer, URDOS_OSU_BOOT_NONE);
    r = boot();
    CHECK(deleted(&r, 1u));
    /* Cut at each flash operation of the region, then of the store, in each style: the OS never runs again, and it ends deleted. */
    CHECK(totals[0] > 10u && totals[1] >= 4u);
    for (which = 0u; which < 2u; which++) {
      flash_model *cut = (which == 0u) ? &region : &store_model;

      total = totals[which];
      for (s = 0u; s < sizeof(STYLES) / sizeof(STYLES[0]); s++) {
        for (k = 1u; k <= total; k++) {
            unsigned again;

            deletion_armed(order_image);
            cut->cut_at = cut->ops + k;
            cut->style = STYLES[s];
            (void)boot();
            CHECK(cut->dead);
            flash_model_power_on(&region);
            flash_model_power_on(&store_model);
            for (again = 0u; again < 3u; again++) {
                r = boot();
                CHECK(r.answer == URDOS_OSU_BOOT_NONE);
                if (deleted(&r, 1u)) {
                    break;
                }
            }
            CHECK(deleted(&r, 1u));
            CHECK(!region.violation && !store_model.violation);
        }
      }
    }
    printf("osupdate: a deletion, the power cut at each of %lu operations of the region and %lu of the store in 3 styles: the OS "
           "never ran again and ended deleted every time\n",
           totals[0], totals[1]);
    /* A record program that leaves a bit: the deletion ends at the next start. */
    deletion_armed(order_image);
    region.bad_program = region.programs + 2u;
    r = boot();
    region.bad_program = 0u;
    r = boot();
    if (!deleted(&r, 1u)) {
        r = boot();
    }
    CHECK(deleted(&r, 1u));
}

/* ---- the factory reset of an update without RETAIN ---- */

/*
 * The classes transcribed a second time from the items' comments in urdos/platform.h, by file
 * identifier: K kept (the EID with its keys and certificates, and the factory's constants no function
 * changes), G gone (what the OS made; a counter gone is 0), I put back from its initial value.
 */
static const struct {
    uint16_t fid;
    char kept;
} RESET_TRANSCRIPT[] = {
    { 0x7001u, 'K' }, /* EID */
    { 0x7002u, 'K' }, /* CERT.EUICC.ECDSA, NIST */
    { 0x7003u, 'K' }, /* CERT.EUICC.ECDSA, brainpool */
    { 0x7004u, 'K' }, /* CERT.EUM.ECDSA, NIST */
    { 0x7005u, 'K' }, /* CERT.EUM.ECDSA, brainpool */
    { 0x7006u, 'K' }, /* the CI keys */
    { 0x7007u, 'I' }, /* the default SM-DP+ address */
    { 0x7008u, 'G' }, /* a memory reset's intent */
    { 0x7009u, 'K' }, /* the default SM-DP+ address the card was made with */
    { 0x700Au, 'K' }, /* the Root SM-DS address */
    { 0x700Bu, 'K' }, /* the RAT */
    { 0x700Cu, 'G' }, /* the eIM configuration */
    { 0x700Du, 'G' }, /* the association token counter */
    { 0x700Eu, 'G' }, /* the PSMO state */
    { 0x700Fu, 'K' }, /* the SAS number */
    { 0x7010u, 'G' }, /* the faults counted */
    { 0x7011u, 'K' }, /* their limit */
    { 0x7012u, 'G' }, /* the FileViews */
    { 0x7014u, 'G' }, /* the IPAe's state */
    { 0x7015u, 'K' }, /* the eIM TLS CA's CRLs */
    { 0x7019u, 'G' }, /* the IPAe's listening port */
    { 0x7034u, 'G' }, /* the USAT Interpreter's Configuration Sets */
    { 0x7035u, 'G' }, /* their keys */
    { 0x7036u, 'G' }, /* the interpreter's other data */
    { 0x7037u, 'G' }, /* its page pool */
    { 0x7020u, 'G' }, /* SUSPENDED */
    { 0x7016u, 'G' }, /* a kept one-time key */
    { 0x7017u, 'K' }, /* the lower time reference */
    { 0x7040u, 'G' }, /* what LoadCRL left */
    { 0x7050u, 'K' }, /* the Key-DEK policy, made with the image */
    { 0x7054u, 'K' }, /* the ISD-A as the factory made it, and from it the ISD-A again */
    { 0x7055u, 'K' }, /* The ISD-R's key sets as the factory gave them */
    { 0x705Cu, 'G' }, /* An ELF Upgrade Session (GP Amendment H v1.1 clause 3.1) */
    { 0x7018u, 'K' }, /* What is kept of each CI key beside it (A321) */
    { 0x7060u, 'K' }, /* The ECASD's EUM key set, and from it the ECASD again (A322) */
    { 0x7061u, 'G' }, /* A renewal sequence's stage */
    { 0x7068u, 'G' }, /* The IPAe's settings an eIM set */
    { 0x7069u, 'K' }, /* The IPAe's settings made with the image */
    { 0x706Au, 'G' }, /* The last country seen */
    { 0x706Cu, 'K' }, /* The HPSIM's poll interval, made with the image */
};

static void test_reset_rows(void)
{
    static const struct {
        uint16_t fid;
    } ITEMS[] = {
#define X(name, fid, most) { (fid) },
        URDOS_PLATFORM_ITEMS(X)
#undef X
    };
    static const struct {
        unsigned item;
        uint8_t keep;
        const char *why;
    } ROWS[] = {
#define X(name, item, keep, why) { (unsigned)(item), (keep), (why) },
        URDOS_OSU_RESET_ROWS(X)
#undef X
    };
    unsigned i;

    CHECK_EQ_U(sizeof(ITEMS) / sizeof(ITEMS[0]), (unsigned)URDOS_PLATFORM_ITEM_COUNT);
    CHECK_EQ_U(sizeof(ROWS) / sizeof(ROWS[0]), (unsigned)URDOS_PLATFORM_ITEM_COUNT);
    CHECK_EQ_U(sizeof(RESET_TRANSCRIPT) / sizeof(RESET_TRANSCRIPT[0]), (unsigned)URDOS_PLATFORM_ITEM_COUNT);
    for (i = 0u; i < (unsigned)URDOS_PLATFORM_ITEM_COUNT && i < sizeof(RESET_TRANSCRIPT) / sizeof(RESET_TRANSCRIPT[0]); i++) {
        char kept = (ROWS[i].keep == URDOS_OSU_KEEP) ? 'K' : (ROWS[i].keep == URDOS_OSU_INITIAL) ? 'I' : 'G';

        CHECK_EQ_U(ROWS[i].item, i);
        CHECK_EQ_U(ITEMS[i].fid, RESET_TRANSCRIPT[i].fid);
        CHECK_EQ_U((unsigned)kept, (unsigned)RESET_TRANSCRIPT[i].kept);
        CHECK(ROWS[i].why != NULL && ROWS[i].why[0] != '\0');
    }
}

/* A card's store of the tests: a platform with every item, the keys of the three curves, a profile, a module's file, a seed. */
#define R_LOGICAL 64u
/* 40 to 42; the ISD-A's and the ISD-R's OTA counters are objects of 252 octets on the platform, '705C' is gone. */
/* 42 to 44; '705C' is the ELF Upgrade Session's item now, and the store holds every item (300 octets of it). */
/* 44 to 50, nodes 48 to 52 and objects 16 to 20: CI_INFO, ECASD_KEYS, ECASD_STAGE and the ECASD's record. */
#define R_ROOM 50u
#define R_STORE (16u * 4096u)
static flash_model reset_flash;
static urdos_store reset_store;
static uint16_t reset_map[2u * R_LOGICAL];
static urdos_platform reset_platform;
static uint16_t reset_table[R_ROOM + 30u];
static uint8_t reset_bits[(R_LOGICAL + 7u) / 8u];
static urdos_profile reset_profile;
static uint16_t reset_ptable[R_LOGICAL];
static urdos_fs reset_fs;
static const urdos_platform_shape R_SHAPE = { R_ROOM, 4u, 52u, 20u, 3u, 0u };
static const uint8_t CARRIED_SEED[32] = { 0x5Eu, 0xEDu, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, 13u, 14u,
                                          15u, 16u, 17u, 18u, 19u, 20u, 21u, 22u, 23u, 24u, 25u, 26u, 27u, 28u, 29u, 30u };

static const uint16_t ITEM_MOST_TEST[] = {
#define X(name, fid, most) (uint16_t)(most),
    URDOS_PLATFORM_ITEMS(X)
#undef X
};

/* The value the tests give an item: its own octets, as long as it may be up to 300. */
static size_t item_value(unsigned item, uint8_t *value)
{
    size_t len = ITEM_MOST_TEST[item] < 300u ? ITEM_MOST_TEST[item] : 300u;
    size_t i;

    for (i = 0u; i < len; i++) {
        value[i] = (uint8_t)(item * 17u + i * 3u + 1u);
    }
    return len;
}

static urdos_platform_memory reset_memory(void)
{
    urdos_platform_memory m = { reset_table, (uint16_t)(R_ROOM + 30u), reset_bits, (uint16_t)sizeof(reset_bits) };

    return m;
}

/* The factory's ISD-A, as ports/host/slot.c makes it (key version '30', three AES keys), with small areas. */
#define ISDA_VERSION 0x30u
#define ISDA_AREA_UNITS 2u
#define ISDA_PARTIAL 0x32u
static const uint8_t ISDA_AID[] = { 0xF0u, 0x55u, 0x72u, 0x64u, 0x4Fu, 0x53u, 0x49u, 0x53u, 0x44u, 0x41u };
static uint8_t isda_item[URDOS_OSU_ISDA_MAX];
static size_t isda_item_len;

static urdos_sd_key isda_key(uint8_t id, uint8_t fill)
{
    urdos_sd_key key;

    memset(&key, 0, sizeof(key));
    key.type = URDOS_SD_AES_TYPE;
    key.len = 16u;
    memset(key.data, fill + id, key.len);
    key.attr.access = URDOS_SD_ACCESS_DOMAIN;
    key.attr.access_given = 1u;
    return key;
}

static bool isda_made(void)
{
    static const uint8_t PRIVILEGES[3] = URDOS_PRIV_ISD_A;
    static const uint8_t COUNTER[URDOS_SD_COUNTER] = { 0u, 0u, 0u, 0u, 7u };
    urdos_sd sd;
    uint8_t id;
    bool ok;

    memset(&sd, 0, sizeof(sd));
    sd.aid_len = (uint8_t)sizeof(ISDA_AID);
    memcpy(sd.aid, ISDA_AID, sizeof(ISDA_AID));
    memcpy(sd.privileges, PRIVILEGES, sizeof(PRIVILEGES));
    sd.life_cycle = URDOS_SD_PERSONALIZED;
    ok = urdos_sd_create(&reset_platform.fs, 0u, &sd) == URDOS_FS_OK;
    for (id = 1u; ok && id <= 3u; id++) {
        urdos_sd_key key = isda_key(id, 0xA0u);

        ok = urdos_sd_key_put(&reset_platform.fs, 0u, ISDA_VERSION, id, &key, COUNTER) == URDOS_FS_OK;
    }
    /* A second key set with key '02' alone: identifiers '01' and '03' empty in the item and after the reset. */
    if (ok) {
        urdos_sd_key key = isda_key(2u, 0xB0u);

        ok = urdos_sd_key_put(&reset_platform.fs, 0u, ISDA_PARTIAL, 2u, &key, COUNTER) == URDOS_FS_OK;
    }
    ok = ok && urdos_platform_area_create(&reset_platform, URDOS_AREA_ISDA, URDOS_AREA_HEAP, ISDA_AREA_UNITS) == URDOS_PLATFORM_OK &&
         urdos_platform_area_create(&reset_platform, URDOS_AREA_ISDA, URDOS_AREA_PACKAGE, ISDA_AREA_UNITS) == URDOS_PLATFORM_OK &&
         urdos_osu_isda_keep(&reset_platform, ISDA_AREA_UNITS, ISDA_AREA_UNITS) &&
         urdos_platform_get(&reset_platform, URDOS_PLATFORM_FACTORY_ISDA, isda_item, sizeof(isda_item), &isda_item_len);
    /* The item as transcribed from urdos/osupdate.h: format 1, the record, the rooms, one key set of version '30'. */
    ok = ok && isda_item_len == 43u + 2u * URDOS_OSU_ISDA_SET_LEN && isda_item[0] == 1u && isda_item[1] == sizeof(ISDA_AID) &&
         memcmp(&isda_item[2], ISDA_AID, sizeof(ISDA_AID)) == 0 && isda_item[21] == URDOS_SD_PERSONALIZED && isda_item[39] == ISDA_AREA_UNITS &&
         isda_item[41] == ISDA_AREA_UNITS && isda_item[42] == 2u && isda_item[43] == ISDA_VERSION && isda_item[48] == 7u &&
         isda_item[49] == URDOS_SD_AES_TYPE && isda_item[50] == 16u && isda_item[52] == 0xA1u;
    return ok;
}

/*
 * The factory's ISD-R record with two key sets, SCP80 '01' (counter 5, no keyAccess) and SCP03 '30'
 * (keyAccess '01' given), as urdos-mkimage makes them from key lines of owner=isdr; its item kept.
 */
#define ISDR_SCP80 0x01u
#define ISDR_SCP03 0x30u
static uint8_t isdr_item[URDOS_OSU_ISDR_MAX];
static size_t isdr_item_len;

static urdos_sd_key isdr_key(uint8_t id, uint8_t fill, bool access)
{
    urdos_sd_key key;

    memset(&key, 0, sizeof(key));
    key.type = URDOS_SD_AES_TYPE;
    key.len = 16u;
    key.mac_len = 8u;
    memset(key.data, fill + id, key.len);
    key.attr.access = access ? URDOS_SD_ACCESS_DOMAIN : 0u;
    key.attr.access_given = access ? 1u : 0u;
    return key;
}

/* A322: the ECASD's EUM key set as ports/host/slot.c takes it (format 1, version '31', three AES-128 keys). */
static uint8_t ecasd_item[URDOS_ECASD_ITEM_MOST];
static const size_t ECASD_ITEM_LEN = 3u + 3u * 16u;

static bool ecasd_made(void)
{
    size_t i;

    ecasd_item[0] = URDOS_ECASD_ITEM_FORMAT;
    ecasd_item[1] = 0x31u;
    ecasd_item[2] = 16u;
    for (i = 3u; i < ECASD_ITEM_LEN; i++) {
        ecasd_item[i] = (uint8_t)(0xA0u + i);
    }
    return urdos_ecasd_make(&reset_platform, ecasd_item, ECASD_ITEM_LEN);
}

/* After a reset: the ECASD's record again, its key set '31' the item's, keys '01' to '03' AES-128 in order. */
static bool ecasd_as_factory(void)
{
    urdos_sd_keyset set;
    uint8_t index = 0u;
    unsigned k;
    bool ok = urdos_ecasd_find(&reset_platform.fs, &index) && index != 0u && urdos_sd_keyset_read(&reset_platform.fs, index, 0x31u, &set);

    for (k = 0u; ok && k < 3u; k++) {
        ok = set.keys[k].type == URDOS_SD_AES_TYPE && set.keys[k].len == 16u && memcmp(set.keys[k].data, &ecasd_item[3u + 16u * k], 16u) == 0;
    }
    return ok;
}

static bool isdr_made(void)
{
    static const uint8_t COUNTER[URDOS_SD_COUNTER] = { 0u, 0u, 0u, 0u, 5u };
    uint8_t index = 0u;
    uint8_t id;
    bool ok = urdos_sd_isdr_make(&reset_platform.fs, &index) == URDOS_FS_OK && index != 0u;

    for (id = 1u; ok && id <= 3u; id++) {
        urdos_sd_key k80 = isdr_key(id, 0x60u, false);
        urdos_sd_key k03 = isdr_key(id, 0x70u, true);

        ok = urdos_sd_key_put(&reset_platform.fs, index, ISDR_SCP80, id, &k80, COUNTER) == URDOS_FS_OK &&
             urdos_sd_key_put(&reset_platform.fs, index, ISDR_SCP03, id, &k03, NULL) == URDOS_FS_OK;
    }
    ok = ok && urdos_osu_isdr_keep(&reset_platform) &&
         urdos_platform_get(&reset_platform, URDOS_PLATFORM_FACTORY_ISDR, isdr_item, sizeof(isdr_item), &isdr_item_len);
    /* The item as transcribed from urdos/osupdate.h: format 1, two sets; SCP80 '01' first, its counter, its first key. */
    return ok && isdr_item_len == 2u + 2u * URDOS_OSU_ISDR_SET_LEN && isdr_item[0] == 1u && isdr_item[1] == 2u &&
           isdr_item[2] == ISDR_SCP80 && isdr_item[7] == 5u && isdr_item[8] == URDOS_SD_AES_TYPE && isdr_item[9] == 16u &&
           isdr_item[10] == 8u && isdr_item[11] == 0u && isdr_item[13] == 0x61u && isdr_item[2u + URDOS_OSU_ISDR_SET_LEN] == ISDR_SCP03 &&
           isdr_item[2u + URDOS_OSU_ISDR_SET_LEN + 9u] == URDOS_SD_ACCESS_DOMAIN && isdr_item[2u + URDOS_OSU_ISDR_SET_LEN + 10u] == 1u;
}

/* The ISD-R after a reset: its record again, the two sets of the factory (values, counter, keyAccess), nothing PUT KEY added. */
static bool isdr_as_factory(void)
{
    urdos_sd_keyset set;
    uint8_t index = 0u;
    uint8_t id;
    bool ok = urdos_sd_isdr_find(&reset_platform.fs, &index) && urdos_sd_keyset_read(&reset_platform.fs, index, ISDR_SCP80, &set) &&
              set.counter[4] == 5u;

    for (id = 1u; ok && id <= 3u; id++) {
        urdos_sd_key want = isdr_key(id, 0x60u, false);

        ok = set.keys[id - 1u].type == want.type && set.keys[id - 1u].len == want.len && set.keys[id - 1u].mac_len == 8u &&
             memcmp(set.keys[id - 1u].data, want.data, want.len) == 0 && set.keys[id - 1u].attr.access_given == 0u;
    }
    ok = ok && urdos_sd_keyset_read(&reset_platform.fs, index, ISDR_SCP03, &set);
    for (id = 1u; ok && id <= 3u; id++) {
        urdos_sd_key want = isdr_key(id, 0x70u, true);

        ok = memcmp(set.keys[id - 1u].data, want.data, want.len) == 0 && set.keys[id - 1u].attr.access == URDOS_SD_ACCESS_DOMAIN &&
             set.keys[id - 1u].attr.access_given == 1u;
    }
    return ok && !urdos_sd_keyset_read(&reset_platform.fs, index, (uint8_t)(ISDR_SCP80 + 1u), &set);
}

/* The ISD-A after a reset: the factory's record and key set '30' (counter, values, attributes), and nothing PUT KEY added. */
static bool isda_as_factory(void)
{
    urdos_sd sd;
    urdos_sd_keyset set;
    uint8_t id;
    bool ok = urdos_sd_read(&reset_platform.fs, 0u, &sd) && sd.aid_len == sizeof(ISDA_AID) && memcmp(sd.aid, ISDA_AID, sizeof(ISDA_AID)) == 0 &&
              sd.life_cycle == URDOS_SD_PERSONALIZED && urdos_sd_keyset_read(&reset_platform.fs, 0u, ISDA_VERSION, &set) && set.counter[4] == 7u;

    for (id = 1u; ok && id <= 3u; id++) {
        urdos_sd_key want = isda_key(id, 0xA0u);

        ok = set.keys[id - 1u].type == want.type && set.keys[id - 1u].len == want.len &&
             memcmp(set.keys[id - 1u].data, want.data, want.len) == 0 && set.keys[id - 1u].attr.access == URDOS_SD_ACCESS_DOMAIN &&
             set.keys[id - 1u].attr.access_given == 1u;
    }
    ok = ok && urdos_sd_keyset_read(&reset_platform.fs, 0u, ISDA_PARTIAL, &set) && set.keys[0].type == 0u && set.keys[1].type == URDOS_SD_AES_TYPE &&
         set.keys[1].data[0] == 0xB2u && set.keys[2].type == 0u;
    return ok && !urdos_sd_keyset_read(&reset_platform.fs, 0u, (uint8_t)(ISDA_VERSION + 1u), &set);
}

static bool reset_store_made(void)
{
    urdos_platform_memory m = reset_memory();
    const urdos_storage *below;
    uint8_t value[300];
    uint8_t key[URDOS_PLATFORM_KEY_LEN];
    uint8_t curve;
    unsigned item;
    bool ok;

    flash_model_init(&reset_flash, R_STORE, 256u, 4096u);
    if (urdos_store_format(&reset_store, &reset_flash.api, reset_map, R_LOGICAL) != URDOS_STORE_OK) {
        return false;
    }
    below = urdos_store_storage(&reset_store);
    if (urdos_platform_format(&reset_platform, below, below->size / R_LOGICAL, &R_SHAPE, &m) != URDOS_PLATFORM_OK) {
        return false;
    }
    ok = urdos_tx_begin(&reset_platform.tx) &&
         urdos_platform_default_create(&reset_platform, 2u, &reset_profile, reset_ptable, R_LOGICAL, &reset_fs) == URDOS_PLATFORM_OK &&
         urdos_tx_commit(&reset_platform.tx);
    urdos_platform_profile_close(&reset_profile);
    ok = ok && urdos_tx_begin(&reset_platform.tx);
    for (item = 0u; ok && item < (unsigned)URDOS_PLATFORM_ITEM_COUNT; item++) {
        size_t len = item_value(item, value);

        /* The factory's ISD-A and ISD-R are made below, their items from them. */
        if (item != (unsigned)URDOS_PLATFORM_FACTORY_ISDA && item != (unsigned)URDOS_PLATFORM_FACTORY_ISDR &&
            item != (unsigned)URDOS_PLATFORM_ECASD_KEYS) {
            ok = urdos_platform_put(&reset_platform, (urdos_platform_item)item, value, len) == URDOS_PLATFORM_OK;
        }
    }
    /* In the image tool's order: the identity's ISD-A and ECASD, then the script's ISD-R (ports/host/slot.c). */
    ok = ok && isda_made() && ecasd_made() && isdr_made();
    for (curve = 1u; ok && curve < (uint8_t)URDOS_RSP_CURVE_END; curve++) {
        memset(key, 0x40 + curve, sizeof(key));
        ok = urdos_platform_key_put(&reset_platform, curve, key) == URDOS_PLATFORM_OK;
    }
    memset(value, 0x77, 32u);
    ok = ok && urdos_platform_seed_put(&reset_platform, value) == URDOS_PLATFORM_OK &&
         urdos_platform_profile_create(&reset_platform, 0u, 8u) == URDOS_PLATFORM_OK &&
         urdos_platform_profile_set_state(&reset_platform, 0u, URDOS_PROFILE_DISABLED) == URDOS_PLATFORM_OK &&
         urdos_platform_file_resize(&reset_platform, URDOS_PLATFORM_FILE_NOTIFICATIONS, 64u) == URDOS_PLATFORM_OK &&
         urdos_platform_file_write(&reset_platform, URDOS_PLATFORM_FILE_NOTIFICATIONS, 0u, value, 32u) == URDOS_PLATFORM_OK &&
         urdos_tx_commit(&reset_platform.tx);
    return ok;
}

static urdos_osu_rebuild reset_rebuild(const urdos_platform_memory *m)
{
    urdos_osu_rebuild rebuild;

    rebuild.flash = &reset_flash.api;
    rebuild.store = &reset_store;
    rebuild.map = reset_map;
    rebuild.logical = R_LOGICAL;
    rebuild.platform = &reset_platform;
    rebuild.memory = m;
    rebuild.profile = &reset_profile;
    rebuild.table = reset_ptable;
    rebuild.entries = R_LOGICAL;
    rebuild.fs = &reset_fs;
    return rebuild;
}

/* The store after the reset, mounted again from the flash: the factory's card and nothing else. */
static bool reset_as_factory(void)
{
    urdos_platform_memory m = reset_memory();
    uint8_t want[300];
    uint8_t got[1100];
    uint8_t key[URDOS_PLATFORM_KEY_LEN];
    uint8_t seed[URDOS_RANDOM_SEED_LEN];
    uint8_t state;
    uint16_t room;
    uint16_t slot = 0u;
    bool enabled = true;
    uint32_t size;
    size_t len;
    uint8_t curve;
    unsigned item;
    bool ok = true;

    if (urdos_store_mount(&reset_store, &reset_flash.api, reset_map, R_LOGICAL) != URDOS_STORE_OK ||
        urdos_platform_mount(&reset_platform, urdos_store_storage(&reset_store), urdos_store_storage(&reset_store)->size / R_LOGICAL, &m) !=
            URDOS_PLATFORM_OK) {
        return false;
    }
    for (item = 0u; item < (unsigned)URDOS_PLATFORM_ITEM_COUNT; item++) {
        bool there = urdos_platform_get(&reset_platform, (urdos_platform_item)item, got, sizeof(got), &len);
        size_t want_len = item_value(item, want);

        if (item == (unsigned)URDOS_PLATFORM_FACTORY_ISDA) {
            ok = ok && there && len == isda_item_len && memcmp(got, isda_item, len) == 0 && isda_as_factory();
        } else if (item == (unsigned)URDOS_PLATFORM_FACTORY_ISDR) {
            ok = ok && there && len == isdr_item_len && memcmp(got, isdr_item, len) == 0 && isdr_as_factory();
        } else if (item == (unsigned)URDOS_PLATFORM_ECASD_KEYS) {
            ok = ok && there && len == ECASD_ITEM_LEN && memcmp(got, ecasd_item, len) == 0 && ecasd_as_factory();
        } else if (RESET_TRANSCRIPT[item].kept == 'K') {
            ok = ok && there && len == want_len && memcmp(got, want, len) == 0;
        } else if (RESET_TRANSCRIPT[item].kept == 'I') {
            /* The default SM-DP+ address is the initial one's value. */
            want_len = item_value((unsigned)URDOS_PLATFORM_DEFAULT_DP_ADDRESS_INITIAL, want);
            ok = ok && there && len == want_len && memcmp(got, want, len) == 0;
        } else {
            ok = ok && !there;
        }
        if (!ok) {
            printf("  item %u (%04X) after the reset is not its class's\n", item, RESET_TRANSCRIPT[item].fid);
            return false;
        }
    }
    for (curve = 1u; curve < (uint8_t)URDOS_RSP_CURVE_END; curve++) {
        uint8_t want_key[URDOS_PLATFORM_KEY_LEN];

        memset(want_key, 0x40 + curve, sizeof(want_key));
        ok = ok && urdos_platform_key_get(&reset_platform, curve, key) && memcmp(key, want_key, sizeof(key)) == 0;
    }
    /* The seed is the one put aside, not the store's; no profile; no module's file; the default file system the card's. */
    ok = ok && urdos_platform_seed_get(&reset_platform, seed) && memcmp(seed, CARRIED_SEED, sizeof(seed)) == 0;
    ok = ok && !urdos_platform_profile_info(&reset_platform, 0u, &state, &room) && !urdos_platform_profile_info(&reset_platform, 1u, &state, &room);
    ok = ok && !urdos_platform_file_size(&reset_platform, URDOS_PLATFORM_FILE_NOTIFICATIONS, &size);
    ok = ok && urdos_platform_current(&reset_platform, &slot, &enabled) && slot == 2u && !enabled;
    return ok;
}

/* A region with A installed, the carry put aside from the reset store, and the reset owed (as the boot code leaves it). */
static bool reset_owed_region(void)
{
    urdos_osu_record record;

    factory();
    if (!reset_store_made() || !urdos_osu_carry_write(&medium, &reset_platform, CARRIED_SEED, life_scratch)) {
        return false;
    }
    record = record_now();
    record.reset = URDOS_OSU_RESET_FACTORY;
    return urdos_osu_record_write(&medium, &record);
}

static void test_factory_reset(void)
{
    static const cut_style STYLES[] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    urdos_platform_memory m = reset_memory();
    urdos_osu_rebuild rebuild = reset_rebuild(&m);
    unsigned long totals[2];
    unsigned which;
    unsigned s;
    unsigned long k;

    /* The carry: its refusals first. */
    factory();
    CHECK(reset_store_made());
    CHECK(!urdos_osu_carry_valid(&medium));
    CHECK(!urdos_osu_carry_write(&medium, NULL, CARRIED_SEED, life_scratch));
    {
        urdos_osu_medium small = medium;

        /* Shorter than its header's unit: nothing written past it, no carry. */
        small.carry_size = PROGRAM / 2u;
        CHECK(!urdos_osu_carry_write(&small, &reset_platform, CARRIED_SEED, life_scratch));
        CHECK(!urdos_osu_carry_valid(&small));
        CHECK(!urdos_osu_carry_valid(&medium));
        /* Room for the header and one unit: the items do not fit, and nothing claims to be a carry. */
        small.carry_size = ERASE;
        CHECK(!urdos_osu_carry_write(&small, &reset_platform, CARRIED_SEED, life_scratch));
        CHECK(!urdos_osu_carry_valid(&small));
    }
    region.refuse_from = region.ops + 3u;
    CHECK(!urdos_osu_carry_write(&medium, &reset_platform, CARRIED_SEED, life_scratch));
    region.refuse_from = 0u;
    CHECK(!urdos_osu_carry_valid(&medium));
    region.bad_program = region.programs + 2u;
    CHECK(!urdos_osu_carry_write(&medium, &reset_platform, CARRIED_SEED, life_scratch));
    region.bad_program = 0u;
    CHECK(urdos_osu_carry_write(&medium, &reset_platform, CARRIED_SEED, life_scratch));
    CHECK(urdos_osu_carry_valid(&medium));
    /* One octet of an entry, of the header's length, of its CRC: no carry. */
    region.bytes[CARRY_AT + PROGRAM + 40u] ^= 0x01u;
    CHECK(!urdos_osu_carry_valid(&medium));
    region.bytes[CARRY_AT + PROGRAM + 40u] ^= 0x01u;
    region.bytes[CARRY_AT + 11u] ^= 0x01u;
    CHECK(!urdos_osu_carry_valid(&medium));
    region.bytes[CARRY_AT + 11u] ^= 0x01u;
    region.bytes[CARRY_AT + 15u] ^= 0x01u;
    CHECK(!urdos_osu_carry_valid(&medium));
    region.bytes[CARRY_AT + 15u] ^= 0x01u;
    region.bytes[CARRY_AT + 4u] = 2u;
    CHECK(!urdos_osu_carry_valid(&medium));
    region.bytes[CARRY_AT + 4u] = 1u;
    CHECK(urdos_osu_carry_valid(&medium));
    /* Nothing owed: no reset, and a carry left behind is wiped. */
    CHECK(!urdos_osu_reset_owed(&medium));
    CHECK(urdos_osu_factory_reset(&medium, &rebuild, life_scratch));
    CHECK(all_erased(&region.bytes[CARRY_AT], CARRY_SIZE));
    CHECK(!all_erased(reset_flash.bytes, R_STORE));

    /* A carry area past URDOS_OSU_CARRY_MAX is refused before anything is erased: slot 0 after it stays whole. */
    CHECK(reset_owed_region());
    {
        urdos_osu_medium large = medium;
        urdos_osu_boot_result r;

        large.carry_size = URDOS_OSU_CARRY_MAX + 2u * ERASE;
        CHECK(!urdos_osu_carry_write(&large, &reset_platform, CARRIED_SEED, life_scratch));
        r = boot();
        CHECK(runs_in(&r, image_a_bytes, 0u));
    }
    /*
     * An update armed without RETAIN whose start was not decided (the boot code's record write refused): the reset owes
     * nothing yet, and the carry is kept for the next start, which starts the trial with the reset owed.
     */
    factory();
    CHECK(reset_store_made());
    {
        static uint8_t reset_image[IMAGE_MAX];
        fields f = image_b();
        urdos_osu_boot_result r;
        size_t len;

        f.flags = 0u;
        len = make_image(reset_image, &f);
        slot_put(SLOT1, reset_image, len);
        CHECK(urdos_osu_carry_write(&medium, &reset_platform, CARRIED_SEED, life_scratch));
        arm(0u);
        CHECK(urdos_osu_factory_reset(&medium, &rebuild, life_scratch));
        CHECK(urdos_osu_carry_valid(&medium));
        r = boot();
        CHECK(runs_in(&r, reset_image, 1u));
        CHECK(r.trial);
        CHECK_EQ_U(r.record.reset, URDOS_OSU_RESET_FACTORY);
    }

    /* The reset: the factory's card, the carry gone, nothing owed, the start confirmable. */
    CHECK(reset_owed_region());
    CHECK(urdos_osu_reset_owed(&medium));
    totals[0] = region.ops;
    totals[1] = reset_flash.ops;
    CHECK(urdos_osu_factory_reset(&medium, &rebuild, life_scratch));
    totals[0] = region.ops - totals[0];
    totals[1] = reset_flash.ops - totals[1];
    CHECK(!urdos_osu_reset_owed(&medium));
    CHECK(all_erased(&region.bytes[CARRY_AT], CARRY_SIZE));
    CHECK(reset_as_factory());
    /* A second call has nothing to do and touches nothing of the store. */
    {
        unsigned long ops = reset_flash.ops;

        CHECK(urdos_osu_factory_reset(&medium, &rebuild, life_scratch));
        CHECK_EQ_U(reset_flash.ops, ops);
    }
    /* Refused without a whole carry: the reset stays owed, the store untouched. */
    CHECK(reset_owed_region());
    region.bytes[CARRY_AT + PROGRAM + 3u] ^= 0x10u;
    {
        unsigned long ops = reset_flash.ops;

        CHECK(!urdos_osu_factory_reset(&medium, &rebuild, life_scratch));
        CHECK(!urdos_osu_factory_reset(&medium, NULL, life_scratch));
        CHECK_EQ_U(reset_flash.ops, ops);
        CHECK(urdos_osu_reset_owed(&medium));
    }
    /* A carry of a tag this OS does not keep is not taken in part. */
    CHECK(reset_owed_region());
    {
        uint8_t raw[16];
        uint32_t len;
        uint32_t crc;

        /* The second entry's tag (the seed's, at the shape's 4 + 12 octets) made an item that is gone and takes 32 octets: 0x700C. */
        region.bytes[CARRY_AT + PROGRAM + 16u] = 0x70u;
        region.bytes[CARRY_AT + PROGRAM + 17u] = 0x0Cu;
        memcpy(raw, &region.bytes[CARRY_AT], sizeof(raw));
        len = ((uint32_t)raw[8] << 24) | ((uint32_t)raw[9] << 16) | ((uint32_t)raw[10] << 8) | raw[11];
        crc = urdos_crc32(0u, &region.bytes[CARRY_AT + PROGRAM], len);
        /* The CRC made to match, so that the carry reads as whole and only its tag is foreign. */
        put32(&region.bytes[CARRY_AT + 12u], crc);
        CHECK(urdos_osu_carry_valid(&medium));
        CHECK(!urdos_osu_factory_reset(&medium, &rebuild, life_scratch));
        CHECK(urdos_osu_reset_owed(&medium));
    }
    /*
     * No carry sets a counter of the secured packets. A carry whose entry names '705C',
     * which is no item, is refused whole as the one above; the counters are objects of their
     * domains' file systems, which no carry holds, so an update brings them back to 0.
     */
    CHECK(reset_owed_region());
    {
        uint8_t raw[16];
        uint32_t len;

        region.bytes[CARRY_AT + PROGRAM + 16u] = 0x70u;
        region.bytes[CARRY_AT + PROGRAM + 17u] = 0x5Cu;
        memcpy(raw, &region.bytes[CARRY_AT], sizeof(raw));
        len = ((uint32_t)raw[8] << 24) | ((uint32_t)raw[9] << 16) | ((uint32_t)raw[10] << 8) | raw[11];
        put32(&region.bytes[CARRY_AT + 12u], urdos_crc32(0u, &region.bytes[CARRY_AT + PROGRAM], len));
        CHECK(urdos_osu_carry_valid(&medium));
        CHECK(!urdos_osu_factory_reset(&medium, &rebuild, life_scratch));
        CHECK(urdos_osu_reset_owed(&medium));
    }
    /* The confirmation waits for the reset (main.c's order holds it too). */
    CHECK(reset_owed_region());
    {
        urdos_osu_record record = record_now();

        record.state = URDOS_OSU_STATE_TRIAL;
        CHECK(urdos_osu_record_write(&medium, &record));
        CHECK(!urdos_osu_confirm(&medium, 1u));
        /* The image before it may carry out the reset, and confirms nothing after it. */
        CHECK(urdos_osu_factory_reset(&medium, &rebuild, life_scratch));
        CHECK(!urdos_osu_confirm(&medium, 0u));
        CHECK_EQ_U(record_now().state, URDOS_OSU_STATE_TRIAL);
        CHECK_EQ_U(record_now().active, 0u);
    }

    /* Cut at each flash operation of the store, then of the region, in each style: the next call ends it as the factory's. */
    CHECK(totals[0] >= 4u && totals[1] > 10u);
    for (which = 0u; which < 2u; which++) {
        flash_model *cut = (which == 0u) ? &reset_flash : &region;
        unsigned long total = (which == 0u) ? totals[1] : totals[0];

        for (s = 0u; s < sizeof(STYLES) / sizeof(STYLES[0]); s++) {
            for (k = 1u; k <= total; k++) {
                unsigned again;
                bool done = false;

                CHECK(reset_owed_region());
                cut->cut_at = cut->ops + k;
                cut->style = STYLES[s];
                (void)urdos_osu_factory_reset(&medium, &rebuild, life_scratch);
                CHECK(cut->dead);
                flash_model_power_on(&reset_flash);
                flash_model_power_on(&region);
                for (again = 0u; again < 2u && !done; again++) {
                    done = urdos_osu_factory_reset(&medium, &rebuild, life_scratch);
                }
                CHECK(done);
                CHECK(!urdos_osu_reset_owed(&medium));
                CHECK(all_erased(&region.bytes[CARRY_AT], CARRY_SIZE));
                CHECK(reset_as_factory());
                CHECK(!reset_flash.violation && !region.violation);
            }
        }
    }
    printf("osupdate: a factory reset, the power cut at each of %lu operations of the store and %lu of the region in 3 styles: the "
           "factory's card every time (%u items classed)\n",
           totals[1], totals[0], (unsigned)URDOS_PLATFORM_ITEM_COUNT);
    /* A program that reports success and leaves a bit, at each program of the store: ended by the next call. */
    for (k = 1u; k <= totals[1]; k++) {
        bool done;

        CHECK(reset_owed_region());
        reset_flash.bad_program = reset_flash.programs + k;
        done = urdos_osu_factory_reset(&medium, &rebuild, life_scratch);
        reset_flash.bad_program = 0u;
        /* Refused and still owed, then done by the next call; or done, and then done right: never a wrong store taken. */
        if (!done) {
            CHECK(urdos_osu_reset_owed(&medium));
            CHECK(urdos_osu_factory_reset(&medium, &rebuild, life_scratch));
        }
        CHECK(reset_as_factory());
    }
}

/* ---- the application, through the card ---- */

static urdos_osu_place place;

static unsigned osu_send(const uint8_t *apdu, size_t len)
{
    /*
     * The application's commands are no commands of TS 102 221 Table 10.5 (as a security domain's are not, which run()
     * leaves out of its Table 10.16 check): sent to the card directly.
     */
    out_len = urdos_card_apdu(&card, apdu, len, out, sizeof(out));
    urdos_test_checks++;
    return (out_len >= 2u) ? (((unsigned)out[out_len - 2u] << 8) | out[out_len - 1u]) : 0u;
}

static unsigned send_hex(const char *hex)
{
    uint8_t apdu[URDOS_COMMAND_MAX];
    size_t n = hex_bytes(hex, apdu, sizeof(apdu));

    return osu_send(apdu, n);
}

/* SELECT by the application's name: '90 00' for '61 14' (the FCI waiting for GET RESPONSE over T=0), else its status. */
static unsigned select_application(void)
{
    static const uint8_t SELECT[] = { 0x00u, 0xA4u, 0x04u, 0x00u, URDOS_OSU_AID_LEN, 0xF0u, 0x55u, 0x52u, 0x44u, 0x4Fu,
                                      0x53u, 0x2Du, 0x4Fu, 0x53u, 0x55u };
    unsigned sw = run(SELECT, sizeof(SELECT));

    return (sw == 0x6114u) ? 0x9000u : sw;
}

/* One STORE DATA block; the answer's status word. */
static unsigned block(uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
    uint8_t apdu[5u + 255u];

    apdu[0] = 0x80u;
    apdu[1] = 0xE2u;
    apdu[2] = p1;
    apdu[3] = p2;
    apdu[4] = (uint8_t)len;
    memcpy(&apdu[5], data, len);
    return osu_send(apdu, 5u + len);
}

/* An image in blocks of `size`, in sequences of at most `per` blocks; the status word of the last block sent. */
static unsigned load(const uint8_t *image, size_t len, size_t size, unsigned per)
{
    size_t at = 0u;
    unsigned b = 0u;
    unsigned sw = 0u;
    unsigned guard = 0u;

    while (at < len && guard < 10000u) {
        size_t n = (len - at < size) ? len - at : size;
        bool last = at + n == len || b + 1u == per;

        sw = block(last ? 0x80u : 0x00u, (uint8_t)b, &image[at], n);
        if (sw != 0x9000u) {
            return sw;
        }
        at += n;
        b = last ? 0u : b + 1u;
        guard++;
    }
    return sw;
}

/* GET DATA of the status: the value of `tag` in it, its first octet; -1 when it is not there. */
static int status_octet(uint8_t tag)
{
    size_t i;

    unsigned sw = send_hex("80 CA FF 70 00");

    /* Case 2 over T=0: Le '00' is 256, answered '6C XX' with the length there is (TS 102 221 v18.4 clause 7.3.1.1.5). */
    if ((sw & 0xFF00u) == 0x6C00u) {
        uint8_t apdu[5] = { 0x80u, 0xCAu, 0xFFu, 0x70u, (uint8_t)sw };

        sw = osu_send(apdu, sizeof(apdu));
    }
    /* 'FF70', then the length in the long form '81' xx (169 octets), then the status word. */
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

/* An eUICC of the tests (EID 89049032...), and a region whose factory image A has been started once. */
/* An eUICC of the tests (EID 89049032...), and a region whose factory image A was installed from slot 0 at its first start. */
static void card_with_region(void)
{
    urdos_osu_boot_result r;

    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    region_fresh();
    slot_put(SLOT0, image_a_bytes, image_a_len);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    memset(&place, 0, sizeof(place));
    place.medium = &medium;
    CHECK(urdos_osu_attach(&card, &place));
}

/* The status's value of `tag`, whole: its length, or -1 when it is not there. */
static int status_value(uint8_t tag, uint8_t *value, size_t room)
{
    size_t i;
    unsigned sw = send_hex("80 CA FF 70 00");

    if ((sw & 0xFF00u) == 0x6C00u) {
        uint8_t apdu[5] = { 0x80u, 0xCAu, 0xFFu, 0x70u, (uint8_t)sw };

        sw = osu_send(apdu, sizeof(apdu));
    }
    if (sw != 0x9000u || out_len < 6u || out[2] != 0x81u || out[3] != out_len - 6u) {
        return -1;
    }
    for (i = 4u; i + 2u <= out_len - 2u; i += 2u + out[i + 1u]) {
        if (out[i] == tag && out[i + 1u] <= room) {
            memcpy(value, &out[i + 2u], out[i + 1u]);
            return out[i + 1u];
        }
    }
    return -1;
}
static void test_application(void)
{
    static uint8_t other[IMAGE_MAX];
    urdos_osu_boot_result r;
    uint8_t version[3];
    fields f;
    size_t len;

    /* A card without a region has no such application and no capability. */
    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    CHECK(!urdos_osu_supported(&card));
    CHECK(!urdos_osu_running_version(&card, version));
    /* An AID nobody has, with P2 '00': the card's answer to such a SELECT (as tests/test_isdr.c has it), '6A86'. */
    CHECK_EQ_U(select_application(), 0x6A86u);
    /* A region it cannot use is not given. */
    region_fresh();
    {
        urdos_osu_medium bad = medium;

        bad.payload_at = 0u;
        place.medium = &bad;
        CHECK(!urdos_osu_attach(&card, &place));
        place.medium = NULL;
        CHECK(!urdos_osu_attach(&card, &place));
        CHECK(!urdos_osu_supported(&card));
    }

    card_with_region();
    CHECK(urdos_osu_supported(&card));
    CHECK(urdos_osu_running_version(&card, version));
    CHECK_EQ_U(version[0], 1u);
    /* Not selected: the commands are not the application's. */
    CHECK(block(0x80u, 0x00u, image_b_bytes, 10u) != 0x9000u);
    /* The selection and its File Control Information. */
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(run_hex("00 C0 00 00 14"), 0x9000u);
    CHECK(data_is("6F 12 84 0A F0 55 52 44 4F 53 2D 4F 53 55 A5 04 9F 65 01 FF"));
    CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_OS_UPDATE);
    /* The status before any load: the factory image, installed at its first start, nothing pending. */
    CHECK_EQ_U(status_octet(0x80u), URDOS_OSU_STATE_IDLE);
    CHECK_EQ_U(status_octet(0x81u), URDOS_OSU_OUTCOME_INSTALLED);
    CHECK_EQ_U(status_octet(0x83u), 1u);
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_OK);
    /* The other commands and classes the application refuses. */
    CHECK_EQ_U(send_hex("80 CA FF 71 00"), 0x6A88u);
    CHECK_EQ_U(send_hex("80 CA 00 66 00"), 0x6A88u);
    CHECK_EQ_U(send_hex("80 50 00 00 08 0102030405060708"), 0x6D00u);
    /* An interindustry class is the card's own, not the application's (GET RESPONSE above went that way). */
    CHECK(send_hex("00 E2 80 00 01 00") != 0x9000u);
    CHECK_EQ_U(send_hex("84 E2 80 00 01 00"), 0x6882u);
    CHECK_EQ_U(send_hex("80 E2 90 00 01 00"), 0x6A86u);
    CHECK_EQ_U(send_hex("80 E2 C0 00 01 00"), 0x6A86u);
    CHECK_EQ_U(send_hex("80 E2 84 00 01 00"), 0x6A86u);

    /* The load: B in blocks of 200 octets, sequences of 4 blocks; armed at its last octet. */
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(load(image_b_bytes, image_b_len, 200u, 4u), 0x9000u);
    CHECK_EQ_U(status_octet(0x80u), URDOS_OSU_STATE_PENDING);
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_OK);
    /* A further block after the image was armed: the load is over. */
    CHECK_EQ_U(block(0x80u, 0x00u, image_b_bytes, 10u), 0x6985u);
    /* The start that activates it: on trial in slot 1, each start counted, the reset not owed (B keeps the profiles). */
    r = boot();
    CHECK(runs_in(&r, image_b_bytes, 1u));
    CHECK(r.trial);
    CHECK_EQ_U(status_octet(0x80u), URDOS_OSU_STATE_TRIAL);
    CHECK_EQ_U(status_octet(0x8Au), 0u);
    CHECK_EQ_U(status_octet(0x8Bu), 1u);
    CHECK_EQ_U(status_octet(0x8Cu), URDOS_OSU_RESET_NONE);
    /* During the trial nothing is loaded: refused at the header, before anything is written. */
    CHECK_EQ_U(select_application(), 0x9000u);
    {
        unsigned long ops = region.ops;

        CHECK_EQ_U(block(0x00u, 0x00u, image_b_bytes, 200u), 0x6A80u);
        CHECK_EQ_U(region.ops, ops);
    }
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_UNCONFIRMED);
    /* Confirmed by the new OS once it runs, then the status the OS Manager reads (OSUpd3). */
    CHECK(urdos_osu_confirm(&medium, 1u));
    CHECK_EQ_U(status_octet(0x80u), URDOS_OSU_STATE_IDLE);
    CHECK_EQ_U(status_octet(0x8Au), 1u);
    CHECK_EQ_U(status_octet(0x89u), 1u);
    {
        uint8_t value[32];
        uint8_t key_id[URDOS_SHA256_LEN];

        CHECK_EQ_U(status_value(0x8Du, value, sizeof(value)), 4);
        CHECK(value[0] == 0u && value[1] == 0u && value[2] == 0u && value[3] == 1u);
        CHECK_EQ_U(status_value(0x8Eu, value, sizeof(value)), 32);
        CHECK(urdos_sha256(keys[0].point, URDOS_RSP_PUBLIC_LEN, key_id));
        CHECK(memcmp(value, key_id, sizeof(key_id)) == 0);
    }
    CHECK_EQ_U(status_octet(0x81u), URDOS_OSU_OUTCOME_INSTALLED);
    CHECK_EQ_U(status_octet(0x83u), 2u);
    CHECK_EQ_U(status_octet(0x84u), 1u);
    CHECK(urdos_osu_running_version(&card, version));
    CHECK_EQ_U(version[0], 2u);

    /* An image of another EUM: whole, and refused at its last octet by its IIN. */
    f = image_b();
    f.rollback = 5u;
    f.iin[3] = 0x33u;
    len = make_image(other, &f);
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(load(other, len, 250u, 256u), 0x6A80u);
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_ISSUER);
    CHECK_EQ_U(status_octet(0x80u), URDOS_OSU_STATE_IDLE);
    /* An older one: ROLLBACK at its last octet, as the boot code would refuse it. */
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(load(image_a_bytes, image_a_len, 255u, 256u), 0x6A80u);
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_ROLLBACK);
    /* One for the other board: refused at its header, before anything is written. */
    f = image_b();
    f.target = URDOS_OSU_TARGET_PICO2;
    len = make_image(other, &f);
    CHECK_EQ_U(select_application(), 0x9000u);
    {
        unsigned long ops = region.ops;

        CHECK_EQ_U(block(0x00u, 0x00u, other, 200u), 0x6A80u);
        CHECK_EQ_U(region.ops, ops);
    }
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_TARGET);
    /* One longer than the slot: '6A84' at its header. */
    f = image_b();
    f.payload_len = CAPACITY + 1u;
    len = make_image(other, &f);
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(block(0x00u, 0x00u, other, 200u), 0x6A84u);
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_LENGTH);
    /* A block out of order: '6A86', and the load is over. */
    f = image_b();
    f.rollback = 6u;
    len = make_image(other, &f);
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(block(0x00u, 0x00u, other, 200u), 0x9000u);
    CHECK_EQ_U(block(0x00u, 0x02u, &other[200], 200u), 0x6A86u);
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_ORDER);
    CHECK_EQ_U(block(0x00u, 0x01u, &other[200], 200u), 0x6985u);
    /* A new sequence that does not begin at '00'. */
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(block(0x80u, 0x00u, other, 200u), 0x9000u);
    CHECK_EQ_U(block(0x00u, 0x01u, &other[200], 200u), 0x6A86u);
    /* Octets past the image, and the image's last octet in a block that is not a last block. */
    CHECK_EQ_U(select_application(), 0x9000u);
    {
        static uint8_t longer[IMAGE_MAX + 16u];

        memcpy(longer, other, len);
        memset(&longer[len], 0x00, 16u);
        CHECK_EQ_U(load(longer, len + 1u, 255u, 256u), 0x6A80u);
        CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_ORDER);
    }
    CHECK_EQ_U(select_application(), 0x9000u);
    {
        size_t at = 0u;
        unsigned b = 0u;
        unsigned sw = 0x9000u;

        while (at < len && sw == 0x9000u && b < 255u) {
            size_t n = (len - at < 255u) ? len - at : 255u;

            sw = block(0x00u, (uint8_t)b, &other[at], n);
            at += n;
            b++;
        }
        CHECK_EQ_U(sw, 0x6A80u);
        CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_ORDER);
    }
    /* A STORE DATA with no data. */
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(send_hex("80 E2 80 00"), 0x6700u);
    /* On another channel than the selection's: the load is the selection's channel's. */
    CHECK_EQ_U(send_hex("00 70 00 00 01"), 0x9000u);
    CHECK_EQ_U(run_on(1u, "00 A4 04 00 0A F0 55 52 44 4F 53 2D 4F 53 55"), 0x6114u);
    CHECK_EQ_U(select_application(), 0x9000u);
    {
        uint8_t apdu[5u + 200u];

        apdu[0] = 0x81u;
        apdu[1] = 0xE2u;
        apdu[2] = 0x00u;
        apdu[3] = 0x00u;
        apdu[4] = 200u;
        memcpy(&apdu[5], other, 200u);
        CHECK_EQ_U(osu_send(apdu, sizeof(apdu)), 0x6985u);
    }
    /* A good image armed, then a new load: the arming is withdrawn before the slot is written again. */
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(load(other, len, 255u, 256u), 0x9000u);
    CHECK_EQ_U(status_octet(0x80u), URDOS_OSU_STATE_PENDING);
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(block(0x00u, 0x00u, other, 200u), 0x9000u);
    CHECK_EQ_U(status_octet(0x80u), URDOS_OSU_STATE_IDLE);
    /* Half a load left: the start runs B on, and the other slot's half image is neither run nor taken. */
    r = boot();
    CHECK(runs_in(&r, image_b_bytes, 1u));
    CHECK_EQ_U(r.record.state, URDOS_OSU_STATE_IDLE);
    /* The slot refusing its writes: '65 81'. */
    CHECK_EQ_U(select_application(), 0x9000u);
    region.refuse_from = region.ops + 1u;
    CHECK_EQ_U(load(other, len, 255u, 256u), 0x6581u);
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_WRITE);
    region.refuse_from = 0u;
    /*
     * An image the loader refused for its EUM passes the boot code's check (the boot code cannot see the IIN) and stays in
     * the slot that does not run: with B's slot damaged it is not run, since it is not the image before B. Nothing runs.
     */
    f = image_b();
    f.rollback = 7u;
    f.iin[3] = 0x33u;
    len = make_image(other, &f);
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(load(other, len, 255u, 256u), 0x6A80u);
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_ISSUER);
    region.bytes[SLOT1 + PAYLOAD_AT + 3u] ^= 0x01u;
    r = boot();
    CHECK_EQ_U(r.answer, URDOS_OSU_BOOT_NONE);
    CHECK_EQ_U(r.exec, URDOS_OSU_HASH);
    region.bytes[SLOT1 + PAYLOAD_AT + 3u] ^= 0x01u;
    r = boot();
    CHECK(runs_in(&r, image_b_bytes, 1u));
    /* An update under the second key, whole and refused at its last octet; nothing armed. */
    f = image_b();
    f.rollback = 8u;
    f.key = 1u;
    f.signer = 1u;
    len = make_image(other, &f);
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(load(other, len, 255u, 256u), 0x6A80u);
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_BOUND);
    CHECK_EQ_U(status_octet(0x80u), URDOS_OSU_STATE_IDLE);
    /* A reset at the running rollback version is a replay of an image already taken. */
    f = image_b();
    f.flags = 0u;
    len = make_image(other, &f);
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(load(other, len, 255u, 256u), 0x6A80u);
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_REPLAY);
    /*
     * An update without RETAIN: what the reset keeps is put aside before it is armed, with a seed from the card's own; the
     * start owes the reset, and the confirmation waits for it.
     */
    f = image_b();
    f.flags = 0u;
    f.rollback = 3u;
    f.seed = 0xC3u;
    len = make_image(other, &f);
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK(!urdos_osu_carry_valid(&medium));
    CHECK_EQ_U(load(other, len, 255u, 256u), 0x9000u);
    CHECK(urdos_osu_carry_valid(&medium));
    CHECK_EQ_U(status_octet(0x80u), URDOS_OSU_STATE_PENDING);
    r = boot();
    CHECK(runs_in(&r, other, 0u));
    CHECK(r.trial);
    CHECK_EQ_U(status_octet(0x8Cu), URDOS_OSU_RESET_FACTORY);
    CHECK(urdos_osu_reset_owed(&medium));
    CHECK(!urdos_osu_confirm(&medium, 0u));
    /* Its carry does not fit (a carry area of one erase unit): WRITE at its last octet, and nothing armed. */
    card_with_region();
    f.rollback = 2u;
    len = make_image(other, &f);
    CHECK_EQ_U(select_application(), 0x9000u);
    medium.carry_size = ERASE;
    CHECK_EQ_U(load(other, len, 255u, 256u), 0x6581u);
    medium.carry_size = CARRY_SIZE;
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_WRITE);
    CHECK_EQ_U(status_octet(0x80u), URDOS_OSU_STATE_IDLE);

    /* A deletion order for this card and installation is armed; the start wipes everything. */
    card_with_region();
    {
        static uint8_t order_image[IMAGE_MAX];
        static const uint8_t OTHER_EID[URDOS_OSU_EID_LEN] = { 0x89u, 0x04u, 0x90u, 0x32u, 0x85u, 0x82u, 0x00u, 0x00u,
                                                              0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x02u, 0x51u };

        len = make_order(order_image, OTHER_EID, 1u, 0u);
        CHECK_EQ_U(select_application(), 0x9000u);
        CHECK_EQ_U(load(order_image, len, 255u, 256u), 0x6A80u);
        CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_REPLAY);
        len = make_order(order_image, ORDER_EID, 1u, 1u);
        CHECK_EQ_U(select_application(), 0x9000u);
        CHECK_EQ_U(load(order_image, len, 255u, 256u), 0x6A80u);
        CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_BOUND);
        len = make_order(order_image, ORDER_EID, 1u, 0u);
        CHECK_EQ_U(select_application(), 0x9000u);
        CHECK_EQ_U(load(order_image, len, 255u, 256u), 0x9000u);
        CHECK_EQ_U(status_octet(0x80u), URDOS_OSU_STATE_PENDING);
        store_fresh();
        r = boot();
        CHECK(deleted(&r, 1u));
        /* No OS: nothing is loaded at all. */
        CHECK_EQ_U(select_application(), 0x9000u);
        CHECK_EQ_U(block(0x00u, 0x00u, image_b_bytes, 200u), 0x6A80u);
        CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_NO_OS);
        CHECK_EQ_U(status_octet(0x89u), 0u);
        CHECK_EQ_U(status_octet(0x81u), URDOS_OSU_OUTCOME_DELETED);
        medium.store = NULL;
    }
    card_with_region();
    f = image_b();
    len = make_image(other, &f);
    /* With the region taken away the selection is gone too. */
    CHECK(urdos_osu_attach(&card, NULL));
    CHECK(!urdos_osu_supported(&card));
    CHECK_EQ_U(select_application(), 0x6A86u);
}

/* rspCapability [8] and euiccFirmwareVer [3] in EUICCInfo2 (SGP.22 v2.7 clause 5.7.8; core/src/isdr.c). */
static bool info2_has(const uint8_t *tlv, size_t len, uint8_t tag, const char *value_hex)
{
    uint8_t value[8];
    size_t n = hex_bytes(value_hex, value, sizeof(value));
    size_t i;

    for (i = 0u; i + 2u + n <= len; i++) {
        if (tlv[i] == tag && tlv[i + 1u] == n && memcmp(&tlv[i + 2u], value, n) == 0) {
            return true;
        }
    }
    return false;
}

static void test_declaration(void)
{
    static uint8_t scratch_info[2048];
    static uint8_t buffer[1024];
    urdos_der_out writer;
    urdos_osu_boot_result r;
    bool free_slot;

    /* Without a region: additionalProfile alone, the project's version, as before. */
    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    urdos_der_out_begin(&writer, buffer, sizeof(buffer));
    CHECK(urdos_isdr_euicc_info2(&card, scratch_info, sizeof(scratch_info), 0u, false, &writer));
    /* additionalProfile (0) is there while the registry has a free slot (isdr.c slot_free): either answer, then the same with bit 19. */
    /*
     * With euiccinfo2_more_claims the further claims too (testProfileSupport, deviceInfoExtensibilitySupport,
     * serviceSpecificDataSupport: bits 3 to 5, core/src/isdr.c urdos_isdr_rsp_capability); without, as the recorded card.
     */
    free_slot = info2_has(&buffer[writer.at], sizeof(buffer) - writer.at, 0x88u, URDOS_EUICCINFO2_MORE_CLAIMS ? "029C" : "0780");
    CHECK(free_slot || info2_has(&buffer[writer.at], sizeof(buffer) - writer.at, 0x88u, URDOS_EUICCINFO2_MORE_CLAIMS ? "021C" : "00"));
    CHECK(info2_has(&buffer[writer.at], sizeof(buffer) - writer.at, 0x83u, "010000"));
    /* With one: osUpdateSupport (19) beside additionalProfile (0), and the running image's version. */
    card_with_region();
    urdos_der_out_begin(&writer, buffer, sizeof(buffer));
    CHECK(urdos_isdr_euicc_info2(&card, scratch_info, sizeof(scratch_info), 0u, false, &writer));
    CHECK(info2_has(&buffer[writer.at], sizeof(buffer) - writer.at, 0x88u,
                    URDOS_EUICCINFO2_MORE_CLAIMS ? (free_slot ? "049C0010" : "041C0010") : (free_slot ? "04800010" : "04000010")));
    CHECK(info2_has(&buffer[writer.at], sizeof(buffer) - writer.at, 0x83u, "010000"));
    /* After an update the version follows the record: at the confirmation. */
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(load(image_b_bytes, image_b_len, 255u, 256u), 0x9000u);
    r = boot();
    CHECK(runs(&r, image_b_bytes));
    CHECK(urdos_osu_confirm(&medium, r.slot));
    urdos_der_out_begin(&writer, buffer, sizeof(buffer));
    CHECK(urdos_isdr_euicc_info2(&card, scratch_info, sizeof(scratch_info), 0u, false, &writer));
    CHECK(info2_has(&buffer[writer.at], sizeof(buffer) - writer.at, 0x83u, "020100"));
}

/*
 * The load cut by a power cut at each flash operation: after the start, A or the new image runs, and never nothing. The
 * image is one without RETAIN, so the carry's writes are cut too.
 */
static void test_load_cuts(void)
{
    static uint8_t other[IMAGE_MAX];
    unsigned long total;
    unsigned long k;
    fields f = image_b();
    size_t len;

    f.payload_len = 1400u;
    f.flags = 0u;
    len = make_image(other, &f);
    card_with_region();
    total = region.ops;
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(load(other, len, 255u, 256u), 0x9000u);
    (void)boot();
    total = region.ops - total;
    for (k = 1u; k <= total; k++) {
        urdos_osu_boot_result r;

        card_with_region();
        CHECK_EQ_U(select_application(), 0x9000u);
        region.cut_at = region.ops + k;
        region.style = CUT_PART;
        (void)load(other, len, 255u, 256u);
        if (!region.dead) {
            (void)boot();
        }
        flash_model_power_on(&region);
        r = boot();
        if (r.answer != URDOS_OSU_BOOT_RUN) {
            r = boot();
        }
        CHECK(runs_in(&r, image_a_bytes, 0u) || runs_in(&r, other, 1u));
        /* A carry left by a cut is either whole or not taken: an armed reset never starts without it. */
        CHECK(!r.trial || urdos_osu_carry_valid(&medium));
        CHECK(!region.violation);
    }
}


/* ---- two tiers of OS keys, the rotation, the terminate ---- */

/* The orders transcribed a second time from docs/os-orders.md: flag, payload length, the tier that signs. */
static const struct {
    uint8_t flag;
    uint32_t length;
    uint8_t tier;
} ORDERS_TRANSCRIPT[] = {
    { 0x04u, 52u, URDOS_OSU_TIER_OPERATIONAL },
    { 0x08u, 52u, URDOS_OSU_TIER_OPERATIONAL },
    { 0x10u, 121u, URDOS_OSU_TIER_ROOT },
};

static void test_order_rows(void)
{
    static const struct {
        uint8_t flag;
        uint32_t length;
        uint8_t tier;
    } ROWS[] = {
#define X(name, flag, length, tier, words) { (flag), (length), (tier) },
        URDOS_OSU_ORDER_ROWS(X)
#undef X
    };
    unsigned i;
    unsigned flags;

    CHECK_EQ_U(sizeof(ROWS) / sizeof(ROWS[0]), sizeof(ORDERS_TRANSCRIPT) / sizeof(ORDERS_TRANSCRIPT[0]));
    for (i = 0u; i < sizeof(ROWS) / sizeof(ROWS[0]); i++) {
        CHECK_EQ_U(ROWS[i].flag, ORDERS_TRANSCRIPT[i].flag);
        CHECK_EQ_U(ROWS[i].length, ORDERS_TRANSCRIPT[i].length);
        CHECK_EQ_U(ROWS[i].tier, ORDERS_TRANSCRIPT[i].tier);
        CHECK_EQ_U(urdos_osu_order_length(ROWS[i].flag), ROWS[i].length);
    }
    /* Every other value of the flags names no order: an image, RETAIN, or nothing the format defines. */
    for (flags = 0u; flags < 256u; flags++) {
        bool order = false;

        for (i = 0u; i < sizeof(ROWS) / sizeof(ROWS[0]); i++) {
            order = order || flags == ROWS[i].flag;
        }
        if (!order) {
            CHECK_EQ_U(urdos_osu_order_length((uint8_t)flags), 0u);
        }
    }
}

static flash_model lc_model;

/* A life-cycle unit as the image tool gives it: one erase unit, erased (urdos/lifecycle.h). */
static void lc_fresh(void)
{
    flash_model_init(&lc_model, ERASE, PROGRAM, ERASE);
    CHECK(lc_model.api.erase(lc_model.api.ctx, 0u));
    medium.lifecycle = &lc_model.api;
}

/* The boot code with a root key at index 1 and the factory's image A, signed by key 0, installed: both tiers bound. */
static void factory_two(void)
{
    urdos_osu_boot_result r;
    uint8_t id[URDOS_SHA256_LEN];

    region_fresh();
    medium.trust.roots = 0x02u;
    slot_put(SLOT0, image_a_bytes, image_a_len);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.key, 0u);
    CHECK(urdos_sha256(keys[1].point, URDOS_RSP_PUBLIC_LEN, id));
    CHECK(memcmp(r.record.root, id, sizeof(id)) == 0);
    CHECK(urdos_sha256(keys[0].point, URDOS_RSP_PUBLIC_LEN, id));
    CHECK(memcmp(r.record.bound, id, sizeof(id)) == 0);
}

/* The card the orders below name (another card's for the loader's refusal). */
static const uint8_t *order_eid = ORDER_EID;
static const uint8_t ANOTHER_EID[URDOS_OSU_EID_LEN] = { 0x89u, 0x04u, 0x90u, 0x32u, 0x85u, 0x82u, 0x00u, 0x00u,
                                                        0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x03u, 0x77u };

/* A rotation for the running image and `installs`, number `rotation`, to `point`, signed by `signer` at index `key`. */
static size_t make_rotation(uint8_t *image, uint32_t installs, uint32_t rotation, const uint8_t point[URDOS_RSP_PUBLIC_LEN],
                            uint8_t key, uint8_t signer)
{
    static uint8_t order[URDOS_OSU_ROTATE_LEN];
    urdos_osu_record record = record_now();
    fields f = defaults();

    memcpy(order, order_eid, URDOS_OSU_EID_LEN);
    memcpy(&order[URDOS_OSU_EID_LEN], record.hash, URDOS_SHA256_LEN);
    put32(&order[48], installs);
    put32(&order[52], rotation);
    memcpy(&order[56], point, URDOS_RSP_PUBLIC_LEN);
    f.flags = URDOS_OSU_FLAG_ROTATE;
    f.payload_len = URDOS_OSU_ROTATE_LEN;
    f.data = order;
    f.rollback = record.floor;
    f.key = key;
    f.signer = signer;
    return make_image(image, &f);
}

/* What the loader does with an order in the slot that does not run: the check of now, the rule, then the rotation taken. */
static urdos_osu_verdict take_rotation(const uint8_t *image, size_t len)
{
    urdos_osu_keys now;
    urdos_osu_info info;
    urdos_osu_source source;
    urdos_osu_verdict v;
    uint8_t stage = (uint8_t)(record_now().active ^ 1u);

    slot_put(stage == 0u ? SLOT0 : SLOT1, image, len);
    CHECK(urdos_osu_keys_now(&medium, &now));
    source = urdos_osu_slot(&medium, stage);
    v = urdos_osu_check(&source, &now.trust, now.record.floor, &info);
    if (v == URDOS_OSU_OK) {
        v = urdos_osu_admit(&now.record, &info, &image[URDOS_OSU_HEADER_LEN]);
    }
    if (v == URDOS_OSU_OK && !urdos_osu_rotate(&medium, stage)) {
        v = URDOS_OSU_WRITE;
    }
    return v;
}

/* An update signed by `signer` at index `key`, armed with RETAIN in the slot that does not run. */
static void arm_update(uint8_t *image, uint8_t key, uint8_t signer, uint32_t rollback)
{
    fields f = image_b();
    size_t len;

    f.key = key;
    f.signer = signer;
    f.rollback = rollback;
    len = make_image(image, &f);
    slot_put(record_now().active == 0u ? SLOT1 : SLOT0, image, len);
    arm(URDOS_OSU_FLAG_RETAIN);
}

static void test_tiers(void)
{
    static uint8_t image[IMAGE_MAX];
    static const uint8_t NO_ROOT[URDOS_SHA256_LEN] = { 0 };
    urdos_osu_boot_result r;
    urdos_osu_keys now;
    urdos_osu_record record;
    urdos_osu_info info;
    uint8_t id[URDOS_SHA256_LEN];
    uint8_t order[URDOS_OSU_ROTATE_LEN];
    fields f;
    size_t len;
    unsigned seen = 0u;

    /* The header's tier rule (ROOT): an image under the root, a rotation under an operational key. */
    region_fresh();
    medium.trust.roots = 0x02u;
    f = image_a();
    f.key = 1u;
    f.signer = 1u;
    len = make_image(image, &f);
    CHECK_EQ_U(urdos_osu_header(image, &medium.trust, CAPACITY, &info), URDOS_OSU_ROOT);
    /* A root-signed image is never a first install: nothing runs, the region stays unbound. */
    slot_put(SLOT0, image, len);
    r = boot();
    CHECK_EQ_U(r.answer, URDOS_OSU_BOOT_NONE);
    CHECK_EQ_U(r.exec, URDOS_OSU_ROOT);
    CHECK_EQ_U(record_now().present, 0u);
    factory_two();
    len = make_rotation(image, 1u, 1u, rotated_point, 0u, 0u);
    CHECK_EQ_U(urdos_osu_header(image, &medium.trust, CAPACITY, &info), URDOS_OSU_ROOT);
    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_ROOT);
    /* More than one root, or a root the boot code does not hold: no medium. */
    medium.trust.roots = 0x03u;
    CHECK(!urdos_osu_medium_valid(&medium));
    medium.trust.roots = 0x08u;
    CHECK(!urdos_osu_medium_valid(&medium));
    medium.trust.roots = 0x02u;
    CHECK(urdos_osu_medium_valid(&medium));

    /* The rotation: taken at once, no start, no reset; A runs on by the identity the root signed. */
    factory_two();
    len = make_rotation(image, 1u, 1u, rotated_point, 1u, 1u);
    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_OK);
    record = record_now();
    CHECK_EQ_U(record.key, URDOS_OSU_KEY_ROTATED);
    CHECK_EQ_U(record.rotations, 1u);
    CHECK_EQ_U(record.state, URDOS_OSU_STATE_IDLE);
    CHECK_EQ_U(record.reset, URDOS_OSU_RESET_NONE);
    CHECK(urdos_sha256(rotated_point, URDOS_RSP_PUBLIC_LEN, id));
    CHECK(memcmp(record.bound, id, sizeof(id)) == 0);
    CHECK(urdos_osu_keys_now(&medium, &now));
    CHECK_EQ_U(now.keys[URDOS_OSU_KEY_ROTATED].curve, URDOS_RSP_CURVE_P256);
    CHECK(now.has_named);
    /* A is signed by key 0, a constant still: it runs by the rotation's naming, not by that key (BOUND without it). */
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK(!r.trial && !r.info.named);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK(!r.trial);
    CHECK_EQ_U(r.record.reset, URDOS_OSU_RESET_NONE);
    /* The same order again: REPLAY. */
    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_REPLAY);
    /* An update under the retired key: BOUND; under the new one, named by URDOS_OSU_KEY_ROTATED: taken, B confirmed. */
    arm_update(image, 0u, 0u, 2u);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_BOUND);
    arm_update(image, URDOS_OSU_KEY_ROTATED, 2u, 2u);
    r = boot();
    CHECK(r.trial && r.answer == URDOS_OSU_BOOT_RUN && r.slot == 1u);
    CHECK(urdos_osu_confirm(&medium, 1u));
    r = boot();
    CHECK(r.answer == URDOS_OSU_BOOT_RUN && r.slot == 1u && !r.trial && !r.info.named);
    /* A second rotation, back to key 0's point, number 2: the first's order cannot come again. */
    len = make_rotation(image, 1u, 2u, keys[0].point, 1u, 1u);
    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_OK);
    CHECK_EQ_U(record_now().rotations, 2u);
    len = make_rotation(image, 1u, 1u, rotated_point, 1u, 1u);
    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_REPLAY);
    /* B, signed by the key the second rotation retired, runs by the identity that rotation named. */
    r = boot();
    CHECK(r.answer == URDOS_OSU_BOOT_RUN && r.slot == 1u && r.info.named);

    /* The rule, row by row, through urdos_osu_admit. */
    factory_two();
    record = record_now();
    len = make_rotation(image, 1u, 1u, rotated_point, 1u, 1u);
    memcpy(order, &image[URDOS_OSU_HEADER_LEN], sizeof(order));
    CHECK(urdos_osu_keys_now(&medium, &now));
    {
        urdos_osu_source src;

        slot_put(SLOT1, image, len);
        src = urdos_osu_slot(&medium, 1u);
        CHECK_EQ_U(urdos_osu_check(&src, &now.trust, record.floor, &info), URDOS_OSU_OK);
    }
#define TIER_SEEN(verdict) (seen |= 1u << (unsigned)(verdict))
    TIER_SEEN(urdos_osu_admit(&record, &info, order));
    CHECK_EQ_U(urdos_osu_admit(&record, &info, order), URDOS_OSU_OK);
    CHECK_EQ_U(urdos_osu_admit(&record, &info, NULL), URDOS_OSU_REPLAY);
    /* No root bound (a boot code of one tier, or a record that binds none): ROOT. */
    memset(record.root, 0, sizeof(record.root));
    TIER_SEEN(urdos_osu_admit(&record, &info, order));
    CHECK_EQ_U(urdos_osu_admit(&record, &info, order), URDOS_OSU_ROOT);
    record = record_now();
    /* Another root than the bound one. */
    record.root[17] ^= 0x01u;
    CHECK_EQ_U(urdos_osu_admit(&record, &info, order), URDOS_OSU_ROOT);
    record = record_now();
    /* The root made the operational key: ROOT. */
    memcpy(&order[56], keys[1].point, URDOS_RSP_PUBLIC_LEN);
    CHECK_EQ_U(urdos_osu_admit(&record, &info, order), URDOS_OSU_ROOT);
    memcpy(&order[56], rotated_point, URDOS_RSP_PUBLIC_LEN);
    /* Another running image, another installation, a number not above the record's: REPLAY. */
    order[URDOS_OSU_EID_LEN + 5u] ^= 0x01u;
    TIER_SEEN(urdos_osu_admit(&record, &info, order));
    CHECK_EQ_U(urdos_osu_admit(&record, &info, order), URDOS_OSU_REPLAY);
    order[URDOS_OSU_EID_LEN + 5u] ^= 0x01u;
    put32(&order[48], 2u);
    CHECK_EQ_U(urdos_osu_admit(&record, &info, order), URDOS_OSU_REPLAY);
    put32(&order[48], 1u);
    record.rotations = 1u;
    CHECK_EQ_U(urdos_osu_admit(&record, &info, order), URDOS_OSU_REPLAY);
    record.rotations = 0u;
    CHECK_EQ_U(urdos_osu_admit(&record, &info, order), URDOS_OSU_OK);
    /* A trial going on: UNCONFIRMED, as for any order. */
    record.state = URDOS_OSU_STATE_TRIAL;
    CHECK_EQ_U(urdos_osu_admit(&record, &info, order), URDOS_OSU_UNCONFIRMED);
    record.state = URDOS_OSU_STATE_IDLE;
    /* An update signed by the bound root's point at an index the boot code holds as no root: ROOT, by the record. */
    info.flags = URDOS_OSU_FLAG_RETAIN;
    CHECK_EQ_U(urdos_osu_admit(&record, &info, NULL), URDOS_OSU_ROOT);
    /* An image that passed by a rotation's naming is signed by nothing that admits. */
    memcpy(info.key_id, record.bound, URDOS_SHA256_LEN);
    info.named = true;
    TIER_SEEN(urdos_osu_admit(&record, &info, NULL));
    CHECK_EQ_U(urdos_osu_admit(&record, &info, NULL), URDOS_OSU_BOUND);
    info.named = false;
    info.rollback = record.rollback;
    CHECK_EQ_U(urdos_osu_admit(&record, &info, NULL), URDOS_OSU_OK);
    CHECK_EQ_U(seen, (1u << URDOS_OSU_OK) | (1u << URDOS_OSU_ROOT) | (1u << URDOS_OSU_REPLAY) | (1u << URDOS_OSU_BOUND));
#undef TIER_SEEN
    /* The same through the boot code: the root's point at a second, operational index signs an update: ROOT, A runs on. */
    factory_two();
    keys[2] = keys[1];
    arm_update(image, 2u, 1u, 2u);
    r = boot();
    keys[2].curve = URDOS_RSP_CURVE_NONE;
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_ROOT);

    /* A boot code of one tier (no root): the first install binds no root, and no rotation is ever taken. */
    factory();
    CHECK(memcmp(record_now().root, NO_ROOT, URDOS_SHA256_LEN) == 0);
    len = make_rotation(image, 1u, 1u, rotated_point, 1u, 1u);
    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_ROOT);

    /* A rotation the record keeps that does not hold (a bit of it changed): no operational key, nothing runs. */
    factory_two();
    len = make_rotation(image, 1u, 1u, rotated_point, 1u, 1u);
    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_OK);
    {
        /* The factory's install wrote copy 0, the rotation copy 1: the one in force, its rotation in its second unit. */
        uint8_t saved = region.bytes[REC1 + PROGRAM + 200u];

        region.bytes[REC1 + PROGRAM + 200u] ^= 0x01u;
        CHECK(urdos_osu_keys_now(&medium, &now));
        CHECK_EQ_U(now.keys[URDOS_OSU_KEY_ROTATED].curve, URDOS_RSP_CURVE_NONE);
        CHECK(!now.has_named);
        r = boot();
        CHECK_EQ_U(r.answer, URDOS_OSU_BOOT_NONE);
        region.bytes[REC1 + PROGRAM + 200u] = saved;
        r = boot();
        CHECK(runs_in(&r, image_a_bytes, 0u));
    }
    /* A record that names the rotated key with no rotation to keep beside it is not written. */
    factory_two();
    record = record_now();
    record.key = URDOS_OSU_KEY_ROTATED;
    CHECK(!urdos_osu_record_write(&medium, &record));
    CHECK_EQ_U(record_now().key, 0u);

    /* Delete, then a first install: the root bound again is the boot code's, never the deleted installation's operational key. */
    factory_two();
    len = make_rotation(image, 1u, 1u, rotated_point, 1u, 1u);
    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_OK);
    {
        static uint8_t del[IMAGE_MAX];
        static uint8_t ord[URDOS_OSU_ORDER_LEN];
        fields d = defaults();
        size_t n;

        store_fresh();
        memcpy(ord, ORDER_EID, URDOS_OSU_EID_LEN);
        memcpy(&ord[URDOS_OSU_EID_LEN], record_now().hash, URDOS_SHA256_LEN);
        put32(&ord[48], 1u);
        d.flags = URDOS_OSU_FLAG_DELETE;
        d.payload_len = URDOS_OSU_ORDER_LEN;
        d.data = ord;
        d.rollback = record_now().floor;
        d.key = URDOS_OSU_KEY_ROTATED;
        d.signer = 2u;
        n = make_image(del, &d);
        slot_put(SLOT1, del, n);
        arm(URDOS_OSU_FLAG_DELETE);
        r = boot();
        CHECK(deleted(&r, 1u));
        CHECK_EQ_U(r.record.rotations, 1u);
        CHECK_EQ_U(r.record.key, 0u);
        CHECK(memcmp(r.record.root, NO_ROOT, URDOS_SHA256_LEN) == 0);
        medium.store = NULL;
    }
    slot_put(SLOT0, image_a_bytes, image_a_len);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.installs, 2u);
    CHECK(urdos_sha256(keys[1].point, URDOS_RSP_PUBLIC_LEN, id));
    CHECK(memcmp(r.record.root, id, sizeof(id)) == 0);
    /* The rotation of the first installation cannot come again: its installation and number are behind. */
    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_REPLAY);
    /* The rotated key of the first installation signs nothing for the second: index 4 names key 0, the constant bound now. */
    arm_update(image, URDOS_OSU_KEY_ROTATED, 2u, 2u);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_SIGNATURE);
    /* Index 4 names a constant only when it is the bound key: a record naming key 1 while key 0 is bound gives no key. */
    factory();
    record = record_now();
    record.key = 1u;
    CHECK(urdos_osu_record_write(&medium, &record));
    arm_update(image, URDOS_OSU_KEY_ROTATED, 1u, 2u);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_KEY);

    /* After a rotation: an image written by hand into the running slot under the retired key at index 4 does not run. */
    factory_two();
    len = make_rotation(image, 1u, 1u, rotated_point, 1u, 1u);
    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_OK);
    f = image_b();
    f.key = URDOS_OSU_KEY_ROTATED;
    f.signer = 0u;
    len = make_image(image, &f);
    slot_put(SLOT0, image, len);
    r = boot();
    CHECK_EQ_U(r.answer, URDOS_OSU_BOOT_NONE);
    CHECK_EQ_U(r.exec, URDOS_OSU_SIGNATURE);
    /* The same under the retired key at its own index 0, a constant that still verifies: BOUND, nothing runs. */
    f.key = 0u;
    len = make_image(image, &f);
    slot_put(SLOT0, image, len);
    r = boot();
    CHECK_EQ_U(r.answer, URDOS_OSU_BOOT_NONE);
    CHECK_EQ_U(r.exec, URDOS_OSU_BOUND);
    slot_put(SLOT0, image_a_bytes, image_a_len);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    /* A record that does not say what its rotation says (another number, another key): no key, nothing runs. */
    record = record_now();
    record.rotations = 5u;
    CHECK(urdos_osu_record_write(&medium, &record));
    r = boot();
    CHECK_EQ_U(r.answer, URDOS_OSU_BOOT_NONE);
    record.rotations = 1u;
    record.bound[3] ^= 0x01u;
    CHECK(urdos_osu_record_write(&medium, &record));
    r = boot();
    CHECK_EQ_U(r.answer, URDOS_OSU_BOOT_NONE);
    record.bound[3] ^= 0x01u;
    CHECK(urdos_osu_record_write(&medium, &record));
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    /* A rotation armed as if it were an update: never started, FLAGS, the key as it was. */
    factory_two();
    len = make_rotation(image, 1u, 1u, rotated_point, 1u, 1u);
    slot_put(SLOT1, image, len);
    arm(0u);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_FLAGS);
    CHECK_EQ_U(r.record.key, 0u);
    /* urdos_osu_rotate takes a rotation and nothing else. */
    slot_put(SLOT1, image_b_bytes, image_b_len);
    CHECK(!urdos_osu_rotate(&medium, 1u));
    CHECK_EQ_U(record_now().key, 0u);
    /* A rotation kept by the record but signed by another root than the one bound (a boot code whose root changed): no key. */
    factory_two();
    keys[2].curve = (uint8_t)URDOS_RSP_CURVE_P256;
    memcpy(keys[2].point, rotated_point, sizeof(rotated_point));
    medium.trust.roots = 0x04u;
    len = make_rotation(image, 1u, 1u, keys[1].point, 2u, 2u);
    slot_put(SLOT1, image, len);
    CHECK(urdos_osu_rotate(&medium, 1u));
    r = boot();
    keys[2].curve = (uint8_t)URDOS_RSP_CURVE_NONE;
    medium.trust.roots = 0x02u;
    CHECK_EQ_U(r.answer, URDOS_OSU_BOOT_NONE);

    /* The medium: a program unit under 256, an erase unit under two of them, a life-cycle unit that cannot be used. */
    region_fresh();
    {
        urdos_osu_medium m = medium;
        urdos_flash small = region.api;
        urdos_flash lc;

        small.program_unit = 128u;
        m.flash = &small;
        CHECK(!urdos_osu_medium_valid(&m));
        small.program_unit = PROGRAM;
        small.erase_unit = PROGRAM;
        CHECK(!urdos_osu_medium_valid(&m));
        small.erase_unit = ERASE;
        CHECK(urdos_osu_medium_valid(&m));
        lc_fresh();
        lc = lc_model.api;
        lc.program = NULL;
        m.lifecycle = &lc;
        CHECK(!urdos_osu_medium_valid(&m));
        m.lifecycle = &lc_model.api;
        CHECK(urdos_osu_medium_valid(&m));
        medium.lifecycle = NULL;
    }
}

/* A rotation cut at each flash operation, with either copy of the record in force: the old key or the new, never neither. */
static void rotation_ready(const uint8_t *image, size_t len, unsigned parity)
{
    factory_two();
    if (parity == 1u) {
        urdos_osu_record again = record_now();

        CHECK(urdos_osu_record_write(&medium, &again));
    }
    slot_put(SLOT1, image, len);
}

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

    CHECK(urdos_sha256(keys[0].point, URDOS_RSP_PUBLIC_LEN, old_id));
    CHECK(urdos_sha256(rotated_point, URDOS_RSP_PUBLIC_LEN, new_id));
    factory_two();
    len = make_rotation(image, 1u, 1u, rotated_point, 1u, 1u);
    for (parity = 0u; parity < 2u; parity++) {
        /* The operations of one rotation (its order already in the stage slot, as the loader leaves it). */
        rotation_ready(image, len, parity);
        total = region.ops;
        CHECK(urdos_osu_rotate(&medium, 1u));
        total = region.ops - total;
        /* The erase of the copy not in force, the rotation's unit, the record's unit. */
        CHECK_EQ_U(total, 3u);
        for (s = 0u; s < sizeof(STYLES) / sizeof(STYLES[0]); s++) {
            for (k = 1u; k <= total; k++) {
                urdos_osu_boot_result r;
                urdos_osu_record record;

                rotation_ready(image, len, parity);
                region.cut_at = region.ops + k;
                region.style = STYLES[s];
                (void)urdos_osu_rotate(&medium, 1u);
                CHECK(region.dead);
                flash_model_power_on(&region);
                cuts++;
                r = boot();
                CHECK(runs_in(&r, image_a_bytes, 0u));
                record = record_now();
                if (record.key == URDOS_OSU_KEY_ROTATED) {
                    CHECK(memcmp(record.bound, new_id, sizeof(new_id)) == 0 && record.rotations == 1u);
                    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_REPLAY);
                } else {
                    CHECK(record.key == 0u && memcmp(record.bound, old_id, sizeof(old_id)) == 0 && record.rotations == 0u);
                    CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_OK);
                }
                r = boot();
                CHECK(runs_in(&r, image_a_bytes, 0u));
                CHECK_EQ_U(record_now().key, URDOS_OSU_KEY_ROTATED);
                CHECK(!region.violation);
            }
        }
        /* A program that reports success and leaves a bit, at each program: the old key stands, the order is taken again. */
        for (k = 1u; k <= 2u; k++) {
            urdos_osu_boot_result r;

            rotation_ready(image, len, parity);
            region.bad_program = region.programs + k;
            CHECK(!urdos_osu_rotate(&medium, 1u));
            region.bad_program = 0u;
            CHECK_EQ_U(record_now().key, 0u);
            r = boot();
            CHECK(runs_in(&r, image_a_bytes, 0u));
            CHECK_EQ_U(take_rotation(image, len), URDOS_OSU_OK);
        }
    }
    CHECK(cuts >= 6u);
    printf("osupdate: a rotation, the power cut at each of %lu flash operations in 3 styles with either copy in force, and a bad "
           "program at each: the old key or the new every time\n",
           total);
}

/* A terminate order for the running image and installation, signed by `signer` at index `key`. */
static size_t make_terminate(uint8_t *image, uint32_t installs, uint8_t key, uint8_t signer)
{
    static uint8_t order[URDOS_OSU_ORDER_LEN];
    urdos_osu_record record = record_now();
    fields f = defaults();

    memcpy(order, order_eid, URDOS_OSU_EID_LEN);
    memcpy(&order[URDOS_OSU_EID_LEN], record.hash, URDOS_SHA256_LEN);
    put32(&order[48], installs);
    f.flags = URDOS_OSU_FLAG_TERMINATE;
    f.payload_len = URDOS_OSU_ORDER_LEN;
    f.data = order;
    f.rollback = record.floor;
    f.key = key;
    f.signer = signer;
    return make_image(image, &f);
}

/* A cut in the unit's own record of the wipe leaves it half programmed for good (urdos_lc_wipe): the store is wiped all the same. */
static bool lc_record_half;

/* TERMINATED for good: nothing runs, the unit marked and its wipe recorded, both slots, the carry and the store erased. */
static bool terminated_now(const urdos_osu_boot_result *r)
{
    unsigned i;

    if (r->answer != URDOS_OSU_BOOT_NONE || !r->terminated || r->exec != URDOS_OSU_TERMINATED || !urdos_lc_terminated(&lc_model.api) ||
        (!lc_record_half && !urdos_lc_wiped(&lc_model.api)) || !all_erased(&region.bytes[SLOT0], SLOT) || !all_erased(&region.bytes[SLOT1], SLOT) ||
        !all_erased(&region.bytes[CARRY_AT], CARRY_SIZE) || !all_erased(store_model.bytes, WIPE_STORE)) {
        return false;
    }
    /* Both copies say so, with nothing of the OS named (the inspection the card still allows: its record, read from the flash). */
    for (i = 0u; i < 2u; i++) {
        const uint8_t *raw = &region.bytes[i == 0u ? REC0 : REC1];

        if (raw[9] != URDOS_OSU_OUTCOME_TERMINATED || raw[11] != 0u) {
            return false;
        }
    }
    return r->record.outcome == URDOS_OSU_OUTCOME_TERMINATED && r->record.present == 0u;
}

static void terminate_armed(uint8_t *order_image)
{
    size_t len;

    updated();
    store_fresh();
    lc_fresh();
    region.bytes[CARRY_AT + 900u] = 0x00u;
    len = make_terminate(order_image, 1u, 0u, 0u);
    slot_put(SLOT0, order_image, len);
    arm(URDOS_OSU_FLAG_TERMINATE);
}

static void test_os_terminate(void)
{
    static const cut_style STYLES[] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    static uint8_t order_image[IMAGE_MAX];
    urdos_osu_boot_result r;
    unsigned long totals[3];
    unsigned which;
    unsigned s;
    unsigned long k;
    size_t len;

    terminate_armed(order_image);
    totals[0] = region.ops;
    totals[1] = store_model.ops;
    totals[2] = lc_model.ops;
    r = boot();
    totals[0] = region.ops - totals[0];
    totals[1] = store_model.ops - totals[1];
    totals[2] = lc_model.ops - totals[2];
    CHECK(terminated_now(&r));
    /* Nothing brings it back: a first image written by hand, an update armed, a rotation, a confirmation. */
    slot_put(SLOT0, image_a_bytes, image_a_len);
    r = boot();
    CHECK(r.answer == URDOS_OSU_BOOT_NONE && r.terminated);
    CHECK_EQ_U(record_now().present, 0u);
    CHECK(terminated_now(&r));
    slot_put(SLOT1, image_b_bytes, image_b_len);
    arm(URDOS_OSU_FLAG_RETAIN);
    r = boot();
    CHECK(terminated_now(&r));
    /* A rotation order in slot 1 is not taken either: no OS is installed. */
    len = make_rotation(order_image, 1u, 1u, rotated_point, 1u, 1u);
    slot_put(SLOT1, order_image, len);
    CHECK(!urdos_osu_rotate(&medium, 1u));
    CHECK(urdos_osu_confirm(&medium, 1u));
    r = boot();
    CHECK(terminated_now(&r));
    /* Both record copies erased by hand, an image in slot 0: the unit stands, nothing runs. */
    CHECK(region.api.erase(region.api.ctx, REC0));
    CHECK(region.api.erase(region.api.ctx, REC1));
    slot_put(SLOT0, image_a_bytes, image_a_len);
    r = boot();
    CHECK(terminated_now(&r));
    /* The unit erased by hand: the record says TERMINATED, the unit is marked again, nothing runs. */
    CHECK(lc_model.api.erase(lc_model.api.ctx, 0u));
    slot_put(SLOT0, image_a_bytes, image_a_len);
    r = boot();
    CHECK(terminated_now(&r));
    /* What is left: both copies and the unit erased, the chip rewritten whole, is a new card. */

    /* Refusals: another key, another installation, a region without a life-cycle unit; the OS runs on, the unit untouched. */
    terminate_armed(order_image);
    len = make_terminate(order_image, 1u, 1u, 1u);
    slot_put(SLOT0, order_image, len);
    arm(URDOS_OSU_FLAG_TERMINATE);
    r = boot();
    CHECK(runs_in(&r, image_b_bytes, 1u));
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_BOUND);
    len = make_terminate(order_image, 2u, 0u, 0u);
    slot_put(SLOT0, order_image, len);
    arm(URDOS_OSU_FLAG_TERMINATE);
    r = boot();
    CHECK(runs_in(&r, image_b_bytes, 1u));
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_REPLAY);
    len = make_terminate(order_image, 1u, 0u, 0u);
    slot_put(SLOT0, order_image, len);
    arm(URDOS_OSU_FLAG_TERMINATE);
    medium.lifecycle = NULL;
    r = boot();
    CHECK(runs_in(&r, image_b_bytes, 1u));
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_LIFECYCLE);
    medium.lifecycle = &lc_model.api;
    CHECK(!urdos_lc_terminated(&lc_model.api));
    CHECK(!all_erased(store_model.bytes, WIPE_STORE));
    /* An order never starts: the terminate order alone, with no OS, is no first install. */
    region_fresh();
    lc_fresh();
    slot_put(SLOT0, order_image, len);
    r = boot();
    CHECK_EQ_U(r.answer, URDOS_OSU_BOOT_NONE);
    CHECK_EQ_U(r.exec, URDOS_OSU_FLAGS);
    CHECK(!urdos_lc_terminated(&lc_model.api));
    /* The marker refused: the record still says pending, the OS runs, the next start terminates. */
    terminate_armed(order_image);
    lc_model.refuse_from = lc_model.ops + 1u;
    r = boot();
    lc_model.refuse_from = 0u;
    CHECK(runs_in(&r, image_b_bytes, 1u));
    CHECK_EQ_U(record_now().state, URDOS_OSU_STATE_PENDING);
    r = boot();
    CHECK(terminated_now(&r));

    /* A cut at each flash operation of the region, the store and the unit, in each style: no OS runs again, it ends TERMINATED. */
    /* The unit's operations: its marker and its record of the wipe. */
    CHECK(totals[0] >= 4u && totals[1] >= 1u);
    CHECK_EQ_U(totals[2], 2u);
    for (which = 0u; which < 3u; which++) {
        flash_model *cut = (which == 0u) ? &region : (which == 1u) ? &store_model : &lc_model;

        for (s = 0u; s < sizeof(STYLES) / sizeof(STYLES[0]); s++) {
            for (k = 1u; k <= totals[which]; k++) {
                unsigned again;

                terminate_armed(order_image);
                cut->cut_at = cut->ops + k;
                cut->style = STYLES[s];
                lc_record_half = (which == 2u && k == 2u && STYLES[s] == CUT_PART);
                (void)boot();
                CHECK(cut->dead);
                flash_model_power_on(&region);
                flash_model_power_on(&store_model);
                flash_model_power_on(&lc_model);
                for (again = 0u; again < 3u; again++) {
                    r = boot();
                    CHECK(r.answer == URDOS_OSU_BOOT_NONE);
                    if (terminated_now(&r)) {
                        break;
                    }
                }
                CHECK(terminated_now(&r));
                CHECK(!region.violation && !store_model.violation && !lc_model.violation);
            }
        }
    }
    lc_record_half = false;
    printf("osupdate: a terminate, the power cut at each of %lu operations of the region, %lu of the store and %lu of the "
           "life-cycle unit in 3 styles: no OS ran again and it ended TERMINATED every time\n",
           totals[0], totals[1], totals[2]);
    /* A program that leaves a bit, at each program of the region: it ends TERMINATED within the next starts. */
    for (k = 1u; k <= 4u; k++) {
        unsigned again;

        terminate_armed(order_image);
        region.bad_program = region.programs + k;
        r = boot();
        region.bad_program = 0u;
        for (again = 0u; again < 3u && !terminated_now(&r); again++) {
            r = boot();
        }
        CHECK(terminated_now(&r));
    }
    medium.lifecycle = NULL;
    medium.store = NULL;
}

/* A reset whose trial reverted is not taken again; the same image with RETAIN is. */
static void test_reset_floor(void)
{
    static uint8_t image[IMAGE_MAX];
    static uint8_t again_image[IMAGE_MAX];
    urdos_osu_boot_result r;
    urdos_osu_record record;
    fields f;
    size_t len;
    unsigned n;

    factory();
    CHECK(reset_store_made() && urdos_osu_carry_write(&medium, &reset_platform, CARRIED_SEED, life_scratch));
    f = image_b();
    f.flags = 0u;
    f.rollback = 3u;
    len = make_image(image, &f);
    slot_put(SLOT1, image, len);
    arm(0u);
    r = boot();
    CHECK(r.trial);
    CHECK_EQ_U(r.record.reset_floor, 3u);
    CHECK_EQ_U(r.record.reset, URDOS_OSU_RESET_FACTORY);
    /* Never confirmed: its starts spent, A runs again with the floor where it was. */
    for (n = 0u; n < URDOS_OSU_TRIAL_STARTS + 1u; n++) {
        r = boot();
    }
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.outcome, URDOS_OSU_OUTCOME_REVERTED);
    CHECK_EQ_U(r.record.rollback, 1u);
    CHECK_EQ_U(r.record.reset_floor, 3u);
    /* The same reset again (its carry put aside again): REPLAY by the reset floor, though above the running image's version. */
    record = record_now();
    record.reset = URDOS_OSU_RESET_NONE;
    CHECK(urdos_osu_record_write(&medium, &record));
    CHECK(urdos_osu_carry_write(&medium, &reset_platform, CARRIED_SEED, life_scratch));
    slot_put(SLOT1, image, len);
    arm(0u);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    CHECK_EQ_U(r.record.verdict, URDOS_OSU_REPLAY);
    /* With RETAIN, a reflash in the field: taken. */
    f.flags = URDOS_OSU_FLAG_RETAIN;
    len = make_image(again_image, &f);
    slot_put(SLOT1, again_image, len);
    arm(URDOS_OSU_FLAG_RETAIN);
    r = boot();
    CHECK(r.trial);
    CHECK_EQ_U(r.record.reset_floor, 3u);
    /* One above it resets: taken. */
    CHECK(urdos_osu_confirm(&medium, 1u));
    f.flags = 0u;
    f.rollback = 4u;
    len = make_image(image, &f);
    slot_put(SLOT0, image, len);
    CHECK(urdos_osu_carry_write(&medium, &reset_platform, CARRIED_SEED, life_scratch));
    arm(0u);
    r = boot();
    CHECK(r.trial);
    CHECK_EQ_U(r.record.reset_floor, 4u);
}


/* The loader's part: a terminate armed, a rotation taken at once, each refusal by its verdict. */
static void test_application_orders(void)
{
    static uint8_t order_image[IMAGE_MAX];
    static uint8_t other[IMAGE_MAX];
    urdos_osu_boot_result r;
    uint8_t value[8];
    fields f;
    size_t len;

    /* A terminate on a region without a life-cycle unit: LIFECYCLE; with one: armed, and the start terminates. */
    card_with_region();
    medium.lifecycle = NULL;
    len = make_terminate(order_image, 1u, 0u, 0u);
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(load(order_image, len, 255u, 256u), 0x6A80u);
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_LIFECYCLE);
    CHECK_EQ_U(status_octet(0x80u), URDOS_OSU_STATE_IDLE);
    lc_fresh();
    /* Another card's: REPLAY, as for a deletion. */
    order_eid = ANOTHER_EID;
    len = make_terminate(order_image, 1u, 0u, 0u);
    order_eid = ORDER_EID;
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(load(order_image, len, 255u, 256u), 0x6A80u);
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_REPLAY);
    len = make_terminate(order_image, 2u, 0u, 0u);
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(load(order_image, len, 255u, 256u), 0x6A80u);
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_REPLAY);
    len = make_terminate(order_image, 1u, 0u, 0u);
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(load(order_image, len, 255u, 256u), 0x9000u);
    CHECK_EQ_U(status_octet(0x80u), URDOS_OSU_STATE_PENDING);
    store_fresh();
    r = boot();
    CHECK(terminated_now(&r));
    medium.lifecycle = NULL;
    medium.store = NULL;

    /* A rotation: the boot code with a root at index 1, A installed under key 0. */
    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    region_fresh();
    medium.trust.roots = 0x02u;
    slot_put(SLOT0, image_a_bytes, image_a_len);
    r = boot();
    CHECK(runs_in(&r, image_a_bytes, 0u));
    memset(&place, 0, sizeof(place));
    place.medium = &medium;
    CHECK(urdos_osu_attach(&card, &place));
    /* Signed by the operational key: ROOT at the header, nothing written. */
    len = make_rotation(order_image, 1u, 1u, rotated_point, 0u, 0u);
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(load(order_image, len, 255u, 256u), 0x6A80u);
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_ROOT);
    order_eid = ANOTHER_EID;
    len = make_rotation(order_image, 1u, 1u, rotated_point, 1u, 1u);
    order_eid = ORDER_EID;
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(load(order_image, len, 255u, 256u), 0x6A80u);
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_REPLAY);
    CHECK_EQ_U(status_octet(0x91u), 0u);
    len = make_rotation(order_image, 1u, 1u, rotated_point, 1u, 1u);
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(load(order_image, len, 255u, 256u), 0x9000u);
    /* Taken at once: nothing armed, the second tier in the status. */
    CHECK_EQ_U(status_octet(0x80u), URDOS_OSU_STATE_IDLE);
    CHECK_EQ_U(status_octet(0x91u), URDOS_OSU_KEY_ROTATED);
    CHECK_EQ_U(status_value(0x8Fu, value, sizeof(value)), 4);
    CHECK(value[0] == 0u && value[1] == 0u && value[2] == 0u && value[3] == 1u);
    {
        uint8_t root[URDOS_SHA256_LEN];
        uint8_t want[URDOS_SHA256_LEN];

        CHECK_EQ_U(status_value(0x90u, root, sizeof(root)), 32);
        CHECK(urdos_sha256(keys[1].point, URDOS_RSP_PUBLIC_LEN, want));
        CHECK(memcmp(root, want, sizeof(want)) == 0);
    }
    /* The same order again: REPLAY; an update under the new key: armed. */
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(load(order_image, len, 255u, 256u), 0x6A80u);
    CHECK_EQ_U(status_octet(0x88u), URDOS_OSU_REPLAY);
    f = image_b();
    f.key = URDOS_OSU_KEY_ROTATED;
    f.signer = 2u;
    len = make_image(other, &f);
    CHECK_EQ_U(select_application(), 0x9000u);
    CHECK_EQ_U(load(other, len, 255u, 256u), 0x9000u);
    CHECK_EQ_U(status_octet(0x80u), URDOS_OSU_STATE_PENDING);
    r = boot();
    CHECK(r.trial && r.slot == 1u);
}


/* What PUT KEY did to the ISD-A after the factory: a new key set '31', key set '30''s counter moved on. */
static bool isda_changed(void)
{
    static const uint8_t COUNTER[URDOS_SD_COUNTER] = { 0u, 0u, 0u, 0u, 9u };
    urdos_sd_key key = isda_key(1u, 0xC0u);
    bool ok = urdos_tx_begin(&reset_platform.tx) &&
              urdos_sd_key_put(&reset_platform.fs, 0u, (uint8_t)(ISDA_VERSION + 1u), 1u, &key, NULL) == URDOS_FS_OK &&
              urdos_sd_counter_write(&reset_platform.fs, 0u, ISDA_VERSION, COUNTER) && urdos_tx_commit(&reset_platform.tx);

    return ok;
}

/* The ISD-A as PUT KEY left it: key set '31' there, '30''s counter at 9. */
static bool isda_as_changed(void)
{
    urdos_sd_keyset set;

    return urdos_sd_keyset_read(&reset_platform.fs, 0u, ISDA_VERSION, &set) && set.counter[4] == 9u &&
           urdos_sd_keyset_read(&reset_platform.fs, 0u, (uint8_t)(ISDA_VERSION + 1u), &set) && set.keys[0].data[0] == 0xC1u;
}

static void test_isda_reset(void)
{
    urdos_platform_memory m = reset_memory();
    urdos_osu_rebuild rebuild = reset_rebuild(&m);
    urdos_osu_boot_result r;
    uint8_t value[URDOS_OSU_ISDA_MAX];
    size_t len;

    /* A reset without RETAIN: the ISD-A made again from the item, the factory's key sets and nothing PUT KEY did. */
    CHECK(reset_owed_region());
    CHECK(isda_changed() && isda_as_changed());
    CHECK(urdos_osu_factory_reset(&medium, &rebuild, life_scratch));
    CHECK(reset_as_factory());
    CHECK(isda_as_factory());
    /* An update with RETAIN: the store as it is, the ISD-A's key sets as PUT KEY left them. */
    factory();
    CHECK(reset_store_made());
    CHECK(isda_changed());
    slot_put(SLOT1, image_b_bytes, image_b_len);
    arm(URDOS_OSU_FLAG_RETAIN);
    r = boot();
    CHECK(r.trial && r.record.reset == URDOS_OSU_RESET_NONE);
    CHECK(urdos_osu_factory_reset(&medium, &rebuild, life_scratch));
    CHECK(urdos_osu_confirm(&medium, 1u));
    CHECK(isda_as_changed());
    /* A card made without an ISD-A: no item, and none after the reset. */
    CHECK(reset_owed_region());
    CHECK(urdos_tx_begin(&reset_platform.tx));
    CHECK_EQ_U(urdos_platform_put(&reset_platform, URDOS_PLATFORM_FACTORY_ISDA, NULL, 0u), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_commit(&reset_platform.tx));
    CHECK(!urdos_platform_get(&reset_platform, URDOS_PLATFORM_FACTORY_ISDA, value, sizeof(value), &len));
    CHECK(urdos_osu_isda_put_back(&reset_platform));
    /* An item that does not decode makes nothing: a wrong format, a key set count off the length, a version of no key set
     * (the ISD-A removed first, so that each refusal is the decode's and not the record already there). */
    CHECK(urdos_tx_begin(&reset_platform.tx));
    CHECK_EQ_U(urdos_sd_remove(&reset_platform.fs, 0u), URDOS_FS_OK);
    memcpy(value, isda_item, isda_item_len);
    /* No areas asked (they are there already): only the decode can refuse. */
    memset(&value[38], 0, 4u);
    value[0] = 2u;
    CHECK_EQ_U(urdos_platform_put(&reset_platform, URDOS_PLATFORM_FACTORY_ISDA, value, isda_item_len), URDOS_PLATFORM_OK);
    CHECK(!urdos_osu_isda_put_back(&reset_platform));
    value[0] = 1u;
    value[42] = 1u;
    CHECK_EQ_U(urdos_platform_put(&reset_platform, URDOS_PLATFORM_FACTORY_ISDA, value, isda_item_len), URDOS_PLATFORM_OK);
    CHECK(!urdos_osu_isda_put_back(&reset_platform));
    value[42] = 2u;
    value[43] = 0x00u;
    CHECK_EQ_U(urdos_platform_put(&reset_platform, URDOS_PLATFORM_FACTORY_ISDA, value, isda_item_len), URDOS_PLATFORM_OK);
    CHECK(!urdos_osu_isda_put_back(&reset_platform));
    urdos_tx_abort(&reset_platform.tx);
    /* No platform, no ISD-A to keep: refused. */
    CHECK(!urdos_osu_isda_put_back(NULL));
    CHECK(!urdos_osu_isda_keep(NULL, 0u, 0u));
}

/* The ISD-R as PUT KEY and its counter left it: key set '02' added, '01''s counter at 9. */
static bool isdr_changed(void)
{
    static const uint8_t COUNTER[URDOS_SD_COUNTER] = { 0u, 0u, 0u, 0u, 9u };
    urdos_sd_key key = isdr_key(1u, 0xD0u, false);
    uint8_t index = 0u;

    return urdos_sd_isdr_find(&reset_platform.fs, &index) && urdos_tx_begin(&reset_platform.tx) &&
           urdos_sd_key_put(&reset_platform.fs, index, (uint8_t)(ISDR_SCP80 + 1u), 1u, &key, NULL) == URDOS_FS_OK &&
           urdos_sd_counter_write(&reset_platform.fs, index, ISDR_SCP80, COUNTER) && urdos_tx_commit(&reset_platform.tx);
}

static bool isdr_as_changed(void)
{
    urdos_sd_keyset set;
    uint8_t index = 0u;

    return urdos_sd_isdr_find(&reset_platform.fs, &index) && urdos_sd_keyset_read(&reset_platform.fs, index, ISDR_SCP80, &set) &&
           set.counter[4] == 9u && urdos_sd_keyset_read(&reset_platform.fs, index, (uint8_t)(ISDR_SCP80 + 1u), &set) &&
           set.keys[0].data[0] == 0xD1u;
}

/*
 * A reset without RETAIN makes the ISD-R's record again with the factory's key sets
 * and drops what PUT KEY added; an update with RETAIN keeps the key sets as they are.
 */
static void test_isdr_reset(void)
{
    urdos_platform_memory m = reset_memory();
    urdos_osu_rebuild rebuild = reset_rebuild(&m);
    urdos_osu_boot_result r;
    uint8_t value[URDOS_OSU_ISDR_MAX];
    uint8_t index = 0u;
    size_t len;

    CHECK(reset_owed_region());
    CHECK(isdr_changed() && isdr_as_changed());
    CHECK(urdos_osu_factory_reset(&medium, &rebuild, life_scratch));
    CHECK(reset_as_factory());
    CHECK(isdr_as_factory());
    CHECK(isda_as_factory());
    factory();
    CHECK(reset_store_made());
    CHECK(isdr_changed());
    slot_put(SLOT1, image_b_bytes, image_b_len);
    arm(URDOS_OSU_FLAG_RETAIN);
    r = boot();
    CHECK(r.trial && r.record.reset == URDOS_OSU_RESET_NONE);
    CHECK(urdos_osu_factory_reset(&medium, &rebuild, life_scratch));
    CHECK(urdos_osu_confirm(&medium, 1u));
    CHECK(isdr_as_changed());
    /* Kept again: a third key set is refused (the image is refused, never cut), and so is a keyUsageQualifier. */
    CHECK(reset_owed_region());
    CHECK(urdos_sd_isdr_find(&reset_platform.fs, &index));
    CHECK(urdos_tx_begin(&reset_platform.tx));
    CHECK(urdos_osu_isdr_keep(&reset_platform));
    {
        urdos_sd_key key = isdr_key(1u, 0xE0u, false);

        CHECK_EQ_U(urdos_sd_key_put(&reset_platform.fs, index, (uint8_t)(ISDR_SCP80 + 1u), 1u, &key, NULL), URDOS_FS_OK);
        CHECK(!urdos_osu_isdr_keep(&reset_platform));
    }
    urdos_tx_abort(&reset_platform.tx);
    /* One set alone, its key with a keyUsageQualifier: the item has no room for it, so the keep refuses. */
    CHECK(urdos_tx_begin(&reset_platform.tx));
    CHECK_EQ_U(urdos_sd_remove(&reset_platform.fs, index), URDOS_FS_OK);
    CHECK_EQ_U(urdos_sd_isdr_make(&reset_platform.fs, &index), URDOS_FS_OK);
    {
        urdos_sd_key key = isdr_key(1u, 0xE0u, true);

        key.attr.usage_len = 1u;
        key.attr.usage[0] = 0x38u;
        CHECK_EQ_U(urdos_sd_key_put(&reset_platform.fs, index, ISDR_SCP03, 1u, &key, NULL), URDOS_FS_OK);
        CHECK(!urdos_osu_isdr_keep(&reset_platform));
    }
    urdos_tx_abort(&reset_platform.tx);
    /* No record: no item, and none made by a reset. */
    CHECK(urdos_tx_begin(&reset_platform.tx));
    CHECK_EQ_U(urdos_sd_remove(&reset_platform.fs, index), URDOS_FS_OK);
    CHECK(urdos_osu_isdr_keep(&reset_platform));
    CHECK(!urdos_platform_get(&reset_platform, URDOS_PLATFORM_FACTORY_ISDR, value, sizeof(value), &len));
    CHECK(urdos_osu_isdr_put_back(&reset_platform));
    CHECK(!urdos_sd_isdr_find(&reset_platform.fs, &index));
    /* An item that does not decode makes nothing: a wrong format, a count off the length, a count past the most. */
    memcpy(value, isdr_item, isdr_item_len);
    value[0] = 2u;
    CHECK_EQ_U(urdos_platform_put(&reset_platform, URDOS_PLATFORM_FACTORY_ISDR, value, isdr_item_len), URDOS_PLATFORM_OK);
    CHECK(!urdos_osu_isdr_put_back(&reset_platform));
    value[0] = 1u;
    value[1] = 1u;
    CHECK_EQ_U(urdos_platform_put(&reset_platform, URDOS_PLATFORM_FACTORY_ISDR, value, isdr_item_len), URDOS_PLATFORM_OK);
    CHECK(!urdos_osu_isdr_put_back(&reset_platform));
    value[1] = (uint8_t)(URDOS_OSU_ISDR_SETS_MAX + 1u);
    CHECK_EQ_U(urdos_platform_put(&reset_platform, URDOS_PLATFORM_FACTORY_ISDR, value, isdr_item_len), URDOS_PLATFORM_OK);
    CHECK(!urdos_osu_isdr_put_back(&reset_platform));
    CHECK(!urdos_sd_isdr_find(&reset_platform.fs, &index));
    urdos_tx_abort(&reset_platform.tx);
    /* The ISD-A's item taken again keeps its rooms; with no item there is nothing to take. */
    CHECK(reset_owed_region());
    CHECK(urdos_tx_begin(&reset_platform.tx));
    CHECK(urdos_osu_isda_retake(&reset_platform));
    CHECK_EQ_U(urdos_platform_put(&reset_platform, URDOS_PLATFORM_FACTORY_ISDA, NULL, 0u), URDOS_PLATFORM_OK);
    CHECK(urdos_osu_isda_retake(&reset_platform));
    urdos_tx_abort(&reset_platform.tx);
    CHECK(!urdos_osu_isdr_keep(NULL));
    CHECK(!urdos_osu_isdr_put_back(NULL));
    CHECK(!urdos_osu_isda_retake(NULL));
}

/*
 * The carry at its most, from the lists: the shape (12 octets, osupdate_life.c SHAPE_LEN) and the seed,
 * every item URDOS_OSU_RESET_ROWS keeps at the most URDOS_PLATFORM_ITEMS gives it, and the private key
 * of every curve, each entry with its head of 4. Held to URDOS_OSU_CARRY_MAX and to the Pico 2's carry,
 * 0x2000 octets less the program unit of 256 its header takes (ports/pico2/osboot.h OSBOOT_CARRY_SIZE).
 */
static void test_carry_worst(void)
{
    static const uint16_t MOST[] = {
#define X(name, fid, most) (uint16_t)(most),
        URDOS_PLATFORM_ITEMS(X)
#undef X
    };
    static const struct {
        unsigned item;
        uint8_t keep;
    } ROWS[] = {
#define X(name, item, keep, why) { (unsigned)(item), (keep) },
        URDOS_OSU_RESET_ROWS(X)
#undef X
    };
    unsigned long total = (4u + 12u) + (4u + 32u) + (unsigned long)(URDOS_RSP_CURVE_END - 1) * (4u + URDOS_PLATFORM_KEY_LEN);
    unsigned i;

    /*
     * A curve's two certificates are held together to URDOS_ISDR_CERTIFICATES_MAX by each of their writers
     * (ports/host/slot.c host_slot_identity at the factory, core/src/ecasd.c curve_check at a renewal; the
     * reset puts back what they wrote), so a pair counts that, not each item's own most: 2,816 octets for
     * the four with their heads in place of 4,112, which leaves the room CI_INFO and ECASD_KEYS take.
     */
    for (i = 0u; i < sizeof(ROWS) / sizeof(ROWS[0]); i++) {
        if (ROWS[i].keep != URDOS_OSU_KEEP) {
            continue;
        }
        if (ROWS[i].item == (unsigned)URDOS_PLATFORM_CERT_EUICC_NIST || ROWS[i].item == (unsigned)URDOS_PLATFORM_CERT_EUICC_BRP) {
            total += 4u + 4u + URDOS_ISDR_CERTIFICATES_MAX;
        } else if (ROWS[i].item != (unsigned)URDOS_PLATFORM_CERT_EUM_NIST && ROWS[i].item != (unsigned)URDOS_PLATFORM_CERT_EUM_BRP) {
            total += 4u + MOST[ROWS[i].item];
        }
    }
    printf("osupdate: the carry at its most is %lu octets, of the Pico 2's %u (URDOS_OSU_CARRY_MAX %u)\n", total, 0x2000u - 256u,
           URDOS_OSU_CARRY_MAX);
    CHECK(total <= URDOS_OSU_CARRY_MAX);
    CHECK(total <= 0x2000u - 256u);
}

void test_osupdate(void)
{
    fields f;

    setup_keys();
    f = image_a();
    image_a_len = make_image(image_a_bytes, &f);
    f = image_b();
    image_b_len = make_image(image_b_bytes, &f);
    test_verdicts();
    test_header();
    test_medium();
    test_admit();
    test_boot();
    test_boot_cuts();
    test_delete();
    test_reset_rows();
    test_factory_reset();
    test_application();
    test_declaration();
    test_load_cuts();
    test_order_rows();
    test_tiers();
    test_rotate_cuts();
    test_os_terminate();
    test_reset_floor();
    test_application_orders();
    test_isda_reset();
    test_isdr_reset();
    test_carry_worst();
}
