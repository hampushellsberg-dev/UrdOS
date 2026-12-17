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
 * UrdOS: an eUICC OS image read and checked (urdos/osupdate.h). The boot code runs this check on the slot it is about
 * to start and the loader on what it staged, so that "The Loader of the Initial TOE shall check an evidence of
 * authenticity and integrity of the loaded Additional Code" and "enforces that only the allowed version of the
 * Additional Code can be loaded" (SGP.25 v2.1 Annex A.3.1, O.SECURE_LOAD_ACODE) are one function.
 */
#include <string.h>

#include "urdos/crypto.h"
#include "urdos/osupdate.h"
#include "urdos/rsp_pki.h"

static const uint8_t MAGIC[URDOS_OSU_MAGIC_LEN] = { 'U', 'R', 'D', 'O', 'S', '-', 'O', 'S' };

const char *urdos_osu_verdict_words(urdos_osu_verdict verdict)
{
    static const char *const WORDS[] = {
#define X(name, words) words,
        URDOS_OSU_VERDICT_ROWS(X)
#undef X
    };

    return ((unsigned)verdict < (unsigned)URDOS_OSU_VERDICTS) ? WORDS[verdict] : "?";
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static const uint8_t TARGETS[] = {
#define X(name, value, board) (value),
    URDOS_OSU_TARGET_ROWS(X)
#undef X
};
static const uint8_t IMPACTS[] = {
#define X(name, value, words) (value),
    URDOS_OSU_IMPACT_ROWS(X)
#undef X
};

uint32_t urdos_osu_order_length(uint8_t flags)
{
#define X(name, flag, length, tier, words) \
    if (flags == (uint8_t)(flag)) {         \
        return (uint32_t)(length);          \
    }
    URDOS_OSU_ORDER_ROWS(X)
#undef X
    return 0u;
}

uint32_t urdos_osu_order_length_in(uint8_t format, uint8_t flags)
{
    if (format == (uint8_t)URDOS_OSU_FORMAT_HYBRID && flags == (uint8_t)URDOS_OSU_FLAG_ROTATE) {
        return URDOS_OSU_ROTATE_HYBRID_LEN;
    }
    return urdos_osu_order_length(flags);
}

/*
 * The public key's and the signature's octets of an ML-DSA set, from urdos/pq.h's table: read here rather than asked of
 * core/src/mldsa.c, so that a boot code of format 1 links no ML-DSA (the port gives the verification, trust.verify).
 */
static bool pq_sizes(uint8_t set, uint32_t *pk, uint32_t *sig)
{
#define X(name, value, k, l, eta, tau, beta, g1, g2, omega, lambda, pk_, sig_) \
    if (set == (value)) {                                                      \
        *pk = (pk_);                                                           \
        *sig = (sig_);                                                         \
        return true;                                                           \
    }
    URDOS_MLDSA_SET_ROWS(X)
#undef X
    *pk = 0u;
    *sig = 0u;
    return false;
}

uint32_t urdos_osu_pq_public_len(uint8_t set)
{
    uint32_t pk;
    uint32_t sig;

    return pq_sizes(set, &pk, &sig) ? pk : 0u;
}

uint32_t urdos_osu_trailer_len(uint8_t set)
{
    uint32_t pk;
    uint32_t sig;

    return pq_sizes(set, &pk, &sig) ? 1u + pk + sig : 0u;
}

bool urdos_osu_key_identity(const urdos_rsp_public_key *key, const urdos_osu_pq_key *pq, uint8_t out[URDOS_SHA256_LEN])
{
    uint8_t whole[URDOS_OSU_PQ_KEY_LEN];

    if (pq == NULL || pq->set == 0u) {
        return urdos_sha256(key->point, URDOS_RSP_PUBLIC_LEN, out);
    }
    memcpy(whole, key->point, URDOS_RSP_PUBLIC_LEN);
    whole[URDOS_RSP_PUBLIC_LEN] = pq->set;
    memcpy(&whole[URDOS_RSP_PUBLIC_LEN + 1u], pq->hash, URDOS_SHA256_LEN);
    return urdos_sha256(whole, sizeof(whole), out);
}

/* The tier that signs the order of `flags`; the operational key's for an image. */
static uint8_t order_tier(uint8_t flags)
{
#define X(name, flag, length, tier, words) \
    if (flags == (uint8_t)(flag)) {         \
        return (uint8_t)(tier);             \
    }
    URDOS_OSU_ORDER_ROWS(X)
#undef X
    return (uint8_t)URDOS_OSU_TIER_OPERATIONAL;
}

static bool listed(const uint8_t *values, size_t count, uint8_t value)
{
    size_t i;

    for (i = 0u; i < count; i++) {
        if (values[i] == value) {
            return true;
        }
    }
    return false;
}

urdos_osu_verdict urdos_osu_header(const uint8_t header[URDOS_OSU_HEADER_LEN], const urdos_osu_trust *trust, uint32_t capacity,
                                   urdos_osu_info *info)
{
    memset(info, 0, sizeof(*info));
    if (memcmp(header, MAGIC, sizeof(MAGIC)) != 0) {
        return URDOS_OSU_MAGIC;
    }
    /* A boot code with ML-DSA keys takes the hybrid format alone, one without the first format alone. */
    if (header[8] != ((trust->pq != NULL) ? URDOS_OSU_FORMAT_HYBRID : URDOS_OSU_FORMAT_VERSION)) {
        return URDOS_OSU_FORMAT;
    }
    info->format = header[8];
    info->target = header[9];
    info->key = header[10];
    info->flags = header[11];
    info->impact = header[12];
    info->reboots = header[13];
    memcpy(info->sgp22, &header[14], URDOS_OSU_VERSION_LEN);
    memcpy(info->version, &header[17], URDOS_OSU_VERSION_LEN);
    memcpy(info->iin, &header[20], URDOS_OSU_IIN_LEN);
    info->rollback = be32(&header[24]);
    info->payload_len = be32(&header[28]);
    memcpy(info->hash, &header[32], URDOS_SHA256_LEN);
    /* A board the format does not name is as foreign as another board: both are TARGET. */
    if (!listed(TARGETS, sizeof(TARGETS), info->target) || info->target != trust->target) {
        return URDOS_OSU_TARGET;
    }
    if ((info->flags & URDOS_OSU_FLAG_CIPHERED) != 0u) {
        return URDOS_OSU_CIPHERED;
    }
    /*
     * An image with RETAIN or without it, or one order alone (URDOS_OSU_ORDER_ROWS);
     * an order that keeps the profiles, or two orders at once, mean nothing.
     */
    if (info->flags != 0u && info->flags != URDOS_OSU_FLAG_RETAIN && urdos_osu_order_length_in(info->format, info->flags) == 0u) {
        return URDOS_OSU_FLAGS;
    }
    if (!listed(IMPACTS, sizeof(IMPACTS), info->impact)) {
        return URDOS_OSU_IMPACT;
    }
    if ((size_t)info->key >= trust->key_count || trust->keys[info->key].curve != (uint8_t)URDOS_RSP_CURVE_P256) {
        return URDOS_OSU_KEY;
    }
    /* A key of a hybrid boot code has both halves; its trailer follows the payload. */
    if (trust->pq != NULL) {
        info->pq_set = trust->pq[info->key].set;
        info->trailer_len = urdos_osu_trailer_len(info->pq_set);
        if (info->trailer_len == 0u) {
            return URDOS_OSU_KEY;
        }
    }
    /* A root key signs a rotation and nothing else; a rotation is the root's alone. */
    if ((info->key < URDOS_OSU_KEYS_MAX && ((trust->roots >> info->key) & 1u) != 0u) !=
        (order_tier(info->flags) == (uint8_t)URDOS_OSU_TIER_ROOT)) {
        return URDOS_OSU_ROOT;
    }
    if (info->payload_len == 0u || info->payload_len > capacity || info->trailer_len > capacity - info->payload_len ||
        (urdos_osu_order_length_in(info->format, info->flags) != 0u &&
         info->payload_len != urdos_osu_order_length_in(info->format, info->flags))) {
        return URDOS_OSU_LENGTH;
    }
    return URDOS_OSU_OK;
}

/* urdos_sha256_read reads through a function of its own shape: the source's read, offset to the payload. */
typedef struct {
    const urdos_osu_source *source;
    bool failed;
} payload_reader;

static bool read_payload(void *ctx, uint32_t at, uint8_t *out, uint16_t len)
{
    payload_reader *reader = (payload_reader *)ctx;
    const urdos_osu_source *source = reader->source;

    if (!source->read(source->ctx, source->payload_at + at, out, len)) {
        reader->failed = true;
        return false;
    }
    return true;
}

/* urdos_sha256_read over the trailer's public key: the source's read, offset to it. */
typedef struct {
    const urdos_osu_source *source;
    uint32_t at;
    bool failed;
} trailer_reader;

static bool read_trailer(void *ctx, uint32_t at, uint8_t *out, uint16_t len)
{
    trailer_reader *reader = (trailer_reader *)ctx;

    if (!reader->source->read(reader->source->ctx, reader->at + at, out, len)) {
        reader->failed = true;
        return false;
    }
    return true;
}

static bool source_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    const urdos_osu_source *source = (const urdos_osu_source *)ctx;

    return source->read(source->ctx, at, out, len);
}

/*
 * The ML-DSA half of an image of format 2, after its ECDSA half verified: the trailer's set is the
 * key's, its public key is the one the key's hash names, and its signature verifies over the 64 signed
 * octets with the context URDOS_OSU_PQ_CONTEXT (FIPS 204 Algorithm 3). OK for an image of format 1.
 */
static urdos_osu_verdict pq_half(const urdos_osu_source *source, const urdos_osu_trust *trust, const uint8_t *header,
                                 urdos_osu_info *info)
{
    uint32_t at = source->payload_at + info->payload_len;
    uint32_t pk_len;
    uint32_t sig_len;
    uint8_t set;
    uint8_t digest[URDOS_SHA256_LEN];
    trailer_reader reader;
    urdos_pq_verdict verdict;

    if (info->format != (uint8_t)URDOS_OSU_FORMAT_HYBRID) {
        return URDOS_OSU_OK;
    }
    if (trust->verify == NULL || !pq_sizes(info->pq_set, &pk_len, &sig_len)) {
        return URDOS_OSU_CHECK_FAILED;
    }
    if (!source->read(source->ctx, at, &set, 1u)) {
        return URDOS_OSU_READ;
    }
    if (set != info->pq_set) {
        return URDOS_OSU_PQ;
    }
    reader.source = source;
    reader.at = at + 1u;
    reader.failed = false;
    if (!urdos_sha256_read(read_trailer, &reader, pk_len, digest)) {
        return reader.failed ? URDOS_OSU_READ : URDOS_OSU_CHECK_FAILED;
    }
    if (!urdos_same_octets(digest, trust->pq[info->key].hash, URDOS_SHA256_LEN)) {
        return URDOS_OSU_PQ;
    }
    verdict = trust->verify(info->pq_set, source_read, (void *)(uintptr_t)source, at + 1u, source_read, (void *)(uintptr_t)source,
                            at + 1u + pk_len, (const uint8_t *)URDOS_OSU_PQ_CONTEXT, URDOS_OSU_PQ_CONTEXT_LEN, header,
                            URDOS_OSU_SIGNED_LEN);
    if (verdict == URDOS_PQ_READ) {
        return URDOS_OSU_READ;
    }
    if (verdict == URDOS_PQ_NO_MEMORY) {
        return URDOS_OSU_CHECK_FAILED;
    }
    return (verdict == URDOS_PQ_OK) ? URDOS_OSU_OK : URDOS_OSU_PQ;
}

urdos_osu_verdict urdos_osu_check(const urdos_osu_source *source, const urdos_osu_trust *trust, uint32_t floor,
                                  urdos_osu_info *info)
{
    return urdos_osu_check_named(source, trust, floor, NULL, info);
}

urdos_osu_verdict urdos_osu_check_named(const urdos_osu_source *source, const urdos_osu_trust *trust, uint32_t floor,
                                        const uint8_t *named, urdos_osu_info *info)
{
    uint8_t header[URDOS_OSU_HEADER_LEN];
    uint8_t hash[URDOS_SHA256_LEN];
    payload_reader reader;
    urdos_osu_verdict verdict;
    urdos_rsp_verdict signature;

    memset(info, 0, sizeof(*info));
    if (source->payload_at < source->header_at || source->payload_at - source->header_at < URDOS_OSU_HEADER_LEN) {
        return URDOS_OSU_SHORT;
    }
    if (!source->read(source->ctx, source->header_at, header, sizeof(header))) {
        return URDOS_OSU_READ;
    }
    verdict = urdos_osu_header(header, trust, source->capacity, info);
    if (verdict != URDOS_OSU_OK) {
        return verdict;
    }
    if (info->payload_len > source->room || info->trailer_len > source->room - info->payload_len) {
        return URDOS_OSU_CUT;
    }
    if (!urdos_sha256(header, URDOS_OSU_SIGNED_LEN, info->id)) {
        return URDOS_OSU_CHECK_FAILED;
    }
    /* The signature covers every field above, the hash of the payload and the rollback version among them. */
    signature = urdos_rsp_signature_verify(&trust->keys[info->key], header, URDOS_OSU_SIGNED_LEN, NULL, 0u,
                                           &header[URDOS_OSU_SIGNED_LEN], URDOS_RSP_SIGNATURE_LEN);
    if (signature == URDOS_RSP_NOT_CHECKED) {
        return URDOS_OSU_CHECK_FAILED;
    }
    /* The ML-DSA half after the ECDSA half (format 2); a medium that cannot be read is no verdict on it. */
    verdict = (signature == URDOS_RSP_OK) ? pq_half(source, trust, header, info) : URDOS_OSU_SIGNATURE;
    if (verdict == URDOS_OSU_READ || verdict == URDOS_OSU_CHECK_FAILED) {
        return verdict;
    }
    if (verdict != URDOS_OSU_OK) {
        /*
         * The image a rotation named as running is held to its identity, which the root signed, and not to the
         * operational key the rotation retired (either half of it); the payload's hash below still holds it whole.
         */
        if (named == NULL || !urdos_same_octets(info->id, named, URDOS_SHA256_LEN)) {
            return verdict;
        }
        info->named = true;
    } else if (!urdos_osu_key_identity(&trust->keys[info->key], (trust->pq != NULL) ? &trust->pq[info->key] : NULL, info->key_id)) {
        return URDOS_OSU_CHECK_FAILED;
    }
    /* SGP.25 v2.1 Annex A.3.1, O.SECURE_LOAD_ACODE: "only the allowed version of the Additional Code". */
    if (info->rollback < floor) {
        return URDOS_OSU_ROLLBACK;
    }
    reader.source = source;
    reader.failed = false;
    if (!urdos_sha256_read(read_payload, &reader, info->payload_len, hash)) {
        return reader.failed ? URDOS_OSU_READ : URDOS_OSU_CHECK_FAILED;
    }
    /* Not secret, but compared the one way the card compares what decides on trust. */
    if (!urdos_same_octets(hash, info->hash, URDOS_SHA256_LEN)) {
        return URDOS_OSU_HASH;
    }
    return URDOS_OSU_OK;
}
