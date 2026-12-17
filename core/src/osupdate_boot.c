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
 * UrdOS: the firmware region and the boot code's check (urdos/osupdate.h). Two slots of 1 MB on the
 * Pico 2; a new image started on trial in the slot that does not run, the image before it kept until
 * the new one confirms; an OS installed only on a region without one, bound to the key that signed
 * it, updated and deleted only under that key (the rules themselves in core/src/osupdate_life.c).
 *
 * SGP.25 v2.1 Annex A.3.1 is the brief: the activation of the new code and the update of the identification data "shall
 * be performed at the same time in an Atomic way", and "in case of interruption or incident which prevents the forming
 * of the Final TOE such as tearing, integrity violation, error case..., the Initial TOE shall remain in its initial state
 * or fail secure" (O.SECURE_AC_ACTIVATION). Here the record is that one step: it is written once, into the copy that is
 * not in force, after the exec slot holds the new image and the image passed its check there; before that write the
 * old record still says "pending" and the next start does the whole of it again. An image that does not pass is never
 * run (urdos_osu_boot answers NONE), which is the "fail secure" of the clause.
 *
 * What a rollback floor kept in this flash stops: an old image signed with the manufacturer's key,
 * staged or written into the exec slot. What it does not stop: someone who writes the whole flash
 * chip back to an older copy, the record with it (the floor goes into the chip's OTP with sealing).
 *
 * Two tiers of keys (the root the boot code holds, bound at the first install, and the
 * operational key it authorises, replaced by a rotation the record keeps and the boot code
 * proves again at every start), and the terminate: the life-cycle unit (urdos/lifecycle.h) said
 * TERMINATED first, then everything wiped; from then on nothing starts and no order is taken.
 */
#include <string.h>

#include "urdos/crypto.h"
#include "urdos/lifecycle.h"
#include "urdos/osupdate.h"

static const uint8_t RECORD_MAGIC[4] = { 'U', 'O', 'S', '2' };
#define RECORD_CRC_AT (URDOS_OSU_RECORD_LEN - 4u)
/* The largest program unit the region takes: the store's largest page (urdos/store.h). */
#define UNIT_MAX URDOS_STORE_PAGE_MAX
/*
 * What a copy of the record keeps of a rotation, from its second program unit on: the order's header
 * and payload, and for format 2 the trailer's set and the root's ML-DSA signature, without the
 * root's public key, which the boot code holds whole (urdos_osu_trust.root_public): 128 + 154 + 1 +
 * 3,309 = 3,592 octets for ML-DSA-65, within the 3,840 a sector of 4 KB leaves beside the record.
 */
#define EVIDENCE_LEN (URDOS_OSU_HEADER_LEN + URDOS_OSU_ROTATE_LEN)
#define EVIDENCE_PQ_AT (URDOS_OSU_HEADER_LEN + URDOS_OSU_ROTATE_HYBRID_LEN)
_Static_assert(EVIDENCE_LEN <= 256u && URDOS_OSU_RECORD_LEN <= 256u, "the record and a rotation take a program unit of 256 each");
/* The evidence's octets for a rotation of `format` signed with ML-DSA `set` (0 for format 1); 0 for none. */
static uint32_t evidence_len(uint8_t format, uint8_t set)
{
    uint32_t trailer;

    if (format == (uint8_t)URDOS_OSU_FORMAT_VERSION) {
        return EVIDENCE_LEN;
    }
    trailer = urdos_osu_trailer_len(set);
    return (format == (uint8_t)URDOS_OSU_FORMAT_HYBRID && trailer != 0u)
               ? EVIDENCE_PQ_AT + trailer - urdos_osu_pq_public_len(set)
               : 0u;
}
/* Where an order's fields are (docs/os-orders.md): the EID, the running image's identity, the installation, then a rotation's. */
#define ORDER_ID_AT URDOS_OSU_EID_LEN
#define ORDER_INSTALLS_AT (URDOS_OSU_EID_LEN + URDOS_SHA256_LEN)
#define ORDER_ROTATION_AT URDOS_OSU_ORDER_LEN
#define ORDER_POINT_AT (URDOS_OSU_ORDER_LEN + 4u)

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static bool aligned_unit(const urdos_flash *flash, uint32_t at, uint32_t len)
{
    return at % flash->erase_unit == 0u && len % flash->erase_unit == 0u && len != 0u && at <= flash->size &&
           len <= flash->size - at;
}

/* Whether [a, a + alen) and [b, b + blen) share an octet. */
static bool overlap(uint32_t a, uint32_t alen, uint32_t b, uint32_t blen)
{
    return a < b + blen && b < a + alen;
}

static bool flash_usable(const urdos_flash *flash)
{
    return flash != NULL && flash->read != NULL && flash->program != NULL && flash->erase != NULL && flash->erase_unit != 0u &&
           flash->program_unit != 0u && flash->program_unit <= UNIT_MAX && flash->erase_unit % flash->program_unit == 0u &&
           flash->size % flash->erase_unit == 0u;
}

bool urdos_osu_medium_valid(const urdos_osu_medium *medium)
{
    const urdos_flash *flash = medium->flash;
    uint32_t at[5];
    uint32_t len[5];
    unsigned i;
    unsigned j;

    if (!flash_usable(flash) || flash->program_unit < 256u || flash->erase_unit < 2u * (uint32_t)flash->program_unit ||
        medium->trust.key_count > URDOS_OSU_KEYS_MAX || (medium->trust.key_count != 0u && medium->trust.keys == NULL) ||
        (medium->store != NULL && !flash_usable(medium->store)) || (medium->lifecycle != NULL && !urdos_lc_usable(medium->lifecycle))) {
        return false;
    }
    /* One root key at most, and one the boot code holds. */
    if ((medium->trust.roots & (uint8_t)(medium->trust.roots - 1u)) != 0u ||
        (medium->trust.roots != 0u && (medium->trust.roots >> medium->trust.key_count) != 0u)) {
        return false;
    }
    /*
     * A hybrid boot code has the verification, every key's ML-DSA half, and with a root the root's
     * public key whole and room beside the record for the rotation it keeps (evidence_len).
     */
    if (medium->trust.pq != NULL) {
        for (i = 0u; i < medium->trust.key_count; i++) {
            if (medium->trust.keys[i].curve == (uint8_t)URDOS_RSP_CURVE_P256 && urdos_osu_trailer_len(medium->trust.pq[i].set) == 0u) {
                return false;
            }
            if (((medium->trust.roots >> i) & 1u) != 0u &&
                (medium->trust.root_public == NULL ||
                 flash->erase_unit < flash->program_unit + evidence_len(URDOS_OSU_FORMAT_HYBRID, medium->trust.pq[i].set))) {
                return false;
            }
        }
        if (medium->trust.verify == NULL) {
            return false;
        }
    }
    at[0] = medium->slot_at[0];
    len[0] = medium->slot_size;
    at[1] = medium->slot_at[1];
    len[1] = medium->slot_size;
    at[2] = medium->record_at[0];
    len[2] = flash->erase_unit;
    at[3] = medium->record_at[1];
    len[3] = flash->erase_unit;
    at[4] = medium->carry_at;
    len[4] = medium->carry_size;
    for (i = 0u; i < 5u; i++) {
        if (!aligned_unit(flash, at[i], len[i])) {
            return false;
        }
        for (j = 0u; j < i; j++) {
            if (overlap(at[i], len[i], at[j], len[j])) {
                return false;
            }
        }
    }
    /* The header has the slot's first erase units to itself, and the payload at least one unit after them. */
    return medium->payload_at % flash->erase_unit == 0u && medium->payload_at >= URDOS_OSU_HEADER_LEN &&
           medium->payload_at < medium->slot_size;
}

static bool flash_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    const urdos_flash *flash = (const urdos_flash *)ctx;

    return flash->read(flash->ctx, at, out, len);
}

urdos_osu_source urdos_osu_slot(const urdos_osu_medium *medium, uint8_t slot)
{
    urdos_osu_source source;
    uint32_t at = medium->slot_at[slot & 1u];

    source.read = flash_read;
    /* The read function takes the flash itself; the cast drops a const the read never needed. */
    source.ctx = (void *)(uintptr_t)medium->flash;
    source.header_at = at;
    source.payload_at = at + medium->payload_at;
    source.room = medium->slot_size - medium->payload_at;
    source.capacity = source.room;
    return source;
}

static void record_encode(const urdos_osu_record *record, uint8_t out[URDOS_OSU_RECORD_LEN])
{
    memset(out, 0, URDOS_OSU_RECORD_LEN);
    memcpy(out, RECORD_MAGIC, sizeof(RECORD_MAGIC));
    put32(&out[4], record->sequence);
    out[8] = record->state;
    out[9] = record->outcome;
    out[10] = record->verdict;
    out[11] = record->present;
    put32(&out[12], record->floor);
    out[16] = record->active;
    out[17] = record->tries;
    out[18] = record->reset;
    out[19] = record->flags;
    memcpy(&out[20], record->version, URDOS_OSU_VERSION_LEN);
    memcpy(&out[23], record->previous, URDOS_OSU_VERSION_LEN);
    out[26] = record->key;
    put32(&out[28], record->rollback);
    memcpy(&out[32], record->hash, URDOS_SHA256_LEN);
    memcpy(&out[64], record->before, URDOS_SHA256_LEN);
    memcpy(&out[96], record->bound, URDOS_SHA256_LEN);
    put32(&out[128], record->installs);
    memcpy(&out[132], record->root, URDOS_SHA256_LEN);
    put32(&out[164], record->rotations);
    put32(&out[168], record->reset_floor);
    put32(&out[RECORD_CRC_AT], urdos_crc32(0u, out, RECORD_CRC_AT));
}

static bool zero(const uint8_t *p, size_t len)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        if (p[i] != 0u) {
            return false;
        }
    }
    return true;
}

/* One copy, read and held to its magic, its CRC and the values its fields can take. */
static bool record_decode(const uint8_t in[URDOS_OSU_RECORD_LEN], urdos_osu_record *record)
{
    if (memcmp(in, RECORD_MAGIC, sizeof(RECORD_MAGIC)) != 0 || get32(&in[RECORD_CRC_AT]) != urdos_crc32(0u, in, RECORD_CRC_AT) ||
        in[8] >= (uint8_t)URDOS_OSU_STATES || in[9] >= (uint8_t)URDOS_OSU_OUTCOMES || in[10] >= (uint8_t)URDOS_OSU_VERDICTS ||
        in[11] > 1u || in[16] > 1u || in[17] > URDOS_OSU_TRIAL_STARTS || in[18] > (uint8_t)URDOS_OSU_RESET_FACTORY ||
        (in[19] & (uint8_t)~(URDOS_OSU_FLAG_RETAIN | URDOS_OSU_FLAG_DELETE | URDOS_OSU_FLAG_TERMINATE)) != 0u ||
        in[26] > URDOS_OSU_KEY_ROTATED || in[27] != 0u || !zero(&in[172], RECORD_CRC_AT - 172u)) {
        return false;
    }
    memset(record, 0, sizeof(*record));
    record->sequence = get32(&in[4]);
    record->state = in[8];
    record->outcome = in[9];
    record->verdict = in[10];
    record->present = in[11];
    record->floor = get32(&in[12]);
    record->active = in[16];
    record->tries = in[17];
    record->reset = in[18];
    record->flags = in[19];
    memcpy(record->version, &in[20], URDOS_OSU_VERSION_LEN);
    memcpy(record->previous, &in[23], URDOS_OSU_VERSION_LEN);
    record->key = in[26];
    record->rollback = get32(&in[28]);
    memcpy(record->hash, &in[32], URDOS_SHA256_LEN);
    memcpy(record->before, &in[64], URDOS_SHA256_LEN);
    memcpy(record->bound, &in[96], URDOS_SHA256_LEN);
    record->installs = get32(&in[128]);
    memcpy(record->root, &in[132], URDOS_SHA256_LEN);
    record->rotations = get32(&in[164]);
    record->reset_floor = get32(&in[168]);
    return true;
}

/* The copy in force: -1 for none; `record` written for 0 and 1. */
static int record_current(const urdos_osu_medium *medium, urdos_osu_record *record)
{
    uint8_t raw[URDOS_OSU_RECORD_LEN];
    urdos_osu_record copies[2];
    bool valid[2];
    int i;

    memset(copies, 0, sizeof(copies));
    for (i = 0; i < 2; i++) {
        valid[i] = medium->flash->read(medium->flash->ctx, medium->record_at[i], raw, sizeof(raw)) && record_decode(raw, &copies[i]);
    }
    if (valid[0] && (!valid[1] || copies[0].sequence >= copies[1].sequence)) {
        *record = copies[0];
        return 0;
    }
    if (valid[1]) {
        *record = copies[1];
        return 1;
    }
    return -1;
}

bool urdos_osu_record_read(const urdos_osu_medium *medium, urdos_osu_record *record)
{
    if (record_current(medium, record) >= 0) {
        return true;
    }
    memset(record, 0, sizeof(*record));
    return false;
}

/* A stretch of the region's flash: the evidence a copy keeps is made of up to four (urdos_osu_rotate, record_put). */
typedef struct {
    uint32_t at;
    uint32_t len;
} stretch;
#define STRETCHES 4u

/* The rotation a copy keeps, as stretches of the flash: its own evidence, `len` octets after its record; 0 when none. */
static uint32_t kept_evidence(const urdos_osu_medium *medium, int copy, stretch *parts)
{
    const urdos_flash *flash = medium->flash;
    uint32_t at = medium->record_at[copy] + flash->program_unit;
    uint8_t format;
    uint8_t set = 0u;
    uint32_t len;

    if (!flash->read(flash->ctx, at + 8u, &format, 1u) ||
        (format == (uint8_t)URDOS_OSU_FORMAT_HYBRID && !flash->read(flash->ctx, at + EVIDENCE_PQ_AT, &set, 1u))) {
        return 0u;
    }
    /* A copy whose evidence does not read as format 2 keeps what format 1 keeps; evidence_holds judges it. */
    len = (format == (uint8_t)URDOS_OSU_FORMAT_HYBRID) ? evidence_len(format, set) : EVIDENCE_LEN;
    if (len == 0u || len > flash->erase_unit - flash->program_unit) {
        len = EVIDENCE_LEN;
    }
    parts[0].at = at;
    parts[0].len = len;
    return 1u;
}

/*
 * A record into the copy not in force: the rotation it keeps first (`parts`, or the one of the copy in force for a record
 * whose key is the rotated one), a program unit at a time, each read back, then the record's own unit, so that a cut
 * leaves a copy with both or one not in force.
 */
static bool record_put(const urdos_osu_medium *medium, urdos_osu_record *record, const stretch *parts, uint32_t count)
{
    const urdos_flash *flash = medium->flash;
    uint8_t unit[UNIT_MAX];
    uint8_t back[UNIT_MAX];
    stretch kept[STRETCHES];
    urdos_osu_record old = { 0 };
    int current = record_current(medium, &old);
    uint32_t at = medium->record_at[current == 0 ? 1 : 0];
    uint32_t p = flash->program_unit;
    uint32_t total = 0u;
    uint32_t i;

    record->sequence = (current >= 0) ? old.sequence + 1u : 1u;
    if (record->key == (uint8_t)URDOS_OSU_KEY_ROTATED) {
        if (parts == NULL) {
            /* A rotated key with no rotation to keep beside it is no record to write. */
            if (current < 0 || old.key != (uint8_t)URDOS_OSU_KEY_ROTATED) {
                return false;
            }
            count = kept_evidence(medium, current, kept);
            parts = kept;
        }
        for (i = 0u; i < count; i++) {
            total += parts[i].len;
        }
        if (count == 0u || total > flash->erase_unit - p) {
            return false;
        }
    }
    if (!flash->erase(flash->ctx, at)) {
        return false;
    }
    if (record->key == (uint8_t)URDOS_OSU_KEY_ROTATED) {
        uint32_t off;
        uint32_t part = 0u;
        uint32_t in_part = 0u;

        for (off = 0u; off < total; off += p) {
            uint32_t n = (total - off < p) ? total - off : p;
            uint32_t filled = 0u;

            memset(unit, 0xFF, p);
            while (filled < n) {
                uint32_t take = parts[part].len - in_part;

                if (take > n - filled) {
                    take = n - filled;
                }
                if (!flash->read(flash->ctx, parts[part].at + in_part, &unit[filled], take)) {
                    return false;
                }
                filled += take;
                in_part += take;
                if (in_part == parts[part].len) {
                    part++;
                    in_part = 0u;
                }
            }
            if (!flash->program(flash->ctx, at + p + off, unit, p) || !flash->read(flash->ctx, at + p + off, back, n) ||
                memcmp(back, unit, n) != 0) {
                return false;
            }
        }
    }
    memset(unit, 0xFF, p);
    record_encode(record, unit);
    if (!flash->program(flash->ctx, at, unit, p)) {
        return false;
    }
    /* A program that reports success and left a bit as it was is a record not written (tests/flash_model.c). */
    return flash->read(flash->ctx, at, back, URDOS_OSU_RECORD_LEN) && memcmp(back, unit, URDOS_OSU_RECORD_LEN) == 0;
}

bool urdos_osu_record_write(const urdos_osu_medium *medium, urdos_osu_record *record)
{
    return record_put(medium, record, NULL, 0u);
}

/* A buffer as ML-DSA's medium: the root's public key the boot code holds. */
static bool constant_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    memcpy(out, (const uint8_t *)ctx + at, len);
    return true;
}

static bool region_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    const urdos_flash *flash = (const urdos_flash *)ctx;

    return flash->read(flash->ctx, at, out, len);
}

/*
 * The rotation a copy keeps, held to the boot code's root key and to the record; its point, ML-DSA half
 * and named image on success. Format 2: both the root's ECDSA and its ML-DSA signature, the latter under
 * the root's public key the boot code holds, which is first held to the hash the root's key names.
 */
static urdos_osu_verdict evidence_holds(const urdos_osu_medium *medium, const urdos_osu_record *record, int copy,
                                        uint8_t point[URDOS_RSP_PUBLIC_LEN], urdos_osu_pq_key *pq, uint8_t named[URDOS_SHA256_LEN])
{
    const urdos_flash *flash = medium->flash;
    const urdos_osu_trust *trust = &medium->trust;
    uint32_t at = medium->record_at[copy] + flash->program_unit;
    uint8_t ev[EVIDENCE_PQ_AT];
    uint8_t digest[URDOS_SHA256_LEN];
    const uint8_t *order = &ev[URDOS_OSU_HEADER_LEN];
    bool hybrid = trust->pq != NULL;
    uint32_t order_len = hybrid ? URDOS_OSU_ROTATE_HYBRID_LEN : URDOS_OSU_ROTATE_LEN;
    urdos_osu_info info;
    urdos_rsp_verdict signature;

    if (!flash->read(flash->ctx, at, ev, URDOS_OSU_HEADER_LEN + order_len)) {
        return URDOS_OSU_READ;
    }
    /* The header's check takes the boot code's own keys: the signer has to be its root key, the order a rotation. */
    if (urdos_osu_header(ev, trust, hybrid ? 0x00100000u : URDOS_OSU_ROTATE_LEN, &info) != URDOS_OSU_OK ||
        info.flags != URDOS_OSU_FLAG_ROTATE) {
        return URDOS_OSU_FLAGS;
    }
    signature = urdos_rsp_signature_verify(&trust->keys[info.key], ev, URDOS_OSU_SIGNED_LEN, NULL, 0u, &ev[URDOS_OSU_SIGNED_LEN],
                                           URDOS_RSP_SIGNATURE_LEN);
    if (signature == URDOS_RSP_NOT_CHECKED) {
        return URDOS_OSU_CHECK_FAILED;
    }
    if (signature != URDOS_RSP_OK) {
        return URDOS_OSU_SIGNATURE;
    }
    if (hybrid) {
        uint8_t set;
        uint32_t pk_len = urdos_osu_pq_public_len(info.pq_set);
        urdos_pq_verdict verdict;

        if (trust->root_public == NULL || !flash->read(flash->ctx, at + EVIDENCE_PQ_AT, &set, 1u)) {
            return URDOS_OSU_READ;
        }
        if (set != info.pq_set || !urdos_sha256(trust->root_public, pk_len, digest)) {
            return URDOS_OSU_PQ;
        }
        if (!urdos_same_octets(digest, trust->pq[info.key].hash, URDOS_SHA256_LEN)) {
            return URDOS_OSU_PQ;
        }
        verdict = trust->verify(set, constant_read, (void *)(uintptr_t)trust->root_public, 0u, region_read, (void *)(uintptr_t)flash,
                                at + EVIDENCE_PQ_AT + 1u, (const uint8_t *)URDOS_OSU_PQ_CONTEXT, URDOS_OSU_PQ_CONTEXT_LEN, ev,
                                URDOS_OSU_SIGNED_LEN);
        if (verdict == URDOS_PQ_NO_MEMORY) {
            return URDOS_OSU_CHECK_FAILED;
        }
        if (verdict != URDOS_PQ_OK) {
            return (verdict == URDOS_PQ_READ) ? URDOS_OSU_READ : URDOS_OSU_PQ;
        }
    }
    if (!urdos_osu_key_identity(&trust->keys[info.key], hybrid ? &trust->pq[info.key] : NULL, digest)) {
        return URDOS_OSU_CHECK_FAILED;
    }
    if (!urdos_same_octets(digest, record->root, URDOS_SHA256_LEN)) {
        return URDOS_OSU_ROOT;
    }
    if (!urdos_sha256(order, order_len, digest)) {
        return URDOS_OSU_CHECK_FAILED;
    }
    if (!urdos_same_octets(digest, info.hash, URDOS_SHA256_LEN)) {
        return URDOS_OSU_HASH;
    }
    /* The new key's fingerprint: of its point (format 1), or of its point, ML-DSA set and hash (format 2). */
    if (!urdos_sha256(&order[ORDER_POINT_AT], hybrid ? URDOS_OSU_PQ_KEY_LEN : URDOS_RSP_PUBLIC_LEN, digest)) {
        return URDOS_OSU_CHECK_FAILED;
    }
    /* The record says what the order says: this installation, this rotation, this key. */
    if (get32(&order[ORDER_INSTALLS_AT]) != record->installs || get32(&order[ORDER_ROTATION_AT]) != record->rotations ||
        !urdos_same_octets(digest, record->bound, URDOS_SHA256_LEN)) {
        return URDOS_OSU_REPLAY;
    }
    memcpy(point, &order[ORDER_POINT_AT], URDOS_RSP_PUBLIC_LEN);
    memset(pq, 0, sizeof(*pq));
    if (hybrid) {
        pq->set = order[ORDER_POINT_AT + URDOS_RSP_PUBLIC_LEN];
        memcpy(pq->hash, &order[ORDER_POINT_AT + URDOS_RSP_PUBLIC_LEN + 1u], URDOS_SHA256_LEN);
    }
    memcpy(named, &order[ORDER_ID_AT], URDOS_SHA256_LEN);
    return URDOS_OSU_OK;
}

bool urdos_osu_keys_now(const urdos_osu_medium *medium, urdos_osu_keys *keys)
{
    int copy;
    uint8_t digest[URDOS_SHA256_LEN];

    memset(keys, 0, sizeof(*keys));
    if (medium->trust.key_count != 0u) {
        memcpy(keys->keys, medium->trust.keys, medium->trust.key_count * sizeof(keys->keys[0]));
        if (medium->trust.pq != NULL) {
            memcpy(keys->pq, medium->trust.pq, medium->trust.key_count * sizeof(keys->pq[0]));
        }
    }
    keys->trust = medium->trust;
    keys->trust.keys = keys->keys;
    keys->trust.pq = (medium->trust.pq != NULL) ? keys->pq : NULL;
    keys->trust.key_count = URDOS_OSU_TRUST_KEYS;
    copy = record_current(medium, &keys->record);
    if (copy < 0) {
        memset(&keys->record, 0, sizeof(keys->record));
        return true;
    }
    if (keys->record.present == 0u) {
        return true;
    }
    if (keys->record.key < medium->trust.key_count) {
        const urdos_rsp_public_key *key = &medium->trust.keys[keys->record.key];

        if (key->curve == (uint8_t)URDOS_RSP_CURVE_P256) {
            const urdos_osu_pq_key *pq = (medium->trust.pq != NULL) ? &medium->trust.pq[keys->record.key] : NULL;

            if (!urdos_osu_key_identity(key, pq, digest)) {
                return false;
            }
            /* The constant the record names, if it is the bound key (both halves); none otherwise. */
            if (urdos_same_octets(digest, keys->record.bound, URDOS_SHA256_LEN)) {
                keys->keys[URDOS_OSU_KEY_ROTATED] = *key;
                if (pq != NULL) {
                    keys->pq[URDOS_OSU_KEY_ROTATED] = *pq;
                }
            }
        }
        return true;
    }
    if (keys->record.key == (uint8_t)URDOS_OSU_KEY_ROTATED) {
        urdos_osu_verdict verdict =
            evidence_holds(medium, &keys->record, copy, keys->keys[URDOS_OSU_KEY_ROTATED].point, &keys->pq[URDOS_OSU_KEY_ROTATED],
                           keys->named);

        if (verdict == URDOS_OSU_CHECK_FAILED) {
            return false;
        }
        if (verdict == URDOS_OSU_OK) {
            keys->keys[URDOS_OSU_KEY_ROTATED].curve = (uint8_t)URDOS_RSP_CURVE_P256;
            keys->has_named = true;
        } else {
            /* A rotation that does not hold gives no key: what it signed does not run (fail secure). */
            memset(&keys->keys[URDOS_OSU_KEY_ROTATED], 0, sizeof(keys->keys[0]));
            memset(&keys->pq[URDOS_OSU_KEY_ROTATED], 0, sizeof(keys->pq[0]));
            memset(keys->named, 0, sizeof(keys->named));
        }
    }
    return true;
}

bool urdos_osu_wipe(const urdos_flash *flash, uint32_t at, uint32_t len, uint8_t *unit)
{
    uint32_t e = flash->erase_unit;
    uint32_t p = flash->program_unit;
    uint32_t off;
    uint32_t in;
    uint32_t i;

    for (off = 0u; off < len; off += e) {
        bool blank = true;

        for (in = 0u; in < e && blank; in += p) {
            if (!flash->read(flash->ctx, at + off + in, unit, p)) {
                blank = false;
                break;
            }
            for (i = 0u; i < p; i++) {
                if (unit[i] != 0xFFu) {
                    blank = false;
                    break;
                }
            }
        }
        /* A unit that does not read is erased all the same: a wipe never leaves one standing on a guess. */
        if (!blank && !flash->erase(flash->ctx, at + off)) {
            return false;
        }
    }
    return true;
}

/*
 * Whether a check said the image is wrong, as opposed to "could not tell" (the medium did not give the octets, the library
 * had no memory, a layout the check cannot use): only a wrong image is given up for the one before it, never on a guess.
 */
static bool wrong(urdos_osu_verdict verdict)
{
    return verdict != URDOS_OSU_OK && verdict != URDOS_OSU_READ && verdict != URDOS_OSU_CHECK_FAILED && verdict != URDOS_OSU_SHORT;
}

/*
 * An image of a slot as the boot code runs it: its check, then, when an OS is installed, the key it is bound
 * to: the bound operational key, or none for the image a rotation named as running (it runs by its identity).
 */
static urdos_osu_verdict check_slot(const urdos_osu_medium *medium, const urdos_osu_keys *keys, const urdos_osu_record *record,
                                    uint8_t slot, urdos_osu_info *info)
{
    urdos_osu_source source = urdos_osu_slot(medium, slot);
    const uint8_t *named = (record->present != 0u && keys->has_named) ? keys->named : NULL;
    urdos_osu_verdict verdict = urdos_osu_check_named(&source, &keys->trust, record->floor, named, info);

    if (verdict == URDOS_OSU_OK && (info->flags & URDOS_OSU_FLAG_ORDERS) != 0u) {
        /* An order is no firmware: never started. */
        return URDOS_OSU_FLAGS;
    }
    if (verdict == URDOS_OSU_OK && record->present != 0u && memcmp(info->key_id, record->bound, URDOS_SHA256_LEN) != 0 &&
        (named == NULL || memcmp(info->id, named, URDOS_SHA256_LEN) != 0)) {
        return URDOS_OSU_BOUND;
    }
    return verdict;
}

/*
 * The record names `info` as the image running in `slot`, and the floor follows it. Called only for an image that runs
 * confirmed (a first install, one written into the running slot by hand, a fallback, a confirmation): a trial start never
 * raises the floor, so the image before it stays runnable.
 */
static void identify(urdos_osu_record *record, uint8_t slot, const urdos_osu_info *info)
{
    if (memcmp(record->hash, info->id, URDOS_SHA256_LEN) != 0) {
        memcpy(record->previous, record->version, URDOS_OSU_VERSION_LEN);
        memcpy(record->before, record->hash, URDOS_SHA256_LEN);
    }
    record->active = slot;
    memcpy(record->version, info->version, URDOS_OSU_VERSION_LEN);
    memcpy(record->hash, info->id, URDOS_SHA256_LEN);
    record->rollback = info->rollback;
    if (record->floor < info->rollback) {
        record->floor = info->rollback;
    }
}

/* The deletion carried out: both slots, the carry and the store wiped, then the record says no OS is installed. */
static bool delete_all(const urdos_osu_medium *medium, urdos_osu_record *record, uint8_t *unit)
{
    urdos_osu_record next = *record;

    if (!urdos_osu_wipe(medium->flash, medium->slot_at[0], medium->slot_size, unit) ||
        !urdos_osu_wipe(medium->flash, medium->slot_at[1], medium->slot_size, unit) ||
        !urdos_osu_wipe(medium->flash, medium->carry_at, medium->carry_size, unit) ||
        (medium->store != NULL && !urdos_osu_wipe(medium->store, 0u, medium->store->size, unit))) {
        return false;
    }
    /*
     * "completely wiped": nothing of the OS is named any more. What the region keeps is its own: the
     * installations' count (an order never names a later one) and the outcome; the floor and the
     * binding go with the OS, since the next one may come under another key with its own numbering.
     */
    next.state = (uint8_t)URDOS_OSU_STATE_IDLE;
    next.outcome = (uint8_t)URDOS_OSU_OUTCOME_DELETED;
    next.verdict = (uint8_t)URDOS_OSU_OK;
    next.present = 0u;
    next.floor = 0u;
    next.active = 0u;
    next.tries = 0u;
    next.reset = (uint8_t)URDOS_OSU_RESET_NONE;
    next.flags = 0u;
    next.key = 0u;
    next.rollback = 0u;
    next.reset_floor = 0u;
    memset(next.version, 0, sizeof(next.version));
    memset(next.previous, 0, sizeof(next.previous));
    memset(next.hash, 0, sizeof(next.hash));
    memset(next.before, 0, sizeof(next.before));
    memset(next.bound, 0, sizeof(next.bound));
    /* The root goes with the binding; the rotations' number stays with the installations' (an old rotation never fits again). */
    memset(next.root, 0, sizeof(next.root));
    if (!urdos_osu_record_write(medium, &next)) {
        return false;
    }
    *record = next;
    return true;
}

/* Whether both copies are valid records of a TERMINATED card. */
static bool both_terminated(const urdos_osu_medium *medium)
{
    uint8_t raw[URDOS_OSU_RECORD_LEN];
    urdos_osu_record copy;
    unsigned i;

    for (i = 0u; i < 2u; i++) {
        if (!medium->flash->read(medium->flash->ctx, medium->record_at[i], raw, sizeof(raw)) || !record_decode(raw, &copy) ||
            copy.outcome != (uint8_t)URDOS_OSU_OUTCOME_TERMINATED || copy.present != 0u || copy.state != (uint8_t)URDOS_OSU_STATE_IDLE) {
            return false;
        }
    }
    return true;
}

/*
 * A TERMINATED card (the marker is in the life-cycle unit, written first): the carry (the private keys it may
 * hold) wiped, the store wiped and the unit's record of it written, both slots wiped, then both copies of the
 * record say TERMINATED with nothing of the OS named. Carried on at every start; true when all of it stands.
 */
static bool terminated(const urdos_osu_medium *medium, urdos_osu_record *record, uint8_t *unit)
{
    urdos_osu_record next = *record;
    unsigned i;

    if (!urdos_osu_wipe(medium->flash, medium->carry_at, medium->carry_size, unit)) {
        return false;
    }
    /*
     * The store, with the unit's record of its wipe. A record a cut left half programmed is never programmed again
     * (urdos_lc_wipe): the store is wiped all the same and the rest carried on; the marker alone says TERMINATED.
     */
    if (medium->store != NULL && (medium->lifecycle == NULL || !urdos_lc_wipe(medium->lifecycle, medium->store)) &&
        !urdos_osu_wipe(medium->store, 0u, medium->store->size, unit)) {
        return false;
    }
    if (!urdos_osu_wipe(medium->flash, medium->slot_at[0], medium->slot_size, unit) ||
        !urdos_osu_wipe(medium->flash, medium->slot_at[1], medium->slot_size, unit)) {
        return false;
    }
    next.state = (uint8_t)URDOS_OSU_STATE_IDLE;
    next.outcome = (uint8_t)URDOS_OSU_OUTCOME_TERMINATED;
    next.verdict = (uint8_t)URDOS_OSU_OK;
    next.present = 0u;
    next.floor = 0u;
    next.active = 0u;
    next.tries = 0u;
    next.reset = (uint8_t)URDOS_OSU_RESET_NONE;
    next.flags = 0u;
    next.key = 0u;
    next.rollback = 0u;
    next.reset_floor = 0u;
    memset(next.version, 0, sizeof(next.version));
    memset(next.previous, 0, sizeof(next.previous));
    memset(next.hash, 0, sizeof(next.hash));
    memset(next.before, 0, sizeof(next.before));
    memset(next.bound, 0, sizeof(next.bound));
    memset(next.root, 0, sizeof(next.root));
    /* Both copies, so that neither an older copy nor the unit alone stands for the card's state. */
    for (i = 0u; i < 2u && !both_terminated(medium); i++) {
        if (!urdos_osu_record_write(medium, &next)) {
            return false;
        }
    }
    *record = next;
    return both_terminated(medium);
}

/* The order in a slot, its first URDOS_OSU_ORDER_LEN octets (every order's: the EID, the image, the installation). */
static bool read_order(const urdos_osu_medium *medium, uint8_t slot, uint8_t order[URDOS_OSU_ORDER_LEN])
{
    urdos_osu_source source = urdos_osu_slot(medium, slot);

    return source.read(source.ctx, source.payload_at, order, URDOS_OSU_ORDER_LEN);
}

/*
 * An armed image decided: started on trial, a deletion begun, a terminate's marker written, or refused. The record is
 * written (a terminate's by the TERMINATED card's carrying on, urdos_osu_boot); false when it was not.
 */
static bool decide_armed(const urdos_osu_medium *medium, const urdos_osu_keys *keys, urdos_osu_record *record)
{
    urdos_osu_record next = *record;
    uint8_t other = (uint8_t)(record->active ^ 1u);
    uint8_t order[URDOS_OSU_ORDER_LEN];
    urdos_osu_info info;
    urdos_osu_source source = urdos_osu_slot(medium, other);
    /* An armed image is held to the operational key alone: the image a rotation named runs, it is never armed. */
    urdos_osu_verdict verdict = urdos_osu_check(&source, &keys->trust, record->floor, &info);

    if (verdict == URDOS_OSU_OK && info.flags == URDOS_OSU_FLAG_ROTATE) {
        /* A rotation is the loader's to take at once; one armed was not armed by the loader. */
        verdict = URDOS_OSU_FLAGS;
    } else if (verdict == URDOS_OSU_OK && (info.flags & URDOS_OSU_FLAG_ORDERS) != 0u) {
        /* The boot code has no store mounted: the EID in the order was held to the card's by the loader. */
        verdict = read_order(medium, other, order) ? urdos_osu_admit(record, &info, order) : URDOS_OSU_READ;
        if (verdict == URDOS_OSU_OK && info.flags == URDOS_OSU_FLAG_TERMINATE) {
            if (medium->lifecycle == NULL) {
                verdict = URDOS_OSU_LIFECYCLE;
            } else {
                /*
                 * The marker first, the one step that makes the card TERMINATED for good; urdos_osu_boot then carries
                 * the wipe and the record on. Not written: the record still says pending, the next start again.
                 */
                return urdos_lc_terminate(medium->lifecycle);
            }
        }
    } else if (verdict == URDOS_OSU_OK) {
        verdict = urdos_osu_admit(record, &info, NULL);
        /* The carry an update without RETAIN resets the store from has to be whole before anything is started. */
        if (verdict == URDOS_OSU_OK && (info.flags & URDOS_OSU_FLAG_RETAIN) == 0u && !urdos_osu_carry_valid(medium)) {
            verdict = URDOS_OSU_WRITE;
        }
    }
    next.flags = 0u;
    next.verdict = (uint8_t)verdict;
    if (verdict != URDOS_OSU_OK) {
        next.state = (uint8_t)URDOS_OSU_STATE_IDLE;
        next.outcome = (uint8_t)URDOS_OSU_OUTCOME_REFUSED;
    } else if ((info.flags & URDOS_OSU_FLAG_DELETE) != 0u) {
        /* From this write on the OS never runs again: the wipe is carried on at every start until it ends. */
        next.state = (uint8_t)URDOS_OSU_STATE_DELETING;
    } else {
        next.state = (uint8_t)URDOS_OSU_STATE_TRIAL;
        next.tries = 0u;
        /* An update ends in a factory reset, owed from here whichever image runs next. */
        next.reset = ((info.flags & URDOS_OSU_FLAG_RETAIN) != 0u) ? (uint8_t)URDOS_OSU_RESET_NONE : (uint8_t)URDOS_OSU_RESET_FACTORY;
        /*
         * The reset's rollback version recorded as its trial is decided, in the write that makes the reset
         * owed, so that the same image, confirmed or reverted, never resets the card again (urdos_osu_admit).
         */
        if (next.reset == (uint8_t)URDOS_OSU_RESET_FACTORY) {
            next.reset_floor = info.rollback;
        }
    }
    if (!urdos_osu_record_write(medium, &next)) {
        return false;
    }
    *record = next;
    return true;
}

/* The fingerprint of the boot code's root key, all zeroes for none; false when the library could not tell. */
static bool root_of(const urdos_osu_medium *medium, uint8_t root[URDOS_SHA256_LEN])
{
    size_t i;

    memset(root, 0, URDOS_SHA256_LEN);
    for (i = 0u; i < medium->trust.key_count; i++) {
        if (((medium->trust.roots >> i) & 1u) != 0u && medium->trust.keys[i].curve == (uint8_t)URDOS_RSP_CURVE_P256) {
            return urdos_osu_key_identity(&medium->trust.keys[i], (medium->trust.pq != NULL) ? &medium->trust.pq[i] : NULL, root);
        }
    }
    return true;
}

/* The answer of a TERMINATED card: nothing runs, its wipe and record carried on (urdos_osu_boot). */
static urdos_osu_boot_result end_terminated(const urdos_osu_medium *medium, uint8_t *unit, urdos_osu_boot_result result)
{
    urdos_osu_record record;

    (void)urdos_osu_record_read(medium, &record);
    (void)terminated(medium, &record, unit);
    (void)urdos_osu_record_read(medium, &result.record);
    result.answer = URDOS_OSU_BOOT_NONE;
    result.terminated = true;
    result.exec = URDOS_OSU_TERMINATED;
    memset(&result.info, 0, sizeof(result.info));
    return result;
}

urdos_osu_boot_result urdos_osu_boot(const urdos_osu_medium *medium, uint8_t *unit, size_t unit_len)
{
    urdos_osu_boot_result result;
    urdos_osu_record record;
    urdos_osu_keys keys;
    urdos_osu_info info;
    uint8_t slot;

    memset(&result, 0, sizeof(result));
    result.answer = URDOS_OSU_BOOT_NONE;
    result.exec = URDOS_OSU_READ;
    if (!urdos_osu_medium_valid(medium) || unit == NULL || unit_len < medium->flash->program_unit ||
        (medium->store != NULL && unit_len < medium->store->program_unit)) {
        return result;
    }
    /*
     * A TERMINATED card, by its life-cycle unit, comes before anything the record says (a record
     * erased by hand is no way back); nothing starts and no order is taken, its wipe is carried on.
     */
    if (urdos_lc_terminated(medium->lifecycle)) {
        return end_terminated(medium, unit, result);
    }
    if (!urdos_osu_keys_now(medium, &keys)) {
        /* The crypto library could not tell: nothing is decided and nothing runs on a guess. */
        result.exec = URDOS_OSU_CHECK_FAILED;
        return result;
    }
    record = keys.record;
    /* A record that says TERMINATED with a unit that does not (erased by hand): the unit is marked again, nothing runs. */
    if (record.outcome == (uint8_t)URDOS_OSU_OUTCOME_TERMINATED) {
        if (medium->lifecycle != NULL) {
            (void)urdos_lc_terminate(medium->lifecycle);
        }
        return end_terminated(medium, unit, result);
    }

    /* An update or an order the loader armed: checked again here, since the slot is flash anyone with the chip can write. */
    if (record.state == (uint8_t)URDOS_OSU_STATE_PENDING) {
        /* Not written: the record still says pending, the next start decides again, and the running image runs meanwhile. */
        (void)decide_armed(medium, &keys, &record);
        if (medium->lifecycle != NULL && urdos_lc_terminated(medium->lifecycle)) {
            return end_terminated(medium, unit, result);
        }
    }
    if (record.state == (uint8_t)URDOS_OSU_STATE_DELETING) {
        if (!delete_all(medium, &record, unit)) {
            /* Carried on at the next start; nothing of the OS runs meanwhile. */
            result.record = record;
            return result;
        }
        /* No OS any more: no operational key either. */
        memset(&keys.keys[URDOS_OSU_KEY_ROTATED], 0, sizeof(keys.keys[0]));
        keys.has_named = false;
    }

    /* A trial: started again while it has starts left and passes, each start counted before it is made. */
    if (record.state == (uint8_t)URDOS_OSU_STATE_TRIAL) {
        urdos_osu_record next = record;
        uint8_t other = (uint8_t)(record.active ^ 1u);
        urdos_osu_verdict verdict = URDOS_OSU_OK;

        if (record.tries < URDOS_OSU_TRIAL_STARTS) {
            verdict = check_slot(medium, &keys, &record, other, &info);
            if (verdict == URDOS_OSU_OK) {
                next.tries = (uint8_t)(record.tries + 1u);
                if (urdos_osu_record_write(medium, &next)) {
                    result.answer = URDOS_OSU_BOOT_RUN;
                    result.slot = other;
                    result.trial = true;
                    result.info = info;
                    result.exec = verdict;
                    result.record = next;
                    return result;
                }
                /* A start that cannot be counted is not made: the image before it runs, the trial waits. */
                verdict = URDOS_OSU_WRITE;
            }
        }
        if (verdict != URDOS_OSU_WRITE) {
            /* Its starts spent, or the image no longer passes: back to the image before it. */
            next.state = (uint8_t)URDOS_OSU_STATE_IDLE;
            next.tries = 0u;
            next.outcome = (uint8_t)URDOS_OSU_OUTCOME_REVERTED;
            next.verdict = (uint8_t)verdict;
            if (urdos_osu_record_write(medium, &next)) {
                record = next;
            }
        }
    }

    if (record.present == 0u) {
        /* No OS installed: the first image that passes is installed under its key; with one installed, its key alone counts. */
        for (slot = 0u; slot < 2u; slot++) {
            result.exec = check_slot(medium, &keys, &record, slot, &info);
            if (result.exec == URDOS_OSU_OK) {
                urdos_osu_record next = record;

                next.present = 1u;
                memcpy(next.bound, info.key_id, URDOS_SHA256_LEN);
                next.key = info.key;
                /* The first install binds both tiers, its signer and the root key the boot code holds. */
                if (!root_of(medium, next.root)) {
                    result.exec = URDOS_OSU_CHECK_FAILED;
                    break;
                }
                next.reset_floor = 0u;
                next.installs = record.installs + 1u;
                next.outcome = (uint8_t)URDOS_OSU_OUTCOME_INSTALLED;
                next.verdict = (uint8_t)URDOS_OSU_OK;
                next.state = (uint8_t)URDOS_OSU_STATE_IDLE;
                memset(next.hash, 0, sizeof(next.hash));
                identify(&next, slot, &info);
                memset(next.before, 0, sizeof(next.before));
                memset(next.previous, 0, sizeof(next.previous));
                /* Not written: the image runs all the same and is bound at the next start; its loader takes nothing meanwhile. */
                if (urdos_osu_record_write(medium, &next)) {
                    record = next;
                }
                result.answer = URDOS_OSU_BOOT_RUN;
                result.slot = slot;
                result.info = info;
                break;
            }
        }
        if (result.answer != URDOS_OSU_BOOT_RUN) {
            memset(&result.info, 0, sizeof(result.info));
            result.exec = check_slot(medium, &keys, &record, 0u, &info);
        }
        result.record = record;
        return result;
    }

    slot = record.active;
    result.exec = check_slot(medium, &keys, &record, slot, &info);
    if (result.exec == URDOS_OSU_OK && memcmp(info.id, record.hash, URDOS_SHA256_LEN) != 0 && record.state != (uint8_t)URDOS_OSU_STATE_PENDING) {
        /* Another image than the one the record names, in the running slot under the bound key: written there by hand. */
        urdos_osu_record next = record;

        identify(&next, slot, &info);
        if (urdos_osu_record_write(medium, &next)) {
            record = next;
        }
    }
    if (wrong(result.exec) && record.state == (uint8_t)URDOS_OSU_STATE_IDLE) {
        uint8_t other = (uint8_t)(slot ^ 1u);
        urdos_osu_verdict verdict = check_slot(medium, &keys, &record, other, &info);

        /*
         * The running image is wrong (damaged, below the floor, under another key), and the other slot still holds the
         * very image the record names as the one before it: that one runs, held to the floor like any other. Never another
         * image: one the loader refused, or half an update, is not run by this path.
         */
        if (verdict == URDOS_OSU_OK && memcmp(info.id, record.before, URDOS_SHA256_LEN) == 0) {
            urdos_osu_record next = record;

            next.outcome = (uint8_t)URDOS_OSU_OUTCOME_FALLBACK;
            next.verdict = (uint8_t)result.exec;
            memset(next.hash, 0, sizeof(next.hash));
            identify(&next, other, &info);
            memset(next.before, 0, sizeof(next.before));
            if (urdos_osu_record_write(medium, &next)) {
                record = next;
            }
            slot = other;
            result.exec = verdict;
        }
    }
    if (result.exec == URDOS_OSU_OK) {
        result.answer = URDOS_OSU_BOOT_RUN;
        result.slot = slot;
        result.info = info;
    } else {
        memset(&result.info, 0, sizeof(result.info));
    }
    result.record = record;
    return result;
}

bool urdos_osu_confirm(const urdos_osu_medium *medium, uint8_t running)
{
    urdos_osu_keys keys;
    urdos_osu_record record;
    urdos_osu_record next;
    urdos_osu_info info;
    uint8_t other;

    if (!urdos_osu_record_read(medium, &record) || record.state != (uint8_t)URDOS_OSU_STATE_TRIAL) {
        return true;
    }
    if (!urdos_osu_keys_now(medium, &keys)) {
        return false;
    }
    /* A factory reset it owes comes first: the new OS is confirmed on the store it is to run on. */
    if (record.reset != (uint8_t)URDOS_OSU_RESET_NONE) {
        return false;
    }
    other = (uint8_t)(record.active ^ 1u);
    /* The image before the trial does not confirm it: only the image the trial started does. */
    if (running != other) {
        return false;
    }
    if (check_slot(medium, &keys, &record, other, &info) != URDOS_OSU_OK) {
        return false;
    }
    next = record;
    identify(&next, other, &info);
    next.state = (uint8_t)URDOS_OSU_STATE_IDLE;
    next.tries = 0u;
    next.outcome = (uint8_t)URDOS_OSU_OUTCOME_INSTALLED;
    next.verdict = (uint8_t)URDOS_OSU_OK;
    return urdos_osu_record_write(medium, &next);
}

bool urdos_osu_rotate(const urdos_osu_medium *medium, uint8_t slot)
{
    urdos_osu_source source = urdos_osu_slot(medium, slot);
    urdos_osu_record next;
    uint8_t ev[EVIDENCE_PQ_AT];
    const uint8_t *order = &ev[URDOS_OSU_HEADER_LEN];
    bool hybrid = medium->trust.pq != NULL;
    uint32_t order_len = hybrid ? URDOS_OSU_ROTATE_HYBRID_LEN : URDOS_OSU_ROTATE_LEN;
    stretch parts[STRETCHES];
    uint32_t count = 2u;

    if (!urdos_osu_record_read(medium, &next) || next.present == 0u ||
        !source.read(source.ctx, source.header_at, ev, URDOS_OSU_HEADER_LEN) ||
        !source.read(source.ctx, source.payload_at, &ev[URDOS_OSU_HEADER_LEN], order_len) || ev[11] != URDOS_OSU_FLAG_ROTATE ||
        !urdos_sha256(&order[ORDER_POINT_AT], hybrid ? URDOS_OSU_PQ_KEY_LEN : URDOS_RSP_PUBLIC_LEN, next.bound)) {
        return false;
    }
    /* What the copy keeps: the header and the order, and for format 2 the trailer's set and signature, not its key. */
    parts[0].at = source.header_at;
    parts[0].len = URDOS_OSU_HEADER_LEN;
    parts[1].at = source.payload_at;
    parts[1].len = order_len;
    if (hybrid) {
        uint8_t set;

        if (!source.read(source.ctx, source.payload_at + order_len, &set, 1u) || urdos_osu_trailer_len(set) == 0u) {
            return false;
        }
        parts[2].at = source.payload_at + order_len;
        parts[2].len = 1u;
        parts[3].at = source.payload_at + order_len + 1u + urdos_osu_pq_public_len(set);
        parts[3].len = urdos_osu_trailer_len(set) - 1u - urdos_osu_pq_public_len(set);
        count = 4u;
    }
    next.key = (uint8_t)URDOS_OSU_KEY_ROTATED;
    next.rotations = get32(&order[ORDER_ROTATION_AT]);
    /* The image before the running one lay in the slot the order was loaded into: it is gone. */
    memset(next.before, 0, sizeof(next.before));
    return record_put(medium, &next, parts, count);
}
