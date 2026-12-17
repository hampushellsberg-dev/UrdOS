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
 * UrdOS: the life of the installed card OS under the board's boot code (urdos/osupdate.h).
 *
 * Every OS image is signed. Once the first one is installed, the same key is required to update or to delete
 * it. An update resets the card to its factory state and a delete wipes it whole; a new OS is installed only
 * while there is none. The reset keeps the EID with its keys and certificates and sets every counter back to
 * 0. An update whose order carries the RETAIN flag keeps the profiles and what belongs to
 * them.
 *
 * Here: which armed image is taken (urdos_osu_admit, the boot code's and the loader's one rule), and the factory reset an
 * update without the RETAIN flag owes. The reset keeps what URDOS_OSU_RESET_ROWS keeps by putting it aside in the region's
 * carry before the update is armed (the old OS, which has the store mounted) and putting it back on a store wiped whole
 * and formatted again (the OS that starts next, before its card answers anything). Wiping whole rather than deleting
 * piece by piece makes "everything the OS made" a statement about what is not in the carry, which the tests enumerate:
 * every profile, domain, applet, key set, area, file of a module, counter and the seed are gone because nothing names them.
 */
#include <string.h>

#include "urdos/crypto.h"
#include "urdos/ecasd.h"
#include "urdos/osupdate.h"
#include "urdos/platform.h"
#include "urdos/rsp_pki.h"
#include "urdos/sd.h"
#include "urdos/sd_isdr.h"
#include "urdos/store.h"
#include "urdos/wipe.h"

/* Every item of the platform is classed: the rows are URDOS_PLATFORM_ITEMS' in their order (held by tests/test_osupdate.c). */
#define URDOS_OSU_ROW_COUNT(name, item, keep, why) +1
_Static_assert((0 URDOS_OSU_RESET_ROWS(URDOS_OSU_ROW_COUNT)) == (int)URDOS_PLATFORM_ITEM_COUNT,
               "every item of urdos/platform.h has its row in URDOS_OSU_RESET_ROWS");
#undef URDOS_OSU_ROW_COUNT

static const uint8_t ROW_KEEP[] = {
#define X(name, item, keep, why) (keep),
    URDOS_OSU_RESET_ROWS(X)
#undef X
};
static const uint8_t ROW_ITEM[] = {
#define X(name, item, keep, why) (uint8_t)(item),
    URDOS_OSU_RESET_ROWS(X)
#undef X
};
static const uint16_t ITEM_FID[] = {
#define X(name, fid, most) (fid),
    URDOS_PLATFORM_ITEMS(X)
#undef X
};
static const uint16_t ITEM_MOST[] = {
#define X(name, fid, most) (uint16_t)(most),
    URDOS_PLATFORM_ITEMS(X)
#undef X
};

static uint32_t be32_at(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}


urdos_osu_verdict urdos_osu_admit(const urdos_osu_record *record, const urdos_osu_info *info, const uint8_t *order)
{
    uint8_t digest[URDOS_SHA256_LEN];

    if (record->present == 0u) {
        return URDOS_OSU_NO_OS;
    }
    if (record->state == (uint8_t)URDOS_OSU_STATE_TRIAL) {
        return URDOS_OSU_UNCONFIRMED;
    }
    /* An image the check passed by a rotation's naming (urdos_osu_check_named) is signed by no key that admits anything. */
    if (info->named) {
        return URDOS_OSU_BOUND;
    }
    if (info->flags == URDOS_OSU_FLAG_ROTATE) {
        /* A rotation is the bound root's, and never makes the root the operational key. */
        /* A record with no root bound (0) matches no signer: key_id is a SHA-256. */
        if (memcmp(info->key_id, record->root, URDOS_SHA256_LEN) != 0) {
            return URDOS_OSU_ROOT;
        }
        if (order == NULL) {
            return URDOS_OSU_REPLAY;
        }
        /* The new key's fingerprint (urdos_osu_key_identity): of its point, and for format 2 its ML-DSA half too. */
        if (!urdos_sha256(&order[URDOS_OSU_ORDER_LEN + 4u],
                          (info->format == (uint8_t)URDOS_OSU_FORMAT_HYBRID) ? URDOS_OSU_PQ_KEY_LEN : URDOS_RSP_PUBLIC_LEN, digest)) {
            return URDOS_OSU_CHECK_FAILED;
        }
        if (memcmp(digest, record->root, URDOS_SHA256_LEN) == 0) {
            return URDOS_OSU_ROOT;
        }
        /* Its own number above every rotation taken, for the running image and this installation: never taken twice. */
        if (memcmp(&order[URDOS_OSU_EID_LEN], record->hash, URDOS_SHA256_LEN) != 0 ||
            be32_at(&order[URDOS_OSU_EID_LEN + URDOS_SHA256_LEN]) != record->installs) {
            return URDOS_OSU_REPLAY;
        }
        return (be32_at(&order[URDOS_OSU_ORDER_LEN]) > record->rotations) ? URDOS_OSU_OK : URDOS_OSU_REPLAY;
    }
    /* The root signs rotations alone (the header's check holds the boot code's root indexes to it too). */
    if (memcmp(info->key_id, record->root, URDOS_SHA256_LEN) == 0) {
        return URDOS_OSU_ROOT;
    }
    /* "it shall require the same key to be deleted or updated": the operational key it authorised. */
    if (memcmp(info->key_id, record->bound, URDOS_SHA256_LEN) != 0) {
        return URDOS_OSU_BOUND;
    }
    if ((info->flags & URDOS_OSU_FLAG_ORDERS) != 0u) {
        if (order == NULL) {
            return URDOS_OSU_REPLAY;
        }
        return (memcmp(&order[URDOS_OSU_EID_LEN], record->hash, URDOS_SHA256_LEN) == 0 &&
                be32_at(&order[URDOS_OSU_EID_LEN + URDOS_SHA256_LEN]) == record->installs)
                   ? URDOS_OSU_OK
                   : URDOS_OSU_REPLAY;
    }
    /*
     * An update that resets the card raises the rollback version above the running image's, so that
     * a signed image, which anyone may send, resets a card once at most; one that keeps the
     * profiles may be the running image again, so that a card in the field can be flashed anew.
     */
    if ((info->flags & URDOS_OSU_FLAG_RETAIN) == 0u && (info->rollback <= record->rollback || info->rollback <= record->reset_floor)) {
        return URDOS_OSU_REPLAY;
    }
    return URDOS_OSU_OK;
}

/* ---- the carry ---- */

/*
 * The carry, in the region at carry_at: a header of one program unit, written last, then the entries from the next
 * program unit on. Header: "UOSC", 1, three octets 0, the entries' length and their CRC-32, big-endian. Entry: a tag of two
 * octets, a length of two, the value. Tags: an item's file identifier ('70xx', URDOS_PLATFORM_ITEMS), so that the carry
 * reads the same whatever order a later OS gives its items; TAG_SHAPE, TAG_SEED, and TAG_KEY plus the curve.
 */
static const uint8_t CARRY_MAGIC[4] = { 'U', 'O', 'S', 'C' };
#define CARRY_VERSION 1u
#define TAG_SHAPE 0x0001u
#define TAG_SEED 0x0002u
#define TAG_KEY 0x0100u
#define SHAPE_LEN 12u

typedef struct {
    const urdos_flash *flash;
    uint32_t base;
    uint32_t at;    /* offset of the next octet from base */
    uint32_t limit; /* the carry's size */
    uint8_t unit[URDOS_STORE_PAGE_MAX];
    uint32_t fill;
    uint32_t crc;
    bool ok;
} carry_out;

static void carry_flush(carry_out *out)
{
    uint32_t p = out->flash->program_unit;

    if (out->fill == 0u) {
        return;
    }
    memset(&out->unit[out->fill], 0xFF, p - out->fill);
    out->ok = out->ok && out->flash->program(out->flash->ctx, out->base + out->at - out->fill, out->unit, p);
    out->fill = 0u;
}

static void carry_put(carry_out *out, const uint8_t *data, size_t len)
{
    uint32_t p = out->flash->program_unit;
    size_t i;

    if (len > out->limit - out->at) {
        out->ok = false;
        return;
    }
    out->crc = urdos_crc32(out->crc, data, len);
    for (i = 0u; i < len; i++) {
        out->unit[out->fill++] = data[i];
        out->at++;
        if (out->fill == p) {
            carry_flush(out);
        }
    }
}

static void carry_entry(carry_out *out, uint16_t tag, const uint8_t *value, size_t len)
{
    uint8_t head[4];

    head[0] = (uint8_t)(tag >> 8);
    head[1] = (uint8_t)tag;
    head[2] = (uint8_t)(len >> 8);
    head[3] = (uint8_t)len;
    carry_put(out, head, sizeof(head));
    carry_put(out, value, len);
}

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

bool urdos_osu_carry_write(const urdos_osu_medium *medium, const urdos_platform *platform, const uint8_t seed[32], uint8_t *scratch)
{
    carry_out out;
    const urdos_flash *flash = medium->flash;
    uint32_t p = flash->program_unit;
    uint8_t shape[SHAPE_LEN];
    uint8_t back[64];
    uint32_t at;
    size_t len;
    unsigned row;
    uint8_t curve;

    if (platform == NULL || !platform->mounted || medium->carry_size <= p || medium->carry_size > URDOS_OSU_CARRY_MAX + p) {
        return false;
    }
    /* Erased first: a carry cut short has no header and is no carry. */
    for (at = 0u; at < medium->carry_size; at += flash->erase_unit) {
        if (!flash->erase(flash->ctx, medium->carry_at + at)) {
            return false;
        }
    }
    memset(&out, 0, sizeof(out));
    out.flash = flash;
    out.base = medium->carry_at;
    out.at = p;
    out.limit = medium->carry_size;
    out.ok = true;
    put16(&shape[0], platform->shape.room);
    put16(&shape[2], platform->shape.first);
    put16(&shape[4], platform->shape.nodes);
    put16(&shape[6], platform->shape.objects);
    put16(&shape[8], platform->shape.slots);
    put16(&shape[10], platform->shape.reserve);
    carry_entry(&out, TAG_SHAPE, shape, sizeof(shape));
    carry_entry(&out, TAG_SEED, seed, 32u);
    for (row = 0u; row < sizeof(ROW_ITEM); row++) {
        if (ROW_KEEP[row] != URDOS_OSU_KEEP) {
            continue;
        }
        /* An item longer than the scratch would read as absent and be lost: refused instead. */
        if (ITEM_MOST[ROW_ITEM[row]] > URDOS_OSU_SCRATCH) {
            return false;
        }
        if (urdos_platform_get(platform, (urdos_platform_item)ROW_ITEM[row], scratch, URDOS_OSU_SCRATCH, &len)) {
            carry_entry(&out, ITEM_FID[ROW_ITEM[row]], scratch, len);
        }
    }
    /* SK.EUICC.ECDSA of each curve the card holds one for ("Eid with keys and certs"). */
    for (curve = 1u; curve < (uint8_t)URDOS_RSP_CURVE_END; curve++) {
        if (urdos_platform_key_get(platform, curve, scratch)) {
            carry_entry(&out, (uint16_t)(TAG_KEY + curve), scratch, URDOS_PLATFORM_KEY_LEN);
        }
    }
    urdos_wipe(scratch, URDOS_PLATFORM_KEY_LEN);
    carry_flush(&out);
    urdos_wipe(out.unit, sizeof(out.unit));
    if (!out.ok) {
        return false;
    }
    /* The header last, in a program unit of its own. */
    memset(out.unit, 0xFF, p);
    memcpy(out.unit, CARRY_MAGIC, sizeof(CARRY_MAGIC));
    out.unit[4] = CARRY_VERSION;
    out.unit[5] = 0u;
    out.unit[6] = 0u;
    out.unit[7] = 0u;
    out.unit[8] = (uint8_t)((out.at - p) >> 24);
    out.unit[9] = (uint8_t)((out.at - p) >> 16);
    out.unit[10] = (uint8_t)((out.at - p) >> 8);
    out.unit[11] = (uint8_t)(out.at - p);
    out.unit[12] = (uint8_t)(out.crc >> 24);
    out.unit[13] = (uint8_t)(out.crc >> 16);
    out.unit[14] = (uint8_t)(out.crc >> 8);
    out.unit[15] = (uint8_t)out.crc;
    if (!flash->program(flash->ctx, medium->carry_at, out.unit, p) || !flash->read(flash->ctx, medium->carry_at, back, 16u) ||
        memcmp(back, out.unit, 16u) != 0) {
        return false;
    }
    /* Read back whole: a program that left a bit is no carry (tests/flash_model.c). */
    return urdos_osu_carry_valid(medium);
}

/* The entries' length when the header is the carry's, else 0 (an empty carry has the two entries at least). */
static uint32_t carry_length(const urdos_osu_medium *medium, uint32_t *crc)
{
    const urdos_flash *flash = medium->flash;
    uint8_t head[16];
    uint32_t len;

    if (!flash->read(flash->ctx, medium->carry_at, head, sizeof(head)) || memcmp(head, CARRY_MAGIC, sizeof(CARRY_MAGIC)) != 0 ||
        head[4] != CARRY_VERSION || head[5] != 0u || head[6] != 0u || head[7] != 0u) {
        return 0u;
    }
    len = get32(&head[8]);
    *crc = get32(&head[12]);
    return (len >= 8u && len <= medium->carry_size - flash->program_unit) ? len : 0u;
}

bool urdos_osu_carry_valid(const urdos_osu_medium *medium)
{
    const urdos_flash *flash = medium->flash;
    uint8_t chunk[64];
    uint32_t want = 0u;
    uint32_t len = carry_length(medium, &want);
    uint32_t crc = 0u;
    uint32_t at;

    if (len == 0u) {
        return false;
    }
    for (at = 0u; at < len; at += (uint32_t)sizeof(chunk)) {
        uint32_t n = (len - at < (uint32_t)sizeof(chunk)) ? len - at : (uint32_t)sizeof(chunk);

        if (!flash->read(flash->ctx, medium->carry_at + flash->program_unit + at, chunk, n)) {
            return false;
        }
        crc = urdos_crc32(crc, chunk, n);
    }
    return crc == want;
}

bool urdos_osu_reset_owed(const urdos_osu_medium *medium)
{
    urdos_osu_record record;

    return urdos_osu_record_read(medium, &record) && record.reset != (uint8_t)URDOS_OSU_RESET_NONE;
}

/* An item's index by its file identifier; URDOS_PLATFORM_ITEM_COUNT for none. */
static unsigned item_of(uint16_t fid)
{
    unsigned i;

    for (i = 0u; i < (unsigned)URDOS_PLATFORM_ITEM_COUNT; i++) {
        if (ITEM_FID[i] == fid) {
            return i;
        }
    }
    return (unsigned)URDOS_PLATFORM_ITEM_COUNT;
}

/* An item's class, by the row that names it; GONE for an item no row names (none: the assertion above). */
static uint8_t keep_of(unsigned item)
{
    unsigned row;

    for (row = 0u; row < sizeof(ROW_ITEM); row++) {
        if (ROW_ITEM[row] == item) {
            return ROW_KEEP[row];
        }
    }
    return URDOS_OSU_GONE;
}

/* The carried entries put on the platform, in the transaction that is open. */
static bool put_back(const urdos_osu_medium *medium, urdos_platform *platform, uint8_t *scratch)
{
    const urdos_flash *flash = medium->flash;
    uint32_t crc = 0u;
    uint32_t len = carry_length(medium, &crc);
    uint32_t base = medium->carry_at + flash->program_unit;
    uint32_t at = 0u;
    uint8_t head[4];
    unsigned guard;

    /* Bounded: an entry takes four octets at least. */
    for (guard = 0u; at < len && guard <= URDOS_OSU_CARRY_MAX / 4u; guard++) {
        uint16_t tag;
        uint16_t n;
        unsigned item;

        if (len - at < 4u || !flash->read(flash->ctx, base + at, head, 4u)) {
            return false;
        }
        tag = get16(head);
        n = get16(&head[2]);
        at += 4u;
        if (n > URDOS_OSU_SCRATCH || n > len - at || !flash->read(flash->ctx, base + at, scratch, n)) {
            return false;
        }
        at += n;
        item = item_of(tag);
        if (tag == TAG_SHAPE) {
            continue;
        } else if (tag == TAG_SEED) {
            if (n != URDOS_RANDOM_SEED_LEN || urdos_platform_seed_put(platform, scratch) != URDOS_PLATFORM_OK) {
                return false;
            }
        } else if (tag > TAG_KEY && tag < TAG_KEY + (uint16_t)URDOS_RSP_CURVE_END) {
            if (n != URDOS_PLATFORM_KEY_LEN || urdos_platform_key_put(platform, (uint8_t)(tag - TAG_KEY), scratch) != URDOS_PLATFORM_OK) {
                return false;
            }
        } else if (item < (unsigned)URDOS_PLATFORM_ITEM_COUNT && keep_of(item) == URDOS_OSU_KEEP) {
            if (urdos_platform_put(platform, (urdos_platform_item)item, scratch, n) != URDOS_PLATFORM_OK) {
                return false;
            }
            /* The default SM-DP+ address is the one the card was made with (URDOS_OSU_INITIAL). */
            if (item == (unsigned)URDOS_PLATFORM_DEFAULT_DP_ADDRESS_INITIAL &&
                urdos_platform_put(platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, scratch, n) != URDOS_PLATFORM_OK) {
                return false;
            }
        } else {
            /* A tag this OS does not keep: a carry of another making, not taken in part. */
            return false;
        }
    }
    urdos_wipe(scratch, URDOS_OSU_SCRATCH);
    return at == len;
}

static bool carried_shape(const urdos_osu_medium *medium, urdos_platform_shape *shape)
{
    const urdos_flash *flash = medium->flash;
    uint8_t entry[4u + SHAPE_LEN];

    /* The shape is the first entry, written so by urdos_osu_carry_write. */
    if (!flash->read(flash->ctx, medium->carry_at + flash->program_unit, entry, sizeof(entry)) || get16(entry) != TAG_SHAPE ||
        get16(&entry[2]) != SHAPE_LEN) {
        return false;
    }
    shape->room = get16(&entry[4]);
    shape->first = get16(&entry[6]);
    shape->nodes = get16(&entry[8]);
    shape->objects = get16(&entry[10]);
    shape->slots = get16(&entry[12]);
    shape->reserve = get16(&entry[14]);
    return shape->slots != 0u;
}

bool urdos_osu_factory_reset(const urdos_osu_medium *medium, const urdos_osu_rebuild *rebuild, uint8_t *scratch)
{
    urdos_osu_record record;
    urdos_platform_shape shape;
    const urdos_storage *below;
    bool ok;

    if (!urdos_osu_record_read(medium, &record) || record.reset == (uint8_t)URDOS_OSU_RESET_NONE) {
        /*
         * An update armed and not yet decided keeps its carry: the boot code's record write was refused, the image before
         * it runs, and the next start decides again with the carry it needs.
         */
        if (record.state == (uint8_t)URDOS_OSU_STATE_PENDING) {
            return true;
        }
        /* Nothing owed: a carry a cut left behind (it holds the private keys) is wiped. */
        return urdos_osu_wipe(medium->flash, medium->carry_at, medium->carry_size, scratch);
    }
    if (rebuild == NULL || rebuild->flash == NULL || !urdos_osu_carry_valid(medium) || !carried_shape(medium, &shape) ||
        rebuild->logical == 0u) {
        return false;
    }
    /* Everything the OS made goes with the store's every erase unit, its file systems, objects and keys included. */
    if (!urdos_osu_wipe(rebuild->flash, 0u, rebuild->flash->size, scratch) ||
        urdos_store_format(rebuild->store, rebuild->flash, rebuild->map, rebuild->logical) != URDOS_STORE_OK) {
        return false;
    }
    below = urdos_store_storage(rebuild->store);
    if (urdos_platform_format(rebuild->platform, below, below->size / rebuild->logical, &shape, rebuild->memory) != URDOS_PLATFORM_OK) {
        return false;
    }
    /* The default file system as the image tool makes it, in the shape's last slot (ports/host/slot.c). */
    ok = urdos_tx_begin(&rebuild->platform->tx) &&
         urdos_platform_default_create(rebuild->platform, (uint16_t)(shape.slots - 1u), rebuild->profile, rebuild->table, rebuild->entries,
                                       rebuild->fs) == URDOS_PLATFORM_OK &&
         urdos_tx_commit(&rebuild->platform->tx);
    urdos_platform_profile_close(rebuild->profile);
    if (!ok) {
        return false;
    }
    if (!urdos_tx_begin(&rebuild->platform->tx)) {
        return false;
    }
    /* The ISD-A the factory made, from the item put back just now, in the same transaction. */
    /*
     * Row A322: the ECASD's record with the EUM key set, between the two, in the order the image tool makes them
     * (the identity's, then the script's key lines), so that each record gets the index it had.
     */
    if (!put_back(medium, rebuild->platform, scratch) || !urdos_osu_isda_put_back(rebuild->platform) ||
        !urdos_ecasd_put_back(rebuild->platform) || !urdos_osu_isdr_put_back(rebuild->platform) ||
        !urdos_tx_commit(&rebuild->platform->tx)) {
        urdos_tx_abort(&rebuild->platform->tx);
        return false;
    }
    /* Done: nothing is owed from this write on, and the carry goes. A cut before the write does the whole of it again. */
    record.reset = (uint8_t)URDOS_OSU_RESET_NONE;
    if (!urdos_osu_record_write(medium, &record)) {
        return false;
    }
    return urdos_osu_wipe(medium->flash, medium->carry_at, medium->carry_size, scratch);
}

/* ---- the ISD-A as the factory made it ---- */

typedef char urdos_osu_isda_layout[(URDOS_SD_KEY_MAX == 32u && URDOS_SD_ATTRIBUTES_SIZE == 25u && URDOS_SD_COUNTER == 5u &&
                                     URDOS_SD_KEYS == 3u && URDOS_SD_AID_MAX == 16u && URDOS_SD_MSL_MAX == 2u &&
                                     URDOS_SD_TARS == 4u && URDOS_OSU_ISDA_MAX <= URDOS_OSU_SCRATCH)
                                        ? 1
                                        : -1];
#define ISDA_FORMAT 1u
#define ISDA_RECORD_LEN 37u
#define ISDA_KEY_LEN (3u + URDOS_SD_KEY_MAX + URDOS_SD_ATTRIBUTES_SIZE)

static void isda_key_put(uint8_t *at, const urdos_sd_key *key)
{
    const urdos_sd_key_attributes *a = &key->attr;

    at[0] = key->type;
    at[1] = key->len;
    at[2] = key->mac_len;
    memcpy(&at[3], key->data, URDOS_SD_KEY_MAX);
    at += 3u + URDOS_SD_KEY_MAX;
    at[0] = a->usage_len;
    memcpy(&at[1], a->usage, 2u);
    at[3] = a->access;
    at[4] = a->access_given;
    at[5] = a->purpose_len;
    memcpy(&at[6], a->purpose, 2u);
    at[8] = a->details_len;
    memcpy(&at[9], a->details, URDOS_SD_PURPOSE_DETAILS_MAX);
}

static bool isda_key_get(const uint8_t *at, urdos_sd_key *key)
{
    urdos_sd_key_attributes *a = &key->attr;

    key->type = at[0];
    key->len = at[1];
    key->mac_len = at[2];
    memcpy(key->data, &at[3], URDOS_SD_KEY_MAX);
    at += 3u + URDOS_SD_KEY_MAX;
    a->usage_len = at[0];
    memcpy(a->usage, &at[1], 2u);
    a->access = at[3];
    a->access_given = at[4];
    a->purpose_len = at[5];
    memcpy(a->purpose, &at[6], 2u);
    a->details_len = at[8];
    memcpy(a->details, &at[9], URDOS_SD_PURPOSE_DETAILS_MAX);
    return key->len <= URDOS_SD_KEY_MAX && a->usage_len <= 2u && a->access_given <= 1u && (a->purpose_len == 0u || a->purpose_len == 2u) &&
           a->details_len <= URDOS_SD_PURPOSE_DETAILS_MAX;
}

bool urdos_osu_isda_keep(urdos_platform *platform, uint16_t heap_room, uint16_t package_room)
{
    uint8_t item[URDOS_OSU_ISDA_MAX];
    urdos_sd sd;
    urdos_sd_keyset set;
    size_t n;
    unsigned version;
    unsigned k;
    bool ok;

    if (platform == NULL || !urdos_sd_read(&platform->fs, 0u, &sd) || sd.aid_len > URDOS_SD_AID_MAX || sd.msl_len > URDOS_SD_MSL_MAX ||
        sd.tar_count > URDOS_SD_TARS) {
        return false;
    }
    memset(item, 0, sizeof(item));
    item[0] = ISDA_FORMAT;
    item[1] = sd.aid_len;
    memcpy(&item[2], sd.aid, URDOS_SD_AID_MAX);
    memcpy(&item[18], sd.privileges, 3u);
    item[21] = sd.life_cycle;
    item[22] = sd.msl_len;
    memcpy(&item[23], sd.msl, URDOS_SD_MSL_MAX);
    item[25] = sd.tar_count;
    memcpy(&item[26], sd.tars, 3u * URDOS_SD_TARS);
    item[38] = (uint8_t)(heap_room >> 8);
    item[39] = (uint8_t)heap_room;
    item[40] = (uint8_t)(package_room >> 8);
    item[41] = (uint8_t)package_room;
    n = 43u;
    /* Every key set the factory gave it, each version a key set may have. */
    for (version = 1u; version < 0x100u; version++) {
        if (!urdos_sd_keyset_version((uint8_t)version) || !urdos_sd_keyset_read(&platform->fs, 0u, (uint8_t)version, &set)) {
            continue;
        }
        if (item[42] == URDOS_OSU_ISDA_SETS_MAX) {
            urdos_wipe(&set, sizeof(set));
            urdos_wipe(item, sizeof(item));
            return false;
        }
        item[n] = (uint8_t)version;
        memcpy(&item[n + 1u], set.counter, URDOS_SD_COUNTER);
        for (k = 0u; k < URDOS_SD_KEYS; k++) {
            isda_key_put(&item[n + 1u + URDOS_SD_COUNTER + k * ISDA_KEY_LEN], &set.keys[k]);
        }
        n += URDOS_OSU_ISDA_SET_LEN;
        item[42]++;
    }
    urdos_wipe(&set, sizeof(set));
    ok = urdos_platform_put(platform, URDOS_PLATFORM_FACTORY_ISDA, item, n) == URDOS_PLATFORM_OK;
    urdos_wipe(item, sizeof(item));
    return ok;
}

bool urdos_osu_isda_put_back(urdos_platform *platform)
{
    uint8_t item[URDOS_OSU_ISDA_MAX];
    urdos_sd sd;
    urdos_sd_key key;
    size_t len = 0u;
    unsigned s;
    unsigned k;
    bool ok = true;

    if (platform == NULL) {
        return false;
    }
    if (!urdos_platform_get(platform, URDOS_PLATFORM_FACTORY_ISDA, item, sizeof(item), &len)) {
        /* A card made without an ISD-A has none after a reset either. */
        return len == 0u;
    }
    /* The item is the factory's, carried under the carry's CRC: one that does not decode is a fault, and nothing is made. */
    if (len < 43u || item[0] != ISDA_FORMAT || item[1] < 5u || item[1] > URDOS_SD_AID_MAX || item[22] > URDOS_SD_MSL_MAX ||
        item[25] > URDOS_SD_TARS || item[42] > URDOS_OSU_ISDA_SETS_MAX || len != 43u + (size_t)item[42] * URDOS_OSU_ISDA_SET_LEN) {
        urdos_wipe(item, sizeof(item));
        return false;
    }
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = item[1];
    memcpy(sd.aid, &item[2], URDOS_SD_AID_MAX);
    memcpy(sd.privileges, &item[18], 3u);
    sd.life_cycle = item[21];
    sd.associated = 0u;
    sd.msl_len = item[22];
    memcpy(sd.msl, &item[23], URDOS_SD_MSL_MAX);
    sd.tar_count = item[25];
    memcpy(sd.tars, &item[26], 3u * URDOS_SD_TARS);
    ok = urdos_sd_create(&platform->fs, 0u, &sd) == URDOS_FS_OK;
    for (s = 0u; ok && s < item[42]; s++) {
        const uint8_t *set = &item[43u + s * URDOS_OSU_ISDA_SET_LEN];

        /* The version is held by urdos_sd_key_put (a key set's of this card, or refused). */
        for (k = 0u; ok && k < URDOS_SD_KEYS; k++) {
            memset(&key, 0, sizeof(key));
            ok = isda_key_get(&set[1u + URDOS_SD_COUNTER + k * ISDA_KEY_LEN], &key);
            /* A key identifier the set did not have stays empty. */
            if (ok && key.type != 0u) {
                ok = urdos_sd_key_put(&platform->fs, 0u, set[0], (uint8_t)(k + 1u), &key, &set[1]) == URDOS_FS_OK;
            }
        }
    }
    urdos_wipe(&key, sizeof(key));
    if (ok) {
        uint16_t heap = (uint16_t)(((uint16_t)item[38] << 8) | item[39]);
        uint16_t package = (uint16_t)(((uint16_t)item[40] << 8) | item[41]);

        ok = (heap == 0u || urdos_platform_area_create(platform, URDOS_AREA_ISDA, URDOS_AREA_HEAP, heap) == URDOS_PLATFORM_OK) &&
             (package == 0u || urdos_platform_area_create(platform, URDOS_AREA_ISDA, URDOS_AREA_PACKAGE, package) == URDOS_PLATFORM_OK);
    }
    urdos_wipe(item, sizeof(item));
    return ok;
}

bool urdos_osu_isda_retake(urdos_platform *platform)
{
    uint8_t item[URDOS_OSU_ISDA_MAX];
    size_t len = 0u;
    bool ok;

    if (platform == NULL) {
        return false;
    }
    if (!urdos_platform_get(platform, URDOS_PLATFORM_FACTORY_ISDA, item, sizeof(item), &len)) {
        return len == 0u;
    }
    ok = len >= 43u && urdos_osu_isda_keep(platform, (uint16_t)(((uint16_t)item[38] << 8) | item[39]),
                                           (uint16_t)(((uint16_t)item[40] << 8) | item[41]));
    urdos_wipe(item, sizeof(item));
    return ok;
}

/* ---- the ISD-R's key sets as the factory gave them ---- */

#define ISDR_KEY_LEN (5u + URDOS_SD_KEY_MAX)
typedef char urdos_osu_isdr_layout[(URDOS_OSU_ISDR_SET_LEN == 1u + URDOS_SD_COUNTER + URDOS_SD_KEYS * ISDR_KEY_LEN &&
                                     URDOS_OSU_ISDR_MAX <= URDOS_OSU_SCRATCH)
                                        ? 1
                                        : -1];

/* A key of the ISD-R into the item; false when it has an attribute the item does not hold. */
static bool isdr_key_put(uint8_t *at, const urdos_sd_key *key)
{
    const urdos_sd_key_attributes *a = &key->attr;

    at[0] = key->type;
    at[1] = key->len;
    at[2] = key->mac_len;
    at[3] = a->access;
    at[4] = a->access_given;
    memcpy(&at[5], key->data, URDOS_SD_KEY_MAX);
    return a->usage_len == 0u && a->purpose_len == 0u && a->details_len == 0u;
}

static bool isdr_key_get(const uint8_t *at, urdos_sd_key *key)
{
    key->type = at[0];
    key->len = at[1];
    key->mac_len = at[2];
    key->attr.access = at[3];
    key->attr.access_given = at[4];
    memcpy(key->data, &at[5], URDOS_SD_KEY_MAX);
    return key->len <= URDOS_SD_KEY_MAX && key->attr.access_given <= 1u;
}

bool urdos_osu_isdr_keep(urdos_platform *platform)
{
    uint8_t item[URDOS_OSU_ISDR_MAX];
    urdos_sd_keyset set;
    uint8_t index;
    size_t n = 2u;
    unsigned version;
    unsigned k;
    bool ok = true;

    if (platform == NULL) {
        return false;
    }
    if (!urdos_sd_isdr_find(&platform->fs, &index)) {
        /* No record: no item (removed only when there, so that an image without one is the image of before). */
        size_t len = 0u;
        bool there = urdos_platform_get(platform, URDOS_PLATFORM_FACTORY_ISDR, item, sizeof(item), &len);

        urdos_wipe(item, sizeof(item));
        return (!there && len == 0u) || urdos_platform_put(platform, URDOS_PLATFORM_FACTORY_ISDR, NULL, 0u) == URDOS_PLATFORM_OK;
    }
    memset(item, 0, sizeof(item));
    memset(&set, 0, sizeof(set));
    item[0] = ISDA_FORMAT;
    for (version = 1u; ok && version < 0x100u; version++) {
        if (!urdos_sd_keyset_version((uint8_t)version) || !urdos_sd_keyset_read(&platform->fs, index, (uint8_t)version, &set)) {
            continue;
        }
        ok = item[1] < URDOS_OSU_ISDR_SETS_MAX;
        if (ok) {
            item[n] = (uint8_t)version;
            memcpy(&item[n + 1u], set.counter, URDOS_SD_COUNTER);
            for (k = 0u; ok && k < URDOS_SD_KEYS; k++) {
                ok = isdr_key_put(&item[n + 1u + URDOS_SD_COUNTER + k * ISDR_KEY_LEN], &set.keys[k]);
            }
            n += URDOS_OSU_ISDR_SET_LEN;
            item[1]++;
        }
    }
    urdos_wipe(&set, sizeof(set));
    ok = ok && urdos_platform_put(platform, URDOS_PLATFORM_FACTORY_ISDR, item, n) == URDOS_PLATFORM_OK;
    urdos_wipe(item, sizeof(item));
    return ok;
}

bool urdos_osu_isdr_put_back(urdos_platform *platform)
{
    uint8_t item[URDOS_OSU_ISDR_MAX];
    urdos_sd_key key;
    uint8_t index = 0u;
    size_t len = 0u;
    unsigned s;
    unsigned k;
    bool ok;

    if (platform == NULL) {
        return false;
    }
    if (!urdos_platform_get(platform, URDOS_PLATFORM_FACTORY_ISDR, item, sizeof(item), &len)) {
        /* A card made without the ISD-R's record has none after a reset either. */
        return len == 0u;
    }
    /* Carried under the carry's CRC: an item that does not decode is a fault, and nothing is made. */
    if (len < 2u || item[0] != ISDA_FORMAT || item[1] > URDOS_OSU_ISDR_SETS_MAX || len != 2u + (size_t)item[1] * URDOS_OSU_ISDR_SET_LEN) {
        urdos_wipe(item, sizeof(item));
        return false;
    }
    memset(&key, 0, sizeof(key));
    ok = urdos_sd_isdr_make(&platform->fs, &index) == URDOS_FS_OK;
    for (s = 0u; ok && s < item[1]; s++) {
        const uint8_t *set = &item[2u + s * URDOS_OSU_ISDR_SET_LEN];

        /* The version is held by urdos_sd_key_put (a key set's of this card, or refused). */
        for (k = 0u; ok && k < URDOS_SD_KEYS; k++) {
            memset(&key, 0, sizeof(key));
            ok = isdr_key_get(&set[1u + URDOS_SD_COUNTER + k * ISDR_KEY_LEN], &key);
            /* A key identifier the set did not have stays empty. */
            if (ok && key.type != 0u) {
                ok = urdos_sd_key_put(&platform->fs, index, set[0], (uint8_t)(k + 1u), &key, &set[1]) == URDOS_FS_OK;
            }
        }
    }
    urdos_wipe(&key, sizeof(key));
    urdos_wipe(item, sizeof(item));
    return ok;
}
