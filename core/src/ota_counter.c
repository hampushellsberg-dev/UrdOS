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
 * UrdOS: the counters of the secured packets per security domain, key version
 * and TAR (urdos/ota_counter.h; TS 102 225 v19 clause 5.1.4 and Annex A.1).
 *
 * A domain's records are one object URDOS_OBJECT_OTA_COUNTERS on the MF of the file system
 * that holds the domain, its variant the domain's index, URDOS_OTA_COUNTER_OCTETS long, made
 * with the domain (urdos_ota_counters_make). Records are in no order; a free one has
 * version 0. A domain of a store made without the object has none until its first counter is written,
 * which makes it then (such a store is kept by an update that retains the profiles).
 */
#include "urdos/ota_counter.h"

#include <string.h>

#include "internal.h"
#include "urdos/card.h"
#include "urdos/sd.h"
#include "urdos/wipe.h"

#define AT_TAR 0u
#define AT_VERSION 3u
#define AT_VALUE 4u

static const uint8_t BLOCKED[URDOS_OTA_COUNTER] = { 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu };

/* What a domain keeps: its records, and where they come from. */
typedef struct {
    uint8_t raw[URDOS_OTA_COUNTER_OCTETS];
    uint16_t len;          /* the octets read: URDOS_OTA_COUNTER_OCTETS */
    urdos_fs *fs;          /* the domain's file system */
    urdos_object object;   /* URDOS_OBJECT_NONE: not made yet (a store made by an earlier version) */
} records;

/* The object of a domain's records with this content, on the MF. */
static urdos_fs_error create_object(urdos_fs *fs, uint8_t domain, const uint8_t raw[URDOS_OTA_COUNTER_OCTETS])
{
    urdos_object_info info;

    memset(&info, 0, sizeof(info));
    info.kind = URDOS_OBJECT_OTA_COUNTERS;
    info.variant = domain;
    info.owner = urdos_fs_mf(fs);
    info.size = URDOS_OTA_COUNTER_OCTETS;
    return urdos_fs_object_create(fs, &info, raw);
}

static bool ref_valid(const urdos_ota_counter_ref *ref)
{
    /* Annex A.1: key versions '01' to '0F'; a holder or a domain out of range finds no file system or key set (holder_fs, seed). */
    return ref->version >= URDOS_SD_SCP80_FIRST && ref->version <= URDOS_SD_SCP80_LAST;
}

static urdos_fs *holder_fs(const urdos_card *card, uint8_t holder)
{
    if (holder == (uint8_t)URDOS_OTA_HOLDER_PROFILE) {
        return urdos_card_has_files(card) ? card->fs : NULL;
    }
    if (holder == (uint8_t)URDOS_OTA_HOLDER_PLATFORM) {
        return (card->platform != NULL && card->platform->mounted) ? &card->platform->fs : NULL;
    }
    return NULL;
}

/* A domain's object read whole (absent: all records free); false for one of another size or that could not be read. */
static bool object_load(const urdos_fs *fs, uint8_t domain, records *r)
{
    urdos_object_info info;

    memset(r->raw, 0, sizeof(r->raw));
    r->len = URDOS_OTA_COUNTER_OCTETS;
    r->object = urdos_fs_object_find_variant(fs, URDOS_OBJECT_OTA_COUNTERS, urdos_fs_mf(fs), domain);
    if (r->object == URDOS_OBJECT_NONE) {
        return true;
    }
    return urdos_fs_object_info(fs, r->object, &info) && info.size == URDOS_OTA_COUNTER_OCTETS
           && urdos_fs_object_read(fs, r->object, r->raw, URDOS_OTA_COUNTER_OCTETS);
}

static bool load(const urdos_card *card, const urdos_ota_counter_ref *ref, records *r)
{
    if (!ref_valid(ref)) {
        return false;
    }
    r->fs = holder_fs(card, ref->holder);
    return r->fs != NULL && object_load(r->fs, ref->domain, r);
}

/* The record of (TAR, version): its offset, or r->len when there is none. */
static uint16_t find(const records *r, const urdos_ota_counter_ref *ref)
{
    uint16_t at;

    for (at = 0u; at + URDOS_OTA_COUNTER_RECORD <= r->len; at = (uint16_t)(at + URDOS_OTA_COUNTER_RECORD)) {
        if (r->raw[at + AT_VERSION] == ref->version && memcmp(&r->raw[at + AT_TAR], ref->tar, 3u) == 0) {
            return at;
        }
    }
    return r->len;
}

/* The value with no record: the key set's counter (Annex A.1). False when there is no key set of that version. */
static bool seed(const records *r, const urdos_ota_counter_ref *ref, uint8_t value[URDOS_OTA_COUNTER])
{
    urdos_sd_keyset set;
    bool found;

    found = urdos_sd_keyset_read(r->fs, ref->domain, ref->version, &set);
    if (found) {
        memcpy(value, set.counter, URDOS_OTA_COUNTER);
    }
    urdos_wipe(&set, sizeof(set));
    return found;
}

static bool read_into(const urdos_card *card, const urdos_ota_counter_ref *ref, records *r, uint16_t *at, uint8_t value[URDOS_OTA_COUNTER])
{
    if (!load(card, ref, r)) {
        return false;
    }
    *at = find(r, ref);
    /* A record outlives no key set: the set's clearing and the domain's removal drop it (core/src/sd.c). */
    if (*at < r->len) {
        memcpy(value, &r->raw[*at + AT_VALUE], URDOS_OTA_COUNTER);
        return true;
    }
    return seed(r, ref, value);
}

bool urdos_ota_counter_read(const urdos_card *card, const urdos_ota_counter_ref *ref, uint8_t value[URDOS_OTA_COUNTER])
{
    records r;
    uint16_t at;
    bool ok = read_into(card, ref, &r, &at, value);

    urdos_wipe(&r, sizeof(r));
    return ok;
}

bool urdos_ota_counter_room(const urdos_card *card, const urdos_ota_counter_ref *ref)
{
    records r;
    uint16_t at;
    bool ok = load(card, ref, &r);

    if (ok && find(&r, ref) == r.len) {
        for (at = 0u; at + URDOS_OTA_COUNTER_RECORD <= r.len && r.raw[at + AT_VERSION] != 0u; at = (uint16_t)(at + URDOS_OTA_COUNTER_RECORD)) {
        }
        ok = at < r.len;
    }
    urdos_wipe(&r, sizeof(r));
    return ok;
}

bool urdos_ota_counter_write(urdos_card *card, const urdos_ota_counter_ref *ref, const uint8_t value[URDOS_OTA_COUNTER])
{
    records r;
    uint8_t kept[URDOS_OTA_COUNTER];
    uint16_t at = 0u;
    bool ok = read_into(card, ref, &r, &at, kept);

    /* "It shall only be incremented": a value at or below the one kept is never written; a blocked counter takes none. */
    ok = ok && memcmp(value, kept, URDOS_OTA_COUNTER) > 0;
    if (ok && at == r.len) {
        /* A free record. */
        for (at = 0u; at + URDOS_OTA_COUNTER_RECORD <= r.len && r.raw[at + AT_VERSION] != 0u; at = (uint16_t)(at + URDOS_OTA_COUNTER_RECORD)) {
        }
        ok = at < r.len;
        if (ok) {
            memcpy(&r.raw[at + AT_TAR], ref->tar, 3u);
            r.raw[at + AT_VERSION] = ref->version;
        }
    }
    if (ok) {
        memcpy(&r.raw[at + AT_VALUE], value, URDOS_OTA_COUNTER);
        if (r.object == URDOS_OBJECT_NONE) {
            /* A domain of a store made by an earlier version, whose object was not made with it. */
            ok = create_object(r.fs, ref->domain, r.raw) == URDOS_FS_OK;
        } else {
            ok = urdos_fs_object_write(r.fs, r.object, at, &r.raw[at], URDOS_OTA_COUNTER_RECORD);
        }
    }
    urdos_wipe(&r, sizeof(r));
    urdos_wipe(kept, sizeof(kept));
    return ok;
}

bool urdos_ota_counter_next(const urdos_card *card, const urdos_ota_counter_ref *ref, uint8_t value[URDOS_OTA_COUNTER])
{
    int i;

    /* Clause 5.1.4: "When the counter value reaches its maximum value the counter is blocked." */
    if (!urdos_ota_counter_read(card, ref, value) || memcmp(value, BLOCKED, URDOS_OTA_COUNTER) == 0) {
        return false;
    }
    for (i = (int)URDOS_OTA_COUNTER - 1; i >= 0; i--) {
        value[i]++;
        if (value[i] != 0u) {
            break;
        }
    }
    return true;
}

urdos_fs_error urdos_ota_counters_make(urdos_fs *fs, uint8_t domain)
{
    static const uint8_t FREE[URDOS_OTA_COUNTER_OCTETS] = { 0u };
    urdos_fs_error error;

    if (domain >= URDOS_SD_MAX) {
        return URDOS_FS_ERR_PARAMETER;
    }
    /* An object of a domain that is not there is no domain's: made again empty (urdos/ota_counter.h). */
    if ((error = urdos_ota_counters_drop_domain(fs, domain)) != URDOS_FS_OK) {
        return error;
    }
    return create_object(fs, domain, FREE);
}

bool urdos_ota_counters_drop_version(urdos_fs *fs, uint8_t domain, uint8_t version)
{
    static const uint8_t FREE[URDOS_OTA_COUNTER_RECORD] = { 0u };
    records r;
    uint16_t at;
    bool ok = domain < URDOS_SD_MAX && object_load(fs, domain, &r);

    for (at = 0u; ok && r.object != URDOS_OBJECT_NONE && at + URDOS_OTA_COUNTER_RECORD <= r.len; at = (uint16_t)(at + URDOS_OTA_COUNTER_RECORD)) {
        if (r.raw[at + AT_VERSION] == version && version != 0u) {
            ok = urdos_fs_object_write(fs, r.object, at, FREE, URDOS_OTA_COUNTER_RECORD);
        }
    }
    urdos_wipe(&r, sizeof(r));
    return ok;
}

urdos_fs_error urdos_ota_counters_drop_domain(urdos_fs *fs, uint8_t domain)
{
    urdos_object object;

    if (domain >= URDOS_SD_MAX) {
        return URDOS_FS_ERR_PARAMETER;
    }
    object = urdos_fs_object_find_variant(fs, URDOS_OBJECT_OTA_COUNTERS, urdos_fs_mf(fs), domain);
    return (object == URDOS_OBJECT_NONE) ? URDOS_FS_OK : urdos_fs_object_delete(fs, object);
}

unsigned urdos_ota_counters_in_use(const urdos_fs *fs, uint8_t domain)
{
    records r;
    unsigned n = 0u;
    uint16_t at;

    if (domain < URDOS_SD_MAX && object_load(fs, domain, &r)) {
        for (at = 0u; at + URDOS_OTA_COUNTER_RECORD <= r.len; at = (uint16_t)(at + URDOS_OTA_COUNTER_RECORD)) {
            n += (r.raw[at + AT_VERSION] != 0u) ? 1u : 0u;
        }
    }
    urdos_wipe(&r, sizeof(r));
    return n;
}
