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

/* UrdOS: the platform (urdos/platform.h). Step 4a: no profile yet. */
#include <string.h>

#include "admin.h"
#include "urdos/mep.h"
#include "urdos/platform.h"

/* The boot header, at the storage's first octet. The numbers are on the storage. */
static const uint8_t MAGIC[7] = { 'U', 'R', 'D', 'O', 'S', 'P', 'L' };
#define B_VERSION 7u
#define B_UNIT 8u    /* 2 octets */
#define B_ROOM 10u   /* 2 */
#define B_FIRST 12u  /* 2 */
#define B_NODES 14u  /* 2 */
#define B_OBJECTS 16u /* 2 */
#define B_SLOTS 18u   /* 2 */
#define B_RESERVE 20u /* 2; the rest of the header is zero */
/* Entries of a profile's table read at once in load_profile (128 octets on the stack). */
#define TABLE_READ_ENTRIES 64u

/* The platform's own files, in its MF. */
#define FID_REGISTRY 0x7000u
#define FID_TABLE(slot) ((uint16_t)(0x7100u + (slot)))
/* A record of the registry. An empty one is 'FF' throughout, as the file is before it is written. */
#define R_VERSION 0u
#define R_STATE 1u
#define R_ROOM 2u
#define R_TABLE 4u
#define R_DESCRIBED 6u /* 1: the ICCID, the class and the rules are written */
#define R_CLASS 7u
#define R_ICCID 8u /* 10 */
#define R_PPR 18u
#define R_RESUME 19u /* 1: the operational profile to enable again after the test profiles */
#define R_MARK 20u /* a change marked: MARK_ON "to be enabled", MARK_OFF "to be disabled"; 'FF' none */
#define R_ORIGIN 21u /* 1: made with the card (urdos_platform_profile_preinstalled); 'FF': loaded in the field */
#define MARK_ON 1u
#define MARK_OFF 2u
/* A338: beside MARK_ON or MARK_OFF, the change was a v3 peer's (urdos_platform_mark_switch). */
#define MARK_V3 0x04u
#define MARK_NONE 0xFFu
/*
 * The names of a profile's two areas, in room of the record that is 'FF' when a profile has none (so a record without
 * areas reads the same and no image changes): for each kind its room (2), its table's file identifier (2) and its
 * extent (4). 'FF FF' as the room: no area of that kind. The ISD-A's two have the same form in a file of their own.
 */
#define R_AREAS 22u
#define AREA_DESCRIPTOR 8u
/*
 * MEP: behind the two area descriptors (22 to 37), the eSIM Port the profile is enabled on or was enabled
 * on last; 'FF' is port 0, so a record that never left port 0 reads as before and no image changes.
 */
#define R_PORT 38u
#define PORT_ZERO_OCTET 0xFFu
typedef char record_holds_the_port[(R_AREAS + 2u * AREA_DESCRIPTOR <= R_PORT && R_PORT < URDOS_PROFILE_RECORD) ? 1 : -1];
typedef char opened_holds_every_port[(URDOS_MEP_ENABLED_MAX + 1u <= URDOS_PLATFORM_OPEN_MAX) ? 1 : -1];
/* Away from the items' run ('7001' on, urdos/platform.h): the next item takes '7011', and none may take this one. */
#define FID_ISDA_AREAS 0x70A0u
/* Below URDOS_PLATFORM_FILE_FIRST, so that no module reaches an area's table through urdos_platform_file_write. */
#define FID_AREA_TABLE(kind, owner) ((uint16_t)(0x6100u + 0x100u * (uint16_t)(kind) + (uint16_t)(owner)))

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

/* MEP: a record's eSIM Port ('FF' is port 0) and the octet that says a port. */
static uint8_t port_of(const uint8_t *record)
{
    return (record[R_PORT] == PORT_ZERO_OCTET) ? 0u : record[R_PORT];
}

static uint8_t port_octet(uint8_t port)
{
    return (port == 0u) ? PORT_ZERO_OCTET : port;
}

/* A port this build has (urdos/mep.h URDOS_MEP_ENABLED_MAX). */
static bool port_fine(uint8_t port)
{
    return port < URDOS_MEP_ENABLED_MAX;
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static bool platform_asked(void *owner, urdos_slice *slice, uint32_t octets);
static bool profile_asked(void *owner, urdos_slice *slice, uint32_t octets);
static bool area_asked(void *owner, urdos_slice *slice, uint32_t octets);
static bool add_areas(urdos_platform *p);

uint16_t urdos_platform_boot_units(uint32_t unit, uint16_t room)
{
    if (unit == 0u || unit > URDOS_SLICE_UNIT_MAX) {
        return 0u;
    }
    return (uint16_t)((URDOS_PLATFORM_HEADER + 2u * (uint32_t)room + unit - 1u) / unit);
}

static bool bit(const urdos_platform *p, uint16_t page)
{
    return (p->memory.bitmap[page / 8u] & (uint8_t)(1u << (page % 8u))) != 0u;
}

static void set_bit(urdos_platform *p, uint16_t page)
{
    p->memory.bitmap[page / 8u] |= (uint8_t)(1u << (page % 8u));
}

static bool record_of(const urdos_platform *p, uint16_t slot, uint8_t record[URDOS_PROFILE_RECORD])
{
    return slot < p->shape.slots && p->registry != URDOS_NODE_NONE &&
           urdos_fs_read(&p->fs, p->registry, (uint32_t)slot * URDOS_PROFILE_RECORD, record, URDOS_PROFILE_RECORD) &&
           record[R_VERSION] == URDOS_PROFILE_RECORD_VERSION;
}

/* The pages of every profile the registry has, from its table's file, into the bitmap; false for tables that cannot be. */
static bool add_profiles(urdos_platform *p)
{
    uint8_t record[URDOS_PROFILE_RECORD];
    uint16_t slot;

    for (slot = 0u; slot < p->shape.slots; slot++) {
        urdos_node table;
        uint16_t room;
        uint16_t i;

        if (!record_of(p, slot, record)) {
            continue;
        }
        room = get16(&record[R_ROOM]);
        table = urdos_fs_child(&p->fs, urdos_fs_mf(&p->fs), get16(&record[R_TABLE]));
        if (table == URDOS_NODE_NONE) {
            return false;
        }
        for (i = 0u; i < room; i++) {
            uint8_t raw[2];
            uint16_t page;

            if (!urdos_fs_read(&p->fs, table, 2u * (uint32_t)i, raw, 2u)) {
                return false;
            }
            page = get16(raw);
            if (page == URDOS_SLICE_HOLE) {
                continue;
            }
            if (page >= p->pages || bit(p, page)) {
                return false;
            }
            set_bit(p, page);
        }
    }
    return add_areas(p);
}

/*
 * The bitmap from the tables: the boot extent, then every page a table names. False for a page outside the storage,
 * inside the boot extent, or named twice: such tables cannot be, and nothing is mounted on them.
 */
static bool make_bitmap(urdos_platform *p)
{
    uint16_t i;

    memset(p->memory.bitmap, 0, p->memory.bitmap_octets);
    for (i = 0u; i < p->boot; i++) {
        set_bit(p, i);
    }
    for (i = 0u; i < p->shape.room; i++) {
        uint16_t page = p->memory.table[i];

        if (page == URDOS_SLICE_HOLE) {
            continue;
        }
        if (page >= p->pages || bit(p, page)) {
            return false;
        }
        set_bit(p, page);
    }
    if (p->fs.mounted && !add_profiles(p)) {
        return false;
    }
    p->bitmap_stale = false;
    return true;
}

static bool give_page(void *owner, uint16_t *page)
{
    urdos_platform *p = owner;
    uint16_t i;

    /* A page given back is free only once the bitmap is made again: the table says it, the bitmap not yet. */
    if (p->bitmap_stale && !make_bitmap(p)) {
        return false;
    }
    for (i = p->boot; i < p->pages; i++) {
        if (!bit(p, i)) {
            set_bit(p, i);
            *page = i;
            return true;
        }
    }
    return false;
}

/* The platform's own table is in the boot extent, raw: no file is open to write it to. */
static bool keep_entry(void *owner, uint16_t unit, uint16_t page)
{
    urdos_platform *p = owner;
    uint8_t raw[2];

    if (page == URDOS_SLICE_HOLE) {
        p->bitmap_stale = true;
    }
    /* A first unit never changes its page. */
    if (unit < p->shape.first || unit >= p->shape.room) {
        return false;
    }
    put16(raw, page);
    return p->storage->write(p->storage->ctx, URDOS_PLATFORM_HEADER + 2u * (uint32_t)unit, raw, 2u);
}

static bool read_table(urdos_platform *p)
{
    uint16_t i;

    for (i = 0u; i < p->shape.room; i++) {
        uint8_t raw[2];

        if (i < p->shape.first) {
            p->memory.table[i] = (uint16_t)(p->boot + i);
        } else if (!p->storage->read(p->storage->ctx, URDOS_PLATFORM_HEADER + 2u * (uint32_t)i, raw, 2u)) {
            return false;
        } else {
            p->memory.table[i] = get16(raw);
        }
    }
    return true;
}

static bool find_registry(urdos_platform *p)
{
    p->registry = urdos_fs_child(&p->fs, urdos_fs_mf(&p->fs), FID_REGISTRY);
    return p->registry != URDOS_NODE_NONE;
}

static bool profile_page(void *owner, uint16_t *page)
{
    urdos_profile *profile = owner;

    return give_page(profile->platform, page);
}

/* A profile's table is a file of the platform's. */
static bool profile_entry(void *owner, uint16_t unit, uint16_t page)
{
    urdos_profile *profile = owner;
    urdos_platform *p = profile->platform;
    uint8_t raw[2];

    if (page == URDOS_SLICE_HOLE) {
        p->bitmap_stale = true;
    }
    put16(raw, page);
    return unit < profile->room && urdos_fs_write(&p->fs, profile->table_file, 2u * (uint32_t)unit, raw, 2u);
}

/* An opened profile's table from its file, and its slice on it; false when the registry has no such profile (any more). */
static bool load_profile(urdos_platform *p, urdos_profile *profile)
{
    uint8_t record[URDOS_PROFILE_RECORD];
    uint16_t i;

    if (!record_of(p, profile->slot, record) || get16(&record[R_ROOM]) != profile->room) {
        return false;
    }
    profile->table_file = urdos_fs_child(&p->fs, urdos_fs_mf(&p->fs), get16(&record[R_TABLE]));
    if (profile->table_file == URDOS_NODE_NONE) {
        return false;
    }
    /*
     * In blocks: every read of the file fetches and checks a whole store page, so a read per entry made a card's start
     * take 412 ms on the Pico 2, past the 40000 clock cycles a terminal waits for the ATR (TS 102 230-1 v17.3 clause 5.1.4).
     */
    for (i = 0u; i < profile->room;) {
        uint8_t raw[2u * TABLE_READ_ENTRIES];
        uint16_t n = (uint16_t)(profile->room - i);
        uint16_t k;

        if (n > TABLE_READ_ENTRIES) {
            n = TABLE_READ_ENTRIES;
        }
        if (!urdos_fs_read(&p->fs, profile->table_file, 2u * (uint32_t)i, raw, 2u * (uint32_t)n)) {
            return false;
        }
        for (k = 0u; k < n; k++) {
            profile->table[i + k] = get16(&raw[2u * k]);
        }
        i = (uint16_t)(i + n);
    }
    if (!urdos_slice_attach(&profile->slice, &p->tx, p->unit, profile->table, profile->room, profile_page, profile_entry, profile)) {
        return false;
    }
    profile->slice.room = profile_asked;
    return true;
}

/* After an abort: the opened profiles as the storage has them; one that is not there any more is closed. */
static bool opened_again(urdos_platform *p)
{
    unsigned i;

    /* MEP: what a port shows may have gone with the abort; every card of the platform looks again (core/src/card.c). */
    p->moves++;
    for (i = 0u; i < URDOS_PLATFORM_OPEN_MAX; i++) {
        urdos_profile *profile = p->opened[i];

        if (profile != NULL && !load_profile(p, profile)) {
            profile->open = false;
            profile->fs = NULL;
            p->opened[i] = NULL;
        } else if (profile != NULL && profile->fs != NULL && urdos_fs_mount(profile->fs, &profile->slice.storage) != URDOS_FS_OK) {
            /* What the caller had mounted there is not there any more: its counts are of something that was undone. */
            profile->fs->mounted = false;
        }
    }
    return true;
}

static void areas_again(urdos_platform *p);

/* Everything the platform has in RAM, from the storage. */
static bool read_again(void *owner)
{
    urdos_platform *p = owner;

    p->mounted = false;
    p->fs.mounted = false;
    if (!read_table(p) || !make_bitmap(p) ||
        !urdos_slice_attach(&p->slice, &p->tx, p->unit, p->memory.table, p->shape.room, give_page, keep_entry, p)) {
        return false;
    }
    if (urdos_fs_mount(&p->fs, &p->slice.storage) != URDOS_FS_OK) {
        return false;
    }
    if (!find_registry(p) || !add_profiles(p) || !opened_again(p)) {
        return false;
    }
    areas_again(p);
    p->slice.room = platform_asked;
    p->promises_stale = true;
    p->mounted = true;
    return true;
}

/* The storage, its unit and the memory: what a platform of this shape needs is there. */
static urdos_platform_error take(urdos_platform *p, const urdos_storage *storage, uint32_t unit, const urdos_platform_shape *shape,
                                 const urdos_platform_memory *memory)
{
    uint32_t pages;

    if (storage == NULL || storage->read == NULL || memory == NULL || memory->table == NULL || memory->bitmap == NULL) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (unit < URDOS_PLATFORM_HEADER || unit > URDOS_SLICE_UNIT_MAX) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    pages = storage->size / unit;
    if (pages > 0xFFFFu) {
        pages = 0xFFFFu;
    }
    p->storage = storage;
    p->unit = unit;
    p->pages = (uint16_t)pages;
    p->memory = *memory;
    p->shape = *shape;
    p->registry = URDOS_NODE_NONE;
    p->promises_stale = true;
    p->boot = urdos_platform_boot_units(unit, shape->room);
    if (shape->slots == 0u || shape->slots > 0xFFu || (uint32_t)shape->slots + 2u > shape->nodes) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (shape->room == 0u || shape->first == 0u || shape->first > shape->room || shape->room > memory->table_entries ||
        (uint32_t)p->boot + shape->first > pages || (pages + 7u) / 8u > memory->bitmap_octets) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    urdos_tx_init(&p->tx, storage, read_again, p);
    return URDOS_PLATFORM_OK;
}

/* A file of the platform's own, in its MF (the MF itself for that kind). */
static urdos_node own_file(urdos_platform *p, uint8_t kind, uint16_t fid, uint32_t size)
{
    urdos_file_spec spec;
    urdos_node node = URDOS_NODE_NONE;

    memset(&spec, 0, sizeof(spec));
    spec.kind = kind;
    spec.fid = fid;
    spec.parent = (kind == URDOS_FILE_MF) ? URDOS_NODE_NONE : urdos_fs_mf(&p->fs);
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.size = size;
    spec.sfi_mode = URDOS_SFI_NONE;
    spec.link = URDOS_NODE_NONE;
    return (urdos_fs_create(&p->fs, &spec, &node) == URDOS_FS_OK) ? node : URDOS_NODE_NONE;
}

urdos_platform_error urdos_platform_format(urdos_platform *platform, const urdos_storage *storage, uint32_t unit,
                                           const urdos_platform_shape *shape, const urdos_platform_memory *memory)
{
    uint8_t header[URDOS_PLATFORM_HEADER];
    uint8_t holes[2] = { 0xFFu, 0xFFu };
    urdos_platform_error error;
    uint16_t i;
    bool ok;

    memset(platform, 0, sizeof(*platform));
    if (shape == NULL) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    error = take(platform, storage, unit, shape, memory);
    if (error != URDOS_PLATFORM_OK) {
        return error;
    }
    if (storage->write == NULL || !urdos_tx_begin(&platform->tx)) {
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    memset(header, 0, sizeof(header));
    memcpy(header, MAGIC, sizeof(MAGIC));
    header[B_VERSION] = URDOS_PLATFORM_VERSION;
    put16(&header[B_UNIT], (uint16_t)unit);
    put16(&header[B_ROOM], shape->room);
    put16(&header[B_FIRST], shape->first);
    put16(&header[B_NODES], shape->nodes);
    put16(&header[B_OBJECTS], shape->objects);
    put16(&header[B_SLOTS], shape->slots);
    put16(&header[B_RESERVE], shape->reserve);
    ok = storage->write(storage->ctx, 0u, header, sizeof(header));
    /* Every entry a hole: what the storage held before is nobody's table. */
    for (i = 0u; ok && i < shape->room; i++) {
        ok = storage->write(storage->ctx, URDOS_PLATFORM_HEADER + 2u * (uint32_t)i, holes, 2u);
    }
    ok = ok && read_table(platform) && make_bitmap(platform) &&
         urdos_slice_attach(&platform->slice, &platform->tx, unit, platform->memory.table, shape->room, give_page, keep_entry, platform);
    /* The first units are written whole, so that nothing of what their pages held is the file system's. */
    for (i = 0u; ok && i < shape->first; i++) {
        uint8_t blank[URDOS_SLICE_UNIT_MAX];

        memset(blank, 0xFF, unit);
        ok = storage->write(storage->ctx, (uint32_t)platform->memory.table[i] * unit, blank, unit);
    }
    ok = ok && urdos_fs_format(&platform->fs, &platform->slice.storage, shape->nodes, 0u, shape->objects) == URDOS_FS_OK;
    /* The registry: a record a slot, all of them empty, which is 'FF' and costs no page. */
    ok = ok && own_file(platform, URDOS_FILE_MF, 0x3F00u, 0u) != URDOS_NODE_NONE &&
         own_file(platform, URDOS_FILE_EF_TRANSPARENT, FID_REGISTRY, (uint32_t)shape->slots * URDOS_PROFILE_RECORD) != URDOS_NODE_NONE &&
         find_registry(platform);
    if (!ok) {
        urdos_tx_abort(&platform->tx);
        platform->mounted = false;
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    if (!urdos_tx_commit(&platform->tx)) {
        platform->mounted = false;
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    platform->slice.room = platform_asked;
    platform->promises_stale = true;
    platform->mounted = true;
    return URDOS_PLATFORM_OK;
}

urdos_platform_error urdos_platform_mount(urdos_platform *platform, const urdos_storage *storage, uint32_t unit,
                                          const urdos_platform_memory *memory)
{
    uint8_t header[URDOS_PLATFORM_HEADER];
    urdos_platform_shape shape;
    urdos_platform_error error;

    memset(platform, 0, sizeof(*platform));
    if (storage == NULL || storage->read == NULL || storage->size < URDOS_PLATFORM_HEADER) {
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    if (!storage->read(storage->ctx, 0u, header, sizeof(header))) {
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    /* A bare file system (a store made before) has another magic here, and is not read as a platform. */
    if (memcmp(header, MAGIC, sizeof(MAGIC)) != 0 || header[B_VERSION] != URDOS_PLATFORM_VERSION || get16(&header[B_UNIT]) != unit) {
        return URDOS_PLATFORM_ERR_FORMAT;
    }
    shape.room = get16(&header[B_ROOM]);
    shape.first = get16(&header[B_FIRST]);
    shape.nodes = get16(&header[B_NODES]);
    shape.objects = get16(&header[B_OBJECTS]);
    shape.slots = get16(&header[B_SLOTS]);
    shape.reserve = get16(&header[B_RESERVE]);
    error = take(platform, storage, unit, &shape, memory);
    if (error != URDOS_PLATFORM_OK) {
        /* A header whose shape the storage cannot hold is no platform's; memory too small for it is the caller's. */
        return (memory != NULL && memory->table != NULL && memory->bitmap != NULL && shape.room <= memory->table_entries &&
                (storage->size / unit + 7u) / 8u <= memory->bitmap_octets)
                   ? URDOS_PLATFORM_ERR_FORMAT
                   : error;
    }
    if (!read_table(platform)) {
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    if (!make_bitmap(platform) || !urdos_slice_attach(&platform->slice, &platform->tx, unit, platform->memory.table, shape.room,
                                                       give_page, keep_entry, platform) ||
        urdos_fs_mount(&platform->fs, &platform->slice.storage) != URDOS_FS_OK || !find_registry(platform) || !add_profiles(platform)) {
        return URDOS_PLATFORM_ERR_FORMAT;
    }
    platform->slice.room = platform_asked;
    platform->promises_stale = true;
    platform->mounted = true;
    return URDOS_PLATFORM_OK;
}

bool urdos_platform_trim(urdos_platform *platform)
{
    uint32_t end = platform->fs.data_start + platform->fs.data_used;
    uint32_t kept = (uint32_t)platform->shape.first * platform->unit;

    return urdos_slice_trim(&platform->slice, (end > kept) ? end : kept);
}

uint16_t urdos_platform_free_pages(urdos_platform *platform)
{
    uint16_t i;
    uint16_t n = 0u;

    if (platform->bitmap_stale && !make_bitmap(platform)) {
        return 0u;
    }
    for (i = 0u; i < platform->pages; i++) {
        n = (uint16_t)(n + (bit(platform, i) ? 0u : 1u));
    }
    return n;
}

/* A profile that is not open, read through its table's file: what a mount needs of it, and no more. */
typedef struct closed_profile {
    const urdos_platform *platform;
    urdos_node table;
    uint16_t room;
} closed_profile;

static bool closed_page(const closed_profile *c, uint32_t unit_index, uint16_t *page)
{
    uint8_t raw[2];

    if (unit_index >= c->room || !urdos_fs_read(&c->platform->fs, c->table, 2u * unit_index, raw, 2u)) {
        return false;
    }
    *page = get16(raw);
    return true;
}

static bool closed_read(void *ctx, uint32_t offset, uint8_t *out, size_t len)
{
    const closed_profile *c = ctx;
    const urdos_platform *p = c->platform;

    while (len > 0u) {
        uint32_t in_unit = offset % p->unit;
        size_t n = ((size_t)(p->unit - in_unit) < len) ? (size_t)(p->unit - in_unit) : len;
        uint16_t page;

        if (!closed_page(c, offset / p->unit, &page)) {
            return false;
        }
        if (page == URDOS_SLICE_HOLE) {
            memset(out, 0xFF, n);
        } else if (page >= p->pages || !p->storage->read(p->storage->ctx, (uint32_t)page * p->unit + in_unit, out, n)) {
            return false;
        }
        offset += (uint32_t)n;
        out += n;
        len -= n;
    }
    return true;
}

/* The units of a closed profile's content that have no page yet. A slice with no file system on it promises nothing. */
static uint32_t closed_promise(const urdos_platform *p, uint16_t slot)
{
    uint8_t record[URDOS_PROFILE_RECORD];
    closed_profile c;
    urdos_storage storage;
    urdos_fs head;
    uint32_t first;
    uint32_t last;
    uint32_t holes = 0u;
    uint32_t i;

    if (!record_of(p, slot, record)) {
        return 0u;
    }
    c.platform = p;
    c.room = get16(&record[R_ROOM]);
    c.table = urdos_fs_child(&p->fs, urdos_fs_mf(&p->fs), get16(&record[R_TABLE]));
    if (c.table == URDOS_NODE_NONE) {
        return 0u;
    }
    memset(&storage, 0, sizeof(storage));
    storage.ctx = &c;
    storage.size = (uint32_t)c.room * p->unit;
    storage.read = closed_read;
    if (urdos_fs_mount(&head, &storage) != URDOS_FS_OK || head.data_used == 0u) {
        return 0u;
    }
    first = head.data_start / p->unit;
    last = (head.data_start + head.data_used - 1u) / p->unit;
    for (i = first; i <= last; i++) {
        uint16_t page;

        if (closed_page(&c, i, &page) && page == URDOS_SLICE_HOLE) {
            holes++;
        }
    }
    return holes;
}

/* The same of a slice in RAM, the file system's place read from its header. */
static uint32_t open_promise(const urdos_slice *slice)
{
    urdos_fs head;

    if (urdos_fs_mount(&head, &slice->storage) != URDOS_FS_OK) {
        return 0u;
    }
    return urdos_slice_holes(slice, head.data_start, head.data_start + head.data_used);
}

static bool is_open(const urdos_platform *p, uint16_t slot)
{
    unsigned i;

    for (i = 0u; i < URDOS_PLATFORM_OPEN_MAX; i++) {
        if (p->opened[i] != NULL && p->opened[i]->slot == slot) {
            return true;
        }
    }
    return false;
}

static uint32_t closed_areas_promise(const urdos_platform *p);

uint16_t urdos_platform_room_pages(urdos_platform *platform)
{
    uint32_t promised;
    uint16_t have;
    unsigned i;

    if (!platform->mounted) {
        return 0u;
    }
    have = urdos_platform_free_pages(platform);
    if (platform->promises_stale) {
        uint16_t slot;

        /* A closed profile's promise does not change while it is closed: counted once, from its table's file. */
        platform->closed_promised = 0u;
        for (slot = 0u; slot < platform->shape.slots; slot++) {
            if (!is_open(platform, slot)) {
                platform->closed_promised += closed_promise(platform, slot);
            }
        }
        platform->closed_promised += closed_areas_promise(platform);
        platform->promises_stale = false;
    }
    promised = platform->closed_promised + open_promise(&platform->slice);
    for (i = 0u; i < URDOS_PLATFORM_OPEN_MAX; i++) {
        if (platform->opened[i] != NULL) {
            promised += open_promise(&platform->opened[i]->slice);
        }
    }
    for (i = 0u; i < URDOS_PLATFORM_AREAS_OPEN_MAX; i++) {
        if (platform->areas[i] != NULL) {
            promised += urdos_slice_holes(&platform->areas[i]->slice, 0u, platform->areas[i]->extent);
        }
    }
    return (promised < have) ? (uint16_t)(have - promised) : 0u;
}

/*
 * The units one body of `octets` can take: its content, a unit more where it straddles; four for the tables a
 * command touches beside it (the node's entry, which may lie over a unit's end, the header's fields, a PIN and an
 * object entry); and for a profile the units of its table's file that the entries of all those lie in. Conservative,
 * not proven minimal.
 */
static uint32_t needed(const urdos_platform *p, bool profile, uint32_t octets)
{
    uint32_t content = (octets + p->unit - 1u) / p->unit + 1u;
    uint32_t tables = 4u;
    uint32_t entries = profile ? ((content + tables) * 2u + p->unit - 1u) / p->unit + 1u : 0u;

    return content + tables + entries;
}

static bool counted(urdos_platform *p, bool profile, uint32_t octets)
{
    uint32_t room = urdos_platform_room_pages(p);

    if (profile) {
        room = (room > p->shape.reserve) ? room - p->shape.reserve : 0u;
    }
    return room >= needed(p, profile, octets);
}

/* What lies above a file system's content given back. `fs` may be a header read for the purpose. */
static bool trim_to(urdos_platform *p, urdos_slice *slice, const urdos_fs *fs)
{
    uint32_t end = fs->data_start + fs->data_used;
    uint32_t kept = (slice == &p->slice) ? (uint32_t)p->shape.first * p->unit : 0u;

    /* The platform's first units keep their pages whatever its content's end is. */
    if (end < kept) {
        end = kept;
    }
    return urdos_slice_trim(slice, end);
}

/* The gaps of a mounted file system closed and its pages above the content given back; nothing where it has no gap. */
static bool squeeze(urdos_platform *p, urdos_slice *slice, urdos_fs *fs)
{
    uint32_t tail = fs->storage->size - fs->data_start - fs->data_used;

    if (urdos_fs_room(fs) > tail && urdos_fs_compact(fs) != URDOS_FS_OK) {
        return false;
    }
    return trim_to(p, slice, fs);
}

bool urdos_platform_fits(urdos_platform *platform, urdos_slice *slice, uint32_t octets)
{
    bool profile = slice != &platform->slice;
    urdos_fs head;
    unsigned i;

    if (!platform->mounted) {
        return false;
    }
    if (counted(platform, profile, octets)) {
        return true;
    }
    if (!platform->tx.open) {
        return false;
    }
    /*
     * Room runs out: the pages that hold nothing are taken back. The others are compacted here; the asking file system
     * compacts itself when this says no and asks again (it is in the middle of its own work), so only what already
     * lies above its content goes now.
     */
    if (profile && !squeeze(platform, &platform->slice, &platform->fs)) {
        urdos_tx_doom(&platform->tx);
        return false;
    }
    for (i = 0u; i < URDOS_PLATFORM_OPEN_MAX; i++) {
        urdos_profile *other = platform->opened[i];

        if (other != NULL && &other->slice != slice && other->fs != NULL && other->fs->mounted && !squeeze(platform, &other->slice, other->fs)) {
            urdos_tx_doom(&platform->tx);
            return false;
        }
    }
    /* An area has no file system and nothing above its extent to give back: what it holds is never read as a header. */
    if (slice->room != area_asked && urdos_fs_mount(&head, &slice->storage) == URDOS_FS_OK && !trim_to(platform, slice, &head)) {
        urdos_tx_doom(&platform->tx);
        return false;
    }
    return counted(platform, profile, octets);
}

bool urdos_platform_reclaim(urdos_platform *platform)
{
    unsigned i;

    if (!platform->mounted || !platform->tx.open) {
        return false;
    }
    if (!squeeze(platform, &platform->slice, &platform->fs)) {
        urdos_tx_doom(&platform->tx);
        return false;
    }
    for (i = 0u; i < URDOS_PLATFORM_OPEN_MAX; i++) {
        urdos_profile *other = platform->opened[i];

        if (other != NULL && other->fs != NULL && other->fs->mounted && !squeeze(platform, &other->slice, other->fs)) {
            urdos_tx_doom(&platform->tx);
            return false;
        }
    }
    return true;
}

static bool platform_asked(void *owner, urdos_slice *slice, uint32_t octets)
{
    return urdos_platform_fits(owner, slice, octets);
}

static bool profile_asked(void *owner, urdos_slice *slice, uint32_t octets)
{
    urdos_profile *profile = owner;

    return urdos_platform_fits(profile->platform, slice, octets);
}

void urdos_platform_profile_bind(urdos_profile *profile, urdos_fs *fs)
{
    profile->fs = fs;
}

static urdos_page_owner area_page_owner(const urdos_platform *p, uint16_t page);

urdos_page_owner urdos_platform_page_owner(const urdos_platform *platform, uint16_t page)
{
    uint16_t i;

    if (page >= platform->pages) {
        return URDOS_PAGE_NONE;
    }
    if (page < platform->boot) {
        return URDOS_PAGE_BOOT;
    }
    for (i = 0u; i < platform->shape.room; i++) {
        if (platform->memory.table[i] == page) {
            return URDOS_PAGE_PLATFORM;
        }
    }
    for (i = 0u; i < platform->shape.slots; i++) {
        uint8_t record[URDOS_PROFILE_RECORD];
        urdos_node table;
        uint16_t u;

        if (!record_of(platform, i, record)) {
            continue;
        }
        table = urdos_fs_child(&platform->fs, urdos_fs_mf(&platform->fs), get16(&record[R_TABLE]));
        for (u = 0u; table != URDOS_NODE_NONE && u < get16(&record[R_ROOM]); u++) {
            uint8_t raw[2];

            if (urdos_fs_read(&platform->fs, table, 2u * (uint32_t)u, raw, 2u) && get16(raw) == page) {
                return URDOS_PAGE_PROFILE;
            }
        }
    }
    return area_page_owner(platform, page);
}

#define X(name, fid, most) _Static_assert((fid) != FID_ISDA_AREAS && ((fid) < 0x6100u || (fid) > 0x62FFu), "an item takes an area's identifier");
URDOS_PLATFORM_ITEMS(X)
#undef X

static const struct {
    uint16_t fid;
    uint16_t most;
} ITEMS[URDOS_PLATFORM_ITEM_COUNT] = {
#define X(name, fid, most) [URDOS_PLATFORM_##name] = { (uint16_t)(fid), (uint16_t)(most) },
    URDOS_PLATFORM_ITEMS(X)
#undef X
};

static urdos_platform_error module_said(urdos_platform *p, urdos_fs_error error);

urdos_platform_error urdos_platform_put(urdos_platform *platform, urdos_platform_item item, const uint8_t *data, size_t len)
{
    urdos_platform_error error;
    urdos_node file;

    if (!platform->mounted || (unsigned)item >= URDOS_PLATFORM_ITEM_COUNT || len > ITEMS[item].most || (data == NULL && len > 0u)) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!platform->tx.open) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    file = urdos_fs_child(&platform->fs, urdos_fs_mf(&platform->fs), ITEMS[item].fid);
    if (len == 0u) {
        /* No content: the item and its file go (the file system wipes a body it frees). */
        if (file != URDOS_NODE_NONE && urdos_fs_delete(&platform->fs, file) != URDOS_FS_OK) {
            urdos_tx_doom(&platform->tx);
            return URDOS_PLATFORM_ERR_STORAGE;
        }
        return URDOS_PLATFORM_OK;
    }
    /*
     * Replaced in place: the file grown or cut to the new length first (octets it removes are wiped), or made. A platform
     * with no room for it says FULL with the old content and the transaction as they were (module_said), which a caller
     * can answer for; then the new content is written.
     */
    if (file != URDOS_NODE_NONE) {
        error = module_said(platform, urdos_fs_resize(&platform->fs, file, (uint32_t)len));
    } else {
        urdos_file_spec spec;

        memset(&spec, 0, sizeof(spec));
        spec.kind = URDOS_FILE_EF_TRANSPARENT;
        spec.fid = ITEMS[item].fid;
        spec.parent = urdos_fs_mf(&platform->fs);
        spec.lcs = URDOS_LCS_ACTIVATED;
        spec.size = (uint32_t)len;
        spec.sfi_mode = URDOS_SFI_NONE;
        spec.link = URDOS_NODE_NONE;
        error = module_said(platform, urdos_fs_create(&platform->fs, &spec, &file));
    }
    if (error != URDOS_PLATFORM_OK) {
        return error;
    }
    if (!urdos_fs_write(&platform->fs, file, 0u, data, len)) {
        urdos_tx_doom(&platform->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    return URDOS_PLATFORM_OK;
}

bool urdos_platform_get(const urdos_platform *platform, urdos_platform_item item, uint8_t *out, size_t cap, size_t *len)
{
    urdos_file_info info;
    urdos_node file;

    *len = 0u;
    if (!platform->mounted || (unsigned)item >= URDOS_PLATFORM_ITEM_COUNT) {
        return false;
    }
    file = urdos_fs_child(&platform->fs, urdos_fs_mf(&platform->fs), ITEMS[item].fid);
    if (file == URDOS_NODE_NONE || !urdos_fs_info(&platform->fs, file, &info) || info.size > cap ||
        !urdos_fs_read(&platform->fs, file, 0u, out, info.size)) {
        return false;
    }
    *len = info.size;
    return true;
}

urdos_platform_error urdos_platform_key_put(urdos_platform *platform, uint8_t curve, const uint8_t key[URDOS_PLATFORM_KEY_LEN])
{
    urdos_object_info info;
    urdos_fs_error error;

    if (!platform->mounted || curve == 0u || key == NULL) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!platform->tx.open) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    memset(&info, 0, sizeof(info));
    info.kind = URDOS_OBJECT_EUICC_KEY;
    info.variant = curve;
    info.owner = urdos_fs_mf(&platform->fs);
    info.size = URDOS_PLATFORM_KEY_LEN;
    error = urdos_fs_object_create(&platform->fs, &info, key);
    if (error == URDOS_FS_ERR_DUPLICATE_FID) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    if (error != URDOS_FS_OK) {
        urdos_tx_doom(&platform->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    return URDOS_PLATFORM_OK;
}

bool urdos_platform_key_get(const urdos_platform *platform, uint8_t curve, uint8_t key[URDOS_PLATFORM_KEY_LEN])
{
    urdos_object object;

    if (!platform->mounted) {
        return false;
    }
    object = urdos_fs_object_find_variant(&platform->fs, URDOS_OBJECT_EUICC_KEY, urdos_fs_mf(&platform->fs), curve);
    return object != URDOS_OBJECT_NONE && urdos_fs_object_read(&platform->fs, object, key, URDOS_PLATFORM_KEY_LEN);
}

urdos_platform_error urdos_platform_key_remove(urdos_platform *platform, uint8_t curve)
{
    urdos_object object;

    if (!platform->mounted || curve == 0u) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!platform->tx.open) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    object = urdos_fs_object_find_variant(&platform->fs, URDOS_OBJECT_EUICC_KEY, urdos_fs_mf(&platform->fs), curve);
    /* urdos_fs_object_delete wipes the body where it lies before its entry goes (core/src/fs.c). */
    if (object != URDOS_OBJECT_NONE && urdos_fs_object_delete(&platform->fs, object) != URDOS_FS_OK) {
        urdos_tx_doom(&platform->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    return URDOS_PLATFORM_OK;
}

urdos_platform_error urdos_platform_seed_put(urdos_platform *platform, const uint8_t seed[URDOS_RANDOM_SEED_LEN])
{
    urdos_object_info info;
    urdos_object object;

    if (!platform->mounted || seed == NULL) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!platform->tx.open) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    object = urdos_fs_object_find(&platform->fs, URDOS_OBJECT_SEED, urdos_fs_mf(&platform->fs));
    if (object != URDOS_OBJECT_NONE) {
        if (!urdos_fs_object_write(&platform->fs, object, 0u, seed, URDOS_RANDOM_SEED_LEN)) {
            urdos_tx_doom(&platform->tx);
            return URDOS_PLATFORM_ERR_STORAGE;
        }
        return URDOS_PLATFORM_OK;
    }
    memset(&info, 0, sizeof(info));
    info.kind = URDOS_OBJECT_SEED;
    info.owner = urdos_fs_mf(&platform->fs);
    info.size = URDOS_RANDOM_SEED_LEN;
    if (urdos_fs_object_create(&platform->fs, &info, seed) != URDOS_FS_OK) {
        urdos_tx_doom(&platform->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    return URDOS_PLATFORM_OK;
}

bool urdos_platform_seed_get(const urdos_platform *platform, uint8_t seed[URDOS_RANDOM_SEED_LEN])
{
    urdos_object object;

    if (!platform->mounted) {
        return false;
    }
    object = urdos_fs_object_find(&platform->fs, URDOS_OBJECT_SEED, urdos_fs_mf(&platform->fs));
    return object != URDOS_OBJECT_NONE && urdos_fs_object_read(&platform->fs, object, seed, URDOS_RANDOM_SEED_LEN);
}

urdos_platform_error urdos_platform_profile_create(urdos_platform *platform, uint16_t slot, uint16_t room)
{
    uint8_t record[URDOS_PROFILE_RECORD];

    if (!platform->mounted || slot >= platform->shape.slots || room == 0u) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (record_of(platform, slot, record)) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    memset(record, 0xFF, sizeof(record));
    record[R_VERSION] = URDOS_PROFILE_RECORD_VERSION;
    record[R_STATE] = (uint8_t)URDOS_PROFILE_INSTALLING;
    put16(&record[R_ROOM], room);
    put16(&record[R_TABLE], FID_TABLE(slot));
    /* The table: every entry a hole, which is what the file reads as before it is written, and costs no page. */
    if (!urdos_platform_reset_given_up(platform) || own_file(platform, URDOS_FILE_EF_TRANSPARENT, FID_TABLE(slot), 2u * (uint32_t)room) == URDOS_NODE_NONE ||
        !urdos_fs_write(&platform->fs, platform->registry, (uint32_t)slot * URDOS_PROFILE_RECORD, record, sizeof(record))) {
        urdos_tx_doom(&platform->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    return URDOS_PLATFORM_OK;
}

bool urdos_platform_profile_info(const urdos_platform *platform, uint16_t slot, uint8_t *state, uint16_t *room)
{
    uint8_t record[URDOS_PROFILE_RECORD];

    if (!platform->mounted || !record_of(platform, slot, record)) {
        return false;
    }
    *state = record[R_STATE];
    *room = get16(&record[R_ROOM]);
    return true;
}

/* The slot of the profile enabled on eSIM Port `port`, or URDOS_SLOT_NONE. */
static uint16_t enabled_slot(const urdos_platform *platform, uint8_t port)
{
    uint8_t record[URDOS_PROFILE_RECORD];
    uint16_t i;

    for (i = 0u; i < platform->shape.slots; i++) {
        if (record_of(platform, i, record) && record[R_STATE] == (uint8_t)URDOS_PROFILE_ENABLED && port_of(record) == port) {
            return i;
        }
    }
    return URDOS_SLOT_NONE;
}

uint8_t urdos_platform_enabled_count(const urdos_platform *platform)
{
    uint8_t record[URDOS_PROFILE_RECORD];
    uint8_t count = 0u;
    uint16_t i;

    for (i = 0u; platform->mounted && i < platform->shape.slots; i++) {
        if (record_of(platform, i, record) && record[R_STATE] == (uint8_t)URDOS_PROFILE_ENABLED) {
            count++;
        }
    }
    return count;
}

bool urdos_platform_profile_port(const urdos_platform *platform, uint16_t slot, uint8_t *port)
{
    uint8_t record[URDOS_PROFILE_RECORD];

    if (!platform->mounted || !record_of(platform, slot, record) || record[R_STATE] == (uint8_t)URDOS_PROFILE_DEFAULT) {
        return false;
    }
    *port = port_of(record);
    return true;
}

/* The record's port made `port`, written only when it is another: a profile that stays on port 0 never writes it. */
static bool port_write(urdos_platform *platform, uint16_t slot, uint8_t port)
{
    uint8_t record[URDOS_PROFILE_RECORD];
    uint8_t octet = port_octet(port);

    return record_of(platform, slot, record) &&
           (port_of(record) == port ||
            urdos_fs_write(&platform->fs, platform->registry, (uint32_t)slot * URDOS_PROFILE_RECORD + R_PORT, &octet, 1u));
}

urdos_platform_error urdos_platform_profile_set_state(urdos_platform *platform, uint16_t slot, urdos_profile_state state)
{
    return urdos_platform_profile_set_state_on(platform, 0u, slot, state);
}

urdos_platform_error urdos_platform_profile_set_state_on(urdos_platform *platform, uint8_t port, uint16_t slot, urdos_profile_state state)
{
    uint8_t record[URDOS_PROFILE_RECORD];
    uint8_t value = (uint8_t)state;

    if (!platform->mounted || slot >= platform->shape.slots || !port_fine(port) ||
        (state != URDOS_PROFILE_INSTALLING && state != URDOS_PROFILE_DISABLED && state != URDOS_PROFILE_ENABLED)) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!record_of(platform, slot, record) || record[R_STATE] == (uint8_t)URDOS_PROFILE_DEFAULT) {
        /* No profile there; the default file system is none, and has the one state. */
        return URDOS_PLATFORM_ERR_STATE;
    }
    /*
     * One profile is enabled on a port at most: a second one is the switch's to make, which disables the first with it. And
     * a profile is on one port at most (SGP.22 v3.1 clause 2.12): one enabled elsewhere is not enabled here too.
     */
    if (state == URDOS_PROFILE_ENABLED && ((enabled_slot(platform, port) != URDOS_SLOT_NONE && enabled_slot(platform, port) != slot) ||
                                          (record[R_STATE] == (uint8_t)URDOS_PROFILE_ENABLED && port_of(record) != port))) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    if (!urdos_platform_reset_given_up(platform) || (state == URDOS_PROFILE_ENABLED && !port_write(platform, slot, port)) ||
        !urdos_fs_write(&platform->fs, platform->registry, (uint32_t)slot * URDOS_PROFILE_RECORD + R_STATE, &value, 1u)) {
        urdos_tx_doom(&platform->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    platform->moves++;
    return URDOS_PLATFORM_OK;
}

/* The checks of a change of the enabled profile on `port` (urdos_platform_switch_on), nothing written. */
static urdos_platform_error switch_checked(const urdos_platform *platform, uint8_t port, uint16_t off, uint16_t on)
{
    uint8_t record[URDOS_PROFILE_RECORD];

    if (!platform->mounted || (off != URDOS_SLOT_NONE && off >= platform->shape.slots) || (on != URDOS_SLOT_NONE && on >= platform->shape.slots) ||
        off == on || !port_fine(port)) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (enabled_slot(platform, port) != off ||
        (on != URDOS_SLOT_NONE && (!record_of(platform, on, record) || record[R_STATE] != (uint8_t)URDOS_PROFILE_DISABLED))) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    return URDOS_PLATFORM_OK;
}

/* The port urdos_platform_switch and urdos_platform_mark_switch take: the one `off` is enabled on, else port 0. */
static uint8_t port_of_off(const urdos_platform *platform, uint16_t off)
{
    uint8_t record[URDOS_PROFILE_RECORD];

    return (off != URDOS_SLOT_NONE && platform->mounted && record_of(platform, off, record)) ? port_of(record) : 0u;
}

static bool mark_write(urdos_platform *platform, uint16_t slot, uint8_t mark)
{
    return slot == URDOS_SLOT_NONE ||
           urdos_fs_write(&platform->fs, platform->registry, (uint32_t)slot * URDOS_PROFILE_RECORD + R_MARK, &mark, 1u);
}

/* The mark of a record without the v3 bit: MARK_ON, MARK_OFF, or anything else for none ('FF' never has the bit taken off). */
static uint8_t mark_of(const uint8_t record[URDOS_PROFILE_RECORD])
{
    return (record[R_MARK] == MARK_NONE) ? MARK_NONE : (uint8_t)(record[R_MARK] & (uint8_t)~MARK_V3);
}

bool urdos_platform_marked(const urdos_platform *platform, uint16_t *off, uint16_t *on)
{
    uint8_t record[URDOS_PROFILE_RECORD];
    uint16_t i;

    *off = URDOS_SLOT_NONE;
    *on = URDOS_SLOT_NONE;
    if (!platform->mounted) {
        return false;
    }
    for (i = 0u; i < platform->shape.slots; i++) {
        if (!record_of(platform, i, record)) {
            continue;
        }
        if (mark_of(record) == MARK_OFF) {
            *off = i;
        } else if (mark_of(record) == MARK_ON) {
            *on = i;
        }
    }
    return *off != URDOS_SLOT_NONE || *on != URDOS_SLOT_NONE;
}

bool urdos_platform_marked_v3(const urdos_platform *platform)
{
    uint8_t record[URDOS_PROFILE_RECORD];
    uint16_t i;

    if (!platform->mounted) {
        return false;
    }
    for (i = 0u; i < platform->shape.slots; i++) {
        if (record_of(platform, i, record) && (mark_of(record) == MARK_OFF || mark_of(record) == MARK_ON) && (record[R_MARK] & MARK_V3) != 0u) {
            return true;
        }
    }
    return false;
}

urdos_platform_error urdos_platform_mark_switch(urdos_platform *platform, uint16_t off, uint16_t on, bool v3_peer)
{
    return urdos_platform_mark_switch_on(platform, port_of_off(platform, off), off, on, v3_peer);
}

urdos_platform_error urdos_platform_mark_switch_on(urdos_platform *platform, uint8_t port, uint16_t off, uint16_t on, bool v3_peer)
{
    uint8_t v3 = v3_peer ? MARK_V3 : 0u;
    uint16_t marked_off;
    uint16_t marked_on;
    urdos_platform_error error = switch_checked(platform, port, off, on);

    if (error != URDOS_PLATFORM_OK) {
        return error;
    }
    if (urdos_platform_marked(platform, &marked_off, &marked_on)) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    /* The target's record says the port the marks are for (`off`'s is its port already). */
    if (!urdos_platform_reset_given_up(platform) || !mark_write(platform, off, (uint8_t)(MARK_OFF | v3)) || !mark_write(platform, on, (uint8_t)(MARK_ON | v3)) ||
        (on != URDOS_SLOT_NONE && !port_write(platform, on, port))) {
        urdos_tx_doom(&platform->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    return URDOS_PLATFORM_OK;
}

bool urdos_platform_marked_port(const urdos_platform *platform, uint8_t *port)
{
    uint8_t record[URDOS_PROFILE_RECORD];
    uint16_t off;
    uint16_t on;

    if (!urdos_platform_marked(platform, &off, &on) || !record_of(platform, (on != URDOS_SLOT_NONE) ? on : off, record)) {
        return false;
    }
    *port = port_of(record);
    return true;
}

urdos_platform_error urdos_platform_unmark(urdos_platform *platform)
{
    uint16_t off;
    uint16_t on;

    (void)urdos_platform_marked(platform, &off, &on);
    if (!mark_write(platform, off, MARK_NONE) || !mark_write(platform, on, MARK_NONE)) {
        urdos_tx_doom(&platform->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    return URDOS_PLATFORM_OK;
}

urdos_platform_error urdos_platform_carry_out(urdos_platform *platform)
{
    uint16_t off;
    uint16_t on;
    urdos_platform_error error;

    uint8_t port = 0u;

    if (!urdos_platform_marked(platform, &off, &on)) {
        return URDOS_PLATFORM_OK;
    }
    error = urdos_platform_marked_port(platform, &port) ? urdos_platform_switch_on(platform, port, off, on) : URDOS_PLATFORM_ERR_STATE;
    if (error == URDOS_PLATFORM_OK) {
        error = urdos_platform_unmark(platform);
    }
    return error;
}

urdos_platform_error urdos_platform_switch(urdos_platform *platform, uint16_t off, uint16_t on)
{
    return urdos_platform_switch_on(platform, port_of_off(platform, off), off, on);
}

urdos_platform_error urdos_platform_switch_on(urdos_platform *platform, uint8_t port, uint16_t off, uint16_t on)
{
    uint8_t disabled = (uint8_t)URDOS_PROFILE_DISABLED;
    uint8_t enabled = (uint8_t)URDOS_PROFILE_ENABLED;
    /* Both checked before either is written: a refusal leaves the registry as it was. */
    urdos_platform_error error = switch_checked(platform, port, off, on);

    if (error != URDOS_PLATFORM_OK) {
        return error;
    }
    if (!urdos_platform_reset_given_up(platform) ||
        (off != URDOS_SLOT_NONE && !urdos_fs_write(&platform->fs, platform->registry, (uint32_t)off * URDOS_PROFILE_RECORD + R_STATE, &disabled, 1u)) ||
        (on != URDOS_SLOT_NONE && (!port_write(platform, on, port) || !urdos_fs_write(&platform->fs, platform->registry, (uint32_t)on * URDOS_PROFILE_RECORD + R_STATE, &enabled, 1u)))) {
        urdos_tx_doom(&platform->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    platform->moves++;
    return URDOS_PLATFORM_OK;
}

urdos_platform_error urdos_platform_profile_describe(urdos_platform *platform, uint16_t slot, const uint8_t iccid[URDOS_PROFILE_ICCID_LEN],
                                                     uint8_t profile_class, uint8_t ppr)
{
    uint8_t record[URDOS_PROFILE_RECORD];

    if (!platform->mounted || slot >= platform->shape.slots || iccid == NULL || profile_class > 2u) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!record_of(platform, slot, record) || record[R_STATE] == (uint8_t)URDOS_PROFILE_DEFAULT) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    record[R_DESCRIBED] = 1u;
    record[R_CLASS] = profile_class;
    memcpy(&record[R_ICCID], iccid, URDOS_PROFILE_ICCID_LEN);
    record[R_PPR] = ppr;
    if (!urdos_platform_reset_given_up(platform) || !urdos_fs_write(&platform->fs, platform->registry, (uint32_t)slot * URDOS_PROFILE_RECORD, record, sizeof(record))) {
        urdos_tx_doom(&platform->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    return URDOS_PLATFORM_OK;
}

/* The mark set on `slot` and taken off the other records of `port` (every port: URDOS_MEP_PORTS_MAX). */
static urdos_platform_error resume_mark(urdos_platform *platform, uint8_t port, uint16_t slot)
{
    uint8_t record[URDOS_PROFILE_RECORD];
    uint16_t i;

    if (!platform->mounted || (slot != URDOS_SLOT_NONE && slot >= platform->shape.slots) || (port != URDOS_MEP_PORTS_MAX && !port_fine(port))) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (slot != URDOS_SLOT_NONE && (!record_of(platform, slot, record) || record[R_STATE] == (uint8_t)URDOS_PROFILE_DEFAULT)) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    for (i = 0u; i < platform->shape.slots; i++) {
        uint8_t want = (i == slot) ? 1u : 0xFFu;

        if (!record_of(platform, i, record) || record[R_RESUME] == want || (i != slot && port != URDOS_MEP_PORTS_MAX && port_of(record) != port)) {
            continue;
        }
        if (!urdos_fs_write(&platform->fs, platform->registry, (uint32_t)i * URDOS_PROFILE_RECORD + R_RESUME, &want, 1u)) {
            urdos_tx_doom(&platform->tx);
            return URDOS_PLATFORM_ERR_STORAGE;
        }
    }
    return URDOS_PLATFORM_OK;
}

urdos_platform_error urdos_platform_profile_resume(urdos_platform *platform, uint16_t slot)
{
    return resume_mark(platform, URDOS_MEP_PORTS_MAX, slot);
}

urdos_platform_error urdos_platform_profile_resume_on(urdos_platform *platform, uint8_t port, uint16_t slot)
{
    return resume_mark(platform, port_fine(port) ? port : (uint8_t)(URDOS_MEP_PORTS_MAX + 1u), slot);
}

urdos_platform_error urdos_platform_profile_preinstalled(urdos_platform *platform, uint16_t slot)
{
    uint8_t record[URDOS_PROFILE_RECORD];
    uint8_t one = 1u;

    if (!platform->mounted || slot >= platform->shape.slots) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!record_of(platform, slot, record) || record[R_STATE] == (uint8_t)URDOS_PROFILE_DEFAULT) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    if (!urdos_fs_write(&platform->fs, platform->registry, (uint32_t)slot * URDOS_PROFILE_RECORD + R_ORIGIN, &one, 1u)) {
        urdos_tx_doom(&platform->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    return URDOS_PLATFORM_OK;
}

bool urdos_platform_profile_about(const urdos_platform *platform, uint16_t slot, urdos_profile_about *about)
{
    static const uint8_t ISD_P[URDOS_PROFILE_AID_LEN] = { 0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x10, 0x00 };
    uint8_t record[URDOS_PROFILE_RECORD];

    memset(about, 0, sizeof(*about));
    if (!platform->mounted || !record_of(platform, slot, record) || record[R_STATE] == (uint8_t)URDOS_PROFILE_DEFAULT) {
        return false;
    }
    about->state = record[R_STATE];
    about->resume = record[R_RESUME] == 1u;
    about->preinstalled = record[R_ORIGIN] == 1u;
    about->described = record[R_DESCRIBED] == 1u;
    if (about->described) {
        about->profile_class = record[R_CLASS];
        about->ppr = record[R_PPR];
        memcpy(about->iccid, &record[R_ICCID], URDOS_PROFILE_ICCID_LEN);
    }
    /* SGP.02 v4.2 Annex H: '00 00 10' to '00 FF FF', the slot's number added to the first. */
    memcpy(about->aid, ISD_P, sizeof(ISD_P));
    about->aid[13] = (uint8_t)((0x10u + slot) >> 8);
    about->aid[14] = (uint8_t)(0x10u + slot);
    return true;
}

urdos_platform_error urdos_platform_profile_open(urdos_platform *platform, uint16_t slot, urdos_profile *profile, uint16_t *table,
                                                 uint16_t entries)
{
    uint8_t record[URDOS_PROFILE_RECORD];
    unsigned i;
    unsigned place = URDOS_PLATFORM_OPEN_MAX;

    memset(profile, 0, sizeof(*profile));
    if (!platform->mounted || slot >= platform->shape.slots || table == NULL) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!record_of(platform, slot, record)) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    if (get16(&record[R_ROOM]) > entries) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    for (i = 0u; i < URDOS_PLATFORM_OPEN_MAX; i++) {
        if (platform->opened[i] != NULL && platform->opened[i]->slot == slot) {
            return URDOS_PLATFORM_ERR_STATE;
        }
        if (platform->opened[i] == NULL && place == URDOS_PLATFORM_OPEN_MAX) {
            place = i;
        }
    }
    if (place == URDOS_PLATFORM_OPEN_MAX) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    profile->platform = platform;
    profile->table = table;
    profile->room = get16(&record[R_ROOM]);
    profile->slot = slot;
    if (!load_profile(platform, profile)) {
        return URDOS_PLATFORM_ERR_FORMAT;
    }
    profile->open = true;
    platform->opened[place] = profile;
    platform->promises_stale = true;
    return URDOS_PLATFORM_OK;
}

void urdos_platform_profile_close(urdos_profile *profile)
{
    unsigned i;

    if (profile->platform != NULL) {
        for (i = 0u; i < URDOS_PLATFORM_OPEN_MAX; i++) {
            if (profile->platform->opened[i] == profile) {
                profile->platform->opened[i] = NULL;
            }
        }
        profile->platform->promises_stale = true;
    }
    profile->open = false;
    profile->view = false;
    profile->fs = NULL;
}

static bool descriptor_of(const urdos_platform *p, uint16_t owner, unsigned kind, uint8_t d[AREA_DESCRIPTOR]);
static bool area_drop(urdos_platform *p, uint16_t owner, unsigned kind);

/*
 * A489: an ELF upgrade session of the slot that goes (GP Amendment H v1.1's record,
 * urdos/elf_upgrade.h) goes with it: its owner's package area, instances and saved
 * data are gone, and a session left would answer [start] '6900' until an [abort].
 * One of another slot or of the ISD-A stays. False: it could not be read or removed.
 */
static bool elf_session_dropped(urdos_platform *p, uint16_t slot)
{
    urdos_node file = urdos_fs_child(&p->fs, urdos_fs_mf(&p->fs), ITEMS[URDOS_PLATFORM_ELF_UPGRADE].fid);
    urdos_file_info info;
    uint8_t owner[2];

    if (file == URDOS_NODE_NONE) {
        return true;
    }
    if (!urdos_fs_info(&p->fs, file, &info)) {
        return false;
    }
    /* A record too short to name an owner names none. */
    if (info.size < URDOS_PLATFORM_ELF_OWNER_AT + 2u) {
        return true;
    }
    if (!urdos_fs_read(&p->fs, file, URDOS_PLATFORM_ELF_OWNER_AT, owner, 2u)) {
        return false;
    }
    return get16(owner) != slot || urdos_platform_put(p, URDOS_PLATFORM_ELF_UPGRADE, NULL, 0u) == URDOS_PLATFORM_OK;
}

/* The profile of a slot gone, read from its table's file: its pages wiped and free, its table and its record gone. */
static urdos_platform_error drop(urdos_platform *p, uint16_t slot)
{
    uint8_t blank[URDOS_SLICE_UNIT_MAX];
    uint8_t record[URDOS_PROFILE_RECORD];
    urdos_node table;
    uint16_t room;
    bool ok = true;
    uint16_t i;

    /* MEP: a profile enabled on a port may be the one that goes (eUICCMemoryReset): the port's card looks again. */
    p->moves++;
    if (!record_of(p, slot, record)) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    room = get16(&record[R_ROOM]);
    table = urdos_fs_child(&p->fs, urdos_fs_mf(&p->fs), get16(&record[R_TABLE]));
    ok = table != URDOS_NODE_NONE;
    /* Its areas with it, wiped as its file system's pages are: the slices of a profile go whole. */
    for (i = 0u; ok && i < URDOS_AREA_KINDS; i++) {
        uint8_t d[AREA_DESCRIPTOR];

        ok = !descriptor_of(p, slot, i, d) || area_drop(p, slot, i);
    }
    /* What the pages hold goes before they are anybody else's: a profile's keys are in them. */
    memset(blank, 0xFF, p->unit);
    for (i = 0u; ok && i < room; i++) {
        uint8_t raw[2];

        ok = urdos_fs_read(&p->fs, table, 2u * (uint32_t)i, raw, 2u);
        if (ok && get16(raw) != URDOS_SLICE_HOLE) {
            ok = get16(raw) < p->pages && p->storage->write(p->storage->ctx, (uint32_t)get16(raw) * p->unit, blank, p->unit);
        }
    }
    memset(record, 0xFF, sizeof(record));
    /* The profile's metadata (urdos/metadata.h) goes with it, whoever drops it: DeleteProfile, the memory reset, the start's recovery. */
    ok = ok && urdos_fs_delete(&p->fs, table) == URDOS_FS_OK &&
         urdos_fs_write(&p->fs, p->registry, (uint32_t)slot * URDOS_PROFILE_RECORD, record, sizeof(record)) &&
         urdos_platform_file_resize(p, URDOS_PLATFORM_FILE_METADATA(slot), 0u) == URDOS_PLATFORM_OK &&
         /* Its connectivity parameters (urdos/connectivity.h) and its RPM configuration (urdos/rpm.h). */
         urdos_platform_file_resize(p, (uint16_t)(0x7500u + slot), 0u) == URDOS_PLATFORM_OK &&
         urdos_platform_file_resize(p, (uint16_t)(0x7600u + slot), 0u) == URDOS_PLATFORM_OK &&
         /* Its EnterpriseConfiguration (urdos/enterprise.h). */
         urdos_platform_file_resize(p, (uint16_t)(0x7700u + slot), 0u) == URDOS_PLATFORM_OK &&
         /* A489: its ELF upgrade session. */
         elf_session_dropped(p, slot);
    /*
     * And the room the profile's table and metadata held in the platform's own file system given back now, its
     * gaps closed and the pages above its content returned (squeeze), not only when room runs out
     * (urdos_platform_fits). A file made after them (the notifications', made at the profile's first result and
     * never removed) otherwise kept the page they reached, and EUICCInfo2's free memory stayed a page below what
     * the card had before the profile (SGP.22 v2.7 clause 5.5.5: the ISD-P "and all the related Profile Components
     * SHALL be deleted"; tests/test_rsp_test_profile.py). Inside the caller's transaction, as every write here.
     */
    ok = ok && squeeze(p, &p->slice, &p->fs);
    p->bitmap_stale = true;
    p->promises_stale = true;
    if (!ok) {
        urdos_tx_doom(&p->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    return URDOS_PLATFORM_OK;
}

urdos_platform_error urdos_platform_profile_delete(urdos_profile *profile)
{
    urdos_platform *p = profile->platform;
    uint16_t slot = profile->slot;

    if (p == NULL || !profile->open || !p->tx.open) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    urdos_platform_profile_close(profile);
    return urdos_platform_reset_given_up(p) ? drop(p, slot) : URDOS_PLATFORM_ERR_STORAGE;
}

/* Whether a slot holds the default file system, which is never dropped. */
static bool is_default(const urdos_platform *p, uint16_t slot)
{
    uint8_t record[URDOS_PROFILE_RECORD];

    return record_of(p, slot, record) && record[R_STATE] == (uint8_t)URDOS_PROFILE_DEFAULT;
}

urdos_platform_error urdos_platform_profile_drop(urdos_platform *platform, uint16_t slot)
{
    if (!platform->mounted || slot >= platform->shape.slots) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!platform->tx.open || is_open(platform, slot) || is_default(platform, slot)) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    return urdos_platform_reset_given_up(platform) ? drop(platform, slot) : URDOS_PLATFORM_ERR_STORAGE;
}

/*
 * The default file system's MF carries its own access rule, in the expanded
 * format ('AB', TS 102 221 v18.4 clause 11.1.1.4.7.2), so that its FCP has the one security attribute Table 11.3 asks of
 * it ("C4: Exactly one shall be present") and that attribute resolves; without one the FCP was '8B' to EF.ARR '0000'
 * record 0 (clause 11.1.1.4.7.3: "EFARR File ID", "EFARR Record number"), which this file system does not have. The rule:
 * one AM_DO '80' with every access mode of a DF (b1 to b7, coded by ISO/IEC 7816-4 as clause 9.2.2 says) and the SC_DO
 * '97 00', NEVer (Table 9.2, level 7; the form of clause 9.2.6): the default file system has no ADM, as EF UMPC's rule
 * says (core/src/files.c urdos_umpc_make_default), and NEVer is what the MF without a rule already gave: "If the UICC
 * cannot determine the access condition for the requested access to a file, then the requested access to this file shall
 * not be granted" (clause 9.2.0). SELECT and STATUS ask no condition (clause 9.2.0: "commands other than SELECT and
 * STATUS/GET RESPONSE").
 */
static urdos_fs_error default_mf_rule(urdos_fs *fs, urdos_node mf)
{
    static const uint8_t rule[] = { 0x80u, 0x01u, 0x7Fu, 0x97u, 0x00u };
    urdos_object_info attributes;

    attributes.kind = URDOS_OBJECT_SECURITY;
    attributes.variant = URDOS_TAG_SECURITY_EXPANDED;
    attributes.options = 0u;
    attributes.owner = mf;
    attributes.size = (uint16_t)sizeof(rule);
    return urdos_fs_object_create(fs, &attributes, rule);
}

urdos_platform_error urdos_platform_default_create(urdos_platform *platform, uint16_t slot, urdos_profile *profile, uint16_t *table,
                                                   uint16_t entries, urdos_fs *fs)
{
    /* The MF is all it holds: four units of room are more than it takes. */
    static const uint16_t room = 4u;
    urdos_file_spec spec;
    urdos_node mf = URDOS_NODE_NONE;
    urdos_platform_error error;
    uint8_t state = (uint8_t)URDOS_PROFILE_DEFAULT;
    uint16_t other;

    if (fs == NULL) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!platform->mounted) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    /* One default file system a platform. */
    for (other = 0u; other < platform->shape.slots; other++) {
        if (is_default(platform, other)) {
            return URDOS_PLATFORM_ERR_STATE;
        }
    }
    error = urdos_platform_profile_create(platform, slot, room);
    if (error != URDOS_PLATFORM_OK) {
        return error;
    }
    error = urdos_platform_profile_open(platform, slot, profile, table, entries);
    if (error != URDOS_PLATFORM_OK) {
        urdos_tx_doom(&platform->tx);
        return error;
    }
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_MF;
    spec.fid = 0x3F00u;
    spec.parent = URDOS_NODE_NONE;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.sfi_mode = URDOS_SFI_NONE;
    spec.link = URDOS_NODE_NONE;
    /*
     * Shareable: a channel is opened from the basic one with the MF current (TS 102 221 v18.4 clause 8.7, a DF that is
     * not shareable refuses it), and every channel of the ISD-R has it current while another selects it (clause 8.8).
     */
    spec.shareable = true;
    /*
     * And EF UMPC with the card's own values (SGP.22 v2.7 and v3.1 clause 3.4.3), so that a profile's
     * byte 2 is taken against it (urdos_umpc_t_op) and the Device reads it with no profile enabled.
     */
    if (urdos_fs_format(fs, &profile->slice.storage, 4u, 0u, 2u) != URDOS_FS_OK || urdos_fs_create(fs, &spec, &mf) != URDOS_FS_OK ||
        default_mf_rule(fs, mf) != URDOS_FS_OK || urdos_umpc_make_default(fs, mf, &urdos_build_features) != URDOS_FS_OK) {
        urdos_tx_doom(&platform->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    if (!urdos_fs_write(&platform->fs, platform->registry, (uint32_t)slot * URDOS_PROFILE_RECORD + R_STATE, &state, 1u)) {
        urdos_tx_doom(&platform->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    urdos_platform_profile_bind(profile, fs);
    return URDOS_PLATFORM_OK;
}

bool urdos_platform_current(const urdos_platform *platform, uint16_t *slot, bool *enabled)
{
    return urdos_platform_current_on(platform, 0u, slot, enabled);
}

bool urdos_platform_current_on(const urdos_platform *platform, uint8_t port, uint16_t *slot, bool *enabled)
{
    uint8_t record[URDOS_PROFILE_RECORD];
    bool found = false;
    uint16_t i;

    *enabled = false;
    if (!platform->mounted || !port_fine(port)) {
        return false;
    }
    for (i = 0u; i < platform->shape.slots; i++) {
        if (!record_of(platform, i, record)) {
            continue;
        }
        if (record[R_STATE] == (uint8_t)URDOS_PROFILE_ENABLED && port_of(record) == port) {
            *slot = i;
            *enabled = true;
            return true;
        }
        if (record[R_STATE] == (uint8_t)URDOS_PROFILE_DEFAULT) {
            *slot = i;
            found = true;
        }
    }
    return found;
}

/* A view's slice takes no page, keeps no entry and is promised nothing (urdos_platform_default_view). */
static bool view_page(void *owner, uint16_t *page)
{
    (void)owner;
    (void)page;
    return false;
}

static bool view_entry(void *owner, uint16_t unit, uint16_t page)
{
    (void)owner;
    (void)unit;
    (void)page;
    return false;
}

static bool view_room(void *owner, urdos_slice *slice, uint32_t octets)
{
    (void)owner;
    (void)slice;
    (void)octets;
    return false;
}

urdos_platform_error urdos_platform_default_view(urdos_platform *platform, uint16_t slot, urdos_profile *profile, uint16_t *table,
                                                 uint16_t entries)
{
    uint8_t record[URDOS_PROFILE_RECORD];

    memset(profile, 0, sizeof(*profile));
    if (!platform->mounted || slot >= platform->shape.slots || table == NULL) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!record_of(platform, slot, record) || record[R_STATE] != (uint8_t)URDOS_PROFILE_DEFAULT) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    if (get16(&record[R_ROOM]) > entries) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    profile->platform = platform;
    profile->table = table;
    profile->room = get16(&record[R_ROOM]);
    profile->slot = slot;
    if (!load_profile(platform, profile)) {
        return URDOS_PLATFORM_ERR_FORMAT;
    }
    profile->slice.alloc = view_page;
    profile->slice.keep = view_entry;
    profile->slice.room = view_room;
    profile->open = true;
    profile->view = true;
    return URDOS_PLATFORM_OK;
}

urdos_platform_error urdos_platform_recover(urdos_platform *platform, uint16_t *dropped)
{
    uint16_t slot;

    *dropped = 0u;
    if (!platform->mounted || !platform->tx.open) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    for (slot = 0u; slot < platform->shape.slots; slot++) {
        uint8_t record[URDOS_PROFILE_RECORD];

        if (record_of(platform, slot, record) && record[R_STATE] == (uint8_t)URDOS_PROFILE_INSTALLING && !is_open(platform, slot)) {
            urdos_platform_error error = drop(platform, slot);

            if (error != URDOS_PLATFORM_OK) {
                return error;
            }
            (*dropped)++;
        }
    }
    return URDOS_PLATFORM_OK;
}

/* ---- the files of the platform's file system that another module keeps (urdos/platform.h) ---- */

static urdos_node module_file(const urdos_platform *p, uint16_t fid)
{
    if (!p->mounted || fid < URDOS_PLATFORM_FILE_FIRST) {
        return URDOS_NODE_NONE;
    }
    return urdos_fs_child(&p->fs, urdos_fs_mf(&p->fs), fid);
}

/*
 * What the file system said of a creation or a growth. "Full" is no failure of the storage: nothing was written for
 * it. Unless the platform, asked for room, lost the transaction while it gave pages back: then it is one.
 */
static urdos_platform_error module_said(urdos_platform *p, urdos_fs_error error)
{
    if (error == URDOS_FS_OK) {
        return URDOS_PLATFORM_OK;
    }
    if (error == URDOS_FS_ERR_FULL && !p->tx.lost) {
        return URDOS_PLATFORM_ERR_FULL;
    }
    urdos_tx_doom(&p->tx);
    return URDOS_PLATFORM_ERR_STORAGE;
}

urdos_platform_error urdos_platform_file_resize(urdos_platform *platform, uint16_t fid, uint32_t size)
{
    urdos_file_spec spec;
    urdos_node file;

    if (!platform->mounted || fid < URDOS_PLATFORM_FILE_FIRST || size > 0xFFFFu) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!platform->tx.open) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    file = module_file(platform, fid);
    if (file != URDOS_NODE_NONE) {
        if (size != 0u) {
            return module_said(platform, urdos_fs_resize(&platform->fs, file, size));
        }
        /*
         * A file of the platform's gone gives its room back at once, as a profile's deletion
         * does (drop): otherwise its body stays a gap below the next file made (the eIM rollback
         * basis, an eIM configuration's files), and the card's free pages and room fall by its
         * size each time until room runs short in a transaction (tests/test_leak1.c).
         */
        if (urdos_fs_delete(&platform->fs, file) != URDOS_FS_OK || !squeeze(platform, &platform->slice, &platform->fs)) {
            urdos_tx_doom(&platform->tx);
            return URDOS_PLATFORM_ERR_STORAGE;
        }
        return URDOS_PLATFORM_OK;
    }
    if (size == 0u) {
        return URDOS_PLATFORM_OK;
    }
    /* As own_file makes one, with the file system's own word for why not. */
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_EF_TRANSPARENT;
    spec.fid = fid;
    spec.parent = urdos_fs_mf(&platform->fs);
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.size = size;
    spec.sfi_mode = URDOS_SFI_NONE;
    spec.link = URDOS_NODE_NONE;
    return module_said(platform, urdos_fs_create(&platform->fs, &spec, &file));
}

bool urdos_platform_file_size(const urdos_platform *platform, uint16_t fid, uint32_t *size)
{
    urdos_node file = module_file(platform, fid);
    urdos_file_info info;

    *size = 0u;
    if (file == URDOS_NODE_NONE || !urdos_fs_info(&platform->fs, file, &info)) {
        return false;
    }
    *size = info.size;
    return true;
}

bool urdos_platform_file_read(const urdos_platform *platform, uint16_t fid, uint32_t offset, uint8_t *out, size_t len)
{
    urdos_node file = module_file(platform, fid);
    urdos_file_info info;

    if (file == URDOS_NODE_NONE || !urdos_fs_info(&platform->fs, file, &info) || offset > info.size || len > info.size - offset ||
        (out == NULL && len > 0u)) {
        return false;
    }
    return len == 0u || urdos_fs_read(&platform->fs, file, offset, out, len);
}

urdos_platform_error urdos_platform_file_write(urdos_platform *platform, uint16_t fid, uint32_t offset, const uint8_t *data, size_t len)
{
    urdos_node file = module_file(platform, fid);
    urdos_file_info info;

    if (file == URDOS_NODE_NONE || !urdos_fs_info(&platform->fs, file, &info) || offset > info.size || len > info.size - offset ||
        (data == NULL && len > 0u)) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!platform->tx.open) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    if (len > 0u && !urdos_fs_write(&platform->fs, file, offset, data, len)) {
        urdos_tx_doom(&platform->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    return URDOS_PLATFORM_OK;
}

/* ---- the areas of a profile and of the ISD-A (urdos/platform.h, rows 1 and 3) ---- */

/* The owners an area can have, one after the other: every slot, then the ISD-A. */
static uint16_t owner_at(const urdos_platform *p, uint16_t index)
{
    return (index < p->shape.slots) ? index : (uint16_t)URDOS_AREA_ISDA;
}

/* An area's name: in its owner's record, or in the ISD-A's file. False when the owner has none of the kind. */
static bool descriptor_of(const urdos_platform *p, uint16_t owner, unsigned kind, uint8_t d[AREA_DESCRIPTOR])
{
    uint8_t record[URDOS_PROFILE_RECORD];

    if (kind >= URDOS_AREA_KINDS) {
        return false;
    }
    if (owner == URDOS_AREA_ISDA) {
        urdos_node file = urdos_fs_child(&p->fs, urdos_fs_mf(&p->fs), FID_ISDA_AREAS);

        if (file == URDOS_NODE_NONE || !urdos_fs_read(&p->fs, file, AREA_DESCRIPTOR * kind, d, AREA_DESCRIPTOR)) {
            return false;
        }
    } else if (record_of(p, owner, record)) {
        memcpy(d, &record[R_AREAS + AREA_DESCRIPTOR * kind], AREA_DESCRIPTOR);
    } else {
        return false;
    }
    return get16(d) != 0xFFFFu;
}

/* A name that can be: a room the table and, for a heap, the handles can address, its own table's identifier, an extent inside the room. */
static bool descriptor_sane(const urdos_platform *p, uint16_t owner, unsigned kind, const uint8_t d[AREA_DESCRIPTOR])
{
    uint16_t room = get16(d);

    return room != 0u && room <= URDOS_AREA_ROOM_MOST && get16(&d[2]) == FID_AREA_TABLE(kind, owner) &&
           get32(&d[4]) <= (uint32_t)room * p->unit && (kind != (unsigned)URDOS_AREA_HEAP || (uint32_t)room * p->unit <= URDOS_AREA_HEAP_MOST);
}

static bool descriptor_write(urdos_platform *p, uint16_t owner, unsigned kind, uint32_t at, const uint8_t *data, size_t len)
{
    if (owner == URDOS_AREA_ISDA) {
        urdos_node file = urdos_fs_child(&p->fs, urdos_fs_mf(&p->fs), FID_ISDA_AREAS);

        return file != URDOS_NODE_NONE && urdos_fs_write(&p->fs, file, AREA_DESCRIPTOR * kind + at, data, len);
    }
    return urdos_fs_write(&p->fs, p->registry, (uint32_t)owner * URDOS_PROFILE_RECORD + R_AREAS + AREA_DESCRIPTOR * kind + at, data, len);
}

/* The entries of a table's file, `count` of them from the first, each handed to `each`; read in blocks as load_profile reads. */
typedef bool (*entry_seen)(void *ctx, uint16_t unit, uint16_t page);

static bool each_entry(const urdos_platform *p, urdos_node table, uint16_t count, entry_seen each, void *ctx)
{
    uint16_t i;

    for (i = 0u; i < count;) {
        uint8_t raw[2u * TABLE_READ_ENTRIES];
        uint16_t n = (uint16_t)(count - i);
        uint16_t k;

        if (n > TABLE_READ_ENTRIES) {
            n = TABLE_READ_ENTRIES;
        }
        if (!urdos_fs_read(&p->fs, table, 2u * (uint32_t)i, raw, 2u * (uint32_t)n)) {
            return false;
        }
        for (k = 0u; k < n; k++) {
            if (!each(ctx, (uint16_t)(i + k), get16(&raw[2u * k]))) {
                return false;
            }
        }
        i = (uint16_t)(i + n);
    }
    return true;
}

static urdos_node area_table(const urdos_platform *p, uint16_t owner, unsigned kind)
{
    return urdos_fs_child(&p->fs, urdos_fs_mf(&p->fs), FID_AREA_TABLE(kind, owner));
}

/* The units an extent covers. */
static uint32_t covered(const urdos_platform *p, uint32_t extent)
{
    return (extent + p->unit - 1u) / p->unit;
}

typedef struct marking {
    urdos_platform *platform;
    uint16_t kept; /* the units inside the extent: every page is one of theirs */
} marking;

static bool mark_page(void *ctx, uint16_t unit, uint16_t page)
{
    marking *m = ctx;

    if (page == URDOS_SLICE_HOLE) {
        return true;
    }
    /* A page outside the storage, named twice, or past the extent (where an area reads 'FF' always): no such tables. */
    if (page >= m->platform->pages || bit(m->platform, page) || unit >= m->kept) {
        return false;
    }
    set_bit(m->platform, page);
    return true;
}

/* The pages of every area into the bitmap; false for a name or a table that cannot be. */
static bool add_areas(urdos_platform *p)
{
    uint16_t index;

    for (index = 0u; index <= p->shape.slots; index++) {
        uint16_t owner = owner_at(p, index);
        unsigned kind;

        for (kind = 0u; kind < URDOS_AREA_KINDS; kind++) {
            uint8_t d[AREA_DESCRIPTOR];
            marking m;
            urdos_node table;

            if (!descriptor_of(p, owner, kind, d)) {
                continue;
            }
            table = area_table(p, owner, kind);
            m.platform = p;
            m.kept = (uint16_t)covered(p, get32(&d[4]));
            if (!descriptor_sane(p, owner, kind, d) || table == URDOS_NODE_NONE || !each_entry(p, table, get16(d), mark_page, &m)) {
                return false;
            }
        }
    }
    return true;
}

static bool area_is_open(const urdos_platform *p, uint16_t owner, unsigned kind)
{
    unsigned i;

    for (i = 0u; i < URDOS_PLATFORM_AREAS_OPEN_MAX; i++) {
        if (p->areas[i] != NULL && p->areas[i]->owner == owner && p->areas[i]->kind == kind) {
            return true;
        }
    }
    return false;
}

static bool count_hole(void *ctx, uint16_t unit, uint16_t page)
{
    uint32_t *holes = ctx;

    (void)unit;
    *holes += (page == URDOS_SLICE_HOLE) ? 1u : 0u;
    return true;
}

/* What the areas that are not open are promised and have not taken: the holes among the units of each extent. */
static uint32_t closed_areas_promise(const urdos_platform *p)
{
    uint32_t holes = 0u;
    uint16_t index;

    for (index = 0u; index <= p->shape.slots; index++) {
        uint16_t owner = owner_at(p, index);
        unsigned kind;

        for (kind = 0u; kind < URDOS_AREA_KINDS; kind++) {
            uint8_t d[AREA_DESCRIPTOR];
            urdos_node table;

            if (area_is_open(p, owner, kind) || !descriptor_of(p, owner, kind, d) || !descriptor_sane(p, owner, kind, d)) {
                continue;
            }
            table = area_table(p, owner, kind);
            if (table != URDOS_NODE_NONE) {
                (void)each_entry(p, table, (uint16_t)covered(p, get32(&d[4])), count_hole, &holes);
            }
        }
    }
    return holes;
}

typedef struct finding {
    uint16_t page;
    bool found;
} finding;

static bool find_page(void *ctx, uint16_t unit, uint16_t page)
{
    finding *f = ctx;

    (void)unit;
    f->found = f->found || page == f->page;
    return true;
}

static urdos_page_owner area_page_owner(const urdos_platform *p, uint16_t page)
{
    uint16_t index;

    for (index = 0u; index <= p->shape.slots; index++) {
        uint16_t owner = owner_at(p, index);
        unsigned kind;

        for (kind = 0u; kind < URDOS_AREA_KINDS; kind++) {
            uint8_t d[AREA_DESCRIPTOR];
            urdos_node table;
            finding f = { page, false };

            if (!descriptor_of(p, owner, kind, d) || (table = area_table(p, owner, kind)) == URDOS_NODE_NONE) {
                continue;
            }
            if (each_entry(p, table, get16(d), find_page, &f) && f.found) {
                return (owner == URDOS_AREA_ISDA) ? URDOS_PAGE_ISDA : URDOS_PAGE_PROFILE;
            }
        }
    }
    return URDOS_PAGE_FREE;
}

static bool area_page(void *owner, uint16_t *page)
{
    urdos_area *area = owner;

    return give_page(area->platform, page);
}

/* An area's table is a file of the platform's, as a profile's is. */
static bool area_entry(void *owner, uint16_t unit, uint16_t page)
{
    urdos_area *area = owner;
    urdos_platform *p = area->platform;
    uint8_t raw[2];

    if (page == URDOS_SLICE_HOLE) {
        p->bitmap_stale = true;
    }
    put16(raw, page);
    return unit < area->room && urdos_fs_write(&p->fs, area->table_file, 2u * (uint32_t)unit, raw, 2u);
}

static bool area_asked(void *owner, urdos_slice *slice, uint32_t octets)
{
    urdos_area *area = owner;

    return urdos_platform_fits(area->platform, slice, octets);
}

static bool table_into_ram(void *ctx, uint16_t unit, uint16_t page)
{
    urdos_area *area = ctx;

    area->table[unit] = page;
    return true;
}

/* An opened area's name and table from the storage, and its slice on them; false when it is not there (any more). */
static bool load_area(urdos_platform *p, urdos_area *area)
{
    uint8_t d[AREA_DESCRIPTOR];

    if (!descriptor_of(p, area->owner, area->kind, d) || !descriptor_sane(p, area->owner, area->kind, d) || get16(d) != area->room) {
        return false;
    }
    area->table_file = area_table(p, area->owner, area->kind);
    if (area->table_file == URDOS_NODE_NONE || !each_entry(p, area->table_file, area->room, table_into_ram, area) ||
        !urdos_slice_attach(&area->slice, &p->tx, p->unit, area->table, area->room, area_page, area_entry, area)) {
        return false;
    }
    area->slice.room = area_asked;
    area->extent = get32(&d[4]);
    return true;
}

/* After an abort: the opened areas as the storage has them; one that is not there any more is closed. */
static void areas_again(urdos_platform *p)
{
    unsigned i;

    for (i = 0u; i < URDOS_PLATFORM_AREAS_OPEN_MAX; i++) {
        urdos_area *area = p->areas[i];

        if (area != NULL && !load_area(p, area)) {
            area->open = false;
            p->areas[i] = NULL;
        }
    }
}

typedef struct wiping {
    urdos_platform *platform;
    uint8_t blank[URDOS_SLICE_UNIT_MAX];
} wiping;

static bool wipe_page(void *ctx, uint16_t unit, uint16_t page)
{
    wiping *w = ctx;
    urdos_platform *p = w->platform;

    (void)unit;
    return page == URDOS_SLICE_HOLE || (page < p->pages && p->storage->write(p->storage->ctx, (uint32_t)page * p->unit, w->blank, p->unit));
}

/* An area gone, opened or not: its pages wiped and free (a heap's objects hold an applet's keys), its table and its name gone. */
static bool area_drop(urdos_platform *p, uint16_t owner, unsigned kind)
{
    static const uint8_t none[AREA_DESCRIPTOR] = { 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu };
    uint8_t d[AREA_DESCRIPTOR];
    urdos_node table;
    wiping w;
    unsigned i;
    bool ok;

    for (i = 0u; i < URDOS_PLATFORM_AREAS_OPEN_MAX; i++) {
        if (p->areas[i] != NULL && p->areas[i]->owner == owner && p->areas[i]->kind == kind) {
            p->areas[i]->open = false;
            p->areas[i] = NULL;
        }
    }
    if (!descriptor_of(p, owner, kind, d)) {
        return false;
    }
    table = area_table(p, owner, kind);
    w.platform = p;
    memset(w.blank, 0xFF, p->unit);
    ok = table != URDOS_NODE_NONE && each_entry(p, table, get16(d), wipe_page, &w) && urdos_fs_delete(&p->fs, table) == URDOS_FS_OK &&
         descriptor_write(p, owner, kind, 0u, none, sizeof(none));
    p->bitmap_stale = true;
    p->promises_stale = true;
    return ok;
}

/* A file of the platform's own, with the file system's own word for why not (as urdos_platform_file_resize makes one). */
static urdos_fs_error own_file_said(urdos_platform *p, uint16_t fid, uint32_t size, urdos_node *node)
{
    urdos_file_spec spec;

    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_EF_TRANSPARENT;
    spec.fid = fid;
    spec.parent = urdos_fs_mf(&p->fs);
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.size = size;
    spec.sfi_mode = URDOS_SFI_NONE;
    spec.link = URDOS_NODE_NONE;
    return urdos_fs_create(&p->fs, &spec, node);
}

/* Whether `owner` can have areas: the ISD-A, or a slot that holds a profile (the default file system is none). */
static bool owner_can(const urdos_platform *p, uint16_t owner)
{
    uint8_t record[URDOS_PROFILE_RECORD];

    return owner == URDOS_AREA_ISDA || (record_of(p, owner, record) && record[R_STATE] != (uint8_t)URDOS_PROFILE_DEFAULT);
}

static bool owner_in_range(const urdos_platform *p, uint16_t owner)
{
    return owner == URDOS_AREA_ISDA || owner < p->shape.slots;
}

urdos_platform_error urdos_platform_area_create(urdos_platform *platform, uint16_t owner, urdos_area_kind kind, uint16_t room)
{
    uint8_t d[AREA_DESCRIPTOR];
    urdos_node table = URDOS_NODE_NONE;
    urdos_node names = URDOS_NODE_NONE;
    urdos_platform_error error;

    if (!platform->mounted || (unsigned)kind >= URDOS_AREA_KINDS || !owner_in_range(platform, owner) || room == 0u ||
        room > URDOS_AREA_ROOM_MOST || (kind == URDOS_AREA_HEAP && (uint32_t)room * platform->unit > URDOS_AREA_HEAP_MOST)) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!platform->tx.open) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    if (!owner_can(platform, owner) || descriptor_of(platform, owner, kind, d)) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    /* The table: every entry a hole, which is what its file reads as before it is written. */
    error = module_said(platform, own_file_said(platform, FID_AREA_TABLE(kind, owner), 2u * (uint32_t)room, &table));
    if (error != URDOS_PLATFORM_OK) {
        return error;
    }
    if (owner == URDOS_AREA_ISDA && urdos_fs_child(&platform->fs, urdos_fs_mf(&platform->fs), FID_ISDA_AREAS) == URDOS_NODE_NONE) {
        error = module_said(platform, own_file_said(platform, FID_ISDA_AREAS, URDOS_AREA_KINDS * AREA_DESCRIPTOR, &names));
        if (error != URDOS_PLATFORM_OK) {
            /* "Nothing changed": the table made for it goes again. */
            if (error == URDOS_PLATFORM_ERR_FULL && urdos_fs_delete(&platform->fs, table) != URDOS_FS_OK) {
                urdos_tx_doom(&platform->tx);
                return URDOS_PLATFORM_ERR_STORAGE;
            }
            return error;
        }
    }
    put16(d, room);
    put16(&d[2], FID_AREA_TABLE(kind, owner));
    put32(&d[4], 0u);
    if (!descriptor_write(platform, owner, kind, 0u, d, sizeof(d))) {
        urdos_tx_doom(&platform->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    platform->promises_stale = true;
    return URDOS_PLATFORM_OK;
}

bool urdos_platform_area_info(const urdos_platform *platform, uint16_t owner, urdos_area_kind kind, uint16_t *room, uint32_t *extent)
{
    uint8_t d[AREA_DESCRIPTOR];

    *room = 0u;
    *extent = 0u;
    if (!platform->mounted || !owner_in_range(platform, owner) || !descriptor_of(platform, owner, (unsigned)kind, d)) {
        return false;
    }
    *room = get16(d);
    *extent = get32(&d[4]);
    return true;
}

urdos_platform_error urdos_platform_area_open(urdos_platform *platform, uint16_t owner, urdos_area_kind kind, urdos_area *area,
                                              uint16_t *table, uint16_t entries)
{
    uint8_t d[AREA_DESCRIPTOR];
    unsigned i;
    unsigned place = URDOS_PLATFORM_AREAS_OPEN_MAX;

    memset(area, 0, sizeof(*area));
    if (!platform->mounted || (unsigned)kind >= URDOS_AREA_KINDS || !owner_in_range(platform, owner) || table == NULL) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!descriptor_of(platform, owner, (unsigned)kind, d)) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    if (get16(d) > entries) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    for (i = 0u; i < URDOS_PLATFORM_AREAS_OPEN_MAX; i++) {
        if (platform->areas[i] != NULL && platform->areas[i]->owner == owner && platform->areas[i]->kind == (uint8_t)kind) {
            return URDOS_PLATFORM_ERR_STATE;
        }
        if (platform->areas[i] == NULL && place == URDOS_PLATFORM_AREAS_OPEN_MAX) {
            place = i;
        }
    }
    if (place == URDOS_PLATFORM_AREAS_OPEN_MAX) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    area->platform = platform;
    area->table = table;
    area->room = get16(d);
    area->owner = owner;
    area->kind = (uint8_t)kind;
    if (!load_area(platform, area)) {
        return URDOS_PLATFORM_ERR_FORMAT;
    }
    area->open = true;
    platform->areas[place] = area;
    platform->promises_stale = true;
    return URDOS_PLATFORM_OK;
}

void urdos_platform_area_close(urdos_area *area)
{
    unsigned i;

    if (area->platform != NULL) {
        for (i = 0u; i < URDOS_PLATFORM_AREAS_OPEN_MAX; i++) {
            if (area->platform->areas[i] == area) {
                area->platform->areas[i] = NULL;
            }
        }
        area->platform->promises_stale = true;
    }
    area->open = false;
}

/* From `extent` on: the rest of the last unit kept written 'FF', every page above it wiped and given back. */
static bool area_wipe_above(urdos_platform *p, urdos_area *area, uint32_t extent)
{
    uint8_t blank[URDOS_SLICE_UNIT_MAX];
    uint32_t kept = covered(p, extent);
    uint32_t i;

    memset(blank, 0xFF, p->unit);
    if (extent % p->unit != 0u && area->table[extent / p->unit] != URDOS_SLICE_HOLE &&
        !area->slice.storage.write(area->slice.storage.ctx, extent, blank, kept * p->unit - extent)) {
        return false;
    }
    for (i = kept; i < area->room; i++) {
        if (area->table[i] != URDOS_SLICE_HOLE && !p->storage->write(p->storage->ctx, (uint32_t)area->table[i] * p->unit, blank, p->unit)) {
            return false;
        }
    }
    return urdos_slice_trim(&area->slice, extent);
}

urdos_platform_error urdos_platform_area_extent(urdos_area *area, uint32_t extent)
{
    urdos_platform *p = area->platform;
    uint8_t raw[4];

    if (p == NULL || !area->open) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    if (extent > (uint32_t)area->room * p->unit) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!p->tx.open) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    if (extent == area->extent) {
        return URDOS_PLATFORM_OK;
    }
    if (covered(p, extent) > covered(p, area->extent)) {
        /*
         * A promise, as a body's: what lies above the other file systems' content may be given back for it first. A growth
         * inside the units the extent covers already adds no hole, so it is promised nothing new and asks nothing.
         */
        if (!urdos_platform_fits(p, &area->slice, extent - area->extent)) {
            return p->tx.lost ? URDOS_PLATFORM_ERR_STORAGE : URDOS_PLATFORM_ERR_FULL;
        }
    } else if (extent < area->extent && !area_wipe_above(p, area, extent)) {
        urdos_tx_doom(&p->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    put32(raw, extent);
    if (!descriptor_write(p, area->owner, area->kind, 4u, raw, sizeof(raw))) {
        urdos_tx_doom(&p->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    area->extent = extent;
    return URDOS_PLATFORM_OK;
}

urdos_platform_error urdos_platform_area_delete(urdos_platform *platform, uint16_t owner, urdos_area_kind kind)
{
    uint8_t d[AREA_DESCRIPTOR];

    if (!platform->mounted || (unsigned)kind >= URDOS_AREA_KINDS || !owner_in_range(platform, owner)) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!platform->tx.open) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    if (!descriptor_of(platform, owner, (unsigned)kind, d)) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    /*
     * And the room its table held in the platform's own file system is given back at once, as a profile's
     * deletion gives back its table's (drop). Without it the table's body stays a gap below the next file
     * made, which takes a page further on: each load that makes its owner's area and is refused (unmade() in
     * core/src/sd_load.c) leaves the card a page less of free pages and of room (EUICCInfo2's free memory,
     * ConfigureISDP's room for a profile) until room runs short in a transaction (tests/test_leak1.c).
     */
    if (!area_drop(platform, owner, (unsigned)kind) || !squeeze(platform, &platform->slice, &platform->fs)) {
        urdos_tx_doom(&platform->tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    return URDOS_PLATFORM_OK;
}

/*
 * Called first by every change to a profile or its record but the start's own recovery
 * (urdos_platform_recover drops by drop() alone, so a reset a power cut stopped is still there to be carried on).
 */
bool urdos_platform_reset_given_up(urdos_platform *platform)
{
    uint8_t intent[5];
    size_t len = 0u;

    return !urdos_platform_get(platform, URDOS_PLATFORM_MEMORY_RESET_INTENT, intent, sizeof(intent), &len) ||
           urdos_platform_put(platform, URDOS_PLATFORM_MEMORY_RESET_INTENT, NULL, 0u) == URDOS_PLATFORM_OK;
}
