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
 * UrdOS tests: the areas of a profile and of the ISD-A (urdos/platform.h, urdos/area.h, rows 1
 * and 3), on the store in both flash geometries and, for a heap past 64 KB, on a plain buffer. After every step that is
 * committed: a second platform mounted from the same storage holds the same state (every slice's content, every area's
 * room and extent, the free pages and the room that can be promised), and every page is exactly one thing.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "flash_model.h"
#include "urdos/area.h"
#include "urdos/platform.h"
#include "urdos/store.h"

#define LOGICAL 64u
#define ROOM 40u
#define FIRST 4u
#define P_ROOM 10u
#define PKG_ROOM 6u
#define HEAP_ROOM 8u
#define ISDA_HEAP_ROOM 10u
#define ISDA_PKG_ROOM 4u
#define TABLE_MOST 64u
#define WIDE_ROOM 60u
#define RESERVE 4u
#define ISDA URDOS_AREA_ISDA

static flash_model flash;
static urdos_store store;
static uint16_t map[2u * LOGICAL];
static urdos_platform live;
static urdos_platform twin;
static uint16_t live_table[ROOM];
static uint16_t twin_table[ROOM];
static uint8_t live_bits[(LOGICAL + 7u) / 8u];
static uint8_t twin_bits[(LOGICAL + 7u) / 8u];
/* Three slots; 28 nodes: the MF, the registry, three profile tables, six area tables of the profiles, the ISD-A's file and two tables, and the test's own. */
static const urdos_platform_shape SHAPE = { ROOM, FIRST, 28u, 4u, 3u, RESERVE };
static uint32_t unit;

static urdos_profile prof[3];
static uint16_t prof_table[3][P_ROOM];
static urdos_fs prof_fs[3];
static urdos_area area[6];
static uint16_t area_table[6][TABLE_MOST];
static uint16_t scratch_table[TABLE_MOST];

static urdos_platform_memory memory_of(uint16_t *table, uint8_t *bits)
{
    urdos_platform_memory m = { table, (uint16_t)ROOM, bits, (uint16_t)((LOGICAL + 7u) / 8u) };

    return m;
}

static const urdos_storage *below(void)
{
    return urdos_store_storage(&store);
}

static bool new_store(bool by_page)
{
    flash_model_init(&flash, by_page ? 160u * 256u : 12u * 4096u, 256u, by_page ? 256u : 4096u);
    if (urdos_store_format(&store, &flash.api, map, LOGICAL) != URDOS_STORE_OK) {
        return false;
    }
    unit = below()->size / LOGICAL;
    return true;
}

static bool fresh_platform(bool by_page)
{
    urdos_platform_memory m = memory_of(live_table, live_bits);

    memset(prof, 0, sizeof(prof));
    memset(area, 0, sizeof(area));
    return new_store(by_page) && urdos_platform_format(&live, below(), unit, &SHAPE, &m) == URDOS_PLATFORM_OK;
}

/* The store and the platform started again from the flash, as after a power cut: nothing open. */
static bool remount(void)
{
    urdos_platform_memory m = memory_of(live_table, live_bits);

    memset(prof, 0, sizeof(prof));
    memset(area, 0, sizeof(area));
    return urdos_store_mount(&store, &flash.api, map, LOGICAL) == URDOS_STORE_OK &&
           urdos_platform_mount(&live, below(), unit, &m) == URDOS_PLATFORM_OK;
}

static uint16_t owner_at(const urdos_platform *p, uint16_t index)
{
    return (index < p->shape.slots) ? index : (uint16_t)ISDA;
}

static urdos_area *opened(urdos_platform *p, uint16_t owner, unsigned kind)
{
    unsigned i;

    for (i = 0u; i < URDOS_PLATFORM_AREAS_OPEN_MAX; i++) {
        if (p->areas[i] != NULL && p->areas[i]->owner == owner && p->areas[i]->kind == kind) {
            return p->areas[i];
        }
    }
    return NULL;
}

/* The pages an area has: from the opened one, or from one opened for the question. */
static uint16_t area_taken(urdos_platform *p, uint16_t owner, unsigned kind)
{
    static urdos_area look;
    urdos_area *a = opened(p, owner, kind);
    uint16_t n;

    if (a != NULL) {
        return urdos_slice_taken(&a->slice);
    }
    if (urdos_platform_area_open(p, owner, (urdos_area_kind)kind, &look, scratch_table, TABLE_MOST) != URDOS_PLATFORM_OK) {
        return 0u;
    }
    n = urdos_slice_taken(&look.slice);
    urdos_platform_area_close(&look);
    return n;
}

static uint16_t profile_taken(urdos_platform *p, uint16_t slot)
{
    static urdos_profile look;
    static uint16_t look_table[P_ROOM];
    unsigned i;
    uint16_t n;

    for (i = 0u; i < URDOS_PLATFORM_OPEN_MAX; i++) {
        if (p->opened[i] != NULL && p->opened[i]->slot == slot) {
            return urdos_slice_taken(&p->opened[i]->slice);
        }
    }
    if (urdos_platform_profile_open(p, slot, &look, look_table, P_ROOM) != URDOS_PLATFORM_OK) {
        return 0u;
    }
    n = urdos_slice_taken(&look.slice);
    urdos_platform_profile_close(&look);
    return n;
}

/* Every page is one thing, and the counts are what the slices say they have. */
static bool pages_sound(urdos_platform *p)
{
    uint16_t counts[6] = { 0u, 0u, 0u, 0u, 0u, 0u };
    uint16_t profile_pages = 0u;
    uint16_t isda_pages = 0u;
    uint16_t page;
    uint16_t slot;
    unsigned kind;

    for (page = 0u; page < p->pages; page++) {
        urdos_page_owner owner = urdos_platform_page_owner(p, page);

        if (owner == URDOS_PAGE_NONE || (unsigned)owner > (unsigned)URDOS_PAGE_ISDA) {
            return false;
        }
        counts[owner]++;
    }
    for (slot = 0u; slot < p->shape.slots; slot++) {
        profile_pages = (uint16_t)(profile_pages + profile_taken(p, slot));
        for (kind = 0u; kind < URDOS_AREA_KINDS; kind++) {
            profile_pages = (uint16_t)(profile_pages + area_taken(p, slot, kind));
        }
    }
    for (kind = 0u; kind < URDOS_AREA_KINDS; kind++) {
        isda_pages = (uint16_t)(isda_pages + area_taken(p, ISDA, kind));
    }
    return counts[URDOS_PAGE_BOOT] == p->boot && counts[URDOS_PAGE_PLATFORM] == urdos_slice_taken(&p->slice) &&
           counts[URDOS_PAGE_FREE] == urdos_platform_free_pages(p) && counts[URDOS_PAGE_PROFILE] == profile_pages &&
           counts[URDOS_PAGE_ISDA] == isda_pages && urdos_platform_page_owner(p, p->pages) == URDOS_PAGE_NONE &&
           counts[URDOS_PAGE_BOOT] + counts[URDOS_PAGE_PLATFORM] + counts[URDOS_PAGE_PROFILE] + counts[URDOS_PAGE_ISDA] +
                   counts[URDOS_PAGE_FREE] ==
               p->pages;
}

static uint32_t fnv(uint32_t h, const uint8_t *d, size_t n)
{
    size_t i;

    for (i = 0u; i < n; i++) {
        h = (h ^ d[i]) * 16777619u;
    }
    return h;
}

static uint32_t fnv16(uint32_t h, uint32_t v)
{
    uint8_t raw[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };

    return fnv(h, raw, sizeof(raw));
}

/*
 * What a platform holds, as one number: per slot its state, room and every octet of its slice; per owner and kind an
 * area's room, extent and every octet inside the extent; the free pages and the room that can be promised. Nothing of
 * it may be open when it is asked (a platform just mounted has nothing open).
 */
static uint32_t state_of(urdos_platform *p)
{
    static urdos_profile look;
    static uint16_t look_table[P_ROOM];
    static urdos_area a;
    uint8_t chunk[256];
    uint32_t h = 2166136261u;
    uint16_t index;

    for (index = 0u; index < p->shape.slots; index++) {
        uint8_t state = 0xEEu;
        uint16_t room = 0u;
        uint32_t at;

        if (!urdos_platform_profile_info(p, index, &state, &room)) {
            h = fnv16(h, 0xEEEEu);
            continue;
        }
        h = fnv16(h, ((uint32_t)state << 16) | room);
        if (urdos_platform_profile_open(p, index, &look, look_table, P_ROOM) != URDOS_PLATFORM_OK) {
            return 0u;
        }
        for (at = 0u; at < look.slice.storage.size; at += sizeof(chunk)) {
            uint32_t n = look.slice.storage.size - at;

            n = (n > sizeof(chunk)) ? (uint32_t)sizeof(chunk) : n;
            if (!look.slice.storage.read(look.slice.storage.ctx, at, chunk, n)) {
                urdos_platform_profile_close(&look);
                return 0u;
            }
            h = fnv(h, chunk, n);
        }
        urdos_platform_profile_close(&look);
    }
    for (index = 0u; index <= p->shape.slots; index++) {
        unsigned kind;

        for (kind = 0u; kind < URDOS_AREA_KINDS; kind++) {
            uint16_t room = 0u;
            uint32_t extent = 0u;
            uint32_t at;

            if (!urdos_platform_area_info(p, owner_at(p, index), (urdos_area_kind)kind, &room, &extent)) {
                h = fnv16(h, 0xDDDDu);
                continue;
            }
            h = fnv16(h, room);
            h = fnv16(h, extent);
            if (urdos_platform_area_open(p, owner_at(p, index), (urdos_area_kind)kind, &a, scratch_table, TABLE_MOST) != URDOS_PLATFORM_OK) {
                return 0u;
            }
            for (at = 0u; at < extent; at += sizeof(chunk)) {
                uint32_t n = extent - at;

                n = (n > sizeof(chunk)) ? (uint32_t)sizeof(chunk) : n;
                if (!urdos_area_read(&a, at, chunk, n)) {
                    urdos_platform_area_close(&a);
                    return 0u;
                }
                h = fnv(h, chunk, n);
            }
            urdos_platform_area_close(&a);
        }
    }
    h = fnv16(h, urdos_platform_free_pages(p));
    h = fnv16(h, urdos_platform_room_pages(p));
    return (h == 0u) ? 1u : h;
}

/* Each area the live platform has open is the twin's: the same extent, the same table, the same octets inside the extent. */
static bool twin_areas_live(void)
{
    static urdos_area a;
    uint8_t mine[256];
    uint8_t theirs[256];
    unsigned i;

    for (i = 0u; i < URDOS_PLATFORM_AREAS_OPEN_MAX; i++) {
        const urdos_area *l = live.areas[i];
        uint32_t at;
        bool same;

        if (l == NULL) {
            continue;
        }
        if (urdos_platform_area_open(&twin, l->owner, (urdos_area_kind)l->kind, &a, scratch_table, TABLE_MOST) != URDOS_PLATFORM_OK) {
            return false;
        }
        same = a.extent == l->extent && a.room == l->room && memcmp(scratch_table, l->table, l->room * sizeof(uint16_t)) == 0;
        for (at = 0u; same && at < l->extent; at += sizeof(mine)) {
            uint32_t n = (l->extent - at > sizeof(mine)) ? (uint32_t)sizeof(mine) : l->extent - at;

            same = urdos_area_read(l, at, mine, n) && urdos_area_read(&a, at, theirs, n) && memcmp(mine, theirs, n) == 0;
        }
        urdos_platform_area_close(&a);
        if (!same) {
            return false;
        }
    }
    return true;
}

/*
 * A second platform from the storage as it is holds what the live one holds: its free pages and room, every page one
 * thing on both, every area the live one has open the same on the twin, and the rest readable whole.
 */
static bool twin_is_live(void)
{
    urdos_platform_memory m = memory_of(twin_table, twin_bits);

    if (urdos_platform_mount(&twin, below(), unit, &m) != URDOS_PLATFORM_OK) {
        return false;
    }
    return urdos_platform_free_pages(&twin) == urdos_platform_free_pages(&live) &&
           urdos_platform_room_pages(&twin) == urdos_platform_room_pages(&live) && pages_sound(&live) && pages_sound(&twin) &&
           twin_areas_live() && state_of(&twin) != 0u;
}

/* How often 16 octets of `value` in a row are on the storage below, anywhere: a wipe leaves none. */
static unsigned runs_of(uint8_t value)
{
    static uint8_t all[LOGICAL * 256u];
    uint32_t size = below()->size;
    uint32_t at;
    unsigned run = 0u;
    unsigned found = 0u;

    if (size > sizeof(all) || !below()->read(below()->ctx, 0u, all, size)) {
        return 9999u;
    }
    for (at = 0u; at < size; at++) {
        run = (all[at] == value) ? run + 1u : 0u;
        found += (run == 16u) ? 1u : 0u;
    }
    return found;
}

static urdos_node make(urdos_fs *fs, uint8_t kind, uint16_t fid, urdos_node parent, uint32_t size)
{
    urdos_file_spec spec;
    urdos_node node = URDOS_NODE_NONE;

    memset(&spec, 0, sizeof(spec));
    spec.kind = kind;
    spec.fid = fid;
    spec.parent = parent;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.size = size;
    spec.sfi_mode = URDOS_SFI_NONE;
    spec.link = URDOS_NODE_NONE;
    return (urdos_fs_create(fs, &spec, &node) == URDOS_FS_OK) ? node : URDOS_NODE_NONE;
}

/* A profile in `slot` with a file system of one file, 300 octets of `value`, in `state`. Inside the transaction; closed after. */
static bool profile_made(uint16_t slot, uint8_t value, urdos_profile_state state)
{
    uint8_t bytes[300];
    urdos_node mf;
    urdos_node file;
    bool ok;

    memset(bytes, value, sizeof(bytes));
    if (urdos_platform_profile_create(&live, slot, P_ROOM) != URDOS_PLATFORM_OK ||
        urdos_platform_profile_open(&live, slot, &prof[slot], prof_table[slot], P_ROOM) != URDOS_PLATFORM_OK ||
        urdos_fs_format(&prof_fs[slot], &prof[slot].slice.storage, 4u, 0u, 1u) != URDOS_FS_OK) {
        return false;
    }
    urdos_platform_profile_bind(&prof[slot], &prof_fs[slot]);
    mf = make(&prof_fs[slot], URDOS_FILE_MF, 0x3F00u, URDOS_NODE_NONE, 0u);
    file = make(&prof_fs[slot], URDOS_FILE_EF_TRANSPARENT, 0x6F01u, mf, 300u);
    ok = file != URDOS_NODE_NONE && urdos_fs_write(&prof_fs[slot], file, 0u, bytes, sizeof(bytes)) &&
         (state == URDOS_PROFILE_INSTALLING || urdos_platform_profile_set_state(&live, slot, state) == URDOS_PLATFORM_OK);
    urdos_platform_profile_close(&prof[slot]);
    return ok;
}

/* An area of `owner`, made and opened as area[which], its extent `extent` written `value` whole. Inside the transaction; left open. */
static bool area_made(unsigned which, uint16_t owner, urdos_area_kind kind, uint16_t room, uint32_t extent, uint8_t value)
{
    return urdos_platform_area_create(&live, owner, kind, room) == URDOS_PLATFORM_OK &&
           urdos_platform_area_open(&live, owner, kind, &area[which], area_table[which], TABLE_MOST) == URDOS_PLATFORM_OK &&
           urdos_platform_area_extent(&area[which], extent) == URDOS_PLATFORM_OK && urdos_area_fill(&area[which], 0u, value, extent) == URDOS_PLATFORM_OK;
}

/* Whether the area of `owner` holds `value` over its whole extent, which is `extent`. */
static bool area_holds(urdos_platform *p, uint16_t owner, urdos_area_kind kind, uint32_t extent, uint8_t value)
{
    static urdos_area a;
    uint8_t chunk[64];
    uint16_t room = 0u;
    uint32_t have = 0u;
    uint32_t at;
    bool same = true;

    if (!urdos_platform_area_info(p, owner, kind, &room, &have) || have != extent ||
        urdos_platform_area_open(p, owner, kind, &a, scratch_table, TABLE_MOST) != URDOS_PLATFORM_OK) {
        return false;
    }
    for (at = 0u; same && at < extent; at += sizeof(chunk)) {
        uint32_t n = (extent - at > sizeof(chunk)) ? (uint32_t)sizeof(chunk) : extent - at;
        uint32_t i;

        same = urdos_area_read(&a, at, chunk, n);
        for (i = 0u; same && i < n; i++) {
            same = chunk[i] == value;
        }
    }
    urdos_platform_area_close(&a);
    return same;
}

static void close_all(void)
{
    unsigned i;

    for (i = 0u; i < 6u; i++) {
        if (area[i].open) {
            urdos_platform_area_close(&area[i]);
        }
    }
    for (i = 0u; i < 3u; i++) {
        if (prof[i].open) {
            urdos_platform_profile_close(&prof[i]);
        }
    }
}

/* ---- what an area is, what it costs, and the accessor ---- */

static void test_basics(bool by_page)
{
    uint8_t got[600];
    uint8_t bytes[600];
    urdos_area_ref ref = 0u;
    uint16_t room = 0u;
    uint32_t extent = 1u;
    uint16_t free_before;
    uint16_t room_before;
    uint16_t room_after;

    CHECK(fresh_platform(by_page));
    /* Outside a transaction nothing is made. */
    CHECK_EQ_U(urdos_platform_area_create(&live, ISDA, URDOS_AREA_HEAP, ISDA_HEAP_ROOM), URDOS_PLATFORM_ERR_STATE);
    CHECK(urdos_tx_begin(&live.tx));
    CHECK(profile_made(0u, 0x5Au, URDOS_PROFILE_DISABLED));
    /* Refusals, each with nothing written. */
    CHECK_EQ_U(urdos_platform_area_create(&live, 1u, URDOS_AREA_HEAP, HEAP_ROOM), URDOS_PLATFORM_ERR_STATE); /* no profile in slot 1 */
    CHECK_EQ_U(urdos_platform_area_create(&live, 3u, URDOS_AREA_HEAP, HEAP_ROOM), URDOS_PLATFORM_ERR_PARAMETER); /* no such slot */
    CHECK_EQ_U(urdos_platform_area_create(&live, 0xFEu, URDOS_AREA_HEAP, HEAP_ROOM), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_area_create(&live, 0u, (urdos_area_kind)2, HEAP_ROOM), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_area_create(&live, 0u, URDOS_AREA_HEAP, 0u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_area_create(&live, 0u, URDOS_AREA_PACKAGE, URDOS_AREA_ROOM_MOST + 1u), URDOS_PLATFORM_ERR_PARAMETER);
    /* A heap its handles cannot reach is refused; a package area of the same room is not bounded by them. */
    CHECK_EQ_U(urdos_platform_area_create(&live, 0u, URDOS_AREA_HEAP, (uint16_t)(URDOS_AREA_HEAP_MOST / unit + 1u)), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK(urdos_tx_commit(&live.tx));
    free_before = urdos_platform_free_pages(&live);
    room_before = urdos_platform_room_pages(&live);
    CHECK(twin_is_live());

    /* Made: a table file each that reads 'FF'; no page is taken for the areas themselves. */
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_area_create(&live, 0u, URDOS_AREA_HEAP, HEAP_ROOM), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_area_create(&live, 0u, URDOS_AREA_HEAP, HEAP_ROOM), URDOS_PLATFORM_ERR_STATE); /* one of a kind */
    CHECK_EQ_U(urdos_platform_area_create(&live, 0u, URDOS_AREA_PACKAGE, PKG_ROOM), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_area_create(&live, ISDA, URDOS_AREA_HEAP, ISDA_HEAP_ROOM), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_area_create(&live, ISDA, URDOS_AREA_PACKAGE, ISDA_PKG_ROOM), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_commit(&live.tx));
    CHECK(urdos_platform_area_info(&live, ISDA, URDOS_AREA_HEAP, &room, &extent) && room == ISDA_HEAP_ROOM && extent == 0u);
    CHECK(!urdos_platform_area_info(&live, 1u, URDOS_AREA_HEAP, &room, &extent) && room == 0u && extent == 0u);
    CHECK(!urdos_platform_area_info(&live, 0x1234u, URDOS_AREA_HEAP, &room, &extent));
    /* The four tables are promised to the platform's file system (two octets a unit), and nothing to the areas yet. */
    room_after = urdos_platform_room_pages(&live);
    CHECK(room_after <= room_before && (unsigned)(room_before - room_after) <= 4u + (2u * (HEAP_ROOM + PKG_ROOM + ISDA_HEAP_ROOM + ISDA_PKG_ROOM) + unit - 1u) / unit + 4u);
    CHECK(urdos_platform_free_pages(&live) + 2u >= free_before);
    CHECK(twin_is_live());

    /* Opened: on caller memory, one at a time per owner and kind. */
    CHECK_EQ_U(urdos_platform_area_open(&live, ISDA, URDOS_AREA_HEAP, &area[0], area_table[0], ISDA_HEAP_ROOM - 1u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_area_open(&live, ISDA, URDOS_AREA_HEAP, &area[0], NULL, TABLE_MOST), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_area_open(&live, 1u, URDOS_AREA_HEAP, &area[0], area_table[0], TABLE_MOST), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_platform_area_open(&live, ISDA, URDOS_AREA_HEAP, &area[0], area_table[0], TABLE_MOST), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_area_open(&live, ISDA, URDOS_AREA_HEAP, &area[1], area_table[1], TABLE_MOST), URDOS_PLATFORM_ERR_STATE);
    CHECK(area[0].open && area[0].room == ISDA_HEAP_ROOM && area[0].extent == 0u && area[0].kind == URDOS_AREA_HEAP);

    /* The extent: outside a transaction, past the room. Nothing inside an extent of nothing. */
    CHECK_EQ_U(urdos_platform_area_extent(&area[0], 100u), URDOS_PLATFORM_ERR_STATE);
    CHECK(!urdos_area_read(&area[0], 0u, got, 1u));
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_area_extent(&area[0], ISDA_HEAP_ROOM * unit + 1u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_area_write(&area[0], 0u, bytes, 1u), URDOS_PLATFORM_ERR_PARAMETER);
    room_before = urdos_platform_room_pages(&live);
    free_before = urdos_platform_free_pages(&live);
    /* Grown over two units and a half: three units promised, no page taken. */
    CHECK_EQ_U(urdos_platform_area_extent(&area[0], 2u * unit + unit / 2u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_room_pages(&live), room_before - 3u);
    CHECK_EQ_U(urdos_platform_free_pages(&live), free_before);
    /* Inside it, before anything is written, it reads 'FF'; 'FF' written takes no page. */
    CHECK(urdos_area_read(&area[0], 0u, got, 2u * unit + unit / 2u));
    CHECK(got[0] == 0xFFu && got[2u * unit + unit / 2u - 1u] == 0xFFu);
    memset(bytes, 0xFF, sizeof(bytes));
    CHECK_EQ_U(urdos_area_write(&area[0], 0u, bytes, unit), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_free_pages(&live), free_before);
    /* The first write that is not 'FF' takes the unit's page; the promise becomes a page and the room stays. */
    memset(bytes, 0xA5, sizeof(bytes));
    CHECK_EQ_U(urdos_area_write(&area[0], unit + 3u, bytes, 10u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_free_pages(&live), free_before - 1u);
    CHECK_EQ_U(urdos_platform_room_pages(&live), room_before - 3u);
    CHECK(urdos_area_read(&area[0], unit, got, unit) && got[2] == 0xFFu && got[3] == 0xA5u && got[12] == 0xA5u && got[13] == 0xFFu);
    /* Across a unit's end: the next unit's page with it. */
    CHECK_EQ_U(urdos_area_write(&area[0], 2u * unit - 4u, bytes, 8u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_free_pages(&live), free_before - 2u);
    CHECK_EQ_U(urdos_area_fill(&area[0], 0u, 0x00u, 5u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_free_pages(&live), free_before - 3u);
    CHECK(urdos_tx_commit(&live.tx));
    CHECK(twin_is_live());
    CHECK(urdos_area_read(&area[0], 0u, got, 6u) && got[4] == 0x00u && got[5] == 0xFFu);

    /* The boundary calls: nothing, one octet at the end, a cut range, an over-claiming length, no buffer. */
    extent = area[0].extent;
    CHECK(urdos_area_read(&area[0], 0u, got, 0u));
    CHECK(urdos_area_read(&area[0], extent, got, 0u));
    CHECK(urdos_area_read(&area[0], extent - 1u, got, 1u));
    CHECK(!urdos_area_read(&area[0], extent, got, 1u));
    CHECK(!urdos_area_read(&area[0], extent - 1u, got, 2u));
    CHECK(!urdos_area_read(&area[0], 1u, got, (size_t)0xFFFFFFFFu));
    CHECK(!urdos_area_read(&area[0], 0xFFFFFFFFu, got, 1u));
    CHECK(!urdos_area_read(&area[0], 0u, NULL, 1u));
    CHECK(!urdos_area_read(NULL, 0u, got, 1u));
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_area_write(&area[0], extent, bytes, 0u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_area_write(&area[0], extent - 1u, bytes, 1u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_area_write(&area[0], extent - 1u, bytes, 2u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_area_write(&area[0], 1u, bytes, (size_t)0xFFFFFFFFu), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_area_write(&area[0], 0u, NULL, 1u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_area_write(NULL, 0u, bytes, 1u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_area_fill(&area[0], extent, 0x11u, 1u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_area_fill(NULL, 0u, 0x11u, 1u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK(urdos_tx_commit(&live.tx));
    CHECK_EQ_U(urdos_area_write(&area[0], 0u, bytes, 1u), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_area_fill(&area[0], 0u, 0x11u, 1u), URDOS_PLATFORM_ERR_STATE);

    /* Handles: coordinate over the granule, 0 the null reference, inside the extent and of a heap only. */
    CHECK(!urdos_area_ref_of(&area[0], 0u, &ref));
    CHECK(!urdos_area_ref_of(&area[0], 6u, &ref));
    CHECK(!urdos_area_ref_of(&area[0], extent, &ref));
    CHECK(!urdos_area_ref_of(NULL, 8u, &ref));
    CHECK(urdos_area_ref_of(&area[0], 8u, &ref) && ref == 2u && urdos_area_ref_at(ref) == 8u);
    CHECK(urdos_area_ref_of(&area[0], (extent - 1u) / URDOS_AREA_GRANULE * URDOS_AREA_GRANULE, &ref) &&
          urdos_area_ref_at(ref) == (extent - 1u) / URDOS_AREA_GRANULE * URDOS_AREA_GRANULE);
    CHECK(urdos_area_ref_inside(&area[0], 2u, 8u));
    CHECK(urdos_area_ref_inside(&area[0], 2u, extent - 8u));
    CHECK(!urdos_area_ref_inside(&area[0], 2u, extent - 7u));
    CHECK(!urdos_area_ref_inside(&area[0], URDOS_AREA_REF_NULL, 1u));
    CHECK(!urdos_area_ref_inside(&area[0], 0xFFFFu, 1u));
    CHECK(!urdos_area_ref_inside(NULL, 2u, 1u));
    CHECK_EQ_U(urdos_area_ref_at(0xFFFFu), URDOS_AREA_HEAP_MOST);
    CHECK_EQ_U(urdos_platform_area_open(&live, ISDA, URDOS_AREA_PACKAGE, &area[1], area_table[1], TABLE_MOST), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_area_extent(&area[1], 64u) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    CHECK(!urdos_area_ref_of(&area[1], 8u, &ref) && !urdos_area_ref_inside(&area[1], 2u, 1u));
    CHECK(urdos_area_read(&area[1], 0u, got, 64u) && got[63] == 0xFFu);

    /* Shrunk: what lay from the new extent on is wiped and its pages given back; grown again it reads 'FF'. */
    free_before = urdos_platform_free_pages(&live);
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_area_extent(&area[0], unit + 5u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_free_pages(&live), free_before + 1u);
    CHECK(!urdos_area_read(&area[0], unit + 5u, got, 1u));
    CHECK_EQ_U(urdos_platform_area_extent(&area[0], 2u * unit + unit / 2u), URDOS_PLATFORM_OK);
    CHECK(urdos_area_read(&area[0], unit, got, unit + unit / 2u));
    CHECK(got[3] == 0xA5u && got[4] == 0xA5u && got[5] == 0xFFu && got[12] == 0xFFu && got[unit - 4u] == 0xFFu && got[unit] == 0xFFu);
    CHECK_EQ_U(urdos_platform_area_extent(&area[0], 2u * unit + unit / 2u), URDOS_PLATFORM_OK); /* the same: nothing */
    CHECK(urdos_tx_commit(&live.tx));
    CHECK(twin_is_live());

    /* Closed, the area keeps its promise in the count, and a closed area is no more read or written. */
    room_before = urdos_platform_room_pages(&live);
    urdos_platform_area_close(&area[0]);
    CHECK_EQ_U(urdos_platform_room_pages(&live), room_before);
    CHECK(!urdos_area_read(&area[0], 0u, got, 1u));
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_area_write(&area[0], 0u, bytes, 1u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_area_extent(&area[0], 0u), URDOS_PLATFORM_ERR_STATE);
    CHECK(urdos_tx_commit(&live.tx));
    CHECK(!urdos_area_ref_of(&area[0], 8u, &ref) && !urdos_area_ref_inside(&area[0], 2u, 1u));
    /* Six open at once at the most. */
    CHECK_EQ_U(urdos_platform_area_open(&live, ISDA, URDOS_AREA_HEAP, &area[0], area_table[0], TABLE_MOST), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_area_open(&live, 0u, URDOS_AREA_HEAP, &area[2], area_table[2], TABLE_MOST), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_area_open(&live, 0u, URDOS_AREA_PACKAGE, &area[3], area_table[3], TABLE_MOST), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_begin(&live.tx) && profile_made(1u, 0x6Bu, URDOS_PROFILE_DISABLED) && area_made(4u, 1u, URDOS_AREA_HEAP, HEAP_ROOM, 10u, 0x44u) &&
          area_made(5u, 1u, URDOS_AREA_PACKAGE, PKG_ROOM, 10u, 0x45u) && urdos_tx_commit(&live.tx));
    {
        static urdos_area seventh;
        static urdos_area again;

        CHECK(urdos_tx_begin(&live.tx) && profile_made(2u, 0x7Cu, URDOS_PROFILE_DISABLED) &&
              urdos_platform_area_create(&live, 2u, URDOS_AREA_HEAP, HEAP_ROOM) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
        CHECK_EQ_U(urdos_platform_area_open(&live, 2u, URDOS_AREA_HEAP, &seventh, scratch_table, TABLE_MOST), URDOS_PLATFORM_ERR_STATE);
        urdos_platform_area_close(&area[5]);
        CHECK_EQ_U(urdos_platform_area_open(&live, 2u, URDOS_AREA_HEAP, &seventh, scratch_table, TABLE_MOST), URDOS_PLATFORM_OK);
        /* A second struct for an opened one is refused, as a profile's is. */
        CHECK_EQ_U(urdos_platform_area_open(&live, 2u, URDOS_AREA_HEAP, &again, area_table[5], TABLE_MOST), URDOS_PLATFORM_ERR_STATE);
        urdos_platform_area_close(&seventh);
    }
    CHECK(twin_is_live());
    /* The default file system has none. */
    {
        static urdos_profile d;
        static uint16_t dt[8];
        static urdos_fs dfs;
        static urdos_area last;

        close_all();
        CHECK(urdos_tx_begin(&live.tx) && urdos_platform_profile_drop(&live, 2u) == URDOS_PLATFORM_OK &&
              urdos_platform_default_create(&live, 2u, &d, dt, 8u, &dfs) == URDOS_PLATFORM_OK);
        CHECK_EQ_U(urdos_platform_area_create(&live, 2u, URDOS_AREA_HEAP, HEAP_ROOM), URDOS_PLATFORM_ERR_STATE);
        CHECK_EQ_U(urdos_platform_area_open(&live, 2u, URDOS_AREA_HEAP, &last, scratch_table, TABLE_MOST), URDOS_PLATFORM_ERR_STATE);
        CHECK(urdos_tx_commit(&live.tx));
        urdos_platform_profile_close(&d);
    }
    CHECK(twin_is_live());
    close_all();
}

/*
 * Room by promise: an extent is refused when the platform cannot promise it (never with the reserve), the refusal
 * changes nothing and keeps the transaction, a write inside what was promised never lacks a page however full the store
 * is made after, and a closed area's promise is counted from its table as an open one's is.
 */
static void test_room(bool by_page)
{
    uint8_t bytes[256];
    uint32_t extent;
    uint32_t fid_size = 0u;
    uint16_t room_open;
    uint32_t at;

    CHECK(fresh_platform(by_page));
    CHECK(urdos_tx_begin(&live.tx) && profile_made(0u, 0x5Au, URDOS_PROFILE_ENABLED) &&
          urdos_platform_area_create(&live, ISDA, URDOS_AREA_PACKAGE, WIDE_ROOM) == URDOS_PLATFORM_OK &&
          urdos_platform_area_create(&live, 0u, URDOS_AREA_HEAP, WIDE_ROOM) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    CHECK_EQ_U(urdos_platform_area_open(&live, ISDA, URDOS_AREA_PACKAGE, &area[0], area_table[0], TABLE_MOST), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_area_open(&live, 0u, URDOS_AREA_HEAP, &area[1], area_table[1], TABLE_MOST), URDOS_PLATFORM_OK);
    /* The ISD-A's package area takes what it can, a unit at a time, until it is refused. */
    CHECK(urdos_tx_begin(&live.tx));
    extent = 0u;
    while (extent + unit <= WIDE_ROOM * unit && urdos_platform_area_extent(&area[0], extent + unit) == URDOS_PLATFORM_OK) {
        extent += unit;
    }
    CHECK(urdos_tx_commit(&live.tx));
    /* Refused before the area's own room ran out: the store's. */
    CHECK(extent > 0u && extent < WIDE_ROOM * unit && area[0].extent == extent);
    /* The refusal: FULL, the extent as it was, the transaction kept. */
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_area_extent(&area[0], extent + unit), URDOS_PLATFORM_ERR_FULL);
    CHECK(area[0].extent == extent && !live.tx.lost);
    /* A growth inside the units the extent covers adds no hole and is promised nothing new: taken at FULL. */
    CHECK_EQ_U(urdos_platform_area_extent(&area[0], extent - unit / 2u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_area_extent(&area[0], extent), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_area_extent(&area[0], extent + 1u), URDOS_PLATFORM_ERR_FULL);
    CHECK(area[0].extent == extent && !live.tx.lost);
    /* The heap of the profile is refused as well: the reserve is not an area's. */
    CHECK_EQ_U(urdos_platform_area_extent(&area[1], unit), URDOS_PLATFORM_ERR_FULL);
    CHECK(urdos_platform_room_pages(&live) >= RESERVE);
    CHECK(urdos_tx_commit(&live.tx));
    /* The platform's own record still fits, in the reserve. */
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_file_resize(&live, 0x72F0u, 3u * unit) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    /* Everything promised is written through, the store as full as it is: no write inside the extent lacks a page. */
    memset(bytes, 0x3C, sizeof(bytes));
    CHECK(urdos_tx_begin(&live.tx));
    for (at = 0u; at < extent; at += unit) {
        CHECK_EQ_U(urdos_area_write(&area[0], at, bytes, unit), URDOS_PLATFORM_OK);
    }
    CHECK(urdos_tx_commit(&live.tx));
    CHECK(twin_is_live());
    CHECK(area_holds(&twin, ISDA, URDOS_AREA_PACKAGE, extent, 0x3Cu));
    /* Given back by the file, the room is the area's again; closed, its promise counts the same, and so on a twin. */
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_file_resize(&live, 0x72F0u, 0u) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    /* What one area gives back by a shrink, another can be promised. */
    room_open = urdos_platform_room_pages(&live);
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_area_extent(&area[0], extent - 4u * unit) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    CHECK_EQ_U(urdos_platform_room_pages(&live), room_open + 4u);
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_area_extent(&area[1], unit) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    room_open = urdos_platform_room_pages(&live);
    urdos_platform_area_close(&area[1]);
    CHECK_EQ_U(urdos_platform_room_pages(&live), room_open);
    CHECK(twin_is_live());
    CHECK_EQ_U(urdos_platform_room_pages(&twin), room_open);
    /* A profile's file system asks for its body through the same count: the areas' promise is not handed to it. */
    {
        urdos_node mf;

        CHECK_EQ_U(urdos_platform_profile_open(&live, 0u, &prof[0], prof_table[0], P_ROOM), URDOS_PLATFORM_OK);
        CHECK(urdos_fs_mount(&prof_fs[0], &prof[0].slice.storage) == URDOS_FS_OK);
        urdos_platform_profile_bind(&prof[0], &prof_fs[0]);
        mf = urdos_fs_mf(&prof_fs[0]);
        CHECK(urdos_tx_begin(&live.tx));
        while (fid_size < 8u && make(&prof_fs[0], URDOS_FILE_EF_TRANSPARENT, (uint16_t)(0x6F10u + fid_size), mf, unit) != URDOS_NODE_NONE) {
            fid_size++;
        }
        CHECK(urdos_tx_commit(&live.tx));
        /* The profile's bodies and the heap's promise together never exceed the free pages less the reserve. */
        CHECK(urdos_platform_room_pages(&live) <= urdos_platform_free_pages(&live));
        CHECK_EQ_U(urdos_platform_area_open(&live, 0u, URDOS_AREA_HEAP, &area[1], area_table[1], TABLE_MOST), URDOS_PLATFORM_OK);
        memset(bytes, 0x4D, sizeof(bytes));
        CHECK(urdos_tx_begin(&live.tx));
        CHECK_EQ_U(urdos_area_write(&area[1], 0u, bytes, unit), URDOS_PLATFORM_OK);
        CHECK(urdos_tx_commit(&live.tx));
        CHECK(twin_is_live());
    }
    close_all();
}

/* ---- every path that gives slices back, and the ones that must not ---- */

static void test_paths(bool by_page)
{
    uint8_t bytes[64];
    uint16_t free_empty;
    uint16_t room_empty;
    uint16_t taken;
    uint16_t dropped = 0u;
    uint16_t room = 0u;
    uint32_t extent = 0u;

    CHECK(fresh_platform(by_page));

    /* A profile deleted: its file system and both areas, every page wiped and free, the room as it was. */
    CHECK(urdos_tx_begin(&live.tx) && profile_made(0u, 0x5Au, URDOS_PROFILE_DISABLED) &&
          area_made(0u, 0u, URDOS_AREA_HEAP, HEAP_ROOM, 3u * unit, 0xA7u) && area_made(1u, 0u, URDOS_AREA_PACKAGE, PKG_ROOM, 2u * unit, 0xB8u) &&
          urdos_tx_commit(&live.tx));
    CHECK(runs_of(0xA7u) > 0u && runs_of(0xB8u) > 0u && runs_of(0x5Au) > 0u);
    CHECK(twin_is_live());
    taken = (uint16_t)(profile_taken(&live, 0u) + area_taken(&live, 0u, URDOS_AREA_HEAP) + area_taken(&live, 0u, URDOS_AREA_PACKAGE));
    free_empty = urdos_platform_free_pages(&live);
    room_empty = urdos_platform_room_pages(&live);
    CHECK(taken >= 6u);
    CHECK_EQ_U(urdos_platform_profile_open(&live, 0u, &prof[0], prof_table[0], P_ROOM), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_profile_delete(&prof[0]) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    CHECK(!area[0].open && !area[1].open && live.areas[0] == NULL && live.areas[1] == NULL);
    CHECK(!urdos_platform_area_info(&live, 0u, URDOS_AREA_HEAP, &room, &extent) && !urdos_platform_area_info(&live, 0u, URDOS_AREA_PACKAGE, &room, &extent));
    CHECK(runs_of(0xA7u) == 0u && runs_of(0xB8u) == 0u && runs_of(0x5Au) == 0u);
    /* Every page of the three slices free; the room grows by at least those of them nothing was left promised to. */
    CHECK(urdos_platform_free_pages(&live) >= free_empty + taken);
    CHECK(urdos_platform_room_pages(&live) >= room_empty + taken);
    CHECK(!urdos_area_read(&area[0], 0u, bytes, 1u));
    CHECK(twin_is_live());

    /* An installation that did not end: dropped at the start's recovery with its areas; the ISD-A's are not touched. */
    CHECK(urdos_tx_begin(&live.tx) && profile_made(1u, 0x6Bu, URDOS_PROFILE_INSTALLING) &&
          area_made(0u, 1u, URDOS_AREA_PACKAGE, PKG_ROOM, unit + 7u, 0xC9u) && area_made(1u, ISDA, URDOS_AREA_HEAP, ISDA_HEAP_ROOM, 2u * unit, 0xDAu) &&
          urdos_tx_commit(&live.tx));
    close_all();
    CHECK(remount());
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_recover(&live, &dropped) == URDOS_PLATFORM_OK && dropped == 1u && urdos_tx_commit(&live.tx));
    CHECK(!urdos_platform_area_info(&live, 1u, URDOS_AREA_PACKAGE, &room, &extent) && runs_of(0xC9u) == 0u && runs_of(0x6Bu) == 0u);
    CHECK(area_holds(&live, ISDA, URDOS_AREA_HEAP, 2u * unit, 0xDAu));
    CHECK(twin_is_live());

    /* A profile dropped by its slot while one of its areas is open (as eUICCMemoryReset drops it): the area is closed. */
    CHECK(urdos_tx_begin(&live.tx) && profile_made(2u, 0x7Cu, URDOS_PROFILE_DISABLED) && area_made(2u, 2u, URDOS_AREA_HEAP, HEAP_ROOM, 40u, 0xEBu) &&
          urdos_tx_commit(&live.tx));
    CHECK(area[2].open);
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_profile_drop(&live, 2u) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    CHECK(!area[2].open && opened(&live, 2u, URDOS_AREA_HEAP) == NULL);
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_area_write(&area[2], 0u, bytes, 1u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK(urdos_tx_commit(&live.tx));
    CHECK(area_holds(&live, ISDA, URDOS_AREA_HEAP, 2u * unit, 0xDAu));

    /* Every profile dropped, as a memory reset of every profile does it: the ISD-A's areas whole, before and after a start. */
    close_all();
    CHECK(urdos_tx_begin(&live.tx) && profile_made(0u, 0x5Au, URDOS_PROFILE_ENABLED) && area_made(0u, 0u, URDOS_AREA_HEAP, HEAP_ROOM, 50u, 0x12u) &&
          profile_made(2u, 0x7Cu, URDOS_PROFILE_DISABLED) && area_made(2u, 2u, URDOS_AREA_PACKAGE, PKG_ROOM, 60u, 0x13u) &&
          area_made(3u, ISDA, URDOS_AREA_PACKAGE, ISDA_PKG_ROOM, 70u, 0x14u) && urdos_tx_commit(&live.tx));
    close_all();
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_profile_drop(&live, 0u) == URDOS_PLATFORM_OK &&
          urdos_platform_profile_drop(&live, 2u) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    CHECK(remount());
    CHECK(area_holds(&live, ISDA, URDOS_AREA_HEAP, 2u * unit, 0xDAu) && area_holds(&live, ISDA, URDOS_AREA_PACKAGE, 70u, 0x14u));
    CHECK(!urdos_platform_area_info(&live, 0u, URDOS_AREA_HEAP, &room, &extent) && !urdos_platform_area_info(&live, 2u, URDOS_AREA_PACKAGE, &room, &extent));
    CHECK(twin_is_live());

    /* The switch changes states only: both profiles' areas as they were, on the twin too. */
    CHECK(urdos_tx_begin(&live.tx) && profile_made(0u, 0x5Au, URDOS_PROFILE_ENABLED) && area_made(0u, 0u, URDOS_AREA_HEAP, HEAP_ROOM, 50u, 0x21u) &&
          profile_made(1u, 0x6Bu, URDOS_PROFILE_DISABLED) && area_made(1u, 1u, URDOS_AREA_HEAP, HEAP_ROOM, 51u, 0x22u) && urdos_tx_commit(&live.tx));
    room = urdos_platform_room_pages(&live);
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_switch(&live, 0u, 1u) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    CHECK_EQ_U(urdos_platform_room_pages(&live), room);
    CHECK(area[0].open && area[1].open && area[0].extent == 50u && area[1].extent == 51u);
    close_all();
    CHECK(area_holds(&live, 0u, URDOS_AREA_HEAP, 50u, 0x21u) && area_holds(&live, 1u, URDOS_AREA_HEAP, 51u, 0x22u));
    CHECK(twin_is_live());

    /* An area deleted alone: its pages wiped and free, its owner's other slices kept. */
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_area_delete(&live, 1u, URDOS_AREA_HEAP) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    CHECK(runs_of(0x22u) == 0u && runs_of(0x21u) > 0u && runs_of(0x6Bu) > 0u);
    CHECK_EQ_U(urdos_platform_area_delete(&live, 1u, URDOS_AREA_HEAP), URDOS_PLATFORM_ERR_STATE); /* outside a transaction */
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_area_delete(&live, 1u, URDOS_AREA_HEAP), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_platform_area_delete(&live, 9u, URDOS_AREA_HEAP), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_area_delete(&live, 1u, (urdos_area_kind)7), URDOS_PLATFORM_ERR_PARAMETER);
    /* Made again in the same transaction: a fresh one, 'FF' throughout. */
    CHECK(area_made(1u, 1u, URDOS_AREA_HEAP, HEAP_ROOM, 0u, 0x00u) && urdos_platform_area_extent(&area[1], 51u) == URDOS_PLATFORM_OK);
    CHECK(urdos_area_read(&area[1], 0u, bytes, 51u) && bytes[0] == 0xFFu && bytes[50] == 0xFFu);
    CHECK(urdos_tx_commit(&live.tx));
    /* An opened one deleted is closed. */
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_area_delete(&live, 1u, URDOS_AREA_HEAP) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    CHECK(!area[1].open && opened(&live, 1u, URDOS_AREA_HEAP) == NULL);
    CHECK(twin_is_live());

    /* A shrink wipes what it gives up: of five units of 'C3', what lies below the new extent is all that is left anywhere. */
    CHECK(urdos_tx_begin(&live.tx) && area_made(2u, 0u, URDOS_AREA_PACKAGE, PKG_ROOM, 5u * unit, 0xC3u) && urdos_tx_commit(&live.tx));
    CHECK(runs_of(0xC3u) >= 1u);
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_area_extent(&area[2], 20u) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    CHECK_EQ_U(runs_of(0xC3u), 1u);
    CHECK(urdos_area_read(&area[2], 0u, bytes, 20u) && bytes[19] == 0xC3u);
    CHECK(twin_is_live());
    close_all();
}

/*
 * An abort reads the areas again with the rest: an extent, its writes and its pages undone; an area made in it gone
 * and, opened, closed; one deleted in it back. A commit that does not hold does the same, and a flash that refuses an
 * area's write dooms the transaction.
 */
static void test_abort(bool by_page)
{
    uint8_t bytes[64];
    uint32_t state_before;
    uint16_t room = 0u;
    uint32_t extent = 0u;

    CHECK(fresh_platform(by_page));
    CHECK(urdos_tx_begin(&live.tx) && profile_made(0u, 0x5Au, URDOS_PROFILE_DISABLED) &&
          area_made(0u, ISDA, URDOS_AREA_HEAP, ISDA_HEAP_ROOM, unit + 9u, 0x31u) && urdos_tx_commit(&live.tx));
    close_all();
    CHECK(remount());
    state_before = state_of(&live);
    CHECK_EQ_U(urdos_platform_area_open(&live, ISDA, URDOS_AREA_HEAP, &area[0], area_table[0], TABLE_MOST), URDOS_PLATFORM_OK);
    memset(bytes, 0x99, sizeof(bytes));
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_area_extent(&area[0], 4u * unit), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_area_write(&area[0], 3u * unit, bytes, sizeof(bytes)), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_area_write(&area[0], 0u, bytes, sizeof(bytes)), URDOS_PLATFORM_OK);
    CHECK(area_made(1u, 0u, URDOS_AREA_PACKAGE, PKG_ROOM, 30u, 0x98u));
    urdos_tx_abort(&live.tx);
    CHECK(area[0].open && area[0].extent == unit + 9u && !area[1].open && opened(&live, 0u, URDOS_AREA_PACKAGE) == NULL);
    CHECK(urdos_area_read(&area[0], 0u, bytes, 1u) && bytes[0] == 0x31u);
    CHECK(!urdos_platform_area_info(&live, 0u, URDOS_AREA_PACKAGE, &room, &extent));
    close_all();
    CHECK_EQ_U(state_of(&live), state_before);
    CHECK(twin_is_live());

    /* A deletion undone: the area back whole. */
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_area_delete(&live, ISDA, URDOS_AREA_HEAP) == URDOS_PLATFORM_OK);
    urdos_tx_abort(&live.tx);
    CHECK_EQ_U(state_of(&live), state_before);

    /* A commit the flash does not keep (it refuses from the commit's first operation on): read again as before. */
    CHECK_EQ_U(urdos_platform_area_open(&live, ISDA, URDOS_AREA_HEAP, &area[0], area_table[0], TABLE_MOST), URDOS_PLATFORM_OK);
    flash.ops = 0u;
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_area_extent(&area[0], 3u * unit) == URDOS_PLATFORM_OK &&
          urdos_area_fill(&area[0], 0u, 0x77u, 3u * unit) == URDOS_PLATFORM_OK);
    flash.refuse_from = flash.ops + 1u;
    CHECK(!urdos_tx_commit(&live.tx));
    flash.refuse_from = 0u;
    CHECK(area[0].open && area[0].extent == unit + 9u);
    close_all();
    CHECK(remount());
    CHECK_EQ_U(state_of(&live), state_before);

    /* A flash that refuses from the first operation: the area's first write fails, the transaction is doomed and undone. */
    CHECK_EQ_U(urdos_platform_area_open(&live, ISDA, URDOS_AREA_HEAP, &area[0], area_table[0], TABLE_MOST), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_area_extent(&area[0], ISDA_HEAP_ROOM * unit) == URDOS_PLATFORM_OK);
    flash.refuse_from = flash.ops + 1u;
    /* Ten pages are more than the store's cache holds (URDOS_STORE_CACHE_SLOTS): one has to go to the flash, which refuses. */
    CHECK_EQ_U(urdos_area_fill(&area[0], 0u, 0x40u, ISDA_HEAP_ROOM * unit), URDOS_PLATFORM_ERR_STORAGE);
    CHECK(live.tx.lost);
    CHECK(!urdos_tx_commit(&live.tx));
    flash.refuse_from = 0u;
    close_all();
    CHECK(remount());
    CHECK_EQ_U(state_of(&live), state_before);
    CHECK(twin_is_live());
}

/* A storage that holds what it can no longer be: each refusal at mount, as a format error. */
static void test_mount_refusals(bool by_page)
{
    urdos_platform_memory m = memory_of(twin_table, twin_bits);
    uint8_t raw[8];
    uint8_t keep[8];
    uint32_t at;
    urdos_node table;

    CHECK(fresh_platform(by_page));
    CHECK(urdos_tx_begin(&live.tx) && profile_made(0u, 0x5Au, URDOS_PROFILE_DISABLED) && area_made(0u, 0u, URDOS_AREA_HEAP, HEAP_ROOM, unit + 1u, 0x61u) &&
          area_made(1u, ISDA, URDOS_AREA_HEAP, ISDA_HEAP_ROOM, unit + 2u, 0x62u) && urdos_tx_commit(&live.tx));
    close_all();
    CHECK(twin_is_live());
    /* The record's name of slot 0's heap, octets 22 to 29 of its record: room, table, extent. */
    at = 0u * URDOS_PROFILE_RECORD + 22u + 8u * URDOS_AREA_HEAP;
    CHECK(urdos_fs_read(&live.fs, live.registry, at, keep, sizeof(keep)));
    CHECK(keep[0] == 0u && keep[1] == HEAP_ROOM && keep[2] == 0x62u && keep[3] == 0x00u);
    /* Each: written, refused at mount, put back. */
    {
        static const struct {
            uint8_t at;
            uint8_t value;
        } wrong[] = {
            { 1u, 0x00u },                         /* a room of 0x0000, and (below) an extent of nothing with it */
            { 2u, 0x63u },                         /* another area's table */
            { 3u, 0x01u },                         /* a table of another owner */
            { 0u, 0x80u },                         /* a room no table can be */
            { 4u, 0x01u },                         /* an extent past the room */
            { 7u, 0x00u },                         /* an extent of 0 with a page in its table: past the extent */
        };
        unsigned w;

        for (w = 0u; w < sizeof(wrong) / sizeof(wrong[0]); w++) {
            memcpy(raw, keep, sizeof(raw));
            raw[wrong[w].at] = wrong[w].value;
            if (wrong[w].at == 7u || wrong[w].at == 1u) {
                raw[4] = raw[5] = raw[6] = raw[7] = 0u;
            }
            CHECK(urdos_tx_begin(&live.tx) && urdos_fs_write(&live.fs, live.registry, at, raw, sizeof(raw)) && urdos_tx_commit(&live.tx));
            CHECK_EQ_U(urdos_platform_mount(&twin, below(), unit, &m), URDOS_PLATFORM_ERR_FORMAT);
            CHECK(urdos_tx_begin(&live.tx) && urdos_fs_write(&live.fs, live.registry, at, keep, sizeof(keep)) && urdos_tx_commit(&live.tx));
            CHECK_EQ_U(urdos_platform_mount(&twin, below(), unit, &m), URDOS_PLATFORM_OK);
        }
    }
    /* A table that names a page of another slice, or one outside the storage. */
    table = urdos_fs_child(&live.fs, urdos_fs_mf(&live.fs), 0x6200u);
    CHECK(table != URDOS_NODE_NONE);
    CHECK(urdos_fs_read(&live.fs, table, 0u, keep, 2u) && !(keep[0] == 0xFFu && keep[1] == 0xFFu));
    {
        uint16_t wrong_pages[3];
        unsigned w;

        wrong_pages[0] = live_table[0];                 /* the platform's own first page */
        wrong_pages[1] = (uint16_t)live.pages;          /* no page of the storage */
        wrong_pages[2] = 0u;                            /* the boot extent's */
        for (w = 0u; w < 3u; w++) {
            raw[0] = (uint8_t)(wrong_pages[w] >> 8);
            raw[1] = (uint8_t)wrong_pages[w];
            CHECK(urdos_tx_begin(&live.tx) && urdos_fs_write(&live.fs, table, 0u, raw, 2u) && urdos_tx_commit(&live.tx));
            CHECK_EQ_U(urdos_platform_mount(&twin, below(), unit, &m), URDOS_PLATFORM_ERR_FORMAT);
        }
        CHECK(urdos_tx_begin(&live.tx) && urdos_fs_write(&live.fs, table, 0u, keep, 2u) && urdos_tx_commit(&live.tx));
    }
    /* A name without its table. */
    CHECK(urdos_tx_begin(&live.tx) && urdos_fs_delete(&live.fs, urdos_fs_child(&live.fs, urdos_fs_mf(&live.fs), 0x62FFu)) == URDOS_FS_OK &&
          urdos_tx_commit(&live.tx));
    CHECK_EQ_U(urdos_platform_mount(&twin, below(), unit, &m), URDOS_PLATFORM_ERR_FORMAT);
    /* No module reaches an area's table or the ISD-A's names: they lie below the modules' identifiers. */
    CHECK(!urdos_platform_file_size(&live, 0x6200u, &at) && !urdos_platform_file_size(&live, 0x70A0u, &at));
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_file_resize(&live, 0x6200u, 0u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_file_write(&live, 0x70A0u, 0u, raw, 1u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK(urdos_tx_commit(&live.tx));
}

/* ---- the power cut at every flash operation of each new path ---- */

typedef bool (*area_step)(void);

static bool setup_profile(void)
{
    return profile_made(0u, 0x5Au, URDOS_PROFILE_DISABLED);
}

static bool step_create(void)
{
    return urdos_platform_area_create(&live, 0u, URDOS_AREA_PACKAGE, PKG_ROOM) == URDOS_PLATFORM_OK &&
           urdos_platform_area_create(&live, ISDA, URDOS_AREA_HEAP, ISDA_HEAP_ROOM) == URDOS_PLATFORM_OK &&
           urdos_platform_area_create(&live, 0u, URDOS_AREA_HEAP, HEAP_ROOM) == URDOS_PLATFORM_OK;
}

static bool setup_written(void)
{
    return profile_made(0u, 0x5Au, URDOS_PROFILE_DISABLED) && area_made(0u, ISDA, URDOS_AREA_HEAP, ISDA_HEAP_ROOM, 300u, 0xA1u) &&
           area_made(1u, 0u, URDOS_AREA_HEAP, HEAP_ROOM, 20u, 0xA2u);
}

/* The extent grown, then a write over the old and the new units: overwritten pages and first touches in one. */
static bool step_grow_and_write(void)
{
    uint8_t bytes[256];

    memset(bytes, 0xB2, sizeof(bytes));
    return urdos_platform_area_open(&live, ISDA, URDOS_AREA_HEAP, &area[0], area_table[0], TABLE_MOST) == URDOS_PLATFORM_OK &&
           urdos_platform_area_extent(&area[0], 3u * unit + 17u) == URDOS_PLATFORM_OK && urdos_area_fill(&area[0], 100u, 0xB2u, 3u * unit + 17u - 100u) == URDOS_PLATFORM_OK &&
           urdos_platform_area_open(&live, 0u, URDOS_AREA_HEAP, &area[1], area_table[1], TABLE_MOST) == URDOS_PLATFORM_OK &&
           urdos_platform_area_extent(&area[1], unit + 1u) == URDOS_PLATFORM_OK && urdos_area_write(&area[1], 1u, bytes, unit) == URDOS_PLATFORM_OK;
}

static bool setup_long(void)
{
    return area_made(0u, ISDA, URDOS_AREA_HEAP, ISDA_HEAP_ROOM, 5u * unit, 0xC3u) && area_made(1u, ISDA, URDOS_AREA_PACKAGE, ISDA_PKG_ROOM, 2u * unit, 0xC4u);
}

static bool step_shrink(void)
{
    return urdos_platform_area_open(&live, ISDA, URDOS_AREA_HEAP, &area[0], area_table[0], TABLE_MOST) == URDOS_PLATFORM_OK &&
           urdos_platform_area_extent(&area[0], unit + 5u) == URDOS_PLATFORM_OK;
}

static bool step_delete_area(void)
{
    return urdos_platform_area_delete(&live, ISDA, URDOS_AREA_HEAP) == URDOS_PLATFORM_OK;
}

static bool setup_two(void)
{
    return profile_made(0u, 0x5Au, URDOS_PROFILE_ENABLED) && area_made(0u, 0u, URDOS_AREA_HEAP, HEAP_ROOM, 2u * unit, 0xD1u) &&
           area_made(1u, 0u, URDOS_AREA_PACKAGE, PKG_ROOM, unit + 3u, 0xD2u) && profile_made(1u, 0x6Bu, URDOS_PROFILE_DISABLED) &&
           area_made(2u, 1u, URDOS_AREA_HEAP, HEAP_ROOM, unit, 0xD3u) && area_made(3u, ISDA, URDOS_AREA_HEAP, ISDA_HEAP_ROOM, 2u * unit + 1u, 0xD4u);
}

static bool step_profile_delete(void)
{
    return urdos_platform_profile_open(&live, 1u, &prof[1], prof_table[1], P_ROOM) == URDOS_PLATFORM_OK &&
           urdos_platform_profile_delete(&prof[1]) == URDOS_PLATFORM_OK;
}

static bool setup_installing(void)
{
    return profile_made(0u, 0x5Au, URDOS_PROFILE_ENABLED) && profile_made(1u, 0x6Bu, URDOS_PROFILE_INSTALLING) &&
           area_made(0u, 1u, URDOS_AREA_PACKAGE, PKG_ROOM, 2u * unit + 9u, 0xE5u) && area_made(1u, 1u, URDOS_AREA_HEAP, HEAP_ROOM, unit, 0xE6u) &&
           area_made(2u, ISDA, URDOS_AREA_HEAP, ISDA_HEAP_ROOM, unit + 1u, 0xE7u);
}

static bool step_recover(void)
{
    uint16_t dropped = 0u;

    return urdos_platform_recover(&live, &dropped) == URDOS_PLATFORM_OK && dropped == 1u;
}

static bool step_switch(void)
{
    return urdos_platform_switch(&live, 0u, 1u) == URDOS_PLATFORM_OK;
}

/* Both profiles dropped by slot, as eUICCMemoryReset's work does (core/src/isdr.c reset_work), with an area open. */
static bool step_drop_all(void)
{
    return urdos_platform_area_open(&live, 0u, URDOS_AREA_HEAP, &area[0], area_table[0], TABLE_MOST) == URDOS_PLATFORM_OK &&
           urdos_platform_profile_drop(&live, 0u) == URDOS_PLATFORM_OK && urdos_platform_profile_drop(&live, 1u) == URDOS_PLATFORM_OK && !area[0].open;
}

static const struct {
    const char *name;
    area_step setup;
    area_step step;
    uint16_t isda_kind; /* the ISD-A's area that every outcome must keep whole, or 0xFFFF */
    uint32_t isda_extent;
    uint8_t isda_value;
} SWEEPS[] = {
    { "three areas made", setup_profile, step_create, 0xFFFFu, 0u, 0u },
    { "two extents grown and written over old and new units", setup_written, step_grow_and_write, 0xFFFFu, 0u, 0u },
    { "an extent shrunk (wiped, given back)", setup_long, step_shrink, URDOS_AREA_PACKAGE, 0u, 0xC4u },
    { "an area deleted", setup_long, step_delete_area, URDOS_AREA_PACKAGE, 0u, 0xC4u },
    { "a profile deleted with its areas", setup_two, step_profile_delete, URDOS_AREA_HEAP, 1u, 0xD4u },
    { "an installation with areas dropped at the start", setup_installing, step_recover, URDOS_AREA_HEAP, 2u, 0xE7u },
    { "the enabled profile switched, both with areas", setup_two, step_switch, URDOS_AREA_HEAP, 1u, 0xD4u },
    { "every profile dropped with its areas, the ISD-A's kept", setup_two, step_drop_all, URDOS_AREA_HEAP, 1u, 0xD4u },
};

static uint32_t isda_extent_of(unsigned s)
{
    /* The extents the setups give the area that must stay: by its code, 0 for the package area of setup_long. */
    switch (SWEEPS[s].isda_extent) {
    case 0u:
        return 2u * unit;
    case 1u:
        return 2u * unit + 1u;
    default:
        return unit + 1u;
    }
}

static void test_power(bool by_page)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned s;

    for (s = 0u; s < sizeof(SWEEPS) / sizeof(SWEEPS[0]); s++) {
        uint32_t before;
        uint32_t after;
        unsigned long k;
        unsigned n_before = 0u;
        unsigned n_after = 0u;
        bool whole = false;

        CHECK(fresh_platform(by_page));
        CHECK(urdos_tx_begin(&live.tx) && SWEEPS[s].setup() && urdos_tx_commit(&live.tx));
        close_all();
        CHECK(remount());
        before = state_of(&live);
        memcpy(image, flash.bytes, flash.api.size);
        /* Once without a cut: the state after. */
        CHECK(remount() && urdos_tx_begin(&live.tx) && SWEEPS[s].step() && urdos_tx_commit(&live.tx));
        close_all();
        CHECK(remount());
        after = state_of(&live);
        CHECK(before != 0u && after != 0u && (before != after || SWEEPS[s].step == step_switch));
        for (k = 1u; k < 600u && !whole; k++) {
            unsigned style;

            for (style = 0u; style < 3u; style++) {
                uint32_t now;
                bool done;

                memcpy(flash.bytes, image, flash.api.size);
                flash_model_power_on(&flash);
                if (!remount()) {
                    CHECK(false);
                    return;
                }
                flash.cut_at = flash.ops + k;
                flash.style = styles[style];
                done = urdos_tx_begin(&live.tx) && SWEEPS[s].step() && urdos_tx_commit(&live.tx);
                whole = done && !flash.dead;
                flash_model_power_on(&flash);
                if (!remount()) {
                    CHECK(false);
                    printf("  areas, %s store, %s: after a cut at operation %lu (style %u) nothing mounts\n", by_page ? "page" : "sector",
                           SWEEPS[s].name, k, style);
                    return;
                }
                now = state_of(&live);
                if ((now != before && now != after) || (done && now != after) || !pages_sound(&live) ||
                    (SWEEPS[s].isda_kind != 0xFFFFu &&
                     !area_holds(&live, ISDA, (urdos_area_kind)SWEEPS[s].isda_kind, isda_extent_of(s), SWEEPS[s].isda_value))) {
                    CHECK(false);
                    printf("  areas, %s store, %s: after a cut at operation %lu (style %u) neither the platform before nor the one after\n",
                           by_page ? "page" : "sector", SWEEPS[s].name, k, style);
                    return;
                }
                n_before += (now == before && before != after) ? 1u : 0u;
                n_after += (now == after) ? 1u : 0u;
                CHECK(!flash.violation);
            }
        }
        CHECK(whole && n_after > 0u && (n_before > 0u || before == after));
        printf("areas, %s store: %s in one transaction, the power cut at each of %lu flash operations in 3 styles: %u times the platform "
               "before, %u times the one after\n", by_page ? "page" : "sector", SWEEPS[s].name, k - 1u, n_before, n_after);
    }
}

/* ---- a heap past 64 KB octets: the handles in granules, on a plain buffer as large as it takes ---- */

#define BIG_UNIT 256u
#define BIG_PAGES 1400u
#define BIG_ROOM 48u
static uint8_t big_bytes[BIG_PAGES * BIG_UNIT];
static uint16_t big_platform_table[BIG_ROOM];
static uint8_t big_bits[(BIG_PAGES + 7u) / 8u];
static uint16_t big_heap_table[1100];

static bool big_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    (void)ctx;
    if (at > sizeof(big_bytes) || len > sizeof(big_bytes) - at) {
        return false;
    }
    memcpy(out, &big_bytes[at], len);
    return true;
}

static bool big_write(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    (void)ctx;
    if (at > sizeof(big_bytes) || len > sizeof(big_bytes) - at) {
        return false;
    }
    memcpy(&big_bytes[at], data, len);
    return true;
}

static void test_big_heap(void)
{
    static const urdos_platform_shape big_shape = { BIG_ROOM, 4u, 16u, 2u, 1u, 0u };
    static urdos_platform big;
    static urdos_area heap;
    urdos_storage storage;
    urdos_platform_memory m = { big_platform_table, BIG_ROOM, big_bits, sizeof(big_bits) };
    /* The most units of BIG_UNIT a heap's handles reach: 1023 (261,888 octets). */
    uint16_t most = (uint16_t)(URDOS_AREA_HEAP_MOST / BIG_UNIT);
    uint8_t got[8];
    urdos_area_ref ref = 0u;
    uint32_t last;

    memset(big_bytes, 0xFF, sizeof(big_bytes));
    memset(&storage, 0, sizeof(storage));
    storage.read = big_read;
    storage.write = big_write;
    storage.size = sizeof(big_bytes);
    CHECK_EQ_U(urdos_platform_format(&big, &storage, BIG_UNIT, &big_shape, &m), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_begin(&big.tx));
    CHECK_EQ_U(urdos_platform_area_create(&big, ISDA, URDOS_AREA_HEAP, (uint16_t)(most + 1u)), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_area_create(&big, ISDA, URDOS_AREA_HEAP, most), URDOS_PLATFORM_OK);
    /* A package area is bounded by its table, not by the handles. */
    CHECK_EQ_U(urdos_platform_area_create(&big, ISDA, URDOS_AREA_PACKAGE, (uint16_t)(most + 100u)), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_commit(&big.tx));
    CHECK_EQ_U(urdos_platform_area_open(&big, ISDA, URDOS_AREA_HEAP, &heap, big_heap_table, 1100u), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_begin(&big.tx));
    CHECK_EQ_U(urdos_platform_area_extent(&heap, (uint32_t)most * BIG_UNIT), URDOS_PLATFORM_OK);
    /* The last granule, past 64 KB octets, named by one 16-bit handle and written through it. */
    last = (uint32_t)most * BIG_UNIT - URDOS_AREA_GRANULE;
    CHECK(last > 0xFFFFu);
    CHECK(urdos_area_ref_of(&heap, last, &ref) && ref == (urdos_area_ref)(last / URDOS_AREA_GRANULE) && urdos_area_ref_at(ref) == last);
    CHECK(urdos_area_ref_inside(&heap, ref, URDOS_AREA_GRANULE) && !urdos_area_ref_inside(&heap, ref, URDOS_AREA_GRANULE + 1u));
    CHECK_EQ_U(urdos_area_write(&heap, urdos_area_ref_at(ref), (const uint8_t *)"\x01\x02\x03\x04", 4u), URDOS_PLATFORM_OK);
    CHECK(urdos_area_ref_of(&heap, 0x10000u, &ref) && ref == 0x4000u);
    CHECK_EQ_U(urdos_area_write(&heap, urdos_area_ref_at(ref), (const uint8_t *)"\x05\x06", 2u), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_commit(&big.tx));
    CHECK(urdos_area_read(&heap, last, got, 4u) && got[0] == 0x01u && got[3] == 0x04u);
    CHECK(urdos_area_read(&heap, 0x10000u, got, 3u) && got[0] == 0x05u && got[1] == 0x06u && got[2] == 0xFFu);
    CHECK(urdos_area_read(&heap, 0xFFFFu, got, 1u) && got[0] == 0xFFu);
    CHECK_EQ_U(urdos_slice_taken(&heap.slice), 2u);
    /* A span of the area (urdos/area.h urdos_area_span_read) is read from its own start and up to its end, never past it. */
    {
        urdos_area_span span = { &heap, last, 4u };

        CHECK(urdos_area_span_read(&span, 1u, got, 3u) && got[0] == 0x02u && got[2] == 0x04u);
        CHECK(!urdos_area_span_read(&span, 1u, got, 4u));
        CHECK(!urdos_area_span_read(&span, 5u, got, 0u));
        CHECK(urdos_area_span_read(&span, 4u, got, 0u));
    }
    urdos_platform_area_close(&heap);
}

void test_areas(void);

void test_areas(void)
{
    test_basics(true);
    test_basics(false);
    test_room(true);
    test_room(false);
    test_paths(true);
    test_paths(false);
    test_abort(true);
    test_abort(false);
    test_mount_refusals(true);
    test_mount_refusals(false);
    test_power(true);
    test_power(false);
    test_big_heap();
}
