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
 * UrdOS tests: the platform (urdos/platform.h), step 4a: no profile yet. On the store, in both flash geometries.
 * After every operation: a second platform mounted from the same storage is the live one (tables, free pages, file
 * system), and every page is exactly one of boot, the platform's, or free.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "flash_model.h"
#include "support.h"
#include "urdos/mep.h"
#include "urdos/platform.h"
#include "urdos/store.h"

#define LOGICAL 64u
#define ROOM 40u
#define FIRST 4u

static flash_model flash;
static urdos_store store;
static uint16_t map[2u * LOGICAL];
static urdos_platform live;
static urdos_platform twin;
static uint16_t live_table[ROOM + 30u];
static uint16_t twin_table[ROOM + 30u];
static uint8_t live_bits[(LOGICAL + 7u) / 8u];
static uint8_t twin_bits[(LOGICAL + 7u) / 8u];
static const urdos_platform_shape SHAPE = { ROOM, FIRST, 16u, 4u, 3u, 0u };
static uint32_t unit;

static urdos_platform_memory memory_of(uint16_t *table, uint8_t *bits)
{
    urdos_platform_memory m = { table, (uint16_t)(ROOM + 30u), bits, (uint16_t)((LOGICAL + 7u) / 8u) };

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

/* Every page is one thing, and the counts add up. */
static bool pages_sound(urdos_platform *p)
{
    uint16_t page;
    uint16_t counts[5] = { 0u, 0u, 0u, 0u, 0u };

    for (page = 0u; page < p->pages; page++) {
        urdos_page_owner owner = urdos_platform_page_owner(p, page);

        if (owner == URDOS_PAGE_NONE) {
            return false;
        }
        counts[owner]++;
    }
    return counts[URDOS_PAGE_BOOT] == p->boot && counts[URDOS_PAGE_PLATFORM] == urdos_slice_taken(&p->slice) &&
           counts[URDOS_PAGE_FREE] == urdos_platform_free_pages(p) && urdos_platform_page_owner(p, p->pages) == URDOS_PAGE_NONE &&
           counts[URDOS_PAGE_BOOT] + counts[URDOS_PAGE_PLATFORM] + counts[URDOS_PAGE_PROFILE] + counts[URDOS_PAGE_FREE] == p->pages;
}

/* A second platform from the storage as it is: the same as the live one. */
static bool twin_is_live(void)
{
    urdos_platform_memory m = memory_of(twin_table, twin_bits);

    if (urdos_platform_mount(&twin, below(), unit, &m) != URDOS_PLATFORM_OK) {
        return false;
    }
    return memcmp(twin_table, live_table, ROOM * sizeof(uint16_t)) == 0 && urdos_platform_free_pages(&twin) == urdos_platform_free_pages(&live) &&
           twin.fs.node_count == live.fs.node_count && twin.fs.data_used == live.fs.data_used && twin.fs.object_count == live.fs.object_count &&
           twin.boot == live.boot && twin.pages == live.pages && pages_sound(&live) && pages_sound(&twin);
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
    spec.arr_fid = 0x2F06u;
    spec.arr_record = 1u;
    spec.link = URDOS_NODE_NONE;
    return (urdos_fs_create(fs, &spec, &node) == URDOS_FS_OK) ? node : URDOS_NODE_NONE;
}

/* One transaction's work: a file of 600 octets in the platform's file system, 500 of them written. */
static bool work(uint16_t fid, uint8_t value)
{
    uint8_t bytes[250];
    urdos_node mf = urdos_fs_mf(&live.fs);
    urdos_node file;

    memset(bytes, value, sizeof(bytes));
    if (mf == URDOS_NODE_NONE) {
        mf = make(&live.fs, URDOS_FILE_MF, 0x3F00u, URDOS_NODE_NONE, 0u);
    }
    file = make(&live.fs, URDOS_FILE_EF_TRANSPARENT, fid, mf, 600u);
    return file != URDOS_NODE_NONE && urdos_fs_write(&live.fs, file, 0u, bytes, 250u) && urdos_fs_write(&live.fs, file, 250u, bytes, 250u);
}

static bool holds(urdos_platform *p, uint16_t fid, uint8_t value)
{
    urdos_node file = urdos_fs_child(&p->fs, urdos_fs_mf(&p->fs), fid);
    uint8_t got[600];
    uint32_t i;

    if (file == URDOS_NODE_NONE || !urdos_fs_read(&p->fs, file, 0u, got, 600u)) {
        return false;
    }
    for (i = 0u; i < 600u; i++) {
        if (got[i] != ((i < 500u) ? value : 0xFFu)) {
            return false;
        }
    }
    return true;
}

static void test_format_and_work(bool by_page)
{
    urdos_platform_memory m = memory_of(live_table, live_bits);
    uint16_t free_before;
    uint16_t nodes;
    uint32_t used;

    CHECK(new_store(by_page));
    CHECK_EQ_U(urdos_platform_boot_units(unit, ROOM), 1u);
    CHECK_EQ_U(urdos_platform_format(&live, below(), unit, &SHAPE, &m), URDOS_PLATFORM_OK);
    CHECK(live.mounted && live.pages == LOGICAL && live.boot == 1u);
    /* The boot extent and the first units are out, nothing else. */
    CHECK_EQ_U(urdos_platform_free_pages(&live), LOGICAL - 1u - FIRST);
    CHECK_EQ_U(urdos_slice_taken(&live.slice), FIRST);
    CHECK(urdos_platform_page_owner(&live, 0u) == URDOS_PAGE_BOOT && urdos_platform_page_owner(&live, 1u) == URDOS_PAGE_PLATFORM &&
          urdos_platform_page_owner(&live, 1u + FIRST) == URDOS_PAGE_FREE);
    CHECK(twin_is_live());
    /* A file system is not found where a platform is, and the other way round (below). */
    {
        urdos_fs bare;

        CHECK_EQ_U(urdos_fs_mount(&bare, below()), URDOS_FS_ERR_FORMAT);
    }

    /* Work in a transaction: pages are taken for what is written, and a second mount finds all of it. */
    free_before = urdos_platform_free_pages(&live);
    CHECK(urdos_tx_begin(&live.tx) && work(0x2F01u, 0x11u) && urdos_tx_commit(&live.tx));
    CHECK(urdos_platform_free_pages(&live) < free_before);
    CHECK(holds(&live, 0x2F01u, 0x11u) && twin_is_live() && holds(&twin, 0x2F01u, 0x11u));

    /* Outside a transaction nothing is written. */
    CHECK(!work(0x2F02u, 0x22u));
    CHECK(twin_is_live());

    /* Aborted: the platform is what it was, in RAM as on the storage. */
    free_before = urdos_platform_free_pages(&live);
    nodes = live.fs.node_count;
    used = live.fs.data_used;
    CHECK(urdos_tx_begin(&live.tx) && work(0x2F02u, 0x22u));
    CHECK(urdos_platform_free_pages(&live) < free_before);
    urdos_tx_abort(&live.tx);
    CHECK(live.mounted && urdos_platform_free_pages(&live) == free_before && live.fs.node_count == nodes && live.fs.data_used == used);
    CHECK(urdos_fs_child(&live.fs, urdos_fs_mf(&live.fs), 0x2F02u) == URDOS_NODE_NONE && holds(&live, 0x2F01u, 0x11u) && twin_is_live());

    /* A commit the flash does not take: the same. */
    CHECK(urdos_tx_begin(&live.tx) && work(0x2F02u, 0x22u));
    flash.refuse_from = flash.ops + 1u;
    CHECK(!urdos_tx_commit(&live.tx));
    flash.refuse_from = 0u;
    CHECK(live.mounted && urdos_platform_free_pages(&live) == free_before && live.fs.node_count == nodes && live.fs.data_used == used);
    CHECK(twin_is_live() && holds(&twin, 0x2F01u, 0x11u));

    /* Deleted, compacted and trimmed: the pages come back, and are taken again in the same transaction. */
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_fs_delete(&live.fs, urdos_fs_child(&live.fs, urdos_fs_mf(&live.fs), 0x2F01u)), URDOS_FS_OK);
    CHECK_EQ_U(urdos_fs_compact(&live.fs), URDOS_FS_OK);
    CHECK(urdos_platform_trim(&live));
    CHECK(urdos_platform_free_pages(&live) > free_before);
    CHECK(work(0x2F03u, 0x33u));
    CHECK(urdos_tx_commit(&live.tx));
    CHECK_EQ_U(urdos_platform_free_pages(&live), free_before);
    CHECK(holds(&live, 0x2F03u, 0x33u) && twin_is_live() && holds(&twin, 0x2F03u, 0x33u));

    /* A trim gives back what lies above the content and nothing of it: of two files the lower one goes, the upper one moves down and stays whole. */
    CHECK(urdos_tx_begin(&live.tx) && work(0x2F04u, 0x44u) && work(0x2F05u, 0x55u) && urdos_tx_commit(&live.tx));
    free_before = urdos_platform_free_pages(&live);
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_fs_delete(&live.fs, urdos_fs_child(&live.fs, urdos_fs_mf(&live.fs), 0x2F04u)), URDOS_FS_OK);
    CHECK_EQ_U(urdos_fs_compact(&live.fs), URDOS_FS_OK);
    CHECK(urdos_platform_trim(&live) && urdos_tx_commit(&live.tx));
    CHECK(urdos_platform_free_pages(&live) > free_before);
    CHECK(holds(&live, 0x2F05u, 0x55u) && holds(&live, 0x2F03u, 0x33u) && twin_is_live() && holds(&twin, 0x2F05u, 0x55u));

    /* Formatted again: nothing of the old table is the new platform's. */
    CHECK_EQ_U(urdos_platform_format(&live, below(), unit, &SHAPE, &m), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_free_pages(&live), LOGICAL - 1u - FIRST);
    CHECK(urdos_fs_child(&live.fs, urdos_fs_mf(&live.fs), 0x2F01u) == URDOS_NODE_NONE && twin_is_live());
}

/*
 * A storage with fewer pages than the platform's room: the write that finds no page takes its transaction with it.
 * This is what holds below the count of room (step 4c), so the count is switched off here: a body is given room that
 * is not there, as it would be were the count wrong. test_room has the count.
 */
static void test_full(bool by_page)
{
    urdos_platform_memory m = memory_of(live_table, live_bits);
    urdos_storage small;
    uint8_t bytes[240];
    urdos_node mf;
    urdos_node file;
    uint16_t free_before;
    uint32_t at;
    bool wrote = true;

    CHECK(new_store(by_page));
    small = *below();
    small.size = 12u * unit;
    CHECK_EQ_U(urdos_platform_format(&live, &small, unit, &SHAPE, &m), URDOS_PLATFORM_OK);
    live.slice.room = NULL;
    CHECK_EQ_U(live.pages, 12u);
    free_before = urdos_platform_free_pages(&live);
    CHECK_EQ_U(free_before, 12u - 1u - FIRST);
    memset(bytes, 0x44, sizeof(bytes));
    CHECK(urdos_tx_begin(&live.tx));
    mf = urdos_fs_mf(&live.fs);
    file = make(&live.fs, URDOS_FILE_EF_TRANSPARENT, 0x2F01u, mf, 4000u);
    CHECK(file != URDOS_NODE_NONE);
    for (at = 0u; wrote && at < 4000u; at += sizeof(bytes)) {
        wrote = urdos_fs_write(&live.fs, file, at, bytes, (4000u - at < sizeof(bytes)) ? 4000u - at : sizeof(bytes));
    }
    /* The room was given, the pages are not there. */
    CHECK(!wrote && urdos_platform_free_pages(&live) == 0u);
    CHECK(!urdos_tx_commit(&live.tx));
    live.slice.room = NULL; /* the platform was read again, and with it the count */
    CHECK(live.mounted && urdos_platform_free_pages(&live) == free_before && urdos_fs_child(&live.fs, urdos_fs_mf(&live.fs), 0x2F01u) == URDOS_NODE_NONE && pages_sound(&live));
    /* What fits is taken. */
    CHECK(urdos_tx_begin(&live.tx) && work(0x2F01u, 0x55u) && urdos_tx_commit(&live.tx) && holds(&live, 0x2F01u, 0x55u) && pages_sound(&live));
    /*
     * A page given back is there to be taken in the same transaction: the file goes, and one that needs more pages than
     * were free while it was there is written. (Nothing asks for the count of free pages in between: the write itself
     * has to find them.)
     */
    free_before = urdos_platform_free_pages(&live);
    CHECK(free_before < 12u - 1u - FIRST);
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_fs_delete(&live.fs, urdos_fs_child(&live.fs, urdos_fs_mf(&live.fs), 0x2F01u)), URDOS_FS_OK);
    CHECK_EQ_U(urdos_fs_compact(&live.fs), URDOS_FS_OK);
    CHECK(urdos_platform_trim(&live));
    {
        /* From the content's end to the end of the first units, then one unit more than was free, and a little. */
        uint32_t size = FIRST * unit - (live.fs.data_start + live.fs.data_used) + (uint32_t)free_before * unit + 10u;

        file = make(&live.fs, URDOS_FILE_EF_TRANSPARENT, 0x2F02u, urdos_fs_mf(&live.fs), size);
        wrote = file != URDOS_NODE_NONE;
        for (at = 0u; wrote && at < size; at += 200u) {
            wrote = urdos_fs_write(&live.fs, file, at, bytes, (size - at < 200u) ? size - at : 200u);
        }
    }
    CHECK(wrote && urdos_tx_commit(&live.tx) && pages_sound(&live));
    CHECK_EQ_U(urdos_slice_taken(&live.slice) - FIRST, free_before + 1u);
    /* The first units keep their pages whatever is asked of the slice: giving all of it back is refused, and not kept. */
    CHECK(urdos_tx_begin(&live.tx));
    CHECK(!urdos_slice_release(&live.slice));
    CHECK(!urdos_tx_commit(&live.tx));
    live.slice.room = NULL; /* the platform was read again, and with it the count */
    CHECK(live.mounted && pages_sound(&live) && urdos_fs_child(&live.fs, urdos_fs_mf(&live.fs), 0x2F02u) != URDOS_NODE_NONE);
}

static void test_refusals(void)
{
    urdos_platform_memory m = memory_of(live_table, live_bits);
    urdos_platform_memory short_table = m;
    urdos_platform_memory short_bits = m;
    urdos_platform_shape shape = SHAPE;
    urdos_storage view;
    urdos_fs bare;
    urdos_tx tx;
    uint8_t raw[2];

    CHECK(new_store(true));
    /* An empty store is no platform; neither is a bare file system on it (a store made before). */
    CHECK_EQ_U(urdos_platform_mount(&live, below(), unit, &m), URDOS_PLATFORM_ERR_FORMAT);
    CHECK_EQ_U(urdos_fs_format(&bare, below(), 8u, 2u, 1u), URDOS_FS_OK);
    CHECK_EQ_U(urdos_platform_mount(&live, below(), unit, &m), URDOS_PLATFORM_ERR_FORMAT);
    CHECK(!live.mounted);
    /* No storage, none to read, one too small for the header. */
    CHECK_EQ_U(urdos_platform_mount(&live, NULL, unit, &m), URDOS_PLATFORM_ERR_STORAGE);
    view = *below();
    view.size = URDOS_PLATFORM_HEADER - 1u;
    CHECK_EQ_U(urdos_platform_mount(&live, &view, unit, &m), URDOS_PLATFORM_ERR_STORAGE);
    view = *below();
    view.read = NULL;
    CHECK_EQ_U(urdos_platform_mount(&live, &view, unit, &m), URDOS_PLATFORM_ERR_STORAGE);

    /* Shapes and memory a platform cannot be made of. */
    CHECK_EQ_U(urdos_platform_format(&live, below(), unit, NULL, &m), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_format(&live, below(), unit, &SHAPE, NULL), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_format(&live, NULL, unit, &SHAPE, &m), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_format(&live, below(), URDOS_PLATFORM_HEADER - 1u, &SHAPE, &m), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_format(&live, below(), URDOS_SLICE_UNIT_MAX + 1u, &SHAPE, &m), URDOS_PLATFORM_ERR_PARAMETER);
    shape.room = 0u;
    CHECK_EQ_U(urdos_platform_format(&live, below(), unit, &shape, &m), URDOS_PLATFORM_ERR_PARAMETER);
    shape = SHAPE;
    shape.first = 0u;
    CHECK_EQ_U(urdos_platform_format(&live, below(), unit, &shape, &m), URDOS_PLATFORM_ERR_PARAMETER);
    shape.first = (uint16_t)(ROOM + 1u);
    CHECK_EQ_U(urdos_platform_format(&live, below(), unit, &shape, &m), URDOS_PLATFORM_ERR_PARAMETER);
    shape = SHAPE;
    shape.room = (uint16_t)(ROOM + 31u);
    CHECK_EQ_U(urdos_platform_format(&live, below(), unit, &shape, &m), URDOS_PLATFORM_ERR_PARAMETER);
    short_table.table_entries = (uint16_t)(ROOM - 1u);
    CHECK_EQ_U(urdos_platform_format(&live, below(), unit, &SHAPE, &short_table), URDOS_PLATFORM_ERR_PARAMETER);
    short_bits.bitmap_octets = (uint16_t)((LOGICAL + 7u) / 8u - 1u);
    CHECK_EQ_U(urdos_platform_format(&live, below(), unit, &SHAPE, &short_bits), URDOS_PLATFORM_ERR_PARAMETER);
    /* The first units have to be there after the boot extent. */
    view = *below();
    view.size = (1u + FIRST) * unit - 1u;
    CHECK_EQ_U(urdos_platform_format(&live, &view, unit, &SHAPE, &m), URDOS_PLATFORM_ERR_PARAMETER);
    /* A storage that cannot be written. */
    view = *below();
    view.write = NULL;
    CHECK_EQ_U(urdos_platform_format(&live, &view, unit, &SHAPE, &m), URDOS_PLATFORM_ERR_STORAGE);
    /* None of the refusals wrote: the bare file system is still there. */
    CHECK_EQ_U(urdos_fs_mount(&bare, below()), URDOS_FS_OK);

    /* A platform, then: another unit than it was made with, and memory too small for it, are refused. */
    CHECK_EQ_U(urdos_platform_format(&live, below(), unit, &SHAPE, &m), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_mount(&twin, below(), unit / 2u, &m), URDOS_PLATFORM_ERR_FORMAT);
    CHECK_EQ_U(urdos_platform_mount(&twin, below(), unit, &short_table), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_mount(&twin, below(), unit, &short_bits), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_mount(&twin, below(), unit, NULL), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK(twin_is_live());
    /* Tables that cannot be: a page named twice, one of the boot extent, one outside the storage. */
    urdos_tx_init(&tx, below(), NULL, NULL);
    raw[0] = 0x00u;
    raw[1] = 0x02u; /* the second first unit's page */
    CHECK(urdos_tx_begin(&tx) && below()->write(below()->ctx, URDOS_PLATFORM_HEADER + 2u * 10u, raw, 2u) && urdos_tx_commit(&tx));
    CHECK_EQ_U(urdos_platform_mount(&twin, below(), unit, &m), URDOS_PLATFORM_ERR_FORMAT);
    raw[1] = 0x00u;
    CHECK(urdos_tx_begin(&tx) && below()->write(below()->ctx, URDOS_PLATFORM_HEADER + 2u * 10u, raw, 2u) && urdos_tx_commit(&tx));
    CHECK_EQ_U(urdos_platform_mount(&twin, below(), unit, &m), URDOS_PLATFORM_ERR_FORMAT);
    raw[1] = (uint8_t)LOGICAL;
    CHECK(urdos_tx_begin(&tx) && below()->write(below()->ctx, URDOS_PLATFORM_HEADER + 2u * 10u, raw, 2u) && urdos_tx_commit(&tx));
    CHECK_EQ_U(urdos_platform_mount(&twin, below(), unit, &m), URDOS_PLATFORM_ERR_FORMAT);
    raw[1] = (uint8_t)(LOGICAL - 1u);
    CHECK(urdos_tx_begin(&tx) && below()->write(below()->ctx, URDOS_PLATFORM_HEADER + 2u * 10u, raw, 2u) && urdos_tx_commit(&tx));
    CHECK_EQ_U(urdos_platform_mount(&twin, below(), unit, &m), URDOS_PLATFORM_OK);
    /* Another magic with everything else as it should be is no platform. */
    CHECK(below()->read(below()->ctx, 0u, raw, 1u));
    raw[1] = raw[0];
    raw[0] = 'X';
    CHECK(urdos_tx_begin(&tx) && below()->write(below()->ctx, 0u, raw, 1u) && urdos_tx_commit(&tx));
    CHECK_EQ_U(urdos_platform_mount(&twin, below(), unit, &m), URDOS_PLATFORM_ERR_FORMAT);
    CHECK(urdos_tx_begin(&tx) && below()->write(below()->ctx, 0u, &raw[1], 1u) && urdos_tx_commit(&tx));
    CHECK_EQ_U(urdos_platform_mount(&twin, below(), unit, &m), URDOS_PLATFORM_OK);
    /* Another version is not read. */
    raw[0] = (uint8_t)(URDOS_PLATFORM_VERSION + 1u);
    CHECK(urdos_tx_begin(&tx) && below()->write(below()->ctx, 7u, raw, 1u) && urdos_tx_commit(&tx));
    CHECK_EQ_U(urdos_platform_mount(&twin, below(), unit, &m), URDOS_PLATFORM_ERR_FORMAT);
    /* The boot extent's size. */
    CHECK_EQ_U(urdos_platform_boot_units(0u, 10u), 0u);
    CHECK_EQ_U(urdos_platform_boot_units(URDOS_SLICE_UNIT_MAX + 1u, 10u), 0u);
    CHECK_EQ_U(urdos_platform_boot_units(240u, 104u), 1u);
    CHECK_EQ_U(urdos_platform_boot_units(240u, 105u), 2u);
    CHECK_EQ_U(urdos_platform_boot_units(240u, 2048u), 18u);
}

/* The power goes at every flash operation of a transaction: afterwards the platform is the one before or the one after. */
static void test_power(bool by_page)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    urdos_platform_memory m = memory_of(live_table, live_bits);
    uint16_t free_before;
    unsigned long k;
    unsigned before = 0u;
    unsigned after = 0u;
    unsigned style;
    bool whole = false;

    CHECK(new_store(by_page));
    CHECK_EQ_U(urdos_platform_format(&live, below(), unit, &SHAPE, &m), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_begin(&live.tx) && work(0x2F01u, 0x11u) && urdos_tx_commit(&live.tx));
    free_before = urdos_platform_free_pages(&live);
    memcpy(image, flash.bytes, flash.api.size);
    for (k = 1u; k < 400u && !whole; k++) {
        for (style = 0u; style < 3u; style++) {
            bool done;
            bool is_after;

            memcpy(flash.bytes, image, flash.api.size);
            flash_model_power_on(&flash);
            if (urdos_store_mount(&store, &flash.api, map, LOGICAL) != URDOS_STORE_OK ||
                urdos_platform_mount(&live, below(), unit, &m) != URDOS_PLATFORM_OK) {
                CHECK(false);
                return;
            }
            flash.cut_at = flash.ops + k;
            flash.style = styles[style];
            /* The file of before deleted and its pages given back, another made: one transaction. */
            done = urdos_tx_begin(&live.tx) &&
                   urdos_fs_delete(&live.fs, urdos_fs_child(&live.fs, urdos_fs_mf(&live.fs), 0x2F01u)) == URDOS_FS_OK &&
                   urdos_fs_compact(&live.fs) == URDOS_FS_OK && urdos_platform_trim(&live) &&
                   work(0x2F02u, 0x22u) && urdos_tx_commit(&live.tx);
            whole = done && !flash.dead;
            flash_model_power_on(&flash);
            if (urdos_store_mount(&store, &flash.api, map, LOGICAL) != URDOS_STORE_OK ||
                urdos_platform_mount(&live, below(), unit, &m) != URDOS_PLATFORM_OK) {
                CHECK(false);
                printf("  platform, %s store: after a cut at operation %lu (style %u) nothing mounts\n", by_page ? "page" : "sector", k, style);
                return;
            }
            is_after = holds(&live, 0x2F02u, 0x22u) && urdos_fs_child(&live.fs, urdos_fs_mf(&live.fs), 0x2F01u) == URDOS_NODE_NONE;
            if (!(is_after || (holds(&live, 0x2F01u, 0x11u) && urdos_fs_child(&live.fs, urdos_fs_mf(&live.fs), 0x2F02u) == URDOS_NODE_NONE)) ||
                urdos_platform_free_pages(&live) != free_before || !pages_sound(&live) || (done && !is_after)) {
                CHECK(false);
                printf("  platform, %s store: after a cut at operation %lu (style %u) the platform is neither the one before nor the one after\n",
                       by_page ? "page" : "sector", k, style);
                return;
            }
            before += is_after ? 0u : 1u;
            after += is_after ? 1u : 0u;
            CHECK(!flash.violation);
        }
    }
    CHECK(whole && before > 0u && after > 0u);
    printf("platform, %s store: a file replaced in one transaction, the power cut at each of %lu flash operations in 3 styles: %u times the "
           "platform before, %u times the one after\n", by_page ? "page" : "sector", k - 1u, before, after);
}

/* ---- step 4b: the registry and the profiles' slices ---- */

#define ROOM_A 30u
#define ROOM_B 20u
static urdos_profile pa, pb, pc, pw;
static uint16_t ta[ROOM_A], tb[ROOM_A], tc[ROOM_A], tw[ROOM_A];
static urdos_fs fa, fb, fw;

/* A profile's file system with one file of 600 octets, 500 of them `value`. */
static bool fill_profile(urdos_profile *profile, urdos_fs *fs, uint8_t value)
{
    uint8_t bytes[250];
    urdos_node mf;
    urdos_node file;

    memset(bytes, value, sizeof(bytes));
    if (urdos_fs_format(fs, &profile->slice.storage, 8u, 2u, 1u) != URDOS_FS_OK) {
        return false;
    }
    mf = make(fs, URDOS_FILE_MF, 0x3F00u, URDOS_NODE_NONE, 0u);
    file = make(fs, URDOS_FILE_EF_TRANSPARENT, 0x6F01u, mf, 600u);
    return file != URDOS_NODE_NONE && urdos_fs_write(fs, file, 0u, bytes, 250u) && urdos_fs_write(fs, file, 250u, bytes, 250u);
}

static bool profile_holds(urdos_fs *fs, uint8_t value)
{
    urdos_node file = urdos_fs_child(fs, urdos_fs_mf(fs), 0x6F01u);
    uint8_t got[600];
    uint32_t i;

    if (file == URDOS_NODE_NONE || !urdos_fs_read(fs, file, 0u, got, 600u)) {
        return false;
    }
    for (i = 0u; i < 600u; i++) {
        if (got[i] != ((i < 500u) ? value : 0xFFu)) {
            return false;
        }
    }
    return true;
}

/* How often 16 octets of `value` in a row are on the storage below, anywhere. */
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

/* The twin sees the profile of a slot as the live platform has it: the same table, and the content. */
static bool twin_has(uint16_t slot, const urdos_profile *live_profile, uint8_t value)
{
    bool same;

    if (!twin_is_live() || urdos_platform_profile_open(&twin, slot, &pw, tw, ROOM_A) != URDOS_PLATFORM_OK) {
        return false;
    }
    same = pw.room == live_profile->room && memcmp(tw, live_profile->table, live_profile->room * sizeof(uint16_t)) == 0 &&
           urdos_fs_mount(&fw, &pw.slice.storage) == URDOS_FS_OK && profile_holds(&fw, value);
    urdos_platform_profile_close(&pw);
    return same;
}

static void test_profiles(bool by_page)
{
    urdos_platform_memory m = memory_of(live_table, live_bits);
    uint16_t saved[ROOM_A];
    uint16_t free_empty;
    uint16_t free_with_a;
    uint16_t room;
    uint8_t state;

    CHECK(new_store(by_page));
    CHECK_EQ_U(urdos_platform_format(&live, below(), unit, &SHAPE, &m), URDOS_PLATFORM_OK);
    free_empty = urdos_platform_free_pages(&live);
    CHECK(!urdos_platform_profile_info(&live, 0u, &state, &room));
    /* Nothing is made outside the transaction. */
    CHECK_EQ_U(urdos_platform_profile_create(&live, 0u, ROOM_A), URDOS_PLATFORM_ERR_STORAGE);
    CHECK(!urdos_platform_profile_info(&live, 0u, &state, &room) && twin_is_live());

    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_profile_create(&live, 3u, ROOM_A), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_profile_create(&live, 0u, 0u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_profile_open(&live, 0u, &pa, ta, ROOM_A), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_platform_profile_set_state(&live, 0u, URDOS_PROFILE_ENABLED), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_platform_profile_create(&live, 0u, ROOM_A), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_profile_create(&live, 0u, ROOM_A), URDOS_PLATFORM_ERR_STATE);
    CHECK(urdos_platform_profile_info(&live, 0u, &state, &room) && state == URDOS_PROFILE_INSTALLING && room == ROOM_A);
    /* A record and an empty table cost no page beyond the platform's own tables. */
    CHECK_EQ_U(urdos_platform_profile_open(&live, 0u, &pc, tc, ROOM_A - 1u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_profile_open(&live, 3u, &pc, tc, ROOM_A), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_profile_open(&live, 0u, &pc, NULL, ROOM_A), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_profile_open(&live, 0u, &pa, ta, ROOM_A), URDOS_PLATFORM_OK);
    CHECK(pa.open && urdos_slice_taken(&pa.slice) == 0u);
    CHECK_EQ_U(urdos_platform_profile_open(&live, 0u, &pc, tc, ROOM_A), URDOS_PLATFORM_ERR_STATE);
    CHECK(fill_profile(&pa, &fa, 0xA7u));
    CHECK_EQ_U(urdos_platform_profile_set_state(&live, 0u, (urdos_profile_state)0), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_profile_set_state(&live, 3u, URDOS_PROFILE_DISABLED), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_profile_set_state(&live, 0u, URDOS_PROFILE_DISABLED), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_commit(&live.tx));
    CHECK(urdos_platform_profile_info(&live, 0u, &state, &room) && state == URDOS_PROFILE_DISABLED);
    CHECK(urdos_slice_taken(&pa.slice) > 0u && profile_holds(&fa, 0xA7u) && pages_sound(&live));
    CHECK(urdos_platform_page_owner(&live, pa.table[0]) == URDOS_PAGE_PROFILE);
    CHECK(twin_has(0u, &pa, 0xA7u));
    free_with_a = urdos_platform_free_pages(&live);
    CHECK(free_with_a < free_empty && runs_of(0xA7u) > 0u);

    /* A second profile beside it, both open; a third too (three at a time, URDOS_PLATFORM_OPEN_MAX: two eSIM Ports and an installation). */
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_profile_create(&live, 1u, ROOM_B), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_profile_open(&live, 1u, &pb, tb, ROOM_A), URDOS_PLATFORM_OK);
    CHECK(fill_profile(&pb, &fb, 0xB6u));
    CHECK_EQ_U(urdos_platform_profile_create(&live, 2u, 10u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_profile_open(&live, 2u, &pc, tc, ROOM_A), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_profile_open(&live, 2u, &pw, tw, ROOM_A), URDOS_PLATFORM_ERR_STATE);
    urdos_platform_profile_close(&pc);
    CHECK(urdos_tx_commit(&live.tx));
    CHECK(profile_holds(&fa, 0xA7u) && profile_holds(&fb, 0xB6u) && pages_sound(&live));
    CHECK(twin_has(0u, &pa, 0xA7u) && twin_has(1u, &pb, 0xB6u));

    /* Aborted: the registry, the tables in RAM and the content are what they were; a profile made in it is not there. */
    memcpy(saved, ta, sizeof(saved));
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_profile_set_state(&live, 0u, URDOS_PROFILE_ENABLED), URDOS_PLATFORM_OK);
    {
        uint8_t more[240];

        memset(more, 0xC5, sizeof(more));
        CHECK(make(&fa, URDOS_FILE_EF_TRANSPARENT, 0x6F02u, urdos_fs_mf(&fa), 2000u) != URDOS_NODE_NONE);
        CHECK(urdos_fs_write(&fa, urdos_fs_child(&fa, urdos_fs_mf(&fa), 0x6F02u), 1500u, more, sizeof(more)));
    }
    CHECK(memcmp(saved, ta, sizeof(saved)) != 0);
    urdos_platform_profile_close(&pb);
    CHECK_EQ_U(urdos_platform_profile_delete(&pb), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_platform_profile_open(&live, 2u, &pc, tc, ROOM_A), URDOS_PLATFORM_OK);
    urdos_tx_abort(&live.tx);
    CHECK(live.mounted && pa.open && pc.open && memcmp(saved, ta, sizeof(saved)) == 0);
    CHECK(urdos_platform_profile_info(&live, 0u, &state, &room) && state == URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(urdos_fs_mount(&fa, &pa.slice.storage), URDOS_FS_OK);
    CHECK(profile_holds(&fa, 0xA7u) && urdos_fs_child(&fa, urdos_fs_mf(&fa), 0x6F02u) == URDOS_NODE_NONE);
    CHECK(urdos_platform_free_pages(&live) < free_with_a && pages_sound(&live) && twin_has(0u, &pa, 0xA7u));
    urdos_platform_profile_close(&pc);
    /* A profile made and opened in a transaction that is aborted is closed with it. */
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_profile_delete(&pa), URDOS_PLATFORM_OK);
    CHECK(!pa.open);
    urdos_tx_abort(&live.tx);
    CHECK(urdos_platform_profile_info(&live, 0u, &state, &room) && state == URDOS_PROFILE_DISABLED && twin_has(1u, &pb, 0xB6u));
    CHECK_EQ_U(urdos_platform_profile_open(&live, 0u, &pa, ta, ROOM_A), URDOS_PLATFORM_OK);
    CHECK(memcmp(saved, ta, sizeof(saved)) == 0 && urdos_fs_mount(&fa, &pa.slice.storage) == URDOS_FS_OK && profile_holds(&fa, 0xA7u));

    /* Deleted: nothing of it is on the storage any more, its pages are free, the other profile is whole. */
    CHECK_EQ_U(urdos_platform_profile_delete(&pa), URDOS_PLATFORM_ERR_STATE); /* outside the transaction */
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_profile_delete(&pa), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_profile_delete(&pa), URDOS_PLATFORM_ERR_STATE);
    CHECK(urdos_tx_commit(&live.tx));
    CHECK(!pa.open && !urdos_platform_profile_info(&live, 0u, &state, &room));
    CHECK_EQ_U(runs_of(0xA7u), 0u);
    CHECK(runs_of(0xB6u) > 0u && pages_sound(&live) && twin_has(1u, &pb, 0xB6u));
    CHECK_EQ_U(urdos_platform_profile_open(&live, 1u, &pb, tb, ROOM_A), URDOS_PLATFORM_OK);
    CHECK(urdos_fs_mount(&fb, &pb.slice.storage) == URDOS_FS_OK && profile_holds(&fb, 0xB6u));
    /* The slot takes a profile again, and its pages are the ones given back. */
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_profile_create(&live, 0u, ROOM_A), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_profile_open(&live, 0u, &pa, ta, ROOM_A), URDOS_PLATFORM_OK);
    CHECK(fill_profile(&pa, &fa, 0xD4u) && urdos_tx_commit(&live.tx));
    CHECK(profile_holds(&fa, 0xD4u) && profile_holds(&fb, 0xB6u) && pages_sound(&live) && twin_has(0u, &pa, 0xD4u));
    /*
     * A profile's table that cannot be: an entry naming a page of the other profile, of the platform, of the boot
     * extent, or none of the storage. Nothing is mounted on it.
     */
    {
        static const uint16_t wrong_pages[4] = { 0u, 0u, 0u, (uint16_t)LOGICAL };
        /* A bitmap with room past the storage's pages, so that a page outside it is refused for what it is and not for what lies behind a shorter bitmap. */
        static uint8_t wide_bits[4u * ((LOGICAL + 7u) / 8u)];
        urdos_platform_memory tm = memory_of(twin_table, wide_bits);
        urdos_node table = urdos_fs_child(&live.fs, urdos_fs_mf(&live.fs), 0x7100u);
        uint8_t raw[2];
        unsigned w;

        CHECK(table != URDOS_NODE_NONE && ta[ROOM_A - 1u] == URDOS_SLICE_HOLE);
        tm.bitmap_octets = (uint16_t)sizeof(wide_bits);
        for (w = 0u; w < 4u; w++) {
            uint16_t page = (w == 0u) ? tb[0] : (w == 1u) ? live_table[0] : wrong_pages[w];

            raw[0] = (uint8_t)(page >> 8);
            raw[1] = (uint8_t)page;
            CHECK(urdos_tx_begin(&live.tx) && urdos_fs_write(&live.fs, table, 2u * (ROOM_A - 1u), raw, 2u) && urdos_tx_commit(&live.tx));
            CHECK_EQ_U(urdos_platform_mount(&twin, below(), unit, &tm), URDOS_PLATFORM_ERR_FORMAT);
        }
        raw[0] = 0xFFu;
        raw[1] = 0xFFu;
        CHECK(urdos_tx_begin(&live.tx) && urdos_fs_write(&live.fs, table, 2u * (ROOM_A - 1u), raw, 2u) && urdos_tx_commit(&live.tx));
        CHECK(twin_has(0u, &pa, 0xD4u));
    }
    urdos_platform_profile_close(&pa);
    urdos_platform_profile_close(&pb);
}

/* The three operations of the registry, each with the power cut at every flash operation: before or after, never between. */
typedef bool (*platform_step)(void);

static bool step_create(void)
{
    return urdos_platform_profile_create(&live, 1u, ROOM_B) == URDOS_PLATFORM_OK &&
           urdos_platform_profile_open(&live, 1u, &pb, tb, ROOM_A) == URDOS_PLATFORM_OK && fill_profile(&pb, &fb, 0xB6u) &&
           urdos_platform_profile_set_state(&live, 1u, URDOS_PROFILE_DISABLED) == URDOS_PLATFORM_OK;
}

static bool step_state(void)
{
    return urdos_platform_profile_set_state(&live, 0u, URDOS_PROFILE_ENABLED) == URDOS_PLATFORM_OK;
}

static bool step_delete(void)
{
    return urdos_platform_profile_open(&live, 0u, &pa, ta, ROOM_A) == URDOS_PLATFORM_OK &&
           urdos_platform_profile_delete(&pa) == URDOS_PLATFORM_OK;
}

/* 0: the platform before the step; 1: the one after; -1: neither. Profile 0 (content 'A7', disabled) is there before each. */
static int after_which(unsigned step, uint16_t free_before)
{
    uint8_t state = 0u;
    uint16_t room = 0u;
    bool a = urdos_platform_profile_info(&live, 0u, &state, &room);
    bool a_whole = a && urdos_platform_profile_open(&live, 0u, &pa, ta, ROOM_A) == URDOS_PLATFORM_OK &&
                   urdos_fs_mount(&fa, &pa.slice.storage) == URDOS_FS_OK && profile_holds(&fa, 0xA7u);
    uint8_t state_b = 0u;
    bool b = urdos_platform_profile_info(&live, 1u, &state_b, &room);
    int which = -1;

    if (pa.open) {
        urdos_platform_profile_close(&pa);
    }
    if (step == 0u) {
        if (a_whole && !b && urdos_platform_free_pages(&live) == free_before && runs_of(0xB6u) == 0u) {
            which = 0;
        } else if (a_whole && b && state_b == URDOS_PROFILE_DISABLED && urdos_platform_profile_open(&live, 1u, &pb, tb, ROOM_A) == URDOS_PLATFORM_OK &&
                   urdos_fs_mount(&fb, &pb.slice.storage) == URDOS_FS_OK && profile_holds(&fb, 0xB6u)) {
            which = 1;
        }
        if (pb.open) {
            urdos_platform_profile_close(&pb);
        }
    } else if (step == 1u) {
        which = (a_whole && state == URDOS_PROFILE_DISABLED) ? 0 : (a_whole && state == URDOS_PROFILE_ENABLED) ? 1 : -1;
        which = (urdos_platform_free_pages(&live) == free_before) ? which : -1;
    } else {
        if (a_whole && state == URDOS_PROFILE_DISABLED && urdos_platform_free_pages(&live) == free_before) {
            which = 0;
        } else if (!a && runs_of(0xA7u) == 0u && urdos_platform_free_pages(&live) > free_before) {
            which = 1;
        }
    }
    return pages_sound(&live) ? which : -1;
}

static void test_profiles_and_power(bool by_page)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    static const platform_step steps[3] = { step_create, step_state, step_delete };
    static const char *const names[3] = { "a profile made and filled", "a profile's state changed", "a profile deleted" };
    urdos_platform_memory m = memory_of(live_table, live_bits);
    unsigned step;

    for (step = 0u; step < 3u; step++) {
        uint16_t free_before;
        unsigned long k;
        unsigned before = 0u;
        unsigned after = 0u;
        unsigned style;
        bool whole = false;

        CHECK(new_store(by_page));
        CHECK_EQ_U(urdos_platform_format(&live, below(), unit, &SHAPE, &m), URDOS_PLATFORM_OK);
        CHECK(urdos_tx_begin(&live.tx) && urdos_platform_profile_create(&live, 0u, ROOM_A) == URDOS_PLATFORM_OK &&
              urdos_platform_profile_open(&live, 0u, &pa, ta, ROOM_A) == URDOS_PLATFORM_OK && fill_profile(&pa, &fa, 0xA7u) &&
              urdos_platform_profile_set_state(&live, 0u, URDOS_PROFILE_DISABLED) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
        urdos_platform_profile_close(&pa);
        free_before = urdos_platform_free_pages(&live);
        memcpy(image, flash.bytes, flash.api.size);
        for (k = 1u; k < 400u && !whole; k++) {
            for (style = 0u; style < 3u; style++) {
                bool done;
                int which;

                memcpy(flash.bytes, image, flash.api.size);
                flash_model_power_on(&flash);
                memset(&pa, 0, sizeof(pa));
                memset(&pb, 0, sizeof(pb));
                if (urdos_store_mount(&store, &flash.api, map, LOGICAL) != URDOS_STORE_OK ||
                    urdos_platform_mount(&live, below(), unit, &m) != URDOS_PLATFORM_OK) {
                    CHECK(false);
                    return;
                }
                flash.cut_at = flash.ops + k;
                flash.style = styles[style];
                done = urdos_tx_begin(&live.tx) && steps[step]() && urdos_tx_commit(&live.tx);
                whole = done && !flash.dead;
                flash_model_power_on(&flash);
                memset(&pa, 0, sizeof(pa));
                memset(&pb, 0, sizeof(pb));
                if (urdos_store_mount(&store, &flash.api, map, LOGICAL) != URDOS_STORE_OK ||
                    urdos_platform_mount(&live, below(), unit, &m) != URDOS_PLATFORM_OK) {
                    CHECK(false);
                    printf("  platform, %s store, %s: after a cut at operation %lu (style %u) nothing mounts\n", by_page ? "page" : "sector",
                           names[step], k, style);
                    return;
                }
                which = after_which(step, free_before);
                if (which < 0 || (done && which != 1)) {
                    CHECK(false);
                    printf("  platform, %s store, %s: after a cut at operation %lu (style %u) neither the platform before nor the one after\n",
                           by_page ? "page" : "sector", names[step], k, style);
                    return;
                }
                before += (which == 0) ? 1u : 0u;
                after += (which == 1) ? 1u : 0u;
                CHECK(!flash.violation);
            }
        }
        CHECK(whole && before > 0u && after > 0u);
        printf("platform, %s store: %s in one transaction, the power cut at each of %lu flash operations in 3 styles: %u times the platform "
               "before, %u times the one after\n", by_page ? "page" : "sector", names[step], k - 1u, before, after);
    }
}

/* ---- step 4c: room by promise ---- */

#define BIG 64u
static const urdos_platform_shape ROOMY = { ROOM, FIRST, 16u, 4u, 3u, 12u };
/* 35 nodes, the MF and every item (30: 25, the four
 * UI_* items and KEY_DEK_POLICY) with room to spare. */
/* 35 to 40 for CI_INFO, ECASD_KEYS and ECASD_STAGE (36 items and the MF). */
/* 40 to 44 for the IPAe's three items (IPAE_SETTINGS, IPAE_SETTINGS_INITIAL, IPAE_MCC), 39 items and the MF. */
static const urdos_platform_shape ITEMS_SHAPE = { ROOM, FIRST, 44u, 4u, 3u, 12u };
/* More first units than the platform's content reaches: a give-back down to the content's end would take theirs. */
static const urdos_platform_shape ROOMY_FIRST = { ROOM, 7u, 16u, 4u, 3u, 12u };
static urdos_profile rp[3];
static uint16_t rt[3][BIG];
static urdos_fs rf[3];

/* A profile made in a slot, opened, with an empty file system and its MF, inside the transaction that is open. */
static bool r_fresh(unsigned k, uint16_t room, bool bound)
{
    if (urdos_platform_profile_create(&live, (uint16_t)k, room) != URDOS_PLATFORM_OK ||
        urdos_platform_profile_open(&live, (uint16_t)k, &rp[k], rt[k], BIG) != URDOS_PLATFORM_OK ||
        urdos_fs_format(&rf[k], &rp[k].slice.storage, 64u, 2u, 1u) != URDOS_FS_OK ||
        make(&rf[k], URDOS_FILE_MF, 0x3F00u, URDOS_NODE_NONE, 0u) == URDOS_NODE_NONE) {
        return false;
    }
    if (bound) {
        urdos_platform_profile_bind(&rp[k], &rf[k]);
    }
    return true;
}

static bool r_again(unsigned k, bool bound)
{
    if (urdos_platform_profile_open(&live, (uint16_t)k, &rp[k], rt[k], BIG) != URDOS_PLATFORM_OK ||
        urdos_fs_mount(&rf[k], &rp[k].slice.storage) != URDOS_FS_OK) {
        return false;
    }
    if (bound) {
        urdos_platform_profile_bind(&rp[k], &rf[k]);
    }
    return true;
}

static bool r_put(urdos_fs *fs, uint16_t fid, uint32_t size)
{
    return make(fs, URDOS_FILE_EF_TRANSPARENT, fid, urdos_fs_mf(fs), size) != URDOS_NODE_NONE;
}

static bool r_fill(urdos_fs *fs, uint16_t fid, uint8_t value, uint32_t size)
{
    urdos_node file = urdos_fs_child(fs, urdos_fs_mf(fs), fid);
    uint8_t bytes[200];
    uint32_t at;

    memset(bytes, value, sizeof(bytes));
    for (at = 0u; file != URDOS_NODE_NONE && at < size; at += sizeof(bytes)) {
        if (!urdos_fs_write(fs, file, at, bytes, (size - at < sizeof(bytes)) ? size - at : sizeof(bytes))) {
            return false;
        }
    }
    return file != URDOS_NODE_NONE;
}

static bool r_has(const urdos_fs *fs, uint16_t fid, uint8_t value, uint32_t size)
{
    urdos_node file = urdos_fs_child(fs, urdos_fs_mf(fs), fid);
    uint8_t got[200];
    uint32_t at;
    uint32_t i;

    for (at = 0u; file != URDOS_NODE_NONE && at < size; at += sizeof(got)) {
        uint32_t n = (size - at < sizeof(got)) ? size - at : (uint32_t)sizeof(got);

        if (!urdos_fs_read(fs, file, at, got, n)) {
            return false;
        }
        for (i = 0u; i < n; i++) {
            if (got[i] != value) {
                return false;
            }
        }
    }
    return file != URDOS_NODE_NONE;
}

static bool roomy_as(bool by_page, const urdos_platform_shape *shape)
{
    urdos_platform_memory m = memory_of(live_table, live_bits);

    memset(rp, 0, sizeof(rp));
    return new_store(by_page) && urdos_platform_format(&live, below(), unit, shape, &m) == URDOS_PLATFORM_OK;
}

static bool roomy(bool by_page)
{
    return roomy_as(by_page, &ROOMY);
}

/* What a body of `octets` is counted as (urdos/platform.h): written here a second time, on purpose. */
static uint32_t counted_as(bool profile, uint32_t octets)
{
    uint32_t content = (octets + unit - 1u) / unit + 1u;
    uint32_t entries = profile ? ((content + 4u) * 2u + unit - 1u) / unit + 1u : 0u;

    return content + 4u + entries;
}

/* Files of the sizes given are let in until one is refused; every one let in is then written through. */
static unsigned let_in(unsigned k, uint16_t first_fid, const uint32_t *sizes, unsigned most)
{
    unsigned n = 0u;
    unsigned i;
    bool refused = false;

    while (!refused && n < most) {
        CHECK(urdos_tx_begin(&live.tx));
        refused = !r_put(&rf[k], (uint16_t)(first_fid + n), sizes[n]);
        /* A refusal is an answer, not a failure: its transaction is kept, and nothing of the file is there. */
        CHECK(urdos_tx_commit(&live.tx));
        n += refused ? 0u : 1u;
    }
    CHECK(refused);
    if (!refused) {
        /* A count that never says no: what follows would only say it sixty times more. */
        return 0u;
    }
    CHECK(urdos_fs_child(&rf[k], urdos_fs_mf(&rf[k]), (uint16_t)(first_fid + n)) == URDOS_NODE_NONE);
    for (i = 0u; i < n; i++) {
        CHECK(urdos_tx_begin(&live.tx));
        CHECK(r_fill(&rf[k], (uint16_t)(first_fid + i), (uint8_t)(0x10u + i), sizes[i]));
        CHECK(urdos_tx_commit(&live.tx));
    }
    for (i = 0u; i < n; i++) {
        CHECK(r_has(&rf[k], (uint16_t)(first_fid + i), (uint8_t)(0x10u + i), sizes[i]));
    }
    return n;
}

static void test_room(bool by_page)
{
    static uint32_t sizes[60];
    unsigned n;
    unsigned i;
    unsigned seed;
    unsigned most = 0u;
    unsigned least = 1000u;
    uint16_t before;

    /* What the count lets in fits, whole: files of 500 octets until it says no, then every one written through. */
    CHECK(roomy(by_page));
    CHECK(urdos_tx_begin(&live.tx) && r_fresh(0u, BIG, false) && urdos_tx_commit(&live.tx));
    for (i = 0u; i < 60u; i++) {
        sizes[i] = 500u;
    }
    n = let_in(0u, 0x6A00u, sizes, 60u);
    CHECK(n >= 8u);
    /* The reserve was never a profile's: it is free still, and the platform's own file is promised out of it and written. */
    CHECK(urdos_platform_free_pages(&live) >= ROOMY.reserve && pages_sound(&live) && twin_is_live());
    CHECK(!urdos_platform_fits(&live, &rp[0].slice, 500u));
    CHECK(urdos_platform_fits(&live, &live.slice, 500u));
    CHECK(urdos_tx_begin(&live.tx) && r_put(&live.fs, 0x2F10u, 2000u) && r_fill(&live.fs, 0x2F10u, 0x99u, 2000u) && urdos_tx_commit(&live.tx));
    CHECK(r_has(&live.fs, 0x2F10u, 0x99u, 2000u) && r_has(&rf[0], 0x6A00u, 0x10u, 500u) && twin_is_live());
    /* The platform is counted too: more than there is is refused to it, also after an abort has made it read everything again. */
    /* (5000 octets are room the platform's region has: it is the pages that are not there.) */
    CHECK(urdos_fs_room(&live.fs) > 6000u);
    CHECK(urdos_tx_begin(&live.tx) && !r_put(&live.fs, 0x2F11u, 5000u));
    urdos_tx_abort(&live.tx);
    CHECK(live.mounted && urdos_tx_begin(&live.tx) && !r_put(&live.fs, 0x2F11u, 5000u) && urdos_tx_commit(&live.tx));
    printf("room, %s store: %u files of 500 octets let in and written through, %u of %u pages free after them (reserve %u)\n",
           by_page ? "page" : "sector", n, urdos_platform_free_pages(&live), live.pages, ROOMY.reserve);
    /* Outside a transaction the count answers and changes nothing, the next transaction included; a platform not mounted fits nothing. */
    before = urdos_platform_free_pages(&live);
    CHECK(!urdos_platform_fits(&live, &rp[0].slice, 100000u) && urdos_platform_free_pages(&live) == before);
    CHECK(urdos_tx_begin(&live.tx) && r_fill(&live.fs, 0x2F10u, 0x98u, 200u) && urdos_tx_commit(&live.tx) && r_has(&live.fs, 0x2F10u, 0x98u, 200u));
    CHECK(!urdos_platform_fits(&twin, &twin.slice, 1u) || twin.mounted);

    /*
     * The count itself, at every size from nothing to more than the store: a body fits exactly when what it is counted
     * as is there, for a profile less the reserve.
     */
    CHECK(roomy(by_page));
    CHECK(urdos_tx_begin(&live.tx) && r_fresh(0u, BIG, false) && urdos_tx_commit(&live.tx));
    {
        uint32_t room = urdos_platform_room_pages(&live);
        uint32_t octets;
        unsigned yes = 0u;
        unsigned no = 0u;

        CHECK(room > ROOMY.reserve + 20u);
        for (octets = 1u; octets < 70u * unit; octets += 97u) {
            bool profile_fits = urdos_platform_fits(&live, &rp[0].slice, octets);
            bool platform_fits = urdos_platform_fits(&live, &live.slice, octets);

            CHECK(profile_fits == (room - ROOMY.reserve >= counted_as(true, octets)));
            CHECK(platform_fits == (room >= counted_as(false, octets)));
            yes += profile_fits ? 1u : 0u;
            no += platform_fits ? 0u : 1u;
        }
        CHECK(yes > 10u && no > 10u);
    }

    /* Files of any size from 1 to 900 octets, 60 runs: what is let in is written through, on every run. */
    for (seed = 1u; seed <= 60u; seed++) {
        uint32_t rng = seed * 2654435761u + 12345u;

        if (!roomy(by_page) || !urdos_tx_begin(&live.tx) || !r_fresh(0u, BIG, false) || !urdos_tx_commit(&live.tx)) {
            CHECK(false);
            return;
        }
        for (i = 0u; i < 60u; i++) {
            rng = rng * 1664525u + 1013904223u;
            sizes[i] = 1u + (rng >> 8) % 900u;
        }
        n = let_in(0u, 0x6A00u, sizes, 60u);
        most = (n > most) ? n : most;
        least = (n < least) ? n : least;
        CHECK(pages_sound(&live));
        if (n == 0u) {
            break;
        }
    }
    CHECK(least >= 5u && twin_is_live());
    printf("room, %s store: 60 runs of files of 1 to 900 octets, %u to %u let in a run, every one written through\n",
           by_page ? "page" : "sector", least, most);

    /*
     * A profile that is not open keeps what it was promised: one has a body of 2000 octets given and not written and
     * is closed; another fills the store; the first is opened again and written through.
     */
    CHECK(roomy(by_page));
    CHECK(urdos_tx_begin(&live.tx) && r_fresh(1u, 30u, false) && r_put(&rf[1], 0x6B00u, 2000u) && urdos_tx_commit(&live.tx));
    before = urdos_platform_room_pages(&live);
    CHECK(before + 7u <= urdos_platform_free_pages(&live));
    urdos_platform_profile_close(&rp[1]);
    CHECK_EQ_U(urdos_platform_room_pages(&live), before);
    CHECK(r_again(1u, false));
    CHECK_EQ_U(urdos_platform_room_pages(&live), before);
    urdos_platform_profile_close(&rp[1]);
    /* A profile that goes takes its promise with it: dropped by its slot, the count has its 2000 octets again; and it is made again. */
    /* (Counted once more with the profile closed, so that the count after the drop is one that had to be made again.) */
    CHECK_EQ_U(urdos_platform_room_pages(&live), before);
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_profile_drop(&live, 1u) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    CHECK(urdos_platform_room_pages(&live) >= before + 7u && pages_sound(&live) && twin_is_live());
    CHECK(urdos_tx_begin(&live.tx) && r_fresh(1u, 30u, false) && r_put(&rf[1], 0x6B00u, 2000u) && urdos_tx_commit(&live.tx));
    urdos_platform_profile_close(&rp[1]);
    CHECK(urdos_platform_room_pages(&live) + 2u >= before && urdos_platform_room_pages(&live) <= before);
    before = urdos_platform_room_pages(&live);
    /* The platform's own promise is one too: a body of its own given and not written, kept through the filling of the store. */
    CHECK(urdos_tx_begin(&live.tx) && r_put(&live.fs, 0x2F12u, 1500u) && urdos_tx_commit(&live.tx));
    CHECK(urdos_platform_room_pages(&live) + 5u <= before);
    CHECK(urdos_tx_begin(&live.tx) && r_fresh(2u, BIG, false) && urdos_tx_commit(&live.tx));
    for (i = 0u; i < 60u; i++) {
        sizes[i] = 700u;
    }
    n = let_in(2u, 0x6C00u, sizes, 60u);
    CHECK(n >= 3u);
    CHECK(r_again(1u, false));
    CHECK(urdos_tx_begin(&live.tx) && r_fill(&rf[1], 0x6B00u, 0xB2u, 2000u) && urdos_tx_commit(&live.tx));
    CHECK(r_has(&rf[1], 0x6B00u, 0xB2u, 2000u) && r_has(&rf[2], 0x6C00u, 0x10u, 700u) && pages_sound(&live) && twin_is_live());
    CHECK(urdos_tx_begin(&live.tx) && r_fill(&live.fs, 0x2F12u, 0x12u, 1500u) && urdos_tx_commit(&live.tx));
    CHECK(r_has(&live.fs, 0x2F12u, 0x12u, 1500u) && r_has(&rf[1], 0x6B00u, 0xB2u, 2000u) && pages_sound(&live) && twin_is_live());

    /*
     * Room that is a gap: profile 0 has a written body of 3000 octets below a small one; the body is deleted, which
     * leaves its pages with the profile. Profile 2 fills the store. Then:
     * - profile 2 is refused more while nobody can close profile 0's gap (its file system is not known to the platform);
     * - once it is, the same request is let in: profile 0 is compacted, its pages come back, in the asking transaction,
     *   and the small file is whole;
     * - a file system's own gap is found by itself: profile 2 deletes a file and is promised one of the same size.
     */
    CHECK(roomy(by_page));
    CHECK(urdos_tx_begin(&live.tx) && r_fresh(0u, BIG, false) && r_put(&rf[0], 0x6D00u, 3000u) && r_fill(&rf[0], 0x6D00u, 0xD0u, 3000u) &&
          r_put(&rf[0], 0x6D01u, 300u) && r_fill(&rf[0], 0x6D01u, 0xD1u, 300u) && r_fresh(2u, BIG, false) && urdos_tx_commit(&live.tx));
    for (i = 0u; i < 60u; i++) {
        sizes[i] = 600u;
    }
    n = let_in(2u, 0x6C00u, sizes, 60u);
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_fs_delete(&rf[0], urdos_fs_child(&rf[0], urdos_fs_mf(&rf[0]), 0x6D00u)), URDOS_FS_OK);
    CHECK(urdos_tx_commit(&live.tx));
    before = urdos_platform_free_pages(&live);
    CHECK(urdos_tx_begin(&live.tx) && !r_put(&rf[2], 0x6CF0u, 1500u) && urdos_tx_commit(&live.tx));
    CHECK_EQ_U(urdos_platform_free_pages(&live), before);
    urdos_platform_profile_bind(&rp[0], &rf[0]);
    CHECK(urdos_tx_begin(&live.tx) && r_put(&rf[2], 0x6CF0u, 1500u) && r_fill(&rf[2], 0x6CF0u, 0xCFu, 1500u) && urdos_tx_commit(&live.tx));
    CHECK(r_has(&rf[2], 0x6CF0u, 0xCFu, 1500u) && r_has(&rf[0], 0x6D01u, 0xD1u, 300u) && r_has(&rf[2], 0x6C00u, 0x10u, 600u));
    CHECK(pages_sound(&live) && twin_is_live());
    /* Its own gap is no more than it is: 600 octets go, 4000 are asked for and refused, compaction or not. */
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_fs_delete(&rf[2], urdos_fs_child(&rf[2], urdos_fs_mf(&rf[2]), 0x6C02u)), URDOS_FS_OK);
    CHECK(urdos_fs_room(&rf[2]) > 4000u && !r_put(&rf[2], 0x6CF4u, 4000u) && urdos_tx_commit(&live.tx));
    CHECK(urdos_fs_child(&rf[2], urdos_fs_mf(&rf[2]), 0x6CF4u) == URDOS_NODE_NONE && r_has(&rf[2], 0x6C01u, 0x11u, 600u) && pages_sound(&live) &&
          twin_is_live());
    /* Its own gap: 1500 octets go, 1500 are asked for, with the store as full as it was. */
    CHECK(urdos_tx_begin(&live.tx));
    while (r_put(&rf[2], 0x6CF1u, 200u)) {
        CHECK_EQ_U(urdos_fs_delete(&rf[2], urdos_fs_child(&rf[2], urdos_fs_mf(&rf[2]), 0x6CF1u)), URDOS_FS_OK);
        CHECK(r_put(&rf[2], 0x6CF2u, 200u) && r_fill(&rf[2], 0x6CF2u, 0x77u, 200u));
        CHECK_EQ_U(urdos_fs_delete(&rf[2], urdos_fs_child(&rf[2], urdos_fs_mf(&rf[2]), 0x6CF2u)), URDOS_FS_OK);
        break;
    }
    CHECK(urdos_tx_commit(&live.tx));
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_fs_delete(&rf[2], urdos_fs_child(&rf[2], urdos_fs_mf(&rf[2]), 0x6CF0u)), URDOS_FS_OK);
    CHECK(r_put(&rf[2], 0x6CF3u, 1500u) && r_fill(&rf[2], 0x6CF3u, 0xC3u, 1500u) && urdos_tx_commit(&live.tx));
    CHECK(r_has(&rf[2], 0x6CF3u, 0xC3u, 1500u) && r_has(&rf[2], 0x6C00u, 0x10u, 600u) && r_has(&rf[0], 0x6D01u, 0xD1u, 300u));
    CHECK(pages_sound(&live) && twin_is_live());
    /*
     * A body that grows is asked for as a new one is. With the store full and a gap of its own below it, the growth
     * comes out of the gap: the file system is compacted for the answer, the body has moved, and it grows where it is now.
     */
    {
        urdos_node grown;

        CHECK(urdos_tx_begin(&live.tx));
        CHECK_EQ_U(urdos_fs_delete(&rf[2], urdos_fs_child(&rf[2], urdos_fs_mf(&rf[2]), 0x6C00u)), URDOS_FS_OK);
        grown = urdos_fs_child(&rf[2], urdos_fs_mf(&rf[2]), 0x6CF3u);
        CHECK_EQ_U(urdos_fs_resize(&rf[2], grown, 2000u), URDOS_FS_OK);
        CHECK(r_has(&rf[2], 0x6CF3u, 0xC3u, 1500u) && r_has(&rf[2], 0x6C01u, 0x11u, 600u));
        CHECK(urdos_tx_commit(&live.tx));
        CHECK(r_has(&rf[2], 0x6CF3u, 0xC3u, 1500u) && r_has(&rf[2], 0x6C01u, 0x11u, 600u) && r_has(&rf[0], 0x6D01u, 0xD1u, 300u));
        CHECK(pages_sound(&live) && twin_is_live());
    }
    /* With nothing to give anywhere, the growth is refused and the body is what it was. */
    {
        urdos_node small = urdos_fs_child(&rf[0], urdos_fs_mf(&rf[0]), 0x6D01u);

        CHECK(urdos_tx_begin(&live.tx));
        CHECK_EQ_U(urdos_fs_resize(&rf[0], small, 9000u), URDOS_FS_ERR_FULL);
        CHECK(urdos_tx_commit(&live.tx));
        CHECK(r_has(&rf[0], 0x6D01u, 0xD1u, 300u) && pages_sound(&live) && twin_is_live());
    }
    /*
     * The platform's own gap: its file goes, a profile asks, the platform's pages above its content come back, and its
     * first units keep theirs although the content ends below them.
     */
    CHECK(roomy_as(by_page, &ROOMY_FIRST));
    CHECK(live.fs.data_start + live.fs.data_used + 400u < 7u * unit);
    CHECK(urdos_tx_begin(&live.tx) && r_put(&live.fs, 0x2F20u, 2500u) && r_fill(&live.fs, 0x2F20u, 0x20u, 2500u) && r_fresh(2u, BIG, false) &&
          urdos_tx_commit(&live.tx));
    for (i = 0u; i < 60u; i++) {
        sizes[i] = 600u;
    }
    n = let_in(2u, 0x6C00u, sizes, 60u);
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_fs_delete(&live.fs, urdos_fs_child(&live.fs, urdos_fs_mf(&live.fs), 0x2F20u)), URDOS_FS_OK);
    CHECK(r_put(&rf[2], 0x6CF0u, 1200u) && r_fill(&rf[2], 0x6CF0u, 0xCFu, 1200u) && urdos_tx_commit(&live.tx));
    CHECK(r_has(&rf[2], 0x6CF0u, 0xCFu, 1200u) && r_has(&rf[2], 0x6C00u, 0x10u, 600u) && pages_sound(&live) && twin_is_live());
    (void)n;
}

/*
 * The give-back with the power cut at every flash operation: one profile's gap is compacted and its pages go to a body
 * of another, in one transaction. Afterwards the body is there whole or not at all, and the first profile's file is
 * whole either way.
 */
static void test_room_and_power(bool by_page)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    static uint32_t sizes[60];
    urdos_platform_memory m = memory_of(live_table, live_bits);
    uint16_t free_before;
    unsigned long k;
    unsigned before = 0u;
    unsigned after = 0u;
    unsigned style;
    unsigned i;
    bool whole = false;

    CHECK(roomy(by_page));
    CHECK(urdos_tx_begin(&live.tx) && r_fresh(0u, BIG, false) && r_put(&rf[0], 0x6D00u, 3000u) && r_fill(&rf[0], 0x6D00u, 0xD0u, 3000u) &&
          r_put(&rf[0], 0x6D01u, 300u) && r_fill(&rf[0], 0x6D01u, 0xD1u, 300u) && r_fresh(2u, BIG, false) && urdos_tx_commit(&live.tx));
    for (i = 0u; i < 60u; i++) {
        sizes[i] = 600u;
    }
    (void)let_in(2u, 0x6C00u, sizes, 60u);
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_fs_delete(&rf[0], urdos_fs_child(&rf[0], urdos_fs_mf(&rf[0]), 0x6D00u)), URDOS_FS_OK);
    CHECK(urdos_tx_commit(&live.tx));
    free_before = urdos_platform_free_pages(&live);
    memcpy(image, flash.bytes, flash.api.size);
    for (k = 1u; k < 600u && !whole; k++) {
        for (style = 0u; style < 3u; style++) {
            bool done;
            bool there;

            memcpy(flash.bytes, image, flash.api.size);
            flash_model_power_on(&flash);
            memset(rp, 0, sizeof(rp));
            if (urdos_store_mount(&store, &flash.api, map, LOGICAL) != URDOS_STORE_OK ||
                urdos_platform_mount(&live, below(), unit, &m) != URDOS_PLATFORM_OK || !r_again(0u, true) || !r_again(2u, false)) {
                CHECK(false);
                return;
            }
            flash.cut_at = flash.ops + k;
            flash.style = styles[style];
            done = urdos_tx_begin(&live.tx) && r_put(&rf[2], 0x6CF0u, 1500u) && r_fill(&rf[2], 0x6CF0u, 0xCFu, 1500u) && urdos_tx_commit(&live.tx);
            whole = done && !flash.dead;
            if (!done && !flash.dead) {
                /* Nothing cut it: the give-back itself is wrong, and no number of cuts will say more. */
                CHECK(false);
                printf("  room, %s store: a body that no cut reached was not promised (operation %lu)\n", by_page ? "page" : "sector", k);
                return;
            }
            flash_model_power_on(&flash);
            memset(rp, 0, sizeof(rp));
            if (urdos_store_mount(&store, &flash.api, map, LOGICAL) != URDOS_STORE_OK ||
                urdos_platform_mount(&live, below(), unit, &m) != URDOS_PLATFORM_OK || !r_again(0u, true) || !r_again(2u, false)) {
                CHECK(false);
                printf("  room, %s store: after a cut at operation %lu (style %u) nothing mounts\n", by_page ? "page" : "sector", k, style);
                return;
            }
            there = urdos_fs_child(&rf[2], urdos_fs_mf(&rf[2]), 0x6CF0u) != URDOS_NODE_NONE;
            if (!r_has(&rf[0], 0x6D01u, 0xD1u, 300u) || !r_has(&rf[2], 0x6C00u, 0x10u, 600u) || !pages_sound(&live) || (done && !there) ||
                (there && !r_has(&rf[2], 0x6CF0u, 0xCFu, 1500u)) || (!there && urdos_platform_free_pages(&live) != free_before)) {
                CHECK(false);
                printf("  room, %s store: after a cut at operation %lu (style %u) neither the store before nor the one after\n",
                       by_page ? "page" : "sector", k, style);
                return;
            }
            before += there ? 0u : 1u;
            after += there ? 1u : 0u;
            CHECK(!flash.violation);
        }
    }
    CHECK(whole && before > 0u && after > 0u);
    printf("room, %s store: a body promised out of another profile's gap, the power cut at each of %lu flash operations in 3 styles: %u times "
           "the store before, %u times the one after\n", by_page ? "page" : "sector", k - 1u, before, after);
}

/* ---- what the eUICC holds of itself: the items and the keys ---- */

static void test_items(bool by_page)
{
    static const struct {
        urdos_platform_item item;
        uint16_t fid;
        uint16_t most;
    } rows[] = { { URDOS_PLATFORM_EID, 0x7001u, 16u },             { URDOS_PLATFORM_CERT_EUICC_NIST, 0x7002u, 1024u },
                 { URDOS_PLATFORM_CERT_EUICC_BRP, 0x7003u, 1024u }, { URDOS_PLATFORM_CERT_EUM_NIST, 0x7004u, 1024u },
                 { URDOS_PLATFORM_CERT_EUM_BRP, 0x7005u, 1024u },   { URDOS_PLATFORM_CI_KEYS, 0x7006u, 348u },
                 { URDOS_PLATFORM_DEFAULT_DP_ADDRESS, 0x7007u, 255u }, { URDOS_PLATFORM_MEMORY_RESET_INTENT, 0x7008u, 5u },
                 { URDOS_PLATFORM_DEFAULT_DP_ADDRESS_INITIAL, 0x7009u, 255u }, { URDOS_PLATFORM_ROOT_DS_ADDRESS, 0x700Au, 255u },
                 { URDOS_PLATFORM_RAT, 0x700Bu, 512u },
                 /* The eIM configuration's directory and the association token counter (core/src/eim_config.h). */
                 { URDOS_PLATFORM_EIM_CONFIG, 0x700Cu, 37u }, { URDOS_PLATFORM_EIM_TOKEN, 0x700Du, 4u },
                 /* core/src/psmo.c's state (core/src/psmo.h, URDOS_PSMO_STATE_OCTETS) */
                 { URDOS_PLATFORM_DEVICE_STATE, 0x700Eu, 146u },
                 /* The EUM's SAS accreditation number (SGP.22 v2.7 clause 5.7.8) */
                 { URDOS_PLATFORM_SAS_NUMBER, 0x700Fu, 64u },
                 /* The fault count (core/src/fault_count.c) */
                 { URDOS_PLATFORM_FAULTS, 0x7010u, 4u },
                 /* The fault count at which the card terminates (urdos/lifecycle.h) */
                 { URDOS_PLATFORM_FAULT_LIMIT, 0x7011u, 2u },
                 /* uicc.access's FileView objects (the runtime's) */
                 { URDOS_PLATFORM_JC_VIEWS, 0x7012u, 689u },
                 /* The IPAe's state changes owed and the device last seen (urdos/ipae.h) */
                 { URDOS_PLATFORM_IPAE_STATE, 0x7014u, 14u },
                 /* A107: the CRLs of the eIM's TLS CA (urdos/tls_policy.h) */
                 { URDOS_PLATFORM_EIM_TLS_CRL, 0x7015u, 1024u },
                 /* The IPAe's listening port (core/src/ipae.c) */
                 { URDOS_PLATFORM_EIM_INJECT_PORT, 0x7019u, 2u },
                 /* The USAT Interpreter's store (core/src/usat_store.c) */
                 { URDOS_PLATFORM_UI_CONFIGS, 0x7034u, 1185u },
                 { URDOS_PLATFORM_UI_KEYS, 0x7035u, 625u },
                 { URDOS_PLATFORM_UI_DATA, 0x7036u, 1024u },
                 { URDOS_PLATFORM_UI_PAGES, 0x7037u, 2048u },
                 /* The status SUSPEND UICC stored (core/src/cmd_suspend.c) */
                 { URDOS_PLATFORM_SUSPENDED, 0x7020u, 1024u },
                 /* The kept one-time key and the lower time reference */
                 { URDOS_PLATFORM_RSP_OT_KEY, 0x7016u, 131u }, { URDOS_PLATFORM_RSP_LTR, 0x7017u, 8u },
                 /* What LoadCRL leaves (urdos/crl.h) */
                 { URDOS_PLATFORM_CRL_KEPT, 0x7040u, 772u },
                 /* Amendment D v1.1.2 clause 6.1's policy. */
                 { URDOS_PLATFORM_KEY_DEK_POLICY, 0x7050u, 1u },

                 /* The ISD-A as the factory made it (urdos/osupdate.h URDOS_OSU_ISDA_MAX). */
                 { URDOS_PLATFORM_FACTORY_ISDA, 0x7054u, 787u },
                 /* The ISD-R's key sets as the factory gave them (URDOS_OSU_ISDR_MAX). */
                 { URDOS_PLATFORM_FACTORY_ISDR, 0x7055u, 236u },
                 /* The ELF Upgrade Session (urdos/elf_upgrade.h URDOS_ELF_RECORD_OCTETS). */
                 { URDOS_PLATFORM_ELF_UPGRADE, 0x705Cu, 3522u },
                 /* What is kept of each CI key (urdos/ci_info.h), the ECASD's EUM key set and its stage (urdos/ecasd.h). */
                 { URDOS_PLATFORM_CI_INFO, 0x7018u, 345u },
                 { URDOS_PLATFORM_ECASD_KEYS, 0x7060u, 99u },
                 { URDOS_PLATFORM_ECASD_STAGE, 0x7061u, 1600u },
                 /* The IPAe's settings as set, as made, and the last country (urdos/ipae_settings.h). */
                 { URDOS_PLATFORM_IPAE_SETTINGS, 0x7068u, 19u }, { URDOS_PLATFORM_IPAE_SETTINGS_INITIAL, 0x7069u, 19u },
                 { URDOS_PLATFORM_IPAE_MCC, 0x706Au, 4u },
                 /* The HPSIM's poll interval, seconds in four octets (core/src/hpsim.c). */
                 { URDOS_PLATFORM_HPSIM_POLL_INTERVAL, 0x706Cu, 4u } };
    static uint8_t value[1100];
    static uint8_t got[1100];
    urdos_platform_memory m = memory_of(live_table, live_bits);
    uint8_t key[URDOS_PLATFORM_KEY_LEN];
    uint8_t back[URDOS_PLATFORM_KEY_LEN];
    size_t len = 99u;
    unsigned i;

    CHECK_EQ_U(sizeof(rows) / sizeof(rows[0]), URDOS_PLATFORM_ITEM_COUNT);
    CHECK(new_store(by_page));
    CHECK_EQ_U(urdos_platform_format(&live, below(), unit, &ITEMS_SHAPE, &m), URDOS_PLATFORM_OK);
    /* Nothing is there at first, and nothing is written outside the transaction. */
    for (i = 0u; i < URDOS_PLATFORM_ITEM_COUNT; i++) {
        CHECK(!urdos_platform_get(&live, rows[i].item, got, sizeof(got), &len) && len == 0u);
    }
    memset(value, 0xE1, sizeof(value));
    CHECK_EQ_U(urdos_platform_put(&live, URDOS_PLATFORM_EID, value, 16u), URDOS_PLATFORM_ERR_STATE);
    CHECK(!urdos_platform_get(&live, URDOS_PLATFORM_EID, got, sizeof(got), &len));

    /* Each item at its file, as long as its content and no longer than its most. */
    CHECK(urdos_tx_begin(&live.tx));
    for (i = 0u; i < URDOS_PLATFORM_ITEM_COUNT; i++) {
        uint16_t most = rows[i].most;
        urdos_file_info info;
        urdos_node file;

        if (most > 300u) {
            most = 300u; /* the test's store is small; the most itself is asked below for one */
        }
        if (rows[i].fid >= 0x7034u && rows[i].fid <= 0x7037u) {
            most = 64u; /* The interpreter's four items take no more of the small store than this */
        }
        memset(value, (int)(0xA0u + i), sizeof(value));
        CHECK_EQ_U(urdos_platform_put(&live, rows[i].item, value, (size_t)rows[i].most + 1u), URDOS_PLATFORM_ERR_PARAMETER);
        CHECK_EQ_U(urdos_platform_put(&live, rows[i].item, value, most), URDOS_PLATFORM_OK);
        file = urdos_fs_child(&live.fs, urdos_fs_mf(&live.fs), rows[i].fid);
        CHECK(file != URDOS_NODE_NONE && urdos_fs_info(&live.fs, file, &info) && info.size == most);
        CHECK(urdos_platform_get(&live, rows[i].item, got, sizeof(got), &len) && len == most && memcmp(got, value, most) == 0);
        CHECK(!urdos_platform_get(&live, rows[i].item, got, (size_t)most - 1u, &len) && len == 0u);
    }
    CHECK_EQ_U(urdos_platform_put(&live, URDOS_PLATFORM_ITEM_COUNT, value, 1u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_put(&live, URDOS_PLATFORM_EID, NULL, 1u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK(!urdos_platform_get(&live, URDOS_PLATFORM_ITEM_COUNT, got, sizeof(got), &len));
    CHECK(urdos_tx_commit(&live.tx) && pages_sound(&live) && twin_is_live());
    for (i = 0u; i < URDOS_PLATFORM_ITEM_COUNT; i++) {
        memset(value, (int)(0xA0u + i), sizeof(value));
        CHECK(urdos_platform_get(&twin, rows[i].item, got, sizeof(got), &len) && len > 0u && memcmp(got, value, len) == 0);
    }

    /* Replaced by a shorter and by a longer one: the item is the new content whole, and nothing of the old is on the storage. */
    CHECK(runs_of(0xA1u) > 0u);
    memset(value, 0x5C, sizeof(value));
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_put(&live, URDOS_PLATFORM_CERT_EUICC_NIST, value, 40u), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_commit(&live.tx));
    CHECK(urdos_platform_get(&live, URDOS_PLATFORM_CERT_EUICC_NIST, got, sizeof(got), &len) && len == 40u && memcmp(got, value, 40u) == 0);
    CHECK_EQ_U(runs_of(0xA1u), 0u);
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_put(&live, URDOS_PLATFORM_CERT_EUICC_NIST, value, 1024u), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_commit(&live.tx));
    CHECK(urdos_platform_get(&live, URDOS_PLATFORM_CERT_EUICC_NIST, got, sizeof(got), &len) && len == 1024u && memcmp(got, value, 1024u) == 0);
    /* The others are what they were. */
    memset(value, 0xA0, sizeof(value));
    CHECK(urdos_platform_get(&live, URDOS_PLATFORM_EID, got, sizeof(got), &len) && len == 16u && memcmp(got, value, 16u) == 0);
    /* An aborted change is no change. */
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_put(&live, URDOS_PLATFORM_EID, &value[100], 16u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_put(&live, URDOS_PLATFORM_CI_KEYS, NULL, 0u), URDOS_PLATFORM_OK);
    urdos_tx_abort(&live.tx);
    CHECK(urdos_platform_get(&live, URDOS_PLATFORM_EID, got, sizeof(got), &len) && len == 16u && got[0] == 0xA0u);
    CHECK(urdos_platform_get(&live, URDOS_PLATFORM_CI_KEYS, got, sizeof(got), &len) && len == 300u);
    /* A length of nothing removes it, and what is not there is removed without complaint. */
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_put(&live, URDOS_PLATFORM_CI_KEYS, NULL, 0u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_put(&live, URDOS_PLATFORM_CI_KEYS, NULL, 0u), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_commit(&live.tx));
    CHECK(!urdos_platform_get(&live, URDOS_PLATFORM_CI_KEYS, got, sizeof(got), &len) && twin_is_live());
    CHECK(!urdos_platform_get(&twin, URDOS_PLATFORM_CI_KEYS, got, sizeof(got), &len));

    /* The keys: one a curve, written once, read back, no file of the file system, and there for a second platform. */
    memset(key, 0x3D, sizeof(key));
    CHECK(!urdos_platform_key_get(&live, 1u, back));
    CHECK_EQ_U(urdos_platform_key_put(&live, 1u, key), URDOS_PLATFORM_ERR_STATE);
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_key_put(&live, 0u, key), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_key_put(&live, 1u, NULL), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_key_put(&live, 1u, key), URDOS_PLATFORM_OK);
    key[0] = 0x3E;
    CHECK_EQ_U(urdos_platform_key_put(&live, 2u, key), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_key_put(&live, 1u, key), URDOS_PLATFORM_ERR_STATE);
    CHECK(urdos_tx_commit(&live.tx));
    CHECK(urdos_platform_key_get(&live, 1u, back) && back[0] == 0x3Du && back[31] == 0x3Du);
    CHECK(urdos_platform_key_get(&live, 2u, back) && back[0] == 0x3Eu && back[31] == 0x3Du);
    CHECK(!urdos_platform_key_get(&live, 3u, back));
    CHECK(twin_is_live() && urdos_platform_key_get(&twin, 2u, back) && back[0] == 0x3Eu);
    CHECK(pages_sound(&live));
    /* The profiles beside all of it: a profile is made, filled and dropped, and the items and keys are what they were. */
    CHECK(urdos_tx_begin(&live.tx) && r_fresh(0u, BIG, false) && r_put(&rf[0], 0x6D00u, 900u) && r_fill(&rf[0], 0x6D00u, 0xD0u, 900u) &&
          urdos_tx_commit(&live.tx));
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_profile_delete(&rp[0]) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    CHECK(urdos_platform_get(&live, URDOS_PLATFORM_CERT_EUICC_NIST, got, sizeof(got), &len) && len == 1024u && got[1023] == 0x5Cu);
    CHECK(urdos_platform_key_get(&live, 1u, back) && back[0] == 0x3Du && twin_is_live());
}

/* ---- the default file system (SGP.22 v2.7 clause 3.4.3) ---- */

static void test_default(bool by_page)
{
    static const uint8_t seed[URDOS_RANDOM_SEED_LEN] = { 0x11, 0x22, 0x33 };
    static const uint8_t other_seed[URDOS_RANDOM_SEED_LEN] = { 0x44, 0x55, 0x66, 0x77 };
    static urdos_profile d;
    static uint16_t dt[8];
    static urdos_fs dfs;
    static urdos_profile again;
    static uint16_t at[8];
    static urdos_fs afs;
    uint8_t got[URDOS_RANDOM_SEED_LEN];
    uint16_t slot = 99u;
    uint16_t dropped = 9u;
    uint8_t state = 0u;
    uint16_t room = 0u;
    bool enabled = true;

    CHECK(roomy(by_page));
    /* A platform with neither has no current slot. */
    CHECK(!urdos_platform_current(&live, &slot, &enabled) && !enabled);
    CHECK_EQ_U(urdos_platform_default_create(&live, 2u, &d, dt, 8u, &dfs), URDOS_PLATFORM_ERR_STORAGE); /* outside a transaction */
    CHECK(live.mounted && !urdos_platform_current(&live, &slot, &enabled));
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_default_create(&live, 2u, &d, dt, 8u, NULL), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_default_create(&live, 2u, &d, dt, 8u, &dfs), URDOS_PLATFORM_OK);
    /* It is opened, mounted and bound: its MF is there, and nothing else: the card's seed is the platform's. */
    CHECK(d.open && d.fs == &dfs && dfs.mounted && urdos_fs_mf(&dfs) != URDOS_NODE_NONE);
    CHECK(urdos_fs_object_find(&dfs, URDOS_OBJECT_SEED, urdos_fs_mf(&dfs)) == URDOS_OBJECT_NONE);
    /* The seed: none until one is put, put inside a transaction, replaced by the next, the same after a commit and a mount. */
    CHECK(!urdos_platform_seed_get(&live, got));
    CHECK_EQ_U(urdos_platform_seed_put(&live, NULL), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_seed_put(&live, seed), URDOS_PLATFORM_OK);
    CHECK(urdos_platform_seed_get(&live, got) && memcmp(got, seed, sizeof(seed)) == 0);
    CHECK_EQ_U(urdos_platform_seed_put(&live, other_seed), URDOS_PLATFORM_OK);
    CHECK(urdos_platform_seed_get(&live, got) && memcmp(got, other_seed, sizeof(other_seed)) == 0);
    CHECK(urdos_platform_profile_info(&live, 2u, &state, &room) && state == URDOS_PROFILE_DEFAULT);
    /* One a platform. */
    CHECK_EQ_U(urdos_platform_default_create(&live, 1u, &again, at, 8u, &afs), URDOS_PLATFORM_ERR_STATE);
    CHECK(urdos_tx_commit(&live.tx) && pages_sound(&live) && twin_is_live());
    CHECK(urdos_platform_seed_get(&twin, got) && memcmp(got, other_seed, sizeof(other_seed)) == 0);
    CHECK_EQ_U(urdos_platform_seed_put(&live, seed), URDOS_PLATFORM_ERR_STATE); /* outside a transaction */
    CHECK(urdos_platform_seed_get(&live, got) && memcmp(got, other_seed, sizeof(other_seed)) == 0);
    /* With no profile enabled it is the card's. */
    CHECK(urdos_platform_current(&live, &slot, &enabled) && slot == 2u && !enabled);
    CHECK(urdos_platform_current(&twin, &slot, &enabled) && slot == 2u && !enabled);
    urdos_platform_profile_close(&d);
    /* It is no profile: its state is not changed, it is not dropped, and the recovery leaves it. */
    CHECK(urdos_tx_begin(&live.tx));
    CHECK_EQ_U(urdos_platform_profile_set_state(&live, 2u, URDOS_PROFILE_ENABLED), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_platform_profile_set_state(&live, 2u, URDOS_PROFILE_DISABLED), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_platform_profile_set_state(&live, 2u, URDOS_PROFILE_INSTALLING), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_platform_profile_set_state(&live, 2u, URDOS_PROFILE_DEFAULT), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_profile_drop(&live, 2u), URDOS_PLATFORM_ERR_STATE);
    CHECK(urdos_platform_recover(&live, &dropped) == URDOS_PLATFORM_OK && dropped == 0u);
    CHECK(urdos_tx_commit(&live.tx));
    CHECK(urdos_platform_profile_info(&live, 2u, &state, &room) && state == URDOS_PROFILE_DEFAULT && twin_is_live());
    /* A profile enabled is the card's, in whichever slot it is; disabled again, the default file system is. */
    CHECK(urdos_tx_begin(&live.tx) && r_fresh(1u, 30u, false) &&
          urdos_platform_profile_set_state(&live, 1u, URDOS_PROFILE_ENABLED) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    CHECK(urdos_platform_current(&live, &slot, &enabled) && slot == 1u && enabled);
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_profile_set_state(&live, 1u, URDOS_PROFILE_DISABLED) == URDOS_PLATFORM_OK &&
          urdos_tx_commit(&live.tx));
    CHECK(urdos_platform_current(&live, &slot, &enabled) && slot == 2u && !enabled);
    urdos_platform_profile_close(&rp[1]);
    /*
     * What the registry keeps of a profile for ES10: nothing but its state and its slot's ISD-P AID until it is
     * described; then its ICCID, class and rules; never anything of the default file system or of an empty slot.
     */
    {
        static const uint8_t iccid[URDOS_PROFILE_ICCID_LEN] = { 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0xF3 };
        static const uint8_t aid1[URDOS_PROFILE_AID_LEN] = { 0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x11, 0x00 };
        urdos_profile_about about;

        CHECK(urdos_platform_profile_about(&live, 1u, &about) && about.state == URDOS_PROFILE_DISABLED && !about.described);
        CHECK(memcmp(about.aid, aid1, sizeof(aid1)) == 0 && about.iccid[0] == 0u && about.profile_class == 0u);
        CHECK(!urdos_platform_profile_about(&live, 2u, &about) && !urdos_platform_profile_about(&live, 0u, &about));
        CHECK(!urdos_platform_profile_about(&live, 3u, &about));
        CHECK_EQ_U(urdos_platform_profile_describe(&live, 1u, iccid, 2u, 0x04u), URDOS_PLATFORM_ERR_STORAGE); /* outside a transaction */
        CHECK(live.mounted && urdos_platform_profile_about(&live, 1u, &about) && !about.described);
        CHECK(urdos_tx_begin(&live.tx));
        CHECK_EQ_U(urdos_platform_profile_describe(&live, 1u, iccid, 3u, 0u), URDOS_PLATFORM_ERR_PARAMETER);
        CHECK_EQ_U(urdos_platform_profile_describe(&live, 1u, NULL, 2u, 0u), URDOS_PLATFORM_ERR_PARAMETER);
        CHECK_EQ_U(urdos_platform_profile_describe(&live, 3u, iccid, 2u, 0u), URDOS_PLATFORM_ERR_PARAMETER);
        CHECK_EQ_U(urdos_platform_profile_describe(&live, 0u, iccid, 2u, 0u), URDOS_PLATFORM_ERR_STATE);
        CHECK_EQ_U(urdos_platform_profile_describe(&live, 2u, iccid, 2u, 0u), URDOS_PLATFORM_ERR_STATE);
        CHECK_EQ_U(urdos_platform_profile_describe(&live, 1u, iccid, 2u, 0x04u), URDOS_PLATFORM_OK);
        CHECK(urdos_tx_commit(&live.tx));
        CHECK(urdos_platform_profile_about(&live, 1u, &about) && about.described && about.profile_class == 2u && about.ppr == 0x04u &&
              memcmp(about.iccid, iccid, sizeof(iccid)) == 0 && about.state == URDOS_PROFILE_DISABLED && memcmp(about.aid, aid1, sizeof(aid1)) == 0);
        CHECK(twin_is_live() && urdos_platform_profile_about(&twin, 1u, &about) && about.described && about.iccid[9] == 0xF3u);
        /* A state change leaves it; a profile of another class keeps its own. */
        CHECK(urdos_tx_begin(&live.tx) && urdos_platform_profile_set_state(&live, 1u, URDOS_PROFILE_ENABLED) == URDOS_PLATFORM_OK &&
              urdos_platform_profile_describe(&live, 1u, iccid, 0u, 0u) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
        CHECK(urdos_platform_profile_about(&live, 1u, &about) && about.state == URDOS_PROFILE_ENABLED && about.profile_class == 0u && about.ppr == 0u);
        CHECK(urdos_tx_begin(&live.tx) && urdos_platform_profile_set_state(&live, 1u, URDOS_PROFILE_DISABLED) == URDOS_PLATFORM_OK &&
              urdos_tx_commit(&live.tx));
    }
    /* Opened again, it is what it was. */
    CHECK_EQ_U(urdos_platform_profile_open(&live, 2u, &d, dt, 8u), URDOS_PLATFORM_OK);
    CHECK(urdos_fs_mount(&dfs, &d.slice.storage) == URDOS_FS_OK && urdos_fs_mf(&dfs) != URDOS_NODE_NONE);
    urdos_platform_profile_close(&d);
}

/* ---- the change of the enabled profile (SGP.22 v2.7 clause 5.7.16: "in an atomic way") ---- */

static bool state_is(uint16_t slot, urdos_profile_state want)
{
    uint8_t state = 0u;
    uint16_t room = 0u;

    return urdos_platform_profile_info(&live, slot, &state, &room) && state == (uint8_t)want;
}

#if URDOS_MEP_ENABLED_MAX > 1u
/* MEP1: the resume mark of a slot's record (urdos_platform_profile_resume_on). */
static bool resume_marked(uint16_t slot)
{
    urdos_profile_about about;

    return urdos_platform_profile_about(&live, slot, &about) && about.resume;
}
#endif

static void test_switch(bool by_page)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    static urdos_profile d;
    static uint16_t dt[8];
    static urdos_fs dfs;
    urdos_platform_memory m = memory_of(live_table, live_bits);
    uint16_t slot = 99u;
    bool enabled = false;
    unsigned long k;
    unsigned before = 0u;
    unsigned after = 0u;
    unsigned style;
    bool whole = false;

    CHECK(roomy(by_page));
    /* Slots 0 and 1 hold disabled profiles, slot 2 the default file system; the shape has no slot 3. */
    CHECK(urdos_tx_begin(&live.tx) && r_fresh(0u, 30u, false) &&
          urdos_platform_profile_set_state(&live, 0u, URDOS_PROFILE_DISABLED) == URDOS_PLATFORM_OK);
    /* The platform has two profiles open at most. */
    urdos_platform_profile_close(&rp[0]);
    CHECK(r_fresh(1u, 30u, false) && urdos_platform_profile_set_state(&live, 1u, URDOS_PROFILE_DISABLED) == URDOS_PLATFORM_OK);
    urdos_platform_profile_close(&rp[1]);
    CHECK(urdos_platform_default_create(&live, 2u, &d, dt, 8u, &dfs) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    urdos_platform_profile_close(&d);
    /* Outside a transaction nothing is written. */
    CHECK_EQ_U(urdos_platform_switch(&live, URDOS_SLOT_NONE, 0u), URDOS_PLATFORM_ERR_STORAGE);
    CHECK(live.mounted && state_is(0u, URDOS_PROFILE_DISABLED));
    CHECK(urdos_tx_begin(&live.tx));
    /* What is no switch. */
    CHECK_EQ_U(urdos_platform_switch(&live, URDOS_SLOT_NONE, URDOS_SLOT_NONE), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_switch(&live, 0u, 0u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_switch(&live, 3u, 0u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_switch(&live, URDOS_SLOT_NONE, 3u), URDOS_PLATFORM_ERR_PARAMETER);
    /* With none enabled: `off` names none, and `on` a disabled profile, never the default file system. */
    CHECK_EQ_U(urdos_platform_switch(&live, 1u, 0u), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_platform_switch(&live, 1u, URDOS_SLOT_NONE), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_platform_switch(&live, URDOS_SLOT_NONE, 2u), URDOS_PLATFORM_ERR_STATE);
    CHECK(state_is(0u, URDOS_PROFILE_DISABLED) && state_is(1u, URDOS_PROFILE_DISABLED) && state_is(2u, URDOS_PROFILE_DEFAULT));
    CHECK_EQ_U(urdos_platform_switch(&live, URDOS_SLOT_NONE, 0u), URDOS_PLATFORM_OK);
    CHECK(state_is(0u, URDOS_PROFILE_ENABLED) && state_is(1u, URDOS_PROFILE_DISABLED));
    /* With one enabled: `off` is that one and no other, `on` is not it; a second profile is never enabled beside it. */
    CHECK_EQ_U(urdos_platform_switch(&live, URDOS_SLOT_NONE, 1u), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_platform_switch(&live, 1u, URDOS_SLOT_NONE), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_platform_switch(&live, 0u, 2u), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_platform_profile_set_state(&live, 1u, URDOS_PROFILE_ENABLED), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_platform_profile_set_state(&live, 0u, URDOS_PROFILE_ENABLED), URDOS_PLATFORM_OK);
    CHECK(state_is(0u, URDOS_PROFILE_ENABLED) && state_is(1u, URDOS_PROFILE_DISABLED));
    CHECK_EQ_U(urdos_platform_switch(&live, 0u, 1u), URDOS_PLATFORM_OK);
    CHECK(state_is(0u, URDOS_PROFILE_DISABLED) && state_is(1u, URDOS_PROFILE_ENABLED));
    CHECK(urdos_platform_current(&live, &slot, &enabled) && slot == 1u && enabled);
    CHECK_EQ_U(urdos_platform_switch(&live, 1u, URDOS_SLOT_NONE), URDOS_PLATFORM_OK);
    CHECK(state_is(0u, URDOS_PROFILE_DISABLED) && state_is(1u, URDOS_PROFILE_DISABLED));
    CHECK(urdos_platform_current(&live, &slot, &enabled) && slot == 2u && !enabled);
    CHECK_EQ_U(urdos_platform_switch(&live, URDOS_SLOT_NONE, 1u), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_commit(&live.tx) && twin_is_live());
    CHECK(urdos_platform_current(&twin, &slot, &enabled) && slot == 1u && enabled);
    /* Marked, the same checks, and a second change is not marked over the first; unmarked, nothing changed. */
    CHECK(urdos_tx_begin(&live.tx));
    {
        uint16_t off = 0u;
        uint16_t on = 0u;

        CHECK_EQ_U(urdos_platform_mark_switch(&live, 0u, 1u, false), URDOS_PLATFORM_ERR_STATE);
        CHECK(!urdos_platform_marked_v3(&live));
        CHECK_EQ_U(urdos_platform_mark_switch(&live, 1u, 0u, true), URDOS_PLATFORM_OK);
        /* A338: the v3 peer's bit beside the marks, which read the same with it. */
        CHECK(urdos_platform_marked(&live, &off, &on) && off == 1u && on == 0u && urdos_platform_marked_v3(&live));
        CHECK_EQ_U(urdos_platform_mark_switch(&live, 1u, URDOS_SLOT_NONE, false), URDOS_PLATFORM_ERR_STATE);
        CHECK(urdos_platform_marked(&live, &off, &on) && off == 1u && on == 0u && urdos_platform_marked_v3(&live));
        CHECK(state_is(1u, URDOS_PROFILE_ENABLED) && state_is(0u, URDOS_PROFILE_DISABLED));
        CHECK_EQ_U(urdos_platform_unmark(&live), URDOS_PLATFORM_OK);
        CHECK(!urdos_platform_marked(&live, &off, &on) && off == URDOS_SLOT_NONE && on == URDOS_SLOT_NONE && !urdos_platform_marked_v3(&live));
        CHECK_EQ_U(urdos_platform_carry_out(&live), URDOS_PLATFORM_OK);
        CHECK(state_is(1u, URDOS_PROFILE_ENABLED));
        CHECK_EQ_U(urdos_platform_mark_switch(&live, 1u, URDOS_SLOT_NONE, true), URDOS_PLATFORM_OK);
        CHECK(urdos_platform_marked(&live, &off, &on) && off == 1u && on == URDOS_SLOT_NONE && urdos_platform_marked_v3(&live));
        CHECK_EQ_U(urdos_platform_carry_out(&live), URDOS_PLATFORM_OK);
        CHECK(state_is(1u, URDOS_PROFILE_DISABLED) && !urdos_platform_marked(&live, &off, &on) && !urdos_platform_marked_v3(&live));
        CHECK_EQ_U(urdos_platform_switch(&live, URDOS_SLOT_NONE, 1u), URDOS_PLATFORM_OK);
    }
    CHECK(urdos_tx_commit(&live.tx));
    /*
     * MEP1: a port the build does not have (urdos/mep.h URDOS_MEP_ENABLED_MAX and above) is refused by
     * every call that names it, with nothing written; the last port the build has takes a profile. Slot 1 is enabled on
     * port 0 here, slot 0 disabled.
     */
    CHECK(urdos_tx_begin(&live.tx));
    {
        uint8_t port = 0xEEu;

        CHECK_EQ_U(urdos_platform_profile_set_state_on(&live, (uint8_t)URDOS_MEP_ENABLED_MAX, 0u, URDOS_PROFILE_ENABLED), URDOS_PLATFORM_ERR_PARAMETER);
        CHECK_EQ_U(urdos_platform_profile_set_state_on(&live, (uint8_t)URDOS_MEP_ENABLED_MAX, 0u, URDOS_PROFILE_DISABLED), URDOS_PLATFORM_ERR_PARAMETER);
        CHECK_EQ_U(urdos_platform_switch_on(&live, (uint8_t)URDOS_MEP_ENABLED_MAX, URDOS_SLOT_NONE, 0u), URDOS_PLATFORM_ERR_PARAMETER);
        CHECK_EQ_U(urdos_platform_mark_switch_on(&live, (uint8_t)URDOS_MEP_ENABLED_MAX, URDOS_SLOT_NONE, 0u, true), URDOS_PLATFORM_ERR_PARAMETER);
        CHECK_EQ_U(urdos_platform_profile_resume_on(&live, (uint8_t)URDOS_MEP_ENABLED_MAX, 0u), URDOS_PLATFORM_ERR_PARAMETER);
        enabled = true;
        CHECK(!urdos_platform_current_on(&live, (uint8_t)URDOS_MEP_ENABLED_MAX, &slot, &enabled) && !enabled);
        CHECK(state_is(0u, URDOS_PROFILE_DISABLED) && state_is(1u, URDOS_PROFILE_ENABLED));
        CHECK(urdos_platform_profile_port(&live, 1u, &port) && port == 0u);
        /* A view (urdos_platform_default_view) is of the default file system alone, never of a profile. */
        {
            static urdos_profile v;
            static uint16_t vt[8];

            CHECK_EQ_U(urdos_platform_default_view(&live, 0u, &v, vt, 8u), URDOS_PLATFORM_ERR_STATE);
            CHECK(!v.open && !v.view);
            CHECK_EQ_U(urdos_platform_default_view(&live, 1u, &v, vt, 8u), URDOS_PLATFORM_ERR_STATE);
            CHECK(!v.open && !v.view);
            CHECK_EQ_U(urdos_platform_default_view(&live, 3u, &v, vt, 8u), URDOS_PLATFORM_ERR_PARAMETER);
            CHECK_EQ_U(urdos_platform_default_view(&live, 2u, &v, vt, 8u), URDOS_PLATFORM_OK);
            CHECK(v.open && v.view && v.slot == 2u);
            urdos_platform_profile_close(&v);
        }
#if URDOS_MEP_ENABLED_MAX > 1u
        /* A profile enabled on port 0 is not enabled on another port too (SGP.22 v3.1 clause 2.12). */
        CHECK_EQ_U(urdos_platform_profile_set_state_on(&live, (uint8_t)(URDOS_MEP_ENABLED_MAX - 1u), 1u, URDOS_PROFILE_ENABLED), URDOS_PLATFORM_ERR_STATE);
        CHECK(urdos_platform_profile_port(&live, 1u, &port) && port == 0u && state_is(1u, URDOS_PROFILE_ENABLED));
        CHECK(!urdos_platform_current_on(&live, (uint8_t)(URDOS_MEP_ENABLED_MAX - 1u), &slot, &enabled) || !enabled);
        CHECK_EQ_U(urdos_platform_profile_set_state_on(&live, (uint8_t)(URDOS_MEP_ENABLED_MAX - 1u), 0u, URDOS_PROFILE_ENABLED), URDOS_PLATFORM_OK);
        CHECK(urdos_platform_profile_port(&live, 0u, &port) && port == (uint8_t)(URDOS_MEP_ENABLED_MAX - 1u));
        CHECK(urdos_platform_current_on(&live, (uint8_t)(URDOS_MEP_ENABLED_MAX - 1u), &slot, &enabled) && slot == 0u && enabled);
        CHECK(urdos_platform_current(&live, &slot, &enabled) && slot == 1u && enabled);
        /* A port's resume mark (SGP.22 v3.1 clause 5.7.16, "on the Target Port") is set and cleared on its own records. */
        CHECK(!resume_marked(0u) && !resume_marked(1u));
        CHECK_EQ_U(urdos_platform_profile_resume_on(&live, 0u, 1u), URDOS_PLATFORM_OK);
        CHECK(!resume_marked(0u) && resume_marked(1u));
        CHECK_EQ_U(urdos_platform_profile_resume_on(&live, (uint8_t)(URDOS_MEP_ENABLED_MAX - 1u), 0u), URDOS_PLATFORM_OK);
        CHECK(resume_marked(0u) && resume_marked(1u));
        CHECK_EQ_U(urdos_platform_profile_resume_on(&live, (uint8_t)(URDOS_MEP_ENABLED_MAX - 1u), URDOS_SLOT_NONE), URDOS_PLATFORM_OK);
        CHECK(!resume_marked(0u) && resume_marked(1u));
        CHECK_EQ_U(urdos_platform_profile_resume_on(&live, (uint8_t)(URDOS_MEP_ENABLED_MAX - 1u), 0u), URDOS_PLATFORM_OK);
        CHECK_EQ_U(urdos_platform_profile_resume_on(&live, 0u, URDOS_SLOT_NONE), URDOS_PLATFORM_OK);
        CHECK(resume_marked(0u) && !resume_marked(1u));
        CHECK_EQ_U(urdos_platform_profile_resume(&live, URDOS_SLOT_NONE), URDOS_PLATFORM_OK);
        CHECK(!resume_marked(0u) && !resume_marked(1u));
        CHECK_EQ_U(urdos_platform_profile_set_state_on(&live, (uint8_t)(URDOS_MEP_ENABLED_MAX - 1u), 0u, URDOS_PROFILE_DISABLED), URDOS_PLATFORM_OK);
#endif
        CHECK(state_is(0u, URDOS_PROFILE_DISABLED) && state_is(1u, URDOS_PROFILE_ENABLED));
    }
    CHECK(urdos_tx_commit(&live.tx) && twin_is_live());
    /* A profile that is being installed is not enabled by the switch. */
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_profile_set_state(&live, 0u, URDOS_PROFILE_INSTALLING) == URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_switch(&live, 1u, 0u), URDOS_PLATFORM_ERR_STATE);
    CHECK(state_is(1u, URDOS_PROFILE_ENABLED));
    urdos_tx_abort(&live.tx);
    CHECK(state_is(0u, URDOS_PROFILE_DISABLED) && state_is(1u, URDOS_PROFILE_ENABLED));

    /* The power cut at every flash operation of a switch from slot 1 to slot 0: one of the two is enabled, never both, never neither. */
    memcpy(image, flash.bytes, flash.api.size);
    for (k = 1u; k < 200u && !whole; k++) {
        for (style = 0u; style < 3u; style++) {
            bool done;
            bool zero;
            bool one;

            memcpy(flash.bytes, image, flash.api.size);
            flash_model_power_on(&flash);
            if (urdos_store_mount(&store, &flash.api, map, LOGICAL) != URDOS_STORE_OK || urdos_platform_mount(&live, below(), unit, &m) != URDOS_PLATFORM_OK) {
                CHECK(false);
                return;
            }
            flash.cut_at = flash.ops + k;
            flash.style = styles[style];
            done = urdos_tx_begin(&live.tx) && urdos_platform_switch(&live, 1u, 0u) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx);
            whole = done && !flash.dead;
            flash_model_power_on(&flash);
            if (urdos_store_mount(&store, &flash.api, map, LOGICAL) != URDOS_STORE_OK || urdos_platform_mount(&live, below(), unit, &m) != URDOS_PLATFORM_OK) {
                CHECK(false);
                printf("  switch, %s store: after a cut at operation %lu (style %u) nothing mounts\n", by_page ? "page" : "sector", k, style);
                return;
            }
            zero = state_is(0u, URDOS_PROFILE_ENABLED) && state_is(1u, URDOS_PROFILE_DISABLED);
            one = state_is(1u, URDOS_PROFILE_ENABLED) && state_is(0u, URDOS_PROFILE_DISABLED);
            if (zero == one || (done && !zero) || !pages_sound(&live) || !state_is(2u, URDOS_PROFILE_DEFAULT) ||
                !urdos_platform_current(&live, &slot, &enabled) || !enabled || slot != (zero ? 0u : 1u)) {
                CHECK(false);
                printf("  switch, %s store: after a cut at operation %lu (style %u) neither the one profile nor the other is the enabled one\n",
                       by_page ? "page" : "sector", k, style);
                return;
            }
            before += one ? 1u : 0u;
            after += zero ? 1u : 0u;
            CHECK(!flash.violation);
        }
    }
    CHECK(whole && before > 0u && after > 0u);
    printf("switch, %s store: the enabled profile changed, the power cut at each of %lu flash operations in 3 styles: %u times the one before, "
           "%u times the other\n", by_page ? "page" : "sector", k - 1u, before, after);
}

/* ---- the card's start on a platform (urdos_card_set_platform) ---- */

static void test_card_start(bool by_page)
{
    static urdos_profile cp;
    static uint16_t ct[BIG];
    static urdos_fs cfs;
    static urdos_profile d;
    static uint16_t dt[8];
    static urdos_fs dfs;
    uint8_t state = 0u;
    uint16_t room = 0u;
    uint16_t free_before;

    CHECK(roomy(by_page));
    urdos_card_power_off(&card);
    memset(&cp, 0, sizeof(cp));
    /* A platform with neither a profile nor a default file system: a card without files. */
    urdos_card_init(&card, &urdos_build_features, &cfs);
    CHECK(!urdos_card_set_platform(&card, &live, &cp, ct, BIG));
    CHECK(urdos_fs_mf(&cfs) == URDOS_NODE_NONE && !cp.open && card.platform == &live && card.sel.df == URDOS_NODE_NONE);
    /* With the default file system alone, that is the card's. */
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_default_create(&live, 2u, &d, dt, 8u, &dfs) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    urdos_platform_profile_close(&d);
    urdos_card_init(&card, &urdos_build_features, &cfs);
    CHECK(urdos_card_set_platform(&card, &live, &cp, ct, BIG));
    CHECK(cp.open && cp.slot == 2u && cp.fs == &cfs && urdos_fs_mf(&cfs) != URDOS_NODE_NONE && card.sel.df == urdos_fs_mf(&cfs));
    /* A disabled profile changes nothing; the enabled one is the card's. */
    urdos_platform_profile_close(&cp);
    CHECK(urdos_tx_begin(&live.tx) && r_fresh(0u, 30u, false) && urdos_platform_profile_set_state(&live, 0u, URDOS_PROFILE_DISABLED) == URDOS_PLATFORM_OK &&
          urdos_tx_commit(&live.tx));
    urdos_platform_profile_close(&rp[0]);
    urdos_card_init(&card, &urdos_build_features, &cfs);
    CHECK(urdos_card_set_platform(&card, &live, &cp, ct, BIG) && cp.slot == 2u);
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_switch(&live, URDOS_SLOT_NONE, 0u) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    urdos_card_init(&card, &urdos_build_features, &cfs);
    CHECK(urdos_card_set_platform(&card, &live, &cp, ct, BIG) && cp.slot == 0u && cp.open && cp.fs == &cfs);
    /* The same call again, with the profile it opened still open: mounted again, not refused. */
    CHECK(urdos_card_set_platform(&card, &live, &cp, ct, BIG) && cp.slot == 0u && cp.open);
    /* An installation that did not end is dropped before the card's first command: its pages are free again. */
    urdos_platform_profile_close(&cp);
    free_before = urdos_platform_free_pages(&live);
    CHECK(urdos_tx_begin(&live.tx) && r_fresh(1u, 30u, false) && r_put(&rf[1], 0x6F01u, 900u) && r_fill(&rf[1], 0x6F01u, 0x91u, 900u) &&
          urdos_tx_commit(&live.tx));
    urdos_platform_profile_close(&rp[1]);
    CHECK(urdos_platform_profile_info(&live, 1u, &state, &room) && state == URDOS_PROFILE_INSTALLING && urdos_platform_free_pages(&live) < free_before);
    urdos_card_init(&card, &urdos_build_features, &cfs);
    CHECK(urdos_card_set_platform(&card, &live, &cp, ct, BIG) && cp.slot == 0u);
    CHECK(!urdos_platform_profile_info(&live, 1u, &state, &room) && urdos_platform_free_pages(&live) == free_before && pages_sound(&live));
    CHECK(twin_is_live() && !urdos_platform_profile_info(&twin, 1u, &state, &room));
    /*
     * With no table for the card's profile the slot does not open: a card without files, its file system mounted on
     * nothing (not left on the slot it had before), and the platform is still the card's.
     */
    urdos_card_init(&card, &urdos_build_features, &cfs);
    CHECK(cfs.mounted);
    CHECK(!urdos_card_set_platform(&card, &live, &cp, ct, 1u) && !cfs.mounted && urdos_fs_mf(&cfs) == URDOS_NODE_NONE && !cp.open &&
          card.platform == &live);
    /* A slot that opens and holds no file system: the same, and the slot is closed again. */
    CHECK(urdos_tx_begin(&live.tx) && urdos_platform_profile_create(&live, 1u, 20u) == URDOS_PLATFORM_OK &&
          urdos_platform_profile_set_state(&live, 1u, URDOS_PROFILE_DISABLED) == URDOS_PLATFORM_OK &&
          urdos_platform_switch(&live, 0u, 1u) == URDOS_PLATFORM_OK && urdos_tx_commit(&live.tx));
    urdos_card_init(&card, &urdos_build_features, &cfs);
    CHECK(!urdos_card_set_platform(&card, &live, &cp, ct, BIG) && !cfs.mounted && !cp.open && live.opened[0] != &cp && live.opened[1] != &cp);
    urdos_card_power_off(&card);
    urdos_platform_profile_close(&cp);
}

void test_platform(void)
{
    test_refusals();
    test_format_and_work(true);
    test_format_and_work(false);
    test_full(true);
    test_full(false);
    test_power(true);
    test_power(false);
    test_profiles(true);
    test_profiles(false);
    test_profiles_and_power(true);
    test_profiles_and_power(false);
    test_room(true);
    test_room(false);
    test_room_and_power(true);
    test_room_and_power(false);
    test_items(true);
    test_items(false);
    test_default(true);
    test_default(false);
    test_switch(true);
    test_switch(false);
    test_card_start(true);
    test_card_start(false);
}
