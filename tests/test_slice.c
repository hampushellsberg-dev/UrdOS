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
 * UrdOS tests: a slice of a storage (urdos/slice.h), by itself and under a file system.
 * The storage below is the plain test buffer, which starts as 'A5' throughout: what a page's last owner left.
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/slice.h"
#include "urdos/tx.h"

#define UNIT 60u
#define UNITS 16u
/* The storage below: 40 pages of a unit. */
#define BELOW_PAGES 40u

static test_storage below;
static urdos_tx tx;
static urdos_slice slice;
static uint16_t pages[UNITS];

/* The owner: which pages are out, what it was told to keep, and what it refuses. */
static bool page_out[BELOW_PAGES];
static uint16_t kept[UNITS];
static unsigned allocs;
static unsigned keeps;
static bool alloc_refuses;
static bool keep_refuses;
/* The pages the owner still gives before it refuses; UNITS and more: no limit. */
static unsigned alloc_left;
static unsigned reloads;

static bool give_page(void *owner, uint16_t *page)
{
    uint16_t p;

    (void)owner;
    allocs++;
    if (alloc_refuses || alloc_left == 0u) {
        return false;
    }
    alloc_left--;
    for (p = 0u; p < BELOW_PAGES; p++) {
        if (!page_out[p]) {
            page_out[p] = true;
            *page = p;
            return true;
        }
    }
    return false;
}

static bool keep_entry(void *owner, uint16_t unit, uint16_t page)
{
    (void)owner;
    keeps++;
    if (keep_refuses) {
        return false;
    }
    if (page == URDOS_SLICE_HOLE && kept[unit] != URDOS_SLICE_HOLE) {
        page_out[kept[unit]] = false;
    }
    kept[unit] = page;
    return true;
}

static unsigned begins, commits, aborts;

static bool counted_begin(void *ctx)
{
    (void)ctx;
    begins++;
    return true;
}

static bool counted_commit(void *ctx)
{
    (void)ctx;
    commits++;
    return true;
}

static void counted_abort(void *ctx)
{
    (void)ctx;
    aborts++;
}

static bool read_again(void *owner)
{
    (void)owner;
    reloads++;
    return true;
}

static void start(void)
{
    test_storage_reset(&below, BELOW_PAGES * UNIT);
    memset(page_out, 0, sizeof(page_out));
    memset(pages, 0xFF, sizeof(pages));
    memset(kept, 0xFF, sizeof(kept));
    allocs = 0u;
    keeps = 0u;
    alloc_refuses = false;
    keep_refuses = false;
    alloc_left = 1000u;
    reloads = 0u;
    urdos_tx_init(&tx, &below.api, read_again, NULL);
    CHECK(urdos_slice_init(&slice, &tx, UNIT, pages, UNITS, give_page, keep_entry, NULL));
}

static bool reads_as(uint32_t at, uint8_t value, size_t len)
{
    uint8_t got[4u * UNIT];
    size_t i;

    if (len > sizeof(got) || !slice.storage.read(slice.storage.ctx, at, got, len)) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        if (got[i] != value) {
            return false;
        }
    }
    return true;
}

static void test_init(void)
{
    uint16_t table[4] = { URDOS_SLICE_HOLE, URDOS_SLICE_HOLE, URDOS_SLICE_HOLE, URDOS_SLICE_HOLE };
    urdos_tx none;
    urdos_slice s;

    test_storage_reset(&below, BELOW_PAGES * UNIT);
    urdos_tx_init(&tx, &below.api, NULL, NULL);
    urdos_tx_init(&none, NULL, NULL, NULL);
    /* A unit the slice does not take; no transaction, or one without a storage. */
    CHECK(!urdos_slice_init(&s, &tx, 0u, table, 4u, give_page, keep_entry, NULL));
    CHECK(!urdos_slice_init(&s, &tx, URDOS_SLICE_UNIT_MAX + 1u, table, 4u, give_page, keep_entry, NULL));
    CHECK(urdos_slice_init(&s, &tx, URDOS_SLICE_UNIT_MAX, table, 4u, give_page, keep_entry, NULL));
    CHECK(!urdos_slice_init(&s, NULL, UNIT, table, 4u, give_page, keep_entry, NULL));
    CHECK(!urdos_slice_init(&s, &none, UNIT, table, 4u, give_page, keep_entry, NULL));
    /* The last page of the storage is one, the one after it is not. */
    table[1] = (uint16_t)(BELOW_PAGES - 1u);
    CHECK(urdos_slice_init(&s, &tx, UNIT, table, 4u, give_page, keep_entry, NULL));
    CHECK_EQ_U(s.storage.size, 4u * UNIT);
    CHECK_EQ_U(urdos_slice_taken(&s), 1u);
    table[1] = (uint16_t)BELOW_PAGES;
    CHECK(!urdos_slice_init(&s, &tx, UNIT, table, 4u, give_page, keep_entry, NULL));
    /* A page named twice would be two units of one. */
    table[1] = 7u;
    table[3] = 7u;
    CHECK(!urdos_slice_init(&s, &tx, UNIT, table, 4u, give_page, keep_entry, NULL));
    table[3] = 8u;
    CHECK(urdos_slice_init(&s, &tx, UNIT, table, 4u, give_page, keep_entry, NULL));
    /* No unit at all: a storage of nothing, which reads and writes nothing. */
    CHECK(urdos_slice_init(&s, &tx, UNIT, table, 0u, give_page, keep_entry, NULL));
    CHECK_EQ_U(s.storage.size, 0u);
    CHECK(!s.storage.read(s.storage.ctx, 0u, (uint8_t *)table, 1u) && s.storage.read(s.storage.ctx, 0u, (uint8_t *)table, 0u));
    /* Over a storage that cannot be written the slice cannot be either. */
    below.api.write = NULL;
    CHECK(urdos_slice_init(&s, &tx, UNIT, table, 4u, give_page, keep_entry, NULL) && s.storage.write == NULL);
}

static void test_holes_and_first_writes(void)
{
    static const uint8_t ff[2u * UNIT] = { 0 };
    uint8_t all_ff[2u * UNIT];
    uint8_t data[3u * UNIT];
    uint8_t got[UNIT];
    uint16_t page;

    memset(all_ff, 0xFF, sizeof(all_ff));
    (void)ff;
    start();
    /* Nothing taken: every unit reads 'FF', whatever the storage below holds. */
    CHECK_EQ_U(urdos_slice_taken(&slice), 0u);
    CHECK(reads_as(0u, 0xFFu, 4u * UNIT) && reads_as(UNITS * UNIT - 1u, 0xFFu, 1u));
    /* Outside the slice: refused, also when only the length runs over. */
    CHECK(!slice.storage.read(slice.storage.ctx, UNITS * UNIT, got, 1u));
    CHECK(!slice.storage.read(slice.storage.ctx, UNITS * UNIT - 1u, got, 2u));
    CHECK(!slice.storage.read(slice.storage.ctx, UNITS * UNIT + 1u, got, 0u));
    CHECK(slice.storage.read(slice.storage.ctx, UNITS * UNIT, got, 0u));

    /* A write outside the owner's transaction is refused and takes nothing. */
    memset(data, 0x11, sizeof(data));
    CHECK(!slice.storage.write(slice.storage.ctx, 0u, data, 4u));
    CHECK_EQ_U(allocs, 0u);
    CHECK(urdos_tx_begin(&tx));
    /* Outside the slice: refused. */
    CHECK(!slice.storage.write(slice.storage.ctx, UNITS * UNIT - 1u, data, 2u));
    CHECK(!slice.storage.write(slice.storage.ctx, UNITS * UNIT, data, 1u));
    CHECK(slice.storage.write(slice.storage.ctx, UNITS * UNIT, data, 0u));
    CHECK_EQ_U(allocs, 0u);

    /* 'FF' over holes is what they read as already: no page. */
    CHECK(slice.storage.write(slice.storage.ctx, 10u, all_ff, sizeof(all_ff)));
    CHECK_EQ_U(allocs, 0u);
    CHECK_EQ_U(urdos_slice_taken(&slice), 0u);

    /* The first write that is not 'FF' takes a page, and the unit is written whole: nothing of 'A5' shows. */
    CHECK(slice.storage.write(slice.storage.ctx, 2u * UNIT + 5u, data, 4u));
    CHECK_EQ_U(allocs, 1u);
    CHECK_EQ_U(keeps, 1u);
    CHECK_EQ_U(urdos_slice_taken(&slice), 1u);
    page = pages[2];
    CHECK(page != URDOS_SLICE_HOLE && kept[2] == page);
    CHECK(reads_as(2u * UNIT, 0xFFu, 5u) && reads_as(2u * UNIT + 5u, 0x11u, 4u) && reads_as(2u * UNIT + 9u, 0xFFu, UNIT - 9u));
    CHECK(memcmp(&below.bytes[(uint32_t)page * UNIT + 5u], data, 4u) == 0);
    CHECK_EQ_U(below.bytes[(uint32_t)page * UNIT], 0xFFu);
    CHECK_EQ_U(below.bytes[(uint32_t)page * UNIT + UNIT - 1u], 0xFFu);
    /* The page after it on the storage below is nobody's and was not touched. */
    CHECK_EQ_U(below.bytes[((uint32_t)page + 1u) * UNIT], 0xA5u);

    /* A second write to the unit goes where it is: no page, the rest kept. */
    memset(data, 0x22, sizeof(data));
    CHECK(slice.storage.write(slice.storage.ctx, 2u * UNIT, data, 2u));
    CHECK_EQ_U(allocs, 1u);
    CHECK(reads_as(2u * UNIT, 0x22u, 2u) && reads_as(2u * UNIT + 2u, 0xFFu, 3u) && reads_as(2u * UNIT + 5u, 0x11u, 4u));

    /* Over three units, the middle one all 'FF': the first and the last take a page, the middle one none. */
    memset(data, 0x33, sizeof(data));
    memset(&data[10], 0xFF, UNIT);
    CHECK(slice.storage.write(slice.storage.ctx, 5u * UNIT - 10u, data, UNIT + 20u));
    CHECK_EQ_U(allocs, 3u);
    CHECK(pages[4] != URDOS_SLICE_HOLE && pages[5] == URDOS_SLICE_HOLE && pages[6] != URDOS_SLICE_HOLE);
    CHECK(reads_as(5u * UNIT - 10u, 0x33u, 10u) && reads_as(5u * UNIT, 0xFFu, UNIT) && reads_as(6u * UNIT, 0x33u, 10u));
    CHECK_EQ_U(urdos_slice_holes(&slice, 4u * UNIT, 7u * UNIT), 1u);
    CHECK_EQ_U(urdos_slice_holes(&slice, 0u, UNITS * UNIT), UNITS - 3u);
    CHECK_EQ_U(urdos_slice_holes(&slice, 2u * UNIT + 1u, 2u * UNIT + 2u), 0u);
    CHECK_EQ_U(urdos_slice_holes(&slice, 0u, 0u), 0u);
    CHECK_EQ_U(urdos_slice_holes(&slice, UNITS * UNIT, UNITS * UNIT + 5u * UNIT), 0u);
    CHECK(urdos_tx_commit(&tx));
    /* After the commit the transaction is over: refused again. */
    CHECK(!slice.storage.write(slice.storage.ctx, 0u, data, 4u));
}

static void test_refusals_of_the_owner(void)
{
    uint8_t data[8];

    memset(data, 0x44, sizeof(data));
    start();
    CHECK(urdos_tx_begin(&tx));
    /* No page to give: the write fails and the unit stays a hole. */
    alloc_refuses = true;
    CHECK(!slice.storage.write(slice.storage.ctx, UNIT, data, sizeof(data)));
    CHECK(pages[1] == URDOS_SLICE_HOLE && urdos_slice_taken(&slice) == 0u);
    alloc_refuses = false;
    /* The entry cannot be kept: the unit stays a hole, and nothing of the data is on the page. */
    keep_refuses = true;
    CHECK(!slice.storage.write(slice.storage.ctx, UNIT, data, sizeof(data)));
    CHECK(pages[1] == URDOS_SLICE_HOLE && reads_as(UNIT, 0xFFu, UNIT));
    keep_refuses = false;
    /* The storage below refuses the write. */
    below.refuse_writes = true;
    CHECK(!slice.storage.write(slice.storage.ctx, UNIT, data, sizeof(data)));
    below.refuse_writes = false;
    CHECK(slice.storage.write(slice.storage.ctx, 3u * UNIT, data, sizeof(data)));
    below.refuse_writes = true;
    CHECK(!slice.storage.write(slice.storage.ctx, 3u * UNIT, data, sizeof(data)));
    below.refuse_writes = false;
    /* No owner to ask: a hole cannot be written, a taken unit can. */
    slice.alloc = NULL;
    CHECK(!slice.storage.write(slice.storage.ctx, 9u * UNIT, data, sizeof(data)));
    CHECK(slice.storage.write(slice.storage.ctx, 3u * UNIT + 8u, data, sizeof(data)));
    /* A slice begins and commits nothing, so a caller of the old interface is refused. */
    CHECK(!slice.storage.begin(slice.storage.ctx));
    CHECK(!slice.storage.commit(slice.storage.ctx));
    slice.storage.abort(slice.storage.ctx);
    CHECK(reads_as(3u * UNIT, 0x44u, 16u));
}

static void test_giving_back(void)
{
    uint8_t data[UNIT];
    uint16_t first;
    unsigned u;

    memset(data, 0x55, sizeof(data));
    start();
    CHECK(urdos_tx_begin(&tx));
    for (u = 0u; u < 6u; u++) {
        CHECK(slice.storage.write(slice.storage.ctx, u * UNIT, data, UNIT));
    }
    CHECK_EQ_U(urdos_slice_taken(&slice), 6u);
    first = pages[0];
    /* Above an end inside unit 3: units 4 and 5 go, unit 3 holds octets below the end and stays. */
    keeps = 0u;
    CHECK(urdos_slice_trim(&slice, 3u * UNIT + 1u));
    CHECK_EQ_U(urdos_slice_taken(&slice), 4u);
    CHECK_EQ_U(keeps, 2u);
    CHECK(pages[3] != URDOS_SLICE_HOLE && pages[4] == URDOS_SLICE_HOLE && pages[5] == URDOS_SLICE_HOLE);
    CHECK(kept[4] == URDOS_SLICE_HOLE && kept[5] == URDOS_SLICE_HOLE);
    CHECK(reads_as(3u * UNIT, 0x55u, UNIT) && reads_as(4u * UNIT, 0xFFu, 2u * UNIT));
    /* An end on a unit's first octet: that unit goes too. */
    CHECK(urdos_slice_trim(&slice, 3u * UNIT));
    CHECK_EQ_U(urdos_slice_taken(&slice), 3u);
    /* Above the last unit, and above the slice: nothing to give. */
    keeps = 0u;
    CHECK(urdos_slice_trim(&slice, 3u * UNIT) && urdos_slice_trim(&slice, UNITS * UNIT) && urdos_slice_trim(&slice, 100u * UNIT));
    CHECK_EQ_U(keeps, 0u);
    CHECK_EQ_U(urdos_slice_taken(&slice), 3u);
    /* A page given back is taken again in the same transaction, and what it held does not show. */
    CHECK(urdos_slice_release(&slice));
    CHECK_EQ_U(urdos_slice_taken(&slice), 0u);
    CHECK(reads_as(0u, 0xFFu, 4u * UNIT));
    data[0] = 0x66u;
    CHECK(slice.storage.write(slice.storage.ctx, 9u * UNIT, data, 1u));
    CHECK_EQ_U(pages[9], first);
    CHECK(reads_as(9u * UNIT, 0x66u, 1u) && reads_as(9u * UNIT + 1u, 0xFFu, UNIT - 1u));
    /* The owner cannot keep the change: told so. */
    keep_refuses = true;
    CHECK(!urdos_slice_release(&slice));
    keep_refuses = false;
    /* And the transaction it was part of is not kept (test_refused_write_dooms). */
    CHECK(!urdos_tx_commit(&tx));
    /* Outside the transaction nothing is given back. */
    CHECK(urdos_tx_begin(&tx) && slice.storage.write(slice.storage.ctx, 0u, data, 1u) && urdos_tx_commit(&tx));
    CHECK(!urdos_slice_release(&slice) && !urdos_slice_trim(&slice, 0u));
    CHECK_EQ_U(urdos_slice_taken(&slice), 1u);
}

/*
 * A write the slice had to refuse cannot be committed: what was written before the refusal would stand alone. The
 * commit after it fails, the owner reads its RAM again, and the next transaction is a new one.
 */
static void test_refused_write_dooms(void)
{
    uint8_t data[2u * UNIT + 20u];

    memset(data, 0x11, sizeof(data));
    start();
    CHECK(urdos_tx_begin(&tx));
    /* Over three units, and the owner has a page for the first alone. */
    alloc_left = 1u;
    CHECK(!slice.storage.write(slice.storage.ctx, UNIT - 10u, data, sizeof(data)));
    CHECK_EQ_U(urdos_slice_taken(&slice), 1u);
    CHECK(!urdos_tx_commit(&tx));
    CHECK_EQ_U(reloads, 1u);
    /* A new transaction is a new one. */
    alloc_left = 1000u;
    CHECK(urdos_tx_begin(&tx));
    CHECK(slice.storage.write(slice.storage.ctx, UNIT - 10u, data, sizeof(data)));
    CHECK(urdos_tx_commit(&tx));
    CHECK_EQ_U(reloads, 1u);

    /* The same for an entry the owner cannot keep, for a page it cannot take back, and for the storage below refusing. */
    start();
    CHECK(urdos_tx_begin(&tx));
    keep_refuses = true;
    CHECK(!slice.storage.write(slice.storage.ctx, 0u, data, 4u));
    keep_refuses = false;
    CHECK(!urdos_tx_commit(&tx) && reloads == 1u);
    CHECK(urdos_tx_begin(&tx) && slice.storage.write(slice.storage.ctx, 0u, data, 4u));
    keep_refuses = true;
    CHECK(!urdos_slice_release(&slice));
    keep_refuses = false;
    CHECK(!urdos_tx_commit(&tx) && reloads == 2u);
    CHECK(urdos_tx_begin(&tx));
    below.refuse_writes = true;
    CHECK(!slice.storage.write(slice.storage.ctx, 5u * UNIT, data, 4u));
    below.refuse_writes = false;
    CHECK(!urdos_tx_checkpoint(&tx) && reloads == 3u);
    /* A write that was refused for where it is, outside the slice, wrote nothing and dooms nothing. */
    CHECK(urdos_tx_begin(&tx));
    CHECK(!slice.storage.write(slice.storage.ctx, UNITS * UNIT, data, 1u));
    CHECK(urdos_tx_commit(&tx) && reloads == 3u);
    /* The storage below refusing a write into a unit that has its page already: the same, its transaction is not kept. */
    CHECK(urdos_tx_begin(&tx) && slice.storage.write(slice.storage.ctx, 0u, data, 4u) && urdos_tx_commit(&tx));
    CHECK(urdos_slice_taken(&slice) >= 1u && reloads == 3u);
    CHECK(urdos_tx_begin(&tx));
    below.refuse_writes = true;
    CHECK(!slice.storage.write(slice.storage.ctx, 1u, data, 2u));
    below.refuse_writes = false;
    CHECK(!urdos_tx_commit(&tx) && reloads == 4u);

    /*
     * One transaction at a time: a second begin while one is open is refused, the storage below is not asked to begin
     * again (it would take what the first wrote as the state to go back to), and the first is still the one that an
     * abort ends or a commit keeps.
     */
    start();
    below.api.begin = counted_begin;
    below.api.commit = counted_commit;
    below.api.abort = counted_abort;
    begins = commits = aborts = 0u;
    memset(data, 0x22, sizeof(data));
    CHECK(urdos_tx_begin(&tx) && begins == 1u);
    CHECK(slice.storage.write(slice.storage.ctx, 0u, data, 8u));
    CHECK(!urdos_tx_begin(&tx));
    CHECK(tx.open && begins == 1u);
    urdos_tx_abort(&tx);
    CHECK(!tx.open && aborts == 1u && commits == 0u);
    CHECK(urdos_tx_begin(&tx) && begins == 2u);
    CHECK(slice.storage.write(slice.storage.ctx, 0u, data, 8u));
    CHECK(!urdos_tx_begin(&tx) && begins == 2u);
    CHECK(urdos_tx_commit(&tx) && commits == 1u && reads_as(0u, 0x22u, 8u));
    CHECK(urdos_tx_begin(&tx) && begins == 3u && urdos_tx_commit(&tx) && commits == 2u);
}

/* A file system on a slice does what it does on a plain buffer, and takes pages only for what was written. */
static void test_file_system_on_a_slice(void)
{
    static test_storage plain;
    static const uint8_t ones[10] = { 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11 };
    urdos_fs on_slice;
    urdos_fs on_plain;
    urdos_fs *both[2] = { &on_slice, &on_plain };
    urdos_file_spec spec;
    urdos_file_info info;
    urdos_tx single;
    urdos_node mf[2];
    urdos_node a[2];
    urdos_node big[2];
    uint8_t got[2][400];
    uint16_t before;
    unsigned i;

    start();
    test_storage_reset(&plain, UNITS * UNIT);
    CHECK(urdos_tx_begin(&tx));
    CHECK_EQ_U(urdos_fs_format(&on_slice, &slice.storage, 8u, 2u, 1u), URDOS_FS_OK);
    CHECK_EQ_U(urdos_fs_format(&on_plain, &plain.api, 8u, 2u, 1u), URDOS_FS_OK);
    for (i = 0u; i < 2u; i++) {
        memset(&spec, 0, sizeof(spec));
        spec.kind = URDOS_FILE_MF;
        spec.fid = 0x3F00u;
        spec.parent = URDOS_NODE_NONE;
        spec.lcs = URDOS_LCS_ACTIVATED;
        spec.link = URDOS_NODE_NONE;
        CHECK_EQ_U(urdos_fs_create(both[i], &spec, &mf[i]), URDOS_FS_OK);
        spec.kind = URDOS_FILE_EF_TRANSPARENT;
        spec.fid = 0x2F01u;
        spec.parent = mf[i];
        spec.size = 10u;
        CHECK_EQ_U(urdos_fs_create(both[i], &spec, &a[i]), URDOS_FS_OK);
        /* Room given and not filled. */
        spec.fid = 0x2F02u;
        spec.size = 400u;
        CHECK_EQ_U(urdos_fs_create(both[i], &spec, &big[i]), URDOS_FS_OK);
        CHECK(urdos_fs_write(both[i], a[i], 0u, ones, sizeof(ones)));
    }
    /* The same file system by what it says of itself and of its files. */
    CHECK_EQ_U(on_slice.data_used, on_plain.data_used);
    CHECK_EQ_U(urdos_fs_room(&on_slice), urdos_fs_room(&on_plain));
    CHECK(urdos_fs_read(&on_slice, a[0], 0u, got[0], 10u) && urdos_fs_read(&on_plain, a[1], 0u, got[1], 10u) && memcmp(got[0], got[1], 10u) == 0);
    CHECK(urdos_fs_read(&on_slice, big[0], 0u, got[0], 400u) && urdos_fs_read(&on_plain, big[1], 0u, got[1], 400u) &&
          memcmp(got[0], got[1], 400u) == 0);
    /* The 400 octets that were given and not written have no page: fewer are out than the content would need. */
    CHECK(urdos_fs_info(&on_slice, big[0], &info));
    CHECK(urdos_slice_holes(&slice, on_slice.data_start + info.body + UNIT, on_slice.data_start + info.body + 400u - UNIT) >= 4u);
    before = urdos_slice_taken(&slice);
    CHECK(before < (on_slice.data_start + on_slice.data_used + UNIT - 1u) / UNIT);
    /* Written, they take theirs. */
    memset(got[0], 0x77, 400u);
    CHECK(urdos_fs_write(&on_slice, big[0], 0u, got[0], 400u));
    CHECK(urdos_slice_taken(&slice) > before);
    /* Deleted, wiped with 'FF' where they are (pages stay); compacted and trimmed, the tail's pages come back. */
    before = urdos_slice_taken(&slice);
    CHECK_EQ_U(urdos_fs_delete(&on_slice, big[0]), URDOS_FS_OK);
    CHECK_EQ_U(urdos_slice_taken(&slice), before);
    CHECK_EQ_U(urdos_fs_compact(&on_slice), URDOS_FS_OK);
    CHECK(urdos_slice_trim(&slice, on_slice.data_start + on_slice.data_used));
    CHECK(urdos_slice_taken(&slice) < before);
    /* No unit wholly above the content's end has a page; below it, a unit never written (a table's unused part) has none either. */
    {
        uint32_t end_units = (on_slice.data_start + on_slice.data_used + UNIT - 1u) / UNIT;

        CHECK_EQ_U(urdos_slice_holes(&slice, end_units * UNIT, UNITS * UNIT), UNITS - end_units);
        CHECK(urdos_slice_taken(&slice) <= end_units && urdos_slice_taken(&slice) > 0u);
    }
    CHECK(urdos_fs_read(&on_slice, a[0], 0u, got[0], 10u) && memcmp(got[0], ones, 10u) == 0);
    CHECK(urdos_tx_commit(&tx));
    /* Mounted again from the slice, it is what it was. */
    CHECK_EQ_U(urdos_fs_mount(&on_slice, &slice.storage), URDOS_FS_OK);
    CHECK(urdos_fs_read(&on_slice, a[0], 0u, got[0], 10u) && memcmp(got[0], ones, 10u) == 0);
    /* A transaction asked of the file system's own storage is refused: the slice has none. */
    urdos_tx_single(&single, &on_slice);
    CHECK(!urdos_tx_begin(&single));
    /* And outside the owner's, the file system on the slice writes nothing. */
    CHECK(!urdos_fs_write(&on_slice, a[0], 0u, ones, 1u));
}

void test_slice(void)
{
    test_init();
    test_holes_and_first_writes();
    test_refusals_of_the_owner();
    test_giving_back();
    test_refused_write_dooms();
    test_file_system_on_a_slice();
}
