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
 * UrdOS tests: the store's power-cut suite on the Pico 2's own store, the geometry ports/pico2/board.h
 * gives it (pages of PICO2_FLASH_PAGE, sectors of PICO2_FLASH_SECTOR, PICO2_STORE_SIZE), formatted
 * with as many logical pages as the board formats (urdos_store_max_logical_pages, ports/pico2/main.c).
 *
 * tests/test_store.c holds the store on three small geometries with a cut at every operation of a workload that takes the
 * flash round several times. On the board's 383 sectors a whole lap is thousands of transactions, each compared against a
 * reference of the whole store, and a cut at each of its operations would take hours; so the flash is first taken round
 * without cuts until the sector it erased last stands eight before its end (every logical page written, the store full of live
 * pages that cleaning has to move), and from there a window of transactions that runs past the end of the flash and on into
 * the next lap is cut at every one of its operations, in the three styles of tests/flash_model.c, with a second cut while
 * it writes on, a run without a cut after that, and a start that has to hold all of it. What the window has to show: cuts
 * in erases, in cleaning, in commit pages and in a transaction's pages, a commit cut both ways, and the wrap.
 *
 * Built with the flash model's room for the board's store (meson.build: -DFLASH_MODEL_BYTES); a test of its own (meson
 * 'store board'), not a part of the unit suite, which builds the model small.
 */
/* clock_gettime (POSIX), for the mount's time on this host. */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "board.h"
#include "check.h"
#include "flash_model.h"
#include "urdos/store.h"

int urdos_test_failures;
int urdos_test_checks;

_Static_assert(FLASH_MODEL_BYTES >= PICO2_STORE_SIZE, "the flash model holds the board's store");

#define LOGICAL_MAX 4096u
#define REF_MAX (LOGICAL_MAX * 256u)
/* Bounds of the loops whose end depends on the store: the run up to the window, and the window's length. */
#define PRERUN_MAX 20000u
#define WINDOW_MAX 400u
/* The window: from eight sectors before the flash's end to at least 24 erases on, so that it wraps. */
#define BEFORE_END 8u
#define WINDOW_ERASES 24u

static flash_model flash;
static uint8_t snapshot[FLASH_MODEL_BYTES];
static unsigned long snapshot_counts[FLASH_MODEL_UNITS];
static uint16_t map[2u * LOGICAL_MAX];
static urdos_store store;

typedef struct {
    uint8_t committed[REF_MAX];
    uint8_t open[REF_MAX];
    uint32_t size;
    bool in_commit;
} reference;

static reference ref;
static reference start;
static uint8_t now[REF_MAX];
static uint8_t was[REF_MAX];
static uint32_t rng_state;

/*
 * What the board's start reads. On the terminal's supply the store is mounted after the ATR, with the
 * contacts served between its reads (ports/pico2/main.c flash_read), so the mount's length is bounded by the
 * work waiting time a held header owes (TS 102 221 v18.4 clause 7.2.2.1), and the longest operation between
 * two reads by the 40000 clock cycles an RST rising during the mount owes its ATR in (TS 102 230-1 v17.3
 * clause 5.1.5.6.1.6). The start writes nothing (recover below), so every operation of a mount is a read;
 * these count them and their octets, and the pages the store checks the checksum of (the ones not blank).
 */
static bool (*model_read)(void *ctx, uint32_t at, uint8_t *out, size_t len);
static unsigned long mount_reads;
static unsigned long mount_octets;
static size_t mount_longest;
static unsigned long recover_reads_max;
static unsigned long recover_octets_max;

static bool counted_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    mount_reads++;
    mount_octets += len;
    mount_longest = (len > mount_longest) ? len : mount_longest;
    return model_read(ctx, at, out, len);
}

static unsigned long written_pages(void)
{
    unsigned long n = 0u;
    uint32_t at;
    uint32_t i;

    for (at = 0u; at < flash.api.size; at += flash.api.program_unit) {
        for (i = 0u; i < flash.api.program_unit && flash.bytes[at + i] == 0xFFu; i++) {
        }
        n += i < flash.api.program_unit;
    }
    return n;
}

static void measure_mount(uint16_t logical, const char *what)
{
    struct timespec t0;
    struct timespec t1;
    long us;

    mount_reads = 0u;
    mount_octets = 0u;
    mount_longest = 0u;
    flash_model_power_on(&flash);
    (void)clock_gettime(CLOCK_MONOTONIC, &t0);
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
    (void)clock_gettime(CLOCK_MONOTONIC, &t1);
    us = (long)(t1.tv_sec - t0.tv_sec) * 1000000L + (long)(t1.tv_nsec - t0.tv_nsec) / 1000L;
    CHECK_EQ_U(flash.ops, 0u);
    printf("store board, mount of %s: %lu reads, %lu octets, the longest %lu octets, %lu of %lu pages written, no program or "
           "erase; %ld us on this host\n",
           what, mount_reads, mount_octets, (unsigned long)mount_longest, written_pages(),
           (unsigned long)(flash.api.size / flash.api.program_unit), us);
}

static uint32_t rng(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state;
}

static bool write_both(reference *r, uint32_t at, uint32_t len)
{
    uint8_t data[4096];
    uint32_t i;

    if (len > sizeof(data)) {
        return false;
    }
    for (i = 0; i < len; i++) {
        data[i] = (uint8_t)rng();
    }
    memcpy(&r->open[at], data, len);
    return urdos_store_write(&store, at, data, len);
}

/* The logical pages ports/pico2/main.c formats the store with: the most the flash takes, at most its LOGICAL_MAX of 6144. */
static uint16_t board_logical(const urdos_flash *api)
{
    uint16_t logical = urdos_store_max_logical_pages(api);

    return (logical > 6144u) ? 6144u : logical;
}

/* The workload of tests/test_store.c: transactions of a few writes, some committed in the middle, some given up, some single writes. */
static bool workload(reference *r, uint32_t seed, unsigned transactions)
{
    uint32_t content = store.content;
    unsigned t;

    rng_state = seed | 1u;
    for (t = 0; t < transactions; t++) {
        unsigned kind = rng() % 8u;
        unsigned writes = 1u + rng() % 6u;
        unsigned w;

        r->in_commit = false;
        memcpy(r->open, r->committed, r->size);
        if (kind == 0u) {
            uint32_t at = rng() % r->size;
            uint32_t len = 1u + rng() % (3u * content);

            if (len > r->size - at) {
                len = r->size - at;
            }
            r->in_commit = true;
            if (!write_both(r, at, len)) {
                return false;
            }
            memcpy(r->committed, r->open, r->size);
            continue;
        }
        if (!urdos_store_begin(&store)) {
            return false;
        }
        for (w = 0; w < writes; w++) {
            uint32_t at = rng() % r->size;
            uint32_t len = 1u + rng() % (3u * content);

            if (len > r->size - at) {
                len = r->size - at;
            }
            if (!write_both(r, at, len)) {
                return false;
            }
            if (rng() % 8u == 0u) {
                r->in_commit = true;
                if (!urdos_store_commit(&store)) {
                    return false;
                }
                memcpy(r->committed, r->open, r->size);
                r->in_commit = false;
                if (!urdos_store_begin(&store)) {
                    return false;
                }
            }
        }
        if (kind == 1u) {
            urdos_store_abort(&store);
            continue;
        }
        r->in_commit = true;
        if (!urdos_store_commit(&store)) {
            return false;
        }
        memcpy(r->committed, r->open, r->size);
    }
    r->in_commit = false;
    return true;
}

/* 0 the state before, 1 the one after, 2 neither. */
static unsigned state_of(const reference *r)
{
    if (!urdos_store_read(&store, 0u, now, r->size)) {
        return 2u;
    }
    if (memcmp(now, r->committed, r->size) == 0) {
        return 0u;
    }
    if (memcmp(now, r->open, r->size) == 0) {
        return 1u;
    }
    return 2u;
}

static bool recover(reference *r, uint16_t logical, unsigned long cut, unsigned style)
{
    unsigned found;

    flash_model_power_on(&flash);
    mount_reads = 0u;
    mount_octets = 0u;
    if (urdos_store_mount(&store, &flash.api, map, logical) != URDOS_STORE_OK) {
        CHECK(false);
        printf("  board store: no start after a cut at operation %lu, style %u\n", cut, style);
        return false;
    }
    if (flash.ops != 0u) {
        CHECK(false);
        printf("  board store: the start wrote to the flash (cut %lu, style %u)\n", cut, style);
    }
    recover_reads_max = (mount_reads > recover_reads_max) ? mount_reads : recover_reads_max;
    recover_octets_max = (mount_octets > recover_octets_max) ? mount_octets : recover_octets_max;
    found = state_of(r);
    if (found == 2u || (found == 1u && !r->in_commit)) {
        CHECK(false);
        printf("  board store: after a cut at operation %lu, style %u, the store holds %s\n", cut, style,
               (found == 2u) ? "neither state" : "a transaction that was never committed");
        return false;
    }
    if (found == 1u) {
        memcpy(r->committed, r->open, r->size);
    }
    return true;
}

/* From the snapshot: mount and the reference of that moment. */
static bool from_snapshot(uint16_t logical)
{
    memcpy(flash.bytes, snapshot, flash.api.size);
    memcpy(flash.erase_count, snapshot_counts, sizeof(snapshot_counts));
    flash_model_power_on(&flash);
    flash.erases = 0;
    ref = start;
    return urdos_store_mount(&store, &flash.api, map, logical) == URDOS_STORE_OK;
}

int main(void)
{
    const uint32_t units = PICO2_STORE_SIZE / PICO2_FLASH_SECTOR;
    uint16_t logical;
    unsigned long prerun = 0;
    unsigned long total;
    unsigned long cut;
    unsigned long in_erase = 0, in_cleaning = 0, in_commit = 0, in_data = 0, kept = 0, second_cuts = 0, second_unreached = 0;
    unsigned window = 0;
    unsigned style;
    uint32_t u;
    unsigned long low;
    unsigned long high;
    unsigned long snap_high;
    uint32_t last_erased = 0xFFFFFFFFu;

    flash_model_init(&flash, PICO2_STORE_SIZE, PICO2_FLASH_PAGE, PICO2_FLASH_SECTOR);
    model_read = flash.api.read;
    flash.api.read = counted_read;
    logical = urdos_store_max_logical_pages(&flash.api);
    CHECK(logical > 0u && logical <= LOGICAL_MAX);
    if (logical == 0u || logical > LOGICAL_MAX) {
        printf("%d checks, %d failed\n", urdos_test_checks, urdos_test_failures);
        return 1;
    }
    CHECK_EQ_U(urdos_store_format(&store, &flash.api, map, logical), URDOS_STORE_OK);
    ref.size = urdos_store_size(&store);
    CHECK(ref.size > 0u && ref.size <= REF_MAX);
    memset(ref.committed, 0xFF, ref.size);
    CHECK_EQ_U(logical, board_logical(&flash.api));
    /* Every logical page written once, in transactions of 4 KB, so that cleaning has live pages to move from the start. */
    rng_state = 0x0F111u;
    for (u = 0; u < ref.size; u += 4096u) {
        uint32_t len = (ref.size - u < 4096u) ? ref.size - u : 4096u;
        bool ok;

        memcpy(ref.open, ref.committed, ref.size);
        ok = urdos_store_begin(&store) && write_both(&ref, u, len) && urdos_store_commit(&store);
        CHECK(ok);
        if (!ok) {
            break;
        }
        memcpy(ref.committed, ref.open, ref.size);
    }
    /* The store's map of logical pages (the array it was given): every one has a physical page now. */
    for (u = 0; u < logical; u++) {
        if (map[u] == URDOS_STORE_NO_PAGE) {
            break;
        }
    }
    CHECK_EQ_U(u, logical);

    /*
     * Round the flash without cuts until the sector the store erased last is BEFORE_END sectors before the flash's end: the
     * store erases in the order it writes, so the next erases of the window take the last sectors and then the first.
     */
    flash_model_power_on(&flash);
    memcpy(snapshot_counts, flash.erase_count, sizeof(snapshot_counts));
    while (last_erased != units - 1u - BEFORE_END && prerun < PRERUN_MAX) {
        if (!workload(&ref, (uint32_t)(0x5EED00u + prerun), 1u)) {
            CHECK(false);
            printf("  board store: the store refused a write on the way to the window (transaction %lu)\n", prerun);
            break;
        }
        prerun++;
        for (u = 0; u < units; u++) {
            if (flash.erase_count[u] != snapshot_counts[u]) {
                last_erased = u;
                snapshot_counts[u] = flash.erase_count[u];
            }
        }
    }
    CHECK(prerun < PRERUN_MAX);
    CHECK_EQ_U(state_of(&ref), 0u);
    CHECK(!flash.violation);
    memcpy(snapshot, flash.bytes, flash.api.size);
    memcpy(snapshot_counts, flash.erase_count, sizeof(snapshot_counts));
    start = ref;
    snap_high = 0;
    for (u = 0; u < units; u++) {
        snap_high = (flash.erase_count[u] > snap_high) ? flash.erase_count[u] : snap_high;
    }

    /* The window: as many transactions as it takes to erase WINDOW_ERASES sectors from there, past the flash's end. */
    do {
        window++;
        CHECK(from_snapshot(logical));
        CHECK(workload(&ref, 0xC0FFEEu, window));
    } while (flash.erases < WINDOW_ERASES && window < WINDOW_MAX);
    CHECK(window < WINDOW_MAX);
    CHECK(from_snapshot(logical));
    CHECK(workload(&ref, 0xC0FFEEu, window));
    total = flash.ops;
    CHECK(!flash.violation);
    CHECK_EQ_U(state_of(&ref), 0u);
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
    CHECK_EQ_U(state_of(&ref), 0u);
    measure_mount(logical, "the full store past the flash's end");
    /* The wrap: every sector erased as often as every other, give or take the lap under way, and the lap under way is the second. */
    low = flash.erase_count[0];
    high = flash.erase_count[0];
    for (u = 1; u < units; u++) {
        low = (flash.erase_count[u] < low) ? flash.erase_count[u] : low;
        high = (flash.erase_count[u] > high) ? flash.erase_count[u] : high;
    }
    CHECK(high - low <= 1u);
    /* The wrap: the window erased the flash's last sector and then its first (the sectors it erased, from the snapshot on). */
    {
        unsigned long first = units, last = 0u, count = 0u;

        for (u = 0; u < units; u++) {
            if (flash.erase_count[u] > snapshot_counts[u]) {
                first = (u < first) ? u : first;
                last = u;
                count++;
            }
        }
        printf("the window erased %lu sectors, from %lu to %lu (the erase counts %lu to %lu at its start)\n", count, first, last,
               low, snap_high);
        CHECK(first == 0u && last == units - 1u);
    }

    for (cut = 1; cut <= total; cut++) {
        for (style = 0; style < 3u; style++) {
            unsigned long second;

            if (!from_snapshot(logical)) {
                CHECK(false);
                return 1;
            }
            flash.rng = (uint32_t)(cut * 2654435761u + style) | 1u;
            flash.cut_at = cut;
            flash.style = (cut_style)style;
            if (workload(&ref, 0xC0FFEEu, window) || !flash.dead) {
                CHECK(false);
                printf("  board store: the cut at operation %lu did not stop the workload\n", cut);
                return 1;
            }
            if (flash.cut_kind < 0) {
                in_erase++;
            } else if (flash.cut_kind == 0xA7) {
                in_cleaning++;
            } else if (flash.cut_kind == 0xC0) {
                in_commit++;
            } else {
                in_data++;
            }
            memcpy(was, ref.committed, ref.size);
            if (!recover(&ref, logical, cut, style)) {
                return 1;
            }
            kept += memcmp(was, ref.committed, ref.size) != 0;
            second = 1u + (cut * 7u + style * 13u) % 60u;
            flash.cut_at = second;
            flash.style = CUT_PART;
            if (!workload(&ref, (uint32_t)(0xBEEF00u + cut), 12u)) {
                if (!flash.dead) {
                    CHECK(false);
                    printf("  board store: the store refused to write after a cut at operation %lu, style %u\n", cut, style);
                    return 1;
                }
                second_cuts++;
                if (!recover(&ref, logical, cut, style + 10u)) {
                    return 1;
                }
            } else {
                /*
                 * The twelve transactions ended before the operation the second cut was set for: it is taken back here,
                 * or it would fall in the run below, which is the one without a cut.
                 */
                flash.cut_at = 0u;
                second_unreached++;
            }
            if (!workload(&ref, (uint32_t)(0xFACE00u + cut), 6u) || state_of(&ref) != 0u) {
                CHECK(false);
                printf("  board store: the store does not write after two cuts (first at operation %lu, style %u)\n", cut, style);
                return 1;
            }
            flash_model_power_on(&flash);
            if (urdos_store_mount(&store, &flash.api, map, logical) != URDOS_STORE_OK || state_of(&ref) != 0u) {
                CHECK(false);
                printf("  board store: lost after the last start (first cut at operation %lu, style %u)\n", cut, style);
                return 1;
            }
            if (flash.violation) {
                CHECK(false);
                printf("  board store: the store broke a rule of the flash (cut %lu, style %u)\n", cut, style);
                return 1;
            }
        }
    }
    CHECK(in_erase > 0u);
    CHECK(in_cleaning > 0u);
    CHECK(in_commit > 0u);
    CHECK(in_data > 0u);
    CHECK(kept > 0u && kept < in_commit);
    CHECK(second_cuts > 0u);
    printf("store board, %u sectors of %u (pages of %u), in clear: %u logical pages on %lu; %lu transactions to the window, then %u "
           "transactions past the flash's end, %lu operations, a cut at each in 3 styles (%lu in an erase, %lu in cleaning, %lu in a "
           "commit page, %lu in a transaction's page), %lu second cuts (%lu not reached in their run); sectors erased %lu to %lu times\n",
           (unsigned)units, (unsigned)PICO2_FLASH_SECTOR, (unsigned)PICO2_FLASH_PAGE, (unsigned)logical,
           (unsigned long)(PICO2_STORE_SIZE / PICO2_FLASH_PAGE), prerun, window, total, in_erase, in_cleaning, in_commit, in_data,
           second_cuts, second_unreached, low, high);
    printf("store board, the longest start after a cut or two: %lu reads, %lu octets, no program or erase\n", recover_reads_max,
           recover_octets_max);
    printf("%d checks, %d failed\n", urdos_test_checks, urdos_test_failures);
    return urdos_test_failures == 0 ? 0 : 1;
}
