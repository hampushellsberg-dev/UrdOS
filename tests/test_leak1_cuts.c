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
 * The three compactions (urdos_platform_area_delete,
 * urdos_platform_file_resize to 0, urdos_platform_reclaim) cut at every flash operation, in the three styles, on the
 * store's three geometries (tests/test_store.c: an erase unit of one page of 32 octets, of eight such pages, pages
 * of 256 octets in sectors of 4096) and on pages of 256 in erase units of one page. Each step is set up so that the
 * compaction moves a body (checked on the uncut run: a surviving file's body lies lower after the step), so the cut
 * falls inside the moves and not only beside them. After each cut the platform mounts and is the one before the step
 * or the one after, every page one owner's, and every surviving file, area and profile file holds its value. The
 * same steps on a flash that refuses from each operation on while the card stays powered: the command fails, what
 * the platform holds in RAM is the one before (read_again), and the card writes on and keeps what it wrote.
 */
#include <stdio.h>
#include <string.h>

#include "flash_model.h"
#include "urdos/area.h"
#include "urdos/platform.h"
#include "urdos/store.h"

#define LOGICAL_MAX 1024u
#define ROOM 40u
#define FIRST 4u
#define P_ROOM 10u
#define TABLE_MOST 64u
#define RESERVE 4u
#define ISDA URDOS_AREA_ISDA
#define FID_A URDOS_PLATFORM_FILE_EIM_ROLLBACK
#define FID_B URDOS_PLATFORM_FILE_EIM(0u)
#define FID_C URDOS_PLATFORM_FILE_METADATA(2u)

typedef struct geometry {
    const char *name;
    uint16_t program_unit;
    uint32_t erase_unit;
    uint32_t bytes;
    uint16_t logical;
    uint32_t unit; /* the platform's unit */
} geometry;

static const geometry GEOMETRIES[] = {
    { "erase unit of one page (32)", 32u, 32u, 2100u * 32u, 1024u, 128u },
    { "erase unit of eight pages (32 x 8)", 32u, 256u, 264u * 256u, 1024u, 128u },
    { "pages of 256, sectors of 4096", 256u, 4096u, 12u * 4096u, 64u, 0u },
    { "pages of 256, erase unit of one page", 256u, 256u, 160u * 256u, 64u, 0u },
};

static const geometry *geo;
static flash_model flash;
static urdos_store store;
static uint16_t map[2u * LOGICAL_MAX];
static urdos_platform live;
static uint16_t live_table[ROOM];
static uint8_t live_bits[LOGICAL_MAX / 8u];
static const urdos_platform_shape SHAPE = { ROOM, FIRST, 28u, 4u, 3u, RESERVE };
static uint32_t unit;
static urdos_profile prof;
static uint16_t prof_table[P_ROOM];
static urdos_fs prof_fs;
static urdos_area area[2];
static uint16_t area_table[2][TABLE_MOST];
static uint16_t scratch_table[TABLE_MOST];
static int failures;
static unsigned long checks;

#define EXPECT(c)                                                                                                      \
    do {                                                                                                               \
        checks++;                                                                                                      \
        if (!(c)) {                                                                                                    \
            if (failures < 200) {                                                                                      \
                printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c);                                                     \
            }                                                                                                          \
            failures++;                                                                                                \
        }                                                                                                              \
    } while (0)

static urdos_platform_memory memory(void)
{
    urdos_platform_memory m = { live_table, (uint16_t)ROOM, live_bits, (uint16_t)sizeof(live_bits) };

    return m;
}

static bool fresh(void)
{
    urdos_platform_memory m = memory();

    memset(&prof, 0, sizeof(prof));
    memset(area, 0, sizeof(area));
    flash_model_init(&flash, geo->bytes, geo->program_unit, geo->erase_unit);
    if (urdos_store_format(&store, &flash.api, map, geo->logical) != URDOS_STORE_OK) {
        return false;
    }
    unit = (geo->unit != 0u) ? geo->unit : urdos_store_storage(&store)->size / geo->logical;
    return urdos_platform_format(&live, urdos_store_storage(&store), unit, &SHAPE, &m) == URDOS_PLATFORM_OK;
}

static bool remount(void)
{
    urdos_platform_memory m = memory();

    memset(&prof, 0, sizeof(prof));
    memset(area, 0, sizeof(area));
    return urdos_store_mount(&store, &flash.api, map, geo->logical) == URDOS_STORE_OK &&
           urdos_platform_mount(&live, urdos_store_storage(&store), unit, &m) == URDOS_PLATFORM_OK;
}

static void close_all(void)
{
    unsigned i;

    for (i = 0u; i < 2u; i++) {
        if (area[i].open) {
            urdos_platform_area_close(&area[i]);
        }
    }
    if (prof.open) {
        urdos_platform_profile_close(&prof);
    }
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

static bool platform_file(uint16_t fid, uint32_t size, uint8_t value)
{
    uint8_t bytes[600];

    memset(bytes, value, sizeof(bytes));
    return size <= sizeof(bytes) && urdos_platform_file_resize(&live, fid, size) == URDOS_PLATFORM_OK &&
           urdos_platform_file_write(&live, fid, 0u, bytes, size) == URDOS_PLATFORM_OK;
}

static bool platform_file_holds(uint16_t fid, uint32_t size, uint8_t value)
{
    uint8_t bytes[600];
    uint32_t have = 0u;
    uint32_t i;

    if (!urdos_platform_file_size(&live, fid, &have) || have != size || size > sizeof(bytes) ||
        !urdos_platform_file_read(&live, fid, 0u, bytes, size)) {
        return false;
    }
    for (i = 0u; i < size; i++) {
        if (bytes[i] != value) {
            return false;
        }
    }
    return true;
}

static bool area_made(unsigned which, uint16_t owner, urdos_area_kind kind, uint16_t room, uint32_t extent, uint8_t value)
{
    return urdos_platform_area_create(&live, owner, kind, room) == URDOS_PLATFORM_OK &&
           urdos_platform_area_open(&live, owner, kind, &area[which], area_table[which], TABLE_MOST) == URDOS_PLATFORM_OK &&
           urdos_platform_area_extent(&area[which], extent) == URDOS_PLATFORM_OK &&
           urdos_area_fill(&area[which], 0u, value, extent) == URDOS_PLATFORM_OK;
}

static bool area_holds(uint16_t owner, urdos_area_kind kind, uint32_t extent, uint8_t value)
{
    static urdos_area a;
    uint8_t chunk[64];
    uint16_t room = 0u;
    uint32_t have = 0u;
    uint32_t at;
    bool same = true;

    if (!urdos_platform_area_info(&live, owner, kind, &room, &have) || have != extent ||
        urdos_platform_area_open(&live, owner, kind, &a, scratch_table, TABLE_MOST) != URDOS_PLATFORM_OK) {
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

/* Slot 0's profile, with a file system: EF 6F01 then EF 6F02, each written whole with its value. Left open and bound. */
static bool profile_made(uint32_t ef1, uint32_t ef2)
{
    uint8_t bytes[600];
    urdos_node mf;
    urdos_node f;

    if (urdos_platform_profile_create(&live, 0u, P_ROOM) != URDOS_PLATFORM_OK ||
        urdos_platform_profile_open(&live, 0u, &prof, prof_table, P_ROOM) != URDOS_PLATFORM_OK ||
        urdos_fs_format(&prof_fs, &prof.slice.storage, 4u, 0u, 1u) != URDOS_FS_OK) {
        return false;
    }
    urdos_platform_profile_bind(&prof, &prof_fs);
    mf = make(&prof_fs, URDOS_FILE_MF, 0x3F00u, URDOS_NODE_NONE, 0u);
    memset(bytes, 0x61, sizeof(bytes));
    f = make(&prof_fs, URDOS_FILE_EF_TRANSPARENT, 0x6F01u, mf, ef1);
    if (f == URDOS_NODE_NONE || !urdos_fs_write(&prof_fs, f, 0u, bytes, ef1)) {
        return false;
    }
    memset(bytes, 0x62, sizeof(bytes));
    f = make(&prof_fs, URDOS_FILE_EF_TRANSPARENT, 0x6F02u, mf, ef2);
    return f != URDOS_NODE_NONE && urdos_fs_write(&prof_fs, f, 0u, bytes, ef2) &&
           urdos_platform_profile_set_state(&live, 0u, URDOS_PROFILE_ENABLED) == URDOS_PLATFORM_OK;
}

static bool profile_opened(void)
{
    if (urdos_platform_profile_open(&live, 0u, &prof, prof_table, P_ROOM) != URDOS_PLATFORM_OK ||
        urdos_fs_mount(&prof_fs, &prof.slice.storage) != URDOS_FS_OK) {
        return false;
    }
    urdos_platform_profile_bind(&prof, &prof_fs);
    return true;
}

/* Whether slot 0's EF 6F02 holds its value (and EF 6F01 is there or not, as `ef1`). Opens the profile for it. */
static bool profile_holds(uint32_t ef1, uint32_t ef2)
{
    uint8_t bytes[600];
    urdos_file_info info;
    urdos_node f;
    uint32_t i;
    bool ok;

    if (!profile_opened()) {
        return false;
    }
    f = urdos_fs_child(&prof_fs, urdos_fs_mf(&prof_fs), 0x6F02u);
    ok = f != URDOS_NODE_NONE && urdos_fs_info(&prof_fs, f, &info) && info.size == ef2 && urdos_fs_read(&prof_fs, f, 0u, bytes, ef2);
    for (i = 0u; ok && i < ef2; i++) {
        ok = bytes[i] == 0x62u;
    }
    f = urdos_fs_child(&prof_fs, urdos_fs_mf(&prof_fs), 0x6F01u);
    if (ef1 == 0u) {
        ok = ok && f == URDOS_NODE_NONE;
    } else {
        ok = ok && f != URDOS_NODE_NONE && urdos_fs_read(&prof_fs, f, 0u, bytes, ef1);
        for (i = 0u; ok && i < ef1; i++) {
            ok = bytes[i] == 0x61u;
        }
    }
    urdos_platform_profile_close(&prof);
    return ok;
}

/* Every page one owner's, and the free pages what the bitmap says. */
static bool pages_sound(void)
{
    uint16_t counts[6] = { 0u, 0u, 0u, 0u, 0u, 0u };
    uint16_t page;

    for (page = 0u; page < live.pages; page++) {
        urdos_page_owner owner = urdos_platform_page_owner(&live, page);

        if (owner == URDOS_PAGE_NONE || (unsigned)owner > (unsigned)URDOS_PAGE_ISDA) {
            return false;
        }
        counts[owner]++;
    }
    return counts[URDOS_PAGE_FREE] == urdos_platform_free_pages(&live) && counts[URDOS_PAGE_PLATFORM] == urdos_slice_taken(&live.slice);
}

/* Where a file of the platform's lies in its file system. */
static uint32_t body_of(uint16_t fid)
{
    urdos_file_info info;
    urdos_node n = urdos_fs_child(&live.fs, urdos_fs_mf(&live.fs), fid);

    return (n != URDOS_NODE_NONE && urdos_fs_info(&live.fs, n, &info)) ? info.body : 0xFFFFFFFFu;
}

static uint32_t profile_body_of(uint16_t fid)
{
    urdos_file_info info;
    uint32_t b = 0xFFFFFFFFu;

    if (profile_opened()) {
        urdos_node n = urdos_fs_child(&prof_fs, urdos_fs_mf(&prof_fs), fid);

        if (n != URDOS_NODE_NONE && urdos_fs_info(&prof_fs, n, &info)) {
            b = info.body;
        }
        urdos_platform_profile_close(&prof);
    }
    return b;
}

/* ---- the three steps ---- */

/*
 * (1) urdos_platform_area_delete: the ISD-A's heap (its table the lowest body made here) deleted; above it the ISD-A's
 * package area's table and two platform files, which the squeeze moves down.
 */
static bool setup_area(void)
{
    return profile_made(100u, 100u) && area_made(0u, ISDA, URDOS_AREA_HEAP, 10u, 3u * unit + 5u, 0xC3u) &&
           area_made(1u, ISDA, URDOS_AREA_PACKAGE, 4u, unit + 7u, 0xC4u) && platform_file(FID_B, 120u, 0xB2u) &&
           platform_file(FID_C, 90u, 0xC2u);
}

static bool step_area(void)
{
    return urdos_platform_area_delete(&live, ISDA, URDOS_AREA_HEAP) == URDOS_PLATFORM_OK;
}

static bool holds_area(bool after)
{
    uint16_t room;
    uint32_t extent;

    return (after ? !urdos_platform_area_info(&live, ISDA, URDOS_AREA_HEAP, &room, &extent)
                  : area_holds(ISDA, URDOS_AREA_HEAP, 3u * unit + 5u, 0xC3u)) &&
           area_holds(ISDA, URDOS_AREA_PACKAGE, unit + 7u, 0xC4u) && platform_file_holds(FID_B, 120u, 0xB2u) &&
           platform_file_holds(FID_C, 90u, 0xC2u) && profile_holds(100u, 100u);
}

/* (2) urdos_platform_file_resize(fid, 0): the eIM rollback basis (made first) dropped, two files and an area's table above it. */
static bool setup_file(void)
{
    return profile_made(100u, 100u) && platform_file(FID_A, 2u * unit + 40u, 0xA1u) && platform_file(FID_B, 120u, 0xB2u) &&
           area_made(0u, ISDA, URDOS_AREA_HEAP, 10u, 2u * unit, 0xC3u) && platform_file(FID_C, 90u, 0xC2u);
}

static bool step_file(void)
{
    return urdos_platform_file_resize(&live, FID_A, 0u) == URDOS_PLATFORM_OK;
}

static bool holds_file(bool after)
{
    uint32_t size;

    return (after ? !urdos_platform_file_size(&live, FID_A, &size) : platform_file_holds(FID_A, 2u * unit + 40u, 0xA1u)) &&
           platform_file_holds(FID_B, 120u, 0xB2u) && platform_file_holds(FID_C, 90u, 0xC2u) &&
           area_holds(ISDA, URDOS_AREA_HEAP, 2u * unit, 0xC3u) && profile_holds(100u, 100u);
}

/*
 * (3) urdos_platform_reclaim with the enabled profile open, as ConfigureISDP runs it: the profile's EF 6F01 (below EF
 * 6F02) deleted before, and a platform file below two others deleted by the file system itself, so that both file
 * systems have a gap the squeeze closes.
 */
static bool setup_reclaim(void)
{
    urdos_node n;

    if (!profile_made(2u * unit + 30u, 150u) || !platform_file(FID_A, 2u * unit + 40u, 0xA1u) ||
        !platform_file(FID_B, 120u, 0xB2u) || !platform_file(FID_C, 90u, 0xC2u)) {
        return false;
    }
    n = urdos_fs_child(&prof_fs, urdos_fs_mf(&prof_fs), 0x6F01u);
    if (n == URDOS_NODE_NONE || urdos_fs_delete(&prof_fs, n) != URDOS_FS_OK) {
        return false;
    }
    n = urdos_fs_child(&live.fs, urdos_fs_mf(&live.fs), FID_A);
    return n != URDOS_NODE_NONE && urdos_fs_delete(&live.fs, n) == URDOS_FS_OK;
}

static bool step_reclaim(void)
{
    return profile_opened() && urdos_platform_reclaim(&live);
}

static bool holds_reclaim(bool after)
{
    (void)after;
    return platform_file_holds(FID_B, 120u, 0xB2u) && platform_file_holds(FID_C, 90u, 0xC2u) && profile_holds(0u, 150u);
}

typedef struct sweep {
    const char *name;
    bool (*setup)(void);
    bool (*step)(void);
    bool (*holds)(bool after);
    uint16_t moved_fid; /* a platform file whose body the step moves down */
    bool profile_moves; /* EF 6F02 of the profile moves down too */
} sweep;

static const sweep SWEEPS[] = {
    { "an area deleted below others (urdos_platform_area_delete)", setup_area, step_area, holds_area, FID_B, false },
    { "a platform file dropped below others (urdos_platform_file_resize to 0)", setup_file, step_file, holds_file, FID_B, false },
    { "ConfigureISDP's reclaim, the enabled profile open (urdos_platform_reclaim)", setup_reclaim, step_reclaim, holds_reclaim, FID_B, true },
};

/* The state that is compared: the free pages and the room; the content is checked by holds(). */
typedef struct state {
    uint16_t free;
    uint16_t room;
} state;

static state state_now(void)
{
    state s;

    s.free = urdos_platform_free_pages(&live);
    s.room = urdos_platform_room_pages(&live);
    return s;
}

static bool same(state a, state b)
{
    return a.free == b.free && a.room == b.room;
}

/* Which of the two it is, by the content and the counts: 0 before, 1 after, -1 neither. */
static int which(const sweep *w, state before, state after)
{
    state now = state_now();

    if (!pages_sound()) {
        return -1;
    }
    if (w->holds(false) && same(now, before)) {
        return 0;
    }
    if (w->holds(true) && same(now, after)) {
        return 1;
    }
    /* A step that changes no content (the reclaim): the counts say which. */
    return -1;
}

static void run_sweep(const sweep *w)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    state before;
    state after;
    uint32_t moved_before;
    uint32_t moved_after;
    uint32_t pmoved_before = 0u;
    uint32_t pmoved_after = 0u;
    unsigned long total;
    unsigned long k;
    unsigned n_before = 0u;
    unsigned n_after = 0u;
    unsigned refused_before = 0u;
    unsigned refused_after = 0u;
    unsigned style;

    EXPECT(fresh());
    EXPECT(urdos_tx_begin(&live.tx) && w->setup() && urdos_tx_commit(&live.tx));
    close_all();
    EXPECT(remount());
    before = state_now();
    moved_before = body_of(w->moved_fid);
    if (w->profile_moves) {
        pmoved_before = profile_body_of(0x6F02u);
    }
    EXPECT(w->holds(false) && pages_sound());
    memcpy(image, flash.bytes, flash.api.size);
    /* Once without a cut: the state after, and the move the step makes. */
    EXPECT(remount());
    flash.ops = 0u;
    EXPECT(urdos_tx_begin(&live.tx) && w->step() && urdos_tx_commit(&live.tx));
    total = flash.ops;
    close_all();
    EXPECT(remount());
    after = state_now();
    moved_after = body_of(w->moved_fid);
    if (w->profile_moves) {
        pmoved_after = profile_body_of(0x6F02u);
    }
    EXPECT(w->holds(true) && pages_sound());
    /* The compaction ran: the body moved down, and the step gave pages back. */
    EXPECT(moved_after < moved_before);
    EXPECT(!w->profile_moves || pmoved_after < pmoved_before);
    EXPECT(after.free > before.free);
    printf("  %s, %s: %lu flash operations; free %u -> %u, room %u -> %u; body of %04X at %u -> %u", geo->name, w->name, total,
           before.free, after.free, before.room, after.room, (unsigned)w->moved_fid, (unsigned)moved_before, (unsigned)moved_after);
    if (w->profile_moves) {
        printf("; profile EF 6F02 at %u -> %u", (unsigned)pmoved_before, (unsigned)pmoved_after);
    }
    printf("\n");

    for (k = 1u; k <= total + 1u; k++) {
        for (style = 0u; style < 3u; style++) {
            bool done;
            int now;

            memcpy(flash.bytes, image, flash.api.size);
            flash_model_power_on(&flash);
            if (!remount()) {
                EXPECT(false);
                return;
            }
            flash.cut_at = flash.ops + k;
            flash.style = styles[style];
            flash.rng = (uint32_t)(k * 40503u + style) | 1u;
            done = urdos_tx_begin(&live.tx) && w->step() && urdos_tx_commit(&live.tx);
            done = done && !flash.dead;
            close_all();
            flash_model_power_on(&flash);
            if (!remount()) {
                EXPECT(false);
                printf("  %s, %s: after a cut at operation %lu (style %u) nothing mounts\n", geo->name, w->name, k, style);
                return;
            }
            now = which(w, before, after);
            if (now < 0 || (done && now != 1)) {
                EXPECT(false);
                printf("  %s, %s: after a cut at operation %lu (style %u) neither the platform before nor the one after\n", geo->name,
                       w->name, k, style);
                continue;
            }
            n_before += now == 0;
            n_after += now == 1;
            EXPECT(!flash.violation);
            /* And it writes on: a file made and kept. */
            EXPECT(urdos_tx_begin(&live.tx) && platform_file(URDOS_PLATFORM_FILE_METADATA(1u), 50u, 0x5Eu) && urdos_tx_commit(&live.tx));
            EXPECT(remount() && platform_file_holds(URDOS_PLATFORM_FILE_METADATA(1u), 50u, 0x5Eu) && pages_sound());
        }
    }
    EXPECT(n_before > 0u && n_after > 0u);

    /* The flash refuses from operation k on, the card powered: the command fails, RAM is the platform before. */
    for (k = 1u; k <= total; k++) {
        bool done;
        int now;

        memcpy(flash.bytes, image, flash.api.size);
        flash_model_power_on(&flash);
        if (!remount()) {
            EXPECT(false);
            return;
        }
        flash.refuse_from = flash.ops + k;
        done = urdos_tx_begin(&live.tx) && w->step();
        done = urdos_tx_commit(&live.tx) && done;
        if (live.tx.open) {
            urdos_tx_abort(&live.tx);
        }
        flash.refuse_from = 0u;
        close_all();
        /* No remount: what the platform has in RAM after the refusal. */
        EXPECT(live.mounted);
        now = which(w, before, after);
        if (now < 0 || (done && now != 1) || (!done && now != 0)) {
            EXPECT(false);
            printf("  %s, %s: refused from operation %lu, done %u: RAM is %d (0 before, 1 after, -1 neither)\n", geo->name, w->name, k,
                   (unsigned)done, now);
            continue;
        }
        refused_before += now == 0;
        refused_after += now == 1;
        /* It writes on in the same power: a file made, then the step again whole, all of it kept. */
        EXPECT(urdos_tx_begin(&live.tx) && platform_file(URDOS_PLATFORM_FILE_METADATA(1u), 50u, 0x5Eu) && urdos_tx_commit(&live.tx));
        if (now == 0) {
            EXPECT(urdos_tx_begin(&live.tx) && w->step() && urdos_tx_commit(&live.tx));
            close_all();
        }
        EXPECT(remount() && platform_file_holds(URDOS_PLATFORM_FILE_METADATA(1u), 50u, 0x5Eu) && w->holds(true) && pages_sound());
    }
    EXPECT(refused_before > 0u);
    printf("  %s, %s: cut at each of %lu operations in 3 styles: %u times before, %u after; refused from each: %u before, %u after\n",
           geo->name, w->name, total + 1u, n_before, n_after, refused_before, refused_after);
}

int main(void)
{
    unsigned g;
    unsigned s;

    for (g = 0u; g < sizeof(GEOMETRIES) / sizeof(GEOMETRIES[0]); g++) {
        geo = &GEOMETRIES[g];
        for (s = 0u; s < sizeof(SWEEPS) / sizeof(SWEEPS[0]); s++) {
            run_sweep(&SWEEPS[s]);
        }
    }
    printf("%lu checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
