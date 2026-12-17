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
 * A refused load leaves no free page fewer, held against the platform layer alone. An area made,
 * written or not, its growth refused for room, the area deleted, the transaction kept: the free pages and
 * the room after each round, then whether the largest growth a fresh card grants is still granted.
 */
#include <stdio.h>
#include <string.h>

#include "flash_model.h"
#include "urdos/area.h"
#include "urdos/platform.h"
#include "urdos/store.h"

#define LOGICAL 64u
#define ROOM 40u
#define FIRST 4u
#define P_ROOM 10u
#define TABLE_MOST 64u
#define RESERVE 4u
#define PKG_UNITS 48u

static flash_model flash;
static urdos_store store;
static uint16_t map[2u * LOGICAL];
static urdos_platform live;
static uint16_t live_table[ROOM];
static uint8_t live_bits[(LOGICAL + 7u) / 8u];
static const urdos_platform_shape SHAPE = { ROOM, FIRST, 28u, 4u, 3u, RESERVE };
static uint32_t unit;
static urdos_profile prof;
static uint16_t prof_table[P_ROOM];
static urdos_fs prof_fs;
static urdos_area area;
static uint16_t area_tab[TABLE_MOST];
static int failures;

#define EXPECT(c)                                                                                                      \
    do {                                                                                                               \
        if (!(c)) {                                                                                                    \
            printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c);                                                         \
            failures++;                                                                                                \
        }                                                                                                              \
    } while (0)

static bool fresh(bool by_page)
{
    urdos_platform_memory m = { live_table, (uint16_t)ROOM, live_bits, (uint16_t)sizeof(live_bits) };

    flash_model_init(&flash, by_page ? 160u * 256u : 12u * 4096u, 256u, by_page ? 256u : 4096u);
    if (urdos_store_format(&store, &flash.api, map, LOGICAL) != URDOS_STORE_OK) {
        return false;
    }
    unit = urdos_store_storage(&store)->size / LOGICAL;
    return urdos_platform_format(&live, urdos_store_storage(&store), unit, &SHAPE, &m) == URDOS_PLATFORM_OK;
}

static bool remount(void)
{
    urdos_platform_memory m = { live_table, (uint16_t)ROOM, live_bits, (uint16_t)sizeof(live_bits) };

    return urdos_store_mount(&store, &flash.api, map, LOGICAL) == URDOS_STORE_OK &&
           urdos_platform_mount(&live, urdos_store_storage(&store), unit, &m) == URDOS_PLATFORM_OK;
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

/* A profile in slot 0 (the owner of an MNO-SD's areas), enabled, one small file. */
static bool profile(void)
{
    urdos_node mf;
    bool ok;

    if (!urdos_tx_begin(&live.tx)) {
        return false;
    }
    if (urdos_platform_profile_create(&live, 0u, P_ROOM) != URDOS_PLATFORM_OK ||
        urdos_platform_profile_open(&live, 0u, &prof, prof_table, P_ROOM) != URDOS_PLATFORM_OK ||
        urdos_fs_format(&prof_fs, &prof.slice.storage, 4u, 0u, 1u) != URDOS_FS_OK) {
        return false;
    }
    urdos_platform_profile_bind(&prof, &prof_fs);
    mf = make(&prof_fs, URDOS_FILE_MF, 0x3F00u, URDOS_NODE_NONE, 0u);
    ok = mf != URDOS_NODE_NONE && make(&prof_fs, URDOS_FILE_EF_TRANSPARENT, 0x6F01u, mf, 30u) != URDOS_NODE_NONE &&
         urdos_platform_profile_set_state(&live, 0u, URDOS_PROFILE_ENABLED) == URDOS_PLATFORM_OK;
    urdos_platform_profile_close(&prof);
    return ok && urdos_tx_commit(&live.tx);
}

/* The largest extent (in units) the owner's new package area is granted now; nothing kept. */
static unsigned largest(uint16_t owner)
{
    unsigned n = 0u;
    unsigned k;

    if (!urdos_tx_begin(&live.tx)) {
        return 0u;
    }
    if (urdos_platform_area_create(&live, owner, URDOS_AREA_PACKAGE, PKG_UNITS) == URDOS_PLATFORM_OK &&
        urdos_platform_area_open(&live, owner, URDOS_AREA_PACKAGE, &area, area_tab, TABLE_MOST) == URDOS_PLATFORM_OK) {
        for (k = 1u; k <= PKG_UNITS; k++) {
            if (urdos_platform_area_extent(&area, k * unit) != URDOS_PLATFORM_OK) {
                break;
            }
            n = k;
        }
        urdos_platform_area_close(&area);
    }
    urdos_tx_abort(&live.tx);
    return n;
}

/*
 * One refused load as sd_load runs it: the package area made, `written` octets of content written into it (what a load
 * keeps before its link step), a growth past the room the card has refused with ERR_FULL, the area deleted (unmade()),
 * the transaction kept.
 */
static bool refused_round(uint16_t owner, uint32_t written, unsigned too_many)
{
    /* too_many 0: the load is refused before it asks for room (6985), no growth refused. */
    urdos_platform_error grow;
    bool ok;

    if (!urdos_tx_begin(&live.tx)) {
        return false;
    }
    ok = urdos_platform_area_create(&live, owner, URDOS_AREA_PACKAGE, PKG_UNITS) == URDOS_PLATFORM_OK &&
         urdos_platform_area_open(&live, owner, URDOS_AREA_PACKAGE, &area, area_tab, TABLE_MOST) == URDOS_PLATFORM_OK;
    if (ok && written != 0u) {
        ok = urdos_platform_area_extent(&area, written) == URDOS_PLATFORM_OK && urdos_area_fill(&area, 0u, 0x5Au, written) == URDOS_PLATFORM_OK;
    }
    if (ok && too_many != 0u) {
        grow = urdos_platform_area_extent(&area, too_many * unit);
        ok = grow == URDOS_PLATFORM_ERR_FULL;
        if (!ok) {
            printf("  growth to %u units answered %u\n", too_many, (unsigned)grow);
        }
    }
    if (area.open) {
        urdos_platform_area_close(&area);
    }
    ok = ok && urdos_platform_area_delete(&live, owner, URDOS_AREA_PACKAGE) == URDOS_PLATFORM_OK;
    return urdos_tx_commit(&live.tx) && ok;
}

static void run(bool by_page, uint16_t owner, const char *who, uint32_t written, bool grow)
{
    unsigned free0;
    unsigned room0;
    unsigned cap0;
    unsigned capn;
    unsigned i;

    printf("== %s storage, owner %s, %u octets written, %s\n", by_page ? "page" : "sector", who, (unsigned)written,
           grow ? "refused for room (ERR_FULL)" : "refused before any growth (6985-like)");
    EXPECT(fresh(by_page));
    EXPECT(profile());
    free0 = urdos_platform_free_pages(&live);
    room0 = urdos_platform_room_pages(&live);
    cap0 = largest(owner);
    printf("  fresh: free %u room %u, largest growth granted %u units\n", free0, room0, cap0);
    EXPECT(urdos_platform_free_pages(&live) == free0);
    for (i = 1u; i <= 8u; i++) {
        EXPECT(refused_round(owner, written, !grow ? 0u : (cap0 + 1u <= PKG_UNITS) ? cap0 + 1u : PKG_UNITS));
        printf("  after refusal %u: free %u room %u\n", i, (unsigned)urdos_platform_free_pages(&live), (unsigned)urdos_platform_room_pages(&live));
        /* "The content of the card is not altered" (CIC v2.1 clause 5.9.2): the card's free pages and room as before. */
        EXPECT(urdos_platform_free_pages(&live) == free0);
        EXPECT(urdos_platform_room_pages(&live) == room0);
    }
    capn = largest(owner);
    EXPECT(capn == cap0);
    printf("  after 8 refusals: largest growth granted %u units (fresh %u); free %u room %u\n", capn, cap0,
           (unsigned)urdos_platform_free_pages(&live), (unsigned)urdos_platform_room_pages(&live));
    EXPECT(remount());
    printf("  after a remount: free %u room %u, largest growth %u\n", (unsigned)urdos_platform_free_pages(&live),
           (unsigned)urdos_platform_room_pages(&live), largest(owner));
    EXPECT(urdos_tx_begin(&live.tx));
    EXPECT(urdos_platform_trim(&live));
    EXPECT(urdos_tx_commit(&live.tx));
    printf("  after urdos_platform_trim: free %u room %u\n", (unsigned)urdos_platform_free_pages(&live), (unsigned)urdos_platform_room_pages(&live));
}

/* ---- the paths of the 1.0.0 card that make and drop files of the platform's or of a profile's ---- */

static void pages(const char *at)
{
    printf("  %s: free %u room %u\n", at, (unsigned)urdos_platform_free_pages(&live), (unsigned)urdos_platform_room_pages(&live));
}

/* DeleteProfile after a download: profile_create, a file system with content, urdos_platform_profile_drop. */
static void path_profile_cycle(bool by_page)
{
    unsigned free0;
    unsigned room0;
    unsigned i;

    printf("== %s storage, 1.0.0 path: a profile made in slot 1 and dropped (download, DeleteProfile)\n", by_page ? "page" : "sector");
    EXPECT(fresh(by_page));
    EXPECT(profile());
    free0 = urdos_platform_free_pages(&live);
    room0 = urdos_platform_room_pages(&live);
    pages("fresh");
    for (i = 1u; i <= 8u; i++) {
        urdos_node mf;
        uint8_t bytes[300];

        memset(bytes, 0x33, sizeof(bytes));
        EXPECT(urdos_tx_begin(&live.tx));
        EXPECT(urdos_platform_profile_create(&live, 1u, P_ROOM) == URDOS_PLATFORM_OK);
        EXPECT(urdos_platform_profile_open(&live, 1u, &prof, prof_table, P_ROOM) == URDOS_PLATFORM_OK);
        EXPECT(urdos_fs_format(&prof_fs, &prof.slice.storage, 4u, 0u, 1u) == URDOS_FS_OK);
        urdos_platform_profile_bind(&prof, &prof_fs);
        mf = make(&prof_fs, URDOS_FILE_MF, 0x3F00u, URDOS_NODE_NONE, 0u);
        EXPECT(urdos_fs_write(&prof_fs, make(&prof_fs, URDOS_FILE_EF_TRANSPARENT, 0x6F01u, mf, 300u), 0u, bytes, sizeof(bytes)));
        EXPECT(urdos_platform_file_resize(&live, URDOS_PLATFORM_FILE_METADATA(1u), 40u) == URDOS_PLATFORM_OK);
        EXPECT(urdos_platform_file_write(&live, URDOS_PLATFORM_FILE_METADATA(1u), 0u, bytes, 40u) == URDOS_PLATFORM_OK);
        urdos_platform_profile_close(&prof);
        EXPECT(urdos_tx_commit(&live.tx));
        EXPECT(urdos_tx_begin(&live.tx));
        EXPECT(urdos_platform_profile_drop(&live, 1u) == URDOS_PLATFORM_OK);
        EXPECT(urdos_tx_commit(&live.tx));
        printf("  after round %u: free %u room %u\n", i, (unsigned)urdos_platform_free_pages(&live), (unsigned)urdos_platform_room_pages(&live));
        EXPECT(urdos_platform_free_pages(&live) == free0);
        EXPECT(urdos_platform_room_pages(&live) == room0);
    }
}

/* A file of the platform's made, written, then dropped (the eIM rollback basis, an eIM configuration's file). */
static void path_platform_file_cycle(bool by_page)
{
    unsigned free0;
    unsigned room0;
    unsigned i;
    uint8_t bytes[200];

    printf("== %s storage, 1.0.0 path: a platform file made and dropped (eIM rollback basis)\n", by_page ? "page" : "sector");
    memset(bytes, 0x44, sizeof(bytes));
    EXPECT(fresh(by_page));
    EXPECT(profile());
    free0 = urdos_platform_free_pages(&live);
    room0 = urdos_platform_room_pages(&live);
    pages("fresh");
    for (i = 1u; i <= 8u; i++) {
        EXPECT(urdos_tx_begin(&live.tx));
        EXPECT(urdos_platform_file_resize(&live, URDOS_PLATFORM_FILE_EIM_ROLLBACK, sizeof(bytes)) == URDOS_PLATFORM_OK);
        EXPECT(urdos_platform_file_write(&live, URDOS_PLATFORM_FILE_EIM_ROLLBACK, 0u, bytes, sizeof(bytes)) == URDOS_PLATFORM_OK);
        EXPECT(urdos_tx_commit(&live.tx));
        EXPECT(urdos_tx_begin(&live.tx));
        EXPECT(urdos_platform_file_resize(&live, URDOS_PLATFORM_FILE_EIM_ROLLBACK, 0u) == URDOS_PLATFORM_OK);
        EXPECT(urdos_tx_commit(&live.tx));
        printf("  after round %u: free %u room %u\n", i, (unsigned)urdos_platform_free_pages(&live), (unsigned)urdos_platform_room_pages(&live));
        EXPECT(urdos_platform_free_pages(&live) == free0);
        EXPECT(urdos_platform_room_pages(&live) == room0);
    }
}

/* In the enabled profile: an EF made and written, then deleted (RFM CREATE FILE, DELETE FILE). */
static void path_profile_file_cycle(bool by_page)
{
    unsigned free0;
    unsigned room0;
    unsigned i;
    uint8_t bytes[200];

    printf("== %s storage, 1.0.0 path: an EF made and deleted in the profile (CREATE FILE, DELETE FILE)\n", by_page ? "page" : "sector");
    memset(bytes, 0x55, sizeof(bytes));
    EXPECT(fresh(by_page));
    EXPECT(profile());
    EXPECT(urdos_platform_profile_open(&live, 0u, &prof, prof_table, P_ROOM) == URDOS_PLATFORM_OK);
    EXPECT(urdos_fs_mount(&prof_fs, &prof.slice.storage) == URDOS_FS_OK);
    urdos_platform_profile_bind(&prof, &prof_fs);
    free0 = urdos_platform_free_pages(&live);
    room0 = urdos_platform_room_pages(&live);
    pages("fresh");
    for (i = 1u; i <= 8u; i++) {
        urdos_node ef;

        EXPECT(urdos_tx_begin(&live.tx));
        ef = make(&prof_fs, URDOS_FILE_EF_TRANSPARENT, 0x6F10u, urdos_fs_mf(&prof_fs), sizeof(bytes));
        EXPECT(ef != URDOS_NODE_NONE && urdos_fs_write(&prof_fs, ef, 0u, bytes, sizeof(bytes)));
        EXPECT(urdos_tx_commit(&live.tx));
        EXPECT(urdos_tx_begin(&live.tx));
        EXPECT(urdos_fs_delete(&prof_fs, urdos_fs_child(&prof_fs, urdos_fs_mf(&prof_fs), 0x6F10u)) == URDOS_FS_OK);
        EXPECT(urdos_tx_commit(&live.tx));
        printf("  after round %u: free %u room %u\n", i, (unsigned)urdos_platform_free_pages(&live), (unsigned)urdos_platform_room_pages(&live));
    }
    /* What ConfigureISDP reads for a new profile's room: after urdos_platform_reclaim, the fresh card's. */
    EXPECT(urdos_tx_begin(&live.tx));
    EXPECT(urdos_platform_reclaim(&live));
    EXPECT(urdos_tx_commit(&live.tx));
    pages("after urdos_platform_reclaim (ConfigureISDP)");
    EXPECT(urdos_platform_free_pages(&live) == free0);
    EXPECT(urdos_platform_room_pages(&live) == room0);
    urdos_platform_profile_close(&prof);
}

/* In the enabled profile: a growth refused for room (RESIZE FILE, SET DATA past what is left). */
static void path_profile_growth_refused(bool by_page)
{
    unsigned free0;
    unsigned room0;
    unsigned i;
    urdos_node ef;

    printf("== %s storage, 1.0.0 path: an EF's growth refused for room in the profile (RESIZE FILE)\n", by_page ? "page" : "sector");
    EXPECT(fresh(by_page));
    EXPECT(profile());
    EXPECT(urdos_platform_profile_open(&live, 0u, &prof, prof_table, P_ROOM) == URDOS_PLATFORM_OK);
    EXPECT(urdos_fs_mount(&prof_fs, &prof.slice.storage) == URDOS_FS_OK);
    urdos_platform_profile_bind(&prof, &prof_fs);
    ef = urdos_fs_child(&prof_fs, urdos_fs_mf(&prof_fs), 0x6F01u);
    free0 = urdos_platform_free_pages(&live);
    room0 = urdos_platform_room_pages(&live);
    pages("fresh");
    for (i = 1u; i <= 8u; i++) {
        urdos_fs_error e;

        EXPECT(urdos_tx_begin(&live.tx));
        e = urdos_fs_resize(&prof_fs, ef, 60000u);
        EXPECT(e == URDOS_FS_ERR_FULL);
        EXPECT(urdos_tx_commit(&live.tx));
        printf("  after refusal %u: free %u room %u\n", i, (unsigned)urdos_platform_free_pages(&live), (unsigned)urdos_platform_room_pages(&live));
        EXPECT(urdos_platform_free_pages(&live) == free0);
        EXPECT(urdos_platform_room_pages(&live) == room0);
    }
    urdos_platform_profile_close(&prof);
}

int main(void)
{
    static const uint32_t writes[] = { 0u, 100u, 600u };
    unsigned g;
    unsigned w;

    for (g = 0u; g < 2u; g++) {
        for (w = 0u; w < 3u; w++) {
            run(g == 0u, 0u, "slot 0", writes[w], true);
            run(g == 0u, URDOS_AREA_ISDA, "ISD-A", writes[w], true);
            run(g == 0u, 0u, "slot 0", writes[w], false);
            run(g == 0u, URDOS_AREA_ISDA, "ISD-A", writes[w], false);
        }
        path_profile_cycle(g == 0u);
        path_platform_file_cycle(g == 0u);
        path_profile_file_cycle(g == 0u);
        path_profile_growth_refused(g == 0u);
    }
    printf("%d failures\n", failures);
    return failures == 0 ? 0 : 1;
}
