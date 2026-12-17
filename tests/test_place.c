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
 * UrdOS tests: an installation into a place (urdos/package.h, urdos_install_begin_in_place). The small
 * profile of the tests is installed into the profile of a slot beside an enabled one, piece by piece with a transaction
 * a piece, on the store in both flash geometries, and is afterwards what the same package leaves when it is installed
 * the old way, as one transaction on a storage of its own. A package refused at its end, a store that is full, and the
 * power cut at every flash operation leave no profile, no page and no octet of it, and the profile beside it whole.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "flash_model.h"
#include "pkg_text.h"
#include "support.h"
#include "urdos/package.h"
#include "urdos/platform.h"
#include "urdos/store.h"

#define LOGICAL 80u
#define P_ROOM 24u
#define TARGET_ROOM 100u
#define NODES 64u
#define SECRETS 16u
#define OBJECTS 12u

static flash_model flash;
static urdos_store store;
static uint16_t map[2u * LOGICAL];
static urdos_platform platform;
static uint16_t platform_table[P_ROOM];
static uint8_t platform_bits[(LOGICAL + 7u) / 8u];
static const urdos_platform_shape SHAPE = { P_ROOM, 2u, 12u, 2u, 3u, 0u };
static urdos_profile beside;
static urdos_profile target;
static uint16_t beside_table[TARGET_ROOM];
static uint16_t target_table[TARGET_ROOM];
static urdos_fs beside_fs;
static urdos_fs target_fs;
static uint32_t unit;
static uint16_t beside_pages;

static uint8_t package[4096];
static size_t package_len;

/* The reference: the package installed as one transaction on a storage of its own. */
static uint8_t reference[TARGET_ROOM * 256u];
static uint8_t reference_shadow[sizeof(reference)];
static uint32_t reference_end;

static bool ref_read(void *ctx, uint32_t at, uint8_t *into, size_t len)
{
    (void)ctx;
    if (len > sizeof(reference) || at > sizeof(reference) - len) {
        return false;
    }
    memcpy(into, &reference[at], len);
    return true;
}

static bool ref_write(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    (void)ctx;
    if (len > sizeof(reference) || at > sizeof(reference) - len) {
        return false;
    }
    memcpy(&reference[at], data, len);
    return true;
}

static bool ref_begin(void *ctx)
{
    (void)ctx;
    memcpy(reference_shadow, reference, sizeof(reference));
    return true;
}

static bool ref_commit(void *ctx)
{
    (void)ctx;
    return true;
}

static void ref_abort(void *ctx)
{
    (void)ctx;
    memcpy(reference, reference_shadow, sizeof(reference));
}

static urdos_storage ref_storage;

static bool make_reference(const uint8_t *data, size_t len)
{
    static urdos_install install;
    urdos_fs fs;

    memset(&ref_storage, 0, sizeof(ref_storage));
    ref_storage.size = TARGET_ROOM * unit;
    ref_storage.read = ref_read;
    ref_storage.write = ref_write;
    ref_storage.begin = ref_begin;
    ref_storage.commit = ref_commit;
    ref_storage.abort = ref_abort;
    memset(reference, 0xFF, sizeof(reference));
    if (urdos_fs_format(&fs, &ref_storage, NODES, SECRETS, OBJECTS) != URDOS_FS_OK) {
        return false;
    }
    urdos_install_begin(&install, &fs);
    (void)urdos_install_feed(&install, data, len);
    if (!urdos_install_finish(&install)) {
        return false;
    }
    reference_end = fs.data_start + fs.data_used;
    return true;
}

static const urdos_storage *below(void)
{
    return urdos_store_storage(&store);
}

static urdos_platform_memory memory(void)
{
    urdos_platform_memory m = { platform_table, P_ROOM, platform_bits, (uint16_t)sizeof(platform_bits) };

    return m;
}

/* How often 12 octets of the IMSI file's content as the small profile has it are on the storage below: the profile's mark. */
static unsigned marks(void)
{
    static uint8_t all[LOGICAL * 256u];
    static const uint8_t mark[] = { 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38 }; /* PUK 1 of the small profile */
    uint32_t size = below()->size;
    uint32_t at;
    unsigned found = 0u;

    if (size > sizeof(all) || !below()->read(below()->ctx, 0u, all, size)) {
        return 9999u;
    }
    for (at = 0u; at + sizeof(mark) <= size; at++) {
        found += (memcmp(&all[at], mark, sizeof(mark)) == 0) ? 1u : 0u;
    }
    return found;
}

/* A store, a platform, and an enabled profile in slot 0 with a file of its own. */
static bool a_card(bool by_page)
{
    urdos_platform_memory m = memory();
    urdos_file_spec spec;
    urdos_node mf = URDOS_NODE_NONE;
    urdos_node file = URDOS_NODE_NONE;
    uint8_t bytes[100];

    flash_model_init(&flash, by_page ? 200u * 256u : 15u * 4096u, 256u, by_page ? 256u : 4096u);
    if (urdos_store_format(&store, &flash.api, map, LOGICAL) != URDOS_STORE_OK) {
        return false;
    }
    unit = below()->size / LOGICAL;
    memset(&beside, 0, sizeof(beside));
    memset(&target, 0, sizeof(target));
    if (urdos_platform_format(&platform, below(), unit, &SHAPE, &m) != URDOS_PLATFORM_OK || !urdos_tx_begin(&platform.tx) ||
        urdos_platform_profile_create(&platform, 0u, 20u) != URDOS_PLATFORM_OK ||
        urdos_platform_profile_open(&platform, 0u, &beside, beside_table, TARGET_ROOM) != URDOS_PLATFORM_OK ||
        urdos_fs_format(&beside_fs, &beside.slice.storage, 8u, 2u, 1u) != URDOS_FS_OK) {
        return false;
    }
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_MF;
    spec.fid = 0x3F00u;
    spec.parent = URDOS_NODE_NONE;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.sfi_mode = URDOS_SFI_NONE;
    spec.link = URDOS_NODE_NONE;
    if (urdos_fs_create(&beside_fs, &spec, &mf) != URDOS_FS_OK) {
        return false;
    }
    spec.kind = URDOS_FILE_EF_TRANSPARENT;
    spec.fid = 0x2F77u;
    spec.parent = mf;
    spec.size = sizeof(bytes);
    memset(bytes, 0xB5, sizeof(bytes));
    if (urdos_fs_create(&beside_fs, &spec, &file) != URDOS_FS_OK || !urdos_fs_write(&beside_fs, file, 0u, bytes, sizeof(bytes)) ||
        urdos_platform_profile_set_state(&platform, 0u, URDOS_PROFILE_ENABLED) != URDOS_PLATFORM_OK || !urdos_tx_commit(&platform.tx)) {
        return false;
    }
    beside_pages = urdos_slice_taken(&beside.slice);
    return true;
}

static bool beside_whole(void)
{
    urdos_node file;
    uint8_t got[100];
    unsigned i;

    if (!beside.open && (urdos_platform_profile_open(&platform, 0u, &beside, beside_table, TARGET_ROOM) != URDOS_PLATFORM_OK)) {
        return false;
    }
    if (urdos_fs_mount(&beside_fs, &beside.slice.storage) != URDOS_FS_OK) {
        return false;
    }
    file = urdos_fs_child(&beside_fs, urdos_fs_mf(&beside_fs), 0x2F77u);
    if (file == URDOS_NODE_NONE || !urdos_fs_read(&beside_fs, file, 0u, got, sizeof(got))) {
        return false;
    }
    for (i = 0u; i < sizeof(got); i++) {
        if (got[i] != 0xB5u) {
            return false;
        }
    }
    return true;
}

typedef enum { DONE_INSTALLED, DONE_REFUSED, DONE_BROKEN } done;

/*
 * The package into slot 1, `piece` octets a transaction: the record and the empty file system first, then the pieces,
 * and with the last one the finish and the record's new state. On a refusal the profile is dropped in the same
 * transaction. BROKEN: a transaction did not hold (the power went, in these tests).
 */
static done install_in_place(const uint8_t *data, size_t len, size_t piece, uint16_t room, urdos_install_report *report)
{
    static urdos_install install;
    size_t at = 0u;
    bool goes_on = true;

    if (!urdos_tx_begin(&platform.tx) || urdos_platform_profile_create(&platform, 1u, room) != URDOS_PLATFORM_OK ||
        urdos_platform_profile_open(&platform, 1u, &target, target_table, TARGET_ROOM) != URDOS_PLATFORM_OK ||
        urdos_fs_format(&target_fs, &target.slice.storage, NODES, SECRETS, OBJECTS) != URDOS_FS_OK || !urdos_tx_commit(&platform.tx)) {
        return DONE_BROKEN;
    }
    urdos_platform_profile_bind(&target, &target_fs);
    urdos_install_begin_in_place(&install, &target_fs);
    while (goes_on) {
        size_t take = (piece > len - at) ? len - at : piece;
        bool last = at + take == len;

        if (!urdos_tx_begin(&platform.tx)) {
            return DONE_BROKEN;
        }
        goes_on = urdos_install_feed(&install, &data[at], take);
        at += take;
        if (goes_on && last) {
            goes_on = false;
            if (urdos_install_finish(&install)) {
                *report = *urdos_install_result(&install);
                if (urdos_platform_profile_set_state(&platform, 1u, URDOS_PROFILE_DISABLED) != URDOS_PLATFORM_OK || !urdos_tx_commit(&platform.tx)) {
                    return DONE_BROKEN;
                }
                return DONE_INSTALLED;
            }
        }
        if (!goes_on) {
            /* Refused: nothing of it stays, and that is decided in this transaction. */
            *report = *urdos_install_result(&install);
            if (urdos_platform_profile_delete(&target) != URDOS_PLATFORM_OK || !urdos_tx_commit(&platform.tx)) {
                return DONE_BROKEN;
            }
            return DONE_REFUSED;
        }
        if (!urdos_tx_commit(&platform.tx)) {
            return DONE_BROKEN;
        }
    }
    return DONE_BROKEN;
}

/* The profile of slot 1 is the reference, octet for octet up to the end of its content, and its record says `state`. */
static bool target_is_reference(uint8_t state)
{
    static uint8_t got[sizeof(reference)];
    uint8_t is = 0u;
    uint16_t room = 0u;

    if (!urdos_platform_profile_info(&platform, 1u, &is, &room) || is != state) {
        return false;
    }
    if (!target.open && urdos_platform_profile_open(&platform, 1u, &target, target_table, TARGET_ROOM) != URDOS_PLATFORM_OK) {
        return false;
    }
    if (urdos_fs_mount(&target_fs, &target.slice.storage) != URDOS_FS_OK || target_fs.data_start + target_fs.data_used != reference_end ||
        !target.slice.storage.read(target.slice.storage.ctx, 0u, got, reference_end)) {
        return false;
    }
    return memcmp(got, reference, reference_end) == 0;
}

/* The pages that are a profile's. */
static uint16_t profile_pages(void)
{
    uint16_t page;
    uint16_t n = 0u;

    for (page = 0u; page < platform.pages; page++) {
        n = (uint16_t)(n + ((urdos_platform_page_owner(&platform, page) == URDOS_PAGE_PROFILE) ? 1u : 0u));
    }
    return n;
}

/*
 * No record, no page that is a profile's beyond the other profile's, no octet of its content. (The free pages are not
 * all back: the platform's own file system keeps the page its table's file was in until room is asked for, as any
 * deletion leaves a gap, so at most that one is missing.)
 */
static bool nothing_of_it(uint16_t free_before, unsigned marks_before)
{
    uint8_t state = 0u;
    uint16_t room = 0u;

    return !urdos_platform_profile_info(&platform, 1u, &state, &room) && profile_pages() == beside_pages &&
           urdos_platform_free_pages(&platform) + 2u >= free_before && urdos_platform_free_pages(&platform) <= free_before &&
           marks() == marks_before && beside_whole();
}

static bool power_on(void)
{
    urdos_platform_memory m = memory();
    uint16_t dropped = 0u;

    flash_model_power_on(&flash);
    memset(&beside, 0, sizeof(beside));
    memset(&target, 0, sizeof(target));
    return urdos_store_mount(&store, &flash.api, map, LOGICAL) == URDOS_STORE_OK &&
           urdos_platform_mount(&platform, below(), unit, &m) == URDOS_PLATFORM_OK && urdos_tx_begin(&platform.tx) &&
           urdos_platform_recover(&platform, &dropped) == URDOS_PLATFORM_OK && urdos_tx_commit(&platform.tx);
}

static void test_one(bool by_page)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    static const size_t pieces[] = { 1u, 7u, 120u, 255u, 100000u };
    urdos_install_report report;
    uint16_t free_before;
    unsigned marks_before;
    uint16_t dropped = 0u;
    unsigned i;
    unsigned long k;
    unsigned before = 0u;
    unsigned after = 0u;
    unsigned style;
    bool whole = false;
    const char *name = by_page ? "page" : "sector";

    /* Whatever the pieces: the reference, and the profile beside it whole. */
    for (i = 0u; i < sizeof(pieces) / sizeof(pieces[0]); i++) {
        CHECK(a_card(by_page));
        CHECK(make_reference(package, package_len));
        free_before = urdos_platform_free_pages(&platform);
        CHECK_EQ_U(install_in_place(package, package_len, pieces[i], TARGET_ROOM, &report), DONE_INSTALLED);
        CHECK(report.installed && !report.aborted && target_is_reference(URDOS_PROFILE_DISABLED) && beside_whole());
        CHECK(urdos_platform_free_pages(&platform) < free_before);
        /* Nothing is "installing" any more: a recovery drops nothing; and after a power cycle the profile is there. */
        CHECK(urdos_tx_begin(&platform.tx) && urdos_platform_recover(&platform, &dropped) == URDOS_PLATFORM_OK && dropped == 0u &&
              urdos_tx_commit(&platform.tx));
        CHECK(power_on() && target_is_reference(URDOS_PROFILE_DISABLED) && beside_whole());
    }

    /* Refused at its end (the end element is missing), and in its middle (an element cut short): nothing of it stays. */
    {
        static uint8_t bad[sizeof(package)];
        size_t cuts[2];

        cuts[0] = package_len - 9u;  /* the end element gone: PKG_SMALL_END is 9 octets */
        cuts[1] = package_len / 2u;
        for (i = 0u; i < 2u; i++) {
            CHECK(a_card(by_page));
            free_before = urdos_platform_free_pages(&platform);
            marks_before = marks();
            memcpy(bad, package, cuts[i]);
            CHECK_EQ_U(install_in_place(bad, cuts[i], 120u, TARGET_ROOM, &report), DONE_REFUSED);
            CHECK(report.aborted && !report.installed && nothing_of_it(free_before, marks_before));
            /* The slot takes the package afterwards. */
            CHECK_EQ_U(install_in_place(package, package_len, 120u, TARGET_ROOM, &report), DONE_INSTALLED);
            CHECK(target_is_reference(URDOS_PROFILE_DISABLED));
        }
    }

    /* A room too small for it: refused by the file system's own end, and nothing of it stays. */
    CHECK(a_card(by_page));
    free_before = urdos_platform_free_pages(&platform);
    marks_before = marks();
    CHECK_EQ_U(install_in_place(package, package_len, 120u, 14u, &report), DONE_REFUSED);
    CHECK(report.aborted && nothing_of_it(free_before, marks_before));

    /* An installation left "installing" without a cut (the caller went away): the recovery drops it, and only it. */
    CHECK(a_card(by_page));
    free_before = urdos_platform_free_pages(&platform);
    marks_before = marks();
    CHECK(urdos_tx_begin(&platform.tx) && urdos_platform_profile_create(&platform, 1u, TARGET_ROOM) == URDOS_PLATFORM_OK &&
          urdos_platform_profile_open(&platform, 1u, &target, target_table, TARGET_ROOM) == URDOS_PLATFORM_OK &&
          urdos_fs_format(&target_fs, &target.slice.storage, NODES, SECRETS, OBJECTS) == URDOS_FS_OK);
    {
        static urdos_install install;

        urdos_install_begin_in_place(&install, &target_fs);
        CHECK(urdos_install_feed(&install, package, package_len / 2u) && urdos_tx_commit(&platform.tx));
    }
    CHECK(marks() > marks_before);
    /* While it is open it is somebody's work in progress and stays; a drop by slot is refused for it too. */
    CHECK(urdos_tx_begin(&platform.tx) && urdos_platform_recover(&platform, &dropped) == URDOS_PLATFORM_OK && dropped == 0u);
    CHECK_EQ_U(urdos_platform_profile_drop(&platform, 1u), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_platform_profile_drop(&platform, 3u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_profile_drop(&platform, 2u), URDOS_PLATFORM_ERR_STATE);
    CHECK(urdos_tx_commit(&platform.tx));
    urdos_platform_profile_close(&target);
    CHECK_EQ_U(urdos_platform_recover(&platform, &dropped), URDOS_PLATFORM_ERR_STATE); /* outside a transaction */
    CHECK_EQ_U(urdos_platform_profile_drop(&platform, 1u), URDOS_PLATFORM_ERR_STATE);
    CHECK(urdos_tx_begin(&platform.tx) && urdos_platform_recover(&platform, &dropped) == URDOS_PLATFORM_OK && dropped == 1u &&
          urdos_tx_commit(&platform.tx));
    CHECK(nothing_of_it(free_before, marks_before));
    /* The enabled profile is nobody's to drop by recovery, and a disabled one neither. */
    CHECK_EQ_U(install_in_place(package, package_len, 255u, TARGET_ROOM, &report), DONE_INSTALLED);
    urdos_platform_profile_close(&target);
    urdos_platform_profile_close(&beside);
    CHECK(urdos_tx_begin(&platform.tx) && urdos_platform_recover(&platform, &dropped) == URDOS_PLATFORM_OK && dropped == 0u &&
          urdos_tx_commit(&platform.tx));
    CHECK(target_is_reference(URDOS_PROFILE_DISABLED) && beside_whole());
    /* A drop by slot of the disabled one: gone as a deletion makes it gone. */
    urdos_platform_profile_close(&target);
    CHECK(urdos_tx_begin(&platform.tx) && urdos_platform_profile_drop(&platform, 1u) == URDOS_PLATFORM_OK && urdos_tx_commit(&platform.tx));
    CHECK(nothing_of_it(free_before, marks_before));

    /* The power cut at every flash operation of an installation: afterwards the profile is whole, or there is nothing of it. */
    CHECK(a_card(by_page));
    CHECK(make_reference(package, package_len));
    free_before = urdos_platform_free_pages(&platform);
    marks_before = marks();
    memcpy(image, flash.bytes, flash.api.size);
    for (k = 1u; k < 4000u && !whole; k++) {
        for (style = 0u; style < 3u; style++) {
            done d;
            uint8_t state = 0u;
            uint16_t room = 0u;

            memcpy(flash.bytes, image, flash.api.size);
            if (!power_on()) {
                CHECK(false);
                return;
            }
            flash.cut_at = flash.ops + k;
            flash.style = styles[style];
            d = install_in_place(package, package_len, 255u, TARGET_ROOM, &report);
            whole = d == DONE_INSTALLED && !flash.dead;
            if (d != DONE_INSTALLED && !flash.dead) {
                /* Nothing cut it: the installation itself is wrong, and no number of cuts will say more. */
                CHECK(false);
                printf("  place, %s store: an installation that no cut reached did not end installed (operation %lu)\n", name, k);
                return;
            }
            if (!power_on()) {
                CHECK(false);
                printf("  place, %s store: after a cut at operation %lu (style %u) nothing mounts\n", name, k, style);
                return;
            }
            if (urdos_platform_profile_info(&platform, 1u, &state, &room)) {
                if (!target_is_reference(URDOS_PROFILE_DISABLED) || !beside_whole()) {
                    CHECK(false);
                    printf("  place, %s store: after a cut at operation %lu (style %u) a profile that is not the package's\n", name, k, style);
                    return;
                }
                after++;
            } else {
                if (d == DONE_INSTALLED || !nothing_of_it(free_before, marks_before)) {
                    CHECK(false);
                    printf("  place, %s store: after a cut at operation %lu (style %u) something of the profile is left, or it was told installed\n",
                           name, k, style);
                    return;
                }
                before++;
            }
            CHECK(!flash.violation);
        }
    }
    CHECK(whole && before > 0u && after > 0u);
    printf("place, %s store: the small profile installed in pieces of 255 octets, the power cut at flash operations up to %lu in 3 styles: "
           "%u times nothing of it, %u times the whole profile\n", name, k - 1u, before, after);
}

void test_place(void)
{
    package_len = pkg_text(PKG_SMALL, package, sizeof(package));
    CHECK(package_len > 200u);
    test_one(true);
    test_one(false);
}
