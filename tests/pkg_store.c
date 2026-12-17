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
 * UrdOS tests: a profile package installed on the store, with a refusal and with the power cut.
 *
 * Usage: urdos-pkgstore <package> <page|sector> [every]
 *
 * An installation is one transaction of the store: a profile is on the card whole or
 * not at all. This tool holds the card's code to that on the flash model of the store's
 * own tests, which forgives nothing, with the erase unit of one page or of sixteen:
 *
 *   - The package is installed into an empty file system on the store. What the store holds
 *     before, and what it holds after a new start from the flash, are kept as the two states
 *     that may ever be seen.
 *   - A package the card refuses: the file system in memory has to be the empty one again, and
 *     so has the store, read as it stands and read after a new start from the flash.
 *   - A package the card installs: the installation is run again once for every operation of
 *     the flash it took (or every n-th, with the third argument; 0 for none), with the power
 *     cut during that operation in three ways (the operation not begun, complete with only its
 *     end not reported, any part of it done). After each cut the store and the file system are
 *     started from the flash. The store has to hold the state before or the state after, byte
 *     for byte, and an installation that said it was done has to be there. After every eighth
 *     cut that left nothing, and after each of the last sixteen operations, the same package
 *     is installed again and has to give the state after: the card goes on.
 *
 * tests/test_package_install.py runs it on copies of the GSMA test profile.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "flash_model.h"
#include "urdos/package.h"
#include "urdos/store.h"

/* As the workstation tool makes a card (ports/host/package.c). */
#define PACKAGE_FILES 768u
#define PACKAGE_OBJECTS 32u
#define PACKAGE_PIECE 1020u
#define LOGICAL_PAGES_MAX 512u
#define LOGICAL_BYTES_MAX (LOGICAL_PAGES_MAX * 240u)

static flash_model flash;
static flash_model flash_before;
static urdos_store store;
static uint16_t map[2u * LOGICAL_PAGES_MAX];
static uint16_t logical_pages;
static urdos_fs fs;
static urdos_install install;
static uint8_t package[1u << 20];
static size_t package_len;
static uint8_t before[LOGICAL_BYTES_MAX];
static uint8_t after[LOGICAL_BYTES_MAX];
static uint8_t now[LOGICAL_BYTES_MAX];
static uint32_t logical_bytes;

static bool start_from_flash(void)
{
    flash_model_power_on(&flash);
    return urdos_store_mount(&store, &flash.api, map, logical_pages) == URDOS_STORE_OK &&
           urdos_fs_mount(&fs, urdos_store_storage(&store)) == URDOS_FS_OK;
}

static bool read_all(uint8_t *into)
{
    return urdos_store_read(&store, 0u, into, logical_bytes);
}

/* True when the card says the profile is installed. */
static bool install_package(void)
{
    size_t at;

    urdos_install_begin(&install, &fs);
    for (at = 0; at < package_len; at += PACKAGE_PIECE) {
        if (!urdos_install_feed(&install, &package[at], (package_len - at < PACKAGE_PIECE) ? package_len - at : PACKAGE_PIECE)) {
            break;
        }
    }
    return urdos_install_finish(&install);
}

static void print_statuses(void)
{
    const urdos_install_report *report = urdos_install_result(&install);

    for (unsigned i = 0; i < report->count; i++) {
        const urdos_pe_status *entry = &report->status[i];

        printf("status %u", (unsigned)entry->status);
        if (entry->identified) {
            printf(" identification %u", (unsigned)entry->identification);
        }
        if (entry->with_offset) {
            printf(" offset %lu", (unsigned long)entry->offset);
        }
        printf("\n");
    }
}

int main(int argc, char **argv)
{
    static const cut_style STYLES[] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned long operations, every, cuts = 0, left_before = 0, left_after = 0, left_other = 0, again = 0, again_good = 0, said_done_and_gone = 0;
    unsigned long first_after[3] = { 0, 0, 0 }, before_past_first_after = 0, no_start = 0;
    uint32_t erase_unit;
    bool installed, failed = false;
    FILE *file;

    if (argc < 3 || argc > 4 || (strcmp(argv[2], "page") != 0 && strcmp(argv[2], "sector") != 0)) {
        fprintf(stderr, "usage: urdos-pkgstore <package> <page|sector> [every]\n");
        return 2;
    }
    erase_unit = (strcmp(argv[2], "page") == 0) ? 256u : 4096u;
    every = (argc == 4) ? strtoul(argv[3], NULL, 10) : 1u;
    file = fopen(argv[1], "rb");
    if (file == NULL) {
        fprintf(stderr, "urdos-pkgstore: cannot open %s\n", argv[1]);
        return 2;
    }
    package_len = fread(package, 1, sizeof(package), file);
    (void)fclose(file);

    /* An empty card on the store. */
    flash_model_init(&flash, FLASH_MODEL_BYTES, 256u, erase_unit);
    logical_pages = urdos_store_max_logical_pages(&flash.api);
    if (logical_pages > LOGICAL_PAGES_MAX) {
        logical_pages = LOGICAL_PAGES_MAX;
    }
    if (logical_pages == 0u || urdos_store_format(&store, &flash.api, map, logical_pages) != URDOS_STORE_OK ||
        urdos_fs_format(&fs, urdos_store_storage(&store), PACKAGE_FILES, URDOS_PIN_SLOTS, PACKAGE_OBJECTS) != URDOS_FS_OK) {
        fprintf(stderr, "urdos-pkgstore: no store with a file system on a flash of %u bytes\n", (unsigned)FLASH_MODEL_BYTES);
        return 2;
    }
    logical_bytes = urdos_store_size(&store);
    if (!start_from_flash() || !read_all(before)) {
        fprintf(stderr, "urdos-pkgstore: the empty card does not start\n");
        return 2;
    }
    printf("store: a flash of %u bytes, erase unit %u, %u logical pages, %lu bytes for the file system\n", (unsigned)FLASH_MODEL_BYTES,
           (unsigned)erase_unit, (unsigned)logical_pages, (unsigned long)logical_bytes);
    printf("empty: files %u pins %u objects %u\n", (unsigned)fs.node_count, (unsigned)fs.pin_count, (unsigned)fs.object_count);
    flash_before = flash;

    /* The installation with the power on throughout. */
    installed = install_package();
    operations = flash.ops;
    print_statuses();
    printf("installed: %s; %lu operations of the flash (%lu pages programmed, %lu units erased)\n", installed ? "yes" : "no", operations,
           flash.programs - flash_before.programs, flash.erases - flash_before.erases);

    if (!installed) {
        bool memory_empty = fs.node_count == 0u && fs.pin_count == 0u && fs.object_count == 0u;
        bool store_same = read_all(now) && memcmp(now, before, logical_bytes) == 0;
        bool starts = start_from_flash();
        bool flash_same = starts && read_all(now) && memcmp(now, before, logical_bytes) == 0;

        printf("refused, in memory: files %u pins %u objects %u\n", (unsigned)fs.node_count, (unsigned)fs.pin_count, (unsigned)fs.object_count);
        printf("refused, the store as it stands: %s\n", store_same ? "as before the installation" : "CHANGED");
        printf("refused, after a new start from the flash: %s; files %u pins %u objects %u\n",
               !starts ? "DOES NOT START" : flash_same ? "as before the installation" : "CHANGED", (unsigned)fs.node_count, (unsigned)fs.pin_count,
               (unsigned)fs.object_count);
        printf("flash rules broken: %s\n", flash.violation ? "YES" : "no");
        return (memory_empty && store_same && flash_same && !flash.violation) ? 0 : 1;
    }

    {
        unsigned files = fs.node_count, pins = fs.pin_count, objects = fs.object_count;

        if (!read_all(now) || !start_from_flash() || !read_all(after) || memcmp(now, after, logical_bytes) != 0) {
            printf("installed, after a new start from the flash: NOT what the card held\n");
            return 1;
        }
        if (memcmp(after, before, logical_bytes) == 0 || fs.node_count != files || fs.pin_count != pins || fs.object_count != objects) {
            printf("installed, after a new start from the flash: NOT the profile\n");
            return 1;
        }
        printf("installed, after a new start from the flash: files %u pins %u objects %u\n", files, pins, objects);
    }
    if (flash.violation) {
        printf("flash rules broken: YES\n");
        return 1;
    }
    if (every == 0u) {
        printf("flash rules broken: no\n");
        return 0;
    }

    for (unsigned long at = 1u; at <= operations; at += every) {
        for (unsigned s = 0; s < 3u; s++) {
            bool said_done;
            bool is_before, is_after;

            flash = flash_before;
            flash.rng ^= (uint32_t)(at * 2654435761u) ^ (uint32_t)(s << 28);
            if (flash.rng == 0u) {
                flash.rng = 1u;
            }
            if (!start_from_flash()) {
                no_start++;
                continue;
            }
            flash.cut_at = at;
            flash.style = STYLES[s];
            said_done = install_package();
            cuts++;
            if (flash.violation) {
                failed = true;
            }
            if (!start_from_flash() || !read_all(now)) {
                no_start++;
                continue;
            }
            is_before = memcmp(now, before, logical_bytes) == 0;
            is_after = memcmp(now, after, logical_bytes) == 0;
            if (is_after) {
                left_after++;
                if (first_after[s] == 0u) {
                    first_after[s] = at;
                }
            } else if (is_before) {
                left_before++;
                if (said_done) {
                    said_done_and_gone++;
                }
                if (first_after[s] != 0u) {
                    before_past_first_after++;
                }
                /* The card goes on: the same package again, with the power on. */
                if (at % 8u == 1u || at + 16u > operations) {
                    again++;
                    if (install_package() && start_from_flash() && read_all(now) && memcmp(now, after, logical_bytes) == 0) {
                        again_good++;
                    }
                }
            } else {
                left_other++;
            }
            if (flash.violation) {
                failed = true;
            }
        }
    }
    printf("cuts: %lu (every %lu of %lu operations, three ways each); nothing of the profile: %lu; the whole profile: %lu; anything else: %lu; "
           "no start: %lu\n",
           cuts, every, operations, left_before, left_after, left_other, no_start);
    printf("installed again after a cut that left nothing: %lu of %lu tried\n", again_good, again);
    printf("said installed and was not there after the cut: %lu\n", said_done_and_gone);
    printf("the profile is there from operation: %lu (not begun), %lu (complete, end not reported), %lu (any part); nothing after that point: %lu\n",
           first_after[0], first_after[1], first_after[2], before_past_first_after);
    printf("flash rules broken: %s\n", (failed || flash.violation) ? "YES" : "no");
    /* With every operation cut, the one that completes the commit is among them: the profile has to show once at least. */
    return (left_other == 0u && no_start == 0u && again_good == again && again > 0u && said_done_and_gone == 0u && before_past_first_after == 0u &&
            !failed && left_before > 0u && (every != 1u || left_after > 0u))
               ? 0
               : 1;
}
