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
 * urdos-mkimage <script> <image>
 *     Builds a card image from a provisioning script (ports/host/provision.c) and writes the
 *     bytes in use to a file. The image is what `urdos-host --image` loads.
 *
 * urdos-mkimage --package <profile package> <image>
 *     The same image through the card's own interpreter of a profile package (urdos/package.h):
 *     the package file is read as the card would get it, and what the interpreter answers is
 *     printed. No image is written for a package that is not installed.
 *
 * urdos-mkimage --list <image>
 *     Prints everything an image holds, one line each: files with attributes and content, PINs
 *     and PUKs with their values, the objects that are no files. For comparing two images.
 *
 * urdos-mkimage --add <flash file> <script> One more profile on the platform of a flash file
 *     urdos-mkimage --flash made, from a provisioning script without a seed line (the platform has
 *     the card's seed): the free slot with the lowest number, described by its EF.ICCID and
 *     disabled, for a card with Multiple Enabled Profiles (urdos-host --mep; register page UX-95).
 * urdos-mkimage --packages <flash file> Prints the load files a flash image holds (the loadfile
 *     lines of its script): the registry of loaded load files of the profile of slot 0 and of the
 *     ISD-A (the applet runtime's), each opened by the runtime's reader as the runtime will: its
 *     id, AID, version, owner, applets, methods, constant pool, size, place and associated domain.
 *
 * urdos-mkimage --platform <flash file>
 *     Prints what the platform of a flash file holds: its pages and whose they are, the room EUICCInfo2 answers, the
 *     platform's own file system (header, the units with a page, its files, PINs and objects as --list prints them) and
 *     each slot's record and areas. For comparing two cards after a run.
 *
 * urdos-mkimage --faults <flash file> Prints the card's life-cycle state and the
 *     countermeasure faults it counted: one line, "life-cycle <OPERATIONAL|TERMINATED|none>,
 *     faults <count>, limit <limit>"; exit 1 when the file does not open.
 *
 * urdos-mkimage --rules <image>
 *     Prints, per file of an image, what its access rule asks for READ, UPDATE, DEACTIVATE and
 *     ACTIVATE, as the card's own rule evaluation sees it: ALW, NEV, or the key references of
 *     which one alone is enough. A rule that needs several at once prints as SEVERAL.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "package.h"
#include "provision.h"
#include "urdos/access.h"
#include "urdos/applet_rt.h"
#include "urdos/lifecycle.h"
#include "flash.h"
#include "slot.h"
#include "storage.h"

static host_storage g_storage;
static host_slot g_slot;
static host_flash g_flash;
static urdos_fs g_fs;

/* Table 9.3 of TS 102 221 v18.4: the key references a rule can name. */
static const uint8_t KEYS[] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
                                0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E };

typedef struct {
    bool all;
    bool none;
    uint8_t only;
} key_set;

static bool in_set(void *ctx, uint8_t key_ref)
{
    const key_set *set = ctx;

    if (set->all) {
        return true;
    }
    return !set->none && key_ref == set->only;
}

static void print_path(urdos_node node)
{
    urdos_node chain[16];
    urdos_file_info info;
    uint8_t name[URDOS_DF_NAME_MAX];
    size_t depth = 0u;
    size_t i;

    while (node != URDOS_NODE_NONE && depth < 16u && urdos_fs_info(&g_fs, node, &info)) {
        chain[depth++] = node;
        node = info.parent;
    }
    while (depth > 0u) {
        depth--;
        if (!urdos_fs_info(&g_fs, chain[depth], &info)) {
            return;
        }
        if (info.kind == URDOS_FILE_ADF) {
            size_t len = urdos_fs_df_name(&g_fs, chain[depth], name);

            printf("ADF:");
            for (i = 0u; i < len; i++) {
                printf("%02X", name[i]);
            }
        } else {
            printf("%04X", info.fid);
        }
        if (depth > 0u) {
            printf("/");
        }
    }
}

static void print_condition(urdos_node node, uint8_t mode)
{
    key_set set = { false, true, 0u };
    bool first = true;
    size_t i;

    if (urdos_access_allowed(&g_fs, node, mode, 0u, in_set, &set)) {
        printf(" ALW");
        return;
    }
    set.all = true;
    set.none = false;
    if (!urdos_access_allowed(&g_fs, node, mode, 0u, in_set, &set)) {
        printf(" NEV");
        return;
    }
    set.all = false;
    printf(" ");
    for (i = 0u; i < sizeof(KEYS); i++) {
        set.only = KEYS[i];
        if (urdos_access_allowed(&g_fs, node, mode, 0u, in_set, &set)) {
            printf("%s%02X", first ? "" : "|", KEYS[i]);
            first = false;
        }
    }
    if (first) {
        printf("SEVERAL");
    }
}

static int rules(const char *image)
{
    static const char *const KIND[] = { "-", "mf", "df", "adf", "tr", "lf", "cy", "bt" };
    urdos_file_info info;
    urdos_node node;

    if (host_storage_load(&g_storage, image) != 0 || urdos_fs_mount(&g_fs, &g_storage.api) != URDOS_FS_OK) {
        fprintf(stderr, "urdos-mkimage: %s is no card image of this version\n", image);
        return 1;
    }
    for (node = 0u; node < g_fs.node_count; node++) {
        if (!urdos_fs_info(&g_fs, node, &info)) {
            continue;
        }
        print_path(node);
        printf(" %s%s", KIND[info.kind <= URDOS_FILE_EF_BER_TLV ? info.kind : 0], (info.flags & URDOS_FILE_LINK) != 0u ? "-link" : "");
        print_condition(node, URDOS_ACCESS_READ);
        print_condition(node, URDOS_ACCESS_UPDATE);
        print_condition(node, URDOS_ACCESS_DEACTIVATE);
        print_condition(node, URDOS_ACCESS_ACTIVATE);
        printf("\n");
    }
    return 0;
}

/*
 * One more profile on the mounted platform (host_slot_open), from a provisioning script whose seed is the platform's
 * already (no `seed` line): the free slot with the lowest number, the room of slot 0's profile, described by its
 * EF.ICCID (operational, no rule), made with the card and disabled. 0, or -1 with a message on `report`.
 */
static int slot_add(host_slot *slot, const char *script, FILE *report)
{
    urdos_platform *platform = &slot->platform;
    uint8_t iccid[URDOS_PROFILE_ICCID_LEN];
    uint8_t state = 0u;
    uint16_t room = 0u;
    uint16_t free_slot;
    urdos_fs fs;
    urdos_node file;

    /* The free slot with the lowest number; the room of slot 0's profile, the image's first. */
    for (free_slot = 0u; free_slot < platform->shape.slots; free_slot++) {
        uint8_t s;
        uint16_t r;

        if (!urdos_platform_profile_info(platform, free_slot, &s, &r)) {
            break;
        }
    }
    if (free_slot >= platform->shape.slots || !urdos_platform_profile_info(platform, 0u, &state, &room)) {
        fprintf(report, "the platform has no free slot, or no profile in slot 0 to take the room of\n");
        return -1;
    }
    memset(&slot->profile, 0, sizeof(slot->profile));
    if (!urdos_tx_begin(&platform->tx) || urdos_platform_profile_create(platform, free_slot, room) != URDOS_PLATFORM_OK ||
        !urdos_tx_commit(&platform->tx) ||
        urdos_platform_profile_open(platform, free_slot, &slot->profile, slot->profile_table, HOST_FLASH_LOGICAL_MAX) != URDOS_PLATFORM_OK) {
        fprintf(report, "the store did not take a profile in slot %u\n", (unsigned)free_slot);
        return -1;
    }
    /* From here every refusal closes the profile it opened (the INSTALLING slot is dropped at the next start). */
    if (host_provision(script, &fs, &slot->profile.slice.storage, report, platform) != 0) {
        urdos_platform_profile_close(&slot->profile);
        return -1;
    }
    file = urdos_fs_child(&fs, urdos_fs_mf(&fs), 0x2FE2u);
    if (!urdos_tx_begin(&platform->tx)) {
        urdos_platform_profile_close(&slot->profile);
        return -1;
    }
    /* EF.ICCID '2FE2' under the MF (TS 102 221 v18.4 clause 13.2); a profile without one is listed by its AID alone, as ports/host/slot.c lists slot 0's. */
    if (file == URDOS_NODE_NONE) {
        fprintf(report, "slot %u: no EF.ICCID, the profile is listed by its AID alone\n", (unsigned)free_slot);
    }
    /* Described by its EF.ICCID as host_slot_enable describes slot 0's (operational, no rule), made with the card, disabled. */
    if ((file != URDOS_NODE_NONE && urdos_fs_read(&fs, file, 0u, iccid, sizeof(iccid)) &&
         urdos_platform_profile_describe(platform, free_slot, iccid, 2u, 0u) != URDOS_PLATFORM_OK) ||
        urdos_platform_profile_preinstalled(platform, free_slot) != URDOS_PLATFORM_OK ||
        urdos_platform_profile_set_state(platform, free_slot, URDOS_PROFILE_DISABLED) != URDOS_PLATFORM_OK || !urdos_tx_commit(&platform->tx)) {
        urdos_tx_abort(&platform->tx);
        urdos_platform_profile_close(&slot->profile);
        fprintf(report, "the profile of slot %u was not described\n", (unsigned)free_slot);
        return -1;
    }
    fprintf(report, "slot %u: a disabled profile\n", (unsigned)free_slot);
    urdos_platform_profile_close(&slot->profile);
    return 0;
}

int main(int argc, char **argv)
{
    /* --slots <n> before --flash gives the platform's profile slots (slot.h, 16 unless given). */
    unsigned long slots = HOST_PLATFORM_SLOTS_DEFAULT;

    if (argc >= 3 && strcmp(argv[1], "--slots") == 0) {
        char *end = NULL;

        slots = strtoul(argv[2], &end, 10);
        if (end == argv[2] || *end != '\0' || slots < 2u || slots > HOST_PLATFORM_SLOTS_MAX || argc < 4 || strcmp(argv[3], "--flash") != 0) {
            fprintf(stderr, "urdos-mkimage: --slots <2 to %u> --flash <geometry> <script> <flash file> [<identity folder>]\n",
                    (unsigned)HOST_PLATFORM_SLOTS_MAX);
            return 2;
        }
        argc -= 2;
        argv += 2;
    }
    if (argc == 3 && strcmp(argv[1], "--rules") == 0) {
        return rules(argv[2]);
    }
    if (argc == 3 && strcmp(argv[1], "--list") == 0) {
        if (host_storage_load(&g_storage, argv[2]) != 0 || urdos_fs_mount(&g_fs, &g_storage.api) != URDOS_FS_OK) {
            fprintf(stderr, "urdos-mkimage: %s is no card image of this version\n", argv[2]);
            return 1;
        }
        host_list(&g_fs, stdout);
        return 0;
    }
    if (argc == 4 && strcmp(argv[1], "--package") == 0) {
        host_storage_init(&g_storage, HOST_STORAGE_MAX);
        if (host_package(argv[2], &g_fs, &g_storage.api, stderr) != 0) {
            return 1;
        }
        return host_storage_save(&g_storage, argv[3], urdos_fs_used(&g_fs)) == 0 ? 0 : 1;
    }
    if ((argc == 5 || argc == 6) && strcmp(argv[1], "--flash") == 0) {
        /*
         * The same card on a store in a flash file: --flash <page>:<erase unit>:<units>[:clear][:legacy]
         * <script> <flash file> [<identity folder>]. ":clear" writes the store without the workstation's test
         * cipher, for the Pico 2, which reads its store in clear until it is sealed. ":legacy" makes the
         * store in the format's version before 3 (urdos/store.h), for the card of a recording made before it.
         */
        unsigned page = 0u;
        unsigned long erase = 0u;
        unsigned long units = 0u;
        char rest[16] = { 0 };
        int fields = sscanf(argv[2], "%u:%lu:%lu:%15s", &page, &erase, &units, rest);
        bool clear = fields == 4 && (strcmp(rest, "clear") == 0 || strcmp(rest, "clear:legacy") == 0);
        bool legacy = fields == 4 && (strcmp(rest, "legacy") == 0 || strcmp(rest, "clear:legacy") == 0);
        int rc;

        if ((fields != 3 && !clear && !legacy) || page > 0xFFFFu || erase > 0xFFFFFFu || units > 0xFFFFu) {
            fprintf(stderr, "urdos-mkimage: a geometry is <page>:<erase unit>:<units>[:clear][:legacy] in bytes, such as 256:4096:64\n");
            return 2;
        }
        if ((legacy ? host_flash_create_legacy : host_flash_create)(&g_flash, argv[4], (uint16_t)page, (uint32_t)erase, (uint32_t)units,
                                                                    clear) != 0) {
            return 1;
        }
        {
            /* The card is the profile of slot 0 of a platform on the store. */
            const urdos_storage *place = host_slot_create(&g_slot, &g_flash, (uint16_t)slots);

            rc = (place == NULL) ? -1 : host_provision(argv[3], &g_fs, place, stderr, &g_slot.platform);
            if (rc == 0 && argc == 6 && host_slot_identity(&g_slot, argv[5]) != 0) {
                fprintf(stderr, "urdos-mkimage: the eUICC's identity was not written\n");
                rc = -1;
            }
            /* The IPAe's settings and the initial eIM configuration urdos-build put beside the identity. */
            if (rc == 0 && argc == 6 && host_slot_ipae(&g_slot, argv[5]) != 0) {
                fprintf(stderr, "urdos-mkimage: the IPAe's settings or the initial eIM configuration were not written\n");
                rc = -1;
            }
            /* The ISD-A's load files, once the identity has made the ISD-A: nothing for a script without one. */
            if (rc == 0 && host_provision_isda(argv[3], &g_slot.platform, stderr) != 0) {
                rc = -1;
            }
            if (rc == 0 && host_slot_enable(&g_slot, &g_fs) != 0) {
                fprintf(stderr, "urdos-mkimage: the profile was not enabled\n");
                rc = -1;
            }
        }
        fprintf(stderr, "%lu pages programmed, %lu units erased\n", g_flash.programs, g_flash.erases);
        host_flash_close(&g_flash);
        return rc == 0 ? 0 : 1;
    }
    if (argc == 4 && strcmp(argv[1], "--add") == 0) {
        /* --add <flash file> <script>, a second profile beside the first, disabled. */
        int rc;

        if (host_flash_open(&g_flash, argv[2]) != 0 || host_slot_open(&g_slot, &g_flash) != 0) {
            fprintf(stderr, "urdos-mkimage: %s does not mount\n", argv[2]);
            return 1;
        }
        rc = slot_add(&g_slot, argv[3], stderr);
        host_flash_close(&g_flash);
        return rc == 0 ? 0 : 1;
    }
    if (argc == 3 && strcmp(argv[1], "--faults") == 0) {
        uint16_t count = 0u;

        if (host_flash_open(&g_flash, argv[2]) != 0) {
            return 1;
        }
        if (g_flash.terminated) {
            printf("life-cycle TERMINATED, faults -, limit -\n");
            host_flash_close(&g_flash);
            return 0;
        }
        if (host_slot_open(&g_slot, &g_flash) != 0) {
            fprintf(stderr, "urdos-mkimage: %s does not mount\n", argv[2]);
            host_flash_close(&g_flash);
            return 1;
        }
        (void)urdos_applet_rt_fault_count(&g_slot.platform, &count, NULL);
        printf("life-cycle %s, faults %u, limit %u\n", g_flash.has_lc ? "OPERATIONAL" : "none", (unsigned)count,
               (unsigned)urdos_applet_rt_fault_limit(&g_slot.platform));
        host_flash_close(&g_flash);
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "--platform") == 0) {
        /*
         * What the platform of a flash file holds, for comparing two cards after a run: the pages and whose they
         * are, the room EUICCInfo2 answers, the platform's file system (its header, the units of its slice with
         * a page, every file, PIN and object as --list prints a profile's) and each slot's record and areas.
         */
        static const char *const OWNER[] = { "free", "boot", "platform", "profile", "none", "isd-a" };
        urdos_platform *p = &g_slot.platform;
        unsigned counts[6] = { 0u, 0u, 0u, 0u, 0u, 0u };
        uint16_t page;
        uint16_t u;
        uint16_t slot;

        if (host_flash_open(&g_flash, argv[2]) != 0 || host_slot_open(&g_slot, &g_flash) != 0) {
            fprintf(stderr, "urdos-mkimage: %s does not mount\n", argv[2]);
            return 1;
        }
        printf("unit %lu, pages %u, boot %u, free %u, room %u (%lu octets)\n", (unsigned long)p->unit, (unsigned)p->pages, (unsigned)p->boot,
               (unsigned)urdos_platform_free_pages(p), (unsigned)urdos_platform_room_pages(p),
               (unsigned long)urdos_platform_room_pages(p) * (unsigned long)p->unit);
        printf("shape room %u first %u nodes %u objects %u slots %u reserve %u\n", (unsigned)p->shape.room, (unsigned)p->shape.first,
               (unsigned)p->shape.nodes, (unsigned)p->shape.objects, (unsigned)p->shape.slots, (unsigned)p->shape.reserve);
        printf("platform fs: nodes %u of %u, pins %u, objects %u of %u, data_start %lu, data_used %lu, end %lu, size %lu, room %lu\n",
               (unsigned)p->fs.node_count, (unsigned)p->fs.node_capacity, (unsigned)p->fs.pin_count, (unsigned)p->fs.object_count,
               (unsigned)p->fs.object_capacity, (unsigned long)p->fs.data_start, (unsigned long)p->fs.data_used,
               (unsigned long)(p->fs.data_start + p->fs.data_used), (unsigned long)p->fs.storage->size, (unsigned long)urdos_fs_room(&p->fs));
        printf("platform slice units with a page:");
        for (u = 0u; u < p->slice.count; u++) {
            if (p->slice.pages[u] != URDOS_SLICE_HOLE) {
                printf(" %u", (unsigned)u);
            }
        }
        printf("\n");
        for (page = 0u; page < p->pages; page++) {
            urdos_page_owner o = urdos_platform_page_owner(p, page);

            counts[(unsigned)o < 6u ? (unsigned)o : 4u]++;
        }
        printf("pages:");
        for (u = 0u; u < 6u; u++) {
            printf(" %s %u", OWNER[u], counts[u]);
        }
        printf("\n");
        for (slot = 0u; slot < p->shape.slots; slot++) {
            uint8_t state = 0u;
            uint16_t room = 0u;
            unsigned k;

            if (!urdos_platform_profile_info(p, slot, &state, &room)) {
                continue;
            }
            printf("slot %u: state %u room %u", (unsigned)slot, (unsigned)state, (unsigned)room);
            for (k = 0u; k < URDOS_AREA_KINDS; k++) {
                uint16_t area_room = 0u;
                uint32_t extent = 0u;

                if (urdos_platform_area_info(p, slot, (urdos_area_kind)k, &area_room, &extent)) {
                    printf(", area %u room %u extent %lu", k, (unsigned)area_room, (unsigned long)extent);
                }
            }
            printf("\n");
        }
        printf("pin_start %lu, object_start %lu\n", (unsigned long)p->fs.pin_start, (unsigned long)p->fs.object_start);
        for (u = 0u; u < p->fs.node_count; u++) {
            urdos_file_info info;

            if (urdos_fs_info(&p->fs, (urdos_node)u, &info)) {
                printf("node %u: %04X kind %u body %lu size %lu\n", (unsigned)u, (unsigned)info.fid, (unsigned)info.kind,
                       (unsigned long)info.body, (unsigned long)info.size);
            } else {
                printf("node %u: free\n", (unsigned)u);
            }
        }
        {
            /* The tables (header, nodes, PINs, objects) by unit of the slice, in hex: a unit with no page reads 'FF'. */
            uint8_t raw[URDOS_SLICE_UNIT_MAX];
            uint32_t at;

            for (at = 0u; at < p->fs.data_start; at += p->unit) {
                uint32_t n = (p->fs.data_start - at < p->unit) ? p->fs.data_start - at : p->unit;
                uint32_t i;

                if (!p->fs.storage->read(p->fs.storage->ctx, at, raw, n)) {
                    printf("tables unit %lu: does not read\n", (unsigned long)(at / p->unit));
                    continue;
                }
                printf("tables unit %lu (%lu..%lu): ", (unsigned long)(at / p->unit), (unsigned long)at, (unsigned long)(at + n - 1u));
                for (i = 0u; i < n; i++) {
                    printf("%02X", raw[i]);
                }
                printf("\n");
            }
        }
        host_list(&p->fs, stdout);
        host_flash_close(&g_flash);
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "--packages") == 0) {
        /* The registry of loaded packages of the profile of slot 0 and of the ISD-A, read through the platform. */
        static const uint16_t OWNERS[2] = { 0u, URDOS_AREA_ISDA };
        static urdos_area look;
        static uint16_t table[URDOS_LOAD_FILE_AREA_ROOM];
        unsigned found = 0u;
        unsigned o;
        int rc = 0;

        if (host_flash_open(&g_flash, argv[2]) != 0 || host_slot_open(&g_slot, &g_flash) != 0) {
            fprintf(stderr, "urdos-mkimage: %s does not mount\n", argv[2]);
            return 1;
        }
        /* The areas of each owner (ports/host/slot.c makes the ISD-A's two with its key set; loadfile the profile's package area). */
        for (o = 0u; o < 2u; o++) {
            uint16_t rooms[URDOS_AREA_KINDS] = { 0u, 0u };
            uint32_t extent = 0u;
            bool any = false;
            unsigned k;

            for (k = 0u; k < URDOS_AREA_KINDS; k++) {
                any = urdos_platform_area_info(&g_slot.platform, OWNERS[o], (urdos_area_kind)k, &rooms[k], &extent) || any;
            }
            printf("areas of the %s: ", (OWNERS[o] == URDOS_AREA_ISDA) ? "ISD-A" : "profile");
            if (!any) {
                printf("none\n");
                continue;
            }
            printf("heap of %u units, package area of %u units\n", rooms[URDOS_AREA_HEAP], rooms[URDOS_AREA_PACKAGE]);
        }
        /* Every slot's areas (a profile a download installed has its own, its instances in its heap; none once deleted). */
        for (o = 0u; o < g_slot.platform.shape.slots; o++) {
            uint16_t rooms[URDOS_AREA_KINDS] = { 0u, 0u };
            uint32_t extent = 0u;
            bool any = false;
            unsigned k;

            for (k = 0u; k < URDOS_AREA_KINDS; k++) {
                any = urdos_platform_area_info(&g_slot.platform, (uint16_t)o, (urdos_area_kind)k, &rooms[k], &extent) || any;
            }
            if (any) {
                printf("areas of slot %u: heap of %u units, package area of %u units\n", o, rooms[URDOS_AREA_HEAP], rooms[URDOS_AREA_PACKAGE]);
            } else {
                printf("areas of slot %u: none\n", o);
            }
        }
        /* Every slot's registry (a profile a download installed has its own), then the ISD-A's. */
        for (o = 0u; o <= g_slot.platform.shape.slots; o++) {
            uint16_t owner = (o < g_slot.platform.shape.slots) ? (uint16_t)o : (uint16_t)URDOS_AREA_ISDA;
            bool opened = false;
            urdos_area *area = urdos_applet_rt_load_file_area(&g_slot.platform, owner, &look, table, URDOS_LOAD_FILE_AREA_ROOM, &opened);
            int count;
            uint8_t place;

            if (area == NULL) {
                continue;
            }
            count = urdos_applet_rt_load_file_count(area);
            if (count < 0) {
                printf("the %s registry of loaded packages does not read\n", (owner == URDOS_AREA_ISDA) ? "ISD-A's" : "profile's");
                rc = 1;
            }
            for (place = 0u; place < URDOS_LOAD_FILES_MAX && count > 0; place++) {
                urdos_load_file_record entry;
                urdos_load_file_about about;
                unsigned i;

                if (!urdos_applet_rt_load_file_at(area, place, &entry)) {
                    continue;
                }
                found++;
                if (!urdos_applet_rt_load_file_about(area, &entry, &about)) {
                    printf("package %u: does not open\n", entry.id);
                    rc = 1;
                    continue;
                }
                printf("package %u: AID ", entry.id);
                for (i = 0u; i < about.aid_len; i++) {
                    printf("%02X", about.aid[i]);
                }
                printf(" %u.%u owner %s, %u applets, %u methods, %u pool entries, %lu octets at %lu, associated with ", about.major, about.minor,
                       about.platform ? "ISD-A" : "profile", about.applets, about.methods, about.pool_entries,
                       (unsigned long)entry.size, (unsigned long)entry.at);
                for (i = 0u; i < entry.sd_aid_len; i++) {
                    printf("%02X", entry.sd_aid[i]);
                }
                for (i = 0u; i < entry.modules; i++) {
                    uint8_t aid[URDOS_APPLET_AID_MAX];
                    uint8_t aid_len = 0u;
                    unsigned k;

                    if (!urdos_applet_rt_load_file_module(area, &entry, (uint8_t)i, aid, &aid_len)) {
                        printf(", a module that does not read");
                        rc = 1;
                        break;
                    }
                    printf("%s", (i == 0u) ? ", modules " : " ");
                    for (k = 0u; k < aid_len; k++) {
                        printf("%02X", aid[k]);
                    }
                }
                printf("\n");
            }
            if (opened) {
                urdos_platform_area_close(&look);
            }
        }
        printf("%u packages\n", found);
        host_flash_close(&g_flash);
        return rc;
    }
    if (argc != 3) {
        fprintf(stderr, "usage: urdos-mkimage <provisioning script> <image file>\n"
                        "       urdos-mkimage [--slots <n>] --flash <page>:<erase unit>:<units> <provisioning script> <flash file> [<identity folder>]\n"
                        "       urdos-mkimage --package <profile package> <image file>\n"
                        "       urdos-mkimage --list <image file>\n"
                        "       urdos-mkimage --packages <flash file>\n"
                        "       urdos-mkimage --platform <flash file>\n"
                        "       urdos-mkimage --faults <flash file>\n"
                        "       urdos-mkimage --rules <image file>\n");
        return 2;
    }
    host_storage_init(&g_storage, HOST_STORAGE_MAX);
    if (host_provision(argv[1], &g_fs, &g_storage.api, stderr, NULL) != 0) {
        return 1;
    }
    return host_storage_save(&g_storage, argv[2], urdos_fs_used(&g_fs)) == 0 ? 0 : 1;
}
