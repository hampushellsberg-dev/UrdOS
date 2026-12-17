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

/* UrdOS on the workstation: a card image from a profile package, and a listing of an image (package.h). */
#include "package.h"

#include "os.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "urdos/ara.h"
#include "urdos/package.h"
#include "urdos/random.h"
#include "urdos/tx.h"

/* Room for a profile with every file the built templates describe, and as many PINs and objects as a file system takes. */
#define PACKAGE_FILES 768u
#define PACKAGE_SECRETS URDOS_PIN_SLOTS
#define PACKAGE_OBJECTS 32u
/* The size of a segment of a bound profile package (SGP.22 v2.5 clause 2.5.3): the pieces a card gets a package in. */
#define PACKAGE_PIECE 1020u

int host_package(const char *package_path, urdos_fs *fs, const urdos_storage *storage, FILE *report)
{
    static urdos_install install;
    static uint8_t piece[PACKAGE_PIECE];
    static uint8_t ara_scratch[URDOS_ARA_SCRATCH];
    const urdos_install_report *result;
    urdos_object_info seed_info = { URDOS_OBJECT_SEED, 0u, 0u, 0u, URDOS_RANDOM_SEED_LEN };
    uint8_t seed[URDOS_RANDOM_SEED_LEN];
    FILE *file = fopen(package_path, "rb");
    urdos_tx tx;
    size_t got;
    bool installed;

    if (file == NULL) {
        fprintf(report, "urdos: cannot open %s\n", package_path);
        return -1;
    }
    if (urdos_fs_format(fs, storage, PACKAGE_FILES, PACKAGE_SECRETS, PACKAGE_OBJECTS) != URDOS_FS_OK) {
        fprintf(report, "urdos: the storage does not take a file system for %u files\n", PACKAGE_FILES);
        (void)fclose(file);
        return -1;
    }
    urdos_install_begin(&install, fs);
    /* An instance of the resident ARA keeps its processData's rules. */
    install.ara_scratch = ara_scratch;
    while ((got = fread(piece, 1, sizeof(piece), file)) > 0u) {
        if (!urdos_install_feed(&install, piece, got)) {
            break;
        }
    }
    (void)fclose(file);
    installed = urdos_install_finish(&install);
    result = urdos_install_result(&install);
    for (unsigned i = 0; i < result->count; i++) {
        const urdos_pe_status *entry = &result->status[i];

        fprintf(report, "status %u", (unsigned)entry->status);
        if (entry->identified) {
            fprintf(report, " identification %u", (unsigned)entry->identification);
        }
        if (entry->with_additional) {
            fprintf(report, " additional-information %u", (unsigned)entry->additional);
        }
        if (entry->with_offset) {
            fprintf(report, " offset %lu", (unsigned long)entry->offset);
        }
        fprintf(report, "\n");
    }
    fprintf(report, "%s%s\n", installed ? "installed" : "not installed", (result->warnings_dropped != 0u) ? "; more warnings than the answer keeps" : "");
    if (!installed) {
        return -1;
    }
    /* The card's seed: its own, not the profile's. */
    if (!host_os_random(seed, sizeof(seed))) {
        fprintf(report, "urdos: no random source for the card's seed\n");
        return -1;
    }
    seed_info.owner = urdos_fs_mf(fs);
    urdos_tx_single(&tx, fs);
    if (!urdos_tx_begin(&tx) || urdos_fs_object_create(fs, &seed_info, seed) != URDOS_FS_OK || !urdos_tx_commit(&tx)) {
        fprintf(report, "urdos: the card's seed could not be stored\n");
        return -1;
    }
    return 0;
}

static void list_path(const urdos_fs *fs, urdos_node node, FILE *out)
{
    urdos_node chain[16];
    urdos_file_info info;
    uint8_t name[URDOS_DF_NAME_MAX];
    size_t depth = 0;

    while (node != URDOS_NODE_NONE && depth < 16u && urdos_fs_info(fs, node, &info)) {
        chain[depth++] = node;
        node = info.parent;
    }
    while (depth > 0u) {
        depth--;
        if (!urdos_fs_info(fs, chain[depth], &info)) {
            return;
        }
        if (info.kind == URDOS_FILE_ADF) {
            size_t len = urdos_fs_df_name(fs, chain[depth], name);

            fprintf(out, "ADF:");
            for (size_t i = 0; i < len; i++) {
                fprintf(out, "%02X", name[i]);
            }
        } else {
            fprintf(out, "%04X", info.fid);
        }
        if (depth > 0u) {
            fprintf(out, "/");
        }
    }
}

static void list_hex(const uint8_t *data, size_t len, FILE *out)
{
    for (size_t i = 0; i < len; i++) {
        fprintf(out, "%02X", data[i]);
    }
}

void host_list(const urdos_fs *fs, FILE *out)
{
    static const char *const KIND[] = { "-", "mf", "df", "adf", "tr", "lf", "cy", "bt" };
    static uint8_t content[65536];
    urdos_file_info info;
    urdos_pin_info pin;
    urdos_object_info object;

    for (urdos_node node = 0; node < fs->node_count; node++) {
        if (!urdos_fs_info(fs, node, &info)) {
            continue;
        }
        fprintf(out, "file ");
        list_path(fs, node, out);
        fprintf(out, " %s%s lcs=%02X arr=%04X:%02X shareable=%u", KIND[info.kind <= URDOS_FILE_EF_BER_TLV ? info.kind : 0],
                (info.flags & URDOS_FILE_LINK) != 0u ? "-link" : "", (unsigned)info.lcs, (unsigned)info.arr_fid, (unsigned)info.arr_record,
                (info.flags & URDOS_FILE_SHAREABLE) != 0u ? 1u : 0u);
        if (urdos_fs_is_directory(info.kind)) {
            uint8_t refs[URDOS_PIN_REFS_MAX];
            size_t count = urdos_fs_pin_refs(fs, node, refs);

            fprintf(out, " pins=");
            list_hex(refs, count, out);
        } else {
            fprintf(out, " sfi=%u special=%02X size=%lu", (unsigned)urdos_fs_sfi(&info), (unsigned)info.special, (unsigned long)info.size);
            if (info.record_count != 0u) {
                fprintf(out, " records=%u of %u", (unsigned)info.record_count, (unsigned)info.record_length);
            }
            if (info.kind == URDOS_FILE_EF_BER_TLV) {
                fprintf(out, " reserved=%lu max=%lu", (unsigned long)info.reserved, (unsigned long)info.max_size);
            }
            if ((info.flags & URDOS_FILE_LINK) != 0u) {
                fprintf(out, " to=");
                list_path(fs, info.link, out);
            } else if (info.size <= sizeof(content) && urdos_fs_read(fs, node, 0u, content, info.size)) {
                fprintf(out, " data=");
                list_hex(content, info.size, out);
            } else {
                fprintf(out, " data=?");
            }
        }
        fprintf(out, "\n");
    }
    for (urdos_pin index = 0; index < fs->pin_count; index++) {
        if (!urdos_fs_pin_info(fs, index, &pin)) {
            continue;
        }
        fprintf(out, "%s %02X in=", (pin.kind == URDOS_SECRET_PUK) ? "puk" : "pin", (unsigned)pin.key_ref);
        list_path(fs, pin.context, out);
        fprintf(out, " flags=%02X max=%u left=%u unblock=%02X value=", (unsigned)pin.flags, (unsigned)pin.tries_max, (unsigned)pin.tries_left,
                (unsigned)pin.unblock_ref);
        list_hex(pin.value, sizeof(pin.value), out);
        fprintf(out, "\n");
    }
    for (urdos_object index = 0; index < fs->object_count; index++) {
        if (!urdos_fs_object_info(fs, index, &object)) {
            continue;
        }
        fprintf(out, "object kind=%u variant=%02X options=%02X owner=", (unsigned)object.kind, (unsigned)object.variant, (unsigned)object.options);
        list_path(fs, object.owner, out);
        fprintf(out, " size=%u data=", (unsigned)object.size);
        if (object.size <= URDOS_OBJECT_SIZE_MAX && urdos_fs_object_read(fs, index, content, object.size)) {
            list_hex(content, object.size, out);
        } else {
            fprintf(out, "?");
        }
        fprintf(out, "\n");
    }
}
