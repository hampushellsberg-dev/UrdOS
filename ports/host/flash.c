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

/* UrdOS on the workstation: a NOR flash in a file. */
#include <string.h>

#include "flash.h"
#include "urdos/lifecycle.h"
#include "store_cipher.h"

static bool to_file(host_flash *flash, uint32_t at, size_t len)
{
    if (flash->file == NULL) {
        return true;
    }
    return fseek(flash->file, (long)(HOST_FLASH_HEADER + at), SEEK_SET) == 0 && fwrite(&flash->bytes[at], 1u, len, flash->file) == len &&
           fflush(flash->file) == 0;
}

static bool flash_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    host_flash *flash = ctx;

    if (at > flash->api.size || len > flash->api.size - at) {
        return false;
    }
    memcpy(out, &flash->bytes[at], len);
    return true;
}

static bool flash_program(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    host_flash *flash = ctx;
    size_t i;

    if (at % flash->api.program_unit != 0u || len != flash->api.program_unit || at > flash->api.size || len > flash->api.size - at) {
        return false;
    }
    /* As on the chip: a page is programmed once between erases, and a program only clears bits. */
    for (i = 0u; i < len; i++) {
        if (flash->bytes[at + i] != 0xFFu) {
            return false;
        }
    }
    memcpy(&flash->bytes[at], data, len);
    flash->programs++;
    return to_file(flash, at, len);
}

static bool flash_erase(void *ctx, uint32_t at)
{
    host_flash *flash = ctx;

    if (at % flash->api.erase_unit != 0u || at >= flash->api.size) {
        return false;
    }
    memset(&flash->bytes[at], 0xFF, flash->api.erase_unit);
    flash->erases++;
    return to_file(flash, at, flash->api.erase_unit);
}

/* The life-cycle unit, at its place after the store's bytes. */
static bool lc_to_file(host_flash *flash, uint32_t at, size_t len)
{
    if (flash->file == NULL) {
        return true;
    }
    return fseek(flash->file, (long)(HOST_FLASH_HEADER + flash->api.size + at), SEEK_SET) == 0 &&
           fwrite(&flash->lc_bytes[at], 1u, len, flash->file) == len && fflush(flash->file) == 0;
}

static bool lc_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    host_flash *flash = ctx;

    if (at > flash->lc_api.size || len > flash->lc_api.size - at) {
        return false;
    }
    memcpy(out, &flash->lc_bytes[at], len);
    return true;
}

static bool lc_program(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    host_flash *flash = ctx;
    size_t i;

    if (at % flash->lc_api.program_unit != 0u || len != flash->lc_api.program_unit || at > flash->lc_api.size ||
        len > flash->lc_api.size - at) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        if (flash->lc_bytes[at + i] != 0xFFu) {
            return false;
        }
    }
    memcpy(&flash->lc_bytes[at], data, len);
    flash->programs++;
    return lc_to_file(flash, at, len);
}

static bool lc_erase(void *ctx, uint32_t at)
{
    host_flash *flash = ctx;

    if (at != 0u) {
        return false;
    }
    memset(flash->lc_bytes, 0xFF, flash->lc_api.size);
    flash->erases++;
    return lc_to_file(flash, 0u, flash->lc_api.size);
}

static void set_lc(host_flash *flash)
{
    flash->lc_api.ctx = flash;
    flash->lc_api.size = flash->api.erase_unit;
    flash->lc_api.program_unit = flash->api.program_unit;
    flash->lc_api.erase_unit = flash->api.erase_unit;
    flash->lc_api.read = lc_read;
    flash->lc_api.program = lc_program;
    flash->lc_api.erase = lc_erase;
    flash->lc_api.working = NULL;
    flash->lc_api.cipher = NULL;
    flash->has_lc = flash->api.erase_unit <= HOST_FLASH_LC_MAX && urdos_lc_usable(&flash->lc_api);
}

static void set_geometry(host_flash *flash, uint16_t program_unit, uint32_t erase_unit, uint32_t units, bool clear)
{
    flash->api.ctx = flash;
    flash->api.size = erase_unit * units;
    flash->api.program_unit = program_unit;
    flash->api.erase_unit = erase_unit;
    flash->api.read = flash_read;
    flash->api.program = flash_program;
    flash->api.erase = flash_erase;
    flash->api.working = NULL;
    /* The workstation keeps its store's pages ciphered under a test key; a store for the board, in clear. */
    flash->api.cipher = clear ? NULL : &urdos_host_store_cipher;
}

static int flash_create(host_flash *flash, const char *path, uint16_t program_unit, uint32_t erase_unit, uint32_t units, bool clear,
                        bool legacy)
{
    char header[HOST_FLASH_HEADER];
    uint16_t most;

    memset(flash, 0, sizeof(*flash));
    if (erase_unit == 0u || units == 0u || units > HOST_FLASH_MAX / erase_unit) {
        fprintf(stderr, "urdos: a flash of %lu units of %lu bytes is not taken (at most %u bytes)\n", (unsigned long)units,
                (unsigned long)erase_unit, HOST_FLASH_MAX);
        return -1;
    }
    set_geometry(flash, program_unit, erase_unit, units, clear);
    most = urdos_store_max_logical_pages(&flash->api);
    if (most == 0u) {
        fprintf(stderr, "urdos: the store does not take this geometry\n");
        return -1;
    }
    flash->logical_pages = (most > HOST_FLASH_LOGICAL_MAX) ? (uint16_t)HOST_FLASH_LOGICAL_MAX : most;
    /* A chip from the shelf is blank; the store erases it anyway. */
    memset(flash->bytes, 0xFF, flash->api.size);
    memset(flash->lc_bytes, 0xFF, sizeof(flash->lc_bytes));
    set_lc(flash);
    flash->file = fopen(path, "w+b");
    if (flash->file == NULL) {
        fprintf(stderr, "urdos: cannot write %s\n", path);
        return -1;
    }
    {
        char line[128];
        int n = snprintf(line, sizeof(line), "urdos-flash 1 page=%u erase=%lu units=%lu logical=%u%s", program_unit,
                         (unsigned long)erase_unit, (unsigned long)units, flash->logical_pages, clear ? " clear" : "");

        if (n <= 0 || (size_t)n >= sizeof(header) - 1u) {
            fprintf(stderr, "urdos: the geometry does not fit the header of a flash file\n");
            return -1;
        }
        memset(header, ' ', sizeof(header));
        memcpy(header, line, (size_t)n);
        header[sizeof(header) - 1u] = '\n';
    }
    if (fwrite(header, 1u, sizeof(header), flash->file) != sizeof(header) ||
        fwrite(flash->bytes, 1u, flash->api.size, flash->file) != flash->api.size ||
        (flash->has_lc && fwrite(flash->lc_bytes, 1u, flash->lc_api.size, flash->file) != flash->lc_api.size) || fflush(flash->file) != 0) {
        fprintf(stderr, "urdos: cannot write %s\n", path);
        return -1;
    }
    if (urdos_store_format_version(&flash->store, &flash->api, flash->map, flash->logical_pages,
                                   legacy ? (clear ? URDOS_STORE_VERSION_CLEAR : URDOS_STORE_VERSION_TAGGED) : URDOS_STORE_VERSION_3)
        != URDOS_STORE_OK) {
        fprintf(stderr, "urdos: the store cannot be made on %s\n", path);
        return -1;
    }
    return 0;
}

int host_flash_create(host_flash *flash, const char *path, uint16_t program_unit, uint32_t erase_unit, uint32_t units, bool clear)
{
    return flash_create(flash, path, program_unit, erase_unit, units, clear, false);
}

int host_flash_create_legacy(host_flash *flash, const char *path, uint16_t program_unit, uint32_t erase_unit, uint32_t units, bool clear)
{
    return flash_create(flash, path, program_unit, erase_unit, units, clear, true);
}

static int flash_load(host_flash *flash, const char *path, bool mount)
{
    char header[HOST_FLASH_HEADER + 1u];
    unsigned page = 0u;
    unsigned long erase = 0u;
    unsigned long units = 0u;
    unsigned logical = 0u;

    memset(flash, 0, sizeof(*flash));
    flash->file = fopen(path, "r+b");
    if (flash->file == NULL) {
        fprintf(stderr, "urdos: cannot open flash %s\n", path);
        return -1;
    }
    memset(header, 0, sizeof(header));
    if (fread(header, 1u, HOST_FLASH_HEADER, flash->file) != HOST_FLASH_HEADER ||
        sscanf(header, "urdos-flash 1 page=%u erase=%lu units=%lu logical=%u", &page, &erase, &units, &logical) != 4 || page > 0xFFFFu ||
        erase == 0u || units == 0u || units > HOST_FLASH_MAX / erase || logical == 0u || logical > HOST_FLASH_LOGICAL_MAX) {
        fprintf(stderr, "urdos: %s is no flash file of this version\n", path);
        return -1;
    }
    set_geometry(flash, (uint16_t)page, (uint32_t)erase, (uint32_t)units, strstr(header, " clear") != NULL);
    flash->logical_pages = (uint16_t)logical;
    if (fread(flash->bytes, 1u, flash->api.size, flash->file) != flash->api.size) {
        fprintf(stderr, "urdos: %s is shorter than the flash it describes\n", path);
        return -1;
    }
    /* A file made without the life-cycle unit ends here; one made with it holds the life-cycle unit after the store. */
    memset(flash->lc_bytes, 0xFF, sizeof(flash->lc_bytes));
    if (flash->api.erase_unit <= HOST_FLASH_LC_MAX && fread(flash->lc_bytes, 1u, flash->api.erase_unit, flash->file) == flash->api.erase_unit) {
        set_lc(flash);
    }
    if (flash->has_lc && urdos_lc_terminated(&flash->lc_api)) {
        flash->terminated = true;
        return 0;
    }
    if (!mount) {
        return 0;
    }
    if (urdos_store_mount(&flash->store, &flash->api, flash->map, flash->logical_pages) != URDOS_STORE_OK) {
        fprintf(stderr, "urdos: %s holds no store that starts\n", path);
        return -1;
    }
    return 0;
}

int host_flash_open(host_flash *flash, const char *path)
{
    return flash_load(flash, path, true);
}

int host_flash_open_unmounted(host_flash *flash, const char *path)
{
    return flash_load(flash, path, false);
}

int host_flash_mount(host_flash *flash)
{
    return (urdos_store_mount(&flash->store, &flash->api, flash->map, flash->logical_pages) == URDOS_STORE_OK) ? 0 : -1;
}

void host_flash_close(host_flash *flash)
{
    if (flash->file != NULL) {
        fclose(flash->file);
        flash->file = NULL;
    }
}
