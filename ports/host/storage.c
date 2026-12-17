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

/* UrdOS on the workstation: the storage of a card, a buffer in the process. */
#include <stdio.h>
#include <string.h>

#include "storage.h"

static bool storage_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    host_storage *storage = ctx;

    if (len > storage->api.size || at > storage->api.size - len) {
        return false;
    }
    memcpy(out, &storage->bytes[at], len);
    return true;
}

static bool storage_write(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    host_storage *storage = ctx;

    if (len > storage->api.size || at > storage->api.size - len) {
        return false;
    }
    memcpy(&storage->bytes[at], data, len);
    storage->writes++;
    return true;
}

void host_storage_init(host_storage *storage, uint32_t size)
{
    memset(storage->bytes, 0xFF, sizeof(storage->bytes));
    storage->api.ctx = storage;
    storage->api.size = (size > HOST_STORAGE_MAX) ? HOST_STORAGE_MAX : size;
    storage->api.read = storage_read;
    storage->api.write = storage_write;
    storage->api.tx = NULL;
    storage->api.room = NULL;
    storage->writes = 0u;
}

int host_storage_load(host_storage *storage, const char *path)
{
    FILE *f = fopen(path, "rb");
    size_t n;

    if (f == NULL) {
        fprintf(stderr, "urdos: cannot open image %s\n", path);
        return -1;
    }
    host_storage_init(storage, HOST_STORAGE_MAX);
    n = fread(storage->bytes, 1u, sizeof(storage->bytes), f);
    if (ferror(f) != 0 || fgetc(f) != EOF) {
        fclose(f);
        fprintf(stderr, "urdos: image %s is unreadable or larger than %u bytes\n", path, HOST_STORAGE_MAX);
        return -1;
    }
    fclose(f);
    if (n == 0u) {
        fprintf(stderr, "urdos: image %s is empty\n", path);
        return -1;
    }
    /*
     * The image holds the bytes in use. The card gets the whole buffer, so a later write has
     * room, as it would in the store of a board.
     */
    storage->api.size = HOST_STORAGE_MAX;
    return 0;
}

int host_storage_save(const host_storage *storage, const char *path, uint32_t used)
{
    FILE *f;
    size_t n;

    if (used > storage->api.size) {
        return -1;
    }
    f = fopen(path, "wb");
    if (f == NULL) {
        fprintf(stderr, "urdos: cannot write %s\n", path);
        return -1;
    }
    n = fwrite(storage->bytes, 1u, used, f);
    if (fclose(f) != 0 || n != used) {
        fprintf(stderr, "urdos: writing %s failed\n", path);
        return -1;
    }
    return 0;
}
