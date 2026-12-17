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
#ifndef URDOS_HOST_STORAGE_H
#define URDOS_HOST_STORAGE_H

#include <stddef.h>
#include <stdint.h>

#include "urdos/fs.h"

/* Room for a profile of the size the first board can hold, with margin. */
#define HOST_STORAGE_MAX (256u * 1024u)

typedef struct host_storage {
    uint8_t bytes[HOST_STORAGE_MAX];
    urdos_storage api;
    /* Counted so that a run can report how often the card wrote. */
    unsigned long writes;
} host_storage;

/* An empty storage of the given size. */
void host_storage_init(host_storage *storage, uint32_t size);
/* Fill the storage from an image file; its length becomes the size. Returns 0, or -1 with a message on stderr. */
int host_storage_load(host_storage *storage, const char *path);
/* Write the first `used` bytes to a file. */
int host_storage_save(const host_storage *storage, const char *path, uint32_t used);

#endif
