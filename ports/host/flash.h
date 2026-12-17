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
 * UrdOS on the workstation: a NOR flash in a file, for the store.
 *
 * The file starts with a line that gives the geometry and then holds the flash byte for byte.
 * Every program and every erase goes to the file at once, so a process that is killed leaves
 * what a board would leave after a power cut between two operations.
 */
#ifndef URDOS_HOST_FLASH_H
#define URDOS_HOST_FLASH_H

#include <stdint.h>
#include <stdio.h>

#include "urdos/store.h"

/*
 * The largest flash file the host takes: 3 MB. The Pico 2's store is 383 sectors (ports/pico2/board.h PICO2_STORE_SIZE;
 * tools/check.sh's last geometry 256:4096:383); the host keeps the larger figure, which costs nothing.
 */
#define HOST_FLASH_MAX (3u * 1024u * 1024u)
#define HOST_FLASH_HEADER 64u
#define HOST_FLASH_LOGICAL_MAX 6144u
/* The life-cycle unit (urdos/lifecycle.h): one erase unit after the store's bytes, in a file made. */
#define HOST_FLASH_LC_MAX 65536u

typedef struct host_flash {
    uint8_t bytes[HOST_FLASH_MAX];
    urdos_flash api;
    FILE *file;
    uint16_t logical_pages;
    uint16_t map[2u * HOST_FLASH_LOGICAL_MAX];
    urdos_store store;
    unsigned long programs;
    unsigned long erases;
    /*
     * The life-cycle unit, after the store's bytes in the file; a file made before it has none
     * (`has_lc` false: that card counts its faults and cannot terminate). `terminated`:
     * host_flash_open found the unit TERMINATED and started no store, whose flash the wipe erases.
     */
    uint8_t lc_bytes[HOST_FLASH_LC_MAX];
    urdos_flash lc_api;
    bool has_lc;
    bool terminated;
} host_flash;

/*
 * A new flash file of this geometry with an empty store in it. Returns 0, or -1 with a
 * message on stderr. `clear`: the store's pages are written without the workstation's
 * test cipher, as the Pico 2 reads its own until it is sealed (ports/pico2/main.c);
 * the header line says " clear", and host_flash_open reads such a file the same way.
 */
int host_flash_create(host_flash *flash, const char *path, uint16_t program_unit, uint32_t erase_unit, uint32_t units, bool clear);
/*
 * The same with the store in the format's version before 3 (urdos/store.h: 1 in clear, 2 with the tag), for
 * a card that has to be the card of a recording made before version 3 (urdos-mkimage --flash ...:legacy).
 */
int host_flash_create_legacy(host_flash *flash, const char *path, uint16_t program_unit, uint32_t erase_unit, uint32_t units, bool clear);
/* An existing flash file; its store is started, unless its life-cycle unit says TERMINATED (`terminated` then). */
int host_flash_open(host_flash *flash, const char *path);
/*
 * urdos-host --firmware: the file read as host_flash_open reads it but its store not mounted, for a start that
 * owes a factory reset first (ports/pico2/main.c's order); host_flash_mount mounts it afterwards. 0 or -1.
 */
int host_flash_open_unmounted(host_flash *flash, const char *path);
int host_flash_mount(host_flash *flash);
void host_flash_close(host_flash *flash);

#endif
