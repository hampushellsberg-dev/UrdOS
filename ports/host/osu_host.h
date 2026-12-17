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
 * UrdOS on the workstation: the eUICC OS Update's region
 * beside the store (urdos-host --firmware <file>).
 *
 * The region file is the Pico 2's region byte for byte (ports/pico2/osboot.h: the boot code's 48 KB,
 * the two record copies, the carry, slot 0 at 0x10000 and slot 1 at 0x148000, each 0x138000 octets),
 * OSBOOT_REGION_END octets with no header, as a test or the card's owner writes it (an image of
 * tools/os_image.py --target workstation in a slot). The boot code's decision is taken at the start
 * (urdos_osu_boot); the image it names is not run (urdos-host is the OS), but the record, the trial,
 * the binding, the factory reset owed and the card's OS update application behave as on the board.
 */
#ifndef URDOS_HOST_OSU_H
#define URDOS_HOST_OSU_H

#include <stdio.h>

#include "urdos/osupdate.h"
#include "urdos/store.h"

/* ports/pico2/osboot.h, the same numbers (written again here; of the board's headers only osboot_keys.h is included, in osu_host.c). */
#define HOST_OSU_RECORD_0 0x0000C000u
#define HOST_OSU_RECORD_1 0x0000D000u
#define HOST_OSU_CARRY_AT 0x0000E000u
#define HOST_OSU_CARRY_SIZE 0x00002000u
#define HOST_OSU_SLOT_0 0x00010000u
#define HOST_OSU_SLOT_1 0x00148000u
#define HOST_OSU_SLOT_SIZE 0x00138000u
#define HOST_OSU_PAYLOAD_AT 0x00001000u
#define HOST_OSU_REGION_SIZE (HOST_OSU_SLOT_1 + HOST_OSU_SLOT_SIZE)
#define HOST_OSU_PAGE 256u
#define HOST_OSU_SECTOR 4096u

typedef struct host_osu {
    uint8_t bytes[HOST_OSU_REGION_SIZE];
    urdos_flash api;
    FILE *file;
    urdos_osu_medium medium;
    urdos_osu_place place;
    urdos_osu_boot_result boot;
    uint8_t unit[HOST_OSU_PAGE];
    uint8_t scratch[URDOS_OSU_SCRATCH];
} host_osu;

/*
 * The region file opened and the boot code's decision taken on it, the store's flash `store` the one a deletion wipes. 0;
 * -1 with a message on stderr for a file that is not the region's size, or when no image passes (nothing would run).
 */
int host_osu_open(host_osu *osu, const char *path, const urdos_flash *store, const urdos_flash *lifecycle);
void host_osu_close(host_osu *osu);

#endif
