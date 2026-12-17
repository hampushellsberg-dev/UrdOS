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
 * UrdOS on the Raspberry Pi Pico 2: the firmware region of an OS update build (URDOS_OS_UPDATE,
 * ports/pico2/CMakeLists.txt): two slots of 0x138000 and the store's area of 1.5 MB.
 *
 *   0x000000  48 KB       the boot code (osboot.c): what the bootrom starts, the check before the card runs
 *   0x00C000  4 KB        the record, first copy
 *   0x00D000  4 KB        the record, second copy
 *   0x00E000  8 KB        the carry: what a factory reset keeps, put aside by the loader (core/src/osupdate_life.c)
 *   0x010000  0x138000    slot 0: the header in its first sector, the firmware from 0x011000 (1,273,856 octets, 311 units)
 *   0x148000  0x138000    slot 1: the same, the firmware from 0x149000
 *   0x280000  383 sectors the store (board.h PICO2_STORE_OFFSET, PICO2_STORE_SIZE)
 *   0x3FF000  4 KB the life-cycle unit (board.h PICO2_LC_OFFSET: the store area's last sector)
 *
 * One image runs in either slot: the firmware is linked once, at OSBOOT_FIRMWARE_ADDRESS, the start of the XIP window's
 * second 4 MB pane (0x10400000), and the boot code points that pane at the firmware of the slot it starts (the QMI's
 * ATRANS1: RP2350 datasheet 5.1.19 "An image stored at any 4 kB-aligned location in flash can appear at flash address
 * 0x10000000 at runtime", 12.14.4 "Each window is divided into four panes, each independently mapped"; BASE and SIZE in
 * units of 4 kB, Table 1416). The first pane stays the identity mapping it is at reset, so the boot code, the region
 * and the store still read through 0x10000000. Expected, not measured: nothing here has run on a board.
 *
 * The firmware a slot takes is at most OSBOOT_FIRMWARE_MAX, 1,273,856 octets
 * (the slot less the header's sector), which the boot code maps as 311 units
 * of 4 KB. Built as ELFs for their sizes only: nothing is flashed.
 */
#ifndef URDOS_PICO2_OSBOOT_H
#define URDOS_PICO2_OSBOOT_H

#include "board.h"
#include "urdos/osupdate.h"

#define OSBOOT_SIZE 0x0000C000u
#define OSBOOT_RECORD_0 0x0000C000u
#define OSBOOT_RECORD_1 0x0000D000u
#define OSBOOT_CARRY_AT 0x0000E000u
#define OSBOOT_CARRY_SIZE 0x00002000u
#define OSBOOT_SLOT_0 0x00010000u
#define OSBOOT_SLOT_SIZE PICO2_FIRMWARE_SIZE
#define OSBOOT_SLOT_1 (OSBOOT_SLOT_0 + OSBOOT_SLOT_SIZE)
#define OSBOOT_PAYLOAD_AT PICO2_FLASH_SECTOR
/* The end of what the region's flash covers: the second slot's end. */
#define OSBOOT_REGION_END (OSBOOT_SLOT_1 + OSBOOT_SLOT_SIZE)
/* Where the firmware of an OS update build is linked and runs, whichever slot holds it: the second pane of the XIP window. */
/*
 * The longest a trial start may take before it confirms, set by the boot code (osboot.c) and fed by the
 * firmware (main.c): the RP2350's watchdog counts microseconds in 24 bits, 16.7 s at most (pico-sdk
 * hardware_watchdog, WATCHDOG_XFACTOR 1 on the RP2350). An image that hangs or faults before
 * urdos_osu_confirm is reset by it, and the start is counted against the trial. Expected, not measured.
 */
#define OSBOOT_TRIAL_WATCHDOG_MS 16000u
#define OSBOOT_TRIAL_WATCHDOG_LOAD (OSBOOT_TRIAL_WATCHDOG_MS * 1000u)
_Static_assert(OSBOOT_TRIAL_WATCHDOG_LOAD <= 0x00FFFFFFu, "the trial's watchdog fits the 24-bit LOAD register");

#define OSBOOT_PANE 1u
#define OSBOOT_FIRMWARE_ADDRESS (PICO2_FLASH_BASE + OSBOOT_PANE * 0x00400000u)
#define OSBOOT_FIRMWARE_MAX (OSBOOT_SLOT_SIZE - OSBOOT_PAYLOAD_AT)

_Static_assert(OSBOOT_RECORD_0 >= OSBOOT_SIZE && OSBOOT_RECORD_1 == OSBOOT_RECORD_0 + PICO2_FLASH_SECTOR, "the records follow the boot code");
_Static_assert(OSBOOT_CARRY_AT == OSBOOT_RECORD_1 + PICO2_FLASH_SECTOR && OSBOOT_CARRY_AT + OSBOOT_CARRY_SIZE <= OSBOOT_SLOT_0,
               "the carry lies between the records and slot 0");
_Static_assert(OSBOOT_CARRY_SIZE >= URDOS_OSU_CARRY_MAX, "the carry takes what a factory reset keeps");
_Static_assert(OSBOOT_CARRY_AT + OSBOOT_CARRY_SIZE == OSBOOT_SLOT_0, "slot 0 follows the carry: the boot area is 64 KB");
_Static_assert(OSBOOT_SLOT_1 == 0x00148000u && OSBOOT_SLOT_SIZE == 0x00138000u, "slot 1 at 0x148000, each slot 0x138000");
_Static_assert(OSBOOT_REGION_END == PICO2_STORE_AREA_OFFSET && PICO2_LC_OFFSET >= OSBOOT_REGION_END,
               "slot 1 ends where the store's area begins; the life-cycle unit is past the region");
_Static_assert(OSBOOT_SLOT_SIZE % PICO2_FLASH_SECTOR == 0u && OSBOOT_SLOT_0 % PICO2_FLASH_SECTOR == 0u, "whole sectors");
_Static_assert(OSBOOT_FIRMWARE_MAX == 1273856u && OSBOOT_FIRMWARE_MAX / PICO2_FLASH_SECTOR == 311u,
               "a slot's payload is 1,273,856 octets, 311 units of the boot code's mapping");
_Static_assert(OSBOOT_FIRMWARE_MAX <= 0x00400000u, "a slot's firmware fits one pane of 4 MB");

/* The region on the board's flash (osupdate_region.c): offsets from the flash's start, reads through the XIP window. */
extern const urdos_flash osboot_flash;
/* The store on the board's flash, for a deletion's wipe: offsets from the store's start (board.h). */
extern const urdos_flash osboot_store_flash;
/* The life-cycle unit (board.h PICO2_LC_OFFSET), for a terminate: offsets from the unit's start. */
extern const urdos_flash osboot_lc_flash;
/* The region's layout with the boot code's keys (osboot_keys.h) and the store. */
void osboot_medium(urdos_osu_medium *medium);
/* The slot the firmware runs from, by the address its window is mapped to (osboot.c map_slot); 0xFF for neither. */
uint8_t osboot_running_slot(void);

#endif
