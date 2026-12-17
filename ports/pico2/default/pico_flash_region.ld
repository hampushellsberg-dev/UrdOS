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

/* UrdOS on the Pico 2, the default build (no OS update): the firmware at the flash's start, where the bootrom
   starts it, at most a slot's payload (1,273,856 octets, osboot.h OSBOOT_FIRMWARE_MAX), so that the image an OS
   update carries and this one are held to the same room; the store's area from 0x10280000 is never reached. */
FLASH(rx) : ORIGIN = 0x10000000, LENGTH = 1273856
