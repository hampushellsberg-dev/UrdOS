# SPDX-License-Identifier: GPL-3.0-or-later
# -----------------------------------------------------------------------------
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
# -----------------------------------------------------------------------------

"""urdos-build: the boards' flash layout, in one place.

The layout of the Pico 2's 4 MB: the boot area of 64 KB (boot code 48 KB at 0x000000, the record's two copies at
0x00C000 and 0x00D000, the carry at 0x00E000), slot 0 at 0x010000 and slot 1 at 0x148000, each 0x138000 (a 4 KB
header sector and 1,273,856 octets of payload), the store's area of 1.5 MB at 0x280000: the store's 383 sectors
and, in the flash's last sector, the life-cycle unit. Everything here reads this table: the store image's geometry
for urdos-mkimage, the capacity os_image.py checks a payload against, and the board file's parts (uf2.py).
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Layout:
    name: str
    page: int               # the store's program unit
    sector: int             # the store's erase unit
    store_sectors: int      # the store's units (the life-cycle unit after them is the image's own)
    clear: bool             # the store written without the workstation's test cipher (urdos-mkimage ":clear")
    slot_size: int = 0      # an OS slot, its header sector included
    payload_at: int = 0     # the payload's place in a slot
    slot_0: int = 0
    slot_1: int = 0
    store_at: int = 0
    flash_size: int = 0

    @property
    def geometry(self) -> str:
        """urdos-mkimage --flash's geometry for this board's store."""
        return f"{self.page}:{self.sector}:{self.store_sectors}" + (":clear" if self.clear else "")

    @property
    def store_size(self) -> int:
        return self.store_sectors * self.sector

    @property
    def store_image_len(self) -> int:
        """The store image's octets: urdos-mkimage's header line of 64, the store, its life-cycle unit."""
        return 64 + self.store_size + self.sector

    @property
    def capacity(self) -> int:
        """The most octets of a payload (os_image.py verify --capacity)."""
        return self.slot_size - self.payload_at


# The Pico 2's layout (ports/pico2/board.h and osboot.h).
PICO2 = Layout(name="pico2", page=256, sector=4096, store_sectors=383, clear=True, slot_size=0x138000, payload_at=0x1000,
               slot_0=0x010000, slot_1=0x148000, store_at=0x280000, flash_size=0x400000)
# The workstation's card (urdos-host --flash <store> --firmware <region>): the same store geometry under the
# workstation's test cipher, and the OS update region of ports/host/osu_host.h: the board's boot area and
# slots from octet 0 of the region file, with no boot code in it (HOST_OSU_REGION_SIZE = slot 1 + a slot).
WORKSTATION = Layout(name="workstation", page=256, sector=4096, store_sectors=383, clear=False, slot_size=0x138000,
                     payload_at=0x1000, slot_0=0x010000, slot_1=0x148000)
LAYOUTS = {"pico2": PICO2, "workstation": WORKSTATION}

assert PICO2.capacity == 1_273_856, "a slot's payload"
assert PICO2.slot_0 + PICO2.slot_size == PICO2.slot_1 and PICO2.slot_1 + PICO2.slot_size == PICO2.store_at
assert PICO2.store_at + PICO2.store_size + PICO2.sector == PICO2.flash_size, "the life-cycle unit is the flash's last sector"
assert PICO2.store_size + PICO2.sector == 0x180000, "a store area of 1.5 MB"
