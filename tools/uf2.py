#!/usr/bin/env python3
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

"""UrdOS: the UF2 file that puts the firmware and the store on the Pico 2.

The RP2350's boot ROM takes a UF2 file copied onto the drive it shows in BOOTSEL mode and reboots once the
file is whole. The format is the Pico SDK's `src/common/boot_uf2_headers/include/boot/uf2.h` (SDK 2.3.1):
512-octet blocks, a 32-octet header (magic_start0 0x0A324655, magic_start1 0x9E5D5157, flags, target_addr,
payload_size, block_no, num_blocks, and with UF2_FLAG_FAMILY_ID_PRESENT 0x00002000 the family ID in place
of the file size), 476 octets of data and magic_end 0x0AB16F30. Every block here carries 256 octets of
payload at a 256-aligned flash address, under the family RP2350_ARM_S_FAMILY_ID 0xe48bff59, which a board
without a partition table takes (RP2350 datasheet 5.1.18 and 5.5.2 as read for it).

The flash as the board lays it out (ports/pico2/board.h, osboot.h): the boot area of 64 KB, two firmware slots
of 0x138000 from 0x10010000, and the store's area of 1.5 MB from 0x10280000 to the end of flash: the store's
383 sectors, then the life-cycle unit in the flash's last sector (0x103FF000, PICO2_LC_OFFSET). Two forms:

- The build without the OS update (URDOS_OS_UPDATE off, the default): every loadable segment of the firmware's ELF
  that has octets, at its physical (load) address, all of it inside a slot's payload from the flash's start (linked
  at 0x10000000, at most 1,273,856 octets), and the store image whole (`urdos-mkimage --flash 256:4096:383`: a header
  line of 64 octets, then the store's 383 sectors, then the 4096 octets of its life-cycle unit) from the start of the
  store, its life-cycle unit right after it at 0x103FF000. Octets of a page that no segment gives are zero.
- With the OS update (`--os-update`): the boot code's ELF (ports/pico2/osupdate/ boot, linked at 0x10000000, at most
  OSBOOT_SIZE 48 KB), the two record copies and the carry (0x1000C000 to 0x1000FFFF) erased, slot 0 (0x10010000,
  0x138000 octets) whole: the signed image of tools/os_image.py, its header of 128 octets at the slot's start, erased
  to the header sector's end, the payload from OSBOOT_PAYLOAD_AT (0x10011000) and erased to the slot's end; slot 1
  (0x10148000) erased whole; then the store and its life-cycle unit as above. The boot code installs the image of
  slot 0 at its first start and binds it to its key (core/src/osupdate_boot.c: no OS present, the first image that
  passes); with every other sector of the region erased no earlier record, carry or image of the board is read.

The store, the region's sectors and the slots are written whole because a
sector written in part is left "erased but undefined" in its other pages.

The file is read back before it is kept: every block's header, its sequence, its family, its address inside the flash,
and every octet against the ELF and the store image; every octet of every segment and of the store covered exactly
once. A file that does not hold is not written.

Usage: uf2.py <firmware.elf> <store image> <out.uf2>
       uf2.py --os-update <boot.elf> <signed image> <store image> <out.uf2>
The output must lie outside build/pico2 (tools/check.sh fails on any file there a board can be written with). This file
makes no UF2 by itself: only the user runs it, for a board the user flashes.
"""
from __future__ import annotations

import pathlib
import struct
import sys

MAGIC_START0, MAGIC_START1, MAGIC_END = 0x0A324655, 0x9E5D5157, 0x0AB16F30
FLAG_FAMILY_ID_PRESENT = 0x00002000
RP2350_ARM_S_FAMILY_ID = 0xE48BFF59
PAYLOAD = 256
FLASH_BASE, FLASH_SIZE = 0x10000000, 0x00400000  # ports/pico2/board.h
SECTOR = 4096
# ports/pico2/board.h: a firmware slot of 0x138000 (PICO2_FIRMWARE_SIZE), the store's area of 1.5 MB from
# 0x280000 (PICO2_STORE_AREA_OFFSET) to the flash's end: the store its 383 sectors, the life-cycle unit its last.
FIRMWARE_SIZE = 0x00138000
STORE_AREA_OFFSET = 0x00280000
STORE_BASE, STORE_SIZE = FLASH_BASE + STORE_AREA_OFFSET, FLASH_SIZE - STORE_AREA_OFFSET - SECTOR
STORE_HEADER = 64
# The life-cycle unit (ports/pico2/board.h PICO2_LC_OFFSET): the sector after the store, the
# flash's last, which the firmware may not reach, written from the store image's own unit
# (erased), so that no earlier content of that sector reads TERMINATED at the first start.
LC_BASE = STORE_BASE + STORE_SIZE
# The OS update region (ports/pico2/osboot.h): the boot code, the two record copies, the carry, two slots.
OSBOOT_SIZE = 0x0000C000
OSBOOT_RECORD_0, OSBOOT_RECORD_1 = 0x0000C000, 0x0000D000
OSBOOT_CARRY_AT, OSBOOT_CARRY_SIZE = 0x0000E000, 0x00002000
OSBOOT_SLOT_0, OSBOOT_SLOT_SIZE = 0x00010000, FIRMWARE_SIZE
OSBOOT_SLOT_1 = OSBOOT_SLOT_0 + OSBOOT_SLOT_SIZE
OSBOOT_PAYLOAD_AT = SECTOR
OSBOOT_FIRMWARE_MAX = OSBOOT_SLOT_SIZE - OSBOOT_PAYLOAD_AT
# The build without the OS update: its firmware from the flash's start, held to a
# slot's payload (the linker's region of ports/pico2/default/pico_flash_region.ld).
DEFAULT_FIRMWARE_END = FLASH_BASE + OSBOOT_FIRMWARE_MAX
# tools/os_image.py: the header of an image, its magic.
IMAGE_HEADER, IMAGE_MAGIC = 128, b"URDOS-OS"
PT_LOAD = 1


class Refused(Exception):
    pass


def segments(elf: bytes, end: int = DEFAULT_FIRMWARE_END, what: str = "the firmware slot") -> list[tuple[int, bytes]]:
    """(load address, octets) of each PT_LOAD with octets in the file, from a 32-bit little-endian ELF, below `end`."""
    if len(elf) < 52 or elf[:4] != b"\x7fELF" or elf[4] != 1 or elf[5] != 1:
        raise Refused("not a 32-bit little-endian ELF")
    phoff, = struct.unpack_from("<I", elf, 28)
    phentsize, phnum = struct.unpack_from("<HH", elf, 42)
    if phentsize < 32 or phoff + phnum * phentsize > len(elf):
        raise Refused("the program headers run past the file")
    out = []
    for i in range(phnum):
        p_type, p_offset, _vaddr, p_paddr, p_filesz, _memsz, _flags, _align = struct.unpack_from("<IIIIIIII", elf, phoff + i * phentsize)
        if p_type != PT_LOAD or p_filesz == 0:
            continue
        if p_offset + p_filesz > len(elf):
            raise Refused(f"segment {i} runs past the file")
        if not (FLASH_BASE <= p_paddr and p_paddr + p_filesz <= end):
            raise Refused(f"segment {i} at {p_paddr:#010x}, {p_filesz} octets, is not inside {what}")
        out.append((p_paddr, elf[p_offset:p_offset + p_filesz]))
    if not out:
        raise Refused("the ELF has no loadable octets")
    return out


def store_parts(store: bytes) -> list[tuple[int, bytes]]:
    """The store image's 383 sectors at the store and its life-cycle unit after it."""
    if len(store) != STORE_HEADER + STORE_SIZE + SECTOR or not store.startswith(b"urdos-flash "):
        raise Refused(f"the store image is {len(store)} octets, not a header line of {STORE_HEADER}, {STORE_SIZE} of store and "
                      f"{SECTOR} of life-cycle unit (urdos-mkimage --flash 256:4096:383; an image of an older layout has "
                      f"no such unit, or a store of 2 MB or 3 MB: make it again)")
    unit = store[STORE_HEADER + STORE_SIZE:]
    if unit != b"\xff" * SECTOR:
        raise Refused("the store image's life-cycle unit is not erased: that card would start TERMINATED")
    return [(STORE_BASE, store[STORE_HEADER:STORE_HEADER + STORE_SIZE]), (LC_BASE, unit)]


def os_update_parts(boot: bytes, image: bytes) -> list[tuple[int, bytes]]:
    """The boot code, the region's records and carry erased, slot 0 with the signed image, slot 1 erased."""
    if len(image) < IMAGE_HEADER or image[:len(IMAGE_MAGIC)] != IMAGE_MAGIC:
        raise Refused("the image is not one of tools/os_image.py (its magic)")
    payload = image[IMAGE_HEADER:]
    if not payload or len(payload) > OSBOOT_FIRMWARE_MAX:
        raise Refused(f"the image's payload is {len(payload)} octets, not 1 to {OSBOOT_FIRMWARE_MAX} (OSBOOT_FIRMWARE_MAX)")
    erased = b"\xff"
    slot0 = (image[:IMAGE_HEADER] + erased * (OSBOOT_PAYLOAD_AT - IMAGE_HEADER) + payload
             + erased * (OSBOOT_FIRMWARE_MAX - len(payload)))
    return (segments(boot, FLASH_BASE + OSBOOT_SIZE, "the boot code's 48 KB")
            + [(FLASH_BASE + OSBOOT_RECORD_0, erased * (OSBOOT_SLOT_0 - OSBOOT_RECORD_0)),
               (FLASH_BASE + OSBOOT_SLOT_0, slot0),
               (FLASH_BASE + OSBOOT_SLOT_1, erased * OSBOOT_SLOT_SIZE)])


def wanted(elf: bytes, store: bytes, image: bytes | None = None) -> dict[int, int]:
    """Every flash octet the file is to write: address to value. Overlaps between parts are refused. With `image`, `elf`
    is the boot code's and the board takes the OS update's form."""
    octets: dict[int, int] = {}
    firmware = segments(elf) if image is None else os_update_parts(elf, image)
    parts = firmware + store_parts(store)
    for base, data in parts:
        for i, value in enumerate(data):
            if base + i in octets:
                raise Refused(f"two parts write {base + i:#010x}")
            octets[base + i] = value
    return octets


def blocks(octets: dict[int, int]) -> list[bytes]:
    pages = sorted({address & ~(PAYLOAD - 1) for address in octets})
    out = []
    for number, page in enumerate(pages):
        data = bytes(octets.get(page + i, 0) for i in range(PAYLOAD))
        header = struct.pack("<IIIIIIII", MAGIC_START0, MAGIC_START1, FLAG_FAMILY_ID_PRESENT, page, PAYLOAD, number, len(pages),
                             RP2350_ARM_S_FAMILY_ID)
        out.append(header + data + bytes(476 - PAYLOAD) + struct.pack("<I", MAGIC_END))
    return out


def read_back(uf2: bytes, octets: dict[int, int]) -> list[str]:
    """What is wrong with the file against the octets it is to write; nothing when it holds."""
    problems = []
    if len(uf2) % 512 or not uf2:
        return [f"{len(uf2)} octets is no whole number of blocks"]
    count = len(uf2) // 512
    seen: dict[int, int] = {}
    for number in range(count):
        block = uf2[number * 512:(number + 1) * 512]
        m0, m1, flags, address, size, no, total, family = struct.unpack_from("<IIIIIIII", block, 0)
        end, = struct.unpack_from("<I", block, 508)
        if (m0, m1, end) != (MAGIC_START0, MAGIC_START1, MAGIC_END):
            problems.append(f"block {number}: magic")
        if flags != FLAG_FAMILY_ID_PRESENT or family != RP2350_ARM_S_FAMILY_ID:
            problems.append(f"block {number}: flags {flags:#x} family {family:#x}")
        if size != PAYLOAD or address % PAYLOAD or no != number or total != count:
            problems.append(f"block {number}: size {size}, address {address:#x}, number {no} of {total}")
        if not (FLASH_BASE <= address and address + PAYLOAD <= FLASH_BASE + FLASH_SIZE):
            problems.append(f"block {number}: {address:#010x} is outside the flash")
        if any(block[32 + PAYLOAD:508]):
            problems.append(f"block {number}: octets beyond the payload")
        for i in range(PAYLOAD):
            if address + i in seen:
                problems.append(f"block {number}: {address + i:#010x} written twice")
                break
            seen[address + i] = block[32 + i]
    for address, value in octets.items():
        if seen.get(address) != value:
            problems.append(f"{address:#010x}: {seen.get(address)} in the file, {value} wanted")
            break
    for address, value in seen.items():
        if address not in octets and value != 0:
            problems.append(f"{address:#010x}: {value} in the file where nothing is given")
            break
    return problems


def main() -> int:
    args = sys.argv[1:]
    image: pathlib.Path | None = None
    if args[:1] == ["--os-update"] and len(args) == 5:
        elf, image, store, out = (pathlib.Path(a) for a in args[1:])
    elif len(args) == 3:
        elf, store, out = (pathlib.Path(a) for a in args)
    else:
        print(__doc__)
        return 2
    if out.resolve().parent == (pathlib.Path(__file__).resolve().parent.parent / "build" / "pico2").resolve():
        print("uf2.py: the output may not be in build/pico2", file=sys.stderr)
        return 2
    try:
        octets = wanted(elf.read_bytes(), store.read_bytes(), None if image is None else image.read_bytes())
    except Refused as error:
        print(f"uf2.py: refused: {error}", file=sys.stderr)
        return 1
    uf2 = b"".join(blocks(octets))
    problems = read_back(uf2, octets)
    if problems:
        for problem in problems[:10]:
            print(f"uf2.py: does not hold: {problem}", file=sys.stderr)
        return 1
    out.write_bytes(uf2)
    firmware = sum(1 for a in octets if a < LC_BASE)
    print(f"{out}: {len(uf2) // 512} blocks, {firmware} octets below the life-cycle unit ({'the boot code and slot 0' if image else 'the firmware slot'}) "
          f"and the store's {STORE_SIZE} from {STORE_BASE:#010x}, read back and held to all")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
