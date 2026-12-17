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

"""UrdOS tests: the board image's layout of tools/uf2.py.


What uf2.py is to write is held here as the map of flash octets its `wanted` makes, in memory: this test makes no UF2 file and
calls neither `blocks` nor `main` (no UF2 file is built). The layout's constants are held to ports/pico2/board.h and
ports/pico2/osboot.h, read from the headers and evaluated, so that the tool and the port cannot part. Then the two forms: the
build without the OS update (the firmware within a slot's payload from the flash's start, the store's 383 sectors from
0x10280000, its life-cycle unit after it at 0x103FF000) and the OS update's (the boot code in its 48 KB, the records and the
carry erased, slot 0 whole with a signed image of tools/os_image.py, slot 1 erased), each with its refusals.
"""
from __future__ import annotations

import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tools"))

import uf2  # noqa: E402

failures = 0
checks = 0


def check(cond: bool, what: str) -> None:
    global failures, checks
    checks += 1
    if not cond:
        failures += 1
        if failures <= 200:
            print(f"FAILED: {what}")


def refused(call, reason: str, what: str) -> None:
    try:
        call()
    except uf2.Refused as error:
        check(reason in str(error), f"{what}: refused for another reason: {error}")
        return
    check(False, f"{what}: taken")


def defines(*paths: str) -> dict[str, int]:
    """The numeric #defines of the headers, each evaluated with those before it (C's 'u' suffixes dropped)."""
    values: dict[str, int] = {}
    for path in paths:
        with open(os.path.join(ROOT, path), encoding="utf-8") as f:
            for line in f:
                m = re.match(r"#define (PICO2_\w+|OSBOOT_\w+) (.+?)\s*(/\*.*)?$", line)
                if not m:
                    continue
                text = re.sub(r"\b(0x[0-9A-Fa-f]+|\d+)u\b", r"\1", m.group(2))
                if not re.fullmatch(r"[\w\s()+\-*x]+", text):
                    continue
                try:
                    values[m.group(1)] = int(eval(text, {"__builtins__": {}}, dict(values)))  # noqa: S307 (the port's own headers)
                except (NameError, SyntaxError):
                    pass
    return values


def elf(segments: list[tuple[int, bytes]]) -> bytes:
    """A 32-bit little-endian ELF with a PT_LOAD for each (load address, octets)."""
    phoff = 52
    data_at = phoff + 32 * len(segments)
    header = bytearray(52)
    header[:6] = b"\x7fELF\x01\x01"
    struct.pack_into("<I", header, 28, phoff)
    struct.pack_into("<HH", header, 42, 32, len(segments))
    table = bytearray()
    body = bytearray()
    for address, octets in segments:
        table += struct.pack("<IIIIIIII", uf2.PT_LOAD, data_at + len(body), address, address, len(octets), len(octets), 5, 4)
        body += octets
    return bytes(header + table + body)


def store_image(size: int = uf2.STORE_SIZE, unit: bytes = b"\xff" * uf2.SECTOR) -> bytes:
    head = b"urdos-flash 256:4096:383".ljust(uf2.STORE_HEADER, b" ")
    return head + bytes([0x5A]) * size + unit


def test_constants() -> None:
    port = defines("ports/pico2/board.h", "ports/pico2/osboot.h")
    base = port["PICO2_FLASH_BASE"]
    check(uf2.FLASH_BASE == base and uf2.FLASH_SIZE == port["PICO2_FLASH_SIZE"], "the flash")
    check(uf2.SECTOR == port["PICO2_FLASH_SECTOR"] and uf2.FIRMWARE_SIZE == port["PICO2_FIRMWARE_SIZE"], "sector and slot")
    check(uf2.STORE_BASE == port["PICO2_STORE_BASE"] == 0x10280000, f"the store at {uf2.STORE_BASE:#x}")
    check(uf2.STORE_AREA_OFFSET == port["PICO2_STORE_AREA_OFFSET"] and port["PICO2_STORE_AREA_SIZE"] == 0x00180000,
          "the store's area: 1.5 MB from 0x280000")
    check(uf2.STORE_SIZE == port["PICO2_STORE_SIZE"] == 383 * 4096, "the store is the area's 383 sectors but its last")
    check(uf2.LC_BASE == base + port["PICO2_LC_OFFSET"] == 0x103FF000, f"the life-cycle unit at {uf2.LC_BASE:#x}")
    for name in ("OSBOOT_SIZE", "OSBOOT_RECORD_0", "OSBOOT_RECORD_1", "OSBOOT_CARRY_AT", "OSBOOT_CARRY_SIZE", "OSBOOT_SLOT_0",
                 "OSBOOT_SLOT_1", "OSBOOT_SLOT_SIZE", "OSBOOT_PAYLOAD_AT", "OSBOOT_FIRMWARE_MAX"):
        check(getattr(uf2, name) == port.get(name), f"{name}: {getattr(uf2, name):#x} in uf2.py, {port.get(name)} in the port")
    check(uf2.OSBOOT_FIRMWARE_MAX == 1273856 and uf2.OSBOOT_SLOT_1 == 0x148000, "a slot's firmware is at most 1,273,856 octets")
    check(uf2.DEFAULT_FIRMWARE_END == base + 1273856, "the default build's firmware is held to a slot's payload")


def test_plain() -> None:
    firmware = elf([(0x10000000, bytes(range(256)) * 2), (0x10136F00, b"\x11" * 0x100)])
    octets = uf2.wanted(firmware, store_image())
    check(octets[0x10000000] == 0 and octets[0x100001FF] == 255 and octets[0x10136FFF] == 0x11, "the firmware's octets")
    check(not any(0x10137000 <= a < uf2.STORE_BASE for a in octets), "nothing between a slot's payload and the store")
    check(all(octets[uf2.LC_BASE + i] == 0xFF for i in range(uf2.SECTOR)), "the life-cycle unit erased, whole")
    check(octets[uf2.STORE_BASE] == 0x5A and octets[uf2.STORE_BASE + uf2.STORE_SIZE - 1] == 0x5A, "the store whole")
    check(max(octets) == uf2.FLASH_BASE + uf2.FLASH_SIZE - 1, "the store ends with the flash")
    check(len(octets) == 512 + 0x100 + uf2.SECTOR + uf2.STORE_SIZE, f"{len(octets)} octets, each once")
    # A segment past a slot's payload: refused, as the linker's region refuses it.
    refused(lambda: uf2.wanted(elf([(0x10136F00, b"\x22" * 0x200)]), store_image()), "not inside the firmware slot",
            "a segment past a slot's payload")
    refused(lambda: uf2.wanted(elf([(0x10400000, b"\x22")]), store_image()), "not inside the firmware slot",
            "a firmware linked for the OS update's pane")
    refused(lambda: uf2.wanted(firmware, store_image(0x00300000)), "not a header line", "a store of 3 MB")
    refused(lambda: uf2.wanted(firmware, store_image(0x00200000)), "not a header line", "a store of 2 MB")
    refused(lambda: uf2.wanted(firmware, store_image(0x00180000)), "not a header line", "a store of 384 sectors: no room for its unit")
    refused(lambda: uf2.wanted(firmware, store_image(unit=b"\x00" * uf2.SECTOR)), "not erased", "a unit that reads TERMINATED")


def test_os_update() -> None:
    import os_image
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    payload = bytes((i * 7) & 0xFF for i in range(5000))
    fields = dict(target=os_image.TARGETS["pico2"], key_index=0, flags=0, impact=1, reboots=1, sgp22=bytes([2, 7, 0]),
                  version=bytes([1, 0, 0]), iin=bytes.fromhex("89049032"), rollback=1)
    image = os_image.make(key, payload, **fields)
    boot = elf([(0x10000000, b"\xB0" * 0x8000), (0x1000BF00, b"\xB1" * 0x100)])
    octets = uf2.wanted(boot, store_image(), image)
    base = uf2.FLASH_BASE
    slot0 = base + uf2.OSBOOT_SLOT_0
    check(octets[base] == 0xB0 and octets[base + uf2.OSBOOT_SIZE - 1] == 0xB1, "the boot code")
    check(all(octets[base + a] == 0xFF for a in range(uf2.OSBOOT_RECORD_0, uf2.OSBOOT_SLOT_0)),
          "both record copies and the carry erased, whole")
    check(bytes(octets[slot0 + i] for i in range(uf2.IMAGE_HEADER)) == image[:uf2.IMAGE_HEADER], "the header at slot 0")
    check(all(octets[slot0 + i] == 0xFF for i in range(uf2.IMAGE_HEADER, uf2.OSBOOT_PAYLOAD_AT)), "the header sector erased after it")
    check(bytes(octets[slot0 + uf2.OSBOOT_PAYLOAD_AT + i] for i in range(len(payload))) == payload, "the payload at 0x10011000")
    check(all(octets[a] == 0xFF for a in range(slot0 + uf2.OSBOOT_PAYLOAD_AT + len(payload), slot0 + uf2.OSBOOT_SLOT_SIZE)),
          "slot 0 erased to its end")
    check(all(octets[base + uf2.OSBOOT_SLOT_1 + i] == 0xFF for i in range(uf2.OSBOOT_SLOT_SIZE)), "slot 1 erased, whole")
    region = [a for a in octets if a < uf2.STORE_BASE]
    check(len(region) == len(set(region)) and len(region) == 0x8000 + 0x100 + 0x4000 + 2 * uf2.OSBOOT_SLOT_SIZE,
          f"{len(region)} octets below the store")
    check(max(region) == uf2.STORE_BASE - 1, "slot 1 ends where the store begins")
    sectors = {}
    for a in region:
        if a >= base + uf2.OSBOOT_SIZE:
            sectors[a // uf2.SECTOR] = sectors.get(a // uf2.SECTOR, 0) + 1
    check(all(n == uf2.SECTOR for n in sectors.values()), "every sector of the region past the boot code written whole")
    check(octets[uf2.STORE_BASE] == 0x5A and octets[uf2.LC_BASE] == 0xFF, "the store and its unit as without the update")
    refused(lambda: uf2.wanted(elf([(0x1000BF00, b"\xB1" * 0x200)]), store_image(), image), "the boot code's 48 KB",
            "a boot code past OSBOOT_SIZE")
    refused(lambda: uf2.wanted(boot, store_image(), b"NOT-AN-OS" + image[9:]), "magic", "an image of another tool")
    refused(lambda: uf2.wanted(boot, store_image(), image[:uf2.IMAGE_HEADER]), "payload", "an image without a payload")
    big = os_image.make(key, b"\x00" * (uf2.OSBOOT_FIRMWARE_MAX + 1), **fields)
    refused(lambda: uf2.wanted(boot, store_image(), big), "OSBOOT_FIRMWARE_MAX", "a payload one octet over the slot")
    fits = os_image.make(key, b"\x00" * uf2.OSBOOT_FIRMWARE_MAX, **fields)
    check(len(uf2.wanted(boot, store_image(), fits)) == len(octets), "a payload of the slot's whole room")


def main() -> int:
    test_constants()
    test_plain()
    test_os_update()
    print(f"uf2 layout: {checks} checks, {failures} failed (no UF2 file made)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
