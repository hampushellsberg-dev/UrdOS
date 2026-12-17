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

"""urdos-build: the board file's octets, made in memory through tools/uf2.py on the board's layout (layout.py).

This module returns octets and writes nothing: the command line (tools/urdos_build.py build) is the only writer of a
board file, for the user, who copies it to the board's BOOTSEL drive (the tool never talks to a board). The boot code's
trusted keys are constants of its build (ports/pico2/osboot_keys.h): a board file whose image is signed by a key the
boot code does not hold at the image's index is refused here, so no board is given an image its boot code refuses.
"""
from __future__ import annotations

import hashlib
import pathlib
import sys

from . import layout as layouts

TOOLS = pathlib.Path(__file__).resolve().parent.parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
import os_image  # noqa: E402
import uf2  # noqa: E402


class BoardRefused(Exception):
    pass


def uf2_on(lay: layouts.Layout) -> list[str]:
    """tools/uf2.py's constants held to the layout; where they differ (a copy of uf2.py older than the layout), they are
    set from the layout, and the names set are returned for the report. With the tree's own uf2.py the list is empty."""
    want = {"FLASH_SIZE": lay.flash_size, "SECTOR": lay.sector, "FIRMWARE_SIZE": lay.slot_size,
            "STORE_BASE": uf2.FLASH_BASE + lay.store_at, "STORE_SIZE": lay.store_size,
            "LC_BASE": uf2.FLASH_BASE + lay.store_at + lay.store_size, "OSBOOT_SLOT_0": lay.slot_0,
            "OSBOOT_SLOT_1": lay.slot_1, "OSBOOT_SLOT_SIZE": lay.slot_size, "OSBOOT_PAYLOAD_AT": lay.payload_at,
            "OSBOOT_FIRMWARE_MAX": lay.capacity}
    changed = [name for name, value in want.items() if getattr(uf2, name) != value]
    for name in changed:
        setattr(uf2, name, want[name])
    return changed


def trusted_points(boot_elf: bytes) -> bytes:
    """The boot code's loadable octets, where its OSBOOT_KEYS table lies (as read-only data)."""
    return b"".join(data for _at, data in uf2.segments(boot_elf, uf2.FLASH_BASE + uf2.OSBOOT_SIZE, "the boot code's 48 KB"))


def pq_half(ml: tuple[int, bytes]) -> bytes:
    """An ML-DSA half as the boot code holds it (urdos_osu_pq_key, ports/pico2/osboot_keys_pq.h): the set, then the SHA-256
    of the public key, 33 octets."""
    return bytes([ml[0]]) + hashlib.sha256(ml[1]).digest()


def missing_halves(boot_elf: bytes, signer_ml: tuple[int, bytes], root_ml: tuple[int, bytes] | None = None) -> list[str]:
    """What of the ML-DSA halves a hybrid boot code's ELF lacks: the operational
    key's set and hash (OSBOOT_PQ_KEYS) and, with a root, the root's set and hash
    and its public key whole (OSBOOT_ROOT_ML_PUBLIC, which proves a kept rotation)."""
    held = trusted_points(boot_elf)
    lacking = [] if pq_half(signer_ml) in held else ["the operational key's ML-DSA set and hash"]
    if root_ml is not None:
        if pq_half(root_ml) not in held:
            lacking.append("the root key's ML-DSA set and hash")
        if root_ml[1] not in held:
            lacking.append("the root key's ML-DSA public key")
    return lacking


def board_octets(lay: layouts.Layout, boot_elf: bytes, image: bytes, store: bytes, signer_point: bytes,
                 signer_ml: tuple[int, bytes] | None = None, root_ml: tuple[int, bytes] | None = None) -> tuple[bytes, list[str]]:
    """The board file (UF2 blocks) for a first install: the boot code, slot 0 with the signed image, the store and its
    life-cycle unit; read back by uf2.py before it is returned. Returns the octets and the uf2.py constants set. With
    `signer_ml` (the operational key's ML-DSA set and public key) the image is of format 2 and the boot code a hybrid one
    (built with URDOS_OSBOOT_HYBRID and the boot-keys-pq.h urdos-build wrote): its ELF holds the halves, or no file."""
    if lay.name != "pico2":
        raise BoardRefused("a board file is the Pico 2's; the workstation's card takes the store and the region file")
    changed = uf2_on(lay)
    try:
        if signer_point not in trusted_points(boot_elf):
            raise BoardRefused("the boot code's ELF does not hold the operational key's public point: build the boot code "
                               "with the boot-keys.h urdos-build wrote (ports/pico2/osboot_keys.h), or name its keys")
        pq = None
        if signer_ml is not None:
            lacking = missing_halves(boot_elf, signer_ml, root_ml)
            if lacking:
                raise BoardRefused("the boot code's ELF does not hold " + " nor ".join(lacking) + ": build the boot code with "
                                   "URDOS_OSBOOT_HYBRID and the boot-keys-pq.h urdos-build wrote (ports/pico2/osboot_keys_pq.h)")
            pq = [(signer_ml[0], hashlib.sha256(signer_ml[1]).digest())] * 4
        if os_image.verify(image, [signer_point] * 4, os_image.TARGETS["pico2"], 0, lay.capacity, 0, pq) != "OK":
            raise BoardRefused("the signed image does not pass os_image.py's check")
        octets = uf2.wanted(boot_elf, store, image)
    except uf2.Refused as error:
        raise BoardRefused(str(error)) from None
    blocks = b"".join(uf2.blocks(octets))
    problems = uf2.read_back(blocks, octets)
    if problems:
        raise BoardRefused("the board file does not read back: " + "; ".join(problems[:3]))
    return blocks, changed


def region_octets(lay: layouts.Layout, image: bytes) -> bytes:
    """The workstation's OS update region (urdos-host --firmware): erased, slot 0 with the signed image as the boot code
    finds a first install (ports/host/osu_host.h), slot 1 erased."""
    region = bytearray(b"\xff" * (lay.slot_1 + lay.slot_size))
    region[lay.slot_0:lay.slot_0 + os_image.HEADER_LEN] = image[:os_image.HEADER_LEN]
    payload = image[os_image.HEADER_LEN:]
    region[lay.slot_0 + lay.payload_at:lay.slot_0 + lay.payload_at + len(payload)] = payload
    return bytes(region)
