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

"""UrdOS: sizes of the MCU build against the budget.

Reads the link probe of the cross build (its ELF and linker map) and reports what
comes from the core library, object by object. The core has no ceiling of its
own: the probe is reported, and a board's firmware is what is held to the board.

Usage: python3 tools/size_report.py <build dir of the cross build> <board of budget.json> [probe]
       python3 tools/size_report.py --firmware <ELF> <its linker map> <board of budget.json>
       python3 tools/size_report.py --boot <ELF> <board of budget.json>
The probe is urdos-probe unless another is named. --firmware reports a board's whole firmware
(ports/pico2): what it takes of a slot's payload (flash: code, constants and the initial values of
.data) and of the RAM (every section the image places in RAM, the stack the build reserves among
them, so the fixed arenas and buffers of the card are in it: the card has no heap), and the core's
and the crypto library's part; exit status 1 when it is over the slot's payload or leaves less than
ram_spare_min of the RAM, or when anything calls the C library's allocator (malloc, sbrk), whose
peak the static sum would not hold. --boot holds the OS update's boot code to its 48 KB.
"""
from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys


def sections(elf: pathlib.Path) -> dict[str, tuple[int, int]]:
    """The sections of an ELF that take memory: name -> (size, address)."""
    out = subprocess.run(["arm-none-eabi-size", "-A", str(elf)], check=True, capture_output=True, text=True).stdout
    found: dict[str, tuple[int, int]] = {}
    for line in out.splitlines()[2:]:
        parts = line.split()
        if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit() and int(parts[2]) != 0:
            found[parts[0]] = (int(parts[1]), int(parts[2]))
    return found


def flash_and_ram(found: dict[str, tuple[int, int]]) -> tuple[int, int]:
    """What the image takes of the flash (code, constants, and the initial values of .data) and of the RAM."""
    flash = sum(size for name, (size, address) in found.items() if address < 0x20000000)
    flash += found.get(".data", (0, 0))[0]
    # .tbss_space only reserves the room .tbss stands in.
    ram = sum(size for name, (size, address) in found.items() if address >= 0x20000000 and name != ".tbss_space")
    return flash, ram


# With the runtime of subprojects/urdos-rt the card's library is made of UrdOS's own objects
# (urdos-core-base) and the subproject's library (urdos_rt_lib), both put into liburdos-core.a
# whole; a member's path names the library it was compiled for, so these are the card's library too.
CARD_PARTS = {"liburdos-core.a": ("liburdos-core-base.a.p/", "subprojects/urdos-rt/")}


def runtime_object(name: str) -> bool:
    """Whether an object of the card's library is the applet runtime's: any object of the subproject
    subprojects/urdos-rt (the size report gives the runtime's part)."""
    return "subprojects/urdos-rt/" in name


def core_objects(map_path: pathlib.Path, library: str = "liburdos-core.a") -> dict[str, dict[str, int]]:
    """Linked bytes per object of a library, split by address into flash (code and constants) and RAM."""
    per_object: dict[str, dict[str, int]] = {}
    in_memory_map = False
    pending = ""
    for line in map_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("Linker script and memory map"):
            in_memory_map = True
            continue
        if not in_memory_map:
            continue
        name_only = re.match(r"^\s+(\.(?:text|rodata|data|bss)\S*)\s*$", line)
        if name_only:
            pending = name_only.group(1)
            continue
        entry = re.match(r"^\s+(\.(?:text|rodata|data|bss)\S*)?\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S.*)$", line)
        section = (entry.group(1) if entry and entry.group(1) else pending) if entry else ""
        pending = ""
        if not entry or not section:
            continue
        address, size, origin = int(entry.group(2), 16), int(entry.group(3), 16), entry.group(4)
        if address == 0 or size == 0 or not (library in origin or any(part in origin for part in CARD_PARTS.get(library, ()))):
            continue
        member = re.sub(r".*\((.*)\)$", r"\1", origin.strip())
        # Where the linker put it decides: RAM starts at 0x20000000 on this MCU family.
        kind = "ram" if address >= 0x20000000 else "code"
        per_object.setdefault(member, {"code": 0, "ram": 0})[kind] += size
    return per_object


def instance(elf: pathlib.Path, symbol: str) -> int:
    """Size of an object of the probe: the RAM one card, or one store, takes."""
    out = subprocess.run(["arm-none-eabi-nm", "-S", str(elf)], check=True, capture_output=True, text=True).stdout
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[3] == symbol:
            return int(parts[1], 16)
    return 0


def firmware(elf: pathlib.Path, map_path: pathlib.Path, board: str) -> int:
    budget = json.loads((pathlib.Path(__file__).resolve().parent.parent / "budget.json").read_text())["boards"][board]
    flash, ram = flash_and_ram(sections(elf))
    core = core_objects(map_path)
    crypto = core_objects(map_path, "liburdos-crypto.a")
    core_code, crypto_code = sum(v["code"] for v in core.values()), sum(v["code"] for v in crypto.values())
    found = sections(elf)
    stack = found.get(".stack_dummy", (0, 0))[0]
    spare = budget["ram"] - ram
    print(f"firmware for {board}: flash {flash} of the {budget['slot_payload']} of a slot's payload (the core {core_code}, the "
          f"crypto library {crypto_code}, the SDK and the port the rest); RAM {ram} of {budget['ram']} (the stack {stack} of it), "
          f"{spare} spare of at least {budget['ram_spare_min']}")
    # The C library's allocator may be linked as the initial value of mbedtls's calloc and free pointers, which
    # urdos_crypto_arena_init replaces by the arena before any use (core/src/crypto_random.c); what fails is a call to it
    # from anything but the allocator itself.
    family = {"malloc", "calloc", "realloc", "free", "sbrk", "_sbrk", "_malloc_r", "_calloc_r", "_realloc_r", "_free_r", "__malloc_sbrk_aligned",
              "__wrap_malloc", "__wrap_calloc", "__wrap_realloc", "__wrap_free"}
    allocated = {"malloc", "calloc", "realloc", "sbrk", "_sbrk", "_malloc_r", "_calloc_r", "_realloc_r",
                 "__wrap_malloc", "__wrap_calloc", "__wrap_realloc"}
    code = subprocess.run(["arm-none-eabi-objdump", "-d", str(elf)], check=True, capture_output=True, text=True).stdout
    allocator, function = set(), ""
    for line in code.splitlines():
        head = re.match(r"^[0-9a-f]+ <(.+)>:$", line)
        if head:
            function = head.group(1)
            continue
        callee = re.search(r"\sb(?:l|lx|\.w)?\s+[0-9a-f]+ <([^>+]+)>", line)
        if callee and callee.group(1) in allocated and function not in family:
            allocator.add(f"{function} -> {callee.group(1)}")
    allocator = sorted(allocator)
    failed = 0
    if flash > budget["slot_payload"]:
        print(f"OVER BUDGET: the firmware is {flash - budget['slot_payload']} octets over a slot's payload")
        failed = 1
    if spare < budget["ram_spare_min"]:
        print(f"OVER BUDGET: the firmware leaves {spare} octets of RAM, less than {budget['ram_spare_min']}")
        failed = 1
    if allocator:
        print(f"OVER BUDGET: the C library's allocator is called ({', '.join(allocator)[:600]}): the RAM sum is no peak")
        failed = 1
    return failed


def boot(elf: pathlib.Path, board: str) -> int:
    budget = json.loads((pathlib.Path(__file__).resolve().parent.parent / "budget.json").read_text())["boards"][board]
    flash, ram = flash_and_ram(sections(elf))
    print(f"boot code for {board}: flash {flash} of its {budget['boot_code']}, RAM {ram}")
    if flash > budget["boot_code"]:
        print("OVER BUDGET: the boot code is over its 48 KB")
        return 1
    return 0


def main() -> int:
    if len(sys.argv) == 5 and sys.argv[1] == "--firmware":
        return firmware(pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]), sys.argv[4])
    if len(sys.argv) == 4 and sys.argv[1] == "--boot":
        return boot(pathlib.Path(sys.argv[2]), sys.argv[3])
    build, board = pathlib.Path(sys.argv[1]), sys.argv[2]
    budget = json.loads((pathlib.Path(__file__).resolve().parent.parent / "budget.json").read_text())["boards"][board]
    probe = sys.argv[3] if len(sys.argv) > 3 else "urdos-probe"
    elf = build / f"{probe}.elf"
    objects = core_objects(build / f"{probe}.map")
    code = sum(v["code"] for v in objects.values())
    card = instance(elf, "card")
    store = instance(elf, "store")
    install = instance(elf, "install")
    ram = sum(v["ram"] for v in objects.values()) + card + store + install
    total = sections(elf)
    print(f"UrdOS core in the MCU build for {board} ({budget['what']}; -Os)")
    print(f"{'object':38s} {'code':>8s} {'ram':>8s}")
    for name, sizes in sorted(objects.items(), key=lambda kv: -kv[1]["code"]):
        print(f"{name:38s} {sizes['code']:8d} {sizes['ram']:8d}")
    print(f"{'one card instance':38s} {0:8d} {card:8d}")
    print(f"{'one store, without its map':38s} {0:8d} {store:8d}")
    print(f"{'one installation of a package':38s} {0:8d} {install:8d}")
    print(f"{'core total':38s} {code:8d} {ram:8d}")
    runtime = [sizes for name, sizes in objects.items() if runtime_object(name)]
    print(f"{'of it the applet runtime':38s} {sum(v['code'] for v in runtime):8d} {sum(v['ram'] for v in runtime):8d}")
    # The pinned crypto library has its own row of the plan's budget and does not count against the core.
    crypto = core_objects(build / f"{probe}.map", "liburdos-crypto.a")
    for name, sizes in sorted(crypto.items(), key=lambda kv: -kv[1]["code"]):
        print(f"{'crypto library: ' + name:38s} {sizes['code']:8d} {sizes['ram']:8d}")
    print(f"{'crypto library total':38s} {sum(v['code'] for v in crypto.values()):8d} {sum(v['ram'] for v in crypto.values()):8d}")
    flash, ram_used = flash_and_ram(total)
    print(f"whole probe with C library: flash {flash} (text {total.get('.text', (0, 0))[0]}, constants {total.get('.rodata', (0, 0))[0]}), "
          f"RAM {ram_used} (bss {total.get('.bss', (0, 0))[0]}, stack {total.get('.stack', (0, 0))[0]}); "
          f"the board has {budget.get('slot_payload', budget.get('flash_partition'))} bytes for firmware and {budget['ram']} of RAM")
    print("reported only: the core has no ceiling; the firmware is held to the board (--firmware), its stack "
          "by tools/stack_depth.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
