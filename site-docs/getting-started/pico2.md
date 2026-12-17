---
title: "The Pico 2"
---
<!--
SPDX-License-Identifier: GPL-3.0-or-later

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->

# The Pico 2

The board is a Raspberry Pi Pico 2 (RP2350). The firmware (`ports/pico2/`, Pico SDK and CMake) links the meson cross
build of the core. The gate builds it as an ELF for its sizes and its stack; nothing in the project writes to a board.

!!! note "Writing a board is the owner's step"
    The project never flashes a board and never runs a programming tool against one. To put a file on the Pico 2 the
    owner holds BOOTSEL while plugging it in and copies the board file to the drive it shows. `urdos-build` writes that
    file (`board.uf2`) and stops ([urdos-build](../configuration/urdos-build.md)).

## The firmware as an ELF

    meson setup build/m33 --cross-file cross/cortex-m33.ini
    meson compile -C build/m33
    python3 tools/size_report.py build/m33 pico2

Then the firmware, with the recipe of `tools/check.sh` (the SDK and its tools at `PICO_SDK_PATH` and `URDOS_PICO_TOOLS`):

    SDK=<the Pico SDK's folder>
    TOOLS=<the folder of the SDK's cmake and ninja>
    CFLAGS=--specs=picolibc.specs ASMFLAGS=--specs=picolibc.specs PICO_SDK_PATH=$SDK \
        $TOOLS/cmake -S ports/pico2 -B build/pico2 -G Ninja -DCMAKE_MAKE_PROGRAM=$TOOLS/ninja \
        -DPICO_BOARD=pico2 -DPICO_PLATFORM=rp2350-arm-s -DPICO_NO_PICOTOOL=1 -DPICO_NO_UF2=1 -DPICO_CLIB=picolibc
    CFLAGS=--specs=picolibc.specs ASMFLAGS=--specs=picolibc.specs PICO_SDK_PATH=$SDK $TOOLS/cmake --build build/pico2
    python3 tools/size_report.py --firmware build/pico2/urdos_pico2.elf build/pico2/urdos_pico2.map pico2

CMake options (`ports/pico2/CMakeLists.txt`):

| Option | Default | What it adds |
|---|---|---|
| `URDOS_IPAE` | on | the IPAe with its ESipa client among the card's toolkit applications, beside the BIP agent and SCP81's application ([UX-17](../register/ux-17-ipae-default-and-toolkit-session.md)) |
| `URDOS_MASKING` | on | says that the cross build has first-order masks for the long-term AES keys (its meson option `masking`); the configure stops when the cross build was set up otherwise ([UX-35](../register/ux-35-masked-aes-and-keccak.md)) |
| `URDOS_OS_UPDATE` | off | the 48 KB boot code, two OS slots, the trial start ([UX-06](../register/ux-06-os-update.md)) |
| `URDOS_OSBOOT_HYBRID` | off | with the OS update: ML-DSA beside P-256 in the boot code ([UX-13](../register/ux-13-ml-dsa-os-images.md)) |
| `URDOS_EVERY_OPTION` | off | every toolkit application of the core, the IPAe and the OS update in one build, for its size and stack only |
| `URDOS_SELFTEST_START` | off | the card's self-test at the start, on USB power with no reader, its time and outcome on the display ([UX-92](../register/ux-92-self-test.md)) |
<!-- ports/pico2/CMakeLists.txt:149 option(URDOS_IPAE; ports/pico2/CMakeLists.txt:41 option(URDOS_MASKING; ports/pico2/CMakeLists.txt:155 option(URDOS_OS_UPDATE; ports/pico2/CMakeLists.txt:209 option(URDOS_OSBOOT_HYBRID; ports/pico2/CMakeLists.txt:141 option(URDOS_EVERY_OPTION -->

The gate builds the default, the default without the IPAe (`-DURDOS_IPAE=OFF`), `URDOS_OS_UPDATE` and
`URDOS_EVERY_OPTION` variants and holds each to the board's physical limits: each fits an OS slot's payload, the deepest
stack path is at most two thirds of the stack, at least 64 KB of the 532,480 octets of RAM stay free, and the store takes
the TS.48 test profile at least eight times over. The figures each build reaches are on [The Pico 2 in
figures](../reference/board-figures.md).

## Flash layout

`ports/pico2/board.h` and `osboot.h`: the boot area of 64 KB (boot code at `0x000000`, record copies at `0x00C000` and
`0x00D000`, the carry at `0x00E000`), slot 0 at `0x010000` and slot 1 at `0x148000` (each `0x138000`: a 4 KB header
sector and 1,273,856 octets of payload), the store's 383 sectors from `0x280000`, and the life-cycle unit in the flash's
last sector, `0x3FF000`. A default build's firmware sits at the flash's start, as the bootrom starts it.

## Two ways to a terminal

- Over USB: `urdos-host --vpcd --link <device>` on the workstation is the virtual reader's end and forwards to the board
  ([UX-01](../register/ux-01-usb-link.md); the frame format is the repository file `docs/usb-link.md`).
- Through the ISO 7816 contacts on the PIO (`ports/pico2/contact.c`): I/O on GP4, CLK on GP1 and RST on GP2, each through
  1 kOhm, class B. The board takes its power from USB, so the cable stays in while the paddle is in the reader. The
  board's electrical description departs from TS 102 221 ([UD-01](../register/ud-01-board-electrical.md)), and so does
  its supply current ([UD-32](../register/ud-32-board-supply-current.md)); it answers a cold reset before its store is
  mounted ([UD-33](../register/ud-33-atr-before-the-store.md)).
<!-- ports/pico2/contact.c:45 PIN_IO -->

The first run's steps are in the repository file `docs/pico2-first-run.md`, the parts in `docs/pico2-shopping-list.md`.
