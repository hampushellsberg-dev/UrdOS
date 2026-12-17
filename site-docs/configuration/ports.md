---
title: "Ports and board constants"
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

# Ports and board constants

UrdOS has one core and two ports that run it: the workstation card, `ports/host/`, built by meson, and the Raspberry Pi
Pico 2 firmware, `ports/pico2/`, built by CMake on the Pico SDK. This page lists the switches of each port and the
constants of the board. The options of the meson build as a whole are on [Build options](build-options.md).

## The workstation port

`ports/host/` makes `urdos-host` (the card as a process), `urdos-mkimage` (the image tool) and the test programs. Its
switches are the meson options `ipae` and `bip_echo`, which choose the toolkit applications of the build, and the command
line of `urdos-host`, described on [urdos-host flags](host-flags.md). The workstation has no board constants: its store is
a file whose geometry `urdos-mkimage --flash` is given.

<!-- meson.build:512 urdos_host = executable('urdos-host', host_src,; meson.build:527 urdos_mkimage = executable('urdos-mkimage', -->

## The Pico 2 port

The firmware links the meson cross build of the core, which has to exist first, and is built as an ELF for its sizes and
its stack. The project never makes a file to write to a board: the configure step passes `-DPICO_NO_PICOTOOL=1` and
`-DPICO_NO_UF2=1`, and the gate fails if a `.uf2`, `.bin` or `.hex` file or a `picotool` file appears. Putting firmware on
the board is the owner's step and no part of the build.

<!-- tools/check.sh:694 -DPICO_BOARD=pico2 -DPICO_PLATFORM=rp2350-arm-s -DPICO_NO_PICOTOOL=1 -DPICO_NO_UF2=1; tools/check.sh:704 THE PICO 2 $what BUILD MADE A FILE TO FLASH; ports/pico2/CMakeLists.txt:110 liburdos-core.a -->

### CMake switches

Each is `-D<name>=ON` or `OFF` on the CMake configure line. `URDOS_IPAE` and `URDOS_MASKING` are on by default; `URDOS_OS_UPDATE`, `URDOS_OSBOOT_HYBRID` and `URDOS_EVERY_OPTION` are off.

| Switch | Effect |
|---|---|
| `URDOS_IPAE` | on by default: the IPAe with its ESipa client among the card's toolkit applications (`URDOS_IPAE=1` for the firmware's code). The default list is the IPAe, SCP81's application and the BIP agent, in that order. |
| `URDOS_MASKING` | on by default: first-order masks for the long-term AES keys. It has to match the meson option `masking` of the cross build it links, or the configure step stops ([UX-35](../register/ux-35-masked-aes-and-keccak.md)). |
| `URDOS_OS_UPDATE` | the OS update build: a second program `urdos_pico2_osboot`, the boot code that checks the image, and the firmware linked for an OS slot. It adds `osupdate_region.c` and the linker scripts of `osupdate/boot` and `osupdate/firmware`. Without it the firmware sits at the flash's start and the linker holds it to a slot's payload (`default/pico_flash_region.ld`). |
| `URDOS_OSBOOT_HYBRID` | only inside `URDOS_OS_UPDATE`: the boot code verifies ECDSA and ML-DSA both, takes images of format 2 alone, and holds the keys of `osboot_keys_pq.h` (test keys). Off, the boot code links no ML-DSA. |
| `URDOS_EVERY_OPTION` | turns `URDOS_IPAE` and `URDOS_OS_UPDATE` on and builds with every toolkit application of the core, for its size and stack only. The gate checks that the symbols of each application are in the ELF. |
| `URDOS_SCWS_LOCAL`, `URDOS_USAT_INTERPRETER`, `URDOS_ECAT` | only inside `URDOS_EVERY_OPTION`, on there by default unless `URDOS_RELEASE` is on: the SCWS local server, the USAT Interpreter with its receiver and the eCAT client in the list of applications, each with its RAM (`app_ram.c`, 30,424, 6,437 and 1,288 octets). Off, the firmware carries neither the application nor its RAM. The release builds have them off, which the gate holds on `build/pico2-release` ([UX-66](../register/ux-66-optional-applications-off-in-the-release.md)). |

<!-- ports/pico2/CMakeLists.txt:149 option(URDOS_IPAE; ports/pico2/main.c:97 board_applications[]; ports/pico2/CMakeLists.txt:41 option(URDOS_MASKING; ports/pico2/CMakeLists.txt:50 message(FATAL_ERROR "URDOS_MASKING is; ports/pico2/CMakeLists.txt:155 option(URDOS_OS_UPDATE; ports/pico2/CMakeLists.txt:209 option(URDOS_OSBOOT_HYBRID; ports/pico2/CMakeLists.txt:141 option(URDOS_EVERY_OPTION; ports/pico2/CMakeLists.txt:172 pico_add_linker_script_override_path(urdos_pico2 ${CMAKE_CURRENT_LIST_DIR}/default; ports/pico2/CMakeLists.txt:178 add_executable(urdos_pico2_osboot osboot.c osupdate_region.c); tools/check.sh:740 for symbol in urdos_ipae_application -->

`URDOS_OSBOOT_HYBRID` has an effect only when `URDOS_OS_UPDATE` is on, because its definition is inside that block.

<!-- ports/pico2/CMakeLists.txt:151 option(URDOS_OSBOOT_HYBRID sits inside the if (URDOS_OS_UPDATE) block that begins at ports/pico2/CMakeLists.txt:174 if (URDOS_OS_UPDATE) -->

### Cache variables and defines

| Name | Default | Meaning |
|---|---|---|
| `URDOS_M33_BUILD` | `build/m33` of the checkout | the meson cross build the firmware links (`liburdos-core.a` and the crypto libraries). |
| `URDOS_PICO2_STACK` | `0x8400` | the firmware's stack in octets. The RAM's length for the linker is `0x81000` less this, and the stack lies in scratch Y. |
| `URDOS_PICO2_BOOT_STACK` | `0x2000` | the boot code's stack in octets; only in the OS update build. |

<!-- ports/pico2/CMakeLists.txt:36 set(URDOS_M33_BUILD; ports/pico2/CMakeLists.txt:123 set(URDOS_PICO2_STACK 0x8400 CACHE STRING; ports/pico2/CMakeLists.txt:197 set(URDOS_PICO2_BOOT_STACK 0x2000 CACHE STRING; ports/pico2/CMakeLists.txt:136 PICO_USE_STACK_GUARDS=1 -->

The firmware and the boot code are built with the SDK's stack guards on (`PICO_USE_STACK_GUARDS=1`), which put the stack's
bottom into the hardware limit register MSPLIM before `main`, so that a push below the stack faults.

<!-- ports/pico2/CMakeLists.txt:136 target_compile_definitions(urdos_pico2 PRIVATE PICO_USE_STACK_GUARDS=1); ports/pico2/CMakeLists.txt:116 the boot code's stack limited in hardware too -->

### The builds the gate makes

`tools/check.sh` configures and builds the variants of the firmware, each in its own folder under `build/`, and holds each to the
board's limits on [Budget](../reference/budget.md):

| Folder | Switches |
|---|---|
| `build/pico2` | none: the default build, the IPAe among its applications |
| `build/pico2-noipae` | `-DURDOS_IPAE=OFF`; the gate checks that the ELF has no IPAe |
| `build/pico2-osu` | `-DURDOS_OS_UPDATE=ON` |
| `build/pico2-every` | `-DURDOS_EVERY_OPTION=ON` |

<!-- tools/check.sh:718 pico2_build pico2 "DEFAULT"; tools/check.sh:725 pico2_build pico2-noipae "NO IPAE" -DURDOS_IPAE=OFF; tools/check.sh:731 pico2_build pico2-osu "OSU" -DURDOS_OS_UPDATE=ON; tools/check.sh:725 pico2_build pico2-every "EVERY OPTION" -DURDOS_EVERY_OPTION=ON -->

The measured figures of those builds are on [The Pico 2 in figures](../reference/board-figures.md).

## The board's constants

These are fixed in `ports/pico2/board.h`, `osboot.h` and `contact.c`. They are not settings: a change is a change of the
source and of the decision behind it.

### Memory

| Constant | Value |
|---|---|
| flash | 4 MB at `0x10000000`, 256-octet pages, 4,096-octet sectors |
| RAM | `0x82000` octets (532,480) at `0x20000000` |
| firmware slot | `0x138000` each: a 4 KB header sector and 1,273,856 octets of payload |
| slot 0, slot 1 | `0x010000` and `0x148000` from the flash's start |
| store area | 1.5 MB from `0x280000`; the store takes 383 sectors and the life-cycle unit the last sector at `0x3FF000` |
| boot area | 64 KB: the boot code (`0xC000` octets from `0x000000`), two records at `0xC000` and `0xD000`, the carry at `0xE000` (`0x2000`) |
| trial start watchdog | 16,000 ms |

<!-- ports/pico2/board.h:33 #define PICO2_FLASH_BASE; ports/pico2/board.h:35 #define PICO2_FLASH_PAGE; ports/pico2/board.h:64 #define PICO2_RAM_SIZE; ports/pico2/board.h:48 #define PICO2_FIRMWARE_SIZE; ports/pico2/board.h:47 #define PICO2_STORE_AREA_OFFSET; ports/pico2/board.h:58 #define PICO2_LC_OFFSET; ports/pico2/osboot.h:49 #define OSBOOT_SIZE; ports/pico2/osboot.h:50 #define OSBOOT_RECORD_0; ports/pico2/osboot.h:51 #define OSBOOT_RECORD_1; ports/pico2/osboot.h:52 #define OSBOOT_CARRY_AT; ports/pico2/osboot.h:53 #define OSBOOT_CARRY_SIZE; ports/pico2/osboot.h:67 #define OSBOOT_TRIAL_WATCHDOG_MS -->

This is the layout. `urdos-build` has it in one table, `tools/urdos_build/layout.py`, so that its board file and the
firmware agree.

### Contacts

| Constant | Value |
|---|---|
| I/O | GP4 |
| CLK | GP1 |
| RST | GP2 |
| the reader's clock taken as a clock | 500 kHz to 10 MHz (TS 102 221 v18.4 clause 5 gives 1 to 5 MHz; the rest is room) |

<!-- ports/pico2/contact.c:42 #define PIN_IO 4u; ports/pico2/contact.c:43 #define PIN_CLK 1u; ports/pico2/contact.c:44 #define PIN_RST 2u; ports/pico2/start.h:66 #define PICO2_CLK_MAX_HZ -->

The card's electrical description in the ATR comes from `pico2_features`: the voltage class B alone, clock stop not supported, TA1
`11` with T=0 alone; the firmware's CMake option `URDOS_PICO2_T1_OFFER` gives TA1 `95` with T=1 offered beside T=0, and
`-DPICO2_TA1=0x96u` gives `96` ([UD-02](../register/ud-02-transmission-factor.md)). The front end is the paddle, with I/O, CLK and
RST each through 1 kOhm. That departs from TS 102 221 v18.4 clause 6.6, which asks a card with a class other than A to support
clock stop ([UD-01](../register/ud-01-board-electrical.md)). `tests/test_pico2_board.c` holds `pico2_features` against the ATR and
the MF's FCP the board sends.

<!-- ports/pico2/board.h:160 board.clock_stop = URDOS_CLOCK_STOP_NOT_SUPPORTED; ports/pico2/board.h:161 board.ta1 = PICO2_TA1; ports/pico2/board.h:125 clause 6.6; ports/pico2/contact.h:24 class B alone -->

The pins GP18 to GP21 and GP26 are written in `board.h` for a front end with level translators and are not used by
the firmware.

<!-- ports/pico2/board.h:92 #define PICO2_PIN_RST 18u; ports/pico2/board.h:96 #define PICO2_PIN_VCC_SENSE 26u -->

### Cross files

`cross/cortex-m33.ini` and `cross/cortex-m3.ini` are the meson cross files of the two MCUs. The M33 is the Pico 2's RP2350.
The M3 is the SAM3S4B of the SIMtrace2, measured and never held to a limit. Both set `minsize`.

<!-- cross/cortex-m33.ini:35 c_args = ['-mcpu=cortex-m33'; cross/cortex-m3.ini:28 c_args = ['-mcpu=cortex-m3'; budget.json:17 "report_only" -->

The Bus Pirate 6's header, `ports/buspirate6/`, is kept as it was read, and no build uses it.

<!-- meson.build:473 Bus Pirate 6's -->
