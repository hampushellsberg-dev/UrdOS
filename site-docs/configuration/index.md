---
title: "Configuration"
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

# Configuration

This section says where every setting of UrdOS lives and when it takes effect. A setting is made at one of four times,
and the time decides what has to be done to change it.

| When | Place | What it sets | To change it |
|---|---|---|---|
| build time | the meson options (`meson_options.txt`) | which features and declarations a binary has: [Build options](build-options.md), [meson options](../reference/meson-options.md) | `meson configure`, then build again |
| build time | the Pico 2's CMake switches and defines | which applications and boot code the firmware has, its stack: [Ports](ports.md) | configure and build the firmware again |
| build time | the board's constants (`ports/pico2/board.h`, `osboot.h`, `contact.c`) | flash layout, RAM, contact pins, the board's ATR description: [Ports](ports.md) | change the source and build again |
| build time | `budget.json` | the board's limits that the gate holds a build to: [Budget](../reference/budget.md) | change the file; the gate holds the next build to it |
| image time | the provisioning script (`urdos-mkimage <script>`) | the profile's files, PINs, authentication parameters, domains and packages: [The image script](image-script.md) | make the image again |
| image time | `urdos-mkimage --flash` arguments | the store's geometry, the number of profile slots, whether the store is ciphered: [The image script](image-script.md) | make the image again |
| image time | the identity folder and `urdos-build`'s configuration | the eUICC's identity, addresses, Rules Authorisation Table, key sets, OS keys, the IPAe's timers and the initial eIM: [urdos-build](urdos-build.md), [its keys](../reference/urdos-build-keys.md), [Platform items](../reference/platform-items.md) | build the image again and put it on the card |
| start time | `urdos-host` arguments | which image, which noise, T=1, the LSE base, which mode: [urdos-host flags](host-flags.md) | stop the process and start it again |
| run time | commands to the card | PIN states, the default address, the eIM configuration, the IPAe's poll interval, the settings of the Fallback Mechanism and the Profile Rollback, a poll at once, the polling applet's settings: [Run-time settings](runtime-settings.md) | send the command, by whom it allows |

<!-- meson_options.txt:23 option('ipae'; ports/pico2/CMakeLists.txt:149 option(URDOS_IPAE; ports/pico2/board.h:47 #define PICO2_FIRMWARE_SIZE; budget.json:21 "slot_payload"; ports/host/provision.c:418 static void op_directory; ports/host/mkimage.c:281 (argc == 5 || argc == 6) && strcmp(argv[1], "--flash"); tools/urdos_build/plan.py:305 known_keys(c, "isd_r"; ports/host/main.c:721 int main(int argc, char **argv); core/src/pin.c:102 urdos_sw urdos_cmd_verify_pin -->

The settings of one card are therefore in three layers. The binary decides what the card can do. The image decides what the
card is: its identity, its profile and its keys. The commands decide what the card does from one day to the next, within what
the image allows.

## Where the files are

| Page | What it holds |
|---|---|
| [Build options](build-options.md) | the meson options together, the defines they set and the builds they reach |
| [Ports and board constants](ports.md) | the workstation port, the Pico 2's CMake switches and the board's constants |
| [The image script](image-script.md) | every directive of the script `urdos-mkimage` reads |
| [urdos-build](urdos-build.md) | the image builder: surfaces, commands, the configuration file |
| [urdos-host flags](host-flags.md) | the workstation card's command line |
| [Run-time settings](runtime-settings.md) | what commands change, and who may send them |

The tables the tree already holds are generated from it and are in the reference section:
[meson options](../reference/meson-options.md), [status words by command](../reference/status-words.md),
[platform items](../reference/platform-items.md), [budget](../reference/budget.md),
[urdos-build keys](../reference/urdos-build-keys.md), [coverage](../reference/coverage.md) and
[the Pico 2 in figures](../reference/board-figures.md). `tools/check.sh` fails when one of them differs from what
`tools/gen_docs.py` makes of the tree.

## What the tools read from the environment

Only the gate and its tests read environment variables, and none of them has a default: `URDOS_SPEC_LIBRARY` (the
specification library, also the meson option `urdos_spec_library` when that is empty), `URDOS_PACKAGE_SAMPLES` (more
profile packages, likewise `urdos_package_samples`), `URDOS_PYSIM_PYTHON` (the Python with pySim; else `python3` on the
`PATH`), `URDOS_PYSIM`, `URDOS_PYSIM_CHECKOUT` and `URDOS_SGP26_CERTS` (pySim's ASN.1 modules, its checkout, the SGP.26
test certificates), `URDOS_PQ_VECTORS` and `URDOS_TEST_IDENTITY` (NIST's ACVP vectors, an eUICC test identity),
`YGGDRASIM_CHECKOUT`, `YGGDRASIM_PYTHON` and `YGGDRASIM_TREE` (the citation checker and YggdraSIM), and `PICO_SDK_PATH`
and `URDOS_PICO_TOOLS` (the Pico SDK and its tools). A step or test whose variable is not set is skipped and says so.
`urdos-mkimage` and `urdos-build` read none of them. `urdos-host` reads only `URDOS_LINK_WAIT_FACTOR` (1 to 16, default
1), which lengthens every wait on the USB link; the tests that load packages through the link set it.

<!-- tools/check.sh:35 What the gate reads beside the tree; tests/spec_library.py; tools/citations.sh:26 YGG=${YGGDRASIM_CHECKOUT; ports/host/link.c:62 getenv("URDOS_LINK_WAIT_FACTOR") -->
