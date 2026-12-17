---
title: "Getting started"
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

# Getting started

This section takes you from a checkout to a card you can talk to: build and test here, then
[the workstation card](workstation-card.md), [card images](images.md), [your own certificates and development
kit](your-own-material.md) and [the Pico 2](pico2.md). Nothing in it writes
to a board: putting a file on the board is the owner's step.

Every command is run from the root of the checkout.

## What you need

[Installation](install.md) has the commands and the links for all of it, step by step. In short:

- A C11 compiler, meson 0.60 or newer (`meson.build`: `meson_version: '>=0.60.0'`), ninja, Python 3.
- A Python with pySim (its SAIP support), `cryptography` and `pyscard`, for the script tests and the image tools. The
  gate finds it as `URDOS_PYSIM_PYTHON`, else as `python3` on the `PATH`.
- The specification library, for the tests that read real profile packages and for the TS.48 test profile (meson option
  `urdos_spec_library`, empty by default, or the environment variable `URDOS_SPEC_LIBRARY`). Tests that need it skip
  themselves when neither names it, and say so.
- For the tests that act as a server, and for a card of your own: certificates you bring, as
  [your own certificates and development kit](your-own-material.md) describes.
- For the virtual reader: the `vsmartcard-vpcd` driver. Installing it restarts the PC/SC service; it is a system package
  and the machine owner's to install.
- For the Pico 2 firmware as an ELF: `arm-none-eabi-gcc` with picolibc, the Pico SDK, and its CMake and ninja.
- For an applet runtime's compat build only: a Java Card development kit of your own, under its licence
  ([how the build takes it](your-own-material.md#the-java-card-development-kit)). UrdOS ships none, and the default build
  reads none.

## Build and test

Put the Python with pySim first on `PATH` before the first `meson setup`: meson picks `python3` at setup time, and a
build set up with the system Python builds but fails the script tests for want of pySim.

    export PATH=/path/to/pysim-venv/bin:$PATH
    meson setup build/host
    meson compile -C build/host
    build/host/urdos-tests                      # the unit suite
    meson test -C build/host --print-errorlogs  # every test entry

This makes `build/host/urdos-host` (the card as a process), `build/host/urdos-mkimage` (the image tool),
`build/host/urdos-tests` (the unit suite) and the fuzz target `build/host/urdos-fuzz`.

## Build options

meson options (`meson setup build/x -D<name>=<value>`; `meson_options.txt`), with their defaults; the whole list is on
[meson options](../reference/meson-options.md):

| Option | Default | What it adds |
|---|---|---|
| `ipae` | true | the IPAe with its ESipa client in `urdos-host`, inactive for a terminal that declares IPAd support ([UX-04](../register/ux-04-ipae-timers.md), [UX-17](../register/ux-17-ipae-default-and-toolkit-session.md)) |
| `bip_echo` | false | the BIP echo test application in `urdos-host`; excludes `ipae` |
| `elf_upgrade` | false | GP Amendment H ELF Upgrade ([UX-09](../register/ux-09-elf-upgrade.md)) |
| `scws_tls_legacy` | false | TLS 1.0 and 1.1 for the Smartcard Web Server ([UD-04](../register/ud-04-scws-tls-12.md)) |
| `suci_hybrid` | auto | the hybrid SUCI scheme 0xC, on for the workstation, off for cross builds ([UX-14](../register/ux-14-hybrid-suci.md)) |
| `euiccinfo2_uicc_capability_bits` | true | five uiccCapability bits in EUICCInfo2 |
| `euiccinfo2_more_claims` | true | further EUICCInfo2 declarations |
| `masking` | true | first-order masks over the long-term AES keys ([UX-35](../register/ux-35-masked-aes-and-keccak.md)) |
| `cattp_retries` | 3 | the BIP agent's maximum of CAT_TP retries, 1 to 255 ([UX-52](../register/ux-52-cattp-retries-setting.md)) |
<!-- the default of ipae; meson_options.txt:23 option('ipae' -->

The Pico 2's CMake options are on [the Pico 2](pico2.md) page.

## The gate

`tools/check.sh` is the gate for every change: the build and the tests, the second implementations of the algorithms, the
sanitizers, the fuzz target, the replay of a recorded terminal on an image of the TS.48 test profile (also through the
USB link, with a second `urdos-host` playing the board), the conformance tables, the licence headers, the MCU cross
builds, and the Pico 2 firmware as an ELF held to the board's physical limits (`budget.json`). It fails if a UF2, binary
or hex file or `picotool` appears in a firmware build. `tools/citations.sh` checks that the sources' citations resolve.
The build and the gate are heavy: run the gate with nothing else on the machine.
