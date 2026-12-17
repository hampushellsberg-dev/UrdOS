---
title: "UX-06: Signed OS images, the OS update application and the trial start"
state: built
rows: [A71, A92, A408, A409, A410, A500, A505, A508]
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

# UX-06: Signed OS images, the OS update application and the trial start

**Kind**: extension. **Clauses**: SGP.22 v2.7 clause 2.4.13; SGP.21 v3.1 clause 4.15 Tables 39 and 40; SGP.25 v2.1 Annex A.

## What it is

The card OS is a signed image in one of two firmware slots, started by a boot code that checks it first. A new
image is loaded into the slot that does not run by an OS update application, armed, and started on trial at the next
start; if it does not confirm itself within 3 starts the image before it runs again. SGP.22 lets an eUICC have an OS
update mechanism and leaves it "implementation-specific": the image format, the application, its AID and its status
tag are UrdOS's own.

## Why

Images are signed by the project's own key; an image that is signed but does not start falls back to the one before
it. The firmware allows a new OS to be installed only when no current OS is present.

## How it is built

Pico 2: CMake `URDOS_OS_UPDATE` (default OFF; on with `URDOS_EVERY_OPTION`) builds the 48 KB boot code and links the
firmware to run from a slot. Workstation: `urdos-host --flash <file> --firmware <region>`; without `--firmware` nothing of
it runs. Layout: boot code `0x000000`, record copies `0x00C000` and `0x00D000`, carry `0x00E000`, slots of `0x138000` at
`0x010000` and `0x148000` (payload at most 1,273,856 octets).

## How it is configured

`urdos-build` `[os]` (`version`, `sgp22`, `rollback`, `impact`, `reboots`, `payload`, `boot_elf`) and
`[os.keys]`; see [urdos-build](../configuration/urdos-build.md). The format is in the repository file `docs/os-orders.md`.

## How it is operated

The OS update application: AID `F0 55 52 44 4F 53 2D 4F 53 55` (`F0` then "URDOS-OSU"). The image comes in STORE
DATA blocks (GPCS v2.4 clause 11.11), as many sequences as it needs; an image refused is `6A80` (a payload longer than the slot takes `6A84`, a region that fails `6581`), with the reason in the status.
GET DATA tag `FF70` gives the status (tags `87` running image, `8D` installs, `8F` rotations, `90` bound root key hash,
`91` operational key index, `92` reset floor). Who may load: anyone who can send the commands (the OS Manager is a device
application, SGP.21 Annex K.3); only an image signed with a key the boot code holds is armed or run.

## What it changes on the card, and what it never touches

It writes only the slot that does not run, the carry and the record's state. The first image binds its keys; an
update ends in a factory reset (UX-07). It never reads or overrides anything inside a security domain.

## Limits

A payload ciphered for transport is refused by name: the cipher of the image belongs to sealing. Trial starts: `URDOS_OSU_TRIAL_STARTS` 3; the trial watchdog 16 s. A firmware older than store format 3, started on a store that format 3 made, answers a format error and starts a card
without files (UX-15).

## Tests

`tests/test_osupdate.c` (`test_header`, `test_admit`, `test_boot`, `test_boot_cuts`, `test_application`,
`test_load_cuts`, `test_declaration`); `tests/test_os_image.py` (the second implementation, `tools/os_image.py`).
