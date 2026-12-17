---
title: "UX-11: Two-tier OS keys and their rotation"
state: built
rows: [A516, A517]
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

# UX-11: Two-tier OS keys and their rotation

**Kind**: extension. **Clauses**: none (UrdOS's own).

## What it is

The boot code holds up to four public keys. One may be the root key, kept offline by the owner, which signs only rotations
and recovery; the operational key signs updates, reflashes, deletes and terminates. A rotation, signed by the bound
root, replaces the operational key in the boot record atomically and without a reset.

## Why

UrdOS's choice: the OS update handles the rotation of its keys as well. "The same key" of the OS orders reads as the same root.

## How it is built

As UX-06. The boot code is built with the keys (`ports/pico2/osboot_keys.h`, `OSBOOT_ROOT_KEYS`).

## How it is configured

`urdos-build` `[os.keys]` (`operational`, `root`, their indexes 0 to 3, which differ); `urdos_build.py keygen` and `boot-keys`.

## How it is operated

`urdos_build.py order rotate --key root.pem --key-index N ... --rotation N --new-key new-op.pem`, loaded through the OS
update application. After a rotation images and orders name key index 4.

## What it changes on the card, and what it never touches

It changes the boot record's operational key only. A delete drops the root binding; the counts of rotations and installations never fall.

## Limits

A boot code without a root key has one tier and takes no rotation.

## Tests

`tests/test_osupdate.c` (`test_tiers`, `test_rotate_cuts`); `tests/test_osupdate_pq.c` (`test_boot_and_rotation`, `test_rotate_cuts`).
