---
title: "UX-02: The store's pages ciphered and tagged, and the board's sealing"
state: in part
rows: [A379, A396, A401, A402, A408]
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

# UX-02: The store's pages ciphered and tagged, and the board's sealing

**Kind**: extension. **Decision**: coverage row C25. **Clauses**: none for the store; SGP.25 v2.1 for what sealing answers to.

## What it is

The store (the card's non-volatile memory, a ring of pages on NOR flash) can cipher every page and carry a tag
that proves it. On the workstation the pages are ciphered (AES in CTR mode) and tagged (CMAC, 64 bits) under a test key
written in the source. On the board the store is in clear until the board is sealed: then the key lives in the RP2350's
OTP and the debug port is closed. No standard defines a card's storage format; this is UrdOS's own.

## Why

The store writes a changed page as a new copy and erases the old one later, so an old PIN or a replaced key would stay
readable in the flash until its unit is erased; the answer is to encrypt the pages with a key in the chip's OTP, with
sealing, and the store has the place for it, with a test key on the workstation. Sealing is a step of its own, taken by
the owner.

## How it is built

Workstation: always on for a flash file (`ports/host/store_cipher.c`, `urdos_host_store_cipher`); a flash file made with `:clear` in its geometry has no cipher. Pico 2: the store is in clear until the owner seals the board; sealed, the cipher takes its key from the OTP. <!-- ports/pico2/main.c:269 No cipher until the board is sealed --> The core's interface
is `urdos_store_cipher`: `apply` and `tag`. <!-- core/include/urdos/store.h:56 urdos_store_cipher -->

## How it is configured

`urdos-mkimage --flash <page>:<erase unit>:<units>[:clear]`; `urdos-build` writes the board's store in clear. The sealing is the owner's step, written once and irreversible; the builder prepares its data and never writes it.

## How it is operated

Nothing is operated: the cipher works under every store write and read.

## What it changes on the card, and what it never touches

Every page of the store. A page whose checksum holds and whose tag does not counts as a fault toward the card's
termination (UX-05). It never touches the firmware, the boot area or the life-cycle unit.

## Limits

The workstation key protects nothing: it is in the source. Without sealing the board's flash is readable over the debug port and BOOTSEL. A store can be rolled back by writing an old copy of the flash;
the monotonic counter in the OTP against that is written at sealing.

## Tests

`tests/test_store.c` (`test_tag_vectors`, `test_tag_bits`, `test_forged_mount`, `test_tag_refusals`,
`test_card_tagged`, and the power-cut suite `test_power_cuts` on all three geometries); `tests/store_tag_reference.py`;
`tests/test_store_tags.py`.
