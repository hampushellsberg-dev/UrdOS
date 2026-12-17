---
title: "UX-13: ML-DSA beside ECDSA on OS images"
state: built
rows: [A522, A523, A524]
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

# UX-13: ML-DSA beside ECDSA on OS images

**Kind**: extension. **Clauses**: FIPS 204; outside the card's standards.

## What it is

OS images and orders of format 2 carry an ML-DSA signature (FIPS 204, ML-DSA-65 by default) in a trailer after the
payload, beside the ECDSA P-256 signature of the header. A boot code that holds ML-DSA keys takes format 2 alone and runs
an image only when both signatures verify. The card only verifies.

## Why

UrdOS's choice: ML-DSA, which is safer for more signatures.

## How it is built

Pico 2: CMake `URDOS_OSBOOT_HYBRID` (default OFF), inside the OS update build. Workstation: the same check in the core.

## How it is configured

`urdos-build` `[os.keys]` `operational_ml` and `root_ml` (both or neither); `boot-keys-pq.h` is written; `order ... --ml-key`.

## How it is operated

As UX-06 and UX-07; the format is in the repository file `docs/os-orders.md`.

## What it changes on the card, and what it never touches

Only the boot code's check. The flash layout is unchanged; the payload's room shrinks by the trailer.

## Limits

No image is ever held to one half: a boot code with ML-DSA keys refuses format 1, one without refuses format 2.

## Tests

`tests/test_osupdate_pq.c` (`test_check`, `test_boot_and_rotation`, `test_rotate_cuts`, `test_loader`); `tests/test_pq.c` (`test_sigver`, `test_signer`); `tests/test_pq_reference.py`.
