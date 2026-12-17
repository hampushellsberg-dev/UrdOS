---
title: "UX-07: OS orders: update, keep profiles, reflash, delete, terminate; the factory reset"
state: built
rows: [A501, A502, A503, A518, A520]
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

# UX-07: OS orders: update, keep profiles, reflash, delete, terminate; the factory reset

**Kind**: extension. **Clauses**: none (UrdOS's own orders); SGP.22 v2.7 clause 2.4.13.

## What it is

Signed orders the boot code takes over the OS's life: an update (ends in a factory reset), an update that keeps
the profiles, a reflash of the same version, a delete (wipes everything, identity included) and a terminate. A factory
reset keeps the EID with its keys and certificates and the key sets the image made, and sets every counter back to 0.

## Why

During a delete or an update everything is factory reset (update) or completely wiped (delete). The EID with its keys
and certificates is retained, but all counters are rolled back to 0 (factory), and an update can retain the profiles,
set by an update flag. The factory key sets come back; a reset at or below the rollback floor is refused. The orders
handle the update, the reflash and the delete or terminate.

## How it is built

As UX-06: the Pico 2's `URDOS_OS_UPDATE`, or `urdos-host --firmware`.

## How it is configured

`urdos_build.py order (delete|terminate|rotate|update|update-retain|reflash) --key <pem> --running <image>
--rollback N --out <file>`; see [urdos-build](../configuration/urdos-build.md).

## How it is operated

Orders go in through the OS update application (UX-06). Verdicts: ROOT, BOUND, REPLAY, UNCONFIRMED, LIFECYCLE,
FLAGS, LENGTH (repository file `docs/os-orders.md`). A delete or terminate names the card's EID and the installation.

## What it changes on the card, and what it never touches

Kept by a factory reset: the EID, its keys and certificates, the factory ISD-A key sets (at most four) and ISD-R key
sets (at most two). With "retain profiles" the profiles and their counters stay as they are. Everything else is erased or
back to 0. The carry is a 0x2000-octet area at 0x00E000 that holds what a factory reset keeps. <!-- ports/pico2/osboot.h:53 OSBOOT_CARRY_SIZE 0x -->

## Limits

An update is refused during a trial (UNCONFIRMED). A terminate needs a board with a life-cycle unit.

## Tests

`tests/test_osupdate.c` (`test_delete`, `test_reset_rows`, `test_factory_reset`, `test_order_rows`,
`test_os_terminate`, `test_reset_floor`, `test_application_orders`, `test_isda_reset`, `test_isdr_reset`,
`test_carry_worst`).
