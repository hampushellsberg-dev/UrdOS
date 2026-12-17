---
title: "UD-03: OTA counters per security domain, key version and TAR"
state: built
rows: [A390, A514]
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

# UD-03: OTA counters per security domain, key version and TAR

**Kind**: deviation. **Clauses**: TS 102 225 v19 clause 5.1.4 and Annex A.1; TS 102 226 v19 clause 6.1.

## What it is

TS 102 225 v19 Annex A.1: "For each Security Domain, a dedicated counter shall be associated to each key version".
UrdOS keeps one counter for each security domain, key version and receiving application (TAR): two applications under
one domain's key set never share a counter, and a packet to one moves no other's. The ISD-R and the ISD-A have their own.

## Why

UrdOS's choice: the OTA counters are split per ISD-P and per application (TAR); the ISD-R has its own and the ISD-A has its own.

## How it is built

Always built. <!-- core/src/ota_counter.c:24 urdos_ota_counter -->

## How it is configured

A counter with no record starts at its key set's counter (the profile's keyCounterValue).

## How it is operated

A sender keeps one counter per TAR. A packet whose counter is not higher than that TAR's is refused with the PoR
status of TS 102 225 (`02` low, `03` high, `04` blocked).

## What it changes on the card, and what it never touches

An object of counters per domain, made with the domain in one transaction, on the profile's file system (or the
platform's for the ISD-A and the ISD-R). Deleting a profile, a domain or a key set removes its counters. No firmware-level
key or switch reaches a counter.

## Limits

A counter at `FF FF FF FF FF` is blocked; nothing is sent on it.

## Tests

`tests/test_ota_counter.c` (`test_per_tar`, `test_values`, `test_full`, `test_lifetime`, `test_holders`, `test_made_with_domain`, `test_profiles`); `tests/test_ota_counter_writers.py`.
