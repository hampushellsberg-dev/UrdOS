---
title: "UX-16: A failed entropy test answers '6F00'"
state: built
rows: [A437, A438, A439, A441]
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

# UX-16: A failed entropy test answers '6F00'

**Kind**: extension. **Clauses**: NIST SP 800-90B clauses 4.3 and 4.4; SP 800-90A r1 clause 11.3; TS 102 221 v18.4 Table 10.16.

## What it is

The card's entropy source runs SP 800-90B's health tests: a start-up test at every power-on and reset and continuous
tests on every sample. A failure latches: the source gives no output until a start-up test passes, and every command
that needs a random number answers `6F00` for the rest of the card session. Which status word a card gives here is UrdOS's
choice.

## Why

SP 800-90B clause 4.3 item 2, no output after a failure; the failure is not counted toward termination.

## How it is built

Always built. <!-- core/src/entropy.c:58 urdos_entropy --> The workstation reads `/dev/urandom` as noise (`--noise <file>` for 32 octets of a file); the Pico 2 reads the RP2350's TRNG.

## How it is configured

Nothing.

## How it is operated

Nothing to operate. The reasoning, requirement by requirement, is the repository file `docs/entropy-source.md`.

## What it changes on the card, and what it never touches

The stored seed stays untouched in a failed session.

## Limits

The latch holds for the rest of the card session; a power-on or a reset runs the start-up test again.

## Tests

`tests/test_entropy.c` (`test_rct`, `test_apt`, `test_stream`, `test_drbg_health`, `test_entropy_card`: GET CHALLENGE `6F00` after a failure); `tests/test_entropy_doc.py`.
