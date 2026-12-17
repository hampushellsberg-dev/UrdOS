---
title: "UX-26: T=1: the card resolves '61 XX' and '6C XX' itself"
state: built
rows: []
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

# UX-26: T=1: the card resolves '61 XX' and '6C XX' itself

**Kind**: extension. **Decision**: the card's own choice. **Clauses**: TS 102 221 v18.4 clauses 7.3.1.1.4, 7.3.1.1.5, 7.3.2, Annex C C.1.7; TS 102 230-2 v17.5 clause 6.9.1.7.6.

## What it is

Over T=1 the card plays both ends of T=0's transport layer: `61 XX` and `6C XX` are resolved inside with GET
RESPONSE, up to 3 rounds; a warning with data waiting is fetched and goes out with it. With no Le, or a short Le below
256, data left over is fetched and dropped (at most 512 rounds), and `6F00` is given if `61` persists. A Le of `00`
keeps `61 XX` for the chain of a response over 256 octets (SGP.22 v2.7 clause 5.7.2).

## Why

The card's own choice: the clauses give the terminal's transport layer this work; on T=1 the card does it so that no T=0 procedure byte reaches the terminal.

## How it is built

Always built <!-- core/src/iso_t1.c:576 urdos_t1_apdu -->; offered in the ATR only with `urdos-host --t1` (TD2 `B1`, IFSC 254,
BWI 4, CWI 5), and in the Pico 2's ATR, where the contacts run T=1 after a PPS that selects it
(`ports/pico2/contact.c` `t1_session`).

## How it is configured

Nothing.

## How it is operated

Nothing to operate.

## What it changes on the card, and what it never touches

Nothing beyond the answer: the data is not made twice.

## Limits

The drop and the `6F00` are UrdOS's.

## Tests

`tests/test_t1_vpcd.py` (no T=0 procedure bytes over T=1); `tests/test_iso_t1.c`; `tests/test_conf_t1.c`.
