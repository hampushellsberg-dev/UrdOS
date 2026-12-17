---
title: "UD-02: The transmission factor (512,32) is not offered by default"
state: in part
rows: [A125, A126, A430, A431]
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

# UD-02: The transmission factor (512,32) is not offered by default

**Kind**: deviation. **Decision**: TA1 '95' and T=1 on the board's contacts with the build switch; the release board offers '11' with T=0 alone.
**Clauses**: TS 31.101 v19 clause 6A.3.2; TS 102 221 v18.4 clause 6.3.2; TS 102 230-1 v17.3 clause 6.5.4.

## What it is

TS 31.101: "cards and terminals supporting an application based on the present specification shall support the
transmission factor (F,D)=(512,32)". TS 102 221 asks (512,8) and (512,16) beside (372,1): "other values may also be
supported". The workstation card offers TA1 `95` (512,16) and takes PPS1 `94` or `95`. The release board offers TA1 `11`
(372,1) with T=0 alone, the offer the rig has run; its build switch `PICO2_T1_OFFER` gives TA1 `95` with T=1, taking
PPS1 `94` or `95`. (512,32) is built on the board's contacts and is not offered by default: a board built with TA1 `96`
offers it and takes PPS1 `94`, `95` or `96`.

## Why

The value is `95` on the USB route, where the SIMtrace2's stock card emulation answers the modem from the ATR. The
board's switch offers the two pairs TS 102 221 clause 6.3.2 makes mandatory. (512,32) on the board is not measured on
the reader's supply (coverage row A125), so `96` is one definition of the build away and not its default. D = 64 is
offered on no route: Table 6.6 asks edges of 400 ns, which are not measured on the paddle. The release board keeps `11`,
since (512,16) and T=1 are not measured on it; the switch offers them.
<!-- design/coverage.tsv A125 -->

## How it is built

`core/src/iso_t0.c` `pps1_d`: a PPS1 with F = 512 (code `9`) and D = 8, 16 or 32 (codes `4`, `5`, `6`) is taken up to
the D the ATR's TA1 offered with F = 512, so `95` takes `94` and `95`, `96` all three, `11` none; any other PPS1 is answered
without PPS1. `ports/pico2/board.h` `PICO2_TA1` (`11`; `95` with the switch `PICO2_T1_OFFER`; `96` with `-DPICO2_TA1=0x96u`) is the
board's TA1. On the board the
PIO's clock divider is the system clock times F / D over eight times the reader's clock measured before the ATR
(`ports/pico2/contact.c` `set_speed`): with 8 fractional bits and the clock counted over 1 ms, each pair from (512,8) to
(512,32) at 1 to 5 MHz is timed to better than 1/1000 of an etu over a character, and the start bit is found to 1/8 etu
at every speed. <!-- core/src/iso_t0.c pps1_d --> <!-- ports/pico2/board.h PICO2_TA1 --> <!-- ports/pico2/contact.c set_speed -->

## How it is configured

The workstation's TA1 is the build's (`core/src/features.c`). The board's is `PICO2_TA1`, a definition of the firmware's
build; nothing changes it at run time. The firmware's CMake option `URDOS_PICO2_T1_OFFER` (`-DURDOS_PICO2_T1_OFFER=ON`,
which defines `PICO2_T1_OFFER=1`) builds TA1 `95` with T=1; without it the board offers (372,1) and T=0 alone.

## How it is operated

A PPS whose PPS1 is not offered is answered without PPS1 and the speed stays (372,1). After a PPS that is taken the
characters go at the new (F,D) from the next character, in T=0 and in T=1.

## What it changes on the card, and what it never touches

Only the speed.

## Limits

D = 32 is not offered by default on any route. With `96` on the board, a character of T=1 comes every 35 us at 5 MHz;
the receiver's FIFO holds 8 of them while the CPU is busy elsewhere.

## Tests

`tests/test_iso_t1.c` (`test_pps`); the PPS cases of `tests/test_conf_t1.c`; `tests/test_pico2_board.c`: the release
board's ATR with TA1 `11` and T=0 alone, then with the switch's offer `95` and `94` are taken and `96` only where the build's TA1 is `96`, `97` and an F other than 512 never; a
description with `96` takes `94`, `95` and `96` at 64, 32 and 16 clock cycles an etu; with the workstation's `95`,
`96` is not taken. `tests/test_pico2_start.c` (`test_pps_t1_during_start`): the PPS to each pair answered during the
board's start, the speed changed after it.
