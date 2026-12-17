---
title: "UD-32: The board is powered from USB and declares more than 10 mA"
state: built
rows: [X10, A77, A330]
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

# UD-32: The board is powered from USB and declares more than 10 mA

**Kind**: deviation. **Decision**: coverage row X10. **Clauses**: TS 102 221 v18.4 clauses 5.2.1 (page
29), 6.2.2 and 6.2.3 (page 34), Table 6.3 (page 35), 11.1.1.4.6.2 (page 93), 13.6 and Table 13.8 (pages 154, 155).

## What it is

The Pico 2 takes its power from USB, not from the terminal. The terminal's supply contact C1 reaches VSYS through a 1N5819,
so whatever USB does not supply is drawn from it. Running, the board draws more than a card may before the terminal grants
more: clause 6.2.2 holds the
card during the ATR to the terminal's minimum of clause 6.2.3, 10 mA by Table 6.4, and clause 5.2.1 holds it to 200 uA
idle at 1 MHz. The board draws about 17 to 34 mA in class B, more during a store write, and more than 200 uA idle. This
page is that departure.

The card says what it draws. EF UMPC's byte 1 (clause 13.6, Table 13.8: "Maximum power consumption of the UICC during the
UICC session") and every ADF's application power consumption (clause 11.1.1.4.6.2, tag `81`: class B `02`, the
current, no reference frequency `FF`) carry the board's figure, 35 mA (`23`), within the 50 mA Table 6.3 gives class B.
<!-- ports/pico2/board.h:145 PICO2_SUPPLY_MA --> The figure is the expected maximum for class B (34.3 mA at 2.7 V, from 47
to 81 mW of the board over VSYS) rounded up, marked expected in `ports/pico2/board.h`. It has not been measured.

## Why

USB supplies the board because a cold start on C1 alone fails in most activations: charging the board's capacitors trips
the reader's current limit. A card that declares `0A` while it draws three times that understates its draw to a terminal that believes it; 10 mA is out
of reach of any store write (the flash alone draws 8 mA typical). The board's physical
layer, clauses 4, 5 and 6.2.2, is excluded (X10) on a development board that is a microcontroller board and no card.

## How it is built

Pico 2 only: `pico2_features` in `ports/pico2/board.h` sets `max_power_ma` to `PICO2_SUPPLY_MA`, never the build's
default (`core/src/features.c`: `0A`, the workstation card's, which draws nothing from the terminal). The ADFs' `81` is
built from the card's description at every SELECT (`core/src/fcp.c`, `application_power`). EF UMPC is a file: the image
tool and an installation write it with the build's description, and a card whose description declares another current
settles the EF UMPC of the file system it starts on, byte 1 and byte 3 the card's, T_OP the profile's, in a transaction of
its start (`core/src/card.c`, `start_platform`; `urdos_umpc_declares`, `urdos_umpc_settle`). A profile installed
on the board is settled with the card's description as it is installed (`core/src/rsp_session.c`). The file is written
once; no later start writes it.

## How it is configured

Nothing: the figure is the board's description, with no switch.

## How it is operated

A terminal reads EF UMPC (SFI `08`) or the ADF's FCP and grants the current in TERMINAL CAPABILITY (clause 14.5.5).

## What it changes on the card, and what it never touches

EF UMPC's byte 1 and byte 3 and the FCP's `81`. The workstation card's figures and files never change.

## Limits

On C1 alone, with the USB cable out, a board that has just run answers with its ATR, and one that starts cold mostly does
not; that use is not supported.

A terminal that grants less than the figure still gets the board's draw: the board has no mode that draws less. The board's
idle current, its current during the ATR and its inrush at activation stay outside clauses 5 and 6.2.2 (X10). Classes A and
C are not claimed ([UD-01](ud-01-board-electrical.md)).

## Tests

`tests/test_pico2_board.c`: `pico2_features` declares `23`, within 10 to 50 mA and other than the build's; an ADF's
FCP carries `81 03 02 23 FF`; a card with the board's description on a platform, on both geometries, reads `3C` in EF
UMPC before its first start with that description and `23` after, with T_OP kept, writes no page at the start after, and
settles the default file system too. `ports/pico2/board.h` holds the figure inside Table 6.3 at compile time.
