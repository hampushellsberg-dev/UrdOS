---
title: "UD-01: The board's electrical description: no clock stop, class B alone"
state: in part
rows: [A125, A430, A431, X10]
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

# UD-01: The board's electrical description: no clock stop, class B alone

**Kind**: deviation. **Decision**: coverage row X10. **Clauses**: TS 102 221 v18.4 clauses 6.2.0 and 6.6 (page 38).

## What it is

The Pico 2 declares class B alone and clock stop "not supported", with TA1 `11` (`95` with its build switch). TS 102 221 v18.4 clause 6.6: "If the UICC supports any other operating conditions even together with
class A, clock stop mode shall be supported". A card with class B and no clock stop departs from it; this page is that departure. The firmware describes the front end it runs on: I/O on GP4, CLK on GP1 and RST on
GP2 through 1 kOhm, and C1 through a 1N5819 into VSYS, beside the USB power the board runs from ([UD-32](ud-32-board-supply-current.md)). <!-- ports/pico2/contact.c:42 PIN_IO --> <!-- ports/pico2/contact.c:43
PIN_CLK --> <!-- ports/pico2/contact.c:44 PIN_RST --> The pins GP18 to GP21 and the supply sense on GP26 of `ports/pico2/board.h` describe a later front end with level translators; the firmware does not use them.
<!-- ports/pico2/board.h:92 PICO2_PIN_RST -->

The board stays mute when it does not see its I/O line high before the ATR: a terminal that follows clause 6.2.0 ("If no
ATR is received, the UICC shall be deactivated and activated with the next higher class") comes back at the next class. <!-- ports/pico2/start.c:129 If no ATR is received -->

## Why

The board's front end has no clock stop: the contacts' code measures the clock once after reset and times every character from that figure, so a clock that stops and
comes back at another rate is not followed; the firmware declares none until the clock can be stopped and restarted on the PIO route (`ports/pico2/board.h`). The
mute start lets the reader come back at 3 V as clause 6.2.0 has it. The board's physical layer (clauses 4, 5 and 6.2.2) is left out. The firmware describes the front
end of the paddle, as its ATR shows. On the terminal's supply the board claims only the class it runs on. Class B reaches its regulator with room (VSYS 2.36 V at the
least, against 1.8 V); class C does not, and the board is mute there; class A is claimed only once it is measured on the terminal's supply, since GP1, GP2 and GP4
take 5 V only while the chip's I/O supply is up, which it is not while the reader's supply rises. Table 6.1's note allows a card one class alone.

## How it is built

Pico 2 only: `pico2_features` in `ports/pico2/board.h` sets the voltage classes, the clock stop and TA1 (`PICO2_TA1`), and
`ports/pico2/main.c` sends the ATR and the MF's FCP from that one description: the TA after T=15 is `02` and the UICC
characteristics byte `20`. <!-- ports/pico2/board.h:155 pico2_features --> The workstation declares clock stop "no
preference".

## How it is configured

Nothing: the board's description has no switch. The speed is [UD-02](ud-02-transmission-factor.md)'s.

## How it is operated

Nothing to operate; a terminal reads the ATR's TA after T=15 and the MF's FCP.

## What it changes on the card, and what it never touches

Only what the card declares.

## Limits

The code in force for the contacts is `ports/pico2/contact.c`. The board's electrical layer (TS 102 221 clause 4.5) and the
ATR's error detection and character repetition (clause 6.3) are deferred, with clock stop on the PIO route (rows A125,
A430, A431).

## Tests

`tests/test_pico2_board.c` holds `pico2_features` against class B alone, no class A or C, clock stop not supported and
TA1 `11`, and the ATR a card with that description sends against the release board's ATR `3B 97 11 80 3F 02 82 80 31 E0
73 F6 21 17 5B` (T=0 alone, TA after T=15 `02`), then with the switch's TA1 `95` the ATR and the MF's FCP against `3B 97 95
80 B1 FE 45 3F 02 82 80 31 E0 73 F6 21 17 D5` (T=1 offered second, characteristics byte `20`). <!-- tests/test_pico2_board.c:454 test_pico2_board -->
`pico2_features` is compiled with the Pico SDK in every board build.
