---
title: "UX-01: The USB link between urdos-host and the board"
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

# UX-01: The USB link between urdos-host and the board

**Kind**: extension. **Clauses**: none (a transport of UrdOS's own); the reader side is the vpcd protocol.

## What it is

A framed byte stream over USB CDC that carries the four things a reader asks of a card (power on, power off,
reset, an APDU) from `urdos-host` on the workstation to the card on the Pico 2. `urdos-host` stays the end of the
virtual reader; with `--link` it forwards to the board instead of running the card itself. No standard defines this
link: it replaces the ISO/IEC 7816-3 contacts while the board is reached over USB.

## Why

The card is reached by the USB route: the modem talks to the SIMtrace2 with its stock card emulation, YggdraSIM's HIL
bridge carries the APDUs to the virtual reader, and the card answers from the board behind it. The frame format is in
the repository file `docs/usb-link.md`.

## How it is built

Always built. Workstation: `urdos-host --link <device>` (the host's end) and `--serve-link [<name>]` (a second
process that plays the board on a pseudo terminal). Pico 2: the firmware's main loop answers link frames on USB CDC
whenever the contacts are idle. <!-- ports/pico2/main.c:806 urdos_link_answer -->
No meson or CMake option switches it.

## How it is configured

Nothing in `urdos-build`. The host waits 1 s for HELLO, 2 s for power on, power off or reset and 5 s for an APDU, 30 s for a self-test. <!-- ports/host/link.h:37 HOST_LINK_HELLO_MS -->

## How it is operated

Frames: start `A5`, type, sequence, two octets of length, payload, CRC-16/CCITT-FALSE. Types `01` HELLO
(answer `81`: version `01`, the ATR's length, the ATR, the build's name), `02` POWER ON, `03` POWER OFF, `04` RESET, `05` APDU, `06` SELF TEST (no payload: a run, `01`: the last report; [UX-92](ux-92-self-test.md)); answers
are the type with `80` set; `FF` ERROR with `01` frame refused, `02` no power, `03` busy.
The longest payload is a command APDU of extended length, `URDOS_EXT_COMMAND_MAX`, 32,776 octets. <!-- core/include/urdos/link.h:36 URDOS_LINK_PAYLOAD_MAX --> One exchange at a
time; nothing is retried by the link. Anyone holding the USB port may send frames: the link has no authentication, as
the contacts have none.

## What it changes on the card, and what it never touches

It starts and ends card sessions exactly as the contacts do (`urdos_card_power_on` and the rest), with the store's
transaction rules unchanged. It never makes up an answer: a lost link closes the reader's connection, and on standard
input the line is answered `!link` and the program ends with 3.

## Limits

The board's USB serial resets it into its boot loader when a host selects 1200 baud (the Pico SDK's default);
UrdOS never selects 1200. The SIMtrace2 sends NULL procedure bytes to the modem while the host waits.

## Tests

`tests/test_link.c` (`test_link_crc`, `test_link_encode`, `test_link_receiver`, `test_link_answer`);
`tests/test_link.py` (a board in Python that fails in each phase); `tests/test_endpoint.py --through-link`; the replay
and the identity test with `link:<device>` in `tools/check.sh`.
