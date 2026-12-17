---
title: "UX-90: The card declares no extended length, so its applets get none"
state: built
rows: [A299, A134]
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

# UX-90: The card declares no extended length, so its applets get none

**Kind**: extension (a choice the standards leave open). **Clauses**: Java Card Platform Runtime
Environment Specification v3.1 clauses 9.8 (page 96), 9.4.4 and 9.4.4.1 (page 92); ETSI TS 102 221 v18.4 clause 10.1
Table 10.1 (page 79), clauses 10.1.4 and 10.1.6 (page 81) and Annex D (pages 169 and 170); GlobalPlatform Card
Specification v2.4 Table 11-82 (page 216).

## What it is

The Java Card runtime environment leaves extended length to the card: "The card may support extended length APDU
exchanges with the CAD" (JCRE clause 9.4.4). Its package for it is tied to that choice: javacardx.apdu "must be
implemented if and only if the platform supports the extended length APDU format on at least one APDU transfer
protocol" (clause 9.8). UrdOS supports it on none. Every command the card takes, its own and those of its applets, is
short: Lc and Le of one octet (TS 102 221 Table 10.1, clauses 10.1.4 and 10.1.6), at most 255 octets of data. The card says so in every place a
terminal reads it:

- The ATR. The card capabilities in the historical bytes (tag '73') end with an octet coded as in the three examples
  of TS 102 221 Annex D, '15', '17' and '00', each "No extended Lc and Le": '00' for the basic channel alone, '1n'
  with more channels, never a bit above those. <!-- core/src/atr.c:72 channel_capability -->
- The ISD-R, the ECASD and every security domain. The File Control Information of a selection gives '9F65' 'FF', "Maximum
  length of data field in command message" (GPCS Table 11-82): 255 octets for an ES10 function in a STORE DATA, which a
  longer request takes in blocks. <!-- core/src/isdr.c:152 max_data -->
- The answer. A command of extended length is answered '67 00' before the handler of the ISD-R, a domain or an applet
  runs: an Lc of '00' followed by more octets is refused, and so is a command whose length is not 5 + Lc or 6 + Lc. That
  is JCRE clause 9.4.4's answer for a card without extended length under T = 1: "the Java Card RE shall respond to the
  CAD with the error response status SW_WRONG_LENGTH". <!-- core/src/card.c:1277 lc == 0u; core/src/card.c:1285 5u + lc -->
- Under T = 0, an ENVELOPE of the inter-industry class (INS 'C2') goes to the applet selected on its channel, as clause
  9.4.4 has it for a card without extended length: with an applet selected, every command but the card's own (SELECT
  by name, MANAGE CHANNEL and the toolkit's commands of class '80') is the applet's.
  <!-- core/src/card.c:1179 to_applet; core/src/card.c:1607 runtime_command -->

So no applet sees an extended APDU, and the platform has no javacardx.apdu among its packages.

## Why

The card declares no extended length, so the applets get none, and the rule of clause 9.8 holds on its "only if" side.
javacardx.apdu with ExtendedLength comes with T = 1 and extended length at the APDU level (coverage row C1), together
with the ATR's bit for it.

## How it is built

Always, in every build and on every port. The transports (T = 1, the virtual reader, the USB link) carry an APDU of
extended length whole, up to 32 767 octets of data; the card's parse of the command refuses it. No build switch changes
either.

## How it is configured

Nothing to configure.

## How it is operated

A terminal sends short commands. A request to the ISD-R longer than 255 octets goes in STORE DATA blocks (P1 '11' for
each block but the last, '91' for the last, P2 counting from 0). A terminal that sends an extended command gets '67 00',
and nothing of the command's data is kept.

## What it changes on the card, and what it never touches

No file is written for a refused command and none of its data are kept, a block of a request in STORE DATA included.
Short commands are not touched.

## Limits

An applet written for extended length (one that implements javacardx.apdu.ExtendedLength) needs javacardx.apdu on the
card, which comes with row C1. Until then a terminal that would send such an applet more than 255 octets splits them
into commands of the applet's own protocol.

## Tests

`tests/test_conf_atr.c` `test_no_extended_length`: for every channel count a description can hold and every interface
the contacts offer (T = 1, LSI, the termination state), and for the card's own ATR, the card capabilities' last octet has
no bit outside those of Annex D's three examples. `tests/test_isdr.c` `test_no_extended_length`, on every stored
backing: with the ISD-R selected and the gate open, a STORE DATA of case 3E with 256 octets (as the last block and as a
first one), GetEID with an extended Lc and with an extended Lc and Le are each answered '67 00' with nothing kept; the
same GetEID as a short command is answered, and a first block of 255 octets is taken whole. `tests/test_isdr.c`
`test_selection` holds the FCI's '9F65' 'FF'.
