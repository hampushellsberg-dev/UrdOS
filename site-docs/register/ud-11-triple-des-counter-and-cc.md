---
title: "UD-11: Triple DES packets ask for a counter and a CC of 8; PUT KEY reads '82' as DES"
state: built
rows: [A566]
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

# UD-11: Triple DES packets ask for a counter and a CC of 8; PUT KEY reads '82' as DES

**Kind**: deviation. **Decision**: the card's own choice for '82'. **Clauses**: TS 102 225
v18.0.0 clauses 5.1.1, 5.1.2, 5.1.3.1 and Table 1 (pages 12 to 15); GPCS v2.4 Table 11-16; TS 103 481 v16.6 Annex C.1.

## What it is

Three places where the card's triple DES ([UX-38](ux-38-triple-des-backward-compatibility.md)) is narrower or wider than
the text:

- TS 102 225 v18.0.0 asks for counter settings '10' or '11' with AES alone ("AES shall be used together with counter
  settings (b5 and b4 of the first octet of SPI) 10 or 11"); with DES it allows '00' and '01'. The card asks for '10' or '11' under triple DES too, and drops a
  packet without.
- Table 1 gives the CC a typical length of 8 and a minimum of 4. A triple DES KID's CC is the whole last block, 8 octets;
  a packet whose header length says 4 under a triple DES KID is dropped. The key data value of TS 102 226
  clause 8.2.1.5.1 carries a MAC length for an AES KID alone, so a triple DES key has none to say otherwise.
- GPCS v2.4 Table 11-16 has '82' "Reserved for historical reasons"; TS 103 481 v16.6 Annex C.1 sends '82' for triple DES
  keys. PUT KEY of a secured packet's key set or of the DAP set takes '82' as '80' and keeps '80'; elsewhere
  '82' stays refused.
<!-- core/src/ota.c:675 take_keys --> <!-- core/src/sd_cmd.c:205 component_of -->

## Why

A counter is the only replay protection a secured packet has; a server of the old releases that sends triple DES without
one is a case the card's triple DES does not need to serve. A CC of 4 under a 64-bit block halves what the KID proves.
'82' is what the test specification's own commands send.

## How it is built

In the secured packet's key check (core/src/ota.c) and PUT KEY's component reader (core/src/sd_cmd.c).

## How it is configured

Not configurable.

## How it is operated

A server sets SPI1's counter bits to '10' or '11' and a CC of 8 for a triple DES key set.

## What it changes on the card, and what it never touches

The packets a triple DES key set takes. Packets under AES keys are not affected.

## Limits

A server of the old releases that sends triple DES without a counter, or with a CC of 4, gets no answer.

## Tests

`tests/test_ota.c` with `tests/ota_reference.py`: tdea_without_counter, tdea_cc_short; `tests/test_sd_cmd.c`: 6.5.5.1
and 6.5.5.2 with '82', '82' refused at an SCP03 version.
