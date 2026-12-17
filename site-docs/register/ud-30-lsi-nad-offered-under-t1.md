---
title: "UD-30: Under T=1 the configuration of LSIs offers the NAD, also to a terminal that asked without the LSI options"
state: built
rows: [A186]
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

# UD-30: Under T=1 the configuration of LSIs offers the NAD, also to a terminal that asked without the LSI options

**Kind**: deviation (from the expected response data of some options of a test specification, which asks opposite
answers to one command on one protocol; the card follows the procedures that name the case).
**Clauses**: TS 102 230-2 v17.5 clause 6.9.1.19.10 (test procedure 8) and 6.9.1.19.11 (test procedure 9), page 155,
against clause 6.9.1.19.3 (test procedure 1, page 152), 6.9.1.19.12 and 6.9.1.19.13 (test procedures 10 and 11, pages
155 and 156) and 6.9.1.19.14 (test procedure 12, page 157); TS 102 221 v18.4 clause 11.1.25.2 (pages 139 and 140) and
clauses 7.2.3.2.1.1 and 7.2.3.4.2.

## What it is

Over T = 1 with LSIs in the card session, MANAGE LSI (configure LSIs) whose data has no TLV '81' (LSI options) is
answered with the highest LSI and the LSI options TLV '81 01 01', "LSI indication via NAD byte supported": '80 01 XX 81 01
01'. Over T = 0, and over T = 1 when the terminal sent '81 01 00', the answer carries no NAD option. The NAD is used in
the card session only when the terminal sent '81 01 01': a configuration without the TLV leaves the LSE of a command to
P2 or to MANAGE LSI (select LSI), and a block whose NAD names an LSI other than '00' is answered with an R-block
"other errors".

Test procedures 8 and 9 (T = 1, command data '80 01 00' and '80 01 1F') expect "data = '80 01 XX 81 01 01'". The T = 1
options of procedures 1, 10 and 11 ("T=1, using command data '80 01 1F' ... expecting response data '80 01 XX'") and the
"T=1 without NAD" option of procedure 12 ('80 01 01', "expecting response data '80 01 01'") send the same command on the
same protocol and expect the answer without the TLV. The card's answer is the one of procedures 8 and 9; on those four
options its response data has the TLV '81 01 01' after what they expect. The other steps of procedures 1 and 12 (the
status words, the ATR TLVs of the resets, SELECT MF on LSI 01, select LSI) pass; procedures 10 and 11 also need the
UICC-CLF interface, which the card has not (X1).

## Why

"the card is held to TS 102 230-2 v17.5 6.9.1.19 procedures 8 and 9 for T=1 MANAGE LSI (data '80 01 XX 81 01 01'): the
conformance specification is the card's test, and a step it fails is a finding". Procedures 8 and 9 are the ones whose
title names this case ("without LSI option, with NAD selection"). TS 102 221 v18.4 clause 11.1.25.2 (page 140): "If the
TLV for the LSI options is absent in the command or in the response, it shall be interpreted as all bits being set to
0", and "If both the terminal and the UICC support LSI indication via NAD byte, this option shall be used in the card
session": a terminal that sent no options does not support the NAD, so the card does not use it, whatever its own
answer offers. The conflict between procedures 8 and 9 and the T = 1 options of procedures 1, 10, 11 and 12 is reported
to the owner of TS 102 230-2.

## How it is built

`core/src/cmd_lsi.c` `manage`: `card_nad` (the TLV '81 01 01' in the answer) under T = 1 unless the terminal sent the
TLV with b1 0; `lsi->nad` (the NAD in use) only when the terminal sent b1 1. `core/src/iso_t1.c` `block` refuses a NAD
other than '00' while the NAD is not in use (`urdos_lsi_nad_valid`). No switch.
<!-- core/src/cmd_lsi.c:403 card_nad --> <!-- core/src/cmd_lsi.c:406 lsi->nad --> <!-- core/src/cmd_lsi.c:190 urdos_lsi_nad_valid -->

## How it is configured

Not configurable.

## How it is operated

A terminal that selects LSIs by the NAD byte sends '81 01 01' in MANAGE LSI (configure LSIs); one that does not sends
'81 01 00' or nothing, and selects the LSE with MANAGE LSI (select LSI) or names it in P2.

## What it changes on the card, and what it never touches

Only the response data of configure LSIs under T = 1. The LSE a command reaches, the ATRs of the LSEs and the T = 0
answers are those of TS 102 221.

## Limits

A test tool that checks the T = 1 options of procedures 1, 10, 11 and 12 byte for byte fails their configure step on
this card. Procedures 10 and 11 need an LSE with the UICC-CLF interface, which the card does not offer (contactless is
excluded).

## Tests

`tests/test_conf_t1.c` `manage_lsi_procedures_8_and_9` (procedures 8 and 9 step by step, steps 7 and 8 for each LSI, a
block with LSI 01's NAD refused after procedure 9's configuration) and `manage_lsi_procedures` (procedure 1's T = 1
option with '81 01 01', procedures 2 to 7 and 12).
