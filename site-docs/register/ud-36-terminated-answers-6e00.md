---
title: "UD-36: A TERMINATED card answers '6E 00', not GlobalPlatform's '6D00'"
state: built
rows: [A282]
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

# UD-36: A TERMINATED card answers '6E 00', not GlobalPlatform's '6D00'

**Kind**: deviation. **Clauses**: GP Common Implementation Configuration
v2.1 clauses 5.3.2, 5.4.2, 5.5.2, 5.6.2, 5.7.2, 5.8.2, 5.9.2, 5.10.2, 5.11.2, 5.12.2, 5.13.2, 5.14.2; GPCS v2.4
clause 5.1.1.5; TS 102 221 v18.4 clause 10.2.1.5.0 and Table 10.16.

## What it is

The Common Implementation Configuration v2.1 gives every command of its chapter 5 the same line: "If the card Life
Cycle State is TERMINATED, a response of '6D00' shall be returned", and it keeps one command working there: GET DATA
"is the only command that can be processed by a Security Domain (having the Final Application privilege) when the
card is in the TERMINATED Life Cycle State". A TERMINATED UrdOS card answers '6E 00' to every command, GET DATA
included, and serves no Final Application.

## Why

What a TERMINATED card answers is the card's policy, and the card is a UICC first: TS 102 221 v18.4 Table 10.16 is the
list of words each command may answer, and '6E 00' ("Class not supported", clause 10.2.1.5.0) is in the column of
every command, where '6D00' is in none (`core/include/urdos/sw_by_command.h`). CIC's '6D00' and its Final Application
are not taken, with Table 10.16 as the reason. A card that terminates keeps nothing to read (UX-05), so a GET DATA
would have nothing to give.

## How it is built

Always built. <!-- core/src/card.c:1894 card_command --> The check comes before any command is dispatched, so no
handler sees a command of a TERMINATED card, and again after each command, so that a card the command terminated sends
'6E 00' in place of that command's answer. On the Pico 2 the default build starts no OS on a TERMINATED card and
gives no ATR (UX-05); the words on this page are those of the workstation card and of the rest of the session in which
the card terminated.

## How it is configured

Nothing to configure.

## How it is operated

Nothing to operate: the card is TERMINATED by its fault count or by the signed terminate order (UX-05, UX-07), and
then answers '6E 00'.

## What it changes on the card, and what it never touches

Only the status word of a command on a TERMINATED card. The ATR is UX-05's: it no longer offers the eUICC's
functions, which the card no longer has.

## Limits

A terminal that reads '6D00' as the sign of a TERMINATED GlobalPlatform card does not find it here; '6E 00' to a
command of the basic class is that sign on this card. The MANAGE CHANNEL words of CIC v2.1 clause 5.10.2 for a card
that is not TERMINATED ('6A81', '6200') are not part of this page.

## Tests

`tests/test_terminate.c` `card_after` (eight commands of the classes '00', '80', 'A0' and 'FF', among them SELECT, STATUS,
GET RESPONSE, a STORE DATA for the ISD-R and AUTHENTICATE, each answered '6E 00' alone; the same after a new start) and `card_fault_in_command` (the
command that terminates the card answers '6E 00'); every answer held against Table 10.16 by the tests' `run()`.
