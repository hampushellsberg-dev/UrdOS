---
title: "UD-34: sasAcreditationNumber is empty on a card made without an accreditation number"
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

# UD-34: sasAcreditationNumber is empty on a card made without an accreditation number

**Kind**: deviation, by default; a card made with a number conforms.
number into the image). **Clauses**: SGP.22 v2.7 clause 5.7.8 (pages 204 and 206).

## What it is

EUICCInfo2 carries `sasAcreditationNumber UTF8String (SIZE(0..64))` (SGP.22 v2.7 clause 5.7.8, page 204). The clause
says what it holds (page 206): "The sasAcreditationNumber data object indicates the SAS for RSP accreditation number
obtained by the EUM", and "During the interim period until the EUM can be certified against the SAS for RSP, the
sasAcreditationNumber SHALL contain the accreditation number obtained by the EUM for production of UICC (called SAS-UP)."

The card answers the number it was made with, and the empty string when it was made without one. The type admits the
empty string, but the clause's words do not leave the content open: a card made without a number departs from the
clause, and this page is that deviation. A maker who holds an accreditation sets the number in the build, and that card
conforms.

The same EUICCInfo2 is answered to GetEUICCInfo2 and inside AuthenticateServer's response, so both say the same number.
The number is read from platform item `700F` (64 octets at most); an item that is no UTF-8, or holds more than 64
characters, is answered empty as well.
<!-- core/src/isdr.c:719 sasAcreditationNumber from URDOS_PLATFORM_SAS_NUMBER -->

## Why

No accreditation exists for a card made here, so the default card has no number to give, and an invented one would
claim an accreditation that was never obtained. The deviation is registered rather than hidden, and the build key
`isd_r.sas_accreditation_number` lets the holder of an accreditation make a card that conforms.

## How it is built

`core/src/isdr.c` reads `URDOS_PLATFORM_SAS_NUMBER` (`core/include/urdos/platform.h`, item `700F`) when it puts
EUICCInfo2 together. No build switch; every port has it. The item is one the OS update keeps
(`core/include/urdos/osupdate.h`) and an eUICC memory reset does not touch.

## How it is configured

urdos-build's key `isd_r.sas_accreditation_number` ([urdos-build](../configuration/urdos-build.md)): text of 0 to 64
characters that takes at most 64 octets in UTF-8. Absent or empty, the default, the image carries no number and the card
answers it empty. A longer value, or one that is no text, is refused when the image is built. The identity tool takes
the same number as `tools/identity_pack.py --sas`. The number is written once, with the card's identity; nothing changes
it afterwards.

## How it is operated

Read by a terminal or an eIM with GetEUICCInfo2 (ES10b) and by an SM-DP+ inside AuthenticateServer's response. Nothing
sets it at run time.

## What it changes on the card, and what it never touches

Only the member `sasAcreditationNumber` of EUICCInfo2. No other member, no certificate and no key depends on it.

## Limits

The card does not check that a number is a real accreditation; it answers what it was made with. A number that needs
more than 64 octets in UTF-8 (more than 64 characters beyond ASCII would) cannot be given, although the member counts
characters.

## Tests

`tests/test_urdos_build.py`: `test_refusals` (65 characters; 33 characters in 66 and in 65 octets; a number that is no
text: each refused at `isd_r.sas_accreditation_number`), `test_sas_key` (absent and empty give no file `sas`; 64
characters and 32 characters in 64 octets are written in UTF-8 as given; a card made without the key has no item `700F`
and answers the number empty), `test_whole_build` (a number of 64 characters reaches item `700F` and GetEUICCInfo2
answers it). `tests/test_sas_number.py` (through the identity tool: none, ASCII, 64 characters and characters beyond
ASCII as given; 65 characters and a file that is no UTF-8 refused). `tests/test_negative_card.py`: `case_card_data` (a
card made without one answers it empty). `tests/test_es10_info.c` (the encoder takes 64 characters and refuses 65).
