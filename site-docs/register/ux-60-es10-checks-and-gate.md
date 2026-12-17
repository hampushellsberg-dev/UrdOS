---
title: "UX-60: ES10 STORE DATA: the order of the checks, its P1, and ListNotification beside an IPAd"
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

# UX-60: ES10 STORE DATA: the order of the checks, its P1, and ListNotification beside an IPAd

**Kind**: extension (choices the clauses leave to the card). **Decision**: the letter of the clauses for the gate; the card's own choice for the order
of the checks and P1. **Clauses**: SGP.22 v2.7 clauses 5.7.2 (Table 48), 5.7.16 to 5.7.18; SGP.32 v1.3 clauses 2.11.1.2, 3.8.2.

## What it is

**The order of the checks.** SGP.32 v1.3 clause 3.8.2: "The eUICC SHALL only enable the ES10 functions if the IoT
Device indicates support for IPAd". The clause does not say whether a malformed request to a function that is not
enabled is refused for its form or for the gate. The ISD-R checks a STORE DATA in this order and answers the first
failure:

1. P1 (below), `6A 86`; no data field, `67 00`;
2. the data field is one DER object and nothing else, `6A 80`;
3. its tag is an ES10 function the card knows, `6A 88`, and a P1 of `90` or `10` goes with one of the three functions
   that take it, `6A 86`;
4. the gate: the function is enabled by what the terminal declared (TERMINAL CAPABILITY), `69 85`;
5. the function's own checks.

IpaeActivationRequest (SGP.32 v1.3 clause 3.8.4) and UrdOS's "poll now" ([UX-19](ux-19-poll-now.md)) are no functions the
gate closes; they have their own checks after step 2.

**P1.** SGP.22 v2.7 clause 5.7.2: "The data field SHALL be one of the data object command" and STORE DATA's P1 codes
the block and its form (Table 48: `11` or `91`, a case 4 command). P1 is `91` (or `11` for a block that is not the last)
for any function; `90` (or `10`) only for EnableProfile, DisableProfile and DeleteProfile, their alternative case 3
command (clauses 5.7.16 to 5.7.18). The clause does not say what the card answers to another P1; any other, `00` among
them, is `6A 86`.

**ListNotification beside an IPAd.** SGP.32 v1.3 clause 2.11.1.2: "IPA uses the following functions to obtain eUICC
data", and the list names RetrieveNotificationsList, not ListNotification. A terminal that declares an IPAd and no LPAd
gets `69 85` to ListNotification (the function is the LPAd's) and reads its notifications with
RetrieveNotificationsList, which the gate opens to both.
<!-- core/src/isdr.c:1992 one DER object --> <!-- core/src/isdr.c:2050 the gate --> <!-- core/src/isdr.c:2189 P1 --> <!-- core/include/urdos/isdr.h:124 ListNotification -->

## Why

The card follows the letter of SGP.22 and SGP.32 on which declaration of the device opens which function. The gate's
table is one list (`URDOS_ISDR_GATE`), each function with the declarations that open it; a function the IPAd's list does
not name stays closed to an IPAd alone. The order of the checks and the P1 values taken are the card's own choices: a
request the card cannot read is answered as such whoever sends it. Each place where a reference card answers otherwise
is logged to its clause, a choice with its page here.

## How it is built

`core/src/isdr.c`: the STORE DATA handler and the dispatch of ES10 requests; `core/include/urdos/isdr.h`:
`URDOS_ISDR_GATE`. No build switch; every port has it.

## How it is configured

Nothing is configured. What the terminal declares opens the functions.

## How it is operated

By the terminal: TERMINAL CAPABILITY with its LPAd or IPAd support, SELECT of the ISD-R, STORE DATA with an ES10
request.

## What it changes on the card, and what it never touches

A refused request changes nothing in the ISD-R or any profile.

## Limits

A terminal that declares only an IPAd and calls ListNotification gets `69 85`; it has RetrieveNotificationsList.

## Tests

`tests/test_isdr.c`: `test_store_data` (with nothing declared: malformed requests `6A 80` and unknown tags `6A 88`
before the gate's `69 85`; the P1 values `90`, `81`, `95`, `B1` and a second block of another form refused `6A 86`;
with the IPAd declared, ListNotification `69 85`; with the LPAd declared, ListNotification answered).
