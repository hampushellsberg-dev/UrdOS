---
title: "UX-22: A new mobile country code starts an eIM poll"
state: built
rows: [A532]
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

# UX-22: A new mobile country code starts an eIM poll

**Kind**: extension. **Clauses**: TS 102 223 v18.3 clauses 6.4.15 (PROVIDE LOCAL INFORMATION), 7.5.4 (Location status) and 8.19 (Location information); TS 24.008 v19.5 clause 10.5.1.3; SGP.32 v1.3 clauses 3.8.5 and 5.14.5.

## What it is

When the location information shows a mobile country code (MCC) other than the last one the card saw, the IPAe polls its eIM.
The first MCC the card ever sees counts as new. The last MCC is kept on the platform and written only when it changes, so a
power cycle in the same country writes nothing and starts no poll. SGP.32 v1.3 clause 3.8.5 names the IPAe's triggers; a new
country as a trigger is an extension.

The MCC comes from two places:

- the Location information object of a Location status event with normal service (clause 7.5.4);
- PROVIDE LOCAL INFORMATION (location), which the IPAe asks at the first attempt of a CAT session when no Location status
  has given the location (clause 6.4.15).

The location information (clause 8.19) starts with the MCC and the MNC, coded as TS 24.008 v19.5 clause 10.5.1.3. The card
keeps the MCC's three digits and sets the MNC's nibble in octet 2 to 0. The same location gives the rPLMN that every
GetEimPackageRequest carries (SGP.32 v1.3 clause 5.14.5) <!-- core/src/ipae.c:2244 ipae_outcome -->.

## Why

A new MCC (mobile country code) in the location status of PROVIDE LOCAL INFORMATION triggers an eIM poll. Nothing of it is
stored in non-volatile memory on every reading, which would consume write cycles on a real card: the MCC is kept on the
platform, written only when it changes.

## How it is built

In every build with the IPAe ([UX-17](ux-17-ipae-default-and-toolkit-session.md)) <!-- core/src/ipae.c:1212 mcc_seen -->.
The last MCC is the platform item `706A` (IPAE_MCC), a record of 4 octets: a version octet (1), a seen octet and the two MCC
octets <!-- core/src/ipae_settings.c:187 urdos_ipae_mcc_last --> <!-- core/src/ipae_settings.c:201 urdos_ipae_mcc_put -->.
An OS update's factory reset removes it, so the first country after the reset is new ([UX-18](ux-18-ipae-settings-in-the-image.md)).

An event comes in its ENVELOPE's transaction. PROVIDE LOCAL INFORMATION's answer comes outside a command, so the write takes
a transaction of the card's own, as the toolkit's own writes do.

## How it is configured

The flag mccPoll of the settings ([UX-18](ux-18-ipae-settings-in-the-image.md); `mcc_poll` in `urdos-build`, default on).
With it off the country is still kept and no poll follows.

## How it is operated

Nobody operates it: the terminal's location information drives it. A poll by hand is [UX-19](ux-19-poll-now.md).

| Event | What the card does |
|---|---|
| Location status with a new MCC | writes `706A`; with mccPoll set, owes an attempt, and the next proactive command follows |
| PROVIDE LOCAL INFORMATION with a new MCC, inside an attempt | writes `706A`; the attempt under way is the poll |
| the same MCC | writes nothing and polls nothing |
| the store refuses the write | the country is not kept; the write is the ENVELOPE's and the store refuses it at the commit, so the ENVELOPE is answered `64 00` and its transaction is lost. The attempt owed for the new country stays owed in RAM and starts at the next command that holds; the next report of the country writes it again |

## What it changes on the card, and what it never touches

It writes `706A`, once per change of country, and owes one attempt, the one the IPAe's timer would start. It never writes the
settings or any other item and touches no profile.

## Limits

The poll is as good as the terminal's location information: a terminal that does not offer Location status or PROVIDE LOCAL
INFORMATION in its TERMINAL PROFILE gives the card no code. A card that moves often between two countries writes at each
crossing.

## Tests

`tests/test_ipae.c` (`test_country`: the first MCC is kept; a power cycle with the same MCC gives no write and no attempt; a
new MCC gives a write and an attempt with `91 XX`; with mccPoll off it is kept and there is no poll; with the flash refusing,
`64 00`, the country not kept, the attempt still owed, and the next report writes again; `test_chain`).
`tests/test_ipae_settings.c` (`test_mcc`: the record, and the MNC's nibble dropped; `test_power_cuts`: the write cut at each
flash operation, page and sector stores).
