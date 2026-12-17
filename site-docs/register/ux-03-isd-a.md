---
title: "UX-03: The ISD-A, the card's own security domain"
state: in part
rows: [A278]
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

# UX-03: The ISD-A, the card's own security domain

**Kind**: extension. **Clauses**: GPCS v2.3.1 and v2.4 as for any security domain, clause 6.4.2.1.1 for the implicit selection on the basic channel; no document defines the ISD-A.

## What it is

A security domain at the eUICC's level, beside the ISD-R and the ECASD and outside every ISD-P, with key sets
and a secure channel of its own and a package area for applets. It is UrdOS's own: no SGP document has it.

## Why

Default AID `F0 55 72 64 4F 53 49 53 44 41` ("UrdOS ISDA" behind `F0`, the unregistered proprietary category of ISO/IEC 7816-5), no ISD-A on a
card made without its key set, privileges `80 C0 00`, SCP03 diversification data ending in the EID's last eight octets. The ISD-A is proprietary
and is set just like any other security domain. Over its own secure channel it installs no supplementary domain; a SEMS script makes
Supplementary Security Domains under it (UX-50). SCP80 reaches it at a TAR of its own, counted on its own OTA counter.

## How it is built

Always built; present on a card whose image gives it a key set.

## How it is configured

`urdos-build` `[isd_a]`: `aid` (5 to 16 octets, none of the eUICC's own), `privileges` (three octets),
`life_cycle` (`selectable` or `personalized`), `[[isd_a.keys]]` as a PE-SecurityDomain's KeyObject. See
[urdos-build](../configuration/urdos-build.md). By hand: `identity_pack.py --isd-a-keys <hex>`; an `isd_a_aid` file in
the identity folder overrides the default AID (`ports/host/slot.c`). <!-- ports/host/slot.c:215 ISD_A_DEFAULT_AID -->

## How it is operated

SELECT by its AID, then SCP03 (INITIALIZE UPDATE, EXTERNAL AUTHENTICATE). Commands taken (`ISD_A_ROWS`): DELETE, SET STATUS, INSTALL [for load], LOAD, PUT KEY, GET STATUS, GET DATA, STORE DATA, and MANAGE ELF
UPGRADE when ELF Upgrade is built in. Any other command `6D00`. <!-- core/src/domain.c:784 ISD_A_ROWS -->

## What it changes on the card, and what it never touches

Its records live on the platform's file system (index 0), not in a profile, so no profile operation touches it.
A command to an applet under it, a SELECT by DF name or a MANAGE CHANNEL CLOSE that may select or deselect one, and the
first command after a reset when the applet is the basic channel's implicitly selected one, is one transaction of the
platform's, as the ISD-A's own commands are, also on a card with no profile's file system
mounted: what the applet wrote, its heap and the runtime's records, either all exists after a power cut or none of it
does, and a counted fault in it undoes it. <!-- core/src/card.c:1339 isd_a_only -->

An applet that is the basic channel's implicitly selected one is selected before the first command after a reset is
routed, in that command's transaction (GPCS v2.4 clause 6.4.2.1.1: "before the first command is issued to the card"), with
the profile's file system mounted and with none. That first command goes where every later one goes: to the applet when
its class is proprietary and the card has no command for its instruction, to the card otherwise (SELECT of the MF, STATUS,
an inter-industry instruction the card lacks, '6D 00'), and the applet stays selected for the next. Over T=0 the first
header is judged the same way, so the card sends the ACK for an applet's data. A command refused for its length or its
instruction still commits the selection. While the runtime's latch is locked nothing is selected and the command is
answered as on a card with no such applet. <!-- core/src/card.c:1077 default_first --> A factory reset puts back the key
sets the image made (at most four, platform item FACTORY_ISDA).

## Limits

Its INSTALL and DELETE over SCP03 make and remove no Security Domain ('6985'); a SEMS script makes at most four (UX-50).

## Tests

`tests/test_isd_a.py` (SCP03 to each key set, key information, diversification data);
`tests/test_osupdate.c` `test_isda_reset`; the domain tables of `tests/test_domain*.c`; `tests/test_sems_k47.c`
`test_f23_applet_without_files` (an applet's write under the ISD-A with no file system, cut at every flash operation on
the page and the sector slice; the runtime's before-command call; MANAGE CHANNEL CLOSE; the implicitly selected applet;
a fault that undoes the command's writes); `test_f26_first_command` (the first command after a reset with a file system
and with none: INS '20' with and without data, '6D 00', the length refusals, SELECT of the MF, STATUS, MANAGE CHANNEL,
the latch locked, an applet not implicitly selectable, over T=0 the ACK, the header's judgement held to the routing for 768
instructions, a cut at every flash operation of the first command on the page and the sector slice).
