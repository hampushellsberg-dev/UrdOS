---
title: "UD-46: The profile's Issuer Security Domain does not hold UICC Configuration's initial privileges"
state: built
rows: [A292]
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

# UD-46: The profile's Issuer Security Domain does not hold UICC Configuration's initial privileges

**Kind**: deviation. **Clauses**: GP UICC Configuration v2.0 clause 3.2 (page
17), Table 3-2 (page 11); GPCS v2.4 Table 6-2; SGP.02 v4.3 Annex C Table 233 (pages 439 and 440); SGP.22 v2.7 Annex A.

## What it is

UICC Configuration v2.0 clause 3.2: "The initial Application privileges of the Issuer Security Domain shall be set to
'9E DE 00' (including Card Reset and Final Application privileges), or '9E FE 80'", and its Table 3-2 marks Card Lock and
Card Terminate "M" for the ISD ("the privilege shall be assigned"). On UrdOS the Issuer Security Domain of a profile is
its MNO-SD, made by the profile package. The MNO-SD holds the privileges its package gives it, held to SGP.02 v4.3
Annex C Table 233; Card Lock, Card Terminate and Final Application are never among them, and Card Reset only where the
package grants it. A one-octet privileges field is extended by GPCS v2.4 Table 6-2's defaults for an Issuer Security
Domain without Final Application: Trusted Path, Authorized Management, Token Verification, Global Delete, Global Lock,
Global Registry and Receipt Generation, so '82' becomes '82 FC 80', where '9E FE 80' would add Card Lock, Card Terminate,
Card Reset and Final Application.

## Why

The compliance claim lists the SHALLs of the UICC Configuration the card does not meet, each as a page of this register.
A higher document rules them out on an eUICC: SGP.02 v4.3 Annex C Table 233 (through SGP.22 v2.7 Annex A) has black
cells for Card Lock, Card Terminate and Final Application in every column ("the privilege cannot be assigned"; Annex C:
"not applicable and SHALL NOT be assigned to any security domain/Application"), and leaves Card Reset to the owner of
the profile. The other SHALLs, the triple DES KIC and KID options, are built and are not on this page.

## How it is built

Always built. <!-- core/src/sd_privilege.c urdos_privileges_check --> A profile's domain or application whose package
grants Card Lock, Card Terminate or Final Application is refused at installation (bad-values); the MNO-SD's required
ticks of Table 233 (Security Domain, Trusted Path, Authorized Management, and CVM Management, Global Delete, Global Lock
and Global Registry for a card that claims the UICC Configuration) are checked. <!-- core/src/sd_privilege.c
urdos_privileges_extend --> The one-octet form takes Table 6-2's Issuer Security Domain defaults without Final
Application. The rules and the table cell by cell are in `core/src/sd_privilege.c`.

## How it is configured

Nothing to configure: the privileges come from the profile package.

## How it is operated

GET STATUS ('C5') gives each domain's privileges as stored. A package that sets '9E DE 00' for its MNO-SD is refused
with bad-values for its Card Lock, Card Terminate and Final Application.

## What it changes on the card, and what it never touches

Only which privileges the MNO-SD holds. The card has no CARD_LOCKED state on a profile and no Final Application, and the
card's own termination is UX-05's, not a privilege's.

## Limits

The card's Card Recognition Data still names the UICC Configuration ('2A 86 48 86 FC 6B 05 04 02 00 00'); this page is
the list of what that claim does not include.

## Tests

`tests/test_privileges.c` `test_privileges_table`, `test_privileges_every_value` and `test_privileges_named` (Card Lock,
Card Terminate and Final Application refused for every kind of domain on a profile, the MNO-SD's required set, the
one-octet form extended); `tests/test_upp_sd.py` (both installation routes take and refuse a package alike).
