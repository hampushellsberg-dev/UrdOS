---
title: "GlobalPlatform"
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

# GlobalPlatform

This page says what the card leaves out of the GlobalPlatform documents the sheet follows (the Card Specification v2.4, the
Common Implementation Configuration and UICC Configuration, Amendments A, B, D, F, H and I, and the Secure Element Access
Control specification), and what that means for a user.

## What the design leaves out

**Issuer policy.** Velocity checking and event logging are the card issuer's policy. The deprecated GET STATUS response format of
GPCS v2.2.1 is answered beside the TLV one ([UX-47](../register/ux-47-get-status-deprecated-format.md)).

**Secure channels.** SCP02 is not offered, with single DES; triple DES serves SCP80 and the DES DAPs alone. SCP03 and SCP11 run in S8 or S16 mode, the domain's "i" (GP
Amendment D v1.2 Table 5-1 b1; Amendment F v1.4 Table 4-1 b7).

**Privileges and states.** Card Lock, Card Terminate and Final Application are built and tested, and a profile on the default
image that asks for one is refused; the lab build for certification allows them. A `D9` Restrict is refused, so that the card
has no remote kill switch. The ISD-A takes no supplementary security domain ([UX-03](../register/ux-03-isd-a.md)). A
terminated card answers its ATR and an error, or on the board nothing
([UX-05](../register/ux-05-fault-count-and-termination.md)).

**Access control.** The access rules for contactless access (the NFC-AR-DO of the Secure Element Access Control
specification) are stored and returned as rule data, and nothing is enforced for NFC, the card having no contactless
interface.

**ELF Upgrade.** GP Amendment H is off in every default build ([UX-09](../register/ux-09-elf-upgrade.md)).

## What it means for a user

A card manager that loads, installs, personalises and deletes through the ISD-R, the ISD-A, SCP03 and SCP11 sessions and the
OTA routes is served. A tool that relies on SCP02, on Card Lock in a default image, on the contactless access rules or on ELF
Upgrade in a default build finds them absent.

## Rows excluded or deferred by a decision

Every row is a row of `design/coverage.tsv`; [how to read the pages](index.md#how-to-read-the-pages) says what the columns mean.

| Id | Document | Version | Clause | State | Reason |
|---|---|---|---|---|---|
| A262 | GP Card Specification | v2.4 | 9.6.7.1, 9.6.7.2, 9.6.8 | excluded | Velocity checking and event logging are the card issuer's policy: GPCS v2.4 clauses 9.6.7 and 9.6.8 say "may" and define no algorithm, threshold, log format or command. |
| C16 | remote mgmt |  |  | deferred | The remaining part is SCP03 option S16, deferred as A42. |
