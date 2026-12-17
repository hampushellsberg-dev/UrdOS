---
title: "What UrdOS does not do"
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

# What UrdOS does not do

This section says what the card does not do, by area, and what that means for a card's user. A limit here is a limit of the
design: what a decision rules out, an option of a standard that the card does not take, or a limit of the board. How far the
build has come is not a limit and is on the [implementation status](../conformance/implementation-status.md) page.

The limits come from the project's decisions and from the coverage sheet, `design/coverage.tsv`, whose rows are excluded or
deferred by a decision. The register of [extensions and deviations](../register/index.md) says what the card does that no
standard defines; this section says what it leaves out.

## How to read the pages

Each area has one page. A page says in prose what the design leaves out and what that means for a user, and lists in a table
the rows of its area that a decision excludes or defers, with the reason. The limits that are not rows of the
sheet, such as the board's contacts and the room for profiles, are on [known limits](known-limits.md).

- **Id** is the row of the sheet: `A` rows are features of a document, `C` rows are clusters that gather several, `X` rows are
  the exclusions of the project.
- **State** is `excluded` (left out by a decision, for hardware the card does not have or for a legacy family) or `deferred`
  (set aside by a decision, with its reason).

## The areas

| Page | What it covers |
|---|---|
| [Transport, file system and applications](transport-and-file-system.md) | ISO 7816 transport, files, USIM, ISIM and HPSIM |
| [Security and algorithms](security-and-algorithms.md) | authentication, algorithms, countermeasures, entropy |
| [Toolkit and BIP](toolkit-and-bip.md) | the toolkit, USAT, CAT_TP and channels |
| [OTA and remote management](ota-and-remote-management.md) | secured packets, RFM, RAM, SCP81, SCP82, SCWS |
| [GlobalPlatform](globalplatform.md) | the card specification, its configurations and amendments, SEMS |
| [eUICC (SGP.22, SGP.32)](euicc.md) | RSP, eIM, IPAe, profiles and their tests |
| [Applet runtime](java-card.md) | the runtime, its packages and the UICC APIs |
| [The board and the OS update](board-and-os-update.md) | the Pico 2's contacts, sealing, the OS update |
| [Known limits](known-limits.md) | limits that are not rows of the sheet |
