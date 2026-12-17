---
title: "Applet runtime"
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

# Applet runtime

This page says what the card leaves out of the Java Card runtime, its API packages and the UICC APIs of ETSI and 3GPP, and
what that means for a user.

## What the design leaves out

**Contactless packages.** `uicc.hci.*` and `org.globalplatform.contactless` need a contactless interface, which the card has
not. An applet that imports one is refused at load with that reason.

**Post-quantum algorithms.** The Java Card API has no post-quantum interface, and the card gives applets none.

**Extended length.** The card declares no extended length, so its applets get none and `javacardx.apdu` is not among the
card's packages (JCRE 3.1 clause 9.8, [UX-90](../register/ux-90-no-extended-length.md)). The package, with the
`ExtendedLength` semantics, comes with T=1 and extended length at the APDU level (coverage row C1). A command of
extended length to an applet is answered `67 00`.

**Runtime memory.** The runtime's RAM counts against the board's RAM that `budget.json` keeps spare for buffers
([known limits](known-limits.md)).

## What it means for a user

An applet written against `javacard.framework`, `javacard.security`, the toolkit, access and USIM packages is served by the
runtime. An applet that imports a contactless package is refused at LOAD with that reason.

## Rows excluded or deferred by a decision

Every row is a row of `design/coverage.tsv`; [how to read the pages](index.md#how-to-read-the-pages) says what the columns mean.

| Id | Document | Version | Clause | State | Reason |
|---|---|---|---|---|---|
| A89 | GSMA SGP.22 | v2.7 | 2.4.11.1, Table 3 | excluded | uicc.hci.\* and org.globalplatform.contactless need a contactless interface, which the card has not; an applet that imports them is refused at load. |
