---
title: "Toolkit and BIP"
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

# Toolkit and BIP

This page says what the card leaves out in the toolkit, the USAT interpreter and the channels of the Bearer Independent
Protocol, and what that means for a user.

## What the design leaves out

**ENVELOPE (SERVICE LIST).** It has no tag in TS 101 220 v19 Table 7.17 and cannot be built; the service list itself is
carried.

**What a toolkit session holds.** A fetched proactive command that is not answered is dropped after 32 other commands
([UX-25](../register/ux-25-proactive-patience.md)). A terminal gives eight timers, which every application of the card shares
(TS 102 223 v18.3 clause 8.37). The channel table is RAM.

**Who runs the session.** The card owns the toolkit session by default
([UX-17](../register/ux-17-ipae-default-and-toolkit-session.md)). A terminal that declares IPAd support leaves the IPAe
inactive, and the card then issues only what the other active applications ask.

**A TERMINAL PROFILE sent again.** It begins a new CAT session: the native applications' channel owners are cleared and the
applications start over. EF.UST service 72 (Additional TERMINAL PROFILE after UICC activation) is therefore not declared
([UX-17](../register/ux-17-ipae-default-and-toolkit-session.md)).

## What it means for a user

A terminal sees a card that issues proactive commands for the toolkit applications of its build. The default build lists the
IPAe, the SCP81 agent and the BIP agent ([UX-27](../register/ux-27-bip-agent-and-event-list.md)), and `urdos-host` the USAT
Interpreter as well ([UX-56](../register/ux-56-usat-interpreter-in-the-toolkit-runtime.md)), which issues nothing until it is personalised or
administered. A terminal whose TERMINAL
PROFILE does not offer an event does not get a request for it, and an application that needs that event stays closed for the
session.

## Rows excluded or deferred by a decision

Every row is a row of `design/coverage.tsv`; [how to read the pages](index.md#how-to-read-the-pages) says what the columns mean.

| Id | Document | Version | Clause | State | Reason |
|---|---|---|---|---|---|
| A153 | ETSI TS 102 223; ETSI TS 101 220 | v18.3; v19 | 7.10; Table 7.17 | excluded | ENVELOPE (SERVICE LIST) has no tag in TS 101 220 v19 Table 7.17, so it cannot be built; the service list itself is carried. |
| A43 | TCA test specification | v3.4 | option table; TS 31.102 v19.5 4.4.13.2 (EF 5G_PROSE_ST service 8); TS 31.111 v19.4 7.13 (ENVELOPE 'E0'), the 4G twin pro | deferred | 5G ProSe usage information reporting: optional (TCA O_5G_PROSE_UIR), its protocol TS 24.334 is not in the library and nothing in the chain uses it; the ProSe services stay unavailable. |
| A192 | 3GPP TS 31.102; 3GPP TS 31.111 | v19.5; v19.4.0 | 4.4.8.11 (EF PST service 9), 4.4.8.12 (EF PROSE_UIRC), 4.4.13.2 (EF 5G_PROSE_ST service 8); 7.12.1, 7.12.2 (ProSe usage information reporting; ENVELOPE (ProSe Report) 'DF') | deferred | ProSe usage reporting (EF PST service 9, ENVELOPE (ProSe Report)): optional and unused in the chain; the service stays unavailable. |
