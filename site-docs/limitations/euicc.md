---
title: "eUICC (SGP.22 and SGP.32)"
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

# eUICC (SGP.22 and SGP.32)

This page says what the card leaves out of GSMA SGP.22, SGP.32 and the eUICC test and profile documents (SGP.33-1, the TCA
eUICC Profile Package and its test specification), and what that means for a user.

## What the design leaves out

**SGP.02.** SGP.02 M2M is not the OS's standard for features. What SGP.22 and SGP.32 rest on in SGP.02 (procedures, key sets
and formats they presuppose) is read from SGP.02 as a dependency. The integrated eUICC is not offered ([the board
page](board-and-os-update.md)).

**Options of SGP.32 left to the implementation.** The way an eIM package is transferred is "implementation specific"; the card takes it as built. eIM Package injection over CoAP with DTLS (ipaInjectCoaps) is taken
([UX-43](../register/ux-43-coap-injection.md)). Of the device capabilities of SGP.22 v3.1, bits b5 and b8 are an LPAd's and b4 (LUIe on SCWS) is not offered.

**The LPA in the eUICC.** The card has no LPAe: the ISD-R declares no lpaeSupport in its `E0` template and answers every
LpaeActivationRequest notSupported(1). The IPAe is the card's own agent in its place. A Device's LPAd downloads and
manages profiles over ES10 as an IPAd does, and the card runs one RSP session at a time: the terminal's session and the
IPAe's do not interleave, the one that began first runs to its end and the other waits for it.

**The eIM's reach.** The terminal can start a poll and nothing else unsigned ([UX-19](../register/ux-19-poll-now.md)); every
other command that changes the IPAe's settings or starts the Fallback Mechanism or the Profile Rollback is signed by an eIM of
the card's configuration ([UX-20](../register/ux-20-euicc-package-alternatives.md)).

**Counted attempts.** The counts of failed attempts to reach the eIM (`lossAttempts` and `rollbackAfter`, 5 each by default)
are kept in RAM only and are lost at a power cycle, so a modem that power-cycles the card while there is no service starts
the loss count again each time
([UX-21](../register/ux-21-network-loss-trigger.md)).

**ReturnFromFallback.** The IPAe starts the Fallback Mechanism on its own and does not return from the Fallback Profile on
its own, the second MAY of SGP.32 v1.3 clause 2.11.1.1.3: it cannot tell whether the profile before the fallback would have
service again. An eIM, by a package, or an IPAd returns ([UX-21](../register/ux-21-network-loss-trigger.md)).

**Who relays a package.** The ISD-R opens ES10b LoadEuiccPackage only to a device that declares an IPAd (SGP.32 v1.3 clause
3.8.2). A terminal that is no IPAd relays the UrdOS alternatives by declaring one first, which leaves the IPAe inactive for
that card session ([UX-20](../register/ux-20-euicc-package-alternatives.md)).

## What it means for a user

A management server or LPA that follows SGP.22 v2.7 or SGP.32 v1.3 for download, enable, disable, delete, notifications and eIM packages is served.
An integrator that needs SGP.02's M2M procedures as the card's own, or an integrated eUICC, finds them absent. Fallback by the IPA is offered:
after the set number of failed attempts while the network is lost (`lossAttempts`, 5 by default) the IPAe starts the Profile Rollback if it is
armed, otherwise the Fallback Mechanism ([UX-21](../register/ux-21-network-loss-trigger.md)).

## Rows excluded or deferred by a decision

Every row is a row of `design/coverage.tsv`; [how to read the pages](index.md#how-to-read-the-pages) says what the columns mean.

| Id | Document | Version | Clause | State | Reason |
|---|---|---|---|---|---|
| A93 | GSMA SGP.22 | v2.7 | 2.4.8, 5.7.1, 5.11, Annex C.4 | excluded | The LPA in the eUICC (LPDe, LDSe, LUIe over CAT or an SCWS) is dropped: the IPAe takes its place, and the card takes downloads from an LPAd in the Device. |
| X6 | the project |  |  | excluded | SGP.02 M2M is not the OS's standard for features. What SGP.22 and SGP.32 rest on in SGP.02 (the status codes of SGP.32 clause 5.2.6, procedures, key sets and formats) is read from SGP.02 as a dependency. |
| A96 | GSMA SGP.22 | v3.1 | 3.4.2, Table 7; 5.11 and Table 56a (E4E) | deferred | Device capability bits b5 (metadata update alerting) and b8 (LPR) are an LPAd's features that the eUICC only reads; b4 (LUIe on SCWS) is not offered. |
| A510 | GSMA SGP.22 | v3.1 | 5.11.3, Table 56a | deferred | E4E answers the Device's functions through the LPAe, which the card leaves out. |
