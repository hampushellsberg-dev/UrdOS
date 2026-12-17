---
title: "eIM integration"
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

# eIM integration

This section is for an eIM's maker who adds UrdOS's alternatives of SGP.32's eUICC Package to the eIM's proprietary package
list. With it an eIM can read and set the IPAe's settings on a UrdOS eUICC and start its Fallback Mechanism or its Profile
Rollback. The card side of the alternatives is [UX-20](../register/ux-20-euicc-package-alternatives.md).

## What the alternatives are

Four operations are added to the CHOICEs of SGP.32 v1.3's eUICC Package. Each sits beside SGP.32's own operations, in the
same lists, and is answered by a UrdOS alternative of EuiccResultData in the signed EuiccPackageResult:

| Operation | List | Tag | Result tag |
|---|---|---|---|
| ipaeReadSettings | ecoList | [PRIVATE 16] `F0` | `F0` |
| ipaeSetSettings | ecoList | [PRIVATE 17] `F1` | `F1` |
| ipaeExecuteFallback | psmoList | [PRIVATE 18] `F2` | `D2` |
| ipaeProfileRollback | psmoList | [PRIVATE 19] `F3` | `D3` |

- **eCO alternatives** read and set the IPAe's settings: its timers, its counts of attempts, and the flags that say what the
  IPAe does when the network is lost and when a new country is seen ([UX-18](../register/ux-18-ipae-settings-in-the-image.md)).
  They sit in ecoList beside addEim and the rest.
- **PSMO alternatives** start the Fallback Mechanism and the Profile Rollback (SGP.32 v1.3 clauses 5.9.20 and 5.9.16). They
  sit in psmoList.
- **Result alternatives**, signed by the eUICC, answer them in the EuiccPackageResult.

## How they fit SGP.32

- **Tags.** SGP.32's ASN.1 module is EXTENSIBILITY IMPLIED (SGP.32 v1.3 pages 15 and 203), so its CHOICE types may carry
  alternatives SGP.32 does not define. Each UrdOS alternative takes a PRIVATE-class tag, so that no tag GSMA adds later can
  meet it; SGP.32's own PRIVATE tags, [PRIVATE 1] and [PRIVATE 3], are outside these types. An eUICC that does not know the
  alternatives refuses them as SGP.32 says for an unknown element. The tags are defined in
  `asn1/urdos-sgp32-extensions.asn` ([ASN.1 module](asn1-module.md)).
- **Signing.** They are signed, counted and verified exactly as any eUICC Package ([Signing and counters](signing-and-counters.md)).
- **Delivery.** The same object reaches the card from the eIM through ESipa GetEimPackage to the IPAe, or relayed with ES10b
  LoadEuiccPackage (`BF51`) ([Delivery paths](delivery-paths.md)).
- **Discovery.** A card announces its support in EUICCInfo2: one UrdOS element, [PRIVATE 20] `F4`, which an eIM reads with
  IpaEuiccDataRequest as it reads EUICCInfo2 ([Discovery](discovery.md)).

Only "poll now" stays outside the eUICC Package: it is an unsigned STORE DATA from the terminal, [PRIVATE 96] `FF60`
([UX-19](../register/ux-19-poll-now.md)).

## The specification's parts

- [ASN.1 module](asn1-module.md): the one versioned module, `asn1/urdos-sgp32-extensions.asn`.
- [Operations](operations.md): each operation's request, preconditions, effect, result and error codes.
- [Signing and counters](signing-and-counters.md).
- [Delivery paths](delivery-paths.md): ESipa to the IPAe; ES10b LoadEuiccPackage.
- [Discovery](discovery.md): the EUICCInfo2 element.
- [Test vectors](test-vectors.md): signed requests and the card's signed results in hex, under `tests/data/`.
- [Worked example](worked-example.md).

A card built without the IPAe has none of the operations and reads each as an operation it does not know.
