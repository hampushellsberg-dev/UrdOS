---
title: "Delivery paths"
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

# Delivery paths

The same object reaches the card by either path.

- **ESipa to the IPAe.** The eIM answers GetEimPackageRequest with GetEimPackageResponse (`BF4F` around `BF51`, SGP.32 v1.3
  clause 6.3.2.6) carrying the signed package. The IPAe gives it to the ISD-R in the card, runs it as it runs every eUICC
  Package and sends the signed result back in ProvideEimPackageResult (`BF50`, clause 6.3.2.7).
- **ES10b LoadEuiccPackage.** An IPAd relays the package with LoadEuiccPackage: STORE DATA to the ISD-R with `BF51` (clause
  5.9.1); the card answers with the EuiccPackageResult. The ISD-R opens ES10b only to a device whose TERMINAL CAPABILITY
  declares an IPAd (tag `84` b1, clause 3.8.2) <!-- core/include/urdos/isdr.h:146 X(0x51u, URDOS_DEVICE_IPAD) -->. A
  terminal that is no IPAd relays a package by declaring an IPAd first; the IPAe is then inactive for that card session
  unless an IpaeActivationRequest follows.

The card's checks are the same on both paths: the signature, the counter and the association's eIM
([Signing and counters](signing-and-counters.md)).

A card built without the IPAe has none of the operations. It reads each one as an operation it does not know:
processingTerminated with unknownOrDamagedCommand, in a signed result, as clause 5.9.1 says for an unknown element.

Back to [eIM integration](index.md).
