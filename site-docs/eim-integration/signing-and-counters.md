---
title: "Signing and counters"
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

# Signing and counters

The alternatives are signed, counted and verified exactly as SGP.32 v1.3 clause 5.9.1 has them for every eUICC Package. The
card verifies a package in the same code as every eUICC Package (`core/src/eim_package.c`); there is no second path.

1. The eIM signs euiccPackageSigned (eimId, eidValue, counterValue, eimTransactionId and the list that holds the
   alternatives), followed by the associationToken object, with its key: `84 01 00` when no association token is configured
   for the eIM. The signature is eimSignature, tag `5F37`, 64 octets r||s.
2. The card verifies the signature with the eIM's public key from its eIM Configuration Data. A bad signature gives
   euiccPackageErrorUnsigned with the eimId; the counter is not taken.
3. The card checks eidValue against its own EID. Another EID gives euiccPackageErrorSigned, invalidEid(3).
4. The card checks counterValue against the eIM's counter. The counter must be above the last one; if not,
   euiccPackageErrorSigned, replayError(4). A refused package changes no setting.
5. The card runs the operations in order.
6. The card signs the result, euiccSignEPR, 64 octets, over euiccPackageResultDataSigned and the same associationToken
   object, with SK.EUICC.ECDSA. The result alternatives are in the EuiccPackageResult.

No key, algorithm or counter rule of these alternatives differs from SGP.32's. Keys of the tests are the published test keys
([Test vectors](test-vectors.md)).

Back to [eIM integration](index.md).
