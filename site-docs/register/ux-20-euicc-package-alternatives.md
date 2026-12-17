---
title: "UX-20: UrdOS alternatives in SGP.32's eUICC Package"
state: in part
rows: [A66, A67, A375, A533, A534]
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

# UX-20: UrdOS alternatives in SGP.32's eUICC Package

**Kind**: extension. **Clauses**: SGP.32 v1.3 clause 5.9 (eUICC Package, EXTENSIBILITY IMPLIED, pages 15, 33, 203, 204), clauses 5.9.1, 5.9.16, 5.9.20, 2.11.1.2.

## What it is

Four operations are added to the CHOICEs of SGP.32 v1.3's eUICC Package. SGP.32's module is EXTENSIBILITY IMPLIED (pages 15
and 203), so its CHOICE types may carry alternatives it does not define. Each UrdOS alternative takes a PRIVATE-class tag, so
that no tag GSMA adds later can meet it:

| Operation | List | Tag | Result tag |
|---|---|---|---|
| ipaeReadSettings | ecoList | [PRIVATE 16] `F0` | `F0` |
| ipaeSetSettings | ecoList | [PRIVATE 17] `F1` | `F1` |
| ipaeExecuteFallback | psmoList | [PRIVATE 18] `F2` | `D2` |
| ipaeProfileRollback | psmoList | [PRIVATE 19] `F3` | `D3` |

The eCO operations read and set the IPAe's settings ([UX-18](ux-18-ipae-settings-in-the-image.md)); the PSMO operations
start the Fallback Mechanism and the Profile Rollback by hand. Each sits in the same list as SGP.32's own operations and is
answered by a UrdOS alternative of EuiccResultData in the signed EuiccPackageResult. SGP.32's own PRIVATE tags, [PRIVATE 1]
and [PRIVATE 3], are outside these types. The eIM-facing specification is the [eIM integration](../eim-integration/index.md)
section; the module is `asn1/urdos-sgp32-extensions.asn`, module `UrdosSgp32ExtensionsV1`
([ASN.1 module](../eim-integration/asn1-module.md)).

A card with the IPAe tells an eIM which operations it runs with the capability element urdosExtensions [PRIVATE 20] (`F4`)
in EUICCInfo2 ([Discovery](../eim-integration/discovery.md)). EUICCInfo2's iotSpecificInfo declares fallbackSupported and
fallbackAllowedUpdateSupported on a card with the IPAe, since the IPAe runs the Fallback Mechanism itself
<!-- core/src/isdr.c:751 info.fallback_supported -->; a build without the IPAe declares them as well, with the meson option
`euiccinfo2_more_claims`, which is on by default. The same option declares ecallSupported beside them, the Emergency
Mechanism being in every card with an ISD-R.

## Why

Access is not open to the terminal alone but kept behind the eIM's signature verification, and the eIM delivers the
signed commands through the IPAe's own connection. The alternatives are specified so that an eIM's maker can add them to
the eIM's own package list. EUICCInfo2 declares the fallback with the IPAe.

## How it is built

In every build with the IPAe ([UX-17](ux-17-ipae-default-and-toolkit-session.md)), in the package decoder and the result
encoder of the card's eUICC Package code <!-- core/src/ipae_ext.c:148 urdos_ext_read -->. The card verifies a package in the
same code as every eUICC Package (`core/src/eim_package.c`); the alternatives have no second path. The two PSMO operations
run SGP.32's own conditions through the IPA's own code:

- ipaeExecuteFallback <!-- core/src/psmo.c:925 urdos_psmo_ipae_fallback -->: commandError(7) when no profile is enabled,
  fallbackNotAvailable(6) when there is no Fallback Profile, ecallActive(104), profileNotInDisabledState(2), catBusy(5);
- ipaeProfileRollback <!-- core/src/psmo.c:985 urdos_psmo_ipae_rollback -->: rollbackNotAllowed(1) when nothing is granted,
  catBusy(5), commandError(7). It keeps the result that the enable gave earlier and drops the rollback basis, as
  ProfileRollback by an IPAd does, so the eIM sees one rollback whichever way it was started.

A card built without the IPAe has none of the operations. It reads each as an operation it does not know:
processingTerminated with unknownOrDamagedCommand, in a signed result, as clause 5.9.1 says for an unknown element.

The module is EXTENSIBILITY IMPLIED as SGP32Definitions is. A member the card does not know is skipped; a member of
ipaeSetSettings sent twice makes the operation damaged.

## How it is configured

Nothing in `urdos-build` is specific to the alternatives. An eIM can sign them when it is among the eIMs of the card's eIM
Configuration Data; [UX-18](ux-18-ipae-settings-in-the-image.md) sets the initial one.

## How it is operated

The same object reaches the card two ways:

| Path | How |
|---|---|
| ESipa | the eIM answers GetEimPackageRequest with GetEimPackageResponse carrying the package; the IPAe gives it to the ISD-R in the card and sends the signed result in ProvideEimPackageResult |
| ES10b | an IPAd relays the package with LoadEuiccPackage, STORE DATA to the ISD-R with `BF51` |

The ISD-R opens ES10b LoadEuiccPackage only to a device whose TERMINAL CAPABILITY declares an IPAd (SGP.32 v1.3 clause
3.8.2) <!-- core/include/urdos/isdr.h:146 X(0x51u, URDOS_DEVICE_IPAD) -->. A terminal that is no IPAd relays a package by
declaring an IPAd first; for that card session the IPAe is then inactive unless an IpaeActivationRequest follows. The
package is signed and verified as on ESipa.

The package is signed, counted and verified exactly as every eUICC Package is (SGP.32 v1.3 clause 5.9.1): EuiccPackageRequest
with euiccPackageSigned (eimId, eidValue, counterValue, eimTransactionId) and eimSignature `5F37`, by an eIM of the card's
eIM Configuration Data, verified with that eIM's key, the counter against replay. The operations, their results and error
codes are in [Operations](../eim-integration/operations.md).

## What it changes on the card, and what it never touches

An eCO operation changes the IPAe's settings on the platform and nothing else (ipaeSetSettings writes `7068`, once, when a
value changes). A PSMO operation starts the Fallback Mechanism or the Profile Rollback as SGP.32 v1.3 clauses 5.9.20 and
5.9.16 have it, with the REFRESH after the result. Neither reads or changes a profile's files. The counter of the eIM
association advances as for any package, and a refused package changes no setting.

## Limits

An eIM that does not sign with a key of the card's configuration cannot use the operations. The terminal's "poll now" is not
one of them: it is unsigned, on the ISD-R's STORE DATA ([UX-19](ux-19-poll-now.md)). The four operations are version 1's of
the module.

## Tests

`tests/test_urdos_ext.py`: the module compiled with SGP.32 v1.3's by asn1tools and every alternative encoded and decoded; on
`urdos-host`, through LoadEuiccPackage, each operation with the result decoded by the module and the card's signature
verified, the errors of clause 5.9.1 (a bad signature, a wrong EID, an old counter), the capability element, and a card built
with `-Dipae=false`. `tests/test_esipa_e2e.c` (`test_urdos_ext`): read, set and fallback through ESipa, octet for octet
against `tests/vectors/urdos_ext_esipa.inc`. `tests/test_ipae_settings.c` (`test_read`, `test_results`) holds the card's
decoder and encoder to the module's octets. `tests/test_isdr.c` (EUICCInfo2 with urdosExtensions and the fallback members).
The vectors are described under [Test vectors](../eim-integration/test-vectors.md).
