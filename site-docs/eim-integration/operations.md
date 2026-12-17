---
title: "Operations"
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

# Operations

Each operation is an alternative of ecoList or psmoList in SGP.32 v1.3's eUICC Package. Its request type, its result type and
its error codes are defined in `asn1/urdos-sgp32-extensions.asn` ([ASN.1 module](asn1-module.md)); this page gives the
operation, what it needs and what it does.

## Preconditions of every operation

The package is signed by an eIM of the card's eIM Configuration Data, with the counter of that association higher than the
last one the card took ([Signing and counters](signing-and-counters.md)). As with every operation of SGP.32 v1.3 clause
5.9.1, a result other than ok ends the package there.

## ipaeReadSettings (Eco, `F0 00`)

| | |
|---|---|
| Purpose | read the IPAe's settings as the card runs them <!-- core/src/ipae_ext.c:240 read_settings --> |
| Preconditions | none beyond the package's checks |
| Effect | none; the card changes nothing |
| Result | ipaeReadSettingsResult, `F0`, with every member present |

## ipaeSetSettings (Eco, `F1` with the members to set, at least one)

| | |
|---|---|
| Purpose | set one or more settings; the members not sent keep their values <!-- core/src/ipae_ext.c:270 set_settings --> |
| Preconditions | each value in its range; retrySeconds and lostPollSeconds not above pollSeconds after the set ([UX-18](../register/ux-18-ipae-settings-in-the-image.md)) |
| Effect | the platform item `7068` is written, once, when a value changes; it takes effect at the IPAe's next timer. A set that changes nothing writes nothing and is answered ok |
| Result | ipaeSetSettingsResult, `F1`, with setSettingsResult: ok(0); outOfRange(1) and notConsistent(2), each with refusedSetting, the tag number of the member refused; nothingToSet(3), an empty `F1`; undefinedError(127), the store refused |
| Never touches | the profiles, the eIM Configuration Data, the last country code |

A refusal changes nothing. A member sent twice makes the operation damaged.

## ipaeExecuteFallback (Psmo, `F2 00`)

| | |
|---|---|
| Purpose | the Fallback Mechanism now <!-- core/src/psmo.c:925 urdos_psmo_ipae_fallback --> |
| Preconditions | as ExecuteFallbackMechanism (SGP.32 v1.3 clause 5.9.20): a profile enabled, a Fallback Profile there and disabled, no Emergency Profile enabled, the CAT not busy |
| Effect | as clause 5.9.20: the current profile recorded, the rollback grant reset, the switch to the Fallback Profile marked; REFRESH after the result (clause 3.3.1 step 8a) |
| Result | ipaeExecuteFallbackResult, `D2`: ok(0), profileNotInDisabledState(2), catBusy(5), fallbackNotAvailable(6), commandError(7) (no profile enabled), ecallActive(104), undefinedError(127) |
| Never touches | the settings |

## ipaeProfileRollback (Psmo, `F3 00`)

| | |
|---|---|
| Purpose | the Profile Rollback now <!-- core/src/psmo.c:985 urdos_psmo_ipae_rollback --> |
| Preconditions | as ProfileRollback (SGP.32 v1.3 clause 5.9.16): a rollback granted by an earlier enable with rollbackFlag, the profile enabled before it there and disabled, the CAT not busy |
| Effect | as clause 5.9.16: the switch back marked, the grant used up; REFRESH after the result |
| Result | ipaeProfileRollbackResult, `D3`: ok(0), rollbackNotAllowed(1), catBusy(5), commandError(7), undefinedError(127) |
| Never touches | the settings |

Clause 5.9.1 resets "any authorisation previously granted" before the first operation of a package. ipaeProfileRollback
reads the grant as the package found it.

A UrdOS operation can be mixed with SGP.32's in one list: getRAT and ipaeProfileRollback in one psmoList are both run, in
order.

"Poll now" is not an operation of this page: it is an unsigned STORE DATA from the terminal
([UX-19](../register/ux-19-poll-now.md)).

Back to [eIM integration](index.md).
