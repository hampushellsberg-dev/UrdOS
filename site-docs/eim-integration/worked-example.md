---
title: "Worked example"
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

# Worked example

## The Profile Rollback by hand, over ESipa

The eIM starts the Profile Rollback by hand, over ESipa.

```mermaid
sequenceDiagram
    participant eIM
    participant IPAe as IPAe (card)
    participant ISDR as ISD-R (card)
    IPAe->>eIM: ESipa GetEimPackage
    eIM-->>IPAe: signed eUICC Package (PSMO: ipaeProfileRollback, F3)
    IPAe->>IPAe: verify eimSignature 5F37 and counterValue
    IPAe->>ISDR: Profile Rollback (SGP.32 clause 5.9.16)
    ISDR-->>IPAe: outcome (D3)
    IPAe->>eIM: ProvideEimPackageResult (result alternative, signed by the eUICC)
```

The package, its signature and the card's result, in hex, are the vectors under `tests/data/`
([Test vectors](test-vectors.md)); the tags are in `asn1/urdos-sgp32-extensions.asn` ([ASN.1 module](asn1-module.md)). The
same package through an IPAd is ES10b LoadEuiccPackage (`BF51`) with the same content ([Delivery paths](delivery-paths.md)).

## ipaeReadSettings, octet by octet

The request (`requests.read_settings` of the vectors file), as the eIM signs and sends it:

```
BF5168302380087465737465696D315A1089049032858200000100000000000147810110A102F0005F374068B5D113A2E728
666D88047AA407E2883BBF30815A88665E45C9A41CF8314657E9BD6C2C06683DD01993FBBF8CA974A1C89E3688012A8A5DAC
A5486A4102B600
```

| Octets | What they are |
|---|---|
| `BF51 68` | EuiccPackageRequest [81] (SGP.32 v1.3 clause 5.9.1) |
| `30 23` | euiccPackageSigned |
| `80 08 7465737465696D31` | eimId "testeim1" |
| `5A 10 8904...0147` | the eUICC's EID (an SGP.26 test EID) |
| `81 01 10` | counterValue 16 |
| `A1 02 F0 00` | ecoList [1] with one Eco: ipaeReadSettings [PRIVATE 16], empty |
| `5F37 40 ...` | eimSignature, 64 octets, over euiccPackageSigned |

The card answers with a signed EuiccPackageResult (`BF51`, euiccPackageResultSigned [0]). Its euiccPackageResultDataSigned
holds the eimId, counterValue 16, no eimTransactionId and seqNumber [3] 1, and its euiccResult holds one
ipaeReadSettingsResult. On a card that no eIM has set, that result is the defaults of
`core/include/urdos/ipae_settings.h` <!-- core/include/urdos/ipae_settings.h:71 URDOS_IPAE_SETTINGS_TABLE -->:

```
30 1C
   F0 1A
      80 01 1E          firstSeconds 30
      81 02 0E10        pollSeconds 3600
      82 01 3C          retrySeconds 60
      83 01 1E          waitSeconds 30
      84 01 3C          lostPollSeconds 60
      85 01 05          rollbackAfter 5
      86 01 05          lossAttempts 5
      87 02 05 E0       flags: lossRollback, lossFallback, mccPoll
```

The result ends with `5F37 40 ...`, euiccSignEPR, 64 octets, made by the card's key over euiccPackageResultDataSigned and
the associationToken object (clause 5.9.1). The signed answer in full is `answers.read_settings` of the vectors file.

Back to [eIM integration](index.md).
