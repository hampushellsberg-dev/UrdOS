---
title: "Discovery"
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

# Discovery

A card with the IPAe announces which extensions it supports in EUICCInfo2: one UrdOS member after
euiccMinimumSecurityLevel [21], under a PRIVATE-class tag.

```
urdosExtensions [PRIVATE 20] SEQUENCE {     -- 'F4'
    moduleVersion [0] INTEGER,             -- 1: UrdosSgp32ExtensionsV1
    operations [1] BIT STRING { ipaeReadSettings(0), ipaeSetSettings(1), ipaeExecuteFallback(2), ipaeProfileRollback(3) },
    pollNow [2] NULL OPTIONAL }            -- the terminal's PollNowRequest is there (UX-19)
```

The element is in the answer to GetEUICCInfo2, and so to IpaEuiccDataRequest's tag `BF22` (SGP.32 v1.3 clause 2.11.1.2). An
eIM reads it there as it reads EUICCInfo2. It is not in euiccSigned1's euiccInfo2, and not in the ISD-R's SELECT answer
<!-- core/src/isdr.c:768 info.urdos_operations --> <!-- core/src/ipae_ext.c:331 urdos_ext_operations -->.

| Card | The element |
|---|---|
| with the IPAe | `F4 09 80 01 01 81 02 04 F0 82 00` |
| without the IPAe | absent: the card has none of the module, and its EUICCInfo2 is the one it had before the module |

The operations bit string, `81 02 04 F0`, has four unused bits and the four named bits set. An eIM that finds the
element absent sends none of the alternatives.

The module's version is the V1 in its name. A later version takes a new module name and a new moduleVersion; the
alternatives of version 1 stay as they are. The card passes over the members of a later version that it does not know, as an
EXTENSIBILITY IMPLIED module allows.

The element's tag and content are defined in `asn1/urdos-sgp32-extensions.asn` ([ASN.1 module](asn1-module.md)).

Back to [eIM integration](index.md).
