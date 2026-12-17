---
title: "UD-24: A build without the applet runtime: no Java Card entry in the Card Recognition Data, no load file, no applet"
state: built
rows: []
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

# UD-24: A build without the applet runtime: no Java Card entry in the Card Recognition Data, no load file, no applet

**Kind**: deviation.
**Clauses**: GP UICC Configuration v2.0 clause 3.2.1 Table 3-3 (pages 17 and 18); CIC v2.1 clause 3.2.2 (pages 24 and
25); GPCS v2.4 Table H-1 (page 275), Table 11-10 (page 161); CIC v2.1 clauses 5.6.2.3 (pages 46 and 47), 5.8.4.1 and
5.8.4.2 (page 54); TCA eUICC Profile Package v2.3.1 clause 8.11 (pages 53 and 54); SGP.22 v2.7 clause 2.5.6.1 Table 4b
(page 44).

## What it is

UrdOS builds with the applet runtime behind `core/include/urdos/applet_rt.h`, or without it: the meson option
`applet_runtime` false puts the stub `core/src/applet_rt_none.c` behind the same header. UrdOS 1.0.0 is
the build without it, and answers as below.

UICC Configuration v2.0 Table 3-3 gives the issuer domain's Card Recognition Data a '66' Card/Chip Details whose OID
names Java Card, "Mandatory", and a '65' Card Configuration Details naming the configuration the card implements; CIC
v2.1 clause 3.2.2 does the same for its own configuration, and its Note 1 makes '65' "mandatory for new products". A
build without the runtime has no Java Card and implements neither configuration, so the '73' of its issuer domain
(GET DATA '66', and the FCI of SELECT) holds neither '65' nor '66': the recognition OID, '60', '63' and the '64' of each
secure channel, as GPCS v2.4 Table H-1 allows ('65' and '66' "Optional"). It is the same '73' a supplementary domain
answers.

The rest of what the build answers is what a card with the runtime answers when it gives the runtime no place, and
follows the standards:

- INSTALL [for load]: '6985' "Conditions of use not satisfied" (GPCS v2.4 Table 11-10), before anything changes;
- INSTALL [for install] of an applet: '6A88', since the registry holds no Executable Load File (CIC v2.1 clauses
  5.8.4.1 and 5.8.4.2);
- GET STATUS of Executable Load Files: '6A88', no entry (CIC v2.1 clause 5.6.2.3);
- a PE-Application of a profile package: runtime-not-supported (7); an eUICC-Mandatory-AIDs of a resident library:
  lib-not-supported (8) (Profile Package v2.3.1 clause 8.11); both reach the SM-DP+ as
  installFailedDueToPEProcessingError (SGP.22 v2.7 Table 4b).

## Why

The applet runtime is a separate project (subprojects/urdos-rt); the seam lets UrdOS build, run its tests and be measured
without it, so that what the runtime costs is known and the operating system does not depend on its internals. A '66' or
'65' that names what the card does not hold would send a terminal or a server to load applets the card refuses.

## How it is built

`meson setup <dir> -Dapplet_runtime=false` (the default); the Pico 2's CMake option `URDOS_APPLET_RUNTIME` (default
OFF) says what the firmware is meant to have, and its configuration stops when the cross build has the other value. `core/src/sd_cmd.c` (`recognition`: '65' and '66' only when `urdos_applet_rt_built()`);
`core/src/applet_rt_none.c` (the stub: no place, no load file, no applet); `core/src/fault_count.c` (the fault count,
the same file in both builds); `core/src/sd_load.c` and
`core/src/sd_install.c` (the refusals of a card without a runtime place).

## How it is configured

The build option alone; nothing in the image or in urdos-build.

## How it is operated

Nothing to operate. A profile whose package holds applets is refused with the results above; a profile without applets
installs and runs as on any build.

## What it changes on the card, and what it never touches

A refused INSTALL changes nothing. The card's fault count and its limit (UX-05) are kept as with the runtime, so a store
fault still terminates the card at the image's limit.

## Limits

No applet, no toolkit applet of a profile, no SCP81 agent applet and no resident Java Card library. The build is no UICC
Configuration v2.0 card and no CIC v2.1 card.

## Tests

`tests/test_applet_rt.c` (`installs`: INSTALL [for load] '6985' and [for install] '6A88' in both builds; `stub_answers`;
`fault_count`: the count saturated and past an item that does not read); `tests/test_sd_cmd.c` (`case_6_5_7_1`: GET
DATA '66', `GD_66_ISSUER_NO_RUNTIME` of `tools/vectors/sd_cmd.py`); `tests/test_domain.c` (`test_domain_selection`: the
MNO-SD's FCI); `tests/test_sd_perso.c` (`test_get_data_objects`: GET DATA '66' of the MNO-SD); the meson test `isd-a`
(GET STATUS of an ISD-A without a registry). `tools/check.sh` runs these in `build/nort` (`URDOS_TEST_ONLY=s1`). The
whole unit suite of that build also runs `tests/test_scp81.c` (`test_long_response`) and `tests/test_scp82.c`
(`test_blocks`): the R-APDUs of GET DATA '66' that fit a response string, `TEST_MNO_SD_GD66_WHOLE` of `tests/support.h`.
