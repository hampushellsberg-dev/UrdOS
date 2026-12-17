---
title: "UD-45: A service the build lacks is cleared from EF UST and EF IST without a feature-not-supported warning"
state: built
rows: [A308]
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

# UD-45: A service the build lacks is cleared from EF UST and EF IST without a feature-not-supported warning

**Kind**: deviation. **Clauses**: TCA eUICC Profile Package: Interoperable Format
v3.4.1 clauses 8.3.5 (createFCP), 8.3.4.4.1 and 8.3.4.5.1 (ef-ust, ef-ist), 8.11 (page 45 and pages 65 to 67); SGP.22
v2.7 clause 2.5.6 (ProfileInstallationResult).

## What it is

TCA v3.4.1 clause 8.3.5: where a feature is not indicated as mandatory in the eUICC-Mandatory-services, "the related
files may or may not be created as required by the Profile Package (e.g. EF_UST, EF_IST, GBA or MBMS related files,
BER-TLV files). In these cases, feature-not-supported shall be returned by the eUICC."

At the end of an installation (PE-End) the card clears in EF UST and EF IST the bits of the services its build does not
have, so that the terminal does not use what the card cannot serve, and the installation goes on. In the release build
it does so without a word: the ProfileInstallationResult carries no feature-not-supported for the service tables. The
GBA and MBMS files of a template and BER-TLV files the build lacks do answer feature-not-supported; the page
is about the service tables' bits alone.

## Why

The warnings are off in the release, because the recorded download (`tests/data/download/load.log`) was made by a card
that gives none: it cleared the bits without a word, and `tests/sgp33_download.py` and `tests/test_package_install.py`
hold the card to that recording; with the warning on they fail on the PE-USIM's EF UST warning. Switching the warnings on
takes a recording against a card that gives them.

## How it is built

The warning is built (core/src/services.c `urdos_services_settle_tables`, core/src/pkg_install.c `services_settle`): for
each table it clears, a feature-not-supported naming the element that last wrote the table, by its identification and
place. It is held off by `URDOS_INSTALL_SERVICE_WARNINGS` (core/include/urdos/features.h), 0 unless the build defines it
1. The bits are cleared either way. <!-- core/src/pkg_install.c services_settle -->

## How it is configured

No urdos-build key and no meson option: a build that defines `URDOS_INSTALL_SERVICE_WARNINGS=1` in its C arguments gives
the warnings. The release does not.

## How it is operated

Nothing to operate. An SM-DP+ that reads the ProfileInstallationResult sees the installation succeed; the profile's EF
UST and EF IST, read after it, show what the card serves.

## What it changes on the card, and what it never touches

Only the ProfileInstallationResult's list of PEStatus warnings. The bits cleared, the files made and the installation's
result (ok) are the same with the switch on or off. A service named in the header's eUICC-Mandatory-services that the
build lacks still refuses the profile at the header.

## Limits

An SM-DP+ that counts on the warning to learn which services were dropped learns it only by reading the tables.

## Tests

`tests/test_pkg_files.c` `test_service_tables` (both settings: the bits cleared, and with the switch on one warning per
table naming its writer, mandated or not, the header's MBMS, the writer-less table); `tests/test_service_rules.c`
(the settle rules for every function class); `tests/sgp33_download.py` and `tests/test_package_install.py` (the recorded
download, no warning).
