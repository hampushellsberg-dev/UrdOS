---
title: "UD-25: The resident Java Card packages carry UrdOS's own AIDs and tokens; load files of other toolchains link only on a compat build"
state: not built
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

# UD-25: The resident Java Card packages carry UrdOS's own AIDs and tokens; load files of other toolchains link only on a compat build

**Kind**: deviation.
**Clauses**: Java Card VM Specification 3.1 clauses 4.2 and 4.2.1 (page 53), 4.3 (page 54), 4.3.7 (page 56), 4.4
(page 59), 4.5 (page 60); ISO/IEC 7816-5 (the AID categories; not in the library); TCA eUICC Profile Package v2.3.1
clause 8.11 (pages 53 and 54).

## What it is

A load file reaches the card's resident packages by token: the converter that made it read the export file of each
package it imports and wrote the tokens it found there, and the card resolves them against its own tables of those
packages (Java Card VM Specification 3.1 clause 4.3). A load file links on a card only when both sides number the same
package the same way, under the same AID and a version that fits (clauses 4.4 and 4.5).

By default UrdOS numbers nine resident packages by its own rule: `java.lang`, `java.io`, `javacard.framework`,
`javacard.security`, and `javacardx.crypto`, `javacardx.external`, `javacardx.framework.tlv`, `javacardx.framework.util`
and `javacardx.framework.util.intx`. It gives each its own AID, in the proprietary category of ISO/IEC 7816-5 (first
digit F, assigned by no registration authority) under `F0 55 52 44 4F 01`, at version 1.0, and its own tokens, given by
a rule over the package's API. UrdOS's own toolchain (stubs, export files and a converter) makes load files against that
numbering. The ETSI and GlobalPlatform resident packages keep their publishers' AIDs, versions and tokens, except the
virtual method tokens of a class whose superclasses pass through one of the nine packages, which follow UrdOS's
numbering of the superclass.

The build setting `URDOS_JC_TABLES` chooses the source of the nine packages' tables:

- `urdos` (the default): UrdOS's own numbering, as above;
- `kit`: the tables are read at build time from the export files of a development kit the user brings
  (`URDOS_JC_KIT`), with the kit's AIDs, versions and tokens;
- `compat`: ready tables of the same format from a folder the user names (`URDOS_COMPAT_TABLES`).

`kit` and `compat` are the compat build: a load file made by another toolchain links on it unchanged. The compat build
is the intended configuration of an eUICC, so that the applets profile packages carry run. UrdOS ships no kit and no
table made from one: whoever builds it brings their own kit, under that kit's licence.

What a load file of another toolchain meets on a default build:

- an import of any of the nine packages under another AID or a version that does not fit: LOAD answers '6985' and
  nothing of the load file stays;
- a load file that names an ETSI or GlobalPlatform class whose superclasses pass through one of the nine packages, and
  does not import those packages at UrdOS's AIDs and versions: LOAD answers '6985', so that no method is reached through
  another numbering's tokens;
- a profile package whose PE-Application carries such a load file: the load block is refused as LOAD refuses it, and
  the profile is not installed (TCA eUICC Profile Package v2.3.1 clause 8.11).

A load file that imports only ETSI or GlobalPlatform packages and names no such class links on both builds.

## Why

The Java Card VM Specification gives the converter and the card a common numbering, and the numbers of the nine
packages come from the export files of the platform's development kit. UrdOS's applet runtime (subprojects/urdos-rt)
carries no token, AID or other export data of those packages: the kit's licence does not plainly cover reading its
export files into an independent runtime. An own numbering lets the runtime, its tests and UrdOS's own applets exist
without any of that data. The compat build serves what an eUICC is for, running the applets that profile packages
carry, with the numbering read from a kit its builder brings.

AIDs under ISO/IEC 7816-5 category F carry no registered provider, where the Java Card VM Specification clause 4.2.1
describes the registered category 'D' format; UrdOS's AIDs therefore name its own packages only on its own cards. UrdOS's
converter refuses a package or applet AID under `F0 55 52 44 4F 01`, and the card refuses a load file whose package AID
is a resident package's.

## How it is built

The build writes the nine packages' tables before the runtime is compiled: from UrdOS's API list by the token rule
(`urdos`), from the kit's export files (`kit`) or from the ready tables (`compat`), then the ETSI and GlobalPlatform
tables from their publishers' export files (`URDOS_ETSI_EXPORTS`, `URDOS_GP_EXPORTS`). A build that lacks a source it
needs writes no table, names the missing setting and builds a card with no resident package. The runtime reads one
table format and knows nothing of where a table came from; each table's `package` record names its source. UrdOS's
converter runs on the workstation with OpenJDK's `javac` and refuses a package or applet AID under `F0 55 52 44 4F 01`.

## How it is configured

The build settings above, nothing in the image. A card's numbering is fixed when it is built.

The compat check of the internal builds reads two settings more: URDOS_COMPAT_SAMPLES, the folder of the sample load
files, and URDOS_COMPAT_KIT, the user's own kit that converts the samples again; neither is set in a release.

## How it is operated

Applets for a default build are converted with UrdOS's toolchain. A profile package whose applets were converted
elsewhere is installed on a compat build only.

## What it changes on the card, and what it never touches

It changes which load files link. It never changes the load file format, the instructions, the loader's other checks,
or the ETSI and GlobalPlatform packages' AIDs, versions and their other tokens.

## Limits

A default build is no Java Card platform for load files made with the platform's development kit; it is one for load
files made with UrdOS's toolchain. The description, the sources and this site carry no token, AID or version that
another party gives the nine packages.

## Tests

The applet runtime (subprojects/urdos-rt) specifies the tests in its own description: the tables of each source,
the refusal of a foreign AID and version, the refusal of a published class's chain without its imports, a test
applet converted by UrdOS's converter loading on a default build, and the loader's refusals.

The compat build: with `URDOS_JC_TABLES` set to `kit` or `compat` the build checks the ten compat tables with the
runtime's table reader and keeps every published number of the published packages' tables,
so that load files made by other toolchains, which name the ten packages by the compat AIDs, link; the tests of
those packages hold it with an invented compat table.
