---
title: "UD-17: A new ELF version under another AID may carry the old version's module AIDs"
state: built
rows: [A486, A487]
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

# UD-17: A new ELF version under another AID may carry the old version's module AIDs

**Kind**: deviation. **Decision**: UrdOS's own choice, with the B.5 let-through. **Clauses**: GPCS v2.3 clause 6.5.1.1 as the NOTE of
GP Amendment H v1.1 page 18 quotes it ("Each Executable Load File or Executable Module is associated with an AID that
shall be unique on the card"); GP Amendment H
v1.1 clause 3.2.4.1 and its NOTE (page 18), Annex B.5 (page 46).

## What it is

With the ELF Upgrade Process switched on, a load file being loaded may define an Executable Module whose AID is already a
module of another load file of the same owner, and the AID of that load file's instances named after it, when:

- the other load file is associated with the same Security Domain as the load (clause 3.2.4.1: "Each new ELF version
  shall be associated with the same Security Domain as the old ELF version");
- the two load files have different AIDs (Annex B.5: "This may only be done if the old and new ELF versions do not share
  the same AID");
- no third load file defines the AID, and every instance that carries it is an instance of the other load file;
- inside an ELF Upgrade Session, the load file is the one a request of the session expects now and the module is one
  its old version defined.

Every other holder of the AID still refuses the load: a reserved AID, an ARA-M or ARA-C of the enabled profile or of the ISD-A, a Security Domain, a load file of that AID, the ISD-A and the ISD-A's modules. Outside the ELF
Upgrade Process GPCS 6.5.1.1 holds unchanged. <!-- core/src/elf_upgrade.c:739 urdos_elf_module_expected -->

## Why

The NOTE of clause 3.2.4.1 says GPCS 6.5.1.1 "is partly superseded by this amendment, as the same Executable Module
AIDs shall be defined in the old and new ELF versions". Annex B.5 loads the new version before `[start]`, while the old
version and its instances are on the card, so that "the entire upgrade session can fit in a single APDU command". The
amendment does not say which other AIDs may be shared; UrdOS takes the narrowest reading that lets B.5 run.

## How it is built

`core/src/elf_upgrade.c` `urdos_elf_module_expected`, asked by the load's uniqueness check of the Applet component's AIDs
(`core/src/sd_load.c` `applet_taken`), with the ELF Upgrade Process only. <!-- core/src/sd_load.c:1232 applet_taken -->

## How it is configured

Nothing in `urdos-build`.

## How it is operated

As Annex B.5: INSTALL [for load] and LOAD of the new version under its own AID, then MANAGE ELF UPGRADE [start] naming
the old AID and the new one; with option b3 the session completes in that command.

## What it changes on the card, and what it never touches

Between the load and the end of the session two load files define the same module AID. INSTALL names the load file and
the module, so an instance is always made from the one named; SELECT finds instances, not modules. Nothing changes for
load files of other domains or other owners.

## Limits

When no session follows, the two load files stay on the card side by side until one of them is deleted.

## Tests

`tests/test_elf_upgrade.c` `test_b5` (refused with the switch off, the predicate's refusals, the load, the old instance
answering, `[start]` with b3 completing; a third load file defining the module, an instance of another load file, a domain,
a load file, an ISD-A and an ARA-C of the module's AID each keep it taken; inside a session the expected load file only) and `test_b5_power` (the single
`[start]` cut at each flash operation in three styles, on both geometries).
