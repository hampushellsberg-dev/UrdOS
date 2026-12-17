---
title: "UX-33: The Upgrade API's Elements, and the objects an ELF Upgrade Session keeps"
state: in part
rows: [A485, A488, A492, A493]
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

# UX-33: The Upgrade API's Elements, and the objects an ELF Upgrade Session keeps

**Kind**: extension. **Clauses**: GP Amendment H v1.1 clauses 3.2.2 (pages 12 to 14), 3.2.4
(pages 16 to 18), Annex A.1.1 to A.1.3 (pages 30 to 33), A.2.3 (pages 36 and 37), A.2.6 (page 39); the javadoc of
org.globalplatform.upgrade 1.1.

## What it is

Amendment H says what an application sees of org.globalplatform.upgrade and that the OPEN keeps what an instance saved
through the Saving and Loading Phases, gives it to the new instance and never deletes it while the session lasts. It does
not say how a card holds an Element, where a saved object lives while no instance owns it, or what the Non-Null Reference
is. UrdOS does it as follows.

- **An Element** is an object of the profile's Java Card heap, of a class the runtime keeps to itself (one for Element, one for MappedElement). Its primitive data is a byte array and its object references an array of references, made at
  `createElement` with the sizes given, so primitive data and references never mix ("an object reference may not be forged from primitive data", page 32). A boolean is one octet, a short two, big-endian. The counts of what was written and
  read are fields of the Element; `initRead` sets the read counts to zero.
- **The caller** of an UpgradeManager method is the instance of the current context, and it is involved while the JCRE runs its `install()` of the Installation Sequence or one of its
  OnUpgradeListener methods. Each method checks the phase its javadoc names (the Saving Phase for the writes, `createElement` and `matchMappedElement`; the Restore Phase for the reads
  and `getMappedObject`) and answers `ISOException` `6985` outside it.
- **The Non-Null Reference** is one permanent JCRE Entry Point Object of class `java.lang.Object`, the same object for
  every caller and every session. <!-- the applet runtime (subprojects/urdos-rt): no requirement of its description names this -->
- **The saved objects.** The root Element each `onSave()` returns is written into the session record (`705C`). While the record holds it, every collection and every deletion of the heap counts it as
  held by the JCRE, with everything it reaches. At the end of the Cleanup
  Sequence the card resets each MappedElement's mapped object to null (page 33) and walks what the roots reach: an instance or an array of references whose class is of an ELF being upgraded is a
  custom object, and the session ends with `6410`. <!-- core/src/elf_upgrade_run.c:240 cleanup --> Before the Deletion Sequence everything the roots reach that belongs to the old ELFs' contexts is
  parked: taken out of the deletion of the old ELFs and their instances, held for the session and owned by no instance, so that deletion leaves it whole and no new instance reaches it by accident.
- **The ownership.** Before the new instance's `onRestore()` runs, what its root reaches and the JCRE holds is given to the
  new ELF's context and the new instance (page 17: "the ownership of all the saved objects ... is transferred"). The
  Recovery Procedure gives it back to the JCRE before it deletes the new versions, so the old version loaded again restores
  from the same objects. When the session ends (completed, aborted, or after the Restore Phase) the record lets go of the
  roots and the collector runs: whatever no instance took is collected. <!-- core/src/elf_upgrade_run.c:129 ended -->
- **After a cut** in the Data Saving Sequence the collector runs before `onSave()` is called again (page 14), so Elements
  the cut call made and nobody holds are gone first.

## Why

The card builds ELF Upgrade whole, and the amendment needs an implementation of each of these to be run. An Element of
the heap keeps its data under the store's transactions and power-cut rules with no second store; the JCRE's context
for parked objects keeps the firewall's rule that every object has an owner.

## How it is built

With the ELF Upgrade Process only (`URDOS_HAS_ELF_UPGRADE`, meson option `elf_upgrade`): the applet runtime's upgrade
functions (`urdos_applet_rt_upgrade_event`, `urdos_applet_rt_saved`) are built behind the same option,
off by default, so the API, the saved roots and the parking are out of every default cross build.

## How it is configured

Nothing in `urdos-build`.

## How it is operated

Through MANAGE ELF UPGRADE ([UX-09](ux-09-elf-upgrade.md)); an applet reaches the API by importing
org.globalplatform.upgrade 1.1 (AID `A0 00 00 01 51 07`).

## What it changes on the card, and what it never touches

The session record holds the roots. While a session is open the profile's heap holds the saved objects under the JCRE's
context; nothing else of the heap changes owner.

## Limits

An Element is an object of the heap like any other: its arrays count against the heap's room, and `createElement` answers
`SystemException` `NO_RESOURCE` when there is none.

## Tests

`tests/test_elf_upgrade.c`: `test_api_session` (every Annex A method in and out of a session through the test applet's two
versions, the runtime's test load files `FX_UPG_*` of `tests/rt_fixture.h`), `test_api_saving_ends` (`6400`, `6410` for a custom object and an array of them,
`onSave()` null, `onCleanup()` throwing), `test_api_recovery` (B.3 with `onRestore()` throwing, `6200`, the old version
reloaded, `6201`), `test_api_abort`, `test_api_power` (a cut at every flash operation of [start] and [resume] with the
applet's Elements).

The applet runtime's own suites hold its upgrade functions and org.globalplatform.upgrade (`subprojects/urdos-rt`).
