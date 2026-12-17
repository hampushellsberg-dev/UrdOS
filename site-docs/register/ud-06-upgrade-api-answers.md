---
title: "UD-06: The Upgrade API's answers where its texts give none, or two"
state: built
rows: [A492]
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

# UD-06: The Upgrade API's answers where its texts give none, or two

**Kind**: deviation. **Clauses**: GP Amendment H v1.1 Annex A.1.1 (page 30), A.1.3 (pages 32
and 33); the javadoc of org.globalplatform.upgrade 1.1 (UpgradeManager, Element, MappedElement).

## What it is

- **createElement with an argument it does not take.** A type that is neither `TYPE_SIMPLE` (1) nor `TYPE_MAPPED` (2), or a negative size or count, has no answer in the amendment or the javadoc. UrdOS answers `SystemException`
  `ILLEGAL_VALUE`, the Java Card answer for an illegal argument.
- **getPreviousPackageVersion and checkPreviousPackageAID outside a session.** Page 30 describes both for an upgrade going
  on and is silent otherwise; the javadoc says "ISOException with reason code '6985' if no package upgrade session is
  currently ongoing or the caller Application is not involved". UrdOS follows the javadoc in builds with the ELF Upgrade
  Process. In builds without it no session can be going on, and the two answer 0 and false.
- **setMappedObject** has no exception in its javadoc and is taken in any phase; the reference is stored as any field
  (the firewall's and the store's checks hold).
- **Element.write(Object)** refuses a temporary JCRE Entry Point Object and a global array with `SecurityException`
  as its javadoc says, through the store's own check of a reference field; any other object is taken, and whether it is a
  custom object is looked at the end of the Cleanup Sequence ([UX-33](ux-33-upgrade-api-elements.md)).

## Why

Where a text gives no answer the card gives the one the platform gives for the same fault; where the amendment and the
javadoc differ the javadoc is the more precise and is what an applet is compiled against.

## How it is built

The applet runtime's org.globalplatform.upgrade (`subprojects/urdos-rt`, on the runtime's upgrade
functions), with the ELF Upgrade Process only.

## How it is configured

Nothing in `urdos-build`.

## How it is operated

As the API is.

## What it changes on the card, and what it never touches

Nothing beyond the answer to the call.

## Limits

None beyond the API's.

## Tests

`tests/test_elf_upgrade.c` `test_api_session`: the answers outside a session through the test applet's `80 40`; `createElement` with type 3 inside `onSave()` (`ILLEGAL_VALUE`); `write(null)` inside `onRestore()` (`6985`).
