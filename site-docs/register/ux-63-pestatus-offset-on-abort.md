---
title: "UX-63: The offset in PEStatus when an installation stops"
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

# UX-63: The offset in PEStatus when an installation stops

**Kind**: extension (a choice the clause leaves to the card). **Decision**: the card's own choice; the differences are logged to the clause.
**Clauses**: TCA eUICC Profile Package v3.4.1 clause 8.11 (page 67).

## What it is

TCA eUICC Profile Package v3.4.1 clause 8.11: "The optional "offset" can be used by the eUICC in order to indicate the
part of the PE generating a specific "status". This value gives the approximate number of bytes from the beginning of the
PE to the element generating the "status"", and "In case the eUICC aborts the Profile installation, it shall return an
"offset"." Where "approximate" leaves room, UrdOS counts exactly:

- the offset is the number of octets from the beginning of the PE that the status names (its identification) to the
  beginning of the element whose processing gave the status: the DER item the card was reading when it stopped;
- a PE that is not DER where the reading stopped: the place of the item that could not be read;
- a failure when the installation is committed, at PE-End: 0, the beginning of PE-End, under PE-End's identification;
- a storage that does not open the installation's transaction, before any PE is read: 0, with no identification;
- a warning of a service a PE asked for and the card does not offer: the place of the part of the PE that asked for it,
  under that PE's identification;
- a PE that ends well carries neither identification nor offset.
<!-- core/src/pkg_install.c:151 note --> <!-- core/src/pkg_install.c:870 install->place = event->offset --> <!-- core/src/pkg_install.c:991 PE-End's own beginning -->

## Why

The card's own choice: "approximate" leaves the count to the card, and the card gives the place its reader already
keeps. Each place where a reference card answers otherwise is logged to its clause, a choice with its page here.

## How it is built

`core/src/pkg_install.c`: the reader's events set the place, `note` writes it into the PEStatus; `core/include/urdos/package.h`
holds it in the report. No build switch; every port has it.

## How it is configured

Nothing is configured.

## How it is operated

By the SM-DP+ through a profile download, or by the image tool, which installs a profile package through the same code;
the offset is in the EUICCResponse of the ProfileInstallationResult.

## What it changes on the card, and what it never touches

Only the content of the EUICCResponse.

## Limits

The offset is counted within the PE, not within the whole package: a reader of the response finds the PE by its
identification first.

## Tests

`tests/test_pkg_frame.c`: `ended` (every aborted installation returns an offset within the package; a successful one
names no PE and no offset), `test_transaction` (a storage that refuses the transaction: offset 0, no PE named; a commit that fails: offset 0
under PE-End's identification). `tests/test_pkg_t20.c`:
`test_application_before_domain` (the abort names the PE by its identification and carries an offset).
