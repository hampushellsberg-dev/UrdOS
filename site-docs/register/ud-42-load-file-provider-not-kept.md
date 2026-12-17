---
title: "UD-42: A load file's Application Provider Identifier is read and not kept"
state: built
rows: [A260, A267]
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

# UD-42: A load file's Application Provider Identifier is read and not kept

**Kind**: deviation. **Clauses**: GPCS v2.4 clauses 9.3.5 (pages 109 and 111), 11.5.2.3.7 Table
11-48 (pages 195 and 196), 11.4.2.3 Table 11-36; GP CIC v2.1 clause 5.8.3.4 (page 53).

## What it is

The Load Parameters of INSTALL [for load] may carry, in the Control Reference Template for Digital Signature ('B6'),
the Application Provider Identifier ('5F20'). GPCS v2.4 clause 9.3.5 asks the Security Domain to "request the OPEN to
save this in the GlobalPlatform Registry for the Executable Load File" (page 109), and the OPEN's entries for the
Executable Modules "shall include the Application Provider Identifier if requested" (page 111). The card reads '5F20'
for its form (one octet at least, else '6A 80') and keeps nothing of it for the load file or its modules. GET STATUS of
a load file has no '5F20' to give.

An applet's '5F20' from INSTALL [for install] is kept in its registry entry, and a domain's in its install parameters:
the page is about the load file alone.

## Why

The load file's registry entry is the applet runtime's record (the seam's `urdos_load_file_record`), which has no
field for the identifier; a field there is the runtime's format, held by its power-cut suite. The card has no other
place where a load file's data stays with it and goes with its deletion.

## How it is built

Always built. <!-- core/src/sd_load.c parameters_read --> The 'B6' template and its members '42', '45', '5F20' and '93'
are read for their form; a member of no length is '6A 80'.

## How it is configured

Nothing to configure.

## How it is operated

Nothing to operate. An off-card entity that relies on GET STATUS to give a load file's provider keeps the identifier
itself.

## What it changes on the card, and what it never touches

Nothing is written for the identifier. The load, its hash, its DAP and its receipt are as clause 9.3.5 has them.

## Limits

A Load Receipt or a Delegated Management confirmation does not carry the load file's provider, which the card does not
have.

## Tests

`tests/test_sd_load.c` `test_install_fields` ('B6' with '42', '45', '5F20' and '93' taken; '5F20' of no length '6A 80').
