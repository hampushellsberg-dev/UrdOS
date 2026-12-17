---
title: "UD-41: Cumulative Delete refuses a hierarchy whose load file another hierarchy imports"
state: built
rows: [A248]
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

# UD-41: Cumulative Delete refuses a hierarchy whose load file another hierarchy imports

**Kind**: deviation. **Clauses**: GPCS v2.4 clauses 9.5.4 (pages 136 and 137), 9.5.4.1 (page
138), 11.2.2.3 and 11.4.2.1 (pages 183 and 184); GP CIC v2.1 clauses 5.6.2.1 and 5.6.2.3 (page 46).

## What it is

The card supports Cumulative Delete: DELETE with P2 '40' removes a Security Domain hierarchy, its applications and its
Executable Load Files (GPCS v2.4 clause 9.5.4). Where a load file of the hierarchy is imported by a load file of another
hierarchy, the clause has the OPEN "mark this Executable Load File as Logically Deleted with References (see section
9.5.4.1)", keep it in the registry and remove it once its last reference is gone. The card keeps no such mark. It
refuses the whole deletion instead: DELETE answers '69 85' and nothing of the hierarchy is deleted.

Because no load file is ever marked, the list the card gives for GET STATUS P1 '08' ("Executable Load Files that are
marked as Logically Deleted with References", which CIC v2.1 clause 5.6.2.1 requires of a card with Cumulative Delete)
is always empty: '6A 88' to a domain with Global Registry or Global Delete.

## Why

A mandatory requirement the card does not meet has its page here. Clause 9.5.4.1 needs a registry state that is neither
LOADED nor gone, kept with the load file until a reference to it is released, and checked by every later load, install
and deletion. The registry of load files belongs to the applet runtime; the runtime keeps a load file LOADED or not at
all. The refusal keeps the registry whole: no load file is left that another one still links to.

## How it is built

Always built. <!-- core/src/sd_delete.c delete_hierarchy --> Before any write, the hierarchy's load files are asked for
their importers (`urdos_applet_rt_load_file_importers`); an importer that is not itself a load file of the hierarchy
refuses the deletion with '69 85'. GET STATUS P1 '08' <!-- core/src/sd_status.c deleted_with_references --> is answered
to a domain with Global Registry or Global Delete (GPCS v2.4 clause 11.4.2.3, page 184), '6A 86' to any other as P1 '80'
is; the search criteria are read as for P1 '20' ('6A 80' when they do not read); the answer is '6A 88'. No listing of
P1 '08' answers '63 10', so its next occurrence is '6A 86'.

## How it is configured

Nothing to configure.

## How it is operated

To delete such a hierarchy, the importing load file is deleted first (DELETE P2 '00' or '80' of it, by a domain allowed
to), then the hierarchy (P2 '40').

## What it changes on the card, and what it never touches

Only the answer to a DELETE P2 '40' whose hierarchy has a load file imported from outside it, and the answer to GET
STATUS P1 '08'. A hierarchy with no such import is deleted whole, as clause 9.5.4 has it. Deletions of a single load
file (P2 '00') already refuse a load file that is still imported ('69 85', CIC v2.1 page 41).

## Limits

No load file is ever Logically Deleted with References, so the clause's rules about such load files (no loading of a
load file that references one, no reuse of its AID) have nothing to act on.

## Tests

`tests/test_sd_install.c` `test_delete_hierarchy` (a library of the hierarchy imported by a load file associated with
the MNO-SD: '69 85', every domain and load file kept; the importer deleted, the hierarchy deleted whole);
`tests/test_sd_status.c` `test_sd_status_deleted_with_references` (P1 '08' to the MNO-SD in both formats '6A 88', to a
domain without either privilege '6A 86', with Global Delete or Global Registry '6A 88', the data field read, the next
occurrence and every combination with another bit '6A 86') and `test_sd_status_get_p1` (every P1).
