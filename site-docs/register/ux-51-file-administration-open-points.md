---
title: "UX-51: CREATE FILE, RESIZE FILE and DELETE FILE where TS 102 222 leaves the card's answer open"
state: built
rows: [A137, A138, A141]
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

# UX-51: CREATE FILE, RESIZE FILE and DELETE FILE where TS 102 222 leaves the card's answer open

**Kind**: extension (three choices TS 102 222 v17.1 leaves to the card).
readings of rows A137, A138 and A141). **Clauses**: TS 102 222 v17.1 clause 6.2 (page 10), clause 6.3.1 (page 11),
clause 6.3.2.2 Tables 3 and 4 (pages 12 and 13), clause 6.4.1 with NOTE 2 (pages 16 and 17), clause 6.10.2.1 Table 17
(page 24); TS 101 220 v19 clause 7.1, Table 7.1 (page 14); ITU-T X.690 (02/2021) clause 8.1.2.4.

## What it is

**Objects after the proprietary one (row A137).** Clause 6.2: "the mandatory list of TLVs may be appended by one of the
Tags '85' ... or 'A5'" and "Tag '85' or Tag 'A5' may be appended by other TLVs described in the present document or by
any ISO/IEC or application dependent optional TLV object if necessary for a particular application". The clause does not
say what a card does with such an object. In CREATE FILE and RESIZE FILE the card reads the data field as follows:

- the mandatory objects of the command's table in its order, then its optional ones in their place (`88` after `80` in
  Table 4; `80`, then `81` in Table 17), then at most one of `85` or `A5`;
- after `85` or `A5`, an object of the command's table that has not come yet is taken as if it stood in its place
  (`88` of Table 4; `80` and `81` of Table 17); an object of the table that has come already, a second `85` or `A5`, and
  `84` (Table 3: "Tag '84' shall only be present for an ADF", in its place before `8A`) are refused `6A 80`;
- any other well-formed object after `85` or `A5` is skipped: an object of another table of the document (`C6` or `81`
  in the creation of an EF, `88` in the creation of a DF), an ISO/IEC object, an application's object. Its tag is read
  as ISO/IEC 8825-1 codes it (TS 101 220 v19 Table 7.1; X.690 clause 8.1.2.4), of one to three octets, and its length
  as TS 101 220 v19 clause 7.1.2 codes it;
- a malformed object (a length past the end of the template, a missing length, a tag of more than one octet whose first
  subsequent octet has bits 7 to 1 zero, a tag of more than three octets) is refused `6A 80`, and so is any object after
  the table's own when no `85` or `A5` came.

The card does not read the value of a skipped object; the file it makes or resizes is the one the table's objects
describe.
<!-- core/src/cmd_admin.c:115 next_object --> <!-- core/src/cmd_admin.c:435 urdos_cmd_create_file --> <!-- core/src/cmd_admin.c:945 urdos_cmd_resize_file -->

**The table of objects (row A138).** Clause 6.3.1: "The memory space allocated shall be reserved for the created
file." A file created with its own security attributes (`8C` compact or `AB` expanded, Tables 3 and 4) keeps them as an
object of the profile, in a table whose number of entries the image gives the profile. When the table is full, CREATE
FILE of such a file answers `6A 84` ("not enough memory space", Table 6) and no file is made: no node, no memory. A file
whose attributes are referenced (`8B`) takes no entry and is made as long as the profile has memory and nodes. An entry
is given back when its file is deleted.

**A shareable DF with files current elsewhere (row A141).** Clause 6.4.1: a not-shareable file that is the current file
of one application cannot be deleted by another; a shareable one can. NOTE 2: "If a DF is shareable and an application,
having the appropriate rights, requests to delete it, the whole DF including all EFs can be deleted whatever shareable
status they have." DELETE FILE of a DF or ADF therefore goes by the target:

- a shareable DF or ADF: refused `69 00` only when an ADF of its tree is the application of another logical channel
  ("the ADF is not currently selected on another logical channel"); a not-shareable EF or DF of its tree current on
  another channel does not refuse it, and that channel finds itself in the deleted DF's parent with no EF (the MF after
  an ADF), as for a shareable file;
- a not-shareable DF: refused `69 00` when it, or a not-shareable file of its tree, is current on another channel;
- an EF: refused `69 00` when it is not shareable and current on another channel.

<!-- core/src/cmd_admin.c:755 held_elsewhere -->

## Why

Rows A137, A138 and A141 are read this way.
Skipping what the card does not know follows clause 6.2's permission for application objects without making the card
refuse a terminal that sends one; refusing a table object a second time keeps "There is at most one occurrence"
(Table 17) and the order of the mandatory objects (clause 6.2). The table of objects keeps the format of the store; the image
maker sizes it for the profile. NOTE 2 is read as written: the shareable status of the DF decides, not the status of the
files in it.

## How it is built

`core/src/cmd_admin.c`: `next_object` reads one object after the proprietary one; the loops at the end of the data field
of `urdos_cmd_create_file` and `urdos_cmd_resize_file` take, refuse or skip it; `held_elsewhere` decides a deletion.
The table of objects is `core/src/fs.c`'s (`urdos_fs_object_create`). No build switch; every port has it.

## How it is configured

The number of entries of a profile's table of objects is part of the image (`urdos-mkimage`, the profile's shape).
Nothing else is configured.

## How it is operated

By the terminal or a Remote File Management session sending CREATE FILE, RESIZE FILE and DELETE FILE (TS 102 222
v17.1 clauses 6.3, 6.4 and 6.10), under the access conditions of the files.

## What it changes on the card, and what it never touches

Only the answers named above and the selections a deletion clears. A skipped object is not stored; the order and
values of the table's objects are checked all the same; `A5`'s own objects (Tables 4a and 18) are read all the
same.

## Limits

A skipped object has no effect: an application that needs its object read by the card does not have it read. A tag of
more than three octets is refused, though ISO/IEC 8825-1 allows it. An application deleted with a shareable DF that
another channel was working in loses its current EF there (NOTE 1: "the processing by the application may fail").

## Tests

`tests/test_admin19.c`: `test_after_proprietary` (`88` after `A5` taken with its SFI and the filling pattern; `88`
without a value after `85`; ISO/IEC objects with tags of one and two octets skipped; `C6`, `81` and a private object of
another table skipped; every object of Table 4 a second time, `84`, a second `85` or `A5`, `88` twice, five malformed
objects and objects without `85` refused with no file made; the same for a DF; RESIZE FILE with an object after `A5`,
`80` after `A5`, a second `80`, `85`, `83`, `81` after `A5` on an EF, and Table 17's order before `85`);
`test_own_attributes` (the table filled, `6A 84` with no node and no memory taken, `8B` made on the full table, an
entry given back by a deletion); `test_shareable_df` (a shareable DF with a not-shareable EF, and one with a
not-shareable DF, current on channel 1 deleted from channel 0, channel 1 then in DFTEST with no EF; a not-shareable DF
current on channel 1 refused, then deleted once channel 1 left it; a not-shareable DF with a not-shareable EF of its tree
current on channel 1 refused). `tests/test_admin.c`: `test_holders` (a not-shareable EF current on channel 1 refused, a shareable one deleted) and `test_selections_after` (an ADF current on channel 1 refused, shareable or not).
