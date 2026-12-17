---
title: "UX-59: SELECT where TS 102 221 clauses 8.4 and 8.5 leave the answer open"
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

# UX-59: SELECT where TS 102 221 clauses 8.4 and 8.5 leave the answer open

**Kind**: extension (choices the clauses leave to the card). **Decision**: the card's own choices; the differences are logged to the clause.
**Clauses**: TS 102 221 v18.4 clauses 8.4.1, 8.4.2, 8.5.1.2, 11.1.1 (Table 11.2).

## What it is

Four places where SELECT's clauses say what the terminal does and leave the card's answer to a request outside it open:

- **Occurrence and response bits together** (clause 8.5.1.2: "only occurrence, next, previous or last as defined in
  ISO/IEC 7816-4"). SELECT by DF name with P2 `02` (next occurrence, with response bits that code neither the FCP nor no
  data) is refused `6A 86`. With P2 `06` (the FCP, next occurrence) the card looks for the next application after the
  active one whose name begins with the data, in the order the applications were made; when there is none it answers
  `6A 82` and the active application stays selected.
- **A partial name** (clause 8.5.1.2: the name may be "right truncated"). SELECT by DF name with a name shorter than the
  application's selects the application whose name it begins (the first, for "first or only occurrence") and returns its
  FCP. A name longer than any application's, or one that no application's begins with, is `6A 82`.
- **The parent of the MF** (clause 8.4.1: "the parent of the current directory"). SELECT of the parent with the MF
  current is `6A 82`; the MF stays current.
- **`3F00` in a path from the MF** (clause 8.4.2: "the terminal shall not use the file identity of the MF"). A path from
  the MF that begins with `3F00` is looked up as written: the MF has no child `3F00`, so the answer is `6A 82` and the
  selection does not change.
<!-- core/src/cmd_select.c:117 name_matches --> <!-- core/src/cmd_select.c:157 next occurrence --> <!-- core/src/cmd_select.c:264 the response bits -->

## Why

The card's own choices: response bits that code no answer the card can give are a wrong parameter; a file that is not
there, whatever the reason, is "not found"; a path is never corrected for the terminal. Each place where a reference
card answers otherwise is logged to its clause, a choice with its page here.

## How it is built

`core/src/cmd_select.c`: `urdos_file_by_path` (paths), `name_matches` and the occurrence switch (names), the parameter
checks of `urdos_cmd_select`. No build switch; every port answers the same.

## How it is configured

Nothing is configured.

## How it is operated

By the terminal, with SELECT (TS 102 221 v18.4 clause 11.1.1).

## What it changes on the card, and what it never touches

A refused SELECT changes no selection on any channel; a successful one makes the found file current as clause 8.4 says.

## Limits

A terminal that relies on a card forgiving `3F00` at the start of a path from the MF, or the parent of the MF, gets
`6A 82` here.

## Tests

`tests/test_files.c`: `test_select_by_name` (names truncated down to one octet, next and previous from the active
application with none further, last after a reset), `test_select_by_file_id` (response bits that are not defined,
`6A 86`), `test_select_child_and_parent` (the parent of the MF, `6A 82`), `test_select_by_path` (`3F00` at the start of a
path from the MF). `tests/test_conf_files.c`: `test_select_by_path`.
