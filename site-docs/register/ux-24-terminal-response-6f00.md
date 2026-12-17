---
title: "UX-24: A TERMINAL RESPONSE the card does not understand answers '6F00'"
state: built
rows: [A85, A149]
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

# UX-24: A TERMINAL RESPONSE the card does not understand answers '6F00'

**Kind**: extension. **Decision**: none (the card's own choice). **Clauses**: TS 102 223 v18.3 clauses 6.8.1, 6.10; TS 102 221 v18.4 Table 10.16.

## What it is

A TERMINAL RESPONSE without Command details or Result, with Command details shorter than three octets or a Result
without its general result, with a length past the end of the data, with an object the card does not know whose
comprehension required flag is set, with Command details that name another command (number `00` reads as the last
command), or with a general result outside clause 8.12 or reserved, is not understood: the
transaction ends, the command counts as not carried out, and the card answers `6F00`. Clause 6.10 says when a response
is not understood and not which status word the card gives.

## Why

The runtime's own choice; the TERMINAL RESPONSE column of Table 10.16 has `6FXX`.

## How it is built

Always built. <!-- core/src/proactive.c:318 urdos_cmd_terminal_response -->

## How it is configured

Nothing.

## How it is operated

TERMINAL RESPONSE with nothing fetched: `6900`; P1 or P2 not 0: `6A86`; no data: `6700`.

## What it changes on the card, and what it never touches

The proactive slot returns to idle either way; the issuing application is told.

## Limits

A result that Tables 6.1 to 6.3 do not allow for the command still stands as understood; the runtime treats it as not performed.

## Tests

`tests/test_proactive.c` (`test_not_understood`; `test_response_without_session`: `6900`, `6700` and `6A86`);
`tests/test_toolkit.c` (`test_turns`: the owner told of a response not understood).
