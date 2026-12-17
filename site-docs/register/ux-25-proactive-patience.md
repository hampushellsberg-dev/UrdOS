---
title: "UX-25: A fetched proactive command is dropped after 32 other commands"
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

# UX-25: A fetched proactive command is dropped after 32 other commands

**Kind**: extension. **Decision**: none (the card's own choice). **Clauses**: TS 102 223 v18.3 clause 6.8.0.

## What it is

A proactive command that was fetched and not answered is abandoned after 32 commands that are not its TERMINAL
RESPONSE (`URDOS_PROACTIVE_PATIENCE`). Clause 6.8.0: "Under no circumstances shall the UICC wait indefinitely for a
TERMINAL RESPONSE"; the card has no clock, so it counts commands.

## Why

The runtime's own choice, within clause 6.8.0.

## How it is built

Always built. <!-- core/include/urdos/toolkit.h:149 URDOS_PROACTIVE_PATIENCE -->

## How it is configured

Nothing.

## How it is operated

Nothing to operate. A command issued and never fetched stays pending for the card session (its `91 XX` repeats).

## What it changes on the card, and what it never touches

The owner is told the command went unanswered; the slot returns to idle.

## Limits

Counts commands, not time.

## Tests

`tests/test_proactive.c` (`test_patience`: 31 commands kept, the 32nd drops the command, a command never fetched kept);
`tests/test_toolkit.c` (`test_turns`: the owner told the command went unanswered).
