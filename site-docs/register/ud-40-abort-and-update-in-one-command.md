---
title: "UD-40: A command that aborts a SET DATA transfer and updates another EF raises two file update events"
state: built
rows: [A169]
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

# UD-40: A command that aborts a SET DATA transfer and updates another EF raises two file update events

**Kind**: deviation. **Decision**: coverage row A169. **Clauses**: TS 102 241 v18.1 clause 6.2
(EVENT_EXTERNAL_FILE_UPDATE, NOTE 2; pages 19 to 21); TS 102 221 v18.4 clause 11.3.0 (page 143).

## What it is

An UPDATE BINARY or UPDATE RECORD of the terminal that names an EF by its SFI while a SET DATA transfer on another EF is
unfinished aborts that transfer (clause 11.3.0: "Any interleaved command that modifies the current EF or the current tag
pointer shall abort an uncompleted data object transfer") and updates the EF it names. The card raises two
EVENT_EXTERNAL_FILE_UPDATE events after the command: first the abort, with the file of the transfer and its tag alone,
then the update, with its file, position and count. An applet registered to both files is triggered by each, where clause
6.2 says "An applet shall only be triggered once per command" (page 19).

## Why

An EVENT_EXTERNAL_FILE_UPDATE names one file in its File List with the File Update Information of that file; the two
updates are of two files, and one event cannot carry both. Clause 6.2 lists the abort of SET DATA among the updates that
raise the event and does not say which of the two an applet registered to both files is told of; reporting both loses
neither.

## How it is built

`urdos_tag_pointer_end` (`core/src/cmd_data.c`) notes the aborted transfer beside the scratch of the command's own
update; the terminal's dispatch queues the abort first (`urdos_file_event_take_abort`, `core/src/file_events.c`), then
the update (`urdos_file_event_take`). An RFM command string's updates of one command go in one EVENT_REMOTE_FILE_UPDATE
per applet, with both files in its list, and are not touched by this page.
<!-- core/src/file_events.c:202 urdos_file_event_take_abort -->

## How it is configured

Not configured.

## How it is operated

Nothing to operate: the terminal's commands are as usual.

## What it changes on the card, and what it never touches

Only the number of events raised after such a command. The files, the transfer's object (no longer available, clause
11.3.0) and the RFM events are as without it.

## Limits

Only a command of the terminal that both aborts and updates: an UPDATE BINARY or UPDATE RECORD by SFI. INCREASE by SFI
is the same where an EF that INCREASE takes has an SFI.

## Tests

`tests/test_cat_runtime.c` `test_set_data_aborts`: UPDATE BINARY and UPDATE RECORD by SFI during an unfinished transfer,
the abort's event of `6FF1` with tag `88` first, then the update's of `6F0A` or `6F0B`.
