---
title: "UX-32: The CAT runtime's file update events and its memory reliability monitoring"
state: in part
rows: [A169, A170, A235]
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

# UX-32: The CAT runtime's file update events and its memory reliability monitoring

**Kind**: extension (each behaviour fills a place TS 102 241 v18.1 leaves to the implementation). **Decision**: none (the card's own choice). **Clauses**: TS 102 241 v18.1 clause 6.2 (EVENT_EXTERNAL_FILE_UPDATE, EVENT_REMOTE_FILE_UPDATE with NOTE 2 to NOTE 5, EVENT_MEMORY_FAILURE; pages 19 to 22), clause 6.7.2 (page 29), clauses 11.4.1 and 11.4.3.2 (pages 34 and 35); 3GPP TS 31.130 v19.2.0 clause 6.2 (EVENT_UNFORMATTED_SMS_PP_UPD, pages 10 to 12).

## What it is

The card tells its toolkit applets of the files the terminal and the RFM command strings update, of the short messages the
terminal stores in EF SMS, and of a failure of its persistent memory. Where the clauses leave the choice to the card:

1. The events are raised after the command that made the update, when its status is made: an applet's proactive command
   issued then turns the command's `90 00` into `91 XX`. One EVENT_EXTERNAL_FILE_UPDATE follows each successful UPDATE
   BINARY, UPDATE RECORD, INCREASE and SET DATA of the terminal. One EVENT_REMOTE_FILE_UPDATE follows each RFM command
   string, to each applet with the files it registered, in the order of the string, with the files of one ADF per list.
2. The card keeps up to 8 updates that wait for their event, one for each command, and a short message stored in EF
   SMS takes a second place for its own event (NOTE 4: "The maximum number of updated files that can be managed by the
   CAT Runtime Environment is implementation dependent"). An update past the eighth place is not reported. A list that
   would pass 255 octets ends with the last file that fits (NOTE 5).
3. A SET DATA object that another tag's first block aborts is reported in the same event as the object that block
   completes (NOTE 2 4.1 and 4.2): its tag, then the other object's tag and length; when that block leaves its own object
   unfinished (`63 F1`), the event follows it with the aborted tag alone. Every other command of the terminal or of an RFM
   string that ends an unfinished transfer reports the aborted tag alone, in an update of its own before the command's
   own, whatever the command's status (TS 102 221 v18.4 clause 11.3.0, "Any interleaved command that modifies the current
   EF or the current tag pointer shall abort an uncompleted data object transfer"): a SELECT (one that terminates the
   application's session too), a command that names another EF by its SFI, a first block of RETRIEVE DATA, and the
   closing of the transfer's channel, with the file and application of the closed channel. A first block of the same tag
   aborts nothing that is reported (NOTE 2 (3)). A SELECT by the name of an applet changes the selection through the applet
   runtime and reports nothing. A deletion of an object that is not there, and a block
   sent again, report nothing.
4. EVENT_UNFORMATTED_SMS_PP_UPD follows the terminal's UPDATE RECORD of EF SMS (under DF Telecom or an ADF) when the record
   holds a message received from the network (status b3 b1 '0 1') that is an SMS-DELIVER and not a Command Packet. A
   Command Packet stored so goes to the applet of its TAR (EVENT_FORMATTED_SMS_PP_UPD), and an SMS data download over
   several records is linked first: [UX-49](ux-49-formatted-and-linked-messages.md).
5. The memory reliability monitoring is the store's: a program or an erase the flash refuses, and a page of the store's
   map that no longer reads as it was written, are irrecoverable failures. A page that does not take its program, which
   the store leaves behind for the next page, and what a power cut leaves for the next start, are recovered transparently
   and are no failure (clause 6.7.2). A single program the flash refuses counts, even when later writes succeed, and so
   does a page whose tag no longer holds. The runtime raises EVENT_MEMORY_FAILURE after the next command to every applet
   registered to it, once per applet in the card's life; the card has one LSE, whose runtime is triggered (clause
   11.4.3.2).

## Why

Clause 6.2 names the events and their lists, and leaves the number of updated files, the truncation and the monitoring
to the implementation; clause 6.7.2 says "There is no guarantee that the aforementioned event will be sent to an
application". Raising after the command keeps the event in the command's own turn of the applications, with the stack of
every other turn after a command, and a command that fails undoes its notes with the rest of the toolkit's state.

## How it is built

The handlers note what they wrote into the card's scratch: `urdos_file_event_position` and `urdos_file_event_object` in
`core/src/file_events.c`, called from `core/src/cmd_update.c`, `core/src/cmd_increase.c` and `core/src/cmd_data.c`. The
terminal's dispatch and the RFM session take the scratch into the queue once the command answered `90 00`
(`urdos_file_event_take`), or a first block of SET DATA `63 F1`; a command that ends an unfinished transfer notes the
EF and the tag through `urdos_tag_pointer_end` (`core/src/cmd_data.c`), and `urdos_file_event_take_abort` queues it in an
entry of its own after the command whatever it answered; a DELETE FILE of the same string drops the updates of the file and of what is under it
(`urdos_file_event_drop`). An applet's own `uicc.access` FileView calls the same handlers and takes nothing: it is neither
the terminal's command nor an RFM string's. `urdos_toolkit_raise_updates` in `core/src/toolkit.c` raises the queue from
`urdos_toolkit_after_command`, one event at a time. The store reports a failure once (`urdos_store_failure`,
`core/src/store.c`), the card keeps it for the runtime's next turn, and `urdos_toolkit_memory_failure` writes each applet's
once-told flag in a transaction of the card's own before it triggers.
<!-- core/src/file_events.c:232 urdos_file_event_take --> <!-- core/src/store.c:931 urdos_store_failure -->

## How it is configured

Nothing in `urdos-build`. An applet registers with `registerFileEvent` and `setEvent` as TS 102 241 v18.1 clause 6.3 says.

## How it is operated

The terminal and the RFM server update files as usual; the applets' proactive commands follow in the `91 XX` of the
command or string that made the update.

## What it changes on the card, and what it never touches

The queue and the scratch are in RAM; the once-told flag of EVENT_MEMORY_FAILURE is in the applet's registry record. The
events change no file. An update by an applet's FileView, by the profile package's download or by the card itself is not
reported.

## Limits

A SET DATA transfer aborted by a reset or a power loss is not reported (NOTE 3: "the event shall be generated at next card
session"); the RAM that knew of the transfer is gone then, and the unfinished object is only swept from the file by the
next SET DATA there. Nor is one aborted by a first block of its own tag, by a CREATE FILE, by an ACTIVATE FILE or DEACTIVATE FILE of another EF,
by a RESIZE FILE or DELETE FILE of its EF, by a TERMINATE command, or by the end of the RFM command string that started it.
A command of the terminal that aborts a transfer and updates another EF by its SFI raises two events, and an applet
registered to both files is triggered by each: [UD-40](ud-40-abort-and-update-in-one-command.md). A failure found while no command runs is raised after the next command. A flash that
refuses every write takes no flag, and no event is sent then.

## Tests

`tests/test_cat_runtime.c`, with applets of the test's own behind the toolkit's applet side, raises every row of TS 102 241
v18.1 Table 1 the card raises, EVENT_EXTERNAL_FILE_UPDATE, EVENT_REMOTE_FILE_UPDATE and EVENT_MEMORY_FAILURE among them, or
refuses it, row by row (`test_table_1`). The applet's side through the interface (an event begun and the applet triggered) is
held by the applet runtime's own suites (`subprojects/urdos-rt`), and that a change an applet makes through a
file view raises no event by the same suites. `tests/test_store.c` holds the store's report on three geometries: a refusal, a
lost page, a worn page, and no report at the start after a cut at every flash operation. `tests/test_cat_runtime.c`
`test_set_data_aborts` (row A169), with the runtime's applets stood in by a table: a transfer aborted by a SELECT, an SFI,
RETRIEVE DATA, another tag's first block answering `63 F1`, a SELECT that terminates the session and the closing of its channel
from another channel raises EVENT_EXTERNAL_FILE_UPDATE once with the aborted tag and its file; UPDATE BINARY and UPDATE RECORD
by SFI of another EF raise the abort's event, then the update's; a first block of the same tag and a STATUS raise nothing.
`tests/test_rfm.c` `test_file_aborts`: the same in RFM command strings, queued for EVENT_REMOTE_FILE_UPDATE (a SELECT, another
tag's first block, an SFI with the abort before the update in the one command, RETRIEVE DATA in the compact and the expanded
format).
