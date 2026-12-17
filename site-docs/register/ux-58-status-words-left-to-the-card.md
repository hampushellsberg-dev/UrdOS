---
title: "UX-58: Status words where the tables leave the answer to the card"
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

# UX-58: Status words where the tables leave the answer to the card

**Kind**: extension (choices the clauses leave to the card). **Decision**: the card's own choices; the differences are logged to the clause.
**Clauses**: TS 102 221 v18.4 clauses 3.4, 10.2.2 (Table 10.16), 11.1.5.2, 11.1.18.1; TS 31.102 v19.5 clauses 7.1.2,
7.5.1; TS 31.122 v18.6 clause 8.1.1.2.

## What it is

TS 102 221 v18.4 clause 10.2.2: "Table 10.16 shows for each command the possible status conditions returned". For many
wrong commands the table allows more than one status word, and some clauses say what the terminal shall not send without
saying what the card answers when it does (clause 3.4: "In the UICC, all bytes specified as RFU shall be set to '00'";
clause 11.1.5.2: "shall be set to '00' by the terminal"). The card's answer in those places is a choice. UrdOS's choices,
where a reference card is known to answer otherwise, are these:

| Command | UrdOS answers | Clause |
|---|---|---|
| READ BINARY, UPDATE BINARY, READ RECORD, UPDATE RECORD, INCREASE with a P1 or P2 the command does not define | `6A 86` | TS 102 221 clause 10.2.2 |
| SELECT with P2 `00`, STATUS with P1 `03` or a P2 the tables do not define, GET CHALLENGE with P1 `01` (RFU parameters) | `6A 86` | TS 102 221 clause 3.4 |
| MANAGE CHANNEL: close with P2 `00` or a channel past 19, open with a wrong P1 or P2 | `6A 86` | TS 102 221 clause 10.2.2 |
| MANAGE CHANNEL: close of a channel that is not open | `6A 86` | TS 102 221 clause 10.2.2 |
| READ RECORD next or previous with a P1 that is not `00` | `6A 86` | TS 102 221 clause 11.1.5.2 |
| SELECT with a data field of one octet | `6A 87` | TS 102 221 clause 10.2.2 |
| SEARCH RECORD with a pattern longer than a record | `6A 80` | TS 102 221 clause 10.2.2 |
| FETCH with nothing pending; FETCH with P1 `01` | `69 00`; `6A 86` | TS 102 221 clause 10.2.2 |
| A class with secure messaging; a command on a channel that is not open | `68 82`; `68 81` | TS 102 221 clause 10.2.2 |
| Class `80` with an ISO instruction, the ISO class with a class `80` instruction, an unknown class `80` instruction | `6D 00` | TS 102 221 clause 10.2.2 |
| Class `A0` before any application is selected | `6E 00` | TS 31.122 v18.6 clause 8.1.1.2 ("once a USIM application session has been activated") |
| GET RESPONSE with P1 `01` | `6A 86` | TS 102 221 clause 10.2.2 |
| AUTHENTICATE with an RFU context (P2 `83`) | `6A 86` | TS 31.102 v19.5 clause 7.1.2 ("All other codings are RFU") |
| AUTHENTICATE: the order of the checks; the odd instruction | P1 and P2 first, `6A 86`; the odd instruction is taken | TS 31.102 v19.5 clause 7.1.2 (UICCs "do not have to support AUTHENTICATE command with ODD instruction code") |
| TERMINAL CAPABILITY with a malformed template | `6A 80` | TS 102 221 clause 10.2.2 |
| GET IDENTITY with no USIM selected and active | `69 85` | TS 31.102 v19.5 clause 7.5.1 ("shall not be executable unless the USIM application has been selected and activated") |
| GET CHALLENGE with Le `00` | 256 octets | TS 102 221 clause 11.1.18.1 ("The maximum length of the random number returned by the UICC is specified by the Le parameter") |
| READ RECORD of the current record with no record pointer set | `6A 83` | TS 102 221 clause 10.2.2 |
| RETRIEVE DATA with P2 `C0` | `6A 86` | TS 102 221 clause 10.2.2 |
| MANAGE SECURE CHANNEL with a P1 its table does not have; TRANSACT DATA abort with no session | `6A 86` | TS 102 221 clause 10.2.2 |

Each answer is in its command's column of Table 10.16 (TS 31.102 clause 7.3.2 adds AUTHENTICATE's own), which every test
of the tree holds the card to.
<!-- core/src/card.c:1044 the class byte first --> <!-- core/src/cmd_read.c:98 --> <!-- core/src/cmd_channel.c:119 -->

## Why

The card's own choices, each within its command's column of Table 10.16. Where the table allows more than one answer,
UrdOS answers the most specific condition the command meets: `6A 86` for a parameter the command does not define, `6A 80`
for data the card cannot read, `6A 87` for a data length P1 and P2 do not allow. The class byte is judged before the
instruction, and the instruction before its parameters (`6E 00`, then `6D 00`, then `6A 86`). A refused RFU value is
never executed. Each place where a reference card answers otherwise is logged to its clause, a choice with its page here.

## How it is built

The class, channel and instruction checks are in `core/src/card.c`; each command's own checks are in its handler
(`core/src/cmd_read.c`, `cmd_select.c`, `cmd_status.c`, `cmd_challenge.c`, `cmd_channel.c`, `cmd_search.c`,
`cmd_get_response.c`, `cmd_authenticate.c`, `cmd_identity.c`, `cmd_data.c`, `terminal.c`, `proactive.c`, `sc484.c` and
`sc484_data.c`). No build switch; every port answers the same.

## How it is configured

Nothing is configured.

## How it is operated

By the terminal, with the commands above.

## What it changes on the card, and what it never touches

Only the status words named. A refused command changes nothing: no selection, record pointer, channel or file.

## Limits

A terminal written against a card that answers otherwise sees another status word for the same mistake; the class of the
answer (a wrong parameter, wrong data, a condition not met) is the same where the table allows it.

## Tests

`tests/test_files.c`: `test_read_binary`, `test_read_record` (next and previous with P1 not `00`), `test_status` (RFU P1
and P2), `test_select_by_file_id` (P2 `00`, one octet of data), `test_search_simple` (a pattern longer than the record).
`tests/test_security.c`: `test_update_record`. `tests/test_lifecycle.c`: `test_increase`. `tests/test_channels.c`:
`test_manage_channel`. `tests/test_challenge.c`: `test_command` (P1 `01`; Le `00` gives 256 octets).
`tests/test_terminal.c`: `test_no_proactive_session` (FETCH with nothing pending, and with P1 `01`),
`test_terminal_capability`. `tests/test_proactive.c`: `test_fetch`. `tests/test_card.c`: `test_command_layer` (secure
messaging, class `A0`, class `80` with an ISO instruction), `test_get_response`. `tests/test_conf_security.c`:
`test_status_conditions`. `tests/test_aka.c`: `test_authenticate` (P2 `83`; the odd instruction with an RFU P1).
`tests/test_identity.c`: `test_conditions` (no USIM selected). `tests/test_conf_commands.c`: `test_select_procedure_1`
(the current record with no record pointer). `tests/test_bertlv.c`: `test_parameters` (RETRIEVE DATA P2 `C0`).
`tests/test_sc484.c`: `sc484_msc_blocks`, `sc484_platform_channel`. Every test's `run()` holds each answer to Table 10.16
(`core/include/urdos/sw_by_command.h`).
