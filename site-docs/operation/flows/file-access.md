---
title: "Flow: file access"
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


# Flow: file access

**Starts it**: the terminal, at any time after the ATR. **Clauses**: TS 102 221 v18.4 clauses 8.4 (selection), 8.5
(applications), 8.7 and 8.8 (channels, exclusive access), 11.1.1 to 11.1.9 and 11.1.17 (the commands), Table 10.16
(status words by command). Every answer is held against the column of its command in Table 10.16
(`core/include/urdos/sw_by_command.h`) by the tests' `run()` <!-- tests/support.c:1542 run -->.

## Sequence

```mermaid
sequenceDiagram
    participant T as Terminal
    participant C as Card (the OS)
    T->>C: 00 A4 08 04 04 7FFF 6F07 (SELECT by path, FCP)
    C-->>T: 61 XX
    T->>C: 00 C0 00 00 XX (GET RESPONSE)
    C-->>T: FCP, 90 00
    T->>C: 00 B0 00 00 09 (READ BINARY)
    C-->>T: data, 90 00 (or 6C XX for a Le past the file)
    T->>C: 00 B2 01 04 Le (READ RECORD, absolute)
    C-->>T: record, 90 00 (or 6C reclen)
    T->>C: 00 D6 00 00 Lc data (UPDATE BINARY)
    C-->>T: 90 00
    T->>C: 00 70 00 00 01 (MANAGE CHANNEL open)
    C-->>T: channel number, 90 00
    T->>C: 01 A4 04 04 Lc AID (SELECT on channel 1)
    C-->>T: 61 XX
    T->>C: 80 F2 00 0C 00 (STATUS, no data)
    C-->>T: 90 00 or 91 XX
```

The example path `7FFF 6F07` is the current ADF's EF.IMSI; any path from the MF (P1 `08`) or from the current DF (P1
`09`) is taken.

## The commands

| Command | CLA INS P1 P2 | Data | Handler |
|---|---|---|---|
| SELECT | `00 A4` P1 `00` FID, `01` child DF, `03` parent, `04` DF name, `08` path from MF, `09` path from current DF; P2 `04` FCP or `0C` nothing, with the session and occurrence bits for P1 `04` | FID, path or AID (5 to 16 octets, partial allowed) | <!-- core/src/cmd_select.c:195 select_file --> `select_file` |
| STATUS | `80 F2` P1 `00`, `01` (application initialised), `02` (will terminate); P2 `00` FCP, `01` DF name, `0C` nothing | none | <!-- core/src/cmd_status.c:29 urdos_cmd_status --> |
| READ BINARY | `00 B0` P1 b8 set: SFI in b5 to b1 and an 8-bit offset; else a 15-bit offset | none, Le | <!-- core/src/cmd_read.c:28 urdos_cmd_read_binary --> |
| UPDATE BINARY | `00 D6` as READ BINARY | the octets | <!-- core/src/cmd_update.c:27 urdos_cmd_update_binary --> |
| READ RECORD | `00 B2` P1 record number, P2 mode (next, previous, absolute) with SFI | none, Le the record length | <!-- core/src/cmd_read.c:87 urdos_cmd_read_record --> |
| UPDATE RECORD | `00 DC` as READ RECORD | the record | <!-- core/src/cmd_update.c:80 urdos_cmd_update_record --> |
| SEARCH RECORD | `00 A2` simple or enhanced search | pattern, or indication and pattern | <!-- core/src/cmd_search.c:59 urdos_cmd_search_record --> |
| INCREASE | `80 32` | the value to add | <!-- core/src/cmd_increase.c:28 urdos_cmd_increase --> |
| MANAGE CHANNEL | `00 70` P1 `00` open (P2 `00`, Le `01`) or `80` close (P2 the channel) | none | <!-- core/src/cmd_channel.c:103 urdos_cmd_manage_channel --> |
| GET RESPONSE | `00 C0 00 00` Le | none | <!-- core/src/cmd_get_response.c:22 urdos_cmd_get_response --> |

SELECT by DF name with P2 `00` or `02` goes first to the ISD-R, then the security domains, then the OS update
application, then the Java Card applets, and only then to the ADFs <!-- core/src/cmd_select.c:218 urdos_isdr_select -->
<!-- core/src/cmd_select.c:246 urdos_applet_rt_select -->. A command with an SFI makes that EF current without a
SELECT <!-- core/src/files.c:26 urdos_target_ef -->. An access condition is checked in the security environment of the
channel; in a remote file management session the instance's access domain decides instead
<!-- core/src/files.c:88 urdos_rfm_condition --> (see [RFM and RAM](rfm-ram.md)).

## Case 2 and case 4 answers

A SELECT with FCP is a case 4 command: the card answers `61 XX` and keeps the FCP for GET RESPONSE. The pending data is
dropped when the next command is anything but GET RESPONSE. A case 2 command whose Le is larger than the data gets
`6C XX`; equal, the data and the final status; smaller, Le octets and `61 XX`. GET RESPONSE with nothing pending
answers `6F00`. Over T=1 the card resolves `61 XX` and `6C XX` itself
([UX-26](../../register/ux-26-t1-internal-get-response.md)).

## Status words

| Command | Answer | When | Source |
|---|---|---|---|
| SELECT | `6A86` | P1 outside Table 11.1, P2 neither FCP nor nothing, session bits on a non-name select | <!-- core/src/cmd_select.c:262 URDOS_SW_INCORRECT_P1P2 --> |
| SELECT | `6A87` | the data's length does not fit the P1 | <!-- core/src/cmd_select.c:291 URDOS_SW_LC_INCONSISTENT --> |
| SELECT | `6A82` | nothing found | <!-- core/src/cmd_select.c:329 URDOS_SW_FILE_NOT_FOUND --> |
| SELECT | `6900` | a file under a terminated DF | <!-- core/src/cmd_select.c:336 URDOS_SW_NOT_ALLOWED_NO_INFO --> |
| SELECT | `6985` | terminate a non-active ADF, or a file held exclusively on another channel (clause 8.8) | <!-- core/src/cmd_select.c:340 URDOS_SW_CONDITIONS_NOT_SATISFIED --> |
| SELECT | `6283`, `6285` | the file is deactivated or terminated (selected with a warning) | <!-- core/src/cmd_select.c:361 URDOS_SW_WARN_FILE_INVALIDATED --> |
| SELECT | `6F00` | no file system, or the FCP cannot be made | <!-- core/src/cmd_select.c:277 URDOS_SW_TECHNICAL_PROBLEM --> |
| SELECT | `6400` | the last application could not be written | <!-- core/src/cmd_select.c:378 URDOS_SW_EXEC_MEMORY_UNCHANGED --> |
| STATUS | `6A86`, `6700`, `6900`, `6F00` | bad P1 or P2; no Le where data is returned; P2 `01` with no ADF; no files | <!-- core/src/cmd_status.c:37 URDOS_SW_INCORRECT_P1P2 --> |
| READ/UPDATE BINARY | `6A86` | SFI bits wrong | <!-- core/src/cmd_read.c:42 URDOS_SW_INCORRECT_P1P2 --> |
| READ/UPDATE BINARY | `6981` | not a transparent EF | <!-- core/src/cmd_read.c:53 URDOS_SW_INCOMPATIBLE_FILE_STRUCTURE --> |
| READ/UPDATE BINARY | `6B00` | offset at or past the end | <!-- core/src/cmd_read.c:66 URDOS_SW_WRONG_P1P2 --> |
| UPDATE BINARY | `6700` | no data, or data past the end | <!-- core/src/cmd_update.c:47 URDOS_SW_WRONG_LENGTH --> |
| any file command | `6986` | no current EF | <!-- core/src/files.c:62 URDOS_SW_NO_EF_SELECTED --> |
| any file command | `6A82` | SFI not found | <!-- core/src/files.c:37 URDOS_SW_FILE_NOT_FOUND --> |
| any file command | `6982` | access condition not met | <!-- core/src/files.c:86 URDOS_SW_SECURITY_NOT_SATISFIED --> |
| READ commands | `6984` | the EF is deactivated and not readable when deactivated | <!-- core/src/files.c:112 URDOS_SW_REFERENCED_DATA_INVALIDATED --> |
| READ/UPDATE RECORD | `6A83` | record not found or past the end (the pointer stays) | <!-- core/src/cmd_read.c:127 URDOS_SW_RECORD_NOT_FOUND --> |
| READ RECORD | `6C XX` | Le `00` or larger than the record (pointer not moved) | <!-- core/src/cmd_read.c:159 URDOS_SW_REPEAT_WITH_LE --> |
| UPDATE RECORD | `6700` | data not the record length | <!-- core/src/cmd_update.c:122 URDOS_SW_WRONG_LENGTH --> |
| UPDATE commands | `6581` | the write failed | <!-- core/src/cmd_update.c:73 URDOS_SW_EXEC_MEMORY_PROBLEM --> |
| SEARCH RECORD | `6A86`, `6A81`, `6700`, `6A80`, `6981` | reserved mode; proprietary mode; empty pattern; bad indication or offset; wrong structure. No match is `90 00` with no data | <!-- core/src/cmd_search.c:79 URDOS_SW_INCORRECT_P1P2 --> |
| INCREASE | `9850` | the value would pass the maximum | <!-- core/src/cmd_increase.c:87 URDOS_SW_INCREASE_MAX_REACHED --> |
| MANAGE CHANNEL | `6881` | a card with only the basic channel (GP CIC v2.1 clause 5.10.2) | <!-- core/src/cmd_channel.c:118 URDOS_SW_CHANNEL_NOT_SUPPORTED --> |
| MANAGE CHANNEL | `6A81` | P1 other than `00` or `80` (CIC v2.1 clause 5.10.2.1); close of `00` or of a number the card does not have (clause 5.10.2.2); open with P2 other than `00` (TS 102 221 v18.4 Table 11.20 note 2, CIC v2.1 clause 5.10.1); open when every channel the terminal may have is open (clause 5.10.2.2) | <!-- core/src/cmd_channel.c:122 URDOS_SW_FUNCTION_NOT_SUPPORTED --> <!-- core/src/cmd_channel.c:136 URDOS_SW_FUNCTION_NOT_SUPPORTED --> <!-- core/src/cmd_channel.c:161 URDOS_SW_FUNCTION_NOT_SUPPORTED --> <!-- core/src/cmd_channel.c:221 URDOS_SW_FUNCTION_NOT_SUPPORTED --> |
| MANAGE CHANNEL | `6200` | close of a channel the card has that is not open (CIC v2.1 clause 5.10.2.2); nothing changes | <!-- core/src/cmd_channel.c:144 URDOS_SW_WARN_NO_INFO --> |
| MANAGE CHANNEL | `6700`, `6C01` | Lc on close; open without Le, or with Le other than 1 | <!-- core/src/cmd_channel.c:168 URDOS_SW_REPEAT_WITH_LE --> |
| MANAGE CHANNEL | `6985` | the DF or ADF is not shareable (TS 102 221 v18.4 clause 8.7) | <!-- core/src/cmd_channel.c:204 URDOS_SW_CONDITIONS_NOT_SATISFIED --> |
| GET RESPONSE | `6F00` | nothing pending | <!-- core/src/cmd_get_response.c:22 urdos_cmd_get_response --> |

The words every command may get before its handler runs (`6E00`, `6881`, `6D00`, `6700`, `6400`) are on the
[power-up flow](power-up.md#status-words).

## Channels

A new channel opened from the basic channel has the MF current and no application; opened from another channel it
takes that channel's directory and application; no EF is current. Numbers 1 to 3 are given first; 4 to 19 only to a
terminal whose TERMINAL CAPABILITY carried tag `81` <!-- core/src/cmd_channel.c:211 extended_channels -->. Closing a
channel ends a security domain's secure channel session on it and deselects its applet.

## What the card keeps

| Where | What |
|---|---|
| store | the last selected application (SELECT by DF name), so it is found again in a later card session <!-- core/src/cmd_select.c:377 urdos_fs_set_last_application -->; the file contents UPDATE, INCREASE and SET DATA write |
| RAM | the current DF, EF, ADF, record and tag pointers per channel, the open channels; all cleared at a reset |

## Tests that walk it

| Test | What it holds |
|---|---|
| `tests/test_files.c` `test_select_by_file_id`, `test_select_by_path`, `test_select_by_name`, `test_status`, `test_read_binary`, `test_read_record`, `test_search_simple`, `test_search_enhanced` | the commands and their refusals |
| `tests/test_conf_commands.c` `test_select_procedure_1`, `test_status_procedure`, `test_read_binary_procedure`, `test_update_record_procedure_1` | TS 102 230-2 procedures |
| `tests/test_conf_files.c` `test_select_by_partial_df_name`, `test_short_file_identifier`, `test_session_activation`, `test_termination_1` | selection and application sessions |
| `tests/test_channels.c` `test_manage_channel`, `test_open_not_shareable`, `test_exclusive_access` | channels and clause 8.8 |
| `tests/test_lifecycle.c` `test_increase`, `test_deactivate_activate` | INCREASE and the file life cycle |
| `tests/test_security.c` `test_access_on_files` | access conditions |
