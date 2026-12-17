---
title: "Flow: remote file and application management (RFM and RAM)"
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

# Flow: remote file and application management (RFM and RAM)

**Starts it**: a secured packet whose TAR names an RFM instance or a security domain, over SMS-PP
([SMS-PP and SCP80](bip-ota.md)), or a script in an HTTP administration session ([SCP81](http-admin.md)). **Clauses**:
TS 102 226 v19 clauses 5 (compact and expanded formats), 6 (MSL), 7 (RFM, Table 7.1), 8 (RAM, Table 8.1); TS 102 222
v17.1 (CREATE, DELETE, RESIZE FILE); TS 101 220 v19 Table D.1 (TARs); GPCS v2.4 clause 11 (INSTALL, LOAD, DELETE, PUT
KEY, GET STATUS, SET STATUS, STORE DATA, GET DATA); TS 103 481 v16.6 (the test cases).

## Sequence

```mermaid
sequenceDiagram
    participant T as Terminal
    participant C as Card (the OS)
    participant R as RFM instance or MNO-SD
    T->>C: ENVELOPE D1 (Command Packet, TAR of the receiver)
    C->>R: script, compact or expanded (AA ..) as the TAR and its detection say
    loop each command of the script
        R->>C: C-APDU, run as the terminal's would be, under the instance's access domain
        C-->>R: R-APDU
    end
    R-->>C: compact: count, last SW, data. expanded: AB .. 23 R-APDUs
    C-->>T: 61 XX then PoR, 90 00 (or 91 LL for an action or SMS-SUBMIT)
    opt Immediate or Error Action, offered by the profile
        T->>C: FETCH
        C-->>T: DISPLAY TEXT, PLAY TONE or REFRESH, 90 00
        T->>C: TERMINAL RESPONSE
        C-->>T: 90 00
    end
```

## RFM: the commands in a script

A script to an RFM instance takes the 19 rows of TS 102 226 v19 Table 7.1
<!-- core/include/urdos/rfm.h:113 URDOS_RFM_COMMAND_TABLE -->: SELECT, READ and UPDATE BINARY, READ and UPDATE
RECORD, SEARCH RECORD, INCREASE, the five PIN commands, DEACTIVATE and ACTIVATE FILE, CREATE, DELETE and RESIZE FILE,
SET DATA, RETRIEVE DATA. Anything else answers `6D00`. Each runs through the same handler as the terminal's, with the
session's own selection and channel; the terminal's selection and verified PINs are restored when the session ends
<!-- core/src/rfm.c:2004 run_session -->. The compact format answers the number of commands run, the status of the
last and its data; the expanded format answers `AB` with one `23` R-APDU per command
<!-- core/src/rfm.c:57 TAG_RESPONSE_DEFINITE -->.

**Access domains.** In a session an access condition is not the terminal's: the instance's access domain decides (its
UICC and ADF access domains, or the administrative ones for CREATE, DELETE and RESIZE)
<!-- core/src/rfm.c:280 urdos_rfm_condition -->. An access domain `FF`, or none, refuses with `6982`; EF.UMPC in the
MF is never written by RFM <!-- core/src/files.c:86 URDOS_SW_SECURITY_NOT_SATISFIED -->. RFM instances, their TARs,
access domains and MSL come from the profile; a card has none unless its profile installs them.

**CREATE, DELETE, RESIZE FILE** (TS 102 222 v17.1), from the terminal or in a script:

| Command | CLA INS P1 P2 | Answers | Source |
|---|---|---|---|
| CREATE FILE | `00 E0 00 00` FCP template `62` | `6B00` P1 P2; `6A80` bad FCP; `6982` access; `6A89` FID exists; `6A8A` DF name exists; `6A84` no room; `6900`; `6581` | <!-- core/src/cmd_admin.c:435 urdos_cmd_create_file --> |
| DELETE FILE | `00 E4 00 00` FID | `6B00`, `6700`, `6A82`, `6900`, `6982` | <!-- core/src/cmd_admin.c:796 urdos_cmd_delete_file --> |
| RESIZE FILE | `80 D4 00 00` FCP with the new size | `6B00`, `6A82`, `6A80`, `6900`, `6985`, `6981`, `6581` | <!-- core/src/cmd_admin.c:945 urdos_cmd_resize_file --> |

The TS 102 222 commands have their own status columns, with `6581` where Table 10.16 has `6400`
(`core/include/urdos/sw_by_command.h`, `URDOS_SW_BY_COMMAND_TS102222`).

**Immediate and Error Actions** (TS 102 226 v19 Tables 5.5 and 5.9): DISPLAY TEXT, PLAY TONE and REFRESH in every
mode are issued by default <!-- core/src/rfm.c:169 urdos_rfm_actions_issued -->, each only when the TERMINAL PROFILE
offers it.

## RAM: the commands of a domain

A script to a security domain (the MNO-SD at `000000` compact or `B20100` expanded and automatic
<!-- core/include/urdos/rfm.h:303 URDOS_DOMAIN_TAR_TABLE -->, a supplementary domain, or the ISD-R with key sets) takes
the 9 rows of TS 102 226 v19 Table 8.1 <!-- core/include/urdos/rfm.h:312 URDOS_RAM_COMMAND_TABLE -->, and PUSH, which
the BIP agent of every default build carries out ([BIP and OTA](bip-ota.md#push-and-cat_tp)):

| Command | CLA INS P1 P2 | Handler |
|---|---|---|
| INSTALL [for load], [for install and make selectable], [for personalization], [for registry update] | `80 E6` P1 the role | <!-- core/src/sd_install.c:2865 urdos_sd_install --> <!-- core/src/sd_load.c:492 urdos_sd_install_for_load --> |
| LOAD | `80 E8` P1 `00`, `80` last block, P2 block number | <!-- core/src/sd_load.c:1339 urdos_sd_load --> |
| DELETE | `80 E4 00` P2 (b8 with related objects) `4F` AID, or key identifiers | <!-- core/src/sd_delete.c:1041 urdos_sd_delete --> |
| PUT KEY | `80 D8` | <!-- core/src/sd_cmd.c:740 urdos_sd_put_key --> |
| GET STATUS, SET STATUS | `80 F2`, `80 F0` | <!-- core/src/sd_status.c:1355 urdos_sd_get_status --> <!-- core/src/sd_status.c:1674 urdos_sd_set_status --> |
| GET DATA | `80 CA` | <!-- core/src/sd_cmd.c:1515 urdos_sd_get_data --> |
| STORE DATA | `80 E2` | <!-- core/src/sd_metadata.c:728 urdos_sd_store_data --> |

The same commands reach a domain from the terminal under its secure channel ([GlobalPlatform](gp-secure-channels.md)).
A Load File goes into the Java Card runtime; an instance is installed under the domain that the INSTALL names, with the
privileges the profile and the domain allow. LOAD takes the blocks in order: a P2 that is not the next block is `6A86`
<!-- core/src/sd_load.c:1353 URDOS_SW_INCORRECT_P1P2 -->. These words are GlobalPlatform's; Table 10.16 has no column for
them, and the tests hold a domain's commands to the handler, not to the table.

## The HTTP form

In an SCP81 session the same scripts come as the HTTP body: `application/vnd.etsi.scp.command-data` for RFM (expanded
format) and `application/vnd.globalplatform.card-content-mgt` for RAM; the responses go back in the next POST
([SCP81](http-admin.md)).

## What the card keeps

| Where | What |
|---|---|
| store | what the commands change (files, PINs, Load Files and instances in the registry, keys); the OTA counter per TAR, written before the script runs |
| RAM | the session's own selection and channel, ended with the script; a load context saved beyond a command session is deleted at a reset <!-- core/src/card.c:245 clear_volatile --> |

## Tests that walk it

| Test | What it holds |
|---|---|
| `tests/test_rfm.c` `test_rfm_tables`, `test_compact`, `test_expanded`, `test_access`, `test_actions`, `test_admin_domains`, `test_6221` | RFM formats, access domains, actions |
| `tests/test_ts103481_64.c` `case_6_4_1_1` and the cases after it | TS 103 481 v16.6 clause 6.4 (UICC and ADF RFM) |
| `tests/test_ts103481_622.c` | TS 103 481 v16.6 clause 6.2.2 (expanded format) |
| `tests/test_admin.c` `test_rows`, `test_kinds`, `test_resize_and_links`, `test_data_field_rows` | CREATE, DELETE, RESIZE FILE |
| `tests/test_sd_install.c` `test_install_applet`, `test_install_roles`, `test_delete_content`, `test_get_status_parts` | INSTALL, DELETE, GET STATUS |
| `tests/test_sd_load.c` `test_whole`, `test_load_refusals`, `test_last_block`, `test_dap` | LOAD and DAP |
| `tests/test_upp_rfm.py` | RFM instances read from a real profile package |
