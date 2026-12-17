---
title: "Flow: the OS update and termination"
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

# Flow: the OS update and termination

Three ways the card's life changes outside a profile: a new OS image loaded by the OS update application and started
on trial, the fault count that terminates the card, and TERMINATE CARD USAGE, which ends the enabled profile's use.
The image format, the application, the fault count and what a terminated card answers are UrdOS's own; their pages
are [UX-05](../../register/ux-05-fault-count-and-termination.md), [UX-06](../../register/ux-06-os-update.md) and
[UX-07](../../register/ux-07-os-orders-and-factory-reset.md).

## The OS update

**Starts it**: the OS Manager, a device application (SGP.21 v3.1 Annex K.3), selecting the OS update application.
**In the build**: on the Pico 2 with CMake `URDOS_OS_UPDATE`, on the workstation with `urdos-host --flash <file> --firmware
<region>`; without them SELECT of its AID answers `6A82` <!-- core/src/osupdate_load.c:99 urdos_osu_select -->.
**Clauses**: GPCS v2.4 clause 11.11 (STORE DATA), clause 11.3 (GET DATA); SGP.22 v2.7 clause 2.4.13 (an OS update
mechanism is implementation-specific).

```mermaid
sequenceDiagram
    participant T as Terminal (OS Manager)
    participant C as Card (the OS)
    participant O as OS update application
    participant B as Boot code
    T->>C: 00 A4 04 00 0A F0 55 52 44 4F 53 2D 4F 53 55
    C-->>T: 90 00
    T->>C: 80 E2 00 00 .. image, block 00
    C->>O: write to the slot that does not run
    C-->>T: 90 00
    T->>C: 80 E2 80 NN .. last block
    O->>O: check header, signature, version
    C-->>T: 90 00 (or 6A80 with the reason in the status)
    T->>C: 80 CA FF 70 00 (GET DATA status)
    C-->>T: FF70 .., 90 00
    Note over B: next start - the armed image runs on trial
    B->>B: watchdog 16 s, at most 3 trial starts
    Note over C: the new OS confirms its start, the watchdog stops
```

| Command | CLA INS P1 P2 | Data |
|---|---|---|
| SELECT | `00 A4 04 00` | the AID `F0 55 52 44 4F 53 2D 4F 53 55` <!-- core/include/urdos/osupdate.h:702 URDOS_OSU_AID --> |
| STORE DATA | `80 E2`, P1 `00` or `80` for the last block (b1 may be set), P2 the block number from `00` | the image in sequences, each block numbered from `00` |
| GET DATA | `80 CA FF 70` | none; the answer is the status template <!-- core/include/urdos/osupdate.h:705 URDOS_OSU_STATUS_TAG --> |

The image carries its own proof, so no secure channel wraps these commands: a secure messaging class answers `6882`
<!-- core/src/osupdate_load.c:490 URDOS_SW_SM_NOT_SUPPORTED -->. Only an image signed with a key the boot code holds is
armed. At the next start the boot code runs it on trial under a 16 s watchdog
<!-- ports/pico2/osboot.h:67 OSBOOT_TRIAL_WATCHDOG_MS -->; the new OS confirms its start once its store is set up
<!-- ports/pico2/main.c:611 urdos_osu_confirm -->. An image that does not confirm within 3 starts is dropped and the image
before it runs again <!-- core/include/urdos/osupdate.h:172 URDOS_OSU_TRIAL_STARTS -->. The signed orders of UX-07
(update, keep the profiles, reflash, delete, terminate) travel the same way.

| Answer | When | Source |
|---|---|---|
| `6A86` | P1 with RFU bits, a block missing or twice (the load ends) | <!-- core/src/osupdate_load.c:341 URDOS_SW_INCORRECT_P1P2 --> |
| `6985` | nothing selected to load into on this channel, or the load ended | <!-- core/src/osupdate_load.c:345 URDOS_SW_CONDITIONS_NOT_SATISFIED --> |
| `6700` | no data; GET DATA with data | <!-- core/src/osupdate_load.c:354 URDOS_SW_WRONG_LENGTH --> |
| `6A84` | a payload the slot cannot take | <!-- core/src/osupdate_load.c:169 URDOS_SW_NOT_ENOUGH_MEMORY --> |
| `6581` | the flash region failed | <!-- core/src/osupdate_load.c:173 URDOS_SW_EXEC_MEMORY_PROBLEM --> |
| `6A80` | the image refused (header, signature, version, order) | <!-- core/src/osupdate_load.c:176 URDOS_SW_INCORRECT_DATA --> |
| `6A88` | GET DATA of another tag | <!-- core/src/osupdate_load.c:431 URDOS_SW_REFERENCED_DATA_NOT_FOUND --> |
| `6882` | secure messaging in the class | <!-- core/src/osupdate_load.c:490 URDOS_SW_SM_NOT_SUPPORTED --> |
| `6D00` | any other instruction | <!-- core/src/osupdate_load.c:498 URDOS_SW_INS_NOT_SUPPORTED --> |

**Keeps**: the image in the slot that does not run, the boot record (state, trial count, outcome) in two copies, the
carry; nothing inside a security domain.

## Termination by the fault count

**Starts it**: a countermeasure that detects a fault (a doubled decision that disagrees, a broken step counter, a table
or seal that fails its check, a store page whose tag fails). No APDU may cause one. **Clauses**: GPCS v2.4 clause
5.1.1.5 (TERMINATED); TS 102 221 v18.4 clause 10.2.1.5.0 (`6E00`).

```mermaid
sequenceDiagram
    participant T as Terminal
    participant C as Card (the OS)
    participant L as Life-cycle unit
    T->>C: any command
    C->>C: fault detected, count + 1 in the store
    C->>L: at the limit, TERMINATED marker
    C->>C: wipe the store and RAM
    C-->>T: 6E 00
    T->>C: any later command
    C-->>T: 6E 00
    alt the workstation
        T->>C: power-on
        C-->>T: ATR without the eUICC bit, then 6E 00 to every command
    else the board
        T->>C: VCC, CLK, RST
        Note over C: no OS starts, no ATR
    end
```

After each command and at each start the card asks the store's alarm and counts what it found
<!-- core/src/card.c:202 store_alarm -->. At the limit (`isd_r.fault_limit`, default 10, 65535 never) the marker is
written first and the store and RAM are wiped; a count at the limit found at a start terminates there
<!-- core/src/card.c:216 terminate_if_due -->. A terminated card answers `6E00` to every command and wipes again
<!-- core/src/card.c:2014 urdos_card_apdu -->; at power-on it starts nothing <!-- core/src/card.c:704 urdos_card_power_on -->.
On the workstation it still gives its ATR, without the eUICC bit TB3 b2
<!-- core/src/card.c:771 euicc_functions -->, and prints that the file holds a TERMINATED card; with `--serve-link` it plays the board and answers nothing <!-- ports/host/main.c:62 TERMINATED -->. On the Pico 2 a
terminated card starts no OS and gives no ATR at all, so nothing on it can be talked to: the boot code starts no OS
<!-- ports/pico2/osboot.c:100 URDOS_OSU_BOOT_RUN -->, and a board image without the boot code sends no ATR either.
Nothing brings the card back.

**Keeps**: the marker in the life-cycle unit (`0x3FF000` on the Pico 2) and the count (platform item `7010`), which
never resets; everything else is wiped.

## TERMINATE CARD USAGE

`00 FE 00 00` with no data, under the MF's access rule for `FE`, moves the enabled profile's MF to the termination state
<!-- core/src/cmd_terminate.c:141 urdos_cmd_terminate_card_usage --> (TS 102 221 v18.4 clause 6.9). After it
only STATUS, GET RESPONSE, MANAGE CHANNEL, SELECT by DF name and the commands of the ISD-R or the ECASD are taken; the
rest answers `6E00` <!-- core/src/cmd_terminate.c:189 usage_allows -->. The eUICC's functions stay, so the profile can
still be disabled or deleted. From then on the ATR indicates the termination state (TS 102 222 v17.1 clause 6.9.1): its
historical bytes end with the status indicator `81 0C`, T0 `99` <!-- core/src/card.c:776 urdos_card_usage_terminated -->
(the [power-up page](../power-up.md)).

Its column of Table 10.16 is `TERMINATE_CARD_USAGE` <!-- core/include/urdos/sw_by_command.h:78 TERMINATE_CARD_USAGE -->.

| Answer | When | Source |
|---|---|---|
| `6B00` | P1 or P2 not `00` | <!-- core/src/cmd_terminate.c:44 URDOS_SW_WRONG_P1P2 --> |
| `6700` | data in the command | <!-- core/src/cmd_terminate.c:46 URDOS_SW_WRONG_LENGTH --> |
| `6982` | no file system, or the MF's rule for `FE` not fulfilled | <!-- core/src/cmd_terminate.c:153 URDOS_SW_SECURITY_NOT_SATISFIED --> |
| `6581` | the life-cycle state could not be written | <!-- core/src/cmd_terminate.c:52 URDOS_SW_EXEC_MEMORY_PROBLEM --> |
| `6E00` | any later command but those above | <!-- core/src/cmd_terminate.c:189 usage_allows --> |

## Tests that walk it

| Test | What it holds |
|---|---|
| `tests/test_osupdate.c` `test_header`, `test_admit`, `test_application`, `test_application_orders`, `test_boot`, `test_boot_cuts`, `test_load_cuts`, `test_os_terminate` | the OS update application, the boot code, the orders |
| `tests/test_os_image.py` | the image format held to a second implementation, `tools/os_image.py` |
| `tests/test_terminate.c` `unit_states`, `unit_power_cuts`, `card_counts_once`, `card_limits`, `card_fault_in_command`, `card_after` | the fault count and the terminated card |
| `tests/test_admin19.c` `test_terminate_card_usage` | TERMINATE CARD USAGE, its refusals and what follows it |
| `tests/test_conf_atr.c` `test_atr_termination` | the ATR of a card whose MF is in the termination state, across a reset and a power cycle |
