---
title: "Flow: PIN"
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


# Flow: PIN

**Starts it**: the terminal, after selecting the directory or ADF whose PIN it presents; or a remote file management
script that carries the same commands (TS 103 481 v16.6, see [RFM and RAM](rfm-ram.md)). **Clauses**: TS 102 221 v18.4
clauses 9.5 (PINs and the universal PIN), 11.1.9 to 11.1.13 (the five commands), Table 10.16; TCA eUICC Profile Package
v3.4.1 clause 8.5.1 (PIN attributes and the IoT Minimal Profile's defaults).

## Sequence

```mermaid
sequenceDiagram
    participant T as Terminal
    participant C as Card (the OS)
    T->>C: 00 20 00 01 00 (VERIFY PIN, no data)
    C-->>T: 63 CX (attempts left)
    T->>C: 00 20 00 01 08 PIN (VERIFY PIN)
    Note over C: attempt counted and checkpointed before the compare
    alt right value
        C-->>T: 90 00
    else wrong value
        C-->>T: 63 CX
    else no attempt left
        C-->>T: 69 83
    end
    T->>C: 00 2C 00 01 10 PUK newPIN (UNBLOCK PIN)
    C-->>T: 90 00 (PIN enabled, counter full, verified)
```

## The commands

P2 is the key reference: b8 set for a local PIN of the current directory or the nearest one above it, `01` to `08`
global, `11` the universal PIN; P2 `00` or b7 b6 set is `6A86` <!-- core/src/pin.c:57 find_pin -->. A PIN value is 8
octets, padded with `FF` <!-- core/include/urdos/fs.h:359 URDOS_PIN_VALUE_SIZE -->.

| Command | CLA INS P1 P2 | Data | Handler |
|---|---|---|---|
| VERIFY PIN | `00 20 00` ref | none (the counter) or the PIN | <!-- core/src/pin.c:102 urdos_cmd_verify_pin --> |
| CHANGE PIN | `00 24 00` ref | old PIN and new PIN, 16 octets | <!-- core/src/pin.c:132 urdos_cmd_change_pin --> |
| DISABLE PIN | `00 26` P1 `00`, or b8 set with the universal PIN `11` as replacement | the PIN | <!-- core/src/pin.c:247 urdos_cmd_disable_pin --> |
| ENABLE PIN | `00 28 00` ref | the PIN | <!-- core/src/pin.c:253 urdos_cmd_enable_pin --> |
| UNBLOCK PIN | `00 2C 00` ref (the PIN, not the PUK) | none (the PUK counter) or PUK and new PIN, 16 octets | <!-- core/src/pin.c:259 urdos_cmd_unblock_pin --> |

## The counters

One presentation decrements the counter and writes it to the store, with a checkpoint of the command's transaction,
before the value is compared; the comparison takes the same time whatever the values
<!-- core/src/pin.c:77 present -->. A right value sets the counter back to its maximum. A card that loses power during
the comparison has already counted the attempt. Because that write is already committed, a later failure of the
command's transaction answers `6581` (the PIN commands' column has it) instead of `6400`
<!-- core/src/pin.c:90 part_committed -->. A wrong UNBLOCK PIN leaves the PIN as it was; a right one sets the new
value, a full counter, the PIN enabled and verified, and ends a replacement by the universal PIN.

## Status words

| Command | Answer | When | Source |
|---|---|---|---|
| all five | `6A86` | P1 not allowed for the command, P2 `00` or b7 b6 set | <!-- core/src/pin.c:63 URDOS_SW_INCORRECT_P1P2 --> |
| all five | `6A88` | no PIN with that reference (or no PUK for UNBLOCK) | <!-- core/src/pin.c:68 URDOS_SW_REFERENCED_DATA_NOT_FOUND --> |
| all five | `6F00` | the card has no file system | <!-- core/src/pin.c:60 URDOS_SW_TECHNICAL_PROBLEM --> |
| all five | `6700` | data not 8 octets (16 for CHANGE and UNBLOCK) | <!-- core/src/pin.c:121 URDOS_SW_WRONG_LENGTH --> |
| VERIFY, UNBLOCK | `63 CX` | no data: the counter, whether or not the PIN is disabled or blocked | <!-- core/src/pin.c:118 URDOS_SW_RETRIES_LEFT --> |
| all with a value | `63 CX` | wrong value, X attempts left | <!-- core/src/pin.c:93 URDOS_SW_RETRIES_LEFT --> |
| all with a value | `6983` | no attempt left | <!-- core/src/pin.c:80 URDOS_SW_AUTH_METHOD_BLOCKED --> |
| VERIFY, CHANGE | `6984` | the PIN is disabled | <!-- core/src/pin.c:125 URDOS_SW_REFERENCED_DATA_INVALIDATED --> |
| CHANGE | `6A81` | the profile made the PIN one that is not changed | <!-- core/src/pin.c:151 URDOS_SW_FUNCTION_NOT_SUPPORTED --> |
| DISABLE, ENABLE | `6A81` | state change not allowed, or a replacement without a universal PIN | <!-- core/src/pin.c:218 URDOS_SW_FUNCTION_NOT_SUPPORTED --> |
| DISABLE | `6984` | already disabled | <!-- core/src/pin.c:223 URDOS_SW_REFERENCED_DATA_INVALIDATED --> |
| ENABLE | `6900` | already enabled | <!-- core/src/pin.c:223 URDOS_SW_NOT_ALLOWED_NO_INFO --> |
| all five | `6581` | the counter or the value could not be written | <!-- core/src/pin.c:88 URDOS_SW_EXEC_MEMORY_PROBLEM --> |

## What the card keeps

| Where | What |
|---|---|
| store | each PIN's value, counter, maximum and flags (enabled, change allowed, state change allowed, universal PIN replaces) |
| RAM | which PINs are verified in this card session; cleared at every reset and by a profile switch <!-- core/src/card.c:421 urdos_card_after_switch --> |

A profile that gives no PIN gets the defaults of TCA v3.4.1 clause 8.5.1 for an IoT Minimal Profile: PIN 1 under the
MF and the local PIN `81` with 3 attempts, and ADM1 with a random value, blocked
<!-- core/src/pkg_secrets.c:245 IOT_PIN_VALUE -->.

## Tests that walk it

| Test | What it holds |
|---|---|
| `tests/test_conf_pins.c` `verify_pin_procedure_1`, `verify_pin_procedure_2`, `verify_pin_procedure_3`, `change_pin_procedure_1`, `change_pin_procedure_2`, `disable_pin_procedure_1`, `enable_pin_procedure_1`, `unblock_pin_procedure_1`, `unblock_pin_procedure_2`, `unblock_pin_procedure_3`, `unblock_pin_procedure_4` | TS 102 230-2 procedures |
| `tests/test_security.c` `test_verify_and_unblock`, `test_change_disable_enable` | the counters, the universal PIN |
| `tests/test_se.c` `test_universal_commands`, `test_attempts` | the security environment after a PIN change |
| `tests/test_rfm.c` `test_pins`, `test_part_commit` | the PIN commands in a remote management session, and `6500` for its ENVELOPE |
