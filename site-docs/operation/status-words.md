---
title: "Status words"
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

# Status words

## How the table is held

TS 102 221 v18.4 Table 10.16 is one X-macro, `URDOS_SW_BY_COMMAND` (`core/include/urdos/sw_by_command.h`). The tests'
`run()` (`tests/support.c`) holds every answer of the card to its command's column: a handler that returns a status word
outside the column fails every test that reaches it. `61 XX` and `6C XX` (procedure bytes) and `6D00` have no row. The
commands of TS 102 222 have their own macro, with `6581` in the place of `6400`. A status word an application's own
specification gives (TS 31.102 clause 7.3.2 for AUTHENTICATE) is added beside the table, never into it. GlobalPlatform
commands (STORE DATA, GET DATA, INITIALIZE UPDATE) have no column and are not held to it.

## Answers before the command's own handler

| Situation | Answer |
|---|---|
| an APDU shorter than 4 octets; Lc or Le that does not match the data | `6700` |
| a reserved class, the command chaining bit, a class of group `AX` | `6E00` |
| secure messaging in the class | `6882` |
| a logical channel that is not open | `6881` |
| an instruction with no handler for its class | `6D00` |
| a TERMINATED card on the workstation, every command (a TERMINATED board gives no ATR) | `6E00` ([UX-05](../register/ux-05-fault-count-and-termination.md)) |
| a transaction that cannot begin or commit | `6400`, or `6581` (TS 102 222 and counted PIN attempts), `6500` (ENVELOPE) |

Two rows of Table 10.5 have no handler (`core/src/commands.c` `urdos_cmd_absent`): EXCHANGE CAPABILITIES, and MANAGE
LSI in a build without an LSE base.

## Answers that are UrdOS's choice

| Answer | When | Register |
|---|---|---|
| `6F00` | a TERMINAL RESPONSE the card does not understand | [UX-24](../register/ux-24-terminal-response-6f00.md) |
| `6F00` | a command that needs a random number after an entropy test failed | [UX-16](../register/ux-16-entropy-6f00.md) |
| `6F00` | T=1: a `61 XX` that persists while the card drains what the terminal did not ask for | [UX-26](../register/ux-26-t1-internal-get-response.md) |
| `6982` | MANAGE ELF UPGRADE carried over SCP80 or SCP81, in a build with ELF Upgrade; the default build answers `6D00` to INS `EA` | [UX-09](../register/ux-09-elf-upgrade.md) |

## Case 2 and case 4

The card holds a command's pending data and drops it unless the next command is GET RESPONSE (clause 12.1.1.1). Le
larger than the data: `6C xx`, data kept. Equal: the data and the final status. Smaller: Le octets and `61 xx`. A case 4
command answers `61 xx`. A warning with data goes out as it is, the data waiting for GET RESPONSE; a security domain's
warning with data (GET STATUS `63 10`) gives `61 xx`, the warning following the GET RESPONSE. Over T=1
the card resolves these itself ([UX-26](../register/ux-26-t1-internal-get-response.md)).
