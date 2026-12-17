---
title: "UX-09: ELF Upgrade off by default, and taken only over SCP03"
state: in part
rows: [A481, A482, A483, A484, A485, A486, A487, A488, A489, A490, A491, A492, A493, A494]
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

# UX-09: ELF Upgrade off by default, and taken only over SCP03

**Kind**: extension. **Decision**: the SCP03-only channel is UrdOS's reading of the amendment. **Clauses**: GP Amendment H v1.1 clauses 3.5 and 4.1.1.

## What it is

The Executable Load File upgrade of GP Amendment H (MANAGE ELF UPGRADE, INS `EA`) is off in every default build. Switched on, the command is taken only inside an SCP03 session at the level EXTERNAL AUTHENTICATE
set; carried over SCP80 (RFM) or SCP81 it is refused `6982`. The amendment says "only within a Secure Channel Session"
and does not name SCP80 or SCP81; the narrower reading is UrdOS's.

## Why

ELF Upgrade is built whole. Every default build leaves it out: the code and its buffers are in the firmware only when asked for, and a remote request is never taken.

## How it is built

meson option `elf_upgrade` (default false). <!-- meson.build:44 URDOS_HAS_ELF_UPGRADE=' --> Its code (`URDOS_HAS_ELF_UPGRADE`) is in the
workstation's builds, whose tests switch it on, and in a cross build only with the option, so the board spends no RAM on its
buffers: the Pico 2 firmware carries it only when the core is cross built with `-Delf_upgrade=true`.

## How it is configured

Nothing in `urdos-build`.

## How it is operated

Off: INS `EA` is `6D00` and the Card Capability Information carries no tag `89`. <!-- core/include/urdos/elf_upgrade.h:64 "MANAGE ELF UPGRADE" --> On: from a domain with
Authorized or Delegated Management, over SCP03 (Amendment H Tables 4-1 to 4-10); a request carried over SCP80 or SCP81 is refused `6982`. A SEMS script's MANAGE ELF
UPGRADE, which the SEMS Application forwards to its Target over the virtual I/O with the script's verified chain behind it, is taken as well (GP Amendment I v1.2 clauses
7.4.2, 7.7.1, UX-44). While a session lasts, the DELETE of a Security Domain associated with its ELFs (the domain, its hierarchy, its own Self-Removal) is refused `6985`
(clause 3.2.1, page 11); unrelated domains are deleted as usual. A new version under another AID may carry the old version's module AIDs
([UD-17](ud-17-elf-module-aid-uniqueness.md)).

## What it changes on the card, and what it never touches

On: the session record is platform item `705C`, at most 3,522 octets. <!-- core/include/urdos/platform.h:322 ELF_UPGRADE, 0x705Cu --> Off: nothing is resumed at power-up.

## Limits

Switched on, the command is taken over SCP03 only: the amendment says "only within a Secure Channel Session" and names no other protocol.

## Tests

`tests/test_elf_upgrade.c` (`test_refusals`: `6D00` off, `6982` over SCP80 and before EXTERNAL AUTHENTICATE; `test_session`, `test_recovery`, `test_power`, `test_power_phase`; `test_domain_deletion`: the domain's DELETE refused, an unrelated one deleted; `test_install_refusals`, `test_domain_recovery`: `6202`, `6201` and the second failure `6402`; `test_api_order`, `test_api_deletion_refused`, `test_api_saved_sio`, `test_api_library`, `test_api_library_upgraded`, `test_api_second_failure`, `test_api_collected`, `test_b5`, `test_b5_power`).
