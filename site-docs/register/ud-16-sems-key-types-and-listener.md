---
title: "UD-16: SEMS key commands without SCP02, scenario #3 in AES, and no OnUpgradeListener check"
state: built
rows: [A452, A453, A474, A475, A479, A480]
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

# UD-16: SEMS key commands without SCP02, scenario #3 in AES, and no OnUpgradeListener check

**Kind**: deviation. **Decision**: SCP02 stays out; the rest is UrdOS's own choice.
**Clauses**: GP Amendment I v1.2 clauses 7.7.2 (page 82), 7.12 Tables 7-24 and 7-30 (pages 95 to 97), 7.14 Tables 7-32
and 7-33 (pages 99 to 101); GP Amendment A v1.2 Table 3-17; GP Amendment H v1.1.

## What it is

- SEMS_PULL_KEY_GP scenario #1 answers '6A80' to key type '82' (SCP02), which Table 7-24 allows beside '80'.
  SEMS_STORE_KEY answers '6A88' to '82'.
- SEMS_PULL_KEY_GP scenario #1 puts its key at a version '01' to '0F', where the card keeps triple DES keys; another
  '83' is '6A80'.
- SEMS_PULL_KEY_GP scenario #3 makes an AES key set ('88'); key type '80' or '82' in 'A6' is '6A80'.
- Clause 7.7.2 rejects an update "if at least one instance of the ELF does not expose an OnUpgradeListener"; the card
  does not look, and the update goes to the ELF Upgrade of GP Amendment H at the Target, which treats such an instance
  as that amendment does (UX-09, UX-33).

## Why

SCP02 is not built (triple DES is built for SCP80 and the DAPs only). The CASD's scenario #3 derives the key sets of
SCP03, which are AES (Amd A Table 3-17 with the key types the card's secure channels take). The ELF Upgrade of GP
Amendment H decides at the Target which instances save data; the SEMS Application does not read the Target's packages.

## How it is built

`core/src/sems_keys.c` (`scenario1`, `scenario3`, `urdos_sems_cmd_store_key`); `core/src/sems_elf.c`
(`urdos_sems_elf_update`).

## How it is configured

Nothing.

## How it is operated

A Service Provider asks for an SCP03 or triple DES key set.

## What it changes on the card, and what it never touches

Only the key types and versions these commands accept, and the ELF update's check of its instances.

## Limits

A script made for an SCP02 domain fails at its SEMS_PULL_KEY_GP or SEMS_STORE_KEY.

## Tests

`tests/test_sems_k47.c` (`test_k47_pull_key_gp1_refusals`: '82', KVN '30'; `test_k47_pull_key_gp3`: key type '80';
`test_k47_store_key`: '82').
