---
title: "UX-44: SEMS keys, binding and ELF updates by a script: the readings where GP Amendment I is silent"
state: built
rows: [A452, A453, A457, A458, A474, A475, A477, A478, A479, A480, A633]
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

# UX-44: SEMS keys, binding and ELF updates by a script: the readings where GP Amendment I is silent

**Kind**: extension.
**Clauses**: GP Amendment I v1.2 clauses 4.8.2.2 and 4.8.2.3 (pages 54, 55), 6.2.1 (page 66), 6.3.6 Table 6-12 (page
72), 7.4.2 (page 78), 7.7 (page 82), 7.12 to 7.14 (pages 94 to 101), 7.17 to 7.20 (pages 105 to 110), Annex A.1 (pages
111, 112); GP Amendment A v1.2 clause 3.5 Table 3-20; GPCS v2.4 clauses B.3.2.1, B.3.2.2, Table 11-16; GP Amendment H
v1.1 Tables 4-2 to 4-4 and 4-8. A step of the ELF Upgrade that MANAGE ELF UPGRADE carries for a script is taken over
the SEMS Application's virtual I/O (UX-09).

## What it is

The SEMS Application executes SEMS_BINDING_SE, SEMS_KEY_ROTATION, SEMS_STORE_KEY, SEMS_PULL_KEY_GP (scenarios #1
and #3), SEMS_BEGIN_MANAGE_ELF_UPGRADE and SEMS_END_MANAGE_ELF_UPGRADE, and updates an ELF a script loaded when a script
loads a higher version of it. Where the document does not say what the card does, it does this:

- The SE's Serial Number (clause 7.17.2) is CERT.CASD.ECDSA's '42' followed by its '93'. SEMS_BINDING_SE with an empty
  Serial Number ('58' '00') names no SE and binds nothing; one that differs in a value or in its length makes every later
  command of the script '6985'.
- SEMS_KEY_ROTATION takes each key with the identifiers that name it and only with them: SK.CA-SEMS.ENC with its
  identifier, PK.CA-SEMS.AUT with the CA-SEMS ID and the key ID. A key without them, or an identifier without its key,
  is '6A80'; a key off its curve is '6A88'. The old keys stay until the new ones are whole.
- SEMS_STORE_KEY mode '02' diversifies with the last 16 octets of the Serial Number (row A480 (5)): AES(K)[SN] for an
  AES base key, and for a triple DES one the two halves of SN each enciphered with TDEA in ECB. AES keys are of 16, 24 or
  32 octets, as GPCS v2.4 Table 11-16 has them (row A480 (9): Table 7-19 writes 16). With P1 other than '00' the key set
  of P1 is replaced and C-DATA's KVN is P1's; no key set moves to another version.
- SEMS_PULL_KEY_GP scenario #1: '95' '5C' is one base key, the RGK of 16 octets, kept as key '82' (default '01') of the
  key set '83' (default '01'), type '80' (triple DES); a key set of that version is replaced (page 95). The RGK is
  enciphered under PK.SP.ENC.S1 by RSAES-OAEP with SHA-256 (GPCS v2.4 B.3.2.2); the whole of Amd A Table 3-20 (the SD's
  AID, the content of 'A6', the enciphered RGK) is the Remainder Data of Table 7-28, signed with SK.CASD.AUT of 2048 bits
  by RSASSA-PSS with SHA-256 and a salt of 32 (B.3.2.1), which recovers no part of it. The response is returned 245
  octets at a time by the SEMS_PULL_KEY_GP of length 0.
- SEMS_PULL_KEY_GP scenario #3 takes b1 of '90' set (Table 7-30, row A480 (4)); a key set of the version given is then
  replaced, as page 95 says. The rest of 'A6' is read as Amd A Table 3-17 by the CASD, which answers '85' and '86'.
- An ELF update by SEMS_INSTALL_FOR_LOAD at a higher version (clause 7.7.1, Annex A.1) is MANAGE ELF UPGRADE [start] of
  GP Amendment H with one request for the ELF and the options '84' ("including all options set": the Restore Phase at
  the last LOAD, and a session a cut interrupted resumed at power-up), then INSTALL [for load]. While the ELF waits for
  its new version, the next SEMS_INSTALL_FOR_LOAD of it is the further attempt of step 4, and SEMS_DELETE of it is MANAGE
  ELF UPGRADE [abort]. The same script replayed after a cut finishes the update: a Saving Phase the cut interrupted is
  resumed, a session that waits has the ELF loaded, and at the version on the card a session the cut interrupted is
  resumed and the owner record takes that version. The holder's SEMS_DELETE of an ELF that is neither on the card nor
  in a session removes the owner record it left, and answers '9000' as for any absent object.
- An ELF that no script loaded may be updated, and named in the List of SEMS_BEGIN_MANAGE_ELF_UPGRADE, when the script's
  '4D' for it has b3 set (Table 7-45 read with its third sub-bullet).
- In a SEMS_BEGIN_MANAGE_ELF_UPGRADE block the requests of one session come in several MANAGE ELF UPGRADE [start]s
  (P1 b5); each [start] after the first follows the one before it.
- Clause 6.2.1 names Table 5-2 (the Signature Format) for a secured SEMS command; the card follows Table 5-3, the
  Secured SEMS Command Format of page 62, as UX-34 says (row A480 (7)).
  Table 6-12's two rows '6999' and '6A82' are one row with two status words (row A480 (8)); the card answers '6A82' when
  the SEMS Application is not on it and has no life cycle state that rejects its selection.
- A STORE DATA sequence of several blocks sent through SEMS_APDU in several PROCESS SCRIPT COMMANDs is one sequence:
  the card does not end the Target's sequence at a PROCESS SCRIPT COMMAND to the SEMS Application.

## Why

SEMS and the ELF Upgrade Process are built, that process off by default, triple DES built, and the card takes the
readings below; each reading is the one the document's tables and figures support where its prose is silent or differs.

## How it is built

`core/src/sems_keys.c` (`urdos_sems_cmd_binding_se`, `urdos_sems_cmd_key_rotation`, `urdos_sems_cmd_store_key`,
`diversify`, `urdos_sems_cmd_pull_key_gp`, `scenario1`, `scenario3`); `core/src/sems_elf.c`
(`urdos_sems_cmd_begin_elf_upgrade`, `urdos_sems_cmd_end_elf_upgrade`, `urdos_sems_elf_apdu`, `urdos_sems_elf_update`,
`urdos_sems_elf_replay`, `urdos_sems_elf_abort`); `core/src/sems_ccm.c` (`urdos_sems_cmd_install_for_load`,
`urdos_sems_cmd_delete`); `core/src/sems.c` (`urdos_sems_keeps_sequence`); `core/src/card.c`;
`core/include/urdos/sems.h` (`URDOS_SEMS_GP_CRT_ROWS`, `URDOS_SEMS_GP_MAX`).

## How it is configured

SK.CASD.AUT and SK.CASD.ECKA are the CASD's, put in when the card is made; the ELF update needs the ELF Upgrade Process (UX-09), off by
default in every build and on with `-Delf_upgrade=true`. Without it SEMS_BEGIN_MANAGE_ELF_UPGRADE and
SEMS_END_MANAGE_ELF_UPGRADE answer '6F12' and an update '6985'.

## How it is operated

A Service Provider's script; the SEMS Device Agent replays a script a cut stopped.

## What it changes on the card, and what it never touches

The key sets of the Security Domain the script installed; the SEMS Application's own keys; an ELF of the script's
holder (or one its '4D' names) and its instances' data through the ELF Upgrade. It never touches another holder's ELF
or a key set of another domain.

## Limits

SEMS_PULL_KEY_GP's data and its response are each at most 666 octets (`URDOS_SEMS_GP_MAX`: scenario #1's response with a
key of 2048 bits and an 'A6' of 127 octets); scenario #1 takes a modulus of 2048 bits.

## Tests

`tests/test_sems_k47.c` (`test_k47_binding`, `test_k47_rotation`, `test_k47_store_key`, `test_k47_pull_key_gp1`,
`test_k47_pull_key_gp3`, `test_k47_elf_block`, `test_k47_elf_update`, `test_k47_store_data_blocks`,
`test_k47_power_cuts`); `tests/sems_reference.py` (the script's responses, the signature and the RGK of scenario #1,
the diversification).
