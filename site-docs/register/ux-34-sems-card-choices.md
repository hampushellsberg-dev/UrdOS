---
title: "UX-34: The SEMS Application's provisioning, and its readings where GP Amendment I is silent"
state: built
rows: [A444, A449, A450, A451, A546, A576]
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

# UX-34: The SEMS Application's provisioning, and its readings where GP Amendment I is silent

**Kind**: extension.
**Clauses**: GP Amendment I v1.2 clauses 4.5.1 (pages 29, 30), 4.6.1, 4.6.2 and 4.14 (pages 41 to 46, 59), 5.1.4 and 5.1.5
(pages 61, 62), 6.1 and 6.2 (pages 64 to 70), 7.11 (pages 91 to 93), Figure B-3 and its notes (page 117).

## What it is

The SEMS Application is native, an application of the platform's file system, selected by the instance AID of Annex A.
Where the document does not say what the card does, it does this:

- Its credentials (SK.CA-SEMS.ENC, PK.CA-SEMS.AUT, the CA-SEMS identifier and key identifier, SK.CASD.ECDSA and
  CERT.CASD.ECDSA) are put in when the card is made; clause 4.5.1 leaves "the process of provisioning" out of scope.
  Until both the keys and CERT.CASD.ECDSA are there the application is SELECTABLE and answers '6985' to PROCESS SCRIPT
  COMMAND and STORE DATA; its FCI carries zeros for '42' and '45'.
- A data field of PROCESS SCRIPT COMMAND is a secured command when a script is open and its SHA-256 is the hash the
  command before it carried; otherwise it is read by its tag: '7F21' a certificate, '41' or '60' an Authentication
  Frame (Figure B-3 sends '41' bare, Table 5-1 wraps it in '60'; both are taken).
- The first secured command is AES-CBC[K1, K2 || command 1], as Figure 4-2 and Table 5-3 have it; page 68 writes
  E[K, K1 || first SEMS command] (row A546).
- The command in a secured command is one TLV of Table 7-2; what follows it in its last block, less than 16 octets, is
  filler and not read.
- K is the 128 most significant bits of SHA-256 over the x coordinate of the ECDH result, with no counter and no
  OtherInfo.
- The script execution status of clause 4.14 is '01' from the first PROCESS SCRIPT COMMAND and '00' when it is reset
  (at the last command, or at a status word other than '9000' and '63XX'); GET DATA '46' returns it.
- SEMS_PULL_KEY with KVN '00' ("a new key or group of keys") makes the key set '30'; its key set is written last, once
  the response is whole.
- The general error conditions of GPCS v2.4 Table 11-10 are answered beside the status words of chapter 6.

## Why

SEMS is built, and the card takes the readings below; each reading is the one the document's figures and tables
support where its prose differs or is silent.

## How it is built

`core/src/sems.c` (`urdos_sems_make`, `urdos_sems_personalize`, `urdos_sems_put_certificate`, `urdos_sems_select`,
`get_data`, `urdos_sems_status_put`); `core/src/sems_script.c` (`dispatch`, `frame`, `secured`);
`core/src/sems_cert.c` (`urdos_sems_kdf`); `core/src/sems_cmd.c` (`pull_key`); `ports/host/provision.c` (`op_sems`,
`op_semscert`).

## How it is configured

The credentials by two lines of urdos-mkimage's script, on an image made with `--flash` and an identity that has the
ISD-A: `semscert owner=isda which=A0|01|03 cert=<the '7F21' TLV>` for each certificate of the CASD keys (Table 7-36's
criteria), and `sems owner=isda ca= kid= encid= enccurve= enc= autcurve= aut= casdcurve= casd=` for the CA-SEMS
identifier (16 octets), its key identifier (8), SK.CA-SEMS.ENC's identifier (24), SK.CA-SEMS.ENC, PK.CA-SEMS.AUT and
SK.CASD.ECDSA with their curves (Table B-2's numbers). The SEMS Application is made associated with the ISD-A; its
credentials are written once every line is read, so that it is PERSONALIZED when CERT.CASD.ECDSA is among them. A key
off its curve, a certificate that is not one of Table 4-9, a second `sems` line or an owner other than the ISD-A refuses
the image. No profile package carries these credentials (TCA eUICC Profile Package v2.3.1 has no element for them), so
tools/upp2prov.py writes no such line.

## How it is operated

A Device Agent sends STORE DATA '4F', the certificates, the frame and the secured commands, as Figure B-3 shows.

## What it changes on the card, and what it never touches

The SEMS Application's own records on the platform's file system (its record, the certificates of the CASD keys, the
owners of what a script creates, the status). No profile's files.

## Limits

No STORE DATA or PUT KEY through the ISD loads the credentials: a card is made with them.

## Tests

`tests/test_sems.c` (`test_sems_application`, `test_sems_frame`, `test_sems_script`, `test_sems_commands`,
`test_sems_records`); `tests/sems_reference.py`; `tests/test_sems_provision.py` (the image's lines, the frame verified with
them on urdos-host, each refusal).
