---
title: "UX-37: The SEMS Application's virtual I/O: what it answers where GP Amendment I is silent"
state: built
rows: [A445, A454, A455, A456, A462, A464, A468, A469, A470, A471, A472, A480]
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

# UX-37: The SEMS Application's virtual I/O: what it answers where GP Amendment I is silent

**Kind**: extension.
**Clauses**: GP Amendment I v1.2 clauses 4.7.1.1 and 4.7.1.2 (pages 47 to 49), 4.9, 4.10 (page 57), 4.11, 6.2.6.1 and
6.2.6.2 (pages 69, 70), 7.3 to 7.10 (pages 77 to 90), Table 6-7.

## What it is

The SEMS Application forwards the CAPDUs of SEMS_SELECT, SEMS_APDU, SEMS_INSTALL_FOR_LOAD, SEMS_LOAD,
SEMS_INSTALL_FOR_INSTALL and SEMS_DELETE to the Security Domain selected on the virtual I/O (the Target), whose own
command handlers execute them. Where the document leaves the card's answer open, it does this:

- A forwarded command's response is Table 6-7's: '61' holding '43' '40' and '44' with the Target's response data and
  status word, under the PROCESS SCRIPT COMMAND's own '9000' ('6310' when the Target chains its response, clause
  6.2.6.1). A status word of the Target other than '9000' and '63XX' makes the SEMS command one that failed: the
  script execution status of clause 4.14 is reset, and SEMS_LOAD's "previous SEMS command" is not a successful one.
- The Target's Security Level is AUTHENTICATED, C_MAC and C_DECRYPTION when it trusts the script (clause 4.7.1.1),
  NO_SECURITY_LEVEL otherwise. A SEMS_APDU whose CAPDU names an Application another certificate holder created goes at
  NO_SECURITY_LEVEL (clause 7.4.2). SEMS_DELETE goes at the Target's own level: clause 7.10.2's conditions, the
  SEMS Application's checks, are what allow it, a '4D' with the Delete privilege included.
- No Key-DEK exists on the virtual I/O: a CAPDU with sensitive data in clear is refused by the Target's handler.
- The CASD as a Target answers GET DATA alone; any other CAPDU is its '6985' inside '44'.
- The Current Personalized Application AID of clause 4.10 is a record on the platform's file system beside the SEMS
  Application's own (object kind 34); cleared, the record goes. At the next Authentication Frame the Application it
  names is deleted by the Security Domain it is associated with, with its owner record, and the AID cleared, in the
  command's one transaction; a deletion the domain refuses leaves the AID, and the next frame tries again.
- Inside a PERSO block whose Application is present every SEMS command answers '9000' without being executed, except
  SEMS_BEGIN_PERSO, which is still the nested one ('6985').
- The owner record of an ELF a script loaded keeps the License byte and the ELF version of its SEMS_INSTALL_FOR_LOAD,
  for the version comparison of clause 7.7.2 and the licence of clause 7.9.2. An owner record finds its place before
  the Target is reached (a free variant, an entry of the platform's object table and room for its content): a script
  whose record has no room is refused '6985' with nothing created.
- A SEMS_LOAD that does not read (Table 7-12) ends the load: the SEMS_LOADs after it are refused '6985'.
- '6A88' answers a License byte other than '00' and '01', Install Options other than '04' and '0C', and a SEMS_DELETE
  P1 or P2 outside Table 7-17; '6A80' answers a data field that does not read as its table has it.
- The commands of a session end with it: the Target is deselected, a load or a PERSO block under way is given up.

## Why

SEMS is built, its core and the virtual I/O as built. Clause 6.2.6.2 says the status word of a command on the virtual
I/O "shall be included in the response message"; Table 6-7 shows the response data and its status word together in
'44'. The rest are the readings the clauses support where they name no answer.

## How it is built

`core/src/sems_vio.c` (`urdos_sems_vio_forward`, `urdos_sems_cmd_select`, `urdos_sems_cmd_apdu`,
`urdos_sems_target_drop`, the rows of clause 7.4.2 in `URDOS_SEMS_APDU_ROWS`); `core/src/sems_ccm.c` (the PERSO block,
`urdos_sems_perso_recover`, SEMS_INSTALL_FOR_LOAD, SEMS_LOAD, SEMS_INSTALL_FOR_INSTALL, SEMS_DELETE);
`core/src/sems_script.c` (`secured`: '44'); `core/src/sems.c` (`urdos_sems_perso_aid`, `urdos_sems_perso_put`,
`urdos_sems_owner_room`). Every build that has the SEMS Application.

## How it is configured

Nothing.

## How it is operated

A Device Agent sends the secured script; the SEMS Application forwards its commands to the Target it selected.

## What it changes on the card, and what it never touches

The Target's own records, through its handlers (load files, instances, its registry), and the SEMS Application's owner
and PERSO records on the platform's file system. No profile's files: every Target is a domain of the platform's file
system or of the enabled profile that the script's chain may reach (clause 4.7.1.2).

## Limits

SEMS_BEGIN_MANAGE_ELF_UPGRADE and SEMS_END_MANAGE_ELF_UPGRADE answer '6F12' (Table 6-8) while the ELF Upgrade Process
is off (UX-09); the key, binding and ELF update commands are UX-44's; an applet is not a Target (UD-10).

## Tests

`tests/test_sems_ccm.c` (`test_sems_ccm_script`: the 14 secured commands of `tools/vectors/sems.py`;
`test_sems_ccm_select`, `test_sems_ccm_apdu`, `test_sems_ccm_casd`, `test_sems_ccm_install`, `test_sems_ccm_licence`,
`test_sems_ccm_load`, `test_sems_ccm_delete`, `test_sems_ccm_delete_domain`, `test_sems_ccm_perso`,
`test_sems_ccm_power_cuts`: seven commit points); `tests/sems_reference.py` (each response read as the Device Agent
reads it).
