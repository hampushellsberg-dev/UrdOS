---
title: "UD-10: No applet is a Target on the SEMS virtual I/O"
state: built
rows: [A445, A446]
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

# UD-10: No applet is a Target on the SEMS virtual I/O

**Kind**: deviation.
**Clauses**: GP Amendment I v1.2 clauses 4.7.1.1 and 4.7.1.2 (pages 47 to 49), 7.3.2 (page 77).

## What it is

- SEMS_SELECT of an applet instance answers '6999' (Table 7-4, "Application not selected"). Clause 7.3.2 asks that
  the Application "is present on the SE" and selectable, which an applet of the ISD-A or of the profile may be; the
  card selects only Security Domains on the virtual I/O. A Supplementary Security Domain a script made under the
  ISD-A is one of them (UX-50).

## Why

The virtual I/O hands a Target the CAPDU the way a channel would: a domain's handlers take a call that names the SEMS
transport and its Security Level. An applet's process() takes an APDU object of the Java Card runtime, whose
forwarding through the virtual I/O (the APDU buffer, setIncomingAndReceive, the SecureChannel interface of page 49)
the runtime does not offer; a SEMS Application that is native has no applet to forward from.

## How it is built

`core/src/sems_vio.c` (`urdos_sems_cmd_select`: '6999' for an applet; `urdos_sems_cmd_apdu`).

## How it is configured

Nothing.

## How it is operated

A script names a Security Domain as its Target: the ISD-A, the domain the SEMS Application is associated with, or a
domain an earlier script created (UX-50).

## What it changes on the card, and what it never touches

Nothing is created or deleted by these refusals; the session goes on (a SEMS_SELECT refused drops the Target).

## Limits

A script that personalizes an applet through SEMS_APDU fails at that command. An ELF a script loaded
is updated by a later script (UX-44), with the ELF Upgrade Process switched on (UX-09).

## Tests

`tests/test_sems_ccm.c` (`test_sems_ccm_script`: command 4);
`tests/sems_reference.py` (command 4).
