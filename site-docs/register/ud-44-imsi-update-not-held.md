---
title: "UD-44: A remote update of EF IMSI or EF SUPI_NAI is written at once, not held for the 3G session's end"
state: built
rows: [A695]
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

# UD-44: A remote update of EF IMSI or EF SUPI_NAI is written at once, not held for the 3G session's end

**Kind**: deviation. **Clauses**: TS 31.111 v19.4 clauses 6.4.7.1 (page 31) and 6.4.7.7 (page 32);
TS 31.102 v19.5 clause 5.1.2.1 and Annex A NOTES 1 and 6; TS 102 226 v19 clause 7.

## What it is

TS 31.111 v19.4 clause 6.4.7.1: "If an EFIMSI is to be updated, neither EFIMSI, EFPSLOCI, EFEPSLOCI, EFLOCI,
EF5GS3GPPLOCI nor EF5GSN3GPPLOCI shall be updated in the UICC before the 3G session termination procedure has been
completed by the ME"; clause 6.4.7.7 says the same of EF SUPI_NAI with the two 5GS LOCI files. A UICC that changes the
subscriber identity by a remote script would keep the new contents aside and write them once the terminal has ended the
3G session.

UrdOS writes them at once. An UPDATE BINARY of EF IMSI, EF SUPI_NAI or a LOCI file in a remote file management script
(a secured packet's, an SCP81 session's) or from an applet is written to the store in the transaction of the command
that carries it, as every other file update is; the terminal reads the new value from then on.

## Why

Holding the writes needs a pending unit in the store that outlives power cuts and resets until the terminal's 3G
session termination (TS 31.102 v19.5 clause 5.1.2.1: the STATUS that starts it, the terminal's own updates of the
LOCI files, then the end), with its own power-cut suite on the three geometries. The store keeps no such unit.

## How it is built

Always built. <!-- core/src/rfm.c --> A script's commands run through the same file system handlers as the terminal's,
inside the command's transaction (urdos/tx.h); what a command writes is kept when the command ends. The REFRESH a script
owes after a change of EF IMSI or EF SUPI_NAI is left to the script, which TS 31.111 clauses 6.4.7.1 and 6.4.7.7 restrict
to the modes that reinitialise the USIM (urdos/rfm.h: the notification modes are not used for these files).

## How it is configured

Nothing to configure.

## How it is operated

An operator that changes the identity remotely ends the script with a REFRESH that resets the UICC or the USIM
(TS 31.111 clause 6.4.7.1 lists the modes that may be used). The terminal then starts a new session on the new identity.

## What it changes on the card, and what it never touches

Only when the new contents reach the store. The access conditions, the counters of the secured packets and the
REFRESH are as their clauses have them.

## Limits

Between the write and the REFRESH the terminal may read the new identity while its session still runs on the old one.

## Tests

`tests/test_rfm.c` `test_secured` (a script's commands in a secured packet, its updates kept), `test_part_commit` (what a
packet's transaction holds, committed with its command) and `test_actions` (the REFRESH a script owes, by its mode); no
test holds a write deferred to the 3G session's end, which the card does not make.
