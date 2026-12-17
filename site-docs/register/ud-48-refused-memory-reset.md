---
title: "UD-48: A memory reset the storage refuses stays pending until a later change or the next start"
state: built
rows: []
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

# UD-48: A memory reset the storage refuses stays pending until a later change or the next start

**Kind**: deviation. **Decision**: the project's own, for a storage that refuses. **Clauses**: SGP.22 v2.7 and
v3.1 clause 5.7.19; SGP.32 v1.3 clause 5.9.5.

## What it is

"The eUICC Memory Reset SHALL be performed in an atomic and non-reversible way in case of external interruptions (e.g.
power loss): the eUICC SHALL continue the processing of that command upon the next eUICC power on. In case of any other
error during the command execution, the command SHALL stop and SHALL leave the eUICC and the involved Profiles in their
original states prior to command execution" (SGP.22 v2.7 clause 5.7.19).

A storage that refuses a write while the card stays powered is such another error. The card leaves the profiles as they
were. But the record that makes the reset survive a power loss is on the same storage, and when the storage refuses its
removal too, the reset is still pending. The card then answers `6581`, and one of two things ends the reset:

- a later change to what a reset covers gives it up, and the change stands;
- without one, the next start carries the reset on, as after a power loss. With two eSIM Ports that start is the next
  reset of either port.

When nothing of the reset is on the storage, the answer is `6400` and nothing follows.

## Why

The storage that has to take the removal is the one that refuses. A later change goes to the storage anyway, so the
removal goes with it: no start deletes a profile that a command enabled or installed after the refusal.

## How it is built

<!-- core/src/isdr.c:1742 reset_work --> The reset writes its record (`MEMORY_RESET_INTENT`) before its work. When the
work fails, the record's removal is committed by itself before the command answers.
<!-- core/src/platform.c:2514 urdos_platform_reset_given_up --> Each of these changes removes a pending record in its own
transaction, so that both are kept or neither is:

- a profile made, described, enabled, disabled, marked for a change or deleted;
- SetDefaultDpAddress, and setDefaultDpAddress of an eUICC Package;
- AddInitialEim, addEim, updateEim and deleteEim;
- a configuration of immediate enabling <!-- core/src/psmo.c:781 urdos_platform_reset_given_up -->.

The start's recovery of an interrupted installation does not remove the record.

## How it is configured

Nothing to configure.

## How it is operated

After `6581` to an eUICCMemoryReset, send the reset again if it is still wanted. If it is not, a change to the profiles
ends it.

## What it changes on the card, and what it never touches

A change refused by the same storage is answered `6400`, and the reset stays pending. A change refused for what it asks
(a profile that is not there, a policy rule, no room for an eIM) leaves the reset as it was. Reading commands never end
it, nor does an eUICC Package that changes none of this: its counterValue alone is no such change. A reset that a power
loss stops is carried on at the next start, as the clause asks.

## Limits

A nickname or other metadata written after the refusal does not end the reset: the profile it belongs to goes with the
reset at the next start.

## Tests

`tests/test_es10c.c` `test_reset_refused` (the status word at every refused write), `test_change_after_a_refused_reset`
(EnableProfile at once and with the refresh flag, DeleteProfile, a refused change, a storage that still refuses),
`test_change_cut_after_a_refused_reset` (the power cut at every flash operation of the change), `test_recovery_keeps_the_reset`;
`tests/test_psmo.c` `test_changes_that_give_a_reset_up` (each change, kept and undone); `tests/test_eim_config.c`
`test_reset_given_up` (the four eIM functions, a package that only lists, an eIM refused); `tests/test_mep_ports.c`
`test_change_after_a_refused_reset` (two ports).
