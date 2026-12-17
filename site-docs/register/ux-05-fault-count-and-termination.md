---
title: "UX-05: Fault count and termination of the card"
state: built
rows: [A254, A282, A401, A425]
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

# UX-05: Fault count and termination of the card

**Kind**: extension. **Clauses**: GPCS v2.4 clause 5.1.1.5 (TERMINATED, irreversible); TS 102 221 v18.4 clause 10.2.1.5.0 ('6E00').

## What it is

Every fault a countermeasure detects (a doubled decision that disagrees, a broken step counter, a table or seal
that fails its check, a store page whose tag fails) is counted in the store at the detection. At the image's limit the
card goes to TERMINATED and wipes everything but the marker. A terminated card answers its ATR and `6E00` to every
command on the workstation, and on the Pico 2 starts no OS and gives no ATR. GPCS lets the OPEN move the card to
TERMINATED; the count, its limit and what a terminated card answers are UrdOS's. The `6E00` departs from GlobalPlatform's
Common Implementation Configuration, which asks `6D00` of a TERMINATED card ([UD-36](ud-36-terminated-answers-6e00.md)).

With the applet runtime built, a detection locks the runtime's fault latch and counts once. Further detections while
the latch is locked are not counted again: a store page whose tag stays wrong is asked after every command, and the
locked latch already refuses applet code until the reset. A reset opens the latch, and the next detection counts.

## Why

A card that reaches the fault limit destroys itself, as cards typically do; the limit is at least 10. On the Pico 2 a
terminated card starts no OS. The default board build carries this itself, with no boot code: a card that cannot be
talked to keeps nothing to attack through its interfaces, and a board without the OS update's boot code is the build
most boards run. A signed terminate order is a second way (UX-07).

## How it is built

Always built in the core (`core/include/urdos/lifecycle.h`; the count in `core/src/fault_count.c`, in a build with or without the applet runtime). <!-- core/include/urdos/lifecycle.h:20 lifecycle --> <!-- core/src/fault_count.c:36 urdos_applet_rt_fault_count --> The life-cycle unit: the store area's last
sector, `0x3FF000`, on the Pico 2; one unit after the store in a workstation flash file. A flash file made without the unit counts faults and cannot terminate.

On the board the default build is silent after termination with no boot code: `urdos_board_silent` finishes the wipe to
its record and powers the card off, and `ports/pico2/main.c` asks it at the start, after every session on the contacts
and after every answer on the link. A card that is TERMINATED at the start starts no USB and no session on the contacts.
A card that terminates in a command on the link sends that command's answer and then nothing more; on the contacts it
answers `6E00` to the rest of that session, as on the workstation, and sends no ATR when the reader resets it. The
display, when one is fitted,
shows `TERMINATED`; the core then waits for interrupts and answers nothing, so no ATR is sent until the board is given
new firmware. The workstation's model of the board (`urdos-host --flash F --serve-link`) asks the same function: a
terminated card makes no link, says why on its error output and ends with 4. The reader-facing workstation card
(`--vpcd`, `--stdin`) keeps its ATR and `6E00`. <!-- core/src/lifecycle.c:149 urdos_board_silent --> <!-- ports/pico2/main.c:460 silent --> <!-- ports/host/link.c:176 urdos_board_silent -->

## How it is configured

`urdos-build` `isd_r.fault_limit`, 0 to 65535, default 10, 65535 never (platform item `7011`);
`identity_pack.py --fault-limit`.

## How it is operated

Nobody operates it: no APDU, OTA, eIM package or CAP file may cause a counted fault (the rule the decision sets,
so that the count is no remote kill switch). The signed terminate order (UX-07) reaches the same state on purpose.

## What it changes on the card, and what it never touches

The count (platform item `7010`) never resets; eUICCMemoryReset leaves it alone. A fault in a command undoes what the
command wrote: the platform's transaction is aborted and the count written in one of its own, an applet's command with
no profile's file system included. <!-- core/src/card.c:163 card_fault --> At the limit: the marker first,
then the wipe of the whole store and the card's RAM, carried on at every start until done. Nothing brings the card back.

## Limits

A cut between the detection and its write loses at most one count (a window of one flash write). Ordinary refusals,
timing errors and glitches that corrupt nothing the checks hold do not count. A failing entropy health test does not
count.

## Tests

`tests/test_terminate.c` (`unit_states`, `unit_power_cuts`, `card_counts_once`, `card_limits`,
`card_fault_in_command`, `card_count_room`, `card_after`); `tests/test_sems_k47.c` `f23_fault`; the fuzz targets and negative suites hold the count at 0.
`tests/test_pico2_board.c` (`test_silent`): a card the guard terminates is silent, wiped and unpowered, and silent again
after a new start. `tests/test_board_silent.py`: on the workstation's model of the board a living card answers over the
link, and the same file marked TERMINATED gives no link, exit 4 and an erased store, while `--stdin` answers its ATR and
`6E00`.
