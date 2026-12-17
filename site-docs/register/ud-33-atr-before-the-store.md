---
title: "UD-33: The board answers a cold reset with its description's ATR, before its store is mounted"
state: built
rows: [A431, X10]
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

# UD-33: The board answers a cold reset with its description's ATR, before its store is mounted

**Kind**: deviation. **Clauses**: TS 102 230-1 v17.3 clauses 5.1.4.4.2 (page 35),
5.1.5.6.1.6 (page 41) and 6.5.4.2 step 4 (page 84); TS 102 221 v18.4 clauses 6.3, 6.4, 7.2.2.1 and 7.2.2.3.1 with Table
7.1; TS 102 222 v17.1 clause 6.9.1 (page 21); TS 102 484 v11.2 clause 9.1.

## What it is

On the terminal's supply contact alone ([UD-32](ud-32-board-supply-current.md)) every activation is a cold start of the
whole board, and the ATR is owed within 40 000 clock cycles of RST rising (TS 102 230-1 clause 5.1.5.6.1.6: a terminal
that receives none waits that long and deactivates), 8 ms at 5 MHz. The store's mount is longer. The board therefore
answers before it mounts its store:

1. The contacts are armed right after the SDK's start: RST's rising edge enabled, then RST's level read, so that an RST
   the reader raised before the firmware ran is answered as a rise. <!-- ports/pico2/start.c:74 pico2_link_armed -->
2. The reader's clock is counted over a fresh window of 1 ms, so that its 16-bit count never wraps; the I/O line is looked
   at (class C stays mute, [UD-01](ud-01-board-electrical.md)); the ATR goes out, built from the board's description
   alone (`pico2_features`). <!-- ports/pico2/start.c:171 pico2_link_answer -->
3. With a reader there or on its way (no USB VBUS, or RST or the reader's clock seen when the contacts are armed), the
   store waits up to 200 ms for that reader's first ATR: the mount may erase the flash (a recovery after a power cut, an
   update's factory reset), and an erase holds the interrupts off for up to 240 ms, which an RST rising then would wait
   out past its window. A board on USB with neither mounts at once. <!-- ports/pico2/start.c:260 pico2_start -->
4. The store is mounted, the platform started and the card made on it. Between the store's page reads the contacts are
   served: an RST that rises is answered, a PPS is answered from the ATR's offer (TS 102 230-1 clause 6.5.4.2 step 4: within
   the initial waiting time of 9 600 etu), and a command header that comes whole is held, with NULL procedure bytes `60`
   sent before each work waiting time ends (TS 102 221 clause 7.2.2.3.1, Table 7.1; clause 7.2.2.1: 0.71 s at 5 MHz with
   Fi 372) until the card runs it. After a PPS that selected T=1 the characters of the terminal's first block are kept,
   one block's worth, and nothing is sent: T=1 has no procedure byte, and the terminal waits its block waiting time for
   the card's first block (TS 102 221 clause 7.2.3.1.4; 1.1 to 1.6 s at 5 to 3.57 MHz with BWI 4). The card takes that
   block once it is made. A mount that takes longer than that (a recovery that erases) lets the terminal's BWT run out
   first; the terminal then sends its R-block (or its S(... request) again) behind the kept block, and the card answers
   once: the last whole block it kept, which asks for the same answer as the first (TS 102 221 clauses 7.2.3.4.1 and
   7.2.3.4.2). The kept characters are timed as if half of the block waiting time had gone since they came, so a command
   the kept block completes gets its S(WTX request) at once; a kept block that is not whole is not answered, and its
   rest comes on the line with its times started from there.
   <!-- ports/pico2/start.c pico2_link_poll t1_pending_len --> <!-- ports/pico2/contact.c t1_session -->
   <!-- ports/pico2/t1_port.c pico2_t1_replay; tests/test_pico2_t1.c test_replay -->
5. The loopback self-test runs only with USB's VBUS present (GPIO24) and no reader on the contacts.

Once the card is started, every later ATR is the card's own (`urdos_card_atr`), cold or warm.

The ATR built from the description is the card's own for a card on its platform. It differs in three cases, each the
first ATR of a cold start only: a board whose store did not mount (TB3 says eUICC-related functions, which a card without
its platform does not have); a card whose MF TERMINATE CARD USAGE ended (TS 102 222 clause 6.9.1: the termination state
"should be indicated in the ATR"); a card that requires TS 102 484's platform-to-platform secure channel (clause 9.1: "A
UICC shall indicate that it requires a Platform to Platform APDU secure channel in the ATR"). The firmware notes the
difference on its display ("ATR: card differs"). A board whose life cycle is TERMINATED is not armed early: it makes its
card first and answers with the card's ATR or stays silent ([UX-05](ux-05-fault-count-and-termination.md)).

## Why

On the terminal's supply the firmware's start has to answer in the window; it mounted its store first and caught RST
only by an edge after it listened. Holding the terminal by the procedures TS 102 221 gives T = 0 (the PPS answered, the
NULL procedure byte) keeps the answer in time whatever the mount takes.

## How it is built

`ports/pico2/start.c` (pure code, built in the unit tests too): `pico2_start` runs the steps in order, `pico2_link_*`
answers and polls the contacts through `pico2_contacts`. `ports/pico2/contact.c` gives it the pins, the state machines
and the NULL procedure bytes' timer; `ports/pico2/main.c` serves the contacts from `flash_read`, `flash_program` and
`flash_erase`. The core: `urdos_t0_atr_offer` (an ATR from a description, no card), `urdos_t0_bind`,
`urdos_t0_held` and `urdos_t0_resume` (`core/src/iso_t0.c`). The crystal's start is 1 ms
(`PICO_XOSC_STARTUP_DELAY_MULTIPLIER=1`, RP2350 datasheet clause 8.2.4, page 508). The board's largest objects (the
card, the store's map, the tables of the platform, the profile and an installation, and, in the development build, the USB link's frames) are not in `.bss`, which the SDK's start clears on the ring oscillator before `main` runs, but in
`.uninitialized_data`, cleared by `main.c` once the first ATR had its chance (`zero_late`). The store's checksum runs on a table
of 256 entries (`core/src/store.c`): the same sums in fewer instructions an octet.
The core's library for the Cortex-M33 is built without position-independent code (`b_staticpic = false` in
`cross/cortex-m33.ini`): with it, every constant table of pointers (`.data.rel.ro`) is placed in `.data`, which the SDK's
start copies from the flash into RAM; without it they stay in the flash and `.data` holds only what has to be in RAM, the
code the release build runs from RAM and the variables with a value. <!-- cross/cortex-m33.ini:34 b_staticpic -->

## How it is configured

The release build (meson option `pico2_release`, CMake `URDOS_RELEASE`) has no stdio over USB and no display, waits
with WFI and keeps the contacts' code in RAM; the development build keeps the display and the USB link.

## How it is operated

Nothing to operate: a reader activates the card as any card. The development build's display shows, after each ATR, the
time from RST to its first character: `RST>ATR n us` from RST's edge, or `arm>ATR n us` from the moment the contacts were
armed when RST was already high then (the time from RST is longer by what came before the arm). The link keeps the same
figure (`pico2_link.atr_after_us`, `by_level`; `urdos_contact_rst_to_atr`), and the power bench's report carries it to the
reader (register page UX-57: octets 62 to 65 of the report, flag `80` for a time from the arm), which `bench.py` logs per
cycle beside the ATR: on the terminal's supply alone, with the display and USB unplugged, that is the only way out.
<!-- ports/pico2/start.c:145 send_atr -->

## What it changes on the card, and what it never touches

Only when the board answers. The card's ATR, its files and the workstation card do not change.

## Limits

A store whose mount is longer than a work waiting time is answered by NULL procedure bytes, which a terminal with a
timeout of its own may refuse. The three cases above give one ATR per cold start that is the description's and not the
card's. On the board with the OS update, the boot code checks the image's signature before the firmware runs, and that
time comes before the contacts are armed. A reset that comes while the store erases a sector (a recovery after a power cut, after the
first ATR) is answered when the erase is over, up to 240 ms later, and may miss its window; the terminal resets again.

The time from the board's power-up to the moment the contacts are armed is the boot ROM's, the SDK's start and the
clocks', and the start runs on the ring oscillator the boot ROM left running: 4.6 to 19.6 MHz on the chip's stepping A2,
18.4 to 96 MHz on A3 and A4 (RP2350 datasheet clause 8.3.1, page 512). The start copies `.data` from the flash, about
14 cycles an octet through the flash's interface at a third of the clock, and clears `.bss` at about 1.25 cycles an octet;
the crystal takes 1 ms; from the arm to the ATR's first character the contacts take about 1.1 ms (the clock's window of
1 ms, then 20 looks at I/O 5 us apart). With the figures of the Pico 2's firmware, expected, not measured:

| Build | `.data` | `.bss` | start, cycles | A2 | A3 and A4 |
| --- | --- | --- | --- | --- | --- |
| development | 5 424 octets | 65 640 octets | about 157 000 | 8.0 to 34 ms | 1.6 to 8.5 ms |
| release | 5 136 octets | 63 788 octets | about 150 000 | 7.7 to 33 ms | 1.6 to 8.2 ms |

To that come the boot ROM's own time and the clocks' set-up past the crystal, which are not worked out here, and, on the
board with the OS update, the check of the image's signature. The terminal gives 40 000 clock cycles from RST: 11.2 ms at
3.57 MHz, 8.0 ms at 5 MHz (TS 102 230-1 clause 5.1.5.6.1.6), counted from RST, which a terminal raises at least 400 cycles
after the clock and, after the supply, at a time of its own. The ATR is in time when the start, the crystal and the
1.1 ms, counted from the supply's rise, end within the terminal's time from the supply to RST plus 40 000 cycles; on A2
with a slow ring oscillator the start alone can take that long, and the ATR comes after the window.

## Tests

`tests/test_pico2_start.c`, on a model of the contacts with a clock of its own: the order of the steps; an RST high
before the firmware runs answered before the mount and within 40 000 cycles; an RST edge during the mount; a PPS right
after the ATR answered within 9 600 etu, `FF 00 FF` against TA1 `11` and taken against `95`; the board's own ATR with
T=1, a PPS to T=1 answered and the first block kept with its parity error marked, PPS1 `94` to `96` taken against an offer
of `96` and `96` refused against `95` (`test_pps_t1_during_start`); a header held with NULL
procedure bytes owed; RST falling and rising again; I/O low and no clock; the clock's 16-bit window; the self-test only
with VBUS and no reader; the wait for the first ATR before the mount (`test_first_atr_wait`: on the terminal's supply
with RST at 20 ms and at 150 ms, none within 200 ms, RST after the wait, on USB with no reader, on USB with the clock
running); the description's ATR against the card's, and the card's own once the card is known; the time from RST to the
ATR's first character the link keeps, from the edge, from the arm and after a warm reset (`test_rst_to_atr_time`).
`tests/test_iso_t0.c` (`test_offer_hold_resume`) holds the core's side, with the start's own take
(`urdos_t0_take_offer`), which answers a PPS from the description alone and runs no command even with a card bound;
`tests/test_store_board.c` counts the mount's reads on the board's geometry, full and after cuts, and holds that a start
writes nothing.