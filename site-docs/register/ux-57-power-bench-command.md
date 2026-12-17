---
title: "UX-57: The power bench command, a build option for a bench on the reader's VCC"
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

# UX-57: The power bench command, a build option for a bench on the reader's VCC

**Kind**: extension. **Decision**: a build option for the bench of the Pico 2 on the reader's VCC alone, never in a release build. **Clauses**: TS 102 221 v18.4 clauses 7.2.2.3 (Tables 7.1 and 7.2), 10.1.1 (Tables 10.3 and 10.4a); GPCS v2.4 clause 11.1.4 (Tables 11-11 and 11-12).

## What it is

A proprietary command that reports what the board's supply did while the card worked, and that loads the board on
demand. It is in a build with the meson option `bench_power` (and on the Pico 2 the CMake option `URDOS_BENCH_POWER`)
and in no other: a release build has neither the command nor any of its code. With it, an unattended runner on the
workstation powers the card up and down through a PC/SC reader, asks for a report, runs a load and asks again, so that the
board is held to the reader's VCC alone, without its USB.

The command has two forms, both under one class, instruction and P1:

| CLA | INS | P1 | P2 | Case | Data | Answer |
| --- | --- | --- | --- | --- | --- | --- |
| `BE` | `BE` | `B5` | `01` | 2, Le `42` | none | the report, 66 octets, `90 00` |
| `BE` | `BE` | `B5` | `02` | 3, Lc `02` | N, the load's length in milliseconds, 1 to 2000, big-endian | `90 00` |
| `BE` | `BE` | `B5` | `03` | 2, Le `83` | none | the self-test's report ([UX-92](ux-92-self-test.md)), 131 octets, `90 00` |

Any other Le of the report gives `6C 42`, a data field `67 00`. Another Lc of the load, or an Le, gives `67 00`; N of 0 or
above 2000 gives `6A 80`. The self-test's other Le gives `6C 83`, a data field `67 00`. Another P2 gives `6A 86`. Another P1 under the class is not the bench's: the card answers it
`6E 00`, as every class it has no row for.

The report, big-endian, millivolts where it says mV:

| Octets | Field |
| --- | --- |
| 0 | format, `02` |
| 1 | flags: `01` VBUS present (the run is invalid), `02` samples lost, `04` C1 at the ADC's top, `08` brown-out count restarted, `10` simulated (the workstation), `20` no samples, `40` the last load was cut, `80` the time to the ATR counts from the contacts' arm |
| 2 to 7 | VSYS: min, mean, max (mV) |
| 8 to 13 | C1: min, mean, max (mV) |
| 14 to 17 | the number of sample pairs |
| 18 to 21 | POWMAN CHIP_RESET, as read at the start |
| 22 to 25 | POWMAN BOD |
| 26 to 27 | brown-outs counted since power-on |
| 28 to 31 | uptime (ms) |
| 32 to 35 | clk_sys (Hz) |
| 36 to 39 | commands since power-on |
| 40 to 43 | the last load's length (ms) |
| 44 to 51 | the last load's signatures, core 0 and core 1 |
| 52 to 53 | the last load's signatures that failed |
| 54 to 57 | the last load's erases and programs |
| 58 to 61 | the scratch area's erases since it was first used |
| 62 to 65 | microseconds from RST to the first character of the last ATR, 0 before any: on the Pico 2 as its start measures it ([UD-33](ud-33-atr-before-the-store.md)); with flag `80` RST was high before the contacts were armed and the time counts from the arm |

Reading a report clears the minimum, mean and maximum: the next report covers what came after it.

## Why

The card on the Pico 2 runs on the reader's VCC alone, where the board's current is what the reader gives. Whether the
board sags, browns out or makes the reader cut its supply under a card's work is found on a bench that nobody watches, and
the bench has no other way into the board than the commands a reader sends. A command of the card's own is that way.

The class lies outside every class the card's standards define. TS 102 221 v18.4 clause 10.1.1 sets b5 of the class to 0
in every coding of Tables 10.3 and 10.4a; GPCS v2.4 clause 11.1.4 has b7 b6 `00` (Table 11-11) or b7 `1` (Table 11-12)
with b5 0 but for chaining. `BE` has b7 b6 `01` and b5 1, so it is no class of either, and the card's class decoding
gives it no group. The instruction `BE` is no row of TS 102 221 Table 10.5, of TS 102 222 Table 1 or of the GP commands
the card has, and it is neither `6X` nor `9X`, which clause 7.2.2.3 (Tables 7.1 and 7.2) makes procedure and status
bytes under T = 0. ISO/IEC 7816-4 is not in the library the project cites from, so its list of instructions was not read
for `BE`; no class of it can meet this one, whose b5 no interindustry class sets.

## How it is built

The command is the core's (`core/src/bench_power.c`, `urdos/bench_power.h`), behind a port of five parts: sampling on and
off, the board's facts, a clock, the scratch area's read, erase and program, and a second core. The card hands a command
of the class, instruction and P1 to the bench before anything else it does with a command: no transaction, no mask, no
random number, no file. A card without a bench (a port that gave none, a card TERMINATED) answers the class `6E 00`.
Under T = 0 the report's P3 is Le and the load's is Lc.

Every command of the card, the bench's and the others, is counted and sampled while it runs. On the Pico 2
(`ports/pico2/bench.c`) the ADC runs free in round robin over input 0 and input 3 (RP2350 datasheet clauses 12.4.3.2
and 12.4.3.3), 2,000 conversions a second each, into a ring of 2,048 samples by DMA, read every 20 ms, after each flash
operation of a load and before a report. VSYS is input 3 at a third (Pico 2 datasheet section 5.4); C1 is input 0 on
GPIO26 through a divider by two, which the board's wiring needs before the C1 columns mean anything (the ADC's input may
not exceed IOVDD, RP2350 datasheet clause 6.1.5). The reference is the board's 3.3 V, so a VSYS read while the 3.3 V
itself sags reads high.

The board's facts are VBUS sense (GPIO24), CHIP_RESET and BOD of POWMAN (RP2350 datasheet clause 6.4, Tables 517 and
521) and a brown-out count in RAM that the start code does not clear: a power-on reset clears it, a brown-out reset
counts one, a check word that does not hold says the count restarted. The brown-out detector watches DVDD, the core's
1.1 V, not VSYS or C1: a report without HAD_BOR is not a statement that the supply held.

A load runs for N ms: core 0 erases a sector of the scratch area and programs its pages, signs once with ECDSA on
P-256, and again until the time is up; core 1 signs until the same time. The first page of each erased sector carries the
area's sequence, so that the erases go round the area across starts. The crypto library's arena takes a spin lock for
every allocation of the bench's firmware. The SDK pauses core 1 for each flash operation.

## How it is configured

`meson setup <dir> -Dbench_power=true` for the workstation; for the Pico 2 a cross build with the same option and
`-DURDOS_BENCH_POWER=ON -DURDOS_M33_BUILD=<that cross build>`, which the configure checks against each other. The Pico 2
build refuses `URDOS_OS_UPDATE` and `URDOS_EVERY_OPTION`. On the workstation `urdos-host ... --bench <spec>` sets a model
of the board: `vbus`, `bor`, `brownouts=N`, `vsys=MV`, `c1=MV` and `sag=MV` (how far both fall under a load), each
report flagged simulated.

## How it is operated

By a runner on the workstation that connects to the reader by its name, exclusively, and sends only the bench's command,
SELECT of the MF and STATUS. A cycle is a cold power-up with the ATR timed on the workstation, a report, a load of 1000
ms, a report and a pause. A report with VBUS present makes its cycle invalid. The bench measures voltage sag, brown-outs
and the reader's cut-outs. It does not measure current.

## What it changes on the card, and what it never touches

The scratch area is 64 sectors, 256 KB, at flash offset `0x200000` to `0x240000`, inside the second firmware slot. The
firmware of a build without the OS update is held to the first slot (`0x10000` to `0x148000`) by its linker script, and
the store's area (the store and the life-cycle unit) begins at `0x280000`: the scratch area begins 736 KB past the first
slot's end and ends 256 KB before the store's area. Each erase and program is held to the area by the core before it is asked and by the port again. The store,
the life-cycle unit, the files, the keys and the random seed are never written by the bench. A load of 1000 ms erases
about ten sectors; a cycle every 5 s wears a sector to 100,000 erases in some 880 hours of bench (expected, not
measured).

## Limits

The C1 columns need the divider on GPIO26. The figures are millivolts at the ADC's resolution against the 3.3 V
reference and a sample every 500 us per input: a dip shorter than that may be missed. A load stops at the next check of
the time after N ms: a signature in progress ends first, so a load runs over N by up to one signature's time. Under T = 0 the
reader's waiting time is held by the procedure byte `60` that the contact layer sends every 50 ms once a command has run
100 ms; during a sector erase the interrupts are off and no byte goes out, for the erase's time (tSE of the board's flash, 30 ms
typical and 240 ms at most), well inside the 512 ms the ring of samples holds.

## Tests

`tests/test_bench_power.c`: the coding against the card's class decoding and its tables of instructions; the conversion
of samples; the area's check at its edges and past the end of the address space; the board's memory map, every sector of
the flash walked through the same check, none of the store's or the first slot's let through; the report and its flags,
the load on a flash model that records any operation outside the area, the sequence across a start, a refused erase; in a
build with the option the command through the card and over T = 0, the card's store not written; without it, `6E 00`.
`tools/check.sh` builds the workstation's bench variant and runs these, builds the Pico 2's bench firmware as an ELF on its
own cross build, holds it to the budget and the stack gate, and fails when any other build has a symbol of the bench.
