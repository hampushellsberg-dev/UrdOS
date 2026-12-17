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

# The Pico 2's first run

The steps that take a Pico 2 to a card that answers: first over USB, then in a reader through the paddle. Every step
that writes to the board is the owner's; nothing in the project writes to a board (`site-docs/getting-started/pico2.md`).

## What the first run needs

- The Pico 2 and a micro-USB data cable, on a port of the workstation itself. A hub that resets the device during the
  copy leaves the board in BOOTSEL with the file not taken.
- A board file whose store holds the TS.48 test profile, for the tests below.
- For the contacts: the paddle wired as `site-docs/architecture/hardware.md` gives it (I/O GP4, CLK GP1, RST GP2, each
  through 1 kOhm; the reader's VCC to VSYS through a 1N5819; VPP open), and a PC/SC reader. No modem and no card
  emulation board.

## Before the board is plugged in

1. ModemManager opens new serial ports to ask them whether they are modems. After the board is plugged in, its log
   (`journalctl -u ModemManager --since -5min`) says whether it opened the board's port; if it did, a run is not trusted
   until a rule keeps it away (a system file, the owner's).
2. `tools/check.sh` is green. It builds `build/pico2/urdos_pico2.elf` and its variants as ELF files only, holds each to
   `budget.json`, and replays the bring-up on a store of the board's geometry, `256:4096:383`.
3. The board file: `tools/urdos_build.py build <config.toml> --out <empty folder>` with `[board] target = "pico2"`
   writes `board.uf2`: the boot code, slot 0 with the signed image, slot 1 erased, the store in clear and its
   life-cycle unit (`site-docs/configuration/urdos-build.md`).

## Writing the board (the owner's step)

4. Hold BOOTSEL, plug the board in, let go: a drive appears. Copy `board.uf2` onto it. The board restarts once every
   block of the file has arrived (RP2350 datasheet 5.5.2).
5. The board then shows as USB 2E8A:0009, "Raspberry Pi" "Pico" (the SDK's serial driver, `pico_stdio_usb`), at
   `/dev/ttyACM<n>`; `ls -l /dev/serial/by-id/` gives a name that does not change between plug-ins. With a display
   attached it shows "ready, store mounted" and the result of the contacts' self-test ("loopback 256/256 PE ok" with no
   reader on the contacts).

Opening the port at 1200 baud resets the board into BOOTSEL (the SDK's default); `urdos-host` sets 115200, and nothing
else here touches the speed.

## First contact over USB

6. `build/host/urdos-host --link /dev/ttyACM<n> --stdin` with the lines `atr`, `on`, `00A40004023F00`, `00C0000000`:
   the board's ATR (`3B 97 11 ...`, TA1 `11`, class B alone), '61 xx' and the FCP of the MF. A greeting that is not
   answered ends the program with "no card answers the link".

## The tests through the real link

7. The bring-up replay and the identity test, as `check.sh` runs them through the pseudo terminal, with
   `link:/dev/ttyACM<n>` in place of `link:build/image/board`:

       python3 tests/replay/replay.py build/host/urdos-host link:/dev/ttyACM<n> tests/replay/bringup.skel \
           tests/replay/exceptions.tsv build/image/ts48.prov tests/replay/expected.tsv
       python3 tests/test_profile_identity.py build/host/urdos-host link:/dev/ttyACM<n> build/image/ts48.prov

   The replay writes to the card's files and counters as a modem does; the store on the board keeps that, as a card
   does.

## In a reader, through the paddle

8. With USB attached, the paddle into the reader. Before the first time, which edge of the paddle's cable is
   conductor 1 is found with a continuity meter, and with USB in and the paddle out of the reader the paddle's VCC line
   reads near 0 V (a line at 4 V to 5 V is a diode the wrong way round).
9. The reader's own tools ask for the ATR and a SELECT of the MF. The display shows "ATR CLK x.xx MHz" and the
   commands, or why a session ended: "RST, no CLK", "I/O low: mute" (expected when the reader starts at class C; a
   reader that follows the activation voltage rule of TS 102 221 v18.4 clause 6.2.0 comes back at class B),
   "ATR n/m stuck IOx".
10. The board takes its power from USB, so the cable stays in. On the reader's VCC alone (USB out) a board that starts
    cold mostly gives no ATR, since charging its capacitors trips the reader's current limit; that use is not supported
    (`site-docs/register/ud-32-board-supply-current.md`). The firmware above offers TA1 `11` with T=0 alone. The bench
    session also runs the firmware built with the switch, the CMake option `-DURDOS_PICO2_T1_OFFER=ON` on `ports/pico2`
    (board.h `PICO2_T1_OFFER`: TA1 `95`, T=1 offered second): first connected with the reader's default protocols,
    noting which protocol the reader took (with T=1 offered, PC/SC is expected to take T=1), then a PPS to (512,16) in
    T=0 and in T=1, and the first block after a cold T=1 start read in the reader's log. The switch becomes the default
    only after that run.

## What to note on the first run

- The time of each answer through the link, against the workstation card's: the replay's slowest rows, and GET
  IDENTITY with profiles A and B (elliptic curves on the board's CPU).
- What a flash erase costs: a command that writes, timed.
- Whether ModemManager left the port alone (step 1).
- The voltage class the reader used, and the clock the display shows.

## With the modem, in a session the owner starts

11. The chain of the rig with the card on the board: the card emulation board with its stock firmware, the YggdraSIM
    HIL bridge, the virtual reader of vpcd, and `build/host/urdos-host --link /dev/ttyACM<n> --vpcd --stay` in place of
    the workstation card.
