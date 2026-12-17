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

# The USB link: urdos-host to the card on a board

For the USB route to the Pico 2. The board is written only on its owner's word.

```
modem - SIMtrace2 (stock cardem) - YggdraSIM HIL bridge - PC/SC reader of vpcd
      - urdos-host --vpcd --link <device> - USB CDC - the board: UrdOS
```

`urdos-host` stays the end of the virtual reader, exactly as without the link: it speaks the
vpcd protocol to the reader driver. With `--link` it does not run the card itself; it forwards
the four things vpcd asks of a card (power on, power off, reset, an APDU) over a byte stream to
the card on the board and hands back what comes. YggdraSIM, vpcd and the SIMtrace2 see no
difference.

## The byte stream

USB CDC on the board; for the tests on the workstation a pseudo terminal or a socket pair, so
the same two programs run without hardware. A byte stream can lose its other end (the board
is reset, the cable is pulled) and can join it mid-frame, so every frame is found again by a
start byte and checked:

| Field | Size | Content |
|---|---|---|
| start | 1 | 'A5' |
| type | 1 | below |
| sequence | 1 | the host's counter, echoed by the card in its answer |
| length | 2 | of the payload, big-endian, at most 32776 (a command APDU of extended length with its Le, `URDOS_EXT_COMMAND_MAX`) |
| payload | length | |
| check | 2 | CRC-16/CCITT-FALSE over type, sequence, length and payload |

A receiver that meets a byte that is not 'A5' where a frame starts, a length above 32776 or a
check that does not match drops what it has and looks for the next 'A5'. Nothing is ever
retried by the link itself: a command lost in transit is the terminal's to repeat, as on a
real card interface.

## Frames

| Type | Direction | Payload | Answer |
|---|---|---|---|
| '01' HELLO | host to card | none | '81' with the protocol version (1 byte, '01'), the ATR (1 byte of length, then the ATR) and the build's name |
| '02' POWER ON | host to card | none | '82' with the ATR |
| '03' POWER OFF | host to card | none | '83', empty |
| '04' RESET | host to card | none | '84' with the ATR |
| '05' APDU | host to card | the command APDU | '85' with the response data and SW1 SW2 |
| '06' SELF TEST | host to card | none: run every test; '01': the last report | '86' with the report of register page UX-92 (`urdos/selftest.h`) |
| 'FF' ERROR | card to host | one byte: '01' frame refused, '02' no power, '03' busy | ends the exchange |

One exchange at a time: the host sends a frame and waits for the answer with its sequence
number; an answer with another number (one that came too late for an earlier request) is passed
over. Power on, power off and reset are card session events: they start and end the session of
the core (`urdos_card_power_on` and friends), with the store mounted and its transaction rules
unchanged. An APDU or a reset with the card powered off is answered 'FF' '02'; a type the card
does not know, or a payload on any type but APDU and SELF TEST, 'FF' '01'. SELF TEST is served with the card
powered or not: the self-test is no command of the card session. HELLO carries the ATR so that the
host can give it to a reader before power on, as a card in the host's own process does.

The host waits 1 s for the answer to HELLO, 2 s for a power on, power off or reset, and 5 s for
an APDU, and 30 s for a self-test (`HOST_LINK_*_MS` in `ports/host/link.h`).

## When the link breaks

- The host loses the link mid-command (the board was reset or unplugged, or no answer came in
  time): it never makes up an answer. Behind the virtual reader it closes the reader's
  connection, as a card taken out does; with `--stay` it looks for the board again every
  0.3 s and comes back to the reader once the board answers HELLO. On standard input the line
  is answered `!link` and the host ends with 3.
- The card loses the link mid-command: the command runs to its end as the core runs every
  command (one store transaction, committed when the command ends), and its answer is
  dropped. A power cut of the board inside a command is the store's business, proven already.
- After the link is back the host's first frame is HELLO, then POWER ON: the card starts a new
  session, as a card does after the terminal powers it again.

## Waiting time and MORE TIME

The SIMtrace2 sends the NULL procedure byte to the modem while it waits for the host
(`card_emu_wtime_half_expired` in its `card_emu.c`), so one command may take longer on the
board than on the workstation without the modem resetting the card; how long the modem waits
in all is measured on the first run. Long work of the card's own (the IPAe) is cut into MORE
TIME slices well under 2 s.

## On the workstation

```
urdos-host (--image | --flash) <file> --serve-link [<name>]   play the board on a pseudo terminal
urdos-host --link <device> (--vpcd [host[:port]] [--stay] | --stdin)
```

`--serve-link` prints `urdos-host: link on /dev/pts/N` and, given a name, makes it a symbolic
link to that terminal (removed again when the process is stopped); `--link` opens the device,
sets it to raw mode at 115200 baud and greets the card. The speed means nothing to USB serial,
with one exception: the board's USB serial resets it into its boot loader when a host selects
1200 baud (the Pico SDK's default, `pico_usb_reset`). That is kept, as a way to update the
board without its button; nothing of UrdOS selects 1200.

## What is proven before a board exists

- The frames and the card's answers, in the unit tests (`tests/test_link.c`): the CRC's check
  value, the octets of two frames held to another implementation of the CRC, the receiver
  taking frames of every length whole and octet by octet, passing over junk, refusing a frame
  whose check or length is wrong and taking the next one; every request type, on and off.
- The same session through the link across two processes: the endpoint test with the stand-in
  for the reader driver (`--through-link`), the bring-up replay and the identity test on the
  TS.48 image (`link:<device>`), each with every answer the same as without the link.
- The board reset in the middle of a session behind the reader: the reader loses the card at
  its next command, which nobody answers, and gets it back once the board answers again.
- A board that fails in each phase of an exchange (`tests/test_link.py`): silent at the
  greeting, another version, an ATR that runs past the greeting, gone before its answer, gone
  in the middle of it, a check that does not match, an answer of another type; and a late
  answer to an earlier request, junk before an answer, a card that is off.
- The board side compiled for the RP2350 with the Pico SDK, sizes
  measured; not flashed.
