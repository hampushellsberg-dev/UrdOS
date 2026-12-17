---
title: "The workstation card"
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

# The workstation card

`urdos-host` is the card as a process (`ports/host/main.c`). It runs a card from an image or a flash file and answers
either a PC/SC virtual reader or standard input.

## Without a reader

`--stdin` reads one input per line: `on`, `off`, `reset`, `atr`, or a command APDU in hex (spaces allowed; blank lines
and lines starting with `#` are skipped). The answer to an APDU is printed as hex data followed by the status word.

    build/host/urdos-host --image build/image/ts48.img --stdin

A short session on the TS.48 image of [card images](images.md): `atr` prints the ATR; `on` powers the card;
`00A40004023F00` selects the MF asking for its FCP and is answered `61 xx`, the FCP waiting for GET RESPONSE
(`00C00000xx`); `00A40004022FE2` then `00B000000A` reads EF.ICCID; `0020000100` (VERIFY with no data) answers `63Cx`,
the tries left.

An image (`--image`) is a UICC: one profile's files and no eUICC platform. What the card writes stays in the process and
is gone when it ends. A flash file (`--flash`) has a platform (the store the profiles live in, the ISD-R, the ECASD, the
eUICC's identity), and what the card writes is in the file after every operation.

## Behind the virtual reader

    build/host/urdos-host --image build/image/ts48.img --vpcd
    build/host/urdos-host --flash build/image/ts48-383.flash --vpcd --stay

`--vpcd [host[:port]]` connects to the `vsmartcard-vpcd` driver (default `127.0.0.1:35963`), and the card is in the
reader the driver names "Virtual PCD 00 00". Select readers by name, never by index: while the driver's file
`/etc/reader.conf.d/vpcd` is in place the virtual readers come first in the list. `--stay` (last on the line) waits for
the reader to come back when a PC/SC service that ends when unused takes it along.

A modem on this chain, through YggdraSIM's HIL bridge, is a live session on the owner's rig: it runs only in a session
the owner started, the bridge is started without the modem's AT port, and the modem's radio is off (`AT+CFUN=4`) while
it holds a card with a test identity.

## Other options

| Option | What it does |
|---|---|
| `--t1` | the ATR offers T=1 and every answer is the R-APDU of TS 102 221 clause 7.3.2 ([UX-26](../register/ux-26-t1-internal-get-response.md)) |
| `--lsi` | the card is the one LSE of the LSE base (clause 7.5) |
| `--noise <file>` | 32 octets of this file in the place of the system's random source as the seed's noise |
| `--log <file>` | every power event and command with its answer, in the form `--stdin` reads |
| `--firmware <region>` | with `--flash`: the OS update region beside the store ([UX-06](../register/ux-06-os-update.md)) |
| `--link <device>` | the card on a board at the end of the USB link ([UX-01](../register/ux-01-usb-link.md)) |
| `--serve-link [<name>]` | play the board on a pseudo terminal, for tests |
| `--jc-every-native` | tests only: a LOAD links every row of the resident Java Card API as built |

Stop a background `urdos-host` by its own process number, never by name.

## The replay

`tests/replay/replay.py` is a terminal: it plays the bring-up recorded from a modem (`tests/replay/bringup.skel`)
against the card and holds every answer to the recorded class of status; every row that differs is in
`tests/replay/exceptions.tsv` with its reason.

    python3 tests/replay/replay.py build/host/urdos-host build/image/ts48.img tests/replay/bringup.skel \
        tests/replay/exceptions.tsv build/image/ts48.prov tests/replay/expected.tsv

The second argument may be an image, a flash file, or `link:<device>`.
