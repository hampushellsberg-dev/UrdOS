---
title: "UX-15: Store format 3: a 64-bit page checksum"
state: built
rows: [A403, A699]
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

# UX-15: Store format 3: a 64-bit page checksum

**Kind**: extension. **Clauses**: none (the store's own format).

## What it is

Every page of the store carries a checksum of eight octets, a CRC-64, in place of the four octets of CRC-32 that formats 1
and 2 carry. A page that a power cut stopped in its program holds its checksum by chance once in 2^64 such cuts, not once
in 2^32, and with a tag such a page is what the card counts as a forgery toward its termination (UX-05). A store is made
in format 3; a flash that holds no page of format 3 is mounted in the format before it and stays in it.

## Why

Coverage row A403: with CRC-32 a power cut in a program could be counted as a forgery once in 2^32 cuts, and the count ends
the card (UX-05). The consequence for an older firmware is accepted.

## How it is built

`core/src/store.c` and `core/include/urdos/store.h`. <!-- core/src/store.c:221 urdos_crc64 --> A page's header is 12 octets, the tag when the store has one (8
octets), and the checksum (8 octets): `URDOS_STORE_HEADER_V3` and `URDOS_STORE_HEADER_V3_TAGGED`, four octets more a page
than formats 1 and 2. The checksum is `urdos_crc64`: the CRC-64 of the .xz format, ECMA-182's polynomial reflected
(`C96C5795D7870F42`), start value and final XOR all ones, written big-endian. Formats 1 (no tag) and 2 (a tag) keep their
CRC-32. A store is made in format 3 by `urdos_store_format`; no port makes another, and no build switch turns format 3 off.

## How it is configured

Nothing in `urdos-build`: the store the builder writes is format 3. `urdos-mkimage --flash <page>:<erase unit>:<units>[:clear][:legacy]`
takes the suffix `:legacy`, which makes the store in format 1 (`urdos_store_format_version`), for the card of a recording made before format 3 (see Limits). The geometry's page size is the physical page; the logical
page the file systems are cut in is four octets shorter than in format 1 or 2.

## How it is operated

Nothing is operated. At mount, a store of format 3 is taken when a page of format 3 holds its checksum; where none does, the
store of the version before it (1 in clear, 2 with a tag) is taken, read and written in its own format, until it is
formatted again (a factory reset or a new image). A page of format 3 that does not belong (another store's) makes the
flash no store of the version before.

Format 3 is the store's first public format and is kept across firmware updates: every later build mounts a store
that format 3 made, reads it and writes on in it, so an update that retains the profiles keeps them. A build whose
store makes another version declares its migration from format 3 (`URDOS_STORE_MIGRATES_FROM_3` beside
`URDOS_STORE_VERSION` in `core/include/urdos/store.h`) and keeps reading the frozen images of `tests/data/store-v3`.

## What it changes on the card, and what it never touches

The header of every page, and the room: the logical page is four octets shorter, so the room the card reports in
EUICCInfo2 is smaller (the Pico 2's figure is on [the board in figures](../reference/board-figures.md)). It never touches the content a file system keeps in a page,
the tag's algorithm (UX-02) or the boot area.

## Limits

An older firmware on a store that format 3 made: a firmware without format 3 that meets a store formatted in format 3, after a factory reset or a new image, answers a format error (`URDOS_STORE_ERR_FORMAT`); the Pico 2 then starts a card
without files and erases nothing. Flashing a firmware with format 3 mounts the store again. A store of format 1 or 2 is read by both firmwares, because neither formats it. This is in the OS update's rollback notes (UX-06).

The recorded download in `tests/replay` was made on a store of format 1; a store of format 3 in clear has units of 236 octets where the recording holds 240, so the replay's card is made with `:legacy`.

The counter in the chip's OTP against a rollback of the whole store belongs to sealing (UX-02).

## Tests

`tests/test_store.c` (the CRC-64 check value and its split forms; `test_legacy`, a store started in each format and written
on; the power-cut suite `test_power_cuts` on all three geometries, a cut at every flash operation and a second cut);
`tests/store_tag_reference.py` (a second implementation of the CRC-64 held to Python's lzma); `tests/test_download_replay.py`;
`tests/test_store_v3.c` (meson test `store v3 frozen`: the frozen images of `tests/data/store-v3`, one on each geometry
of the power-cut suite ciphered and tagged and one on the Pico 2's in clear, each checked by its SHA-256, mounted without
a write, read back whole and by value, and written on with a cut at every flash operation; the logical pages the Pico 2
counts on its store at every start, 3039, held as well; a build of another format without a migration from format 3
fails it); `tools/store_v3_images.py` remakes the images and refuses when format 3's
layout changed in the source.
