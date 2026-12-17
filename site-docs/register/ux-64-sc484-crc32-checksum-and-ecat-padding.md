---
title: "UX-64: The 8-octet checksum with CRC 32, and the padding of an Encrypted TLV list"
state: built
rows: [A179]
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

# UX-64: The 8-octet checksum with CRC 32, and the padding of an Encrypted TLV list

**Kind**: extension. **Decision**: coverage row A179. **Clauses**: TS 102 484 v11.2 clauses 7.3, 10.1.1 (Table 10.1) and
10.2.1 (Table 10.4); TS 102 225 v19 clauses 5.1, 5.1.2 and 5.1.3.2; TS 102 223 v18.3 clause 8.99.

## What it is

Two codings that the documents name but do not give:

- D1, the checksum of the secure channel of TS 102 484 with CRC 32. Clause 7.3 lists "CRC32 as defined in ETSI TS
  102 225" among the integrity mechanisms, and Tables 10.1 and 10.4 give the checksum 8 octets: "This is the 8 byte
  checksum". CRC 32 of TS 102 225 v19 clause 5.1.3.2 has 4. UrdOS writes the four octets of the CRC, the register's
  highest octet first, then four '00', and checks a received checksum the same way.
- D7, the padding of the Encrypted TLV list of eCAT. TS 102 223 v18.3 clause 8.99 has the COMPREHENSION-TLVs "padded
  and encrypted as defined for the encryption method used with the eCAT client". The one encryption method UrdOS takes
  is AES-128 in CBC mode (TS 102 225 v19 clause 5.1.2), whose clause gives no padding. A secured packet of TS 102 225
  v19 clause 5.1 has its padding found by a counter: "Padding octets may consist of any plaintext value", and the
  Padding Counter gives their number. The Encrypted TLV list carries no such counter. UrdOS pads with '00' to the AES
  block: '00' is never a COMPREHENSION-TLV tag, so on receipt the objects end where a tag would be '00', and every
  octet after that has to be '00'.

## Why

Both codings are the card's reading (row A179): no document fixes them. The four '00' fill the length the tables give; the '00' padding is the one a receiver can tell from the objects
without a counter. A terminal of another implementation that fills the checksum or pads otherwise is refused, and the coding is the first thing to compare with it.

## How it is built

Always built with the secure channel of TS 102 484 and with eCAT. <!-- core/src/sc484.c:591 urdos_sc484_checksum -->
<!-- core/src/ecat.c:56 urdos_ecat_encrypt -->

## How it is configured

Nothing to configure. CRC 32 is used when the terminal offers it alone in TSIM and agreed by the card
(`urdos_sc484_choose_integrity` prefers AES-128 CMAC whenever it is offered); the padding applies to every encrypted
eCAT message.

## How it is operated

The terminal's MANAGE SECURE CHANNEL sets up the Connection SA with its TSCA and TSIM (TS 102 484 v11.2 clause 7.3);
the checksum and the padding follow without a further command.

## What it changes on the card, and what it never touches

Only the octets of a secured message. Neither coding reaches the keys or the counters of the connection.

## Limits

The checksum's four trailing '00' carry no integrity of their own: with CRC 32 the integrity is that of CRC 32, which
only the encryption protects, as TS 102 484 lists it.

## Tests

`tests/test_sc484.c` `sc484_platform_channel` and `sc484_application_channel` (a Connection SA with TSIM '01', the
terminal's own CRC 32 then four '00'); `tests/test_ecat.c` `test_ecat_secured` (the client's Encrypted TLV list padded
with '00', the card's answer read up to the first '00' tag).
