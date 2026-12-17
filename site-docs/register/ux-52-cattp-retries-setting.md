---
title: "UX-52: The BIP agent's maximum of CAT_TP retries, a build setting, and the identification data whole"
state: built
rows: [A175]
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

# UX-52: The BIP agent's maximum of CAT_TP retries, a build setting, and the identification data whole

**Kind**: extension. **Clauses**: ETSI TS 102 127 V15.0.0 clauses 5.3.2.4 (page 20), 5.4.3.1
(Figure 36, page 46), 5.5 (page 47); ETSI TS 102 226 v19 clauses 9.2.2 and 9.2.4 (pages 38 and 39).

## What it is

Clause 5.3.2.4: "The maximum value of retries shall be configurable and it shall require at least one retry." The
clause names neither the place nor the value. The maximum of retries of the BIP agent's CAT_TP links is a setting of the
agent, made when the card is built: `URDOS_BIP_CATTP_RETRIES`, default 3, from 1 to 255. A SYN, NUL or data PDU that is
not acknowledged is sent once and then that many times again; the next timeout sends an RST with reason '05' (Figure
36). <!-- core/include/urdos/bip.h:371 URDOS_BIP_CATTP_RETRIES --> <!-- core/src/cattp_link.c:49 LINK_RETRIES -->

Clause 5.5: "It is up to the application to specify the syntax and semantics of the identification data." The engine
passes them through untouched: the SYN carries the application's identification data as given, up to the 232 octets
that a header length of 'FF' leaves, and the identification data of the peer's SYN or SYN/ACK are kept whole in the
connection record for the application (`urdos_cattp_peer_identification`). The BIP agent puts a PUSH's identification
data into its SYN whole (TS 102 226 v19 clause 9.2.2); data the SYN cannot carry make no SYN and the PUSH answers '01',
SYN sent failed. A PUSH object longer than 255 octets is refused as bad data, never cut.
<!-- core/src/cattp.c:801 keep_peer_ident --> <!-- core/src/cattp_link.c:233 set_ident -->

## Why

"the maximum of retries is a setting of the BIP agent with at least one retry (clause 5.3.2.4) and the default it has; the
identification data are the application's (p047) and are passed to it untouched". The profile's catTpParameters carry the SDU
and PDU sizes only, so the value cannot come from a profile; three retries is the agent's default.

## How it is built

`core/include/urdos/bip.h` holds the setting with its default and refuses at compile time a value below 1 or above 255;
`core/src/cattp_link.c` gives it to every link the agent starts, and `urdos_cattp_init` refuses a record with no retry.
`core/src/cattp.c` keeps the peer's identification in the connection record until the record is deallocated.
<!-- core/src/cattp.c:391 urdos_cattp_init -->

## How it is configured

The meson option `cattp_retries` (1 to 255, default 3) of the build, which the Pico 2 firmware's core library takes from
its cross build. <!-- meson.build:64 cattp_retries -->

## How it is operated

Nobody operates it: the terminal, a PUSH, an OTA command or a profile cannot read or change it.

## What it changes on the card, and what it never touches

It sets how long the agent keeps a link whose remote entity does not answer. It never touches the PDU and SDU sizes of
a link, the retransmission timer or the CLOSE-WAIT time, or any other application's use of the channels.

## Limits

One value for every link of a build; an image cannot change it.

## Tests

`tests/test_bip_channels.c` `test_push_retries_and_identification` (the link takes the setting; the SYN sent once and
then the setting's count again, then RST '05'; identification data of 200 and 232 octets whole in every SYN, 233 make no
SYN, a Channel data object of 256 octets refused and one of 255 kept); `tests/cattp_peer.py` rows "the maximum of
retries at least one; sizes", "retries 1 and 3: sent again that many times, then RST reason 05", "LISTEN: the SYN's
identification data kept whole for the application" and "the SYN's identification whole or the Open refused; the
SYN/ACK's kept".
