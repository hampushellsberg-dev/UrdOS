---
title: "UX-62: The eIM's channel: the DNS servers asked of the terminal, and kept for one card session"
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

# UX-62: The eIM's channel: the DNS servers asked of the terminal, and kept for one card session

**Kind**: extension (a choice the clause leaves to the card). **Decision**: the IPAe opens its own channels; asking once in each card session is the
card's own choice. **Clauses**: TS 102 223 v18.3 clauses 6.6.27.2 (page 91), 6.8.31, 8.104; RFC 2818 section 3.1.

## What it is

TS 102 223 v18.3 clause 6.6.27.2: "If the terminal indicates in its terminal profile that it supports DNS server address
request, the UICC may request the terminal to return the DNS server address(es) related to the channel in the terminal
response to an OPEN CHANNEL". The clause leaves open when the card asks and how long it keeps what it is given.

When an attempt of the IPAe has an eIM named by a host name rather than an IPv4 address, and the card holds no DNS
server for the card session yet, the IPAe sends an OPEN CHANNEL that asks for them: the packet data service bearer, its
buffer size, no transport level and no destination (the clause's "shall not be present"). It does so only when the
terminal profile offers DNS server address request (byte 33 bit 1) and the bearer. The IPAe takes the first two IPv4
addresses of the terminal response (clause 8.104) and sends its DNS query to the first, then to the second, over UDP port
53; it never sends one to an address of its own.

The addresses are kept in RAM for the card session alone. A later attempt in the same session uses them without asking
again; a reset, a change of profiles or a TERMINAL PROFILE sent again ends the session, and the next one asks anew. A
terminal that gave none is not asked a second time in that session: the attempt ends with the reason "no DNS server".
Nothing of it is written to the store.

The eIM's certificate is then held to the name the channel was opened to as RFC 2818 section 3.1 says: the dNSName of the
subjectAltName when there is one, the Common Name otherwise.
<!-- core/src/bip.c:108 urdos_cat_open_channel_dns --> <!-- core/src/ipae.c:856 the DNS step --> <!-- core/src/ipae.c:2050 take_dns_servers --> <!-- core/src/toolkit.c:107 urdos_ipae_clear --> <!-- core/src/ipae.c:885 RFC 2818 -->

## Why

The IPAe opens its own channels, and it takes the DNS servers from the OPEN CHANNEL that asks the terminal for them (TS
102 223 v18.3 clause 6.6.27.2). That they are asked again in each card session and kept in RAM only, not across a reset,
is the card's own choice. Each place where a reference card answers otherwise is logged to its clause, a choice with its
page here.

## How it is built

`core/src/bip.c`: `urdos_cat_open_channel_dns`; `core/src/ipae.c`: the DNS steps of an attempt and `take_dns_servers`;
`core/include/urdos/ipae.h`: `URDOS_IPAE_DNS_SERVERS` (2) and `URDOS_IPAE_DNS_PORT` (53). In every build with the IPAe.

## How it is configured

Nothing is configured. An eIM configured by an IPv4 address needs no DNS server.

## How it is operated

By the IPAe, on its timers ([UX-04](ux-04-ipae-timers.md)); the terminal answers the OPEN CHANNEL.

## What it changes on the card, and what it never touches

The IPAe's RAM for the session. No file, no platform item.

## Limits

IPv6 DNS servers are not used. A terminal whose DNS servers change within one card session is not asked again until the
session ends.

## Tests

`tests/test_negative_ipae.c`: `test_dns_from_the_terminal` (none given: asked once in the card session, no channel opened
by the later attempts, reason "no DNS server"; given but silent: every UDP channel goes to one of them, none elsewhere).
