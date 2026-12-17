---
title: "UD-09: SCP82: a DTLS handshake no server answers is a connection failure, and a response without SCP82-Params is read"
state: built
rows: [A496, A497, A567]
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



# UD-09: SCP82: a DTLS handshake no server answers is a connection failure, and a response without SCP82-Params is read

**Kind**: deviation. **Decision**: the card's own choices for these two readings. **Clauses**: GP
Amendment B v1.2 clauses 3.3.1.1 and 3.3.1.2; GP Amendment M v1.0 clause 3.4 (page 10), clause 3.5 (page 12), Annex A.1
and A.2 (pages 16 and 17).

## What it is

Amendment B clause 3.3.1.1: "a failure of the underlying TLS session shall always be considered a fatal error", with no
retry; Amendment M clause 3.5 makes "The retry policy for CoAP/DTLS ... identical". Over UDP the OPEN CHANNEL reaches no
server, so a RAS that is not there is seen only as a DTLS handshake that times out (RFC 6347 clause 4.2.4). The card
takes that timeout, before the session is open, as Amendment B's connection failure: the RAS IP Retry Policy ('8A')
applies. Every other failure of the DTLS session (an alert, a record that does not verify, a suite or version refused)
stays fatal.

Amendment M clause 3.4: SCP82-Params "shall occur once in each SCP82 CoAP request or response (even if empty)". The
card writes it in every request. It reads a response without it as one with every default (no target, RAM, no next
URI), because Annex A.1's and A.2's last responses ("6044 0002") carry no option at all. A response with it twice is
rejected (RFC 7252 clause 5.4.5).

## Why

Without the first reading a card whose RAS is down for a moment would never retry over UDP, where over TCP it would.
The second follows the document's own examples (coverage row A567).

## How it is built

`core/src/scp81.c` (`run_session`, the case of a DTLS timeout before the session is open; `coap_response`, the absent
option). No switch.

## How it is configured

The RAS IP Retry Policy of the domain's parameters ('8A' in '84' or the trigger), as for SCP81.

## How it is operated

Nothing of its own.

## What it changes on the card, and what it never touches

Only whether a handshake no one answers is retried, and that a final 2.04 without the option ends the session. A DTLS
session that fails after a server answered is never retried.

## Limits

A server that drops every handshake flight on purpose is retried as often as the policy says.

## Tests

`tests/test_scp82.c` (`test_retransmission`: no server, one connection with no policy and three with '8A' of two
retries; `test_annex`: A.1's last response; `test_refusals`); `tests/scp82_ras.py` (`wrong_psk`: a fatal end, no retry).
