---
title: "UX-36: SCP82 on the terminal's UDP channel and timers, and the card's readings where Amendment M is silent"
state: built
rows: [A495, A496, A497, A45]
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

# UX-36: SCP82 on the terminal's UDP channel and timers, and the card's readings where Amendment M is silent

**Kind**: extension. **Decision**: SCP82 kept whole. **Clauses**: GP Amendment M v1.0 clauses
3.2.1 (Table 3-2, page 9), 3.3 (page 10), 3.4 (Tables 3-3 to 3-5, pages 10 to 12), 3.7 (Table 3-6, page 13), Annex A
(pages 16 to 19); GP Amendment B v1.2 clauses 3.3.4 and 3.4.2; TS 102 223 v18.3 clauses 6.4.30 and 6.4.21; RFC 6347
clause 4.2.4; RFC 7252 clauses 4.2, 5.3.1; RFC 7959; RFC 9175.

## What it is

A security domain whose parameters name UDP in their '84' (Amendment M clause 3.7: "UDP, UICC in client mode, remote
connection") runs an SCP82 session: DTLS 1.2 with the PSK of its SCP81/SCP82 key set and CoAP over it, on Amendment B's
session (its triggers, retry policies, the RAM and RFM commands and their dispatch to the domain or to the application
'81' names). Amendment M fixes the messages; how a card carries them over the terminal's BIP and how it times them is the
card's:

- A datagram longer than one SEND DATA goes in pieces: every piece but the last with "store data in Tx buffer", the
  last with "send data immediately", so that the terminal sends the whole as one SDU (TS 102 223 v18.3 clause 6.4.30).
  RECEIVE DATA hands one datagram at a time; the DTLS client reads it whole.
- DTLS's retransmission timer (RFC 6347 clause 4.2.4) while a flight is unanswered, and CoAP's (RFC 7252 clause 4.2)
  while a Confirmable request is unanswered, run as timer 07 of TIMER MANAGEMENT, its seconds rounded up; its expiry
  sends the flight or the message again. A terminal without timers leaves the retransmissions to the server.
- The card asks for a maximum fragment length of 512 (RFC 6066 code 1; clause 3.3: "The server shall support a maximum
  fragment length negotiated down to 512 bytes") and offers DTLS 1.2 alone: the card has no DTLS 1.3, so b4 of Table 3-2
  is never claimed and an "i" that names it is not taken. A CoAP message is at most 512 octets; block-wise transfers
  (RFC 7959) carry what is longer, a response string in Block1 with the Request-Tag of RFC 9175, a command string in
  Block2 of 256 octets (SZX 4).
- Every request carries a token of its own (RFC 7252 clause 5.3.1), where Annex A shows none.
- A response code other than 2.04 ends the session ("Response Code 2.04 shall be used to indicate success of a POST
  request", clause 3.4; 2.31 continues a block-wise transfer) as an HTTP error ends Amendment B's; so do a Reset, a block out of order and an SCP82-Params that does not
  read. A CoAP exchange that times out is a breakdown of the connection (Amendment B clause 3.3.4): the Session Retry
  Policy applies and the next request carries '84' (resume).
- A body whose SCP82-Content-Type has no RAM or RFM meaning ('01', '03', the ETSI range '80' to '8F' of TS 102 267, the
  proprietary range) ends the session (Amendment B clause 3.4.2: "the session shall be closed").
- No 'AC' in the domain's parameters or the trigger is the path "/" (Table 3-3, Uri-Path: "May be empty if the path is
  "/""); an empty Location-Path segment, which has no '8C' form ("1-n"), ends the session.
- TLVs of Table 3-5 that belong to requests ('80', '83', '84') are passed over in a response.
- The PSK is the domain's key '85' of key version '40' to '4F' named by '85' of the parameters, the key set SCP81 uses
  (clause 3.1, the key type '85'; clause 3.9, "Pre-shared keys are loaded in the same way as described in [GPCS-B]"); the "i" of SCP82 is the domain's
  own '81 02 82 xx' of its install parameters, beside SCP81's.

<!-- core/src/scp81.c:1626 issue --> <!-- core/src/scp82.c:288 urdos_scp82_next_uri -->

## Why

Both CoAP bindings are kept in their entirety. Amendment M leaves the card's side of the terminal (BIP, timers) to TS
102 223 and says nothing of the readings above; the card takes them as its own choices, among them the token of every
request, each the reading that keeps Amendment B's session as it is.

## How it is built

`core/src/scp82.c` (Table 3-2's "i", the SCP82-Params codec, 'AC'), `core/src/scp82_session.c` (the DTLS client in its
PSK mode, the domain's "i"), `core/src/scp81.c` (the session: `coap_layer`, `coap_response`, `coap_over`, the
`URDOS_SCP81_RTX_ARM` step), `core/src/coap.c` (`urdos_coap_begin_scp82`, the options 8, 15, 20 and 2055),
`core/src/tls_client.c` (`urdos_tls_begin_psk`). In every build that has SCP81; no switch.

## How it is configured

By the profile: the domain's install parameters with '81 02 82 04', its key set '40' with key '85', and its '85'
parameters (DGI '0070') with '84' naming UDP and '89' with 'AC' (PE-SecurityDomain-MNO-SD-12 of the TCA test
specification v3.4 is such a domain). urdos-build has no key of its own for it.

## How it is operated

As Amendment B's session: a trigger (an SMS-PP secured packet to the domain, Amendment B clause 3.7) or the domain's own
retry; the RAS answers the first POST with commands and the session runs until a 2.04 with no Location option.

## What it changes on the card, and what it never touches

The commands of the strings change what RAM and RFM change. The session keeps nothing in the store: its state is RAM, a
power cut ends it (clause 3.6) and leaves each file as before or after its command.

## Limits

No DTLS 1.3. A response string is at most 1024 octets (URDOS_SCP81_RESPONSE_MAX, as over HTTP). The content types of TS
102 267 ('80', '81') belong to an applet's SCP8XConnection, which the card does not have (row A113).

## Tests

`tests/test_scp82.c` (`test_annex`: Annex A.1 to A.4 octet by octet; `test_nominal`, `test_targets`, `test_refusals`,
`test_retransmission`, `test_breakdown`, `test_blocks`, `test_power_cuts`); `tests/scp82_ras.py` with
`tests/scp82_probe.c` (meson `scp82 live`: a DTLS 1.2 PSK server and CoAP RAS of their own, and OpenSSL's s_server).
