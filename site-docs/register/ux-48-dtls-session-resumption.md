---
title: "UX-48: The IPAe resumes its DTLS session with an eIM: one session, a day, a ticket that fits a datagram"
state: in part
rows: [A404, A75, A671]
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


# UX-48: The IPAe resumes its DTLS session with an eIM: one session, a day, a ticket that fits a datagram

**Kind**: extension. **Decision**: session IDs and tickets, one session, a 24-hour window, tickets of at most 36 octets.
**Clauses**: SGP.32 v1.3 clause 3.1.2.2 (page 50); RFC 5246 clauses 7.2.2, 7.3, 7.4.1.2 and Appendix F.1.4; RFC 5077
clauses 3.2 to 3.4; RFC 6347 clauses 4.2.1, 4.2.3; RFC 7627 clause 5.3.

## What it is

Clause 3.1.2.2 (page 50): "If DTLS 1.2 is used, IPA SHOULD implement both and eIM SHOULD implement at least one of the
following session resumption methods: The Session Identifiers as defined in RFC 5246 [8], or The Session Tickets as
defined in RFC 5077 [20]". The IPAe's DTLS client (ESipa over CoAP, retrieval
and injection alike) does both, and the clause leaves open which session it keeps and for how long; the card's answers:

- One session is kept, the last one opened with an eIM over CoAP: its session ID or ticket, its suite and master
  secret, and whether its master secret was an extended one (RFC 7627). It is offered by the next association with the
  same eIM (the same port, host and TLS trust of the entry), within 24 hours of the time it was opened by the terminal's
  clock (RFC 5246 Appendix F.1.4: "An upper limit of 24 hours is suggested for session ID lifetimes"). Without the
  terminal's time nothing is kept or offered; after a clock that went back the session kept is not offered.
- Every ClientHello of the IPAe over CoAP carries the SessionTicket extension (RFC 5077 clause 3.2), empty when no ticket
  is offered. A ticket is kept only when the ClientHello that carries it fits one datagram of 240 octets (the SEND DATA
  of the IPAe's channel) with room for a cookie of 32 octets: a ticket of at most 36 octets. A longer ticket replaces the
  session ID (RFC 5077 clause 3.4, as the library does), so the next association makes a full handshake.
- A server that takes the session answers with the abbreviated handshake (RFC 5246 clause 7.3): no Certificate comes and
  none is checked again; the chain was held to the entry's trust when the session was made. An abbreviated ServerHello
  whose extended_master_secret differs from the session's is refused with handshake_failure (RFC 7627 clause 5.3).
- The session is forgotten when an attempt ends for its TLS (a fatal alert received or sent, the certificate refused,
  the handshake failed; RFC 5246 clause 7.2.2: "any connection terminated with a fatal alert MUST NOT be resumed"), but
  not for a DTLS timeout, a lost link or an ESipa failure on an association closed in order; it is replaced by the next
  session opened with any eIM.
- It is RAM only: kept over a warm reset and over the REFRESH and TERMINAL PROFILE of a new CAT session (the session of
  an injected switching package resumes after its REFRESH), lost at power-off and power-on, wiped there and whenever it is
  forgotten.

## Why

A resumed association needs no elliptic curve work on the card: 18 steps of the client and no slice of curve work
against 42 to 56 steps with 13 slices for a full handshake (tests/test_dtls_live.py), and three datagrams less in each
direction over a constrained bearer. The bound on the ticket follows from servers that read a ClientHello before they
keep any state for the client (OpenSSL's DTLSv1_listen, Mbed TLS's server): they take no ClientHello in fragments, and a
resumption whose ClientHello is fragmented would fail every attempt without an alert, which does not forget the session.

## How it is built

`core/src/tls_client.c` (`urdos_tls_offer`, `urdos_tls_keep`, `urdos_tls_resumed`; the check of the abbreviated
ServerHello in `handshake_step`), `core/crypto/urdos_mbedtls_config.h` (MBEDTLS_SSL_SESSION_TICKETS, the client's side of
RFC 5077 only; the extension is turned off on every other session: HTTPS, the SM-DP+'s, SCP81, SCP82), `core/src/ipae.c`
(`resume_offer`, `resume_keep`, `resume_after`), `card->ipae_resume` (`urdos/ipae.h`, URDOS_IPAE_RESUME_SECONDS,
URDOS_IPAE_TICKET_MAX). In every build that has the IPAe; no switch. RAM: 332 octets for the kept session; the card's
state grows by 352 octets on the Cortex-M33 with the 8 octets each TLS session's handle gains (the library's
configuration).

## How it is configured

Not configurable. The eIM decides whether a session is resumed: by keeping session IDs, or by issuing tickets of at most
36 octets.

## How it is operated

Nothing to do: the IPAe offers the session at its next association with the eIM.

## What it changes on the card, and what it never touches

RAM only (`card->ipae_resume`); the store is never written for it. The TLS sessions of HTTPS, of the SM-DP+ and of the
OTA protocols offer no ticket and keep no session.

## Limits

One session for one eIM; a card with two eIMs over CoAP resumes only with the one it reached last. Tickets longer than 36
octets are not kept, and since the ClientHello always offers a ticket, a server that issues longer ones (OpenSSL's
s_server issues some 200 octets) replaces the session ID with its ticket: such a server is never resumed with, by session
ID or by ticket, and makes a full handshake every time. A session is no longer than 24 hours by the terminal's clock, and
needs it.

## Tests

`tests/test_tls_resume.c` (the calls the client refuses, the ClientHello with and without the extension, SCP81's and
SCP82's ClientHellos without it);
`tests/test_dtls_live.py` (against OpenSSL's s_server, its session cache and its tickets, and tests/dtls_peer.py: session
ID, ticket, Connection ID, a session refused or unknown, extended_master_secret flipped, the abbreviated Finished wrong,
a ticket past the room, kept forms bent field by field); `tests/test_ipae_coap_inject.py` (through urdos-host: resume-id,
resume-ticket, resume-ticket-long, resume-23h, resume-expired, resume-back, resume-trust, resume-alert, resume-timeout,
and notify-switch across a REFRESH).
