---
title: "UD-35: The LwM2M end-point at TAR 'B2 02 03': silent on a security error, and its command interface"
state: built
rows: [A390, A391, A392, A393, A395]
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

# UD-35: The LwM2M end-point at TAR 'B2 02 03': silent on a security error, and its command interface

**Kind**: deviation and extension. **Decision**: coverage row A390. **Clauses**: TS 102 225 v19
clause 4.1; OMA LightweightM2M Transport V1.2.2 clauses 5.3.2, 5.3.2.1.2 and 5.3.2.1.3 (V1.0.2 clauses 7.2.2, 7.2.2.2
and 7.2.2.3); OMA LightweightM2M Core V1.2.2 Appendix E.1 (resources 7 and 8) and Appendix H; GPCS v2.4 Tables 11-27
and 11-89; TS 102 221 v18.4 Table 10.16.

## What it is

The smartcard end-point of the LwM2M SMS binding: the receiving application at TAR 'B2 02 03', which takes a CoAP
request in a secured packet and hands it to the LwM2M Client, and sends the Client's CoAP messages in the card's own
Command Packets. Five points are UrdOS's:

- The deviation (A391). TS 102 225 v19 clause 4.1 rule 3: "if the Sending Entity requests a response and the Receiving
  Entity can authenticate the Sending Entity, the Receiving Entity shall create a Response Packet indicating the error
  cause". LwM2M Transport V1.2.2 clause 5.3.2: an end-point "MUST discard SMS messages not correctly protected using the
  expected parameters ... and MUST NOT respond with an error message secured using the correct parameters and keys".
  At 'B2 02 03' UrdOS follows LwM2M: a packet below the minimum security level, or whose counter is not higher (PoR
  status '02', '03' or '04'), is discarded with no Response Packet and nothing for the Client. Every other receiver
  keeps rule 3.
- The command interface (A392), which neither release gives. GET DATA '80 CA 00 05' returns the request held whole, or
  '6A 88' when none waits. STORE DATA takes the Client's message, P1 b8 marking the last block, as the TP-DA the Client
  gives and then the CoAP message. Both are taken on any ADF whose name starts with the OMA RID and the LwM2M application
  code, 'A0 00 00 04 12 00 02' (Core V1.2.2 Appendix H). One request is held: a further authenticated packet while it
  is unread is answered '93 00' before its counter moves, so that the network's retry is taken later. The card sends no
  proactive command to say a request waits.
- The tag (A393). Transport clause 5.3.2.1.2 writes data_rcv as "coap_msg ::= CoAP_TAG <coap_request_length>
  <coap_request>" and gives CoAP_TAG no value; clause 5.3.2.1.3 has the Secured Data "coded as a BER-TLV, the Tag (TBD :
  e.g. 0x05) will indicate the type (e.g. CoAP type) of that message". Both tags are '05'. A packet with another tag gives the Client nothing; its PoR status is '00'.
- The Bootstrap application (A395). Core V1.2.2 Appendix H: the files "MUST only be accessible if the Mutual
  Authentication ... has been satisfied". The gate is default-deny and holds wherever the channel's current file lies
  under the Bootstrap application's ADF: every command of TS 102 221 v18.4 Table 10.5 but SELECT, STATUS, GET RESPONSE,
  MANAGE CHANNEL, TERMINAL CAPABILITY, the toolkit's four, INITIALIZE UPDATE and STORE DATA is refused, '69 82' where
  its column of Table 10.16 has it and '69 00' otherwise, unless it comes through the application's own SCP03 session at
  level '33'. A security domain's session at '33' opens nothing. READ BINARY in the session returns at most 239 octets,
  what one protected response holds.
- The key material of the Security Object (A390). Core V1.2.2 Appendix E.1 gives resource 7 "SMS Binding Key
  Parameters" as "Opaque 6" for "the KIc, KID, SPI and TAR", which TS 102 225 codes in 1 + 1 + 2 + 3 = 7 octets, and
  resource 8 "SMS Binding Secret Key(s)" as 16, 32 or 48 octets without the split. A tool that writes them writes
  resource 7 in 7 octets in that order, and resource 8 as the KIc's key then the KID's. The keys the card uses are not
  read from those resources: they are the key sets of the security domain at 'B2 02 03', changed by PUT KEY to that
  domain and never by the Client.

## Why

The counters are kept per domain and TAR, and no firmware-level key reaches a domain's keys; the Security Object's key
material (A390) is not read for them. Silence follows LwM2M at 'B2 02 03' because the receiver there is LwM2M's
end-point, whose own document forbids the secured error answer; TS 102 225's rule stays for every other receiver.

## How it is built

Built in every build that takes a profile with a supplementary security domain at TAR 'B2 02 03'; without such a domain
there is no application. <!-- core/src/lwm2m.c:175 urdos_lwm2m_silent --> <!-- core/src/ota.c:1169 act -->
<!-- core/src/lwm2m.c:191 urdos_lwm2m_get_data --> <!-- core/src/lwm2m.c:352 urdos_lwm2m_store_data -->
<!-- core/src/lwm2m_boot.c:262 urdos_lwm2m_gate --> The tag and the values of the card's own packets are constants of
`core/src/lwm2m.h` (`URDOS_LWM2M_COAP_TAG`, `URDOS_LWM2M_SPI1` '16', `URDOS_LWM2M_SPI2` '00', TP-PID '7F', TP-DCS 'F6').

## How it is configured

By the profile: the supplementary security domain at 'B2 02 03' with its SCP80 key sets (AES) and its SCP03 key set
for the Bootstrap application, the Bootstrap application's ADF and the PKCS#15 files under it (UX-39). The card's own
Command Packets use the lowest key version whose KIc and KID are AES, with SPI1 '16' (cryptographic checksum,
ciphering, counter higher) and no PoR.

## How it is operated

The LwM2M Server sends its CoAP request in a secured SMS to TAR 'B2 02 03'; the Client reads it with GET DATA and
answers with STORE DATA, which the card sends as a Command Packet on the same key set's counter, one higher. The
Bootstrap-Server's data is read by the device after INITIALIZE UPDATE and EXTERNAL AUTHENTICATE at level '33' on the
Bootstrap application.

## What it changes on the card, and what it never touches

The request held (one, in RAM, lost with the power) and the counter of the domain's key set for 'B2 02 03' (UD-03).
It never touches another domain's keys or counters, and the Client never changes a key.

## Limits

A sender that expects TS 102 225's error Response Packet at 'B2 02 03' receives nothing and has to retry on its own
timer. A server that keeps a send counter apart from the one it sees in the card's messages is discarded after the
card's first message; a server keeps the higher of both. A request of more than 239 octets of data_rcv is not taken.
No image tool of the tree writes the LwM2M Security Object.

## Tests

`tests/test_lwm2m.c`: `test_lwm2m_silent` (a replayed counter and a packet below the minimum security level: no
Response Packet, nothing for GET DATA; another tag, '06': nothing for the Client), `test_lwm2m_request`,
`test_lwm2m_busy`, `test_lwm2m_send`, `test_lwm2m_send_refused`, `test_lwm2m_uicc_application`, `test_lwm2m_bootstrap`,
`test_lwm2m_bootstrap_t0`, `test_lwm2m_gate_rows` (every row of Table 10.5 against its column of Table 10.16),
`test_lwm2m_gate_elsewhere`, `test_lwm2m_own_keys`; `tests/lwm2m_reference.py` (the packets); `tests/test_ota.c`
unchanged for every other receiver.
