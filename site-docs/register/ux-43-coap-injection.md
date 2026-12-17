---
title: "UX-43: eIM Package Injection over CoAP: the IPAe opens the association and serves the eIM's requests"
state: built
rows: [A404]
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

# UX-43: eIM Package Injection over CoAP: the IPAe opens the association and serves the eIM's requests

**Kind**: extension. **Decision**: coverage row A404; the role and the association's end are the card's own choice. **Clauses**: SGP.32 v1.3 clauses 3.1.1.2 (pages 47
and 48), 3.1.2.2 (page 50), 2.6.3.2, 4.1 (page 106), 4.2 (page 107), 5.14.4 (page 166), 6.2 (pages 178 and 179); TS 102
223 v18.3 clauses 6.4.27, 6.4.29, 6.4.30, 8.59; RFC 7252 clauses 4.2, 4.4, 4.5, 5.2.1, 5.2.2, 5.4.1; RFC 7959 clauses 2.2
to 2.5, 2.9.3; RFC 9175 clauses 2.3, 3.3.

## What it is

The IPAe declares ipaInjectCoaps in ipaSupportedProtocols (clause 4.1: "eIM Package injection (see section 3.1.1.2)
using CoAP/DTLS over UDP as described in section 3.1.2.2"). An eIM whose entry has eimInjectCoaps and neither retrieval
protocol and without eimInjectHttps (clause 4.2; an eIM that injects over HTTPS too is reached by the listening IPAe
over HTTPS) is reached so:

- The IPAe's attempt opens a UDP channel in client mode to the eIM (port 5684 when the entry names none) and runs the
  DTLS 1.2 handshake as the client, the eIM's certificate held to the entry's trustedPublicKeyDataTls as for retrieval
  (clause 3.1.2.2: "only the eIM is authenticated by the IPA"; clause 2.6.3.2).
- On that association the IPAe is the CoAP server: the eIM sends Confirmable or Non-confirmable POSTs to
  /gsma/rsp2/asn1 whose payload is a TransferEimPackageRequest, and the IPAe answers each with 2.04 and the
  TransferEimPackageResponse (clause 5.14.4, "Function Provider Entity: IPA"), piggybacked in the ACK of a Confirmable
  request or as a Non-confirmable response. Several calls may follow one another on the association.
- The first request of an association is answered 4.01 with an Echo of 8 random octets (RFC 9175 clause 2.3, clause
  6.2: "The CoAP Echo Option SHALL be used"); a request with that Echo makes the association fresh, and later requests
  need no Echo.
- A request longer than one message comes in Block1 blocks with a Request-Tag; the IPAe takes blocks of up to 256
  octets (SZX 4), asks for that size in its 2.31 Continue, and collects up to 2048 octets. A response longer than 128
  octets (SZX 3), or than the size the eIM's request asks for, goes in Block2 blocks, Size2 on the first.
- The association ends when the eIM sends close_notify, or when no request comes within the IPAe's wait (30 seconds)
  while none is under way: the IPAe then sends close_notify and closes the channel, and the attempt counts as served.
- An attempt to such an eIM counts as a retrieval for the Profile Rollback of clause 3.3.1 step 10: the eIM reached or
  not, as when the IPAe polls it.
- An eUICC Package of PSMOs is answered with its Notifications: when Notifications are pending after it, the response is
  ePRAndNotifications, the signed eUICC Package Result and the PendingNotificationList (clause 3.3.1 steps 9 and 10,
  clause 5.14.4), each Notification in compact form when the IPA Capability minimizeEsipaBytes is set. Injected, the IPAe
  has no call of its own to the eIM, so this is the means the step 17 NOTE leaves it ("either together with eUICC Package
  Results in step 10, or using ES9+.HandleNotification or ESipa.HandleNotification in step 17"). A list longer than the
  ISD-R's response of 2048 octets goes in part, the oldest Notifications that fit beside the result; the rest go with the
  next answer once the eIM has acknowledged these (UD-21). A package of eCOs is answered with its result alone. The eIM's EimAcknowledgements in the
  next call remove what it names, results and Notifications alike (steps 13, 15, 16). The same holds for HTTPS injection.
- A switching package (enable, disable, a rollback) ends the association at its REFRESH with nothing answered; its
  result and Notifications are kept, and the next association gives them to an IpaEuiccDataRequest of 'A0' and 'A2'.
- The IPAe's DTLS session is resumed at the next association with the same eIM (UX-48).

## Why

TS 102 223 v18.3 has no UDP server mode for the UICC (clause 8.59, page 181: UDP is "'01': UDP, UICC in client mode,
remote connection" or the local '04'; the one server mode is "'03': TCP, UICC in server mode"), and clause 3.1.1.2
leaves the transfer open ("It is implementation specific how this package is transferred from the eIM to the IPA using
the underlying transport protocol"). The IPAe therefore opens the association, as it does for HTTPS injection on a
connection the terminal accepted, and the direction of the CoAP exchange is the one ESipa.TransferEimPackage has.

## How it is built

`core/src/coap_server.c` (`urdos/coap_server.h`: the server's message handling, the refusals of a table, block-wise
transfer in both directions, Echo, duplicate detection by Message ID, a separate response with its retransmission, which
the IPAe does not use), `core/src/ipae.c` (`server_slice`, `inject_piece`, the end of an idle association),
`core/src/esipa.c` (`esipa_inject_coap`, `inject_run` shared with the HTTPS injection, the target's eimInjectCoaps,
`with_notifications` for ePRAndNotifications). In every build that has the IPAe; no switch.

## How it is configured

By the eIM's entry (AddInitialEim or an addEim eCO): eimSupportedProtocol with eimInjectCoaps(3) and without
eimRetrieveHttps(0) and eimRetrieveCoaps(1), an eimFqdn with an optional port, and trustedPublicKeyDataTls.

## How it is operated

The IPAe's attempts run as for retrieval (its poll timer, its triggers); each opens the association and waits for the
eIM's requests. What the eIM sends is the HTTPS injection's (clause 6.2 after 6.1.1).

## What it changes on the card, and what it never touches

What the injected eUICC Packages change, as when they are retrieved (the eUICC's own transaction for each package, its
result kept for the eIM). The association's state is RAM; a power cut ends it, and a package is there whole or not at all.
The terminal's channels other than the attempt's are not touched.

## Limits

One association at a time, opened by the IPAe; the eIM cannot reach the card between attempts. No DTLS 1.3. A request
body is at most 2048 octets, a message the IPAe reads at most 384; so is a response, and the Notifications go in as many
answers as they need (an OtherSignedNotification with its two certificates is some 1280 octets: one goes with a result,
two do not; UD-21). A ProfileDownloadTriggerRequest is answered
undefinedError (UD-15); so is the trigger of an indirect download, as over HTTPS injection.

## Tests

`tests/test_coap_server.c` (the server alone, messages written and read by the test's own codec);
`tests/test_esipa_coap_inject.c` (the ESipa seam: the target, the signed package in pieces, the calls out of turn, the
rotation over two entries, a switching package, and the power cut at each flash operation of the package in three
styles); `tests/test_ipae_coap_inject.py` with `tests/coap_inject_peer.py` and `tests/dtls_peer.py` (end to end through
urdos-host: 24 cases, among them Block1, Block2, Echo, a body past the reader, the eIM's close_notify, a certificate of
another key; notify-delete, notify-switch, notify-pir, notify-eco and notify-full: the signed result and the Notifications
verified with PK.EUICC.ECDSA, acknowledged and gone, across the REFRESH of an enable, beside an eCO package, and past the
ISD-R's response; and the resume-* cases of UX-48).
