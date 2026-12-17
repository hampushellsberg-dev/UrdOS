---
title: "UX-49: Formatted and linked messages for toolkit applets: the card's choices"
state: in part
rows: [A157, A210, A235, A237]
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

# UX-49: Formatted and linked messages for toolkit applets: the card's choices

**Kind**: extension (each behaviour fills a place the clauses leave to the implementation).
card's choices; a stored packet's REPLY_BUSY a plain return). **Clauses**: 3GPP TS 31.130 v19.2.0 clauses 6.1.1 and
6.2 (EVENT_FORMATTED_SMS_PP_ENV, EVENT_FORMATTED_SMS_PP_UPD, EVENT_UNFORMATTED_SMS_PP_ENV, EVENT_UNFORMATTED_SMS_PP_UPD,
EVENT_FORMATTED_SMS_CB, EVENT_UNFORMATTED_SMS_CB, EVENT_FORMATTED_USSD; pages 10 to 13) and Table 2 (page 16); ETSI TS 102 241
v18.1 clause 6.1.1 (REPLY_BUSY); 3GPP TS 31.115 v19.0.0 clauses 4.3, 5 and 6 and Annex A; 3GPP TS 31.111 v19.4 clause
7.1.1.1; ETSI TS 102 225 v19 clause 5.1.

## What it is

The card hands a toolkit applet a message whole: a Command Packet to the TAR of its UICC toolkit parameters, received in
one or several short messages (an SMS-PP download or a message the terminal stores in EF SMS), Cell Broadcast pages or
USSD Messages, and an unformatted message of several short messages or pages. Where the clauses leave the choice to the
card:

1. The SMS TPDU of a short message whose user data passes 255 octets has TP-UDL 'FF' (clause 6.2: "with TP-UDL field
   coded on one octet"); the length of the SMS TPDU object is the true one ('82' and two octets, ETSI TS 101 220 v19
   Table 7.6), and getShortMessageLength gives the true length. A Command Packet for an applet is given as the clause
   says: deciphered, with the UDH '02 70 00' of one short message, CPL and PCNTR as for the packet without its padding.
2. The status word an applet gives a Command Packet over SMS-PP download ('6F XX' of clause 6.1.1, '93 00' of TS 102 241
   v18.1 clause 6.1.1) is the ENVELOPE's, and no Response Packet is sent. After '6F XX' the counter of the packet stays
   taken; after '93 00' the counter is as it was before the packet, so that the terminal's retry of the same message
   (TS 31.111 v19.4 clause 7.1.1.1) is taken. The counter of a packet for a toolkit applet is written after the applet
   ran, in the same command; a write the store refuses there leaves nothing of the command (the applet's writes with
   it). An applet that ends with another exception has its Response Packet with no additional data. Over USSD the
   applet's '93 00' is passed on the same way and its '6F XX' is not (clause 6.1.1 names EVENT_FORMATTED_SMS_PP_ENV).
3. A Command Packet stored in EF SMS by UPDATE RECORD goes to the applet of its TAR alone: no Response Packet is sent
   (Table 2 gives that event no EnvelopeResponseHandler, and the terminal sent no RP-ACK of it), and no other receiver of
   the card (RFM, RAM, a domain) takes it. Its counter is taken in a transaction of the card's own after the UPDATE
   RECORD; a power cut between the two leaves the record written and the counter where it was. The applet's REPLY_BUSY
   is not passed on (Table 2 allows none for EVENT_FORMATTED_SMS_PP_UPD): it is a plain return, the counter is written,
   and the same packet written again is refused, since nothing retries a stored message.
4. A concatenated message is linked in the card's one slot of concatenated segments (up to 5 short messages or pages,
   670 octets), keyed by the bearer (SMS-PP download, EF SMS, Cell Broadcast, USSD), its origin and its reference: the
   short message's TP-OA and reference, a Cell Broadcast message's Message Identifier and serial number, the USSD CCF's
   reference. A segment of another message while one is held replaces it, whatever the two messages are. An unformatted
   message is linked only while an applet is registered to its event; otherwise its segments are dropped. An unformatted
   Cell Broadcast message keeps its pages in a place of its own, up to 8 pages (TS 23.041 v19.4 clause 9.4.1.2.4 allows
   15): as many as the list of an event's EnvelopeHandler holds, 742 octets, with the Device Identities, the page tag and
   its length and the last page's header before 8 pages of 82 octets. A message of 9 to 15 pages is not taken, as a
   message of more segments than the slot holds; a Command Packet over Cell Broadcast stays within the slot's 5 pages.
5. A linked unformatted short message is given with the first octet of the last short message with TP-UDHI clear: no
   element of the user data headers is kept (clause 6.2 names only the concatenation control headers). The SMS TPDU of a
   message stored over several records gives the number and status of the last record.
6. A linked Cell Broadcast message is one Cell Broadcast page object: the last page's header and the pages' contents in
   the order of their numbers, the padding of each page kept. A linked USSD message is one USSD string object: the last
   USSD Message's DCS, PFI and CCF, the CPI '03', then the whole.

## Why

Clause 6.2 fixes what the applet reads and leaves the coding of a length past one octet, the store of the segments and
the counter under an applet's refusal to the card. Not writing the counter after '93 00' keeps the terminal's retry from
being refused as a replay; writing it after '6F XX' keeps a packet the applet refused from being run twice. The retry of a
concatenated message is its last segment alone, so the others stay in the slot after '93 00'.

## How it is built

`core/src/ota.c`: `applet_process` builds the applet's list for each bearer and calls `urdos_usat_trigger_tar`; `act`
passes an applet's '6F XX' or '93 00' on, writes an applet's counter after it ran (not after '93 00') and asks for its
record's room before (`urdos_ota_counter_room`, `core/src/ota_counter.c`); `take_segment` links the segments and keeps
them after '93 00' to the last,
`link_whole` hands an unformatted message whole to `urdos_usat_raise_linked`; `urdos_ota_sms_upd` takes a stored message,
called from `raise_sms` in `core/src/toolkit.c` in a transaction of the card's own; `urdos_ota_ussd` reads the CCF and
`urdos_ota_cell_broadcast` the pages of several; `link_cb_in_place` writes the head of an unformatted Cell Broadcast
message's list before its pages, which `take_segment` keeps at their numbers in `cb_list` (`URDOS_OTA_CB_PAGES_MAX`,
`core/include/urdos/ota.h`). An event's EnvelopeHandler list holds up to 742 octets (`URDOS_OTA_APPLET_LIST_MAX`). It takes the objects of the envelope or of the linked
message, through the applet runtime's `begin_event`.
<!-- core/src/ota.c:857 applet_process --> <!-- core/src/ota.c:1152 act --> <!-- core/src/ota.c:1319 link_whole --> <!-- core/src/ota.c:1379 link_cb_in_place --> <!-- core/src/ota.c:1866 urdos_ota_sms_upd --> <!-- core/src/toolkit.c:3451 raise_sms -->

## How it is configured

Nothing in `urdos-build`. An applet registers to the events with `setEvent` and gives its TAR in its UICC toolkit
parameters (ETSI TS 102 226 v19 clause 8.2.1.3.2.2.1).

## How it is operated

The network sends Command Packets and messages as usual; the terminal stores short messages in EF SMS as usual.

## What it changes on the card, and what it never touches

The slot of segments is in RAM: a power cut drops what it holds. The counter of a key set is the one of every Command
Packet. A stored message changes nothing but EF SMS and the counter.

## Limits

A concatenated short message of 7-bit data is not linked (clause 6.2's minimum is 8-bit and UCS2 data): the OTA layer
takes its short messages and drops them, and no applet is given them. The card holds one concatenated message at a time,
of any bearer, or an unformatted Cell Broadcast message of up to 8 pages. An applet's packet whose counter finds no record in its domain (28 taken by other TARs) is "Insufficient
memory" and the applet does not run.

## Tests

The OS's side, with applets of the tests' own behind the toolkit's applet side: `tests/test_usat_runtime.c`
(`test_raising`: the applets' TARs and the Command Packets raised to them; `test_formatted`: formatted and concatenated
segments), `tests/test_rfm_rows.c` (`test_ussd`, `test_cell_broadcast`: packets over USSD and over pages of Cell
Broadcast) and `tests/test_cat_runtime.c` (`test_envelopes`), with the packets of `tests/ota_reference.py`. The applet's
side through the interface (an event begun with its envelope, the applet triggered, its posted answer and a
`URDOS_TK_REPLY_BUSY`) is held by the applet runtime's own suites (`subprojects/urdos-rt`). `tests/test_usat_runtime.c` `test_cb_pages`, with
the runtime's applets stood in by a table: unformatted Cell Broadcast messages of 2 to 8 pages to two applets, in and out
of order with a page repeated, each length's coding, 9 to 15 pages not taken with the slot untouched, a page of another
Serial Number or Message Identifier dropping the message, a page numbered past its total, REPLY_BUSY on the last page and
its retry, no applet registered, a Command Packet of 6 pages not taken.
