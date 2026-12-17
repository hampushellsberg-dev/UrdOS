---
title: "UD-22: No Response Packet in a SEND USSD, and stored short messages of other protocols not linked"
state: built
rows: [A210, A235]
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

# UD-22: No Response Packet in a SEND USSD, and stored short messages of other protocols not linked

**Kind**: deviation.
**Clauses**: 3GPP TS 31.115 v19.0.0 clause 6.4 (pages 15 and 16) and clause 7; 3GPP TS 31.130 v19.2.0 clause 6.2
(EVENT_UNFORMATTED_SMS_PP_UPD, pages 10 and 11).

## What it is

1. A Response Packet over USSD goes back in the UICC response of the ENVELOPE (USSD DATA DOWNLOAD), one USSD string, for
   a Command Packet in one USSD Message and for one in concatenated USSD Messages alike. The card makes no Response
   Packet that needs more: its additional response data is cut to what one string holds, and the card never answers
   '0C' and never sends the Response Packet with SEND USSD.
2. A concatenated short message the terminal stores in EF SMS is linked for EVENT_UNFORMATTED_SMS_PP_UPD only when it
   is an SMS data download (TP-PID '7F') of 8-bit or UCS2 data. Short messages of another TP-PID are given to the applets
   one record at a time, each with its own user data header.

## Why

TS 31.115 v19.0.0 clause 6.4 (pages 15 and 16): "If it is indicated in the SPI2 of a Command Packet to send back a PoR and if the
Response Packet is too large to be contained in a single USSD String, then: One single Response Packet shall be sent
back to the SE using the Return Result Component ... Shall contain the Response Status Code set to '0C' ... This shall
be followed by a complete Response Packet, contained in a concatenated USSD Message". The card's receivers over USSD
keep their additional response data within one string, and a SEND USSD of the card's own would hold the terminal's USSD
session for a response no receiver of the card needs.

TS 31.130 v19.2.0 clause 6.2 (page 10): "When the Short Message is received as Concatenated Short Messages as defined in
TS 23.040 [10], it is the responsibility of the (U)SAT Framework to link single Short Messages together". The card's
slot of segments is the OTA layer's, shared by the bearers of Command Packets; the user's own short messages stored in
EF SMS would take it from them.

## How it is built

`core/src/ota.c`: `answer_cap` keeps a Response Packet over USSD within one string; `urdos_ota_sms_upd` takes only
TP-PID '7F'. `core/src/toolkit.c` `raise_sms` gives every other stored message to EVENT_UNFORMATTED_SMS_PP_UPD as it is.
<!-- core/src/ota.c:417 answer_cap --> <!-- core/src/ota.c:1866 urdos_ota_sms_upd -->

## How it is configured

Nothing.

## How it is operated

An RFM or applet server that sends over USSD keeps its responses short; an applet that reads stored short messages of
another protocol links them itself.

## What it changes on the card, and what it never touches

Nothing beyond the response's length and the records given one at a time.

## Limits

Item 1 is the whole limit: no response longer than one USSD string.

## Tests

`tests/test_rfm_rows.c` `test_ussd` (the Response Packet in the UICC response); `tests/test_usat_runtime.c`
`test_raising` (USSD unformatted to its applet, the formatted events per TAR and the applet's post as the Response
Packet's additional data, with applets of the test's own behind the toolkit's applet side). The applet's side through
the interface is held by the applet runtime's own suites (`subprojects/urdos-rt`).
