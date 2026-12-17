---
title: "UD-31: A pushed page is answered only by what it submits, under the linked Pull TAR"
state: built
rows: [A226]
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

# UD-31: A pushed page is answered only by what it submits, under the linked Pull TAR

**Kind**: deviation.
**Clauses**: 3GPP TS 31.114 v8.0.0 clauses 5.3.1.1.13 (page 16), 5.3.1.3 (pages 16 and 17), 5.3.2.4 (pages 17 and
18); 3GPP TS 31.112 v8.0.0 clause 6.2 Figure 9 (pages 16 and 17).

## What it is

A GO Push message brings no message of the card's own in return. The pushed page is rendered (TS 31.114 Table 5.5),
and a UIO Pull Request goes back only when the page submits one, under the push configuration's Linked Pull TAR, which
becomes the current configuration while the page runs (clause 5.3.1.3). A push configuration without a Linked Pull TAR
leaves no current configuration: the page's Submit ends with '6F0B' and nothing is sent. No message of the
interpreter's ever goes under a TAR of the Operational Push range: the sender drops one that would.

## Why

Clause 5.3.2.4 says both that "Messages with a TAR within the Operational Push TAR range shall never be sent by the USAT
Interpreter" and that "The USAT Interpreter shall respond to a received Operational Push mode message with a linked
Operational Pull mode message". Clause 5.3.1.1.13 gives the Linked Pull TAR for "messages sent by the USAT Interpreter
... due to the execution of a page received in Operational Push Mode", and TS 31.112 clause 6.2 Figure 9 shows the
interpreter rendering a pushed page and sending nothing back. A reply to every push would need a Submit content that no
page gives. The card reads the second sentence as the page's own messages under the linked TAR.

## How it is built

core/src/usat_machine.c start_push (the Linked Pull TAR made current), submit ('6F0B' without a current configuration);
core/src/usat_admin.c ui_send (a TAR of the Operational Push range is never sent; an ADM Response goes under the
Administration TAR it answers).

## How it is configured

By the push configuration's Linked Pull TAR (Install Configuration, TS 31.114 clause 6.1.2.10.3.9, which takes only a
TAR of the Operational Pull set).

## How it is operated

The interpreter's system expects an answer to a push only from a page that submits one, on the Linked Pull TAR.

## What it changes on the card, and what it never touches

Nothing is stored. The push's own handling (Table 5.5, Figure 5.4) is unchanged.

## Limits

A push the user declines, or a page that ends without a Submit, leaves the system without an answer.

## Tests

tests/test_usat_machine.c test_o6_push (URDOS_TEST_ONLY=o6): a pushed page that submits sends one 'C0' whose packet's TAR
is the Linked Pull TAR 'B2 00 05', which nothing else made current; a pushed page without a Submit sends nothing; a push
configuration without a Linked Pull TAR gives '6F0B'; a UIO message under a Push TAR whose configuration could send is
dropped and counted as failed, the same under its Pull TAR is sent.
