---
title: "UD-21: A list of Notifications longer than the ISD-R's response goes in part, the oldest first"
state: in part
rows: [A404, A672]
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


# UD-21: A list of Notifications longer than the ISD-R's response goes in part, the oldest first

**Kind**: deviation. **Decision**: coverage row A404; the reading is the card's own choice.
**Clauses**: SGP.32 v1.3 clause 3.3.1 steps 9, 10 and 17 (pages 73 and 74), 5.14.4 (page 166), 2.11.2.2; SGP.22 v2.7
clause 5.7.10 (RetrieveNotificationsList).

## What it is

Clause 3.3.1 step 10 (page 73): "the IPAd SHALL, in case of a non-empty list of pending Notifications, include the list
of pending Notifications (PendingNotificationList as defined in section 2.11.2.2) together with the signed eUICC Package
Result in the eIM Package Result". Under eIM Package Injection (over HTTPS and over CoAP, UX-43) the IPAe answers an eUICC
Package of PSMOs with ePRAndNotifications, the signed result and the PendingNotificationList, because the step 17 NOTE
(page 74) leaves it no other means: Notifications are sent "either together with eUICC Package Results in step 10, or
using ES9+.HandleNotification or ESipa.HandleNotification in step 17", and an injected IPAe makes no call of its own to
the eIM.

The ISD-R answers RetrieveNotificationsList in at most 2048 octets. When every pending Notification together is longer,
the IPAe does not send the whole list. It asks the ISD-R for them one at a time by their sequence numbers (searchCriteria
seqNumber), the oldest first, and sends as many as fit the response body of 2048 octets beside the result. The rest stay
pending. Once the eIM has acknowledged these (EimAcknowledgements, steps 13 to 16), the next answer with a list (the next
package's, or an IpaEuiccDataRequest of 'A0') carries the next oldest. The same holds for the notificationsList of every
IpaEuiccData, injected or retrieved: a list asked for with no criterion and longer than the ISD-R's response goes in part,
the oldest first.

## Why

An OtherSignedNotification carries the eUICC's certificate and its EUM's, some 1280 octets: two of them are longer than
the ISD-R's response and than the body of an answer. Without this, a card with two such Notifications pending would give
the eIM none of them under injection, by any request. Step 9 asks for the list only "If the IPAd sends eUICC Package
Result and Notifications to the eIM in a single eIM Package Result"; the result, whole, is what step 11 needs to verify it
and move the eIM's counter, and it is never left out.

## How it is built

`core/src/esipa.c`: `with_notifications`, called from `run_package` when the call is injected (the result kept in the
head's part of the buffer while the list is read); `fetch_list`, `retrieve_list`, `retrieve_one` and `fetch_oldest` (the
oldest that fit, counted first and then written, the newest of them first since the writer goes from the end). In every
build that has the IPAe; no switch.

## How it is configured

Not configurable.

## How it is operated

An eIM acknowledges the Notifications it got (EimAcknowledgements in its next TransferEimPackageRequest) and asks for
the next ones with an IpaEuiccDataRequest of 'A0', until the list comes back empty.

## What it changes on the card, and what it never touches

Nothing beyond what a package does: the Notifications are the eUICC's own, kept until the eIM acknowledges them (steps 13
to 16), whether they went with the result or later.

## Limits

At most 16 Notifications are looked at in one answer (URDOS_NOTIFY_OTHER_MAX, the store's own bound). A result longer than
448 octets goes alone (none of the card's results is that long).

## Tests

`tests/test_ipae_coap_inject.py` notify-full (two Profiles installed, four records pending, some 3200 octets, then a
package of PSMOs: ePRAndNotifications with the oldest that fit, in order; the rest in the IpaEuiccData after the
acknowledgement; none after the second), notify-switch (Notifications kept over a REFRESH and given to an
IpaEuiccDataRequest of 'A0', verified and acknowledged), notify-pir, notify-delete, notify-eco; `tests/test_ipae_inject.py`
(HTTPS injection, whose packages carry the same answers).
