---
title: "UD-15: Over CoAP injection a direct profile download trigger is answered undefinedError"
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

# UD-15: Over CoAP injection a direct profile download trigger is answered undefinedError

**Kind**: deviation. **Decision**: coverage row A404; the reading is the card's own choice. **Clauses**: SGP.32
v1.3 clauses 5.14.4 (page 166), 5.14.6, 3.2.3.1, 4.2 (page 107).

## What it is

Clause 5.14.4 (page 166): "If the ProfileDownloadTriggerRequest indicates direct Profile download, the IPA SHALL return
the eimPackageReceivedWithCid structure". When the trigger comes over eIM Package Injection over CoAP (UX-43), the IPAe
answers it with eimPackageErrorWithCid undefinedError, with the eimTransactionId as its correlationId, and begins no
download. A trigger of an indirect download is answered so as well, as over HTTPS injection, where clause 5.14.4 allows it
("the IPA MAY return the eimPackageReceivedWithCid structure").

## Why

An eIM reached over CoAP injection has no retrieval protocol (eimInjectCoaps alone, clause 4.2), so the eIM Package
Result of the direct download (clause 3.2.3.1) would have no session to go in: ESipa.ProvideEimPackageResult is a call
of the IPA to the eIM (clause 5.14.6), and on the association the IPAe is the server. Taking the trigger would leave a
result owed that no attempt can deliver.

## How it is built

`core/src/esipa.c` (`inject_run`, the trigger's alternative: `s->coaps` beside the indirect download and a build
without the direct one). No switch.

## How it is configured

Not configurable. An eIM that sends triggers gives its entry eimRetrieveHttps beside eimInjectCoaps: the IPAe then
retrieves from it over HTTPS (it is not reached over CoAP injection) and takes the trigger as clause 5.14.4 says.

## How it is operated

The eIM reads eimPackageErrorWithCid with eimPackageError undefinedError (127) and its eimTransactionId.

## What it changes on the card, and what it never touches

Nothing: no RSP session begins, no Notification is made.

## Limits

The direct download is not reached over CoAP injection at all.

## Tests

`tests/test_ipae_coap_inject.py` (cases trigger-direct and trigger-indirect: the answer, its code and correlationId,
read by asn1tools as TransferEimPackageResponse).
