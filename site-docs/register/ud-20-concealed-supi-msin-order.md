---
title: "UD-20: The TCA test specification's Concealed SUPI MSIN order"
state: built
rows: [A40, A41, A320]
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

# UD-20: The TCA test specification's Concealed SUPI MSIN order

**Kind**: deviation (from a test specification's expected value; the card follows the clauses it implements). **Clauses**: eUICC Profile Package:
 Interoperable Format Test Specification v3.4 (the TCA test specification) test cases 8.2.12.10 step 8 (page 641), 8.2.12.11 step 8 (page 642),
 8.2.12.13 step 8 (page 645), 8.2.12.14 step 8 (page 646), against its 8.2.12.1 and 8.2.12.2 step 8 (pages 628, 630); TS 31.102 v19.5 clause 7.5.1.2
 NOTE 2 (page 361); TS 33.501 v19.7 Annex C.3.1 (page 255); TS 24.501 v19.7 Figure 9.11.3.4.3a (page 902).

## What it is

In the SUCI 5G NSWO context of GET IDENTITY (P2 '02', TS 31.102 v19.5 clause 7.5.1.2), with an IMSI-based SUPI and
protection scheme Profile A or Profile B, the card conceals the MSIN as packed BCD in the order of TS 24.501 Figure
9.11.3.4.3a: MSIN digit 1 in bits 1 to 4 of the first octet, digit 2 in bits 5 to 8, '1111' after an odd last digit.
For the MSIN 1943787656 of the test profiles the scheme input is '9134876765'H.

Step 8 of test cases 8.2.12.10, 8.2.12.11, 8.2.12.13 and 8.2.12.14 has the test tool decrypt the received
[Concealed SUPI] and check "if it equals to '1943787656'H": the MSIN digits in plain order, one digit to a nibble from
the high nibble. No clause gives that coding. The card's answer differs from those four steps, and equals the value
'9134876765'H that step 8 of 8.2.12.1 and 8.2.12.2 expects for the same MSIN in the SUCI context.

## Why

TS 31.102 v19.5 clause 7.5.1.2 NOTE 2 (page 361): "As per TS 33.501 [105] Annex C.3.1, when the SUPI is of type IMSI,
the subscription identifier part of the IMSI (i.e., MSIN) that is used to construct the scheme-input shall be coded as
hexadecimal digits using packed BCD coding." TS 33.501 v19.7 Annex C.3.1 (page 255) completes it: "where the order of
digits within an octet is same as the order of MSIN digits specified in Figure 9.11.3.4.3a of TS 24.501 [35]. If the
MSIN is composed of an odd number of digits, then the bits 5 to 8 of final octet shall be coded as "1111"." A home
network that deconceals the SUCI reads the MSIN in that order; a card that followed the four steps would give it a
different MSIN. The card keeps the clauses' coding, and the test tool's four steps are an erratum.

## How it is built

`core/src/cmd_identity.c` (`calculate_nswo`: the scheme input is the SUPI's MSIN as `urdos_supi_from_imsi` packs it,
`core/src/suci.c`), the same coding as the SUCI context. No switch.

## How it is configured

Not configurable.

## How it is operated

The terminal sends GET IDENTITY with P2 '02' (or '82') to the USIM; the answer is the SUCI in NAI format with the
concealed MSIN in BCD order. The TCA test runner, `tools/tca_suci.py`, keeps the four steps in its table `ERRATA`
(case, step, the test specification's page, the value as the step writes it, the value per the clauses above): on those
steps it holds the card's answer to '9134876765'H, refuses to read a step whose written value is not the one the table
records, and prints a line beginning `ERRATUM` for each step it held so.

## What it changes on the card, and what it never touches

Nothing on the card: the deviation is from the test specification's expected value, and the card's coding is the
one of the SUCI context.

## Limits

A test tool that checks the four steps as written fails them on this card; the erratum is the runner's, not the
document's.

## Tests

`tools/tca_suci.py --self-test` (each erratum's corrected value is its written digits in Figure 9.11.3.4.3a's order and
the value of 8.2.12.1 and 8.2.12.2); `tests/test_tca_cases.py` (8.2.12.10, .11, .13 and .14 offline, each whole);
`tools/tca_run.py --card` on the flash an RSP load wrote (each case whole); `tests/test_conf_nswo.c` (TS 31.122 7.3.4,
the scheme outputs equal to `tests/suci_reference.py`'s).
