---
title: "UX-47: GET STATUS in the deprecated response format of GPCS v2.2.1"
state: built
rows: [A284]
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

# UX-47: GET STATUS in the deprecated response format of GPCS v2.2.1

**Kind**: extension (backward compatibility). **Clauses**: CIC v2.1 clause
5.6.2.2 (page 46); GPCS v2.2.1 clauses 11.4.2.2, 11.4.2.3 and 11.4.3.1, Tables 11-33, 11-35 and 11-37 (pages 156 to
158); GP Card Specification v2.1.1 clause 9.4.3.1, Table 9-24 (page 116).

## What it is

GET STATUS takes P2 `00` and `01` beside `02` and `03`. With b2 of P2 clear the card answers in the format GPCS v2.2.1
Table 11-33 names "Deprecated: response data structure according to Table 11-35 and Table 11-37", the format of GP Card
Specification v2.1.1, which GPCS v2.3.1 and v2.4 no longer table:

- the Issuer Security Domain (P1 `80`), the applications and security domains (`40`) and the load files (`20`): per
  entry the length of the AID, the AID, the life cycle state and one octet of privileges (Table 11-35), the first octet
  of the entry's three; a load file's is `00`;
- the load files with their modules (`10`): Table 11-37, the same four fields, then the number of modules and each
  module's AID with its length.

The entries are those of the TLV format, in the same order, for the same receiver and search criteria: the security
domains, the applets and the instances of the resident ARA (UX-31) under `40`; several subsets of P1 at once each in its
own table. `01` goes on after a `00` that answered `63 10` and after nothing else: `03` does not go on with a listing in
the deprecated format, nor `01` with a TLV one, and either refusal ends the listing (`6A 86`, CIC v2.1 clause 5.6.2.2:
"If the previously issued GET STATUS command returned a response of '6310', this value is '01' or '03' respectively").
A tag list (`5C`) with b2 clear is refused `6A 80`: "The tag list may only be present when reference control parameter
P2 indicates a TLV-coded response" (GPCS v2.2.1 clause 11.4.2.3, page 157). P2 with any of b8 to b3 set stays `6A 86`,
and ends a listing too. An entry is whole or not in the answer: `63 10` after the entries that fit, `64 00` when the
first does not.
<!-- core/src/sd_status.c:1355 urdos_sd_get_status --> <!-- core/src/sd_status.c:374 flat_entry --> <!-- core/src/sd_status.c:772 flat_load_file -->

## Why

CIC v2.1 clause 5.6.2.2 names `00` as a value the card answers ("A value '00' for this parameter indicates requirement
for a response in the deprecated format"); GPCS v2.4 clause 11.4.2.2 lets a card refuse it. The card keeps the format
for off-card tools that still send `00`, the one deprecated function it keeps. GPCS v2.2.1 tables the format; its
later versions do not, so this page records what the current release no longer defines.

## How it is built

`core/src/sd_status.c`: one switch, b2 of P2, carried into the request; every writer of an entry (the domain, the applet,
the ARA instance, the load file) writes the flat entry when it is set. The cursor of a listing that answers `63 10` keeps
the format beside its P1. No build switch; every port has it.

## How it is configured

Not configured.

## How it is operated

An off-card entity sends GET STATUS with P2 `00` (first or all occurrences) and, after `63 10`, `01`, through any
receiver that takes GET STATUS (SCP03, SCP80, SCP81, the ISD-A), over the same search criteria as in the TLV format.

## What it changes on the card, and what it never touches

Only the form of the answer; the registry, the receivers' scopes and the life cycle states are those of the TLV format.

## Limits

The privileges are one octet: "the off-card entity should assume that the second and third bytes are set to the
default values" (GPCS v2.2.1, the Note under Table 11-35). The SCP registry data (`EA`), the implicit selection
parameters, the load file's version and the associated domain have no field in the format and are not answered in it.

## Tests

`tests/test_sd_status.c` (`test_sd_status_deprecated`: P1 `80`, `40`, `20`, `10`, `C0` in the deprecated format, a partial
AID, `63 10` and `01` alone and across subsets, the formats kept apart, a tag list refused, an RFU bit of P2 ending a
listing, `64 00`; `test_sd_status_get_p2`: every P2); `tests/test_sd_install.c` (`test_get_status_deprecated`: two load
files, each P1 kind in both formats held to each other by the test's own reading of Table 11-36 into Tables 11-35 and
11-37, the modules of `10`, a load file paged by `01`, `64 00`, `F0`); `tests/test_ara_resident.c` (`test_status_listed`
and `test_status_isd_a`: the resident ARA's instances in the deprecated format, paged by `01` alone and in P1 `60`).
