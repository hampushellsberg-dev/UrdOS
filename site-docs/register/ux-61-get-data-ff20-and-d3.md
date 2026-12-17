---
title: "UX-61: GET DATA at the edge of its lists: 'FF1F' and 'FF20' refused, 'D3' answered"
state: built
rows: []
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

# UX-61: GET DATA at the edge of its lists: 'FF1F' and 'FF20' refused, 'D3' answered

**Kind**: extension (choices the clauses leave to the card). **Decision**: the card's own choices; the differences are logged to the clause.
**Clauses**: TS 102 226 v19 clause 8.2.1.7.0 (page 34); GPCS v2.4 clause 11.3.2.1 (page 176).

## What it is

**'FF1F' and 'FF20'.** TS 102 226 v19 clause 8.2.1.7.0 extends GET DATA "to retrieve specific card information with tag
values in P1 and P2" and lists "'FF 1F': Reserved for ETSI TS 123 048" and "'FF 20': Reserved for ETSI TS 123 048",
beside "'FF 21': Extended Card Resources Tag". The two reserved tags name no content the present documents define. A
security domain answers GET DATA `FF1F` and `FF20` with `6A 88` (referenced data not found), as for any tag no table
gives it; `FF21` is answered with the card's resources.

**'D3'.** GPCS v2.4 clause 11.3.2.1: "Security Domains may support the following data object tags: Tag 'D3': Current
Security Level". A security domain answers GET DATA `D3` with one octet, the security level at which the command itself
arrived, coded as GPCS v2.4 Table 10-1 codes it (`81` for a command under an authenticated secure channel with C-MAC).
<!-- core/src/sd_cmd.c:799 DO_MENU_PARAMETERS, DO_CARD_RESOURCES --> <!-- core/src/sd_cmd.c:1601 DO_SECURITY_LEVEL -->

## Why

The card's own choices: a reserved tag is answered "not found", and `D3` with the current security level, which the card
holds for the command. Each place where a reference card answers otherwise is logged to its clause, a choice with its
page here.

## How it is built

`core/src/sd_cmd.c`, the GET DATA handler of the security domains: the tags it answers, and `6A 88` for every other.
No build switch; every port has it.

## How it is configured

Nothing is configured.

## How it is operated

By the terminal or a remote administration session: GET DATA (`80 CA` or `00 CA`) with the tag in P1 and P2, to a
selected security domain.

## What it changes on the card, and what it never touches

Nothing: GET DATA reads.

## Limits

A terminal that expects data under `FF20` gets none.

## Tests

`tests/test_sd_cmd.c`: `test_get_data_objects` (every tag from `0000` to `FFFF` at a security domain, the table of what
is answered held row by row: `FF1F` and `FF20` `6A 88`, `FF21` and `D3` answered), `test_get_data_individual` (`D3`
answers the level the command came at).
