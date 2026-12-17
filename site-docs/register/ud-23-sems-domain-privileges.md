---
title: "UD-23: A Security Domain a SEMS script makes: no Authorized or Delegated Management, Card Reset or interface parameters; the card's key versions"
state: built
rows: [A471, A475, A688, A690]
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


# UD-23: A Security Domain a SEMS script makes: no Authorized or Delegated Management, Card Reset or interface parameters; the card's key versions

**Kind**: deviation.
**Clauses**: GP Amendment I v1.2 clauses 7.9.2 (page 86), 7.14.2 Table 7-32 (page 99); GPCS v2.4 Table 6-1 (privileges), Table 11-55; GP UICC
Configuration v2.0 clause 3.1.1 (page 12).

## What it is

Clause 7.9.2 lets a script create an SD with Authorized Management (an AMSD) when CERT.SP.AUT allows it: "If the
CERT.SP.AUT certificate holder is not allowed to create at least one SD with Authorized Management privilege ...". The
card refuses, with '6A80' inside '44':

- a domain with Authorized Management or Mandated DAP Verification;
- a domain with Delegated Management;
- a domain with Card Reset;
- install parameters with implicit selection ('CF' in 'EF') or UICC System Specific Parameters ('EA').

Table 7-32 codes SEMS_STORE_KEY's Key Version Number "from '01' to '7F'". The card takes the versions its key sets
have, SCP80's '01' to '0F' and SCP03's '30' to '3F' (not '11', the DAP's); another is '6A88'.

## Why

UICC Configuration v2.0 clause 3.1.1: "Only the ISD shall be permitted to assign the Authorized Management privilege"
and the Mandated DAP Verification privilege; the ISD-A is no ISD. A domain with Delegated Management loads,
installs and deletes content, and on the platform there is one package area, the ISD-A's: a script's domain has no
area of its own to manage. Card Reset and implicit selection name a logical
channel and an interface of a profile; a domain on the platform is reached by SELECT alone, and its ATR is the
profile's. 'EA' configures toolkit and access domains of a profile's applications. A key set of the card is stored under one of the
versions its secure channels look up (core/include/urdos/sd.h); a key set no channel can open is not kept.

## How it is built

`core/src/sd_install.c` (`install_domain`: the platform's refusals; `urdos_privileges_grantable` with the ISD-A as no
ISD); `core/src/sems_keys.c` (`urdos_sems_cmd_store_key`: the key version).

## How it is configured

Nothing.

## How it is operated

A script that asks for any of these gets '6A80' inside '44' (the key version '6A88') and the session goes on;
CERT.SP.AUT's AMSD counter is not spent.

## What it changes on the card, and what it never touches

Nothing is made by a refused command.

## Limits

A Service Provider whose certificate allows AMSDs makes SSDs only on this card; a domain below a script's SSD is
never made. A script's SSD manages no content in its own secure channel session: INSTALL, LOAD, DELETE and SET STATUS
it sends are refused.

## Tests

`tests/test_sems_k47.c` (`test_k52_refusals`: each refusal of the list; `test_k52_select`: the SSD's own content
management refused; `test_k47_store_key`: KVN '7F'); `tests/test_sems_ccm.c`
(`test_sems_ccm_install`: the AMSD).
