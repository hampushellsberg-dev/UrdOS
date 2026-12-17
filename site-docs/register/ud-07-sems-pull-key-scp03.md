---
title: "UD-07: The SEMS Application makes SCP03 key sets alone, and bounds a script's certificate chain"
state: built
rows: [A447, A451]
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

# UD-07: The SEMS Application makes SCP03 key sets alone, and bounds a script's certificate chain

**Kind**: deviation. **Decision**: DES excluded; the chain's bounds are UrdOS's own choice.
**Clauses**: GP Amendment I v1.2 clause 7.11 Table 7-19 (pages 91, 92), clauses 4.5.2 and 4.5.2.1 (pages 32 to 38), clause
6.2.5.1 (page 67); GP Amendment A v1.2 clause 3.5.2.

## What it is

SEMS_PULL_KEY names the key type of the key set it puts into the Security Domain a script created: "Supported key
types are: '82' (i.e. SCP02), '88' (i.e. SCP03)". The SEMS Application takes '88' with keys of 16 octets alone and
answers '6A88' to '82'. The three keys are AES(RGK)['FF..FF 0i'] of Amd A clause 3.5.2, put into the domain as the
SCP03 key set of the KVN given, identifiers '01' to '03'; KVN '00' ("a new key or group of keys") takes '30'.

A script's certificate chain is at most three CERT.SP.AUT long, and the '53' of each holds at most 320 octets: a fourth
certificate, or a larger '53', is answered '6A80' and ends the session. A certificate is at most 512 octets of value
(clause 4.5.2: "may reject" a longer one).

## Why

SCP02 is not built: the DES family is left out, and triple DES is built for the secured packets of SCP80 and the
DAPs only, with single DES and SCP02 excluded. A key set of type '82' would serve no secure channel of the card. The
chain and its rights are held in RAM for the length of the script (urdos_sems_ram), so they have a bound.

## How it is built

`core/src/sems_cmd.c` (`pull_key`, `derive_keys`, `keys_keep`); `core/src/sems_script.c` (`certificate`);
`core/include/urdos/sems.h` (`URDOS_SEMS_CHAIN_MAX`, `URDOS_SEMS_RIGHTS_MAX`, `URDOS_SEMS_CERT_MAX`).

## How it is configured

Nothing.

## How it is operated

A Service Provider asks for an SCP03 key set; a chain of more than three certificates is not sent.

## What it changes on the card, and what it never touches

Only the key type SEMS_PULL_KEY accepts and the length of a chain. The SEMS_PULL_KEY_GP of scenarios #1 and #3 is a
command of its own and is not changed by this page.

## Limits

A script made for an SCP02 domain fails at its SEMS_PULL_KEY.

## Tests

`tests/test_sems.c` (`test_sems_commands`: '82' refused, KVN '00'; `test_sems_certificates`: the chain's count,
CERT_512 and CERT_513); `tests/sems_reference.py` (the key set made again from the response).
