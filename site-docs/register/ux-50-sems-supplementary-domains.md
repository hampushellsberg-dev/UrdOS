---
title: "UX-50: Supplementary Security Domains made by a SEMS script under the ISD-A"
state: built
rows: [A278, A452, A453, A471, A474, A475, A687, A689, A691, A692, A693, A694]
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

# UX-50: Supplementary Security Domains made by a SEMS script under the ISD-A

**Kind**: extension.
**Clauses**: GP Amendment I v1.2 clauses 7.9 (pages 86 to 88), 7.10, 7.12 to 7.14 (pages 94 to 101); GPCS v2.4 clauses
5.3.2 (life cycle of a Security Domain), 6.6 (privileges), 11.2 (DELETE), 11.4 (GET STATUS), 11.5 (INSTALL), Tables
11-36, 11-55; GP CIC v2.1 clause 3.3.2 (a domain PERSONALIZED by its keys); GP UICC Configuration v2.0 clause 3.1.1.

## What it is

A SEMS_INSTALL_FOR_INSTALL of a Security Domain in a script whose Target is the ISD-A makes a Supplementary Security
Domain on the platform's file system, outside every profile, associated with the ISD-A. The script then gives it keys
by SEMS_STORE_KEY (both modes) or SEMS_PULL_KEY_GP (scenarios #1 and #3), lists it by SEMS_APDU of GET STATUS and
removes it by SEMS_DELETE. Where the documents do not say what the card does, it does this:

- The domain takes the first free index of the platform after the ISD-A, the CASD, the ISD-R and the ECASD, with the
  privileges the command gives (SD, and Trusted Path, which GPCS v2.4 Table 6-2 (page 80) gives an SSD by default) and
  the life cycle INSTALLED or, with [make selectable], SELECTABLE. Its AID is one name space with the enabled profile's domains and
  applications: an AID one of them holds is '6985' inside '44' (GPCS v2.4 Table 11-55), and the reverse holds for a
  profile's INSTALL.
- At most `URDOS_SD_PLATFORM_SSD_MAX` (4) such domains are on the platform; the next is '6A84' inside '44'. The figure
  is budget.json's `platform.ssd_max`, measured against the platform's objects (`platform.objects`).
- SEMS_STORE_KEY and SEMS_PULL_KEY_GP check that the parent (ascendant) SD AID they carry is the domain's associated
  domain, the ISD-A: another AID is '6A88'. The parent's KVN is read for its form only: the keys travel inside the
  script's own protection (clause 7.14.3), not under a key of the parent.
- A SELECTABLE domain whose key set is complete after SEMS_STORE_KEY or SEMS_PULL_KEY_GP becomes PERSONALIZED (CIC
  v2.1 clause 3.3.2: no '84' asked, the keys put). A single triple DES key of scenario #1 completes no SCP03 key set:
  the domain stays SELECTABLE. An INSTALLED domain takes its keys and stays INSTALLED.
- The terminal selects such a domain by its AID after the profile's domains, the ISD-A and the CASD (GPCS v2.4 clause
  5.3.2.2: a SELECTABLE, PERSONALIZED or otherwise selectable domain), and opens SCP03 with the key set the script gave.
- GET STATUS of the ISD-A (over SCP03 and through SEMS_APDU) lists these domains under P1 '40' with their life cycle,
  privileges and the ISD-A as associated domain ('CC'); the CASD, the ISD-R and the ECASD stay unlisted.
- SEMS_DELETE of the domain removes it with its key sets, records, Data Store and the script's owner record in one
  transaction; every key's octets are wiped in the store. A domain a cut left without keys is removed the same way.

## Why

A SEMS script makes Supplementary Security Domains under the ISD-A. Amendment I v1.2 clause 7.9 names the instantiation
of "an Application or SD" and SEMS_PULL_KEY_GP and SEMS_STORE_KEY put keys into "the SD" the last
SEMS_INSTALL_FOR_INSTALL made (Tables 7-30 and 7-33); the platform is where the ISD-A's domains live (UX-03).

## How it is built

Always built. `core/src/sd_install.c` (`install_domain`, `urdos_sd_platform_ssd`, `urdos_sd_platform_ssds`,
`urdos_sd_aid_taken`), `core/src/sd_delete.c` (`delete_domain`), `core/src/sd_key.c` (`urdos_sd_auto_personalize`),
`core/src/sems_keys.c` (`parent_is`), `core/src/sems_cmd.c`, `core/src/sd_status.c` (`platform_listed`),
`core/src/domain.c` (`urdos_domain_select`).

## How it is configured

`URDOS_SD_PLATFORM_SSD_MAX` in `core/include/urdos/sd_install.h`, held to budget.json `platform.ssd_max`.

## How it is operated

A Service Provider's signed script: SEMS_SELECT of the ISD-A, SEMS_INSTALL_FOR_INSTALL of the SD load file and module
with the domain's AID, then SEMS_STORE_KEY or SEMS_PULL_KEY_GP, each right after the command its table names as its
precondition. CERT.SP.AUT's '48' counters and 'C5'/'C6' privileges bound what a holder makes (clause 4.4).

## What it changes on the card, and what it never touches

The platform's file system: the domain's record, its OTA counters, its key sets, the script's owner record. It never
touches a profile. A factory reset wipes the platform and with it every domain a script made.

## Limits

Four domains on the platform; no domain below such a domain (it has neither Authorized nor Delegated Management,
UD-23); the ISD-A's own INSTALL and DELETE over SCP03 make and remove none ('6985').

## Tests

`tests/test_sems_k47.c` (`test_sems_k52`: `test_k52_script`, `test_k52_refusals`, `test_k52_select`, `test_k52_delete`,
`test_k52_room`, and the cuts of the creation, the keys' commit and the deletion); `tests/sems_reference.py` (`k52`);
`tests/test_sems_ccm.c` (`test_sems_ccm_script`: command 14).
