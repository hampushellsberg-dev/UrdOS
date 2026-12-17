---
title: "UX-12: Key sets of the ISD-R"
state: in part
rows: [A310, A521]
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

# UX-12: Key sets of the ISD-R

**Kind**: extension. **Clauses**: SGP.22 v2.7 clause 2.4.3; SGP.02 v4.3 clause 2.2.3, Annex C Table 233; SGP.02 v4.2 Annex H.

## What it is

SGP.22 and SGP.32 give the ISD-R no key set. An image may give it SCP03 (`30` to `3F`), SCP80 (`01` to `0F`) and SCP81
(`40` to `4F`) key sets; the card then takes secured sessions to the ISD-R for the administration the ISD-A offers, and
secured packets at its TAR `00 00 01`. An image without them is SGP.32's keyless ISD-R, unchanged.

## Why

UrdOS's choice: the ISD-R's key sets are selectable in the image builder, and their keys can be set.

## How it is built

Always built; present only on an image with ISD-R key lines. <!-- core/src/sd_isdr.c:20 isdr -->

## How it is configured

`urdos-build` `[[isd_r.keys]]`, in a PE-SecurityDomain KeyObject's fields, with `--isdr-keys-card-pending`;
provisioning lines `key owner=isdr sd=0 ...`. The ISD-R's AID, privileges, life cycle and install parameters stay fixed
and are refused when given.

## How it is operated

SELECT of the ISD-R stays the ISD-R's (ES10 unchanged); INITIALIZE UPDATE then opens SCP03 on its key sets. GET DATA
needs no session (GPCS v2.4 clause 11.3, CIC v2.1 clause 5.5.2): with key sets the ISD-R answers it from its record as the
ISD-A does; without them it holds no key, 'E0' is `E000`, '66' is its Card Recognition Data, '2F00' with its tag list
'5C 00' (GPCS v2.4 clause 11.3.2.2) is `6A88`, no application being under it, and every other tag `6A88`. The ECASD
without its EUM key set answers the same. An ISO class (`0X`, `4X`) gets the same objects, their values alone (GPCS v2.4
clause 11.3.3.1): 'E0' without key sets is then an empty response, and 'CB' is `6D00` (CIC v2.1 clause 5.5.2.1). SCP80
at TAR `00 00 01` runs TS 102 226 Table 8.1's commands as the ISD-R's, only on a card with an enabled profile. Without
key sets, a case 3 INITIALIZE UPDATE to the ISD-R is `6D00`.

## Reading: the recognition data of a domain without key sets

GPCS v2.4 clause 11.3.2.1: "Security Domains shall support at least the following data object tags: ... Tag '66'". No
clause gives the content of '66' at the ISD-R or the ECASD. The ISD-R without key sets and the ECASD without its EUM key
set open no secure channel, so their '73' holds '06' {globalPlatform 1}, '60' with the card's management version
{globalPlatform 2 2 2 3} and '63' {globalPlatform 3}, and no '64'. Table H-1 gives the '64' template no presence of its
own, and its note 4 ties it to the domain's protocols: "For a supported Secure Channel Protocol, exactly one
Implementation Option shall be supported". With key sets the ISD-R and the ECASD write their '64' of SCP03 and SCP80
as the profile's domains do.

## What it changes on the card, and what it never touches

A security domain record for the ISD-R on the platform's file system, never index 0. GET STATUS, SET STATUS and DELETE pass it over. A factory reset keeps at most two of its key sets.

## Limits

A third ISD-R key set is refused by `urdos-mkimage`. Each key's components at most 660 octets.

## Tests

`tests/test_isdr.c` (`test_get_data`, `parses_as_recognition`), `tests/test_isdr_keys.c` (`test_isdr_record`, `test_isdr_record_full`, `test_isdr_receiver`, `test_isdr_select`, `test_isdr_scp81_octet`, `test_isdr_scp81_keys`); `tests/test_osupdate.c` `test_isdr_reset`.
