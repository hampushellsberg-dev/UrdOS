---
title: "UD-47: The image tool takes CI keys without their certificate's information, for the recorded download's card"
state: built
rows: [A321]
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

# UD-47: The image tool takes CI keys without their certificate's information, for the recorded download's card

**Kind**: deviation. **Clauses**: SGP.22 v2.7 clause 2.4.2 (ECASD); SGP.22 v3.1 clause 2.4.2;
RFC 5280 clause 4.1.2.2.

## What it is

SGP.22 v2.7 clause 2.4.2: "Each PK.CI.ECDSA SHALL be stored with information coming from the CERT.CI.ECDSA the key is
included in, at least: Certificate serial number ...; GSMA Certificate Issuer identifier ...; Subject Key Identifier"
(v3.1: the eSIM Certificate Issuer OID and the Subject Key Identifier). UrdOS keeps them in the platform item CI_INFO,
one record per CI key beside CI_KEYS. `urdos-build` and `tools/identity_pack.py` always write it from the CI
certificates, the ECASD writes a record for a CI it adds, and `urdos-mkimage` refuses a CI_INFO that is not one record
per key. `urdos-mkimage` still takes an identity that has CI keys and no CI_INFO at all; the card made from it keeps each
PK.CI with its Subject Key Identifier alone.

## Why

The download replay's card (`tests/test_download_replay.py`) is made as the card of the recorded run
(`tests/data/download/load.log`) was, without CI_INFO: CI_INFO takes a unit of the platform, and so the free memory that
EUICCInfo2 names under the card's signature, which the recorded SM-DP+'s later signatures cover. So the image tool takes
such an identity; refusing it takes a recording against a card made with CI_INFO (as for the installation's warnings,
UD-45).

## How it is built

<!-- ports/host/slot.c host_slot_identity --> The image tool checks CI_INFO's form when the identity has one; it does not
ask for one. The card reads a CI key without its record as a key with no serial number and no OID: no CRL can name it
by its serial number.

## How it is configured

An identity made by `urdos-build` (UX-10) or `tools/identity_pack.py` has CI_INFO; nothing to configure.

## How it is operated

Nothing to operate: the identity tools are the way an identity is made. A hand-made identity without CI_INFO is the
replay's.

## What it changes on the card, and what it never touches

Only a card made from such an identity, which then lacks CI_INFO. The CI keys, their verification of certificates and
the card's signatures are the same.

## Limits

A card without CI_INFO cannot match a CI key to a CRL by the certificate's serial number.

## Tests

`tests/test_euicc_image.py` `check` (each record against its certificate; a ci_info of another count refused for that
reason); `tests/test_ecasd.c` `test_ecasd_renewals` and `test_ecasd_old_card` (a CI the ECASD adds gets its record; a card
of the old form keeps working); `tests/test_download_replay.py` (the card of the old form through a whole download).
