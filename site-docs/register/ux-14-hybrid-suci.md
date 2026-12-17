---
title: "UX-14: The hybrid SUCI protection scheme 0xC"
state: in part
rows: [A525, A526]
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

# UX-14: The hybrid SUCI protection scheme 0xC

**Kind**: extension. **Clauses**: TS 33.501 v19.7 Annex C.1 (0xC to 0xF reserved for proprietary schemes), clause 6.12.2; FIPS 203; RFC 7748.

## What it is

A SUCI protection scheme of X25519 with ML-KEM-768 under scheme identifier 0xC, the home operator's proprietary
room. Home network public key: the X25519 key (32 octets) then the ML-KEM-768 encapsulation key (1184), 1216 in all.
Scheme output: ephemeral X25519 key, ML-KEM ciphertext (1088), the AES-256-CTR ciphertext, an 8-octet HMAC-SHA-256 tag:
1128 octets plus the input. The scheme is this project's; a SIDF that takes it is the home operator's.

## Why

TS 33.501 Annex C gives 0xC to 0xF to proprietary schemes and room "to allow the introduction of quantum-resistant protection schemes".

## How it is built

meson option `suci_hybrid` (`auto`: on for the workstation, off for cross builds, so off on the Pico 2). Compiled in, it is computed only on a card whose port sets `urdos_card.suci_hybrid` (the scheme's work memory); the ports of the tree leave it unset. <!-- core/include/urdos/card.h:447 uint8_t *suci_hybrid -->

## How it is configured

By the profile: scheme 0xC and its key in EF.SUCI_Calc_Info of the USIM.

## How it is operated

GET IDENTITY (SUCI) as for profiles A and B; the answer is longer than 256 octets and comes by GET RESPONSE.

## What it changes on the card, and what it never touches

Nothing outside the command. A card without the scheme chooses as if 0xC were not listed.

## Limits

A card whose port gives the scheme no work memory answers as if 0xC were not listed. Like every algorithm, the scheme is off by default behind the feature table.

## Tests

`tests/test_suci_hybrid.c` (`test_vectors`, `test_on_card`); `tests/suci_sidf.py`; `tests/test_pq.c` (`test_encaps`).
