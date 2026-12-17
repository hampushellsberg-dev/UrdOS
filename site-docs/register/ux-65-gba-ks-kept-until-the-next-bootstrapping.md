---
title: "UX-65: The GBA_U key Ks is kept until the next bootstrapping; the ME judges its lifetime"
state: built
rows: [A246]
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

# UX-65: The GBA_U key Ks is kept until the next bootstrapping; the ME judges its lifetime

**Kind**: extension. **Decision**: coverage row A246. **Clauses**: TS 33.220 v19.1 clauses 4.4.11 and 5.3.2; TS 31.102 v19.5
clause 4.2.79 (EF GBABP).

## What it is

TS 33.220 v19.1 clause 5.3.2, for GBA_U: "The UICC and the BSF store the key Ks with the associated B-TID for further
use, until the lifetime of Ks has expired, or until the key Ks is updated or until the deletion conditions are
satisfied (see 4.4.11)". The card has no clock. It keeps Ks, with the RAND it came from, until the next bootstrapping
replaces it, until an MBMS key request of the same B-TID ends it, or until the profile that holds the application is
deleted. Whether the lifetime has run out is the ME's to judge: the ME writes the B-TID and the key lifetime in EF
GBABP (TS 31.102 v19.5 clause 4.2.79) and runs a new bootstrapping when the lifetime is over. The card does not
compare the lifetime with any time.

## Why

The ME holds the time and the lifetime; the card reads neither (row A246).

## How it is built

Always built with GBA_U in the USIM and the ISIM. <!-- core/src/gba.c:143 urdos_gba_bootstrapped -->
<!-- core/src/gba.c:440 urdos_gba_mbms_forget -->

## How it is configured

Nothing to configure. EF GBABP and EF GBANL come from the profile; without EF GBABP the application refuses GBA.

## How it is operated

AUTHENTICATE in the GBA security context, bootstrapping mode, keeps Ks (CK and IK) and writes RAND in EF GBABP with
the lengths of B-TID and key lifetime 0; the ME then writes B-TID and the key lifetime. A NAF derivation uses the Ks
kept, whatever time has passed.

## What it changes on the card, and what it never touches

An object of the application in its profile's file system holds Ks and RAND; a new bootstrapping overwrites them. The key lifetime in EF GBABP is the ME's: the card writes it empty at a bootstrapping and
never reads it.

## Limits

An ME that does not judge the lifetime gets NAF keys from a Ks whose lifetime has run out. The deletion conditions of
TS 33.220 v19.1 clause 4.4.11 (another UICC inserted, the UICC removed) bind the ME's copies of the keys; the card's
copy goes with the profile.

## Tests

`tests/test_gba_host.py` (bootstrapping, EF GBABP read back with RAND and B-TID and key lifetime empty, UPDATE BINARY
of EF GBABP by the terminal, NAF derivations after it); `tests/test_auth_contexts.c` `test_gba_records`;
`tests/test_mbms.c` (a second bootstrapping and the Ks of the same B-TID forgotten).
