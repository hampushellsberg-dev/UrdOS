---
title: "UX-41: A domain has one secure messaging mode: SCP11 takes S16 from the SCP03 \"i\""
state: built
rows: [A32]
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

# UX-41: A domain has one secure messaging mode: SCP11 takes S16 from the SCP03 "i"

**Kind**: extension. **Decision**: the card's own choice for where a domain's SCP11 mode comes from (changeable
back). **Clauses**: GP Amendment F v1.4 Table 4-1 (page 23); GP Amendment D v1.2 Table 5-1 (page 15); CIC v2.1
Table 3-4.

## What it is

A domain has one secure messaging mode. Its SCP11 sessions and the SCP11 "i" of its recognition data (GPCS v2.4 Table
H-1) carry b7, the S16 mode of GP Amendment F v1.4 Table 4-1, when the SCP03 "i" of its install parameter '81' has b1, the
S16 mode of GP Amendment D v1.2 Table 5-1. In S16 mode the C-MAC and the R-MAC of an SCP11 session are 16 octets; the
receipt stays the first MAC chaining value, as in S8.
<!-- core/src/sd_scp11.c:144 urdos_scp11_i_of --> <!-- core/src/sd_scp11.c:393 urdos_domain_scp03_i -->

## Why

Amendment F v1.4 says what S16 is, not how a domain is given it, and the card takes no SCP '11' entry in install
parameter '81' (its SCP11 "i" is computed from the keys the domain holds). One mode per domain, taken from the SCP03 "i"
that CIC v2.1 Table 3-4 lets the profile owner set, needs no new install parameter.
<!-- core/src/sd_install.c:1176 scp_taken -->

## How it is built

`urdos_scp11_i_of` (core/src/sd_scp11.c) adds b7 to the domain's SCP11 "i" when its SCP03 "i" has b1; MUTUAL AUTHENTICATE
and INTERNAL AUTHENTICATE open the session in that mode; GET DATA of the recognition data (core/src/sd_cmd.c) writes the
same "i".
<!-- core/src/sd_cmd.c:996 urdos_scp11_i_of -->

## How it is configured

The SCP03 "i" of the domain's install parameter '81' ('81 03' with b1 set): from the profile package or INSTALL [for
install].

## How it is operated

Nothing to operate: an off-card entity that opens SCP11 on the domain reads the mode from the recognition data.

## What it changes on the card, and what it never touches

The MAC length of the domain's SCP11 sessions and the "i" its recognition data shows; the keys and the SCP11 key
agreement are unchanged.

## Limits

The SCP11 "i" is one octet (b8 0); the second octet of Amendment F v1.4 Table 4-2 is not taken.

## Tests

`tests/test_scp11.c` (`test_scp11b_s16`): an SCP11b session on a domain of each mode against the test's own SCP11 host,
the recognition data's "i" held to the SCP03 "i".
<!-- tests/test_scp11.c:382 test_scp11b_s16 -->
