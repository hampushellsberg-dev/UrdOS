---
title: "UX-29: The HPSIM's poll interval, an item of the image"
state: in part
rows: [A205]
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

# UX-29: The HPSIM's poll interval, an item of the image

**Kind**: extension. **Clauses**: TS 31.104 v19 clauses 8.3 and 8.5 (page 18).

## What it is

TS 31.104 clause 8.5: "The UICC will send a TIMER MANAGEMENT command with appropriate value, in order to be informed
when the next polling message shall be sent." The clause names no value. The card takes it from the platform item
`HPSIM_POLL_INTERVAL` (`706C`): four octets, the seconds between the end of one poll and the next, big-endian. Without
the item, with 0, or with an item of another length the HPSIM registers once (clause 8.3) and does not poll again.
<!-- core/include/urdos/platform.h:348 HPSIM_POLL_INTERVAL --> <!-- core/src/hpsim.c:133 urdos_hpsim_interval_platform -->

## Why

The interval is the HPSIM's own, an item of the platform set when the image is made, and not the store of the polling
timers per security domain, which the OS does not keep ([UX-08](ux-08-ras-polling.md)). The default is one registration
and no repeat, because the clause asks for the registration and leaves the interval to the issuer.

## How it is built

`core/src/hpsim.c`: when a poll's session has ended, the HPSIM asks the seam `urdos_hpsim_interval`, whose default reads
the item for the HPSIM's domain; it then runs TIMER MANAGEMENT for the next poll, at most 24 hours at a time.
<!-- core/src/hpsim.c:147 urdos_hpsim_interval --> <!-- core/src/hpsim.c:224 urdos_hpsim_interval -->
No function of the card writes the item: it is made with the image, and a factory reset keeps it (`URDOS_OSU_KEEP`).
<!-- core/include/urdos/osupdate.h:606 HPSIM_POLL_INTERVAL -->

## How it is configured

`urdos-build`: the `[hpsim]` table, key `poll_interval`, 0 to 4294967295 seconds; absent, no item. The image tool takes
it as the identity file `hpsim_poll_interval`. <!-- tools/urdos_build/plan.py:648 read_hpsim --> <!-- ports/host/slot.c:335 hpsim_poll_interval -->

## How it is operated

Nobody operates it: the terminal cannot read or set it, and no eUICC Package, OTA command or eCO changes it.

## What it changes on the card, and what it never touches

It sets when the HPSIM polls again. It never touches the IPAe's polling (UX-04, UX-18), the RAS polling of an applet
(UX-08) or any profile.

## Limits

The HPSIM polls only where a build's list of applications carries it.

## Tests

`tests/test_hpsim_interval.c`: the reader (absent, 0, one, three and four octets, five refused, another domain, no
platform), the item kept over a power cycle, and its write cut at every flash operation in the flash model's three
styles on both store geometries, the card reading the old interval or the new one after each cut;
`tests/test_hpsim.c` (`test_hpsim_poll`); `tests/test_urdos_build.py` (the item in the image, the refusals of
`hpsim.poll_interval`).
