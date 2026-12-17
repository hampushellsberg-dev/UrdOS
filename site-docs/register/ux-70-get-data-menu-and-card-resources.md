---
title: "UX-70: GET DATA 'FF 1F' and 'FF 20' of TS 123 048 at a security domain"
state: built
rows: [A161]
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

# UX-70: GET DATA 'FF 1F' and 'FF 20' of TS 123 048 at a security domain

**Kind**: extension (objects another document reserves, and the coding of a figure past its field).
(row A161's recommendation). **Clauses**: ETSI TS 123 048 v5.9.0 clauses A.1.1.2, A.1.1.2.1 and A.1.1.2.2 (pages 28 and
29); TS 102 226 v19 clauses 8.2.1.0 (Table 8.1, page 23) and 8.2.1.7.0 (page 34); GPC UICC Configuration v2.0 Table 5-1
(page 27).

## What it is

A security domain answers GET DATA with P1 P2 `FF 1F` and `FF 20`, which TS 102 226 v19 clause 8.2.1.7.0 keeps
"Reserved for ETSI TS 123 048", as TS 123 048 v5.9.0 clause A.1.1.2 defines them:

1. `FF 1F`, Menu Parameters: the command data is `4F`, the length of an application's AID (5 to 16) and the AID, and
   nothing else (`6A 80` otherwise). The answer is the application's menu items, a position and an identifier for each,
   in the order of its menu entries, enabled or not; `6A 88` for an AID that has no menu entry.
2. `FF 20`, Card Resources: no command data (`67 00` otherwise). The answer is three octets: the free memory in two, the
   number of installed applets in one. Free memory past `FF FF` octets is `FF FF`; the card holds at most 16 applet
   instances, which one octet counts.

Neither answer has a tag or a length before it: clause A.1.1.2 tables the bytes alone.

## Why

TS 102 226 v19 Table 8.1 lists "GET DATA as case 4 command (for Menu parameters)" among the commands of remote
application management, and clause 8.2.1.7.0 reserves the two tags for TS 123 048, which defines them; the card answers
them for off-card tools that ask. The free memory is a figure of four octets on the card (`FF 21`); clause A.1.1.2.2 gives
it two, and says nothing of a larger figure.

## How it is built

`core/src/sd_cmd.c`: `menu_parameters` reads the AID and the menu entries of `urdos_sd_menu_entries`
(`core/src/sd_status.c`), `old_card_resources` counts the applets of both sides through the applet runtime's instances
and codes the free memory of `free_memory` (the one of `FF 21`) with `urdos_sd_free_two_octets`.
<!-- core/src/sd_cmd.c:1149 old_card_resources -->

## How it is configured

Not configured.

## How it is operated

An off-card entity sends GET DATA `FF 1F` with the `4F` of an application, or `FF 20`, through any receiver that takes
GET DATA at a security domain.

## What it changes on the card, and what it never touches

Nothing: both are read.

## Limits

The free memory is the free room of the card's store as `FF 21` counts it; "E²PROM" has no other meaning on this card.

## Tests

`tests/test_sd_cmd.c` (`test_get_data_objects`, `test_get_data_old_resources`: `FF 20` with no applet, with data
refused, the two octets past `FF FF`; `FF 1F` with AIDs of 4, 5, 16 and 17 octets, a tag other than `4F`, data longer
or shorter than its length, no data); `tests/test_sd_install.c` (`test_applet_status`: `FF 1F` of an applet with a menu
entry, its position and identifier, another AID `6A 88`, and `FF 20` counting it).
