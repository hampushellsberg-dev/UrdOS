---
title: "UX-10: urdos-build, the image builder"
state: in part
rows: [A432, A519, A523]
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

# UX-10: urdos-build, the image builder

**Kind**: extension. **Clauses**: each value held to its own clause (SGP.22, SGP.32, GPCS, TCA Profile Package).

## What it is

One tool that turns a TOML configuration into the store image, the signed OS image and the Pico 2 board file, makes
the signed orders of the OS's life, and inspects any of them. It never talks to a board. No standard defines a card
image or a personalisation tool for this card.

## Why

Whoever makes an image configures the ISD-R as they wish, through the image builder, and loads the EUM certificate
themselves per image, so that the project does not distribute it. The builder covers every order, has five surfaces,
and takes the IPAe's settings and the initial eIM.

## How it is built

`tools/urdos_build.py` and `tools/urdos_build/`; it calls `build/host/urdos-mkimage`. <!-- tools/urdos_build/plan.py:610 profile_slots -->

## How it is configured

The whole of [urdos-build](../configuration/urdos-build.md); every key, range and default is on the generated page [urdos-build
keys](../reference/urdos-build-keys.md). The ISD-R's configuration covers the default SM-DP+ address, the root SM-DS, the eIM associations,
the IPAe's polling ([UX-18](ux-18-ipae-settings-in-the-image.md)), the Rules Authorisation Table, notification handling and the MEP mode.
`store.profile_slots` is 2 to 64, default 16, passed to `urdos-mkimage --slots`. <!-- tools/urdos_build/plan.py:615
integer; tools/urdos_build/build.py:130 --slots -->

## How it is operated

Commands `check`, `build`, `keygen`, `boot-keys`, `order`, `inspect`, `card-request` and `card-install` (the only two that drive a card,
the workstation card of a build's store, [UX-93](ux-93-identity-born-on-the-card.md)), `gui`; the shell (`--cmd`, `--stdin`); `--json`;
exit codes 0 done, 1 refused, 2 usage, 3 failed; a library API (`tools/urdos_build/api.py`). The user copies `board.uf2`
to the board's drive.

## What it changes on the card, and what it never touches

It writes files into an empty folder the user names. It carries no key and no certificate, test ones included: every
build names the EUM certificate, and the EUM key where the tool signs the eUICC certificate, as files the user supplies,
and a build without them is refused. It never writes a board.

## Limits

The ISD-R's AID, privileges, life cycle and install parameters are fixed by SGP.22 and SGP.32 and are refused when given;
the ISD-A's are configured as any security domain's are. The ISD-R's key sets are an extension of their own
([UX-12](ux-12-isd-r-key-sets.md)).

## Tests

`tests/test_urdos_build.py` (the refusals table, a whole build of `docs/urdos-build.example.toml` held octet for octet).
