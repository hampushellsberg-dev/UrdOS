---
title: "UX-18: The IPAe's settings and the initial eIM in the image"
state: built
rows: [A527, A528]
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

# UX-18: The IPAe's settings and the initial eIM in the image

**Kind**: extension. **Clauses**: SGP.32 v1.3 clause 3.8.5 (no interval named), clause 3.3.1 step 10, clauses 5.9.4, 5.9.16, 5.9.20; TS 102 223 v18.3 clause 6.4.21.

## What it is

The IPAe's timers, its counts and what it does on its own when the network is lost are settings kept on the platform. They
survive a reset and a power cycle, and a profile switch does not change them. The image builder writes the first settings
and the eIM the IPAe polls. After that only an eIM changes the settings, with ipaeSetSettings in a signed eUICC Package
([UX-20](ux-20-euicc-package-alternatives.md)); the terminal can neither read nor set them.

The settings, each with its range and default <!-- core/include/urdos/ipae_settings.h:71 URDOS_IPAE_SETTINGS_TABLE -->:

| Setting | Range | Default | Meaning |
|---|---|---|---|
| firstSeconds | 1 to 86400 | 30 | the first attempt of a CAT session |
| pollSeconds | 1 to 86400 | 3600 | the poll interval |
| retrySeconds | 1 to 86400, not above pollSeconds | 60 | the wait after a failed attempt, doubled at each next failure up to the interval |
| waitSeconds | 1 to 86400 | 30 | the watchdog of a wait for data |
| lostPollSeconds | 1 to 86400, not above pollSeconds | 60 | the poll while the network is lost ([UX-21](ux-21-network-loss-trigger.md)) |
| rollbackAfter | 0 to 255 | 5 | attempts in a row that did not reach the eIM, while a granted rollback waits, before ProfileRollback; 0 never |
| lossAttempts | 0 to 255 | 5 | failed attempts while the network is lost before the rollback or the fallback; 0 never |
| flags | lossRollback, lossFallback, mccPoll | all set | at lossAttempts: the Profile Rollback when one is granted; else the Fallback Mechanism when a Fallback Profile is there; a new country polls ([UX-22](ux-22-mcc-change-poll.md)) |

The numbers of seconds are TIMER MANAGEMENT's "1 second to 24 hours" (TS 102 223 v18.3 clause 6.4.21). SGP.32 names no
interval: clause 3.8.5 names the poll timer's expiration as a trigger and leaves its value. rollbackAfter is the
"SHOULD apply" of clause 3.3.1 step 10 (a result that cannot be sent for lack of connectivity), and lossAttempts and the
flags start the Profile Rollback and the Fallback Mechanism of clauses 5.9.16 and 5.9.20.

## Why

The image builder supports the IPAe's configuration, its timers among it, and an APDU updates the IPAe's poll timer;
fallback and rollback take the same configuration. Access to it is not open to the terminal alone but kept behind the
eIM's signature verification. rollbackAfter has the default 5, as lossAttempts has.

## How it is built

The settings code is in every build, with or without the IPAe: `core/src/ipae_settings.c`, with the table in
`urdos/ipae_settings.h`. Each range is checked by one function for the card's set command and for `urdos-mkimage` alike
<!-- core/src/ipae_settings.c:76 urdos_ipae_settings_valid -->. The IPAe reads the settings at each step that needs one
<!-- core/src/ipae_settings.c:150 urdos_ipae_settings_read -->; a set takes effect at the next timer.

The settings and the last country seen are platform items <!-- core/include/urdos/platform.h:341 X(IPAE_SETTINGS, 0x7068u -->:

| Item | Name | Holds | An OS update's factory reset |
|---|---|---|---|
| `7068` | IPAE_SETTINGS | the settings an eIM set, written only by ipaeSetSettings; 19 octets | removes it |
| `7069` | IPAE_SETTINGS_INITIAL | the settings the image was made with, written only by `urdos-mkimage`; 19 octets | keeps it |
| `706A` | IPAE_MCC | the last country code seen ([UX-22](ux-22-mcc-change-poll.md)); 4 octets | removes it |
| `706B` | | kept free | |

The reset rows are in `urdos/osupdate.h` <!-- core/include/urdos/osupdate.h:603 X(IPAE_SETTINGS -->. The card reads `7068`,
then `7069`, then its defaults; an item that is absent or damaged is passed over as an absent one, so an image made without
settings runs on the defaults.

The record is 19 octets: a version octet (1), five numbers of seconds of three octets each, big-endian (first, poll, retry,
wait, lost poll), rollbackAfter, lossAttempts and the flags (bit 0 lossRollback, bit 1 lossFallback, bit 2 mccPoll).

## How it is configured

In `urdos-build`, the `[ipae]` section and the `[[isd_r.eim]]` tables (the keys, ranges and defaults are on the
[urdos-build](../configuration/urdos-build.md) page and the generated [urdos-build keys](../reference/urdos-build-keys.md)
page) <!-- tools/urdos_build/ipae.py:78 read_ipae -->. Every value is held to the card's ranges and an unknown key is
refused, naming the key. A section that is absent writes no `7069`.

`[[isd_r.eim]]` is written as AddInitialEim's eimConfigurationDataList entry (SGP.32 v1.3 clause 5.9.4)
<!-- tools/urdos_build/ipae.py:168 read_entry -->. The eIM the IPAe polls (`ipae_polls`, default true) needs an FQDN, a TLS
trust and a retrieve protocol; the build refuses one that lacks any of them. `ports/host/slot_ipae.c` writes the section
and the entries into the image through the core's creation functions, in one transaction.

## How it is operated

The builder is run as for any image ([UX-10](ux-10-urdos-build.md)). At run time an eIM reads all settings with
ipaeReadSettings and sets one or more with ipaeSetSettings, both in a signed eUICC Package ([UX-20](ux-20-euicc-package-alternatives.md)).
The terminal can only ask for a poll ([UX-19](ux-19-poll-now.md)).

## What it changes on the card, and what it never touches

At run time the card writes `7068`, and only when a signed set changes a value; a set that changes nothing writes nothing and
is answered ok. The IPAe's own running (polls, timers, events) writes none of the settings. It never touches a profile, the
profiles' own eIM associations or the eIM Configuration Data.

## Limits

rollbackAfter and lossAttempts count only up to 255. The store writes on the IPAe's paths are: none in normal running, one
(`7068`) for a signed set that changes something, and one (`706A`) for a new country. Each write is one transaction of the
store, held by the power-cut suite on every geometry.

## Tests

`tests/test_ipae_settings.c`: `test_table` (the table transcribed a second time), `test_ranges`, `test_record`,
`test_precedence` (`7068`, then `7069`, then the defaults, a damaged item passed over), `test_power_cuts` (each write cut at
each flash operation, page and sector stores). `tests/test_urdos_build.py` `test_ipae_build` (the record, AddInitialEim
decoded and compared value by value, the whole image read back through GetEimConfigurationData, the refusals).
`tests/test_osupdate.c` (the reset rows). `tests/test_urdos_ext.py` and `tests/test_esipa_e2e.c` (`test_urdos_ext`) read and
set the settings through LoadEuiccPackage and ESipa.
