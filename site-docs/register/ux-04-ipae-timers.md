---
title: "UX-04: The IPAe polls on its own timers, never on STATUS"
state: in part
rows: [A370, A375]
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

# UX-04: The IPAe polls on its own timers, never on STATUS

**Kind**: extension. **Clauses**: SGP.32 v1.3 clauses 3.3.1, 3.3.2, Annex A.2 Table 30; TS 102 223 v18.3 clause 6.4.21.

## What it is

The IPAe reaches its eIM on TIMER MANAGEMENT timers of its own and on the Location status event, and never takes a turn
from STATUS. While the network is lost it polls on a shorter timer and, after a set number of failed attempts, triggers
the Profile Rollback where one is armed, and the Fallback Mechanism otherwise ([UX-21](ux-21-network-loss-trigger.md)). A
granted rollback also follows a set number of attempts in a row that did not reach the eIM. SGP.32 leaves when and how
often an IPAe polls to the implementation.

## Why

The IPAe's polling is done with timer management, not with STATUS and a poll interval, and with no STATUS at all. The
ProfileRollback follows failed attempts in a row, the count in RAM. The timers and the counts are settings, the loss
count has its default of 5, and the rollback count the same default.

## How it is built

The IPAe is in every default build ([UX-17](ux-17-ipae-default-and-toolkit-session.md)). Its timers are those of TIMER
MANAGEMENT: timer `01` is the poll, timer `02` the watchdog of a wait. <!-- core/include/urdos/ipae.h:56 URDOS_IPAE_TIMER -->

## How it is configured

The settings, each with a default <!-- core/include/urdos/ipae_settings.h:71 URDOS_IPAE_SETTINGS_TABLE -->: the first attempt, 30 s after the CAT session starts
<!-- core/include/urdos/ipae.h:87 URDOS_IPAE_FIRST_SECONDS -->; the poll interval, 3600 s
<!-- core/include/urdos/ipae.h:58 URDOS_IPAE_POLL_SECONDS -->; the retry wait, 60 s, doubled at each failure up to the
interval <!-- core/include/urdos/ipae.h:59 URDOS_IPAE_RETRY_SECONDS -->; the watchdog of a wait, 30 s
<!-- core/include/urdos/ipae.h:86 URDOS_IPAE_WAIT_SECONDS -->; the poll while the network is lost, 60 s; the attempts in a
row that did not reach the eIM before the Profile Rollback, 5 <!-- core/include/urdos/esipa.h:72 URDOS_ESIPA_ROLLBACK_AFTER -->;
the failed attempts while the network is lost before the Rollback or the Fallback, 5; and the flags that say what follows
them. The image sets them ([UX-18](ux-18-ipae-settings-in-the-image.md)); signed
commands change them at run time ([UX-20](ux-20-euicc-package-alternatives.md)). A timer value is 1 s to 24 h with a
resolution of 1 s (TS 102 223 v18.3 clause 6.4.21).

## How it is operated

After TERMINAL PROFILE the card asks SET UP EVENT LIST for the events of
[UX-27](ux-27-bip-agent-and-event-list.md) (with the IPAe active, Location status and Network Rejection as well) and starts timer `01`. An attempt starts on the first Location status with normal service or at the timer's expiry. A slice with nothing
to send yields with a TIMER MANAGEMENT. Nobody operates it from outside but through "poll now"
([UX-19](ux-19-poll-now.md)) and the signed commands of [UX-20](ux-20-euicc-package-alternatives.md).

## What it changes on the card, and what it never touches

The proactive commands it issues are those of SGP.32 Annex A.2 Table 30. Both counts of failed attempts are in RAM
([UX-21](ux-21-network-loss-trigger.md)). It never uses STATUS, POLL INTERVAL or MORE TIME.

## Limits

A terminal that does not offer TIMER MANAGEMENT or the events in its TERMINAL PROFILE leaves the IPAe closed for the CAT
session.

## Tests

`tests/test_ipae.c` (`test_timers`, `test_triggers`, `test_activation`); `tests/test_esipa_e2e.c`
(`test_rollback`, `test_no_rollback_without_grant`).
