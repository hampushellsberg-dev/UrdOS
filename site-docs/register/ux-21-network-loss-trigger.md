---
title: "UX-21: Network loss, attempts, and the Fallback or Rollback trigger"
state: in part
rows: [A366, A531]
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

# UX-21: Network loss, attempts, and the Fallback or Rollback trigger

**Kind**: extension. **Clauses**: SGP.32 v1.3 clauses 2.11.1.1.3, 3.3.1 step 10, 5.9.16, 5.9.20, 6.3.2.6; TS 102 223 v18.3 clauses 6.4.15 and 7.5.4; TS 31.111 v19.4 clause 7.5.2.

## What it is

The IPAe learns from the terminal when the network is lost. While it is lost the IPAe polls on a short timer and counts the
attempts that fail. When the count reaches the set number it acts on its own: the Profile Rollback where one is granted,
else the Fallback Mechanism where a Fallback Profile is there, else nothing. The count is kept in RAM only. SGP.32 v1.3
leaves the detection of a permanent loss of connectivity to the device (the NOTE on page 36, clause 2.11.1.1.3: "implementation
specific"); the IPAe doing it is an extension.

**What the IPAe reads.** Its SET UP EVENT LIST asks for Location status (`03`, TS 102 223 v18.3 clause 7.5.4) and Network
Rejection (`12`, TS 31.111 v19.4 clause 7.5.2), as far as the TERMINAL PROFILE offers them
<!-- core/src/ipae.c:78 ipae_events -->. Network Rejection is the network status event: it reports a refusal that Location
status may not show. Access Technology Change (`0B`) is not asked, because a change of technology leaves the service as
Location status reports it; Data Connection Status Change (`1D`) is not asked, because Channel status already reports the
IPAe's own channel.

| Event | The network is |
|---|---|
| Location status, limited service | lost |
| Location status, no service | lost |
| Network Rejection | lost, counted as limited service |
| Location status, normal service | not lost |

At the first attempt of a CAT session, when no Location status has come, the IPAe asks PROVIDE LOCAL INFORMATION (location,
clause 6.4.15) and goes on with its chain whatever the answer ([UX-22](ux-22-mcc-change-poll.md)).

**What it does while the network is lost** <!-- core/src/ipae.c:2559 ipae_event --> <!-- core/src/ipae.c:1931 card->ipae_loss.count++ -->:

1. At the change to lost, the IPAe starts the lost poll's timer (lostPollSeconds, 60 s by default).
2. Each expiry of the timer is an attempt that fails for lack of service. The IPAe opens no channel for it: without service
   the terminal would refuse OPEN CHANNEL, so the outcome is the same, and the count does not depend on how a modem refuses.
   The count in `card->ipae_loss` goes up by one.
3. At lossAttempts failed attempts (5 by default; 0 never) <!-- core/src/esipa.c:2692 esipa_lost -->:
   - with lossRollback set and a rollback granted: the Profile Rollback;
   - else with lossFallback set and a Fallback Profile there: the Fallback Mechanism;
   - else nothing.
4. The count goes back to 0 and the timer goes on.

Normal service sets the count to 0, an attempt starts at once, and the regular poll takes over.

**Two counts.** The IPAe keeps two counts of failed attempts, each a setting ([UX-18](ux-18-ipae-settings-in-the-image.md)),
each 5 by default:

| Count | Setting | What feeds it | What it starts |
|---|---|---|---|
| failed attempts while the service is none or limited | lossAttempts | an expiry of the lost poll's timer <!-- core/src/ipae.c:1931 card->ipae_loss.count++ --> | the Profile Rollback, else the Fallback Mechanism |
| attempts in a row that did not reach the eIM while a granted rollback waits | rollbackAfter | an attempt that ends without reaching the eIM: no DNS server, a DNS answer that gives none, a retry refused, no service, no answer, the link dropped, no data, a refused TLS session <!-- core/src/esipa.c:650 urdos_esipa_unreachable --> <!-- core/src/esipa.c:2759 unreached++ --> | the Profile Rollback (SGP.32 v1.3 clause 3.3.1 step 10, "SHOULD apply") |

An attempt that fails while the service is normal (a refused TLS session, for one) does not count towards lossAttempts; it
counts towards rollbackAfter where the list above names its reason. With no rollback granted, no number of such attempts
switches a profile. An attempt that ends well or reached the eIM sets the rollback count to 0.

**What the fallback owes.** After its own Fallback Mechanism the IPAe owes every Associated eIM StateChangeCause fallback(1),
"for change(s) following fallback requested by IPA" (clause 6.3.2.6), kept in the platform item IPAE_STATE and told in the
first GetEimPackage over the Fallback Profile <!-- core/src/esipa.c:727 urdos_esipa_own_change -->. The IPAe does not run
ReturnFromFallback on its own: it cannot tell whether the profile before the fallback would have service again, so that stays
the eIM's or an IPAd's.

## Why

The fallback needs a way to know when the network is lost: the location status of PROVIDE LOCAL INFORMATION, with events set
up for network rejection, network status and location status. When the card receives no service or limited service from the
modem it starts a short poll timer of one minute; how many attempts to reach the eIM come before the rollback or the fallback
is triggered is a setting, 5 by default. The count is kept in RAM, not in non-volatile memory, whose write cycles it would
consume on a real card; a modem firmware that power cycles the card resets it each time. The Profile Rollback follows failed
attempts in a row that did not reach the eIM, the count in RAM; that count has the default 5, as the loss count has, and what
counts towards the loss count is an attempt to reach the eIM that fails while the service is none or limited.

## How it is built

In every build with the IPAe ([UX-17](ux-17-ipae-default-and-toolkit-session.md)). The loss count is `card->ipae_loss`: kept
over a warm reset (`urdos_card_reset`), cleared at power off and power on, and never written to the store. The rollback count
is in the ESipa client's RAM state. The two actions are the IPA's own functions of `core/src/psmo.c`
(`urdos_psmo_ipae_rollback`, `urdos_psmo_ipae_fallback`), run under SGP.32's conditions, the same code an eIM's operations of
[UX-20](ux-20-euicc-package-alternatives.md) use.

## How it is configured

lostPollSeconds, lossAttempts, rollbackAfter and the flags lossRollback and lossFallback are settings of
[UX-18](ux-18-ipae-settings-in-the-image.md). The lost poll's timer is not the retry wait of [UX-04](ux-04-ipae-timers.md):
while the network is lost the IPAe arms lostPollSeconds in its place.

## How it is operated

Nobody operates the trigger: the terminal's events drive it. The Fallback Mechanism and the Profile Rollback can also be
started by hand, by a signed PSMO alternative ([UX-20](ux-20-euicc-package-alternatives.md)). The terminal's "poll now" is
answered noService while the network is lost ([UX-19](ux-19-poll-now.md)).

## What it changes on the card, and what it never touches

It may enable the Fallback Profile or the profile that was enabled before a switch, as clauses 5.9.20 and 5.9.16 say, with
the REFRESH after it, and it owes StateChangeCause fallback(1) after a fallback. It writes nothing to the store for either
count. It never touches the settings or the eIM Configuration Data.

## Limits

A modem that power-cycles the card while there is no service starts the loss count again each time, so the Profile Rollback
or the Fallback Mechanism may not be reached in that loop. The count is in RAM so that no loop wears the flash.

The IPAe does not return from the Fallback Profile on its own (the second MAY of clause 2.11.1.1.3).

## Tests

`tests/test_ipae.c` (`test_loss`, with scripted ENVELOPEs: Network Rejection gives limited service and the lost poll's timer;
five expiries take the count from 1 to 4 and then call the action once with the flags and set the count back to 0; no flash
write; normal service resets the count; the count is kept over `urdos_card_reset` and is 0 after power off and power on;
lossAttempts 0 never acts; `test_chain`: PROVIDE LOCAL INFORMATION in the chain; `test_triggers`).
`tests/test_negative_ipae.c` (`test_no_fallback_from_one_event`: one event, the first lost poll and four more switch nothing;
a power cycle starts the count again; the fifth of one card session runs the Fallback Mechanism with one REFRESH and
StateChangeCause fallback(1) owed to the eIM; the eIM is never reached. `test_refused_channels_switch_nothing`: channels
refused with normal service switch nothing and leave the loss count at 0). `tests/test_esipa_e2e.c` (`test_rollback`,
`test_no_rollback_without_grant`).
