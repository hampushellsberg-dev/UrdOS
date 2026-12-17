---
title: "UX-27: The BIP agent in every default build, and the session events asked after TERMINAL PROFILE"
state: in part
rows: [A146, A189, A233]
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

# UX-27: The BIP agent in every default build, and the session events asked after TERMINAL PROFILE

**Kind**: extension. **Clauses**: TS 102 226 v19 clause 9.2 (PUSH); TS 102 223 v18.3 clause 6.4.16 (SET UP EVENT LIST).

## What it is

The BIP agent, `urdos_bip_agent_application`, is among the default toolkit applications of both ports, beside the IPAe and the SCP81 agent. <!--
core/src/cattp_link.c:1086 urdos_bip_agent_application --> It carries out a PUSH of TS 102 226 and opens the channels of TS 102 223 that the sessions a PUSH asks for
need, so that a PUSH is carried out and its Proof of Receipt is sent. It asks events `09` (Data available), `0A` (Channel status) and `0D` (Local connection). <!--
core/src/cattp_link.c:1084 agent_events -->

The card's first SET UP EVENT LIST after TERMINAL PROFILE always asks Data available and Channel status, as the OS's own
session events, in every build whose list of toolkit applications is not empty, whichever of them are active, the IPAe
active or not. Where the profile offers them it also asks Local connection; with the IPAe active it asks Location
status (`03`) and Network Rejection (`12`), the events of [UX-21](ux-21-network-loss-trigger.md). An event the TERMINAL
PROFILE does not offer is not asked (TS 102 223 v18.3 clause 6.4.16). Each event goes to the owner of its channel, or to the application that asked for it. <!-- core/src/toolkit.c:392 events_asked --> <!-- core/src/toolkit.c:2677 applications_envelope -->

## Why

UrdOS's choice: the BIP agent serves the push and the driving of sessions, and the session's trigger events, data
available and channel status, are requested from the terminal as event triggers in the SET UP EVENT LIST. The card owns
the toolkit session by default, and a session that a PUSH or the IPAe opens ends in these events.

## How it is built

The agent is in the default list of both ports, after the IPAe and SCP81: `board_applications` in `ports/pico2/main.c`
<!-- ports/pico2/main.c:97 board_applications --> and `host_applications` in `ports/host/main.c`
<!-- ports/host/main.c:683 host_applications -->. No build option leaves it out of a default build; the list decides. A build
that leaves the agent out answers a PUSH `6D00` (an unknown instruction, P3 not taken as Lc) and never asks the agent.
<!-- core/src/rfm.c:498 push_taken --> The `91 XX` that the card
returns after TERMINAL PROFILE, because it has a SET UP EVENT LIST to issue, is the default.

## How it is configured

The events follow the TERMINAL PROFILE's bits of the terminal in use. The maximum of retries of the agent's CAT_TP links
is a build setting, [UX-52](ux-52-cattp-retries-setting.md).

## How it is operated

A PUSH has the status `6A80`, `6A86`, `6F00` or `9000` once the agent took it (TS 102 226 v19 clause 9.2;
`core/src/rfm.c`). The events reach the card as ENVELOPE (EVENT DOWNLOAD) after the SET UP EVENT LIST the card issued; a
terminal that does not offer an event gets no request for it.

## What it changes on the card, and what it never touches

The card issues proactive commands after TERMINAL PROFILE without waiting for the terminal. The channel table is RAM
(`core/src/toolkit.c`). The agent never touches the IPAe's own settings, the SCP81 agent's keys or a profile's files.

## Limits

A terminal that declares IPAd support leaves the IPAe inactive, and the card then issues only what the BIP agent and the
other active applications ask. A build that leaves the agent out keeps PUSH at `6D00`.

## Tests

`tests/test_bip_channels.c` (`test_push_cattp`, `test_push_rules`, `test_push_no_answer`, `test_push_tcp_ota`);
`tests/test_ota_gaps.c` (`test_a233_unlisted`: the `6D00` of a build without the agent); `tests/test_cat_runtime.c`
`test_event_list`; `tests/test_admin19.c` (the channel events to the channel's owner).
