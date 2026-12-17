---
title: "Operation"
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

# Operation

What the card does, from power-up on. Each statement names the file that holds it, or the decision that fixes it. Where
a behaviour is UrdOS's own or departs from a standard, the page links its entry in the
[register](../register/index.md).

- [Power-up and reset](power-up.md): the ATR, PPS, what a reset clears, the first commands a terminal sends.
- [The toolkit session](toolkit-session.md): TERMINAL PROFILE, what the card issues on its own, `91 XX`, FETCH and
  TERMINAL RESPONSE.
- [Status words](status-words.md): Table 10.16 and how it is held, the answers for unknown classes and instructions.
- [Remote management](remote-management.md): SMS-PP download, secured packets, PUSH, RFM, SCP80, SCP81, SCP03.
- [The eUICC's defaults](euicc-defaults.md): the ISD-R, the ES10 gate, the IPAe and the IPAd, the eIM configuration.
- [Workstation and board compared](workstation-and-board.md).
- [APDU flows and processes](flows/index.md): one page per flow, with its sequence diagram.

The card owns the toolkit session. After TERMINAL PROFILE it issues what its own session events and its active
applications ask (the SET UP EVENT LIST, the IPAe's timers, PROVIDE LOCAL INFORMATION, the channels) without waiting for
the terminal. The IPAe is in every default build and active unless the terminal declares IPAd support; the BIP agent is
in every default build too ([UX-17](../register/ux-17-ipae-default-and-toolkit-session.md),
[UX-27](../register/ux-27-bip-agent-and-event-list.md)).
