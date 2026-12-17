---
title: "APDU flows and processes"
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


# APDU flows and processes

Each page follows one flow from what starts it to what the card keeps afterwards: a sequence diagram with the
terminal, the card and the application inside it, the commands as the card builds them, every status word at each step
with its source, the clauses, and the tests that walk it. A statement the code holds cites the code; a statement a
decision fixes cites the decision. The pages under [Operation](../index.md) give the overview.

| Flow | Trigger | Page |
|---|---|---|
| Power-up and reset | the terminal raises VCC, clock and RST; a warm reset | [Power-up and reset](power-up.md) |
| File access | SELECT and the commands of TS 102 221 on files and channels | [File access](file-access.md) |
| PIN | VERIFY, CHANGE, DISABLE, ENABLE and UNBLOCK PIN | [PIN](pin.md) |
| AUTHENTICATE and GET IDENTITY | the network's challenge through the terminal; a request for the concealed identity | [AUTHENTICATE and GET IDENTITY](authenticate.md) |
| The toolkit session | TERMINAL PROFILE after a reset | [The toolkit session](toolkit-session.md) |
| BIP and OTA | an SMS-PP download ENVELOPE; a PUSH; a CAT_TP link | [BIP and OTA](bip-ota.md) |
| HTTP admin and RAS polling | a triggering message, or the polling applet in the profile's MNO-SD asking for a session | [HTTP admin and RAS polling](http-admin.md) |
| RFM and RAM | a Command Packet or HTTP request addressed to an RFM or RAM instance | [RFM and RAM](rfm-ram.md) |
| GlobalPlatform secure channels | INITIALIZE UPDATE, or the SCP11 authentication commands, to a security domain | [GlobalPlatform secure channels](gp-secure-channels.md) |
| eUICC profile download | the LPA's or IPA's GetEUICCInfo1 and GetEUICCChallenge | [Profile download](euicc-download.md) |
| eUICC management | ES10c commands; an eUICC Package from the IPAe or an IPAd; the IPAe's timer, "poll now", a network loss or a new mobile country code | [Profile management and eUICC Packages](euicc-management.md) |
| The OS update and termination | the OS Manager's SELECT; a detected fault; TERMINATE CARD USAGE | [The OS update and termination](os-update-and-termination.md) |
