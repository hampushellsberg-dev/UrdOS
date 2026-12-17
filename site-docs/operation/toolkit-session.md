---
title: "The toolkit session"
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

# The toolkit session

TS 102 223 v18.3 and TS 102 221 v18.4 clause 14.6. The card owns the toolkit session: after TERMINAL PROFILE it
issues what it needs without waiting for the terminal
([UX-17](../register/ux-17-ipae-default-and-toolkit-session.md),
[UX-27](../register/ux-27-bip-agent-and-event-list.md)).

## TERMINAL PROFILE

`core/src/terminal.c`: P1 and P2 must be 0 (`6A86`), the data not empty (`6700`); nothing about the content is checked.
The profile is kept in RAM (at most 64 octets) for the card session and voided by a reset or a performed REFRESH
"eUICC Profile State Change". Every proactive command the card issues is gated on its bit in the profile
(`urdos_terminal_offers`). On receipt the card computes the events it asks, owes a SET UP EVENT LIST when there are any
and byte 5 b1 is offered, and runs every application's `on_profile` hook. The answer is `91 xx` when a command is now
pending, else `90 00`; a default card owes its SET UP EVENT LIST, so `91 xx` is the default answer
<!-- core/src/toolkit.c:392 events_asked -->.

## The events the card asks

The first SET UP EVENT LIST after TERMINAL PROFILE asks <!-- core/src/toolkit.c:392 events_asked -->:

| Event | Asked |
|---|---|
| Data available `09`, Channel status `0A` | always, as the OS's own session events, the IPAe active or not |
| Local connection `0D` | by the BIP agent |
| Location status `03` and Network Rejection `12` | while the IPAe is active <!-- core/src/ipae.c:78 ipae_events --> |
| the events of registered applets | while the applet's profile is enabled |

Each event is asked only when the TERMINAL PROFILE offers it (TS 102 223 v18.3 clause 6.4.16). Each event goes to the
owner of its channel, or to the application that asked it, and an event only the OS asked for is answered `90 00` and dropped
<!-- core/src/toolkit.c:2677 applications_envelope -->.

## What the card issues

The default application list of both ports is the IPAe, the SCP81 session engine and the BIP agent, in that order, and `urdos-host` has the
USAT Interpreter after the IPAe ([UX-56](../register/ux-56-usat-interpreter-in-the-toolkit-runtime.md))
<!-- ports/host/main.c:683 host_applications --> <!-- ports/pico2/main.c:97 board_applications -->. The IPAe is inactive for a card session whose TERMINAL CAPABILITY
declares IPAd support (tag `84` b1); the card then issues only what its other active applications and its own session
events ask. With the IPAe active the card issues, on its own, the IPAe's TIMER MANAGEMENT, PROVIDE LOCAL INFORMATION and
the channels of its polls.

The service tables follow what the card does. `URDOS_HAS_TOOLKIT` is split by function, and a service of EF.UST or
EF.IST is kept at installation where the card does what it names: among them UST service 29 (SMS-CB data download, whose
ENVELOPE the card handles) and UST service 80 (the connectivity parameters its own BIP channels use)
<!-- core/include/urdos/features.h:63 URDOS_HAS_SMS_CB_DOWNLOAD --> <!-- core/include/urdos/features.h:66 URDOS_HAS_NCP_IP -->.

After every command whose transaction held, the runtime issues at most one command, in this order, while the slot is
idle and a profile was received (`core/src/toolkit.c` `urdos_toolkit_after_command`): a REFRESH of the ISD-R that found
the slot taken; SET UP EVENT LIST; SET UP MENU; POLL INTERVAL or POLLING OFF (only when an applet asked); a Proof of
Receipt by SEND SHORT MESSAGE; one turn for each registered application, round robin; the applets registered for the
proactive handler.

Other sources: REFRESH after an enable or disable with the refresh flag (mode `09` when byte 34 b6 is offered, else `04`) and after a memory reset that deleted the enabled profile
(mode `04` always); the Immediate and Error Actions of a remote management script (DISPLAY TEXT, PLAY TONE, REFRESH in any mode; the build's default issues all of them,
`urdos_rfm_actions_issued`); the channels of a PUSH (the BIP agent) and of an HTTP Administration Session (the SCP81 session engine).

## The applets

The CAT runtime of TS 102 241 v18.1 clause 6 triggers the toolkit applets installed on the card: those of the ISD-A's
space and those of the enabled profile, made by INSTALL [for install] or by a PE-Application's `instanceList` (decision
125). An instance's registrations (menu items, events, timers, TAR
values) are kept in the store with it. They are live while the instance is selectable and not LOCKED (clause 6.1.0,
page 14) and its profile is enabled; a profile that is being installed
or is disabled triggers none of its applets. A change of the enabled profile makes the old profile's registrations
dormant and the new one's live, and the card issues SET UP MENU and SET UP EVENT LIST again for what changed.

ENVELOPE (menu selection `D3`, event download `D6`, timer expiration `D7`, SMS-PP download `D1` as an unformatted
message or a Command Packet to an applet's TAR) and the
turns after a command reach the instance's `processToolkit` through its `ToolkitInterface` object, which the runtime
asks for with `getShareableInterfaceObject(null, 1)` (clause 6.7.0). A turn that the terminal's command starts is part
of that command's transaction. A turn after a command, and the resumption after a TERMINAL RESPONSE, run in a
transaction of the card's own, committed when the applet returns or waits.
When the store refuses that transaction, nothing of the turn is kept and the terminal's answer stays what it was (clause
6.1.0: the terminal is not adversely affected by a failure of an applet).

An applet that waits in `ProactiveHandler.send()` keeps its frames and what it made before it waited (the arrays of
`makeGlobalArray`, the global arena, its OneShot objects) through every other invocation meanwhile: another applet's
turn, or the `install()` and `processData` of a download. It is
active (JCRE 3.1 clause 11.3.4.1): a DELETE of it is answered `69 85`, and a requested object deletion waits until no
applet is suspended. While its command is pending, EnableProfile
answers catBusy (SGP.22 v2.7 clause 5.7.16, page 218). The TERMINAL RESPONSE resumes it with `send()`'s result. A
reset or a change of the enabled profile ends its invocation without resuming it <!-- core/src/toolkit.c:85 urdos_toolkit_clear -->,
and so does a failed transaction of the command it waited in <!-- core/src/toolkit.c:2469 urdos_toolkit_undo_suspension -->;
what it held is given back.

After a command that held, the applets hear of what it changed (TS 102 241 v18.1 clause 6.2;
[UX-32](../register/ux-32-file-updates-and-memory-monitoring.md)). Each UPDATE BINARY, UPDATE RECORD, INCREASE and SET
DATA of the terminal raises EVENT_EXTERNAL_FILE_UPDATE to the applets that registered the file or a directory above it:
Device Identities terminal to UICC, the AID of an ADF, the File List with the file's path from the MF (an SFI turned
into its identifier, `3F00 7FFF` for an ADF), and the File Update Information: the offset or the absolute record and
the octets updated, or a BER-TLV object's tag and length (the tag alone when deleted or aborted)
<!-- core/src/card.c:1402 urdos_file_event_take -->. An RFM command string raises EVENT_REMOTE_FILE_UPDATE once, after the string, to each applet with
the files it registered in the string's order; a file the string deleted is left out <!-- core/src/rfm.c:797 urdos_file_event_take --> <!-- core/src/toolkit.c:3342 raise_remote -->.
An applet's own `uicc.access` FileView raises neither. An UPDATE RECORD of EF SMS that stores a received SMS-DELIVER
raises EVENT_UNFORMATTED_SMS_PP_UPD (TS 31.130 v19.2.0 clause 6.2) with the record's number and status, its address and
its TPDU <!-- core/src/toolkit.c:3451 raise_sms -->; one that stores a Command Packet raises EVENT_FORMATTED_SMS_PP_UPD to
the applet of its TAR, the packet deciphered and its counter taken, and an SMS data download over several records is
linked first ([UX-49](../register/ux-49-formatted-and-linked-messages.md)). A program or erase the flash refuses, or a page of the store found lost, raises
EVENT_MEMORY_FAILURE after the next command, once per applet in the card's life <!-- core/src/toolkit.c:3279 urdos_toolkit_memory_failure -->.

## `91 XX`

`core/src/proactive.c` `urdos_proactive_status`: only when a command is pending (issued, not fetched) and a TERMINAL
PROFILE was received, `90 00` becomes `91 LL` with LL the length of the `D0` object; `62 F1` becomes `62 F2` and
`63 F1` becomes `63 F2`. Not applied to `61 xx`, to an R-MAC-protected answer, or after SUSPEND UICC.

## FETCH and TERMINAL RESPONSE

FETCH: nothing issued `6900`; a Le larger than the command `6C LL`; equal, the command and `90 00`; smaller, Le octets
and `61 xx`. A command fetched and not answered is handed out again.

TERMINAL RESPONSE: nothing fetched `6900`; Command details and Result are required; Command details must name the
command or be number `00`; a general result outside clause 8.12 is not understood. Understood: `90 00`. Not understood:
`6F00` ([UX-24](../register/ux-24-terminal-response-6f00.md)). A fetched command not answered within 32 other commands
is abandoned ([UX-25](../register/ux-25-proactive-patience.md)). A command never fetched stays pending for the card
session and its `91 xx` follows every `90 00`.

## ENVELOPE

`core/src/terminal.c` `urdos_cmd_envelope`, TS 101 220 v19 Table 7.17 whole: `D1` SMS-PP download to the secured
packet layer; `D2` Cell Broadcast and `D9` USSD to the same when formatted, else to the applets of their unformatted events;
`D3` menu selection, `D4` call control and `D5` MO SMS control to the applet that registered, its posted data the
answer, else `90 00`; `DB` MMS notification to the applets of EVENT_UNRECOGNIZED_ENVELOPE; `D6` event download only for an event the card registered; `D7`
timer expiration to the application or applet that owns the timer; `DA`, `DC`, `DD`, `DF` and `E0`, reports, `90 00`;
`DB` that no applet takes `6F00`; tags the card does not take or outside the table `6A81`; `9300` when the toolkit is busy. STATUS never starts the IPAe ([UX-04](../register/ux-04-ipae-timers.md)).
