---
title: "Flow: the toolkit session"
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

# Flow: the toolkit session

**Starts it**: the terminal's TERMINAL PROFILE in each card session. **Clauses**: TS 102 221 v18.4 clause 14.6 and
Tables 10.7 to 10.9 (`91 XX`, `62 F2`, `63 F2`); TS 102 223 v18.3 clauses 6.3 to 6.10 (the proactive session), 6.4.16
(SET UP EVENT LIST), 7.5 (event download), 8.12 (general results); TS 101 220 v19 Table 7.17 (ENVELOPE tags); TS 102
241 v18.1 clause 6.2 (the applets' events). The card owns the toolkit session: after TERMINAL PROFILE it issues what
it needs without waiting for the terminal ([UX-17](../../register/ux-17-ipae-default-and-toolkit-session.md),
[UX-27](../../register/ux-27-bip-agent-and-event-list.md)). The [toolkit session page](../toolkit-session.md) states
the same rules command by command; this page gives the order of events.

## Sequence

```mermaid
sequenceDiagram
    participant T as Terminal
    participant C as Card (the OS)
    participant A as Application (IPAe, BIP agent, SCP81 engine, applet)
    T->>C: 80 AA 00 00 Lc A9 .. (TERMINAL CAPABILITY)
    C-->>T: 90 00
    alt tag 84 b1 (IPAd) declared
        Note over C,A: the IPAe inactive for this card session
    else no IPAd declared
        Note over C,A: the IPAe active
    end
    T->>C: 80 10 00 00 Lc profile (TERMINAL PROFILE)
    C->>A: on_profile, events asked
    Note over C: 09 and 0A always, 0D for the BIP agent, 03, 12 and the network events with the IPAe active
    Note over C: each event only if the profile offers it
    C-->>T: 91 LL
    T->>C: 80 12 00 00 LL (FETCH)
    C-->>T: D0 .. 81 03 nn 05 00 .. 99 events, 90 00 (SET UP EVENT LIST)
    T->>C: 80 14 00 00 Lc 81 03 nn 05 00 .. 83 01 00 (TERMINAL RESPONSE)
    opt the IPAe active
        C-->>T: 91 LL
        T->>C: FETCH
        C-->>T: TIMER MANAGEMENT (timer 01, the first attempt), 90 00
        T->>C: TERMINAL RESPONSE
    end
    C-->>T: 90 00 (or 91 LL for the next command)
    T->>C: 80 C2 00 00 Lc D6 .. 99 01 event .. (ENVELOPE event download)
    C->>A: the event, to the channel's owner or the application that asked it
    C-->>T: 90 00 or 91 LL
    T->>C: 80 C2 00 00 Lc D7 .. A4 01 id .. (ENVELOPE timer expiration)
    C->>A: the timer's owner
    C-->>T: 90 00 or 91 LL
```

## Steps

1. **TERMINAL PROFILE** `80 10 00 00` Lc. P1 and P2 must be 0 (`6A86`), the data not empty (`6700`); the content is
   not checked <!-- core/src/terminal.c:133 urdos_cmd_terminal_profile -->. The profile is kept in RAM, at most 64
   octets <!-- core/include/urdos/toolkit.h:38 URDOS_TERMINAL_PROFILE_MAX -->, for the card session. Every proactive
   command the card issues is gated on its bit <!-- core/src/toolkit.c:110 urdos_terminal_offers -->.
2. **What is owed.** The events asked are the OS's own session events, Data available `09` and Channel status `0A`,
   always, and those the active applications and registered applets ask for
   <!-- core/src/toolkit.c:392 events_asked -->: Local connection `0D` by the BIP agent
   <!-- core/src/cattp_link.c:1084 agent_events -->, Location status `03` <!-- core/src/ipae.c:78 ipae_events -->,
   Network Rejection `12` by the active IPAe. Each is asked
   only as far as the profile offers it. SET UP EVENT LIST is owed when that set is not empty and the profile offers
   byte 5 b1, so a default card answers TERMINAL PROFILE with `91 XX`; each application's
   `on_profile` runs; the applets get EVENT_PROFILE_DOWNLOAD <!-- core/src/toolkit.c:546 urdos_toolkit_profile -->.
3. **One command per terminal command.** After every command whose transaction held, while the slot is idle, the card
   issues at most one command, in this order: a REFRESH of the ISD-R that found the slot taken, SET UP EVENT LIST, SET
   UP MENU, POLL INTERVAL or POLLING OFF, a Proof of Receipt by SEND SHORT MESSAGE, one turn for each application in
   round robin, then the applets registered for the proactive handler
   <!-- core/src/toolkit.c:1240 urdos_toolkit_after_command -->.
4. **`91 XX`.** A command issued and not fetched turns the command's final `90 00` into `91 LL` (LL the length of
   the `D0` object), `62 F1` into `62 F2` and `63 F1` into `63 F2`, only after a TERMINAL PROFILE in this session
   <!-- core/src/proactive.c:163 urdos_proactive_status -->. It is not applied to `61 XX`, to an R-MAC-protected
   answer <!-- core/src/card.c:1603 urdos_proactive_status -->, or after SUSPEND UICC.
5. **FETCH** `80 12 00 00` Le <!-- core/src/proactive.c:219 urdos_cmd_fetch -->. Nothing issued: `6900`. Le larger
   than the command: `6C LL`, the command stays pending. Equal: the command and `90 00`. Smaller: Le octets and
   `61 XX`. A command fetched and not answered is handed out again.
6. **TERMINAL RESPONSE** `80 14 00 00` Lc <!-- core/src/proactive.c:318 urdos_cmd_terminal_response -->. Nothing
   fetched: `6900`. Command details and Result are required; Command details must name the command or be number `00`;
   the general result must be one of clause 8.12. Understood: `90 00`. Not understood: `6F00`
   ([UX-24](../../register/ux-24-terminal-response-6f00.md)). Either way the slot returns to idle and the issuing
   application gets the outcome <!-- core/src/toolkit.c:1399 urdos_toolkit_outcome -->.
7. **Patience.** A fetched command not answered within 32 other commands is abandoned as unanswered
   <!-- core/include/urdos/toolkit.h:149 URDOS_PROACTIVE_PATIENCE -->
   ([UX-25](../../register/ux-25-proactive-patience.md)). A command never fetched stays pending for the card session,
   and its `91 LL` follows every `90 00`.
8. **Results of the runtime's own commands.** SET UP EVENT LIST performed: the events listed are registered; any
   other result: no event is registered, and the list is owed again only when the set asked changes or at the next
   TERMINAL PROFILE. A REFRESH with mode `09` performed voids the terminal profile: nothing is issued until a new one.
9. **The applets.** The applets triggered are the instances of the ISD-A's space and of the enabled profile, made by
   INSTALL [for install] or by a PE-Application, that are selectable and not LOCKED (TS 102 241 v18.1 clause 6.1.0,
   page 14). A turn the terminal's command starts is in that command's
   transaction; a turn after a command and a resumption after TERMINAL RESPONSE are in a transaction of the card's own. An applet that waits in `send()` keeps its frames and what it made
   before it waited through any other invocation meanwhile (another applet's turn, a download's `install()` and
   `processData`); it is active, so a DELETE of it is answered
   `69 85` (JCRE 3.1 clause 11.3.4.1). TERMINAL RESPONSE resumes it. A reset, a change of the enabled profile or a
   failed transaction of the command it waited in ends it without resuming it
   <!-- core/src/toolkit.c:85 urdos_toolkit_clear --> <!-- core/src/toolkit.c:2469 urdos_toolkit_undo_suspension -->.
10. **Files, stored messages and memory.** After a command that held, before the turns of step 3, the applets hear of
    what it changed (TS 102 241 v18.1 clause 6.2; [UX-32](../../register/ux-32-file-updates-and-memory-monitoring.md)):
    EVENT_EXTERNAL_FILE_UPDATE after the terminal's UPDATE BINARY, UPDATE RECORD, INCREASE or SET DATA, with Device
    Identities terminal to UICC, the File List of the file and its File Update Information
    <!-- core/src/card.c:1402 urdos_file_event_take -->; EVENT_REMOTE_FILE_UPDATE after an RFM command string, network to UICC, each applet with the
    files it registered, a file the string deleted left out <!-- core/src/rfm.c:797 urdos_file_event_take --> <!-- core/src/file_events.c:264 urdos_file_event_drop --> <!-- core/src/toolkit.c:3342 raise_remote -->;
    EVENT_UNFORMATTED_SMS_PP_UPD after an UPDATE RECORD of EF SMS that stores a received SMS-DELIVER (TS 31.130 v19.2.0
    clause 6.2) <!-- core/src/toolkit.c:3451 raise_sms -->; EVENT_MEMORY_FAILURE once per applet in the card's life after the store found a failure
    it could not recover from <!-- core/src/store.c:931 urdos_store_failure --> <!-- core/src/toolkit.c:3279 urdos_toolkit_memory_failure -->. One event at a time: while an applet waits in `send()`,
    the next waits for its TERMINAL RESPONSE <!-- core/src/toolkit.c:3512 urdos_toolkit_raise_updates -->.

## ENVELOPE

`80 C2 00 00` Lc, the BER-TLV of TS 101 220 v19 Table 7.17 <!-- core/src/terminal.c:150 urdos_cmd_envelope -->. Order:
eCAT where built, E4E where the Device activated it, the CAT runtime and its applets, then the table's kind.

| Tag | Envelope | What the card does |
|---|---|---|
| `D1` | SMS-PP download | the secured packet layer (see [BIP and OTA](bip-ota.md)), a Command Packet to an applet's TAR to that applet, its '6F XX' or '93 00' the ENVELOPE's status; an unformatted message to the applets of EVENT_UNFORMATTED_SMS_PP_ENV, concatenated ones linked first ([UX-49](../../register/ux-49-formatted-and-linked-messages.md)) |
| `D2`, `D9` | Cell Broadcast, USSD download | the same layer for a formatted one (a page in the Message Identifiers `1080` to `109F`, a USSD string with DCS `96`, concatenated USSD Messages by their CCF), a Command Packet to an applet's TAR to that applet; an unformatted page of several linked by serial number and Message Identifier; any other to the applets of EVENT_UNFORMATTED_SMS_CB (no response data) or EVENT_UNFORMATTED_USSD (the posted data is the answer) |
| `D3` | menu selection | the applet whose item it is, else `90 00` |
| `D4`, `D5` | call control, MO SMS control | the applet registered, else `90 00` with no data |
| `D6` | event download | only an event the card registered, to the applications that asked and the applets; else `90 00` |
| `D7` | timer expiration | the application that owns the timer (IPAe `01` and `02`, the SCP81 session engine `07` and `08`), else the applet that owns it |
| `DB` | MMS notification download | the applets of EVENT_UNRECOGNIZED_ENVELOPE, whose posted data is the answer; `6F00` if nobody takes it <!-- core/src/terminal.c:228 URDOS_SW_TECHNICAL_PROBLEM --> |
| `CF`, `D0`, `D8`, `DE`, `E1` to `E4`; tags outside the table | | `6A81` <!-- core/src/terminal.c:235 URDOS_SW_FUNCTION_NOT_SUPPORTED --> |

An application that needs the slot while it is taken may answer `9300`; the OTA layer answers `9300` while an earlier
packet's Proof of Receipt is owed.

## What the card issues

The default application list is the IPAe, the SCP81 session engine and the BIP agent, in that order, and `urdos-host` has the USAT Interpreter after the IPAe in a build with its option (off in the release, [UX-66](../../register/ux-66-optional-applications-off-in-the-release.md)) <!-- ports/pico2/main.c:97 board_applications --> <!-- ports/host/main.c:683 host_applications -->
. After TERMINAL PROFILE the card issues, without waiting for the
terminal, its SET UP EVENT LIST and what its active applications ask: with the IPAe active, timer `01` for the first
attempt, 30 s by default <!-- core/include/urdos/ipae.h:87 URDOS_IPAE_FIRST_SECONDS -->, then PROVIDE LOCAL INFORMATION
and the channels of its polls. With the IPAe inactive (the terminal declared an IPAd) the card issues only the SET UP
EVENT LIST and what its other active applications ask. The BIP agent opens channels when a PUSH asks for them; the
SCP81 session engine when an Administration Session starts. STATUS never starts the IPAe
([UX-04](../../register/ux-04-ipae-timers.md)).

## Status words

| Command | Answer | When | Source |
|---|---|---|---|
| TERMINAL PROFILE | `6A86`, `6700` | P1 or P2 not 0; empty data | <!-- core/src/terminal.c:137 URDOS_SW_INCORRECT_P1P2 --> |
| TERMINAL PROFILE | `90 00`, `91 LL` | otherwise | <!-- core/src/terminal.c:147 URDOS_SW_OK --> |
| FETCH | `6A86`, `6900`, `6C LL`, `61 XX` | P1 or P2 not 0; nothing issued; Le too large; Le too small | <!-- core/src/proactive.c:232 URDOS_SW_NOT_ALLOWED_NO_INFO --> |
| TERMINAL RESPONSE | `6A86`, `6700`, `6900`, `6F00` | P1 or P2; empty; nothing fetched; not understood | <!-- core/src/proactive.c:370 URDOS_SW_TECHNICAL_PROBLEM --> |
| ENVELOPE | `6A86`, `6700` | P1 or P2; BER or COMPREHENSION-TLV length wrong | <!-- core/src/terminal.c:163 URDOS_SW_WRONG_LENGTH --> |
| ENVELOPE | `6A81`, `6F00`, `9300` | a tag the card does not take or outside the table; MMS notification not taken; toolkit busy | <!-- core/src/terminal.c:231 URDOS_SW_FUNCTION_NOT_SUPPORTED --> |
| ENVELOPE | `6500` | the store transaction failed after a PIN command in a remote session counted | <!-- core/src/card.c:1489 URDOS_SW_EXEC_MEMORY_CHANGED --> |

## What the card keeps

Everything of the toolkit session is RAM and ends with the card session: the terminal profile, the events asked,
listed and registered, the proactive slot, the timers' owners <!-- core/src/card.c:245 clear_volatile -->. Applets'
registrations (menu items, events, timers) are kept in the store with the applet and take effect only while its
profile is enabled: a change of the enabled profile makes the old profile's dormant and the new one's live. An applet
waiting in `send()` is RAM too: it ends with the card session.

## Tests that walk it

| Test | What it holds |
|---|---|
| `tests/test_terminal.c` `test_terminal_profile`, `test_no_proactive_session`, `test_envelope` | the commands and the ENVELOPE table |
| `tests/test_proactive.c` `test_announce`, `test_fetch`, `test_response`, `test_not_understood`, `test_patience`, `test_numbers` | `91 XX`, FETCH, TERMINAL RESPONSE, patience |
| `tests/test_toolkit.c` `test_event_list`, `test_events`, `test_timers`, `test_local_information`, `test_refresh`, `test_turns` | the runtime's own commands and the turns |
| `tests/test_cat_runtime.c` `test_menus`, `test_event_list`, `test_polling`, `test_envelopes` | the applets' side (TS 102 241) |
| `subprojects/urdos-rt` own suites | the card's installed applets through the interface: the Toolkit Registry entry made at INSTALL and at a download, an event begun and an applet triggered, the proactive command and the applet waiting in `send()` across another invocation, its resumption and its drop, the registry calls, the transactions of a turn |
| `subprojects/urdos-rt` own suites | no file update event for a change an applet makes through a file view or an administration view |
| `tests/test_ipae_image.py` | a default card answers `91 XX` to TERMINAL PROFILE |
