---
title: "UX-56: The USAT Interpreter in the toolkit runtime: its reset, menu entries, events and commands"
state: built
rows: [A223, A225, A227]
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

# UX-56: The USAT Interpreter in the toolkit runtime: its reset, menu entries, events and commands

**Kind**: extension.
**Clauses**: 3GPP TS 31.114 v8.0.0 clauses 5.3.1 Table 5.1 (pages 12 and 13), 5.3.1.1.8 (page 15), 5.4.1.3 (page 19),
5.4.1.4 (page 20), 6.1.1 (pages 25 and 26), 6.1.2.3 to 6.1.2.6 (pages 28 to 31); 3GPP TS 31.113 v8.0.0 clauses 4.2.3,
4.4 (pages 20 and 21), 8.7 (pages 55 and 56), the system information variables (page 27); ETSI TS 101 220 v19 TAR
allocation (page 27); ETSI TS 102 223 v18.3 clauses 5.2, 6.6.7 (page 84), 6.6.16 (page 87), 7.2 (page 116); ETSI
TS 102 241 v18.1 clause 6.7.1.1 (page 27); ETSI TS 102 221 v18.4 clause 10.2.1.2 Table 10.8 (page 82).

## What it is

The USAT Interpreter is a C toolkit application of the build beside the IPAe. Its receiver takes the TAR range
'B2 00 00' to 'B2 00 FF' (TS 101 220 v19), with the Operational Pull, Operational Push and Administration ranges of
TS 31.114 Table 5.1 and every other value discarded. It shares the card's one proactive session with the runtime and
the applets. What TS 31.113 and TS 31.114 leave to an implementation, or say about a UICC without a toolkit runtime of
this kind, the card does as follows.

- **Reset and initialisation.** The interpreter's reset is the start of a card session and its initialisation the
  card session's first TERMINAL PROFILE: no current configuration, the Current Gateway Address "none" (which differs
  from the empty Default Gateway Address, so that the first UIO Pull Request with a Gateway Address carries it), idle,
  no wait state. Then it publishes its menu entries and its events, and the page of the event 'A0' runs, once ("Issued
  once per initialisation", clause 6.1.2.6). A later TERMINAL PROFILE of the same card session is sent the same SET UP
  MENU and SET UP EVENT LIST again, as the runtime sends every application's after each TERMINAL PROFILE, and runs no
  'A0'. A profile switch without REFRESH starts a new card session for the interpreter as well: 'A0' runs again at the
  next TERMINAL PROFILE. An interpreter that is neither personalised nor administered has no menu entry, no event and
  no page for 'A0': the runtime's SET UP MENU and SET UP EVENT LIST are then what they are without it, and it issues
  nothing.
- **Publishing.** The menu entries are the records of Configure Menu Text for Page ('65', clause 6.1.2.4) in their
  order, each its page and its text rendered then; the events are those of Install Event ('67', clause 6.1.2.6) that
  clause 8.25 of TS 102 223 numbers. What an ADM Request changes in them is published when its attributes ask for it
  (b1 the menu, b2 the events, clause 6.1.1), once the request is done and its UIO Administration message has gone;
  else at the next card session. While the runtime shows the records of a profile being installed it takes no change of
  the menu, and the interpreter publishes it again at its next turn. The Entering
  Menu Title ('64', clause 6.1.2.3) is kept and not shown: the SET UP MENU's title is EF.SUME's, as for the applets
  (clause 6.1.2.3: "OK, even if the text is not used").
- **The main menu.** The runtime's SET UP MENU carries the applets' items first, then the interpreter's entries. An
  entry's item identifier counts down from 'FF', given anew with each SET UP MENU; an applet's is one it asks for from
  '01' to '7F' or the first free value from '80' up, and the registry has fewer entries than reach the interpreter's. The entries offer no help, no icon and no
  next action; the Items Next Action Indicator and the Item Text Attribute List, when the applets' items need them,
  carry '00' and the default attribute for them, and no Item Icon identifier list goes with them. MENU SELECTION of an
  entry renders its page when the interpreter is idle (TS 31.113 clause 4.4); while it renders a page, waits or has
  events queued, the ENVELOPE is answered '93 00' and the terminal sends it again; a Help request is answered '90 00'
  and nothing is rendered.
- **Events.** The runtime asks the terminal for the published events beside the other applications' (SET UP EVENT
  LIST, as far as the TERMINAL PROFILE offers each), and hands each to the interpreter, which renders its page or
  queues it (clause 4.4).
- **Commands.** The interpreter issues DISPLAY TEXT, GET INPUT and SELECT ITEM for its pages, SEND SHORT MESSAGE for its
  messages, through the runtime SET UP MENU and SET UP EVENT LIST, and by Execute USAT Command what its configuration's
  USAT command list allows; each only where the TERMINAL PROFILE offers it (TS 102 223 clause 5.2). A command a page
  asks for that the profile does not offer is not issued and the byte code ends with '6F09', "USAT Command could not
  be delivered to UE" (TS 31.113 clause 8.7). A plug-in (TS 31.113 Annexes D and E) runs as far as its steps need
  no command the profile does not offer; the first DISPLAY TEXT or GET INPUT it would send that is not offered ends it
  with '6F09'. Without DISPLAY TEXT the wait state cannot hold the proactive session (clause 4.2.3): it ends with the
  transport error as when its texts run out; without SEND SHORT MESSAGE a message is not sent and the transport error
  ends the wait.
- **Additional Information.** Its '02' (clause 5.4.1.4 names it "USAT Interpreter profile") is TS 31.113's variable
  '02', the USAT Command Filter of the current configuration (clause 5.3.1.1.8), also while a pushed page runs under
  the lists of its push configuration. '08' is the 4 most significant octets of the SHA-1 hash of '07', computed on
  the card each time it is read, so that it follows '07' when the administration changes it.

## Why

TS 31.113 clause 4.4 says that a SET UP MENU "can contain" links to local pages and that "registering of pages to the
main menu is up to administrative means"; it leaves the reset of the interpreter, a terminal that is busy and a terminal
without a command undefined for a UICC whose toolkit runtime is shared. The card puts the interpreter beside the IPAe in
C, with its menu entries and events changed at run time through the runtime, and each command only where the TERMINAL
PROFILE offers it.

## How it is built

core/src/usat_machine.c (urdos_ui_application: its initialisation, urdos_ui_publish, the hooks ui_events, ui_menu_item,
ui_on_menu); core/src/toolkit.c (urdos_toolkit_dynamic, the C applications' entries in issue_menu, the routing of MENU
SELECTION, urdos_toolkit_menu_changed, urdos_toolkit_offers_command); core/include/urdos/cat.h
(URDOS_CAT_COMMAND_PROFILE, URDOS_CAT_INTERPRETER_COMMANDS) and core/src/cat.c
(urdos_cat_profile_offers_command); core/src/usat_admin.c (urdos_ui_receiver). `urdos-host` lists the application, after the IPAe and before SCP81, and its
receiver in every build with the meson option `usat_interpreter` but the echo variant, whose list is the echo and SCP81
(ports/host/main.c host_applications, host_range_receivers); the Pico 2 build with every option lists both. The
interpreter is a build option, off in the release, and its RAM is the port's
([UX-66](ux-66-optional-applications-off-in-the-release.md)).

## How it is configured

By the interpreter's administration (TS 31.114 clause 6.1.2): Configure Menu Text for Page, Install Event and their
removals, with an ADM Request's refresh bits. The build lists the application and its receiver.

## How it is operated

The terminal sees the interpreter's entries in the main menu and selects them as an applet's. The interpreter's system
renders pages and sends ADM Requests as TS 31.112 and TS 31.114 describe.

## What it changes on the card, and what it never touches

It adds entries to the runtime's SET UP MENU and events to its SET UP EVENT LIST. It never changes an applet's item
identifiers, menu entries, events or the order of their items.

## Limits

- Eight menu entries at most are published, each a page identification of at most 40 octets and a text of at most 32
  octets as an Item's text; a record past these bounds stays in the store and is not shown.
- A SET UP MENU is one proactive command of at most 255 octets: the interpreter's entries that do not fit beside the
  applets' are left out, from the last.
- A command type is offered when one of its bits of clause 5.2 is set: for PROVIDE LOCAL INFORMATION, TIMER
  MANAGEMENT, GET READER STATUS and LSI COMMAND the bit of the qualifier a page gives is not told apart.
- MENU SELECTION is not queued as an event is: while the interpreter is busy the terminal is asked to send it again.

## Tests

tests/test_usat_machine.c (URDOS_TEST_ONLY=o6): test_o6_menu_and_events ('A0' once per card session across two TERMINAL PROFILEs, the menu and list published at
the reset only, sent again at a second TERMINAL PROFILE, MENU SELECTION of an entry, '93 00' while busy, Help, an event's page, the refresh bits b1 and b2, a
removed entry, 'A0' again after a profile switch without REFRESH), test_o6_refresh_adm (an ADM Request by SMS-PP under an Administration TAR, its refresh bits
taken after its UIO Administration message), test_o6_menu_bounds (eight entries, seven sent, a text past the bound), test_o6_profile_gate (DISPLAY TEXT, GET
INPUT, PLAY TONE and SELECT ITEM by Execute USAT Command, SEND SHORT MESSAGE, SET UP MENU and SET UP EVENT LIST not offered), test_o6_plugin_gate (a plug-in
without GET INPUT, without DISPLAY TEXT), test_o6_tars (Table 5.1 through the receiver), test_o6_gateway (the Default Gateway Address after each reset, the
Additional Information in its order, '02' and '08'), test_o6_push ('02' while a pushed page runs); tests/test_cat_runtime.c test_o6_app_menus (two C applications'
entries beside an applet's: identifiers from 'FF' down, the next action, text attribute and icon lists, MENU SELECTION with and without Help, an inactive
application, a registry that shows a profile being installed); tests/test_cat_tables.c test_command_profile (URDOS_CAT_COMMAND_PROFILE against clauses 5.2 and 9.4
of the library). `tools/check.sh` reads `urdos-host`'s list of applications and its range receivers out of the executable: the interpreter after the IPAe and
before SCP81, and its receiver.
