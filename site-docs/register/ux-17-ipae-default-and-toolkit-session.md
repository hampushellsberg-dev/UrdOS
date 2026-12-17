---
title: "UX-17: The IPAe on by default, and the card owning the toolkit session"
state: in part
rows: [A63, A146, A370, A530]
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

# UX-17: The IPAe on by default, and the card owning the toolkit session

**Kind**: extension. **Clauses**: SGP.32 v1.3 clause 3.8.4; TS 102 223 v18.3 clauses 5.1, 6.4.16, 7.5.10, 7.5.11; TS 102 221 v18.4 clause 14.6.1; TS 31.102 v19.5 clause 4.2.8.

## What it is

The IPAe and its ESipa client are in every default build, the Pico 2 firmware and `urdos-host` alike. The ISD-R's SELECT
answer declares ipaeSupported (`E1`, SGP.32 v1.3 clause 3.8.4) <!-- core/src/isdr.c:150 fci --> and EUICCInfo2 declares
fallbackSupported and fallbackAllowedUpdateSupported ([UX-20](ux-20-euicc-package-alternatives.md)). The IPAe is inactive
for a card session whose TERMINAL CAPABILITY declares IPAd support (tag `84` b1), and active otherwise
<!-- core/src/ipae_activation.c:40 urdos_ipae_active -->. An IpaeActivationRequest from the IPAd keeps its SGP.32 v1.3
meaning (clause 3.8.4). STATUS never starts the IPAe ([UX-04](ux-04-ipae-timers.md)).

The card owns the toolkit session. After TERMINAL PROFILE it issues its first SET UP EVENT LIST and what its active applications ask, without waiting
for the terminal, and answers TERMINAL PROFILE `91 XX` while it has a command to issue (TS 102 221 v18.4 clause 14.6.1). The default builds hold three
toolkit applications, in this order: the IPAe, SCP81 and the BIP agent; `urdos-host` holds the USAT Interpreter as well, after the IPAe
([UX-56](ux-56-usat-interpreter-in-the-toolkit-runtime.md)). The IPAe is first so that it takes the proactive slot first; the others act on a trigger.
<!-- ports/host/main.c:683 host_applications --> <!-- ports/pico2/main.c:97 board_applications -->

## Why

The IPAe is present and on by default, and is switched off only when a Terminal Capability provides support for an IPAd;
the card owns the toolkit bootstrapping by default. The IPAe's polling by its timers holds (UX-04).

## How it is built

| Port | Switch | Default |
|---|---|---|
| workstation (meson) | option `ipae` <!-- meson_options.txt:23 ipae --> | true |
| Pico 2 (CMake) | `URDOS_IPAE` <!-- ports/pico2/CMakeLists.txt:149 URDOS_IPAE --> | ON |

`-Dipae=false` and `-DURDOS_IPAE=OFF` build a card without the IPAe: its code is left out of the application list, the
SELECT answer does not declare ipaeSupported, IpaeActivationRequest is answered notSupported, the UrdOS operations of the
eUICC Package are unknown operations ([UX-20](ux-20-euicc-package-alternatives.md)) and the terminal's "poll now" is
answered `6A88` ([UX-19](ux-19-poll-now.md)). The echo build `bip_echo` has an application list of its own and is built
with the IPAe left out.

The switch `URDOS_HAS_TOOLKIT` is split by function. The service tables follow what the card does: a service is kept
where the profile sets it and the card does what it names.

| Switch | Covers |
|---|---|
| `URDOS_HAS_TOOLKIT` | the services the card does not do (EF.UST 30 to 32, 54, 70, 72, 77, 87, 93 to 95, 99, 103 to 105, 113 and 128; EF.IST 9 to 14 and 16) |
| `URDOS_HAS_SMS_PP_DOWNLOAD` | EF.UST service 28 and EF.IST service 8 |
| `URDOS_HAS_SMS_CB_DOWNLOAD` <!-- core/include/urdos/features.h:63 URDOS_HAS_SMS_CB_DOWNLOAD --> | EF.UST service 29: the card handles ENVELOPE (CELL BROADCAST DOWNLOAD), TS 31.111 v19.4 clause 7.1.2.2 <!-- core/src/ota.c:1999 urdos_ota_cell_broadcast --> |
| `URDOS_HAS_NCP_IP` <!-- core/include/urdos/features.h:66 URDOS_HAS_NCP_IP --> | EF.UST service 80: the BIP agent reads EF NCP-IP (TS 31.102 v19.5 clause 4.2.90) for a PUSH's TCP connection, as TS 31.116 v19 clause 7.2 says |

Every service the switches clear has its reason in `tools/data/uicc_services.tsv`; `tools/uicc_services.py
check-generated` holds the table against the switches.

## How it is configured

The IPAe's settings are in the image ([UX-18](ux-18-ipae-settings-in-the-image.md)). Nothing else is configured: the
declaration of IPAd support is the terminal's, and the events asked follow from the applications and the TERMINAL PROFILE.

## How it is operated

A terminal that sends TERMINAL CAPABILITY with IPAd support turns the IPAe off for the session; one that does not leaves it
on. The IPAd's IpaeActivationRequest is taken as SGP.32 says. The terminal receives `91 XX` after TERMINAL PROFILE whenever
the card has a proactive command to issue, and fetches it.

The first SET UP EVENT LIST asks the OS's own session events, Data available (`09`) and Channel status (`0A`), whenever the
build has a toolkit application, whichever applications are active and whether or not the IPAe is active; the events of the
active applications come with them <!-- core/src/toolkit.c:392 events_asked -->. TS 102 223 v18.3 clause 6.4.16: one list
replaces the one before, and an event the TERMINAL PROFILE does not offer is never asked.

| Case | Events asked |
|---|---|
| IPAd declared (IPAe inactive) | `09`, `0A`, `0D` (Local connection, the BIP agent's) |
| IPAe active | `03` (Location status), `09`, `0A`, `0D`, `12` (Network Rejection) |
| the profile does not offer `09` and `0A` | the rest, without them |
| a build without the BIP agent | `09`, `0A`, and the IPAe's while it is active |
| a build with no toolkit application | none |

The list is the union of what every active application and applet asks; it is sent once, and again when the union changes,
for instance when IpaeActivationRequest makes the IPAe active (`urdos_toolkit_events_changed`).

An ENVELOPE (EVENT DOWNLOAD) of Data available or Channel status goes
<!-- core/src/toolkit.c:2677 applications_envelope -->:

1. to the owner of its channel: the native application that opened it (marked when OPEN CHANNEL is performed, cleared at
   CLOSE CHANNEL), or the applet entry;
2. when the channel has no owner, to the applications that asked for the event;
3. when only the OS asked for the event, acknowledged `90 00` and dropped.

Before routing, the OS notes the channel's status and data length <!-- core/src/bip.c:774 urdos_bip_note_event -->. When the
terminal offers fewer channels than the applications want, it answers OPEN CHANNEL with `3A 01` (TS 102 223 v18.3 clause
8.12.11, no channel available); that attempt fails for the application that asked, and the others keep their channels.

Beside a Device with an LPAd, or an IPAd that activated it, the IPAe shares the ISD-R one RSP session at a time: the
session that began first runs to its end and the other is held ([UD-05](ud-05-rsp-one-session.md)).

## What it changes on the card, and what it never touches

It changes what the card issues after TERMINAL PROFILE and the service tables the profile's installation clears. It never
opens a channel that no application asked for, never answers an event of another application's channel on its behalf,
never changes a profile's files other than those tables, and never takes a turn from STATUS.

## Limits

A terminal whose TERMINAL PROFILE does not offer the events the IPAe needs leaves it closed for the session
([UX-04](ux-04-ipae-timers.md)).

A TERMINAL PROFILE sent again begins a new CAT session: the native applications' channel owners are cleared and the
applications start over. EF.UST service 72 (Additional TERMINAL PROFILE after UICC activation, TS 31.102 v19.5 clause
5.4.7) is therefore not declared; the procedure of TS 102 223 v18.3 clause 5.1 for a profile changed during a session is
not taken.

## Tests

`tests/test_ipae.c` (`test_default_build`: the first list in the four cases, and the routing with the IPAe, SCP81 and the
BIP agent each holding a channel, a further application and an applet; `test_activation`), `tests/test_ipae_image.py` (the
default card and a build with `-Dipae=false`, through `urdos-host`: ipaeSupported, IpaeActivationRequest answered ok, the
list after TERMINAL PROFILE), `tests/test_ota_gaps.c` (`test_a233_default_build`: a PUSH carried out to its PoR, and the
failure PoR when the terminal has no channel), `tests/test_conf_cat.c` (the conformance runner plays the terminal for the
OS's list), `tests/test_service_rules.c`, `tests/test_pkg_files.c` and `tests/service_literals.py` (EF.UST 29 and 80 kept,
the others cleared).
