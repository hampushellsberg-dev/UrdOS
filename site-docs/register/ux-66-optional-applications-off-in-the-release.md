---
title: "UX-66: The SCWS local server, the USAT Interpreter and the eCAT client: build options, off in the release"
state: built
rows: [A117, A118, A148, A698]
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

# UX-66: The SCWS local server, the USAT Interpreter and the eCAT client: build options, off in the release

**Kind**: extension (a build option for each of three optional applications, and the refusals around it). **Decision**:
227. **Clauses**: OMA SCWS v1.2.1 clause 12.1; 3GPP TS 31.114 v8.0.0 clause 5.3.1; ETSI TS 102 223 v18.3 clauses 7.5.20
and 7.9.

## What it is

Three toolkit applications of the card are build options: the SCWS local server (the Smartcard Web Server's HTTP and
HTTPS server on a BIP channel in UICC server mode, OMA SCWS v1.2.1 clause 12.1), the USAT Interpreter (3GPP TS 31.114
v8.0.0, the TAR range of its clause 5.3.1) and the eCAT client (ETSI TS 102 223 v18.3 class "u": the Profile Container
events of clause 7.5.20 and the Envelope Container of clause 7.9). Each standard makes its feature optional for a UICC.
The release carries none of the three. A development build carries all three.

The code of the three is the same in every build; what the option decides is whether the port lists the application and
gives it its RAM. The card keeps a pointer to each application's RAM in the same place in every build, so the card's
layout does not depend on the options. An application whose RAM was not given refuses to start, with a reason the card
can name:

- The SCWS local server is not active, and no event download reaches it: it opens no channel after a TERMINAL PROFILE and issues nothing at its turns.
- The USAT Interpreter is not initialised by a TERMINAL PROFILE: it publishes no menu entry and no event and renders no
  page. Its store's items are neither read nor written, so its receiver admits no packet.
- The eCAT client is not there for the terminal: it asks for no Profile Container event, an Envelope Container is
  answered `6A81` as by a card without the client, and it has no client to send to, answer from or end.

The SCWS's remote administration over SCP81 (the card administration agent, OMA SCWS v1.2.1 clause 12.1) uses none of
the local server's RAM and is in every build.

## Why

The three need 38,149 octets of RAM together on the Pico 2: 30,424 for the local server (its HTTPS state and buffers),
6,437 for the USAT Interpreter (its items, pages, history and plug-in entries) and 1,288 for the eCAT client. A card
built without them carries none of that RAM. So they are build options, off in the release.

## How it is built

| Build | Switch | Default |
|---|---|---|
| The workstation (`urdos-host`, `urdos-mkimage`, the tests) | meson options `scws_local`, `usat_interpreter`, `ecat` (defines `URDOS_HAS_SCWS_LOCAL`, `URDOS_HAS_USAT_INTERPRETER`, `URDOS_HAS_ECAT`) | on |
| The Pico 2 | CMake `URDOS_SCWS_LOCAL`, `URDOS_USAT_INTERPRETER`, `URDOS_ECAT`, inside `URDOS_EVERY_OPTION` only | on with `URDOS_EVERY_OPTION`, off with `URDOS_RELEASE` |

A port gives the RAM after `urdos_card_init` with `urdos_scws_local_attach`, `urdos_ui_attach` and `urdos_ecat_attach`;
each wipes the place it is given. `urdos_scws_local_refused`, `urdos_ui_refused` and `urdos_ecat_refused` give the
reason when no place was given (`URDOS_SCWS_LOCAL_NO_MEMORY`, `URDOS_UI_NO_MEMORY`, `URDOS_ECAT_NO_MEMORY`), and NULL
otherwise. On the Pico 2 the places are `ports/pico2/app_ram.c`'s, in RAM the start code does not clear; the release
firmware has neither the places nor the applications.

## How it is configured

`urdos-build`: `board.applications` names the applications a card is made for, by their options' names. The Pico 2's
release firmware carries none of them, so a Pico 2 build that names one is refused as not built. A workstation build
hands each to `urdos-mkimage` as a script line `application <name>`, and `urdos-mkimage` refuses one its build does not
carry. Its message names the application, the meson option and this decision.

## How it is operated

As each application's own page and standard describe it, in a build that carries it. In a build without it the card
answers as if the application were absent: a packet to the USAT Interpreter's TARs finds no receiver, an Envelope
Container is `6A81`, and the terminal is sent no channel, menu entry or event of the three.

## What it changes on the card, and what it never touches

A card reset wipes the USAT Interpreter's RAM with the rest of the OTA octets and keeps it the card's. A TERMINATED card
wipes the RAM of each of the three that was given (TLS state, keys, PIN entries) with every other secret it holds in
RAM. The options change no file, no key, no service of a service table and no declaration: no capability of the ATR, the
ISD-R or EUICCInfo2 names the three, and the card declares no LPAe using the SCWS.

## Limits

The options choose for the whole build, not per profile. A profile whose services expect one of the three on a card
without it is installed. The services stay as the profile sets them and the application does not run.

## Tests

`tests/test_app_ram.c` (`test_app_ram`): each application listed, with a TERMINAL PROFILE that offers its function and
everything else a start needs, its RAM taken away. The test checks the reason, that nothing starts or is answered (no
OPEN CHANNEL, no initialisation, no store item, `6A81`, no client), then gives the RAM back and checks that the
application starts. It also checks that a reset wipes and keeps the interpreter's RAM. In a build with an option off
the same refusals hold from the card's start. `tests/test_terminate.c`: the wipe of a TERMINATED card reaches the three
places, and a card given none of them is wiped as well. `tests/fuzz_apdu.c` runs every script on a card without the three. The suites of the three are skipped and named
in a build without them. `tests/test_urdos_build.py`: the refusals of `board.applications` and `urdos-mkimage`'s
`application` line, against `urdos-mkimage` and `urdos-mkimage-bare` (the same tool built without the three).
`tools/check.sh` builds the workstation without the three (`build/noapps`), runs the refusals and the skips there and
holds that its `urdos-host` carries none of their RAM. It also holds that the every-option Pico 2 firmware has the three
places and that the release firmware has neither the applications nor their places.
