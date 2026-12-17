---
title: "UrdOS"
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

# UrdOS

UrdOS is a SIM operating system written in C. It is a UICC with a USIM and an ISIM, an SGP.32 IoT eUICC with its IPAe,
GlobalPlatform security domains, and a seam for Java Card applets in CAP form, whose runtime, VefrRT, is a dependency of
its own. One core library runs in two places: as a
process on a workstation (`urdos-host`), a card behind a PC/SC virtual reader that unmodified tools and a modem can
use, and as the card OS on a Raspberry Pi Pico 2. It is written from the specifications, with a test bench around it.

!!! note "Applets"
    The UrdOS 1.0.0 card installs no applet: the applet runtime is off by default and LOAD is refused. Applets in CAP
    form come with VefrRT, the runtime UrdOS takes as a dependency, in a later UrdOS release. Only test material is
    used: the SGP.26 test PKI, taken at build time and never shipped, GSMA test profiles, test identifiers (EIDs
    `89049032...`, IMSI `001 01 ...`, names under `example.test`).

## What the card is

- A UICC. It answers the commands of TS 102 221 and TS 102 222 over T=0 or T=1, with a file system on a power-cut-safe
  store, PINs and access rules, the USIM and ISIM applications with Milenage, Tuak, 3G, 4G and 5G AKA, and the SUCI.
- A Card Application Toolkit card. After TERMINAL PROFILE the card owns the toolkit session: it issues what its active
  applications ask, with timers, events, location information and BIP channels. SMS-PP download, SCP80 secured packets,
  RFM and RAM, and the HTTP Administration Session of SCP81 reach it through the terminal.
- A GlobalPlatform card with security domains, SCP03, SCP11 and key sets. A build with the applet runtime (VefrRT, the
  build option `applet_runtime`, off by default) runs Java Card applets on the workstation and on the board.
- An eUICC. The ISD-R, the ECASD, profile download, enable, disable and delete, Notifications, and the eIM packages of
  SGP.32. The IPAe is in every default build and polls the eIM on the card's own timers; a terminal that declares IPAd
  support makes it inactive.
- A board. The Pico 2 runs the card over USB and through its ISO 7816 contacts (class B, the board powered from USB), keeps its store in
  flash, and in a build with the OS update takes signed OS updates through a boot code.

Writing a board is the owner's step; nothing in the project writes to one.

## How this site is organised

- [Getting started](getting-started/index.md): build and test, the workstation card, card images, the Pico 2.
- [Operation](operation/index.md): what the card does from power-up on: the toolkit session, status words, remote
  management, the eUICC's defaults, the workstation and the board compared, and the APDU flows.
- [Configuration](configuration/index.md): where every setting lives and when it takes effect, from the build options to
  `urdos-build`, the image builder, and the settings that commands change at run time.
- [Extensions and deviations](register/index.md): the register of what UrdOS does that no standard defines, or that
  departs from a standard, one page each. This is the centre of the site.
- [Limitations](limitations/index.md): the limits of the design, by area.
- [eIM integration](eim-integration/index.md): for an eIM's maker, UrdOS's alternatives in SGP.32's eUICC Package.
- [Architecture](architecture/index.md): the hardware, the OS's layers, the internals and how the card is proven.
- [Conformance](conformance/index.md): how requirements are kept as rows and held by tests. How far the build has come is on
  the generated implementation status page under Conformance, beside the coverage figures.

## Licence

UrdOS is licensed under the GNU General Public License v3.0 or later. See `LICENSE`, `NOTICE` and `AUTHORS` at the
root. The vendored Mbed TLS keeps its own licence. No card, eUICC or modem maker is named in the project.
