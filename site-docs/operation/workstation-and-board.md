---
title: "Workstation and board compared"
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

# Workstation and board compared

| | Workstation (`urdos-host`) | Board (Pico 2 firmware) |
|---|---|---|
| Transport | the vpcd protocol, or `--stdin`; no character layer, no PPS | ISO 7816 T=0, and T=1 after a PPS, on the PIO contacts, or the USB link |
| TA1 | `95` (512,16) | `95` (512,16) ([UD-02](../register/ud-02-transmission-factor.md)) |
| Clock stop | no preference | not supported ([UD-01](../register/ud-01-board-electrical.md)) |
| Voltage classes declared | B and C | B ([UD-01](../register/ud-01-board-electrical.md)) |
| T=1 | with `--t1` | offered second; after a PPS to T=1 on the contacts |
| Store | a flash file, pages ciphered and tagged under a test key | the flash's last 1.5 MB, in clear until sealing ([UX-02](../register/ux-02-store-cipher-and-sealing.md)) |
| Platform | `--flash`: yes; `--image`: none | yes when the store mounts; else a card without files ("ready, NO STORE") |
| Java Card applets | with `--flash` | yes: the firmware gives the Java Card runtime its memory |
| Toolkit applications of the default build | the IPAe, the USAT Interpreter, the SCP81 session engine, the BIP agent | the IPAe, the SCP81 session engine, the BIP agent; `URDOS_EVERY_OPTION` lists every toolkit application of the core |
| Noise for the seed | the operating system's random source, or `--noise <file>` | the RP2350's TRNG |
| OS update | `--firmware <region>` | `URDOS_OS_UPDATE` |
| TERMINATED | prints that the file holds a TERMINATED card, then answers the ATR and `6E00` to every command | no OS starts, no ATR |

Both run the same core library and the same feature table; the board overrides the voltage classes, clock stop and TA1 (`ports/pico2/board.h` `pico2_features`) and, with the build switch
`PICO2_T1_OFFER`, offers T=1 (`PICO2_INTERFACES`), and a test holds those values.
