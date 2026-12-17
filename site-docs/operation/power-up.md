---
title: "Power-up and reset"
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

# Power-up and reset

## The ATR

The ATR is built from the feature table (`core/src/atr.c` `urdos_atr_build_offer`, `core/src/features.c`). Its
structure: TS `3B`; T0 `97` (TA1 and TD1 follow, 7 historical bytes); TA1; TD1 `80` (T=0); a T=15 part with the clock
stop and voltage classes in its first TA and, on a card with a platform, a global TB with the eUICC bit (TS 102 221
v18.4 Table 6.7); the historical bytes `80 31 E0 73 F6 21 17` (selection methods, data coding, "eight or more" logical
channels); TCK.

| Card | ATR | Source |
|---|---|---|
| Workstation, `--flash` (a platform) | `3B 97 95 80 3F C6 82 80 31 E0 73 F6 21 17 1B` | `tests/test_image.py` |
| Workstation, `--image` (no platform) | `3B 97 95 80 1F C6 80 31 E0 73 F6 21 17 B9` | `tests/test_image.py` |

On the workstation TA1 `95` offers (F,D) = (512,16) and the T=15 part declares classes B and C. The board describes the front end it runs
on: TA1 `11` with T=0 alone (with its build switch `PICO2_T1_OFFER`, TA1 `95` and T=1 offered), clock stop not supported, class B alone
([UD-01](../register/ud-01-board-electrical.md), [UD-02](../register/ud-02-transmission-factor.md)). On the workstation `--t1` adds T=1
(TD2 `B1`, IFSC 254, BWI 4, CWI 5); `--lsi` sets the LSI bit. A card whose MF TERMINATE CARD USAGE put in the termination state ends its
historical bytes with the status indicator `81 0C` (life cycle status `0C`, TS 102 222 v17.1 clause 6.9.1; the object's coding is ISO/IEC
7816-4's), T0 `99` for the nine historical bytes, at every reset and start after
<!-- core/src/atr.c:121 URDOS_ATR_TERMINATED --> <!-- core/src/card.c:776 urdos_card_usage_terminated -->. On the board
the ATR of a cold start is sent before the card's start; the profile's file system is mounted from the store at the board's
boot, so the indicator is expected there too (not measured). A TERMINATED card on the workstation drops the eUICC bit; a
TERMINATED board gives no ATR at all ([UX-05](../register/ux-05-fault-count-and-termination.md)).

## PPS

The core's T=0 layer (`core/src/iso_t0.c`, used by the board's contacts; the virtual reader has no character layer)
takes a PPS after any reset: protocol 0, or 1 when T=1 was offered; PPS1 `94`, `95` or `96` up to the D the ATR's
TA1 offered with F=512 ([UD-02](../register/ud-02-transmission-factor.md));
PPS2 only when a global TB exists; never PPS3. Any other PPS1 is answered without PPS1 and the speed stays (372,1). A bad
PCK, or a protocol the ATR did not offer, gets no answer.

## What a reset does

`urdos_card_power_on` and `urdos_card_reset` (`core/src/card.c`), in this order:

1. A TERMINATED card is wiped. On the workstation it answers `6E00` from then on; on the board no OS starts.
2. The applet runtime is reset where a build has one (transient arrays cleared, applets deselected); a build without it
   has none ([UD-24](../register/ud-24-build-without-applet-runtime.md)).
3. With a platform: an interrupted profile installation is recovered, an eUICC memory reset begun is finished, a profile
   switch marked with the refresh flag is carried out, PSMOs cut in the middle are made whole, and the enabled profile's
   file system is mounted (else the platform's default file system).
4. A store page whose checksum holds and whose tag does not counts as a fault.
5. Volatile state is cleared: the MF is current, channels are reset, secure channel sessions end, PINs are unverified, and
   the terminal's state is zeroed, so every card session needs a new TERMINAL CAPABILITY and TERMINAL PROFILE. The
   IPAe's count of failed attempts to reach its eIM is RAM and survives a warm reset; a power cycle loses it
   .
6. The random generator's known-answer test and the entropy source's start-up test run; a failure latches and later
   draws answer `6F00` ([UX-16](../register/ux-16-entropy-6f00.md)).
7. With ELF Upgrade built in, an interrupted upgrade may be resumed at the first command.

On the board the ATR is sent before the card starts, so that a long start does not hold up the answer to reset; a cold
reset is the first RST rise, a warm one an RST pulse while powered; RST low with no clock for 10 ms is deactivation. On
the workstation the vpcd control bytes are 0 off, 1 on, 2 reset, 4 "send the ATR".

## The first commands

| Command | Answer | Source |
|---|---|---|
| any command before power | none | `core/src/card.c` |
| SELECT MF `00 A4 00 04 02 3F00` | `61 xx`, the FCP by GET RESPONSE | `core/src/cmd_select.c` |
| TERMINAL CAPABILITY `80 AA` | `90 00`; `6A80` for a malformed template, nothing kept. Tag `84` b1 (IPAd) leaves the IPAe inactive for the card session | `core/src/terminal.c` |
| TERMINAL PROFILE `80 10` | `91 xx`: the card owes its first SET UP EVENT LIST; `90 00` only when nothing is owed | `core/src/terminal.c` |
| STATUS `80 F2` | the current DF's FCP, or the ADF's name with P2 `01` | `core/src/cmd_status.c` |
| MANAGE CHANNEL open | a channel; 4 (basic and 3) unless TERMINAL CAPABILITY carried tag `81`, then the basic and 19 | `core/src/cmd_channel.c` |

Each command is one store transaction: a commit that fails answers `6400`; `6581` for the commands of TS 102 222 and for
a command that had already kept part of its work (a counted PIN attempt), `6500` for such an ENVELOPE; and the command's changes to selection, PINs and the proactive slot are undone.
