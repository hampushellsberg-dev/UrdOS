---
title: "Flow: power-up and reset"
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

# Flow: power-up and reset

**Starts it**: the terminal applies power and raises RST (a cold reset), or pulses RST while powered (a warm reset); on
the workstation the virtual reader's power and reset requests. **Clauses**: TS 102 221 v18.4 clauses 6.1 to 6.5 (the
ATR, PPS), 7.2 and 7.3 (T=0 and T=1), Table 6.7 (the global TB); TS 102 230-1 v17.3 clause 5.1.4 (the time to the
ATR). The [power-up page](../power-up.md) gives the ATR's bytes decoded; this page gives the order of events.

## Sequence

```mermaid
sequenceDiagram
    participant T as Terminal
    participant C as Card (the OS)
    T->>C: VCC, CLK, RST high (cold) or RST pulse (warm)
    Note over C: board only, clock measured for 1 ms, I/O must be high, the ATR before the store is mounted
    alt a TERMINATED board
        Note over C: no OS starts, no ATR
    else any other card
        C-->>T: ATR (built from the feature table, the board's with TA1 11 and class B alone)
    end
    Note over C: then the start: power_on or reset
    opt PPS (T=0 character layer only)
        T->>C: FF PPS0 [PPS1] [PPS2] PCK
        C-->>T: FF PPS0' [PPS1] [PPS2] PCK'
    end
    T->>C: 00 A4 00 04 02 3F00 (SELECT MF)
    C-->>T: 61 XX
    T->>C: 00 C0 00 00 XX (GET RESPONSE)
    C-->>T: FCP of the MF, 90 00
    T->>C: 80 AA 00 00 Lc A9 .. (TERMINAL CAPABILITY)
    C-->>T: 90 00
    T->>C: 80 10 00 00 Lc .. (TERMINAL PROFILE)
    C-->>T: 91 XX (the first SET UP EVENT LIST is owed)
    Note over T,C: RST low and no clock for 10 ms ends the card session
```

## Steps

1. **Contacts (board).** On the reader's VCC alone every activation is a cold start of the board
   . The firmware arms the contacts right after the SDK's start and reads RST's level as well as its
   edge, so that an RST raised before the firmware ran is answered; it measures the clock over a fresh 1 ms before each
   ATR <!-- ports/pico2/start.h:61 PICO2_CLOCK_WINDOW_US --> and needs the I/O line high before it answers: the reader's
   pull-up at class C is below the board's input threshold, so at class C the card is expected to stay mute (not
   measured) and a terminal that follows clause 6.2.0 comes back at class B <!-- ports/pico2/start.c:134 mute -->. The
   board declares class B alone, with clock stop not supported, TA1 `11` and T=0 alone, or with its build switch
   `PICO2_T1_OFFER` TA1 `95` and T=1 offered; its class B without clock stop is deviation
   [UD-01](../../register/ud-01-board-electrical.md).
2. **ATR.** The ATR goes out before the card starts, so that a long start does not hold it up. On the board it goes
   out before the store is mounted, built from `pico2_features`; with a reader there or on its way the store waits up to
   200 ms for that first ATR <!-- ports/pico2/start.h:77 PICO2_FIRST_ATR_WAIT_US -->; a PPS is answered and a command
   header held with NULL procedure bytes while the store is mounted ([UD-33](../../register/ud-33-atr-before-the-store.md))
   <!-- core/src/iso_t0.c:53 urdos_t0_atr_first --> <!-- ports/pico2/start.c:189 urdos_t0_atr_first -->. It is built
   by `urdos_atr_build_offer` from the feature table <!-- core/src/atr.c:114 urdos_atr_build_offer -->, with the eUICC
   bit only on a card with a platform that is not TERMINATED <!-- core/src/card.c:760 urdos_card_atr -->. A TERMINATED
   board gives no ATR at all. The cold or warm start follows the ATR <!-- core/src/iso_t0.c:100 urdos_t0_start -->;
   the board marks the card powered once the ATR went out whole <!-- ports/pico2/contact.c:780 g_powered -->.
3. **The start.** `urdos_card_power_on` (cold) and `urdos_card_reset` (warm) run the same steps
   <!-- core/src/card.c:704 urdos_card_power_on --> <!-- core/src/card.c:743 urdos_card_reset -->: a fault count at its
   limit terminates the card; the applet runtime, where a build has one, is reset; the platform starts (an interrupted installation is
   recovered, a memory reset begun is finished, a marked profile switch is carried out, cut PSMOs are made whole, the
   enabled profile is mounted) <!-- core/src/card.c:630 start_platform -->; the store's alarm is read
   <!-- core/src/card.c:202 store_alarm -->; volatile state is cleared <!-- core/src/card.c:245 clear_volatile -->; the
   random generator's self-test and the entropy source's start-up test run
   <!-- core/src/card.c:547 start_random -->; an interrupted ELF upgrade may be resumed (only with `elf_upgrade` built
   in). A cold start also sets `powered` and forgets the IPAe's count of a lost network and the eIM's DTLS session kept for resumption <!-- core/src/card.c:704 urdos_card_power_on -->; a warm reset keeps both.
4. **PPS.** Only on the T=0 character layer (the board's contacts; the virtual reader has no PPS). The card checks
   PCK and the protocol (0, or 1 when T=1 was offered), takes PPS1 only if it is `94`, `95` or `96` and the ATR's TA1
   offered that D with F 512, and PPS2 only when a global TB exists <!-- core/src/iso_t0.c pps_build -->. A PPS1 taken
   sets F 512 and D 8, 16 or 32. The board offers TA1 `11` and takes none; with the switch it offers `95` and takes `94` and `95`
   ([UD-02](../../register/ud-02-transmission-factor.md)). After a PPS that selects T=1 the board's contacts run T=1's
   blocks from the next character <!-- ports/pico2/contact.c t1_session -->.
5. **First commands.** The MF is current after every start <!-- core/src/card.c:245 clear_volatile -->. The terminal's
   TERMINAL CAPABILITY and TERMINAL PROFILE are zeroed at every start, so each card session needs both again. TERMINAL
   CAPABILITY's tag `84` b1 (IPAd) leaves the IPAe inactive for the session; TERMINAL PROFILE is answered `91 XX`, the
   card's first SET UP EVENT LIST being owed. See [file access](file-access.md) and [the toolkit
   session](toolkit-session.md).
6. **Deactivation.** On the board, RST low with no clock for 10 ms ends the card session
   <!-- ports/pico2/contact.c:564 g_powered -->, and `urdos_card_power_off` clears the volatile state
   <!-- core/src/card.c:727 urdos_card_power_off -->. A command to a card that is off gets no answer.

## T=1 and the internal GET RESPONSE

`urdos-host --t1` and the board built with `PICO2_T1_OFFER` offer T=1 in the ATR (TD2 `B1`, TA3 `FE` for an IFSC of 254, TB3 `45` for BWI 4 and CWI 5)
<!-- core/src/atr.c:92 T1_TB --> <!-- core/src/atr.c:94 T1_TA -->. Over T=1 the card plays both ends of T=0's transport
layer: `61 XX` and `6C XX` are resolved inside with GET RESPONSE, up to 3 rounds; with no Le, or a short Le below
256, data left over is fetched and dropped, at most 512 rounds, and `6F00` is answered if `61 XX` persists; a Le of
`00` keeps `61 XX` for the chain of a response over 256 octets <!-- core/src/iso_t1.c:576 urdos_t1_apdu -->. This is
extension [UX-26](../../register/ux-26-t1-internal-get-response.md).

## Status words

No APDU is involved in the activation itself. The words the card answers to any command before its handler runs:

| Condition | Answer | Source |
|---|---|---|
| card powered off | no answer | `core/src/card.c` |
| APDU shorter than 4 octets, or a length inconsistent with P3 | `6700` | <!-- core/src/card.c:1033 URDOS_SW_WRONG_LENGTH --> `dispatch` |
| CLA group reserved or not known | `6E00` | <!-- core/src/card.c:1049 URDOS_SW_CLA_NOT_SUPPORTED --> `dispatch` |
| CLA with secure messaging | `6882` | <!-- core/src/card.c:1053 URDOS_SW_SM_NOT_SUPPORTED --> `dispatch` |
| logical channel in CLA not open | `6881` | <!-- core/src/card.c:1058 URDOS_SW_CHANNEL_NOT_SUPPORTED --> `dispatch` |
| INS without a handler for its class | `6D00` | <!-- core/src/card.c:1250 URDOS_SW_INS_NOT_SUPPORTED --> `dispatch` |
| card TERMINATED (workstation; a TERMINATED board gives no ATR) | `6E00` to every APDU | <!-- core/src/card.c:2008 URDOS_SW_CLA_NOT_SUPPORTED --> `urdos_card_apdu` |
| the command's store transaction does not commit | `6400`; `6581` for the commands of TS 102 222; when part of it was already committed (a PIN attempt counted), `6581`, or `6500` for an ENVELOPE | <!-- core/src/card.c:1417 urdos_tx_commit --> <!-- core/src/card.c:1489 URDOS_SW_EXEC_MEMORY_CHANGED --> `dispatch` |

A commit that fails also undoes the command's selection, verified PINs and proactive state
<!-- core/src/card.c:1453 sel_before -->.

## What the card keeps

| Where | What |
|---|---|
| RAM, cleared at every start | selection (MF current), open channels, verified PINs, the terminal's capability and profile, the proactive slot, toolkit, BIP and OTA state, pending response data, ISD-R and RSP sessions, secure channel sessions, the random generator <!-- core/src/card.c:245 clear_volatile --> |
| RAM, kept over a warm reset | the IPAe's count of failed attempts after a network loss; a power cycle loses it |
| store | nothing written by the activation itself; the platform's recovery steps commit their own transactions, and a board's EF UMPC is settled to its current once ([UD-32](../../register/ud-32-board-supply-current.md)) <!-- core/src/card.c:630 start_platform --> |
| board | `g_powered` decides whether the next RST rise is cold or warm <!-- ports/pico2/contact.c:773 g_powered --> |

## Tests that walk it

| Test | What it holds |
|---|---|
| `tests/test_card.c` `test_atr`, `test_power_cycle` | the ATR from the feature table, what a power cycle clears |
| `tests/test_conf_atr.c` `test_global_interface_bytes`, `test_reset_procedures`, `test_case_1` to `test_case_4` | TS 102 230-2 procedures for the ATR and the four cases |
| `tests/test_iso_t0.c` `test_atr_before_start`, `test_activation_and_pps` | the ATR before the start, PPS answers |
| `tests/test_iso_t1.c` `test_atr_offers_t1`, `test_pps`, `test_chaining`, `test_wtx` | T=1 offer, PPS to T=1, blocks |
| `tests/test_conf_t1.c` `information_field_size`, `atr_for_t1` | IFS and the T=1 ATR |
| `tests/test_image.py` | the workstation ATRs with and without a platform |
| `tests/test_pico2_start.c` | the board's start on a model of the contacts: the ATR before the mount, an RST high at start or rising during the mount, the wait for the first ATR before the mount, a PPS and a held header during the mount |
| a test of `pico2_features` | the board's class B alone, clock stop not supported, TA1 `11` with T=0 alone and the switch's `95` with T=1, its current in EF UMPC and the FCP |
| `tests/test_pico2_t1.c` | the board's T=1 on a model of its line: the characters' parity, BGT, CWT, BWT and the S(WTX request), blocks at each pair the board takes |
