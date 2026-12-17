---
title: "The board and the OS update"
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

# The board and the OS update

This page says what the card leaves out of the board layer and of the OS update, and what that means for a user. The limits
that are not rows of the sheet are on [known limits](known-limits.md).

## What the design leaves out

**The contact layer.** The board's electrical layer (TS 102 221 clause 4.5) and the ATR's error detection and character
repetition are the board's own layer. Clock stop on the PIO route is not offered, and the physical characteristics,
supply currents and clock are the hardware's. The integrated eUICC is not offered.

**Sealing.** The payload cipher of the OS image, the monotonic counter in the OTP against the rollback of a store, secure
boot, the OTP itself, the glitch detector and the store's integrity on the board belong to the owner's sealing. Sealing is
irreversible and written only by the owner. Until the board is sealed, the boot code trusts test keys and the store is in
clear.

**Entropy.** The raw-noise dataset of NIST SP 800-90B is taken on the board's source alone.

**The OS update.** An update is a factory reset that keeps the EID with its keys and certificates, and with the retain flag
the profiles ([UX-07](../register/ux-07-os-orders-and-factory-reset.md)). An operational key is replaced by a rotation signed by the root key ([UX-11](../register/ux-11-two-tier-os-keys.md)).

## What it means for a user

The card runs as a process on the workstation, and on the Pico 2 as a board file the owner puts on the board: hold BOOTSEL and
copy the board file to the drive. A Pico 2 that has not been sealed is a development card: its flash can be read over the
debug port and BOOTSEL, and the boot code accepts test keys.

## Rows excluded or deferred by a decision

Every row is a row of `design/coverage.tsv`; [how to read the pages](index.md#how-to-read-the-pages) says what the columns mean.

| Id | Document | Version | Clause | State | Reason |
|---|---|---|---|---|---|
| X3 | the project |  |  | excluded | The integrated eUICC is not offered. |
| A64 | GSMA SGP.33-1 | v1.2 | option table | excluded | An option of the excluded feature "integrated eUICC" (X3). |
| X10 | the project |  | TS 102 221 v18.4 clauses 4, 5, 6.2.2 | excluded | Physical characteristics, electrical specifications and the clock (TS 102 221 clauses 4, 5 and 6.2.2: form factor, supply currents, clock frequencies) are the hardware's. The board's own layer is rows A430 and A431. |
| A125 | ETSI TS 102 221 | v18.4 | 6.3.2; 6.6; 11.1.1.4.6.1 (Table 11.6) | deferred | Clock stop and the speeds (512,8) and (512,16) on the PIO route belong to the board's own layer. |
| A379 | SGP.25 | v2.1 | FDP_SDI.1/Base | deferred | SGP.25 FDP_SDI.1, the integrity of user data held by the TSF: the workstation holds it; the board's part belongs to sealing. |
| A402 | store |  |  | deferred | A monotonic counter in the RP2350's OTP, written at sealing, against the rollback of a whole store. |
| A408 | GSMA SGP.25 | v2.1 | Annex A.3.1 O.CONFID-UPDATE-IMAGE.LOAD | deferred | The confidentiality of the OS update image during installation (SGP.25 O.CONFID-UPDATE-IMAGE.LOAD) belongs to sealing. |
| A420 | NIST SP 800-90B | January 2018 | 2.3.2 (GetNoise), 3.1 (3.1.1 data collection ... | deferred | The raw-noise dataset of NIST SP 800-90B (GetNoise, 1,000,000 samples) comes from the board's noise source alone. |
| A427 | RP2350 datasheet |  | 10.1.1 (secure boot), 10.1.2 (encrypted boot) ... | deferred | RP2350 secure boot (datasheet clause 10.1.1) is written with sealing: irreversible, and only by the owner. |
| A428 | RP2350 datasheet; GSMA SGP.25 |  | datasheet 10.8 (OTP), 13.1.1 (guarded reads) ... | deferred | The RP2350's OTP (datasheet clause 10.8) is written with sealing, as secure boot is. |
| A429 | RP2350 datasheet |  | 10.9 (glitch detector: 10.9.1 theory of ... | deferred | The RP2350's glitch detector (datasheet clause 10.9) is armed at sealing. |
| A430 | ETSI TS 102 221; ETSI TS 102 230-2 | v18.4; v17.5 | TS 102 221 4.5 (contacts), 5 (electrical ... | deferred | The board's electrical layer, TS 102 221 clause 4.5. |
| A431 | ETSI TS 102 221; ETSI TS 102 230-2; ISO/IEC 7816-3 | v18.4; v17.5; not in the ... | TS 102 221 6.3 (ATR), 6.5 (cold and warm reset) ... | deferred | ATR error detection and character repetition (TS 102 221 clause 6.3) belong to the board's own ISO 7816 layer. |
| A508 | UrdOS (a project decision, no specification) |  |  | deferred | Until the board is sealed the boot code trusts the test keys of `ports/pico2/osboot_keys.h`; a sealed build carries the owner's. |
