---
title: "Security and algorithms"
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

# Security and algorithms

This page says what the card leaves out in authentication, algorithms and physical security, and what that means for a user.

## What the design leaves out

**Algorithm families.** Single DES and everything built on it are not offered: SCP02, single DES keys, the DES modes of TS
31.114, and the options of the test specifications that depend on them. Triple DES of two or three keys serves SCP80's KIc
and KID and the DES DAPs, as backward compatibility ([UX-38](../register/ux-38-triple-des-backward-compatibility.md)). SM2,
SM3 and SM4 are not offered. The card's symmetric cryptography is AES, and triple DES where UX-38 says.

**Authentication and key agreement.** More than one secret key K in a USIM has no normative coding and is not offered, and neither is disabling GSM AKA on a
visited network. The MBMS keys are served ([UD-13](../register/ud-13-mbms-security-context.md)); the BCAST keys wait for the OMA BCAST Smart Card Profile to be
in the library. HTTP Digest and VGCS/VBS are not offered.

**Physical claims.** Tamper and side-channel resistance need a secure IC and are not claimed: the card stands on software
countermeasures (constant-time code, blinding and masking where the algorithm allows, doubled checks of security decisions, the
fault count of [UX-05](../register/ux-05-fault-count-and-termination.md)) and, once the board is sealed by its owner, on the
RP2350's own security. The certification route, EAL4 augmented with ALC_DVS.2 and AVA_VAN.5, is a step of its own.

**Entropy.** The health tests of NIST SP 800-90B run on every sample ([UX-16](../register/ux-16-entropy-6f00.md)); the raw
noise dataset of the standard comes from the board's source alone.

## What it means for a user

A card that must stand an invasive or side-channel evaluation is not this card: the Pico 2 is a development board and the software countermeasures are the OS's share only. A
deployment that needs SCP02, single DES, BCAST keys or the SM algorithms finds them absent; triple DES serves SCP80 and the DAPs only. The AKA contexts, the SUCI with its protection
schemes and the algorithms of the test sets are served.

## Rows excluded or deferred by a decision

Every row is a row of `design/coverage.tsv`; [how to read the pages](index.md#how-to-read-the-pages) says what the columns mean.

| Id | Document | Version | Clause | State | Reason |
|---|---|---|---|---|---|
| X2 | the project |  |  | excluded | Tamper and side-channel resistance need a secure IC. The software countermeasures (constant time, blinding, masking, doubled checks) are the OS's share. |
| X5 | the project |  |  | excluded | SM2, SM3 and SM4 are a regional family. |
| X7 | the project |  |  | excluded | DES and everything built on it (SCP02, DES keys) are legacy. |
| A26 | TCA test specification | v3.4 | option table | excluded | An option of the excluded feature "DES and everything built on it (SCP02, DES keys)" (X7). |
| A90 | GSMA SGP.22 | v2.7 | 2.4.11 (eUICC security) | excluded | A tamper-resistant, side-channel-resistant implementation needs a secure IC; the software share is the OS's. |
| A195 | 3GPP TS 31.102; 3GPP TS 33.102 | v19.5; v19.1 | 6.1; 7.1.1.1; Annex M.2; TS 33.102 Annex F.1 | excluded | More than one secret key K in a USIM has no normative coding: TS 33.102 Annex F is informative and TS 31.102 Annex M.2 is "specific to an Operator". |
| A245 | 3GPP TS 33.102; 3GPP TS 31.102 | v19.1; v19.5 | 6.8.1.4 | excluded | Disabling GSM AKA on a visited network (TS 33.102 clause 6.8.1.4): TS 31.102 v19.5 defines no elementary file for it, and the GSM-only application is excluded. |
| A422 | GSMA SGP.25; GSMA SGP.22; RFC 8017 | v2.1; v2.7; November 2016 | SGP.25 6.1.6 FPT_EMS.1/Base and application note ... | excluded | Emissions over the attack surface are a physical property, measured with equipment; the masking and blinding that software can do are the OS's share. |
| A426 | GSMA SGP.25; CC:2022 Part 3 | v2.1; CC:2022 Revision 1 | SGP.25 1.1 (the PP reference: Assurance Level) ... | deferred | The certification route, EAL4 augmented with ALC_DVS.2 and AVA_VAN.5, is a step of its own, after the Java Card runtime. |
| C12 | applications |  |  | deferred | Its remaining part (BCAST keys, VGCS/VBS) is deferred or not offered; the MBMS keys are served (A5, [UD-13](../register/ud-13-mbms-security-context.md)); the row closes as deferred. |
| A319 | TCA eUICC Profile Package; 3GPP TS 31.102 | v3.4.1; v19.5 | PE-USIM/PE-OPT-USIM; 7.1.1.3 | deferred | V_Ki for key-group authentication serves VGCS/VBS, which the card does not offer. |
