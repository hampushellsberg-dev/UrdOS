---
title: "Transport, file system and applications"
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

# Transport, file system and applications

This page says what the card leaves out of its ISO 7816 transport, its file system and its USIM, ISIM and HPSIM
applications, and what that means for a user.

## What the design leaves out

**Contactless and the other interfaces.** The card has no contactless interface: ISO/IEC 14443 and the single wire protocol
are not offered, and neither are the options of the test specifications that depend on them. Inter-Chip USB, with the IPsec
of TS 102 484 clause 8 and the direct IP route of TS 102 483 over it, is not offered either.

**Legacy families.** CDMA, CSIM and CAVE, MULTOS and the separate 2G SIM application with its SIM API and command set are not
offered. A terminal that asks for a CSIM or the 2G SIM application finds none.

**The ISO documents.** ISO/IEC 7816-3 and 7816-4 and the other paid ISO documents are not sources. The ATR therefore does not
carry the extended Lc and Le bit, whose coding is in ISO/IEC 7816-4; extended length itself is carried end to end by the
transports and answered `67 00` by the card, for its own commands and its applets' alike: the card declares no extended
length and takes none ([UX-90](../register/ux-90-no-extended-length.md)).

**The transport.** T=0 and T=1 follow TS 102 221. On T=1 the card resolves `61 XX` and `6C XX` itself
([UX-26](../register/ux-26-t1-internal-get-response.md)). The transmission factor (512,32) is not offered
([UD-02](../register/ud-02-transmission-factor.md)).

## What it means for a user

A terminal or a test tool that talks to the card over T=0 or T=1 sees a card that follows TS 102 221 for that transport.
Anything that needs a contactless interface, a CSIM or the 2G SIM application finds none.

## Rows excluded or deferred by a decision

Every row is a row of `design/coverage.tsv`; [how to read the pages](index.md#how-to-read-the-pages) says what the columns mean.

| Id | Document | Version | Clause | State | Reason |
|---|---|---|---|---|---|
| X1 | the project |  |  | excluded | The card has no contactless interface. |
| X4 | the project |  |  | excluded | CDMA, CSIM and CAVE are a legacy family. |
| A1 | TCA test specification | v3.4 | option table | excluded | An option of the excluded feature "CDMA, CSIM, CAVE" (X4). |
| A2 | TCA test specification | v3.4 | option table | excluded | An option of the excluded feature "CDMA, CSIM, CAVE" (X4). |
| A7 | TCA test specification | v3.4 | option table | excluded | An option of the excluded feature "contactless (ISO/IEC 14443, SWP)" (X1). |
| A9 | TCA test specification | v3.4 | option table | excluded | An option of the excluded feature "MULTOS" (X8). |
| A10 | TCA test specification | v3.4 | option table | excluded | An option of the excluded feature "contactless (ISO/IEC 14443, SWP)" (X1). |
| A11 | TCA test specification | v3.4 | option table | excluded | An option of the excluded feature "contactless (ISO/IEC 14443, SWP)" (X1). |
| A22 | TCA test specification | v3.4 | option table | excluded | An option of the excluded feature "CDMA, CSIM, CAVE" (X4). |
| A35 | TCA test specification | v3.4 | option table | excluded | An option of the excluded feature "contactless (ISO/IEC 14443, SWP)" (X1). |
| A36 | TCA test specification | v3.4 | option table | excluded | An option of the excluded feature "contactless (ISO/IEC 14443, SWP)" (X1). |
| A37 | TCA test specification | v3.4 | option table | excluded | An option of the excluded feature "contactless (ISO/IEC 14443, SWP)" (X1). |
| A38 | TCA test specification | v3.4 | option table | excluded | An option of the excluded feature "contactless (ISO/IEC 14443, SWP)" (X1). |
| A51 | ETSI TS 103 481 | v16.6 | option table | excluded | An option of the excluded feature "contactless (ISO/IEC 14443, SWP)" (X1). |
| A52 | ETSI TS 103 481 | v16.6 | option table | excluded | An option of the excluded feature "contactless (ISO/IEC 14443, SWP)" (X1). |
| A59 | ETSI TS 103 481 | v16.6 | option table | excluded | An option of the excluded feature "the separate 2G SIM application (class 'A0', the GSM SELECT and STATUS forms, RUN GSM ALGORITHM) and what serves only it, as A59's and A162's amendments name it: the SIM API (TS 43.019 sim.access, the 'CA' install parameter), TS 31.116's SIM command set and ADP '01'" (X12). |
| A60 | ETSI TS 103 481 | v16.6 | option table | excluded | An option of the excluded feature "contactless (ISO/IEC 14443, SWP)" (X1). |
| X8 | the project |  |  | excluded | MULTOS is not offered. |
| X9 | the project |  |  | excluded | The paid ISO documents (ISO/IEC 7816-3 and 7816-4 among them) are not sources. ISO/IEC 9796-2 is the exception: the card uses RSA, and the Amendment A certificate ('5F37') is signed with Scheme 2 alone. |
| X11 | the project |  | TS 102 600; TS 102 221 v18.4 (IC-USB); TS 102 484 ... | excluded | Inter-Chip USB (TS 102 600), with the IPsec of TS 102 484 clause 8 and the UICC's direct IP route of TS 102 483 over it: the board has no such interface. |
| X12 | the project |  | TS 103 481 v16.6 option O_SIM; TS 51.011 v4.15 ... | excluded | The separate 2G SIM application is legacy: class 'A0', the GSM SELECT and STATUS forms and RUN GSM ALGORITHM, with what serves only it: the SIM API (TS 43.019 sim.access, the 'CA' install parameter), the SIM command set of TS 31.116 and ADP '01'. |
| A134 | ETSI TS 102 221; JCRE 3.1 | v18.4; 3.1 u5 | Annex D (historical bytes T7); JCRE 9.4.4 and ... | excluded | The coding of the ATR's extended Lc and Le bit is in ISO/IEC 7816-4, which is not a source. Extended length itself is carried end to end. |
