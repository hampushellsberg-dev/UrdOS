---
title: "Flow: AUTHENTICATE and GET IDENTITY"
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


# Flow: AUTHENTICATE and GET IDENTITY

**Starts it**: the terminal, with the USIM (or ISIM, or HPSIM) selected and activated and its PIN verified where the
PIN is enabled. **Clauses**: TS 102 221 v18.4 clause 11.1.16; TS 31.102 v19.5 clauses 7.1 (AUTHENTICATE, Tables 7.1.2-1
and 7.1.2-2), 7.3 (its status words), 7.5 (GET IDENTITY); TS 31.103 v19 clause 7.1 (ISIM); TS 33.102 (Milenage and the
sequence numbers), TS 35.231 (Tuak), TS 33.220 (GBA), TS 33.501 Annex C (SUCI); TCA eUICC Profile Package v3.4.1
clauses 8.4.2 (the AKA parameters and the mapping) and 12.2 (SUCI). The status words come from Table 10.16 and, beside
it, the list of TS 31.102 clause 7.3.2 (`9862`, `9864`, `9865`, `9866`, `9867`), which the tests hold separately
<!-- tests/support.c:1346 AUTHENTICATE_3GPP -->.

## Sequence

```mermaid
sequenceDiagram
    participant T as Terminal
    participant C as Card (the OS)
    participant U as USIM
    T->>C: 00 A4 04 04 Lc USIM AID
    C-->>T: 61 XX
    T->>C: 00 88 00 81 22 10 RAND 10 AUTN (3G context)
    C->>U: count, resolve the AKA parameters, run Milenage or Tuak
    alt AUTN accepted
        U-->>C: RES, CK, IK (Kc with service 27)
        C-->>T: 61 XX, then DB RES CK IK [Kc], 90 00
    else sequence number out of range
        C-->>T: 61 XX, then DC AUTS, 90 00
    else MAC wrong
        C-->>T: 98 62
    end
    T->>C: 80 78 00 01 00 (GET IDENTITY, SUCI)
    C-->>T: 61 XX, then A1 SUCI, 90 00
```

## AUTHENTICATE

`00 88 00 P2`: P1 `00`; P2 `8X` with the context in b3 to b1 <!-- core/src/cmd_authenticate.c:605 urdos_cmd_authenticate -->.
The contexts are one table <!-- core/include/urdos/aka.h:243 URDOS_AUTH_CONTEXT_TABLE -->:

| P2 | Application | Context | Data | Answer | Supported when |
|---|---|---|---|---|---|
| `80` | USIM | GSM | `10` RAND | SRES, Kc | EF.UST service 38 |
| `81` | USIM | 3G (also what a terminal sends for EPS AKA and 5G AKA; the card has no context of its own for them) | `10` RAND `10` AUTN | `DB` RES CK IK [Kc], or `DC` AUTS | always |
| `82` | USIM | VGCS/VBS | | | never in this build (`9864`) |
| `84` | USIM | GBA (bootstrapping or NAF derivation) | `DD` RAND AUTN, or `DE` NAF_ID IMPI | `DB` RES, or `DB` Ks_ext_NAF | EF.UST service 68 |
| `81` | ISIM | IMS AKA | as the USIM's 3G | as the USIM's 3G, no Kc | always |
| `82` | ISIM | HTTP Digest | | | never (`9864`) |
| `84` | ISIM | GBA | as the USIM's | | EF.IST service 2 |

The odd instruction `00 89` carries MBMS (`85`, EF.UST service 69: MSK Update, MTK Generation, MSK Deletion and MUK Deletion
Mode, [UD-13](../../register/ud-13-mbms-security-context.md)) and Local Key Establishment (`86`, USIM and ISIM) in chained blocks
<!-- core/src/cmd_authenticate.c:910 urdos_cmd_authenticate_odd -->; the HPSIM has no odd instruction (`6D00`).

What the card does, in order: checks P1 and P2; requires an application that runs AUTHENTICATE as the current ADF
<!-- core/src/cmd_authenticate.c:590 application_in_use -->; checks the context against the services and the build's
functions <!-- core/src/cmd_authenticate.c:189 context_supported -->; checks the data's shape; requires the user
verification; counts the command against the profile's authCounterMax (TCA clause 8.4.2), refusing at the limit
<!-- core/src/cmd_authenticate.c:275 count_command -->; resolves the parameters, the application's own or through a
mapping to another application's; runs the algorithm. Milenage and Tuak both run with the profile's sequence number
options; an accepted SQN is written before the answer <!-- core/src/aka.c:62 URDOS_AKA_MILENAGE -->. A sync failure
answers `DC` and AUTS with `90 00` <!-- core/src/cmd_authenticate.c:426 answer_run -->; success answers `DB` with RES,
CK, IK and, on a USIM with service 27, Kc <!-- core/src/cmd_authenticate.c:238 put_success -->. On T=0 the answer
comes as `61 XX` and GET RESPONSE.

A GBA bootstrapping keeps Ks and writes RAND into EF.GBABP <!-- core/src/cmd_authenticate.c:446 GBABP -->; a NAF derivation answers Ks_ext_NAF from the
Ks kept. On a current DF EAP the command is TS 102 310's EAP Authenticate instead.

## GET IDENTITY

`80 78 00 P2`: P2 `01` (or `81`) SUCI, `02` (or `82`) SUCI for 5G NSWO <!-- core/include/urdos/suci.h:41 URDOS_IDENTITY_CONTEXT_TABLE -->
<!-- core/src/cmd_identity.c:496 urdos_cmd_get_identity -->. It needs the USIM in use and verified, EF.UST services 124
and 125 (the USIM calculates), and service 142 for NSWO. The card reads EF.IMSI, EF.AD, the Routing Indicator and
EF.SUCI_Calc_Info, picks the scheme (null, profile A, profile B, or the hybrid scheme `0xC` of
[UX-14](../../register/ux-14-hybrid-suci.md), off by default, in a build that switches it on), and answers the SUCI in tag `A1`
<!-- core/src/cmd_identity.c:57 TAG_SUCI -->. A USIM whose SUPI is a NAI (service 130) answers the SUCI in NAI format.
The ephemeral key comes from `urdos_card_random`, so the seed is replaced in the command's transaction.

## Status words

| Command | Answer | When | Source |
|---|---|---|---|
| AUTHENTICATE | `6A86` | P1 not `00`, P2 not `8X`, a context RFU for the application | <!-- core/src/cmd_authenticate.c:627 URDOS_SW_INCORRECT_P1P2 --> |
| AUTHENTICATE | `6985` | no ADF that runs AUTHENTICATE, or the USAT pairing (service 102) not done; GBA NAF with no key | <!-- core/src/cmd_authenticate.c:595 URDOS_SW_CONDITIONS_NOT_SATISFIED --> |
| AUTHENTICATE | `9864` | context not supported by the services or the build | <!-- core/src/cmd_authenticate.c:650 URDOS_SW_AUTH_CONTEXT_NOT_SUPPORTED --> |
| AUTHENTICATE | `6700` | data not shaped as the context asks | <!-- core/src/cmd_authenticate.c:660 URDOS_SW_WRONG_LENGTH --> |
| AUTHENTICATE | `6982` | user verification not done | <!-- core/src/cmd_authenticate.c:666 URDOS_SW_SECURITY_NOT_SATISFIED --> |
| AUTHENTICATE | `6A88` | no AKA parameters for the ADF; GBA files absent | <!-- core/src/cmd_authenticate.c:674 URDOS_SW_REFERENCED_DATA_NOT_FOUND --> |
| AUTHENTICATE | `6F00` | authCounterMax reached, the mapping does not resolve, or the algorithm cannot run | <!-- core/src/cmd_authenticate.c:291 URDOS_SW_TECHNICAL_PROBLEM --> |
| AUTHENTICATE | `9862` | MAC failure | <!-- core/src/cmd_authenticate.c:434 URDOS_SW_AUTHENTICATION_ERROR --> |
| AUTHENTICATE | `9866` (USIM), `6F00` (ISIM) | GBA: no room in EF.GBANL | <!-- core/src/cmd_authenticate.c:95 SW_NO_MEMORY_SPACE --> |
| AUTHENTICATE | `6581` | the counter or the GBA data could not be written | <!-- core/src/cmd_authenticate.c:297 URDOS_SW_EXEC_MEMORY_PROBLEM --> |
| AUTHENTICATE odd | `63F1`, `62F3`, `62F1` | more blocks expected, response available, more data | <!-- core/src/cmd_authenticate.c:959 URDOS_SW_WARN_MORE_EXPECTED --> |
| GET IDENTITY | `6A86` | P1 not `00`, context not in Table 7.5.2-1 | <!-- core/src/cmd_identity.c:505 URDOS_SW_INCORRECT_P1P2 --> |
| GET IDENTITY | `6985` | USIM not in use, services 124 and 125 (and 142 for NSWO) not available | <!-- core/src/cmd_identity.c:509 URDOS_SW_CONDITIONS_NOT_SATISFIED --> |
| GET IDENTITY | `6982` | user verification not done | <!-- core/src/cmd_identity.c:513 URDOS_SW_SECURITY_NOT_SATISFIED --> |
| GET IDENTITY | `6A81` | a context the build does not have | <!-- core/src/cmd_identity.c:526 URDOS_SW_FUNCTION_NOT_SUPPORTED --> |
| GET IDENTITY | `6A88` | IMSI, MNC length, Routing Indicator or scheme data not configured | <!-- core/src/cmd_identity.c:237 URDOS_SW_REFERENCED_DATA_NOT_FOUND --> |

## What the card keeps

| Where | What |
|---|---|
| store | the accepted SQN in the profile's SQN array; the authentication counter; GBA's Ks and RAND (EF.GBABP), EF.GBANL; the random generator's next seed after GET IDENTITY |
| RAM | an odd AUTHENTICATE's chain, cleared at a reset <!-- core/src/card.c:245 clear_volatile --> |

## Tests that walk it

| Test | What it holds |
|---|---|
| `tests/test_aka.c` `test_authenticate`, `test_objects` | the 3G and GSM contexts, the parameters |
| `tests/test_aka_milenage.c` `test_options`, `test_counter`; `tests/test_milenage.c` | Milenage with the test sets of its specification |
| `tests/test_aka_tuak.c` `test_known_answers`, `test_profile_rules` | Tuak with its test sets |
| `tests/test_aka_resync.c` `test_resync_cases` | sync failure and AUTS |
| `tests/test_auth_contexts.c` `test_context_table`, `test_gba_vectors`, `test_gba_refusals`, `test_odd_instruction` | the context table, GBA, the odd instruction |
| `tests/test_lke.c` `test_lke_cases`, `test_lke_refusals` | Local Key Establishment |
| `tests/test_identity.c` `test_null_scheme`, `test_conditions`, `test_not_configured`, `test_ephemeral`, `test_nai` | GET IDENTITY |
| `tests/test_suci.c` `test_schemes`, `test_imsi`; `tests/test_suci_hybrid.c` `test_on_card` | SUCI schemes and scheme `0xC` |
