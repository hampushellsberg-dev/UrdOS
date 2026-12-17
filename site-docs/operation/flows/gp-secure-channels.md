---
title: "Flow: GlobalPlatform secure channels and card content"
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

# Flow: GlobalPlatform secure channels and card content

**Starts it**: the terminal (or an off-card entity through it) selects a security domain by AID and opens a secure
channel session. **Clauses**: GPCS v2.4 clauses 5.3 (life cycle), 10.2 (sessions), 11 (the commands); GP Amendment D
v1.1.2 (SCP03: Tables 5-1, 7-6, 7-7, clause 6.2); GP Amendment F v1.2 (SCP11a, b and c); UICC Configuration v2.0
clause 3.1.2. These commands have no column in TS 102 221 Table 10.16; their status words are GlobalPlatform's, and the
tests hold them to the handlers.

## Which secure channels the card has

| Protocol | In the card | Source |
|---|---|---|
| SCP03, S8 and S16 modes (GP Amendment D v1.2 Table 5-1 b1: challenges, cryptograms, C-MAC and R-MAC of 8 or 16 octets), "i" with or without pseudo-random challenge, R-MAC and R-ENC; levels `00`, `01`, `03`, `11`, `13`, `33` | yes | <!-- core/src/scp03.c:86 urdos_scp03_i_valid --> <!-- core/src/scp03.c:99 urdos_scp03_level_valid --> |
| SCP11a, SCP11b, SCP11c, in the domain's S8 or S16 mode (GP Amendment F v1.4 Table 4-1 b7) | yes | <!-- core/src/sd_scp11.c:460 urdos_cmd_mutual_authenticate --> <!-- core/src/sd_scp11.c:432 urdos_cmd_internal_authenticate --> |
| SCP02 | no: key versions `20` to `2F` are a protocol the card does not have | <!-- core/include/urdos/sd.h:41 SCP02 --> |
| SCP80, SCP81 | yes, over SMS-PP and HTTP | [SMS-PP](bip-ota.md), [SCP81](http-admin.md) |

A domain without a key set lets every command through without a session. The ISD-R has SCP03 only when the image gives
it key sets ([UX-12](../../register/ux-12-isd-r-key-sets.md)); the CASD refuses a secure channel of its own.

## SCP03 sequence

```mermaid
sequenceDiagram
    participant T as Terminal
    participant C as Card (the OS)
    participant D as Security domain (MNO-SD, ISD-A, ISD-R)
    T->>C: 00 A4 04 00 Lc AID (SELECT the domain)
    C-->>T: 61 XX, FCI, 90 00
    T->>C: 80 50 KVN 00 08 host challenge (INITIALIZE UPDATE)
    C->>D: key set of KVN, card challenge, cryptograms
    C-->>T: 61 XX, then div data, key info, card challenge, card cryptogram [sequence], 90 00
    T->>C: 84 82 level 00 10 host cryptogram C-MAC (EXTERNAL AUTHENTICATE)
    C-->>T: 90 00 (or 63 00, 69 82)
    T->>C: 84 E6 .. C-MAC [C-ENC] (INSTALL, under the level)
    C->>D: unwrapped command
    C-->>T: response [R-MAC, R-ENC], 90 00
```

1. **INITIALIZE UPDATE** `80 50` P1 key version (`00` the first), P2 `00`, 8 octets of host challenge, 16 in S16 mode (the domain's "i" b1)
   <!-- core/src/domain.c:619 urdos_cmd_initialize_update -->. It needs a domain selected (or the ISD-R with key sets, or
   the ECASD), not LOCKED, not the CASD, a CLA without secure messaging. A supplementary domain with no complete key set
   uses its associated domain's. One session per domain. With pseudo-random challenges the sequence counter is counted
   and written in this command's transaction; otherwise the card challenge comes from `urdos_card_random`.
2. **EXTERNAL AUTHENTICATE** `84 82` P1 the security level, P2 `00`, host cryptogram and C-MAC
   <!-- core/src/scp03.c:397 urdos_scp03_external_authenticate -->. A wrong C-MAC is `6982`, a wrong host cryptogram
   `6300` <!-- core/include/urdos/scp03.h:77 URDOS_SCP03_SW_HOST_CRYPTOGRAM -->; either ends the session.
3. **Commands in the session** are unwrapped by the level (C-MAC, C-ENC) and their answers wrapped (R-MAC, R-ENC)
   <!-- core/src/scp03.c:459 urdos_scp03_unwrap --> <!-- core/src/scp03.c:720 urdos_scp03_wrap -->. An answer protected
   by R-MAC is never turned into `91 XX`. BEGIN and END R-MAC SESSION are `7A` and `78`
   <!-- core/include/urdos/scp03.h:110 URDOS_SCP03_INS_BEGIN_RMAC_SESSION -->.
4. **End.** A reset, a power off, closing the channel, selecting another application or a refused command ends the
   session <!-- core/src/card.c:257 urdos_domain_session_end_all -->.

## SCP11

SCP11b: INTERNAL AUTHENTICATE `80 88` with the off-card entity's ephemeral key; SCP11a and SCP11c: PERFORM SECURITY
OPERATION `80 2A` with the off-card certificates, then MUTUAL AUTHENTICATE `80 82` with P2 not `00`
<!-- core/src/sd_scp11.h:30 URDOS_SCP11_INS_INTERNAL_AUTHENTICATE --> <!-- core/src/card.c:1195 URDOS_SCP11_INS_PERFORM_SECURITY_OPERATION -->.
The session keys then run SCP03's wrapping. An SCP11c session lets through only what GP Amendment F v1.2 clause 4.6 and
Table B-3 allow, at the authorisations of tag `BF20`; a command it refuses is `6982` and closes the session
<!-- core/src/domain.c:897 URDOS_SW_SECURITY_NOT_SATISFIED -->. PERFORM TRANSACTION OPERATION `80 12` marks what an
SCP11c transaction installs as pending.

## Card content in a session

The domain's commands are those of TS 102 226 v19 Table 8.1 with the same handlers as over RAM
<!-- core/src/domain.c:841 urdos_cmd_domain -->: INSTALL `80 E6`, LOAD `80 E8`, DELETE `80 E4`, PUT KEY `80 D8`, GET
STATUS `80 F2`, SET STATUS `80 F0`, STORE DATA `80 E2`, GET DATA `80 CA`. See [RFM and RAM](rfm-ram.md#ram-the-commands-of-a-domain).
PUT KEY replaces or adds a key set, its keys ciphered under the session's DEK <!-- core/src/sd_cmd.c:740 urdos_sd_put_key -->.
STORE DATA writes the domain's Data Store and personalisation DGIs, among them the SCP81 parameters
<!-- core/src/sd_metadata.c:728 urdos_sd_store_data -->. The RAS polling is the polling applet's, under its domain
([HTTP admin and RAS polling](http-admin.md#ras-polling)). A GET STATUS next occurrence follows GET STATUS only.

## Status words

| Command | Answer | When | Source |
|---|---|---|---|
| any domain command | `6D00` | no domain selected | <!-- core/src/domain.c:854 URDOS_SW_INS_NOT_SUPPORTED --> |
| any domain command | `6985` | the domain is LOCKED, or the CASD for anything but GET DATA | <!-- core/src/domain.c:863 URDOS_SW_CONDITIONS_NOT_SATISFIED --> |
| INITIALIZE UPDATE | `6882` | CLA with secure messaging | <!-- core/src/domain.c:665 URDOS_SW_SM_NOT_SUPPORTED --> |
| INITIALIZE UPDATE | `6A86` | P1 above `6F`, P2 not `00` | <!-- core/src/domain.c:669 URDOS_SW_INCORRECT_P1P2 --> |
| INITIALIZE UPDATE | `6700` | host challenge not 8 octets (S8) or 16 (S16) | <!-- core/src/domain.c:675 URDOS_SW_WRONG_LENGTH --> |
| INITIALIZE UPDATE | `6A88` | no key set of that version | <!-- core/src/domain.c:684 URDOS_SW_REFERENCED_DATA_NOT_FOUND --> |
| INITIALIZE UPDATE | `6985` | a session on this domain already, no session slot, the sequence counter at its maximum | <!-- core/src/domain.c:693 URDOS_SW_CONDITIONS_NOT_SATISFIED --> |
| EXTERNAL AUTHENTICATE | `6985` | no INITIALIZE UPDATE before it | <!-- core/src/scp03.c:409 URDOS_SW_CONDITIONS_NOT_SATISFIED --> |
| EXTERNAL AUTHENTICATE | `6700`, `6E00`, `6D00`, `6A86` | length, class, instruction, level not offered | <!-- core/src/scp03.c:413 URDOS_SW_WRONG_LENGTH --> |
| EXTERNAL AUTHENTICATE | `6982`, `6300` | C-MAC wrong, host cryptogram wrong | <!-- core/src/scp03.c:435 URDOS_SW_SECURITY_NOT_SATISFIED --> |
| a command in the session | `6982` | the C-MAC or the level does not hold; the session ends | <!-- core/src/scp03.c:480 URDOS_SW_SECURITY_NOT_SATISFIED --> |

## What the card keeps

| Where | What |
|---|---|
| store | key sets, the SCP03 sequence counter per key set, the Data Store, the registry (life cycles, privileges, Load Files) |
| RAM | the session (keys, MAC chaining, counter, level) per domain, ended at every reset <!-- core/src/card.c:257 urdos_domain_session_end_all --> |

## Tests that walk it

| Test | What it holds |
|---|---|
| `tests/test_scp03.c` `recorded_sessions`, `pysim_sessions`, `table_7_6`, `initialize_update_refusals`, `external_authenticate_refusals`, `unwrap_refusals`, `status_words` | SCP03 against recorded sessions and pySim |
| `tests/test_domain.c` `test_domain_sessions`, `test_domain_level_00`, `test_domain_rmac_session`, `test_domain_pseudo_random`, `test_domain_key_access` | sessions on domains |
| `tests/test_scp11.c` `test_scp11b_session`, `test_scp11a`, `test_scp11c_gate`, `test_scp11c_transaction` | SCP11 |
| `tests/test_sd_cmd.c` `test_put_key_gp`, `test_put_key_refusals`, `test_get_data_key_information` | PUT KEY, GET DATA |
| `tests/test_sd_perso.c` `test_store_data_command`, `test_store_scp81_parameters` | STORE DATA |
| `tests/test_domain_scp03.py`, `tests/test_isdr_keys.py` | sessions on the workstation card, the ISD-R's key sets |
