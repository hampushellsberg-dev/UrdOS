---
title: "Flow: profile download over ES10b"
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

# Flow: profile download over ES10b

**Starts it**: the LPA in the device (an LPAd or an IPAd), or the card's own IPAe, active by default, after its eIM gave
a download trigger.
**Clauses**: SGP.22 v2.7 clauses 2.5 (the Bound Profile Package, 2.5.5 its segments, 2.5.6 the Profile Installation
Result), 3.1.3 (the download procedure), 5.7.2 (the ES10 transport), 5.7.3 to 5.7.7 and 5.7.13 (the ES10b functions);
SGP.32 v1.3 clauses 3.2 and 5.8 (the IoT forms); TCA eUICC Profile Package v3.4.1 (the profile elements). On a card
without a platform (a plain image) there is no ISD-R: SELECT of its AID answers `6A82`
<!-- core/src/isdr.c:210 URDOS_SW_FILE_NOT_FOUND -->.

## The ES10 transport

Every function is one STORE DATA to the ISD-R <!-- core/src/isdr.c:2179 urdos_cmd_store_data -->:

| Field | Value |
|---|---|
| SELECT the ISD-R | `00 A4 04 00 10 A0000005591010FFFFFFFF8900000100` <!-- core/include/urdos/isdr.h:63 URDOS_ISD_R_AID -->, on any channel |
| CLA INS | `80 E2` (or the channel's class) |
| P1 | `11` for a block, `91` for the last block <!-- core/src/isdr.c:56 P1_ES10 -->; `10` and `90` (the case 3 form) only for EnableProfile, DisableProfile, DeleteProfile |
| P2 | the block number, from `00` |
| Data | the function's DER, at most 1536 octets in all <!-- core/include/urdos/isdr.h:72 URDOS_ISDR_REQUEST_MAX --> |
| Answer | the response's DER and `90 00`; over T=0 `61 XX` and GET RESPONSE, chained in pieces of 256 for a long answer |

Which functions are open depends on what TERMINAL CAPABILITY declared: tag `83` b2 (LPDd) or tag `84` b1 (IPAd) open
the ES10b functions of the download <!-- core/include/urdos/isdr.h:120 URDOS_ISDR_GATE -->. The Bound Profile Package
is not collected: each segment goes to the RSP session as it comes <!-- core/src/rsp_session.c:952 urdos_rsp_takes -->.

## Beside the IPAe

The terminal's session and the IPAe's are one at a time: whichever began first runs to its end and the card holds the
other ([UD-05](../../register/ud-05-rsp-one-session.md)). The terminal's session runs from its GetEUICCChallenge to the
Profile Installation Result, a CancelSession, a failure that ends it or a reset; while it is open the IPAe starts no
session and its poll waits. While the IPAe's session is open (an attempt of its own, from its start to its end) the
terminal's GetEUICCChallenge, AuthenticateServer, PrepareDownload, segments, CancelSession and the functions that change
profiles or remove notifications are answered `69 85`, and the IPAe's session goes on as it was; the terminal comes again
after it.

## A link lost under the IPAe's download

When the link to the eIM is lost while a Bound Profile Package is being installed, and no Profile Installation Result
was made, the IPAe cancels the RSP session in the card with loadBppExecutionError (SGP.32 v1.3 clause 3.2.3.2 step 20)
and the half-made ISD-P goes with it <!-- core/src/esipa_download.c:1753 urdos_esipa_download_lost -->. The signed
ESipa.CancelSession is the first request of the next session with that eIM, and the ProfileDownloadTriggerResult follows
it <!-- core/src/esipa_download.c:1766 urdos_esipa_cancel_again -->. A link lost under the cancellation leaves it owed, for
three further sessions at the most; any answer of the eIM settles it.

- The SM-DP+ ends the download order for this reason (SGP.22 v2.7 clause 5.7.14: "terminate the download order"), so the
  profile needs a new order.
- Before the first octet of the package nothing is being installed, and nothing is sent.
- The cancellation is kept in RAM, one at a time: a reset or a REFRESH before the next session loses it, and the SM-DP+'s
  session then ends by its own time limit. The same holds when the terminal is in the middle of an ISD-R command of its
  own as the link goes.
- On a direct download the result goes to the eIM as clause 2.11.2.3 has it, with undefinedError.

## Sequence

```mermaid
sequenceDiagram
    participant T as Terminal (LPA or IPAd)
    participant C as Card (the OS)
    participant R as ISD-R
    T->>C: 80 AA .. A9 .. 83 or 84 (TERMINAL CAPABILITY, LPDd or IPAd)
    C-->>T: 90 00
    T->>C: 00 A4 04 00 10 ISD-R AID
    C-->>T: 61 XX, FCI, 90 00
    T->>C: 80 E2 91 00 .. BF20 (GetEUICCInfo1)
    C->>R: EUICCInfo1
    C-->>T: 61 XX, BF20 .., 90 00
    T->>C: 80 E2 91 00 .. BF2E (GetEUICCChallenge)
    C-->>T: BF2E 80 challenge, 90 00
    T->>C: 80 E2 11/91 .. BF38 (AuthenticateServer, serverSigned1, CERT.DPauth)
    C->>R: verify the server, sign euiccSigned1
    C-->>T: BF38 .. AuthenticateResponseOk, 90 00
    T->>C: 80 E2 11/91 .. BF21 (PrepareDownload, smdpSigned2, CERT.DPpb)
    C->>R: ephemeral key pair, sign euiccSigned2
    C-->>T: BF21 .. PrepareDownloadResponseOk, 90 00
    T->>C: 80 E2 91 00 .. BF36 BF23 (InitialiseSecureChannel)
    C-->>T: 90 00
    T->>C: 80 E2 91 00 .. A0 87 (ConfigureISDP)
    C-->>T: 90 00
    T->>C: 80 E2 91 00 .. A1 88 (StoreMetadata)
    C-->>T: 90 00
    T->>C: 80 E2 91 00 .. A3 86 .. (profile elements, one segment per STORE DATA)
    C-->>T: 90 00 (after the last segment, BF37 ProfileInstallationResult, 90 00)
```

## Steps

1. **GetEUICCInfo1 `BF20`, GetEUICCChallenge `BF2E`.** The challenge comes from `urdos_card_random`
   <!-- core/src/rsp_session.c:223 urdos_rsp_get_challenge -->; the RSP session begins.
2. **AuthenticateServer `BF38`.** The card checks the server's certificate chain against its CI keys, the signature
   over serverSigned1 and the challenge, and answers euiccSigned1 signed with its key
   <!-- core/src/rsp_session.c:490 urdos_rsp_authenticate_server -->. An error is an AuthenticateResponseError in the
   DER, with `90 00`.
3. **PrepareDownload `BF21`.** The card checks smdpSigned2 and CERT.DPpb, makes the one-time key pair and answers
   euiccSigned2 <!-- core/src/rsp_session.c:758 urdos_rsp_prepare_download -->.
4. **LoadBoundProfilePackage `BF36`.** InitialiseSecureChannel derives the session keys; ConfigureISDP makes the ISD-P;
   StoreMetadata keeps the metadata; ReplaceSessionKeys where present; then the profile elements, each segment `86`
   ciphered and MACed under the session keys <!-- core/src/rsp_session.c:1703 urdos_rsp_load_command -->. The profile
   interpreter installs each element as it comes. The last segment answers the Profile Installation Result `BF37`,
   signed and kept among the notifications.
5. **An applet in the package.** A profile whose package carries an applet is installed whatever profile is enabled.
   The PE-Application's instance is made inside its ISD-P during the download, in the download's transaction (TCA eUICC
   Profile Package v3.4.1 clause 8.7.1: a mandatory PE that fails fails the installation), in a short-lived third Java
   Card space that holds the installing profile's heap and code beside the enabled profile's. What the instance
   registers takes effect only from the profile's enable.
6. **CancelSession `BF41`** ends a session at any step and answers a signed cancel result
   <!-- core/src/rsp_session.c:895 urdos_rsp_cancel_session -->.

A download cut by a power loss is recovered at the next start: the half-installed profile is removed
<!-- core/src/platform.c:1812 urdos_platform_recover -->.

## Status words

ES10 results are in the DER, with `90 00`. SW1 SW2 report the transport and the gate. STORE DATA is a GlobalPlatform
command with no column in Table 10.16 <!-- core/include/urdos/sw_by_command.h:34 SELECT -->.

| Answer | When | Source |
|---|---|---|
| `6D00` | no ISD-R selected on this channel | <!-- core/src/isdr.c:2187 URDOS_SW_INS_NOT_SUPPORTED --> |
| `6A86` | P1 neither form, a block out of order or of another form, more than 256 blocks, the case 3 form for another function | <!-- core/src/isdr.c:2190 URDOS_SW_INCORRECT_P1P2 --> |
| `6700` | no data | <!-- core/src/isdr.c:2193 URDOS_SW_WRONG_LENGTH --> |
| `6A84` | the request over 1536 octets | <!-- core/src/isdr.c:2226 URDOS_SW_NOT_ENOUGH_MEMORY --> |
| `6A80` | not one whole DER object | <!-- core/src/isdr.c:1993 URDOS_SW_INCORRECT_DATA --> |
| `6A88` | not a context-constructed tag, or a tag the gate does not know | <!-- core/src/isdr.c:2018 URDOS_SW_REFERENCED_DATA_NOT_FOUND --> |
| `6985` | the terminal did not declare what opens the function; a profile change waits for its REFRESH (for the functions that change profiles) | <!-- core/src/isdr.c:2055 URDOS_SW_CONDITIONS_NOT_SATISFIED --> |
| `6985` | the IPAe's own session is open, for a function that would open or join an RSP session or change the profiles or the notifications ([UD-05](../../register/ud-05-rsp-one-session.md)) | <!-- core/src/isdr.c:2063 urdos_ipae_holds --> |
| `6985`, `6A88` | a BPP segment with no RSP session | <!-- core/src/rsp_session.c:1713 URDOS_SW_CONDITIONS_NOT_SATISFIED --> |
| `6F00` | the answer could not be made | <!-- core/src/isdr.c:2117 URDOS_SW_TECHNICAL_PROBLEM --> |

## What the card keeps

| Where | What |
|---|---|
| store | the profile (its ISD-P, file system, applications, keys) in a platform slot, its metadata, the Profile Installation Result as a pending notification, the next notification sequence number |
| RAM | the RSP session (challenge, transaction, session keys, the one-time key), the request being put together; ended by a reset or a store failure <!-- core/src/card.c:245 clear_volatile --> |

## Tests that walk it

| Test | What it holds |
|---|---|
| `tests/test_isdr.c` `test_selection`, `test_store_data`, `test_long_response`, `test_gate_table` | the transport and the gate |
| `tests/test_es10_rsp.c` `test_signed_responses`, `test_error_responses`, `test_bpp_vectors`, `test_bpp_refusals`, `test_bpp_order` | the download functions |
| `tests/test_download_replay.py` | a recorded download replayed octet for octet on the workstation card |
| `tests/test_package_install.py` | the profile interpreter held to the workstation path |
| `tests/test_sgp33_download.py`, `tests/test_sgp33_cases.py` | the SGP.33-1 test cases |
| `tests/test_esipa_download.c` `test_triggers`, `test_reactions` | the IPAe's download from an eIM trigger |
| `tests/test_esipa_e2e.c` `test_rsp_one_session`, `tests/test_rsp_one_session.py` | one RSP session at a time beside the IPAe |
