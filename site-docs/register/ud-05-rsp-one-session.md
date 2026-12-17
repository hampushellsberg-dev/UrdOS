---
title: "UD-05: One RSP session at a time: the terminal's and the IPAe's hold each other"
state: built
rows: [A537]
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

# UD-05: One RSP session at a time: the terminal's and the IPAe's hold each other

**Kind**: deviation. **Clauses**: SGP.22 v2.7 clause 5.7.7 (page 203), clause 3.1.5 (page 83),
clause 5.7.2 (page 199); SGP.22 v3.1 clause 3.1.5 (pages 112 and 113), clause 5.7.7 (page 329); SGP.32 v1.3 clause 3.8.4.

## What it is

Beside a Device whose LPA is in the Device (an LPAd, which declares `83` LPDd, or an IPAd that activated the IPAe by
IpaeActivationRequest), the IPAe is active too (SGP.32 v1.3 clause 3.8.4, [UX-17](ux-17-ipae-default-and-toolkit-session.md)).
Both reach the same ISD-R, and SGP.22 v2.7 clause 5.7.7 says "Only one RSP session can be managed by the ISD-R at a time".
The card runs one at a time: whichever of the terminal's session and the IPAe's began first runs to its end, and the card
holds the other until it has. Nothing arbitrates beyond that.

- **The terminal's session** runs from the terminal's own GetEUICCChallenge to its end: the last segment of the Bound
  Profile Package and its result, a CancelSession, a failure that ends the session, a reset, or a new GetEUICCChallenge of
  the terminal (which ends it and opens the next) <!-- core/src/isdr.c:99 urdos_isdr_terminal_holds -->. An LPAd's and an
  IPAd's are the same: the functions are the same whoever calls them.
- **The IPAe's session** runs from the start of an attempt (a poll of its eIM, an injected session, the SM-DP+'s or the
  SM-DS's part of a direct download) to the attempt's end: its last exchange, a failure, its watchdog, a reset. The next part
  of a direct download that the end of one attempt owes at once belongs to the same session (SGP.32 v1.3 clause 3.2.3.1)
  <!-- core/src/ipae_activation.c:54 urdos_ipae_holds -->.

Both are RAM of the card session; nothing of either outlives a reset or a power cut.

**The terminal held.** While the IPAe's session is open, the terminal's function that would open or join an RSP session,
or change what that session may be changing, is answered `69 85` (Conditions of use not satisfied) and the IPAe's session is
left as it was, octet for octet <!-- core/include/urdos/isdr.h:180 URDOS_ISDR_HELD -->:

| Kind | Functions (tag `BF xx`) |
|---|---|
| open or join an RSP session | GetEUICCChallenge `2E`, AuthenticateServer `38`, PrepareDownload `21`, LoadBoundProfilePackage `36` (each segment too), CancelSession `41`, LoadRpmPackage `44`, VerifySmdsResponse `45`, PrepareDeviceChange `4D`, VerifyDeviceChange `4B`, VerifySmdpResponse `60`, VerifyProfileRecovery `62` |
| change the profiles | EnableProfile `31`, DisableProfile `32`, DeleteProfile `33`, eUICCMemoryReset `34` and `64`, LoadEuiccPackage `51`, ProfileRollback `58`, ImmediateEnable `5A`, EnableEmergencyProfile `5B`, DisableEmergencyProfile `5C`, ExecuteFallbackMechanism `5D`, ReturnFromFallback `5E` |
| change the notifications | RemoveNotificationFromList `30` |

What reads goes on: GetEUICCInfo, GetEID, GetProfilesInfo, GetRAT, ListNotification, RetrieveNotificationsList, GetCerts,
GetEimConfigurationData, GetEuiccConfiguredAddresses, GetConnectivityParameters. So does what changes neither a session,
a profile nor a notification: SetNickname, LoadCRL, SetDefaultDpAddress, AddInitialEim, ConfigureImmediateProfileEnabling,
IpaeActivationRequest and "poll now" ([UX-19](ux-19-poll-now.md)).

**The IPAe held.** While the terminal's session is open, the IPAe starts no session of its own. A trigger that comes (the
expiry of its poll timer, a Location status, "poll now", a new mobile country code), an injected connection, and an attempt
counted for a lost network all stay owed, and the timer is not started again. The first toolkit turn after the terminal's
session ended starts them, with no new trigger <!-- core/src/ipae.c:1906 urdos_isdr_terminal_holds -->.

**An answer still being fetched.** The IPAe also leaves the ISD-R's buffers alone while the terminal is fetching an answer
of the ISD-R's by GET RESPONSE; the terminal's next other command ends that <!-- core/src/esipa.c:673 isdr_answer_pending -->.

## Where it departs

SGP.22 v2.7 clause 5.7.7, on GetEUICCChallenge: "Determine if a previous session was not completed. If so, then: ... The
eUICC SHALL discard the previous session context." SGP.22 v3.1 clause 3.1.5: "The eUICC SHALL process the commands
"ES10b.GetEUICCChallenge" (indicating the start of a new download session) and "ES10b.CancelSession" (indicating the
termination of the current download session) as specified." The card refuses both while the IPAe's session is open: the
IPAe's session is not discarded or ended by the terminal. The same clause gives `69 85` for the ES10 commands the eUICC does
not take now ("The eUICC SHALL reject other ES10 commands it does not process and any other TLV with status words '69 85'
(Conditions of use not satisfied) or '6A 88' (Reference data not found)", and "In the latter 2 cases, the eUICC SHALL NOT
discard the download session state unless stated otherwise"), as SGP.22 v2.7 clause
5.7.2 does while a profile change waits for its REFRESH. No document defines two LPAs in one eUICC; SGP.22 v2.7 clause
5.7.7 also says "an on-going RSP session SHALL be completed before requesting the opening of a new one".

The profile changes (EnableProfile, DisableProfile, DeleteProfile, eUICCMemoryReset and their SGP.32 forms) and
RemoveNotificationFromList are refused `69 85` as well while the IPAe's session is open, though SGP.22 v2.7 clauses 5.7.11
and 5.7.16 to 5.7.19 and SGP.32 v1.3 clauses 5.9.1 and 5.9.12 give no refusal outside a REFRESH wait or a package.

## Why

An LPAd is a channel for profile downloads and other operations the terminal starts: it does not act on its own apart from handling
the encryption, as an IPAd does. So no arbitration is needed: the card holds the other session until the first is finished. The
rule is the terminal's session against the IPAe's, an LPAd's or an IPAd's alike. The hold covers the profile changes and
RemoveNotificationFromList, and the terminal's session has no timeout. A terminal's command cannot wait inside the card, so "held"
for the terminal is the answer that tells it to come again; `69 85` is the status the documents give for that and the one an LPA
already meets during a download and while a REFRESH is owed. GetEUICCChallenge has no error in its response, so a status word is
the one answer it can have; the other functions take the same, so that the terminal reads one answer for one cause.

## How it is built

In every build with the IPAe (the default, [UX-17](ux-17-ipae-default-and-toolkit-session.md)); a build without it
(`-Dipae=false`) has no IPAe session and holds nothing. The check is in the ES10 transport
(`core/src/isdr.c` `function` and `urdos_cmd_store_data`) and in the IPAe's turn (`core/src/ipae.c` `ipae_run`). The two
states are `urdos_isdr_terminal_holds` (the RSP session's `terminal` flag, set when the terminal's GetEUICCChallenge opens
it) and `urdos_ipae_holds` (the IPAe's step).

## How it is configured

Nothing in `urdos-build`; the rule has no setting.

## How it is operated

A terminal that gets `69 85` from a function of the list while it did declare what opens that function comes again later.
The IPAe's attempt is at most its watchdog per wait for data (30 s by default, [UX-04](ux-04-ipae-timers.md)) and its
download is a few dozen exchanges. Nothing is to be done for the IPAe: its poll goes on by itself once the terminal's
session ended.

## What it changes on the card, and what it never touches

It changes when a function runs, never what it does: a function that runs, runs as its clause says. It never ends, cancels
or changes the other side's session, and keeps no state beyond the card session.

## Limits

The card has no clock of its own for the terminal's session: a terminal that opens a session and never ends it holds the
IPAe until it ends it, opens a new one, or the card is reset. An eIM whose injected connection is accepted while the
terminal's session is open waits on that connection until the terminal's session ended, and may give up first. A poll
of the IPAe's eIM is part of its attempt, so it holds the terminal's functions until it ends even when it opens no RSP
session.

## Tests

- `tests/test_esipa_e2e.c` `test_rsp_one_session`: the list transcribed and held row by row (`test_k36_held_table`);
  the IPAe's steps that are its session (`test_k36_ipae_holds`); the terminal held in the IPAe's download, every function of
  the list `69 85` with the RSP session unchanged and the reads answered (`test_k36_terminal_held`); the IPAe held in the
  terminal's session and started by the turn after its end, with an LPAd alone and with an IPAd that activated the IPAe
  (`test_k36_ipae_held`); a lost poll held (`test_k36_lost_held`); a reset frees either hold (`test_k36_reset`); an answer
  being fetched keeps the IPAe out (`test_k36_answer_pending`).
- `tests/test_rsp_one_session.py` (`tools/check.sh`), through `urdos-host` with the eIM and SM-DP+ of
  `tests/test_ipae_download.py`: `lpad-idle` (an LPAd alone downloads a profile whole beside the idle IPAe), `lpad-held` and
  `ipad-held` (the terminal's GetEUICCChallenge, CancelSession and a segment answered `69 85` in the IPAe's download, which
  installs whole; the terminal's own download whole after), `poll-during-lpad` (the IPAe's timer expires in the LPAd's
  download, nothing is issued, and the poll runs after the last segment).
