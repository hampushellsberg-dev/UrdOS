---
title: "Flow: profile management, eUICC Packages and the IPAe"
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

# Flow: profile management, eUICC Packages and the IPAe

**Starts it**: a terminal's ES10c command (an LPAd with a local user interface), an eUICC Package relayed by an IPAd with
LoadEuiccPackage, or the card's own IPAe polling its eIM: on its timer, on "poll now", on a network loss or on a new
mobile country code. **Clauses**: SGP.22 v2.7 clauses 5.7.10, 5.7.11 (notifications),
5.7.16 to 5.7.19 (enable, disable, delete, memory reset); SGP.32 v1.3 clauses 3.3 (eUICC Packages), 3.8 (IPAd and
IPAe), 5.9 (LoadEuiccPackage and the eIM functions, 5.9.16 rollback, 5.9.20 and 5.9.21 fallback), 5.14 and 6 (ESipa);
TS 102 223 v18.3 clause 6.4.7 (REFRESH). The transport is the ES10 STORE DATA of the
[download flow](euicc-download.md#the-es10-transport).

## Who opens which function

The gate is what TERMINAL CAPABILITY declared <!-- core/include/urdos/isdr.h:120 URDOS_ISDR_GATE -->:

| Tag | Function | Opened by | Handler |
|---|---|---|---|
| `BF31`, `BF32`, `BF33` | EnableProfile, DisableProfile, DeleteProfile | LUId (`83` b1) | <!-- core/src/isdr.c:1273 enable_profile --> <!-- core/src/isdr.c:1391 disable_profile --> <!-- core/src/isdr.c:1465 delete_profile --> |
| `BF34` | eUICCMemoryReset (SGP.22) | LUId | <!-- core/src/isdr.c:1698 memory_reset --> |
| `BF64` | eUICCMemoryReset (SGP.32) | IPAd | <!-- core/src/isdr.c:1698 memory_reset --> |
| `BF28`, `BF2B`, `BF30` | ListNotification, RetrieveNotificationsList, RemoveNotificationFromList | LPDd; `BF2B` and `BF30` also IPAd | <!-- core/src/notify.c:860 urdos_isdr_list_notification --> <!-- core/src/notify.c:868 urdos_isdr_retrieve_notifications --> <!-- core/src/notify.c:876 urdos_isdr_remove_notification --> |
| `BF51` | LoadEuiccPackage | IPAd | <!-- core/src/eim_package.c:654 urdos_eim_load_package --> |
| `BF55`, `BF57` | GetEimConfigurationData, AddInitialEim | IPAd | <!-- core/src/eim_config.c:947 urdos_eim_get_configuration --> <!-- core/src/eim_config.c:852 urdos_eim_add_initial --> |
| `BF58` | ProfileRollback | IPAd | <!-- core/src/psmo.c:1152 urdos_eim_rollback --> |
| `BF5D`, `BF5E` | ExecuteFallbackMechanism, ReturnFromFallback | IPAd | <!-- core/src/psmo.c:1264 urdos_eim_execute_fallback --> <!-- core/src/psmo.c:1321 urdos_eim_return_from_fallback --> |
| `BF42` | IpaeActivationRequest | any terminal, not gated | <!-- core/src/isdr.c:2038 urdos_ipae_activation --> |
| a private-class tag | "poll now" | any terminal, unsigned |  ([UX-19](../../register/ux-19-poll-now.md)) |

## Enable, disable, delete and memory reset

```mermaid
sequenceDiagram
    participant T as Terminal (LPAd)
    participant C as Card (the OS)
    participant R as ISD-R
    T->>C: 80 E2 91 00 .. BF31 (EnableProfile, ICCID, refreshFlag TRUE)
    C->>R: mark the switch, owe REFRESH
    C-->>T: 61 XX, BF31 80 01 00, 91 LL
    T->>C: 80 12 00 00 LL (FETCH)
    C-->>T: D0 .. REFRESH mode 09 (or 04), 90 00
    T->>C: 80 14 .. TERMINAL RESPONSE
    Note over C: the switch carried out, notifications made
    T->>C: TERMINAL PROFILE again (the old one is void)
```

With the refresh flag the change is marked and REFRESH is issued: mode `09` "eUICC Profile State Change" where the
TERMINAL PROFILE offers byte 34 b6, else `04` "UICC Reset"; a memory reset always uses `04`
<!-- core/src/isdr.c:1176 urdos_isdr_issue_refresh -->. A terminal with no TERMINAL PROFILE in this session, or without
REFRESH (byte 3 b8), gets none, and the marks are carried out at the next reset <!-- core/src/card.c:630 start_platform -->.
Without the flag the change is carried out once the command's transaction holds: PINs unverified, ADF channels
closed, the MF selected, the old profile's toolkit and OTA state cleared, and a new TERMINAL PROFILE is needed
<!-- core/src/card.c:421 urdos_card_after_switch -->. Results are in the DER (`0` ok, `1` not found, `2` wrong state,
`3` disallowed by policy, `4` wrong re-enabling, `5` CAT busy, `127` undefined)
<!-- core/include/urdos/es10_profile.h:285 URDOS_ES10_ENABLE_RESULTS -->; in the case 3 form (P1 `90`) the result becomes a status
word <!-- core/src/isdr.c:938 state_answer -->. Notifications follow the profile's notificationConfigurationInfo and
wait in the list until RemoveNotificationFromList.

## eUICC Packages and the IPAe

```mermaid
sequenceDiagram
    participant T as Terminal
    participant C as Card (the OS)
    participant I as IPAe
    participant R as ISD-R
    alt the poll timer
        T->>C: ENVELOPE D7 (timer 01)
    else poll now
        T->>C: 80 E2 91 00 03 FF 60 00 (STORE DATA to the ISD-R, the private tag FF60)
        C-->>T: 90 00
    else Location status, normal service
        T->>C: ENVELOPE D6 (Location status)
    else a new mobile country code
        T->>C: ENVELOPE D6 (Location status, another MCC)
        Note over C: the new code kept on the platform
    end
    C->>I: attempt
    C-->>T: 91 LL, PROVIDE LOCAL INFORMATION (IMEI, then date and time)
    C-->>T: OPEN CHANNEL (DNS), SEND DATA, RECEIVE DATA, CLOSE CHANNEL
    C-->>T: OPEN CHANNEL TCP to the eIM
    Note over C,T: TLS to the eIM, carried in SEND DATA and RECEIVE DATA
    C-->>T: SEND DATA, HTTP POST GetEimPackage BF4F with the EID
    T->>C: ENVELOPE D6 (Data available)
    C-->>T: 91 LL, RECEIVE DATA
    T->>C: TERMINAL RESPONSE with euiccPackageRequest
    I->>R: LoadEuiccPackage BF51 (checks, counter, operations, UrdOS alternatives)
    R-->>I: EuiccPackageResult (signed by the eUICC)
    C-->>T: SEND DATA, HTTP POST ProvideEimPackageResult BF50, notifications
    C-->>T: CLOSE CHANNEL, TIMER MANAGEMENT (next poll)
```

**Activation.** The IPAe is in every default build, so every card with a platform supports it and its ISD-R declares
ipaeSupported <!-- core/src/isdr.c:150 fci -->. It is active when the terminal declared no IPAd (no tag `84` b1), or after an
IpaeActivationRequest <!-- core/src/ipae_activation.c:40 urdos_ipae_active -->.

**Polling.** After TERMINAL PROFILE the IPAe asks Location status, Data available and Channel status
<!-- core/src/ipae.c:78 ipae_events -->, and Network Rejection. It starts timer `01` <!-- core/include/urdos/ipae.h:56 URDOS_IPAE_TIMER --> for the first
attempt and tries its eIM on that timer or on a Location status event with normal service; between polls it waits the
poll interval, after a failed attempt the retry wait; its second timer, `02`, is the watchdog of a wait for data. The
values come from the image and default to 30 s, 3600 s, 60 s and 30 s
([the eUICC's defaults](../euicc-defaults.md#the-ipae-and-the-ipad)). Its requests are HTTP POST to `/gsma/rsp2/asn1`
<!-- core/src/esipa_http.c:80 POST -->. Its steps are `urdos_ipae_step`
<!-- core/include/urdos/ipae.h:180 urdos_ipae_step -->. STATUS never starts it
([UX-04](../../register/ux-04-ipae-timers.md)). The client writes GetEimPackage `BF4F` and ProvideEimPackageResult
`BF50` <!-- core/src/esipa.c:52 TAG_GET -->.

**Poll now.** STORE DATA to the ISD-R with the private tag `FF60` starts a poll at once. It is the one command of the
IPAe's taken unsigned from the terminal; on any other eUICC the tag answers `6A88`
<!-- core/src/isdr.c:2005 urdos_ipae_poll_now -->. Its answer is defined on [UX-19](../../register/ux-19-poll-now.md).

**A new country.** A mobile country code in the location information that differs from the last one seen starts a
poll. The last code is kept on the platform and written only when it changes, so a power cycle does not start a poll
<!-- core/src/ipae.c:1212 mcc_seen --> ([UX-22](../../register/ux-22-mcc-change-poll.md)).

**LoadEuiccPackage `BF51`.** The same object reaches the card from the IPAe or from an IPAd. The card checks the eimId
against its eIM Configuration Data, the EID, the counter against replay and the eIM's signature
(`5F37`) before any operation; an unknown eimId gets an unsigned error, every later answer is signed
<!-- core/src/eim_package.c:420 checks -->. Its operations are the PSMOs (enable with or without a rollback flag, disable, delete, list profile info, get RAT,
configure immediate enable, set and unset the fallback attribute, set the default SM-DP+ address) and the eCOs (add,
update, delete, list eIM) <!-- core/include/urdos/eim_codec.h:358 URDOS_EIM_PSMO_TABLE -->. A
PSMO that enables or disables marks the switch and issues REFRESH as above.

**UrdOS alternatives.** The package also carries UrdOS's own alternatives, each under a PRIVATE-class tag: eCO
alternatives in ecoList (`F0`, `F1`) read and set the IPAe's settings; PSMO alternatives in psmoList (`F2`, `F3`) start the
Fallback Mechanism and the Profile Rollback. They are signed, counted and verified as every eUICC Package is, and answered
by UrdOS result alternatives (`F0`, `F1`, `D2`, `D3`) in the EuiccPackageResult, signed by the eUICC
<!-- core/src/ipae_ext.c:148 urdos_ext_read -->. An eUICC that does not know them refuses them as SGP.32 says for an unknown element.
Their module, operations and test vectors are in [eIM integration](../../eim-integration/index.md)
([UX-20](../../register/ux-20-euicc-package-alternatives.md)).

## Network loss, rollback and fallback

```mermaid
sequenceDiagram
    participant T as Terminal
    participant C as Card (the OS)
    participant I as IPAe
    participant R as ISD-R
    T->>C: ENVELOPE D6 (Location status: no service or limited service)
    C->>I: network lost
    I-->>T: TIMER MANAGEMENT (timer 01, lostPollSeconds, 60 s)
    loop until normal service returns, or N expiries (lossAttempts, default 5)
        T->>C: ENVELOPE D7 (timer 01)
        I->>I: an attempt that fails for lack of service, count + 1 in RAM
    end
    alt a Profile Rollback armed
        I->>R: ProfileRollback
    else a Fallback Profile allowed
        I->>R: ExecuteFallbackMechanism
    end
    C-->>T: 91 LL, REFRESH
```

The IPAe reads no service, limited service and a Network Rejection as a network loss. On it the IPAe starts the lost poll's
timer (`lostPollSeconds`, 60 s) and counts each expiry as an attempt that fails for lack of service; it opens no channel for
it. After `lossAttempts` of them (default 5, a setting of the image and of the signed alternatives) it triggers the Profile
Rollback where one is armed, else the Fallback Mechanism where a Fallback Profile is allowed
<!-- core/src/esipa.c:2692 esipa_lost --> ([UX-21](../../register/ux-21-network-loss-trigger.md)). Apart from it, a granted
rollback follows `rollbackAfter` attempts in a row that did not reach the eIM (default 5). Both counts are kept in RAM only;
the loss count over a warm reset, not over a power cycle <!-- core/src/ipae.c:1931 card->ipae_loss.count++ -->. A result the eIM acknowledged, or answered with
the optional emptyResponse, counts as sent and no longer arms the rollback
<!-- core/src/esipa.c:2043 URDOS_ESIPA_EMPTY -->.

ProfileRollback `BF58` re-enables the profile enabled before the last package, once per permission
<!-- core/src/psmo.c:1152 urdos_eim_rollback -->. ExecuteFallbackMechanism `BF5D` enables the Fallback Profile and
records the profile it replaced; ReturnFromFallback `BF5E` goes back
<!-- core/src/psmo.c:1264 urdos_eim_execute_fallback -->. An IPAd starts them with its ES10 commands; the IPAe starts
them on a network loss; an eIM starts them with the signed PSMO alternatives.

## Status words

The same transport words as the [download](euicc-download.md#status-words); the functions' outcomes are in the DER.
In the case 3 form the state functions answer a result as `6A82` (not found), `6985` (wrong state, policy, re-enabling), `9300` (CAT
busy) or `6F00` (undefined). While a profile change waits for its REFRESH, `BF31` to `BF34`, `BF44` and `BF64` answer
`6985` <!-- core/src/isdr.c:2080 URDOS_SW_CONDITIONS_NOT_SATISFIED -->.

When the storage refuses a write of an eUICCMemoryReset, the status word says what the storage holds: `6400` when nothing
changed, `6581` when the reset is recorded there <!-- core/src/isdr.c:1747 URDOS_SW_EXEC_MEMORY_PROBLEM -->. The next start
carries it out, unless a change to the profiles, the default SM-DP+ address or the eIM configuration gives it up before
([UD-48](../../register/ud-48-refused-memory-reset.md)).

## What the card keeps

| Where | What |
|---|---|
| store (platform) | the profile registry and the enabled slot, the switch marks, pending notifications and their sequence numbers, the eIM Configuration Data with its counters, the rollback basis, the fallback record, the IPAe's settings, the last mobile country code seen |
| RAM | the IPAe's step, TLS session and timers, the activation request of this card session; cleared at a reset |
| RAM, kept over a warm reset | the count of failed attempts after a network loss |

## Tests that walk it

| Test | What it holds |
|---|---|
| `tests/test_es10c.c` `test_switch_on_a_channel`, `test_refusals`, `test_case3`, `test_refresh_profile_state_change`, `test_refresh_at_the_reset`, `test_memory_reset`, `test_reset_refused`, `test_notifications` | enable, disable, delete, REFRESH, memory reset |
| `tests/test_es10_profile.c` `test_state_requests`, `test_notification_lists`, `test_pir` | the DER of the state functions and notifications |
| `tests/test_eim_package.c` `test_nominal`, `test_checks`, `test_operations`, `test_through_apdus`, `test_rollback`, `test_power_cut` | LoadEuiccPackage |
| `tests/test_psmo.c` `test_enable`, `test_disable`, `test_delete`, `test_rollback`, `test_fallback`, `test_power_cuts` | PSMOs, rollback, fallback |
| `tests/test_ipae.c` `test_activation`, `test_triggers`, `test_session`, `test_timers`, `test_with_client` | the IPAe |
| `tests/test_esipa.c` `test_codec`, `test_http_cases` | ESipa |
| `tests/test_ipae_image.py`, `tests/test_eim_end_to_end.py` | on the workstation card |
