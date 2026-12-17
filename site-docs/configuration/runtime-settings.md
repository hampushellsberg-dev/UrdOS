---
title: "Run-time settings"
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

# Run-time settings

A run-time setting is one that a command changes while the card runs. This page lists the settings that commands change,
who may send each command, where the value is kept and whether it survives a reset. The page
[Configuration](index.md) says where the other settings live.

## The terminal decides which functions are open

The card does not know who is talking to it. It reads the terminal's TERMINAL CAPABILITY at the start of each card session
and opens ES10 functions by what the terminal declared: tag `83` b1 is the LUId, b2 the LPDd, b3 the LDSd, and tag `84` b1
the IPAd. The functions of ES10c need the LUId, those of ES10b the LPDd and those of ES10a the LDSd; the SGP.32 functions
need the IPAd. A function both documents have is opened by either. IpaeActivationRequest is always open. The same
declaration of the IPAd (tag `84` b1) makes the IPAe inactive for the card session ([The IPAe's settings](#the-ipaes-settings)). A tag that is
not in the gate's table is unknown to the card. The terminal's state is zeroed at each reset, so a new card session needs
a new TERMINAL CAPABILITY.

<!-- core/include/urdos/isdr.h:107 #define URDOS_DEVICE_LUID; core/include/urdos/isdr.h:110 #define URDOS_DEVICE_IPAD; core/include/urdos/isdr.h:120 #define URDOS_ISDR_GATE(X) the table, one row for each function tag; core/include/urdos/isdr.h:29 SGP.22 v2.7 clause 3.4.2; core/src/card.c:264 memset(&card->terminal, 0, sizeof(card->terminal)); -->

The full gate, one row to a function, is `URDOS_ISDR_GATE`. The functions that change a setting are in the table below.

## Settings that commands change

| Setting | Command | Who may send it | Kept | Survives a reset |
|---|---|---|---|---|
| a PIN's value | CHANGE PIN | any terminal, when the image allowed the PIN to be changed and the old value is right | on the store | yes |
| a PIN's enabled state | DISABLE PIN, ENABLE PIN | any terminal, when the image allowed state changes and the value is right | on the store | yes |
| a PIN's attempts left | VERIFY PIN, UNBLOCK PIN | any terminal | on the store | yes |
| whether a PIN is verified | VERIFY PIN, CHANGE PIN, DISABLE PIN, ENABLE PIN, UNBLOCK PIN | any terminal | in RAM, for the card session | no |
| the default SM-DP+ address | SetDefaultDpAddress, `BF3F` or `BF65` | a terminal that declares the LDSd (`BF3F`) or the IPAd (`BF65`) | platform item `DEFAULT_DP_ADDRESS` | yes |
| the eIM configuration | AddInitialEim (`BF57`), then the signed eCOs in a eUICC Package (`BF51`) | AddInitialEim: a terminal that declares the IPAd, once, while no eIM is configured. The eCOs: an eIM of the configuration, by its signature | platform item `EIM_CONFIG` | yes |
| immediate profile enabling | ConfigureImmediateProfileEnabling (`BF59`) | a terminal that declares the IPAd, only while no eIM configuration exists | the platform | yes |
| the IPAe's poll interval, and the settings of the Fallback Mechanism and the Profile Rollback | the eCO alternatives of an eUICC Package (`BF51`) | an eIM of the eIM configuration, by its signature and counter | the platform | yes |
| starting the Fallback Mechanism or the Profile Rollback by hand | the PSMO alternatives of an eUICC Package (`BF51`) | an eIM of the eIM configuration, by its signature and counter | nothing kept | not applicable |
| a poll at once ("poll now") | STORE DATA to the ISD-R, the private tag `FF60` | any terminal, unsigned | nothing kept | not applicable |
| the polling applet's interval and "poll now" | STORE DATA under its domain's secure channel | the holder of the profile's keys | the applet | yes |
| the eUICC's keys, certificates and CI keys | STORE DATA (data grouping identifiers) to the ECASD | the EUM: a session of the ECASD's EUM key set, opened by INITIALIZE UPDATE and EXTERNAL AUTHENTICATE and held at C-MAC at least. The set is made with the image and no command changes it | the identity items of [Platform items](../reference/platform-items.md), written whole at the last block | yes |

<!-- core/include/urdos/ipae_settings.h:71 URDOS_IPAE_SETTINGS_TABLE; core/src/ipae_ext.c:148 urdos_ext_read; core/src/ipae_ext.c:368 urdos_ipae_poll_now; core/src/pin.c:132 urdos_sw urdos_cmd_change_pin; core/src/pin.c:149 URDOS_PIN_CHANGE_ALLOWED) == 0u; core/src/pin.c:217 URDOS_PIN_STATE_CHANGE_ALLOWED) == 0u; core/src/pin.c:77 static urdos_sw present; core/src/card.c:261 Clause 6.5: a reset starts a new card session, and no PIN has been presented in it.; core/src/isdr.c:341 static urdos_sw set_default_dp_address(core/include/urdos/isdr.h:139 X(0x3Fu, URDOS_DEVICE_LDSD); core/include/urdos/isdr.h:161 X(0x65u, URDOS_DEVICE_IPAD); core/include/urdos/isdr.h:149 X(0x57u, URDOS_DEVICE_IPAD); core/include/urdos/isdr.h:146 X(0x51u, URDOS_DEVICE_IPAD); core/include/urdos/isdr.h:151 X(0x59u, URDOS_DEVICE_IPAD); core/include/urdos/eim_codec.h:368 #define URDOS_EIM_ECO_TABLE(X); core/src/psmo.c:1250 If any eIM Configuration Data is already present in the eUICC; core/include/urdos/ecasd.h:35 The mechanism, GlobalPlatform's as the clauses ask; core/include/urdos/platform.h:236 X(DEFAULT_DP_ADDRESS, 0x7007u; core/include/urdos/platform.h:249 X(EIM_CONFIG, 0x700Cu -->

### PINs

A PIN is a value of 8 bytes. The image sets its initial value, its attempts (1 to 15), whether it is enabled, whether it
may be changed and whether its state may be changed (see [the image script](image-script.md)). The commands then change
it.

- VERIFY PIN with no data reads the attempts left. With data it counts the attempt before it compares, so a power cut
  during the comparison does not give an attempt away. A wrong value answers `63CX` with the attempts left; none left
  answers `6983`; a PIN that is disabled answers `6984`.
- CHANGE PIN answers `6A81` when the image did not allow a change and `6984` when the PIN is disabled.
- DISABLE PIN and ENABLE PIN answer `6A81` when the image did not allow a change of state, and `6984` (disable) or `6900`
  (enable) when the PIN is already in the state asked for. DISABLE PIN may name the universal PIN as replacement; only the
  universal PIN can replace (TS 31.122 v18.6 clause 8.3.2).
- UNBLOCK PIN presents the PUK, sets a new value and a full attempt count, and leaves the PIN enabled.

<!-- core/src/pin.c:102 urdos_sw urdos_cmd_verify_pin; core/src/pin.c:84 The attempt is counted and on the storage before the value is looked at; core/src/pin.c:80 return URDOS_SW_AUTH_METHOD_BLOCKED;; core/src/pin.c:125 return URDOS_SW_REFERENCED_DATA_INVALIDATED;; core/src/pin.c:151 return URDOS_SW_FUNCTION_NOT_SUPPORTED;; core/src/pin.c:223 return enable ? URDOS_SW_NOT_ALLOWED_NO_INFO : URDOS_SW_REFERENCED_DATA_INVALIDATED;; core/src/pin.c:170 Only the Universal PIN is allowed as a replacement; core/src/pin.c:259 urdos_sw urdos_cmd_unblock_pin; core/include/urdos/sw.h:72 X(AUTH_METHOD_BLOCKED, 0x6983u; core/include/urdos/sw.h:79 X(FUNCTION_NOT_SUPPORTED, 0x6A81u; core/include/urdos/sw.h:73 X(REFERENCED_DATA_INVALIDATED, 0x6984u -->

The enabled state, the attempt counters and the value are on the store. Which PINs have been verified is in RAM and is
cleared at every reset and at a profile switch.

<!-- core/src/card.c:261 Clause 6.5: a reset starts a new card session; core/src/card.c:479 card->sel = card->channels[card->channel]; followed by the clear of pin_verified; core/src/pin.c:162 urdos_fs_pin_update(card->fs, index, &pin) -->

### The ISD-R's addresses

SetDefaultDpAddress with an address of no octets removes the default address; one of more than 255 octets is refused with
`undefinedError`. The SGP.32 form (`BF65`) is refused with `undefinedError` while immediate enabling is configured
(SGP.32 v1.3 clause 5.9.25). The root SM-DS address cannot be set: the image makes it and no function changes it. An
eUICCMemoryReset puts back the default address the image was made with (SGP.22 v2.7 clause 5.7.19).

<!-- core/src/isdr.c:356 An address of no octets removes the one the card has; core/src/isdr.c:351 SGP.32 v1.3 clause 5.9.25: "ES10b.SetDefaulDpAddress SHALL only be used if immediate enable is not configured; core/include/urdos/platform.h:241 The Root SM-DS address, an FQDN the card is made with; core/include/urdos/platform.h:239 The default SM-DP+ address the card was made with, which a memory reset puts back -->

### The eIM configuration

The card keeps at most four eIM configurations. The image may carry the initial eIM, and AddInitialEim then finds one. AddInitialEim adds the first and is refused with `associatedEimAlreadyExists` when one
exists. Later changes are the four eCOs of SGP.32, addEim, deleteEim, updateEim and listEim, in an eUICC Package that an eIM signs and counts (SGP.32 v1.3 clause 5.9.1). The association token counter is
reset by no function of the card, an eUICCMemoryReset included; a factory reset (an OS update without RETAIN) makes the store again and so resets it.

<!-- core/include/urdos/eim.h:89 #define URDOS_EIM_CONFIGS_MAX; core/src/eim_config.c:743 return URDOS_EIM_ADD_INITIAL_ASSOCIATED_EIM_ALREADY_EXISTS;; core/include/urdos/eim_codec.h:369 X(ADD_EIM, 8); core/include/urdos/platform.h:250 the association token counter, which no function of the card resets -->

## The IPAe's settings

The IPAe polls the eIM on the card's own TIMER MANAGEMENT and never takes a turn from STATUS. It is in every default
build, and the ISD-R declares `ipaeSupported`. For a card session whose TERMINAL CAPABILITY declares IPAd support (tag
`84` b1) the IPAe is inactive; for any other it is active, and an IpaeActivationRequest from an IPAd keeps its SGP.32
v1.3 meaning (clause 3.8.4) either way ([UX-17](../register/ux-17-ipae-default-and-toolkit-session.md)). What the IPAe
keeps over a power cut is the platform item `IPAE_STATE`, and the TCP port it listens on for eIM package injection is
the item `EIM_INJECT_PORT`, which the image sets with `isd_r.eim_inject_port`.
<!-- core/include/urdos/ipae.h:77 The IPAe takes no turn from STATUS; core/include/urdos/platform.h:278 X(IPAE_STATE, 0x7014u; core/include/urdos/platform.h:285 X(EIM_INJECT_PORT, 0x7019u; tools/urdos_build/plan.py:345 isd_r.eim_inject_port -->

### The timers

The IPAe's timing and counts have these defaults. The image builder gives the first values of the first attempt, the poll
interval, the retry wait, the watchdog of a wait, the lost poll and the two counts of attempts of an image, each checked
against its range ([UX-18](../register/ux-18-ipae-settings-in-the-image.md)); the settings are kept on the platform, survive a
reset, and a profile switch does not change them.

| Setting | Default | Timer |
|---|---|---|
| the first poll after the start of a card session (`URDOS_IPAE_FIRST_SECONDS`) | 30 s | `01` |
| the interval between polls of the eIM (`URDOS_IPAE_POLL_SECONDS`) | 3,600 s | `01` |
| the wait after a failed attempt (`URDOS_IPAE_RETRY_SECONDS`), doubled at each next failure, never beyond the poll interval | 60 s | `01` |
| the watchdog of an attempt (`URDOS_IPAE_WAIT_SECONDS`), restarted at each wait for data | 30 s | `02` |
| the poll while the network is lost (`lostPollSeconds`) | 60 s | `01` |
| attempts in a row that did not reach the eIM, while a granted rollback waits, before the Profile Rollback (`rollbackAfter`) | 5 | none |
| failed attempts while the network is lost before the Profile Rollback or the Fallback Mechanism (`lossAttempts`) | 5 | none |

<!-- core/include/urdos/ipae.h:58 #define URDOS_IPAE_POLL_SECONDS; core/include/urdos/ipae.h:59 #define URDOS_IPAE_RETRY_SECONDS; core/include/urdos/ipae.h:86 #define URDOS_IPAE_WAIT_SECONDS; core/include/urdos/ipae.h:87 #define URDOS_IPAE_FIRST_SECONDS; core/include/urdos/ipae.h:56 #define URDOS_IPAE_TIMER 0x01u; core/include/urdos/ipae.h:85 #define URDOS_IPAE_WATCH_TIMER 0x02u, (8) -->

### Who may change each setting, and how

Only "poll now" is taken unsigned from the terminal. Every other command is taken only when signed by an eIM of the
card's eIM configuration, verified with that eIM's key, with a counter against replay, exactly as an eUICC Package is
(SGP.32 v1.3 clause 5.9 and its eimSignature).

| Setting | Default | Kept | Survives | Who may change it | How |
|---|---|---|---|---|---|
| the poll interval | 3,600 s | the platform | a reset and a profile switch | an eIM of the eIM configuration | read and set by an eCO alternative in the `ecoList` of an eUICC Package |
| the settings of the Fallback Mechanism and of the Profile Rollback (SGP.32 v1.3 clauses 5.9.16, 5.9.20, 5.9.21) | set by the image (UX-18) | the platform | a reset and a profile switch | an eIM of the eIM configuration | read and set by eCO alternatives |
| starting the Fallback Mechanism or the Profile Rollback by hand | none | nothing | not applicable | an eIM of the eIM configuration | a PSMO alternative in the `psmoList` of an eUICC Package |
| a poll at once, "poll now" | none | nothing | not applicable | any terminal, unsigned | STORE DATA to the ISD-R with the private tag `FF60`; `6A88` on any other eUICC |
| the other timers and the counts of attempts | the table above | the platform | a reset and a profile switch | the image gives the first values; the eCO alternatives read and set the settings | which fields they reach is defined in [UX-18](../register/ux-18-ipae-settings-in-the-image.md) and [UX-20](../register/ux-20-euicc-package-alternatives.md) |
| the count of failed attempts while the network is lost, so far | 0 | RAM only, never the store | a warm reset, not a power cycle | the card | none |
| the count of attempts in a row that did not reach the eIM, so far | 0 | RAM only, never the store | not a reset | the card | none |
| the last mobile country code seen | none | the platform, written only when it changes | a power cycle | the card | none |

The eCO and PSMO alternatives are UrdOS alternatives inside SGP.32's eUICC Package, on private-class tags, signed,
counted and answered in the EuiccPackageResult by UrdOS result alternatives that the eUICC signs. The same package
reaches the card either way: from the eIM through ESipa GetEimPackage to the IPAe, or relayed by an IPAd with ES10b
LoadEuiccPackage (`BF51`), which the ISD-R opens only to a device that declares an IPAd. An eUICC that does not know the alternatives refuses them as SGP.32 says for an
unknown element. The tags (`F0` to `F3`, results `F0`, `F1`, `D2` and `D3`), the ASN.1 and the result codes are defined in
[UX-20](../register/ux-20-euicc-package-alternatives.md) and in [eIM integration](../eim-integration/index.md); the private tag
of "poll now", `FF60`, is defined in [UX-19](../register/ux-19-poll-now.md). An eIM learns that a card supports them from the
UrdOS element of EUICCInfo2, `F4` ([Discovery](../eim-integration/discovery.md)). The private STORE DATA tags carry only "poll
now"; they ride the ES10 transport and its channel rules.
<!-- core/src/ipae_ext.c:148 urdos_ext_read --> <!-- core/src/ipae_ext.c:368 urdos_ipae_poll_now -->

### The network lost and the poll that follows

The IPAe asks the terminal for the Location status and Network Rejection events in SET UP EVENT LIST and reads PROVIDE
LOCAL INFORMATION's location information. Limited service, no service and a Network Rejection are what "network lost"
means. On the change the IPAe starts the lost poll's timer (`lostPollSeconds`, 60 s). Each expiry is an attempt that fails
for lack of service, and no channel is opened for it. After `lossAttempts` of them (default 5) it triggers the Profile
Rollback where one is armed, else the Fallback Mechanism where a Fallback Profile is allowed
([UX-21](../register/ux-21-network-loss-trigger.md)). The attempts in a row that did not reach the eIM while a granted
rollback waits are counted apart, towards `rollbackAfter` (default 5).

The counts are kept in RAM only, never written to the store, so that counting costs no write cycles on a real card and a
modem that power-cycles the card cannot leave the card stuck on a rolling count. The loss count survives a warm reset and
is lost at a power cycle. A modem that power-cycles the card while there is no service starts the count again each time, so
the Fallback Mechanism or the Profile Rollback may not be reached in that loop.

A mobile country code in the location information that differs from the last one seen starts an eIM poll. The last code
is kept on the platform and written only when it changes, so a power cycle does not start a poll
([UX-22](../register/ux-22-mcc-change-poll.md)).

## The SCP81 polling applet's settings

The Remote Administration Server is polled by an applet in the profile's MNO-SD, not by the OS. The applet is the
profile owner's, installed and deleted with its profile. It asks the OS for the HTTP Administration Session
(`requestHTTPAdministrationSession`, with GP Amendment B v1.2's triggering parameters, clause 3.7 and Table 3-19), and
the OS runs the session as the domain's service: BIP, TLS-PSK with the domain's keys, HTTP, DNS, retries and the APDU
strings. Its settings are these.

| Setting | Kept | Who may change it | How |
|---|---|---|---|
| the poll interval and "poll now" | the applet | the holder of the profile's keys | STORE DATA to the applet under its domain's secure channel; there is no path from the terminal that is not authenticated |
| the first values | the applet | whoever builds the profile | the install parameters (`C9`) |
| the RAS host's FQDN, the DNS servers, the agent ID and URI, the connection and retry parameters | the applet's constants | whoever builds the applet's CAP | a configuration file of the applet's own project, written into the applet before the converter runs |
| the PSK keys | the MNO-SD's key set | the profile | the profile package; they are not in the CAP |

One applet instance polls one domain. The poll of the HPSIM (TS 31.104) is the OS's; its interval is the platform item
`HPSIM_POLL_INTERVAL`, made with the image from `urdos-build`'s `[hpsim]` table, and without it the HPSIM registers once
and does not poll again ([UX-29](../register/ux-29-hpsim-poll-interval.md)). A profile whose package carries
such an applet is installed whatever profile is enabled: the instance is made inside its ISD-P in the download's
transaction. What the instance registers (the Toolkit Registry, its menu entries, events and timers, its selectability)
takes effect only while its profile is enabled: dormant in a disabled profile, live from the enable, dormant again at the
disable and removed with the profile ([UX-23](../register/ux-23-scp81-agent-applet.md),
[UX-28](../register/ux-28-applet-scaffolding.md)).
