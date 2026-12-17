---
title: "The eUICC's defaults"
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

# The eUICC's defaults

## The ISD-R

AID `A0 00 00 05 59 10 10 FF FF FF FF 89 00 00 01 00`; the ECASD's ends `02 00` (`core/include/urdos/isdr.h`). It is
selected by name (P1 `04`, P2 `00` or `02`); a card without a platform (an `--image` card) answers `6A82`. Its functions
arrive in STORE DATA (`80 E2`, the ES10 transport of SGP.22 v2.7 clause 5.7.2), a request at most 1536 octets.

Which functions are open depends on what this card session's TERMINAL CAPABILITY declared (`URDOS_ISDR_GATE`,
`core/src/isdr.c`): tag `83` b1 (LUId), b2 (LPDd), b3 (LDSd), tag `84` b1 (IPAd); IpaeActivationRequest (`BF42`) is
always open. A tag inside the gate that the card does not take answers `6A88`.

## Profiles

A flash image's profile is slot 0, enabled, operational class, no policy rules (`ports/host/slot.c`). The platform has
16 profile slots unless the image says otherwise (`urdos-mkimage --slots`, 2 to 64). An enable or disable with the
refresh flag issues REFRESH (mode `09` when the terminal offers it, else `04`); without the flag the switch is carried
out when the command commits. A memory reset always uses mode `04`. After a switch the PIN states are reset, channels
on applications are closed and the MF is selected; the terminal sends TERMINAL PROFILE again.

With no profile enabled the card runs on the platform's default file system: the MF and EF.UMPC under it. The MF
carries its own access rule in the expanded format, `AB 05 80 01 7F 97 00`: every access mode of a DF is NEVer, since
this file system has no ADM, and its FCP has the one security attribute TS 102 221 v18.4 Table 11.3 asks of an MF
<!-- core/src/platform.c default_mf_rule -->. EF.UMPC is read ALWays and changed NEVer.

A profile whose package carries an applet is installed whatever profile is enabled. What the applet's instance
registers (the Toolkit Registry, its menu entries, events and timers, its selectability) takes effect only while its
profile is enabled.

## Notifications

Notifications follow the profile's notificationConfigurationInfo; a profile with none makes none. With a server that
showed SGP.22 v3, no enable or disable notification is made for a Test Profile; the Emergency Profile makes none.

## What EUICCInfo2 declares

EUICCInfo2 declares what the build has: in uiccCapability each capability the build carries (SGP.22 v2.7 clause 5.7.8), the EAP
client, the IoT Minimal Profile, the SSIM with EAP-AKA', DF links, GBA, EF eAKA, SUCI NSWO and the NID among
them; globalplatformVersion 2.4.0, since the card follows GPCS v2.4 and not the v2.3 the clause names; rspCapability with the bit of
each function the card runs; treProperties isDiscrete; and in iotSpecificInfo ecallSupported, fallbackSupported and
fallbackAllowedUpdateSupported (SGP.32 v1.3 clause 5.9.2): the Emergency Mechanism (EnableEmergencyProfile and
DisableEmergencyProfile, clauses 5.9.22 and 5.9.23) and the Fallback Mechanism are in every card with an ISD-R. ts102241Version is
present only in a build whose uiccCapability declares the applet runtime. The meson options `euiccinfo2_uicc_capability_bits` and
`euiccinfo2_more_claims` turn the declarations off and give the EUICCInfo2 of the card the recorded download was made with.
<!-- core/src/isdr.c capability_declared; core/src/isdr.c urdos_isdr_rsp_capability; core/include/urdos/isdr.h URDOS_ISDR_GP_VERSION; core/src/emergency.c urdos_emergency_supported -->

## The IPAe and the IPAd

The IPAe and its ESipa client are in every default build, the Pico 2 firmware and `urdos-host` alike, and the ISD-R
declares ipaeSupported. The IPAe is active for a card session unless its TERMINAL CAPABILITY declares IPAd support
(tag `84` b1); an IpaeActivationRequest from the IPAd keeps its meaning of SGP.32 v1.3 clause 3.8.4. STATUS never
starts the IPAe; it polls on its own timers ([UX-04](../register/ux-04-ipae-timers.md),
[UX-17](../register/ux-17-ipae-default-and-toolkit-session.md)).

**One RSP session at a time.** Beside a Device whose LPA is in the Device, an LPAd (tag `83` LPDd) or an IPAd that
activated the IPAe, the IPAe is active too, and both reach the same ISD-R. Whichever of the terminal's RSP session and the
IPAe's own began first runs to its end; the card holds the other until it has. The terminal's functions that would open or
join an RSP session, or change the profiles or the notifications, are answered `69 85` while the IPAe's session is open;
the IPAe starts no session of its own while the terminal's is open, and its owed poll runs at the first turn after
([UD-05](../register/ud-05-rsp-one-session.md)).

The IPAe's settings come from the image (`urdos-build`, [UX-18](../register/ux-18-ipae-settings-in-the-image.md)),
each checked against its range <!-- core/include/urdos/ipae_settings.h:71 URDOS_IPAE_SETTINGS_TABLE -->:

| Setting | Default |
|---|---|
| the first attempt after the card session starts | 30 s <!-- core/include/urdos/ipae.h:87 URDOS_IPAE_FIRST_SECONDS --> |
| the poll interval | 3600 s <!-- core/include/urdos/ipae.h:58 URDOS_IPAE_POLL_SECONDS --> |
| the wait after a failed attempt | 60 s <!-- core/include/urdos/ipae.h:59 URDOS_IPAE_RETRY_SECONDS --> |
| the watchdog of a wait for data | 30 s <!-- core/include/urdos/ipae.h:86 URDOS_IPAE_WAIT_SECONDS --> |
| the poll while the network is lost | 60 s |
| the attempts in a row that did not reach the eIM, while a granted rollback waits, before the Profile Rollback | 5 <!-- core/include/urdos/esipa.h:72 URDOS_ESIPA_ROLLBACK_AFTER --> |
| the failed attempts after a network loss before the Profile Rollback or the Fallback Mechanism | 5 |

The settings are kept on the platform and survive a reset; a profile switch does not change them. The image builder's
keys and ranges are on the [urdos-build](../configuration/urdos-build.md) page.

**Poll now.** A STORE DATA to the ISD-R from the terminal starts an eIM poll at once. It is the one setting command
taken unsigned ([UX-19](../register/ux-19-poll-now.md)); its private tag, `FF60`, is defined there.

**Signed commands.** Reading and setting the IPAe's settings and those of the Fallback Mechanism and the Profile
Rollback, and starting either by hand, are UrdOS alternatives inside SGP.32's eUICC Package: signed by an eIM of the
card's eIM Configuration Data, counted against replay and verified as every eUICC Package is, and answered in a
EuiccPackageResult signed by the eUICC <!-- core/src/ipae_ext.c:148 urdos_ext_read --> ([UX-20](../register/ux-20-euicc-package-alternatives.md),
[eIM integration](../eim-integration/index.md)).

**Network loss.** The IPAe asks Location status and Network Rejection, and reads PROVIDE LOCAL INFORMATION's location
information; no service, limited service and a Network Rejection are a network loss. On it the IPAe starts the lost poll's
timer, 60 s by default, and counts each expiry as an attempt that fails for lack of service. After the set number of them it
triggers the Profile Rollback where one is armed, else the Fallback Mechanism where a Fallback Profile is allowed. The
count is RAM only: kept over a warm reset, lost at a power cycle <!-- core/src/ipae.c:1931 card->ipae_loss.count++ -->
([UX-21](../register/ux-21-network-loss-trigger.md)).

**A new country.** A mobile country code in the location information that differs from the last one seen starts an eIM
poll. The last code is kept on the platform, written only when it changes, so a power cycle does not start a poll
<!-- core/src/ipae.c:1212 mcc_seen --> ([UX-22](../register/ux-22-mcc-change-poll.md)).

## eIM configuration

The image may carry the initial eIM configuration the IPAe polls, under `urdos-build`'s `eim` key
; an image without it starts with no eIM Configuration Data. AddInitialEim is taken when no eIM
is there and refused with associatedEimAlreadyExists otherwise (SGP.32 v1.3 clause 5.9.4); up to 4 eIMs
(`URDOS_EIM_CONFIGS_MAX`). An eUICC Package for an unknown eimId gets an unsigned error carrying the eimId; every other
answer is signed.
