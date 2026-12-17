---
title: "UX-95: Multiple Enabled Profiles on an IoT eUICC: two eSIM Ports, MEP-B of SGP.22 v3.1"
state: built
rows: [C21, A129, A354, A373]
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

# UX-95: Multiple Enabled Profiles on an IoT eUICC: two eSIM Ports, MEP-B of SGP.22 v3.1

**Kind**: extension (SGP.32 v1.3 does not define Multiple Enabled Profiles), with two deviations from SGP.22 v3.1 (the
memory reset's LSI COMMAND; an RPM package's change of another port). **Decision**: two profiles enabled at once. **Clauses**: GSMA
SGP.22 v3.1 clauses 2.12 (pages 77 and 78), 3.3.2 and 3.3.3 step 4 (pages 136 and 138), 3.4.1 and 3.4.1.1 with Tables
6d and 6e (pages 140 to 142), 3.4.3 (page 144), 5.7.15 (page 344), 5.7.16 (pages 345 to 349), 5.7.17 (pages 349 to
352), 3.7.3 (page 177), 3.7.3.1 (pages 180 and 181), 3.7.3.2 (page 182); GSMA SGP.32 v1.3 clauses 3.4.1 to 3.4.3
(pages 75 to 79), 5.9.15, 5.9.16 and 5.9.20 to 5.9.23; ETSI TS 102 221 v18.4 clauses 8.10 (page 69), 9.6 (page 78) and 11.1.25.

## What it is

An IoT eUICC of SGP.32 v1.3 has one Enabled Profile: the document speaks of "the currently Enabled Profile" and has no
eSIM Port. SGP.22 v3.1 defines Multiple Enabled Profiles for the consumer eUICC: "Each eSIM Port SHALL be assigned to
at most one Enabled Profile at any point in time. Each Profile SHALL be assigned to at most one eSIM Port at any point
in time" (clause 2.12). UrdOS offers that on its IoT eUICC in a build with the option `mep`: two eSIM Ports, each a
logical secure element of TS 102 221 (an LSE behind its LSI), each with a profile enabled or the default file system.

Each port has what TS 102 221 clause 8.10 gives an LSE: "its own file system, its own applications, its own AIDs, its
own independent security status, its own CAT session ... and its own runtime environment". On the card that is each
port's Enabled Profile and the mount of its files, the channels and their current files (the files a channel holds alone
under clause 8.8 are held per port), the PIN status, AUTHENTICATE with the profile's keys, the toolkit and its proactive
session, the ARA-M's rules (the profile's), and the ISD-R's RSP session. The registry of profiles, the store, the ISD-R,
the ECASD, the ISD-A, the eIM configuration, the notifications and the card's seed are the platform's, one for both
ports. The IPAe is on eSIM Port 0. <!-- core/src/cmd_lsi.c urdos_lsi_init; core/include/urdos/card.h mep_port -->

The terminal agrees the mode with MANAGE LSI (configure LSIs), SGP.22 v3.1 Tables 6d and 6e: the card offers MEP-B and
as many ports as the build has and the LSE base holds. Under MEP-B "the ISD-R [is] selectable on any of these eSIM
Ports. ES10c.EnableProfile and, if CAT is initialised on the Target Port, ES10c.DisableProfile are always sent on the
Target Port" (clause 2.12): the ISD-R of a port enables a profile on that port, and a targetEsimPort is commandError. A
card session that agreed no mode is SEP, and its Target Port is port 0. <!-- core/src/mep.c urdos_mep_enable_port -->

A port without an Enabled Profile shows the eUICC's default file system, the MF and EF.UMPC of clause 3.4.3; when both
ports show it, the second reads it through a view of the first's. Its rules allow no writing. <!-- core/src/platform.c urdos_platform_default_view -->

## The rules with two enabled

- EnableProfile disables the Target Port's Enabled Profile and leaves the other port's. A profile enabled on the other
  port is profileNotInDisabledState. The Enterprise rule numberOfNonEnterpriseProfiles counts the non-Enterprise
  Profiles enabled on the other port with the target (clause 5.7.16). <!-- core/src/isdr.c enable_profile; core/src/enterprise.c enabled_elsewhere -->
- DisableProfile's Target Port is the port the profile is enabled on. Sent on the other port, it is done at once and
  without REFRESH while CAT is not initialised on the Target Port ("If CAT is not initialised on the Target Port,
  ES10c.DisableProfile can be sent on any eSIM Port", clause 2.12; "immediately if CAT has not been initialised on the
  Target Port", clause 5.7.17), and is commandError for a v3 peer, undefinedError for a v2 peer, while CAT is initialised
  there. The priorityEnterpriseProfile holder is disallowedByEnterpriseRule (v3) or disallowedByPolicy (v2) while another
  profile is enabled (clause 5.7.17, page 350). <!-- core/src/isdr.c disable_profile -->
- A refreshFlag whose Target Port is not the Command Port (SEP, sent on port 1) is commandError for a v3 peer and
  undefinedError for a v2 peer: the REFRESH would be the other port's CAT's.
- The port that finds its profile changed by the other port's command (a DisableProfile, a memory reset) carries the
  change out at its next command as at a switch of its own: the PIN status reset, the MF on the basic channel, the
  channels of the old profile's applications closed (clause 5.7.17). A change marked for REFRESH is carried out by its
  own port's card, at the TERMINAL RESPONSE or at its start. <!-- core/src/card.c card_look, marked_here -->
- A port that enables a profile another port's card still has open (disabled from this port while CAT was not
  initialised there) takes it from that card; that port shows its new state at its next command, and a wait for its
  "UICC Reset" ends with it. <!-- core/src/card.c open_slot -->
- GetProfilesInfo gives enabledOnEsimPort '9F24' for each Enabled Profile to a v3 peer whose tag list names it, in a
  card session that agreed an MEP mode, on a base of more than one LSE (clause 5.7.15: "applicable for LPM with MEP only"). A
  base of one LSE agrees MEP-B with one port (Table 6e) and answers without it, as the card of one port. <!-- core/src/isdr.c get_profiles_info -->
- A port that waits for its "UICC Reset" keeps what it has open while that is open. An eUICCMemoryReset that deletes the
  profile it holds ends the wait: sent on the other port, once the reset has closed the profile on this port's card, the
  port shows its default file system at its next command and sends its REFRESH "UICC Reset", whether the reset's
  transaction then held or not; sent on the port itself, it shows its default file system at its next command. <!-- core/src/isdr.c reset_other_port; core/src/card.c card_look -->
- DeleteProfile of a profile disabled from the other port is undefinedError until that port's next command, which
  closes the profile there; then it deletes it. DeleteProfile of a profile the other port holds for its "UICC Reset" is
  undefinedError until that port's reset, since its card keeps the profile open until then. <!-- core/src/platform.c urdos_platform_profile_drop -->
- The eIM's eUICC Package (SGP.32 v1.3 clauses 3.4.1 to 3.4.3) and an RPM package (SGP.22 v3.1 clause 3.7.3) change no
  other port's profile. SGP.32 v1.3 has no eSIM Port, and the card reads an RPM package's targetEsimPort and passes it
  over: these paths read the profile Enabled on port 0 and mark a change for the port of the profile they disable, port 0
  when there is none. On a card beside others, an enable, a disable or a delete whose target is Enabled on another port
  than the one the command came on is undefinedError, and so is an enable sent on port 1, whose change would be port 0's;
  nothing is marked or written. A Disabled Profile is no port's ("A Disabled Profile is not assigned to any eSIM Port",
  clause 2.12), and the package of either port deletes it. Sent on port 0, the package acts as on a card alone; sent on
  port 1, it disables and deletes port 1's profile, for port 1. ES10c is the way to enable a profile on port 1. The IPA's
  own functions that switch profiles (ImmediateEnable, ProfileRollback, ExecuteFallbackMechanism, ReturnFromFallback, and
  the Emergency Profile's enabling and disabling, SGP.32 v1.3 clauses 5.9.15, 5.9.16, 5.9.20 to 5.9.23) read port 0's
  Enabled Profile too: sent on port 1 each is undefinedError before anything is asked or written. The IPAe, on port 0,
  owes no REFRESH for a change marked for port 1. <!-- core/src/psmo.c urdos_psmo_other_port; core/src/rpm.c state_command; core/src/emergency.c; core/src/esipa.c urdos_esipa_refresh_follows -->
- The registry keeps the port of each Enabled Profile in its record; the octet `FF` there is port 0, so a record
  that never left port 0 is unchanged, and so is its image or store. <!-- core/src/platform.c R_PORT -->

## The deviation: the memory reset sends REFRESH on each port

SGP.22 v3.1 clause 3.3.2 step 4: "If an Enabled Profile was deleted, the ISD-R SHALL send a proactive command to the
Device to reset the eUICC. For SEP, the ISD-R SHALL send a REFRESH proactive command with mode "UICC Reset". For MEP,
the ISD-R SHALL send an LSI COMMAND proactive command with "UICC Platform Reset"." The card has no LSI COMMAND. Each
port whose Enabled Profile the reset deleted sends its own REFRESH in "UICC Reset" mode, the port of the command at once
and the other at its next command, and shows the default file system after it. A REFRESH resets its port's LSE, which
TS 102 221 clause 8.10 makes a warm reset of that LSE; the other port's session goes on. <!-- core/src/isdr.c reset_other_port -->

## The deviation: an RPM package changes no other port's profile

SGP.22 v3.1 clause 3.7.3.2 step 5 has the eUICC mark a profile "to be disabled" and "for MEP, set the Target Port to the
eSIM Port where the Target Profile is currently Enabled", and clause 3.7.3.1 step 6a has it, "For MEP-B, if the LPAd did
not indicate an eSIM Port ... and if the Command Port is available", "select the Command Port as Target Port". When the
Target Port is not the Command Port, clause 3.7.3 step 3b sends "an LSI COMMAND proactive command with the action
"Proactive session request" on the Command Port". The card has no LSI COMMAND, so a change for another port would have its
REFRESH on the wrong port. An RPM command whose target is Enabled on another port than the Command Port is undefinedError,
and so is an RPM Enable sent on port 1: the LPAd sends the package on the port of the profile it changes, and enables a
profile on port 1 with ES10c. <!-- core/src/rpm.c state_command; core/src/psmo.c urdos_psmo_other_port -->

## How it is built

The meson option `mep` (combo: auto, true, false) sets URDOS_MEP_ENABLED_MAX: 2 with it, 1 without it. `auto` is on for
the workstation's builds and off for cross builds. The layout of the registry and of the platform's RAM is the same in
every build (three open profiles at most: two Enabled Profiles and the install place's), so a store written by one
build is read by the other, with one exception: a store with a profile enabled on port 1 is for a build with the option.
A build without it reads that profile as Enabled and can neither disable nor delete it (only eUICCMemoryReset removes
it). `urdos-mkimage --add` makes the second profile Disabled, so no image of the tools has one. A build without the option offers one port for Enabled Profiles, so MANAGE LSI agrees no
more than one, and the card is the card of one port.

## How it is configured

The port of the card gives an LSE for each eSIM Port: urdos-host's `--mep` with a flash file (the second port a card of
its own on the same platform), the LSE base over both. `urdos-mkimage --add <flash file> <script>` puts a second
profile, disabled, beside the first. The Pico 2 firmware has one LSE.

## How it is operated

A terminal with LSIs (TS 102 221 clause 7.5) sends MANAGE LSI (configure LSIs) with Table 6d's TLVs ('90' the modes,
'91' the ports), selects an LSI with MANAGE LSI (select LSI) under T = 0 or by the NAD under T = 1, declares its LPAd and
selects the ISD-R on that port, and enables the profile it wants there.

## What it changes on the card, and what it never touches

A card of one port (no LSE base, or a base of one LSE) never looks at another port: its answers are those it gave before
the option. The default file system is never written. No profile is enabled on two ports, and no
port has two profiles enabled, after a power cut at any flash operation of EnableProfile or DisableProfile.

## Limits

MEP-A1 and MEP-A2 are not offered. A port above 0 has no download place (a profile is installed through port 0), no
applet runtime and no optional application (SCWS, USAT Interpreter, eCAT). The card has no LSI COMMAND. On a port
above 0 these answer about port 0's Enabled Profile: ES10b GetConnectivityParameters, SUSPEND UICC, an OTA message to the
ISD-R's TAR (which needs an Enabled Profile on port 0), GET STATUS of the load files (the package area of port 0's
profile) and the profile metadata that an ISD-P's domain reads. <!-- core/src/connectivity.c; core/src/cmd_suspend.c; core/src/sd_isdr.c; core/src/sd_status.c; core/src/sd_metadata.c enabled_slot -->

## Tests

`tests/test_mep_ports.c`: two Enabled Profiles, one per port, each reading its own EF.ICCID; channels, PINs and the files
of clause 8.8 per port; one disabled while the other stays; DisableProfile from the other port with and without CAT
there, and a profile disabled from the other port then enabled on it; a port that waits for its "UICC Reset" and keeps
what it has open, until its reset or until the other port takes the profile, and whose held profile an eUICCMemoryReset
from either port deletes (with the flash refusing from each of the reset's operations too, and the undone reset's
REFRESH gone with it, so that the port's next GetProfilesInfo is answered and the REFRESH of its own eIM package's
disable after it is in "eUICC Profile State Change" mode); DeleteProfile right after a
disable from the other port, and of a profile the other port holds for its "UICC Reset", until that port's reset; a port
held over its view of the default file system, which stays held when the other port opens that file system again; a
REFRESH owed on port 1, whose mark makes eUICCMemoryReset '69 85' on either port and which goes out in "eUICC Profile State
Change" mode; the eIM's enable, disable and delete and RPM's Enable, Disable and Delete on each port (another port's
profile and an enable sent on port 1 undefinedError with nothing marked, the port's own changes marked for it, a Disabled
Profile deleted from either port); the IPA's switching functions sent on port 1, and the IPAe's REFRESH for its own port's
change only; a change marked for one port that the
other port's REFRESH and reset leave, and that port's own TERMINAL RESPONSE carries out; an EnableProfile with refreshFlag
on port 1 of a profile never enabled there, carried out on port 1; targetEsimPort under MEP-B, SEP from LSE 1;
enabledOnEsimPort; eUICCMemoryReset with two enabled, and with the flash refusing from each of its operations (refused:
the other port's profile mounted again, no REFRESH), a refused one given up by a change on the other port
([UD-48](ud-48-refused-memory-reset.md)); the Enterprise rules; the power cut at every flash operation of EnableProfile and DisableProfile with two enabled, in three styles, on
both slice geometries, and the flash that refuses while the cards are on. `tests/test_mep_two_profiles.py`: two profiles
made from TS.48 with test identifiers of their own on the Pico 2's flash geometry, AUTHENTICATE on each port with its
profile's key, the other profile's key a MAC failure, both kept across a start. `tests/fuzz_apdu.c`: one script in
thirty-two on two ports, each port's invariants. `tests/test_platform.c`: the registry per port (a port the build does not
have refused, a profile on one port at most, each port's resume mark, a view of the default file system alone). `tests/test_mep.c`, `tests/test_lsi.c` and `tests/test_mep_ports.c`
(a base of three LSEs agrees the build's two): the negotiation; `tests/test_mep.c` also holds that a base of one LSE
under MEP-B answers GetProfilesInfo naming '9F24' without it, with the option and without it.
