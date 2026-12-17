---
title: "UX-28: The services the polling applet calls on: the OS lends them, the applet is the profile owner's"
state: in part
rows: [A252, A315, A515, A253, C15, A168]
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

# UX-28: The services the polling applet calls on: the OS lends them, the applet is the profile owner's

**Kind**: extension. **Clauses**: GP Amendment B v1.2 clauses 3.2, 3.7 and 3.8.3; GP Card Specification v2.4 Annex A.1; GP Java Card API 1.7 (`HTTPAdministration`, `HTTPReportListener`).

## What it is

The scaffolding that an applet in the profile's MNO-SD calls on to poll a Remote Administration Server: the OS lends its
internal services to the applet through API calls, and the applet itself is not the OS's product (the applet is
[UX-23](ux-23-scp81-agent-applet.md)). The scaffolding is:

1. The HTTP Administration service. The applet asks for a session with `HTTPAdministration.requestHTTPAdministrationSession`
   and receives the report through `HTTPReportListener`. The OS keeps the session engine as the domain's service: BIP,
   TLS-PSK with the domain's keys, HTTP, DNS, the retries and the APDU strings.
2. The triggering parameters. The applet hands the OS the parameters of GP Amendment B v1.2 clause 3.7: the RAS host's FQDN
   in QNAME format (Table 3-19), the DNS servers, the agent ID and URI, the connection and retry parameters. The session
   engine resolves the name from the servers given and runs the session with them first, as clause 3.7's order says. The
   PSK keys are not in the applet: they stay in the MNO-SD's key set from the profile.
3. The toolkit timers, so that the applet's own timer fires its poll.
4. STORE DATA to the applet, under its domain's secure channel: the only way to read or set its poll interval or to start a
   poll at once ("poll now"). There is no unauthenticated path from the terminal.
5. A PE-Application's `instanceList`: an instance installed under the MNO-SD of a profile, with its install parameters
   `C9`, installed and deleted with the profile.
6. The Java Card runtime's memory on the Pico 2.
7. The applet runtime's test applets, which hold the API (`subprojects/urdos-rt`), and
   `tests/test_ras_poll.c`, which holds the cases the applet carries. Nothing of the applet that the profile owner ships
   is in the repository, and `urdos-build` does not add one to an image.

## Why

GP Amendment B v1.2 clause 3.2 gives the HTTP Administration Session to the security domain, and the GP Java Card API
gives an applet only the request and the report. The OS builds only the scaffolding the applet itself calls on: the
applet is installed under the MNO-SD in the ISD-P, and the OS lends it its internal services through internal API calls.
The polling applet is its own project outside the repository, under a proprietary header, calling only the standard GP
and Java Card API. The applet's CAP carries the FQDN and the DNS servers as constants.

## How it is built

The services are in the core, and the applet reaches them through the applet runtime (`subprojects/urdos-rt`): the HTTP Administration service is the session engine of
`core/src/scp81.c`, with a requester and a report hook that the runtime's org.globalplatform calls; STORE DATA to an applet in `core/src/sd_install.c`
(the personalization session that INSTALL [for personalization] begins) and `core/src/sd_metadata.c` (each STORE DATA of the session forwarded to the applet); the
PE-Application's `instanceList` in `core/src/pkg_app.c`.

STORE DATA to an applet follows GP Card Specification v2.4 Annex A.1.11 and clause 11.11. INSTALL [for personalization]
names an applet associated with the receiving domain that implements `org.globalplatform.Personalization` or
`org.globalplatform.Application`; any other is refused `69 85`, an AID not in the registry `6A 88` (CIC v2.1 clause
5.8.8.1). Each STORE DATA of the session reaches the applet as its domain's secure channel unwrapped it, header and data
in the APDU buffer, through Personalization's `processData` where the applet implements it and Application's otherwise.
A case 4 command returns the response data the applet writes to `outBuffer`; a case 3 command for which the applet gives
response data is answered `6A 86`. An ISOException of the applet is the answer, any other exception `6F 00`. The session
ends with the last block and with any refusal. <!-- core/src/sd_metadata.c:675 store_data_applet -->

Before each STORE DATA is forwarded, the card checks the Target Application's multi-selection (GP Card Specification
v2.4 clause 6.7, page 82: "if the Application does not support multi-selection, it shall not be selected on another
logical channel"; clause 7.3.2, page 88: the restriction makes personalization fail). An applet that does not implement
`MultiSelectable` and is selected on a logical channel when its STORE DATA comes is not given it: the answer is `69 85`, a
refusal, so the session ends. Over SCP80 a script is on no logical channel, so the applet selected on any channel is
selected elsewhere. The clauses give no status word; `69 85` is the card's choice, the status CIC v2.1 clause 5.8.8.1
gives INSTALL [for personalization] for a Target Application that cannot be personalized. A `MultiSelectable` applet
takes its STORE DATA while it is selected elsewhere.

The session ends where the path of its domain ends it (GP Card Specification v2.4 clause 11.11.1): at a reset, at the end
of the secure channel session of its logical channel (MANAGE CHANNEL CLOSE), at any INSTALL,
and at a change of the enabled profile. A session begun by a secured packet (SCP80) goes on
across the packets that follow until its last block, a refusal, a reset, an INSTALL or a change of profile. It shares
the card's context with a load of INSTALL [for load] and LOAD, and each ends on its own path: the load's last block, its
refusal or the end of its channel's session ends the load and leaves the personalization session, and the end of the
personalization session's channel leaves a load on another channel. A load into the ISD-A's package area goes on across
a change of profile; a personalization session, always of the profile's domains, ends there.
<!-- core/src/sd_load.c:257 load_ends_alone --> <!-- core/src/sd_load.c:267 urdos_sd_load_session_end -->

The HTTP Administration service is the OPEN's uniquely registered Global Service of GP Amendment B v1.2 chapter 4:

- `GPSystem.getService(null, name)` gives the JCRE's `GlobalService` for any name of the family `FAMILY_HTTP_ADMINISTRATION` (`0x84`), as GP Card Specification v2.4 clause 8.1.2 lets a name of a
  uniquely registered family match; null for any other family and for a server AID (no application records a service: INSTALL refuses the Global Service Parameters `CB`).
- The `GlobalService`'s `getServiceInterface` gives the JCRE's `HTTPAdministration` for the name `0x8400` when the caller
  passes its own `GPRegistryEntry`; `6982` for another instance's entry or none, `6A88` for any other name.
- `requestHTTPAdministrationSession` reads the triggering parameters with the caller's rights and gives them to the session
  engine for the caller's associated security domain, which runs the session with that domain's keys. The javadoc's
  exceptions: `SecurityException` for an array of another context, `NullPointerException`, `ArrayIndexOutOfBoundsException`,
  `6A80` for parameters that do not read or are longer than a triggering message, `6985` for a domain without SCP81, for
  a queue that is full (one session running, one waiting) and for a caller whose domain is not on the card.
- The report: when the session ends, the OS notes the requester (the instance and its AID) and, at its next turn with no applet code running, asks the instance for its
  `HTTPReportListener` (`getShareableInterfaceObject(null, FAMILY_HTTP_REPORT)`) and calls `httpAdministationSessionReport` with `HTTP_SESSION_NO_ERROR` (1) for a session that ended
  with the RAS's final response and `HTTP_SESSION_ERROR` (`8001`) for any other end, including a waiting request refused when its turn comes. The 1.7 javadoc's parameter text names
  the two values the other way round; the card follows the fields' own descriptions, as version 1.8 writes them. The report's writes are committed when it returns or throws. No
  report comes after a reset or a profile switch, none to an instance deleted or LOCKED meanwhile (GP Card Specification v2.4 clause 5.3.1.3: LOCKED prevents "the selection, and
  therefore the execution"), and none for a session that no applet asked for.
- The `GPRegistryEntry` objects: `GPSystem.getRegistryEntry(null)` gives the caller's own entry, another instance's only to
  a caller with the Global Registry privilege, null inside `install()` before `register()`. `getAID`, `getPrivileges`,
  `getState`, `isAssociated` and `isPrivileged` read the instance's registry entry (privileges by GP Card Specification
  v2.4 Tables 11-7 to 11-9); `setState` follows the application life cycle on the caller's own entry and locks or unlocks
  another's for a caller with the Global Lock privilege; `registerService` answers `6985` and `deregisterService` `6A88`,
  since no application records a service. The entries of security domains and load files are null.
- The `GlobalService`, the `HTTPAdministration` and one `GPRegistryEntry` for each instance place are permanent JCRE
  Entry Point Objects at fixed handles, so that a reference an applet keeps in a field names the same object after a
  reset. An entry names a place: a reference to another instance's entry kept across that instance's deletion names the
  instance installed at the place next.

A profile whose package carries an applet is installed whatever profile is enabled. The instance is made inside its ISD-P during the download, in the download's transaction
(TCA eUICC Profile Package v3.4.1 clause 8.7.1: a mandatory PE that fails fails the installation, so it may not be put off), in a short-lived third Java Card space that holds
the installing profile's heap and code beside the enabled profile's. Each ApplicationInstance is INSTALL [for install] (and
make selectable) with clause 8.7.3's fields: the classAID and instanceAID, the privileges, the life cycle state (SELECTABLE by default; LOCKED kept over it), `C9`, the system
parameters (`C7`, `C8`, `CF`), the UICC toolkit and access parameters, and the provider of the control reference template. It is associated with the MNO-SD, or with the
extraditeSecurityDomainAID, which has to be PERSONALIZED (invalid-parameter otherwise). INSTALL's own checks hold on the profile being installed: the AID, the privileges, the
TAR values and item identifiers unique in the profile. Each processData string goes as it is to the instance's `processData`; one the application refuses fails the element
(bad-values). An application that implements neither `org.globalplatform` interface and is given a string answers feature-not-supported
([UX-30](ux-30-pe-application-without-processdata.md)). A refusal of a mandatory element fails the installation.
<!-- core/src/pkg_app.c:681 instance_make --> <!-- core/src/sd_install.c:1903 urdos_sd_install_instance_checks --> What the instance registers takes effect
only while its profile is enabled ([UX-23](ux-23-scp81-agent-applet.md)). The Pico 2 firmware gives the card the Java Card
runtime's memory.

The CAT runtime (TS 102 241 v18.1 clause 6) runs on the card's installed instances: those of the ISD-A's space and of the enabled profile, made
by INSTALL or by a PE-Application, selectable and not LOCKED (clause 6.1.0, page 14). The applet's timer, its menu entry, its events and its TAR
reach its `processToolkit`; a change of the enabled profile makes the old profile's registrations dormant and the new one's live, and the
instances of a profile being installed are triggered by nothing until it is enabled. An applet that waits in `ProactiveHandler.send()` keeps its frames, its global arrays and its OneShot objects through any other
invocation (another applet's turn, a download's `install()` and `processData`); it is active, so its DELETE is answered `69 85`; a reset, a
change of the enabled profile, or a failed transaction of the command it waited in ends it without resuming it, and what it held is given back.

## How it is configured

What the OS receives from the applet are the triggering parameters of GP Amendment B v1.2 clause 3.7: the RAS FQDN in QNAME
format, the DNS servers, the agent ID and URI, and the connection and retry parameters. The applet's source and build are
outside this repository and its documentation. In the repository nothing is configured: the test applet takes its
parameters in its tests. One instance per polled domain; the HPSIM's poll (TS 31.104) stays in the OS.

## How it is operated

STORE DATA to the applet under the domain's secure channel (the profile's keys) reads and sets the poll interval and starts
a poll; the applet's install parameters `C9` give its first values. The session's report reaches the applet through
`HTTPReportListener`, and does not come after a reset or a profile switch.

## What it changes on the card, and what it never touches

Per polled domain: an applet instance and its settings in the profile's own storage, which leave with the profile. The
scaffolding never touches another profile's applets or the PSK keys, which stay in the MNO-SD's key set.

## Limits

The Java Card runtime's memory on the Pico 2 is a figure of the board's limits: the runtime's RAM counts against the
64 KB of RAM that `budget.json` keeps spare ([known limits](../limitations/known-limits.md)). The Java Card rows of the
sheet are on the [applet runtime page](../limitations/java-card.md).

## Tests

The applet runtime's side is held by its own suites in `subprojects/urdos-rt`. They hold an
applet's request for an HTTP Administration session and the report its listener gets, and the GlobalPlatform API's card
objects; STORE DATA forwarded to an applet's `processData` with its answers, the refusal `69 85` for
an applet that implements neither interface or is selected on another channel, and a PE-Application's instance made in
a profile being downloaded with its processData string and nothing of it reachable until the profile is enabled; and
the toolkit on the installed instances, an applet waiting in `send()` and its DELETE refused meanwhile.
`tests/test_ras_poll.c` holds the cases the applet carries, and `tests/test_sd_install.c` the domain's side of INSTALL
[for personalization]. The stack gate of `tools/check.sh` holds the chains from a download and from STORE DATA into the
applet runtime, and the applet's turn from ENVELOPE and from the loop after a command, with the items of an applet's
turn that the runtime's `rt_stack` adds.
