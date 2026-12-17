---
title: "UX-23: The SCP81 agent as an applet in the profile"
state: in part
rows: [A315, A515]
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

# UX-23: The SCP81 agent as an applet in the profile

**Kind**: extension. **Clauses**: GP Amendment B v1.2 clauses 3.2 and 3.7.

## What it is

The RAS polling of the SCP81 Administration Agent is the work of an applet in the profile's MNO-SD, not of the OS. The
applet holds the polling (its timer, its settings) and asks for the HTTP Administration Session through the GP API
(`HTTPAdministration.requestHTTPAdministrationSession`, `HTTPReportListener`), because clause 3.2 gives the session to the
security domain and the API gives an applet only the request and the report. The OS keeps the session engine as the
domain's service (BIP, TLS-PSK with the domain's keys, HTTP, DNS, retries, the APDU strings). UrdOS builds these services
and the API the applet calls ([UX-28](ux-28-applet-scaffolding.md)); the polling applet is the profile owner's.

## Why

The SCP81 OTA polling agent is an applet inside the ISD-P's MNO-SD and not something at the OS's level. The OS builds
only the scaffolding the applet itself calls on; the applet is not shipped with the repository.

## How it is built

The applet comes in the profile package: a PE-Application with its CAP file and its instance. Nothing of it is resident in the OS, and `urdos-build` does not add it to an image. It calls only the standard GP and Java Card API. The instance is installed under the MNO-SD of the profile whatever
profile is enabled ([UX-28](ux-28-applet-scaffolding.md)). The OS's session engine is in `core/src/scp81.c`, and the applet reaches it through the applet runtime's org.globalplatform (`subprojects/urdos-rt`). <!-- core/src/scp81.c:1436 dns_begin -->

## How it is configured

The applet hands the OS, in `requestHTTPAdministrationSession`, GP Amendment B v1.2's triggering parameters (clause 3.7):
the RAS host's FQDN (in QNAME format, Table 3-19), the DNS servers, the agent ID and URI, and the connection and retry
parameters. The OS's session engine resolves the name from the servers given and runs the session with them first, as
clause 3.7's order says ([UX-28](ux-28-applet-scaffolding.md)). The PSK keys are not among them: they stay in the MNO-SD's
key set from the profile. The applet's install parameters (`C9`) give the first values of its poll interval and settings.

## How it is operated

The applet's poll interval and "poll now" are reached only by STORE DATA under its domain's secure channel (the profile's
keys); there is no unauthenticated path from the terminal. One instance per polled domain. The HPSIM's poll (TS 31.104)
stays in the OS.

## What it changes on the card, and what it never touches

What the instance registers (the Toolkit Registry, its menu entries, events and timers, its selectability) takes effect only
while its profile is enabled: dormant in a disabled profile, live from the enable, dormant again at the disable, removed
with the profile. It never reads or changes another profile's applets or the PSK keys.

## Limits

The applet runs on the Java Card runtime, whose memory the Pico 2 build must give it
([known limits](../limitations/known-limits.md)). Only the standard GP and Java Card API reaches the OS from the applet.

## Tests

`tests/test_ras_poll.c` holds the cases the applet carries ([UX-28](ux-28-applet-scaffolding.md)); the applet runtime's
own suites hold the GP API and the HTTP Administration service an applet calls (`subprojects/urdos-rt`).
