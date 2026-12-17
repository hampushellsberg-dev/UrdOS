---
title: "UX-08: The OS's HTTP administration service for the polling applet (SCP81)"
state: in part
rows: [A515]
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

# UX-08: The OS's HTTP administration service for the polling applet (SCP81)

**Kind**: extension. **Clauses**: GP Amendment B v1.2 clauses 3.7 (the permission), 3.8.3, 3.12.

## What it is

The OS runs the HTTP Administration Session of a security domain of the enabled profile, as the domain's service, when the
polling applet of that domain asks for it. On the applet's timer the session starts as if a triggering message had come. Clause 3.7 lets a session start on "An internal event, for
example a timer" and defines nothing more; the polling, its settings and its rules are UrdOS's.

The polling itself is the work of an applet in the profile's MNO-SD, not of the OS ([UX-23](ux-23-scp81-agent-applet.md)); this page is the OS's side
of it. The OS lends the applet the session engine and the other services it calls on ([UX-28](ux-28-applet-scaffolding.md)). This page holds the
behaviour of a polling timer per security domain, which the applet carries.

## Why

A polling timer per security domain. The polling is an applet's inside the ISD-P's MNO-SD and not something at the OS's
level, so it is out of the OS.

## How it is built

The session it starts is the OS's: BIP, TLS-PSK with the domain's keys, HTTP, DNS and the retries
<!-- core/src/scp81.c:1436 dns_begin -->. The polling timer and its settings are the applet's; the OS has no polling of its
own, no firmware-level switch and no build option for it.

## How it is configured

Per polled domain the applet holds the interval, on or off, and the server; they are read and set only by STORE DATA to the
applet under its domain's secure channel, and the applet's install parameters (`C9`) give the first values. There is no
OS-level setting. Besides these, the Administration Session Triggering Parameters of Table 3-3 (the RAS host's FQDN, the DNS
servers, the agent ID and URI, the connection and retry parameters) are the applet's constants
([UX-28](ux-28-applet-scaffolding.md)). A parameter the applet leaves out is completed by the clause 3.7 rule: the security
domain's, then the ISD's, then the defaults of clause 3.12.

## How it is operated

The domain's owner sets the interval and starts a poll at once with STORE DATA under the domain's secure channel; there is
no unauthenticated path from the terminal. A poll that falls due while another session runs is held and started when the
card is idle. A failed session follows the clause 3.8.3 retry policy and, once that is spent, waits for the next interval.

## What it changes on the card, and what it never touches

It starts sessions only; the session's commands are the domain's. Every message a session sends counts on the counter of
its own security domain and TAR ([UD-03](ud-03-ota-counters-per-tar.md)). No key held at the firmware level reads or
overrides anything of a domain.

## Limits

A terminal gives eight timers (TS 102 223 v18.3 clause 8.37), shared with the IPAe's two and every other application's.
The HPSIM's poll (TS 31.104) stays in the OS and is not this polling.

## Tests

`tests/test_ras_poll.c` holds the cases the applet carries (`test_ras_poll_table`, `test_ras_poll_store`,
`test_ras_poll_timer`, `test_ras_poll_retry`, `test_ras_poll_two`, `test_ras_poll_store_data`, `test_ras_poll_schedule`,
`test_ras_poll_held`); `tests/test_ras_poll_switches.py`; `tests/scp81_ras.py`.
