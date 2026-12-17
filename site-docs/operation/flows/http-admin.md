---
title: "Flow: the HTTP administration session (SCP81) and RAS polling"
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

# Flow: the HTTP administration session (SCP81) and RAS polling

**Starts it**: a triggering message (a secured packet to a security domain whose secured data begins `81`), or the
polling applet in the profile's MNO-SD asking for a session. **Clauses**: GP Amendment B v1.2 clauses 3.2 to 3.12 (the
session, its parameters, the triggering parameters of Table 3-3, retry policies, DNS, defaults); the GP Java Card API's
HTTPAdministration and HTTPReportListener; TS 102 223 v18.3 (OPEN CHANNEL, SEND DATA, RECEIVE DATA, CLOSE CHANNEL,
TIMER MANAGEMENT, the Data available and Channel status events); TS 102 226 v19 (the scripts carried in HTTP).

The OS holds the session engine, `urdos_scp81_application`, as the security domain's service: BIP, TLS-PSK with the
domain's keys, HTTP, DNS, retries and the APDU strings. It is in the default list of both ports
. The RAS polling is not the OS's: it is an applet in the profile's ISD-P under the MNO-SD,
the profile owner's, which holds its timer and its settings and asks the OS for each session
([UX-23](../../register/ux-23-scp81-agent-applet.md),
[UX-28](../../register/ux-28-applet-scaffolding.md)).

## Sequence

```mermaid
sequenceDiagram
    participant T as Terminal
    participant C as Card (the OS, session engine)
    participant A as Polling applet (in the MNO-SD)
    participant D as Security domain (MNO-SD)
    alt a triggering message
        T->>C: ENVELOPE D1 (secured packet to the MNO-SD, data 81 ..)
        C->>D: trigger
    else the applet's poll falls due
        T->>C: ENVELOPE D7 (the applet's timer)
        C->>A: timer expiration
        A->>C: requestHTTPAdministrationSession (the parameters from its CAP)
    end
    Note over C: parameters: the request's, then the domain's, then the ISD's, then the defaults of clause 3.12
    opt no cached RAS address, an FQDN given
        C-->>T: OPEN CHANNEL asking DNS servers, CLOSE CHANNEL (when the request gave none)
        C-->>T: OPEN CHANNEL UDP to the DNS server, SEND DATA query
        T->>C: ENVELOPE D6 Data available
        C-->>T: RECEIVE DATA, CLOSE CHANNEL
    end
    C-->>T: OPEN CHANNEL TCP to the RAS
    Note over C,T: TLS with PSK (key type 85, KVN 40 to 4F) by SEND DATA and RECEIVE DATA
    C-->>T: SEND DATA, POST agent URI, X-Admin-Protocol globalplatform-remote-admin/1.0
    T->>C: ENVELOPE D6 Data available
    C-->>T: RECEIVE DATA, HTTP 200 with a RAM or RFM script
    C->>D: run the script
    C-->>T: SEND DATA, POST with the response
    T->>C: ENVELOPE D6 Data available
    C-->>T: RECEIVE DATA, HTTP 204 (session over)
    C-->>T: CLOSE CHANNEL
    C->>A: httpAdministationSessionReport (when the applet asked the session)
```

Each line from the card to the terminal is a proactive command announced by `91 LL` and taken with FETCH and TERMINAL
RESPONSE, one per terminal command; the diagram leaves those exchanges out. Data available and Channel status need no
new SET UP EVENT LIST: the card asks them in the first one of every card session.

## Steps

1. **Trigger.** A script to a domain's receiver whose first octet is `81` is the Administration Session Triggering
   Parameters, not a command; taken, it answers nothing, refused it answers `6A80` in the script's response
   <!-- core/src/rfm.c:2026 urdos_scp81_trigger_on -->.
2. **The applet's request.** The polling applet calls `requestHTTPAdministrationSession`
   with the triggering parameters of clause 3.7
   built into its load file: the RAS host's FQDN in QNAME format (Table 3-19), the DNS servers, the agent ID and URI, the
   connection and retry parameters. The engine runs the session with them first, as clause 3.7's order says
   . The PSK keys are not in the load file: they are the MNO-SD's key set from the profile.
3. **Completion.** The parameters missing from the trigger or the request come from the domain's own, then the ISD's,
   then the defaults of clause 3.12 <!-- core/src/scp81.c:615 complete_objects -->.
4. **Address.** Cached RAS addresses first unless "Force DNS Resolution" is set; else the FQDN is resolved: with the
   DNS servers in the parameters alone, else by asking the terminal for its DNS servers when TERMINAL PROFILE byte 33 b1
   offers it <!-- core/src/scp81.c:1436 dns_begin -->. The query goes to the servers given and asks for the FQDN given.
   The steps are the enum of `urdos_scp81_step` <!-- core/include/urdos/scp81.h:618 urdos_scp81_step -->.
5. **TLS.** TCP to the RAS, then TLS with the domain's PSK key (key type `85`, key versions `40` to `4F`)
   <!-- core/src/scp81.c:61 KEY_TYPE_PSK --> <!-- core/src/scp81.c:64 SCP81_KVN_FIRST -->. A TLS failure ends the
   session with no retry.
6. **HTTP.** The card POSTs to the agent's URI with `Host`, `X-Admin-Protocol: globalplatform-remote-admin/1.0`
   and `X-Admin-From`; the first POST has no body <!-- core/src/scp81_http.c:90 urdos_scp81_http_request -->
   <!-- core/include/urdos/scp81.h:198 URDOS_SCP81_PROTOCOL -->. A `200` carries a RAM script
   (`application/vnd.globalplatform.card-content-mgt;version=1.0`) or an RFM script
   (`application/vnd.etsi.scp.command-data;version=1.0`) <!-- core/include/urdos/scp81.h:200 URDOS_SCP81_TYPE_RAM_COMMAND -->;
   its response goes in the next POST. A `204` ends the session; another status, or headers that do not agree, end it
   as an HTTP failure.
7. **Retries and timers.** A failed connection follows the retry policies of clause 3.8.3 on TIMER MANAGEMENT `07`;
   `08` is the inactivity timeout. When retries are spent the card reports the failure where the parameters ask for a
   report, and the applet that asked the session gets the report through HTTPReportListener. A failed poll waits for the applet's next interval.

## RAS polling

The polling applet comes in the profile package, a PE-Application with its CAP and instance, one instance per polled
domain. It holds its own poll timer (a toolkit timer, its expiry an ENVELOPE `D7` to the applet) and its settings.
Its poll interval and its own "poll now" are reached only by STORE DATA to the applet under its domain's secure
channel, with the profile's keys; its install parameters (`C9`) give the first values; nothing reaches them
unauthenticated from the terminal. That applet's commands are the profile owner's; the eIM's "poll now" of the ISD-R
is another command ([UX-19](../../register/ux-19-poll-now.md)).

The applet is installed whatever profile is enabled; its registrations (its timer, its events) take effect only while
its profile is enabled, and it is deleted with the profile. The HPSIM's poll of TS 31.104 stays in the OS.

## Status words

The session runs on proactive commands and ENVELOPEs; their status words are those of the
[toolkit session](toolkit-session.md#status-words). The trigger's own answer is inside the PoR of its secured packet:
nothing when taken, `6A80` when refused. What STORE DATA to the polling applet answers is the applet's.

## What the card keeps

| Where | What |
|---|---|
| store | the domain's Administration Session Parameters, the PSK keys in the domain's key sets, the polling applet's instance and its data; what the scripts change |
| RAM | the session's step, the TLS session in the crypto arena, the retry counts; ended by a reset |

## Tests that walk it

| Test | What it holds |
|---|---|
| `tests/test_scp81.c` `test_nominal`, `test_http`, `test_dns`, `test_resolution`, `test_retries`, `test_failures`, `test_failure_report`, `test_scp81_isdr` | the session from trigger to end |
| `tests/scp81_ras.py` with `tests/scp81_probe.c` | the session against a RAS on the workstation |
| the test applet under `tests/` | the API the polling applet calls; its poll, its parameters, the DNS query to the servers given for the FQDN given |
