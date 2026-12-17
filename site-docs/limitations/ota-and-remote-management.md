---
title: "OTA and remote management"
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

# OTA and remote management

This page says what the card leaves out in secured packets, remote file and application management, the HTTPS administration
session and the Smartcard Web Server, and what that means for a user.

## What the design leaves out

**TLS 1.0 and 1.1 for the web server.** The Smartcard Web Server and its administration agent take TLS 1.2 alone
([UD-04](../register/ud-04-scws-tls-12.md)); a build option brings the older versions back. TS 102 484's secure channel keeps
TLS 1.1.

**The polling applet.** The SCP81 agent's polling is an applet of the profile and the profile owner's
([UX-23](../register/ux-23-scp81-agent-applet.md)); the card offers the services it calls on
([UX-28](../register/ux-28-applet-scaffolding.md)) and no unauthenticated path from the terminal to its settings.

**ELF Upgrade over a remote channel.** MANAGE ELF UPGRADE is off in every default build, and a remote request carried over
SCP80 or SCP81 is refused `6982` ([UX-09](../register/ux-09-elf-upgrade.md)).

**The DES modes.** The DES modes of the secured messages of TS 31.114 are not offered (with DES).

## What it means for a user

An operator that manages the card over SMS-PP, RFM with SCP80, or HTTPS with SCP81 is served. The counters are kept per
security domain, key version and TAR ([UD-03](../register/ud-03-ota-counters-per-tar.md)): a sender keeps one counter per TAR.
An operator whose server speaks only TLS 1.0 cannot administer the web server of a default build.

## Rows excluded or deferred by a decision

Every row is a row of `design/coverage.tsv`; [how to read the pages](index.md#how-to-read-the-pages) says what the columns mean.

| Id | Document | Version | Clause | State | Reason |
|---|---|---|---|---|---|
| A117 | OMA Smartcard Web Server | V1.2.1 | whole; GSMA SGP.22 v2.7 5.11.2 (the LUIe using SCWS: "the eUICC and the Device SHALL support the Smartcard Web Server"); | deferred | The Smartcard Web Server's remaining part: its only SGP.22 consumer was the LPAe using the SCWS, dropped; what is built stays. |
| A183 | ETSI TS 102 588 (with A114, A117) | v17.0.0 | 4.2, 4.3, 4.4, 4.5, 4.6 | deferred | The Smartcard Web Server's remaining part: its only SGP.22 consumer was the LPAe using the SCWS, dropped; what is built stays. |
| A380 | OMA Smartcard Web Server | V1.2.1 | 2.1 (Normative References); 6.2.1; 12.1.2.2; 12.1.3; 13.2; 14.1.6; G.1.2 | deferred | The Smartcard Web Server's remaining part: its only SGP.22 consumer was the LPAe using the SCWS, dropped; what is built stays. |
| A381 | OMA Smartcard Web Server | V1.2.1 | 3.2 (p011); 14.1, 14.1.1 (p035); 14.1.6 (p038); G.3.3 (p086) | deferred | The Smartcard Web Server's remaining part: its only SGP.22 consumer was the LPAe using the SCWS, dropped; what is built stays. |
| A382 | OMA Smartcard Web Server | V1.2.1 | 9; 11; 12.1.4; 13.2; 14.1.6.2; 14.1.6.8; 14.1.6.9; 14.2.2; 14.3.2.3; 14.3.2.4; 14.3.2.4.2; 14.3.2.5; 14.3.2.6.1; 14.3.2. | deferred | The Smartcard Web Server's remaining part: its only SGP.22 consumer was the LPAe using the SCWS, dropped; what is built stays. |
| A384 | OMA Smartcard Web Server | V1.2.1 | 12.1; 12.1.2; 12.1.2.1; 12.1.2.2; Appendix B.4 (SCWS-S-017-O, S-036-O, S-037-O, S-018-O, S-019-O, S-044-O, S-045-O) | deferred | The Smartcard Web Server's remaining part: its only SGP.22 consumer was the LPAe using the SCWS, dropped; what is built stays. |
| A385 | OMA Smartcard Web Server | V1.2.1 | 12.1.1 (p029); 14.3.2.3 (p052); 14.3.2.9.5 (p063); Appendix B.1 SCWS-AC-004-M (p069) | deferred | The Smartcard Web Server's remaining part: its only SGP.22 consumer was the LPAe using the SCWS, dropped; what is built stays. |
| A386 | OMA Smartcard Web Server | V1.2.1 | 12.1.3 (SCWS-S-020-O) | deferred | The Smartcard Web Server's remaining part: its only SGP.22 consumer was the LPAe using the SCWS, dropped; what is built stays. |
| A388 | OMA Smartcard Web Server | V1.2.1 | 14.3.1 | deferred | The Smartcard Web Server's remaining part: its only SGP.22 consumer was the LPAe using the SCWS, dropped; what is built stays. |
