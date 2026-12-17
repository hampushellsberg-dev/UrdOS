---
title: "UD-43: An applet personalized through an SCP '80' secured packet gets no SCP '80' SecureChannel"
state: built
rows: [A290]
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

# UD-43: An applet personalized through an SCP '80' secured packet gets no SCP '80' SecureChannel

**Kind**: deviation. **Clauses**: GP UICC Configuration v2.0 clause 3.1.2.1.4; GP Java
Card API 1.7 (org.globalplatform.SecureChannel); GPCS v2.4 clause 11.11.1 and Annex A.1.11 (page 242).

## What it is

When a command reaches a Security Domain in an SCP '80' secured packet, "the secure messaging has already been processed
before forwarding the APDU command string to the Security Domain" (UICC Configuration v2.0 clause 3.1.2.1.4), and the
clause defines what the SecureChannel interface does then: getSecurityLevel reflects the packet's SPI, processSecurity
throws SW_INS_NOT_SUPPORTED, unwrap and wrap pass the data, encryptData and decryptData use key '03' of the packet's key
set in AES CBC with a null ICV, resetSecurity throws SW_CONDITION_OF_USE_NOT_SATISFIED.

The one place where UrdOS hands an applet a command of a Security Domain is a STORE DATA of a personalization session
whose Target Application is the applet (GPCS v2.4 clause 11.11.1, Annex A.1.11): the domain unwraps it and forwards
header and data to the applet's processData. The card gives the applet runtime the command alone. The packet's SPI, its
key set and its keys are not passed across the seam, so the SecureChannel an applet holds during that processData cannot
report the packet's security level or cipher with the packet's key '03' as the clause asks.

## Why

A mandatory requirement the card does not meet has its page here. The Java Card runtime is a dependency in its own
repository, and the rows of the seam are UrdOS's: the behaviour of the SecureChannel interface is the runtime's, what
the seam carries is UrdOS's. The seam has no field for a secure channel that UrdOS ended before the applet runs.

## How it is built

Always built. <!-- core/src/sd_metadata.c store_data_applet --> The forwarded command is the unwrapped command message
(its class without the secure messaging indication); `urdos_applet_rt_process_data` (urdos/applet_rt.h) takes the card,
the owner, the instance and the command.

## How it is configured

Nothing to configure.

## How it is operated

An applet personalized over SCP '80' reads its STORE DATA in clear, as the domain unwrapped it. An applet that needs to
know the packet's protection, or to decipher with the packet's keys, is personalized over SCP03 instead, where its
domain's session is the applet's SecureChannel by GPCS v2.4 Annex A.1.11.

## What it changes on the card, and what it never touches

Nothing of the secured packet's own processing (TS 102 225, TS 102 226): its counter, its checks, its Proof of Receipt.
A Security Domain's own commands in the packet are as their clauses have them.

## Limits

The same holds for a STORE DATA in an SCP '81' session (GP Amendment B clause 3.3.3.1).

## Tests

`tests/test_pkg_app_cuts.c` `test_store_data_cut` holds the forwarding of STORE DATA to an applet's processData (the
unwrapped command, its writes in the command's transaction, a power cut at each flash operation). No test holds an SCP
'80' SecureChannel, which the card does not give.
