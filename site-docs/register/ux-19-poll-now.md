---
title: "UX-19: 'Poll now': an unsigned command from the terminal"
state: built
rows: [A370, A529]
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

# UX-19: "Poll now": an unsigned command from the terminal

**Kind**: extension. **Clauses**: SGP.22 v2.7 clause 5.7.2 (STORE DATA to the ISD-R, ES10 transport).

## What it is

A STORE DATA to the ISD-R that asks the IPAe to poll its eIM at once. It is the one command of the IPAe's that the terminal
can send without a signature. Reading and setting the settings, and starting the Fallback Mechanism or the Profile
Rollback, are the eIM's alone ([UX-20](ux-20-euicc-package-alternatives.md)).

The command rides the ES10 transport and its channel rules (SGP.22 v2.7 clause 5.7.2). Its tag is PRIVATE-class, so no tag
of SGP.22 or SGP.32 can meet it, and any other eUICC answers `6A88`.

```
PollNowRequest ::= [PRIVATE 96] SEQUENCE {}                -- 'FF60'
PollNowResponse ::= [PRIVATE 96] SEQUENCE {                -- 'FF60'
    pollNowResult [0] INTEGER { ok(0), ipaeNotActive(1), ipaeClosed(2), attemptUnderWay(3), noService(4),
                                undefinedError(127) } }
```

The module is `asn1/urdos-sgp32-extensions.asn` ([ASN.1 module](../eim-integration/asn1-module.md)).

## Why

UrdOS's choice: a poll can be started by hand through an APDU, and the manual poll is the only command allowed from the
terminal or the modem unsigned. Every other such command is an eUICC Package alternative; the private STORE DATA tags
keep only "poll now".

## How it is built

In every build with the IPAe ([UX-17](ux-17-ipae-default-and-toolkit-session.md)), as part of the ISD-R's STORE DATA
handling <!-- core/src/isdr.c:2005 urdos_ipae_poll_now --> <!-- core/src/ipae_ext.c:368 urdos_ipae_poll_now -->. Without the
IPAe the ISD-R answers `6A88`, as for any tag it does not know <!-- core/src/isdr.c:2001 urdos_ipae_supported -->. A card
with the IPAe says that the command is there by `pollNow` in the capability element of EUICCInfo2
([Discovery](../eim-integration/discovery.md)).

## How it is configured

Nothing. The command has no setting of its own.

## How it is operated

| Command | Answer | Meaning |
|---|---|---|
| `80 E2 91 00 03 FF 60 00` | `FF 60 03 80 01 00` and `91 XX` | ok: an attempt is owed, and the IPAe's next proactive command follows |
| | `FF 60 03 80 01 01` | ipaeNotActive: no TERMINAL PROFILE yet, or the device declared an IPAd |
| | `FF 60 03 80 01 02` | ipaeClosed: the IPAe closed for this CAT session |
| | `FF 60 03 80 01 03` | attemptUnderWay |
| | `FF 60 03 80 01 04` | noService: the network is lost, and an attempt would only fail |
| `80 E2 91 00 05 FF 60 02 80 01` | `6A80` | a request that is not DER; a member of a later version of the module is passed over |
| any, on a card without the IPAe | `6A88` | |

The answer is the STORE DATA response, fetched with GET RESPONSE as every ES10 response is
<!-- core/src/ipae_ext.c:346 poll_now -->.

## What it changes on the card, and what it never touches

It owes the IPAe one attempt, the one its timer would start. It writes nothing to the store, changes no setting and no
counter of an eIM association, and never opens a way to read or set the IPAe's settings from the terminal.

## Limits

Anyone who can send STORE DATA to the ISD-R can start a poll. A poll is the card's own traffic to its configured eIM: the
sender learns nothing and changes nothing. The poll follows on the toolkit session: a terminal that does not FETCH after
`91 XX` delays it.

## Tests

`tests/test_ipae.c` (`test_poll_now`: `6A88` with the default applications of the unit tests, which hold no IPAe; `6A80` for
a request that is not DER; ok with `91 XX` and the attempt that follows; noService under limited service; ipaeNotActive with
an IPAd declared), `tests/test_isdr.c` (EUICCInfo2's capability element).
