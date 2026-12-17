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

# Access rules for device applications

The card's own Access Rule Application Master (ARA-M, AID `A00000015141434C00`) answers on every card (GPD_SPE_013
v1.1.0.10). It gathers the rules of the enabled profile by itself: those of the profile's own ARA-M instance, of every
Access Rule Application Client (ARA-C, an instance of the resident ARA load file `A00000015141434C`) in the profile and
in the ISD-A that is not LOCKED, and of the profile's Access Rule Files (ARF) under its PKCS#15 directory, which are
always read. A profile makes its ARA instances with a PE-Application of the resident load file, its processData
loading their rules, or with INSTALL [for install] through its domain. The card holds the rules and answers them; the
device applies them ([UX-31](../register/ux-31-seac-card-side.md)).

## The device's channel

| Command | P1 P2 | What the ARA-M answers |
|---|---|---|
| SELECT by AID, P2 `00` | | `6F` with the AID in `84`; the ARA-M always, an ARA-C `6A 82` when LOCKED or not SELECTABLE |
| GET DATA [All] | `FF 40` | every rule of the set: the profile's ARA-M instance's, its ARA-Cs', the ISD-A's ARA-Cs', the ARF's; `FF 40 00` when there are none |
| GET DATA [Next] | `FF 60` | the next part; `69 84` when a rule changed since [All] (`69 85` to an ACE of v1.0) |
| GET DATA [Specific] | `FF 50` | the access rules that apply to one REF-DO, merged as clause 3.4.1 has it; `6A 88` when none apply |
| GET DATA [Refresh tag] | `DF 20` | eight octets that change whenever a rule, an ARF file or the enabled profile changes |
| GET DATA [Config] | `DF 21` | right after SELECT only; the card's Device Interface version 1.2.0 |

The first command after SELECT tells the card the ACE's version: [Config] with it, anything else means v1.0. An ACE
below v1.2 is given no rule with a SHA-256 DeviceAppID and none of DODF(2)'s rules. An ARA-C answers no GET DATA.

## The server's channel

INSTALL [for personalization] names the ARA instance; it is refused with `69 85` when the domain sending it is not the
ARA's or lacks the Trusted Path privilege, and with `6A 88` for the ARA-M's AID when the profile has no instance of it.
Through the ISD-A it reaches the ISD-A's own ARA-Cs only. STORE DATA sent to an ARA on the device's channel answers
`69 82`. STORE DATA then carries one command of SEAC Table 5-1: store a rule (over several
commands, or with Block-DO over several sessions), delete rules, update the refresh tag, get the ARA's rules, get all,
get next, register ARA-Cs, get the registered ARA-Cs, get the device configurations. The last four are the ARA-M's.
On SCP80 and SCP81 the class is `80`. A rule whose REF-DO is in another ARA of the set already answers `6A 89`; a rule that does
not fit the ARA's pages, `6A 84`; unknown data objects are dropped with `63 82`.
