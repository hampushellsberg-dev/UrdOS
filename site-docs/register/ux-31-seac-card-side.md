---
title: "UX-31: Secure Element Access Control: what the card holds, answers and refuses"
state: built
rows: [A415, A416, A417, A418, A616, A617, A618, A619]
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

# UX-31: Secure Element Access Control: what the card holds, answers and refuses

**Kind**: extension and deviation. **Decision**: UrdOS's own choice for the NFC-AR-DO and for where the ARA-M's rules come from; the
rest as below. **Clauses**: GPD_SPE_013
v1.1.0.10 ("SEAC") clauses 2.1, 2.2.1, 2.2.2, 2.3, 4.1, 4.4, 5.1, 7.1 to 7.4; GPCS v2.4 clauses 11.4 and 11.10, Tables
11-4, 11-36 and 11-84; CIC v2.1 clauses 5.3.2.3.1, 5.6.2, 5.8.4, 5.8.6, 5.8.8 and 5.13.2.3; TCA v3.4.1 clauses 8.7.1,
8.7.3 and 8.11.

## What it is

The card holds the access rules of the enabled profile and answers them; the device's Access Control Enforcer (ACE)
applies them. The card enforces no rule on the commands a device application sends: SEAC places the enforcement in the
device (clause 2.1) and the card only stores, consolidates and answers. What the card decides on its own:

- STORE DATA sent to a selected ARA on the device's channel answers `69 82` (Table 5-15). Rules are written only
  through the ARA's security domain after INSTALL [for personalization] (clause 5.1, page 50), in a secure channel
  session at AUTHENTICATED with C-MAC. SEAC also allows STORE DATA sent directly; the card does not take it, because
  the ARA has no secure channel of its own to authenticate the sender.
- The ARA-M is the OS's: it answers at `A00000015141434C00` (clause 2.1, page 18) on every card, whether or not a
  profile installs one, and in any life cycle state of the profile's instance. It is personalised through that instance
  only: with none, INSTALL [for personalization] of its AID answers `6A 88`.
- The ARA load file `A00000015141434C` with its module `A00000015141434C00` is resident. A profile makes its own ARA
  instance without carrying a load block: a PE-Application whose instance names that load file, or INSTALL [for
  install] through the profile's security domain; the PE-Application's processData loads the instance's rules. An
  instance with the module's AID is the profile's ARA-M, whose rules join the OS ARA-M's set for that profile; any other
  instance is an ARA-C. A profile cannot delete the load file (`69 85`, CIC v2.1 clause 5.3.2.3.1); deleting a profile
  removes its instances and their rules. The load file's and the module's AIDs are no other application's, domain's or
  load file's; an ARA-C's AID is unique among the applications of the enabled profile and of the ISD-A together.
- An instance is associated with the domain that installs it (with a PE-Application, the MNO-SD or the domain
  `extraditeSecurityDomainAID` names, which is PERSONALIZED). It takes no Security Domain privilege (`69 85`), no Card
  Reset, no toolkit, access or implicit selection parameters and no provider (`6A 80`; bad-values in a package), and
  its life cycle state is INSTALLED or SELECTABLE, LOCKED or not. INSTALL [for make selectable] makes an INSTALLED one
  SELECTABLE. DELETE removes an instance with its rules, unless it is selected on another channel; a domain an ARA is
  associated with is not deleted.
- GET STATUS lists an instance as an Application of its owner's registry (GPCS v2.4 clause 11.4, Table 11-36): under P1
  `40`, after the security domains and the applets, with its AID, its life cycle state, its privileges, the resident
  load file `A00000015141434C` (`C4`), its associated domain (`CC`) and the SCP registry data `EA` with no menu entry;
  in the deprecated format of P2 `00` too ([UX-47](ux-47-get-status-deprecated-format.md)). A domain sees the instances
  of the domains it is directly or indirectly associated with, every one with Global Registry; the ISD-A sees its own
  ARA-Cs and no profile's domain sees them. The resident load file is the OS's, not an entry of a profile's registry
  of load files: by the card's own choice P1 `20` and `10` do not list it, and its AID is answered as an instance's
  `C4`. The OS ARA-M is listed only through the profile's instance.
- SET STATUS P1 `40` locks and unlocks an instance (GPCS v2.4 clause 11.10, Table 11-4: b8 set beside the previous
  state, cleared back to it), the profile's ARA-M instance as an ARA-C. The receiver is the domain the instance is
  directly or indirectly associated with, or one with Global Lock (CIC v2.1 clause 5.13.2.3, page 75: `69 85`
  otherwise); a lock of a locked instance, or an unlock of an unlocked one, is `69 85`; P1 `60` locks or unlocks a
  domain with the instances below it, and with an instance's AID it is `6A 88` ("only locates Security Domains"). A
  locked ARA-C's rules leave the ARA-M's answers, and the refresh tag moves; unlocked, they come back.
- Each processData string of the instance is one STORE DATA of Table 5-1 carrying one whole Command-Store-REF-AR-DO,
  P1 `90`: a string of another class, instruction, length, P1 or Command_Type, or a rule the instance refuses, makes the
  PE-Application answer bad-values (`tools/upp2prov.py` refuses the same package for the same reason). A load block of
  the resident load file is bad-values too; a PE-Application that is all instances of the resident load file needs no
  Java Card runtime; in an installation without a runtime, one with a load block, another instance, or no instance at
  all answers runtime-not-supported.
- The ISD-A installs ARA-Cs, never an ARA-M instance (`69 85`). INSTALL [for personalization] through the ISD-A reaches
  its own ARA-Cs and nothing else (`6A 86`), which is how their rules are written.
- The ARA-M finds every ARA-C by itself: each instance of the ARA load file in the enabled profile and in the ISD-A
  other than the ARA-M, LOCKED ones left out (clause 2.2.1, page 20: "the ARA-M shall ignore all rules stored to that
  ARA-C"); a LOCKED ARA-M instance's rules are left out the same way. SEAC names no AID for an ARA-C, only the load file
  and the module. Every ARA-C is registered from its creation; Command-Register-Client-AIDs-DO is still answered
  (clause 2.2.2). A rule's REF-DO is unique across the set: one an application of the profile or of the ISD-A has is
  refused to another (`6A 89`, page 55), and "ARA-M not available" never answers, since the OS ARA-M always is.
- The ARA-M always reads the enabled profile's Access Rule Files (clause 2.3 leaves the source to the issuer, and the
  issuer's source is the profile). With several enabled profiles, each logical interface answers the rules of the
  profile enabled on it: its file system, with the ISD-A's ARA-Cs, gives the set and its own refresh tag, and a REF-DO
  is unique within that set alone. The card holds one enabled profile at a time, so a change of the enabled profile
  changes the rules every channel is answered. The rules of the profile's ARA-M instance and of its unlocked
  ARA-Cs come first in GET DATA [All], then the ISD-A's ARA-Cs', then the ARF's, in the order of the ODF, the ACRF and
  the ACCF. An EF DIR that names the PKCS#15 application where the profile has no such directory is an ARF that does not
  parse.
- The refresh tag (Table 4-4) is the OS ARA-M's, kept in RAM with a digest of the set it answers (every application's
  rules, the ARF's digest): drawn again after a power-up and whenever the digest has moved, and different from the one
  before.
- An ARF that does not parse (clauses 7.3 and 7.4: the ACMF or the ACRF unreadable, a path from the MF, padding that
  is not `FF`, two access control OIDs in one DODF, an ODF that does not parse or that EF DIR's DDO names and that is not
  there, [UX-39](ux-39-pkcs15-directory-and-package-aras.md)) answers `69 85` to GET DATA [All] and [Specific]: the whole SE is
  denied, as clause 7.4 asks of the ACE. An ACCF that does not parse denies its AID targets and drops its rule for all
  other applications.
- An ACE that sent no Device-Config-DO, or one below v1.2, is given no rule with a SHA-256 DeviceAppID and none of
  DODF(2)'s rules (clause 4.4.1.4, page 48; DODF(2), page 76), also in a [Specific] that names a SHA-256 DeviceAppID. An ACE of v1.2 or later is given DODF(1)'s and DODF(2)'s rules both;
  a rule for the same target in both reaches it twice and the ACE aggregates them (clause 3.4.1).
- The REF-DO of GET DATA [Specific] is kept in one place for every channel: a [Specific] on another channel makes a
  [Next] on the first answer `69 84`.
- The device configurations of Command-Get-Device-Config-DO are kept in RAM since the card was powered, five at most.
- The NFC-AR-DO is stored and answered as rule data; the card has no contactless interface to apply it to.
- A LOCKED or not SELECTABLE ARA answers SELECT with `6A 82`, as a security domain of that name does; the selection
  stays as it was.

## Why

SEAC defines what the ARA answers and leaves where the rules come from and who may write them partly to the issuer.
These choices keep every writer of a rule behind the profile owner: its signed package (the ARF files, the ARA
instances and their processData) or its secure channel. The terminal has no way to configure the ARA-M, and the card's
answers stay within Tables 4-6 and 5-15.

## How it is built

`core/src/ara.c` (the device and remote interfaces), `core/src/ara_store.c` (the rules as objects of the profile's
file system, `URDOS_OBJECT_ARA` and `URDOS_OBJECT_ARA_RULES`), `core/src/ara_do.c` (the data objects of chapter 6),
`core/src/ara_arf.c` (the ARF of chapter 7), `core/src/ara_install.c` (an instance of the resident load file and its
processData, shared by `core/src/pkg_app.c` and INSTALL in `core/src/sd_install.c`; DELETE in `core/src/sd_delete.c`).
An ARA-C of the ISD-A is on the platform's file system. The image tools make an ARA (`ara`), its rules (`ararule`) and
the ARF files (`tools/seac_arf.py --script`); `tools/upp2prov.py` and the card's interpreter (`urdos-mkimage --package`)
make the same ARAs from a PE-Application.

## How it is configured

In the profile's image script: `ara kind=m|c aid= sd= [lc=] [privileges=] [pages=]`, `ararule aid= rule=`; in a profile
package, a PE-Application instance of the resident ARA load file and the ARF files as generic file PEs.

## How it is operated

A device selects the ARA-M (`A00000015141434C00`) and sends GET DATA; a server sends INSTALL [for personalization]
and STORE DATA through the ARA's domain over SCP03, SCP80 or SCP81. An RFM update of an ARF file changes the refresh
tag the ARA-M answers.

## What it changes on the card, and what it never touches

Only the ARA's own records and rule pages; no file of the profile, no command a device application sends.

## Limits

A rule is at most 512 octets; an ARA has at most eight pages of 255 octets (four for one made by a package or INSTALL);
eight ARAs per profile, seven ARA-Cs on the ISD-A.

## Tests

`tests/test_ara.c` (`test_codec`, `test_overwrites`, `test_deletes`, `test_store_rules`, `test_device`, `test_specific`,
`test_remote`, `test_chains`, `test_arf`, `test_power_cuts`); `tests/test_ara_resident.c` (`test_os_ara_m`,
`test_install`, `test_isd_a`, `test_delete`, `test_process_data`, `test_install_cut`, `test_download_cut`,
`test_download_refusals`; `test_ara_status`: `test_status_listed`, `test_status_lock`, `test_status_receivers`,
`test_status_isd_a`, `test_status_cut` on two geometries, `test_status_downloaded_locked`, `test_two_interfaces`);
`tests/test_upp_ara.py` (a
pySim-written package through `tools/upp2prov.py` and through the card's interpreter, GET DATA [All] and [Specific]
from both images, every refusal on both routes); `tests/test_seac.py` through `urdos-mkimage` and `urdos-host --t1`;
`tools/seac_arf.py --compare` holds `tests/data/seac_arf.inc` to the library's Annex C.
