---
title: "UX-94: DF links and shared PINs of a profile package: what a link names, and the PIN context"
state: built
rows: [C5, A17]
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

# UX-94: DF links and shared PINs of a profile package: what a link names, and the PIN context

**Kind**: extension (readings where TCA v3.4.1 is silent). **Clauses**: TCA eUICC Profile
Package: Interoperable Format v3.4.1 clause 8.2.1 (service `dfLink`), clause 8.2.2 (`dfLinkSupport (20)`), clause 8.3.5
(the table of generic file management, column "Create DF Link", page 46), clause 8.5.1 (PE-PINCodes, `filePath` and the
PIN context, pages 52 and 53), clause 8.11; TCA eUICC Profile Package test specification v3.4 test cases 8.2.3.9 and
8.2.3.40; TS 102 221 v18.4 clause 9.5.2.

## What it is

A PE-GenericFileManagement creates a DF link with a `createFCP` that has `linkPath`: clause 8.3.5 makes `linkPath`
mandatory and `pinStatusTemplateDO` and `dfName` forbidden for it, and says that "the settings of the source file for
fileDescriptor, efFileSize, pinStatusTemplateDO and proprietaryEFInfo shall be applied for creating the file ... and the
fileDescriptor from the Fcp shall be ignored". The card makes a DF of the link's own file identifier, access rule and life
cycle status in the directory selected, whose file descriptor, PIN status template, local PINs and files are those of the
DF it names. A PE-PINCodes whose `pinCodes` is `filePath` gives its PIN context the local PINs of the DF or ADF the path
names ("PIN can be either defined in the current context or shared with another DF/ADF").

Where the clauses do not say, the card reads them so:

- **What a link names.** A DF made before the link, by a path from the MF, or by an ADF's temporary file identifier
  followed by the path in it. The MF and an ADF are not named (an ADF is reached by its name), and neither is an EF; the
  card answers bad-values (3). A path that names a link names the DF that link names: no link names a link. Nor does a
  link name the directory it stands in or one above it: such a link would make the paths through it endless, and the
  card answers bad-values (the file system refuses it for every way a link is made). A link made beneath a link stands in
  the DF that link names, and is held to that DF and the directories above it.
- **Shareable.** The link is shareable exactly when the DF it names is (the source's file descriptor applies; TCA test
  case 8.2.3.40 gives the link '3821' and the named DF '7821'). The link is another name of that DF, as a linked EF is of
  its content: while one channel has the link or the DF current, a DF that is not shareable is not selected under either
  name from another channel ('6985', TS 102 221 v18.4 clause 8.8).
- **Selected after it is made.** The link is the directory selected, as any DF ("In case a DF/ADF is created it shall be
  automatically selected"); a file created next is created in the DF the link names.
- **No PIN context.** Clause 8.5.1 makes the first DF or ADF an element creates the PIN context of the PE-PINCodes after
  it. A link is passed over there: its PINs are the named DF's, so the PIN context is the first DF or ADF of the element
  that is not a link, and an element that creates only links leaves the PIN context as it was.
- **Shared PINs.** `filePath` names a DF or ADF other than the PIN context, through links on the way but not a link
  itself; a context that has PINs of its own, or that shares already, answers invalid-request-format (5) ("The use of
  this PE shall be unique for one PIN Context"); a context that is the MF answers bad-values. A DF or ADF that shares the
  PINs of one that shares in turn takes that one's source.
- **The capability.** With the service built, EUICCInfo2's `uiccCapability` carries `dfLinkSupport (20)` like the other
  built capabilities; a build that holds the bits of the recorded download (`euiccinfo2_uicc_capability_bits` false) holds
  bit 20 as it holds bits 12, 13, 31 and 38.

<!-- core/src/pkg_files.c generic_df_link; core/src/pkg_secrets.c shared_codes; core/src/pkg_build.c SERVICE_DF_LINK; core/src/isdr.c capability_declared; core/src/fs.c urdos_fs_children_of, urdos_fs_share_pins -->

## Why

B: coverage row C5 whole, the package side of the file system's links (row A17, the card option O_DF_LINK). The
readings keep one file system model for both routes a package takes to the card: the card's own interpreter and the
workstation's image script made by `tools/upp2prov.py`, which reads the same package the same way.

## How it is built

`SERVICE_DF_LINK` is 1 in `core/src/pkg_build.c`, and with it the header's `dfLink` service is one the card builds.
`generic_df_link` in `core/src/pkg_files.c` makes the link with `urdos_fs_create` and the named DF as its target;
`shared_codes` in `core/src/pkg_secrets.c` calls `urdos_fs_share_pins`. The file system keeps one link per node
(`URDOS_FILE_LINK`, `URDOS_FILE_SHARES_PINS`). On the workstation, the image script has the lines `dflink` and `pinshare`
([the image script](../configuration/image-script.md)).

## How it is configured

Nothing in `urdos-build`. The profile package carries the links and the shared PINs.

## How it is operated

By a profile download or an image built from a package. The terminal selects a link like any DF, by its file identifier
or in a path, and reaches the named DF's files through it.

## What it changes on the card, and what it never touches

One node for each link and two octets of a node for each sharing directory. A link never copies a file; DELETE FILE and
the file system's deletion rules see the link as a DF without children of its own.

## Limits

A PIN searched for from a link climbs the link's own parents for global PINs, not the named DF's, which are the MF's
either way.

## Tests

`tests/test_pkg_files.c` `test_df_links` (the link's FCP items, the named DF's files and PIN template through it, a file
created beneath it, '3821' and '7821' links, a link to a link, a link in a DF, a mandated element, seven refusals and an
ADF named) and `test_shared_pins` (sharing with the USIM's ADF, pin-code-missing without it, refusals, the PIN context
past a link); `tests/test_channels.c` `test_exclusive_access` (a DF that is not shareable and its link, current on one
channel and refused under the other name on another; a link made beneath a link that names the DF it stands in);
`tests/test_isdr.c` (bit 20 in EUICCInfo2 and held in the recorded build); `tests/test_tca_cases.py` (TCA test cases
8.2.3.9 and 8.2.3.40 run offline, the steps of `tools/tca_files.py` for "DF LINK"); the mutation rows.
