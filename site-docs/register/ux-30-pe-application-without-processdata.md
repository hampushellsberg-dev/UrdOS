---
title: "UX-30: An application without processData, given a processData string, answers feature-not-supported"
state: built
rows: [A315, A252]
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

# UX-30: An application without processData, given a processData string, answers feature-not-supported

**Kind**: extension (clause 8.7.3 says "should", so by the register's rule this is not a deviation). **Clauses**: TCA eUICC Profile Package: Interoperable Format v3.4.1 clause 8.7.3 (page 62) and clause 8.11 (pages 65 to 67); GP Card Specification v2.4 Annex A.1.11 (page 242), for the counterpart that does not depart.

## What it is

TCA v3.4.1 clause 8.7.3 says of the `processData` strings of an ApplicationInstance: "Data shall be sent as is to the
application for processing. ... If the application does not implement the "processData" method, the whole PE should be
discarded." The card does not discard the PE. An instance whose class implements neither `org.globalplatform.Personalization`
nor `org.globalplatform.Application` (the two interfaces that carry `processData`), given a processData string, makes the
card answer the element's status feature-not-supported (10) of clause 8.11, and the instance stays made.

What follows from the status is clause 8.11's own rule for feature-not-supported:

- If the PE-Application is mandated in its header, the status is an error status and the installation of the profile
  aborts (clause 8.11, "feature-not-supported": "this status is an error status, and the processing of the Profile shall be
  aborted").
- If it is not mandated, the status is a warning in the eUICC response and the installation of the profile continues. The
  rest of that PE-Application element is passed over: the instances listed after the one concerned are not made, and the
  instance concerned keeps what was made of it.

The clause says "should", and the card takes a status of clause 8.11 in place of dropping the element. A PE is not undone
piecemeal: a profile whose installation aborts is removed whole, as for every other PE.

STORE DATA to an application with neither interface is not a departure: INSTALL [for personalization] answers `69 85`
for it ([UX-28](ux-28-applet-scaffolding.md); GP Card Specification v2.4 Annex A.1.11).
<!-- core/src/pkg_app.c:782 URDOS_APPLET_PROCESS_NONE; core/include/urdos/applet_rt.h:372 URDOS_APPLET_PROCESS_NONE -->

## Why

Taken as recommended: an element whose application cannot take its string gets the status of clause 8.11 that says a
feature of the element is not supported, so that a profile that does not mandate the element installs, with a warning and
the rest of the element passed over, and a profile that does is refused with a status its SM-DP+ can read. The
alternative, kept as a change of one branch, is bad-values with the installation always aborted: in `core/src/pkg_app.c`
`instance_process`, the branch for `URDOS_APPLET_PROCESS_NONE`.

## How it is built

`instance_process` in `core/src/pkg_app.c` gives each processData string whole to the applet runtime through
`urdos_applet_rt_process_data` (`core/include/urdos/applet_rt.h`), which answers `URDOS_APPLET_PROCESS_NONE` when the
instance implements neither interface. `instance_process`
then calls `urdos_pkg_answer` with `URDOS_PE_FEATURE_NOT_SUPPORTED`, which reads the cell of clause 8.11's table for the
element: a warning and the rest of the element passed over when the element is not mandated, the installation given up
when it is. <!-- core/src/pkg_app.c:753 instance_process --> <!-- core/src/pkg_install.c:272 urdos_pkg_answer -->

## How it is configured

Nothing in `urdos-build`. The mandated flag is the PE-Application header's, in the profile package.

## How it is operated

A profile package carries the strings; the card answers in the eUICC response of the download. The SM-DP+ reads the
status of the element: 10 as a warning (the profile installed) or as the error that ends the installation.

## What it changes on the card, and what it never touches

A not mandated element: the instance stays made, the later instances of the element are not made, and the response
carries the warning. A mandated element: the installation aborts and the profile is removed whole. It never touches the
instance of another PE, the enabled profile's applets, or any application that implements either interface.

## Limits

The status is the card's reading of "should be discarded", not the clause's action; a SM-DP+ that expects the element to
vanish from the profile finds the instance made. The instances after the one concerned are passed over, and
that is visible only in the response and the registry.

## Tests

The applet runtime's answer is held by its own suites (`subprojects/urdos-rt`): the interface gives
`URDOS_APPLET_PROCESS_NONE` for an instance that implements neither interface and has UrdOS answer a processData string
of a profile package's ApplicationInstance with feature-not-supported (10), the element passed over; its test hands an
ApplicationInstance string to the applet whole. The STORE DATA counterpart, `69 85` for an applet with neither
interface, is held there too. The profile package's side of the download, the cell of
clause 8.11's table that `urdos_pkg_answer` reads for an element mandated or not, is held by `tests/test_pkg_frame.c`
and `tests/test_package_install.py` with the other statuses of clause 8.11.
