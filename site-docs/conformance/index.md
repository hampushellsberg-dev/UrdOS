---
title: "Conformance"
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

# Conformance

## How coverage is kept

Every requirement the card is held to is a row of the coverage sheet, `design/coverage.tsv`: the document, its version
and clause, what it asks, where the code does it (file and line), the tests that hold it, and a status (built, in part,
open, excluded with its decision, deferred with its decision). The conformance tables of the test specifications (TS 102
230-2, TS 31.122, TS 31.124, TS 102 384, TS 103 481, SGP.23, SGP.33-1) are transcribed and held by their own tests;
`tools/check.sh` runs every table against the sheet. A deviation from a standard is a page of the
[register](../register/index.md), and a feature the card does not offer at all is a row excluded or deferred, with its
decision, on the [limitations](../limitations/index.md) pages.

## The gates

Every change passes `tools/check.sh` ([Getting started](../getting-started/index.md)). A closing run on the same tree
follows: the exit run (a profile download and eIM packages against YggdraSIM's local servers), the RSP sequences of SGP.23,
and the SGP.32 runs. Longer runs add the planted faults, each of which a test has to find, and attended sessions on the
board.

## Where the figures are

How far each entry of the register and each row of the sheet is built is on the
[implementation status](implementation-status.md) page. The coverage counts by document and the board's figures are on the
generated pages [Coverage](../reference/coverage.md) and [The Pico 2 in figures](../reference/board-figures.md).
