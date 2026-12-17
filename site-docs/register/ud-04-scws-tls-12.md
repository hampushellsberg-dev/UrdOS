---
title: "UD-04: The Smartcard Web Server's agent runs TLS 1.2 alone"
state: built
rows: [A383, A384]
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

# UD-04: The Smartcard Web Server's agent runs TLS 1.2 alone

**Kind**: deviation. **Clauses**: OMA SCWS v1.2.1 clause 12.1.1.1 and Appendix B.1 (SCWS-AC-019-M); RFC 8996.

## What it is

OMA SCWS v1.2.1 makes TLS 1.0 mandatory for the card administration agent ("SCWS-AC-019-M Support for TLS 1.0").
UrdOS's SCWS and its administration agent take TLS 1.2 alone by default; the TLS 1.0 and 1.1 code is kept and compiled
out. TS 102 484's secure channel keeps TLS 1.1.

## Why

TLS 1.0 and 1.1 excluded as deprecated (RFC 8996, GP Amendment B v1.2 Table 3-2).

## How it is built

meson option `scws_tls_legacy` (default false; `URDOS_SCWS_TLS_LEGACY`): on, 1.0 to 1.2. <!-- meson.build:53 URDOS_SCWS_TLS_LEGACY=' --> The SCWS is in no default application list; on the Pico 2 only in `URDOS_EVERY_OPTION`.

## How it is configured

Nothing in `urdos-build`.

## How it is operated

A peer that offers only TLS 1.0 or 1.1 fails the handshake.

## What it changes on the card, and what it never touches

Only the versions offered and taken.

## Limits

A RAS that speaks only TLS 1.0 cannot administer the SCWS of a default build.

## Tests

`tests/test_scws_tls.c` (`test_tls12_only`, `test_negotiation`, `test_agent_ops`).
