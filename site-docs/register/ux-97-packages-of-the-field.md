---
title: "UX-97: What the card takes of a profile package beyond the format's rules"
state: built
rows: []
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

# UX-97: What the card takes of a profile package beyond the format's rules

**Kind**: deviation (four rules of the package format read more widely).
**Clauses**: TCA eUICC Profile Package v3.4.1 clauses 8.2.1, 8.4.2, 8.6.3, 8.7.3 and 8.11; TS 102 225 v18.0.0 clause 5.1.2.

## What it is

Operators' packages break the format in small ways that other cards pass over. UrdOS installs every package that has no
application element, and takes these four forms:

- **javacard among the mandatory services.** Clause 8.2.1 ends the installation for a service the card lacks. Packages
  name javacard whether they carry an application or not, so the header's entry is read over. The first PE-Application
  ends the installation with runtime-not-supported, mandated or not. Every other service the card lacks ends it in the
  header, as the clause has it.
- **The MNO-SD that names itself.** Clause 8.7.3: "For the MNO-SD instance, no value shall be provided" for
  extraditeSecurityDomainAID. Its own AID says what is so without it, and is taken. Another AID is invalid-parameter.
- **Bit 1 of mappingOptions.** It is RFU since version 2 of the format; version 1.0.1 gave it the meaning "Key K, (T)OPc
  and all but SQN parameters", which a mapping always shares. It is read over. Bits 4 to 8 are bad-values.
- **A triple DES key the card has no use for.** Clause 8.6.3 has the installation aborted for a key that is not
  supported. A key of type '80' or '82' to '84' with 16 or 24 octets that is no key of the card's is left out instead: a
  bundle with equal keys (single DES), a key encryption key of SCP81's sets, a key of SCP02's versions '20' to '2F' or of
  SCP03's. The other keys of the domain are kept. A DES key of another length is bad-values, and an AES, RSA or ECC key
  the card does not support ends the installation.
<!-- core/src/pkg_install.c header_list --> <!-- core/src/pkg_sd.c instance_ends, key_ends --> <!-- core/src/pkg_secrets.c urdos_pkg_aka_ends -->

## Why

The packages of the field are what the card has to install. Each form leaves no doubt about what the operator meant, and
none of them gives anyone a right the package does not give.

## How it is built

In the package interpreter alone (`core/src/pkg_install.c`, `core/src/pkg_sd.c`, `core/src/pkg_secrets.c`). PUT KEY, the key
store and the secured packets keep their own checks: a DES key they refuse is refused there.

## How it is configured

Nothing is configured.

## How it is operated

By a profile download, or by the image tool, which installs a package through the same code.

## What it changes on the card, and what it never touches

A key that is left out is not on the card and nothing uses it: a message secured with it is refused as one with an
unknown key. The EUICCResponse says nothing of it.

## Limits

An operator who means to use a key that was left out learns it from the card's refusal of the first message, not from
the installation.

## Tests

`tests/test_pkg_t20.c` (javacard without and with an application element), `tests/test_pkg_frame.c` `test_services`,
`tests/test_pkg_sd.c` (`test_domain_parameters`; the DES keys left out, the lengths refused), `tests/test_pkg_files.c`
`test_package_aka_mapping`, `tests/test_package_install.py`. The converter of the workstation (`tools/upp2prov.py`) takes
the same forms, held to the card's image line by line: `tests/test_upp_sd.py`, `tests/test_upp_aka.py`. By RSP:
`tests/test_rsp_triple_des.py`. `tests/test_upp_rfm.py`: a packet under a key that was left out changes nothing.
