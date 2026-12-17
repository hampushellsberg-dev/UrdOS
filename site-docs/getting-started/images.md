---
title: "Card images"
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

# Card images

The card carries no profile of its own. A card image is made by the card's own code: `urdos-mkimage` runs the core's
creation functions on a provisioning script, and the script is made from a profile package. For whole cards with
identity, keys and the board file, use [urdos-build](../configuration/urdos-build.md), which runs the same pieces from
one configuration file, on the command line or in a window of its own (`tools/urdos_build.py gui card.toml`):

![The image builder's window after a build](../assets/images/urdos-build-build.png)

## By hand, from the TS.48 test profile

    LIB=/path/to/specification-library              # the specification library
    PKG="$LIB/_assets/TS.48-v7.1/eSIM_GTP_SAIP2.3/TS48 V7.0 eSIM_GTP_SAIP2.3_NoBERTLV_NoRAMRFM.rename2der"
    mkdir -p build/image
    python3 tests/saip_edit.py "$PKG" build/image/ts48-edited.der --without-os-files
    /path/to/pysim-venv/bin/python tools/upp2prov.py build/image/ts48-edited.der build/image/ts48.prov
    build/host/urdos-mkimage build/image/ts48.prov build/image/ts48.img

`saip_edit.py` takes out of a copy the files of functions this build does not have (the copy is made at test time and
never kept in the tree). `upp2prov.py` reads the package with pySim, writes the text script, refuses what it cannot carry
over exactly and names the profile elements it leaves out. Keep these files under `build/`: nothing derived from a
profile package is kept in the source tree.

## A flash file with a platform

    build/host/urdos-mkimage [--slots <n>] --flash <page>:<erase unit>:<units>[:clear] <script> <flash file> [<identity folder>]

The geometry is in octets. The Pico 2's store is `256:4096:383` (383 sectors from `0x280000`). The workstation ciphers
the pages ([UX-02](../register/ux-02-store-cipher-and-sealing.md)); `:clear` makes a store without the cipher, as the
board reads it. `--slots` sets the platform's profile slots, 2 to 64, default 16. The image's profile is slot 0,
enabled.

The identity folder holds the eUICC's key pair and certificate and the certificates it trusts
([your own certificates](your-own-material.md)).
`tools/euicc_identity.py` makes a key pair and certificate under the SGP.26 test EUM; `tools/identity_pack.py` packs the
folder with the EUM and CI certificates you name (`--eum-nist`, `--eum-brp`, `--ci`), and takes `--isd-a-keys <hex>`
([UX-03](../register/ux-03-isd-a.md)), `--fault-limit` ([UX-05](../register/ux-05-fault-count-and-termination.md)) and
`--sas`. The tests' identity is made at build time by `tools/test_identity.py`: UrdOS's own test key pair, marked as test
keys in the source, under certificates signed with the SGP.26 test EUM key from `URDOS_SGP26_CERTS`. The SGP.26 test
certificates and keys, and what is made from them (these certificates and the vector files of
`tools/vectors/sgp26_vectors.py`), are not part of the source; a build without them skips the tests that need them and
names them.

## Asking the eUICC for its EID

A terminal declares its capabilities first (TERMINAL CAPABILITY, `80 AA`), selects the ISD-R by AID with P2 `00` and
sends ES10 functions in STORE DATA (`80 E2`); the answer comes by GET RESPONSE:

    build/host/urdos-host --flash build/image/ts48-383.flash --stdin
    on
    80AA000008A906830107840101
    00A4040010A0000005591010FFFFFFFF8900000100
    00C00000xx
    80E2910006BF3E035C015A
    00C00000xx

Each `xx` is the length the card's `61 xx` gave. `BF3E035C015A` is GetEuiccDataRequest for tag `5A`, the EID. Which ES10 functions answer depends on what TERMINAL
CAPABILITY declared (tags `83` and `84`; [the eUICC's defaults](../operation/euicc-defaults.md)).
