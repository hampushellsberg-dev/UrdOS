---
title: "Architecture"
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

# Architecture

UrdOS is one core library in C11 with two ports. The core is `core/`: its C sources under `core/src` and its public headers under `core/include/urdos`. The ports
are `ports/host/` (the workstation card, `urdos-host`) and `ports/pico2/` (the board). Everything above the port is the
same code on both. `ports/cross/` holds two size probes for the cross builds; `ports/buspirate6/` is a header kept as
read, and no build uses it.
<!-- meson.build:22 c_std=c11; ports/cross/probe.c; ports/cross/tls_size.c -->

## UrdOS in one picture

```mermaid
flowchart TB
    T["Terminal: modem, PC/SC reader, test tools"]
    R["Remote servers: SM-DP+, eIM, OTA and RAS<br/>(reached through the terminal: BIP, SMS-PP)"]
    subgraph PORT["Port"]
        PH["host: urdos-host<br/>vpcd, stdin, flash file, USB link"]
        PP["pico2: ISO 7816 contacts on the PIO,<br/>USB link, flash, OLED"]
    end
    subgraph TR["Transport"]
        TRX["ATR and PPS, T=0, T=1, link frames"]
    end
    subgraph CORE["Card core"]
        DISP["Dispatcher card.c: class byte, channels,<br/>GET RESPONSE, TS 102 221 Table 10.5"]
    end
    subgraph APPS["Applications and services"]
        FS["File system<br/>USIM, ISIM"]
        SEC["Security<br/>PIN, access rules"]
        ALG["Network access<br/>AKA, Milenage, Tuak, SUCI"]
        TK["Toolkit<br/>proactive, events, timers, BIP"]
        OTA["OTA<br/>SCP80, SCP81, RFM, RAM"]
        GP["GlobalPlatform<br/>domains, SCP03, SCP11"]
        EU["eUICC<br/>ISD-R, ECASD, ES10, IPAe"]
        OSU["OS update"]
    end
    JC["Java Card runtime<br/>loader, verifier, interpreter, firewall"]
    PER["Persistence<br/>platform, slices, transactions, store"]
    CR["Crypto<br/>AES, ECC, RSA, hashes, DRBG, ML-DSA, ML-KEM<br/>vendored Mbed TLS 3.6.8"]
    T --- PORT
    R -.- T
    PORT --> TR --> CORE --> APPS
    APPS --> JC
    APPS --> PER
    JC --> PER
    APPS --> CR
    JC --> CR
    PER --> FL["NOR flash: a file, or the Pico 2's 4 MB"]
```
<!-- vendor/mbedtls-3.6.8/include/mbedtls/build_info.h:37 MBEDTLS_VERSION_STRING -->

The terminal speaks ISO/IEC 7816 to the card: T=0 or T=1 on the contacts, the vpcd protocol on the workstation, or the
frames of the USB link. A remote server never reaches the card directly. Its traffic comes through the terminal: SMS-PP
download in an ENVELOPE, or a BIP channel the card opens with a proactive command.

## How this section is read

| Page | What it covers |
|---|---|
| [Hardware](hardware.md) | the two places the card runs: the workstation card behind the virtual reader, and the Pico 2 with its contacts, flash, RAM, stack, Java Card runtime and USB link |
| [OS layers](os-layers.md) | the layers from the contact up, each with its directory and main files, and who calls whom |
| [Internals](internals.md) | the store and its format, power-cut safety, the platform items, the RAM model, random numbers, the Java Card memory, the build switches |
| [Testing](testing.md) | how the card is proven: `tools/check.sh`, the unit suite, fuzzing, the sanitizers, the replay, the planted faults, the power-cut suite, the conformance tables, the closing runs, the campaign and the board sessions |

The pages describe UrdOS as decided. What UrdOS does beyond a standard has its page in the [register of extensions and
deviations](../register/index.md); these pages link to it instead of repeating it. The image builder's keys are on
[urdos-build](../configuration/urdos-build.md). What the card does from power-up on is in [Operation](../operation/index.md).

## Rules the code keeps

- A specification table is one list in the code (an X-macro in its header) and is transcribed a second time in the
  tests, which compare the two row by row. Table 10.5 of TS 102 221 is `URDOS_INS_TABLE` and Table 10.16 is
  `URDOS_SW_BY_COMMAND`.
  <!-- core/include/urdos/ins.h:37 URDOS_INS_TABLE; core/include/urdos/sw_by_command.h:34 X(SELECT -->
- Capabilities are generated from the feature table (`core/src/features.c`), never typed.
  <!-- core/src/features.c:25 urdos_build_features -->
- The card writes the flash only through the store, one transaction per command. The store is changed only with its
  power-cut suite green on all three geometries.
- A random number is drawn only through `urdos_card_random`, inside a command. The crypto library allocates only in
  its arena; the card has no other heap.
  <!-- core/src/card.c:555 urdos_card_random; core/src/crypto_random.c:51 arena -->

## Design records

The coverage sheet `design/coverage.tsv` ([Conformance](../conformance/index.md)) says row by row what the card supports and
where in the sources, and `design/procedures/` holds the procedures of the specifications step by step. The register
([Extensions and deviations](../register/index.md)) has a page for every behaviour that no standard defines or that
departs from one.
