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

# UrdOS

UrdOS is a bare-metal, no-heap SIM operating system written in C. It is a UICC with a USIM and an ISIM, an SGP.32 IoT
eUICC with its IPAe, GlobalPlatform security domains, and a seam for a Java Card runtime. One core library runs in two
places: as a process on a workstation, a card behind a PC/SC virtual reader that unmodified tools and a modem can use,
and as the card OS on a Raspberry Pi Pico 2. It is written from the specifications, with a test bench around it.

> **Pronunciation (the other kind of IPA):**
> **YggdraSIM** `/ˈɪɡ.drə.sɪm/` (*IG-druh-sim*) ·
> **UrdOS** `/ˈʊrd.oʊ.ɛs/` (*OORD-oh-ess*) ·
> **VefrRT** `/ˈvɛv.ər.ɑːr.tiː/` (*VEV-er-ar-tee*)

The 1.0.0 card installs profiles that carry no applet; a package with one is refused whole. The Java Card runtime is a
project of its own, VefrRT, which UrdOS takes as a meson subproject and leaves off by default in this release; it is not
published yet, and CAP applets come with it in a later UrdOS release.

Nothing here is a certified product, and the only keys and identities it carries are test material.

## Documentation

The documentation is a site under `site-docs/`, built with mkdocs from `mkdocs.yml`:

    mkdocs build --strict      # or: mkdocs serve

Its centre is the register of extensions and deviations (`site-docs/register/`): one page for every behaviour that no
standard defines and every place where UrdOS departs from a standard, with its decision, the clauses it touches, how it
is built, configured and operated, its tests and its state. The other sections: getting started, operation (what the
card does from power-up on), configuration (build options, the image builder, run-time settings), limitations, eIM
integration, architecture and conformance.

The site becomes the UrdOS section of YggdraSIM's documentation site, <https://yggdrasim.1ot.com/urdos/>, with
YggdraSIM's next release, built from this repository as a git submodule of YggdraSIM. Beside it, YggdraSIM's own pages on
UrdOS show how its tools reach the card (the card backend plugin in `integrations/yggdrasim/`, the virtual reader, the
USB link to the Pico 2) and give runbooks written as YggdraSIM's commands against UrdOS.

## The image builder

`urdos-build` makes a whole card from one configuration file: the store image, the signed OS image and, for the Pico 2,
the board file. It runs on the command line, as a shell, or in a window of its own:

    tools/urdos_build.py gui card.toml

![The image builder's window after a build, with the files written and the manifest](site-docs/assets/images/urdos-build-build.png)

Every setting is a field under its name in the standards, checked against its specification as it is filled in; the file's own
text is one click away. The configuration is saved as a TOML file and
imported again for the next card. A setting the card cannot take is marked where it stands:

![The image builder with two refused settings](site-docs/assets/images/urdos-build-refused.png)

The site's page on urdos-build (`site-docs/configuration/urdos-build.md`) describes every setting.

## Your own certificates and development kit

UrdOS ships no certificates, no keys of the GSMA's test PKI and no Java Card development kit: you bring them, under their
publishers' terms, and they stay outside the checkout.

- **Certificates.** The image builder takes your CI, EUM and eUICC certificates and keys as files, on NIST P-256 and
  brainpoolP256r1, or has the card make its own key pair for the EUM to certify.
- **The SGP.26 test certificates.** `URDOS_SGP26_CERTS` names the folder, and the tests that need them run.
- **A Java Card development kit.** UrdOS 1.0.0 uses none, since it installs no applet. The applet runtime's build reads one
  you bring (`URDOS_JC_KIT`), from [Oracle's download page](https://www.oracle.com/java/technologies/javacard-downloads.html).

`site-docs/getting-started/install.md` has the downloads and `site-docs/getting-started/your-own-material.md` the steps.

## Layout

| Path | What is there |
|---|---|
| `core/include/urdos/`, `core/src/` | the card: transport, dispatch, file system, security, toolkit, OTA, GlobalPlatform, RSP, SGP.32, Java Card, store, crypto |
| `vendor/mbedtls-3.6.8/` | Mbed TLS, unchanged, under its own licence |
| `ports/host/` | `urdos-host` (the card as a process), `urdos-mkimage` (the image tool), the USB link, the flash file |
| `ports/pico2/` | the Pico 2 firmware (Pico SDK, CMake), the ISO 7816 contacts on the PIO, the boot code of OS updates |
| `ports/buspirate6/` | the Bus Pirate 6's header, kept as read; the board is not a target |
| `ports/cross/`, `cross/` | size probes and the meson cross files for the Cortex-M33 and Cortex-M3 |
| `tests/` | unit tests, script tests that drive `urdos-host`, fuzzers, replays, conformance tables, second implementations |
| `tools/` | `check.sh` (the gate), `urdos_build.py` (the image builder), `upp2prov.py`, `identity_pack.py`, `os_image.py`, `uf2.py` |
| `integrations/yggdrasim/` | UrdOS as a YggdraSIM card backend |
| `asn1/` | the ASN.1 module of the UrdOS extensions of SGP.32, for an eIM's maker |
| `design/`, `docs/` | design notes and the coverage sheet; the USB link, the OS orders, the entropy source, the Pico 2's first run |
| `site-docs/`, `mkdocs.yml` | this documentation site |
| `budget.json`, `meson.build`, `meson_options.txt` | the board's physical limits, the build, its options |

## Installing and building

Each [release](https://github.com/hampushellsberg-dev/UrdOS/releases) has the image builder, `urdos-mkimage` and `urdos-host`
for Linux, Windows and macOS. Releases are tagged by board, `pico2/v1.0.0`. To build from source instead:

You need a C11 compiler, meson 0.60 or newer, ninja and Python 3.11 or newer with `cryptography`:

    sudo apt install build-essential git python3 python3-venv
    python3 -m venv ~/urdos-venv && . ~/urdos-venv/bin/activate
    pip install meson ninja cryptography

    meson setup build/host
    meson compile -C build/host
    build/host/urdos-tests                      # the unit suite
    meson test -C build/host --print-errorlogs  # every test entry

The installation guide (`site-docs/getting-started/install.md`) has every optional dependency, what it is for and where to
get it: [pywebview](https://pywebview.flowrl.com/guide/installation.html) for the builder's window, [pySim](https://github.com/osmocom/pysim) for
profile packages, [vsmartcard](https://github.com/frankmorgner/vsmartcard) for the virtual reader, the
[Pico SDK](https://github.com/raspberrypi/pico-sdk), the SGP.26 test certificates and the
[Java Card development kit](https://www.oracle.com/java/technologies/javacard-downloads.html), which UrdOS 1.0.0 does not use.

`tools/check.sh` is the gate for every change. The site's Getting started section has the rest: the workstation card,
card images, the image builder and the Pico 2 firmware as an ELF. Writing a board is the owner's step; nothing in the
project writes to one.

## Licence

UrdOS is licensed under the GNU General Public License v3.0 or later. See `LICENSE`, `NOTICE` and `AUTHORS`. The
vendored Mbed TLS keeps its own licence.

Builds of UrdOS can be identified as such. Commercial licences, beside the GPL, are available from 1oT OÜ
(<https://1ot.com>).
