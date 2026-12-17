---
title: "Getting started"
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

# Installation

There are two ways: download the programs of a release, or build from source.

## Download

Every [release](https://github.com/hampushellsberg-dev/UrdOS/releases) has one archive for each system:

| System | File |
|---|---|
| Linux, x86-64, glibc 2.35 or newer (Ubuntu 22.04) | `urdos-<version>-linux-x86_64.tar.gz` |
| Windows 10 and 11, x86-64 | `urdos-<version>-windows-x86_64.zip` |
| macOS 15, Apple silicon | `urdos-<version>-macos-arm64.tar.gz` |

In each: `urdos-build`, the image builder, which opens in your browser when it is started without arguments and needs nothing
installed; `urdos-mkimage`; and `urdos-host`, the card on your computer. They are not signed by a certificate the system
knows. Windows shows "Windows protected your PC" at the first start: choose More info, then Run anyway. macOS blocks them until

    xattr -dr com.apple.quarantine urdos-<version>-macos-arm64

On Windows a board is named by its port (`urdos-host --link COM3`), `--serve-link` is not there, and the private keys the
builder writes are protected by the folder they are in, not by a mode of their own: keep them in your user folder.

## Build from source

From an empty machine to a card that answers. The commands are for Ubuntu and Debian; another Linux has the same packages
under its own names. macOS takes the same steps with Apple's command line tools (`xcode-select --install`) and Python from
[python.org](https://www.python.org/downloads/); Windows builds the programs and the unit suite with
[MinGW-w64's GCC](https://www.mingw-w64.org/downloads/) as `CC`. The first step is enough for the card on the workstation and for the image builder; each later one
adds something, and can be left out.

| Step | What it gives | Needs |
|---|---|---|
| [1. The card](#1-the-card) | `urdos-host`, `urdos-mkimage`, the unit tests, the builder on the command line | a C compiler, meson, ninja, Python, `cryptography` |
| [2. The builder's window](#2-the-image-builders-window) | `urdos_build.py gui` in a window | pywebview |
| [3. Profile packages](#3-profile-packages-pysim) | a card that starts with a profile of yours, more tests | pySim |
| [4. A PC/SC reader](#4-the-card-in-a-pcsc-reader) | the card in a virtual reader | `vsmartcard-vpcd` |
| [5. The Pico 2](#5-the-pico-2) | the board's firmware | the Arm toolchain, picolibc, the Pico SDK |
| [6. Certificates](#6-certificates) | a card a server trusts, more tests | SGP.26, or a chain of yours |
| [7. The Java Card kit](#7-the-java-card-development-kit) | nothing in UrdOS 1.0.0 | a kit from Oracle |

## 1. The card

    sudo apt install build-essential git python3 python3-venv
    git clone https://github.com/hampushellsberg-dev/UrdOS.git
    cd UrdOS
    python3 -m venv ~/urdos-venv
    . ~/urdos-venv/bin/activate
    pip install meson ninja cryptography

    meson setup build/host
    meson compile -C build/host
    meson test -C build/host --print-errorlogs

Activate the environment before `meson setup`: the build keeps the `python3` it finds then. Tests whose material is not
there are reported as skipped, which is no failure. Mbed TLS is in the source (`vendor/`), so nothing else is fetched.
The tests that run the card's pre-shared-key TLS against Python need Python 3.13. On macOS the live TLS tests need OpenSSL
itself (`brew install openssl@3`, with its `bin` folder first on the `PATH`): the `openssl` that comes with the system is
LibreSSL, and they skip with it.

| Dependency | Version | From |
|---|---|---|
| A C11 compiler | GCC; built with 15.2 | your distribution |
| [meson](https://mesonbuild.com/Getting-meson.html) | 0.60 or newer; built with 1.7.0 | `pip` |
| [ninja](https://ninja-build.org/) | built with 1.12.1 | `pip` |
| Python | 3.11 or newer; built with 3.13 | your distribution |
| [cryptography](https://cryptography.io/) | built with 46.0.4 | `pip` |

## 2. The image builder's window

    pip install "pywebview[qt]"
    tools/urdos_build.py gui

Without [pywebview](https://pywebview.flowrl.com/guide/installation.html) the builder prints an address to open in a browser, and
does the same there. [urdos-build](../configuration/urdos-build.md) describes it.

## 3. Profile packages: pySim

A card that starts with a profile package, and the tests that read one, need [pySim](https://github.com/osmocom/pysim):

    sudo apt install libpcsclite-dev swig
    pip install pyscard "asn1tools @ git+https://github.com/hampushellsberg-dev/asn1tools-loop-fix.git@2a06a6dc92856d5bc0757acd5f0701cf050099dc"
    pip install "pySim @ git+https://github.com/osmocom/pysim"

Install asn1tools from that address first: pySim reads ASN.1 with [asn1tools](https://github.com/eerimoq/asn1tools), whose published version
takes minutes and gigabytes for some of the modules read here. [This copy](https://github.com/hampushellsberg-dev/asn1tools-loop-fix) takes
a fraction of a second.

Run `meson setup --wipe build/host` when the build was set up without it.

## 4. The card in a PC/SC reader

    sudo apt install pcscd vsmartcard-vpcd

[vsmartcard](https://frankmorgner.github.io/vsmartcard/virtualsmartcard/README.html) puts a virtual reader into the PC/SC service.
Installing it restarts that service, under any reader in use. [The workstation card](workstation-card.md) has the rest.

## 5. The Pico 2

    sudo apt install cmake gcc-arm-none-eabi picolibc-arm-none-eabi
    git clone --branch 2.3.1 --recurse-submodules https://github.com/raspberrypi/pico-sdk ~/pico-sdk
    export PICO_SDK_PATH=~/pico-sdk

| Dependency | Version | From |
|---|---|---|
| GCC for `arm-none-eabi` | built with 14.2.1 | your distribution |
| [picolibc](https://github.com/picolibc/picolibc) | built with 1.8.10 | your distribution |
| [Pico SDK](https://github.com/raspberrypi/pico-sdk) | built with 2.3.1 | its repository |

`picotool` is not needed and not used. [The Pico 2](pico2.md) has the build; writing the board is its owner's step.

## 6. Certificates

The GSMA publishes the [SGP.26 test certificates](https://www.gsma.com/solutions-and-impact/technologies/esim/gsma_resources/sgp-26-v3-0-1/)
with their files; the Osmocom project keeps [a list of the versions and their archives](https://euicc-manual.osmocom.org/docs/diy/testing/).
UrdOS reads the layout of version 3, with a folder for each variant. After unpacking:

    export URDOS_SGP26_CERTS=/path/to/SGP.26_test_Certs      # the folder that holds "Valid Test Cases"

[Your own certificates and development kit](your-own-material.md) has the files that are read, and how to make a card with
a chain of your own.

## 7. The Java Card development kit

**Skip this for UrdOS 1.0.0**: it installs no applet and reads no kit. The kit is for the build of VefrRT, the applet
runtime that a later UrdOS release takes, when applets made by the kit's converter are to run on the card.

1. Install a JDK: `sudo apt install default-jdk-headless`, or one from [openjdk.org](https://openjdk.org/install/). The release
   notes of the kit name the versions it was tested with.
2. Open [Java Card Downloads](https://www.oracle.com/java/technologies/javacard-downloads.html) at Oracle, read the licence, and
   download **Java Card Development Kit Tools**. The Simulator and the Eclipse plug-in are not needed.
3. Unpack it outside the checkout. Oracle's [user guide of the Tools](https://docs.oracle.com/en/java/javacard/3.2/jctug/index.html)
   has the steps for each system.
4. Name its folder for the runtime's build:

        export URDOS_JC_TABLES=kit
        export URDOS_JC_KIT=/path/to/the/unpacked/kit

Download it yourself, from Oracle: UrdOS neither carries nor fetches any part of it, and the licence is between Oracle and
you. [The kit in the build](your-own-material.md#the-java-card-development-kit) says what is read from it.

## Is it working?

    build/host/urdos-tests
    tools/urdos_build.py check docs/urdos-build.example.toml

The first ends with no failure. The second lists the files the example names and you have not supplied yet, which shows
that the builder runs. Next: [the workstation card](workstation-card.md), or a card of your own in
[the image builder](../configuration/urdos-build.md).
