---
title: "Build options"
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

# Build options

A setting made at build time is fixed in the binary. UrdOS has two builds that take such settings: the meson build,
which makes the workstation card, the image tools and the tests and, cross-compiled, the core for each MCU, and the
Pico 2 firmware, which is a CMake build on the Pico SDK that links the core of the meson cross build. This page says
what the options do together. The meson options are listed one by one on [meson options](../reference/meson-options.md)
and the Pico 2's switches on [Ports](ports.md).

## Where to give an option

    meson setup build/host -Dipae=true
    meson configure build/host -Dipae=false

An option is read at `meson setup` and can be changed later with `meson configure`, which rebuilds what depends on it.
Each build lives in its own folder: `build/host` for the workstation, `build/m33` and `build/m3` for the cross builds,
`build/pico2` for the firmware. Nothing is set by an environment variable except where the page [Configuration](index.md)
says so.

<!-- meson.build:22 default_options: ['c_std=c11', 'warning_level=3', 'werror=true', 'buildtype=debugoptimized'] the project's defaults; tools/check.sh:617 [ -d build/m3 ] || meson setup build/m3 --cross-file cross/cortex-m3.ini; tools/check.sh:621 [ -d build/m33 ] || meson setup build/m33 --cross-file cross/cortex-m33.ini -->

The project's own defaults are C11, warning level 3, warnings as errors and `debugoptimized`. The two cross files
(`cross/cortex-m33.ini`, `cross/cortex-m3.ini`) set `minsize`, the CPU, picolibc and the link addresses of the probe.

<!-- cross/cortex-m33.ini:29 buildtype = 'minsize'; cross/cortex-m3.ini:27 buildtype = 'minsize' -->

## The options

| Option | Default | What it changes |
|---|---|---|
| `ipae` | true | the workstation card lists the IPAe with its ESipa client as a toolkit application; the ISD-R declares `ipaeSupported` and answers IpaeActivationRequest with ok. A build with `bip_echo` is made with `-Dipae=false`. |
| `bip_echo` | false | the workstation card lists the BIP echo test application, which opens a TCP channel through the terminal, in the place of the IPAe. Not given together with `ipae`. |
| `elf_upgrade` | false | GP Amendment H v1.1 ELF Upgrade in a cross build. The code is always in the workstation's builds. Every default build leaves it out. |
| `euiccinfo2_uicc_capability_bits` | true | five `uiccCapability` bits in EUICCInfo2 (EAP client, IoT Minimal Profile, SSIM EAP-AKA', mbmsAuthen-usim, dfLinkSupport), each where the build has it. Off, EUICCInfo2 does not declare them, as the card of the recorded download did. |
| `euiccinfo2_more_claims` | true | further EUICCInfo2 declarations: the GBA, eAKA, SUCI NSWO and NID capabilities the build has, globalplatformVersion 2.4.0, the rspCapability of what is built, treProperties isDiscrete, the fallback flags and ecallSupported. Off, EUICCInfo2 does not declare them, as the card of the recorded download did. |
| `scws_tls_legacy` | false | TLS 1.0 and 1.1 for the Smartcard Web Server and its administration agent. Off, TLS 1.2 alone. |
| `masking` | true | first-order masks, drawn in each command, for the long-term AES keys (K and OPc in Milenage and Tuak, SCP80, SCP03, the DEKs and the others of [UX-35](../register/ux-35-masked-aes-and-keccak.md)). Off, they run unmasked. The Pico 2's CMake switch `URDOS_MASKING` has to match it. |
| `suci_hybrid` | auto | the hybrid SUCI scheme `0xC`. `true` is on, `false` is off, `auto` is on for the workstation and off for cross builds. |
| `urdos_spec_library` | empty | where the tests find specification documents and the TS.48 test profile. Empty, each test takes the environment variable `URDOS_SPEC_LIBRARY` of its run; a test that needs the library and finds neither skips itself and names both. |
| `urdos_package_samples` | empty | more profile package files for the package tests. Empty, the tests take the environment variable `URDOS_PACKAGE_SAMPLES`; neither is no error. |
| `applet_runtime` | false | the applet runtime behind `core/include/urdos/applet_rt.h`; false puts the stub `core/src/applet_rt_none.c` there ([UD-24](../register/ud-24-build-without-applet-runtime.md)). See [The applet runtime](#the-applet-runtime). |
| `cattp_retries` | 3 | the BIP agent's maximum of CAT_TP retries, 1 to 255: a SYN, NUL or data PDU is sent again this many times before the link is reset with reason `05` ([UX-52](../register/ux-52-cattp-retries-setting.md)). |
| `bench_power` | false | the power bench command, a report of the supply the board sees and a load on demand, for a bench of the Pico 2 on the reader's VCC alone ([UX-57](../register/ux-57-power-bench-command.md)). Never on in a release build. |
| `scws_local`, `usat_interpreter`, `ecat` | true | the SCWS local server, the USAT Interpreter and the eCAT client in `urdos-host`: the port gives each its RAM (and lists the interpreter and its receiver), `urdos-mkimage` takes a script line `application` that names it, and its tests run. Off, none of these: the application refuses to start and the script is refused. The Pico 2's CMake switches `URDOS_SCWS_LOCAL`, `URDOS_USAT_INTERPRETER` and `URDOS_ECAT` are off in the release ([UX-66](../register/ux-66-optional-applications-off-in-the-release.md)). |
| `applet_rt_work` | 114688 | the octets of the applet runtime's work room, at least 36864 (meson stops below). Read only when the runtime is the subproject `subprojects/urdos-rt`. See [The applet runtime](#the-applet-runtime). |
| `applet_rt_rest` | 65536 | the octets of the rest of the applet runtime's static RAM. Read only when the runtime is the subproject. |

<!-- The default of `ipae`: meson_options.txt:23 option('ipae'; meson_options.txt:25 option('bip_echo'; meson_options.txt:27 option('elf_upgrade'; meson_options.txt:29 option('euiccinfo2_uicc_capability_bits'; meson_options.txt:31 option('euiccinfo2_more_claims'; meson_options.txt:33 option('scws_tls_legacy'; meson_options.txt:35 option('suci_hybrid'; meson_options.txt:37 option('masking'; meson_options.txt:19 option('urdos_spec_library'; meson_options.txt:21 option('urdos_package_samples'; meson_options.txt:39 option('applet_runtime'; meson_options.txt:41 option('cattp_retries'; meson_options.txt:43 option('bench_power'; meson_options.txt:47 option('applet_rt_work'; meson_options.txt:49 option('applet_rt_rest' -->

## What each option does in the build

An option reaches the code as a C define. The project passes these to every C file of the build:

| Define | From | Value |
|---|---|---|
| `URDOS_EUICCINFO2_UICC_CAPABILITY_BITS` | `euiccinfo2_uicc_capability_bits` | 1 or 0 |
| `URDOS_ELF_UPGRADE` | `elf_upgrade` | 1 or 0 |
| `URDOS_HAS_ELF_UPGRADE` | `elf_upgrade` and the kind of build | 1 when the option is on or the build is not a cross build, else 0 |
| `URDOS_EUICCINFO2_MORE_CLAIMS` | `euiccinfo2_more_claims` | 1 or 0 |
| `URDOS_CRYPTO_MASKING` | `masking` | 1 or 0 |
| `URDOS_SCWS_TLS_LEGACY` | `scws_tls_legacy` | 1 or 0 |
| `URDOS_HAS_SUCI_HYBRID` | `suci_hybrid` and the kind of build | 1 for `true`, or for `auto` outside a cross build, else 0 |
| `URDOS_BIP_CATTP_RETRIES` | `cattp_retries` | its value, 1 to 255 |
| `URDOS_BENCH_POWER` | `bench_power` | 1 or 0 |
| `URDOS_HAS_SCWS_LOCAL`, `URDOS_HAS_USAT_INTERPRETER`, `URDOS_HAS_ECAT` | `scws_local`, `usat_interpreter`, `ecat` | 1 or 0 |

<!-- meson.build:39 urdos_c_args += '-DURDOS_EUICCINFO2_UICC_CAPABILITY_BITS=; meson.build:41 urdos_c_args += '-DURDOS_ELF_UPGRADE=; meson.build:44 urdos_c_args += '-DURDOS_HAS_ELF_UPGRADE=; meson.build:47 urdos_c_args += '-DURDOS_EUICCINFO2_MORE_CLAIMS=; meson.build:50 urdos_c_args += '-DURDOS_CRYPTO_MASKING=; meson.build:53 urdos_c_args += '-DURDOS_SCWS_TLS_LEGACY=; meson.build:56 urdos_c_args += '-DURDOS_HAS_SUCI_HYBRID=; meson.build:64 urdos_c_args += '-DURDOS_BIP_CATTP_RETRIES=; meson.build:311 add_project_arguments(urdos_c_args, language: 'c') -->

`ipae` and `bip_echo` set `URDOS_IPAE` and `URDOS_BIP_ECHO` (1 or 0) for `urdos-host` and
`urdos-host-hybrid` (a second `urdos-host` that only the tests run), and nothing else. The two options each give `urdos-host` its own list of toolkit applications, so meson stops
with an error when both are on. The echo's source is added to `urdos-host` only with `bip_echo`; the test programs always have it.

<!-- meson.build:501 c_args: ['-DURDOS_BIP_ECHO=' + (bip_echo ? '1' : '0'); meson.build:493 error('the options bip_echo and ipae each give urdos-host its list of toolkit applications: choose one'); meson.build:505 host_src += 'ports/host/echo.c'; meson.build:488 in the test program always; meson.build:522 urdos-host-hybrid -->

`bench_power` adds `core/src/bench_power.c` to the card's library and `ports/host/bench.c` to `urdos-host`, whose option
`--bench` then sets the model of a board the workstation answers with. The test program compiles the bench's logic in
every build and runs it through the card only with the option. The Pico 2's build has the same option, `URDOS_BENCH_POWER`,
and stops when it differs from its cross build's, or when the OS update is on: the bench's scratch area lies in the second
firmware slot.

<!-- meson.build:66 bench_power = get_option('bench_power'); meson.build:69 urdos_c_args += '-DURDOS_BENCH_POWER='; meson.build:352 core_src += files('core/src/bench_power.c'); meson.build:510 host_src += 'ports/host/bench.c'; meson.build:628 bench_power ? [] : files('core/src/bench_power.c'); ports/pico2/CMakeLists.txt option(URDOS_BENCH_POWER -->

Two builds are not options but follow from how meson is called:

- With `-Db_sanitize=...` the crypto library allocates from the C library, where an overrun and a leak can be seen. In every
  other build it allocates from the card's fixed arena in `core/src/crypto_random.c`. The define is
  `URDOS_CRYPTO_LIBC_HEAP`.
- A cross build adds `urdos-tls-size.elf` and `urdos-probe.elf` and no host program. The M33 probe takes the Pico 2's
  constants and the define `URDOS_BOARD`; the M3 probe is reported only, because its RAM overflows (`budget.json`).

<!-- meson.build:358 crypto_args += ['-DURDOS_CRYPTO_LIBC_HEAP']; meson.build:476 executable('urdos-tls-size.elf'; meson.build:474 c_args: ['-DURDOS_BOARD']; meson.build:487 the SAM3S4B is report_only in budget.json -->

## The applet runtime

`applet_runtime` (off by default) puts the applet runtime behind `core/include/urdos/applet_rt.h`; off, the stub
`core/src/applet_rt_none.c` stands there ([UD-24](../register/ud-24-build-without-applet-runtime.md)). The runtime is a
meson subproject in `subprojects/urdos-rt`, a folder that holds a `meson.build`. Exactly one implementation is linked. With the option on, meson stops when `subprojects/urdos-rt` is not in the tree or
is there without its `meson.build`.

UrdOS ships no Java Card development kit, and no file or table made from one. Whoever builds UrdOS brings their own kit,
under that kit's licence, and the build pulls it in: the build setting `URDOS_JC_TABLES` set to `kit` reads the nine
resident packages' tables from the export files of the kit in the folder `URDOS_JC_KIT`, and `compat` reads ready tables
of the same format from the folder `URDOS_COMPAT_TABLES`. The default, `urdos`, and a build with `applet_runtime` off
read no kit ([UD-25](../register/ud-25-own-numbering-of-the-resident-api.md)).

Meson keeps a subproject inside its folder and gives it none of the project's own arguments. Before it calls the
subproject, UrdOS declares two dependencies for it by name:

| Dependency | What it gives |
|---|---|
| `urdos-seam` | the include folders of UrdOS (`core/include`, and `core/src` for `internal.h`) and of the crypto library, with the C arguments of UrdOS's own files: the defines of the options above, the warnings, the crypto library's configuration; and, for the runtime alone, `URDOS_APPLET_RT_WORK` and `URDOS_APPLET_RT_REST`, the values of `applet_rt_work` and `applet_rt_rest`, which UrdOS's own files do not get. Nothing to link: the runtime's calls into UrdOS are resolved where the card is linked, and they are the rows of `URDOS_APPLET_RT_CALLS`. |
| `urdos-test` | in the workstation's build only: `urdos-seam` with the folders `tests/` and `ports/host/`, and a library that holds the card fixture of `tests/support.h`, the flash model, the counters of `tests/check.h` and UrdOS without a runtime. |

The subproject is built with C11, warning level 3 and warnings as errors, and gives back one variable, `urdos_rt_lib`: a
static library that holds the whole runtime. Its objects go whole into the card's library `urdos-core`, so `urdos-host`,
the tests, the cross probes and the Pico 2 firmware (which links `build/m33/liburdos-core.a`) link the runtime with the
card. The subproject registers its own tests with meson's `test()`, built against `urdos-test`, in the workstation's
build only; `meson test` runs them with UrdOS's, named `urdos-rt / <name>`. A test program of the subproject gives only
its `main()`. The size report of the cross build counts the runtime's objects in a line of their own.

The subproject may bring its part of the gate in `subprojects/urdos-rt/check.sh`, which `tools/check.sh` reads when it
is there. It defines two shell functions, and `tools/check.sh` runs both
as reports, which print a line on a status other than 0 and never stop the gate: `rt_ram`, on the runtime's static
library in the Pico 2's cross build `build/m33` with `NM` and `SIZE` set to the cross tools, after that build's size
report; and `rt_stack`, after each Pico 2 firmware's stack gate, on the same command without `--gate`, written to
`build/<folder>-rtstack.log`, whose added items (each from `main`) are printed. `URDOS_APPLET_RT_WORK` and
`URDOS_APPLET_RT_REST` are not set in the gate's environment; `rt_ram` holds a work room's figures only when both are.
Without the file, the two do nothing more than run what they are given.

<!-- tools/check.sh rt_stack() { "$@"; } rt_ram() { :; } . subprojects/urdos-rt/check.sh; unset URDOS_APPLET_RT_WORK URDOS_APPLET_RT_REST; RT RAM (report only); RT STACK (report only) -->

`tools/applet_rt_seam.py` holds the seam: every file under `subprojects/urdos-rt` is the runtime's; no file of UrdOS
includes one of its headers or names a function it defines; what the runtime's library calls of UrdOS's libraries and
of the crypto library, read from the compiled library, is the table, and every row of the table is one of its calls;
the card's library defines each function of the header once. Its flags are `--runtime-lib`, `--urdos-lib` (once per
library of UrdOS), `--card-lib` and `--partial`: with `--partial`, the mode of a runtime built package by package, a
row the runtime does not use yet is reported and does not fail. The test "applet runtime seam" holds the whole runtime,
without `--partial`.

<!-- meson.build:333 fs.is_file('subprojects/urdos-rt/meson.build'); meson.build:454 meson.override_dependency('urdos-seam', rt_seam); meson.build:460 meson.override_dependency('urdos-test'; meson.build:453 rt = subproject('urdos-rt', default_options: ['c_std=c11', 'warning_level=3', 'werror=true']); meson.build:455 core = static_library('urdos-core', link_whole: [core_base, rt_lib]; tools/size_report.py:195 of it the applet runtime; tests/test_rt_subproject.py -->

## The toolchain

The toolchain that makes what applet code needs before it reaches the card (the table writer, the stub writer, the
converter and the programs of their tests) is C11 programs built by the meson build for the workstation. It has no
option of its own: it is built in a workstation build whose applet runtime is the subproject `subprojects/urdos-rt`,
whose shared model of the toolchain (`urt/urt_tool.h`, and the table of the instruction set `urt/urt_opcodes.inc` with
the functions of `urt/urt_opcode.h`) it builds against. A cross build never builds it, and neither does a build with
`applet_runtime` off. Its files hold the project's C11, warning level 3, warnings and warnings as errors, and the
build's sanitizers, as UrdOS's own files do.

Its place is the folder `toolchain/`. `toolchain/meson.build` reads the folder at setup with `tools/toolchain_scan.py`,
so a package joins by its folder alone and nothing lists it by hand:

| In the folder | What the build makes of it |
|---|---|
| `toolchain/<ID>/` | a package: every `.c` in it and its sub-folders is compiled into one static library of the toolchain, `urdos-tool`, and every `.o` (a package kept as its objects) is put into that library as it is |
| `toolchain/<ID>/.../main_<NAME>.c` (or `.o`) | a program named `<NAME>`, built in the build's folder `toolchain/`, linking `urdos-tool` and the runtime's library |
| `toolchain/tests/<ID>/`, `toolchain/tests/<ID>-unit/` | a package's tests: every `test_<NAME>.c` is one test program, the folder's other `.c` files are linked into each; registered as `<folder>.<NAME>` in the suite `toolchain` |

Every file of the toolchain and its tests is compiled with `URT_HAS_<SYM>` defined for each package present (`<SYM>`
the id in upper case, `-` as `_`), the form the runtime's test bench uses for a package's names. A test program links
`urdos-tool`, the runtime's library, the bench with its stand-ins and `urdos-test`, as the runtime's package tests do,
and prints the bench's count of checks. It runs in a working folder of its own (`toolchain/work/<folder>.<NAME>` of the
build) with `URDOS_TOOL_BIN` (the programs' folder), `URDOS_TOOL_SRC` (`toolchain/`) and `URDOS_TOOL_TESTS` (its own
test folder) set. With no package and no test folder there, the build says "toolchain: no package" and compiles nothing
of the folder.

<!-- meson.build:1169 if rt_kind == 'subproject' and fs.is_file('toolchain/meson.build'); toolchain/meson.build:44 tool_scan = run_command(python, files('../tools/toolchain_scan.py'), meson.current_source_dir(),; toolchain/meson.build:64 tool_args += '-DURT_HAS_' + f[2] + '=1'; toolchain/meson.build:85 message('toolchain: no package'); toolchain/meson.build:97 tool_lib = static_library('urdos-tool', tool_src, objects: tool_obj, include_directories: tool_inc,; toolchain/meson.build:107 tool_programs += executable(name, files(path), include_directories: tool_inc, c_args: tool_args,; toolchain/meson.build:126 test(key, exe, suite: 'toolchain', timeout: 300, depends: tool_programs,; tools/toolchain_scan.py --self-test -->

## What an option changes on the card

| Option | On the card | Where it is described |
|---|---|---|
| `ipae` | the IPAe, the USAT Interpreter, SCP81 and the BIP agent are the card's applications. With it off, the build has no IPAe and the others remain. | [IPAe timers, UX-04](../register/ux-04-ipae-timers.md), [UX-17](../register/ux-17-ipae-default-and-toolkit-session.md) |
| `bip_echo` | the echo test application and SCP81. | the toolkit session, [Operation](../operation/toolkit-session.md) |
| `elf_upgrade` | MANAGE ELF UPGRADE (INS `EA`) is answered. Off, `6D00`, and the Card Capability Information has no tag `89`. | [UX-09](../register/ux-09-elf-upgrade.md) |
| `scws_tls_legacy` | the SCWS accepts TLS 1.0 and 1.1 in addition to 1.2. | [UD-04](../register/ud-04-scws-tls-12.md) |
| `suci_hybrid` | the SUCI scheme `0xC` is offered. | [UX-14](../register/ux-14-hybrid-suci.md) |
| `euiccinfo2_uicc_capability_bits`, `euiccinfo2_more_claims` | EUICCInfo2 declares more. | [The eUICC's defaults](../operation/euicc-defaults.md) |
| `bench_power` | the class `BE` with INS `BE` and P1 `B5` is answered: a report of VSYS, C1 and the board's resets, and a load. Off, `6E00`. | [UX-57](../register/ux-57-power-bench-command.md) |
| `scws_local`, `usat_interpreter`, `ecat` | the SCWS local server opens its channel in UICC server mode after a TERMINAL PROFILE; the USAT Interpreter takes the TARs `B2 00 00` to `B2 00 FF` and publishes its menu entries and events; the eCAT client answers the Profile Container events and takes the Envelope Containers. Off, none of them: a packet to those TARs finds no receiver, an Envelope Container is answered `6A81`. The SCWS's remote administration over SCP81 is in every build. | [UX-66](../register/ux-66-optional-applications-off-in-the-release.md), [UX-56](../register/ux-56-usat-interpreter-in-the-toolkit-runtime.md) |

<!-- ports/host/main.c:683 host_applications[], the IPAe under URDOS_IPAE; ports/host/main.c:841 urdos_toolkit_applications = host_echo_applications;; ports/host/main.c:837 urdos_toolkit_applications = host_applications; -->

## The IPAe in the default build

The IPAe is in every default build, the Pico 2 firmware and `urdos-host` alike, and the ISD-R declares `ipaeSupported`.
It is inactive for a card session whose terminal declares IPAd support. The BIP agent is in the default lists of both
ports beside it and SCP81's application, and `urdos-host` lists the USAT Interpreter after the IPAe. `-Dipae=false`
builds a card without the IPAe.

<!-- ports/host/main.c:683 static const urdos_toolkit_application *const host_applications[] -->
