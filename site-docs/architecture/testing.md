---
title: "Testing"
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

# Testing

How the card is proven. Every change passes `tools/check.sh`; a set of changes then passes the closing runs through
YggdraSIM's unmodified shells, and attended sessions on the board close the proof. The figures a run produces are not on this page: the generated pages
[Coverage](../reference/coverage.md) and [The Pico 2 in figures](../reference/board-figures.md) carry the figures that
the tree makes, each with the build it was made on.

```mermaid
flowchart LR
    CH["a change"] --> GATE["tools/check.sh"]
    GATE --> CLOSE["closing runs:<br/>exit run, RSP run, local eIM run"]
    CLOSE --> TREE["the tree"]
    TREE --> FAULTS["planted faults<br/>(mutation runner)"]
    TREE --> BOARD["attended sessions on the board<br/>(the owner's)"]
```

## tools/check.sh

The gate runs from anywhere and keeps its build directories under `build/`. A step that fails prints its log and ends
the script.
<!-- tools/check.sh:20 everything that has to pass; tools/check.sh:33 step -->

| Step | What it holds |
|---|---|
| licence headers | every file the project wrote carries the GPL header (`tools/license_header.py --check`) |
| workstation build and tests | the host build with warnings as errors, and the meson tests: the unit suite, the fuzz targets, the Python suites that drive `urdos-host` |
| second implementations | Milenage, Tuak, the DRBG, ECIES and the SUCI, the AES modes and the secured packets, each against its documents' test sets and a second implementation in Python |
| the profile package format | the interpreter's tables generated from the format's ASN.1 module and pages, and real packages installed by the card |
| conformance tables | TS 102 230-2 v17.5 clause 6, TS 31.122 v18.6 Table B.1, the TCA test specification v3.4 Table 2, TS 103 481 v16.6 Table 4.2 a), SGP.33-1 v1.2 Tables 4 to 6 |
| sanitizers | the whole meson suite again under the address and undefined behaviour sanitizers |
| bring-up replay | the recorded bring-up on an image of the TS.48 test profile, on flash files of three geometries, and through the USB link with a second `urdos-host` playing the board |
| the eUICC | the vector files made again and compared, the ISD-R on an image with an identity, a recorded download replayed, SGP.33-1 sequences, the ISD-A, the eIM and IPAe suites, the citations |
| the BIP echo | a polling terminal's recorded echo against the echo variant of `urdos-host` |
| MCU cross builds | the Cortex-M33 of the Pico 2 against `budget.json`; the Cortex-M3 of the SAM3S4B reported only |
| the Pico 2 firmware | the firmware builds (the default, the build without the IPAe, the OS update build, the build with every option) as ELFs, each held to a slot's payload, the RAM and the stack gate; the gate fails if a UF2, BIN or HEX file comes out |
| generated pages | the pages of `site-docs/reference/` made again by `tools/gen_docs.py` and compared |
<!-- tools/check.sh:105 licence headers; tools/check.sh:131 workstation build and tests; tools/check.sh:203 second implementations; tools/check.sh:223 the profile package format; tools/check.sh:231 gen_docs.py --check; tools/check.sh:297 conformance tables; tools/check.sh:380 sanitizers; tools/check.sh:386 bring-up replay; tools/check.sh:493 the eUICC; tools/check.sh:622 the BIP echo; tools/check.sh:676 MCU cross builds; tools/check.sh:716 the Pico 2 firmware -->

## The unit suite

`urdos-tests` is one C program of many test files (`tests/test_*.c`), run by meson as the test `core`. It counts checks,
not tests. `tests/check.h` prints the first 200 failures and counts the rest, and every loop whose end depends on the
card's answer is bounded (a count, the buffer it fills, a length checked against the file before it is used). Each
answer of the card is held to TS 102 221 Table 10.16 (`sw_by_command.h`) by the tests' `run()`; a status word an
application's own specification gives a command (TS 31.102 clause 7.3.2 for AUTHENTICATE) is added to the check beside
Table 10.16 and never put into it.
<!-- meson.build:620 urdos-tests; meson.build:746 test('core' -->

The rest of the meson suite is the fuzz targets, the C programs `store board`, `store v3 frozen` (the frozen images of the store's format 3, [Internals](internals.md#format-3-across-firmware-updates)) and `tls cuts`, and Python scripts that drive `urdos-host` or a tool of the tree.
<!-- meson.build:774 test('fuzz '; meson.build:801 test('store board'; meson.build:1217 test('store v3 frozen'; meson.build:1028 test('tls cuts' -->

## Second implementations

Every algorithm is held to the test sets of its specification, read from the library by script into `tests/data/*.inc`,
and to a second implementation in `tests/` that shares no code with the card's and is itself held to an outside one:
Milenage, Tuak (its permutation against Python's SHA-3), the HMAC_DRBG (on Python's HMAC), ECIES and the SUCI (both
sides held to the four sets of TS 33.501 Annex C.4), the AES modes and the secured packets of TS 102 225. The
post-quantum algorithms (ML-DSA, ML-KEM) are held to NIST's test vectors and to a second implementation the same way.
<!-- tools/check.sh:205 milenage_reference.py; tools/check.sh:207 tuak_reference.py; tools/check.sh:209 drbg_reference.py; tools/check.sh:212 ecies_reference.py; tools/check.sh:221 ota_reference.py -->

A path that only a rare random value reaches, such as the second draw of an ephemeral key, has its test from a seed
found by search; the reference script checks the seed's property every time it runs, so the test's premise is never
taken on trust.

## Fuzzing

`tests/fuzz_apdu.c` is a fuzz target with its own generator. It runs scripts of commands against the card, some of them
on the store in both geometries with its pages in clear and ciphered, and checks invariants over every open channel after
each command. `tests/fuzz_package.c` runs nearly right profile packages, whole and in pieces, through the package
interpreter. Both run again under the sanitizers. The scripts come from a fixed seed, so each run replays the same
commands; fresh seeds are a phase of the day-long run. The 20000 scripts of `tests/fuzz_apdu.c` run as four parts side by
side, each the scripts of its range of the one run, and `tests/test_fuzz_parts.py` holds the parts to the whole. No input of any kind (APDU, OTA, eIM package, CAP file) may cause
a counted fault, or the card's termination would be a remote kill switch; the fuzz targets and the negative suites hold
the fault count at 0 ([UX-05](../register/ux-05-fault-count-and-termination.md)).
<!-- meson.build:761 urdos-fuzz; meson.build:774 test('fuzz '; meson.build:776 test('fuzz parts' -->

## The sanitizers

A second build, `build/asan`, compiles everything with AddressSanitizer and UndefinedBehaviorSanitizer and runs the
whole meson suite. In that build the crypto library allocates from the C library instead of its arena, so that the
sanitizers see an overrun or a leak there too.
<!-- tools/check.sh:381 b_sanitize=address,undefined; meson.build:366 URDOS_CRYPTO_LIBC_HEAP -->

## The replay

`tests/replay/replay.py` is a terminal. It plays the bring-up a modem made with a real card, reduced to a skeleton of
instruction, parameters, file and class of status (`tests/replay/bringup.skel`), against the card on the TS.48 image,
and holds every answer to the recorded class. Every row that differs is in `tests/replay/exceptions.tsv` with its
reason; the image is never changed to make an exception go away. The gate runs it on the image, on flash files of the
geometries `256:256:1024`, `256:4096:64` and `256:4096:383`, and through the USB link. A capture of a live session
never enters the tree.
<!-- tools/check.sh:401 replay.py; tools/check.sh:433 link:build/image/board; tools/check.sh:474 geometry -->

## Planted faults

The mutation runner plants one fault at a time in a copy of the tree, from a list of rows, and runs the tests; a fault
no test catches is a missing test. A new handler gets its fault rows with it. The runner and its rows are tools kept
outside the repository. A closing pass runs on a tree whose checksums are taken before and compared after, with nothing
else running, and prints the stage that caught each fault past the unit tests. A process is stopped by its own number,
never by name. The whole list runs in the day-long run, each row running only the tests that reach its line.

## The power-cut suite

The store's suite cuts the power at every flash operation on three geometries, a second time during recovery, and
writes on, in clear and ciphered, on a flash model that leaves a cut operation undone, done, or partly done. The
details are on [Internals](internals.md#power-cut-safety-and-how-it-is-tested). Above the store, tests cut the power at
every flash operation of a profile's installation, of a marked profile change and of an ELF Upgrade's phases.
<!-- tests/test_store.c:1693 test_power_cuts -->

## The conformance tables

Each conformance document whose test procedures apply to a card is transcribed under `tests/conformance/`, one row per
test case: the test that transcribes it, or why there is none. The verdict of each case is derived from the tables and
the card's options, and the options are held to the build's switches.

| Document | Where |
|---|---|
| TS 102 230-2 v17.5 (UICC-terminal interface) | `tests/conformance/ts_102230-2.tsv` |
| TS 31.122 v18.6 (USIM conformance) | `tests/conformance/ts_31122.tsv` |
| TCA eUICC Profile Package test specification v3.4 | `tests/conformance/tca_v3.4.tsv` |
| TS 103 481 v16.6 (Remote APDU and RFM) | `tests/conformance/ts103481_v16.6.tsv` |
| SGP.33-1 v1.2 (SGP.32 eUICC test specification) | `tests/conformance/sgp33_v1.2.tsv`, its sequences and verdicts |
| SGP.23 v1.14 (SGP.22 eUICC test specification) | `tests/conformance/sgp23_v1.14_card_options.tsv`, and the RSP run of the closing runs |
| TS 31.124 v18.7, TS 102 384 v17 | `tests/conformance/ts31124_v18.7.tsv`, `ts102384_v17.tsv` |
| TS 102 268 v7.3, TS 31.213 v19 | `tests/conformance/ts102268_v7.3.tsv`, `ts31213_v19.tsv` |

The coverage sheet `design/coverage.tsv` follows the requirements of the standards UrdOS implements, row by row, each
with its clause, the code, the tests that hold it and its status. The generated figures are on
[Conformance](../conformance/index.md) and [Coverage](../reference/coverage.md).

## The closing runs

After `tools/check.sh`, a set of changes passes three runs through YggdraSIM's unmodified shells against `urdos-host`
behind the virtual reader: the exit run of the eUICC (a profile download and the Notifications, which are verified);
the RSP run, the SGP.23 cases each held to its recorded outcome; and the Local eIM's catalogue of eIM packages.

## Longer runs

Besides the gate, longer runs are made on a tree that does not change meanwhile, with its checksums taken before and after
and every seed written down:

- the planted faults, each of which a test has to find;
- fuzzing with fresh seeds, and power cuts at every flash operation of the store's suite;
- the closing runs through YggdraSIM's shells.

## Attended sessions on the board

That the firmware runs on the board is shown on the board, in a session the owner starts. The firmware is built as an
ELF by the gate and written by the owner; nothing in the project writes to a board. The sessions are, in order: the
sizes against the board; a whole build on the board with a way back; an ATR and a read in a reader, then a modem; the
workstation campaign on the board with a modem and a soak without a reset, the paddle on the reader's power alone, the
current and the painted stack; the hardened variant after sealing; and the timing table against the rig's
traces. A live session with the rig runs only when the owner starts it, with the bridge started without the
modem's AT port and the modem's radio off.
