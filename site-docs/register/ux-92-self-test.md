---
title: "UX-92: The card's self-test, known answers on its own CPU"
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

# UX-92: The card's self-test, known answers on its own CPU

**Kind**: extension. **Clauses**: FIPS 197 (upd1) Appendix B; SP 800-38A clause F.2.5; RFC 4493 section 4; RFC 6234 section 8.5; FIPS 202 clause 6; RFC 4231 section 4.3; TS 33.501 v19.7 clauses C.4.3 and C.4.4; RFC 8152 Appendix C.2.1 and C.7; RFC 8032 section 7.1; FIPS 203; FIPS 204; TS 35.208 v19 clause 4.3; TS 35.233 v19 clause 6; SP 800-90A r1 clauses 11.3 and 11.4; SP 800-90B clauses 4.3 and 4.4.1.

## What it is

A self-test that the card runs on its own CPU: each algorithm the card computes with is given the input of a test set
of its specification, and what comes out is held against the answer the specification prints. Each test reports its
result under its name. No standard asks a UICC for it, and none gives it an interface.

The tests, in the order they run and are reported (the number is the place in the report):

| # | Name | Vector |
| --- | --- | --- |
| 0 | AES-128 | FIPS 197 Appendix B, encryption and the decryption back |
| 1 | AES-256 CBC | SP 800-38A F.2.5, two blocks, both ways |
| 2 | AES-CMAC | RFC 4493 section 4, example 2 |
| 3 to 6 | SHA-1, SHA-256, SHA-384, SHA-512 | RFC 6234 section 8.5, TEST1 ("abc") |
| 7 to 9 | SHA3-256, SHAKE128, SHAKE256 | FIPS 202, the empty message (the test set the card's tests read, `tests/data/pq_shake.inc`) |
| 10 | HMAC-SHA-256 | RFC 4231 section 4.3, test case 2 |
| 11 | X25519 | TS 33.501 C.4.3, the ephemeral key and the shared secret of Profile A |
| 12 | ECDH P-256 | TS 33.501 C.4.4, the same of Profile B, compressed points |
| 13 | X9.63 KDF, AES-128-CTR, HMAC-SHA-256 | TS 33.501 C.4.3, Profile A's keys, ciphertext and MAC tag |
| 14 | ECDSA P-256 verify | RFC 8152 C.2.1, the signature over its Sig_structure with key "11" of C.7; the same with one bit of the hash changed is refused |
| 15 | ECDSA P-256 sign and verify | key "11"'s private key signs, the signature verifies, a changed hash is refused |
| 16 | Ed25519 verify | RFC 8032 section 7.1, TEST 1; a changed signature is refused |
| 17 | ML-DSA-65 verify | ACVP sigVer test case 32 (FIPS 204), with its context; a changed message is refused |
| 18 | ML-KEM-768 encapsulation | ACVP encapDecap test case 26 (FIPS 203): the key, and the ciphertext held as its SHA3-256 |
| 19 | MILENAGE | TS 35.208 test set 1: OPc, f1, f1*, f2 to f5, f5* |
| 20 | TUAK | TS 35.233 test set 1: TOPc, f1, f1*, f2 to f5, f5* |
| 21 | HMAC_DRBG | the generator's own known answer (SP 800-90A r1 clause 11.3), the one every start runs |
| 22 | entropy health tests | SP 800-90B clause 4.4.1's example (H = 2, alpha = 2^-20, cutoff 11): a stuck source fails the Repetition Count Test at its 11th sample; a SHAKE128 stream passes the start-up test |
| 23 | entropy source | the start-up test of the card's own source (SP 800-90B clause 4.3 item 1), run again |
| 24 | store page checksum | CRC-32 and CRC-64 of "123456789", the checks of the store's pages |

A result is one of: pass (`00`), fail (`01`), not looked at (`02`: the crypto library had no memory for the work, which
says nothing about the algorithm), none (`03`: the card has no entropy source, test 23 alone), not run (`04`: not asked
for).

The report, big-endian:

| Octets | Field |
| --- | --- |
| 0 | format, `01` |
| 1 | the number of tests, N (25), or 0 before any run |
| 2 to 5 | the whole run, in microseconds of the card's clock |
| 6 + 5i | test i's result |
| 7 + 5i to 10 + 5i | test i's time, in microseconds |

A report of format `01` is 6 + 5N octets, 131 for N = 25.

## What a failure does

A failure is reported and never ends the card's life by itself: it counts toward no termination, writes no file and no
page of the store, and the card goes on answering. Two tests have a consequence the card already has at every start:

- HMAC_DRBG: a wrong known answer puts the generator in its error state (SP 800-90A r1 clause 11.4) and the card
  session's generator is cleared. Every command that needs a random number then answers `6F 00`, as after a failed
  start ([UX-16](ux-16-entropy-6f00.md)), until a power-on or reset whose test passes.
- The entropy source: a failed start-up test latches the source (SP 800-90B clause 4.3 item 2) and clears the session's
  generator, with the same `6F 00` until a power-on or reset whose start-up test passes.

A generator already in its error state, or a source already latched, is reported failed and stays so: the self-test runs
neither test again in that state and never clears what a start found. Test 22 runs on a source of its own and leaves the
card's source as it is. Every other failure changes nothing of what the card answers: AES, the hashes, the key
agreements, MILENAGE and TUAK have no state for a self-test to set, and a card that computes them wrong is seen by the
network that holds the other end.

## How it is reached

- **The host link** (docs/usb-link.md): request `06` SELF_TEST. With no payload the card runs every test and answers `86`
  with the report; with the payload `01` it answers the last report without a run (N = 0 before the first). Any other
  payload is answered `FF 01`. The request is served whether the card is powered or not: it is no command of the card
  session. `urdos-host --self-test` runs it on the workstation's card in its own process, `urdos-host --link <device>
  --self-test [last]` on a board's; each test is printed on a line with its number, result, time and name, then a
  summary. The host waits 30 s for the answer and ends with 0 when no test failed, 1 at a failure or a report it cannot
  read, 3 when the link is lost.
- **The power bench** ([UX-57](ux-57-power-bench-command.md)), in a bench build only: `BE BE B5 03`, case 2 with Le
  `83`, answered with the report and `90 00`. Another Le gives `6C 83`, a data field `67 00`. On the Pico 2 the bench
  runs it on the reader's VCC alone, so that a test's time and the supply's sag under it are measured together.
- **The Pico 2's start**, in a build with the CMake option `URDOS_SELFTEST_START` (off by default): after the loopback
  self-test of the start's step 5, under its condition (USB's VBUS present, RST low, no clock: no reader waits for an
  ATR). The display shows "self-test ok N ms" or "self-test FAIL #i" with the first failed test's number; the report is
  then the last one, which the link's `01` reads. The card starts either way.

No APDU of a terminal reaches it, and none under a secure channel of the ISD-A: a proprietary command there was weighed
and not made. The two tests whose failure matters to what the card answers already run at every power-on and reset;
the others fail visibly at the far end of an authentication, a SUCI or a signature. A command that a remote party could
send would add an interface to the card that makes it compute for seconds on demand, for no answer the network does
not already have.

## How it is built

`core/src/selftest.c` and `urdos/selftest.h`. The tests are one X-macro list in the header. The vectors are one constant,
`urdos_selftest_builtin` (`core/src/selftest_vectors.inc`), written by `tools/vectors/selftest.py` from the test sets
already in `tests/data/*.inc` and, for the rest, from the specification library; the script holds every vector to a
second implementation (Python's hashlib, hmac, zlib and lzma, and the cryptography package) before it writes, and
`--check` compares the file in the tree with what it would write. To stay small in flash, the ML-KEM ciphertext is kept as
its SHA3-256, the SHA-3 tests hash the empty message, and the tests share their inputs where the specifications do (the
SHA-2 tests one "abc"). The vectors take about 8 KB, most of it the ML-DSA-65 key and signature (5.3 KB) and the
ML-KEM-768 key (1.2 KB).

The self-test runs outside any command. Its key operations use only the test sets' keys, so their blinding, and the
nonce of the ECDSA round trip, come from a fixed stream of its own, not from `urdos_card_random`: the card's generator
and its seed are not touched. The crypto library allocates in its arena, as for any command; ML-DSA and ML-KEM report "not
looked at" where the arena has no room. The clock is a function pointer the port sets (`urdos_selftest_clock`):
CLOCK_MONOTONIC on the workstation, the timer's microseconds on the Pico 2; without one every time is 0.

## How it is configured

The link's request and the core's code are in every build of the core; the Pico 2's release firmware has no link and
links none of it. The bench's form is in a bench build only (meson option `bench_power`, CMake `URDOS_BENCH_POWER`). The
start on the Pico 2 is the CMake option `URDOS_SELFTEST_START`, off by default, and CMake refuses it in a release build
(`URDOS_RELEASE`), which has no display and no link.

## Limits

The self-test proves that the card's code computes the test sets' answers on this CPU at this time. It does not prove
the code paths a test set does not reach (an AES key of 192 bits, the second draw of an ephemeral key, a long
message), and it does not test the flash: test 24 holds the checksum's code, not the pages. On the workstation a run of
all tests takes 13 to 17 ms (three runs of `urdos-host --self-test`, the elliptic curves most of it); on the Pico 2 it is
expected to take well under a second, dominated by the elliptic curves and ML-DSA-65, until it is measured by the
start's option or the bench's form.

## Tests

`tests/test_selftest.c` (URDOS_TEST_ONLY=selftest): every test passes on the build's vectors; each vector changed at its
first and at its last octet makes the tests that read it fail and no other (the planted wrong vectors), and so does each
figure of the entropy claim; the mask of tests asked for; the clock; the report's encoding and every refusal of its
decoding; the link's request with no payload, `01` and other payloads, on a card powered and off; the bench's form with
every Le and a data field; and the card's consequences, a stuck source and a generator in its error state answering
GET CHALLENGE `6F 00`, a later self-test clearing neither, a reset clearing both. `tests/test_selftest_liars.c` wraps the
verifiers and ML-KEM at link time (`-Wl,--wrap`): a verifier that says yes to everything fails its test through the
refused changed input, a function that has no memory is "not looked at", and the link's answer carries the failure.
`tests/test_selftest_host.py` runs `urdos-host --self-test` on the workstation's card, with and without its entropy
source, through the link to a second `urdos-host`, and against a board played on a pseudo terminal whose reports have
a failed test, a test not looked at, another format, a short report or no answer. The meson test `selftest vectors` runs
`tools/vectors/selftest.py --check`.
