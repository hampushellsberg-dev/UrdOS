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

# The card's entropy source

NIST SP 800-90B (January 2018) asks the submitter of an entropy source for documentation, requirement by requirement
(clauses 3.2.1 to 3.2.4 and 4.3; library pages 26 to 29 and 31 to 33, printed 18 to 21 and 23 to 25). This file answers
each one under its own number, in the document's order, and points to the code, the test or the measurement that bears
it out. tests/test_entropy_doc.py fails when a number has no answer. Statements about the board's hardware are marked
"expected" until measured: the raw data of the Pico 2's noise source and its assessment are coverage row A420, made on
the board, so every figure of the board below is a claim made in advance of that assessment, and the health tests'
cutoffs follow from it. The generator the entropy source feeds is NIST SP 800-90A r1's HMAC_DRBG
(core/src/crypto_random.c); its own health test (SP 800-90A r1 clause 11.3) is at the end.

The parts (clause 2.2): the noise source is the port's (on the Pico 2 the RP2350's TRNG ring oscillator sampled raw,
ports/pico2/main.c trng_samples; on the workstation the operating system's random source, ports/host/main.c
os_samples); the health tests and the conditioning component are the core's (core/src/entropy.c); the entropy source's
output, 32 octets, is the noise the card puts after its stored seed in the seed material of the HMAC_DRBG
(core/src/card.c urdos_card_random). Interfaces: GetEntropy is urdos_entropy_noise; HealthTest is urdos_entropy_start,
which runs at every power-on and reset (core/src/card.c start_random); GetNoise (clause 2.3.2) is not built (A420).

## 3.2.1 Requirements on the entropy source

### 3.2.1.1 The design and why it can be relied on

Samples come from the port one octet each, the sample in its low bits (urdos_noise_samples, urdos/entropy.h). Every
sample goes through the continuous tests (test_sample) before anything else sees it; a block of samples reaches the
conditioner only when every sample of it passed (draw). The start-up test runs the same tests over 1024 samples and
discards them. The conditioner is SHA-256 over a fixed number of samples (per_output) chosen so that their claimed
min-entropy is at least 320 bits; its output is the source's output. Any failure latches the source (state), and a
latched source gives no output until a start-up test passes again. Reliance rests on the noise source's claim (3.2.2.3)
and on the vetted conditioner (3.2.3.1); the health tests bound how far a failing noise source gets.

### 3.2.1.2 Operation, and how data is obtained for validation

urdos_entropy_init takes the claim (symbol size, H, alpha) and computes the cutoffs, after holding its cutoff routines to
Table 2 and the examples of clause 4.4.1 (routines_agree). urdos_entropy_start is the start-up and on-demand test;
urdos_entropy_noise draws per_output samples through the tests and conditions them. Data for validation: the raw
samples the port's function returns are the noise source's output; a GetNoise path that hands them out is A420's, on
the board's open firmware variant only.

### 3.2.1.3 Operating conditions

Expected: the RP2350's specified range (the Pico 2 at 3.3 V from USB, room temperature on the bench), the system clock
at 150 MHz, the TRNG's sampling period of 25 cycles (PICO2_TRNG_SAMPLE_CNT). The entropy rate over that range is not
measured (A420). The workstation's source is used in the workstation's ordinary conditions only.

### 3.2.1.4 The security boundary

Conceptual boundary: the card OS image (core and port) on the RP2350, with the TRNG block inside the chip. Inside: the
TRNG's ring oscillator and its sampling registers, the port's read of them, the tests' state (urdos_entropy), the
conditioner and its output until it is wiped. Outside: the host side of the USB link, the terminal. On the workstation
the boundary is the urdos-host process; its noise source (the kernel) is outside it.

### 3.2.1.5 The raw samples and the conditioner

The entropy source has a conditioning component, so the raw samples need an interface of their own for validation. It
is not built: A420 adds GetNoise to the open firmware variant. Its samples are never handed to the conditioner: the
GetNoise path is to read the TRNG through its own function, not through urdos_entropy_noise.

### 3.2.1.6 Restricted access to raw samples

The hardened variant will have no GetNoise. The open variant's GetNoise reads the TRNG with the same register
settings as trng_samples, so the samples it hands out are those the health tests see in the field (expected: the same
configuration code, one function).

### 3.2.1.7 The restart process

A restart is a power-on or a reset of the card: urdos_card_power_on and urdos_card_reset call start_random, which runs
the generator's known answer and the entropy source's start-up test from a fresh state (restart_tests). On the board a
power cycle restarts the TRNG as well (expected); the restart data of clause 3.1.4 is collected at A420's gate.

## 3.2.2 Requirements on the noise source

### 3.2.2.1 How the noise source works

Pico 2: the RP2350's TRNG block, a free-running ring oscillator sampled by the system clock (RP2350 datasheet release 9
clause 12.12.1: "a free-running oscillator with no direct connection to the system clocks ... runs asynchronously"),
read raw with its checks and decorrelators bypassed (TRNG_DEBUG_CONTROL), as the bootrom and the SDK read it (clause
12.12.4). The unpredictability is the oscillator's phase jitter against the sampling clock, and metastability at the
sampling edge (expected; the datasheet's bootrom notes name both). Workstation: the kernel's random source, which is
conditioned already: it stands in for a noise source to run the same tests, not to be assessed.

### 3.2.2.2 Stationarity

Expected: the jitter of a free-running oscillator depends on temperature and supply; within the operating conditions of
3.2.1.3 its rate is expected not to change significantly. Not measured (A420).

### 3.2.2.3 The expected entropy

Claimed, in advance of the assessment: 0.1 bit of min-entropy per raw sample of the Pico 2 (h_milli 100), set well below
what a ring oscillator sampled every 25 cycles is expected to give, so that the health tests do not alarm on a sound
source; A420's assessment replaces it. Workstation: 7.5 bits per octet (h_milli 7500), below the 8 bits of a
conditioned source. The cutoffs follow (urdos_entropy_init): Pico 2 C = 401 (Repetition Count), the lag test 431, the
Adaptive Proportion cutoff of W = 1024 at alpha 2^-41; workstation C = 7, the lag test 7, W = 512.

### 3.2.2.4 Protection of the noise source state

The samples and the conditioner's input are wiped after use (draw, urdos_entropy_noise: mbedtls_platform_zeroize), and
the seed material after the generator is instantiated (core/src/card.c urdos_card_random). Against observation or
influence of the oscillator itself the boundary is the chip (3.2.1.4); its glitch detectors are armed when the board
is sealed.

### 3.2.2.5 IID or non-IID

Non-IID claimed for both sources: no IID rationale is offered, so the assessment of A420 takes the non-IID track of
clause 3.1.2.

### 3.2.2.6 The sample's size and output space

Pico 2: one bit a sample, outputs {0, 1} (urdos_entropy_claim symbol_bits 1; trng_samples hands one EHR bit per octet).
Workstation: eight bits a sample, outputs 0 to 255. A sample wider than its symbol is a failure of the source
(URDOS_ENTROPY_FAIL_SOURCE).

### 3.2.2.7 Additional noise sources

None. The stored seed that precedes the noise in the seed material is not a noise source: it is the generator's own
output of the session before (core/src/card.c).

## 3.2.3 Requirements on the conditioning component

### 3.2.3.1 Which component, n_in and n_out

SHA-256 (clause 3.1.5.1.1, unkeyed: "Any approved hash function specified in FIPS 180"), the crypto library's, in
software. n_out = 256. n_in = per_output x symbol size: Pico 2 3,200 samples of one bit, packed eight to an octet, the
first in the high bit (n_in = 3,200, h_in = 320); workstation 43 samples of eight bits (n_in = 344, h_in = 322.5).
Output_Entropy (clause 3.1.5.1.2) with nw = 256: 256.0 bits for the Pico 2 claim and 256 to within 2^-40 for the
workstation's (computed with 1,200-digit decimals).

### 3.2.3.2 The vetted component tested

At every start-up test, before any sample is drawn, SHA-256 of "abc" is held to FIPS 180-4's answer
(conditioner_known_answer); a wrong answer latches URDOS_ENTROPY_FAIL_CONDITIONER. The unit tests hold the conditioner's
output to SHA-256 of the samples after the start-up test (tests/test_entropy.c test_stream).

### 3.2.3.3 Keys

The component is unkeyed: no key.

### 3.2.3.4 Key and input kept apart

No key, so nothing is shared between a key and the input.

### 3.2.3.5 An unlisted component

Not used: SHA-256 is in the list of clause 3.1.5.1.1, so no evidence of an unlisted component is owed.

## 3.2.4 Requirements on data collection

### 3.2.4.1 Who collects

The submitter, by the procedure written there (A420).

### 3.2.4.2 Raw output values

GetNoise hands the raw samples of 3.2.2.6, before the health tests and the conditioner.

### 3.2.4.3 No intrusive action

Data comes through the board's USB link from the open firmware variant: nothing on the chip is opened or probed.

### 3.2.4.4 Normal operating conditions

As 3.2.1.3, on the bench.

### 3.2.4.5 The version of what is tested

Each dataset is to name the firmware build and its sources' checksums (A420).

### 3.2.4.6 The method documented

A420 writes it beside the dataset, so that the collection can be repeated.

### 3.2.4.7 Why the collection does not interfere

(Library page 29, printed 21.) GetNoise is to read the TRNG with the register settings of trng_samples and hand the
samples over the link after the collection, not during it, so that the link's traffic does not run while the
oscillator is sampled (expected; to be shown with A420's dataset).

## 4.3 Requirements for health tests

### 4.3.1 The continuous tests

The approved pair of clause 4.4: the Repetition Count Test (clause 4.4.1, test_sample's first part, cutoff
urdos_entropy_rct_cutoff) and the Adaptive Proportion Test (clause 4.4.2, the second part, cutoff
urdos_entropy_apt_cutoff, W = 1024 for a one-bit sample with the binary extension "W-B >= C", 512 otherwise). Developer
tests in addition (item 1c and item 8): the lag test and the bit test of 4.3.8. The large-alphabet reduction of clause
6.4 does not apply: no sample has more than 256 values.

### 4.3.2 What a failure does

Every failure is persistent: the state latches (fail), urdos_entropy_noise gives nothing and asks the port nothing, and
the card answers 6F00 to every command that needs a random number for the rest of the card session, its stored seed
untouched (tests/test_entropy.c test_entropy_card). Only a start-up test that passes, at the next power-on or reset,
returns it to operation (clause 4.3 item 2: "The module may support being reset"). No intermittent class is defined, so
no evidence for one is owed. A card with no entropy source at all (a test card) draws from its stored seed alone; a card
whose entropy source failed never falls back to that.

### 4.3.3 The false positive probability

alpha = 2^-40 per sample for each test (urdos_entropy_claim alpha_log2 40 on both ports), within the recommended range.
Where tests share it: the binary extension doubles what can fail, so each value at 2^-41; the seven lags of the lag test
at 2^-43 each; the bit test's eight bits and two values at 2^-44 each.

### 4.3.4 The start-up tests

urdos_entropy_start: the conditioner's known answer, then 1024 consecutive samples through every continuous test, then
discarded (clause 4.2: "may be discarded at any time"). It runs at every power-on and reset, before the first use and
whether or not a draw follows.

### 4.3.5 On-demand testing

By restarting: a reset of the card (a warm reset from the terminal, or the power) runs the start-up tests at once
(clause 4.2: "resetting, rebooting, or powering up are acceptable methods for initiating an on-demand test if the
procedure results in the immediate execution of the start-up tests"). A source attached after the card's power-on runs
its start-up test before its first output (urdos_entropy_noise in state NOT_STARTED).

### 4.3.6 Before conditioning

The tests see each raw sample in draw before the block is packed and hashed; a failing sample's block never reaches
the conditioner.

### 4.3.7 Each test, its source, rate and rationale

Source code: core/src/entropy.c. Rate: every sample the port gives, at start-up (1024) and in every draw (per_output,
once per card session at the first random number). The Repetition Count Test catches a stuck source (clause 4.4.1);
the Adaptive Proportion Test a large loss of entropy (clause 4.4.2); the lag test and the bit test the failures of
4.3.8. Their cutoffs are computed from the claim by one routine each, held at init to Table 2 and the examples of
clause 4.4.1, and in the tests to a grid computed by a second implementation (tools/vectors/entropy_cutoffs.py,
tests/data/entropy_cutoffs.inc).

### 4.3.8 Known failure modes and the developer-defined tests

Periodic output such as 101...01, which neither approved test sees: the lag test, a repetition count of the agreements
of each sample with the one k before, k = 2 to 8, its cutoff that of the Repetition Count Test at alpha / 8 (tests:
periods 2, 3 and 8, each caught at sample k + C - 1). A stuck bit inside a wider sample (the workstation's octets): the
bit test, each bit's ones and zeros counted in windows of 1024 with the cutoff of a binary Adaptive Proportion Test at
the bit's own min-entropy H - (bits - 1) (tests: bit 0 stuck at 0, caught at the cutoff). Expected on the board, not
yet observed: injection locking of the oscillator to a nearby clock (periodic output, the lag test), a glitch or a cold
chip that slows the oscillator (long runs, the Repetition Count Test), a supply-induced bias (the Adaptive Proportion
Test). The TRNG's own checks are bypassed; they are not relied on.

### 4.3.9 The boundary of nominal operation

Expected: the oscillator's behaviour changes most at low temperature and low supply; the start-up test at every reset is
where a source that drifted out of range is caught before use. The measurement near the boundary is A420's.

## SP 800-90A r1 clause 11.3: the generator's health test

At every power-on and reset, before the session's first random number, urdos_random_self_test runs NIST CAVP's first
HMAC_DRBG SHA-256 set (no reseed, no personalization string, no additional input; tests/data/hmac_drbg_cavp.inc holds
it again): instantiate, generate 1024 bits twice, the second held to the set's answer, then the uninstantiate with its
state shown zeroized (clause 11.2). A wrong answer is the error state of clause 11.4.2: urdos_random_seed and
urdos_random_bytes refuse, every draw of the card answers 6F00, until a power-on or reset whose known answer passes.
The card never reseeds a generator (a new card session instantiates anew), so clause 11.3.4 has no reseed function to
test; prediction resistance and additional input are not implemented. Tests: tests/test_entropy.c test_drbg_health.
