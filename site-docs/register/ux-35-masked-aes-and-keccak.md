---
title: "UX-35: Masked AES and Keccak for the long-term keys, on by default"
state: built
rows: [A424]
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

# UX-35: Masked AES and Keccak for the long-term keys, on by default

**Kind**: extension. **Decision**: the software share of X2; on by default. **Clauses**: SGP.25
v2.1 clause 6.1.6, FPT_EMS.1.1/Base (page 89); FIPS 197 clauses 5.1, 5.2 and 5.3; NIST SP 800-38A clause 6.2; NIST SP
800-38B clauses 6.1 and 6.2; TS 35.206 v19 clauses 4.1 and 5.3; TS 35.231 v19 Annex C.

## What it is

SGP.25 v2.1 FPT_EMS.1.1/Base: "The TSF shall ensure that the TOE does not emit emissions over its attack surface in such
amount that these emissions enable access to TSF data and user data", D.SECRETS and the keys of D.PROFILE_NAA_PARAMS among
them. The clause names no countermeasure. Every command arms a source of masks drawn in that command from the card's
random numbers, and the long-term AES keys that run in it run under first-order Boolean masks: K and OPc (or TOPc) in
Milenage and Tuak, in AUTHENTICATE and in EAP-AKA; the KIc and the KID of the secured packets (SCP80); the static Key-ENC
and Key-MAC of SCP03 where they derive, and Key-DEK; the DEK of a remote file or application management key set; the DAP
keys, the token and receipt key of delegated management, the key a ciphered load file is deciphered with, a new key's
check value, the DEK of an SCP81 key set and the RGK of the SEMS Application. AES (FIPS 197) runs with a masked S-box,
masked MixColumns or InvMixColumns and a masked key schedule; CBC and CMAC carry their chaining value under a mask of the
command, CMAC's subkeys under masks of their own; Keccak-f[1600] runs in three shares with the threshold implementation of
chi of Bilgin et al. (CARDIS 2013), the shares refreshed between rounds. Every intermediate value is a value XOR a mask of
the command; the answer is the same octets as without masks.
<!-- core/src/crypto_mask.c:320 urdos_aes_masked_set_key --> <!-- core/src/crypto_keccak_masked.c:89 urdos_keccak_round_shares -->
<!-- core/src/card.c:897 command_random --> <!-- core/src/card.c:915 after_random -->

## Why

The hardware share of side-channel protection is excluded (X2), and masking is kept where the algorithm allows it. No
standard says how a card masks or when; the source, its default and the answer when masks cannot be drawn are the card's
own.

## How it is built

The meson option `masking`, on (`URDOS_CRYPTO_MASKING`; the source's own default is on as well). The Pico 2 firmware links
the core of the meson cross build, and its CMake option `URDOS_MASKING` (on) stops the configure when that build was set
up with the other setting. With the option off nothing arms a source: the long-term keys run the library's AES and the
plain Keccak, and no command draws for them.

## How it is configured

At build time only: `meson configure -Dmasking=false` turns it off. urdos-build has no key for it and the image holds
nothing of it.

## How it is operated

Nobody operates it. A terminal sees no difference in any answer, but the card's random numbers after a command that ran a
long-term key are not the ones it would have given without masks: the masks are drawn from the same generator.
A command draws only when a long-term key runs in it: AES with a key of length n takes 6 + n octets for its schedule and 16
for its chaining value (CMAC 32); one Milenage AUTHENTICATE about 260 octets; Tuak 9,600 per permutation.
When a draw fails, the command does not hold: what it wrote is undone as for a transaction the storage did not take, and it
answers '6F 00' when the generator is in its error state, or the answer of a command whose memory did not change ('64 00',
'65 81' for the commands of TS 102 222, '65 00' for an ENVELOPE that changed it) when the store refuses the generator's next
seed. AUTHENTICATE keeps its own answer for that case, '65 81'. The work after a command's commit (a Proof of Receipt
under the KIc and KID, a toolkit application's turn) draws its masks the same way; the first draw of a card session there
replaces the stored seed in a transaction of its own, and a draw that fails fails that work as any failure of its own
would. No key runs unmasked instead.

## What it changes on the card, and what it never touches

It changes how the long-term keys compute and, through the draws, the card's random numbers after them. It never touches
the stored keys, which stay as the profile or the key's writer gave them; the session keys of SCP03, SCP11, the BSP, TS 102
484's channels and TLS (keys of one session, derived in it); the store's own cipher; the Java Card applets' keys.

## Limits

First order only: two intermediate values of one run together reveal what one alone does not. A long-term key is read from
the store unmasked and masked when its run starts, so the load itself is not masked, and the keys are not kept masked
between commands. The store's own cipher is not masked: it runs when the card starts, before the generator exists (the
generator's seed is read through it), and when a command's transaction is written, where a draw would write the next seed
into the transaction being written. Triple DES keys (UX-38) are not masked. The Java Card applets' AES keys run the
library's AES.

## Cost on the Cortex-M33

Measured by the cross build for the Pico 2; cycles are expected, counted from the code, not measured on the board.
The masked code is in the firmware whatever the setting: masking on and off differ by 4 octets of flash. The masking module
is 3,713 octets of flash and 17 of RAM, the three-share Keccak 1,343. Stack: a masked CBC 1,300 octets, CMAC 1,360, one
block 1,248; a secured packet down to its draw of masks 4,232, INITIALIZE UPDATE 3,608, the work after a command's
commit 4,048; Milenage 1,608 and Tuak 1,624; the firmware's deepest
chain (see [The Pico 2 in figures](../reference/board-figures.md)) is not a masked one. Cycles: a masked AES-128 key about 4,000 to schedule (7,000 for
decryption), a block about 3,000, and two draws from the generator at about 20,000 each for every masked call: a secured
packet with a ciphered Proof of Receipt about 0.22 million cycles (1.5 ms at 150 MHz), INITIALIZE UPDATE about 0.25
million, a Milenage AUTHENTICATE about 0.3 million, a Tuak AUTHENTICATE about 2.7 million.

## Tests

`tests/test_mask.c`: the source (unarmed, armed, in requests of 256, a failing source wipes), the masked AES's round keys
held to every word of FIPS 197 Appendix A and its cipher to Appendix B (`tests/data/aes_fips197.inc`, read by
`tests/aes_fips197_vectors.py`), 150 random keys of the three lengths against the library's AES, the state between
rounds and every masked round key varying with the masks while its value under them does not; the three-share Keccak
held to TS 35.233's six permutation sets and to the plain permutation round by round; Milenage's twenty sets of TS
35.208 and Tuak's six of TS 35.233 under masks, and all of them failing under a source that fails;
`test_authenticate`, AUTHENTICATE on the card with masking on and off: the same answer, masks drawn in each command
and none after it. `tests/test_mask_users.c`: the inverse cipher on FIPS 197 Appendix B's output and against the library on
150 random keys, its round keys and table under the masks the inverse rounds expect; SP 800-38A Appendix F.2's six CBC
examples both ways (`tests/data/aes_cbc_sp800_38a.inc`, read by `tests/aes_sp800_38a_vectors.py`); CBC, CMAC and one block
against the library on random keys, lengths and MAC lengths, with the draws of each call counted; the refusals and the
wiping when a draw fails; the users' calls masked when armed and counted when they run plain; a source armed inside the
command's and the command's given back after it;
INITIALIZE UPDATE on the card masked and unmasked with the same answer, '6F 00' when the generator fails, the next command
going through; a toolkit application's key after the commit masked on a generator not yet instantiated, and failing
with the generator's noise or the flash's refusal; `tests/test_ota.c` `test_masks_fail`, a secured packet whose masks cannot be drawn answered '6F 00', not
processed, its counter unchanged, then processed with its masks drawn; `test_masks_counted`, the masks a secured packet
draws counted exactly against its runs of the KIc and the KID (AES-128 and AES-256, with and without a ciphered Proof of
Receipt), so a key that runs plain draws fewer. Every command the tests send through `run()` is held to run no long-term key plain while masking is on.
