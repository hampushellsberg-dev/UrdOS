---
title: "UX-38: Triple DES for SCP80 and the DAPs, backward compatibility with TS 102 225 before v18.1.0"
state: built
rows: [A566, A54, A55, A57]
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

# UX-38: Triple DES for SCP80 and the DAPs, backward compatibility with TS 102 225 before v18.1.0

**Kind**: extension. **Clauses**: TS 102 225 v18.0.0 clauses 5.1.2 and 5.1.3.1 (pages
14 and 15) and Annex A.2 (page 20); TS 102 226 v12.0.0 clauses 8.2.1.3.2.2.3, 8.2.1.3.2.5.3, 8.2.1.4 and 8.2.1.5 (pages 26, 29 and 31); GPCS v2.4
clauses B.1, B.1.2.1, B.1.2.2, B.1.3, B.8, C.3 and Tables 11-16 and C-3; NIST SP 800-67 Rev. 2 clauses 3.1, 3.3.2 and 3.4;
TS 103 481 v16.6 clauses 6.5.3.2.41, 6.5.3.2.43, 6.5.4.1, 6.5.5.1, 6.5.5.2 and Annex C.1.

## What it is

TS 102 225 v18.0.0 codes the KIc and the KID with b2 b1 = 01 for DES and b4 b3 = 01 for "triple DES in outer-CBC mode
using two different keys", 10 for three; TS 102 225 from v18.1.0 on leaves only AES. The card takes triple DES of two and
of three keys for the secured packets of SCP80: the KIc ciphers in CBC with a zero chaining value and '00' padding, the KID
gives a CC that is the last block of the CBC-MAC, 8 octets. A key set's keys are AES or triple DES ('80' of GPCS v2.4
Table 11-16), and "the algorithm to be used with the key shall be the algorithm associated with the key" (Annex A.2): a
KIc or KID that names AES for a triple DES key, triple DES for an AES key, three keys for two or two for three, is
refused like any other key it cannot use. Single DES (b4 b3 = 00, and 11 for the KIc) stays refused, and so does a bundle
whose keys are not pairwise different (SP 800-67 Rev. 2 clause 3.1), wherever it comes from.
<!-- core/src/ota.c:255 key_named --> <!-- core/src/crypto_des.c:47 urdos_tdea_bundle_valid -->

A triple DES key is held at the secured packets' key versions '01' to '0F' (KIc, KID, DEK), as key '02' of the DAP key set
'11', and of 16 octets as the DAP Verification key '73' '01'; nowhere else. It comes in a profile (TCA v3.4.1 clause
8.6.3), by PUT KEY under an AES Key-DEK in the key data value of TS 102 226 v12.0.0 clause 8.2.1.5.1 (length 16 or 24, the
key padded to AES's block), or under a triple DES Key-DEK ciphered whole in ECB (clause 8.2.1.5), with the DES check value
of GPCS v2.4 clause B.8. PUT KEY takes the key type '82' that TS 103 481 v16.6 Annex C.1 sends for "new 3DES 2 keys" as
'80' at those versions, and keeps it as '80'. A triple DES Key-DEK deciphers triple DES keys alone.
<!-- core/src/sd_key.c:238 urdos_sd_des_key_allowed --> <!-- core/src/sd_cmd.c:205 component_of -->

The DAPs: a DAP Verification key of triple DES makes the Load File Data Block Signature the Retail MAC of GPCS v2.4 clause
B.1.2.2 with the padding of clause B.1.3 over the hash (section C.3), 8 octets; a triple DES key '02' of the set '11' makes
the UICC toolkit parameters DAP and the Access Domain DAP the CBC-MAC of TS 102 226 v12.0.0, '80' and zero or more '00'
appended, a zero chaining value, 8 octets.
<!-- core/src/dap.c:120 des_verify --> <!-- core/src/sd_install.c:1268 dap_verified -->

## Why

Triple DES is built for servers that still run the secured packets of TS 102 225 before v18.1.0 and the DES DAPs of TS
102 226 before v19; single DES and SCP02 stay out with the rest of the DES family. The card takes the readings below:
'82' read as '80', no SHA-1 hash for a DES DAP, SP 800-67's block limit not counted. The register page records what the
current releases no longer define.

## How it is built

The DEA is the pinned library's (mbedtls 3.6.8 des.c, MBEDTLS_DES_C); urdos/tdea.h wraps it with the bundle check, ECB,
CBC, the full triple DES MAC with either padding, the Retail MAC and the check value, every schedule and buffer wiped,
every comparison in constant time.

## How it is configured

By the keys alone: a profile's or PUT KEY's key of type '80' at the places above. Nothing else switches it on.

## How it is operated

A server addresses a triple DES key set with KIc and KID 'v5' or 'v9' (or 'v0', the key's own algorithm). The Proof of
Receipt is ciphered and checked the same way, in blocks of 8.

## What it changes on the card, and what it never touches

It changes what a key set may hold and what the secured packet, PUT KEY and the three DAPs compute with such a key. It never
touches SCP03, SCP11, SCP81 or the LwM2M bootstrap's keys, which stay AES (a triple DES set is no key set the LwM2M client
sends with), and never gives an AES or SCP03 key under a triple DES Key-DEK.

## Limits

The counter of a packet under triple DES is '10' or '11', as for AES ([UD-11](ud-11-triple-des-counter-and-cc.md)). A DES
Load File Data Block Signature needs a hash of SHA-256 or longer: SHA-1, which Table C-3 allows for triple DES, is not
computed. No limit of 2^20 blocks per key (SP 800-67 Rev. 2 clause 3.4) is counted.

## Tests

`tests/test_tdea.c`: SP 800-20 Tables A.1 to A.4 and the weak, semi-weak and possibly weak keys of SP 800-67 Rev. 2 read
by `tests/tdea_vectors.py`, a second DEA (`tests/tdea_reference.py`) held to the cryptography package and pycryptodome,
the DES DAP over SHA-256, SHA-384 and SHA-512 hashes, `urdos_sd_des_key_allowed` over every version and identifier;
`tests/test_ota.c`: seventeen packets of `tests/ota_reference.py` with triple DES (held to pySim's OTA DES3); `tests/test_sd_cmd.c`
6.5.5.1 and 6.5.5.2 under both Key-DEKs and their refusals; `tests/test_domain.c`: PUT KEY of triple DES sets through the
receiver, a packet under each; `tests/test_pkg_sd.c`: the profile's keys; `tests/test_sd_install.c`: the toolkit parameters
DAP and the Access Domain DAP with a key of 24; `tests/test_sd_load.c`: INSTALL [for load] and LOAD with a DES DAP over
SHA-256 and SHA-512 hashes of `tools/vectors/dap.py`, a signature over the wrong hash and an AES signature refused;
`tests/test_lwm2m.c`: the LwM2M client refuses to send under triple DES key sets.
`tests/test_rsp_triple_des.py`: SGP.23 v1.14 Annex E's PROFILE_OPERATIONAL1 with its keys of type '80' refused by RSP at
its single DES SSD key (bad-values, nothing left), the same with every key triple DES installed, and the TS.48 profile with
RAM / RFM taken by `urdos-mkimage --package` and `tools/upp2prov.py`, its single DES copies refused by both;
`tests/test_upp_sd.py`: the triple DES and single DES keys of a profile, the DAP set '11' and the record '73' '01', alike on
both install routes; `tests/test_upp_rfm.py`: the TS.48 profile as it is installed and a packet under its triple DES key
version 1 updating a file.
