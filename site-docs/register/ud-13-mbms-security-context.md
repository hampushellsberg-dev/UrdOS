---
title: "UD-13: The MBMS security context: replay held by the card, the answers its clauses leave open"
state: built
rows: [A5, A607, A608, A609, A610, A611, A612, A613, A614]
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

# UD-13: The MBMS security context: replay held by the card, the answers its clauses leave open

**Kind**: deviation. **Decision**: keys stored and wiped. **Clauses**: TS 31.102
v19.5 clauses 4.2.80, 4.2.81, 7.1.1.5, 7.1.1.6, 7.1.1.8 to 7.1.1.10, 7.1.2.5 (pages 95, 96, 345 to 348, 354); TS 33.246
v19.0.0 clauses 6.3.2.1, 6.4.3, 6.4.4, 6.4.5, 6.5.3, 6.5.4 and Annex E (pages 21, 32 to 37, 52); IETF RFC 3830 sections
4.1.2, 4.1.4, 4.2.3, 5.2, 6.13, 6.14 (pages 17 to 20, 28, 46, 48); IETF RFC 4563 sections 4 and 5 (pages 4, 5).

## What it is

The USIM runs the MBMS key Generation and Validation Function of TS 33.246 on the card: the odd AUTHENTICATE with P2
'85' (EF.UST service 69) in MSK Update, MTK Generation, MSK Deletion and MUK Deletion Mode. The MUK is GBA_U's
Ks_int_NAF of the NAF whose FQDN is the message's IDi with the Ua security protocol identifier '01 00 00 00 03' or '01 00
00 00 04' (TS 33.220 v19.1 Annex H.3), and its MUK ID the IDr with that IDi. MIKEY messages are read with the pre-shared
key method alone: AES-CM-128 for KEMAC, HMAC-SHA-1-160 for the MAC, the COUNTER for the timestamp, the Key ID extension
of RFC 4563 for the Key Domain ID, MSK ID and MTK ID.

Where the clauses leave the answer to the card, or put a check on the MGV-F without a status word, it answers as follows.

| Case | The card's answer | Where the clauses stand |
| --- | --- | --- |
| A counter not after the Time Stamp Counter EF.MUK keeps for the MUK (MSK Update) or EF.MSK keeps for the MSK (MTK Generation), as RFC 1982 compares 32-bit numbers | '98 65' | TS 33.246 clauses 6.4.3 and 6.4.4 give the replay check to the MGV-F; TS 31.102 names '98 65' for the last used MUK and the MTK ID only |
| The data of '53' not as the mode's coding (no such mode, a MIKEY message not of Figure 6.5 or 6.7, the Key Group part 0, a Key data with an SPI, a MUK ID TLV with anything else) | '67 00' | TS 31.102 clause 7.1.1 names no status word for it |
| A MIKEY message with the NULL MAC, AES-KW or an NTP timestamp | '98 62' | TS 33.246 clause 6.4.5: the NULL MAC "is not allowed"; Annex E: the UE "do not need to implement" AES-KW and the NTP timestamps; the integrity validation cannot succeed |
| EF.MSK or EF.MUK missing while service 69 is available | '6F 00' | clauses 4.2.80, 4.2.81: "shall be present" |
| An MSK beyond what the card keeps (16 at most, and the room for objects) | '98 66' | TS 31.102 clause 7.1.1.6 gives '98 66' for no empty record of EF.MSK |

EF.MUK's record is written for a new derivation before the message is validated, in the order of clause 7.1.1.6, and it
stays written when the validation then fails. A Key Validity data alone (a Key data sub-payload with a key of length 0
and an interval) updates SEQl and SEQu of an MSK the card keeps; for one it does not keep it is '6A 88'. The MSK
Verification message's MAC is over the message, IDi, IDr and the counter of four octets (RFC 3830 section 5.2). AES-CM
is the counter mode of a whole block with the IV of RFC 3830 section 4.2.3, (S XOR (0x0000 || CSB ID || T)) || 0x0000.
<!-- core/src/mbms.c:466 urdos_mbms_msk_update --> <!-- core/src/mbms.c:631 urdos_mbms_mtk_generate -->
<!-- core/src/mikey.c:249 urdos_mikey_parse --> <!-- core/src/cmd_authenticate.c:837 run_mbms -->

## Why

A card that hands out the same MTK twice for one replayed message gives the ME nothing it did not have, but an MSK
replayed under an old counter would put back an MSK the BM-SC replaced; TS 33.246 puts that check on the MGV-F and the
MGV-F is the card's. The other answers are those of the status words the clauses already name for the nearest case.

## How it is built

`core/src/mikey.c` and `core/include/urdos/mikey.h` (the tables of RFC 3830 section 6 and RFC 4563 as X-macros, the PRF,
the keys of a message, the parser, the Key data, the Verification message); `core/src/mbms.c` and
`core/include/urdos/mbms.h` (the four modes, EF.MUK and EF.MSK, the objects of kinds 39 and 40); `core/src/gba.c`
(`urdos_gba_mbms_key`, `urdos_gba_mbms_forget`); `core/src/cmd_authenticate.c` (`run_mbms`). URDOS_HAS_AKA_MBMS is 1.

## How it is configured

EF.UST service 69 with EF.MSK and EF.MUK in the USIM, as a profile gives them; GBA_U (service 68) for the MUK.

## How it is operated

The ME sends the MIKEY messages the BM-SC sends it, each in one '53' after the mode, and takes the MSK Verification
message or MTK || Salt behind 'DB'.

## What it changes on the card, and what it never touches

EF.MUK, EF.MSK, the MUK and MSK objects of the USIM; MUK Deletion also clears the Ks_int_NAF of the same NAF_ID with its
record of EF.GBANL and the Ks of the same B-TID with EF.GBABP. The keys are kept in objects and wiped when an object is
deleted; each command is one transaction of the store.

## Limits

One Key data per message; a MIKEY-RAND of 16 to 32 octets; identities of at most 255 octets; the public-key and
Diffie-Hellman methods of MIKEY are not read.

## Tests

`tests/test_mbms.c` (`mikey_tables`, row by row; `mikey_functions`; `mikey_parser_refusals`; `mbms_card`, every status
word of the four modes; `mbms_card_conditions`; `mbms_power_cut`, a cut at every flash operation of each mode on the four
storages with transactions); `tests/mbms_reference.py` (the messages, the MSK Verification messages and the MTKs a second
time, on Python's hmac and hashlib and the cryptography package's AES, held to RFC 2202, RFC 4231 and NIST SP 800-38A).
