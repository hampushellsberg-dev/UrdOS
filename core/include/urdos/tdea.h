/* SPDX-License-Identifier: GPL-3.0-or-later
 * -----------------------------------------------------------------------------
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 *
 * Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
 * -------------------------------------------------------------------------- */

/*
 * UrdOS: the Triple Data Encryption Algorithm (TDEA, NIST SP 800-67 Rev. 2) of the secured packets and the DAPs
 * that deployed OTA platforms still use (TS 102 225 v18.0.0 clauses 5.1.2 and 5.1.3.1, page 14 and 15: KIc and
 * KID b2 b1 '01', b4 b3 '01' and '10'). Single DES stays refused: no function here takes one key alone, and a
 * bundle that collapses to one key is refused where a key is accepted or used (urdos_tdea_bundle_valid).
 * Backward compatibility with TS 102 225 before v18.1.0, which deprecated triple DES: register page UX-38.
 *
 * The DEA rounds are the pinned crypto library's (vendor/README.md, des.c); the modes are built here on its block, as
 * crypto_aes.c builds AES's. Nothing is allocated; every key schedule and chaining value is wiped before return.
 */
#ifndef URDOS_TDEA_H
#define URDOS_TDEA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define URDOS_TDEA_BLOCK 8u
/* SP 800-67 Rev. 2 clause 3.1: a key bundle of two keys (Key3 = Key1, 2TDEA, legacy use) or of three. */
#define URDOS_TDEA_KEY2 16u
#define URDOS_TDEA_KEY3 24u

/*
 * Whether `key` is a bundle SP 800-67 Rev. 2 clause 3.1 allows: 16 octets with Key1 != Key2 (2TDEA, Key3 = Key1), or 24
 * octets with the three keys pairwise different (3TDEA); "A key bundle shall not consist of three identical keys". Two
 * keys that differ in their parity bits alone (the lowest bit of each octet, clause 3.3.2) are the same DEA key and count
 * as equal. Compared in a time that does not depend on the key's value.
 */
bool urdos_tdea_bundle_valid(const uint8_t *key, size_t len);

/*
 * The TDEA forward (O = F_Key3(I_Key2(F_Key1(d)))) or inverse cipher operation of clause 3.1 on one block, with a key
 * of 16 or 24 octets of any bundle: SP 800-20's known-answer tests run with Key1 = Key2 = Key3. `out` may be `in`.
 * False for another key length, and `out` is then untouched.
 */
bool urdos_tdea_block(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t in[URDOS_TDEA_BLOCK], uint8_t out[URDOS_TDEA_BLOCK]);

/*
 * ECB (NIST SP 800-38A clause 6.1) and CBC with the initial chaining value zero (clause 6.2; TS 102 225 v18.0.0 clause
 * 5.1.2: "The initial chaining value for CBC modes shall be zero"; GPCS v2.4 clause B.1.1.1) over whole blocks: `len` a
 * multiple of 8. `out` may be `in`. False for a key length or a data length it cannot take.
 */
bool urdos_tdea_ecb(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t *in, size_t len, uint8_t *out);
bool urdos_tdea_cbc(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t *in, size_t len, uint8_t *out);

/* The padding before a MAC: none past a whole block or '00's (TS 102 225 v18.0.0 clause 5.1.3.1), or '80' and '00's. */
typedef enum {
    URDOS_TDEA_PAD_ZEROS = 0, /* "If padding is required, the padding octets shall be coded hexadecimal '00'" */
    URDOS_TDEA_PAD_80         /* GPCS v2.4 clause B.1.3 and TS 102 226 v12.0.0 clause 8.2.1.3.2.2.3: '80' always, then '00's */
} urdos_tdea_pad;

/*
 * The full triple DES MAC: ISO 9797-1 MAC Algorithm 1 with TDEA as the block cipher, initial transformation 1 and output
 * transformation 1, without truncation (GPCS v2.4 clause B.1.2.1); that is the last block of CBC with the chaining value
 * zero over the padded message, what TS 102 225 v18.0.0 calls the cryptographic checksum in triple DES outer-CBC mode and
 * TS 102 226 v12.0.0 "MAC in CBC mode with initial chaining value set to zero". The padding is not kept.
 */
bool urdos_tdea_mac(const uint8_t *key, size_t key_len, urdos_tdea_pad pad, const uint8_t *msg, size_t len, uint8_t mac[URDOS_TDEA_BLOCK]);

/*
 * The Single DES Plus Final Triple DES MAC (the Retail MAC) of GPCS v2.4 clause B.1.2.2: ISO 9797-1 MAC Algorithm 3,
 * initial transformation 1, output transformation 3, with DES; Key1 the first eight octets of a 16-octet key, Key2 the
 * last eight ("keying option 2", clause B.1). The message padded as clause B.1.3 says ('80', then '00's). The DAP of a
 * DES key (GPCS v2.4 clause C.3, page 255). False for a key of another length.
 */
bool urdos_des_retail_mac(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t len, uint8_t mac[URDOS_TDEA_BLOCK]);

/*
 * The Key Check Value of a DES key (GPCS v2.4 clause B.8, page 251): "encrypting 8 bytes, each with value '00', with the
 * key to be checked and retaining the 3 highest-order bytes of the encrypted result". False for another key length.
 */
bool urdos_tdea_kcv(const uint8_t *key, size_t key_len, uint8_t kcv[3]);

#endif
