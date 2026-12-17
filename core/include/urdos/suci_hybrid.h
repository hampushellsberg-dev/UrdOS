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
 * UrdOS: a hybrid SUCI protection scheme, X25519 and ML-KEM-768, under the Protection Scheme Identifier 0xC of the
 * room TS 33.501 v19.7 Annex C.1 (page 254) leaves: "The values 0xC - 0xF are reserved for proprietary protection
 * schemes specified by the home operator", whose "maximum size of a Scheme Output ... shall be total of 3000
 * octets plus size of input", chosen "to allow the introduction of quantum-resistant protection schemes" (NOTE 1);
 * and clause 6.12.2 (page 117): "The operator should use proprietary identifier for protection schemes if the
 * operator chooses that the calculation of the SUCI shall be done in USIM". Outside the card's standards: the
 * scheme is this project's, and a SIDF that takes it is the home operator's (tests/suci_sidf.py is a test one).
 *
 * The Home Network Public Key (EF.SUCI_Calc_Info's key list, tag '81'): the X25519 public key (32 octets, RFC 7748)
 * then the ML-KEM-768 encapsulation key (1184 octets, FIPS 203), 1216 octets. The scheme, in Annex C.3.2's order:
 *   1. an ephemeral X25519 key pair and the X25519 shared secret Z_X with the home network's X25519 key (Annex C.3.4.1);
 *   2. ML-KEM-768.Encaps (FIPS 203 Algorithm 20, the encapsulation key held to
 *      the checks of clause 7.2 first): the shared secret K and the ciphertext c;
 *   3. the combined secret Z' = K || Z_X, NIST SP 800-56C r2 clause 2 (page 10): "a shared secret of the form
 *      Z' = Z || T, a concatenation consisting of a 'standard' shared secret Z ... followed by an auxiliary
 *      shared secret T" (ML-KEM's K the standard one, FIPS 203 being approved; X25519's the auxiliary one);
 *   4. Annex C's KDF (ANSI X9.63, SHA-256) over Z' with SharedInfo1 = the ephemeral X25519 public key || the home network's
 *      X25519 public key || SHA3-256(c) || SHA3-256(ek) (both public values of each half bound in), 80 octets: an AES-256
 *      key (GSMA PQ.03 v2.0 clause 5.8.5, page 83, has AES-256 for SUCI), the ICB (16), the MAC key (32);
 *   5. AES-256 in counter mode over the scheme input from the ICB, and HMAC-SHA-256 over the ciphertext, its first 8
 *      octets the tag (Annex C.3.4.1's mac length).
 * Scheme output = ephemeral X25519 public key (32) || c (1088) || ciphertext || tag (8): 1128 octets plus the input, within
 * the 3000 of Annex C.1.
 */
#ifndef URDOS_SUCI_HYBRID_H
#define URDOS_SUCI_HYBRID_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/crypto.h"

#define URDOS_SUCI_HYBRID_X25519_LEN 32u
#define URDOS_SUCI_HYBRID_EK_LEN 1184u
#define URDOS_SUCI_HYBRID_CT_LEN 1088u
#define URDOS_SUCI_HYBRID_KEY_LEN (URDOS_SUCI_HYBRID_X25519_LEN + URDOS_SUCI_HYBRID_EK_LEN)
#define URDOS_SUCI_HYBRID_TAG_LEN 8u
#define URDOS_SUCI_HYBRID_PLAIN_MAX 5u
#define URDOS_SUCI_HYBRID_OUTPUT_MAX \
    (URDOS_SUCI_HYBRID_X25519_LEN + URDOS_SUCI_HYBRID_CT_LEN + URDOS_SUCI_HYBRID_PLAIN_MAX + URDOS_SUCI_HYBRID_TAG_LEN)
_Static_assert(URDOS_SUCI_HYBRID_OUTPUT_MAX - URDOS_SUCI_HYBRID_PLAIN_MAX <= 3000u, "TS 33.501 Annex C.1: at most 3000 octets plus the input");
#define URDOS_SUCI_HYBRID_KEYS_LEN 80u
/*
 * The work memory a port gives the card for the scheme (urdos_card.suci_hybrid): the response whole (the SUCI TLV, '82'
 * and two octets of length, its 8-octet head, the scheme output), then the home network's key read from the file.
 */
#define URDOS_SUCI_HYBRID_RESPONSE_MAX (4u + 8u + URDOS_SUCI_HYBRID_OUTPUT_MAX)
#define URDOS_SUCI_HYBRID_WORK (URDOS_SUCI_HYBRID_RESPONSE_MAX + URDOS_SUCI_HYBRID_KEY_LEN)

typedef enum {
    URDOS_SUCI_HYBRID_OK = 0,
    URDOS_SUCI_HYBRID_KEY,      /* the home network's key is none: an X25519 key of small order, an ek that fails clause 7.2 */
    URDOS_SUCI_HYBRID_MEMORY,   /* the crypto library's arena had no room: nothing said about the key */
    URDOS_SUCI_HYBRID_FAILED    /* an input of a length the scheme does not take, or the library failed */
} urdos_suci_hybrid_verdict;

/*
 * The scheme output for `plain` (the MSIN in BCD, at most URDOS_SUCI_HYBRID_PLAIN_MAX octets) under `hn_key`, with the
 * ephemeral X25519 private key and ML-KEM's m drawn by the caller (urdos_card_random, inside the command); `out` takes
 * 1128 + plain_len octets. Every secret it made is wiped before it returns.
 */
urdos_suci_hybrid_verdict urdos_suci_hybrid_conceal(const uint8_t hn_key[URDOS_SUCI_HYBRID_KEY_LEN], const uint8_t eph_private[32],
                                                    const uint8_t m[32], urdos_bytes_source *blind, void *blind_context,
                                                    const uint8_t *plain, size_t plain_len, uint8_t *out, size_t out_cap,
                                                    size_t *out_len);

#endif
