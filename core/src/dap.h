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
 * UrdOS: the signatures of secure content management (core/src/dap.c): a signature verified with
 * a domain's key record by the scheme its key type names (GPCS v2.4 Annex C, Table C-1, page
 * 252), the Load File Data Block Signature of a DAP Block (section C.3, page 255) with the DAP
 * Verification key '73' '01' (CIC v2.1 Table 4-2, page 38), and the hash rules of Table C-3
 * (page 254). The tokens of Delegated Management verify through the same function (section C.4).
 */
#ifndef URDOS_DAP_H
#define URDOS_DAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/fs.h"
#include "urdos/sd.h"

/* CIC v2.1 Table 4-2: the key versions and the one identifier '01' of the mechanisms. */
#define URDOS_KVN_TOKEN 0x70u
#define URDOS_KVN_RECEIPT 0x71u
#define URDOS_KVN_DAP 0x73u
#define URDOS_KVN_LFDB 0x75u
#define URDOS_KID_MECHANISM 0x01u

/* The longest signature a key of this card makes or verifies: an RSA modulus of 2048 bits (CIC v2.1 Table 4-2). */
#define URDOS_GP_SIGNATURE_MAX 256u
/* B.2.2: "The resulting signature is composed of 16 bytes"; B.4.3: r and s of a 256-bit curve, 64 octets. */
#define URDOS_GP_AES_SIGNATURE 16u
#define URDOS_GP_ECC_SIGNATURE 64u

typedef enum {
    URDOS_GP_SIG_OK = 0,
    URDOS_GP_SIG_BAD,          /* the signature does not verify, or is not of the length the key's scheme gives */
    URDOS_GP_SIG_NO_KEY,       /* no key, or none this card verifies with ("shall fail if the ... key is not present", C.1) */
    URDOS_GP_SIG_WEAK,         /* the hash of the load file is weaker than the key's scheme asks (Table C-3) */
    URDOS_GP_SIG_NOT_CHECKED   /* the crypto library failed (no memory): nothing decided */
} urdos_gp_sig;

/*
 * A signature over `msg` verified with `key` (Table C-1): AES, CMAC of 16 octets (B.2.2); ECC, ECDSA with SHA-256 for a
 * key of 256 bits (B.4.3, Table B-3), r and s in plain form; RSA, scheme 1 with SHA-1 for 1024 bits (DEPRECATED, B.3.1.1)
 * or scheme 2, RSASSA-PSS with SHA-256 up to 2048 bits (B.3.2.1). `lfdbh_len`: the length of the Load File Data Block
 * Hash the signature or the mechanism stands on (Table C-3), 0 where none does.
 */
urdos_gp_sig urdos_gp_verify(const urdos_sd_record *key, const uint8_t *msg, size_t msg_len, size_t lfdbh_len, const uint8_t *signature,
                             size_t signature_len);

/* Table C-3 alone: whether an LFDBH of `lfdbh_len` octets meets what `key`'s scheme asks of it. */
bool urdos_gp_hash_meets(const urdos_sd_record *key, size_t lfdbh_len);

/* The LFDBH lengths this card computes (UICC Configuration v2.0 clause 3.1.7): SHA-256, SHA-384, SHA-512. */
bool urdos_lfdbh_length(size_t len);

/*
 * The Load File Data Block Signature of one DAP Block (GPCS v2.4 section C.3: "a signature of the Load File Data Block
 * Hash") verified by the domain `domain` of `fs` with its DAP Verification key ('73' '01').
 */
urdos_gp_sig urdos_dap_verify(const urdos_fs *fs, uint8_t domain, const uint8_t *lfdbh, size_t lfdbh_len, const uint8_t *signature,
                              size_t signature_len);

#endif
