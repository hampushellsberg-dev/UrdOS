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
 * UrdOS: the ECIES protection schemes for the concealed subscription identifier. 3GPP TS 33.501
 * v19.7 Annex C.3: profile A on Curve25519 and profile B on secp256r1 with point compression,
 * the key derivation of SEC 1 v2 section 3.6.1 with SHA-256, AES-128 in counter mode and
 * HMAC-SHA-256 cut to 8 octets. The UE's side (clause C.3.2) alone: a card conceals, it never
 * reads a concealed identifier.
 */
#ifndef URDOS_ECIES_H
#define URDOS_ECIES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/crypto.h"

/* The two profiles by their Protection Scheme Identifier (clause C.1). */
#define URDOS_ECIES_PROFILE_A 1u
#define URDOS_ECIES_PROFILE_B 2u

#define URDOS_ECIES_PRIVATE_LEN 32u
#define URDOS_ECIES_SHARED_LEN 32u
/* The ephemeral public key in the scheme output: 32 octets for profile A, 33 (compressed) for profile B. */
#define URDOS_ECIES_PUBLIC_MAX 33u
/* Keying data: enckeylen 16, icblen 16, mackeylen 32 (clauses C.3.4.1 and C.3.4.2). */
#define URDOS_ECIES_KEYS_LEN 64u
#define URDOS_ECIES_TAG_LEN 8u
/* The longest scheme input the card conceals. An MSIN is 5 octets at most; the test sets of the annex have 17. */
#define URDOS_ECIES_PLAIN_MAX 64u
#define URDOS_ECIES_OUTPUT_MAX (URDOS_ECIES_PUBLIC_MAX + URDOS_ECIES_PLAIN_MAX + URDOS_ECIES_TAG_LEN)

/*
 * A home network public key the profile can use: 32 octets that are no point of small order for
 * profile A; a point of secp256r1, compressed or not, for profile B. The check needs memory of
 * the library: who reports a key as wrong asks urdos_ecies_key_check, which says when it could
 * not look. urdos_ecies_key_valid is true for a key that was looked at and is one.
 */
urdos_key_check urdos_ecies_key_check(uint8_t profile, const uint8_t *key, size_t key_len);
bool urdos_ecies_key_valid(uint8_t profile, const uint8_t *key, size_t key_len);

/*
 * Steps 1 and 2 of Figure C.3.2-1: the ephemeral public key as it stands in the scheme output,
 * and the shared key. The ephemeral private key is 32 fresh random octets from the caller;
 * false when they are no private key of the curve (profile B: zero, or not below the order),
 * when the home network's key is not usable, or when the source for blinding fails.
 */
bool urdos_ecies_agree(uint8_t profile, const uint8_t *hn_public, size_t hn_public_len, const uint8_t eph_private[URDOS_ECIES_PRIVATE_LEN],
                       urdos_bytes_source *blind, void *blind_context, uint8_t eph_public[URDOS_ECIES_PUBLIC_MAX], size_t *eph_public_len,
                       uint8_t shared[URDOS_ECIES_SHARED_LEN]);
/* Step 3: the keying data, EK then ICB then MK, from the shared key with the ephemeral public key as SharedInfo1. */
bool urdos_ecies_keys(const uint8_t shared[URDOS_ECIES_SHARED_LEN], const uint8_t *eph_public, size_t eph_public_len,
                      uint8_t keys[URDOS_ECIES_KEYS_LEN]);
/* Steps 4 and 5: the ciphertext, as long as the plaintext, and the MAC tag over it. `cipher` may be `plain`. */
bool urdos_ecies_seal(const uint8_t keys[URDOS_ECIES_KEYS_LEN], const uint8_t *plain, size_t plain_len, uint8_t *cipher,
                      uint8_t tag[URDOS_ECIES_TAG_LEN]);
/* The scheme output: ephemeral public key, ciphertext, MAC tag. Nothing is written when it fails. */
bool urdos_ecies_conceal(uint8_t profile, const uint8_t *hn_public, size_t hn_public_len, const uint8_t eph_private[URDOS_ECIES_PRIVATE_LEN],
                         urdos_bytes_source *blind, void *blind_context, const uint8_t *plain, size_t plain_len, uint8_t *out,
                         size_t out_cap, size_t *out_len);

#endif
