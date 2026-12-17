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

/* UrdOS: the hybrid SUCI protection scheme 0xC, X25519 and ML-KEM-768 (urdos/suci_hybrid.h has the scheme and its sources). */
#include <string.h>

#include "urdos/crypto.h"
#include "urdos/pq.h"
#include "urdos/suci_hybrid.h"
#include "urdos/wipe.h"

#define AT_ICB 32u
#define AT_MAC_KEY 48u
#define MAC_KEY_LEN 32u
#define INFO_LEN (4u * 32u)

_Static_assert(URDOS_SUCI_HYBRID_EK_LEN == URDOS_MLKEM_768_EK_LEN && URDOS_SUCI_HYBRID_CT_LEN == URDOS_MLKEM_768_CT_LEN,
               "FIPS 203 Table 3, ML-KEM-768");

typedef struct {
    uint8_t z[64];                            /* Z' = K || Z_X */
    uint8_t info[INFO_LEN];                   /* SharedInfo1 */
    uint8_t keys[URDOS_SUCI_HYBRID_KEYS_LEN]; /* AES-256 key, ICB, MAC key */
    uint8_t cipher[URDOS_SUCI_HYBRID_PLAIN_MAX];
    uint8_t mac[URDOS_SHA256_LEN];
} secrets;

urdos_suci_hybrid_verdict urdos_suci_hybrid_conceal(const uint8_t hn_key[URDOS_SUCI_HYBRID_KEY_LEN], const uint8_t eph_private[32],
                                                    const uint8_t m[32], urdos_bytes_source *blind, void *blind_context,
                                                    const uint8_t *plain, size_t plain_len, uint8_t *out, size_t out_cap,
                                                    size_t *out_len)
{
    const uint8_t *ek = &hn_key[URDOS_SUCI_HYBRID_X25519_LEN];
    uint8_t *ct = &out[URDOS_SUCI_HYBRID_X25519_LEN];
    size_t total = URDOS_SUCI_HYBRID_X25519_LEN + URDOS_SUCI_HYBRID_CT_LEN + plain_len + URDOS_SUCI_HYBRID_TAG_LEN;
    urdos_suci_hybrid_verdict verdict = URDOS_SUCI_HYBRID_FAILED;
    urdos_pq_verdict kem;
    secrets s;

    *out_len = 0u;
    if (plain_len == 0u || plain_len > URDOS_SUCI_HYBRID_PLAIN_MAX || out_cap < total) {
        return URDOS_SUCI_HYBRID_FAILED;
    }
    memset(&s, 0, sizeof(s));
    /* 1. The ephemeral X25519 key pair and Z_X (TS 33.501 Annex C.3.4.1); a key of small order gives none: no key. */
    if (!urdos_x25519(eph_private, hn_key, blind, blind_context, out, &s.z[32])) {
        verdict = URDOS_SUCI_HYBRID_KEY;
        goto done;
    }
    /* 2. ML-KEM-768.Encaps (FIPS 203 Algorithm 20 with the checks of clause 7.2), m drawn by the caller. */
    kem = urdos_mlkem_encaps(URDOS_MLKEM_768, ek, URDOS_SUCI_HYBRID_EK_LEN, m, s.z, ct, URDOS_SUCI_HYBRID_CT_LEN);
    if (kem != URDOS_PQ_OK) {
        verdict = (kem == URDOS_PQ_NO_MEMORY) ? URDOS_SUCI_HYBRID_MEMORY
                  : (kem == URDOS_PQ_BAD)     ? URDOS_SUCI_HYBRID_KEY
                                              : URDOS_SUCI_HYBRID_FAILED;
        goto done;
    }
    /* 3. and 4. Z' = K || Z_X (SP 800-56C r2 clause 2) through Annex C's X9.63 KDF with SHA-256, both halves' public values bound. */
    memcpy(s.info, out, 32u);
    memcpy(&s.info[32], hn_key, 32u);
    urdos_sha3_256(ct, URDOS_SUCI_HYBRID_CT_LEN, &s.info[64]);
    urdos_sha3_256(ek, URDOS_SUCI_HYBRID_EK_LEN, &s.info[96]);
    if (!urdos_x963_kdf_sha256(s.z, sizeof(s.z), s.info, sizeof(s.info), s.keys, sizeof(s.keys))) {
        goto done;
    }
    /* 5. AES-256 in counter mode from the ICB, HMAC-SHA-256 over the ciphertext, its first 8 octets (Annex C.3.4.1). */
    if (!urdos_aes_ctr(s.keys, 32u, &s.keys[AT_ICB], plain, plain_len, s.cipher) ||
        !urdos_hmac_sha256(&s.keys[AT_MAC_KEY], MAC_KEY_LEN, s.cipher, plain_len, s.mac)) {
        goto done;
    }
    memcpy(&out[URDOS_SUCI_HYBRID_X25519_LEN + URDOS_SUCI_HYBRID_CT_LEN], s.cipher, plain_len);
    memcpy(&out[URDOS_SUCI_HYBRID_X25519_LEN + URDOS_SUCI_HYBRID_CT_LEN + plain_len], s.mac, URDOS_SUCI_HYBRID_TAG_LEN);
    *out_len = total;
    verdict = URDOS_SUCI_HYBRID_OK;
done:
    urdos_wipe(&s, sizeof(s));
    if (verdict != URDOS_SUCI_HYBRID_OK) {
        urdos_wipe(out, total);
    }
    return verdict;
}
