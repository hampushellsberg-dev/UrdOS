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
 * UrdOS tests: an RSA key in CRT form (GPCS v2.4 Table 11-77) with d mod (p - 1) or d mod (q - 1)
 * changed inside its range (one bit flipped where that is enough), so that the components still make a whole key of another
 * exponent e' over 256 bits (tests/vectors/rsa_crt_fault.inc, tools/vectors/rsa_crt_fault.py: Python's integers). One signature under such a
 * key gives p away (gcd(s^e - m, n)); urdos_rsa_crt_check refuses it by the exponent's length (FIPS 186-5 Appendix A.1.1
 * 1(b)) and every private operation makes the same check. A second key the script found to be no key at all is refused
 * before. The crypto arena filled: "not looked at", never "no" for the whole key nor "yes" for the changed one.
 */
#ifndef URDOS_TESTS_RSA_CRT_FAULT_H
#define URDOS_TESTS_RSA_CRT_FAULT_H

#include <stdint.h>
#include <string.h>

#include "check.h"
#include "urdos/crypto.h"
#include "urdos/random.h"
#include "vectors/rsa_crt_fault.inc"

#define RSA_CRT_DP 3u
#define RSA_CRT_DQ 4u
#define RSA_CRT_MAX (5u * (URDOS_RSA_MODULUS_MAX / 2u))
/* What one generator takes of the arena (core/src/crypto_random.c): the arena holds fewer than this many. */
#define RSA_CRT_HOGS (URDOS_CRYPTO_ARENA_BYTES / 232u + 2u)

/* A change the script found: the component and its new value (half octets); the length of e' in bits (0: no key). */
typedef struct {
    unsigned component;
    const uint8_t *value;
    unsigned ebits;
} rsa_crt_flip;

static inline urdos_rsa_crt_key rsa_crt_of(const uint8_t *crt, size_t half)
{
    urdos_rsa_crt_key k = { crt, &crt[half], &crt[2u * half], &crt[3u * half], &crt[4u * half], half };

    return k;
}

static inline urdos_key_check rsa_crt_check_of(const uint8_t *crt, size_t half)
{
    return urdos_rsa_crt_check(crt, &crt[half], &crt[2u * half], &crt[3u * half], &crt[4u * half], half);
}

/* `crt` (5 half octets) copied into `dst` with the change applied. */
static inline void rsa_crt_flipped(const uint8_t *crt, size_t half, const rsa_crt_flip *f, uint8_t *dst)
{
    memcpy(dst, crt, 5u * half);
    memcpy(&dst[f->component * half], f->value, half);
}

/*
 * The whole key taken and the flipped one refused by the check (NOT_ONE) and by every private operation of
 * core/src/crypto_rsa.c that the whole key runs: RSADP, RSASSA-PKCS1-v1_5 of a SHA-1 value, the GPCS scheme of the key's
 * length (B.3.1.1 or B.3.2.1); both decryptions refuse it too.
 */
static inline void rsa_crt_fault_holds(const uint8_t *crt, size_t half, const rsa_crt_flip *f, urdos_bytes_source *random)
{
    static uint8_t bad[RSA_CRT_MAX];
    uint8_t in[URDOS_RSA_MODULUS_MAX];
    uint8_t res[URDOS_RSA_MODULUS_MAX];
    uint8_t hash[URDOS_SHA256_LEN];
    size_t k = 2u * half;
    size_t res_len = 0u;
    urdos_rsa_scheme scheme = (k == 128u) ? URDOS_RSA_SCHEME_1 : URDOS_RSA_SCHEME_2;
    size_t hash_len = (k == 128u) ? URDOS_SHA1_LEN : URDOS_SHA256_LEN;
    urdos_rsa_crt_key whole = rsa_crt_of(crt, half);
    urdos_rsa_crt_key b;

    if (half == 0u || half > URDOS_RSA_MODULUS_MAX / 2u || f->component > 4u || f->value == NULL) {
        CHECK(false);
        return;
    }
    rsa_crt_flipped(crt, half, f, bad);
    b = rsa_crt_of(bad, half);
    CHECK(memcmp(bad, crt, 5u * half) != 0);
    CHECK_EQ_U(rsa_crt_check_of(crt, half), URDOS_KEY_USABLE);
    CHECK_EQ_U(rsa_crt_check_of(bad, half), URDOS_KEY_NOT_ONE);
    memset(hash, 0x5Cu, sizeof(hash));
    memset(in, 0x3Au, sizeof(in));
    in[0] = 0x00u; /* below n */
    CHECK(urdos_rsa_private_raw(&whole, random, NULL, in, k, res));
    CHECK(!urdos_rsa_private_raw(&b, random, NULL, in, k, res));
    CHECK(urdos_rsa_sign_v15(&whole, random, NULL, true, hash, URDOS_SHA1_LEN, res, k));
    CHECK(!urdos_rsa_sign_v15(&b, random, NULL, true, hash, URDOS_SHA1_LEN, res, k));
    CHECK(urdos_rsa_sign(scheme, &whole, random, NULL, hash, hash_len, res, k));
    CHECK(!urdos_rsa_sign(scheme, &b, random, NULL, hash, hash_len, res, k));
    /* No ciphertext of the key is at hand: these two refuse whatever the check says (the raw operation and the signatures above are the proof). */
    CHECK(!urdos_rsa_decrypt(scheme, &b, random, NULL, in, k, res, sizeof(res), &res_len));
    CHECK(!urdos_rsa_decrypt_pkcs1_v15(&b, random, NULL, in, k, res, sizeof(res), &res_len));
}

/* The arena filled with generators until none more fits; true when it did fill. `hogs` holds RSA_CRT_HOGS, *held of them seeded. */
static inline bool rsa_crt_arena_fill(urdos_random *hogs, unsigned *held)
{
    static const uint8_t seed[URDOS_RANDOM_SEED_LEN] = { 0x47u, 0x50u, 0x38u };
    unsigned k;

    memset(hogs, 0, RSA_CRT_HOGS * sizeof(*hogs));
    for (k = 0u; k < RSA_CRT_HOGS && urdos_random_seed(&hogs[k], seed, sizeof(seed)); k++) {
    }
    *held = k;
    if (k < RSA_CRT_HOGS) {
        urdos_random_clear(&hogs[k]); /* the one that found no room */
        return true;
    }
    return false;
}

static inline void rsa_crt_arena_release(urdos_random *hogs, unsigned *held)
{
    while (*held > 0u) {
        urdos_random_clear(&hogs[--*held]);
    }
}

/*
 * The three answers: the arena full, both keys "not looked at"; given back a generator at a time, the whole key is
 * USABLE or NOT_CHECKED and the flipped one NOT_ONE or NOT_CHECKED at every fill, until both are looked at.
 */
static inline void rsa_crt_arena_holds(const uint8_t *crt, size_t half, const rsa_crt_flip *f)
{
    static urdos_random hogs[RSA_CRT_HOGS];
    static uint8_t bad[RSA_CRT_MAX];
    unsigned held = 0u;
    unsigned looked = 0u;

    if (!urdos_crypto_arena_bounded()) {
        return; /* a build for the sanitizers: the C library's heap */
    }
    rsa_crt_flipped(crt, half, f, bad);
    CHECK(rsa_crt_arena_fill(hogs, &held));
    CHECK_EQ_U(rsa_crt_check_of(crt, half), URDOS_KEY_NOT_CHECKED);
    CHECK_EQ_U(rsa_crt_check_of(bad, half), URDOS_KEY_NOT_CHECKED);
    while (held > 0u && looked == 0u) {
        urdos_key_check g;
        urdos_key_check b;

        urdos_random_clear(&hogs[--held]);
        g = rsa_crt_check_of(crt, half);
        b = rsa_crt_check_of(bad, half);
        CHECK(g == URDOS_KEY_USABLE || g == URDOS_KEY_NOT_CHECKED);
        CHECK(b == URDOS_KEY_NOT_ONE || b == URDOS_KEY_NOT_CHECKED);
        looked = (g == URDOS_KEY_USABLE && b == URDOS_KEY_NOT_ONE) ? 1u : 0u;
    }
    CHECK_EQ_U(looked, 1u);
    rsa_crt_arena_release(hogs, &held);
    CHECK_EQ_U(rsa_crt_check_of(crt, half), URDOS_KEY_USABLE);
    CHECK_EQ_U(rsa_crt_check_of(bad, half), URDOS_KEY_NOT_ONE);
}

#endif
