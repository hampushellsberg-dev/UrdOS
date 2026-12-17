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
 * UrdOS tests: the AES modes of the secured packet (core/src/crypto_aes.c): CBC with a zero chaining value (TS 102 225
 * v19 clause 5.1.2, NIST SP 800-38A clause 6.2) and CMAC (clause 5.1.3.1, NIST SP 800-38B clause 6), held to the
 * vectors of the second implementation (tests/aes_modes_reference.py, which holds itself to SP 800-38A Appendix F.2 and
 * RFC 4493 section 4), and CTR (SP 800-38A clause 6.5, Appendix F.5), under which the store keeps its pages.
 */
#include <string.h>

#include "check.h"
#include "urdos/crypto.h"
#include "support.h"

#include "data/aes_modes_custom.inc"

static void test_cbc(void)
{
    uint8_t key[32];
    uint8_t plain[96];
    uint8_t cipher[96];
    uint8_t result[96];
    size_t key_len;
    size_t len;
    unsigned vectors = 0;

#define CBC(k, p, c)                                                                                \
    key_len = hex_bytes((k), key, sizeof(key));                                                     \
    len = hex_bytes((p), plain, sizeof(plain));                                                     \
    CHECK_EQ_U(hex_bytes((c), cipher, sizeof(cipher)), len);                                        \
    CHECK(urdos_aes_cbc(key, key_len, false, plain, len, result) && memcmp(result, cipher, len) == 0);    \
    CHECK(urdos_aes_cbc(key, key_len, true, cipher, len, result) && memcmp(result, plain, len) == 0);     \
    memcpy(result, plain, len);                                                                        \
    CHECK(urdos_aes_cbc(key, key_len, false, result, len, result) && memcmp(result, cipher, len) == 0);      \
    CHECK(urdos_aes_cbc(key, key_len, true, result, len, result) && memcmp(result, plain, len) == 0);        \
    vectors++;
    AES_CBC_VECTORS(CBC)
#undef CBC
    CHECK_EQ_U(vectors, 12);

    /* Whole blocks only, and keys of 16, 24 or 32 bytes only. */
    memset(key, 0x11, sizeof(key));
    CHECK(!urdos_aes_cbc(key, 16u, false, plain, 15u, result));
    CHECK(!urdos_aes_cbc(key, 16u, true, plain, 17u, result));
    CHECK(!urdos_aes_cbc(key, 15u, false, plain, 16u, result));
    CHECK(!urdos_aes_cbc(key, 20u, false, plain, 16u, result));
    CHECK(urdos_aes_cbc(key, 32u, false, plain, 0u, result));
}

static void test_cmac(void)
{
    uint8_t key[32];
    uint8_t msg[100];
    uint8_t want[16];
    uint8_t mac[16];
    size_t key_len;
    size_t len;
    size_t cut;
    unsigned vectors = 0;

#define CMAC(k, m, t)                                                                               \
    key_len = hex_bytes((k), key, sizeof(key));                                                     \
    len = hex_bytes((m), msg, sizeof(msg));                                                         \
    CHECK_EQ_U(hex_bytes((t), want, sizeof(want)), 16);                                             \
    for (cut = 1u; cut <= 16u; cut++) {                                                             \
        memset(mac, 0xA5, sizeof(mac));                                                             \
        CHECK(urdos_aes_cmac(key, key_len, msg, len, mac, cut) && memcmp(mac, want, cut) == 0);     \
        CHECK(cut == 16u || mac[cut] == 0xA5u);                                                     \
    }                                                                                               \
    vectors++;
    AES_CMAC_VECTORS(CMAC)
#undef CMAC
    CHECK_EQ_U(vectors, 33);

    /* A MAC of 1 to 16 octets, a key of 16, 24 or 32. */
    memset(key, 0x22, sizeof(key));
    CHECK(!urdos_aes_cmac(key, 16u, msg, 10u, mac, 0u));
    CHECK(!urdos_aes_cmac(key, 16u, msg, 10u, mac, 17u));
    CHECK(!urdos_aes_cmac(key, 31u, msg, 10u, mac, 8u));
}

static void test_schedule(void)
{
    urdos_aes aes;
    uint8_t block[16];

    memset(block, 0, sizeof(block));
    /* A schedule for deciphering does not encrypt by the AES-128 name, and no key is no schedule. */
    CHECK(urdos_aes_set_key(&aes, (const uint8_t *)"0123456789abcdef", 16u, true));
    CHECK(!urdos_aes128_encrypt(&aes, block, block));
    urdos_aes_clear(&aes);
    CHECK(!urdos_aes_block(&aes, block, block));
    CHECK(!urdos_aes_set_key(&aes, (const uint8_t *)"0123456789abcdef", 8u, false));
    CHECK(!aes.ready);
}

/* CTR, the store's pages: each vector both ways, in place, and keys of another length refused. */
static void test_ctr(void)
{
    uint8_t key[32];
    uint8_t counter[16];
    uint8_t plain[240];
    uint8_t cipher[240];
    uint8_t result[240];
    size_t key_len;
    size_t len;
    unsigned vectors = 0;

#define CTR(k, n, p, c)                                                                                 \
    key_len = hex_bytes((k), key, sizeof(key));                                                         \
    CHECK_EQ_U(hex_bytes((n), counter, sizeof(counter)), 16);                                           \
    len = hex_bytes((p), plain, sizeof(plain));                                                         \
    CHECK_EQ_U(hex_bytes((c), cipher, sizeof(cipher)), len);                                            \
    CHECK(urdos_aes_ctr(key, key_len, counter, plain, len, result) && memcmp(result, cipher, len) == 0);  \
    CHECK(urdos_aes_ctr(key, key_len, counter, cipher, len, result) && memcmp(result, plain, len) == 0);  \
    memcpy(result, plain, len);                                                                         \
    CHECK(urdos_aes_ctr(key, key_len, counter, result, len, result) && memcmp(result, cipher, len) == 0); \
    vectors++;
    AES_CTR_VECTORS(CTR)
#undef CTR
    CHECK_EQ_U(vectors, 13);
    /* A partial last block: what follows the data is not written. */
    memset(key, 0x22, sizeof(key));
    memset(counter, 0, sizeof(counter));
    memset(result, 0xEE, sizeof(result));
    CHECK(urdos_aes_ctr(key, 16u, counter, plain, 17u, result));
    for (len = 17u; len < 32u; len++) {
        CHECK_EQ_U(result[len], 0xEE);
    }
    memset(counter, 0, sizeof(counter));
    CHECK(!urdos_aes_ctr(key, 15u, counter, plain, 16u, result));
    CHECK(!urdos_aes_ctr(key, 33u, counter, plain, 16u, result));
    CHECK(urdos_aes_ctr(key, 16u, counter, plain, 0u, result));
}

void test_aes_modes(void)
{
    test_cbc();
    test_cmac();
    test_ctr();
    test_schedule();
}
