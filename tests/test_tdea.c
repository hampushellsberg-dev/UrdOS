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
 * UrdOS: the triple DES core (core/src/crypto_des.c, urdos/tdea.h). Held to the known answers of NIST
 * SP 800-20 Appendix A (Tables A.1 to A.4, encryption and decryption, TECB and TCBC, with the key as
 * two and as three keys), to the properties of SP 800-67 Rev. 2 clause 3.3.2's weak and semi-weak
 * keys, and to vectors with keys that differ from tests/tdea_reference.py, itself held to cryptography
 * and pycryptodome (tests/tdea_vectors.py, which writes tests/data/tdea_vectors.inc). Every function
 * is called with the lengths it refuses: nothing, one octet, a block short, a key of 8 octets.
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/rfm.h"
#include "urdos/sd.h"
#include "urdos/tdea.h"
#include "urdos/wipe.h"
#include "../core/src/dap.h"
#include "../core/src/sd_key.h"

#include "data/tdea_vectors.inc"

typedef struct {
    const char *key;
    const char *in;
    const char *out;
} tdea_row;

static const tdea_row KATS[] = {
#define ROW(k, p, c) { k, p, c },
    TDEA_SP800_20(ROW)
#undef ROW
};

/* SP 800-20 Appendix A: each row in TECB and TCBC (one block, IV zero), both ways, with KEY1 = KEY2 = KEY3 as 16 and 24 octets. */
static void test_sp800_20(void)
{
    size_t r;
    unsigned held = 0u;

    CHECK_EQ_U(sizeof(KATS) / sizeof(KATS[0]), TDEA_SP800_20_COUNT);
    CHECK_EQ_U(TDEA_SP800_20_COUNT, 64u + 56u + 32u + 19u);
    for (r = 0u; r < sizeof(KATS) / sizeof(KATS[0]); r++) {
        uint8_t one[8];
        uint8_t key[24];
        uint8_t plain[8];
        uint8_t cipher[8];
        uint8_t got[8];
        size_t len;
        bool ok = true;

        ok = hex_bytes(KATS[r].key, one, sizeof(one)) == 8u && hex_bytes(KATS[r].in, plain, 8u) == 8u &&
             hex_bytes(KATS[r].out, cipher, 8u) == 8u;
        memcpy(key, one, 8u);
        memcpy(&key[8], one, 8u);
        memcpy(&key[16], one, 8u);
        for (len = URDOS_TDEA_KEY2; len <= URDOS_TDEA_KEY3; len += 8u) {
            ok = ok && urdos_tdea_block(key, len, false, plain, got) && memcmp(got, cipher, 8u) == 0;
            ok = ok && urdos_tdea_block(key, len, true, cipher, got) && memcmp(got, plain, 8u) == 0;
            ok = ok && urdos_tdea_ecb(key, len, false, plain, 8u, got) && memcmp(got, cipher, 8u) == 0;
            ok = ok && urdos_tdea_cbc(key, len, false, plain, 8u, got) && memcmp(got, cipher, 8u) == 0;
            ok = ok && urdos_tdea_cbc(key, len, true, cipher, 8u, got) && memcmp(got, plain, 8u) == 0;
            /* In place. */
            memcpy(got, plain, 8u);
            ok = ok && urdos_tdea_block(key, len, false, got, got) && memcmp(got, cipher, 8u) == 0;
        }
        /* One key thrice is single DES: never a bundle the card accepts for a key it holds. */
        ok = ok && !urdos_tdea_bundle_valid(key, URDOS_TDEA_KEY2) && !urdos_tdea_bundle_valid(key, URDOS_TDEA_KEY3);
        if (ok) {
            held++;
        } else {
            URDOS_TEST_FAIL("FAILED %s: SP 800-20 row %u (key %s)\n", __FILE__, (unsigned)r, KATS[r].key);
        }
        urdos_test_checks++;
    }
    CHECK_EQ_U(held, TDEA_SP800_20_COUNT);
}

/* Clause 3.3.2: a weak key enciphers twice to the start, a semi-weak pair undoes each other (as three keys alike). */
static void test_weak_keys(void)
{
    static const char *const WEAK[] = {
#define KEY(k) k,
        TDEA_WEAK_KEYS(KEY)
#undef KEY
    };
    static const char *const SEMI[][2] = {
#define PAIR(a, b) { a, b },
        TDEA_SEMI_WEAK_PAIRS(PAIR)
#undef PAIR
    };
    static const char *const POSSIBLY[] = {
#define KEY(k) k,
        TDEA_POSSIBLY_WEAK_KEYS(KEY)
#undef KEY
    };
    uint8_t probe[8];
    uint8_t a[24];
    uint8_t b[24];
    uint8_t x[8];
    size_t i;

    CHECK_EQ_U(sizeof(WEAK) / sizeof(WEAK[0]), TDEA_WEAK_COUNT);
    CHECK_EQ_U(sizeof(SEMI) / sizeof(SEMI[0]), TDEA_SEMI_WEAK_COUNT);
    CHECK_EQ_U(sizeof(POSSIBLY) / sizeof(POSSIBLY[0]), TDEA_POSSIBLY_WEAK_COUNT);
    CHECK_EQ_U(hex_bytes(TDEA_PROBE, probe, sizeof(probe)), 8u);
    for (i = 0u; i < TDEA_WEAK_COUNT; i++) {
        CHECK_EQ_U(hex_bytes(WEAK[i], a, 8u), 8u);
        memcpy(&a[8], a, 8u);
        memcpy(&a[16], a, 8u);
        CHECK(urdos_tdea_block(a, URDOS_TDEA_KEY3, false, probe, x) && memcmp(x, probe, 8u) != 0);
        CHECK(urdos_tdea_block(a, URDOS_TDEA_KEY3, false, x, x) && memcmp(x, probe, 8u) == 0);
    }
    for (i = 0u; i < TDEA_SEMI_WEAK_COUNT; i++) {
        CHECK_EQ_U(hex_bytes(SEMI[i][0], a, 8u), 8u);
        CHECK_EQ_U(hex_bytes(SEMI[i][1], b, 8u), 8u);
        memcpy(&a[8], a, 8u);
        memcpy(&b[8], b, 8u);
        CHECK(urdos_tdea_block(a, URDOS_TDEA_KEY2, false, probe, x));
        CHECK(urdos_tdea_block(b, URDOS_TDEA_KEY2, false, x, x) && memcmp(x, probe, 8u) == 0);
        /* A semi-weak pair is two different keys: a 2TDEA bundle clause 3.1 allows. */
        memcpy(&a[8], b, 8u);
        CHECK(urdos_tdea_bundle_valid(a, URDOS_TDEA_KEY2));
    }
    /* The possibly weak keys are read and counted; their four subkeys are the reference's to check (no subkey leaves the card). */
    CHECK_EQ_U(hex_bytes(POSSIBLY[TDEA_POSSIBLY_WEAK_COUNT - 1u], a, 8u), 8u);
}

/* Clause 3.1 with the parity bits left out (clause 3.3.2), for 2TDEA and every pair of 3TDEA. */
static void test_bundles(void)
{
    uint8_t k[24];
    unsigned i;

    for (i = 0u; i < 24u; i++) {
        k[i] = (uint8_t)(0x10u * (i / 8u + 1u) + 2u * (i % 8u));
    }
    CHECK(urdos_tdea_bundle_valid(k, 16u));
    CHECK(urdos_tdea_bundle_valid(k, 24u));
    CHECK(!urdos_tdea_bundle_valid(k, 8u));
    CHECK(!urdos_tdea_bundle_valid(k, 0u));
    CHECK(!urdos_tdea_bundle_valid(k, 32u));
    CHECK(!urdos_tdea_bundle_valid(NULL, 16u));
    /* Key2 = Key1 but for the parity bits: single DES. */
    for (i = 0u; i < 8u; i++) {
        k[8u + i] = (uint8_t)(k[i] ^ 0x01u);
    }
    CHECK(!urdos_tdea_bundle_valid(k, 16u));
    CHECK(!urdos_tdea_bundle_valid(k, 24u));
    /* One bit the DEA reads makes them different. */
    k[15] ^= 0x02u;
    CHECK(urdos_tdea_bundle_valid(k, 16u));
    CHECK(urdos_tdea_bundle_valid(k, 24u));
    /* Key3 = Key2, then Key3 = Key1 (with Key2 different): neither is 3TDEA. */
    memcpy(&k[16], &k[8], 8u);
    CHECK(!urdos_tdea_bundle_valid(k, 24u));
    CHECK(urdos_tdea_bundle_valid(k, 16u));
    memcpy(&k[16], k, 8u);
    CHECK(!urdos_tdea_bundle_valid(k, 24u));
    k[23] ^= 0x80u;
    CHECK(urdos_tdea_bundle_valid(k, 24u));
}

static void test_modes(void)
{
    static const tdea_row ECB[] = {
#define ROW(k, d, o) { k, d, o },
        TDEA_ECB(ROW)
#undef ROW
    };
    static const tdea_row CBC[] = {
#define ROW(k, d, o) { k, d, o },
        TDEA_CBC(ROW)
#undef ROW
    };
    static const tdea_row RETAIL[] = {
#define ROW(k, d, o) { k, d, o },
        TDEA_RETAIL(ROW)
#undef ROW
    };
    static const struct {
        const char *key;
        int pad;
        const char *msg;
        const char *mac;
    } MAC[] = {
#define ROW(k, p, m, o) { k, p, m, o },
        TDEA_MAC(ROW)
#undef ROW
    };
    static const struct {
        const char *key;
        const char *kcv;
    } KCV[] = {
#define ROW(k, o) { k, o },
        TDEA_KCV(ROW)
#undef ROW
    };
    uint8_t key[24];
    uint8_t data[64];
    uint8_t want[64];
    uint8_t got[64];
    size_t klen;
    size_t n;
    size_t i;

    for (i = 0u; i < sizeof(ECB) / sizeof(ECB[0]); i++) {
        klen = hex_bytes(ECB[i].key, key, sizeof(key));
        n = hex_bytes(ECB[i].in, data, sizeof(data));
        CHECK_EQ_U(hex_bytes(ECB[i].out, want, sizeof(want)), n);
        CHECK(urdos_tdea_bundle_valid(key, klen));
        CHECK(urdos_tdea_ecb(key, klen, false, data, n, got) && memcmp(got, want, n) == 0);
        CHECK(urdos_tdea_ecb(key, klen, true, want, n, got) && memcmp(got, data, n) == 0);
        CHECK(urdos_tdea_block(key, klen, false, data, got) && memcmp(got, want, 8u) == 0);
        CHECK(urdos_tdea_block(key, klen, true, want, got) && memcmp(got, data, 8u) == 0);
        /* In place. */
        memcpy(got, data, n);
        CHECK(urdos_tdea_ecb(key, klen, false, got, n, got) && memcmp(got, want, n) == 0);
    }
    for (i = 0u; i < sizeof(CBC) / sizeof(CBC[0]); i++) {
        klen = hex_bytes(CBC[i].key, key, sizeof(key));
        n = hex_bytes(CBC[i].in, data, sizeof(data));
        CHECK_EQ_U(hex_bytes(CBC[i].out, want, sizeof(want)), n);
        CHECK(urdos_tdea_cbc(key, klen, false, data, n, got) && memcmp(got, want, n) == 0);
        CHECK(urdos_tdea_cbc(key, klen, true, want, n, got) && memcmp(got, data, n) == 0);
        memcpy(got, want, n);
        CHECK(urdos_tdea_cbc(key, klen, true, got, n, got) && memcmp(got, data, n) == 0);
    }
    for (i = 0u; i < sizeof(MAC) / sizeof(MAC[0]); i++) {
        klen = hex_bytes(MAC[i].key, key, sizeof(key));
        n = hex_bytes(MAC[i].msg, data, sizeof(data));
        CHECK_EQ_U(hex_bytes(MAC[i].mac, want, sizeof(want)), 8u);
        CHECK(urdos_tdea_mac(key, klen, MAC[i].pad ? URDOS_TDEA_PAD_80 : URDOS_TDEA_PAD_ZEROS, n ? data : NULL, n, got) &&
              memcmp(got, want, 8u) == 0);
    }
    for (i = 0u; i < sizeof(RETAIL) / sizeof(RETAIL[0]); i++) {
        klen = hex_bytes(RETAIL[i].key, key, sizeof(key));
        n = hex_bytes(RETAIL[i].in, data, sizeof(data));
        CHECK_EQ_U(hex_bytes(RETAIL[i].out, want, sizeof(want)), 8u);
        CHECK(urdos_des_retail_mac(key, klen, n ? data : NULL, n, got) && memcmp(got, want, 8u) == 0);
    }
    for (i = 0u; i < sizeof(KCV) / sizeof(KCV[0]); i++) {
        klen = hex_bytes(KCV[i].key, key, sizeof(key));
        CHECK_EQ_U(hex_bytes(KCV[i].kcv, want, sizeof(want)), 3u);
        CHECK(urdos_tdea_kcv(key, klen, got) && memcmp(got, want, 3u) == 0);
    }
}

/* Every length the functions refuse, and nothing written when they do. */
static void test_refusals(void)
{
    uint8_t key[24];
    uint8_t data[17];
    uint8_t sink[17];
    unsigned i;

    for (i = 0u; i < sizeof(key); i++) {
        key[i] = (uint8_t)(0x31u + 7u * i);
    }
    memset(data, 0x5A, sizeof(data));
    memset(sink, 0xEE, sizeof(sink));
    CHECK(!urdos_tdea_block(key, 8u, false, data, sink));
    CHECK(!urdos_tdea_block(key, 0u, false, data, sink));
    CHECK(!urdos_tdea_block(key, 32u, false, data, sink));
    CHECK(!urdos_tdea_block(NULL, 16u, false, data, sink));
    CHECK(!urdos_tdea_ecb(key, 16u, false, data, 1u, sink));
    CHECK(!urdos_tdea_ecb(key, 16u, false, data, 7u, sink));
    CHECK(!urdos_tdea_ecb(key, 16u, false, data, 17u, sink));
    CHECK(!urdos_tdea_ecb(key, 8u, false, data, 8u, sink));
    CHECK(!urdos_tdea_cbc(key, 24u, true, data, 1u, sink));
    CHECK(!urdos_tdea_cbc(key, 24u, true, data, 15u, sink));
    CHECK(!urdos_tdea_cbc(key, 12u, false, data, 8u, sink));
    CHECK(!urdos_tdea_mac(key, 8u, URDOS_TDEA_PAD_ZEROS, data, 8u, sink));
    CHECK(!urdos_tdea_mac(key, 16u, (urdos_tdea_pad)7, data, 8u, sink));
    CHECK(!urdos_tdea_mac(key, 16u, URDOS_TDEA_PAD_80, NULL, 3u, sink));
    CHECK(!urdos_des_retail_mac(key, 24u, data, 8u, sink));
    CHECK(!urdos_des_retail_mac(key, 8u, data, 8u, sink));
    CHECK(!urdos_des_retail_mac(key, 16u, NULL, 1u, sink));
    CHECK(!urdos_tdea_kcv(key, 8u, sink));
    for (i = 0u; i < sizeof(sink); i++) {
        CHECK_EQ_U(sink[i], 0xEEu);
    }
    /* Zero octets: CBC and ECB of nothing are nothing; a MAC of nothing is one padded block. */
    CHECK(urdos_tdea_ecb(key, 16u, false, data, 0u, sink));
    CHECK(urdos_tdea_cbc(key, 16u, false, data, 0u, sink));
    CHECK(urdos_tdea_mac(key, 16u, URDOS_TDEA_PAD_ZEROS, NULL, 0u, sink));
    CHECK(urdos_des_retail_mac(key, 16u, NULL, 0u, sink));
}

/* A key record of one component, as PUT KEY or the profile leaves it. */
static void one_component(urdos_sd_record *r, uint8_t version, uint8_t type, const uint8_t *key, uint16_t len)
{
    memset(r, 0, sizeof(*r));
    r->version = version;
    r->id = 1u;
    r->count = 1u;
    r->c[0].type = type;
    r->c[0].len = len;
    r->values_len = len;
    memcpy(r->values, key, len);
}

/*
 * A54: the DES Load File Data Block Signature of GPCS v2.4 section C.3 through
 * urdos_gp_verify, against tests/tdea_vectors.py (pycryptodome's DES and DES3); the key record
 * checks of urdos_sd_key_check and the places urdos_sd_des_key_allowed gives a DES key.
 */
static void test_dap(void)
{
#define DAP_ROW(k, m, o) { k, m, o },
    static const struct {
        const char *key;
        const char *hash;
        const char *sig;
    } rows[] = { TDEA_DAP_LOAD(DAP_ROW) };
#undef DAP_ROW
    urdos_sd_record r;
    uint8_t key[24];
    uint8_t hash[64];
    uint8_t sig[16];
    size_t i;
    size_t n;
    unsigned v;

    CHECK_EQ_U(sizeof(rows) / sizeof(rows[0]), 3u);
    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        CHECK_EQ_U(hex_bytes(rows[i].key, key, sizeof(key)), 16u);
        n = hex_bytes(rows[i].hash, hash, sizeof(hash));
        CHECK_EQ_U(hex_bytes(rows[i].sig, sig, sizeof(sig)), 8u);
        one_component(&r, URDOS_KVN_DAP, URDOS_SD_DES_TYPE, key, 16u);
        CHECK_EQ_U(urdos_gp_verify(&r, hash, n, n, sig, 8u), URDOS_GP_SIG_OK);
        sig[7] ^= 0x01u;
        CHECK_EQ_U(urdos_gp_verify(&r, hash, n, n, sig, 8u), URDOS_GP_SIG_BAD);
        sig[7] ^= 0x01u;
        sig[0] ^= 0x80u;
        CHECK_EQ_U(urdos_gp_verify(&r, hash, n, n, sig, 8u), URDOS_GP_SIG_BAD);
        sig[0] ^= 0x80u;
        /* An AES DAP's 16 octets, or a cut one, are no DES signature. */
        CHECK_EQ_U(urdos_gp_verify(&r, hash, n, n, sig, 16u), URDOS_GP_SIG_BAD);
        CHECK_EQ_U(urdos_gp_verify(&r, hash, n, n, sig, 4u), URDOS_GP_SIG_BAD);
        /* The hash itself changed. */
        hash[0] ^= 0x01u;
        CHECK_EQ_U(urdos_gp_verify(&r, hash, n, n, sig, 8u), URDOS_GP_SIG_BAD);
        hash[0] ^= 0x01u;
        /* The key's halves swapped: not the same key. */
        memcpy(&key[16], key, 8u);
        memmove(key, &key[8], 16u);
        one_component(&r, URDOS_KVN_DAP, URDOS_SD_DES_TYPE, key, 16u);
        CHECK_EQ_U(urdos_gp_verify(&r, hash, n, n, sig, 8u), URDOS_GP_SIG_BAD);
    }
    /* Keying option 2 alone (GPCS v2.4 clause B.1): 24 octets, and single DES, are no key that verifies. */
    memset(key, 0x31, sizeof(key));
    key[8] = 0x45u;
    key[16] = 0x67u;
    one_component(&r, URDOS_KVN_DAP, URDOS_SD_DES_TYPE, key, 24u);
    CHECK_EQ_U(urdos_gp_verify(&r, hash, 32u, 32u, sig, 8u), URDOS_GP_SIG_NO_KEY);
    memset(key, 0x31, 16u);
    one_component(&r, URDOS_KVN_DAP, URDOS_SD_DES_TYPE, key, 16u);
    CHECK_EQ_U(urdos_gp_verify(&r, hash, 32u, 32u, sig, 8u), URDOS_GP_SIG_NO_KEY);
    /* Table C-3: SHA-1's 20 octets are not computed here (D7), so not taken with a DES key either. */
    key[8] = 0x45u;
    one_component(&r, URDOS_KVN_DAP, URDOS_SD_DES_TYPE, key, 16u);
    CHECK_EQ_U(urdos_gp_verify(&r, hash, 20u, 20u, sig, 8u), URDOS_GP_SIG_WEAK);

    /* urdos_sd_key_check: the DAP Verification key '73' takes a DES key of 16 octets that is triple DES. */
    CHECK_EQ_U(urdos_sd_key_check(&r), URDOS_SW_OK);
    one_component(&r, URDOS_KVN_DAP, URDOS_SD_DES_TYPE, key, 24u);
    CHECK_EQ_U(urdos_sd_key_check(&r), URDOS_SW_INCORRECT_DATA);
    memset(key, 0x31, 16u);
    one_component(&r, URDOS_KVN_DAP, URDOS_SD_DES_TYPE, key, 16u);
    CHECK_EQ_U(urdos_sd_key_check(&r), URDOS_SW_INCORRECT_DATA);
    key[8] = 0x45u;
    one_component(&r, URDOS_KVN_TOKEN, URDOS_SD_DES_TYPE, key, 16u);
    CHECK_EQ_U(urdos_sd_key_check(&r), URDOS_SW_INCORRECT_DATA);
    r.c[0].len = 17u;
    CHECK_EQ_U(urdos_sd_key_check(&r), URDOS_SW_INCORRECT_DATA);
    urdos_wipe(&r, sizeof(r));

    /* urdos_sd_des_key_allowed over every version and identifier. */
    for (v = 0u; v <= 0xFFu; v++) {
        uint8_t id;

        for (id = 0u; id <= 4u; id++) {
            bool scp80 = v >= 0x01u && v <= 0x0Fu && id >= 1u && id <= 3u;
            bool dap_set = v == 0x11u && id == 2u;
            bool dap_key = v == 0x73u && id == 1u;

            CHECK_EQ_U(urdos_sd_des_key_allowed((uint8_t)v, id, key, 16u), scp80 || dap_set || dap_key);
            CHECK_EQ_U(urdos_sd_des_key_allowed((uint8_t)v, id, key, 24u), scp80 || dap_set);
        }
    }
    CHECK(!urdos_sd_des_key_allowed(0x01u, 1u, key, 8u));
    CHECK(!urdos_sd_des_key_allowed(0x01u, 1u, NULL, 16u));
    memset(key, 0x31, 16u);
    CHECK(!urdos_sd_des_key_allowed(0x01u, 1u, key, 16u));
}

/* The KIc and KID of an SCP80 key set as the secured packets take them (core/src/rfm.c). */
static void test_ota_keys(void)
{
    urdos_sd_keyset set;
    urdos_ota_keys keys;

    memset(&set, 0, sizeof(set));
    urdos_ota_keys_from_set(NULL, &keys);
    CHECK(keys.kic_len == 0u && keys.kid_len == 0u && keys.cc_len == 0u && !keys.kic_tdea && !keys.kid_tdea);
    set.keys[0].type = URDOS_SD_AES_TYPE;
    set.keys[0].len = 16u;
    set.keys[1].type = URDOS_SD_AES_TYPE;
    set.keys[1].len = 32u;
    set.keys[1].mac_len = 4u;
    set.keys[1].data[31] = 0x5Au;
    urdos_ota_keys_from_set(&set, &keys);
    CHECK(keys.kic_len == 16u && keys.kid_len == 32u && keys.cc_len == 4u && !keys.kic_tdea && !keys.kid_tdea && keys.kid[31] == 0x5Au);
    set.keys[0].type = URDOS_SD_DES_TYPE;
    set.keys[1].type = URDOS_SD_DES_TYPE;
    set.keys[1].len = 24u;
    set.keys[1].data[23] = 0xA5u;
    urdos_ota_keys_from_set(&set, &keys);
    CHECK(keys.kic_len == 16u && keys.kid_len == 24u && keys.cc_len == 8u && keys.kic_tdea && keys.kid_tdea && keys.kid[23] == 0xA5u);
    /* A key of another type (the TLS PSK) is no key of a secured packet. */
    set.keys[0].type = URDOS_KEY_TLS_PSK;
    set.keys[1].type = 0x00u;
    urdos_ota_keys_from_set(&set, &keys);
    CHECK(keys.kic_len == 0u && keys.kid_len == 0u && keys.cc_len == 0u);
    urdos_wipe(&keys, sizeof(keys));
    urdos_wipe(&set, sizeof(set));
}

void test_tdea(void)
{
    test_sp800_20();
    test_weak_keys();
    test_bundles();
    test_modes();
    test_refusals();
    test_dap();
    test_ota_keys();
}
