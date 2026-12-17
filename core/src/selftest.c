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
 * UrdOS: the card's self-test (urdos/selftest.h, register page UX-92).
 *
 * Each test feeds its algorithm the input of a specification's test set, through the same function the card's commands
 * call, and compares the output with the set's answer. A test of a verification also hands it the vector with one bit
 * changed, which has to be refused: a verifier that says yes to everything passes no known answer. The tests change
 * nothing of the card's but what urdos/selftest.h says (a generator in its error state, a latched source).
 *
 * The blinding and the nonce of the curves' functions come from a fixed stream (blind below), not from the card's random
 * numbers: the self-test runs outside a command (urdos_card_random draws only inside one), and every key it uses is a
 * published test key. The library's blinding does not change a result, so the answers are the specification's.
 */
#include "urdos/selftest.h"

#include <string.h>

#include "urdos/crypto.h"
#include "urdos/crypto_ext.h"
#include "urdos/ed25519.h"
#include "urdos/entropy.h"
#include "urdos/milenage.h"
#include "urdos/pq.h"
#include "urdos/random.h"
#include "urdos/store.h"
#include "urdos/tuak.h"
#include "urdos/wipe.h"

uint64_t (*urdos_selftest_clock)(void) = NULL;

static urdos_selftest_report g_last;

#include "selftest_vectors.inc"

#define URDOS_SELFTEST_NAME(id, name) name,
static const char *const NAMES[URDOS_SELFTEST_COUNT] = { URDOS_SELFTEST_TESTS(URDOS_SELFTEST_NAME) };
#undef URDOS_SELFTEST_NAME

const char *urdos_selftest_name(unsigned id)
{
    return (id < URDOS_SELFTEST_COUNT) ? NAMES[id] : NULL;
}

const urdos_selftest_report *urdos_selftest_last(void)
{
    return &g_last;
}

static urdos_selftest_result verdict(bool ok)
{
    return ok ? URDOS_SELFTEST_PASS : URDOS_SELFTEST_FAIL;
}

/* A fixed stream of octets for the library's blinding and the test signature's nonce (xorshift32, never zero). */
static bool blind(void *context, uint8_t *out, size_t len)
{
    uint32_t *x = context;
    size_t i;

    for (i = 0u; i < len; i++) {
        *x ^= *x << 13;
        *x ^= *x >> 17;
        *x ^= *x << 5;
        out[i] = (uint8_t)(*x >> 24);
    }
    return true;
}

/* ---- the ciphers ---- */

/* FIPS 197 Appendix B: the block enciphered, and deciphered back under the inverse schedule. */
static urdos_selftest_result test_aes128(const urdos_selftest_vectors *v)
{
    urdos_aes aes;
    uint8_t out[16];
    uint8_t back[16];
    bool ok = urdos_aes_set_key(&aes, v->aes128_key, 16u, false) && urdos_aes_block(&aes, v->aes128_in, out) &&
              urdos_same_octets(out, v->aes128_out, 16u);

    ok = ok && urdos_aes_set_key(&aes, v->aes128_key, 16u, true) && urdos_aes_block(&aes, out, back) &&
         urdos_same_octets(back, v->aes128_in, 16u);
    urdos_aes_clear(&aes);
    return verdict(ok);
}

/*
 * SP 800-38A F.2.5: CBC under a key of 256 bits over two blocks. The card's CBC starts from the chaining value zero
 * (TS 102 225); the example's IV is the first block's XOR (clause 6.2: C1 = CIPH_K(P1 xor IV)).
 */
static urdos_selftest_result test_aes256_cbc(const urdos_selftest_vectors *v)
{
    uint8_t buffer[32];
    size_t i;
    bool ok;

    memcpy(buffer, v->cbc_plain, sizeof(buffer));
    for (i = 0u; i < 16u; i++) {
        buffer[i] ^= v->cbc_iv[i];
    }
    ok = urdos_aes_cbc(v->cbc_key, 32u, false, buffer, sizeof(buffer), buffer) && urdos_same_octets(buffer, v->cbc_cipher, 32u);
    ok = ok && urdos_aes_cbc(v->cbc_key, 32u, true, buffer, sizeof(buffer), buffer);
    for (i = 0u; i < 16u; i++) {
        buffer[i] ^= v->cbc_iv[i];
    }
    return verdict(ok && urdos_same_octets(buffer, v->cbc_plain, 32u));
}

/* RFC 4493 section 4, example 2 (SP 800-38B's). */
static urdos_selftest_result test_cmac(const urdos_selftest_vectors *v)
{
    uint8_t tag[16];

    return verdict(urdos_aes_cmac(v->cmac_key, 16u, v->cmac_msg, 16u, tag, sizeof(tag)) && urdos_same_octets(tag, v->cmac_tag, 16u));
}

/* ---- the hashes ---- */

static urdos_selftest_result test_sha(const urdos_selftest_vectors *v, urdos_selftest_id id)
{
    uint8_t out[64];

    switch (id) {
    case URDOS_SELFTEST_SHA1:
        return verdict(urdos_sha1(v->abc, URDOS_SELFTEST_ABC_LEN, out) && urdos_same_octets(out, v->sha1, 20u));
    case URDOS_SELFTEST_SHA256:
        return verdict(urdos_sha256(v->abc, URDOS_SELFTEST_ABC_LEN, out) && urdos_same_octets(out, v->sha256, 32u));
    case URDOS_SELFTEST_SHA384:
        return verdict(urdos_sha384(v->abc, URDOS_SELFTEST_ABC_LEN, out) && urdos_same_octets(out, v->sha384, 48u));
    case URDOS_SELFTEST_SHA512:
        return verdict(urdos_sha512(v->abc, URDOS_SELFTEST_ABC_LEN, out) && urdos_same_octets(out, v->sha512, 64u));
    case URDOS_SELFTEST_SHA3_256:
        urdos_sha3_256(v->abc, 0u, out);
        return verdict(urdos_same_octets(out, v->sha3_256, 32u));
    case URDOS_SELFTEST_SHAKE128:
        urdos_shake128(v->abc, 0u, out, 32u);
        return verdict(urdos_same_octets(out, v->shake128, 32u));
    case URDOS_SELFTEST_SHAKE256:
        urdos_shake256(v->abc, 0u, out, 32u);
        return verdict(urdos_same_octets(out, v->shake256, 32u));
    default:
        return URDOS_SELFTEST_FAIL;
    }
}

/* RFC 4231 section 4.3. */
static urdos_selftest_result test_hmac(const urdos_selftest_vectors *v)
{
    uint8_t mac[32];

    return verdict(urdos_hmac_sha256(v->hmac_key, URDOS_SELFTEST_HMAC_KEY_LEN, v->hmac_data, URDOS_SELFTEST_HMAC_DATA_LEN, mac) &&
                   urdos_same_octets(mac, v->hmac_sha256, 32u));
}

/* ---- the curves ---- */

/* TS 33.501 Annex C.4.3.1: the UE's ephemeral key against the home network's public key, as the concealed identity does. */
static urdos_selftest_result test_x25519(const urdos_selftest_vectors *v)
{
    uint32_t stream = 0x2443u;
    uint8_t mine[32];
    uint8_t shared[32];
    bool ok = urdos_x25519(v->a_eph_private, v->a_hn_public, blind, &stream, mine, shared) && urdos_same_octets(mine, v->a_eph_public, 32u) &&
              urdos_same_octets(shared, v->a_shared, 32u);

    urdos_wipe(shared, sizeof(shared));
    return verdict(ok);
}

/* Annex C.4.4.1: the same on secp256r1, the keys compressed. */
static urdos_selftest_result test_p256_ecdh(const urdos_selftest_vectors *v)
{
    uint32_t stream = 0x2444u;
    uint8_t mine[URDOS_P256_COMPRESSED_LEN];
    uint8_t shared[32];
    bool ok = urdos_p256(v->b_eph_private, v->b_hn_public, URDOS_P256_COMPRESSED_LEN, blind, &stream, mine, shared) &&
              urdos_same_octets(mine, v->b_eph_public, URDOS_P256_COMPRESSED_LEN) && urdos_same_octets(shared, v->b_shared, 32u);

    urdos_wipe(shared, sizeof(shared));
    return verdict(ok);
}

/*
 * Annex C.4.3.1 after the shared key: the X9.63 KDF over it with the ephemeral public key as SharedInfo gives the
 * encryption key, the ICB and the MAC key (TS 33.501 C.3.4.1); AES-128 in CTR from the ICB enciphers the plaintext, and
 * the first eight octets of HMAC-SHA-256 over the ciphertext are the tag. Each step goes on from what the step before
 * computed, as the concealed identity does, so that every compare is the only one that sees its value.
 */
static urdos_selftest_result test_ecies_kdf(const urdos_selftest_vectors *v)
{
    uint8_t keys[64];
    uint8_t text[URDOS_SELFTEST_ECIES_TEXT_LEN];
    uint8_t mac[32];
    bool ok = urdos_x963_kdf_sha256(v->a_shared, 32u, v->a_eph_public, 32u, keys, sizeof(keys)) && urdos_same_octets(keys, v->a_enc_key, 16u) &&
              urdos_same_octets(&keys[16], v->a_icb, 16u) && urdos_same_octets(&keys[32], v->a_mac_key, 32u);

    ok = ok && urdos_aes_ctr(keys, 16u, &keys[16], v->a_plain, sizeof(text), text) && urdos_same_octets(text, v->a_cipher, sizeof(text));
    ok = ok && urdos_hmac_sha256(&keys[32], 32u, text, sizeof(text), mac) && urdos_same_octets(mac, v->a_tag, URDOS_SELFTEST_ECIES_TAG_LEN);
    urdos_wipe(keys, sizeof(keys));
    return verdict(ok);
}

/* An INTEGER of DER from 32 octets, big-endian: leading zero octets dropped, one put back before a high bit. */
static size_t der_integer(const uint8_t value[32], uint8_t *out)
{
    size_t at = 0u;
    size_t n;

    while (at < 31u && value[at] == 0u) {
        at++;
    }
    n = 32u - at;
    out[0] = 0x02u;
    if ((value[at] & 0x80u) != 0u) {
        out[1] = (uint8_t)(n + 1u);
        out[2] = 0x00u;
        memcpy(&out[3], &value[at], n);
        return n + 3u;
    }
    out[1] = (uint8_t)n;
    memcpy(&out[2], &value[at], n);
    return n + 2u;
}

/* r || s as the SEQUENCE of two INTEGERs urdos_ec_verify takes (SEC 1 v2 C.5). */
static size_t der_signature(const uint8_t rs[64], uint8_t out[URDOS_EC_SIGNATURE_MAX])
{
    size_t n = der_integer(rs, &out[2]);

    n += der_integer(&rs[32], &out[2u + n]);
    out[0] = 0x30u;
    out[1] = (uint8_t)n;
    return n + 2u;
}

/*
 * RFC 8152 Appendix C.2.1: the signature over the Sig_structure's SHA-256 under the key "11" of C.7.1 holds, and the
 * same signature over a hash with one bit changed is refused.
 */
static urdos_selftest_result test_ecdsa_verify(const urdos_selftest_vectors *v)
{
    uint8_t hash[32];
    uint8_t der[URDOS_EC_SIGNATURE_MAX];
    size_t n = der_signature(v->cose_signature, der);
    bool ok = urdos_sha256(v->cose_tbs, URDOS_SELFTEST_COSE_TBS_LEN, hash) && urdos_ec_verify(URDOS_EC_SECP256R1, v->cose_q, 65u, hash, 32u, der, n);

    hash[31] ^= 0x01u;
    ok = ok && !urdos_ec_verify(URDOS_EC_SECP256R1, v->cose_q, 65u, hash, 32u, der, n);
    return verdict(ok);
}

/* A signature made with the private key "11" of C.7.2 over the same hash verifies under its public key, and not over another. */
static urdos_selftest_result test_ecdsa_sign(const urdos_selftest_vectors *v)
{
    uint32_t stream = 0x0011u;
    uint8_t hash[32];
    uint8_t der[URDOS_EC_SIGNATURE_MAX];
    size_t n = 0u;
    bool ok = urdos_sha256(v->cose_tbs, URDOS_SELFTEST_COSE_TBS_LEN, hash) &&
              urdos_ec_sign(URDOS_EC_SECP256R1, v->cose_d, hash, 32u, blind, &stream, der, &n) &&
              urdos_ec_verify(URDOS_EC_SECP256R1, v->cose_q, 65u, hash, 32u, der, n);

    hash[0] ^= 0x80u;
    ok = ok && !urdos_ec_verify(URDOS_EC_SECP256R1, v->cose_q, 65u, hash, 32u, der, n);
    return verdict(ok);
}

/* RFC 8032 clause 7.1, TEST 1: the signature of the empty message holds; with one bit of S changed it does not. */
static urdos_selftest_result test_ed25519(const urdos_selftest_vectors *v)
{
    uint8_t changed[64];
    bool ok = urdos_ed25519_verify(v->ed_public, NULL, 0u, v->ed_signature);

    memcpy(changed, v->ed_signature, sizeof(changed));
    changed[32] ^= 0x01u;
    return verdict(ok && !urdos_ed25519_verify(v->ed_public, NULL, 0u, changed));
}

/* ---- the post-quantum algorithms ---- */

/*
 * NIST ACVP ML-DSA sigVer, tcId 32: the signature holds over the message and context (FIPS 204 Algorithm 3); with the
 * message's bit 0 changed it is refused. A verifier without memory for its work area could not tell.
 */
static urdos_selftest_result test_mldsa(const urdos_selftest_vectors *v)
{
    urdos_pq_buffer pk = { v->mldsa_pk, URDOS_SELFTEST_MLDSA_PK_LEN };
    urdos_pq_buffer sig = { v->mldsa_sig, URDOS_SELFTEST_MLDSA_SIG_LEN };
    uint8_t changed[URDOS_SELFTEST_MLDSA_MSG_LEN];
    urdos_pq_verdict good = urdos_mldsa_verify(URDOS_MLDSA_65, urdos_pq_buffer_read, &pk, 0u, urdos_pq_buffer_read, &sig, 0u, v->mldsa_ctx,
                                               URDOS_SELFTEST_MLDSA_CTX_LEN, v->mldsa_msg, URDOS_SELFTEST_MLDSA_MSG_LEN);
    urdos_pq_verdict bad;

    if (good == URDOS_PQ_NO_MEMORY) {
        return URDOS_SELFTEST_NOT_LOOKED;
    }
    memcpy(changed, v->mldsa_msg, sizeof(changed));
    changed[0] ^= 0x01u;
    bad = urdos_mldsa_verify(URDOS_MLDSA_65, urdos_pq_buffer_read, &pk, 0u, urdos_pq_buffer_read, &sig, 0u, v->mldsa_ctx, URDOS_SELFTEST_MLDSA_CTX_LEN,
                             changed, sizeof(changed));
    if (bad == URDOS_PQ_NO_MEMORY) {
        return URDOS_SELFTEST_NOT_LOOKED;
    }
    return verdict(good == URDOS_PQ_OK && bad == URDOS_PQ_BAD);
}

/* NIST ACVP ML-KEM encapsulation, tcId 26: the shared key, and the ciphertext by its SHA3-256 (FIPS 203 Algorithm 17). */
static urdos_selftest_result test_mlkem(const urdos_selftest_vectors *v)
{
    uint8_t ct[URDOS_SELFTEST_MLKEM_CT_LEN];
    uint8_t shared[URDOS_MLKEM_SHARED_LEN];
    uint8_t digest[32];
    urdos_pq_verdict verdict_of = urdos_mlkem_encaps(URDOS_MLKEM_768, v->mlkem_ek, URDOS_SELFTEST_MLKEM_EK_LEN, v->mlkem_m, shared, ct, sizeof(ct));
    bool ok;

    if (verdict_of == URDOS_PQ_NO_MEMORY) {
        return URDOS_SELFTEST_NOT_LOOKED;
    }
    ok = verdict_of == URDOS_PQ_OK;
    if (ok) {
        urdos_sha3_256(ct, sizeof(ct), digest);
        ok = urdos_same_octets(digest, v->mlkem_ct_sha3, 32u) && urdos_same_octets(shared, v->mlkem_k, URDOS_MLKEM_SHARED_LEN);
    }
    urdos_wipe(shared, sizeof(shared));
    return verdict(ok);
}

/* ---- the network's algorithms ---- */

/* TS 35.208 clause 4.3, test set 1: OPc, f1, f1*, f2, f3, f4, f5 and f5* with the constants of TS 35.206 clause 4.1. */
static urdos_selftest_result test_milenage(const urdos_selftest_vectors *v)
{
    uint8_t opc[16], mac_a[8], mac_s[8], res[8], ck[16], ik[16], ak[6], ak_s[6];
    bool ok = urdos_milenage_opc(v->mil_k, v->mil_op, opc) && urdos_same_octets(opc, v->mil_opc, 16u) &&
              urdos_milenage_f1(v->mil_k, v->mil_opc, &urdos_milenage_default, v->mil_rand, v->mil_sqn, v->mil_amf, mac_a, mac_s) &&
              urdos_milenage_f2345(v->mil_k, v->mil_opc, &urdos_milenage_default, v->mil_rand, res, ck, ik, ak, ak_s);

    ok = ok && urdos_same_octets(mac_a, v->mil_f1, 8u) && urdos_same_octets(mac_s, v->mil_f1s, 8u) && urdos_same_octets(res, v->mil_f2, 8u) &&
         urdos_same_octets(ck, v->mil_f3, 16u) && urdos_same_octets(ik, v->mil_f4, 16u) && urdos_same_octets(ak, v->mil_f5, 6u) &&
         urdos_same_octets(ak_s, v->mil_f5s, 6u);
    urdos_wipe(ck, sizeof(ck));
    urdos_wipe(ik, sizeof(ik));
    return verdict(ok);
}

/* TS 35.233 clause 6, test set 1: TOPc, f1, f1*, f2 to f5 and f5*, at the set's lengths. */
static urdos_selftest_result test_tuak(const urdos_selftest_vectors *v)
{
    static const urdos_tuak_sizes sizes = { 16u, 8u, URDOS_SELFTEST_TUAK_RES_LEN, 16u, 16u, 1u };
    uint8_t topc[32], mac_a[8], mac_s[8], res[URDOS_SELFTEST_TUAK_RES_LEN], ck[16], ik[16], ak[6], ak_s[6];
    bool ok = urdos_tuak_topc(&sizes, v->tuak_k, v->tuak_top, topc) && urdos_same_octets(topc, v->tuak_topc, 32u) &&
              urdos_tuak_f1(&sizes, v->tuak_k, v->tuak_topc, v->tuak_rand, v->tuak_sqn, v->tuak_amf, mac_a, mac_s) &&
              urdos_tuak_f2345(&sizes, v->tuak_k, v->tuak_topc, v->tuak_rand, res, ck, ik, ak, ak_s);

    ok = ok && urdos_same_octets(mac_a, v->tuak_f1, 8u) && urdos_same_octets(mac_s, v->tuak_f1s, 8u) &&
         urdos_same_octets(res, v->tuak_f2, URDOS_SELFTEST_TUAK_RES_LEN) && urdos_same_octets(ck, v->tuak_f3, 16u) &&
         urdos_same_octets(ik, v->tuak_f4, 16u) && urdos_same_octets(ak, v->tuak_f5, 6u) && urdos_same_octets(ak_s, v->tuak_f5s, 6u);
    urdos_wipe(ck, sizeof(ck));
    urdos_wipe(ik, sizeof(ik));
    return verdict(ok);
}

/* ---- the random numbers ---- */

/*
 * SP 800-90A r1 clause 11.3: the generator's known answer (urdos_random_self_test, which the card runs at every start).
 * A failure enters the error state of clause 11.4; one already entered is reported and kept, never cleared here.
 */
static urdos_selftest_result test_drbg(urdos_card *card)
{
    bool ok = !urdos_random_in_error() && urdos_random_self_test();

    if (!ok && card != NULL) {
        urdos_random_clear(&card->random);
    }
    return verdict(ok);
}

/* The health tests' own source: a sample stuck at 0, or the octets of SHAKE128 over the empty string. */
typedef struct {
    bool stuck;
    urdos_shake shake;
} health_source;

static bool health_samples(void *context, uint8_t *out, size_t count)
{
    health_source *source = context;

    if (source->stuck) {
        memset(out, 0, count);
    } else {
        urdos_shake_squeeze(&source->shake, out, count);
    }
    return true;
}

/*
 * SP 800-90B clause 4.4.1's example: a claim of H = 2.0 bits per sample at alpha = 2^-20 gives the Repetition Count
 * Test the cutoff 11; a source stuck at one value is refused by that test at its 11th sample, and a source of good
 * samples passes the whole start-up test (every continuous test of the card, clause 4.3 item 4).
 */
static urdos_selftest_result test_entropy_health(const urdos_selftest_vectors *v)
{
    health_source source;
    urdos_entropy e;
    urdos_entropy_claim claim = { health_samples, &source, 8u, v->entropy_h_milli, v->entropy_alpha_log2 };
    bool ok;

    memset(&source, 0, sizeof(source));
    source.stuck = true;
    /* The sample the test fails at is its cutoff: e.tested, not e.cut.rct, so that the count is held and not the figure alone. */
    ok = urdos_entropy_init(&e, &claim) && urdos_entropy_start(&e) == URDOS_ENTROPY_FAIL_RCT && e.tested == v->entropy_rct_cutoff;
    source.stuck = false;
    urdos_shake_init(&source.shake, URDOS_SHAKE128_RATE);
    urdos_shake_finish(&source.shake, URDOS_SHAKE_PAD);
    ok = ok && urdos_entropy_init(&e, &claim) && urdos_entropy_start(&e) == URDOS_ENTROPY_OK;
    return verdict(ok);
}

/*
 * The card's own source: its start-up test run again, as the on-demand test of SP 800-90B clause 4.2, the samples
 * discarded. A source already latched is reported and left latched (register page UX-16: for the rest of the card
 * session); a failure here latches it, and the session's generator goes, so that no draw follows.
 */
static urdos_selftest_result test_entropy_source(urdos_card *card)
{
    urdos_entropy *e = (card != NULL) ? card->entropy : NULL;

    if (e == NULL) {
        return URDOS_SELFTEST_NONE;
    }
    if ((e->state == URDOS_ENTROPY_OK || e->state == URDOS_ENTROPY_NOT_STARTED) && urdos_entropy_start(e) == URDOS_ENTROPY_OK) {
        return URDOS_SELFTEST_PASS;
    }
    urdos_random_clear(&card->random);
    return URDOS_SELFTEST_FAIL;
}

/* ---- the store ---- */

static uint64_t big_endian(const uint8_t *in, size_t n)
{
    uint64_t x = 0u;
    size_t i;

    for (i = 0u; i < n; i++) {
        x = (x << 8) | in[i];
    }
    return x;
}

/* The check values of the store's page checksums: CRC-32 (versions 1 and 2) and CRC-64 (version 3) of "123456789". */
static urdos_selftest_result test_store_checksum(const urdos_selftest_vectors *v)
{
    return verdict(urdos_crc32(0u, v->check_text, URDOS_SELFTEST_CHECK_LEN) == (uint32_t)big_endian(v->crc32, 4u) &&
                   urdos_crc64(0u, v->check_text, URDOS_SELFTEST_CHECK_LEN) == big_endian(v->crc64, 8u));
}

/* ---- the run ---- */

static urdos_selftest_result run_one(urdos_card *card, urdos_selftest_id id, const urdos_selftest_vectors *v)
{
    switch (id) {
    case URDOS_SELFTEST_AES128:
        return test_aes128(v);
    case URDOS_SELFTEST_AES256_CBC:
        return test_aes256_cbc(v);
    case URDOS_SELFTEST_AES_CMAC:
        return test_cmac(v);
    case URDOS_SELFTEST_SHA1:
    case URDOS_SELFTEST_SHA256:
    case URDOS_SELFTEST_SHA384:
    case URDOS_SELFTEST_SHA512:
    case URDOS_SELFTEST_SHA3_256:
    case URDOS_SELFTEST_SHAKE128:
    case URDOS_SELFTEST_SHAKE256:
        return test_sha(v, id);
    case URDOS_SELFTEST_HMAC_SHA256:
        return test_hmac(v);
    case URDOS_SELFTEST_X25519:
        return test_x25519(v);
    case URDOS_SELFTEST_P256_ECDH:
        return test_p256_ecdh(v);
    case URDOS_SELFTEST_ECIES_KDF:
        return test_ecies_kdf(v);
    case URDOS_SELFTEST_ECDSA_VERIFY:
        return test_ecdsa_verify(v);
    case URDOS_SELFTEST_ECDSA_SIGN:
        return test_ecdsa_sign(v);
    case URDOS_SELFTEST_ED25519:
        return test_ed25519(v);
    case URDOS_SELFTEST_MLDSA:
        return test_mldsa(v);
    case URDOS_SELFTEST_MLKEM:
        return test_mlkem(v);
    case URDOS_SELFTEST_MILENAGE:
        return test_milenage(v);
    case URDOS_SELFTEST_TUAK:
        return test_tuak(v);
    case URDOS_SELFTEST_DRBG:
        return test_drbg(card);
    case URDOS_SELFTEST_ENTROPY_HEALTH:
        return test_entropy_health(v);
    case URDOS_SELFTEST_ENTROPY_SOURCE:
        return test_entropy_source(card);
    case URDOS_SELFTEST_STORE_CHECKSUM:
        return test_store_checksum(v);
    default:
        return URDOS_SELFTEST_FAIL;
    }
}

static uint32_t since(uint64_t from)
{
    uint64_t now = (urdos_selftest_clock != NULL) ? urdos_selftest_clock() : 0u;
    uint64_t d = now - from;

    return (d > 0xFFFFFFFFu) ? 0xFFFFFFFFu : (uint32_t)d;
}

bool urdos_selftest_run(urdos_card *card, uint32_t which, const urdos_selftest_vectors *vectors, urdos_selftest_report *report)
{
    uint64_t start = (urdos_selftest_clock != NULL) ? urdos_selftest_clock() : 0u;
    bool ok = true;
    unsigned id;

    memset(report, 0, sizeof(*report));
    report->count = URDOS_SELFTEST_COUNT;
    for (id = 0u; id < URDOS_SELFTEST_COUNT; id++) {
        uint64_t from = (urdos_selftest_clock != NULL) ? urdos_selftest_clock() : 0u;

        if ((which & (1u << id)) == 0u) {
            report->result[id] = URDOS_SELFTEST_NOT_RUN;
            continue;
        }
        report->result[id] = (uint8_t)run_one(card, (urdos_selftest_id)id, vectors);
        report->micros[id] = since(from);
        if (report->result[id] == URDOS_SELFTEST_FAIL) {
            ok = false;
        }
    }
    report->total_micros = since(start);
    g_last = *report;
    return ok;
}

static void put32(uint8_t *out, uint32_t x)
{
    out[0] = (uint8_t)(x >> 24);
    out[1] = (uint8_t)(x >> 16);
    out[2] = (uint8_t)(x >> 8);
    out[3] = (uint8_t)x;
}

size_t urdos_selftest_encode(const urdos_selftest_report *report, uint8_t *out, size_t cap)
{
    size_t n = 6u + 5u * (size_t)report->count;
    unsigned i;

    if (report->count > URDOS_SELFTEST_COUNT || cap < n) {
        return 0u;
    }
    out[0] = URDOS_SELFTEST_FORMAT;
    out[1] = report->count;
    put32(&out[2], report->total_micros);
    for (i = 0u; i < report->count; i++) {
        out[6u + 5u * i] = report->result[i];
        put32(&out[7u + 5u * i], report->micros[i]);
    }
    return n;
}

bool urdos_selftest_decode(const uint8_t *in, size_t len, urdos_selftest_report *report)
{
    unsigned i;

    memset(report, 0, sizeof(*report));
    if (len < 6u || in[0] != URDOS_SELFTEST_FORMAT || in[1] > URDOS_SELFTEST_COUNT || len != 6u + 5u * (size_t)in[1]) {
        return false;
    }
    report->count = in[1];
    report->total_micros = (uint32_t)big_endian(&in[2], 4u);
    for (i = 0u; i < report->count; i++) {
        if (in[6u + 5u * i] > URDOS_SELFTEST_NOT_RUN) {
            memset(report, 0, sizeof(*report));
            return false;
        }
        report->result[i] = in[6u + 5u * i];
        report->micros[i] = (uint32_t)big_endian(&in[7u + 5u * i], 4u);
    }
    return true;
}
