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
 * UrdOS tests: the card's self-test (urdos/selftest.h, UX-92) against functions that lie.
 *
 * A known answer of a verification proves nothing when the verifier says yes to everything: each test of a verification
 * also hands it a changed input, which has to be refused. This program is linked with the verifiers wrapped
 * (-Wl,--wrap=..., meson.build): by default a wrapper passes the call on to the card's own function; set to lie, it says
 * yes to everything, or "no memory", and the self-test has to report that test failed, or not looked at, and nothing
 * else. The link's answer carries the failure too.
 */
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "urdos/crypto_ext.h"
#include "urdos/crypto.h"
#include "urdos/ed25519.h"
#include "urdos/entropy.h"
#include "urdos/link.h"
#include "urdos/pq.h"
#include "urdos/random.h"
#include "urdos/selftest.h"

int urdos_test_failures;
int urdos_test_checks;

void urdos_test_skip(const char *what)
{
    printf("skipped: %s\n", what);
}

/*
 * What a wrapper does: pass the call on, say yes, or say "no memory" (from the given call of the run on); for the
 * functions that compute, a wrong result (WRONG), or a fixed verdict (OK_ALWAYS, FAIL_ALWAYS).
 */
enum { PASS_ON, YES, NO_MEMORY, WRONG, OK_ALWAYS, FAIL_ALWAYS };
static int g_aes_decrypt;
static int g_cbc_decrypt;
static int g_drbg;
static int g_entropy;
static int g_ec;
static int g_ed;
static int g_mldsa;
static unsigned g_mldsa_calls;
static unsigned g_mldsa_from;
static int g_mlkem;

bool __real_urdos_ec_verify(uint8_t curve, const uint8_t *q, size_t q_len, const uint8_t *hash, size_t hash_len, const uint8_t *signature,
                            size_t signature_len);
bool __wrap_urdos_ec_verify(uint8_t curve, const uint8_t *q, size_t q_len, const uint8_t *hash, size_t hash_len, const uint8_t *signature,
                            size_t signature_len);
bool __wrap_urdos_ec_verify(uint8_t curve, const uint8_t *q, size_t q_len, const uint8_t *hash, size_t hash_len, const uint8_t *signature,
                            size_t signature_len)
{
    return (g_ec == YES) || __real_urdos_ec_verify(curve, q, q_len, hash, hash_len, signature, signature_len);
}

bool __real_urdos_ed25519_verify(const uint8_t public_key[URDOS_ED25519_KEY_LEN], const uint8_t *message, size_t len,
                                 const uint8_t signature[URDOS_ED25519_SIGNATURE_LEN]);
bool __wrap_urdos_ed25519_verify(const uint8_t public_key[URDOS_ED25519_KEY_LEN], const uint8_t *message, size_t len,
                                 const uint8_t signature[URDOS_ED25519_SIGNATURE_LEN]);
bool __wrap_urdos_ed25519_verify(const uint8_t public_key[URDOS_ED25519_KEY_LEN], const uint8_t *message, size_t len,
                                 const uint8_t signature[URDOS_ED25519_SIGNATURE_LEN])
{
    return (g_ed == YES) || __real_urdos_ed25519_verify(public_key, message, len, signature);
}

urdos_pq_verdict __real_urdos_mldsa_verify(uint8_t set, urdos_pq_read *pk, void *pk_ctx, uint32_t pk_at, urdos_pq_read *sig, void *sig_ctx,
                                           uint32_t sig_at, const uint8_t *ctx, size_t ctx_len, const uint8_t *msg, size_t msg_len);
urdos_pq_verdict __wrap_urdos_mldsa_verify(uint8_t set, urdos_pq_read *pk, void *pk_ctx, uint32_t pk_at, urdos_pq_read *sig, void *sig_ctx,
                                           uint32_t sig_at, const uint8_t *ctx, size_t ctx_len, const uint8_t *msg, size_t msg_len);
urdos_pq_verdict __wrap_urdos_mldsa_verify(uint8_t set, urdos_pq_read *pk, void *pk_ctx, uint32_t pk_at, urdos_pq_read *sig, void *sig_ctx,
                                           uint32_t sig_at, const uint8_t *ctx, size_t ctx_len, const uint8_t *msg, size_t msg_len)
{
    g_mldsa_calls++;
    if (g_mldsa == YES) {
        return URDOS_PQ_OK;
    }
    if (g_mldsa == NO_MEMORY && g_mldsa_calls >= g_mldsa_from) {
        return URDOS_PQ_NO_MEMORY;
    }
    return __real_urdos_mldsa_verify(set, pk, pk_ctx, pk_at, sig, sig_ctx, sig_at, ctx, ctx_len, msg, msg_len);
}

urdos_pq_verdict __real_urdos_mlkem_encaps(uint8_t set, const uint8_t *ek, size_t ek_len, const uint8_t m[32], uint8_t shared[URDOS_MLKEM_SHARED_LEN],
                                           uint8_t *ct, size_t ct_cap);
urdos_pq_verdict __wrap_urdos_mlkem_encaps(uint8_t set, const uint8_t *ek, size_t ek_len, const uint8_t m[32], uint8_t shared[URDOS_MLKEM_SHARED_LEN],
                                           uint8_t *ct, size_t ct_cap);
urdos_pq_verdict __wrap_urdos_mlkem_encaps(uint8_t set, const uint8_t *ek, size_t ek_len, const uint8_t m[32], uint8_t shared[URDOS_MLKEM_SHARED_LEN],
                                           uint8_t *ct, size_t ct_cap)
{
    if (g_mlkem == NO_MEMORY) {
        return URDOS_PQ_NO_MEMORY;
    }
    if (g_mlkem == YES) {
        /* "OK" with nothing computed: a ciphertext and a key of zeros. */
        memset(shared, 0, URDOS_MLKEM_SHARED_LEN);
        memset(ct, 0, ct_cap);
        return URDOS_PQ_OK;
    }
    return __real_urdos_mlkem_encaps(set, ek, ek_len, m, shared, ct, ct_cap);
}

/* A decryption key schedule made from another key: the inverse cipher gives another block. */
bool __real_urdos_aes_set_key(urdos_aes *aes, const uint8_t *key, size_t len, bool decrypt);
bool __wrap_urdos_aes_set_key(urdos_aes *aes, const uint8_t *key, size_t len, bool decrypt);
bool __wrap_urdos_aes_set_key(urdos_aes *aes, const uint8_t *key, size_t len, bool decrypt)
{
    uint8_t other[32];

    if (g_aes_decrypt == WRONG && decrypt && len <= sizeof(other)) {
        memcpy(other, key, len);
        other[0] ^= 0x01u;
        return __real_urdos_aes_set_key(aes, other, len, decrypt);
    }
    return __real_urdos_aes_set_key(aes, key, len, decrypt);
}

/* CBC decryption with its last octet changed. */
bool __real_urdos_aes_cbc(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t *in, size_t len, uint8_t *out);
bool __wrap_urdos_aes_cbc(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t *in, size_t len, uint8_t *out);
bool __wrap_urdos_aes_cbc(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t *in, size_t len, uint8_t *out)
{
    bool ok = __real_urdos_aes_cbc(key, key_len, decrypt, in, len, out);

    if (g_cbc_decrypt == WRONG && decrypt && len > 0u) {
        out[len - 1u] ^= 0x01u;
    }
    return ok;
}

/* The generator's known answer that fails. */
bool __real_urdos_random_self_test(void);
bool __wrap_urdos_random_self_test(void);
bool __wrap_urdos_random_self_test(void)
{
    return (g_drbg == FAIL_ALWAYS) ? false : __real_urdos_random_self_test();
}

/* A start-up test whose verdict is fixed, whatever the samples (the samples are taken all the same). */
urdos_entropy_state __real_urdos_entropy_start(urdos_entropy *e);
urdos_entropy_state __wrap_urdos_entropy_start(urdos_entropy *e);
urdos_entropy_state __wrap_urdos_entropy_start(urdos_entropy *e)
{
    urdos_entropy_state state = __real_urdos_entropy_start(e);

    if (g_entropy == OK_ALWAYS) {
        return URDOS_ENTROPY_OK;
    }
    if (g_entropy == FAIL_ALWAYS) {
        return URDOS_ENTROPY_FAIL_RCT;
    }
    return state;
}

/* Only the tests in `fails` failed and only those in `unseen` were not looked at; the rest passed (no card: no source). */
static bool only(const urdos_selftest_report *r, uint32_t fails, uint32_t unseen)
{
    unsigned id;

    for (id = 0u; id < URDOS_SELFTEST_COUNT; id++) {
        uint8_t want = ((fails >> id) & 1u)    ? URDOS_SELFTEST_FAIL
                       : ((unseen >> id) & 1u) ? URDOS_SELFTEST_NOT_LOOKED
                       : (id == URDOS_SELFTEST_ENTROPY_SOURCE) ? URDOS_SELFTEST_NONE
                                                               : URDOS_SELFTEST_PASS;

        if (r->result[id] != want) {
            printf("selftest liars: test %u (%s) gave %u, wanted %u\n", id, urdos_selftest_name(id), r->result[id], want);
            return false;
        }
    }
    return true;
}

#define BIT(id) (1u << URDOS_SELFTEST_##id)

static void run_expect(uint32_t fails, uint32_t unseen)
{
    urdos_selftest_report r;
    bool ok = urdos_selftest_run(NULL, URDOS_SELFTEST_ALL, &urdos_selftest_builtin, &r);

    CHECK(ok == (fails == 0u));
    CHECK(only(&r, fails, unseen));
}

int main(void)
{
    static urdos_card card;
    static urdos_link_frame request;
    static urdos_link_frame answer;
    urdos_selftest_report r;

    urdos_crypto_arena_init();
    /* Honest: every test passes. */
    run_expect(0u, 0u);
    /* Verifiers that say yes: the refusal of the changed input is what fails. */
    g_ec = YES;
    run_expect(BIT(ECDSA_VERIFY) | BIT(ECDSA_SIGN), 0u);
    g_ec = PASS_ON;
    g_ed = YES;
    run_expect(BIT(ED25519), 0u);
    g_ed = PASS_ON;
    g_mldsa = YES;
    run_expect(BIT(MLDSA), 0u);
    /* No memory for the work area: not looked at, never failed; at the first call and at the second (the changed message). */
    g_mldsa = NO_MEMORY;
    g_mldsa_calls = 0u;
    g_mldsa_from = 1u;
    run_expect(0u, BIT(MLDSA));
    g_mldsa_calls = 0u;
    g_mldsa_from = 2u;
    run_expect(0u, BIT(MLDSA));
    CHECK_EQ_U(g_mldsa_calls, 2u);
    g_mldsa = PASS_ON;
    g_mlkem = NO_MEMORY;
    run_expect(0u, BIT(MLKEM));
    g_mlkem = YES;
    run_expect(BIT(MLKEM), 0u);
    g_mlkem = PASS_ON;
    /* The inverse cipher and CBC's decryption wrong: the way back is held too. */
    g_aes_decrypt = WRONG;
    run_expect(BIT(AES128), 0u);
    g_aes_decrypt = PASS_ON;
    g_cbc_decrypt = WRONG;
    run_expect(BIT(AES256_CBC), 0u);
    g_cbc_decrypt = PASS_ON;
    /* The generator's known answer wrong. */
    g_drbg = FAIL_ALWAYS;
    run_expect(BIT(DRBG), 0u);
    g_drbg = PASS_ON;
    /* Health tests that refuse nothing, and that refuse everything. */
    g_entropy = OK_ALWAYS;
    run_expect(BIT(ENTROPY_HEALTH), 0u);
    g_entropy = FAIL_ALWAYS;
    run_expect(BIT(ENTROPY_HEALTH), 0u);
    g_entropy = PASS_ON;
    /* The link carries the failure: its report has test ED25519 failed, and only it. */
    g_ed = YES;
    /* A card that was never started: the request is served all the same, and no source is there to test. */
    request.type = URDOS_LINK_SELF_TEST;
    request.sequence = 7u;
    urdos_link_answer(&card, "liar", &request, &answer);
    CHECK(answer.type == (URDOS_LINK_SELF_TEST | URDOS_LINK_ANSWER) && answer.length == URDOS_SELFTEST_ENCODED_MAX);
    CHECK(answer.payload[6u + 5u * URDOS_SELFTEST_ED25519] == URDOS_SELFTEST_FAIL);
    CHECK(urdos_selftest_decode(answer.payload, answer.length, &r) && only(&r, BIT(ED25519), 0u));
    g_ed = PASS_ON;
    printf("selftest liars: %d checks, %d failed\n", urdos_test_checks, urdos_test_failures);
    return (urdos_test_failures == 0) ? 0 : 1;
}
