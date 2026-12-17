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
 * UrdOS: first-order Boolean masking of the card's AES and Keccak where a long-term key goes in (GSMA
 * SGP.25 v2.1 clause 6.1.6, FPT_EMS.1.1/Base: "the TOE does not emit emissions over its attack surface
 * in such amount that these emissions enable access to" D.SECRETS and the keys of D.PROFILE_NAA_PARAMS,
 * the software share of X2). Every intermediate value the masked functions compute is a secret value XOR
 * a mask drawn for this command, or a value of masks alone; the masks come from the source the command
 * armed (urdos_card_random, inside the command), never from a constant or from an earlier command. Where
 * no command armed a source (the image tool, a test of the plain functions), Milenage and Tuak run
 * unmasked; where one is armed and a draw fails, they fail: never a fallback to the unmasked path.
 */
#ifndef URDOS_MASK_H
#define URDOS_MASK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Whether AUTHENTICATE and EAP-AKA arm masks (the build option `masking`, URDOS_CRYPTO_MASKING; a test may set it). */
bool urdos_mask_enabled(void);
void urdos_mask_set_enabled(bool on);

/* The command's source of masks. Armed by a handler that runs a long-term key, disarmed before it answers. */
typedef bool urdos_mask_source(void *context, uint8_t *out, size_t len);
void urdos_mask_arm(urdos_mask_source *source, void *context);
void urdos_mask_disarm(void);
/*
 * The card's command frame arms a source for every command (core/src/card.c), and a handler that arms one
 * of its own inside it (AUTHENTICATE) gives the frame's back when it is done: push keeps what was armed in
 * `saved`, the caller's, and pop arms it again. No stack of the module's own: each level holds its own.
 */
typedef struct {
    urdos_mask_source *source;
    void *context;
} urdos_mask_saved;
void urdos_mask_push(urdos_mask_source *source, void *context, urdos_mask_saved *saved);
void urdos_mask_pop(urdos_mask_saved *saved);
bool urdos_mask_armed(void);
/* `len` fresh octets from the armed source (in requests of at most 256); false when none is armed or it failed. */
bool urdos_mask_draw(uint8_t *out, size_t len);
/* The octets drawn since the program started: how the tests see that masks were drawn, and how many. */
uint32_t urdos_mask_drawn(void);

/*
 * AES encryption (FIPS 197 clause 5.1) under first-order masking: the S-box recomputed as S'(x xor m) = S(x) xor m'
 * for each key, MixColumns' input masked by m1 to m4 per row, its output by their MixColumns, the key schedule
 * computed on the key under a mask of its length, each word's mask followed beside it (clause 5.2). 6 + the key's
 * length octets drawn per key.
 */
typedef struct {
    uint8_t sbox[256];      /* S(x xor m) xor mo; for a decryption schedule InvS(x xor m) xor mo */
    uint8_t rk[15][16];     /* round key r xor (mcol_out[row] xor m), the last xor mo */
    uint8_t m;              /* the state's mask before SubBytes */
    uint8_t mo;             /* the S-box's output mask */
    uint8_t mrow[4];        /* MixColumns' input mask, per row */
    uint8_t mcol_out[4];    /* MixColumns of mrow: its output mask, per row (InvMixColumns of mrow when decrypting) */
    uint8_t rounds;
    bool ready;
    bool decrypt;           /* A schedule of the inverse cipher (FIPS 197 clause 5.3) */
} urdos_aes_masked;

/* False for a length other than 16, 24 or 32, or when the masks cannot be drawn: the schedule is then cleared. */
bool urdos_aes_masked_set_key(urdos_aes_masked *aes, const uint8_t *key, size_t len);
/*
 * One block: `in` is the plaintext XOR `in_mask`, `out` gets the ciphertext XOR `out_mask` (the caller's masks, so that
 * a mode keeps its own values masked from one block to the next). `out` may be `in`.
 */
bool urdos_aes_masked_encrypt(const urdos_aes_masked *aes, const uint8_t in[16], const uint8_t in_mask[16], uint8_t out[16],
                              const uint8_t out_mask[16]);
/*
 * Clause 5.2's key expansion on `key` under `key_mask` (its length), with the S-box and masks of `aes`: word i is
 * w[i] xor wm[i], wm computed from masks alone. urdos_aes_masked_set_key's own step, given to the tests to look at.
 */
#define URDOS_AES_MASKED_WORDS 60u
void urdos_aes_masked_expand(const urdos_aes_masked *aes, const uint8_t *key, size_t len, const uint8_t *key_mask,
                             uint8_t w[URDOS_AES_MASKED_WORDS][4], uint8_t wm[URDOS_AES_MASKED_WORDS][4]);
/* The tests' view of the inside: the state after the first AddRoundKey and `rounds` whole rounds (fewer than the last), masked by `m`. */
bool urdos_aes_masked_state(const urdos_aes_masked *aes, const uint8_t in[16], const uint8_t in_mask[16], unsigned rounds,
                            uint8_t state[16]);
void urdos_aes_masked_clear(urdos_aes_masked *aes);

/*
 * A424: the inverse cipher (FIPS 197 clause 5.3, Algorithm 3) under the same masking. Its schedule is the forward
 * expansion of clause 5.2 with each round key's mask converted to the one the inverse round expects: m before the
 * first InvSubBytes, mo xor the row's InvMixColumns input mask after the others, mo before the last AddRoundKey;
 * the S-box table is InvS(x xor m) xor mo. The masks: 6 + the key's length octets per key, as encrypting.
 */
bool urdos_aes_masked_set_key_decrypt(urdos_aes_masked *aes, const uint8_t *key, size_t len);
/* One block: `in` the ciphertext XOR `in_mask`, `out` the plaintext XOR `out_mask`. `out` may be `in`. */
bool urdos_aes_masked_decrypt(const urdos_aes_masked *aes, const uint8_t in[16], const uint8_t in_mask[16], uint8_t out[16],
                              const uint8_t out_mask[16]);

/*
 * The modes of the long-term keys' users over the masked cipher. The key is masked once per call (its schedule), the
 * value that chains one block to the next carries one mask drawn per call, and only what the mode gives out (a
 * ciphertext, a plaintext, a MAC) leaves unmasked. Masks: 6 + the key's length + 16 octets per call, 16 more for CMAC's
 * L. False for what the library refuses as well (a length, a key) and when a draw fails; the output is then wiped.
 */
/* CBC (NIST SP 800-38A clause 6.2) under `iv` (NULL: zero, as TS 102 225 v19 clause 5.1.2 asks), whole blocks; `out` may be `in`. */
bool urdos_aes_masked_cbc(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t *iv, const uint8_t *in, size_t len, uint8_t *out);
/* CMAC (NIST SP 800-38B clause 6.2): the subkeys of clause 6.1 kept masked (doubling in GF(2^128) is linear). */
bool urdos_aes_masked_cmac(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t len, uint8_t *mac, size_t mac_len);
/* One block in either direction (a key check value, a ciphered load file's block). `out` may be `in`. */
bool urdos_aes_masked_block(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t in[16], uint8_t out[16]);

/*
 * What a user of a long-term AES key calls in place of urdos/crypto.h's urdos_aes_cbc, urdos_aes_cmac and one block
 * of urdos_aes_block: the masked mode when a command armed a source, the library's otherwise (the image tool, a
 * test of a plain function). With masking enabled and nothing armed, the run is counted (urdos_mask_plain): the
 * tests hold that no command runs a long-term key plain. Never a fallback: a failed draw is a false answer.
 */
bool urdos_mask_aes_cbc(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t *in, size_t len, uint8_t *out);
bool urdos_mask_aes_cmac(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t len, uint8_t *mac, size_t mac_len);
bool urdos_mask_aes_block(const uint8_t *key, size_t key_len, bool decrypt, const uint8_t in[16], uint8_t out[16]);
/* How many runs of a long-term key went plain while masking was enabled and no source armed, since the program started. */
uint32_t urdos_mask_plain(void);
/* A user with a schedule of its own (core/src/sd_load.c) notes its plain run here. */
void urdos_mask_aes_plain_noted(void);

/*
 * Keccak-f[1600] in three shares: theta, rho, pi and iota on each share (iota on the first), chi as the threshold
 * implementation of Bilgin, Daemen, Nikov, Nikova, Rijmen and Van Assche ("Efficient and First-Order DPA Resistant
 * Implementations of Keccak", CARDIS 2013), whose output share j takes the input shares j + 1 and j + 2 alone. Its
 * output sharing is not uniform, so the shares are refreshed with fresh masks between rounds: 400 octets drawn for the
 * sharing and 400 at each of the 23 refreshes, 9,600 per permutation.
 */
#define URDOS_KECCAK_SHARES 3u
typedef struct {
    uint64_t lane[URDOS_KECCAK_SHARES][25];
} urdos_keccak_shares;
/* `state` (200 octets) shared under fresh masks, permuted, recombined in place. False when the masks cannot be drawn. */
bool urdos_keccak_f1600_masked(uint8_t state[200]);
/* One round (0 to 23) on the shares: the tests hold the sharing to its invariants round by round. */
void urdos_keccak_round_shares(urdos_keccak_shares *shares, unsigned round);

#endif
