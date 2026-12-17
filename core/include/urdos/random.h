/* SPDX-License-Identifier: GPL-3.0-or-later OR Apache-2.0
 * -----------------------------------------------------------------------------
 * This file is offered under either of two licences, at your choice,
 * as the SPDX line above says. UrdOS carries the full text of each: the
 * one in its LICENSE file, the other in the LICENSES folder. Each gives
 * its terms in full.
 *
 * It is one of UrdOS's interface headers that the applet runtime VefrRT
 * builds against. UrdOS's NOTICE file lists them under its interface
 * headers notice.
 *
 * The projects:
 * UrdOS: https://github.com/hampushellsberg-dev/UrdOS
 * VefrRT: https://github.com/hampushellsberg-dev/VefrRT
 *
 * Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
 * -------------------------------------------------------------------------- */

/*
 * UrdOS: random numbers. One generator, the HMAC_DRBG of NIST SP 800-90A r1 clause 10.1.2 with
 * SHA-256 from the crypto library, instantiated from seed material and asked for bytes; it is
 * never reseeded within a card session. What the seed material is, and when the generator may
 * be asked, is the card's business (core/src/card.c): this is the generator alone.
 */
#ifndef URDOS_RANDOM_H
#define URDOS_RANDOM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * The seed the card keeps on its storage, and the most a port's source is asked for. 32 bytes
 * are entropy input and nonce in one for a security strength of 128 bits (clause 8.6.7: an
 * entropy input of at least 3/2 of the strength); the generator is not taken for more.
 */
#define URDOS_RANDOM_SEED_LEN 32u
#define URDOS_RANDOM_NOISE_MAX 32u
/* The most one request may ask for: a response of 256 bytes. */
#define URDOS_RANDOM_REQUEST_MAX 256u

/* The arena the crypto library allocates in (core/src/crypto_random.c says what the size rests on). */
#define URDOS_CRYPTO_ARENA_BYTES 24576u

/* The library's state lives in these words; nothing else reads them. */
typedef struct {
    union {
        uint32_t words[48];
        uint64_t align;
        void *pointer_align;
    } state;
    bool seeded;
} urdos_random;

/*
 * The arena the crypto library allocates from. Called once before anything else here, and again
 * only when no generator is instantiated: what was allocated is gone afterwards.
 */
void urdos_crypto_arena_init(void);
/* The arena overwritten whole and started empty again: for a card that terminates (urdos/lifecycle.h), nothing allocated. */
void urdos_crypto_arena_wipe(void);
/*
 * Bytes of the arena handed out now, and the most that were handed out at once since it was set
 * up, with the number of blocks they were in: the allocator keeps a header of eight words in
 * front of every block, which is not in the byte count.
 */
size_t urdos_crypto_arena_used(void);
size_t urdos_crypto_arena_peak(size_t *blocks);
/* False in a build for the sanitizers, where the library allocates from the C library and no figure is kept. */
bool urdos_crypto_arena_bounded(void);

/* Instantiate from seed material of at least URDOS_RANDOM_SEED_LEN bytes. A generator that was instantiated is cleared first. */
bool urdos_random_seed(urdos_random *random, const uint8_t *material, size_t len);
/* Bytes from an instantiated generator; false, and nothing written, without one or for more than a request may ask. */
bool urdos_random_bytes(urdos_random *random, uint8_t *out, size_t len);
/* Back to not instantiated; its state is overwritten. */
void urdos_random_clear(urdos_random *random);

/*
 * NIST SP 800-90A r1 clause 11.3, the generator's health test: the card's known answer (urdos_random_self_test) before
 * the first use in a card session, at every power-on and reset (core/src/card.c), and urdos_random_known_answer with
 * any material and answer (a test's). A wrong answer puts the generator mechanism in the error state of clause
 * 11.4.2, where urdos_random_seed and urdos_random_bytes refuse everything; only a known answer that passes ends it.
 */
bool urdos_random_self_test(void);
bool urdos_random_known_answer(const uint8_t *material, size_t len, const uint8_t *answer, size_t answer_len);
bool urdos_random_in_error(void);

#endif
