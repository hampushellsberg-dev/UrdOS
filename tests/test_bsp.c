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
 * UrdOS tests: the protection of the Bound Profile Package (core/src/bsp.c).
 *
 * The vectors are made by tools/vectors/bsp.py (tests/vectors/bsp.inc): every protected segment the card has to take
 * was protected by pySim's server side (esim/bsp.py, in the order of esim/es8p.py), and the result owed for every
 * segment it has to refuse is the one of the script's second computation from the pages. What only a call shows
 * follows the vectors: the arguments that cannot be, the counter at its end, the wipes.
 */
#include <string.h>

#include "check.h"
#include "urdos/bsp.h"
#include "urdos/crypto.h"
#include "urdos/der_out.h"
#include "urdos/random.h"

typedef struct {
    const char *name;
    const uint8_t *shared;
    unsigned shared_len;
    const uint8_t *host_id;
    unsigned host_id_len;
    const uint8_t *eid;
    unsigned eid_len;
    const uint8_t *chain;
    const uint8_t *enc;
    const uint8_t *mac;
} bsp_vector_session;

typedef struct {
    const char *curve;
    int built; /* whether urdos/crypto.h has the curve */
    const uint8_t *private_key;
    const uint8_t *their_public;
    unsigned their_public_len;
    const uint8_t *my_public;
    const uint8_t *shared;
} bsp_vector_agreement;

enum { BSP_VECTOR_SEGMENT = 0, BSP_VECTOR_REPLACE };

typedef struct {
    uint8_t kind;
    uint8_t expect; /* urdos_bsp_result */
    uint8_t tag;
    const uint8_t *in;
    uint16_t in_len;
    const uint8_t *out;
    uint16_t out_len;
} bsp_vector_step;

typedef struct {
    const char *name;
    uint16_t session;
    uint16_t first;
    uint16_t count;
    uint32_t counter; /* 1, or where a chain that is far on stands */
} bsp_vector_case;

#include "vectors/bsp.inc"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define AES URDOS_BSP_KEY_TYPE_AES
#define L16 URDOS_BSP_KEY_LEN
/* The longest thing a vector hands in is the segment of 1036 octets that has to be refused. */
#define ROOM (URDOS_BSP_HEAD + 1040u)
#define HEAD_FILL 0xA5u

static bool all(const void *memory, size_t len, uint8_t value)
{
    const uint8_t *p = (const uint8_t *)memory;
    size_t i;

    for (i = 0u; i < len; i++) {
        if (p[i] != value) {
            return false;
        }
    }
    return true;
}

static urdos_bsp_result open_session(urdos_bsp *bsp, const bsp_vector_session *s)
{
    return urdos_bsp_open(bsp, s->shared, s->shared_len, AES, L16, s->host_id, s->host_id_len, s->eid,
                          s->eid_len);
}

/*
 * The segment flush against the end of `room`, the head in front of it: a read past what was handed in leaves the
 * array, which the sanitizer build sees.
 */
static uint8_t *place(uint8_t room[ROOM], const uint8_t *segment, size_t len)
{
    uint8_t *buffer = &room[ROOM - URDOS_BSP_HEAD - len];

    memset(room, 0xEE, ROOM);
    memset(buffer, HEAD_FILL, URDOS_BSP_HEAD);
    if (len != 0u) {
        memcpy(&buffer[URDOS_BSP_HEAD], segment, len);
    }
    return buffer;
}

/* The tag and length octets of a segment of the vectors: one, two or three length octets. */
static size_t header_len(const uint8_t *segment)
{
    return (segment[1] < 0x80u) ? 2u : (size_t)(2u + (segment[1] & 0x7Fu));
}

/* ---- Annex G: the keys of every session, and that each input of SharedInfo counts ---- */
static void test_derivation(void)
{
    urdos_bsp bsp;
    size_t i;
    size_t j;

    CHECK_EQ_U(COUNT(bsp_vector_sessions), 6);
    for (i = 0u; i < COUNT(bsp_vector_sessions); i++) {
        const bsp_vector_session *s = &bsp_vector_sessions[i];

        memset(&bsp, 0x5A, sizeof(bsp));
        CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
        CHECK(memcmp(bsp.chain, s->chain, URDOS_BSP_KEY_LEN) == 0);
        CHECK(memcmp(bsp.enc, s->enc, URDOS_BSP_KEY_LEN) == 0);
        CHECK(memcmp(bsp.mac, s->mac, URDOS_BSP_KEY_LEN) == 0);
        CHECK_EQ_U(bsp.counter, 1);
        CHECK(bsp.open);
        for (j = 0u; j < i; j++) {
            /* Another secret, hostId or EID, or one bit of one: other keys. */
            CHECK(memcmp(s->chain, bsp_vector_sessions[j].chain, URDOS_BSP_KEY_LEN) != 0);
            CHECK(memcmp(s->enc, bsp_vector_sessions[j].enc, URDOS_BSP_KEY_LEN) != 0);
            CHECK(memcmp(s->mac, bsp_vector_sessions[j].mac, URDOS_BSP_KEY_LEN) != 0);
        }
        urdos_bsp_close(&bsp);
        CHECK(all(&bsp, sizeof(bsp), 0x00u));
    }
}

/* What open refuses: the ControlRefTemplate's values (SGP.22 v2.7 clause 5.5.1), and lengths that cannot be. */
static void test_derivation_refused(void)
{
    const bsp_vector_session *s = &bsp_vector_sessions[0];
    static const uint8_t key_types[] = { 0x00u, 0x80u, 0x87u, 0x89u, 0x08u, 0xFFu };
    static const uint8_t key_lens[] = { 0x00u, 0x01u, 0x0Fu, 0x11u, 0x18u, 0x20u, 0x80u };
    static const size_t shared_lens[] = { 0u, 1u, 31u, 33u, 48u, 64u };
    static const size_t host_lens[] = { 0u, 17u, 18u, 32u, 255u, 256u };
    static const size_t eid_lens[] = { 0u, 1u, 10u, 15u, 17u, 32u };
    /* Exactly as long as it says: a read of what was not handed in leaves the array. */
    uint8_t one[1] = { 0x11u };
    uint8_t wide[256];
    urdos_bsp bsp;
    size_t i;

    memset(wide, 0x22, sizeof(wide));
    for (i = 0u; i < COUNT(key_types); i++) {
        CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
        CHECK_EQ_U(urdos_bsp_open(&bsp, s->shared, s->shared_len, key_types[i], L16, s->host_id, s->host_id_len, s->eid, s->eid_len),
                   URDOS_BSP_CRT);
        /* A context that was open is closed, whatever the new call asks. */
        CHECK(all(&bsp, sizeof(bsp), 0x00u));
    }
    for (i = 0u; i < COUNT(key_lens); i++) {
        CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
        CHECK_EQ_U(urdos_bsp_open(&bsp, s->shared, s->shared_len, AES, key_lens[i], s->host_id, s->host_id_len, s->eid, s->eid_len),
                   URDOS_BSP_CRT);
        CHECK(all(&bsp, sizeof(bsp), 0x00u));
    }
    for (i = 0u; i < COUNT(shared_lens); i++) {
        const uint8_t *shared = (shared_lens[i] == 1u) ? one : wide;

        CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
        CHECK_EQ_U(urdos_bsp_open(&bsp, shared, shared_lens[i], AES, L16, s->host_id, s->host_id_len, s->eid,
                                  s->eid_len),
                   URDOS_BSP_ARGUMENT);
        CHECK(all(&bsp, sizeof(bsp), 0x00u));
    }
    for (i = 0u; i < COUNT(host_lens); i++) {
        CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
        CHECK_EQ_U(urdos_bsp_open(&bsp, s->shared, s->shared_len, AES, L16, wide, host_lens[i], s->eid, s->eid_len),
                   URDOS_BSP_ARGUMENT);
        CHECK(all(&bsp, sizeof(bsp), 0x00u));
    }
    for (i = 0u; i < COUNT(eid_lens); i++) {
        const uint8_t *eid = (eid_lens[i] == 1u) ? one : wide;

        CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
        CHECK_EQ_U(urdos_bsp_open(&bsp, s->shared, s->shared_len, AES, L16, s->host_id, s->host_id_len, eid,
                                  eid_lens[i]),
                   URDOS_BSP_ARGUMENT);
        CHECK(all(&bsp, sizeof(bsp), 0x00u));
    }
    /* A hostId of one octet and of sixteen are the ends of what is taken (OctetTo16). */
    CHECK_EQ_U(urdos_bsp_open(&bsp, s->shared, s->shared_len, AES, L16, one, 1u, s->eid, s->eid_len), URDOS_BSP_OK);
    CHECK_EQ_U(urdos_bsp_open(&bsp, s->shared, s->shared_len, AES, L16, wide, 16u, s->eid, s->eid_len), URDOS_BSP_OK);
    /* Nothing where something has to be. */
    CHECK_EQ_U(urdos_bsp_open(NULL, s->shared, s->shared_len, AES, L16, s->host_id, s->host_id_len, s->eid, s->eid_len),
               URDOS_BSP_ARGUMENT);
    CHECK_EQ_U(urdos_bsp_open(&bsp, NULL, s->shared_len, AES, L16, s->host_id, s->host_id_len, s->eid, s->eid_len),
               URDOS_BSP_ARGUMENT);
    CHECK(all(&bsp, sizeof(bsp), 0x00u));
    CHECK_EQ_U(urdos_bsp_open(&bsp, s->shared, s->shared_len, AES, L16, NULL, s->host_id_len, s->eid, s->eid_len),
               URDOS_BSP_ARGUMENT);
    CHECK_EQ_U(urdos_bsp_open(&bsp, s->shared, s->shared_len, AES, L16, s->host_id, s->host_id_len, NULL, s->eid_len),
               URDOS_BSP_ARGUMENT);
    CHECK(all(&bsp, sizeof(bsp), 0x00u));
    urdos_bsp_close(NULL);
}

/* Bytes for the library's blinding: any will do for a test. */
static bool blind(void *context, uint8_t *into, size_t len)
{
    uint8_t *next = (uint8_t *)context;
    size_t i;

    for (i = 0u; i < len; i++) {
        *next = (uint8_t)(*next * 5u + 1u);
        into[i] = *next;
    }
    return true;
}

/*
 * The agreement in front of the derivation: on secp256r1 the tree's own primitive gives the secret the script's
 * library gave, and the keys of session 0 follow. urdos/crypto.h has no brainpoolP256r1: its vector's secret is handed
 * in (session 2), and its key pair waits in the include file for the curve.
 */
static void test_agreement(void)
{
    uint8_t my_public[URDOS_P256_COMPRESSED_LEN];
    uint8_t shared[URDOS_CURVE_KEY_LEN];
    uint8_t seed = 1u;
    urdos_bsp bsp;
    size_t i;
    unsigned built = 0u;

    urdos_crypto_arena_init();
    CHECK_EQ_U(COUNT(bsp_vector_agreements), 2);
    for (i = 0u; i < COUNT(bsp_vector_agreements); i++) {
        const bsp_vector_agreement *a = &bsp_vector_agreements[i];

        if (a->built == 0) {
            CHECK(urdos_p256_public_check(a->their_public, a->their_public_len) == URDOS_KEY_NOT_ONE);
            continue;
        }
        built++;
        CHECK(urdos_p256(a->private_key, a->their_public, a->their_public_len, blind, &seed, my_public, shared));
        CHECK(memcmp(my_public, a->my_public, sizeof(my_public)) == 0);
        CHECK(memcmp(shared, a->shared, sizeof(shared)) == 0);
        CHECK(memcmp(shared, bsp_vector_sessions[0].shared, sizeof(shared)) == 0);
        CHECK_EQ_U(urdos_bsp_open(&bsp, shared, sizeof(shared), AES, L16, bsp_vector_sessions[0].host_id,
                                  bsp_vector_sessions[0].host_id_len, bsp_vector_sessions[0].eid, bsp_vector_sessions[0].eid_len),
                   URDOS_BSP_OK);
        CHECK(memcmp(bsp.enc, bsp_vector_sessions[0].enc, URDOS_BSP_KEY_LEN) == 0);
        urdos_bsp_close(&bsp);
    }
    CHECK_EQ_U(built, 1);
}

/* The three values of a ReplaceSessionKeysRequest (SGP.22 v2.7 clause 5.5.4; tags '80', '81', '82' under 'BF26'). */
static bool request_members(const uint8_t *request, size_t len, urdos_der_item member[3])
{
    urdos_der_item whole;
    size_t at = 0u;
    size_t inner = 0u;
    unsigned i;

    if (urdos_der_in_next(request, len, &at, &whole) != URDOS_DER_IN_ITEM || at != len ||
        whole.tag != URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 38u)) {
        return false;
    }
    for (i = 0u; i < 3u; i++) {
        if (urdos_der_in_next(whole.value, whole.length, &inner, &member[i]) != URDOS_DER_IN_ITEM ||
            member[i].tag != URDOS_DER_TAG(URDOS_DER_CONTEXT, i)) {
            return false;
        }
    }
    return inner == whole.length;
}

/* What the positive vectors cover, counted as they run: the rows the assignment names. */
static unsigned seen_length[3][6];
static unsigned longest_run;
static unsigned replaced_mid_chain;
static unsigned refused_by[URDOS_BSP_RESULTS];
static unsigned positives;
static unsigned negatives;
/* A step many cases begin with is counted once. */
static bool step_counted[sizeof(bsp_vector_steps) / sizeof(bsp_vector_steps[0])];

static bool first_run(const bsp_vector_step *step)
{
    size_t at = (size_t)(step - bsp_vector_steps);
    bool first = !step_counted[at];

    step_counted[at] = true;
    return first;
}

static void note_length(uint8_t tag, size_t len)
{
    static const size_t lengths[6] = { 0u, 1u, 15u, 16u, 17u, 0u };
    size_t largest = (tag == URDOS_BSP_TAG_MACED) ? URDOS_BSP_PLAIN_MAX + 1u : URDOS_BSP_PLAIN_MAX;
    unsigned row = (tag == URDOS_BSP_TAG_CIPHERED) ? 0u : (tag == URDOS_BSP_TAG_MACED) ? 1u : 2u;
    unsigned i;

    for (i = 0u; i < 5u; i++) {
        if (len == lengths[i]) {
            seen_length[row][i]++;
        }
    }
    if (len == largest) {
        seen_length[row][5]++;
    }
}

static void run_case(const bsp_vector_case *c)
{
    const bsp_vector_session *s = &bsp_vector_sessions[c->session];
    const bsp_vector_step *begin = &bsp_vector_steps[bsp_vector_case_steps[c->first]];
    static const uint8_t any[URDOS_BSP_KEY_LEN] = { 0x01u };
    uint8_t room[ROOM];
    urdos_bsp bsp;
    urdos_bsp_segment out;
    uint32_t counter = c->counter;
    unsigned run = 0u;
    bool replaced = false;
    unsigned n;

    CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
    CHECK_EQ_U(bsp.counter, 1);
    bsp.counter = counter;
    for (n = 0u; n < c->count; n++) {
        const bsp_vector_step *step = &bsp_vector_steps[bsp_vector_case_steps[c->first + n]];
        urdos_bsp_result result;

        if (step->kind == BSP_VECTOR_REPLACE) {
            urdos_der_item member[3];

            CHECK(request_members(step->in, step->in_len, member));
            result = urdos_bsp_replace_keys(&bsp, member[0].value, member[0].length, member[1].value, member[1].length, member[2].value,
                                            member[2].length);
            CHECK_EQ_U(result, step->expect);
            if (result == URDOS_BSP_OK && step->expect == URDOS_BSP_OK) {
                /* SGP.22 v2.7 clause 2.5.3: the keys, the chaining value, and the counter back at 1. */
                CHECK(memcmp(bsp.chain, member[0].value, URDOS_BSP_KEY_LEN) == 0);
                CHECK(memcmp(bsp.enc, member[1].value, URDOS_BSP_KEY_LEN) == 0);
                CHECK(memcmp(bsp.mac, member[2].value, URDOS_BSP_KEY_LEN) == 0);
                CHECK_EQ_U(bsp.counter, 1);
                CHECK(bsp.open);
                counter = 1u;
                replaced = true;
                run = 0u;
            } else {
                negatives += first_run(step) ? 1u : 0u;
                refused_by[(result < URDOS_BSP_RESULTS) ? result : 0u]++;
                CHECK(all(&bsp, sizeof(bsp), 0x00u));
                CHECK_EQ_U(urdos_bsp_replace_keys(&bsp, any, sizeof(any), any, sizeof(any), any, sizeof(any)), URDOS_BSP_NOT_OPEN);
            }
            continue;
        }
        {
            uint8_t *buffer = place(room, step->in, step->in_len);
            uint8_t *segment = &buffer[URDOS_BSP_HEAD];

            memset(&out, 0x77, sizeof(out));
            result = urdos_bsp_unprotect(&bsp, buffer, URDOS_BSP_HEAD + (size_t)step->in_len, &out);
            CHECK_EQ_U(result, step->expect);
            /* The chaining value does not stay in the caller's buffer, and nothing in front of the head is touched. */
            CHECK(all(buffer, URDOS_BSP_HEAD, 0x00u));
            CHECK(all(room, (size_t)(buffer - room), 0xEEu));
            if (result == URDOS_BSP_OK && step->expect == URDOS_BSP_OK) {
                size_t head = header_len(step->in);

                positives += first_run(step) ? 1u : 0u;
                run++;
                counter++;
                CHECK_EQ_U(out.tag, step->tag);
                CHECK_EQ_U(out.len, step->out_len);
                /* In place: the plaintext is where the data field was. */
                CHECK(out.data == &segment[head]);
                CHECK(out.len == step->out_len && (out.len == 0u || memcmp(out.data, step->out, out.len) == 0));
                CHECK(memcmp(segment, step->in, head) == 0);
                CHECK_EQ_U(bsp.counter, counter);
                CHECK(bsp.open);
                note_length(out.tag, out.len);
                if (run > longest_run) {
                    longest_run = run;
                }
                if (replaced && run == 1u && n > 1u && n + 1u < c->count) {
                    replaced_mid_chain++;
                }
                continue;
            }
            negatives += first_run(step) ? 1u : 0u;
            refused_by[(result < URDOS_BSP_RESULTS) ? result : 0u]++;
            /* A failure ends the session: no key and no chaining value is left, and nothing is handed out. */
            CHECK(all(&bsp, sizeof(bsp), 0x00u));
            CHECK(out.tag == 0u && out.data == NULL && out.len == 0u);
            if (result == URDOS_BSP_PADDING) {
                size_t head = header_len(step->in);

                /* What was deciphered under a right MAC and is no data field does not stay. */
                CHECK(all(&segment[head], (size_t)step->in_len - head - URDOS_BSP_MAC_LEN, 0x00u));
                CHECK(memcmp(segment, step->in, head) == 0);
            } else if (step->in_len != 0u) {
                /* The MAC is checked before anything is deciphered: the segment is as it came. */
                CHECK(memcmp(segment, step->in, step->in_len) == 0);
            }
            /* The first segment of the case would not be taken now either: the context is closed. */
            buffer = place(room, begin->in, begin->in_len);
            CHECK_EQ_U(urdos_bsp_unprotect(&bsp, buffer, URDOS_BSP_HEAD + (size_t)begin->in_len, &out), URDOS_BSP_NOT_OPEN);
            /* A closed context touches nothing, the head included. */
            CHECK(all(buffer, URDOS_BSP_HEAD, HEAD_FILL));
            /* Every refusal is the last step of its case. */
            CHECK_EQ_U(n + 1u, c->count);
        }
    }
    urdos_bsp_close(&bsp);
    CHECK(all(&bsp, sizeof(bsp), 0x00u));
}

static void test_vectors(void)
{
    static const urdos_bsp_result refusals[] = { URDOS_BSP_LENGTH, URDOS_BSP_ENCODING, URDOS_BSP_TAG, URDOS_BSP_NO_MAC, URDOS_BSP_BLOCKS,
                                                 URDOS_BSP_MAC,    URDOS_BSP_PADDING,  URDOS_BSP_KEY_LENGTH, URDOS_BSP_CHAINING_LENGTH };
    size_t i;
    size_t j;

    for (i = 0u; i < COUNT(bsp_vector_cases); i++) {
        run_case(&bsp_vector_cases[i]);
    }
    CHECK_EQ_U(positives, BSP_VECTOR_POSITIVE);
    CHECK_EQ_U(negatives, BSP_VECTOR_NEGATIVE);
    CHECK(positives >= 30u);
    /* '87', '88' and '86', each at 0, 1, 15, 16 and 17 octets and at the largest a segment holds. */
    for (i = 0u; i < 3u; i++) {
        for (j = 0u; j < 6u; j++) {
            CHECK(seen_length[i][j] >= 1u);
        }
    }
    /* An empty data field in both forms: not ciphered (Amendment D clause 6.2.6), and pySim's block of padding. */
    CHECK(seen_length[0][0] >= 2u && seen_length[2][0] >= 2u);
    CHECK(longest_run >= 20u);
    CHECK(replaced_mid_chain >= 1u);
    /* Each result a segment or a replacement can be refused with has its vectors. */
    for (i = 0u; i < COUNT(refusals); i++) {
        CHECK(refused_by[refusals[i]] >= 1u);
    }
    /* Three short segments with every bit flipped once: 26, 11 and 26 octets. */
    CHECK(negatives >= (26u + 11u + 26u) * 8u);
}

/* The counter of this card ends at 'FF FF FF FF': the segment after it is refused, not counted from zero again. */
static void test_counter(void)
{
    const bsp_vector_case *c = &bsp_vector_cases[0];
    uint8_t room[ROOM];
    urdos_bsp bsp;
    urdos_bsp_segment out;
    uint8_t *buffer;
    unsigned n;

    CHECK_EQ_U(open_session(&bsp, &bsp_vector_sessions[c->session]), URDOS_BSP_OK);
    CHECK(c->count >= 8u);
    for (n = 0u; n < 8u; n++) {
        const bsp_vector_step *step = &bsp_vector_steps[bsp_vector_case_steps[c->first + n]];

        buffer = place(room, step->in, step->in_len);
        if (n == 6u) {
            /* The seventh of the chain is a '88': the counter is not in what it is checked by, and still counts. */
            CHECK_EQ_U(step->tag, URDOS_BSP_TAG_MACED);
            CHECK_EQ_U(bsp.counter, 7);
            bsp.counter = 0xFFFFFFFFu;
        }
        if (n < 7u) {
            CHECK_EQ_U(urdos_bsp_unprotect(&bsp, buffer, URDOS_BSP_HEAD + (size_t)step->in_len, &out), URDOS_BSP_OK);
        } else {
            CHECK_EQ_U(bsp.counter, 0);
            CHECK_EQ_U(urdos_bsp_unprotect(&bsp, buffer, URDOS_BSP_HEAD + (size_t)step->in_len, &out), URDOS_BSP_COUNTER);
            CHECK(all(&bsp, sizeof(bsp), 0x00u));
            CHECK(memcmp(&buffer[URDOS_BSP_HEAD], step->in, step->in_len) == 0);
        }
    }
}

/* Calls that hand in nothing, or less than a head, or lengths that claim what is not there. */
static void test_bounds(void)
{
    const bsp_vector_session *s = &bsp_vector_sessions[0];
    const bsp_vector_step *good = &bsp_vector_steps[bsp_vector_case_steps[bsp_vector_cases[0].first]];
    static const struct {
        uint8_t octets[8];
        uint8_t len;
        uint8_t expect;
    } cut[] = {
        { { 0x86u }, 1u, URDOS_BSP_ENCODING },                                    /* a tag and nothing */
        { { 0x86u, 0x81u }, 2u, URDOS_BSP_ENCODING },                             /* the length cut in its first octet */
        { { 0x86u, 0x82u, 0x03u }, 3u, URDOS_BSP_ENCODING },                      /* the length cut in its second */
        { { 0x86u, 0x82u, 0x03u, 0xF8u }, 4u, URDOS_BSP_ENCODING },               /* 1016 octets claimed, none there */
        { { 0x87u, 0x18u, 0x00u, 0x00u, 0x00u }, 5u, URDOS_BSP_ENCODING },        /* 24 claimed, 3 there */
        { { 0x88u, 0x84u, 0xFFu, 0xFFu, 0xFFu, 0xFFu }, 6u, URDOS_BSP_ENCODING }, /* four length octets of 'FF' */
        { { 0x88u, 0x85u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u }, 7u, URDOS_BSP_ENCODING }, /* five length octets */
        { { 0x87u, 0x08u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u }, 8u, URDOS_BSP_ENCODING }, /* a MAC cut by two octets */
        { { 0x87u, 0x06u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u }, 8u, URDOS_BSP_NO_MAC },   /* whole, and no room for a MAC */
        { { 0x9Fu }, 1u, URDOS_BSP_ENCODING },                                    /* a long tag and nothing */
        { { 0x9Fu, 0x87u }, 2u, URDOS_BSP_ENCODING },                             /* a long tag cut in its number */
    };
    uint8_t room[ROOM];
    uint8_t key[URDOS_BSP_KEY_LEN];
    uint8_t one[1] = { 0x33u };
    urdos_bsp bsp;
    urdos_bsp_segment out;
    uint8_t *buffer;
    size_t i;

    memset(key, 0x44, sizeof(key));
    /* No context, and a context that was never opened. */
    buffer = place(room, good->in, good->in_len);
    CHECK_EQ_U(urdos_bsp_unprotect(NULL, buffer, URDOS_BSP_HEAD + (size_t)good->in_len, &out), URDOS_BSP_ARGUMENT);
    memset(&bsp, 0, sizeof(bsp));
    CHECK_EQ_U(urdos_bsp_unprotect(&bsp, buffer, URDOS_BSP_HEAD + (size_t)good->in_len, &out), URDOS_BSP_NOT_OPEN);
    CHECK_EQ_U(urdos_bsp_replace_keys(&bsp, key, sizeof(key), key, sizeof(key), key, sizeof(key)), URDOS_BSP_NOT_OPEN);
    CHECK_EQ_U(urdos_bsp_replace_keys(NULL, key, sizeof(key), key, sizeof(key), key, sizeof(key)), URDOS_BSP_ARGUMENT);
    CHECK(memcmp(&buffer[URDOS_BSP_HEAD], good->in, good->in_len) == 0);

    /* No buffer, no place for the result, and less than a head: the session ends, nothing is read. */
    CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
    CHECK_EQ_U(urdos_bsp_unprotect(&bsp, NULL, URDOS_BSP_HEAD + (size_t)good->in_len, &out), URDOS_BSP_ARGUMENT);
    CHECK(all(&bsp, sizeof(bsp), 0x00u));
    CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
    CHECK_EQ_U(urdos_bsp_unprotect(&bsp, buffer, URDOS_BSP_HEAD + (size_t)good->in_len, NULL), URDOS_BSP_ARGUMENT);
    CHECK(all(&bsp, sizeof(bsp), 0x00u));
    CHECK(memcmp(&buffer[URDOS_BSP_HEAD], good->in, good->in_len) == 0);
    for (i = 0u; i < URDOS_BSP_HEAD; i++) {
        memset(room, 0xEE, sizeof(room));
        CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
        CHECK_EQ_U(urdos_bsp_unprotect(&bsp, &room[ROOM - i], i, &out), URDOS_BSP_ARGUMENT);
        CHECK(all(&bsp, sizeof(bsp), 0x00u));
        CHECK(all(room, sizeof(room), 0xEEu));
    }
    /* A head and nothing behind it. */
    CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
    buffer = place(room, NULL, 0u);
    CHECK_EQ_U(urdos_bsp_unprotect(&bsp, buffer, URDOS_BSP_HEAD, &out), URDOS_BSP_ENCODING);
    CHECK(all(&bsp, sizeof(bsp), 0x00u));

    for (i = 0u; i < COUNT(cut); i++) {
        CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
        buffer = place(room, cut[i].octets, cut[i].len);
        CHECK_EQ_U(urdos_bsp_unprotect(&bsp, buffer, URDOS_BSP_HEAD + (size_t)cut[i].len, &out), cut[i].expect);
        CHECK(all(&bsp, sizeof(bsp), 0x00u));
        CHECK(memcmp(&buffer[URDOS_BSP_HEAD], cut[i].octets, cut[i].len) == 0);
    }
    /* The good segment cut at every length: never taken, never read past its end. */
    for (i = 0u; i < good->in_len; i++) {
        CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
        buffer = place(room, good->in, i);
        CHECK(urdos_bsp_unprotect(&bsp, buffer, URDOS_BSP_HEAD + i, &out) != URDOS_BSP_OK);
        CHECK(all(&bsp, sizeof(bsp), 0x00u));
    }
    CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
    buffer = place(room, good->in, good->in_len);
    CHECK_EQ_U(urdos_bsp_unprotect(&bsp, buffer, URDOS_BSP_HEAD + (size_t)good->in_len, &out), URDOS_BSP_OK);

    /* The replacement: a missing value, and values of no and of one octet, from arrays exactly that long. */
    CHECK_EQ_U(urdos_bsp_replace_keys(&bsp, NULL, sizeof(key), key, sizeof(key), key, sizeof(key)), URDOS_BSP_ARGUMENT);
    CHECK(all(&bsp, sizeof(bsp), 0x00u));
    CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
    CHECK_EQ_U(urdos_bsp_replace_keys(&bsp, key, sizeof(key), NULL, sizeof(key), key, sizeof(key)), URDOS_BSP_ARGUMENT);
    CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
    CHECK_EQ_U(urdos_bsp_replace_keys(&bsp, key, sizeof(key), key, sizeof(key), NULL, sizeof(key)), URDOS_BSP_ARGUMENT);
    CHECK(all(&bsp, sizeof(bsp), 0x00u));
    CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
    CHECK_EQ_U(urdos_bsp_replace_keys(&bsp, key, sizeof(key), one, 0u, key, sizeof(key)), URDOS_BSP_KEY_LENGTH);
    CHECK(all(&bsp, sizeof(bsp), 0x00u));
    CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
    CHECK_EQ_U(urdos_bsp_replace_keys(&bsp, key, sizeof(key), one, 1u, key, sizeof(key)), URDOS_BSP_KEY_LENGTH);
    CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
    CHECK_EQ_U(urdos_bsp_replace_keys(&bsp, key, sizeof(key), key, sizeof(key), one, 1u), URDOS_BSP_KEY_LENGTH);
    CHECK(all(&bsp, sizeof(bsp), 0x00u));
    CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
    CHECK_EQ_U(urdos_bsp_replace_keys(&bsp, one, 1u, key, sizeof(key), key, sizeof(key)), URDOS_BSP_CHAINING_LENGTH);
    CHECK(all(&bsp, sizeof(bsp), 0x00u));
    /* Keys and a chaining value both of another length: the keys are named (clause 5.5.4 speaks of them). */
    CHECK_EQ_U(open_session(&bsp, s), URDOS_BSP_OK);
    CHECK_EQ_U(urdos_bsp_replace_keys(&bsp, one, 1u, one, 1u, key, sizeof(key)), URDOS_BSP_KEY_LENGTH);
    CHECK(all(&bsp, sizeof(bsp), 0x00u));
}

/* Every result in the words of SGP.22 v2.7 Table 4a: 15 of 15, and nothing beyond the last. */
static void test_errors(void)
{
    static const struct {
        urdos_bsp_result result;
        urdos_bsp_error error;
    } rows[] = {
        { URDOS_BSP_OK, URDOS_BSP_ERROR_NONE },
        { URDOS_BSP_NOT_OPEN, URDOS_BSP_ERROR_INTERNAL },
        { URDOS_BSP_ARGUMENT, URDOS_BSP_ERROR_INTERNAL },
        { URDOS_BSP_CRT, URDOS_BSP_ERROR_CRT },
        { URDOS_BSP_LENGTH, URDOS_BSP_ERROR_STRUCTURE },
        { URDOS_BSP_ENCODING, URDOS_BSP_ERROR_STRUCTURE },
        { URDOS_BSP_TAG, URDOS_BSP_ERROR_STRUCTURE },
        { URDOS_BSP_NO_MAC, URDOS_BSP_ERROR_STRUCTURE },
        { URDOS_BSP_BLOCKS, URDOS_BSP_ERROR_STRUCTURE },
        { URDOS_BSP_COUNTER, URDOS_BSP_ERROR_INTERNAL },
        { URDOS_BSP_MAC, URDOS_BSP_ERROR_SECURITY },
        { URDOS_BSP_PADDING, URDOS_BSP_ERROR_STRUCTURE },
        { URDOS_BSP_KEY_LENGTH, URDOS_BSP_ERROR_INPUT },
        { URDOS_BSP_CHAINING_LENGTH, URDOS_BSP_ERROR_INPUT },
        { URDOS_BSP_CRYPTO, URDOS_BSP_ERROR_INTERNAL },
    };
    size_t i;

    CHECK_EQ_U(COUNT(rows), URDOS_BSP_RESULTS);
    for (i = 0u; i < COUNT(rows); i++) {
        CHECK_EQ_U(rows[i].result, i);
        CHECK_EQ_U(urdos_bsp_error_of(rows[i].result), rows[i].error);
    }
    CHECK_EQ_U(urdos_bsp_error_of(URDOS_BSP_RESULTS), URDOS_BSP_ERROR_INTERNAL);
    CHECK_EQ_U(urdos_bsp_error_of((urdos_bsp_result)200), URDOS_BSP_ERROR_INTERNAL);
}

void test_bsp(void)
{
    test_derivation();
    test_derivation_refused();
    test_agreement();
    test_vectors();
    test_counter();
    test_bounds();
    test_errors();
}
