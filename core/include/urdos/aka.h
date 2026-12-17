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
 * UrdOS: authentication and key agreement of a network access application.
 *
 * The parameters come from the profile (TCA Profile Package specification v3.4.1 clause 8.4.2)
 * and are kept as an object of the application's ADF. The profile format names three
 * algorithms: Milenage (3GPP TS 35.206), Tuak (3GPP TS 35.231) and the USIM test algorithm of
 * 3GPP TS 34.108 v15.2 clause 8.1.2.
 */
#ifndef URDOS_AKA_H
#define URDOS_AKA_H

#include <stdbool.h>
#include <stdint.h>

#include "urdos/features.h"
#include "urdos/fs.h"
#include "urdos/wipe.h"

/*
 * X(name, algorithmID, in this build): the algorithmID values of AlgoParameter, whole, 3 rows.
 * tests/test_aka.c enumerates them against its own transcription.
 */
#define URDOS_AKA_ALGORITHM_TABLE(X) \
    X(MILENAGE, 1u, true)            \
    X(TUAK, 2u, true)                \
    X(USIM_TEST, 3u, true)

enum {
#define URDOS_AKA_ENUM(name, id, built) URDOS_AKA_##name = (id),
    URDOS_AKA_ALGORITHM_TABLE(URDOS_AKA_ENUM)
#undef URDOS_AKA_ENUM
    URDOS_AKA_ALGORITHM_END
};

typedef struct {
    uint8_t id;
    bool built;
} urdos_aka_algorithm_row;

extern const urdos_aka_algorithm_row urdos_aka_algorithm_rows[];
extern const unsigned urdos_aka_algorithm_row_count;

#define URDOS_AKA_KEY_LEN 16u
#define URDOS_AKA_RAND_LEN 16u
#define URDOS_AKA_AUTN_LEN 16u
#define URDOS_AKA_RES_MAX 16u
#define URDOS_AKA_CK_LEN 16u
#define URDOS_AKA_IK_LEN 16u
#define URDOS_AKA_AUTS_LEN 14u
#define URDOS_AKA_SRES_LEN 4u
#define URDOS_AKA_KC_LEN 8u

/* The length of RES in bytes that algorithmOptions asks for (b3 to b1), or 0 for a value the card does not run with this algorithm. */
uint8_t urdos_aka_res_len(uint8_t algorithm, uint8_t options);

/*
 * Store the parameters of an application. Refused with URDOS_FS_ERR_PARAMETER: an algorithm
 * that is not in this build, a key of another length than the algorithm takes, a RES size it
 * does not have.
 */
urdos_fs_error urdos_aka_create(urdos_fs *fs, urdos_node adf, uint8_t algorithm, uint8_t options, const uint8_t *key,
                                uint16_t key_len);

typedef struct urdos_aka_vector {
    uint8_t res[URDOS_AKA_RES_MAX];
    uint8_t res_len;
    uint8_t ck[URDOS_AKA_CK_LEN];
    uint8_t ik[URDOS_AKA_IK_LEN];
    uint8_t auts[URDOS_AKA_AUTS_LEN];
} urdos_aka_vector;

typedef enum {
    URDOS_AKA_ACCEPTED = 0,
    URDOS_AKA_MAC_FAILURE,
    URDOS_AKA_SYNC_FAILURE, /* out->auts holds the re-synchronisation parameter */
    URDOS_AKA_UNUSABLE      /* the stored parameters cannot be run */
} urdos_aka_result;

/* The test algorithm with a challenge and its authentication token (clauses 8.1.2.1 and 8.1.2.2). */
urdos_aka_result urdos_aka_test_run(const uint8_t key[URDOS_AKA_KEY_LEN], uint8_t res_len, const uint8_t rand[URDOS_AKA_RAND_LEN],
                                    const uint8_t autn[URDOS_AKA_AUTN_LEN], urdos_aka_vector *out);
/* RES, CK and IK of a challenge alone: what a GSM security context starts from. */
void urdos_aka_test_derive(const uint8_t key[URDOS_AKA_KEY_LEN], uint8_t res_len, const uint8_t rand[URDOS_AKA_RAND_LEN],
                           urdos_aka_vector *out);
/* The conversion functions c2 and c3 of 3GPP TS 33.102 v19.1 clause 6.8.1.2. */
/*
 * Milenage (3GPP TS 35.206) as a profile gives it (TCA v3.4.1 clause 8.4.2). The AKA object of
 * the application holds, in this order: K (16), OPc (16), the rotation constants (5), the XOR
 * constants (80), sqnOptions (1), sqnDelta (6), sqnAgeLimit (6). The sequence numbers it has
 * accepted are a second object of 32 entries (urdos/sqn.h).
 */
#define URDOS_AKA_MILENAGE_SIZE 130u
#define URDOS_AKA_MILENAGE_AT_SQN_OPTIONS 117u
#define URDOS_AKA_MILENAGE_RES_LEN 8u
/* sqnOptions (1), sqnDelta (6) and sqnAgeLimit (6) stand together in the parameters of Milenage and of Tuak. */
#define URDOS_AKA_RULES_LEN 13u

/* Parameters the card can run: the constants and the rules for sequence numbers are valid. */
bool urdos_aka_milenage_valid(const uint8_t parameters[URDOS_AKA_MILENAGE_SIZE]);

/* Store them with the array the sequence numbers start from (192 bytes, SEQ values of 43 bits). */
urdos_fs_error urdos_aka_create_milenage(urdos_fs *fs, urdos_node adf, uint8_t options, const uint8_t parameters[URDOS_AKA_MILENAGE_SIZE],
                                         const uint8_t *sqn_array);

/*
 * What the application's files ask of a run with a token: the enhanced SQN calculation of EF eAKA byte 1 b1 (TS 31.102
 * v19.5 clauses 4.2.114 and 7.1.1.1): AUTS concealed with f5** (TS 35.249 v19.1) in place of f5*.
 */
#define URDOS_AKA_RUN_ENHANCED_SQN 0x01u

/*
 * A challenge with its token (TS 33.102 v19.1 clause 6.3.3). The array is not written here:
 * on URDOS_AKA_ACCEPTED the caller sets entry *index to seq_entry before RES leaves the card.
 */
urdos_aka_result urdos_aka_milenage_run(uint8_t run_flags, const uint8_t parameters[URDOS_AKA_MILENAGE_SIZE], const uint8_t *sqn_array,
                                        const uint8_t rand[URDOS_AKA_RAND_LEN], const uint8_t autn[URDOS_AKA_AUTN_LEN],
                                        urdos_aka_vector *out, uint8_t *index, uint8_t seq_entry[6]);
/* RES, CK and IK of a challenge without a token: the GSM security context. False when the parameters cannot be run. */
bool urdos_aka_milenage_derive(const uint8_t parameters[URDOS_AKA_MILENAGE_SIZE], const uint8_t rand[URDOS_AKA_RAND_LEN],
                               urdos_aka_vector *out);

/*
 * Tuak (3GPP TS 35.231) as a profile gives it. The AKA object of the application holds, in this
 * order: K (32, a key of 16 bytes in the first 16), TOPc (32), the length of K (1),
 * numberOfKeccak (1), sqnOptions (1), sqnDelta (6), sqnAgeLimit (6). The lengths of the outputs
 * are in algorithmOptions, which is kept with the object. The sequence numbers are a second
 * object, as for Milenage.
 *
 * TS 35.231 v19 clause 5.1: sizes "shall not be supported nor used in entities defined in 3GPP
 * specifications until these specifications explicitly allow their use". TS 33.102 v19.1 clause
 * 6.3.7 allows a key of 128 or 256 bits, MACs of 64 bits, CK and IK of 128 bits and a RES of 4
 * to 16 octets, and the command runs Tuak with those: a profile that asks for a MAC of 128 or
 * 256 bits, for CK and IK of 256 bits or for a RES of 256 bits is refused when it is stored.
 */
#define URDOS_AKA_TUAK_SIZE 79u
#define URDOS_AKA_TUAK_AT_K 0u
#define URDOS_AKA_TUAK_AT_TOPC 32u
#define URDOS_AKA_TUAK_AT_KEY_LEN 64u
#define URDOS_AKA_TUAK_AT_ITERATIONS 65u
#define URDOS_AKA_TUAK_AT_SQN_OPTIONS 66u
#define URDOS_AKA_TUAK_AT_DELTA 67u
#define URDOS_AKA_TUAK_AT_AGE_LIMIT 73u

/* Parameters and options the card can run behind the command. */
bool urdos_aka_tuak_valid(uint8_t options, const uint8_t parameters[URDOS_AKA_TUAK_SIZE]);
urdos_fs_error urdos_aka_create_tuak(urdos_fs *fs, urdos_node adf, uint8_t options, const uint8_t parameters[URDOS_AKA_TUAK_SIZE],
                                     const uint8_t *sqn_array);
/* As urdos_aka_milenage_run and urdos_aka_milenage_derive. */
urdos_aka_result urdos_aka_tuak_run(uint8_t run_flags, uint8_t options, const uint8_t parameters[URDOS_AKA_TUAK_SIZE], const uint8_t *sqn_array,
                                    const uint8_t rand[URDOS_AKA_RAND_LEN], const uint8_t autn[URDOS_AKA_AUTN_LEN],
                                    urdos_aka_vector *out, uint8_t *index, uint8_t seq_entry[6]);
bool urdos_aka_tuak_derive(uint8_t options, const uint8_t parameters[URDOS_AKA_TUAK_SIZE], const uint8_t rand[URDOS_AKA_RAND_LEN],
                           urdos_aka_vector *out);

/*
 * Parameters mapped from another application (TCA v3.4.1 clause 8.4.2, mappingParameter). The
 * algorithm, its options, the key, the operator's value, Milenage's constants and
 * numberOfKeccak "are always shared when the mapping is used"; b3 and b2 of mappingOptions say
 * what else is:
 *   00  "do not share SQN parameters and/or values": its own rules and its own array
 *   01  "share sqnInit, sqnOptions, sqnDelta, sqnAgeLimit": the source's rules, and an array of
 *       its own that starts as the source's array stands when the mapping is made
 *   10  "share sqnOptions, sqnDelta, sqnAgeLimit": the source's rules, an array of its own
 *   11  "share sqnOptions, sqnDelta, sqnAgeLimit and SQN array": the source's rules and array
 * The other bits are RFU.
 *
 * The object of a mapped application is resolved when it is made and holds: the application
 * with the key (2 bytes), the application whose array of sequence numbers it uses (2), and
 * the rules it runs with (13). The key is never copied. The rules are, because no command
 * writes them. A source that is itself mapped is followed to what it uses, so that the command
 * takes one step from a mapped application to its key. With the USIM test algorithm as the
 * source there are no rules and no array.
 */
#define URDOS_AKA_MAPPED 0x80u /* the variant of such an object; no algorithmID */
#define URDOS_AKA_MAPPED_SIZE 17u
#define URDOS_AKA_MAP_SHARE 0x06u
#define URDOS_AKA_MAP_OWN 0x00u
#define URDOS_AKA_MAP_START_AND_RULES 0x02u
#define URDOS_AKA_MAP_RULES 0x04u
#define URDOS_AKA_MAP_RULES_AND_ARRAY 0x06u
#define URDOS_AKA_MAP_RFU 0xF9u

/*
 * Store a mapping. `rules` is used with code 00 and `sqn_array` with codes 00 and 10; what the
 * code shares is taken from the source whatever is passed ("If they are present, they shall be
 * ignored"). Refused with URDOS_FS_ERR_PARAMETER: an RFU bit, the application itself as its
 * source, a source that has no parameters ("The source of the mapping shall be provided before
 * it can be referenced"), rules or start values of its own that the card cannot run.
 */
urdos_fs_error urdos_aka_create_mapping(urdos_fs *fs, urdos_node adf, uint8_t mapping_options, urdos_node source,
                                        const uint8_t rules[URDOS_AKA_RULES_LEN], const uint8_t *sqn_array);

/* What the command runs for an application, through its mapping when it has one. */
typedef struct {
    urdos_object key;       /* the object with the algorithm, the key and the operator's value */
    urdos_object_info info; /* of that object */
    urdos_object numbers;   /* the array of sequence numbers; URDOS_OBJECT_NONE with the test algorithm */
    bool mapped;            /* then `rules` are the ones to run with, in the place of those beside the key */
    uint8_t rules[URDOS_AKA_RULES_LEN];
} urdos_aka_binding;

/* False when the application has no parameters, or a mapping that leads to none. */
bool urdos_aka_resolve(const urdos_fs *fs, urdos_node adf, urdos_aka_binding *binding);
/* Where the 13 bytes of rules stand in the parameters of an algorithm that has them. */
bool urdos_aka_rules_at(uint8_t algorithm, uint16_t *offset);
/*
 * Does an application outside the tree under `root` take its key or its SQN
 * array from an application inside it (a mapped AKA object)? Such a tree is not
 * deleted: the mapping would name a node that is gone, or another file later.
 */
bool urdos_aka_maps_into(const urdos_fs *fs, urdos_node root);

void urdos_aka_c2(const uint8_t *res, uint8_t res_len, uint8_t sres[URDOS_AKA_SRES_LEN]);
void urdos_aka_c3(const uint8_t ck[URDOS_AKA_CK_LEN], const uint8_t ik[URDOS_AKA_IK_LEN], uint8_t kc[URDOS_AKA_KC_LEN]);

/*
 * ---- the authentication contexts of AUTHENTICATE ----
 *
 * X(application, odd, code, name, function): P2 b3 to b1 of AUTHENTICATE, whole: for a USIM TS 31.102 v19.5 Table
 * 7.1.2-1 (the even instruction '88', page 350) and Table 7.1.2-2 (the odd one '89', page 351), for an ISIM TS 31.103
 * v19 clause 7.1.2 (even, page 44: "000 Reserved") and its Table 1 (odd, page 45). "All other codings are RFU." P2 b8 is
 * "Specific reference data", b7 to b4 '0000'. `function` is the card function (urdos/features.h) the context runs on,
 * 0 for none; tests/test_auth_contexts.c holds the table to its own transcription.
 */
#define URDOS_AUTH_CONTEXT_TABLE(X)                                   \
    X(USIM, false, 0u, GSM, 0u)                                       \
    X(USIM, false, 1u, THREE_G, 0u)                                   \
    X(USIM, false, 2u, VGCS_VBS, URDOS_FUNCTION_AKA_VGCS)             \
    X(USIM, false, 4u, GBA, URDOS_FUNCTION_AKA_GBA)                   \
    X(USIM, true, 5u, MBMS, URDOS_FUNCTION_AKA_MBMS)                  \
    X(USIM, true, 6u, LKE, URDOS_FUNCTION_AKA_LKE)                    \
    X(ISIM, false, 1u, IMS_AKA, 0u)                                   \
    X(ISIM, false, 2u, HTTP_DIGEST, URDOS_FUNCTION_AKA_HTTP)          \
    X(ISIM, false, 4u, GBA, URDOS_FUNCTION_AKA_GBA)                   \
    X(ISIM, true, 6u, LKE, URDOS_FUNCTION_AKA_LKE)

#define URDOS_AUTH_IS_ISIM_USIM false
#define URDOS_AUTH_IS_ISIM_ISIM true

typedef enum {
#define URDOS_AUTH_CONTEXT_ENUM(app, odd, code, name, function) URDOS_AUTH_##app##_##name,
    URDOS_AUTH_CONTEXT_TABLE(URDOS_AUTH_CONTEXT_ENUM)
#undef URDOS_AUTH_CONTEXT_ENUM
    URDOS_AUTH_CONTEXT_COUNT
} urdos_auth_context;

typedef struct {
    bool isim;          /* the ISIM's table, else the USIM's */
    bool odd;           /* with the instruction '89' */
    uint8_t code;       /* P2 b3 to b1 */
    uint16_t function;  /* URDOS_FUNCTION_*, 0 for none */
} urdos_auth_context_row;

extern const urdos_auth_context_row urdos_auth_context_rows[URDOS_AUTH_CONTEXT_COUNT];
/* The context P2 names for an application and an instruction; URDOS_AUTH_CONTEXT_COUNT for a coding that is RFU there. */
urdos_auth_context urdos_auth_context_of(bool isim, bool odd, uint8_t p2);

/*
 * The odd instruction's chaining, TS 102 221 v18.4 clause 11.1.16 (pages 113 to 116) and Table 11.18a: the
 * authentication data in blocks of 255 octets at most, "First block" then "Next block", the card answering '63 F1' until
 * it has the whole BER-TLV object and '62 F3' then; the response data in blocks the terminal asks for, '62 F1' while
 * some is left and '90 00' after the last; a "retransmit previous block" in either direction, "Except for P1 the
 * terminal shall use the same parameters as in the previous command". One chain at a time, on the channel, the
 * application and the P2 it began with, RAM of the card session.
 */
#define URDOS_AUTH_CHAIN_MAX 768u
/* Table 11.18a, b8 to b6 of P1; b5 to b1 '00000': "no information on the algorithm is given". */
#define URDOS_AUTH_FIRST_DATA 0x80u
#define URDOS_AUTH_NEXT_DATA 0x00u
#define URDOS_AUTH_AGAIN_DATA 0x40u
#define URDOS_AUTH_FIRST_RESPONSE 0xA0u
#define URDOS_AUTH_NEXT_RESPONSE 0x20u
#define URDOS_AUTH_AGAIN_RESPONSE 0x60u
#define URDOS_AUTH_BLOCK_MASK 0xE0u

typedef enum {
    URDOS_AUTH_CHAIN_IDLE = 0,
    URDOS_AUTH_CHAIN_TAKING,   /* blocks of authentication data coming */
    URDOS_AUTH_CHAIN_TAKEN,    /* the whole object is in: the first block of the response runs the context */
    URDOS_AUTH_CHAIN_GIVING    /* the response is in the buffer */
} urdos_auth_chain_state;

typedef struct {
    uint8_t state;      /* urdos_auth_chain_state */
    uint8_t channel;
    uint8_t p2;
    urdos_node adf;
    uint16_t total;     /* the object's octets with its tag and length (taking), or the response's (giving) */
    uint16_t len;       /* the octets held */
    uint16_t last;      /* where the block taken or given last began */
    uint8_t buf[URDOS_AUTH_CHAIN_MAX];
} urdos_auth_chain;

/* Back to idle, the buffer wiped: it can hold keys of a response. */
void urdos_auth_chain_clear(urdos_auth_chain *chain);

typedef enum {
    URDOS_AUTH_CHAIN_MORE = 0, /* '63 F1' */
    URDOS_AUTH_CHAIN_WHOLE,    /* '62 F3' */
    URDOS_AUTH_CHAIN_REFUSED,  /* the block does not belong to the chain: '69 85' */
    URDOS_AUTH_CHAIN_BAD       /* the object is not one this card takes (its tag, a length beyond the buffer or the object): '67 00' */
} urdos_auth_chain_take_result;

/*
 * A block of authentication data with P1's b8 to b6 `block` (a first, next or repeated one), on the chain's channel,
 * application and P2. A first block starts a chain anew; its object begins with `tag` and a length of ISO/IEC 8825-1
 * of one to four octets after the first (TS 31.102 v19.5 clause 7.1.2.5: "A <= 4").
 */
urdos_auth_chain_take_result urdos_auth_chain_take(urdos_auth_chain *chain, uint8_t block, uint8_t channel, urdos_node adf, uint8_t p2, uint8_t tag,
                                                   const uint8_t *data, uint16_t len);
/* The object taken whole: its value (after the tag and length) and its length. False before it is whole. */
bool urdos_auth_chain_value(const urdos_auth_chain *chain, const uint8_t **value, uint16_t *len);
/* The response made: `len` octets already in chain->buf, to be given from its first octet. */
void urdos_auth_chain_respond(urdos_auth_chain *chain, uint16_t len);

typedef enum {
    URDOS_AUTH_CHAIN_GIVEN_LAST = 0, /* '90 00' */
    URDOS_AUTH_CHAIN_GIVEN_MORE,     /* '62 F1' */
    URDOS_AUTH_CHAIN_GIVE_REFUSED    /* no response of this chain to give: '69 85' */
} urdos_auth_chain_give_result;

/*
 * A block of the response for P1's b8 to b6 `block` and Le `le` (1 to 256): its place in chain->buf and length. A first
 * block starts at the response's first octet, a next one after the last given, a repeated one where the last began. When
 * Le is more than is left, everything left is pointed at and nothing counts as given: the card answers '6C xx' over it
 * (TS 102 221 v18.4 clause 7.3.1.1.5.1, Annex M.2), and the same block asked for again with that Le is the same octets.
 */
urdos_auth_chain_give_result urdos_auth_chain_give(urdos_auth_chain *chain, uint8_t block, uint8_t channel, urdos_node adf, uint8_t p2,
                                                   uint16_t le, uint16_t *at, uint16_t *len);

#endif
